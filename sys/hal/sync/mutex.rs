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
 * Copyright (c) 2017 Visa Hankala
 * Copyright (c) 2014 David Gwynne <dlg@openbsd.org>
 * Copyright (c) 2004 Artur Grabowski <art@openbsd.org>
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
 * Copyright (c) 2004 Artur Grabowski <art@openbsd.org>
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
 * Copyright (c) 1982, 1986, 1990, 1991, 1993
 *	The Regents of the University of California.  All rights reserved.
 * (c) UNIX System Laboratories, Inc.
 * All or some portions of this file are derived from material licensed
 * to the University of California by American Telephone and Telegraph
 * Co. or Unix System Laboratories, Inc. and are reproduced herein with
 * the permission of UNIX System Laboratories, Inc.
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
 *	@(#)kern_synch.c	8.6 (Berkeley) 1/21/94
 */
/* </LICENSES> */

/* <CODE> */
//! `Mutexed<T>`: the spinning mutex of `mutex(9)` that owns the data it guards.
//!
//! Upstream: sys/kern/kern_lock.c @ 3ce1f3f79392
//! Upstream: sys/sys/mutex.h @ 3ce1f3f79392
//! Upstream: sys/kern/kern_synch.c @ 3ce1f3f79392
//! LZ: sys/kern/kern_lock.rs@3c62ede68802
//! LZ: sys/sys/mutex.rs@3c62ede68802
//! LZ: sys/kern/kern_synch.rs@3c62ede68802
//!
//! The behaviour of `mtx_enter(9)`: a mutex is owned by a CPU, never by a process; it is not
//! recursive; entering it raises the interrupt level to the mutex's (at least `IPL_MPFLOOR`
//! under `MULTIPROCESSOR`, `__MUTEX_IPL`) before taking the owner word, so an interrupt
//! handler of that level or below cannot run on this CPU and try to take it again; a CPU that
//! finds it held spins, counted in its scheduler's `spc_spinning`; leaving it releases the
//! owner word and then restores the level it replaced. It never sleeps. `ci_mutex_level` is
//! counted under `DIAGNOSTIC`.
//!
//! The level is `hal::cpu::intr`'s (the running CPU's core, N4.5c), the CPU's identity
//! `hal::cpu`'s (its core, N4.5a); before the boot CPU's core is installed one CPU runs, and
//! a mutex is a compare-and-swap of its owner word, which is all its exclusion ever rests
//! on. The level a mutex raises to is fixed when it is entered (the C fixes `mtx_wantipl` at
//! init; this mutex's level, `IPL_MPFLOOR`'s floor included, is read once, at entry), and its
//! guard restores the level it replaced.
//!
//! A contended mutex is the C's too (N4.5c): a CPU that finds it held spins up to 40 times
//! while no CPU is parked on it, then publishes itself in one of 128 parking lots (the
//! mutex's by its address, a waiter pinned on its own stack, the lot's lock held with the
//! machine's interrupts off) and marks the owner word (bit 0); the release that finds the
//! mark wakes the first CPU parked for that mutex. [`RawMutex`] is the same lock without data
//! of its own, `bsd`'s legacy `Mutex` (with the C's `mtx_oldipl` and its after-a-panic early
//! returns), and [`DbMutex`] the debugger's.
//!
//! ## Deviations
//! - After a panic or inside ddb (`panicstr || db_active`) the C's `mtx_enter` returns
//!   without the mutex and `mtx_leave` without releasing it, so the debugger and the dump do
//!   not deadlock on a lock a stopped CPU holds. A `Mutexed` cannot hand out its data without
//!   holding the lock (that would be a second `&mut`), so it takes the lock as usual then;
//!   code that must run after a panic (the console output, `cons.rs`) does not take one.
//!   `mtx_owned` keeps the C's answer: true after a panic or in ddb, whoever holds the mutex
//!   (`<sys/mutex.h>`), since it only feeds assertions.
//! - "locking against myself" (entering a mutex this CPU holds) panics in every
//!   configuration, where the C checks it only under `DIAGNOSTIC` (and otherwise spins for
//!   ever under `MULTIPROCESSOR`, or carries on with two owners without it).
//! - [`DbMutex::leave`] by a CPU that does not own the mutex panics in every configuration
//!   (the C's check is `DIAGNOSTIC`'s): the interrupt state it restores is its owner's.
//! - [`RawMutex::enter`] keeps the C's early return after a panic and in ddb, and its hold
//!   ([`RawHold`]) remembers which it was: what was entered is left and its level restored whoever is
//!   in ddb by then, and what was not entered is not left (OPENBSD_BUGS 1773).
//! - `mtx_oldipl` is not kept in the mutex: the guard holds the level to restore, which only
//!   the owner ever read.
//!
//! ## Redesign
//! - LZ's `Mutex` is the C's `struct mutex` and free functions (`mtx_enter(&m)`, then the
//!   protected fields as `Cell`s beside it, each access trusting the caller to hold the
//!   mutex). `Mutexed<T>` holds the data: [`Mutexed::lock`] is `mtx_enter` and returns a
//!   [`MutexedGuard`] through which alone the data is reached, and the guard's drop is
//!   `mtx_leave`. Holding the guard is the proof of the lock; it is not `Send`, as the
//!   mutex belongs to the CPU that entered it.
//! - The owner word is never 0 for an owner (the CPU's word with a flag bit set), so the
//!   compare-and-swap excludes even when the CPU's identity is wrong, and a machine
//!   with one CPU takes the same path: there the swap never fails but on a recursion, which
//!   panics.
//! - The kernel is always `MULTIPROCESSOR` (decision 40): the level is always raised to at
//!   least `IPL_MPFLOOR`; LZ's uniprocessor `__MUTEX_IPL` (the level unchanged) is gone.
//! - `mtx_enter_try` is [`Mutexed::try_lock`], `None` when held elsewhere.
//! - The legacy `Mutex` (129 files) keeps its API (the timing rule; decision 8 names the
//!   owning type `Mutexed` beside it, the rename is N9's).
//! - N3.4a: `msleep_nsec(ident, &mtx, prio, wmesg, nsecs)` is [`MutexedGuard::sleep_nsec`]:
//!   `&mut self`, so no reference into the data lives across the sleep, and the mutex is held
//!   again when it returns (on whichever CPU the process wakes), `Ok` or `Err`, as
//!   `rwsleep`'s guards (`uvm_pseg_get`'s wait for a pager segment). Its `cold || panicstr`
//!   early return is the C's: the `Sleep` bridge answers `cold()`, and then the mutex is left,
//!   `cold_yield()` gives interrupts their chance at `safepri` and bounces the kernel lock (the
//!   C lowers through the mutex's saved level to the same effect), the mutex is entered again
//!   and 0 returned without sleeping. `msleep_nsec` is `kern_synch.c`'s, hence the third
//!   source.
//! - N3.5 S0: a [`MutexedGuard`] is a witness (`hal::sync::rwlock::Witness`, `Exclusive`,
//!   `Divisible`): the one holder of the mutex, as a writer is of a reader-writer lock, so a
//!   `Guarded` cell keyed to the mutex ([`Mutexed::id`], `Guarded::new_mutexed`) opens through
//!   it (an `INTRSAFE` map, whose lock is `vm_map.mtx` at `IPL_VM` instead of an rwlock).
//! - N4.1: a lock whose data lives elsewhere, in the cells of the objects it guards (the C's
//!   `[T]` fields of every timeout under `timeout_mutex`, `[S]` under `SCHED_LOCK`), is a
//!   [`SharedMutex`], a `Mutexed<()>` whose guard is the cells' witness; a `static` one keys
//!   cells made in a `const` context (`Guarded::new_static_mutexed`, `TIMEOUT_INITIALIZER`).
//! - N4.5c: the parking lots (the deviation N2.3 kept) are here, with the interrupt guard of
//!   `hal::cpu`: LZ's lots were `TAILQ`s under an `unsafe impl Sync` whose waiters lived on
//!   the stack as `&'static` lies; here a lot's waiters are a pinned list bound to the lot's
//!   lock and a waiter is `pin!`ned on the stack and unlinked before its frame returns.
//!   `bsd`'s `struct mutex` and `struct db_mutex` are [`RawMutex`] and [`DbMutex`] (atomics
//!   for LZ's `Cell`s and their two `unsafe impl Sync`, `mtx_intr_state` a word only the
//!   owner writes); `kern_lock.c`'s functions (`mtx_enter`, `mtx_leave`, `db_mtx_enter`, ...)
//!   are their methods, `bsd`'s names forward to them.
//! - N7 close: `Mutexed`'s uncontended path (`lock`, `enter`, `raise`, `swap_in`, `held`,
//!   the guard's `deref`, `deref_mut` and `drop`, `leave`, `self_word`) is
//!   `#[cfg_attr(debug_assertions, inline)]`: in the dev profile (opt-level 1, incremental)
//!   those calls stayed out of line and their cost moved with the code's placement (+2 ns on
//!   every mutex row of `benches/proc.rs` after an unrelated change); with the hint they are
//!   inlined (`prim.mutexed` 8.4 -> 6.2 ns). Release keeps no hint: there LTO inlines what
//!   pays, and a plain `#[inline]` made it worse (`prim.mutexed` 3.3 -> 4.6 ns). `debug_assertions`
//!   stands for the dev profile (Rust has no `cfg` for the opt-level); a profile that turned the
//!   assertions on in an optimised build would bring that release cost back.

use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};
use core::pin::pin;
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, AtomicUsize, Ordering, fence};

use crate::assert::kassert;
use crate::bridges;
use crate::cpu;
use crate::cpu::intr::{self, IPL_MPFLOOR, IPL_NONE};
use crate::ds::pinlist::{PinEntry, PinList};
use crate::sync::rwlock::LockId;
use crate::sync::sleep::{INFSLP, PCATCH, PRIMASK, chan};
use sysdefs::base::errno::Errno;

/// The flag bit every owner word carries, so an owner's word is never 0 (the free value).
const MTX_OWNED: usize = 0x2;

/// Bit 0 of an owner word: CPUs are parked on the mutex.
const MTX_WAITERS: usize = 0x1;

/// `MTX_PARKING_BITS`: log2 of the number of parking lots.
const MTX_PARKING_BITS: u32 = 7;
/// `MTX_PARKING_LOTS`.
const MTX_PARKING_LOTS: usize = 1 << MTX_PARKING_BITS;
/// `MTX_PARKING_MASK`.
const MTX_PARKING_MASK: usize = MTX_PARKING_LOTS - 1;

/// `CPU_MIN_BUSY_CYCLES`: the first back-off of `db_mtx_enter`.
const CPU_MIN_BUSY_CYCLES: u32 = 1;

/// A spinning mutex that owns the `T` it protects (`struct mutex` with its data).
///
/// Invariant: `data` is reached only through a [`MutexedGuard`], and a guard can reach it
/// only between the compare-and-swap that moved `owner` from 0 to its CPU's word and the
/// store of 0 that releases it (the guard's drop, or the release inside the guard's own
/// [`MutexedGuard::sleep_nsec`], which holds the guard borrowed mutably until it has taken
/// the mutex again); so at most one guard, hence at most one `&mut T`, can reach the data.
pub struct Mutexed<T> {
    /// `mtx_owner`: 0 when free, else the owning CPU's word.
    owner: AtomicUsize,
    /// `mtx_wantipl`: the level entering raises to (before `__MUTEX_IPL`'s floor).
    wantipl: i32,
    data: UnsafeCell<T>,
}

impl<T> Mutexed<T> {
    /// Where the value is in the mutex, for a debugger's read by address (`hal::mem::peek`).
    pub const VALUE_AT: usize = core::mem::offset_of!(Self, data);

    /// `MUTEX_INITIALIZER(ipl)` around `value`: a free mutex that raises to `ipl`.
    pub const fn new(ipl: i32, value: T) -> Self {
        Self {
            owner: AtomicUsize::new(0),
            wantipl: ipl,
            data: UnsafeCell::new(value),
        }
    }

    /// `mtx_enter(9)`: raises the level, then takes the mutex, spinning while another CPU
    /// holds it. Panics when this CPU holds it already ("locking against myself").
    #[cfg_attr(debug_assertions, inline)]
    pub fn lock(&self) -> MutexedGuard<'_, T> {
        let restore = self.enter();
        self.held(restore)
    }

    /// `mtx_enter`'s work: the level raised, the owner word taken (spinning, then parking,
    /// while another CPU holds it); the level to restore.
    #[cfg_attr(debug_assertions, inline)]
    fn enter(&self) -> Option<i32> {
        let restore = self.raise();
        let me = self_word();
        let found = self.swap_in(me);
        if found != 0 {
            self.against_myself(found, me);
            enter_contended(&self.owner, me, found);
            fence(Ordering::Acquire); // membar_enter_after_atomic()
        }
        restore
    }

    /// The lock of a parking lot (`mtx_enter_park`): taken by spinning alone (a lot never
    /// parks), with the machine's interrupts off on this CPU (`_masked` is the proof, borrowed
    /// for as long as the guard lives, so the guard's drop cannot lift the mask while the lot
    /// is held; the lots' sections call nothing outside `hal`, so `cpu::intr_enable` does not
    /// run there either) and no level change. The mask keeps an interrupt on this CPU from
    /// spinning on a lot its own thread holds: a deadlock it prevents, no memory access.
    fn lock_masked<'a>(&'a self, _masked: &'a cpu::IntrGuard) -> MutexedGuard<'a, T> {
        let me = self_word();
        loop {
            let found = self.swap_in(me);
            if found == 0 {
                break;
            }
            self.against_myself(found, me);
            core::hint::spin_loop(); // CPU_BUSY_CYCLE()
        }
        self.held(None)
    }

    /// `mtx_leave`'s work: `ci_mutex_level` uncounted, the owner word released (Release, so
    /// the next owner sees every write made under the mutex; a CPU parked on it woken), then
    /// the level `restore` says put back.
    #[cfg_attr(debug_assertions, inline)]
    fn leave(&self, restore: Option<i32>) {
        #[cfg(feature = "diagnostic")]
        cpu::mutex_level(-1);
        release(&self.owner);
        intr::restore(restore);
    }

    /// `mtx_enter_try(9)`: the guard when the mutex was free; `None` (at the old level) when
    /// another CPU holds it. Panics when this CPU holds it.
    pub fn try_lock(&self) -> Option<MutexedGuard<'_, T>> {
        let restore = self.raise();
        let me = self_word();
        let found = self.swap_in(me);
        if found == 0 {
            return Some(self.held(restore));
        }
        intr::restore(restore);
        self.against_myself(found, me);
        None
    }

    /// The guard when the mutex is free; `None` when anybody holds it, this CPU too: for a line that
    /// says why the kernel stops, which may have to be printed on top of the holder. It waits for
    /// nobody and never panics.
    pub fn lock_if_free(&self) -> Option<MutexedGuard<'_, T>> {
        let restore = self.raise();
        if self.swap_in(self_word()) == 0 {
            return Some(self.held(restore));
        }
        intr::restore(restore);
        None
    }

    /// The data, through the exclusive reference that proves no guard is alive.
    pub fn get_mut(&mut self) -> &mut T {
        self.data.get_mut()
    }

    /// The data, consuming the mutex.
    pub fn into_inner(self) -> T {
        self.data.into_inner()
    }

    /// The mutex's identity (the address of its owner word, as a mutex's), for the
    /// [`crate::sync::rwlock::Guarded`] cells keyed to it: its guard is their witness.
    #[inline]
    pub fn id(&self) -> LockId {
        LockId::of_mutex(&self.owner)
    }

    /// The owner word, whose address is the mutex's identity: what a `const`-made
    /// [`crate::sync::rwlock::Guarded`] keeps of a `static` mutex.
    pub(crate) const fn owner_word(&self) -> &AtomicUsize {
        &self.owner
    }

    /// Whether some CPU holds the mutex (`mtx_owner(mtx) != 0`): a snapshot, for assertions.
    pub fn is_locked(&self) -> bool {
        self.owner.load(Ordering::Relaxed) != 0
    }

    /// `mtx_owned(mtx)`: whether this CPU holds the mutex, or the kernel is past caring (after
    /// a panic, in ddb), as the C answers for its assertions.
    pub fn owned(&self) -> bool {
        self.owner.load(Ordering::Relaxed) & !MTX_WAITERS == self_word() || cpu::past_caring()
    }

    /// `MUTEX_ASSERT_UNLOCKED(mtx)`'s test: this CPU does not hold the mutex, or the kernel is past
    /// caring. Not the opposite of [`owned`](Self::owned): past caring both are true, since neither
    /// assertion stops a kernel that panicked or is in ddb.
    pub fn unowned(&self) -> bool {
        let held = self.owner.load(Ordering::Relaxed) & !MTX_WAITERS == self_word();
        not_held(held, cpu::past_caring())
    }

    /// Raises to `__MUTEX_IPL(mtx_wantipl)` (`MULTIPROCESSOR`'s: at least `IPL_MPFLOOR`),
    /// read once, here; what [`intr::raise`] says to restore.
    #[cfg_attr(debug_assertions, inline)]
    fn raise(&self) -> Option<i32> {
        let want = self.wantipl.max(intr::mpfloor());
        if want == IPL_NONE {
            None
        } else {
            intr::raise(want)
        }
    }

    /// One attempt at the owner word, free to `me`; the value found (0 when taken). Acquire
    /// on success, so the data the previous owner wrote is visible.
    #[cfg_attr(debug_assertions, inline)]
    fn swap_in(&self, me: usize) -> usize {
        match self
            .owner
            .compare_exchange(0, me, Ordering::Acquire, Ordering::Relaxed)
        {
            Ok(found) | Err(found) => found,
        }
    }

    /// The `DIAGNOSTIC` check of the C, kept in every configuration: entering a mutex this
    /// CPU holds would make two guards.
    fn against_myself(&self, found: usize, me: usize) {
        if found & !MTX_WAITERS == me {
            crate::assert::hal_panic(format_args!(
                "mtx {:p}: locking against myself",
                core::ptr::from_ref(self)
            ));
        }
    }

    /// The owner word is ours: `ci_mutex_level` counted, the guard made with what to restore.
    #[cfg_attr(debug_assertions, inline)]
    fn held(&self, restore: Option<i32>) -> MutexedGuard<'_, T> {
        #[cfg(feature = "diagnostic")]
        cpu::mutex_level(1);
        MutexedGuard {
            lock: self,
            restore,
            _not_send: PhantomData,
        }
    }
}

impl Mutexed<()> {
    /// The guard of the mutex that this CPU holds already, made for a frame that did not
    /// take it: `SCHED_LOCK` handed over by the context switch (`hal::cpu::thread`), whose old
    /// thread keeps its own guard dormant in its suspended frame while the new thread, in its
    /// trampoline, releases the lock. Restores no level (the trampoline lowers to `IPL_NONE`
    /// itself, `spl0()`), counts no `ci_mutex_level` (the dormant guard counted it on this
    /// CPU, and this one's drop uncounts it here). Panics unless this CPU holds the mutex.
    /// For `()` alone: the guard opens only [`crate::sync::rwlock::Guarded`] cells, whose
    /// exclusion its caller argues (one live guard per CPU that holds the lock).
    pub(crate) fn adopt(&self) -> MutexedGuard<'_, ()> {
        if self.owner.load(Ordering::Relaxed) & !MTX_WAITERS != self_word() {
            crate::assert::hal_panic(format_args!(
                "mtx {:p}: adopted by a CPU that does not hold it",
                core::ptr::from_ref(self)
            ));
        }
        MutexedGuard {
            lock: self,
            restore: None,
            _not_send: PhantomData,
        }
    }
}

/// A mutex that guards no data of its own but the [`crate::sync::rwlock::Guarded`] cells keyed to it
/// (`Guarded::new_mutexed`, `Guarded::new_static_mutexed`): its guard is their witness. The
/// C's `struct mutex` beside the fields it guards in other objects (`timeout_mutex`,
/// `SCHED_LOCK`).
pub type SharedMutex = Mutexed<()>;

impl<T: Default> Default for Mutexed<T> {
    fn default() -> Self {
        Self::new(IPL_NONE, T::default())
    }
}

// SAFETY: the mutex hands its `T` to one CPU at a time (the invariant), so sharing
// `&Mutexed<T>` across CPUs moves access to the `T` between them, which needs `T: Send` and
// nothing more: no two CPUs ever see the `T` at once.
unsafe impl<T: Send> Sync for Mutexed<T> {}

/// The proof of holding a [`Mutexed`]: the data through `Deref`/`DerefMut`; its drop is
/// `mtx_leave`. Not `Send`: the mutex belongs to the CPU that entered it, at its level.
#[must_use = "dropping the guard at once leaves the mutex"]
pub struct MutexedGuard<'a, T> {
    lock: &'a Mutexed<T>,
    /// The level entering replaced, `None` when it raised none.
    restore: Option<i32>,
    _not_send: PhantomData<*const ()>,
}

impl<T> MutexedGuard<'_, T> {
    /// `msleep_nsec(ident, mtx, prio, wmesg, nsecs)`: queued on `ident` while the mutex is
    /// still held (so the wakeup that follows a change under it cannot be missed), the mutex
    /// left, asleep, and the mutex entered again before the sleep's result is returned:
    /// `EWOULDBLOCK` after `nsecs` ([`INFSLP`]: never), `EINTR`/`ERESTART` on a signal with
    /// `PCATCH` in `prio`. `&mut self`, so no reference into the data lives across the sleep.
    /// While `cold || panicstr` it does not sleep: the mutex is left, interrupts get their
    /// chance at `safepri`, the kernel lock is bounced, the mutex is entered again and `Ok`
    /// returned. Before the sleep queues exist no one could wake a sleeper either: the mutex
    /// is left, the CPU let breathe and the mutex entered again.
    pub fn sleep_nsec<I: ?Sized>(
        &mut self,
        ident: *const I,
        prio: i32,
        wmesg: &'static str,
        nsecs: u64,
    ) -> Result<(), Errno> {
        kassert!(prio & !(PRIMASK | PCATCH) == 0);
        let m = self.lock;
        let result = match bridges::sleep() {
            Some(b) if b.cold() => {
                // After a panic, or during autoconfiguration: give interrupts a chance, then
                // return; no other process may run, in case this is the idle one.
                m.leave(self.restore);
                b.cold_yield();
                Ok(())
            }
            Some(b) => {
                b.sleep_setup(chan(ident), prio, wmesg);
                // Signal may stop the process: the mutex is left before the sleep.
                m.leave(self.restore);
                b.sleep_finish(nsecs, true)
            }
            None => {
                m.leave(self.restore);
                core::hint::spin_loop();
                Ok(())
            }
        };
        // Entered again on whichever CPU the process woke on, at that CPU's level.
        self.restore = m.enter();
        #[cfg(feature = "diagnostic")]
        cpu::mutex_level(1);
        result
    }

    /// The identity of the mutex this guard holds.
    #[inline]
    pub(crate) fn mutex_id(&self) -> LockId {
        self.lock.id()
    }

    /// `msleep_nsec` with no timeout.
    pub fn sleep<I: ?Sized>(
        &mut self,
        ident: *const I,
        prio: i32,
        wmesg: &'static str,
    ) -> Result<(), Errno> {
        self.sleep_nsec(ident, prio, wmesg, INFSLP)
    }
}

impl<T> Deref for MutexedGuard<'_, T> {
    type Target = T;

    #[cfg_attr(debug_assertions, inline)]
    fn deref(&self) -> &T {
        // SAFETY: `&self` is a borrow of the guard outside its own `sleep_nsec` (which holds
        // it mutably borrowed while the mutex is released), so the guard's CPU holds the
        // mutex (the type's invariant) and no other guard, hence no other reference to the
        // data, can reach it; the shared reference borrows the guard and cannot outlive it.
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for MutexedGuard<'_, T> {
    #[cfg_attr(debug_assertions, inline)]
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: as for `deref`: the one guard of the held mutex, borrowed mutably, so this
        // is the only reference to the data while it lives (and `sleep_nsec` cannot run
        // while it does).
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for MutexedGuard<'_, T> {
    /// `mtx_leave(9)`: the owner word released, then the level this guard raised put back.
    #[cfg_attr(debug_assertions, inline)]
    fn drop(&mut self) {
        self.lock.leave(self.restore);
    }
}

/// `mtx_curcpu()` as the owner word: never 0.
#[cfg_attr(debug_assertions, inline)]
fn self_word() -> usize {
    cpu::curcpu_word() | MTX_OWNED
}

/// What an assertion that a lock is not held asks: `held`, whether this CPU has it, by the lock's own
/// word. It is not asked `past_caring` (after a panic, in ddb), as the C's.
pub(crate) fn not_held(held: bool, past_caring: bool) -> bool {
    past_caring || !held
}

/// `__MUTEX_IPL(ipl)`: the level a mutex of `ipl` raises to, at least `IPL_MPFLOOR` (the
/// kernel is always `MULTIPROCESSOR`, decision 40).
pub const fn mutex_ipl(ipl: i32) -> i32 {
    if ipl < IPL_MPFLOOR { IPL_MPFLOOR } else { ipl }
}

/// `mtx_curcpu()`: the running CPU as an owner word holds it (never 0, bit 0 clear).
pub fn mtx_curcpu() -> usize {
    self_word()
}

/// `struct mutex` without data of its own (`mtx_enter(&m)` around fields that live beside
/// it). [`Mutexed`] is the same lock owning its data; both enter and
/// leave through the same owner word protocol and parking lots.
///
/// Its exclusion is the owner word alone (a compare-and-swap from 0 to the CPU's word);
/// the levels are plain words the owner writes: `wantipl` at init (before any CPU can enter),
/// `oldipl` between the owner's enter and leave.
#[repr(C)] // the owner word first: its address is the mutex's (the lot's hash, the messages)
pub struct RawMutex {
    /// `mtx_owner`: 0 when free, else the owner's word, bit 0 when CPUs are parked on it.
    owner: AtomicUsize,
    /// `mtx_wantipl`: the level entering raises to (`__MUTEX_IPL` applied).
    wantipl: AtomicI32,
    /// `mtx_oldipl`: the level to restore on leave, written by the owner.
    oldipl: AtomicI32,
}

impl RawMutex {
    /// `MUTEX_INITIALIZER(ipl)`: a free mutex that raises to `__MUTEX_IPL(ipl)`.
    pub const fn new(ipl: i32) -> Self {
        Self {
            owner: AtomicUsize::new(0),
            wantipl: AtomicI32::new(mutex_ipl(ipl)),
            oldipl: AtomicI32::new(IPL_NONE),
        }
    }

    /// `__mtx_init(mtx, wantipl)`: free, raising to `wantipl` as given.
    pub fn init(&self, wantipl: i32) {
        self.owner.store(0, Ordering::Relaxed);
        self.wantipl.store(wantipl, Ordering::Relaxed);
        self.oldipl.store(IPL_NONE, Ordering::Relaxed);
    }

    /// `mtx_enter(9)`: raises the level, then takes the mutex, spinning a little and then
    /// parking while another CPU holds it; held until the hold is dropped. After a panic or in ddb it
    /// returns at once without the mutex (the C's: a stopped CPU may hold it), with a hold of nothing.
    pub fn enter(&self) -> RawHold<'_> {
        self.enter_in(cpu::past_caring())
    }

    /// [`enter`](Self::enter), the kernel being past caring or not.
    fn enter_in(&self, past_caring: bool) -> RawHold<'_> {
        // Avoid deadlocks after panic or in DDB
        if past_caring {
            return RawHold::of(None);
        }
        // WITNESS_CHECKORDER: not configured.
        let wantipl = self.wantipl.load(Ordering::Relaxed);
        let s = if wantipl == IPL_NONE {
            IPL_NONE
        } else {
            intr::splraise_raw(wantipl)
        };
        let me = self_word();
        let owner = cas(&self.owner, 0, me);
        if owner != 0 {
            #[cfg(feature = "diagnostic")]
            if owner & !MTX_WAITERS == me {
                crate::assert::hal_panic(format_args!(
                    "mtx {:p}: locking against myself",
                    core::ptr::from_ref(self)
                ));
            }
            enter_contended(&self.owner, me, owner);
        }
        // locked:
        fence(Ordering::Acquire); // membar_enter_after_atomic()
        if wantipl != IPL_NONE {
            self.oldipl.store(s, Ordering::Relaxed);
        }
        #[cfg(feature = "diagnostic")]
        cpu::mutex_level(1);
        // WITNESS_LOCK: not configured.
        RawHold::of(Some(self))
    }

    /// `mtx_enter_try(9)`: takes the mutex if it is free; `None` (at the old level)
    /// otherwise. A hold of nothing after a panic or in ddb.
    pub fn enter_try(&self) -> Option<RawHold<'_>> {
        // Avoid deadlocks after panic or in DDB
        if cpu::past_caring() {
            return Some(RawHold::of(None));
        }
        let wantipl = self.wantipl.load(Ordering::Relaxed);
        let s = if wantipl == IPL_NONE {
            IPL_NONE
        } else {
            intr::splraise_raw(wantipl)
        };
        let me = self_word();
        let owner = cas(&self.owner, 0, me);
        if owner == 0 {
            fence(Ordering::Acquire); // membar_enter_after_atomic()
            if wantipl != IPL_NONE {
                self.oldipl.store(s, Ordering::Relaxed);
            }
            #[cfg(feature = "diagnostic")]
            cpu::mutex_level(1);
            // WITNESS_LOCK: not configured.
            return Some(RawHold::of(Some(self)));
        }
        if wantipl != IPL_NONE {
            intr::splx(s);
        }
        #[cfg(feature = "diagnostic")]
        if owner & !MTX_WAITERS == me {
            crate::assert::hal_panic(format_args!(
                "mtx {:p}: locking against myself",
                core::ptr::from_ref(self)
            ));
        }
        None
    }

    /// `mtx_leave(9)`, the drop of a hold that has the mutex: releases it (handing it to a CPU parked
    /// on it, if one is), then restores the level it was entered at; so too when the kernel has
    /// panicked since or another CPU is in ddb.
    fn leave(&self) {
        // WITNESS_UNLOCK: not configured.
        #[cfg(feature = "diagnostic")]
        cpu::mutex_level(-1);
        let s = self.oldipl.load(Ordering::Relaxed);
        let wantipl = self.wantipl.load(Ordering::Relaxed);
        #[cfg(feature = "diagnostic")]
        if self.owner() != self_word() {
            crate::assert::hal_panic(format_args!(
                "mtx {:p}: not held",
                core::ptr::from_ref(self)
            ));
        }
        release(&self.owner);
        if wantipl != IPL_NONE {
            intr::splx(s);
        }
    }

    /// `mtx_owner(mtx)`: the owning CPU's word, without the waiter bit (0: free).
    pub fn owner(&self) -> usize {
        self.owner.load(Ordering::Relaxed) & !MTX_WAITERS
    }

    /// `mtx_owned(mtx)`: whether this CPU holds the mutex, or the kernel is past caring.
    pub fn owned(&self) -> bool {
        self.owner() == self_word() || cpu::past_caring()
    }

    /// `mtx_wantipl`.
    pub fn wantipl(&self) -> i32 {
        self.wantipl.load(Ordering::Relaxed)
    }

    /// `mtx_oldipl`: the level the owner restores on leave.
    pub fn oldipl(&self) -> i32 {
        self.oldipl.load(Ordering::Relaxed)
    }

    /// `mtx->mtx_oldipl = ipl`, by the owner (`msleep`'s cold path lowers through it).
    pub fn set_oldipl(&self, ipl: i32) {
        self.oldipl.store(ipl, Ordering::Relaxed);
    }
}

/// What [`RawMutex::enter`] gives, whose drop is `mtx_leave(9)`: the mutex, or nothing when the kernel was
/// past caring. Which of the two is settled when it is entered: the debugger may come and go on
/// another CPU, or on this one on top of the holder, before it is left.
#[must_use = "dropping the hold at once leaves the mutex"]
pub struct RawHold<'a> {
    mutex: Option<&'a RawMutex>,
    /// The mutex belongs to the CPU that entered it.
    _not_send: PhantomData<*const ()>,
}

impl<'a> RawHold<'a> {
    fn of(mutex: Option<&'a RawMutex>) -> Self {
        Self {
            mutex,
            _not_send: PhantomData,
        }
    }
}

impl Drop for RawHold<'_> {
    fn drop(&mut self) {
        if let Some(mutex) = self.mutex {
            mutex.leave();
        }
    }
}

/// `struct db_mutex`: the debugger's spinning lock, which keeps the machine's interrupts
/// off on its owner while held; unlike [`RawMutex`] it works after a panic and in ddb.
pub struct DbMutex {
    /// `mtx_owner` (volatile): the owner's word, 0 when free.
    owner: AtomicUsize,
    /// `mtx_intr_state`: what the owner's `intr_disable` saved, written by the owner only.
    intr_state: AtomicU64,
}

impl DbMutex {
    /// `DB_MUTEX_INITIALIZER`: a free debugger mutex.
    pub const fn new() -> Self {
        Self {
            owner: AtomicUsize::new(0),
            intr_state: AtomicU64::new(0),
        }
    }

    /// `db_mtx_enter`: takes the mutex with the machine's interrupts off, spinning with
    /// exponential back-off while another CPU holds it.
    pub fn enter(&self) {
        let me = self_word();
        let mut ncycle = CPU_MIN_BUSY_CYCLES;

        #[cfg(feature = "diagnostic")]
        if self.owner.load(Ordering::Relaxed) == me {
            crate::assert::hal_panic(format_args!(
                "db_mtx_enter: mtx {:p}: locking against myself",
                core::ptr::from_ref(self)
            ));
        }

        let s = cpu::intr_disable_raw();
        loop {
            // Avoid unconditional atomic operation to prevent cache line contention.
            if self.owner.load(Ordering::Relaxed) == 0 {
                if cas(&self.owner, 0, me) == 0 {
                    break;
                }
                // Busy loop with exponential backoff.
                for _ in 0..ncycle {
                    core::hint::spin_loop(); // CPU_BUSY_CYCLE()
                }
                if ncycle < cpu_max_busy_cycles() {
                    ncycle += ncycle;
                }
            }
        }
        fence(Ordering::Acquire); // membar_enter_after_atomic()

        self.intr_state.store(s, Ordering::Relaxed);

        #[cfg(feature = "diagnostic")]
        cpu::mutex_level(1);
    }

    /// `db_mtx_leave`: releases the mutex and restores the interrupt state its enter saved
    /// on this CPU. `panic(9)` unless this CPU owns it, in every build (the C checks under
    /// `DIAGNOSTIC` only): the saved state is the owner's, written by its `enter` on this
    /// CPU, and restoring it anywhere else would hand one CPU another's interrupt mask.
    pub fn leave(&self) {
        if self.owner.load(Ordering::Relaxed) != self_word() {
            crate::assert::hal_panic(format_args!(
                "db_mtx_leave: mtx {:p}: not owned by this CPU",
                core::ptr::from_ref(self)
            ));
        }
        #[cfg(feature = "diagnostic")]
        cpu::mutex_level(-1);
        // The owner's own word: its `enter` stored it on this CPU before returning.
        let s = self.intr_state.load(Ordering::Relaxed);
        fence(Ordering::Release); // membar_exit()
        self.owner.store(0, Ordering::Relaxed);
        cpu::intr_restore_raw(s);
    }

    /// The owner's word (0: free), for assertions.
    pub fn owner(&self) -> usize {
        self.owner.load(Ordering::Relaxed)
    }

    /// Whether this CPU holds it: what a trap that no mask keeps out (amd64's NMI) asks before it
    /// takes it, since the code it interrupted may be the holder's.
    pub fn owned(&self) -> bool {
        self.owner() == self_word()
    }
}

impl Default for DbMutex {
    fn default() -> Self {
        Self::new()
    }
}

/// `struct mtx_waiter`: a CPU waiting for a contended mutex, on its own stack, linked into
/// the mutex's parking lot while it waits.
struct MtxWaiter {
    /// `entry`: the lot's link.
    entry: PinEntry<MtxWaiter>,
    /// `mtx`: the address of the mutex's owner word, compared, never followed.
    mtx: usize,
    /// `wait` (volatile): cleared by the CPU that releases the mutex.
    wait: AtomicU32,
}

crate::pin_adapter!(
    /// `TAILQ_ENTRY(mtx_waiter) entry`: a parking lot's waiters.
    MtxWaitlist: MtxWaiter, entry
);

/// `struct mtx_park`: a parking lot, one cache line apart from its neighbours. Its lock is
/// held with the machine's interrupts off (`mtx_enter_park`), so it is taken by spinning
/// alone ([`Mutexed::lock_masked`]): a lot never parks.
#[repr(align(64))]
struct MtxPark {
    /// `lock`: the lot's spinning lock; its guard is the waiters' witness.
    lock: SharedMutex,
    /// `waiters`.
    waiters: PinList<MtxWaitlist>,
}

/// `mtx_parking[MTX_PARKING_LOTS]`.
static MTX_PARKING: [MtxPark; MTX_PARKING_LOTS] = [const {
    MtxPark {
        lock: Mutexed::new(IPL_NONE, ()),
        waiters: PinList::new(),
    }
}; MTX_PARKING_LOTS];

/// `mtx_init_parking()`: the lots are empty heads from their initializer; what is left is
/// the C's premise, checked: no CPU parked before the kernel lock's init (`panic(9)`).
pub fn init_parking() {
    for p in &MTX_PARKING {
        let masked = cpu::intr_disable();
        let g = p.lock.lock_masked(&masked);
        if !p.waiters.is_empty(&g) {
            crate::assert::hal_panic(format_args!("mtx_init_parking: a CPU is parked"));
        }
        drop(g);
        drop(masked);
    }
}

/// `mtx_park`: the parking lot of the mutex whose owner word is at `addr`.
fn mtx_park(addr: usize) -> &'static MtxPark {
    let mut a = addr >> 6;
    a ^= a >> MTX_PARKING_BITS;
    a &= MTX_PARKING_MASK;
    &MTX_PARKING[a]
}

/// `mtx_cas`: `atomic_cas_ulong` on an owner word; the value found.
#[inline]
fn cas(w: &AtomicUsize, e: usize, v: usize) -> usize {
    match w.compare_exchange(e, v, Ordering::Relaxed, Ordering::Relaxed) {
        Ok(found) | Err(found) => found,
    }
}

/// The contended half of `mtx_enter`, the owner word found held (`owner`): spins a little
/// while no CPU is parked, then parks in the mutex's lot until the release hands it over;
/// returns with the word `me`'s (with the waiter bit if CPUs may still be parked). Counted
/// in the CPU's `spc_spinning`.
#[cold]
#[inline(never)]
fn enter_contended(w: &AtomicUsize, me: usize, mut owner: usize) {
    // we're going to have to spin for it now
    cpu::spinning(1);
    let mut taken = false;
    for _ in 0..40 {
        if owner & MTX_WAITERS != 0 {
            // don't spin if cpus are already parked
            break;
        }
        core::hint::spin_loop(); // CPU_BUSY_CYCLE()
        owner = w.load(Ordering::Relaxed);
        if owner == 0 {
            owner = cas(w, 0, me);
            if owner == 0 {
                taken = true;
                break;
            }
        }
    }
    if !taken {
        enter_slow(w, me, owner);
    }
    cpu::spinning(-1);
}

/// The really slow path of `mtx_enter`: this CPU published in the mutex's parking lot (a
/// waiter pinned on this stack, unlinked before the function returns), the mutex marked as
/// having waiters (bit 0), and the wait until a release clears this waiter's flag, until the
/// owner word is taken (with bit 0 kept, since others may still be parked).
fn enter_slow(w: &AtomicUsize, me: usize, mut owner: usize) {
    let addr = core::ptr::from_ref(w).addr();
    let p = mtx_park(addr);

    // publish our existence in the parking lot
    let waiter = pin!(MtxWaiter {
        entry: PinEntry::new(),
        mtx: addr,
        wait: AtomicU32::new(0),
    });
    {
        let masked = cpu::intr_disable();
        let mut g = p.lock.lock_masked(&masked);
        p.waiters.insert_tail(&mut g, waiter.as_ref());
        drop(g);
        drop(masked);
    }

    loop {
        waiter.wait.store(1, Ordering::Relaxed);
        // ensure wait is visible before attempting the cas
        fence(Ordering::SeqCst); // membar_enter(): StoreStore | StoreLoad
        let o = cas(w, owner, owner | MTX_WAITERS);
        if o == owner {
            while waiter.wait.load(Ordering::Relaxed) != 0 {
                core::hint::spin_loop(); // CPU_BUSY_CYCLE()
                // MP_LOCKDEBUG (the spin-out into ddb): not configured.
            }
            fence(Ordering::Acquire); // membar_consumer()
        } else if o != 0 {
            owner = o;
            continue;
        }

        owner = cas(w, 0, me | MTX_WAITERS);
        if owner == 0 {
            break;
        }
    }

    let masked = cpu::intr_disable();
    let mut g = p.lock.lock_masked(&masked);
    p.waiters.remove(&mut g, &waiter);
    drop(g);
    drop(masked);
}

/// `mtx_leave`'s release of an owner word the running CPU holds: free again (Release, so the
/// next owner sees every write made under the mutex), and when CPUs were parked on it (the
/// waiter bit) the first one waiting for this mutex woken. One swap, where the C compares
/// and swaps with its own word. For a [`Mutexed`] the guard proves the hold, so the old value
/// is this CPU's word, with or without the bit; so does a [`RawMutex`]'s [`RawHold`], and the
/// owner is checked under `DIAGNOSTIC` too, as the C's `mtx_leave`.
#[inline]
fn release(w: &AtomicUsize) {
    if w.swap(0, Ordering::Release) & MTX_WAITERS != 0 {
        wake_parked(w);
    }
}

/// The slow half of `mtx_leave`: the mutex was released with CPUs parked on it; under its
/// lot's lock the first one waiting for it is woken (it takes the word, keeping the bit for
/// the others, or parks again if another CPU took it first, as with the C's store of NULL).
#[cold]
#[inline(never)]
fn wake_parked(w: &AtomicUsize) {
    let addr = core::ptr::from_ref(w).addr();
    let p = mtx_park(addr);
    let masked = cpu::intr_disable();
    let g = p.lock.lock_masked(&masked);
    fence(Ordering::Release); // membar_producer()
    if let Some(waiter) = p.waiters.iter(&g).find(|x| x.mtx == addr) {
        waiter.wait.store(0, Ordering::Relaxed);
    }
    drop(g);
    drop(masked);
}

/// `CPU_MAX_BUSY_CYCLES`: `ncpusfound`, the longest back-off of `db_mtx_enter`.
fn cpu_max_busy_cycles() -> u32 {
    u32::try_from(cpu::ncpus()).unwrap_or(1).max(1)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;
    use std::vec::Vec;

    use super::*;
    use crate::sync::sleep::PWAIT;
    use crate::testutil;

    #[test]
    fn the_guard_reaches_the_data_and_releases_on_drop() {
        testutil::install();
        let m = Mutexed::new(5, 0u32);
        {
            let mut g = m.lock();
            *g += 1;
            assert!(m.is_locked());
            assert!(m.owned());
        }
        assert!(!m.is_locked());
        assert_eq!(*m.lock(), 1);
    }

    /// The assertion that this CPU does not hold a mutex: true of a free one and of another CPU's,
    /// false of its own, and always true past caring, where [`Mutexed::owned`] is true as well.
    #[test]
    fn unowned_is_false_of_ones_own_mutex_alone() {
        testutil::install();
        let m = Mutexed::new(5, ());
        assert!(m.unowned() && !m.owned(), "free");
        {
            let _g = m.lock();
            assert!(!m.unowned() && m.owned(), "mine");
            thread::scope(|s| {
                s.spawn(|| assert!(m.unowned() && !m.owned(), "another's"));
            });
        }
        assert!(m.unowned(), "free again");
        for (held, past_caring, want) in [
            (false, false, true),
            (true, false, false),
            (false, true, true),
            (true, true, true),
        ] {
            assert_eq!(not_held(held, past_caring), want, "{held} {past_caring}");
        }
    }

    #[test]
    fn entering_raises_the_level_and_leaving_restores_it() {
        testutil::install();
        let base = testutil::spl_level();
        let m = Mutexed::new(base + 4, ());
        {
            let _g = m.lock();
            assert!(testutil::spl_level() >= base + 4);
        }
        assert_eq!(testutil::spl_level(), base);
    }

    /// The embed idiom's proof (docs/IDIOMS.md): a `Mutexed` in a zeroed legacy object (an
    /// interface's queue in an `M_ZERO` softc) is a free mutex whose level is 0, which
    /// `__MUTEX_IPL` lifts to the floor; so it raises exactly as one made at any level below
    /// the floor, `IPL_NET` among them, and its zeroed data is the value it holds.
    #[test]
    fn an_all_zero_mutexed_locks_at_the_floor() {
        testutil::install();
        // SAFETY: a `Mutexed<u64>` is an `AtomicUsize` owner word (0: free), an `i32` level
        // (0: `IPL_NONE`) and an `UnsafeCell<u64>`: all zero bytes are a free mutex at level
        // 0 holding 0.
        let m: Mutexed<u64> = unsafe { core::mem::MaybeUninit::zeroed().assume_init() };
        assert!(!m.is_locked() && m.wantipl == IPL_NONE);
        let at_net = Mutexed::new(crate::cpu::intr::IPL_NET, 0u64);
        assert!(crate::cpu::intr::IPL_NET <= IPL_MPFLOOR);
        assert_eq!(
            m.wantipl.max(intr::mpfloor()),
            at_net.wantipl.max(intr::mpfloor())
        );
        let base = testutil::spl_level();
        {
            let mut g = m.lock();
            assert_eq!(*g, 0);
            *g = 7;
            assert!(m.owned());
            assert!(testutil::spl_level() >= base.max(intr::mpfloor()));
        }
        assert!(!m.is_locked());
        assert_eq!(testutil::spl_level(), base);
        assert_eq!(*m.lock(), 7);
    }

    #[test]
    fn try_lock_fails_while_another_cpu_holds_it() {
        testutil::install();
        let m = Arc::new(Mutexed::new(IPL_NONE, 0u32));
        let g = m.lock();
        let m2 = Arc::clone(&m);
        let other = thread::spawn(move || m2.try_lock().is_none());
        assert!(other.join().unwrap());
        drop(g);
        assert!(m.try_lock().is_some());
    }

    #[test]
    #[should_panic(expected = "locking against myself")]
    fn entering_twice_on_one_cpu_panics() {
        testutil::install();
        let m = Mutexed::new(IPL_NONE, ());
        let _a = m.lock();
        let _b = m.lock();
    }

    #[test]
    fn contending_cpus_exclude_each_other() {
        testutil::install();
        let m = Arc::new(Mutexed::new(IPL_NONE, 0u64));
        let threads: Vec<_> = (0..4)
            .map(|_| {
                let m = Arc::clone(&m);
                thread::spawn(move || {
                    for _ in 0..10_000 {
                        let mut g = m.lock();
                        // A non-atomic read-modify-write: a lost update would show a race.
                        let v = *g;
                        *g = v + 1;
                    }
                    crate::cpu::curcpu().spinning()
                })
            })
            .collect();
        for t in threads {
            // Every spin a thread counted, it uncounted.
            assert_eq!(t.join().unwrap(), 0);
        }
        assert_eq!(*m.lock(), 40_000);
    }

    #[test]
    fn the_guard_sleeps_without_the_mutex_and_wakes_holding_it() {
        testutil::install();
        let m = Arc::new(Mutexed::new(IPL_NONE, false));
        let chan_word = Arc::new(0u8);
        let (m2, c2) = (Arc::clone(&m), Arc::clone(&chan_word));
        let sleeper = thread::spawn(move || {
            let mut g = m2.lock();
            while !*g {
                g.sleep(Arc::as_ptr(&c2), PWAIT, "testslp").unwrap();
            }
            // The mutex is held again on return, by this thread.
            m2.owned()
        });
        // The sleeper left the mutex: this thread gets in.
        thread::sleep(Duration::from_millis(20));
        *m.lock() = true;
        crate::sync::sleep::wakeup(Arc::as_ptr(&chan_word));
        assert!(sleeper.join().unwrap());
        assert!(!m.is_locked());
    }

    #[test]
    fn a_timed_guard_sleep_expires_holding_the_mutex_at_its_level() {
        testutil::install();
        let base = testutil::spl_level();
        let m = Mutexed::new(base + 4, 0u8);
        let x = 0u8;
        let mut g = m.lock();
        assert_eq!(
            g.sleep_nsec(&raw const x, PWAIT, "testslp", 1_000_000),
            Err(Errno::EWOULDBLOCK)
        );
        assert!(m.is_locked() && m.owned());
        assert!(testutil::spl_level() >= base + 4);
        *g = 1;
        drop(g);
        assert!(!m.is_locked());
        assert_eq!(testutil::spl_level(), base);
        assert_eq!(*m.lock(), 1);
    }

    #[test]
    fn a_cold_guard_sleep_yields_and_returns_without_sleeping() {
        testutil::install();
        let base = testutil::spl_level();
        let m = Mutexed::new(base + 4, 0u8);
        let x = 0u8;
        let before = testutil::cold_yields();
        testutil::set_cold(true);
        let mut g = m.lock();
        // No timeout and no wakeup: only the early return ends this sleep.
        let slept = g.sleep(&raw const x, PWAIT, "testslp");
        testutil::set_cold(false);
        assert_eq!(slept, Ok(()));
        assert_eq!(testutil::cold_yields(), before + 1);
        // Held again, at the mutex's level, and the old level put back on the leave.
        assert!(m.is_locked() && m.owned());
        assert!(testutil::spl_level() >= base + 4);
        *g = 1;
        drop(g);
        assert_eq!(testutil::spl_level(), base);
        assert_eq!(*m.lock(), 1);
    }

    #[test]
    fn get_mut_and_into_inner_need_no_lock() {
        let mut m = Mutexed::new(IPL_NONE, 3u8);
        *m.get_mut() = 4;
        assert_eq!(m.into_inner(), 4);
    }

    /// A mutex long held by one CPU: the others spin 40 times, then park in its lot and are
    /// woken by the release (the owner word's waiter bit is seen set while they wait).
    #[test]
    fn contending_cpus_park_and_are_handed_the_mutex() {
        testutil::install();
        let m = Arc::new(Mutexed::new(IPL_NONE, 0u64));
        let g = m.lock();
        let waiters: Vec<_> = (0..3)
            .map(|_| {
                let m = Arc::clone(&m);
                thread::spawn(move || {
                    *m.lock() += 1;
                })
            })
            .collect();
        // Long enough for every waiter to give up spinning and park.
        let mut parked = false;
        for _ in 0..2000 {
            if m.owner.load(Ordering::Relaxed) & MTX_WAITERS != 0 {
                parked = true;
                break;
            }
            thread::sleep(Duration::from_millis(1));
        }
        assert!(parked, "no waiter parked");
        drop(g);
        for t in waiters {
            t.join().unwrap();
        }
        assert_eq!(*m.lock(), 3);
        // The last release cleared the waiter bit with the word.
        assert_eq!(m.owner.load(Ordering::Relaxed), 0);
    }

    /// `struct mutex`'s protocol: enter and leave track the owner and the saved level, a second
    /// CPU's `mtx_enter_try` fails while it is held, and four CPUs exclude each other through
    /// the spin and the lots.
    #[test]
    fn a_raw_mutex_excludes_and_restores_the_level() {
        testutil::install();
        static M: RawMutex = RawMutex::new(IPL_NONE);
        assert_eq!(M.wantipl(), IPL_MPFLOOR);
        let base = testutil::spl_level();
        let hold = M.enter();
        assert_eq!(M.owner(), mtx_curcpu());
        assert!(M.owned());
        assert!(testutil::spl_level() >= IPL_MPFLOOR);
        assert_eq!(M.oldipl(), base);
        assert!(thread::spawn(|| M.enter_try().is_none()).join().unwrap());
        drop(hold);
        assert_eq!(M.owner(), 0);
        assert_eq!(testutil::spl_level(), base);
        assert!(M.enter_try().is_some());
        assert_eq!(M.owner(), 0);

        static N: RawMutex = RawMutex::new(IPL_NONE);
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        static INSIDE: AtomicUsize = AtomicUsize::new(0);
        thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    for _ in 0..5000 {
                        let hold = N.enter();
                        assert_eq!(INSIDE.fetch_add(1, Ordering::Relaxed), 0);
                        COUNT.fetch_add(1, Ordering::Relaxed);
                        INSIDE.fetch_sub(1, Ordering::Relaxed);
                        drop(hold);
                    }
                });
            }
        });
        assert_eq!(COUNT.load(Ordering::Relaxed), 20000);
        assert_eq!(N.owner(), 0);
    }

    /// What was entered is left, whoever is in ddb when it is; what was not, because the kernel was past
    /// caring, leaves alone the mutex of the code it came on top of, and another CPU's.
    #[test]
    fn a_raw_hold_leaves_what_it_entered_and_nothing_else() {
        testutil::install();
        static M: RawMutex = RawMutex::new(IPL_NONE);
        let base = testutil::spl_level();
        // The debugger on top of the holder prints a line of its own.
        let outer = M.enter_in(false);
        drop(M.enter_in(true));
        assert_eq!(M.owner(), mtx_curcpu(), "still the outer one's");
        drop(outer);
        assert_eq!((M.owner(), testutil::spl_level()), (0, base));

        // Entered while another CPU was in ddb, left when a third one has the mutex.
        let nothing = M.enter_in(true);
        assert_eq!(M.owner(), 0);
        let hold = M.enter_in(false);
        drop(nothing);
        assert_eq!(M.owner(), mtx_curcpu());
        drop(hold);
        assert_eq!((M.owner(), testutil::spl_level()), (0, base));
    }

    /// The guard only when nobody holds the mutex, with no panic when it is this CPU that does, and the
    /// level as it was.
    #[test]
    fn a_mutex_taken_if_free_waits_for_nobody() {
        testutil::install();
        let base = testutil::spl_level();
        let m = Mutexed::new(5, 7);
        {
            let g = m.lock_if_free().unwrap();
            assert_eq!(*g, 7);
            assert!(m.owned());
            let at = testutil::spl_level();
            assert!(m.lock_if_free().is_none(), "this CPU's own");
            assert_eq!(testutil::spl_level(), at);
            assert!(thread::scope(|s| {
                s.spawn(|| m.lock_if_free().is_none()).join().unwrap()
            }));
        }
        assert_eq!(testutil::spl_level(), base);
        assert!(m.lock_if_free().is_some());
    }

    /// `__mtx_init` resets the owner and takes the level as given; `__MUTEX_IPL` raises a
    /// level below `IPL_MPFLOOR` to it.
    #[test]
    fn init_resets_a_raw_mutex() {
        let m = RawMutex::new(3);
        m.owner.store(42, Ordering::Relaxed);
        m.set_oldipl(5);
        m.init(mutex_ipl(5));
        assert_eq!(m.owner(), 0);
        assert_eq!(m.oldipl(), IPL_NONE);
        assert_eq!(m.wantipl(), mutex_ipl(5));
        assert_eq!(mutex_ipl(IPL_NONE), IPL_MPFLOOR);
        assert_eq!(mutex_ipl(IPL_MPFLOOR + 1), IPL_MPFLOOR + 1);
    }

    /// The debugger's mutex: owned by the CPU that entered it until it leaves; a second CPU
    /// waits for it.
    #[test]
    fn a_db_mutex_tracks_its_owner_and_excludes() {
        static M: DbMutex = DbMutex::new();
        M.enter();
        assert_eq!(M.owner(), mtx_curcpu());
        let other = thread::spawn(|| {
            M.enter();
            let me = mtx_curcpu();
            assert_eq!(M.owner(), me);
            M.leave();
        });
        thread::sleep(Duration::from_millis(5));
        assert_eq!(M.owner(), mtx_curcpu());
        M.leave();
        other.join().unwrap();
        assert_eq!(M.owner(), 0);
    }

    /// `db_mtx_leave` by a CPU that does not own the mutex, or of a mutex never entered, is
    /// `panic(9)` in every build: the interrupt state it would restore is not this CPU's
    /// (review finding 2).
    #[test]
    fn a_db_mutex_is_left_only_by_its_owner() {
        static M: DbMutex = DbMutex::new();
        assert!(
            std::panic::catch_unwind(|| M.leave()).is_err(),
            "never entered"
        );
        M.enter();
        let other = thread::spawn(|| std::panic::catch_unwind(|| M.leave()).is_err());
        assert!(other.join().unwrap(), "left by another CPU");
        assert_eq!(M.owner(), mtx_curcpu());
        M.leave();
        assert_eq!(M.owner(), 0);
    }
}
/* </TESTS> */

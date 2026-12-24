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
 * Copyright (c) 1997 Charles D. Cranor and Washington University.
 * Copyright (c) 1991, 1993, The Regents of the University of California.
 *
 * All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * The Mach Operating System project at Carnegie-Mellon University.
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
 *	@(#)vm_pageout.c        8.5 (Berkeley) 2/14/94
 * from: Id: uvm_pdaemon.c,v 1.1.2.32 1998/02/06 05:26:30 chs Exp
 *
 *
 * Copyright (c) 1987, 1990 Carnegie-Mellon University.
 * All rights reserved.
 *
 * Permission to use, copy, modify and distribute this software and
 * its documentation is hereby granted, provided that both the copyright
 * notice and this permission notice appear in all copies of the
 * software, derivative works or modified versions, and any portions
 * thereof, and that both notices appear in supporting documentation.
 *
 * CARNEGIE MELLON ALLOWS FREE USE OF THIS SOFTWARE IN ITS "AS IS"
 * CONDITION.  CARNEGIE MELLON DISCLAIMS ANY LIABILITY OF ANY KIND
 * FOR ANY DAMAGES WHATSOEVER RESULTING FROM THE USE OF THIS SOFTWARE.
 *
 * Carnegie Mellon requests users of this software to return to
 *
 *  Software Distribution Coordinator  or  Software.Distribution@CS.CMU.EDU
 *  School of Computer Science
 *  Carnegie Mellon University
 *  Pittsburgh PA 15213-3890
 *
 * any improvements or extensions that they make and grant Carnegie the
 * rights to redistribute these changes.
 */
/* </LICENSES> */

/* <CODE> */
//! The page daemon: `uvm/uvm_pdaemon.c`.
//!
//! Upstream: sys/uvm/uvm_pdaemon.c @ 3ce1f3f79392
//! LZ: sys/uvm/uvm_pdaemon.rs@3c62ede68802
//!
//! Status: `wip` (LZ's): all but the pageout of dirty pages, and what serves swap.
//!
//! ## Deviations
//! - [`uvm_wait`] does not sleep for ever: a second without one page freed anywhere, and
//!   without a round of the page daemon's, says that the daemon is waiting too, and the waiter
//!   takes clean buffers back itself ([`bufbackoff_last`]), below the buffer cache's low water
//!   mark if need be. So does the daemon after [`IDLE_ROUNDS`] rounds that gave nothing, and
//!   when that gives nothing either it pauses 125 ms, where the C goes round at once for as
//!   long as somebody waits. The C leaves both asleep: the waiter may hold the buffer, or the lock,
//!   that the daemon's write needs (row 1082 of docs/OPENBSD_BUGS.md). The daemon's own
//!   emergency does the same before it says "deadlock detected". A process killed while it
//!   waits here goes on waiting, as in the C: it has to be given its page to leave the kernel.
//! - [`uvm_wait`] returns at once while nothing can sleep (`cold`, or after a panic).
//! - The C's DIAGNOSTIC panic "cannot sleep for memory during boot" is not made.
//! - A dirty page the scan meets goes back to the active queue: there is no pageout yet.
//! - Anonymous memory is never taken: there is no swap device to write it to. The C finds that
//!   out page by page (`uvmexp.swpgonly`, `uvm_swapisfull`) and reactivates the page. Here such
//!   a page goes straight to the end of the active queue, from either queue and with the queues'
//!   lock alone, since its owner cannot be named from the page; in the active queue's scan it
//!   counts as one deactivated, as in the C, so that the scan stops where the C's stops.
//!   `uvmexp.pddeact`, `pdanscan` and `pdobscan` count what is looked at, as the C's do.
//! - No `aiodoned` thread (`uvm_aiodone_daemon`): it finishes swap's asynchronous writes, and
//!   there is no swap device. Nor `swapcluster` and its kin. `drmbackoff` has no driver here.
//!
//! ## Redesign
//! - The scan finds a page's owner through a typed link that only a vnode object's pages have
//!   (`VmPage::vnode_object`), where the C has `pg->uobject` and `pg->uanon`. The link is a
//!   hint until the object is locked: `uvmpd_trylockowner` asks the page again then.
//! - The C's iterators are fake pages on the daemon's stack that every walk of a queue has to
//!   pass over. The markers are two of the module's own, on their queue only during a scan
//!   (`PageQueues::walk_start`, `walk_next`, `walk_end`), and the daemon is the queues' only walker.
//! - The queues' lock is let go of every [`SCAN_BREATH`] pages, for the other CPU, which spins
//!   for it. The C holds it for the whole of a scan that finds nothing.

use core::sync::atomic::{AtomicI32, AtomicUsize, Ordering};

use hal::arch::current::param::PAGE_SHIFT;
use hal::sync::mutex::MutexedGuard;
use hal::sync::rwlock::WriteWitness;
use hal::sync::sleep::{INFSLP, PVM, cold, curproc_word, sched_pause, tsleep_nsec, wakeup};
use hal::vm::pmap;
use hal::vm::uvmexp::UVMEXP;
use sysdefs::base::errno::Errno;
use sysdefs::vm::mman::PROT_NONE;

use super::page::{
    Owner, PG_BUSY, PG_CLEAN, PQ_ANON, PageQueue, PageQueues, VmPage, pagedaemon_chan,
    uvm_lock_pageq, uvm_pageactivate, uvm_pagedeactivate, uvm_pagedequeue, uvm_pagefree,
    uvm_pagerequeue_active,
};
use super::pmemrange::{uvm_lock_fpageq, uvm_pmr_cache_drain};
use super::vnode::Uvn;
use crate::base::prf::printf;
use crate::fs::bio::{bufbackoff, bufbackoff_last, bufpages_deficit, bufpages_inact};

/// `MSEC_TO_NSEC(125)`: how long the page daemon pauses when it cannot get memory itself.
const DEADLOCK_NSEC: u64 = 125_000_000;

/// How long a thread waits for memory before it takes buffers back itself: far longer than a
/// round of the page daemon, which wakes every waiter at its end, so this passes only when the
/// daemon is waiting for something too (`## Deviations`).
const STUCK_NSEC: u64 = 1_000_000_000;

/// The least a round of the page daemon asks for.
const ROUND: i64 = 128;

/// How many rounds in a row that gave nothing say that none will: three walk the whole of the
/// active queue, and one more frees what they left on the inactive one.
const IDLE_ROUNDS: u32 = 4;

/// Where the page daemon pauses: a channel of its own, which no waiter wakes.
static PAUSE: u8 = 0;

/// `uvm_wait_counter`: the threads asleep in [`uvm_wait`].
static WAIT_COUNTER: AtomicI32 = AtomicI32::new(0);

/// `uvm.pagedaemon_proc`, as a thread word (0: not started).
static PAGEDAEMON: AtomicUsize = AtomicUsize::new(0);

/// `uvm.pagedaemon_proc` as a thread word, 0 before the daemon runs.
pub(super) fn pagedaemon_word() -> usize {
    PAGEDAEMON.load(Ordering::Relaxed)
}

/// `curproc == uvm.pagedaemon_proc`.
pub(super) fn curproc_is_pagedaemon() -> bool {
    let me = curproc_word();
    me != 0 && me == pagedaemon_word()
}

/// `uvm_wait`: wait (sleep) for the page daemon to free some pages.
///
/// => should be called with all locks released
/// => should _not_ be called by the page daemon (to avoid deadlock)
pub fn uvm_wait(wmsg: &'static str) {
    // Nothing sleeps yet (or any more): the C's sleep returns at once.
    if cold() {
        return;
    }

    // check for page daemon going to sleep (waiting for itself)
    let daemon = curproc_is_pagedaemon();
    if daemon {
        printf(format_args!("uvm_wait emergency bufbackoff\n"));
        if bufbackoff(4) >= 4 || bufbackoff_last() > 0 {
            return;
        }
        // now we have a problem: the pagedaemon wants to go to sleep until it frees more
        // memory. but how can it free more memory if it is asleep? that is a deadlock. we put
        // a timeout on the sleep, thus causing the pagedaemon to only pause (rather than sleep
        // forever).
        //
        // note that this will only help us if we get lucky and some other process on the
        // system breaks the deadlock by exiting or freeing memory (thus allowing the
        // pagedaemon to continue).
        printf(format_args!("pagedaemon: deadlock detected!\n"));
    }
    let timo = if daemon { DEADLOCK_NSEC } else { STUCK_NSEC };

    let mut fs = uvm_lock_fpageq();
    WAIT_COUNTER.fetch_add(1, Ordering::Relaxed);
    wakeup(pagedaemon_chan()); // wake the daemon!
    let woken = fs.sleep_nsec(&raw const UVMEXP.free, PVM, wmsg, timo);
    drop(fs);
    WAIT_COUNTER.fetch_sub(1, Ordering::Relaxed);

    if woken.is_err() && !daemon {
        let _ = last_resort();
    }
}

/// Whether the page daemon would be asked for pages now (the allocator's own level).
fn is_short() -> bool {
    UVMEXP.free.load(Ordering::Relaxed) <= UVMEXP.freemin.load(Ordering::Relaxed)
}

/// Clean buffers below the cache's low water mark, for when nothing else gives memory; the
/// pages freed.
fn last_resort() -> i64 {
    if is_short() { bufbackoff_last() } else { 0 }
}

/// Creates the page daemon's thread, `pagedaemon` (`main`, `kern/init_main.c`).
pub fn start() -> Result<(), Errno> {
    crate::proc::thread::create(b"pagedaemon", crate::proc::thread::Start::PageDaemon)
}

/// `uvm_pageout`: the main loop for the pagedaemon, with the kernel lock held but asleep.
///
/// Sleeping pmemrange allocations may have multi-page alignment requirements which can't be
/// satisfied by the simplistic freeing of pages. Our free list could be large enough that we
/// don't need to free more, but too fragmented to satisfy a pending allocation. So we overshoot
/// creation of inactive and free pages each time through the loop, which will eventually create
/// some defragmentation and satisfy the complex requirement.
pub(crate) fn uvm_pageout() -> ! {
    // ensure correct priority and set paging parameters... (a thread starts at spl0)
    PAGEDAEMON.store(curproc_word(), Ordering::Relaxed);
    uvmpd_tune();

    let mut idle = 0;
    loop {
        idle = pageout_turn(idle);
        sched_pause();
    }
}

/// One turn of [`uvm_pageout`]'s loop: asleep until a page is needed, if nobody waits for one,
/// then a round. `idle` rounds in a row before it gave nothing; how many do now.
fn pageout_turn(mut idle: u32) -> u32 {
    let mut fs = uvm_lock_fpageq();
    if WAIT_COUNTER.load(Ordering::Relaxed) == 0 {
        let _ = fs.sleep_nsec(pagedaemon_chan(), PVM, "pgdaemon", INFSLP);
        UVMEXP.pdwoke.fetch_add(1, Ordering::Relaxed);
        idle = 0;
    }
    drop(fs);

    if pageout_round() > 0 {
        return 0;
    }
    idle += 1;
    if idle >= IDLE_ROUNDS && last_resort() == 0 {
        // Whoever waits is waiting for a thread to end or to let go of something, not for
        // another round at once.
        let _ = tsleep_nsec(&raw const PAUSE, PVM, "pgdaemon", DEADLOCK_NSEC);
    }
    idle
}

/// One round of the page daemon ([`uvm_pageout`]'s loop, the C's); the pages it got back.
fn pageout_round() -> i64 {
    // How many pages do we need to free during this round?
    let fs = uvm_lock_fpageq();
    let mut shortage = i64::from(UVMEXP.freetarg.load(Ordering::Relaxed))
        - i64::from(UVMEXP.free.load(Ordering::Relaxed))
        + bufpages_deficit();
    drop(fs);

    // now lock page queues and recompute inactive count
    let q = uvm_lock_pageq();
    let count = |c: &AtomicI32| i64::from(c.load(Ordering::Relaxed));
    let inactarg =
        ((count(&UVMEXP.active) + count(&UVMEXP.inactive)) / 3).max(count(&UVMEXP.freetarg) + 1);
    UVMEXP.inactarg.store(inactarg as i32, Ordering::Relaxed);
    let inactive_shortage = inactarg - count(&UVMEXP.inactive) - bufpages_inact();
    drop(q);

    // Reclaim pages from the buffer cache if possible.
    let size = ROUND + shortage.max(0);
    let mut got = bufbackoff(size * 2) as i64;
    shortage -= got;
    if shortage > 0 {
        let drained = i64::from(uvm_pmr_cache_drain());
        shortage -= drained;
        got += drained;
    }

    let (q, freed) = uvmpd_scan(uvm_lock_pageq(), shortage.max(size), inactive_shortage);
    got += freed;

    // if there's any free memory to be had, wake up any waiters. (No pageout is ever under way
    // here: `uvmexp.paging` counts swap's.)
    let fs = uvm_lock_fpageq();
    wakeup(&raw const UVMEXP.free);
    drop(fs);
    drop(q);
    got
}

/// The locked page queues.
type Queues = MutexedGuard<'static, PageQueues>;

/// Every how many pages of a scan the queues' lock is let go of for a moment.
const SCAN_BREATH: u32 = 128;

/// `uvmpd_iterator`: the next page of the walk of `which`, counted in `steps`.
fn uvmpd_iterator(
    mut q: Queues,
    which: PageQueue,
    steps: &mut u32,
) -> (Queues, Option<&'static VmPage>) {
    *steps += 1;
    if steps.is_multiple_of(SCAN_BREATH) {
        drop(q);
        sched_pause();
        q = uvm_lock_pageq();
    }
    let next = q.walk_next(which);
    (q, next)
}

/// `uvmpd_trylockowner`: trylock the page's owner, a vnode object; what it is with its lock.
///
/// The page's word for its owner was read without that lock: the page is still the object's
/// if it says so now, and stays so while the lock is held.
fn uvmpd_trylockowner(uvn: &'static Uvn, pg: &VmPage) -> Option<WriteWitness<'static>> {
    let w = uvn.object().lock().try_write()?;
    pg.owned_by_object(uvn.object()).then_some(w)
}

/// `pmap_is_referenced(pg)`; a host test says which page is.
fn is_referenced(pg: &VmPage) -> bool {
    #[cfg(test)]
    if testpd::REFERENCED.get() == Some(pg.index()) {
        return true;
    }
    pmap::is_referenced(&pg.mdpage)
}

/// `pmap_is_modified(pg)`; a host test says which page is.
fn is_modified(pg: &VmPage) -> bool {
    #[cfg(test)]
    if testpd::MODIFIED.get() == Some(pg.index()) {
        return true;
    }
    pmap::is_modified(&pg.mdpage)
}

/// `uvmpd_scan_inactive`: scan the inactive queue for pages to free. We work on meeting our
/// free target by converting inactive pages into free pages; how many were.
fn uvmpd_scan_inactive(mut q: Queues, shortage: i64) -> (Queues, i64) {
    let mut freed = 0;
    let mut steps = 0;
    let mut next = q.walk_start(PageQueue::Inactive);
    if next.is_none() {
        return (q, 0);
    }
    while let Some(pg) = next {
        // see if we've met our target
        if freed >= shortage {
            break;
        }
        // we are below target and have a new page to consider.
        UVMEXP.pdscans.fetch_add(1, Ordering::Relaxed);
        (q, freed) = scan_page(q, pg, freed);
        (q, next) = uvmpd_iterator(q, PageQueue::Inactive, &mut steps);
    }
    q.walk_end(PageQueue::Inactive);
    (q, freed)
}

/// [`uvmpd_scan_inactive`]'s work on one page of the queue; `freed` and what it adds to it.
fn scan_page(mut q: Queues, pg: &'static VmPage, freed: i64) -> (Queues, i64) {
    let Some(uvn) = pg.vnode_object() else {
        // An anon's page, or shared memory's: with no swap device there is nowhere to write
        // it, and it goes back to the active queue (`## Deviations`).
        let count = if pg.flags() & PQ_ANON != 0 {
            &UVMEXP.pdanscan
        } else {
            &UVMEXP.pdobscan
        };
        count.fetch_add(1, Ordering::Relaxed);
        uvm_pagerequeue_active(&mut q, pg);
        return (q, freed);
    };
    // first we attempt to lock the object that this page belongs to. if our attempt fails we
    // skip on to the next page (no harm done). it is important to "try" locking the object as
    // we are locking in the wrong order (pageq -> object) and we don't want to deadlock.
    let Some(w) = uvmpd_trylockowner(uvn, pg) else {
        return (q, freed);
    };
    let owner = Owner::Object(uvn.object());

    // move referenced pages back to active queue and skip to next page. so with one whose
    // frame a transfer uses.
    let referenced = is_referenced(pg);
    if referenced || pg.is_held() {
        drop(q);
        uvm_pageactivate(pg, owner);
        drop(w);
        if referenced {
            UVMEXP.pdreact.fetch_add(1, Ordering::Relaxed);
        }
        return (uvm_lock_pageq(), freed);
    }

    if pg.flags() & PG_BUSY != 0 {
        UVMEXP.pdbusy.fetch_add(1, Ordering::Relaxed);
        return (q, freed);
    }
    UVMEXP.pdobscan.fetch_add(1, Ordering::Relaxed);

    // the page is not busy. if the page is clean we can free it now and continue.
    if pg.flags() & PG_CLEAN != 0 {
        // zap all mappings with pmap_page_protect... and only then believe it is clean.
        pmap::page_protect(&pg.mdpage, PROT_NONE);
        if is_modified(pg) {
            pg.clear_bits(PG_CLEAN);
        } else {
            // dequeue first to prevent lock recursion
            uvm_pagedequeue(&mut q, pg, owner);
            uvm_pagefree(pg, owner);
            drop(w);
            return (q, freed + 1);
        }
    }

    // this page is dirty, and there is no pageout yet: back to the active queue.
    drop(q);
    uvm_pageactivate(pg, owner);
    drop(w);
    (uvm_lock_pageq(), freed)
}

/// `uvmpd_scan`: scan the page queues and attempt to meet our targets; the pages freed.
fn uvmpd_scan(q: Queues, shortage: i64, inactive_shortage: i64) -> (Queues, i64) {
    UVMEXP.pdrevs.fetch_add(1, Ordering::Relaxed); // counter

    // now we want to work on meeting our targets. first we work on our free target by
    // converting inactive pages into free pages. then we work on meeting our inactive target by
    // converting active pages to inactive ones.
    let (mut q, freed) = uvmpd_scan_inactive(q, shortage);
    UVMEXP.pdfreed.fetch_add(freed as i32, Ordering::Relaxed);

    let mut left = inactive_shortage;
    let mut steps = 0;
    let mut next = q.walk_start(PageQueue::Active);
    if next.is_none() {
        return (q, freed);
    }
    while let Some(pg) = next {
        if left <= 0 {
            break;
        }
        (q, left) = deactivate_page(q, pg, left);
        (q, next) = uvmpd_iterator(q, PageQueue::Active, &mut steps);
    }
    q.walk_end(PageQueue::Active);
    (q, freed)
}

/// [`uvmpd_scan`]'s work on one page of the active queue; what is left of the shortage of
/// inactive pages.
fn deactivate_page(mut q: Queues, pg: &'static VmPage, left: i64) -> (Queues, i64) {
    if pg.flags() & PG_BUSY != 0 {
        return (q, left);
    }
    let Some(uvn) = pg.vnode_object() else {
        // The C deactivates it, and the next scan puts it back at the active queue's end: it
        // goes there now, for the same count (`## Deviations`).
        uvm_pagerequeue_active(&mut q, pg);
        return (q, left - 1);
    };
    // lock the page's owner; skip this page if it's busy.
    let Some(w) = uvmpd_trylockowner(uvn, pg) else {
        return (q, left);
    };
    if pg.flags() & PG_BUSY != 0 {
        return (q, left);
    }
    drop(q);
    uvm_pagedeactivate(pg, Owner::Object(uvn.object()));
    drop(w);
    UVMEXP.pddeact.fetch_add(1, Ordering::Relaxed);
    (uvm_lock_pageq(), left - 1)
}

/// `uvmpd_tune`: tune paging parameters.
fn uvmpd_tune() {
    let npages = UVMEXP.npages.load(Ordering::Relaxed);
    let reserve_kernel = UVMEXP.reserve_kernel.load(Ordering::Relaxed);
    let (freemin, freetarg, wiredmax) = tune(npages, reserve_kernel);
    UVMEXP.freemin.store(freemin, Ordering::Relaxed);
    UVMEXP.freetarg.store(freetarg, Ordering::Relaxed);
    UVMEXP.wiredmax.store(wiredmax, Ordering::Relaxed);
}

/// `uvmpd_tune`'s arithmetic: `freemin`, `freetarg` and `wiredmax` for `npages` pages and
/// `reserve_kernel` reserved ones.
fn tune(npages: i32, reserve_kernel: i32) -> (i32, i32, i32) {
    let mut val = npages / 30;

    // XXX: what are these values good for?
    val = val.max((16 * 1024) >> PAGE_SHIFT);

    // Make sure there's always a user page free.
    if val < reserve_kernel + 1 {
        val = reserve_kernel + 1;
    }
    let freemin = val;

    // Calculate free target.
    let mut val = (freemin * 4) / 3;
    if val <= freemin {
        val = freemin + 1;
    }
    let freetarg = val;

    (freemin, freetarg, npages / 3)
}

/// Forgets the page daemon and who waited for it: called by the page system's reset
/// (`uvm_page_test_reset`), whose memory they were about. Host tests only.
#[cfg(any(test, feature = "doubles"))]
pub(super) fn pdaemon_test_reset() {
    PAGEDAEMON.store(0, Ordering::Relaxed);
    WAIT_COUNTER.store(0, Ordering::Relaxed);
}

/// What the host tests of the waits need of the daemon.
#[cfg(test)]
pub(crate) mod testpd {
    use super::super::page::Pglist;
    use super::super::pmemrange::uvm_pmr_getpages;
    use super::super::types::{UVM_PLA_NOWAIT, UVM_PLA_USERESERVE};
    use super::*;
    use std::time::{Duration, Instant};

    std::thread_local! {
        /// The page that this thread's scans find referenced, and the one they find modified (by
        /// index): the host's pmap knows of neither.
        pub(crate) static REFERENCED: core::cell::Cell<Option<usize>> =
            const { core::cell::Cell::new(None) };
        pub(crate) static MODIFIED: core::cell::Cell<Option<usize>> =
            const { core::cell::Cell::new(None) };
    }

    /// Makes this thread the page daemon, or nobody.
    pub(crate) fn be_the_daemon(on: bool) {
        let me = if on { curproc_word() } else { 0 };
        PAGEDAEMON.store(me, Ordering::Relaxed);
    }

    /// Every free page but the page daemon's reserve and the one more it takes for others not to
    /// be given any: nobody but the daemon gets a page until they are freed
    /// (`uvm_pmr_freepageq`).
    pub(crate) fn take_all_memory() -> Pglist {
        let left = UVMEXP.reserve_pagedaemon.load(Ordering::Relaxed) + 1;
        let count = (UVMEXP.free.load(Ordering::Relaxed) - left) as usize;
        let list = Pglist::new();
        let flags = UVM_PLA_NOWAIT | UVM_PLA_USERESERVE;
        let r = uvm_pmr_getpages(count, 0, 0, 1, 0, count as i32, flags, &list);
        assert_eq!(r, Ok(()));
        list
    }

    /// Returns once a thread is asleep in [`uvm_wait`]; the test fails after ten seconds.
    pub(crate) fn somebody_waits() {
        let end = Instant::now() + Duration::from_secs(10);
        while WAIT_COUNTER.load(Ordering::Relaxed) == 0 {
            assert!(Instant::now() < end, "nobody waits for memory");
            std::thread::sleep(Duration::from_millis(1));
        }
        // It counts itself with this lock held, which it lets go of asleep.
        drop(uvm_lock_fpageq());
    }

    /// `f` while another thread sleeps as the page daemon does; what it does once woken is
    /// `work`. Whether it was woken within ten seconds comes back too.
    pub(crate) fn with_a_daemon<R>(work: impl FnOnce() + Send, f: impl FnOnce() -> R) -> (R, bool) {
        let (up, is_up) = std::sync::mpsc::channel();
        std::thread::scope(|s| {
            let daemon = s.spawn(move || {
                let mut fs = uvm_lock_fpageq();
                let _ = up.send(());
                let woken = fs
                    .sleep_nsec(pagedaemon_chan(), PVM, "pgdaemon", 10_000_000_000)
                    .is_ok();
                drop(fs);
                work();
                woken
            });
            let _ = is_up.recv();
            drop(uvm_lock_fpageq()); // it is asleep
            let r = f();
            (r, daemon.join().unwrap_or(false))
        })
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The rounds are driven one by one from the test's thread; the loop around them never ends.

    use std::sync::MutexGuard;
    use std::time::{Duration, Instant};

    use std::vec::Vec;

    use hal::arch::current::param::PAGE_SIZE;
    use hal::sync::rwlock::SharedRwlock;
    use sysdefs::base::types::Vsize;
    use sysdefs::vm::mman::{PROT_READ, PROT_WRITE};

    use super::super::anon::{uvm_analloc, uvm_anon_init};
    use super::super::aobj::{uao_create, uao_init};
    use super::super::object::ObjRef;
    use super::super::page::{PG_FAKE, PQ_ACTIVE, PQ_INACTIVE, PQ_ITER, Pglist, uvm_pagealloc};
    use super::super::pager::{PageSlot, VM_PAGER_OK};
    use super::super::pmemrange::uvm_pmr_freepageq;
    use super::super::types::Voff;
    use super::super::vnode::{uvm_vnp_terminate, uvn_attach, uvn_init};
    use super::testpd::take_all_memory;
    use super::*;
    use crate::fs::bio::{BCSTATS, brelse, getblk};
    use crate::testutil::{BufTestVnode, MemVnode, bufcache_install, mem_vnode};

    fn free() -> i32 {
        UVMEXP.free.load(Ordering::Relaxed)
    }

    /// A buffer cache at its low water mark with 64 clean pages in it, and the memory's reserves
    /// and levels.
    fn cache() -> MutexGuard<'static, ()> {
        let g = bufcache_install(32 << 20, 2048);
        uvmpd_tune();
        let tv = BufTestVnode::new(2048);
        for i in 0..64 {
            brelse(getblk(&tv.bufs, i * 8, PAGE_SIZE as i32, 0, INFSLP).expect("a buffer"));
        }
        let _ = bufbackoff(1 << 20);
        assert_eq!(cached(), 64);
        g
    }

    fn cached() -> i64 {
        BCSTATS.numbufpages.load(Ordering::Relaxed)
    }

    /// Rounds that give nothing are counted, and after [`IDLE_ROUNDS`] of them the clean buffers
    /// below the cache's low water mark go, if pages are short; else the daemon pauses.
    #[test]
    fn rounds_that_give_nothing_end_in_the_last_buffers_or_a_pause() {
        let _g = cache();
        WAIT_COUNTER.store(1, Ordering::Relaxed); // it does not sleep before a round
        while pageout_round() > 0 {}

        // There is memory: nothing is taken from the cache, and the daemon does not go round at once.
        assert_eq!(pageout_turn(0), 1);
        let t = Instant::now();
        assert_eq!(pageout_turn(IDLE_ROUNDS - 1), IDLE_ROUNDS);
        assert!(t.elapsed() >= Duration::from_nanos(DEADLOCK_NSEC));
        assert_eq!(cached(), 64);

        let taken = take_all_memory();
        let left = free();
        for idle in 0..IDLE_ROUNDS - 1 {
            assert_eq!(pageout_turn(idle), idle + 1);
            assert_eq!((free(), cached()), (left, 64));
        }
        assert_eq!(pageout_turn(IDLE_ROUNDS - 1), IDLE_ROUNDS);
        assert!(free() > left, "no buffer was given back");
        assert_eq!(i64::from(free() - left), 64 - cached());
        uvm_pmr_freepageq(&taken);
    }

    /// The daemon wakes for one page's want, and wakes whoever waits when its round ends.
    #[test]
    fn a_round_wakes_whoever_waits() {
        let _g = cache();
        let ((), woken) = testpd::with_a_daemon(
            || {
                testpd::somebody_waits();
                let _ = pageout_round();
            },
            || {
                let t = Instant::now();
                uvm_wait("test");
                assert!(t.elapsed() < Duration::from_nanos(STUCK_NSEC));
            },
        );
        assert!(woken);
        assert_eq!(WAIT_COUNTER.load(Ordering::Relaxed), 0);
        assert_eq!(cached(), 64);
    }

    /// Row 1082: with the page daemon waiting too, whoever waits for memory takes clean buffers
    /// back itself after a second, and the daemon does before it says that all is lost.
    #[test]
    fn a_waiter_and_the_daemon_help_themselves_when_nobody_else_can() {
        let _g = cache();
        let taken = take_all_memory();
        let left = free();
        let t = Instant::now();
        uvm_wait("test"); // no daemon answers
        assert!(t.elapsed() >= Duration::from_nanos(STUCK_NSEC));
        assert!(free() > left);

        testpd::be_the_daemon(true);
        while cached() > 0 {
            let (was, t) = (free(), Instant::now());
            uvm_wait("test");
            assert!(free() > was);
            assert!(t.elapsed() < Duration::from_nanos(DEADLOCK_NSEC));
        }
        let t = Instant::now();
        uvm_wait("test"); // a deadlock: it pauses, and goes on
        assert!(t.elapsed() >= Duration::from_nanos(DEADLOCK_NSEC));
        testpd::be_the_daemon(false);
        uvm_pmr_freepageq(&taken);
    }

    /// [`cache`]'s memory and the pagers; the kernel lock is held.
    fn scans() -> MutexGuard<'static, ()> {
        let g = cache();
        crate::testutil::init_shared_once();
        let _ = uvn_init();
        let _ = uao_init();
        let _ = uvm_anon_init(hal::cpu::intr::IPL_NONE);
        hal::vm::pmap::init();
        g
    }

    /// `f` while another thread has the lock of `obj`.
    fn while_locked<R>(obj: &ObjRef, f: impl FnOnce() -> R) -> R {
        let uvn = obj.uvn().expect("a vnode object");
        let (locked, is_locked) = std::sync::mpsc::channel();
        let (end, ends) = std::sync::mpsc::channel::<()>();
        std::thread::scope(|s| {
            s.spawn(move || {
                let _w = uvn.object().lock().write();
                let _ = locked.send(());
                let _ = ends.recv();
            });
            is_locked.recv().expect("locked");
            let r = f();
            drop(end);
            r
        })
    }

    fn active() -> i32 {
        UVMEXP.active.load(Ordering::Relaxed)
    }

    fn inactive() -> i32 {
        UVMEXP.inactive.load(Ordering::Relaxed)
    }

    fn on(pg: &VmPage) -> u32 {
        pg.flags() & (PQ_ACTIVE | PQ_INACTIVE)
    }

    /// A mapped file of `n` pages, all of them resident, clean and on the active queue in the order
    /// of their offsets.
    fn file(n: usize) -> (&'static MemVnode, ObjRef, Vec<&'static VmPage>) {
        let vp = mem_vnode((0..n * PAGE_SIZE).map(|i| (i % 251) as u8).collect());
        let obj = uvn_attach(vp, PROT_READ | PROT_WRITE).expect("attached");
        let pages = (0..n).map(|i| page_of(&obj, i)).collect();
        (vp, obj, pages)
    }

    /// The last reference of the mapping, and the vnode's: the object keeps no page, which the
    /// next test's memory would not know.
    fn gone(vp: &'static MemVnode, obj: &ObjRef) {
        obj.detach();
        uvm_vnp_terminate(vp);
        assert_eq!(obj.npages(), 0);
    }

    /// Page `i` of `obj`, read in or made, clean, not busy and active.
    fn page_of(obj: &ObjRef, i: usize) -> &'static VmPage {
        let mut pps = [PageSlot::Empty; 1];
        let w = obj.lock().write();
        let off = (i * PAGE_SIZE) as Voff;
        let r = obj.get_sync(w, off, &mut pps, &mut 1, 0, PROT_READ, 0, 0);
        assert_eq!(r, VM_PAGER_OK);
        let pg = pps[0].page().expect("a page");
        let _w = obj.lock().write();
        pg.clear_bits(PG_BUSY);
        uvm_pageactivate(pg, owner_of(obj));
        pg
    }

    fn owner_of(obj: &ObjRef) -> Owner<'_> {
        Owner::Object(&**obj)
    }

    /// The pages go to the end of the inactive queue, in order.
    fn deactivate(obj: &ObjRef, pages: &[&'static VmPage]) {
        let _w = obj.lock().write();
        for pg in pages {
            uvm_pagedeactivate(pg, owner_of(obj));
        }
    }

    /// A scan; the pages freed. No marker stays behind.
    fn scan(shortage: i64, inactive_shortage: i64) -> i64 {
        let (mut q, freed) = uvmpd_scan(uvm_lock_pageq(), shortage, inactive_shortage);
        let mut next = q.first_active();
        while let Some(pg) = next {
            assert_eq!(pg.flags() & PQ_ITER, 0);
            next = Pglist::next(pg);
        }
        for which in [PageQueue::Active, PageQueue::Inactive] {
            // A second walk starts: the marker is on neither queue.
            if q.walk_start(which).is_some() {
                q.walk_end(which);
            }
        }
        freed
    }

    #[test]
    fn a_scan_frees_as_many_clean_pages_as_are_short_oldest_first() {
        let _g = scans();
        let (vp, obj, pages) = file(5);
        deactivate(&obj, &pages);
        let was = UVMEXP.pdfreed.load(Ordering::Relaxed);

        let unmapped = hal::arch::current::pages_unmapped(|| assert_eq!(scan(3, 0), 3));
        assert_eq!((inactive(), obj.npages()), (2, 2));
        for pg in &pages[..3] {
            let md = core::ptr::from_ref(&pg.mdpage).addr();
            assert!(unmapped.contains(&md), "a freed page may be mapped");
        }
        for (i, pg) in pages.iter().enumerate() {
            assert_eq!(pg.has_owner(), i >= 3, "page {i}");
            assert_eq!(pg.vnode_object().is_some(), i >= 3, "page {i}");
        }
        assert_eq!(UVMEXP.pdfreed.load(Ordering::Relaxed) - was, 3);
        // The others when there is reason to; and the file is read again.
        assert_eq!(scan(100, 0), 2);
        assert_eq!((inactive(), obj.npages()), (0, 0));
        let _ = page_of(&obj, 4);
        gone(vp, &obj);
    }

    /// A page used since it was deactivated goes back to the active queue, and so does one whose
    /// frame a device uses; one that is busy, or whose file is locked, stays where it is.
    #[test]
    fn a_scan_passes_the_pages_in_use() {
        let _g = scans();
        let (vp, obj, pages) = file(5);
        let (their, other, theirs) = file(1);
        deactivate(&obj, &pages);
        deactivate(&other, &theirs);
        testpd::REFERENCED.set(Some(pages[0].index()));
        pages[1].set_bits(PG_BUSY);
        pages[2].pin(false);

        assert_eq!(while_locked(&other, || scan(100, 0)), 2);
        assert_eq!(on(pages[0]), PQ_ACTIVE);
        assert_eq!(on(pages[1]), PQ_INACTIVE);
        assert_eq!(on(pages[2]), PQ_ACTIVE);
        assert!(!pages[3].has_owner() && !pages[4].has_owner());
        assert_eq!(on(theirs[0]), PQ_INACTIVE);
        assert!(theirs[0].has_owner());

        testpd::REFERENCED.set(None);
        pages[1].clear_bits(PG_BUSY);
        assert_eq!(scan(100, 0), 2);
        crate::vm::page::uvm_page_unpin(pages[2]);
        gone(vp, &obj);
        gone(their, &other);
    }

    /// The pmap has the last word on a page that its flags call clean: it is not thrown away.
    #[test]
    fn a_page_modified_behind_its_flags_is_not_freed() {
        let _g = scans();
        let (vp, obj, pages) = file(1);
        deactivate(&obj, &pages);
        testpd::MODIFIED.set(Some(pages[0].index()));
        assert_eq!(scan(100, 0), 0);
        testpd::MODIFIED.set(None);
        assert!(pages[0].has_owner());
        assert_eq!(pages[0].flags() & PG_CLEAN, 0);
        gone(vp, &obj);
    }

    /// With no swap an anon's page and shared memory's are never freed: they go to the end of
    /// the active queue, the clean one too, and whoever has their lock is not waited for.
    #[test]
    fn a_scan_never_takes_anonymous_memory() {
        let _g = scans();
        let lock = SharedRwlock::new("anon").expect("a lock");
        let anon = uvm_analloc(&lock).expect("an anon");
        let shm = uao_create(Vsize::new(PAGE_SIZE), 0).expect("shared memory");
        let spg = page_of(&shm, 0);
        let w = lock.write();
        let apg = uvm_pagealloc(Owner::Anon(&*anon), 0, 0).expect("a page");
        apg.clear_bits(PG_BUSY | PG_FAKE);
        uvm_pagedeactivate(apg, Owner::Anon(&*anon));
        deactivate(&shm, &[spg]);
        assert!(apg.vnode_object().is_none() && spg.vnode_object().is_none());
        assert_eq!((active(), inactive()), (0, 2));

        assert_eq!(scan(100, 0), 0);
        assert_eq!((active(), inactive()), (2, 0));
        assert_eq!((on(apg), on(spg)), (PQ_ACTIVE, PQ_ACTIVE));
        assert!(apg.has_owner() && spg.has_owner());

        // Nor are they deactivated: each counts as one that was, and the queue goes round.
        let first = uvm_lock_pageq().first_active().expect("a page").index();
        assert_eq!(scan(100, 1), 0);
        assert_eq!((active(), inactive()), (2, 0));
        let now = uvm_lock_pageq().first_active().expect("a page").index();
        assert_ne!(first, now);

        anon.set_refs(0);
        crate::vm::anon::uvm_anfree(&anon);
        drop(w);
        shm.detach();
    }

    /// A page that was freed and given to another object between the scan's look at its link and
    /// the lock is not that object's any more, and is left alone.
    #[test]
    fn the_owner_is_asked_again_with_its_lock() {
        let _g = scans();
        let (va, a, _) = file(1);
        let (vb, b, theirs) = file(1);
        let of = |o: &ObjRef| o.uvn().expect("a vnode object");
        assert!(uvmpd_trylockowner(of(&a), theirs[0]).is_none());
        assert_eq!(of(&a).object().lock().status(), 0, "the lock is given back");
        assert!(uvmpd_trylockowner(of(&b), theirs[0]).is_some());
        gone(va, &a);
        gone(vb, &b);
    }

    /// The active queue gives as many pages as the inactive one is short of, from its head, the
    /// busy ones and those of a locked file passed over.
    #[test]
    fn the_active_queue_fills_the_inactive_one() {
        let _g = scans();
        let (their, other, theirs) = file(1);
        let (vp, obj, pages) = file(6);
        pages[1].set_bits(PG_BUSY);
        assert_eq!((active(), inactive()), (7, 0));

        assert_eq!(while_locked(&other, || scan(0, 3)), 0);
        assert_eq!((active(), inactive()), (4, 3));
        let went: Vec<u32> = pages.iter().map(|p| on(p)).collect();
        let (a, i) = (PQ_ACTIVE, PQ_INACTIVE);
        assert_eq!(went, [i, a, i, i, a, a]);
        assert_eq!(on(theirs[0]), PQ_ACTIVE);

        pages[1].clear_bits(PG_BUSY);
        gone(vp, &obj);
        gone(their, &other);
    }

    /// A long scan lets go of the queues' lock on its way and loses no page by it.
    #[test]
    fn a_long_scan_keeps_its_place() {
        let _g = scans();
        let n = 2 * SCAN_BREATH as usize + 7;
        let (vp, obj, pages) = file(n);
        assert_eq!(scan(0, n as i64), 0);
        assert_eq!((active(), inactive()), (0, n as i32));
        assert_eq!(scan(i64::MAX, 0), n as i64);
        assert!(pages.iter().all(|p| !p.has_owner()));
        gone(vp, &obj);
    }

    /// The whole of it: no page left but those of a file nobody looks at any more, a thread
    /// that needs one, and the daemon's turns until it has it.
    #[test]
    fn a_get_is_served_with_another_file_s_pages() {
        let _g = scans();
        let (was, old, pages) = file(64);
        let new = mem_vnode(std::vec![7; PAGE_SIZE]);
        let obj = uvn_attach(new, PROT_READ).expect("attached");
        let taken = take_all_memory();
        while bufbackoff_last() > 0 {} // the cache has none to give
        let more = take_all_memory();

        let done = std::sync::atomic::AtomicBool::new(false);
        let (pg, woken) = testpd::with_a_daemon(
            || {
                let mut idle = 0;
                while !done.load(Ordering::Relaxed) {
                    testpd::be_the_daemon(true);
                    let _ = hal::sync::klock::kernel_lock();
                    idle = if pageout_round() > 0 { 0 } else { idle + 1 };
                    hal::sync::klock::kernel_unlock();
                    assert!(idle < 50, "the rounds free nothing");
                    std::thread::sleep(Duration::from_millis(1));
                }
            },
            || {
                let pg = page_of(&obj, 0);
                done.store(true, Ordering::Relaxed);
                pg
            },
        );
        testpd::be_the_daemon(false);
        assert!(woken && pg.owned_by_object(obj.uvn().expect("a vnode object").object()));
        assert!(old.npages() < 64);
        assert!(pages.iter().any(|p| !p.has_owner()));
        uvm_pmr_freepageq(&taken);
        uvm_pmr_freepageq(&more);
        gone(was, &old);
        gone(new, &obj);
    }

    #[test]
    fn the_tuning_is_the_cs() {
        // 1 GiB of 4 KiB pages.
        assert_eq!(tune(262_144, 100), (8738, 11650, 87381));
        // A small machine: the 16 KiB floor, then the reserve.
        assert_eq!(tune(30, 0), (4, 5, 10));
        assert_eq!(tune(30, 10), (11, 14, 10));
        // freetarg is always above freemin.
        assert_eq!(tune(0, 1), (4, 5, 0));
    }
}
/* </TESTS> */

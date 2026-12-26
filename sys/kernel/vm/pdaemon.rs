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
//! Status: `wip` (LZ's): all but what serves swap.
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
//! - The limits are there before the first process runs: [`start`] tunes them, and then makes
//!   the thread, which does so again first of all as the C's. In the C the thread alone does,
//!   and nobody waits for it before init(8) goes to userland, so until it has run once nothing
//!   may be wired (`uvmexp.wiredmax` is 0) and the allocator asks nobody for pages
//!   (`freemin`, `freetarg`; row 1360 of docs/OPENBSD_BUGS.md).
//! - [`uvm_wait`] returns at once while nothing can sleep (`cold`, or after a panic).
//! - The C's DIAGNOSTIC panic "cannot sleep for memory during boot" is not made.
//! - The scan writes a dirty page back with `PGO_NOWAIT`: when the vnode's lock is another
//!   thread's, or the write fails, the pages go, dirty as they were, to the active queue. The C
//!   sleeps for that lock with the pages busy (`uvm_pager_put` to uvn_io's `vn_lock`), and who
//!   has the lock may be waiting for one of them or for memory (row 1083); and it leaves a page
//!   that failed at the head of the inactive queue, for the next round to write it again.
//! - A dirty page that cannot be written at all (a full file system, a quota, a disk that
//!   fails) is memory that nobody gets back until it can be, or until its file goes, and any
//!   user may make as many as there is memory. The daemon keeps a third of the memory of them,
//!   whoever's they are and of however many files; past that it drops the pages it cannot
//!   write, and who has the file mapped is told (`vm::vnode`'s `uvn_give_up`). The C keeps
//!   them all, and there is no memory for anybody (row 1086). Past the third it asks for each page
//!   by itself, and one goes when that fails twice in a row and it had failed before, in an
//!   earlier round; an error that is the writer's own, or that passes (`vnode`'s
//!   `is_the_writers`), is not counted, so what never answers anything else is not bounded.
//! - The scan holds a reference to the vnode around the put and drops it with no lock held
//!   and no page busy (row 1084).
//! - A page of an object that is being taken down, or past the end of its file, is passed; that
//!   is asked before each put, since the one before it let go of the object (row 1096).
//! - A scan stops writing when what it has written and freed meets its target. The C means to,
//!   but compares with `uvmexp.paging`, which only swap's writes raise: it writes every dirty
//!   page of the inactive queue before anybody is woken (row 1085).
//! - Anonymous memory is never taken: there is no swap device to write it to. The C finds that
//!   out page by page (`uvmexp.swpgonly`, `uvm_swapisfull`) and reactivates the page. Here such
//!   a page is active on a queue of its own (`PageQueues`), which the daemon does not walk; one
//!   that its owner deactivates goes back there at the next scan, with the queues' lock alone,
//!   since its owner cannot be named from the page. The C moves such pages to the inactive queue
//!   and back in every round, so a process that keeps the memory short with anonymous pages
//!   keeps the daemon walking a third of them under the kernel lock.
//! - So `uvmexp.inactarg` is a third of the pages of files and the inactive ones, not of all, and
//!   never more than there are: with less the C's wake test ("too few inactive pages") would
//!   hold for ever. `uvmexp.pddeact`, `pdanscan` and `pdobscan` count the pages looked at: fewer
//!   anonymous ones than the C's.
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

use core::ops::ControlFlow;
use core::sync::atomic::{AtomicI32, AtomicUsize, Ordering};

use hal::arch::current::param::{PAGE_SHIFT, PAGE_SIZE};
use hal::sync::klock::{kernel_lock, kernel_unlock};
use hal::sync::mutex::MutexedGuard;
use hal::sync::rwlock::WriteWitness;
use hal::sync::sleep::{INFSLP, PVM, cold, curproc_word, sched_pause, tsleep_nsec, wakeup};
use hal::vm::pmap;
use hal::vm::uvmexp::UVMEXP;
use sysdefs::base::errno::Errno;
use sysdefs::vm::mman::{PROT_NONE, PROT_READ};

use super::object::ObjRef;
use super::page::{
    Owner, PG_BUSY, PG_CLEAN, PG_UNWRITTEN, PQ_ANON, PQ_INACTIVE, PageQueue, PageQueues, VmPage,
    pagedaemon_chan, unwritten_pages, uvm_lock_pageq, uvm_pageactivate, uvm_pageaside,
    uvm_pagedeactivate, uvm_pagedequeue, uvm_pagefree, uvm_pagelookup,
};
use super::pager::{
    MAXBSIZE, PGO_ALLPAGES, PGO_NOWAIT, PGO_PDFREECLUST, PageSlot, VM_PAGER_ERROR, VM_PAGER_OK,
    uvm_pager_put, uvm_pseg_reserve_available,
};
use super::pmemrange::{uvm_lock_fpageq, uvm_pmr_cache_drain};
use super::types::Voff;
use super::vnode::{LK_NOWAIT, UVM_VNODE_BLOCKED, Uvn, VM_PAGER_NOSPC, cannot_write, uvn_give_up};
use crate::assert::kassert;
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
        if bufbackoff(4) >= 4 || clean_buffers() > 0 {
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
    if is_short() { clean_buffers() } else { 0 }
}

/// [`bufbackoff_last`] with the kernel lock, which guards a buffer's pages (`uvm_obj_free`) and
/// which a process's fault comes without. Whoever waits for memory holds no mutex, and the
/// other locks it may hold (a map's, the net lock) are slept for without this one.
fn clean_buffers() -> i64 {
    kernel_lock();
    let n = bufbackoff_last();
    kernel_unlock();
    n
}

/// Sets the paging parameters, for whoever runs before the page daemon (`## Deviations`), and
/// creates its thread, `pagedaemon` (`main`, `kern/init_main.c`).
///
/// A wakeup sent to the daemon before it first sleeps wakes nobody, and none is lost: who waits
/// for memory is counted under the lock that the daemon holds from its look at the count until
/// it sleeps, and an allocation asks again for as long as pages are short.
pub fn start() -> Result<(), Errno> {
    start_with(|| {
        crate::proc::thread::create(b"pagedaemon", crate::proc::thread::Start::PageDaemon)
    })
}

/// [`start`], its thread made by `create`.
fn start_with(create: impl FnOnce() -> Result<(), Errno>) -> Result<(), Errno> {
    uvmpd_tune();
    create()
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
    let files = i64::from(q.file_active()) + count(&UVMEXP.inactive); // `## Deviations`
    let inactarg = (files / 3).max(count(&UVMEXP.freetarg) + 1).min(files);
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

    let (q, gain) = uvmpd_scan(uvm_lock_pageq(), shortage.max(size), inactive_shortage);
    got += gain.freed + gain.written;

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
    #[cfg(test)]
    testpd::LOOKED.set(testpd::LOOKED.get() + 1);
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

/// What a scan has given so far, in pages.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
struct Gain {
    /// Free now.
    freed: i64,
    /// Written, and clean: this scan frees those it still comes to, and the next the others, if
    /// nobody has used them again.
    written: i64,
}

/// `uvmpd_scan_inactive`: scan the inactive queue for pages to clean or free. We work on meeting
/// our free target by converting inactive pages into free pages.
fn uvmpd_scan_inactive(mut q: Queues, shortage: i64) -> (Queues, Gain) {
    let mut gain = Gain::default();
    let mut steps = 0;
    let mut next = q.walk_start(PageQueue::Inactive);
    if next.is_none() {
        return (q, gain);
    }
    while let Some(pg) = next {
        // see if we've met our target
        if gain.freed >= shortage {
            break;
        }
        // we are below target and have a new page to consider.
        UVMEXP.pdscans.fetch_add(1, Ordering::Relaxed);
        let on;
        (q, on) = scan_page(q, pg, shortage, &mut gain);
        if on.is_break() {
            break;
        }
        (q, next) = uvmpd_iterator(q, PageQueue::Inactive, &mut steps);
    }
    q.walk_end(PageQueue::Inactive);
    (q, gain)
}

/// [`uvmpd_scan_inactive`]'s work on one page of the queue, added to `gain`; `Break` when the
/// scan cannot go on.
fn scan_page(
    mut q: Queues,
    pg: &'static VmPage,
    shortage: i64,
    gain: &mut Gain,
) -> (Queues, ControlFlow<()>) {
    const NEXT: ControlFlow<()> = ControlFlow::Continue(());
    let Some(uvn) = pg.vnode_object() else {
        // An anon's page, or shared memory's: with no swap device there is nowhere to write
        // it, and it is active again (`## Deviations`).
        let count = if pg.flags() & PQ_ANON != 0 {
            &UVMEXP.pdanscan
        } else {
            &UVMEXP.pdobscan
        };
        count.fetch_add(1, Ordering::Relaxed);
        uvm_pageaside(&mut q, pg);
        return (q, NEXT);
    };
    // first we attempt to lock the object that this page belongs to. if our attempt fails we
    // skip on to the next page (no harm done). it is important to "try" locking the object as
    // we are locking in the wrong order (pageq -> object) and we don't want to deadlock.
    let Some(w) = uvmpd_trylockowner(uvn, pg) else {
        return (q, NEXT);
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
        return (uvm_lock_pageq(), NEXT);
    }

    if pg.flags() & PG_BUSY != 0 {
        UVMEXP.pdbusy.fetch_add(1, Ordering::Relaxed);
        return (q, NEXT);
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
            gain.freed += 1;
            return (q, NEXT);
        }
    }

    // this page is dirty, skip it if we'll have met our free target when what this scan has
    // written is freed. (The C counts `uvmexp.paging` here, which a file's page never enters:
    // `## Deviations`.)
    if gain.written > shortage - gain.freed {
        return (q, NEXT);
    }

    // If none of our reserved psegs is available we can't guarantee that we're able to map a
    // cluster.
    if uvm_pseg_reserve_available() < 1 {
        UVMEXP.swpskip.fetch_add(1, Ordering::Relaxed);
        return (q, ControlFlow::Break(()));
    }

    drop(q);
    pageout_page(uvn, w, pg, gain);
    (uvm_lock_pageq(), NEXT)
}

/// `uvmpd_scan_inactive`'s "normal object pageout": writes the dirty page `pg` of `uvn` to its
/// file, with the dirty inactive ones that follow it there; what that gives goes to `gain`.
///
/// Nothing here waits for another thread's lock or page. The vnode's lock is only tried
/// (`PGO_NOWAIT`: who has it may be waiting for memory, or for the page): when it is
/// another's, or the write fails, the pages are let go as they were, dirty, and go to the
/// active queue, so that the next scans look at others first; unless too many of them cannot be
/// written ([`too_many_unwritten`]).
fn pageout_page(uvn: &'static Uvn, mut w: WriteWitness<'_>, pg: &'static VmPage, gain: &mut Gain) {
    if !may_put(uvn, pg.offset()) {
        return;
    }
    // A reference of the scan's own, so that the pager's is not the last one: with the last goes
    // the file, if it has no name left, and its pages with it, which takes the object's lock.
    if uvn.vnode().vget(LK_NOWAIT).is_err() {
        return; // being recycled
    }

    // Whether they could not be written before either: the pages of a cluster are alike in it
    // (`uvm_mk_pcluster`).
    let again = pg.flags() & PG_UNWRITTEN != 0;
    let mut pps = [PageSlot::Empty; MAXBSIZE / PAGE_SIZE];
    let start = pg.offset();
    let (result, npages) = put_pages(uvn, &mut w, pg, &mut pps);
    let one_by_one = result == VM_PAGER_NOSPC || (result == VM_PAGER_ERROR && too_many_unwritten());
    if one_by_one && npages > 1 {
        // One page fails them all: each by itself, if it is as it was. The put let go of the
        // object, and so does each of these.
        for i in 0..npages {
            let off = start + (i * PAGE_SIZE) as Voff;
            if !may_put(uvn, off) {
                break;
            }
            let is_dirty = |pg: &&VmPage| {
                pg.flags() & (PG_BUSY | PG_CLEAN | PQ_INACTIVE) == PQ_INACTIVE && !pg.is_held()
            };
            if let Some(pg) = uvm_pagelookup(uvn.object(), off).filter(is_dirty) {
                // It may be another page than the one that failed, made since.
                let again = again && pg.flags() & PG_UNWRITTEN != 0;
                let mut one = [PageSlot::Empty; 1];
                let (result, _) = put_pages(uvn, &mut w, pg, &mut one);
                put_done(uvn, &mut w, result, again, &mut one, gain);
            }
        }
    } else {
        put_done(uvn, &mut w, result, again, &mut pps[..npages], gain);
    }
    drop(w);
    uvn.vnode().vrele();
}

/// Whether the page at `off` of `uvn`, which is locked, is the daemon's to write. Who takes the
/// object down writes its pages; and one past the end of a file cut short goes when the file
/// does.
fn may_put(uvn: &Uvn, off: Voff) -> bool {
    uvn.flags() & UVM_VNODE_BLOCKED == 0 && off < uvn.size()
}

/// The put of the dirty page `pg`, not busy, and of those that follow it as far as `pps` has
/// room for them: its answer, and how many pages it was for. They are in `pps`, not busy.
fn put_pages(
    uvn: &'static Uvn,
    w: &mut WriteWitness<'_>,
    pg: &'static VmPage,
    pps: &mut [PageSlot],
) -> (i32, usize) {
    // we must clean the page before it can be freed. to do this we first mark the page busy so
    // that no one else will touch the page. we write protect all the mappings of the page so
    // that no one touches it while it is in I/O.
    pg.set_bits(PG_BUSY);
    pg.writeback_begins();
    pmap::page_protect(&pg.mdpage, PROT_READ);
    UVMEXP.pgswapout.fetch_add(1, Ordering::Relaxed);
    UVMEXP.pdpageouts.fetch_add(1, Ordering::Relaxed);

    // uvm_pager_put() will call the object's "make put cluster" function to build a cluster on
    // our behalf. PGO_PDFREECLUST has it clean and un-busy all of it on a successful I/O; it
    // un-busies them all, too, after one that failed.
    let (mut first, mut npages) = (0, pps.len() as i32);
    let result = uvm_pager_put(
        &ObjRef::Vnode(uvn, false),
        w,
        pg,
        pps,
        &mut first,
        &mut npages,
        PGO_ALLPAGES | PGO_PDFREECLUST | PGO_NOWAIT,
        0,
        0,
        uvm_lock_pageq(),
    );
    kassert!(first == 0); // `uvn_cluster` begins with the page itself
    (result, npages as usize)
}

/// What becomes of the pages of a put that answered `result`. With too many that cannot be
/// written, one goes that had failed in an earlier round, by itself or with others (`again`), and
/// now fails by itself twice in a row: the first failure may be of a write before this one, which
/// NFS tells of at the next, without trying that.
fn put_done(
    uvn: &'static Uvn,
    w: &mut WriteWitness<'_>,
    mut result: i32,
    again: bool,
    pps: &mut [PageSlot],
    gain: &mut Gain,
) {
    let too_many = |result| cannot_write(result) && too_many_unwritten();
    let mut goes = again && pps.len() == 1 && too_many(result);
    if goes {
        // The put let go of the object: a page that may not be put again is not lost here.
        let pg = pps[0].page();
        let pg = pg.filter(|pg| !pg.is_held() && may_put(uvn, pg.offset()));
        goes = pg.is_some_and(|pg| {
            (result, _) = put_pages(uvn, w, pg, pps);
            too_many(result)
        });
    }
    let pages = pps.iter().filter_map(|s| s.page());
    if result == VM_PAGER_OK {
        gain.written += pps.len() as i64;
    } else if goes {
        gain.freed += uvn_give_up(uvn, w, pages);
    } else {
        for pg in pages {
            uvm_pageactivate(pg, Owner::Object(uvn.object()));
        }
    }
}

/// Whether the pages that could not be written take more of the memory than it can spare: a
/// third, as much as may be wired (`uvmexp.wiredmax`). Up to that they are kept for when they
/// can be, as in the C, which keeps them all (`## Deviations`).
fn too_many_unwritten() -> bool {
    unwritten_pages() > UVMEXP.wiredmax.load(Ordering::Relaxed)
}

/// `uvmpd_scan`: scan the page queues and attempt to meet our targets.
fn uvmpd_scan(q: Queues, shortage: i64, inactive_shortage: i64) -> (Queues, Gain) {
    UVMEXP.pdrevs.fetch_add(1, Ordering::Relaxed); // counter

    // now we want to work on meeting our targets. first we work on our free target by
    // converting inactive pages into free pages. then we work on meeting our inactive target by
    // converting active pages to inactive ones.
    let (mut q, gain) = uvmpd_scan_inactive(q, shortage);
    UVMEXP
        .pdfreed
        .fetch_add(gain.freed as i32, Ordering::Relaxed);

    let mut left = inactive_shortage;
    let mut steps = 0;
    let mut next = q.walk_start(PageQueue::Active);
    if next.is_none() {
        return (q, gain);
    }
    while let Some(pg) = next {
        if left <= 0 {
            break;
        }
        (q, left) = deactivate_page(q, pg, left);
        (q, next) = uvmpd_iterator(q, PageQueue::Active, &mut steps);
    }
    q.walk_end(PageQueue::Active);
    (q, gain)
}

/// [`uvmpd_scan`]'s work on one page of the active queue; what is left of the shortage of
/// inactive pages.
fn deactivate_page(q: Queues, pg: &'static VmPage, left: i64) -> (Queues, i64) {
    if pg.flags() & PG_BUSY != 0 {
        return (q, left);
    }
    let Some(uvn) = pg.vnode_object() else {
        return (q, left); // it is leaving its file, and the queue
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
        /// How many times this thread's scans have gone on to the next page of a queue.
        pub(crate) static LOOKED: core::cell::Cell<u32> = const { core::cell::Cell::new(0) };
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

    /// The end of a round.
    pub(crate) fn wake_the_waiters() {
        let _fs = uvm_lock_fpageq();
        wakeup(&raw const UVMEXP.free);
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

    use hal::sync::rwlock::SharedRwlock;
    use sysdefs::base::types::{Paddr, Vsize};
    use sysdefs::vm::mman::PROT_WRITE;

    use super::super::anon::{uvm_analloc, uvm_anon_init};
    use super::super::aobj::{uao_create, uao_init};
    use super::super::page::{
        PG_FAKE, PQ_ACTIVE, PQ_ITER, Pglist, uvm_pagealloc, uvm_pagealloc_pg, uvm_pglistalloc,
    };
    use super::super::pager::{PGO_CLEANIT, PGO_SYNCIO, VM_PAGER_ERROR};
    use super::super::pmemrange::uvm_pmr_freepageq;
    use super::super::types::UVM_PLA_NOWAIT;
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

    /// A round asks the buffer cache for twice what it is to free, and what it writes counts as
    /// given: the next one frees it.
    #[test]
    fn a_round_counts_what_the_cache_gives_and_what_it_writes() {
        let g = bufcache_install(32 << 20, 2048);
        uvmpd_tune();
        assert_eq!(pageout_round(), 2 * ROUND); // nothing is short: the least there is
        drop(g);

        let _g = scans();
        crate::vm::pager::tests::seed_segments();
        testpd::be_the_daemon(true);
        while pageout_round() > 0 {}
        let (vp, obj, pages) = dirty(1);
        assert_eq!(pageout_round(), 1);
        assert_eq!((vp.nwrites(), pages[0].has_owner()), (1, true));
        assert_eq!(pageout_round(), 1);
        assert!(!pages[0].has_owner());
        testpd::be_the_daemon(false);
        gone(vp, &obj);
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

    /// A process's fault waits for memory without the kernel lock, which the buffers it then
    /// takes back need: it has it for them, and not afterwards.
    #[test]
    fn a_waiter_without_the_kernel_lock_takes_it_for_the_buffers() {
        let _g = cache();
        let taken = take_all_memory();
        let left = free();
        let depths = std::thread::spawn(|| {
            let was = crate::testutil::kernel_lock_depth();
            uvm_wait("test"); // no daemon answers
            (was, crate::testutil::kernel_lock_depth())
        });
        assert_eq!(depths.join().expect("the waiter"), (0, 0));
        assert!(free() > left);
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
        // The host maps no window: the frames of pages written together follow each other.
        let list = Pglist::new();
        let (low, high, any) = (Paddr::new(0), Paddr::new(usize::MAX), Paddr::new(0));
        let page = Paddr::new(PAGE_SIZE);
        let size = n * PAGE_SIZE;
        let r = uvm_pglistalloc(size, low, high, page, any, &list, 1, UVM_PLA_NOWAIT);
        assert_eq!(r, Ok(()));
        let mut pages = Vec::new();
        while let Some(pg) = list.first() {
            list.remove(pg);
            pages.push(pg);
        }
        pages.sort_by_key(|pg| pg.phys_addr());
        let w = obj.lock().write();
        for (i, pg) in pages.iter().enumerate() {
            uvm_pagealloc_pg(pg, owner_of(&obj), (i * PAGE_SIZE) as Voff);
            pg.set_vnode_object(obj.uvn().expect("a vnode object"));
            let mut view = crate::vm::km::mapper().map_direct(pg.phys_addr());
            view.as_slice_mut()
                .copy_from_slice(&vp.contents()[i * PAGE_SIZE..][..PAGE_SIZE]);
            drop(view);
            pg.set_bits(PG_CLEAN);
            pg.clear_bits(PG_BUSY | PG_FAKE);
            uvm_pageactivate(pg, owner_of(&obj));
        }
        drop(w);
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

    /// A scan; the pages freed.
    fn scan(shortage: i64, inactive_shortage: i64) -> i64 {
        gain(shortage, inactive_shortage).freed
    }

    /// A scan by the page daemon. No marker stays behind.
    fn gain(shortage: i64, inactive_shortage: i64) -> Gain {
        testpd::be_the_daemon(true);
        let (mut q, gain) = uvmpd_scan(uvm_lock_pageq(), shortage, inactive_shortage);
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
        drop(q);
        testpd::be_the_daemon(false);
        gain
    }

    /// The bytes that `dirty` writes to page `i`.
    fn news(i: usize) -> [u8; 4] {
        [b'n', b'e', b'w', b'0' + i as u8]
    }

    /// [`file`] with every page written to and dirty, and on the inactive queue in order.
    fn dirty(n: usize) -> (&'static MemVnode, ObjRef, Vec<&'static VmPage>) {
        let (vp, obj, pages) = file(n);
        for (i, pg) in pages.iter().enumerate() {
            pg.set_bits(PG_BUSY);
            let mut view = crate::vm::km::mapper().map_direct(pg.phys_addr());
            view.as_slice_mut()[..4].copy_from_slice(&news(i));
            drop(view);
            pg.clear_bits(PG_CLEAN | PG_BUSY);
        }
        deactivate(&obj, &pages);
        (vp, obj, pages)
    }

    /// Whether page `i` of the file holds what [`dirty`] wrote.
    fn is_new(vp: &MemVnode, i: usize) -> bool {
        vp.contents()[i * PAGE_SIZE..][..4] == news(i)
    }

    const DIRTY_BITS: u32 = PG_CLEAN | PG_BUSY | PQ_ACTIVE | PQ_INACTIVE;

    fn freed(n: i64) -> Gain {
        Gain {
            freed: n,
            written: 0,
        }
    }

    fn written(n: i64) -> Gain {
        Gain {
            freed: 0,
            written: n,
        }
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
        assert_eq!(gain(100, 0), written(1));
        testpd::MODIFIED.set(None);
        assert_eq!(vp.nwrites(), 1);
        assert!(pages[0].has_owner());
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

        // Nor are they deactivated.
        assert_eq!(scan(100, 1), 0);
        assert_eq!((active(), inactive()), (2, 0));

        anon.set_refs(0);
        crate::vm::anon::uvm_anfree(&anon);
        drop(w);
        shm.detach();
    }

    /// With the memory in anonymous pages a round looks at none of them, and does not leave the
    /// allocator to ask for another at once; a file's page among them is found at the first look.
    #[test]
    fn rounds_with_only_anonymous_memory_walk_nothing() {
        let _g = scans();
        crate::vm::pager::tests::seed_segments();
        testpd::be_the_daemon(true);
        let n = 300;
        let shm = uao_create(Vsize::new(n * PAGE_SIZE), 0).expect("shared memory");
        for i in 0..n {
            let pg = page_of(&shm, i);
            let _w = shm.lock().write();
            uvm_pageactivate(pg, owner_of(&shm));
        }
        let satisfied = || {
            i64::from(inactive()) + bufpages_inact()
                >= i64::from(UVMEXP.inactarg.load(Ordering::Relaxed))
        };
        testpd::LOOKED.set(0);
        for _ in 0..10 {
            let _ = pageout_round();
            assert_eq!((active(), inactive()), (n as i32, 0));
            assert!(satisfied());
        }
        assert_eq!(testpd::LOOKED.get(), 0);

        // The file's page is deactivated by one round, whatever is before it, and freed by the next.
        let (vp, obj, pages) = file(1);
        let _ = pageout_round();
        assert_eq!((active(), on(pages[0])), (n as i32, PQ_INACTIVE));
        assert!(satisfied());
        assert_eq!(pageout_round(), 1);
        assert!(!pages[0].has_owner());
        assert!(testpd::LOOKED.get() <= 4, "{}", testpd::LOOKED.get());
        testpd::be_the_daemon(false);
        gone(vp, &obj);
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

        // One that is active already changes queue, and the counts say so.
        let mut q = uvm_lock_pageq();
        assert_eq!(q.file_active(), 4);
        uvm_pageaside(&mut q, pages[4]);
        assert_eq!((q.file_active(), active(), inactive()), (3, 4, 3));
        drop(q);
        assert_eq!(on(pages[4]), PQ_ACTIVE);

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

    /// A dirty page goes to its file, stays, clean, and is freed by the next scan; the file has
    /// the bytes, and the vnode its lock and its references as they were.
    #[test]
    fn a_dirty_page_is_written_and_the_next_scan_frees_it() {
        let _g = scans();
        let (vp, obj, pages) = dirty(1);
        let refs = vp.usecount();
        vp.during_write(move || {
            assert!(pages[0].flags() & PG_BUSY != 0);
            assert_eq!(vp.usecount(), refs + 2);
        });
        assert_eq!(gain(100, 0), written(1));
        assert!(is_new(vp, 0));
        let pg = page_flags(&obj, 0);
        assert_eq!(pg & DIRTY_BITS, PG_CLEAN | PQ_INACTIVE);
        assert_eq!((vp.nlocked(), vp.usecount(), vp.nwrites()), (0, refs, 1));

        assert_eq!(gain(100, 0), freed(1));
        assert_eq!((obj.npages(), vp.nwrites()), (0, 1));
        assert!(is_new(vp, 0));
        gone(vp, &obj);
    }

    /// The flags of page `i` of `obj`.
    fn page_flags(obj: &ObjRef, i: usize) -> u32 {
        let _w = obj.lock().write();
        let pg = crate::vm::page::uvm_pagelookup(&**obj, (i * PAGE_SIZE) as Voff);
        pg.expect("a page").flags()
    }

    /// A page whose write is refused, because another thread has the vnode locked, or fails, stays
    /// dirty and goes to the active queue; when it can be written it is.
    #[test]
    fn a_page_that_cannot_be_written_stays_dirty() {
        let _g = scans();
        for fails in [false, true] {
            let (vp, obj, pages) = dirty(1);
            let refs = vp.usecount();
            vp.fail_io(fails);
            vp.refuse_lock(u32::from(!fails));
            assert_eq!(gain(100, 0), freed(0));
            assert_eq!(vp.refusals(), 0);
            assert_eq!(pages[0].flags() & DIRTY_BITS, PQ_ACTIVE);
            assert_eq!((vp.nlocked(), vp.usecount(), vp.nwrites()), (0, refs, 0));

            vp.fail_io(false);
            deactivate(&obj, &pages);
            assert_eq!(gain(100, 0), written(1));
            assert!(is_new(vp, 0));
            gone(vp, &obj);
        }
    }

    /// A page is written with the dirty ones that follow it, all of them let go after it, well or
    /// not; and a scan that has written enough writes no more, but goes on freeing.
    #[test]
    fn pages_are_written_together_and_no_more_than_are_short() {
        let _g = scans();
        crate::vm::pager::tests::seed_segments();
        let (vp, obj, pages) = dirty(16 + 1);
        let (their, other, clean) = file(1);
        deactivate(&other, &clean);

        vp.fail_io(true);
        assert_eq!(gain(2, 0), freed(1));
        vp.fail_io(false);
        assert!(!clean[0].has_owner());
        for pg in &pages {
            assert_eq!(pg.flags() & DIRTY_BITS, PQ_ACTIVE);
        }

        deactivate(&obj, &pages);
        // Sixteen in one write, and the scan goes on and frees the two after the first; the
        // seventeenth waits.
        let both = |freed, written| Gain { freed, written };
        assert_eq!(gain(2, 0), both(2, 16));
        assert_eq!(vp.nwrites(), 1);
        for (i, pg) in pages.iter().enumerate() {
            assert_eq!(pg.has_owner(), i != 1 && i != 2, "page {i}");
            assert_eq!(is_new(vp, i), i < 16, "page {i}");
            if pg.has_owner() {
                let clean = if i < 16 { PG_CLEAN } else { 0 };
                assert_eq!(pg.flags() & DIRTY_BITS, clean | PQ_INACTIVE, "page {i}");
            }
        }
        assert_eq!(gain(100, 0), both(14, 1));
        gone(vp, &obj);
        gone(their, &other);
    }

    /// A msync of all of `obj`: whether everything is in the file.
    fn msync(obj: &ObjRef) -> bool {
        let mut w = obj.lock().write();
        let uvn = obj.uvn().expect("a vnode object");
        let flags = PGO_CLEANIT | PGO_SYNCIO | PGO_ALLPAGES;
        crate::vm::vnode::uvn_flush(uvn, &mut w, 0, 0, flags)
    }

    /// What a fault on page `i` of `obj` is answered.
    fn fault_on(obj: &ObjRef, i: usize) -> i32 {
        let mut pps = [PageSlot::Empty; 1];
        let w = obj.lock().write();
        let off = (i * PAGE_SIZE) as Voff;
        let r = obj.get_sync(w, off, &mut pps, &mut 1, 0, PROT_READ, 0, 0);
        if let Some(pg) = pps[0].page() {
            let _w = obj.lock().write();
            pg.clear_bits(PG_BUSY);
        }
        r
    }

    /// Row 1086: there is room in memory for some pages that no file system takes, a third of it,
    /// and not for more, of however many files; who has the file mapped is told. None goes the
    /// first time that it cannot be written, whatever the error. When there is room for those
    /// that were kept they are written.
    #[test]
    fn what_cannot_be_written_takes_a_third_of_the_memory_and_no_more() {
        for e in [Errno::ENOSPC, Errno::EIO] {
            let _g = scans();
            crate::vm::pager::tests::seed_segments();
            assert_eq!(
                UVMEXP.wiredmax.load(Ordering::Relaxed),
                UVMEXP.npages.load(Ordering::Relaxed) / 3
            );
            UVMEXP.wiredmax.store(3, Ordering::Relaxed);
            let files: Vec<_> = (0..2).map(|_| dirty(4)).collect();
            for (vp, ..) in &files {
                vp.refuse_pages(&[0, 1, 2, 3], e);
            }
            assert_eq!(gain(100, 0), freed(0), "{e:?}");
            assert_eq!(unwritten_pages(), 8);
            // The next time those past the third go, one by one.
            for (_, obj, pages) in &files {
                deactivate(obj, pages);
            }
            assert_eq!(gain(100, 0), freed(5), "{e:?}");
            let kept = 3;
            let left: Vec<usize> = files
                .iter()
                .map(|(_, obj, _)| obj.npages() as usize)
                .collect();
            assert_eq!(left, [0, kept], "{e:?}");
            assert_eq!(unwritten_pages(), kept as i32);
            for (n, (_, obj, pages)) in files.iter().enumerate() {
                assert!(!msync(obj), "file {n}");
                for (i, pg) in pages.iter().enumerate() {
                    let here = n == 1 && i > 0;
                    assert_eq!(pg.has_owner(), here, "page {i} of {n}, {e:?}");
                    let r = if here { VM_PAGER_OK } else { VM_PAGER_ERROR };
                    assert_eq!(fault_on(obj, i), r, "page {i} of {n}, {e:?}");
                }
            }

            // There is room: what was kept is written, and msync(2) says for as long as the file
            // is mapped that it is not all there. Who maps it next has the file as it is.
            for (vp, obj, pages) in files {
                vp.refuse_pages(&[], e);
                let there: Vec<_> = pages.into_iter().filter(|pg| pg.has_owner()).collect();
                deactivate(&obj, &there);
                assert_eq!(gain(100, 0).written, there.len() as i64);
                assert!((4 - there.len()..4).all(|i| is_new(vp, i)));
                assert!(!msync(&obj));
                obj.detach();
                let again = uvn_attach(vp, PROT_READ | PROT_WRITE).expect("attached");
                assert!(msync(&again));
                assert_eq!(fault_on(&again, 3), VM_PAGER_OK);
                gone(vp, &again);
            }
            assert_eq!(unwritten_pages(), 0);
        }
    }

    /// Past the bound a page is lost only for what is wrong with itself: those that were to be
    /// written with one of a bad block are written, and that one goes when it fails again.
    #[test]
    fn a_bad_block_costs_its_own_page_only() {
        let _g = scans();
        crate::vm::pager::tests::seed_segments();
        UVMEXP.wiredmax.store(0, Ordering::Relaxed);
        let (vp, obj, pages) = dirty(4);
        vp.refuse_pages(&[1], Errno::EIO);
        let _ = vp.take_asked();
        let first = gain(100, 0);
        assert_eq!((first.written, vp.take_asked()), (3, 1 + 4));
        let there: Vec<_> = (0..4).map(|i| is_new(vp, i)).collect();
        assert_eq!(there, [true, false, true, true]);
        assert_eq!((pages[1].has_owner(), unwritten_pages()), (true, 1));

        deactivate(&obj, &pages[1..2]);
        let _ = gain(100, 0);
        assert_eq!((pages[1].has_owner(), unwritten_pages()), (false, 0));
        assert_eq!(vp.take_asked(), 2);
        assert_eq!(fault_on(&obj, 1), VM_PAGER_ERROR);
        gone(vp, &obj);
    }

    /// Has each of the next writes refuse the pages of its turn.
    fn refuse_in_turn(vp: &'static MemVnode, turns: &'static [&'static [usize]], e: Errno) {
        if let Some((now, later)) = turns.split_first() {
            vp.during_write(move || {
                vp.refuse_pages(now, e);
                refuse_in_turn(vp, later, e);
            });
        }
    }

    /// NFS tells of a write that its server refused at the next one, whatever that is of, and does
    /// not try that. So a page is asked for once more before it goes, alone or after others.
    #[test]
    fn an_error_of_the_write_before_costs_no_page() {
        const ALONE: &[&[usize]] = &[&[0], &[]];
        // Together, page 0, page 1, page 1 once more.
        const AFTER: &[&[usize]] = &[&[0, 1], &[1], &[1], &[]];
        for (n, turns) in [(1, ALONE), (2, AFTER)] {
            let _g = scans();
            crate::vm::pager::tests::seed_segments();
            UVMEXP.wiredmax.store(0, Ordering::Relaxed);
            let (vp, obj, pages) = dirty(n);
            vp.refuse_pages(&[0, 1], Errno::EIO);
            assert_eq!((gain(100, 0), unwritten_pages()), (freed(0), n as i32));

            deactivate(&obj, &pages);
            let _ = vp.take_asked();
            refuse_in_turn(vp, turns, Errno::EIO);
            assert_eq!(gain(100, 0).written, n as i64);
            assert_eq!(vp.take_asked() as usize, turns.len());
            assert!((0..n).all(|i| is_new(vp, i)));
            assert_eq!(unwritten_pages(), 0);
            assert!(msync(&obj), "nothing was lost");
            gone(vp, &obj);
        }
    }

    /// The put before the last lets go of the object too: a page that a transfer uses by then, or
    /// whose object is being taken down, or is past the file's end, is not asked for again, and
    /// stays.
    #[test]
    fn a_page_is_looked_at_again_before_its_last_put() {
        for case in 0..3 {
            let _g = scans();
            crate::vm::pager::tests::seed_segments();
            UVMEXP.wiredmax.store(0, Ordering::Relaxed);
            let (vp, obj, pages) = dirty(1);
            let (uvn, pg) = (obj.uvn().expect("a vnode object"), pages[0]);
            vp.refuse_pages(&[0], Errno::EIO);
            assert_eq!((gain(100, 0), unwritten_pages()), (freed(0), 1));

            deactivate(&obj, &pages);
            let _ = vp.take_asked();
            vp.during_write(move || match case {
                0 => pg.pin(false),
                1 => uvn.terminating_test(true),
                _ => uvn.resize_test(0),
            });
            assert_eq!((gain(100, 0), vp.take_asked()), (freed(0), 1), "{case}");
            assert_eq!(pg.flags() & DIRTY_BITS, PQ_ACTIVE, "{case}");
            match case {
                0 => crate::vm::page::uvm_page_unpin(pg),
                1 => uvn.terminating_test(false),
                _ => uvn.resize_test(PAGE_SIZE as Voff),
            }
            deactivate(&obj, &pages);
            assert_eq!((gain(100, 0), vp.take_asked()), (freed(1), 2), "{case}");
            gone(vp, &obj);
        }
    }

    /// While the pages of a cluster are tried one by one the object is let go of, and one of them
    /// may be freed and made anew. The new one has not failed before, and stays.
    #[test]
    fn a_page_made_anew_meanwhile_has_not_failed_before() {
        let _g = scans();
        crate::vm::pager::tests::seed_segments();
        UVMEXP.wiredmax.store(0, Ordering::Relaxed);
        let (vp, obj, pages) = dirty(2);
        vp.refuse_pages(&[0, 1], Errno::EIO);
        assert_eq!((gain(100, 0), unwritten_pages()), (freed(0), 2));

        deactivate(&obj, &pages);
        let uvn = obj.uvn().expect("a vnode object");
        let old = pages[1];
        let anew = move || {
            let obj = ObjRef::Vnode(uvn, false);
            let w = obj.lock().write();
            uvm_pagefree(old, owner_of(&obj));
            let pg = crate::vm::page::uvm_pagealloc(owner_of(&obj), PAGE_SIZE as Voff, 0);
            let pg = pg.expect("a page");
            pg.set_vnode_object(uvn);
            pg.clear_bits(PG_CLEAN | PG_BUSY);
            assert_eq!(pg.flags() & PG_UNWRITTEN, 0);
            drop(w);
            deactivate(&obj, &[pg]);
        };
        vp.during_write(move || vp.during_write(anew)); // in page 0's own put
        assert_eq!(gain(100, 0), freed(1));
        assert_eq!((obj.npages(), unwritten_pages()), (1, 1));
        assert_eq!(page_flags(&obj, 1) & DIRTY_BITS, PQ_ACTIVE);

        // The next time it has.
        deactivate(&obj, &[page_of(&obj, 1)]);
        assert_eq!((gain(100, 0), obj.npages()), (freed(1), 0));
        gone(vp, &obj);
    }

    /// Up to the bound a disk that fails is asked once for the pages that go together; they are
    /// all in doubt, and count.
    #[test]
    fn up_to_the_bound_a_disk_is_not_asked_page_by_page() {
        let _g = scans();
        crate::vm::pager::tests::seed_segments();
        UVMEXP.wiredmax.store(4, Ordering::Relaxed);
        let (vp, obj, pages) = dirty(4);
        vp.refuse_pages(&[1], Errno::EIO);
        let _ = vp.take_asked();
        for _ in 0..2 {
            assert_eq!(gain(100, 0), freed(0));
            assert_eq!((vp.take_asked(), unwritten_pages()), (1, 4));
            deactivate(&obj, &pages);
        }
        // The bound is passed: the three good ones are in the file, the bad one is lost.
        UVMEXP.wiredmax.store(0, Ordering::Relaxed);
        assert_eq!((gain(100, 0).written, unwritten_pages()), (3, 0));
        assert!(!pages[1].has_owner());
        gone(vp, &obj);
    }

    /// An error that is the writer's own, or that passes, says nothing of the page: it is not
    /// counted, and no page is lost for it, however often and however short the memory.
    #[test]
    fn an_error_of_the_writer_s_costs_no_page() {
        use Errno::{EAGAIN, EDEADLK, EFBIG, EINTR, ENOBUFS, ENOMEM, ERESTART};
        for e in [EFBIG, EINTR, ERESTART, EDEADLK, ENOMEM, ENOBUFS, EAGAIN] {
            let _g = scans();
            crate::vm::pager::tests::seed_segments();
            UVMEXP.wiredmax.store(0, Ordering::Relaxed);
            let (vp, obj, pages) = dirty(2);
            vp.refuse_pages(&[0, 1], e);
            let _ = vp.take_asked();
            for _ in 0..3 {
                assert_eq!(gain(100, 0), freed(0), "{e:?}");
                assert_eq!((vp.take_asked(), unwritten_pages()), (1, 0), "{e:?}");
                deactivate(&obj, &pages);
            }
            assert!(!msync(&obj), "{e:?}");
            vp.refuse_pages(&[], e);
            assert!(msync(&obj), "{e:?}");
            gone(vp, &obj);
        }
        // Nor is one lost for it that could not be written before; the next refusal is its last.
        {
            let _g = scans();
            crate::vm::pager::tests::seed_segments();
            UVMEXP.wiredmax.store(0, Ordering::Relaxed);
            let (vp, obj, pages) = dirty(1);
            for (e, there) in [(Errno::EIO, 1), (EINTR, 1), (Errno::EIO, 0)] {
                vp.refuse_pages(&[0], e);
                assert_eq!(gain(100, 0), freed(1 - there), "{e:?}");
                assert_eq!(
                    (obj.npages(), unwritten_pages()),
                    (there as i32, there as i32)
                );
                deactivate(&obj, &pages[..there as usize]);
            }
            gone(vp, &obj);
        }
        // Nor for such an answer to its last put.
        {
            let _g = scans();
            crate::vm::pager::tests::seed_segments();
            UVMEXP.wiredmax.store(0, Ordering::Relaxed);
            let (vp, obj, pages) = dirty(1);
            vp.refuse_pages(&[0], Errno::EIO);
            assert_eq!(gain(100, 0), freed(0));
            deactivate(&obj, &pages);
            let _ = vp.take_asked();
            vp.during_write(move || vp.during_write(move || vp.refuse_pages(&[0], EINTR)));
            assert_eq!((gain(100, 0), vp.take_asked()), (freed(0), 2));
            assert_eq!((obj.npages(), unwritten_pages()), (1, 1));
            gone(vp, &obj);
        }
        // What a disk or a server says of its own counts.
        for e in [Errno::EACCES, Errno::ESTALE, Errno::ETIMEDOUT, Errno::EROFS] {
            let _g = scans();
            let (vp, obj, _) = dirty(1);
            vp.refuse_pages(&[0], e);
            assert_eq!((gain(100, 0), unwritten_pages()), (freed(0), 1), "{e:?}");
            gone(vp, &obj);
        }
    }

    /// Up to the bound nothing is dropped, however often the daemon comes by, and a page counts
    /// once; it is counted no more when its file goes.
    #[test]
    fn a_few_pages_that_cannot_be_written_are_kept() {
        let _g = scans();
        crate::vm::pager::tests::seed_segments();
        UVMEXP.wiredmax.store(4, Ordering::Relaxed);
        let (vp, obj, pages) = dirty(4);
        vp.refuse_pages(&[0, 1, 2, 3], Errno::EDQUOT);
        for _ in 0..3 {
            assert_eq!(gain(100, 0), freed(0));
            assert_eq!((unwritten_pages(), obj.npages()), (4, 4));
            assert!(pages.iter().all(|pg| pg.flags() & DIRTY_BITS == PQ_ACTIVE));
            deactivate(&obj, &pages);
        }
        assert_eq!(fault_on(&obj, 0), VM_PAGER_OK);
        gone(vp, &obj);
        assert_eq!(unwritten_pages(), 0);
    }

    /// Past the bound too only a page whose write failed goes: one whose file another thread has
    /// locked just then is nobody's loss, and is written later.
    #[test]
    fn a_page_whose_file_is_locked_is_kept_past_the_bound() {
        let _g = scans();
        crate::vm::pager::tests::seed_segments();
        UVMEXP.wiredmax.store(2, Ordering::Relaxed);
        let (full, their, _) = dirty(2);
        full.refuse_pages(&[0, 1], Errno::ENOSPC);
        assert_eq!(gain(100, 0), freed(0));
        UVMEXP.wiredmax.store(1, Ordering::Relaxed);
        assert_eq!(unwritten_pages(), 2);

        let (vp, obj, pages) = dirty(1);
        vp.refuse_lock(1);
        assert_eq!(gain(100, 0), freed(0));
        assert_eq!((vp.refusals(), unwritten_pages()), (0, 2));
        assert!(pages[0].has_owner());
        assert_eq!(pages[0].flags() & DIRTY_BITS, PQ_ACTIVE);
        deactivate(&obj, &pages);
        assert_eq!(gain(100, 0), written(1));
        assert!(is_new(vp, 0) && msync(&obj));
        gone(vp, &obj);
        gone(full, &their);
    }

    /// The pages that were to be written with one there is no room for are written; and from then
    /// on that one is asked for alone, once a scan.
    #[test]
    fn a_page_without_room_keeps_no_other_from_its_file() {
        let _g = scans();
        crate::vm::pager::tests::seed_segments();
        let (vp, obj, pages) = dirty(4);
        vp.refuse_pages(&[1], Errno::ENOSPC);
        let _ = vp.take_asked();
        // The scan goes on, and frees the two that are clean now.
        let both = |freed, written| Gain { freed, written };
        assert_eq!(gain(100, 0), both(2, 3));
        assert_eq!(vp.take_asked(), 1 + 4);
        let there: Vec<_> = (0..4).map(|i| is_new(vp, i)).collect();
        assert_eq!(there, [true, false, true, true]);
        assert_eq!((on(pages[1]), unwritten_pages()), (PQ_ACTIVE, 1));

        // Page 0 is written to again: each of the two is asked for by itself.
        let w = obj.lock().write();
        pages[0].clear_bits(PG_CLEAN);
        drop(w);
        deactivate(&obj, &pages[..2]);
        assert_eq!(gain(100, 0), written(1));
        assert_eq!((vp.take_asked(), unwritten_pages()), (2, 1));
        gone(vp, &obj);
    }

    /// The pages of an object that nobody refers to go too when they fail again, and nobody has to
    /// be told. (A file that was mapped to be written keeps none by then: `vm::mmap`'s
    /// `a_file_written_through_a_mapping_keeps_no_page_without_one`.) One that a transfer uses
    /// meanwhile stays.
    #[test]
    fn what_a_file_nobody_maps_cannot_write_goes_too() {
        let _g = scans();
        UVMEXP.wiredmax.store(0, Ordering::Relaxed);
        let (vp, obj, pages) = dirty(1);
        let uvn = obj.uvn().expect("a vnode object");
        obj.detach();
        assert_eq!(uvn.object().npages(), 1);
        vp.refuse_pages(&[0], Errno::ENOSPC);
        let pg = pages[0];
        assert_eq!((gain(100, 0), unwritten_pages()), (freed(0), 1));
        deactivate(&ObjRef::Vnode(uvn, false), &pages);
        vp.during_write(move || pg.pin(false));
        assert_eq!(gain(100, 0), freed(0));
        assert!(pg.has_owner());
        crate::vm::page::uvm_page_unpin(pg);

        deactivate(&ObjRef::Vnode(uvn, false), &pages);
        assert_eq!(gain(100, 0), freed(1));
        assert_eq!((uvn.object().npages(), unwritten_pages()), (0, 0));
        let obj = uvn_attach(vp, PROT_READ | PROT_WRITE).expect("attached");
        assert_eq!(fault_on(&obj, 0), VM_PAGER_OK);
        assert!(msync(&obj));
        gone(vp, &obj);
    }

    /// Row 1085: what is written counts at once, so other files' dirty pages stay when it is
    /// enough. It has to be more than is short, as in the C.
    #[test]
    fn a_scan_writes_no_more_files_than_it_needs() {
        let _g = scans();
        crate::vm::pager::tests::seed_segments();
        let files: Vec<_> = (0..4).map(|_| dirty(1)).collect();
        assert_eq!(gain(1, 0), written(2));
        let writes: Vec<_> = files.iter().map(|(vp, ..)| vp.nwrites()).collect();
        assert_eq!(writes, [1, 1, 0, 0]);
        for (vp, obj, _) in files {
            gone(vp, &obj);
        }
    }

    /// Row 1084: everybody else lets go of the file while the daemon writes to it, and the last
    /// reference goes with no page busy and the object unlocked, as the end of a file needs.
    #[test]
    fn the_last_reference_goes_with_nothing_held() {
        let _g = scans();
        let (vp, obj, _) = dirty(1);
        vp.during_write(move || {
            while vp.usecount() > 2 {
                crate::vm::vnode::VnodeOps::vrele(vp);
            }
        });
        let seen = std::sync::Arc::new(std::sync::Mutex::new(None));
        let (see, uvn) = (seen.clone(), obj.uvn().expect("a vnode object"));
        vp.at_last_vrele(move || {
            let free = uvn.object().lock().status() == 0;
            let w = uvn.object().lock().try_write();
            let busy = w.is_some_and(|_w| {
                crate::vm::page::uvm_pagelookup(uvn.object(), 0)
                    .is_none_or(|pg| pg.flags() & PG_BUSY != 0)
            });
            *see.lock().expect("a lock") = Some((free, busy));
        });
        assert_eq!(gain(100, 0), written(1));
        assert_eq!(vp.usecount(), 0);
        assert_eq!(*seen.lock().expect("a lock"), Some((true, false)));
        crate::vm::vnode::VnodeOps::vref(vp);
        gone(vp, &obj);
    }

    /// The pages of an object that is being taken down are its flush's, and one past the end of
    /// its file nobody's: a scan passes them.
    #[test]
    fn a_scan_passes_the_dirty_pages_it_may_not_write() {
        let _g = scans();
        // Page 1 is clean and in use, so that no write takes 0 and 2 together.
        let (vp, obj, pages) = dirty(3);
        let w = obj.lock().write();
        pages[1].set_bits(PG_CLEAN);
        uvm_pageactivate(pages[1], owner_of(&obj));
        drop(w);
        let uvn = obj.uvn().expect("a vnode object");
        vp.recycle(true);
        assert_eq!(gain(100, 0), freed(0));
        vp.recycle(false);

        uvn.resize_test(PAGE_SIZE as Voff);
        pages[0].set_bits(PG_BUSY);
        assert_eq!(gain(100, 0), freed(0));
        pages[0].clear_bits(PG_BUSY);
        uvn.resize_test(3 * PAGE_SIZE as Voff);
        assert_eq!(vp.nwrites(), 0);
        assert_eq!(pages[2].flags() & DIRTY_BITS, PQ_INACTIVE);

        // The flush writes page 0 when the daemon comes by, which takes the clean one alone.
        let (told, tell) = std::sync::mpsc::channel();
        vp.during_write(move || {
            let r = gain(100, 0);
            let _ = told.send((r, vp.nwrites()));
        });
        gone(vp, &obj);
        assert_eq!(tell.try_recv(), Ok((freed(1), 0)));
        assert_eq!(vp.nwrites(), 2);
        assert!(is_new(vp, 0) && is_new(vp, 2));
    }

    /// The object may change while a put has it unlocked, so each of the pages that are tried one
    /// by one is asked for again: none is written once the object is being taken down (its
    /// vnode is locked by who does it), nor one past the end of a file cut short meanwhile.
    #[test]
    fn a_page_tried_again_alone_is_looked_at_again() {
        let _g = scans();
        crate::vm::pager::tests::seed_segments();
        for cut in [false, true] {
            let (vp, obj, pages) = dirty(4);
            let uvn = obj.uvn().expect("a vnode object");
            vp.refuse_pages(&[1], Errno::ENOSPC);
            let _ = vp.take_asked();
            vp.during_write(move || {
                if cut {
                    uvn.resize_test(PAGE_SIZE as Voff);
                } else {
                    uvn.terminating_test(true);
                }
            });
            // All together; and then the first alone, if that one is still the file's.
            let (asked, first) = (1 + u32::from(cut), i64::from(cut));
            assert_eq!(gain(100, 0).written, first, "cut: {cut}");
            assert_eq!((vp.take_asked(), vp.nlocked()), (asked, 0), "cut: {cut}");
            assert!(pages.iter().all(|pg| pg.flags() & PG_BUSY == 0));
            uvn.terminating_test(false);
            uvn.resize_test(4 * PAGE_SIZE as Voff);
            vp.refuse_pages(&[], Errno::ENOSPC);
            gone(vp, &obj);
        }
    }

    /// With none of the pager's reserved segments left no page is written, and the scan ends.
    #[test]
    fn a_scan_ends_when_it_can_map_no_page() {
        let _g = scans();
        crate::vm::pager::tests::seed_segments();
        testpd::be_the_daemon(true);
        let mut taken = Vec::new();
        while uvm_pseg_reserve_available() > 0 {
            taken.push(crate::vm::pager::uvm_pseg_get(0).expect("a segment"));
        }
        let (vp, obj, _) = dirty(1);
        let (their, other, clean) = file(1);
        deactivate(&other, &clean);
        let was = UVMEXP.swpskip.load(Ordering::Relaxed);
        assert_eq!(gain(100, 0), freed(0));
        assert_eq!(UVMEXP.swpskip.load(Ordering::Relaxed) - was, 1);
        assert_eq!(vp.nwrites(), 0);
        for va in taken {
            crate::vm::pager::uvm_pseg_release(va);
        }
        assert_eq!(
            gain(100, 0),
            Gain {
                freed: 1,
                written: 1
            }
        );
        gone(vp, &obj);
        gone(their, &other);
    }

    /// The whole of it: no page left but those of a file nobody looks at any more, a thread
    /// that needs one, and the daemon's turns until it has it.
    #[test]
    fn a_get_is_served_with_another_file_s_pages() {
        let _g = scans();
        let (was, old, pages) = file(64);
        for pg in pages.iter().step_by(2) {
            pg.clear_bits(PG_CLEAN); // these it has to write first, one at a time
        }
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
        let uvn = obj.uvn().expect("a vnode object");
        assert!(woken && pg.owned_by_object(uvn.object()));
        assert!(pg.vnode_object().is_some_and(|u| core::ptr::eq(u, uvn)));
        assert!(old.npages() < 64);
        assert!(pages.iter().any(|p| !p.has_owner()));
        uvm_pmr_freepageq(&taken);
        uvm_pmr_freepageq(&more);
        gone(was, &old);
        gone(new, &obj);
    }

    /// The three limits.
    fn limits() -> [i32; 3] {
        [&UVMEXP.freemin, &UVMEXP.freetarg, &UVMEXP.wiredmax].map(|c| c.load(Ordering::Relaxed))
    }

    /// The limits are set when [`start`] makes the daemon's thread, whenever that runs first:
    /// until then nothing could be wired (a `sysctl(2)` of init's was `ENOMEM`).
    #[test]
    fn the_limits_are_there_before_the_daemon_has_run() {
        let _g = crate::testutil::pages_install(4 << 20);
        for c in [&UVMEXP.freemin, &UVMEXP.freetarg, &UVMEXP.wiredmax] {
            c.store(0, Ordering::Relaxed);
        }
        let mut at_create = [0; 3];
        // The thread is made, and does not run.
        let made = start_with(|| {
            at_create = limits();
            Ok(())
        });
        assert_eq!(made, Ok(()));
        let (npages, reserve) = (
            UVMEXP.npages.load(Ordering::Relaxed),
            UVMEXP.reserve_kernel.load(Ordering::Relaxed),
        );
        assert!(at_create.iter().all(|&l| l > 0), "{at_create:?}");
        assert_eq!(<[i32; 3]>::from(tune(npages, reserve)), at_create);
        assert_eq!((limits(), at_create[2]), (at_create, npages / 3));
        assert_eq!(pagedaemon_word(), 0);

        // The daemon's own changes nothing.
        uvmpd_tune();
        assert_eq!(limits(), at_create);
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

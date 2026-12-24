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
//! Status: `wip` (LZ's): the wait for memory ([`uvm_wait`]), the tuning ([`uvmpd_tune`]) and
//! the daemon's thread ([`uvm_pageout`]) with what it takes back from the buffer cache and the
//! page cache, not yet the scan of the page queues.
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
//! - No scan of the page queues yet (`uvmpd_scan`).
//! - No `aiodoned` thread (`uvm_aiodone_daemon`): it finishes swap's asynchronous writes, and
//!   there is no swap device. `drmbackoff` has no driver here.
//!
//!   What it must keep when it comes: it writes a page back with `PGO_NOWAIT`, and one whose
//!   vnode is locked it lets go, dirty, for another time. `vm::vnode` has a thread wait for a
//!   busy page with that page's vnode locked, because who has the page busy never waits for
//!   the vnode; a daemon that did would hang them both (rows 1004 and 1050 of
//!   docs/OPENBSD_BUGS.md).
//!
//! ## Redesign
//! - LZ's `bsd` module moved into the kernel crate whole (N3.5 S1, the N3 exit with the
//!   daemon a visible stub, the main session's decision of 2026-10-18); nothing else changed.

use core::sync::atomic::{AtomicI32, AtomicUsize, Ordering};

use hal::arch::current::param::PAGE_SHIFT;
use hal::sync::sleep::{INFSLP, PVM, cold, curproc_word, sched_pause, tsleep_nsec, wakeup};
use hal::vm::uvmexp::UVMEXP;
use sysdefs::base::errno::Errno;

use super::page::pagedaemon_chan;
use super::pmemrange::{uvm_lock_fpageq, uvm_pmr_cache_drain};
use crate::base::prf::printf;
use crate::fs::bio::{bufbackoff, bufbackoff_last, bufpages_deficit};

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
    let free = || i64::from(UVMEXP.free.load(Ordering::Relaxed));

    // How many pages do we need to free during this round?
    let fs = uvm_lock_fpageq();
    let mut shortage =
        i64::from(UVMEXP.freetarg.load(Ordering::Relaxed)) - free() + bufpages_deficit();
    drop(fs);

    // Reclaim pages from the buffer cache if possible.
    let size = ROUND + shortage.max(0);
    let mut got = bufbackoff(size * 2) as i64;
    shortage -= got;
    if shortage > 0 {
        got += i64::from(uvm_pmr_cache_drain());
    }

    // if there's any free memory to be had, wake up any waiters. (No pageout is ever under way
    // here: `uvmexp.paging` counts swap's.)
    let fs = uvm_lock_fpageq();
    wakeup(&raw const UVMEXP.free);
    drop(fs);
    got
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

    use hal::arch::current::param::PAGE_SIZE;

    use super::super::pmemrange::uvm_pmr_freepageq;
    use super::testpd::take_all_memory;
    use super::*;
    use crate::fs::bio::{BCSTATS, brelse, getblk};
    use crate::testutil::{BufTestVnode, bufcache_install};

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

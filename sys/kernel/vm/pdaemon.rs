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
//! Status: `wip` (LZ's): the wait for memory ([`uvm_wait`]) and the tuning ([`uvmpd_tune`]),
//! not yet the daemon that answers it.
//!
//! ## Deviations
//! - `uvmpd_tune` runs from `main` instead of from the page daemon's first loop (LZ's).
//! - [`uvm_wait`] does not sleep for ever: a second without one page freed anywhere, and
//!   without a round of the page daemon's, says that the daemon is waiting too, and the waiter
//!   takes clean buffers back itself ([`bufbackoff_last`]), below the buffer cache's low water
//!   mark if need be. The C leaves both asleep: the waiter may hold the buffer, or the lock,
//!   that the daemon's write needs (row 1082 of docs/OPENBSD_BUGS.md). The daemon's own
//!   emergency does the same before it says "deadlock detected". A process killed while it
//!   waits here goes on waiting, as in the C: it has to be given its page to leave the kernel.
//! - [`uvm_wait`] returns at once while nothing can sleep (`cold`, or after a panic).
//! - No page daemon yet (`uvm_pageout`, `uvmpd_scan`, `uvm_aiodone_daemon`).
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
use hal::sync::sleep::{PVM, cold, curproc_word, wakeup};
use hal::vm::uvmexp::UVMEXP;

use super::page::pagedaemon_chan;
use super::pmemrange::uvm_lock_fpageq;
use crate::base::prf::printf;
use crate::fs::bio::{bufbackoff, bufbackoff_last};

/// `MSEC_TO_NSEC(125)`: how long the page daemon pauses when it cannot get memory itself.
const DEADLOCK_NSEC: u64 = 125_000_000;

/// How long a thread waits for memory before it takes buffers back itself: far longer than a
/// round of the page daemon, which wakes every waiter at its end, so this passes only when the
/// daemon is waiting for something too (`## Deviations`).
const STUCK_NSEC: u64 = 1_000_000_000;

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
        let _ = bufbackoff_last();
    }
}

/// `uvmpd_tune`: tune paging parameters.
pub fn uvmpd_tune() {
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
    use super::*;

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

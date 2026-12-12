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
 * Copyright (c) 1994, 1995, 1997 Charles M. Hannum.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgement:
 *	This product includes software developed by Charles M. Hannum.
 * 4. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission.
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
 * Originally written by Julian Elischer (julian@dialix.oz.au)
 * Detailed SCSI error printing Copyright 1997 by Matthew Jacob.
 */
/* </LICENSES> */

/* <CODE> */
//! The SCSI midlayer's common code: the I/O pools that meter an adapter's openings and the
//! handlers that wait on them, the allocation of transfers (`scsi_xs_get`/`scsi_xs_put`),
//! their execution (`scsi_xs_exec`, `scsi_done`, `scsi_xs_sync`), the error and sense
//! interpretation every device driver shares, and the commands every SCSI device answers
//! (TEST UNIT READY, INQUIRY, READ CAPACITY, MODE SENSE/SELECT, PREVENT ALLOW, START STOP,
//! REPORT LUNS).
//!
//! Upstream: sys/scsi/scsi_base.c @ 3ce1f3f79392
//! LZ: sys/scsi/scsi_base.rs@e8249449d905
//!
//! How a transfer flows: a device driver either asks for one synchronously with
//! [`scsi_xs_get`] (which may sleep for an opening of its link and of the adapter's pool) or
//! queues its [`ScsiXshandler`] with [`scsi_xsh_add`], whose function is later called with
//! a ready transfer. It fills `cmd`/`cmdlen` and the data, then either sets `done` and calls
//! [`scsi_xs_exec`], or calls [`scsi_xs_sync`], which sleeps (or, with `SCSI_NOSLEEP`, makes
//! the adapter poll) until the adapter has given the transfer back with [`scsi_done`],
//! retries while the error says `ERESTART`, and returns the transfer with its errno.
//! [`scsi_xs_put`] gives the transfer, the opening and the link's slot back.
//!
//! ## Deviations
//! - `scsi_xfer_pool` is a `BoxPool` without `pool_setlowat(8)` and `pool_prime(8)`: `hal`'s
//!   pools have neither yet, so `vmstat -m`'s "scxspl" row would show its minimum pages and
//!   its primed pages as 0 at the flip (N7.4f), where the C shows the eight items' pages. An
//!   open question for the user (a `hal` method before the flip); `bsd`'s copy keeps them
//!   until then.
//! - `scsi_plug_pool`, `scsi_req_probe`, `scsi_req_detach` and their tasks are `scsiconf.c`'s
//!   half's (N7.4a2): they call `scsi_probe` and `scsi_detach`.
//! - `SCSIDEBUG` is not configured: the `SC_DEBUG`, `SC_DEBUG_SENSE` and `#ifdef SCSIDEBUG`
//!   sites are comments, and the debug-only functions at the end of the C file
//!   (`scsi_show_*`, the `flagnames`/`quirknames`/`devicetypenames`/`scsidebug_*` tables)
//!   are not ported. `SCSI_DELAY` is not configured either. `SCSITERSE` is the cargo feature
//!   `scsiterse`.
//! - Functions returning 0 or an errno return `Result<(), Errno>`; `Err(ERESTART)` from an
//!   `interpret_sense` or [`scsi_delay`] means "retry", as the C's `ERESTART`.
//! - The movers' mutex (`struct scsi_io_mover`'s) is the pool's: a mover waits while its
//!   handler is linked on a queue and is given its io (or none) by being unlinked under the
//!   pool's mutex, with a `wakeup_one` on the handler's address ("scsiiomv").
//! - `scsi_link_shutdown` and `scsi_iopool_destroy` give the waiting movers their `NULL`
//!   at once, under the pool's mutex, where the C gives it after the mutex is left (and,
//!   for the link, after `pending` drained): a mover only returns `NULL` from it.
//! - A handler of the pool's queue whose kind is a transfer handler is given its transfer
//!   from the pool's mutex: `scsi_xs_io`'s `pool_get(PR_NOWAIT)` runs under it, so a failure
//!   puts the handler back on its link's queue before anyone else sees it (the C's
//!   `scsi_xsh_ioh` re-adds it after the fact). The printf "scsi_xfer pool exhausted!" stays.
//! - `scsi_xs_get` returns `NULL` when the link starts dying between its first check and the
//!   queueing of its mover (the C's `scsi_xsh_add` returns 0 then, and its `scsi_move` would
//!   sleep for ever; the kernel lock makes it unreachable there).
//! - `scsi_xs_put` panics when the transfer holds no io (the C would pass NULL on).
//! - [`scsi_xsh_clear`] is new: it drops the owner a driver gave [`scsi_xsh_set`] (a softc
//!   that holds its own handler), for the driver's detach after [`scsi_xsh_del`].
//!
//! ## Redesign
//! - N7.4a1: the pool's mutex owns the queues of handlers and the link's `running` and
//!   `pending` (`kernel::dev::scsi::scsiconf`'s redesign); a handler at the head of the pool's
//!   queue is dispatched in one critical section (`scsi_ioh_deq` and the mover's own mutex
//!   folded), its function called outside it with a clone of its owner. The kinds are an
//!   enum ([`IohKind`]): the handler-address compares and LZ's `is_xsh` flag go.
//! - Waiting is being linked: the movers of [`scsi_io_get`] and [`scsi_xs_get`] are
//!   handlers pinned on the caller's stack, made and bound only when the caller has to wait.
//! - Transfers are boxes ([`XsBox`]) that move (U97): `scsi_xs_get` gives one, `scsi_xs_put`
//!   takes it back; the adapter's `scsi_cmd` and `scsi_done` move it.

use core::pin::{Pin, pin};
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

use hal::cpu::intr::IPL_BIO;
use hal::ds::pin::project;
use hal::mem::malloc::MArc;
use hal::mem::pool::{AnyArc, BoxPool, PR_NOWAIT, PR_WAITOK};
use hal::sync::klock::{kernel_lock, kernel_unlock};
use hal::sync::sleep::{PRIBIO, wakeup_one};

use crate::assert::kpanic;
use crate::base::prf::printf;
use crate::dev::device::M_DEVBUF;
use crate::dev::scsi::scsiconf::{
    IoSource, IohKind, LinkRef, PoolRef, RUNQ_IDLE, RUNQ_LINKQ, RUNQ_POOLQ, SCSI_IOPOOL_POISON,
    SCSI_NOSLEEP, SDEV_S_DYING, ScsiIo, ScsiIohFn, ScsiIohandler, ScsiIopool, ScsiLink, ScsiRunq,
    ScsiXfer, ScsiXshandler, XsBox, XshFn,
};

/// `scsi_xfer_pool`: the transfers.
static SCSI_XFER_POOL: BoxPool<ScsiXfer> = BoxPool::new();

/// `scsi_init`'s `static int scsi_init_done`.
static SCSI_INIT_DONE: AtomicBool = AtomicBool::new(false);

/// `scsi_init`: called when a scsibus is attached, to initialise the global data (once).
pub fn scsi_init() {
    if SCSI_INIT_DONE.swap(true, Ordering::Relaxed) {
        return;
    }
    // SCSI_DELAY (historical: older buses may need a moment to stabilize) is not configured.

    // Initialize the scsi_xfer pool; pool_setlowat(8) and pool_prime(8) wait for hal (the
    // module's deviations).
    let _ = SCSI_XFER_POOL.init(IPL_BIO, 0, "scxspl");
}

/// `scsi_pending_start`: counts one more runner of a queue in `running` (under its mutex);
/// whether the caller is the first, which runs the queue for every later one.
pub(crate) fn scsi_pending_start(running: &mut u32) -> bool {
    *running += 1;
    *running == 1
}

/// `scsi_pending_finish`: the runner is done; whether no one asked for another run meanwhile
/// (else `running` goes back to 1 and the runner runs the queue again).
pub(crate) fn scsi_pending_finish(running: &mut u32) -> bool {
    *running -= 1;
    if *running > 0 {
        *running = 1;
        return false;
    }
    true
}

/// `scsi_iopool_init(iopl, iocookie, io_get, io_put)`: a pool of the openings `src` hands
/// out (`None`: `scsi_default_get`/`scsi_default_put`, an opening per command), counted,
/// allocated with `mflags` (`M_DEVBUF`); `None` when `malloc` fails.
pub fn scsi_iopool_init(
    src: Option<alloc::boxed::Box<dyn IoSource>>,
    mflags: i32,
) -> Option<PoolRef> {
    MArc::new(M_DEVBUF, mflags, ScsiIopool::new(src))
}

/// `scsi_iopool_get`: an io from the pool's source, under the kernel lock.
fn scsi_iopool_get(iopl: &ScsiIopool) -> Option<ScsiIo> {
    kernel_lock();
    let io = match &iopl.src {
        Some(src) => src.io_get(),
        None => scsi_default_get(),
    };
    kernel_unlock();
    io
}

/// `scsi_iopool_put`: an io given back to the pool's source, under the kernel lock.
fn scsi_iopool_put(iopl: &ScsiIopool, io: ScsiIo) {
    kernel_lock();
    match &iopl.src {
        Some(src) => src.io_put(io),
        None => scsi_default_put(io),
    }
    kernel_unlock();
}

/// `scsi_iopool_destroy`: the pool goes; the movers waiting on it get no io.
pub fn scsi_iopool_destroy(iopl: &ScsiIopool) {
    let mut g = iopl.q.lock();
    loop {
        let (chan, mover) = {
            let Some(e) = iopl.queue.first(&g) else {
                break;
            };
            e.set_q_state(RUNQ_IDLE);
            e.io.store(0, Ordering::Relaxed);
            let mover = matches!(e.bound().kind, IohKind::IoMover);
            #[cfg(feature = "diagnostic")]
            if !mover {
                kpanic(format_args!("scsi_iopool_destroy: scsi_iohandler on pool"));
            }
            (ptr::from_ref(e), mover)
        };
        iopl.queue.remove_first(&mut g);
        if mover {
            wakeup_one(chan);
        }
    }
}

/// `scsi_default_get`: the io of a pool without a source, always there.
pub fn scsi_default_get() -> Option<ScsiIo> {
    Some(SCSI_IOPOOL_POISON)
}

/// `scsi_default_put`: the io of a pool without a source, given back.
pub fn scsi_default_put(io: ScsiIo) {
    #[cfg(feature = "diagnostic")]
    if io != SCSI_IOPOOL_POISON {
        kpanic(format_args!("unexpected opening returned"));
    }
    let _ = io;
}

/// `scsi_ioh_set(ioh, iopl, handler, cookie)`: binds an external handler (mpi(4)'s) to its
/// pool, its function and its owner, once.
pub fn scsi_ioh_set(ioh: &ScsiIohandler, iopl: &PoolRef, handler: ScsiIohFn, owner: AnyArc) {
    if !ioh.bind(iopl, IohKind::Handler(handler), Some(owner)) {
        kpanic(format_args!("scsi_ioh_set: handler set again"));
    }
}

/// `scsi_ioh_add`: queues the handler on its pool for the next io; whether it was idle.
pub fn scsi_ioh_add(ioh: Pin<&ScsiIohandler>) -> bool {
    let iopl = &ioh.bound().pool;
    let rv = {
        let mut g = iopl.q.lock();
        match ioh.q_state() {
            RUNQ_IDLE => {
                iopl.queue.insert_tail(&mut g, ioh);
                ioh.set_q_state(RUNQ_POOLQ);
                true
            }
            #[cfg(feature = "diagnostic")]
            RUNQ_POOLQ => false,
            #[cfg(feature = "diagnostic")]
            state => kpanic(format_args!("scsi_ioh_add: unexpected state {state}")),
            #[cfg(not(feature = "diagnostic"))]
            _ => false,
        }
    };

    // lets get some io up in the air
    scsi_iopool_run(iopl);

    rv
}

/// `scsi_ioh_del`: takes the handler off its pool's queue; whether it was on it.
pub fn scsi_ioh_del(ioh: &ScsiIohandler) -> bool {
    let iopl = &ioh.bound().pool;
    let mut g = iopl.q.lock();
    match ioh.q_state() {
        RUNQ_POOLQ => {
            iopl.queue.remove(&mut g, ioh);
            ioh.set_q_state(RUNQ_IDLE);
            true
        }
        #[cfg(feature = "diagnostic")]
        RUNQ_IDLE => false,
        #[cfg(feature = "diagnostic")]
        state => kpanic(format_args!("scsi_ioh_del: unexpected state {state}")),
        #[cfg(not(feature = "diagnostic"))]
        _ => false,
    }
}

/// What `scsi_iopool_run` does with an io once the pool's mutex is left.
enum Dispatched {
    /// The queue was empty: the io goes back.
    Empty,
    /// A mover was given it under the mutex.
    Moved,
    /// A transfer handler's function, with its owner and its transfer.
    Xsh(XshFn, AnyArc, XsBox),
    /// No transfer for the handler: the io goes back, the handler was put back on its link's
    /// queue (`scsi_xsh_ioh`'s failure).
    XsFailed(LinkRef),
    /// An external handler's function, with its owner and the io.
    Handler(ScsiIohFn, AnyArc, ScsiIo),
}

/// `scsi_ioh_deq` and the handler's call: the head of the pool's queue gets `io`, in one
/// critical section (the module's redesign).
fn scsi_ioh_dispatch(iopl: &ScsiIopool, io: ScsiIo) -> Dispatched {
    /// What the head of the queue turned out to be, its borrow ended.
    enum Head {
        Mover(*const ScsiIohandler),
        Xsh(XshFn, AnyArc, Option<XsBox>, LinkRef),
        Handler(ScsiIohFn, AnyArc),
    }

    let mut g = iopl.q.lock();
    let head = {
        let Some(e) = iopl.queue.first(&g) else {
            return Dispatched::Empty;
        };
        let b = e.bound();
        let owner = || match b.owner.get(&g) {
            Some(o) => o.clone(),
            None => kpanic(format_args!("scsi_iohandler: no owner")),
        };
        match &b.kind {
            IohKind::IoMover | IohKind::XsMover(_) => {
                e.io.store(io.0, Ordering::Relaxed);
                e.set_q_state(RUNQ_IDLE);
                Head::Mover(ptr::from_ref(e))
            }
            IohKind::Xsh(link, f) => {
                // scsi_xs_io(xsh->link, io, SCSI_NOSLEEP)
                let xs = SCSI_XFER_POOL.get(PR_NOWAIT, || {
                    ScsiXfer::new(link.clone(), SCSI_NOSLEEP, Some(io))
                });
                e.set_q_state(if xs.is_some() { RUNQ_IDLE } else { RUNQ_LINKQ });
                Head::Xsh(*f, owner(), xs, link.clone())
            }
            IohKind::Handler(f) => {
                e.set_q_state(RUNQ_IDLE);
                Head::Handler(*f, owner())
            }
        }
    };
    match head {
        Head::Mover(chan) => {
            // scsi_move_done, under the pool's mutex: the io was stored, the mover unlinked.
            iopl.queue.remove_first(&mut g);
            wakeup_one(chan);
            Dispatched::Moved
        }
        Head::Xsh(f, owner, Some(xs), _) => {
            iopl.queue.remove_first(&mut g);
            Dispatched::Xsh(f, owner, xs)
        }
        Head::Xsh(_, _, None, link) => {
            // scsi_xs_io's failure: scsi_link_close's pending--, then scsi_xsh_add.
            let lp = link.link_pool();
            let lq = lp.lq.get_mut(&mut g);
            lq.pending -= 1;
            let drained = lq.pending == 0;
            let dying = link.state_isset(SDEV_S_DYING);
            if dying && drained {
                wakeup_one(ptr::from_ref(&lp.lq));
            }
            if dying {
                if let Some(e) = iopl.queue.first(&g) {
                    e.set_q_state(RUNQ_IDLE);
                }
                iopl.queue.remove_first(&mut g);
            } else {
                iopl.queue.move_first_to(&mut g, &link.queue);
            }
            Dispatched::XsFailed(link)
        }
        Head::Handler(f, owner) => {
            iopl.queue.remove_first(&mut g);
            Dispatched::Handler(f, owner, io)
        }
    }
}

/// `scsi_iopool_run`: hands the pool's free ios to the handlers on its queue, in order, until
/// either runs out; one runner at a time, the others counted in `running`.
pub fn scsi_iopool_run(iopl: &ScsiIopool) {
    if !scsi_pending_start(&mut iopl.q.lock().running) {
        return;
    }
    loop {
        loop {
            // scsi_ioh_pending
            {
                let g = iopl.q.lock();
                if iopl.queue.is_empty(&g) {
                    break;
                }
            }
            let Some(io) = scsi_iopool_get(iopl) else {
                break;
            };
            match scsi_ioh_dispatch(iopl, io) {
                Dispatched::Empty => {
                    scsi_iopool_put(iopl, io);
                    break;
                }
                Dispatched::Moved => {}
                Dispatched::Xsh(f, owner, xs) => f(owner, xs),
                Dispatched::XsFailed(link) => {
                    scsi_io_put(iopl, io);
                    printf(format_args!("scsi_xfer pool exhausted!\n"));
                    scsi_xsh_runqueue(&link);
                }
                Dispatched::Handler(f, owner, io) => f(owner, Some(io)),
            }
        }
        if scsi_pending_finish(&mut iopl.q.lock().running) {
            break;
        }
    }
}

/// `scsi_move`: waits until the mover's handler was given its io (it is unlinked), and
/// returns it.
fn scsi_move(m: &ScsiIohandler) -> Option<ScsiIo> {
    let iopl = &m.bound().pool;
    let mut g = iopl.q.lock();
    while m.entry.is_linked() {
        // An uninterruptible sleep without a timeout ends only with the wakeup.
        let _ = g.sleep(ptr::from_ref(m), PRIBIO, "scsiiomv");
    }
    let io = m.io.load(Ordering::Relaxed);
    drop(g);
    (io != 0).then_some(ScsiIo(io))
}

/// `scsi_io_get`: an io from the pool, sleeping for one unless `SCSI_NOSLEEP`.
pub fn scsi_io_get(iopl: &PoolRef, flags: i32) -> Option<ScsiIo> {
    // try and sneak an io off the backend immediately
    if let Some(io) = scsi_iopool_get(iopl) {
        return Some(io);
    }
    if flags & SCSI_NOSLEEP != 0 {
        return None;
    }

    // otherwise sleep until we get one
    let m = pin!(ScsiIohandler::new());
    let _ = m.bind(iopl, IohKind::IoMover, None);
    scsi_ioh_add(m.as_ref());
    scsi_move(&m)
}

/// `scsi_io_put`: gives an io back and runs the pool's queue.
pub fn scsi_io_put(iopl: &ScsiIopool, io: ScsiIo) {
    scsi_iopool_put(iopl, io);
    scsi_iopool_run(iopl);
}

/// `scsi_xsh_set(xsh, link, handler)`: binds a driver's transfer handler to its link, its
/// function and its owner (the driver's softc, which [`scsi_xsh_clear`] lets go), once.
pub fn scsi_xsh_set(xsh: &ScsiXshandler, link: &LinkRef, handler: XshFn, owner: AnyArc) {
    let kind = IohKind::Xsh(link.clone(), handler);
    if !xsh.ioh.bind(link.pool(), kind, Some(owner)) {
        kpanic(format_args!("scsi_xsh_set: handler set again"));
    }
}

/// Lets go of the owner [`scsi_xsh_set`] gave the handler (a softc that holds its own
/// handler), for the driver's detach after [`scsi_xsh_del`]. The module's deviations.
pub fn scsi_xsh_clear(xsh: &ScsiXshandler) {
    let Some(b) = xsh.ioh.bind.get() else {
        return;
    };
    let old = {
        let mut g = b.pool.q.lock();
        b.owner.get_mut(&mut g).take()
    };
    drop(old);
}

/// The link of a transfer handler.
fn scsi_xsh_link(ioh: &ScsiIohandler) -> &LinkRef {
    match &ioh.bound().kind {
        IohKind::Xsh(link, _) | IohKind::XsMover(link) => link,
        _ => kpanic(format_args!("scsi_xshandler: not a transfer handler")),
    }
}

/// Queues a transfer handler (or `scsi_xs_get`'s mover) on its link's queue if it is idle and
/// the link is not dying; whether it was queued (`scsi_xsh_add` before its run).
fn scsi_xsh_enqueue(link: &ScsiLink, ioh: Pin<&ScsiIohandler>) -> bool {
    if link.state_isset(SDEV_S_DYING) {
        return false;
    }
    let mut g = link.pool().q.lock();
    if ioh.q_state() != RUNQ_IDLE {
        return false;
    }
    link.queue.insert_tail(&mut g, ioh);
    ioh.set_q_state(RUNQ_LINKQ);
    true
}

/// `scsi_xsh_add`: queues the driver's handler for a transfer of its link; whether it was
/// idle.
pub fn scsi_xsh_add(xsh: Pin<&ScsiXshandler>) -> bool {
    let ioh = project(xsh, |x| &x.ioh);
    let link = scsi_xsh_link(&ioh);
    let rv = scsi_xsh_enqueue(link, ioh);

    // lets get some io up in the air
    scsi_xsh_runqueue(link);

    rv
}

/// `scsi_xsh_del`: takes the driver's handler off whichever queue it is on; whether it was
/// on one.
pub fn scsi_xsh_del(xsh: &ScsiXshandler) -> bool {
    let ioh = &xsh.ioh;
    let link = scsi_xsh_link(ioh);
    let lp = link.link_pool();
    let mut g = lp.pool.q.lock();
    let rv = match ioh.q_state() {
        RUNQ_IDLE => false,
        RUNQ_LINKQ => {
            link.queue.remove(&mut g, ioh);
            true
        }
        RUNQ_POOLQ => {
            lp.pool.queue.remove(&mut g, ioh);
            let lq = lp.lq.get_mut(&mut g);
            lq.pending -= 1;
            if link.state_isset(SDEV_S_DYING) && lq.pending == 0 {
                wakeup_one(ptr::from_ref(&lp.lq));
            }
            true
        }
        state => kpanic(format_args!("unexpected xsh state {state}")),
    };
    ioh.set_q_state(RUNQ_IDLE);
    rv
}

/// `scsi_xsh_runqueue`: moves the link's handlers to its pool's queue while it has openings,
/// then runs the pool; one runner at a time, as `scsi_iopool_run`.
fn scsi_xsh_runqueue(link: &ScsiLink) {
    let lp = link.link_pool();
    let iopl = &lp.pool;
    {
        let mut g = iopl.q.lock();
        if !scsi_pending_start(&mut lp.lq.get_mut(&mut g).running) {
            return;
        }
    }
    loop {
        let mut runq = false;
        {
            let mut g = iopl.q.lock();
            while !link.state_isset(SDEV_S_DYING) && lp.lq.get(&g).pending < link.openings() {
                match link.queue.first(&g) {
                    Some(e) => e.set_q_state(RUNQ_POOLQ),
                    None => break,
                }
                lp.lq.get_mut(&mut g).pending += 1;
                link.queue.move_first_to(&mut g, &iopl.queue);
                runq = true;
            }
        }
        if runq {
            scsi_iopool_run(iopl);
        }
        let mut g = iopl.q.lock();
        if scsi_pending_finish(&mut lp.lq.get_mut(&mut g).running) {
            break;
        }
    }
}

/// `scsi_xs_get`: a transfer for `link`, sleeping for an opening of the link and an io of its
/// pool unless `SCSI_NOSLEEP`; `None` when the link is dying or nothing is free.
pub fn scsi_xs_get(link: &LinkRef, flags: i32) -> Option<XsBox> {
    if link.state_isset(SDEV_S_DYING) {
        return None;
    }
    let iopl = link.pool();

    let io = if !scsi_link_open(link) {
        if flags & SCSI_NOSLEEP != 0 {
            return None;
        }
        // really custom xs handler to avoid scsi_xsh_ioh
        let m = pin!(ScsiIohandler::new());
        let _ = m.bind(iopl, IohKind::XsMover(link.clone()), None);
        if !scsi_xsh_enqueue(link, m.as_ref()) {
            return None;
        }
        scsi_xsh_runqueue(link);
        scsi_move(&m)?
    } else if let Some(io) = scsi_iopool_get(iopl) {
        io
    } else {
        if flags & SCSI_NOSLEEP != 0 {
            scsi_link_close(link);
            return None;
        }
        let m = pin!(ScsiIohandler::new());
        let _ = m.bind(iopl, IohKind::XsMover(link.clone()), None);
        scsi_ioh_add(m.as_ref());
        scsi_move(&m)?
    };

    scsi_xs_io(link, io, flags)
}

/// `scsi_link_shutdown`: the link is dying: its waiting movers get no io, and the caller
/// sleeps until every opening of the link came back ("pendxs").
pub fn scsi_link_shutdown(link: &LinkRef) {
    let lp = link.link_pool();
    let iopl = &lp.pool;
    let sleepers = pin!(ScsiRunq::new());
    let mut g = iopl.q.lock();

    loop {
        let (chan, mover) = {
            let Some(e) = link.queue.first(&g) else {
                break;
            };
            e.set_q_state(RUNQ_IDLE);
            e.io.store(0, Ordering::Relaxed);
            let mover = matches!(e.bound().kind, IohKind::XsMover(_));
            #[cfg(feature = "diagnostic")]
            if !mover {
                kpanic(format_args!("scsi_link_shutdown: scsi_xshandler on link"));
            }
            (ptr::from_ref(e), mover)
        };
        link.queue.remove_first(&mut g);
        if mover {
            wakeup_one(chan);
        }
    }

    // The link's movers on the pool's queue, in one walk; the pending they held goes.
    let mut gone: u16 = 0;
    iopl.queue.move_where(
        &mut g,
        usize::MAX,
        |e| match &e.bound().kind {
            IohKind::XsMover(l) if LinkRef::ptr_eq(l, link) => {
                gone += 1;
                true
            }
            #[cfg(feature = "diagnostic")]
            IohKind::Xsh(l, _) if LinkRef::ptr_eq(l, link) => {
                kpanic(format_args!("scsi_link_shutdown: scsi_xshandler on pool"))
            }
            _ => false,
        },
        &sleepers,
    );
    lp.lq.get_mut(&mut g).pending -= gone;
    loop {
        let chan = {
            let Some(e) = sleepers.first(&g) else {
                break;
            };
            e.set_q_state(RUNQ_IDLE);
            e.io.store(0, Ordering::Relaxed);
            ptr::from_ref(e)
        };
        sleepers.remove_first(&mut g);
        wakeup_one(chan);
    }

    while lp.lq.get(&g).pending > 0 {
        let _ = g.sleep(ptr::from_ref(&lp.lq), PRIBIO, "pendxs");
    }
}

/// `scsi_link_open`: takes one of the link's openings; whether one was free.
pub fn scsi_link_open(link: &ScsiLink) -> bool {
    let lp = link.link_pool();
    let mut g = lp.pool.q.lock();
    let openings = link.openings();
    let lq = lp.lq.get_mut(&mut g);
    if lq.pending < openings {
        lq.pending += 1;
        return true;
    }
    false
}

/// `scsi_link_close`: gives one of the link's openings back and runs its queue.
pub fn scsi_link_close(link: &ScsiLink) {
    let lp = link.link_pool();
    {
        let mut g = lp.pool.q.lock();
        let lq = lp.lq.get_mut(&mut g);
        lq.pending -= 1;
        if link.state_isset(SDEV_S_DYING) && lq.pending == 0 {
            wakeup_one(ptr::from_ref(&lp.lq));
        }
    }
    scsi_xsh_runqueue(link);
}

/// `scsi_xs_io`: the transfer for an opening and an io of `link`; `None` (both given back)
/// when the pool has no item.
fn scsi_xs_io(link: &LinkRef, io: ScsiIo, flags: i32) -> Option<XsBox> {
    let pflags = if flags & SCSI_NOSLEEP != 0 {
        PR_NOWAIT
    } else {
        PR_WAITOK
    };
    let xs = SCSI_XFER_POOL.get(pflags, || ScsiXfer::new(link.clone(), flags, Some(io)));
    if xs.is_none() {
        scsi_io_put(link.pool(), io);
        scsi_link_close(link);
    }
    xs
}

/// `scsi_xs_put`: gives the transfer back to its pool, its io to the link's pool and its
/// opening to the link.
pub fn scsi_xs_put(mut xs: XsBox) {
    let link = xs.take_link();
    let io = xs.io.take();
    drop(xs);
    let Some(link) = link else {
        kpanic(format_args!("scsi_xs_put: a transfer without a link"));
    };
    let Some(io) = io else {
        kpanic(format_args!("scsi_xs_put: a transfer without an io"));
    };
    scsi_io_put(link.pool(), io);
    scsi_link_close(&link);
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests for `scsi_base.rs`: the pending-start protocol, the pools and their handlers
    // (order, openings, the transfer handler, an exhausted transfer pool, the movers across
    // threads and a link's shutdown under them).
    use super::*;
    use crate::dev::scsi::scsiconf::{
        BusShared, SCSI_NOSLEEP, SCSI_RETRIES, SDEV_NO_ADAPTER_TARGET, ScsiAdapter, ScsiLink,
        ScsiXshandler,
    };
    use alloc::boxed::Box;
    use alloc::vec::Vec;
    use hal::mem::malloc::M_WAITOK;
    use std::sync::Mutex;

    pub(super) struct NullAdapter;

    impl ScsiAdapter for NullAdapter {
        fn scsi_cmd(&self, _xs: XsBox) {}
    }

    /// An io source with a free list.
    struct Src {
        free: Mutex<Vec<usize>>,
    }

    impl IoSource for Src {
        fn io_get(&self) -> Option<ScsiIo> {
            self.free.lock().expect("free").pop().map(ScsiIo)
        }
        fn io_put(&self, io: ScsiIo) {
            self.free.lock().expect("free").push(io.0);
        }
    }

    /// What the handlers were given.
    #[derive(Default)]
    struct Rec {
        ios: Mutex<Vec<Option<ScsiIo>>>,
        xss: Mutex<Vec<XsBox>>,
    }

    fn rec() -> (MArc<Rec>, AnyArc) {
        let r = MArc::new(M_DEVBUF, M_WAITOK, Rec::default()).expect("rec");
        (r.clone(), MArc::erase(r))
    }

    fn rec_ioh(owner: AnyArc, io: Option<ScsiIo>) {
        owner
            .downcast_ref::<Rec>()
            .expect("rec")
            .ios
            .lock()
            .expect("ios")
            .push(io);
    }

    fn rec_xsh(owner: AnyArc, xs: XsBox) {
        owner
            .downcast_ref::<Rec>()
            .expect("rec")
            .xss
            .lock()
            .expect("xss")
            .push(xs);
    }

    fn setup() {
        crate::testutil::install();
        scsi_init();
    }

    /// A link with `openings`, on a pool of `src` (`None`: an opening per command).
    pub(super) fn link_on(openings: u16, src: Option<Box<dyn IoSource>>) -> LinkRef {
        setup();
        let bus = BusShared {
            adapter: Box::new(NullAdapter),
            pool: None,
            adapter_xname: *b"fake0\0\0\0\0\0\0\0\0\0\0\0",
            quirks: 0,
            flags: 0,
            openings,
            buswidth: 8,
            adapter_target: SDEV_NO_ADAPTER_TARGET,
            luns: 8,
        };
        let bus = MArc::new(M_DEVBUF, M_WAITOK, bus).expect("bus");
        let link = LinkRef::new(ScsiLink::new(bus, 1, 0), M_WAITOK).expect("link");
        assert!(link.set_pool(scsi_iopool_init(src, M_WAITOK).expect("pool")));
        link
    }

    fn pending(link: &LinkRef) -> u16 {
        let lp = link.link_pool();
        let g = lp.pool.q.lock();
        lp.lq.get(&g).pending
    }

    fn empty_src() -> Option<Box<dyn IoSource>> {
        Some(Box::new(Src {
            free: Mutex::new(Vec::new()),
        }))
    }

    #[test]
    fn pending_start_and_finish() {
        let mut running = 0;
        assert!(scsi_pending_start(&mut running));
        assert!(!scsi_pending_start(&mut running));
        assert!(!scsi_pending_start(&mut running));
        assert_eq!(running, 3);
        // Others came: run again, counted as one.
        assert!(!scsi_pending_finish(&mut running));
        assert_eq!(running, 1);
        assert!(scsi_pending_finish(&mut running));
        assert_eq!(running, 0);
    }

    #[test]
    fn iopool_serves_handlers_in_queue_order() {
        setup();
        let iopl = scsi_iopool_init(empty_src(), M_WAITOK).expect("pool");
        let (r, owner) = rec();
        let h1 = pin!(ScsiIohandler::new());
        let h2 = pin!(ScsiIohandler::new());
        scsi_ioh_set(&h1, &iopl, rec_ioh, owner.clone());
        scsi_ioh_set(&h2, &iopl, rec_ioh, owner);
        assert!(scsi_ioh_add(h1.as_ref()));
        assert!(!scsi_ioh_add(h1.as_ref()));
        assert!(scsi_ioh_add(h2.as_ref()));
        assert!(r.ios.lock().expect("ios").is_empty());

        scsi_io_put(&iopl, ScsiIo(7));
        assert_eq!(*r.ios.lock().expect("ios"), [Some(ScsiIo(7))]);
        assert_eq!(h1.q_state(), RUNQ_IDLE);
        assert_eq!(h2.q_state(), RUNQ_POOLQ);
        scsi_io_put(&iopl, ScsiIo(8));
        assert_eq!(
            *r.ios.lock().expect("ios"),
            [Some(ScsiIo(7)), Some(ScsiIo(8))]
        );
        assert!(!scsi_ioh_del(&h2));

        // Taken off before an io came, a handler gets none.
        assert!(scsi_ioh_add(h1.as_ref()));
        assert!(scsi_ioh_del(&h1));
        scsi_io_put(&iopl, ScsiIo(9));
        assert_eq!(r.ios.lock().expect("ios").len(), 2);
        assert_eq!(scsi_io_get(&iopl, SCSI_NOSLEEP), Some(ScsiIo(9)));
        assert_eq!(scsi_io_get(&iopl, SCSI_NOSLEEP), None);
    }

    #[test]
    fn xs_get_and_put_account_for_the_openings() {
        let link = link_on(2, None);
        let a = scsi_xs_get(&link, SCSI_NOSLEEP).expect("a");
        let b = scsi_xs_get(&link, SCSI_NOSLEEP).expect("b");
        assert_eq!(pending(&link), 2);
        assert!(scsi_xs_get(&link, SCSI_NOSLEEP).is_none());
        assert_eq!(
            (a.retries, a.timeout, a.io),
            (SCSI_RETRIES, 10000, Some(SCSI_IOPOOL_POISON))
        );
        assert!(LinkRef::ptr_eq(a.link(), &link));
        scsi_xs_put(a);
        assert_eq!(pending(&link), 1);
        let c = scsi_xs_get(&link, SCSI_NOSLEEP).expect("c");
        scsi_xs_put(b);
        scsi_xs_put(c);
        assert_eq!(pending(&link), 0);

        // A dying link gives no transfer.
        link.state_set(SDEV_S_DYING);
        assert!(scsi_xs_get(&link, 0).is_none());
    }

    #[test]
    fn an_io_source_without_io_fails_a_nosleep_get() {
        let link = link_on(4, empty_src());
        assert!(scsi_xs_get(&link, SCSI_NOSLEEP).is_none());
        assert_eq!(pending(&link), 0);
        scsi_io_put(link.pool(), ScsiIo(3));
        let xs = scsi_xs_get(&link, SCSI_NOSLEEP).expect("xs");
        assert_eq!(xs.io, Some(ScsiIo(3)));
        scsi_xs_put(xs);
        assert_eq!(scsi_io_get(link.pool(), SCSI_NOSLEEP), Some(ScsiIo(3)));
    }

    #[test]
    fn xsh_handler_gets_a_transfer_when_an_opening_frees() {
        let link = link_on(1, None);
        let (r, owner) = rec();
        let xsh = pin!(ScsiXshandler::new());
        scsi_xsh_set(&xsh, &link, rec_xsh, owner);

        let first = scsi_xs_get(&link, SCSI_NOSLEEP).expect("first");
        assert!(scsi_xsh_add(xsh.as_ref()));
        assert!(!scsi_xsh_add(xsh.as_ref()));
        assert_eq!(xsh.ioh.q_state(), RUNQ_LINKQ);
        assert!(r.xss.lock().expect("xss").is_empty());

        scsi_xs_put(first);
        let got = r.xss.lock().expect("xss").pop().expect("handler ran");
        assert_eq!(got.flags, SCSI_NOSLEEP);
        assert!(LinkRef::ptr_eq(got.link(), &link));
        assert_eq!(xsh.ioh.q_state(), RUNQ_IDLE);
        assert_eq!(pending(&link), 1);
        scsi_xs_put(got);
        assert_eq!(pending(&link), 0);

        // Deleted from the link's queue, it gets nothing.
        let first = scsi_xs_get(&link, SCSI_NOSLEEP).expect("first");
        assert!(scsi_xsh_add(xsh.as_ref()));
        assert!(scsi_xsh_del(&xsh));
        assert!(!scsi_xsh_del(&xsh));
        scsi_xs_put(first);
        assert!(r.xss.lock().expect("xss").is_empty());
        scsi_xsh_clear(&xsh);
        assert_eq!(pending(&link), 0);
    }

    #[test]
    fn an_exhausted_transfer_pool_puts_the_handler_back() {
        let link = link_on(1, None);
        let (r, owner) = rec();
        let xsh = pin!(ScsiXshandler::new());
        scsi_xsh_set(&xsh, &link, rec_xsh, owner);
        let before = crate::testutil::printf_count("scsi_xfer pool exhausted!\n");

        crate::testutil::fail_pool("scxspl", 1);
        assert!(scsi_xsh_add(xsh.as_ref()));
        crate::testutil::fail_pool("scxspl", 0);

        // The first transfer failed, the handler went back to its link and got the next.
        assert_eq!(
            crate::testutil::printf_count("scsi_xfer pool exhausted!\n"),
            before + 1
        );
        let got = r.xss.lock().expect("xss").pop().expect("handler ran");
        assert_eq!(pending(&link), 1);
        scsi_xs_put(got);
        assert_eq!(pending(&link), 0);
        scsi_xsh_clear(&xsh);
    }

    #[test]
    fn a_mover_sleeps_for_an_io() {
        setup();
        let iopl = scsi_iopool_init(empty_src(), M_WAITOK).expect("pool");
        let waiter = {
            let iopl = iopl.clone();
            std::thread::spawn(move || scsi_io_get(&iopl, 0))
        };
        while {
            let g = iopl.q.lock();
            iopl.queue.is_empty(&g)
        } {
            std::thread::yield_now();
        }
        scsi_io_put(&iopl, ScsiIo(5));
        assert_eq!(waiter.join().expect("waiter"), Some(ScsiIo(5)));
    }

    #[test]
    fn a_link_shutdown_releases_its_movers() {
        let link = link_on(1, None);
        let held = scsi_xs_get(&link, SCSI_NOSLEEP).expect("held");
        let waiter = {
            let link = link.clone();
            std::thread::spawn(move || scsi_xs_get(&link, 0).is_none())
        };
        while {
            let g = link.pool().q.lock();
            link.queue.is_empty(&g)
        } {
            std::thread::yield_now();
        }
        link.state_set(SDEV_S_DYING);
        scsi_xs_put(held);
        scsi_link_shutdown(&link);
        assert!(waiter.join().expect("waiter"));
        assert_eq!(pending(&link), 0);
    }
}
/* </TESTS> */

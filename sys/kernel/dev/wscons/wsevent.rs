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
 * Copyright (c) 1996, 1997 Christopher G. Demetriou.  All rights reserved.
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
 *      This product includes software developed by Christopher G. Demetriou
 *	for the NetBSD Project.
 * 4. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission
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
 * Copyright (c) 1992, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * This software was developed by the Computer Systems Engineering group
 * at Lawrence Berkeley Laboratory under DARPA contract BG 91-66 and
 * contributed to Berkeley.
 *
 * All advertising materials mentioning features or use of this software
 * must display the following acknowledgement:
 *	This product includes software developed by the University of
 *	California, Lawrence Berkeley Laboratory.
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
 *	@(#)event.c	8.1 (Berkeley) 6/11/93
 */

/*
 * Copyright (c) 1992, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * This software was developed by the Computer Systems Engineering group
 * at Lawrence Berkeley Laboratory under DARPA contract BG 91-66 and
 * contributed to Berkeley.
 *
 * All advertising materials mentioning features or use of this software
 * must display the following acknowledgement:
 *	This product includes software developed by the University of
 *	California, Lawrence Berkeley Laboratory.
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
 *	@(#)event_var.h	8.1 (Berkeley) 6/11/93
 */
/* </LICENSES> */

/* <CODE> */
//! The `wscons_event` queue of the keyboard, mouse and mux drivers (`wsevent.c` with
//! `<dev/wscons/wseventvar.h>`): opening and closing a queue, the writers' put, the wakeup,
//! and the user-level interface to it, `read(2)` and `kqueue(2)` (a user cannot write an
//! event queue).
//!
//! Upstream: sys/dev/wscons/wsevent.c @ 3ce1f3f79392
//! Upstream: sys/dev/wscons/wseventvar.h @ 3ce1f3f79392
//! LZ: sys/dev/wscons/wsevent.rs@e8249449d905
//! LZ: sys/dev/wscons/wseventvar.rs@e8249449d905
//!
//! A [`Wseventvar`] is the ring of [`WsconsEvent`]s a reader of `/dev/wskbd*`, `/dev/wsmouse*`
//! or `/dev/wsmux*` gets. The drivers put events at the put index from interrupt context,
//! under the queue's mutex at `IPL_TTY` ([`Wseventvar::lock`], [`WsRing::push`]), and wake
//! the reader ([`Wseventvar::wsevent_wakeup`]), who takes them from the get index with
//! [`Wseventvar::wsevent_read`], sleeping (`PWSEVENT`, interruptible) while the ring is empty
//! unless the descriptor is non-blocking. The knote of [`wsevent_kqfilter`] is readable while
//! the ring is not empty, with the count of events as its data. The drivers are expected not
//! to place events in the queue above `spltty()`.
//!
//! ## Deviations
//! - `wsevent_read`'s race fixed (`## Redesign`, U68, the user's decision of 2026-12-09), with
//!   three differences a program could see, all part of U68:
//!   - On a faulting `uiomove` the C has already advanced `ws_get` past every event of the
//!     read, so all of them are lost; here only the chunk being copied is, and the events not
//!     yet taken stay in the ring for the next read.
//!   - A writer is refused longer while a full ring is read: the C frees every slot of the
//!     read at once, before its copy (`ws_get = get`, `wsevent.c:199-208`), so a writer's
//!     full test (`put == ws_get`, `wskbd.c:771`) passes again during the `uiomove`; here a
//!     slot is freed when its chunk is copied out of the ring, so a writer that comes during
//!     the copy of a read of more than [`WSEVENT_CHUNK`] events from a full ring finds fewer
//!     free slots (none until the first chunk is out), and the event it would have put is
//!     dropped as on any full ring.
//!   - A second read while one is copying its events out (two threads reading one
//!     descriptor) waits for it, where the C's could take the events that arrived after the
//!     first one's (`wsevent.c:199-205` moves `ws_get` past the first read's run before its
//!     copy); it gets them once the first one's run is out of the ring. A non-blocking
//!     read (`IO_NDELAY`) waits for that run too, as a blocking one does (the user's
//!     decision of 2026-12-10, V3): the C, which copies straight from the ring, has no such
//!     window, so `EWOULDBLOCK` stays what it is there, the answer for an empty queue only.
//!     So a non-blocking read may sleep here, which in the C it never does, and a signal
//!     that comes while it waits ends it with `EINTR` (or `ERESTART`), as it would a
//!     blocking one. Each read still gets one contiguous run, as the C's.
//! - [`Wseventvar::wsevent_init`]'s 1 (another thread initialised the queue while the
//!   allocation slept) is `Err(EBUSY)`, the error its callers turn it into; an `M_WAITOK`
//!   allocation that failed would be `ENOMEM` (as LZ's).
//! - The `DIAGNOSTIC` message of a second [`Wseventvar::wsevent_fini`] is behind the
//!   `diagnostic` feature (as LZ's).
//!
//! ## Redesign
//! - N7.9b1 (U59, U67, U68): written into the kernel beside `bsd`'s copy, which its drivers
//!   still use until they move (N7.9b3, N7.9b4); nothing calls this module yet but its tests.
//! - `struct wseventvar`'s `[m]` members (the ring `ws_q`, `ws_get`, `ws_put`, `ws_wanted`,
//!   `ws_async`) are a [`WsRing`] inside `ws_mtx`, a `Mutexed` at `IPL_TTY`: the slots are
//!   reached only through the guard ([`WsGuard`]), so LZ's `q_write`, `q_read` and
//!   `q_events` and their seven `unsafe` are gone. The ring is an `MArray` of `WSEVENT_QSIZE`
//!   events, allocated by [`Wseventvar::wsevent_init`] and freed by
//!   [`Wseventvar::wsevent_fini`] (outside the mutex), as the C's `mallocarray`/`free`.
//! - A relaxed mirror sits beside the mutex, written only with it held: `queued` (the events
//!   in the ring, refreshed when a [`WsGuard`] drops), which the read filter reads: its
//!   caller holds the mutex as the C's `MUTEX_ASSERT_LOCKED` says, but a filter has no guard
//!   to read through. `wsevent_init` and `wsevent_fini`, which the C lets read `ws_q` bare,
//!   take the mutex for it.
//! - The read is the C's race fixed (U68). The C advances `ws_get` under the mutex, leaves
//!   it, then `uiomove`s the slots it passed (`wsevent.c:199`, `:208`, `:210`, `:218`); a
//!   writer's full test (`put == ws_get`, `wskbd.c:771`) sees those slots free and may
//!   overwrite them while they are copied out (LZ keeps the race under a `// SAFETY:` that
//!   says no writer reaches them, `sys/dev/wscons/wsevent.rs:251` at LZ's pin). Here the
//!   reader takes the count the C would return (what the ring holds when the read starts, at
//!   most the request), then copies up to [`WSEVENT_CHUNK`] events (384 bytes, on its stack)
//!   out of the ring under the mutex, advances the get index, leaves the mutex, `uiomove`s
//!   the copy, and repeats until that count is moved: no byte is copied out of a slot a
//!   writer can reach. Readers are serialised (`read` in the ring, the waiters on their
//!   own channel), so a second read cannot take events from the middle of the first one's
//!   run: the flag is set where the C advances `ws_get` and cleared in the hold that takes
//!   the run's last chunk (or, after a fault, in one more hold). A read that does not fault returns the same events in the same order
//!   with the same short-read rule (a request rounded up to whole events, the last one cut
//!   by `uiomove` at the residual count, as the C's).
//! - The cost against the C: a read of n events holds the mutex ceil(n/16) times where the
//!   C holds it once, and copies 24 n bytes under it (one `uiomove` per chunk where the C
//!   makes one or two). It is the fix's price, the user's (U68); an N12 row if a benchmark
//!   shows it. A read that faults before its last chunk holds it once more, to let the next
//!   read in. `wsevent_init` holds the mutex twice (the open test, then the install) and
//!   `wsevent_fini` once where the C reads and writes the members bare (under the kernel
//!   lock of the open and close paths): the members are inside the lock now.
//! - `wsevent_wakeup` is a method; it holds the mutex twice (the klist's walk, then
//!   `ws_wanted`), as the C's `knote` and `mtx_enter`.
//! - `kn_hook` is the queue as a counted handle ([`Knote::set_hook_shared`]): the queue's
//!   owner keeps it in an `MArc` (the C embeds it in a softc and points at it, `me_evp`), so
//!   no knote outlives it; `wsevent_fini`'s `klist_invalidate` detaches them all as the C's.
//! - The writers' put is [`WsRing::push`] (`wskbd_deliver_event`'s and `wsmux_do_ioctl`'s
//!   `WSMUXIO_INJECTEVENT`'s: `false` when the ring is full). `wsmouse_input_sync` and
//!   `wstpad_tap_timeout` write a frame behind the put index and publish it at its end (the
//!   C's `struct evq_access`): [`WsRing::batch`] lends that run, under the one guard the
//!   whole frame is written in, where the C takes `ws_mtx` once to read `ws_put`, once per
//!   event to read `ws_get` and once to publish; a frame that does not fit is dropped with
//!   its [`WsBatch`]. The detach's dummy event (`wsmouse_detach`) is [`WsRing::put_dummy`].

use core::ops::{Deref, DerefMut};
use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering};

use hal::cpu::intr::IPL_TTY;
use hal::mem::malloc::{M_WAITOK, MArc, MArray};
use hal::sync::mutex::{Mutexed, MutexedGuard};
use hal::sync::sleep::{PCATCH, wakeup};
use hal::user::{bytes_of_mut, zeroed};
use sysdefs::base::errno::Errno;
use sysdefs::dev::wscons::io::WsconsEvent;
use sysdefs::file::event::{EVFILT_READ, Kevent};
use sysdefs::sig::signal::SIGIO;

use crate::assert::{kassert, kpanic};
use crate::dev::device::M_DEVBUF;
use crate::file::event::{
    FILTEROP_ISFD, FILTEROP_MPSAFE, Filter, Filterops, Klist, Knote, knote_modify, knote_process,
};
use crate::file::uio::UioMove;
use crate::fs::vnode::IO_NDELAY;
use crate::proc::ProcGlue;
use crate::sig::sigio::{SigioRef, pgsigio, sigio_free, sigio_init};

/// `WSEVENT_QSIZE`: the ring's size in events; should be a power of two so that `%` is fast
/// (may need tuning).
pub const WSEVENT_QSIZE: u32 = 256;

/// `PWSEVENT`: set just above `PSOCK`, which is just above `TTIPRI`, on the theory that mouse
/// and keyboard `user' input should be quick.
pub const PWSEVENT: i32 = 23;

/// The events [`Wseventvar::wsevent_read`] copies out of the ring per hold of its mutex (384
/// bytes on the reader's stack).
pub const WSEVENT_CHUNK: usize = 16;

/// Whether a read is taking its run of events out of the ring (the readers' serialisation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReadState {
    /// No read is.
    Idle,
    /// One is.
    Busy,
    /// One is, and another sleeps until it ends.
    BusyWanted,
}

/// The `[m]` members of `struct wseventvar`: the ring and its indices, under `ws_mtx`.
pub struct WsRing {
    /// `ws_q`: circular buffer (queue) of events, `WSEVENT_QSIZE` long; `None` while closed.
    q: Option<MArray<WsconsEvent>>,
    /// `ws_get`: get (read) index (modified synchronously).
    get: u32,
    /// `ws_put`: put (write) index (modified by interrupt).
    put: u32,
    /// `ws_wanted`: wake up on input ready.
    wanted: bool,
    /// `ws_async`: send `SIGIO` on input ready.
    async_: bool,
    /// A read is taking its run of events out of the ring, and whether another waits.
    read: ReadState,
}

impl WsRing {
    /// A closed ring, as the zeroed member of a softc is.
    const fn new() -> Self {
        Self {
            q: None,
            get: 0,
            put: 0,
            wanted: false,
            async_: false,
            read: ReadState::Idle,
        }
    }

    /// `ev->ws_q != NULL`.
    pub fn is_open(&self) -> bool {
        self.q.is_some()
    }

    /// The events in the ring (`filt_wseventread`'s `kn_data`): `ws_put - ws_get`, or across
    /// the wrap `(WSEVENT_QSIZE - ws_get) + ws_put`.
    pub fn len(&self) -> u32 {
        if self.get <= self.put {
            self.put - self.get
        } else {
            (WSEVENT_QSIZE - self.get) + self.put
        }
    }

    /// Whether the ring holds no event (`ws_get == ws_put`).
    pub fn is_empty(&self) -> bool {
        self.get == self.put
    }

    /// A writer's put (`wskbd_deliver_event`, `WSMUXIO_INJECTEVENT`): `e` at the put index,
    /// which advances; `false`, nothing written, when the ring is full (the next put index
    /// is the get index: one slot always stays empty) or closed.
    pub fn push(&mut self, e: WsconsEvent) -> bool {
        let at = self.put;
        let next = (at + 1) % WSEVENT_QSIZE;
        if next == self.get {
            return false;
        }
        let Some(slot) = self.q.as_mut().and_then(|q| q.get_mut(at as usize)) else {
            return false;
        };
        *slot = e;
        self.put = next;
        true
    }

    /// `ev->ws_async = on` (`FIOASYNC` of the drivers).
    pub fn set_async(&mut self, on: bool) {
        self.async_ = on;
    }

    /// A writer's frame (wsmouse's `struct evq_access`): events written behind the put
    /// index, which [`WsBatch::commit`] publishes together; dropped unpublished with the
    /// batch (a frame that overflowed).
    pub fn batch(&mut self) -> WsBatch<'_> {
        let put = self.put;
        WsBatch { ring: self, put }
    }

    /// The detach's dummy event (`wsmouse_detach`): the put index advances one slot, which
    /// keeps what it held, so a sleeping reader wakes to an event and sees the device
    /// going. A full ring wraps to empty, as the C's.
    pub fn put_dummy(&mut self) {
        self.put = (self.put + 1) % WSEVENT_QSIZE;
    }

    /// Copies the first `out.len()` events of the ring (at most what it holds) into `out`
    /// and advances the get index past them: the slots `[get, QSIZE)` then `[0, put)`.
    /// The number of events copied.
    fn take(&mut self, out: &mut [WsconsEvent]) -> usize {
        let k = out.len().min(self.len() as usize);
        let Some(q) = self.q.as_deref() else {
            return 0;
        };
        let get = self.get as usize;
        let first = k.min(WSEVENT_QSIZE as usize - get);
        out[..first].copy_from_slice(&q[get..get + first]);
        out[first..k].copy_from_slice(&q[..k - first]);
        self.get = ((get + k) % WSEVENT_QSIZE as usize) as u32;
        k
    }
}

/// A writer's frame behind the put index ([`WsRing::batch`]), under the ring's guard.
pub struct WsBatch<'a> {
    /// The ring, its guard held by the lender.
    ring: &'a mut WsRing,
    /// `evq->put`: where the next event of the frame goes.
    put: u32,
}

impl WsBatch<'_> {
    /// `wsmouse_evq_put`: `e` at the frame's put index, which advances; `false`, nothing
    /// written, when the ring is full (the next index is the get index) or closed.
    pub fn push(&mut self, e: WsconsEvent) -> bool {
        let next = (self.put + 1) % WSEVENT_QSIZE;
        if next == self.ring.get {
            return false;
        }
        let at = self.put as usize;
        let Some(slot) = self.ring.q.as_mut().and_then(|q| q.get_mut(at)) else {
            return false;
        };
        *slot = e;
        self.put = next;
        true
    }

    /// The events written and not yet published (`wsmouse_log_events`' walk from `ws_put`
    /// to `evq->put`), in order.
    pub fn staged(&self) -> impl Iterator<Item = &WsconsEvent> + '_ {
        let q: &[WsconsEvent] = self.ring.q.as_deref().unwrap_or(&[]);
        let from = self.ring.put;
        let n = (self.put + WSEVENT_QSIZE - from) % WSEVENT_QSIZE;
        (0..n).filter_map(move |i| q.get(((from + i) % WSEVENT_QSIZE) as usize))
    }

    /// `evq.evar->ws_put = evq.put`: the frame is published.
    pub fn commit(self) {
        self.ring.put = self.put;
    }
}

/// `wsevent_filtops`: `EVFILT_READ` on an event queue.
pub struct WseventRead;

/// The guard of a queue's `ws_mtx` (`mtx_enter(&ev->ws_mtx)` .. `mtx_leave`): the
/// [`WsRing`] through `Deref`; its drop refreshes the count the read filter reads.
pub struct WsGuard<'a> {
    /// The mutex's guard.
    g: MutexedGuard<'a, WsRing>,
    /// The queue's `queued` mirror.
    queued: &'a AtomicU32,
}

impl Deref for WsGuard<'_> {
    type Target = WsRing;

    fn deref(&self) -> &WsRing {
        &self.g
    }
}

impl DerefMut for WsGuard<'_> {
    fn deref_mut(&mut self) -> &mut WsRing {
        &mut self.g
    }
}

impl Drop for WsGuard<'_> {
    fn drop(&mut self) {
        self.queued.store(self.g.len(), Ordering::Relaxed);
    }
}

/// `struct wseventvar`: an event queue.
///
/// Locks used to protect data: I immutable, m `ws_mtx` (the [`WsRing`] inside it).
pub struct Wseventvar<G: ProcGlue> {
    /// `ws_mtx` with the `[m]` members.
    ws_mtx: Mutexed<WsRing>,
    /// The events in the ring, refreshed with `ws_mtx` held (a [`WsGuard`]'s drop), read by
    /// the read filter, whose caller holds `ws_mtx`.
    queued: AtomicU32,
    /// \[m\] `ws_klist`: list of knotes, keyed by `ws_mtx`'s guard (`klist_init_mutex`).
    ws_klist: Klist<G>,
    /// `ws_sigio`: async I/O registration.
    pub ws_sigio: SigioRef,
}

impl<G: ProcGlue> Wseventvar<G> {
    /// A closed queue, as the zeroed member of a softc is (`ws_mtx` at `IPL_TTY`, as
    /// `wsevent_init`'s `mtx_init_flags` makes it).
    pub const fn new() -> Self {
        Self {
            ws_mtx: Mutexed::new(IPL_TTY, WsRing::new()),
            queued: AtomicU32::new(0),
            ws_klist: Klist::owner(),
            ws_sigio: SigioRef::new(),
        }
    }

    /// `&readfilt`.
    const READ_FILTOPS: Filterops<G> = Filterops::of::<WseventRead>();

    /// `mtx_enter(&ev->ws_mtx)`: the ring, until the guard drops.
    pub fn lock(&self) -> WsGuard<'_> {
        WsGuard {
            g: self.ws_mtx.lock(),
            queued: &self.queued,
        }
    }

    /// `wsevent_init`: initialize a wscons_event queue. `Err(EBUSY)` where the C returns 1:
    /// the queue was opened by someone else while the allocation slept.
    pub fn wsevent_init(&self) -> Result<(), Errno> {
        if self.lock().is_open() {
            return Ok(());
        }

        let queue = MArray::new(M_DEVBUF, M_WAITOK, WSEVENT_QSIZE as usize, |_| {
            zeroed::<WsconsEvent>()
        })
        .ok_or(Errno::ENOMEM)?;

        let mut g = self.lock();
        if g.is_open() {
            drop(g);
            drop(queue);
            return Err(Errno::EBUSY);
        }
        // klist_init_mutex(&ev->ws_klist, &ev->ws_mtx): the klist is the owner kind, keyed
        // by the guard at every use.
        g.q = Some(queue);
        g.get = 0;
        g.put = 0;
        drop(g);

        sigio_init(&self.ws_sigio);

        Ok(())
    }

    /// `wsevent_fini`: tear down a wscons_event queue.
    pub fn wsevent_fini(&self) {
        let q = self.lock().q.take();
        let Some(q) = q else {
            #[cfg(feature = "diagnostic")]
            hal::prf::printf(format_args!("wsevent_fini: already invoked\n"));
            return;
        };
        // free(ev->ws_q, M_DEVBUF, ..), outside the mutex.
        drop(q);

        self.ws_klist.invalidate_with(|| self.ws_mtx.lock());

        sigio_free(&self.ws_sigio);
    }

    /// `wsevent_read`: user-level interface: read whole events (at least one: `EMSGSIZE` for
    /// a shorter buffer), sleeping while there are none unless `flags` has `IO_NDELAY`
    /// (`EWOULDBLOCK` then: only an empty queue gives it). The events are copied out of the
    /// ring under the mutex, at most [`WSEVENT_CHUNK`] at a time, and moved to the reader
    /// with it left; one read at a time takes its run (a second one, non-blocking or not,
    /// waits until the first one's run is out of the ring), so each read gets one contiguous
    /// run of events, as the C's.
    pub fn wsevent_read(&self, uio: &mut dyn UioMove, flags: i32) -> Result<(), Errno> {
        const EV: usize = size_of::<WsconsEvent>();

        // Make sure we can return at least 1.
        if uio.resid() < EV {
            return Err(Errno::EMSGSIZE); // ???
        }
        let n = uio.resid().div_ceil(EV);

        let mut g = self.lock();

        loop {
            if g.read != ReadState::Idle {
                // Another read is taking its run: wait for it to end, with IO_NDELAY too
                // (the C has no such window: EWOULDBLOCK is for an empty queue only).
                g.read = ReadState::BusyWanted;
                g.g.sleep(self.read_chan(), PWSEVENT | PCATCH, "wsevent_read")?;
            } else if g.is_empty() {
                if flags & IO_NDELAY != 0 {
                    return Err(Errno::EWOULDBLOCK);
                }
                g.wanted = true;
                g.g.sleep(ptr::from_ref(self), PWSEVENT | PCATCH, "wsevent_read")?;
            } else {
                break;
            }
        }

        // What the C moves: the events in the ring now, at most the request.
        let mut left = (g.len() as usize).min(n);
        g.read = ReadState::Busy;
        let mut chunk = [zeroed::<WsconsEvent>(); WSEVENT_CHUNK];
        loop {
            let want = left.min(WSEVENT_CHUNK);
            let k = g.take(&mut chunk[..want]);
            left -= k;
            // The run's last events are out of the ring: the next read may start.
            let done = k == 0 || left == 0;
            if done {
                self.end_read(&mut g);
            }
            drop(g);
            if k == 0 {
                // The queue was closed meanwhile: what was moved stands.
                return Ok(());
            }
            if let Err(e) = uio.uiomove(bytes_of_mut(&mut chunk[..k])) {
                if !done {
                    self.end_read(&mut self.lock());
                }
                return Err(e);
            }
            if done {
                return Ok(());
            }
            g = self.lock();
        }
    }

    /// The channel a read sleeps on while another one takes its run.
    fn read_chan(&self) -> *const AtomicU32 {
        ptr::from_ref(&self.queued)
    }

    /// A read's run is out of the ring: the next read may take one.
    fn end_read(&self, g: &mut WsGuard<'_>) {
        if core::mem::replace(&mut g.read, ReadState::Idle) == ReadState::BusyWanted {
            wakeup(self.read_chan());
        }
    }

    /// `wsevent_wakeup`: tell the knotes and a sleeping reader that events are in the queue,
    /// and send `SIGIO` if asked to.
    pub fn wsevent_wakeup(&self) {
        {
            // knote(&ev->ws_klist, 0): the klist's lock is ws_mtx.
            let g = self.ws_mtx.lock();
            self.ws_klist.knote_locked(&g, 0);
        }

        let dosigio = {
            let mut g = self.lock();
            if g.wanted {
                g.wanted = false;
                wakeup(ptr::from_ref(self));
            }
            g.async_
        };

        if dosigio {
            pgsigio::<G>(&self.ws_sigio, SIGIO, false);
        }
    }
}

impl<G: ProcGlue> Default for Wseventvar<G> {
    fn default() -> Self {
        Self::new()
    }
}

/// `wsevent_kqfilter`: attach a knote to the queue (`EVFILT_READ` only, `EINVAL` otherwise),
/// the knote holding the queue.
pub fn wsevent_kqfilter<G: ProcGlue>(ev: &MArc<Wseventvar<G>>, kn: &Knote<G>) -> Result<(), Errno> {
    match kn.kn_filter().get() {
        EVFILT_READ => kn.kn_fop.set(Some(&Wseventvar::<G>::READ_FILTOPS)),
        _ => return Err(Errno::EINVAL),
    }

    // kn->kn_hook = ev
    if kn.set_hook_shared(MArc::erase(ev.clone())).is_err() {
        kpanic(format_args!("wsevent_kqfilter: knote {kn:p} has a hook"));
    }
    let mut g = ev.ws_mtx.lock();
    ev.ws_klist.insert_locked(&mut g, kn);

    Ok(())
}

/// `kn->kn_hook` of a wsevent knote: its queue.
fn kn_wsevent<G: ProcGlue>(kn: &Knote<G>) -> &Wseventvar<G> {
    match kn.hook_shared::<Wseventvar<G>>() {
        Some(ev) => ev,
        None => kpanic(format_args!("knote {kn:p}: no event queue")),
    }
}

impl<G: ProcGlue> Filter<G> for WseventRead {
    const FLAGS: i32 = FILTEROP_ISFD | FILTEROP_MPSAFE;

    /// `filt_wseventdetach`.
    fn detach(kn: &Knote<G>) {
        let ev = kn_wsevent(kn);
        let mut g = ev.ws_mtx.lock();
        ev.ws_klist.remove_locked(&mut g, kn);
    }

    /// `filt_wseventread`: readable when the ring holds events; their number is the data.
    /// Called with `ws_mtx` held.
    fn event(kn: &Knote<G>, _hint: i64) -> bool {
        let ev = kn_wsevent(kn);

        // MUTEX_ASSERT_LOCKED(&ev->ws_mtx)
        kassert!(ev.ws_mtx.owned());

        let n = ev.queued.load(Ordering::Relaxed);
        if n == 0 {
            return false;
        }
        kn.kn_data().set(i64::from(n));
        true
    }

    /// `filt_wseventmodify`.
    fn modify(kev: &mut Kevent, kn: &Knote<G>) -> bool {
        let _g = kn_wsevent(kn).ws_mtx.lock();
        knote_modify(kev, kn)
    }

    /// `filt_wseventprocess`.
    fn process(kn: &Knote<G>, kev: Option<&mut Kevent>) -> bool {
        let _g = kn_wsevent(kn).ws_mtx.lock();
        knote_process(kn, kev)
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of the event queue: opening and closing, reads of whole events in order
    // (the wrap, a full ring, reads of 17 and 256 events, the short and non-blocking
    // reads, the C's cut of a last partial event), the fix of U68 (a writer between two
    // chunks never changes what was copied out; a faulting uiomove keeps the events not yet
    // taken), the readers' serialisation, the knote's count and its hooks.

    use std::vec::Vec;

    use super::*;
    use crate::file::event::tests::{Kg, new_kqueue, setup};
    use crate::file::event::{test_knote, test_knote_drop};
    use crate::testutil;
    use sysdefs::file::event::EVFILT_WRITE;
    use sysdefs::time::_time::Timespec;

    const EV: usize = size_of::<WsconsEvent>();

    /// An event of value `v`, as a driver makes it.
    fn event(v: i32) -> WsconsEvent {
        WsconsEvent {
            type_: 2,
            value: v,
            time: Timespec::default(),
        }
    }

    /// A fresh open queue (the malloc double installed).
    fn queue() -> MArc<Wseventvar<Kg>> {
        testutil::install();
        let ev = MArc::new(M_DEVBUF, M_WAITOK, Wseventvar::<Kg>::new()).unwrap();
        ev.wsevent_init().unwrap();
        ev
    }

    /// Puts the values `vs` as one writer would, each under the mutex; the ones that went in.
    fn put(ev: &Wseventvar<Kg>, vs: impl IntoIterator<Item = i32>) -> usize {
        vs.into_iter().filter(|&v| ev.lock().push(event(v))).count()
    }

    /// A reader's uio of `room` bytes: what it was given, the calls it saw, and what it does
    /// on its calls (fail the `fail_at`th with `EFAULT`; let a writer put `inject` before
    /// the first copy returns).
    struct Reader<'a> {
        room: usize,
        got: Vec<u8>,
        calls: usize,
        fail_at: Option<usize>,
        inject: Option<(&'a Wseventvar<Kg>, Vec<i32>)>,
        /// What runs during the first copy, with the mutex free (another thread's read).
        during: Option<&'a dyn Fn()>,
    }

    impl<'a> Reader<'a> {
        fn new(room: usize) -> Self {
            Self {
                room,
                got: Vec::new(),
                calls: 0,
                fail_at: None,
                inject: None,
                during: None,
            }
        }

        /// The values of the whole events received.
        fn values(&self) -> Vec<i32> {
            self.got
                .chunks_exact(EV)
                .map(|c| i32::from_ne_bytes([c[4], c[5], c[6], c[7]]))
                .collect()
        }
    }

    impl UioMove for Reader<'_> {
        fn resid(&self) -> usize {
            self.room - self.got.len()
        }

        fn uiomove(&mut self, buf: &mut [u8]) -> Result<(), Errno> {
            self.calls += 1;
            if self.fail_at == Some(self.calls) {
                return Err(Errno::EFAULT);
            }
            let snapshot = buf.to_vec();
            if let Some((ev, vs)) = self.inject.take() {
                // An interrupt's writer, while the copy is on its way out: the mutex is free.
                put(ev, vs);
            }
            if let Some(during) = self.during.take() {
                // Another thread's read while this one's run is being copied out.
                during();
            }
            assert_eq!(
                buf,
                &snapshot[..],
                "a writer changed bytes being copied out"
            );
            let n = buf.len().min(self.resid());
            self.got.extend_from_slice(&buf[..n]);
            Ok(())
        }

        fn nonblock(&self) -> bool {
            false
        }

        fn is_write(&self) -> bool {
            false
        }

        fn set_resid(&mut self, resid: usize) {
            self.room = self.got.len() + resid;
        }
    }

    /// Reads with a buffer of `events` whole events, non-blocking: the values read.
    fn read(ev: &Wseventvar<Kg>, events: usize) -> Result<Vec<i32>, Errno> {
        let mut r = Reader::new(events * EV);
        ev.wsevent_read(&mut r, IO_NDELAY)?;
        Ok(r.values())
    }

    #[test]
    fn init_once_fini_once_and_the_short_and_empty_reads() {
        let ev = queue();
        assert!(ev.lock().is_open());
        assert_eq!(ev.wsevent_init(), Ok(()), "a second init keeps the queue");
        assert_eq!(read(&ev, 1), Err(Errno::EWOULDBLOCK));
        let mut short = Reader::new(EV - 1);
        assert_eq!(ev.wsevent_read(&mut short, IO_NDELAY), Err(Errno::EMSGSIZE));

        assert_eq!(put(&ev, 1..=3), 3);
        assert_eq!(read(&ev, 1).unwrap(), [1]);
        assert_eq!(read(&ev, 4).unwrap(), [2, 3]);
        assert_eq!(read(&ev, 1), Err(Errno::EWOULDBLOCK));

        ev.wsevent_fini();
        assert!(!ev.lock().is_open());
        assert!(!ev.lock().push(event(9)), "a closed queue takes nothing");
        ev.wsevent_fini(); // already closed: nothing happens
        assert_eq!(ev.wsevent_init(), Ok(()), "and it opens again, empty");
        assert_eq!(read(&ev, 1), Err(Errno::EWOULDBLOCK));
        ev.wsevent_fini();
    }

    #[test]
    fn reads_wrap_around_the_end_of_the_ring() {
        let ev = queue();
        {
            let mut g = ev.lock();
            g.get = WSEVENT_QSIZE - 2;
            g.put = WSEVENT_QSIZE - 2;
        }
        assert_eq!(put(&ev, 10..14), 4);
        assert_eq!(ev.lock().put, 2);
        assert_eq!(read(&ev, 8).unwrap(), [10, 11, 12, 13]);
        let g = ev.lock();
        assert_eq!((g.get, g.put), (2, 2));
        drop(g);

        // A read that stops at the end of the ring leaves the rest.
        {
            let mut g = ev.lock();
            g.get = WSEVENT_QSIZE - 1;
            g.put = WSEVENT_QSIZE - 1;
        }
        assert_eq!(put(&ev, [20, 21]), 2);
        assert_eq!(read(&ev, 1).unwrap(), [20]);
        assert_eq!(ev.lock().get, 0);
        assert_eq!(read(&ev, 1).unwrap(), [21]);
        ev.wsevent_fini();
    }

    #[test]
    fn a_full_ring_refuses_the_next_event_and_reads_of_17_and_256() {
        let ev = queue();
        // One slot always stays empty: 255 events fill the ring.
        let full = WSEVENT_QSIZE as i32 - 1;
        assert_eq!(put(&ev, 0..full), full as usize);
        assert!(!ev.lock().push(event(-1)), "full: the event is dropped");
        assert_eq!(ev.lock().len(), WSEVENT_QSIZE - 1);

        // 17 events: one chunk of 16 and one of 1, in order.
        let mut r = Reader::new(17 * EV);
        ev.wsevent_read(&mut r, IO_NDELAY).unwrap();
        assert_eq!(r.values(), (0..17).collect::<Vec<_>>());
        assert_eq!(r.calls, 2);

        // A request of 256 gets the 238 left, across chunks.
        let mut r = Reader::new(256 * EV);
        ev.wsevent_read(&mut r, IO_NDELAY).unwrap();
        assert_eq!(r.values(), (17..full).collect::<Vec<_>>());
        assert_eq!(r.calls, (full as usize - 17).div_ceil(WSEVENT_CHUNK));
        assert!(ev.lock().is_empty());

        // Full again from another position, read whole in one request of 256.
        assert_eq!(put(&ev, 1000..1000 + full), full as usize);
        let got = read(&ev, 256).unwrap();
        assert_eq!(got, (1000..1000 + full).collect::<Vec<_>>());
        ev.wsevent_fini();
    }

    #[test]
    fn a_partial_last_event_is_taken_and_cut_as_the_c_does() {
        let ev = queue();
        assert_eq!(put(&ev, [1, 2, 3]), 3);
        // howmany(EV + 1, EV) = 2 events taken, EV + 1 bytes moved.
        let mut r = Reader::new(EV + 1);
        ev.wsevent_read(&mut r, IO_NDELAY).unwrap();
        assert_eq!(r.got.len(), EV + 1);
        assert_eq!(r.values(), [1]);
        assert_eq!(read(&ev, 4).unwrap(), [3]);
        ev.wsevent_fini();
    }

    #[test]
    fn a_writer_between_two_chunks_changes_nothing_copied_and_is_left_for_later() {
        let ev = queue();
        assert_eq!(put(&ev, 1..=17), 17);
        // While the first chunk is copied out, a writer fills the ring: it reaches the slots
        // the chunk came from (the C's reader would still be copying them).
        let mut r = Reader::new(64 * EV);
        r.inject = Some((&ev, (100..400).collect()));
        ev.wsevent_read(&mut r, IO_NDELAY).unwrap();
        // The read moved what the ring held when it began, unchanged and in order.
        assert_eq!(r.values(), (1..=17).collect::<Vec<_>>());
        // The writer's events are the next read's: 255 slots less the one still unread when
        // it wrote (event 17).
        let got = read(&ev, 256).unwrap();
        assert_eq!(got, (100..100 + 254).collect::<Vec<_>>());
        ev.wsevent_fini();
    }

    #[test]
    fn a_faulting_copy_loses_its_chunk_and_keeps_the_events_not_yet_taken() {
        let ev = queue();
        assert_eq!(put(&ev, 1..=20), 20);
        let mut r = Reader::new(20 * EV);
        r.fail_at = Some(2);
        assert_eq!(ev.wsevent_read(&mut r, IO_NDELAY), Err(Errno::EFAULT));
        assert_eq!(r.values(), (1..=16).collect::<Vec<_>>());
        // The second chunk (17..=20) was taken and lost with the fault; nothing after it was.
        assert_eq!(read(&ev, 8), Err(Errno::EWOULDBLOCK));

        assert_eq!(put(&ev, 1..=20), 20);
        let mut r = Reader::new(20 * EV);
        r.fail_at = Some(1);
        assert_eq!(ev.wsevent_read(&mut r, IO_NDELAY), Err(Errno::EFAULT));
        // The first chunk is lost; the four events not yet taken stay (the C loses all 20).
        assert_eq!(read(&ev, 8).unwrap(), [17, 18, 19, 20]);
        ev.wsevent_fini();
    }

    /// One read at a time takes its run: a second read during the first one's copy (with
    /// events written meanwhile) does not take from the middle of the run; non-blocking too,
    /// it waits for the run to end (V3: no `EWOULDBLOCK` while the queue holds events) and
    /// then gets the new events, after the whole run. A read that faults lets the next one
    /// in all the same.
    #[test]
    fn a_second_read_never_takes_from_the_middle_of_a_run() {
        use std::sync::mpsc;
        use std::time::{Duration, Instant};

        let ev = queue();
        assert_eq!(put(&ev, 1..=40), 40);
        let (go, start) = mpsc::channel::<()>();
        std::thread::scope(|s| {
            // The second reader, in a thread of its own: it starts once the first one's run
            // is being copied out, and must sleep until that run ends.
            let evr = &ev;
            let second = s.spawn(move || {
                start.recv().unwrap();
                read(evr, 8)
            });
            {
                let during = || {
                    go.send(()).unwrap();
                    // The first read stays in its copy until the second one waits for it
                    // (the mutex is free here); a second read that returned instead fails.
                    let t0 = Instant::now();
                    while ev.lock().read != ReadState::BusyWanted {
                        assert!(
                            !second.is_finished(),
                            "the second read returned during the first one's run"
                        );
                        assert!(t0.elapsed() < Duration::from_secs(30), "no second read");
                        std::thread::sleep(Duration::from_millis(1));
                    }
                };
                let mut r = Reader::new(40 * EV);
                r.inject = Some((&ev, (100..105).collect()));
                r.during = Some(&during);
                ev.wsevent_read(&mut r, IO_NDELAY).unwrap();
                assert_eq!(r.values(), (1..=40).collect::<Vec<_>>());
            }
            assert_eq!(
                second.join().unwrap().unwrap(),
                (100..105).collect::<Vec<_>>(),
                "the second read gets the events after the run, not EWOULDBLOCK"
            );
        });
        assert_eq!(ev.lock().read, ReadState::Idle);
        assert_eq!(read(&ev, 8), Err(Errno::EWOULDBLOCK), "empty: EWOULDBLOCK");

        // A fault before the run's last chunk: the run ends there, and the next read starts.
        assert_eq!(put(&ev, 1..=40), 40);
        let mut r = Reader::new(40 * EV);
        r.fail_at = Some(1);
        assert_eq!(ev.wsevent_read(&mut r, IO_NDELAY), Err(Errno::EFAULT));
        assert_eq!(ev.lock().read, ReadState::Idle);
        assert_eq!(read(&ev, 40).unwrap(), (17..=40).collect::<Vec<_>>());
        ev.wsevent_fini();
    }

    #[test]
    fn the_read_filter_counts_the_queued_events_and_hooks_on_the_klist() {
        let ev = queue();
        let p = setup(7931);
        let (_kfd, kq) = new_kqueue(p);
        let h = test_knote(&kq, 1);
        let kn = h.kn();
        kn.kn_kevent.filter.set(EVFILT_WRITE);
        assert_eq!(wsevent_kqfilter(&ev, kn), Err(Errno::EINVAL));
        kn.kn_kevent.filter.set(EVFILT_READ);
        assert_eq!(wsevent_kqfilter(&ev, kn), Ok(()));
        assert!(!ev.ws_klist.is_empty());
        assert_eq!(kn.fop().f_flags, FILTEROP_ISFD | FILTEROP_MPSAFE);

        let event_fn = kn.fop().f_event.unwrap();
        let held = |f: &dyn Fn() -> bool| {
            let _g = ev.ws_mtx.lock();
            f()
        };
        assert!(!held(&|| event_fn(kn, 0)));
        assert_eq!(put(&ev, [1, 2]), 2);
        assert!(held(&|| event_fn(kn, 0)));
        assert_eq!(kn.kn_data().get(), 2);
        {
            let mut g = ev.lock();
            g.get = WSEVENT_QSIZE - 1;
            g.put = 1;
        }
        assert!(held(&|| event_fn(kn, 0)));
        assert_eq!(kn.kn_data().get(), 2, "across the wrap");

        // A writer's wakeup walks the klist under the mutex (the knote activated).
        ev.lock().set_async(true);
        ev.wsevent_wakeup();

        (kn.fop().f_detach.unwrap())(kn);
        assert!(ev.ws_klist.is_empty());
        test_knote_drop(&kq, h);
        ev.wsevent_fini();
    }

    #[test]
    fn the_ring_s_geometry() {
        assert!(WSEVENT_QSIZE.is_power_of_two());
        assert_eq!(EV, 24);
        assert_eq!(WSEVENT_CHUNK * EV, 384);
    }

    #[test]
    fn a_batch_publishes_its_frame_whole_or_not_at_all() {
        let ev = queue();
        assert_eq!(put(&ev, [1, 2]), 2);
        {
            let mut g = ev.lock();
            let mut b = g.batch();
            assert!(b.push(event(10)) && b.push(event(11)));
            let vs: Vec<i32> = b.staged().map(|e| e.value).collect();
            assert_eq!(vs, [10, 11]);
            drop(b);
            // Dropped: nothing published.
            assert_eq!(g.len(), 2);
            let mut b = g.batch();
            assert!(b.push(event(12)));
            b.commit();
            assert_eq!(g.len(), 3);
        }
        // A frame that does not fit: the ring keeps one slot empty.
        let mut g = ev.lock();
        let mut b = g.batch();
        let fit = (0..300).take_while(|&v| b.push(event(v))).count();
        assert_eq!(fit, WSEVENT_QSIZE as usize - 1 - 3);
        assert_eq!(b.staged().count(), fit);
        drop(b);
        assert_eq!(g.len(), 3);
        // The dummy event advances the put index by one slot.
        g.put_dummy();
        assert_eq!(g.len(), 4);
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        let defs = crate::reftest::defines("sys/dev/wscons/wseventvar.h");
        assert_eq!(
            crate::reftest::int(&defs, "WSEVENT_QSIZE"),
            Some(i64::from(WSEVENT_QSIZE))
        );
        assert_eq!(
            crate::reftest::int(&defs, "PWSEVENT"),
            Some(i64::from(PWSEVENT))
        );
    }
}
/* </TESTS> */

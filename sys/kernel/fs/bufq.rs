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
 * Copyright (c) 2010 Thordur I. Bjornsson <thib@openbsd.org>
 * Copyright (c) 2010 David Gwynne <dlg@openbsd.org>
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
//! Disk buffer queues (`bufq_init(9)`): the queue a disk driver keeps its pending buffers on,
//! with a discipline (`fifo`, or `nscan`, which sorts segments of up to `BUFQ_NSCAN_N`
//! buffers by block number), the high and low water marks that throttle writers
//! (`bufq_wait`, `bufq_done`), and the quiescing of every queue for suspend.
//!
//! Upstream: sys/kern/kern_bufq.c @ 3ce1f3f79392
//! LZ: sys/kern/kern_bufq.rs@3c62ede68802
//!
//! A queued buffer's token is parked in the buffer while it waits ([`super::buf::Buf::park`])
//! and taken back by `bufq_dequeue`; the discipline's lists hold `hal::ds::owned::Member`s, counted
//! for a cache buffer, uncounted for a buffer a driver embeds (`'static`).
//!
//! ## Deviations
//! - The discipline's heads (`bufq_data`, `malloc(M_DEVBUF, M_NOWAIT | M_ZERO)` by
//!   `impl_create`) are in the queue's own block, which `bufq_init` allocates (`M_DEVBUF`,
//!   `M_NOWAIT`, the C's "bufq init fail" panic when there is none): `vmstat -m`'s `devbuf`
//!   row counts one block per queue as the C counts one head, of the queue's size (with its
//!   count and type) instead of the head's 16 or 32 bytes.
//! - `impl_peek` returns `bool`; `bufqs_stop` is an atomic.
//!
//! ## Redesign
//! - LZ's `struct bufq_impl` of `unsafe fn` pointers over a `NonNull<c_void>` head, the fifo
//!   and nscan heads `malloc`ed and cast, `queue_adapter!` `SIMPLEQ`s over `&'static Buf`
//!   -> the trait [`BufqDiscipline`] with two impls, [`Fifo`] and [`Nscan`], both heads in the
//!   queue's state under its mutex (the queue's `bufq_type` picks one: `create`/`destroy`
//!   are the state's reset, not a dispatch), their lists `hal::ds::owned::SecondaryList`s.
//! - N7.4p (U101): the queue is a counted block of `malloc(9)`, [`BufqRef`]
//!   (`hal::mem::malloc::MArc`), that [`bufq_init`] makes (the C's `mtx_init` at `IPL_BIO`,
//!   the marks and the discipline written whole) and returns, instead of a zeroed `Bufq`
//!   embedded in a softc and lent as `&'static` (a counted softc, the kernel's sd and cd,
//!   could lend no honest `'static`). Its owner holds the handle (a kernel softc, `bsd`'s
//!   `BufqSlot`), a queued buffer one more until its I/O is done (`b_bq`: set in
//!   `bufq_queue`'s section of the cache's lock, taken by `biodone`'s, which calls
//!   [`bufq_done`]), and so does a `bwrite` note naming the queue (`fs::bio`'s
//!   `QueueNote`); a queue dies with its last holder, never under the cache's lock (`biodone`
//!   drops `b_bq` after its section). Cost against the C: one handle clone and one drop (two
//!   atomic operations) per queued buffer, no lock or spl transition more; a noted `bwrite`
//!   pays its note's handle and slot claims (`fs::bio`'s `note_take` counts them), and `bsd`'s
//!   drivers the slot's read and one more section of the cache's lock (`BufqSlot`,
//!   [`bufq_queue_parked`], scaffolding).
//! - `bufqs` is a `PinList` of the blocks under [`BUFQS`] (a `Mutexed<()>` at `IPL_NONE`, the
//!   C's `bufqs_mtx`), the list's place holding a handle parked on the queue itself
//!   (`listed`, the disk's `dk_self` shape) from `bufq_init` to `bufq_destroy`. `bufq_restart`
//!   walks it under the lock as the C does; `bufq_quiesce`, which sleeps on each queue, takes
//!   the lock for each step (the C walks with no lock, the list frozen by `bufqs_stop`: here
//!   the link cells are read only under their lock), one lock pair and one handle more per
//!   queue at suspend, which arm64 has no path to.
//! - The C's `SLIST` of queues is a tail queue: `bufq_destroy`'s removal is O(1) where the C's
//!   `SLIST_REMOVE` walks; the order of the walks is the C's (insertion at the head).
//! - N5.5b3: `bufq_queue` and `bufq_dequeue` are split at the queue's lock ([`bufq_park`],
//!   [`bufq_unpark`]) and [`Fifo::new`] is the crate's, so a queue that is no registered `Bufq`
//!   (nfs's `nfs_bufq`, the C's bare `TAILQ` of buffers) keeps the fifo discipline under a lock
//!   of its own. mfs's node did the same from N5.5b3 until N7.4p made its `mfs_bufq` a
//!   counted queue of the registry, as the C's.

use core::sync::atomic::{AtomicI32, AtomicU32, Ordering};

use hal::cpu::intr::{IPL_BIO, IPL_NONE, splassert, splraise};
use hal::ds::owned::{Member, SecondaryList};
use hal::ds::pinlist::{PinEntry, PinList};
use hal::mem::malloc::{M_NOWAIT, MArc};
use hal::sync::mutex::Mutexed;
use hal::sync::sleep::{INFSLP, PRIBIO, wakeup};
use hal::sync::slot::ReadMostly;
use sysdefs::base::errno::Errno;

use super::bio::{BCSTATS, biodone, note_done, note_queued};
use super::buf::{
    B_ERROR, BUFQ_FIFO, BUFQ_HI, BUFQ_HOWMANY, BUFQ_LOW, BUFQ_NSCAN, BUFQ_NSCAN_N, Buf, BufRef,
    ByBufhead, ByBufq,
};
use crate::assert::{kassert, kpanic};

/// `M_DEVBUF` (`<sys/malloc.h>`): the queue's block (the C's discipline heads).
const M_DEVBUF: i32 = 2;

/// `struct bufq`: a disk's queue of buffers, in the counted block [`bufq_init`] makes.
pub struct Bufq {
    /// `bufq_entries`: the link in `bufqs`.
    entries: PinEntry<Bufq>,
    /// The handle `bufqs`'s place holds, parked on the queue from [`bufq_init`] to
    /// [`bufq_destroy`]: what a walk of the list clones (`MArc` has no `from_ref`).
    listed: ReadMostly<Option<BufqRef>>,
    /// `bufq_mtx` and what it guards.
    st: Mutexed<BufqState>,
    /// `bufq_outstanding`: buffers queued and not yet done.
    outstanding: AtomicU32,
    /// `bufq_waiting`: the writers sleeping in `bufq_wait` (its address the channel).
    waiting: AtomicI32,
    /// `bufq_stop`: `bufq_quiesce` stopped the queue (its address the channel).
    stop: AtomicI32,
    /// `bufq_hi`: `bufq_wait` sleeps at this many outstanding buffers (0: never). Written
    /// by `bufq_init`, read without `bufq_mtx` by `bufq_wait`'s first test, as the C reads it.
    hi: AtomicU32,
}

/// `struct bufq *` held: a counted handle to a disk queue, in a block of `malloc(M_DEVBUF)`
/// that the last handle frees. The queue's owner holds one (a softc), `bufqs` one while the
/// queue is initialised, each buffer on it or in flight from it one until `biodone`.
pub type BufqRef = MArc<Bufq>;

/// What `bufq_mtx` guards: the low water mark, the discipline and its two heads.
struct BufqState {
    /// `bufq_low`: `bufq_wait`'s sleepers wake below this many.
    low: u32,
    /// `bufq_type`: `BUFQ_FIFO` or `BUFQ_NSCAN`.
    kind: i32,
    /// The fifo discipline's head.
    fifo: Fifo,
    /// The nscan discipline's head.
    nscan: Nscan,
}

impl BufqState {
    /// `bq->bufq_impl` with `bq->bufq_data`: the queue's discipline.
    fn discipline(&mut self) -> &mut dyn BufqDiscipline {
        match self.kind {
            BUFQ_NSCAN => &mut self.nscan,
            _ => &mut self.fifo,
        }
    }
}

impl Bufq {
    /// `bq->bufq_outstanding`.
    pub fn outstanding(&self) -> u32 {
        self.outstanding.load(Ordering::Relaxed)
    }

    /// `(bq->bufq_hi, bq->bufq_low)`.
    pub fn water_marks(&self) -> (u32, u32) {
        let g = self.st.lock();
        (self.hi.load(Ordering::Relaxed), g.low)
    }

    /// `bq->bufq_type`.
    pub fn kind(&self) -> i32 {
        self.st.lock().kind
    }

    /// The handle the list's place holds, cloned (`None` once destroyed).
    fn listed(&self) -> Option<BufqRef> {
        self.listed.read().clone()
    }
}

hal::pin_adapter!(
    /// `SLIST_ENTRY(bufq) bufq_entries`: every initialised queue.
    BufqEntries: Bufq, entries
);

/// `bufqs_mtx` (`IPL_NONE`): the witness of `bufqs` and of the queues' `listed` handles.
static BUFQS: Mutexed<()> = Mutexed::new(IPL_NONE, ());
/// `bufqs`: every initialised queue, under [`BUFQS`].
static BUFQ_LIST: PinList<BufqEntries> = PinList::new();
/// `bufqs_stop`: `bufq_quiesce` stopped every queue (its address the channel).
static BUFQS_STOP: AtomicI32 = AtomicI32::new(0);

/// `struct bufq_impl`: a queueing discipline. `impl_create` and `impl_destroy` are the
/// head's construction and reset; the token of a buffer queued is parked in the buffer by
/// [`bufq_queue`], so a discipline orders the buffers' links ([`Member`]s).
pub trait BufqDiscipline {
    /// `impl_queue`: adds a buffer.
    fn queue(&mut self, m: Member<ByBufhead>);
    /// `impl_dequeue`: takes the next buffer.
    fn dequeue(&mut self) -> Option<Member<ByBufhead>>;
    /// `impl_peek`: whether a buffer is queued.
    fn peek(&self) -> bool;
}

/// `struct bufq_fifo_head`: the fifo discipline.
pub struct Fifo {
    q: SecondaryList<ByBufq>,
}

impl Fifo {
    /// An empty fifo head (`bufq_fifo_create`'s `SIMPLEQ_INIT`). A queue without the
    /// registry (nfs's `nfs_bufq`, the C's bare `TAILQ` of buffers) holds one under its own
    /// lock and queues the links [`bufq_park`] makes.
    pub(crate) const fn new() -> Self {
        Self {
            q: SecondaryList::new(),
        }
    }
}

impl BufqDiscipline for Fifo {
    /// `bufq_fifo_queue`.
    fn queue(&mut self, m: Member<ByBufhead>) {
        self.q.push_tail(m);
    }

    /// `bufq_fifo_dequeue`.
    fn dequeue(&mut self) -> Option<Member<ByBufhead>> {
        self.q.pop_head()
    }

    /// `bufq_fifo_peek`.
    fn peek(&self) -> bool {
        !self.q.is_empty()
    }
}

/// `BUF_INORDER(ba, bb)`.
fn buf_inorder(ba: &Buf, bb: &Buf) -> bool {
    ba.blkno() < bb.blkno()
}

/// `struct bufq_nscan_data`: the nscan discipline.
pub struct Nscan {
    /// `sorted`: the segment being served, by block.
    sorted: SecondaryList<ByBufq>,
    /// `fifo`: the buffers waiting for the next segment.
    fifo: SecondaryList<ByBufq>,
    /// `leftoverroom`: remaining number of buffer inserts allowed.
    leftoverroom: i32,
}

impl Nscan {
    const fn new() -> Self {
        Self {
            sorted: SecondaryList::new(),
            fifo: SecondaryList::new(),
            leftoverroom: 0,
        }
    }

    /// `bufq_simple_nscan(head, bp)`: inserts the buffer in block order: after the last
    /// buffer it is not before (the C's walk to the first slot where it would fit, then the
    /// insertion after the element it passed). The buffer's block (`BUF_INORDER`'s key) is
    /// read once, before the walk.
    fn simple_nscan(head: &mut SecondaryList<ByBufq>, m: Member<ByBufhead>) {
        let blkno = m.get().blkno();
        head.insert_before_first(m, |cur| blkno < cur.blkno());
    }

    /// `bufq_nscan_resort`: takes `BUFQ_NSCAN_N` buffers from the fifo queue and sorts them.
    fn resort(&mut self) {
        let segmentsize = BUFQ_NSCAN_N;
        let mut count = 0;
        while count < segmentsize {
            let Some(m) = self.fifo.pop_head() else {
                break;
            };
            Self::simple_nscan(&mut self.sorted, m);
            count += 1;
        }
        self.leftoverroom = segmentsize - count;
    }
}

impl BufqDiscipline for Nscan {
    /// `bufq_nscan_queue`.
    fn queue(&mut self, m: Member<ByBufhead>) {
        // If the previous sorted segment was small, we will continue packing in bufs as long
        // as they're in order.
        if self.leftoverroom != 0
            && let Some(next) = self.sorted.first()
            && buf_inorder(next, m.get())
        {
            Self::simple_nscan(&mut self.sorted, m);
            self.leftoverroom -= 1;
            return;
        }

        self.fifo.push_tail(m);
    }

    /// `bufq_nscan_dequeue`.
    fn dequeue(&mut self) -> Option<Member<ByBufhead>> {
        if self.sorted.is_empty() {
            self.resort();
        }
        self.sorted.pop_head()
    }

    /// `bufq_nscan_peek`.
    fn peek(&self) -> bool {
        !self.sorted.is_empty() || !self.fifo.is_empty()
    }
}

/// `bufq_init(bq, type)`: a queue with discipline `type_`, linked on `bufqs`: its counted
/// block allocated (`M_DEVBUF`, `M_NOWAIT`: the C's `impl_create`, whose failure is its "bufq
/// init fail" panic) with the mutex at `IPL_BIO`, the water marks and the discipline's empty
/// heads, and the handle given to the caller. Panics on an unknown discipline, as the C.
pub fn bufq_init(type_: i32) -> BufqRef {
    let mut hi = BUFQ_HI;
    let mut low = BUFQ_LOW;

    if type_ < 0 || type_ as usize >= BUFQ_HOWMANY {
        kpanic(format_args!("bufq_init: type {type_} unknown"));
    }

    // Ensure that writes can't consume the entire amount of kva available the buffer cache if
    // we only have a limited amount of kva available to us.
    let kvaslots = BCSTATS.kvaslots.load(Ordering::Relaxed);
    if i64::from(hi) >= kvaslots / 16 {
        hi = (kvaslots / 16).max(2) as u32;
        low = hi / 2;
    }

    // mtx_init(&bq->bufq_mtx, IPL_BIO), the marks, bufq_impl and impl_create's empty heads.
    let q = Bufq {
        entries: PinEntry::new(),
        listed: ReadMostly::new(None),
        st: Mutexed::new(
            IPL_BIO,
            BufqState {
                low,
                kind: type_,
                fifo: Fifo::new(),
                nscan: Nscan::new(),
            },
        ),
        outstanding: AtomicU32::new(0),
        waiting: AtomicI32::new(0),
        stop: AtomicI32::new(0),
        hi: AtomicU32::new(hi),
    };
    let Some(bq) = MArc::new(M_DEVBUF, M_NOWAIT, q) else {
        // we should actually return failure so disks attaching after boot in low memory
        // situations dont panic the system.
        kpanic(format_args!("bufq init fail"));
    };

    let mut w = BUFQS.lock();
    while BUFQS_STOP.load(Ordering::Relaxed) != 0 {
        let _ = w.sleep_nsec(&raw const BUFQS_STOP, PRIBIO, "bqinit", INFSLP);
    }
    drop(bq.listed.replace(Some(bq.clone())));
    BUFQ_LIST.insert_head(&mut w, bq.as_pin());
    drop(w);
    bq
}

/// `bufq_destroy(bq)`: drains the queue (failing what is queued) and unlinks it; the handle
/// `bufqs` held is dropped, so the block goes with the owner's last handle (and those of the
/// buffers still in flight from it).
pub fn bufq_destroy(bq: &Bufq) {
    bufq_drain(bq);

    let mut w = BUFQS.lock();
    while BUFQS_STOP.load(Ordering::Relaxed) != 0 {
        let _ = w.sleep_nsec(&raw const BUFQS_STOP, PRIBIO, "bqdest", INFSLP);
    }
    if bq.entries.is_linked() {
        BUFQ_LIST.remove(&mut w, bq);
    }
    let listed = bq.listed.replace(None);
    drop(w);
    drop(listed);
}

/// `bufq_queue(bq, bp)`: queues the buffer of the token `t` for the disk (the token parked in
/// the buffer until `bufq_dequeue`, `b_bq` set to a handle of `bq` in the same section of the
/// cache's lock), sleeping while the queue is stopped. The token is parked before the queue's
/// lock is taken (the cache's lock comes first: `biodone` holds it when it calls
/// `bufq_done`).
pub fn bufq_queue(bq: &BufqRef, t: BufRef) {
    let m = bufq_member(&t);
    Buf::park_queued(t, bq.clone());
    bufq_queue_member(bq, m);
}

/// The link a discipline orders the token `t`'s buffer by: counted for a cache buffer, the
/// driver's `'static` buffer's own otherwise.
fn bufq_member(t: &BufRef) -> Member<ByBufhead> {
    let m = match (t.counted(), t.foreign_buf()) {
        (Some(r), _) => Member::from_ref(r),
        (None, Some(b)) => Some(Member::of_static(b)),
        (None, None) => None,
    };
    match m {
        Some(m) => m,
        None => kpanic(format_args!("bufq_queue: a consumed token")),
    }
}

/// The first half of [`bufq_queue`], for a discipline a queue's owner keeps under a lock of
/// its own (nfs's `nfs_bufq`): the token `t` parked in its buffer (one section of
/// the cache's lock, taken before the owner's) and the buffer's link for the discipline.
/// [`bufq_unpark`] takes the token back.
pub fn bufq_park(t: BufRef) -> Member<ByBufhead> {
    let m = bufq_member(&t);
    Buf::park(t);
    m
}

/// The second half of [`bufq_dequeue`]: the token parked in the buffer of a link a discipline
/// gave back (taken after the discipline's lock is left: the cache's lock is not taken under
/// it).
pub fn bufq_unpark(m: Member<ByBufhead>) -> BufRef {
    let t = m.get().take_parked();
    drop(m);
    match t {
        Some(t) => t,
        None => kpanic(format_args!(
            "bufq_dequeue: a queued buffer without its token"
        )),
    }
}

/// [`bufq_queue`] of a cache or physio buffer a legacy strategy routine holds by address, its
/// token parked in it (`bsd`'s boundary): the token stays parked and the buffer is queued by a
/// counted link of its own, so neither a take nor a park of the token costs a section of the
/// cache's lock (one section sets `b_bq`). `false`, with nothing done, for a buffer with no
/// token parked or one a driver embeds (the caller queues its token).
pub fn bufq_queue_parked(bq: &BufqRef, bp: &Buf) -> bool {
    // The caller holds the buffer busy: its parked token, which holds a counted link, stays
    // until the caller gives the buffer back.
    if !bp.is_parked() || !bp.is_owned() {
        return false;
    }
    bp.set_bq(Some(bq.clone()));
    bufq_queue_member(bq, Member::counted(bp));
    true
}

/// [`bufq_queue`]'s part under the queue's lock: `m`'s buffer, its token parked and its
/// `b_bq` set, onto `bq`.
fn bufq_queue_member(bq: &BufqRef, m: Member<ByBufhead>) {
    let mut st = bq.st.lock();
    while bq.stop.load(Ordering::Relaxed) != 0 {
        let _ = st.sleep_nsec(&raw const bq.stop, PRIBIO, "bqqueue", INFSLP);
    }

    bq.outstanding.fetch_add(1, Ordering::Relaxed);
    note_queued(m.get(), bq);
    st.discipline().queue(m);
}

/// `bufq_dequeue(bq)`: the next buffer for the disk, its token taken back.
pub fn bufq_dequeue(bq: &Bufq) -> Option<BufRef> {
    let m = bq.st.lock().discipline().dequeue()?;
    Some(bufq_unpark(m))
}

/// [`bufq_dequeue`] for a legacy driver: the next buffer with its token left parked, as the
/// queue's link to it (counted, or a driver's `'static` buffer's), which the caller turns
/// into the address it hands on (`bsd`'s boundary). No section of the cache's lock.
pub fn bufq_dequeue_parked(bq: &Bufq) -> Option<Member<ByBufhead>> {
    let m = bq.st.lock().discipline().dequeue()?;
    if !m.get().is_parked() {
        kpanic(format_args!(
            "bufq_dequeue: a queued buffer without its token"
        ));
    }
    Some(m)
}

/// `bufq_peek(bq)`: whether a buffer is queued.
pub fn bufq_peek(bq: &Bufq) -> bool {
    bq.st.lock().discipline().peek()
}

/// `bufq_drain(bq)`: fails every queued buffer with `ENXIO`.
pub fn bufq_drain(bq: &Bufq) {
    while let Some(t) = bufq_dequeue(bq) {
        t.buf().set_error(Some(Errno::ENXIO));
        t.buf().set(B_ERROR);
        // biodone at splbio, as an interrupt would call it (the callback and the release
        // included, not only the cache's own section).
        let s = splraise(IPL_BIO);
        biodone(t);
        drop(s);
    }
}

/// `assertwaitok()` (`subr_xxx.c`): the caller may sleep: at no interrupt level
/// (`splassert(IPL_NONE)`) and, under `diagnostic`, holding no mutex; nothing is checked
/// after a panic or inside ddb (`hal::cpu::past_caring`, the C's `panicstr || db_active`),
/// and `SMR_ASSERT_NONCRITICAL()` (`hal::sync::smr`'s depth, since N6.0).
fn assertwaitok() {
    if hal::cpu::past_caring() {
        return;
    }
    splassert(IPL_NONE, "assertwaitok");
    hal::sync::smr::assert_noncritical(); // SMR_ASSERT_NONCRITICAL()
    #[cfg(feature = "diagnostic")]
    {
        let level = hal::cpu::curcpu().mutex_level();
        if level != 0 {
            kpanic(format_args!("assertwaitok: non-zero mutex count: {level}"));
        }
    }
}

/// `bufq_wait(bq)`: a writer sleeps while the queue has `bufq_hi` buffers outstanding.
pub fn bufq_wait(bq: &Bufq) {
    let hi = bq.hi.load(Ordering::Relaxed);
    if hi != 0 {
        assertwaitok();
        let mut st = bq.st.lock();
        while bq.outstanding.load(Ordering::Relaxed) >= hi {
            bq.waiting.fetch_add(1, Ordering::Relaxed);
            let _ = st.sleep_nsec(&raw const bq.waiting, PRIBIO, "bqwait", INFSLP);
            bq.waiting.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// `bufq_done(bq, bp)`: a queued buffer's I/O finished (`biodone`, which took the buffer's
/// `b_bq` handle in its section of the cache's lock: the C's `bp->b_bq = NULL`, and drops it
/// after this call, once that section is over).
pub fn bufq_done(bq: &Bufq, bp: &Buf) {
    let st = bq.st.lock();
    kassert!(bq.outstanding.load(Ordering::Relaxed) > 0);
    let n = bq.outstanding.fetch_sub(1, Ordering::Relaxed) - 1;
    if bq.stop.load(Ordering::Relaxed) != 0 && n == 0 {
        wakeup(&raw const bq.outstanding);
    }
    if bq.waiting.load(Ordering::Relaxed) != 0 && n < st.low {
        wakeup(&raw const bq.waiting);
    }
    drop(st);
    note_done(bp);
}

/// `bufq_quiesce()`: stops every queue and waits for its outstanding I/O.
pub fn bufq_quiesce() {
    let mut cur = {
        let w = BUFQS.lock();
        BUFQS_STOP.store(1, Ordering::Relaxed);
        BUFQ_LIST.first(&w).and_then(Bufq::listed)
    };
    // We can safely walk the list since it can't be modified as long as bufqs_stop is
    // non-zero (each step's link read under bufqs_mtx, the queue held by a handle while its
    // outstanding I/O is waited for).
    while let Some(bq) = cur {
        let mut st = bq.st.lock();
        bq.stop.store(1, Ordering::Relaxed);
        while bq.outstanding.load(Ordering::Relaxed) != 0 {
            let _ = st.sleep_nsec(&raw const bq.outstanding, PRIBIO, "bqquies", INFSLP);
        }
        drop(st);
        let w = BUFQS.lock();
        cur = if bq.entries.is_linked() {
            BUFQ_LIST.next(&w, &bq).and_then(Bufq::listed)
        } else {
            None
        };
    }
}

/// `bufq_restart()`: lets every queue run again.
pub fn bufq_restart() {
    let w = BUFQS.lock();
    for bq in BUFQ_LIST.iter(&w) {
        let st = bq.st.lock();
        bq.stop.store(0, Ordering::Relaxed);
        wakeup(&raw const bq.stop);
        drop(st);
    }
    BUFQS_STOP.store(0, Ordering::Relaxed);
    wakeup(&raw const BUFQS_STOP);
}

/// `bufqs` emptied and `bufqs_stop` cleared, the queues' handles forgotten, never dropped (a
/// host test's fresh memory: the queues an earlier test linked are its memory).
#[cfg(any(test, feature = "doubles"))]
pub fn bufq_test_reset() {
    let mut w = BUFQS.lock();
    while let Some(bq) = BUFQ_LIST.first(&w) {
        core::mem::forget(bq.listed.replace(None));
        BUFQ_LIST.remove_first(&mut w);
    }
    BUFQS_STOP.store(0, Ordering::Relaxed);
}

const _: () = assert!(BUFQ_FIFO == 0 && IPL_BIO > IPL_NONE);
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests for the disk queues: the fifo order, the nscan sorting of segments and the
    // packing of in-order buffers into a short segment (a table), the water marks and
    // `bufq_drain`, a cache buffer and a driver's buffer through a queue, the quiescing of the
    // queues with I/O outstanding, and the counted queue: who holds its handles, and a queue
    // that outlives its owner until its last I/O is done.

    use std::boxed::Box;
    use std::sync::MutexGuard;
    use std::vec::Vec;

    use super::*;
    use crate::fs::bio::{CACHE, brelse, getblk};
    use crate::fs::buf::{B_DONE, BUFQ_FIFO, BUFQ_NSCAN};
    use crate::testutil::{BufTestVnode, bufcache_install};
    use hal::sync::sleep::INFSLP;
    use sysdefs::base::types::Daddr;

    /// The queues' tests share the cache's counters (`kvaslots`): one at a time.
    fn setup() -> MutexGuard<'static, ()> {
        bufcache_install(8 << 20, 512)
    }

    /// A driver's buffer for block `blkno`, leaked for the test.
    fn buf(blkno: Daddr) -> &'static Buf {
        let bp: &'static Buf = Box::leak(Box::new(Buf::new()));
        bp.set_blkno(blkno);
        bp
    }

    /// A queue of discipline `type_`, initialised.
    fn queue(type_: i32) -> BufqRef {
        bufq_init(type_)
    }

    /// The handles of `bq` alive now.
    fn handles(bq: &BufqRef) -> usize {
        MArc::count(bq)
    }

    /// `biodone`'s part for a queued buffer: its `b_bq` taken in a section of the cache's
    /// lock, `bufq_done` called with it, the handle dropped.
    fn done(bp: &Buf) {
        let q = bp.take_bq_locked(&mut CACHE.lock());
        let Some(q) = q else {
            panic!("a queued buffer without its b_bq");
        };
        bufq_done(&q, bp);
    }

    /// Queues the driver's buffers of `blks`.
    fn queue_blocks(bq: &BufqRef, blks: &[Daddr]) {
        for &b in blks {
            bufq_queue(bq, BufRef::foreign(buf(b)));
        }
    }

    /// Everything left on the queue, in dequeue order, each done.
    fn drain_blocks(bq: &Bufq) -> Vec<Daddr> {
        let mut v = Vec::new();
        while let Some(t) = bufq_dequeue(bq) {
            v.push(t.buf().blkno());
            done(t.buf());
        }
        v
    }

    /// The legacy boundary's queue: a cache buffer whose token is parked goes through the
    /// queue with the token left parked (queued and dequeued by a counted link); a driver's
    /// own buffer, or one without a parked token, is refused before anything changes (its
    /// token is queued instead, and the dequeue gives its uncounted link, the token parked).
    #[test]
    fn a_parked_token_stays_parked_through_the_queue() {
        let _g = setup();
        let bq = queue(BUFQ_FIFO);
        let bp = buf(7);
        assert!(!bufq_queue_parked(&bq, bp), "no token parked");
        Buf::park(BufRef::foreign(bp));
        assert!(!bufq_queue_parked(&bq, bp), "a driver's own buffer");
        assert!(!bufq_peek(&bq) && bp.bq(&CACHE.lock()).is_none());
        bufq_queue(&bq, bp.take_parked().expect("still parked"));
        assert!(bp.is_parked() && bq.outstanding() == 1);
        let m = bufq_dequeue_parked(&bq).expect("the buffer");
        assert!(core::ptr::eq(m.get(), bp) && !m.is_counted() && bp.is_parked());
        done(m.get());
        drop(m);
        let t = bp.take_parked().expect("still parked");
        t.release_unlocked();

        // A cache buffer: queued by a counted link, which the dequeue gives back; its b_bq
        // set by the queue, a handle of its own.
        let tv = BufTestVnode::new(64);
        let t = getblk(
            &tv.bufs,
            3,
            sysdefs::base::param::PAGE_SIZE as i32,
            0,
            INFSLP,
        )
        .expect("a buffer");
        let r = t.counted().expect("a cache buffer");
        let cb = r.get().expect("the buffer");
        Buf::park(t);
        assert_eq!(handles(&bq), 2);
        assert!(bufq_queue_parked(&bq, cb));
        assert_eq!(handles(&bq), 3, "b_bq's");
        assert!(cb.bq(&CACHE.lock()).is_some_and(|q| core::ptr::eq(q, &*bq)));
        let m = bufq_dequeue_parked(&bq).expect("the cache buffer");
        assert!(core::ptr::eq(m.get(), cb) && m.is_counted());
        done(m.get());
        assert_eq!(handles(&bq), 2, "biodone's take");
        drop(m);
        brelse(cb.take_parked().expect("still parked"));
        drop(r);
        bufq_destroy(&bq);
    }

    #[test]
    fn fifo_serves_in_arrival_order() {
        let _g = setup();
        let bq = queue(BUFQ_FIFO);
        assert!(!bufq_peek(&bq));
        queue_blocks(&bq, &[30, 10, 20]);
        assert!(bufq_peek(&bq));
        assert_eq!(bq.outstanding(), 3);
        assert_eq!(drain_blocks(&bq), [30, 10, 20]);
        assert_eq!(bq.outstanding(), 0);
        bufq_destroy(&bq);
    }

    #[test]
    fn nscan_sorts_each_segment_by_block() {
        let _g = setup();
        let bq = queue(BUFQ_NSCAN);
        queue_blocks(&bq, &[50, 10, 40, 20, 30]);
        // The first dequeue sorts the fifo into a segment.
        let first = bufq_dequeue(&bq).expect("a buffer");
        assert_eq!(first.buf().blkno(), 10);
        done(first.buf());
        drop(first);
        // The segment was short (5 of BUFQ_NSCAN_N), so an in-order arrival joins it...
        queue_blocks(&bq, &[35]);
        // ...and one before the segment's head waits for the next segment.
        queue_blocks(&bq, &[5]);
        assert_eq!(drain_blocks(&bq), [20, 30, 35, 40, 50, 5]);
        bufq_destroy(&bq);
    }

    #[test]
    fn nscan_orders_as_the_c_does() {
        let _g = setup();
        // (queued before the first dequeue, queued after it, the whole dequeue order).
        let table: &[(&[Daddr], &[Daddr], &[Daddr])] = &[
            (&[3, 1, 2], &[], &[1, 2, 3]),
            (&[1, 1, 1], &[1], &[1, 1, 1, 1]),
            (&[5, 9], &[7, 2], &[5, 9, 2, 7]),
            (&[2, 4], &[5, 3], &[2, 4, 5, 3]),
            (&[4], &[6, 5], &[4, 5, 6]),
            (&[], &[8, 3], &[3, 8]),
        ];
        for (before, after, want) in table {
            let bq = queue(BUFQ_NSCAN);
            queue_blocks(&bq, before);
            let mut got = Vec::new();
            if let Some(t) = bufq_dequeue(&bq) {
                got.push(t.buf().blkno());
                done(t.buf());
            }
            queue_blocks(&bq, after);
            got.extend(drain_blocks(&bq));
            assert_eq!(&got[..], *want, "{before:?} then {after:?}");
            bufq_destroy(&bq);
        }
    }

    #[test]
    fn nscan_sorts_at_most_bufq_nscan_n_at_a_time() {
        let _g = setup();
        let bq = queue(BUFQ_NSCAN);
        let n = BUFQ_NSCAN_N as Daddr;
        // Two segments' worth, in descending order.
        let blks: Vec<Daddr> = (0..n + 3).rev().collect();
        queue_blocks(&bq, &blks);
        let got = drain_blocks(&bq);
        // The first segment is the first BUFQ_NSCAN_N arrivals, sorted; then the rest, sorted.
        let mut first: Vec<Daddr> = (3..n + 3).collect();
        first.extend([0, 1, 2]);
        assert_eq!(got, first);
        bufq_destroy(&bq);
    }

    #[test]
    fn water_marks_follow_the_kva_slots_and_drain_fails_the_rest() {
        let _g = setup();
        // With few kva slots the high mark shrinks to a sixteenth of them (at least 2).
        BCSTATS.kvaslots.store(64, Ordering::Relaxed);
        let bq = queue(BUFQ_FIFO);
        assert_eq!(bq.water_marks(), (4, 2));
        BCSTATS.kvaslots.store(16, Ordering::Relaxed);
        let small = queue(BUFQ_FIFO);
        assert_eq!(small.water_marks(), (2, 1));
        BCSTATS.kvaslots.store(1 << 20, Ordering::Relaxed);
        let big = queue(BUFQ_FIFO);
        assert_eq!(big.water_marks(), (BUFQ_HI, BUFQ_LOW));
        assert_eq!((bq.kind(), big.kind()), (BUFQ_FIFO, BUFQ_FIFO));

        // biodone through bufq_done gives the slot back; drain fails what is still queued.
        let a = buf(1);
        let b = buf(2);
        bufq_queue(&bq, BufRef::foreign(a));
        bufq_queue(&bq, BufRef::foreign(b));
        let first = bufq_dequeue(&bq).expect("a");
        assert!(core::ptr::eq(first.buf(), a));
        biodone(first);
        assert!(a.bq(&CACHE.lock()).is_none() && a.isset(B_DONE));
        assert_eq!(bq.outstanding(), 1);
        bufq_drain(&bq);
        assert!(b.isset(B_ERROR) && b.isset(B_DONE));
        assert!(b.bq(&CACHE.lock()).is_none());
        assert_eq!(b.error(), Some(Errno::ENXIO));
        assert_eq!(bq.outstanding(), 0);
        assert_eq!(
            handles(&bq),
            2,
            "the buffers' handles are gone with their I/O"
        );

        for q in [&bq, &small, &big] {
            bufq_destroy(q);
        }
    }

    #[test]
    fn a_cache_buffer_waits_on_a_queue_with_its_token_parked() {
        let _g = setup();
        let tv = BufTestVnode::new(64);
        let bq = queue(BUFQ_NSCAN);
        let t = getblk(&tv.bufs, 8, 4096, 0, INFSLP).expect("a buffer");
        let bp: *const Buf = t.buf();
        bufq_queue(&bq, t);
        // Parked, counted: the cache cannot free it while it waits.
        let t = bufq_dequeue(&bq).expect("the buffer");
        assert!(core::ptr::eq(t.buf(), bp) && !t.buf().is_parked());
        done(t.buf());
        brelse(t);
        bufq_destroy(&bq);
    }

    /// The counted queue: `bufqs` holds a handle from `bufq_init` to `bufq_destroy`, a queued
    /// buffer one from `bufq_queue` to `biodone`; a queue whose owner dropped its handle after
    /// `bufq_destroy` lives until the last I/O from it is done, and is unlinked from `bufqs`
    /// (a walk no longer meets it).
    #[test]
    fn a_queue_outlives_its_owner_until_its_last_io_is_done() {
        let _g = setup();
        let bq = queue(BUFQ_FIFO);
        assert_eq!(handles(&bq), 2, "the owner's and bufqs's");
        assert!(bq.entries.is_linked());
        let a = buf(3);
        bufq_queue(&bq, BufRef::foreign(a));
        assert_eq!(handles(&bq), 3, "b_bq's");
        let t = bufq_dequeue(&bq).expect("a");
        // The driver started the I/O; the disk is detached and its softc freed.
        bufq_destroy(&bq);
        assert!(!bq.entries.is_linked() && bq.listed().is_none());
        assert_eq!(handles(&bq), 2, "the owner's and the buffer's");
        let weak = MArc::clone(&bq);
        drop(bq);
        assert_eq!(handles(&weak), 2);
        // The I/O ends: biodone's bufq_done runs on the queue the buffer kept alive.
        biodone(t);
        assert_eq!(handles(&weak), 1, "the buffer's handle went with its I/O");
        assert_eq!(weak.outstanding(), 0);
        // No walk of bufqs meets the destroyed queue.
        bufq_restart();
        let w = BUFQS.lock();
        assert!(BUFQ_LIST.iter(&w).all(|q| !core::ptr::eq(q, &*weak)));
    }

    #[test]
    fn quiesce_waits_for_the_outstanding_io() {
        let _g = setup();
        let bq = queue(BUFQ_FIFO);
        queue_blocks(&bq, &[7]);
        let t = bufq_dequeue(&bq).expect("the buffer");
        std::thread::scope(|s| {
            let q = s.spawn(bufq_quiesce);
            // The quiescing thread sleeps on the outstanding I/O until it is done.
            while bq.stop.load(Ordering::Relaxed) == 0 {
                std::thread::yield_now();
            }
            done(t.buf());
            q.join().expect("quiesce");
        });
        assert_eq!(BUFQS_STOP.load(Ordering::Relaxed), 1);
        bufq_restart();
        assert_eq!(BUFQS_STOP.load(Ordering::Relaxed), 0);
        assert_eq!(bq.stop.load(Ordering::Relaxed), 0);
        drop(t);
        bufq_destroy(&bq);
    }
}
/* </TESTS> */

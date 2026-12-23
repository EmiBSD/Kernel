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
 * Copyright (c) 2012-2013 Henning Brauer <henning@openbsd.org>
 * Copyright (c) 1997-1999 Carnegie Mellon University. All Rights Reserved.
 *
 * Permission to use, copy, modify, and distribute this software and
 * its documentation is hereby granted (including for commercial or
 * for-profit use), provided that both the copyright notice and this
 * permission notice appear in all copies of the software, derivative
 * works, or modified versions, and any portions thereof.
 *
 * THIS SOFTWARE IS EXPERIMENTAL AND IS KNOWN TO HAVE BUGS, SOME OF
 * WHICH MAY HAVE SERIOUS CONSEQUENCES.  CARNEGIE MELLON PROVIDES THIS
 * SOFTWARE IN ITS ``AS IS'' CONDITION, AND ANY EXPRESS OR IMPLIED
 * WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED.  IN NO EVENT SHALL CARNEGIE MELLON UNIVERSITY BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT
 * OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR
 * BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
 * LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE
 * USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH
 * DAMAGE.
 *
 * Carnegie Mellon encourages (but does not require) users of this
 * software to return any improvements or extensions that they make,
 * and to grant Carnegie Mellon the rights to redistribute these
 * changes without encumbrance.
 */
/* </LICENSES> */

/* <CODE> */
//! Hierarchical fair service curve packet scheduling: `net/hfsc.c`, the discipline behind pf's
//! `queue ... bandwidth` rules (`pf.conf(5)`).
//!
//! Upstream: sys/net/hfsc.h @ 3ce1f3f79392
//! Upstream: sys/net/hfsc.c @ 3ce1f3f79392
//! LZ: sys/net/hfsc.rs@e8249449d905
//!
//! H-FSC (Stoica, Zhang and Ng, A Hierarchical Fair Service Curve Algorithm for Link-Sharing,
//! Real-Time and Priority Service, SIGCOMM 1997) serves a tree of classes, one per pf queue.
//! A curve says how many bytes a class is due by when. Each dequeue first looks at the leaves
//! with a real-time curve: of those whose eligible time has come, the one with the earliest
//! deadline sends. When there is none it goes down from the root, at each class to the active
//! child with the smallest virtual time, so that the children of a class share what it gets
//! as their link-share curves say. Oleg Cherevko's upper-limit curve bounds that share: a
//! class whose fit time is still to come is passed over.
//!
//! pf fills the tree of an interface in, then hands it to the interface's first send queue
//! ([`HfscIf`], `kernel::net::ifq::ifq_attach`). A leaf keeps its packets in a list of
//! its own or, when it asks for `flows` and has no real-time curve, in a flow queue
//! (`kernel::net::fq_codel`). A class that may not send yet is retried every tick: a timeout
//! starts the send queue while it holds packets ([`hfsc_deferred`]).
//!
//! Curves are integers: x is time in nanoseconds of uptime, y is bytes. All the arithmetic is
//! the C's, `u_int64_t` that wraps, and any curve userland gives is accepted.
//!
//! Locks: the state belongs to whoever holds it: pf while it fills the tree in, `ifq_mtx`
//! once attached. It is freed with the kernel lock, under which its timeout runs.
//!
//! ## Deviations
//! - A class without a link-share curve may have children (by `DIOCADDQUEUE`, root's; `pfctl`
//!   refuses a child queue without a bandwidth), and the first packet of such a child makes the
//!   C's `hfsc_init_vf` read the curve its parent does not have, through a NULL pointer. Here the
//!   activation stops at that parent: the child waits as any class no curve serves
//!   (docs/OPENBSD_BUGS.md 524).
//! - A class becomes active with a packet that finds it empty. The C asks whether one packet is
//!   queued afterwards, so a flow queue of `qlimit 1` counts itself active once more at every
//!   packet it drops for a new one, and when it is empty each of those costs a dequeue that sends
//!   nothing, before its siblings' packets (docs/OPENBSD_BUGS.md 521, decision 71).
//! - A parent learns that a class which joins its active children fits at once. The C tells it only
//!   of a fit time other than 0, so the class waits with siblings held back by their upper limits
//!   for the first of them to fit (docs/OPENBSD_BUGS.md 527, decision 71).
//! - Kept as the C has them, with their rows in docs/OPENBSD_BUGS.md: a negative size passes
//!   [`hfsc_pf_qstats`]' test (522); a class without a link-share curve (again by `DIOCADDQUEUE`
//!   alone) that empties counts itself out of its ancestors' active children, where it was never
//!   counted in (526).
//! - [`HfscIf::addqueue`] answers `EINVAL` for a flow queue on no interface (482), and the image of
//!   the statistics has no uninitialised padding (481).
//! - `hfsc_class_create`'s error path leaves the class counted in the C; nothing reaches it
//!   there (the table grows before it is full) and it does not exist here.
//!
//! ## Redesign
//! - LZ's `&'static` pool items linked by `Cell<Option<&'static HfscClass>>`, behind a `void *`
//!   that every operation casts back -> [`HfscIf`], a value that owns its classes: the class
//!   table is an `MArray` of `PoolBox`es (`hfscclass`, as in the C's `vmstat -m`), and the
//!   parent, the siblings, the children, the active list of each class and the eligible list
//!   of the interface name a class by its slot ([`ClassIx`]). A class is freed by its slot's
//!   drop, never while something points at it. What a dequeue changes in two classes at once
//!   is `Cell`s, read and written under the one lock.
//! - `struct hfsc_if` -> two boxes, the timeout and the rest ([`HfscTree`]): a `Timeout` may not
//!   move and lends no `&mut`, the tree is changed through one (docs/IDIOMS.md).
//! - The active and the eligible list, two copies of one sorted `TAILQ` in the C, are one
//!   [`ClassList`] with the links and the key as arguments.
//! - `struct ifq_ops` -> an arm of `kernel::net::ifq`'s `Discipline`; `struct pfq_ops` ->
//!   [`HfscIf::new`], [`HfscIf::addqueue`], `Drop`, [`hfsc_pf_qstats`], and, for the queue of a
//!   class (`cl_qops` and `cl_qdata`), the closed enum [`HfscClassQ`] (docs/ZERO_UNSAFE.md
//!   0.11). The hidden root class, whose `cl_qops` is NULL in the C, has an empty list.
//! - `hfsc_deq_begin` and `hfsc_deq_commit`, with the class as the cookie between them ->
//!   [`HfscIf::deq`]: `commit` sees the packet begun and answers.
//! - `struct hfsc_runtime_sc` keeps the four values that move in `Cell`s ([`HfscRuntimeSc`]): the
//!   curves are updated in place, as in the C.
//! - The timeout's argument is the interface's index, not its address: [`hfsc_deferred`] looks
//!   it up (`if_get`). It takes `ifq_mtx` once, to test the discipline and arm the timeout again;
//!   the C tests `ifq_ops` without the mutex and then takes it.
//! - `hfsc_free`'s loop, which destroys the leaves again and again until no class has children,
//!   is the table's drop.
//! - The clock is an argument of the inner operations, so that the tests set the time.
//! - `hfsc_pf_qstats` returns the image by value; the caller copies it out.

use core::cell::Cell;
use core::ffi::c_void;

use hal::cpu::intr::IPL_NONE;
use hal::mem::malloc::{M_WAITOK, MArray, MBox};
use hal::mem::pool::{BoxPool, PR_WAITOK, PoolBox};
use hal::sync::klock::kernel_assert_locked;
use sysdefs::base::errno::Errno;
use sysdefs::net::hfsc::{
    HFSC_DEFAULT_CLASSES, HFSC_DEFAULT_QLIMIT, HFSC_DEFAULTCLASS, HFSC_MAX_CLASSES,
    HFSC_ROOT_CLASS, HfscClassStats, HfscPktcntr, HfscSc,
};
use sysdefs::net::pfvar::{PFQS_FLOWQUEUE, PfQueueScspec, PfQueuespecWire};

use crate::assert::{kassert, kpanic};
use crate::net::fq_codel::Fqcodel;
use crate::net::if_::{M_DEVBUF, if_get, if_put};
use crate::net::if_var::Ifnet;
use crate::net::ifq::{Discipline, ifq_empty, ifq_q_enter, ifq_start};
use crate::net::mbuf::{
    Mbuf, MbufBox, MbufList, ml_dequeue, ml_empty, ml_enlist, ml_enqueue, ml_len,
};
use crate::time::tc::nsecuptime;
use crate::time::timeout::{KCLOCK_NONE, Timeout, tick_nsec};

/// `HFSC_FREQ`: clock ticks a second (nanoseconds).
const HFSC_FREQ: u64 = 1_000_000_000;
/// `HFSC_HT_INFINITY`: a time that never comes.
const HFSC_HT_INFINITY: u64 = u64::MAX;

// Slopes are scaled to keep digits: `sm` is bytes per nanosecond << SM_SHIFT and `ism`
// nanoseconds per byte << ISM_SHIFT, which leaves 100 Kbit/s to 1 Gbit/s at least three
// decimal digits each.

/// `SM_SHIFT`: the scale of a slope.
const SM_SHIFT: u32 = 24;
/// `ISM_SHIFT`: the scale of an inverse slope.
const ISM_SHIFT: u32 = 10;
/// `SM_MASK`.
const SM_MASK: u64 = (1 << SM_SHIFT) - 1;
/// `ISM_MASK`.
const ISM_MASK: u64 = (1 << ISM_SHIFT) - 1;

/// `struct hfsc_internal_sc`: a service curve of two segments, its slopes scaled. The inverse
/// slopes and the height of the first segment are kept so that no packet costs a division.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
struct HfscInternalSc {
    /// `sm1`: scaled slope of the first segment.
    sm1: u64,
    /// `ism1`: its scaled inverse.
    ism1: u64,
    /// `dx`: the width of the first segment.
    dx: u64,
    /// `dy`: its height.
    dy: u64,
    /// `sm2`: scaled slope of the second segment.
    sm2: u64,
    /// `ism2`: its scaled inverse.
    ism2: u64,
}

impl HfscInternalSc {
    /// `hfsc_sc2isc`: the curve userland gave, scaled.
    fn new(sc: &HfscSc) -> Self {
        let sm1 = m2sm(sc.m1);
        let dx = d2dx(sc.d);
        Self {
            sm1,
            ism1: m2ism(sc.m1),
            dx,
            dy: seg_x2y(dx, sm1),
            sm2: m2sm(sc.m2),
            ism2: m2ism(sc.m2),
        }
    }

    /// The curve as the statistics report it, rounded by the scaling.
    fn external(&self) -> HfscSc {
        HfscSc::new(sm2m(self.sm1), dx2d(self.dx), sm2m(self.sm2))
    }
}

/// `struct hfsc_runtime_sc`: a service curve started at some point (x, y). The slopes stay; the
/// start and the first segment move.
#[derive(Clone, Default, Debug)]
struct HfscRuntimeSc {
    /// `x`: where it starts, in time.
    x: Cell<u64>,
    /// `y`: where it starts, in bytes.
    y: Cell<u64>,
    /// `sm1`.
    sm1: u64,
    /// `ism1`.
    ism1: u64,
    /// `dx`: the width of what is left of the first segment.
    dx: Cell<u64>,
    /// `dy`: its height.
    dy: Cell<u64>,
    /// `sm2`.
    sm2: u64,
    /// `ism2`.
    ism2: u64,
}

impl HfscRuntimeSc {
    /// `hfsc_rtsc_init`: `isc` started at (x, y).
    fn new(isc: &HfscInternalSc, x: u64, y: u64) -> Self {
        Self {
            x: Cell::new(x),
            y: Cell::new(y),
            sm1: isc.sm1,
            ism1: isc.ism1,
            dx: Cell::new(isc.dx),
            dy: Cell::new(isc.dy),
            sm2: isc.sm2,
            ism2: isc.ism2,
        }
    }

    /// `hfsc_rtsc_y2x`: when the curve reaches `y`.
    fn y2x(&self, y: u64) -> u64 {
        let (x0, y0, dx, dy) = (self.x.get(), self.y.get(), self.dx.get(), self.dy.get());
        if y < y0 {
            x0
        } else if y <= y0.wrapping_add(dy) {
            // on the first segment
            if dy == 0 {
                x0.wrapping_add(dx)
            } else {
                x0.wrapping_add(seg_y2x(y - y0, self.ism1))
            }
        } else {
            // on the second
            let y = y.wrapping_sub(y0).wrapping_sub(dy);
            x0.wrapping_add(dx).wrapping_add(seg_y2x(y, self.ism2))
        }
    }

    /// `hfsc_rtsc_x2y`: what the curve has reached at `x`.
    fn x2y(&self, x: u64) -> u64 {
        let (x0, y0, dx, dy) = (self.x.get(), self.y.get(), self.dx.get(), self.dy.get());
        if x <= x0 {
            y0
        } else if x <= x0.wrapping_add(dx) {
            // on the first segment
            y0.wrapping_add(seg_x2y(x - x0, self.sm1))
        } else {
            // on the second
            let x = x.wrapping_sub(x0).wrapping_sub(dx);
            y0.wrapping_add(dy).wrapping_add(seg_x2y(x, self.sm2))
        }
    }

    /// `hfsc_rtsc_min`: the curve becomes the smaller, at each point, of itself and of `isc`
    /// started at (x, y).
    fn min(&self, isc: &HfscInternalSc, x: u64, y: u64) {
        let y1 = self.x2y(x);

        if isc.sm1 <= isc.sm2 {
            // Convex: whichever is lower at x is lower from there on.
            if y1 >= y {
                self.x.set(x);
                self.y.set(y);
            }
            return;
        }

        // Concave: the two can cross within the first segment.
        if y1 <= y {
            return;
        }

        let y2 = self.x2y(x.wrapping_add(isc.dx));
        if y2 >= y.wrapping_add(isc.dy) {
            // `isc` is lower up to its knee, and so after it.
            self.x.set(x);
            self.y.set(y);
            self.dx.set(isc.dx);
            self.dy.set(isc.dy);
            return;
        }

        // They cross: follow `isc` until it has made up the difference y1 - y, which the slopes
        // close at sm1 - sm2, later by what is left of this curve's own first segment.
        let mut dx = ((y1 - y) << SM_SHIFT) / (isc.sm1 - isc.sm2);
        let knee = self.x.get().wrapping_add(self.dx.get());
        if knee > x {
            dx = dx.wrapping_add(knee - x);
        }

        self.x.set(x);
        self.y.set(y);
        self.dx.set(dx);
        self.dy.set(seg_x2y(dx, isc.sm1));
    }

    /// This curve placed where `other`, of the same slopes, is.
    fn place_at(&self, other: &Self) {
        self.x.set(other.x.get());
        self.y.set(other.y.get());
        self.dx.set(other.dx.get());
        self.dy.set(other.dy.get());
    }
}

/// `cl_qops` and `cl_qdata`: where a class keeps its packets.
enum HfscClassQ {
    /// `pfq_hfsc_ops` over `struct hfsc_classq`: a list, bounded by the class's `cl_qlimit`.
    Fifo(MbufList),
    /// What `pf_queue_manager` answers for a queue with `flows`.
    FqCodel(MBox<Fqcodel>),
}

impl HfscClassQ {
    /// `pfq_qlength`.
    fn qlength(&self) -> u32 {
        match self {
            Self::Fifo(q) => ml_len(q),
            Self::FqCodel(fqc) => fqc.qlength(),
        }
    }

    /// `pfq_enqueue`: keeps `m`, or returns the packet to drop, `m` or another. Only the flow
    /// queue asks for the time.
    fn enq(&mut self, qlimit: i32, clock: &impl Fn() -> u64, m: MbufBox) -> Option<MbufBox> {
        match self {
            Self::Fifo(q) => {
                if ml_len(q) >= qlimit as u32 {
                    return Some(m);
                }
                ml_enqueue(q, m);
                None
            }
            Self::FqCodel(fqc) => fqc.enq_at(clock(), m),
        }
    }

    /// `pfq_deq_begin`, then `pfq_deq_commit` when `commit` answers `true`.
    fn deq(
        &mut self,
        now: u64,
        free_ml: &mut MbufList,
        commit: impl FnOnce(&Mbuf) -> bool,
    ) -> Option<MbufBox> {
        match self {
            Self::Fifo(q) => {
                if commit(q.first()?) {
                    ml_dequeue(q)
                } else {
                    None
                }
            }
            Self::FqCodel(fqc) => fqc.deq_at(now, free_ml, commit),
        }
    }

    /// `pfq_purge`.
    fn purge(&mut self, ml: &mut MbufList) {
        match self {
            Self::Fifo(q) => ml_enlist(ml, q),
            Self::FqCodel(fqc) => fqc.purge(ml),
        }
    }

    /// The length of the packet at the head of a list: `MBUF_LIST_FIRST(&cl->cl_q.q)`, which the
    /// C reads for a class with a real-time curve, never a flow queue.
    fn next_len(&self) -> i32 {
        match self {
            Self::Fifo(q) => q.first().map_or(0, |m| m.m_pkthdr().len.get()),
            Self::FqCodel(_) => 0,
        }
    }
}

/// A class's slot in the table (at most [`HFSC_MAX_CLASSES`] of them).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct ClassIx(u16);

/// `TAILQ_ENTRY(hfsc_class)` by slot.
#[derive(Default, Debug)]
struct ClassLinks {
    /// The class before, `None` in the first.
    prev: Cell<Option<ClassIx>>,
    /// The class after, `None` in the last.
    next: Cell<Option<ClassIx>>,
}

/// `TAILQ_HEAD(, hfsc_class)` by slot: a list of the classes of one [`ClassTbl`], sorted by a
/// key. Its operations are the table's.
#[derive(Default, Debug)]
struct ClassList {
    /// The first class.
    first: Cell<Option<ClassIx>>,
    /// The last one.
    last: Cell<Option<ClassIx>>,
}

/// `struct hfsc_class`.
#[allow(
    clippy::struct_field_names,
    reason = "the fields keep the C struct hfsc_class's cl_* names so the C can be grepped"
)]
struct HfscClass {
    /// `cl_id`: a sequence number (just for debug).
    cl_id: u32,
    /// `cl_handle`: the pf queue's id.
    cl_handle: u32,

    /// `cl_parent`: `None` in the hidden root alone.
    cl_parent: Option<ClassIx>,
    /// `cl_siblings`: the next child of the same parent.
    cl_siblings: Cell<Option<ClassIx>>,
    /// `cl_children`: the first child; a class with one queues no packet.
    cl_children: Cell<Option<ClassIx>>,

    /// `cl_qops`, `cl_qdata`.
    cl_q: HfscClassQ,
    /// `cl_q.qlimit`: reported by a flow queue too, which has a limit of its own.
    cl_qlimit: i32,

    /// `cl_total`: total work in bytes.
    cl_total: Cell<u64>,
    /// `cl_cumul`: the part of it done by real-time criteria.
    cl_cumul: Cell<u64>,
    /// `cl_d`: deadline.
    cl_d: Cell<u64>,
    /// `cl_e`: eligible time.
    cl_e: Cell<u64>,
    /// `cl_vt`: virtual time.
    cl_vt: Cell<u64>,
    /// `cl_f`: when the class fits for link-sharing: the later of `cl_myf` and `cl_cfmin`.
    cl_f: Cell<u64>,
    /// `cl_myf`: the fit time of its own upper-limit curve.
    cl_myf: Cell<u64>,
    /// `cl_myfadj`: what is added to it so that an idle past earns nothing.
    cl_myfadj: Cell<u64>,
    /// `cl_cfmin`: the earliest fit time of its active children.
    cl_cfmin: Cell<u64>,
    /// `cl_cvtmin`: the smallest virtual time among the children that fitted; it only grows
    /// within a period.
    cl_cvtmin: Cell<u64>,
    /// `cl_vtadj`: adjustment of the virtual time within a period.
    cl_vtadj: Cell<u64>,
    /// `cl_vtoff`: its offset from one period to the next.
    cl_vtoff: Cell<u64>,
    /// `cl_cvtmax`: the largest virtual time of a child in the last period.
    cl_cvtmax: Cell<u64>,
    /// `cl_initvt`: the virtual time it started at (for debugging).
    cl_initvt: Cell<u64>,

    /// `cl_rsc`: the real-time curve.
    cl_rsc: Option<PoolBox<HfscInternalSc>>,
    /// `cl_fsc`: the link-share curve.
    cl_fsc: Option<PoolBox<HfscInternalSc>>,
    /// `cl_usc`: the upper-limit curve.
    cl_usc: Option<PoolBox<HfscInternalSc>>,
    /// `cl_deadline`: the deadline curve.
    cl_deadline: HfscRuntimeSc,
    /// `cl_eligible`: the eligible curve.
    cl_eligible: HfscRuntimeSc,
    /// `cl_virtual`: the virtual curve.
    cl_virtual: HfscRuntimeSc,
    /// `cl_ulimit`: the upper-limit curve.
    cl_ulimit: HfscRuntimeSc,

    /// `cl_vtperiod`: how many periods its children had.
    cl_vtperiod: Cell<u32>,
    /// `cl_parentperiod`: the parent's when this class last became active.
    cl_parentperiod: Cell<u32>,
    /// `cl_nactive`: active children (a leaf counts itself).
    cl_nactive: Cell<i32>,
    /// `cl_actc`: the active children by virtual time.
    cl_actc: ClassList,
    /// `cl_actlist`: the links of the parent's `cl_actc`.
    cl_actlist: ClassLinks,
    /// `cl_ellist`: the links of `hif_eligible`.
    cl_ellist: ClassLinks,

    /// `cl_stats.xmit_cnt`.
    cl_xmit_cnt: Cell<HfscPktcntr>,
    /// `cl_stats.drop_cnt`.
    cl_drop_cnt: Cell<HfscPktcntr>,
    /// `cl_stats.period`: how many times it became active.
    cl_period: Cell<u32>,
}

impl HfscClass {
    /// `hfsc_getclstats`: the statistics at `now`.
    fn stats(&self, now: u64) -> HfscClassStats {
        let sc = |isc: &Option<PoolBox<HfscInternalSc>>| {
            isc.as_ref().map_or(HfscSc::default(), |isc| isc.external())
        };

        let mut sp = HfscClassStats::default();
        sp.class_id = self.cl_id;
        sp.class_handle = self.cl_handle;

        sp.rsc = sc(&self.cl_rsc);
        sp.fsc = sc(&self.cl_fsc);
        sp.usc = sc(&self.cl_usc);

        sp.total = self.cl_total.get();
        sp.cumul = self.cl_cumul.get();

        sp.d = self.cl_d.get();
        sp.e = self.cl_e.get();
        sp.vt = self.cl_vt.get();
        sp.f = self.cl_f.get();

        sp.initvt = self.cl_initvt.get();
        sp.vtperiod = self.cl_vtperiod.get();
        sp.parentperiod = self.cl_parentperiod.get();
        sp.nactive = self.cl_nactive.get();
        sp.vtoff = self.cl_vtoff.get();
        sp.cvtmax = self.cl_cvtmax.get();
        sp.myf = self.cl_myf.get();
        sp.cfmin = self.cl_cfmin.get();
        sp.cvtmin = self.cl_cvtmin.get();
        sp.myfadj = self.cl_myfadj.get();
        sp.vtadj = self.cl_vtadj.get();

        sp.cur_time = now;
        sp.machclk_freq = HFSC_FREQ as u32;

        sp.qlength = self.cl_q.qlength();
        sp.qlimit = self.cl_qlimit as u32;
        sp.xmit_cnt = self.cl_xmit_cnt.get();
        sp.drop_cnt = self.cl_drop_cnt.get();
        sp.period = self.cl_period.get();
        // red and rio's: always 0
        sp.qtype = 0;
        sp
    }
}

/// `hif_class_tbl`: the classes, each owned by its slot. A [`ClassIx`] is made when a class
/// takes a slot; classes leave only while the tree is being filled in, unlinked first.
struct ClassTbl(MArray<Option<PoolBox<HfscClass>>>);

impl ClassTbl {
    /// The class in slot `ix`.
    fn cl(&self, ix: ClassIx) -> &HfscClass {
        match &self.0[usize::from(ix.0)] {
            Some(cl) => cl,
            None => no_class(ix),
        }
    }

    /// The class in slot `ix`, to change its queue.
    fn cl_mut(&mut self, ix: ClassIx) -> &mut HfscClass {
        match &mut self.0[usize::from(ix.0)] {
            Some(cl) => cl,
            None => no_class(ix),
        }
    }

    /// The slot a handle would have if nobody took it: its lower bits, so to speak.
    fn home(&self, handle: u32) -> usize {
        (handle as usize) % self.0.len()
    }

    /// `hfsc_clh2cph`: the class of handle `handle`: in its own slot, else looked for in all.
    fn find(&self, handle: u32) -> Option<ClassIx> {
        if handle == 0 {
            return None;
        }
        let is = |slot: &Option<PoolBox<HfscClass>>| {
            slot.as_ref().is_some_and(|cl| cl.cl_handle == handle)
        };
        let home = self.home(handle);
        let i = if is(&self.0[home]) {
            home
        } else {
            self.0.iter().position(is)?
        };
        Some(ClassIx(i as u16))
    }

    /// `hfsc_nextclass`: the class after `ix`, parents before their children.
    fn next_class(&self, ix: ClassIx) -> Option<ClassIx> {
        let cl = self.cl(ix);
        if let Some(child) = cl.cl_children.get() {
            return Some(child);
        }
        let mut cl = Some(cl);
        while let Some(c) = cl {
            if let Some(sib) = c.cl_siblings.get() {
                return Some(sib);
            }
            cl = c.cl_parent.map(|p| self.cl(p));
        }
        None
    }

    /// The classes of `list`, in order.
    fn list_iter(
        &self,
        list: &ClassList,
        links: impl Fn(&HfscClass) -> &ClassLinks,
    ) -> impl Iterator<Item = (ClassIx, &HfscClass)> {
        let mut next = list.first.get();
        core::iter::from_fn(move || {
            let ix = next?;
            let cl = self.cl(ix);
            next = links(cl).next.get();
            Some((ix, cl))
        })
    }

    /// `TAILQ_INSERT_BEFORE` the class `at`, or `TAILQ_INSERT_TAIL` when it is `None`. `ix` is on
    /// no list of these links.
    fn list_insert_at(
        &self,
        list: &ClassList,
        links: impl Fn(&HfscClass) -> &ClassLinks,
        at: Option<ClassIx>,
        ix: ClassIx,
    ) {
        let prev = match at {
            Some(at) => links(self.cl(at)).prev.replace(Some(ix)),
            None => list.last.replace(Some(ix)),
        };
        match prev {
            Some(prev) => links(self.cl(prev)).next.set(Some(ix)),
            None => list.first.set(Some(ix)),
        }
        let l = links(self.cl(ix));
        l.prev.set(prev);
        l.next.set(at);
    }

    /// `TAILQ_REMOVE`: `ix`, which is on `list`, off it.
    fn list_remove(
        &self,
        list: &ClassList,
        links: impl Fn(&HfscClass) -> &ClassLinks,
        ix: ClassIx,
    ) {
        let l = links(self.cl(ix));
        let (prev, next) = (l.prev.take(), l.next.take());
        if let Some(prev) = prev {
            links(self.cl(prev)).next.set(next);
        } else {
            if list.first.get() != Some(ix) {
                kpanic(format_args!(
                    "hfsc: class {} is on no list",
                    self.cl(ix).cl_handle
                ));
            }
            list.first.set(next);
        }
        match next {
            Some(next) => links(self.cl(next)).prev.set(prev),
            None => list.last.set(prev),
        }
    }

    /// `hfsc_ellist_insert`, `hfsc_actlist_insert`: `ix` into a list sorted by `key`, after its
    /// equals. The last class first: a class that becomes active has the latest times.
    fn list_insert(
        &self,
        list: &ClassList,
        links: impl Fn(&HfscClass) -> &ClassLinks,
        key: impl Fn(&HfscClass) -> u64,
        ix: ClassIx,
    ) {
        let k = key(self.cl(ix));
        let at = match list.last.get() {
            Some(last) if key(self.cl(last)) > k => self
                .list_iter(list, &links)
                .find(|(_, p)| k < key(p))
                .map(|(at, _)| at),
            _ => None,
        };
        self.list_insert_at(list, links, at, ix);
    }

    /// `hfsc_ellist_update`, `hfsc_actlist_update`: `ix`, whose key grew, to its new place, the
    /// next class being out of order with it: to the tail, else before the first class of a
    /// larger key past the next one.
    fn list_move(
        &self,
        list: &ClassList,
        links: impl Fn(&HfscClass) -> &ClassLinks,
        key: impl Fn(&HfscClass) -> u64,
        ix: ClassIx,
        next: ClassIx,
    ) {
        let k = key(self.cl(ix));
        let at = match list.last.get() {
            Some(last) if key(self.cl(last)) > k => {
                let mut p = links(self.cl(next)).next.get();
                while let Some(n) = p
                    && key(self.cl(n)) <= k
                {
                    p = links(self.cl(n)).next.get();
                }
                p
            }
            _ => None,
        };
        self.list_remove(list, &links, ix);
        self.list_insert_at(list, links, at, ix);
    }

    /// `hfsc_actlist_firstfit`: of the active children of `cl`, the first whose fit time has
    /// come.
    fn first_fit(&self, cl: &HfscClass, now: u64) -> Option<(ClassIx, &HfscClass)> {
        self.list_iter(&cl.cl_actc, actlist)
            .find(|(_, p)| p.cl_f.get() <= now)
    }

    /// `hfsc_init_vf`: `ix`, a leaf that got its first packet, and the ancestors that become
    /// active with it, onto the active lists of their parents.
    fn init_vf(&self, ix: ClassIx, clock: &impl Fn() -> u64) {
        let mut now = 0;
        let mut go_active = true;

        let (mut ix, mut cl) = (ix, self.cl(ix));
        while let Some(pix) = cl.cl_parent {
            // The C has a curve in the leaf and assumes one above it (the module's first
            // deviation).
            let Some(fsc) = &cl.cl_fsc else {
                break;
            };
            let parent = self.cl(pix);

            if go_active {
                let nactive = cl.cl_nactive.get();
                cl.cl_nactive.set(nactive.wrapping_add(1));
                go_active = nactive == 0;
            }

            if go_active {
                self.start_vt(cl, parent);

                // update the virtual curve
                let vtoff = cl.cl_vtoff.get();
                let vt = cl.cl_vt.get().wrapping_add(vtoff);
                cl.cl_virtual.min(fsc, vt, cl.cl_total.get());
                if cl.cl_virtual.x.get() == vt {
                    cl.cl_virtual.x.set(vt.wrapping_sub(vtoff));
                    cl.cl_vtoff.set(0);
                }
                cl.cl_vtadj.set(0);

                cl.cl_vtperiod.set(cl.cl_vtperiod.get().wrapping_add(1));
                // The parent's period starts with this child: it is counted below, one level up.
                let starting = u32::from(parent.cl_nactive.get() == 0);
                cl.cl_parentperiod
                    .set(parent.cl_vtperiod.get().wrapping_add(starting));
                cl.cl_f.set(0);

                self.list_insert(&parent.cl_actc, actlist, by_vt, ix);

                if let Some(usc) = &cl.cl_usc {
                    if now == 0 {
                        now = clock();
                    }
                    cl.cl_ulimit.min(usc, now, cl.cl_total.get());
                    cl.cl_myf.set(cl.cl_ulimit.y2x(cl.cl_total.get()));
                    cl.cl_myfadj.set(0);
                }

                // What `update_cfmin` finds with a child that fits now, as this one does unless
                // `update_f` says otherwise; the C leaves the parent's as it was
                // (OPENBSD_BUGS 527).
                parent.cl_cfmin.set(0);
            }

            self.update_f(cl, parent);

            (ix, cl) = (pix, parent);
        }
    }

    /// `hfsc_init_vf`'s virtual time of a class that joins the active children of `parent`.
    fn start_vt(&self, cl: &HfscClass, parent: &HfscClass) {
        if let Some(max_cl) = parent.cl_actc.last.get() {
            // Between the smallest and the largest of its siblings; within the period it left
            // in, never back.
            let mut vt = self.cl(max_cl).cl_vt.get();
            let cvtmin = parent.cl_cvtmin.get();
            if cvtmin != 0 {
                vt = cvtmin.wrapping_add(vt) / 2;
            }

            if parent.cl_vtperiod.get() != cl.cl_parentperiod.get() || vt > cl.cl_vt.get() {
                cl.cl_vt.set(vt);
            }
        } else {
            // The first child of a new period. Every child's offset grows by the largest virtual
            // time of the last one, so that no sum of the two goes back.
            let vt = parent.cl_cvtmax.get();
            let mut p = parent.cl_children.get();
            while let Some(c) = p.map(|p| self.cl(p)) {
                c.cl_vtoff.set(c.cl_vtoff.get().wrapping_add(vt));
                p = c.cl_siblings.get();
            }
            cl.cl_vt.set(0);
            parent.cl_cvtmax.set(0);
            parent.cl_cvtmin.set(0);
        }
        cl.cl_initvt.set(cl.cl_vt.get());
    }

    /// `hfsc_update_vf`: `len` bytes charged to `ix` and its ancestors, each moved along its
    /// virtual curve, or off its parent's active list when nothing is left in it.
    fn update_vf(&self, ix: ClassIx, len: i32, now: u64) {
        let (mut ix, mut cl) = (ix, self.cl(ix));
        let mut go_passive = cl.cl_q.qlength() == 0;

        while let Some(pix) = cl.cl_parent {
            let parent = self.cl(pix);
            cl.cl_total.set(cl.cl_total.get().wrapping_add(len as u64));

            // As the C, `go_passive` goes past a class without a curve (OPENBSD_BUGS 526).
            if cl.cl_fsc.is_some() && cl.cl_nactive.get() != 0 {
                if go_passive {
                    let nactive = cl.cl_nactive.get().wrapping_sub(1);
                    cl.cl_nactive.set(nactive);
                    go_passive = nactive == 0;
                }

                if go_passive {
                    if cl.cl_vt.get() > parent.cl_cvtmax.get() {
                        parent.cl_cvtmax.set(cl.cl_vt.get());
                    }
                    self.list_remove(&parent.cl_actc, actlist, ix);
                    self.update_cfmin(parent);
                } else {
                    self.advance_vt(ix, cl, parent, now);
                    self.update_f(cl, parent);
                }
            }

            (ix, cl) = (pix, parent);
        }
    }

    /// `hfsc_update_vf`'s new virtual and fit times of a class that stays active.
    fn advance_vt(&self, ix: ClassIx, cl: &HfscClass, parent: &HfscClass, now: u64) {
        let total = cl.cl_total.get();
        let mut vt = cl
            .cl_virtual
            .y2x(total)
            .wrapping_sub(cl.cl_vtoff.get())
            .wrapping_add(cl.cl_vtadj.get());

        // Behind the siblings that were served: it was passed over because it did not fit. It
        // goes on from where they are.
        let cvtmin = parent.cl_cvtmin.get();
        if vt < cvtmin {
            cl.cl_vtadj.set(cl.cl_vtadj.get().wrapping_add(cvtmin - vt));
            vt = cvtmin;
        }
        cl.cl_vt.set(vt);

        // Its virtual time only grows while it is active: nothing to do while the next class is
        // still ahead.
        if let Some(next) = cl.cl_actlist.next.get()
            && self.cl(next).cl_vt.get() <= vt
        {
            self.list_move(&parent.cl_actc, actlist, by_vt, ix, next);
        }

        if cl.cl_usc.is_some() {
            let mut myf = cl.cl_myfadj.get().wrapping_add(cl.cl_ulimit.y2x(total));

            // More than a tick behind the clock, it used less than its limit: the unused part is
            // not saved up. In a steady state under the limit it stays within a tick.
            if myf < now.wrapping_sub(tick_nsec() as u64) {
                let delta = now.wrapping_sub(myf);
                cl.cl_myfadj.set(cl.cl_myfadj.get().wrapping_add(delta));
                myf = now;
            }
            cl.cl_myf.set(myf);
        }
    }

    /// The end of a step of `hfsc_init_vf` and of `hfsc_update_vf`: a class fits once its own limit
    /// and its children's let it.
    fn update_f(&self, cl: &HfscClass, parent: &HfscClass) {
        let f = cl.cl_myf.get().max(cl.cl_cfmin.get());
        if f != cl.cl_f.get() {
            cl.cl_f.set(f);
            self.update_cfmin(parent);
        }
    }

    /// `hfsc_update_cfmin`: the earliest fit time of the active children, 0 without any.
    fn update_cfmin(&self, cl: &HfscClass) {
        let mut cfmin = None;
        for (_, p) in self.list_iter(&cl.cl_actc, actlist) {
            let f = p.cl_f.get();
            if f == 0 {
                cfmin = None;
                break;
            }
            cfmin = Some(cfmin.map_or(f, |c: u64| c.min(f)));
        }
        cl.cl_cfmin.set(cfmin.unwrap_or(0));
    }
}

/// `struct hfsc_if` but its timeout: the tree of classes of one interface.
#[allow(
    clippy::struct_field_names,
    reason = "the fields keep the C struct hfsc_if's hif_* names so the C can be grepped"
)]
struct HfscTree {
    /// `hif_rootclass`: the hidden root, parent of pf's root queue.
    hif_rootclass: Option<ClassIx>,
    /// `hif_defaultclass`: gets the packets of no other class.
    hif_defaultclass: Option<ClassIx>,
    /// `hif_class_tbl`, `hif_allocated`.
    hif_class_tbl: ClassTbl,
    /// `hif_classes`: how many classes there are.
    hif_classes: u32,
    /// `hif_classid`: the next `cl_id`.
    hif_classid: u32,
    /// `hif_microtime`: when the last packet was begun.
    hif_microtime: u64,
    /// `hif_eligible`: the active classes with a real-time curve, by eligible time.
    hif_eligible: ClassList,
}

/// The curves of a class to create; an all-zero one is none.
#[derive(Default)]
struct Curves {
    /// Real-time.
    rsc: HfscSc,
    /// Link-share.
    fsc: HfscSc,
    /// Upper limit.
    usc: HfscSc,
}

impl HfscTree {
    /// No class yet.
    fn new() -> Self {
        Self {
            hif_rootclass: None,
            hif_defaultclass: None,
            hif_class_tbl: ClassTbl(class_slots(HFSC_DEFAULT_CLASSES, |_| None)),
            hif_classes: 0,
            hif_classid: 0,
            hif_microtime: 0,
            hif_eligible: ClassList::default(),
        }
    }

    /// [`HfscIf::addqueue`].
    fn addqueue(&mut self, q: &PfQueuespecWire, ifp: Option<&'static Ifnet>) -> Result<(), Errno> {
        kassert!(q.qid != 0);

        let sc = |s: &PfQueueScspec| HfscSc::new(s.m1.absolute, s.d, s.m2.absolute);
        let curves = Curves {
            rsc: sc(&q.realtime),
            fsc: sc(&q.linkshare),
            usc: sc(&q.upperlimit),
        };

        // Root queue must have non-zero linksharing parameters
        if q.parent_qid == 0 && no_curve(&curves.fsc) {
            return Err(Errno::EINVAL);
        }

        let mut np = None;
        let parent = if q.parent_qid == 0 && self.hif_rootclass.is_none() {
            np = self.class_create(&Curves::default(), None, 0, 0, HFSC_ROOT_CLASS | q.qid);
            np
        } else {
            self.hif_class_tbl.find(q.parent_qid)
        }
        .ok_or(Errno::EINVAL)?;

        if self.hif_class_tbl.find(q.qid).is_some() {
            self.class_destroy(np);
            return Err(Errno::EBUSY);
        }

        let (qlimit, flags) = (q.qlimit as i32, q.flags as i32);
        let Some(cl) = self.class_create(&curves, Some(parent), qlimit, flags, q.qid) else {
            self.class_destroy(np);
            return Err(Errno::ENOMEM);
        };

        // Attach a queue manager if specified (pf_queue_manager). Realtime class cannot be used
        // with an external queue manager.
        if q.flags & PFQS_FLOWQUEUE != 0 && self.hif_class_tbl.cl(cl).cl_rsc.is_none() {
            match flow_queue(q, ifp) {
                Ok(fqc) => self.hif_class_tbl.cl_mut(cl).cl_q = HfscClassQ::FqCodel(fqc),
                Err(error) => {
                    self.class_destroy(Some(cl));
                    self.class_destroy(np);
                    return Err(error);
                }
            }
        }

        Ok(())
    }

    /// `hfsc_class_create`: the class of handle `qid` under `parent`, in the slot of its handle or
    /// the first free one; the table doubled when it is full. `None` past
    /// [`HFSC_MAX_CLASSES`].
    fn class_create(
        &mut self,
        curves: &Curves,
        parent: Option<ClassIx>,
        qlimit: i32,
        flags: i32,
        qid: u32,
    ) -> Option<ClassIx> {
        self.grow_class_tbl()?;

        let cl_rsc = internal_sc(&curves.rsc).ok()?;
        let cl_fsc = internal_sc(&curves.fsc).ok()?;
        let cl_usc = internal_sc(&curves.usc).ok()?;
        let start = |isc: &Option<PoolBox<HfscInternalSc>>| {
            isc.as_ref()
                .map_or_else(HfscRuntimeSc::default, |isc| HfscRuntimeSc::new(isc, 0, 0))
        };

        let cl_id = self.hif_classid;
        let cl = HFSC_CLASS_PL.get(PR_WAITOK, || HfscClass {
            cl_id,
            cl_handle: qid,
            cl_parent: parent,
            cl_siblings: Cell::new(None),
            cl_children: Cell::new(None),
            cl_q: HfscClassQ::Fifo(MbufList::new()),
            cl_qlimit: if qlimit == 0 {
                HFSC_DEFAULT_QLIMIT
            } else {
                qlimit
            },
            cl_total: Cell::new(0),
            cl_cumul: Cell::new(0),
            cl_d: Cell::new(0),
            cl_e: Cell::new(0),
            cl_vt: Cell::new(0),
            cl_f: Cell::new(0),
            cl_myf: Cell::new(0),
            cl_myfadj: Cell::new(0),
            cl_cfmin: Cell::new(0),
            cl_cvtmin: Cell::new(0),
            cl_vtadj: Cell::new(0),
            cl_vtoff: Cell::new(0),
            cl_cvtmax: Cell::new(0),
            cl_initvt: Cell::new(0),
            cl_deadline: start(&cl_rsc),
            cl_eligible: start(&cl_rsc),
            cl_virtual: start(&cl_fsc),
            cl_ulimit: start(&cl_usc),
            cl_rsc,
            cl_fsc,
            cl_usc,
            cl_vtperiod: Cell::new(0),
            cl_parentperiod: Cell::new(0),
            cl_nactive: Cell::new(0),
            cl_actc: ClassList::default(),
            cl_actlist: ClassLinks::default(),
            cl_ellist: ClassLinks::default(),
            cl_xmit_cnt: Cell::new(HfscPktcntr::default()),
            cl_drop_cnt: Cell::new(HfscPktcntr::default()),
            cl_period: Cell::new(0),
        })?;
        self.hif_classid = self.hif_classid.wrapping_add(1);

        let home = self.hif_class_tbl.home(qid);
        let slots = &mut self.hif_class_tbl.0;
        let i = if slots[home].is_none() {
            home
        } else {
            slots.iter().position(Option::is_none)?
        };
        slots[i] = Some(cl);
        let ix = ClassIx(i as u16);
        self.hif_classes += 1;

        if flags & HFSC_DEFAULTCLASS != 0 {
            self.hif_defaultclass = Some(ix);
        }

        match parent {
            None => self.hif_rootclass = Some(ix),
            Some(parent) => {
                // The last child of its parent.
                let mut link = &self.hif_class_tbl.cl(parent).cl_children;
                while let Some(p) = link.get() {
                    link = &self.hif_class_tbl.cl(p).cl_siblings;
                }
                link.set(Some(ix));
            }
        }

        Some(ix)
    }

    /// `hfsc_more_slots` and `hfsc_grow_class_tbl`: room for one more class; the classes keep
    /// their slots.
    fn grow_class_tbl(&mut self) -> Option<()> {
        let old = &mut self.hif_class_tbl.0;
        let slots = old.len() as u32;
        if self.hif_classes < slots {
            return Some(());
        }

        let more = slots.saturating_mul(2).min(HFSC_MAX_CLASSES);
        if more == slots {
            return None;
        }
        let new = class_slots(more, |i| old.get_mut(i).and_then(Option::take));
        *old = new;
        Some(())
    }

    /// `hfsc_class_destroy`: a class without children and without packets, unlinked and freed;
    /// `None` is nothing to do. Only for a queue that could not be added: the last class
    /// created.
    fn class_destroy(&mut self, ix: Option<ClassIx>) {
        let Some(ix) = ix else {
            return;
        };

        let tbl = &mut self.hif_class_tbl;
        let cl = tbl.cl(ix);
        kassert!(cl.cl_children.get().is_none());
        kassert!(cl.cl_q.qlength() == 0);

        if let Some(parent) = cl.cl_parent {
            let mut link = &tbl.cl(parent).cl_children;
            while let Some(p) = link.get() {
                if p == ix {
                    link.set(cl.cl_siblings.get());
                    break;
                }
                link = &tbl.cl(p).cl_siblings;
            }
        }

        if self.hif_rootclass == Some(ix) {
            self.hif_rootclass = None;
        }
        if self.hif_defaultclass == Some(ix) {
            self.hif_defaultclass = None;
        }
        self.hif_classes -= 1;
        tbl.0[usize::from(ix.0)] = None;
    }

    /// `hfsc_enq`: the packet to drop, and whether a class became active. The clock is read only
    /// when a time is needed.
    fn enq(&mut self, m: MbufBox, clock: &impl Fn() -> u64) -> (Option<MbufBox>, bool) {
        let tbl = &mut self.hif_class_tbl;
        let ix = match tbl.find(m.m_pkthdr().pf.qid.get()) {
            Some(ix) if tbl.cl(ix).cl_children.get().is_none() => ix,
            _ => match self.hif_defaultclass {
                Some(ix) => ix,
                None => return (Some(m), false),
            },
        };

        let len = m.m_pkthdr().len.get();
        let addr = core::ptr::from_ref::<Mbuf>(&m).addr();
        let cl = tbl.cl_mut(ix);
        // Asked before: a flow queue of `qlimit 1` that drops the packet it had for this one has
        // one again, and is active already (OPENBSD_BUGS 521).
        let was_empty = cl.cl_q.qlength() == 0;
        let dm = cl.cl_q.enq(cl.cl_qlimit, clock, m);

        // Queued, whatever was dropped for it.
        let refused = dm
            .as_ref()
            .is_some_and(|dm| core::ptr::from_ref::<Mbuf>(dm).addr() == addr);
        let active = !refused && was_empty;
        if active {
            self.set_active(ix, len, clock);
        }

        if let Some(dm) = &dm {
            count(
                &self.hif_class_tbl.cl(ix).cl_drop_cnt,
                dm.m_pkthdr().len.get(),
            );
        }

        (dm, active)
    }

    /// [`HfscIf::deq`] at `now`.
    fn deq(
        &mut self,
        now: u64,
        free_ml: &mut MbufList,
        commit: impl FnOnce(&Mbuf) -> bool,
    ) -> Option<MbufBox> {
        // Real-time criteria first, then link-sharing.
        // XXX HRTIMER plan hfsc_deferred precisely here.
        let ix = self.min_deadline(now).or_else(|| self.min_vt(now))?;

        let mut begun = false;
        let m = self.hif_class_tbl.cl_mut(ix).cl_q.deq(now, free_ml, |m| {
            begun = true;
            commit(m)
        });
        if !begun {
            // The flow queue dropped all it had.
            self.update_sc(ix, 0);
            return None;
        }

        self.hif_microtime = now;
        let m = m?;
        let len = m.m_pkthdr().len.get();
        self.update_sc(ix, len);
        count(&self.hif_class_tbl.cl(ix).cl_xmit_cnt, len);
        Some(m)
    }

    /// `hfsc_ellist_get_mindl`: of the classes whose eligible time has come, the one with the
    /// earliest deadline.
    fn min_deadline(&self, now: u64) -> Option<ClassIx> {
        self.hif_class_tbl
            .list_iter(&self.hif_eligible, ellist)
            .take_while(|(_, p)| p.cl_e.get() <= now)
            .min_by_key(|(_, p)| p.cl_d.get())
            .map(|(ix, _)| ix)
    }

    /// `hfsc_deq_begin`'s link-sharing criteria: down from the root, each time to the first
    /// active child that fits, whose virtual time its siblings may no longer fall behind.
    fn min_vt(&self, now: u64) -> Option<ClassIx> {
        let tbl = &self.hif_class_tbl;
        let mut found = None;
        let mut parent = tbl.cl(self.hif_rootclass?);
        while parent.cl_children.get().is_some() {
            let Some((ix, cl)) = tbl.first_fit(parent, now) else {
                break;
            };
            if parent.cl_cvtmin.get() < cl.cl_vt.get() {
                parent.cl_cvtmin.set(cl.cl_vt.get());
            }
            found = Some(ix);
            parent = cl;
        }
        found
    }

    /// `hfsc_update_sc`: `len` bytes of `ix` were sent (0 when it had none to send).
    fn update_sc(&self, ix: ClassIx, len: i32) {
        let now = self.hif_microtime;
        let cl = self.hif_class_tbl.cl(ix);

        // check if the class was scheduled by real-time criteria
        let realtime = cl.cl_rsc.is_some() && cl.cl_e.get() <= now;

        self.hif_class_tbl.update_vf(ix, len, now);
        if realtime {
            cl.cl_cumul.set(cl.cl_cumul.get().wrapping_add(len as u64));
        }

        if cl.cl_q.qlength() == 0 {
            self.set_passive(ix);
        } else if cl.cl_rsc.is_some() {
            // The next packet has a deadline: its length is needed now, which a flow queue
            // cannot tell.
            self.update_ed(ix, cl, realtime);
        }
    }

    /// `hfsc_purge`.
    fn purge(&mut self, ml: &mut MbufList) {
        let mut next = self.hif_rootclass;
        while let Some(ix) = next {
            self.cl_purge(ix, ml);
            next = self.hif_class_tbl.next_class(ix);
        }
    }

    /// `hfsc_cl_purge`.
    fn cl_purge(&mut self, ix: ClassIx, ml: &mut MbufList) {
        let mut ml2 = MbufList::new();

        self.hif_class_tbl.cl_mut(ix).cl_q.purge(&mut ml2);
        if ml_empty(&ml2) {
            return;
        }

        ml_enlist(ml, &mut ml2);

        self.hif_class_tbl.update_vf(ix, 0, 0); // remove cl from the actlist
        self.set_passive(ix);
    }

    /// `hfsc_set_active`: a class got its first packet, of `len` bytes.
    fn set_active(&self, ix: ClassIx, len: i32, clock: &impl Fn() -> u64) {
        let cl = self.hif_class_tbl.cl(ix);
        if let Some(rsc) = &cl.cl_rsc {
            self.init_ed(ix, cl, rsc, len, clock());
        }
        if cl.cl_fsc.is_some() {
            self.hif_class_tbl.init_vf(ix, clock);
        }

        cl.cl_period.set(cl.cl_period.get().wrapping_add(1));
    }

    /// `hfsc_set_passive`: a class has no packet left. The active list is `update_vf`'s.
    fn set_passive(&self, ix: ClassIx) {
        let tbl = &self.hif_class_tbl;
        if tbl.cl(ix).cl_rsc.is_some() {
            tbl.list_remove(&self.hif_eligible, ellist, ix);
        }
    }

    /// `hfsc_init_ed`: the eligible time and the deadline of the first packet, of `len` bytes, of
    /// a class that became active at `now`.
    fn init_ed(&self, ix: ClassIx, cl: &HfscClass, rsc: &HfscInternalSc, len: i32, now: u64) {
        let cumul = cl.cl_cumul.get();
        cl.cl_deadline.min(rsc, now, cumul);

        // A concave curve is eligible as it is due; a convex one along its second slope, or
        // it could not catch up later.
        cl.cl_eligible.place_at(&cl.cl_deadline);
        if rsc.sm1 <= rsc.sm2 {
            cl.cl_eligible.dx.set(0);
            cl.cl_eligible.dy.set(0);
        }

        cl.cl_e.set(cl.cl_eligible.y2x(cumul));
        cl.cl_d
            .set(cl.cl_deadline.y2x(cumul.wrapping_add(len as u64)));

        self.hif_class_tbl
            .list_insert(&self.hif_eligible, ellist, by_e, ix);
    }

    /// `hfsc_update_ed` and `hfsc_update_d`: the deadline of the next packet, and its eligible time
    /// too when the last one went by real-time criteria.
    fn update_ed(&self, ix: ClassIx, cl: &HfscClass, realtime: bool) {
        let cumul = cl.cl_cumul.get();
        let next_len = cl.cl_q.next_len() as u64;
        cl.cl_d
            .set(cl.cl_deadline.y2x(cumul.wrapping_add(next_len)));

        if realtime {
            let e = cl.cl_eligible.y2x(cumul);
            cl.cl_e.set(e);

            // The eligible time only grows: nothing to do while the next class is not before.
            let tbl = &self.hif_class_tbl;
            if let Some(next) = cl.cl_ellist.next.get()
                && tbl.cl(next).cl_e.get() < e
            {
                tbl.list_move(&self.hif_eligible, ellist, by_e, ix, next);
            }
        }
    }
}

/// `struct hfsc_if`: HFSC on one interface. The tree and the timeout are two boxes: a `Timeout`
/// stays where it is while the tree changes (docs/IDIOMS.md, `struct timeout` inline).
pub struct HfscIf {
    /// All but the timeout.
    hif: MBox<HfscTree>,
    /// `hif_defer`: the next try for the classes that were not ready.
    hif_defer: MBox<Timeout>,
}

impl HfscIf {
    /// `hfsc_pf_alloc`: no class yet, on `ifp`.
    pub fn new(ifp: &'static Ifnet) -> HfscIf {
        let Some(hif_defer) = MBox::new(M_DEVBUF, M_WAITOK, Timeout::unset()) else {
            no_memory();
        };
        let ifidx = core::ptr::without_provenance_mut(ifp.if_index.get() as usize);
        hif_defer.set(Some(hfsc_deferred), ifidx, KCLOCK_NONE, 0);

        let hif = MBox::new(M_DEVBUF, M_WAITOK, HfscTree::new()).unwrap_or_else(|| no_memory());
        HfscIf { hif, hif_defer }
    }

    /// `hfsc_pf_addqueue`: the class of queue `q`, whose interface is `ifp` (`kif->pfik_ifp`);
    /// for a root queue the hidden root first. `EINVAL` for a root queue without a link-share
    /// curve, for a parent there is no class of, and what the flow queue answers; `EBUSY` for
    /// an id already used; `ENOMEM` when the classes are too many.
    pub fn addqueue(
        &mut self,
        q: &PfQueuespecWire,
        ifp: Option<&'static Ifnet>,
    ) -> Result<(), Errno> {
        self.hif.addqueue(q, ifp)
    }

    /// `hfsc_enq`: queues `m` on the leaf of its pf queue id, or on the default class. A packet to
    /// drop comes back: `m`, or one the class gave up for it.
    pub fn enq(&mut self, m: MbufBox) -> Option<MbufBox> {
        self.enq_with(m, &nsecuptime)
    }

    /// [`HfscIf::enq`] by another clock.
    fn enq_with(&mut self, m: MbufBox, clock: &impl Fn() -> u64) -> Option<MbufBox> {
        let (dm, active) = self.hif.enq(m, clock);
        if active && !self.hif_defer.pending() {
            let _ = self.hif_defer.as_pin().add(1);
        }
        dm
    }

    /// `hfsc_deq_begin` and, when `commit` answers `true` for the packet it chose,
    /// `hfsc_deq_commit`: that packet taken off. What the class's flow queue drops on the way goes
    /// to `free_ml`. `commit` is not called when no class may send now.
    pub fn deq(
        &mut self,
        free_ml: &mut MbufList,
        commit: impl FnOnce(&Mbuf) -> bool,
    ) -> Option<MbufBox> {
        self.hif.deq(nsecuptime(), free_ml, commit)
    }

    /// `hfsc_purge`: moves every packet to `ml`; every class goes passive.
    pub fn purge(&mut self, ml: &mut MbufList) {
        self.hif.purge(ml);
    }
}

impl Drop for HfscIf {
    /// `hfsc_free`: the timeout deleted, then the classes. No barrier: the timeout runs with the
    /// kernel lock, held here, so it is not running; one that fires later finds another
    /// discipline on the queue.
    fn drop(&mut self) {
        kernel_assert_locked();
        let _ = self.hif_defer.del();

        kassert!(
            self.hif
                .hif_class_tbl
                .0
                .iter()
                .flatten()
                .all(|cl| cl.cl_q.qlength() == 0 && cl.cl_actc.first.get().is_none())
        );
    }
}

/// `hfsc_class_pl`.
static HFSC_CLASS_PL: BoxPool<HfscClass> = BoxPool::new();
/// `hfsc_internal_sc_pl`.
static HFSC_INTERNAL_SC_PL: BoxPool<HfscInternalSc> = BoxPool::new();

/// `hfsc_initialize`: the pools of the classes and of their curves (`pfattach`). `EBUSY` when they
/// were made already.
pub fn hfsc_initialize() -> Result<(), Errno> {
    HFSC_CLASS_PL.init(IPL_NONE, PR_WAITOK, "hfscclass")?;
    HFSC_INTERNAL_SC_PL.init(IPL_NONE, PR_WAITOK, "hfscintsc")
}

/// The links of an active list.
fn actlist(cl: &HfscClass) -> &ClassLinks {
    &cl.cl_actlist
}

/// The links of the eligible list.
fn ellist(cl: &HfscClass) -> &ClassLinks {
    &cl.cl_ellist
}

/// The key of an active list.
fn by_vt(cl: &HfscClass) -> u64 {
    cl.cl_vt.get()
}

/// The key of the eligible list.
fn by_e(cl: &HfscClass) -> u64 {
    cl.cl_e.get()
}

/// A slot named by a link without its class: a broken invariant of [`ClassTbl`].
#[cold]
fn no_class(ix: ClassIx) -> ! {
    kpanic(format_args!("hfsc: no class in slot {}", ix.0))
}

/// `malloc(M_WAITOK)` that failed.
#[cold]
fn no_memory() -> ! {
    kpanic(format_args!("hfsc: out of memory"))
}

/// `mallocarray(n, sizeof(void *), M_DEVBUF, M_WAITOK | M_ZERO)`: `n` slots.
fn class_slots(
    n: u32,
    init: impl FnMut(usize) -> Option<PoolBox<HfscClass>>,
) -> MArray<Option<PoolBox<HfscClass>>> {
    MArray::new(M_DEVBUF, M_WAITOK, n as usize, init).unwrap_or_else(|| no_memory())
}

/// Whether a curve is none: no slope in either segment.
fn no_curve(sc: &HfscSc) -> bool {
    sc.m1 == 0 && sc.m2 == 0
}

/// The internal form of a curve, in its pool item; `None` for no curve, `ENOMEM` when the pool
/// has no item.
fn internal_sc(sc: &HfscSc) -> Result<Option<PoolBox<HfscInternalSc>>, Errno> {
    if no_curve(sc) {
        return Ok(None);
    }
    HFSC_INTERNAL_SC_PL
        .get(PR_WAITOK, || HfscInternalSc::new(sc))
        .map(Some)
        .ok_or(Errno::ENOMEM)
}

/// `pf_queue_manager`'s flow queue for `q`.
fn flow_queue(q: &PfQueuespecWire, ifp: Option<&'static Ifnet>) -> Result<MBox<Fqcodel>, Errno> {
    // The C passes a NULL interface on (OPENBSD_BUGS 482).
    let ifp = ifp.ok_or(Errno::EINVAL)?;
    let mut fqc = Fqcodel::new();
    fqc.addqueue(q, Some(ifp))?;
    Ok(fqc)
}

/// `PKTCNTR_INC(cntr, len)`.
fn count(cnt: &Cell<HfscPktcntr>, len: i32) {
    let c = cnt.get();
    cnt.set(HfscPktcntr {
        packets: c.packets.wrapping_add(1),
        bytes: c.bytes.wrapping_add(len as u64),
    });
}

/// `hfsc_pf_qstats`: the statistics of the class of queue `qid` on `ifp` (`DIOCGETQSTATS`; the
/// caller copies them out and sets `nbytes` to their size). `EBADF` without an interface,
/// `EINVAL` when `nbytes` is too small, `EBADF` when the interface's queue is not HFSC, `EINVAL` when
/// it has no such class. `nbytes` is compared as a `size_t`, so a negative one passes, as in the
/// C (docs/OPENBSD_BUGS.md 522).
pub(crate) fn hfsc_pf_qstats(
    ifp: Option<&'static Ifnet>,
    qid: u32,
    nbytes: i32,
) -> Result<HfscClassStats, Errno> {
    let ifp = ifp.ok_or(Errno::EBADF)?;

    if (nbytes as usize) < size_of::<HfscClassStats>() {
        return Err(Errno::EINVAL);
    }

    ifq_q_enter(ifp.if_snd(), |disc| match disc {
        Discipline::Hfsc(hif) => {
            let tbl = &hif.hif.hif_class_tbl;
            Some(
                tbl.find(qid)
                    .map(|ix| tbl.cl(ix).stats(nsecuptime()))
                    .ok_or(Errno::EINVAL),
            )
        }
        _ => None,
    })
    .unwrap_or(Err(Errno::EBADF))
}

/// `hfsc_deferred`: the timeout of the interface of index `arg`: arms itself for the next tick
/// while the interface's queue runs HFSC, and starts the queue if it holds packets.
fn hfsc_deferred(arg: *mut c_void) {
    let Some(ifp) = if_get(arg.addr() as u32) else {
        return;
    };
    let ifq = ifp.if_snd();

    let enabled = ifq_q_enter(ifq, |disc| match disc {
        Discipline::Hfsc(hif) => {
            // XXX HRTIMER nearest virtual/fit time is likely less than 1/HZ.
            let _ = hif.hif_defer.as_pin().add(1);
            Some(())
        }
        _ => None,
    });
    if enabled.is_some() && !ifq_empty(ifq) {
        ifq_start(ifq);
    }

    if_put(Some(ifp));
}

//
// Service curve support functions.
//
//  external: m in bits/sec, d in msec
//  internal: sm in bytes/nsec << SM_SHIFT, ism in nsec/byte << ISM_SHIFT, dx in nsec
//

/// `seg_x2y`: `x * sm >> SM_SHIFT`, in two halves of `x` so that less of it overflows.
fn seg_x2y(x: u64, sm: u64) -> u64 {
    (x >> SM_SHIFT)
        .wrapping_mul(sm)
        .wrapping_add((x & SM_MASK).wrapping_mul(sm) >> SM_SHIFT)
}

/// `seg_y2x`: `y * ism >> ISM_SHIFT`, likewise; never, along a segment without slope.
fn seg_y2x(y: u64, ism: u64) -> u64 {
    if y == 0 {
        0
    } else if ism == HFSC_HT_INFINITY {
        HFSC_HT_INFINITY
    } else {
        (y >> ISM_SHIFT)
            .wrapping_mul(ism)
            .wrapping_add((y & ISM_MASK).wrapping_mul(ism) >> ISM_SHIFT)
    }
}

/// `m2sm`: bits/sec to the scaled slope. The shift loses the high bits of a rate over 2^40.
fn m2sm(m: u64) -> u64 {
    (m << SM_SHIFT) / 8 / HFSC_FREQ
}

/// `m2ism`: bits/sec to the scaled inverse slope, infinite for 0.
fn m2ism(m: u64) -> u64 {
    ((HFSC_FREQ << ISM_SHIFT) * 8)
        .checked_div(m)
        .unwrap_or(HFSC_HT_INFINITY)
}

/// `d2dx`: msec to nsec.
fn d2dx(d: u32) -> u64 {
    u64::from(d) * HFSC_FREQ / 1000
}

/// `sm2m`: the scaled slope back to bits/sec.
fn sm2m(sm: u64) -> u64 {
    sm.wrapping_mul(8).wrapping_mul(HFSC_FREQ) >> SM_SHIFT
}

/// `dx2d`: nsec back to msec.
fn dx2d(dx: u64) -> u32 {
    (dx.wrapping_mul(1000) / HFSC_FREQ) as u32
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of HFSC over `if_`'s fixture: the service curves against a model of the C's
    // arithmetic, the class table, pfq's errors, the three curves at work on a tree of classes
    // whose clock is the test's, and the discipline of a send queue.

    use std::sync::{MutexGuard, PoisonError};
    use std::vec::Vec;

    use hal::sync::klock::{kernel_lock, kernel_unlock};
    use sysdefs::net::pfvar::PFQS_DEFAULT;

    use super::*;
    use crate::net::fq_codel::tests::fqcodel;
    use crate::net::if_::{test_ifnet, test_packet};
    use crate::net::ifq::{
        ifq_attach, ifq_attach_priq, ifq_dequeue, ifq_enqueue, ifq_hdatalen, ifq_len, ifq_purge,
        ifq_stats,
    };
    use crate::net::mbuf::ml_purge;
    use crate::net::pfkeyv2_parsemessage::testmsg::Rng;
    use crate::testutil::malloc_out;
    use crate::time::timeout;

    const MS: u64 = 1_000_000;

    /// A number of up to 64 bits, of any magnitude alike.
    fn any(r: &mut Rng) -> u64 {
        let bits = r.below(65);
        r.next_u64().checked_shr(bits as u32).unwrap_or(0)
    }

    fn range(r: &mut Rng, lo: u64, hi: u64) -> u64 {
        lo + r.below(hi - lo)
    }

    /// The curves of the C in 128 bits, brought back to 64 where the C's `u_int64_t` is.
    mod model {
        pub const M: u128 = 1 << 64;
        const INF: u128 = M - 1;

        /// x, y, sm1, ism1, dx, dy, sm2, ism2.
        pub type Rt = [u128; 8];

        pub fn seg_x2y(x: u128, sm: u128) -> u128 {
            ((x / (1 << 24)) * sm % M + ((x % (1 << 24)) * sm % M) / (1 << 24)) % M
        }

        pub fn seg_y2x(y: u128, ism: u128) -> u128 {
            match (y, ism) {
                (0, _) => 0,
                (_, INF) => INF,
                _ => ((y / 1024) * ism % M + ((y % 1024) * ism % M) / 1024) % M,
            }
        }

        /// The inner curve of (m1, d, m2): sm1, ism1, dx, dy, sm2, ism2.
        pub fn isc(m1: u128, d: u128, m2: u128) -> [u128; 6] {
            let sm = |m: u128| (m * (1 << 24)) % M / 8 / 1_000_000_000;
            let ism = |m: u128| (1_000_000_000u128 * 1024 * 8).checked_div(m).unwrap_or(INF);
            let dx = d * 1_000_000;
            [sm(m1), ism(m1), dx, seg_x2y(dx, sm(m1)), sm(m2), ism(m2)]
        }

        pub fn start(c: [u128; 6], x: u128, y: u128) -> Rt {
            [x, y, c[0], c[1], c[2], c[3], c[4], c[5]]
        }

        pub fn y2x([x, y, _, ism1, dx, dy, _, ism2]: Rt, at: u128) -> u128 {
            if at < y {
                x
            } else if at > (y + dy) % M {
                (x + dx + seg_y2x((at + 2 * M - y - dy) % M, ism2)) % M
            } else if dy == 0 {
                (x + dx) % M
            } else {
                (x + seg_y2x(at - y, ism1)) % M
            }
        }

        pub fn x2y([x, y, sm1, _, dx, dy, sm2, _]: Rt, at: u128) -> u128 {
            if at <= x {
                y
            } else if at > (x + dx) % M {
                (y + dy + seg_x2y((at + 2 * M - x - dx) % M, sm2)) % M
            } else {
                (y + seg_x2y(at - x, sm1)) % M
            }
        }

        pub fn min(rt: Rt, c: [u128; 6], x: u128, y: u128) -> Rt {
            let y1 = x2y(rt, x);
            if c[0] <= c[4] {
                return if y1 < y {
                    rt
                } else {
                    [x, y, rt[2], rt[3], rt[4], rt[5], rt[6], rt[7]]
                };
            }
            if y1 <= y {
                return rt;
            }
            let (dx, dy) = if x2y(rt, (x + c[2]) % M) >= (y + c[3]) % M {
                (c[2], c[3])
            } else {
                let mut dx = (y1 - y) * (1 << 24) % M / (c[0] - c[4]);
                let knee = (rt[0] + rt[4]) % M;
                if knee > x {
                    dx = (dx + knee - x) % M;
                }
                (dx, seg_x2y(dx, c[0]))
            };
            [x, y, rt[2], rt[3], dx, dy, rt[6], rt[7]]
        }
    }

    fn isc(m1: u64, d: u32, m2: u64) -> HfscInternalSc {
        HfscInternalSc::new(&HfscSc::new(m1, d, m2))
    }

    fn words(rt: &HfscRuntimeSc) -> model::Rt {
        [
            rt.x.get(),
            rt.y.get(),
            rt.sm1,
            rt.ism1,
            rt.dx.get(),
            rt.dy.get(),
            rt.sm2,
            rt.ism2,
        ]
        .map(u128::from)
    }

    #[test]
    fn scaled_slopes_keep_their_digits() {
        // 1 byte per nanosecond is exactly 1 << SM_SHIFT, and back.
        assert_eq!(m2sm(8_000_000_000), 1 << SM_SHIFT);
        assert_eq!(sm2m(1 << SM_SHIFT), 8_000_000_000);
        assert_eq!(m2ism(8_000_000_000), 1 << ISM_SHIFT);
        assert_eq!(m2ism(0), HFSC_HT_INFINITY);

        // Each kept to half a per cent at least, 100 Kbit/s (a slope of 209) the worst.
        assert_eq!(m2sm(100_000), 209);
        for m in [
            100_000u64,
            1_000_000,
            10_000_000,
            100_000_000,
            1_000_000_000,
        ] {
            let back = sm2m(m2sm(m));
            assert!(back <= m && m - back <= m / 200, "{m}: {back}");
        }

        assert_eq!(d2dx(10), 10_000_000);
        assert_eq!(dx2d(d2dx(10)), 10);
        assert_eq!(dx2d(d2dx(u32::MAX)), u32::MAX);
    }

    #[test]
    fn segments_are_inverse() {
        // At 1 byte/ns a segment is the identity, also where the product with the slope does not
        // fit 64 bits.
        let (sm, ism) = (m2sm(8_000_000_000), m2ism(8_000_000_000));
        for x in [0u64, 1, 12345, 1 << 40, u64::MAX >> 8] {
            assert_eq!(seg_x2y(x, sm), x);
            assert_eq!(seg_y2x(x, ism), x);
        }

        // 100 Mbit/s: 12.5 bytes a microsecond.
        let y = seg_x2y(MS, m2sm(100_000_000));
        assert!((12_499..=12_500).contains(&y), "{y}");
        let x = seg_y2x(12_500, m2ism(100_000_000));
        assert!((999_000..=1_001_000).contains(&x), "{x}");

        assert_eq!(seg_y2x(0, HFSC_HT_INFINITY), 0);
        assert_eq!(seg_y2x(1, HFSC_HT_INFINITY), HFSC_HT_INFINITY);
    }

    #[test]
    fn a_runtime_curve_follows_both_segments() {
        // Concave: 800 Mbit/s (100 bytes a microsecond) for 1 ms, then 80 Mbit/s.
        let c = isc(800_000_000, 1, 80_000_000);
        assert_eq!(c.dx, MS);
        assert!((99_999..=100_000).contains(&c.dy), "{}", c.dy);

        let rt = HfscRuntimeSc::new(&c, 1000, 500);
        assert_eq!(rt.x2y(0), 500);
        assert_eq!(rt.y2x(0), 1000);
        for dx in [10_000u64, 500_000, 2_000_000, 7_000_000] {
            let y = rt.x2y(1000 + dx);
            let x = rt.y2x(y);
            assert!(x.abs_diff(1000 + dx) <= 200, "{dx}: {y} -> {x}");
        }
        let grown = rt.x2y(1000 + 3 * MS) - rt.x2y(1000 + 2 * MS);
        assert!((9_999..=10_000).contains(&grown), "{grown}");

        // The same curve started later and lower is the smaller of the two.
        rt.min(&c, 5_000_000, 0);
        assert_eq!((rt.x.get(), rt.y.get()), (5_000_000, 0));

        // A curve without slope is reached only where it starts.
        let flat = HfscRuntimeSc::new(&isc(0, 5, 0), 7, 9);
        assert_eq!(flat.x2y(u64::MAX), 9);
        assert_eq!(flat.y2x(9), 7 + 5 * MS);
        assert_eq!(flat.y2x(10), 7 + 5 * MS - 1);
    }

    #[test]
    fn curves_compute_what_the_c_does_whatever_userland_gives() {
        let mut r = Rng(0x5d);
        for n in 0..20_000 {
            let (x, sm) = (any(&mut r), any(&mut r));
            assert_eq!(
                u128::from(seg_x2y(x, sm)),
                model::seg_x2y(x.into(), sm.into())
            );
            assert_eq!(
                u128::from(seg_y2x(x, sm)),
                model::seg_y2x(x.into(), sm.into())
            );

            let (m1, d, m2) = (any(&mut r), any(&mut r) as u32, any(&mut r));
            let c = isc(m1, d, m2);
            let mc = model::isc(m1.into(), d.into(), m2.into());
            assert_eq!(
                [c.sm1, c.ism1, c.dx, c.dy, c.sm2, c.ism2].map(u128::from),
                mc,
                "{n}: {m1} {d} {m2}"
            );

            let (x, y) = (any(&mut r), any(&mut r));
            let rt = HfscRuntimeSc::new(&c, x, y);
            let mut m = model::start(mc, x.into(), y.into());
            for _ in 0..4 {
                let at = any(&mut r);
                assert_eq!(u128::from(rt.x2y(at)), model::x2y(m, at.into()), "{n}");
                assert_eq!(u128::from(rt.y2x(at)), model::y2x(m, at.into()), "{n}");
                let (x, y) = (any(&mut r), any(&mut r));
                rt.min(&c, x, y);
                m = model::min(m, mc, x.into(), y.into());
                assert_eq!(words(&rt), m, "{n}: {m1} {d} {m2} at {x} {y}");
            }
        }
    }

    #[test]
    fn a_concave_curve_is_the_smallest_of_its_starts() {
        // The property `hfsc_rtsc_min` is for, in the range of real links: from the last start
        // on, the curve is the minimum of the curves of all the starts so far.
        let mut r = Rng(0xc0de);
        for n in 0..2_000 {
            let m2 = range(&mut r, 100_000, 500_000_000);
            let c = isc(
                m2 + range(&mut r, 1_000_000, 500_000_000),
                range(&mut r, 0, 100) as u32,
                m2,
            );
            assert!(c.sm1 > c.sm2);
            let (mut x, mut y) = (range(&mut r, 0, 1 << 40), range(&mut r, 0, 1 << 30));
            let rt = HfscRuntimeSc::new(&c, x, y);
            let mut starts = std::vec![HfscRuntimeSc::new(&c, x, y)];
            for _ in 0..5 {
                x += range(&mut r, 0, 200 * MS);
                y += range(&mut r, 0, 4 << 20);
                rt.min(&c, x, y);
                starts.push(HfscRuntimeSc::new(&c, x, y));
                for _ in 0..8 {
                    let at = x + range(&mut r, 0, 500 * MS);
                    let want = starts.iter().map(|s| s.x2y(at)).min().expect("a start");
                    assert!(
                        rt.x2y(at).abs_diff(want) <= 64,
                        "{n}: {} {want}",
                        rt.x2y(at)
                    );
                }
            }
        }
    }

    /// The timeout wheel's lock, then the network fixture and the pools (made once for the
    /// process).
    fn setup() -> (MutexGuard<'static, ()>, MutexGuard<'static, ()>) {
        let t = timeout::tests::LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        timeout::startup(100, 10_000, 10_000_000);
        let g = crate::net::if_::tests::setup();
        // Once both locks are held: a test that held the memory's may have left a timeout.
        timeout::timeout_test_reset();
        let _ = hfsc_initialize();
        (t, g)
    }

    /// The pools' items out: classes and curves.
    fn items() -> (u64, u64) {
        (HFSC_CLASS_PL.nout(), HFSC_INTERNAL_SC_PL.nout())
    }

    fn cnt(packets: u64, bytes: u64) -> HfscPktcntr {
        HfscPktcntr { packets, bytes }
    }

    /// Queue `qid` under `parent_qid`, its link-share curve a line of `ls` bits a second.
    fn queue(qid: u32, parent_qid: u32, ls: u64) -> PfQueuespecWire {
        let mut q = PfQueuespecWire::zeroed();
        q.qid = qid;
        q.parent_qid = parent_qid;
        q.linkshare.m2.absolute = ls;
        q
    }

    fn default_queue(mut q: PfQueuespecWire) -> PfQueuespecWire {
        q.flags |= PFQS_DEFAULT;
        q
    }

    fn realtime(mut q: PfQueuespecWire, rt: u64) -> PfQueuespecWire {
        q.realtime.m2.absolute = rt;
        q
    }

    fn flows(mut q: PfQueuespecWire, flows: u32, qlimit: u32) -> PfQueuespecWire {
        q.flags |= PFQS_FLOWQUEUE;
        q.flowqueue.flows = flows;
        q.flowqueue.quantum = 300;
        q.qlimit = qlimit;
        q
    }

    /// A tree under test, with a clock of its own. It gives its packets back and is freed with the
    /// kernel lock; one of a test that failed is left alone, so that the failure is the one
    /// reported.
    struct Tree {
        hif: Option<HfscIf>,
        ifp: &'static Ifnet,
        now: u64,
    }

    impl Tree {
        fn new(queues: &[PfQueuespecWire]) -> Self {
            Self::on(test_ifnet(b"thfsc0").0, queues)
        }

        fn on(ifp: &'static Ifnet, queues: &[PfQueuespecWire]) -> Self {
            let mut t = Tree {
                hif: Some(HfscIf::new(ifp)),
                ifp,
                now: 1000 * MS,
            };
            for q in queues {
                assert_eq!(t.add(q), Ok(()), "{}", q.qid);
            }
            t
        }

        fn hif(&mut self) -> &mut HfscIf {
            self.hif.as_mut().expect("not attached yet")
        }

        fn tree(&self) -> &HfscTree {
            &self.hif.as_ref().expect("not attached yet").hif
        }

        fn add(&mut self, q: &PfQueuespecWire) -> Result<(), Errno> {
            let ifp = self.ifp;
            self.hif().addqueue(q, Some(ifp))
        }

        fn cl(&self, qid: u32) -> &HfscClass {
            let tbl = &self.tree().hif_class_tbl;
            tbl.cl(tbl.find(qid).expect("a class"))
        }

        /// A 100-byte packet for queue `qid`; whether it is refused.
        fn enq(&mut self, qid: u32) -> bool {
            let now = self.now;
            self.hif().enq_with(packet(qid), &|| now).is_some()
        }

        /// The queue id of the packet sent now, if any may be.
        fn deq(&mut self) -> Option<u32> {
            let mut free_ml = MbufList::new();
            let now = self.now;
            let m = self.hif().hif.deq(now, &mut free_ml, |_| true);
            assert!(ml_empty(&free_ml));
            m.map(|m| qid(&m))
        }

        fn active(&self, qid: u32) -> Vec<u32> {
            let tree = self.tree();
            tree.hif_class_tbl
                .list_iter(&self.cl(qid).cl_actc, actlist)
                .map(|(_, cl)| cl.cl_handle)
                .collect()
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let Some(mut hif) = self.hif.take() else {
                return;
            };
            if std::thread::panicking() {
                core::mem::forget(hif);
                return;
            }
            let mut ml = MbufList::new();
            hif.purge(&mut ml);
            ml_purge(&mut ml);
            kernel_lock();
            drop(hif);
            kernel_unlock();
        }
    }

    fn packet(qid: u32) -> MbufBox {
        let m = test_packet(0, 100);
        m.m_pkthdr().pf.qid.set(qid);
        m
    }

    fn qid(m: &Mbuf) -> u32 {
        m.m_pkthdr().pf.qid.get()
    }

    /// Queue 1 (100 Mbit/s), its children 2 (75) and 3 (25), the default.
    fn two_leaves() -> [PfQueuespecWire; 3] {
        [
            queue(1, 0, 100_000_000),
            queue(2, 1, 75_000_000),
            default_queue(queue(3, 1, 25_000_000)),
        ]
    }

    #[test]
    fn the_first_queue_gets_a_hidden_root() {
        let _g = setup();
        let t = Tree::new(&two_leaves());
        let tree = t.tree();
        let tbl = &tree.hif_class_tbl;
        let root = tree.hif_rootclass.expect("a root");
        assert_eq!(tbl.cl(root).cl_handle, HFSC_ROOT_CLASS | 1);
        assert_eq!(t.cl(1).cl_parent, Some(root));
        assert_eq!(t.cl(2).cl_parent, tbl.find(1));
        assert_eq!(tree.hif_defaultclass, tbl.find(3));
        assert_eq!(tree.hif_classes, 4);
        assert_eq!((t.cl(1).cl_id, t.cl(3).cl_id), (1, 3));

        // Parents before children, children as they were added.
        let order: Vec<u32> = core::iter::successors(tree.hif_rootclass, |&ix| tbl.next_class(ix))
            .map(|ix| tbl.cl(ix).cl_handle)
            .collect();
        assert_eq!(order, [HFSC_ROOT_CLASS | 1, 1, 2, 3]);
    }

    #[test]
    fn a_queue_refused_leaves_nothing_behind() {
        let _g = setup();
        let (ifp, _) = test_ifnet(b"thfsc0");
        let (base, mem) = (items(), malloc_out(M_DEVBUF));
        {
            let mut t = Tree::on(ifp, &[]);
            // A root queue without link-share bandwidth.
            assert_eq!(t.add(&queue(1, 0, 0)), Err(Errno::EINVAL));
            assert_eq!(
                t.add(&realtime(queue(1, 0, 0), 1_000_000)),
                Err(Errno::EINVAL)
            );
            // No parent, and no root for a child to go under.
            assert_eq!(t.add(&queue(2, 9, 1_000_000)), Err(Errno::EINVAL));
            assert_eq!(items(), base);

            // A root queue whose flow queue is refused takes the hidden root with it.
            let hidden = malloc_out(M_DEVBUF);
            for (flowq, ifp) in [(0x10000, Some(ifp)), (64, None)] {
                assert_eq!(
                    t.hif()
                        .addqueue(&flows(queue(1, 0, 1_000_000), flowq, 0), ifp),
                    Err(Errno::EINVAL)
                );
                assert_eq!((items(), malloc_out(M_DEVBUF)), (base, hidden));
                assert_eq!((t.tree().hif_rootclass, t.tree().hif_classes), (None, 0));
            }

            for q in two_leaves() {
                assert_eq!(t.add(&q), Ok(()));
            }
            assert_eq!(items(), (base.0 + 4, base.1 + 3));
            // An id is used once, a second root queue has no parent, an unknown one neither.
            assert_eq!(t.add(&queue(2, 1, 1_000_000)), Err(Errno::EBUSY));
            assert_eq!(t.add(&queue(4, 0, 1_000_000)), Err(Errno::EINVAL));
            assert_eq!(t.add(&queue(4, 9, 1_000_000)), Err(Errno::EINVAL));
            // The parent is looked for first.
            assert_eq!(t.add(&queue(2, 9, 1_000_000)), Err(Errno::EINVAL));
            // A default queue refused is not the default any more, and off its parent's list.
            assert_eq!(
                t.add(&default_queue(flows(queue(4, 1, 1_000_000), 0x10000, 0))),
                Err(Errno::EINVAL)
            );
            assert_eq!(t.tree().hif_defaultclass, None);
            assert!(t.cl(3).cl_siblings.get().is_none());
            assert_eq!(items(), (base.0 + 4, base.1 + 3));
        }
        assert_eq!((items(), malloc_out(M_DEVBUF)), (base, mem));
    }

    #[test]
    fn the_table_grows_and_every_class_is_found() {
        let _g = setup();
        let mut t = Tree::new(&[queue(1, 0, 100_000_000)]);
        // Handles that share a slot of 64, and then of 128.
        let handles: Vec<u32> = (0..70u32).map(|i| 2 + i * 32).collect();
        for &h in &handles {
            assert_eq!(t.add(&queue(h, 1, 1_000_000)), Ok(()));
        }
        let tree = t.tree();
        let tbl = &tree.hif_class_tbl;
        assert_eq!((tree.hif_classes, tbl.0.len()), (72, 128));
        for &h in &handles {
            assert_eq!(tbl.find(h).map(|ix| tbl.cl(ix).cl_handle), Some(h));
        }
        assert_eq!(tbl.find(0), None);
        assert_eq!(tbl.find(3), None);
        // The hidden root is found by its handle, too, as in the C.
        assert_eq!(tbl.find(HFSC_ROOT_CLASS | 1), tree.hif_rootclass);
        assert_eq!(t.add(&queue(34, 1, 1_000_000)), Err(Errno::EBUSY));

        // Without a default class, what has no leaf of its own is refused.
        for h in [0, 3, 1] {
            assert!(t.enq(h), "{h}");
        }
        for &h in &handles {
            assert!(!t.enq(h));
        }
        let mut sent: Vec<u32> = core::iter::from_fn(|| t.deq()).collect();
        sent.sort_unstable();
        assert_eq!(sent, handles);
    }

    #[test]
    fn no_more_classes_than_the_c_has() {
        let _g = setup();
        let mut t = Tree::new(&[queue(1, 0, 1_000_000)]);
        // As if they were all there.
        let tree = &mut *t.hif().hif;
        tree.hif_classes = HFSC_MAX_CLASSES;
        let mut old: Vec<_> = tree.hif_class_tbl.0.iter_mut().map(Option::take).collect();
        tree.hif_class_tbl.0 =
            class_slots(HFSC_MAX_CLASSES, |i| old.get_mut(i).and_then(Option::take));
        assert_eq!(t.add(&queue(2, 1, 1_000_000)), Err(Errno::ENOMEM));
        // The last one there is room for: past twice its size the table is cut.
        let tree = &mut *t.hif().hif;
        tree.hif_classes = HFSC_MAX_CLASSES - 1;
        assert_eq!(t.add(&queue(2, 1, 1_000_000)), Ok(()));
        assert_eq!(t.add(&queue(3, 1, 1_000_000)), Err(Errno::ENOMEM));
    }

    #[test]
    fn real_time_goes_before_the_shares() {
        let _g = setup();
        // Queue 2 has almost no share of the link and 40 of its 100 Mbit/s by right.
        let mut t = Tree::new(&[
            queue(1, 0, 100_000_000),
            realtime(queue(2, 1, 1_000_000), 40_000_000),
            default_queue(queue(3, 1, 99_000_000)),
        ]);
        let sent = |t: &mut Tree, packets: u32| {
            let mut a = 0;
            for _ in 0..packets {
                while t.cl(2).cl_q.qlength() < 5 {
                    assert!(!t.enq(2));
                }
                while t.cl(3).cl_q.qlength() < 5 {
                    assert!(!t.enq(3));
                }
                a += u32::from(t.deq() == Some(2));
                // 100 bytes at 100 Mbit/s.
                t.now += 8_000;
            }
            a
        };
        let a = sent(&mut t, 1000);
        assert!((395..=415).contains(&a), "{a}");
        // By its curve alone, but for the odd packet of its share.
        let (total, cumul) = (t.cl(2).cl_total.get(), t.cl(2).cl_cumul.get());
        assert_eq!(total, u64::from(a) * 100);
        assert!(cumul <= total && cumul >= total * 9 / 10, "{cumul} {total}");
        assert_eq!(t.cl(3).cl_cumul.get(), 0);
        // One class with a deadline, and it is on the interface's list.
        let tree = t.tree();
        let eligible: Vec<u32> = tree
            .hif_class_tbl
            .list_iter(&tree.hif_eligible, ellist)
            .map(|(_, cl)| cl.cl_handle)
            .collect();
        assert_eq!(eligible, [2]);
    }

    #[test]
    fn an_upper_limit_holds_a_class_back() {
        let _g = setup();
        let mut limited = queue(2, 1, 90_000_000);
        limited.upperlimit.m2.absolute = 10_000_000;
        let mut t = Tree::new(&[
            queue(1, 0, 100_000_000),
            limited,
            default_queue(queue(3, 1, 10_000_000)),
        ]);

        // Alone, asked every microsecond for 20 ms: 10 Mbit/s are 100 bytes each 80 us.
        let mut sent = 0;
        for _ in 0..20_000 {
            while t.cl(2).cl_q.qlength() < 2 {
                assert!(!t.enq(2));
            }
            sent += u32::from(t.deq().is_some());
            t.now += 1_000;
        }
        assert!((249..=251).contains(&sent), "{sent}");

        // Not ready: nobody is asked whether to take a packet.
        for _ in 0..2 {
            assert!(!t.enq(2));
        }
        while t.deq().is_some() {}
        let now = t.now;
        let mut free_ml = MbufList::new();
        let m = t
            .hif()
            .hif
            .deq(now, &mut free_ml, |_| panic!("no class fits"));
        assert!(m.is_none());
        assert!(t.cl(2).cl_q.qlength() > 0 && t.cl(2).cl_f.get() > now);
        // OPENBSD_BUGS 527: queue 1 fits when queue 2 does, until queue 3 joins it, which fits
        // now: its packets go at once.
        let held = t.cl(2).cl_f.get();
        assert_eq!((t.cl(1).cl_cfmin.get(), t.cl(1).cl_f.get()), (held, held));
        for _ in 0..3 {
            assert!(!t.enq(3));
        }
        assert_eq!(
            (
                t.cl(3).cl_f.get(),
                t.cl(1).cl_cfmin.get(),
                t.cl(1).cl_f.get()
            ),
            (0, 0, 0)
        );
        let sent: Vec<u32> = core::iter::from_fn(|| t.deq()).collect();
        assert_eq!(sent, [3, 3, 3]);
        // And queue 1 waits for queue 2 again.
        assert_eq!((t.cl(1).cl_f.get(), t.cl(2).cl_f.get()), (held, held));
        t.now = held;
        assert_eq!((t.deq(), t.deq()), (Some(2), None));

        // An idle past is not saved up beyond a tick (10 ms, 125 packets).
        while t.deq().is_some() || t.cl(2).cl_q.qlength() > 0 {
            t.now += 100_000;
        }
        t.now += 1_000 * MS;
        while t.cl(2).cl_q.qlength() < 50 {
            assert!(!t.enq(2));
        }
        let burst = core::iter::from_fn(|| t.deq()).count();
        assert_eq!(burst, 1);
    }

    #[test]
    fn a_rollback_leaves_the_packet() {
        let _g = setup();
        let mut t = Tree::new(&two_leaves());
        for _ in 0..2 {
            assert!(!t.enq(2));
        }
        let (now, mut free_ml) = (t.now, MbufList::new());
        let mut seen = 0;
        let m = t.hif().hif.deq(now, &mut free_ml, |m| {
            seen = qid(m);
            false
        });
        assert!(m.is_none());
        assert_eq!((seen, t.cl(2).cl_q.qlength()), (2, 2));
        assert_eq!(t.cl(2).cl_total.get(), 0);
        assert_eq!(t.cl(2).cl_xmit_cnt.get(), cnt(0, 0));
        assert_eq!((t.deq(), t.deq(), t.deq()), (Some(2), Some(2), None));
        assert_eq!(t.cl(2).cl_xmit_cnt.get(), cnt(2, 200));
    }

    #[test]
    fn a_flow_queue_of_one_packet_is_active_once() {
        // OPENBSD_BUGS 521: the packet dropped is not the new one and the length is 1 again, of a
        // class that was active.
        let _g = setup();
        let mut t = Tree::new(&[
            queue(1, 0, 100_000_000),
            default_queue(flows(queue(2, 1, 50_000_000), 4, 1)),
        ]);
        assert!(!t.enq(2));
        assert_eq!((t.cl(2).cl_nactive.get(), t.cl(2).cl_period.get()), (1, 1));
        assert!(t.enq(2));
        assert_eq!(t.cl(2).cl_q.qlength(), 1);
        assert_eq!((t.cl(2).cl_nactive.get(), t.cl(2).cl_period.get()), (1, 1));
        assert_eq!(t.cl(2).cl_drop_cnt.get(), cnt(1, 100));
        assert_eq!(t.active(1), [2]);

        // Its one packet leaves it empty and not active.
        assert_eq!(t.deq(), Some(2));
        assert_eq!((t.cl(2).cl_nactive.get(), t.active(1).len()), (0, 0));
        assert_eq!(t.cl(1).cl_nactive.get(), 0);
        assert!(!t.enq(2));
        assert_eq!((t.deq(), t.deq()), (Some(2), None));
    }

    #[test]
    fn a_flow_queue_of_one_packet_leaves_its_siblings_the_link() {
        // OPENBSD_BUGS 521: in the C every packet dropped for a new one counts the class active
        // once more, and once it is empty each takes a dequeue that sends nothing, though the
        // sibling has packets.
        const DROPS: i32 = 1000;
        let _g = setup();
        let mut t = Tree::new(&[
            queue(1, 0, 100_000_000),
            flows(queue(2, 1, 90_000_000), 10, 1),
            default_queue(queue(3, 1, 10_000_000)),
        ]);
        for n in 0..=DROPS {
            assert_eq!(t.enq(2), n > 0);
        }
        for _ in 0..3 {
            assert!(!t.enq(3));
        }
        assert_eq!((t.cl(2).cl_nactive.get(), t.cl(2).cl_period.get()), (1, 1));
        assert_eq!(t.cl(2).cl_drop_cnt.get().packets, DROPS as u64);

        // No dequeue is in vain while there are packets.
        let mut sent: Vec<u32> = core::iter::from_fn(|| t.deq()).collect();
        sent.sort_unstable();
        assert_eq!(sent, [2, 3, 3, 3]);
        assert_eq!((t.cl(2).cl_nactive.get(), t.active(1).len()), (0, 0));
    }

    #[test]
    fn a_real_time_class_keeps_its_own_list() {
        // An external queue cannot tell the length of its next packet (`hfsc_pf_addqueue`).
        let _g = setup();
        let t = Tree::new(&[
            queue(1, 0, 100_000_000),
            flows(realtime(queue(2, 1, 0), 1_000_000), 64, 0),
            flows(queue(3, 1, 1_000_000), 64, 7),
        ]);
        assert!(matches!(t.cl(2).cl_q, HfscClassQ::Fifo(_)));
        assert!(matches!(t.cl(3).cl_q, HfscClassQ::FqCodel(_)));
        assert_eq!(t.cl(2).stats(0).qlimit, 50);
        assert_eq!(t.cl(3).stats(0).qlimit, 7);
    }

    #[test]
    fn a_child_of_a_class_without_a_curve_waits() {
        // OPENBSD_BUGS 524: the C's `hfsc_init_vf` reads the parent's curve through NULL.
        let _g = setup();
        let mut t = Tree::new(&[
            queue(1, 0, 100_000_000),
            flows(queue(2, 1, 0), 64, 0),
            queue(3, 2, 1_000_000),
            default_queue(queue(4, 1, 1_000_000)),
        ]);
        assert!(!t.enq(3));
        assert_eq!((t.active(2), t.active(1)), (std::vec![3], std::vec![]));
        assert_eq!(t.deq(), None);
        // The others go on.
        assert!(!t.enq(4));
        assert_eq!((t.deq(), t.deq()), (Some(4), None));
        assert_eq!(t.cl(3).cl_q.qlength(), 1);
        // The purge finds it.
        let mut ml = MbufList::new();
        t.hif().purge(&mut ml);
        assert_eq!(ml_len(&ml), 1);
        ml_purge(&mut ml);
        assert!(t.active(2).is_empty());
    }

    #[test]
    fn a_real_time_only_class_that_empties_takes_its_parent_along() {
        // OPENBSD_BUGS 526, kept: queue 3, without a link-share curve, was never counted among
        // the active children of queue 1, and counts itself out.
        let _g = setup();
        let mut t = Tree::new(&[
            queue(1, 0, 100_000_000),
            default_queue(queue(2, 1, 50_000_000)),
            realtime(queue(3, 1, 0), 50_000_000),
        ]);
        for _ in 0..3 {
            assert!(!t.enq(2));
        }
        assert!(!t.enq(3));
        assert_eq!((t.cl(1).cl_nactive.get(), t.active(1)), (1, std::vec![2]));
        assert_eq!(t.deq(), Some(3));
        // Queue 1 left its parent's list with queue 2 still on its own: queue 2 waits.
        assert_eq!((t.cl(1).cl_nactive.get(), t.active(1)), (0, std::vec![2]));
        assert_eq!(t.active(HFSC_ROOT_CLASS | 1), []);
        assert_eq!(t.deq(), None);
        assert_eq!(t.cl(2).cl_q.qlength(), 3);
    }

    #[test]
    fn a_queue_freed_gives_its_memory_and_its_timeout_back() {
        let _g = setup();
        let (ifp, _) = test_ifnet(b"thfsc0");
        let (base, mem) = (items(), malloc_out(M_DEVBUF));
        let queues = [
            queue(1, 0, 100_000_000),
            realtime(queue(2, 1, 1_000_000), 1_000_000),
            default_queue(flows(queue(3, 1, 1_000_000), 64, 0)),
        ];
        let mut t = Tree::on(ifp, &queues);
        assert_eq!(items(), (base.0 + 4, base.1 + 4));
        assert!(!t.hif().hif_defer.pending());
        assert!(!t.enq(2));
        assert!(!t.enq(3));
        assert!(t.hif().hif_defer.pending());
        assert!(!timeout::wheel_is_empty());
        drop(t);
        assert!(timeout::wheel_is_empty());
        assert_eq!((items(), malloc_out(M_DEVBUF)), (base, mem));
    }

    /// `queues` on the send queue of a new interface.
    fn attached(queues: &[PfQueuespecWire]) -> &'static Ifnet {
        let mut t = Tree::new(queues);
        let hif = t.hif.take().expect("a tree");
        ifq_attach(t.ifp.if_snd(), Discipline::Hfsc(hif));
        t.ifp
    }

    /// Back to priq, as pf does it: with the kernel lock.
    fn detach(ifp: &'static Ifnet) {
        kernel_lock();
        ifq_attach_priq(ifp.if_snd());
        kernel_unlock();
    }

    #[test]
    fn link_share_divides_the_link_by_the_curves() {
        let _g = setup();
        let ifp = attached(&two_leaves());
        let ifq = ifp.if_snd();
        let stats = |qid| hfsc_pf_qstats(Some(ifp), qid, 272);

        for _ in 0..40 {
            assert_eq!(ifq_enqueue(ifq, packet(2)), Ok(()));
            assert_eq!(ifq_enqueue(ifq, packet(3)), Ok(()));
        }
        // An unknown id goes to the default queue, and so does one of a class with children.
        assert_eq!(ifq_enqueue(ifq, packet(77)), Ok(()));
        assert_eq!(ifq_enqueue(ifq, packet(1)), Ok(()));
        assert_eq!(ifq_len(ifq), 82);
        let nactive = |qid| stats(qid).expect("a class").nactive;
        assert_eq!((nactive(1), nactive(2), nactive(3)), (2, 1, 1));
        assert_eq!(stats(3).expect("a class").qlength, 42);

        let sent: Vec<u32> = (0..40)
            .map(|_| qid(&ifq_dequeue(ifq).expect("a packet")))
            .collect();
        let na = sent.iter().filter(|&&q| q == 2).count() as u64;
        // 75% and 25% of the link, to within a packet.
        assert!((29..=31).contains(&na), "{na}");

        let st = stats(2).expect("a class");
        assert_eq!((st.class_handle, st.class_id), (2, 2));
        assert_eq!(st.xmit_cnt, cnt(na, 100 * na));
        assert_eq!((st.qlength, st.qlimit), (40 - na as u32, 50));
        assert_eq!(st.fsc.m2, sm2m(m2sm(75_000_000)));
        assert_eq!((st.rsc, st.usc), (HfscSc::default(), HfscSc::default()));
        assert_eq!((st.total, st.cumul), (100 * na, 0));
        assert_eq!((st.machclk_freq, st.period), (1_000_000_000, 1));

        // Back to priq: the tree goes, the waiting packets move over.
        assert_eq!(ifq_hdatalen(ifq), 100);
        detach(ifp);
        assert_eq!(ifq_len(ifq), 42);
        assert_eq!(stats(2).err(), Some(Errno::EBADF));
        assert_eq!(core::iter::from_fn(|| ifq_dequeue(ifq)).count(), 42);
    }

    #[test]
    fn a_loaded_send_queue_changes_its_discipline() {
        let _g = setup();
        let mut t = Tree::new(&two_leaves());
        let ifq = t.ifp.if_snd();
        for q in [2, 3, 2, 77] {
            assert_eq!(ifq_enqueue(ifq, packet(q)), Ok(()));
        }
        let hif = t.hif.take().expect("a tree");
        ifq_attach(ifq, Discipline::Hfsc(hif));
        assert_eq!(ifq_len(ifq), 4);
        let st = |qid| hfsc_pf_qstats(Some(t.ifp), qid, 272).expect("a class");
        assert_eq!((st(2).qlength, st(3).qlength), (2, 2));
        detach(t.ifp);
        assert_eq!(ifq_len(ifq), 4);
        assert_eq!(ifq_purge(ifq), 4);
    }

    /// What the new discipline refuses is freed and counted, by the queue and by the class.
    #[test]
    fn a_change_of_discipline_drops_what_the_new_one_refuses() {
        let _g = setup();
        let mbufs = crate::net::mbuf::MBUFPL.nout();
        let mut t = Tree::new(&two_leaves());
        let ifq = t.ifp.if_snd();
        for _ in 0..60 {
            assert_eq!(ifq_enqueue(ifq, packet(2)), Ok(()));
        }
        assert_eq!((ifq_len(ifq), ifq_stats(ifq).2), (60, 0));
        let hif = t.hif.take().expect("a tree");
        ifq_attach(ifq, Discipline::Hfsc(hif));
        assert_eq!((ifq_len(ifq), ifq_stats(ifq).2), (50, 10));
        let st = hfsc_pf_qstats(Some(t.ifp), 2, 272).expect("a class");
        assert_eq!((st.qlength, st.drop_cnt), (50, cnt(10, 1000)));
        assert_eq!(crate::net::mbuf::MBUFPL.nout(), mbufs + 50);
        detach(t.ifp);
        assert_eq!(ifq_purge(ifq), 50);
        assert_eq!(crate::net::mbuf::MBUFPL.nout(), mbufs);
    }

    /// From hfsc to fq_codel at once, as pf goes from one ruleset's queues to another's.
    #[test]
    fn a_queue_goes_from_hfsc_to_fq_codel_with_its_packets() {
        let _g = setup();
        let ifp = attached(&two_leaves());
        let ifq = ifp.if_snd();
        for q in [2, 3, 2, 3, 2] {
            assert_eq!(ifq_enqueue(ifq, packet(q)), Ok(()));
        }
        let items = items();
        kernel_lock();
        ifq_attach(ifq, Discipline::FqCodel(fqcodel(4, 300, 0)));
        kernel_unlock();
        // The tree is gone, its timeout with it: two leaves, their parent and the hidden root.
        assert_eq!(self::items().0, items.0 - 4);
        assert!(timeout::wheel_is_empty());
        assert_eq!(hfsc_pf_qstats(Some(ifp), 2, 272).err(), Some(Errno::EBADF));
        assert_eq!((ifq_len(ifq), ifq_stats(ifq).2), (5, 0));
        let mut sent: Vec<u32> = core::iter::from_fn(|| ifq_dequeue(ifq))
            .map(|m| qid(&m))
            .collect();
        sent.sort_unstable();
        assert_eq!(sent, [2, 2, 2, 3, 3]);
        ifq_attach_priq(ifq);
    }

    #[test]
    fn a_full_class_drops_and_counts() {
        let _g = setup();
        let ifp = attached(&two_leaves());
        let ifq = ifp.if_snd();
        for _ in 0..HFSC_DEFAULT_QLIMIT {
            assert_eq!(ifq_enqueue(ifq, packet(2)), Ok(()));
        }
        assert_eq!(ifq_enqueue(ifq, packet(2)), Err(Errno::ENOBUFS));
        let st = hfsc_pf_qstats(Some(ifp), 2, 272).expect("a class");
        assert_eq!((st.drop_cnt, st.qlength), (cnt(1, 100), 50));
        assert_eq!(ifq_stats(ifq).2, 1);

        // Purging makes the class passive again.
        assert_eq!(ifq_purge(ifq), 50);
        let st = hfsc_pf_qstats(Some(ifp), 2, 272).expect("a class");
        assert_eq!((st.qlength, st.nactive), (0, 0));
        let st = hfsc_pf_qstats(Some(ifp), HFSC_ROOT_CLASS | 1, 272).expect("the hidden root");
        assert_eq!(st.nactive, 0);
        detach(ifp);
    }

    #[test]
    fn statistics_answer_with_the_c_errors_in_its_order() {
        let _g = setup();
        let ifp = attached(&two_leaves());
        let (priq, _) = test_ifnet(b"thfsc1");
        let err = |ifp, qid, n| hfsc_pf_qstats(ifp, qid, n).err();
        assert_eq!(err(None, 2, 0), Some(Errno::EBADF));
        assert_eq!(err(Some(priq), 2, 271), Some(Errno::EINVAL));
        assert_eq!(err(Some(priq), 2, 272), Some(Errno::EBADF));
        assert_eq!(err(Some(ifp), 9, 272), Some(Errno::EINVAL));
        assert_eq!(err(Some(ifp), 0, 272), Some(Errno::EINVAL));
        assert_eq!(err(Some(ifp), 2, 272), None);
        // OPENBSD_BUGS 522, kept: compared as a size_t.
        assert_eq!(err(Some(ifp), 2, -1), None);
        detach(ifp);
    }

    #[test]
    fn the_timeout_comes_back_every_tick_until_the_queue_is_another() {
        let _g = setup();
        let ifp = attached(&two_leaves());
        let ifq = ifp.if_snd();
        let arg = || core::ptr::without_provenance_mut(ifp.if_index.get() as usize);
        assert!(timeout::wheel_is_empty());
        assert_eq!(ifq_enqueue(ifq, packet(2)), Ok(()));
        assert!(!timeout::wheel_is_empty());
        for _ in 0..3 {
            timeout::tick_once();
            assert!(!timeout::wheel_is_empty());
        }

        detach(ifp);
        assert!(timeout::wheel_is_empty());
        // One that was already running finds priq, or no interface.
        hfsc_deferred(arg());
        hfsc_deferred(core::ptr::without_provenance_mut(9999));
        assert!(timeout::wheel_is_empty());
        ifq_purge(ifq);
    }
}
/* </TESTS> */

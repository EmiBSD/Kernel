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
 * Copyright (c) 2017 Mike Belopuhov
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
//! Flow queue CoDel: `net/fq_codel.c`, the scheduler behind pf's `queue ... flows` rules
//! (`pf.conf(5)`), as a send queue's discipline or as the queue of an HFSC class.
//!
//! Upstream: sys/net/fq_codel.h @ 3ce1f3f79392
//! Upstream: sys/net/fq_codel.c @ 3ce1f3f79392
//! LZ: sys/net/fq_codel.rs@e8249449d905
//!
//! CoDel (Nichols, Jacobson, McGregor and Iyengar, Controlled Delay Active Queue Management,
//! RFC 8289) watches how long packets wait instead of how many wait: when the smallest wait
//! has stayed above a target (5 ms) for a whole interval (100 ms) it drops the head packet, and
//! again after an interval that shrinks with the square root of the number of drops, until
//! the wait falls below the target. FQ-CoDel (Hoeiland-Joergensen, McKenney, Taht, Gettys and
//! Dumazet, The Flow Queue CoDel Packet Scheduler and Active Queue Management Algorithm, RFC
//! 8290) spreads the packets by flow id over `nflows` such queues and serves them round robin
//! by bytes: a flow sends while its deficit is positive, then gets a quantum more and goes to
//! the tail of the old flows; a flow that just became active is on the new flows, served
//! first. Over the total limit the flow with the most bytes loses up to half its packets.
//!
//! Locks: the state belongs to whoever holds it: `ifq_mtx` once it is the discipline of a
//! send queue (alone, or inside `hfsc`'s), nobody else while pf fills it in.
//!
//! ## Deviations
//! - `drops`, the C's 16-bit count of drops, wraps to 0 in a flow that stays above the target
//!   for 65,536 drops, and `control_law`'s `KASSERT(cd->drops > 0)` then panics a
//!   `DIAGNOSTIC` kernel. The wrap is kept (the interval stays at the table's last entry, the
//!   index the C computes without `DIAGNOSTIC`) and the assertion is gone
//!   (docs/OPENBSD_BUGS.md 520).
//! - The C keeps a flow's deficit in 31 bits and `first_flow` adds the quantum until it is
//!   positive, with `ifq_mtx` held. That never ends when the quantum is 2^30 or 0 modulo 2^31,
//!   and takes up to 2^30 steps when it is negative in 31 bits. `pfctl` refuses such a quantum
//!   and `DIOCADDQUEUE` does not; one taken from the MTU needs no more than `ifconfig gre0 mtu
//!   1073741760`. The deficit has the full `int` here and a quantum from the MTU is at least 1
//!   (docs/OPENBSD_BUGS.md 525).
//! - A second [`Fqcodel::addqueue`] on one state frees the first one's flows, with their
//!   packets, and its table of intervals; the C leaks them. A state never configured refuses
//!   every packet; the C takes the flow id modulo 0 and uses an array it does not have. Two
//!   root flow queues on one interface make one of each, by `DIOCADDQUEUE` alone: `pfctl`
//!   refuses the second (docs/OPENBSD_BUGS.md 523).
//! - [`Fqcodel::addqueue`] answers `EINVAL` for a queue that takes its quantum from an interface
//!   it does not have (docs/OPENBSD_BUGS.md 482).
//! - `FQCODEL_DEBUG` (its `DPRINTF`s and `flow.id`) is not defined in the C and is left out.
//!
//! ## Redesign
//! - LZ's `struct fqcodel`, a `malloc`ed block of `Cell`s behind a `void *` that every
//!   operation casts back, with a raw `flows` array and intrusive `SIMPLEQ`s of `&'static`
//!   flows -> [`Fqcodel`], a value whose operations take `&mut self`: the flows and the scaled
//!   intervals are `MArray`s of `M_DEVBUF` it owns, freed with it, and the queues of new and
//!   old flows ([`FlowQ`]) link the flows by their index in the array.
//! - `struct ifq_ops` -> an arm of `kernel::net::ifq`'s `Discipline`; `struct pfq_ops` ->
//!   [`Fqcodel::new`], [`Fqcodel::addqueue`], the box's drop, [`fqcodel_pf_qstats`] and, for a
//!   class of HFSC, an arm of `kernel::net::hfsc`'s `HfscClassQ` (docs/ZERO_UNSAFE.md 0.11).
//! - `fqcodel_deq_begin` and `fqcodel_deq_commit`, with the flow as the cookie between them ->
//!   [`Fqcodel::deq`]: `commit` sees the packet begun and answers, and the packet it takes is
//!   the head of the flow that was chosen (docs/IDIOMS.md, `ifq_deq_with`'s row).
//! - `codel_dequeue`'s `goto`-like loop keeps the C's states; its `int *drop` beside the packet
//!   is one [`Verdict`], and the state before the first step is `None` (`INITIAL`).
//! - The clock is an argument of the inner operations ([`Fqcodel::enq_at`], [`Fqcodel::deq_at`]):
//!   HFSC lends the time it read for the same dequeue, where the C reads it again.
//! - `fqcodel_pf_qstats` returns the image by value; the caller copies it out.

use core::cmp::{max, min};
use core::sync::atomic::Ordering;

use hal::mem::malloc::{M_WAITOK, MArray, MBox};
use sysdefs::base::errno::Errno;
use sysdefs::net::fq_codel::{FqcodelPktcntr, FqcodelStats};
use sysdefs::net::mbuf::M_FLOWID;
use sysdefs::net::pfvar::PfQueuespecWire;

use crate::assert::{kassert, kpanic};
use crate::net::if_::M_DEVBUF;
use crate::net::if_var::Ifnet;
use crate::net::ifq::{Discipline, ifq_len, ifq_q_enter};
use crate::net::mbuf::{
    MAX_LINKHDR, Mbuf, MbufBox, MbufList, ml_dequeue, ml_empty, ml_enlist, ml_enqueue, ml_len,
};
use crate::time::tc::nsecuptime;

/// The bits of `struct codel`'s `backlog:31`.
const CODEL_BACKLOG_MASK: u32 = 0x7fff_ffff;

/// `nitems(codel_intervals)`.
const NINTERVALS: usize = 399;

/// `fqcodel_qlimit`: the default limit of the whole queue, in packets.
const FQCODEL_QLIMIT: u32 = 1024;

/// The most packets one enqueue over the limit drops (RFC 8290, section 4.1).
const FQCODEL_BATCH: u32 = 64;

/// `codel_target`: the default delay target, 5 ms.
const CODEL_TARGET: i64 = 5_000_000;

/// No flow: the end of a [`FlowQ`]'s links. A queue has at most 65,535 flows, so no index is
/// this one.
const NOFLOW: u16 = u16::MAX;

/// What `codel_next_packet` says of the head packet (the C's packet and `int *drop`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Verdict {
    /// No packet is queued.
    Empty,
    /// The head packet may go.
    Send,
    /// The head packet has waited too long for a whole interval.
    Drop,
}

/// The states of `codel_dequeue` (`INITIAL`, the state before the first step, is no state).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum CodelState {
    /// `ACCEPTING`: the head packet goes.
    Accepting,
    /// `FIRSTDROP`: the first drop of an episode.
    Firstdrop,
    /// `DROPPING`: another drop is due.
    Dropping,
    /// `CONTROL`: a drop was made; when is the next one?
    Control,
    /// `RECOVERY`: the episode is over.
    Recovery,
}

/// `struct codel_params`.
struct CodelParams {
    /// `target`: the wait allowed, ns.
    target: i64,
    /// `interval`: how long the wait may exceed it, ns.
    interval: i64,
    /// `grace`: how long after an episode a new one goes on from it, ns.
    grace: i64,
    /// `quantum`: a queue of this many bytes or fewer is never punished.
    quantum: i32,
    /// `intervals` when it is a scaled copy of [`CODEL_INTERVALS`]; `None` for the table itself.
    scaled: Option<MArray<u32>>,
}

impl CodelParams {
    /// The zeroed parameters of a state not configured.
    const fn new() -> Self {
        Self {
            target: 0,
            interval: 0,
            grace: 0,
            quantum: 0,
            scaled: None,
        }
    }

    /// `codel_initparams`: an interval longer than the default 100 ms scales the table up, and
    /// raises the target to 5 % of it at least (RFC 8289, section 4.3).
    fn init(target: u32, interval: u32, quantum: i32) -> Self {
        let (target, interval, scaled) = if interval > CODEL_INTERVALS[0] {
            // In thousandths, so that the scaled table keeps three decimals of the ratio.
            let mult = u64::from(interval) * 1000 / u64::from(CODEL_INTERVALS[0]);
            let scale = |i: usize| (u64::from(CODEL_INTERVALS[i]) * mult / 1000) as u32;
            let Some(tbl) = MArray::new(M_DEVBUF, M_WAITOK, NINTERVALS, scale) else {
                kpanic(format_args!("codel_initparams: out of memory"));
            };
            (
                i64::from(max(target, interval / 20)),
                i64::from(interval),
                Some(tbl),
            )
        } else {
            (
                max(i64::from(target), CODEL_TARGET),
                i64::from(CODEL_INTERVALS[0]),
                None,
            )
        };
        Self {
            target,
            interval,
            // RFC 8289, section 5.5
            grace: 16 * interval,
            quantum,
            scaled,
        }
    }

    /// The interval before the next drop, `drops` having been made. The index is the C's
    /// `min(drops - 1, nitems - 1)` in `unsigned int`: a count that wrapped to 0 gives the last
    /// entry.
    fn next_interval(&self, drops: u16) -> i64 {
        let idx = min(u32::from(drops).wrapping_sub(1), NINTERVALS as u32 - 1) as usize;
        i64::from(match &self.scaled {
            Some(tbl) => tbl[idx],
            None => CODEL_INTERVALS[idx],
        })
    }
}

/// `struct codel`: one queue under controlled delay.
struct Codel {
    /// `q`.
    q: MbufList,
    /// `dropping`: a dropping episode is under way.
    dropping: bool,
    /// `backlog`: bytes queued (31 bits).
    backlog: u32,
    /// `drops`: drops of the episode, a free running counter.
    drops: u16,
    /// `ldrops`: `drops` when the episode began.
    ldrops: u16,
    /// `start`: when the wait will have been above the target for an interval; 0 while it is
    /// not above.
    start: i64,
    /// `next`: when the next drop is due.
    next: i64,
    /// `delay`: what the last packet sent had waited.
    delay: i64,
}

impl Codel {
    /// An empty queue.
    const fn new() -> Self {
        Self {
            q: MbufList::new(),
            dropping: false,
            backlog: 0,
            drops: 0,
            ldrops: 0,
            start: 0,
            next: 0,
            delay: 0,
        }
    }

    /// `codel_enqueue`: queues `m`, stamped with the time.
    fn enqueue(&mut self, now: i64, m: MbufBox) {
        let ph = m.m_pkthdr();
        ph.ph_timestamp.set(now);
        self.backlog = self.backlog.wrapping_add(ph.len.get() as u32) & CODEL_BACKLOG_MASK;
        ml_enqueue(&mut self.q, m);
    }

    /// `control_law`: the next drop is due one interval after `rts`, shorter the more were made.
    /// No assertion that `drops` is not 0 (the module's first deviation).
    fn control_law(&mut self, cp: &CodelParams, rts: i64) {
        self.next = rts.wrapping_add(cp.next_interval(self.drops));
    }

    /// `codel_next_packet`: whether the head packet may go, by how long it waited and by how
    /// much waits behind it: less than what one interarrival brings (`quantum`) is no standing
    /// queue.
    fn next_packet(&mut self, cp: &CodelParams, now: i64) -> Verdict {
        let Some(m) = self.q.first() else {
            kassert!(self.backlog == 0);
            // Empty queue, reset interval
            self.start = 0;
            return Verdict::Empty;
        };

        let len = m.m_pkthdr().len.get();
        let backlog = self.backlog as i32;
        kassert!(backlog >= len);
        if now.wrapping_sub(m.m_pkthdr().ph_timestamp.get()) < cp.target
            || backlog.wrapping_sub(len) <= cp.quantum
        {
            // The wait went below the target: the observation interval starts over.
            self.start = 0;
            return Verdict::Send;
        }

        if self.start == 0 {
            // The first packet over the target: the wait has one interval to come down.
            self.start = now.wrapping_add(cp.interval);
        } else if now >= self.start {
            return Verdict::Drop;
        }
        Verdict::Send
    }

    /// `codel_state_change`.
    fn state_change(&self, now: i64, v: Verdict, prev: Option<CodelState>) -> CodelState {
        if prev == Some(CodelState::Firstdrop) {
            return CodelState::Accepting;
        }

        if self.dropping {
            if v != Verdict::Drop {
                return CodelState::Recovery;
            }
            if now >= self.next {
                return if prev == Some(CodelState::Dropping) {
                    CodelState::Control
                } else {
                    CodelState::Dropping
                };
            }
        } else if v == Verdict::Drop {
            return CodelState::Firstdrop;
        }

        if v == Verdict::Empty {
            CodelState::Recovery
        } else {
            CodelState::Accepting
        }
    }

    /// `codel_dequeue`: drops onto `free_ml`, counted in `cnt`, the head packets the control law
    /// condemns, until one may go (its length: it is left at the head) or none is left.
    fn dequeue(
        &mut self,
        cp: &CodelParams,
        now: i64,
        free_ml: &mut MbufList,
        cnt: &mut FqcodelPktcntr,
    ) -> Option<i32> {
        let mut state = None;

        loop {
            let v = self.next_packet(cp, now);
            let s = self.state_change(now, v, state);
            state = Some(s);

            match s {
                CodelState::Firstdrop => {
                    self.drop_head(free_ml, cnt);
                    self.dropping = true;

                    // Soon after the last episode, with more than one drop in it: this one goes
                    // on from there. Otherwise it starts from the first interval.
                    let delta = self.drops.wrapping_sub(self.ldrops);
                    let recent = now < self.next || now.wrapping_sub(self.next) < cp.grace;
                    self.drops = if delta > 1 && recent { delta } else { 1 };
                    self.control_law(cp, now);
                    self.ldrops = self.drops;
                }
                CodelState::Dropping => {
                    if self.drop_head(free_ml, cnt) {
                        self.drops = self.drops.wrapping_add(1);
                    }
                }
                CodelState::Control if v == Verdict::Drop => self.control_law(cp, self.next),
                CodelState::Control | CodelState::Recovery => {
                    self.dropping = false;
                    break;
                }
                CodelState::Accepting => break,
            }
        }

        let ph = self.q.first()?.m_pkthdr();
        self.delay = now.wrapping_sub(ph.ph_timestamp.get());
        Some(ph.len.get())
    }

    /// The head packet dropped onto `free_ml`, counted in `cnt`; `false` when there was none.
    fn drop_head(&mut self, free_ml: &mut MbufList, cnt: &mut FqcodelPktcntr) -> bool {
        let Some(m) = self.commit() else {
            return false;
        };
        count(cnt, &m);
        ml_enqueue(free_ml, m);
        true
    }

    /// `codel_commit`: takes the head packet off.
    fn commit(&mut self) -> Option<MbufBox> {
        let m = ml_dequeue(&mut self.q);
        kassert!(m.is_some());
        let m = m?;
        let len = m.m_pkthdr().len.get() as u32;
        kassert!(self.backlog >= len);
        self.backlog = self.backlog.wrapping_sub(len) & CODEL_BACKLOG_MASK;
        Some(m)
    }

    /// `codel_purge`: moves every packet to `ml`.
    fn purge(&mut self, ml: &mut MbufList) {
        ml_enlist(ml, &mut self.q);
        self.backlog = 0;
    }
}

/// `struct flow`.
struct Flow {
    /// `cd`.
    cd: Codel,
    /// `active`: on one of the two queues of flows.
    active: bool,
    /// `deficit`: the bytes the flow may still send this turn (the whole `int`: the module's
    /// second deviation).
    deficit: i32,
    /// `flowentry`: the next flow of the queue it is on, or [`NOFLOW`].
    next: u16,
}

impl Flow {
    /// An idle flow.
    const fn new() -> Self {
        Self {
            cd: Codel::new(),
            active: false,
            deficit: 0,
            next: NOFLOW,
        }
    }
}

/// `SIMPLEQ_HEAD(flowq, flow)` by index: a queue of flows linked through [`Flow::next`], every
/// index below the length of the one array of flows the state owns.
///
/// Not `kernel::base::idxq::IdxQueue`, which is the C's `TAILQ`: a flow only ever leaves at the
/// head, on the path of every packet, where a double link costs writes to the neighbour, the
/// element's link and a count nobody reads, and 12 bytes a flow (of up to 65,535) instead of
/// 2. Whether a flow is on a queue is [`Flow::active`], as in the C.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct FlowQ {
    /// The first flow, or [`NOFLOW`].
    head: u16,
    /// The last one; meaningless while `head` is [`NOFLOW`].
    tail: u16,
}

impl FlowQ {
    /// An empty queue.
    const EMPTY: Self = Self {
        head: NOFLOW,
        tail: NOFLOW,
    };

    /// `SIMPLEQ_EMPTY`.
    fn is_empty(self) -> bool {
        self.head == NOFLOW
    }

    /// `SIMPLEQ_INSERT_TAIL`: `ix` is on neither queue.
    fn insert_tail(&mut self, flows: &mut [Flow], ix: u16) {
        flows[usize::from(ix)].next = NOFLOW;
        if self.is_empty() {
            self.head = ix;
        } else {
            flows[usize::from(self.tail)].next = ix;
        }
        self.tail = ix;
    }

    /// `SIMPLEQ_REMOVE_HEAD`.
    fn remove_head(&mut self, flows: &[Flow]) {
        if !self.is_empty() {
            self.head = flows[usize::from(self.head)].next;
        }
    }
}

/// Which queue of flows [`Fqcodel::first_flow`] found a flow on (the C's `struct flowq **`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Which {
    /// `newq`.
    New,
    /// `oldq`.
    Old,
}

/// `struct fqcodel`: a flow queue. Whoever holds it owns the packets queued on it.
pub struct Fqcodel {
    /// `newq`: the flows that just became active.
    newq: FlowQ,
    /// `oldq`: the flows that had their first turn.
    oldq: FlowQ,
    /// `flows`: `nflows` of them; `None` before [`Fqcodel::addqueue`].
    flows: Option<MArray<Flow>>,
    /// `qlength`: packets on the flows (those in `pending_drops` are counted out).
    qlength: u32,
    /// `ifp`: whose MTU is the quantum when the queue names none.
    ifp: Option<&'static Ifnet>,
    /// `cparams`.
    cparams: CodelParams,
    /// `qlimit`.
    qlimit: u32,
    /// `quantum`: the bytes of a turn.
    quantum: i32,
    /// `flags`'s `FQCF_FIXED_QUANTUM`: the quantum is the queue's, not the MTU's.
    fixed_quantum: bool,
    /// `xmit_cnt`.
    xmit_cnt: FqcodelPktcntr,
    /// `drop_cnt`.
    drop_cnt: FqcodelPktcntr,
    /// `pending_drops`: dropped by an enqueue over the limit, handed back one per enqueue so
    /// that the caller accounts for each.
    pending_drops: MbufList,
}

impl Fqcodel {
    /// `fqcodel_pf_alloc`: a flow queue to configure ([`Fqcodel::addqueue`]).
    pub fn new() -> MBox<Fqcodel> {
        let fqc = Fqcodel {
            newq: FlowQ::EMPTY,
            oldq: FlowQ::EMPTY,
            flows: None,
            qlength: 0,
            ifp: None,
            cparams: CodelParams::new(),
            qlimit: 0,
            quantum: 0,
            fixed_quantum: false,
            xmit_cnt: FqcodelPktcntr::default(),
            drop_cnt: FqcodelPktcntr::default(),
            pending_drops: MbufList::new(),
        };
        let Some(fqc) = MBox::new(M_DEVBUF, M_WAITOK, fqc) else {
            kpanic(format_args!("fqcodel_pf_alloc: out of memory"));
        };
        fqc
    }

    /// `fqcodel_pf_addqueue`: configures the state for `qs`, on `ifp` (the queue's
    /// `kif->pfik_ifp`). `EINVAL` for a number of flows that is 0 or over 65,535, or without
    /// the interface the quantum comes from; the state is then as it was.
    pub fn addqueue(
        &mut self,
        qs: &PfQueuespecWire,
        ifp: Option<&'static Ifnet>,
    ) -> Result<(), Errno> {
        let fq = &qs.flowqueue;
        if fq.flows == 0 || fq.flows > 0xffff {
            return Err(Errno::EINVAL);
        }

        let quantum = fq.quantum as i32;
        if quantum > 0 {
            self.quantum = quantum;
            self.fixed_quantum = true;
        } else {
            self.quantum = mtu_quantum(ifp.ok_or(Errno::EINVAL)?);
        }
        self.qlimit = if qs.qlimit > 0 {
            qs.qlimit
        } else {
            FQCODEL_QLIMIT
        };

        self.cparams = CodelParams::init(fq.target, fq.interval, self.quantum);

        let nflows = fq.flows as usize;
        let Some(flows) = MArray::new(M_DEVBUF, M_WAITOK, nflows, |_| Flow::new()) else {
            kpanic(format_args!("fqcodel_pf_addqueue: out of memory"));
        };
        // Flows configured before go with the packets on them: none is linked any more.
        self.newq = FlowQ::EMPTY;
        self.oldq = FlowQ::EMPTY;
        self.qlength = 0;
        self.flows = Some(flows);

        self.ifp = ifp;

        Ok(())
    }

    /// `fqcodel_pf_qlength`: the packets on the flows.
    pub fn qlength(&self) -> u32 {
        self.qlength
    }

    /// `classify_flow`: the flow of `m` by its flow id, the first one without; `None` when no
    /// flow is configured.
    fn classify_flow(&self, m: &Mbuf) -> Option<u16> {
        let nflows = self.flows.as_ref()?.len() as u32;
        let ph = m.m_pkthdr();
        if ph.csum_flags.get() & M_FLOWID == 0 {
            return Some(0);
        }
        // Below `nflows`, which is at most 65,535.
        u32::from(ph.ph_flowid.get())
            .checked_rem(nflows)
            .map(|i| i as u16)
    }

    /// `fqcodel_enq`: queues `m` on its flow, now. Over the limit a packet to drop comes back,
    /// `m` itself only when no flow is configured.
    pub fn enq(&mut self, m: MbufBox) -> Option<MbufBox> {
        self.enq_at(nsecuptime(), m)
    }

    /// [`Fqcodel::enq`] at `now` (ns of uptime).
    pub(crate) fn enq_at(&mut self, now: u64, m: MbufBox) -> Option<MbufBox> {
        let Some(ix) = self.classify_flow(&m) else {
            return Some(m);
        };
        let Some(flows) = &mut self.flows else {
            return Some(m);
        };

        let flow = &mut flows[usize::from(ix)];
        flow.cd.enqueue(now as i64, m);
        self.qlength = self.qlength.wrapping_add(1);

        if !flow.active {
            flow.active = true;
            flow.deficit = self.quantum;
            self.newq.insert_tail(flows, ix);
        }

        // The drops an earlier enqueue made and could not return go first.
        if !ml_empty(&self.pending_drops) {
            return ml_dequeue(&mut self.pending_drops);
        }

        if self.qlength <= self.qlimit {
            return None;
        }

        // Over the limit: the flow with the most bytes (this one if none has any) loses up to
        // half of its packets, from the head.
        let (mut fat, mut backlog) = (usize::from(ix), 0);
        for (i, f) in flows.iter().enumerate() {
            if f.cd.backlog > backlog {
                (fat, backlog) = (i, f.cd.backlog);
            }
        }
        let cd = &mut flows[fat].cd;
        for _ in 0..(ml_len(&cd.q) / 2).clamp(1, FQCODEL_BATCH) {
            if !cd.drop_head(&mut self.pending_drops, &mut self.drop_cnt) {
                break;
            }
            self.qlength = self.qlength.wrapping_sub(1);
        }

        ml_dequeue(&mut self.pending_drops)
    }

    /// `select_queue`: the new flows if there are any, else the old ones.
    fn select_queue(&self) -> Option<Which> {
        if !self.newq.is_empty() {
            Some(Which::New)
        } else if !self.oldq.is_empty() {
            Some(Which::Old)
        } else {
            None
        }
    }

    /// The queue `w` names.
    fn flowq(&mut self, w: Which) -> &mut FlowQ {
        match w {
            Which::New => &mut self.newq,
            Which::Old => &mut self.oldq,
        }
    }

    /// `first_flow`: the first flow whose deficit is positive, and its queue. A flow that spent
    /// its turn gets a quantum and goes to the tail of the old flows. It ends: the quantum is
    /// positive (the module's second deviation).
    fn first_flow(&mut self) -> Option<(Which, u16)> {
        while let Some(w) = self.select_queue() {
            let ix = self.flowq(w).head;
            let quantum = self.quantum;
            let flows = self.flows.as_deref_mut()?;
            let flow = &mut flows[usize::from(ix)];
            if flow.deficit > 0 {
                return Some((w, ix));
            }
            flow.deficit = flow.deficit.wrapping_add(quantum);
            match w {
                Which::New => self.newq.remove_head(flows),
                Which::Old => self.oldq.remove_head(flows),
            }
            self.oldq.insert_tail(flows, ix);
        }
        None
    }

    /// `next_flow`: the flow after `ix`, the head of `w`, which has nothing to send. Off the new
    /// flows it waits a turn behind the old ones, so that it cannot come back as new at once;
    /// off the old ones it is idle.
    fn next_flow(&mut self, w: Which, ix: u16) -> Option<(Which, u16)> {
        let flows = self.flows.as_deref_mut()?;
        match w {
            Which::New => self.newq.remove_head(flows),
            Which::Old => self.oldq.remove_head(flows),
        }
        if w == Which::New && !self.oldq.is_empty() {
            self.oldq.insert_tail(flows, ix);
        } else {
            flows[usize::from(ix)].active = false;
        }
        self.first_flow()
    }

    /// `fqcodel_deq_begin` and, when `commit` answers `true` for the packet it chose,
    /// `fqcodel_deq_commit`: that packet taken off. The packets CoDel drops on the way go to
    /// `free_ml`. `commit` is not called when nothing is queued.
    pub fn deq(
        &mut self,
        free_ml: &mut MbufList,
        commit: impl FnOnce(&Mbuf) -> bool,
    ) -> Option<MbufBox> {
        self.deq_at(nsecuptime(), free_ml, commit)
    }

    /// [`Fqcodel::deq`] at `now` (ns of uptime).
    pub(crate) fn deq_at(
        &mut self,
        now: u64,
        free_ml: &mut MbufList,
        commit: impl FnOnce(&Mbuf) -> bool,
    ) -> Option<MbufBox> {
        if !self.fixed_quantum
            && let Some(ifp) = self.ifp
        {
            self.quantum = mtu_quantum(ifp);
        }

        let mut next = self.first_flow();
        while let Some((w, ix)) = next {
            let flow = &mut self.flows.as_deref_mut()?[usize::from(ix)];

            let before = ml_len(free_ml);
            let len = flow
                .cd
                .dequeue(&self.cparams, now as i64, free_ml, &mut self.drop_cnt);
            let dropped = ml_len(free_ml).wrapping_sub(before);
            kassert!(self.qlength >= dropped);
            self.qlength = self.qlength.wrapping_sub(dropped);

            if let Some(len) = len {
                // Charged by the begin, whatever the answer.
                flow.deficit = flow.deficit.wrapping_sub(len);

                if !commit(flow.cd.q.first()?) {
                    return None;
                }
                kassert!(self.qlength > 0);
                self.qlength = self.qlength.wrapping_sub(1);
                let m = flow.cd.commit()?;
                count(&mut self.xmit_cnt, &m);
                return Some(m);
            }

            next = self.next_flow(w, ix);
        }

        None
    }

    /// `fqcodel_purge`: moves every packet to `ml`, the drops not handed back yet last.
    pub fn purge(&mut self, ml: &mut MbufList) {
        for flow in self.flows.iter_mut().flat_map(|f| f.iter_mut()) {
            flow.cd.purge(ml);
        }
        ml_enlist(ml, &mut self.pending_drops);
        self.qlength = 0;
    }

    /// `fqcodel_pf_qstats`' image, `qlength` being the send queue's length.
    fn stats(&self, qlength: u32) -> FqcodelStats {
        let mut stats = FqcodelStats {
            xmit_cnt: self.xmit_cnt,
            drop_cnt: self.drop_cnt,
            qlength,
            qlimit: self.qlimit,
            ..FqcodelStats::default()
        };
        for flow in self.flows.iter().flat_map(|f| f.iter()) {
            if ml_empty(&flow.cd.q) {
                continue;
            }
            // Scale down to microseconds to avoid overflows
            let delay = flow.cd.delay / 1000;
            stats.delaysum = stats.delaysum.wrapping_add(delay as u64);
            stats.delaysumsq = stats
                .delaysumsq
                .wrapping_add(delay.wrapping_mul(delay) as u64);
            stats.flows += 1;
        }
        stats
    }
}

/// `codel_intervals`: 100 ms divided by the square root of 1, 2, ..., 399, to the nanosecond.
static CODEL_INTERVALS: [u32; NINTERVALS] = [
    100000000, 70710678, 57735027, 50000000, 44721360, 40824829, 37796447, 35355339, 33333333,
    31622777, 30151134, 28867513, 27735010, 26726124, 25819889, 25000000, 24253563, 23570226,
    22941573, 22360680, 21821789, 21320072, 20851441, 20412415, 20000000, 19611614, 19245009,
    18898224, 18569534, 18257419, 17960530, 17677670, 17407766, 17149859, 16903085, 16666667,
    16439899, 16222142, 16012815, 15811388, 15617376, 15430335, 15249857, 15075567, 14907120,
    14744196, 14586499, 14433757, 14285714, 14142136, 14002801, 13867505, 13736056, 13608276,
    13483997, 13363062, 13245324, 13130643, 13018891, 12909944, 12803688, 12700013, 12598816,
    12500000, 12403473, 12309149, 12216944, 12126781, 12038585, 11952286, 11867817, 11785113,
    11704115, 11624764, 11547005, 11470787, 11396058, 11322770, 11250879, 11180340, 11111111,
    11043153, 10976426, 10910895, 10846523, 10783277, 10721125, 10660036, 10599979, 10540926,
    10482848, 10425721, 10369517, 10314212, 10259784, 10206207, 10153462, 10101525, 10050378,
    10000000, 9950372, 9901475, 9853293, 9805807, 9759001, 9712859, 9667365, 9622504, 9578263,
    9534626, 9491580, 9449112, 9407209, 9365858, 9325048, 9284767, 9245003, 9205746, 9166985,
    9128709, 9090909, 9053575, 9016696, 8980265, 8944272, 8908708, 8873565, 8838835, 8804509,
    8770580, 8737041, 8703883, 8671100, 8638684, 8606630, 8574929, 8543577, 8512565, 8481889,
    8451543, 8421519, 8391814, 8362420, 8333333, 8304548, 8276059, 8247861, 8219949, 8192319,
    8164966, 8137885, 8111071, 8084521, 8058230, 8032193, 8006408, 7980869, 7955573, 7930516,
    7905694, 7881104, 7856742, 7832604, 7808688, 7784989, 7761505, 7738232, 7715167, 7692308,
    7669650, 7647191, 7624929, 7602859, 7580980, 7559289, 7537784, 7516460, 7495317, 7474351,
    7453560, 7432941, 7412493, 7392213, 7372098, 7352146, 7332356, 7312724, 7293250, 7273930,
    7254763, 7235746, 7216878, 7198158, 7179582, 7161149, 7142857, 7124705, 7106691, 7088812,
    7071068, 7053456, 7035975, 7018624, 7001400, 6984303, 6967330, 6950480, 6933752, 6917145,
    6900656, 6884284, 6868028, 6851887, 6835859, 6819943, 6804138, 6788442, 6772855, 6757374,
    6741999, 6726728, 6711561, 6696495, 6681531, 6666667, 6651901, 6637233, 6622662, 6608186,
    6593805, 6579517, 6565322, 6551218, 6537205, 6523281, 6509446, 6495698, 6482037, 6468462,
    6454972, 6441566, 6428243, 6415003, 6401844, 6388766, 6375767, 6362848, 6350006, 6337243,
    6324555, 6311944, 6299408, 6286946, 6274558, 6262243, 6250000, 6237829, 6225728, 6213698,
    6201737, 6189845, 6178021, 6166264, 6154575, 6142951, 6131393, 6119901, 6108472, 6097108,
    6085806, 6074567, 6063391, 6052275, 6041221, 6030227, 6019293, 6008418, 5997601, 5986843,
    5976143, 5965500, 5954913, 5944383, 5933908, 5923489, 5913124, 5902813, 5892557, 5882353,
    5872202, 5862104, 5852057, 5842062, 5832118, 5822225, 5812382, 5802589, 5792844, 5783149,
    5773503, 5763904, 5754353, 5744850, 5735393, 5725983, 5716620, 5707301, 5698029, 5688801,
    5679618, 5670480, 5661385, 5652334, 5643326, 5634362, 5625440, 5616560, 5607722, 5598925,
    5590170, 5581456, 5572782, 5564149, 5555556, 5547002, 5538488, 5530013, 5521576, 5513178,
    5504819, 5496497, 5488213, 5479966, 5471757, 5463584, 5455447, 5447347, 5439283, 5431254,
    5423261, 5415304, 5407381, 5399492, 5391639, 5383819, 5376033, 5368281, 5360563, 5352877,
    5345225, 5337605, 5330018, 5322463, 5314940, 5307449, 5299989, 5292561, 5285164, 5277798,
    5270463, 5263158, 5255883, 5248639, 5241424, 5234239, 5227084, 5219958, 5212860, 5205792,
    5198752, 5191741, 5184758, 5177804, 5170877, 5163978, 5157106, 5150262, 5143445, 5136655,
    5129892, 5123155, 5116445, 5109761, 5103104, 5096472, 5089866, 5083286, 5076731, 5070201,
    5063697, 5057217, 5050763, 5044333, 5037927, 5031546, 5025189, 5018856, 5012547, 5006262,
];

/// `cnt.packets++; cnt.bytes += len`.
fn count(cnt: &mut FqcodelPktcntr, m: &Mbuf) {
    cnt.packets = cnt.packets.wrapping_add(1);
    cnt.bytes = cnt.bytes.wrapping_add(m.m_pkthdr().len.get() as u64);
}

/// The quantum of a queue that names none: a full packet of `ifp` with its link header, and
/// never less than a byte (the module's second deviation).
fn mtu_quantum(ifp: &Ifnet) -> i32 {
    let linkhdr = MAX_LINKHDR.load(Ordering::Relaxed);
    max((ifp.if_mtu.get() as i32).wrapping_add(linkhdr), 1)
}

/// `fqcodel_pf_qstats`: the statistics of the flow queue on `ifp` (`DIOCGETQSTATS`; the caller
/// copies them out and sets `nbytes` to their size). `EBADF` without an interface, `EINVAL` when
/// `nbytes` is too small, `EBADF` when the interface's queue is no flow queue. `nbytes` is
/// compared as a `size_t`, so a negative one passes, as in the C (docs/OPENBSD_BUGS.md 522).
pub(crate) fn fqcodel_pf_qstats(
    ifp: Option<&'static Ifnet>,
    nbytes: i32,
) -> Result<FqcodelStats, Errno> {
    let ifp = ifp.ok_or(Errno::EBADF)?;

    if (nbytes as usize) < size_of::<FqcodelStats>() {
        return Err(Errno::EINVAL);
    }

    // XXX: multi-q?
    let ifq = ifp.if_snd();
    ifq_q_enter(ifq, |disc| match disc {
        Discipline::FqCodel(fqc) => Some(fqc.stats(ifq_len(ifq))),
        _ => None,
    })
    .ok_or(Errno::EBADF)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    // Host tests of FQ-CoDel over `if_`'s fixture: the interval table and the control law,
    // CoDel's dropping episodes, the round robin over the flows, the batch drop over the limit
    // and the discipline of a send queue. The time is the tests' own.

    use std::vec::Vec;

    use super::*;
    use crate::net::if_::tests::setup;
    use crate::net::if_::{test_ifnet, test_packet};
    use crate::net::ifq::{
        ifq_attach, ifq_attach_priq, ifq_dequeue, ifq_enqueue, ifq_hdatalen, ifq_stats,
    };
    use crate::net::mbuf::ml_purge;
    use crate::testutil::malloc_out;

    const MS: i64 = 1_000_000;

    /// A `len`-byte packet of flow `flowid`.
    fn packet(len: i32, flowid: u16) -> MbufBox {
        let m = test_packet(0, len);
        let ph = m.m_pkthdr();
        ph.ph_flowid.set(flowid);
        ph.csum_flags.set(ph.csum_flags.get() | M_FLOWID);
        m
    }

    fn flowid(m: &Mbuf) -> u16 {
        m.m_pkthdr().ph_flowid.get()
    }

    fn cnt(packets: u64, bytes: u64) -> FqcodelPktcntr {
        FqcodelPktcntr { packets, bytes }
    }

    fn spec(flows: u32, quantum: u32, qlimit: u32) -> PfQueuespecWire {
        let mut qs = PfQueuespecWire::zeroed();
        qs.flowqueue.flows = flows;
        qs.flowqueue.quantum = quantum;
        qs.qlimit = qlimit;
        qs
    }

    /// A flow queue of `flows` flows, a fixed `quantum` and `qlimit` packets.
    pub(in crate::net) fn fqcodel(flows: u32, quantum: u32, qlimit: u32) -> MBox<Fqcodel> {
        let mut fqc = Fqcodel::new();
        assert_eq!(fqc.addqueue(&spec(flows, quantum, qlimit), None), Ok(()));
        fqc
    }

    fn active(fqc: &Fqcodel) -> Vec<bool> {
        let flows = fqc.flows.as_ref().expect("configured");
        flows.iter().map(|f| f.active).collect()
    }

    /// Everything the queue sends at `now`: the flow ids in order. Nothing is dropped.
    fn drain(fqc: &mut Fqcodel, now: u64) -> Vec<u16> {
        let mut free_ml = MbufList::new();
        let order = core::iter::from_fn(|| fqc.deq_at(now, &mut free_ml, |_| true))
            .map(|m| flowid(&m))
            .collect();
        assert!(ml_empty(&free_ml));
        order
    }

    #[test]
    fn the_intervals_are_100ms_over_the_square_root() {
        for (n, &v) in (1u128..).zip(CODEL_INTERVALS.iter()) {
            // The nearest integer v to 1e8 / sqrt(n): (2v - 1)^2 n < 4e16 < (2v + 1)^2 n.
            let v = u128::from(v);
            let want = 40_000_000_000_000_000u128;
            assert!((2 * v - 1).pow(2) * n <= want, "{n}: {v}");
            assert!((2 * v + 1).pow(2) * n >= want, "{n}: {v}");
        }
    }

    #[test]
    fn the_control_law_shrinks_the_interval_with_the_drops() {
        let cp = CodelParams::init(0, 0, 1500);
        assert_eq!((cp.target, cp.interval), (CODEL_TARGET, 100 * MS));
        assert_eq!((cp.grace, cp.quantum), (1600 * MS, 1500));
        assert!(cp.scaled.is_none());

        let mut cd = Codel::new();
        let law = [
            (1u16, 100 * MS),
            (4, 50 * MS),
            (100, 10 * MS),
            // Past the table the last interval stays.
            (399, 5_006_262),
            (400, 5_006_262),
            (u16::MAX, 5_006_262),
            // The count wrapped (OPENBSD_BUGS 520): the C's index without DIAGNOSTIC, the last.
            (0, 5_006_262),
        ];
        for (drops, next) in law {
            cd.drops = drops;
            cd.control_law(&cp, 1000);
            assert_eq!(cd.next, 1000 + next, "{drops}");
        }
    }

    #[test]
    fn a_longer_interval_scales_the_table() {
        let _g = setup();
        let out = malloc_out(M_DEVBUF);
        {
            let cp = CodelParams::init(1_000_000, 200_000_000, 1500);
            // 5% of the interval beats the smaller target.
            assert_eq!((cp.target, cp.interval), (10 * MS, 200 * MS));
            let tbl = cp.scaled.as_ref().expect("a table of its own");
            assert_eq!(tbl.len(), NINTERVALS);
            assert!(
                tbl.iter()
                    .zip(CODEL_INTERVALS.iter())
                    .all(|(&s, &o)| s == o * 2)
            );
            // A longer target stays.
            let cp = CodelParams::init(50_000_000, 200_000_000, 1500);
            assert_eq!(cp.target, 50 * MS);
            // The longest interval there is.
            let cp = CodelParams::init(0, u32::MAX, 1500);
            assert_eq!(cp.interval, i64::from(u32::MAX));
            // In thousandths: 42.949 times the table.
            assert_eq!(cp.next_interval(1), 4_294_900_000);
        }
        assert_eq!(malloc_out(M_DEVBUF), out);
    }

    #[test]
    fn codel_drops_after_an_interval_above_the_target() {
        let _g = setup();
        let cp = CodelParams::init(0, 0, 0);
        let mut cd = Codel::new();
        for _ in 0..5 {
            cd.enqueue(0, packet(100, 0));
        }
        assert_eq!(cd.backlog, 500);

        let mut free_ml = MbufList::new();
        let mut drops = FqcodelPktcntr::default();

        // Delayed past the target: the observation interval starts, nothing is dropped yet.
        let now = 10 * MS;
        assert_eq!(cd.dequeue(&cp, now, &mut free_ml, &mut drops), Some(100));
        assert_eq!(cd.start, now + 100 * MS);
        assert!(!cd.dropping);
        assert_eq!(cd.delay, now);
        drop(cd.commit());

        // Still above the target a whole interval later: the head is dropped, the next packet
        // is sent, and the next drop is one interval away.
        let now = cd.start;
        assert_eq!(cd.dequeue(&cp, now, &mut free_ml, &mut drops), Some(100));
        assert_eq!((drops, ml_len(&free_ml)), (cnt(1, 100), 1));
        assert!(cd.dropping);
        assert_eq!((cd.drops, cd.next), (1, now + 100 * MS));
        drop(cd.commit());
        assert_eq!((ml_len(&cd.q), cd.backlog), (2, 200));

        // The drop due at `next` leaves the last packet, whose queue is no longer standing: the
        // episode is over.
        let now = cd.next;
        assert_eq!(cd.dequeue(&cp, now, &mut free_ml, &mut drops), Some(100));
        assert_eq!((drops, cd.drops), (cnt(2, 200), 2));
        assert!(!cd.dropping);
        assert_eq!(cd.start, 0);

        let mut ml = MbufList::new();
        cd.purge(&mut ml);
        assert_eq!((ml_len(&ml), cd.backlog), (1, 0));
        // Empty: nothing to send, no delay recorded over the last one.
        let delay = cd.delay;
        assert_eq!(
            cd.dequeue(&cp, now + 1, &mut free_ml, &mut drops),
            None::<i32>
        );
        assert_eq!(cd.delay, delay);
    }

    #[test]
    fn a_new_episode_within_the_grace_period_goes_on_from_the_last() {
        let _g = setup();
        let cp = CodelParams::init(0, 0, 0);
        let mut free_ml = MbufList::new();
        let mut drops = FqcodelPktcntr::default();
        // (drops, ldrops, now - next, the count the episode starts from)
        let cases = [
            (10u16, 1u16, 0, 9u16),
            (10, 1, 1600 * MS - 1, 9),
            (10, 1, 1600 * MS, 1),
            (10, 9, 0, 1),
            // The counter wrapped between the two.
            (3, u16::MAX - 1, 0, 5),
        ];
        for (d, l, after, want) in cases {
            let mut cd = Codel::new();
            for _ in 0..3 {
                cd.enqueue(0, packet(100, 0));
            }
            let now = 10_000 * MS;
            (cd.drops, cd.ldrops, cd.next, cd.start) = (d, l, now - after, now);
            assert_eq!(cd.dequeue(&cp, now, &mut free_ml, &mut drops), Some(100));
            assert_eq!((cd.drops, cd.ldrops), (want, want), "{d} {l} {after}");
            assert_eq!(cd.next, now + cp.next_interval(want));
        }
    }

    #[test]
    fn the_drop_count_wraps_without_a_panic() {
        // OPENBSD_BUGS 520: 65,536 drops of one episode. A packet waits a second behind a queue
        // that never empties, and each dequeue comes exactly when the next drop is due.
        let _g = setup();
        let cp = CodelParams::init(0, 0, 0);
        let mut cd = Codel::new();
        let mut free_ml = MbufList::new();
        let mut drops = FqcodelPktcntr::default();
        let mut now = 1000 * MS;
        for _ in 0..3 {
            cd.enqueue(0, packet(100, 0));
        }
        cd.start = now;
        assert_eq!(cd.dequeue(&cp, now, &mut free_ml, &mut drops), Some(100));
        assert_eq!((cd.dropping, cd.drops), (true, 1));

        let mut wrapped = false;
        for n in 2..=65_540u32 {
            cd.enqueue(now - 1000 * MS, packet(100, 0));
            now = cd.next;
            assert_eq!(cd.dequeue(&cp, now, &mut free_ml, &mut drops), Some(100));
            assert!(cd.dropping);
            assert_eq!(cd.drops, n as u16);
            assert_eq!(cd.next - now, cp.next_interval(n as u16), "{n}");
            if cd.drops == 0 {
                wrapped = true;
                assert_eq!(cd.next - now, 5_006_262);
            }
            ml_purge(&mut free_ml);
        }
        assert!(wrapped);
        assert_eq!(drops, cnt(65_540, 6_554_000));
    }

    #[test]
    fn a_state_not_configured_or_badly_refuses() {
        let _g = setup();
        let (ifp, _) = test_ifnet(b"tfqc0");
        ifp.if_mtu.set(1500);
        let mut fqc = Fqcodel::new();
        // Never configured: the packet comes back, no division by the number of flows.
        let m = fqc.enq_at(0, packet(100, 7)).expect("refused");
        assert_eq!(flowid(&m), 7);
        assert!(drain(&mut fqc, 0).is_empty());

        for flows in [0, 0x10000, u32::MAX] {
            assert_eq!(
                fqc.addqueue(&spec(flows, 300, 0), Some(ifp)),
                Err(Errno::EINVAL)
            );
        }
        // The quantum comes from an interface it does not have; 2^31 is negative, so no quantum.
        for quantum in [0, 0x8000_0000] {
            assert_eq!(fqc.addqueue(&spec(4, quantum, 0), None), Err(Errno::EINVAL));
        }
        assert!(fqc.flows.is_none());

        assert_eq!(fqc.addqueue(&spec(65_535, 0, 0), Some(ifp)), Ok(()));
        let linkhdr = MAX_LINKHDR.load(Ordering::Relaxed);
        assert_eq!((fqc.quantum, fqc.fixed_quantum), (1500 + linkhdr, false));
        assert_eq!(fqc.qlimit, FQCODEL_QLIMIT);
        // The last flow of the most there can be.
        assert!(fqc.enq_at(0, packet(100, 65_534)).is_none());
        assert_eq!(drain(&mut fqc, 0), [65_534]);
        // The MTU is read again at every dequeue.
        ifp.if_mtu.set(9000);
        assert!(drain(&mut fqc, 0).is_empty());
        assert_eq!(fqc.quantum, 9000 + linkhdr);
    }

    #[test]
    fn a_second_configuration_frees_the_first() {
        // OPENBSD_BUGS 523: the C leaks the flows and the table of the first one.
        let _g = setup();
        let out = malloc_out(M_DEVBUF);
        let mut qs = spec(4, 300, 0);
        qs.flowqueue.interval = 200_000_000;
        let mut fqc = Fqcodel::new();
        assert_eq!(fqc.addqueue(&qs, None), Ok(()));
        let once = malloc_out(M_DEVBUF);
        assert!(fqc.enq_at(0, packet(100, 1)).is_none());
        assert_eq!(fqc.addqueue(&qs, None), Ok(()));
        assert_eq!(malloc_out(M_DEVBUF), once);
        assert_eq!(fqc.qlength(), 0);
        assert!(drain(&mut fqc, 0).is_empty());
        drop(fqc);
        assert_eq!(malloc_out(M_DEVBUF), out);
    }

    #[test]
    fn flows_are_served_round_robin_by_quantum() {
        let _g = setup();
        let mut fqc = fqcodel(4, 300, 0);

        for _ in 0..6 {
            for flow in [0, 1] {
                assert!(fqc.enq_at(0, packet(100, flow)).is_none());
            }
        }
        assert_eq!(fqc.qlength(), 12);
        assert_eq!(active(&fqc), [true, true, false, false]);

        // A quantum of 300 bytes is three 100-byte packets per turn.
        assert_eq!(drain(&mut fqc, 0), [0, 0, 0, 1, 1, 1, 0, 0, 0, 1, 1, 1]);
        assert_eq!(fqc.qlength(), 0);
        assert_eq!(fqc.xmit_cnt, cnt(12, 1200));
        assert_eq!(fqc.drop_cnt, cnt(0, 0));
        // Emptied flows went idle.
        assert_eq!(active(&fqc), [false; 4]);
        assert!(fqc.newq.is_empty() && fqc.oldq.is_empty());

        // Flow ids past the number of flows wrap; a packet with none is flow 0's.
        for id in [5, 6, 4] {
            assert!(fqc.enq_at(0, packet(100, id)).is_none());
        }
        assert!(fqc.enq_at(0, test_packet(0, 100)).is_none());
        assert_eq!(active(&fqc), [true, true, true, false]);
        assert_eq!(drain(&mut fqc, 0), [5, 6, 4, 0]);
    }

    #[test]
    fn a_new_flow_goes_before_the_old_ones() {
        let _g = setup();
        let mut fqc = fqcodel(4, 100, 0);
        for _ in 0..3 {
            assert!(fqc.enq_at(0, packet(100, 0)).is_none());
        }
        let mut free_ml = MbufList::new();
        // Flow 0's first turn; its deficit is spent.
        let m = fqc.deq_at(0, &mut free_ml, |_| true).expect("flow 0");
        assert_eq!(flowid(&m), 0);
        assert!(fqc.enq_at(0, packet(100, 1)).is_none());
        assert!(fqc.enq_at(0, packet(100, 1)).is_none());
        // Flow 0 gets its quantum and becomes old, flow 1 is new and goes first.
        assert_eq!(drain(&mut fqc, 0), [1, 0, 1, 0]);
    }

    #[test]
    fn a_huge_quantum_or_a_negative_mtu_does_not_spin() {
        // OPENBSD_BUGS 525. With the C's deficit of 31 bits a quantum of 2^30 never ends,
        // i32::MAX (-1 there) takes 2^30 steps; 2^30 + 1 is right by luck, after one.
        let _g = setup();
        let (ifp, _) = test_ifnet(b"tfqc0");
        for quantum in [0x4000_0000, 0x4000_0001, i32::MAX as u32] {
            let mut fqc = fqcodel(2, quantum, 0);
            for flow in [0, 1, 0] {
                assert!(fqc.enq_at(0, packet(100, flow)).is_none());
            }
            assert_eq!(drain(&mut fqc, 0), [0, 0, 1], "{quantum:#x}");
        }
        // The quantum an MTU gives, the link header added: the first three never end in the C
        // (`ifconfig gre0 mtu 1073741760` and `2147483584` are the first two, 64 bytes of
        // header; -64 the third), i32::MAX and -1 take 2^30 steps, -936 a million, and
        // i32::MIN + 63 (`mtu 2147483647`) is 63.
        let linkhdr = MAX_LINKHDR.load(Ordering::Relaxed);
        for quantum in [0x4000_0000, i32::MIN, 0, i32::MAX, -1, -936, i32::MIN + 63] {
            let mtu = quantum.wrapping_sub(linkhdr);
            ifp.if_mtu.set(mtu as u32);
            let mut fqc = Fqcodel::new();
            assert_eq!(fqc.addqueue(&spec(2, 0, 0), Some(ifp)), Ok(()));
            assert!(fqc.quantum > 0, "{mtu}");
            for _ in 0..3 {
                assert!(fqc.enq_at(0, packet(50, 0)).is_none());
            }
            assert_eq!(drain(&mut fqc, 0), [0, 0, 0], "{mtu}");
        }
    }

    #[test]
    fn a_rollback_leaves_the_packet_and_charges_the_flow() {
        let _g = setup();
        let mut fqc = fqcodel(2, 300, 0);
        for _ in 0..2 {
            for flow in [0, 1] {
                assert!(fqc.enq_at(0, packet(200, flow)).is_none());
            }
        }
        let mut free_ml = MbufList::new();
        let mut seen = 0;
        assert!(
            fqc.deq_at(0, &mut free_ml, |m| {
                seen = m.m_pkthdr().len.get();
                false
            })
            .is_none()
        );
        assert_eq!((seen, fqc.qlength()), (200, 4));
        // As in the C, the begin spent 200 of flow 0's 300 bytes: one packet more and its turn
        // is over, where two would have gone.
        assert_eq!(drain(&mut fqc, 0), [0, 1, 1, 0]);
        assert!(
            fqc.deq_at(0, &mut free_ml, |_| panic!("nothing is queued"))
                .is_none()
        );
    }

    #[test]
    fn over_the_limit_the_biggest_flow_loses_half() {
        let _g = setup();
        let mut fqc = fqcodel(2, 1500, 4);

        for len in 100..104 {
            assert!(fqc.enq_at(0, packet(len, 0)).is_none());
        }
        // The fifth packet puts the queue over its limit: half of flow 0 (two packets) is
        // dropped from the head, the first returned now, the other on the next enqueue.
        let d = fqc.enq_at(0, packet(104, 0)).expect("a drop");
        assert_eq!(d.m_pkthdr().len.get(), 100);
        assert_eq!(fqc.drop_cnt, cnt(2, 201));
        assert_eq!((fqc.qlength(), ml_len(&fqc.pending_drops)), (3, 1));

        let d = fqc.enq_at(0, packet(100, 1)).expect("the pending drop");
        assert_eq!(d.m_pkthdr().len.get(), 101);
        assert_eq!(fqc.qlength(), 4);

        let mut ml = MbufList::new();
        fqc.purge(&mut ml);
        assert_eq!((ml_len(&ml), fqc.qlength()), (4, 0));

        // A batch is 64 packets at most, and what is pending is purged too.
        let mut fqc = fqcodel(2, 1500, 200);
        for _ in 0..200 {
            assert!(fqc.enq_at(0, packet(100, 0)).is_none());
        }
        assert!(fqc.enq_at(0, packet(60, 1)).is_some());
        assert_eq!((fqc.qlength(), ml_len(&fqc.pending_drops)), (137, 63));
        let mut ml = MbufList::new();
        fqc.purge(&mut ml);
        assert_eq!(ml_len(&ml), 200);
    }

    #[test]
    fn two_flows_leave_the_send_queue_in_the_order_they_were_begun() {
        // The discipline of a send queue: every `ifq_dequeue` begins once and commits the
        // packet that begin chose.
        let _g = setup();
        let (ifp, _) = test_ifnet(b"tfqc1");
        let ifq = ifp.if_snd();
        ifq_attach(ifq, Discipline::FqCodel(fqcodel(4, 300, 0)));

        for _ in 0..6 {
            for flow in [0, 1] {
                assert_eq!(ifq_enqueue(ifq, packet(100, flow)), Ok(()));
            }
        }
        assert_eq!(ifq_len(ifq), 12);

        let order: Vec<u16> = core::iter::from_fn(|| ifq_dequeue(ifq))
            .map(|m| flowid(&m))
            .collect();
        assert_eq!(order, [0, 0, 0, 1, 1, 1, 0, 0, 0, 1, 1, 1]);
        assert_eq!(ifq_len(ifq), 0);

        // A rollback (`ifq_hdatalen`) leaves the packet queued: the next dequeue takes it.
        assert_eq!(ifq_enqueue(ifq, packet(60, 2)), Ok(()));
        assert_eq!(ifq_hdatalen(ifq), 60);
        assert_eq!(ifq_len(ifq), 1);
        assert_eq!(ifq_dequeue(ifq).map(|m| flowid(&m)), Some(2));
        assert!(ifq_dequeue(ifq).is_none());

        let st = fqcodel_pf_qstats(Some(ifp), 72).expect("attached");
        assert_eq!((st.xmit_cnt, st.drop_cnt), (cnt(13, 1260), cnt(0, 0)));
        assert_eq!(ifq_stats(ifq).0, 13);

        ifq_attach_priq(ifq);
        assert_eq!(fqcodel_pf_qstats(Some(ifp), 72).err(), Some(Errno::EBADF));
    }

    #[test]
    fn codel_drops_on_the_send_queue_are_counted_and_freed() {
        let _g = setup();
        let (ifp, _) = test_ifnet(b"tfqc1");
        let ifq = ifp.if_snd();
        for _ in 0..5 {
            assert_eq!(ifq_enqueue(ifq, packet(100, 0)), Ok(()));
        }
        // An episode due since the start of time: every wait is too long.
        let mut fqc = fqcodel(1, 1, 0);
        fqc.cparams.target = i64::MIN;
        fqc.flows.as_mut().expect("flows")[0].cd.start = 1;
        // The packets of the queue move to its new discipline.
        ifq_attach(ifq, Discipline::FqCodel(fqc));
        assert_eq!(ifq_len(ifq), 5);
        assert!(ifq_dequeue(ifq).is_some());
        // One sent, one dropped: both off the queue's length.
        assert_eq!(ifq_len(ifq), 3);
        assert_eq!(ifq_stats(ifq).2, 1);
        let st = fqcodel_pf_qstats(Some(ifp), 72).expect("attached");
        assert_eq!((st.xmit_cnt, st.drop_cnt), (cnt(1, 100), cnt(1, 100)));
        ifq_attach_priq(ifq);
        assert_eq!(ifq_len(ifq), 3);
        assert_eq!(crate::net::ifq::ifq_purge(ifq), 3);
    }

    #[test]
    fn statistics_answer_with_the_c_errors_in_its_order() {
        let _g = setup();
        let (ifp, _) = test_ifnet(b"tfqc1");
        let err = |ifp, n| fqcodel_pf_qstats(ifp, n).err();
        assert_eq!(err(None, 0), Some(Errno::EBADF));
        assert_eq!(err(Some(ifp), 71), Some(Errno::EINVAL));
        assert_eq!(err(Some(ifp), 0), Some(Errno::EINVAL));
        assert_eq!(err(Some(ifp), 72), Some(Errno::EBADF));

        let mut fqc = fqcodel(4, 300, 9);
        for flow in [0, 1, 1] {
            assert!(fqc.enq_at(0, packet(100, flow)).is_none());
        }
        let flows = fqc.flows.as_mut().expect("flows");
        flows[0].cd.delay = 3_999;
        flows[1].cd.delay = 5_000;
        // An empty flow's delay does not count.
        flows[2].cd.delay = 7_000;
        ifq_attach(ifp.if_snd(), Discipline::FqCodel(fqc));
        // A negative size passes, as in the C (OPENBSD_BUGS 522).
        for nbytes in [72, i32::MAX, -1] {
            let st = fqcodel_pf_qstats(Some(ifp), nbytes).expect("attached");
            assert_eq!((st.flows, st.qlimit), (2, 9));
            assert_eq!((st.delaysum, st.delaysumsq), (8, 34));
            // The send queue's own length: nothing went through it here.
            assert_eq!(st.qlength, 0);
            // The C never fills these.
            assert_eq!((st.target, st.interval), (0, 0));
        }
        ifq_attach_priq(ifp.if_snd());
        assert_eq!(crate::net::ifq::ifq_purge(ifp.if_snd()), 3);
    }
}
/* </TESTS> */

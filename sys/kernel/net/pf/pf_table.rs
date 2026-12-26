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
 * Copyright (c) 2002 Cedric Berger
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 *    - Redistributions of source code must retain the above copyright
 *      notice, this list of conditions and the following disclaimer.
 *    - Redistributions in binary form must reproduce the above
 *      copyright notice, this list of conditions and the following
 *      disclaimer in the documentation and/or other materials provided
 *      with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
 * FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * COPYRIGHT HOLDERS OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
 * BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN
 * ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 *
 */
/* </LICENSES> */

/* <CODE> */
//! pf's address tables (`pfctl -t`, `<table>` in rules), the part every packet and every
//! request share: a table's entries, the two radix trees that hold them, the queues a request
//! collects them on, for the kernel's pf.
//!
//! Upstream: sys/net/pf_table.c @ 3ce1f3f79392
//! LZ: sys/net/pf_table.rs@e8249449d905
//!
//! A table ([`PfrKtable`]) is a counted item of `PFR_KTABLE_PL`, on `PFR_KTABLES` by name and
//! anchor while it exists for userland. Its addresses and networks are entries
//! ([`PfrKentry`]), counted items of `PFR_KENTRY_PL`, in one radix tree per family. A table of
//! an anchor names the main ruleset's table of the same name (`pfrkt_root`), which answers for
//! it while it is not active. The requests of `pf(4)` are `pf_table_ioctl.rs`'s.
//!
//! Locks: `NET_LOCK`, then `PF_LOCK`, then a table's `pfrkt_ip4`, its `pfrkt_ip6`, then its
//! shadow's two. A tree's lock is a leaf: nothing sleeps, copies to userland or takes another
//! lock but the pools' under it. The packet path holds one at a time, shared.
//!
//! ## Deviations
//! - Each tree is inside a lock of its own, which the C does not have (the user's decision of
//!   2026-11-24): `pfr_update_stats` looks its entry up after `PF_UNLOCK`, and
//!   `pf_src_connlimit` inserts one under the state lock alone, while `PF_LOCK`'s holder
//!   changes the tree. A lookup pays one shared pair the C does not.
//! - What several softnets count at once counts exactly, by `fetch_add` (the user's decision
//!   of 2026-11-25; `docs/OPENBSD_BUGS.md` 55): a table's and an entry's packets and bytes, the
//!   entries, those of a cost.
//! - An entry's counter block, once installed, stays with its entry: `pfr_clstats_kentries`
//!   zeroes it where the C frees it under its readers. A flag in the block says whether
//!   something was counted since, so a cleared entry still answers `PFR_FB_NOCOUNT` and no
//!   states; `vmstat -m` shows the block still out of `pfrkcounters`. Of two CPUs that count a
//!   new entry at once one installs its block and the other gives its own back
//!   (`docs/OPENBSD_BUGS.md` 473: the C leaks it).
//! - A packet of a translated state is counted by the address, before the translation or after it,
//!   that the rule asked the table for ([`pfr_update_stats`]; `docs/OPENBSD_BUGS.md` 866).
//! - The three entry pools have items of one size, the largest (`vmstat -m`).
//! - `pf_pool_limits[PF_LIMIT_TABLE_ENTRIES]` names the first of the three, the plain entries',
//!   alone, as the C's `(struct pool *)&pfr_kentry_pl` does: route and cost entries have no
//!   limit (kept: decision 5b-D4, `docs/OPENBSD_BUGS.md` 504).
//! - An entry that cannot be put in its tree is freed (the C leaks it, `docs/OPENBSD_BUGS.md` 506).
//! - An entry knows whether only source limiters have named its address, for them to take it out
//!   with their last source (decisions 68 and 69, `docs/OPENBSD_BUGS.md` 830, 839), whatever mark
//!   a request left on it: the C's `pfr_remove_kentry` leaves a marked entry in the table (510).
//! - `pfr_pool_get` ends the search of a block at the last address there is: in the C a table
//!   of `0/0` with smaller entries that cover everything makes it go round for ever, with
//!   `PF_LOCK` held (`docs/OPENBSD_BUGS.md` 512).
//! - `pfr_pool_get` leaves `curweight`, the weight whose turn it is, to `round-robin` in
//!   `pf_lb`, and says when it went past the table's last entry; the C lowers it at every look
//!   at the first entry (decision 69, `docs/OPENBSD_BUGS.md` 771).
//!   `pfrkt_gcdweight` counts an entry without a weight, which is of 1, also when it was there
//!   before the first with one; the C leaves it out, and it gets no connection.
//!
//! ## Redesign
//! - `struct pfr_kentry`, `pfr_kentry_route` and `pfr_kentry_cost`, prefixes of each other cast
//!   by `pfrke_type`, are one [`PfrKentry`] with an `ext` enum. The weight of an entry without a
//!   cost cannot be read (`pfr_fill_feedback` reads past a plain one).
//! - The tree owns a handle of each entry; a leaf is never cast to the entry that embeds it. A
//!   queue ([`PfrQueue`]) is a list whose elements each have a parked reference of the
//!   queue's own, so an entry is on a queue, in a tree, or both, as in the C, and none is freed
//!   while something names it. An element already queued is not queued again: the C's
//!   `SLIST_INSERT_HEAD` of it makes the list a ring whose walk never ends
//!   (`docs/OPENBSD_BUGS.md` 509).
//! - An address from userland is a [`PfrValidAddr`], which only [`pfr_validate_addr`] makes and
//!   the only thing [`pfr_create_kentry`] and [`pfr_lookup_addr`] take: the C's
//!   `panic("unknown pfra_type")` is the type.
//! - `rn_walktree` with an operation code (`struct pfr_walktree`) is a loop per operation over
//!   [`pfr_entries`].
//! - A socket address on the stack or in the entry is a [`PfrKey`], the 28 bytes the radix code
//!   compares.
//! - `pfr_pool_get` answers the block it picked by value ([`PfrPoolGet`]), not by pointers into
//!   an entry and a global mask, and the pool keeps a handle, no count, of the interface it
//!   takes from an entry ([`PfPool::chosen_kif`]).
//! - The interface a route entry names is counted (`PFI_KIF_REF_ROUTE`) only while the entry is
//!   in a table or on its way into one.

use core::cell::Cell;
use core::iter::successors;
use core::ops::Deref;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use hal::cpu::intr::IPL_SOFTNET;
use hal::ds::pinlist::{ListIter, PinAdapter, PinEntry, PinList};
use hal::mem::pool::{
    BoxPool, Homed, PR_LIMITFAIL, PR_NOWAIT, PR_WAITOK, PoolArc, PoolBox, PoolHome, TypedPool,
};
use hal::sync::once::OnceStatic;
use hal::sync::rwlock::{Divisible, ExclGuarded, Rwlocked, Witness};
use hal::sync::sleep::sched_pause;
use sysdefs::base::errno::Errno;
use sysdefs::base::syslog::{LOG_DEBUG, LOG_ERR};
use sysdefs::net::if_::IFNAMSIZ;
#[allow(
    clippy::wildcard_imports,
    reason = "pfvar.h's constants and structures, named as the C names them"
)]
use sysdefs::net::pfvar::*;
use sysdefs::net::socket::{AF_INET, AF_INET6, AF_UNSPEC};
use sysdefs::netinet6::in6::in6_is_addr_linklocal;

use crate::assert::kpanic;
use crate::net::if_::unhandled_af;
use crate::net::if_var::AtomicCell;
use crate::net::pf::pf_if::{pfi_kif_get, pfi_kif_ref, pfi_kif_unref};
use crate::net::pf::pf_ruleset::{
    dpfprintf, pf_find_or_create_ruleset, pf_remove_if_empty_ruleset,
};
use crate::net::pf::pfvar::{
    PF_PART_RUN, PFR_KTABLE_PL, PfAddrHandle, PfPool, PfiDynaddr, PfiKifRef, PfrKtable,
    PfrKtableRef, PfrKtableRun, cstr, made, pf_addr_inc, pf_addrcpy, pf_lock_id, pf_match_addr,
    pf_pool_limit_set, pf_poolmask,
};
use crate::net::pf::pfvar_priv::PfWrite;
use crate::net::radix::RadixTree;
use crate::net::rtable::M_RTABLE;

/// `sizeof(struct sockaddr_in6)`: the length `pfr_initialize` gives `rn_init`.
pub(crate) const PFR_KEYLEN: usize = 28;
/// `offsetof(struct sockaddr_in, sin_addr)`: where an IPv4 tree compares from.
const PFR_OFF4: usize = 4;
/// `offsetof(struct sockaddr_in6, sin6_addr)`: where an IPv6 tree compares from.
const PFR_OFF6: usize = 8;

/// `pfr_ffaddr`: every host bit.
const PFR_FFADDR: PfAddr = PfAddr { addr8: [0xff; 16] };

/// An entry: `PoolArc` of one of [`PFR_KENTRY_PL`].
pub(crate) type PfrKentryRef = PoolArc<PfrKentry>;
/// `struct radix_node_head` of a table: one handle per entry.
pub(crate) type PfrRadix = RadixTree<PfrKentryRef, PFR_KEYLEN>;

/// `pfsockaddr_union`: the address or the mask as the radix code reads it, a `sockaddr_in` or a
/// `sockaddr_in6` with zeros to the longer one's length.
#[derive(Clone, Copy)]
pub struct PfrKey([u8; PFR_KEYLEN]);

impl PfrKey {
    /// `FILLIN_SIN`, `FILLIN_SIN6`: `a` of family `af`; `panic(9)` for another family.
    #[inline]
    pub fn of(af: u8, a: &PfAddr) -> Self {
        let mut k = [0; PFR_KEYLEN];
        k[1] = af;
        match af {
            AF_INET => {
                k[0] = 16;
                k[PFR_OFF4..PFR_OFF4 + 4].copy_from_slice(&a.addr8[..4]);
            }
            AF_INET6 => {
                k[0] = 28;
                k[PFR_OFF6..PFR_OFF6 + 16].copy_from_slice(&a.addr8);
            }
            _ => unhandled_af(i32::from(af)),
        }
        Self(k)
    }

    /// `pfr_prepare_network`: the mask of `net` bits.
    pub fn mask(af: u8, net: u8) -> Self {
        Self::of(af, &pfr_mask(net))
    }

    /// `SUNION2PF`: the address, an IPv4 one in the first word.
    pub fn addr(&self) -> PfAddr {
        let mut a = PfAddr::zeroed();
        if self.0[1] == AF_INET {
            a.addr8[..4].copy_from_slice(&self.0[PFR_OFF4..PFR_OFF4 + 4]);
        } else {
            a.addr8.copy_from_slice(&self.0[PFR_OFF6..PFR_OFF6 + 16]);
        }
        a
    }
}

/// `struct pfr_kcounters`: an entry's counters, from the first packet or state that counts on
/// it.
#[derive(Default)]
pub struct PfrKcounters {
    /// `pfrkc_packets[PFR_DIR_MAX][PFR_OP_ADDR_MAX]`: by `fetch_add` (none).
    pub pfrkc_packets: [[AtomicU64; PFR_OP_ADDR_MAX]; PFR_DIR_MAX],
    /// `pfrkc_bytes[PFR_DIR_MAX][PFR_OP_ADDR_MAX]`: by `fetch_add` (none).
    pub pfrkc_bytes: [[AtomicU64; PFR_OP_ADDR_MAX]; PFR_DIR_MAX],
    /// `states`: the states a least-states pool counts (written under PF).
    pub states: AtomicU64,
    /// Something was counted since the block was made or cleared: the C's non-null pointer.
    used: AtomicBool,
}

impl PfrKcounters {
    /// The block as the C has one: the caller is about to count.
    #[inline]
    fn begin(&self) {
        if !self.used.load(Ordering::Relaxed) {
            self.used.store(true, Ordering::Relaxed);
        }
    }

    /// The C's `pool_put` of the block, which stays: every count back to 0. The caller keeps
    /// the packet path out (the tree's lock).
    fn clear(&self) {
        let arrays = self.pfrkc_packets.iter().chain(&self.pfrkc_bytes);
        for c in arrays.flatten().chain([&self.states]) {
            c.store(0, Ordering::Relaxed);
        }
        self.used.store(false, Ordering::Relaxed);
    }
}

/// What a route or a cost entry has besides its address.
pub struct PfrKentryIf {
    /// `pfrke_rifname`: the name given, up to the C's 15 bytes; empty in an entry made under
    /// `PF_LOCK`, which looks its kif up at once.
    pub pfrke_rifname: [u8; IFNAMSIZ],
    /// `pfrke_rkif`: its interface, counted by `PFI_KIF_REF_ROUTE` (PF).
    pub pfrke_rkif: ExclGuarded<Cell<Option<PfiKifRef>>>,
}

/// `pfrke_type` and what each type adds.
pub enum PfrKentryExt {
    /// `PFRKE_PLAIN`.
    Plain,
    /// `PFRKE_ROUTE`: an interface to route to.
    Route(PfrKentryIf),
    /// `PFRKE_COST`: an interface and the weight of the address in a pool.
    Cost(PfrKentryIf, u16),
}

/// `struct pfr_kentry`: an address or a network of a table.
pub struct PfrKentry {
    home: PoolHome<PfrKentry>,
    /// `pfrke_sa`.
    pub pfrke_sa: PfrKey,
    /// `pfrke_af`.
    pub pfrke_af: u8,
    /// `pfrke_net`: the prefix length.
    pub pfrke_net: u8,
    /// `pfrke_type`, and the members of `pfr_kentry_route` and `pfr_kentry_cost`.
    pub ext: PfrKentryExt,
    /// `pfrke_flags`: `PFRKE_FLAG_*`, written under PF, `NOT` read on the packet path.
    pub pfrke_flags: AtomicCell<u8>,
    /// `pfrke_fb`: the feedback of the request that made it.
    pub pfrke_fb: AtomicCell<u8>,
    /// Only source limiters have named the address: it is in the table for their sources over
    /// the mark and goes with the last of them ([`pfr_remove_limiter_kentry`]). Set when the
    /// entry is made, off for good once a request, a rule set or a rule names it. Not a bit of
    /// `pfrke_flags`, whose writers read it first, under PF: `pf_src_connlimit` has no
    /// `PF_LOCK`.
    pfrke_limiter: AtomicBool,
    /// `pfrke_tzero`.
    pub pfrke_tzero: AtomicCell<i64>,
    /// `pfrke_counters`: installed once, by the first to count.
    pfrke_counters: OnceStatic<PoolBox<PfrKcounters>>,
    /// `pfrke_workq`: a request's work queue (PF).
    pfrke_workq: PinEntry<PfrKentry>,
    /// `pfrke_ioq`: `pfr_add_addrs`' queue of new entries (that queue's own lock).
    pfrke_ioq: PinEntry<PfrKentry>,
}

hal::pool_home!(PfrKentry, home);

impl PfrKentry {
    /// An entry for `sa`, in no table and on no queue.
    fn new(sa: PfrKey, af: u8, net: u8, not: bool, ext: PfrKentryExt) -> Self {
        let ke = Self {
            home: PoolHome::new(),
            pfrke_sa: sa,
            pfrke_af: af,
            pfrke_net: net,
            ext,
            pfrke_flags: AtomicCell::new(),
            pfrke_fb: AtomicCell::new(),
            pfrke_limiter: AtomicBool::new(false),
            pfrke_tzero: AtomicCell::new(),
            pfrke_counters: OnceStatic::new(),
            pfrke_workq: PinEntry::new(),
            pfrke_ioq: PinEntry::new(),
        };
        if not {
            ke.pfrke_flags.set(PFRKE_FLAG_NOT);
        }
        ke
    }

    /// `pfrke_type`.
    pub(crate) fn pfrke_type(&self) -> u8 {
        match self.ext {
            PfrKentryExt::Plain => PFRKE_PLAIN,
            PfrKentryExt::Route(_) => PFRKE_ROUTE,
            PfrKentryExt::Cost(..) => PFRKE_COST,
        }
    }

    /// `KENTRY_NETWORK`: it is a network, not one address.
    #[inline]
    pub(crate) fn is_network(&self) -> bool {
        self.pfrke_net < af_bits(self.pfrke_af)
    }

    /// `PFRKE_FLAG_NOT`: a negated entry (`!10.0.0.1`).
    #[inline]
    pub(crate) fn is_not(&self) -> bool {
        self.pfrke_flags.get() & PFRKE_FLAG_NOT != 0
    }

    /// Somebody who is no source limiter wants the address in the table: it stays when their
    /// sources go.
    pub(super) fn set_named(&self) {
        if self.pfrke_limiter.load(Ordering::Relaxed) {
            self.pfrke_limiter.store(false, Ordering::Relaxed);
        }
    }

    /// `PFRKE_FLAG_MARK`.
    pub(super) fn is_marked(&self) -> bool {
        self.pfrke_flags.get() & PFRKE_FLAG_MARK != 0
    }

    /// Sets `PFRKE_FLAG_MARK`, or clears it (PF).
    pub(super) fn set_mark(&self, on: bool) {
        let f = self.pfrke_flags.get();
        self.pfrke_flags.set(if on {
            f | PFRKE_FLAG_MARK
        } else {
            f & !PFRKE_FLAG_MARK
        });
    }

    /// The interface members of a route or cost entry.
    pub(super) fn route(&self) -> Option<&PfrKentryIf> {
        match &self.ext {
            PfrKentryExt::Plain => None,
            PfrKentryExt::Route(r) | PfrKentryExt::Cost(r, _) => Some(r),
        }
    }

    /// `weight`, of a cost entry.
    pub(super) fn weight(&self) -> Option<u16> {
        match self.ext {
            PfrKentryExt::Cost(_, w) => Some(w),
            _ => None,
        }
    }

    /// `pfrke_counters`, when something was counted since it was last cleared.
    pub fn counters(&self) -> Option<&PfrKcounters> {
        let c = self.pfrke_counters.get()?;
        c.used.load(Ordering::Relaxed).then_some(&**c)
    }
}

hal::pin_adapter!(
    /// `pfrke_workq`: a request's work queue (`struct pfr_kentryworkq`, PF).
    pub PfrKentryWorkq: PfrKentry, pfrke_workq
);

hal::pin_adapter!(
    /// `pfrke_ioq`: the entries `pfr_add_addrs` made before it took the locks.
    pub PfrKentryIoq: PfrKentry, pfrke_ioq
);

/// `SLIST_HEAD(pfr_kentryworkq, pfr_kentry)` and `SLIST_HEAD(pfr_ktableworkq, pfr_ktable)`: a
/// request's queue of entries or tables, last in first out. Every element has a reference
/// parked for the queue, taken back by [`PfrQueue::pop`]; a queue is popped empty on every
/// path (dropping one with elements is `panic(9)`). Its lock is the first witness's: `PF_LOCK`
/// for what other CPUs can reach, a lock of the request's own for a queue built before it.
pub(crate) struct PfrQueue<A: PinAdapter>(PinList<A>)
where
    A::Elem: Homed;

impl<A: PinAdapter> PfrQueue<A>
where
    A::Elem: Homed,
{
    /// `SLIST_INIT`.
    pub const fn new() -> Self {
        Self(PinList::new())
    }

    /// `SLIST_INSERT_HEAD`: `false`, nothing changed, when `e` is queued through this entry
    /// already.
    pub fn push<W: Divisible + ?Sized>(&self, w: &mut W, e: &PoolArc<A::Elem>) -> bool {
        if A::entry(e).is_linked() {
            return false;
        }
        PoolArc::park(e);
        self.0.insert_head(w, e.as_pin());
        true
    }

    /// `SLIST_FIRST` and `SLIST_REMOVE_HEAD`: the first element with the queue's reference.
    pub fn pop<W: Divisible + ?Sized>(&self, w: &mut W) -> Option<PoolArc<A::Elem>> {
        // Every element was pushed, with a reference parked.
        let e = PoolArc::adopt(self.0.first(&*w)?)?;
        self.0.remove(w, &e);
        Some(e)
    }

    /// `SLIST_FOREACH`.
    pub fn iter<'a, W: Witness + ?Sized>(&'a self, w: &'a W) -> ListIter<'a, A> {
        self.0.iter(w)
    }

    /// The elements off the queue, their references given back.
    pub fn clear<W: Divisible + ?Sized>(&self, w: &mut W) {
        while let Some(e) = self.pop(w) {
            drop(e);
        }
    }
}

impl<A: PinAdapter> Default for PfrQueue<A>
where
    A::Elem: Homed,
{
    fn default() -> Self {
        Self::new()
    }
}

/// A request's entries (`struct pfr_kentryworkq`).
pub(crate) type PfrKentryq = PfrQueue<PfrKentryWorkq>;

/// `struct pfr_addr` as [`pfr_validate_addr`] accepted it.
#[derive(Clone, Copy)]
pub(crate) struct PfrValidAddr(PfrAddr);

impl PfrValidAddr {
    /// The address with `pfra_fback` set to `fb`, for the way out.
    pub(crate) fn with_fback(&self, fb: u8) -> PfrAddr {
        PfrAddr {
            pfra_fback: fb,
            ..self.0
        }
    }

    /// `ADDR_NETWORK`: it names a network, not one address.
    pub(crate) fn is_network(&self) -> bool {
        self.0.pfra_net < af_bits(self.0.pfra_af)
    }

    /// "Set weight allowing implicit weights": the weight of an entry made from this, 1 when
    /// none was given, in the request's copy too, which the feedback shows.
    fn implicit_weight(&mut self) -> u16 {
        if self.0.pfra_weight == 0 {
            self.0.pfra_weight = 1;
        }
        self.0.pfra_weight
    }
}

impl Deref for PfrValidAddr {
    type Target = PfrAddr;

    fn deref(&self) -> &PfrAddr {
        &self.0
    }
}

/// What [`pfr_pool_get`] answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PfrPoolGet {
    /// 0: the pool's `counter` is the address to use, inside this block, as `*raddr` and
    /// `*rmask` give it.
    Found {
        /// The entry's address.
        addr: PfAddr,
        /// Its mask.
        mask: PfAddr,
        /// The entry's weight: 1 when it has none.
        weight: u16,
        /// The turn went past the table's last entry to come to this one.
        again: bool,
    },
    /// 1: no address left.
    Exhausted,
    /// -1: the pool is over no table, or over one that is not active.
    NoTable,
}

/// `pfr_kentry_pl[PFRKE_MAX]`: one pool per type.
pub(crate) static PFR_KENTRY_PL: [TypedPool<PfrKentry>; PFRKE_MAX as usize] =
    [const { TypedPool::new() }; PFRKE_MAX as usize];
/// `pfr_kcounters_pl`.
static PFR_KCOUNTERS_PL: BoxPool<PfrKcounters> = BoxPool::new();

/// `AF_BITS`.
#[inline]
fn af_bits(af: u8) -> u8 {
    if af == AF_INET { 32 } else { 128 }
}

/// The address whose first `net` bits are ones.
fn pfr_mask(net: u8) -> PfAddr {
    let mut left = u32::from(net);
    let mut m = PfAddr::zeroed();
    for b in &mut m.addr8 {
        *b = !(0xffu8.checked_shr(left).unwrap_or(0));
        left = left.saturating_sub(8);
    }
    m
}

/// An empty tree for a table's addresses of `af`.
pub(super) fn pfr_radix(af: u8) -> PfrRadix {
    let off = if af == AF_INET { PFR_OFF4 } else { PFR_OFF6 };
    PfrRadix::new(off, M_RTABLE)
}

/// `pfrkt_ip4` or `pfrkt_ip6`, by the family; `panic(9)` for another one.
#[inline]
pub(super) fn pfr_tree(kt: &PfrKtable, af: u8) -> &Rwlocked<PfrRadix> {
    match af {
        AF_INET => &kt.pfrkt_ip4,
        AF_INET6 => &kt.pfrkt_ip6,
        _ => unhandled_af(i32::from(af)),
    }
}

/// `rn_walktree`: the entries of a tree in its order, one `rn_walktree` step each. The next
/// entry is found before the current one is lent.
pub(super) fn pfr_entries(t: &PfrRadix) -> impl Iterator<Item = &PfrKentryRef> {
    successors(t.first(), |l| t.next(*l)).filter_map(|l| t.get(l))
}

/// `YIELD(ok)`.
#[inline]
pub(super) fn pfr_yield(ok: bool) {
    if ok {
        sched_pause();
    }
}

/// `pfr_gcd`.
fn pfr_gcd(mut m: u16, mut n: u16) -> u16 {
    while m > 0 {
        (m, n) = (n % m, m);
    }
    n
}

/// `pfr_initialize`: the tables', the entries' and the counters' pools. A second call leaves
/// them as they are.
pub(crate) fn pfr_initialize() -> Result<(), Errno> {
    made(PFR_KTABLE_PL.init_recorded(IPL_SOFTNET, 0, "pfrktable"))?;
    let names = ["pfrke_plain", "pfrke_route", "pfrke_cost"];
    for (pl, name) in PFR_KENTRY_PL.iter().zip(names) {
        made(pl.init_recorded(IPL_SOFTNET, 0, name))?;
    }
    made(PFR_KCOUNTERS_PL.init(IPL_SOFTNET, 0, "pfrkcounters"))?;
    pf_pool_limit_set(PF_LIMIT_TABLES, &PFR_KTABLE_PL);
    pf_pool_limit_set(
        PF_LIMIT_TABLE_ENTRIES,
        &PFR_KENTRY_PL[usize::from(PFRKE_PLAIN)],
    );
    Ok(())
}

/// `pfr_validate_addr`: `ad` when its family is known, its prefix length fits it, no bit past
/// the prefix is set, and its negation, feedback and type are what a request may give.
pub(crate) fn pfr_validate_addr(ad: PfrAddr) -> Option<PfrValidAddr> {
    if !matches!(ad.pfra_af, AF_INET | AF_INET6) || ad.pfra_net > af_bits(ad.pfra_af) {
        return None;
    }
    // Past an IPv4 address's 32 bits the union's other bytes must be zero too.
    let m = pfr_mask(ad.pfra_net);
    let clean = ad
        .pfra_u
        .addr8
        .iter()
        .zip(&m.addr8)
        .all(|(a, m)| a & !m == 0);
    let sane = ad.pfra_not <= 1 && ad.pfra_fback == PFR_FB_NONE && ad.pfra_type < PFRKE_MAX;
    (clean && sane).then_some(PfrValidAddr(ad))
}

/// `pfr_enqueue_addrs`: every entry of `kt`, or only those without the mark, on `workq`; how
/// many.
pub(super) fn pfr_enqueue_addrs(
    w: &mut PfWrite,
    kt: &PfrKtable,
    workq: &PfrKentryq,
    unmarked_only: bool,
) -> i32 {
    let mut n = 0;
    for tree in [&kt.pfrkt_ip4, &kt.pfrkt_ip6] {
        for ke in pfr_entries(&tree.read()) {
            if !(unmarked_only && ke.is_marked()) && workq.push(&mut **w, ke) {
                n += 1;
            }
        }
    }
    n
}

/// `pfr_mark_addrs`: the mark off every entry of `kt` (PF).
pub(super) fn pfr_mark_addrs(_w: &PfWrite, kt: &PfrKtable) {
    for tree in [&kt.pfrkt_ip4, &kt.pfrkt_ip6] {
        for ke in pfr_entries(&tree.read()) {
            ke.set_mark(false);
        }
    }
}

/// The entry of `sa`, a network looked up as itself (`rn_lookup`) and an address by its best
/// match (`rn_match`); with `exact`, no network for an address.
fn pfr_find<'t>(
    t: &'t PfrRadix,
    sa: &PfrKey,
    af: u8,
    net: u8,
    exact: bool,
) -> Option<&'t PfrKentryRef> {
    if net < af_bits(af) {
        t.lookup(&sa.0, Some(&PfrKey::mask(af, net).0))
    } else {
        t.matches(&sa.0).filter(|ke| !(exact && ke.is_network()))
    }
}

/// `pfr_lookup_addr`: the entry of `ad` in `kt`.
pub(super) fn pfr_lookup_addr(
    kt: &PfrKtable,
    ad: &PfrValidAddr,
    exact: bool,
) -> Option<PfrKentryRef> {
    let sa = PfrKey::of(ad.pfra_af, &ad.pfra_u);
    let t = pfr_tree(kt, ad.pfra_af).read();
    pfr_find(&t, &sa, ad.pfra_af, ad.pfra_net, exact).cloned()
}

/// `pfr_lookup_kentry`: the entry of `key`'s address in `kt`.
pub(super) fn pfr_lookup_kentry(
    kt: &PfrKtable,
    key: &PfrKentry,
    exact: bool,
) -> Option<PfrKentryRef> {
    let t = pfr_tree(kt, key.pfrke_af).read();
    pfr_find(&t, &key.pfrke_sa, key.pfrke_af, key.pfrke_net, exact).cloned()
}

/// The entry `ad` describes, in no table, its route's name `rifname`; `None` when its pool has
/// no item, and `ad` is as it was.
fn pfr_make_kentry(
    ad: &mut PfrValidAddr,
    rifname: [u8; IFNAMSIZ],
    flags: i32,
) -> Option<PfrKentryRef> {
    let pl = &PFR_KENTRY_PL[usize::from(ad.pfra_type)];
    pl.get_homed(flags, || {
        let weight = ad.implicit_weight();
        let route = || PfrKentryIf {
            pfrke_rifname: rifname,
            pfrke_rkif: ExclGuarded::keyed(pf_lock_id(), PF_PART_RUN, Cell::new(None)),
        };
        let ext = match ad.pfra_type {
            PFRKE_COST => PfrKentryExt::Cost(route(), weight),
            PFRKE_ROUTE => PfrKentryExt::Route(route()),
            _ => PfrKentryExt::Plain,
        };
        let sa = PfrKey::of(ad.pfra_af, &ad.pfra_u);
        PfrKentry::new(sa, ad.pfra_af, ad.pfra_net, ad.pfra_not != 0, ext)
    })
}

/// `pfr_create_kentry`: the entry `ad` describes, made without sleeping, with a count on the
/// interface it names.
pub(super) fn pfr_create_kentry(w: &mut PfWrite, ad: &mut PfrValidAddr) -> Option<PfrKentryRef> {
    let ke = pfr_make_kentry(ad, [0; IFNAMSIZ], PR_NOWAIT)?;
    pfr_kentry_set_kif(w, &ke, &ad.pfra_ifname);
    Some(ke)
}

/// `pfr_create_kentry_unlocked`: the entry `ad` describes, before any lock is taken (waiting
/// for memory when `flags` has `PFR_FLAG_USERIOCTL`): the interface stays a name until
/// [`pfr_kentry_kif_ref`]. The name is what is before its NUL, 15 bytes at most: userland may
/// give one without a NUL.
pub(super) fn pfr_create_kentry_unlocked(
    ad: &mut PfrValidAddr,
    flags: i32,
) -> Option<PfrKentryRef> {
    let mut rifname = [0; IFNAMSIZ];
    for (d, &s) in rifname[..IFNAMSIZ - 1]
        .iter_mut()
        .zip(cstr(&ad.pfra_ifname))
    {
        *d = s;
    }
    pfr_make_kentry(ad, rifname, pfr_wait(flags))
}

/// `(flags & PFR_FLAG_USERIOCTL ? PR_WAITOK : PR_NOWAIT)`.
pub(super) fn pfr_wait(flags: i32) -> i32 {
    if flags & PFR_FLAG_USERIOCTL != 0 {
        PR_WAITOK
    } else {
        PR_NOWAIT
    }
}

/// The interface `name` (none when it is empty) for a route or cost entry, with a count of
/// its own. As in the C, an interface there is no memory for is left out silently.
fn pfr_kentry_set_kif(w: &mut PfWrite, ke: &PfrKentry, name: &[u8; IFNAMSIZ]) {
    let Some(r) = ke.route() else { return };
    if name[0] == 0 {
        return;
    }
    if let Some(kif) = pfi_kif_get(w, name) {
        pfi_kif_ref(w, &kif, PFI_KIF_REF_ROUTE);
        r.pfrke_rkif.get(&**w).set(Some(kif));
    }
}

/// `pfr_kentry_kif_ref`: the interface an entry made unlocked names, now that `PF_LOCK` is held.
pub(super) fn pfr_kentry_kif_ref(w: &mut PfWrite, ke: &PfrKentry) {
    if let Some(r) = ke.route() {
        pfr_kentry_set_kif(w, ke, &r.pfrke_rifname);
    }
}

/// `pfr_destroy_kentries`.
pub(super) fn pfr_destroy_kentries(w: &mut PfWrite, workq: &PfrKentryq) {
    while let Some(ke) = workq.pop(&mut **w) {
        sched_pause();
        pfr_destroy_kentry(w, ke);
    }
}

/// `pfr_destroy_kentry`: the count on its interface given back; the entry goes with its last
/// handle.
pub(super) fn pfr_destroy_kentry(w: &mut PfWrite, ke: PfrKentryRef) {
    if let Some(r) = ke.route()
        && let Some(kif) = r.pfrke_rkif.get(&**w).take()
    {
        pfi_kif_unref(w, &kif, PFI_KIF_REF_ROUTE);
    }
    drop(ke);
}

/// `pfr_insert_kentries`: the queue's entries into `kt`. When one cannot be put in the tree the
/// rest stays out, and they are freed.
pub(super) fn pfr_insert_kentries(w: &mut PfWrite, kt: &PfrKtable, workq: &PfrKentryq, tzero: i64) {
    let mut n = 0;
    let mut failed = false;
    while let Some(ke) = workq.pop(&mut **w) {
        if failed {
            pfr_destroy_kentry(w, ke);
            continue;
        }
        ke.pfrke_tzero.set(tzero);
        if !pfr_route_kentry(kt, &ke) {
            dpfprintf(
                LOG_ERR,
                format_args!("pfr_insert_kentries: cannot route entry (code=-1)."),
            );
            failed = true;
            pfr_destroy_kentry(w, ke);
            continue;
        }
        n += 1;
        if ke.weight().is_some() {
            kt.pfrkt_refcntcost.fetch_add(1, Ordering::Relaxed);
        }
        pfr_ktable_winfo_update(kt, &ke);
        sched_pause();
    }
    kt.pfrkt_cnt.fetch_add(n, Ordering::Relaxed);
}

/// `pfr_remove_kentries`: the queue's entries out of `kt` and destroyed, then the greatest and
/// common weights of what is left.
pub(super) fn pfr_remove_kentries(w: &mut PfWrite, kt: &PfrKtable, workq: &PfrKentryq) {
    let mut n = 0;
    for ke in workq.iter(&**w) {
        pfr_unroute_kentry(kt, ke);
        n += 1;
        sched_pause();
        if ke.weight().is_some() {
            // Never below 0: an entry of a cost was counted when it went in.
            kt.pfrkt_refcntcost.fetch_sub(1, Ordering::Relaxed);
        }
    }
    kt.pfrkt_cnt.fetch_sub(n, Ordering::Relaxed);
    pfr_destroy_kentries(w, workq);

    if kt.pfrkt_refcntcost.load(Ordering::Relaxed) > 0 {
        kt.pfrkt_gcdweight.set(0);
        kt.pfrkt_maxweight.set(1);
        for tree in [&kt.pfrkt_ip4, &kt.pfrkt_ip6] {
            for ke in pfr_entries(&tree.read()) {
                pfr_ktable_winfo_update(kt, ke);
            }
        }
    }
}

/// `pfr_clean_node_mask`: the queue's entries out of `kt`, a table of the request's own; they
/// stay on the queue.
pub(super) fn pfr_clean_node_mask(w: &PfWrite, kt: &PfrKtable, workq: &PfrKentryq) {
    for ke in workq.iter(&**w) {
        pfr_unroute_kentry(kt, ke);
    }
}

/// `pfr_clstats_kentries`: the counters of the queue's entries, all of `kt`, back to nothing
/// from `tzero` on, with `negchange` their negation turned; the queue is emptied.
pub(super) fn pfr_clstats_kentries(
    w: &mut PfWrite,
    kt: &PfrKtable,
    workq: &PfrKentryq,
    tzero: i64,
    negchange: bool,
) {
    while let Some(ke) = workq.pop(&mut **w) {
        if negchange {
            ke.pfrke_flags.set(ke.pfrke_flags.get() ^ PFRKE_FLAG_NOT);
        }
        if let Some(c) = ke.pfrke_counters.get() {
            // The packet path counts under the tree's lock, shared.
            let _t = pfr_tree(kt, ke.pfrke_af).write();
            c.clear();
        }
        ke.pfrke_tzero.set(tzero);
    }
}

/// `pfr_route_kentry`: `ke` into its tree of `kt`; `false` when the tree has its address or no
/// memory (the C's -1).
pub(super) fn pfr_route_kentry(kt: &PfrKtable, ke: &PfrKentryRef) -> bool {
    pfr_route_in(&mut pfr_tree(kt, ke.pfrke_af).write(), ke)
}

/// [`pfr_route_kentry`] in the tree itself.
fn pfr_route_in(t: &mut PfrRadix, ke: &PfrKentryRef) -> bool {
    let mask = ke
        .is_network()
        .then(|| PfrKey::mask(ke.pfrke_af, ke.pfrke_net));
    t.add(&ke.pfrke_sa.0, mask.as_ref().map(|m| &m.0[..]), ke.clone())
        .is_ok()
}

/// `pfr_unroute_kentry`: `ke` out of its tree of `kt`; `false` when it was not there.
pub(super) fn pfr_unroute_kentry(kt: &PfrKtable, ke: &PfrKentry) -> bool {
    let mask = ke
        .is_network()
        .then(|| PfrKey::mask(ke.pfrke_af, ke.pfrke_net));
    let gone = pfr_tree(kt, ke.pfrke_af)
        .write()
        .delete(&ke.pfrke_sa.0, mask.as_ref().map(|m| &m.0[..]));
    if gone.is_none() {
        dpfprintf(
            LOG_ERR,
            format_args!("pfr_unroute_kentry: delete failed.\n"),
        );
    }
    gone.is_some()
}

/// `pfr_copyout_addr`: the entry as userland sees it; all zero for none.
pub(super) fn pfr_copyout_addr(w: &PfWrite, ke: Option<&PfrKentry>) -> PfrAddr {
    let mut ad = PfrAddr::default();
    let Some(ke) = ke else { return ad };
    ad.pfra_af = ke.pfrke_af;
    ad.pfra_net = ke.pfrke_net;
    ad.pfra_type = ke.pfrke_type();
    ad.pfra_not = u8::from(ke.is_not());
    ad.pfra_u = ke.pfrke_sa.addr();
    if let Some(c) = ke.counters() {
        // The C's assignment of a 64-bit count to the member's 32 bits.
        ad.pfra_states = c.states.load(Ordering::Relaxed) as u32;
    }
    if let Some(weight) = ke.weight() {
        ad.pfra_weight = weight;
    }
    if let Some(kif) = pfr_kentry_kif(w, ke) {
        // A kif's name is NUL-terminated in its 16 bytes.
        ad.pfra_ifname = kif.pfik_name;
    }
    ad
}

/// The interface of a route or cost entry, with a handle of the caller's.
pub(super) fn pfr_kentry_kif(w: &PfWrite, ke: &PfrKentry) -> Option<PfiKifRef> {
    cell_get(ke.route()?.pfrke_rkif.get(&**w))
}

/// A copy of the handle a cell holds.
pub(super) fn cell_get<T: Clone>(c: &Cell<Option<T>>) -> Option<T> {
    let v = c.take();
    c.set(v.clone());
    v
}

/// `pfr_create_ktable` without a ruleset: an empty table from `tbl`, no live flag but those
/// `tbl` gives, on no tree. `None` when there is no memory or the tables' limit is reached.
/// `aux_root` is the root `pfr_add_tables` makes beside it.
pub(super) fn pfr_create_ktable(
    tbl: &PfrTable,
    tzero: i64,
    aux_root: Option<PfrKtableRef>,
    wait: i32,
) -> Option<PfrKtableRef> {
    let mut heads = true;
    let kt = PFR_KTABLE_PL.get_homed(wait | PR_LIMITFAIL, || {
        let (mut ip4, mut ip6) = (pfr_radix(AF_INET), pfr_radix(AF_INET6));
        heads = ip4.inithead() && ip6.inithead();
        let run = PfrKtableRun {
            pfrkt_tzero: Cell::new(tzero),
            aux_root: Cell::new(aux_root),
            ..PfrKtableRun::default()
        };
        PfrKtable::with_trees(tbl, ip4, ip6, run)
    })?;
    kt.pfrkt_flags.set(tbl.pfrt_flags);
    heads.then_some(kt)
}

/// `pfr_create_ktable` with `attachruleset`: the table counts on its anchor's ruleset, made
/// when there is none.
pub(super) fn pfr_create_ktable_attached(
    w: &mut PfWrite,
    tbl: &PfrTable,
    tzero: i64,
    wait: i32,
) -> Option<PfrKtableRef> {
    let kt = pfr_create_ktable(tbl, tzero, None, wait)?;
    pfr_ktable_attach_ruleset(w, &kt).then_some(kt)
}

/// `kt->pfrkt_rs = rs; rs->tables++`, `rs` its anchor's ruleset: `false` when it cannot be made.
pub(super) fn pfr_ktable_attach_ruleset(w: &mut PfWrite, kt: &PfrKtable) -> bool {
    let Some(rs) = pf_find_or_create_ruleset(w, kt.anchor()) else {
        return false;
    };
    let tables = &rs.ruleset.rules.get(&**w).tables;
    tables.set(tables.get() + 1);
    kt.run.get(&**w).pfrkt_rs.set(Some(rs));
    true
}

/// `pfr_destroy_ktable`: `kt`, off every tree, gives back its shadow and its ruleset, with
/// `flushaddr` its entries too, and answers no packet from now on: a rule may still hold it.
/// Its memory goes with the last handle.
pub(super) fn pfr_destroy_ktable(w: &mut PfWrite, kt: &PfrKtable, flushaddr: bool) {
    kt.pfrkt_flags.set(0);
    if flushaddr {
        let addrq = PfrKentryq::new();
        pfr_enqueue_addrs(w, kt, &addrq, false);
        pfr_clean_node_mask(w, kt, &addrq);
        pfr_destroy_kentries(w, &addrq);
        kt.pfrkt_cnt.store(0, Ordering::Relaxed);
    }
    // One level: a shadow has no shadow.
    if let Some(shadow) = kt.run.get(&**w).pfrkt_shadow.take() {
        pfr_destroy_ktable(w, &shadow, flushaddr);
    }
    if let Some(rs) = kt.run.get(&**w).pfrkt_rs.take() {
        let tables = &rs.ruleset.rules.get(&**w).tables;
        tables.set(tables.get() - 1);
        pf_remove_if_empty_ruleset(w, rs);
    }
}

/// `pfr_ktable_winfo_update`: the greatest and the common weight of a table with entries of a
/// cost, `ke` counted in. Also before the first of a cost is there: the C forgets the weight of
/// those, 1 (`docs/OPENBSD_BUGS.md` 771).
pub(super) fn pfr_ktable_winfo_update(kt: &PfrKtable, ke: &PfrKentry) {
    let weight = ke.weight().unwrap_or(1);
    let gcd = match kt.pfrkt_gcdweight.get() {
        0 => weight,
        g => g,
    };
    kt.pfrkt_gcdweight.set(pfr_gcd(weight, gcd));
    if kt.pfrkt_maxweight.get() < weight {
        kt.pfrkt_maxweight.set(weight);
    }
}

/// `pfr_insert_kentry`: the address `a` of `af` with a prefix of `net` bits into `kt`, unless
/// it is there. It needs no `PF_LOCK` for itself, the tree's own lock guards what it writes;
/// both callers hold it (`pf_src_connlimit`, `pf_source_used`). Its entry is a plain one, which
/// names no interface: they ask for nothing else. `EINVAL` without memory for the entry and the
/// C's -1 (`ERESTART`'s number) when the tree has none.
pub(crate) fn pfr_insert_kentry(
    kt: &PfrKtable,
    af: u8,
    a: &PfAddr,
    net: u8,
    tzero: i64,
) -> Result<(), Errno> {
    insert_kentry(kt, af, a, net, tzero, false)
}

/// [`pfr_insert_kentry`] for a source limiter: an entry it makes is the limiters' alone, for
/// [`pfr_remove_limiter_kentry`] to take out; one that is there stays whose it was.
pub(crate) fn pfr_insert_limiter_kentry(
    kt: &PfrKtable,
    af: u8,
    a: &PfAddr,
    net: u8,
    tzero: i64,
) -> Result<(), Errno> {
    insert_kentry(kt, af, a, net, tzero, true)
}

fn insert_kentry(
    kt: &PfrKtable,
    af: u8,
    a: &PfAddr,
    net: u8,
    tzero: i64,
    limiter: bool,
) -> Result<(), Errno> {
    let sa = PfrKey::of(af, a);
    let mut t = pfr_tree(kt, af).write();
    if let Some(ke) = pfr_find(&t, &sa, af, net, true) {
        if !limiter {
            ke.set_named();
        }
        return Ok(());
    }
    let ke = PFR_KENTRY_PL[usize::from(PFRKE_PLAIN)]
        .get_homed(PR_NOWAIT, || {
            PfrKentry::new(sa, af, net, false, PfrKentryExt::Plain)
        })
        .ok_or(Errno::EINVAL)?;
    ke.pfrke_tzero.set(tzero);
    ke.pfrke_limiter.store(limiter, Ordering::Relaxed);
    if !pfr_route_in(&mut t, &ke) {
        return Err(Errno::ERESTART);
    }
    kt.pfrkt_cnt.fetch_add(1, Ordering::Relaxed);
    pfr_ktable_winfo_update(kt, &ke);
    Ok(())
}

/// `pfr_remove_kentry`, for its one caller, the source limiters: the address `a` of `af` with a
/// prefix of `net` bits out of `kt`, when only they have named it (decision 69,
/// `docs/OPENBSD_BUGS.md` 830, 839). The mark that a request left on it does not keep it, as it
/// does in the C (510).
pub(crate) fn pfr_remove_limiter_kentry(
    w: &mut PfWrite,
    kt: &PfrKtable,
    af: u8,
    a: &PfAddr,
    net: u8,
) {
    let sa = PfrKey::of(af, a);
    let ke = pfr_find(&pfr_tree(kt, af).read(), &sa, af, net, true).cloned();
    if let Some(ke) = ke.filter(|ke| ke.pfrke_limiter.load(Ordering::Relaxed)) {
        remove_one(w, kt, &ke);
    }
}

/// `ke`, an entry of `kt` on no queue, out of it.
fn remove_one(w: &mut PfWrite, kt: &PfrKtable, ke: &PfrKentryRef) {
    ke.set_mark(true);
    let workq = PfrKentryq::new();
    workq.push(&mut **w, ke);
    pfr_remove_kentries(w, kt, &workq);
}

/// `pfr_match_addr`: whether the table holds `a`, by its most specific entry; counted.
pub fn pfr_match_addr(kt: &PfrKtable, a: &PfAddr, af: u8) -> bool {
    let hit = pfr_ktable_select_active(kt).is_some_and(|kt| {
        let t = pfr_tree(kt, af).read();
        pfr_match(&t, a, af, false).is_some_and(|ke| !ke.is_not())
    });
    let n = if hit {
        &kt.pfrkt_match
    } else {
        &kt.pfrkt_nomatch
    };
    n.set(n.get().wrapping_add(1));
    hit
}

/// The most specific entry `a` falls under, with `exact` only when it is no network.
#[inline]
fn pfr_match<'t>(t: &'t PfrRadix, a: &PfAddr, af: u8, exact: bool) -> Option<&'t PfrKentryRef> {
    t.matches(&PfrKey::of(af, a).0)
        .filter(|ke| !(exact && ke.is_network()))
}

/// `pfr_kentry_byaddr`: whether the table has an entry for `a`, negated ones too; with `exact`,
/// one that is no network.
pub(crate) fn pfr_kentry_byaddr(kt: &PfrKtable, a: &PfAddr, af: u8, exact: bool) -> bool {
    pfr_ktable_select_active(kt)
        .is_some_and(|kt| pfr_match(&pfr_tree(kt, af).read(), a, af, exact).is_some())
}

/// The block of `ke`, installed when it has none; `None` without memory. When two CPUs install
/// one at once the loser's goes back to its pool, and it counts on the winner's, which is there
/// two stores later.
#[inline]
fn pfr_kcounters_get(ke: &PfrKentry) -> Option<&PfrKcounters> {
    if ke.pfrke_counters.get().is_none() {
        drop(
            ke.pfrke_counters
                .set(PFR_KCOUNTERS_PL.get(PR_NOWAIT, PfrKcounters::default)?),
        );
    }
    loop {
        if let Some(c) = ke.pfrke_counters.get() {
            c.begin();
            return Some(c);
        }
        core::hint::spin_loop();
    }
}

/// `pfr_update_stats`: a packet of `len` bytes counted on the table and, when it keeps counters,
/// on the entry its address falls under. `addrs` are the addresses, each with its family, that the
/// rule may have asked the table for: the first that the table answers as the rule asked counts,
/// the others are not looked up; when it answers so for none, the packet is one of `XPass`.
/// `out` and `len` are the C's `pd->dir` and `pd->tot_len`; `notrule` says the rule names the
/// table negated. It runs after `PF_UNLOCK`, on every softnet at once.
pub fn pfr_update_stats(
    kt: &PfrKtable,
    addrs: &[(&PfAddr, u8)],
    out: bool,
    len: u64,
    op: u8,
    notrule: bool,
) {
    let Some(kt) = pfr_ktable_select_active(kt) else {
        return;
    };
    let dir = if out { PFR_DIR_OUT } else { PFR_DIR_IN };
    let op = match op {
        PF_PASS => PFR_OP_PASS,
        PF_MATCH => PFR_OP_MATCH,
        PF_DROP => PFR_OP_BLOCK,
        _ => kpanic(format_args!("unhandled op")),
    };
    let on_table = |op: usize| {
        kt.pfrkt_packets[dir][op].fetch_add(1, Ordering::Relaxed);
        kt.pfrkt_bytes[dir][op].fetch_add(len, Ordering::Relaxed);
    };
    for &(a, af) in addrs {
        let t = pfr_tree(kt, af).read();
        let ke = pfr_match(&t, a, af, false);
        if ke.is_none_or(|ke| ke.is_not()) != notrule {
            continue;
        }
        on_table(op);
        if kt.pfrkt_flags.get() & PFR_TFLAG_COUNTERS != 0
            && let Some(c) = ke.and_then(|ke| pfr_kcounters_get(ke))
        {
            c.pfrkc_packets[dir][op].fetch_add(1, Ordering::Relaxed);
            c.pfrkc_bytes[dir][op].fetch_add(len, Ordering::Relaxed);
        }
        return;
    }
    if op != PFR_OP_PASS {
        dpfprintf(
            LOG_DEBUG,
            format_args!("pfr_update_stats: assertion failed."),
        );
    }
    on_table(PFR_OP_XPASS);
}

/// `pfr_states_increase`: one state more on the entry that is `a`, for a least-states pool; the
/// count then, `None` (the C's -1) when there is no such entry or no memory.
pub(crate) fn pfr_states_increase(_w: &PfWrite, kt: &PfrKtable, a: &PfAddr, af: u8) -> Option<u64> {
    let kt = pfr_ktable_select_active(kt)?;
    let t = pfr_tree(kt, af).read();
    let c = pfr_kcounters_get(pfr_match(&t, a, af, true)?)?;
    Some(c.states.fetch_add(1, Ordering::Relaxed) + 1)
}

/// `pfr_states_decrease`: one state less, never below none; as [`pfr_states_increase`].
pub(crate) fn pfr_states_decrease(_w: &PfWrite, kt: &PfrKtable, a: &PfAddr, af: u8) -> Option<u64> {
    let kt = pfr_ktable_select_active(kt)?;
    let t = pfr_tree(kt, af).read();
    let c = pfr_kcounters_get(pfr_match(&t, a, af, true)?)?;
    let n = c.states.load(Ordering::Relaxed);
    if n == 0 {
        dpfprintf(
            LOG_DEBUG,
            format_args!("pfr_states_decrease: states-- when states <= 0"),
        );
        return Some(0);
    }
    // `PF_LOCK` is held: no other writer.
    c.states.store(n - 1, Ordering::Relaxed);
    Some(n - 1)
}

/// `pfr_ktable_select_active`: `kt` when it is active, else its root when that is.
#[inline]
pub(crate) fn pfr_ktable_select_active(kt: &PfrKtable) -> Option<&PfrKtable> {
    let active = |kt: &PfrKtable| kt.pfrkt_flags.get() & PFR_TFLAG_ACTIVE != 0;
    if active(kt) {
        return Some(kt);
    }
    let root: &PfrKtable = kt.pfrkt_root.get()?;
    active(root).then_some(root)
}

/// `pfr_islinklocal`.
fn pfr_islinklocal(af: u8, a: &PfAddr) -> bool {
    af == AF_INET6 && in6_is_addr_linklocal(&a.v6())
}

/// `PF_AZERO`.
#[inline]
pub(super) fn pf_azero(a: &PfAddr, af: u8) -> bool {
    match af {
        AF_INET => a.addr32(0) == 0,
        AF_INET6 => a.addr8 == [0; 16],
        _ => false,
    }
}

/// `pfr_pool_get`: the next address of the table or the interface `rpool` is over, round robin:
/// from `tblidx`, the entry whose turn it is, and `counter`, the address in it, both moved on.
/// The entry's weight, interface and states go to the pool too, but not `curweight`, which is
/// `round-robin`'s alone and its own to move (`pf_lb`). The tree's lock is held throughout,
/// shared, once; a step to an entry walks the tree to it, as the C's.
pub(crate) fn pfr_pool_get(w: &PfWrite, rpool: &PfPool, af: u8) -> PfrPoolGet {
    let (kt, dynif) = match &rpool.addr {
        PfAddrHandle::Tbl(kt) => (kt, false),
        PfAddrHandle::Dyn(d) => (&d.pfid_kt, true),
        PfAddrHandle::None => return PfrPoolGet::NoTable,
    };
    let Some(kt) = pfr_ktable_select_active(kt) else {
        return PfrPoolGet::NoTable;
    };
    let run = rpool.run.get(&**w);
    let t = pfr_tree(kt, af).read();

    let mut idx = run.tblidx.get();
    let mut use_counter = (0..kt.pfrkt_cnt.load(Ordering::Relaxed)).contains(&idx);
    if !use_counter {
        idx = 0;
    }
    // A place that is not in the table any more begins it again.
    let (start, mut looped, mut again) = (idx, false, !use_counter);
    let found = loop {
        if looped && start == idx {
            break None;
        }
        let ke = match pfr_kentry_byidx(&t, idx) {
            Some(ke) => ke,
            // Past the last one: once more from the first.
            None if looped => break None,
            None => {
                let Some(ke) = pfr_kentry_byidx(&t, 0) else {
                    break None;
                };
                idx = 0;
                (looped, again) = (true, true);
                ke
            }
        };
        let block = (ke.pfrke_sa.addr(), pfr_mask(ke.pfrke_net));
        let counter = run.counter.get();
        let resume = use_counter && !pf_azero(&counter, af);
        if resume && !pf_match_addr(false, &block.0, &block.1, &counter, af) {
            idx += 1;
            use_counter = false;
            continue;
        }
        let mut addr = PfAddr::zeroed();
        pf_addrcpy(&mut addr, if resume { &counter } else { &block.0 }, af);
        if let Some(addr) = pfr_block_addr(&t, ke, &block, addr, af, dynif) {
            break Some((ke, block, addr));
        }
        idx += 1;
        // A link-local address alone in its entry leaves the turn as it was.
        use_counter &= !ke.is_network();
    };
    let Some((ke, (addr, mask), at)) = found else {
        kt.pfrkt_nomatch.set(kt.pfrkt_nomatch.get().wrapping_add(1));
        return PfrPoolGet::Exhausted;
    };

    let mut counter = run.counter.get();
    pf_addrcpy(&mut counter, &at, af);
    run.counter.set(counter);
    run.tblidx.set(idx);
    kt.pfrkt_match.set(kt.pfrkt_match.get().wrapping_add(1));
    let states = ke.counters().map(|c| c.states.load(Ordering::Relaxed));
    run.states.set(states.unwrap_or(0));
    if ke.route().is_some() {
        run.kif.set(pfr_kentry_kif(w, ke));
        if let Some(weight) = ke.weight() {
            run.weight.set(weight);
        }
    } else {
        run.weight.set(1);
    }
    PfrPoolGet::Found {
        addr,
        mask,
        weight: ke.weight().unwrap_or(1),
        again,
    }
}

/// The first address of `ke`'s block (`net`: its address and mask) from `addr` on that is in
/// no smaller entry inside it, nor a link-local one of an interface; `None` past its end.
fn pfr_block_addr(
    t: &PfrRadix,
    ke: &PfrKentryRef,
    net: &(PfAddr, PfAddr),
    mut addr: PfAddr,
    af: u8,
    dynif: bool,
) -> Option<PfAddr> {
    let usable = |a: &PfAddr| !(dynif && pfr_islinklocal(af, a));
    if !ke.is_network() {
        return usable(&addr).then_some(addr);
    }
    loop {
        // At least `ke` holds every address of its block.
        let ke2 = pfr_match(t, &addr, af, false)?;
        if PoolArc::ptr_eq(ke2, ke) && usable(&addr) {
            return Some(addr);
        }
        // Past the smaller block.
        let from = addr;
        pf_poolmask(&mut addr, &from, &pfr_mask(ke2.pfrke_net), &PFR_FFADDR, af);
        pf_addr_inc(&mut addr, af);
        // The address after the last is 0, which a block of every address holds.
        if pf_azero(&addr, af) || !pf_match_addr(false, &net.0, &net.1, &addr, af) {
            return None;
        }
    }
}

/// `pfr_kentry_byidx`: the entry number `idx` of those that are not negated.
fn pfr_kentry_byidx(t: &PfrRadix, idx: i32) -> Option<&PfrKentryRef> {
    pfr_entries(t)
        .filter(|ke| !ke.is_not())
        .nth(usize::try_from(idx).ok()?)
}

/// `pfr_dynaddr_update`: the first address and the count of each family `dyn_` wants of its
/// table `kt`.
pub(crate) fn pfr_dynaddr_update(w: &PfWrite, kt: &PfrKtable, dyn_: &PfiDynaddr) {
    let run = dyn_.run.get(&**w);
    let families = [
        (AF_INET, &run.pfid_addr4, &run.pfid_mask4, &run.pfid_acnt4),
        (AF_INET6, &run.pfid_addr6, &run.pfid_mask6, &run.pfid_acnt6),
    ];
    if !matches!(dyn_.pfid_af, AF_UNSPEC | AF_INET | AF_INET6) {
        unhandled_af(i32::from(dyn_.pfid_af));
    }
    for (af, addr, mask, cnt) in families {
        cnt.set(0);
        if dyn_.pfid_af != AF_UNSPEC && dyn_.pfid_af != af {
            continue;
        }
        let t = pfr_tree(kt, af).read();
        for ke in pfr_entries(&t) {
            if cnt.get() == 0 {
                addr.set(ke.pfrke_sa.addr());
                mask.set(pfr_mask(ke.pfrke_net));
            }
            cnt.set(cnt.get() + 1);
        }
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Carried from `bsd`'s pf_table.rs by name: `counters_follow_the_packets`,
    // `pool_get_round_robin`, `lookups_share_a_table_while_a_writer_changes_it` and
    // `concurrent_counts_are_exact_and_leak_no_block`; the other eight are
    // pf_table_ioctl.rs's. Then the pool's cases that have a test of their own here.

    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Barrier;
    use std::time::{Duration, Instant};
    use std::vec::Vec;

    use sysdefs::net::pfvar::{PF_SN_ROUTE, PFR_FB_NOCOUNT, PfrAstats, PfrTable};

    use super::*;
    use crate::net::pf::pf_if::pfi_kif_find;
    use crate::net::pf::pf_table_ioctl::testtable::*;
    use crate::net::pf::pf_table_ioctl::{
        pfr_clr_addrs, pfr_clr_astats, pfr_clr_tstats, pfr_del_addrs, pfr_get_astats,
    };
    use crate::net::pf::pfvar::{PFI_ADDR_PL, PFR_KTABLE_PL, PfrKtableRef};
    use crate::net::pf::pfvar_priv::testpf;
    use crate::net::pf::src_node::{pf_insert_src_node, pf_remove_src_node};

    /// `pfr_get_astats` of `t`, whose entries are `n`.
    fn astats(t: &PfrTable, n: usize) -> Vec<PfrAstats> {
        let mut st = std::vec![PfrAstats::default(); n];
        let b = &mut st[..];
        let got = locked(|w| pfr_get_astats(w, &mut { *t }, b, n as i32, 0));
        assert_eq!(got, Ok(n as i32));
        st
    }

    /// `pfr_clr_astats` of `v` in `t`.
    fn clr_astats(t: &PfrTable, v: &[PfrAddr]) -> Result<i32, Errno> {
        let mut v = v.to_vec();
        let n = v.len() as i32;
        locked(|w| pfr_clr_astats(w, &mut { *t }, &mut v[..], n, 0))
    }

    #[test]
    fn counters_follow_the_packets() {
        let _g = setup();
        let blocks = PFR_KCOUNTERS_PL.nout();
        let kt = made_table("c", PFR_TFLAG_COUNTERS);
        let t = table("c", "", 0);
        let net = addr4([10, 0, 0, 0], 8, false);
        add_addrs(&t, &[net]).unwrap();

        let count = |a, out, op| pfr_update_stats(&kt, &[(&pf4(a), AF_INET)], out, 100, op, false);
        count([10, 2, 3, 4], true, PF_PASS);
        count([10, 2, 3, 4], true, PF_PASS);
        count([10, 9, 9, 9], false, PF_DROP);
        // Not in the table, though the rule said it was: counted as XPASS.
        count([1, 1, 1, 1], false, PF_PASS);
        let packets = |dir: usize, op: usize| kt.pfrkt_packets[dir][op].load(Ordering::Relaxed);
        assert_eq!(packets(PFR_DIR_OUT, PFR_OP_PASS), 2);
        let bytes = &kt.pfrkt_bytes[PFR_DIR_OUT][PFR_OP_PASS];
        assert_eq!(bytes.load(Ordering::Relaxed), 200);
        assert_eq!(packets(PFR_DIR_IN, PFR_OP_BLOCK), 1);
        assert_eq!(packets(PFR_DIR_IN, PFR_OP_XPASS), 1);
        // The rule names the table negated: a packet outside it is what it asked for.
        pfr_update_stats(
            &kt,
            &[(&pf4([1, 1, 1, 1]), AF_INET)],
            false,
            1,
            PF_PASS,
            true,
        );
        assert_eq!(packets(PFR_DIR_IN, PFR_OP_PASS), 1);

        let st = astats(&t, 1);
        assert_eq!(st[0].pfras_a.pfra_net, 8);
        assert_eq!(st[0].pfras_packets[PFR_DIR_OUT][PFR_OP_PASS], 2);
        assert_eq!(st[0].pfras_bytes[PFR_DIR_OUT][PFR_OP_PASS], 200);
        assert_eq!(st[0].pfras_packets[PFR_DIR_IN][PFR_OP_BLOCK], 1);
        assert_eq!(st[0].pfras_packets[PFR_DIR_IN][PFR_OP_PASS], 0);

        // pfr_clr_astats starts the entry's counters again; its block stays with it, where
        // the C frees it (`## Deviations`).
        assert_eq!(PFR_KCOUNTERS_PL.nout(), blocks + 1);
        assert_eq!(clr_astats(&t, &[net]), Ok(1));
        assert_eq!(astats(&t, 1)[0].pfras_a.pfra_fback, PFR_FB_NOCOUNT);
        assert_eq!(PFR_KCOUNTERS_PL.nout(), blocks + 1);

        // States of load balancing.
        let host = pf4([10, 0, 0, 7]);
        locked(|w| {
            let r = pfr_states_increase(w, &kt, &pf4([10, 0, 0, 0]), AF_INET);
            assert_eq!(r, None, "not exact");
        });
        add_addrs(&t, &[addr4([10, 0, 0, 7], 32, false)]).unwrap();
        locked(|w| {
            assert_eq!(pfr_states_increase(w, &kt, &host, AF_INET), Some(1));
            assert_eq!(pfr_states_increase(w, &kt, &host, AF_INET), Some(2));
            for left in [1, 0, 0] {
                assert_eq!(pfr_states_decrease(w, &kt, &host, AF_INET), Some(left));
            }
        });

        // Table counters cleared.
        let r = locked(|w| pfr_clr_tstats(w, &[t][..], 1, 0));
        assert_eq!(r, Ok(1));
        assert_eq!(packets(PFR_DIR_OUT, PFR_OP_PASS), 0);
        assert_eq!((kt.pfrkt_match.get(), kt.pfrkt_nomatch.get()), (0, 0));
        assert_eq!(del_tables(&[t]), Ok(1));
        assert_eq!(PFR_KCOUNTERS_PL.nout(), blocks);
    }

    /// A pool over `kt`.
    fn pool(kt: &PfrKtableRef) -> PfPool {
        PfPool::new(PfAddrHandle::Tbl(kt.clone()), None, 0)
    }

    /// The next `n` addresses `p` gives, the counter moved past each as pf_lb does.
    fn turns(p: &PfPool, af: u8, n: usize) -> Vec<PfAddr> {
        let step = |w: &mut PfWrite| {
            let PfrPoolGet::Found { addr, mask, .. } = pfr_pool_get(w, p, af) else {
                panic!("an address");
            };
            let run = p.run.get(&**w);
            let c = run.counter.get();
            assert!(pf_match_addr(false, &addr, &mask, &c, af), "in its block");
            let mut next = c;
            pf_addr_inc(&mut next, af);
            run.counter.set(next);
            c
        };
        (0..n).map(|_| locked(step)).collect()
    }

    /// The last bytes of the next `n` IPv4 addresses.
    fn turns4(p: &PfPool, n: usize) -> Vec<u8> {
        turns(p, AF_INET, n).iter().map(|a| a.addr8[3]).collect()
    }

    /// The table `name` with `addrs`.
    fn filled(name: &str, addrs: &[PfrAddr]) -> PfrKtableRef {
        let kt = made_table(name, 0);
        assert_eq!(
            add_addrs(&table(name, "", 0), addrs).unwrap().0,
            addrs.len() as i32
        );
        kt
    }

    #[test]
    fn pool_get_round_robin() {
        let _g = setup();
        let kt = filled(
            "rr",
            &[
                addr4([10, 0, 0, 1], 32, false),
                addr4([10, 0, 0, 2], 32, false),
                addr4([10, 0, 0, 8], 31, false),
                addr4([10, 0, 0, 5], 32, true),
            ],
        );
        let p = pool(&kt);
        // The negated 10.0.0.5 is skipped; the /31 gives both its addresses; then around.
        assert_eq!(turns4(&p, 5), [1, 2, 8, 9, 1]);
        locked(|w| assert_eq!(p.run.get(&**w).weight.get(), 1));
        assert_eq!(kt.pfrkt_match.get(), 5);

        // An empty table has nothing to give; nor has a pool over no table, or over one that
        // is not active, and that is told apart.
        let empty = made_table("empty", 0);
        let p = pool(&empty);
        let none = PfPool::new(PfAddrHandle::None, None, 0);
        locked(|w| {
            let get = |w: &PfWrite, p| pfr_pool_get(w, p, AF_INET);
            assert!(matches!(get(w, &p), PfrPoolGet::Exhausted));
            assert_eq!(empty.pfrkt_nomatch.get(), 1);
            assert!(matches!(get(w, &none), PfrPoolGet::NoTable));
            empty.pfrkt_flags.set(0);
            assert!(matches!(get(w, &p), PfrPoolGet::NoTable));
            empty.pfrkt_flags.set(PFR_TFLAG_ACTIVE);
        });
        drop(p);
        let tables = PFR_KTABLE_PL.nout();
        assert_eq!(
            del_tables(&[table("rr", "", 0), table("empty", "", 0)]),
            Ok(2)
        );
        drop((kt, empty));
        assert!(PFR_KTABLE_PL.nout() < tables);
    }

    /// The addresses of a block that smaller blocks hold are theirs, negated ones no one's; a
    /// block they hold whole gives none.
    #[test]
    fn a_block_gives_only_the_addresses_that_are_its_own() {
        let _g = setup();
        let kt = filled(
            "n",
            &[
                addr4([10, 0, 0, 0], 30, false),
                addr4([10, 0, 0, 1], 32, false),
            ],
        );
        assert_eq!(turns4(&pool(&kt), 5), [0, 2, 3, 1, 0]);
        add_addrs(&table("n", "", 0), &[addr4([10, 0, 0, 2], 31, true)]).unwrap();
        assert_eq!(turns4(&pool(&kt), 4), [0, 1, 0, 1]);
        let r = locked(|w| {
            let mut v = [addr4([10, 0, 0, 1], 32, false)];
            pfr_del_addrs(w, &mut table("n", "", 0), &mut v[..], 1, 0)
        });
        assert_eq!(r, Ok(1));
        assert_eq!(turns4(&pool(&kt), 4), [0, 1, 0, 1]);
        add_addrs(&table("n", "", 0), &[addr4([10, 0, 0, 0], 31, true)]).unwrap();
        let p = pool(&kt);
        locked(|w| {
            let r = pfr_pool_get(w, &p, AF_INET);
            assert!(matches!(r, PfrPoolGet::Exhausted));
        });
        assert_eq!(del_tables(&[table("n", "", 0)]), Ok(1));
    }

    /// `docs/OPENBSD_BUGS.md` 512: the block of every address, all of it in smaller ones, ends
    /// where the address wraps to 0; the C goes round for ever with `PF_LOCK` held.
    #[test]
    fn a_block_of_every_address_ends() {
        let _g = setup();
        let all = addr4([0, 0, 0, 0], 0, false);
        let halves = [[0, 0, 0, 0], [128, 0, 0, 0]];
        let kt = filled("all", &[all]);
        let t = table("all", "", 0);
        add_addrs(&t, &halves.map(|a| addr4(a, 1, false))).unwrap();
        for idx in 0..3 {
            let p = pool(&kt);
            locked(|w| {
                p.run.get(&**w).tblidx.set(idx);
                let PfrPoolGet::Found { mask, .. } = pfr_pool_get(w, &p, AF_INET) else {
                    panic!("one of the halves");
                };
                assert_eq!(mask.addr8[0], 0x80, "{idx}");
            });
        }
        let r = locked(|w| {
            let mut v = halves.map(|a| addr4(a, 1, false));
            pfr_del_addrs(w, &mut { t }, &mut v[..], 2, 0)
        });
        assert_eq!(r, Ok(2));
        // Its last address is given, then its first.
        let p = pool(&kt);
        locked(|w| p.run.get(&**w).counter.set(pf4([255; 4])));
        let got: Vec<_> = turns(&p, AF_INET, 2).iter().map(|a| a.addr8[0]).collect();
        assert_eq!(got, [255, 0]);
        add_addrs(&t, &halves.map(|a| addr4(a, 1, true))).unwrap();
        let p = pool(&kt);
        locked(|w| {
            let r = pfr_pool_get(w, &p, AF_INET);
            assert!(matches!(r, PfrPoolGet::Exhausted));
        });
        assert_eq!(del_tables(&[t]), Ok(1));
    }

    /// An entry with a cost gives the pool its interface and its weight; the pool's own weight
    /// goes down once a turn round the table; a least-states pool sees the entry's states.
    #[test]
    fn a_pool_takes_the_weight_the_interface_and_the_states() {
        // `curweight`, the weight whose turn it is, stays: `pf_lb`'s round robin moves it.
        let _g = setup();
        let kt = filled(
            "w",
            &[
                cost4([10, 0, 0, 1], "vio0", 2),
                cost4([10, 0, 0, 2], "vio1", 4),
            ],
        );
        locked(|w| {
            let a = pf4([10, 0, 0, 2]);
            assert_eq!(pfr_states_increase(w, &kt, &a, AF_INET), Some(1));
        });
        let p = pool(&kt);
        let mut seen = Vec::new();
        for _ in 0..4 {
            let last = turns4(&p, 1)[0];
            locked(|w| {
                let run = p.run.get(&**w);
                let kif = cell_get(&run.kif).unwrap();
                let name = kif.pfik_name[3];
                let of = (run.weight.get(), run.curweight.get(), run.states.get());
                seen.push((last, name, of));
            });
        }
        assert_eq!(
            seen,
            [
                (1, b'0', (2, 0, 0)),
                (2, b'1', (4, 0, 1)),
                (1, b'0', (2, 0, 0)),
                (2, b'1', (4, 0, 1)),
            ]
        );
        drop(p);
        assert_eq!(del_tables(&[table("w", "", 0)]), Ok(1));
    }

    /// The interface of a picked entry is counted by the entry, and by a source node that takes
    /// it: the pool's pick keeps neither. The node's count outlives the entry; once both are
    /// gone so is the interface, and the pool no longer answers it.
    #[test]
    fn a_pick_has_no_count_and_a_source_node_has_its_own() {
        let _g = setup();
        let kt = filled("w", &[cost4([10, 0, 0, 1], "vio7", 2)]);
        let own = testpf::TreeKif::new("vio8");
        let r = testpf::rule();
        let p = PfPool::new(PfAddrHandle::Tbl(kt.clone()), Some(own.clone()), 0);
        assert_eq!(turns4(&p, 1), [1]);
        let (kif, sn) = locked(|w| {
            let kif = p.chosen_kif(w).unwrap();
            assert_eq!(&kif.pfik_name[..5], b"vio7\0");
            let counts = || {
                let n = kif.run.get(&**w);
                (
                    n.pfik_rules.get(),
                    n.pfik_routes.get(),
                    n.pfik_srcnodes.get(),
                )
            };
            assert_eq!(counts(), (0, 1, 0));
            let (mut sn, from) = (None, pf4([1, 2, 3, 4]));
            let af = AF_INET;
            assert!(pf_insert_src_node(
                w,
                &mut sn,
                &r,
                PF_SN_ROUTE,
                af,
                &from,
                None,
                Some(&kif)
            ));
            (kif, sn.unwrap())
        });
        assert_eq!(del_tables(&[table("w", "", 0)]), Ok(1));
        locked(|w| {
            let n = kif.run.get(&**w);
            assert_eq!((n.pfik_routes.get(), n.pfik_srcnodes.get()), (0, 1));
            assert!(PoolArc::ptr_eq(&p.chosen_kif(w).unwrap(), &kif));
            pf_remove_src_node(w, &sn);
            assert!(!kif.pfik_tree.is_linked());
            assert!(PoolArc::ptr_eq(&p.chosen_kif(w).unwrap(), &own));
        });
        drop(sn);
        // This one alone.
        assert_eq!(PoolArc::count(&kif), 1);
    }

    /// An interface's table: its link-local addresses are not given (a table's are), and
    /// `pfr_dynaddr_update` takes the first address and the count of each family.
    #[test]
    fn an_interface_gives_no_link_local_address() {
        let _g = setup();
        let global = pf6([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
        let local = pf6([0xfe80, 0, 0, 0, 0, 0, 0, 1]);
        let kt = filled(
            "i",
            &[
                addr(AF_INET6, global, 128, false),
                addr(AF_INET6, local, 128, false),
                addr4([10, 0, 0, 0], 8, false),
                addr4([10, 0, 0, 1], 32, false),
            ],
        );
        assert_eq!(turns(&pool(&kt), AF_INET6, 3), [global, local, global]);
        let of = |af| {
            let kif = testpf::kif("vio0");
            PFI_ADDR_PL
                .get_homed(PR_NOWAIT, || PfiDynaddr::new(kt.clone(), kif, 128, af, 0))
                .unwrap()
        };
        let d = of(AF_UNSPEC);
        let p = PfPool::new(PfAddrHandle::Dyn(d.clone()), None, 0);
        assert_eq!(turns(&p, AF_INET6, 3), [global; 3]);
        drop(p);
        let d6 = of(AF_INET6);
        locked(|w| {
            pfr_dynaddr_update(w, &kt, &d);
            let run = d.run.get(&**w);
            assert_eq!((run.pfid_acnt4.get(), run.pfid_acnt6.get()), (2, 2));
            assert_eq!(run.pfid_addr4.get(), pf4([10, 0, 0, 0]));
            assert_eq!(run.pfid_mask4.get(), pf4([255, 0, 0, 0]));
            assert_eq!(run.pfid_addr6.get(), global);
            assert_eq!(run.pfid_mask6.get().addr8, [0xff; 16]);
            let run = d6.run.get(&**w);
            run.pfid_acnt4.set(9);
            pfr_dynaddr_update(w, &kt, &d6);
            assert_eq!((run.pfid_acnt4.get(), run.pfid_acnt6.get()), (0, 2));
        });
        drop((d, d6));
        assert_eq!(del_tables(&[table("i", "", 0)]), Ok(1));
    }

    /// N6.7b1: a table's trees are read by several CPUs at once: two holders share one, a
    /// writer waits for them, and lookups beside a writer always find what is there.
    #[test]
    fn lookups_share_a_table_while_a_writer_changes_it() {
        let _g = setup();
        let nets: Vec<PfrAddr> = (0..64u8).map(|i| addr4([10, i, 0, 0], 24, false)).collect();
        let kt = &*filled("shared", &nets);
        let net_of = |a: [u8; 4]| {
            let t = pfr_tree(kt, AF_INET).read();
            pfr_match(&t, &pf4(a), AF_INET, false).map(|ke| ke.pfrke_net)
        };
        let host = |k: u32| pf4([192, 168, (k >> 8) as u8, k as u8]);
        let insert = |k| pfr_insert_kentry(kt, AF_INET, &host(k), 32, 0);

        // Two holders at once, and a writer between them and the next reader.
        let first = kt.pfrkt_ip4.read();
        std::thread::scope(|sc| {
            sc.spawn(|| {
                let second = kt.pfrkt_ip4.try_read().expect("shared with the first");
                let key = PfrKey::of(AF_INET, &pf4([10, 3, 0, 9]));
                assert_eq!(second.matches(&key.0).map(|ke| ke.pfrke_net), Some(24));
                assert!(kt.pfrkt_ip4.try_write().is_none(), "no writer beside two");
            })
            .join()
            .expect("the second holder");
            let writer = sc.spawn(|| insert(1));
            // The writer spins, then sleeps on the lock's writers' channel.
            let until = Instant::now() + Duration::from_secs(10);
            while kt.pfrkt_ip4.try_read().map(drop).is_some() {
                assert!(Instant::now() < until, "the writer never waited");
                std::thread::sleep(Duration::from_millis(1));
            }
            assert!(!writer.is_finished(), "the writer waits for the holder");
            drop(first);
            assert_eq!(writer.join().expect("the writer"), Ok(()));
        });
        assert_eq!(net_of([192, 168, 0, 1]), Some(32));
        assert_eq!(net_of([10, 63, 0, 200]), Some(24));
        assert_eq!(cnt(kt), 65);

        // Two lookers while this thread adds and deletes hosts beside their networks.
        let done = AtomicBool::new(false);
        let looked = AtomicU64::new(0);
        std::thread::scope(|sc| {
            for t in 0..2u8 {
                let (done, looked, net_of) = (&done, &looked, &net_of);
                sc.spawn(move || {
                    let mut i = 0u32;
                    while !done.load(Ordering::Relaxed) || i < 2_000 {
                        let n = (i % 64) as u8;
                        assert_eq!(net_of([10, n, 0, t.wrapping_add(i as u8)]), Some(24));
                        assert_eq!(net_of([172, 16, n, 1]), None);
                        i += 1;
                    }
                    looked.fetch_add(u64::from(i), Ordering::Relaxed);
                });
            }
            for round in 0..20u32 {
                for k in 2..202u32 {
                    let r = pfr_insert_limiter_kentry(kt, AF_INET, &host(k), 32, 0);
                    assert_eq!(r, Ok(()));
                }
                for third in [false, true] {
                    for k in (2..202u32).filter(|k| ((k + round) % 3 == 0) == third) {
                        locked(|w| pfr_remove_limiter_kentry(w, kt, AF_INET, &host(k), 32));
                    }
                }
            }
            done.store(true, Ordering::Relaxed);
        });
        assert!(looked.load(Ordering::Relaxed) >= 4_000);
        assert_eq!(cnt(kt), 65);
        assert_eq!(del_tables(&[table("shared", "", 0)]), Ok(1));
    }

    /// Four CPUs count at once on entries that have no counters yet: no packet is lost, and an
    /// entry has one block however many raced to install it.
    #[test]
    fn concurrent_counts_are_exact_and_leak_no_block() {
        const THREADS: u64 = 4;
        const ROUNDS: usize = 40;
        const PER_ROUND: u64 = 1_000;
        const LEN: u64 = 60;

        let _g = setup();
        let kt = &*made_table("count", PFR_TFLAG_COUNTERS);
        let t = table("count", "", 0);
        let nets: Vec<PfrAddr> = (0..64u8).map(|i| addr4([10, i, 0, 0], 24, false)).collect();
        assert_eq!(add_addrs(&t, &nets).unwrap().0, 64);

        let before = PFR_KCOUNTERS_PL.nout();
        let (start, end) = (
            Barrier::new(THREADS as usize + 1),
            Barrier::new(THREADS as usize + 1),
        );
        // Per round: the blocks out after the counts, the entries' packets and bytes, the
        // entries cleared, the blocks and counts then, and the blocks out once the entries are
        // made again. Checked once the threads are done, so a wrong count fails the test instead
        // of leaving them at the barrier.
        let mut rounds = Vec::new();
        std::thread::scope(|sc| {
            for me in 0..THREADS {
                let (start, end) = (&start, &end);
                sc.spawn(move || {
                    for _ in 0..ROUNDS {
                        start.wait();
                        for i in 0..PER_ROUND {
                            let a = pf4([10, (i % 64) as u8, 0, me as u8 + 1]);
                            pfr_update_stats(kt, &[(&a, AF_INET)], true, LEN, PF_PASS, false);
                        }
                        end.wait();
                    }
                });
            }
            for _ in 0..ROUNDS {
                start.wait();
                end.wait();
                let blocks = PFR_KCOUNTERS_PL.nout() - before;
                let mut st = std::vec![PfrAstats::default(); 64];
                let _ = locked(|w| pfr_get_astats(w, &mut { t }, &mut st[..], 64, 0));
                let sum = |f: fn(&PfrAstats) -> u64| st.iter().map(f).sum::<u64>();
                let packets = sum(|a| a.pfras_packets[1][PFR_OP_PASS]);
                let bytes = sum(|a| a.pfras_bytes[1][PFR_OP_PASS]);
                // Cleared, the entries count from nothing and keep their blocks; taken out and
                // put in again they have none, so the next round races on first use again.
                let cleared = clr_astats(&t, &nets);
                let kept = PFR_KCOUNTERS_PL.nout() - before;
                let zero = locked(|w| {
                    let b = &mut st[..];
                    pfr_get_astats(w, &mut { t }, b, 64, 0).and(pfr_clr_addrs(w, &mut { t }, 0))
                });
                let counted = st.iter().any(|a| a.pfras_packets[1][PFR_OP_PASS] != 0);
                let again = add_addrs(&t, &nets).map(|r| r.0);
                let left = PFR_KCOUNTERS_PL.nout() - before;
                rounds.push((
                    blocks,
                    packets,
                    bytes,
                    cleared,
                    kept,
                    (zero, counted, again),
                    left,
                ));
            }
        });
        let all = THREADS * PER_ROUND;
        for (i, r) in rounds.iter().enumerate() {
            let fresh = (Ok(64), false, Ok(64));
            assert_eq!(*r, (64, all, all * LEN, Ok(64), 64, fresh, 0), "round {i}");
        }
        let packets = kt.pfrkt_packets[PFR_DIR_OUT][PFR_OP_PASS].load(Ordering::Relaxed);
        assert_eq!(packets, all * ROUNDS as u64);
        assert_eq!(del_tables(&[t]), Ok(1));
    }

    /// `pfr_insert_kentries` stops at an entry its tree refuses (here one already there): that
    /// one and every one queued behind it are destroyed, each giving back its count on its
    /// interface (OPENBSD_BUGS 506: the C leaves the rest to nobody).
    #[test]
    fn a_refused_insert_frees_the_rest_of_its_queue() {
        let _g = setup();
        let out = || PFR_KENTRY_PL.iter().map(|p| p.nout()).sum::<u64>();
        let before = out();
        let kt = made_table("q", 0);
        let t = table("q", "", 0);
        let known = |n: &str| locked(|w| pfi_kif_find(w, n.as_bytes()).is_some());
        locked(|w| {
            let workq = PfrKentryq::new();
            // The queue is taken from its last push: .2, .1, .1 again (refused), .4.
            for (a, ifname) in [(4, "vio3"), (1, "vio1"), (1, "vio0"), (2, "vio2")] {
                let mut ad = pfr_validate_addr(cost4([10, 0, 0, a], ifname, 1)).unwrap();
                let ke = pfr_create_kentry(w, &mut ad).unwrap();
                workq.push(&mut **w, &ke);
            }
            pfr_insert_kentries(w, &kt, &workq, 0);
        });
        assert_eq!((cnt(&kt), entries(&kt).len(), out() - before), (2, 2, 2));
        assert_eq!(
            ["vio0", "vio1", "vio2", "vio3"].map(known),
            [true, false, true, false]
        );
        assert_eq!(del_tables(&[t]), Ok(1));
        drop(kt);
        assert_eq!(out(), before);
    }

    /// `PF_AZERO`: the words of the address's own family decide, and a family pf does not know
    /// has no zero address.
    #[test]
    fn azero_reads_the_words_of_the_family() {
        let zero = PfAddr::zeroed();
        assert!(pf_azero(&zero, AF_INET) && pf_azero(&zero, AF_INET6));
        assert!(!pf_azero(&zero, AF_UNSPEC));
        for i in 0..16 {
            let mut a = zero;
            a.addr8[i] = 1;
            assert_eq!(pf_azero(&a, AF_INET), i >= 4, "byte {i}");
            assert!(!pf_azero(&a, AF_INET6), "byte {i}");
        }
    }
}
/* </TESTS> */

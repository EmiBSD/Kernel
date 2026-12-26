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
 * Copyright (c) 2001 Daniel Hartmeier
 * Copyright (c) 2002 - 2013 Henning Brauer <henning@openbsd.org>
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
//! `<net/pfvar.h>`'s kernel objects for the kernel's pf (N8.5a): the rule and its pools and
//! address operands, the anchor and its ruleset, the interface (`pfi_kif`) and its dynamic
//! addresses, the source node, the table, the queue, the status counters, the items that link
//! a state to its rules and source nodes, the state's peers and scrub records, and the pools
//! with their limits; and the helpers of `pf.c` over one address (`pf_addr_compare`,
//! `pf_match_addr`, `pf_addrcpy`, `pf_poolmask`, `pf_addr_inc`), which every file of pf calls.
//!
//! Upstream: sys/net/pfvar.h @ 3ce1f3f79392
//! LZ: sys/net/pfvar.rs@e8249449d905
//!
//! Every object a state or a rule can point at is a counted pool item (`PoolArc`, its home
//! by `pool_home!`, an alias `Pf*Ref`), pinned, and an index it sits on (a tree, a list)
//! holds one parked reference of it (`PoolArc::park` at insert, `PoolArc::drop_parked` at
//! removal). The C's own counts (`states_cur`, `pfik_states`, `pfrkt_refcnt`, ...) stay the
//! C's logic and what the ioctls show; the memory goes at the last handle, so an object off
//! its index lives while something still names it, as the C's does (`pf_ioctl.c:384-386`: a
//! rule off its queue lives while `states_cur > 0`).
//!
//! ## Deviations
//! - Each of a table's trees (`pfrkt_ip4`, `pfrkt_ip6`) has a lock of its own, a leaf after
//!   `PF_LOCK`, which the C does not have (`pf_table.rs`).
//! - `pfi_kif` is a `pfikif` pool item (a counted handle needs a pool's home); the C
//!   `malloc`s it as `M_PF`. Its pool is `pfi_initialize`'s to make, and so is the choice it
//!   makes visible (the name in `vmstat -m`, `M_PF`'s count).
//! - A kif's image (`PfiKifWire`, `DIOCIGETIFACES`) carries no address where the C copies
//!   its kernel pointers out (`pf_if.c:797`, decision 59's 5a-D4; `docs/OPENBSD_BUGS.md` 485):
//!   the words are zero, but `pfik_ifp`, 1 for a kif that has an interface. [`PfiKif`] keeps
//!   no wire image, so the copy-out (`pf_if.rs`) has no address to write.
//!
//! ## Redesign
//! The legend: each member of the C's objects, its C lock, the cell here. `PF` is
//! `PF_LOCK` (every C site exclusive: opened by `PfWrite`), "none" a member the C writes
//! with no lock (a `Relaxed` load and store: the C's cost and its lost updates, never
//! `fetch_add`; decision 59's rule), `[I]` immutable once the object is shared (set in the
//! constructor, plain).
//! - `pf_rule` ([`PfRule`]): the configuration (every member the ioctl gives) is `wire`, a
//!   [`PfRuleWire`] never written after `DIOCADDRULE` (`[I]`; `pf_rule_copyin` makes it, and
//!   `pf_rule_copyout` puts the counters in the copy that goes out); `entries` a `PinEntry` of its
//!   ruleset's queue (PF); `skip[]` nine `ExclGuarded<Option<PfRuleRef>>` cells of `PF_LOCK`'s
//!   part 1, so the rule walk (part 0) and `pf_calc_skip_steps` share one witness through
//!   `split`, and a jump is one load with no count (the slot keeps the target); the pointers
//!   `kif`, `rcv_kif`, `anchor`, `overload_tbl` and the operands' `p` (`PfAddrHandle`) are
//!   typed handles `[I]`; `evaluations`, `states_tot` and `src_nodes` are
//!   `run`, cells of `PF_LOCK`'s part 0; `pktrate` a [`PfThresholdCell`] (the walk counts in
//!   it under PF, `pf_find_state` under the state lock shared alone: `pf.c:4764, 1521`); `states_cur` a private relaxed word written under PF
//!   ([`PfRule::states_inc`], [`PfRule::states_dec`]) and read by `pf_state_expires` with no
//!   pf lock (`pf.c:2025`: the purge's scan holds `pfs_rwl` alone); `nr` (written under PF,
//!   read by the state export without it), `packets[]`, `bytes[]` (none) and `exptime` relaxed
//!   words; `rule_flag` an `AtomicU32` (the C's `atomic_cas_uint` on `PFRULE_EXPIRED`).
//!   Invariant: unlinking a rule clears its `skip[]` (a detached rule is never walked, and a
//!   chain of dead rules held by one state would otherwise drop recursively).
//! - `pf_pool` ([`PfPool`]): the configuration in the rule's `wire` (`nat`, `rdr`, `route`),
//!   `addr`'s operand handle `[I]`; `counter`, `tblidx`, `states`, `curweight`, and `kif`
//!   and `weight`, which a pool over a table takes from the entry it picks
//!   (`pf_table.c:2738-2790`), in `run` (PF: `pf_map_addr`, `pfr_pool_get`). The C's one
//!   `kif` is two: the rule's own, which its image names and `pf_kif_setup` counted, is
//!   `PfPool::kif`, `[I]`, and the pick is `run`'s, so the rule gives back what it was given
//!   (`docs/OPENBSD_BUGS.md` 650). The pick is a handle with no count, read by
//!   [`PfPool::chosen_kif`] alone, which answers no kif that pf has let go.
//! - `pf_addr_wrap`'s union `p` ([`PfAddrHandle`]): the dynamic address or the table the
//!   operand names, `[I]`; the counts the C writes into the union on the way out are the
//!   handle's to give.
//! - `pf_anchor` ([`PfAnchor`]): two `PinTreeEntry`s (the global tree, its parent's children,
//!   both PF), `name`, `path` `[I]`, `parent` a cell of PF (set at the making, taken at the
//!   removal), `children` a `PinTree` (PF), `refcnt` and `match` in `run` (PF), `ref` the
//!   handle's count; its ruleset is a member, so the C's
//!   `rs->anchor` back pointer is the anchor itself and the main ruleset is the main anchor's
//!   (`PF_MAIN_ANCHOR`, a `OnceStatic<PfAnchorRef>`).
//! - `pf_ruleset` ([`PfRuleset`]): `queues[2]` two `PinList`s on PF, `active` and `inactive`
//!   indices 0/1 into them (the C's pointers), swapped as the C swaps; their counters,
//!   `tticket`, `tables`, `topen` in `rules` (PF).
//! - `pfi_kif` ([`PfiKif`]): `pfik_name` `[I]` (the tree key), `pfik_tree` (PF), the packet
//!   and byte counters (none: `pf.c:8243`), `pfik_flags` (written under PF, read with none at
//!   `pf.c:8334`) relaxed words; `pfik_tzero`, `pfik_flags_new` and the five counts in `run`
//!   (PF); `pfik_ifp`, `pfik_group`, `pfik_ah_cookie` cells of PF (`pf_if.c:309-378`);
//!   `pfik_dynaddrs` a `PinList` (PF).
//! - `pfi_dynaddr` ([`PfiDynaddr`]): `entry` a `PinEntry` of its kif's list (PF), the
//!   addresses and counts in `run` (PF: `pfi_dynaddr_update`), `pfid_kt`, `pfid_kif`,
//!   `pfid_net`, `pfid_af`, `pfid_iflags` `[I]`, the hook a cell (PF).
//! - `pf_src_node` ([`PfSrcNode`]): `entry` (PF), `addr`, `rule`, `kif`, `creation`, `af`,
//!   `naf`, `type` `[I]`; `bytes`, `packets`, `conn_rate` (none) relaxed words; `conn` an
//!   `AtomicU32` (the C's `atomic_inc_int_nv`); `raddr`, `states`, `expire` in `run` (PF).
//! - `pfr_ktable` ([`PfrKtable`]): `pfrkt_t` the wire image it was made from, `[I]` (its
//!   name and anchor are the tree's key; the flags in it are the ones received);
//!   `pfrkt_flags` the live flags (written under PF, read by `pfr_update_stats` with no lock)
//!   and `match`/`nomatch` (written under PF: `pfr_match_addr`, `pfr_pool_get`,
//!   `pfr_clstats_ktable`) relaxed words. What
//!   several softnets change at once without `PF_LOCK` counts exactly, by `fetch_add`: the
//!   packet and byte counters (`pfr_update_stats`, `pf.c:8273-8291`; the C's `++` loses updates,
//!   `docs/OPENBSD_BUGS.md` 55), `pfrkt_cnt` and `pfrkt_refcntcost` (`pfr_insert_kentry` from
//!   `pf_src_connlimit`, `pf.c:816`). `pfrkt_root` is set once, before the table is shared
//!   (`pf_table.c:1639, 1654, 1670, 1964, 1974, 2604`); the weights are relaxed words. `pfrkt_shadow`,
//!   `pfrkt_rs`, the references, `larg`, `nflags`, `tzero` and the root
//!   `pfr_add_tables` makes beside a new table (`aux_root`, `pf_table.c:1556-1670`) are in
//!   `run` (PF).
//! - `pf_queuespec` ([`PfQueuespec`]): `wire` `[I]`, `entries` a `PinEntry` (PF), `kif` `[I]`.
//! - `pf_status` ([`PfStatus`], [`PF_STATUS`]): relaxed words (the C's counters race,
//!   `REASON_SET`), `fcounters` per-CPU (`counters_alloc(FCNT_MAX)`), `ifname` and
//!   `pf_chksum` relaxed byte words.
//! - `pf_pool_limits` ([`PF_POOL_LIMITS`]): `pp` set once by the pool's owner (a
//!   [`PfLimitedPool`], the pools being of different types), `limit` and `limit_new` relaxed
//!   words (`if_pfsync.c:940` reads `limit` with no lock).
//! - `pf_rule_item`, `pf_sn_item`: `PoolBox`es owned by their state's lists (`[I]`, built
//!   before the state is inserted), each holding its rule's or source node's handle; a source
//!   node taken from a state that lives on (`pf_state_rm_src_node`) leaves its item on the
//!   list, marked, since packets read the list with no lock ([`PfSnItem::live`]).
//! - `pf_state_peer` ([`PfStatePeer`]): written on the packet path under the state lock
//!   shared (`pf_tcp_track`), so relaxed words (the C's races); `scrub` set once
//!   (`pf_normalize_tcp_init`, before the state is shared), its members relaxed words too.

use core::cell::Cell;
use core::cmp::Ordering as CmpOrdering;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering};

use hal::cpu::intr::IPL_SOFTNET;
use hal::ds::owned::OwnedEntry;
use hal::ds::pinlist::{PinEntry, PinList};
use hal::ds::pintree::{PinTree, PinTreeEntry};
use hal::mem::malloc::MBox;
use hal::mem::pool::{BoxPool, PoolArc, PoolBox, PoolHome, TypedPool};
use hal::sync::once::OnceStatic;
use hal::sync::percpu::Counters;
use hal::sync::rwlock::{ExclGuarded, LockId, Rwlocked};
use sysdefs::base::errno::Errno;
use sysdefs::base::syslimits::PATH_MAX;
use sysdefs::net::if_::IFNAMSIZ;
#[allow(
    clippy::wildcard_imports,
    reason = "pfvar.h's constants and structures, named as the C names them"
)]
use sysdefs::net::pfvar::*;
use sysdefs::net::socket::{AF_INET, AF_INET6};

use crate::assert::kpanic;
use crate::base::task::Task;
use crate::net::if_::unhandled_af;
use crate::net::if_var::{AddrHook, AtomicBytes, AtomicCell, IfgRef, Ifnet};
use crate::net::pf::delay::PF_PKTDELAY_PL;
use crate::net::pf::pf_table::PfrRadix;
use crate::net::pf::pfvar_priv::{
    CACHELINESIZE, PF_LOCK, PF_SOURCE_PL, PF_SOURCELIM_PL, PF_STATE_ITEM_PL, PF_STATE_KEY_PL,
    PF_STATE_LINK_PL, PF_STATE_PL, PF_STATELIM_PL, PfWrite,
};
use crate::net::pf::src_node::pf_init_threshold;
use crate::net::pf::tag::pf_tag_init;

/// `M_PF`: the `malloc(9)` type of pf (`sys/malloc.h`).
pub(super) use sysdefs::base::malloc::M_PF;
/// The part of `PF_LOCK`'s witness that opens a rule's `run` (the walk's).
pub(crate) const PF_PART_RUN: u8 = 0;
/// The part of `PF_LOCK`'s witness that opens a rule's `skip[]` (`pf_calc_skip_steps`').
pub(crate) const PF_PART_SKIP: u8 = 1;

/// A rule: `PoolArc` of the `pfrule` pool.
pub type PfRuleRef = PoolArc<PfRule>;
/// An anchor: `PoolArc` of the `pfanchor` pool.
pub(crate) type PfAnchorRef = PoolArc<PfAnchor>;
/// An interface: `PoolArc` of the kifs' pool.
pub(crate) type PfiKifRef = PoolArc<PfiKif>;
/// A dynamic address: `PoolArc` of the `pfiaddrpl` pool.
pub(crate) type PfiDynaddrRef = PoolArc<PfiDynaddr>;
/// A source node: `PoolArc` of the `pfsrctr` pool.
pub(crate) type PfSrcNodeRef = PoolArc<PfSrcNode>;
/// A table: `PoolArc` of the `pfrktable` pool.
pub(crate) type PfrKtableRef = PoolArc<PfrKtable>;

/// `pf_addr_wrap`'s union `p` in the kernel: the object an operand names besides its wire
/// image.
pub enum PfAddrHandle {
    /// An address, a mask, or a name of no object (`PF_ADDR_ADDRMASK`, `NOROUTE`,
    /// `URPFFAILED`, `RANGE`, `NONE`, `RTLABEL`).
    None,
    /// `p.dyn` (`PF_ADDR_DYNIFTL`).
    Dyn(PfiDynaddrRef),
    /// `p.tbl` (`PF_ADDR_TABLE`).
    Tbl(PfrKtableRef),
}

/// The members of a `pf_pool` that `pf_map_addr`, `pfr_pool_get` and the state counts change
/// (PF).
#[derive(Default)]
pub struct PfPoolRun {
    /// `counter`.
    pub counter: Cell<PfAddr>,
    /// `tblidx`.
    pub tblidx: Cell<i32>,
    /// `states`.
    pub states: Cell<u64>,
    /// `curweight`.
    pub curweight: Cell<i32>,
    /// `kif`: the rule's, then the picked table entry's or the source node's. A handle with no
    /// count: [`PfPool::chosen_kif`] reads it.
    pub kif: Cell<Option<PfiKifRef>>,
    /// `weight`: the rule's, then the picked table entry's.
    pub weight: Cell<u16>,
}

/// `struct pf_pool` in the kernel: its configuration is in the rule's wire image.
pub struct PfPool {
    /// `addr.p`.
    pub addr: PfAddrHandle,
    /// `kif` as the rule names it: the count of kind `rules` its maker took, `pf_rm_rule`
    /// gives back.
    pub kif: Option<PfiKifRef>,
    /// `counter`, `tblidx`, `states`, `curweight`, `kif`, `weight` (PF, part 0).
    pub run: ExclGuarded<PfPoolRun>,
}

impl PfPool {
    /// A pool naming `addr`, starting on `kif` with `weight` (its wire image's), the rest of
    /// its run state zero, its cells on `PF_LOCK`.
    pub fn new(addr: PfAddrHandle, kif: Option<PfiKifRef>, weight: u16) -> Self {
        let run = PfPoolRun {
            kif: Cell::new(kif.clone()),
            weight: Cell::new(weight),
            ..PfPoolRun::default()
        };
        Self {
            addr,
            kif,
            run: ExclGuarded::keyed(pf_lock_id(), PF_PART_RUN, run),
        }
    }

    /// The interface of the address the pool gave last, for the source node made with it: the
    /// picked entry's or source node's, `None` if that has none. The pick has no count of its
    /// own, so one that pf let go since (its entry deleted, nothing else naming it) is not
    /// answered: the pool is then on the rule's own, as before the first pick.
    pub(crate) fn chosen_kif(&self, w: &PfWrite) -> Option<PfiKifRef> {
        let picked = &self.run.get(&**w).kif;
        let kif = picked.take()?;
        if !kif.pfik_tree.is_linked() {
            picked.set(self.kif.clone());
            return self.kif.clone();
        }
        picked.set(Some(kif.clone()));
        Some(kif)
    }
}

/// The members of a rule `PF_LOCK` guards that change once the rule is on its queue.
#[derive(Default)]
pub struct PfRuleRun {
    /// `evaluations`.
    pub evaluations: Cell<u64>,
    /// `states_tot`.
    pub states_tot: Cell<u32>,
    /// `src_nodes`.
    pub src_nodes: Cell<u32>,
}

/// `struct pf_rule` in the kernel (the legend: this module's `## Redesign`).
pub struct PfRule {
    home: PoolHome<PfRule>,
    /// Every member the ioctl gives, `[I]`.
    pub wire: PfRuleWire,
    /// `entries`: its ruleset's queue (PF).
    pub entries: PinEntry<PfRule>,
    /// `skip[]` (PF, part 1).
    pub skip: [ExclGuarded<Option<PfRuleRef>>; PF_SKIP_COUNT],
    /// `src.addr.p`.
    pub src: PfAddrHandle,
    /// `dst.addr.p`.
    pub dst: PfAddrHandle,
    /// `nat`.
    pub nat: PfPool,
    /// `rdr`.
    pub rdr: PfPool,
    /// `route`.
    pub route: PfPool,
    /// `kif`.
    pub kif: Option<PfiKifRef>,
    /// `rcv_kif`.
    pub rcv_kif: Option<PfiKifRef>,
    /// `anchor`.
    pub anchor: Option<PfAnchorRef>,
    /// `overload_tbl`.
    pub overload_tbl: Option<PfrKtableRef>,
    /// `evaluations`, `states_tot`, `src_nodes` (PF, part 0).
    pub run: ExclGuarded<PfRuleRun>,
    /// `pktrate` (none: the rule walk counts under PF, `pf_find_state` without it), its
    /// `limit` in the C's fixed point. `wire.pktrate` keeps the numbers the ioctl gave.
    pub pktrate: PfThresholdCell,
    /// `states_cur`: written under PF, read with none ([`PfRule::states_cur`]).
    states_cur: AtomicCell<u32>,
    /// `nr`: written under PF, read by the state export without it.
    pub nr: AtomicCell<u32>,
    /// `packets[2]` (none).
    pub packets: [AtomicCell<u64>; 2],
    /// `bytes[2]` (none).
    pub bytes: [AtomicCell<u64>; 2],
    /// `rule_flag`: `PFRULE_EXPIRED` set by a compare-and-swap.
    pub rule_flag: AtomicU32,
    /// `exptime`: written by the one that set `PFRULE_EXPIRED`, read by the purge.
    pub exptime: AtomicCell<i64>,
}

hal::pool_home!(PfRule, home);

/// What a rule names besides its wire image, all set before it is shared.
pub struct PfRuleHandles {
    /// `src.addr.p`.
    pub src: PfAddrHandle,
    /// `dst.addr.p`.
    pub dst: PfAddrHandle,
    /// `nat`.
    pub nat: PfPool,
    /// `rdr`.
    pub rdr: PfPool,
    /// `route`.
    pub route: PfPool,
    /// `kif`.
    pub kif: Option<PfiKifRef>,
    /// `rcv_kif`.
    pub rcv_kif: Option<PfiKifRef>,
    /// `anchor`.
    pub anchor: Option<PfAnchorRef>,
    /// `overload_tbl`.
    pub overload_tbl: Option<PfrKtableRef>,
}

impl PfRule {
    /// A rule from its wire image and its handles, its run state zero, its cells on
    /// `PF_LOCK`: what `DIOCADDRULE` builds before the rule is shared.
    pub fn new(wire: PfRuleWire, h: PfRuleHandles) -> Self {
        let id = pf_lock_id();
        let rule_flag = AtomicU32::new(wire.rule_flag);
        let r = Self {
            home: PoolHome::new(),
            wire,
            entries: PinEntry::new(),
            skip: core::array::from_fn(|_| ExclGuarded::keyed(id, PF_PART_SKIP, None)),
            src: h.src,
            dst: h.dst,
            nat: h.nat,
            rdr: h.rdr,
            route: h.route,
            kif: h.kif,
            rcv_kif: h.rcv_kif,
            anchor: h.anchor,
            overload_tbl: h.overload_tbl,
            run: ExclGuarded::keyed(id, PF_PART_RUN, PfRuleRun::default()),
            pktrate: PfThresholdCell::default(),
            states_cur: AtomicCell::new(),
            nr: AtomicCell::new(),
            packets: [AtomicCell::new(), AtomicCell::new()],
            bytes: [AtomicCell::new(), AtomicCell::new()],
            rule_flag,
            exptime: AtomicCell::new(),
        };
        r.nr.set(r.wire.nr);
        // `pf_rule_copyin`'s, `pf_ioctl.c:4170`.
        let rate = &r.wire.pktrate;
        pf_init_threshold(&r.pktrate, rate.limit, rate.seconds);
        r
    }

    /// `states_cur`, read with no lock (`pf_state_expires`'s adaptive scaling).
    pub fn states_cur(&self) -> u32 {
        self.states_cur.get()
    }

    /// `states_cur++` (`STATE_INC_COUNTERS`), under `PF_LOCK`.
    pub(crate) fn states_inc(&self, _pf: &PfWrite) {
        self.states_cur.set(self.states_cur.get().wrapping_add(1));
    }

    /// `states_cur--` (`STATE_DEC_COUNTERS`, `pf_free_state`), under `PF_LOCK`.
    pub(crate) fn states_dec(&self, _pf: &PfWrite) {
        self.states_cur.set(self.states_cur.get().wrapping_sub(1));
    }

    /// `atomic_cas_uint(&r->rule_flag, flag, flag | PFRULE_EXPIRED)` (`pf.c:4779`): whether
    /// this caller expired the rule (the one that then stamps `exptime`).
    pub(crate) fn set_expired(&self) -> bool {
        let flag = self.rule_flag.load(Ordering::Relaxed);
        flag & PFRULE_EXPIRED == 0
            && self
                .rule_flag
                .compare_exchange(
                    flag,
                    flag | PFRULE_EXPIRED,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_ok()
    }

    /// `rule_flag & PFRULE_EXPIRED`.
    pub(crate) fn is_expired(&self) -> bool {
        self.rule_flag.load(Ordering::Relaxed) & PFRULE_EXPIRED != 0
    }
}

hal::pin_adapter!(
    /// `entries`: a ruleset's queue (`pf_rulequeue`, PF).
    pub PfRuleEntries: PfRule, entries
);

/// The members of a ruleset's `rules.active` or `.inactive` besides the queue (PF).
#[derive(Default)]
pub struct PfRulesetQ {
    /// `ptr`: the index of its queue in `queues[2]`.
    pub ptr: Cell<u8>,
    /// `rcount`.
    pub rcount: Cell<u32>,
    /// `version`.
    pub version: Cell<u32>,
    /// `open`.
    pub open: Cell<i32>,
}

/// A ruleset's members `PF_LOCK` guards besides its queues.
#[derive(Default)]
pub struct PfRulesetRules {
    /// `rules.active`.
    pub active: PfRulesetQ,
    /// `rules.inactive`.
    pub inactive: PfRulesetQ,
    /// `tticket`.
    pub tticket: Cell<u32>,
    /// `tables`.
    pub tables: Cell<i32>,
    /// `topen`.
    pub topen: Cell<i32>,
}

/// `struct pf_ruleset`, a member of its anchor (the C's `anchor` back pointer is the anchor
/// itself).
pub struct PfRuleset {
    /// `rules.queues[2]` (PF).
    pub queues: [PinList<PfRuleEntries>; 2],
    /// `rules.active`, `rules.inactive`, `tticket`, `tables`, `topen` (PF).
    pub rules: ExclGuarded<PfRulesetRules>,
}

impl PfRuleset {
    /// `pf_init_ruleset`: empty queues, `active` on queue 0 and `inactive` on queue 1.
    pub fn new() -> Self {
        let r = PfRulesetRules::default();
        r.inactive.ptr.set(1);
        Self {
            queues: [PinList::new(), PinList::new()],
            rules: ExclGuarded::keyed(pf_lock_id(), PF_PART_RUN, r),
        }
    }
}

impl Default for PfRuleset {
    fn default() -> Self {
        Self::new()
    }
}

/// An anchor's members `PF_LOCK` guards.
#[derive(Default)]
pub struct PfAnchorRun {
    /// `refcnt`: the anchor rules that name it.
    pub refcnt: Cell<i32>,
    /// `match`.
    pub match_: Cell<i32>,
}

/// `struct pf_anchor`.
pub struct PfAnchor {
    home: PoolHome<PfAnchor>,
    /// `entry_global`: `pf_anchors` (PF).
    pub entry_global: PinTreeEntry<PfAnchor>,
    /// `entry_node`: its parent's `children` (PF).
    pub entry_node: PinTreeEntry<PfAnchor>,
    /// `parent` (PF): `None` at the top, and once the anchor is off the trees. An anchor on
    /// them keeps its parent on them (`children` is not empty), so one that is off holds no
    /// other: the last handle of an anchor frees that anchor alone, never a chain.
    pub parent: ExclGuarded<Option<PfAnchorRef>>,
    /// `children` (PF).
    pub children: PinTree<PfAnchorNode>,
    /// `name`.
    pub name: [u8; PF_ANCHOR_NAME_SIZE],
    /// `path`: the trees' key.
    pub path: [u8; PATH_MAX],
    /// `ruleset`.
    pub ruleset: PfRuleset,
    /// `refcnt`, `match` (PF).
    pub run: ExclGuarded<PfAnchorRun>,
}

hal::pool_home!(PfAnchor, home);

impl PfAnchor {
    /// An anchor named `name` at `path` under `parent`, its ruleset empty.
    pub fn new(
        parent: Option<PfAnchorRef>,
        name: [u8; PF_ANCHOR_NAME_SIZE],
        path: [u8; PATH_MAX],
    ) -> Self {
        let id = pf_lock_id();
        Self {
            home: PoolHome::new(),
            entry_global: PinTreeEntry::new(),
            entry_node: PinTreeEntry::new(),
            parent: ExclGuarded::keyed(id, PF_PART_RUN, parent),
            children: PinTree::new(),
            name,
            path,
            ruleset: PfRuleset::new(),
            run: ExclGuarded::keyed(id, PF_PART_RUN, PfAnchorRun::default()),
        }
    }
}

hal::pin_tree_adapter!(
    /// `pf_anchor_global` (`entry_global`), by path.
    pub PfAnchorGlobal: PfAnchor, entry_global, pf_anchor_compare
);

hal::pin_tree_adapter!(
    /// `pf_anchor_node` (`entry_node`), by path.
    pub PfAnchorNode: PfAnchor, entry_node, pf_anchor_compare
);

/// A `pfi_kif`'s members `PF_LOCK` guards.
#[derive(Default)]
pub struct PfiKifRun {
    /// `pfik_tzero`.
    pub pfik_tzero: Cell<i64>,
    /// `pfik_flags_new`.
    pub pfik_flags_new: Cell<i32>,
    /// `pfik_states`.
    pub pfik_states: Cell<i32>,
    /// `pfik_rules`.
    pub pfik_rules: Cell<i32>,
    /// `pfik_routes`.
    pub pfik_routes: Cell<i32>,
    /// `pfik_srcnodes`.
    pub pfik_srcnodes: Cell<i32>,
    /// `pfik_flagrefs`.
    pub pfik_flagrefs: Cell<i32>,
}

/// `struct pfi_kif`.
pub struct PfiKif {
    home: PoolHome<PfiKif>,
    /// `pfik_name`: the tree's key.
    pub pfik_name: [u8; IFNAMSIZ],
    /// `pfik_tree`: `pfi_ifs` (PF).
    pub pfik_tree: PinTreeEntry<PfiKif>,
    /// `pfik_packets[2][2][2]` (none).
    pub pfik_packets: [[[AtomicCell<u64>; 2]; 2]; 2],
    /// `pfik_bytes[2][2][2]` (none).
    pub pfik_bytes: [[[AtomicCell<u64>; 2]; 2]; 2],
    /// `pfik_flags`: written under PF, read on the packet path.
    pub pfik_flags: AtomicCell<i32>,
    /// `pfik_tzero`, `pfik_flags_new` and the five counts (PF).
    pub run: ExclGuarded<PfiKifRun>,
    /// `pfik_ah_cookie`: the address hook (PF).
    pub(crate) pfik_ah_cookie: ExclGuarded<Option<MBox<AddrHook>>>,
    /// `pfik_ifp` (PF).
    pub pfik_ifp: ExclGuarded<Option<&'static Ifnet>>,
    /// `pfik_group` (PF).
    pub pfik_group: ExclGuarded<Option<IfgRef>>,
    /// `pfik_dynaddrs` (PF).
    pub pfik_dynaddrs: PinList<PfiDynaddrEntry>,
}

hal::pool_home!(PfiKif, home);

impl PfiKif {
    /// A kif named `name`, its counters zero, its cells on `PF_LOCK` (`pfi_kif_alloc`).
    pub fn new(name: [u8; IFNAMSIZ]) -> Self {
        let id = pf_lock_id();
        Self {
            home: PoolHome::new(),
            pfik_name: name,
            pfik_tree: PinTreeEntry::new(),
            pfik_packets: Default::default(),
            pfik_bytes: Default::default(),
            pfik_flags: AtomicCell::new(),
            run: ExclGuarded::keyed(id, PF_PART_RUN, PfiKifRun::default()),
            pfik_ah_cookie: ExclGuarded::keyed(id, PF_PART_RUN, None),
            pfik_ifp: ExclGuarded::keyed(id, PF_PART_RUN, None),
            pfik_group: ExclGuarded::keyed(id, PF_PART_RUN, None),
            pfik_dynaddrs: PinList::new(),
        }
    }
}

hal::pin_tree_adapter!(
    /// `pfi_ifhead` (`pfik_tree`), by name (`pfi_if_compare`'s `strncmp`).
    pub PfiIfs: PfiKif, pfik_tree, pfi_if_compare
);

/// A dynamic address's members `pfi_dynaddr_update` writes (PF).
#[derive(Default)]
pub struct PfiDynaddrRun {
    /// `pfid_addr4`.
    pub pfid_addr4: Cell<PfAddr>,
    /// `pfid_mask4`.
    pub pfid_mask4: Cell<PfAddr>,
    /// `pfid_addr6`.
    pub pfid_addr6: Cell<PfAddr>,
    /// `pfid_mask6`.
    pub pfid_mask6: Cell<PfAddr>,
    /// `pfid_acnt4`.
    pub pfid_acnt4: Cell<i32>,
    /// `pfid_acnt6`.
    pub pfid_acnt6: Cell<i32>,
}

/// `struct pfi_dynaddr`.
pub struct PfiDynaddr {
    home: PoolHome<PfiDynaddr>,
    /// `entry`: its kif's `pfik_dynaddrs` (PF).
    pub entry: PinEntry<PfiDynaddr>,
    /// The addresses and their counts (PF).
    pub run: ExclGuarded<PfiDynaddrRun>,
    /// `pfid_kt`.
    pub pfid_kt: PfrKtableRef,
    /// `pfid_kif`.
    pub pfid_kif: PfiKifRef,
    /// `pfid_hook_cookie` (PF).
    pub pfid_hook_cookie: ExclGuarded<Option<MBox<Task>>>,
    /// `pfid_net`: the mask or 128.
    pub pfid_net: i32,
    /// `pfid_af`.
    pub pfid_af: u8,
    /// `pfid_iflags`.
    pub pfid_iflags: u8,
}

hal::pool_home!(PfiDynaddr, home);

impl PfiDynaddr {
    /// A dynamic address over `kt` and `kif`, its addresses zero, its cells on `PF_LOCK`.
    pub fn new(kt: PfrKtableRef, kif: PfiKifRef, net: i32, af: u8, iflags: u8) -> Self {
        let id = pf_lock_id();
        Self {
            home: PoolHome::new(),
            entry: PinEntry::new(),
            run: ExclGuarded::keyed(id, PF_PART_RUN, PfiDynaddrRun::default()),
            pfid_kt: kt,
            pfid_kif: kif,
            pfid_hook_cookie: ExclGuarded::keyed(id, PF_PART_RUN, None),
            pfid_net: net,
            pfid_af: af,
            pfid_iflags: iflags,
        }
    }
}

hal::pin_adapter!(
    /// `entry`: a kif's `pfik_dynaddrs` (PF).
    pub PfiDynaddrEntry: PfiDynaddr, entry
);

/// A source node's members `PF_LOCK` guards.
#[derive(Default)]
pub struct PfSrcNodeRun {
    /// `raddr`.
    pub raddr: Cell<PfAddr>,
    /// `states`.
    pub states: Cell<u32>,
    /// `expire`.
    pub expire: Cell<i32>,
}

/// `struct pf_threshold` as a source node's `conn_rate` and a rule's `pktrate` run it: written
/// on the packet path (`pf_add_threshold`) with no lock, or under the state lock shared, so
/// relaxed words; two packets at once may count as one, as in the C.
#[derive(Default)]
pub struct PfThresholdCell {
    /// `limit`.
    pub limit: AtomicCell<u32>,
    /// `seconds`.
    pub seconds: AtomicCell<u32>,
    /// `count`.
    pub count: AtomicCell<u32>,
    /// `last`.
    pub last: AtomicCell<u32>,
}

/// `struct pf_src_node`.
pub struct PfSrcNode {
    home: PoolHome<PfSrcNode>,
    /// `entry`: `tree_src_tracking` (PF).
    pub entry: PinTreeEntry<PfSrcNode>,
    /// `addr`: the tree's key with `rule`, `af`, `type`.
    pub addr: PfAddr,
    /// `rule`.
    pub rule: PfRuleRef,
    /// `kif`.
    pub kif: Option<PfiKifRef>,
    /// `bytes[2]` (none).
    pub bytes: [AtomicCell<u64>; 2],
    /// `packets[2]` (none).
    pub packets: [AtomicCell<u64>; 2],
    /// `conn`: the C's `atomic_inc_int_nv`.
    pub conn: AtomicU32,
    /// `conn_rate` (none).
    pub conn_rate: PfThresholdCell,
    /// `raddr`, `states`, `expire` (PF).
    pub run: ExclGuarded<PfSrcNodeRun>,
    /// `creation`.
    pub creation: i32,
    /// `af`.
    pub af: u8,
    /// `naf`.
    pub naf: u8,
    /// `type`.
    pub type_: u8,
}

hal::pool_home!(PfSrcNode, home);

/// A source node's key and identity, all set before it is shared.
pub struct PfSrcNodeKey {
    /// `addr`.
    pub addr: PfAddr,
    /// `rule`.
    pub rule: PfRuleRef,
    /// `kif`.
    pub kif: Option<PfiKifRef>,
    /// `creation`.
    pub creation: i32,
    /// `af`.
    pub af: u8,
    /// `naf`.
    pub naf: u8,
    /// `type`.
    pub type_: u8,
}

impl PfSrcNode {
    /// A source node from its key, its counts zero, its cells on `PF_LOCK`.
    pub fn new(k: PfSrcNodeKey) -> Self {
        Self {
            home: PoolHome::new(),
            entry: PinTreeEntry::new(),
            addr: k.addr,
            rule: k.rule,
            kif: k.kif,
            bytes: Default::default(),
            packets: Default::default(),
            conn: AtomicU32::new(0),
            conn_rate: PfThresholdCell::default(),
            run: ExclGuarded::keyed(pf_lock_id(), PF_PART_RUN, PfSrcNodeRun::default()),
            creation: k.creation,
            af: k.af,
            naf: k.naf,
            type_: k.type_,
        }
    }
}

hal::pin_tree_adapter!(
    /// `pf_src_tree` (`entry`), in `pf_src_compare`'s order.
    pub PfSrcTree: PfSrcNode, entry, pf_src_compare
);

/// A table's members `PF_LOCK` guards.
#[derive(Default)]
pub struct PfrKtableRun {
    /// `pfrkt_shadow`.
    pub pfrkt_shadow: Cell<Option<PfrKtableRef>>,
    /// `pfrkt_rs`: the anchor whose ruleset it belongs to.
    pub pfrkt_rs: Cell<Option<PfAnchorRef>>,
    /// `pfrkt_refcnt[PFR_REFCNT_MAX]`.
    pub pfrkt_refcnt: [Cell<i32>; PFR_REFCNT_MAX],
    /// `pfrkt_tzero`.
    pub pfrkt_tzero: Cell<i64>,
    /// `pfrkt_larg`.
    pub pfrkt_larg: Cell<i64>,
    /// `pfrkt_nflags`.
    pub pfrkt_nflags: Cell<i32>,
    /// The root `pfr_add_tables` made beside this table, until it knows whether the anchor's
    /// table exists already (the C parks it in `pfrkt_root`).
    pub aux_root: Cell<Option<PfrKtableRef>>,
}

/// `struct pfr_ktable`.
pub struct PfrKtable {
    home: PoolHome<PfrKtable>,
    /// `pfrkt_tree`: `pfr_ktables` (PF).
    pub pfrkt_tree: PinTreeEntry<PfrKtable>,
    /// `pfrkt_workq`: a transaction's work list.
    pub pfrkt_workq: PinEntry<PfrKtable>,
    /// `pfrkt_t`: the image the table was made from ([`PfrKtable::name`],
    /// [`PfrKtable::anchor`]); its `pfrt_flags` are the ones received, not the live ones.
    pub pfrkt_t: PfrTable,
    /// `pfrkt_ip4`: the IPv4 entries (a leaf lock of its own, after `PF_LOCK`).
    pub pfrkt_ip4: Rwlocked<PfrRadix>,
    /// `pfrkt_ip6`: the IPv6 entries (after `pfrkt_ip4`).
    pub pfrkt_ip6: Rwlocked<PfrRadix>,
    /// `pfrkt_root`: the main ruleset's table of this name, set once before the table is
    /// shared.
    pub pfrkt_root: OnceStatic<PfrKtableRef>,
    /// `pfrkt_flags`: the live flags, written under PF, read on the packet path with none.
    pub pfrkt_flags: AtomicCell<u32>,
    /// `pfrkt_cnt`: the entries, counted by `fetch_add`/`fetch_sub` (none).
    pub pfrkt_cnt: AtomicI32,
    /// `pfrkt_refcntcost`: the entries of a cost, counted as `pfrkt_cnt`.
    pub pfrkt_refcntcost: AtomicU64,
    /// `pfrkt_gcdweight`.
    pub pfrkt_gcdweight: AtomicCell<u16>,
    /// `pfrkt_maxweight`.
    pub pfrkt_maxweight: AtomicCell<u16>,
    /// `pfrkt_packets[PFR_DIR_MAX][PFR_OP_TABLE_MAX]`: by `fetch_add` (none).
    pub pfrkt_packets: [[AtomicU64; PFR_OP_TABLE_MAX]; PFR_DIR_MAX],
    /// `pfrkt_bytes[PFR_DIR_MAX][PFR_OP_TABLE_MAX]`: by `fetch_add` (none).
    pub pfrkt_bytes: [[AtomicU64; PFR_OP_TABLE_MAX]; PFR_DIR_MAX],
    /// `pfrkt_match`: written under PF.
    pub pfrkt_match: AtomicCell<u64>,
    /// `pfrkt_nomatch`: written under PF.
    pub pfrkt_nomatch: AtomicCell<u64>,
    /// The rest of the table's run state (PF).
    pub run: ExclGuarded<PfrKtableRun>,
}

hal::pool_home!(PfrKtable, home);

impl PfrKtable {
    /// The table `t` names with the trees `ip4` and `ip6` and the run state `run`, no live flag
    /// and a greatest weight of 1, its cells on `PF_LOCK`. The trees come in with their roots
    /// made: a pool's `init` that made them in the table would keep a second one, 2,328 bytes,
    /// on its stack.
    pub(crate) fn with_trees(
        t: &PfrTable,
        ip4: PfrRadix,
        ip6: PfrRadix,
        run: PfrKtableRun,
    ) -> Self {
        let kt = Self {
            home: PoolHome::new(),
            pfrkt_tree: PinTreeEntry::new(),
            pfrkt_workq: PinEntry::new(),
            pfrkt_t: *t,
            pfrkt_ip4: Rwlocked::new("pfrktip4", ip4),
            pfrkt_ip6: Rwlocked::new("pfrktip6", ip6),
            pfrkt_root: OnceStatic::new(),
            pfrkt_flags: AtomicCell::new(),
            pfrkt_cnt: AtomicI32::new(0),
            pfrkt_refcntcost: AtomicU64::new(0),
            pfrkt_gcdweight: AtomicCell::new(),
            pfrkt_maxweight: AtomicCell::new(),
            pfrkt_packets: Default::default(),
            pfrkt_bytes: Default::default(),
            pfrkt_match: AtomicCell::new(),
            pfrkt_nomatch: AtomicCell::new(),
            run: ExclGuarded::keyed(pf_lock_id(), PF_PART_RUN, run),
        };
        // As `pfr_create_ktable` sets it: `pfr_pool_get` starts a round at it.
        kt.pfrkt_maxweight.set(1);
        kt
    }

    /// The table `t` names, empty, its trees with no roots yet, for the tests' fixtures.
    #[cfg(test)]
    pub fn new(t: &PfrTable) -> Self {
        use crate::net::pf::pf_table::pfr_radix;
        let (ip4, ip6) = (pfr_radix(AF_INET), pfr_radix(AF_INET6));
        Self::with_trees(t, ip4, ip6, PfrKtableRun::default())
    }

    /// `pfrkt_name`, up to its NUL.
    pub fn name(&self) -> &[u8] {
        cstr(&self.pfrkt_t.pfrt_name)
    }

    /// `pfrkt_anchor`, up to its NUL.
    pub fn anchor(&self) -> &[u8] {
        cstr(&self.pfrkt_t.pfrt_anchor)
    }
}

hal::pin_tree_adapter!(
    /// `pfr_ktablehead` (`pfrkt_tree`): by name, then anchor (`pfr_ktable_compare`).
    pub PfrKtables: PfrKtable, pfrkt_tree, pfr_ktable_compare
);

hal::pin_adapter!(
    /// `pfrkt_workq`: a transaction's work list.
    pub PfrKtableWorkq: PfrKtable, pfrkt_workq
);

/// `struct pf_queuespec`.
pub struct PfQueuespec {
    home: PoolHome<PfQueuespec>,
    /// What the ioctl gives, with the queue's ids, and `kif`: set once ([`PfQueuespec::set`]).
    spec: OnceStatic<(PfQueuespecWire, PfiKifRef)>,
    /// `entries`: [`PF_QUEUES_ACTIVE`] or [`PF_QUEUES_INACTIVE`] (PF).
    pub entries: PinEntry<PfQueuespec>,
}

hal::pool_home!(PfQueuespec, home);

impl PfQueuespec {
    /// A queue that is none yet: it is made where `pool_get(9)` may sleep, before the locks that
    /// say what is in it.
    pub fn new() -> Self {
        Self {
            home: PoolHome::new(),
            spec: OnceStatic::new(),
            entries: PinEntry::new(),
        }
    }

    /// The queue is `wire`, on the interface `kif`, for ever.
    pub fn set(&self, wire: PfQueuespecWire, kif: PfiKifRef) {
        if self.spec.set((wire, kif)).is_err() {
            kpanic(format_args!("pf: a queue is set twice"));
        }
    }

    fn spec(&self) -> &(PfQueuespecWire, PfiKifRef) {
        match self.spec.get() {
            Some(spec) => spec,
            None => kpanic(format_args!("pf: a queue that was never set")),
        }
    }

    /// Every member the ioctl gives.
    pub fn wire(&self) -> &PfQueuespecWire {
        &self.spec().0
    }

    /// `kif`.
    pub fn kif(&self) -> &PfiKifRef {
        &self.spec().1
    }
}

impl Default for PfQueuespec {
    fn default() -> Self {
        Self::new()
    }
}

hal::pin_adapter!(
    /// `entries`: `pf_queuehead`.
    pub PfQueueEntries: PfQueuespec, entries
);

/// `struct pf_rule_item`: one of a state's matching rules, owned by its list.
pub struct PfRuleItem {
    /// `entry`.
    pub entry: OwnedEntry<PfRuleItem>,
    /// `r`.
    pub r: PfRuleRef,
}

hal::owned_adapter!(
    /// `pf_rule_slist`: a state's `match_rules`, in the order they matched, a new one at the
    /// tail (the C's goes at the head: its walk from the last match to the first goes from
    /// `last` with `prev` here, `pf_free_state`).
    pub PfRuleSlist: PfRuleItem,
    entry,
    |_a, _b| core::cmp::Ordering::Equal
);

/// `struct pf_sn_item`: one of a state's source nodes, owned by its list.
pub struct PfSnItem {
    /// `next`.
    next: OwnedEntry<PfSnItem>,
    /// `sn`.
    sn: PfSrcNodeRef,
    /// The node was taken from the state (`pf_state_rm_src_node`), written under PF, read
    /// with none. The C unlinks and frees the item, which a packet with a reference of the
    /// state may be reading (`docs/OPENBSD_BUGS.md` 500): here the item stays, marked, and
    /// its handle keeps the node's memory until the state's goes.
    gone: AtomicBool,
}

impl PfSnItem {
    /// An item naming `sn`, for a state's list.
    pub fn new(sn: PfSrcNodeRef) -> Self {
        Self {
            next: OwnedEntry::new(),
            sn,
            gone: AtomicBool::new(false),
        }
    }

    /// The node, unless it was taken from the state.
    pub fn live(&self) -> Option<&PfSrcNodeRef> {
        (!self.gone.load(Ordering::Relaxed)).then_some(&self.sn)
    }

    /// Takes the node from the state, under `PF_LOCK`.
    pub(crate) fn set_gone(&self, _pf: &PfWrite) {
        // Relaxed: what the mark guards against is counting, not memory; the handle keeps
        // that.
        self.gone.store(true, Ordering::Relaxed);
    }
}

hal::owned_adapter!(
    /// `pf_sn_head`: a state's `src_nodes` (a list: the order is unused).
    pub PfSnHead: PfSnItem,
    next,
    |_a, _b| core::cmp::Ordering::Equal
);

/// `struct pf_state_scrub`: set once before its state is shared, written on the packet path
/// under the state lock shared (`pf_normalize_tcp`), so relaxed words.
#[derive(Default)]
pub struct PfStateScrub {
    /// `pfss_last.tv_sec`.
    pub pfss_last_sec: AtomicCell<i64>,
    /// `pfss_last.tv_usec`.
    pub pfss_last_usec: AtomicCell<i64>,
    /// `pfss_tsecr`.
    pub pfss_tsecr: AtomicCell<u32>,
    /// `pfss_tsval`.
    pub pfss_tsval: AtomicCell<u32>,
    /// `pfss_tsval0`.
    pub pfss_tsval0: AtomicCell<u32>,
    /// `pfss_flags`.
    pub pfss_flags: AtomicCell<u16>,
    /// `pfss_ttl`.
    pub pfss_ttl: AtomicCell<u8>,
    /// `pfss_ts_mod`.
    pub pfss_ts_mod: AtomicCell<u32>,
}

/// `struct pf_state_peer`: written on the packet path under the state lock shared
/// (`pf_tcp_track`), so relaxed words (the C's races).
#[derive(Default)]
pub struct PfStatePeer {
    /// `scrub`: set once (`pf_normalize_tcp_init`), freed with the state.
    pub scrub: OnceStatic<PoolBox<PfStateScrub>>,
    /// `seqlo`.
    pub seqlo: AtomicCell<u32>,
    /// `seqhi`.
    pub seqhi: AtomicCell<u32>,
    /// `seqdiff`.
    pub seqdiff: AtomicCell<u32>,
    /// `max_win`.
    pub max_win: AtomicCell<u16>,
    /// `mss`.
    pub mss: AtomicCell<u16>,
    /// `state`.
    pub state: AtomicCell<u8>,
    /// `wscale`.
    pub wscale: AtomicCell<u8>,
    /// `tcp_est`.
    pub tcp_est: AtomicCell<u8>,
}

/// `struct pf_status`: the global counters and settings.
pub struct PfStatus {
    /// `counters[PFRES_MAX]` (none: `REASON_SET`).
    pub counters: [AtomicCell<u64>; PFRES_MAX],
    /// `lcounters[LCNT_MAX]`.
    pub lcounters: [AtomicCell<u64>; LCNT_MAX],
    /// `fcounters[FCNT_MAX]`: per CPU (`pf_status_init`'s `counters_alloc`).
    pub fcounters: Counters<FCNT_MAX>,
    /// `scounters[SCNT_MAX]`.
    pub scounters: [AtomicCell<u64>; SCNT_MAX],
    /// `ncounters[NCNT_MAX]`.
    pub ncounters: [AtomicCell<u64>; NCNT_MAX],
    /// `pcounters[2][2][3]`.
    pub pcounters: [[[AtomicCell<u64>; 3]; 2]; 2],
    /// `bcounters[2][2]`.
    pub bcounters: [[AtomicCell<u64>; 2]; 2],
    /// `stateid`: written under `PF_LOCK` ([`PfStatus::stateid_next`],
    /// [`PfStatus::set_stateid`]), read with none.
    stateid: AtomicCell<u64>,
    /// `syncookies_inflight[2]`.
    pub syncookies_inflight: [AtomicCell<u64>; 2],
    /// `since`.
    pub since: AtomicCell<i64>,
    /// `running`.
    pub running: AtomicCell<u32>,
    /// `states`: written under `PF_LOCK` ([`PfStatus::states_inc`], [`PfStatus::states_dec`]),
    /// read with none (the purge's and the adaptive timeouts' loads, `pf.c:1914, 2029`).
    states: AtomicCell<u32>,
    /// `states_halfopen`: the C's `atomic_inc_int`/`atomic_dec_int`.
    pub states_halfopen: AtomicU32,
    /// `src_nodes`: written under `PF_LOCK` ([`PfStatus::src_nodes_inc`],
    /// [`PfStatus::src_nodes_dec`]), read with none.
    src_nodes: AtomicCell<u32>,
    /// `fragments`.
    pub fragments: AtomicCell<u32>,
    /// `debug`.
    pub debug: AtomicCell<u32>,
    /// `hostid`.
    pub hostid: AtomicCell<u32>,
    /// `reass`.
    pub reass: AtomicCell<u32>,
    /// `syncookies_active`.
    pub syncookies_active: AtomicCell<u8>,
    /// `syncookies_mode`.
    pub syncookies_mode: AtomicCell<u8>,
    /// `ifname`.
    pub ifname: AtomicBytes<IFNAMSIZ>,
    /// `pf_chksum`.
    pub pf_chksum: AtomicBytes<PF_MD5_DIGEST_LENGTH>,
}

impl PfStatus {
    /// Every counter zero (the C's static `pf_status`).
    pub const fn new() -> Self {
        Self {
            counters: [const { AtomicCell::new() }; PFRES_MAX],
            lcounters: [const { AtomicCell::new() }; LCNT_MAX],
            fcounters: Counters::new(),
            scounters: [const { AtomicCell::new() }; SCNT_MAX],
            ncounters: [const { AtomicCell::new() }; NCNT_MAX],
            pcounters: [const { [const { [const { AtomicCell::new() }; 3] }; 2] }; 2],
            bcounters: [const { [const { AtomicCell::new() }; 2] }; 2],
            stateid: AtomicCell::new(),
            syncookies_inflight: [const { AtomicCell::new() }; 2],
            since: AtomicCell::new(),
            running: AtomicCell::new(),
            states: AtomicCell::new(),
            states_halfopen: AtomicU32::new(0),
            src_nodes: AtomicCell::new(),
            fragments: AtomicCell::new(),
            debug: AtomicCell::new(),
            hostid: AtomicCell::new(),
            reass: AtomicCell::new(),
            syncookies_active: AtomicCell::new(),
            syncookies_mode: AtomicCell::new(),
            ifname: AtomicBytes::new(),
            pf_chksum: AtomicBytes::new(),
        }
    }

    /// `pf_status.stateid`.
    pub fn stateid(&self) -> u64 {
        self.stateid.get()
    }

    /// `pf_status.stateid++` (`pf_state_insert`, `pf.c:1338`): the id handed out, the next
    /// one kept, under `PF_LOCK`; 64 bits wrap as the C's.
    pub(crate) fn stateid_next(&self, _pf: &PfWrite) -> u64 {
        let id = self.stateid.get();
        self.stateid.set(id.wrapping_add(1));
        id
    }

    /// `DIOCSTART`'s seed of the ids (`pf_ioctl.c:2074-2077`), under `PF_LOCK`.
    pub(crate) fn set_stateid(&self, _pf: &PfWrite, id: u64) {
        self.stateid.set(id);
    }

    /// `pf_status.states`.
    pub fn states(&self) -> u32 {
        self.states.get()
    }

    /// `pf_status.states++` (`pf_state_insert`, `pf.c:1354`), under `PF_LOCK`.
    pub(crate) fn states_inc(&self, _pf: &PfWrite) {
        self.states.set(self.states.get().wrapping_add(1));
    }

    /// `pf_status.states--` (`pf_free_state`, `pf.c:2270`), under `PF_LOCK`.
    pub(crate) fn states_dec(&self, _pf: &PfWrite) {
        self.states.set(self.states.get().wrapping_sub(1));
    }

    /// `pf_status.src_nodes`.
    pub fn src_nodes(&self) -> u32 {
        self.src_nodes.get()
    }

    /// `pf_status.src_nodes++` (`pf_insert_src_node`, `pf.c:912`), under `PF_LOCK`.
    pub(crate) fn src_nodes_inc(&self, _pf: &PfWrite) {
        self.src_nodes.set(self.src_nodes.get().wrapping_add(1));
    }

    /// `pf_status.src_nodes--` (`pf_remove_src_node`, `pf.c:935`), under `PF_LOCK`.
    pub(crate) fn src_nodes_dec(&self, _pf: &PfWrite) {
        self.src_nodes.set(self.src_nodes.get().wrapping_sub(1));
    }
}

impl Default for PfStatus {
    fn default() -> Self {
        Self::new()
    }
}

/// `struct pf_pool_limit`.
pub(crate) struct PfPoolLimit {
    /// `pp`: set once by the pool's owner.
    pub pp: OnceStatic<&'static dyn PfLimitedPool>,
    /// `limit`: read with no lock by pfsync (`if_pfsync.c:940`).
    pub limit: AtomicU32,
    /// `limit_new`: a transaction's (PF).
    pub limit_new: AtomicU32,
}

impl PfPoolLimit {
    /// A limit of `n`, no pool yet.
    pub const fn new(n: u32) -> Self {
        Self {
            pp: OnceStatic::new(),
            limit: AtomicU32::new(n),
            limit_new: AtomicU32::new(n),
        }
    }
}

/// `pf_rule_pl`.
pub static PF_RULE_PL: TypedPool<PfRule> = TypedPool::new();
/// `pf_src_tree_pl`.
pub(crate) static PF_SRC_TREE_PL: TypedPool<PfSrcNode> = TypedPool::new();
/// `pf_sn_item_pl`.
pub(crate) static PF_SN_ITEM_PL: BoxPool<PfSnItem> = BoxPool::new();
/// `pf_rule_item_pl`.
pub(crate) static PF_RULE_ITEM_PL: BoxPool<PfRuleItem> = BoxPool::new();
/// `pf_queue_pl`.
pub(crate) static PF_QUEUE_PL: TypedPool<PfQueuespec> = TypedPool::new();
/// `pf_anchor_pl`.
pub(crate) static PF_ANCHOR_PL: TypedPool<PfAnchor> = TypedPool::new();
/// The kifs' pool (the C `malloc`s them), made by `pfi_initialize`.
pub(crate) static PFI_KIF_PL: TypedPool<PfiKif> = TypedPool::new();
/// `pfi_addr_pl`.
pub(crate) static PFI_ADDR_PL: TypedPool<PfiDynaddr> = TypedPool::new();
/// `pfr_ktable_pl`.
pub(crate) static PFR_KTABLE_PL: TypedPool<PfrKtable> = TypedPool::new();
/// `pf_state_scrub_pl` (`pf_norm.c`).
pub(crate) static PF_STATE_SCRUB_PL: BoxPool<PfStateScrub> = BoxPool::new();

/// `pf_status`.
pub static PF_STATUS: PfStatus = PfStatus::new();

/// `pf_main_anchor`: the anchor whose ruleset is `pf_main_ruleset`, set once by `pfattach`.
pub(crate) static PF_MAIN_ANCHOR: OnceStatic<PfAnchorRef> = OnceStatic::new();

/// `pf_anchors`: every anchor but the main one, by path (PF).
pub(crate) static PF_ANCHORS: PinTree<PfAnchorGlobal> = PinTree::new();

/// `pfi_ifs`: the interfaces pf knows, by name (PF).
pub(crate) static PFI_IFS: PinTree<PfiIfs> = PinTree::new();

/// `pfi_all`: the kif of `all`, which floating states are bound to; set once by
/// `pfi_initialize`.
pub(crate) static PFI_ALL: OnceStatic<PfiKifRef> = OnceStatic::new();

/// `tree_src_tracking`: the source nodes (PF).
pub(crate) static TREE_SRC_TRACKING: PinTree<PfSrcTree> = PinTree::new();

/// `pfr_ktables`: the tables (PF).
pub(crate) static PFR_KTABLES: PinTree<PfrKtables> = PinTree::new();

/// `pf_queues_active`: the queues of the rule set that runs (PF).
pub(crate) static PF_QUEUES_ACTIVE: PinList<PfQueueEntries> = PinList::new();

/// `pf_queues_inactive`: the open transaction's (PF).
pub(crate) static PF_QUEUES_INACTIVE: PinList<PfQueueEntries> = PinList::new();

/// `pf_pool_limits[PF_LIMIT_MAX]`: the pools' limits, the C's defaults (`pf.c:271-279`);
/// the fragments' and the table entries' are set by [`pf_pool_limits_init`], from the
/// machine's cluster count and memory, as `pfattach` does.
pub(crate) static PF_POOL_LIMITS: [PfPoolLimit; PF_LIMIT_MAX] = [
    PfPoolLimit::new(PFSTATE_HIWAT),
    PfPoolLimit::new(PFSNODE_HIWAT),
    PfPoolLimit::new(0),
    PfPoolLimit::new(PFR_KTABLE_HIWAT),
    PfPoolLimit::new(PFR_KENTRY_HIWAT),
    PfPoolLimit::new(PF_PKTDELAY_MAXPKTS),
    PfPoolLimit::new(PF_ANCHOR_HIWAT),
];

/// `PF_ANCHOR_PL` as `PF_LIMIT_ANCHORS` counts it: the main ruleset's anchor, a static of the
/// C's, is an item of the pool and none of the limit's.
struct PfAnchorLimit;

impl PfLimitedPool for PfAnchorLimit {
    fn set_hardlimit(&self, n: u32) -> Result<(), Errno> {
        PF_ANCHOR_PL.set_hardlimit(n.saturating_add(1))
    }

    fn nout(&self) -> u64 {
        let main = u64::from(PF_MAIN_ANCHOR.get().is_some());
        PF_ANCHOR_PL.nout().saturating_sub(main)
    }
}

/// `PF_LIMIT_SRC_NODES`: how many source nodes there may be. The C's hard limit is the pool's,
/// whose items and nodes are the same; here a node taken off the tree is an item for as long as
/// something holds it, and `pf_status.src_nodes` counts those that track.
pub(crate) struct PfSrcNodeLimit(AtomicU32);

/// The one there is; without limit until `DIOCSETLIMIT` sets one, as the C's pool.
pub(crate) static PF_SRC_NODE_LIMIT: PfSrcNodeLimit = PfSrcNodeLimit(AtomicU32::new(u32::MAX));

impl PfSrcNodeLimit {
    /// Whether another node may come, under `PF_LOCK`.
    pub(crate) fn has_room(&self, _pf: &PfWrite) -> bool {
        PF_STATUS.src_nodes() < self.0.load(Ordering::Relaxed)
    }
}

impl PfLimitedPool for PfSrcNodeLimit {
    fn set_hardlimit(&self, n: u32) -> Result<(), Errno> {
        if self.nout() > u64::from(n) {
            return Err(Errno::EINVAL);
        }
        self.0.store(n, Ordering::Relaxed);
        Ok(())
    }

    fn nout(&self) -> u64 {
        u64::from(PF_STATUS.src_nodes())
    }
}

/// A pool `pf_pool_limits` names: `pool_sethardlimit` and `pr_nout`, what `DIOCSETLIMIT`
/// and `pfattach` ask of it, over pools of different item types.
pub(crate) trait PfLimitedPool: Sync {
    /// `pool_sethardlimit(pp, n, NULL, 0)`.
    fn set_hardlimit(&self, n: u32) -> Result<(), Errno>;
    /// `pp->pr_nout`.
    fn nout(&self) -> u64;
}

impl<T: Send + Sync + 'static> PfLimitedPool for TypedPool<T> {
    fn set_hardlimit(&self, n: u32) -> Result<(), Errno> {
        TypedPool::set_hardlimit(self, n)
    }

    fn nout(&self) -> u64 {
        TypedPool::nout(self)
    }
}

impl<T: Send + 'static> PfLimitedPool for BoxPool<T> {
    fn set_hardlimit(&self, n: u32) -> Result<(), Errno> {
        BoxPool::set_hardlimit(self, n)
    }

    fn nout(&self) -> u64 {
        BoxPool::nout(self)
    }
}

/// `PF_LOCK`'s identity, which every cell of a pf object is keyed to.
pub(super) fn pf_lock_id() -> LockId {
    PF_LOCK.id()
}

/// The bytes of a NUL-terminated name, the whole array when it has no NUL.
pub fn cstr(name: &[u8]) -> &[u8] {
    match name.iter().position(|&b| b == 0) {
        Some(n) => &name[..n],
        None => name,
    }
}

/// A name from userland, checked once to hold a NUL in its `N` bytes (the `strnlen(..) >=
/// sizeof` of `pf_ioctl.c`), with nothing after it, as `strlcpy` into a zeroed member leaves
/// it. What takes one cannot read past it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct PfName<const N: usize>([u8; N]);

impl<const N: usize> PfName<N> {
    /// The name in `a`; `ENAMETOOLONG` when it has no NUL.
    pub fn new(a: &[u8; N]) -> Result<Self, Errno> {
        let len = cstr(a).len();
        if len >= N {
            return Err(Errno::ENAMETOOLONG);
        }
        let mut name = [0; N];
        name[..len].copy_from_slice(&a[..len]);
        Ok(Self(name))
    }

    /// The name without its NUL.
    pub fn as_bytes(&self) -> &[u8] {
        cstr(&self.0)
    }

    /// The array, zero from the NUL on.
    pub fn array(&self) -> &[u8; N] {
        &self.0
    }

    /// Whether there is no name (`name[0] == 0`).
    pub fn is_empty(&self) -> bool {
        self.as_bytes().is_empty()
    }
}

/// `pf_anchor_compare`: `strcmp` of the paths.
fn pf_anchor_compare(a: &PfAnchor, b: &PfAnchor) -> CmpOrdering {
    cstr(&a.path).cmp(cstr(&b.path))
}

/// `pfi_if_compare`: `strncmp` of the names over `IFNAMSIZ`.
fn pfi_if_compare(a: &PfiKif, b: &PfiKif) -> CmpOrdering {
    cstr(&a.pfik_name).cmp(cstr(&b.pfik_name))
}

/// `pfr_ktable_compare`: the names (`strncmp` over `PF_TABLE_NAME_SIZE`), then the anchors.
fn pfr_ktable_compare(a: &PfrKtable, b: &PfrKtable) -> CmpOrdering {
    pfr_table_compare(&a.pfrkt_t, b)
}

/// `pfr_ktable_compare` with a `struct pfr_table` for the first table (the C casts it to a
/// `struct pfr_ktable`, which starts with one).
pub(crate) fn pfr_table_compare(t: &PfrTable, b: &PfrKtable) -> CmpOrdering {
    cstr(&t.pfrt_name)
        .cmp(b.name())
        .then_with(|| cstr(&t.pfrt_anchor).cmp(b.anchor()))
}

/// `pf_src_compare`: the rule (by address, as the C compares the pointers), the type, the
/// family, then the address.
fn pf_src_compare(a: &PfSrcNode, b: &PfSrcNode) -> CmpOrdering {
    pf_src_order(&a.rule, a.type_, a.af, &a.addr, b)
}

/// The same order for a node that is only looked for, against the node `b`.
pub(crate) fn pf_src_order(
    rule: &PfRuleRef,
    type_: u8,
    af: u8,
    addr: &PfAddr,
    b: &PfSrcNode,
) -> CmpOrdering {
    PoolArc::as_ptr(rule)
        .addr()
        .cmp(&PoolArc::as_ptr(&b.rule).addr())
        .then(type_.cmp(&b.type_))
        .then(af.cmp(&b.af))
        .then_with(|| pf_addr_compare(addr, &b.addr, af))
}

/// `pf_addr_compare`: IPv4 by its word, IPv6 by its four words from the last, each an
/// unsigned host word; another family compares equal.
pub(crate) fn pf_addr_compare(a: &PfAddr, b: &PfAddr, af: u8) -> CmpOrdering {
    let words: &[usize] = match af {
        AF_INET => &[0],
        AF_INET6 => &[3, 2, 1, 0],
        _ => &[],
    };
    for &i in words {
        let (x, y) = (a.addr32(i), b.addr32(i));
        if x != y {
            return x.cmp(&y);
        }
    }
    CmpOrdering::Equal
}

/// The 32-bit words of an address of `af`: the first for IPv4, all four for IPv6, none for a
/// family pf does not know.
fn pf_addr_words(af: u8) -> core::ops::Range<usize> {
    match af {
        AF_INET => 0..1,
        AF_INET6 => 0..4,
        _ => 0..0,
    }
}

/// `pf_addr_words` where the C panics on another family.
fn pf_addr_words_or_panic(af: u8) -> core::ops::Range<usize> {
    let words = pf_addr_words(af);
    if words.is_empty() {
        unhandled_af(i32::from(af));
    }
    words
}

/// `pf_match_addr`: whether `a` and `b` are the same address under the mask `m`, or, with
/// `neg`, whether they differ. Addresses of a family pf does not know always differ.
pub(crate) fn pf_match_addr(neg: bool, a: &PfAddr, m: &PfAddr, b: &PfAddr, af: u8) -> bool {
    let mut words = pf_addr_words(af);
    let same = !words.is_empty() && words.all(|i| (a.addr32(i) ^ b.addr32(i)) & m.addr32(i) == 0);
    same != neg
}

/// `pf_addrcpy`: an address of `af` from `src`. An IPv4 address is one word: the rest of
/// `dst` stays as it was, as in the C, whose callers clear what they compare or hash whole.
pub(crate) fn pf_addrcpy(dst: &mut PfAddr, src: &PfAddr, af: u8) {
    for i in pf_addr_words_or_panic(af) {
        dst.set_addr32(i, src.addr32(i));
    }
}

/// `pf_poolmask`: `naddr` takes the network bits (`rmask`) of `raddr` and the host bits of
/// `saddr`.
pub(crate) fn pf_poolmask(
    naddr: &mut PfAddr,
    raddr: &PfAddr,
    rmask: &PfAddr,
    saddr: &PfAddr,
    af: u8,
) {
    for i in pf_addr_words_or_panic(af) {
        let m = rmask.addr32(i);
        naddr.set_addr32(i, (raddr.addr32(i) & m) | (saddr.addr32(i) & !m));
    }
}

/// `pf_addr_inc`: the next address, from the last word up while it carries; the address
/// after the last is the first.
pub(crate) fn pf_addr_inc(addr: &mut PfAddr, af: u8) {
    for i in pf_addr_words_or_panic(af).rev() {
        let (v, carry) = u32::from_be(addr.addr32(i)).overflowing_add(1);
        addr.set_addr32(i, v.to_be());
        if !carry {
            break;
        }
    }
}

/// `pfattach`'s part of the limits: the fragments' from the cluster count
/// (`PFFRAG_FRENT_HIWAT`, `NMBCLUSTERS / 16`), and the table entries' lowered on a machine
/// of 100 MB or less (`PFR_KENTRY_HIWAT_SMALL`).
pub(crate) fn pf_pool_limits_init(nmbclusters: u32, small_memory: bool) {
    let frags = &PF_POOL_LIMITS[PF_LIMIT_FRAGS];
    frags.limit.store(nmbclusters / 16, Ordering::Relaxed);
    frags.limit_new.store(nmbclusters / 16, Ordering::Relaxed);
    if small_memory {
        PF_POOL_LIMITS[PF_LIMIT_TABLE_ENTRIES]
            .limit
            .store(PFR_KENTRY_HIWAT_SMALL, Ordering::Relaxed);
    }
}

/// `pf_rm_rule`'s and `DIOCADDRULE`'s index part: `r` at the tail of `q`, the queue's
/// reference parked (the C's queue holds the rule's one pointer; one atomic add).
pub fn pf_rule_link(pf: &mut PfWrite, q: &PinList<PfRuleEntries>, r: &PfRuleRef) {
    PoolArc::park(r);
    q.insert_tail(&mut **pf, r.as_pin());
}

/// `pf_rm_rule`'s unlink: `r` off `q` with its `skip[]` cleared (a detached rule is never
/// walked, and a chain of detached rules held by one state never drops recursively), the
/// queue's reference given back. The last handle when the queue's was the last, for the
/// caller to drop once it no longer reads `r`. `r` is a handle the caller holds: a rule a
/// borrow of `q` lends cannot be named across the witness's `&mut` (`PoolArc::from_ref`
/// first, a count pair the C does not take).
pub(crate) fn pf_rule_unlink(
    pf: &mut PfWrite,
    q: &PinList<PfRuleEntries>,
    r: &PfRuleRef,
) -> Option<PfRuleRef> {
    for s in &r.skip {
        drop(s.get_mut(&mut **pf).take());
    }
    q.remove(&mut **pf, r);
    PoolArc::drop_parked(r)
}

/// `EBUSY` from a pool made already is a second call's (a test's): the pool stays.
pub(crate) fn made(r: Result<(), Errno>) -> Result<(), Errno> {
    match r {
        Ok(()) | Err(Errno::EBUSY) => Ok(()),
        Err(e) => Err(e),
    }
}

/// The fifteen `pool_init`s that `pfattach` writes itself (`pf_ioctl.c:203-233`), in its order,
/// which `vmstat -m` shows: each pool is listed as it was made. Each is at `IPL_SOFTNET`. A
/// second call leaves them as they are.
pub fn pf_pools_init() -> Result<(), Errno> {
    made(PF_RULE_PL.init_recorded(IPL_SOFTNET, 0, "pfrule"))?;
    made(PF_SRC_TREE_PL.init_recorded(IPL_SOFTNET, 0, "pfsrctr"))?;
    made(PF_SN_ITEM_PL.init(IPL_SOFTNET, 0, "pfsnitem"))?;
    made(PF_STATE_PL.init_recorded_aligned(IPL_SOFTNET, 0, "pfstate", CACHELINESIZE))?;
    made(PF_STATE_KEY_PL.init_recorded_aligned(IPL_SOFTNET, 0, "pfstkey", CACHELINESIZE))?;
    made(PF_STATE_ITEM_PL.init(IPL_SOFTNET, 0, "pfstitem"))?;
    made(PF_RULE_ITEM_PL.init(IPL_SOFTNET, 0, "pfruleitem"))?;
    made(PF_QUEUE_PL.init_recorded(IPL_SOFTNET, 0, "pfqueue"))?;
    pf_tag_init()?;
    made(PF_PKTDELAY_PL.init_recorded(IPL_SOFTNET, 0, "pfpktdelay"))?;
    made(PF_ANCHOR_PL.init_recorded(IPL_SOFTNET, 0, "pfanchor"))?;

    made(PF_STATELIM_PL.init_recorded(IPL_SOFTNET, 0, "pfstlim"))?;
    made(PF_SOURCELIM_PL.init_recorded(IPL_SOFTNET, 0, "pfsrclim"))?;
    made(PF_SOURCE_PL.init_recorded(IPL_SOFTNET, 0, "pfsrc"))?;
    made(PF_STATE_LINK_PL.init(IPL_SOFTNET, 0, "pfslink"))?;

    pf_pool_limit_set(PF_LIMIT_STATES, &PF_STATE_PL);
    pf_pool_limit_set(PF_LIMIT_SRC_NODES, &PF_SRC_NODE_LIMIT);
    pf_pool_limit_set(PF_LIMIT_ANCHORS, &PfAnchorLimit);
    pf_pool_limit_set(PF_LIMIT_PKTDELAY_PKTS, &PF_PKTDELAY_PL);
    Ok(())
}

/// `pf_pool_limits[i].pp`, the C's static initialiser: set once by who makes the pool; a
/// second call keeps the first.
pub(crate) fn pf_pool_limit_set(i: usize, pp: &'static dyn PfLimitedPool) {
    if PF_POOL_LIMITS[i].pp.set(pp).is_err() {
        // Set already, by an earlier `pfattach` of the tests: the same pool.
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use super::*;
    use crate::net::pf::pfvar_priv::pf_lock;
    use crate::net::pf::pfvar_priv::testpf::{self, rule};

    #[test]
    fn a_name_from_userland_ends_inside_its_field() {
        assert_eq!(PfName::new(b"abcd").err(), Some(Errno::ENAMETOOLONG));
        let n = PfName::new(b"abc\0").unwrap();
        assert_eq!((n.as_bytes(), n.is_empty()), (&b"abc"[..], false));
        // What follows the NUL is not kept.
        let n = PfName::new(b"\0bcd").unwrap();
        assert_eq!((n.array(), n.is_empty()), (&[0; 4], true));
    }

    #[test]
    fn the_limits_are_the_cs_defaults() {
        // The process's: the device's tests change them, and put them back at their end.
        let _t = testpf::setup();
        let want = [
            PFSTATE_HIWAT,
            PFSNODE_HIWAT,
            0,
            PFR_KTABLE_HIWAT,
            PFR_KENTRY_HIWAT,
            PF_PKTDELAY_MAXPKTS,
            PF_ANCHOR_HIWAT,
        ];
        for (l, w) in PF_POOL_LIMITS.iter().zip(want).skip(3) {
            assert_eq!(l.limit.load(Ordering::Relaxed), w);
            assert_eq!(l.limit_new.load(Ordering::Relaxed), w);
        }
        assert_eq!(
            PF_POOL_LIMITS[PF_LIMIT_STATES]
                .limit
                .load(Ordering::Relaxed),
            100_000
        );
        assert_eq!(
            PF_POOL_LIMITS[PF_LIMIT_SRC_NODES]
                .limit
                .load(Ordering::Relaxed),
            10_000
        );
        assert_eq!(
            PF_POOL_LIMITS[PF_LIMIT_ANCHORS]
                .limit
                .load(Ordering::Relaxed),
            512
        );
        pf_pool_limits_init(256 * 1024, false);
        assert_eq!(
            PF_POOL_LIMITS[PF_LIMIT_FRAGS].limit.load(Ordering::Relaxed),
            16384
        );
        assert_eq!(
            PF_POOL_LIMITS[PF_LIMIT_TABLE_ENTRIES]
                .limit
                .load(Ordering::Relaxed),
            PFR_KENTRY_HIWAT
        );
    }

    /// `pf_pool_limits`' defaults (`pf.c:271-279`) and indices, and the small-memory table
    /// entries' limit (`pf_ioctl.c:246-248`), against `<net/pfvar.h>`. The fragments' is
    /// `NMBCLUSTERS / 16`, the machine's, set by [`pf_pool_limits_init`].
    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn pool_limit_defaults_match_the_c_header() {
        let defs = crate::reftest::defines("sys/net/pfvar.h");
        let want = |name: &str| {
            crate::reftest::int(&defs, name).unwrap_or_else(|| panic!("{name} not in pfvar.h"))
        };
        // The indices are an `enum` (`pfvar.h:136-138`), not `#define`s: their order.
        let text =
            std::fs::read_to_string(crate::reftest::openbsd_src().join("sys/net/pfvar.h")).unwrap();
        let start = text.find("PF_LIMIT_STATES,").unwrap();
        let end = start + text[start..].find('}').unwrap();
        let order: Vec<&str> = text[start..end].split(',').map(str::trim).collect();
        let want_idx = |name: &str| {
            let i = order.iter().position(|n| *n == name);
            i64::try_from(i.unwrap_or_else(|| panic!("{name} not in the enum"))).unwrap()
        };
        for (i, idx, name) in [
            (PF_LIMIT_STATES, "PF_LIMIT_STATES", "PFSTATE_HIWAT"),
            (PF_LIMIT_SRC_NODES, "PF_LIMIT_SRC_NODES", "PFSNODE_HIWAT"),
            (PF_LIMIT_TABLES, "PF_LIMIT_TABLES", "PFR_KTABLE_HIWAT"),
            (
                PF_LIMIT_TABLE_ENTRIES,
                "PF_LIMIT_TABLE_ENTRIES",
                "PFR_KENTRY_HIWAT",
            ),
            (
                PF_LIMIT_PKTDELAY_PKTS,
                "PF_LIMIT_PKTDELAY_PKTS",
                "PF_PKTDELAY_MAXPKTS",
            ),
            (PF_LIMIT_ANCHORS, "PF_LIMIT_ANCHORS", "PF_ANCHOR_HIWAT"),
        ] {
            assert_eq!(i64::try_from(i).unwrap(), want_idx(idx), "{idx}");
            let l = &PF_POOL_LIMITS[i];
            assert_eq!(
                i64::from(l.limit_new.load(Ordering::Relaxed)),
                want(name),
                "{name}"
            );
        }
        assert_eq!(
            i64::try_from(PF_LIMIT_FRAGS).unwrap(),
            want_idx("PF_LIMIT_FRAGS")
        );
        assert_eq!(
            i64::try_from(PF_LIMIT_MAX).unwrap(),
            want_idx("PF_LIMIT_MAX")
        );
        assert_eq!(
            i64::from(PFR_KENTRY_HIWAT_SMALL),
            want("PFR_KENTRY_HIWAT_SMALL")
        );
    }

    /// The status words pf writes under `PF_LOCK`: the ids handed out in order and wrapping
    /// as the C's `u_int64_t`, the state and source node counts up and down.
    #[test]
    fn the_status_counts_change_under_pf_lock() {
        let _turn = testpf::setup();
        let pf = pf_lock();
        let (id, states, nodes) = (
            PF_STATUS.stateid(),
            PF_STATUS.states(),
            PF_STATUS.src_nodes(),
        );
        PF_STATUS.set_stateid(&pf, 5 << 32);
        assert_eq!(PF_STATUS.stateid_next(&pf), 5 << 32);
        assert_eq!(PF_STATUS.stateid_next(&pf), (5 << 32) + 1);
        assert_eq!(PF_STATUS.stateid(), (5 << 32) + 2);
        PF_STATUS.set_stateid(&pf, u64::MAX);
        assert_eq!(PF_STATUS.stateid_next(&pf), u64::MAX);
        assert_eq!(PF_STATUS.stateid(), 0);
        PF_STATUS.set_stateid(&pf, id);
        PF_STATUS.states_inc(&pf);
        assert_eq!(PF_STATUS.states(), states.wrapping_add(1));
        PF_STATUS.states_dec(&pf);
        assert_eq!(PF_STATUS.states(), states);
        PF_STATUS.src_nodes_inc(&pf);
        assert_eq!(PF_STATUS.src_nodes(), nodes.wrapping_add(1));
        PF_STATUS.src_nodes_dec(&pf);
        assert_eq!(PF_STATUS.src_nodes(), nodes);
    }

    /// A rule's `states_cur` is written under `PF_LOCK` and read with no witness, as the
    /// purge's scan reads it (`pf_state_expires`, `pf.c:2025`).
    #[test]
    fn a_rule_s_states_are_counted_under_pf_lock_and_read_without_it() {
        let _turn = testpf::setup();
        let r = testpf::rule();
        assert_eq!(r.states_cur(), 0);
        let pf = pf_lock();
        r.states_inc(&pf);
        r.states_inc(&pf);
        r.states_dec(&pf);
        drop(pf);
        assert_eq!(r.states_cur(), 1);
    }

    #[test]
    fn a_rule_expires_once() {
        let _turn = testpf::setup();
        let r = rule();
        assert!(!r.is_expired());
        assert!(r.set_expired());
        assert!(!r.set_expired(), "the CAS is won once");
        assert!(r.is_expired());
    }

    #[test]
    fn unlinking_a_rule_clears_its_skip_steps() {
        let _turn = testpf::setup();
        let rs = PfRuleset::new();
        let q = &rs.queues[0];
        let (a, b) = (rule(), rule());
        let mut pf = pf_lock();
        pf_rule_link(&mut pf, q, &a);
        pf_rule_link(&mut pf, q, &b);
        *a.skip[PF_SKIP_IFP].get_mut(&mut *pf) = Some(b.clone());
        // The walk, as 5g1's: a jump is a load through the slot.
        let first = q.first(&*pf).unwrap();
        let jumped = first.skip[PF_SKIP_IFP].get(&*pf).as_deref().unwrap();
        assert!(core::ptr::eq(jumped, &*b));
        assert_eq!(PoolArc::count(&b), 3, "the test's, the queue's, a's skip");
        assert!(pf_rule_unlink(&mut pf, q, &a).is_none(), "the test holds a");
        assert!(a.skip[PF_SKIP_IFP].get(&*pf).is_none());
        assert_eq!(PoolArc::count(&b), 2);
        assert!(pf_rule_unlink(&mut pf, q, &b).is_none());
        drop(pf);
        assert_eq!(PoolArc::count(&a), 1);
    }

    #[test]
    fn a_long_queue_torn_down_with_one_rule_held() {
        let _turn = testpf::setup();
        let rs = PfRuleset::new();
        let q = &rs.queues[1];
        let rules: Vec<PfRuleRef> = (0..10_000).map(|_| rule()).collect();
        let before = PF_RULE_PL.nout();
        let mut pf = pf_lock();
        for r in &rules {
            pf_rule_link(&mut pf, q, r);
        }
        // Every rule's skip steps chain to the next one, as pf_calc_skip_steps can.
        for w in rules.windows(2) {
            for s in &w[0].skip {
                *s.get_mut(&mut *pf) = Some(w[1].clone());
            }
        }
        drop(pf);
        // A state holds one rule in the middle of the chain.
        let held = rules[5000].clone();
        drop(rules);
        let mut pf = pf_lock();
        while let Some(first) = q.first(&*pf) {
            let r = PoolArc::from_ref(first).unwrap();
            drop(pf_rule_unlink(&mut pf, q, &r));
        }
        drop(pf);
        assert_eq!(
            PF_RULE_PL.nout(),
            before - 9_999,
            "only the held rule is left"
        );
        assert!(held.skip.iter().all(|s| s.get(&*pf_lock()).is_none()));
        drop(held);
        assert_eq!(PF_RULE_PL.nout(), before - 10_000);
    }

    #[test]
    fn the_trees_order_as_the_c() {
        let mut a = PfAddr::default();
        let mut b = PfAddr::default();
        a.set_addr32(0, 1);
        b.set_addr32(0, 2);
        assert_eq!(pf_addr_compare(&a, &b, AF_INET), CmpOrdering::Less);
        a.set_addr32(3, 9);
        assert_eq!(
            pf_addr_compare(&a, &b, AF_INET6),
            CmpOrdering::Greater,
            "word 3 first"
        );
        assert_eq!(pf_addr_compare(&a, &b, 0), CmpOrdering::Equal);
        assert_eq!(cstr(b"em0\0\0"), b"em0");
        assert_eq!(cstr(b"abc"), b"abc");
    }

    fn v4(a: [u8; 4]) -> PfAddr {
        let mut x = PfAddr::default();
        x.addr8[..4].copy_from_slice(&a);
        x
    }

    fn v6(w: [u16; 8]) -> PfAddr {
        let mut x = PfAddr::default();
        for (i, v) in w.iter().enumerate() {
            x.addr8[2 * i..2 * i + 2].copy_from_slice(&v.to_be_bytes());
        }
        x
    }

    /// `pf_match_addr` over both families, the mask and the negation; a family pf does not
    /// know matches only negated.
    #[test]
    fn addresses_match_under_a_mask() {
        let m24 = v4([255, 255, 255, 0]);
        let m0 = v4([0, 0, 0, 0]);
        let m32 = v4([255, 255, 255, 255]);
        let a = v4([10, 1, 2, 3]);
        for (b, m, want) in [
            (v4([10, 1, 2, 200]), m24, true),
            (v4([10, 1, 3, 3]), m24, false),
            (v4([10, 1, 2, 3]), m32, true),
            (v4([10, 1, 2, 4]), m32, false),
            (v4([192, 168, 0, 1]), m0, true),
        ] {
            assert_eq!(pf_match_addr(false, &a, &m, &b, AF_INET), want);
            assert_eq!(pf_match_addr(true, &a, &m, &b, AF_INET), !want);
        }
        // Masks that end inside a byte: the last bit they cover, then the first they do not.
        for (m, last, first) in [
            ([128, 0, 0, 0], [138, 1, 2, 3], [74, 1, 2, 3]),
            ([255, 255, 255, 254], [10, 1, 2, 1], [10, 1, 2, 2]),
        ] {
            assert!(!pf_match_addr(false, &a, &v4(m), &v4(last), AF_INET));
            assert!(pf_match_addr(false, &a, &v4(m), &v4(first), AF_INET));
        }
        // IPv4 reads the first word only.
        let mut junk = v4([10, 1, 2, 3]);
        junk.set_addr32(3, 77);
        let ones = v6([0xffff; 8]);
        assert!(pf_match_addr(false, &a, &ones, &junk, AF_INET));
        assert!(!pf_match_addr(false, &a, &ones, &junk, AF_INET6));

        let base = [0x2001, 0xdb8, 1, 2, 3, 4, 5, 6];
        let a = v6(base);
        for i in 0..8 {
            let mut w = base;
            w[i] ^= 1;
            let b = v6(w);
            assert!(!pf_match_addr(false, &a, &ones, &b, AF_INET6), "word {i}");
            let m64 = v6([0xffff, 0xffff, 0xffff, 0xffff, 0, 0, 0, 0]);
            assert_eq!(pf_match_addr(false, &a, &m64, &b, AF_INET6), i >= 4);
        }
        // /1, /33 and /127: the last bit covered differs, then the first that is not.
        let mask = |bits: usize| {
            let mut m = PfAddr::default();
            for i in 0..bits {
                m.addr8[i / 8] |= 0x80 >> (i % 8);
            }
            m
        };
        for bits in [1, 33, 127] {
            for (bit, want) in [(bits - 1, false), (bits, true)] {
                let mut b = a;
                b.addr8[bit / 8] ^= 0x80 >> (bit % 8);
                let got = pf_match_addr(false, &a, &mask(bits), &b, AF_INET6);
                assert_eq!(got, want, "/{bits}, bit {bit}");
            }
        }
        assert!(!pf_match_addr(false, &a, &m0, &a, 0));
        assert!(pf_match_addr(true, &a, &m0, &a, 0));
    }

    /// `pf_addrcpy` and `pf_poolmask` write the family's words and no other.
    #[test]
    fn copies_and_pool_masks_write_the_familys_words() {
        let src = v6([1, 2, 3, 4, 5, 6, 7, 8]);
        let old = v6([0xa; 8]);
        let mut d = old;
        pf_addrcpy(&mut d, &src, AF_INET);
        assert_eq!(d, v6([1, 2, 0xa, 0xa, 0xa, 0xa, 0xa, 0xa]));
        pf_addrcpy(&mut d, &src, AF_INET6);
        assert_eq!(d, src);

        let mut n = old;
        pf_poolmask(
            &mut n,
            &v4([192, 0, 2, 0]),
            &v4([255, 255, 255, 240]),
            &v4([10, 9, 8, 0x77]),
            AF_INET,
        );
        assert_eq!(n.addr8[..4], [192, 0, 2, 7]);
        assert_eq!(n.addr8[4..], old.addr8[4..]);
        pf_poolmask(
            &mut n,
            &v6([0x2001, 0xdb8, 0xffff, 0xffff, 0, 0, 0, 0]),
            &v6([0xffff, 0xffff, 0xff00, 0, 0, 0, 0, 0]),
            &v6([9, 9, 0x1234, 4, 5, 6, 7, 8]),
            AF_INET6,
        );
        assert_eq!(n, v6([0x2001, 0xdb8, 0xff34, 4, 5, 6, 7, 8]));
    }

    /// `pf_addr_inc` in host order, the carry through every word, the last address back to
    /// the first.
    #[test]
    fn the_next_address_carries() {
        for (a, want) in [
            ([10, 0, 0, 1], [10, 0, 0, 2]),
            ([10, 0, 0, 255], [10, 0, 1, 0]),
            ([10, 255, 255, 255], [11, 0, 0, 0]),
            ([255, 255, 255, 255], [0, 0, 0, 0]),
        ] {
            let mut x = v4(a);
            x.set_addr32(1, 5);
            pf_addr_inc(&mut x, AF_INET);
            assert_eq!((x.addr8[..4].to_vec(), x.addr32(1)), (want.to_vec(), 5));
        }
        const F: u16 = 0xffff;
        for (a, want) in [
            ([1, 2, 3, 4, 5, 6, 7, 8], [1, 2, 3, 4, 5, 6, 7, 9]),
            ([1, 2, 3, 4, 5, 6, 7, F], [1, 2, 3, 4, 5, 6, 8, 0]),
            ([1, 2, 3, 4, 5, 6, F, F], [1, 2, 3, 4, 5, 7, 0, 0]),
            ([1, 2, 3, 4, F, F, F, F], [1, 2, 3, 5, 0, 0, 0, 0]),
            ([1, 2, F, F, F, F, F, F], [1, 3, 0, 0, 0, 0, 0, 0]),
            ([F; 8], [0; 8]),
        ] {
            let mut x = v6(a);
            pf_addr_inc(&mut x, AF_INET6);
            assert_eq!(x, v6(want), "{a:x?}");
        }
    }

    #[test]
    #[should_panic(expected = "unhandled af 0")]
    fn a_copy_of_an_unknown_family_panics() {
        pf_addrcpy(&mut PfAddr::default(), &PfAddr::default(), 0);
    }

    fn table(name: &[u8], anchor: &[u8]) -> PfrTable {
        let mut t = PfrTable::zeroed();
        t.pfrt_name[..name.len()].copy_from_slice(name);
        t.pfrt_anchor[..anchor.len()].copy_from_slice(anchor);
        t
    }

    fn ktable(t: &PfrTable) -> PfrKtableRef {
        PFR_KTABLE_PL
            .get_homed(hal::mem::pool::PR_NOWAIT, || PfrKtable::new(t))
            .unwrap()
    }

    /// The tables' tree: the name first, then the anchor, each up to its NUL.
    #[test]
    fn tables_order_by_name_then_anchor() {
        let _turn = testpf::setup();
        let order = [
            table(b"a", b"z"),
            table(b"a1", b""),
            table(b"b", b""),
            table(b"b", b"x"),
            table(b"b", b"x/y"),
        ];
        let kts: Vec<PfrKtableRef> = order.iter().map(ktable).collect();
        for (i, a) in kts.iter().enumerate() {
            for (j, b) in kts.iter().enumerate() {
                assert_eq!(pfr_ktable_compare(a, b), i.cmp(&j), "{i} {j}");
            }
        }
        assert_eq!((kts[4].name(), kts[4].anchor()), (&b"b"[..], &b"x/y"[..]));
        // `pfr_create_ktable`'s weights: a round of `pfr_pool_get` starts at 1, not 0.
        let weights = (kts[4].pfrkt_gcdweight.get(), kts[4].pfrkt_maxweight.get());
        assert_eq!(weights, (0, 1));
    }

    /// What the packet path counts without `PF_LOCK` loses no update, and a table's root is
    /// set once.
    #[test]
    fn a_tables_shared_counts_are_exact_and_its_root_is_set_once() {
        const N: i32 = 20_000;
        let _turn = testpf::setup();
        let nout = PFR_KTABLE_PL.nout();
        let (kt, root, other) = (
            ktable(&table(b"t", b"a")),
            ktable(&table(b"t", b"")),
            ktable(&table(b"t", b"")),
        );
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    for _ in 0..N {
                        kt.pfrkt_cnt.fetch_add(1, Ordering::Relaxed);
                        kt.pfrkt_packets[1][2].fetch_add(1, Ordering::Relaxed);
                        kt.pfrkt_bytes[0][3].fetch_add(3, Ordering::Relaxed);
                    }
                });
            }
        });
        assert_eq!(kt.pfrkt_cnt.load(Ordering::Relaxed), 4 * N);
        assert_eq!(kt.pfrkt_packets[1][2].load(Ordering::Relaxed), 80_000);
        assert_eq!(kt.pfrkt_bytes[0][3].load(Ordering::Relaxed), 240_000);
        assert_eq!(kt.pfrkt_packets[0][2].load(Ordering::Relaxed), 0);

        assert!(kt.pfrkt_root.set(root.clone()).is_ok());
        assert!(kt.pfrkt_root.set(other).is_err());
        assert!(PoolArc::ptr_eq(kt.pfrkt_root.get().unwrap(), &root));
        assert_eq!(PoolArc::count(&root), 2);
        // The table's handle of its root goes with the table.
        drop(kt);
        assert_eq!(PoolArc::count(&root), 1);
        drop(root);
        assert_eq!(PFR_KTABLE_PL.nout(), nout);
    }

    /// A pool starts on its rule's interface and weight; `pfr_pool_get` changes both under
    /// `PF_LOCK`, and the rule's own interface stays.
    #[test]
    fn a_pools_kif_and_weight_change_under_pf_lock() {
        let _turn = testpf::setup();
        let (em0, em1) = (testpf::kif("em0"), testpf::kif("em1"));
        let p = PfPool::new(PfAddrHandle::None, Some(em0.clone()), 7);
        assert_eq!(PoolArc::count(&em0), 3);
        let mut pf = pf_lock();
        let run = p.run.get_mut(&mut *pf);
        assert_eq!((run.weight.get(), run.curweight.get()), (7, 0));
        assert!(PoolArc::ptr_eq(run.kif.get_mut().as_ref().unwrap(), &em0));
        run.weight.set(3);
        drop(run.kif.replace(Some(em1.clone())));
        assert_eq!((PoolArc::count(&em0), PoolArc::count(&em1)), (2, 2));
        assert!(PoolArc::ptr_eq(p.kif.as_ref().unwrap(), &em0));
        drop(pf);
        drop(p);
        assert_eq!((PoolArc::count(&em0), PoolArc::count(&em1)), (1, 1));
    }

    /// The interface of the last pick: the pick's while pf has it, none for a pick with none,
    /// and the rule's own before the first pick and once the picked one is gone.
    #[test]
    fn a_pools_choice_is_an_interface_pf_has() {
        let _turn = testpf::setup();
        let (own, picked) = (testpf::TreeKif::new("em0"), testpf::TreeKif::new("em1"));
        let p = PfPool::new(PfAddrHandle::None, Some(own.clone()), 0);
        let pick = |kif| drop(p.run.get(&*pf_lock()).kif.replace(kif));
        let is = |kif: &PfiKifRef| {
            let got = p.chosen_kif(&pf_lock()).unwrap();
            assert!(PoolArc::ptr_eq(&got, kif));
        };
        is(&own);
        pick(Some(picked.clone()));
        is(&picked);
        is(&picked);
        pick(None);
        assert!(p.chosen_kif(&pf_lock()).is_none());

        // The last count on the picked one goes, and an interface of its name comes back.
        pick(Some(picked.clone()));
        drop(picked);
        let again = testpf::TreeKif::new("em1");
        is(&own);
        // For good: the dead one's handle went with the answer.
        is(&own);
        assert_eq!(PoolArc::count(&again), 2);
    }
}
/* </TESTS> */

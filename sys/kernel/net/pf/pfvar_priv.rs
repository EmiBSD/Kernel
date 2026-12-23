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
 * Copyright (c) 2016 Alexander Bluhm <bluhm@openbsd.org>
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
//! `<net/pfvar_priv.h>`: pf's kernel-private objects (N8.5a): the locks of pf's data and the
//! witnesses that open it; the state, its keys, its items and limiter links, the three
//! indices of the state table (the keys' tree, `tree_id`, the state list), the limiters and
//! their pools. `struct pf_pdesc` is `pd.rs`'s (N8.5e); the anchor stack is its only user's,
//! the rule walk (`rule_eval.rs`, N8.5g1).
//!
//! Upstream: sys/net/pfvar_priv.h @ 3ce1f3f79392
//! LZ: sys/net/pfvar_priv.rs@e8249449d905
//!
//! The lock order is the C's (`pfvar_priv.h`, above `struct pf_state_list`): `KERNEL_LOCK`,
//! `NET_LOCK`, the state list's links ([`PF_STATE_LIST_RWL`]), [`PF_LOCK`], [`PF_STATE_LOCK`],
//! the state list's ends ([`PF_STATE_LIST_MTX`]). Every member of pf's objects lives in a cell
//! keyed to the lock the C names for it, and opens with that lock's witness; the legend, member
//! by member, is the `## Redesign` of each object's type.
//!
//! ## Deviations
//! - The `kstat(4)` members of the limiters (`pfstlim_ks`, `pfsrlim_ks`) are left out: kstat is
//!   not configured (`NKSTAT` 0), so they would always be NULL (LZ's deviation, kept). So is
//!   their `pc_lock`, whose generation only `kstat`'s readers read: every writer of a
//!   limiter's run state holds `PF_LOCK` (`pf.c:2122-2157, 4627-4747, 5304-5457`).
//! - `state_flags` is `[M]` in the C's legend (`pfvar_priv.h:174`), but one of its writers after
//!   the state is shared, `pf_remove_divert_state`'s `PFSTATE_INP_UNLINKED` (`pf.c:2187-2228`,
//!   the `|=` at `pf.c:2225`), holds
//!   `PF_LOCK` and the state lock exclusive, not `mtx`: kept as the C's. The others
//!   (`PFSTATE_NOSYNC` of `pf_states_clr` and of pfsync's `CLR` and `DEL`,
//!   `if_pfsync.c:2791, 3204, 3236`) hold those two, and pfsync's `mtx` besides, which adds
//!   nothing.
//!   [`PfState::or_state_flags`] takes that hold's witness ([`StWrite`]); every other write
//!   is the creator's, before the state is shared (`pf.c:1829, 5163-5180`,
//!   `if_pfsync.c:1661, 1677`), through [`PfState::new`] and [`PfState::new_state_flags`].
//!
//! ## Redesign
//! - `PF_LOCK()`/`PF_UNLOCK()` are [`pf_lock`], which returns the witness [`PfWrite`]; its drop
//!   is the unlock. `PF_STATE_ENTER_WRITE()` is [`PfWrite::state_write`], which borrows the
//!   `PfWrite` mutably and lends it back ([`StWrite::pf_mut`], [`StWrite::split`]), so the
//!   state lock is taken exclusively only under `PF_LOCK` (every C site does: `pf.c:1315,
//!   2203, 2345`, `pf_ioctl.c:1853-1854`) and `PF_LOCK`'s cells still change in that hold
//!   (`pf_remove_state`'s `linkage` and limiter lists, `pf.c:2108-2171`), and
//!   `PF_STATE_ENTER_READ()` is [`pf_state_read`]. The
//!   `PF_ASSERT_LOCKED()` family are the witnesses' types: a function that needs a lock takes
//!   its witness, and the compiler makes the C's run-time assertion (`rw_status`) a type check.
//! - LZ's `PfGlobal<T>` (a newtype with a blanket `Sync`, one per static) has no equivalent:
//!   each of pf's statics is a cell on its lock (`hal`'s `Guarded`, `ExclGuarded`, `Mutexed`).
//! - The state list's two locks are statics of their own here (LZ: members of `PfStateList`), so
//!   the cells and the queue (`hal`'s `PinQueue`, bound to both at its first use) name them.
//! - Every object a state can name is a counted pool item (`PoolArc`, `pool_home!`, a
//!   `Pf*Ref` alias), and every index that names one holds a parked reference of it
//!   (`PoolArc::park` at insert, `PoolArc::drop_parked` at removal): the C takes a key out of
//!   its tree and marks it removed while packets and pcbs still hold it (`pf.c:1141-1146`),
//!   and its memory goes at the last handle, as the C's at the last `pf_state_key_unref`.
//!
//! The legend (ST is [`PF_STATE_LOCK`], PF [`PF_LOCK`], "none" a member the C writes with no
//! lock: a `Relaxed` load and store, the C's lost updates, never `fetch_add`):
//! - `pf_state` ([`PfState`]): `id`, `creatorid` relaxed words (`pf_state_insert` assigns
//!   them after allocation, `pf.c:1337-1340`, before `tree_id`; the tree's comparator reads
//!   them); the C's other `[I]` members are `conf` ([`PfStateConf`], plain); `rule`,
//!   `anchor`, `natrule`, `kif` handles and `match_rules` an owned list, all given to the
//!   constructor (the C's creator sets them before the state is shared); `rt` with `rt_addr`
//!   and `src_nodes` set once by the creator after it ([`PfState::set_rt`],
//!   [`PfState::set_src_nodes`]: `pf_create_state` takes the state's item first, `pf.c:5154`,
//!   and maps its route and links its nodes later, `:5274-5290`), one load-acquire a read;
//!   `entry_list` a `PinEntry` of [`PF_STATE_LIST`] (\[L\]), `entry_id` a
//!   `PinTreeEntry` of [`TREE_ID`] (ST), the C's `gc_list` (\[g\]) no member: the purge's
//!   collected states, at most 64, are a local array of handles; `src`, `dst` relaxed words
//!   (`pf_tcp_track` writes them under ST shared); `key[2]` set once each by
//!   `pf_state_key_attach` (`OnceStatic`: one load-acquire a read where the C's is a plain
//!   load); `packets`, `bytes`, `expire`, `if_index_in`, `if_index_out` none; `timeout` and `state_flags` private relaxed
//!   words read with no lock (a lock on every read would be above the C), given their first
//!   values by the constructor, `timeout` changed only under the state's own `mtx`, private
//!   and entered only by [`PfState::mtx_enter`], whose guard ([`PfStateMtx`]) names its
//!   state and alone has [`PfStateMtx::update_timeout`] and [`PfStateMtx::set_unlinked`],
//!   which never move a state out of `PFTM_UNLINKED` (so a guard of another state's mutex
//!   cannot reach the word: a type, not a `diagnostic` check) and `state_flags` only by
//!   [`PfState::or_state_flags`]
//!   (the deviation above); `refcnt` the handle's
//!   count; `half_open`, which the C has not, whether `states_halfopen` counts the state
//!   (`docs/OPENBSD_BUGS.md` 930); `linkage` an owned list on PF; the pfsync members `sync`
//!   ([`PfStateSync`]) and `sync_list`.
//! - `pf_state_key` ([`PfStateKey`]): the compare members plain (the tree's key, set before
//!   the key is shared); `sk_entry` (ST); `sk_states` an owned list of [`PfStateItem`]s
//!   (ST: changed exclusive, walked shared); `sk_reverse` `hal`'s `ArcSlot` (the C's
//!   `atomic_cas_ptr` under ST shared; one handle per filled slot, where the C counts a
//!   key linked to itself twice); `sk_inp` a cell of [`PF_INP`] with `sk_inp_set` for the
//!   C's lock-free `READ_ONCE`; `sk_removed` a relaxed flag; `sk_refcnt` the handle's count.
//! - `pf_state_item` ([`PfStateItem`]): a `PoolBox` its key's list owns; `si_st` a counted
//!   handle, the C's `pf_state_ref`.
//! - `pf_state_link` ([`PfStateLink`]): a `PoolBox` its state's `linkage` owns, a second
//!   membership on its limiter's or source's `SecondaryList` (PF); `pfl_state` a counted
//!   handle (one count pair the C does not take, so a limiter's walk can hold its states),
//!   the cycle broken by `pf_remove_state`'s unwiring, which the C asserts before the last
//!   unref (`pf.c:9104`). What N8.5e must keep, with no code here yet: `pf_free_state`
//!   checks `linkage` empty, and `pf_create_state` unwires the links it made on every failure
//!   path (`pf.c:5304-5471`); a link left is a cycle (the link's state handle, the state's
//!   list owning the link) whose memory is never given back.
//! - The limiters ([`PfStatelim`], [`PfSourcelim`], [`PfSource`]): counted items in their
//!   id, name and address trees and their lists (PF); the ids and a source's address `[I]`;
//!   the names relaxed bytes (a merge rewrites an active limiter's name, never one on a name
//!   tree, `pf_ioctl.c:1123`); the configuration and the run state one cell of PF each
//!   (`run`), since a commit merges a new configuration into the active limiter in place.

use core::cell::Cell;
use core::cmp::Ordering as CmpOrdering;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use hal::cpu::intr::{IPL_NET, IPL_NONE, IPL_SOFTNET};
use hal::ds::owned::{OwnedEntry, OwnedList, SecondaryEntry, SecondaryList, SecondaryRef};
use hal::ds::pinlist::{PinEntry, PinList};
use hal::ds::pinqueue::PinQueue;
use hal::ds::pintree::{PinTree, PinTreeEntry};
use hal::mem::malloc::MBox;
use hal::mem::pool::{ArcSlot, BoxPool, PoolArc, PoolHome, TypedPool};
use hal::sync::mutex::{Mutexed, MutexedGuard};
use hal::sync::once::OnceStatic;
use hal::sync::rwlock::{ExclGuarded, Guarded, RawRwlock, ReadWitness, WriteWitness};
use hal::sync::slot::LoanSlot;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::{SaFamily, Time};
use sysdefs::net::pfvar::{
    PF_LIMIT_STATES, PF_SK_STACK, PF_SOURCELIM_NAME_LEN, PF_STATELIM_NAME_LEN, PF_TABLE_NAME_SIZE,
    PFTM_UNLINKED, PfAddr,
};
use sysdefs::netinet::in_::IPPROTO_TCP;
use sysdefs::netinet::tcp_fsm::TCPS_CLOSED;

use crate::assert::{kassert, kpanic};
use crate::net::if_pfsync::{PFSYNC_S_NONE, PfsyncDeferrals};
use crate::net::if_var::{AtomicBytes, AtomicCell};
use crate::net::pf::link::PfInpLink;
use crate::net::pf::pf_lb::PfCounted;
use crate::net::pf::pfvar::{
    PF_PART_RUN, PF_STATUS, PfRuleRef, PfRuleSlist, PfSnHead, PfSnItem, PfSrcNode, PfSrcNodeRef,
    PfStatePeer, PfiKifRef, PfrKtableRef, cstr, made, pf_addr_compare, pf_pool_limit_set,
};
use crate::netinet::tcp_fsm::tcps_haveestablished;

/// The witness of `PF_LOCK()`: [`PF_LOCK`] held exclusively, as at every C site. Made by
/// [`pf_lock`]; its drop is `PF_UNLOCK()`. Opens the cells of every member the C guards with
/// `pf_lock` (it derefs to `hal`'s witness, which the cells check).
pub struct PfWrite(WriteWitness<'static>);

impl PfWrite {
    /// `PF_STATE_ENTER_WRITE()`: the state lock, exclusive, under this `PF_LOCK`. The C takes
    /// it exclusively only with `PF_LOCK` held; the borrow makes that the type's order, and
    /// the [`StWrite`] lends this witness back mutably ([`StWrite::pf_mut`],
    /// [`StWrite::split`]), so `PF_LOCK`'s cells change under both locks, as
    /// `pf_remove_state` changes them (`pf.c:2108-2171`).
    pub fn state_write(&mut self) -> StWrite<'_> {
        StWrite {
            w: PF_STATE_LOCK.write(),
            pf: self,
        }
    }
}

impl Deref for PfWrite {
    type Target = WriteWitness<'static>;

    fn deref(&self) -> &WriteWitness<'static> {
        &self.0
    }
}

impl DerefMut for PfWrite {
    fn deref_mut(&mut self) -> &mut WriteWitness<'static> {
        &mut self.0
    }
}

/// The witness of `PF_STATE_ENTER_WRITE()`, made only by [`PfWrite::state_write`] and living no
/// longer than the `PfWrite` it borrows mutably; its drop is `PF_STATE_EXIT_WRITE()`. It
/// derefs to the state lock's witness and lends `PF_LOCK`'s ([`StWrite::pf`],
/// [`StWrite::pf_mut`], both at once by [`StWrite::split`]).
pub struct StWrite<'p> {
    w: WriteWitness<'static>,
    pf: &'p mut PfWrite,
}

impl StWrite<'_> {
    /// `PF_LOCK`'s witness, shared: its cells open for reading.
    pub fn pf(&self) -> &PfWrite {
        self.pf
    }

    /// `PF_LOCK`'s witness, mutably: its cells open for writing (`PF_ASSERT_LOCKED()` under
    /// the state lock).
    pub fn pf_mut(&mut self) -> &mut PfWrite {
        self.pf
    }

    /// Both witnesses mutably at once, the state lock's whole (its trees and queues change
    /// through it) and `PF_LOCK`'s: `pf_remove_state` unlinks from `tree_id` and pops the
    /// state's `linkage` in one hold.
    pub fn split(&mut self) -> (&mut WriteWitness<'static>, &mut PfWrite) {
        (&mut self.w, self.pf)
    }
}

impl Deref for StWrite<'_> {
    type Target = WriteWitness<'static>;

    fn deref(&self) -> &WriteWitness<'static> {
        &self.w
    }
}

impl DerefMut for StWrite<'_> {
    fn deref_mut(&mut self) -> &mut WriteWitness<'static> {
        &mut self.w
    }
}

/// The witness of `PF_STATE_ENTER_READ()`, made by [`pf_state_read`]; its drop is
/// `PF_STATE_EXIT_READ()`.
pub(crate) struct StRead(ReadWitness<'static>);

impl Deref for StRead {
    type Target = ReadWitness<'static>;

    fn deref(&self) -> &ReadWitness<'static> {
        &self.0
    }
}

/// `PF_STATE_LINK_TYPE_STATELIM`.
pub(crate) const PF_STATE_LINK_TYPE_STATELIM: u32 = 1;
/// `PF_STATE_LINK_TYPE_SOURCELIM`.
pub(crate) const PF_STATE_LINK_TYPE_SOURCELIM: u32 = 2;

/// `struct pf_state_link`: a state wired into a state or source limiter. Owned by its
/// state's `linkage` list; the limiter's list (`pfl_link`) is a second membership of the
/// same item.
pub struct PfStateLink {
    /// `pfl_linkage`: the state's list (PF).
    pub pfl_linkage: OwnedEntry<PfStateLink>,
    /// `pfl_link`: the limiter's list (PF).
    pub pfl_link: SecondaryEntry<PfStateLink>,
    /// `pfl_state`: a counted handle where the C keeps a pointer, so the limiter's walk can
    /// hold its state; the cycle (the state owns the link) is broken when `pf_remove_state`
    /// unwires the state, which the C asserts has happened before the last unref.
    pub pfl_state: PfStateRef,
    /// `pfl_type`: `PF_STATE_LINK_TYPE_*`.
    pub pfl_type: u32,
}

hal::owned_adapter!(
    /// `pf_state_linkage`: a state's links (a list: the order is unused).
    pub PfStateLinkage: PfStateLink,
    pfl_linkage,
    |_a, _b| CmpOrdering::Equal
);

hal::secondary_adapter!(
    /// `pf_state_link_list`: a limiter's or a source's links.
    pub PfStateLinkList: PfStateLinkage,
    pfl_link,
    |_a, _b| CmpOrdering::Equal
);

/// `struct pf_state_item`: one state of a key, owned by the key's `sk_states`.
pub struct PfStateItem {
    /// `si_entry` (ST).
    pub si_entry: OwnedEntry<PfStateItem>,
    /// `si_st`: the C's `pf_state_ref`, the same count.
    pub si_st: PfStateRef,
}

hal::owned_adapter!(
    /// `pf_statelisthead`: a key's states, if-bound before floating (`pf_state_key_attach`).
    pub PfStatelisthead: PfStateItem,
    si_entry,
    |_a, _b| CmpOrdering::Equal
);

/// A counted handle of a state key (`pf_state_key_ref`).
pub type PfStateKeyRef = PoolArc<PfStateKey>;

/// `CACHELINESIZE` (`sys/percpu.h:23`, machine-independent: neither arm64 nor amd64
/// defines its own), the alignment of the `pfstate` and `pfstkey` pools' items
/// (`pf_ioctl.c:209-212`).
pub const CACHELINESIZE: usize = 64;

/// `PFTM_UNLINKED` as a state's `timeout` holds it (`u_int8_t`).
const PFTM_UNLINKED_U8: u8 = {
    assert!(PFTM_UNLINKED <= u8::MAX as usize);
    PFTM_UNLINKED as u8
};

/// `struct pf_state_key`: the states of one address and port quadruple. Its pool's items are
/// aligned to [`CACHELINESIZE`], as the C's `pfstkey` (`pf_ioctl.c:211`).
pub struct PfStateKey {
    home: PoolHome<PfStateKey>,
    /// `addr[2]` (`[I]` while the key is shared: the tree's key).
    pub addr: [PfAddr; 2],
    /// `port[2]`.
    pub port: [u16; 2],
    /// `rdomain`.
    pub rdomain: u16,
    /// `hash`.
    pub hash: u16,
    /// `af`.
    pub af: SaFamily,
    /// `proto`.
    pub proto: u8,
    /// `sk_entry`: `pf_statetbl` (ST).
    pub sk_entry: PinTreeEntry<PfStateKey>,
    /// `sk_states` (ST: changed under the state lock exclusive, walked under it shared).
    pub sk_states: Guarded<OwnedList<PfStatelisthead>>,
    /// `sk_reverse`: linked by `atomic_cas_ptr` under the state lock shared, cleared under it
    /// exclusive (bound to [`PF_STATE_LOCK`] at its first use).
    pub sk_reverse: ArcSlot<PfStateKey>,
    /// `sk_inp` (\[L\] [`PF_INP`]): the pcb of the connection's socket, an erased counted handle
    /// (a pcb is `Inpcb<G>`, and pf's objects do not know the glue), with the way to its half.
    pub sk_inp: ExclGuarded<Option<PfInpLink>>,
    /// Whether `sk_inp` holds a pcb, written under [`PF_INP`]: the C's `READ_ONCE(sk->sk_inp)`
    /// before it takes the mutex.
    pub sk_inp_set: AtomicBool,
    /// `sk_removed`: written under the state lock exclusive, read anywhere
    /// (`pf_state_key_isvalid`).
    pub sk_removed: AtomicBool,
}

hal::pool_home!(PfStateKey, home);

impl PfStateKey {
    /// `pf_alloc_state_key` with the lookup members set (`pf_state_key_setup`): no states,
    /// `sk_removed` set, as the C's.
    pub fn new(
        addr: [PfAddr; 2],
        port: [u16; 2],
        rdomain: u16,
        hash: u16,
        af: SaFamily,
        proto: u8,
    ) -> Self {
        Self {
            home: PoolHome::new(),
            addr,
            port,
            rdomain,
            hash,
            af,
            proto,
            sk_entry: PinTreeEntry::new(),
            sk_states: Guarded::keyed(PF_STATE_LOCK.id(), 0, OwnedList::new()),
            sk_reverse: ArcSlot::new(),
            sk_inp: ExclGuarded::keyed(PF_INP.id(), 0, None),
            sk_inp_set: AtomicBool::new(false),
            sk_removed: AtomicBool::new(true),
        }
    }
}

hal::pin_tree_adapter!(
    /// `pf_state_tree` (`sk_entry`), in `pf_state_compare_key`'s order.
    pub PfStateTree: PfStateKey, sk_entry, pf_state_compare_key
);

/// pfsync(4)'s part of a state (`[S]`, but for its links, which are [`PfState::sync_list`]):
/// opaque to the core but for whether a deferral holds the state's first packet. The
/// functions of `kernel::net::if_pfsync` write it, `state` and `updates` under the mutex of the
/// state's slice once the state is shared.
pub struct PfStateSync {
    /// `sync_state`: which queue of its slice the state is on, or why it is on none
    /// (`PFSYNC_S_*`). Read with no lock too.
    pub(in crate::net) state: AtomicU8,
    /// `sync_updates`: how many times it changed while on its queue.
    pub(in crate::net) updates: AtomicU8,
    /// `pfsync_time`: the uptime of a peer's last word on it, written under the state's `mtx`,
    /// read with none.
    pub(in crate::net) time: AtomicCell<i64>,
    /// `sync_defer`: the deferral that holds the state's first packet back, on the slice's
    /// queue. The slice's mutex guards it.
    pub(in crate::net) defer: LoanSlot<SecondaryRef<PfsyncDeferrals>>,
    /// `READ_ONCE(st->sync_defer) != NULL` (`pf.c:1641`): whether `defer` names one, read with
    /// no lock.
    pub deferred: AtomicBool,
}

impl PfStateSync {
    /// Of a state on no queue, of which no peer said anything.
    const fn new() -> Self {
        Self {
            state: AtomicU8::new(PFSYNC_S_NONE),
            updates: AtomicU8::new(0),
            time: AtomicCell::new(),
            defer: LoanSlot::new(SecondaryRef::new()),
            deferred: AtomicBool::new(false),
        }
    }
}

/// A state's members that are `[I]` once it is inserted: set by its creator before the
/// state is shared (`pf_create_state`), plain.
#[derive(Clone, Copy, Default)]
pub struct PfStateConf {
    /// `direction`.
    pub direction: u8,
    /// `creation`.
    pub creation: i32,
    /// `rtableid[2]`: stack and wire.
    pub rtableid: [i32; 2],
    /// `qid`.
    pub qid: u16,
    /// `pqid`.
    pub pqid: u16,
    /// `tag`.
    pub tag: u16,
    /// `log`.
    pub log: u8,
    /// `min_ttl`.
    pub min_ttl: u8,
    /// `set_tos`.
    pub set_tos: u8,
    /// `set_prio[2]`.
    pub set_prio: [u8; 2],
    /// `max_mss`.
    pub max_mss: u16,
    /// `delay`.
    pub delay: u16,
    /// `statelim`.
    pub statelim: u8,
    /// `sourcelim`.
    pub sourcelim: u8,
}

/// A state's handles, `[I]`: given to [`PfState::new`] whole, as the C's creator sets them
/// before the state is shared.
pub struct PfStateHandles {
    /// `rule`.
    pub rule: PfRuleRef,
    /// `anchor`.
    pub anchor: Option<PfRuleRef>,
    /// `natrule`.
    pub natrule: Option<PfRuleRef>,
    /// `kif`: the interface the state is bound to (`pf_state_insert`'s `kif`).
    pub kif: PfiKifRef,
    /// `match_rules`.
    pub match_rules: OwnedList<PfRuleSlist>,
}

/// `st->rt` and `st->rt_addr`: how a state's packets are routed (`PF_ROUTETO`, ...; 0 for the
/// routing table) and to what address.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PfStateRt {
    /// `rt`.
    pub rt: u8,
    /// `rt_addr`.
    pub addr: PfAddr,
}

/// A counted handle of a state (`pf_state_ref`).
pub type PfStateRef = PoolArc<PfState>;

/// `struct pf_state`. The legend of its members is the module's `## Redesign`. Aligned to
/// [`CACHELINESIZE`] by its pool, as the C's `pfstate` (`pf_ioctl.c:209`).
pub struct PfState {
    home: PoolHome<PfState>,
    /// `id`: assigned by `pf_state_insert` before `tree_id` (`[I]` after).
    pub id: AtomicCell<u64>,
    /// `creatorid`: as `id`.
    pub creatorid: AtomicCell<u32>,
    /// The `[I]` members.
    pub conf: PfStateConf,
    /// pfsync's members (`[S]`).
    pub sync: PfStateSync,
    /// `sync_list`: the queue of its pfsync slice the state is on (the slice's mutex).
    pub sync_list: PinEntry<PfState>,
    /// `entry_list`: the state list (\[L\]).
    pub entry_list: PinEntry<PfState>,
    /// `entry_id`: `tree_id` (ST).
    pub entry_id: PinTreeEntry<PfState>,
    /// `src`: the packet path's relaxed words.
    pub src: PfStatePeer,
    /// `dst`.
    pub dst: PfStatePeer,
    /// `match_rules` (`[I]`).
    pub match_rules: OwnedList<PfRuleSlist>,
    /// `rule` (`[I]`).
    pub rule: PfRuleRef,
    /// `anchor` (`[I]`).
    pub anchor: Option<PfRuleRef>,
    /// `natrule` (`[I]`).
    pub natrule: Option<PfRuleRef>,
    /// `rt` and `rt_addr` (`[I]`, set once: [`PfState::set_rt`]).
    rt: OnceStatic<PfStateRt>,
    /// `src_nodes` (`[I]`, set once: [`PfState::set_src_nodes`]; read through
    /// [`PfState::src_nodes`], which leaves out the items whose node was taken).
    src_nodes: OnceStatic<OwnedList<PfSnHead>>,
    /// `key[2]`: stack and wire, each set once by `pf_state_key_attach` (one load-acquire a
    /// read, where the C's is a plain load).
    pub key: [OnceStatic<PfStateKeyRef>; 2],
    /// `kif` (`[I]`).
    pub kif: PfiKifRef,
    /// `mtx` (`IPL_NET`): entered only through [`PfState::mtx_enter`], whose guard writes
    /// `timeout`.
    mtx: Mutexed<()>,
    /// `packets[2]` (none: `pf_counters_inc`).
    pub packets: [AtomicCell<u64>; 2],
    /// `bytes[2]` (none).
    pub bytes: [AtomicCell<u64>; 2],
    /// `expire` (none).
    pub expire: AtomicCell<i32>,
    /// `if_index_in` (none: `pf_test`'s tail, `pf.c:8813`).
    pub if_index_in: AtomicCell<u16>,
    /// `if_index_out` (none).
    pub if_index_out: AtomicCell<u16>,
    /// `timeout`: changed under `mtx`, read with none ([`PfState::timeout`]).
    timeout: AtomicCell<u8>,
    /// `state_flags`: or-ed under the state lock exclusive, read with none
    /// ([`PfState::state_flags`]).
    state_flags: AtomicCell<u16>,
    /// The state counts in `states_halfopen` ([`PfState::count_half_open`],
    /// [`PfState::uncount_half_open`]). In no image of the state.
    half_open: AtomicBool,
    /// The addresses that `least-states` pools gave the state and count it for (PF), from its
    /// creator until its end (`pf_postprocess_addr`): none for a peer's (`pfsync(4)`), nor for
    /// one no such pool counts, so a word and not the 96 bytes of the addresses. In no image
    /// of the state.
    pub counted: ExclGuarded<Option<MBox<PfCounted>>>,
    /// `linkage`: the state's limiter links (PF: wired by `pf_create_state`, unwired by
    /// `pf_remove_state`).
    pub linkage: ExclGuarded<OwnedList<PfStateLinkage>>,
}

hal::pool_home!(PfState, home);

impl PfState {
    /// A state of `conf` and `h`, linked nowhere, its counters zero, its `id` zero (for
    /// `pf_state_insert` to assign) unless pfsync's import gives one; `timeout` and
    /// `state_flags` its creator's (`pf_create_state`'s `PFTM_*_FIRST_PACKET` and rule flags,
    /// `pf_state_import`'s wire values).
    pub fn new(conf: PfStateConf, h: PfStateHandles, timeout: u8, state_flags: u16) -> Self {
        let st = Self {
            home: PoolHome::new(),
            id: AtomicCell::new(),
            creatorid: AtomicCell::new(),
            conf,
            sync: PfStateSync::new(),
            sync_list: PinEntry::new(),
            entry_list: PinEntry::new(),
            entry_id: PinTreeEntry::new(),
            src: PfStatePeer::default(),
            dst: PfStatePeer::default(),
            match_rules: h.match_rules,
            rule: h.rule,
            anchor: h.anchor,
            natrule: h.natrule,
            rt: OnceStatic::new(),
            src_nodes: OnceStatic::new(),
            key: [OnceStatic::new(), OnceStatic::new()],
            kif: h.kif,
            mtx: Mutexed::new(IPL_NET, ()),
            packets: Default::default(),
            bytes: Default::default(),
            expire: AtomicCell::new(),
            if_index_in: AtomicCell::new(),
            if_index_out: AtomicCell::new(),
            timeout: AtomicCell::new(),
            state_flags: AtomicCell::new(),
            half_open: AtomicBool::new(false),
            counted: ExclGuarded::keyed(PF_LOCK.id(), PF_PART_RUN, None),
            linkage: ExclGuarded::keyed(PF_LOCK.id(), PF_PART_RUN, OwnedList::new()),
        };
        st.timeout.set(timeout);
        st.state_flags.set(state_flags);
        st
    }

    /// `st->rt` and `st->rt_addr`, given once by the state's creator before it shares it;
    /// `panic(9)` for a second time.
    pub(crate) fn set_rt(&self, rt: PfStateRt) {
        if self.rt.set(rt).is_err() {
            kpanic(format_args!("pf: a state's route set twice"));
        }
    }

    /// How the state's packets are routed: by the routing table, to no address, for a state
    /// given no route.
    pub fn rt(&self) -> PfStateRt {
        self.rt.get().copied().unwrap_or_default()
    }

    /// The state's source nodes, each already counting it, given once by the state's creator
    /// before it shares it; `panic(9)` for a second time.
    pub(crate) fn set_src_nodes(&self, nodes: OwnedList<PfSnHead>) {
        if self.src_nodes.set(nodes).is_err() {
            kpanic(format_args!("pf: a state's source nodes set twice"));
        }
    }

    /// The items of the source nodes the state was given.
    fn src_node_items(&self) -> impl Iterator<Item = &PfSnItem> {
        self.src_nodes.get().into_iter().flatten()
    }

    /// The state's source nodes (`SLIST_FOREACH(sni, &st->src_nodes, next)`, `sni->sn`), but
    /// for those [`PfState::rm_src_node`] took.
    pub fn src_nodes(&self) -> impl Iterator<Item = &PfSrcNodeRef> {
        self.src_node_items().filter_map(PfSnItem::live)
    }

    /// `pf_state_rm_src_node`: the state no longer has the source node `sn`, if it had it,
    /// and the node counts one state less. The state's list is this module's own, so that no
    /// reader of it can miss the mark.
    pub(crate) fn rm_src_node(&self, pf: &PfWrite, sn: &PfSrcNode) {
        for sni in self.src_node_items() {
            if sni
                .live()
                .is_some_and(|have| core::ptr::eq(&raw const **have, sn))
            {
                sni.set_gone(pf);
                let states = &sn.run.get(&**pf).states;
                states.set(states.get().wrapping_sub(1));
            }
        }
    }

    /// The state gives up its source nodes, one a step, each still counting it: the caller's
    /// (`pf_src_tree_remove_state`) to count down. A node is given once, whoever asks.
    pub(crate) fn take_src_nodes(&self, pf: &PfWrite) -> impl Iterator<Item = &PfSrcNodeRef> {
        self.src_node_items().filter_map(|sni| {
            let sn = sni.live()?;
            sni.set_gone(pf);
            Some(sn)
        })
    }

    /// `st->timeout`, read with no lock (the C's plain load).
    pub fn timeout(&self) -> u8 {
        self.timeout.get()
    }

    /// `st->state_flags`, read with no lock.
    pub fn state_flags(&self) -> u16 {
        self.state_flags.get()
    }

    /// Whether the state's source has neither finished its TCP handshake nor closed.
    fn is_half_open(&self) -> bool {
        let s = i32::from(self.src.state.get());
        s != TCPS_CLOSED && !tcps_haveestablished(s)
    }

    /// Counts the state in `states_halfopen` if it is a TCP connection half open.
    /// `pf_state_insert`'s, after its last step that can fail and before it gives back the
    /// state lock (its witness): no other CPU has found the state yet, so none can take it out
    /// before it is in.
    pub(super) fn count_half_open(&self, _w: &StWrite<'_>) {
        let stack = self.key[PF_SK_STACK].get();
        if stack.is_some_and(|k| i32::from(k.proto) == IPPROTO_TCP) && self.is_half_open() {
            PF_STATUS.states_halfopen.fetch_add(1, Ordering::Relaxed);
            self.half_open.store(true, Ordering::Relaxed);
        }
    }

    /// Takes the state out of `states_halfopen`, if it counts there and is half open no more:
    /// once, whoever asks and however often. `pf_set_protostate` asks, and so must whoever
    /// writes the source's `state` in another way (pfsync's updates), after it.
    pub(crate) fn uncount_half_open(&self) {
        if self.half_open.load(Ordering::Relaxed) && !self.is_half_open() {
            self.end_half_open();
        }
    }

    /// Takes the state out of `states_halfopen` whatever its peers are, if it still counts
    /// there: `pf_remove_state`'s, for a state that is over. A peer's update that had found the
    /// state may write it half open again as it ends, and nobody looks at it after that.
    pub(super) fn end_half_open(&self) {
        if self.half_open.swap(false, Ordering::Relaxed) {
            PF_STATUS.states_halfopen.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// `mtx_enter(&st->mtx)`: this state's own mutex, at `IPL_NET`, held until the guard
    /// drops (`mtx_leave`). The guard names this state, so what it writes is this state's.
    pub fn mtx_enter(&self) -> PfStateMtx<'_> {
        PfStateMtx {
            st: self,
            _held: self.mtx.lock(),
        }
    }

    /// `st->state_flags |= f` (`pf.c:2225`), under `PF_LOCK` and the state lock exclusive
    /// (its witness), the C's hold, without `mtx`: every writer after the state is shared
    /// (`pf_remove_divert_state`, pfsync's `CLR` and `DEL`; the module's `## Deviations`) comes
    /// through here with that lock exclusive, so the load and store lose no update.
    pub(crate) fn or_state_flags(&self, _w: &StWrite<'_>, f: u16) {
        self.state_flags.set(self.state_flags.get() | f);
    }

    /// `st->state_flags = (st->state_flags | set) & ~clear` by the state's creator, before
    /// `pf_state_insert` (`pfsync_init_state`): the state is on no index, which a
    /// `diagnostic` kernel asserts.
    pub(crate) fn new_state_flags(&self, set: u16, clear: u16) {
        kassert!(!self.entry_list.is_linked() && !self.entry_id.is_linked());
        self.state_flags
            .set((self.state_flags.get() | set) & !clear);
    }
}

/// A state's own `mtx` held ([`PfState::mtx_enter`]): the only writer of its `timeout`.
/// Made from the state it locks, so a guard of another state's mutex cannot write this one's
/// word, in every kernel, not only under `diagnostic`.
pub struct PfStateMtx<'a> {
    st: &'a PfState,
    _held: MutexedGuard<'a, ()>,
}

impl PfStateMtx<'_> {
    /// `pf_update_state_timeout`'s body (`pf.c:745-752`, and pfsync's `if_pfsync.c:2961`):
    /// `to`, unless the state is unlinked.
    pub(crate) fn update_timeout(&self, to: u8) {
        if self.st.timeout.get() != PFTM_UNLINKED_U8 {
            self.st.timeout.set(to);
        }
    }

    /// `pf_remove_state`'s mark (`pf.c:2083-2089`): the state unlinked; `false` when it
    /// already was, and its remover is another.
    pub(crate) fn set_unlinked(&self) -> bool {
        if self.st.timeout.get() == PFTM_UNLINKED_U8 {
            return false;
        }
        self.st.timeout.set(PFTM_UNLINKED_U8);
        true
    }
}

hal::pin_queue_adapter!(
    /// `pf_state_queue` (`entry_list`): the state list.
    pub PfStateQueue: PfState, entry_list
);

hal::pin_adapter!(
    /// `pf_state_queue` over `sync_list`: a queue of a pfsync slice.
    pub PfStateSyncQueue: PfState, sync_list
);

hal::pin_tree_adapter!(
    /// `pf_state_tree_id` (`entry_id`), by `id` then `creatorid`.
    pub PfStateTreeId: PfState, entry_id, pf_state_compare_id
);

/// A limiter's `rate` configuration.
#[derive(Default)]
pub struct PfLimiterRate {
    /// `limit`.
    pub limit: Cell<u32>,
    /// `seconds`.
    pub seconds: Cell<u32>,
}

/// A limiter's or a source's `admitted`, `hardlimited` and `ratelimited` counters.
#[derive(Default)]
pub struct PfLimiterCounters {
    /// `admitted`.
    pub admitted: Cell<u64>,
    /// `hardlimited`.
    pub hardlimited: Cell<u64>,
    /// `ratelimited`.
    pub ratelimited: Cell<u64>,
}

/// A state limiter's `pfstlim_timestamps`.
#[derive(Default)]
pub struct PfStatelimTimestamps {
    /// `created`.
    pub created: Cell<Time>,
    /// `updated`.
    pub updated: Cell<Time>,
    /// `cleared`.
    pub cleared: Cell<Time>,
}

/// A state limiter's members `PF_LOCK` guards: the configuration (rewritten in place by a
/// commit's merge, `pf_ioctl.c:1109-1124`) and the run state (the C's `pc_lock` generation
/// serves `kstat` readers, absent: `NKSTAT` 0).
#[derive(Default)]
pub struct PfStatelimRun {
    /// `pfstlim_limit`.
    pub pfstlim_limit: Cell<u32>,
    /// `pfstlim_rate`.
    pub pfstlim_rate: PfLimiterRate,
    /// `pfstlim_rate_ts`.
    pub pfstlim_rate_ts: Cell<u64>,
    /// `pfstlim_rate_token`.
    pub pfstlim_rate_token: Cell<u64>,
    /// `pfstlim_rate_bucket`.
    pub pfstlim_rate_bucket: Cell<u64>,
    /// `pfstlim_inuse`.
    pub pfstlim_inuse: Cell<u32>,
    /// `pfstlim_counters`.
    pub pfstlim_counters: PfLimiterCounters,
    /// `pfstlim_timestamps`.
    pub pfstlim_timestamps: PfStatelimTimestamps,
}

/// A counted handle of a state limiter.
pub(crate) type PfStatelimRef = PoolArc<PfStatelim>;

/// `struct pf_statelim`: a state limiter (`state limiter` in pf.conf(5)).
pub struct PfStatelim {
    home: PoolHome<PfStatelim>,
    /// `pfstlim_id_tree` (PF).
    pub pfstlim_id_tree: PinTreeEntry<PfStatelim>,
    /// `pfstlim_nm_tree` (PF).
    pub pfstlim_nm_tree: PinTreeEntry<PfStatelim>,
    /// `pfstlim_list` (PF).
    pub pfstlim_list: PinEntry<PfStatelim>,
    /// `pfstlim_id` (`[I]`: the id tree's key).
    pub pfstlim_id: u32,
    /// `pfstlim_nm`: the name tree's key, rewritten under PF by a merge only while the
    /// limiter is on no name tree (relaxed bytes, which the comparator reads).
    pub pfstlim_nm: AtomicBytes<PF_STATELIM_NAME_LEN>,
    /// The configuration and the run state (PF).
    pub run: ExclGuarded<PfStatelimRun>,
    /// `pfstlim_states` (PF).
    pub pfstlim_states: ExclGuarded<SecondaryList<PfStateLinkList>>,
}

hal::pool_home!(PfStatelim, home);

impl PfStatelim {
    /// A limiter of `id`, its members zero (`DIOCADDSTATELIM` fills them).
    pub fn new(id: u32) -> Self {
        let pf = PF_LOCK.id();
        Self {
            home: PoolHome::new(),
            pfstlim_id_tree: PinTreeEntry::new(),
            pfstlim_nm_tree: PinTreeEntry::new(),
            pfstlim_list: PinEntry::new(),
            pfstlim_id: id,
            pfstlim_nm: AtomicBytes::new(),
            run: ExclGuarded::keyed(pf, PF_PART_RUN, PfStatelimRun::default()),
            pfstlim_states: ExclGuarded::keyed(pf, PF_PART_RUN, SecondaryList::new()),
        }
    }
}

hal::pin_tree_adapter!(
    /// `pf_statelim_id_tree`.
    pub PfStatelimIdTree: PfStatelim, pfstlim_id_tree, pf_statelim_id_cmp
);

hal::pin_tree_adapter!(
    /// `pf_statelim_nm_tree`.
    pub PfStatelimNmTree: PfStatelim, pfstlim_nm_tree, pf_statelim_nm_cmp
);

hal::pin_adapter!(
    /// `pf_statelim_list`.
    pub PfStatelimList: PfStatelim, pfstlim_list
);

/// A source's members `PF_LOCK` guards (its run state).
#[derive(Default)]
pub struct PfSourceRun {
    /// `pfsr_inuse`.
    pub pfsr_inuse: Cell<u32>,
    /// `pfsr_intable`.
    pub pfsr_intable: Cell<u32>,
    /// `pfsr_empty_ts`.
    pub pfsr_empty_ts: Cell<Time>,
    /// `pfsr_rate_ts`.
    pub pfsr_rate_ts: Cell<u64>,
    /// `pfsr_counters`.
    pub pfsr_counters: PfLimiterCounters,
}

/// A counted handle of a source.
pub(crate) type PfSourceRef = PoolArc<PfSource>;

/// `struct pf_source`: an address entry of a source limiter.
pub struct PfSource {
    home: PoolHome<PfSource>,
    /// `pfsr_tree`: its limiter's `pfsrlim_sources` (PF).
    pub pfsr_tree: PinTreeEntry<PfSource>,
    /// `pfsr_ioc_tree`: its limiter's `pfsrlim_ioc_sources` (PF).
    pub pfsr_ioc_tree: PinTreeEntry<PfSource>,
    /// `pfsr_parent` (`[I]`).
    pub pfsr_parent: PfSourcelimRef,
    /// `pfsr_af` (`[I]`: the trees' key).
    pub pfsr_af: SaFamily,
    /// `pfsr_rdomain` (`[I]`).
    pub pfsr_rdomain: u16,
    /// `pfsr_addr` (`[I]`).
    pub pfsr_addr: PfAddr,
    /// The run state (PF).
    pub run: ExclGuarded<PfSourceRun>,
    /// `pfsr_states` (PF).
    pub pfsr_states: ExclGuarded<SecondaryList<PfStateLinkList>>,
    /// `pfsr_empty_gc`: [`PF_SOURCE_GC`] (PF).
    pub pfsr_empty_gc: PinEntry<PfSource>,
}

hal::pool_home!(PfSource, home);

impl PfSource {
    /// A source of `parent` for `addr`, its run state zero.
    pub fn new(parent: PfSourcelimRef, af: SaFamily, rdomain: u16, addr: PfAddr) -> Self {
        let pf = PF_LOCK.id();
        Self {
            home: PoolHome::new(),
            pfsr_tree: PinTreeEntry::new(),
            pfsr_ioc_tree: PinTreeEntry::new(),
            pfsr_parent: parent,
            pfsr_af: af,
            pfsr_rdomain: rdomain,
            pfsr_addr: addr,
            run: ExclGuarded::keyed(pf, PF_PART_RUN, PfSourceRun::default()),
            pfsr_states: ExclGuarded::keyed(pf, PF_PART_RUN, SecondaryList::new()),
            pfsr_empty_gc: PinEntry::new(),
        }
    }
}

hal::pin_tree_adapter!(
    /// `pf_source_tree`.
    pub PfSourceTree: PfSource, pfsr_tree, pf_source_cmp
);

hal::pin_tree_adapter!(
    /// `pf_source_ioc_tree`.
    pub PfSourceIocTree: PfSource, pfsr_ioc_tree, pf_source_ioc_cmp
);

hal::pin_adapter!(
    /// `pf_source_list` (`pfsr_empty_gc`).
    pub PfSourceList: PfSource, pfsr_empty_gc
);

/// A source limiter's `pfsrlim_overload`.
#[derive(Default)]
pub struct PfSourcelimOverload {
    /// `name`.
    pub name: Cell<[u8; PF_TABLE_NAME_SIZE]>,
    /// `hwm`.
    pub hwm: Cell<u32>,
    /// `lwm`.
    pub lwm: Cell<u32>,
    /// `table`.
    pub table: Cell<Option<PfrKtableRef>>,
}

/// A source limiter's `pfsrlim_counters`.
#[derive(Default)]
pub struct PfSourcelimCounters {
    /// `addrallocs`: the sources allocated.
    pub addrallocs: Cell<u64>,
    /// `addrlimited`: states refused at the address limit.
    pub addrlimited: Cell<u64>,
    /// `addrnomem`: sources not allocated.
    pub addrnomem: Cell<u64>,
    /// `inuse`: the sum of the sources' `inuse`.
    pub inuse: Cell<u64>,
    /// `admitted`: the sum of the sources' `admitted`.
    pub admitted: Cell<u64>,
    /// `hardlimited`: the sum of the sources' `hardlimited`.
    pub hardlimited: Cell<u64>,
    /// `ratelimited`: the sum of the sources' `ratelimited`.
    pub ratelimited: Cell<u64>,
}

/// A source limiter's members `PF_LOCK` guards: the configuration (merged in place by a
/// commit) and the run state (the `pc_lock` generation serves `kstat`, absent).
#[derive(Default)]
pub struct PfSourcelimRun {
    /// `pfsrlim_disabled`.
    pub pfsrlim_disabled: Cell<u32>,
    /// `pfsrlim_entries`.
    pub pfsrlim_entries: Cell<u32>,
    /// `pfsrlim_limit`.
    pub pfsrlim_limit: Cell<u32>,
    /// `pfsrlim_ipv4_prefix`.
    pub pfsrlim_ipv4_prefix: Cell<u32>,
    /// `pfsrlim_ipv6_prefix`.
    pub pfsrlim_ipv6_prefix: Cell<u32>,
    /// `pfsrlim_rate`.
    pub pfsrlim_rate: PfLimiterRate,
    /// `pfsrlim_overload`.
    pub pfsrlim_overload: PfSourcelimOverload,
    /// `pfsrlim_ipv4_mask`.
    pub pfsrlim_ipv4_mask: Cell<PfAddr>,
    /// `pfsrlim_ipv6_mask`.
    pub pfsrlim_ipv6_mask: Cell<PfAddr>,
    /// `pfsrlim_rate_token`.
    pub pfsrlim_rate_token: Cell<u64>,
    /// `pfsrlim_rate_bucket`.
    pub pfsrlim_rate_bucket: Cell<u64>,
    /// `pfsrlim_nsources`.
    pub pfsrlim_nsources: Cell<u32>,
    /// `pfsrlim_counters`.
    pub pfsrlim_counters: PfSourcelimCounters,
}

/// A counted handle of a source limiter.
pub(crate) type PfSourcelimRef = PoolArc<PfSourcelim>;

/// `struct pf_sourcelim`: a source address limiter (`source limiter` in pf.conf(5)).
pub struct PfSourcelim {
    home: PoolHome<PfSourcelim>,
    /// `pfsrlim_id_tree` (PF).
    pub pfsrlim_id_tree: PinTreeEntry<PfSourcelim>,
    /// `pfsrlim_nm_tree` (PF).
    pub pfsrlim_nm_tree: PinTreeEntry<PfSourcelim>,
    /// `pfsrlim_list` (PF).
    pub pfsrlim_list: PinEntry<PfSourcelim>,
    /// `pfsrlim_id` (`[I]`).
    pub pfsrlim_id: u32,
    /// `pfsrlim_nm`: as [`PfStatelim::pfstlim_nm`].
    pub pfsrlim_nm: AtomicBytes<PF_SOURCELIM_NAME_LEN>,
    /// The configuration and the run state (PF).
    pub run: ExclGuarded<PfSourcelimRun>,
    /// `pfsrlim_sources` (PF).
    pub pfsrlim_sources: PinTree<PfSourceTree>,
    /// `pfsrlim_ioc_sources` (PF).
    pub pfsrlim_ioc_sources: PinTree<PfSourceIocTree>,
}

hal::pool_home!(PfSourcelim, home);

impl PfSourcelim {
    /// A source limiter of `id`, its members zero (`DIOCADDSOURCELIM` fills them).
    pub fn new(id: u32) -> Self {
        Self {
            home: PoolHome::new(),
            pfsrlim_id_tree: PinTreeEntry::new(),
            pfsrlim_nm_tree: PinTreeEntry::new(),
            pfsrlim_list: PinEntry::new(),
            pfsrlim_id: id,
            pfsrlim_nm: AtomicBytes::new(),
            run: ExclGuarded::keyed(PF_LOCK.id(), PF_PART_RUN, PfSourcelimRun::default()),
            pfsrlim_sources: PinTree::new(),
            pfsrlim_ioc_sources: PinTree::new(),
        }
    }
}

hal::pin_tree_adapter!(
    /// `pf_sourcelim_id_tree`.
    pub PfSourcelimIdTree: PfSourcelim, pfsrlim_id_tree, pf_sourcelim_id_cmp
);

hal::pin_tree_adapter!(
    /// `pf_sourcelim_nm_tree`.
    pub PfSourcelimNmTree: PfSourcelim, pfsrlim_nm_tree, pf_sourcelim_nm_cmp
);

hal::pin_adapter!(
    /// `pf_sourcelim_list`.
    pub PfSourcelimList: PfSourcelim, pfsrlim_list
);

/// `pf_lock`: the rule sets, the tables, the interfaces, the source nodes, the limiters and
/// most of a rule's run state (`pf_ioctl.c`'s `RWLOCK_INITIALIZER("pf_lock")`). Named only
/// inside pf, which keys its cells to it; every other user takes [`pf_lock`]'s witness
/// (pfsync's `PF_LOCK()`, N8.5j).
pub(in crate::net::pf) static PF_LOCK: RawRwlock = RawRwlock::new("pf_lock");

/// `pf_state_lock`: the state table (the keys' tree, `tree_id`, every key's states). Named
/// only inside pf; others take [`PfWrite::state_write`]'s or [`pf_state_read`]'s witness.
pub(in crate::net::pf) static PF_STATE_LOCK: RawRwlock = RawRwlock::new("pf_state_lock");

/// `pf_state_list.pfs_rwl`: the links between the states of the state list (`"pfstates"`).
pub static PF_STATE_LIST_RWL: RawRwlock = RawRwlock::new("pfstates");

/// `pf_state_list.pfs_mtx`: the state list's head and tail (`IPL_SOFTNET`).
pub(crate) static PF_STATE_LIST_MTX: Mutexed<()> = Mutexed::new(IPL_SOFTNET, ());

/// `pf_inp_mtx`: a state key's and a pcb's links to each other (`IPL_SOFTNET`, `pf.c:107`).
pub(crate) static PF_INP: Mutexed<()> = Mutexed::new(IPL_SOFTNET, ());

/// The purge's cursor and its lock: the C's `static cur` of `pf_purge_expired_states`
/// (`pf.c:2274`), a state of the list the next call resumes from, has no lock since one task
/// runs the purge; here the mutex owns it. A call takes the cursor out, releases the mutex,
/// scans, and puts the next cursor back (two uncontended pairs per purge call, none per
/// state; `IPL_NONE`: taken in a task only), so the mutex is never held across the sleeping
/// locks of the scan, and a second caller finds no cursor and starts at the head. It
/// witnesses nothing else: the states a call collects are its own local handles.
pub(crate) static PF_PURGE: Mutexed<Option<PfStateRef>> = Mutexed::new(IPL_NONE, None);

/// `pf_statetbl`: the state keys (ST, bound to [`PF_STATE_LOCK`] at its first use).
pub(crate) static PF_STATETBL: PinTree<PfStateTree> = PinTree::new();

/// `tree_id`: the states by id (ST).
pub(crate) static TREE_ID: PinTree<PfStateTreeId> = PinTree::new();

/// `pf_state_list.pfs_list`: every inserted state, in insertion order (links
/// [`PF_STATE_LIST_RWL`], ends [`PF_STATE_LIST_MTX`]).
pub(crate) static PF_STATE_LIST: PinQueue<PfStateQueue> = PinQueue::new();

/// `pf_state_pl` (`"pfstate"`).
pub(crate) static PF_STATE_PL: TypedPool<PfState> = TypedPool::new();
/// `pf_state_key_pl` (`"pfstkey"`).
pub static PF_STATE_KEY_PL: TypedPool<PfStateKey> = TypedPool::new();
/// `pf_state_item_pl` (`"pfstitem"`).
pub(crate) static PF_STATE_ITEM_PL: BoxPool<PfStateItem> = BoxPool::new();
/// `pf_state_link_pl` (`"pfslink"`).
pub(crate) static PF_STATE_LINK_PL: BoxPool<PfStateLink> = BoxPool::new();
/// `pf_statelim_pl` (`"pfstlim"`).
pub(crate) static PF_STATELIM_PL: TypedPool<PfStatelim> = TypedPool::new();
/// `pf_sourcelim_pl` (`"pfsrclim"`).
pub(crate) static PF_SOURCELIM_PL: TypedPool<PfSourcelim> = TypedPool::new();
/// `pf_source_pl` (`"pfsrc"`).
pub(crate) static PF_SOURCE_PL: TypedPool<PfSource> = TypedPool::new();

/// `pf_statelim_id_tree_active` (PF).
pub(crate) static PF_STATELIM_ID_TREE_ACTIVE: PinTree<PfStatelimIdTree> = PinTree::new();
/// `pf_statelim_list_active` (PF).
pub(crate) static PF_STATELIM_LIST_ACTIVE: PinList<PfStatelimList> = PinList::new();
/// `pf_statelim_id_tree_inactive` (PF).
pub(crate) static PF_STATELIM_ID_TREE_INACTIVE: PinTree<PfStatelimIdTree> = PinTree::new();
/// `pf_statelim_nm_tree_inactive` (PF).
pub(crate) static PF_STATELIM_NM_TREE_INACTIVE: PinTree<PfStatelimNmTree> = PinTree::new();
/// `pf_statelim_list_inactive` (PF).
pub(crate) static PF_STATELIM_LIST_INACTIVE: PinList<PfStatelimList> = PinList::new();

/// `pf_sourcelim_id_tree_active` (PF).
pub(crate) static PF_SOURCELIM_ID_TREE_ACTIVE: PinTree<PfSourcelimIdTree> = PinTree::new();
/// `pf_sourcelim_list_active` (PF).
pub(crate) static PF_SOURCELIM_LIST_ACTIVE: PinList<PfSourcelimList> = PinList::new();
/// `pf_sourcelim_id_tree_inactive` (PF).
pub(crate) static PF_SOURCELIM_ID_TREE_INACTIVE: PinTree<PfSourcelimIdTree> = PinTree::new();
/// `pf_sourcelim_nm_tree_inactive` (PF).
pub(crate) static PF_SOURCELIM_NM_TREE_INACTIVE: PinTree<PfSourcelimNmTree> = PinTree::new();
/// `pf_sourcelim_list_inactive` (PF).
pub(crate) static PF_SOURCELIM_LIST_INACTIVE: PinList<PfSourcelimList> = PinList::new();

/// `pf_source_gc`: the sources with no state left, waiting out their rate window (PF).
pub(crate) static PF_SOURCE_GC: PinList<PfSourceList> = PinList::new();

/// `PF_LOCK()`.
pub fn pf_lock() -> PfWrite {
    PfWrite(PF_LOCK.write())
}

/// `PF_STATE_ENTER_READ()`.
pub(crate) fn pf_state_read() -> StRead {
    StRead(PF_STATE_LOCK.read())
}

/// `pf_state_compare_key`: the hash, the protocol, the family, the two addresses, the two
/// ports, the routing domain.
pub(crate) fn pf_state_compare_key(a: &PfStateKey, b: &PfStateKey) -> CmpOrdering {
    a.hash
        .cmp(&b.hash)
        .then(a.proto.cmp(&b.proto))
        .then(a.af.cmp(&b.af))
        .then_with(|| pf_addr_compare(&a.addr[0], &b.addr[0], a.af))
        .then_with(|| pf_addr_compare(&a.addr[1], &b.addr[1], a.af))
        .then(a.port[0].cmp(&b.port[0]))
        .then(a.port[1].cmp(&b.port[1]))
        .then(a.rdomain.cmp(&b.rdomain))
}

/// `pf_state_compare_id`: the id, then the creator.
fn pf_state_compare_id(a: &PfState, b: &PfState) -> CmpOrdering {
    pf_state_id_order(a.id.get(), a.creatorid.get(), b)
}

/// `pf_state_compare_id`'s order of the key `(id, creatorid)` against the state `e`, for a
/// lookup in [`TREE_ID`] by a key that is not a state (`pf_find_state_byid`'s, whose C
/// builds a `pf_state` on the stack): `TREE_ID.find_by(w, |e| pf_state_id_order(id,
/// creatorid, e))`. The tree's own comparator is written through it, so the two cannot
/// disagree (`PinTree::find_by`'s contract).
pub(crate) fn pf_state_id_order(id: u64, creatorid: u32, e: &PfState) -> CmpOrdering {
    id.cmp(&e.id.get())
        .then_with(|| creatorid.cmp(&e.creatorid.get()))
}

/// `pf_statelim_id_cmp`.
fn pf_statelim_id_cmp(a: &PfStatelim, b: &PfStatelim) -> CmpOrdering {
    a.pfstlim_id.cmp(&b.pfstlim_id)
}

/// `pf_statelim_nm_cmp`: `strncmp` of the names.
fn pf_statelim_nm_cmp(a: &PfStatelim, b: &PfStatelim) -> CmpOrdering {
    let (x, y) = (a.pfstlim_nm.get(), b.pfstlim_nm.get());
    cstr(&x).cmp(cstr(&y))
}

/// `pf_sourcelim_id_cmp`.
fn pf_sourcelim_id_cmp(a: &PfSourcelim, b: &PfSourcelim) -> CmpOrdering {
    a.pfsrlim_id.cmp(&b.pfsrlim_id)
}

/// `pf_sourcelim_nm_cmp`: `strncmp` of the names.
fn pf_sourcelim_nm_cmp(a: &PfSourcelim, b: &PfSourcelim) -> CmpOrdering {
    let (x, y) = (a.pfsrlim_nm.get(), b.pfsrlim_nm.get());
    cstr(&x).cmp(cstr(&y))
}

/// `pf_source_cmp`: the family, the routing domain, then the address
/// (`pf_addr_compare`'s order).
pub(crate) fn pf_source_cmp(a: &PfSource, b: &PfSource) -> CmpOrdering {
    a.pfsr_af
        .cmp(&b.pfsr_af)
        .then(a.pfsr_rdomain.cmp(&b.pfsr_rdomain))
        .then_with(|| pf_addr_compare(&a.pfsr_addr, &b.pfsr_addr, a.pfsr_af))
}

/// `pf_source_ioc_cmp`: the family, the routing domain, then the address's four words in
/// network order, first to last (the order `DIOCGETSOURCE`'s walk shows).
fn pf_source_ioc_cmp(a: &PfSource, b: &PfSource) -> CmpOrdering {
    pf_source_ioc_order(a.pfsr_af, a.pfsr_rdomain, &a.pfsr_addr, b)
}

/// `pf_source_ioc_cmp`'s order of a key that is not a source against the source `e`, for a
/// lookup by what userland names.
pub(crate) fn pf_source_ioc_order(
    af: SaFamily,
    rdomain: u16,
    addr: &PfAddr,
    e: &PfSource,
) -> CmpOrdering {
    let words = |a: &PfAddr| -> [u32; 4] { core::array::from_fn(|i| u32::from_be(a.addr32(i))) };
    af.cmp(&e.pfsr_af)
        .then(rdomain.cmp(&e.pfsr_rdomain))
        .then_with(|| words(addr).cmp(&words(&e.pfsr_addr)))
}

/// `pfattach`'s `pool_init`s of the state's pools and the limiters' (`IPL_SOFTNET`), and
/// the states' entry of `pf_pool_limits`. A second call leaves them as they are.
pub fn pf_state_pools_init() -> Result<(), Errno> {
    made(PF_STATE_PL.init_recorded_aligned(IPL_SOFTNET, 0, "pfstate", CACHELINESIZE))?;
    made(PF_STATE_KEY_PL.init_recorded_aligned(IPL_SOFTNET, 0, "pfstkey", CACHELINESIZE))?;
    made(PF_STATE_ITEM_PL.init(IPL_SOFTNET, 0, "pfstitem"))?;
    made(PF_STATE_LINK_PL.init(IPL_SOFTNET, 0, "pfslink"))?;
    made(PF_STATELIM_PL.init_recorded(IPL_SOFTNET, 0, "pfstlim"))?;
    made(PF_SOURCELIM_PL.init_recorded(IPL_SOFTNET, 0, "pfsrclim"))?;
    made(PF_SOURCE_PL.init_recorded(IPL_SOFTNET, 0, "pfsrc"))?;
    pf_pool_limit_set(PF_LIMIT_STATES, &PF_STATE_PL);
    Ok(())
}

/// The pf tests' fixtures: the pools made, a rule, a kif and a state to build on.
#[cfg(test)]
pub(crate) mod testpf {
    use hal::ds::owned::OwnedList;
    use hal::mem::pool::{PR_NOWAIT, PoolArc};
    use std::vec::Vec;
    use sysdefs::net::if_::{IFG_ALL, IFNAMSIZ};
    use sysdefs::net::pfvar::{PFI_KIF_REF_NONE, PFI_KIF_REF_ROUTE, PfAddr, PfRuleWire};

    use super::{
        PF_STATE_KEY_PL, PF_STATE_PL, PfState, PfStateConf, PfStateHandles, PfStateKey,
        PfStateKeyRef, PfStateRef, pf_lock, pf_state_pools_init,
    };
    use crate::net::pf::pf_if::{
        pfi_clear_flags, pfi_kif_get, pfi_kif_ref, pfi_kif_unref, pfi_test_reset, pfi_xcommit,
    };
    use crate::net::pf::pfvar::{
        PF_RULE_PL, PFI_IFS, PFI_KIF_PL, PfAddrHandle, PfPool, PfRule, PfRuleHandles, PfRuleRef,
        PfiKif, PfiKifRef, cstr, pf_pools_init,
    };

    /// The host doubles, every pool the tests take items from and the kif of `all`, made once for
    /// the process, under the tests' turn: that of the memory's tests (`testutil::memory`), since
    /// every test with an interface puts kifs on pf's tree, and the pf tests count the pools'
    /// items (`nout`). A network fixture may be set up after this one, by the same test.
    pub(crate) fn setup() -> std::sync::MutexGuard<'static, ()> {
        let turn = crate::testutil::memory();
        crate::testutil::install();
        // The states' keys keep their hash: another test's draw between two of them would part
        // what one key joins.
        crate::testutil::stoeplitz_key();
        pf_pools_init().unwrap();
        pf_state_pools_init().unwrap();
        // One test's failure is not the next one's. The flag is set for a `should_panic` test too:
        // the harness alone knows which test may panic, and by the time the next one finds the
        // lock poisoned the panic is over and tells nothing. An earlier test's leak would then
        // end here unseen, so what ends is said, past the harness's capture, in every run.
        if crate::testutil::a_holder_failed() {
            let n = crate::net::pf::purge::teststate::end_all();
            if n > 0 {
                use std::io::Write;
                let _ = writeln!(
                    std::io::stderr(),
                    "testpf::setup: {n} pf states left by a test that panicked, or by one before it"
                );
            }
        }
        pfi_test_reset();
        turn
    }

    /// A rule of zero configuration.
    pub(crate) fn rule() -> PfRuleRef {
        rule_of(PfRuleWire::zeroed(), |_| {})
    }

    /// A rule of the configuration `wire`, naming what `f` gives it (no object otherwise).
    pub(crate) fn rule_of(wire: PfRuleWire, f: impl FnOnce(&mut PfRuleHandles)) -> PfRuleRef {
        let none = || PfPool::new(PfAddrHandle::None, None, 0);
        let mut h = PfRuleHandles {
            src: PfAddrHandle::None,
            dst: PfAddrHandle::None,
            nat: none(),
            rdr: none(),
            route: none(),
            kif: None,
            rcv_kif: None,
            anchor: None,
            overload_tbl: None,
        };
        f(&mut h);
        PF_RULE_PL
            .get_homed(PR_NOWAIT, || PfRule::new(wire, h))
            .unwrap()
    }

    /// A kif named `name`.
    pub(crate) fn kif(name: &str) -> PfiKifRef {
        let mut n = [0u8; IFNAMSIZ];
        n[..name.len()].copy_from_slice(name.as_bytes());
        PFI_KIF_PL.get_homed(PR_NOWAIT, || PfiKif::new(n)).unwrap()
    }

    /// The kif `name` of the interfaces' tree, kept there by a count of its own: with its last
    /// count a kif leaves the tree, and the states and nodes of a test come and go on it. The
    /// count is a route's: a skipped name's is `DIOCCLRIFFLAG`'s to give back.
    pub(crate) struct TreeKif(PfiKifRef);

    impl TreeKif {
        pub(crate) fn new(name: &str) -> Self {
            let mut w = pf_lock();
            let kif = pfi_kif_get(&mut w, name.as_bytes()).unwrap();
            pfi_kif_ref(&mut w, &kif, PFI_KIF_REF_ROUTE);
            Self(kif)
        }
    }

    impl core::ops::Deref for TreeKif {
        type Target = PfiKifRef;

        fn deref(&self) -> &PfiKifRef {
            &self.0
        }
    }

    impl Drop for TreeKif {
        fn drop(&mut self) {
            // A test that failed may hold the lock.
            if !std::thread::panicking() {
                let mut w = pf_lock();
                assert!(self.run.get(&*w).pfik_routes.get() > 0, "its count is gone");
                pfi_kif_unref(&mut w, &self.0, PFI_KIF_REF_ROUTE);
            }
        }
    }

    /// The end of a test that set flags of interfaces by any name: every flag cleared, as
    /// `DIOCCLRIFFLAG` and a commit do, and the kifs that `DIOCSETIFFLAG` made off the tree. One
    /// made for `skip` goes with that flag's count; one made for another flag has no count to
    /// go with, as in the C (`docs/OPENBSD_BUGS.md` 534), and is let go here. Only `all` and
    /// `stay` are left: a kif that anything else still needs fails the test.
    pub(crate) fn end_flags(stay: &[&str]) {
        let mut w = pf_lock();
        pfi_clear_flags(&mut w, b"", !0).unwrap();
        pfi_xcommit(&w);
        let there: Vec<_> = PFI_IFS
            .iter(&*w)
            .map(|k| PoolArc::from_ref(k).unwrap())
            .collect();
        for kif in there {
            let name = cstr(&kif.pfik_name);
            if name == IFG_ALL || stay.iter().any(|s| s.as_bytes() == name) {
                continue;
            }
            pfi_kif_unref(&mut w, &kif, PFI_KIF_REF_NONE);
            assert!(!kif.pfik_tree.is_linked(), "{name:?} is needed");
        }
    }

    /// A state on `kif` of direction `dir`, id `id`.
    pub(crate) fn state(kif: &PfiKifRef, dir: u8, id: u64) -> PfStateRef {
        let conf = PfStateConf {
            direction: dir,
            ..PfStateConf::default()
        };
        let h = PfStateHandles {
            rule: rule(),
            anchor: None,
            natrule: None,
            kif: kif.clone(),
            match_rules: OwnedList::new(),
        };
        let st = PF_STATE_PL
            .get_homed(PR_NOWAIT, || PfState::new(conf, h, 0, 0))
            .unwrap();
        st.id.set(id);
        st
    }

    /// `st` counts in `states_halfopen`, whatever it is.
    pub(crate) fn count_half_open(st: &PfState) {
        super::PF_STATUS
            .states_halfopen
            .fetch_add(1, super::Ordering::Relaxed);
        st.half_open.store(true, super::Ordering::Relaxed);
    }

    /// A TCP key from `a`:`pa` to `b`:`pb` (IPv4, routing domain 0, hash `hash`).
    pub(crate) fn key(a: u32, pa: u16, b: u32, pb: u16, hash: u16) -> PfStateKeyRef {
        key_of(a, pa, b, pb, hash, 6)
    }

    /// As [`key`], of protocol `proto`.
    pub(crate) fn key_of(a: u32, pa: u16, b: u32, pb: u16, hash: u16, proto: u8) -> PfStateKeyRef {
        let mut x = PfAddr::default();
        let mut y = PfAddr::default();
        x.set_addr32(0, a);
        y.set_addr32(0, b);
        PF_STATE_KEY_PL
            .get_homed(PR_NOWAIT, || {
                PfStateKey::new(
                    [x, y],
                    [pa, pb],
                    0,
                    hash,
                    sysdefs::net::socket::AF_INET,
                    proto,
                )
            })
            .unwrap()
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use hal::mem::pool::PR_NOWAIT;
    use hal::sync::rwlock::{ExclGuarded, Guarded, Witness};
    use sysdefs::net::pfvar::{PF_IN, PF_ROUTETO, PFSTATE_ALLOWOPTS, PFSTATE_INP_UNLINKED};

    use super::*;

    #[test]
    fn the_witnesses_open_their_own_locks_cells() {
        let _turn = testpf::setup();
        let mut pf = pf_lock();
        assert_eq!(pf.lock_id(), PF_LOCK.id());
        let cell = ExclGuarded::new_keyed(&PF_LOCK, 7u32);
        assert_eq!(*cell.get(&*pf), 7);
        {
            let mut st = pf.state_write();
            assert_eq!(st.lock_id(), PF_STATE_LOCK.id());
            let st_cell = Guarded::new_keyed(&PF_STATE_LOCK, 1u32);
            *st_cell.get_mut(&mut *st) = 2;
            assert_eq!(*st_cell.get(&*st), 2);
            // `PF_LOCK`'s witness, lent back by the state lock's.
            assert_eq!(*cell.get(&**st.pf()), 7);
            *cell.get_mut(&mut **st.pf_mut()) = 8;
        }
        assert_eq!(*cell.get(&*pf), 8);
        drop(pf);
        let r = pf_state_read();
        assert_eq!(r.lock_id(), PF_STATE_LOCK.id());
    }

    /// The state lock's witness does not open `PF_LOCK`'s cells. The panic unwinds through
    /// both witnesses' drops, which release the locks (the host's locks are `hal`'s own, the
    /// same code as the kernel's), and the turn it leaves poisoned is taken by the next
    /// `setup`.
    #[test]
    #[should_panic(expected = "witness")]
    fn a_state_witness_does_not_open_a_pf_cell() {
        let _turn = testpf::setup();
        let mut pf = pf_lock();
        let cell = ExclGuarded::new_keyed(&PF_LOCK, 7u32);
        let st = pf.state_write();
        let _ = cell.get(&*st);
    }

    /// What `pf_remove_state` does in one hold of both locks (review 1's F2): a state off
    /// `tree_id` (the state lock's whole witness) and its `linkage` changed (`PF_LOCK`'s),
    /// in the same scope.
    #[test]
    fn a_state_hold_changes_pf_cells_and_state_trees_at_once() {
        let _turn = testpf::setup();
        let kif = testpf::kif("em0");
        let st = testpf::state(&kif, sysdefs::net::pfvar::PF_IN, 9);
        let mut pf = pf_lock();
        let mut w = pf.state_write();
        assert!(TREE_ID.insert(&mut *w, st.as_pin()).is_none());
        let (stw, pfw) = w.split();
        TREE_ID.remove(stw, &st);
        assert!(st.linkage.get_mut(&mut **pfw).pop().is_none());
        assert!(TREE_ID.is_empty(&*w));
        assert!(st.linkage.get(&**w.pf()).is_empty());
    }

    /// `pf_find_state_byid`'s lookup by an `(id, creatorid)` key with no state on the stack:
    /// `PinTree::find_by` over [`pf_state_id_order`], the tree's own order.
    #[test]
    fn tree_id_is_searched_by_id_and_creator() {
        let _turn = testpf::setup();
        let kif = testpf::kif("em0");
        let states: std::vec::Vec<PfStateRef> = [(1, 7), (2, 7), (2, 9)]
            .into_iter()
            .map(|(id, creator)| {
                let st = testpf::state(&kif, sysdefs::net::pfvar::PF_IN, id);
                st.creatorid.set(creator);
                st
            })
            .collect();
        let mut pf = pf_lock();
        let mut w = pf.state_write();
        for st in &states {
            assert!(TREE_ID.insert(&mut *w, st.as_pin()).is_none());
        }
        for st in &states {
            let (id, creator) = (st.id.get(), st.creatorid.get());
            let found = TREE_ID.find_by(&*w, |e| pf_state_id_order(id, creator, e));
            assert!(found.is_some_and(|f| core::ptr::eq(f, &**st)));
        }
        assert!(
            TREE_ID
                .find_by(&*w, |e| pf_state_id_order(2, 8, e))
                .is_none()
        );
        let next = TREE_ID.nfind_by(&*w, |e| pf_state_id_order(2, 8, e));
        assert!(next.is_some_and(|f| core::ptr::eq(f, &*states[2])));
        for st in &states {
            TREE_ID.remove(&mut *w, st);
        }
    }

    #[test]
    fn the_keys_order_as_the_c() {
        let _turn = testpf::setup();
        let a = testpf::key(1, 80, 2, 1000, 5);
        let b = testpf::key(1, 80, 2, 1000, 4);
        assert_eq!(
            pf_state_compare_key(&a, &b),
            CmpOrdering::Greater,
            "the hash first"
        );
        let c = testpf::key(1, 80, 2, 1001, 5);
        assert_eq!(
            pf_state_compare_key(&a, &c),
            CmpOrdering::Less,
            "then the ports"
        );
        let d = testpf::key(1, 80, 2, 1000, 5);
        assert_eq!(pf_state_compare_key(&a, &d), CmpOrdering::Equal);
        assert!(
            a.sk_removed.load(core::sync::atomic::Ordering::Relaxed),
            "as allocated"
        );
    }

    /// A state with its creator's `timeout` and `state_flags`.
    fn made_with(kif: &PfiKifRef, timeout: u8, state_flags: u16) -> PfStateRef {
        let h = PfStateHandles {
            rule: testpf::rule(),
            anchor: None,
            natrule: None,
            kif: kif.clone(),
            match_rules: OwnedList::new(),
        };
        PF_STATE_PL
            .get_homed(PR_NOWAIT, || {
                PfState::new(PfStateConf::default(), h, timeout, state_flags)
            })
            .unwrap()
    }

    /// `pf_update_state_timeout` and `pf_remove_state`'s mark: the creator's timeout, changed
    /// under `mtx` until the state is unlinked, never after; the mark made once.
    #[test]
    fn the_timeout_never_leaves_unlinked() {
        let _turn = testpf::setup();
        let kif = testpf::kif("em0");
        let st = made_with(&kif, 4, 0);
        assert_eq!(st.timeout(), 4);
        let g = st.mtx_enter();
        g.update_timeout(2);
        assert_eq!(st.timeout(), 2);
        assert!(g.set_unlinked());
        assert_eq!(usize::from(st.timeout()), PFTM_UNLINKED);
        g.update_timeout(2);
        assert_eq!(
            usize::from(st.timeout()),
            PFTM_UNLINKED,
            "an unlinked state stays so"
        );
        assert!(!g.set_unlinked(), "the second remover finds it unlinked");
        drop(g);
        // Another state's guard writes that state only.
        let other = made_with(&kif, 4, 0);
        other.mtx_enter().update_timeout(1);
        assert_eq!(
            (other.timeout(), usize::from(st.timeout())),
            (1, PFTM_UNLINKED)
        );
    }

    /// What a state's creator writes before it shares the state is written once.
    #[test]
    #[should_panic(expected = "a state's route set twice")]
    fn a_state_has_one_route() {
        let _turn = testpf::setup();
        let st = testpf::state(&testpf::kif("em0"), PF_IN, 1);
        assert_eq!(st.rt().rt, 0);
        let rt = PfStateRt {
            rt: PF_ROUTETO,
            addr: PfAddr::default(),
        };
        st.set_rt(rt);
        assert_eq!(st.rt().rt, PF_ROUTETO);
        st.set_rt(rt);
    }

    #[test]
    #[should_panic(expected = "a state's source nodes set twice")]
    fn a_state_has_its_source_nodes_once() {
        let _turn = testpf::setup();
        let st = testpf::state(&testpf::kif("em0"), PF_IN, 1);
        assert_eq!(st.src_nodes().count(), 0);
        st.set_src_nodes(OwnedList::new());
        st.set_src_nodes(OwnedList::new());
    }

    /// `pf.c:2225`'s `|=` under the state lock exclusive keeps the creator's flags.
    #[test]
    fn state_flags_are_or_ed_under_the_state_lock() {
        let _turn = testpf::setup();
        let kif = testpf::kif("em0");
        let st = made_with(&kif, 0, PFSTATE_ALLOWOPTS);
        assert_eq!(st.state_flags(), PFSTATE_ALLOWOPTS);
        let mut pf = pf_lock();
        let w = pf.state_write();
        st.or_state_flags(&w, PFSTATE_INP_UNLINKED);
        st.or_state_flags(&w, PFSTATE_INP_UNLINKED);
        assert_eq!(st.state_flags(), PFSTATE_ALLOWOPTS | PFSTATE_INP_UNLINKED);
    }

    /// The cache lines `[first, last]` the value at `p` of `size` bytes touches.
    fn lines(p: usize, size: usize) -> (usize, usize) {
        (p / CACHELINESIZE, (p + size - 1) / CACHELINESIZE)
    }

    /// No two items of `values` share a cache line, every item starts one (the value sits at
    /// the same offset of its first line in each), and the item is the C's
    /// `roundup(size, CACHELINESIZE)` of the value and the pool's two-word header.
    fn on_own_lines<T>(values: &[usize], item_size: Option<usize>) {
        let size = core::mem::size_of::<T>();
        let header = 2 * core::mem::size_of::<usize>();
        assert_eq!(
            item_size,
            Some((size + header).next_multiple_of(CACHELINESIZE))
        );
        let offset = values[0] % CACHELINESIZE;
        for (i, &a) in values.iter().enumerate() {
            assert_eq!(a % CACHELINESIZE, offset, "every item starts a line");
            for &b in &values[i + 1..] {
                let ((a0, a1), (b0, b1)) = (lines(a, size), lines(b, size));
                assert!(a1 < b0 || b1 < a0, "two items share a cache line");
            }
        }
    }

    /// The pools give states and keys on their own cache lines (`pf_ioctl.c:209-212`), with
    /// no line more than the C's.
    #[test]
    fn states_and_keys_start_a_cache_line() {
        let _turn = testpf::setup();
        let kif = testpf::kif("em0");
        let states: std::vec::Vec<PfStateRef> = (0..8).map(|i| testpf::state(&kif, 1, i)).collect();
        let keys: std::vec::Vec<PfStateKeyRef> =
            (0..8).map(|i| testpf::key(i, 1, 2, 3, 4)).collect();
        let st: std::vec::Vec<usize> = states.iter().map(|s| PoolArc::as_ptr(s) as usize).collect();
        let sk: std::vec::Vec<usize> = keys.iter().map(|k| PoolArc::as_ptr(k) as usize).collect();
        on_own_lines::<PfState>(&st, PF_STATE_PL.item_size());
        on_own_lines::<PfStateKey>(&sk, PF_STATE_KEY_PL.item_size());
    }

    #[test]
    fn a_state_is_made_linked_nowhere_and_freed_at_its_last_handle() {
        let _turn = testpf::setup();
        let kif = testpf::kif("em0");
        let before = PF_STATE_PL.nout();
        let st = testpf::state(&kif, 1, 42);
        assert!(!st.entry_list.is_linked() && !st.entry_id.is_linked());
        assert!(st.key[0].get().is_none() && st.key[1].get().is_none());
        assert_eq!(PF_STATE_PL.nout(), before + 1);
        assert_eq!((st.timeout(), st.state_flags()), (0, 0));
        assert_eq!(PoolArc::count(&kif), 2, "the test's and the state's");
        drop(st);
        assert_eq!(PF_STATE_PL.nout(), before);
        assert_eq!(PoolArc::count(&kif), 1);
    }

    #[test]
    fn the_state_ids_order_by_id_then_creator() {
        let _turn = testpf::setup();
        let kif = testpf::kif("em0");
        let a = testpf::state(&kif, 1, 7);
        let b = testpf::state(&kif, 1, 7);
        b.creatorid.set(1);
        assert_eq!(pf_state_compare_id(&a, &b), CmpOrdering::Less);
        let c = testpf::state(&kif, 1, 6);
        c.creatorid.set(9);
        assert_eq!(pf_state_compare_id(&a, &c), CmpOrdering::Greater);
    }

    #[test]
    fn the_source_trees_order_as_the_c() {
        let _turn = testpf::setup();
        let lim = PF_SOURCELIM_PL
            .get_homed(PR_NOWAIT, || PfSourcelim::new(1))
            .unwrap();
        let src = |w: [u32; 4]| {
            let mut a = PfAddr::default();
            for (i, v) in w.iter().enumerate() {
                a.set_addr32(i, v.to_be());
            }
            PfSource::new(lim.clone(), sysdefs::net::socket::AF_INET6, 0, a)
        };
        // pf_source_cmp: pf_addr_compare's order, the last word first; the ioctl's tree:
        // the network order, the first word first.
        let x = src([1, 0, 0, 9]);
        let y = src([2, 0, 0, 1]);
        assert_eq!(pf_source_cmp(&x, &y), CmpOrdering::Greater);
        assert_eq!(pf_source_ioc_cmp(&x, &y), CmpOrdering::Less);
        let mut n = [0u8; PF_STATELIM_NAME_LEN];
        n[..3].copy_from_slice(b"abc");
        let l1 = PfStatelim::new(1);
        let l2 = PfStatelim::new(2);
        l1.pfstlim_nm.set(n);
        n[2] = b'd';
        l2.pfstlim_nm.set(n);
        assert_eq!(pf_statelim_nm_cmp(&l1, &l2), CmpOrdering::Less);
        assert_eq!(pf_statelim_id_cmp(&l2, &l1), CmpOrdering::Greater);
    }
}
/* </TESTS> */

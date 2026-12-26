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
 * Effort sponsored in part by the Defense Advanced Research Projects
 * Agency (DARPA) and Air Force Research Laboratory, Air Force
 * Materiel Command, USAF, under agreement number F30602-01-2-0537.
 *
 */
/* </LICENSES> */

/* <CODE> */
//! The state table's index primitives (`pf.c`, N8.5a): a state onto and off the state list,
//! its timeout's update, a state key into and out of `pf_statetbl` with the state's item on the
//! key's list, a key's reverse and pcb links, and the debug lines a key collision logs; the
//! lookups by id and by key, the keys a packet's new state has, and a state's insertion
//! (N8.5e). A state's end is `purge.rs`'s.
//!
//! Upstream: sys/net/pf.c @ 3ce1f3f79392
//! LZ: sys/net/pf.rs@e8249449d905
//!
//! ## Deviations
//! - `pf_state_key_attach` does not call `pf_remove_state` on the state it reuses: it gives
//!   the state back ([`PfAttached::oldst`], `#[must_use]`), and its caller
//!   ([`pf_state_insert`]) removes it at once, before any further attach and in the
//!   same hold of the state lock, where the C removes it at the end of the attach
//!   (`pf.c:1100`, so before the stack key's attach at `pf.c:1330`). Later is not the C's
//!   behaviour: the wire attach has closed the old state's peers, so a stack attach that
//!   meets it on the stack key finds it no longer reusable and refuses the new state, which
//!   the C accepts (`a_reused_state_is_removed_before_the_next_attach`).
//! - `pf_state_key_unref`'s three `KASSERT`s (the key off the tree, no reverse, no pcb) have
//!   no place: a key has no drop of its own (`hal`'s pinned elements refuse one). The tree
//!   holds a parked reference while the key is valid, and the reverse and pcb links are
//!   handles inside the key, given back with it.
//! - `pf_state_key_link_reverse` takes one handle per slot it fills. The C takes two
//!   references whenever its first compare-and-swap wins, the second even when its second
//!   compare-and-swap loses: two CPUs linking the same pair from both directions at once
//!   (forwarded traffic) take four for two slots, and `pf_state_key_unlink_reverse` gives
//!   back two, so both keys leak (`pf.c:8920-8944`; `docs/OPENBSD_BUGS.md`, fixed here). A
//!   key that is its own reverse holds one handle in its one slot, where the C takes two and
//!   gives back two.
//! - A collision whose existing state has no stack key yet (its own `pf_state_insert` under
//!   way) compares that key's family as absent where the C would read through NULL; the
//!   C reaches that read only when the wire test fails, which it does not for such a state.
//! - A half open TCP state counts in `states_halfopen` from its insertion, however it came,
//!   until it is established or closed, or over, once ([`PfState::count_half_open`],
//!   [`PfState::uncount_half_open`], [`PfState::end_half_open`]). The C counts it
//!   before the steps that may fail, never counts an image in, and takes out by the creator
//!   alone (`docs/OPENBSD_BUGS.md` 908, 930).
//! - `pf_state_insert` gives its caller no key back: it reads the state's. The C gives back a
//!   stack key that it freed when the table had an equal one (`docs/OPENBSD_BUGS.md` 943).
//!
//! ## Redesign
//! - The references are the indices' own: the state list and the key tree each hold one
//!   parked reference of what they link (`PoolArc::park` at insert, `PoolArc::drop_parked`
//!   at removal: the C's `pf_state_ref` before `TAILQ_INSERT_TAIL` and its unref after
//!   `TAILQ_REMOVE`, one atomic each). `tree_id` holds none, as the C's: a state is on it
//!   only between `pf_state_insert`'s attach of its keys and `pf_remove_state`'s detach, and
//!   its keys' items keep it alive meanwhile (a slip is the entry's drop panic).
//! - `pf_state_key_attach` consumes the caller's key handle: the tree's reference when the
//!   key is new, given back when it collides; the state's key slot takes the key, or the
//!   handle of the existing key that `PoolArc::from_ref` made while the tree lent it (the
//!   C's `pf_state_key_ref` of the key it keeps; no count more than the C's).
//! - A key's states are an owned list: the item's removal when it is not the first, and an
//!   if-bound state's insertion at the head, go through a counted `SecondaryRef` (two
//!   atomics the C's `TAILQ_REMOVE` and `TAILQ_INSERT_HEAD` do not make: `OwnedList` lends
//!   its elements only under its own borrow).
//! - The functions that give back the last reference of what they unlink return it
//!   (`Option<PfStateRef>`, the item's `PoolBox`) for the caller to drop once it no longer
//!   reads the value, where the C's unref frees in place.
//! - The reverse link fills each slot with `ArcSlot::set_if_none`, a compare-and-swap from
//!   empty as the C's, with a handle cloned before the swap: a slot found full costs one
//!   count pair (the clone and its drop) the C does not make, and the C's `KASSERT`s then
//!   read the slot's value, which must name the key given (`kassert!`, under `diagnostic`).
//! - A lookup's key is a value of its own ([`PfStateKeyCmp`], an id with its creator), and what
//!   it finds is lent under the state lock's witness, for the caller to count
//!   (`PoolArc::from_ref`) as the C's callers `pf_state_ref` it.
//! - A new key is made whole ([`pf_alloc_state_key`] takes what the C's callers fill in after
//!   it: a key's lookup members never change). [`pf_state_key_setup`] gives both keys back as
//!   handles, so an error releases what was made; [`pf_state_key_addr_setup`] answers the
//!   addresses, or none where the C returns -1 and leaves the key half written.
//! - `pf_print_host` and `pf_print_state_parts` are `Display` types ([`PfHost`],
//!   [`PfStateParts`]): the C's `log` and `addlog` sequence is one `log(9)` line.

use core::cmp::Ordering as CmpOrdering;
use core::fmt;
use core::sync::atomic::Ordering;

use hal::ds::owned::{OwnedEntry, SecondaryRef};
use hal::mem::pool::{PR_NOWAIT, PoolArc, PoolBox};
use hal::sync::rwlock::{Witness, WriteWitness};
use sysdefs::base::errno::Errno;
use sysdefs::base::syslog::{LOG_DEBUG, LOG_NOTICE};
use sysdefs::base::types::SaFamily;
use sysdefs::net::pfvar::{
    FCNT_STATE_INSERT, FCNT_STATE_SEARCH, PF_IN, PF_INOUT, PF_OUT, PF_PEER_BOTH, PF_PEER_DST,
    PF_SK_STACK, PF_SK_WIRE, PF_WSCALE_MASK, PFI_KIF_REF_STATE, PfAddr,
};
use sysdefs::net::socket::{AF_INET, AF_INET6};
use sysdefs::netinet::icmp6::{ND_NEIGHBOR_ADVERT, ND_NEIGHBOR_SOLICIT};
use sysdefs::netinet::in_::{
    IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_IPV4, IPPROTO_IPV6, IPPROTO_TCP, IPPROTO_UDP,
};
use sysdefs::netinet::tcp_fsm::{TCPS_CLOSED, TCPS_FIN_WAIT_2};
use sysdefs::netinet6::in6::{__IPV6_ADDR_INT32_MLL, __IPV6_ADDR_INT32_ONE};

use crate::assert::kassert;
use crate::net::pf::link::pf_state_key_unlink_inpcb;
use crate::net::pf::pd::{PfPdesc, pf_aneq, pf_pkt_hash};
use crate::net::pf::pf_if::pfi_kif_ref;
use crate::net::pf::pf_ruleset::dpfprintf;
use crate::net::pf::pfvar::{
    PF_STATUS, PFI_ALL, PfStatePeer, PfiKif, cstr, pf_addr_compare, pf_addrcpy,
};
use crate::net::pf::pfvar_priv::{
    PF_STATE_ITEM_PL, PF_STATE_KEY_PL, PF_STATE_LIST, PF_STATE_LIST_MTX, PF_STATETBL, PfState,
    PfStateItem, PfStateKey, PfStateKeyRef, PfStateRef, PfStatelisthead, PfWrite, StWrite, TREE_ID,
    pf_state_id_order,
};
use crate::net::pf::purge::pf_remove_state;
use crate::net::rtable::rtable_l2;

/// A key attached to a state ([`pf_state_key_attach`]).
#[must_use = "a reused state (`oldst`) must be removed before any further attach"]
pub(crate) struct PfAttached<'s> {
    /// The key the state now names (the given one, or the existing key it collided with).
    pub sk: &'s PfStateKeyRef,
    /// The state of that key whose TCP connection had closed and which the new state
    /// replaces: the caller's `pf_remove_state`, at once, before any further attach (the
    /// module's Deviations).
    pub oldst: Option<PfStateRef>,
}

/// `pf_print_host`: an address and a port (network order, 0 for none) as pf's debug lines
/// print them.
pub(crate) struct PfHost<'a>(pub &'a PfAddr, pub u16, pub u8);

impl fmt::Display for PfHost<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (addr, port, af) = (self.0, self.1, self.2);
        let p = u16::from_be(port);
        match af {
            AF_INET => {
                let a = u32::from_be(addr.addr32(0));
                write!(
                    f,
                    "{}.{}.{}.{}",
                    (a >> 24) & 255,
                    (a >> 16) & 255,
                    (a >> 8) & 255,
                    a & 255
                )?;
                if p != 0 {
                    write!(f, ":{p}")?;
                }
            }
            AF_INET6 => {
                // The longest run of zero words is the "::"; the C keeps its first longest.
                let w: [u16; 8] = core::array::from_fn(|i| u16::from_be(addr.addr16(i)));
                let (mut cs, mut ce, mut ms, mut me) = (255i32, 255i32, 255i32, 255i32);
                for (i, &x) in (0i32..).zip(w.iter()) {
                    if x == 0 {
                        if cs == 255 {
                            cs = i;
                        }
                        ce = i;
                    } else {
                        if ce - cs > me - ms {
                            (ms, me) = (cs, ce);
                        }
                        (cs, ce) = (255, 255);
                    }
                }
                if ce - cs > me - ms {
                    (ms, me) = (cs, ce);
                }
                for (i, &x) in (0i32..).zip(w.iter()) {
                    if i >= ms && i <= me {
                        if i == 0 {
                            f.write_str(":")?;
                        }
                        if i == me {
                            f.write_str(":")?;
                        }
                    } else {
                        write!(f, "{x:x}")?;
                        if i < 7 {
                            f.write_str(":")?;
                        }
                    }
                }
                if p != 0 {
                    write!(f, "[{p}]")?;
                }
            }
            _ => {}
        }
        Ok(())
    }
}

/// A key's protocol as pf's debug lines print it.
fn fmt_proto(f: &mut fmt::Formatter<'_>, proto: u8) -> fmt::Result {
    match i32::from(proto) {
        IPPROTO_IPV4 => f.write_str("IPv4"),
        IPPROTO_IPV6 => f.write_str("IPv6"),
        IPPROTO_TCP => f.write_str("TCP"),
        IPPROTO_UDP => f.write_str("UDP"),
        IPPROTO_ICMP => f.write_str("ICMP"),
        IPPROTO_ICMPV6 => f.write_str("ICMPv6"),
        _ => write!(f, "{proto}"),
    }
}

/// `pf_print_state_parts(st, skw, sks)`: a state and its keys as pf's debug lines print them;
/// a key not given is the state's own.
pub(crate) struct PfStateParts<'a> {
    /// The state, if any.
    pub st: Option<&'a PfState>,
    /// The wire key, if any.
    pub skw: Option<&'a PfStateKey>,
    /// The stack key, if any.
    pub sks: Option<&'a PfStateKey>,
}

impl fmt::Display for PfStateParts<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let own = |i: usize| self.st.and_then(|s| s.key[i].get()).map(|k| &**k);
        let skw = self.skw.or_else(|| own(PF_SK_WIRE));
        let sks = self.sks.or_else(|| own(PF_SK_STACK));
        let proto = skw.or(sks).map_or(0, |k| k.proto);
        fmt_proto(f, proto)?;
        match self.st.map_or(0, |s| s.conf.direction) {
            PF_IN => f.write_str(" in")?,
            PF_OUT => f.write_str(" out")?,
            _ => {}
        }
        if let Some(k) = skw {
            write!(f, " wire: ({}) ", k.rdomain)?;
            write!(
                f,
                "{} {}",
                PfHost(&k.addr[0], k.port[0], k.af),
                PfHost(&k.addr[1], k.port[1], k.af)
            )?;
        }
        if let Some(k) = sks {
            write!(f, " stack: ({}) ", k.rdomain)?;
            if skw.is_some_and(|w| core::ptr::eq(w, k)) {
                f.write_str("-")?;
            } else {
                write!(
                    f,
                    "{} {}",
                    PfHost(&k.addr[0], k.port[0], k.af),
                    PfHost(&k.addr[1], k.port[1], k.af)
                )?;
            }
        }
        if let Some(st) = self.st {
            let (s, d) = (&st.src, &st.dst);
            if i32::from(proto) == IPPROTO_TCP {
                let both = s.wscale.get() != 0 && d.wscale.get() != 0;
                for p in [s, d] {
                    write!(
                        f,
                        " [lo={} high={} win={} modulator={}",
                        p.seqlo.get(),
                        p.seqhi.get(),
                        p.max_win.get(),
                        p.seqdiff.get()
                    )?;
                    if both {
                        write!(f, " wscale={}", p.wscale.get() & PF_WSCALE_MASK)?;
                    }
                    f.write_str("]")?;
                }
            }
            write!(f, " {}:{}", s.state.get(), d.state.get())?;
            write!(f, " @{}", st.rule.nr.get())?;
        }
        Ok(())
    }
}

/// `pf_set_protostate`: a state's peers' TCP states, `which` of them (`PF_PEER_SRC`,
/// `PF_PEER_DST`, `PF_PEER_BOTH`), set to `newstate`; a half open connection that becomes
/// established or closed leaves `states_halfopen`.
pub(crate) fn pf_set_protostate(st: &PfState, which: i32, newstate: u8) {
    if which == PF_PEER_DST || which == PF_PEER_BOTH {
        st.dst.state.set(newstate);
    }
    if which == PF_PEER_DST {
        return;
    }
    if st.src.state.get() != newstate {
        st.src.state.set(newstate);
    }
    st.uncount_half_open();
}

/// `pf_state_list_insert`: `st` at the state list's tail, the list's reference parked (the
/// C's `pf_state_ref`), under the list's ends lock (`pfs_mtx`).
pub(crate) fn pf_state_list_insert(st: &PfStateRef) {
    PoolArc::park(st);
    let mut ends = PF_STATE_LIST_MTX.lock();
    PF_STATE_LIST.insert_tail(&mut ends, st.as_pin());
}

/// `pf_state_list_remove`: `st` off the state list under its links lock held exclusively
/// (`links`, the C's `rw_assert_wrlock`) and its ends lock; the list's reference given
/// back, the last handle returned when it was the last (the C's `pf_state_unref`), for the
/// caller to drop once it no longer reads `st`.
pub(crate) fn pf_state_list_remove(
    links: &mut WriteWitness<'_>,
    st: &PfState,
) -> Option<PfStateRef> {
    {
        let mut ends = PF_STATE_LIST_MTX.lock();
        PF_STATE_LIST.remove(links, &mut ends, st);
    }
    PoolArc::drop_parked(st)
}

/// `pf_update_state_timeout`: `st`'s timeout `to` under its `mtx`, unless it is unlinked
/// ([`PfStateMtx::update_timeout`](crate::net::pf::pfvar_priv::PfStateMtx::update_timeout)).
pub(crate) fn pf_update_state_timeout(st: &PfState, to: u8) {
    st.mtx_enter().update_timeout(to);
}

/// Whether an existing state `sist` of a key of the family `af` collides with a new one of that
/// key, on the same interface `kif` and of the direction `dir` (`pf_state_key_attach`'s test):
/// the same wire family and direction, or an af-to state seen from its stack side in the other
/// direction.
fn pf_state_key_collides(sist: &PfState, kif: &PfiKif, dir: u8, af: u8) -> bool {
    let side = |i: usize| sist.key[i].get().map(|k| k.af);
    core::ptr::eq(&raw const *sist.kif, kif)
        && ((side(PF_SK_WIRE) == Some(af) && sist.conf.direction == dir)
            || (side(PF_SK_WIRE) != side(PF_SK_STACK)
                && side(PF_SK_STACK) == Some(af)
                && sist.conf.direction != dir))
}

/// Whether the state `sist` of a key of the protocol `proto` gives it to a new one that
/// collides with it: a TCP connection closed on both sides.
fn pf_state_key_reusable(sist: &PfState, proto: u8) -> bool {
    let closed = |peer: &PfStatePeer| i32::from(peer.state.get()) >= TCPS_FIN_WAIT_2;
    i32::from(proto) == IPPROTO_TCP && closed(&sist.src) && closed(&sist.dst)
}

/// An interface's name as pf's debug lines print it (`%s` of `pfik_name`).
pub(super) struct PfIfName<'a>(pub(super) &'a [u8]);

impl fmt::Display for PfIfName<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for &b in cstr(self.0) {
            write!(f, "{}", char::from(b))?;
        }
        Ok(())
    }
}

/// `pf_print_state_parts(st, idx == PF_SK_WIRE ? sk : NULL, idx == PF_SK_STACK ? sk : NULL)`.
fn parts_with<'a>(st: &'a PfState, sk: &'a PfStateKey, idx: usize) -> PfStateParts<'a> {
    PfStateParts {
        st: Some(st),
        skw: (idx == PF_SK_WIRE).then_some(sk),
        sks: (idx == PF_SK_STACK).then_some(sk),
    }
}

/// `pf_state_key_attach`: the key `sk` (the caller's handle, consumed) into `pf_statetbl`
/// for `st`'s side `idx` (`PF_SK_WIRE`, `PF_SK_STACK`), under the state lock exclusive (so
/// `PF_LOCK` too), and `st` onto the key's states. When an equal key is there already, `st`
/// takes that key, unless a state of it on the same interface collides: then `None` (`sk`
/// released), or, when that state's TCP connection has closed on both sides, the state it
/// replaces is returned in [`PfAttached::oldst`]. `None` too when no item can be had
/// (`PR_NOWAIT`); a new key then leaves the tree.
#[must_use = "a reused state (`oldst`) must be removed before any further attach"]
pub(crate) fn pf_state_key_attach<'s>(
    w: &mut StWrite<'_>,
    sk: PfStateKeyRef,
    st: &'s PfStateRef,
    idx: usize,
) -> Option<PfAttached<'s>> {
    kassert!(st.key[idx].get().is_none());
    sk.sk_removed.store(false, Ordering::Relaxed);
    // The existing key as a handle: the tree lends it only while the witness is borrowed,
    // and its list is changed below with the witness borrowed mutably.
    let cur = PF_STATETBL
        .insert(&mut **w, sk.as_pin())
        .map(|(_, cur)| PoolArc::from_ref(cur));
    let mut oldst = None;
    let (key, new) = match cur {
        None => (sk, true),
        Some(cur) => {
            sk.sk_removed.store(true, Ordering::Relaxed);
            // Every key of the tree is an item of `PF_STATE_KEY_PL`, which is recorded.
            let cur = cur?;
            for si in cur.sk_states.get(&**w) {
                let sist = &si.si_st;
                if !pf_state_key_collides(sist, &st.kif, st.conf.direction, sk.af) {
                    continue;
                }
                let reuse = pf_state_key_reusable(sist, sk.proto);
                if i64::from(PF_STATUS.debug.get()) >= i64::from(LOG_NOTICE) {
                    hal::prf::log(
                        LOG_NOTICE,
                        format_args!(
                            "pf: {} key attach {} on {}: {}, existing: {}\n",
                            if idx == PF_SK_WIRE { "wire" } else { "stack" },
                            if reuse { "reuse" } else { "failed" },
                            PfIfName(&st.kif.pfik_name),
                            parts_with(st, &sk, idx),
                            parts_with(sist, &sk, idx),
                        ),
                    );
                }
                if !reuse {
                    // Collision: the caller's key goes (`pf_state_key_unref`).
                    return None;
                }
                pf_set_protostate(sist, PF_PEER_BOTH, TCPS_CLOSED as u8);
                oldst = Some(sist.clone());
            }
            // Reuse the existing key; the caller's goes.
            drop(sk);
            (cur, false)
        }
    };
    let Some(item) = PF_STATE_ITEM_PL.get(PR_NOWAIT, || PfStateItem {
        si_entry: OwnedEntry::new(),
        si_st: st.clone(),
    }) else {
        if new {
            // Out of the tree; the caller's reference goes with `key`.
            PF_STATETBL.remove(&mut **w, &key);
            key.sk_removed.store(true, Ordering::Relaxed);
        }
        return None;
    };
    if new {
        // The tree's reference: the caller's, which the C's tree keeps; `key` itself
        // becomes the state's (`pf_state_key_ref`).
        PoolArc::park(&key);
    }
    if st.key[idx].set(key).is_err() {
        kassert!(false);
    }
    let k = st.key[idx].get()?;
    // The list is sorted: if-bound states before floating ones.
    let floating = PFI_ALL
        .get()
        .is_some_and(|all| PoolArc::ptr_eq(all, &st.kif));
    let list = k.sk_states.get_mut(&mut **w);
    let mut first = SecondaryRef::<PfStatelisthead>::new();
    if !floating {
        first.set(list.first());
    }
    match first.get() {
        Some(f) => list.insert_before(f, item),
        None => list.push(item),
    }
    Some(PfAttached { sk: k, oldst })
}

/// `pf_detach_state`: `st` off both its keys (the stack key once when it is the wire key);
/// the items, whose state handles are the C's `pf_state_unref`s, returned for the caller to
/// drop once it no longer reads `st`.
pub(crate) fn pf_detach_state(
    w: &mut StWrite<'_>,
    st: &PfState,
) -> [Option<PoolBox<PfStateItem>>; 2] {
    kassert!(st.key[PF_SK_WIRE].get().is_some());
    let wire = pf_state_key_detach(w, st, PF_SK_WIRE);
    kassert!(st.key[PF_SK_STACK].get().is_some());
    let same = match (st.key[PF_SK_WIRE].get(), st.key[PF_SK_STACK].get()) {
        (Some(a), Some(b)) => PoolArc::ptr_eq(a, b),
        _ => false,
    };
    let stack = if same {
        None
    } else {
        pf_state_key_detach(w, st, PF_SK_STACK)
    };
    [wire, stack]
}

/// `pf_state_key_detach`: `st`'s item off its key of side `idx`; a key left with no state
/// leaves the tree, is marked removed and unlinked from its reverse key and its pcb, and
/// the tree's reference is given back. The item is returned (its state handle the C's
/// `pf_state_unref`), `None` when `st` has no such key or is not on its list.
pub(crate) fn pf_state_key_detach(
    w: &mut StWrite<'_>,
    st: &PfState,
    idx: usize,
) -> Option<PoolBox<PfStateItem>> {
    let sk = st.key[idx].get()?;
    let list = sk.sk_states.get_mut(&mut **w);
    let is_st = |si: &PfStateItem| core::ptr::eq(&raw const *si.si_st, st);
    let item = if list.first().is_some_and(is_st) {
        list.pop()?
    } else {
        let mut found = SecondaryRef::new();
        found.set(list.iter().find(|si| is_st(si)));
        if !found.is_some() {
            return None;
        }
        list.take(found)
    };
    if list.is_empty() {
        PF_STATETBL.remove(&mut **w, sk);
        sk.sk_removed.store(true, Ordering::Relaxed);
        pf_state_key_unlink_reverse(w, sk);
        pf_state_key_unlink_inpcb(sk);
        // The state still names the key: never its last reference.
        drop(PoolArc::drop_parked(&**sk));
    }
    Some(item)
}

/// `pf_state_key_isvalid`: a key that is on the tree (not marked removed).
pub(crate) fn pf_state_key_isvalid(sk: Option<&PfStateKey>) -> bool {
    sk.is_some_and(|k| !k.sk_removed.load(Ordering::Relaxed))
}

/// `pf_state_key_link_reverse`: `sk` and `skrev`, the keys of a forwarded connection's two
/// directions, linked to each other, each slot holding a handle of the other, under the
/// state lock shared (`w`). A slot linked already keeps its key, which must be the one
/// given (the C's `KASSERT(old_reverse == skrev)` and `== sk`, on the slot's value).
pub(crate) fn pf_state_key_link_reverse<W: Witness + ?Sized>(
    w: &W,
    sk: &PfStateKeyRef,
    skrev: &PfStateKeyRef,
) {
    if pf_state_key_set_reverse(w, sk, skrev) {
        pf_state_key_set_reverse(w, skrev, sk);
    }
}

/// One slot of [`pf_state_key_link_reverse`]: a handle of `to` into `sk`'s empty slot
/// (`true`, the C's compare-and-swap won), or, when the slot is linked already (a packet of
/// the other direction, or a racing CPU, was first), `false` with the slot's own key checked
/// to be `to`. The handle given to a slot found full goes back at once: one count pair the
/// C's failed compare-and-swap does not make, only when the slot is full (the C calls this
/// only for a key whose reverse is not valid, `pf_find_state`).
fn pf_state_key_set_reverse<W: Witness + ?Sized>(
    w: &W,
    sk: &PfStateKey,
    to: &PfStateKeyRef,
) -> bool {
    if sk.sk_reverse.set_if_none(w, to.clone()).is_ok() {
        return true;
    }
    kassert!(
        sk.sk_reverse
            .get(w)
            .is_some_and(|old| core::ptr::eq(old, &raw const **to))
    );
    false
}

/// `pf_state_key_unlink_reverse`: `sk` and its reverse key unlinked from each other under
/// the state lock exclusive, their handles given back. `sk` may be its own reverse: one
/// slot, one handle, so the second slot read is the first, empty by then; any other reverse
/// key's slot must name `sk` (the C's `KASSERT(skrev->sk_reverse == sk)`).
pub(crate) fn pf_state_key_unlink_reverse(w: &mut StWrite<'_>, sk: &PfStateKey) {
    if let Some(skrev) = sk.sk_reverse.take(&mut **w) {
        if core::ptr::eq(&raw const *skrev, sk) {
            drop(skrev);
            return;
        }
        let back = skrev.sk_reverse.take(&mut **w);
        kassert!(
            back.as_ref()
                .is_some_and(|b| core::ptr::eq(&raw const **b, sk))
        );
        drop(back);
        drop(skrev);
    }
}

/// `pf_state_insert`: `st` into the state table by its two keys, into the id tree and onto the
/// state list, one state more of its interface; the caller has made it whole (its rules, its
/// peers, its timeout). A state with neither id nor creator gets the next id of this host.
/// `skw` and `sks` may be the same key; an equal key already there takes a key's place, so the
/// caller goes on with `st.key`.
///
/// `EEXIST` when a state on one of the keys collides, when there is no memory for the state's
/// place on a key, and when its id is taken: `st` is then in none of them, its keys spent.
pub(crate) fn pf_state_insert(
    w: &mut PfWrite,
    skw: PfStateKeyRef,
    sks: PfStateKeyRef,
    st: &PfStateRef,
) -> Result<(), Errno> {
    let same = PoolArc::ptr_eq(&skw, &sks);
    let mut sw = w.state_write();

    let wire = pf_state_key_attach(&mut sw, skw, st, PF_SK_WIRE).ok_or(Errno::EEXIST)?;
    let skw = wire.sk;
    if let Some(old) = wire.oldst {
        pf_remove_state(&mut sw, &old);
    }
    if same {
        // The key the wire side took, which may be another than the one given.
        let sks = if PoolArc::ptr_eq(skw, &sks) {
            sks
        } else {
            skw.clone()
        };
        if st.key[PF_SK_STACK].set(sks).is_err() {
            kassert!(false);
        }
    } else {
        let Some(stack) = pf_state_key_attach(&mut sw, sks, st, PF_SK_STACK) else {
            drop(pf_state_key_detach(&mut sw, st, PF_SK_WIRE));
            return Err(Errno::EEXIST);
        };
        if let Some(old) = stack.oldst {
            pf_remove_state(&mut sw, &old);
        }
    }

    if st.id.get() == 0 && st.creatorid.get() == 0 {
        st.id.set(PF_STATUS.stateid_next(sw.pf()).to_be());
        st.creatorid.set(PF_STATUS.hostid.get());
    }
    if TREE_ID.insert(&mut *sw, st.as_pin()).is_some() {
        dpfprintf(
            LOG_NOTICE,
            format_args!(
                "state insert failed: id: {:016x} creatorid: {:08x}",
                u64::from_be(st.id.get()),
                u32::from_be(st.creatorid.get())
            ),
        );
        drop(pf_detach_state(&mut sw, st));
        return Err(Errno::EEXIST);
    }
    st.count_half_open(&sw);
    pf_state_list_insert(st);
    PF_STATUS.fcounters.inc(FCNT_STATE_INSERT);
    PF_STATUS.states_inc(sw.pf());
    pfi_kif_ref(sw.pf_mut(), &st.kif, PFI_KIF_REF_STATE);
    drop(sw);
    crate::net::if_pfsync::pfsync_insert_state(st);
    Ok(())
}

/// `struct pf_state_key_cmp`: what a state key is looked up by.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct PfStateKeyCmp {
    /// `addr[2]`.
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
}

impl PfStateKeyCmp {
    /// `pf_state_compare_key`'s order of this key against the key `e` of the tree.
    pub(super) fn order(&self, e: &PfStateKey) -> CmpOrdering {
        self.hash
            .cmp(&e.hash)
            .then(self.proto.cmp(&e.proto))
            .then(self.af.cmp(&e.af))
            .then_with(|| pf_addr_compare(&self.addr[0], &e.addr[0], self.af))
            .then_with(|| pf_addr_compare(&self.addr[1], &e.addr[1], self.af))
            .then(self.port[0].cmp(&e.port[0]))
            .then(self.port[1].cmp(&e.port[1]))
            .then(self.rdomain.cmp(&e.rdomain))
    }
}

/// `pf_print_state_parts(NULL, key, NULL)` of a lookup's key.
impl fmt::Display for PfStateKeyCmp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_proto(f, self.proto)?;
        write!(
            f,
            " wire: ({}) {} {}",
            self.rdomain,
            PfHost(&self.addr[0], self.port[0], self.af),
            PfHost(&self.addr[1], self.port[1], self.af)
        )
    }
}

/// `pf_alloc_state_key`: a key of what `k` gives, on no tree, with no states; `flags` are the
/// pool's. `None` when there is no memory.
pub(crate) fn pf_alloc_state_key(flags: i32, k: &PfStateKeyCmp) -> Option<PfStateKeyRef> {
    PF_STATE_KEY_PL.get_homed(flags, || {
        PfStateKey::new(k.addr, k.port, k.rdomain, k.hash, k.af, k.proto)
    })
}

/// `pf_state_key_addr_setup`: the two addresses of a key of family `af` for the packet `pd`:
/// `saddr` at `sidx` and `daddr` at `didx`, except in IPv6 neighbor discovery. A solicitation
/// goes to its target, and an advertisement comes from its target (to nobody when it is
/// multicast), so that one state holds the question and its answer; with `multi`, another
/// ICMPv6 message comes from the link's all-nodes address. `None` for neighbor discovery with
/// `multi`: it has no such key.
pub(crate) fn pf_state_key_addr_setup(
    pd: &PfPdesc<'_>,
    sidx: usize,
    saddr: &PfAddr,
    didx: usize,
    daddr: &PfAddr,
    af: SaFamily,
    multi: bool,
) -> Option<[PfAddr; 2]> {
    let (mut s, mut d) = (Some(*saddr), Some(*daddr));
    let mut addr = [PfAddr::zeroed(); 2];
    if af != AF_INET && i32::from(pd.proto) == IPPROTO_ICMPV6 {
        // `pd->hdr.icmp6.icmp6_type`.
        match pd.hdr.bytes().first() {
            Some(&(ND_NEIGHBOR_SOLICIT | ND_NEIGHBOR_ADVERT)) if multi => return None,
            Some(&ND_NEIGHBOR_SOLICIT) => d = Some(pd.icmp6_addr()),
            Some(&ND_NEIGHBOR_ADVERT) => {
                s = Some(pd.icmp6_addr());
                // IN6_IS_ADDR_MULTICAST(&pd->dst->v6)
                if pd.ld8(pd.dst) == 0xff {
                    d = None;
                }
            }
            _ if multi => {
                addr[sidx].set_addr32(0, __IPV6_ADDR_INT32_MLL);
                addr[sidx].set_addr32(3, __IPV6_ADDR_INT32_ONE);
                s = None;
            }
            _ => {}
        }
    }
    if let Some(s) = s {
        pf_addrcpy(&mut addr[sidx], &s, af);
    }
    if let Some(d) = d {
        pf_addrcpy(&mut addr[didx], &d, af);
    }
    Some(addr)
}

/// `wrdom` of `pf_state_key_setup`: the routing domain that the translated key of a state of the
/// packet `pd` has, by the routing table `rtableid` its rules gave it (its own below 0).
pub(crate) fn pf_far_rdomain(pd: &PfPdesc<'_>, rtableid: i32) -> u16 {
    u32::try_from(rtableid).map_or(pd.rdomain, |id| rtable_l2(id) as u16)
}

/// `pf_state_key_setup`: the wire and stack keys (`PF_SK_WIRE`, `PF_SK_STACK`) of the state
/// that the packet `pd` makes: one key for both, unless the packet is translated, its routing
/// domain by `rtableid` (none below 0) included. `ENOMEM` when there is no memory.
pub(crate) fn pf_state_key_setup(
    pd: &PfPdesc<'_>,
    rtableid: i32,
) -> Result<[PfStateKeyRef; 2], Errno> {
    let key = |(sidx, didx), [saddr, daddr]: [&PfAddr; 2], ports: [u16; 2], af, proto, rdomain| {
        // Without `multi` there are always addresses.
        let addr =
            pf_state_key_addr_setup(pd, sidx, saddr, didx, daddr, af, false).unwrap_or_default();
        let mut port = [0; 2];
        (port[sidx], port[didx]) = (ports[0], ports[1]);
        let hash = pf_pkt_hash(af, proto, &addr[0], &addr[1], port[0], port[1]);
        let k = PfStateKeyCmp {
            addr,
            port,
            rdomain,
            hash,
            af,
            proto,
        };
        pf_alloc_state_key(PR_NOWAIT, &k).ok_or(Errno::ENOMEM)
    };
    let (sidx, didx) = (usize::from(pd.sidx), usize::from(pd.didx));
    let ports = [pd.osport, pd.odport];
    let (src, dst) = (pd.ld_addr(pd.src), pd.ld_addr(pd.dst));
    let afto = pd.af != pd.naf;

    let sk1 = key(
        (sidx, didx),
        [&src, &dst],
        ports,
        pd.af,
        pd.proto,
        pd.rdomain,
    )?;
    let wrdom = pf_far_rdomain(pd, rtableid);

    let sk2 = if pf_aneq(&pd.nsaddr, &src, pd.af)
        || pf_aneq(&pd.ndaddr, &dst, pd.af)
        || [pd.nsport, pd.ndport] != ports
        || wrdom != pd.rdomain
        || afto
    {
        // NAT or NAT64, whose key runs the other way.
        let at = if afto { (didx, sidx) } else { (sidx, didx) };
        let proto = match i32::from(pd.proto) {
            IPPROTO_ICMP if afto => IPPROTO_ICMPV6 as u8,
            IPPROTO_ICMPV6 if afto => IPPROTO_ICMP as u8,
            _ => pd.proto,
        };
        key(
            at,
            [&pd.nsaddr, &pd.ndaddr],
            [pd.nsport, pd.ndport],
            pd.naf,
            proto,
            wrdom,
        )?
    } else {
        sk1.clone()
    };

    let keys = if pd.dir == PF_IN {
        [sk1, sk2]
    } else {
        [sk2, sk1]
    };
    dpfprintf(
        LOG_DEBUG,
        format_args!(
            "key setup: {}",
            PfStateParts {
                st: None,
                skw: Some(&keys[PF_SK_WIRE]),
                sks: Some(&keys[PF_SK_STACK]),
            }
        ),
    );
    Ok(keys)
}

/// `pf_find_state_byid`: the state of `id` and `creatorid` (network order both), under the
/// state lock held either way (`w`).
pub(crate) fn pf_find_state_byid<W: Witness + ?Sized>(
    w: &W,
    id: u64,
    creatorid: u32,
) -> Option<&PfState> {
    PF_STATUS.fcounters.inc(FCNT_STATE_SEARCH);
    TREE_ID.find_by(w, |e| pf_state_id_order(id, creatorid, e))
}

/// `pf_find_state_all`: the first state of the key `key`, seen on the side `dir` gives (the
/// wire key for `PF_IN`, the stack key for `PF_OUT`, either for `PF_INOUT`), under the state
/// lock held either way (`w`); `more`, when given, grows by the states after it.
pub(crate) fn pf_find_state_all<'a, W: Witness + ?Sized>(
    w: &'a W,
    key: &PfStateKeyCmp,
    dir: u8,
    more: Option<&mut i32>,
) -> Option<&'a PfState> {
    PF_STATUS.fcounters.inc(FCNT_STATE_SEARCH);
    let sk = PF_STATETBL.find_by(w, |e| key.order(e))?;
    let side = if dir == PF_IN {
        PF_SK_WIRE
    } else {
        PF_SK_STACK
    };
    let mut states = sk
        .sk_states
        .get(w)
        .iter()
        .map(|si| &*si.si_st)
        .filter(|st| {
            dir == PF_INOUT
                || st.key[side]
                    .get()
                    .is_some_and(|k| core::ptr::eq(&raw const **k, sk))
        });
    let first = states.next()?;
    if let Some(more) = more {
        for _ in states {
            *more += 1;
        }
    }
    Some(first)
}

/// Whether a new state can have a translated key ([`pf_state_key_free`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PfKeyFree {
    /// Of any interface asked for.
    Yes,
    /// Of one of them, and not of another.
    Some,
    /// Of none, which only the insertion minds.
    Refused,
    /// An answer to it would belong to another state.
    No,
}

/// Whether a new state can have the translated key `key`. It cannot when an answer by it, which
/// goes the way `dir`, belongs to another state (`pf_find_state`): one that has the key on the
/// side such a packet comes to, or, of the answers that come in, one of `af-to` that has it on
/// either; the C's search asks for the first alone (`docs/OPENBSD_BUGS.md` 958). Nor when the
/// insertion would refuse a state of the direction `way` and of each interface of `kifs`: the
/// one the state will be of, the two it may be of, or none to ask nothing of the insertion.
/// Under the state lock held either way (`w`).
pub(crate) fn pf_state_key_free<W: Witness + ?Sized>(
    w: &W,
    key: &PfStateKeyCmp,
    dir: u8,
    kifs: &[&PfiKif],
    way: u8,
) -> PfKeyFree {
    PF_STATUS.fcounters.inc(FCNT_STATE_SEARCH);
    let Some(sk) = PF_STATETBL.find_by(w, |e| key.order(e)) else {
        return PfKeyFree::Yes;
    };
    let to = if dir == PF_IN {
        PF_SK_WIRE
    } else {
        PF_SK_STACK
    };
    // A bit for each of `kifs`, those the insertion refuses.
    let (mut refused, all) = (0u8, (1u8 << kifs.len()) - 1);
    let taken = sk.sk_states.get(w).iter().any(|si| {
        let sist = &si.si_st;
        let side = |i: usize| sist.key[i].get();
        let afto = side(PF_SK_WIRE).map(|k| k.af) != side(PF_SK_STACK).map(|k| k.af);
        side(to).is_some_and(|k| core::ptr::eq(&raw const **k, sk)) || afto && dir == PF_IN || {
            let kif = |kif: &&PfiKif| pf_state_key_collides(sist, kif, way, key.af);
            if let Some(i) = kifs.iter().position(kif)
                && !pf_state_key_reusable(sist, key.proto)
            {
                refused |= 1 << i;
            }
            false
        }
    });
    match refused {
        _ if taken => PfKeyFree::No,
        0 => PfKeyFree::Yes,
        _ if refused == all => PfKeyFree::Refused,
        _ => PfKeyFree::Some,
    }
}

/// `pf_print_state`: a state as pf's debug lines print it.
pub(crate) fn pf_print_state(st: &PfState) -> PfStateParts<'_> {
    PfStateParts {
        st: Some(st),
        skw: None,
        sks: None,
    }
}

/// What the pf tests leave in the state table's statics, forgotten (testing.md's reset
/// rule): the purge cursor's handle, never dropped. The trees and the state list lend no way
/// to drop their links (a pinned index panics before it lets an element go unlinked), so
/// every test takes off what it put on, which the fixture checks. And the ids begin somewhere,
/// as `DIOCSTART` has them begin: a state of id 0 and creator 0 is one that has none yet.
#[cfg(test)]
pub(crate) fn pf_test_reset() {
    core::mem::forget(crate::net::pf::pfvar_priv::PF_PURGE.lock().take());
    if PF_STATUS.stateid() == 0 {
        PF_STATUS.set_stateid(&crate::net::pf::pfvar_priv::pf_lock(), 1 << 32);
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::vec::Vec;

    use hal::mem::pool::PoolArc;
    use sysdefs::net::pfvar::{PF_PEER_SRC, PF_TCPS_PROXY_DST, PF_TCPS_PROXY_SRC};
    use sysdefs::netinet::icmp6::NdNeighborSolicit;
    use sysdefs::netinet::tcp_fsm::{TCPS_ESTABLISHED, TCPS_SYN_SENT, TCPS_TIME_WAIT};

    use super::*;
    use crate::net::pf::pd::{PfPdescHdr, testpd};
    use crate::net::pf::pfvar::PfiKifRef;
    use crate::net::pf::pfvar_priv::{
        PF_PURGE, PF_STATE_LIST_RWL, PF_STATE_PL, PF_STATETBL, TREE_ID, pf_lock, pf_state_read,
        testpf,
    };

    /// The fixture, and the state table and list empty as every test leaves them.
    fn setup() -> std::sync::MutexGuard<'static, ()> {
        let turn = testpf::setup();
        pf_test_reset();
        let r = pf_state_read();
        assert!(PF_STATETBL.is_empty(&*r) && TREE_ID.is_empty(&*r));
        drop(r);
        assert!(walk().is_empty(), "the state list as every test leaves it");
        turn
    }

    /// The kif of `all`, made by the fixture.
    fn all() -> PfiKifRef {
        PFI_ALL.get().unwrap().clone()
    }

    /// Detaches `st` from the keys it has and drops the items.
    fn detach(st: &PfStateRef) {
        let mut pf = pf_lock();
        let mut w = pf.state_write();
        for i in [PF_SK_WIRE, PF_SK_STACK] {
            drop(pf_state_key_detach(&mut w, st, i));
        }
    }

    const A4: [u8; 16] = [10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    const B4: [u8; 16] = [192, 168, 7, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    const N4: [u8; 16] = [203, 0, 113, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    const A6: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const B6: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    const T6: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7];
    const SOLICITED: [u8; 16] = [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, 0, 0, 7];
    const ALL_NODES: [u8; 16] = [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

    fn addr(b: &[u8; 16]) -> PfAddr {
        PfAddr { addr8: *b }
    }

    /// The descriptor of a packet of `proto` from `a`, port 1000, to `b`, port 80, as
    /// `pf_setup_pdesc` leaves it for `dir`.
    fn packet(af: u8, proto: u8, dir: u8, a: &[u8; 16], b: &[u8; 16]) -> PfPdesc<'static> {
        let mut h = [0u8; 24];
        if proto == testpd::TCP || proto == testpd::UDP {
            h[..4].copy_from_slice(&[3, 0xe8, 0, 80]);
            h[12] = 0x50;
        }
        let mut pd = testpd::desc(&testpd::ip(af, proto, a, b, &h));
        pd.dir = dir;
        (pd.sidx, pd.didx) = if dir == PF_IN { (0, 1) } else { (1, 0) };
        (pd.osport, pd.odport) = (testpd::port(1000), testpd::port(80));
        (pd.nsport, pd.ndport) = (pd.osport, pd.odport);
        pd
    }

    /// The members of a key, its hash checked to be the packet's.
    fn members(k: &PfStateKey) -> ([PfAddr; 2], [u16; 2], u16, u8, u8) {
        let hash = pf_pkt_hash(k.af, k.proto, &k.addr[0], &k.addr[1], k.port[0], k.port[1]);
        assert_eq!(k.hash, hash);
        assert!(k.sk_removed.load(Ordering::Relaxed));
        (k.addr, k.port, k.rdomain, k.af, k.proto)
    }

    /// An untranslated packet has one key, the lower index its source's when it comes in and
    /// its destination's when it goes out; a translated one a wire and a stack key, the
    /// packet's own on the side it comes from.
    #[test]
    fn a_packet_s_state_has_one_key_or_two() {
        let _s = testpd::setup();
        let nout = PF_STATE_KEY_PL.nout();
        let (p1000, p80, p5000) = (testpd::port(1000), testpd::port(80), testpd::port(5000));
        let (a, b, n) = (addr(&A4), addr(&B4), addr(&N4));
        for (dir, addrs, ports) in [
            (PF_IN, [a, b], [p1000, p80]),
            (PF_OUT, [b, a], [p80, p1000]),
        ] {
            let mut pd = packet(AF_INET, testpd::TCP, dir, &A4, &B4);
            pd.rdomain = 3;
            let keys = pf_state_key_setup(&pd, -1).unwrap();
            assert!(PoolArc::ptr_eq(&keys[0], &keys[1]));
            assert_eq!(PF_STATE_KEY_PL.nout(), nout + 1);
            let own = (addrs, ports, 3, AF_INET, testpd::TCP);
            assert_eq!(members(&keys[0]), own);
            drop(keys);

            // The source translated, its address and its port.
            (pd.nsaddr, pd.nsport) = (n, p5000);
            let s = usize::from(pd.sidx);
            let (mut naddrs, mut nports) = (addrs, ports);
            (naddrs[s], nports[s]) = (n, p5000);
            let keys = pf_state_key_setup(&pd, -1).unwrap();
            let (from, to) = if dir == PF_IN {
                (PF_SK_WIRE, PF_SK_STACK)
            } else {
                (PF_SK_STACK, PF_SK_WIRE)
            };
            assert_eq!(members(&keys[from]), own);
            let nat = (naddrs, nports, 3, AF_INET, testpd::TCP);
            assert_eq!(members(&keys[to]), nat);
            drop(keys);

            // Only the destination's port.
            let mut pd = packet(AF_INET, testpd::TCP, dir, &A4, &B4);
            pd.ndport = p5000;
            let keys = pf_state_key_setup(&pd, -1).unwrap();
            let mut nports = ports;
            nports[usize::from(pd.didx)] = p5000;
            assert_eq!(members(&keys[from]).1, ports);
            assert_eq!(members(&keys[to]).1, nports);
            drop(keys);

            // Only the routing domain: table 0 is of domain 0.
            pd.ndport = pd.odport;
            pd.rdomain = 3;
            let keys = pf_state_key_setup(&pd, 0).unwrap();
            assert_eq!((keys[from].rdomain, keys[to].rdomain), (3, 0));
            assert_eq!(keys[from].addr, keys[to].addr);
        }
        assert_eq!(PF_STATE_KEY_PL.nout(), nout);
    }

    /// af-to: the other key is of the other family, runs the other way, and ICMP becomes the
    /// other family's.
    #[test]
    fn a_state_between_families_has_a_key_of_each() {
        let _s = testpd::setup();
        let (p1000, p80) = (testpd::port(1000), testpd::port(80));
        for (proto, other) in [(testpd::TCP, testpd::TCP), (testpd::ICMP6, testpd::ICMP)] {
            let mut pd = packet(AF_INET6, proto, PF_IN, &A6, &B6);
            (pd.naf, pd.nsaddr, pd.ndaddr) = (AF_INET, addr(&N4), addr(&B4));
            let keys = pf_state_key_setup(&pd, -1).unwrap();
            assert_eq!(
                members(&keys[PF_SK_WIRE]),
                ([addr(&A6), addr(&B6)], [p1000, p80], 0, AF_INET6, proto)
            );
            assert_eq!(
                members(&keys[PF_SK_STACK]),
                ([addr(&B4), addr(&N4)], [p80, p1000], 0, AF_INET, other)
            );
        }
        let mut pd = packet(AF_INET, testpd::ICMP, PF_IN, &A4, &B4);
        (pd.naf, pd.nsaddr, pd.ndaddr) = (AF_INET6, addr(&A6), addr(&B6));
        let keys = pf_state_key_setup(&pd, -1).unwrap();
        assert_eq!(keys[PF_SK_STACK].proto, testpd::ICMP6);
        assert_eq!(keys[PF_SK_STACK].addr, [addr(&B6), addr(&A6)]);
    }

    /// `pf_state_key_addr_setup`'s cases: neighbor discovery by its target, a multicast
    /// destination by nobody, `multi` from all nodes, and everything else as given.
    #[test]
    fn neighbor_discovery_is_keyed_by_its_target() {
        let _s = testpd::setup();
        let (a, b, t, z) = (addr(&A6), addr(&B6), addr(&T6), PfAddr::zeroed());
        let ns = |type_: u8, dst: &[u8; 16]| {
            let mut pd = packet(AF_INET6, testpd::ICMP6, PF_IN, &A6, dst);
            let mut h = NdNeighborSolicit::default();
            h.nd_ns_target.s6_addr.copy_from_slice(&T6);
            pd.hdr = PfPdescHdr::NdNs(h);
            pd.hdr.bytes_mut()[0] = type_;
            pd
        };
        let (solicit, advert) = (ND_NEIGHBOR_SOLICIT, ND_NEIGHBOR_ADVERT);
        let m = addr(&ALL_NODES);
        for (type_, dst, multi, want) in [
            (solicit, &SOLICITED, false, Some([a, t])),
            (solicit, &SOLICITED, true, None),
            (advert, &B6, false, Some([t, b])),
            (advert, &ALL_NODES, false, Some([t, z])),
            (advert, &B6, true, None),
            (128, &B6, false, Some([a, b])),
            (128, &B6, true, Some([m, b])),
        ] {
            let pd = ns(type_, dst);
            let d = pd.ld_addr(pd.dst);
            let got = pf_state_key_addr_setup(&pd, 0, &a, 1, &d, AF_INET6, multi);
            assert_eq!(got, want, "type {type_} multi {multi}");
            let back = pf_state_key_addr_setup(&pd, 1, &a, 0, &d, AF_INET6, multi);
            assert_eq!(
                back,
                want.map(|[x, y]| [y, x]),
                "type {type_} the other way"
            );
        }
        // The translated key of an IPv6 packet that leaves as IPv4, and a protocol that is
        // not ICMPv6 whatever its first byte: the addresses as given, IPv4's first word only.
        let pd = ns(solicit, &SOLICITED);
        let mut junk = addr(&A4);
        junk.set_addr32(2, 9);
        assert_eq!(
            pf_state_key_addr_setup(&pd, 0, &junk, 1, &addr(&B4), AF_INET, true),
            Some([addr(&A4), addr(&B4)])
        );
        let mut pd = ns(solicit, &SOLICITED);
        pd.proto = testpd::UDP;
        assert_eq!(
            pf_state_key_addr_setup(&pd, 0, &a, 1, &b, AF_INET6, true),
            Some([a, b])
        );
    }

    #[test]
    fn a_state_is_attached_with_both_keys_and_detached() {
        let _turn = setup();
        let kif = testpf::kif("em0");
        let (keys, states) = (PF_STATE_KEY_PL.nout(), PF_STATE_PL.nout());
        let st = testpf::state(&kif, PF_IN, 1);
        let skw = testpf::key(0x0a00_0001, 80, 0x0a00_0002, 1000, 1);
        let sks = testpf::key(0x0a00_0001, 80, 0xc0a8_0002, 1000, 2);
        {
            let mut pf = pf_lock();
            let mut w = pf.state_write();
            let a = pf_state_key_attach(&mut w, skw, &st, PF_SK_WIRE).unwrap();
            assert!(a.oldst.is_none());
            let b = pf_state_key_attach(&mut w, sks, &st, PF_SK_STACK).unwrap();
            assert!(b.oldst.is_none());
            for i in [PF_SK_WIRE, PF_SK_STACK] {
                let k = st.key[i].get().unwrap();
                assert!(pf_state_key_isvalid(Some(k)));
                assert!(
                    PF_STATETBL
                        .find(&*w, k)
                        .is_some_and(|f| core::ptr::eq(f, &**k))
                );
                assert_eq!(k.sk_states.get(&*w).iter().count(), 1);
                assert_eq!(PoolArc::count(k), 2, "the tree's and the state's");
            }
            assert!(TREE_ID.insert(&mut *w, st.as_pin()).is_none());
            TREE_ID.remove(&mut *w, &st);
        }
        assert_eq!(PoolArc::count(&st), 3, "the test's and the two items'");
        {
            let mut pf = pf_lock();
            let mut w = pf.state_write();
            let items = pf_detach_state(&mut w, &st);
            assert!(items.iter().all(Option::is_some));
        }
        for i in [PF_SK_WIRE, PF_SK_STACK] {
            assert!(!pf_state_key_isvalid(st.key[i].get().map(|k| &**k)));
        }
        assert_eq!(PoolArc::count(&st), 1);
        drop(st);
        assert_eq!((PF_STATE_KEY_PL.nout(), PF_STATE_PL.nout()), (keys, states));
    }

    #[test]
    fn a_colliding_state_is_refused_and_a_closed_one_reused() {
        let _turn = setup();
        let kif = testpf::kif("em0");
        let keys = PF_STATE_KEY_PL.nout();
        let k = || testpf::key(0x0a00_0001, 22, 0x0a00_0002, 5000, 3);
        let (st1, st2, st3) = (
            testpf::state(&kif, PF_IN, 1),
            testpf::state(&kif, PF_IN, 2),
            testpf::state(&kif, PF_IN, 3),
        );
        {
            let mut pf = pf_lock();
            let mut w = pf.state_write();
            // the same key for the second side too, as pf_state_insert's `same`
            let a = pf_state_key_attach(&mut w, k(), &st1, PF_SK_WIRE).unwrap();
            let first = PoolArc::as_ptr(a.sk);
            assert!(
                pf_state_key_attach(&mut w, k(), &st2, PF_SK_WIRE).is_none(),
                "collision"
            );
            assert!(st2.key[PF_SK_WIRE].get().is_none());
            st1.src.state.set(TCPS_TIME_WAIT as u8);
            st1.dst.state.set(TCPS_TIME_WAIT as u8);
            let b = pf_state_key_attach(&mut w, k(), &st3, PF_SK_WIRE).unwrap();
            assert_eq!(PoolArc::as_ptr(b.sk), first, "the existing key is reused");
            assert!(b.oldst.as_ref().is_some_and(|o| PoolArc::ptr_eq(o, &st1)));
            assert_eq!(st1.src.state.get(), TCPS_CLOSED as u8);
            assert_eq!(st1.dst.state.get(), TCPS_CLOSED as u8);
            assert_eq!(b.sk.sk_states.get(&*w).iter().count(), 2);
        }
        detach(&st1);
        assert!(pf_state_key_isvalid(
            st3.key[PF_SK_WIRE].get().map(|k| &**k)
        ));
        detach(&st3);
        drop((st1, st2, st3));
        assert_eq!(PF_STATE_KEY_PL.nout(), keys);
    }

    /// The wire and stack keys of a TCP connection seen on `em0` as `st`'s, the wire key
    /// first (the same connection each call, so a second state meets the first's keys).
    fn wire_and_stack() -> (PfStateKeyRef, PfStateKeyRef) {
        (
            testpf::key(0x0a00_0001, 22, 0x0a00_0002, 5000, 6),
            testpf::key(0x0a00_0001, 22, 0xc0a8_0002, 5000, 7),
        )
    }

    /// `st`'s two keys attached, no state reused.
    fn attach_both(st: &PfStateRef) {
        let (kw, ks) = wire_and_stack();
        let mut pf = pf_lock();
        let mut w = pf.state_write();
        assert!(pf_state_key_attach(&mut w, kw, st, PF_SK_WIRE).is_some_and(|a| a.oldst.is_none()));
        assert!(
            pf_state_key_attach(&mut w, ks, st, PF_SK_STACK).is_some_and(|a| a.oldst.is_none())
        );
    }

    /// The contract of [`PfAttached::oldst`] (F3 of N8.5a's review): `pf_state_insert`
    /// removes the reused state before the stack attach, as `pf.c:1100` does inside the wire
    /// attach, and the stack attach is then accepted; without the removal it is refused, as
    /// the wire attach closed the old state's peers.
    #[test]
    fn a_reused_state_is_removed_before_the_next_attach() {
        let _turn = setup();
        let kif = testpf::kif("em0");
        let keys = PF_STATE_KEY_PL.nout();
        for remove in [true, false] {
            let old = testpf::state(&kif, PF_IN, 1);
            let new = testpf::state(&kif, PF_IN, 2);
            attach_both(&old);
            old.src.state.set(TCPS_TIME_WAIT as u8);
            old.dst.state.set(TCPS_TIME_WAIT as u8);
            let (kw, ks) = wire_and_stack();
            let mut pf = pf_lock();
            let mut w = pf.state_write();
            let oldst = pf_state_key_attach(&mut w, kw, &new, PF_SK_WIRE)
                .and_then(|a| a.oldst)
                .unwrap();
            assert!(PoolArc::ptr_eq(&oldst, &old));
            if remove {
                // `pf_remove_state`'s part over the indices: the state off its keys.
                drop(pf_detach_state(&mut w, &oldst));
                drop(oldst);
                let b = pf_state_key_attach(&mut w, ks, &new, PF_SK_STACK).unwrap();
                assert!(b.oldst.is_none());
                assert_eq!(b.sk.sk_states.get(&*w).iter().count(), 1);
                drop(w);
                drop(pf);
            } else {
                drop(oldst);
                assert!(
                    pf_state_key_attach(&mut w, ks, &new, PF_SK_STACK).is_none(),
                    "the old state, closed and still on the stack key, collides"
                );
                assert!(new.key[PF_SK_STACK].get().is_none());
                drop(w);
                drop(pf);
                detach(&old);
            }
            detach(&new);
            assert_eq!(PoolArc::count(&old), 1);
            assert_eq!(PoolArc::count(&new), 1);
        }
        assert_eq!(PF_STATE_KEY_PL.nout(), keys);
    }

    /// A state whose stack key is its wire key (`pf_state_insert`'s `same`) is detached from
    /// it once: one item, and the key leaves the tree with its last state.
    #[test]
    fn a_key_shared_by_wire_and_stack_is_detached_once() {
        let _turn = setup();
        let kif = testpf::kif("em0");
        let keys = PF_STATE_KEY_PL.nout();
        let st = testpf::state(&kif, PF_IN, 1);
        {
            let mut pf = pf_lock();
            let mut w = pf.state_write();
            let k = testpf::key(0x0a00_0001, 53, 0x0a00_0002, 4000, 8);
            let a = pf_state_key_attach(&mut w, k, &st, PF_SK_WIRE).unwrap();
            let shared = a.sk.clone();
            assert!(st.key[PF_SK_STACK].set(shared).is_ok());
            let k = st.key[PF_SK_WIRE].get().unwrap();
            assert_eq!(k.sk_states.get(&*w).iter().count(), 1);
            assert_eq!(PoolArc::count(k), 3, "the tree's and the two slots'");
        }
        assert_eq!(PoolArc::count(&st), 2, "the test's and the one item's");
        {
            let mut pf = pf_lock();
            let mut w = pf.state_write();
            let items = pf_detach_state(&mut w, &st);
            assert!(items[PF_SK_WIRE].is_some() && items[PF_SK_STACK].is_none());
            let k = st.key[PF_SK_WIRE].get().unwrap();
            assert!(!pf_state_key_isvalid(Some(k)));
            assert!(PF_STATETBL.is_empty(&*w));
        }
        assert_eq!(PoolArc::count(&st), 1);
        drop(st);
        assert_eq!(PF_STATE_KEY_PL.nout(), keys);
    }

    /// No item for the state's place on the key (`PR_NOWAIT`): the attach fails, and a key
    /// it had just inserted leaves the tree marked removed, the caller's reference with it.
    #[test]
    fn an_attach_without_an_item_takes_its_new_key_out() {
        let _turn = setup();
        let kif = testpf::kif("em0");
        let keys = PF_STATE_KEY_PL.nout();
        let st = testpf::state(&kif, PF_IN, 1);
        let k = testpf::key(0x0a00_0001, 25, 0x0a00_0002, 6000, 9);
        let held = k.clone();
        let out = u32::try_from(PF_STATE_ITEM_PL.nout()).unwrap();
        PF_STATE_ITEM_PL.set_hardlimit(out).unwrap();
        {
            let mut pf = pf_lock();
            let mut w = pf.state_write();
            let failed = pf_state_key_attach(&mut w, k, &st, PF_SK_WIRE).is_none();
            PF_STATE_ITEM_PL.set_hardlimit(u32::MAX).unwrap();
            assert!(failed);
            assert!(PF_STATETBL.is_empty(&*w));
        }
        assert!(st.key[PF_SK_WIRE].get().is_none());
        assert!(!pf_state_key_isvalid(Some(&held)));
        assert_eq!(PoolArc::count(&held), 1, "only the test's handle is left");
        drop((held, st));
        assert_eq!(PF_STATE_KEY_PL.nout(), keys);
    }

    /// The line a refused attach logs at `LOG_NOTICE`, as `pf.c:1049-1062`'s `log` and
    /// `pf_print_state_parts` write it, worked out by hand from the C's formats.
    #[test]
    fn a_collision_logs_the_c_line() {
        let _turn = setup();
        let kif = testpf::kif("em0");
        let k = || {
            testpf::key(
                0x0a00_0001u32.to_be(),
                22u16.to_be(),
                0x0a00_0002u32.to_be(),
                5000u16.to_be(),
                10,
            )
        };
        let (st1, st2) = (testpf::state(&kif, PF_IN, 1), testpf::state(&kif, PF_IN, 2));
        let debug = PF_STATUS.debug.get();
        PF_STATUS.debug.set(LOG_NOTICE as u32);
        {
            let mut pf = pf_lock();
            let mut w = pf.state_write();
            assert!(pf_state_key_attach(&mut w, k(), &st1, PF_SK_WIRE).is_some());
            assert!(pf_state_key_attach(&mut w, k(), &st2, PF_SK_WIRE).is_none());
        }
        PF_STATUS.debug.set(debug);
        let parts = "TCP in wire: (0) 10.0.0.1:22 10.0.0.2:5000 \
                     [lo=0 high=0 win=0 modulator=0] [lo=0 high=0 win=0 modulator=0] 0:0 @0";
        let line =
            std::format!("<5>pf: wire key attach failed on em0: {parts}, existing: {parts}\n");
        assert_eq!(crate::testutil::printf_count_here(&line), 1, "{line}");
        detach(&st1);
    }

    #[test]
    fn bound_states_come_before_floating_ones() {
        let _turn = setup();
        let (em0, em1, all) = (testpf::kif("em0"), testpf::kif("em1"), all());
        let fl = testpf::state(&all, PF_IN, 1);
        let b1 = testpf::state(&em0, PF_IN, 2);
        let b2 = testpf::state(&em1, PF_IN, 3);
        let fl2 = testpf::state(&all, PF_OUT, 4);
        let k = || testpf::key(0x0a00_0001, 53, 0x0a00_0009, 999, 4);
        {
            let mut pf = pf_lock();
            let mut w = pf.state_write();
            for st in [&fl, &b1, &b2, &fl2] {
                assert!(pf_state_key_attach(&mut w, k(), st, PF_SK_WIRE).is_some());
            }
            let key = fl.key[PF_SK_WIRE].get().unwrap();
            let order: Vec<u64> = key
                .sk_states
                .get(&*w)
                .iter()
                .map(|si| si.si_st.id.get())
                .collect();
            assert_eq!(order, [3, 2, 1, 4]);
        }
        // Detaching from the middle, then the head, then the tail.
        for st in [&b1, &b2, &fl2, &fl] {
            detach(st);
        }
    }

    #[test]
    fn a_key_held_by_a_handle_outlives_the_tree() {
        let _turn = setup();
        let kif = testpf::kif("em0");
        let keys = PF_STATE_KEY_PL.nout();
        let st = testpf::state(&kif, PF_IN, 1);
        let held;
        {
            let mut pf = pf_lock();
            let mut w = pf.state_write();
            let k = testpf::key(1, 1, 2, 2, 5);
            held = k.clone();
            assert!(pf_state_key_attach(&mut w, k, &st, PF_SK_WIRE).is_some());
            assert!(pf_state_key_isvalid(Some(&held)));
        }
        detach(&st);
        assert!(!pf_state_key_isvalid(Some(&held)));
        drop(st);
        assert_eq!(PoolArc::count(&held), 1);
        assert_eq!(PF_STATE_KEY_PL.nout(), keys + 1);
        drop(held);
        assert_eq!(PF_STATE_KEY_PL.nout(), keys);
    }

    #[test]
    fn the_reverse_link_is_made_once_and_undone_by_the_detach() {
        let _turn = setup();
        let kif = testpf::kif("em0");
        let keys = PF_STATE_KEY_PL.nout();
        let (s1, s2) = (
            testpf::state(&kif, PF_IN, 1),
            testpf::state(&kif, PF_OUT, 2),
        );
        {
            let mut pf = pf_lock();
            let mut w = pf.state_write();
            assert!(pf_state_key_attach(&mut w, testpf::key(1, 1, 2, 2, 6), &s1, 0).is_some());
            assert!(pf_state_key_attach(&mut w, testpf::key(3, 3, 4, 4, 7), &s2, 0).is_some());
        }
        let (a, b) = (
            s1.key[0].get().unwrap().clone(),
            s2.key[0].get().unwrap().clone(),
        );
        {
            let r = pf_state_read();
            pf_state_key_link_reverse(&*r, &a, &b);
            // The loser of the race and a second packet change nothing.
            pf_state_key_link_reverse(&*r, &a, &b);
            pf_state_key_link_reverse(&*r, &b, &a);
            assert!(a.sk_reverse.get(&*r).is_some_and(|k| core::ptr::eq(k, &*b)));
            assert!(b.sk_reverse.get(&*r).is_some_and(|k| core::ptr::eq(k, &*a)));
        }
        assert_eq!((PoolArc::count(&a), PoolArc::count(&b)), (4, 4));
        detach(&s1);
        {
            let r = pf_state_read();
            assert!(a.sk_reverse.get(&*r).is_none() && b.sk_reverse.get(&*r).is_none());
        }
        assert_eq!(PoolArc::count(&b), 3, "the test's, the tree's, the state's");
        detach(&s2);
        drop((s1, s2, a, b));
        assert_eq!(PF_STATE_KEY_PL.nout(), keys);
    }

    #[test]
    fn a_key_its_own_reverse_holds_one_handle() {
        let _turn = setup();
        let kif = testpf::kif("em0");
        let st = testpf::state(&kif, PF_IN, 1);
        {
            let mut pf = pf_lock();
            let mut w = pf.state_write();
            assert!(pf_state_key_attach(&mut w, testpf::key(5, 5, 5, 5, 8), &st, 0).is_some());
        }
        let k = st.key[0].get().unwrap().clone();
        pf_state_key_link_reverse(&*pf_state_read(), &k, &k);
        assert_eq!(
            PoolArc::count(&k),
            4,
            "the test's, the tree's, the state's, the slot's"
        );
        detach(&st);
        assert_eq!(PoolArc::count(&k), 2);
    }

    /// Two keys on the tree, each on its own state (`seed` apart from other tests' keys).
    fn two_keys(seed: u32) -> (PfStateRef, PfStateRef, PfStateKeyRef, PfStateKeyRef) {
        let kif = testpf::kif("em0");
        let (s1, s2) = (
            testpf::state(&kif, PF_IN, 1),
            testpf::state(&kif, PF_OUT, 2),
        );
        {
            let mut pf = pf_lock();
            let mut w = pf.state_write();
            let k1 = testpf::key(seed, 1, seed + 1, 2, 6);
            let k2 = testpf::key(seed + 2, 3, seed + 3, 4, 7);
            assert!(pf_state_key_attach(&mut w, k1, &s1, 0).is_some());
            assert!(pf_state_key_attach(&mut w, k2, &s2, 0).is_some());
        }
        let (a, b) = (
            s1.key[0].get().unwrap().clone(),
            s2.key[0].get().unwrap().clone(),
        );
        (s1, s2, a, b)
    }

    /// The compare-and-swap's loser (review 1's F1): `set_if_none` refused on a full slot,
    /// the slot's own key checked against the one given, the handle given back; on the first
    /// slot (a packet of the other direction first) and on the second (a racing CPU that
    /// filled it). Under `diagnostic` the check is live; either way nothing changes.
    #[test]
    fn a_full_slot_keeps_its_key_and_takes_no_handle() {
        let _turn = setup();
        let (s1, s2, a, b) = two_keys(0x100);
        pf_state_key_link_reverse(&*pf_state_read(), &a, &b);
        assert_eq!((PoolArc::count(&a), PoolArc::count(&b)), (4, 4));
        {
            let r = pf_state_read();
            // The first slot full: refused, the slot names `b`, nothing more is held.
            assert!(!pf_state_key_set_reverse(&*r, &a, &b));
            assert!(!pf_state_key_set_reverse(&*r, &b, &a));
        }
        assert_eq!((PoolArc::count(&a), PoolArc::count(&b)), (4, 4));
        // Only `b`'s slot full, as a racing CPU leaves it: `a`'s is filled, `b`'s refused.
        {
            let mut pf = pf_lock();
            let mut w = pf.state_write();
            drop(a.sk_reverse.take(&mut *w));
        }
        assert_eq!(PoolArc::count(&b), 3);
        pf_state_key_link_reverse(&*pf_state_read(), &a, &b);
        assert_eq!((PoolArc::count(&a), PoolArc::count(&b)), (4, 4));
        detach(&s1);
        detach(&s2);
        assert_eq!((PoolArc::count(&a), PoolArc::count(&b)), (2, 2));
    }

    /// A full slot that names another key than the one given is the C's
    /// `KASSERT(old_reverse == skrev)`: a panic under `diagnostic` (the kernel's
    /// `KASSERT(9)`s are compiled only with that feature, `kassert!`). The locks taken are
    /// released as the panic unwinds (the witnesses' drops run), and the next test's
    /// `setup` takes the poisoned turn. The keys are on no tree (the link does not need it),
    /// so the panic leaves the state table as it found it; the keys leak.
    #[cfg(feature = "diagnostic")]
    #[test]
    #[should_panic(expected = "kernel diagnostic assertion")]
    fn a_full_slot_that_names_another_key_is_refused() {
        let _turn = setup();
        let (a, b, c) = (
            testpf::key(0x200, 1, 0x201, 2, 6),
            testpf::key(0x202, 1, 0x203, 2, 6),
            testpf::key(0x204, 1, 0x205, 2, 6),
        );
        pf_state_key_link_reverse(&*pf_state_read(), &a, &b);
        pf_state_key_link_reverse(&*pf_state_read(), &a, &c);
    }

    /// The unlink of two distinct keys whose second slot does not name the first is the
    /// C's `KASSERT(skrev->sk_reverse == sk)`: a panic under `diagnostic`.
    #[cfg(feature = "diagnostic")]
    #[test]
    #[should_panic(expected = "kernel diagnostic assertion")]
    fn an_unlink_whose_reverse_does_not_name_the_key_is_refused() {
        let _turn = setup();
        let (a, b) = (
            testpf::key(0x400, 1, 0x401, 2, 6),
            testpf::key(0x402, 1, 0x403, 2, 6),
        );
        pf_state_key_link_reverse(&*pf_state_read(), &a, &b);
        let mut pf = pf_lock();
        let mut w = pf.state_write();
        drop(b.sk_reverse.take(&mut *w));
        pf_state_key_unlink_reverse(&mut w, &a);
    }

    /// The ids a walk of the state list yields.
    fn walk() -> Vec<u64> {
        let links = PF_STATE_LIST_RWL.read();
        let mut ends = PF_STATE_LIST_MTX.lock();
        let span = PF_STATE_LIST.span(&links, &mut ends);
        drop(ends);
        span.map(|s| s.id.get()).collect()
    }

    /// Takes every state off the list.
    fn empty_list(states: &[PfStateRef]) {
        let mut links = PF_STATE_LIST_RWL.write();
        for st in states {
            assert!(pf_state_list_remove(&mut links, st).is_none());
        }
    }

    #[test]
    fn a_walk_stops_at_its_snapshot_and_resumes_from_a_cursor() {
        let _turn = setup();
        let kif = testpf::kif("em0");
        let states: Vec<PfStateRef> = (1..=4).map(|i| testpf::state(&kif, PF_IN, i)).collect();
        for st in &states[..3] {
            pf_state_list_insert(st);
        }
        {
            let links = PF_STATE_LIST_RWL.read();
            let mut ends = PF_STATE_LIST_MTX.lock();
            let span = PF_STATE_LIST.span(&links, &mut ends);
            drop(ends);
            // Inserted after the snapshot: never yielded by this walk.
            pf_state_list_insert(&states[3]);
            assert_eq!(span.map(|s| s.id.get()).collect::<Vec<_>>(), [1, 2, 3]);
        }
        assert_eq!(walk(), [1, 2, 3, 4]);
        // The purge's cursor, kept between walks.
        *PF_PURGE.lock() = Some(states[1].clone());
        {
            let cur = PF_PURGE.lock().clone().unwrap();
            let links = PF_STATE_LIST_RWL.read();
            let mut ends = PF_STATE_LIST_MTX.lock();
            let span = PF_STATE_LIST.span_from(&links, &mut ends, &cur).unwrap();
            drop(ends);
            assert_eq!(span.map(|s| s.id.get()).collect::<Vec<_>>(), [2, 3, 4]);
        }
        // A cursor removed since is not resumed from.
        let mut links = PF_STATE_LIST_RWL.write();
        assert!(pf_state_list_remove(&mut links, &states[1]).is_none());
        drop(links);
        {
            let cur = PF_PURGE.lock().take().unwrap();
            let links = PF_STATE_LIST_RWL.read();
            let mut ends = PF_STATE_LIST_MTX.lock();
            assert!(PF_STATE_LIST.span_from(&links, &mut ends, &cur).is_none());
        }
        assert_eq!(walk(), [1, 3, 4]);
        // A cursor still listed resumes after another state's removal (state 2's above).
        {
            let links = PF_STATE_LIST_RWL.read();
            let mut ends = PF_STATE_LIST_MTX.lock();
            let span = PF_STATE_LIST
                .span_from(&links, &mut ends, &states[2])
                .unwrap();
            drop(ends);
            assert_eq!(span.map(|s| s.id.get()).collect::<Vec<_>>(), [3, 4]);
        }
        empty_list(&[states[0].clone(), states[2].clone(), states[3].clone()]);
        assert!(states.iter().all(|s| PoolArc::count(s) == 1));
    }

    #[test]
    fn inserts_race_a_walk() {
        let _turn = setup();
        let kif = testpf::kif("em0");
        let first: Vec<PfStateRef> = (1..=100).map(|i| testpf::state(&kif, PF_IN, i)).collect();
        for st in &first {
            pf_state_list_insert(st);
        }
        let done = Arc::new(AtomicBool::new(false));
        let more: Vec<PfStateRef> = (101..=400).map(|i| testpf::state(&kif, PF_IN, i)).collect();
        let inserter = {
            let more = more.clone();
            let done = Arc::clone(&done);
            std::thread::spawn(move || {
                for st in &more {
                    pf_state_list_insert(st);
                }
                done.store(true, Ordering::Release);
            })
        };
        // Every walk yields a prefix of the insertion order, at least the first hundred.
        loop {
            let ids = walk();
            assert!(ids.len() >= 100);
            assert!(ids.iter().zip(1..).all(|(&a, b)| a == b));
            if done.load(Ordering::Acquire) {
                break;
            }
        }
        inserter.join().unwrap();
        assert_eq!(walk().len(), 400);
        let all: Vec<PfStateRef> = first.into_iter().chain(more).collect();
        empty_list(&all);
    }

    /// `pf_update_state_timeout` takes the state's `mtx` itself and leaves an unlinked state
    /// unlinked.
    #[test]
    fn the_timeout_is_updated_under_the_states_mutex() {
        let _turn = setup();
        let kif = testpf::kif("em0");
        let st = testpf::state(&kif, PF_IN, 1);
        pf_update_state_timeout(&st, 3);
        assert_eq!(st.timeout(), 3);
        assert!(st.mtx_enter().set_unlinked());
        pf_update_state_timeout(&st, 3);
        assert_eq!(
            usize::from(st.timeout()),
            sysdefs::net::pfvar::PFTM_UNLINKED
        );
    }

    /// A TCP state counts in `states_halfopen` while it is in the table and half open,
    /// whoever made it and whatever this system's id was or is; each way out takes it once
    /// (`docs/OPENBSD_BUGS.md` 908, 930).
    #[test]
    fn a_half_open_state_counts_once_in_and_once_out() {
        use crate::net::pf::purge::teststate::{end_all, insert, remove, state};
        const EST: u8 = TCPS_ESTABLISHED as u8;
        const SYN: u8 = TCPS_SYN_SENT as u8;
        let _turn = setup();
        let (kif, rule) = (testpf::TreeKif::new("em0"), testpf::rule());
        let host = PF_STATUS.hostid.get();
        let open = || PF_STATUS.states_halfopen.load(Ordering::Relaxed);
        let none = open();
        let k = |n: u16| testpf::key(0x0a00_0001, n, 0x0a00_0002, 80, n);
        // A state whose source is `src`, of the creator `by` (0 for this system).
        let made = |src: u8, by: u32| {
            let st = state(&kif, &rule, None, &[], 100);
            st.src.state.set(src);
            st.creatorid.set(by);
            st.id.set(u64::from(by));
            assert_eq!(open(), none, "not before the insertion");
            insert(&st, k(1), k(2)).unwrap();
            st
        };
        let set = |st: &PfState, s: u8| pf_set_protostate(st, PF_PEER_SRC, s);

        // What is half open.
        for (src, counts) in [
            (TCPS_CLOSED as u8, 0),
            (1, 1),
            (SYN, 1),
            (3, 1),
            (EST, 0),
            (TCPS_TIME_WAIT as u8, 0),
            (PF_TCPS_PROXY_SRC, 0),
            (PF_TCPS_PROXY_DST, 0),
        ] {
            for by in [0, 7] {
                let st = made(src, by);
                assert_eq!(open(), none + counts, "{src}");
                if src == PF_TCPS_PROXY_DST {
                    // Its removal would send the server a RST, and nobody here takes it.
                    set(&st, EST);
                }
                remove(&st);
                assert_eq!(open(), none, "{src}");
                drop(st);
                end_all();
                assert_eq!(open(), none);
            }
        }

        // How it ends, each with what a removal does after it.
        type End<'a> = (&'a str, &'a dyn Fn(&PfState));
        let ends: [End<'_>; 8] = [
            ("established", &|st| set(st, EST)),
            ("closed", &|st| {
                pf_set_protostate(st, PF_PEER_BOTH, TCPS_CLOSED as u8);
            }),
            ("synproxy", &|st| set(st, PF_TCPS_PROXY_SRC)),
            ("twice", &|st| {
                set(st, EST);
                set(st, TCPS_CLOSED as u8);
            }),
            ("half open again", &|st| {
                set(st, EST);
                set(st, SYN);
                set(st, EST);
            }),
            ("the system has another id", &|st| {
                PF_STATUS.hostid.set(!host);
                set(st, EST);
            }),
            ("a peer's update", &|st| {
                st.src.state.set(EST);
                st.uncount_half_open();
                st.uncount_half_open();
            }),
            ("a peer's update, and the same from a packet", &|st| {
                st.src.state.set(EST);
                set(st, EST);
            }),
        ];
        for (why, end) in ends {
            for by in [0, 7] {
                let st = made(SYN, by);
                // Neither the destination's side nor another half open state ends it.
                pf_set_protostate(&st, PF_PEER_DST, EST);
                set(&st, 3);
                st.uncount_half_open();
                assert_eq!(open(), none + 1, "{why}");
                end(&st);
                assert_eq!(open(), none, "{why}");
                remove(&st);
                remove(&st);
                set(&st, SYN);
                set(&st, EST);
                assert_eq!(open(), none, "{why}");
                PF_STATUS.hostid.set(host);
                drop(st);
                end_all();
            }
        }

        // The states of other protocols have other numbers.
        let st = state(&kif, &rule, None, &[], 100);
        st.src.state.set(SYN);
        let udp = PF_STATE_KEY_PL
            .get_homed(PR_NOWAIT, || {
                PfStateKey::new([PfAddr::default(); 2], [1, 2], 0, 3, AF_INET, 17)
            })
            .unwrap();
        insert(&st, udp.clone(), udp).unwrap();
        set(&st, 1);
        assert_eq!(open(), none);
        drop(st);
        end_all();
        assert_eq!(open(), none);
    }

    /// The CPUs that find a connection's end at once take it out of `states_halfopen` once.
    #[test]
    fn a_half_open_state_s_ends_race() {
        use crate::net::pf::purge::teststate::{end_all, insert, state};
        let _turn = setup();
        let (kif, rule) = (testpf::TreeKif::new("em0"), testpf::rule());
        let open = || PF_STATUS.states_halfopen.load(Ordering::Relaxed);
        let none = open();
        for n in 1..=200 {
            let st = state(&kif, &rule, None, &[], 100);
            st.src.state.set(TCPS_SYN_SENT as u8);
            let k = |p| testpf::key(0x0a00_0001, n, 0x0a00_0002, p, n);
            insert(&st, k(80), k(81)).unwrap();
            assert_eq!(open(), none + 1);
            let start = std::sync::Barrier::new(4);
            std::thread::scope(|s| {
                for to in [TCPS_ESTABLISHED, TCPS_CLOSED, TCPS_ESTABLISHED, TCPS_CLOSED] {
                    let (st, start) = (&st, &start);
                    s.spawn(move || {
                        start.wait();
                        pf_set_protostate(st, PF_PEER_BOTH, to as u8);
                    });
                }
            });
            assert_eq!(open(), none);
        }
        end_all();
        assert_eq!(open(), none);
    }

    #[test]
    fn hosts_print_as_the_c() {
        let mut a = PfAddr::default();
        a.set_addr32(0, 0x0a01_0203u32.to_be());
        assert_eq!(
            std::format!("{}", PfHost(&a, 80u16.to_be(), AF_INET)),
            "10.1.2.3:80"
        );
        assert_eq!(std::format!("{}", PfHost(&a, 0, AF_INET)), "10.1.2.3");
        let mut b = PfAddr::default();
        b.set_addr16(0, 0xfe80u16.to_be());
        b.set_addr16(7, 1u16.to_be());
        assert_eq!(std::format!("{}", PfHost(&b, 0, AF_INET6)), "fe80::1");
        assert_eq!(
            std::format!("{}", PfHost(&b, 22u16.to_be(), AF_INET6)),
            "fe80::1[22]"
        );
        let z = PfAddr::default();
        assert_eq!(std::format!("{}", PfHost(&z, 0, AF_INET6)), "::");
        let mut c = PfAddr::default();
        for (i, w) in [0x2001u16, 0xdb8, 0, 0, 1, 0, 0, 1].into_iter().enumerate() {
            c.set_addr16(i, w.to_be());
        }
        assert_eq!(
            std::format!("{}", PfHost(&c, 0, AF_INET6)),
            "2001:db8::1:0:0:1"
        );
    }

    /// `pf_find_state_byid` and `pf_find_state_all`: the state of an id, and the first state
    /// of a key on the side asked for, with the count of those after it.
    #[test]
    fn a_state_is_found_by_its_id_and_by_its_key_s_side() {
        let _turn = setup();
        let kif = testpf::kif("em0");
        let kw = || testpf::key(0x0a00_0001, 80, 0x0a00_0002, 1000, 1);
        let ks = || testpf::key(0x0a00_0001, 80, 0xc0a8_0002, 1000, 2);
        let cmp = |k: &PfStateKey| PfStateKeyCmp {
            addr: k.addr,
            port: k.port,
            rdomain: k.rdomain,
            hash: k.hash,
            af: k.af,
            proto: k.proto,
        };
        // Two states in on two interfaces share both keys, and one out has the wire key of
        // theirs as its stack key.
        let others = [testpf::kif("em1"), testpf::kif("em2")];
        let (a, b, c) = (
            testpf::state(&kif, PF_IN, 11),
            testpf::state(&others[0], PF_IN, 12),
            testpf::state(&others[1], PF_OUT, 13),
        );
        b.creatorid.set(5);
        {
            let mut pf = pf_lock();
            let mut w = pf.state_write();
            for st in [&a, &b] {
                assert!(pf_state_key_attach(&mut w, kw(), st, PF_SK_WIRE).is_some());
                assert!(pf_state_key_attach(&mut w, ks(), st, PF_SK_STACK).is_some());
            }
            let other = testpf::key(0x0a00_0001, 81, 0x0a00_0002, 1000, 4);
            assert!(pf_state_key_attach(&mut w, other, &c, PF_SK_WIRE).is_some());
            assert!(pf_state_key_attach(&mut w, kw(), &c, PF_SK_STACK).is_some());
            for st in [&a, &b, &c] {
                assert!(TREE_ID.insert(&mut *w, st.as_pin()).is_none());
            }
        }
        {
            let r = pf_state_read();
            let searches = PF_STATUS.fcounters.read()[FCNT_STATE_SEARCH];
            let id = |i, c| pf_find_state_byid(&*r, i, c);
            assert!(core::ptr::eq(id(11, 0).unwrap(), &*a));
            assert!(core::ptr::eq(id(12, 5).unwrap(), &*b));
            assert!(id(12, 0).is_none() && id(14, 0).is_none());

            let is =
                |f: Option<&PfState>, st: &PfStateRef| f.is_some_and(|f| core::ptr::eq(f, &**st));
            let (w, s) = (cmp(&kw()), cmp(&ks()));
            // A key's if-bound states: the last attached first.
            for (key, dir, first, more) in [
                (&w, PF_IN, Some(&b), 1),
                (&w, PF_OUT, Some(&c), 0),
                (&w, PF_INOUT, Some(&c), 2),
                (&s, PF_IN, None, 0),
                (&s, PF_OUT, Some(&b), 1),
                (&s, PF_INOUT, Some(&b), 1),
            ] {
                // The count is the caller's, which it starts.
                let mut n = 7;
                let f = pf_find_state_all(&*r, key, dir, Some(&mut n));
                assert_eq!(n, 7 + more);
                match first {
                    Some(st) => assert!(is(f, st)),
                    None => assert!(f.is_none()),
                }
                let f = pf_find_state_all(&*r, key, dir, None);
                assert_eq!(f.is_some(), first.is_some());
            }
            // Every member of the key counts.
            let miss = |f: &dyn Fn(&mut PfStateKeyCmp)| {
                let mut k = w;
                f(&mut k);
                pf_find_state_all(&*r, &k, PF_INOUT, None).is_none()
            };
            assert!(miss(&|k| k.hash = 3) && miss(&|k| k.proto = 17));
            assert!(miss(&|k| k.port[0] = 1) && miss(&|k| k.port[1] = 1));
            assert!(miss(&|k| k.addr[0].addr8[3] ^= 1) && miss(&|k| k.addr[1].addr8[0] ^= 1));
            assert!(miss(&|k| k.rdomain = 1) && miss(&|k| k.af = AF_INET6));
            // The words an IPv4 address does not have do not.
            assert!(!miss(&|k| k.addr[0].addr8[4] = 1));
            assert_eq!(
                PF_STATUS.fcounters.read()[FCNT_STATE_SEARCH],
                searches + 4 + 12 + 9
            );
            assert_eq!(
                std::format!("{}", pf_print_state(&a)),
                std::format!(
                    "{}",
                    PfStateParts {
                        st: Some(&a),
                        skw: Some(&kw()),
                        sks: Some(&ks())
                    }
                )
            );
        }
        {
            let mut pf = pf_lock();
            let mut w = pf.state_write();
            for st in [&a, &b, &c] {
                TREE_ID.remove(&mut *w, st);
            }
        }
        for st in [&a, &b, &c] {
            detach(st);
        }
    }

    /// An insertion refused, for a key's collision, for want of memory or for an id that is
    /// taken, leaves the new state in nothing and the old one as it was; the counts do not
    /// move, the half open states' among them.
    #[test]
    fn a_refused_insertion_leaves_nothing() {
        use crate::net::pf::purge::teststate::{end_all, insert, listed, state};
        let _turn = setup();
        let nout = || {
            (
                PF_STATE_PL.nout(),
                PF_STATE_KEY_PL.nout(),
                PF_STATE_ITEM_PL.nout(),
            )
        };
        let start = nout();
        let (kif, rule) = (testpf::TreeKif::new("em0"), testpf::rule());
        let k = |n: u16| testpf::key(0x0a00_0001, n, 0x0a00_0002, 80, n);
        let first = state(&kif, &rule, None, &[], 100);
        for p in [&first.src, &first.dst] {
            p.state
                .set(sysdefs::netinet::tcp_fsm::TCPS_ESTABLISHED as u8);
        }
        insert(&first, k(1), k(2)).unwrap();
        let id = (first.id.get(), first.creatorid.get());
        let before = nout();
        let open = || PF_STATUS.states_halfopen.load(Ordering::Relaxed);
        let none = open();

        let out = u32::try_from(PF_STATE_ITEM_PL.nout()).unwrap();
        // The keys, how many items there are to have, and the id asked for.
        for (keys, room, asked) in [
            ([1, 3], u32::MAX, (0, 0)),
            ([3, 2], u32::MAX, (0, 0)),
            ([2, 2], u32::MAX, (0, 0)),
            ([3, 4], 0, (0, 0)),
            ([3, 4], 1, (0, 0)),
            ([3, 3], 0, (0, 0)),
            ([3, 4], u32::MAX, id),
            ([3, 3], u32::MAX, id),
        ] {
            let st = state(&kif, &rule, None, &[], 100);
            st.id.set(asked.0);
            st.creatorid.set(asked.1);
            st.src.state.set(TCPS_SYN_SENT as u8);
            let skw = k(keys[0]);
            let sks = if keys[0] == keys[1] {
                skw.clone()
            } else {
                k(keys[1])
            };
            PF_STATE_ITEM_PL
                .set_hardlimit(out.saturating_add(room))
                .unwrap();
            let got = insert(&st, skw, sks);
            PF_STATE_ITEM_PL.set_hardlimit(u32::MAX).unwrap();
            assert_eq!(got, Err(Errno::EEXIST), "{keys:?} {room} {asked:?}");
            assert_eq!(PoolArc::count(&st), 1);
            pf_set_protostate(&st, PF_PEER_BOTH, TCPS_CLOSED as u8);
            drop(st);
            assert_eq!((nout(), open()), (before, none));
            assert_eq!((PF_STATUS.states(), rule.states_cur()), (1, 1));
            assert_eq!(kif.run.get(&*pf_lock()).pfik_states.get(), 1);
            assert!(PoolArc::ptr_eq(&listed()[0], &first));
            let r = pf_state_read();
            assert_eq!(PF_STATETBL.iter(&*r).count(), 2);
            assert_eq!(TREE_ID.iter(&*r).count(), 1);
        }
        // An id of another creator is another id.
        let st = state(&kif, &rule, None, &[], 100);
        st.id.set(id.0);
        st.creatorid.set(id.1 ^ 1);
        insert(&st, k(5), k(6)).unwrap();
        assert_eq!(st.id.get(), id.0);
        end_all();
        drop((st, first));
        assert_eq!(nout(), start);
    }

    /// The longest run of zero words is the one left out, wherever it is; an address without
    /// one is printed whole.
    #[test]
    fn hosts_print_their_longest_run_of_zeros_short() {
        for (words, printed) in [
            ([0xfd00, 1, 2, 3, 4, 5, 6, 7], "fd00:1:2:3:4:5:6:7"),
            ([0xfe80, 0, 0, 1, 0, 0, 0, 2], "fe80:0:0:1::2"),
            ([0, 0, 0, 0, 0, 0, 0, 1], "::1"),
        ] {
            let mut a = PfAddr::default();
            for (i, w) in words.into_iter().enumerate() {
                a.set_addr16(i, u16::to_be(w));
            }
            assert_eq!(std::format!("{}", PfHost(&a, 0, AF_INET6)), printed);
        }
    }
}
/* </TESTS> */

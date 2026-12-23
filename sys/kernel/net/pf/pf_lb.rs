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
 * Copyright (c) 2002 - 2008 Henning Brauer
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
//! pf's address pools (`pf_lb.c`): the address a `nat-to`, `rdr-to` or `route-to` pool gives a
//! source ([`pf_map_addr`]), the source node that remembers it (`sticky-address`), the port of a
//! translated source ([`pf_get_sport`]), a packet's addresses and ports as a rule translates
//! them, within a family and into the other ([`pf_get_transaddr`]), and the states each address
//! of a `least-states` pool has, which a removed state gives back. [`pf_set_rt_ifp`] is
//! `pf.c`'s.
//!
//! A pool is an address and a mask, the addresses of an interface or a table. The interface's
//! are a table too, and the types that go over many addresses (`random`, `source-hash`,
//! `round-robin`, `least-states`) read it as one; `bitmask` and the plain address take the
//! interface's first. The pool's place, `counter` and `tblidx`, moves with each pick.
//!
//! Upstream: sys/net/pf_lb.c @ 3ce1f3f79392
//! Upstream: sys/net/pf.c @ 3ce1f3f79392
//! LZ: sys/net/pf_lb.rs@e8249449d905
//! LZ: sys/net/pf.rs@e8249449d905
//!
//! ## Deviations
//! - A `round-robin` pool over an address and mask gives its next address whatever its counter
//!   holds. The C's counter goes up from 0 and only its host bits are used, but once it comes
//!   to a number that is an address of the pool itself (10.0.0.0/24: after 167,772,160 picks)
//!   the C gives no address, does not move it, and so gives none until the rules are loaded
//!   again (`docs/OPENBSD_BUGS.md` 730). The addresses given are the C's.
//! - A search for a free port ([`PfPoolTurn`]) knows the address it began with, as the packet
//!   gets it, for a `round-robin` pool over an address and mask or a single address, and a
//!   `random` table's search ends: it draws at random as the C as many times as the table has
//!   entries, then takes each in turn, once. The address a source's node remembers is tried
//!   before the pool's turn and is not the end of it (decision 69, `docs/OPENBSD_BUGS.md` 773);
//!   the C's search then ends at its second address, with no port of it tried. And a range
//!   whose ports are all kept from dynamic use (`in_baddynamic`) ends the search at its first
//!   address, since no other has more. The C's search ends in none of the other cases, or, over
//!   an IPv4 network, after up to 2^32 picks, with `PF_LOCK` held (`docs/OPENBSD_BUGS.md` 731).
//! - `round-robin` over weights gives each address as often as its weight says: the turn's
//!   weight goes down once a turn of the table (decision 69, `docs/OPENBSD_BUGS.md` 771). The C
//!   lowers it at every look at the first entry, twice in one pick, so that weights 2 and 4 share
//!   equally and of 1, 1 and 2 the second address gets nothing. A search for a port tries every
//!   address once, in order, after the one whose turn it is; the C's ends when that one comes
//!   again, as a heavy one does at once. An entry under the turn's weight is passed over whole,
//!   where the C goes through its addresses, or round for ever when the table's first entry has
//!   none to give, with `PF_LOCK` held (774): the addresses are the same, and the table counts
//!   fewer matches (`pfctl -vvsT`).
//! - Whether a table has weights is asked of the one the addresses come from, the main
//!   ruleset's for an anchor's rule whose own is not active (decision 70,
//!   `docs/OPENBSD_BUGS.md` 959). The C asks the rule's own table, which is empty then, so those
//!   weights count for nothing. While neither table is active the pool keeps its place, which
//!   the C puts back to the beginning.
//! - `least-states` over weights: an entry whose pool has no weight yet has load 0, the C's
//!   result on arm64; on amd64 the C divides by it and the kernel stops. The line that names
//!   the pick of a `random` or `source-hash` pool prints its entry's weight, where the C
//!   prints a variable it never set, and a pool of a type that does not exist gives no
//!   address, where the C gives the caller's uninitialised one (`docs/OPENBSD_BUGS.md` 734).
//! - The states of a stale source node are found under the state lock, shared, which this
//!   takes: the C walks `tree_id` with `PF_LOCK` alone, which happens to exclude its writers;
//!   here the tree opens to its own lock's witness.
//! - Host bits drawn at random are random in the 32-bit words the mask leaves whole too, and
//!   `rdr-to` and `route-to` a network at `random` draw each address (decision 69,
//!   `docs/OPENBSD_BUGS.md` 732): those words are 0 in the C, and the network is walked in order.
//! - `least-states` over an address and mask, which counts no states, gives the network's
//!   addresses in turn (decision 69, `docs/OPENBSD_BUGS.md` 733); the C gives the pool's bare
//!   counter, 0.0.0.0 first, and a node that remembers 0.0.0.0 leaves the caller's address
//!   uninitialised.
//! - `af-to` to an IPv4 destination by a prefix length that no mapping has gives no
//!   translation, so the packet is dropped; the C sends it to what its stack held
//!   (`docs/OPENBSD_BUGS.md` 735, fixed by decision 67). For an IPv6 destination the prefix
//!   itself is used, kept as the C.
//! - A packet of another family by a `match` rule's `af-to`, decided by a rule without a `nat`
//!   pool, is dropped; the C stops the kernel (`docs/OPENBSD_BUGS.md` 938).
//! - `af-to` to a table goes to the table's address (decision 69, `docs/OPENBSD_BUGS.md` 736); the
//!   C takes the bytes of the table's name for the length of a prefix, and an IPv4 destination
//!   then keeps the low bits of the packet's own. And its search for a port is among the states
//!   to the destination the packet leaves with, by its protocol there (737), which is found
//!   first, once for each source address tried; the C looks for the untranslated one's. A port
//!   is taken there when an answer to it belongs to another state, or when the new state could
//!   not be inserted beside one ([`pf_state_key_free`]).
//! - A pool over a table goes to the next entry after the last address there is,
//!   255.255.255.255 or IPv6's; the C's place goes back to the beginning of the same entry,
//!   for ever (`docs/OPENBSD_BUGS.md` 969).
//! - `nat-to` finds a port that no state has to the destination the packet leaves with, the one
//!   the same rule's `rdr-to` gives it, chosen once for each source address tried, and in the
//!   routing domain its state's key has there, by the `rtable` of the rules so far (decision
//!   70, `docs/OPENBSD_BUGS.md` 958 and 970). The C looks among the states to the packet's old
//!   destination, in its own domain. A state of `af-to` has its port too, which the C's search
//!   does not see. A translation that fails leaves the packet as it was, and may have moved the
//!   place of the `rdr` pool. What a later rule changes, the domain or the destination, an
//!   earlier `match` rule's search cannot know, as in the C.
//! - `nat-to` gives no port that the state's insertion would refuse, for another state of its
//!   direction and interface that has it before its own translation (the user, 2026-12-23,
//!   `docs/OPENBSD_BUGS.md` 992). The C gives it, and drops the packet at the insertion. So it is
//!   still where the search has no port to choose, under `static-port` and in a protocol
//!   without ports, and for one port of a `match` rule. That rule cannot know whether the state
//!   will be of the packet's interface alone (`if-bound`) or of any: of more ports it gives one
//!   that is free for both, on any address of its pool, or else the first that is free for
//!   either, or else the C's, which the insertion alone minds: a later rule may translate the
//!   packet again, or make no state.
//!   Of `af-to` a `match` rule asks more: a port that the insertion refuses for both is none, as
//!   for the last rule. A last rule that keeps no state asks nothing of the insertion.
//! - `least-states` passes over a network of its table whole and goes on to the next entry
//!   (decision 70, `docs/OPENBSD_BUGS.md` 990): only the entry of an address itself counts
//!   states, so a network gives none. In the C it looks like the least loaded and ends the pick
//!   with no address. A table with no other entries still gives none.
//! - A `least-states` pool counts, for each address, the states that have it (decision 69,
//!   `docs/OPENBSD_BUGS.md` 738). The C counts one at the pick and forgets it for an address
//!   that a search for a port left, for the redirect of an earlier `match` rule when the later
//!   one has both pools, for the state of a `pass` rule with `af-to`, and for a packet that
//!   gets no state after it: one that the rule blocks, one over `max`, one whose state cannot
//!   be made. And it looks for the redirect of a `match` rule before an `af-to` one among the
//!   addresses of the new family, so it keeps that state for ever; and takes one from the
//!   route's pool at the end of a state that pfsync(4) brought, which none counted.
//!   A state keeps them in a block of its own (`M_PF`), and with no memory for it there is no
//!   state and the packet is dropped, as with none for the state (`memory`).
//! - A redirect to a range gives a port of it also to a packet whose port is under the rule's
//!   first (`port < 1024`), as far round the range (decision 69, `docs/OPENBSD_BUGS.md` 739).
//!   The C gives one under the range.
//!
//! ## Redesign
//! - `pf_postprocess_addr` and `pf_pool_states_decrease_addr` answer nothing: the C's 0 or 1
//!   has no reader (`pf_remove_state` alone calls the first, and drops it). A count that was
//!   not there is logged, as in the C.
//! - The table of a pool is the handle its address holds, a table's or a dynamic address's:
//!   the two copies of the C's code are one.
//! - An address is the answer (`Result<PfAddr, PfNoAddr>`), not a parameter written on the
//!   way; the C's 1 and -1, which no caller tells apart, are the one [`PfNoAddr`].
//! - Which pool of the rule gives the address ([`PfPoolSel`]) says which kind of source node
//!   remembers it: the C passes both, always in pairs.
//! - The pool's configuration (its options, key, address and mask) is read from the rule's wire
//!   image; what a pick moves is in the pool's cells (`PF_LOCK`). `kif` is the picked entry's
//!   or the source node's, never a count; a new source node takes it from
//!   [`PfPool::chosen_kif`].
//! - [`pf_get_sport`] reads its range of ports from the rule, where both callers took it, and
//!   answers the address and the port. All its probes of one address are under one shared hold
//!   of the state lock; the C makes them with `PF_LOCK` alone (as the stale node's walk).
//! - The states that pools count for a packet are the packet's own ([`PfCounted`]: the rule, the
//!   family and the address of each) until it has a state, and then the state's. The C finds
//!   them again when the state ends, from its rules, the last that matched first, and from its
//!   keys.
//! - The destination ([`PfFar`]) is a step of the search for a port, which needs it, `rdr-to`'s
//!   as that of `af-to`, whose length of prefix is a line of the log of its own.
//! - [`pf_set_rt_ifp`] answers how the state is routed ([`PfStateRt`]), which its creation
//!   needs with the rest of its values, instead of writing it in a state that exists.

use core::fmt;
use core::sync::atomic::Ordering;

use hal::random::{arc4random, arc4random_uniform};
use libkern::hash::siphash::{SipHash24, SiphashKey};
use sysdefs::base::endian::{htons, ntohs};
use sysdefs::base::types::SaFamily;
use sysdefs::net::pfvar::{
    PF_ADDR_NONE, PF_ADDR_NOROUTE, PF_IN, PF_MATCH, PF_OUT, PF_POOL_BITMASK, PF_POOL_LEASTSTATES,
    PF_POOL_NONE, PF_POOL_RANDOM, PF_POOL_ROUNDROBIN, PF_POOL_SRCHASH, PF_POOL_STICKYADDR,
    PF_POOL_TYPEMASK, PF_SN_MAX, PF_SN_NAT, PF_SN_RDR, PF_SN_ROUTE, PFRULE_IFBOUND, PfAddr,
    PfPoolWire, PfPoolhashkey, PfSnTypes,
};
use sysdefs::net::socket::{AF_INET, AF_INET6};
use sysdefs::netinet::icmp6::{ICMP6_ECHO_REPLY, ICMP6_ECHO_REQUEST};
use sysdefs::netinet::in_::{IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_TCP, IPPROTO_UDP};
use sysdefs::netinet::ip_icmp::{ICMP_ECHO, ICMP_ECHOREPLY};

use crate::base::log::{LOG_DEBUG, LOG_INFO, LOG_NOTICE};
use crate::net::if_::unhandled_af;
use crate::net::pf::pd::{PfPdesc, pf_aneq, pf_pkt_hash};
use crate::net::pf::pf_ruleset::dpfprintf;
use crate::net::pf::pf_table::{
    PfrPoolGet, cell_get, pf_azero, pfr_kentry_byaddr, pfr_ktable_select_active, pfr_pool_get,
    pfr_states_decrease, pfr_states_increase,
};
use crate::net::pf::pfvar::{
    PFI_ALL, PfAddrHandle, PfPool, PfRule, PfRuleRef, PfSrcNodeRef, PfiKif, PfrKtable, pf_addr_inc,
    pf_addrcpy, pf_match_addr, pf_poolmask,
};
use crate::net::pf::pfvar_priv::{PfState, PfStateRt, PfWrite, TREE_ID, pf_state_read};
use crate::net::pf::src_node::{pf_find_src_node, pf_insert_src_node, pf_remove_src_node};
use crate::net::pf::state::{PfHost, PfKeyFree, PfStateKeyCmp, pf_far_rdomain, pf_state_key_free};
use crate::netinet::in_::in_mask2len;
use crate::netinet::in_pcb::in_baddynamic;
use crate::netinet::inet_nat64::{inet_nat46, inet_nat64};
use crate::netinet6::in6::in6_mask2len;

/// `struct pf_src_node *sns[PF_SN_MAX]`: the source nodes the state of a packet will count in,
/// one of each kind at most.
pub(crate) type PfSns = [Option<PfSrcNodeRef>; PF_SN_MAX];

/// The pool gives no address, or none with a free port (the C's 1, and its -1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PfNoAddr;

/// Which pool of a rule, and with it the kind of source node its picks have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PfPoolSel {
    /// `nat`, `PF_SN_NAT`.
    Nat,
    /// `rdr`, `PF_SN_RDR`.
    Rdr,
    /// `route`, `PF_SN_ROUTE`.
    Route,
}

impl PfPoolSel {
    /// The pool, of `r`.
    fn of(self, r: &PfRule) -> Pool<'_> {
        match self {
            Self::Nat => (&r.wire.nat, &r.nat),
            Self::Rdr => (&r.wire.rdr, &r.rdr),
            Self::Route => (&r.wire.route, &r.route),
        }
    }

    /// The kind of its source nodes.
    fn sn(self) -> PfSnTypes {
        match self {
            Self::Nat => PF_SN_NAT,
            Self::Rdr => PF_SN_RDR,
            Self::Route => PF_SN_ROUTE,
        }
    }
}

/// The addresses that `least-states` pools gave a packet and count a state for, one of each
/// kind of pool at most. They are the state's once the packet has one ([`PfState::counted`]),
/// and go back when it is removed ([`pf_postprocess_addr`]); without a state
/// [`PfCounted::give_back_all`] gives them back (`docs/OPENBSD_BUGS.md` 738).
#[derive(Default)]
pub struct PfCounted([Option<PfCount>; 3]);

/// The rule whose pool counts, and the address it counts a state for.
struct PfCount {
    r: PfRuleRef,
    af: SaFamily,
    addr: PfAddr,
}

impl PfCounted {
    /// The pool `sel` of `r` gave the packet `addr`, in the place of the address that an
    /// earlier rule's or this one's gave it, which has a state less.
    fn hold(&mut self, w: &PfWrite, r: &PfRuleRef, sel: PfPoolSel, af: SaFamily, addr: &PfAddr) {
        self.give_back(w, sel);
        self.0[sel as usize] = least_states(sel.of(r)).map(|_| PfCount {
            r: r.clone(),
            af,
            addr: *addr,
        });
    }

    /// The packet does not go to the address a pool of the kind `sel` gave it.
    fn give_back(&mut self, w: &PfWrite, sel: PfPoolSel) {
        if let Some(c) = self.0[sel as usize].take() {
            pf_pool_states_decrease_addr(w, &sel.of(&c.r).1.addr, c.af, &c.addr);
        }
    }

    /// Whether a pool counts a state for the packet.
    pub fn any(&self) -> bool {
        self.0.iter().any(Option::is_some)
    }

    /// The packet has no state, or its state has ended: no pool counts one for it.
    pub(crate) fn give_back_all(&mut self, w: &PfWrite) {
        for sel in [PfPoolSel::Nat, PfPoolSel::Rdr, PfPoolSel::Route] {
            self.give_back(w, sel);
        }
    }
}

/// A search over a pool's addresses for one with a free port: the C's `init_addr`, and what
/// each type that has a next address needs to go to every one of them once.
#[derive(Default)]
pub(crate) struct PfPoolTurn {
    /// The first address the pool gave the search. The one that the source's node remembers,
    /// where a search may begin, is none of the pool's turn (`docs/OPENBSD_BUGS.md` 773).
    first: Option<PfAddr>,
    /// The picks a `random` table has made for it.
    picks: u32,
    /// Where a `least-states` table is.
    least: Option<PfLeast>,
}

/// The place of an address in a search over a `least-states` table: by its load, and among
/// those of one load in the order of the addresses, round from the search's first.
type PfLeast = (u64, bool, [u8; 16]);

impl PfPoolTurn {
    /// The pool's next address is `a`: [`PfNoAddr`] when that is where the search began.
    fn goes_to(&mut self, a: &PfAddr, af: SaFamily) -> Result<(), PfNoAddr> {
        match &self.first {
            None => self.first = Some(*a),
            Some(first) if !pf_aneq(first, a, af) => return Err(PfNoAddr),
            Some(_) => {}
        }
        Ok(())
    }

    /// The next entry of a `random` table of `cnt` entries, `last` the one before: at random,
    /// then, once there were as many draws as entries, each in turn; `None` once they are done.
    fn entry(&mut self, last: i32, cnt: u32) -> Option<i32> {
        let n = self.picks;
        self.picks = n.saturating_add(1);
        if n < cnt {
            return Some(arc4random_uniform(cnt) as i32);
        }
        (n - cnt < cnt).then(|| (last.wrapping_add(1) as u32 % cnt) as i32)
    }
}

/// A pool of a rule: its configuration and the object its address names.
type Pool<'a> = (&'a PfPoolWire, &'a PfPool);

/// Whether the rule that has the pool uses it.
fn used(pool: Pool<'_>) -> Option<Pool<'_>> {
    (pool.0.addr.type_ != PF_ADDR_NONE).then_some(pool)
}

/// The pool, when it picks the address that has the fewest states.
fn least_states(pool: Pool<'_>) -> Option<&PfAddrHandle> {
    (pool.0.opts & PF_POOL_TYPEMASK == PF_POOL_LEASTSTATES).then_some(&pool.1.addr)
}

/// `pf_hash`: the hash of the address `inaddr` under a pool's key, as the number that picks a
/// table's entry and as an address.
fn pf_hash(inaddr: &PfAddr, key: &PfPoolhashkey, af: SaFamily) -> (u64, PfAddr) {
    let word = |at: usize| u64::from_ne_bytes(core::array::from_fn(|i| key.key8[at + i]));
    let key = SiphashKey {
        k0: word(0),
        k1: word(8),
    };
    let mut hash = PfAddr::zeroed();
    let res = match af {
        AF_INET => {
            let res = SipHash24(&key, &inaddr.addr8[..4]);
            hash.set_addr32(0, res as u32);
            res
        }
        AF_INET6 => {
            let res = SipHash24(&key, &inaddr.addr8);
            hash.addr8[..8].copy_from_slice(&res.to_ne_bytes());
            // The hash fills half an address: its words again, inverted, the last first.
            hash.set_addr32(2, !hash.addr32(1));
            hash.set_addr32(3, !hash.addr32(0));
            res
        }
        _ => unhandled_af(i32::from(af)),
    };
    (res, hash)
}

/// `pf_rand_addr`: random host bits for a word of an address whose mask is `mask` (network
/// order). They are the low bits, all 32 of them too (`docs/OPENBSD_BUGS.md` 732).
fn pf_rand_addr(mask: u32) -> u32 {
    arc4random() & !mask
}

/// Random host bits for the addresses of a pool of the mask `rmask`: the words that have any,
/// from the last back to the first that has none.
fn rand_counter(counter: &mut PfAddr, rmask: &PfAddr, af: SaFamily) {
    match af {
        AF_INET => counter.set_addr32(0, pf_rand_addr(rmask.addr32(0))),
        AF_INET6 => {
            for i in (0..4).rev().take_while(|&i| rmask.addr32(i) != u32::MAX) {
                counter.set_addr32(i, pf_rand_addr(rmask.addr32(i)));
            }
        }
        _ => unhandled_af(i32::from(af)),
    }
}

/// `pf_map_addr_sticky`: the address that the source node of `saddr` remembers for the pool,
/// with the node in `sns`; `None` when there is no node, or when its address is no longer of the
/// pool: the node then ends, and its states no longer count in it.
fn pf_map_addr_sticky(
    w: &mut PfWrite,
    af: SaFamily,
    r: &PfRuleRef,
    saddr: &PfAddr,
    sns: &mut PfSns,
    sel: PfPoolSel,
) -> Option<PfAddr> {
    let (conf, pool) = sel.of(r);
    let type_ = sel.sn();
    let sn = pf_find_src_node(w, r, type_, af, saddr)?;
    let cached = sn.run.get(&**w).raddr.get();
    // An interface's or a table's address may have gone since; a pool's network cannot change.
    let valid = match &pool.addr {
        PfAddrHandle::Tbl(kt) => pfr_kentry_byaddr(kt, &cached, af, false),
        PfAddrHandle::Dyn(d) => pfr_kentry_byaddr(&d.pfid_kt, &cached, af, false),
        PfAddrHandle::None => {
            let v = &conf.addr.v;
            conf.addr.type_ != PF_ADDR_NOROUTE
                && pf_match_addr(false, &v.addr(), &v.mask(), &cached, af)
        }
    };
    let (from, to) = (PfHost(&sn.addr, 0, af), PfHost(&cached, 0, af));
    if !valid {
        dpfprintf(
            LOG_DEBUG,
            format_args!("pf_map_addr: stale src tracking ({type_}) {from} to {to}"),
        );
        if sn.run.get(&**w).states.get() != 0 {
            // `PF_LOCK`, then the state lock: the order.
            let states = pf_state_read();
            for st in TREE_ID.iter(&*states) {
                st.rm_src_node(w, &sn);
            }
        }
        sn.run.get(&**w).expire.set(1);
        pf_remove_src_node(w, &sn);
        return None;
    }

    let counted =
        least_states((conf, pool)).is_none_or(|h| pf_map_addr_states_increase(w, h, af, &cached));
    if counted {
        dpfprintf(
            LOG_DEBUG,
            format_args!("pf_map_addr: src tracking ({type_}) maps {from} to {to}"),
        );
        if sn.kif.is_some() {
            pool.run.get(&**w).kif.set(sn.kif.clone());
        }
    }
    sns[type_] = Some(sn);
    counted.then_some(cached)
}

/// `pf_map_addr`: the address the pool `sel` of `r` gives the source `saddr`, of the family
/// `af`, with the source node that remembers it in `sns` when the pool is `sticky-address`.
/// `turn` is the caller's search for an address with a free port, when it makes one.
///
/// The caller holds `PF_LOCK` and not the state lock, which this takes, shared, when the node's
/// address has left the pool.
pub(crate) fn pf_map_addr(
    w: &mut PfWrite,
    af: SaFamily,
    r: &PfRuleRef,
    saddr: &PfAddr,
    turn: Option<&mut PfPoolTurn>,
    sns: &mut PfSns,
    sel: PfPoolSel,
) -> Result<PfAddr, PfNoAddr> {
    let (conf, pool) = sel.of(r);
    let type_ = conf.opts & PF_POOL_TYPEMASK;
    let sticky = conf.opts & PF_POOL_STICKYADDR != 0;
    let slot = sel.sn();
    if sticky
        && type_ != PF_POOL_NONE
        && sns[slot].is_none()
        && let Some(cached) = pf_map_addr_sticky(w, af, r, saddr, sns, sel)
    {
        // With no port on it, a search has the pool's whole turn before it.
        return Ok(cached);
    }

    let picked = pick(w, af, saddr, (conf, pool), turn)?;
    if sticky {
        if let Some(sn) = sns[slot].take() {
            pf_remove_src_node(w, &sn);
        }
        let kif = pool.chosen_kif(w);
        let (sn, addr) = (&mut sns[slot], Some(&picked.addr));
        if !pf_insert_src_node(w, sn, r, slot, af, saddr, addr, kif.as_ref()) {
            if let Some(h) = least_states((conf, pool)) {
                pf_pool_states_decrease_addr(w, h, af, &picked.addr);
            }
            return Err(PfNoAddr);
        }
    }
    if type_ != PF_POOL_NONE {
        let host = PfHost(&picked.addr, 0, af);
        dpfprintf(
            LOG_INFO,
            format_args!("pf_map_addr: selected address {host}{picked}"),
        );
    }
    Ok(picked.addr)
}

/// An address a pool gave, and what the line that names it says of it: the states of a
/// `least-states` pool's, the weight when the table has any.
struct Picked {
    addr: PfAddr,
    states: Option<u64>,
    weight: Option<u16>,
}

impl fmt::Display for Picked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(n) = self.states {
            write!(f, " with state count {n}")?;
        }
        if let Some(n) = self.weight {
            write!(f, " with weight {n}")?;
        }
        Ok(())
    }
}

/// The mask of one address (`in6mask128`).
const ONES: PfAddr = PfAddr { addr8: [0xff; 16] };

/// What a pick goes over.
enum Source<'a> {
    /// A table, or an interface's addresses: the active one, as `pfr_pool_get` goes over it.
    Table(&'a PfrKtable),
    /// An address and a mask.
    Net(PfAddr, PfAddr),
}

/// The addresses of the pool for a pick of its type: an interface's first one for a type that
/// does not go over a table.
fn source<'a>(w: &PfWrite, (conf, pool): Pool<'a>, af: SaFamily) -> Result<Source<'a>, PfNoAddr> {
    // `PF_POOL_DYNTYPE`.
    let over_table = matches!(
        conf.opts & PF_POOL_TYPEMASK,
        PF_POOL_RANDOM | PF_POOL_SRCHASH | PF_POOL_ROUNDROBIN | PF_POOL_LEASTSTATES
    );
    let table = |kt: &'a PfrKtable| {
        pfr_ktable_select_active(kt)
            .map(Source::Table)
            .ok_or(PfNoAddr)
    };
    match &pool.addr {
        PfAddrHandle::Tbl(kt) if over_table => table(kt),
        PfAddrHandle::Dyn(d) if over_table => table(&d.pfid_kt),
        PfAddrHandle::Tbl(_) => Err(PfNoAddr),
        PfAddrHandle::Dyn(d) => {
            let run = d.run.get(&**w);
            let (count, addr, mask) = match af {
                AF_INET => (&run.pfid_acnt4, &run.pfid_addr4, &run.pfid_mask4),
                AF_INET6 => (&run.pfid_acnt6, &run.pfid_addr6, &run.pfid_mask6),
                _ => unhandled_af(i32::from(af)),
            };
            if count.get() < 1 {
                return Err(PfNoAddr);
            }
            Ok(Source::Net(addr.get(), mask.get()))
        }
        PfAddrHandle::None if conf.addr.type_ == PF_ADDR_NOROUTE => Err(PfNoAddr),
        PfAddrHandle::None => Ok(Source::Net(conf.addr.v.addr(), conf.addr.v.mask())),
    }
}

/// Whether entries of the table have weights.
fn weighted(kt: &PfrKtable) -> bool {
    kt.pfrkt_refcntcost.load(Ordering::Relaxed) > 0
}

/// The pool's place goes to the next address.
fn step(w: &PfWrite, pool: &PfPool, af: SaFamily) {
    let counter = &pool.run.get(&**w).counter;
    let mut a = counter.get();
    pf_addr_inc(&mut a, af);
    counter.set(a);
}

/// The place of a pool over a table goes to the first address of its next entry.
fn next_entry(w: &PfWrite, pool: &PfPool) {
    let run = pool.run.get(&**w);
    run.tblidx.set(run.tblidx.get() + 1);
    run.counter.set(PfAddr::zeroed());
}

/// [`step`] over a table. After the last address of all (255.255.255.255) comes none, which
/// [`pfr_pool_get`] would take for the beginning of the same entry
/// (`docs/OPENBSD_BUGS.md` 969).
fn table_step(w: &PfWrite, pool: &PfPool, af: SaFamily) {
    step(w, pool, af);
    if pf_azero(&pool.run.get(&**w).counter.get(), af) {
        next_entry(w, pool);
    }
}

/// An address [`pfr_pool_get`] gave a pool: its place now.
struct Next {
    addr: PfAddr,
    /// The mask of its entry, the entry's weight, and whether it came past the table's end.
    mask: PfAddr,
    weight: u16,
    again: bool,
}

/// `pfr_pool_get`: the pool's place goes to the first address of its table from where it is.
fn table_next(w: &PfWrite, pool: &PfPool, af: SaFamily) -> Result<Next, PfNoAddr> {
    match pfr_pool_get(w, pool, af) {
        PfrPoolGet::Found {
            mask,
            weight,
            again,
            ..
        } => Ok(Next {
            addr: pool.run.get(&**w).counter.get(),
            mask,
            weight,
            again,
        }),
        PfrPoolGet::Exhausted | PfrPoolGet::NoTable => Err(PfNoAddr),
    }
}

/// The same, once more from the entry's first address when the place is one that has left the
/// table: every other entry was looked at by then.
fn table_resume(w: &PfWrite, pool: &PfPool, af: SaFamily) -> Result<Next, PfNoAddr> {
    if let Ok(next) = table_next(w, pool, af) {
        return Ok(next);
    }
    pool.run.get(&**w).counter.set(PfAddr::zeroed());
    table_next(w, pool, af).map(|next| Next {
        again: true,
        ..next
    })
}

/// The next address of a table with weights, by them (`round-robin`): one whose weight is at
/// least the turn's (`curweight`), which begins at the greatest there is and goes down by what
/// they all are multiples of, once each time the place comes past the table's end. So an
/// address of weight 4 has a turn of every four, and one of weight 1 the last of them. An entry
/// under the turn's weight is passed over whole. With `any`, for a search for a port, the next
/// address there is.
///
/// Three rounds of the table at most: when a whole one has no entry of the turn's weight the
/// next has that of the heaviest it saw.
fn weighted_next(
    w: &PfWrite,
    pool: &PfPool,
    kt: &PfrKtable,
    af: SaFamily,
    any: bool,
) -> Result<PfAddr, PfNoAddr> {
    let (common, greatest) = (
        i32::from(kt.pfrkt_gcdweight.get()),
        i32::from(kt.pfrkt_maxweight.get()),
    );
    let run = pool.run.get(&**w);
    let mut turn = run.curweight.get();
    // The heaviest entry of the round so far, when it began at the table's first.
    let mut heaviest = None;
    loop {
        let next = table_resume(w, pool, af)?;
        let seen = if next.again {
            turn = turn.saturating_sub(common);
            heaviest.replace(0)
        } else {
            None
        };
        // The first turn of all, that after the last one, and one of a table since changed.
        if !(1..=greatest).contains(&turn) {
            turn = greatest;
        }
        // Last, so that the next round has an entry of the turn's weight whatever those two say.
        turn = turn.min(seen.unwrap_or(turn));
        let weight = i32::from(next.weight);
        if any || weight >= turn {
            run.curweight.set(turn);
            return Ok(next.addr);
        }
        heaviest = heaviest.map(|h| weight.max(h));
        next_entry(w, pool);
    }
}

/// The first address of the entry of `kt` that `index` picks, given how many it has.
fn table_entry(
    w: &PfWrite,
    pool: &PfPool,
    kt: &PfrKtable,
    af: SaFamily,
    index: impl FnOnce(u32) -> Option<i32>,
) -> Result<PfAddr, PfNoAddr> {
    let run = pool.run.get(&**w);
    run.tblidx.set(match kt.pfrkt_cnt.load(Ordering::Relaxed) {
        cnt @ 1.. => index(cnt as u32).ok_or(PfNoAddr)?,
        _ => 0,
    });
    run.counter.set(PfAddr::zeroed());
    table_next(w, pool, af).map(|next| next.addr)
}

/// `pf_map_addr`'s `switch`: the next address of the pool, by its type.
fn pick(
    w: &PfWrite,
    af: SaFamily,
    saddr: &PfAddr,
    pool: Pool<'_>,
    mut turn: Option<&mut PfPoolTurn>,
) -> Result<Picked, PfNoAddr> {
    let source = source(w, pool, af)?;
    let (conf, pool) = pool;
    let run = pool.run.get(&**w);
    let mut naddr = PfAddr::zeroed();
    match (conf.opts & PF_POOL_TYPEMASK, &source) {
        (PF_POOL_NONE, Source::Net(raddr, _)) => pf_addrcpy(&mut naddr, raddr, af),
        (PF_POOL_BITMASK, Source::Net(raddr, rmask)) => {
            pf_poolmask(&mut naddr, raddr, rmask, saddr, af);
        }
        (PF_POOL_RANDOM, Source::Table(kt)) => {
            let last = run.tblidx.get();
            naddr = table_entry(w, pool, kt, af, |cnt| match turn.as_deref_mut() {
                Some(turn) => turn.entry(last, cnt),
                None => Some(arc4random_uniform(cnt) as i32),
            })?;
        }
        (PF_POOL_RANDOM, Source::Net(raddr, rmask)) => {
            // A search goes on from its first in order.
            if turn.as_deref().is_some_and(|t| t.first.is_some()) {
                step(w, pool, af);
            } else {
                let mut counter = run.counter.get();
                rand_counter(&mut counter, rmask, af);
                run.counter.set(counter);
            }
            pf_poolmask(&mut naddr, raddr, rmask, &run.counter.get(), af);
        }
        (PF_POOL_SRCHASH, Source::Table(kt)) => {
            let (hash, _) = pf_hash(saddr, &conf.key, af);
            naddr = table_entry(w, pool, kt, af, |cnt| Some((hash % u64::from(cnt)) as i32))?;
        }
        (PF_POOL_SRCHASH, Source::Net(raddr, rmask)) => {
            let (_, hash) = pf_hash(saddr, &conf.key, af);
            pf_poolmask(&mut naddr, raddr, rmask, &hash, af);
        }
        (PF_POOL_ROUNDROBIN, Source::Table(kt)) => {
            // A search has gone to the address whose turn it is: the rest are tried in order,
            // since by their weights it would come back to one before it was at them all.
            let any = turn.as_deref().is_some_and(|t| t.first.is_some());
            naddr = if weighted(kt) {
                weighted_next(w, pool, kt, af, any)?
            } else {
                table_resume(w, pool, af)?.addr
            };
            table_step(w, pool, af);
        }
        // `least-states` is for tables. A network counts none: its addresses go in turn.
        (PF_POOL_ROUNDROBIN | PF_POOL_LEASTSTATES, Source::Net(raddr, rmask)) => {
            pf_poolmask(&mut naddr, raddr, rmask, &run.counter.get(), af);
            // The place of a pool of one address stays.
            if pf_aneq(rmask, &ONES, af) {
                step(w, pool, af);
            }
        }
        (PF_POOL_LEASTSTATES, Source::Table(kt)) => return least(w, pool, kt, af, turn),
        _ => return Err(PfNoAddr),
    }
    // A `random` table's search ends by its picks.
    let by_picks = matches!(
        (conf.opts & PF_POOL_TYPEMASK, &source),
        (PF_POOL_RANDOM, Source::Table(_))
    );
    if let Some(turn) = turn.filter(|_| !by_picks) {
        turn.goes_to(&naddr, af)?;
    }
    let weight = match source {
        Source::Table(kt) if weighted(kt) => Some(run.weight.get()),
        _ => None,
    };
    let states = (conf.opts & PF_POOL_TYPEMASK == PF_POOL_LEASTSTATES).then_some(0);
    Ok(Picked {
        addr: naddr,
        states,
        weight,
    })
}

/// The same over a table that counts states: one turn of it from the pool's place on, or as far
/// as an entry with no state, for the address with the fewest, by weight if the table has any.
/// It has one more from then on.
///
/// A search for a port that has left that address, and given its state back, goes to the next
/// one by [`PfLeast`], in a whole turn, until there is none: every address once, the least
/// loaded first. Each entry is looked at once, a network whole, not address by address.
fn least(
    w: &PfWrite,
    pool: &PfPool,
    kt: &PfrKtable,
    af: SaFamily,
    turn: Option<&mut PfPoolTurn>,
) -> Result<Picked, PfNoAddr> {
    let run = pool.run.get(&**w);
    let weighted = weighted(kt);
    let load = |states: u64| {
        if !weighted {
            return states;
        }
        // An entry of an interface alone has no weight and leaves the pool's as it was, 0 until
        // the first pick of one that has.
        let weight = u64::from(run.weight.get());
        (u64::from(u16::MAX).wrapping_mul(states))
            .checked_div(weight)
            .unwrap_or(0)
    };
    let (origin, last) = turn.as_deref().map_or((None, None), |t| (t.first, t.least));
    // Only the search's own bytes: what is past an IPv4 address is the counter's.
    let bytes = |a: &PfAddr| {
        let mut own = PfAddr::zeroed();
        pf_addrcpy(&mut own, a, af);
        own.addr8
    };
    // With no search, or at its first pick, the load alone: the first of the least stands.
    let place = |load: u64, a: &PfAddr| match &origin {
        None => (load, false, [0; 16]),
        Some(first) => (load, bytes(a) < bytes(first), bytes(a)),
    };
    let first = table_resume(w, pool, af)?;
    let start = run.tblidx.get();
    let mut best: Option<(PfLeast, PfAddr, u64, u16, _)> = None;
    let mut look = |next: &Next| {
        // A network gives no address, since no entry is any of its own, whose states it could
        // count: the C's pick ends there (`docs/OPENBSD_BUGS.md` 990).
        if pf_aneq(&next.mask, &ONES, af) {
            return false;
        }
        let (a, states) = (&next.addr, run.states.get());
        let at = place(load(states), a);
        if last.is_none_or(|last| at > last) && best.as_ref().is_none_or(|b| at < b.0) {
            best = Some((at, *a, states, run.weight.get(), cell_get(&run.kif)));
        }
        // No other has fewer.
        last.is_none() && best.as_ref().is_some_and(|b| b.2 == 0)
    };
    let mut none = look(&first);
    // The next address, where the pick may leave the place; then the first of each entry, round
    // to the one it began in.
    table_step(w, pool, af);
    let mut round = false;
    loop {
        let next = table_next(w, pool, af)?;
        none = none || look(&next);
        // A second time past the end is the end too, should the entry it began in give no
        // address any more.
        if none || (round && next.again) {
            break;
        }
        round |= next.again;
        if round && run.tblidx.get() >= start {
            break;
        }
        next_entry(w, pool);
    }
    let ((load, ..), naddr, states, weight, kif) = best.ok_or(PfNoAddr)?;
    if !pf_map_addr_states_increase(w, &pool.addr, af, &naddr) {
        return Err(PfNoAddr);
    }
    // The walk left the last entry's.
    run.kif.set(kif);
    if let Some(turn) = turn {
        let first = turn.first.get_or_insert(naddr);
        turn.least = Some((load, bytes(&naddr) < bytes(first), bytes(&naddr)));
    }
    Ok(Picked {
        addr: naddr,
        states: Some(states),
        weight: weighted.then_some(weight),
    })
}

/// `pf_map_addr_states_increase`: the address `addr` of the pool whose address is `h` has one
/// state more; `false` when its table has no such entry, or there is no memory for its count.
/// A pool of one network counts none.
fn pf_map_addr_states_increase(w: &PfWrite, h: &PfAddrHandle, af: SaFamily, addr: &PfAddr) -> bool {
    let kt = match h {
        PfAddrHandle::Tbl(kt) => kt,
        PfAddrHandle::Dyn(d) => &d.pfid_kt,
        PfAddrHandle::None => return true,
    };
    if pfr_states_increase(w, kt, addr, af).is_some() {
        return true;
    }
    let host = PfHost(addr, 0, af);
    dpfprintf(
        LOG_DEBUG,
        format_args!(
            "pf_map_addr_states_increase: selected address {host}. Failed to increase count!"
        ),
    );
    false
}

/// Where a packet goes once it is translated: `ndaddr`, `ndport` (network order), and its
/// protocol there, the other ICMP's after `af-to`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PfFar {
    addr: PfAddr,
    port: u16,
    proto: u8,
}

/// `pf_get_sport`: the address the `nat` pool of `r` gives the packet's source, a port on it
/// (network order) that no state to the packet's destination has, and that destination: one of
/// the pool's range, the packet's own without a range. When an address has no port left, the
/// pool's next is tried, for the types that have one. An ICMP packet that is no echo request
/// keeps its type: port 0. The destination is the one the packet leaves with ([`far`]), which
/// may depend on the source found, once for each; `rdomain` is the routing domain that the
/// state's key has there.
///
/// A port that the insertion might refuse a `match` rule's state is kept aside while the pool has
/// another address to look at, and given when none has a better one ([`PfPortRank`],
/// `docs/OPENBSD_BUGS.md` 992): one round of the pool in all, as when no address has a port. The
/// rank cannot be asked of `r`, whose state is a later rule's: that rule's `if-bound` says of
/// which interface it is, and nobody knows yet which rule it will be.
///
/// The caller holds `PF_LOCK` and not the state lock, which this takes, shared, once for each
/// address.
fn pf_get_sport(
    w: &mut PfWrite,
    pd: &PfPdesc<'_>,
    r: &PfRuleRef,
    rdomain: u16,
    sns: &mut PfSns,
    counted: &mut PfCounted,
) -> Result<(PfAddr, u16, PfFar), PfNoAddr> {
    let mut aside = None;
    let found = pool_sport(w, pd, r, rdomain, sns, counted, &mut aside);
    match aside {
        Some(aside) if found.is_err() => {
            for (sel, kept) in [PfPoolSel::Nat, PfPoolSel::Rdr].into_iter().zip(aside.kept) {
                if let Some(kept) = kept {
                    kept.put_back(w, r, sel, sns, counted)?;
                }
            }
            Ok(aside.found)
        }
        _ => found,
    }
}

/// The best port of a search for one, on an address it has left.
struct PfAside {
    rank: PfPortRank,
    found: (PfAddr, u16, PfFar),
    /// What the `nat` and `rdr` pools had for it.
    kept: [Option<PfKept>; 2],
}

/// What a pool has for the address it gave: its place, the source's node, and the address it
/// counts a state for.
struct PfKept {
    counter: PfAddr,
    tblidx: i32,
    curweight: i32,
    node: Option<PfSrcNodeRef>,
    counted: Option<(SaFamily, PfAddr)>,
}

impl PfKept {
    /// Of the pool `sel` of `r`, if it has one.
    fn of(
        w: &PfWrite,
        r: &PfRuleRef,
        sel: PfPoolSel,
        sns: &PfSns,
        counted: &PfCounted,
    ) -> Option<Self> {
        let (conf, pool) = used(sel.of(r))?;
        let run = pool.run.get(&**w);
        let sticky = conf.opts & PF_POOL_STICKYADDR != 0;
        Some(Self {
            counter: run.counter.get(),
            tblidx: run.tblidx.get(),
            curweight: run.curweight.get(),
            // Without `sticky-address` it is an earlier rule's.
            node: sns[sel.sn()].clone().filter(|_| sticky),
            counted: counted.0[sel as usize].as_ref().map(|c| (c.af, c.addr)),
        })
    }

    /// The pool is as it was when it gave the address, in the place of the last it gave.
    /// [`PfNoAddr`] when there is no room for the source's node any more, or for the count.
    fn put_back(
        self,
        w: &mut PfWrite,
        r: &PfRuleRef,
        sel: PfPoolSel,
        sns: &mut PfSns,
        counted: &mut PfCounted,
    ) -> Result<(), PfNoAddr> {
        let (conf, pool) = sel.of(r);
        let run = pool.run.get(&**w);
        run.counter.set(self.counter);
        run.tblidx.set(self.tblidx);
        run.curweight.set(self.curweight);

        let slot = sel.sn();
        if conf.opts & PF_POOL_STICKYADDR != 0
            && let Some(last) = sns[slot].take()
        {
            pf_remove_src_node(w, &last);
        }
        match self.node {
            // One with states, or with time left, never went.
            Some(sn) if sn.entry.is_linked() => sns[slot] = Some(sn),
            Some(sn) => {
                pool.run.get(&**w).kif.set(sn.kif.clone());
                let kif = pool.chosen_kif(w);
                let to = sn.run.get(&**w).raddr.get();
                let (node, to) = (&mut sns[slot], Some(&to));
                if !pf_insert_src_node(w, node, r, slot, sn.af, &sn.addr, to, kif.as_ref()) {
                    return Err(PfNoAddr);
                }
            }
            None => {}
        }
        counted.give_back(w, sel);
        if let Some((af, addr)) = self.counted {
            if !pf_map_addr_states_increase(w, &pool.addr, af, &addr) {
                return Err(PfNoAddr);
            }
            counted.hold(w, r, sel, af, &addr);
        }
        Ok(())
    }
}

/// Whether a pool of these options has a next address for a search for a port.
fn next_type(opts: u8) -> bool {
    matches!(
        opts & PF_POOL_TYPEMASK,
        PF_POOL_RANDOM | PF_POOL_ROUNDROBIN | PF_POOL_LEASTSTATES
    )
}

/// The round of the pool for [`pf_get_sport`]: the first port that is free for any state, or, of
/// a pool that has no other address, the best there is. `aside` gets the best of those it left,
/// and is of use when no address has one.
fn pool_sport(
    w: &mut PfWrite,
    pd: &PfPdesc<'_>,
    r: &PfRuleRef,
    rdomain: u16,
    sns: &mut PfSns,
    counted: &mut PfCounted,
    aside: &mut Option<PfAside>,
) -> Result<(PfAddr, u16, PfFar), PfNoAddr> {
    // The redirect's pool that gives no address says nothing, as in the C.
    let failed = |_: &PfNoAddr| {
        let what = if pd.af == pd.naf { "" } else { "af-to " };
        let [low, high] = r.wire.nat.proxy_port;
        dpfprintf(
            LOG_NOTICE,
            format_args!("{what}NAT proxy port allocation ({low}-{high}) failed"),
        );
    };
    let mut turn = PfPoolTurn::default();
    let (af, src, nat) = (pd.naf, &pd.nsaddr, PfPoolSel::Nat);
    let mut naddr = pf_map_addr(w, af, r, src, Some(&mut turn), sns, nat).inspect_err(failed)?;
    counted.hold(w, r, nat, af, &naddr);
    let echo = |type_: u8| pd.ndport == htons(u16::from(type_));
    let [a, b] = r.wire.nat.proxy_port;
    let ports = match i32::from(pd.proto) {
        IPPROTO_ICMP if echo(ICMP_ECHO) => Some((1, u16::MAX)),
        IPPROTO_ICMPV6 if echo(ICMP6_ECHO_REQUEST) => Some((1, u16::MAX)),
        IPPROTO_ICMP | IPPROTO_ICMPV6 => {
            let far = far(w, pd, r, &naddr, sns, counted)?;
            return Ok((naddr, 0, far));
        }
        IPPROTO_TCP | IPPROTO_UDP if (a, b) != (0, 0) => Some((a.min(b), a.max(b))),
        _ => None,
    };
    loop {
        let far = far(w, pd, r, &naddr, sns, counted)?;
        let port = free_port(pd, r, &naddr, &far, rdomain, ports).inspect_err(failed)?;
        if let Some((port, rank)) = port {
            let found = (naddr, port, far);
            if rank == PfPortRank::Free || !next_type(r.wire.nat.opts) {
                return Ok(found);
            }
            if aside.as_ref().is_none_or(|best| rank < best.rank) {
                let kept = [PfPoolSel::Nat, PfPoolSel::Rdr];
                *aside = Some(PfAside {
                    rank,
                    found,
                    kept: kept.map(|sel| PfKept::of(w, r, sel, sns, counted)),
                });
            }
        }
        leave_far(w, r, sns, counted);
        counted.give_back(w, nat);
        naddr = if next_type(r.wire.nat.opts) {
            pf_map_addr(w, af, r, src, Some(&mut turn), sns, nat)
        } else {
            Err(PfNoAddr)
        }
        .inspect_err(|e| {
            if aside.is_none() {
                failed(e);
            }
        })?;
        counted.hold(w, r, nat, af, &naddr);
    }
}

/// Where the packet `pd` goes from `nsaddr`, its new source or its own: within a family the
/// `rdr` pool's destination, its own when `r` has none; out of it that of `af-to` ([`af_far`]).
fn far(
    w: &mut PfWrite,
    pd: &PfPdesc<'_>,
    r: &PfRuleRef,
    nsaddr: &PfAddr,
    sns: &mut PfSns,
    counted: &mut PfCounted,
) -> Result<PfFar, PfNoAddr> {
    if pd.af != pd.naf {
        return af_far(w, pd, r, nsaddr, sns, counted);
    }
    let mut far = PfFar {
        addr: pd.ndaddr,
        port: pd.ndport,
        proto: pd.proto,
    };
    if used(PfPoolSel::Rdr.of(r)).is_none() {
        return Ok(far);
    }
    let rdr = &r.wire.rdr;
    let mut naddr = pf_map_addr(w, pd.af, r, nsaddr, None, sns, PfPoolSel::Rdr)?;
    counted.hold(w, r, PfPoolSel::Rdr, pd.af, &naddr);
    if rdr.opts & PF_POOL_TYPEMASK == PF_POOL_BITMASK {
        let net = naddr;
        pf_poolmask(&mut naddr, &net, &rdr.addr.v.mask(), &pd.ndaddr, pd.af);
    }
    pf_addrcpy(&mut far.addr, &naddr, pd.af);
    let nport = rdr_port(rdr.proxy_port, ntohs(pd.ndport), ntohs(r.wire.dst.port[0]));
    if nport != 0 {
        far.port = htons(nport);
    }
    Ok(far)
}

/// The destination that [`far`] found is not the packet's: the source it was found for has no
/// port left. The next source has its own, and its own node, and the next pick of a
/// `least-states` pool does not count this one. A destination that an earlier rule gave stays.
fn leave_far(w: &mut PfWrite, r: &PfRuleRef, sns: &mut PfSns, counted: &mut PfCounted) {
    if used(PfPoolSel::Rdr.of(r)).is_none() {
        return;
    }
    counted.give_back(w, PfPoolSel::Rdr);
    if r.wire.rdr.opts & PF_POOL_STICKYADDR != 0
        && let Some(sn) = sns[PF_SN_RDR].take()
    {
        pf_remove_src_node(w, &sn);
    }
}

/// How good a port that no answer would find taken is for the packet's state, the best first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum PfPortRank {
    Free,
    /// For the state after a `match` rule, if it is of the packet's interface alone, or if it is
    /// of any: the insertion refuses the other.
    Either,
    /// The insertion refuses both: the C's port, for the `nat-to` of a `match` rule.
    Refused,
}

/// A port of `ports` (host order, both ends in it) that no state has from `naddr` to `far` in the
/// routing domain `rdomain`, network order: from one at random up, then from there down. The
/// packet's own port, if it is free, without a range. A state has a port when an answer from `far`
/// would reach it, or when the insertion of the packet's state would find it in the way
/// ([`pf_state_key_free`]). For a `nat-to` of a `match` rule, whose packet may get one of two
/// states, or none, or another translation, a port that only one of the two can have is the second
/// choice, and one that neither can the last ([`PfPortRank`]). [`PfNoAddr`] when no address
/// can have a port of the range, since dynamic use may take none of them (`in_baddynamic`).
fn free_port(
    pd: &PfPdesc<'_>,
    r: &PfRule,
    naddr: &PfAddr,
    far: &PfFar,
    rdomain: u16,
    ports: Option<(u16, u16)>,
) -> Result<Option<(u16, PfPortRank)>, PfNoAddr> {
    // The state would be found from the other side. One of `af-to` has its far key the other
    // way round (`pf_state_key_setup`), as a connection from here has both of its.
    let (sidx, didx) = (usize::from(pd.sidx), usize::from(pd.didx));
    let afto = pd.af != pd.naf;
    let (src, dst) = if afto { (didx, sidx) } else { (sidx, didx) };
    // The answers to a packet of `af-to` come in, whichever way that goes (`pf_find_state`).
    let dir = if pd.dir == PF_IN && !afto {
        PF_OUT
    } else {
        PF_IN
    };
    let mut key = PfStateKeyCmp {
        addr: [PfAddr::zeroed(); 2],
        port: [0; 2],
        rdomain,
        hash: 0,
        af: pd.naf,
        proto: far.proto,
    };
    pf_addrcpy(&mut key.addr[dst], &far.addr, key.af);
    pf_addrcpy(&mut key.addr[src], naddr, key.af);
    key.port[dst] = far.port;
    // `nat-to` asks the insertion to choose among ports (`docs/OPENBSD_BUGS.md` 992). It leaves
    // the packet's own port to it, and one port of a `match` rule. A rule that keeps no state
    // inserts none.
    let by_match = r.wire.action == PF_MATCH;
    let inserts = |(low, high)| {
        if by_match {
            low != high
        } else {
            r.wire.keep_state != 0
        }
    };
    // The interface that the state will be of. After a `match` rule it is a later one's, which
    // alone says which of the two.
    let (one, two);
    let kifs: &[&PfiKif] = match (pd.kif, PFI_ALL.get()) {
        _ if !afto && !ports.is_some_and(inserts) => &[],
        (Some(own), Some(all)) if by_match => {
            two = [own, &**all];
            &two
        }
        (own, all) => {
            let bound = r.wire.rule_flag & PFRULE_IFBOUND != 0;
            one = if bound { own } else { all.map(|all| &**all) };
            one.as_slice()
        }
    };
    // Once for all the ports: `PF_LOCK` keeps every state where it is meanwhile.
    let states = pf_state_read();
    let mut free = |port: u16| {
        key.port[src] = port;
        let ([a, b], [ap, bp]) = (&key.addr, key.port);
        key.hash = pf_pkt_hash(key.af, key.proto, a, b, ap, bp);
        pf_state_key_free(&*states, &key, dir, kifs, pd.dir)
    };
    let mut alone = |port| match free(port) {
        PfKeyFree::Yes => Ok(Some((port, PfPortRank::Free))),
        PfKeyFree::Some => Ok(Some((port, PfPortRank::Either))),
        PfKeyFree::Refused | PfKeyFree::No => Ok(None),
    };
    let (low, high) = match ports {
        None => return alone(pd.nsport),
        Some((low, high)) if low == high => return alone(htons(low)),
        Some(ports) => ports,
    };
    // At most 65,536 of them, and `low` more is at most `high`.
    let cut = low + arc4random_uniform(1 + u32::from(high - low)) as u16;
    let mut any = false;
    // The first that one of the two interfaces of a `match` rule's state could have.
    let mut perhaps = None;
    // The first that neither could: the one the C gives, whose insertion then refuses the state,
    // unless a later rule gives the packet another source or makes none.
    let mut refused = None;
    let port = (cut..=high).chain((low..cut).rev()).find(|&port| {
        let kept = in_baddynamic(port, u16::from(pd.proto));
        any |= !kept;
        // Every port is looked up, as in the C: `pfctl -si` counts the searches.
        match free(htons(port)) {
            PfKeyFree::Yes => return !kept,
            PfKeyFree::Some if !kept => perhaps = perhaps.or(Some(port)),
            PfKeyFree::Refused if by_match && !afto && !kept => refused = refused.or(Some(port)),
            _ => {}
        }
        false
    });
    // Another address has the same range (`docs/OPENBSD_BUGS.md` 731).
    if !any {
        return Err(PfNoAddr);
    }
    let of = |port: Option<u16>, rank| port.map(|port| (htons(port), rank));
    Ok(of(port, PfPortRank::Free)
        .or(of(perhaps, PfPortRank::Either))
        .or(of(refused, PfPortRank::Refused)))
}

/// `pf_get_transaddr`: the packet's addresses and ports as `r` translates them, in `nsaddr`,
/// `nsport`, `ndaddr` and `ndport`. `nr`, the rule whose translation the packet has, becomes `r`
/// when it does so. `rtableid` is the routing table that the rules gave the packet so far, `r`'s
/// included (below 0: none), whose domain its state's key has out there. `counted` gets the
/// addresses that `least-states` pools count a state for, each in the place of the one an
/// earlier rule's gave, which is given back; also on an error, and the caller gives them back
/// when the packet gets no state.
///
/// The caller holds `PF_LOCK` and not the state lock, which the search for a port takes, shared.
/// On an error the packet is dropped (`PFRES_TRANSLATE`), its descriptor as it was.
pub(crate) fn pf_get_transaddr(
    w: &mut PfWrite,
    r: &PfRuleRef,
    pd: &mut PfPdesc<'_>,
    rtableid: i32,
    sns: &mut PfSns,
    counted: &mut PfCounted,
    nr: &mut Option<PfRuleRef>,
) -> Result<(), PfNoAddr> {
    if pd.af != pd.naf {
        // Also when a `match` rule before `r` did it already (`docs/OPENBSD_BUGS.md` 942).
        pf_get_transaddr_af(w, r, pd, rtableid, sns, counted)?;
        *nr = Some(r.clone());
        return Ok(());
    }
    if !pf_translates(r, pd) {
        return Ok(());
    }

    let (nsaddr, nsport, far) = if used(PfPoolSel::Nat.of(r)).is_some() {
        pf_get_sport(w, pd, r, pf_far_rdomain(pd, rtableid), sns, counted)?
    } else {
        let far = far(w, pd, r, &pd.nsaddr, sns, counted)?;
        (pd.nsaddr, pd.nsport, far)
    };
    pf_addrcpy(&mut pd.nsaddr, &nsaddr, pd.af);
    pd.nsport = nsport;
    pf_addrcpy(&mut pd.ndaddr, &far.addr, pd.af);
    pd.ndport = far.port;
    *nr = Some(r.clone());
    Ok(())
}

/// Whether [`pf_get_transaddr`] has anything to do for the rule `r` and the packet `pd`.
pub(crate) fn pf_translates(r: &PfRule, pd: &PfPdesc<'_>) -> bool {
    pd.af != pd.naf
        || [&r.wire.nat, &r.wire.rdr]
            .iter()
            .any(|p| p.addr.type_ != PF_ADDR_NONE)
}

/// The port, in host order, that a redirect to the ports `low` to `high` (one port when `high`
/// is 0) gives a packet to `dport`, of a rule whose own ports start at `first`: as far from
/// `low` as `dport` is from `first`, round the range, also when `dport` is under `first`
/// (`port < 1024`, `port != 80`; `docs/OPENBSD_BUGS.md` 739); 0 leaves the port as it is. A
/// range that ends past 65535 goes on from 1.
fn rdr_port([low, high]: [u16; 2], dport: u16, first: u16) -> u16 {
    if high == 0 {
        return low;
    }
    let div = high.wrapping_sub(low).wrapping_add(1).max(1);
    let port = (i32::from(dport) - i32::from(first)).rem_euclid(i32::from(div)) + i32::from(low);
    // Below 131071, both terms being ports.
    if port > 65535 {
        (port - 65535) as u16
    } else {
        port as u16
    }
}

/// `pf_get_transaddr_af`: the same for `af-to`, whose packet leaves in the other family: its
/// source is the `nat` pool's, its destination is taken out of or put into an IPv6 prefix
/// ([`inet_nat64`], [`inet_nat46`]), that of the `rdr` pool, of the rule's destination, or of
/// the new source.
fn pf_get_transaddr_af(
    w: &mut PfWrite,
    r: &PfRuleRef,
    pd: &mut PfPdesc<'_>,
    rtableid: i32,
    sns: &mut PfSns,
    counted: &mut PfCounted,
) -> Result<(), PfNoAddr> {
    let naf = pd.naf;
    let to_pool = used(PfPoolSel::Rdr.of(r)).is_some();
    let way = match (naf, to_pool) {
        (AF_INET, false) => "inet nat",
        (AF_INET, true) => "inet rdr",
        (_, false) => "inet6 nat",
        (_, true) => "inet6 rdr",
    };
    dpfprintf(
        LOG_INFO,
        format_args!(
            "af-to {way}, {} -> {}",
            PfHost(&pd.nsaddr, pd.nsport, pd.af),
            PfHost(&pd.ndaddr, pd.ndport, pd.af)
        ),
    );
    if used(PfPoolSel::Nat.of(r)).is_none() {
        // Of a rule that says `af-to` pf wants the pool. After a `match` rule that says it the
        // rule that decides need not have one.
        dpfprintf(
            LOG_NOTICE,
            format_args!("af-to {way}: no nat pool for source address"),
        );
        return Err(PfNoAddr);
    }

    let rdomain = pf_far_rdomain(pd, rtableid);
    let (nsaddr, nport, far) = pf_get_sport(w, pd, r, rdomain, sns, counted)?;
    // An echo's answer going out has its type for its source's port.
    pd.nsport = if pd.dir == PF_IN {
        nport
    } else {
        other_echo(pd, nport)
    };
    pd.ndport = far.port;
    pf_addrcpy(&mut pd.nsaddr, &nsaddr, naf);
    pf_addrcpy(&mut pd.ndaddr, &far.addr, naf);
    dpfprintf(
        LOG_INFO,
        format_args!(
            "af-to {way} done, {} -> {}",
            PfHost(&pd.nsaddr, pd.nsport, naf),
            PfHost(&pd.ndaddr, pd.ndport, naf)
        ),
    );
    Ok(())
}

/// The port `port` of a packet that changes its family: an echo's type is another number in the
/// other ICMP; anything else is as it was.
fn other_echo(pd: &PfPdesc<'_>, port: u16) -> u16 {
    let types = match (i32::from(pd.proto), pd.naf) {
        (IPPROTO_ICMPV6, AF_INET) => [
            (ICMP6_ECHO_REQUEST, ICMP_ECHO),
            (ICMP6_ECHO_REPLY, ICMP_ECHOREPLY),
        ],
        (IPPROTO_ICMP, AF_INET6) => [
            (ICMP_ECHO, ICMP6_ECHO_REQUEST),
            (ICMP_ECHOREPLY, ICMP6_ECHO_REPLY),
        ],
        _ => return port,
    };
    let same = |&&(from, _): &&(u8, u8)| port == htons(u16::from(from));
    types
        .iter()
        .find(same)
        .map_or(port, |&(_, to)| htons(u16::from(to)))
}

/// The second half of `pf_get_transaddr_af`: where the packet goes in its new family from its
/// new source `nsaddr`.
fn af_far(
    w: &mut PfWrite,
    pd: &PfPdesc<'_>,
    r: &PfRuleRef,
    nsaddr: &PfAddr,
    sns: &mut PfSns,
    counted: &mut PfCounted,
) -> Result<PfFar, PfNoAddr> {
    let (naf, rdr) = (pd.naf, &r.wire.rdr);
    let mut port = pd.ndport;
    if pd.dir == PF_IN {
        port = other_echo(pd, port);
    }
    let to_pool = used(PfPoolSel::Rdr.of(r)).is_some();
    // The prefix, and how long it is.
    let len6 = |a: &PfAddr| in6_mask2len(&a.v6(), None);
    let (prefix, prefixlen) = if to_pool {
        let prefix = pf_map_addr(w, naf, r, nsaddr, None, sns, PfPoolSel::Rdr)?;
        counted.hold(w, r, PfPoolSel::Rdr, naf, &prefix);
        if rdr.proxy_port[0] != 0 {
            port = htons(rdr.proxy_port[0]);
        }
        let mask = rdr.addr.v.mask();
        // A table has its name there (`docs/OPENBSD_BUGS.md` 736): what it gives is an address.
        let table = matches!(r.rdr.addr, PfAddrHandle::Tbl(_));
        let len = match naf {
            AF_INET if table => 32,
            AF_INET => in_mask2len(&mask.v4()),
            _ if table => 128,
            _ => len6(&mask),
        };
        (prefix, len)
    } else if naf == AF_INET {
        let len = len6(&r.wire.dst.addr.v.mask());
        (pd.ndaddr, if len < 32 { 96 } else { len })
    } else {
        (*nsaddr, len6(&r.wire.nat.addr.v.mask()).min(96))
    };
    // An IPv6 mask with a hole has the length -1, which is none: 255, as the C passes it.
    let (family, len) = (i32::from(naf), prefixlen as u8);
    let mut addr = PfAddr::zeroed();
    let (src, dst) = (&pd.ndaddr.addr8, &mut addr.addr8);
    let mapped = if to_pool && naf == AF_INET {
        inet_nat46(family, src, dst, &prefix.addr8, len)
    } else {
        inet_nat64(family, src, dst, &prefix.addr8, len)
    };
    // A length that no mapping has leaves the prefix itself for an IPv6 destination, and
    // nothing for an IPv4 one (`docs/OPENBSD_BUGS.md` 735).
    if mapped.is_err() && naf == AF_INET {
        return Err(PfNoAddr);
    }
    dpfprintf(LOG_INFO, format_args!("af-to: prefixlen {prefixlen}"));
    if to_pool && pf_aneq(&addr, &prefix, naf) {
        // An address of an interface's network (`(em0)/24`) other than the one the pool gave,
        // which then has no state of this packet's.
        counted.give_back(w, PfPoolSel::Rdr);
    }
    let proto = match i32::from(pd.proto) {
        IPPROTO_ICMP => IPPROTO_ICMPV6 as u8,
        IPPROTO_ICMPV6 => IPPROTO_ICMP as u8,
        _ => pd.proto,
    };
    Ok(PfFar { addr, port, proto })
}

/// `pf_set_rt_ifp`: where the state of `r` for the source `saddr` sends its packets; `None` when
/// the rule leaves it to the routing table. `counted` is as [`pf_get_transaddr`]'s, and the
/// locks are [`pf_map_addr`]'s.
pub(crate) fn pf_set_rt_ifp(
    w: &mut PfWrite,
    r: &PfRuleRef,
    saddr: &PfAddr,
    af: SaFamily,
    sns: &mut PfSns,
    counted: &mut PfCounted,
) -> Result<Option<PfStateRt>, PfNoAddr> {
    let rt = r.wire.rt;
    if rt == 0 {
        return Ok(None);
    }
    let addr = pf_map_addr(w, af, r, saddr, None, sns, PfPoolSel::Route)?;
    counted.hold(w, r, PfPoolSel::Route, af, &addr);
    Ok(Some(PfStateRt { rt, addr }))
}

/// `pf_postprocess_addr`: `st` is being removed, so the addresses `least-states` pools gave
/// it, its translations' and its route's, have one state less, once: those it holds
/// ([`PfState::counted`]), so none for a state of pfsync(4)'s.
pub(crate) fn pf_postprocess_addr(w: &mut PfWrite, st: &PfState) {
    let counted = st.counted.get_mut(&mut **w).take();
    if let Some(mut counted) = counted {
        counted.give_back_all(w);
    }
}

/// `pf_pool_states_decrease_addr`: the address `addr` of the pool whose address is `h` has
/// one state less. A pool of one network counts none.
fn pf_pool_states_decrease_addr(w: &PfWrite, h: &PfAddrHandle, af: SaFamily, addr: &PfAddr) {
    let kt = match h {
        PfAddrHandle::Tbl(kt) => kt,
        PfAddrHandle::Dyn(d) => &d.pfid_kt,
        PfAddrHandle::None => return,
    };
    let host = PfHost(addr, 0, af);
    match pfr_states_decrease(w, kt, addr, af) {
        Some(n) => dpfprintf(
            LOG_INFO,
            format_args!(
                "pf_pool_states_decrease_addr: selected address {host} decreased state count to {n}"
            ),
        ),
        None => dpfprintf(
            LOG_DEBUG,
            format_args!(
                "pf_pool_states_decrease_addr: selected address {host}. Failed to decrease count!"
            ),
        ),
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use hal::ds::owned::OwnedList;
    use hal::mem::malloc::{M_NOWAIT, MBox};
    use hal::mem::pool::{PR_WAITOK, PoolArc};
    use hal::sync::netlock::{NETLOCK, NetHeld};
    use sysdefs::net::pfvar::{
        PF_ADDR_ADDRMASK, PF_ADDR_DYNIFTL, PF_ADDR_TABLE, PF_AFRT, PF_DROP, PF_LIMITER_BLOCK,
        PF_PASS, PF_ROUTETO, PF_STATE_NORMAL, PFR_TFLAG_ACTIVE, PFR_TFLAG_COUNTERS,
        PFR_TFLAG_PERSIST, PFRES_MATCH, PFRES_MAXSTATES, PFRES_MEMORY, PFRES_STATEINS,
        PFRES_TRANSLATE, PFRKE_ROUTE, PFRULE_AFTO, PFRULE_SRCTRACK, PfRuleLimiter, PfRuleWire,
        PfrTable,
    };

    use super::*;
    use crate::net::pf::hdr::pf_setup_pdesc;
    use crate::net::pf::limiter::testlim;
    use crate::net::pf::pd::testpd::{Rng, ip, mbuf};
    use crate::net::pf::pf_ruleset::{pf_find_or_create_ruleset, pf_main_ruleset};
    use crate::net::pf::pf_table::pfr_insert_kentry;
    use crate::net::pf::pf_table_ioctl::testtable::{
        self, add_addrs, addr4, cost4, del_tables, locked, made_table, pf4, pf6, table,
    };
    use crate::net::pf::pf_table_ioctl::{pfr_attach_table, pfr_del_addrs, pfr_detach_table};
    use crate::net::pf::pfvar::{
        M_PF, PF_SN_ITEM_PL, PF_STATUS, PFI_ADDR_PL, PFR_KTABLE_PL, PfSnItem, PfiDynaddr,
        PfrKtableRef, pf_rule_link,
    };
    use crate::net::pf::pfvar_priv::{
        PF_STATE_KEY_PL, PF_STATE_PL, PfStateConf, PfStateHandles, PfStateKey, PfStateRef, pf_lock,
        testpf::{self, TreeKif},
    };
    use crate::net::pf::purge::teststate;
    use crate::net::pf::rule::pf_calc_skip_steps;
    use crate::net::pf::rule_eval::pf_test_rule;
    use crate::net::pf::rule_eval::testrules::{
        Spec, World, block, load, matching, out, pass, purge, settle, unload,
    };
    use crate::net::pf::state::{pf_state_key_setup, pf_test_reset};
    use crate::netinet::in_pcb::{BADDYNAMICPORTS, DP_MAPBITS, dp_set, testinet};
    use crate::testutil::{fail_malloc, fail_pool, malloc_out};
    use crate::time::tc::TIME_UPTIME;

    /// The wire key's addresses (1.0.0.1, 1.0.0.2) and the stack key's (2.0.0.1, 2.0.0.2).
    fn addr(net: u8, n: u8) -> PfAddr {
        let mut a = PfAddr::zeroed();
        a.addr8[..4].copy_from_slice(&[net, 0, 0, n]);
        a
    }

    /// The routed-to address.
    const RT: (u8, u8) = (3, 1);

    /// A table that counts states, with every address of the test in it at 5 states.
    fn counting(w: &PfWrite) -> PfrKtableRef {
        let kt = PFR_KTABLE_PL
            .get_homed(PR_WAITOK, || PfrKtable::new(&PfrTable::zeroed()))
            .unwrap();
        kt.pfrkt_flags.set(PFR_TFLAG_ACTIVE | PFR_TFLAG_COUNTERS);
        for (net, n) in [(1, 1), (1, 2), (2, 1), (2, 2), RT] {
            pfr_insert_kentry(&kt, AF_INET, &addr(net, n), 32, 0).unwrap();
            for _ in 0..5 {
                pfr_states_increase(w, &kt, &addr(net, n), AF_INET).unwrap();
            }
        }
        kt
    }

    /// The addresses of `kt` that have one state less than [`counting`] gave them.
    fn decreased(w: &PfWrite, kt: &PfrKtableRef) -> Vec<(u8, u8)> {
        let mut v = Vec::new();
        for (net, n) in [(1, 1), (1, 2), (2, 1), (2, 2), RT] {
            let now = pfr_states_increase(w, kt, &addr(net, n), AF_INET).unwrap();
            assert!(now == 5 || now == 6);
            if now == 5 {
                v.push((net, n));
            } else {
                pfr_states_decrease(w, kt, &addr(net, n), AF_INET).unwrap();
            }
        }
        v
    }

    /// A rule whose pools are `least-states`: `nat`'s, `rdr`'s and `route`'s address.
    fn rule(pools: [Option<PfAddrHandle>; 3]) -> PfRuleRef {
        let mut wire = PfRuleWire::zeroed();
        let mut handles = [PfAddrHandle::None, PfAddrHandle::None, PfAddrHandle::None];
        let images = [&mut wire.nat, &mut wire.rdr, &mut wire.route];
        for ((p, h), slot) in images.into_iter().zip(pools).zip(&mut handles) {
            p.opts = PF_POOL_LEASTSTATES;
            (p.addr.type_, *slot) = match h {
                None => (PF_ADDR_NONE, PfAddrHandle::None),
                Some(h @ PfAddrHandle::Tbl(_)) => (PF_ADDR_TABLE, h),
                Some(h @ PfAddrHandle::Dyn(_)) => (PF_ADDR_DYNIFTL, h),
                Some(h) => (PF_ADDR_ADDRMASK, h),
            };
        }
        testpf::rule_of(wire, |h| {
            [h.nat, h.rdr, h.route] = handles.map(|a| PfPool::new(a, None, 0));
        })
    }

    /// A state that the pools of `r` count for the addresses `at`, one of each kind of pool.
    fn state(w: &mut PfWrite, r: &PfRuleRef, at: &[(PfPoolSel, (u8, u8))]) -> PfStateRef {
        let st = teststate::state(&testpf::kif("em0"), r, None, &[], 1000);
        let mut counted = PfCounted::default();
        for &(sel, (net, n)) in at {
            counted.hold(w, r, sel, AF_INET, &addr(net, n));
        }
        *st.counted.get_mut(&mut **w) = MBox::new(M_PF, M_NOWAIT, counted);
        assert!(st.counted.get(&**w).is_some());
        st
    }

    /// A removed state gives back the addresses it holds, each to the pool that gave it, once;
    /// a peer's holds none (738).
    #[test]
    fn a_state_leaves_the_addresses_it_was_given() {
        let _t = testtable::setup();
        let mut w = pf_lock();
        let w = &mut w;
        let kts = [(); 3].map(|()| counting(w));
        let tbl = |i: usize| Some(PfAddrHandle::Tbl(kts[i].clone()));
        let r = rule([tbl(0), tbl(1), tbl(2)]);
        let at = [
            (PfPoolSel::Nat, (2, 1)),
            (PfPoolSel::Rdr, (1, 2)),
            (PfPoolSel::Route, RT),
        ];
        for n in 0..=at.len() {
            let st = state(w, &r, &at[..n]);
            pf_postprocess_addr(w, &st);
            let got = [0, 1, 2].map(|i| decreased(w, &kts[i]));
            let want: [Vec<_>; 3] =
                [0, 1, 2].map(|i| at[..n].get(i).map(|a| a.1).into_iter().collect());
            assert_eq!(got, want);
            pf_postprocess_addr(w, &st);
            assert_eq!([0, 1, 2].map(|i| decreased(w, &kts[i]).len()), [0; 3]);
        }
    }

    /// Only `least-states` pools count, of a table or of a dynamic address's; a count that is
    /// not there, or not above none, stays.
    #[test]
    fn a_pool_that_counts_no_states_is_left() {
        let _t = testtable::setup();
        let mut held = pf_lock();
        let w = &mut held;
        let kt = counting(w);
        let at = [(PfPoolSel::Nat, (2, 1))];
        let mut wire = PfRuleWire::zeroed();
        wire.nat.addr.type_ = PF_ADDR_TABLE;
        wire.nat.opts = PF_POOL_LEASTSTATES - 1;
        let tbl = PfAddrHandle::Tbl(kt.clone());
        let r = testpf::rule_of(wire, |h| h.nat = PfPool::new(tbl, None, 0));
        let st = state(w, &r, &at);
        pf_postprocess_addr(w, &st);
        assert_eq!(decreased(w, &kt), []);

        // The option is the pool's type, whatever its flags.
        wire.nat.opts = PF_POOL_LEASTSTATES | 0x20;
        let d = PFI_ADDR_PL.get_homed(PR_WAITOK, || {
            PfiDynaddr::new(kt.clone(), testpf::kif("em0"), 32, AF_INET, 0)
        });
        let d = PfAddrHandle::Dyn(d.unwrap());
        let r = testpf::rule_of(wire, |h| h.nat = PfPool::new(d, None, 0));
        let st = state(w, &r, &at);
        pf_postprocess_addr(w, &st);
        assert_eq!(decreased(w, &kt), [(2, 1)]);

        let tbl = PfAddrHandle::Tbl(kt.clone());
        // Not in the table, and one with no state left.
        pf_pool_states_decrease_addr(w, &tbl, AF_INET, &addr(9, 9));
        for _ in 0..7 {
            pf_pool_states_decrease_addr(w, &tbl, AF_INET, &addr(1, 1));
        }
        assert_eq!(pfr_states_increase(w, &kt, &addr(1, 1), AF_INET), Some(1));
        pf_pool_states_decrease_addr(w, &PfAddrHandle::None, AF_INET, &addr(1, 1));
    }

    /// The tests' turn, with no table and no state.
    fn setup() -> std::sync::MutexGuard<'static, ()> {
        let turn = testtable::setup();
        pf_test_reset();
        teststate::none();
        // A stale node's end is at second 1: a clock no test has started is at 0.
        TIME_UPTIME.fetch_max(1, Ordering::Relaxed);
        turn
    }

    /// A rule whose pool `sel` is over `handle`, or over the network `net`, with the options
    /// `opts` and the ports `ports`; the others are not used.
    fn pool_rule(
        sel: PfPoolSel,
        (handle, net): (PfAddrHandle, (PfAddr, PfAddr)),
        opts: u8,
        ports: [u16; 2],
        f: impl FnOnce(&mut PfRuleWire),
    ) -> PfRuleRef {
        let mut wire = PfRuleWire::zeroed();
        for p in [&mut wire.nat, &mut wire.rdr, &mut wire.route] {
            p.addr.type_ = PF_ADDR_NONE;
        }
        let p = match sel {
            PfPoolSel::Nat => &mut wire.nat,
            PfPoolSel::Rdr => &mut wire.rdr,
            PfPoolSel::Route => &mut wire.route,
        };
        p.addr.type_ = match &handle {
            PfAddrHandle::Tbl(_) => PF_ADDR_TABLE,
            PfAddrHandle::Dyn(_) => PF_ADDR_DYNIFTL,
            PfAddrHandle::None => PF_ADDR_ADDRMASK,
        };
        p.addr.v.set_addr(&net.0);
        p.addr.v.set_mask(&net.1);
        (p.opts, p.proxy_port) = (opts, ports);
        f(&mut wire);
        testpf::rule_of(wire, |h| {
            *match sel {
                PfPoolSel::Nat => &mut h.nat,
                PfPoolSel::Rdr => &mut h.rdr,
                PfPoolSel::Route => &mut h.route,
            } = PfPool::new(handle, None, 0);
        })
    }

    /// The network `a`/`len`.
    fn net4(a: [u8; 4], len: u32) -> (PfAddrHandle, (PfAddr, PfAddr)) {
        let mask = u32::MAX.checked_shl(32 - len).unwrap_or(0);
        (PfAddrHandle::None, (pf4(a), pf4(mask.to_be_bytes())))
    }

    /// The table `kt`.
    fn tbl(kt: &PfrKtableRef) -> (PfAddrHandle, (PfAddr, PfAddr)) {
        (PfAddrHandle::Tbl(kt.clone()), Default::default())
    }

    /// The table `name` with the hosts 10.0.0.`n`.
    fn hosts(name: &str, n: &[u8]) -> PfrKtableRef {
        let kt = made_table(name, 0);
        let v: Vec<_> = n.iter().map(|&n| addr4([10, 0, 0, n], 32, false)).collect();
        assert_eq!(
            add_addrs(&table(name, "", 0), &v).unwrap().0,
            v.len() as i32
        );
        kt
    }

    /// What the pool `sel` of `r` gives `from`, with no search and no node before it.
    fn map(w: &mut PfWrite, r: &PfRuleRef, sel: PfPoolSel, from: PfAddr) -> Option<PfAddr> {
        let mut sns = PfSns::default();
        pf_map_addr(w, AF_INET, r, &from, None, &mut sns, sel).ok()
    }

    /// The last bytes of what the `nat` pool of `r` gives 192.168.1.5 in `n` picks.
    fn picks(r: &PfRuleRef, n: usize) -> Vec<u8> {
        let mut w = pf_lock();
        let mut one = || map(&mut w, r, PfPoolSel::Nat, pf4([192, 168, 1, 5]));
        (0..n).map(|_| one().unwrap().addr8[3]).collect()
    }

    /// An outgoing UDP packet from 192.168.1.5:1234 to 8.8.8.8:53.
    fn udp() -> PfPdesc<'static> {
        PfPdesc {
            af: AF_INET,
            naf: AF_INET,
            proto: IPPROTO_UDP as u8,
            dir: PF_OUT,
            sidx: 1,
            nsaddr: pf4([192, 168, 1, 5]),
            ndaddr: pf4([8, 8, 8, 8]),
            nsport: htons(1234),
            ndport: htons(53),
            ..PfPdesc::default()
        }
    }

    /// A state that has the port `port` of 10.0.0.`n` to 8.8.8.8:53.
    fn take(kif: &TreeKif, n: u8, port: u16) {
        // Another client's, whose stack key is its own.
        let client = pf4([192, n, (port >> 8) as u8, port as u8]);
        let server = (pf4([8, 8, 8, 8]), 53);
        taken(kif, AF_INET, (pf4([10, 0, 0, n]), port), server, client);
    }

    /// The state of `client`'s UDP connection to `dst`, which goes out as `src`.
    fn taken(kif: &TreeKif, af: u8, src: (PfAddr, u16), dst: (PfAddr, u16), client: PfAddr) {
        let key = |from: PfAddr| {
            let ports = [htons(dst.1), htons(src.1)];
            let proto = IPPROTO_UDP as u8;
            let hash = pf_pkt_hash(af, proto, &dst.0, &from, ports[0], ports[1]);
            let key = PfStateKey::new([dst.0, from], ports, 0, hash, af, proto);
            PF_STATE_KEY_PL.get_homed(PR_WAITOK, || key).unwrap()
        };
        let st = teststate::state(kif, &testpf::rule(), None, &[], 1000);
        teststate::insert(&st, key(src.0), key(client)).unwrap();
    }

    /// `pf_get_sport` of the packet [`udp`], its port in host order.
    fn sport(r: &PfRuleRef) -> Result<([u8; 4], u16), PfNoAddr> {
        let (w, sns, counted) = (
            &mut pf_lock(),
            &mut PfSns::default(),
            &mut PfCounted::default(),
        );
        let got = pf_get_sport(w, &udp(), r, 0, sns, counted);
        counted.give_back_all(w);
        let (a, p, _) = got?;
        Ok(([a.addr8[0], a.addr8[1], a.addr8[2], a.addr8[3]], ntohs(p)))
    }

    /// The hash is SipHash-2-4 of the address's own bytes under the key's; an IPv6 one has the
    /// hash twice, the second time inverted from its end.
    #[test]
    fn a_pool_hashes_the_source_under_its_key() {
        let key = PfPoolhashkey {
            key8: core::array::from_fn(|i| i as u8),
        };
        let sip = SiphashKey {
            k0: u64::from_le_bytes([0, 1, 2, 3, 4, 5, 6, 7]),
            k1: u64::from_le_bytes([8, 9, 10, 11, 12, 13, 14, 15]),
        };
        let mut a = pf4([10, 1, 2, 3]);
        let (n, h) = pf_hash(&a, &key, AF_INET);
        assert_eq!(n, SipHash24(&sip, &[10, 1, 2, 3]));
        assert_eq!((h.addr32(0), h.addr32(1)), (n as u32, 0));
        // Only an address's own bytes count.
        a.set_addr32(3, 77);
        assert_eq!(pf_hash(&a, &key, AF_INET), (n, h));

        let a = PfAddr { addr8: key.key8 };
        let (n, h) = pf_hash(&a, &key, AF_INET6);
        // The first vectors of the reference SipHash-2-4 have this key; that of 16 bytes is the
        // seventeenth.
        assert_eq!(n, 0x3f2a_cc7f_57c2_9bdb);
        let words = [0, 1, 2, 3].map(|i| h.addr32(i));
        let (low, high) = (n as u32, (n >> 32) as u32);
        assert_eq!(words, [low, high, !high, !low]);
    }

    /// The network's bits stay, and every other is random, in a word of no network bits too
    /// (`docs/OPENBSD_BUGS.md` 732).
    #[test]
    fn random_host_bits_stay_out_of_the_network() {
        let _t = setup();
        for len in 0..=32 {
            let mask = u32::MAX.checked_shl(32 - len).unwrap_or(0).to_be();
            let all: Vec<u32> = (0..64).map(|_| pf_rand_addr(mask)).collect();
            assert!(all.iter().all(|a| a & mask == 0));
            // The same number 64 times is no chance with a bit of them random (1 in 2^63).
            assert_eq!(all.iter().any(|&a| a != all[0]), len < 32, "/{len}");
        }
        // An IPv6 pool's words are drawn from the last to the first that has no host bits.
        let mask = |g: [u16; 8]| pf6(g);
        let mut c = PfAddr { addr8: [0xaa; 16] };
        let slash56 = mask([0xffff, 0xffff, 0xffff, 0xff00, 0, 0, 0, 0]);
        let mut seen = [0; 4];
        for _ in 0..64 {
            rand_counter(&mut c, &slash56, AF_INET6);
            assert_eq!(c.addr32(0), 0xaaaa_aaaa);
            assert_eq!(c.addr32(1) & 0xffff_ff00u32.to_be(), 0);
            for (i, seen) in seen.iter_mut().enumerate() {
                *seen |= c.addr32(i);
            }
        }
        // A bit is 0 in 64 draws once in 2^64.
        assert_eq!(seen[1..], [0xffu32.to_be(), u32::MAX, u32::MAX]);
        let whole = 0xffff;
        c = PfAddr { addr8: [0xaa; 16] };
        rand_counter(&mut c, &mask([0, 0, 0, 0, 0, 0, whole, whole]), AF_INET6);
        assert_eq!(c.addr8, [0xaa; 16]);
    }

    /// The types over an address and mask, from `bsd`'s tests.
    #[test]
    fn a_network_gives_its_addresses_by_type() {
        let _t = setup();
        let nat = |net, opts| pool_rule(PfPoolSel::Nat, net, opts, [0, 0], |_| {});
        let mut w = pf_lock();
        let mut one = |r: &PfRuleRef, from: [u8; 4]| {
            map(&mut w, r, PfPoolSel::Nat, pf4(from)).map(|a| a.addr8[..4].to_vec())
        };
        let r = nat(net4([10, 0, 0, 1], 32), PF_POOL_NONE);
        assert_eq!(one(&r, [192, 168, 1, 5]).unwrap(), [10, 0, 0, 1]);
        assert_eq!(one(&r, [172, 16, 0, 9]).unwrap(), [10, 0, 0, 1]);
        let r = nat(net4([10, 0, 0, 0], 24), PF_POOL_BITMASK);
        assert_eq!(one(&r, [192, 168, 1, 5]).unwrap(), [10, 0, 0, 5]);
        assert_eq!(one(&r, [172, 16, 3, 200]).unwrap(), [10, 0, 0, 200]);
        let r = nat(net4([10, 0, 0, 7], 32), PF_POOL_ROUNDROBIN);
        for _ in 0..2 {
            assert_eq!(one(&r, [1, 2, 3, 4]).unwrap(), [10, 0, 0, 7]);
        }
        // A source always has the same address of a hash's.
        let r = nat(net4([10, 0, 0, 0], 16), PF_POOL_SRCHASH);
        let (_, h) = pf_hash(&pf4([1, 2, 3, 4]), &r.wire.nat.key, AF_INET);
        for _ in 0..2 {
            let want = [10, 0, h.addr8[2], h.addr8[3]];
            assert_eq!(one(&r, [1, 2, 3, 4]).unwrap(), want);
        }
        let r = pool_rule(PfPoolSel::Nat, net4([10, 0, 0, 7], 32), 0, [0, 0], |wire| {
            wire.nat.addr.type_ = PF_ADDR_NOROUTE;
        });
        assert_eq!(one(&r, [1, 2, 3, 4]), None);
        // No such type.
        let r = nat(net4([10, 0, 0, 7], 32), 9);
        assert_eq!(one(&r, [1, 2, 3, 4]), None);
    }

    /// `docs/OPENBSD_BUGS.md` 730: the walk goes on where the counter is a number that is itself
    /// one of the pool's addresses.
    #[test]
    fn a_round_robin_over_a_network_never_stops() {
        let _t = setup();
        let net = net4([10, 0, 0, 0], 30);
        let r = pool_rule(PfPoolSel::Nat, net, PF_POOL_ROUNDROBIN, [0, 0], |_| {});
        assert_eq!(picks(&r, 5), [0, 1, 2, 3, 0]);
        {
            let w = pf_lock();
            r.nat.run.get(&*w).counter.set(pf4([9, 255, 255, 254]));
        }
        assert_eq!(picks(&r, 8), [2, 3, 0, 1, 2, 3, 0, 1]);
    }

    /// `docs/OPENBSD_BUGS.md` 732: `random` draws an address of the network for a pick with no
    /// search too, `rdr-to`'s and `route-to`'s; the C goes through it in order.
    #[test]
    fn a_pick_with_no_search_is_random_too() {
        let _t = setup();
        let net = net4([10, 0, 0, 0], 24);
        let r = pool_rule(PfPoolSel::Nat, net, PF_POOL_RANDOM, [0, 0], |_| {});
        let got = picks(&r, 64);
        assert!(got.windows(2).any(|p| p[1] != p[0].wrapping_add(1)));
        let mut w = pf_lock();
        let one = PfAddr { addr8: [0xff; 16] };
        let of = pf6([0x2001, 0xdb8, 1, 2, 0, 0, 0, 0]);
        let mut mask = one;
        mask.addr8[8..].fill(0);
        let net = (PfAddrHandle::None, (of, mask));
        let r = pool_rule(PfPoolSel::Rdr, net, PF_POOL_RANDOM, [0, 0], |_| {});
        let mut hosts = [0; 8];
        for _ in 0..64 {
            let sns = &mut PfSns::default();
            let a = pf_map_addr(&mut w, AF_INET6, &r, &one, None, sns, PfPoolSel::Rdr).unwrap();
            assert_eq!(a.addr8[..8], of.addr8[..8]);
            for (all, b) in hosts.iter_mut().zip(&a.addr8[8..]) {
                *all |= b;
            }
        }
        assert_eq!(hosts, [0xff; 8]);
    }

    /// `docs/OPENBSD_BUGS.md` 733: `least-states` over a network gives its addresses in turn, and
    /// a source that has one keeps it; the C gives the pool's bare count, 0.0.0.0 first.
    #[test]
    fn least_states_over_a_network_goes_in_turn() {
        let _t = setup();
        let nat = |len, opts| {
            let net = net4([10, 0, 0, 4], len);
            pool_rule(PfPoolSel::Nat, net, opts, [0, 0], |_| {})
        };
        let r = nat(30, PF_POOL_LEASTSTATES);
        assert_eq!(picks(&r, 6), [4, 5, 6, 7, 4, 5]);
        assert_eq!(picks(&nat(32, PF_POOL_LEASTSTATES), 2), [4, 4]);
        let r = nat(30, PF_POOL_LEASTSTATES | PF_POOL_STICKYADDR);
        let mut w = pf_lock();
        let mut sns = [(); 3].map(|()| PfSns::default());
        let got = [0, 1, 2, 0, 1].map(|n| {
            let from = pf4([192, 168, 1, n]);
            let sns = &mut sns[usize::from(n)];
            *sns = PfSns::default();
            let a = pf_map_addr(&mut w, AF_INET, &r, &from, None, sns, PfPoolSel::Nat);
            a.unwrap().addr8[..4].to_vec()
        });
        assert_eq!(got, [4, 5, 6, 4, 5].map(|n| [10, 0, 0, n].to_vec()));
        for sn in sns.iter().flatten().flatten() {
            pf_remove_src_node(&mut w, sn);
        }
    }

    /// Whatever the network, the source and the type, the address is of the network, and so is
    /// every one a search goes to, each once: it ends when it had them all.
    #[test]
    fn an_address_is_always_of_the_pool() {
        let _t = setup();
        let mut rng = Rng(0x5eed);
        for i in 0..4000 {
            let af = if i % 2 == 0 { AF_INET } else { AF_INET6 };
            let len = rng.below(if af == AF_INET { 33 } else { 129 }) as u32;
            let mut bytes = || PfAddr {
                addr8: rng.bytes(16).try_into().unwrap(),
            };
            let (a, from, counter) = (bytes(), bytes(), bytes());
            let mask = PfAddr {
                addr8: (u128::MAX.checked_shl(128 - len).unwrap_or(0)).to_be_bytes(),
            };
            let opts = [
                PF_POOL_BITMASK,
                PF_POOL_RANDOM,
                PF_POOL_SRCHASH,
                PF_POOL_ROUNDROBIN,
                PF_POOL_LEASTSTATES,
            ][i / 2 % 5];
            let net = (PfAddrHandle::None, (a, mask));
            let r = pool_rule(PfPoolSel::Route, net, opts, [0, 0], |_| {});
            let mut w = pf_lock();
            r.route.run.get(&*w).counter.set(counter);
            let mut turn = PfPoolTurn::default();
            let all = match opts {
                // The source's one.
                PF_POOL_BITMASK | PF_POOL_SRCHASH => 1,
                _ => 1u128
                    .checked_shl(if af == AF_INET { 32 } else { 128 } - len)
                    .unwrap_or(u128::MAX),
            };
            let mut seen = Vec::new();
            for n in 0..6 {
                let turn = (i % 3 > 0).then_some(&mut turn);
                let mut sns = PfSns::default();
                let sel = PfPoolSel::Route;
                let search = turn.is_some();
                let got = pf_map_addr(&mut w, af, &r, &from, turn, &mut sns, sel);
                if search && n >= all {
                    assert_eq!(got, Err(PfNoAddr), "{opts} {n} /{len}");
                    break;
                }
                let got = got.unwrap();
                assert!(!search || !seen.contains(&got), "{opts} {n} /{len}");
                seen.push(got);
                assert!(
                    pf_match_addr(false, &a, &mask, &got, af),
                    "{opts} {n} /{len}"
                );
            }
        }
    }

    /// A table's pool gives its entries and no other address: in order, by the hash of the
    /// source, or at random.
    #[test]
    fn a_table_gives_its_entries() {
        let _t = setup();
        let kt = hosts("t", &[1, 2, 8]);
        let nat = |opts| pool_rule(PfPoolSel::Nat, tbl(&kt), opts, [0, 0], |_| {});
        assert_eq!(picks(&nat(PF_POOL_ROUNDROBIN), 7), [1, 2, 8, 1, 2, 8, 1]);
        let mut got = picks(&nat(PF_POOL_RANDOM), 200);
        got.sort_unstable();
        got.dedup();
        assert_eq!(got, [1, 2, 8]);

        let r = nat(PF_POOL_SRCHASH);
        for n in 0..50 {
            let from = pf4([172, 16, 0, n]);
            let (h, _) = pf_hash(&from, &r.wire.nat.key, AF_INET);
            let got = map(&mut pf_lock(), &r, PfPoolSel::Nat, from).unwrap();
            assert_eq!(got.addr8[3], [1, 2, 8][(h % 3) as usize]);
        }
        // The types that need one address take none of a table, and of an interface its first.
        assert_eq!(
            map(
                &mut pf_lock(),
                &nat(PF_POOL_BITMASK),
                PfPoolSel::Nat,
                pf4([1; 4])
            ),
            None
        );
        let d = PFI_ADDR_PL.get_homed(PR_WAITOK, || {
            PfiDynaddr::new(kt.clone(), testpf::kif("em0"), 32, AF_INET, 0)
        });
        let d = d.unwrap();
        let dynif = |opts| {
            let h = (PfAddrHandle::Dyn(d.clone()), Default::default());
            pool_rule(PfPoolSel::Nat, h, opts, [0, 0], |_| {})
        };
        let from = pf4([192, 168, 1, 5]);
        assert_eq!(
            map(&mut pf_lock(), &dynif(PF_POOL_NONE), PfPoolSel::Nat, from),
            None
        );
        {
            let w = pf_lock();
            let run = d.run.get(&*w);
            run.pfid_acnt4.set(1);
            run.pfid_addr4.set(pf4([10, 9, 0, 0]));
            run.pfid_mask4.set(pf4([255, 255, 0, 0]));
        }
        assert_eq!(picks(&dynif(PF_POOL_NONE), 1), [0]);
        assert_eq!(picks(&dynif(PF_POOL_BITMASK), 1), [5]);
        assert_eq!(picks(&dynif(PF_POOL_ROUNDROBIN), 4), [1, 2, 8, 1]);
        drop(d);

        // The place of a table's pool may have left it: the turn goes on from the entry after
        // the one it was in. With no entry there is nothing to give.
        let r = nat(PF_POOL_ROUNDROBIN);
        r.nat.run.get(&*pf_lock()).counter.set(pf4([77; 4]));
        assert_eq!(picks(&r, 3), [2, 8, 1]);
        let t = table("t", "", 0);
        locked(|w| {
            let mut v = [1, 2, 8].map(|n| addr4([10, 0, 0, n], 32, false));
            assert_eq!(pfr_del_addrs(w, &mut { t }, &mut v[..], 3, 0), Ok(3));
        });
        for opts in [
            PF_POOL_RANDOM,
            PF_POOL_SRCHASH,
            PF_POOL_ROUNDROBIN,
            PF_POOL_LEASTSTATES,
        ] {
            assert_eq!(
                map(&mut pf_lock(), &nat(opts), PfPoolSel::Nat, pf4([1; 4])),
                None
            );
        }
        assert_eq!(del_tables(&[t]), Ok(1));
    }

    /// `round-robin` over weights gives each address as often as its weight says, whatever they
    /// are (`docs/OPENBSD_BUGS.md` 771), and `least-states` goes to the one with the fewest states
    /// for its weight and counts them.
    #[test]
    fn weights_share_out_the_picks() {
        let _t = setup();
        let t = table("w", "", 0);
        for (weights, want) in [
            (&[1, 2, 3][..], [10, 20, 30]),
            (&[1, 3], [15, 45, 0]),
            // The C's shares are 30 and 30, 31 and 29, and 30, 0 and 30.
            (&[2, 4], [20, 40, 0]),
            (&[2, 1], [40, 20, 0]),
            (&[1, 1, 2], [15, 15, 30]),
            (&[2, 3, 7], [10, 15, 35]),
            // pf.conf(5)'s own example, five times and the first five of the sixth; the C's is
            // 12, 0 and 48.
            (&[2, 1, 8], [10, 5, 45]),
        ] {
            let kt = made_table("w", 0);
            let v: Vec<_> = (1..)
                .zip(weights)
                .map(|(n, &weight)| cost4([10, 0, 0, n], "vio0", weight))
                .collect();
            add_addrs(&t, &v).unwrap();
            let r = pool_rule(PfPoolSel::Nat, tbl(&kt), PF_POOL_ROUNDROBIN, [0, 0], |_| {});
            let got = picks(&r, 60);
            let share = [1, 2, 3].map(|n| got.iter().filter(|&&g| g == n).count());
            assert_eq!(share, want, "{weights:?}");
            assert_eq!(del_tables(&[t]), Ok(1));
        }

        // An address with no weight has 1, also when it is in the table before the first with
        // one. The C forgets it, and the turn's weight is never under 2.
        let kt = made_table("w", 0);
        add_addrs(&t, &[addr4([10, 0, 0, 1], 32, false)]).unwrap();
        add_addrs(&t, &[cost4([10, 0, 0, 2], "vio0", 2)]).unwrap();
        let r = pool_rule(PfPoolSel::Nat, tbl(&kt), PF_POOL_ROUNDROBIN, [0, 0], |_| {});
        let ones = picks(&r, 60).iter().filter(|&&g| g == 1).count();
        assert_eq!(ones, 20);
        // Were they wrong all the same, the search for the turn's weight ends.
        assert_eq!(del_tables(&[t]), Ok(1));
        let kt = made_table("w", 0);
        add_addrs(&t, &[addr4([10, 0, 0, 1], 32, false)]).unwrap();
        let r = pool_rule(PfPoolSel::Nat, tbl(&kt), PF_POOL_ROUNDROBIN, [0, 0], |_| {});
        kt.pfrkt_refcntcost.store(1, Ordering::Relaxed);
        kt.pfrkt_gcdweight.set(4);
        kt.pfrkt_maxweight.set(4);
        assert_eq!(picks(&r, 3), [1; 3]);
        assert_eq!(del_tables(&[t]), Ok(1));

        let kt = made_table("w", 0);
        let v = [
            cost4([10, 0, 0, 1], "vio0", 2),
            cost4([10, 0, 0, 2], "vio1", 4),
        ];
        add_addrs(&t, &v).unwrap();
        let nat = |opts| pool_rule(PfPoolSel::Nat, tbl(&kt), opts, [0, 0], |_| {});
        let share =
            |got: &[u8]| [1, 2].map(|n| got.iter().map(|&g| usize::from(g == n)).sum::<usize>());
        let r = nat(PF_POOL_LEASTSTATES);
        let got = picks(&r, 60);
        assert_eq!(share(&got), [20, 40]);
        locked(|w| {
            let run = r.nat.run.get(&**w);
            // The pool is on the interface of the pick, not of the last entry looked at.
            let kif = r.nat.chosen_kif(w).unwrap();
            assert_eq!(kif.pfik_name[3], b'0' + got[59] - 1);
            assert!(run.states.get() > 0);
            for (n, states) in [(1, 20), (2, 40)] {
                let a = pf4([10, 0, 0, n]);
                assert_eq!(pfr_states_increase(w, &kt, &a, AF_INET), Some(states + 1));
            }
        });
        assert_eq!(del_tables(&[t]), Ok(1));
    }

    /// `docs/OPENBSD_BUGS.md` 959: a rule in an anchor shares out the addresses of the main
    /// ruleset's table by their weights, 1 and 3; the C gives each 20.
    #[test]
    fn an_anchor_shares_by_the_weights_of_its_root() {
        let _t = setup();
        let t = table("w", "", 0);
        // Kept when the anchor lets go of it, as pfctl's `persist` asks.
        let kt = made_table("w", PFR_TFLAG_PERSIST);
        let v = [
            cost4([10, 0, 0, 1], "vio0", 1),
            cost4([10, 0, 0, 2], "vio0", 3),
        ];
        add_addrs(&t, &v).unwrap();
        // The table of a rule in an anchor that defines none.
        let own = locked(|w| {
            let rs = pf_find_or_create_ruleset(w, b"a").unwrap();
            pfr_attach_table(w, &rs, b"w", PR_WAITOK).unwrap()
        });
        assert_eq!(own.pfrkt_flags.get() & PFR_TFLAG_ACTIVE, 0);
        assert!(PoolArc::ptr_eq(own.pfrkt_root.get().unwrap(), &kt));
        for opts in [PF_POOL_ROUNDROBIN, PF_POOL_LEASTSTATES] {
            let r = pool_rule(PfPoolSel::Nat, tbl(&own), opts, [0, 0], |_| {});
            let got = picks(&r, 40);
            let share = [1, 2].map(|n| got.iter().filter(|&&g| g == n).count());
            assert_eq!(share, [10, 30], "{opts}");
        }
        locked(|w| pfr_detach_table(w, &own));
        assert_eq!(del_tables(&[t]), Ok(1));
    }

    /// `docs/OPENBSD_BUGS.md` 774: the first entry has no address left to give, and the weights of
    /// the others share the picks; the C, whose turn's weight goes down at that entry alone, goes
    /// round for ever.
    #[test]
    fn weights_with_nothing_at_the_first_entry() {
        let _t = setup();
        let t = table("w", "", 0);
        let kt = made_table("w", 0);
        let mut net = cost4([10, 0, 0, 0], "vio0", 5);
        net.pfra_net = 24;
        let v = [
            net,
            addr4([10, 0, 0, 0], 25, true),
            addr4([10, 0, 0, 128], 25, true),
            addr4([10, 0, 1, 1], 32, false),
            addr4([10, 0, 1, 2], 32, false),
        ];
        assert_eq!(add_addrs(&t, &v).unwrap().0, 5);
        let r = pool_rule(PfPoolSel::Nat, tbl(&kt), PF_POOL_ROUNDROBIN, [0, 0], |_| {});
        assert_eq!(picks(&r, 6), [1, 2, 1, 2, 1, 2]);
        // The rest of this turn, and then five of the new one's to each of theirs.
        add_addrs(&t, &[cost4([10, 0, 1, 3], "vio0", 5)]).unwrap();
        assert_eq!(picks(&r, 8), [3, 3, 3, 3, 3, 1, 2, 3]);
        assert_eq!(del_tables(&[t]), Ok(1));
    }

    /// `docs/OPENBSD_BUGS.md` 774: a network under the turn's weight is passed over at once, where
    /// the C goes through its addresses, 65,536 here; at its own turn it gives them all. The place
    /// and the turn that another table left are no reason to look for longer.
    #[test]
    fn a_lighter_network_is_passed_over_whole() {
        let _t = setup();
        let t = table("w", "", 0);
        let kt = made_table("w", 0);
        let v = [
            cost4([10, 0, 0, 1], "vio0", 3),
            addr4([10, 1, 0, 0], 16, false),
        ];
        add_addrs(&t, &v).unwrap();
        let r = pool_rule(PfPoolSel::Nat, tbl(&kt), PF_POOL_ROUNDROBIN, [0, 0], |_| {});
        let nets = |n| {
            let mut w = pf_lock();
            let mut one = || map(&mut w, &r, PfPoolSel::Nat, pf4([1; 4])).unwrap();
            (0..n).map(|_| one().addr8[1]).collect::<Vec<_>>()
        };
        let looked = kt.pfrkt_match.get();
        assert_eq!(nets(5), [0, 0, 0, 1, 1]);
        assert!(kt.pfrkt_match.get() - looked <= 7);
        // The last address of the network, and the next turn.
        locked(|w| {
            let run = r.nat.run.get(&**w);
            run.counter.set(pf4([10, 1, 255, 255]));
        });
        assert_eq!(nets(5), [1, 0, 0, 0, 1]);
        for (tblidx, curweight) in [(9, 3), (-1, 0), (0, i32::MAX), (1, i32::MIN), (1, 60_000)] {
            locked(|w| {
                let run = r.nat.run.get(&**w);
                run.tblidx.set(tblidx);
                run.curweight.set(curweight);
                run.counter.set(PfAddr::zeroed());
            });
            let looked = kt.pfrkt_match.get();
            assert_eq!(nets(1), [0], "{tblidx} {curweight}");
            assert!(kt.pfrkt_match.get() - looked <= 3);
        }
        assert_eq!(del_tables(&[t]), Ok(1));
    }

    /// `least-states` without weights takes the entries in turn while they have as many, then
    /// the one that has fewer. An entry that is a network counts no states and gives no address.
    #[test]
    fn the_address_with_the_fewest_states() {
        let _t = setup();
        let kt = hosts("t", &[1, 2, 3]);
        let r = pool_rule(
            PfPoolSel::Nat,
            tbl(&kt),
            PF_POOL_LEASTSTATES,
            [0, 0],
            |_| {},
        );
        let mut got = picks(&r, 6);
        got.sort_unstable();
        assert_eq!(got, [1, 1, 2, 2, 3, 3]);
        locked(|w| {
            for _ in 0..2 {
                pfr_states_decrease(w, &kt, &pf4([10, 0, 0, 2]), AF_INET).unwrap();
            }
        });
        assert_eq!(picks(&r, 2), [2, 2]);
        assert_eq!(del_tables(&[table("t", "", 0)]), Ok(1));

        let kt = made_table("n", 0);
        add_addrs(&table("n", "", 0), &[addr4([10, 0, 0, 0], 24, false)]).unwrap();
        let r = pool_rule(
            PfPoolSel::Nat,
            tbl(&kt),
            PF_POOL_LEASTSTATES,
            [0, 0],
            |_| {},
        );
        // No entry counts the states of an address of a network, and there is no other.
        assert_eq!(map(&mut pf_lock(), &r, PfPoolSel::Nat, pf4([1; 4])), None);
        assert_eq!(del_tables(&[table("n", "", 0)]), Ok(1));
    }

    /// `docs/OPENBSD_BUGS.md` 990: the hosts of a `least-states` table share the connections,
    /// and a network in it is passed over whole. In the C each that comes to the network gets no
    /// address, one after another through all of its addresses.
    #[test]
    fn a_network_gives_no_address_by_its_states() {
        let _t = setup();
        for af in [AF_INET, AF_INET6] {
            let host = |n: u8| match af {
                AF_INET => pf4([10, 0, 0, n]),
                _ => pf6([0xfd00, 0, 0, 0, 0, 0, 0, u16::from(n)]),
            };
            let (one, wide) = if af == AF_INET { (32, 16) } else { (128, 64) };
            let far = match af {
                AF_INET => pf4([10, 1, 0, 0]),
                _ => pf6([0xfd00, 0, 0, 1, 0, 0, 0, 0]),
            };
            // After the hosts in the table, and before them, with them in it.
            for net in [far, host(0)] {
                let kt = made_table("t", 0);
                pfr_insert_kentry(&kt, af, &net, wide, 0).unwrap();
                for n in 1..=3 {
                    pfr_insert_kentry(&kt, af, &host(n), one, 0).unwrap();
                }
                let opts = PF_POOL_LEASTSTATES;
                let r = pool_rule(PfPoolSel::Nat, tbl(&kt), opts, [0; 2], |_| {});
                let mut held = pf_lock();
                let w = &mut held;
                let mut got: Vec<u8> = (0..30)
                    .map(|n| {
                        let (sns, looks) = (&mut PfSns::default(), kt.pfrkt_match.get());
                        let a = pf_map_addr(w, af, &r, &host(9), None, sns, PfPoolSel::Nat);
                        // The place, the address after it, and the four entries.
                        let looks = kt.pfrkt_match.get() - looks;
                        assert!(looks <= 6, "{looks}");
                        let a = a.unwrap_or_else(|_| panic!("{af}, connection {n}: no address"));
                        a.addr8[usize::from(one / 8) - 1]
                    })
                    .collect();
                drop(held);
                got.sort_unstable();
                let share = [1, 2, 3].map(|n| got.iter().filter(|&&g| g == n).count());
                assert_eq!(share, [10; 3], "{af}");
                assert_eq!(del_tables(&[table("t", "", 0)]), Ok(1));
            }
        }
    }

    /// `docs/OPENBSD_BUGS.md` 734: an entry of an interface alone, before any with a weight.
    #[test]
    fn a_pool_with_no_weight_yet_divides_by_none() {
        let _t = setup();
        let kt = made_table("w", 0);
        let t = table("w", "", 0);
        let mut route = cost4([10, 0, 0, 1], "vio0", 0);
        route.pfra_type = PFRKE_ROUTE;
        add_addrs(&t, &[route, cost4([10, 0, 0, 2], "vio1", 4)]).unwrap();
        let r = pool_rule(
            PfPoolSel::Nat,
            tbl(&kt),
            PF_POOL_LEASTSTATES,
            [0, 0],
            |_| {},
        );
        assert_eq!(picks(&r, 1), [1]);
        assert_eq!(del_tables(&[t]), Ok(1));
    }

    /// A `sticky-address` pool gives a source the address its node has, with the node's
    /// interface, while the address is of the pool; then the node ends, its states no longer
    /// count in it, and the source gets another.
    #[test]
    fn a_source_keeps_its_address() {
        let _t = setup();
        let (eg, own) = (TreeKif::new("vio0"), TreeKif::new("em0"));
        let kt = made_table("t", 0);
        let t = table("t", "", 0);
        add_addrs(&t, &[1, 2].map(|n| cost4([10, 0, 0, n], "vio0", 1))).unwrap();
        let opts = PF_POOL_ROUNDROBIN | PF_POOL_STICKYADDR;
        let r = pool_rule(PfPoolSel::Nat, tbl(&kt), opts, [0, 0], |_| {});
        let nodes = PF_STATUS.src_nodes();
        let one = |n: u8| {
            let (mut sns, from) = (PfSns::default(), pf4([192, 168, 1, n]));
            let a = pf_map_addr(
                &mut pf_lock(),
                AF_INET,
                &r,
                &from,
                None,
                &mut sns,
                PfPoolSel::Nat,
            );
            let [none, nat, rdr, route] = sns;
            assert!(none.is_none() && rdr.is_none() && route.is_none());
            (a.unwrap().addr8[3], nat.unwrap())
        };
        let (a, sn) = one(5);
        assert_eq!((a, one(6).0), (1, 2));
        assert_eq!(PF_STATUS.src_nodes(), nodes + 2);
        assert!(PoolArc::ptr_eq(sn.kif.as_ref().unwrap(), &eg));
        assert_eq!(sn.run.get(&*pf_lock()).raddr.get(), pf4([10, 0, 0, 1]));
        r.nat.run.get(&*pf_lock()).kif.set(None);
        for _ in 0..3 {
            let (a, same) = one(5);
            assert!(a == 1 && PoolArc::ptr_eq(&same, &sn));
        }
        let kif = r.nat.chosen_kif(&pf_lock()).unwrap();
        assert!(PoolArc::ptr_eq(&kif, &eg));

        // A state of the node, then the address leaves the table.
        let st = {
            let mut src_nodes = OwnedList::new();
            let item = PF_SN_ITEM_PL.get(PR_WAITOK, || PfSnItem::new(sn.clone()));
            src_nodes.push(item.unwrap());
            sn.run.get(&*pf_lock()).states.set(1);
            let h = PfStateHandles {
                rule: r.clone(),
                anchor: None,
                natrule: None,
                kif: own.clone(),
                match_rules: OwnedList::new(),
            };
            let st = PF_STATE_PL
                .get_homed(PR_WAITOK, || PfState::new(PfStateConf::default(), h, 0, 0))
                .unwrap();
            st.set_src_nodes(src_nodes);
            st
        };
        let key = |n| testpf::key(n, 1, n + 1, 2, n as u16);
        teststate::due(&st, 1000);
        teststate::insert(&st, key(1), key(5)).unwrap();
        locked(|w| {
            let mut v = [addr4([10, 0, 0, 1], 32, false)];
            assert_eq!(pfr_del_addrs(w, &mut { t }, &mut v[..], 1, 0), Ok(1));
        });
        assert_eq!(st.src_nodes().count(), 1);
        let (a, new) = one(5);
        assert_eq!(a, 2);
        assert!(!PoolArc::ptr_eq(&new, &sn) && !sn.entry.is_linked());
        assert_eq!(sn.run.get(&*pf_lock()).states.get(), 0);
        assert_eq!(st.src_nodes().count(), 0);
        assert_eq!(PF_STATUS.src_nodes(), nodes + 2);

        teststate::end_all();
        let (_, six) = one(6);
        let mut w = pf_lock();
        for sn in [&new, &six] {
            pf_remove_src_node(&mut w, sn);
        }
        assert_eq!(PF_STATUS.src_nodes(), nodes);
        drop(w);
        assert_eq!(del_tables(&[t]), Ok(1));
    }

    /// A source over the rule's `max-src-nodes` gets no address, and one that has a node does;
    /// the address it did not get counts no state (`docs/OPENBSD_BUGS.md` 738).
    #[test]
    fn a_rule_full_of_sources_gives_no_more() {
        let _t = setup();
        let opts = PF_POOL_ROUNDROBIN | PF_POOL_STICKYADDR;
        let net = net4([10, 0, 0, 0], 24);
        let r = pool_rule(PfPoolSel::Nat, net, opts, [0, 0], |wire| {
            wire.max_src_nodes = 1;
        });
        let mut w = pf_lock();
        let from = |n| pf4([192, 168, 1, n]);
        let mut sns = PfSns::default();
        let sel = PfPoolSel::Nat;
        let a = pf_map_addr(&mut w, AF_INET, &r, &from(1), None, &mut sns, sel).unwrap();
        assert_eq!(map(&mut w, &r, sel, from(2)), None);
        assert_eq!(map(&mut w, &r, sel, from(1)), Some(a));
        pf_remove_src_node(&mut w, sns[PF_SN_NAT].as_ref().unwrap());
        assert!(map(&mut w, &r, sel, from(2)).is_some());
        let sn = pf_find_src_node(&w, &r, PF_SN_NAT, AF_INET, &from(2)).unwrap();
        pf_remove_src_node(&mut w, &sn);
        drop(w);

        let kt = hosts("t", &[1]);
        let opts = PF_POOL_LEASTSTATES | PF_POOL_STICKYADDR;
        let r = pool_rule(PfPoolSel::Nat, tbl(&kt), opts, [0, 0], |wire| {
            wire.max_src_nodes = 1;
        });
        let mut w = pf_lock();
        assert!(map(&mut w, &r, sel, from(1)).is_some());
        for _ in 0..3 {
            assert_eq!(map(&mut w, &r, sel, from(2)), None);
        }
        let states = pfr_states_increase(&w, &kt, &pf4([10, 0, 0, 1]), AF_INET);
        assert_eq!(states, Some(2), "the first source's and this one");
        let sn = pf_find_src_node(&w, &r, PF_SN_NAT, AF_INET, &from(1)).unwrap();
        pf_remove_src_node(&mut w, &sn);
        drop(w);
        assert_eq!(del_tables(&[table("t", "", 0)]), Ok(1));
    }

    /// The port is one of the rule's, whichever way round the ends are, and never one kept from
    /// dynamic use; without a range it is the packet's, and so is a protocol's without ports.
    #[test]
    fn a_port_is_of_the_range() {
        let _t = setup();
        let nat = |ports| {
            let net = net4([10, 0, 0, 1], 32);
            pool_rule(PfPoolSel::Nat, net, PF_POOL_NONE, ports, |_| {})
        };
        let mut rng = Rng(7);
        for _ in 0..300 {
            let (a, b) = (rng.next() as u16 | 1, rng.next() as u16 | 1);
            let (a, b) = if rng.below(2) == 0 {
                (a, a ^ 6)
            } else {
                (a, b)
            };
            if a == b {
                continue;
            }
            let (naddr, port) = sport(&nat([a, b])).unwrap();
            assert_eq!(naddr, [10, 0, 0, 1]);
            assert!((a.min(b)..=a.max(b)).contains(&port), "{port} of {a}-{b}");
            assert!(!in_baddynamic(port, IPPROTO_UDP as u16));
        }
        // 4500 is IPsec's over UDP: the range around it leaves it out, but alone it is what the
        // rule says.
        assert!(in_baddynamic(4500, IPPROTO_UDP as u16));
        let near = nat([4499, 4501]);
        assert!((0..50).all(|_| sport(&near).unwrap().1 != 4500));
        assert_eq!(sport(&nat([4500, 4500])).unwrap().1, 4500);
        assert_eq!(sport(&nat([0, 0])).unwrap().1, 1234);

        let of = |proto: i32, ndport: u16, af| {
            let mut pd = udp();
            (pd.proto, pd.ndport, pd.naf) = (proto as u8, htons(ndport), af);
            let mut sns = PfSns::default();
            let r = nat([2048, 2050]);
            let (_, port, _) = pf_get_sport(
                &mut pf_lock(),
                &pd,
                &r,
                0,
                &mut sns,
                &mut PfCounted::default(),
            )
            .unwrap();
            ntohs(port)
        };
        // An echo's id is any but 0; another ICMP packet keeps its type.
        let ids: Vec<u16> = (0..50).map(|_| of(IPPROTO_ICMP, 8, AF_INET)).collect();
        assert!(ids.iter().all(|&p| p != 0) && ids.iter().any(|&p| p > 2050));
        assert_eq!(of(IPPROTO_ICMP, 3, AF_INET), 0);
        assert_ne!(of(IPPROTO_ICMPV6, 128, AF_INET6), 0);
        assert_eq!(of(IPPROTO_ICMPV6, 1, AF_INET6), 0);
        assert_eq!(of(47, 0, AF_INET), 1234);
    }

    /// A port a state has is not given: the next one is, up or down from the one drawn, and with
    /// none left another address of the pool, if its type has more than one.
    #[test]
    fn a_port_in_use_is_passed_over() {
        let _t = setup();
        let kif = TreeKif::new("em0");
        let nat = |net, opts| pool_rule(PfPoolSel::Nat, net, opts, [4000, 4003], |_| {});
        for port in [4000, 4002, 4003] {
            take(&kif, 1, port);
        }
        let one = || net4([10, 0, 0, 1], 32);
        let r = nat(one(), PF_POOL_NONE);
        assert!((0..20).all(|_| sport(&r) == Ok(([10, 0, 0, 1], 4001))));
        take(&kif, 1, 4001);
        for opts in [PF_POOL_NONE, PF_POOL_BITMASK, PF_POOL_SRCHASH] {
            assert_eq!(sport(&nat(one(), opts)), Err(PfNoAddr));
        }
        // The ports are the pair's, address and destination: another address has them all.
        let two = || net4([10, 0, 0, 0], 30);
        let r = nat(two(), PF_POOL_ROUNDROBIN);
        let got: Vec<u8> = (0..4).map(|_| sport(&r).unwrap().0[3]).collect();
        assert_eq!(got, [0, 2, 3, 0]);
        let r = nat(two(), PF_POOL_RANDOM);
        assert!((0..50).all(|_| sport(&r).unwrap().0[3] != 1));
        // One port, and the packet's own.
        let r = pool_rule(PfPoolSel::Nat, one(), PF_POOL_NONE, [4001; 2], |_| {});
        assert_eq!(sport(&r), Err(PfNoAddr));
        take(&kif, 1, 1234);
        let r = pool_rule(PfPoolSel::Nat, one(), PF_POOL_NONE, [0; 2], |_| {});
        assert_eq!(sport(&r), Err(PfNoAddr));
        teststate::end_all();
    }

    /// `docs/OPENBSD_BUGS.md` 731: with every port of every address in use the search ends,
    /// where the C's goes on for ever; and with one free it is found, by a `random` table too.
    #[test]
    fn a_search_with_no_port_left_ends() {
        let _t = setup();
        let kif = TreeKif::new("em0");
        let kt = hosts("t", &[4, 5, 6, 7]);
        for n in 4..=7 {
            for port in 4000..=4002 {
                if (n, port) != (6, 4001) {
                    take(&kif, n, port);
                }
            }
        }
        let net = || net4([10, 0, 0, 4], 30);
        let host = || net4([10, 0, 0, 4], 32);
        let nat = |of, opts| pool_rule(PfPoolSel::Nat, of, opts, [4000, 4002], |_| {});
        let types = [PF_POOL_RANDOM, PF_POOL_ROUNDROBIN, PF_POOL_LEASTSTATES];
        for opts in types {
            for _ in 0..20 {
                assert_eq!(sport(&nat(tbl(&kt), opts)), Ok(([10, 0, 0, 6], 4001)));
                assert_eq!(sport(&nat(net(), opts)), Ok(([10, 0, 0, 6], 4001)));
            }
        }
        take(&kif, 6, 4001);
        for opts in types {
            assert_eq!(sport(&nat(tbl(&kt), opts)), Err(PfNoAddr));
        }
        for opts in types {
            assert_eq!(sport(&nat(net(), opts)), Err(PfNoAddr));
            assert_eq!(sport(&nat(host(), opts)), Err(PfNoAddr));
        }
        // `docs/OPENBSD_BUGS.md` 738: no address given up counts a state.
        let left = locked(|w| {
            [4, 5, 6, 7].map(|n| pfr_states_increase(w, &kt, &pf4([10, 0, 0, n]), AF_INET))
        });
        assert_eq!(left, [1; 4].map(Some));
        teststate::end_all();
        assert_eq!(del_tables(&[table("t", "", 0)]), Ok(1));
    }

    /// `docs/OPENBSD_BUGS.md` 731: a range kept whole from dynamic use has no port on any
    /// address, and the search ends at the first: the pool's place is one further.
    #[test]
    fn a_range_with_no_port_for_anyone_ends_the_search() {
        let _t = setup();
        // `ip_init` empties this map and fills it again, under the lock this test holds. The
        // ports, of its defaults, share a word, which is put back at the end.
        let word = &BADDYNAMICPORTS.tcp[6000 / DP_MAPBITS];
        let before = word.load(Ordering::Relaxed);
        (6000..=6010).for_each(|p| dp_set(&BADDYNAMICPORTS.tcp, p));
        let kt = hosts("t", &[4, 5, 6, 7]);
        let mut pd = udp();
        pd.proto = IPPROTO_TCP as u8;
        assert!((6000..=6010).all(|p| in_baddynamic(p, IPPROTO_TCP as u16)));
        for (ports, want) in [
            ([6000, 6010], Err(PfNoAddr)),
            ([6010, 6000], Err(PfNoAddr)),
            ([6000, 6011], Ok(6011)),
        ] {
            for (of, place) in [(net4([10, 0, 0, 0], 8), 1), (tbl(&kt), 5)] {
                let r = pool_rule(PfPoolSel::Nat, of, PF_POOL_ROUNDROBIN, ports, |_| {});
                let mut w = pf_lock();
                let got = pf_get_sport(
                    &mut w,
                    &pd,
                    &r,
                    0,
                    &mut PfSns::default(),
                    &mut PfCounted::default(),
                );
                assert_eq!(got.map(|(_, p, _)| ntohs(p)), want);
                assert_eq!(r.nat.run.get(&*w).counter.get().addr8[3], place);
            }
        }
        // One port alone is what the rule says, kept or not, and so searched for.
        let r = pool_rule(
            PfPoolSel::Nat,
            tbl(&kt),
            PF_POOL_ROUNDROBIN,
            [6000; 2],
            |_| {},
        );
        let got = pf_get_sport(
            &mut pf_lock(),
            &pd,
            &r,
            0,
            &mut PfSns::default(),
            &mut PfCounted::default(),
        );
        assert_eq!(got.map(|(_, p, _)| ntohs(p)), Ok(6000));
        assert_eq!(del_tables(&[table("t", "", 0)]), Ok(1));
        word.store(before, Ordering::Relaxed);
    }

    /// The node of the source of [`udp`] for `r`'s `nat` pool: the last byte of its address.
    fn remembered(r: &PfRuleRef) -> Option<u8> {
        let w = pf_lock();
        let sn = pf_find_src_node(&w, r, PF_SN_NAT, AF_INET, &udp().nsaddr)?;
        Some(sn.run.get(&*w).raddr.get().addr8[3])
    }

    /// That node ends.
    fn forget(r: &PfRuleRef) {
        let mut w = pf_lock();
        let sn = pf_find_src_node(&w, r, PF_SN_NAT, AF_INET, &udp().nsaddr).unwrap();
        pf_remove_src_node(&mut w, &sn);
    }

    /// `docs/OPENBSD_BUGS.md` 731: a search that begins at the address a source remembers goes
    /// to the others of a `round-robin` network, and ends when it comes back to it. The node
    /// then remembers the address given.
    #[test]
    fn a_remembered_address_with_no_port_left() {
        let _t = setup();
        let kif = TreeKif::new("em0");
        let opts = PF_POOL_ROUNDROBIN | PF_POOL_STICKYADDR;
        let nat = |len| {
            let net = net4([10, 0, 0, 4], len);
            pool_rule(PfPoolSel::Nat, net, opts, [4000, 4002], |_| {})
        };
        let (r, one) = (nat(30), nat(32));
        for _ in 0..3 {
            assert_eq!(sport(&r).unwrap().0, [10, 0, 0, 4]);
        }
        for n in 4..=7 {
            for port in 4000..=4002 {
                take(&kif, n, port);
            }
            let got = sport(&r).map(|(a, _)| a[3]);
            assert_eq!(got, if n < 7 { Ok(n + 1) } else { Err(PfNoAddr) });
            assert_eq!(remembered(&r), Some(n + u8::from(n < 7)));
        }
        // A pool of one address, remembered or not.
        assert_eq!(remembered(&one), None);
        for _ in 0..2 {
            assert_eq!(sport(&one), Err(PfNoAddr));
            assert_eq!(remembered(&one), Some(4));
        }
        forget(&r);
        forget(&one);
        teststate::end_all();
    }

    /// `docs/OPENBSD_BUGS.md` 773 and 771: wherever the search begins, at the address the source's
    /// node remembers or at the pool's next, it goes to every address once, by any type and with
    /// any weights, and the node then remembers the one it ended at. The C's ends at its second
    /// address, with no port of it tried, or when a heavier one comes again.
    #[test]
    fn a_search_goes_to_every_address() {
        let _t = setup();
        let kif = TreeKif::new("em0");
        let all = [4, 5, 6, 7];
        let kt = hosts("t", &all);
        let heavy = made_table("w", 0);
        let v: Vec<_> = all
            .iter()
            .zip([1, 60_000, 2, 3])
            .map(|(&n, weight)| cost4([10, 0, 0, n], "vio0", weight))
            .collect();
        add_addrs(&table("w", "", 0), &v).unwrap();
        let types = [PF_POOL_RANDOM, PF_POOL_ROUNDROBIN, PF_POOL_LEASTSTATES];
        for (opts, sticky) in types.into_iter().flat_map(|t| [(t, false), (t, true)]) {
            for of in 0..3 {
                for free in all {
                    let what = std::format!("{opts} {sticky} over {of}, {free} free");
                    let of = match of {
                        0 => tbl(&kt),
                        1 => tbl(&heavy),
                        _ => net4([10, 0, 0, 4], 30),
                    };
                    let more = if sticky { PF_POOL_STICKYADDR } else { 0 };
                    let r = pool_rule(PfPoolSel::Nat, of, opts | more, [4000; 2], |_| {});
                    let first = sport(&r).unwrap().0[3];
                    for n in all.into_iter().filter(|&n| n != free) {
                        take(&kif, n, 4000);
                    }
                    assert_eq!(remembered(&r), sticky.then_some(first), "{what}");
                    for _ in 0..2 {
                        assert_eq!(sport(&r), Ok(([10, 0, 0, free], 4000)), "{what}");
                        assert_eq!(remembered(&r), sticky.then_some(free), "{what}");
                    }
                    take(&kif, free, 4000);
                    assert_eq!(sport(&r), Err(PfNoAddr), "{what}");
                    if sticky {
                        forget(&r);
                    }
                    teststate::end_all();
                }
            }
        }
        let names = ["t", "w"].map(|n| table(n, "", 0));
        assert_eq!(del_tables(&names), Ok(2));
    }

    /// The search of a `least-states` pool looks at each entry of its table once, a network whole,
    /// inside which other entries may be; and one address after another goes to the next entry
    /// after the last address there is (`docs/OPENBSD_BUGS.md` 969).
    #[test]
    fn a_search_passes_over_a_network() {
        let _t = setup();
        let kif = TreeKif::new("em0");
        let v4 = |n: u8| pf4([10, 0, 0, n]);
        let v6 = |n: u8| pf6([0xfd00, 0, 0, 0, 0, 0, 0, u16::from(n)]);
        let last = PfAddr { addr8: [0xff; 16] };
        for af in [AF_INET, AF_INET6] {
            let (host, len, dst): (&dyn Fn(u8) -> PfAddr, u8, _) = if af == AF_INET {
                (&v4, 32, pf4([8, 8, 8, 8]))
            } else {
                (&v6, 128, pf6([0x2001, 0xdb8, 0, 0, 0, 0, 0, 8]))
            };
            // One further network, or the one that the hosts are in, before them in the table.
            let far = if af == AF_INET {
                (pf4([10, 1, 0, 0]), 16)
            } else {
                (pf6([0xfd00, 0, 0, 1, 0, 0, 0, 0]), 64)
            };
            let near = (host(0), if af == AF_INET { 16 } else { 64 });
            for (net, before) in [(far, 0), (near, 1)] {
                let kt = made_table("t", 0);
                pfr_insert_kentry(&kt, af, &net.0, net.1, 0).unwrap();
                for n in 1..=3 {
                    pfr_insert_kentry(&kt, af, &host(n), len, 0).unwrap();
                }
                let r = pool_rule(
                    PfPoolSel::Nat,
                    tbl(&kt),
                    PF_POOL_LEASTSTATES,
                    [4000; 2],
                    |_| {},
                );
                let mut pd = udp();
                (pd.af, pd.naf, pd.ndaddr) = (af, af, dst);
                let search = |first: u8| {
                    let (w, sns) = (&mut pf_lock(), &mut PfSns::default());
                    let run = r.nat.run.get(&**w);
                    run.counter.set(host(first));
                    run.tblidx.set(i32::from(first) - 1 + before);
                    let (counted, looks) = (&mut PfCounted::default(), kt.pfrkt_match.get());
                    let got = pf_get_sport(w, &pd, &r, 0, sns, counted);
                    counted.give_back_all(w);
                    // Four picks at most: two looks, and then three times its first address, the
                    // one after it and the four entries.
                    let looks = kt.pfrkt_match.get() - looks;
                    assert!(looks <= 2 + 3 * 6, "{looks}");
                    got.map(|(a, _, _)| a.addr8[usize::from(len / 8) - 1])
                };
                for (n, then) in [(1, Ok(2)), (2, Ok(3)), (3, Err(PfNoAddr))] {
                    taken(&kif, af, (host(n), 4000), (dst, 53), host(100 + n));
                    for first in 1..=n {
                        assert_eq!(search(first), then, "{af} /{} {n} {first}", net.1);
                    }
                }
                teststate::end_all();
                assert_eq!(del_tables(&[table("t", "", 0)]), Ok(1));
            }

            // The last address of all.
            let kt = made_table("t", 0);
            for a in [host(1), last] {
                pfr_insert_kentry(&kt, af, &a, len, 0).unwrap();
            }
            for opts in [PF_POOL_ROUNDROBIN, PF_POOL_LEASTSTATES] {
                let r = pool_rule(PfPoolSel::Nat, tbl(&kt), opts, [0; 2], |_| {});
                let w = &mut pf_lock();
                let got: Vec<u8> = (0..4)
                    .map(|_| {
                        let sns = &mut PfSns::default();
                        let a = pf_map_addr(w, af, &r, &dst, None, sns, PfPoolSel::Nat).unwrap();
                        a.addr8[usize::from(len / 8) - 1]
                    })
                    .collect();
                assert_eq!(got, [1, 255, 1, 255]);
            }
            assert_eq!(del_tables(&[table("t", "", 0)]), Ok(1));
        }
    }

    /// Every entry of a `random` table is tried: as many draws as there are entries, then each
    /// in turn from the last.
    #[test]
    fn a_random_search_ends_in_a_turn_of_the_table() {
        let _t = setup();
        let mut turn = PfPoolTurn::default();
        let (mut last, mut seen) = (0, Vec::new());
        while let Some(i) = turn.entry(last, 5) {
            assert!((0..5).contains(&i));
            last = i;
            seen.push(i);
        }
        assert_eq!(seen.len(), 10);
        let mut turn: Vec<i32> = seen.split_off(5);
        assert_eq!(turn[0], (seen[4] + 1) % 5);
        turn.sort_unstable();
        assert_eq!(turn, [0, 1, 2, 3, 4]);
    }

    /// The redirect's arithmetic; under the rule's first port too, where the C leaves the range.
    #[test]
    fn a_redirect_keeps_the_distance_in_the_range() {
        for (range, dport, first, want) in [
            // No port, one port.
            ([0, 0], 80, 80, 0),
            ([8080, 0], 80, 80, 8080),
            ([8080, 8080], 85, 80, 8080),
            // As far into the range, and round it.
            ([8000, 8009], 80, 80, 8000),
            ([8000, 8009], 87, 80, 8007),
            ([8000, 8009], 95, 80, 8005),
            // A range past the last port, whose end wrapped: 65535 is followed by 1.
            ([65000, 1464], 1535, 1000, 65535),
            ([65000, 1464], 1536, 1000, 1),
            ([65000, 1464], 3000, 1000, 1465),
            // Every port: `div` wraps to 0, which is 1.
            ([0, 65535], 80, 0, 0),
            ([1, 0], 9, 9, 1),
            // `docs/OPENBSD_BUGS.md` 739: under the rule's first port.
            ([8000, 8009], 75, 80, 8005),
            ([8000, 8009], 70, 80, 8000),
            ([8000, 8100], 80, 1024, 8066),
            ([10, 110], 0, 35, 76),
            ([65000, 1464], 999, 1000, 1465),
        ] {
            assert_eq!(
                rdr_port(range, dport, first),
                want,
                "{range:?} {dport} {first}"
            );
        }
    }

    /// `pf_get_transaddr` of `pd` by `r`, after the rule `nr`.
    fn translate(
        r: &PfRuleRef,
        pd: &mut PfPdesc<'_>,
        nr: &mut Option<PfRuleRef>,
    ) -> Result<(), PfNoAddr> {
        let (w, sns, counted) = (
            &mut pf_lock(),
            &mut PfSns::default(),
            &mut PfCounted::default(),
        );
        let done = pf_get_transaddr(w, r, pd, -1, sns, counted, nr);
        counted.give_back_all(w);
        done
    }

    /// A rule translates the source, the destination or both, each with its port, and is then
    /// the packet's; one with no pool leaves everything.
    #[test]
    fn a_rule_translates_what_its_pools_say() {
        let _t = setup();
        let ends = |pd: &PfPdesc<'_>| {
            let last = |a: &PfAddr| a.addr8[3];
            let ports = (ntohs(pd.nsport), ntohs(pd.ndport));
            ((last(&pd.nsaddr), ports.0), (last(&pd.ndaddr), ports.1))
        };
        let (mut pd, mut nr) = (udp(), None);
        let none = pool_rule(PfPoolSel::Nat, net4([10, 0, 0, 1], 32), 0, [0, 0], |wire| {
            wire.nat.addr.type_ = PF_ADDR_NONE;
        });
        translate(&none, &mut pd, &mut nr).unwrap();
        assert_eq!(ends(&pd), ((5, 1234), (8, 53)));
        assert!(nr.is_none());

        let nat = pool_rule(
            PfPoolSel::Nat,
            net4([10, 0, 0, 1], 32),
            0,
            [4000, 4000],
            |_| {},
        );
        translate(&nat, &mut pd, &mut nr).unwrap();
        assert_eq!(ends(&pd), ((1, 4000), (8, 53)));
        assert!(PoolArc::ptr_eq(nr.as_ref().unwrap(), &nat));

        // The rule's port 50 is 5000: 53 is 5003. A `bitmask` keeps the host's part.
        let to = |net, opts, ports| {
            pool_rule(PfPoolSel::Rdr, net, opts, ports, |wire| {
                wire.dst.port[0] = htons(50);
            })
        };
        let rdr = to(net4([10, 0, 0, 2], 32), PF_POOL_NONE, [5000, 5009]);
        translate(&rdr, &mut pd, &mut nr).unwrap();
        assert_eq!(ends(&pd), ((1, 4000), (2, 5003)));
        assert!(PoolArc::ptr_eq(nr.as_ref().unwrap(), &rdr));
        let mut pd = udp();
        let mask = to(net4([10, 0, 0, 0], 24), PF_POOL_BITMASK, [0, 0]);
        translate(&mask, &mut pd, &mut nr).unwrap();
        assert_eq!(pd.ndaddr, pf4([10, 0, 0, 8]));
        assert_eq!(ends(&pd), ((5, 1234), (8, 53)));

        // Both, the redirect by the source's new address.
        let both = pool_rule(
            PfPoolSel::Nat,
            net4([10, 0, 0, 1], 32),
            0,
            [4000, 4000],
            |wire| {
                wire.rdr = to(net4([10, 0, 0, 0], 16), PF_POOL_SRCHASH, [0, 0])
                    .wire
                    .rdr;
            },
        );
        translate(&both, &mut pd, &mut nr).unwrap();
        let (_, h) = pf_hash(&pf4([10, 0, 0, 1]), &both.wire.rdr.key, AF_INET);
        assert_eq!(pd.ndaddr, pf4([10, 0, h.addr8[2], h.addr8[3]]));
        assert_eq!(ends(&pd).0, (1, 4000));

        // No address for the source, none for the destination: refused, and the packet keeps
        // the rule it had.
        let (mut pd, mut nr) = (udp(), Some(nat.clone()));
        for sel in [PfPoolSel::Nat, PfPoolSel::Rdr] {
            let r = pool_rule(sel, net4([10, 0, 0, 1], 32), 0, [0, 0], |wire| {
                (wire.nat.addr.type_, wire.rdr.addr.type_) = match sel {
                    PfPoolSel::Nat => (PF_ADDR_NOROUTE, PF_ADDR_NONE),
                    _ => (PF_ADDR_NONE, PF_ADDR_NOROUTE),
                };
            });
            assert_eq!(translate(&r, &mut pd, &mut nr), Err(PfNoAddr));
            assert!(PoolArc::ptr_eq(nr.as_ref().unwrap(), &nat));
        }
        assert_eq!(ends(&pd), ((5, 1234), (8, 53)));
    }

    /// The state counted for the address an earlier `match` rule gave is given back when
    /// another rule's pool of that kind gives the packet another, whatever other pools either
    /// has (`docs/OPENBSD_BUGS.md` 738), and the last one's by a packet that has no state.
    #[test]
    fn a_later_translation_gives_the_state_back() {
        let _t = setup();
        let kt = hosts("t", &[1, 2]);
        // The kind of pool that counts a state, if one alone does.
        let held = |c: &PfCounted| match &c.0 {
            [None, None, None] => None,
            [Some(_), None, None] => Some(PfPoolSel::Nat),
            [None, Some(_), None] => Some(PfPoolSel::Rdr),
            _ => panic!("more than one"),
        };
        let states = |n: u8| {
            let a = pf4([10, 0, 0, n]);
            locked(|w| {
                let one = pfr_states_increase(w, &kt, &a, AF_INET).unwrap();
                pfr_states_decrease(w, &kt, &a, AF_INET).unwrap();
                one - 1
            })
        };
        for sel in [PfPoolSel::Nat, PfPoolSel::Rdr] {
            let first = pool_rule(sel, tbl(&kt), PF_POOL_LEASTSTATES, [0, 0], |_| {});
            let net = || net4([10, 9, 9, 9], 32);
            let one = pool_rule(sel, net(), 0, [0, 0], |_| {});
            // Both pools: the C forgets the first rule's redirect once it has the new source.
            let both = pool_rule(PfPoolSel::Nat, net(), 0, [0, 0], |wire| {
                wire.rdr = pool_rule(PfPoolSel::Rdr, net(), 0, [0, 0], |_| {}).wire.rdr;
            });
            for second in [one, both] {
                let (mut pd, mut nr) = (udp(), None);
                let (sns, counted) = (&mut PfSns::default(), &mut PfCounted::default());
                let mut then = |r: &PfRuleRef| {
                    pf_get_transaddr(&mut pf_lock(), r, &mut pd, -1, sns, counted, &mut nr)
                        .unwrap();
                    (states(1) + states(2), held(counted))
                };
                assert_eq!(then(&first), (1, Some(sel)));
                assert_eq!(then(&first), (1, Some(sel)));
                assert_eq!(then(&second), (0, None), "{sel:?}");
                assert_eq!(then(&first), (1, Some(sel)));
                counted.give_back_all(&pf_lock());
                assert_eq!((states(1) + states(2), held(counted)), (0, None));
            }
        }
        assert_eq!(del_tables(&[table("t", "", 0)]), Ok(1));
    }

    /// An `af-to` rule to the family `naf`: the source from `from`, the destination by the
    /// `rdr` pool `to` when there is one, else by the prefix length `dst` of the rule's.
    fn af_rule(
        from: (PfAddr, u32),
        to: Option<(PfAddrHandle, (PfAddr, PfAddr))>,
        dst: u32,
    ) -> PfRuleRef {
        let mask = |len: u32| PfAddr {
            addr8: (u128::MAX.checked_shl(128 - len).unwrap_or(0)).to_be_bytes(),
        };
        let nat = (PfAddrHandle::None, (from.0, mask(from.1)));
        let to = to.map(|to| pool_rule(PfPoolSel::Rdr, to, PF_POOL_ROUNDROBIN, [0, 0], |_| {}));
        let mut wire = pool_rule(PfPoolSel::Nat, nat, 0, [4000; 2], |_| {}).wire;
        wire.dst.addr.v.set_mask(&mask(dst));
        let mut kt = PfAddrHandle::None;
        if let Some(to) = &to {
            wire.rdr = to.wire.rdr;
            if let PfAddrHandle::Tbl(t) = &to.rdr.addr {
                kt = PfAddrHandle::Tbl(t.clone());
                wire.rdr.addr.v.tblname_mut()[..7].copy_from_slice(b"servers");
            }
        }
        testpf::rule_of(wire, |h| h.rdr = PfPool::new(kt, None, 0))
    }

    /// An incoming ICMP echo request of `af`, to `dst`.
    fn echo(af: u8, dst: PfAddr) -> PfPdesc<'static> {
        let (proto, naf, type_) = if af == AF_INET {
            (IPPROTO_ICMP, AF_INET6, ICMP_ECHO)
        } else {
            (IPPROTO_ICMPV6, AF_INET, ICMP6_ECHO_REQUEST)
        };
        PfPdesc {
            af,
            naf,
            proto: proto as u8,
            dir: PF_IN,
            didx: 1,
            nsaddr: pf6([0x2001, 0xdb8, 0, 0, 0, 0, 0, 5]),
            ndaddr: dst,
            nsport: htons(77),
            ndport: htons(u16::from(type_)),
            ..PfPdesc::default()
        }
    }

    /// The addresses of RFC 6052's table (section 2.4) out of and into every prefix length it
    /// has, by the rule's destination, by the new source, and by a `rdr` pool.
    #[test]
    fn af_to_maps_the_destination_through_a_prefix() {
        let _t = setup();
        let v4 = pf4([192, 0, 2, 33]);
        for (len, g) in [
            (32, [0x2001, 0xdb8, 0xc000, 0x221, 0, 0, 0, 0]),
            (40, [0x2001, 0xdb8, 0x1c0, 0x2, 0x21, 0, 0, 0]),
            (48, [0x2001, 0xdb8, 0x122, 0xc000, 0x2, 0x2100, 0, 0]),
            (56, [0x2001, 0xdb8, 0x122, 0x3c0, 0, 0x221, 0, 0]),
            (64, [0x2001, 0xdb8, 0x122, 0x344, 0xc0, 0x2, 0x2100, 0]),
            (96, [0x2001, 0xdb8, 0x122, 0x344, 0, 0, 0xc000, 0x221]),
        ] {
            let v6 = pf6(g);
            // IPv6 to IPv4, the address in the packet's destination.
            let r = af_rule((pf4([10, 0, 0, 1]), 32), None, len);
            let (mut pd, mut nr) = (echo(AF_INET6, v6), None);
            translate(&r, &mut pd, &mut nr).unwrap();
            assert_eq!(pd.ndaddr.addr32(0), v4.addr32(0), "/{len}");
            assert_eq!(pd.nsaddr.addr32(0), pf4([10, 0, 0, 1]).addr32(0));
            // The echo is the other ICMP's, and the rule is the packet's (738).
            assert_eq!(pd.ndport, htons(u16::from(ICMP_ECHO)));
            assert_ne!(ntohs(pd.nsport), 0);
            assert!(PoolArc::ptr_eq(nr.as_ref().unwrap(), &r));

            // IPv4 to IPv6, into the prefix of the new source, or of a pool.
            let mut pfx = v6;
            for b in &mut pfx.addr8[len as usize / 8..] {
                *b = 0;
            }
            let other = pf6([0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, 1]);
            let mask = PfAddr {
                addr8: (u128::MAX << (128 - len)).to_be_bytes(),
            };
            let pool = Some((PfAddrHandle::None, (pfx, mask)));
            for r in [af_rule((pfx, len), None, 0), af_rule((other, 128), pool, 0)] {
                let mut pd = echo(AF_INET, v4);
                translate(&r, &mut pd, &mut nr).unwrap();
                assert_eq!(pd.ndaddr, v6, "/{len}");
                assert_eq!(pd.ndport, htons(u16::from(ICMP6_ECHO_REQUEST)));
            }
        }
        // To any destination, the length is 96; and a pool's IPv4 network takes the low bits.
        let v6 = pf6([0x64, 0xff9b, 0, 0, 0, 0, 0xc000, 0x221]);
        let r = af_rule((pf4([10, 0, 0, 1]), 32), None, 0);
        let mut pd = echo(AF_INET6, v6);
        translate(&r, &mut pd, &mut None).unwrap();
        assert_eq!(pd.ndaddr.addr32(0), v4.addr32(0));
        let r = af_rule((pf4([10, 0, 0, 1]), 32), Some(net4([10, 7, 0, 0], 16)), 0);
        let mut pd = echo(AF_INET6, v6);
        translate(&r, &mut pd, &mut None).unwrap();
        assert_eq!(pd.ndaddr.addr32(0), pf4([10, 7, 2, 33]).addr32(0));
        // A reply out carries its type where the request had it.
        let mut pd = echo(AF_INET6, v6);
        (pd.dir, pd.sidx, pd.didx) = (PF_OUT, 1, 0);
        translate(&r, &mut pd, &mut None).unwrap();
        assert_eq!(pd.ndport, htons(u16::from(ICMP6_ECHO_REQUEST)));
    }

    /// `docs/OPENBSD_BUGS.md` 735: a prefix length that has no mapping gives no IPv4
    /// destination, and the prefix itself for an IPv6 one, as the C. 736: the address of a table
    /// is the destination, in both families, whatever the bytes of its name.
    #[test]
    fn af_to_with_no_prefix_length() {
        let _t = setup();
        let v6 = pf6([0x2001, 0xdb8, 0, 0, 0, 0, 0xc000, 0x221]);
        for len in [33, 50, 80, 95] {
            let r = af_rule((pf4([10, 0, 0, 1]), 32), None, len);
            let mut pd = echo(AF_INET6, v6);
            assert_eq!(translate(&r, &mut pd, &mut None), Err(PfNoAddr), "/{len}");
            let pfx = pf6([0x2001, 0xdb8, 1, 2, 3, 0, 0, 0]);
            let r = af_rule((pfx, len), None, 0);
            let mut pd = echo(AF_INET, pf4([192, 0, 2, 33]));
            translate(&r, &mut pd, &mut None).unwrap();
            assert_eq!(pd.ndaddr, pfx, "/{len}");
        }
        let kt = hosts("servers", &[7]);
        let server = pf6([0x2001, 0xdb8, 9, 9, 9, 9, 9, 9]);
        pfr_insert_kentry(&kt, AF_INET6, &server, 128, 0).unwrap();
        for name in [&b"servers"[..], b"__automatic_8a3b1c2d_10", &[0xff; 31]] {
            let named = |r: PfRuleRef| {
                let mut wire = r.wire;
                wire.rdr.addr.v.tblname_mut()[..name.len()].copy_from_slice(name);
                testpf::rule_of(wire, |h| h.rdr = PfPool::new(tbl(&kt).0, None, 0))
            };
            let r = named(af_rule((pf4([10, 0, 0, 1]), 32), Some(tbl(&kt)), 0));
            let mut pd = echo(AF_INET6, v6);
            translate(&r, &mut pd, &mut None).unwrap();
            assert_eq!(pd.ndaddr.addr32(0), pf4([10, 0, 0, 7]).addr32(0));
            let r = named(af_rule((pf6([1; 8]), 128), Some(tbl(&kt)), 0));
            let mut pd = echo(AF_INET, pf4([192, 0, 2, 33]));
            translate(&r, &mut pd, &mut None).unwrap();
            assert_eq!(pd.ndaddr, server);
        }
        assert_eq!(del_tables(&[table("servers", "", 0)]), Ok(1));
    }

    /// The packet [`udp`] as it comes over IPv6, to the address that has 8.8.8.8 in it.
    fn udp6() -> PfPdesc<'static> {
        PfPdesc {
            af: AF_INET6,
            naf: AF_INET,
            dir: PF_IN,
            sidx: 0,
            didx: 1,
            nsaddr: pf6([0x2001, 0xdb8, 0, 0, 0, 0, 0, 5]),
            ndaddr: pf6([0x64, 0xff9b, 0, 0, 0, 0, 0x808, 0x808]),
            ..udp()
        }
    }

    /// The state that the packet `from`, come in and translated by `af-to` into `pd`, makes.
    fn made_by(kif: &TreeKif, pd: &PfPdesc<'_>, from: &PfPdesc<'_>) {
        let head = if from.proto == IPPROTO_UDP as u8 {
            [0, 1, 0, 2, 0, 12, 0, 0]
        } else {
            [ICMP6_ECHO_REQUEST, 0, 0, 0, 0, 77, 0, 1]
        };
        let b = [&head[..], &[0; 4]].concat();
        let b = ip(
            AF_INET6,
            from.proto,
            &from.nsaddr.addr8,
            &from.ndaddr.addr8,
            &b,
        );
        let (v, mut of) = pf_setup_pdesc(AF_INET6, PF_IN, Some(kif), mbuf(&b, true), &mut 0);
        assert_eq!(v, PF_PASS);
        of.naf = AF_INET;
        (of.osport, of.odport) = (from.nsport, from.ndport);
        (of.nsaddr, of.nsport) = (pd.nsaddr, pd.nsport);
        (of.ndaddr, of.ndport) = (pd.ndaddr, pd.ndport);
        let [skw, sks] = pf_state_key_setup(&of, -1).unwrap();
        assert_eq!((skw.af, sks.af), (AF_INET6, AF_INET));
        let st = teststate::state(kif, &testpf::rule(), None, &[], 1000);
        teststate::insert(&st, skw, sks).unwrap();
    }

    /// `docs/OPENBSD_BUGS.md` 737: `af-to` finds a port that no state has to the destination the
    /// packet leaves with, be the state another of `af-to` or a connection that begins here; for
    /// an echo the number is looked for in the other ICMP. Each source has its own destination.
    #[test]
    fn af_to_searches_a_port_by_the_translated_destination() {
        let k = World::new();
        let r = |ports: [u16; 2]| {
            let mut wire = af_rule((pf4([10, 0, 0, 1]), 32), None, 96).wire;
            wire.nat.proxy_port = ports;
            testpf::rule_of(wire, |_| {})
        };
        // 8.8.8.8:53 from 10.0.0.1:4000 is taken, as `nat-to` takes it.
        take(&k.kif, 1, 4000);
        let mut pd = udp6();
        assert_eq!(translate(&r([4000; 2]), &mut pd, &mut None), Err(PfNoAddr));
        // Another client's packet has 4001, and once that has its state too, no other.
        let mut pd = udp6();
        translate(&r([4000, 4001]), &mut pd, &mut None).unwrap();
        assert_eq!(pd.ndaddr.addr32(0), pf4([8, 8, 8, 8]).addr32(0));
        assert_eq!((ntohs(pd.nsport), ntohs(pd.ndport)), (4001, 53));
        made_by(&k.kif, &pd, &udp6());
        let mut pd = udp6();
        pd.nsaddr.addr8[15] = 6;
        let again = translate(&r([4000, 4001]), &mut pd, &mut None);
        assert_eq!(again, Err(PfNoAddr));
        // To another destination they are free.
        pd.ndaddr.addr8[15] = 9;
        translate(&r([4000; 2]), &mut pd, &mut None).unwrap();

        // An echo's identifier: every one but 77 has a state of ICMP to 8.8.8.8.
        let v6 = pf6([0x64, 0xff9b, 0, 0, 0, 0, 0x808, 0x808]);
        let mut pd = echo(AF_INET6, v6);
        let far = af_far(
            &mut pf_lock(),
            &pd,
            &r([0; 2]),
            &pf4([10, 0, 0, 1]),
            &mut PfSns::default(),
            &mut PfCounted::default(),
        );
        let (port, proto) = (htons(u16::from(ICMP_ECHO)), IPPROTO_ICMP as u8);
        let addr = pf4([8, 8, 8, 8]);
        assert_eq!(far, Ok(PfFar { addr, port, proto }));
        translate(&r([0; 2]), &mut pd, &mut None).unwrap();
        let id = pd.nsport;
        made_by(&k.kif, &pd, &echo(AF_INET6, v6));
        let used = Some((ntohs(id), ntohs(id)));
        let far = far.unwrap();
        let naddr = pf4([10, 0, 0, 1]);
        let port = free_port(&echo(AF_INET6, v6), &r([0; 2]), &naddr, &far, 0, used);
        assert_eq!(port, Ok(None));
        teststate::end_all();
    }

    /// The destination of `af-to` is the one of the source that has a port: a pool that goes by
    /// the source ([`PF_POOL_SRCHASH`]) or remembers it gives the second source its own.
    #[test]
    fn a_source_with_no_port_leaves_its_destination() {
        let k = World::new();
        let (from, to) = (hosts("from", &[1, 2]), hosts("servers", &[8, 9]));
        for opts in [PF_POOL_SRCHASH, PF_POOL_ROUNDROBIN | PF_POOL_STICKYADDR] {
            let mut wire = af_rule((pf4([10, 0, 0, 1]), 32), Some(tbl(&to)), 0).wire;
            wire.rdr.opts = opts;
            wire.nat = pool_rule(
                PfPoolSel::Nat,
                tbl(&from),
                PF_POOL_ROUNDROBIN,
                [4000; 2],
                |_| {},
            )
            .wire
            .nat;
            let r = testpf::rule_of(wire, |h| {
                h.nat = PfPool::new(tbl(&from).0, None, 0);
                h.rdr = PfPool::new(tbl(&to).0, None, 0);
            });
            // The first source's port is taken to each of the servers.
            for to in [8, 9] {
                let mut pd = udp6();
                (pd.nsaddr, pd.ndaddr) = (pf4([10, 0, 0, 1]), pf4([10, 0, 0, to]));
                (pd.nsport, pd.naf) = (htons(4000), AF_INET);
                let mut from = udp6();
                from.nsaddr.addr8[15] = to;
                made_by(&k.kif, &pd, &from);
            }
            let (mut pd, mut sns) = (udp6(), PfSns::default());
            let counted = &mut PfCounted::default();
            let done = pf_get_transaddr(
                &mut pf_lock(),
                &r,
                &mut pd,
                -1,
                &mut sns,
                counted,
                &mut None,
            );
            done.unwrap();
            assert_eq!(pd.nsaddr.addr8[..4], [10, 0, 0, 2]);
            let mut held = pf_lock();
            let w = &mut held;
            if let Some(sn) = &sns[PF_SN_RDR] {
                assert_eq!(sn.addr.addr32(0), pd.nsaddr.addr32(0));
                let raddr = sn.run.get(&**w).raddr.get();
                assert_eq!(raddr.addr32(0), pd.ndaddr.addr32(0));
                assert_eq!(r.run.get(&**w).src_nodes.get(), 1, "the first's went");
                pf_remove_src_node(w, sn);
            } else {
                let mut of = PfSns::default();
                let by = pf_map_addr(w, AF_INET, &r, &pd.nsaddr, None, &mut of, PfPoolSel::Rdr);
                assert_eq!(by.unwrap().addr32(0), pd.ndaddr.addr32(0));
            }
            drop(held);
            teststate::end_all();
        }
        let names = ["from", "servers"].map(|n| table(n, "", 0));
        assert_eq!(del_tables(&names), Ok(2));
    }

    /// A rule without a `nat` pool, which decides about a packet of another family by an
    /// earlier rule, gives it no translation and leaves it as it is (`docs/OPENBSD_BUGS.md`
    /// 938).
    #[test]
    fn af_to_needs_a_source() {
        let _t = setup();
        let rdr = pool_rule(PfPoolSel::Rdr, net4([10, 0, 0, 1], 32), 0, [0, 0], |_| {});
        let net = net4([10, 0, 0, 1], 32);
        let none = pool_rule(PfPoolSel::Nat, net, 0, [0, 0], |wire| {
            wire.nat.addr.type_ = PF_ADDR_NONE;
        });
        let v6 = pf6([0x64, 0xff9b, 0, 0, 0, 0, 0x808, 0x808]);
        let of = |pd: &PfPdesc<'_>| (pd.nsaddr, pd.ndaddr, pd.nsport, pd.ndport, pd.naf);
        for r in [rdr, none] {
            let mut pd = echo(AF_INET6, v6);
            let before = of(&pd);
            assert!(translate(&r, &mut pd, &mut None).is_err());
            assert_eq!(of(&pd), before);
        }
    }

    /// A state of a `route-to` rule goes to the pool's next address, of a rule without one to
    /// where the routing table says.
    #[test]
    fn a_state_is_routed_to_the_pool() {
        let _t = setup();
        let route = |net, rt| {
            pool_rule(PfPoolSel::Route, net, PF_POOL_ROUNDROBIN, [0, 0], |wire| {
                wire.rt = rt;
            })
        };
        let from = pf4([192, 168, 1, 5]);
        let mut w = pf_lock();
        let mut one = |r: &PfRuleRef| {
            let (sns, counted) = (&mut PfSns::default(), &mut PfCounted::default());
            pf_set_rt_ifp(&mut w, r, &from, AF_INET, sns, counted)
        };
        let r = route(net4([10, 0, 0, 0], 31), PF_ROUTETO);
        for n in [0, 1, 0] {
            let addr = pf4([10, 0, 0, n]);
            let rt = PF_ROUTETO;
            assert_eq!(one(&r), Ok(Some(PfStateRt { rt, addr })));
        }
        assert_eq!(one(&route(net4([10, 0, 0, 0], 31), 0)), Ok(None));
        let mut none = route(net4([10, 0, 0, 0], 31), PF_ROUTETO).wire;
        none.route.addr.type_ = PF_ADDR_NOROUTE;
        assert_eq!(one(&testpf::rule_of(none, |_| {})), Err(PfNoAddr));
    }

    /// The rules `before` and then `last`, whose pools of `tables` are `least-states` over them,
    /// loaded.
    fn load_over(before: &[Spec], last: Spec, tables: &[(PfPoolSel, &PfrKtableRef)]) {
        let nr = load(b"", before).len() as u32;
        let mut wire = last.wire;
        let mut over = [(); 3].map(|()| PfAddrHandle::None);
        for (sel, kt) in tables {
            let p = match sel {
                PfPoolSel::Nat => &mut wire.nat,
                PfPoolSel::Rdr => &mut wire.rdr,
                PfPoolSel::Route => &mut wire.route,
            };
            p.addr.type_ = PF_ADDR_TABLE;
            p.addr.v.set_mask(&PfAddr::zeroed());
            p.opts = PF_POOL_LEASTSTATES;
            over[*sel as usize] = tbl(kt).0;
        }
        let r = testpf::rule_of(wire, |h| {
            [h.nat, h.rdr, h.route] = over.map(|a| PfPool::new(a, None, 0));
        });
        r.nr.set(nr);
        let w = &mut pf_lock();
        let rs = &pf_main_ruleset().unwrap().ruleset;
        let q = &rs.queues[usize::from(rs.rules.get(&**w).active.ptr.get())];
        pf_rule_link(w, q, &r);
        pf_calc_skip_steps(w, q);
    }

    /// The verdict of the rules on the packet `b` on `kif`, why, and whether it has a state.
    fn judge(kif: &TreeKif, dir: u8, b: &[u8]) -> (u8, u16, bool) {
        let af = if b[0] >> 4 == 4 { AF_INET } else { AF_INET6 };
        let (v, mut pd) = pf_setup_pdesc(af, dir, Some(kif), mbuf(b, true), &mut 0);
        assert_eq!(v, PF_PASS);
        let (n, mut reason) = (NETLOCK.write(), 0);
        let net = NetHeld::of(&n).unwrap();
        let (w, nr) = (&mut pf_lock(), net.reader());
        let (action, out) = pf_test_rule::<testinet::G>(w, &net, &nr, &mut pd, &mut reason);
        (action, reason, out.st.is_some())
    }

    /// A UDP packet with the ports `ports`.
    fn datagram(src: PfAddr, dst: PfAddr, af: u8, ports: [u16; 2]) -> Vec<u8> {
        let [s, d] = ports.map(u16::to_be_bytes);
        let b = [s[0], s[1], d[0], d[1], 0, 12, 0, 0, 1, 2, 3, 4];
        ip(af, IPPROTO_UDP as u8, &src.addr8, &dst.addr8, &b)
    }

    /// `af-to inet from 10.0.0.1` of the UDP packets of IPv6 to an Internet address.
    fn af_to(ports: [u16; 2]) -> Spec {
        pass()
            .state(PF_STATE_NORMAL)
            .nat([10, 0, 0, 1], 0)
            .with(|w| {
                (w.af, w.naf, w.rule_flag) = (AF_INET6, AF_INET, PFRULE_AFTO);
                w.nat.proxy_port = ports;
            })
    }

    /// `docs/OPENBSD_BUGS.md` 737: a connection that came in and was sent on to the address and
    /// port of an `af-to` rule, from the server that rule's packet is for, has the key on its own
    /// side alone, by which no answer from the wire goes. So `af-to` may have it too, as in the C,
    /// where the insertion lets both have it: on two interfaces, with states bound to them
    /// (`set state-policy if-bound`). On one it does not, and another port is given.
    #[test]
    fn af_to_shares_a_port_with_a_connection_come_in() {
        let k = World::new();
        let near = TreeKif::new("em1");
        let server = [8, 8, 8, 8];
        let come_in = datagram(pf4(server), pf4([10, 9, 0, 1]), AF_INET, [123, 80]);
        let v6 = pf6([0x64, 0xff9b, 0, 0, 0, 0, 0x808, 0x808]);
        let client = |n| pf6([0x2001, 0xdb8, 0, 0, 0, 0, 0, n]);
        let out = |n| datagram(client(n), v6, AF_INET6, [1024 + n, 123]);
        for bound in [false, true] {
            let flag = |w: &mut PfRuleWire| {
                if bound {
                    w.rule_flag |= PFRULE_IFBOUND;
                }
            };
            let redirect = |port| {
                let to = pass().state(PF_STATE_NORMAL).rdr([10, 0, 0, 1], port);
                to.with(|w| w.af = AF_INET).with(flag)
            };
            let (yes, no) = (
                (PF_AFRT, PFRES_MATCH, true),
                (PF_DROP, PFRES_TRANSLATE, false),
            );
            let one = if bound { yes } else { no };
            // Twice, for two clients of the server: the second always meets the first.
            for (ports, kif, first, second) in [
                ([4000, 4000], &near, one, no),
                ([4000, 4000], &k.kif, no, no),
                ([4000, 4001], &k.kif, yes, no),
                ([4000, 4002], &k.kif, yes, yes),
                // Each its own port, and the first one's is the connection's.
                ([0, 0], &k.kif, no, yes),
            ] {
                let port = if ports == [0; 2] { 1025 } else { 4000 };
                load(b"", &[redirect(port), af_to(ports).with(flag)]);
                let got = judge(&k.kif, PF_IN, &come_in);
                assert_eq!(got, (PF_PASS, PFRES_MATCH, true));
                assert_eq!(judge(kif, PF_IN, &out(1)), first, "{bound} {ports:?}");
                assert_eq!(judge(kif, PF_IN, &out(2)), second, "{bound} {ports:?}");
                teststate::end_all();
                unload(b"");
            }
        }
    }

    /// The UDP packet from port 1234 of the client 192.168.1.`n` to port 53 of `to`.
    fn asks(n: u8, to: [u8; 4]) -> Vec<u8> {
        datagram(pf4([192, 168, 1, n]), pf4(to), AF_INET, [1234, 53])
    }

    /// `nat-to 10.0.0.1 port` the ports `ports`, of what goes out.
    fn nat_to(s: Spec, ports: [u16; 2]) -> Spec {
        s.nat([10, 0, 0, 1], 0).with(|w| {
            (w.af, w.nat.proxy_port) = (AF_INET, ports);
        })
    }

    /// `docs/OPENBSD_BUGS.md` 958: a rule with both pools finds a port that no state has to the
    /// destination the packet leaves with, where the C looks for one to the packet's own: the
    /// second client's state was then refused (`state-insert`), and the third's packet too, whose
    /// port is taken to its old destination alone.
    #[test]
    fn nat_to_searches_a_port_by_the_redirected_destination() {
        let k = World::new();
        let (yes, no) = (
            (PF_PASS, PFRES_MATCH, true),
            (PF_DROP, PFRES_TRANSLATE, false),
        );
        let both = |ports| {
            let s = nat_to(pass().state(PF_STATE_NORMAL), ports);
            s.rdr([10, 5, 5, 5], 5300)
        };
        for (ports, second) in [([4000, 4000], no), ([4000, 4001], yes)] {
            // Of what comes in the answers go out, and have the key on the stack's side.
            for dir in [PF_OUT, PF_IN] {
                load(b"", &[both(ports)]);
                assert_eq!(judge(&k.kif, dir, &asks(1, [8, 8, 8, 8])), yes);
                let got = judge(&k.kif, dir, &asks(2, [8, 8, 4, 4]));
                assert_eq!(got, second, "{dir} {ports:?}");
                teststate::end_all();
                unload(b"");
            }
        }
        take(&k.kif, 1, 4000);
        load(b"", &[both([4000, 4000])]);
        assert_eq!(judge(&k.kif, PF_OUT, &asks(3, [8, 8, 8, 8])), yes);
        teststate::end_all();
        unload(b"");
    }

    /// The redirect of a rule with both pools is chosen for the source's new address, once for
    /// each that the search for a port tries, whatever ports it tries of it.
    #[test]
    fn a_redirect_is_chosen_once_for_each_source() {
        let k = World::new();
        let from = hosts("from", &[1, 2]);
        let nat = pool_rule(
            PfPoolSel::Nat,
            tbl(&from),
            PF_POOL_ROUNDROBIN,
            [0; 2],
            |_| {},
        );
        let to = net4([10, 5, 5, 0], 24);
        let to = pool_rule(PfPoolSel::Rdr, to, PF_POOL_ROUNDROBIN, [0; 2], |_| {});
        let mut wire = nat.wire;
        (wire.rdr, wire.nat.proxy_port) = (to.wire.rdr, [4000, 4009]);
        let r = testpf::rule_of(wire, |h| h.nat = PfPool::new(tbl(&from).0, None, 0));
        // Every port of the first source is taken to the first server.
        for port in 4000..=4009 {
            let client = pf4([192, 168, 2, (port - 4000) as u8]);
            let (src, dst) = ((pf4([10, 0, 0, 1]), port), (pf4([10, 5, 5, 0]), 53));
            taken(&k.kif, AF_INET, src, dst, client);
        }
        let mut pd = udp();
        translate(&r, &mut pd, &mut None).unwrap();
        assert_eq!(
            (pd.nsaddr, pd.ndaddr),
            (pf4([10, 0, 0, 2]), pf4([10, 5, 5, 1]))
        );
        let next = r.rdr.run.get(&*pf_lock()).counter.get();
        assert_eq!(next, pf4([0, 0, 0, 2]), "two sources, two servers");
        teststate::end_all();

        // The server with the fewest states is that of the second source too, though the first
        // one was to go there: a choice that is left counts no state.
        let to = hosts("to", &[8, 9]);
        let states = |n: u8| {
            let a = pf4([10, 0, 0, n]);
            locked(|w| {
                let one = pfr_states_increase(w, &to, &a, AF_INET).unwrap();
                pfr_states_decrease(w, &to, &a, AF_INET).unwrap();
                one - 1
            })
        };
        locked(|w| pfr_states_increase(w, &to, &pf4([10, 0, 0, 9]), AF_INET)).unwrap();
        let least = pool_rule(
            PfPoolSel::Rdr,
            tbl(&to),
            PF_POOL_LEASTSTATES,
            [0; 2],
            |_| {},
        );
        wire.rdr = least.wire.rdr;
        let r = testpf::rule_of(wire, |h| {
            h.nat = PfPool::new(tbl(&from).0, None, 0);
            h.rdr = PfPool::new(tbl(&to).0, None, 0);
        });
        for port in 4000..=4009 {
            let client = pf4([192, 168, 2, (port - 4000) as u8]);
            let (src, dst) = ((pf4([10, 0, 0, 1]), port), (pf4([10, 0, 0, 8]), 53));
            taken(&k.kif, AF_INET, src, dst, client);
        }
        let mut pd = udp();
        translate(&r, &mut pd, &mut None).unwrap();
        assert_eq!(
            (pd.nsaddr, pd.ndaddr),
            (pf4([10, 0, 0, 2]), pf4([10, 0, 0, 8]))
        );
        assert_eq!((states(8), states(9)), (0, 1));
        teststate::end_all();
        assert_eq!(
            del_tables(&[table("from", "", 0), table("to", "", 0)]),
            Ok(2)
        );
    }

    /// `docs/OPENBSD_BUGS.md` 958: the port that a state of `af-to` has to the same server is
    /// taken for `nat-to` too, which the C learns when the insertion refuses the state. The
    /// answers from the server would be the first state's.
    #[test]
    fn nat_to_sees_the_port_of_af_to() {
        let k = World::new();
        let v6 = pf6([0x64, 0xff9b, 0, 0, 0, 0, 0x808, 0x808]);
        let client = pf6([0x2001, 0xdb8, 0, 0, 0, 0, 0, 5]);
        // Also where the insertion would not see it: a state of the interface beside one of any.
        let (no, yes) = (
            (PF_DROP, PFRES_TRANSLATE, false),
            (PF_PASS, PFRES_MATCH, true),
        );
        for (ports, flag, want) in [
            ([4000, 4000], 0, no),
            ([4000, 4000], PFRULE_IFBOUND, no),
            ([4000, 4001], 0, yes),
            ([4000, 4001], PFRULE_IFBOUND, yes),
        ] {
            let nat = nat_to(pass().state(PF_STATE_NORMAL), ports);
            let nat = nat.with(|w| w.rule_flag |= flag);
            load(b"", &[af_to([4000; 2]), nat]);
            let first = datagram(client, v6, AF_INET6, [1234, 53]);
            assert_eq!(judge(&k.kif, PF_IN, &first), (PF_AFRT, PFRES_MATCH, true));
            let got = judge(&k.kif, PF_OUT, &asks(1, [8, 8, 8, 8]));
            assert_eq!(got, want, "{ports:?}");
            teststate::end_all();
            unload(b"");
        }
    }

    /// `docs/OPENBSD_BUGS.md` 992: a state of the same direction and interface has a port before
    /// its own translation, and `nat-to` passes over it, since the insertion would refuse a second
    /// one; a rule of that port alone has no translation. The C gives the port, and the packet is
    /// then dropped with `state-insert`: so it still is where there is no port to choose.
    #[test]
    fn nat_to_passes_over_a_port_that_the_insertion_refuses() {
        let k = World::new();
        let (yes, no, late) = (
            (PF_PASS, PFRES_MATCH, true),
            (PF_DROP, PFRES_TRANSLATE, false),
            (PF_DROP, PFRES_STATEINS, false),
        );
        let keep = |bound: bool| {
            pass().state(PF_STATE_NORMAL).with(|w| {
                if bound {
                    w.rule_flag |= PFRULE_IFBOUND;
                }
            })
        };
        let one = [4000; 2];
        for (what, by_match, bounds, ports, want) in [
            ("one port", false, [false, false], one, no),
            ("a range", false, [false, false], [4000, 4001], yes),
            ("both of the interface", false, [true, true], one, no),
            ("the first of any interface", false, [false, true], one, yes),
            (
                "the second of any interface",
                false,
                [true, false],
                one,
                yes,
            ),
            ("static-port", false, [false, false], [0; 2], late),
            // The binding is a later rule's, which one port cannot wait for.
            ("match, one port", true, [false, false], one, late),
            ("match, one port, bound", true, [false, true], one, yes),
            ("match, a range", true, [false, false], [4000, 4001], yes),
        ] {
            for dir in [PF_OUT, PF_IN] {
                // By chance the search begins at the port that is refused, or at the other.
                for _ in 0..if ports[0] == ports[1] { 1 } else { 12 } {
                    // From 10.0.0.1 itself, the client's own port where `nat-to` keeps it.
                    let port = if ports == [0; 2] { 1234 } else { 4000 };
                    let (from, to) = (pf4([10, 0, 0, 1]), pf4([8, 8, 8, 8]));
                    let own = datagram(from, to, AF_INET, [port, 53]);
                    let other = keep(bounds[0]).nat([10, 0, 0, 2], 0);
                    load(b"", &[other.with(|w| w.nat.proxy_port = [5000; 2])]);
                    assert_eq!(judge(&k.kif, dir, &own), yes, "{what}");
                    unload(b"");
                    if by_match {
                        load(b"", &[nat_to(matching(), ports), keep(bounds[1])]);
                    } else {
                        load(b"", &[nat_to(keep(bounds[1]), ports)]);
                    }
                    let got = judge(&k.kif, dir, &asks(1, [8, 8, 8, 8]));
                    assert_eq!(got, want, "{what}, {dir}");
                    if what == "one port" {
                        // With no state to insert, nothing is in its way.
                        unload(b"");
                        load(b"", &[nat_to(pass(), ports)]);
                        let got = judge(&k.kif, dir, &asks(1, [8, 8, 8, 8]));
                        assert_eq!(got, (PF_PASS, PFRES_MATCH, false), "{dir}");
                    }
                    teststate::end_all();
                    unload(b"");
                }
            }
        }
    }

    /// The same for `match .. nat-to` over two ports (`docs/OPENBSD_BUGS.md` 992): the rule that
    /// makes the state comes later and says whether it is of the interface alone. A port that is
    /// free for both comes first, then one that is free for either, then the C's: whether it will
    /// do only the insertion can tell.
    #[test]
    fn a_match_rule_gives_a_port_free_for_either_state() {
        let k = World::new();
        let (yes, late) = (
            (PF_PASS, PFRES_MATCH, true),
            (PF_DROP, PFRES_STATEINS, false),
        );
        let keep = |bound: bool| {
            pass().state(PF_STATE_NORMAL).with(|w| {
                if bound {
                    w.rule_flag |= PFRULE_IFBOUND;
                }
            })
        };
        let (em0, any) = (true, false);
        let all = [(4000, em0), (4000, any), (4001, em0), (4001, any)];
        // The states that have the ports, and what a state of the interface and one of any get.
        for (held, bound, floating) in [
            (&[(4000, em0)][..], yes, yes),
            (&[(4000, any)], yes, yes),
            (&[(4001, em0), (4001, any)], yes, yes),
            // One free for either before one refused for both.
            (&[(4000, em0), (4000, any), (4001, em0)], late, yes),
            (&[(4000, em0), (4000, any), (4001, any)], yes, late),
            (&[(4000, em0), (4001, em0)], late, yes),
            (&[(4000, any), (4001, any)], yes, late),
            (&all[..], late, late),
        ] {
            for (dir, last, want) in [
                (PF_OUT, em0, bound),
                (PF_IN, em0, bound),
                (PF_OUT, any, floating),
                (PF_IN, any, floating),
            ] {
                // By chance the search begins at either port.
                for _ in 0..12 {
                    for (i, &(port, bound)) in (5000..).zip(held) {
                        let (from, to) = (pf4([10, 0, 0, 1]), pf4([8, 8, 8, 8]));
                        let own = datagram(from, to, AF_INET, [port, 53]);
                        let other = keep(bound).nat([10, 0, 0, 2], 0);
                        load(b"", &[other.with(|w| w.nat.proxy_port = [i; 2])]);
                        assert_eq!(judge(&k.kif, dir, &own), yes, "{held:?}");
                        unload(b"");
                    }
                    load(b"", &[nat_to(matching(), [4000, 4001]), keep(last)]);
                    let got = judge(&k.kif, dir, &asks(1, [8, 8, 8, 8]));
                    assert_eq!(got, want, "{held:?}, {dir} {last}");
                    teststate::end_all();
                    unload(b"");
                }
            }
        }
    }

    /// What a `match .. nat-to` gives is no reason to drop a packet that needs none of it
    /// (`docs/OPENBSD_BUGS.md` 992): with both ports refused, a later rule that translates the
    /// packet to another address passes it with a state, and one that makes none passes it as it
    /// is or blocks it for its own reason. A port that an answer would find taken is not given,
    /// as in the C, whatever comes later.
    #[test]
    fn a_match_rule_s_port_waits_for_the_last_rule() {
        let k = World::new();
        let to = [8, 8, 8, 8];
        let keep = || pass().state(PF_STATE_NORMAL);
        for dir in [PF_OUT, PF_IN] {
            for (what, last, want) in [
                (
                    "nat-to another",
                    keep().nat([10, 0, 0, 3], 0),
                    (PF_PASS, PFRES_MATCH, true),
                ),
                ("no state", pass(), (PF_PASS, PFRES_MATCH, false)),
                ("block", block(), (PF_DROP, PFRES_MATCH, false)),
                ("a state", keep(), (PF_DROP, PFRES_STATEINS, false)),
            ] {
                for (i, port) in (5000..).zip([4000, 4001]) {
                    let own = datagram(pf4([10, 0, 0, 1]), pf4(to), AF_INET, [port, 53]);
                    let other = keep().nat([10, 0, 0, 2], 0);
                    load(b"", &[other.with(|w| w.nat.proxy_port = [i; 2])]);
                    assert_eq!(judge(&k.kif, dir, &own), (PF_PASS, PFRES_MATCH, true));
                    unload(b"");
                }
                load(b"", &[nat_to(matching(), [4000, 4001]), last]);
                assert_eq!(judge(&k.kif, dir, &asks(1, to)), want, "{what} {dir}");
                teststate::end_all();
                unload(b"");
            }
        }
        // Both have an answer of another state's: no translation, whatever comes later.
        for port in [4000, 4001] {
            take(&k.kif, 1, port);
        }
        load(b"", &[nat_to(matching(), [4000, 4001]), pass()]);
        let got = judge(&k.kif, PF_OUT, &asks(1, to));
        assert_eq!(got, (PF_DROP, PFRES_TRANSLATE, false));
        teststate::end_all();
        unload(b"");
    }

    /// Connections of 10.0.0.`n` itself from its ports 4000 and 4001 to port 53 of `to`, which
    /// leave from 10.0.0.9: a state of each for each of `bounds`, of the interface alone or of
    /// any. The insertion refuses those ports to another state of the kind.
    fn own_connections(k: &World, n: u8, to: [u8; 4], bounds: &[bool]) {
        for (i, &bound) in (0..).zip(bounds) {
            for port in [4000, 4001] {
                let own = datagram(pf4([10, 0, 0, n]), pf4(to), AF_INET, [port, 53]);
                let other = pass().state(PF_STATE_NORMAL).nat([10, 0, 0, 9], 0);
                let other = other.with(|w| {
                    w.nat.proxy_port = [port + 1000 * u16::from(n) + 10 * i; 2];
                    if bound {
                        w.rule_flag |= PFRULE_IFBOUND;
                    }
                });
                load(b"", &[other]);
                let got = judge(&k.kif, PF_OUT, &own);
                assert_eq!(got, (PF_PASS, PFRES_MATCH, true), "{n} {port}");
                unload(b"");
            }
        }
    }

    /// A port kept aside comes back with what its pools had for it (`docs/OPENBSD_BUGS.md` 992).
    /// Of four addresses the second and the last have ports for a state of any interface, the
    /// others for none: the first of the two is given, the pool goes on after it, the source's
    /// nodes remember it and its redirect, and they alone count a state.
    #[test]
    fn a_port_kept_aside_comes_with_what_its_pools_had() {
        let k = World::new();
        let (from, to) = (hosts("from", &[4, 5, 6, 7]), hosts("servers", &[8]));
        for (n, bounds) in [
            (4, &[true, false][..]),
            (5, &[true]),
            (6, &[true, false]),
            (7, &[true]),
        ] {
            own_connections(&k, n, [10, 0, 0, 8], bounds);
        }
        let states = |w: &PfWrite, kt, n| {
            let a = pf4([10, 0, 0, n]);
            let one = pfr_states_increase(w, kt, &a, AF_INET).unwrap();
            pfr_states_decrease(w, kt, &a, AF_INET).unwrap();
            one - 1
        };
        let all = |w: &PfWrite| [4, 5, 6, 7].map(|n| states(w, &from, n));
        for (type_, table) in [
            (PF_POOL_ROUNDROBIN, false),
            (PF_POOL_ROUNDROBIN, true),
            (PF_POOL_RANDOM, false),
            (PF_POOL_RANDOM, true),
            (PF_POOL_LEASTSTATES, true),
        ] {
            for sticky in [false, true] {
                let what = std::format!("{type_} {table} {sticky}");
                let more = if sticky { PF_POOL_STICKYADDR } else { 0 };
                let nat = || {
                    if table {
                        tbl(&from)
                    } else {
                        net4([10, 0, 0, 4], 30)
                    }
                };
                let ports = [4000, 4001];
                let mut wire = pool_rule(PfPoolSel::Nat, nat(), type_ | more, ports, |_| {}).wire;
                let opts = PF_POOL_LEASTSTATES | PF_POOL_STICKYADDR;
                wire.rdr = pool_rule(PfPoolSel::Rdr, tbl(&to), opts, [0, 0], |_| {})
                    .wire
                    .rdr;
                wire.action = PF_MATCH;
                let r = testpf::rule_of(wire, |h| {
                    h.nat = PfPool::new(nat().0, None, 0);
                    h.rdr = PfPool::new(tbl(&to).0, None, 0);
                });
                let given: Vec<u8> = (0..8)
                    .map(|_| {
                        let mut pd = udp();
                        pd.kif = Some(&k.kif);
                        let w = &mut pf_lock();
                        let (sns, counted) = (&mut PfSns::default(), &mut PfCounted::default());
                        let got = pf_get_sport(w, &pd, &r, 0, sns, counted);
                        let (naddr, port, far) = got.unwrap();
                        assert!((4000..=4001).contains(&ntohs(port)), "{what}");
                        assert_eq!(far.addr.addr8[..4], [10, 0, 0, 8], "{what}");
                        let n = naddr.addr8[3];

                        let least = type_ == PF_POOL_LEASTSTATES;
                        let one = [4, 5, 6, 7].map(|a| u64::from(least && a == n));
                        assert_eq!((all(w), states(w, &to, 8)), (one, 1), "{what}");
                        assert_eq!(sns[PF_SN_NAT].is_some(), sticky, "{what}");
                        if let Some(sn) = &sns[PF_SN_NAT] {
                            let raddr = sn.run.get(&**w).raddr.get();
                            assert!(sn.entry.is_linked(), "{what}");
                            assert_eq!(raddr.addr8[3], n, "{what}");
                        }
                        let sn = sns[PF_SN_RDR].take().unwrap();
                        assert!(sn.entry.is_linked(), "{what}");
                        assert_eq!(sn.addr.addr8[3], n, "{what}");
                        assert_eq!(sn.run.get(&**w).raddr.get().addr8[3], 8, "{what}");
                        let nodes = 1 + u32::from(sticky);
                        assert_eq!(r.run.get(&**w).src_nodes.get(), nodes as _, "{what}");

                        pf_remove_src_node(w, &sn);
                        counted.give_back_all(w);
                        assert_eq!((all(w), states(w, &to, 8)), ([0; 4], 0), "{what}");
                        n
                    })
                    .collect();
                if sticky {
                    assert_eq!(given, [given[0]; 8], "{what}");
                    forget(&r);
                } else if type_ == PF_POOL_ROUNDROBIN {
                    assert_eq!(given, [5, 7, 5, 7, 5, 7, 5, 7], "{what}");
                }
                assert!(given.iter().all(|n| [5, 7].contains(n)), "{what} {given:?}");
            }
        }
        teststate::end_all();
        let names = ["from", "servers"].map(|n| table(n, "", 0));
        assert_eq!(del_tables(&names), Ok(2));
    }

    /// Two addresses (`docs/OPENBSD_BUGS.md` 992): one whose ports the insertion refuses, for a
    /// state of any interface or for every state, is left for the other, whichever comes first,
    /// and gives one of them, as in the C, only when the other has no better.
    #[test]
    fn a_match_rule_looks_at_the_whole_pool_before_a_refused_port() {
        #[derive(Clone, Copy, Debug)]
        enum Has {
            Free,
            /// By a state of the interface alone, of any, or by both.
            Bound,
            Floating,
            Refused,
            Taken,
        }
        use Has::{Bound, Floating, Free, Refused, Taken};
        let k = World::new();
        let (yes, late, none) = (
            (PF_PASS, PFRES_MATCH, true),
            (PF_DROP, PFRES_STATEINS, false),
            (PF_DROP, PFRES_TRANSLATE, false),
        );
        let types = [
            PF_POOL_ROUNDROBIN,
            PF_POOL_ROUNDROBIN | PF_POOL_STICKYADDR,
            PF_POOL_RANDOM,
            PF_POOL_LEASTSTATES,
        ];
        // The packet's state is of any interface.
        for (held, want) in [
            ([Refused, Free], yes),
            ([Free, Refused], yes),
            ([Floating, Free], yes),
            ([Free, Floating], yes),
            ([Refused, Bound], yes),
            ([Bound, Refused], yes),
            ([Bound, Taken], yes),
            ([Floating, Taken], late),
            ([Taken, Floating], late),
            ([Refused, Taken], late),
            ([Taken, Refused], late),
            ([Refused, Refused], late),
            ([Taken, Taken], none),
        ] {
            for opts in types.into_iter().cycle().take(16) {
                for (n, has) in [2, 3].into_iter().zip(held) {
                    let own: &[bool] = match has {
                        Free => &[],
                        Bound => &[true],
                        Floating => &[false],
                        Refused => &[true, false],
                        Taken => {
                            take(&k.kif, n, 4000);
                            take(&k.kif, n, 4001);
                            &[]
                        }
                    };
                    own_connections(&k, n, [8, 8, 8, 8], own);
                }
                let pool = nat_to(matching(), [4000, 4001]).with(|w| {
                    w.nat.addr.v.set_addr(&pf4([10, 0, 0, 2]));
                    w.nat.addr.v.set_mask(&pf4([255, 255, 255, 254]));
                    w.nat.opts = opts;
                });
                load(b"", &[pool, pass().state(PF_STATE_NORMAL)]);
                let got = judge(&k.kif, PF_OUT, &asks(1, [8, 8, 8, 8]));
                assert_eq!(got, want, "{held:?} {opts:#x}");
                teststate::end_all();
                unload(b"");
            }
        }
    }

    /// `docs/OPENBSD_BUGS.md` 970: a rule whose `rtable` is of another routing domain finds a port
    /// that no state has in that one, where its state's key is; one that is taken in the packet's
    /// own domain is free. The table may be an earlier `match` rule's.
    #[test]
    fn a_port_is_free_in_the_domain_of_the_state() {
        let k = World::new();
        hal::sync::klock::kernel_lock();
        assert_eq!(crate::net::rtable::rtable_add(1), Ok(()));
        crate::net::rtable::rtable_l2set(1, 1, 0);
        hal::sync::klock::kernel_unlock();
        let (yes, no) = (
            (PF_PASS, PFRES_MATCH, true),
            (PF_DROP, PFRES_TRANSLATE, false),
        );
        let keep = || pass().state(PF_STATE_NORMAL);
        let there = |s: Spec| s.with(|w| w.rtableid = 1);
        let to = [8, 8, 8, 8];
        for (ports, second) in [([4000, 4000], no), ([4000, 4001], yes)] {
            for rules in [
                std::vec![there(nat_to(keep(), ports))],
                std::vec![there(matching()), nat_to(keep(), ports)],
                std::vec![there(nat_to(matching(), ports)), keep()],
            ] {
                // Taken in the packet's domain.
                take(&k.kif, 1, 4000);
                load(b"", &rules);
                assert_eq!(judge(&k.kif, PF_OUT, &asks(1, to)), yes, "{ports:?}");
                assert_eq!(judge(&k.kif, PF_OUT, &asks(2, to)), second, "{ports:?}");
                teststate::end_all();
                unload(b"");
            }
        }
    }

    /// `docs/OPENBSD_BUGS.md` 738: an address of a `least-states` pool counts a state for each
    /// state there is, through the rules' whole evaluation: a packet that gets none, for any
    /// reason, leaves no count, and a state takes its own with it, `af-to`'s and a route's too.
    #[test]
    fn a_pool_counts_the_states_there_are() {
        let k = World::new();
        let (kt, far) = (hosts("t", &[1, 2]), hosts("far", &[8, 9]));
        let states = || {
            locked(|w| {
                [(&kt, 1), (&kt, 2), (&far, 8), (&far, 9)].map(|(kt, n)| {
                    let a = pf4([10, 0, 0, n]);
                    let one = pfr_states_increase(w, kt, &a, AF_INET).unwrap();
                    pfr_states_decrease(w, kt, &a, AF_INET).unwrap();
                    one - 1
                })
            })
        };
        let v4 = |port: u8| {
            let b = [0x9c, 0x40, 0, port, 0, 12, 0, 0, 1, 2, 3, 4];
            let (src, dst) = (pf4([192, 168, 1, 5]).addr8, pf4([10, 9, 0, 1]).addr8);
            ip(AF_INET, IPPROTO_UDP as u8, &src, &dst, &b)
        };
        let v6 = |port: u8| {
            let b = [0x9c, 0x40, 0, port, 0, 12, 0, 0, 1, 2, 3, 4];
            let src = pf6([0x2001, 0xdb8, 0, 0, 0, 0, 0, 5]).addr8;
            let dst = pf6([0x64, 0xff9b, 0, 0, 0, 0, 0x808, 0x808]).addr8;
            ip(AF_INET6, IPPROTO_UDP as u8, &src, &dst, &b)
        };
        let judge = |dir: u8, b: &[u8]| judge(&k.kif, dir, b);
        let keep = || pass().state(PF_STATE_NORMAL);
        let to_inet = |w: &mut PfRuleWire| {
            (w.af, w.naf, w.rule_flag) = (AF_INET6, AF_INET, PFRULE_AFTO);
            // As pfctl(8) has it.
            w.nat.proxy_port = [50001, 65535];
        };
        let route = |w: &mut PfRuleWire| w.rt = PF_ROUTETO;
        let nowhere = |w: &mut PfRuleWire| w.rdr.addr.type_ = PF_ADDR_NOROUTE;
        let (nat, rdr, rt) = (PfPoolSel::Nat, PfPoolSel::Rdr, PfPoolSel::Route);
        type Case<'a> = (
            &'a str,
            Spec,
            &'a [(PfPoolSel, &'a PfrKtableRef)],
            (u8, u16, bool),
        );
        let (to, from) = (&[(rdr, &kt)][..], &[(nat, &kt)][..]);
        let both = &[(nat, &kt), (rdr, &far)][..];
        let made = (PF_PASS, PFRES_MATCH, true);
        let cases: [Case<'_>; 9] = [
            ("rdr-to", keep(), to, made),
            ("nat-to", keep(), from, made),
            ("both", keep(), both, made),
            ("route-to", keep().with(route), &[(rt, &kt)], made),
            (
                "af-to",
                keep().with(to_inet),
                both,
                (PF_AFRT, PFRES_MATCH, true),
            ),
            ("block", block(), both, (PF_DROP, PFRES_MATCH, false)),
            ("no state", pass(), both, (PF_PASS, PFRES_MATCH, false)),
            (
                "no far end",
                keep().with(nowhere),
                from,
                (PF_DROP, PFRES_TRANSLATE, false),
            ),
            ("max 1", keep().with(|w| w.max_states = 1), to, made),
        ];
        for (what, s, tables, want) in cases {
            for dir in [PF_IN, PF_OUT] {
                let b = if s.wire.naf == 0 { v4 } else { v6 };
                load_over(&[], s.clone(), tables);
                let n = |t: &PfrKtableRef| {
                    u64::from(want.2) * u64::from(tables.iter().any(|x| core::ptr::eq(x.1, t)))
                };
                let once = [n(&kt), 0, n(&far), 0];
                let blocks = malloc_out(M_PF);
                assert_eq!(judge(dir, &b(80)), want, "{what}");
                assert_eq!(states(), once, "{what}");
                // The state keeps its addresses apart, and nobody else keeps any.
                assert_eq!(malloc_out(M_PF) > blocks, want.2, "{what}");
                // The least loaded is the other one, unless there is no second state.
                let (again, twice) = if s.wire.max_states == 0 {
                    (want, [once[0], once[0], once[2], once[2]])
                } else {
                    ((PF_DROP, PFRES_MAXSTATES, false), once)
                };
                assert_eq!(judge(dir, &b(81)), again, "{what}");
                assert_eq!(states(), twice, "{what}");
                teststate::end_all();
                assert_eq!(states(), [0; 4], "{what}");
                assert_eq!(malloc_out(M_PF), blocks, "{what}");
                if want.2 {
                    for full in ["pfstate", "pfstkey", "pfstitem"] {
                        fail_pool(full, 1);
                        let got = judge(dir, &b(80));
                        fail_pool(full, 0);
                        assert_eq!((got.0, got.2), (PF_DROP, false), "{what} {full}");
                        assert_eq!(states(), [0; 4], "{what} {full}");
                    }
                }
                unload(b"");
            }
        }

        // The redirect of a `match` rule, before a rule that has no pool, both, or none to give.
        let last = |s: Spec| s.with(|w| w.af = AF_INET);
        for (s, want, left) in [
            (last(keep()), made, 1),
            (
                last(keep().nat([203, 0, 113, 5], 0).rdr([10, 5, 5, 5], 0)),
                made,
                0,
            ),
            (last(block()), (PF_DROP, PFRES_MATCH, false), 0),
        ] {
            load_over(&[], matching(), to);
            load(b"", &[s]);
            assert_eq!(judge(PF_IN, &v4(80)), want);
            assert_eq!(states(), [left, 0, 0, 0]);
            teststate::end_all();
            assert_eq!(states(), [0; 4]);
            unload(b"");
        }

        // The same, before an `af-to` rule: the redirect's address is not of the family that
        // the packet leaves with.
        let v6srv = made_table("v6srv", 0);
        let servers = [1, 2].map(|n| pf6([0x64, 0xff9b, 0, 0, 0, 0, 0xc000, 0x200 + n]));
        for a in &servers {
            pfr_insert_kentry(&v6srv, AF_INET6, a, 128, 0).unwrap();
        }
        let states = || {
            locked(|w| {
                servers.map(|a| {
                    let one = pfr_states_increase(w, &v6srv, &a, AF_INET6).unwrap();
                    pfr_states_decrease(w, &v6srv, &a, AF_INET6).unwrap();
                    one - 1
                })
            })
        };
        load_over(&[], matching().with(|w| w.af = AF_INET6), &[(rdr, &v6srv)]);
        load(b"", &[af_to([50001, 65535])]);
        for (port, left) in [(80, [1, 0]), (81, [1, 1])] {
            assert_eq!(judge(PF_IN, &v6(port)), (PF_AFRT, PFRES_MATCH, true));
            assert_eq!(states(), left);
        }
        teststate::end_all();
        assert_eq!(states(), [0; 2]);
        unload(b"");

        let names = ["t", "far", "v6srv"].map(|n| table(n, "", 0));
        assert_eq!(del_tables(&names), Ok(3));
        drop((kt, far, v6srv));
    }

    /// Without memory for the block in which a state keeps the addresses that `least-states`
    /// pools count it for there is no state: the packet is dropped (`memory`), and the pool's
    /// count, the limiters', the source node and every item are back, each once.
    #[test]
    fn a_state_that_cannot_keep_its_addresses_is_not_made() {
        let k = World::new();
        let kt = hosts("t", &[1, 2]);
        let (st, src) = {
            let w = &mut pf_lock();
            let (st, src) = (testlim::statelim(w, 3), testlim::sourcelim(w, 5));
            st.run.get(&**w).pfstlim_limit.set(9);
            st.run.get(&**w).pfstlim_rate_token.set(7);
            src.run.get(&**w).pfsrlim_entries.set(9);
            src.run.get(&**w).pfsrlim_limit.set(9);
            (st, src)
        };
        let limiter = |id| PfRuleLimiter {
            id,
            _pad: [0; 3],
            limiter_action: PF_LIMITER_BLOCK,
        };
        let rule = pass().state(PF_STATE_NORMAL).with(|w| {
            w.rule_flag = PFRULE_SRCTRACK;
            (w.statelim, w.sourcelim) = (limiter(3), limiter(5));
        });
        load_over(&[], rule, &[(PfPoolSel::Rdr, &kt)]);

        let states = || {
            locked(|w| {
                [1, 2].map(|n| {
                    let a = pf4([10, 0, 0, n]);
                    let one = pfr_states_increase(w, &kt, &a, AF_INET).unwrap();
                    pfr_states_decrease(w, &kt, &a, AF_INET).unwrap();
                    one - 1
                })
            })
        };
        let numbers = || {
            let w = pf_lock();
            let (a, b) = (st.run.get(&*w), src.run.get(&*w));
            [
                u64::from(a.pfstlim_inuse.get()),
                a.pfstlim_rate_ts.get(),
                u64::from(b.pfsrlim_counters.inuse.get() as u32),
                u64::from(PF_STATUS.states()),
                u64::from(PF_STATUS.src_nodes()),
            ]
        };
        let memory = || PF_STATUS.counters[usize::from(PFRES_MEMORY)].get();
        let ask = |n| judge(&k.kif, PF_IN, &asks(n, [8, 8, 8, 8]));
        let made = (PF_PASS, PFRES_MATCH, true);
        // One on each address, so that a count given back twice would show.
        assert_eq!((ask(1), ask(2)), (made, made));
        let before = (states(), numbers(), out(), malloc_out(M_PF), memory());
        assert_eq!(before.0, [1, 1]);

        fail_malloc(M_PF, 1);
        let got = ask(3);
        fail_malloc(M_PF, 0);
        assert_eq!(got, (PF_DROP, PFRES_MEMORY, false));
        purge();
        let after = (states(), numbers(), out(), malloc_out(M_PF), memory() - 1);
        assert_eq!(after, before);

        // With memory the same packet has its state.
        assert_eq!(ask(3), made);
        assert_eq!(states().iter().sum::<u64>(), 3);
        settle();
        assert_eq!(states(), [0; 2]);
        unload(b"");
        testlim::gone(&mut pf_lock(), &st, &src);
        assert_eq!(del_tables(&[table("t", "", 0)]), Ok(1));
        drop(kt);
    }
}
/* </TESTS> */

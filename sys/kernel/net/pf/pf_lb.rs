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
//! `pf.c`'s. Until N8.7 `bsd`'s files run.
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
//!   entries, then takes each in turn, once. And a range whose ports are all kept from dynamic
//!   use (`in_baddynamic`) ends the search at its first address, since no other has more. The
//!   C's search ends in none of these cases, or, over an IPv4 network, after up to 2^32 picks,
//!   with `PF_LOCK` held (`docs/OPENBSD_BUGS.md` 731).
//! - A `round-robin` pick over weights that comes back to where it was, with the weights as they
//!   were, takes the address it began at; the C's goes round for ever, with `PF_LOCK` held,
//!   when the table's first entry has no address to give (`docs/OPENBSD_BUGS.md` 774). Every
//!   pick that ends in the C is the C's. As in the C, a network under the turn's weight is
//!   passed over address by address.
//! - `least-states` over weights: an entry whose pool has no weight yet has load 0, the C's
//!   result on arm64; on amd64 the C divides by it and the kernel stops. The line that names
//!   the pick of a `random` or `source-hash` pool prints its entry's weight, where the C
//!   prints a variable it never set, and a pool of a type that does not exist gives no
//!   address, where the C gives the caller's uninitialised one (`docs/OPENBSD_BUGS.md` 734).
//! - The states of a stale source node are found under the state lock, shared, which this
//!   takes: the C walks `tree_id` with `PF_LOCK` alone, which happens to exclude its writers;
//!   here the tree opens to its own lock's witness.
//! - Kept as the C, since a peer would see other addresses: a random host part of whole 32-bit
//!   words is 0, and `rdr-to` and `route-to` a network at `random` walk it in order
//!   (`docs/OPENBSD_BUGS.md` 732); `round-robin` over weights lowers the turn's weight twice when
//!   a pick starts at the first entry, so that weights 2 and 4 share equally and of 1, 1 and 2
//!   the second address gets nothing (771); `least-states` over an address and mask gives the
//!   pool's counter for an address, 0.0.0.0 first (733; the node that remembers 0.0.0.0 gives it
//!   again, where the C takes it for none and leaves the caller's address uninitialised); and
//!   when the address a source's node remembers has no free port, the search ends at its next
//!   one with no port of it tried, for the types and pools of 773.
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
//!   first, once for each source address tried; the C looks for the untranslated one's.
//! - Kept as the C, since a peer or the packet's sender would see it: a `least-states` pool keeps
//!   the state it counted for an address a search for a port left, for the redirect of an
//!   earlier `match` rule when the later one has both pools, and for the state of a `pass` rule
//!   with `af-to` (738).
//! - A redirect to a range gives a port of it also to a packet whose port is under the rule's
//!   first (`port < 1024`), as far round the range (decision 69, `docs/OPENBSD_BUGS.md` 739).
//!   The C gives one under the range.
//!
//! ## Redesign
//! - `pf_postprocess_addr` and `pf_pool_states_decrease_addr` answer nothing: the C's 0 or 1
//!   has no reader (`pf_remove_state` alone calls the first, and drops it). A count that was
//!   not there is logged, as in the C.
//! - The C walks a state's match rules from the last that matched, at the list's head; the
//!   list has them in the order they matched, so the walk goes back from its tail.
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
//! - The destination of `af-to` is a step of the search for a port, which needs it, and its
//!   length of prefix is a line of the log of its own.
//! - [`pf_set_rt_ifp`] answers how the state is routed ([`PfStateRt`]), which its creation
//!   needs with the rest of its values, instead of writing it in a state that exists.

use core::fmt;
use core::sync::atomic::Ordering;

use hal::mem::pool::PoolArc;
use hal::random::arc4random_uniform;
use libkern::hash::siphash::{SipHash24, SiphashKey};
use sysdefs::base::endian::{htons, ntohs};
use sysdefs::base::types::SaFamily;
use sysdefs::net::pfvar::{
    PF_ADDR_NONE, PF_ADDR_NOROUTE, PF_IN, PF_INOUT, PF_OUT, PF_POOL_BITMASK, PF_POOL_LEASTSTATES,
    PF_POOL_NONE, PF_POOL_RANDOM, PF_POOL_ROUNDROBIN, PF_POOL_SRCHASH, PF_POOL_STICKYADDR,
    PF_POOL_TYPEMASK, PF_SK_STACK, PF_SK_WIRE, PF_SN_MAX, PF_SN_NAT, PF_SN_RDR, PF_SN_ROUTE,
    PfAddr, PfPoolWire, PfPoolhashkey, PfSnTypes,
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
    PfAddrHandle, PfPool, PfRule, PfRuleRef, PfSrcNodeRef, PfrKtable, pf_addr_inc, pf_addrcpy,
    pf_match_addr, pf_poolmask,
};
use crate::net::pf::pfvar_priv::{PfState, PfStateRt, PfWrite, TREE_ID, pf_state_read};
use crate::net::pf::src_node::{pf_find_src_node, pf_insert_src_node, pf_remove_src_node};
use crate::net::pf::state::{PfHost, PfStateKeyCmp, pf_find_state_all};
use crate::netinet::in_::in_mask2len;
use crate::netinet::in_pcb::in_baddynamic;
use crate::netinet::inet_nat64::{inet_nat46, inet_nat64};
use crate::netinet6::in6::in6_mask2len;

/// `struct pf_src_node *sns[PF_SN_MAX]`: the source nodes the state of a packet will count in,
/// one of each kind at most.
pub type PfSns = [Option<PfSrcNodeRef>; PF_SN_MAX];

/// The pool gives no address, or none with a free port (the C's 1, and its -1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PfNoAddr;

/// Which pool of a rule, and with it the kind of source node its picks have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PfPoolSel {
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

/// A search over a pool's addresses for one with a free port: the C's `init_addr`, and the
/// picks a `random` table has made for it.
#[derive(Default)]
pub struct PfPoolTurn {
    first: PfAddr,
    picks: u32,
}

impl PfPoolTurn {
    /// `a` is an address the search went to: its first, if it has none yet. One over a `random`
    /// table counts its picks instead.
    fn begin(&mut self, a: &PfAddr, af: SaFamily) {
        if self.picks == 0 && pf_azero(&self.first, af) {
            pf_addrcpy(&mut self.first, a, af);
        }
    }

    /// Whether the search has come back to where it began.
    fn is_over(&self, a: &PfAddr, af: SaFamily) -> bool {
        !pf_aneq(&self.first, a, af)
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
pub fn pf_hash(inaddr: &PfAddr, key: &PfPoolhashkey, af: SaFamily) -> (u64, PfAddr) {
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
/// order). A mask of no bits gives 0 always, as the C's: `arc4random_uniform` is asked for a
/// number under 2^32 with the 0 that has left in 32 bits (`docs/OPENBSD_BUGS.md` 732).
fn pf_rand_addr(mask: u32) -> u32 {
    let host = !u32::from_be(mask);
    arc4random_uniform(host.wrapping_add(1)).to_be()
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
    let valid = pf_azero(&cached, af)
        || match &pool.addr {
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

    let counted = pf_azero(&cached, af)
        || least_states((conf, pool))
            .is_none_or(|h| pf_map_addr_states_increase(w, h, af, &cached));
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
pub fn pf_map_addr(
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
        // The search begins at the address remembered, and a turn of the network comes back to
        // it. A table's may not, by weights (`docs/OPENBSD_BUGS.md` 771), and the other types
        // begin at the next pick, as the C's (773).
        if let (PF_POOL_ROUNDROBIN, PfAddrHandle::None, Some(turn)) = (type_, &pool.addr, turn) {
            turn.begin(&cached, af);
        }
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
    /// A table, or an interface's addresses.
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
    match &pool.addr {
        PfAddrHandle::Tbl(kt) if over_table => Ok(Source::Table(kt)),
        PfAddrHandle::Dyn(d) if over_table => Ok(Source::Table(&d.pfid_kt)),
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

/// `pfr_pool_get`: the pool's place goes to the first address of its table from where it is;
/// that address, and the mask of its entry.
fn table_next(w: &PfWrite, pool: &PfPool, af: SaFamily) -> Result<(PfAddr, PfAddr), PfNoAddr> {
    match pfr_pool_get(w, pool, af) {
        PfrPoolGet::Found { mask, .. } => Ok((pool.run.get(&**w).counter.get(), mask)),
        PfrPoolGet::Exhausted | PfrPoolGet::NoTable => Err(PfNoAddr),
    }
}

/// The same, once more from the entry's first address when the place is one that has left the
/// table.
fn table_resume(w: &PfWrite, pool: &PfPool, af: SaFamily) -> Result<PfAddr, PfNoAddr> {
    if let Ok((a, _)) = table_next(w, pool, af) {
        return Ok(a);
    }
    pool.run.get(&**w).counter.set(PfAddr::zeroed());
    table_next(w, pool, af).map(|(a, _)| a)
}

/// The next address of a table with weights, from `first`, where the pool's place is: past
/// those whose weight is under this turn's (`curweight`), which goes down when the place starts
/// from the table's first entry. It never does when that entry has no address to give, and the
/// C's loop then has no end (`docs/OPENBSD_BUGS.md` 774). Here a place that comes again with
/// the same weights, the one thing such a loop does, gives `first`, as with no weights.
fn weighted_next(
    w: &PfWrite,
    pool: &PfPool,
    af: SaFamily,
    first: &PfAddr,
) -> Result<PfAddr, PfNoAddr> {
    let run = pool.run.get(&**w);
    let index = run.tblidx.get();
    // The place is noted after 1, 2, 4, ... steps. Of a walk that goes round, one of these is on
    // the round with at least a whole one before the next note, so it is met again.
    let (mut seen, mut steps, mut next) = (None, 0u64, 1u64);
    loop {
        let (addr, _) = table_next(w, pool, af)?;
        let (weight, turn) = (run.weight.get(), run.curweight.get());
        if i32::from(weight) >= turn {
            return Ok(addr);
        }
        let place = Some((run.tblidx.get(), addr, weight, turn));
        if place == seen {
            run.tblidx.set(index);
            run.counter.set(*first);
            return table_next(w, pool, af).map(|(a, _)| a);
        }
        steps += 1;
        if steps == next {
            seen = place;
            next *= 2;
        }
        step(w, pool, af);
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
    let kt = pfr_ktable_select_active(kt).ok_or(PfNoAddr)?;
    let run = pool.run.get(&**w);
    run.tblidx.set(match kt.pfrkt_cnt.load(Ordering::Relaxed) {
        cnt @ 1.. => index(cnt as u32).ok_or(PfNoAddr)?,
        _ => 0,
    });
    run.counter.set(PfAddr::zeroed());
    table_next(w, pool, af).map(|(a, _)| a)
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
            // A search goes on from its first in order, and so does a pick of no search.
            if turn.as_deref().is_some_and(|t| pf_azero(&t.first, af)) {
                let mut counter = run.counter.get();
                rand_counter(&mut counter, rmask, af);
                run.counter.set(counter);
            } else {
                step(w, pool, af);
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
            naddr = table_resume(w, pool, af)?;
            if weighted(kt) {
                naddr = weighted_next(w, pool, af, &naddr)?;
            }
            step(w, pool, af);
        }
        (PF_POOL_ROUNDROBIN, Source::Net(raddr, rmask)) => {
            pf_poolmask(&mut naddr, raddr, rmask, &run.counter.get(), af);
            // The place of a pool of one address stays.
            if pf_aneq(rmask, &ONES, af) {
                step(w, pool, af);
            }
        }
        (PF_POOL_LEASTSTATES, Source::Table(kt)) => return least(w, pool, kt, af, turn),
        (PF_POOL_LEASTSTATES, Source::Net(raddr, rmask)) => {
            // As the C (`docs/OPENBSD_BUGS.md` 733): the place itself is the address, unless
            // it, or the next, is one of the pool's.
            let of_pool = || pf_match_addr(false, raddr, rmask, &run.counter.get(), af);
            if of_pool() {
                return Err(PfNoAddr);
            }
            pf_addrcpy(&mut naddr, &run.counter.get(), af);
            step(w, pool, af);
            if of_pool() {
                return Err(PfNoAddr);
            }
        }
        _ => return Err(PfNoAddr),
    }
    if let Some(turn) = turn {
        turn.begin(&naddr, af);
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
fn least(
    w: &PfWrite,
    pool: &PfPool,
    kt: &PfrKtable,
    af: SaFamily,
    mut turn: Option<&mut PfPoolTurn>,
) -> Result<Picked, PfNoAddr> {
    let run = pool.run.get(&**w);
    let load = |states: u64| {
        if !weighted(kt) {
            return states;
        }
        // An entry of an interface alone has no weight and leaves the pool's as it was, 0 until
        // the first pick of one that has.
        let weight = u64::from(run.weight.get());
        (u64::from(u16::MAX).wrapping_mul(states))
            .checked_div(weight)
            .unwrap_or(0)
    };
    let mut began = |a: &PfAddr| {
        if let Some(turn) = turn.as_deref_mut() {
            turn.begin(a, af);
        }
    };
    let first = table_resume(w, pool, af)?;
    let mut naddr = first;
    let mut states = run.states.get();
    let mut weight = run.weight.get();
    let mut kif = cell_get(&run.kif);
    let mut fewest = load(states);
    began(&naddr);
    loop {
        step(w, pool, af);
        let (a, mask) = table_next(w, pool, af)?;
        let its = run.states.get();
        if load(its) < fewest {
            naddr = a;
            states = its;
            weight = run.weight.get();
            kif = cell_get(&run.kif);
            fewest = load(its);
            began(&naddr);
        }
        if states == 0 || pf_match_addr(false, &first, &mask, &a, af) {
            break;
        }
    }
    if !pf_map_addr_states_increase(w, &pool.addr, af, &naddr) {
        return Err(PfNoAddr);
    }
    // The walk left the last entry's.
    run.kif.set(kif);
    Ok(Picked {
        addr: naddr,
        states: Some(states),
        weight: weighted(kt).then_some(weight),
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
/// keeps its type: port 0. The destination is the one the packet leaves with when `r` changes
/// its family ([`af_far`]), as it may depend on the source found; the packet's own within one.
///
/// The caller holds `PF_LOCK` and not the state lock, which this takes, shared, once for each
/// address.
fn pf_get_sport(
    w: &mut PfWrite,
    pd: &PfPdesc<'_>,
    r: &PfRuleRef,
    sns: &mut PfSns,
) -> Result<(PfAddr, u16, PfFar), PfNoAddr> {
    let mut turn = PfPoolTurn::default();
    let (af, src) = (pd.naf, &pd.nsaddr);
    let mut naddr = pf_map_addr(w, af, r, src, Some(&mut turn), sns, PfPoolSel::Nat)?;
    let echo = |type_: u8| pd.ndport == htons(u16::from(type_));
    let [a, b] = r.wire.nat.proxy_port;
    let ports = match i32::from(pd.proto) {
        IPPROTO_ICMP if echo(ICMP_ECHO) => Some((1, u16::MAX)),
        IPPROTO_ICMPV6 if echo(ICMP6_ECHO_REQUEST) => Some((1, u16::MAX)),
        IPPROTO_ICMP | IPPROTO_ICMPV6 => {
            let far = far(w, pd, r, &naddr, sns)?;
            return Ok((naddr, 0, far));
        }
        IPPROTO_TCP | IPPROTO_UDP if (a, b) != (0, 0) => Some((a.min(b), a.max(b))),
        _ => None,
    };
    loop {
        let far = far(w, pd, r, &naddr, sns)?;
        if let Some(port) = free_port(pd, &naddr, &far, ports)? {
            return Ok((naddr, port, far));
        }
        match r.wire.nat.opts & PF_POOL_TYPEMASK {
            PF_POOL_RANDOM | PF_POOL_ROUNDROBIN | PF_POOL_LEASTSTATES => {}
            _ => return Err(PfNoAddr),
        }
        leave_far(w, pd, r, sns);
        naddr = pf_map_addr(w, af, r, src, Some(&mut turn), sns, PfPoolSel::Nat)?;
        if turn.is_over(&naddr, af) {
            return Err(PfNoAddr);
        }
    }
}

/// Where the packet `pd` goes from `nsaddr`, its new source: its own destination within a
/// family, that of `af-to` ([`af_far`]) out of it.
fn far(
    w: &mut PfWrite,
    pd: &PfPdesc<'_>,
    r: &PfRuleRef,
    nsaddr: &PfAddr,
    sns: &mut PfSns,
) -> Result<PfFar, PfNoAddr> {
    if pd.af != pd.naf {
        return af_far(w, pd, r, nsaddr, sns);
    }
    Ok(PfFar {
        addr: pd.ndaddr,
        port: pd.ndport,
        proto: pd.proto,
    })
}

/// The destination that [`far`] found is not the packet's: the source it was found for has no
/// port left. The next source has its own, and its own node.
fn leave_far(w: &mut PfWrite, pd: &PfPdesc<'_>, r: &PfRuleRef, sns: &mut PfSns) {
    let picked = pd.af != pd.naf && used(PfPoolSel::Rdr.of(r)).is_some();
    if picked
        && r.wire.rdr.opts & PF_POOL_STICKYADDR != 0
        && let Some(sn) = sns[PF_SN_RDR].take()
    {
        pf_remove_src_node(w, &sn);
    }
}

/// A port of `ports` (host order, both ends in it) that no state has from `naddr` to `far`,
/// network order: from one at random up, then from there down. The
/// packet's own port, if it is free, without a range. [`PfNoAddr`] when no address can have a
/// port of the range, since dynamic use may take none of them (`in_baddynamic`).
fn free_port(
    pd: &PfPdesc<'_>,
    naddr: &PfAddr,
    far: &PfFar,
    ports: Option<(u16, u16)>,
) -> Result<Option<u16>, PfNoAddr> {
    // The state would be found from the other side. One of `af-to` has its far key the other
    // way round (`pf_state_key_setup`), as a connection from here has both of its: it may meet
    // the one of its own kind, on the stack's side, and theirs, on the wire's.
    let (sidx, didx) = (usize::from(pd.sidx), usize::from(pd.didx));
    let (dir, src, dst) = match pd.dir {
        _ if pd.af != pd.naf => (PF_INOUT, didx, sidx),
        PF_IN => (PF_OUT, sidx, didx),
        _ => (PF_IN, sidx, didx),
    };
    let mut key = PfStateKeyCmp {
        addr: [PfAddr::zeroed(); 2],
        port: [0; 2],
        rdomain: pd.rdomain,
        hash: 0,
        af: pd.naf,
        proto: far.proto,
    };
    pf_addrcpy(&mut key.addr[dst], &far.addr, key.af);
    pf_addrcpy(&mut key.addr[src], naddr, key.af);
    key.port[dst] = far.port;
    // Once for all the ports: `PF_LOCK` keeps every state where it is meanwhile.
    let states = pf_state_read();
    let mut free = |port: u16| {
        key.port[src] = port;
        let ([a, b], [ap, bp]) = (&key.addr, key.port);
        key.hash = pf_pkt_hash(key.af, key.proto, a, b, ap, bp);
        pf_find_state_all(&*states, &key, dir, None).is_none()
    };
    let (low, high) = match ports {
        None => return Ok(free(pd.nsport).then_some(pd.nsport)),
        Some((low, high)) if low == high => return Ok(free(htons(low)).then_some(htons(low))),
        Some(ports) => ports,
    };
    // At most 65,536 of them, and `low` more is at most `high`.
    let cut = low + arc4random_uniform(1 + u32::from(high - low)) as u16;
    let mut any = false;
    let port = (cut..=high).chain((low..cut).rev()).find(|&port| {
        let kept = in_baddynamic(port, u16::from(pd.proto));
        any |= !kept;
        // Every port is looked up, as in the C: `pfctl -si` counts the searches.
        free(htons(port)) && !kept
    });
    match port {
        // Another address has the same range (`docs/OPENBSD_BUGS.md` 731).
        None if !any => Err(PfNoAddr),
        port => Ok(port.map(htons)),
    }
}

/// `pf_get_transaddr`: the packet's addresses and ports as `r` translates them, in `nsaddr`,
/// `nsport`, `ndaddr` and `ndport`. `nr`, the rule whose translation the packet has, becomes `r`
/// when it does so within a family, and one that did it before gives back the state its
/// `least-states` pool counted. A translation into the other family (`af-to`) leaves `nr` as it
/// is, as in the C, and so must the caller (`docs/OPENBSD_BUGS.md` 738).
///
/// The caller holds `PF_LOCK` and not the state lock, which the search for a port takes, shared.
/// On an error the packet is dropped (`PFRES_TRANSLATE`): its descriptor may be translated in
/// part, the source without the destination, as the C leaves it.
pub fn pf_get_transaddr(
    w: &mut PfWrite,
    r: &PfRuleRef,
    pd: &mut PfPdesc<'_>,
    sns: &mut PfSns,
    nr: &mut Option<PfRuleRef>,
) -> Result<(), PfNoAddr> {
    if pd.af != pd.naf {
        // Also when a `match` rule before `r` did it already (`docs/OPENBSD_BUGS.md` 942).
        return pf_get_transaddr_af(w, r, pd, sns);
    }
    // `r` is the packet's translation; the address the one before gave is `old`.
    let mut translated = |w: &PfWrite, sel: PfPoolSel, old: &PfAddr| {
        if let Some(before) = nr {
            if let Some(h) = used(sel.of(before)).and_then(least_states) {
                pf_pool_states_decrease_addr(w, h, pd.af, old);
            }
            if PoolArc::ptr_eq(before, r) {
                return;
            }
        }
        *nr = Some(r.clone());
    };

    if used(PfPoolSel::Nat.of(r)).is_some() {
        let (naddr, nport, _) = pf_get_sport(w, pd, r, sns).inspect_err(|_| {
            let [low, high] = r.wire.nat.proxy_port;
            dpfprintf(
                LOG_NOTICE,
                format_args!("NAT proxy port allocation ({low}-{high}) failed"),
            );
        })?;
        translated(w, PfPoolSel::Nat, &pd.nsaddr);
        pf_addrcpy(&mut pd.nsaddr, &naddr, pd.af);
        pd.nsport = nport;
    }
    let rdr = &r.wire.rdr;
    if used(PfPoolSel::Rdr.of(r)).is_some() {
        let mut naddr = pf_map_addr(w, pd.af, r, &pd.nsaddr, None, sns, PfPoolSel::Rdr)?;
        if rdr.opts & PF_POOL_TYPEMASK == PF_POOL_BITMASK {
            let net = naddr;
            pf_poolmask(&mut naddr, &net, &rdr.addr.v.mask(), &pd.ndaddr, pd.af);
        }
        let nport = rdr_port(rdr.proxy_port, ntohs(pd.ndport), ntohs(r.wire.dst.port[0]));
        translated(w, PfPoolSel::Rdr, &pd.ndaddr);
        pf_addrcpy(&mut pd.ndaddr, &naddr, pd.af);
        if nport != 0 {
            pd.ndport = htons(nport);
        }
    }
    Ok(())
}

/// Whether [`pf_get_transaddr`] has anything to do for the rule `r` and the packet `pd`.
pub fn pf_translates(r: &PfRule, pd: &PfPdesc<'_>) -> bool {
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
    sns: &mut PfSns,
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

    let (nsaddr, nport, far) = pf_get_sport(w, pd, r, sns).inspect_err(|_| {
        let [low, high] = r.wire.nat.proxy_port;
        dpfprintf(
            LOG_NOTICE,
            format_args!("af-to NAT proxy port allocation ({low}-{high}) failed"),
        );
    })?;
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
    let proto = match i32::from(pd.proto) {
        IPPROTO_ICMP => IPPROTO_ICMPV6 as u8,
        IPPROTO_ICMPV6 => IPPROTO_ICMP as u8,
        _ => pd.proto,
    };
    Ok(PfFar { addr, port, proto })
}

/// `pf_set_rt_ifp`: where the state of `r` for the source `saddr` sends its packets; `None` when
/// the rule leaves it to the routing table. The locks are [`pf_map_addr`]'s.
pub fn pf_set_rt_ifp(
    w: &mut PfWrite,
    r: &PfRuleRef,
    saddr: &PfAddr,
    af: SaFamily,
    sns: &mut PfSns,
) -> Result<Option<PfStateRt>, PfNoAddr> {
    let rt = r.wire.rt;
    if rt == 0 {
        return Ok(None);
    }
    let addr = pf_map_addr(w, af, r, saddr, None, sns, PfPoolSel::Route)?;
    Ok(Some(PfStateRt { rt, addr }))
}

/// `pf_postprocess_addr`: `st` is being removed, so the addresses `least-states` pools gave
/// it, its translations' and its route's, have one state less.
pub fn pf_postprocess_addr(w: &PfWrite, st: &PfState) {
    fn nat(r: &PfRule) -> Option<Pool<'_>> {
        used((&r.wire.nat, &r.nat))
    }
    fn rdr(r: &PfRule) -> Option<Pool<'_>> {
        used((&r.wire.rdr, &r.rdr))
    }
    let last = st.natrule.as_deref();
    let (mut natpl, mut rdrpl) = (last.and_then(nat), last.and_then(rdr));
    // The rest may come from `match` rules before the last one, the latest first.
    let mut item = st.match_rules.last();
    while let Some(ri) = item
        && (natpl.is_none() || rdrpl.is_none())
    {
        natpl = natpl.or_else(|| nat(&ri.r));
        rdrpl = rdrpl.or_else(|| rdr(&ri.r));
        item = st.match_rules.prev(ri);
    }

    // The key of the side the translated packet is on, and where its source is in it.
    let (side, src) = if st.conf.direction == PF_IN {
        (PF_SK_STACK, 0)
    } else {
        (PF_SK_WIRE, 1)
    };
    // `pf_state_insert` attached both keys to every state there is.
    let Some(sk) = st.key[side].get() else {
        return;
    };
    let route = used((&st.rule.wire.route, &st.rule.route));
    for (pool, addr) in [
        (natpl, &sk.addr[src]),
        (rdrpl, &sk.addr[1 - src]),
        (route, &st.rt().addr),
    ] {
        if let Some(h) = pool.and_then(least_states) {
            pf_pool_states_decrease_addr(w, h, sk.af, addr);
        }
    }
}

/// `pf_pool_states_decrease_addr`: the address `addr` of the pool whose address is `h` has
/// one state less. A pool of one network counts none.
pub fn pf_pool_states_decrease_addr(w: &PfWrite, h: &PfAddrHandle, af: SaFamily, addr: &PfAddr) {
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

    use hal::ds::owned::{OwnedEntry, OwnedList};
    use hal::mem::pool::PR_WAITOK;
    use sysdefs::net::pfvar::{
        PF_ADDR_ADDRMASK, PF_ADDR_DYNIFTL, PF_ADDR_TABLE, PF_PASS, PF_ROUTETO, PFR_TFLAG_ACTIVE,
        PFR_TFLAG_COUNTERS, PFRKE_ROUTE, PfRuleWire, PfrTable,
    };

    use super::*;
    use crate::net::pf::hdr::pf_setup_pdesc;
    use crate::net::pf::pd::testpd::{Rng, ip, mbuf};
    use crate::net::pf::pf_table::pfr_insert_kentry;
    use crate::net::pf::pf_table_ioctl::testtable::{
        self, add_addrs, addr4, cost4, del_tables, locked, made_table, pf4, pf6, table,
    };
    use crate::net::pf::pf_table_ioctl::{PfrBuf, pfr_del_addrs};
    use crate::net::pf::pfvar::{
        PF_RULE_ITEM_PL, PF_SN_ITEM_PL, PF_STATUS, PFI_ADDR_PL, PFR_KTABLE_PL, PfRuleItem,
        PfSnItem, PfiDynaddr, PfrKtableRef,
    };
    use crate::net::pf::pfvar_priv::{
        PF_STATE_KEY_PL, PF_STATE_PL, PfStateConf, PfStateHandles, PfStateKey, PfStateRef, pf_lock,
        testpf::{self, TreeKif},
    };
    use crate::net::pf::purge::teststate;
    use crate::net::pf::rule_eval::testrules::World;
    use crate::net::pf::state::{pf_state_key_setup, pf_test_reset};
    use crate::netinet::in_pcb::{BADDYNAMICPORTS, DP_MAPBITS, dp_set};
    use crate::testutil::MEMORY;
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

    /// A state of `rule`, its last translating rule `natrule`, and `matched` in the order they
    /// matched.
    fn state(
        dir: u8,
        rule: &PfRuleRef,
        natrule: Option<&PfRuleRef>,
        matched: &[&PfRuleRef],
    ) -> PfStateRef {
        let mut match_rules = OwnedList::new();
        for r in matched {
            let item = PF_RULE_ITEM_PL.get(PR_WAITOK, || PfRuleItem {
                entry: OwnedEntry::new(),
                r: (*r).clone(),
            });
            match_rules.push(item.unwrap());
        }
        let conf = PfStateConf {
            direction: dir,
            ..PfStateConf::default()
        };
        let h = PfStateHandles {
            rule: rule.clone(),
            anchor: None,
            natrule: natrule.cloned(),
            kif: testpf::kif("em0"),
            match_rules,
        };
        let st = PF_STATE_PL
            .get_homed(PR_WAITOK, || PfState::new(conf, h, 0, 0))
            .unwrap();
        st.set_rt(PfStateRt {
            rt: 0,
            addr: addr(RT.0, RT.1),
        });
        for (side, net) in [(PF_SK_WIRE, 1), (PF_SK_STACK, 2)] {
            let word = |n| addr(net, n).addr32(0);
            let key = testpf::key(word(1), 10, word(2), 20, 0);
            assert!(st.key[side].set(key).is_ok());
        }
        st
    }

    /// The addresses a removed state gives back are its translated packet's: the stack key's
    /// of one that came in, the wire key's of one that went out, and its route's.
    #[test]
    fn a_state_leaves_the_addresses_it_was_given() {
        let _t = testtable::setup();
        let w = pf_lock();
        let kts = [(); 3].map(|()| counting(&w));
        let tbl = |i: usize| Some(PfAddrHandle::Tbl(kts[i].clone()));
        let r = rule([tbl(0), tbl(1), tbl(2)]);
        for (dir, nat, rdr) in [(PF_IN, (2, 1), (2, 2)), (PF_OUT, (1, 2), (1, 1))] {
            pf_postprocess_addr(&w, &state(dir, &r, Some(&r), &[]));
            let got = [0, 1, 2].map(|i| decreased(&w, &kts[i]));
            assert_eq!(got, [[nat], [rdr], [RT]]);
        }
        // The route is the state's own rule's: another rule's pools count for nothing.
        let plain = rule([None, None, None]);
        pf_postprocess_addr(&w, &state(PF_IN, &plain, None, &[]));
        pf_postprocess_addr(&w, &state(PF_IN, &r, None, &[]));
        let got = [0, 1, 2].map(|i| decreased(&w, &kts[i]));
        assert_eq!(got, [Vec::new(), Vec::new(), std::vec![RT]]);
    }

    /// Without a translation of the last rule, it is the latest `match` rule's that has one,
    /// for `nat` and `rdr` each.
    #[test]
    fn the_latest_match_rule_translated() {
        let _t = testtable::setup();
        let w = pf_lock();
        let kts = [(); 4].map(|()| counting(&w));
        let tbl = |i: usize| Some(PfAddrHandle::Tbl(kts[i].clone()));
        let first = rule([tbl(0), tbl(1), None]);
        let second = rule([tbl(2), None, None]);
        let none = rule([None, None, None]);
        let got = |natrule: Option<&PfRuleRef>, matched: &[&PfRuleRef]| {
            pf_postprocess_addr(&w, &state(PF_IN, &none, natrule, matched));
            [0, 1, 2, 3].map(|i| !decreased(&w, &kts[i]).is_empty())
        };
        let matched = [&first, &second, &none];
        assert_eq!(got(None, &matched), [false, true, true, false]);
        assert_eq!(got(None, &[&second, &first]), [true, true, false, false]);
        let last = rule([None, tbl(3), None]);
        assert_eq!(got(Some(&last), &matched), [false, false, true, true]);
        assert_eq!(got(None, &[]), [false; 4]);
    }

    /// Only `least-states` pools count, of a table or of a dynamic address's; a count that is
    /// not there, or not above none, stays.
    #[test]
    fn a_pool_that_counts_no_states_is_left() {
        let _t = testtable::setup();
        let w = pf_lock();
        let kt = counting(&w);
        let mut wire = PfRuleWire::zeroed();
        wire.nat.addr.type_ = PF_ADDR_TABLE;
        wire.nat.opts = PF_POOL_LEASTSTATES - 1;
        let tbl = PfAddrHandle::Tbl(kt.clone());
        let r = testpf::rule_of(wire, |h| h.nat = PfPool::new(tbl, None, 0));
        pf_postprocess_addr(&w, &state(PF_IN, &r, Some(&r), &[]));
        assert_eq!(decreased(&w, &kt), []);

        // The option is the pool's type, whatever its flags.
        wire.nat.opts = PF_POOL_LEASTSTATES | 0x20;
        let d = PFI_ADDR_PL.get_homed(PR_WAITOK, || {
            PfiDynaddr::new(kt.clone(), testpf::kif("em0"), 32, AF_INET, 0)
        });
        let d = PfAddrHandle::Dyn(d.unwrap());
        let r = testpf::rule_of(wire, |h| h.nat = PfPool::new(d, None, 0));
        pf_postprocess_addr(&w, &state(PF_IN, &r, Some(&r), &[]));
        assert_eq!(decreased(&w, &kt), [(2, 1)]);

        let tbl = PfAddrHandle::Tbl(kt.clone());
        // Not in the table, and one with no state left.
        pf_pool_states_decrease_addr(&w, &tbl, AF_INET, &addr(9, 9));
        for _ in 0..7 {
            pf_pool_states_decrease_addr(&w, &tbl, AF_INET, &addr(1, 1));
        }
        assert_eq!(pfr_states_increase(&w, &kt, &addr(1, 1), AF_INET), Some(1));
        pf_pool_states_decrease_addr(&w, &PfAddrHandle::None, AF_INET, &addr(1, 1));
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
        let key = |src: PfAddr| {
            let (dst, sp, dp) = (pf4([8, 8, 8, 8]), htons(port), htons(53));
            let proto = IPPROTO_UDP as u8;
            let hash = pf_pkt_hash(AF_INET, proto, &dst, &src, dp, sp);
            let key = PfStateKey::new([dst, src], [dp, sp], 0, hash, AF_INET, proto);
            PF_STATE_KEY_PL.get_homed(PR_WAITOK, || key).unwrap()
        };
        let st = teststate::state(kif, &testpf::rule(), None, &[], 1000);
        // Another client's, whose stack key is its own.
        let client = pf4([192, n, (port >> 8) as u8, port as u8]);
        teststate::insert(&st, key(pf4([10, 0, 0, n])), key(client)).unwrap();
    }

    /// `pf_get_sport` of the packet [`udp`], its port in host order.
    fn sport(r: &PfRuleRef) -> Result<([u8; 4], u16), PfNoAddr> {
        let mut sns = PfSns::default();
        let (a, p, _) = pf_get_sport(&mut pf_lock(), &udp(), r, &mut sns)?;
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

    /// `docs/OPENBSD_BUGS.md` 732: a word of no network bits is 0.
    #[test]
    fn random_host_bits_stay_out_of_the_network() {
        let _t = setup();
        for len in 1..=32 {
            let mask = (u32::MAX << (32 - len)).to_be();
            let all: Vec<u32> = (0..64).map(|_| pf_rand_addr(mask)).collect();
            assert!(all.iter().all(|a| a & mask == 0));
            // The same number 64 times is no chance with a bit of them random (1 in 2^63).
            assert_eq!(all.iter().any(|&a| a != all[0]), len < 32, "/{len}");
        }
        assert!((0..64).all(|_| pf_rand_addr(0) == 0));
        // An IPv6 pool's words are drawn from the last to the first that has no host bits.
        let mask = |g: [u16; 8]| pf6(g);
        let mut c = PfAddr { addr8: [0xaa; 16] };
        rand_counter(
            &mut c,
            &mask([0xffff, 0xffff, 0xffff, 0xff00, 0, 0, 0, 0]),
            AF_INET6,
        );
        assert_eq!((c.addr32(0), c.addr32(2), c.addr32(3)), (0xaaaa_aaaa, 0, 0));
        assert_eq!(c.addr32(1) & 0xffff_ff00u32.to_be(), 0);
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

    /// `docs/OPENBSD_BUGS.md` 732 and 733: what the C gives and no peer expects.
    #[test]
    fn the_picks_kept_as_the_c() {
        let _t = setup();
        // Without a search, `random` over a network goes in order from its second address.
        let net = net4([10, 0, 0, 0], 24);
        let r = pool_rule(PfPoolSel::Nat, net, PF_POOL_RANDOM, [0, 0], |_| {});
        assert_eq!(picks(&r, 3), [1, 2, 3]);
        // `least-states` gives the counter.
        for len in [24, 32] {
            let opts = PF_POOL_LEASTSTATES | PF_POOL_STICKYADDR;
            let r = pool_rule(
                PfPoolSel::Nat,
                net4([10, 0, 0, 0], len),
                opts,
                [0, 0],
                |_| {},
            );
            let mut w = pf_lock();
            let mut sns = [(); 3].map(|()| PfSns::default());
            // The node of 0.0.0.0 gives it again. 0.0.0.1 is no address of the network, so its
            // node ends and the source gets the next number.
            let got = [0, 1, 2, 0, 1].map(|n| {
                let from = pf4([192, 168, 1, n]);
                let sns = &mut sns[usize::from(n)];
                *sns = PfSns::default();
                let a = pf_map_addr(&mut w, AF_INET, &r, &from, None, sns, PfPoolSel::Nat);
                u32::from_be(a.unwrap().addr32(0))
            });
            assert_eq!(got, [0, 1, 2, 0, 3]);
            r.nat.run.get(&*w).counter.set(pf4([9, 255, 255, 255]));
            assert_eq!(map(&mut w, &r, PfPoolSel::Nat, pf4([1; 4])), None);
            for sn in sns.iter().flatten().flatten() {
                pf_remove_src_node(&mut w, sn);
            }
        }
    }

    /// Whatever the network, the source and the type, the address is of the network, and so is
    /// every one a search goes to.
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
            ][i / 2 % 4];
            let net = (PfAddrHandle::None, (a, mask));
            let r = pool_rule(PfPoolSel::Route, net, opts, [0, 0], |_| {});
            let mut w = pf_lock();
            r.route.run.get(&*w).counter.set(counter);
            let mut turn = PfPoolTurn::default();
            for n in 0..4 {
                let turn = (i % 3 > 0).then_some(&mut turn);
                let mut sns = PfSns::default();
                let sel = PfPoolSel::Route;
                let got = pf_map_addr(&mut w, af, &r, &from, turn, &mut sns, sel).unwrap();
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
            assert_eq!(
                pfr_del_addrs(w, &mut { t }, &mut PfrBuf::Kernel(&mut v), 3, 0),
                Ok(3)
            );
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

    /// `round-robin` over weights goes by the C's turns, which give each address as often as its
    /// weight says for some weights only (`docs/OPENBSD_BUGS.md` 771), and `least-states` goes to
    /// the one with the fewest states for its weight and counts them.
    #[test]
    fn weights_share_out_the_picks() {
        let _t = setup();
        let t = table("w", "", 0);
        for (weights, want) in [
            (&[1, 2, 3][..], [10, 20, 30]),
            (&[1, 3], [15, 45, 0]),
            // By the weights: 20 and 40, 40 and 20, and 15, 15 and 30.
            (&[2, 4], [30, 30, 0]),
            (&[2, 1], [31, 29, 0]),
            (&[1, 1, 2], [30, 0, 30]),
            // pf.conf(5)'s own example.
            (&[2, 1, 8], [12, 0, 48]),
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

    /// `docs/OPENBSD_BUGS.md` 774: the weight of the turn goes down at the table's first entry,
    /// which here has no address left to give, so the others stay under it. They then go in
    /// turn, as with no weights.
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
        // An entry that has the turn's weight has them all.
        add_addrs(&t, &[cost4([10, 0, 1, 3], "vio0", 5)]).unwrap();
        assert_eq!(picks(&r, 4), [3, 3, 3, 3]);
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
        assert_eq!(map(&mut pf_lock(), &r, PfPoolSel::Nat, pf4([1; 4])), None);
        assert_eq!(del_tables(&[table("n", "", 0)]), Ok(1));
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
            assert_eq!(
                pfr_del_addrs(w, &mut { t }, &mut PfrBuf::Kernel(&mut v), 1, 0),
                Ok(1)
            );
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

    /// A source over the rule's `max-src-nodes` gets no address, and one that has a node does.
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
            let (_, port, _) = pf_get_sport(&mut pf_lock(), &pd, &r, &mut sns).unwrap();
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
        for opts in &types[..2] {
            for _ in 0..20 {
                assert_eq!(sport(&nat(tbl(&kt), *opts)), Ok(([10, 0, 0, 6], 4001)));
                assert_eq!(sport(&nat(net(), *opts)), Ok(([10, 0, 0, 6], 4001)));
            }
        }
        let least = nat(tbl(&kt), PF_POOL_LEASTSTATES);
        assert_eq!(sport(&least), Ok(([10, 0, 0, 6], 4001)));
        take(&kif, 6, 4001);
        for opts in types {
            assert_eq!(sport(&nat(tbl(&kt), opts)), Err(PfNoAddr));
        }
        for opts in &types[..2] {
            assert_eq!(sport(&nat(net(), *opts)), Err(PfNoAddr));
            assert_eq!(sport(&nat(host(), *opts)), Err(PfNoAddr));
        }
        // `docs/OPENBSD_BUGS.md` 738: each address given up counts a state that is not there. The
        // first search went to 4, 5 and 6; the second to 7 twice, and to 4, where it had begun.
        let left = locked(|w| {
            [4, 5, 6, 7].map(|n| pfr_states_increase(w, &kt, &pf4([10, 0, 0, n]), AF_INET))
        });
        assert_eq!(left, [3, 2, 2, 3].map(Some));
        teststate::end_all();
        assert_eq!(del_tables(&[table("t", "", 0)]), Ok(1));
    }

    /// `docs/OPENBSD_BUGS.md` 731: a range kept whole from dynamic use has no port on any
    /// address, and the search ends at the first: the pool's place is one further.
    #[test]
    fn a_range_with_no_port_for_anyone_ends_the_search() {
        let _t = setup();
        // `ip_init` empties this map and fills it again, under this lock: after pf's turn, as
        // every pf test that needs the memory takes them. The ports, of its defaults, share a
        // word, which is put back at the end.
        let _m = MEMORY
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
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
                let got = pf_get_sport(&mut w, &pd, &r, &mut PfSns::default());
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
        let got = pf_get_sport(&mut pf_lock(), &pd, &r, &mut PfSns::default());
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

    /// `docs/OPENBSD_BUGS.md` 773: over a table, and at random over a network, that search ends
    /// at its second address with no port of it tried, as the C's. The node remembers it, so the
    /// source's next try has it.
    #[test]
    fn a_remembered_address_that_ends_the_search() {
        let _t = setup();
        let kif = TreeKif::new("em0");
        let kt = hosts("t", &[4, 5]);
        let nat = |of, opts| {
            let opts = opts | PF_POOL_STICKYADDR;
            pool_rule(PfPoolSel::Nat, of, opts, [4000, 4002], |_| {})
        };
        for opts in [PF_POOL_ROUNDROBIN, PF_POOL_LEASTSTATES] {
            let r = nat(tbl(&kt), opts);
            let first = sport(&r).unwrap().0[3];
            for port in 4000..=4002 {
                take(&kif, first, port);
            }
            assert_eq!(sport(&r), Err(PfNoAddr), "{opts}");
            let other = 9 - first;
            assert_eq!(remembered(&r), Some(other), "{opts}");
            assert_eq!(sport(&r).unwrap().0[3], other, "{opts}");
            forget(&r);
            teststate::end_all();
        }
        let r = nat(net4([10, 0, 0, 0], 28), PF_POOL_RANDOM);
        let first = sport(&r).unwrap().0[3];
        for port in 4000..=4002 {
            take(&kif, first, port);
        }
        assert_eq!(sport(&r), Err(PfNoAddr));
        forget(&r);
        teststate::end_all();
        assert_eq!(del_tables(&[table("t", "", 0)]), Ok(1));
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
        pf_get_transaddr(&mut pf_lock(), r, pd, &mut PfSns::default(), nr)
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
    /// another rule translates the packet again.
    #[test]
    fn a_later_translation_gives_the_state_back() {
        let _t = setup();
        let kt = hosts("t", &[1, 2]);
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
            let second = pool_rule(sel, net4([10, 9, 9, 9], 32), 0, [0, 0], |_| {});
            let (mut pd, mut nr) = (udp(), None);
            translate(&first, &mut pd, &mut nr).unwrap();
            assert_eq!(states(1) + states(2), 1, "{sel:?}");
            translate(&second, &mut pd, &mut nr).unwrap();
            assert_eq!(states(1) + states(2), 0, "{sel:?}");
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
            // The echo is the other ICMP's, and the packet has no translating rule of its own.
            assert_eq!(pd.ndport, htons(u16::from(ICMP_ECHO)));
            assert_ne!(ntohs(pd.nsport), 0);
            assert!(nr.is_none());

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
        let port = free_port(&echo(AF_INET6, v6), &naddr, &far, used);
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
            pf_get_transaddr(&mut pf_lock(), &r, &mut pd, &mut sns, &mut None).unwrap();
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
        let mut one =
            |r: &PfRuleRef| pf_set_rt_ifp(&mut w, r, &from, AF_INET, &mut PfSns::default());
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
}
/* </TESTS> */

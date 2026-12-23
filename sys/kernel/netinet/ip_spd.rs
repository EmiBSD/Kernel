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
 * The author of this code is Angelos D. Keromytis (angelos@cis.upenn.edu)
 *
 * Copyright (c) 2000-2001 Angelos D. Keromytis.
 *
 * Permission to use, copy, and modify this software with or without fee
 * is hereby granted, provided that this entire notice is included in
 * all copies of any software which is or includes a copy or
 * modification of this software.
 * You may use this code under the GNU public license if you so wish. Please
 * contribute changes back to the authors under this freer than GPL license
 * so that we may further the use of strong encryption without limitations to
 * all.
 *
 * THIS SOFTWARE IS BEING PROVIDED "AS IS", WITHOUT ANY EXPRESS OR
 * IMPLIED WARRANTY. IN PARTICULAR, NONE OF THE AUTHORS MAKES ANY
 * REPRESENTATION OR WARRANTY OF ANY KIND CONCERNING THE
 * MERCHANTABILITY OF THIS SOFTWARE OR ITS FITNESS FOR ANY PARTICULAR
 * PURPOSE.
 */
/* </LICENSES> */

/* <CODE> */
//! The IPsec security policy database (SPD): `netinet/ip_spd.c`. One radix tree of
//! [`IpsecPolicy`]s per routing domain, keyed by `struct sockaddr_encap` (the flow: direction,
//! addresses, protocol and ports), the lookup of a packet's policy ([`ipsp_spd_lookup`]), which
//! finds the SA the flow needs and caches it in the policy, and the acquires, the requests for
//! a missing SA, each pending until its timer runs out or its policy is deleted.
//!
//! Upstream: sys/netinet/ip_spd.c @ 3ce1f3f79392
//! LZ: sys/netinet/ip_spd.rs@e8249449d905
//!
//! Locks: the trees and what PF_KEY configures in a policy are the net lock's; the cached SA of
//! a policy is [`IPO_TDB_MTX`]'s; the two lists of the acquires and their sequence numbers are
//! [`IPSEC_ACQUIRE_MTX`]'s, a leaf but for the pool and the timeouts' wheel. The order is
//! `ip_ipsp.rs`'s: the net lock, `tdb_sadb_mtx`, `ipo_tdb_mtx`. An SA's last handle never goes
//! under `ipo_tdb_mtx` ([`CacheHold`]): its free may take the kernel lock.
//!
//! Nothing calls this module yet: the running IPsec is `bsd`'s until N8.7.
//!
//! ## Redesign
//! - `spd_tables`/`spd_table_max` (LZ: a `Vec` in a `StaticCell`, lent as `&'static` by two
//!   `unsafe` functions) -> one net cell, [`SPD_TABLES`]: a tree is lent only for as long as the
//!   net lock's witness, shared or exclusive.
//! - The tree owns its policies: a route's value is the policy's [`PoolArc`], the one
//!   reference `ipo_refcnt` counted, so [`ipsec_delete_policy`] frees by dropping what the tree
//!   gives back. It takes nothing else from its caller than the flow.
//! - [`ipsp_spd_lookup`] answers `Result<Option<PoolArc<Tdb>>, SpdError>` for the C's four
//!   combinations of a number and `*tdbout`. The policy is borrowed from its tree, as in the C;
//!   its two halves by direction are methods of [`Match`], which holds what both read. Each
//!   checks the cached SA in one hold of `ipo_tdb_mtx` where the C enters it up to three times,
//!   and takes the packet's reference in it.
//! - An acquire was freed by a count taken and given back by hand on three paths. Here its two
//!   lists share one parked reference ([`PoolArc::park`]), its armed timeout and whoever looked
//!   it up own a handle each, and it is taken off its lists by whether it is still on them
//!   ([`ipsp_unlink_acquire`]): whichever of the timer and the policy's deletion comes first,
//!   the other finds nothing to do. Nothing else ends one, as in the C: key management only
//!   looks it up (`SADB_X_ASKPOLICY`), and the SA it adds is found by the packets' own search.
//! - The pending check and the insertion of [`ipsp_acquire_sa`] are one hold of the mutex.
//! - [`spd_table_walk`] takes the witness it is given down to the walker, which may change the
//!   tree with it when it is the exclusive one (`SADB_X_FLUSH`), and serves the shared one
//!   (`net.key.spd_dump`) by the same code; it keeps a handle of the policy it shows, one count
//!   pair a step.
//! - The end of `SADB_X_ADDFLOW` that touches the database (`pfkeyv2.c:1982-2009`) is here:
//!   [`ipsec_policy_insert`] and [`ipsec_policy_changed`].
//!
//! ## Deviations
//! - An acquire whose timer has fired, or that key management looks at, survives the deletion of
//!   its policy until they are done with it; the C gives a reference back that it does not have
//!   and frees the record twice (`docs/OPENBSD_BUGS.md`, 620).
//! - The sequence number of an acquire is stored under the mutex, in a record held meanwhile
//!   (621), and two CPUs that miss the same SA at once ask for it once (626).
//! - The SA a packet goes out through is read and referenced under `ipo_tdb_mtx` everywhere; the
//!   C reads `ipo_tdb` after leaving the mutex at the end of either half (622). What a packet
//!   found in its last hold is its answer: with a flow of type use or acquire and no SA it goes
//!   out in the clear, which both types allow, where the C's second read may still find the SA
//!   that another CPU is caching just then, and encrypt; and a packet in may ask for an SA that
//!   the other CPU has just found.
//! - The SA an incoming packet came through is not cached once it is deleted; the C caches it
//!   until a packet comes through another (624).
//! - A flow changed to bypass by a second `SADB_X_ADDFLOW` keeps the SA it had cached, and
//!   [`ipsp_spd_lookup`] still answers it, as in the C (625: kept until N8.6d's
//!   run C, which fixes it, decision 62). One whose gateway or identities change goes on
//!   taking the packets that come through the SA it had cached; the same fix ends it.
//! - A policy without a gateway at all (an address of no family, not 0.0.0.0) is taken as one
//!   that names a peer, as in the C (627: kept until N8.6d's run C, which fixes it, decision 62).
//! - A packet in is taken through the SA the policy caches without a look at where that SA is
//!   from, as in the C: a policy that names no peer takes any host's of the flow through the SA
//!   of the last one, and drops the same packet when that SA is not cached (628: kept, the
//!   user decides).
//! - A negative `hlen`, which no caller passes, is `EINVAL`, not a `panic(9)` of `m_copydata`.
//! - The flow of an IPv6 packet has the protocol of the header after the IPv6 one, an extension
//!   header's too, and no ports then: the C's.
//! - A slot of `spd_tables` is the tree itself; the C has an array of pointers, but sizes it
//!   with `sizeof(*rnh)`, a whole head a slot (623).
//! - [`ipsp_acquire_sa`] tests the policy's protocol before copying IPv4 ports and its mask's
//!   before IPv6 ones, as the C does (`:803`, `:844`).
//! - `ipsp_delete_acquire` is not kept: nothing calls it in the C either.

use core::mem::offset_of;
use core::sync::atomic::Ordering;

use hal::cpu::intr::IPL_SOFTNET;
use hal::ds::pin::project;
use hal::ds::pinlist::PinList;
use hal::mem::malloc::{M_NOWAIT, MArray};
use hal::mem::pool::{AnyArc, PR_NOWAIT, PoolArc, TypedPool};
use hal::sync::mutex::MutexedGuard;
use hal::sync::netlock::{NetReader, NetWriter};
use hal::sync::rwlock::{Guarded, Witness};
use sysdefs::base::errno::Errno;
use sysdefs::net::socket::{AF_INET, AF_INET6, PF_KEY};
use sysdefs::netinet::in_::{
    INADDR_ANY, INADDR_BROADCAST, IPPROTO_ESP, IPPROTO_IPCOMP, IPPROTO_TCP, IPPROTO_UDP,
    IPSEC_LEVEL_AVAIL, IPSEC_LEVEL_BYPASS, InAddr, SockaddrIn,
};
use sysdefs::netinet::ip::Ip;
use sysdefs::netinet::ip_ipsp::{
    IPSP_DENY, IPSP_DIRECTION_IN, IPSP_DIRECTION_OUT, IPSP_IPSEC_ACQUIRE, IPSP_IPSEC_DONTACQ,
    IPSP_IPSEC_REQUIRE, IPSP_IPSEC_USE, IPSP_PERMIT, SENT_IP4, SENT_IP6, SENT_LEN, SockaddrEncap,
    SockaddrUnion, TDBF_DELETED, TDBF_INVALID,
};
use sysdefs::netinet::ip6::Ip6Hdr;
use sysdefs::netinet6::in6::{IN6MASK128, In6Addr, SockaddrIn6, in6_is_addr_unspecified};

use crate::assert::{kassert, kpanic};
use crate::net::ipsec_hooks::{IPSEC_EXPIRE_ACQUIRE, IpsecLevel, SpdError};
use crate::net::mbuf::{Mbuf, m_copydata};
use crate::net::radix::RadixTree;
use crate::net::rtable::{M_RTABLE, rtable_l2};
use crate::netinet::ip_ipsp::{
    IPO_TDB_MTX, IPSEC_ACQUIRE_MTX, IPSEC_IN_USE, IPSEC_LAST_ADDED, IdsRef, IpaNext, IpoN,
    IpsecAcquire, IpsecPolicy, Tdb, gettdbbydst, gettdbbysrc, ipsp_aux_match, ipsp_ids_match,
    ipsp_is_unspecified, key_events, su_matches, tdb_inext,
};
use crate::netinet6::in6_src::in6_recoverscope;
use crate::time::tc::getuptime;
use crate::time::timeout::KCLOCK_NONE;

/// `offsetof(struct sockaddr_encap, sen_type)`: the first byte of a flow the trees compare.
const SEN_TYPE_OFF: usize = 2;

/// The SPD of one routing domain (`struct radix_node_head`): the policies by flow and mask.
pub type SpdTree = RadixTree<PoolArc<IpsecPolicy>, SENT_LEN>;

/// `spd_tables`: the SPD of each routing domain, its index; an empty tree, which has allocated
/// nothing, where the C has `NULL`.
type SpdTables = MArray<SpdTree>;

/// What the SPD reads of a packet.
struct Flow {
    /// `ddst`: the flow, as the trees' keys have it.
    dst: SockaddrEncap,
    ssrc: SockaddrUnion,
    sdst: SockaddrUnion,
}

/// A packet and the policy it matched, as the checks of either direction read them.
struct Match<'a> {
    net: &'a NetReader<'a>,
    ipo: &'a PoolArc<IpsecPolicy>,
    /// The policy's configuration.
    n: &'a IpoN,
    flow: &'a Flow,
    rdomain: u32,
    out: bool,
    /// `dignore`: the policy names no peer.
    dignore: bool,
    /// The peer: the policy's gateway or, when it names none, the packet's own far end.
    gw: &'a SockaddrUnion,
    /// The local address the policy asks for (none: `signore`).
    laddr: Option<&'a SockaddrUnion>,
    /// The identities the SA must have.
    ids: Option<&'a IdsRef>,
    seclevel: Option<&'a IpsecLevel>,
    want_tdb: bool,
}

/// One hold of `ipo_tdb_mtx` over the SA a policy caches. An SA it takes out of the cache, or
/// may not put there, keeps its handle here until the mutex is left, since the fields are
/// dropped in order: that handle may be the last.
struct CacheHold<'a> {
    p: MutexedGuard<'static, ()>,
    ipo: &'a PoolArc<IpsecPolicy>,
    /// The SA that was cached.
    old: Option<PoolArc<Tdb>>,
    /// An SA deleted before it could be cached.
    refused: Option<PoolArc<Tdb>>,
}

impl<'a> CacheHold<'a> {
    /// `mtx_enter(&ipo_tdb_mtx)` for `ipo`'s cached SA.
    fn enter(ipo: &'a PoolArc<IpsecPolicy>) -> Self {
        Self {
            p: IPO_TDB_MTX.lock(),
            ipo,
            old: None,
            refused: None,
        }
    }

    /// As [`CacheHold::enter`], the SA forgotten if it is not valid any more.
    fn enter_valid(ipo: &'a PoolArc<IpsecPolicy>) -> Self {
        let mut c = Self::enter(ipo);
        if c.tdb().is_some_and(|tdb| tdb.has_flags(TDBF_INVALID)) {
            c.forget();
        }
        c
    }

    /// The SA the policy caches.
    fn tdb(&self) -> Option<&Tdb> {
        self.ipo.ipo_tdb.get(&self.p)
    }

    /// The policy forgets the SA it caches, if any.
    fn forget(&mut self) {
        if let Some(tdb) = self.ipo.ipo_tdb.take(&mut self.p) {
            tdb.tdb_policy_head.remove(&mut self.p, self.ipo);
            kassert!(self.old.is_none()); // it would go under the mutex
            self.old = Some(tdb);
        }
    }

    /// The policy caches `tdb`, or nothing, in place of what it cached. An SA that was deleted
    /// is not cached: `tdb_delete` empties the policies of the SA once, after it set the flag,
    /// under this mutex.
    fn replace(&mut self, tdb: Option<PoolArc<Tdb>>) {
        self.forget();
        match tdb {
            Some(tdb) if tdb.has_flags(TDBF_DELETED) => self.refused = Some(tdb),
            Some(tdb) => {
                tdb.tdb_policy_head
                    .insert_tail(&mut self.p, self.ipo.as_pin());
                // The slot was emptied above.
                self.refused = self.ipo.ipo_tdb.set_if_none(&self.p, tdb).err();
            }
            None => {}
        }
    }

    /// Whether an SA was added since the policy's last search (`ipo_last_searched <=
    /// ipsec_last_added`).
    fn stale(&self) -> bool {
        *self.ipo.ipo_last_searched.get(&self.p) <= IPSEC_LAST_ADDED.load(Ordering::Relaxed)
    }

    /// `ipo_last_searched = t`.
    fn set_last_searched(&mut self, t: i64) {
        *self.ipo.ipo_last_searched.get_mut(&mut self.p) = t;
    }
}

impl<'a> Match<'a> {
    /// The verdict of an outgoing packet.
    fn output(&self) -> Result<Option<PoolArc<Tdb>>, SpdError> {
        // If the packet is destined for the policy-specified gateway/endhost, and the socket
        // has the BYPASS option set, skip IPsec processing.
        let bypass = self.seclevel.is_some_and(|sl| bypassed(*sl))
            && (self.dignore || su_matches(&self.n.ipo_dst, &self.flow.sdst));

        // Do we have a cached entry? If so, check if it's still valid.
        let mut c = CacheHold::enter_valid(self.ipo);
        if bypass {
            return Ok(None);
        }

        // Check that the cached TDB (if present), is appropriate.
        match c.tdb().map(|tdb| !c.stale() && self.serves_output(tdb)) {
            Some(true) => return self.answer(&c),
            Some(false) => {
                c.forget();
                c.set_last_searched(0);
            }
            None => {}
        }

        let c = self.search(c);
        if c.tdb().is_some() {
            return self.answer(&c);
        }
        drop(c);

        // So, we don't have an SA -- just a policy.
        match self.n.ipo_type {
            IPSP_IPSEC_REQUIRE => match self.acquire() {
                Ok(()) => Err(SpdError::Drop),
                Err(_) => Err(SpdError::Errno(Errno::EACCES)),
            },
            IPSP_IPSEC_DONTACQ => Err(SpdError::Drop),
            IPSP_IPSEC_ACQUIRE => {
                let _ = self.acquire();
                ipsp_spd_inp(self.seclevel, None, self.want_tdb)
            }
            IPSP_IPSEC_USE => ipsp_spd_inp(self.seclevel, None, self.want_tdb),
            // Shouldn't ever get this far.
            _ => Err(SpdError::Errno(Errno::EINVAL)),
        }
    }

    /// The verdict of an incoming packet, `tdbin` the SA it came through.
    fn input(&self, tdbin: Option<&Tdb>) -> Result<Option<PoolArc<Tdb>>, SpdError> {
        // Special case for bundled IPcomp/ESP SAs: only the flows of IPcomp are loaded, while
        // `tdbin` is always the ESP SA, which input processing meets first. The policy is
        // checked against the IPcomp SA of its bundle.
        let sproto = |tdb: &Tdb| i32::from(tdb.n.get(self.net).tdb_sproto);
        let inner = tdbin
            .filter(|tdb| {
                i32::from(self.n.ipo_sproto) == IPPROTO_IPCOMP && sproto(tdb) == IPPROTO_ESP
            })
            .and_then(tdb_inext)
            .filter(|tdb| sproto(tdb) == IPPROTO_IPCOMP);
        let tdbin = inner.as_deref().or(tdbin);

        // Do we have a cached entry? If so, check if it's still valid.
        let mut c = CacheHold::enter_valid(self.ipo);
        if let Some(tdb) = tdbin {
            // Direct match in the cache.
            if c.tdb().is_some_and(|cached| core::ptr::eq(cached, tdb)) {
                return self.answer(&c);
            }
            // Match source/dest IDs.
            let ids = |ids| {
                let tdb_ids = tdb.n.get(self.net).tdb_ids.as_ref();
                tdb_ids.is_some_and(|tdb_ids| ipsp_ids_match(ids, tdb_ids))
            };
            if self.serves_input(tdb) && self.n.ipo_ids.as_ref().is_none_or(ids) {
                // Add it to the cache.
                if !tdb.has_flags(TDBF_DELETED) {
                    c.replace(PoolArc::from_ref(tdb));
                }
                return ipsp_spd_inp(self.seclevel, Some(tdb), self.want_tdb);
            }
        }

        // Check whether cached entry applies. We only need to check that the correct security
        // protocol and security gateway are set; IDs will be the same since the cached entry
        // is linked on this policy.
        let c = match c.tdb().map(|tdb| self.serves_input(tdb)) {
            Some(true) => c,
            applies => {
                if applies.is_some() {
                    c.forget();
                    c.set_last_searched(0);
                }
                // Find whether there exists an appropriate SA.
                self.search(c)
            }
        };

        // If appropriate SA exists, don't acquire another.
        let cached = c.tdb().is_some();
        match self.n.ipo_type {
            IPSP_IPSEC_REQUIRE if !cached => {
                drop(c);
                self.acquire().map_err(SpdError::Errno)?;
                Err(SpdError::Drop)
            }
            IPSP_IPSEC_REQUIRE | IPSP_IPSEC_DONTACQ => Err(SpdError::Drop),
            IPSP_IPSEC_ACQUIRE if !cached => {
                drop(c);
                let _ = self.acquire();
                ipsp_spd_inp(self.seclevel, None, self.want_tdb)
            }
            IPSP_IPSEC_ACQUIRE | IPSP_IPSEC_USE => self.answer(&c),
            // Shouldn't ever get this far.
            _ => Err(SpdError::Errno(Errno::EINVAL)),
        }
    }

    /// Whether the cached `tdb` is an SA for this packet to go out through.
    fn serves_output(&self, tdb: &Tdb) -> bool {
        let n = tdb.n.get(self.net);
        self.n.ipo_sproto == n.tdb_sproto
            && su_matches(self.gw, &n.tdb_dst)
            && ipsp_aux_match(
                self.net,
                tdb,
                self.ids,
                Some(&self.ipo.ipo_addr),
                Some(&self.ipo.ipo_mask),
            )
    }

    /// Whether `tdb` is of the security protocol and from the peer the policy names.
    fn serves_input(&self, tdb: &Tdb) -> bool {
        let n = tdb.n.get(self.net);
        self.n.ipo_sproto == n.tdb_sproto && su_matches(self.gw, &n.tdb_src)
    }

    /// Finds an appropriate SA from the existing ones for the policy to cache.
    ///
    /// If no SA has been added since the last time we did a lookup, there's no point searching
    /// for one. However, if the destination gateway is left unspecified (or is all-1's), always
    /// lookup since this is a generic-match rule (otherwise, we can have situations where SAs
    /// to some destinations exist but are not used, possibly leading to an explosion in the
    /// number of acquired SAs).
    fn search(&self, mut c: CacheHold<'a>) -> CacheHold<'a> {
        if !c.stale() {
            return c;
        }
        // "Touch" the entry.
        if !self.dignore {
            c.set_last_searched(getuptime());
        }
        // The search takes tdb_sadb_mtx, preserve lock order.
        drop(c);
        let find = if self.out { gettdbbydst } else { gettdbbysrc };
        let found = find(
            self.net,
            self.rdomain,
            self.gw,
            self.n.ipo_sproto,
            self.ids,
            Some(&self.ipo.ipo_addr),
            Some(&self.ipo.ipo_mask),
        );
        // What another CPU cached meanwhile goes.
        let mut c = CacheHold::enter(self.ipo);
        c.replace(found);
        c
    }

    /// The SA the policy caches is what the packet needs, if its socket agrees.
    fn answer(&self, c: &CacheHold<'_>) -> Result<Option<PoolArc<Tdb>>, SpdError> {
        ipsp_spd_inp(self.seclevel, c.tdb(), self.want_tdb)
    }

    /// Acquire SA through key management.
    fn acquire(&self) -> Result<(), Errno> {
        ipsp_acquire_sa(self.net, self.ipo, self.gw, self.laddr, &self.flow.dst)
    }
}

/// `ipsec_policy_pool`.
pub static IPSEC_POLICY_POOL: TypedPool<IpsecPolicy> = TypedPool::new();
/// `ipsec_acquire_pool`.
pub static IPSEC_ACQUIRE_POOL: TypedPool<IpsecAcquire> = TypedPool::new();
/// \[N\] `spd_tables`, `spd_table_max + 1` slots.
static SPD_TABLES: Guarded<Option<SpdTables>> = Guarded::new_net(None);
/// \[A\] `ipsec_acquire_head`: every pending acquire.
static IPSEC_ACQUIRE_HEAD: PinList<IpaNext> = PinList::new();

/// The pools of the policies and the acquires (`pfkey_init`'s two of its four,
/// `pfkeyv2.c:238-243`); a second call, a test's, keeps them.
pub fn spd_init() {
    for made in [
        IPSEC_POLICY_POOL.init_recorded(IPL_SOFTNET, 0, "ipsec policy"),
        IPSEC_ACQUIRE_POOL.init_recorded(IPL_SOFTNET, 0, "ipsec acquire"),
    ] {
        match made {
            Ok(()) | Err(Errno::EBUSY) => {}
            Err(e) => kpanic(format_args!("spd_init: {e:?}")),
        }
    }
}

/// The SPD of routing domain `rdomain`, if there is one.
fn spd_tree<W: Witness + ?Sized>(net: &W, rdomain: u32) -> Option<&SpdTree> {
    SPD_TABLES.get(net).as_ref()?.get(rdomain as usize)
}

/// As [`spd_tree`], to change it.
fn spd_tree_mut<'a>(net: &'a mut NetWriter<'_>, rdomain: u32) -> Option<&'a mut SpdTree> {
    SPD_TABLES.get_mut(net).as_mut()?.get_mut(rdomain as usize)
}

/// `spd_table_get`: the SPD of the routing domain of `rtableid`, if there is one.
pub fn spd_table_get<W: Witness + ?Sized>(net: &W, rtableid: u32) -> Option<&SpdTree> {
    // Nothing to ask the routing tables for while there is no flow anywhere.
    SPD_TABLES.get(net).as_ref()?;
    spd_tree(net, rtable_l2(rtableid))
}

/// `spd_table_add`: the SPD of the routing domain of `rtableid`, made if missing; `None` without
/// memory (`M_NOWAIT`), nothing changed.
pub fn spd_table_add<'a>(net: &'a mut NetWriter<'_>, rtableid: u32) -> Option<&'a mut SpdTree> {
    let rdomain = rtable_l2(rtableid) as usize;
    spd_tables_make(SPD_TABLES.get_mut(net), rdomain)
}

/// The tree of `rdomain`, `tables` grown to hold it.
fn spd_tables_make(tables: &mut Option<SpdTables>, rdomain: usize) -> Option<&mut SpdTree> {
    if tables.as_ref().is_none_or(|t| rdomain >= t.len()) {
        // The trees there are move into the longer array.
        let grown = MArray::new(M_RTABLE, M_NOWAIT, rdomain + 1, |i| {
            let empty = SpdTree::new(SEN_TYPE_OFF, M_RTABLE);
            match tables.as_mut().and_then(|t| t.get_mut(i)) {
                Some(rnh) => core::mem::replace(rnh, empty),
                None => empty,
            }
        })?;
        *tables = Some(grown);
    }

    let rnh = tables.as_mut()?.get_mut(rdomain)?;
    rnh.inithead().then_some(rnh)
}

/// `spd_table_walk`: calls `walker` on every policy of the SPD of `rtableid` until it refuses;
/// its answer. The walker has the witness, and may delete the policy it is shown; if it deletes
/// another it answers `EAGAIN`, "the tree changed", and the walk starts over.
pub fn spd_table_walk<W: Witness + ?Sized>(
    net: &mut W,
    rtableid: u32,
    mut walker: impl FnMut(&mut W, &PoolArc<IpsecPolicy>) -> Result<(), Errno>,
) -> Result<(), Errno> {
    let rdomain = rtable_l2(rtableid);
    loop {
        match spd_walktree(net, rdomain, &mut walker) {
            Err(Errno::EAGAIN) => {}
            r => return r,
        }
    }
}

/// `rn_walktree(rnh, walker, arg)` over the SPD of `rdomain`: the successor of a policy is
/// taken before the walker sees it.
fn spd_walktree<W: Witness + ?Sized>(
    net: &mut W,
    rdomain: u32,
    walker: &mut impl FnMut(&mut W, &PoolArc<IpsecPolicy>) -> Result<(), Errno>,
) -> Result<(), Errno> {
    let mut at = spd_tree(net, rdomain).and_then(SpdTree::first);
    while let Some(leaf) = at {
        let Some(rnh) = spd_tree(net, rdomain) else {
            break;
        };
        at = rnh.next(leaf);
        let Some(ipo) = rnh.get(leaf).cloned() else {
            break;
        };
        walker(net, &ipo)?;
    }
    Ok(())
}

/// `ipsp_spd_lookup`: lookup at the SPD based on the headers contained on the mbuf. `af` is the
/// protocol family of the header at the beginning of the mbuf, `hlen` the offset of the
/// transport protocol header, `tdbin` the SA an incoming packet came through, `seclevel` the
/// levels of its socket, `ipsecflowinfo_ids` the identities an outgoing one asks for.
///
/// - `Err(Drop)` (the C's `-EINVAL`): silently drop the packet;
/// - `Err(Errno)`: drop packet and return error;
/// - `Ok(None)`: no IPsec required on packet;
/// - `Ok(Some(tdb))`: do IPsec. Only if `want_tdb` (the C's `tdbout`), which no caller asks for
///   of an incoming packet.
#[allow(clippy::too_many_arguments, reason = "the C's argument list")]
pub fn ipsp_spd_lookup(
    net: &NetReader<'_>,
    m: &Mbuf,
    af: i32,
    hlen: i32,
    direction: u8,
    tdbin: Option<&Tdb>,
    seclevel: Option<&IpsecLevel>,
    want_tdb: bool,
    ipsecflowinfo_ids: Option<&IdsRef>,
) -> Result<Option<PoolArc<Tdb>>, SpdError> {
    let out = direction == IPSP_DIRECTION_OUT;

    // If there are no flows in place, there's no point continuing with the SPD lookup.
    if IPSEC_IN_USE.load(Ordering::Relaxed) == 0 {
        return ipsp_spd_inp(seclevel, None, want_tdb);
    }

    // If an input packet is destined to a BYPASS socket, just accept it.
    if direction == IPSP_DIRECTION_IN && seclevel.is_some_and(|sl| bypassed(*sl)) {
        return Ok(None);
    }

    let flow = spd_flow(m, af, hlen, direction).map_err(SpdError::Errno)?;

    // Actual SPD lookup.
    let rdomain = rtable_l2(m.m_pkthdr().ph_rtableid.get());
    let Some(ipo) = spd_table_get(net, rdomain).and_then(|rnh| rnh.matches(flow.dst.as_bytes()))
    else {
        // Return whatever the socket requirements are, there are no system-wide policies.
        return ipsp_spd_inp(seclevel, None, want_tdb);
    };
    let n = ipo.n.get(net);

    match n.ipo_type {
        // A flow that asked for IPsec before it was changed to this keeps its SA
        // (`## Deviations`).
        IPSP_PERMIT if want_tdb && ipo.has_cached_tdb() => {
            return ipsp_spd_inp(seclevel, CacheHold::enter(ipo).tdb(), want_tdb);
        }
        IPSP_PERMIT => return ipsp_spd_inp(seclevel, None, want_tdb),
        IPSP_DENY => return Err(SpdError::Errno(Errno::EHOSTUNREACH)),
        // Nothing more needed here.
        IPSP_IPSEC_USE | IPSP_IPSEC_ACQUIRE | IPSP_IPSEC_REQUIRE | IPSP_IPSEC_DONTACQ => {}
        _ => return Err(SpdError::Errno(Errno::EINVAL)),
    }

    // Check for non-specific destination in the policy. Likewise for source.
    let dignore = no_peer(&n.ipo_dst);
    let far = if out { &flow.sdst } else { &flow.ssrc };
    let policy = n.ipo_ids.as_ref();
    let found = Match {
        net,
        ipo,
        n,
        flow: &flow,
        rdomain,
        out,
        dignore,
        gw: if dignore { far } else { &n.ipo_dst },
        laddr: (!no_source(&n.ipo_src)).then_some(&n.ipo_src),
        ids: if out {
            ipsecflowinfo_ids.or(policy)
        } else {
            policy
        },
        seclevel,
        want_tdb,
    };
    if out {
        found.output()
    } else {
        found.input(tdbin)
    }
}

/// The flow of the packet `m` ([`ipsp_spd_lookup`]'s arguments). `EINVAL` for a packet shorter
/// than its headers, `EAFNOSUPPORT` for a family that is not IP.
fn spd_flow(m: &Mbuf, af: i32, hlen: i32, direction: u8) -> Result<Flow, Errno> {
    let mut dst = SockaddrEncap::new();
    let mut ssrc = SockaddrUnion::new();
    let mut sdst = SockaddrUnion::new();
    dst.set_sen_family(PF_KEY);
    dst.set_sen_len(SENT_LEN as u8);

    let len = usize::try_from(m.m_pkthdr().len.get()).unwrap_or(0);
    let hlen = usize::try_from(hlen).map_err(|_| Errno::EINVAL)?;

    if af == i32::from(AF_INET) {
        if hlen < size_of::<Ip>() || len < hlen {
            return Err(Errno::EINVAL);
        }
        dst.set_sen_direction(direction);
        dst.set_sen_type(SENT_IP4);

        let ip: [u8; size_of::<Ip>()] = copy_out(m, 0);
        let addr = |off| InAddr {
            s_addr: u32::from_ne_bytes(bytes_at(&ip, off)),
        };
        let (src, to) = (addr(offset_of!(Ip, ip_src)), addr(offset_of!(Ip, ip_dst)));
        let proto = ip[offset_of!(Ip, ip_p)];
        dst.set_sen_ip_src(src);
        dst.set_sen_ip_dst(to);
        dst.set_sen_proto(proto);

        let sin = |sin_addr| SockaddrIn {
            sin_len: size_of::<SockaddrIn>() as u8,
            sin_family: AF_INET,
            sin_addr,
            ..SockaddrIn::default()
        };
        ssrc.set_sin(&sin(src));
        sdst.set_sin(&sin(to));

        let (sport, dport) = flow_ports(m, len, hlen, proto)?;
        dst.set_sen_sport(sport);
        dst.set_sen_dport(dport);
    } else if af == i32::from(AF_INET6) {
        if hlen < size_of::<Ip6Hdr>() || len < hlen {
            return Err(Errno::EINVAL);
        }
        dst.set_sen_type(SENT_IP6);
        dst.set_sen_ip6_direction(direction);

        let ip6: [u8; size_of::<Ip6Hdr>()] = copy_out(m, 0);
        let src = In6Addr::new(bytes_at(&ip6, offset_of!(Ip6Hdr, ip6_src)));
        let to = In6Addr::new(bytes_at(&ip6, offset_of!(Ip6Hdr, ip6_dst)));
        // The first header after the IPv6 one, whatever it is: the C's.
        let proto = ip6[offset_of!(Ip6Hdr, ip6_nxt)];
        dst.set_sen_ip6_src(src);
        dst.set_sen_ip6_dst(to);
        dst.set_sen_ip6_proto(proto);

        for (su, addr) in [(&mut ssrc, &src), (&mut sdst, &to)] {
            let mut sin6 = SockaddrIn6 {
                sin6_len: size_of::<SockaddrIn6>() as u8,
                sin6_family: AF_INET6,
                ..SockaddrIn6::default()
            };
            in6_recoverscope(&mut sin6, addr);
            su.set_sin6(&sin6);
        }

        let (sport, dport) = flow_ports(m, len, hlen, proto)?;
        dst.set_sen_ip6_sport(sport);
        dst.set_sen_ip6_dport(dport);
    } else {
        return Err(Errno::EAFNOSUPPORT);
    }
    Ok(Flow { dst, ssrc, sdst })
}

/// The ports of a TCP or UDP packet of `len` bytes, in network order, which are the first two
/// 16-bit values of either header; 0 for any other protocol. `EINVAL` when the packet ends
/// before them.
fn flow_ports(m: &Mbuf, len: usize, hlen: usize, proto: u8) -> Result<(u16, u16), Errno> {
    if !matches!(i32::from(proto), IPPROTO_UDP | IPPROTO_TCP) {
        return Ok((0, 0));
    }
    // Make sure there's enough data in the packet.
    if len < hlen + 2 * size_of::<u16>() {
        return Err(Errno::EINVAL);
    }
    let [s0, s1, d0, d1] = copy_out(m, hlen);
    Ok((u16::from_ne_bytes([s0, s1]), u16::from_ne_bytes([d0, d1])))
}

/// `N` bytes of the packet from `off`, which the caller knows to be there.
fn copy_out<const N: usize>(m: &Mbuf, off: usize) -> [u8; N] {
    let mut b = [0; N];
    m_copydata(m, off as i32, &mut b);
    b
}

/// The `N` bytes of a header's member at `off`.
fn bytes_at<const N: usize>(header: &[u8], off: usize) -> [u8; N] {
    let mut b = [0; N];
    b.copy_from_slice(&header[off..off + N]);
    b
}

/// Whether a policy with gateway `dst` names no peer: any address, or all ones. One without a
/// gateway at all (no family) is not among them, as in the C (`## Deviations`).
fn no_peer(dst: &SockaddrUnion) -> bool {
    match dst.sa_family() {
        AF_INET => matches!(dst.sin_addr().s_addr, INADDR_ANY | INADDR_BROADCAST),
        AF_INET6 => {
            let addr = dst.sin6_addr();
            in6_is_addr_unspecified(&addr) || addr == IN6MASK128
        }
        _ => false,
    }
}

/// Whether a policy with local address `src` leaves it open. One without a local address at all
/// (a flow added without `local`: no family, no length) does not, as in the C: key management
/// is told that empty address, an `SADB_EXT_ADDRESS_SRC` of 8 bytes.
fn no_source(src: &SockaddrUnion) -> bool {
    match src.sa_family() {
        AF_INET => src.sin_addr().s_addr == INADDR_ANY,
        AF_INET6 => in6_is_addr_unspecified(&src.sin6_addr()),
        _ => false,
    }
}

/// Whether the socket is at `level` for ESP in both modes and for AH.
fn at_level(sl: IpsecLevel, level: i32) -> bool {
    [sl.sl_esp_trans, sl.sl_esp_network, sl.sl_auth]
        .into_iter()
        .all(|l| i32::from(l) == level)
}

/// Whether the socket has the `BYPASS` option set.
fn bypassed(sl: IpsecLevel) -> bool {
    at_level(sl, IPSEC_LEVEL_BYPASS)
}

/// The end of `SADB_X_ADDFLOW` for a new flow (`pfkeyv2.c:1991-2007`): `ipo` enters the SPD of
/// its routing domain, which owns it from here. `EEXIST` when the SPD has a policy of that flow
/// and mask, `ENOMEM` without memory (the C answers neither: its caller returns 0, 6d's
/// decision); `ipo` is dropped then.
pub fn ipsec_policy_insert(
    net: &mut NetWriter<'_>,
    ipo: PoolArc<IpsecPolicy>,
) -> Result<(), Errno> {
    let (addr, mask) = (ipo.ipo_addr, ipo.ipo_mask);
    let rnh = spd_table_add(net, ipo.ipo_rdomain).ok_or(Errno::ENOMEM)?;
    if rnh
        .add(addr.as_bytes(), Some(mask.as_bytes()), ipo)
        .is_err()
    {
        return Err(match rnh.lookup(addr.as_bytes(), Some(mask.as_bytes())) {
            Some(_) => Errno::EEXIST,
            None => Errno::ENOMEM,
        });
    }
    IPSEC_IN_USE.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

/// The end of `SADB_X_ADDFLOW` for a flow the SPD had (`pfkeyv2.c:2009`), whose configuration
/// the caller has just written: the next packet searches for an SA again. The SA that is cached
/// stays until then, as in the C.
pub fn ipsec_policy_changed(_net: &mut NetWriter<'_>, ipo: &PoolArc<IpsecPolicy>) {
    CacheHold::enter(ipo).set_last_searched(0);
}

/// `ipsec_delete_policy`: deletes the policy of `ipo`'s flow and mask from the SPD, with its
/// acquires. `ESRCH` when there is none. The policy is freed with its last handle, here unless
/// the caller or an acquire being looked at has one.
pub fn ipsec_delete_policy(net: &mut NetWriter<'_>, ipo: &IpsecPolicy) -> Result<(), Errno> {
    let ipo = spd_tree_mut(net, rtable_l2(ipo.ipo_rdomain))
        .and_then(|rnh| rnh.delete(ipo.ipo_addr.as_bytes(), Some(ipo.ipo_mask.as_bytes())))
        .ok_or(Errno::ESRCH)?;

    CacheHold::enter(&ipo).forget();

    let mut a = IPSEC_ACQUIRE_MTX.lock();
    while let Some(ipa) = ipo.ipo_acquires.first(&a).and_then(PoolArc::from_ref) {
        ipsp_unlink_acquire(&mut a, &ipa);
    }
    drop(a);

    IPSEC_IN_USE.fetch_sub(1, Ordering::Relaxed);
    Ok(())
}

/// `ipsp_delete_acquire_timer`: `ipsec_expire_acquire` seconds went by, whether key management
/// added an SA or not; a packet that finds none asks again.
fn ipsp_delete_acquire_timer(arg: &AnyArc) {
    let Some(ipa) = arg.downcast_ref::<IpsecAcquire>() else {
        kpanic(format_args!("ipsp_delete_acquire_timer: not an acquire"));
    };
    let ipo = ipsp_unlink_acquire(&mut IPSEC_ACQUIRE_MTX.lock(), ipa);
    // The last handle of a policy deleted meanwhile gives its identities back: not under the
    // mutex.
    drop(ipo);
}

/// `ipsp_delete_acquire_locked`: takes `ipa`, which the caller has a handle of, off its two
/// lists and stops its timeout; nothing when that was done already. The policy that wanted the
/// SA, for the caller to drop after the mutex.
fn ipsp_unlink_acquire(
    a: &mut MutexedGuard<'_, ()>,
    ipa: &IpsecAcquire,
) -> Option<PoolArc<IpsecPolicy>> {
    let ipo = ipa.ipa_policy.get_mut(a).take()?;
    IPSEC_ACQUIRE_HEAD.remove(a, ipa);
    ipo.ipo_acquires.remove(a, ipa);

    // A handler that runs already has a handle of its own, and will find the record unlinked.
    ipa.ipa_timeout.del();
    ipa.ipa_timeout.clear();

    // The lists' reference.
    drop(PoolArc::drop_parked(ipa));
    Some(ipo)
}

/// `ipsp_pending_acquire`: whether an SA to `gw` was asked for already on behalf of `ipo`.
/// XXX Need a better structure.
fn ipsp_pending_acquire(a: &MutexedGuard<'_, ()>, ipo: &IpsecPolicy, gw: &SockaddrUnion) -> bool {
    ipo.ipo_acquires
        .iter(a)
        .any(|ipa| su_matches(&ipa.ipa_addr, gw))
}

/// What key management is asked an SA for (`ipa_info`, `ipa_mask`): the policy's own flow,
/// with the addresses of the packet's, `ddst`, when the policy names no gateway. `None` for a
/// policy of no known family.
fn acquire_flow(
    ipo: &IpsecPolicy,
    no_gateway: bool,
    ddst: &SockaddrEncap,
) -> Option<(SockaddrEncap, SockaddrEncap)> {
    let (addr, omask) = (&ipo.ipo_addr, &ipo.ipo_mask);
    let mut info = SockaddrEncap::new();
    let mut mask = SockaddrEncap::new();
    for sen in [&mut info, &mut mask] {
        sen.set_sen_len(SENT_LEN as u8);
        sen.set_sen_family(PF_KEY);
        sen.set_sen_type(addr.sen_type());
    }

    // Just copy the right information.
    match addr.sen_type() {
        SENT_IP4 => {
            info.set_sen_direction(addr.sen_direction());
            mask.set_sen_direction(omask.sen_direction());

            if no_gateway {
                let host = InAddr {
                    s_addr: INADDR_BROADCAST,
                };
                info.set_sen_ip_src(ddst.sen_ip_src());
                mask.set_sen_ip_src(host);
                info.set_sen_ip_dst(ddst.sen_ip_dst());
                mask.set_sen_ip_dst(host);
            } else {
                info.set_sen_ip_src(addr.sen_ip_src());
                mask.set_sen_ip_src(omask.sen_ip_src());
                info.set_sen_ip_dst(addr.sen_ip_dst());
                mask.set_sen_ip_dst(omask.sen_ip_dst());
            }

            info.set_sen_proto(addr.sen_proto());
            mask.set_sen_proto(omask.sen_proto());

            if addr.sen_proto() != 0 {
                info.set_sen_sport(addr.sen_sport());
                mask.set_sen_sport(omask.sen_sport());
                info.set_sen_dport(addr.sen_dport());
                mask.set_sen_dport(omask.sen_dport());
            }
        }
        SENT_IP6 => {
            info.set_sen_ip6_direction(addr.sen_ip6_direction());
            mask.set_sen_ip6_direction(omask.sen_ip6_direction());

            if no_gateway {
                info.set_sen_ip6_src(ddst.sen_ip6_src());
                mask.set_sen_ip6_src(IN6MASK128);
                info.set_sen_ip6_dst(ddst.sen_ip6_dst());
                mask.set_sen_ip6_dst(IN6MASK128);
            } else {
                info.set_sen_ip6_src(addr.sen_ip6_src());
                mask.set_sen_ip6_src(omask.sen_ip6_src());
                info.set_sen_ip6_dst(addr.sen_ip6_dst());
                mask.set_sen_ip6_dst(omask.sen_ip6_dst());
            }

            info.set_sen_ip6_proto(addr.sen_ip6_proto());
            mask.set_sen_ip6_proto(omask.sen_ip6_proto());

            // The mask's protocol, not the flow's: the C's (`## Deviations`).
            if omask.sen_ip6_proto() != 0 {
                info.set_sen_ip6_sport(addr.sen_ip6_sport());
                mask.set_sen_ip6_sport(omask.sen_ip6_sport());
                info.set_sen_ip6_dport(addr.sen_ip6_dport());
                mask.set_sen_ip6_dport(omask.sen_ip6_dport());
            }
        }
        _ => return None,
    }
    Some((info, mask))
}

/// `ipsp_acquire_sa`: signals key management that `ipo` needs an SA to `gw` for the flow
/// `ddst`, from `laddr` if the policy says; once, until `ipsec_expire_acquire` seconds go by or
/// the policy is deleted. `ENOMEM`, or what the message's sending failed with.
///
/// XXX For outgoing policies, we could try to hold on to the mbuf.
pub fn ipsp_acquire_sa(
    net: &NetReader<'_>,
    ipo: &PoolArc<IpsecPolicy>,
    gw: &SockaddrUnion,
    laddr: Option<&SockaddrUnion>,
    ddst: &SockaddrEncap,
) -> Result<(), Errno> {
    let no_gateway = ipsp_is_unspecified(&ipo.n.get(net).ipo_dst);

    let mut a = IPSEC_ACQUIRE_MTX.lock();
    // Check whether request has been made already.
    if ipsp_pending_acquire(&a, ipo, gw) {
        return Ok(());
    }
    let Some((info, mask)) = acquire_flow(ipo, no_gateway, ddst) else {
        return Ok(());
    };

    // Add request in cache and proceed.
    let ipa = IPSEC_ACQUIRE_POOL
        .get_homed(PR_NOWAIT, || IpsecAcquire::new(*gw, info, mask))
        .ok_or(Errno::ENOMEM)?;
    let timeout = project(ipa.as_pin(), |ipa| &ipa.ipa_timeout);
    timeout.set_shared(
        ipsp_delete_acquire_timer,
        PoolArc::erase(ipa.clone()),
        KCLOCK_NONE,
        0,
    );
    timeout.add_sec(IPSEC_EXPIRE_ACQUIRE.load(Ordering::Relaxed));
    PoolArc::park(&ipa);
    IPSEC_ACQUIRE_HEAD.insert_tail(&mut a, ipa.as_pin());
    ipo.ipo_acquires.insert_tail(&mut a, ipa.as_pin());
    *ipa.ipa_policy.get_mut(&mut a) = Some(ipo.clone());
    drop(a);

    // PF_KEYv2 notification message. SADB_X_ASKPOLICY, which names the number, takes the
    // exclusive net lock (pfkeyv2.c:1574), so nobody looks for it before it is stored.
    let mut seq = 0;
    let sent = key_events().acquire(net, ipo, gw, laddr, &mut seq, ddst);
    *ipa.ipa_seq.get_mut(&mut IPSEC_ACQUIRE_MTX.lock()) = seq;
    sent
}

/// `ipsp_spd_inp`: deals with PCB security requirements: `tdb`, with a reference, if the caller
/// wants it. Of the levels of a socket only `IPSEC_LEVEL_BYPASS` and `IPSEC_LEVEL_AVAIL` are
/// supported; a packet of any other is dropped.
fn ipsp_spd_inp(
    seclevel: Option<&IpsecLevel>,
    tdb: Option<&Tdb>,
    want_tdb: bool,
) -> Result<Option<PoolArc<Tdb>>, SpdError> {
    if seclevel.is_some_and(|sl| !bypassed(*sl) && !at_level(*sl, IPSEC_LEVEL_AVAIL)) {
        return Err(SpdError::Drop); // Silently drop packet.
    }
    let Some(tdb) = tdb.filter(|_| want_tdb) else {
        return Ok(None);
    };
    // `Ok(None)` for an SA there is would send in the clear a packet that needs it.
    let Some(tdb) = PoolArc::from_ref(tdb) else {
        kpanic(format_args!("ipsp_spd_inp: a tdb of no pool"));
    };
    Ok(Some(tdb))
}

/// `ipsec_get_acquire`: the pending acquire of sequence number `seq` and the policy that wants
/// it, each with a handle: the timer may give up on it at any time.
/// XXX Need to use a better data structure.
pub fn ipsec_get_acquire<W: Witness + ?Sized>(
    net: &W,
    seq: u32,
) -> Option<(PoolArc<IpsecAcquire>, PoolArc<IpsecPolicy>)> {
    let _ = SPD_TABLES.get(net); // NET_ASSERT_LOCKED()

    let a = IPSEC_ACQUIRE_MTX.lock();
    let ipa = IPSEC_ACQUIRE_HEAD
        .iter(&a)
        .find(|ipa| *ipa.ipa_seq.get(&a) == seq)?;
    Some((PoolArc::from_ref(ipa)?, ipa.ipa_policy.get(&a).clone()?))
}

/// The database as after [`spd_init`], for the tests (testing.md): the trees, the policies and
/// the acquires an earlier test left are unlinked and forgotten, never freed.
#[cfg(test)]
pub(crate) fn spd_test_reset() {
    let mut a = IPSEC_ACQUIRE_MTX.lock();
    while let Some(ipa) = IPSEC_ACQUIRE_HEAD.first(&a).and_then(PoolArc::from_ref) {
        core::mem::forget(ipsp_unlink_acquire(&mut a, &ipa));
        core::mem::forget(ipa);
    }
    drop(a);

    let w = hal::sync::netlock::NETLOCK.write();
    if let Some(held) = hal::sync::netlock::NetHeld::of(&w) {
        core::mem::forget(SPD_TABLES.get_mut(&mut held.writer()).take());
    }
    IPSEC_IN_USE.store(0, Ordering::Relaxed);
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::sync::{MutexGuard, PoisonError};
    use std::vec;
    use std::vec::Vec;

    use hal::mem::malloc::M_WAITOK;
    use hal::mem::pool::PR_WAITOK;
    use hal::sync::netlock::{NETLOCK, NetHeld};
    use sysdefs::base::endian::htons;
    use sysdefs::netinet::in_::{IPPROTO_AH, IPPROTO_ICMP, IPSEC_LEVEL_REQUIRE};
    use sysdefs::netinet::ip_ipsp::{IPSP_IDENTITY_FQDN, XF_ESP};

    use super::*;
    use crate::net::mbuf::{MBUFPL, MTAGPL, MbufBox, m_devget};
    use crate::netinet::ip_ipsp::testipsec::{
        self, acquired, on_acquire, put, sa, sa_of_no_pool, su,
    };
    use crate::netinet::ip_ipsp::{
        IpsecId, IpsecIdsNew, IpsecInit, IpsecXform, TDB_POOL, TdbN, gettdb, ipsp_ids_insert,
        puttdb, tdb_alloc, tdb_bundle, tdb_delete,
    };
    use crate::testutil::{self, fail_pool, malloc_out};
    use crate::time::timeout;

    /// The host a packet comes from, 10.1.0.1, and the one it goes to, 10.2.0.1.
    const SRC: u32 = 0x0a01_0001;
    const DST: u32 = 0x0a02_0001;
    /// This end of the tunnel, 192.0.2.1, and the other, 192.0.2.2.
    const HERE: u32 = 0xc000_0201;
    const PEER: u32 = 0xc000_0202;
    const IN: u8 = IPSP_DIRECTION_IN;
    const OUT: u8 = IPSP_DIRECTION_OUT;
    const INET: i32 = AF_INET as i32;
    const INET6: i32 = AF_INET6 as i32;

    /// The wheel is the process's, and tests of others look whether it is empty: these arm
    /// timeouts, so they take its lock, first as everybody does; then the mbufs' memory, then
    /// IPsec's turn.
    fn setup() -> [MutexGuard<'static, ()>; 3] {
        testipsec::clock();
        let wheel = timeout::tests::LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        timeout::startup(100, 10_000, 10_000_000);
        let memory = crate::net::mbuf::tests::setup();
        [testipsec::setup(), memory, wheel]
    }

    /// `f` with the exclusive net lock's writer.
    fn net<R>(f: impl FnOnce(&mut NetWriter<'_>) -> R) -> R {
        let w = NETLOCK.write();
        let held = NetHeld::of(&w).unwrap();
        f(&mut held.writer())
    }

    /// `f` with a shared holder's reader.
    fn shared<R>(f: impl FnOnce(&mut NetReader<'_>) -> R) -> R {
        let r = NETLOCK.read();
        let held = NetHeld::of(&r).unwrap();
        f(&mut held.reader())
    }

    /// The SAs, policies, acquires, mbufs and packet tags out. A test compares them with
    /// what was out before it: other modules' tests leave mbufs on queues of the process.
    fn nout() -> [u64; 5] {
        [
            TDB_POOL.nout(),
            IPSEC_POLICY_POOL.nout(),
            IPSEC_ACQUIRE_POOL.nout(),
            MBUFPL.nout(),
            MTAGPL.nout(),
        ]
    }

    /// An IPv4 packet of `proto` with `payload` after its header.
    fn packet(src: u32, dst: u32, proto: i32, payload: &[u8]) -> MbufBox {
        let mut b = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, proto as u8, 0, 0];
        b.extend_from_slice(&src.to_be_bytes());
        b.extend_from_slice(&dst.to_be_bytes());
        b.extend_from_slice(payload);
        m_devget(&b, 0).unwrap()
    }

    /// An IPv6 packet, as [`packet`].
    fn packet6(src: [u8; 16], dst: [u8; 16], proto: i32, payload: &[u8]) -> MbufBox {
        let mut b = vec![0x60, 0, 0, 0, 0, payload.len() as u8, proto as u8, 64];
        b.extend_from_slice(&src);
        b.extend_from_slice(&dst);
        b.extend_from_slice(payload);
        m_devget(&b, 0).unwrap()
    }

    fn in_addr(a: u32) -> InAddr {
        InAddr {
            s_addr: u32::from_ne_bytes(a.to_be_bytes()),
        }
    }

    /// The flow of any protocol between the `/len` networks of `src` and `dst`, and its mask,
    /// as `import_flow` makes them.
    fn flow_of(dir: u8, src: u32, dst: u32, len: u32) -> (SockaddrEncap, SockaddrEncap) {
        let net = u32::MAX << (32 - len);
        let mut sen = [SockaddrEncap::new(); 2];
        let parts = [(dir, src & net, dst & net), (0xff, net, net)];
        for (sen, (dir, src, dst)) in sen.iter_mut().zip(parts) {
            sen.set_sen_len(SENT_LEN as u8);
            sen.set_sen_family(PF_KEY);
            sen.set_sen_type(SENT_IP4);
            sen.set_sen_direction(dir);
            sen.set_sen_ip_src(in_addr(src));
            sen.set_sen_ip_dst(in_addr(dst));
        }
        (sen[0], sen[1])
    }

    /// The flow between the two networks, 10.1/16 and 10.2/16.
    fn flow(dir: u8) -> (SockaddrEncap, SockaddrEncap) {
        flow_of(dir, SRC, DST, 16)
    }

    /// A policy of `flow` for ESP to `gw`, on no tree.
    fn policy_of(
        flow: (SockaddrEncap, SockaddrEncap),
        ty: u8,
        gw: SockaddrUnion,
    ) -> PoolArc<IpsecPolicy> {
        policy_in(0, flow, ty, gw)
    }

    /// As [`policy_of`], of routing domain `rdomain`.
    fn policy_in(
        rdomain: u32,
        (addr, mask): (SockaddrEncap, SockaddrEncap),
        ty: u8,
        gw: SockaddrUnion,
    ) -> PoolArc<IpsecPolicy> {
        let n = IpoN {
            ipo_src: su(HERE),
            ipo_dst: gw,
            ipo_flags: 0,
            ipo_type: ty,
            ipo_sproto: IPPROTO_ESP as u8,
            ipo_ids: None,
        };
        IPSEC_POLICY_POOL
            .get_homed(PR_WAITOK, || IpsecPolicy::new(addr, mask, rdomain, n))
            .unwrap()
    }

    /// A policy of [`flow`] with [`PEER`], in the SPD.
    fn policy(net: &mut NetWriter<'_>, ty: u8, dir: u8) -> PoolArc<IpsecPolicy> {
        let ipo = policy_of(flow(dir), ty, su(PEER));
        assert_eq!(ipsec_policy_insert(net, ipo.clone()), Ok(()));
        ipo
    }

    /// The SA with [`PEER`] for direction `dir`, on the tables.
    fn sa_for(net: &mut NetWriter<'_>, spi: u32, dir: u8) -> PoolArc<Tdb> {
        match dir {
            OUT => put(net, spi, HERE, PEER, IPPROTO_ESP),
            _ => put(net, spi, PEER, HERE, IPPROTO_ESP),
        }
    }

    /// `ipo` searched for an SA a second after the last one was added: what it caches is good
    /// and, if nothing, there is nothing to look for. (A lookup marks it with the uptime, which
    /// in a host test does not pass: every search is made in the second of the last addition.)
    fn searched(ipo: &PoolArc<IpsecPolicy>) {
        let after = IPSEC_LAST_ADDED.load(Ordering::Relaxed) + 1;
        CacheHold::enter(ipo).set_last_searched(after);
    }

    /// Takes the SA out of `ipo`, as a packet through another one does.
    fn uncache(ipo: &PoolArc<IpsecPolicy>) {
        CacheHold::enter(ipo).forget();
    }

    fn last_searched(ipo: &PoolArc<IpsecPolicy>) -> i64 {
        *ipo.ipo_last_searched.get(&IPO_TDB_MTX.lock())
    }

    fn level(l: i32) -> IpsecLevel {
        IpsecLevel {
            sl_auth: l as u8,
            sl_esp_trans: l as u8,
            sl_esp_network: l as u8,
            sl_ipcomp: 0,
        }
    }

    type Verdict = Result<Option<PoolArc<Tdb>>, SpdError>;

    /// The lookup of the packet between the two hosts, as its callers make it: only for an
    /// outgoing one is the SA wanted.
    fn lookup(
        dir: u8,
        tdbin: Option<&Tdb>,
        sl: Option<IpsecLevel>,
        ids: Option<&IdsRef>,
    ) -> Verdict {
        let m = packet(SRC, DST, IPPROTO_ICMP, &[8, 0, 0, 0]);
        shared(|net| ipsp_spd_lookup(net, &m, INET, 20, dir, tdbin, sl.as_ref(), dir == OUT, ids))
    }

    /// `n`o IPsec, an `s`A, a silent `d`rop, or the errno.
    fn letter(v: &Verdict) -> char {
        match v {
            Ok(None) => 'n',
            Ok(Some(_)) => 's',
            Err(SpdError::Drop) => 'd',
            Err(SpdError::Errno(Errno::EHOSTUNREACH)) => 'h',
            Err(SpdError::Errno(Errno::EINVAL)) => 'i',
            Err(SpdError::Errno(Errno::EACCES)) => 'a',
            Err(SpdError::Errno(Errno::ENOMEM)) => 'm',
            Err(SpdError::Errno(_)) => '?',
        }
    }

    /// The SA `ipo` caches.
    fn cached(ipo: &PoolArc<IpsecPolicy>) -> Option<PoolArc<Tdb>> {
        CacheHold::enter(ipo).tdb().and_then(PoolArc::from_ref)
    }

    fn same(a: Option<&PoolArc<Tdb>>, b: &PoolArc<Tdb>) -> bool {
        a.is_some_and(|a| PoolArc::ptr_eq(a, b))
    }

    /// The acquires of `ipo`.
    fn pending(ipo: &PoolArc<IpsecPolicy>) -> Vec<PoolArc<IpsecAcquire>> {
        let a = IPSEC_ACQUIRE_MTX.lock();
        ipo.ipo_acquires
            .iter(&a)
            .filter_map(PoolArc::from_ref)
            .collect()
    }

    /// The timeout's argument, for the handler called by hand: the handle the wheel holds
    /// while it runs.
    fn arg(ipa: &PoolArc<IpsecAcquire>) -> AnyArc {
        PoolArc::erase(ipa.clone())
    }

    fn ids(local: &[u8], remote: &[u8]) -> IdsRef {
        let pair = IpsecIdsNew {
            id_local: IpsecId::new(IPSP_IDENTITY_FQDN, local, M_WAITOK).unwrap(),
            id_remote: IpsecId::new(IPSP_IDENTITY_FQDN, remote, M_WAITOK).unwrap(),
        };
        ipsp_ids_insert(pair, M_WAITOK).unwrap()
    }

    /// The IPv6 address 2001:db8:`net`::`host`.
    fn a6(net: u8, host: u8) -> [u8; 16] {
        let mut a = [0; 16];
        a[..6].copy_from_slice(&[0x20, 1, 0xd, 0xb8, 0, net]);
        a[15] = host;
        a
    }

    /// The address `a` as a `sockaddr_in6`.
    fn su6(a: [u8; 16]) -> SockaddrUnion {
        SockaddrUnion::from_sin6(&SockaddrIn6 {
            sin6_len: 28,
            sin6_family: AF_INET6,
            sin6_addr: In6Addr::new(a),
            ..SockaddrIn6::default()
        })
    }

    /// The flow of any protocol from the /48 of `a6(1, _)` to the one of `a6(2, _)`.
    fn flow6(dir: u8) -> (SockaddrEncap, SockaddrEncap) {
        let mut slash48 = [0; 16];
        slash48[..6].fill(0xff);
        let mut sen = [SockaddrEncap::new(); 2];
        let parts = [(dir, a6(1, 0), a6(2, 0)), (0xff, slash48, slash48)];
        for (sen, (dir, src, dst)) in sen.iter_mut().zip(parts) {
            sen.set_sen_len(SENT_LEN as u8);
            sen.set_sen_family(PF_KEY);
            sen.set_sen_type(SENT_IP6);
            sen.set_sen_ip6_direction(dir);
            sen.set_sen_ip6_src(In6Addr::new(src));
            sen.set_sen_ip6_dst(In6Addr::new(dst));
        }
        (sen[0], sen[1])
    }

    /// An ESP SA of IPv6 on the tables.
    fn put6(net: &mut NetWriter<'_>, spi: u32, src: [u8; 16], dst: [u8; 16]) -> PoolArc<Tdb> {
        let t = sa(net, spi, su6(src), su6(dst), IPPROTO_ESP);
        puttdb(net, &t);
        t
    }

    /// The lookup of `m`, whose header has `hlen` bytes.
    fn lookup_of(
        m: &MbufBox,
        (af, hlen): (i32, i32),
        dir: u8,
        tdbin: Option<&Tdb>,
        sl: Option<IpsecLevel>,
    ) -> Verdict {
        shared(|net| ipsp_spd_lookup(net, m, af, hlen, dir, tdbin, sl.as_ref(), dir == OUT, None))
    }

    /// Writes a policy's configuration.
    fn change(net: &mut NetWriter<'_>, ipo: &PoolArc<IpsecPolicy>, f: impl FnOnce(&mut IpoN)) {
        f(ipo.n.get_mut(net));
    }

    #[test]
    fn a_flow_is_compared_from_its_type() {
        let mut sen = SockaddrEncap::new();
        sen.set_sen_len(0xff);
        sen.set_sen_family(0xff);
        assert!(sen.as_bytes()[..SEN_TYPE_OFF].iter().all(|b| *b == 0xff));
        sen.set_sen_type(0xffff);
        assert!(
            sen.as_bytes()[..SEN_TYPE_OFF + 2]
                .iter()
                .all(|b| *b == 0xff)
        );
        assert!(sen.as_bytes()[SEN_TYPE_OFF + 2..].iter().all(|b| *b == 0));
    }

    #[test]
    fn the_flow_of_an_ipv4_packet() {
        let _t = setup();
        let ports = [0x12, 0x34, 0x00, 0x35, 9, 9, 9, 9];
        for (proto, sport, dport) in [
            (IPPROTO_UDP, 0x1234, 53),
            (IPPROTO_TCP, 0x1234, 53),
            (IPPROTO_ICMP, 0, 0),
            (IPPROTO_ESP, 0, 0),
        ] {
            let m = packet(SRC, DST, proto, &ports);
            let f = spd_flow(&m, INET, 20, OUT).unwrap();
            let sen = &f.dst;
            assert_eq!((sen.sen_len(), sen.sen_family()), (48, PF_KEY));
            assert_eq!((sen.sen_type(), sen.sen_direction()), (SENT_IP4, OUT));
            assert_eq!(sen.sen_ip_src().s_addr, in_addr(SRC).s_addr);
            assert_eq!(sen.sen_ip_dst().s_addr, in_addr(DST).s_addr);
            assert_eq!(sen.sen_proto(), proto as u8);
            assert_eq!(sen.sen_sport(), htons(sport));
            assert_eq!(sen.sen_dport(), htons(dport));
            assert_eq!((f.ssrc, f.sdst), (su(SRC), su(DST)));
        }
        // Options: the ports are after them.
        let m = packet(SRC, DST, IPPROTO_UDP, &[1, 1, 1, 1, 0, 7, 0, 9]);
        let f = spd_flow(&m, INET, 24, IN).unwrap();
        assert_eq!((f.dst.sen_sport(), f.dst.sen_dport()), (htons(7), htons(9)));
    }

    #[test]
    fn the_flow_of_an_ipv6_packet() {
        let _t = setup();
        let far = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5];
        // fe80::1%3, as the packet of an interface has it inside the kernel.
        let mut near = [0; 16];
        (near[0], near[1], near[3], near[15]) = (0xfe, 0x80, 3, 1);
        let m = packet6(near, far, IPPROTO_TCP, &[0, 22, 0x80, 0]);
        let f = spd_flow(&m, INET6, 40, IN).unwrap();
        assert_eq!(f.dst.sen_type(), SENT_IP6);
        assert_eq!(f.dst.sen_ip6_direction(), IN);
        assert_eq!(f.dst.sen_ip6_src().s6_addr, near);
        assert_eq!(f.dst.sen_ip6_dst().s6_addr, far);
        assert_eq!(f.dst.sen_ip6_proto(), IPPROTO_TCP as u8);
        assert_eq!(f.dst.sen_ip6_sport(), htons(22));
        assert_eq!(f.dst.sen_ip6_dport(), htons(0x8000));

        // The addresses SAs are looked up by have the scope apart.
        let ssrc = f.ssrc.sin6();
        assert_eq!((ssrc.sin6_len, ssrc.sin6_family), (28, AF_INET6));
        assert_eq!(ssrc.sin6_scope_id, 3);
        near[3] = 0;
        assert_eq!(ssrc.sin6_addr.s6_addr, near);
        assert_eq!(f.sdst.sin6().sin6_scope_id, 0);
        assert_eq!(f.sdst.sin6().sin6_addr.s6_addr, far);

        // An extension header is the protocol, and has no ports (the C's).
        let m = packet6(far, far, 0, &[6, 0, 0, 22, 0, 22, 0, 0]);
        let f = spd_flow(&m, INET6, 40, IN).unwrap();
        assert_eq!((f.dst.sen_ip6_proto(), f.dst.sen_ip6_sport()), (0, 0));
    }

    #[test]
    fn a_packet_shorter_than_its_headers_is_refused() {
        let _t = setup();
        let of = |m: &MbufBox, af, hlen| spd_flow(m, af, hlen, OUT).err();
        let udp = packet(SRC, DST, IPPROTO_UDP, &[0, 1, 0, 2]);
        assert_eq!(of(&udp, INET, 20), None);
        assert_eq!(of(&udp, INET, 19), Some(Errno::EINVAL));
        assert_eq!(of(&udp, INET, 21), Some(Errno::EINVAL), "no room for ports");
        assert_eq!(of(&udp, INET, 25), Some(Errno::EINVAL), "past the packet");
        assert_eq!(of(&udp, INET, -1), Some(Errno::EINVAL));
        assert_eq!(of(&udp, INET, i32::MAX), Some(Errno::EINVAL));
        assert_eq!(of(&udp, INET6, 24), Some(Errno::EINVAL));
        assert_eq!(of(&udp, INET6, 40), Some(Errno::EINVAL));
        assert_eq!(of(&udp, 0, 20), Some(Errno::EAFNOSUPPORT));
        let icmp = packet(SRC, DST, IPPROTO_ICMP, &[]);
        assert_eq!(of(&icmp, INET, 20), None, "a header alone");
        let short = packet(SRC, DST, IPPROTO_TCP, &[0, 1, 0]);
        assert_eq!(of(&short, INET, 20), Some(Errno::EINVAL));

        // Whatever the lengths, never a read past the packet.
        let mut x = 0x9e37_79b9_7f4a_7c15_u64;
        for _ in 0..20_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let len = 1 + (x % 64) as usize;
            let hlen = ((x >> 8) % 80) as i32 - 8;
            let mut b = vec![0_u8; len];
            for (i, b) in b.iter_mut().enumerate() {
                *b = (x >> (i % 56)) as u8;
            }
            if let Some(proto) = b.get_mut(9) {
                *proto = IPPROTO_UDP as u8;
            }
            let m = m_devget(&b, 0).unwrap();
            for af in [INET, INET6] {
                if spd_flow(&m, af, hlen, IN).is_ok() {
                    assert!(hlen >= if af == INET { 20 } else { 40 });
                    assert!(hlen as usize <= len);
                }
            }
        }
    }

    /// Which SA a case of the matrix has.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Has {
        /// None.
        No,
        /// One on the tables.
        Sa,
        /// One the packet came through.
        In,
    }

    #[test]
    fn the_verdict_is_the_c_s_for_every_type_direction_and_level() {
        const UNKNOWN: u8 = 9;
        let _t = setup();
        let before = nout();
        let levels = [
            None,
            Some(level(IPSEC_LEVEL_BYPASS)),
            Some(level(IPSEC_LEVEL_AVAIL)),
            Some(level(IPSEC_LEVEL_REQUIRE)),
        ];
        // ip_spd.c:141-658: the verdict of each level, and how many SAs were asked for.
        let table = [
            (OUT, Has::No, IPSP_IPSEC_USE, "nnnd", [0, 0, 0, 0]),
            (OUT, Has::No, IPSP_IPSEC_ACQUIRE, "nnnd", [1, 1, 1, 1]),
            (OUT, Has::No, IPSP_IPSEC_REQUIRE, "dddd", [1, 1, 1, 1]),
            (OUT, Has::No, IPSP_IPSEC_DONTACQ, "dddd", [0, 0, 0, 0]),
            (OUT, Has::No, IPSP_PERMIT, "nnnd", [0, 0, 0, 0]),
            (OUT, Has::No, IPSP_DENY, "hhhh", [0, 0, 0, 0]),
            (OUT, Has::No, UNKNOWN, "iiii", [0, 0, 0, 0]),
            (OUT, Has::Sa, IPSP_IPSEC_USE, "sssd", [0, 0, 0, 0]),
            (OUT, Has::Sa, IPSP_IPSEC_ACQUIRE, "sssd", [0, 0, 0, 0]),
            (OUT, Has::Sa, IPSP_IPSEC_REQUIRE, "sssd", [0, 0, 0, 0]),
            (OUT, Has::Sa, IPSP_IPSEC_DONTACQ, "sssd", [0, 0, 0, 0]),
            (OUT, Has::Sa, IPSP_PERMIT, "nnnd", [0, 0, 0, 0]),
            (OUT, Has::Sa, IPSP_DENY, "hhhh", [0, 0, 0, 0]),
            (OUT, Has::Sa, UNKNOWN, "iiii", [0, 0, 0, 0]),
            (IN, Has::No, IPSP_IPSEC_USE, "nnnd", [0, 0, 0, 0]),
            (IN, Has::No, IPSP_IPSEC_ACQUIRE, "nnnd", [1, 0, 1, 1]),
            (IN, Has::No, IPSP_IPSEC_REQUIRE, "dndd", [1, 0, 1, 1]),
            (IN, Has::No, IPSP_IPSEC_DONTACQ, "dndd", [0, 0, 0, 0]),
            (IN, Has::No, IPSP_PERMIT, "nnnd", [0, 0, 0, 0]),
            (IN, Has::No, IPSP_DENY, "hnhh", [0, 0, 0, 0]),
            (IN, Has::No, UNKNOWN, "inii", [0, 0, 0, 0]),
            (IN, Has::Sa, IPSP_IPSEC_USE, "nnnd", [0, 0, 0, 0]),
            (IN, Has::Sa, IPSP_IPSEC_ACQUIRE, "nnnd", [0, 0, 0, 0]),
            (IN, Has::Sa, IPSP_IPSEC_REQUIRE, "dndd", [0, 0, 0, 0]),
            (IN, Has::Sa, IPSP_IPSEC_DONTACQ, "dndd", [0, 0, 0, 0]),
            (IN, Has::In, IPSP_IPSEC_USE, "nnnd", [0, 0, 0, 0]),
            (IN, Has::In, IPSP_IPSEC_ACQUIRE, "nnnd", [0, 0, 0, 0]),
            (IN, Has::In, IPSP_IPSEC_REQUIRE, "nnnd", [0, 0, 0, 0]),
            (IN, Has::In, IPSP_IPSEC_DONTACQ, "nnnd", [0, 0, 0, 0]),
            (IN, Has::In, IPSP_PERMIT, "nnnd", [0, 0, 0, 0]),
            (IN, Has::In, IPSP_DENY, "hnhh", [0, 0, 0, 0]),
            (IN, Has::In, UNKNOWN, "inii", [0, 0, 0, 0]),
        ];
        for (dir, has, ty, verdicts, asked) in table {
            for (i, sl) in levels.into_iter().enumerate() {
                let case = std::format!("{dir} {has:?} {ty} {sl:?}");
                let (ipo, tdb) = net(|net| {
                    let tdb = (has != Has::No).then(|| sa_for(net, 1, dir));
                    (policy(net, ty, dir), tdb)
                });
                let tdbin = tdb.as_ref().filter(|_| has == Has::In);
                let want = verdicts.as_bytes()[i] as char;
                // The second packet finds what the first left cached, or asked for.
                for pass in ["first", "second"] {
                    let v = lookup(dir, tdbin.map(|t| &**t), sl, None);
                    assert_eq!(letter(&v), want, "{case}, {pass}");
                    if let Ok(Some(t)) = &v {
                        assert!(same(tdb.as_ref(), t), "{case}");
                    }
                    let looked_for = matches!(
                        ty,
                        IPSP_IPSEC_USE
                            | IPSP_IPSEC_ACQUIRE
                            | IPSP_IPSEC_REQUIRE
                            | IPSP_IPSEC_DONTACQ
                    ) && !(dir == IN && i == 1);
                    let kept = tdb.as_ref().filter(|_| looked_for);
                    assert_eq!(cached(&ipo).is_some(), kept.is_some(), "{case}");
                    let n = pending(&ipo).len();
                    assert_eq!(n, asked[i], "{case}, {pass}");
                    searched(&ipo);
                }
                assert_eq!(acquired().len(), asked[i], "{case}: asked for once");
                net(|net| {
                    if let Some(t) = &tdb {
                        tdb_delete(net, t);
                    }
                    assert_eq!(ipsec_delete_policy(net, &ipo), Ok(()));
                });
                drop((ipo, tdb));
                assert_eq!(nout(), before, "{case}");
            }
        }
        assert_eq!(IPSEC_IN_USE.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn without_a_flow_only_the_socket_decides() {
        let _t = setup();
        let ask = |dir, sl| letter(&lookup(dir, None, sl, None));
        for (sl, want) in [
            (None, 'n'),
            (Some(level(IPSEC_LEVEL_BYPASS)), 'n'),
            (Some(level(IPSEC_LEVEL_AVAIL)), 'n'),
            (Some(level(IPSEC_LEVEL_REQUIRE)), 'd'),
            // One level at another than the rest, whichever it is.
            (
                Some(IpsecLevel {
                    sl_auth: 0,
                    ..level(IPSEC_LEVEL_AVAIL)
                }),
                'd',
            ),
            (
                Some(IpsecLevel {
                    sl_esp_trans: 0,
                    ..level(IPSEC_LEVEL_AVAIL)
                }),
                'd',
            ),
            (
                Some(IpsecLevel {
                    sl_esp_network: 1,
                    ..level(IPSEC_LEVEL_BYPASS)
                }),
                'd',
            ),
        ] {
            assert_eq!((ask(OUT, sl), ask(IN, sl)), (want, want), "{sl:?}");
        }
        // The packet is not even read while there is no flow anywhere, nor for a BYPASS
        // socket's input.
        let short = m_devget(&[0; 4], 0).unwrap();
        let of = |dir, sl: Option<IpsecLevel>| {
            letter(&shared(|net| {
                ipsp_spd_lookup(net, &short, INET, 20, dir, None, sl.as_ref(), true, None)
            }))
        };
        assert_eq!((of(OUT, None), of(IN, None)), ('n', 'n'));
        // Another flow's policy: the packets of this one are as before.
        let ipo = net(|net| {
            let other = policy_of(flow_of(OUT, HERE, PEER, 24), IPSP_DENY, su(PEER));
            assert_eq!(ipsec_policy_insert(net, other.clone()), Ok(()));
            other
        });
        assert_eq!((ask(OUT, None), ask(IN, None)), ('n', 'n'));
        assert_eq!(ask(OUT, Some(level(IPSEC_LEVEL_REQUIRE))), 'd');
        assert_eq!((of(OUT, None), of(IN, None)), ('i', 'i'));
        assert_eq!(of(IN, Some(level(IPSEC_LEVEL_BYPASS))), 'n');
        net(|net| ipsec_delete_policy(net, &ipo)).unwrap();
    }

    #[test]
    fn the_narrowest_policy_of_a_packet_is_its_policy() {
        let _t = setup();
        let all = net(|net| {
            [(16, IPSP_DENY), (24, IPSP_PERMIT), (32, 9)].map(|(len, ty)| {
                let ipo = policy_of(flow_of(OUT, SRC, DST, len), ty, su(PEER));
                assert_eq!(ipsec_policy_insert(net, ipo.clone()), Ok(()));
                ipo
            })
        });
        for (ipo, before) in all.iter().rev().zip(['i', 'n', 'h']) {
            assert_eq!(letter(&lookup(OUT, None, None, None)), before);
            net(|net| ipsec_delete_policy(net, ipo)).unwrap();
        }
        assert_eq!(letter(&lookup(OUT, None, None, None)), 'n');
    }

    #[test]
    fn a_bypass_socket_goes_to_the_gateway_itself_in_the_clear() {
        let _t = setup();
        let ipo = net(|net| policy(net, IPSP_IPSEC_REQUIRE, OUT));
        let bypass = Some(level(IPSEC_LEVEL_BYPASS));
        assert_eq!(letter(&lookup(OUT, None, bypass, None)), 'd');
        // The packet's destination is the gateway; any is; a network of them is not.
        for (gw, want) in [(DST, 'n'), (0, 'n'), (u32::MAX, 'n'), (PEER, 'd')] {
            net(|net| change(net, &ipo, |n| n.ipo_dst = su(gw)));
            assert_eq!(letter(&lookup(OUT, None, bypass, None)), want, "{gw:x}");
            assert_eq!(letter(&lookup(OUT, None, None, None)), 'd', "{gw:x}");
        }
        net(|net| ipsec_delete_policy(net, &ipo)).unwrap();
    }

    #[test]
    fn a_policy_without_a_peer_serves_the_sa_of_each_host() {
        let _t = setup();
        let before = nout();
        for gw in [0, u32::MAX] {
            let (ipo, a, b) = net(|net| {
                let ipo = policy_of(flow(OUT), IPSP_IPSEC_REQUIRE, su(gw));
                ipsec_policy_insert(net, ipo.clone()).unwrap();
                let a = put(net, 1, HERE, DST, IPPROTO_ESP);
                (ipo, a, put(net, 2, HERE, PEER, IPPROTO_ESP))
            });
            // Each packet is searched for, whatever is cached.
            for _ in 0..2 {
                assert!(same(lookup(OUT, None, None, None).unwrap().as_ref(), &a));
                assert_eq!(last_searched(&ipo), 0);
                let m = packet(SRC, PEER, IPPROTO_ICMP, &[]);
                let v =
                    shared(|net| ipsp_spd_lookup(net, &m, INET, 20, OUT, None, None, true, None));
                assert_eq!(letter(&v), 'n', "another flow");
            }
            net(|net| {
                for t in [&a, &b] {
                    tdb_delete(net, t);
                }
            });
            assert_eq!(letter(&lookup(OUT, None, None, None)), 'd');
            assert_eq!(acquired()[0].gw, su(DST), "asked for the host");
            net(|net| ipsec_delete_policy(net, &ipo)).unwrap();
        }
        assert_eq!(nout(), before);
    }

    #[test]
    fn a_policy_without_a_peer_takes_a_packet_from_its_own_source() {
        let _t = setup();
        let before = nout();
        for gw in [0, u32::MAX] {
            let (ipo, own, other) = net(|net| {
                let ipo = policy_of(flow(IN), IPSP_IPSEC_REQUIRE, su(gw));
                ipsec_policy_insert(net, ipo.clone()).unwrap();
                // From the packet's own source, and from 192.0.2.9.
                let own = put(net, 1, SRC, HERE, IPPROTO_ESP);
                (ipo, own, put(net, 2, 0xc000_0209, HERE, IPPROTO_ESP))
            });
            for _ in 0..2 {
                assert_eq!(letter(&lookup(IN, Some(&other), None, None)), 'd', "{gw:x}");
                assert!(same(cached(&ipo).as_ref(), &own), "found for its source");
                assert_eq!(letter(&lookup(IN, Some(&own), None, None)), 'n', "{gw:x}");
                assert!(same(cached(&ipo).as_ref(), &own));
                assert_eq!(letter(&lookup(IN, None, None, None)), 'd', "in the clear");
                assert_eq!(last_searched(&ipo), 0);
            }
            assert_eq!(acquired(), []);

            // The next host of the flow, through the SA of the first one, which is not cached
            // now: it is not its own, and one from it is asked for.
            uncache(&ipo);
            let m = packet(SRC + 1, DST, IPPROTO_ICMP, &[]);
            let v = lookup_of(&m, (INET, 20), IN, Some(&own), None);
            assert_eq!(letter(&v), 'd', "{gw:x}");
            assert!(cached(&ipo).is_none());
            let asked = acquired();
            assert_eq!((asked.len(), asked[0].gw), (1, su(SRC + 1)));
            drop(m);

            net(|net| {
                for t in [&own, &other] {
                    tdb_delete(net, t);
                }
                ipsec_delete_policy(net, &ipo).unwrap();
            });
        }
        assert_eq!(nout(), before);
    }

    #[test]
    fn a_policy_without_a_peer_takes_any_source_through_the_sa_it_caches_as_in_the_c() {
        let _t = setup();
        let before = nout();
        let (ipo, own) = net(|net| {
            let ipo = policy_of(flow(IN), IPSP_IPSEC_REQUIRE, su(0));
            ipsec_policy_insert(net, ipo.clone()).unwrap();
            (ipo, put(net, 1, SRC, HERE, IPPROTO_ESP))
        });
        let m = packet(SRC + 1, DST, IPPROTO_ICMP, &[]);
        let next = || letter(&lookup_of(&m, (INET, 20), IN, Some(&own), None));
        assert_eq!(next(), 'd', "SRC's SA is not SRC + 1's");
        assert_eq!(letter(&lookup(IN, Some(&own), None, None)), 'n');
        // docs/OPENBSD_BUGS.md, 628: the same packet, while SRC's SA is cached.
        assert_eq!(next(), 'n');
        assert!(same(cached(&ipo).as_ref(), &own));
        uncache(&ipo);
        assert_eq!(next(), 'd');
        assert_eq!(acquired().len(), 1);
        net(|net| {
            tdb_delete(net, &own);
            ipsec_delete_policy(net, &ipo).unwrap();
        });
        drop((ipo, own, m));
        assert_eq!(nout(), before);
    }

    #[test]
    fn an_ipv6_policy_names_a_peer_or_serves_each_host() {
        const V6: (i32, i32) = (INET6, 40);
        let _t = setup();
        let before = nout();
        let (src, dst, here, peer) = (a6(1, 1), a6(2, 1), a6(3, 1), a6(3, 2));
        let bypass = Some(level(IPSEC_LEVEL_BYPASS));
        let m = packet6(src, dst, IPPROTO_ICMP, &[]);
        for (gw, named) in [(peer, true), ([0; 16], false), ([0xff; 16], false)] {
            let (out, inn, to_peer, to_dst, from_peer, from_src) = net(|net| {
                let [out, inn] = [OUT, IN].map(|dir| {
                    let ipo = policy_of(flow6(dir), IPSP_IPSEC_REQUIRE, su6(gw));
                    ipsec_policy_insert(net, ipo.clone()).unwrap();
                    ipo
                });
                (
                    out,
                    inn,
                    put6(net, 1, here, peer),
                    put6(net, 2, here, dst),
                    put6(net, 3, peer, here),
                    put6(net, 4, src, here),
                )
            });
            // Out, to the peer the policy names or to the packet's destination; a BYPASS
            // socket's packet is in the clear only when it goes to the gateway itself.
            let want = if named { &to_peer } else { &to_dst };
            for _ in 0..2 {
                let v = lookup_of(&m, V6, OUT, None, None);
                assert!(same(v.unwrap().as_ref(), want), "{gw:x?}");
            }
            let v = lookup_of(&m, V6, OUT, None, bypass);
            assert_eq!(letter(&v), if named { 's' } else { 'n' }, "{gw:x?}");
            drop(v);

            // In, from the peer or from the packet's source.
            let (good, bad) = if named {
                (&from_peer, &from_src)
            } else {
                (&from_src, &from_peer)
            };
            for _ in 0..2 {
                assert_eq!(
                    letter(&lookup_of(&m, V6, IN, Some(bad), None)),
                    'd',
                    "{gw:x?}"
                );
                assert!(same(cached(&inn).as_ref(), good), "{gw:x?}");
                assert_eq!(
                    letter(&lookup_of(&m, V6, IN, Some(good), None)),
                    'n',
                    "{gw:x?}"
                );
            }
            assert_eq!(acquired(), []);

            // Without them, an SA to the same far end is asked for in either direction.
            net(|net| {
                for t in [&to_peer, &to_dst, &from_peer, &from_src] {
                    tdb_delete(net, t);
                }
            });
            for (dir, far) in [(OUT, dst), (IN, src)] {
                assert_eq!(letter(&lookup_of(&m, V6, dir, None, None)), 'd');
                let gw = su6(if named { peer } else { far });
                assert_eq!(acquired()[0].gw, gw, "{dir}");
            }
            // The flow is IPv6's alone.
            assert_eq!(letter(&lookup(OUT, None, None, None)), 'n');
            net(|net| {
                for ipo in [&out, &inn] {
                    ipsec_delete_policy(net, ipo).unwrap();
                }
            });
        }
        drop(m);
        assert_eq!(nout(), before);
    }

    #[test]
    fn what_is_asked_names_the_policy_s_local_address() {
        let _t = setup();
        let before = nout();
        let none = SockaddrUnion::new();
        assert_eq!((none.sa_family(), none.sa_len()), (0, 0));
        // A flow added without `local` has an address of no family: the C hands that one over
        // (pfkeyv2.c:1945-1949, ip_spd.c:350-363); only 0.0.0.0 and :: are "any".
        for (src, want) in [
            (su(HERE), Some(su(HERE))),
            (su(u32::MAX), Some(su(u32::MAX))),
            (su(0), None),
            (none, Some(none)),
            (su6(a6(3, 1)), Some(su6(a6(3, 1)))),
            (su6([0xff; 16]), Some(su6([0xff; 16]))),
            (su6([0; 16]), None),
        ] {
            for dir in [OUT, IN] {
                let ipo = net(|net| {
                    let ipo = policy(net, IPSP_IPSEC_REQUIRE, dir);
                    change(net, &ipo, |n| n.ipo_src = src);
                    ipo
                });
                assert_eq!(letter(&lookup(dir, None, None, None)), 'd');
                let asked = acquired();
                assert_eq!((asked.len(), asked[0].laddr), (1, want));
                net(|net| ipsec_delete_policy(net, &ipo)).unwrap();
            }
        }
        assert_eq!(nout(), before);
    }

    #[test]
    fn a_policy_is_of_the_ports_and_the_protocol_it_names() {
        let _t = setup();
        let before = nout();
        let to_80 = |(mut addr, mut mask): (SockaddrEncap, SockaddrEncap), v6: bool| {
            if v6 {
                addr.set_sen_ip6_proto(IPPROTO_TCP as u8);
                mask.set_sen_ip6_proto(0xff);
                addr.set_sen_ip6_dport(htons(80));
                mask.set_sen_ip6_dport(0xffff);
            } else {
                addr.set_sen_proto(IPPROTO_TCP as u8);
                mask.set_sen_proto(0xff);
                addr.set_sen_dport(htons(80));
                mask.set_sen_dport(0xffff);
            }
            (addr, mask)
        };
        for (v6, at) in [(false, (INET, 20)), (true, (INET6, 40))] {
            // `deny proto tcp to port 80`, alone and inside a flow of every packet (of an
            // unknown type, to tell it).
            let wide = if v6 { flow6(OUT) } else { flow(OUT) };
            let (deny, all) = net(|net| {
                let deny = policy_of(to_80(wide, v6), IPSP_DENY, su(PEER));
                ipsec_policy_insert(net, deny.clone()).unwrap();
                (deny, policy_of(wide, 9, su(PEER)))
            });
            for others in ['n', 'i'] {
                for (proto, sport, dport, hit) in [
                    (IPPROTO_TCP, 1000_u16, 80_u16, true),
                    (IPPROTO_TCP, 80, 80, true),
                    (IPPROTO_TCP, 1000, 81, false),
                    (IPPROTO_TCP, 80, 1000, false),
                    (IPPROTO_TCP, 1000, 80 << 8, false),
                    (IPPROTO_UDP, 1000, 80, false),
                    (IPPROTO_ICMP, 1000, 80, false),
                ] {
                    let mut ports = [0; 4];
                    ports[..2].copy_from_slice(&sport.to_be_bytes());
                    ports[2..].copy_from_slice(&dport.to_be_bytes());
                    let m = if v6 {
                        packet6(a6(1, 1), a6(2, 1), proto, &ports)
                    } else {
                        packet(SRC, DST, proto, &ports)
                    };
                    let v = letter(&lookup_of(&m, at, OUT, None, None));
                    let want = if hit { 'h' } else { others };
                    assert_eq!(v, want, "{proto} {sport} -> {dport}, IPv6 {v6}");
                }
                if others == 'n' {
                    net(|net| ipsec_policy_insert(net, all.clone())).unwrap();
                }
            }
            net(|net| {
                for ipo in [&deny, &all] {
                    ipsec_delete_policy(net, ipo).unwrap();
                }
            });
        }
        assert_eq!(nout(), before);
    }

    /// Routing domain 1 with table 1, and table 2 in domain 0.
    fn domains() {
        crate::net::rtable::rtable_test_reset();
        crate::net::rtable::rtable_init_doms(&crate::net::route::tests::ROUTE_DOMS);
        hal::sync::klock::kernel_lock();
        for id in [1, 2] {
            crate::net::rtable::rtable_add(id).unwrap();
        }
        crate::net::rtable::rtable_l2set(1, 1, 0);
        hal::sync::klock::kernel_unlock();
        assert_eq!([0, 1, 2].map(rtable_l2), [0, 1, 0]);
    }

    #[test]
    fn a_policy_and_its_sas_are_of_one_routing_domain() {
        let _t = setup();
        domains();
        let before = nout();
        let of = |table: u32| {
            let m = packet(SRC, DST, IPPROTO_ICMP, &[]);
            m.m_pkthdr().ph_rtableid.set(table);
            lookup_of(&m, (INET, 20), OUT, None, None)
        };
        let add = |net: &mut NetWriter<'_>, rdomain, ty| {
            let ipo = policy_in(rdomain, flow(OUT), ty, su(PEER));
            ipsec_policy_insert(net, ipo.clone()).unwrap();
            ipo
        };
        // The packets of tables 0, 1 and 2, where one domain denies them.
        for (rdomain, want) in [(1, ['n', 'h', 'n']), (0, ['h', 'n', 'h'])] {
            let ipo = net(|net| add(net, rdomain, IPSP_DENY));
            assert_eq!([0, 1, 2].map(|t| letter(&of(t))), want, "domain {rdomain}");
            // A walk is of one domain too.
            for (table, letter) in want.into_iter().enumerate() {
                let mut n = 0;
                net(|net| {
                    spd_table_walk(net, table as u32, |_, _| {
                        n += 1;
                        Ok(())
                    })
                })
                .unwrap();
                assert_eq!(n, usize::from(letter == 'h'), "table {table}");
            }
            net(|net| ipsec_delete_policy(net, &ipo)).unwrap();
            assert_eq!([0, 1, 2].map(|t| letter(&of(t))), ['n'; 3]);
        }

        // The same flow in both, each with the SA of its own domain, to the same peer.
        let (ipo, sas) = net(|net| {
            let ipo = [0, 1].map(|d| add(net, d, IPSP_IPSEC_REQUIRE));
            let sas = [0, 1].map(|d| {
                let t = tdb_alloc(d);
                let n = t.n.get_mut(net);
                n.tdb_spi = (0x100 + d).to_be();
                (n.tdb_src, n.tdb_dst) = (su(HERE), su(PEER));
                n.tdb_sproto = IPPROTO_ESP as u8;
                puttdb(net, &t);
                t
            });
            (ipo, sas)
        });
        for (table, d) in [(0, 0), (1, 1), (2, 0)] {
            assert!(same(of(table).unwrap().as_ref(), &sas[d]), "table {table}");
        }
        // Without its own, a domain does not take the other's.
        net(|net| tdb_delete(net, &sas[1]));
        assert_eq!([0, 1, 2].map(|t| letter(&of(t))), ['s', 'd', 's']);
        assert_eq!(acquired().len(), 1);
        net(|net| {
            tdb_delete(net, &sas[0]);
            for ipo in &ipo {
                ipsec_delete_policy(net, ipo).unwrap();
            }
        });
        drop((ipo, sas));
        assert_eq!(nout(), before);
        crate::net::rtable::rtable_test_reset();
    }

    #[test]
    #[should_panic(expected = "ipsp_spd_inp: a tdb of no pool")]
    fn an_sa_without_a_reference_is_never_no_ipsec() {
        testutil::install();
        let tdb = sa_of_no_pool();
        assert!(matches!(ipsp_spd_inp(None, Some(&tdb), false), Ok(None)));
        let _ = ipsp_spd_inp(None, Some(&tdb), true);
    }

    #[test]
    fn a_policy_of_no_gateway_takes_what_its_hash_bucket_has_as_in_the_c() {
        let _t = setup();
        let nowhere = SockaddrUnion::new();
        let ipo = net(|net| policy(net, IPSP_IPSEC_REQUIRE, OUT));
        net(|net| change(net, &ipo, |n| n.ipo_dst = nowhere));
        for _ in 0..2 {
            assert_eq!(letter(&lookup(OUT, None, None, None)), 'd');
        }
        let asked = acquired();
        assert_eq!((asked.len(), asked[0].gw), (1, nowhere));

        // docs/OPENBSD_BUGS.md, 627: the SA to a host that has nothing to do with the packet, if
        // it is in the bucket of the empty address.
        let t = net(|net| {
            (1..2000).find_map(|i| {
                let t = put(net, i, HERE, PEER + i, IPPROTO_ESP);
                let esp = IPPROTO_ESP as u8;
                if gettdbbydst(net, 0, &nowhere, esp, None, None, None).is_none() {
                    tdb_delete(net, &t);
                    return None;
                }
                Some(t)
            })
        })
        .unwrap();
        for _ in 0..2 {
            assert!(same(lookup(OUT, None, None, None).unwrap().as_ref(), &t));
        }
        // An incoming one is refused whatever it came through.
        let ipo_in = net(|net| policy(net, IPSP_IPSEC_REQUIRE, IN));
        net(|net| change(net, &ipo_in, |n| n.ipo_dst = nowhere));
        assert_eq!(letter(&lookup(IN, Some(&t), None, None)), 'd');
        net(|net| {
            tdb_delete(net, &t);
            for ipo in [&ipo, &ipo_in] {
                ipsec_delete_policy(net, ipo).unwrap();
            }
        });
    }

    #[test]
    fn a_policy_that_found_nothing_searches_again_when_an_sa_was_added() {
        let _t = setup();
        let ipo = net(|net| policy(net, IPSP_IPSEC_REQUIRE, OUT));
        assert_eq!(letter(&lookup(OUT, None, None, None)), 'd');
        let t = net(|net| sa_for(net, 1, OUT));
        // As if it had been there before the search: it is not looked for.
        searched(&ipo);
        assert_eq!(letter(&lookup(OUT, None, None, None)), 'd');
        assert!(cached(&ipo).is_none());
        IPSEC_LAST_ADDED.fetch_add(1, Ordering::Relaxed);
        assert!(same(lookup(OUT, None, None, None).unwrap().as_ref(), &t));

        // One added in the second of the search or later is a reason to look again, though the
        // one that is cached serves.
        let newer = net(|net| sa_for(net, 2, OUT));
        searched(&ipo);
        assert!(same(lookup(OUT, None, None, None).unwrap().as_ref(), &t));
        IPSEC_LAST_ADDED.fetch_add(1, Ordering::Relaxed);
        assert!(same(
            lookup(OUT, None, None, None).unwrap().as_ref(),
            &newer
        ));

        // A changed policy searches again too.
        searched(&ipo);
        net(|net| ipsec_policy_changed(net, &ipo));
        assert_eq!(last_searched(&ipo), 0);
        net(|net| {
            tdb_delete(net, &newer);
            tdb_delete(net, &t);
            ipsec_delete_policy(net, &ipo).unwrap();
        });
    }

    #[test]
    fn a_cached_sa_that_does_not_serve_any_more_is_dropped() {
        /// What makes the cached SA wrong.
        type Spoil = fn(&mut NetWriter<'_>, &PoolArc<IpsecPolicy>, &PoolArc<Tdb>);
        let _t = setup();
        let before = nout();
        let peer: Spoil = |net, ipo, _| change(net, ipo, |n| n.ipo_dst = su(DST));
        let sproto: Spoil = |net, ipo, _| change(net, ipo, |n| n.ipo_sproto = IPPROTO_AH as u8);
        let invalid: Spoil = |_, _, t| t.lock().set_flags(TDBF_INVALID);
        let filter: Spoil = |net, _, t| {
            let n = t.n.get_mut(net);
            (n.tdb_filter, n.tdb_filtermask) = flow_of(OUT, SRC, DST, 24);
        };
        let of_others: Spoil = |net, _, t| t.n.get_mut(net).tdb_ids = Some(ids(b"x", b"y"));
        let wants_ids: Spoil =
            |net, ipo, _| change(net, ipo, |n| n.ipo_ids = Some(ids(b"x", b"y")));
        for (dir, what, spoil, want) in [
            (OUT, "the peer", peer, 'd'),
            (OUT, "the protocol", sproto, 'd'),
            (OUT, "validity", invalid, 'd'),
            (OUT, "the filter", filter, 'd'),
            (OUT, "the policy's identities", wants_ids, 'd'),
            (OUT, "the SA's identities", of_others, 's'),
            (IN, "the peer", peer, 'd'),
            (IN, "the protocol", sproto, 'd'),
            (IN, "validity", invalid, 'd'),
        ] {
            let (ipo, t) = net(|net| {
                let ipo = policy(net, IPSP_IPSEC_REQUIRE, dir);
                (ipo, sa_for(net, 1, dir))
            });
            let v = lookup(dir, None, None, None);
            assert_eq!(letter(&v), if dir == OUT { 's' } else { 'd' }, "{what}");
            drop(v);
            assert!(same(cached(&ipo).as_ref(), &t), "{what}");
            assert_eq!(acquired(), []);
            // Its own handle, the tables', the policy's.
            assert_eq!(PoolArc::count(&t), 3);

            searched(&ipo);
            net(|net| spoil(net, &ipo, &t));
            assert_eq!(letter(&lookup(dir, None, None, None)), want, "{what}");
            if want == 'd' {
                assert!(cached(&ipo).is_none(), "{what}");
                assert_eq!(PoolArc::count(&t), 2, "{what}");
                assert!(t.tdb_policy_head.is_empty(&IPO_TDB_MTX.lock()));
                assert_eq!(acquired().len(), 1, "{what}: another is asked for");
            }
            net(|net| {
                tdb_delete(net, &t);
                ipsec_delete_policy(net, &ipo).unwrap();
            });
            drop((ipo, t));
            assert_eq!(nout(), before, "{what}");
        }
    }

    #[test]
    fn the_identities_of_a_flow_choose_among_the_sas() {
        let _t = setup();
        let (x, y) = (ids(b"x", b"y"), ids(b"y", b"x"));
        let (ipo, a, b) = net(|net| {
            let ipo = policy(net, IPSP_IPSEC_REQUIRE, OUT);
            change(net, &ipo, |n| n.ipo_ids = Some(ids(b"x", b"y")));
            let a = sa_for(net, 1, OUT);
            a.n.get_mut(net).tdb_ids = Some(ids(b"x", b"y"));
            let b = sa_for(net, 2, OUT);
            b.n.get_mut(net).tdb_ids = Some(ids(b"y", b"x"));
            (ipo, a, b)
        });
        let with = |ids| lookup(OUT, None, None, ids).unwrap();
        // The policy's, or the packet's before them; the cached one is no answer to others.
        assert!(same(with(None).as_ref(), &a));
        assert!(same(with(Some(&y)).as_ref(), &b));
        assert!(same(with(Some(&x)).as_ref(), &a));
        assert!(same(with(None).as_ref(), &a));

        // An incoming packet's SA must have the policy's.
        let ipo_in = net(|net| {
            let ipo = policy(net, IPSP_IPSEC_REQUIRE, IN);
            change(net, &ipo, |n| n.ipo_ids = Some(ids(b"x", b"y")));
            for t in [&a, &b] {
                t.n.get_mut(net).tdb_src = su(PEER);
            }
            ipo
        });
        assert_eq!(letter(&lookup(IN, Some(&b), None, None)), 'd');
        assert!(cached(&ipo_in).is_none());
        assert_eq!(letter(&lookup(IN, Some(&a), None, None)), 'n');
        assert!(same(cached(&ipo_in).as_ref(), &a));
        net(|net| {
            for t in [&a, &b] {
                tdb_delete(net, t);
            }
            for ipo in [&ipo, &ipo_in] {
                ipsec_delete_policy(net, ipo).unwrap();
            }
        });
    }

    #[test]
    fn an_incoming_packet_answers_for_the_sa_it_came_through() {
        let _t = setup();
        let before = nout();
        let (ipo, good, other, spoofed) = net(|net| {
            let ipo = policy(net, IPSP_IPSEC_REQUIRE, IN);
            let good = sa_for(net, 1, IN);
            let other = sa_for(net, 2, IN);
            // From somebody else, for the same protocol.
            (ipo, good, other, put(net, 3, SRC, HERE, IPPROTO_ESP))
        });
        assert_eq!(letter(&lookup(IN, Some(&good), None, None)), 'n');
        assert!(same(cached(&ipo).as_ref(), &good));
        assert_eq!(letter(&lookup(IN, Some(&other), None, None)), 'n');
        assert!(
            same(cached(&ipo).as_ref(), &other),
            "the last one that came"
        );
        assert_eq!(PoolArc::count(&good), 2);

        // In the clear, or through another's SA: dropped, and no SA is asked for, as there is
        // one.
        assert_eq!(letter(&lookup(IN, None, None, None)), 'd');
        assert_eq!(letter(&lookup(IN, Some(&spoofed), None, None)), 'd');
        assert!(same(cached(&ipo).as_ref(), &other));
        assert_eq!(acquired(), []);

        // The caller may ask for it, though none does.
        let m = packet(SRC, DST, IPPROTO_ICMP, &[]);
        let v = shared(|net| ipsp_spd_lookup(net, &m, INET, 20, IN, Some(&good), None, true, None));
        assert!(same(v.unwrap().as_ref(), &good));
        drop(m);
        net(|net| {
            for t in [&good, &other, &spoofed] {
                tdb_delete(net, t);
            }
            ipsec_delete_policy(net, &ipo).unwrap();
        });
        drop((ipo, good, other, spoofed));
        assert_eq!(nout(), before);
    }

    #[test]
    fn the_ipcomp_sa_of_a_bundle_answers_for_its_esp_sa() {
        let _t = setup();
        let before = nout();
        let (ipo, esp, comp) = net(|net| {
            let ipo = policy(net, IPSP_IPSEC_REQUIRE, IN);
            change(net, &ipo, |n| n.ipo_sproto = IPPROTO_IPCOMP as u8);
            let esp = sa_for(net, 1, IN);
            (ipo, esp, put(net, 2, PEER, HERE, IPPROTO_IPCOMP))
        });
        assert_eq!(letter(&lookup(IN, Some(&esp), None, None)), 'd', "alone");
        net(|net| tdb_bundle(net, &comp, &esp)).unwrap();
        assert_eq!(letter(&lookup(IN, Some(&esp), None, None)), 'n');
        assert!(same(cached(&ipo).as_ref(), &comp));
        // Only a flow of IPcomp looks behind the ESP SA.
        net(|net| change(net, &ipo, |n| n.ipo_sproto = IPPROTO_ESP as u8));
        assert_eq!(letter(&lookup(IN, Some(&esp), None, None)), 'n');
        assert!(same(cached(&ipo).as_ref(), &esp));
        net(|net| {
            tdb_delete(net, &esp);
            tdb_delete(net, &comp);
            ipsec_delete_policy(net, &ipo).unwrap();
        });
        drop((ipo, esp, comp));
        assert_eq!(nout(), before);
    }

    #[test]
    fn a_flow_changed_to_bypass_keeps_its_cached_sa_as_in_the_c() {
        let _t = setup();
        let (ipo, t) = net(|net| {
            let ipo = policy(net, IPSP_IPSEC_REQUIRE, OUT);
            (ipo, sa_for(net, 1, OUT))
        });
        assert!(same(lookup(OUT, None, None, None).unwrap().as_ref(), &t));
        net(|net| {
            change(net, &ipo, |n| n.ipo_type = IPSP_PERMIT);
            ipsec_policy_changed(net, &ipo);
        });
        // docs/OPENBSD_BUGS.md, 625: until the SA goes.
        assert!(same(lookup(OUT, None, None, None).unwrap().as_ref(), &t));
        net(|net| tdb_delete(net, &t));
        assert_eq!(letter(&lookup(OUT, None, None, None)), 'n');
        net(|net| ipsec_delete_policy(net, &ipo)).unwrap();
    }

    #[test]
    fn a_flow_in_that_changes_its_gateway_keeps_its_cached_sa_as_in_the_c() {
        let _t = setup();
        let before = nout();
        let (ipo, t) = net(|net| {
            let ipo = policy(net, IPSP_IPSEC_REQUIRE, IN);
            (ipo, sa_for(net, 1, IN))
        });
        assert_eq!(letter(&lookup(IN, Some(&t), None, None)), 'n');
        net(|net| {
            change(net, &ipo, |n| n.ipo_dst = su(PEER + 1));
            ipsec_policy_changed(net, &ipo);
        });
        // docs/OPENBSD_BUGS.md, 625: the old gateway's SA is good while it is cached.
        assert_eq!(letter(&lookup(IN, Some(&t), None, None)), 'n');
        uncache(&ipo);
        assert_eq!(letter(&lookup(IN, Some(&t), None, None)), 'd');
        assert_eq!(acquired()[0].gw, su(PEER + 1));
        net(|net| {
            tdb_delete(net, &t);
            ipsec_delete_policy(net, &ipo).unwrap();
        });
        drop((ipo, t));
        assert_eq!(nout(), before);
    }

    #[test]
    fn a_deleted_sa_is_never_cached() {
        let _t = setup();
        let before = nout();
        let (ipo_out, ipo, t) = net(|net| {
            let ipo_out = policy(net, IPSP_IPSEC_REQUIRE, OUT);
            let ipo = policy(net, IPSP_IPSEC_REQUIRE, IN);
            (ipo_out, ipo, sa_for(net, 1, IN))
        });
        // Its lifetime in bytes runs out in a packet of another CPU (ip_esp.c:434) between
        // this one's transform and its policy: the packet was good, the SA is not kept.
        shared(|net| tdb_delete(net, &t));
        assert_eq!(PoolArc::count(&t), 1);
        assert_eq!(letter(&lookup(IN, Some(&t), None, None)), 'n');
        assert!(cached(&ipo).is_none());
        // So a packet in the clear asks for another, where the C has "an appropriate SA".
        assert_eq!(letter(&lookup(IN, None, None, None)), 'd');
        assert_eq!(acquired().len(), 1);
        // Nor when it goes between the search and the hold that caches what was found.
        for ipo in [&ipo_out, &ipo] {
            let mut c = CacheHold::enter(ipo);
            c.replace(Some(t.clone()));
            assert!(c.tdb().is_none() && c.refused.is_some());
        }
        assert_eq!(PoolArc::count(&t), 1);
        assert!(t.tdb_policy_head.is_empty(&IPO_TDB_MTX.lock()));

        // One deleted while another is cached: that one stays.
        let good = net(|net| sa_for(net, 2, IN));
        assert_eq!(letter(&lookup(IN, Some(&good), None, None)), 'n');
        assert_eq!(letter(&lookup(IN, Some(&t), None, None)), 'n');
        assert!(same(cached(&ipo).as_ref(), &good));
        // Its deletion empties the cache.
        shared(|net| tdb_delete(net, &good));
        assert!(cached(&ipo).is_none());
        net(|net| {
            ipsec_delete_policy(net, &ipo).unwrap();
            ipsec_delete_policy(net, &ipo_out).unwrap();
        });
        drop((ipo_out, ipo, t, good));
        assert_eq!(nout(), before);
    }

    #[test]
    fn packets_and_deletions_of_three_cpus_leave_no_deleted_sa_cached() {
        const ROUNDS: u32 = 60;
        const SAS: u32 = 24;
        let _t = setup();
        let before = nout();
        for _ in 0..ROUNDS {
            let (ipo_out, ipo_in) = net(|net| {
                for i in 0..SAS {
                    sa_for(net, 0x100 + i, OUT);
                    sa_for(net, 0x200 + i, IN);
                }
                let ipo_out = policy(net, IPSP_IPSEC_DONTACQ, OUT);
                (ipo_out, policy(net, IPSP_IPSEC_DONTACQ, IN))
            });
            let start = std::sync::Barrier::new(3);
            std::thread::scope(|s| {
                s.spawn(|| {
                    testutil::install();
                    start.wait();
                    for _ in 0..SAS * 2 {
                        let v = lookup(OUT, None, None, None);
                        assert!(matches!(letter(&v), 's' | 'd'));
                    }
                });
                s.spawn(|| {
                    testutil::install();
                    start.wait();
                    for i in 0..SAS * 2 {
                        let spi = (0x200 + i % SAS).to_be();
                        let t = shared(|net| gettdb(net, 0, spi, &su(HERE), IPPROTO_ESP as u8));
                        let v = lookup(IN, t.as_deref(), None, None);
                        assert_eq!(letter(&v), if t.is_some() { 'n' } else { 'd' });
                    }
                });
                s.spawn(|| {
                    testutil::install();
                    start.wait();
                    for i in 0..SAS {
                        for (spi, dst) in [(0x100 + i, PEER), (0x200 + i, HERE)] {
                            shared(|net| {
                                let t = gettdb(net, 0, spi.to_be(), &su(dst), IPPROTO_ESP as u8);
                                tdb_delete(net, &t.unwrap());
                            });
                        }
                    }
                });
            });
            for ipo in [&ipo_out, &ipo_in] {
                assert!(cached(ipo).is_none(), "every SA was deleted");
                net(|net| ipsec_delete_policy(net, ipo)).unwrap();
            }
        }
        assert_eq!(nout(), before);
    }

    std::thread_local! {
        /// Whether `ipo_tdb_mtx` was this CPU's when each of this thread's SAs was freed.
        static FREED: RefCell<Vec<bool>> = const { RefCell::new(Vec::new()) };
    }

    /// A transform that tells when its SA is freed.
    struct Watched;
    impl IpsecXform for Watched {
        fn xf_type(&self) -> u16 {
            XF_ESP
        }
        fn init(&self, _: &mut NetWriter<'_>, _: &Tdb, _: &IpsecInit<'_>) -> Result<(), Errno> {
            Ok(())
        }
        fn zeroize(&self, _: &mut TdbN) -> Result<(), Errno> {
            FREED.with(|f| f.borrow_mut().push(IPO_TDB_MTX.owned()));
            Ok(())
        }
        fn input(&self, m: MbufBox, _: &Tdb, _: i32, _: i32, _: &NetReader<'_>) -> Option<MbufBox> {
            Some(m)
        }
        fn output(
            &self,
            m: MbufBox,
            _: &Tdb,
            _: i32,
            _: i32,
            _: &NetReader<'_>,
        ) -> Result<MbufBox, Errno> {
            Ok(m)
        }
    }

    #[test]
    fn an_sa_s_last_handle_never_goes_under_the_cache_s_mutex() {
        let _t = setup();
        let before = nout();
        // An SA whose one handle is the policy's, as when a packet had it cached while the last
        // other holder let it go.
        let only = |ipo: &PoolArc<IpsecPolicy>, dir, flags| {
            let t = net(|net| {
                let (src, dst) = if dir == OUT {
                    (HERE, PEER)
                } else {
                    (PEER, HERE)
                };
                let t = sa(net, 7, su(src), su(dst), IPPROTO_ESP);
                t.n.get_mut(net).tdb_xform = Some(&Watched);
                t.lock().set_flags(flags);
                t
            });
            CacheHold::enter(ipo).replace(Some(t));
        };
        let freed = || FREED.with(|f| core::mem::take(&mut *f.borrow_mut()));
        for dir in [OUT, IN] {
            let (ipo, t) = net(|net| (policy(net, IPSP_IPSEC_DONTACQ, dir), sa_for(net, 1, dir)));
            // An SA that is not valid any more.
            only(&ipo, dir, TDBF_INVALID);
            let _ = lookup(dir, None, None, None);
            assert_eq!(freed(), [false]);
            // One replaced by the search, or by what the packet came through.
            CacheHold::enter(&ipo).forget();
            only(&ipo, dir, 0);
            let _ = lookup(dir, Some(&t), None, None);
            assert_eq!(freed(), [false]);
            assert!(same(cached(&ipo).as_ref(), &t));
            // One of another peer.
            CacheHold::enter(&ipo).forget();
            only(&ipo, dir, 0);
            net(|net| change(net, &ipo, |n| n.ipo_dst = su(DST)));
            let _ = lookup(dir, None, None, None);
            assert_eq!(freed(), [false]);
            // One of a deleted policy.
            only(&ipo, dir, 0);
            net(|net| ipsec_delete_policy(net, &ipo)).unwrap();
            assert_eq!(freed(), [false]);
            // One that was deleted between the search and the cache.
            only(&ipo, dir, TDBF_DELETED);
            assert_eq!(freed(), [false]);
            net(|net| tdb_delete(net, &t));
        }
        assert_eq!(nout(), before);
    }

    #[test]
    fn an_sa_is_asked_for_once_a_gateway() {
        let _t = setup();
        let before = nout();
        let ipo = net(|net| policy(net, IPSP_IPSEC_REQUIRE, OUT));
        for _ in 0..3 {
            assert_eq!(letter(&lookup(OUT, None, None, None)), 'd');
        }
        let asked = acquired();
        assert_eq!(asked.len(), 1);
        assert_eq!((asked[0].gw, asked[0].laddr), (su(PEER), Some(su(HERE))));
        assert_eq!(asked[0].ddst.sen_ip_dst().s_addr, in_addr(DST).s_addr);

        // Another gateway, and no local address asked for.
        net(|net| {
            change(net, &ipo, |n| {
                (n.ipo_src, n.ipo_dst) = (su(0), su(DST));
            });
        });
        assert_eq!(letter(&lookup(OUT, None, None, None)), 'd');
        let second = acquired();
        assert_eq!((second[0].gw, second[0].laddr), (su(DST), None));
        assert_eq!(pending(&ipo).len(), 2);

        // Each is found by the number its message had.
        for asked in asked.iter().chain(&second) {
            let (ipa, of) = shared(|net| ipsec_get_acquire(net, asked.seq)).unwrap();
            assert_eq!(ipa.ipa_addr, asked.gw);
            assert!(PoolArc::ptr_eq(&of, &ipo));
        }
        assert!(shared(|net| ipsec_get_acquire(net, u32::MAX)).is_none());

        // They go with the policy.
        net(|net| ipsec_delete_policy(net, &ipo)).unwrap();
        assert!(shared(|net| ipsec_get_acquire(net, asked[0].seq)).is_none());
        drop(ipo);
        assert_eq!(nout(), before);
    }

    #[test]
    fn an_acquire_names_the_policy_s_flow_or_the_packet_s_hosts() {
        let _t = setup();
        let mut ddst = flow_of(OUT, SRC, DST, 32).0;
        ddst.set_sen_proto(IPPROTO_TCP as u8);
        ddst.set_sen_sport(htons(1000));
        ddst.set_sen_dport(htons(80));
        let (mut addr, mut mask) = flow(OUT);
        addr.set_sen_sport(htons(1));
        addr.set_sen_dport(htons(2));
        mask.set_sen_sport(0xffff);
        mask.set_sen_dport(0xffff);
        let of = |addr, mask, no_gateway| {
            let ipo = policy_of((addr, mask), IPSP_IPSEC_REQUIRE, su(PEER));
            acquire_flow(&ipo, no_gateway, &ddst)
        };
        // Without a protocol there are no ports.
        assert_eq!(of(addr, mask, false), Some(flow(OUT)));
        let mut hosts = flow_of(OUT, SRC, DST, 32);
        assert_eq!(of(addr, mask, true), Some(hosts));
        // With one, the policy's ports, never the packet's.
        addr.set_sen_proto(IPPROTO_UDP as u8);
        mask.set_sen_proto(0xff);
        assert_eq!(of(addr, mask, false), Some((addr, mask)));
        hosts.0.set_sen_proto(IPPROTO_UDP as u8);
        hosts.1.set_sen_proto(0xff);
        for (sen, from) in [(&mut hosts.0, &addr), (&mut hosts.1, &mask)] {
            sen.set_sen_sport(from.sen_sport());
            sen.set_sen_dport(from.sen_dport());
        }
        assert_eq!(of(addr, mask, true), Some(hosts));
        let mut none = addr;
        none.set_sen_type(0);
        assert_eq!(of(none, mask, true), None);

        // IPv6: the mask's protocol says whether there are ports.
        let mut addr6 = SockaddrEncap::new();
        addr6.set_sen_len(SENT_LEN as u8);
        addr6.set_sen_family(PF_KEY);
        addr6.set_sen_type(SENT_IP6);
        let mut mask6 = addr6;
        addr6.set_sen_ip6_direction(IN);
        mask6.set_sen_ip6_direction(0xff);
        addr6.set_sen_ip6_src(In6Addr::new([1; 16]));
        mask6.set_sen_ip6_src(In6Addr::new([0xf0; 16]));
        addr6.set_sen_ip6_dst(In6Addr::new([2; 16]));
        mask6.set_sen_ip6_dst(In6Addr::new([0x0f; 16]));
        addr6.set_sen_ip6_proto(IPPROTO_TCP as u8);
        let without = (addr6, mask6);
        addr6.set_sen_ip6_sport(htons(1));
        mask6.set_sen_ip6_dport(0xffff);
        assert_eq!(of(addr6, mask6, false), Some(without));
        mask6.set_sen_ip6_proto(0xff);
        assert_eq!(of(addr6, mask6, false), Some((addr6, mask6)));
        let ipo = policy_of((addr6, mask6), IPSP_IPSEC_REQUIRE, su(PEER));
        let mut ddst6 = addr6;
        ddst6.set_sen_ip6_src(In6Addr::new([7; 16]));
        ddst6.set_sen_ip6_dst(In6Addr::new([8; 16]));
        let (info, mask) = acquire_flow(&ipo, true, &ddst6).unwrap();
        assert_eq!(info.sen_ip6_src().s6_addr, [7; 16]);
        assert_eq!(info.sen_ip6_dst().s6_addr, [8; 16]);
        assert_eq!(mask.sen_ip6_src().s6_addr, [0xff; 16]);
        assert_eq!(mask.sen_ip6_dst().s6_addr, [0xff; 16]);
        assert_eq!(info.sen_ip6_sport(), htons(1));
    }

    #[test]
    fn a_request_that_fails_is_an_errno_by_direction() {
        let _t = setup();
        let before = nout();
        let (out, inn) = net(|net| {
            let out = policy(net, IPSP_IPSEC_REQUIRE, OUT);
            (out, policy(net, IPSP_IPSEC_REQUIRE, IN))
        });
        // No record: nothing was asked, and the next packet asks.
        for (dir, want) in [(OUT, 'a'), (IN, 'm')] {
            fail_pool("ipsec acquire", 1);
            assert_eq!(letter(&lookup(dir, None, None, None)), want);
            assert_eq!(acquired(), []);
        }
        assert!(pending(&out).is_empty() && pending(&inn).is_empty());
        // No message: the record waits for its timer, as in the C.
        for (dir, want) in [(OUT, 'a'), (IN, 'm')] {
            on_acquire(|_| Err(Errno::ENOMEM));
            assert_eq!(letter(&lookup(dir, None, None, None)), want);
            assert_eq!(letter(&lookup(dir, None, None, None)), 'd');
            assert_eq!(acquired().len(), 1);
        }
        // A flow that only tries is not refused for it.
        for (ipo, dir) in [(&out, OUT), (&inn, IN)] {
            net(|net| {
                ipsec_delete_policy(net, ipo).unwrap();
                policy(net, IPSP_IPSEC_ACQUIRE, dir);
            });
            fail_pool("ipsec acquire", 1);
            assert_eq!(letter(&lookup(dir, None, None, None)), 'n');
            on_acquire(|_| Err(Errno::ENOBUFS));
            assert_eq!(letter(&lookup(dir, None, None, None)), 'n');
            net(|net| ipsec_delete_policy(net, ipo)).unwrap();
        }
        drop((out, inn));
        assert_eq!(nout(), before);
    }

    #[test]
    fn an_acquire_is_freed_once_whoever_comes_first() {
        let _t = setup();
        let before = nout();
        let asked = || {
            let ipo = net(|net| policy(net, IPSP_IPSEC_REQUIRE, OUT));
            assert_eq!(letter(&lookup(OUT, None, None, None)), 'd');
            let ipa = pending(&ipo).pop().unwrap();
            // This one, the lists', the timeout's.
            assert_eq!(PoolArc::count(&ipa), 3);
            (ipo, ipa, acquired()[0].seq)
        };
        let gone = |ipo: &PoolArc<IpsecPolicy>, ipa: &PoolArc<IpsecAcquire>| {
            assert!(pending(ipo).is_empty());
            assert!(IPSEC_ACQUIRE_HEAD.is_empty(&IPSEC_ACQUIRE_MTX.lock()));
            assert!(!ipa.ipa_timeout.pending());
        };

        // The timer, then the policy's deletion.
        let (ipo, ipa, _) = asked();
        ipsp_delete_acquire_timer(&arg(&ipa));
        gone(&ipo, &ipa);
        assert_eq!(PoolArc::count(&ipa), 1);
        net(|net| ipsec_delete_policy(net, &ipo)).unwrap();
        drop((ipo, ipa));
        assert_eq!(nout(), before);

        // The deletion while the timer, which fired already, waits for the mutex (the C's
        // double free, 620).
        let (ipo, ipa, _) = asked();
        let running = arg(&ipa);
        net(|net| ipsec_delete_policy(net, &ipo)).unwrap();
        gone(&ipo, &ipa);
        drop((ipo, ipa));
        assert_eq!(IPSEC_ACQUIRE_POOL.nout(), before[2] + 1, "the timer's");
        assert_eq!(IPSEC_POLICY_POOL.nout(), before[1]);
        ipsp_delete_acquire_timer(&running);
        ipsp_delete_acquire_timer(&running);
        drop(running);
        assert_eq!(nout(), before);

        // Key management looks at it while the timer, then the deletion, go by.
        for timer in [true, false] {
            let (ipo, ipa, seq) = asked();
            let (held, of) = shared(|net| ipsec_get_acquire(net, seq)).unwrap();
            assert!(PoolArc::ptr_eq(&held, &ipa) && PoolArc::ptr_eq(&of, &ipo));
            if timer {
                ipsp_delete_acquire_timer(&arg(&ipa));
                assert!(shared(|net| ipsec_get_acquire(net, seq)).is_none());
            }
            net(|net| ipsec_delete_policy(net, &ipo)).unwrap();
            gone(&ipo, &ipa);
            drop((ipo, ipa));
            assert_eq!((held.ipa_addr, of.ipo_addr), (su(PEER), flow(OUT).0));
            drop((held, of));
            assert_eq!(nout(), before);
        }
    }

    #[test]
    fn an_acquire_expires() {
        let _t = setup();
        let before = nout();
        // What another test left on the wheel is not run here.
        timeout::timeout_test_reset();
        let wait = IPSEC_EXPIRE_ACQUIRE.swap(2, Ordering::Relaxed);
        let ipo = net(|net| policy(net, IPSP_IPSEC_REQUIRE, OUT));
        assert_eq!(letter(&lookup(OUT, None, None, None)), 'd');
        IPSEC_EXPIRE_ACQUIRE.store(wait, Ordering::Relaxed);
        for _ in 0..150 {
            timeout::tick_once();
        }
        assert_eq!(pending(&ipo).len(), 1, "a second and a half");
        for _ in 0..100 {
            timeout::tick_once();
        }
        assert!(pending(&ipo).is_empty());
        assert_eq!(IPSEC_ACQUIRE_POOL.nout(), before[2]);
        // The next packet asks again.
        assert_eq!(letter(&lookup(OUT, None, None, None)), 'd');
        assert_eq!(acquired().len(), 2);
        net(|net| ipsec_delete_policy(net, &ipo)).unwrap();
        drop(ipo);
        assert_eq!(nout(), before);
    }

    #[test]
    fn an_acquire_may_expire_while_its_message_is_sent() {
        let _t = setup();
        let before = nout();
        let ipo = net(|net| policy(net, IPSP_IPSEC_REQUIRE, OUT));
        // The C writes the number into the freed record (621).
        on_acquire(|_| {
            assert!(!IPSEC_ACQUIRE_MTX.owned() && !IPO_TDB_MTX.owned());
            let ipa = IPSEC_ACQUIRE_HEAD
                .first(&IPSEC_ACQUIRE_MTX.lock())
                .and_then(PoolArc::from_ref);
            ipsp_delete_acquire_timer(&PoolArc::erase(ipa.unwrap()));
            Ok(())
        });
        assert_eq!(letter(&lookup(OUT, None, None, None)), 'd');
        assert!(pending(&ipo).is_empty());
        assert_eq!(IPSEC_ACQUIRE_POOL.nout(), before[2]);
        net(|net| ipsec_delete_policy(net, &ipo)).unwrap();
        drop(ipo);
        assert_eq!(nout(), before);
    }

    #[test]
    fn two_cpus_ask_for_one_sa() {
        let _t = setup();
        let before = nout();
        for _ in 0..200 {
            let ipo = net(|net| policy(net, IPSP_IPSEC_REQUIRE, OUT));
            let start = std::sync::Barrier::new(2);
            let asked: usize = std::thread::scope(|s| {
                let cpu = || {
                    testutil::install();
                    start.wait();
                    assert_eq!(letter(&lookup(OUT, None, None, None)), 'd');
                    acquired().len()
                };
                let cpus = [s.spawn(cpu), s.spawn(cpu)];
                cpus.into_iter().map(|c| c.join().unwrap()).sum()
            });
            assert_eq!((asked, pending(&ipo).len()), (1, 1));
            net(|net| ipsec_delete_policy(net, &ipo)).unwrap();
        }
        assert_eq!(nout(), before);
    }

    #[test]
    fn a_policy_enters_and_leaves_the_spd_once() {
        let _t = setup();
        let before = nout();
        net(|net| {
            assert!(spd_table_get(net, 0).is_none());
            // No memory for the first tree.
            testutil::fail_pages(0, 1);
            let ipo = policy_of(flow(OUT), IPSP_DENY, su(PEER));
            assert_eq!(ipsec_policy_insert(net, ipo), Err(Errno::ENOMEM));
            assert_eq!(IPSEC_IN_USE.load(Ordering::Relaxed), 0);

            let ipo = policy(net, IPSP_DENY, OUT);
            assert_eq!(PoolArc::count(&ipo), 2);
            assert_eq!(IPSEC_IN_USE.load(Ordering::Relaxed), 1);
            let again = policy_of(flow(OUT), IPSP_PERMIT, su(PEER));
            assert_eq!(ipsec_policy_insert(net, again), Err(Errno::EEXIST));
            assert_eq!(IPSEC_IN_USE.load(Ordering::Relaxed), 1);

            // Without memory for the tree's next nodes nothing changes.
            let mut kept = Vec::new();
            let refused = loop {
                let i = 3 + kept.len() as u32;
                let next = policy_of(flow_of(OUT, SRC, i << 16, 16), IPSP_DENY, su(PEER));
                testutil::fail_pages(0, u32::MAX);
                let r = ipsec_policy_insert(net, next.clone());
                testutil::fail_pages(0, 0);
                match r {
                    Ok(()) => kept.push(next),
                    Err(e) => break (e, next),
                }
            };
            assert_eq!(refused.0, Errno::ENOMEM);
            assert_eq!(IPSEC_IN_USE.load(Ordering::Relaxed), 1 + kept.len() as i32);
            assert_eq!(ipsec_delete_policy(net, &refused.1), Err(Errno::ESRCH));
            for next in &kept {
                assert_eq!(ipsec_delete_policy(net, next), Ok(()));
            }

            assert_eq!(ipsec_delete_policy(net, &ipo), Ok(()));
            assert_eq!(PoolArc::count(&ipo), 1);
            assert_eq!(ipsec_delete_policy(net, &ipo), Err(Errno::ESRCH));
            assert_eq!(IPSEC_IN_USE.load(Ordering::Relaxed), 0);
        });
        assert_eq!(nout(), before);
    }

    #[test]
    fn the_tables_grow_with_the_routing_domains_and_keep_their_trees() {
        let _t = setup();
        let mut tables: Option<SpdTables> = None;
        let ipo = policy_of(flow(OUT), IPSP_DENY, su(PEER));
        let out = malloc_out(M_RTABLE);
        let add = |rnh: &mut SpdTree| {
            let added = rnh.add(
                ipo.ipo_addr.as_bytes(),
                Some(ipo.ipo_mask.as_bytes()),
                ipo.clone(),
            );
            assert!(added.is_ok());
        };
        let routes = |t: &Option<SpdTables>| -> Vec<bool> {
            t.iter()
                .flat_map(|t| t.iter())
                .map(|rnh| rnh.matches(ipo.ipo_addr.as_bytes()).is_some())
                .collect()
        };
        add(spd_tables_make(&mut tables, 1).unwrap());
        assert_eq!(routes(&tables), [false, true]);
        add(spd_tables_make(&mut tables, 4).unwrap());
        assert_eq!(routes(&tables), [false, true, false, false, true]);
        // A domain inside the array needs no longer one.
        add(spd_tables_make(&mut tables, 0).unwrap());
        assert_eq!(routes(&tables), [true, true, false, false, true]);
        assert_eq!(tables.as_ref().map(|t| t.len()), Some(5));
        assert_eq!(PoolArc::count(&ipo), 4);
        drop(tables);
        assert_eq!(PoolArc::count(&ipo), 1);
        assert_eq!(malloc_out(M_RTABLE), out);
    }

    #[test]
    fn a_walk_shows_each_policy_and_may_delete_it() {
        let _t = setup();
        let before = nout();
        let name = |ipo: &PoolArc<IpsecPolicy>| ipo.ipo_addr.sen_ip_dst().s_addr.to_ne_bytes()[1];
        net(|net| {
            let mut seen = Vec::new();
            assert_eq!(
                spd_table_walk(net, 0, |_, _| Err(Errno::EIO)),
                Ok(()),
                "no table"
            );
            for i in 0..20_u32 {
                let ipo = policy_of(flow_of(OUT, SRC, i << 16, 16), IPSP_DENY, su(PEER));
                ipsec_policy_insert(net, ipo).unwrap();
            }
            spd_table_walk(net, 0, |_, ipo| {
                seen.push(name(ipo));
                Ok(())
            })
            .unwrap();
            assert_eq!(seen, (0..20).collect::<Vec<_>>(), "in the keys' order");

            // The walker's error is the walk's, and ends it.
            let mut n = 0;
            let r = spd_table_walk(net, 0, |_, _| {
                n += 1;
                if n == 5 { Err(Errno::ENOMEM) } else { Ok(()) }
            });
            assert_eq!((r, n), (Err(Errno::ENOMEM), 5));

            // The one it is shown.
            seen.clear();
            let r = spd_table_walk(net, 0, |net, ipo| {
                seen.push(name(ipo));
                if name(ipo) % 2 == 0 {
                    ipsec_delete_policy(net, ipo)?;
                }
                Ok(())
            });
            assert_eq!(r, Ok(()));
            assert_eq!(seen, (0..20).collect::<Vec<_>>());

            // As SADB_X_FLUSH does: "the tree changed" after each.
            seen.clear();
            let r = spd_table_walk(net, 0, |net, ipo| {
                seen.push(name(ipo));
                ipsec_delete_policy(net, ipo)?;
                Err(Errno::EAGAIN)
            });
            assert_eq!(r, Ok(()));
            assert_eq!(seen, (0..20).filter(|i| i % 2 == 1).collect::<Vec<_>>());
            assert_eq!(IPSEC_IN_USE.load(Ordering::Relaxed), 0);
        });
        assert_eq!(nout(), before);
    }

    #[test]
    fn the_shared_lock_is_enough_to_look_at_the_policies() {
        let _t = setup();
        let ipo = net(|net| policy(net, IPSP_DENY, IN));
        // The dump of net.key.spd_dump.
        let shown = shared(|net| {
            let mut shown = Vec::new();
            spd_table_walk(net, 0, |net, ipo| {
                shown.push(ipo.n.get(net).ipo_type);
                Ok(())
            })
            .unwrap();
            shown
        });
        assert_eq!(shown, [IPSP_DENY]);
        net(|net| ipsec_delete_policy(net, &ipo)).unwrap();
    }
}
/* </TESTS> */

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
 * Copyright 2001 Niels Provos <provos@citi.umich.edu>
 * Copyright 2009 Henning Brauer <henning@openbsd.org>
 * Copyright 2011-2018 Alexander Bluhm <bluhm@openbsd.org>
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! pf's normalizer (`pf_norm.c`, N8.5f): the packets in reassembly, IPv4 and IPv6, queued
//! until they have no holes.
//!
//! Upstream: sys/net/pf_norm.c @ 3ce1f3f79392
//! LZ: sys/net/pf_norm.rs@e8249449d905
//!
//! A datagram in reassembly ([`PfFragment`]) is found by its id in the tree of its node
//! ([`PfFrnode`]), one node per protocol, source, destination, family, direction and routing
//! domain, and is on one list with every other, newest first, for the purge. Its fragments
//! ([`PfFrent`]) wait on its queue by offset; sixteen entry points into the queue
//! (`fr_firstoff`) keep the search for a fragment's neighbours short and its length bounded.
//! Everything is protected by `pf_frag_mtx`, whose guard ([`FragHeld`]) every function here
//! takes. Nothing outside this file calls it before N8.7's flip (docs/SCAFFOLDING.md).
//!
//! ## Deviations
//! - A pool's failure to be made is an error of `pf_normalize_init`; the C's `pool_init`
//!   panics.
//!
//! ## Redesign
//! - The records are items of recorded pools handled by counted handles. The two trees, the
//!   list and the queues are `hal`'s pinned collections, each bound to `pf_frag_mtx` by its
//!   guard. The list of datagrams holds one parked reference for the datagram's place on it
//!   and in its node's tree (a datagram is on both or on neither); the node tree holds none,
//!   since every datagram of a node holds the node (`fr_node`); a queue holds one for each
//!   fragment, and an entry point a handle. The C's pointers have no counts: what C frees too
//!   early is here a `panic(9)` of the element's drop, never a use of freed memory.
//! - What a record has for life is a plain member (`fr_id`, `fr_timeout`, `fr_gen`, a node's
//!   key, a fragment's header lengths and its flag); what changes is inside a cell the guard
//!   opens.
//! - `struct pf_frnode`'s lookup part is a value ([`PfFrnodeKey`]): the C looks a node up by a
//!   whole node on the stack.
//! - `PFFRAG_FRENT_HIWAT` and `PFFRAG_FRAG_HIWAT` are fractions of the machine's
//!   `NMBCLUSTERS`, which `pf_normalize_init` takes, as `pf_pool_limits_init` does.

use core::cmp::Ordering;
use core::mem::offset_of;
use core::ptr::from_ref;
use core::slice::from_mut;
use core::sync::atomic::Ordering::Relaxed;

use hal::cpu::intr::IPL_SOFTNET;
use hal::ds::pinlist::{PinEntry, PinList};
use hal::ds::pintree::{PinTree, PinTreeEntry};
use hal::mem::pod;
use hal::mem::pool::{Homed, PR_NOWAIT, PoolArc, PoolHome, TypedPool};
use hal::sync::mutex::{Mutexed, MutexedGuard};
use hal::sync::netlock::NetHeld;
use hal::sync::rwlock::ExclGuarded;
use hal::user::bytes_of_mut;
use sysdefs::base::endian::{htons, ntohs};
use sysdefs::base::errno::Errno;
use sysdefs::base::types::SaFamily;
use sysdefs::net::pfvar::{
    NCNT_FRAG_INSERT, NCNT_FRAG_REMOVALS, NCNT_FRAG_SEARCH, PF_DROP, PF_FRAG_ENTRY_LIMIT,
    PF_FRAG_ENTRY_POINTS, PF_FRAG_STALE, PF_LIMIT_FRAGS, PF_PASS, PF_REASS_NODF, PFRES_FRAG,
    PFRES_MEMORY, PFRES_SHORT, PFTM_FRAG, PfAddr,
};
use sysdefs::net::socket::{AF_INET, AF_INET6};
use sysdefs::netinet::icmp6::ICMP6_PACKET_TOO_BIG;
use sysdefs::netinet::in_::{IPPROTO_FRAGMENT, InAddr};
use sysdefs::netinet::ip::{IP_DF, IP_MAXPACKET, IP_MF, IP_OFFMASK, Ip};
use sysdefs::netinet::ip6::{
    IP6F_MORE_FRAG, IP6F_OFF_MASK, IPV6_MAXPACKET, Ip6Ext, Ip6Frag, Ip6Hdr,
};
use sysdefs::netinet6::in6::SockaddrIn6;
use sysdefs::netinet6::ip6_var::Ip6statCounters;

use crate::assert::{kassert, kpanic};
use crate::base::log::{LOG_DEBUG, LOG_INFO, LOG_NOTICE, LOG_WARNING};
use crate::net::if_var::Ifnet;
use crate::net::mbuf::{
    M_DONTWAIT, MTag, Mbuf, MbufBox, MbufList, PACKET_TAG_PF_REASSEMBLED, PF_TAG_REFRAGMENTED,
    m_adj, m_calchdrlen, m_cat, m_getptr, m_removehdr, ml_dequeue, ml_purge,
};
use crate::net::mbuf2::{m_tag_delete, m_tag_find, m_tag_get, m_tag_prepend};
use crate::net::pf::pd::{PfPdesc, pf_pull_hdr, reason_set};
use crate::net::pf::pf_ruleset::dpfprintf;
use crate::net::pf::pfvar::{PF_STATUS, made, pf_addr_compare, pf_pool_limit_set};
use crate::net::pf::rule::PF_DEFAULT_TIMEOUT;
use crate::net::proto::SockaddrView;
use crate::net::route::Rtentry;
use crate::netinet::ip_output::ip_store;
use crate::netinet6::frag6::frag6_deletefraghdr;
use crate::netinet6::icmp6::icmp6_error;
use crate::netinet6::ip6_forward::ip6_forward;
use crate::netinet6::ip6_input::ip6_set_bytes;
use crate::netinet6::ip6_output::{in6_proto_cksum_out, ip6_fragment, ip6_store};
use crate::netinet6::ip6_var::{
    IP6_FORWARDING, IPV6_FORWARDING, IPV6_FORWARDING_IPSEC, ip6stat_inc,
};
use crate::time::tc::getuptime;

/// `struct pf_frent`: one fragment of a datagram in reassembly.
struct PfFrent {
    home: PoolHome<PfFrent>,
    /// `fr_next`: the datagram's queue.
    fr_next: PinEntry<PfFrent>,
    /// `fe_hdrlen`: ipv4 header length with ip options; ipv6, extension, fragment header.
    fe_hdrlen: u16,
    /// `fe_extoff`: last extension header offset or 0.
    fe_extoff: u16,
    /// `fe_mff`: more fragment flag.
    fe_mff: bool,
    /// What an overlap changes, and the packet.
    run: ExclGuarded<PfFrentRun>,
}

/// The part of a [`PfFrent`] an overlap changes.
struct PfFrentRun {
    /// `fe_off`: fragment offset.
    fe_off: u16,
    /// `fe_len`: fragment length.
    fe_len: u16,
    /// `fe_m`: the packet, once its fragment is queued, until it is joined or freed.
    fe_m: Option<MbufBox>,
}

/// A counted handle to a [`PfFrent`].
type PfFrentRef = PoolArc<PfFrent>;

hal::pool_home!(PfFrent, home);

impl PfFrent {
    /// A fragment of `len` bytes at `off` behind `hdrlen` bytes of headers, on no queue, its
    /// packet not in it yet.
    fn new(hdrlen: u16, extoff: u16, off: u16, len: u16, mff: bool) -> Self {
        Self {
            home: PoolHome::new(),
            fr_next: PinEntry::new(),
            fe_hdrlen: hdrlen,
            fe_extoff: extoff,
            fe_mff: mff,
            run: ExclGuarded::keyed(
                PF_FRAG_MTX.id(),
                0,
                PfFrentRun {
                    fe_off: off,
                    fe_len: len,
                    fe_m: None,
                },
            ),
        }
    }

    /// `fe_off`.
    fn off(&self, g: &FragHeld<'_>) -> u16 {
        self.run.get(g).fe_off
    }

    /// `fe_off + fe_len`, an `int` in the C.
    fn end(&self, g: &FragHeld<'_>) -> u32 {
        let r = self.run.get(g);
        u32::from(r.fe_off) + u32::from(r.fe_len)
    }
}

hal::pin_adapter!(
    /// `TAILQ_HEAD(pf_fragq, pf_frent)`: a datagram's fragments by offset.
    PfFragq: PfFrent, fr_next
);

/// What tells one [`PfFrnode`] from another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PfFrnodeKey {
    /// `fn_src`: ip source address.
    fn_src: PfAddr,
    /// `fn_dst`: ip destination address.
    fn_dst: PfAddr,
    /// `fn_rdomain`: routing domain.
    fn_rdomain: u16,
    /// `fn_af`: address family.
    fn_af: SaFamily,
    /// `fn_proto`: protocol for fragments in `fn_tree`.
    fn_proto: u8,
    /// `fn_direction`: pf packet direction.
    fn_direction: u8,
}

/// `struct pf_frnode`: the datagrams in reassembly of one [`PfFrnodeKey`].
struct PfFrnode {
    home: PoolHome<PfFrnode>,
    /// `fn_entry`: `pf_frnode_tree`.
    fn_entry: PinTreeEntry<PfFrnode>,
    /// What the node is found by.
    key: PfFrnodeKey,
    /// `fn_tree`: matching fragments, lookup by id.
    fn_tree: PinTree<PfFragTree>,
    /// The node's counts.
    run: ExclGuarded<PfFrnodeRun>,
}

/// The counts of a [`PfFrnode`].
struct PfFrnodeRun {
    /// `fn_fragments`: number of entries in `fn_tree`.
    fn_fragments: u32,
    /// `fn_gen`: `fr_gen` of newest entry in `fn_tree`.
    fn_gen: u32,
}

/// A counted handle to a [`PfFrnode`].
type PfFrnodeRef = PoolArc<PfFrnode>;

hal::pool_home!(PfFrnode, home);

impl PfFrnode {
    /// A node of no datagram, on no tree.
    fn new(key: PfFrnodeKey) -> Self {
        Self {
            home: PoolHome::new(),
            fn_entry: PinTreeEntry::new(),
            key,
            fn_tree: PinTree::new(),
            run: ExclGuarded::keyed(
                PF_FRAG_MTX.id(),
                0,
                PfFrnodeRun {
                    fn_fragments: 0,
                    fn_gen: 0,
                },
            ),
        }
    }
}

hal::pin_tree_adapter!(
    /// `RB_HEAD(pf_frnode_tree, pf_frnode)`.
    PfFrnodeTree: PfFrnode, fn_entry, |a: &PfFrnode, b: &PfFrnode| pf_frnode_compare(&a.key, &b.key)
);

/// `struct pf_fragment`: a datagram in reassembly.
struct PfFragment {
    home: PoolHome<PfFragment>,
    /// `fr_entry`: its node's `fn_tree`.
    fr_entry: PinTreeEntry<PfFragment>,
    /// `frag_next`: `pf_fragqueue`.
    frag_next: PinEntry<PfFragment>,
    /// `fr_queue`: the fragments by offset.
    fr_queue: PinList<PfFragq>,
    /// `fr_node`: ip src/dst/proto/af for fragments.
    fr_node: PfFrnodeRef,
    /// `fr_id`: fragment id for reassemble.
    fr_id: u32,
    /// `fr_timeout`: when the first fragment came.
    fr_timeout: i32,
    /// `fr_gen`: generation number (per `pf_frnode`).
    fr_gen: u32,
    /// What the queue's changes keep.
    run: ExclGuarded<PfFragmentRun>,
}

/// The part of a [`PfFragment`] that follows its queue.
struct PfFragmentRun {
    /// `fr_firstoff[PF_FRAG_ENTRY_POINTS]`: the first fragment of each entry point.
    fr_firstoff: [Option<PfFrentRef>; PF_FRAG_ENTRY_POINTS],
    /// `fr_entries[PF_FRAG_ENTRY_POINTS]`: count entries between pointers.
    fr_entries: [u8; PF_FRAG_ENTRY_POINTS],
    /// `fr_maxlen`: maximum length of single fragment.
    fr_maxlen: u16,
    /// `fr_holes`: number of holes in the queue.
    fr_holes: u16,
}

/// A counted handle to a [`PfFragment`].
type PfFragRef = PoolArc<PfFragment>;

hal::pool_home!(PfFragment, home);

impl PfFragment {
    /// The datagram `id` of `node`, the `gen`-th of it, whose first fragment, of `len` bytes,
    /// came at `now`: one hole, on no tree nor list.
    fn new(node: PfFrnodeRef, id: u32, r#gen: u32, now: i32, len: u16) -> Self {
        Self {
            home: PoolHome::new(),
            fr_entry: PinTreeEntry::new(),
            frag_next: PinEntry::new(),
            fr_queue: PinList::new(),
            fr_node: node,
            fr_id: id,
            fr_timeout: now,
            fr_gen: r#gen,
            run: ExclGuarded::keyed(
                PF_FRAG_MTX.id(),
                0,
                PfFragmentRun {
                    fr_firstoff: [const { None }; PF_FRAG_ENTRY_POINTS],
                    fr_entries: [0; PF_FRAG_ENTRY_POINTS],
                    fr_maxlen: len,
                    fr_holes: 1,
                },
            ),
        }
    }
}

hal::pin_tree_adapter!(
    /// `RB_HEAD(pf_frag_tree, pf_fragment)`: a node's datagrams by id.
    PfFragTree: PfFragment, fr_entry, pf_frag_compare
);

hal::pin_adapter!(
    /// `TAILQ_HEAD(pf_fragqueue, pf_fragment)`: every datagram in reassembly.
    PfFragqueue: PfFragment, frag_next
);

/// Why a fragment does not fit in the datagram it belongs to.
enum Unfit {
    /// It brings nothing the queue has not: it is lost, for no counted reason.
    Covered,
    /// It overlaps in IPv6, or ends the datagram elsewhere than another did.
    Contradicts,
    /// The queue lost a part that cannot go back: there is no way to recover.
    Broken,
}

/// `struct pf_fragment_tag`: what `pf_reassemble6` leaves on a datagram it joined
/// (`PACKET_TAG_PF_REASSEMBLED`) for [`pf_refragment6`] to split it as it came.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PfFragmentTag {
    /// `ft_hdrlen`: header length of reassembled pkt.
    ft_hdrlen: u16,
    /// `ft_extoff`: last extension header offset or 0.
    ft_extoff: u16,
    /// `ft_maxlen`: maximum fragment payload length.
    ft_maxlen: u16,
}

impl PfFragmentTag {
    /// The size of the tag's data.
    const LEN: usize = 6;

    /// The tag's data, read by this file alone.
    fn to_bytes(self) -> [u8; Self::LEN] {
        let [[a, b], [c, d], [e, f]] =
            [self.ft_hdrlen, self.ft_extoff, self.ft_maxlen].map(u16::to_ne_bytes);
        [a, b, c, d, e, f]
    }

    /// What `pf_reassemble6` wrote in `t`.
    fn of(t: &MTag) -> Self {
        let [a, b, c, d, e, f, ..] = t.bytes();
        Self {
            ft_hdrlen: u16::from_ne_bytes([a, b]),
            ft_extoff: u16::from_ne_bytes([c, d]),
            ft_maxlen: u16::from_ne_bytes([e, f]),
        }
    }
}

/// Where a refragmented packet goes: the interface, the address of the next hop on it and
/// the route.
pub type PfOut6<'a> = (&'static Ifnet, &'a SockaddrIn6, Option<&'a Rtentry>);

/// `pf_frag_mtx` held: what every function of the fragment queues takes, and what opens
/// their records' cells.
pub type FragHeld<'a> = MutexedGuard<'a, ()>;

/// `pf_frag_mtx`: protects the fragment queues (`PF_FRAG_LOCK`).
static PF_FRAG_MTX: Mutexed<()> = Mutexed::new(IPL_SOFTNET, ());

/// `pf_fragqueue`: every datagram in reassembly, the last found or made first.
static PF_FRAGQUEUE: PinList<PfFragqueue> = PinList::new();

/// `pf_frnode_tree`.
static PF_FRNODE_TREE: PinTree<PfFrnodeTree> = PinTree::new();

/// `pf_frent_pl`.
static PF_FRENT_PL: TypedPool<PfFrent> = TypedPool::new();
/// `pf_frag_pl`.
static PF_FRAG_PL: TypedPool<PfFragment> = TypedPool::new();
/// `pf_frnode_pl`.
static PF_FRNODE_PL: TypedPool<PfFrnode> = TypedPool::new();

/// `PF_FRAG_LOCK()`: also held by who copies or clears the counters the fragments keep
/// (`pf_status.fragments`, `pf_status.ncounters`).
pub fn pf_frag_lock() -> FragHeld<'static> {
    PF_FRAG_MTX.lock()
}

/// `pf_normalize_init`: the pools and their bounds on a machine of `nmbclusters` mbuf
/// clusters: a fragment holds a cluster, so a sixteenth of them may wait here
/// (`PFFRAG_FRENT_HIWAT`), of half as many datagrams (`PFFRAG_FRAG_HIWAT`).
pub fn pf_normalize_init(nmbclusters: u32) -> Result<(), Errno> {
    made(PF_FRENT_PL.init_recorded(IPL_SOFTNET, 0, "pffrent"))?;
    made(PF_FRNODE_PL.init_recorded(IPL_SOFTNET, 0, "pffrnode"))?;
    made(PF_FRAG_PL.init_recorded(IPL_SOFTNET, 0, "pffrag"))?;

    PF_FRAG_PL.set_hiwat(nmbclusters / 32);
    PF_FRENT_PL.set_hardlimit(nmbclusters / 16)?;
    pf_pool_limit_set(PF_LIMIT_FRAGS, &PF_FRENT_PL);
    Ok(())
}

/// `pf_frnode_compare`.
fn pf_frnode_compare(a: &PfFrnodeKey, b: &PfFrnodeKey) -> Ordering {
    a.fn_proto
        .cmp(&b.fn_proto)
        .then(a.fn_af.cmp(&b.fn_af))
        .then(a.fn_direction.cmp(&b.fn_direction))
        .then(a.fn_rdomain.cmp(&b.fn_rdomain))
        .then_with(|| pf_addr_compare(&a.fn_src, &b.fn_src, a.fn_af))
        .then_with(|| pf_addr_compare(&a.fn_dst, &b.fn_dst, a.fn_af))
}

/// `pf_frag_compare`.
fn pf_frag_compare(a: &PfFragment, b: &PfFragment) -> Ordering {
    a.fr_id.cmp(&b.fr_id)
}

/// A handle to the record `e` that a tree, a list or a queue lends.
fn counted<T: Homed>(e: &T) -> PoolArc<T> {
    match PoolArc::from_ref(e) {
        Some(h) => h,
        None => kpanic(format_args!("pf_norm: a record of no pool")),
    }
}

/// `pf_status.ncounters[i]++`.
fn count(i: usize) {
    let c = &PF_STATUS.ncounters[i];
    c.set(c.get().wrapping_add(1));
}

/// A pool's item from `get`, the oldest datagrams flushed for a second try when it has none.
fn get_or_flush<T>(g: &mut FragHeld<'_>, mut get: impl FnMut() -> Option<T>) -> Option<T> {
    get().or_else(|| {
        pf_flush_fragments(g);
        get()
    })
}

/// `pf_purge_expired_fragments`: frees the datagrams whose first fragment came more than the
/// `frag` timeout ago.
pub fn pf_purge_expired_fragments() {
    let now = getuptime();
    pf_purge_expired_fragments_at(&mut pf_frag_lock(), now);
}

/// [`pf_purge_expired_fragments`] at the uptime `now`.
fn pf_purge_expired_fragments_at(g: &mut FragHeld<'_>, now: i64) {
    let expire = (now - i64::from(PF_DEFAULT_TIMEOUT[PFTM_FRAG].get())) as i32;
    while let Some(frag) = PF_FRAGQUEUE.last(g).filter(|f| f.fr_timeout <= expire) {
        dpfprintf(
            LOG_NOTICE,
            format_args!("expiring {}({frag:p})", frag.fr_id as i32),
        );
        let frag = counted(frag);
        pf_free_fragment(g, frag);
    }
}

/// `pf_flush_fragments`: tries to flush old fragments to make space for new ones, a tenth of
/// the entries.
fn pf_flush_fragments(g: &mut FragHeld<'_>) {
    let have = PF_STATUS.fragments.get();
    let goal = (u64::from(have) * 9 / 10) as u32;
    dpfprintf(
        LOG_NOTICE,
        format_args!("trying to free > {} frents", have - goal),
    );
    while goal < PF_STATUS.fragments.get()
        && let Some(frag) = PF_FRAGQUEUE.last(g).map(counted)
    {
        pf_free_fragment(g, frag);
    }
}

/// `pf_free_fragment`: takes the datagram off its node and the list and frees it, with the
/// fragments still on its queue and their packets; the node too when it was its last.
fn pf_free_fragment(g: &mut FragHeld<'_>, frag: PfFragRef) {
    let frnode = &frag.fr_node;
    frnode.fn_tree.remove(g, &frag);
    let run = frnode.run.get_mut(g);
    kassert!(run.fn_fragments >= 1);
    run.fn_fragments -= 1;
    if run.fn_fragments == 0 {
        kassert!(frnode.fn_tree.is_empty(g));
        PF_FRNODE_TREE.remove(g, frnode);
    }
    PF_FRAGQUEUE.remove(g, &frag);

    // Free all fragment entries
    while let Some(frent) = pf_frent_dequeue(g, &frag) {
        pf_free_frent(g, frent);
    }
    // The list's reference; the caller's handle is the last, and the node's goes with it.
    drop(PoolArc::drop_parked(&*frag));
}

/// `pf_find_fragment`: the datagram `id` of the node of `key`, the newest of the list from
/// now on; none when there is none, or when it is stale, and then it is freed.
fn pf_find_fragment(g: &mut FragHeld<'_>, key: &PfFrnodeKey, id: u32) -> Option<PfFragRef> {
    let frnode = PF_FRNODE_TREE.find_by(g, |n| pf_frnode_compare(key, &n.key));
    count(NCNT_FRAG_SEARCH);
    let frnode = frnode?;
    let run = frnode.run.get(g);
    kassert!(run.fn_fragments >= 1);
    let frag = frnode.fn_tree.find_by(g, |f| id.cmp(&f.fr_id))?;

    // An id is 16 bits in IPv4: at a high rate of fragments a sender uses one again while the
    // datagram that had it before still waits here for a fragment that was lost, and the two
    // would be joined (RFC 4963). So a datagram is stale once its node has made too many
    // after it. The bound is no setting of its own: it is the `frag` timeout at
    // PF_FRAG_STALE datagrams a second, 12,000 for the default minute.
    let stale = PF_DEFAULT_TIMEOUT[PFTM_FRAG]
        .get()
        .wrapping_mul(PF_FRAG_STALE);
    let is_stale = run.fn_gen.wrapping_sub(frag.fr_gen) >= stale;
    let frag = counted(frag);
    if is_stale {
        dpfprintf(
            LOG_NOTICE,
            format_args!(
                "stale fragment {}({:p}), gen {}, num {}",
                frag.fr_id as i32, &*frag, frag.fr_gen, run.fn_fragments
            ),
        );
        pf_free_fragment(g, frag);
        return None;
    }
    PF_FRAGQUEUE.remove(g, &frag);
    PF_FRAGQUEUE.insert_head(g, frag.as_pin());
    Some(frag)
}

/// `pf_create_fragment`: an entry for the fragment `new` describes, on no queue yet; the
/// oldest datagrams are flushed when there is none.
fn pf_create_fragment(
    g: &mut FragHeld<'_>,
    mut new: impl FnMut() -> PfFrent,
    reason: &mut u16,
) -> Option<PfFrentRef> {
    let Some(frent) = get_or_flush(g, || PF_FRENT_PL.get_homed(PR_NOWAIT, &mut new)) else {
        reason_set(Some(reason), PFRES_MEMORY);
        return None;
    };
    let n = &PF_STATUS.fragments;
    n.set(n.get().wrapping_add(1));
    Some(frent)
}

/// The entry `frent`, on no queue, given back (`pf_create_fragment` undone), with its packet
/// if it has it.
fn pf_free_frent(g: &mut FragHeld<'_>, frent: PfFrentRef) {
    drop(frent.run.get_mut(g).fe_m.take());
    kassert!(PoolArc::count(&frent) == 1);
    let n = &PF_STATUS.fragments;
    n.set(n.get().wrapping_sub(1));
}

/// Takes the first fragment off the queue of a datagram that is being joined or freed: its
/// entry points and its count of holes are not kept any more.
fn pf_frent_dequeue(g: &mut FragHeld<'_>, frag: &PfFragment) -> Option<PfFrentRef> {
    let frent = counted(frag.fr_queue.first(g)?);
    // The one entry point that may name it.
    let index = pf_frent_index(frent.off(g));
    drop(frag.run.get_mut(g).fr_firstoff[index].take());
    frag.fr_queue.remove(g, &frent);
    drop(PoolArc::drop_parked(&*frent));
    count(NCNT_FRAG_REMOVALS);
    Some(frent)
}

/// `pf_frent_holes`: how many holes more the queue of `frag` has with `frent` on it than
/// without: one in the middle of a hole splits it in two, and each side that touches a
/// neighbour or an end of the datagram closes one.
fn pf_frent_holes(g: &FragHeld<'_>, frag: &PfFragment, frent: &PfFrent) -> i16 {
    let (off, end) = (u32::from(frent.off(g)), frent.end(g));
    let before = match frag.fr_queue.prev(g, frent) {
        None => off == 0,
        Some(prev) => {
            kassert!(off != 0);
            off == prev.end(g)
        }
    };
    let after = match frag.fr_queue.next(g, frent) {
        None => !frent.fe_mff,
        Some(next) => {
            kassert!(frent.fe_mff);
            u32::from(next.off(g)) == end
        }
    };
    1 - i16::from(before) - i16::from(after)
}

/// `pf_frent_index`: the entry point of a fragment at `off`.
///
/// A datagram of 65,535 bytes may come in 8,192 fragments. With one entry point for each
/// 4,096 bytes a search looks at 16 of them at most and then at the fragments of one, no more
/// than 512 (and [`PF_FRAG_ENTRY_LIMIT`] allows fewer).
fn pf_frent_index(off: u16) -> usize {
    const _: () = assert!(PF_FRAG_ENTRY_POINTS == 16);
    usize::from(off) / (0x1_0000 / PF_FRAG_ENTRY_POINTS)
}

/// `pf_frent_insert`: queues `frent` behind `prev`, first when there is none, and keeps the
/// entry points and the count of holes. `ENOBUFS`, nothing changed, when its entry point has
/// its [`PF_FRAG_ENTRY_LIMIT`] fragments already: over the datagram's 4,096 bytes there, an
/// average of 64 bytes each, which no honest sender goes below.
fn pf_frent_insert(
    g: &mut FragHeld<'_>,
    frag: &PfFragment,
    frent: &PfFrentRef,
    prev: Option<&PfFrentRef>,
) -> Result<(), Errno> {
    let off = frent.off(g);
    let index = pf_frent_index(off);
    let entries = &mut frag.run.get_mut(g).fr_entries[index];
    if *entries >= PF_FRAG_ENTRY_LIMIT {
        return Err(Errno::ENOBUFS);
    }
    *entries += 1;

    PoolArc::park(frent);
    match prev {
        None => frag.fr_queue.insert_head(g, frent.as_pin()),
        Some(prev) => {
            kassert!(prev.end(g) <= u32::from(off));
            frag.fr_queue.insert_after(g, prev, frent.as_pin());
        }
    }
    count(NCNT_FRAG_INSERT);

    let first = frag.run.get(g).fr_firstoff[index]
        .as_ref()
        .is_none_or(|first| off < first.off(g));
    kassert!(prev.is_some_and(|p| pf_frent_index(p.off(g)) == index) != first);
    if first {
        frag.run.get_mut(g).fr_firstoff[index] = Some(frent.clone());
    }

    let holes = pf_frent_holes(g, frag, frent);
    let run = frag.run.get_mut(g);
    run.fr_holes = run.fr_holes.wrapping_add_signed(holes);
    Ok(())
}

/// `pf_frent_remove`: takes `frent` off the queue of `frag` and keeps the entry points and
/// the count of holes; the entry is its caller's.
fn pf_frent_remove(g: &mut FragHeld<'_>, frag: &PfFragment, frent: &PfFrentRef) {
    let holes = pf_frent_holes(g, frag, frent);
    let index = pf_frent_index(frent.off(g));
    let first = frag.run.get(g).fr_firstoff[index]
        .as_ref()
        .is_some_and(|first| PoolArc::ptr_eq(first, frent));
    // The entry point's next fragment, if it has one, is its first now.
    let next = frag
        .fr_queue
        .next(g, frent)
        .filter(|next| first && pf_frent_index(next.off(g)) == index)
        .map(counted);

    let run = frag.run.get_mut(g);
    run.fr_holes = run.fr_holes.wrapping_sub_signed(holes);
    if first {
        run.fr_firstoff[index] = next;
    }
    kassert!(run.fr_entries[index] > 0);
    run.fr_entries[index] -= 1;

    frag.fr_queue.remove(g, frent);
    drop(PoolArc::drop_parked(&**frent));
    count(NCNT_FRAG_REMOVALS);
}

/// `pf_frent_previous`: the queued fragment that a new one at `off` goes behind; none when it
/// goes first. The queue is not empty.
fn pf_frent_previous<'a>(
    g: &'a FragHeld<'_>,
    frag: &'a PfFragment,
    off: u16,
) -> Option<&'a PfFrent> {
    // Most fragments come in order: behind the last.
    let last = frag.fr_queue.last(g)?;
    if last.off(g) <= off {
        return Some(last);
    }
    // One is behind it, so an entry point from its own on has a first fragment.
    let first: &PfFrent = frag.run.get(g).fr_firstoff[pf_frent_index(off)..]
        .iter()
        .flatten()
        .next()?;
    if first.off(g) > off {
        // The one just behind the new fragment: the one it goes behind is before that.
        return frag.fr_queue.prev(g, first);
    }
    // The first of its own entry point: on to the last one that is not behind it.
    let mut prev = first;
    while let Some(next) = frag.fr_queue.next(g, prev).filter(|n| n.off(g) <= off) {
        prev = next;
    }
    Some(prev)
}

/// A datagram `id` of the node of `key` whose first fragment has `len` bytes, on its node,
/// which is made if there is none, and first on the list; its queue is empty. None when no
/// pool item can be had even after a flush.
fn pf_new_fragment(
    g: &mut FragHeld<'_>,
    key: &PfFrnodeKey,
    id: u32,
    len: u16,
) -> Option<PfFragRef> {
    let found = PF_FRNODE_TREE
        .find_by(g, |n| pf_frnode_compare(key, &n.key))
        .map(counted);
    let frnode = match found {
        Some(n) => n,
        None => get_or_flush(g, || {
            PF_FRNODE_PL.get_homed(PR_NOWAIT, || PfFrnode::new(*key))
        })?,
    };
    let r#gen = frnode.run.get(g).fn_gen;
    let now = getuptime() as i32;
    // The flush for this one may free the node's last datagram and take the node off the
    // tree: the handle keeps it, and the count below puts it back.
    let frag = get_or_flush(g, || {
        PF_FRAG_PL.get_homed(PR_NOWAIT, || {
            PfFragment::new(frnode.clone(), id, r#gen, now, len)
        })
    })?;

    let mut put = frnode.fn_tree.insert(g, frag.as_pin()).is_none();
    let run = frnode.run.get_mut(g);
    run.fn_gen = r#gen.wrapping_add(1);
    run.fn_fragments += 1;
    if run.fn_fragments == 1 {
        put &= PF_FRNODE_TREE.insert(g, frnode.as_pin()).is_none();
    }
    if !put {
        // `pf_find_fragment` found neither.
        kpanic(format_args!("pf_new_fragment: a datagram there already"));
    }
    PoolArc::park(&frag);
    PF_FRAGQUEUE.insert_head(g, frag.as_pin());
    Some(frag)
}

/// Makes room for `frent` on the queue of `frag`, which is not empty: what it has in common
/// with the fragment before it goes from its head, and what it has in common with those
/// behind goes from theirs, or they go whole. The fragment it goes behind, and how many bytes
/// it lost. IPv4 only: an overlap in IPv6 is a contradiction.
fn pf_trim_fragment(
    g: &mut FragHeld<'_>,
    frag: &PfFragment,
    frent: &PfFrentRef,
) -> Result<(Option<PfFrentRef>, u16), Unfit> {
    let inet = frag.fr_node.key.fn_af == AF_INET;
    let (off, end) = (frent.off(g), frent.end(g));

    // One fragment ends the datagram (no more fragments flag): nothing goes past its end, no
    // other ends there and none before it says it is the last.
    let contradicts = frag.fr_queue.last(g).is_some_and(|last| {
        // Maximum data we have seen already
        match end.cmp(&last.end(g)) {
            Ordering::Less => !frent.fe_mff,
            Ordering::Equal => frent.fe_mff != last.fe_mff,
            Ordering::Greater => !last.fe_mff,
        }
    });
    if contradicts {
        return Err(Unfit::Contradicts);
    }

    let prev = pf_frent_previous(g, frag, off).map(counted);
    let mut precut = 0;
    if let Some(prev_end) = prev.as_ref().map(|p| p.end(g))
        && prev_end > u32::from(off)
    {
        if !inet {
            return Err(Unfit::Contradicts);
        }
        if prev_end >= end {
            dpfprintf(LOG_NOTICE, format_args!("new frag overlapped"));
            return Err(Unfit::Covered);
        }
        // Less than its length.
        precut = (prev_end - u32::from(off)) as u16;
        dpfprintf(LOG_NOTICE, format_args!("frag head overlap {precut}"));
        let run = frent.run.get_mut(g);
        run.fe_off += precut;
        run.fe_len -= precut;
    }

    // Those behind that it reaches into, one after another.
    loop {
        let after = match &prev {
            None => frag.fr_queue.first(g),
            Some(prev) => frag.fr_queue.next(g, prev),
        };
        let Some(after) = after.filter(|a| end > u32::from(a.off(g))).map(counted) else {
            return Ok((prev, precut));
        };
        if !inet {
            return Err(Unfit::Contradicts);
        }
        let whole = end >= after.end(g);
        // One that stays goes back on: its new offset may be another entry point's.
        pf_frent_remove(g, frag, &after);
        if whole {
            dpfprintf(LOG_NOTICE, format_args!("old frag overlapped"));
            pf_free_frent(g, after);
            continue;
        }
        let run = after.run.get_mut(g);
        // Less than its length.
        let aftercut = (end - u32::from(run.fe_off)) as u16;
        dpfprintf(LOG_NOTICE, format_args!("frag tail overlap {aftercut}"));
        if let Some(m) = &run.fe_m {
            m_adj(m, i32::from(aftercut));
        }
        run.fe_off += aftercut;
        run.fe_len -= aftercut;
        if pf_frent_insert(g, frag, &after, prev.as_ref()).is_err() {
            dpfprintf(LOG_WARNING, format_args!("fragment requeue limit exceeded"));
            pf_free_frent(g, after);
            return Err(Unfit::Broken);
        }
        return Ok((prev, precut));
    }
}

/// Queues `frent` on the datagram `id` of the node of `key`, made if this is its first
/// fragment. The datagram, and how many bytes the fragment lost at its head, for its packet
/// to lose too; or, with `frent` on no queue, the reason to count, none for a fragment that
/// brings nothing.
fn pf_queue_fragment(
    g: &mut FragHeld<'_>,
    key: &PfFrnodeKey,
    id: u32,
    frent: &PfFrentRef,
) -> Result<(PfFragRef, u16), Option<u16>> {
    const BAD: Option<u16> = Some(PFRES_FRAG);
    let (off, end) = (frent.off(g), frent.end(g));
    let len = frent.run.get(g).fe_len;

    if len == 0 {
        dpfprintf(LOG_NOTICE, format_args!("bad fragment: len 0"));
        return Err(BAD);
    }
    // Offsets are multiples of 8: only the last fragment may end elsewhere.
    if frent.fe_mff && len & 0x7 != 0 {
        dpfprintf(LOG_NOTICE, format_args!("bad fragment: mff and len {len}"));
        return Err(BAD);
    }
    // IP_MAXPACKET == IPV6_MAXPACKET: from here on every offset and end fits in 16 bits.
    if end as usize > IP_MAXPACKET {
        dpfprintf(LOG_NOTICE, format_args!("bad fragment: max packet {end}"));
        return Err(BAD);
    }
    if key.fn_af == AF_INET {
        let id = id as i32;
        dpfprintf(LOG_INFO, format_args!("reass frag {id} @ {off}-{end}"));
    } else {
        dpfprintf(LOG_INFO, format_args!("reass frag {id:#08x} @ {off}-{end}"));
    }

    let (frag, prev, precut) = match pf_find_fragment(g, key, id) {
        None => {
            let frag = pf_new_fragment(g, key, id, len).ok_or(Some(PFRES_MEMORY))?;
            (frag, None, 0)
        }
        Some(frag) => {
            // Remember maximum fragment len for refragmentation
            let run = frag.run.get_mut(g);
            run.fr_maxlen = run.fr_maxlen.max(len);
            match pf_trim_fragment(g, &frag, frent) {
                Ok((prev, precut)) => (frag, prev, precut),
                Err(Unfit::Covered) => return Err(None),
                Err(Unfit::Contradicts) if key.fn_af == AF_INET => return Err(BAD),
                Err(why) => {
                    if matches!(why, Unfit::Contradicts) {
                        // An IPv6 datagram with an overlapping fragment is discarded whole
                        // and in silence, what came and what comes (RFC 5722, errata 3089).
                        dpfprintf(LOG_NOTICE, format_args!("flush overlapping fragments"));
                    }
                    pf_free_fragment(g, frag);
                    return Err(BAD);
                }
            }
        }
    };

    // A part of the queue that is too long: there is no way to recover.
    if pf_frent_insert(g, &frag, frent, prev.as_ref()).is_err() {
        dpfprintf(LOG_WARNING, format_args!("fragment queue limit exceeded"));
        pf_free_fragment(g, frag);
        return Err(BAD);
    }
    Ok((frag, precut))
}

/// `pf_fillup_fragment`: the fragment `frent`, whose packet is `m`, on the queue of the
/// datagram `id` of the node of `key`. The packet is the queue's from then on; a fragment
/// that is refused gives it back as it came, its entry freed, for `pf_test` to log and drop.
fn pf_fillup_fragment(
    g: &mut FragHeld<'_>,
    key: &PfFrnodeKey,
    id: u32,
    frent: PfFrentRef,
    m: MbufBox,
    reason: &mut u16,
) -> Result<PfFragRef, MbufBox> {
    match pf_queue_fragment(g, key, id, &frent) {
        Ok((frag, precut)) => {
            // Its head goes only now, with the IP header: `pf_test` never sees it again.
            m_adj(&m, i32::from(precut));
            frent.run.get_mut(g).fe_m = Some(m);
            Ok(frag)
        }
        Err(why) => {
            if let Some(why) = why {
                reason_set(Some(reason), why);
            }
            pf_free_frent(g, frent);
            Err(m)
        }
    }
}

/// Cuts what the packet `m` has behind its first `len` bytes.
fn trim_to(m: &Mbuf, len: u32) {
    let have = m.m_pkthdr().len.get();
    let len = len as i32;
    if len < have {
        m_adj(m, len - have);
    }
}

/// `pf_join_fragment`: the packets of the whole datagram `frag` as one, the first with its
/// headers; the datagram is freed. The caller sets the length of the header mbuf.
fn pf_join_fragment(g: &mut FragHeld<'_>, frag: PfFragRef) -> MbufBox {
    let mut joined: Option<MbufBox> = None;
    while let Some(frent) = pf_frent_dequeue(g, &frag) {
        let hdrlen = frent.fe_hdrlen;
        let run = frent.run.get_mut(g);
        let (len, m) = (u32::from(run.fe_len), run.fe_m.take());
        pf_free_frent(g, frent);
        let Some(mut m) = m else {
            kpanic(format_args!("pf_join_fragment: a fragment with no packet"));
        };
        match &mut joined {
            None => {
                trim_to(&m, u32::from(hdrlen) + len);
                // The chain behind its first mbuf put together again, as `ip_input` does: what
                // fits goes into the first.
                let rest = m.m_next.take();
                m_cat(&mut m, rest);
                joined = Some(m);
            }
            Some(first) => {
                m_adj(&m, i32::from(hdrlen));
                trim_to(&m, len);
                m_removehdr(&mut m);
                m_cat(first, Some(m));
            }
        }
    }
    pf_free_fragment(g, frag);
    match joined {
        Some(m) => m,
        None => kpanic(format_args!("pf_join_fragment: an empty queue")),
    }
}

/// The IPv4 header at the start of `m`; none when its first mbuf does not have it whole,
/// which the input and the output paths make sure of before pf.
fn ip_of(m: &Mbuf) -> Option<Ip> {
    pod::at(m.data(), 0)
}

/// `REASON_SET(reason, why)` and the verdict of a packet dropped, given back for `pf_test` to
/// log and free.
fn drop_packet(m: MbufBox, reason: &mut u16, why: u16) -> (u8, Option<MbufBox>) {
    reason_set(Some(reason), why);
    (PF_DROP, Some(m))
}

/// `pf_reassemble`: the IPv4 fragment `m`, going `dir` in the routing domain `rdomain`,
/// queued. The verdict and the packet: `PF_PASS` with none while its datagram has holes,
/// `PF_PASS` with the whole datagram once it has none, and `PF_DROP`, the reason set, with
/// the fragment as it came or a datagram of more than 65,535 bytes.
fn pf_reassemble(
    g: &mut FragHeld<'_>,
    m: MbufBox,
    dir: u8,
    rdomain: u16,
    reason: &mut u16,
) -> (u8, Option<MbufBox>) {
    let Some(ip) = ip_of(&m) else {
        return drop_packet(m, reason, PFRES_SHORT);
    };
    let hdrlen = u16::from(ip.ip_hl()) << 2;
    let ip_off = ntohs(ip.ip_off);
    // `pf_walk_header` made sure of this one.
    let Some(len) = ntohs(ip.ip_len).checked_sub(hdrlen) else {
        return drop_packet(m, reason, PFRES_SHORT);
    };

    // Get an entry for the fragment queue
    let new = || {
        let off = (ip_off & IP_OFFMASK) << 3;
        PfFrent::new(hdrlen, 0, off, len, ip_off & IP_MF != 0)
    };
    let Some(frent) = pf_create_fragment(g, new, reason) else {
        return (PF_DROP, Some(m));
    };
    let v4 = |a: InAddr| {
        let mut addr = PfAddr::zeroed();
        addr.set_addr32(0, a.s_addr);
        addr
    };
    let key = PfFrnodeKey {
        fn_src: v4(ip.ip_src),
        fn_dst: v4(ip.ip_dst),
        fn_rdomain: rdomain,
        fn_af: AF_INET,
        fn_proto: ip.ip_p,
        fn_direction: dir,
    };
    let frag = match pf_fillup_fragment(g, &key, u32::from(ip.ip_id), frent, m, reason) {
        Ok(frag) => frag,
        Err(m) => return (PF_DROP, Some(m)),
    };

    // The packet is the queue's now: one that has holes gives none back.
    let holes = frag.run.get(g).fr_holes;
    if holes != 0 {
        let id = frag.fr_id as i32;
        dpfprintf(LOG_DEBUG, format_args!("frag {id}, holes {holes}"));
        return (PF_PASS, None);
    }

    // We have all the data
    let (hdrlen, total) = frag_lengths(g, &frag);
    let mut m = pf_join_fragment(g, frag);
    m_calchdrlen(&m);

    let Some(mut ip) = ip_of(&m) else {
        return drop_packet(m, reason, PFRES_SHORT);
    };
    let whole = u32::from(hdrlen) + total;
    let fits = whole as usize <= IP_MAXPACKET;
    ip.ip_len = if fits { htons(whole as u16) } else { 0 };
    // The first fragment's: its offset is 0, and one with IP_DF is not queued.
    ip.ip_off = 0;
    if !ip_store(&mut m, &ip) {
        return drop_packet(m, reason, PFRES_MEMORY);
    }
    if !fits {
        dpfprintf(LOG_NOTICE, format_args!("drop: too big: {total}"));
        return drop_packet(m, reason, PFRES_SHORT);
    }
    dpfprintf(
        LOG_INFO,
        format_args!("complete: {:p}({whole})", &raw const *m),
    );
    (PF_PASS, Some(m))
}

/// The headers' length of a whole datagram, its first fragment's, and the length of its
/// payload, the last one's end.
fn frag_lengths(g: &FragHeld<'_>, frag: &PfFragment) -> (u16, u32) {
    (
        frag.fr_queue.first(g).map_or(0, |f| f.fe_hdrlen),
        frag.fr_queue.last(g).map_or(0, |f| f.end(g)),
    )
}

/// The byte at `off` of the chain `m`; none past its end.
fn byte_at(m: &Mbuf, off: u16) -> Option<u8> {
    let (n, at) = m_getptr(m, i32::from(off))?;
    n.data().get(usize::try_from(at).ok()?).copied()
}

/// `pf_reassemble6`: as [`pf_reassemble`] for the IPv6 fragment `m`, whose fragment header is
/// `fraghdr`, `hdrlen` the length of its headers up to the end of that one and `extoff` the
/// offset of the last extension header before it (0 for none). A whole datagram has no
/// fragment header left, and a [`PfFragmentTag`] that tells how it came.
#[allow(
    clippy::too_many_arguments,
    reason = "what the descriptor says of the packet, whose mbuf is given away"
)]
fn pf_reassemble6(
    g: &mut FragHeld<'_>,
    m: MbufBox,
    fraghdr: &Ip6Frag,
    hdrlen: u16,
    extoff: u16,
    dir: u8,
    rdomain: u16,
    reason: &mut u16,
) -> (u8, Option<MbufBox>) {
    const IP6_LEN: u32 = size_of::<Ip6Hdr>() as u32;
    let Some(ip6) = pod::at::<Ip6Hdr>(m.data(), 0) else {
        return drop_packet(m, reason, PFRES_SHORT);
    };
    // `pf_walk_header6` made sure of this one, which the C does without a check.
    let len = (IP6_LEN + u32::from(ntohs(ip6.ip6_plen))).checked_sub(u32::from(hdrlen));
    let Some(len) = len.and_then(|l| u16::try_from(l).ok()) else {
        return drop_packet(m, reason, PFRES_SHORT);
    };

    // Get an entry for the fragment queue
    let new = || {
        let off = ntohs(fraghdr.ip6f_offlg & IP6F_OFF_MASK);
        let mff = fraghdr.ip6f_offlg & IP6F_MORE_FRAG != 0;
        PfFrent::new(hdrlen, extoff, off, len, mff)
    };
    let Some(frent) = pf_create_fragment(g, new, reason) else {
        return (PF_DROP, Some(m));
    };
    let key = PfFrnodeKey {
        fn_src: PfAddr::from_v6(ip6.ip6_src),
        fn_dst: PfAddr::from_v6(ip6.ip6_dst),
        fn_rdomain: rdomain,
        fn_af: AF_INET6,
        // Only the first fragment's protocol is relevant
        fn_proto: 0,
        fn_direction: dir,
    };
    let frag = match pf_fillup_fragment(g, &key, fraghdr.ip6f_ident, frent, m, reason) {
        Ok(frag) => frag,
        Err(m) => return (PF_DROP, Some(m)),
    };

    // The packet is the queue's now: one that has holes gives none back.
    let run = frag.run.get(g);
    let (holes, maxlen) = (run.fr_holes, run.fr_maxlen);
    if holes != 0 {
        let id = frag.fr_id;
        dpfprintf(LOG_DEBUG, format_args!("frag {id:#08x}, holes {holes}"));
        return (PF_PASS, None);
    }

    // We have all the data
    let extoff = frag.fr_queue.first(g).map_or(0, |f| f.fe_extoff);
    let (hdrlen, total) = frag_lengths(g, &frag);
    let mut m = pf_join_fragment(g, frag);

    // The unfragmentable part, without the fragment header behind it.
    let Some(hdrlen) = hdrlen.checked_sub(size_of::<Ip6Frag>() as u16) else {
        return drop_packet(m, reason, PFRES_SHORT);
    };
    // Take protocol from first fragment header
    let Some(proto) = byte_at(&m, hdrlen + offset_of!(Ip6Frag, ip6f_nxt) as u16) else {
        return drop_packet(m, reason, PFRES_SHORT);
    };
    // Delete frag6 header
    if frag6_deletefraghdr(&mut m, i32::from(hdrlen)).is_err() {
        return drop_packet(m, reason, PFRES_MEMORY);
    }
    m_calchdrlen(&m);

    let tag = PfFragmentTag {
        ft_hdrlen: hdrlen,
        ft_extoff: extoff,
        ft_maxlen: maxlen,
    };
    let Some(mut mtag) = m_tag_get(
        PACKET_TAG_PF_REASSEMBLED,
        PfFragmentTag::LEN as i32,
        M_DONTWAIT,
    ) else {
        return drop_packet(m, reason, PFRES_MEMORY);
    };
    mtag.data_mut()[..PfFragmentTag::LEN].copy_from_slice(&tag.to_bytes());
    m_tag_prepend(&mut m, mtag);

    let Some(mut ip6) = pod::at::<Ip6Hdr>(m.data(), 0) else {
        return drop_packet(m, reason, PFRES_SHORT);
    };
    let whole = u32::from(hdrlen) - IP6_LEN + total;
    let fits = whole as usize <= IPV6_MAXPACKET;
    ip6.ip6_plen = if fits { htons(whole as u16) } else { 0 };
    if extoff == 0 {
        ip6.ip6_nxt = proto;
    }
    // Write protocol into next field of last extension header
    let nxt = i32::from(extoff) + offset_of!(Ip6Ext, ip6e_nxt) as i32;
    if !ip6_store(&mut m, &ip6) || (extoff != 0 && !ip6_set_bytes(&mut m, nxt, &[proto])) {
        return drop_packet(m, reason, PFRES_MEMORY);
    }
    if !fits {
        dpfprintf(LOG_NOTICE, format_args!("drop: too big: {total}"));
        return drop_packet(m, reason, PFRES_SHORT);
    }
    dpfprintf(
        LOG_INFO,
        format_args!("complete: {:p}({whole})", &raw const *m),
    );
    (PF_PASS, Some(m))
}

/// `REASON_SET(reason, why)` and the verdict of a packet that stays in its descriptor.
fn refuse(reason: &mut u16, why: u16) -> u8 {
    reason_set(Some(reason), why);
    PF_DROP
}

/// The IPv4 header `h` written back into the packet; or the verdict, when a cluster another
/// mbuf shares cannot be copied.
fn store_ip(pd: &mut PfPdesc<'_>, h: &Ip, reason: &mut u16) -> Result<(), u8> {
    if pd.m.as_mut().is_some_and(|m| ip_store(m, h)) {
        return Ok(());
    }
    Err(refuse(reason, PFRES_MEMORY))
}

/// `pf_normalize_ip`: the first of pf's changes to an IPv4 packet, before any rule sees it.
/// A fragment waits for the rest of its datagram (`set reassemble`, the default): `PF_PASS`
/// with no packet left in `pd` then. A whole packet, or a datagram made whole, goes on with
/// no more than `IP_DF` in its offset field.
pub fn pf_normalize_ip(pd: &mut PfPdesc<'_>, reason: &mut u16) -> u8 {
    normalize_ip(pd, reason).err().unwrap_or(PF_PASS)
}

/// [`pf_normalize_ip`], an early verdict as an error.
fn normalize_ip(pd: &mut PfPdesc<'_>, reason: &mut u16) -> Result<(), u8> {
    let Some(mut h) = pd.m.as_deref().and_then(ip_of) else {
        return Err(refuse(reason, PFRES_SHORT));
    };
    if h.ip_off & htons(IP_OFFMASK | IP_MF) != 0 {
        let reass = PF_STATUS.reass.get();
        // Clear IP_DF if we're in no-df mode
        if reass & PF_REASS_NODF != 0 && h.ip_off & htons(IP_DF) != 0 {
            h.ip_off &= htons(!IP_DF);
            store_ip(pd, &h, reason)?;
        }
        // One that says it may not be fragmented does not enter the queues.
        if h.ip_off & htons(IP_DF) != 0 {
            dpfprintf(LOG_NOTICE, format_args!("bad fragment: IP_DF"));
            return Err(refuse(reason, PFRES_FRAG));
        }
        if reass == 0 {
            return Err(PF_PASS); // no reassembly
        }
        let Some(m) = pd.m.take() else {
            return Err(refuse(reason, PFRES_SHORT));
        };
        let action;
        (action, pd.m) = pf_reassemble(&mut pf_frag_lock(), m, pd.dir, pd.rdomain, reason);
        if action != PF_PASS || pd.m.is_none() {
            return Err(action);
        }
        // The whole datagram's: `pf_reassemble` left nothing in its offset field.
        return Ok(());
    }
    // At this point, only IP_DF is allowed in ip_off
    if h.ip_off & !htons(IP_DF) != 0 {
        h.ip_off &= htons(IP_DF);
        store_ip(pd, &h, reason)?;
    }
    Ok(())
}

/// `pf_normalize_ip6`: as [`pf_normalize_ip`] for an IPv6 packet, whose fragment header, if
/// it has one, is at `pd.fragoff`.
pub fn pf_normalize_ip6(pd: &mut PfPdesc<'_>, reason: &mut u16) -> u8 {
    if pd.fragoff == 0 {
        return PF_PASS;
    }
    let mut frag = Ip6Frag::default();
    let pulled = pd.m.as_deref().is_some_and(|m| {
        let b = bytes_of_mut(from_mut(&mut frag));
        pf_pull_hdr(m, pd.fragoff as i32, b, Some(reason), AF_INET6)
    });
    if !pulled {
        return PF_DROP;
    }
    if PF_STATUS.reass.get() == 0 {
        return PF_PASS; // no reassembly
    }

    // Inside the packet, `pf_pull_hdr` said.
    let hdrlen = pd.fragoff + size_of::<Ip6Frag>() as u32;
    let (Ok(hdrlen), Ok(extoff)) = (u16::try_from(hdrlen), u16::try_from(pd.extoff)) else {
        return refuse(reason, PFRES_SHORT);
    };
    let Some(m) = pd.m.take() else {
        return refuse(reason, PFRES_SHORT);
    };
    let g = &mut pf_frag_lock();
    let action;
    (action, pd.m) = pf_reassemble6(g, m, &frag, hdrlen, extoff, pd.dir, pd.rdomain, reason);
    action
}

/// `pf_refragment6`: the IPv6 datagram `m`, which [`pf_normalize_ip6`] joined, sent as it
/// came: in fragments no longer than the longest of its own, each with its fragment header;
/// out of `out`, or, with none, forwarded (`ip6_forward`). Its callers look for the tag
/// (`PACKET_TAG_PF_REASSEMBLED`) first: a packet that has none was never cut, and is dropped.
/// The packet is consumed, whatever the verdict.
pub fn pf_refragment6(mut m: MbufBox, out: Option<PfOut6<'_>>, net: &NetHeld<'_>) -> u8 {
    let Some(mtag) = m_tag_find(&m, PACKET_TAG_PF_REASSEMBLED, None) else {
        return PF_DROP;
    };
    let ftag = PfFragmentTag::of(mtag);
    let mtag = from_ref(mtag);
    m_tag_delete(&mut m, mtag);

    // Checksum must be calculated for the whole packet
    in6_proto_cksum_out(&mut m, None);

    // The protocol is in the next field of the last header before the payload.
    let nxt = match ftag.ft_extoff {
        0 => offset_of!(Ip6Hdr, ip6_nxt) as u16,
        extoff => extoff + offset_of!(Ip6Ext, ip6e_nxt) as u16,
    };
    let Some(proto) = byte_at(&m, nxt) else {
        return PF_DROP;
    };
    if !ip6_set_bytes(&mut m, i32::from(nxt), &[IPPROTO_FRAGMENT as u8]) {
        return PF_DROP;
    }

    // The longest fragment has less than 8 bytes only if it was the only one, which goes out
    // with a fragment header too, as it came; `ip6_fragment` answers EMSGSIZE for that length
    // and the packet is dropped.
    let hdrlen = ftag.ft_hdrlen;
    let mtu = u64::from(hdrlen) + size_of::<Ip6Frag>() as u64 + u64::from(ftag.ft_maxlen);
    let mut ml = MbufList::default();
    if let Err(e) = ip6_fragment(m, &mut ml, i32::from(hdrlen), proto, mtu) {
        dpfprintf(LOG_NOTICE, format_args!("refragment error {}", e as i32));
        return PF_DROP;
    }

    let mut b = [0; size_of::<SockaddrIn6>()];
    let out = out.map(|(ifp, dst, rt)| {
        let _ = pod::put(&mut b, 0, dst);
        (ifp, rt)
    });
    while let Some(m) = ml_dequeue(&mut ml) {
        let pf = &m.m_pkthdr().pf;
        pf.flags.set(pf.flags.get() | PF_TAG_REFRAGMENTED);
        let Some((ifp, rt)) = out else {
            let flags = match IP6_FORWARDING.load(Relaxed) {
                2 => IPV6_FORWARDING_IPSEC | IPV6_FORWARDING,
                1 => IPV6_FORWARDING,
                _ => {
                    // This one and the rest are lost: the C forgets them
                    // (docs/OPENBSD_BUGS.md 472).
                    ip6stat_inc(Ip6statCounters::Ip6sCantforward);
                    drop(m);
                    let _ = ml_purge(&mut ml);
                    return PF_DROP;
                }
            };
            ip6_forward(m, None, flags, net);
            continue;
        };
        let mtu = ifp.if_mtu.get();
        if i64::from(m.m_pkthdr().len.get()) > i64::from(mtu) {
            icmp6_error(m, ICMP6_PACKET_TOO_BIG, 0, mtu as i32, net);
            continue;
        }
        let (Some(d), Some(dst)) = (ifp.if_driver.get(), SockaddrView::new(&b)) else {
            // An interface with no `if_output`, or no address: the C calls through NULL.
            kpanic(format_args!("pf_refragment6: no way out"));
        };
        // The packet's fate is the interface's: its error is not the datagram's.
        let _ = d.output(ifp, m, dst, rt);
    }
    PF_PASS
}

/// Frees the datagrams an earlier test left waiting: the lists are pinned to the records'
/// entries and cannot forget them, and the pools are the process's.
#[cfg(any(test, feature = "doubles"))]
pub fn pf_norm_test_reset() {
    let g = &mut pf_frag_lock();
    while let Some(frag) = PF_FRAGQUEUE.first(g).map(counted) {
        pf_free_fragment(g, frag);
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The reassembly, by the packets it takes and gives: what the C's tests would be, the
    // edges of every length and offset, and seeded random cuts; `check` holds the queues to
    // their invariants after each packet. `bsd`'s tests compare the two copies.

    use std::vec::Vec;
    use std::{assert, assert_eq, vec};

    use sysdefs::net::pfvar::{PF_IN, PF_OUT, PF_REASS_ENABLED};
    use sysdefs::netinet6::in6::In6Addr;

    use super::*;
    use crate::net::mbuf::{M_MCAST, MBUFPL};
    use crate::net::pf::pd::testpd::{self, Rng, UDP, contents, mbuf};
    use crate::net::pf::pfvar_priv::{pf_lock, testpf};
    use crate::net::pf::rule::pf_default_rule_init;
    use crate::netinet6::icmp6::{seen, tests::net6};
    use crate::netinet6::ip6_var::IP6COUNTERS;
    use crate::netinet6::nd6::tests::sent;

    /// The mbuf clusters of an arm64 machine (`NMBCLUSTERS`).
    const NMBCLUSTERS: u32 = 64 * 1024;

    /// The pf tests' turn, the mbufs' memory and the fragment pools; the default timeouts,
    /// reassembly on and no datagram waiting.
    fn setup() -> testpd::Setup {
        let turn = testpd::setup();
        pf_normalize_init(NMBCLUSTERS).unwrap();
        pf_default_rule_init(&mut pf_lock()).unwrap();
        pf_norm_test_reset();
        PF_STATUS.reass.set(PF_REASS_ENABLED);
        assert_eq!(PF_STATUS.fragments.get(), 0);
        assert_eq!(pools(), [0; 3]);
        turn
    }

    /// The items out of the three pools: entries, datagrams, nodes.
    fn pools() -> [u32; 3] {
        [PF_FRENT_PL.nout(), PF_FRAG_PL.nout(), PF_FRNODE_PL.nout()].map(|n| n as u32)
    }

    /// Nothing is queued and nothing is lost.
    fn assert_empty() {
        let g = &pf_frag_lock();
        assert!(PF_FRAGQUEUE.is_empty(g) && PF_FRNODE_TREE.is_empty(g));
        assert_eq!((PF_STATUS.fragments.get(), pools()), (0, [0; 3]));
    }

    /// Every datagram's queue is in order with nothing in common, and its holes, its entry
    /// points and their counts, its node's count and the entries' total are what the queues
    /// say.
    fn check() {
        let g = &pf_frag_lock();
        let (mut total, mut datagrams) = (0, 0);
        let mut next = PF_FRAGQUEUE.first(g);
        while let Some(frag) = next {
            let (mut end, mut holes, mut mff) = (0, 0, true);
            let mut points = [None; PF_FRAG_ENTRY_POINTS];
            let mut entries = [0u8; PF_FRAG_ENTRY_POINTS];
            let mut e = frag.fr_queue.first(g);
            assert!(e.is_some(), "a datagram with no fragment");
            while let Some(f) = e {
                let off = f.off(g);
                assert!(mff && u32::from(off) >= end && f.end(g) > u32::from(off));
                holes += u16::from(u32::from(off) != end);
                points[pf_frent_index(off)].get_or_insert(off);
                entries[pf_frent_index(off)] += 1;
                (end, mff) = (f.end(g), f.fe_mff);
                total += 1;
                e = frag.fr_queue.next(g, f);
            }
            let run = frag.run.get(g);
            assert_eq!(run.fr_holes, holes + u16::from(mff));
            assert_ne!(run.fr_holes, 0, "a whole datagram waits");
            assert_eq!(
                run.fr_firstoff
                    .each_ref()
                    .map(|f| f.as_ref().map(|f| f.off(g))),
                points
            );
            // An entry that went in and out again leaves its count right too.
            assert_eq!(run.fr_entries, entries);
            datagrams += 1;
            assert!(
                frag.fr_node
                    .fn_tree
                    .find_by(g, |f| frag.fr_id.cmp(&f.fr_id))
                    .is_some()
            );
            assert!(frag.fr_node.run.get(g).fn_fragments >= 1);
            next = PF_FRAGQUEUE.next(g, frag);
        }
        assert_eq!(PF_STATUS.fragments.get(), total);
        let [entries, frags, nodes] = pools();
        assert_eq!((entries, frags), (total, datagrams));
        assert!(nodes <= datagrams && (nodes == 0) == (datagrams == 0));
    }

    const SRC: [u8; 4] = [192, 168, 1, 5];
    const DST: [u8; 4] = [10, 0, 0, 1];

    /// The IPv4 fragment of `data` at `off` of the datagram `id`; `bits` is `IP_MF`, `IP_DF`.
    fn frag4(id: u16, off: u16, bits: u16, data: &[u8]) -> Vec<u8> {
        let mut p = vec![0x45, 0];
        p.extend(((20 + data.len()) as u16).to_be_bytes());
        p.extend(id.to_be_bytes());
        p.extend((off >> 3 | bits).to_be_bytes());
        p.extend([64, UDP, 0, 0]);
        p.extend(SRC);
        p.extend(DST);
        p.extend(data);
        p
    }

    /// The IPv6 fragment of `data` at `off` of the datagram `id`, behind the extension header
    /// `ext`, if there is one, and carrying the protocol `proto`.
    fn frag6(id: u32, off: u16, mff: bool, ext: &[u8], proto: u8, data: &[u8]) -> Vec<u8> {
        const FRAGMENT: u8 = 44;
        let mut p = vec![0x60, 0, 0, 0];
        p.extend(((ext.len() + 8 + data.len()) as u16).to_be_bytes());
        p.extend([if ext.is_empty() { FRAGMENT } else { 60 }, 64]);
        p.extend([0xfd; 16]);
        p.extend([0xfe; 16]);
        if let [_, rest @ ..] = ext {
            p.push(FRAGMENT);
            p.extend(rest);
        }
        p.extend([proto, 0]);
        p.extend((off | u16::from(mff)).to_be_bytes());
        p.extend(id.to_be_bytes());
        p.extend(data);
        p
    }

    /// The packet `b` through the normalizer of its family: the verdict, the reason and the
    /// packet left, whose bytes are checked against its lengths.
    fn send(b: &[u8]) -> (u8, u16, Option<Vec<u8>>) {
        let mut pd = PfPdesc {
            m: Some(mbuf(b, true)),
            dir: PF_IN,
            ..PfPdesc::default()
        };
        let mut reason = 0;
        let action = if b[0] >> 4 == 4 {
            pd.af = AF_INET;
            pf_normalize_ip(&mut pd, &mut reason)
        } else {
            pd.af = AF_INET6;
            let ext = if b[6] == 60 {
                8 * (u32::from(b[41]) + 1)
            } else {
                0
            };
            (pd.extoff, pd.fragoff) = (if ext == 0 { 0 } else { 40 }, 40 + ext);
            pf_normalize_ip6(&mut pd, &mut reason)
        };
        check();
        let left = pd.m.as_ref().map(|m| {
            let mut len = 0;
            let mut n: Option<&Mbuf> = Some(m);
            while let Some(m) = n {
                len += m.m_len().get();
                n = m.m_next.get();
            }
            assert_eq!(len as i32, m.m_pkthdr().len.get(), "the chain's length");
            contents(m)
        });
        (action, reason, left)
    }

    /// The fragment is queued.
    const QUEUED: (u8, u16, Option<Vec<u8>>) = (PF_PASS, 0, None);

    /// The fragment is refused for `reason`, and comes back as it came.
    fn refused(b: &[u8], reason: u16) {
        assert_eq!(send(b), (PF_DROP, reason, Some(b.to_vec())));
    }

    /// `n` bytes that tell where they are from.
    fn pattern(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 7 + i / 251 + 3) as u8).collect()
    }

    fn key() -> PfFrnodeKey {
        PfFrnodeKey {
            fn_src: PfAddr::zeroed(),
            fn_dst: PfAddr::zeroed(),
            fn_rdomain: 0,
            fn_af: AF_INET,
            fn_proto: 17,
            fn_direction: PF_IN,
        }
    }

    /// `pf_frnode_compare` tells two nodes apart by every member of the key, the first that
    /// differs deciding, and an IPv4 address by its one word.
    #[test]
    fn nodes_are_ordered_by_each_member_of_their_key() {
        let a = key();
        assert_eq!(pf_frnode_compare(&a, &a), Ordering::Equal);
        let bigger: [fn(&mut PfFrnodeKey); 6] = [
            |k| k.fn_dst.set_addr32(0, 1),
            |k| k.fn_src.set_addr32(0, 1),
            |k| k.fn_rdomain = 1,
            |k| k.fn_direction = PF_OUT,
            |k| k.fn_af = AF_INET6,
            |k| k.fn_proto = 18,
        ];
        let mut b = a;
        for f in bigger {
            f(&mut b);
            assert_eq!(pf_frnode_compare(&a, &b), Ordering::Less);
            assert_eq!(pf_frnode_compare(&b, &a), Ordering::Greater);
            // The members before it, smaller now, do not matter.
            let mut c = key();
            f(&mut c);
            assert_eq!(pf_frnode_compare(&a, &c), Ordering::Less);
        }
        let mut c = a;
        c.fn_src.set_addr32(1, 9);
        assert_eq!(pf_frnode_compare(&a, &c), Ordering::Equal);
        (c.fn_af, b) = (AF_INET6, c);
        b.fn_af = AF_INET6;
        b.fn_src.set_addr32(1, 8);
        assert_eq!(pf_frnode_compare(&b, &c), Ordering::Less);
    }

    /// A second `pfattach` of the tests keeps the pools; the entries' limit is a sixteenth of
    /// the clusters, and `set limit frags` finds the entries' pool.
    #[test]
    fn the_pools_are_made_once_and_bounded_by_the_clusters() {
        let _s = setup();
        pf_normalize_init(NMBCLUSTERS).unwrap();
        let pp = crate::net::pf::pfvar::PF_POOL_LIMITS[PF_LIMIT_FRAGS]
            .pp
            .get()
            .unwrap();
        assert_eq!(pp.nout(), PF_FRENT_PL.nout());
    }

    /// Fragments in order, the last one first, a hole in the middle: the last to come gives
    /// the datagram, its header the first one's, with its length and no fragment bits.
    #[test]
    fn fragments_reassemble_in_any_order() {
        let _s = setup();
        let data = pattern(40);
        let part = |i: usize| match i {
            0 => frag4(7, 0, IP_MF, &data[..16]),
            1 => frag4(7, 16, IP_MF, &data[16..32]),
            _ => frag4(7, 32, 0, &data[32..]),
        };
        for order in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            assert_eq!(send(&part(order[0])), QUEUED);
            assert_eq!(send(&part(order[1])), QUEUED);
            let mut whole = frag4(7, 0, 0, &data);
            assert_eq!(
                send(&part(order[2])),
                (PF_PASS, 0, Some(whole.clone())),
                "{order:?}"
            );
            assert_empty();
            // One that was never cut goes through as it is.
            assert_eq!(send(&whole), (PF_PASS, 0, Some(whole.clone())));
            // With only IP_DF of its flags: the reserved one goes.
            whole[6] = 0xc0;
            let (action, _, left) = send(&whole);
            assert_eq!((action, left.unwrap()[6]), (PF_PASS, 0x40));
        }
    }

    /// Who keeps the bytes two IPv4 fragments have in common, by what the queue holds
    /// (offset, length, the byte it is full of; the one that ends at 48 is the last) and what
    /// comes; and what a refused one leaves.
    #[test]
    fn overlaps_in_ipv4_are_cut() {
        type Part = (u16, usize, u8);
        let _s = setup();
        // What is sent before the last one, that one, and the datagram, eight bytes each.
        let table: [(&str, &[Part], Part, &[u8]); 7] = [
            (
                "the head of the new one",
                &[(24, 24, 2), (0, 16, 1)],
                (8, 16, 3),
                &[1, 1, 3, 2, 2, 2],
            ),
            (
                "the head of the one behind",
                &[(16, 32, 2), (0, 8, 1)],
                (8, 16, 3),
                &[1, 3, 3, 2, 2, 2],
            ),
            (
                "both",
                &[(16, 32, 2), (0, 16, 1), (0, 8, 4)],
                (8, 16, 3),
                &[],
            ),
            (
                "one that is covered goes",
                &[(16, 8, 2), (32, 16, 5), (0, 8, 1)],
                (8, 24, 3),
                &[1, 3, 3, 3, 5, 5],
            ),
            (
                "two of them and a part",
                &[(8, 8, 2), (16, 8, 4), (24, 24, 5)],
                (0, 32, 3),
                &[3, 3, 3, 3, 5, 5],
            ),
            ("all of them", &[(8, 8, 2), (24, 8, 4)], (0, 48, 3), &[3; 6]),
            (
                "the first again",
                &[(0, 16, 1), (40, 8, 5), (0, 24, 2)],
                (16, 24, 3),
                &[],
            ),
        ];
        let part = |(off, len, fill): Part| {
            let bits = if usize::from(off) + len == 48 {
                0
            } else {
                IP_MF
            };
            frag4(9, off, bits, &vec![fill; len])
        };
        for (what, before, last, want) in table {
            for &p in before {
                let (action, reason, _) = send(&part(p));
                // The covered one is lost with no reason.
                let covered = p == (0, 8, 4);
                assert_eq!((action == PF_DROP, reason), (covered, 0), "{what}");
            }
            let (action, _, whole) = send(&part(last));
            assert_eq!(action, PF_PASS, "{what}");
            if !want.is_empty() {
                let whole = whole.unwrap_or_else(|| panic!("{what}: not whole"));
                assert_eq!(whole[20..].len(), 48, "{what}");
                let got: Vec<u8> = whole[20..].chunks(8).map(|c| c[0]).collect();
                assert_eq!(got, want, "{what}");
                assert!(whole[20..].chunks(8).all(|c| c.iter().all(|b| *b == c[0])));
            }
            pf_norm_test_reset();
            assert_empty();
        }
    }

    /// What is refused by itself, whatever is queued, in both families: it comes back as it
    /// came and the queues do not change.
    #[test]
    fn impossible_fragments_are_refused() {
        let _s = setup();
        assert_eq!(send(&frag4(5, 0, IP_MF, &[1; 8])), QUEUED);
        assert_eq!(send(&frag6(5, 0, true, &[], UDP, &[1; 8])), QUEUED);
        let had = [PF_STATUS.fragments.get(), pools()[1]];
        refused(&frag4(5, 8, IP_MF, &[]), PFRES_FRAG); // zero length
        refused(&frag4(5, 8, 0, &[]), PFRES_FRAG);
        refused(&frag4(5, 8, IP_MF, &[0; 5]), PFRES_FRAG); // not a multiple of 8
        refused(&frag4(5, 0xfff8, 0, &[0; 8]), PFRES_FRAG); // ends at 65,536
        refused(&frag4(5, 8, IP_DF, &[0; 8]), PFRES_FRAG); // not to be fragmented
        refused(&frag6(5, 8, true, &[], UDP, &[]), PFRES_FRAG);
        refused(&frag6(5, 8, true, &[], UDP, &[0; 5]), PFRES_FRAG);
        refused(&frag6(5, 0xfff8, false, &[], UDP, &[0; 8]), PFRES_FRAG);
        assert_eq!([PF_STATUS.fragments.get(), pools()[1]], had);
        // The last byte a datagram can have.
        assert_eq!(send(&frag4(5, 0xfff8, 0, &[0; 7])), QUEUED);
        assert_eq!(send(&frag6(5, 0xfff8, false, &[], UDP, &[0; 7])), QUEUED);
    }

    /// Two fragments that say the datagram ends at different places: IPv4 loses the second,
    /// IPv6 the datagram (RFC 5722).
    #[test]
    fn the_last_fragment_is_the_last() {
        let _s = setup();
        // The queued one and the one that comes: offset, length, more fragments.
        let table = [
            ((16, 8, false), (0, 8, false)),  // an earlier one ends it
            ((16, 8, false), (24, 8, true)),  // one behind the end
            ((16, 8, false), (8, 16, true)),  // the end again, not an end
            ((16, 8, true), (8, 16, false)),  // an end inside the datagram
            ((16, 8, false), (8, 24, false)), // another end behind it
        ];
        for ((off, len, mff), (off2, len2, mff2)) in table {
            let mf = |m| if m { IP_MF } else { 0 };
            assert_eq!(send(&frag4(6, off, mf(mff), &vec![1; len])), QUEUED);
            refused(&frag4(6, off2, mf(mff2), &vec![2; len2]), PFRES_FRAG);
            assert_eq!(PF_STATUS.fragments.get(), 1);
            pf_norm_test_reset();

            assert_eq!(send(&frag6(6, off, mff, &[], UDP, &vec![1; len])), QUEUED);
            refused(&frag6(6, off2, mff2, &[], UDP, &vec![2; len2]), PFRES_FRAG);
            assert_empty();
        }
    }

    /// Any overlap in IPv6 empties its datagram, the other ones stay (RFC 5722, errata 3089).
    #[test]
    fn overlaps_in_ipv6_empty_the_datagram() {
        let _s = setup();
        for (off, len) in [
            (8, 8),
            (8, 16),
            (16, 8),
            (16, 16),
            (24, 8),
            (0, 16),
            (0, 40),
        ] {
            assert_eq!(send(&frag6(1, 0, true, &[], UDP, &[1; 8])), QUEUED);
            assert_eq!(send(&frag6(2, 8, true, &[], UDP, &[1; 24])), QUEUED);
            let new = frag6(2, off, true, &[], UDP, &vec![2; len]);
            refused(&new, PFRES_FRAG);
            assert_eq!(pools(), [1, 1, 1], "{off} {len}");
            pf_norm_test_reset();
        }
    }

    /// An entry point's 65th fragment empties its datagram: 4,096 bytes in fragments of less
    /// than 64 on average are an attack. A fragment that an overlap cut comes back whole.
    #[test]
    fn an_entry_point_has_64_fragments() {
        let _s = setup();
        for i in 1..=64 {
            assert_eq!(send(&frag4(8, i * 16, IP_MF, &[1; 8])), QUEUED);
        }
        // The next entry point has room.
        assert_eq!(send(&frag4(8, 4096, IP_MF, &[1; 8])), QUEUED);
        // Its first eight bytes are the queue's: the C gives it back without them
        // (docs/OPENBSD_BUGS.md 590).
        let mut over = frag4(8, 16, IP_MF, &pattern(16));
        refused(&over, PFRES_FRAG);
        assert_empty();

        // Cut from its head a queued fragment may change its entry point, to a full one.
        assert_eq!(send(&frag4(8, 4096 - 8, IP_MF, &[1; 16])), QUEUED);
        for i in 0..64 {
            assert_eq!(send(&frag4(8, 4096 + 16 + i * 16, IP_MF, &[1; 8])), QUEUED);
        }
        over = frag4(8, 4096 - 16, IP_MF, &pattern(16));
        refused(&over, PFRES_FRAG);
        assert_empty();
    }

    /// The entries' pool at its limit: the oldest tenth goes and the new fragment stays; one
    /// that finds an empty pool even so is dropped for memory and comes back.
    #[test]
    fn a_full_pool_flushes_the_oldest() {
        let _s = setup();
        PF_FRENT_PL.set_hardlimit(20).unwrap();
        for id in 0..20 {
            assert_eq!(send(&frag4(id, 0, IP_MF, &[1; 8])), QUEUED);
        }
        // Found again, the oldest is the newest.
        assert_eq!(send(&frag4(0, 0, IP_MF, &[1; 8])).0, PF_DROP);
        assert_eq!(
            PF_STATUS.fragments.get(),
            18,
            "a tenth of 20 went for the entry"
        );
        for id in [1, 2] {
            assert!(!waits(id), "the oldest are lost");
        }
        assert!(waits(0) && waits(3));
        pf_norm_test_reset();

        PF_FRENT_PL.set_hardlimit(0).unwrap();
        refused(&frag4(1, 0, IP_MF, &[1; 8]), PFRES_MEMORY);
        refused(&frag6(1, 0, true, &[], UDP, &[1; 8]), PFRES_MEMORY);
        pf_normalize_init(NMBCLUSTERS).unwrap();
        assert_empty();
    }

    /// Whether the IPv4 datagram `id` is in reassembly.
    fn waits(id: u16) -> bool {
        let g = &pf_frag_lock();
        let mut next = PF_FRAGQUEUE.first(g);
        while let Some(f) = next {
            if f.fr_id == u32::from(id.to_be()) {
                return true;
            }
            next = PF_FRAGQUEUE.next(g, f);
        }
        false
    }

    /// A datagram older than `frag` seconds goes at the purge, whatever came of it since.
    #[test]
    fn old_datagrams_expire() {
        let _s = setup();
        assert_eq!(send(&frag4(1, 0, IP_MF, &[1; 8])), QUEUED);
        assert_eq!(send(&frag6(2, 0, true, &[], UDP, &[1; 8])), QUEUED);
        let first = |g: &FragHeld<'_>| i64::from(PF_FRAGQUEUE.last(g).unwrap().fr_timeout);
        let made = first(&pf_frag_lock());
        let timeout = i64::from(PF_DEFAULT_TIMEOUT[PFTM_FRAG].get());
        assert_eq!(timeout, 60);
        pf_purge_expired_fragments_at(&mut pf_frag_lock(), made + timeout - 1);
        assert_eq!(pools(), [2, 2, 2]);
        pf_purge_expired_fragments_at(&mut pf_frag_lock(), made + timeout + 1);
        assert_empty();
        pf_purge_expired_fragments();
    }

    /// A datagram is stale once its node has made `frag` times 200 others after it: a
    /// fragment with its id begins another. With a timeout of 0 every one found is.
    #[test]
    fn a_reused_id_begins_a_new_datagram() {
        let _s = setup();
        for (secs, others, stale) in [(1, 198, false), (1, 199, true), (0, 0, true)] {
            PF_DEFAULT_TIMEOUT[PFTM_FRAG].set(secs);
            assert_eq!(send(&frag4(0xffff, 0, IP_MF, &[1; 8])), QUEUED);
            for id in 0..others {
                assert_eq!(send(&frag4(id, 8, IP_MF, &[1; 8])), QUEUED);
            }
            let (action, _, whole) = send(&frag4(0xffff, 8, 0, &[2; 8]));
            assert_eq!(
                (action, whole.is_none()),
                (PF_PASS, stale),
                "{secs} {others}"
            );
            pf_norm_test_reset();
            assert_empty();
        }
        PF_DEFAULT_TIMEOUT[PFTM_FRAG].set(60);
    }

    /// The IPv6 datagram has no fragment header: its protocol, the first fragment's, is in
    /// the header before it, the IPv6 one or the last extension header, and its tag says
    /// where and how long the parts were.
    #[test]
    fn an_ipv6_datagram_remembers_its_fragments() {
        let _s = setup();
        let data = pattern(100);
        let dstopts = [0, 0, 1, 4, 0, 0, 0, 0];
        for ext in [&[][..], &dstopts] {
            // The last first: its protocol does not matter.
            assert_eq!(send(&frag6(1, 64, false, ext, 99, &data[64..])), QUEUED);
            let mut pd = PfPdesc {
                m: Some(mbuf(&frag6(1, 0, true, ext, UDP, &data[..64]), true)),
                af: AF_INET6,
                dir: PF_IN,
                fragoff: 40 + ext.len() as u32,
                extoff: if ext.is_empty() { 0 } else { 40 },
                ..PfPdesc::default()
            };
            let mut reason = 0;
            assert_eq!(pf_normalize_ip6(&mut pd, &mut reason), PF_PASS);
            assert_empty();
            let m = pd.m.as_ref().unwrap();
            let mut want = frag6(1, 0, false, ext, UDP, &data);
            want.drain(40 + ext.len()..48 + ext.len());
            want[4..6].copy_from_slice(&((ext.len() + 100) as u16).to_be_bytes());
            want[if ext.is_empty() { 6 } else { 40 }] = UDP;
            assert_eq!(contents(m), want);
            let tag = m_tag_find(m, PACKET_TAG_PF_REASSEMBLED, None).unwrap();
            assert_eq!(
                PfFragmentTag::of(tag),
                PfFragmentTag {
                    ft_hdrlen: 40 + ext.len() as u16,
                    ft_extoff: if ext.is_empty() { 0 } else { 40 },
                    ft_maxlen: 64,
                }
            );
        }
    }

    /// 65,535 bytes of payload do not fit behind an IPv4 header: the datagram is dropped, its
    /// packet given back for pflog(4) with a length of 0. In IPv6 they do.
    #[test]
    fn a_datagram_past_65535_bytes_is_dropped() {
        let _s = setup();
        const PART: usize = 1400;
        let data = pattern(65535);
        for over in [0, 1, 20] {
            let data = &data[..65535 - 20 + over];
            let mut last = None;
            for (i, c) in data.chunks(PART).enumerate() {
                let bits = if c.len() == PART { IP_MF } else { 0 };
                last = Some(send(&frag4(4, (i * PART) as u16, bits, c)));
            }
            let (action, reason, whole) = last.unwrap();
            let whole = whole.unwrap();
            assert_eq!(whole.len(), 20 + data.len());
            assert_eq!(&whole[20..], data);
            let want = if over == 0 {
                (PF_PASS, 0, 0xffff)
            } else {
                (PF_DROP, PFRES_SHORT, 0)
            };
            let ip_len = u16::from_be_bytes([whole[2], whole[3]]);
            assert_eq!((action, reason, ip_len), want);
            assert_empty();
        }
        let dstopts = [0, 0, 1, 4, 0, 0, 0, 0];
        for (ext, fits) in [(&[][..], true), (&dstopts, false)] {
            let mut last = None;
            for (i, c) in data.chunks(PART).enumerate() {
                let mff = c.len() == PART;
                last = Some(send(&frag6(4, (i * PART) as u16, mff, ext, UDP, c)));
            }
            let (action, reason, whole) = last.unwrap();
            let whole = whole.unwrap();
            assert_eq!(&whole[40 + ext.len()..], data);
            let want = if fits {
                (PF_PASS, 0, 0xffff)
            } else {
                (PF_DROP, PFRES_SHORT, 0)
            };
            let plen = u16::from_be_bytes([whole[4], whole[5]]);
            assert_eq!((action, reason, plen), want);
            assert_empty();
        }
    }

    /// `set reassemble no` lets fragments through; `no-df` takes the flag off a fragment that
    /// has it, which is queued then.
    #[test]
    fn reassembly_is_a_setting() {
        let _s = setup();
        PF_STATUS.reass.set(0);
        for b in [
            frag4(3, 8, IP_MF, &[1; 8]),
            frag6(3, 8, true, &[], UDP, &[1; 8]),
        ] {
            assert_eq!(send(&b), (PF_PASS, 0, Some(b.clone())));
        }
        refused(&frag4(3, 8, IP_MF | IP_DF, &[1; 8]), PFRES_FRAG);
        // As the C: `no-df` without reassembly lets it through with no flag.
        PF_STATUS.reass.set(PF_REASS_NODF);
        let mut b = frag4(3, 0, IP_MF | IP_DF, &[1; 8]);
        let (action, _, left) = send(&b);
        b[6] &= !0x40;
        assert_eq!((action, left), (PF_PASS, Some(b)));
        PF_STATUS.reass.set(PF_REASS_NODF | PF_REASS_ENABLED);
        assert_eq!(send(&frag4(3, 8, IP_DF, &[1; 8])), QUEUED);
        assert!(send(&frag4(3, 0, IP_MF | IP_DF, &[1; 8])).2.is_some());
        assert_empty();
        PF_STATUS.reass.set(PF_REASS_ENABLED);
    }

    /// Packets too short for what their descriptor says are dropped, never read past.
    #[test]
    fn short_packets_are_dropped() {
        let _s = setup();
        let whole = frag6(3, 8, true, &[], UDP, &[1; 8]);
        for n in 40..48 {
            let (action, reason, left) = send(&whole[..n]);
            assert_eq!(
                (action, reason, left.unwrap().len()),
                (PF_DROP, PFRES_SHORT, n)
            );
        }
        // An IPv4 length smaller than its header.
        let mut b = frag4(3, 8, IP_MF, &[1; 8]);
        b[3] = 19;
        refused(&b, PFRES_SHORT);
        let mut pd = PfPdesc::default();
        let mut reason = 0;
        assert_eq!(pf_normalize_ip(&mut pd, &mut reason), PF_DROP);
        assert_eq!(reason, PFRES_SHORT);
        assert_empty();
    }

    /// A datagram cut anywhere, its fragments in any order: what comes out is what went in,
    /// in both families; in IPv4 also with parts sent twice and parts that overlap.
    #[test]
    fn any_cut_in_any_order_comes_back() {
        let _s = setup();
        let mut r = Rng(0x5f);
        for round in 0..200 {
            let data = r.bytes(8 + r.0 as usize % 9000);
            let v4 = round % 2 == 0;
            let mut parts = vec![];
            let mut off = 0;
            while off < data.len() {
                let len = (64 + 8 * r.below(160)).min(data.len() - off);
                parts.push((off, len));
                off += len;
            }
            let extra = if v4 { r.below(6) } else { 0 };
            for _ in 0..extra {
                let off = 8 * r.below(data.len() / 8);
                let len = (64 + 8 * r.below(300)).min(data.len() - off);
                parts.push((off, len));
            }
            for i in (1..parts.len()).rev() {
                parts.swap(i, r.below(i + 1));
            }
            let mut whole = None;
            for &(off, len) in &parts {
                let more = off + len < data.len();
                let b = &data[off..off + len];
                let b = if v4 {
                    frag4(round, off as u16, if more { IP_MF } else { 0 }, b)
                } else {
                    frag6(round.into(), off as u16, more, &[], UDP, b)
                };
                let (action, reason, m) = send(&b);
                // A covered one is lost; the rest is queued or ends it.
                assert_eq!(reason, 0, "{round}");
                if action == PF_PASS && m.is_some() {
                    whole = m;
                    break;
                }
            }
            let whole = whole.unwrap_or_else(|| panic!("round {round} never came back"));
            if v4 {
                assert_eq!(whole, frag4(round, 0, 0, &data));
            } else {
                assert_eq!(&whole[40..], data);
            }
            // The fragments behind the one that made it whole wait for nobody.
            pf_norm_test_reset();
            assert_empty();
        }
    }

    /// Fragments that make no sense together, of a few datagrams of both families: the queues
    /// keep their invariants after each (`send` checks them) and nothing is lost.
    #[test]
    fn any_fragments_keep_the_queues_right() {
        let _s = setup();
        let mut r = Rng(0xf5);
        for _ in 0..4000 {
            let far = if r.below(4) == 0 { 8192 } else { 40 };
            let off = (8 * r.below(far)) as u16;
            let len = if r.below(8) == 0 {
                r.below(70)
            } else {
                8 * r.below(12)
            };
            let data = r.bytes(len);
            let (id, more) = (r.below(3), r.below(8) != 0);
            let b = if r.below(2) == 0 {
                frag4(id as u16, off, if more { IP_MF } else { 0 }, &data)
            } else {
                frag6(id as u32, off, more, &[], UDP, &data)
            };
            let _ = send(&b);
        }
        pf_norm_test_reset();
        assert_empty();
    }

    /// The IPv6 datagram of `data` (cut at 64 bytes) as [`pf_normalize_ip6`] joins it, for
    /// `dst` out of an Ethernet interface as a multicast packet, which needs no neighbor.
    fn joined(ext: &[u8], dst: In6Addr, data: &[u8]) -> MbufBox {
        for (i, c) in data.chunks(64).enumerate() {
            let mut b = frag6(1, (i * 64) as u16, (i + 1) * 64 < data.len(), ext, UDP, c);
            b[24..40].copy_from_slice(&dst.s6_addr);
            let mut pd = PfPdesc {
                m: Some(mbuf(&b, true)),
                af: AF_INET6,
                fragoff: 40 + ext.len() as u32,
                extoff: if ext.is_empty() { 0 } else { 40 },
                ..PfPdesc::default()
            };
            assert_eq!(pf_normalize_ip6(&mut pd, &mut 0), PF_PASS);
            if let Some(m) = pd.m {
                assert_empty();
                m.m_flags().set(m.flags() | M_MCAST);
                return m;
            }
        }
        panic!("the datagram has holes");
    }

    fn refragment(m: MbufBox, out: Option<PfOut6<'_>>) -> u8 {
        hal::sync::netlock::lock();
        let action = hal::sync::netlock::lend_detached(|net| pf_refragment6(m, out, net));
        hal::sync::netlock::unlock();
        action
    }

    /// A datagram goes out of an interface in the fragments it came in, but for their id; one
    /// longer than the interface's packets is answered with its MTU; and one that nothing
    /// forwards is lost whole, every mbuf back (docs/OPENBSD_BUGS.md 472).
    #[test]
    fn an_ipv6_datagram_leaves_in_its_fragments() {
        let _turn = testpf::setup();
        let (_g, ifp) = net6();
        pf_normalize_init(NMBCLUSTERS).unwrap();
        pf_default_rule_init(&mut pf_lock()).unwrap();
        pf_norm_test_reset();
        PF_STATUS.reass.set(PF_REASS_ENABLED);
        let mbufs = MBUFPL.nout();

        let mut group = In6Addr::default();
        (group.s6_addr[0], group.s6_addr[1], group.s6_addr[15]) = (0xff, 0x0e, 5);
        let to = SockaddrIn6::with_addr(group);
        let data = pattern(64 * 2 + 20);
        let dstopts = [0, 0, 1, 4, 0, 0, 0, 0];
        for ext in [&[][..], &dstopts] {
            let action = refragment(joined(ext, group, &data), Some((ifp, &to, None)));
            assert_eq!(action, PF_PASS);
            let out: Vec<Vec<u8>> = sent(ifp).into_iter().map(|f| f[14..].to_vec()).collect();
            assert_eq!(out.len(), 3);
            let at = 40 + ext.len();
            let id = u32::from_be_bytes(*out[0][at + 4..].first_chunk().unwrap());
            for (i, (got, c)) in out.iter().zip(data.chunks(64)).enumerate() {
                let mut want = frag6(id, (i * 64) as u16, i < 2, ext, UDP, c);
                want[24..40].copy_from_slice(&group.s6_addr);
                assert_eq!(*got, want, "fragment {i}");
            }

            // The first two are longer than a packet of the interface.
            ifp.if_mtu.set(100);
            let _ = seen::take();
            let action = refragment(joined(ext, group, &data), Some((ifp, &to, None)));
            assert_eq!(action, PF_PASS);
            assert_eq!(seen::take(), [(ICMP6_PACKET_TOO_BIG, 0, 100); 2]);
            assert_eq!(sent(ifp).len(), 1);
            ifp.if_mtu.set(1500);

            IP6_FORWARDING.store(0, Relaxed);
            let cant = || IP6COUNTERS.read()[Ip6statCounters::Ip6sCantforward as usize];
            let had = cant();
            assert_eq!(refragment(joined(ext, group, &data), None), PF_DROP);
            assert_eq!(cant(), had + 1);
        }
        // `ip6_forward` takes each fragment: it drops a multicast one, counting it.
        IP6_FORWARDING.store(1, Relaxed);
        let had = IP6COUNTERS.read()[Ip6statCounters::Ip6sCantforward as usize];
        assert_eq!(refragment(joined(&[], group, &data), None), PF_PASS);
        let now = IP6COUNTERS.read()[Ip6statCounters::Ip6sCantforward as usize];
        assert_eq!(now, had + 3);
        IP6_FORWARDING.store(0, Relaxed);

        // One that came whole in a fragment of less than 8 bytes cannot go as it came; one
        // without the tag was not cut.
        for data in [&data[..4], &data[..8]] {
            let action = refragment(joined(&[], group, data), Some((ifp, &to, None)));
            assert_eq!(action == PF_PASS, data.len() == 8);
            assert_eq!(sent(ifp).len(), usize::from(data.len() == 8));
        }
        let whole = mbuf(&frag6(1, 0, false, &[], UDP, &data), true);
        assert_eq!(refragment(whole, None), PF_DROP);
        drop(sent(ifp));
        assert_eq!(MBUFPL.nout(), mbufs, "every mbuf back");
    }
}
/* </TESTS> */

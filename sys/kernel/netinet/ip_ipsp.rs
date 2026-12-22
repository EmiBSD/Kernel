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
 * The authors of this code are John Ioannidis (ji@tla.org),
 * Angelos D. Keromytis (kermit@csd.uch.gr),
 * Niels Provos (provos@physnet.uni-hamburg.de) and
 * Niklas Hallqvist (niklas@appli.se).
 *
 * The original version of this code was written by John Ioannidis
 * for BSD/OS in Athens, Greece, in November 1995.
 *
 * Ported to OpenBSD and NetBSD, with additional transforms, in December 1996,
 * by Angelos D. Keromytis.
 *
 * Additional transforms and features in 1997 and 1998 by Angelos D. Keromytis
 * and Niels Provos.
 *
 * Additional features in 1999 by Angelos D. Keromytis and Niklas Hallqvist.
 *
 * Copyright (c) 1995, 1996, 1997, 1998, 1999 by John Ioannidis,
 * Angelos D. Keromytis and Niels Provos.
 * Copyright (c) 1999 Niklas Hallqvist.
 * Copyright (c) 2001, Angelos D. Keromytis.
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

/*
 * The authors of this code are John Ioannidis (ji@tla.org),
 * Angelos D. Keromytis (kermit@csd.uch.gr),
 * Niels Provos (provos@physnet.uni-hamburg.de) and
 * Niklas Hallqvist (niklas@appli.se).
 *
 * The original version of this code was written by John Ioannidis
 * for BSD/OS in Athens, Greece, in November 1995.
 *
 * Ported to OpenBSD and NetBSD, with additional transforms, in December 1996,
 * by Angelos D. Keromytis.
 *
 * Additional transforms and features in 1997 and 1998 by Angelos D. Keromytis
 * and Niels Provos.
 *
 * Additional features in 1999 by Angelos D. Keromytis and Niklas Hallqvist.
 *
 * Copyright (c) 1995, 1996, 1997, 1998, 1999 by John Ioannidis,
 * Angelos D. Keromytis and Niels Provos.
 * Copyright (c) 1999 Niklas Hallqvist.
 * Copyright (c) 2001, Angelos D. Keromytis.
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
//! The IPsec identities of `<netinet/ip_ipsp.h>` and `netinet/ip_ipsp.c`: pairs of names key
//! management gives the SAs and the policies, each with a flow number. The SA database itself
//! follows.
//!
//! Upstream: sys/netinet/ip_ipsp.h @ 3ce1f3f79392
//! Upstream: sys/netinet/ip_ipsp.c @ 3ce1f3f79392
//! LZ: sys/netinet/ip_ipsp.rs@e8249449d905
//!
//! Nothing calls this module yet: the running IPsec is `bsd`'s until N8.7.
//!
//! ## Redesign
//! - `struct ipsec_ids` -> [`IpsecIds`], and a user's reference -> [`IdsRef`], whose drop is
//!   `ipsp_ids_free`. `id_refcount` and `id_gc_ttl` stay the C's words (a record outlives its
//!   last user by `ipsec_ids_idle` seconds, so its flow id is stable); the trees' and the list's
//!   reference is a handle the record holds on itself while it is on the trees.
//!
//! ## Deviations
//! - `DPRINTF` (`option ENCDEBUG`, not in GENERIC) prints nothing.

use core::cmp::Ordering as CmpOrdering;
use core::ffi::c_void;
use core::ops::Deref;
use core::sync::atomic::{AtomicI32, AtomicU32, Ordering};

use hal::cpu::intr::IPL_SOFTNET;
use hal::ds::pin::pin_static;
use hal::ds::pinlist::{PinEntry, PinList};
use hal::ds::pintree::{PinTree, PinTreeEntry};
use hal::mem::malloc::{MArc, MArray};
use hal::sync::mutex::{Mutexed, MutexedGuard};
use hal::sync::rwlock::Guarded;

use crate::assert::{kassert, kpanic};
use crate::time::timeout::{KCLOCK_NONE, TIMEOUT_MPSAFE, TIMEOUT_PROC, Timeout};

/// `M_CREDENTIALS` (`<sys/malloc.h>`): ipsec(4) credentials.
const M_CREDENTIALS: i32 = 110;

/// What `ipsec_flows_mtx` keeps by value.
pub struct IdsFlow {
    /// `ipsec_ids_next_flow`: may not be zero.
    ipsec_ids_next_flow: u32,
}

/// `struct ipsec_id` with the data that follows it: one identity.
pub struct IpsecId {
    /// `type`: subtype of data (`IPSP_IDENTITY_*`).
    id_type: u16,
    /// The `len` bytes of data (`M_CREDENTIALS`).
    data: MArray<u8>,
}

impl IpsecId {
    /// An identity of subtype `id_type` over a copy of `data`; `None` without memory
    /// (`M_NOWAIT` in `flags`).
    pub fn new(id_type: u16, data: &[u8], flags: i32) -> Option<Self> {
        let data = MArray::new(M_CREDENTIALS, flags, data.len(), |i| data[i])?;
        Some(Self { id_type, data })
    }

    /// `type`.
    pub fn id_type(&self) -> u16 {
        self.id_type
    }

    /// The data (`id + 1`, `len` bytes).
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// `ipsp_id_cmp`: the subtype, then the length, then the bytes.
    fn cmp(&self, b: &Self) -> CmpOrdering {
        self.id_type
            .cmp(&b.id_type)
            .then(self.data.len().cmp(&b.data.len()))
            .then_with(|| self.data[..].cmp(&b.data[..]))
    }
}

/// A pair of identities no table has seen: [`ipsp_ids_insert`]'s argument.
pub struct IpsecIdsNew {
    /// `id_local`.
    pub id_local: IpsecId,
    /// `id_remote`.
    pub id_remote: IpsecId,
}

/// What `ipsec_flows_mtx` keeps of a pair.
struct IdsF {
    /// `id_refcount`: the users' references ([`IdsRef`]s).
    id_refcount: u32,
    /// `id_gc_ttl`: the ticks of the garbage collector left to an unused pair.
    id_gc_ttl: u32,
    /// The trees' and the list's reference: the record's own handle while it is on the trees.
    /// A tree lends `&IpsecIds`, from which no `MArc` can be made; a lookup clones this one.
    tables: Option<MArc<IpsecIds>>,
}

/// `struct ipsec_ids`: a pair of identities and the flow number the SPD and the sockets name
/// it by. Freed by [`ipsp_ids_gc`] some time after its last user went.
pub struct IpsecIds {
    /// \[F\] `id_gc_list`.
    id_gc_list: PinEntry<IpsecIds>,
    /// \[F\] `id_node_flow`, the entry the C's `ipsec_ids_tree` uses.
    id_node_flow: PinTreeEntry<IpsecIds>,
    /// \[F\] `id_node_id`, the entry the C's `ipsec_ids_flows` uses.
    id_node_id: PinTreeEntry<IpsecIds>,
    /// \[I\] The identities, `id_local` and `id_remote`.
    ids: IpsecIdsNew,
    /// \[I\] `id_flow`: written by [`ipsp_ids_insert`] before any user has the pair.
    id_flow: AtomicU32,
    /// \[F\] The counts and the tables' handle.
    f: Guarded<IdsF>,
}

hal::pin_tree_adapter!(
    /// `ipsec_ids_tree`, ordered by `ipsp_ids_cmp`: the remote identity, then the local one.
    IdsById: IpsecIds, id_node_flow, |a: &IpsecIds, b: &IpsecIds| a
        .id_remote()
        .cmp(b.id_remote())
        .then_with(|| a.id_local().cmp(b.id_local()))
);

hal::pin_tree_adapter!(
    /// `ipsec_ids_flows`, ordered by `ipsp_ids_flow_cmp`.
    IdsByFlow: IpsecIds, id_node_id, |a: &IpsecIds, b: &IpsecIds| a
        .id_flow()
        .cmp(&b.id_flow())
);

hal::pin_adapter!(
    /// `ipsp_ids_gc_list` through `id_gc_list`.
    IdsGc: IpsecIds, id_gc_list
);

impl IpsecIds {
    /// `id_local`.
    pub fn id_local(&self) -> &IpsecId {
        &self.ids.id_local
    }

    /// `id_remote`.
    pub fn id_remote(&self) -> &IpsecId {
        &self.ids.id_remote
    }

    /// `id_flow`: the flow number, never 0 for a pair a user holds.
    pub fn id_flow(&self) -> u32 {
        self.id_flow.load(Ordering::Relaxed)
    }
}

/// A user's reference to a pair of identities (an SA's, a policy's, a lookup's), counted in
/// `id_refcount`; its drop is `ipsp_ids_free`. Not `Clone`: every reference comes from
/// [`ipsp_ids_insert`] or [`ipsp_ids_lookup`], as in the C.
pub struct IdsRef(MArc<IpsecIds>);

impl Deref for IdsRef {
    type Target = IpsecIds;

    fn deref(&self) -> &IpsecIds {
        &self.0
    }
}

impl Drop for IdsRef {
    /// `ipsp_ids_free`: decrements the count; the actual free happens in [`ipsp_ids_gc`].
    fn drop(&mut self) {
        let mut g = IPSEC_FLOWS_MTX.lock();
        // If the count becomes zero, the garbage collector's timeout is started. It is
        // cancelled if the count rises from zero.
        let f = self.0.f.get_mut(&mut g);
        kassert!(f.id_refcount > 0);
        f.id_refcount -= 1;
        if f.id_refcount > 0 {
            return;
        }

        // One second more, for a collector that runs already and waits for the mutex.
        f.id_gc_ttl = IPSEC_IDS_IDLE
            .load(Ordering::Relaxed)
            .saturating_add(1)
            .unsigned_abs();

        if IPSP_IDS_GC_LIST.is_empty(&g) {
            pin_static(&IPSP_IDS_GC_TIMEOUT).add_sec(1);
        }
        IPSP_IDS_GC_LIST.insert_head(&mut g, self.0.as_pin());
    }
}

/// `ipsec_flows_mtx`: the identity trees, their garbage list and the next flow id (\[F\]).
pub static IPSEC_FLOWS_MTX: Mutexed<IdsFlow> = Mutexed::new(
    IPL_SOFTNET,
    IdsFlow {
        ipsec_ids_next_flow: 1,
    },
);

/// `ipsec_ids_tree`: the identity pairs by value.
static IPSEC_IDS_TREE: PinTree<IdsById> = PinTree::new();
/// `ipsec_ids_flows`: the identity pairs by flow id.
static IPSEC_IDS_FLOWS: PinTree<IdsByFlow> = PinTree::new();
/// `ipsp_ids_gc_list`: the pairs without a user, waiting for [`ipsp_ids_gc`].
static IPSP_IDS_GC_LIST: PinList<IdsGc> = PinList::new();

/// `ipsp_ids_gc_timeout`.
static IPSP_IDS_GC_TIMEOUT: Timeout = Timeout::new_flags(
    ipsp_ids_gc,
    core::ptr::null_mut(),
    KCLOCK_NONE,
    TIMEOUT_PROC | TIMEOUT_MPSAFE,
);

/// \[a\] `ipsec_ids_idle`: keep free ids for 100s.
pub static IPSEC_IDS_IDLE: AtomicI32 = AtomicI32::new(100);

/// `ipsp_ids_match`: whether the two references name one pair.
pub fn ipsp_ids_match(a: &IdsRef, b: &IdsRef) -> bool {
    MArc::ptr_eq(&a.0, &b.0)
}

/// `ipsp_ids_insert`: a reference to the pair equal to `ids`, which the tables have already or
/// get now with a flow number of its own. `None` without memory (`M_CREDENTIALS`, `flags`) or
/// when every flow number is in use.
pub fn ipsp_ids_insert(ids: IpsecIdsNew, flags: i32) -> Option<IdsRef> {
    let new = MArc::new(
        M_CREDENTIALS,
        flags,
        IpsecIds {
            id_gc_list: PinEntry::new(),
            id_node_flow: PinTreeEntry::new(),
            id_node_id: PinTreeEntry::new(),
            ids,
            id_flow: AtomicU32::new(0),
            f: Guarded::new_static_mutexed(
                &IPSEC_FLOWS_MTX,
                IdsF {
                    id_refcount: 1,
                    id_gc_ttl: 0,
                    tables: None,
                },
            ),
        },
    )?;

    let mut g = IPSEC_FLOWS_MTX.lock();
    if let Some((w, found)) = IPSEC_IDS_TREE.insert(&mut g, new.as_pin()) {
        let Some(found) = found.f.get(w).tables.clone() else {
            kpanic(format_args!(
                "ipsp_ids_insert: ids on the tree without its reference"
            ));
        };
        let f = found.f.get_mut(&mut g);
        f.id_refcount += 1;
        // If the count was zero, then the timeout is running.
        if f.id_refcount == 1 {
            IPSP_IDS_GC_LIST.remove(&mut g, &found);
            if IPSP_IDS_GC_LIST.is_empty(&g) {
                IPSP_IDS_GC_TIMEOUT.del();
            }
        }
        return Some(IdsRef(found));
    }

    let start_flow = next_flow(&mut g);
    new.id_flow.store(start_flow, Ordering::Relaxed);
    while IPSEC_IDS_FLOWS.insert(&mut g, new.as_pin()).is_some() {
        new.id_flow.store(next_flow(&mut g), Ordering::Relaxed);
        if g.ipsec_ids_next_flow == start_flow {
            // Every flow number is in use.
            IPSEC_IDS_TREE.remove(&mut g, &new);
            return None;
        }
    }
    new.f.get_mut(&mut g).tables = Some(new.clone());
    drop(g);
    Some(IdsRef(new))
}

/// The next flow number to try, never 0, and the counter moved past it.
fn next_flow(g: &mut MutexedGuard<'_, IdsFlow>) -> u32 {
    let flow = g.ipsec_ids_next_flow;
    g.ipsec_ids_next_flow = flow.checked_add(1).unwrap_or(1);
    flow
}

/// `ipsp_ids_lookup`: a reference to the pair of flow number `ipsecflowinfo`, if some user
/// still holds it.
pub fn ipsp_ids_lookup(ipsecflowinfo: u32) -> Option<IdsRef> {
    let mut g = IPSEC_FLOWS_MTX.lock();
    let ids = {
        let f = IPSEC_IDS_FLOWS
            .find_by(&g, |e| ipsecflowinfo.cmp(&e.id_flow()))?
            .f
            .get(&g);
        if f.id_refcount == 0 {
            return None;
        }
        f.tables.clone()?
    };
    ids.f.get_mut(&mut g).id_refcount += 1;
    Some(IdsRef(ids))
}

/// `ipsp_ids_gc`, once a second while some pair has no user: frees the pairs unused for
/// `ipsec_ids_idle` seconds. Pairs are freed only from here.
fn ipsp_ids_gc(_arg: *mut c_void) {
    /// The handle of a pair on the list, which is on the trees: a list element is only lent.
    fn held(e: &IpsecIds, g: &MutexedGuard<'_, IdsFlow>) -> Option<MArc<IpsecIds>> {
        e.f.get(g).tables.clone()
    }

    let mut g = IPSEC_FLOWS_MTX.lock();
    let mut cur = IPSP_IDS_GC_LIST.first(&g).and_then(|e| held(e, &g));
    while let Some(ids) = cur {
        cur = IPSP_IDS_GC_LIST.next(&g, &ids).and_then(|e| held(e, &g));

        let f = ids.f.get_mut(&mut g);
        kassert!(f.id_refcount == 0);
        f.id_gc_ttl = f.id_gc_ttl.saturating_sub(1);
        if f.id_gc_ttl > 0 {
            continue;
        }

        // The tables' reference; `ids` is the last one and frees the pair at the loop's end.
        drop(f.tables.take());
        IPSP_IDS_GC_LIST.remove(&mut g, &ids);
        IPSEC_IDS_TREE.remove(&mut g, &ids);
        IPSEC_IDS_FLOWS.remove(&mut g, &ids);
    }

    if !IPSP_IDS_GC_LIST.is_empty(&g) {
        pin_static(&IPSP_IDS_GC_TIMEOUT).add_sec(1);
    }
}

/// The identity trees and their garbage list empty, for the tests (testing.md): what an earlier
/// test left is unlinked and forgotten, never freed.
#[cfg(test)]
pub(crate) fn tdb_test_reset() {
    let mut g = IPSEC_FLOWS_MTX.lock();
    while let Some(ids) = IPSEC_IDS_TREE
        .min(&g)
        .and_then(|e| e.f.get(&g).tables.clone())
    {
        if ids.id_gc_list.is_linked() {
            IPSP_IDS_GC_LIST.remove(&mut g, &ids);
        }
        IPSEC_IDS_TREE.remove(&mut g, &ids);
        IPSEC_IDS_FLOWS.remove(&mut g, &ids);
        core::mem::forget(ids);
    }
    g.ipsec_ids_next_flow = 1;
    IPSP_IDS_GC_TIMEOUT.del();
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use hal::mem::malloc::{M_NOWAIT, M_WAITOK};
    use sysdefs::netinet::ip_ipsp::IPSP_IDENTITY_FQDN;

    use super::*;
    use crate::testutil::{self, fail_pages, malloc_out};

    /// One IPsec test at a time: the trees are the process's.
    static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn setup() -> std::sync::MutexGuard<'static, ()> {
        let turn = TURN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        testutil::install();
        tdb_test_reset();
        turn
    }

    fn ids(local: &[u8], remote: &[u8]) -> IpsecIdsNew {
        IpsecIdsNew {
            id_local: IpsecId::new(IPSP_IDENTITY_FQDN, local, M_WAITOK).unwrap(),
            id_remote: IpsecId::new(IPSP_IDENTITY_FQDN, remote, M_WAITOK).unwrap(),
        }
    }

    /// One run of the garbage collector, its next one left to the next call.
    fn gc() {
        ipsp_ids_gc(core::ptr::null_mut());
        IPSP_IDS_GC_TIMEOUT.del();
    }

    #[test]
    fn identities_are_shared_by_value_and_found_by_flow() {
        let _t = setup();
        let out = malloc_out(M_CREDENTIALS);
        let a = ipsp_ids_insert(ids(b"l", b"r"), M_WAITOK).unwrap();
        let b = ipsp_ids_insert(ids(b"l", b"r"), M_WAITOK).unwrap();
        assert!(ipsp_ids_match(&a, &b), "one record");
        // The other way round, another length, another type: other pairs.
        let mut typed = ids(b"l", b"r");
        typed.id_remote.id_type += 1;
        let others = [ids(b"r", b"l"), ids(b"l", b"rr"), typed]
            .map(|i| ipsp_ids_insert(i, M_WAITOK).unwrap());
        assert!(others.iter().all(|o| !ipsp_ids_match(&a, o)));
        assert_eq!(a.id_flow(), 1);
        assert_eq!(
            others.iter().map(|o| o.id_flow()).collect::<Vec<_>>(),
            [2, 3, 4]
        );
        let c = ipsp_ids_lookup(1).unwrap();
        assert!(ipsp_ids_match(&a, &c));
        assert_eq!(
            (c.id_local().data(), c.id_remote().data()),
            (&b"l"[..], &b"r"[..])
        );
        assert!(ipsp_ids_lookup(5).is_none() && ipsp_ids_lookup(0).is_none());

        // The last user's drop starts the grace period, in which the flow id is kept.
        drop((a, b));
        assert!(IPSP_IDS_GC_LIST.is_empty(&IPSEC_FLOWS_MTX.lock()));
        drop(c);
        assert!(IPSP_IDS_GC_TIMEOUT.pending());
        IPSP_IDS_GC_TIMEOUT.del();
        assert!(ipsp_ids_lookup(1).is_none(), "no user holds it");
        let ticks = IPSEC_IDS_IDLE.load(Ordering::Relaxed) + 1;
        for _ in 0..ticks - 1 {
            gc();
        }
        let a = ipsp_ids_insert(ids(b"l", b"r"), M_WAITOK).unwrap();
        assert_eq!(a.id_flow(), 1, "revived");
        assert!(!IPSP_IDS_GC_TIMEOUT.pending());
        gc();
        assert!(
            ipsp_ids_lookup(1).is_some(),
            "in use: the collector has nothing to do"
        );
        IPSP_IDS_GC_TIMEOUT.del();
        drop((a, others));
        for _ in 0..ticks {
            assert!(!IPSP_IDS_GC_LIST.is_empty(&IPSEC_FLOWS_MTX.lock()));
            gc();
        }
        assert!(IPSP_IDS_GC_LIST.is_empty(&IPSEC_FLOWS_MTX.lock()));
        assert!(IPSEC_IDS_TREE.min(&IPSEC_FLOWS_MTX.lock()).is_none());
        assert_eq!(malloc_out(M_CREDENTIALS), out);
        let a = ipsp_ids_insert(ids(b"l", b"r"), M_WAITOK).unwrap();
        assert_eq!(a.id_flow(), 5, "a new pair, a new number");
    }

    #[test]
    fn flow_numbers_skip_zero_and_those_in_use() {
        let _t = setup();
        let one = ipsp_ids_insert(ids(b"1", b"1"), M_WAITOK).unwrap();
        IPSEC_FLOWS_MTX.lock().ipsec_ids_next_flow = u32::MAX;
        let last = ipsp_ids_insert(ids(b"2", b"2"), M_WAITOK).unwrap();
        let next = ipsp_ids_insert(ids(b"3", b"3"), M_WAITOK).unwrap();
        assert_eq!(
            (one.id_flow(), last.id_flow(), next.id_flow()),
            (1, u32::MAX, 2)
        );
        // Without memory: nothing.
        fail_pages(0, 1);
        assert!(IpsecId::new(1, b"x", M_NOWAIT).is_none());
        fail_pages(0, 0);
    }

    #[test]
    fn identities_live_through_two_cpus_lookups() {
        let _t = setup();
        let keep = ipsp_ids_insert(ids(b"a", b"b"), M_WAITOK).unwrap();
        let flow = keep.id_flow();
        std::thread::scope(|s| {
            for _ in 0..2 {
                s.spawn(|| {
                    testutil::install();
                    for _ in 0..2000 {
                        drop(ipsp_ids_lookup(flow).unwrap());
                        drop(ipsp_ids_insert(ids(b"a", b"b"), M_WAITOK).unwrap());
                    }
                });
            }
        });
        assert_eq!(keep.f.get(&IPSEC_FLOWS_MTX.lock()).id_refcount, 1);
        assert_eq!(MArc::count(&keep.0), 2, "ours and the tables'");
    }
}
/* </TESTS> */

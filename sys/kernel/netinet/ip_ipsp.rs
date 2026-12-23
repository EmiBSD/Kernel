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
//! The IPsec security association database: `<netinet/ip_ipsp.h>`'s types (the TDB, the
//! policies, the acquires, the identities, the transform switch) and `netinet/ip_ipsp.c` (the
//! three hash tables of TDBs, SPI reservation, the lifetime timers, the identity trees).
//!
//! Upstream: sys/netinet/ip_ipsp.h @ 3ce1f3f79392
//! Upstream: sys/netinet/ip_ipsp.c @ 3ce1f3f79392
//! LZ: sys/netinet/ip_ipsp.rs@e8249449d905
//!
//! A TDB (tunnel descriptor block) is one security association. It is on three hash tables: by
//! destination, SPI and protocol (a packet's own SA), by destination and protocol (outgoing
//! policy matching) and by source and protocol (incoming policy matching).
//!
//! Locks (`[x]` in the field docs):
//! - I: immutable after creation; a: an atomic word; N: the net cells (`NetReader` reads,
//!   `NetWriter` writes);
//! - D: `tdb_sadb_mtx` ([`TDB_SADB`]); m: `tdb_mtx` ([`Tdb::lock`]); P: [`IPO_TDB_MTX`];
//!   A: [`IPSEC_ACQUIRE_MTX`]; F: [`IPSEC_FLOWS_MTX`].
//!
//! Lock order: the net lock, then `tdb_sadb_mtx`, before `ipo_tdb_mtx` and before `tdb_mtx`
//! ([`tdb_walk_srcdst`]); `tdb_mtx` and `ipsec_flows_mtx` are leaves but for the timeouts'
//! wheel. No two `tdb_mtx` are held at once.
//!
//! ## Redesign
//! - `struct tdb`, bare fields under four locks (LZ: `Cell`s and raw pointers, `unsafe impl
//!   Sync`) -> [`Tdb`], whose fields sit inside the lock that guards them. What PF_KEY writes
//!   under the exclusive net lock and packets read under the shared one is one net cell
//!   ([`TdbN`]), the lifetimes (`tdb_exp_*`, `tdb_soft_*`) and `tdb_established` among them;
//!   the replay state and the bundle links are `tdb_mtx`'s ([`TdbM`]); the words a packet
//!   writes under the shared net lock are atomics, loaded and stored relaxed (the C's plain
//!   words, serialised by its kernel lock).
//! - `tdb_flags` is an atomic word written only through [`TdbGuard`], the guard of the same
//!   TDB's mutex, and read with a relaxed load where the C reads it unlocked.
//! - `tdb_refcnt` -> [`PoolArc`]'s count. The tables' one reference is parked
//!   ([`PoolArc::park`]) by [`puttdb`] and given back by [`tdb_delete`]; an armed timeout, a
//!   policy that caches the SA, a bundle link and a lookup each own a handle. `tdb_free` is
//!   [`TdbN`]'s `Drop` (`xf_zeroize`, the keys, the identities, the pf tag), so it cannot be
//!   forgotten on a path or run twice. The last handle may be dropped without the net lock
//!   (softclock's clone of a timeout's argument), where the C asserts it: nothing that drop
//!   reads belongs to another object's net cells.
//! - The links `tdb_hnext`, `tdb_dnext`, `tdb_snext` -> three pinned lists' entries, with the
//!   bucket each is on kept beside them ([`TdbSlots`], \[D\]): unlinking is by membership, O(1),
//!   and needs neither the hash nor the addresses, so it cannot miss an SA whose flags or
//!   addresses changed since it was put.
//! - `tdb_walk`'s link -> a snapshot of handles in one array, sized by [`TDB_COUNT`].
//! - `tdb_amxkey`/`tdb_amxkeylen` and the encryption pair -> [`SaKey`], an owned `M_XDATA`
//!   block wiped by its `Drop` on every path, never copied, cloned or printed.
//! - `struct xformsw` -> the trait [`IpsecXform`] (decision 46). `xf_zeroize` takes the net
//!   cell's value: it runs from its drop. `xf_input` and `xf_output` give the packet back, and
//!   their caller makes the C's tail call into the IPsec framework.
//! - `struct ipsec_ids` -> [`IpsecIds`], and a user's reference -> [`IdsRef`], whose drop is
//!   `ipsp_ids_free`. `id_refcount` and `id_gc_ttl` stay the C's words (a record outlives its
//!   last user by `ipsec_ids_idle` seconds, so its flow id is stable); the trees' and the list's
//!   reference is a handle the record holds on itself while it is on the trees.
//! - The byte lifetime, which the C writes out six times in the transforms, is
//!   [`tdb_account_bytes`], one atomic addition for an SA without one.
//! - The bundle links are handles under `tdb_mtx` behind one atomic word ([`Tdb`]'s
//!   `bundled`), which the output path tests first: an SA without a bundle costs the C's one
//!   load.
//! - `pfkeyv2_expire` and `pfkeyv2_acquire` are reached through [`KEY_EVENTS`] until PF_KEY
//!   moves (N8.6d; `docs/SCAFFOLDING.md`).
//! - `ipsec_policy_head`, `ipo_list` and `ipo_refcnt` have no counterpart: nothing walks that
//!   list, and the policy's one reference is its tree's handle.
//!
//! ## Deviations
//! - A received packet's bytes count in the SA's lifetime ([`tdb_account_bytes`]) once its
//!   authenticator was verified, if the SA has one; the C counts them before
//!   (`docs/OPENBSD_BUGS.md`, 750).
//! - [`tdb_firstuse`](tdb_addtimeouts) tests `TDBF_FIRSTUSE`; the C tests
//!   `TDBF_SOFT_FIRSTUSE` (`ip_ipsp.c:704`), which the soft handler clears, so a hard first-use
//!   lifetime behind a soft one never ran out (decision 61; `docs/OPENBSD_BUGS.md`, 581).
//!   With it goes an effect the C's slip hid: `SADB_UPDATE` of a mature SA stores a new
//!   first-use lifetime (`pfkeyv2.c:1382-1398`), but `tdb_addtimeouts` arms again only the
//!   two counted from the establishment, so an SA already in use would be deleted at the
//!   lifetime it had when it was first used, however long the update made it. So that request
//!   calls [`tdb_update_timeouts`], which the C does not have (decision 68, the same row): what
//!   is left of the new lifetime, counted from the first use.
//! - [`tdb_update_timeouts`] gives an updated SA what is left of its lifetimes counted from the
//!   establishment too, where the C starts them whole at every update (decision 70; 878); and
//!   [`tdb_addtimeouts`] starts those counted from the first use of an SA whose message says
//!   that it was used, which the C never does (decision 70; 964).
//! - [`reserve_spi`] tries the last SPI of its range too, which the C never does (decision 70;
//!   879).
//! - A lifetime's handler that waited for the net lock while a `SADB_UPDATE` armed its timeout
//!   again does nothing: the lifetime has not run out. The C deletes the SA, or warns, all the
//!   same (971).
//! - ddb's `show tdb` and `show all tdbs` find an SA on the tables ([`db_show_tdb`]), where the
//!   C prints what lies at the address typed and every item of the pool: an SA that was deleted
//!   and is still held is not shown. Nor is any while some CPU has the net lock written or the
//!   tables' mutex, or while somebody waits for the net lock (to let go of it then would wake
//!   him from inside ddb): it says so.
//! - `tdb_rehash` keeps the mask and the key when it has no memory; the C has changed both by
//!   then (582).
//! - An SA is taken off the chains it is on, whatever its flags say since; one that
//!   `SADB_UPDATE` gives an interface while it is on the tables stays, freed, on two of the C's
//!   (784).
//! - A lifetime in seconds is cut to `int` as the C's call does, but one that comes out
//!   negative waits for `INT_MAX` ticks, the longest a timeout waits (about 248 days at 100 Hz),
//!   instead of failing `timeout_add_sec`'s `KASSERT` (583).
//! - `tdb_counters` is an array of atomics in the TDB, not per-CPU memory: exact, and shared by
//!   the CPUs (an N12 row).
//! - The hash and the comparisons read at most the 28 bytes of the union, whatever `sa_len`
//!   says; the C reads `sa_len` bytes.
//! - `DPRINTF` (`option ENCDEBUG`, not in GENERIC) prints nothing.
//! - `xf_attach`, which nothing calls, `xf_flags` and `xf_name`, which nothing reads, and `tdb_iv` and `tdb_last_marked`, which nothing in the
//!   kernel writes, are not kept;
//!   [`tdb_printit`] prints the latter as 0, and for the three hash links the buckets.
//! - `tdb_printit` and `tdb_hashstats` try the mutexes they need, and say so when one is held,
//!   where the C reads without them.
//! - `NSEC` is not configured: `sec(4)`'s calls are named where the C makes them.
//! - `pfsync_delete_tdb` (`net/if_pfsync.c:2522-2559`) is called by [`tdb_delete`], not by
//!   `tdb_free`, and never sleeps. The C's queue holds no reference, so its free takes the SA
//!   off the queue and waits for a slice that is being written; pfsync(4)'s queue here owns a
//!   reference to each SA on it, given back when the slice is written or at that call, and
//!   takes no deleted SA. So an SA that is freed is on no queue.

use core::cmp::Ordering as CmpOrdering;
use core::ffi::c_void;
use core::fmt;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, AtomicU32, AtomicU64, Ordering};

use hal::cpu::intr::IPL_SOFTNET;
use hal::cpu::past_caring;
use hal::ds::pin::{pin_static, project};
use hal::ds::pinlist::{PinEntry, PinList};
use hal::ds::pintree::{PinTree, PinTreeEntry};
use hal::mem::explicit_bzero;
use hal::mem::malloc::{M_NOWAIT, M_WAITOK, MArc, MArray};
use hal::mem::pool::{AnyArc, ArcSlot, PR_WAITOK, PoolArc, PoolHome, TypedPool};
use hal::random::arc4random_uniform;
use hal::sync::mutex::{Mutexed, MutexedGuard, SharedMutex};
use hal::sync::netlock::{NETLOCK, NetHeld, NetReader, NetWriter, write_held};
use hal::sync::once::OnceStatic;
use hal::sync::percpu::Counters;
use hal::sync::rwlock::{Guarded, Witness};
use libkern::hash::siphash::{SipHash24Ctx, SiphashKey};
use sysdefs::base::endian::{htonl, ntohl, ntohs};
use sysdefs::base::errno::Errno;
use sysdefs::net::pfkeyv2::{SADB_EXT_LIFETIME_HARD, SADB_EXT_LIFETIME_SOFT, SADB_SATYPE_UNSPEC};
use sysdefs::net::socket::{AF_INET, AF_INET6, AF_UNSPEC};
use sysdefs::netinet::in_::{INADDR_ANY, IPPROTO_IPCOMP};
use sysdefs::netinet::ip_ipsp::{
    CPI_PRIVATE_MIN, CPI_RESERVED_MAX, IpsecCounters, SPI_RESERVED_MAX, SPI_RESERVED_MIN,
    SockaddrEncap, SockaddrUnion, TDB_NCOUNTERS, TDB_SEEN_WORDS, TDBF_BITS, TDBF_BYTES,
    TDBF_DELETED, TDBF_FIRSTUSE, TDBF_IFACE, TDBF_INVALID, TDBF_SOFT_BYTES, TDBF_SOFT_FIRSTUSE,
    TDBF_SOFT_TIMER, TDBF_TIMER, TDBF_TUNNELING, TdbCounters, TdbIdent,
};
use sysdefs::netinet6::in6::in6_is_addr_unspecified;

use crate::assert::{kassert, kpanic};
use crate::base::prf::Bitmask;
use crate::crypto::xform::{AuthHash, CompAlgo, EncXform};
use crate::fs::subr::{hashinit, siphash_key};
use crate::net::if_pfsync::TdbSync;
use crate::net::mbuf::MbufBox;
use crate::net::pf::tag::pf_tag_unref;
use crate::netinet::if_ether::InAddrFmt;
use crate::netinet::ip_ah::AhXform;
use crate::netinet::ip_esp::EspXform;
use crate::netinet::ip_ipcomp::IpcompXform;
use crate::netinet::ip_ipip::IPE4;
use crate::netinet::ipsec_input::IPSEC_KEEP_INVALID;
use crate::netinet::tcp_subr::TcpSignatureXform;
use crate::netinet6::nd6::In6Ntop;
use crate::time::tc::{gettime, getuptime};
use crate::time::timeout::{KCLOCK_NONE, SharedFn, TIMEOUT_MPSAFE, TIMEOUT_PROC, Timeout};

/// `M_TDB` (`<sys/malloc.h>`): transforms' table.
const M_TDB: i32 = 75;
/// `M_XDATA` (`<sys/malloc.h>`): IPsec data.
const M_XDATA: i32 = 76;
/// `M_CREDENTIALS` (`<sys/malloc.h>`): ipsec(4) credentials.
const M_CREDENTIALS: i32 = 110;
/// `ipsec_ncounters`.
const IPSEC_NCOUNTERS: usize = IpsecCounters::IpsecNcounters as usize;
/// `TDB_HASHSIZE_INIT`.
const TDB_HASHSIZE_INIT: i32 = 32;
/// `sizeof(struct sockaddr)`.
const SIZEOF_SOCKADDR: u8 = size_of::<sysdefs::net::socket::Sockaddr>() as u8;
/// `NBUCKETS`: the bucket lengths [`tdb_hashstats`] tells apart.
const NBUCKETS: usize = 16;

/// `struct ipsec_level`: the security levels of a socket (`inp_seclevel`), an argument of the
/// SPD's lookup.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IpsecLevel {
    /// Authentication level.
    pub sl_auth: u8,
    /// ESP transport level.
    pub sl_esp_trans: u8,
    /// ESP network (encapsulation) level.
    pub sl_esp_network: u8,
    /// Compression level.
    pub sl_ipcomp: u8,
}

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

/// The members of a policy PF_KEY writes and packets read: its net cell's value.
pub struct IpoN {
    /// `ipo_src`: local address to use.
    pub ipo_src: SockaddrUnion,
    /// `ipo_dst`: remote gateway. Zeroed: on output, contact the remote host directly if
    /// needed; on input, accept if the inner source is the outer source address, or if
    /// transport mode was used.
    pub ipo_dst: SockaddrUnion,
    /// `ipo_flags`: `IPSP_POLICY_*`.
    pub ipo_flags: u8,
    /// `ipo_type`: `IPSP_IPSEC_*`, `IPSP_PERMIT`, `IPSP_DENY`.
    pub ipo_type: u8,
    /// `ipo_sproto`: ESP/AH; if zero, use system dflts.
    pub ipo_sproto: u8,
    /// `ipo_ids`.
    pub ipo_ids: Option<IdsRef>,
}

/// `struct ipsec_policy`: one flow of the SPD, a pinned item of `ip_spd.c`'s pool whose one
/// reference is its tree's.
pub struct IpsecPolicy {
    /// \[I\] `ipo_addr`.
    pub ipo_addr: SockaddrEncap,
    /// \[I\] `ipo_mask`.
    pub ipo_mask: SockaddrEncap,
    /// \[I\] `ipo_rdomain`.
    pub ipo_rdomain: u32,
    /// \[N\] The rest of the configuration.
    pub n: Guarded<IpoN>,
    /// \[P\] `ipo_tdb`: cached TDB entry, with its handle.
    pub ipo_tdb: ArcSlot<Tdb>,
    /// \[P\] `ipo_last_searched`: timestamp of lookup.
    pub ipo_last_searched: Guarded<i64>,
    /// \[P\] `ipo_tdb_next`: list of the cached TDB's policies.
    ipo_tdb_next: PinEntry<IpsecPolicy>,
    /// \[A\] `ipo_acquires`: list of acquires.
    pub ipo_acquires: PinList<IpaIpoNext>,
    home: PoolHome<IpsecPolicy>,
}

hal::pool_home!(IpsecPolicy, home);

hal::pin_adapter!(
    /// `tdb_policy_head` through `ipo_tdb_next`: the policies that cache an SA.
    pub IpoTdbNext: IpsecPolicy, ipo_tdb_next
);

impl IpsecPolicy {
    /// A policy of flow `ipo_addr`/`ipo_mask` in `ipo_rdomain`, with no SA cached and no
    /// acquire, for `PoolArc`'s pool to place.
    pub fn new(
        ipo_addr: SockaddrEncap,
        ipo_mask: SockaddrEncap,
        ipo_rdomain: u32,
        n: IpoN,
    ) -> Self {
        Self {
            ipo_addr,
            ipo_mask,
            ipo_rdomain,
            n: Guarded::new_net(n),
            ipo_tdb: ArcSlot::new(),
            ipo_last_searched: Guarded::new_static_mutexed(&IPO_TDB_MTX, 0),
            ipo_tdb_next: PinEntry::new(),
            ipo_acquires: PinList::new(),
            home: PoolHome::new(),
        }
    }
}

/// `struct ipsec_acquire`: a request for an SA sent to key management, pending until its timer
/// runs out or its policy is deleted, a pinned item of `ip_spd.c`'s pool.
pub struct IpsecAcquire {
    /// \[I\] `ipa_addr`: the gateway.
    pub ipa_addr: SockaddrUnion,
    /// \[I\] `ipa_info`.
    pub ipa_info: SockaddrEncap,
    /// \[I\] `ipa_mask`.
    pub ipa_mask: SockaddrEncap,
    /// \[A\] `ipa_seq`: the message's PF_KEY sequence number, by which `SADB_X_ASKPOLICY` names
    /// it.
    pub ipa_seq: Guarded<u32>,
    /// `ipa_timeout`.
    pub ipa_timeout: Timeout,
    /// \[A\] `ipa_policy`: the policy that wants the SA, while the acquire is on its list.
    pub ipa_policy: Guarded<Option<PoolArc<IpsecPolicy>>>,
    /// \[A\] `ipa_ipo_next`: per policy.
    ipa_ipo_next: PinEntry<IpsecAcquire>,
    /// \[A\] `ipa_next`: global list.
    ipa_next: PinEntry<IpsecAcquire>,
    home: PoolHome<IpsecAcquire>,
}

hal::pool_home!(IpsecAcquire, home);

hal::pin_adapter!(
    /// `ipo_acquires` through `ipa_ipo_next`.
    pub IpaIpoNext: IpsecAcquire, ipa_ipo_next
);

hal::pin_adapter!(
    /// `ipsec_acquire_head` through `ipa_next`.
    pub IpaNext: IpsecAcquire, ipa_next
);

impl IpsecAcquire {
    /// An acquire for `ipa_addr` on no list, for `PoolArc`'s pool to place.
    pub fn new(ipa_addr: SockaddrUnion, ipa_info: SockaddrEncap, ipa_mask: SockaddrEncap) -> Self {
        Self {
            ipa_addr,
            ipa_info,
            ipa_mask,
            ipa_seq: Guarded::new_static_mutexed(&IPSEC_ACQUIRE_MTX, 0),
            ipa_timeout: Timeout::unset(),
            ipa_policy: Guarded::new_static_mutexed(&IPSEC_ACQUIRE_MTX, None),
            ipa_ipo_next: PinEntry::new(),
            ipa_next: PinEntry::new(),
            home: PoolHome::new(),
        }
    }
}

/// A raw key of an SA (`malloc(M_XDATA)`): wiped, then freed, by its drop, whatever path drops
/// it. Neither `Clone` nor `Debug`: the bytes are lent, never copied out or printed.
pub struct SaKey(MArray<u8>);

impl SaKey {
    /// A copy of `key`; `None` without memory (`M_NOWAIT` in `flags`).
    pub fn new(key: &[u8], flags: i32) -> Option<Self> {
        Some(Self(MArray::new(M_XDATA, flags, key.len(), |i| key[i])?))
    }
}

impl Deref for SaKey {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for SaKey {
    fn drop(&mut self) {
        explicit_bzero(&mut self.0);
        #[cfg(test)]
        tests::key_dropped(&self.0);
    }
}

/// `struct ipsecinit`: the algorithms and keys a transform's `init` sets an SA up with, the
/// keys lent by the PF_KEY message.
#[derive(Clone, Copy, Default)]
pub struct IpsecInit<'m> {
    /// `ii_enckey`, `ii_enckeylen` bytes (empty for `NULL`).
    pub ii_enckey: &'m [u8],
    /// `ii_authkey`, `ii_authkeylen` bytes (empty for `NULL`).
    pub ii_authkey: &'m [u8],
    /// `ii_encalg`.
    pub ii_encalg: u8,
    /// `ii_authalg`.
    pub ii_authalg: u8,
    /// `ii_compalg`.
    pub ii_compalg: u8,
}

/// The buckets an SA is on, `None` for a table it is not on.
#[derive(Clone, Copy, Default)]
struct TdbSlots {
    /// `tdbh`: by SPI, destination and protocol.
    h: Option<usize>,
    /// `tdbdst`: by destination and protocol.
    d: Option<usize>,
    /// `tdbsrc`: by source and protocol.
    s: Option<usize>,
}

/// The members of an SA PF_KEY writes under the exclusive net lock and packets read under the
/// shared one: the value of its net cell.
#[derive(Default)]
pub struct TdbN {
    /// `tdb_xform`: transform to use.
    pub tdb_xform: Option<&'static dyn IpsecXform>,
    /// `tdb_encalgxform`: enc algorithm.
    pub tdb_encalgxform: Option<&'static EncXform>,
    /// `tdb_authalgxform`: auth algorithm.
    pub tdb_authalgxform: Option<&'static AuthHash>,
    /// `tdb_compalgxform`: compression algo.
    pub tdb_compalgxform: Option<&'static CompAlgo>,
    /// `tdb_seq`: tracking number for PFKEY.
    pub tdb_seq: u32,
    /// `tdb_exp_allocations`: expire after so many flows.
    pub tdb_exp_allocations: u32,
    /// `tdb_soft_allocations`: expiration warning.
    pub tdb_soft_allocations: u32,
    /// `tdb_exp_bytes`: expire after so many bytes passed.
    pub tdb_exp_bytes: u64,
    /// `tdb_soft_bytes`: expiration warning.
    pub tdb_soft_bytes: u64,
    /// `tdb_exp_timeout`: when does the SPI expire (seconds from `tdb_established`).
    pub tdb_exp_timeout: u64,
    /// `tdb_soft_timeout`: send soft-expire warning.
    pub tdb_soft_timeout: u64,
    /// `tdb_established`: when was SPI established.
    pub tdb_established: i64,
    /// `tdb_soft_first_use`: soft warning, in seconds from the first use.
    pub tdb_soft_first_use: u64,
    /// `tdb_exp_first_use`: expire if `tdb_first_use + tdb_exp_first_use <= curtime`.
    pub tdb_exp_first_use: u64,
    /// \[a\] `tdb_cryptoid`: crypto session ID, which a packet replaces under the kernel lock
    /// when its session migrated.
    pub tdb_cryptoid: AtomicU64,
    /// `tdb_spi`: SPI, network order.
    pub tdb_spi: u32,
    /// `tdb_ivlen`: IV length.
    pub tdb_ivlen: u16,
    /// `tdb_sproto`: IPsec protocol.
    pub tdb_sproto: u8,
    /// `tdb_wnd`: replay window.
    pub tdb_wnd: u8,
    /// `tdb_satype`: SA type (RFC2367, PF_KEY).
    pub tdb_satype: u8,
    /// `tdb_iface_dir`: `sec(4)` iface direction.
    pub tdb_iface_dir: u8,
    /// `tdb_dst`: destination address. Of an SA on the tables, written only by
    /// [`tdb_readdress`].
    pub tdb_dst: SockaddrUnion,
    /// `tdb_src`: source address, as `tdb_dst`.
    pub tdb_src: SockaddrUnion,
    /// `tdb_amxkey`: raw authentication key.
    pub tdb_amxkey: Option<SaKey>,
    /// `tdb_emxkey`: raw encryption key.
    pub tdb_emxkey: Option<SaKey>,
    /// `tdb_ids`: Src/Dst ID for this SA.
    pub tdb_ids: Option<IdsRef>,
    /// `tdb_ids_swapped`: whether `tdb_ids` names the peer's side first.
    pub tdb_ids_swapped: bool,
    /// `tdb_udpencap_port`: peer UDP port, network order.
    pub tdb_udpencap_port: u16,
    /// `tdb_tag`: packet filter tag, whose reference the SA holds ([`tdb_set_tag`]).
    tdb_tag: u16,
    /// `tdb_tap`: alternate `enc(4)` interface.
    pub tdb_tap: u32,
    /// `tdb_iface`: `sec(4)` iface.
    pub tdb_iface: u32,
    /// `tdb_rdomain_post`: change domain.
    pub tdb_rdomain_post: u32,
    /// `tdb_filter`: what traffic is acceptable.
    pub tdb_filter: SockaddrEncap,
    /// `tdb_filtermask`: and the mask.
    pub tdb_filtermask: SockaddrEncap,
}

impl TdbN {
    /// `tdb_tag`: packet filter tag, 0 for none.
    pub fn tdb_tag(&self) -> u16 {
        self.tdb_tag
    }
}

impl Drop for TdbN {
    /// `tdb_free`: the transform ends its session, then the identities, the tag and the keys
    /// go. Not under `tdb_sadb_mtx` or `ipo_tdb_mtx`.
    fn drop(&mut self) {
        tdb_assert_may_free();
        if let Some(xsp) = self.tdb_xform.take() {
            // The C ignores the answer too: there is nothing left to undo.
            let _ = xsp.zeroize(self);
        }

        drop(self.tdb_ids.take());

        if self.tdb_tag != 0 {
            pf_tag_unref(self.tdb_tag);
            self.tdb_tag = 0;
        }
    }
}

/// The members of an SA its mutex guards, reached through [`Tdb::lock`].
pub struct TdbM {
    /// `tdb_rpl`: replay counter.
    pub tdb_rpl: u64,
    /// `tdb_seen`: anti-replay window.
    pub tdb_seen: [u32; TDB_SEEN_WORDS],
    /// `tdb_onext`: the SA applied after this one on output (bundles).
    tdb_onext: Option<PoolArc<Tdb>>,
    /// `tdb_inext`: the SA applied before this one on input (bundles).
    tdb_inext: Option<PoolArc<Tdb>>,
    /// What pfsync(4) sends of the SA besides its counters, once it has queued it.
    pub(crate) tdb_sync: Option<TdbSync>,
}

impl Drop for TdbM {
    fn drop(&mut self) {
        kassert!(self.tdb_onext.is_none());
        kassert!(self.tdb_inext.is_none());
    }
}

/// `struct tdb`: tunnel descriptor block, one security association. A pinned item of
/// [`TDB_POOL`], reached through [`PoolArc`]s.
#[allow(
    clippy::struct_field_names,
    reason = "the C's member names, greppable against ip_ipsp.h"
)]
pub struct Tdb {
    /// \[D\] `tdb_hnext`: dst/spi/sproto table.
    tdb_hnext: PinEntry<Tdb>,
    /// \[D\] `tdb_dnext`: dst/sproto table.
    tdb_dnext: PinEntry<Tdb>,
    /// \[D\] `tdb_snext`: src/sproto table.
    tdb_snext: PinEntry<Tdb>,
    /// \[D\] The buckets it is on.
    slots: Guarded<TdbSlots>,

    /// `tdb_mtx`, with what it guards.
    tdb_mtx: Mutexed<TdbM>,
    /// \[m, a\] `tdb_flags`: flags related to this TDB (`TDBF_*`); written through
    /// [`TdbGuard`].
    tdb_flags: AtomicU32,
    /// \[m, a\] Whether `tdb_onext` or `tdb_inext` is set: read before the mutex is taken.
    bundled: AtomicBool,

    /// \[N\] What PF_KEY writes.
    pub n: Guarded<TdbN>,

    /// `tdb_timer_tmo`.
    tdb_timer_tmo: Timeout,
    /// `tdb_first_tmo`.
    tdb_first_tmo: Timeout,
    /// `tdb_stimer_tmo`.
    tdb_stimer_tmo: Timeout,
    /// `tdb_sfirst_tmo`.
    tdb_sfirst_tmo: Timeout,

    /// \[a\] `tdb_cur_allocations`: total number of allocs.
    pub tdb_cur_allocations: AtomicU32,
    /// \[a\] `tdb_cur_bytes`: current count of bytes.
    pub tdb_cur_bytes: AtomicU64,
    /// \[a\] `tdb_first_use`: when was it first used.
    pub tdb_first_use: AtomicI64,
    /// \[a\] `tdb_last_used`: when was this SA last used.
    pub tdb_last_used: AtomicI64,
    /// \[a\] `tdb_mtu`: MTU at this point in the chain.
    pub tdb_mtu: AtomicU32,
    /// \[a\] `tdb_mtutimeout`: when to ignore this entry.
    pub tdb_mtutimeout: AtomicI64,
    /// \[a\] `tdb_counters`: stats about this TDB.
    tdb_counters: [AtomicU64; TDB_NCOUNTERS],

    /// \[P\] `tdb_policy_head`: the policies that cache this SA, each with a handle to it.
    pub tdb_policy_head: PinList<IpoTdbNext>,
    /// `tdb_sync_entry`: pfsync(4)'s queue, under the mutex of its slice.
    tdb_sync_entry: PinEntry<Tdb>,
    /// \[a\] `tdb_updates`: pfsync(4)'s update counter, written under the mutex of its slice.
    pub(crate) tdb_updates: AtomicU32,
    /// \[I\] `tdb_rdomain`: routing domain.
    pub tdb_rdomain: u32,
    home: PoolHome<Tdb>,
}

hal::pool_home!(Tdb, home);

hal::pin_adapter!(
    /// A bucket of `tdbh`, through `tdb_hnext`.
    TdbH: Tdb, tdb_hnext
);

hal::pin_adapter!(
    /// A bucket of `tdbdst`, through `tdb_dnext`.
    TdbD: Tdb, tdb_dnext
);

hal::pin_adapter!(
    /// A bucket of `tdbsrc`, through `tdb_snext`.
    TdbS: Tdb, tdb_snext
);

hal::pin_adapter!(
    /// pfsync(4)'s `s_tdb_q`, through `tdb_sync_entry`.
    pub(crate) TdbSyncQ: Tdb, tdb_sync_entry
);

/// `mtx_enter(&tdb->tdb_mtx)`: the members the mutex guards, and the right to write
/// `tdb_flags` of this TDB and no other.
pub struct TdbGuard<'a> {
    m: MutexedGuard<'a, TdbM>,
    tdb: &'a Tdb,
}

impl TdbGuard<'_> {
    /// `tdb_flags |= f`.
    pub fn set_flags(&mut self, f: u32) {
        let flags = self.tdb.tdb_flags() | f;
        self.tdb.tdb_flags.store(flags, Ordering::Relaxed);
    }

    /// `tdb_flags &= ~f`.
    pub fn clr_flags(&mut self, f: u32) {
        let flags = self.tdb.tdb_flags() & !f;
        self.tdb.tdb_flags.store(flags, Ordering::Relaxed);
    }

    /// Whether one of the `TDBF_*` bits `f` is set.
    pub fn has_flags(&self, f: u32) -> bool {
        self.tdb.has_flags(f)
    }

    /// `bundled` after a change of one of the links.
    fn links_changed(&mut self) {
        let b = self.m.tdb_onext.is_some() || self.m.tdb_inext.is_some();
        self.tdb.bundled.store(b, Ordering::Relaxed);
    }
}

impl Deref for TdbGuard<'_> {
    type Target = TdbM;

    fn deref(&self) -> &TdbM {
        &self.m
    }
}

impl DerefMut for TdbGuard<'_> {
    fn deref_mut(&mut self) -> &mut TdbM {
        &mut self.m
    }
}

impl Tdb {
    /// A zeroed TDB of `rdomain`, established at `now`, on no table.
    fn new(rdomain: u32, now: i64) -> Self {
        let mut n = TdbN::default();
        n.tdb_established = now;
        n.tdb_rdomain_post = rdomain;

        Self {
            tdb_hnext: PinEntry::new(),
            tdb_dnext: PinEntry::new(),
            tdb_snext: PinEntry::new(),
            slots: Guarded::new_static_mutexed(&TDB_SADB, TdbSlots::default()),
            tdb_mtx: Mutexed::new(
                IPL_SOFTNET,
                TdbM {
                    tdb_rpl: 0,
                    tdb_seen: [0; TDB_SEEN_WORDS],
                    tdb_onext: None,
                    tdb_inext: None,
                    tdb_sync: None,
                },
            ),
            tdb_flags: AtomicU32::new(0),
            bundled: AtomicBool::new(false),
            n: Guarded::new_net(n),
            tdb_timer_tmo: Timeout::unset(),
            tdb_first_tmo: Timeout::unset(),
            tdb_stimer_tmo: Timeout::unset(),
            tdb_sfirst_tmo: Timeout::unset(),
            tdb_cur_allocations: AtomicU32::new(0),
            tdb_cur_bytes: AtomicU64::new(0),
            tdb_first_use: AtomicI64::new(0),
            tdb_last_used: AtomicI64::new(0),
            tdb_mtu: AtomicU32::new(0),
            tdb_mtutimeout: AtomicI64::new(0),
            tdb_counters: [const { AtomicU64::new(0) }; TDB_NCOUNTERS],
            tdb_policy_head: PinList::new(),
            tdb_sync_entry: PinEntry::new(),
            tdb_updates: AtomicU32::new(0),
            tdb_rdomain: rdomain,
            home: PoolHome::new(),
        }
    }

    /// `mtx_enter(&tdb->tdb_mtx)`.
    pub fn lock(&self) -> TdbGuard<'_> {
        TdbGuard {
            m: self.tdb_mtx.lock(),
            tdb: self,
        }
    }

    /// `tdb_flags`, a relaxed load.
    pub fn tdb_flags(&self) -> u32 {
        self.tdb_flags.load(Ordering::Relaxed)
    }

    /// Whether one of the `TDBF_*` bits `f` is set.
    pub fn has_flags(&self, f: u32) -> bool {
        self.tdb_flags() & f != 0
    }

    /// The SA as a packet's tag names it (`struct tdb_ident`); `n` is its net cell's value.
    pub fn ident(&self, n: &TdbN) -> TdbIdent {
        TdbIdent {
            spi: n.tdb_spi,
            dst: n.tdb_dst,
            proto: n.tdb_sproto,
            _pad: [0; 3],
            rdomain: self.tdb_rdomain,
        }
    }

    /// The value of counter `c`.
    pub fn counter(&self, c: TdbCounters) -> u64 {
        self.tdb_counters[c as usize].load(Ordering::Relaxed)
    }

    /// Whether the SA is of routing domain `rdomain`: its own, or, with `reverse`, the one its
    /// packets go on in.
    fn in_rdomain(&self, n: &TdbN, rdomain: u32, reverse: bool) -> bool {
        rdomain
            == if reverse {
                n.tdb_rdomain_post
            } else {
                self.tdb_rdomain
            }
    }
}

/// The three hash tables, out of the guard while a list operation needs it as its witness.
struct TdbChains {
    /// `tdbh`.
    h: MArray<PinList<TdbH>>,
    /// `tdbdst`.
    d: MArray<PinList<TdbD>>,
    /// `tdbsrc`.
    s: MArray<PinList<TdbS>>,
}

impl TdbChains {
    /// Three tables of `size` empty buckets (a power of two); `None` without memory
    /// (`M_NOWAIT` in `flags`).
    fn new(size: i32, flags: i32) -> Option<Self> {
        Some(Self {
            h: hashinit(size, M_TDB, flags)?.0,
            d: hashinit(size, M_TDB, flags)?.0,
            s: hashinit(size, M_TDB, flags)?.0,
        })
    }
}

/// What `tdb_sadb_mtx` keeps.
struct TdbTables {
    /// `tdbh`, `tdbdst`, `tdbsrc` (`None` before [`ipsp_init`], and while a call has them out).
    chains: Option<TdbChains>,
    /// `tdb_hashmask`.
    hashmask: usize,
    /// `tdbkey`.
    key: SiphashKey,
}

/// The guard of [`TDB_SADB`].
type SadbGuard<'a> = MutexedGuard<'a, TdbTables>;

impl TdbTables {
    /// `tdb_hash`: the bucket of `spi`, `dst` and `proto`. The function stirs things with a
    /// secret random key, so the choice of the data hashed is no denial of service.
    fn hash(&self, spi: u32, dst: &SockaddrUnion, proto: u8) -> usize {
        let mut ctx = SipHash24Ctx::new(&self.key);
        ctx.update(&spi.to_ne_bytes());
        ctx.update(&[proto]);
        ctx.update(dst.sa_bytes());
        ctx.end() as usize & self.hashmask
    }

    /// The first SA of the bucket of `spi`, `addr` and `proto` in `table` that `found`
    /// accepts, lent under the mutex.
    fn find<'g, A: hal::ds::pinlist::PinAdapter<Elem = Tdb> + 'g>(
        g: &'g SadbGuard<'_>,
        table: impl FnOnce(&TdbChains) -> &MArray<PinList<A>>,
        (spi, addr, proto): (u32, &SockaddrUnion, u8),
        found: impl FnMut(&&Tdb) -> bool,
    ) -> Option<&'g Tdb> {
        let bucket = &table(g.chains.as_ref()?)[g.hash(spi, addr, proto)];
        bucket.iter(g).find(found)
    }

    /// The chains, for a change that needs the guard as the lists' witness; put back by
    /// [`TdbTables::put_back`].
    fn take(&mut self) -> TdbChains {
        match self.chains.take() {
            Some(c) => c,
            None => kpanic(format_args!("tdb: no hash tables")),
        }
    }

    /// The chains, after the change.
    fn put_back(&mut self, chains: TdbChains) {
        self.chains = Some(chains);
    }
}

/// `ipsp_address`: a printable address.
pub struct IpspAddress<'a>(pub &'a SockaddrUnion);

impl fmt::Display for IpspAddress<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0.sa_family() {
            AF_INET => InAddrFmt(self.0.sin_addr()).fmt(f),
            AF_INET6 => In6Ntop(self.0.sin6_addr()).fmt(f),
            _ => f.write_str("(unknown address family)"),
        }
    }
}

/// One of the two bundle links of a TDB.
type Link = fn(&mut TdbM) -> &mut Option<PoolArc<Tdb>>;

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
/// `ipo_tdb_mtx` (\[P\]): the links between the policies and the SAs they cache.
pub static IPO_TDB_MTX: SharedMutex = Mutexed::new(IPL_SOFTNET, ());
/// `ipsec_acquire_mtx` (\[A\]): the acquires and their lists.
pub static IPSEC_ACQUIRE_MTX: SharedMutex = Mutexed::new(IPL_SOFTNET, ());
/// `ipseccounters`: `struct ipsecstat`'s words (`net.inet.ip.ipsec-stats`).
pub static IPSEC_COUNTERS: Counters<IPSEC_NCOUNTERS> = Counters::new();
/// \[a\] `ipsec_in_use`: the number of flows in the SPD (no lookups when 0).
pub static IPSEC_IN_USE: AtomicI32 = AtomicI32::new(0);
/// \[a\] `ipsec_last_added`: uptime of the last [`puttdb`].
pub static IPSEC_LAST_ADDED: AtomicI64 = AtomicI64::new(0);
/// `tdb_pool`.
pub static TDB_POOL: TypedPool<Tdb> = TypedPool::new();

/// `tdb_sadb_mtx`: the SA database's mutex, with the tables.
static TDB_SADB: Mutexed<TdbTables> = Mutexed::new(
    IPL_SOFTNET,
    TdbTables {
        chains: None,
        hashmask: 0,
        key: SiphashKey { k0: 0, k1: 0 },
    },
);

/// `tdb_count`: the SAs on the tables. Written under `tdb_sadb_mtx`; read without it by
/// [`tdb_walk`], whose exclusive net lock keeps it still.
static TDB_COUNT: AtomicU32 = AtomicU32::new(0);
/// PF_KEY's upcalls, set once before the first SA.
pub static KEY_EVENTS: OnceStatic<&'static dyn KeyEvents> = OnceStatic::new();

/// `xformsw`: the transforms, in the C's order.
static XFORMSW: &[&dyn IpsecXform] =
    &[&IPE4, &AhXform, &EspXform, &IpcompXform, &TcpSignatureXform];

/// `struct xformsw`: an IPsec transform. `xf_flags` and `xf_name`, which the C defines and
/// nothing reads, are not kept.
pub trait IpsecXform: Sync {
    /// `xf_type`: unique ID of xform (`XF_*`).
    fn xf_type(&self) -> u16;
    /// `xf_init`: sets `tdb` up with the algorithms and keys of `ii`. A transform whose
    /// [`IpsecXform::zeroize`] must run stores itself in `tdb_xform`: it names its own static
    /// (`Some(&EspXform)`), since `&self` is not `'static`.
    fn init(&self, net: &mut NetWriter<'_>, tdb: &Tdb, ii: &IpsecInit<'_>) -> Result<(), Errno>;
    /// `xf_zeroize`: termination, from the drop of the SA's net cell. The keys need no wipe
    /// here ([`SaKey`]).
    fn zeroize(&self, n: &mut TdbN) -> Result<(), Errno>;
    /// `xf_input`: checks, authenticates, decrypts and strips the packet `m`, whose first
    /// `skip` bytes are the headers before the transform's own, `protoff` the offset of the
    /// protocol byte that named it. `None`: the packet was dropped, counted and freed here
    /// (the C's `IPPROTO_DONE`).
    ///
    /// The C's transforms end in a tail call of `ipsec_common_input_cb(mp, tdb, skip, protoff,
    /// ns)` (`ip_esp.c:685`, `ip_ah.c:859`, `ip_ipcomp.c:292`), nothing being done after it.
    /// Here `Some` gives the packet back and the caller makes that call, under the same locks
    /// and with its own reference to the SA still held (`ipsec_input.c:363`); `ns` is only
    /// handed to that call, so it stays the caller's.
    fn input(
        &self,
        m: MbufBox,
        tdb: &Tdb,
        skip: i32,
        protoff: i32,
        net: &NetReader<'_>,
    ) -> Option<MbufBox>;
    /// `xf_output`: encapsulates the packet `m`. `Err`: the packet was dropped, counted and
    /// freed here. `XF_IP4`, whose C entry is `NULL`, answers `EINVAL`.
    ///
    /// The C's transforms end in a tail call of `ipsp_process_done(m, tdb)`, then count its
    /// failure as `esps_outfail` (`ip_esp.c:974-977`), `ahs_outfail` (`ip_ah.c:1138-1141`) or
    /// `ipcomps_outfail` (`ip_ipcomp.c:527-530`, IPComp's packet that did not shrink
    /// included). Here `Ok` gives the packet back, and the caller makes the call and counts by
    /// the SA's protocol (`ipsec_output.c:393`).
    fn output(
        &self,
        m: MbufBox,
        tdb: &Tdb,
        skip: i32,
        protoff: i32,
        net: &NetReader<'_>,
    ) -> Result<MbufBox, Errno>;
}

/// PF_KEY's two upcalls (`netinet/ip_ipsp.h:660-662`), which `pfkey_init` registers: the SA
/// database does not know the glue of the sockets they write to (`docs/SCAFFOLDING.md`).
pub trait KeyEvents: Sync {
    /// `pfkeyv2_expire(tdb, exttype)`: tells key management that the hard
    /// (`SADB_EXT_LIFETIME_HARD`) or soft lifetime of `tdb` ran out. The C's answer is not
    /// used by any caller.
    fn expire(&self, net: &NetReader<'_>, tdb: &Tdb, exttype: u16);
    /// `pfkeyv2_acquire(ipo, gw, laddr, seq, ddst)`: asks key management for an SA to `gw`;
    /// `seq` gets the message's number, also when the call fails later on, as in the C.
    ///
    /// `laddr` is `None` when the policy leaves its local address open (0.0.0.0, `::`), and an
    /// address of no family and length 0 when it has none (a flow added without `local`). The
    /// message tells the two apart, and so must whoever writes it: no `SADB_EXT_ADDRESS_SRC`
    /// for the first, one of its 8-byte header alone for the second (`pfkeyv2.c:2176-2178`,
    /// `:2213-2222`).
    fn acquire(
        &self,
        net: &NetReader<'_>,
        ipo: &IpsecPolicy,
        gw: &SockaddrUnion,
        laddr: Option<&SockaddrUnion>,
        seq: &mut u32,
        ddst: &SockaddrEncap,
    ) -> Result<(), Errno>;
}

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

/// `tdbstat_inc(tdb, c)`.
pub fn tdbstat_inc(tdb: &Tdb, c: TdbCounters) {
    tdbstat_add(tdb, c, 1);
}

/// `tdbstat_add(tdb, c, v)`.
pub fn tdbstat_add(tdb: &Tdb, c: TdbCounters, v: u64) {
    tdb.tdb_counters[c as usize].fetch_add(v, Ordering::Relaxed);
}

/// `tdbstat_pkt(tdb, pc, bc, bytes)`: one packet of `bytes` bytes.
pub fn tdbstat_pkt(tdb: &Tdb, pc: TdbCounters, bc: TdbCounters, bytes: u64) {
    tdbstat_add(tdb, pc, 1);
    tdbstat_add(tdb, bc, bytes);
}

/// `ipsecstat_inc(c)`.
pub fn ipsecstat_inc(c: IpsecCounters) {
    IPSEC_COUNTERS.inc(c as usize);
}

/// `ipsecstat_dec(c)`.
pub fn ipsecstat_dec(c: IpsecCounters) {
    IPSEC_COUNTERS.dec(c as usize);
}

/// `ipsecstat_add(c, v)`.
pub fn ipsecstat_add(c: IpsecCounters, v: u64) {
    IPSEC_COUNTERS.add(c as usize, v);
}

/// `ipsecstat_pkt(p, b, v)`: one packet of `v` bytes.
pub fn ipsecstat_pkt(p: IpsecCounters, b: IpsecCounters, v: u64) {
    IPSEC_COUNTERS.pkt(p as usize, b as usize, v);
}

/// `!memcmp(su, key, key->sa.sa_len)`: whether `su` begins with the address `key`.
pub(crate) fn su_matches(su: &SockaddrUnion, key: &SockaddrUnion) -> bool {
    su.as_bytes().starts_with(key.sa_bytes())
}

/// The `sa_len` bytes of `su` over a zeroed union, as the C stores an address in a fresh TDB.
fn su_image(su: &SockaddrUnion) -> SockaddrUnion {
    let sa = su.sa_bytes();
    let mut image = SockaddrUnion::new();
    image.as_bytes_mut()[..sa.len()].copy_from_slice(sa);
    image
}

/// `ipsp_init`: the pool and the tables, once: a pool made already (`EBUSY`: the boot calls
/// this once, the host tests' `ip_init` once a test) has its tables too, which stay.
pub fn ipsp_init() {
    match TDB_POOL.init_recorded(IPL_SOFTNET, 0, "tdb") {
        Ok(()) => tdb_tables_init(),
        Err(Errno::EBUSY) => {}
        Err(e) => kpanic(format_args!("ipsp_init: tdb pool: {e:?}")),
    }
}

/// [`ipsp_init`]'s tables, empty, under a fresh key.
fn tdb_tables_init() {
    let Some(chains) = TdbChains::new(TDB_HASHSIZE_INIT, M_WAITOK) else {
        kpanic(format_args!("ipsp_init: no memory for the tdb tables"));
    };
    let key = siphash_key();
    let mut g = TDB_SADB.lock();
    g.hashmask = chains.h.len() - 1;
    g.key = key;
    g.put_back(chains);
}

/// `tdb_alloc`: a TDB of `rdomain` with a few basic fields set, on no table. Sleeps for
/// memory.
pub fn tdb_alloc(rdomain: u32) -> PoolArc<Tdb> {
    let now = gettime();
    match TDB_POOL.get_homed(PR_WAITOK, || Tdb::new(rdomain, now)) {
        Some(tdb) => tdb,
        None => kpanic(format_args!("tdb_alloc: no TDB")),
    }
}

/// `reserve_spi`: reserves an SPI of `[sspi, tspi]` for `dst` and `sproto`, in network order;
/// its SA is not valid yet though (`TDBF_INVALID`). `EINVAL` for a range that encompasses only
/// reserved SPIs, `EEXIST` when no free one was found. Sleeps for memory.
pub fn reserve_spi(
    net: &mut NetWriter<'_>,
    rdomain: u32,
    sspi: u32,
    tspi: u32,
    src: &SockaddrUnion,
    dst: &SockaddrUnion,
    sproto: u8,
) -> Result<u32, Errno> {
    let keep_invalid = IPSEC_KEEP_INVALID.load(Ordering::Relaxed);
    let ipcomp = i32::from(sproto) == IPPROTO_IPCOMP;

    // Don't accept ranges only encompassing reserved SPIs.
    if tspi < sspi
        || (!ipcomp && tspi <= SPI_RESERVED_MAX)
        || (ipcomp && (tspi <= CPI_RESERVED_MAX || tspi >= CPI_PRIVATE_MIN))
    {
        return Err(Errno::EINVAL);
    }

    // Limit the range to not include reserved areas. For IPCOMP the CPI is only 16 bits long,
    // which the test above already bounds both ends to, `CPI_PRIVATE_MIN` being below 0x10000
    // (the C's clamps and swap of the two never do anything).
    let sspi = sspi.max(SPI_RESERVED_MAX + 1);

    // A specific SPI asked, or some tries within the range (arbitrarily chosen).
    let nums = if sspi == tspi { 1 } else { 100 };

    // Allocate ahead of time to avoid potential sleeping race in loop.
    let tdb = tdb_alloc(rdomain);

    for _ in 0..nums {
        let spi = if sspi == tspi {
            tspi
        } else {
            // The last SPI of the range too, which the C never tries (docs/OPENBSD_BUGS.md
            // row 879). `sspi` is above the reserved ones, so the sum does not wrap.
            sspi + arc4random_uniform(tspi - sspi + 1)
        };

        // Don't allocate reserved SPIs.
        if (SPI_RESERVED_MIN..=SPI_RESERVED_MAX).contains(&spi) {
            continue;
        }
        let spi = htonl(spi);

        // Check whether we're using this SPI already.
        if gettdb(net, rdomain, spi, dst, sproto).is_some() {
            continue;
        }

        let n = tdb.n.get_mut(net);
        n.tdb_spi = spi;
        n.tdb_dst = su_image(dst);
        n.tdb_src = su_image(src);
        n.tdb_sproto = sproto;
        n.tdb_satype = SADB_SATYPE_UNSPEC;
        tdb.lock().set_flags(TDBF_INVALID); // Mark SA invalid for now.
        puttdb(net, &tdb);

        // Setup a "silent" expiration (since TDBF_INVALID's set).
        if let Ok(secs @ 1..) = u64::try_from(keep_invalid) {
            tdb.n.get_mut(net).tdb_exp_timeout = secs;
            let mut m = tdb.lock();
            m.set_flags(TDBF_TIMER);
            tdb_arm(&mut m, |t| &t.tdb_timer_tmo, tdb_timeout, secs);
        }

        return Ok(spi);
    }

    Err(Errno::EEXIST)
}

/// `gettdb_dir`: the SA of a packet, by its SPI (network order), its destination (one of our
/// addresses, for a packet received) and its IPsec protocol, with a reference. `reverse`
/// compares `rdomain` with the domain the SA's packets go on in.
///
/// `net` is any witness of the net cells, as in every lookup here: a packet's [`NetReader`], or
/// the [`NetWriter`] of a PF_KEY request.
pub fn gettdb_dir<W: Witness + ?Sized>(
    net: &W,
    rdomain: u32,
    spi: u32,
    dst: &SockaddrUnion,
    proto: u8,
    reverse: bool,
) -> Option<PoolArc<Tdb>> {
    let g = TDB_SADB.lock();
    TdbTables::find(
        &g,
        |c| &c.h,
        (spi, dst, proto),
        |tdb| {
            let n = tdb.n.get(net);
            n.tdb_spi == spi
                && n.tdb_sproto == proto
                && tdb.in_rdomain(n, rdomain, reverse)
                && su_matches(&n.tdb_dst, dst)
        },
    )
    .and_then(PoolArc::from_ref)
}

/// `gettdb(rdomain, spi, dst, proto)`.
pub fn gettdb<W: Witness + ?Sized>(
    net: &W,
    rdomain: u32,
    spi: u32,
    dst: &SockaddrUnion,
    proto: u8,
) -> Option<PoolArc<Tdb>> {
    gettdb_dir(net, rdomain, spi, dst, proto, false)
}

/// `gettdb_rev(rdomain, spi, dst, proto)`.
pub fn gettdb_rev<W: Witness + ?Sized>(
    net: &W,
    rdomain: u32,
    spi: u32,
    dst: &SockaddrUnion,
    proto: u8,
) -> Option<PoolArc<Tdb>> {
    gettdb_dir(net, rdomain, spi, dst, proto, true)
}

/// `gettdbbysrcdst_dir`: as [`gettdb_dir`], comparing the source as well (so through
/// `tdbsrc`), first the SAs of source `src`, then those of any source. An `spi` of 0 matches
/// every SPI; an SA without a destination matches every `dst`.
pub fn gettdbbysrcdst_dir<W: Witness + ?Sized>(
    net: &W,
    rdomain: u32,
    spi: u32,
    src: &SockaddrUnion,
    dst: &SockaddrUnion,
    proto: u8,
    reverse: bool,
) -> Option<PoolArc<Tdb>> {
    let g = TDB_SADB.lock();
    find_srcdst(&g, net, rdomain, spi, (src, dst), proto, reverse).and_then(PoolArc::from_ref)
}

/// [`gettdbbysrcdst_dir`] under the caller's hold.
fn find_srcdst<'g, W: Witness + ?Sized>(
    g: &'g SadbGuard<'_>,
    net: &W,
    rdomain: u32,
    spi: u32,
    (src, dst): (&SockaddrUnion, &SockaddrUnion),
    proto: u8,
    reverse: bool,
) -> Option<&'g Tdb> {
    let matches = |tdb: &Tdb, n: &TdbN| {
        n.tdb_sproto == proto
            && (spi == 0 || n.tdb_spi == spi)
            && tdb.in_rdomain(n, rdomain, reverse)
            && !tdb.has_flags(TDBF_INVALID)
            && (is_unspec(&n.tdb_dst) || su_matches(&n.tdb_dst, dst))
    };

    TdbTables::find(
        g,
        |c| &c.s,
        (0, src, proto),
        |tdb| {
            let n = tdb.n.get(net);
            matches(tdb, n) && su_matches(&n.tdb_src, src)
        },
    )
    .or_else(|| {
        let mut su_null = SockaddrUnion::new();
        su_null.set_sa_len(SIZEOF_SOCKADDR);
        TdbTables::find(
            g,
            |c| &c.s,
            (0, &su_null, proto),
            |tdb| {
                let n = tdb.n.get(net);
                matches(tdb, n) && is_unspec(&n.tdb_src)
            },
        )
    })
}

/// `su->sa.sa_family == AF_UNSPEC`.
fn is_unspec(su: &SockaddrUnion) -> bool {
    su.sa_family() == AF_UNSPEC
}

/// `gettdbbysrcdst(rdomain, spi, src, dst, proto)`.
pub fn gettdbbysrcdst<W: Witness + ?Sized>(
    net: &W,
    rdomain: u32,
    spi: u32,
    src: &SockaddrUnion,
    dst: &SockaddrUnion,
    proto: u8,
) -> Option<PoolArc<Tdb>> {
    gettdbbysrcdst_dir(net, rdomain, spi, src, dst, proto, false)
}

/// `gettdbbysrcdst_rev(rdomain, spi, src, dst, proto)`.
pub fn gettdbbysrcdst_rev<W: Witness + ?Sized>(
    net: &W,
    rdomain: u32,
    spi: u32,
    src: &SockaddrUnion,
    dst: &SockaddrUnion,
    proto: u8,
) -> Option<PoolArc<Tdb>> {
    gettdbbysrcdst_dir(net, rdomain, spi, src, dst, proto, true)
}

/// The SA database, held by [`tdb_walk_srcdst`] for its `f`.
pub struct TdbWalk<'g, 'm>(&'g SadbGuard<'m>);

impl TdbWalk<'_, '_> {
    /// `tdb->tdb_inext` for an `f` of the walk: a handle that cannot be the SA's last one while
    /// the walk goes on, so dropping it there never runs `tdb_free` under `tdb_sadb_mtx` (a
    /// transform's end takes the kernel lock, `ip_esp.c:329`, whose holder may be waiting for
    /// this mutex in [`gettdb`]).
    ///
    /// Why: only an SA that is on the tables is given, and the tables' own reference goes in
    /// [`tdb_delete`] after it took the SA off them, which needs the mutex held here. An SA
    /// already off them is being deleted and its links are about to go: the chain ends there.
    pub fn tdb_inext(&self, tdb: &Tdb) -> Option<PoolArc<Tdb>> {
        if !tdb.bundled.load(Ordering::Relaxed) {
            return None;
        }
        let m = tdb.lock();
        let next = m.tdb_inext.as_ref()?;
        next.slots.get(self.0).h.is_some().then(|| next.clone())
    }
}

/// `udpencap_ctlinput`'s walk (`ipsec_input.c:1012-1023`): `f` with every SA of `sproto`
/// between `src` and `dst`, from the one [`gettdbbysrcdst_rev`] finds for them in `rdomain` to
/// the end of its `tdbsrc` chain. The flags are `f`'s to test.
///
/// The C drops the mutex between the lookup and the walk; here both are one hold. `f` runs
/// under `tdb_sadb_mtx`, so it may take a TDB's mutex, but neither look an SA up nor delete
/// one, and it follows a bundle with the [`TdbWalk`] it is given, never with [`tdb_inext`].
pub fn tdb_walk_srcdst<W: Witness + ?Sized>(
    net: &W,
    rdomain: u32,
    src: &SockaddrUnion,
    dst: &SockaddrUnion,
    sproto: u8,
    mut f: impl FnMut(&TdbWalk<'_, '_>, &Tdb),
) {
    let g = TDB_SADB.lock();
    let walk = TdbWalk(&g);
    let first = find_srcdst(&g, net, rdomain, 0, (src, dst), sproto, true);
    let Some((chains, bucket)) = first.and_then(|t| Some((g.chains.as_ref()?, t.slots.get(&g).s?)))
    else {
        return;
    };
    let mut cur = first;
    while let Some(tdb) = cur {
        let n = tdb.n.get(net);
        if n.tdb_sproto == sproto && su_matches(&n.tdb_dst, dst) && su_matches(&n.tdb_src, src) {
            f(&walk, tdb);
        }
        cur = chains.s[bucket].next(&g, tdb);
    }
}

/// `ipsp_aux_match`: whether the SA `tdb` serves the identities `ids` (when given) and the flow
/// `pfilter`/`pfiltermask` (when given, and when the SA has a filter): those come from a policy
/// or an already established SA.
///
/// XXX We should really be doing a subnet check (whether the SA's filter is a subset of the
/// policy's). For now an exact match solves most problems: every policy gets its own SAs.
pub fn ipsp_aux_match<W: Witness + ?Sized>(
    net: &W,
    tdb: &Tdb,
    ids: Option<&IdsRef>,
    pfilter: Option<&SockaddrEncap>,
    pfiltermask: Option<&SockaddrEncap>,
) -> bool {
    let n = tdb.n.get(net);

    if let Some(ids) = ids
        && !n.tdb_ids.as_ref().is_some_and(|t| ipsp_ids_match(t, ids))
    {
        return false;
    }

    // Check for filter matches.
    match (pfilter, pfiltermask) {
        (Some(filter), Some(mask)) if n.tdb_filter.sen_type() != 0 => {
            n.tdb_filter == *filter && n.tdb_filtermask == *mask
        }
        _ => true,
    }
}

/// `gettdbbydst`: a valid SA for the remote address `dst`, the security protocol `sproto` and
/// the desired identities and filter, with a reference.
pub fn gettdbbydst<W: Witness + ?Sized>(
    net: &W,
    rdomain: u32,
    dst: &SockaddrUnion,
    sproto: u8,
    ids: Option<&IdsRef>,
    filter: Option<&SockaddrEncap>,
    filtermask: Option<&SockaddrEncap>,
) -> Option<PoolArc<Tdb>> {
    let g = TDB_SADB.lock();
    TdbTables::find(
        &g,
        |c| &c.d,
        (0, dst, sproto),
        |tdb| {
            let n = tdb.n.get(net);
            n.tdb_sproto == sproto
                && tdb.tdb_rdomain == rdomain
                && !tdb.has_flags(TDBF_INVALID)
                && su_matches(&n.tdb_dst, dst)
                && ipsp_aux_match(net, tdb, ids, filter, filtermask)
        },
    )
    .and_then(PoolArc::from_ref)
}

/// `gettdbbysrc`: as [`gettdbbydst`], for the source address `src`.
pub fn gettdbbysrc<W: Witness + ?Sized>(
    net: &W,
    rdomain: u32,
    src: &SockaddrUnion,
    sproto: u8,
    ids: Option<&IdsRef>,
    filter: Option<&SockaddrEncap>,
    filtermask: Option<&SockaddrEncap>,
) -> Option<PoolArc<Tdb>> {
    let g = TDB_SADB.lock();
    TdbTables::find(
        &g,
        |c| &c.s,
        (0, src, sproto),
        |tdb| {
            let n = tdb.n.get(net);
            n.tdb_sproto == sproto
                && tdb.tdb_rdomain == rdomain
                && !tdb.has_flags(TDBF_INVALID)
                && su_matches(&n.tdb_src, src)
                && ipsp_aux_match(net, tdb, ids, filter, filtermask)
        },
    )
    .and_then(PoolArc::from_ref)
}

/// `tdb_hashstats`: how many buckets of `tdbh` hold how many SAs, for ddb.
pub fn tdb_hashstats(pr: &mut dyn fmt::Write) -> fmt::Result {
    let Some(g) = db_try_lock(&TDB_SADB) else {
        return pr.write_str("tdb hash table locked\n");
    };
    let Some(chains) = &g.chains else {
        return pr.write_str("no tdb hash table\n");
    };

    let mut buckets = [0i32; NBUCKETS];
    for bucket in chains.h.iter() {
        buckets[bucket.iter(&g).take(NBUCKETS - 1).count()] += 1;
    }

    pr.write_str("tdb cnt\t\tbucket cnt\n")?;
    for (i, n) in buckets.iter().enumerate().filter(|(_, n)| **n > 0) {
        let more = if i == NBUCKETS - 1 { "+" } else { "" };
        writeln!(pr, "{i}{more}\t\t{n}")?;
    }
    Ok(())
}

/// The guard of `m` for a print of ddb, unless some CPU holds it: the one ddb runs on may have
/// stopped inside its section, where `try_lock` alone would be "locking against myself".
fn db_try_lock<T>(m: &Mutexed<T>) -> Option<MutexedGuard<'_, T>> {
    if m.is_locked() { None } else { m.try_lock() }
}

/// The address of what `r` names, null for nothing (`%p`).
fn ptr_of<T: ?Sized>(r: Option<&T>) -> *const u8 {
    r.map_or(core::ptr::null(), |r| core::ptr::from_ref(r).cast())
}

/// ddb's `show tdb[/f] addr` (`at`) and `show all tdbs[/f]` (`None`): the SA at the address
/// `at`, or every one, looked for on the tables and printed as [`tdb_printit`] does.
///
/// For a kernel that is stopped: it waits for no lock, wakes nobody and takes no memory, and
/// `at` is only compared, never followed.
pub fn db_show_tdb(at: Option<usize>, full: bool, pr: &mut dyn fmt::Write) -> fmt::Result {
    // The process ddb stopped may be the writer: asking for the lock again would be panic(9).
    // And letting go of a lock that somebody waits for wakes him.
    let w = if write_held() || NETLOCK.has_waiters() {
        None
    } else {
        NETLOCK.try_read()
    };
    let Some(net) = w.as_ref().and_then(NetHeld::of) else {
        return pr.write_str("net lock held or waited for\n");
    };
    let net = net.reader();
    let Some(g) = db_try_lock(&TDB_SADB) else {
        return pr.write_str("tdb hash table locked\n");
    };
    let mut found = false;
    for tdb in g
        .chains
        .iter()
        .flat_map(|c| c.h.iter())
        .flat_map(|b| b.iter(&g))
    {
        if at.is_none_or(|at| core::ptr::from_ref(tdb).addr() == at) {
            tdb_print(&net, tdb, Some(*tdb.slots.get(&g)), full, pr)?;
            found = true;
        }
    }
    if at.is_some() && !found {
        pr.write_str("not found\n")?;
    }
    Ok(())
}

/// `tdb_printit`: the SA for ddb, all of it (`full`) or one line. No key byte is printed.
pub fn tdb_printit<W: Witness + ?Sized>(
    net: &W,
    tdb: &Tdb,
    full: bool,
    pr: &mut dyn fmt::Write,
) -> fmt::Result {
    let slots = db_try_lock(&TDB_SADB).map(|g| *tdb.slots.get(&g));
    tdb_print(net, tdb, slots, full, pr)
}

/// [`tdb_printit`] with the buckets of `tdb`, `None` when another holds the tables' mutex.
fn tdb_print<W: Witness + ?Sized>(
    net: &W,
    tdb: &Tdb,
    slots: Option<TdbSlots>,
    full: bool,
    pr: &mut dyn fmt::Write,
) -> fmt::Result {
    let n = tdb.n.get(net);
    let refs = PoolArc::count_of(tdb);
    if !full {
        return writeln!(
            pr,
            "{:p}: {:08x} {}->{}:{} #{} {:08x}",
            tdb,
            ntohl(n.tdb_spi),
            IpspAddress(&n.tdb_src),
            IpspAddress(&n.tdb_dst),
            n.tdb_sproto,
            refs,
            tdb.tdb_flags()
        );
    }

    /// `DUMP(m, f)`: the member's name, right-aligned, and its value.
    macro_rules! dump {
        ($name:expr, $($arg:tt)*) => {
            writeln!(pr, "{:>18}: {}", $name, format_args!($($arg)*))?
        };
    }
    let key_ptr = |k: &Option<SaKey>| ptr_of(k.as_deref());
    let key_len = |k: &Option<SaKey>| k.as_ref().map_or(0, |k| k.len());
    let relaxed = Ordering::Relaxed;

    writeln!(pr, "tdb at {tdb:p}")?;
    match slots {
        Some(s) => {
            for (name, slot) in [("hnext", s.h), ("dnext", s.d), ("snext", s.s)] {
                match slot {
                    Some(i) => dump!(name, "bucket {i}"),
                    None => dump!(name, "none"),
                }
            }
        }
        None => dump!("hnext", "(locked)"),
    }
    let m = db_try_lock(&tdb.tdb_mtx);
    match &m {
        Some(m) => {
            dump!("inext", "{:p}", ptr_of(m.tdb_inext.as_deref()));
            dump!("onext", "{:p}", ptr_of(m.tdb_onext.as_deref()));
        }
        None => dump!("inext", "(locked)"),
    }
    dump!("xform", "{:p}", ptr_of(n.tdb_xform));
    dump!("refcnt", "{refs}");
    dump!("encalgxform", "{:p}", ptr_of(n.tdb_encalgxform));
    dump!("authalgxform", "{:p}", ptr_of(n.tdb_authalgxform));
    dump!("compalgxform", "{:p}", ptr_of(n.tdb_compalgxform));
    dump!(
        "flags",
        "{}",
        Bitmask(u64::from(tdb.tdb_flags()), TDBF_BITS)
    );
    // tdb_XXX_tmo
    dump!("seq", "{}", n.tdb_seq);
    dump!("exp_allocations", "{}", n.tdb_exp_allocations);
    dump!("soft_allocations", "{}", n.tdb_soft_allocations);
    dump!(
        "cur_allocations",
        "{}",
        tdb.tdb_cur_allocations.load(relaxed)
    );
    dump!("exp_bytes", "{}", n.tdb_exp_bytes);
    dump!("soft_bytes", "{}", n.tdb_soft_bytes);
    dump!("cur_bytes", "{}", tdb.tdb_cur_bytes.load(relaxed));
    dump!("exp_timeout", "{}", n.tdb_exp_timeout);
    dump!("soft_timeout", "{}", n.tdb_soft_timeout);
    dump!("established", "{}", n.tdb_established);
    dump!("first_use", "{}", tdb.tdb_first_use.load(relaxed));
    dump!("soft_first_use", "{}", n.tdb_soft_first_use);
    dump!("exp_first_use", "{}", n.tdb_exp_first_use);
    dump!("last_used", "{}", tdb.tdb_last_used.load(relaxed));
    dump!("last_marked", "0");
    // tdb_data
    dump!("cryptoid", "{}", n.tdb_cryptoid.load(relaxed));
    dump!("tdb_spi", "{:08x}", ntohl(n.tdb_spi));
    dump!("amxkeylen", "{}", key_len(&n.tdb_amxkey));
    dump!("emxkeylen", "{}", key_len(&n.tdb_emxkey));
    dump!("ivlen", "{}", n.tdb_ivlen);
    dump!("sproto", "{}", n.tdb_sproto);
    dump!("wnd", "{}", n.tdb_wnd);
    dump!("satype", "{}", n.tdb_satype);
    dump!("updates", "{}", tdb.tdb_updates.load(relaxed));
    dump!("dst", "{}", IpspAddress(&n.tdb_dst));
    dump!("src", "{}", IpspAddress(&n.tdb_src));
    dump!("amxkey", "{:p}", key_ptr(&n.tdb_amxkey));
    dump!("emxkey", "{:p}", key_ptr(&n.tdb_emxkey));
    match &m {
        Some(m) => dump!("rpl", "{}", m.tdb_rpl),
        None => dump!("rpl", "(locked)"),
    }
    // tdb_seen, tdb_iv
    dump!("ids", "{:p}", ptr_of(n.tdb_ids.as_deref()));
    dump!("ids_swapped", "{}", i32::from(n.tdb_ids_swapped));
    dump!("mtu", "{}", tdb.tdb_mtu.load(relaxed));
    dump!("mtutimeout", "{}", tdb.tdb_mtutimeout.load(relaxed));
    dump!("udpencap_port", "{}", ntohs(n.tdb_udpencap_port));
    dump!("tag", "{}", n.tdb_tag);
    dump!("tap", "{}", n.tdb_tap);
    dump!("rdomain", "{}", tdb.tdb_rdomain);
    dump!("rdomain_post", "{}", n.tdb_rdomain_post);
    // tdb_filter, tdb_filtermask, tdb_policy_head, tdb_sync_entry
    Ok(())
}

/// `ipsp_is_unspecified`: whether an IP{4,6} address is unspecified; one of no family is.
pub fn ipsp_is_unspecified(addr: &SockaddrUnion) -> bool {
    match addr.sa_family() {
        AF_INET => addr.sin_addr().s_addr == INADDR_ANY,
        AF_INET6 => in6_is_addr_unspecified(&addr.sin6_addr()),
        _ => true, // No family set.
    }
}

/// `tdb_walk`: calls `walker` on every SA of `rdomain`, in the tables' order, until it refuses;
/// its answer. The walker may sleep and may delete SAs, so the
/// SAs are taken first, each with a reference: the exclusive net lock keeps others from adding
/// any meanwhile.
pub fn tdb_walk(
    net: &mut NetWriter<'_>,
    rdomain: u32,
    mut walker: impl FnMut(&mut NetWriter<'_>, &PoolArc<Tdb>) -> Result<(), Errno>,
) -> Result<(), Errno> {
    let count = TDB_COUNT.load(Ordering::Relaxed) as usize;
    let Some(mut tdblist) = MArray::new(M_TDB, M_WAITOK, count, |_| None::<PoolArc<Tdb>>) else {
        return Err(Errno::ENOMEM);
    };

    let mut found = 0;
    {
        let g = TDB_SADB.lock();
        let buckets = g.chains.iter().flat_map(|c| c.h.iter());
        for tdb in buckets
            .flat_map(|b| b.iter(&g))
            .filter(|t| t.tdb_rdomain == rdomain)
        {
            tdblist[found] = PoolArc::from_ref(tdb);
            found += 1;
        }
    }

    let mut rval = Ok(());
    for slot in &mut tdblist[..found] {
        // Each reference is given back before the next SA is walked.
        let Some(tdb) = slot.take() else { continue };
        if rval.is_ok() {
            rval = walker(net, &tdb);
        }
    }
    rval
}

/// `tdb_rehash`: tables of twice the size under a new key. `ENOMEM`, and nothing changed, when
/// they cannot be had without sleeping.
fn tdb_rehash<W: Witness + ?Sized>(g: &mut SadbGuard<'_>, net: &W) -> Result<(), Errno> {
    let size = i32::try_from((g.hashmask + 1) * 2).map_err(|_| Errno::ENOMEM)?;
    let new = TdbChains::new(size, M_NOWAIT).ok_or(Errno::ENOMEM)?;
    let old = g.take();
    g.hashmask = new.h.len() - 1;
    g.key = siphash_key();

    // Bucket by bucket, each SA to the head of its new one: the order the C leaves them in.
    for i in 0..old.h.len() {
        while let Some(tdb) = old.h[i].first(&*g).and_then(PoolArc::from_ref) {
            old.h[i].remove(g, &tdb);
            tdb_insert_h(g, &new, &tdb, tdb.n.get(net));
        }
        while let Some(tdb) = old.d[i].first(&*g).and_then(PoolArc::from_ref) {
            old.d[i].remove(g, &tdb);
            tdb_insert_d(g, &new, &tdb, tdb.n.get(net));
        }
        while let Some(tdb) = old.s[i].first(&*g).and_then(PoolArc::from_ref) {
            old.s[i].remove(g, &tdb);
            tdb_insert_s(g, &new, &tdb, tdb.n.get(net));
        }
    }
    g.put_back(new);
    Ok(())
}

/// Puts `tdb`, of net members `n`, at the head of its bucket of `tdbh`.
fn tdb_insert_h(g: &mut SadbGuard<'_>, c: &TdbChains, tdb: &PoolArc<Tdb>, n: &TdbN) {
    let hashval = g.hash(n.tdb_spi, &n.tdb_dst, n.tdb_sproto);
    c.h[hashval].insert_head(g, tdb.as_pin());
    tdb.slots.get_mut(g).h = Some(hashval);
}

/// As [`tdb_insert_h`], of `tdbdst`.
fn tdb_insert_d(g: &mut SadbGuard<'_>, c: &TdbChains, tdb: &PoolArc<Tdb>, n: &TdbN) {
    let hashval = g.hash(0, &n.tdb_dst, n.tdb_sproto);
    c.d[hashval].insert_head(g, tdb.as_pin());
    tdb.slots.get_mut(g).d = Some(hashval);
}

/// As [`tdb_insert_h`], of `tdbsrc`.
fn tdb_insert_s(g: &mut SadbGuard<'_>, c: &TdbChains, tdb: &PoolArc<Tdb>, n: &TdbN) {
    let hashval = g.hash(0, &n.tdb_src, n.tdb_sproto);
    c.s[hashval].insert_head(g, tdb.as_pin());
    tdb.slots.get_mut(g).s = Some(hashval);
}

/// `puttdb`: adds `tdb`, which is on no table, to the hash tables, which take a reference of
/// their own until [`tdb_delete`].
pub fn puttdb(net: &mut NetWriter<'_>, tdb: &PoolArc<Tdb>) {
    PoolArc::park(tdb);
    puttdb_locked(&mut TDB_SADB.lock(), net, tdb);
}

/// `puttdb_locked`: [`puttdb`] under the caller's hold, the tables' reference taken already.
fn puttdb_locked<W: Witness + ?Sized>(g: &mut SadbGuard<'_>, net: &W, tdb: &PoolArc<Tdb>) {
    let n = tdb.n.get(net);

    // Rehash if this SA would cause a bucket to have more than two items and if the number of
    // SAs exceeds 10% of the bucket count. This number is arbitrarily chosen and is just a
    // measure to not keep rehashing when adding and removing SAs which happen to always end up
    // in the same bucket, which is not uncommon when doing manual keying.
    let hashval = g.hash(n.tdb_spi, &n.tdb_dst, n.tdb_sproto);
    let two = g
        .chains
        .as_ref()
        .is_some_and(|c| c.h[hashval].iter(&*g).nth(1).is_some());
    if two && TDB_COUNT.load(Ordering::Relaxed) as usize * 10 > g.hashmask + 1 {
        // Without memory the SA goes to the tables as they are.
        let _ = tdb_rehash(g, net);
    }

    let chains = g.take();
    tdb_insert_h(g, &chains, tdb, n);

    TDB_COUNT.fetch_add(1, Ordering::Relaxed);
    if tdb.tdb_flags() & (TDBF_INVALID | TDBF_TUNNELING) == TDBF_TUNNELING {
        ipsecstat_inc(IpsecCounters::IpsecTunnels);
    }

    IPSEC_LAST_ADDED.store(getuptime(), Ordering::Relaxed);

    // NSEC > 0: sec_tdb_insert(tdbp) for an SA of an interface, whose policy is the interface.
    if !tdb.has_flags(TDBF_IFACE) {
        tdb_insert_d(g, &chains, tdb, n);
        tdb_insert_s(g, &chains, tdb, n);
    }
    g.put_back(chains);
}

/// `tdb_unlink_locked`: takes `tdb` off every table it is on; whether it was on them. The
/// tables' reference stays the caller's to give back.
fn tdb_unlink_locked(g: &mut SadbGuard<'_>, tdb: &Tdb) -> bool {
    let TdbSlots { h, d, s } = core::mem::take(tdb.slots.get_mut(g));
    let Some(h) = h else {
        return false;
    };

    let chains = g.take();
    chains.h[h].remove(g, tdb);

    TDB_COUNT.fetch_sub(1, Ordering::Relaxed);
    if tdb.tdb_flags() & (TDBF_INVALID | TDBF_TUNNELING) == TDBF_TUNNELING {
        ipsecstat_dec(IpsecCounters::IpsecTunnels);
        ipsecstat_inc(IpsecCounters::IpsecPrevtunnels);
    }

    // NSEC > 0: sec_tdb_remove(tdbp) for an SA of an interface.
    if let Some(d) = d {
        chains.d[d].remove(g, tdb);
    }
    if let Some(s) = s {
        chains.s[s].remove(g, tdb);
    }
    g.put_back(chains);
    true
}

/// `SADB_UPDATE`'s change of the addresses of a mature SA (`pfkeyv2.c:1402-1410`): `src` and
/// `dst`, when given, become the SA's, and its place on the tables follows under one hold of
/// their mutex, so no lookup finds it by an address it does not have.
pub fn tdb_readdress(
    net: &mut NetWriter<'_>,
    tdb: &PoolArc<Tdb>,
    src: Option<&SockaddrUnion>,
    dst: Option<&SockaddrUnion>,
) {
    let mut g = TDB_SADB.lock();
    let linked = tdb_unlink_locked(&mut g, tdb);
    let n = tdb.n.get_mut(net);
    if let Some(src) = src {
        n.tdb_src = *src;
    }
    if let Some(dst) = dst {
        n.tdb_dst = *dst;
        if let Some(sync) = &mut tdb.lock().tdb_sync {
            sync.dst = *dst;
        }
    }
    if linked {
        puttdb_locked(&mut g, net, tdb);
    }
}

/// `import_tag`'s store of the SA's packet filter tag, whose reference the SA takes over; the
/// tag it had gives its own back (the C, `pfkeyv2.c:1394`, forgets that one).
pub fn tdb_set_tag(net: &mut NetWriter<'_>, tdb: &Tdb, tag: u16) {
    let old = core::mem::replace(&mut tdb.n.get_mut(net).tdb_tag, tag);
    if old != 0 {
        pf_tag_unref(old);
    }
}

/// The upcalls.
pub fn key_events() -> &'static dyn KeyEvents {
    match KEY_EVENTS.get() {
        Some(k) => *k,
        None => kpanic(format_args!("ipsec: no PF_KEY")),
    }
}

/// Arms the timeout `to` of the TDB `m` is locked for, to run `func` in `secs` seconds: the
/// timeout owns a handle to the TDB from here until it is cleared (by its own handler's end
/// or by [`tdb_deltimeouts`]). Every change of a timeout is made under the TDB's mutex, so an
/// arming and a handler that ends cannot take each other's handle.
///
/// The C passes the `u_int64_t` lifetime where `timeout_add_sec` takes an `int`; one that
/// comes out negative there fails its `KASSERT`, and here waits as long as a timeout can: the
/// seconds are cut to `INT_MAX` ticks (`timeout_add_ticks`), about 248 days at 100 Hz.
fn tdb_arm(m: &mut TdbGuard<'_>, to: fn(&Tdb) -> &Timeout, func: SharedFn, secs: u64) {
    let Some(tdb) = PoolArc::from_ref(m.tdb) else {
        kpanic(format_args!("tdb_arm: a tdb of no pool"));
    };
    let timeout = project(tdb.as_pin(), to);
    timeout.set_shared(func, PoolArc::erase(tdb.clone()), KCLOCK_NONE, TIMEOUT_PROC);
    let secs = secs as i32;
    timeout.add_sec(if secs < 0 { i32::MAX } else { secs });
}

/// The body of a lifetime's handler: `f` with the TDB `arg` names, under the exclusive net
/// lock, then the timeout's own handle given back. The last handle may go with it, or with the
/// caller's `arg`.
///
/// A timeout that was armed again while its handler waited for the net lock (a `SADB_UPDATE`
/// gave the lifetime anew) has not run out: nothing is done, and the handle is the new
/// arming's. The C deletes the SA all the same (docs/OPENBSD_BUGS.md row 971). Whoever arms a
/// timeout of an SA on the tables has the net lock, so the answer holds for the whole of `f`.
fn tdb_expired(arg: &AnyArc, to: fn(&Tdb) -> &Timeout, f: impl FnOnce(&NetReader<'_>, &Tdb)) {
    let Some(tdb) = arg.downcast_ref::<Tdb>() else {
        kpanic(format_args!("tdb timeout: not a tdb"));
    };
    let w = NETLOCK.write();
    let Some(net) = NetHeld::of(&w) else {
        kpanic(format_args!("tdb timeout: no net lock"));
    };
    if to(tdb).pending() {
        return;
    }
    f(&net.reader(), tdb);

    // decrement refcount of the timeout argument
    let _m = tdb.lock();
    if !to(tdb).pending() {
        to(tdb).clear();
    }
}

/// The hard lifetime of `tdb` ran out: key management is told, unless `silent`, and the SA is
/// deleted.
fn tdb_hard_expire(net: &NetReader<'_>, tdb: &Tdb, silent: bool) {
    if !silent {
        ipsecstat_inc(IpsecCounters::IpsecExctdb);
        key_events().expire(net, tdb, SADB_EXT_LIFETIME_HARD);
    }
    tdb_delete(net, tdb);
}

/// `tdb_timeout`: the SA's hard lifetime.
fn tdb_timeout(arg: &AnyArc) {
    tdb_expired(
        arg,
        |t| &t.tdb_timer_tmo,
        |net, tdb| {
            let flags = tdb.lock().tdb.tdb_flags();
            if flags & TDBF_TIMER != 0 {
                // If it's an "invalid" TDB do a silent expiration.
                tdb_hard_expire(net, tdb, flags & TDBF_INVALID != 0);
            }
        },
    );
}

/// `tdb_firstuse`: the SA's hard lifetime from its first use (its flag is
/// `TDBF_FIRSTUSE`: `## Deviations`).
fn tdb_firstuse(arg: &AnyArc) {
    tdb_expired(
        arg,
        |t| &t.tdb_first_tmo,
        |net, tdb| {
            let flags = tdb.lock().tdb.tdb_flags();
            if flags & TDBF_FIRSTUSE != 0 {
                // If the TDB hasn't been used, don't renew it.
                tdb_hard_expire(net, tdb, tdb.tdb_first_use.load(Ordering::Relaxed) == 0);
            }
        },
    );
}

/// `tdb_addtimeouts`: starts the lifetimes of a new SA: those counted from its establishment for
/// their whole length, and, when its message says that it was used already, those counted from
/// its first use, as long after that use as each says (docs/OPENBSD_BUGS.md row 964: the C
/// never starts them). An SA not used yet starts these with its first packet
/// ([`tdb_arm_firstuse`]).
pub fn tdb_addtimeouts<W: Witness + ?Sized>(net: &W, tdb: &Tdb) {
    tdb_addtimeouts_established(net, tdb, TDBF_TIMER | TDBF_SOFT_TIMER, 0);
    tdb_firstuse_was(net, tdb, TDBF_FIRSTUSE | TDBF_SOFT_FIRSTUSE);
}

/// The lifetimes that a `SADB_UPDATE` gave the mature `tdb`: each runs out as long after the
/// SA's establishment, or after its first use when it was used already, as it says, at once
/// when that is past. The C arms the two counted from the establishment for their whole length
/// at every update, whatever it brings, so that an SA updated often enough never runs out
/// (docs/OPENBSD_BUGS.md row 878).
///
/// `given` names those the message brought (`TDBF_TIMER`, `TDBF_SOFT_TIMER`, `TDBF_FIRSTUSE`,
/// `TDBF_SOFT_FIRSTUSE`): another one runs on as it was armed, whatever was done to the clock
/// since. An SA whose establishment is 0 was never told when it was, and has them whole.
///
/// The exclusive net lock keeps the packets, and so a first use, away meanwhile.
pub fn tdb_update_timeouts(net: &NetWriter<'_>, tdb: &Tdb, given: u32) {
    let old = match tdb.n.get(net).tdb_established {
        0 => 0,
        then => seconds_since(then),
    };
    tdb_addtimeouts_established(net, tdb, given, old);
    tdb_firstuse_was(net, tdb, given);
}

/// How long ago `then` was, in seconds; a time in the future (a message's, or a clock set back)
/// counts as now.
fn seconds_since(then: i64) -> u64 {
    gettime().saturating_sub(then).max(0).cast_unsigned()
}

/// Starts the lifetimes counted from the SA's establishment, `old` seconds ago: those of
/// `which` (`TDBF_TIMER`, `TDBF_SOFT_TIMER`) that its flags say it has.
fn tdb_addtimeouts_established<W: Witness + ?Sized>(net: &W, tdb: &Tdb, which: u32, old: u64) {
    let n = tdb.n.get(net);
    let mut m = tdb.lock();
    if m.has_flags(which & TDBF_TIMER) {
        tdb_arm(
            &mut m,
            |t| &t.tdb_timer_tmo,
            tdb_timeout,
            n.tdb_exp_timeout.saturating_sub(old),
        );
    }
    if m.has_flags(which & TDBF_SOFT_TIMER) {
        tdb_arm(
            &mut m,
            |t| &t.tdb_stimer_tmo,
            tdb_soft_timeout,
            n.tdb_soft_timeout.saturating_sub(old),
        );
    }
}

/// The first use of the SA by a packet, received (`ipsec_input.c:343-355`), sent
/// (`ipsec_output.c:146-158`) or bridged (`net/if_bridge.c:1569-1582`): the time is recorded
/// and the lifetimes counted from it start.
/// Every later call is one load.
pub fn tdb_arm_firstuse<W: Witness + ?Sized>(net: &W, tdb: &Tdb) {
    let first = &tdb.tdb_first_use;
    if first.load(Ordering::Relaxed) != 0
        || first
            .compare_exchange(0, gettime(), Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
    {
        return;
    }
    tdb_addtimeouts_firstuse(net, tdb, TDBF_FIRSTUSE | TDBF_SOFT_FIRSTUSE, 0);
}

/// Starts the lifetimes `which` counted from the first use of an SA that a message says was
/// used, or that was used before the message came: each runs out that long after that use.
fn tdb_firstuse_was<W: Witness + ?Sized>(net: &W, tdb: &Tdb, which: u32) {
    let first = tdb.tdb_first_use.load(Ordering::Relaxed);
    if first != 0 {
        tdb_addtimeouts_firstuse(net, tdb, which, seconds_since(first));
    }
}

/// Starts the lifetimes counted from the SA's first use, `used` seconds ago: those of `which`
/// (`TDBF_FIRSTUSE`, `TDBF_SOFT_FIRSTUSE`) that its flags say it has.
fn tdb_addtimeouts_firstuse<W: Witness + ?Sized>(net: &W, tdb: &Tdb, which: u32, used: u64) {
    if !tdb.has_flags(which) {
        return;
    }
    let n = tdb.n.get(net);
    // The flags are read again under the mutex: an SA deleted meanwhile has none of them.
    let mut m = tdb.lock();
    if m.has_flags(which & TDBF_FIRSTUSE) {
        tdb_arm(
            &mut m,
            |t| &t.tdb_first_tmo,
            tdb_firstuse,
            n.tdb_exp_first_use.saturating_sub(used),
        );
    }
    if m.has_flags(which & TDBF_SOFT_FIRSTUSE) {
        tdb_arm(
            &mut m,
            |t| &t.tdb_sfirst_tmo,
            tdb_soft_firstuse,
            n.tdb_soft_first_use.saturating_sub(used),
        );
    }
}

/// Takes `flag` off the SA; whether it was there. A soft expiry is told once.
fn tdb_take_flag(tdb: &Tdb, flag: u32) -> bool {
    let mut m = tdb.lock();
    let had = m.has_flags(flag);
    if had {
        m.clr_flags(flag);
    }
    had
}

/// Counts `bytes` more of payload in the SA's byte lifetime, which every transform does for
/// every packet (`ip_esp.c:424-447`, `:774-798`, and the same code in `ip_ah.c` and
/// `ip_ipcomp.c`): at the hard limit key management is told, the SA is deleted and the packet
/// that reached it is refused (`EINVAL`: the caller drops it); at the soft one key management
/// is told, once.
///
/// The transform's own counters (`*_ibytes`, `*_obytes`) are its to count, and the SA's
/// (`tdb_ibytes`, `tdb_obytes`) `ipsec_common_input`'s and `ipsp_process_done`'s. On input it
/// calls this once the packet's authenticator was verified, if the SA has one: a forged
/// packet spends nothing of the lifetime (`docs/OPENBSD_BUGS.md` row 750).
///
/// `tdb_mtx` is taken only by the packet that finds the soft limit reached; the C takes it for
/// every packet.
pub fn tdb_account_bytes(net: &NetReader<'_>, tdb: &Tdb, bytes: u64) -> Result<(), Errno> {
    let cur = tdb
        .tdb_cur_bytes
        .fetch_add(bytes, Ordering::Relaxed)
        .wrapping_add(bytes);
    let flags = tdb.tdb_flags();
    if flags & (TDBF_BYTES | TDBF_SOFT_BYTES) == 0 {
        return Ok(());
    }

    let n = tdb.n.get(net);
    // Hard expiration
    if flags & TDBF_BYTES != 0 && cur >= n.tdb_exp_bytes {
        tdb_hard_expire(net, tdb, false);
        return Err(Errno::EINVAL);
    }
    // Notify on soft expiration. The upcall may sleep, so it goes after the mutex.
    if flags & TDBF_SOFT_BYTES != 0
        && cur >= n.tdb_soft_bytes
        && tdb_take_flag(tdb, TDBF_SOFT_BYTES)
    {
        key_events().expire(net, tdb, SADB_EXT_LIFETIME_SOFT);
    }
    Ok(())
}

/// `tdb_soft_timeout`: the SA's soft lifetime.
fn tdb_soft_timeout(arg: &AnyArc) {
    tdb_expired(
        arg,
        |t| &t.tdb_stimer_tmo,
        |net, tdb| {
            if tdb_take_flag(tdb, TDBF_SOFT_TIMER) {
                // Soft expirations.
                key_events().expire(net, tdb, SADB_EXT_LIFETIME_SOFT);
            }
        },
    );
}

/// `tdb_soft_firstuse`: the SA's soft lifetime from its first use.
fn tdb_soft_firstuse(arg: &AnyArc) {
    tdb_expired(
        arg,
        |t| &t.tdb_sfirst_tmo,
        |net, tdb| {
            // If the TDB hasn't been used, don't renew it.
            if tdb_take_flag(tdb, TDBF_SOFT_FIRSTUSE)
                && tdb.tdb_first_use.load(Ordering::Relaxed) != 0
            {
                key_events().expire(net, tdb, SADB_EXT_LIFETIME_SOFT);
            }
        },
    );
}

/// `tdb_cleanspd`: the policies that cache the SA forget it, each giving its handle back.
fn tdb_cleanspd(tdb: &Tdb) {
    let mut p = IPO_TDB_MTX.lock();
    while let Some(ipo) = tdb.tdb_policy_head.first(&p).and_then(PoolArc::from_ref) {
        tdb.tdb_policy_head.remove(&mut p, &ipo);
        drop(ipo.ipo_tdb.take(&mut p));
        *ipo.ipo_last_searched.get_mut(&mut p) = 0; // Force a re-search.
    }
}

/// Neither `tdb_sadb_mtx` nor `ipo_tdb_mtx` is this CPU's: an SA may be freed here. Its
/// transform's end takes the kernel lock, whose holder may be waiting for either.
fn tdb_assert_may_free() {
    kassert!(past_caring() || !(TDB_SADB.owned() || IPO_TDB_MTX.owned()));
}

/// `tdb->tdb_onext`: the SA to apply after `tdb` on output, with a reference. An SA out of any
/// bundle costs one load.
pub fn tdb_onext(tdb: &Tdb) -> Option<PoolArc<Tdb>> {
    if !tdb.bundled.load(Ordering::Relaxed) {
        return None;
    }
    tdb_assert_may_free();
    tdb.lock().tdb_onext.clone()
}

/// `tdb->tdb_inext`: as [`tdb_onext`], the SA of the bundle before `tdb`. Not under
/// `tdb_sadb_mtx`, where the handle may turn out to be the last: [`TdbWalk::tdb_inext`].
pub fn tdb_inext(tdb: &Tdb) -> Option<PoolArc<Tdb>> {
    if !tdb.bundled.load(Ordering::Relaxed) {
        return None;
    }
    tdb_assert_may_free();
    tdb.lock().tdb_inext.clone()
}

/// The link `tdb_onext`.
fn onext(m: &mut TdbM) -> &mut Option<PoolArc<Tdb>> {
    &mut m.tdb_onext
}

/// The link `tdb_inext`.
fn inext(m: &mut TdbM) -> &mut Option<PoolArc<Tdb>> {
    &mut m.tdb_inext
}

/// The link `link` of `tdb` becomes `to`; what it was, for the caller to drop after the mutex.
fn link_set(tdb: &Tdb, link: Link, to: Option<PoolArc<Tdb>>) -> Option<PoolArc<Tdb>> {
    let mut m = tdb.lock();
    let old = core::mem::replace(link(&mut m), to);
    m.links_changed();
    old
}

/// Takes the link `link` off `tdb`, and the link `back` off the TDB it named when that one
/// names `tdb`. The two mutexes are taken one after the other, never together.
fn link_cut(tdb: &Tdb, link: Link, back: Link) {
    let Some(other) = link_set(tdb, link, None) else {
        return;
    };
    let to_us = {
        let mut m = other.lock();
        let b = back(&mut m);
        let to_us = b.take_if(|t| core::ptr::eq(&raw const **t, tdb));
        m.links_changed();
        to_us
    };
    drop(to_us);
}

/// `tdb_unbundle`: takes the SA out of its bundle, both ways, and gives the links' references
/// back.
pub fn tdb_unbundle(tdb: &Tdb) {
    link_cut(tdb, onext, inext);
    link_cut(tdb, inext, onext);
}

/// `SADB_X_GRPSPIS`'s bundle (`pfkeyv2.c:1770-1794`): `first`'s output goes on to `second`, and
/// back on input. Links either had on that side are undone. `ESRCH` when `first` comes after
/// `second` already (or is it).
///
/// The caller looks both SAs up on the tables under the same exclusive hold of the net lock as
/// this call (`pfkeyv2.c:1742-1793`). `TDBF_DELETED` is not tested here, as in the C: two SAs
/// deleted before the call would get links that no [`tdb_delete`] takes off again, and hold
/// each other for ever.
pub fn tdb_bundle(
    net: &mut NetWriter<'_>,
    first: &PoolArc<Tdb>,
    second: &PoolArc<Tdb>,
) -> Result<(), Errno> {
    // The exclusive net lock keeps the bundles still.
    let _ = first.n.get(net);

    // Detect cycles.
    let mut cur = Some(second.clone());
    while let Some(tdb) = cur {
        if PoolArc::ptr_eq(&tdb, first) {
            return Err(Errno::ESRCH);
        }
        cur = tdb_onext(&tdb);
    }

    // Maintenance.
    link_cut(first, onext, inext);
    link_cut(second, inext, onext);

    // Link them.
    drop(link_set(first, onext, Some(second.clone())));
    drop(link_set(second, inext, Some(first.clone())));
    Ok(())
}

/// `tdb_deltimeouts`: no lifetime of the SA runs out any more, and its timeouts give their
/// handles back.
fn tdb_deltimeouts(tdb: &Tdb) {
    let mut m = tdb.lock();
    m.clr_flags(TDBF_FIRSTUSE | TDBF_SOFT_FIRSTUSE | TDBF_TIMER | TDBF_SOFT_TIMER);
    for to in [
        &tdb.tdb_timer_tmo,
        &tdb.tdb_first_tmo,
        &tdb.tdb_stimer_tmo,
        &tdb.tdb_sfirst_tmo,
    ] {
        // A handler that runs already holds a handle of its own.
        to.del();
        to.clear();
    }
}

/// `tdb_delete`: takes the SA out of everything that names it; it is freed with its last
/// reference. The second of two calls does nothing.
pub fn tdb_delete<W: Witness + ?Sized>(net: &W, tdb: &Tdb) {
    let _ = tdb.n.get(net); // NET_ASSERT_LOCKED()

    {
        let mut m = tdb.lock();
        if m.has_flags(TDBF_DELETED) {
            return;
        }
        m.set_flags(TDBF_DELETED);
    }
    let linked = tdb_unlink_locked(&mut TDB_SADB.lock(), tdb);

    // cleanup SPD references
    tdb_cleanspd(tdb);
    // release tdb_onext/tdb_inext references
    tdb_unbundle(tdb);
    // delete timeouts and release references
    tdb_deltimeouts(tdb);
    // NPFSYNC > 0
    #[cfg(any(test, feature = "pfsync"))]
    crate::net::if_pfsync::pfsync_delete_tdb(tdb);
    // release the reference of the tables
    if linked {
        drop(PoolArc::drop_parked(tdb));
    }
}

/// `tdb_init`: sets `tdb` up for the transform `alg` (`XF_*`) with the algorithms and keys of
/// `ii`. `EINVAL` for a transform there is none of.
pub fn tdb_init(
    net: &mut NetWriter<'_>,
    tdb: &Tdb,
    alg: u16,
    ii: &IpsecInit<'_>,
) -> Result<(), Errno> {
    match XFORMSW.iter().find(|x| x.xf_type() == alg) {
        Some(xsp) => xsp.init(net, tdb, ii),
        None => Err(Errno::EINVAL),
    }
}

/// The database as after [`ipsp_init`], for the tests (testing.md): what an earlier test left
/// on the tables, the timeouts and the identity trees is unlinked and forgotten, never freed.
#[cfg(test)]
pub(crate) fn tdb_test_reset() {
    let mut g = TDB_SADB.lock();
    while let Some(tdb) = g
        .chains
        .iter()
        .flat_map(|c| c.h.iter())
        .find_map(|b| b.first(&g))
        .and_then(PoolArc::from_ref)
    {
        tdb_unlink_locked(&mut g, &tdb);
        drop(g);
        tdb_deltimeouts(&tdb);
        core::mem::forget(tdb);
        g = TDB_SADB.lock();
    }
    core::mem::forget(g.chains.take());
    drop(g);
    tdb_tables_init();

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

/// The IPsec tests' fixture: the pool, the empty tables, key management that remembers what it
/// was told, and SAs to build on.
#[cfg(test)]
pub(crate) mod testipsec {
    use std::boxed::Box;
    use std::cell::RefCell;
    use std::sync::MutexGuard;
    use std::vec::Vec;

    use hal::cpu::intr::IPL_SOFTNET;
    use hal::sync::netlock::{self, NetReader, NetWriter};
    use sysdefs::base::endian::htonl;
    use sysdefs::base::errno::Errno;
    use sysdefs::net::socket::AF_INET;
    use sysdefs::netinet::in_::{InAddr, SockaddrIn};
    use sysdefs::netinet::ip_ipsp::{SockaddrEncap, SockaddrUnion};

    use super::{IpsecPolicy, KEY_EVENTS, KeyEvents, PoolArc, TDB_POOL, Tdb, puttdb, tdb_alloc};
    use crate::netinet::ip_spd::{IPSEC_ACQUIRE_POOL, IPSEC_POLICY_POOL, spd_test_reset};
    use crate::netinet::ipsec_input::{AH_ENABLE, ESP_ENABLE, IPCOMP_ENABLE};
    use crate::netinet::ipsec_output::{UDPENCAP_ENABLE, UDPENCAP_PORT};
    use crate::time::clock::Timespec;
    use crate::time::timeout::Timeout;

    /// An SA asked of key management, as `pfkeyv2_acquire` got it.
    #[derive(Debug, PartialEq, Eq)]
    pub(crate) struct Acquired {
        pub(crate) gw: SockaddrUnion,
        pub(crate) laddr: Option<SockaddrUnion>,
        pub(crate) ddst: SockaddrEncap,
        pub(crate) seq: u32,
    }

    /// What key management does with the next request.
    type OnAcquire = Box<dyn FnOnce(&NetReader<'_>) -> Result<(), Errno>>;

    /// One IPsec test at a time, and none beside a test that sends or receives a packet: the
    /// tables are the process's, and every packet asks them, so the lock is the memory's
    /// (`testutil::MEMORY`), which each network fixture holds. What the test put on the tables
    /// goes with its turn.
    pub(crate) struct Turn {
        /// The memory's lock, of a test without another fixture that holds it.
        _memory: Option<MutexGuard<'static, ()>>,
    }

    impl Drop for Turn {
        fn drop(&mut self) {
            // A test that failed under the detached net lock lets it go: no guard holds it.
            if std::thread::panicking() && netlock::held_detached() {
                netlock::unlock();
            }
            reset();
        }
    }

    /// The tables empty, and the administrator's switches as the kernel boots with them.
    fn reset() {
        spd_test_reset();
        super::tdb_test_reset();
        for (switch, on) in [
            (&ESP_ENABLE, 1),
            (&AH_ENABLE, 1),
            (&IPCOMP_ENABLE, 0),
            (&UDPENCAP_ENABLE, 1),
            (&UDPENCAP_PORT, 4500),
        ] {
            switch.store(on, core::sync::atomic::Ordering::Relaxed);
        }
    }

    std::thread_local! {
        /// What this thread's code told key management: the SA's SPI (host order) and the
        /// lifetime's extension.
        static EXPIRED: RefCell<Vec<(u32, u16)>> = const { RefCell::new(Vec::new()) };
        /// The SAs this thread's code asked for.
        static ACQUIRED: RefCell<Vec<Acquired>> = const { RefCell::new(Vec::new()) };
        static ON_ACQUIRE: RefCell<Option<OnAcquire>> = const { RefCell::new(None) };
    }

    /// The sequence number of the last request.
    static SEQ: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

    /// The upcalls' double.
    struct Recorder;

    impl KeyEvents for Recorder {
        fn expire(&self, net: &NetReader<'_>, tdb: &Tdb, exttype: u16) {
            let spi = u32::from_be(tdb.n.get(net).tdb_spi);
            EXPIRED.with(|e| e.borrow_mut().push((spi, exttype)));
        }

        fn acquire(
            &self,
            net: &NetReader<'_>,
            _ipo: &IpsecPolicy,
            gw: &SockaddrUnion,
            laddr: Option<&SockaddrUnion>,
            seq: &mut u32,
            ddst: &SockaddrEncap,
        ) -> Result<(), Errno> {
            *seq = SEQ.fetch_add(1, core::sync::atomic::Ordering::Relaxed) + 1;
            let asked = Acquired {
                gw: *gw,
                laddr: laddr.copied(),
                ddst: *ddst,
                seq: *seq,
            };
            ACQUIRED.with(|a| a.borrow_mut().push(asked));
            match ON_ACQUIRE.with(|f| f.borrow_mut().take()) {
                Some(f) => f(net),
                None => Ok(()),
            }
        }
    }

    /// The time set, if no test has. An SA's first use is a time, and 0, the time of a host no
    /// test set the clock of, is "never used": a booted kernel never sees it. It takes the
    /// clock's lock, so a test that takes that one, or the wheel's, calls this before them.
    pub(crate) fn clock() {
        crate::testutil::install();
        if crate::time::tc::gettime() == 0 {
            let _tc = crate::time::tc::tests::LOCK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            crate::time::tc::tc_setrealtimeclock(&Timespec::new(1_700_000_000, 0));
        }
    }

    /// The timeouts of `tdb`'s lifetimes: the hard and the soft one counted from its
    /// establishment, then the two from its first use.
    pub(crate) fn timeouts(tdb: &Tdb) -> [&Timeout; 4] {
        [
            &tdb.tdb_timer_tmo,
            &tdb.tdb_stimer_tmo,
            &tdb.tdb_first_tmo,
            &tdb.tdb_sfirst_tmo,
        ]
    }

    /// The upcalls are the double's in every test of the process: called too before
    /// `pfkey_init`, which registers the real ones (the first call wins).
    pub(crate) fn record_key_events() {
        let _ = KEY_EVENTS.set(&Recorder);
    }

    /// The host doubles, the pool and empty tables, under the memory's lock.
    pub(crate) fn setup() -> Turn {
        clock();
        let memory = crate::testutil::MEMORY
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut turn = setup_held(&memory);
        turn._memory = Some(memory);
        turn
    }

    /// [`setup`] for a test whose fixture holds the memory's lock (`_memory`), which it keeps
    /// longer than its IPsec. One that sets the time too calls [`clock`] before that fixture.
    pub(crate) fn setup_held(_memory: &MutexGuard<'static, ()>) -> Turn {
        // Made once for the process: a later call's EBUSY leaves the pool as it is.
        let _ = TDB_POOL.init_recorded(IPL_SOFTNET, 0, "tdb");
        let _ = IPSEC_POLICY_POOL.init_recorded(IPL_SOFTNET, 0, "ipsec policy");
        let _ = IPSEC_ACQUIRE_POOL.init_recorded(IPL_SOFTNET, 0, "ipsec acquire");
        record_key_events();
        reset();
        expired();
        acquired();
        Turn { _memory: None }
    }

    /// An SA no pool placed, of which there is no handle to have.
    pub(crate) fn sa_of_no_pool() -> Box<Tdb> {
        Box::new(Tdb::new(0, 0))
    }

    /// The SAs key management was asked for on this thread since the last call.
    pub(crate) fn acquired() -> Vec<Acquired> {
        ACQUIRED.with(|a| core::mem::take(&mut *a.borrow_mut()))
    }

    /// Key management runs `f` on this thread's next request, and answers what it does.
    pub(crate) fn on_acquire(f: impl FnOnce(&NetReader<'_>) -> Result<(), Errno> + 'static) {
        ON_ACQUIRE.with(|o| *o.borrow_mut() = Some(Box::new(f)));
    }

    /// What key management was told on this thread since the last call.
    pub(crate) fn expired() -> Vec<(u32, u16)> {
        EXPIRED.with(|e| core::mem::take(&mut *e.borrow_mut()))
    }

    /// The keys dropped on this thread since the last call: the length, and whether every byte
    /// was 0 by then.
    pub(crate) fn keys_dropped() -> Vec<(usize, bool)> {
        super::tests::keys_dropped()
    }

    /// The IPv4 address `a` as a `sockaddr_in`.
    pub(crate) fn su(a: u32) -> SockaddrUnion {
        SockaddrUnion::from_sin(&SockaddrIn {
            sin_len: 16,
            sin_family: AF_INET,
            sin_port: 0,
            sin_addr: InAddr { s_addr: htonl(a) },
            sin_zero: [0; 8],
        })
    }

    /// An SA `spi` (host order) from `src` to `dst` on no table.
    pub(crate) fn sa(
        net: &mut NetWriter<'_>,
        spi: u32,
        src: SockaddrUnion,
        dst: SockaddrUnion,
        sproto: i32,
    ) -> PoolArc<Tdb> {
        let tdb = tdb_alloc(0);
        let n = tdb.n.get_mut(net);
        n.tdb_spi = htonl(spi);
        n.tdb_src = src;
        n.tdb_dst = dst;
        n.tdb_sproto = sproto as u8;
        tdb
    }

    /// As [`sa`], on the tables.
    pub(crate) fn put(
        net: &mut NetWriter<'_>,
        spi: u32,
        src: u32,
        dst: u32,
        sproto: i32,
    ) -> PoolArc<Tdb> {
        let tdb = sa(net, spi, su(src), su(dst), sproto);
        puttdb(net, &tdb);
        tdb
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::string::String;
    use std::vec;
    use std::vec::Vec;

    use sysdefs::netinet::in_::{IPPROTO_AH, IPPROTO_ESP, IPPROTO_TCP};
    use sysdefs::netinet::ip_ipsp::{
        IPSP_IDENTITY_FQDN, SENT_IP4, TDBF_UDPENCAP, XF_ESP, XF_TCPSIGNATURE,
    };

    use super::testipsec::{clock, expired, put, sa, setup, su};
    use super::*;
    use crate::testutil::{self, fail_pages, malloc_out};

    const A: u32 = 0x0a00_0001;
    const B: u32 = 0x0a00_0002;
    const C: u32 = 0x0a00_0003;
    const ESP: u8 = IPPROTO_ESP as u8;

    std::thread_local! {
        /// The keys this thread dropped: the length, and whether every byte was 0 by then.
        static KEYS: RefCell<Vec<(usize, bool)>> = const { RefCell::new(Vec::new()) };
    }

    /// [`SaKey`]'s drop, before the bytes are given back.
    pub(super) fn key_dropped(key: &[u8]) {
        let zero = key.iter().all(|b| *b == 0);
        KEYS.with(|k| k.borrow_mut().push((key.len(), zero)));
    }

    pub(super) fn keys_dropped() -> Vec<(usize, bool)> {
        KEYS.with(|k| core::mem::take(&mut *k.borrow_mut()))
    }

    /// `f` with the exclusive net lock's writer.
    fn net<R>(f: impl FnOnce(&mut NetWriter<'_>) -> R) -> R {
        let w = NETLOCK.write();
        let held = NetHeld::of(&w).unwrap();
        let r = f(&mut held.writer());
        drop(held);
        r
    }

    /// The timeout's argument, for a handler called by hand.
    fn arg(tdb: &PoolArc<Tdb>) -> AnyArc {
        PoolArc::erase(tdb.clone())
    }

    fn spi(net: &NetWriter<'_>, t: &Option<PoolArc<Tdb>>) -> Option<u32> {
        t.as_ref().map(|t| ntohl(t.n.get(net).tdb_spi))
    }

    /// The SPIs in the order `tdb_walk` shows them.
    fn dump(net: &mut NetWriter<'_>) -> Vec<u32> {
        let mut v = Vec::new();
        tdb_walk(net, 0, |net, t| {
            v.push(ntohl(t.n.get(net).tdb_spi));
            Ok(())
        })
        .unwrap();
        v
    }

    /// A small seeded generator (xorshift).
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    #[test]
    fn tdbs_are_found_by_spi_destination_and_protocol() {
        let _t = setup();
        net(|net| {
            let esp = put(net, 0x1000, A, B, IPPROTO_ESP);
            let ah = put(net, 0x1000, A, B, IPPROTO_AH);
            let other = put(net, 0x2000, A, C, IPPROTO_ESP);

            let found = gettdb(net, 0, htonl(0x1000), &su(B), ESP).unwrap();
            assert!(PoolArc::ptr_eq(&found, &esp));
            assert_eq!(PoolArc::count(&found), 3, "ours, the tables', the lookup's");
            drop(found);
            let found = gettdb(net, 0, htonl(0x1000), &su(B), IPPROTO_AH as u8).unwrap();
            assert!(PoolArc::ptr_eq(&found, &ah));
            drop(found);
            for (rdomain, spi, dst, why) in [
                (0, 0x1001, B, "another SPI"),
                (0, 0x1000, C, "another destination"),
                (1, 0x1000, B, "another rdomain"),
            ] {
                assert!(
                    gettdb(net, rdomain, htonl(spi), &su(dst), ESP).is_none(),
                    "{why}"
                );
            }
            // An IPv6 key of the same bytes' prefix names no IPv4 SA.
            assert!(gettdb(net, 0, htonl(0x1000), &SockaddrUnion::new(), ESP).is_none());

            // The domain the SA's packets go on in, for the reverse lookups.
            esp.n.get_mut(net).tdb_rdomain_post = 7;
            assert!(gettdb_rev(net, 0, htonl(0x1000), &su(B), ESP).is_none());
            assert!(gettdb_rev(net, 7, htonl(0x1000), &su(B), ESP).is_some());
            assert!(gettdbbysrcdst_rev(net, 7, 0, &su(A), &su(B), ESP).is_some());

            // By destination and by source, for the SPD.
            let t = gettdbbydst(net, 0, &su(C), ESP, None, None, None).unwrap();
            assert!(PoolArc::ptr_eq(&t, &other));
            drop(t);
            let t = gettdbbysrc(net, 0, &su(A), IPPROTO_AH as u8, None, None, None).unwrap();
            assert!(PoolArc::ptr_eq(&t, &ah));
            drop(t);
            let t = gettdbbysrcdst(net, 0, 0, &su(A), &su(C), ESP).unwrap();
            assert!(PoolArc::ptr_eq(&t, &other));
            assert!(gettdbbysrcdst(net, 0, htonl(1), &su(A), &su(C), ESP).is_none());
            drop(t);

            // An invalid (larval) SA is found by SPI only.
            esp.lock().set_flags(TDBF_INVALID);
            assert!(gettdbbydst(net, 0, &su(B), ESP, None, None, None).is_none());
            assert!(gettdbbysrcdst(net, 0, 0, &su(A), &su(B), ESP).is_none());
            assert!(gettdb(net, 0, htonl(0x1000), &su(B), ESP).is_some());
            esp.lock().clr_flags(TDBF_INVALID);

            // A filter must match exactly when the SA has one.
            let mut f = SockaddrEncap::new();
            f.set_sen_type(SENT_IP4);
            f.set_sen_ip_dst(su(C).sin_addr());
            other.n.get_mut(net).tdb_filter = f;
            let mut g = f;
            g.set_sen_proto(1);
            let zero = SockaddrEncap::new();
            let by = |net: &NetWriter<'_>, f, m| {
                gettdbbydst(net, 0, &su(C), ESP, None, Some(f), Some(m)).is_some()
            };
            assert!(!by(net, &g, &g));
            assert!(by(net, &f, &zero));
            assert!(
                !by(net, &f, &f),
                "the SA's mask is zero, the policy's is not"
            );
            other.n.get_mut(net).tdb_filtermask = f;
            assert!(by(net, &f, &f));

            // Deleted SAs are gone from every table.
            for t in [&esp, &ah, &other] {
                tdb_delete(net, t);
                assert_eq!(PoolArc::count(t), 1);
            }
            assert!(gettdb(net, 0, htonl(0x1000), &su(B), ESP).is_none());
            assert!(gettdbbysrc(net, 0, &su(A), IPPROTO_AH as u8, None, None, None).is_none());
            assert!(gettdbbydst(net, 0, &su(C), ESP, None, None, None).is_none());
        });
    }

    #[test]
    fn an_sa_without_addresses_serves_any() {
        let _t = setup();
        net(|net| {
            // No source: found behind the SAs of the source asked.
            let mut any = SockaddrUnion::new();
            any.set_sa_len(SIZEOF_SOCKADDR);
            let t = sa(net, 1, any, su(B), IPPROTO_ESP);
            puttdb(net, &t);
            let found = gettdbbysrcdst(net, 0, 0, &su(A), &su(B), ESP);
            assert_eq!(spi(net, &found), Some(1));
            let exact = put(net, 2, A, B, IPPROTO_ESP);
            let found = gettdbbysrcdst(net, 0, 0, &su(A), &su(B), ESP);
            assert_eq!(spi(net, &found), Some(2));
            assert!(gettdbbysrcdst(net, 0, 0, &su(A), &su(C), ESP).is_none());
            // No destination: any.
            let nodst = sa(net, 3, su(A), SockaddrUnion::new(), IPPROTO_ESP);
            puttdb(net, &nodst);
            let found = gettdbbysrcdst(net, 0, 0, &su(A), &su(C), ESP);
            assert_eq!(spi(net, &found), Some(3));
            for t in [&t, &exact, &nodst] {
                tdb_delete(net, t);
            }
        });
    }

    /// The C's tables, as vectors whose first element is the chain's head.
    struct Model {
        h: Vec<Vec<u32>>,
        count: usize,
    }

    impl Model {
        /// `puttdb_locked`'s `tdbh` half; the buckets come from the real key and mask, which a
        /// rehash changes, so they are asked for after the real insertion.
        fn put(&mut self, spi: u32, before: usize, bucket: impl Fn(u32) -> usize, size: usize) {
            if size != self.h.len() {
                assert!(self.h[before].len() >= 2 && self.count * 10 > self.h.len());
                let old = core::mem::replace(&mut self.h, vec![Vec::new(); size]);
                for s in old.into_iter().flatten() {
                    self.h[bucket(s)].insert(0, s);
                }
            } else {
                assert!(self.h[before].len() < 2 || self.count * 10 <= self.h.len());
            }
            self.h[bucket(spi)].insert(0, spi);
            self.count += 1;
        }
    }

    #[test]
    fn the_tables_grow_and_keep_every_tdb_in_the_c_s_order() {
        let _t = setup();
        net(|net| {
            let bucket = |s: u32| TDB_SADB.lock().hash(htonl(s), &su(B), ESP);
            let size = || TDB_SADB.lock().hashmask + 1;
            assert_eq!(size(), TDB_HASHSIZE_INIT as usize);
            let mut m = Model {
                h: vec![Vec::new(); size()],
                count: 0,
            };
            let all: Vec<_> = (0..500)
                .map(|i| {
                    let s = 0x1000 + i;
                    let before = bucket(s);
                    let t = put(net, s, A + i % 7, B, IPPROTO_ESP);
                    m.put(s, before, bucket, size());
                    if i % 97 == 0 {
                        let order: Vec<u32> = m.h.iter().flatten().copied().collect();
                        assert_eq!(dump(net), order, "after {i}");
                    }
                    t
                })
                .collect();
            assert!(size() >= 256, "{}", size());
            for (i, t) in all.iter().enumerate() {
                let found = gettdb(net, 0, htonl(0x1000 + i as u32), &su(B), ESP);
                assert!(found.is_some_and(|f| PoolArc::ptr_eq(&f, t)));
                assert!(
                    gettdbbysrcdst(
                        net,
                        0,
                        htonl(0x1000 + i as u32),
                        &su(A + i as u32 % 7),
                        &su(B),
                        ESP
                    )
                    .is_some_and(|f| PoolArc::ptr_eq(&f, t)),
                    "the source's table followed"
                );
            }
            // Any order of removal leaves the others findable.
            for t in all.iter().step_by(2).chain(all.iter().skip(1).step_by(2)) {
                tdb_delete(net, t);
            }
            assert_eq!(TDB_COUNT.load(Ordering::Relaxed), 0);
            assert!(dump(net).is_empty());
        });
    }

    #[test]
    fn a_rehash_without_memory_changes_nothing() {
        let _t = setup();
        net(|net| {
            let mut all: Vec<_> = (0..40)
                .map(|i| put(net, 0x1000 + i, A, B, IPPROTO_ESP))
                .collect();
            let order = dump(net);
            let state = |g: &SadbGuard<'_>| (g.hashmask, g.key.k0, g.key.k1);
            let before = state(&TDB_SADB.lock());
            // The first, the second and the third table refused.
            for late in 0..3 {
                fail_pages(late, 1);
                let r = tdb_rehash(&mut TDB_SADB.lock(), net);
                fail_pages(0, 0);
                assert_eq!(r, Err(Errno::ENOMEM), "table {late}");
                assert_eq!(state(&TDB_SADB.lock()), before);
                assert_eq!(dump(net), order);
            }
            // An SA that asks for a rehash and is refused goes to the tables as they are.
            let bucket = |s: u32| TDB_SADB.lock().hash(htonl(s), &su(B), ESP);
            let full = |s: &u32| {
                let g = TDB_SADB.lock();
                let h = g.hash(htonl(*s), &su(B), ESP);
                g.chains.as_ref().unwrap().h[h].iter(&g).count() >= 2
            };
            let s = (0x2000..0x9000).find(full).unwrap();
            assert!(all.len() * 10 > before.0 + 1);
            let t = sa(net, s, su(A), su(B), IPPROTO_ESP);
            let at = bucket(s);
            fail_pages(0, 1);
            puttdb(net, &t);
            fail_pages(0, 0);
            assert_eq!(state(&TDB_SADB.lock()), before, "refused");
            assert_eq!(t.slots.get(&TDB_SADB.lock()).h, Some(at));
            all.push(t);
            assert_eq!(dump(net).len(), 41);
            // And with memory it does it.
            tdb_rehash(&mut TDB_SADB.lock(), net).unwrap();
            assert_eq!(TDB_SADB.lock().hashmask + 1, 2 * (before.0 + 1));
            for i in 0..40 {
                assert!(gettdb(net, 0, htonl(0x1000 + i), &su(B), ESP).is_some());
            }
            for t in &all {
                tdb_delete(net, t);
            }
        });
    }

    #[test]
    fn deletions_and_lookups_of_three_cpus_agree() {
        const ROUNDS: u32 = 40;
        const SAS: u32 = 32;
        const PASSES: u32 = 64;
        let _t = setup();
        let nout = TDB_POOL.nout();
        for _ in 0..ROUNDS {
            net(|net| {
                let all: Vec<_> = (0..SAS)
                    .map(|i| put(net, 0x1000 + i, A, B, IPPROTO_ESP))
                    .collect();
                for p in all.chunks(2) {
                    tdb_bundle(net, &p[0], &p[1]).unwrap();
                }
            });
            let start = std::sync::Barrier::new(3);
            std::thread::scope(|s| {
                for _ in 0..2 {
                    // A lifetime in bytes that runs out in a packet (ip_esp.c:434): the shared
                    // net lock, on two CPUs at once.
                    s.spawn(|| {
                        testutil::install();
                        start.wait();
                        for i in 0..SAS {
                            let r = NETLOCK.read();
                            let held = NetHeld::of(&r).unwrap();
                            let net = held.reader();
                            if let Some(t) = gettdb(&net, 0, htonl(0x1000 + i), &su(B), ESP) {
                                tdb_delete(&net, &t);
                                assert!(t.has_flags(TDBF_DELETED));
                            }
                        }
                    });
                }
                s.spawn(|| {
                    testutil::install();
                    start.wait();
                    for _ in 0..PASSES {
                        let r = NETLOCK.read();
                        let held = NetHeld::of(&r).unwrap();
                        let net = held.reader();
                        for i in 0..SAS {
                            if let Some(t) = gettdb(&net, 0, htonl(0x1000 + i), &su(B), ESP) {
                                assert_eq!(ntohl(t.n.get(&net).tdb_spi), 0x1000 + i);
                                drop(tdb_onext(&t));
                            }
                        }
                        tdb_walk_srcdst(&net, 0, &su(A), &su(B), ESP, |w, t| {
                            let mut cur = w.tdb_inext(t);
                            while let Some(t) = cur {
                                assert!(PoolArc::count(&t) >= 2, "never the last");
                                cur = w.tdb_inext(&t);
                            }
                        });
                    }
                });
            });
            assert_eq!(TDB_COUNT.load(Ordering::Relaxed), 0);
            assert_eq!(TDB_POOL.nout(), nout, "every SA freed, once");
        }
    }

    #[test]
    fn reserve_spi_refuses_and_takes_as_the_c() {
        let _t = setup();
        let esp = IPPROTO_ESP;
        let ipc = IPPROTO_IPCOMP;
        for (sspi, tspi, proto, ok) in [
            (0x200, 0x1ff, esp, false),  // reversed
            (1, 255, esp, false),        // reserved only
            (1, 256, esp, true),         // the one that is not
            (0x1000, 0x1000, esp, true), // one asked for
            (1, 255, ipc, false),        // CPI_RESERVED_MAX
            (256, 0xf000, ipc, false),   // CPI_PRIVATE_MIN
            (0x1000, 0x20000, ipc, false),
            (0x1000, 0x1000, ipc, true),
        ] {
            net(|net| {
                let r = reserve_spi(net, 0, sspi, tspi, &su(A), &su(B), proto as u8);
                if !ok {
                    assert_eq!(r, Err(Errno::EINVAL), "{sspi:#x} {tspi:#x} {proto}");
                    return;
                }
                let spi = r.unwrap_or_else(|e| panic!("{sspi:#x} {tspi:#x} {proto}: {e:?}"));
                assert!((sspi.max(256)..=tspi).contains(&ntohl(spi)));
                let t = gettdb(net, 0, spi, &su(B), proto as u8).unwrap();
                assert!(t.has_flags(TDBF_INVALID) && t.has_flags(TDBF_TIMER));
                let n = t.n.get(net);
                assert_eq!((n.tdb_src, n.tdb_dst), (su(A), su(B)));
                assert_eq!(n.tdb_exp_timeout, 60);
                assert!(t.tdb_timer_tmo.pending());
                assert_eq!(PoolArc::count(&t), 3, "the tables', the timer's, ours");
                tdb_delete(net, &t);
                assert_eq!(PoolArc::count(&t), 1);
            });
        }
    }

    #[test]
    fn reserve_spi_finds_no_free_spi() {
        let _t = setup();
        let nout = TDB_POOL.nout();
        net(|net| {
            let t = put(net, 0x1000, A, B, IPPROTO_ESP);
            let r = |net: &mut NetWriter<'_>, s, t| reserve_spi(net, 0, s, t, &su(A), &su(B), ESP);
            assert_eq!(r(net, 0x1000, 0x1000), Err(Errno::EEXIST));
            assert_eq!(TDB_POOL.nout(), nout + 1, "the refused one was given back");
            // The upper one of a range of two is free, and tried (docs/OPENBSD_BUGS.md row
            // 879); then the range is full.
            let upper = htonl(0x1001);
            assert_eq!(r(net, 0x1000, 0x1001), Ok(upper));
            assert_eq!(r(net, 0x1000, 0x1001), Err(Errno::EEXIST));
            tdb_delete(net, &gettdb(net, 0, upper, &su(B), ESP).expect("the SA"));
            assert_eq!(TDB_POOL.nout(), nout + 1);
            // Without an embryonic life no timer.
            let old = IPSEC_KEEP_INVALID.swap(0, Ordering::Relaxed);
            let spi = r(net, 0x2000, 0x2fff).unwrap();
            IPSEC_KEEP_INVALID.store(old, Ordering::Relaxed);
            let u = gettdb(net, 0, spi, &su(B), ESP).unwrap();
            assert!(!u.has_flags(TDBF_TIMER) && !u.tdb_timer_tmo.pending());
            tdb_delete(net, &t);
            tdb_delete(net, &u);
        });
        assert_eq!(TDB_POOL.nout(), nout);
    }

    /// Addresses of any `sa_len`: never an index past the union, the SA found again by the
    /// address it was reserved for, and equal prefixes hashed alike.
    #[test]
    fn addresses_of_any_length_stay_in_the_union() {
        let _t = setup();
        let mut r = Rng(0x9e37_79b9_7f4a_7c15);
        net(|net| {
            for len in 0..=255u8 {
                let mut a = SockaddrUnion::new();
                for b in a.as_bytes_mut() {
                    *b = r.next() as u8;
                }
                a.set_sa_len(len);
                let mut b = a;
                let used = a.sa_bytes().len();
                assert!(used <= 28 && (usize::from(len) >= 28 || used == usize::from(len)));
                for x in &mut b.as_bytes_mut()[used.max(1)..] {
                    *x = r.next() as u8;
                }
                {
                    let g = TDB_SADB.lock();
                    assert_eq!(g.hash(1, &a, ESP), g.hash(1, &b, ESP));
                }
                assert!(su_matches(&a, &b));
                let s = 0x4000 + u32::from(len);
                let spi = reserve_spi(net, 0, s, s, &b, &a, ESP).unwrap();
                let t = gettdb(net, 0, spi, &a, ESP).unwrap();
                let stored = t.n.get(net).tdb_dst;
                assert_eq!(stored.as_bytes()[..used], a.as_bytes()[..used]);
                assert!(stored.as_bytes()[used..].iter().all(|x| *x == 0));
                tdb_delete(net, &t);
            }
        });
    }

    #[test]
    fn every_reference_is_given_back() {
        let _t = setup();
        let nout = TDB_POOL.nout();
        net(|net| {
            let a = sa(net, 1, su(A), su(B), IPPROTO_ESP);
            assert_eq!(PoolArc::count(&a), 1);
            puttdb(net, &a);
            assert_eq!(PoolArc::count(&a), 2);
            {
                let n = a.n.get_mut(net);
                (n.tdb_exp_timeout, n.tdb_soft_timeout) = (10, 5);
                (n.tdb_exp_first_use, n.tdb_soft_first_use) = (10, 5);
            }
            a.lock()
                .set_flags(TDBF_TIMER | TDBF_SOFT_TIMER | TDBF_FIRSTUSE | TDBF_SOFT_FIRSTUSE);
            tdb_addtimeouts(net, &a);
            assert_eq!(PoolArc::count(&a), 4);
            tdb_addtimeouts(net, &a);
            assert_eq!(PoolArc::count(&a), 4, "armed again, one handle a timeout");
            tdb_arm_firstuse(net, &a);
            assert_eq!(PoolArc::count(&a), 6);
            assert_ne!(a.tdb_first_use.load(Ordering::Relaxed), 0);
            tdb_arm_firstuse(net, &a);
            assert_eq!(PoolArc::count(&a), 6, "once an SA");
            let b = put(net, 2, B, C, IPPROTO_AH);
            tdb_bundle(net, &a, &b).unwrap();
            assert_eq!((PoolArc::count(&a), PoolArc::count(&b)), (7, 3));
            tdb_delete(net, &a);
            assert_eq!((PoolArc::count(&a), PoolArc::count(&b)), (1, 2));
            for to in [
                &a.tdb_timer_tmo,
                &a.tdb_stimer_tmo,
                &a.tdb_first_tmo,
                &a.tdb_sfirst_tmo,
            ] {
                assert!(!to.pending());
            }
            tdb_delete(net, &b);
        });
        assert_eq!(TDB_POOL.nout(), nout);
    }

    /// A policy caching `t`, as `ip_spd.c` links one.
    fn cache(t: &PoolArc<Tdb>) -> PoolArc<IpsecPolicy> {
        static POLICIES: TypedPool<IpsecPolicy> = TypedPool::new();
        let _ = POLICIES.init_recorded(IPL_SOFTNET, 0, "ipsec policy t");
        let ipo = POLICIES
            .get_homed(PR_WAITOK, || {
                IpsecPolicy::new(
                    SockaddrEncap::new(),
                    SockaddrEncap::new(),
                    0,
                    IpoN {
                        ipo_src: SockaddrUnion::new(),
                        ipo_dst: SockaddrUnion::new(),
                        ipo_flags: 0,
                        ipo_type: 0,
                        ipo_sproto: 0,
                        ipo_ids: None,
                    },
                )
            })
            .unwrap();
        let mut p = IPO_TDB_MTX.lock();
        assert!(ipo.ipo_tdb.set_if_none(&p, t.clone()).is_ok());
        t.tdb_policy_head.insert_tail(&mut p, ipo.as_pin());
        *ipo.ipo_last_searched.get_mut(&mut p) = 9;
        drop(p);
        ipo
    }

    #[test]
    fn the_policies_forget_a_deleted_sa() {
        let _t = setup();
        net(|net| {
            let t = put(net, 1, A, B, IPPROTO_ESP);
            let ipo = [cache(&t), cache(&t)];
            assert_eq!(PoolArc::count(&t), 4);
            tdb_delete(net, &t);
            assert_eq!(PoolArc::count(&t), 1);
            let p = IPO_TDB_MTX.lock();
            for ipo in &ipo {
                assert!(ipo.ipo_tdb.get(&p).is_none());
                assert_eq!(*ipo.ipo_last_searched.get(&p), 0);
                assert_eq!(PoolArc::count(ipo), 1);
            }
        });
    }

    const HARD: u16 = SADB_EXT_LIFETIME_HARD;
    const SOFT: u16 = SADB_EXT_LIFETIME_SOFT;

    #[test]
    fn a_hard_lifetime_tells_and_deletes_and_an_invalid_sa_goes_silently() {
        let _t = setup();
        let nout = TDB_POOL.nout();
        for (invalid, told) in [(false, vec![(1, HARD)]), (true, vec![])] {
            let t = net(|net| {
                let t = put(net, 1, A, B, IPPROTO_ESP);
                t.n.get_mut(net).tdb_exp_timeout = 100;
                t.lock()
                    .set_flags(TDBF_TIMER | if invalid { TDBF_INVALID } else { 0 });
                tdb_addtimeouts(net, &t);
                t
            });
            // As the wheel runs it: off its queue first.
            t.tdb_timer_tmo.del();
            tdb_timeout(&arg(&t));
            assert_eq!(expired(), told);
            assert!(t.has_flags(TDBF_DELETED) && !t.tdb_timer_tmo.pending());
            assert_eq!(
                PoolArc::count(&t),
                1,
                "the tables' and the timer's are gone"
            );
            // Fired again after the delete: nothing, and no reference is lost.
            tdb_timeout(&arg(&t));
            assert_eq!(expired(), []);
            assert_eq!(PoolArc::count(&t), 1);
        }
        assert_eq!(TDB_POOL.nout(), nout);
    }

    /// B1 (`ip_ipsp.c:704`): the hard first-use lifetime runs out whatever the soft one did.
    #[test]
    fn a_hard_first_use_lifetime_runs_out_with_and_without_a_soft_one() {
        let _t = setup();
        let nout = TDB_POOL.nout();
        // (flags, used, what key management hears)
        for (flags, used, told) in [
            (TDBF_FIRSTUSE, true, vec![(1, HARD)]),
            (
                TDBF_FIRSTUSE | TDBF_SOFT_FIRSTUSE,
                true,
                vec![(1, SOFT), (1, HARD)],
            ),
            // Never used: deleted without a word, so nothing renews it.
            (TDBF_FIRSTUSE, false, vec![]),
            (TDBF_FIRSTUSE | TDBF_SOFT_FIRSTUSE, false, vec![]),
        ] {
            let t = net(|net| {
                let t = put(net, 1, A, B, IPPROTO_ESP);
                let n = t.n.get_mut(net);
                (n.tdb_exp_first_use, n.tdb_soft_first_use) = (100, 50);
                t.lock().set_flags(flags);
                if used {
                    tdb_arm_firstuse(net, &t);
                }
                t
            });
            assert_eq!(t.tdb_first_tmo.pending(), used);
            if flags & TDBF_SOFT_FIRSTUSE != 0 {
                t.tdb_sfirst_tmo.del();
                tdb_soft_firstuse(&arg(&t));
                assert!(!t.has_flags(TDBF_SOFT_FIRSTUSE));
                assert!(!t.has_flags(TDBF_DELETED), "a soft lifetime only warns");
            }
            t.tdb_first_tmo.del();
            tdb_firstuse(&arg(&t));
            assert_eq!(expired(), told, "{flags:#x} {used}");
            assert!(t.has_flags(TDBF_DELETED));
            assert_eq!(PoolArc::count(&t), 1);
        }
        assert_eq!(TDB_POOL.nout(), nout);
    }

    #[test]
    fn a_soft_lifetime_warns_once() {
        let _t = setup();
        let t = net(|net| {
            let t = put(net, 1, A, B, IPPROTO_ESP);
            t.n.get_mut(net).tdb_soft_timeout = 100;
            t.lock().set_flags(TDBF_SOFT_TIMER);
            tdb_addtimeouts(net, &t);
            t
        });
        // As the wheel runs it: off its queue first.
        t.tdb_stimer_tmo.del();
        tdb_soft_timeout(&arg(&t));
        assert_eq!(expired(), [(1, SOFT)]);
        assert_eq!(
            PoolArc::count(&t),
            2,
            "the handler gave the timer's handle back"
        );
        tdb_soft_timeout(&arg(&t));
        assert_eq!(expired(), []);
        assert!(!t.has_flags(TDBF_DELETED));
        net(|net| tdb_delete(net, &t));
    }

    /// The byte lifetime as every transform accounts it: told once at the soft limit, over at
    /// the hard one with the packet that reaches it.
    #[test]
    fn a_byte_lifetime_warns_once_and_ends_with_the_packet_that_reaches_it() {
        let _t = setup();
        let nout = TDB_POOL.nout();
        let add = |t: &PoolArc<Tdb>, bytes| {
            let w = NETLOCK.write();
            let held = NetHeld::of(&w).unwrap();
            tdb_account_bytes(&held.reader(), t, bytes)
        };
        let limited = |flags, soft, hard| {
            net(|net| {
                let t = put(net, 1, A, B, IPPROTO_ESP);
                let n = t.n.get_mut(net);
                (n.tdb_soft_bytes, n.tdb_exp_bytes) = (soft, hard);
                t.lock().set_flags(flags);
                t
            })
        };

        // No lifetime: the bytes are counted, whatever the limits' members hold.
        let t = limited(0, 1, 1);
        assert_eq!((add(&t, 100), add(&t, 50)), (Ok(()), Ok(())));
        assert_eq!(t.tdb_cur_bytes.load(Ordering::Relaxed), 150);
        assert_eq!(expired(), []);
        net(|net| tdb_delete(net, &t));
        drop(t);

        // Both: a byte short of each limit, at it, past it.
        let t = limited(TDBF_BYTES | TDBF_SOFT_BYTES, 1000, 2000);
        assert_eq!((add(&t, 999), expired()), (Ok(()), vec![]));
        assert_eq!((add(&t, 1), expired()), (Ok(()), vec![(1, SOFT)]));
        assert!(!t.has_flags(TDBF_SOFT_BYTES), "told once");
        assert_eq!((add(&t, 999), expired()), (Ok(()), vec![]));
        assert!(!t.has_flags(TDBF_DELETED));
        let before = IPSEC_COUNTERS.read()[IpsecCounters::IpsecExctdb as usize];
        assert_eq!(
            (add(&t, 1), expired()),
            (Err(Errno::EINVAL), vec![(1, HARD)])
        );
        assert!(IPSEC_COUNTERS.read()[IpsecCounters::IpsecExctdb as usize] > before);
        assert!(t.has_flags(TDBF_DELETED));
        assert_eq!(PoolArc::count(&t), 1, "off the tables");
        drop(t);

        // One packet past both limits ends the SA: there is nothing left to warn of.
        let t = limited(TDBF_BYTES | TDBF_SOFT_BYTES, 1000, 2000);
        assert_eq!(
            (add(&t, 5000), expired()),
            (Err(Errno::EINVAL), vec![(1, HARD)])
        );
        drop(t);

        // The hard limit alone, and the soft one alone.
        let t = limited(TDBF_BYTES, 1, 10);
        assert_eq!((add(&t, 9), expired()), (Ok(()), vec![]));
        assert_eq!(add(&t, 9), Err(Errno::EINVAL));
        drop(t);
        let t = limited(TDBF_SOFT_BYTES, 10, 1);
        expired();
        assert_eq!((add(&t, 10), expired()), (Ok(()), vec![(1, SOFT)]));
        assert_eq!((add(&t, 10), expired()), (Ok(()), vec![]));
        net(|net| tdb_delete(net, &t));
        drop(t);
        assert_eq!(TDB_POOL.nout(), nout);
    }

    /// A handler that waited for the net lock while an update armed its timeout again finds a
    /// lifetime that has not run out (docs/OPENBSD_BUGS.md row 971).
    #[test]
    fn a_lifetime_given_again_before_its_handler_runs_has_not_run_out() {
        let _t = setup();
        type Life = (u32, fn(&Tdb) -> &Timeout, fn(&AnyArc));
        let lives: [Life; 4] = [
            (TDBF_TIMER, |t| &t.tdb_timer_tmo, tdb_timeout),
            (TDBF_SOFT_TIMER, |t| &t.tdb_stimer_tmo, tdb_soft_timeout),
            (TDBF_FIRSTUSE, |t| &t.tdb_first_tmo, tdb_firstuse),
            (TDBF_SOFT_FIRSTUSE, |t| &t.tdb_sfirst_tmo, tdb_soft_firstuse),
        ];
        for (flag, to, handler) in lives {
            let start = |net: &mut NetWriter<'_>, t: &PoolArc<Tdb>| {
                tdb_addtimeouts(net, t);
                tdb_addtimeouts_firstuse(net, t, flag, 0);
            };
            let t = net(|net| {
                let t = put(net, 1, A, B, IPPROTO_ESP);
                let n = t.n.get_mut(net);
                (n.tdb_exp_timeout, n.tdb_soft_timeout) = (100, 100);
                (n.tdb_exp_first_use, n.tdb_soft_first_use) = (100, 100);
                t.tdb_first_use.store(1, Ordering::Relaxed);
                t.lock().set_flags(flag);
                start(net, &t);
                t
            });
            // The wheel took it off and cloned its argument; then the update armed it.
            to(&t).del();
            let fired = arg(&t);
            net(|net| start(net, &t));
            handler(&fired);
            assert_eq!(expired(), [], "{flag:#x}");
            assert!(t.has_flags(flag) && !t.has_flags(TDBF_DELETED));
            assert!(to(&t).pending(), "the new arming stands");
            drop(fired);
            assert_eq!(PoolArc::count(&t), 3, "ours, the tables', the new arming's");
            // And runs out when its own time comes.
            to(&t).del();
            handler(&arg(&t));
            assert_eq!(expired().len(), 1, "{flag:#x}");
            net(|net| tdb_delete(net, &t));
            assert_eq!(PoolArc::count(&t), 1);
        }
    }

    /// The wheel's own run of a lifetime: the deletion frees the SA with the last handle, the
    /// one the wheel called the handler with.
    #[test]
    fn a_timer_the_last_holder_of_its_sa_frees_it() {
        let _t = setup();
        let nout = TDB_POOL.nout();
        let held = net(|net| {
            let t = put(net, 1, A, B, IPPROTO_ESP);
            t.n.get_mut(net).tdb_exp_timeout = 100;
            t.n.get_mut(net).tdb_amxkey = SaKey::new(b"key", M_WAITOK);
            t.lock().set_flags(TDBF_TIMER);
            tdb_addtimeouts(net, &t);
            arg(&t)
        });
        keys_dropped();
        held.downcast_ref::<Tdb>().unwrap().tdb_timer_tmo.del();
        tdb_timeout(&held);
        assert_eq!(TDB_POOL.nout(), nout + 1);
        assert_eq!(keys_dropped(), []);
        drop(held); // Without the net lock, as softclock does.
        assert_eq!(TDB_POOL.nout(), nout);
        assert_eq!(keys_dropped(), [(3, true)]);
        expired();
    }

    #[test]
    fn a_lifetime_is_cut_to_an_int_and_never_negative() {
        let _t = setup();
        net(|net| {
            for (secs, waits) in [
                (7u64, 7),
                (0x1_0000_0007, 7), // The C's conversion, kept.
                (0x8000_0000, i32::MAX),
                (u64::MAX, i32::MAX),
            ] {
                let t = put(net, 1, A, B, IPPROTO_ESP);
                t.n.get_mut(net).tdb_exp_timeout = secs;
                t.lock().set_flags(TDBF_TIMER);
                tdb_addtimeouts(net, &t);
                let hz = u64::from(crate::time::timeout::hz().unsigned_abs());
                let ticks = (hz * waits as u64 + 1).min(i32::MAX as u64) as i32;
                let left = t
                    .tdb_timer_tmo
                    .time()
                    .wrapping_sub(crate::time::clock::ticks());
                // Other tests' ticks may pass between the two.
                assert!(left <= ticks && left > ticks - 1000, "{secs:#x}: {left}");
                tdb_delete(net, &t);
            }
        });
    }

    /// `tdb_delete` twice, and against a timer that fired before it: one deletion.
    #[test]
    fn an_sa_is_deleted_once() {
        let _t = setup();
        let nout = TDB_POOL.nout();
        let t = net(|net| {
            let t = put(net, 1, A, B, IPPROTO_ESP);
            t.n.get_mut(net).tdb_exp_timeout = 100;
            t.lock().set_flags(TDBF_TIMER | TDBF_TUNNELING);
            tdb_addtimeouts(net, &t);
            t
        });
        // The wheel took the timeout off and cloned its argument; then PF_KEY deletes.
        t.tdb_timer_tmo.del();
        let fired = arg(&t);
        net(|net| {
            tdb_delete(net, &t);
            tdb_delete(net, &t);
        });
        assert_eq!(TDB_COUNT.load(Ordering::Relaxed), 0);
        tdb_timeout(&fired);
        assert_eq!(expired(), [], "a deleted SA expires no more");
        // A first use after the delete arms nothing.
        net(|net| tdb_arm_firstuse(net, &t));
        drop(fired);
        assert_eq!(PoolArc::count(&t), 1);
        drop(t);
        assert_eq!(TDB_POOL.nout(), nout);
        // A deleted SA that never was on the tables.
        net(|net| {
            let t = sa(net, 2, su(A), su(B), IPPROTO_ESP);
            tdb_delete(net, &t);
            assert_eq!(PoolArc::count(&t), 1);
        });
        assert_eq!(TDB_POOL.nout(), nout);
    }

    #[test]
    fn keys_are_wiped_before_they_are_freed() {
        let _t = setup();
        let out = malloc_out(M_XDATA);
        net(|net| {
            let t = put(net, 1, A, B, IPPROTO_ESP);
            keys_dropped();
            let n = t.n.get_mut(net);
            n.tdb_amxkey = SaKey::new(&[0x5a; 20], M_WAITOK);
            n.tdb_emxkey = SaKey::new(&[0xa5; 32], M_WAITOK);
            assert_eq!(n.tdb_amxkey.as_deref(), Some(&[0x5a; 20][..]));
            // A key replaced.
            n.tdb_amxkey = SaKey::new(&[1; 16], M_WAITOK);
            assert_eq!(keys_dropped(), [(20, true)]);
            tdb_delete(net, &t);
            assert_eq!(keys_dropped(), []);
        });
        let mut k = keys_dropped();
        k.sort_unstable();
        assert_eq!(k, [(16, true), (32, true)]);
        assert_eq!(malloc_out(M_XDATA), out);
    }

    #[test]
    fn tdb_init_sets_a_tcp_signature_sa_up() {
        let _t = setup();
        net(|net| {
            let ii = |k: &'static [u8]| IpsecInit {
                ii_authkey: k,
                ..IpsecInit::default()
            };
            let t = sa(net, 1, su(A), su(B), IPPROTO_TCP);
            assert_eq!(tdb_init(net, &t, 99, &ii(b"k")), Err(Errno::EINVAL));
            for k in [&[][..], &[7; 81]] {
                let r = tdb_init(net, &t, XF_TCPSIGNATURE, &ii(k));
                assert_eq!(r, Err(Errno::EINVAL));
            }
            fail_pages(0, 1);
            let r = tdb_init(net, &t, XF_TCPSIGNATURE, &ii(b"secret"));
            assert_eq!(r, Err(Errno::ENOMEM));
            fail_pages(0, 0);
            assert!(t.n.get(net).tdb_amxkey.is_none());
            keys_dropped();
            for k in [&[7u8; 1][..], &[7; 80]] {
                tdb_init(net, &t, XF_TCPSIGNATURE, &ii(k)).unwrap();
                assert_eq!(t.n.get(net).tdb_amxkey.as_deref(), Some(k));
            }
            // The second key replaced the first; the SA dropped without a tdb_delete, as
            // pfkeyv2_send drops one after an error, wipes the second.
            drop(t);
            assert_eq!(keys_dropped(), [(1, true), (80, true)]);
        });
    }

    /// A transform that records its end and refuses to start on demand.
    struct Double;
    std::thread_local! {
        static ZEROIZED: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
    }
    impl IpsecXform for Double {
        fn xf_type(&self) -> u16 {
            XF_ESP
        }
        fn init(
            &self,
            net: &mut NetWriter<'_>,
            tdb: &Tdb,
            ii: &IpsecInit<'_>,
        ) -> Result<(), Errno> {
            let n = tdb.n.get_mut(net);
            n.tdb_xform = Some(&Double);
            n.tdb_emxkey = SaKey::new(ii.ii_enckey, M_WAITOK);
            n.tdb_cryptoid.store(77, Ordering::Relaxed);
            Err(Errno::EINVAL)
        }
        fn zeroize(&self, n: &mut TdbN) -> Result<(), Errno> {
            let sid = n.tdb_cryptoid.swap(0, Ordering::Relaxed);
            ZEROIZED.with(|z| z.borrow_mut().push(sid));
            Ok(())
        }
        fn input(
            &self,
            m: MbufBox,
            _tdb: &Tdb,
            _skip: i32,
            _protoff: i32,
            _net: &NetReader<'_>,
        ) -> Option<MbufBox> {
            Some(m)
        }
        fn output(
            &self,
            m: MbufBox,
            _tdb: &Tdb,
            _skip: i32,
            _protoff: i32,
            _net: &NetReader<'_>,
        ) -> Result<MbufBox, Errno> {
            Ok(m)
        }
    }

    #[test]
    fn a_transform_that_failed_to_start_ends_its_session_and_loses_its_key() {
        let _t = setup();
        let nout = TDB_POOL.nout();
        keys_dropped();
        net(|net| {
            let t = sa(net, 1, su(A), su(B), IPPROTO_ESP);
            let ii = IpsecInit {
                ii_enckey: &[9; 24],
                ..IpsecInit::default()
            };
            assert_eq!(Double.init(net, &t, &ii), Err(Errno::EINVAL));
        });
        assert_eq!(ZEROIZED.with(|z| z.borrow().clone()), [77], "once");
        assert_eq!(keys_dropped(), [(24, true)]);
        assert_eq!(TDB_POOL.nout(), nout);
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

    #[test]
    fn an_sa_s_identities_choose_it() {
        let _t = setup();
        net(|net| {
            let t = put(net, 1, A, B, IPPROTO_ESP);
            let mine = ipsp_ids_insert(ids(b"a", b"b"), M_WAITOK).unwrap();
            let other = ipsp_ids_insert(ids(b"a", b"c"), M_WAITOK).unwrap();
            let by = |net: &NetWriter<'_>, i| {
                gettdbbydst(net, 0, &su(B), ESP, Some(i), None, None).is_some()
            };
            assert!(!by(net, &mine), "the SA has none");
            t.n.get_mut(net).tdb_ids = ipsp_ids_lookup(mine.id_flow());
            assert!(by(net, &mine) && !by(net, &other));
            tdb_delete(net, &t);
            drop(t);
            assert_eq!(mine.f.get(&IPSEC_FLOWS_MTX.lock()).id_refcount, 1);
        });
    }

    #[test]
    fn a_bundle_is_made_and_undone_whole() {
        let _t = setup();
        let nout = TDB_POOL.nout();
        net(|net| {
            let [a, b, c] = [1, 2, 3].map(|s| put(net, s, A, B, IPPROTO_ESP));
            let links = |t: &PoolArc<Tdb>| {
                let of = |l: Option<PoolArc<Tdb>>| {
                    l.map(|l| {
                        [&a, &b, &c]
                            .iter()
                            .position(|x| PoolArc::ptr_eq(x, &l))
                            .unwrap()
                    })
                };
                (of(tdb_inext(t)), of(tdb_onext(t)))
            };
            let none = (None, None);
            assert_eq!(links(&a), none);
            assert_eq!(tdb_bundle(net, &a, &a), Err(Errno::ESRCH));
            tdb_bundle(net, &a, &b).unwrap();
            tdb_bundle(net, &b, &c).unwrap();
            assert_eq!(links(&a), (None, Some(1)));
            assert_eq!(links(&b), (Some(0), Some(2)));
            assert_eq!(links(&c), (Some(1), None));
            assert_eq!(tdb_bundle(net, &c, &a), Err(Errno::ESRCH), "a cycle");
            assert_eq!(tdb_bundle(net, &b, &a), Err(Errno::ESRCH), "a cycle");
            assert_eq!(links(&c), (Some(1), None), "a refusal changes nothing");
            // Bundled again: the links on that side are replaced, their references given back.
            tdb_bundle(net, &a, &c).unwrap();
            assert_eq!(links(&a), (None, Some(2)));
            assert_eq!(links(&b), none);
            assert_eq!(links(&c), (Some(0), None));
            assert_eq!([&a, &b, &c].map(PoolArc::count), [3, 2, 3]);
            assert!(!b.bundled.load(Ordering::Relaxed));
            tdb_bundle(net, &a, &c).unwrap();
            assert_eq!([&a, &b, &c].map(PoolArc::count), [3, 2, 3]);
            tdb_delete(net, &c);
            assert_eq!((links(&a), links(&c)), (none, none));
            assert_eq!([&a, &b, &c].map(PoolArc::count), [2, 2, 1]);
            tdb_delete(net, &a);
            tdb_delete(net, &b);
        });
        assert_eq!(TDB_POOL.nout(), nout);
    }

    #[test]
    fn a_walk_shows_each_sa_once_and_may_delete() {
        let _t = setup();
        let nout = TDB_POOL.nout();
        net(|net| {
            assert_eq!(tdb_walk(net, 0, |_, _| Err(Errno::EIO)), Ok(()));
            for s in 1..=20 {
                put(net, s, A, B, IPPROTO_ESP);
            }
            // Another domain's is not shown.
            let far = tdb_alloc(3);
            puttdb(net, &far);
            let mut seen = Vec::new();
            tdb_walk(net, 0, |net, t| {
                seen.push(ntohl(t.n.get(net).tdb_spi));
                Ok(())
            })
            .unwrap();
            seen.sort_unstable();
            assert!(seen.into_iter().eq(1..=20));

            // The first refusal ends the calls and is the answer.
            let mut calls = 0;
            let r = tdb_walk(net, 0, |net, t| {
                calls += 1;
                tdb_delete(net, t);
                if calls == 5 {
                    Err(Errno::EINTR)
                } else {
                    Ok(())
                }
            });
            assert_eq!((r, calls), (Err(Errno::EINTR), 5));
            assert_eq!(TDB_POOL.nout(), nout + 16);
            // pfkeyv2_flush_walker's.
            tdb_walk(net, 0, |net, t| {
                tdb_delete(net, t);
                Ok(())
            })
            .unwrap();
            assert_eq!(TDB_POOL.nout(), nout + 1);
            tdb_delete(net, &far);
        });
    }

    #[test]
    fn the_source_chain_is_walked_for_a_path_mtu() {
        let _t = setup();
        net(|net| {
            let all: Vec<_> = [
                (1, A, B, IPPROTO_ESP),
                (2, A, B, IPPROTO_ESP),
                (3, A, C, IPPROTO_ESP),
                (4, A, B, IPPROTO_AH),
                (5, C, B, IPPROTO_ESP),
                (6, A, B, IPPROTO_ESP),
            ]
            .into_iter()
            .map(|(s, a, b, p)| put(net, s, a, b, p))
            .collect();
            let seen = |net: &NetWriter<'_>, rdomain| {
                let mut v = Vec::new();
                tdb_walk_srcdst(net, rdomain, &su(A), &su(B), ESP, |w, t| {
                    v.push(ntohl(t.n.get(net).tdb_spi));
                    // The TDB's mutex under the tables': the order ipsec_set_mtu needs.
                    assert!(w.tdb_inext(t).is_none());
                    drop(t.lock());
                });
                v
            };
            assert_eq!(seen(net, 0), [6, 2, 1]);
            assert_eq!(seen(net, 1), []);
            // The walk starts at the SA the lookup finds: the last put, 6, is of another
            // domain now, and an invalid one is not a start either but is walked.
            all[5].n.get_mut(net).tdb_rdomain_post = 1;
            assert_eq!(seen(net, 0), [2, 1]);
            assert_eq!(seen(net, 1), [6, 2, 1]);
            all[0].lock().set_flags(TDBF_INVALID | TDBF_UDPENCAP);
            assert_eq!(seen(net, 0), [2, 1]);
            for t in &all {
                tdb_delete(net, t);
            }
            assert_eq!(seen(net, 0), []);
        });
    }

    #[test]
    fn a_walk_follows_a_bundle_to_what_the_tables_hold() {
        let _t = setup();
        net(|net| {
            let [a, b, c] = [(1, C), (2, C), (3, A)].map(|(s, src)| put(net, s, src, B, 50));
            tdb_bundle(net, &a, &b).unwrap();
            tdb_bundle(net, &b, &c).unwrap();
            // ipsec_set_mtu's walk, from the bundle's last SA to its first.
            let chain = |net: &NetWriter<'_>| {
                let mut v = Vec::new();
                tdb_walk_srcdst(net, 0, &su(A), &su(B), ESP, |w, t| {
                    v.push(ntohl(t.n.get(net).tdb_spi));
                    let mut cur = w.tdb_inext(t);
                    while let Some(t) = cur {
                        assert!(PoolArc::count(&t) >= 2, "never the last");
                        v.push(ntohl(t.n.get(net).tdb_spi));
                        cur = w.tdb_inext(&t);
                    }
                });
                v
            };
            assert_eq!(chain(net), [3, 2, 1]);
            // Another CPU is half way through tdb_delete(b): off the tables, its links not
            // undone yet.
            assert!(tdb_unlink_locked(&mut TDB_SADB.lock(), &b));
            assert_eq!(chain(net), [3]);
            assert!(tdb_inext(&c).is_some(), "the link is there");
            puttdb_locked(&mut TDB_SADB.lock(), net, &b);
            assert_eq!(chain(net), [3, 2, 1]);
            for t in [&b, &a, &c] {
                tdb_delete(net, t);
                assert_eq!(PoolArc::count(t), 1);
            }
        });
    }

    #[test]
    fn an_sa_follows_its_addresses() {
        let _t = setup();
        net(|net| {
            let stat = |c| IPSEC_COUNTERS.read()[c as usize];
            let t = put(net, 1, A, B, IPPROTO_ESP);
            let two = put(net, 1, A, C, IPPROTO_ESP);
            tdb_delete(net, &two);
            tdb_readdress(net, &t, Some(&su(C)), Some(&su(A)));
            assert!(gettdb(net, 0, htonl(1), &su(B), ESP).is_none());
            assert!(gettdb(net, 0, htonl(1), &su(A), ESP).is_some());
            assert!(gettdbbysrcdst(net, 0, 0, &su(C), &su(A), ESP).is_some());
            tdb_readdress(net, &t, None, None);
            assert_eq!(PoolArc::count(&t), 2);
            // Unlinked by membership: flags or addresses changed since do not matter.
            t.lock().set_flags(TDBF_IFACE);
            t.n.get_mut(net).tdb_src = su(B);
            tdb_delete(net, &t);
            assert_eq!(PoolArc::count(&t), 1);
            assert_eq!(TDB_COUNT.load(Ordering::Relaxed), 0);
            // One off the tables stays off.
            tdb_readdress(net, &t, Some(&su(A)), None);
            assert!(gettdbbysrc(net, 0, &su(A), ESP, None, None, None).is_none());
            assert_eq!(t.n.get(net).tdb_src, su(A));

            // The tunnels' counters: a tunnel counts while it is valid and on the tables. Another
            // test marks an SA that is on them already, whose deletion takes one off that was
            // never added: the counter wraps, as the C's.
            let before = stat(IpsecCounters::IpsecTunnels);
            let prev = stat(IpsecCounters::IpsecPrevtunnels);
            let t = sa(net, 9, su(A), su(B), IPPROTO_ESP);
            t.lock().set_flags(TDBF_TUNNELING);
            puttdb(net, &t);
            assert_eq!(stat(IpsecCounters::IpsecTunnels), before.wrapping_add(1));
            tdb_delete(net, &t);
            assert_eq!(stat(IpsecCounters::IpsecTunnels), before);
            assert_eq!(stat(IpsecCounters::IpsecPrevtunnels), prev + 1);
        });
    }

    #[test]
    fn an_sa_of_an_interface_is_found_by_spi_only() {
        let _t = setup();
        net(|net| {
            let t = sa(net, 1, su(A), su(B), IPPROTO_ESP);
            t.lock().set_flags(TDBF_IFACE);
            puttdb(net, &t);
            assert!(gettdb(net, 0, htonl(1), &su(B), ESP).is_some());
            assert!(gettdbbydst(net, 0, &su(B), ESP, None, None, None).is_none());
            assert!(gettdbbysrc(net, 0, &su(A), ESP, None, None, None).is_none());
            tdb_delete(net, &t);
            assert_eq!(PoolArc::count(&t), 1);
        });
    }

    #[test]
    fn ddb_finds_an_sa_on_the_tables_and_follows_no_address() {
        let _t = setup();
        let once = |at: Option<usize>, full: bool| {
            let mut s = String::new();
            db_show_tdb(at, full, &mut s).unwrap();
            s
        };
        // The net lock is the process's: a test beside this one may have it for a moment, and
        // ddb then says so. Asked again until it is free, for a minute at most.
        let free = |ask: &dyn Fn() -> String| {
            let end = std::time::Instant::now() + std::time::Duration::from_secs(60);
            loop {
                let s = ask();
                if s != "net lock held or waited for\n" || std::time::Instant::now() > end {
                    return s;
                }
                std::thread::yield_now();
            }
        };
        let show = |at: Option<usize>, full: bool| free(&|| once(at, full));
        assert_eq!(show(None, false), "");
        let sas = net(|net| [0xa1, 0xa2].map(|spi| put(net, spi, A, B, IPPROTO_ESP)));
        let at = |t: &Tdb| core::ptr::from_ref(t).addr();

        let all = show(None, false);
        assert_eq!(all.lines().count(), 2);
        assert!(all.contains(": 000000a1 10.0.0.1->") && all.contains(": 000000a2 10.0.0.1->"));
        let one = show(Some(at(&sas[1])), false);
        assert!(
            one.contains(": 000000a2 ") && one.lines().count() == 1,
            "{one}"
        );
        // All of it, its buckets too, though the tables are held for the walk.
        let full = show(Some(at(&sas[0])), true);
        assert!(full.contains("           tdb_spi: 000000a1\n"), "{full}");
        assert!(full.contains("             hnext: bucket "), "{full}");
        for wrong in [0, 1, at(&sas[0]) + 8, usize::MAX] {
            assert_eq!(show(Some(wrong), true), "not found\n");
        }

        // A lock that somebody has is said, not waited for, and one that was had is let go.
        net(|_| assert_eq!(once(None, false), "net lock held or waited for\n"));
        // Nor is one that is only read, while somebody waits to write it.
        std::thread::scope(|s| {
            let read = NETLOCK.read();
            let writer = s.spawn(|| drop(NETLOCK.write()));
            while !NETLOCK.has_waiters() {
                std::thread::yield_now();
            }
            assert_eq!(once(None, false), "net lock held or waited for\n");
            assert!(!writer.is_finished());
            drop(read);
        });
        // The table's lock is let go between two tries: who has the net lock may want it.
        let locked = free(&|| {
            let _g = TDB_SADB.lock();
            once(None, false)
        });
        assert_eq!(locked, "tdb hash table locked\n");
        net(|net| sas.iter().for_each(|t| tdb_delete(net, t)));
        assert_eq!(show(Some(at(&sas[0])), false), "not found\n");
        assert_eq!(show(None, false), "");
    }

    #[test]
    fn ddb_prints_an_sa_and_none_of_its_keys() {
        let _t = setup();
        net(|net| {
            let t = put(net, 0xabcd, A, B, IPPROTO_ESP);
            t.lock().set_flags(TDBF_TUNNELING);
            t.n.get_mut(net).tdb_amxkey = SaKey::new(b"KEYBYTES", M_WAITOK);
            let mut one = String::new();
            tdb_printit(net, &t, false, &mut one).unwrap();
            assert!(
                one.ends_with(": 0000abcd 10.0.0.1->10.0.0.2:50 #2 00001000\n"),
                "{one}"
            );
            let mut full = String::new();
            tdb_printit(net, &t, true, &mut full).unwrap();
            for line in [
                "             flags: 1000<TUNNELING>\n",
                "           tdb_spi: 0000abcd\n",
                "         amxkeylen: 8\n",
                "         emxkeylen: 0\n",
                "               dst: 10.0.0.2\n",
                "            refcnt: 2\n",
                "             inext: 0x0\n",
            ] {
                assert!(full.contains(line), "{line:?} in {full}");
            }
            assert!(!full.contains("KEYBYTES") && !full.contains("4b45"));

            let mut s = String::new();
            tdb_hashstats(&mut s).unwrap();
            assert_eq!(s, "tdb cnt\t\tbucket cnt\n0\t\t31\n1\t\t1\n");
            // A held mutex is said, not waited for.
            let g = TDB_SADB.lock();
            let mut s = String::new();
            tdb_hashstats(&mut s).unwrap();
            assert_eq!(s, "tdb hash table locked\n");
            drop(g);
            tdb_delete(net, &t);
        });
    }

    #[test]
    fn an_unspecified_address_is_told() {
        use sysdefs::netinet6::in6::{In6Addr, SockaddrIn6};
        let six = |last| {
            let mut a = [0; 16];
            a[15] = last;
            SockaddrUnion::from_sin6(&SockaddrIn6 {
                sin6_len: 28,
                sin6_family: AF_INET6,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: In6Addr::new(a),
                sin6_scope_id: 0,
            })
        };
        for (su, unspec, name) in [
            (SockaddrUnion::new(), true, "(unknown address family)"),
            (su(0), true, "0.0.0.0"),
            (su(A), false, "10.0.0.1"),
            (six(0), true, "::"),
            (six(1), false, "::1"),
        ] {
            assert_eq!(ipsp_is_unspecified(&su), unspec, "{name}");
            assert_eq!(std::format!("{}", IpspAddress(&su)), name);
        }
    }

    #[test]
    fn a_new_tag_gives_the_old_one_back() {
        use crate::net::pf::tag::{pf_tag_test_setup, pf_tag2tagname, pf_tagname2tag};
        clock();
        let _tags = pf_tag_test_setup();
        let _t = setup();
        let name = |s: &str| {
            let mut n = [0; sysdefs::net::pfvar::PF_TAG_NAME_SIZE];
            n[..s.len()].copy_from_slice(s.as_bytes());
            n
        };
        let known = |tag| {
            let mut n = name("");
            pf_tag2tagname(tag, &mut n);
            n[0] != 0
        };
        net(|net| {
            let t = tdb_alloc(0);
            let (one, two) = (name("ipsp-test-1"), name("ipsp-test-2"));
            let (one, two) = (pf_tagname2tag(&one, true), pf_tagname2tag(&two, true));
            tdb_set_tag(net, &t, one);
            assert_eq!(t.n.get(net).tdb_tag(), one);
            tdb_set_tag(net, &t, two);
            assert!(
                !known(one) && known(two),
                "the first tag's one user is gone"
            );
            drop(t);
            assert!(!known(two), "and so is the second's");
        });
    }
}
/* </TESTS> */

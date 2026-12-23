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
 * Copyright (c) 2001 Michael Shalayeff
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
 * IN NO EVENT SHALL THE AUTHOR OR HIS RELATIVES BE LIABLE FOR ANY DIRECT,
 * INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF MIND, USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
 * STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING
 * IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF
 * THE POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * Copyright (c) 2008 David Gwynne <dlg@openbsd.org>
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
 * Copyright (c) 2002 Michael Shalayeff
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
 * IN NO EVENT SHALL THE AUTHOR OR HIS RELATIVES BE LIABLE FOR ANY DIRECT,
 * INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF MIND, USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
 * STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING
 * IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF
 * THE POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * Copyright (c) 2009, 2022, 2023 David Gwynne <dlg@openbsd.org>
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
/* </LICENSES> */

/* <CODE> */
//! The pf state table synchronisation interface, `pfsync(4)`: `net/if_pfsync.h` and
//! `net/if_pfsync.c`. Two firewalls that share their traffic keep their state tables equal
//! by telling each other, in protocol 240 datagrams (`IPPROTO_PFSYNC`, TTL 255), what changes
//! in each. The datagrams go out of the sync interface (`ifconfig pfsync0 syncdev em1`) to the
//! sync peer (`syncpeer`), the `224.0.0.240` group unless one is named. A `pfsync0` that comes
//! up asks its peers for all the states they have (a bulk update) and counts itself demoted
//! until it has them.
//!
//! Upstream: sys/net/if_pfsync.h @ 3ce1f3f79392
//! Upstream: sys/net/if_pfsync.c @ 3ce1f3f79392
//! LZ: sys/net/if_pfsync.rs@e8249449d905
//!
//! Status: unwired until N8.7 (decision 59): `bsd`'s copy runs the image, and its
//! `pfsyncattach`, its `inetsw[]` row and its pf's hooks are this module's callers then. Of the
//! C this is the interface itself, the bulk updates it asks for and it answers with, pf's hooks,
//! what it sends of the states and of the IPsec SAs (the slices, with their queues) and the
//! first packets it holds back (`ifconfig pfsync0 defer`); what comes in is
//! `kernel::net::if_pfsync_input`.
//! The wire structures, `struct pfsyncreq` and `struct pfsyncstats` are
//! `sysdefs::net::if_pfsync`'s.
//!
//! ## Deviations
//! - A destroyed interface's softc is not freed (the C frees it, if_pfsync.c:481): the index
//!   map lends it as `&'static`, as enc(4)'s (docs/SCAFFOLDING.md). Its timeout, its hooks and
//!   its multicast membership go back as in the C. Only `vmstat -m`'s `devbuf` shows it.
//! - `kstat(4)` and `carp(4)` are not configured (`NKSTAT` 0, `NCARP` 0), as in LZ: the
//!   slices' kstats and the counters they show (`s_stat_*`), `if_addgroup(ifp, "carp")` and
//!   `carp_group_demote_adj` are not here, nor `sc_sync_if_down`, which only carp reads. A
//!   comment names each demotion where the C makes it.
//! - `SIOCSETPFSYNC` refuses a negative `pfsyncr_maxupdates` with `EINVAL`, as it refuses one
//!   over 255; the C stores it, a limit no count reaches (decision 63; docs/OPENBSD_BUGS.md row
//!   740).
//! - The wait for a bulk update is computed for at least one state a packet, and its count of
//!   packets is unsigned; with an MTU that has no room for a state the C divides by zero, and
//!   with room for one a limit of states over `INT_MAX` is negative (row 741).
//! - A bulk update that ended too late and is asked for again is waited for; in the C a missing
//!   `break` ends the wait at once (row 742). The peers see up to eleven requests, not one
//!   (decision 67).
//! - The bulk request's timeout that finds the request over, or the interface down, does
//!   nothing: it had started and waited for the net lock while the last message came in. The C
//!   panics (row 743).
//! - While the sync interface's detach takes pfsync down, a reference on `pfsync0` keeps
//!   `ifconfig pfsync0 destroy` waiting; the C frees the softc under it (row 744).
//! - The going down of the interface waits for the timeout of each slice; the C waits for one
//!   slice's, for them all (row 749).
//! - A peer's state that is inserted while the interface goes down is one like any other once
//!   it is up again; the C panics at the next packet of it (row 761).
//! - A peer that asks for a state whose end it was just told gets no answer; the C panics (row
//!   762).
//! - A bulk update that a small MTU has no room for is given up with an error counted; the C
//!   panics when there is no room for its start or its end (an MTU under 56), and sends empty
//!   datagrams, 50 a second, for ever when there is none for a state (an MTU under 308; row
//!   760).
//! - A bulk update that found no mbuf for its first packet is over; the C answers no other
//!   until pfsync goes down (row 765).
//! - `pfsync_down` ends the bulk update that is being sent whole: its timeout is not armed
//!   again, and the states it was at are kept by handles until then (row 763).
//! - The end of a bulk update is said once, by the update it is of. In the C the timeout that
//!   finds the update cut short by `pfsync_down`, or ended by another that fitted one packet,
//!   says it too, and the peer takes it that it has all the states (row 768; decision 68).
//! - A bulk update leaves out the states that are not told of (`no-sync`, and pfsync's own) and
//!   those that ended and wait for the purge, as the answer to a peer that asks for one state
//!   does; the C sends every state of the list (row 769; decision 68).
//! - A state that a peer ends, or `pfctl -F states`, while its insert or its update waits to be
//!   sent leaves the queue with it; the C sends the peers a state that is over, which they
//!   refuse (row 920).
//! - The interface's name in a `CLR` message ends in zeroes; in the C, in what the mbuf had
//!   (row 764).
//! - The delete of an SA never waits for a slice ([`pfsync_delete_tdb`]; the C sleeps on
//!   "tdbfree" and marks the SA with `TDBF_PFSYNC_SNAPPED`): the queue holds a reference to
//!   each SA on it. An SA that is deleted is queued no more; in the C a packet that still has
//!   it queues it once more, until its last user goes.
//! - A first packet that waited leaves as it came, its header complete (`IP_RAWOUTPUT`); in
//!   the C `ip_output` writes the header again: another `ip_id`, no fragment offset, and a
//!   length of 20 bytes, so that IP options become payload (row 925).
//! - A first packet that is no packet any more when it is sent goes with its deferral; the C
//!   keeps both, and the state, for ever (row 921).
//! - The timeout of the first packets is armed under the slice's mutex, and `pfsync_down` takes
//!   them off before it stops it, so it is over when the interface is; the C's may be armed
//!   again by the task it waits for, and run on a softc that is freed (row 922).
//! - An outgoing SA's replay counter is sent increased by [`RPL_INCR`], as the C means to and
//!   does not: it marks no SA for it (row 748; decision 68). A peer that takes over numbers its
//!   packets past what was sent since the last message.
//!
//! ## Redesign
//! - `struct pfsync_softc` cast from `if_softc` -> [`Pfsync`], the interface's [`NetDriver`]
//!   itself. What the net lock guards is in its cell ([`PfsyncN`]), what `req_lock` guards in
//!   that lock ([`PfsyncBulkReq`]); the settings that are read with neither are atomics.
//! - `pfsyncif`, an `SMR_PTR` to the softc -> [`PFSYNCIF`], a word that holds a counted record
//!   ([`PfsyncEntry`]), changed under [`PFSYNCIF_LK`] (the C: the kernel lock). The timeout
//!   holds the record too.
//! - `pfsync_down` waits for the readers with a barrier and then for `sc_refs`; the C gives
//!   the word's reference to `smr_call` and waits for both in `refcnt_finalize`.
//! - `sc_template`, an IP header kept in the softc -> [`pfsync_headers`], which makes both
//!   headers of a datagram from the one word that varies, `sc_dst`.
//! - `struct pfsync_slice` -> [`PfsyncSlice`], one element of the softc's array; its mutex
//!   guards the length by value ([`SliceM`]) and is the witness of its queues. The links that a
//!   queue goes by are the state's own (`PfState::sync_list`, `PfState::sync`) and the SA's
//!   (`tdb_sync_entry`, `TdbM::tdb_sync`), as in the C. Its tasks take the slice itself as their
//!   argument, its timeout a record that names it.
//! - `pf_state_ref` and `pf_state_unref` around a queue -> the queue's reference is parked in
//!   the state while it is there and adopted as it leaves ([`pfsync_q_first`]), so that it is
//!   given back once. The last one may go with the slice's mutex held, as in the C: a state's
//!   parts all go back to pools whose mutexes come after it.
//! - `pfsync_qs[]` stays an array of plain functions, one for each queue
//!   (docs/ZERO_UNSAFE.md 0.11).
//! - The writer's loops, one per kind of message -> [`pfsync_slice_msgs`], which counts the
//!   messages it is given a place for and writes their subheader. What `pfsync_q_ins` and
//!   `pfsync_tdb_ins` do to the length -> [`pfsync_slice_grow`], what their opposites do ->
//!   [`pfsync_slice_shrink`].
//! - The beginning that pf's hooks have in common -> [`pfsync_hook`].
//! - `sc_bulk_snd`'s pointers into the state list, which the purge must not free ->
//!   [`PfsyncBulkSnd`], two counted handles inside `snd_lock`; the walk goes on from the first
//!   with the list's own cursor (`PinQueue::span_from`), which checks that it is on the list.
//!   `pfsync_state_in_use` takes that lock shared where the C reads the pointers with none.
//!   `snd_requested` and `snd_again`, which nothing reads, are gone.
//! - The packet of a bulk update, an mbuf whose `m_len` grows -> [`BulkPkt`], a buffer of the
//!   MTU's size with the length of what it says, cut to it when it is sent.
//! - The slice's task reads the address of an SA with no lock; here the SA keeps a copy of what
//!   is sent of it under its own mutex, made when it is queued ([`TdbSync`]).
//! - `struct pfsync_deferral`, on the slice's queue and pointed to by its state -> an item that the
//!   queue owns, inside the slice's mutex; the state's pointer (`PfStateSync::defer`) is a
//!   counted link of it, with which it is taken from the queue's middle in one step
//!   (`OwnedList::take`). `s_deferred` is written under the mutex.
//! - `pfsync_defer`, which `pf_test_rule` gives a packet that `pf_test` then goes on writing ->
//!   [`pfsync_would_defer`], the question, and [`pfsync_defer`], which takes the packet when pf
//!   has done with it. `pfsync_is_up`, which pf asks only for that, is the question's part.
//! - `pf_route` needs the process glue too: [`PFSYNC_ROUTE`], as [`PFSYNC_SUSER`].
//! - `pfsync_bulk_req_evt`'s nested switches -> one `match` over the state and the event;
//!   `PFSYNC_BREQ_EVT_DOWN`, which every state takes and which has no net lock, is
//!   [`pfsync_bulk_req_down`].
//! - `suser(curproc)` needs the process glue's thread: [`pfsyncattach`] publishes the question
//!   ([`PFSYNC_SUSER`]).
//!
//! **Cost against the C**: the same lookups; one small record more for each slice's timeout. A
//! state on a queue costs its reference taken and given back, as in the C, and its message is
//! made beside the datagram and then copied into it (264 bytes at most). An
//! SA that is queued, at most once in a datagram, costs four atomic operations (its reference
//! taken, parked, adopted and given back) and the copy of its address, where the C has the
//! flag and the sleep of its delete. **Lock and spl transitions**: the C's; `pfsync_up` and
//! `pfsync_down` take [`PFSYNCIF_LK`] once each, `pfsync_down` each slice's mutex once (an SA
//! that is deleted meanwhile finds the slice by itself), and the delete of an SA that no slice
//! ever had takes its own mutex and nothing else. Each packet of a bulk update after the first
//! takes `pfs_mtx` once, to go on from its cursor (the C reads the link with the list's other
//! lock alone); the purge takes `snd_lock` shared once for each state that it frees while
//! pfsync is up. The states that a bulk update leaves out cost a look each before its packet
//! goes, all of them in one hold of the locks if there is nothing else to send. The first packet
//! of a bulk update is sent after the locks of the state list are let go, not before. A first
//! packet that waits costs the C's one hold of the slice's mutex to come and one to go; its
//! task arms its timeout inside that hold, the one time the mutex is over the wheel's in it, as
//! `pfsync_defer` does.

use core::any::Any;
use core::cmp::Ordering as CmpOrdering;
use core::mem::{offset_of, size_of};
use core::pin::Pin;
use core::sync::atomic::Ordering;

use hal::cpu::intr::{IPL_MPFLOOR, IPL_NONE, IPL_SOFTNET};
use hal::ds::owned::{OwnedEntry, OwnedList};
use hal::ds::pinlist::PinList;
use hal::ds::pinqueue::Span;
use hal::mem::malloc::{M_CANFAIL, M_WAITOK, MArc, MBox};
use hal::mem::pod;
use hal::mem::pool::{AnyArc, BoxPool, PR_NOWAIT, PoolArc, PoolBox};
use hal::sync::mutex::{Mutexed, MutexedGuard};
use hal::sync::netlock::{self, NetHeld};
use hal::sync::once::OnceStatic;
use hal::sync::percpu::Counters;
use hal::sync::refcnt::Refcnt;
use hal::sync::rwlock::{Guarded, Rwlocked, Witness};
use hal::sync::slot::LoanSlot;
use hal::sync::smr::{self, SmrArcLink, SmrArcWord, SmrCounted};
use hal::user::{UserPtr, bytes_of};
use sysdefs::base::endian::{htobe64, htons};
use sysdefs::base::errno::Errno;
use sysdefs::net::bpf::{BPF_DIRECTION_OUT, DLT_PFSYNC};
use sysdefs::net::if_::{
    IFF_DEBUG, IFF_MULTICAST, IFF_RUNNING, IFF_UP, IFNAMSIZ, IFT_PFSYNC, IFXF_CLONED, IFXF_MPSAFE,
    IfParent, Ifreq, link_state_is_up,
};
use sysdefs::net::if_pfsync::{
    PFSYNC_ACT_BUS, PFSYNC_ACT_CLR, PFSYNC_ACT_DEL_C, PFSYNC_ACT_INS, PFSYNC_ACT_INS_ACK,
    PFSYNC_ACT_TDB, PFSYNC_ACT_UPD, PFSYNC_ACT_UPD_C, PFSYNC_ACT_UPD_REQ, PFSYNC_BUS_END,
    PFSYNC_BUS_START, PFSYNC_DFLTTL, PFSYNC_HDRLEN, PFSYNC_VERSION, PFSYNCCTL_STATS, PfsyncBus,
    PfsyncClr, PfsyncDelC, PfsyncHeader, PfsyncInsAck, PfsyncSubhBus, PfsyncSubhClr,
    PfsyncSubheader, PfsyncTdb, PfsyncUpdC, PfsyncUpdReq, Pfsyncreq, Pfsyncstats,
};
use sysdefs::net::mbuf::MT_DATA;
use sysdefs::net::pfvar::{
    PF_LIMIT_STATES, PF_PASS, PF_ROUTETO, PF_SK_WIRE, PFSTATE_ACK, PFSTATE_NOSYNC, PFTM_MAX,
    PfsyncState,
};
use sysdefs::net::socket::{AF_INET, AF_INET6};
use sysdefs::net::sockio::{
    SIOCDIFPARENT, SIOCGETPFSYNC, SIOCGIFPARENT, SIOCSETPFSYNC, SIOCSIFADDR, SIOCSIFFLAGS,
    SIOCSIFMTU, SIOCSIFPARENT,
};
use sysdefs::netinet::if_ether::ETHERMTU;
use sysdefs::netinet::in_::{
    INADDR_ANY, INADDR_BROADCAST, INADDR_PFSYNC_GROUP, IPPROTO_PFSYNC, IPPROTO_TCP, InAddr,
    in_multicast,
};
use sysdefs::netinet::ip::{IP_DF, IPTOS_LOWDELAY, IPVERSION, Ip};
use sysdefs::netinet::ip_ipsp::{SockaddrUnion, TDBF_DELETED, TDBF_PFSYNC, TDBF_PFSYNC_RPL};

use crate::assert::{kassert, kpanic};
use crate::base::prf::{Str, printf};
use crate::base::sysctl::{SysctlReq, rdstruct};
use crate::base::task::{Task, Taskq, task_add, task_del};
use crate::net::bpf::{bpf_mtap, bpfattach};
use crate::net::if_::{
    IfRef, M_DEVBUF, clone_name, if_alloc_sadl, if_attach, if_clone_attach, if_counters_alloc,
    if_detach, if_detachhook_add, if_detachhook_del, if_down, if_linkstatehook_add,
    if_linkstatehook_del, net_tq, net_tq_barriers, unhandled_af,
};
use crate::net::if_var::{
    AtomicCell, Cloner, IfCounters, Ifnet, NetDriver, counters_inc, counters_pkt,
};
use crate::net::ifq::{Ifqueue, ifq_purge};
use crate::net::mbuf::{
    M_BCAST, M_DONTWAIT, M_MCAST, MAX_LINKHDR, MHLEN, Mbuf, MbufBox, MbufQueue, PF_TAG_GENERATED,
    m_align, m_gethdr, m_prepend, mclgetl, ml_dequeue, ml_empty, mq_delist, mq_enqueue, mq_purge,
};
use crate::net::pf::export::{
    PFSYNC_SI_IOCTL, PFSYNC_SI_PFSYNC, pf_state_export, pf_state_peer_hton,
};
use crate::net::pf::hdr::pf_setup_pdesc;
use crate::net::pf::link::PfInp;
use crate::net::pf::pd::PfPdesc;
use crate::net::pf::pf_test::pf_route_state;
use crate::net::pf::pfvar::{PF_POOL_LIMITS, PF_STATUS, cstr, made};
use crate::net::pf::pfvar_priv::{
    PF_STATE_LIST, PF_STATE_LIST_MTX, PF_STATE_LIST_RWL, PfState, PfStateKeyRef, PfStateQueue,
    PfStateRef, PfStateSyncQueue,
};
use crate::net::proto::SockaddrView;
use crate::net::route::Rtentry;
use crate::netinet::in_::{in_addmulti, in_delmulti};
use crate::netinet::in_var::InMulti;
use crate::netinet::ip_id::ip_randomid;
use crate::netinet::ip_ipsp::{Tdb, TdbGuard, TdbSyncQ};
use crate::netinet::ip_output::ip_output;
use crate::netinet::ip_var::{IP_RAWOUTPUT, IpMoptions};
use crate::netinet6::ip6_output::ip6_output;
use crate::proc::{ProcGlue, suser};
use crate::time::tc::{getnsecuptime, getuptime};
use crate::time::timeout::{KCLOCK_NONE, TIMEOUT_PROC, Timeout};

/// `enum pfsync_counters`: the indices of [`PFSYNC_COUNTERS`].
#[repr(usize)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PfsyncCounters {
    /// `pfsyncs_ipackets`.
    PfsyncsIpackets,
    /// `pfsyncs_ipackets6`.
    PfsyncsIpackets6,
    /// `pfsyncs_badif`.
    PfsyncsBadif,
    /// `pfsyncs_badttl`.
    PfsyncsBadttl,
    /// `pfsyncs_hdrops`.
    PfsyncsHdrops,
    /// `pfsyncs_badver`.
    PfsyncsBadver,
    /// `pfsyncs_badact`.
    PfsyncsBadact,
    /// `pfsyncs_badlen`.
    PfsyncsBadlen,
    /// `pfsyncs_badauth`.
    PfsyncsBadauth,
    /// `pfsyncs_stale`.
    PfsyncsStale,
    /// `pfsyncs_badval`.
    PfsyncsBadval,
    /// `pfsyncs_badstate`.
    PfsyncsBadstate,
    /// `pfsyncs_opackets`.
    PfsyncsOpackets,
    /// `pfsyncs_opackets6`.
    PfsyncsOpackets6,
    /// `pfsyncs_onomem`.
    PfsyncsOnomem,
    /// `pfsyncs_oerrors`.
    PfsyncsOerrors,
    /// `pfsyncs_ncounters`.
    PfsyncsNcounters,
}

/// `pfsyncs_ncounters`.
pub const PFSYNCS_NCOUNTERS: usize = PfsyncCounters::PfsyncsNcounters as usize;

const _: () = assert!(size_of::<Pfsyncstats>() == PFSYNCS_NCOUNTERS * size_of::<u64>());

/// `PFSYNC_MINPKT`: the length of a datagram that says nothing, its two headers.
pub(super) const PFSYNC_MINPKT: usize = size_of::<Ip>() + size_of::<PfsyncHeader>();

/// `PFSYNC_S_IACK`: of the states a peer inserted, which wants to know that they are here.
pub const PFSYNC_S_IACK: u8 = 0x00;
/// `PFSYNC_S_UPD_C`: of the states that changed.
pub const PFSYNC_S_UPD_C: u8 = 0x01;
/// `PFSYNC_S_DEL`: of the states that ended.
pub const PFSYNC_S_DEL: u8 = 0x02;
/// `PFSYNC_S_INS`: of the new states.
pub const PFSYNC_S_INS: u8 = 0x03;
/// `PFSYNC_S_UPD`: of the states a peer asked for.
pub const PFSYNC_S_UPD: u8 = 0x04;
/// `PFSYNC_S_COUNT`: how many queues of states a slice has.
pub const PFSYNC_S_COUNT: usize = 0x05;

/// `PFSYNC_S_NONE`: on no queue.
pub const PFSYNC_S_NONE: u8 = 0xd0;
/// `PFSYNC_S_SYNC`: being inserted by a peer that waits for the acknowledgement.
pub const PFSYNC_S_SYNC: u8 = 0xd1;
/// `PFSYNC_S_PFSYNC`: being inserted by a peer.
pub const PFSYNC_S_PFSYNC: u8 = 0xd2;
/// `PFSYNC_S_DEAD`: never told of (again): not synchronised, or its end was sent.
pub const PFSYNC_S_DEAD: u8 = 0xde;

/// `struct pfsync_q`: what the states of a queue are sent as.
struct PfsyncQ {
    /// `write`: a state as its message says it.
    write: fn(&PfState, &mut [u8]),
    /// `len`: how long the message is.
    len: usize,
    /// `action`.
    action: u8,
}

/// `pfsync_qs[]`: one of these for every `PFSYNC_S_` that is a queue.
static PFSYNC_QS: [PfsyncQ; PFSYNC_S_COUNT] = [
    PfsyncQ {
        write: pfsync_out_iack,
        len: size_of::<PfsyncInsAck>(),
        action: PFSYNC_ACT_INS_ACK,
    },
    PfsyncQ {
        write: pfsync_out_upd_c,
        len: size_of::<PfsyncUpdC>(),
        action: PFSYNC_ACT_UPD_C,
    },
    PfsyncQ {
        write: pfsync_out_del,
        len: size_of::<PfsyncDelC>(),
        action: PFSYNC_ACT_DEL_C,
    },
    PfsyncQ {
        write: pfsync_out_state,
        len: size_of::<PfsyncState>(),
        action: PFSYNC_ACT_INS,
    },
    PfsyncQ {
        write: pfsync_out_state,
        len: size_of::<PfsyncState>(),
        action: PFSYNC_ACT_UPD,
    },
];

/// `PFSYNC_BULK_SND_IVAL_MS`: how long a peer waits between two packets of a bulk update.
const PFSYNC_BULK_SND_IVAL_MS: u32 = 20;

/// `PFSYNC_SLICE_BITS`.
const PFSYNC_SLICE_BITS: u32 = 1;

/// `PFSYNC_NSLICES`: into how many slices the changes are divided.
const PFSYNC_NSLICES: usize = 1 << PFSYNC_SLICE_BITS;

/// How many full datagrams of a slice wait for its softnet.
const PFSYNC_SENDQ_LEN: u32 = 16;

/// `RPL_INCR`: what the replay counter of an outgoing SA is sent increased by.
const RPL_INCR: u64 = 16384;

/// `PFSYNC_DEFER_NSEC`: how long a state's first packet waits for a peer, in nanoseconds.
const PFSYNC_DEFER_NSEC: u64 = 20_000_000;

/// `PFSYNC_DEFER_LIMIT`: how many of them wait in a slice; at more the oldest go at once.
const PFSYNC_DEFER_LIMIT: u32 = 128;

/// `PFSYNC_MAX_BULKTRIES`: how many times a bulk update is asked for.
const PFSYNC_MAX_BULKTRIES: u32 = 12;

/// `enum pfsync_bulk_req_state`: how far the bulk update this machine asked for has come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PfsyncBulkReqState {
    /// `PFSYNC_BREQ_S_NONE`: the interface is down.
    None,
    /// `PFSYNC_BREQ_S_START`: up, and waiting for the sync interface's link.
    Start,
    /// `PFSYNC_BREQ_S_SENT`: asked for.
    Sent,
    /// `PFSYNC_BREQ_S_BULK`: coming in.
    Bulk,
    /// `PFSYNC_BREQ_S_DONE`: over, or given up.
    Done,
}

/// `pfsync_bulk_req_state_names`.
const PFSYNC_BULK_REQ_STATE_NAMES: [&str; 5] = ["none", "start", "sent", "bulk", "done"];

/// `enum pfsync_bulk_req_event`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PfsyncBulkReqEvent {
    /// `PFSYNC_BREQ_EVT_UP`: the interface came up.
    Up,
    /// `PFSYNC_BREQ_EVT_DOWN`: it went down ([`pfsync_bulk_req_down`]).
    Down,
    /// `PFSYNC_BREQ_EVT_TMO`: `req_tmo` ran out.
    Tmo,
    /// `PFSYNC_BREQ_EVT_LINK`: the sync interface has its link.
    Link,
    /// `PFSYNC_BREQ_EVT_BUS_START`: a peer says that it starts.
    BusStart,
    /// `PFSYNC_BREQ_EVT_BUS_END`: a peer says that it has sent them all.
    BusEnd,
}

/// `pfsync_bulk_req_event_names`.
const PFSYNC_BULK_REQ_EVENT_NAMES: [&str; 6] =
    ["up", "down", "timeout", "link", "bus-start", "bus-end"];

/// `sc_bulk_req`: what its `req_lock` guards.
struct PfsyncBulkReq {
    /// `req_state`.
    state: PfsyncBulkReqState,
    /// `req_tries`: how many times the request timed out.
    tries: u32,
    /// `req_demoted`: this machine counts as demoted, since it lacks states.
    demoted: bool,
}

/// `sc_bulk_snd`: the bulk update a peer asked for, what its `snd_lock` guards: where in the
/// state list it is. The purge leaves both states on the list ([`pfsync_state_in_use`]).
struct PfsyncBulkSnd {
    /// `snd_next`: the state the next packet starts with; `None` when they are all sent.
    next: Option<PfStateRef>,
    /// `snd_tail`: the last state of the update, the list's last when it began; `None` when
    /// none is under way.
    tail: Option<PfStateRef>,
}

/// `struct pfsync_deferral`: a new state's first packet, held back until the peers know the
/// state, since the answer to it may come to one of them.
#[allow(
    clippy::struct_field_names,
    reason = "the fields keep the C struct pfsync_deferral's pd_* names so the C can be grepped"
)]
pub(crate) struct PfsyncDeferral {
    /// `pd_entry`.
    pd_entry: OwnedEntry<PfsyncDeferral>,
    /// `pd_st`: the state, which points back here (`PfStateSync::defer`) while this is on a
    /// slice.
    pd_st: PfStateRef,
    /// `pd_m`: the packet, taken when it is sent.
    pd_m: LoanSlot<Option<MbufBox>>,
    /// `pd_deadline`: the uptime at which it goes in any case, in nanoseconds.
    pd_deadline: AtomicCell<u64>,
}

hal::owned_adapter!(
    /// `struct pfsync_deferrals`, by `pd_entry`: a queue, in the order they came.
    pub(crate) PfsyncDeferrals: PfsyncDeferral, pd_entry, |_, _| CmpOrdering::Equal
);

/// What `s_mtx` guards of a slice, besides its queues.
struct SliceM {
    /// `s_len`: the length of the datagram that what is queued makes, its headers included.
    s_len: usize,
    /// `s_deferrals`: the packets that wait, the oldest first.
    s_deferrals: OwnedList<PfsyncDeferrals>,
}

/// `mtx_enter(&s->s_mtx)`.
type SliceGuard<'a> = MutexedGuard<'a, SliceM>;

/// `struct pfsync_slice`: the changes on their way to the peers, which leave as one datagram
/// when it is full, a second after the first of them, or when something in it changed
/// `sc_maxupdates` times. Each slice has its lock, so that CPUs that work for different
/// connections do not meet.
#[allow(
    clippy::struct_field_names,
    reason = "the fields keep the C struct pfsync_slice's s_* names so the C can be grepped"
)]
pub(crate) struct PfsyncSlice {
    /// `s_pfsync`: the interface it is of.
    s_pfsync: OnceStatic<&'static Pfsync>,
    /// `s_mtx`.
    s_mtx: Mutexed<SliceM>,
    /// \[`s_mtx`\] `s_qs`: the states of each kind of message, with a reference to each.
    s_qs: [PinList<PfStateSyncQueue>; PFSYNC_S_COUNT],
    /// \[`s_mtx`\] `s_tdb_q`: the SAs whose counters changed, with a reference to each.
    s_tdb_q: PinList<TdbSyncQ>,
    /// `s_softnet`: the softnet its tasks run on.
    s_softnet: OnceStatic<&'static Taskq>,
    /// `s_task`: the datagram written and sent.
    s_task: Task,
    /// `s_tmo`: `s_task`, a second after the first change.
    s_tmo: Timeout,
    /// `s_sendq`: the datagrams written because they were full.
    s_sendq: MbufQueue,
    /// `s_send`: they are sent.
    s_send: Task,
    /// `s_deferred`: how many packets wait on `s_deferrals`. Written under `s_mtx`, read by the
    /// timeout without.
    s_deferred: AtomicCell<u32>,
    /// `s_deferrals_task`: the ones that waited long enough are sent.
    s_deferrals_task: Task,
    /// `s_deferrals_tmo`: `s_deferrals_task`, when the first of them has.
    s_deferrals_tmo: Timeout,
}

impl PfsyncSlice {
    /// A slice of no interface, with nothing queued.
    const fn new() -> Self {
        Self {
            s_pfsync: OnceStatic::new(),
            s_mtx: Mutexed::new(
                IPL_SOFTNET,
                SliceM {
                    s_len: PFSYNC_MINPKT,
                    s_deferrals: OwnedList::new(),
                },
            ),
            s_qs: [const { PinList::new() }; PFSYNC_S_COUNT],
            s_tdb_q: PinList::new(),
            s_softnet: OnceStatic::new(),
            s_task: Task::unset(),
            s_tmo: Timeout::unset(),
            s_sendq: MbufQueue::new(PFSYNC_SENDQ_LEN, IPL_SOFTNET),
            s_send: Task::unset(),
            s_deferred: AtomicCell::new(),
            s_deferrals_task: Task::unset(),
            s_deferrals_tmo: Timeout::unset(),
        }
    }

    /// `s_pfsync`.
    fn sc(&self) -> &'static Pfsync {
        match self.s_pfsync.get() {
            Some(sc) => sc,
            None => kpanic(format_args!("pfsync: a slice of no interface")),
        }
    }

    /// `s_softnet`.
    fn softnet(&self) -> &'static Taskq {
        match self.s_softnet.get() {
            Some(tq) => tq,
            None => kpanic(format_args!("pfsync: a slice on no softnet")),
        }
    }
}

/// What a slice's timeout holds.
struct SliceArg {
    /// The slice.
    s: &'static PfsyncSlice,
}

/// What the slice's task sends of an SA that a packet does not change: the writer has no net
/// lock, under which PF_KEY may change the destination, so the SA keeps this copy under its
/// own mutex (`TdbM::tdb_sync`). `tdb_readdress` keeps `dst` right.
pub(crate) struct TdbSync {
    /// The slice that queued it last.
    s: &'static PfsyncSlice,
    /// `tdb_spi`.
    spi: u32,
    /// `tdb_dst`.
    pub(crate) dst: SockaddrUnion,
    /// `tdb_sproto`.
    sproto: u8,
}

/// What the net lock guards of a [`Pfsync`].
struct PfsyncN {
    /// `sc_dead`: being destroyed; it never comes up again.
    dead: bool,
    /// `sc_up`: from the start of [`pfsync_up`] to the end of [`pfsync_down`], which lets the
    /// net lock go in between.
    up: bool,
    /// `sc_syncpeer`.
    syncpeer: InAddr,
    /// `sc_inm`: the membership of the sync peer's group, on the sync interface.
    inm: Option<MArc<InMulti>>,
}

/// `struct pfsync_softc`: the pfsync interface, its own driver.
#[allow(
    clippy::struct_field_names,
    reason = "the fields keep the C struct pfsync_softc's sc_* names so the C can be grepped"
)]
pub struct Pfsync {
    /// `sc_if`.
    pub(super) sc_if: Ifnet,
    /// `sc_dead`, `sc_up`, `sc_syncpeer`, `sc_inm`.
    sc_n: Guarded<PfsyncN>,
    /// `sc_maxupdates`: after how many changes of a state or of an SA they are sent at once.
    sc_maxupdates: AtomicCell<u32>,
    /// `sc_defer`: whether a state's first packet waits until the peers know the state.
    sc_defer: AtomicCell<i32>,
    /// `sc_sync_ifidx`: the sync interface, 0 for none.
    pub(super) sc_sync_ifidx: AtomicCell<u32>,
    /// `sc_template`'s `ip_dst`, the only part of it that varies: the sync peer the interface
    /// came up with.
    sc_dst: AtomicCell<u32>,
    /// `sc_refs`: one while `IFF_RUNNING`, and one per datagram that is being read.
    pub(super) sc_refs: Refcnt,
    /// `sc_ltask`: the sync interface's link state hook.
    sc_ltask: Task,
    /// `sc_dtask`: its detach hook.
    sc_dtask: Task,
    /// `sc_bulk_req`.
    sc_bulk_req: Rwlocked<PfsyncBulkReq>,
    /// `sc_bulk_req.req_tmo`.
    req_tmo: Timeout,
    /// `sc_bulk_snd`.
    sc_bulk_snd: Rwlocked<PfsyncBulkSnd>,
    /// `sc_bulk_snd.snd_tmo`.
    snd_tmo: Timeout,
    /// `sc_slices`.
    sc_slices: [PfsyncSlice; PFSYNC_NSLICES],
    /// The record [`PFSYNCIF`] holds while the interface runs, made once.
    entry: OnceStatic<MArc<PfsyncEntry>>,
}

impl Pfsync {
    /// `pfsync_clone_create`'s zeroed softc, its locks made.
    const fn new() -> Self {
        Self {
            sc_if: Ifnet::new(),
            sc_n: Guarded::new_net(PfsyncN {
                dead: false,
                up: false,
                syncpeer: InAddr {
                    s_addr: INADDR_PFSYNC_GROUP,
                },
                inm: None,
            }),
            sc_maxupdates: AtomicCell::new(),
            sc_defer: AtomicCell::new(),
            sc_sync_ifidx: AtomicCell::new(),
            sc_dst: AtomicCell::new(),
            sc_refs: Refcnt::new(),
            sc_ltask: Task::unset(),
            sc_dtask: Task::unset(),
            sc_bulk_req: Rwlocked::new(
                "pfsyncbreq",
                PfsyncBulkReq {
                    state: PfsyncBulkReqState::None,
                    tries: 0,
                    demoted: false,
                },
            ),
            req_tmo: Timeout::unset(),
            sc_bulk_snd: Rwlocked::new(
                "pfsyncbsnd",
                PfsyncBulkSnd {
                    next: None,
                    tail: None,
                },
            ),
            snd_tmo: Timeout::unset(),
            sc_slices: [const { PfsyncSlice::new() }; PFSYNC_NSLICES],
            entry: OnceStatic::new(),
        }
    }

    /// Whether the interface synchronises (`IFF_RUNNING`).
    #[inline]
    fn running(&self) -> bool {
        self.sc_if.if_flags.get() & IFF_RUNNING != 0
    }
}

/// What [`PFSYNCIF`] and the timeouts hold of an interface.
pub(super) struct PfsyncEntry {
    /// The interface.
    pub(super) sc: &'static Pfsync,
    /// The record's retirement link.
    smr: SmrArcLink,
}

impl SmrCounted for PfsyncEntry {
    fn smr_link(&self) -> &SmrArcLink {
        &self.smr
    }
}

/// `struct if_clone pfsync_cloner`: the `pfsync` cloner.
pub struct PfsyncCloner;

/// `pfsync_cloner`.
pub static PFSYNC_CLONER: PfsyncCloner = PfsyncCloner;

/// `pfsyncif`: the interface while it runs.
pub(super) static PFSYNCIF: SmrArcWord<PfsyncEntry, MArc<PfsyncEntry>> = SmrArcWord::new();

/// Who may change [`PFSYNCIF`] (the C: who holds the kernel lock).
static PFSYNCIF_LK: Mutexed<()> = Mutexed::new(IPL_NONE, ());

/// `pfsynccounters`.
pub static PFSYNC_COUNTERS: Counters<PFSYNCS_NCOUNTERS> = Counters::new();

/// `pfsync_deferrals_pool`, made with the first interface.
pub(crate) static PFSYNC_DEFERRALS_POOL: BoxPool<PfsyncDeferral> = BoxPool::new();

/// `pf_route` or `pf_route6`, by the packet's family: the packet of a `route-to` state on its
/// way.
pub type PfsyncRouteFn = fn(&mut PfPdesc<'_>, &PfState, &NetHeld<'_>);

/// The [`PfsyncRouteFn`] of the kernel's process glue, which pf's functions are generic over, once
/// [`pfsyncattach`] has run. Read by [`pfsync_route`].
static PFSYNC_ROUTE: OnceStatic<PfsyncRouteFn> = OnceStatic::new();

/// `suser(curproc)`, whose thread is the process glue's, once [`pfsyncattach`] has run.
static PFSYNC_SUSER: OnceStatic<fn() -> Result<(), Errno>> = OnceStatic::new();

/// `pfsyncstat_inc(c)`.
#[inline]
pub(super) fn pfsyncstat_inc(c: PfsyncCounters) {
    PFSYNC_COUNTERS.inc(c as usize);
}

/// `suser(curproc)`.
fn suser_curproc<G: ProcGlue>() -> Result<(), Errno> {
    G::with_curproc(|p| p.map_or(Err(Errno::EPERM), suser))
}

/// `pfsyncattach(npfsync)`: the pseudo-device's attach: the cloner registered.
///
/// `I`: the pcb that a packet of a socket names, for pf_route.
pub fn pfsyncattach<G: ProcGlue, I: PfInp>(_npfsync: i32) {
    let _ = PFSYNC_SUSER.set(suser_curproc::<G>);
    let _ = PFSYNC_ROUTE.set(pf_route_state::<G, I>);
    if_clone_attach(&PFSYNC_CLONER);
}

impl Cloner for PfsyncCloner {
    fn name(&self) -> &'static [u8] {
        b"pfsync"
    }

    fn create(&'static self, unit: i32) -> Result<(), Errno> {
        pfsync_clone_create(unit)
    }

    fn has_destroy(&self) -> bool {
        true
    }

    fn destroy(&self, ifp: &'static Ifnet) -> Result<(), Errno> {
        pfsync_clone_destroy(ifp);
        Ok(())
    }
}

impl NetDriver for Pfsync {
    /// `pfsync_output`: drop packet.
    fn output(
        &self,
        _ifp: &'static Ifnet,
        m: MbufBox,
        _dst: SockaddrView<'_>,
        _rt: Option<&Rtentry>,
    ) -> Result<(), Errno> {
        drop(m);
        Err(Errno::EAFNOSUPPORT)
    }

    /// `pfsync_start`: nothing is sent through the queue.
    fn qstart(&self, ifq: &'static Ifqueue) {
        let _ = ifq_purge(ifq);
    }

    fn ioctl(&self, ifp: &'static Ifnet, cmd: u64, data: &mut [u8]) -> Result<(), Errno> {
        pfsync_ioctl(pfsync_of(ifp), cmd, data)
    }

    fn as_any(&self) -> Option<&(dyn Any + Send + Sync)> {
        Some(self)
    }
}

/// `ifp->if_softc` of a pfsync interface: the [`Pfsync`] its driver is. `panic(9)` for an
/// interface of another driver (the C's cast would read another softc).
fn pfsync_of(ifp: &Ifnet) -> &'static Pfsync {
    let sc = ifp
        .if_driver
        .get()
        .and_then(|d| (**d).as_any())
        .and_then(|a| a.downcast_ref::<Pfsync>());
    match sc {
        Some(sc) => sc,
        None => ifp
            .if_xname
            .with_str(|n| kpanic(format_args!("{}: not a pfsync interface", Str(n)))),
    }
}

/// The interface a hook's or a task's argument is. `panic(9)` for anything else.
fn pfsync_arg(arg: &'static (dyn Any + Send + Sync)) -> &'static Pfsync {
    match arg.downcast_ref::<Pfsync>() {
        Some(sc) => sc,
        None => kpanic(format_args!("pfsync: a task of another driver")),
    }
}

/// `pfsync_clone_create(ifc, unit)`: `pfsync0`, the only one, made and attached.
fn pfsync_clone_create(unit: i32) -> Result<(), Errno> {
    if unit != 0 {
        return Err(Errno::ENXIO);
    }

    made(PFSYNC_DEFERRALS_POOL.init(IPL_MPFLOOR, 0, "pfdefer"))?;

    let sc = MBox::new(M_DEVBUF, M_WAITOK | M_CANFAIL, Pfsync::new()).ok_or(Errno::ENOMEM)?;
    // Leaked: the deviation in the module's docs.
    let sc: &'static Pfsync = MBox::leak(sc);
    let entry = PfsyncEntry {
        sc,
        smr: SmrArcLink::new(),
    };
    let Some(entry) = MArc::new(M_DEVBUF, M_WAITOK, entry) else {
        kpanic(format_args!("pfsync_clone_create: out of memory"));
    };

    // sc_refs is "owned" by IFF_RUNNING

    sc.sc_maxupdates.set(128);

    sc.sc_ltask.set_ref(pfsync_syncif_link, sc);
    sc.sc_dtask.set_ref(pfsync_syncif_detach, sc);

    // need process context to take net lock to call ip_output
    sc.req_tmo.set_shared(
        pfsync_bulk_req_tmo,
        MArc::erase(entry.clone()),
        KCLOCK_NONE,
        TIMEOUT_PROC,
    );
    // need process context to take net lock to call ip_output
    sc.snd_tmo.set_shared(
        pfsync_bulk_snd_tmo,
        MArc::erase(entry.clone()),
        KCLOCK_NONE,
        TIMEOUT_PROC,
    );
    let _ = sc.entry.set(entry);

    let ifp = &sc.sc_if;
    ifp.if_xname.set(clone_name(PFSYNC_CLONER.name(), 0));
    // if_softc, if_ioctl, if_output, if_qstart: the driver's.
    if ifp.if_driver.set(sc).is_err() {
        kpanic(format_args!(
            "pfsync_clone_create: a fresh interface with a driver"
        ));
    }
    ifp.if_type.set(IFT_PFSYNC);
    ifp.if_hdrlen.set(PFSYNC_HDRLEN as u8);
    ifp.if_mtu.set(ETHERMTU as u32);
    ifp.if_xflags.set(IFXF_CLONED | IFXF_MPSAFE);

    for (i, s) in sc.sc_slices.iter().enumerate() {
        pfsync_slice_init(sc, s, i as u32);
    }

    if_counters_alloc(ifp);
    if_attach(ifp);
    if_alloc_sadl(ifp);

    // NCARP > 0: if_addgroup(ifp, "carp"): not configured.

    bpfattach(&ifp.if_bpf, ifp, DLT_PFSYNC, PFSYNC_HDRLEN as u32);

    Ok(())
}

/// The part of `pfsync_clone_create` that makes slice `i`.
fn pfsync_slice_init(sc: &'static Pfsync, s: &'static PfsyncSlice, i: u32) {
    let _ = s.s_pfsync.set(sc);
    match net_tq(i) {
        Some(tq) => {
            let _ = s.s_softnet.set(tq);
        }
        None => kpanic(format_args!("pfsync_clone_create: no softnet")),
    }

    let Some(arg) = MArc::new(M_DEVBUF, M_WAITOK, SliceArg { s }) else {
        kpanic(format_args!("pfsync_clone_create: out of memory"));
    };
    let arg = MArc::erase(arg);
    s.s_tmo
        .set_shared(pfsync_slice_tmo, arg.clone(), KCLOCK_NONE, 0);
    s.s_task.set_ref(pfsync_slice_task, s);
    s.s_send.set_ref(pfsync_slice_sendq, s);
    s.s_deferrals_tmo
        .set_shared(pfsync_deferrals_tmo, arg, KCLOCK_NONE, 0);
    s.s_deferrals_task.set_ref(pfsync_deferrals_task, s);
}

/// `pfsync_clone_destroy(ifp)`: taken down if it runs, and detached.
fn pfsync_clone_destroy(ifp: &'static Ifnet) {
    let sc = pfsync_of(ifp);

    netlock::lock();
    netlock::lend_detached(|net| sc.sc_n.get_mut(&mut net.writer()).dead = true);
    if sc.running() {
        pfsync_down(sc);
    }
    netlock::unlock();

    if_detach(ifp);

    // free(sc, M_DEVBUF, sizeof(*sc)): kept (the module's deviations).
    sc.req_tmo.clear();
    sc.snd_tmo.clear();
    for s in &sc.sc_slices {
        s.s_tmo.clear();
        s.s_deferrals_tmo.clear();
    }
}

/// `pfsync_dprintf(sc, fmt, ...)`: a line on the console with `ifconfig pfsync0 debug`.
fn pfsync_dprintf(sc: &Pfsync, args: core::fmt::Arguments<'_>) {
    let ifp = &sc.sc_if;

    if ifp.if_flags.get() & IFF_DEBUG == 0 {
        return;
    }

    ifp.if_xname
        .with_str(|n| printf(format_args!("{}: {args}\n", Str(n))));
}

/// `pfsync_syncif_link(arg)`: the link state hook of the sync interface, called with the net
/// lock taken detached (`if_linkstate_task`).
fn pfsync_syncif_link(arg: &'static (dyn Any + Send + Sync)) {
    let sc = pfsync_arg(arg);
    netlock::lend_detached(|net| pfsync_syncif_check(sc, net));
}

/// The body of `pfsync_syncif_link`: the bulk update is asked for once the link is up.
fn pfsync_syncif_check(sc: &'static Pfsync, net: &NetHeld<'_>) {
    let ifp0 = IfRef::get(sc.sc_sync_ifidx.get());
    if ifp0.is_some_and(|ifp0| link_state_is_up(ifp0.if_link_state.get())) {
        pfsync_bulk_req_evt(sc, PfsyncBulkReqEvent::Link, net);
    }

    // NCARP > 0: carp_group_demote_adj(.., sync_if_down ? 1 : -1, "pfsync link"): not
    // configured.
}

/// `pfsync_syncif_detach(arg)`: the detach hook of the sync interface, called with the net
/// lock taken detached (`if_deactivate`), which `pfsync_down` lets go for a while.
fn pfsync_syncif_detach(arg: &'static (dyn Any + Send + Sync)) {
    let sc = pfsync_arg(arg);
    let ifp = &sc.sc_if;

    if sc.running() {
        // Until this is done a destroy of the interface waits, in if_detach (row 744).
        let _busy = IfRef::get(ifp.if_index.get());
        pfsync_down(sc);
        netlock::lend_detached(|net| if_down(ifp, net));
    }

    sc.sc_sync_ifidx.set(0);
}

/// `pfsync_ioctl(ifp, cmd, data)`. Called with the kernel lock and the net lock held, the
/// latter detached (`ifioctl`): bringing the interface down lets it go for a while.
fn pfsync_ioctl(sc: &'static Pfsync, cmd: u64, data: &mut [u8]) -> Result<(), Errno> {
    let r = match cmd {
        SIOCSIFADDR => Err(Errno::EOPNOTSUPP),

        SIOCSIFFLAGS => match (sc.sc_if.if_flags.get() & IFF_UP != 0, sc.running()) {
            (true, false) => netlock::lend_detached(|net| pfsync_up(sc, net)),
            (true, true) => Err(Errno::ENETRESET),
            (false, true) => {
                pfsync_down(sc);
                Ok(())
            }
            // The C's initial value.
            (false, false) => Err(Errno::ENOTTY),
        },

        SIOCSIFMTU => ifreq(data).and_then(|ifr| pfsync_set_mtu(sc, ifr.ifr_mtu() as u32)),

        SIOCSIFPARENT => if_parent(data).and_then(|p| pfsync_set_parent(sc, &p)),
        SIOCGIFPARENT => pfsync_get_parent(sc, data),
        SIOCDIFPARENT => pfsync_del_parent(sc),

        SIOCSETPFSYNC => ifreq(data).and_then(|ifr| pfsync_set_ioc(sc, &ifr)),
        SIOCGETPFSYNC => ifreq(data).and_then(|ifr| pfsync_get_ioc(sc, &ifr)),

        _ => Err(Errno::ENOTTY),
    };

    match r {
        Err(Errno::ENETRESET) => Ok(()),
        r => r,
    }
}

/// `(struct ifreq *)data`, a copy.
fn ifreq(data: &[u8]) -> Result<Ifreq, Errno> {
    pod::at(data, 0).ok_or(Errno::EINVAL)
}

/// `(struct if_parent *)data`, a copy.
fn if_parent(data: &[u8]) -> Result<IfParent, Errno> {
    pod::at(data, 0).ok_or(Errno::EINVAL)
}

/// `pfsync_set_mtu(sc, mtu)`: at most the sync interface's, and more than the headers.
fn pfsync_set_mtu(sc: &Pfsync, mtu: u32) -> Result<(), Errno> {
    let ifp0 = IfRef::get(sc.sc_sync_ifidx.get()).ok_or(Errno::EINVAL)?;

    if mtu <= PFSYNC_MINPKT as u32 || mtu > ifp0.if_mtu.get() {
        return Err(Errno::EINVAL);
    }

    // commit
    sc.sc_if.if_mtu.set(mtu);

    Ok(())
}

/// `pfsync_set_parent(sc, p)`: the sync interface named, while pfsync does not run.
fn pfsync_set_parent(sc: &Pfsync, p: &IfParent) -> Result<(), Errno> {
    let ifp0 = IfRef::unit(&p.ifp_parent).ok_or(Errno::ENXIO)?;

    if ifp0.if_index.get() == sc.sc_sync_ifidx.get() {
        return Ok(());
    }

    if sc.running() {
        return Err(Errno::EBUSY);
    }

    // commit
    sc.sc_sync_ifidx.set(ifp0.if_index.get());

    Ok(())
}

/// `pfsync_get_parent(sc, p)`.
fn pfsync_get_parent(sc: &Pfsync, data: &mut [u8]) -> Result<(), Errno> {
    let ifp0 = IfRef::get(sc.sc_sync_ifidx.get()).ok_or(Errno::EADDRNOTAVAIL)?;
    let name: [u8; IFNAMSIZ] = ifp0.if_xname.get();

    if pod::put(data, offset_of!(IfParent, ifp_parent), &name) {
        Ok(())
    } else {
        Err(Errno::EINVAL)
    }
}

/// `pfsync_del_parent(sc)`.
fn pfsync_del_parent(sc: &Pfsync) -> Result<(), Errno> {
    if sc.running() {
        return Err(Errno::EBUSY);
    }

    // commit
    sc.sc_sync_ifidx.set(0);

    Ok(())
}

/// `pfsync_get_ioc(sc, ifr)`: `SIOCGETPFSYNC`.
fn pfsync_get_ioc(sc: &Pfsync, ifr: &Ifreq) -> Result<(), Errno> {
    let mut pfsyncr = Pfsyncreq::default();

    if let Some(ifp0) = IfRef::get(sc.sc_sync_ifidx.get()) {
        pfsyncr.pfsyncr_syncdev = ifp0.if_xname.get();
    }

    pfsyncr.pfsyncr_syncpeer = netlock::lend_detached(|net| sc.sc_n.get(&net.reader()).syncpeer);
    pfsyncr.pfsyncr_maxupdates = sc.sc_maxupdates.get() as i32;
    pfsyncr.pfsyncr_defer = sc.sc_defer.get();

    UserPtr::<Pfsyncreq>::new(ifr.ifr_data() as usize).copyout(&pfsyncr)
}

/// `pfsync_set_ioc(sc, ifr)`: `SIOCSETPFSYNC`. Another sync interface or peer waits until
/// pfsync is down; the rest may change while it runs.
fn pfsync_set_ioc(sc: &Pfsync, ifr: &Ifreq) -> Result<(), Errno> {
    match PFSYNC_SUSER.get() {
        Some(suser) => suser()?,
        None => return Err(Errno::EPERM),
    }

    let pfsyncr = UserPtr::<Pfsyncreq>::new(ifr.ifr_data() as usize).copyin()?;

    let maxupdates = match u32::try_from(pfsyncr.pfsyncr_maxupdates) {
        Ok(n) if n <= 255 => n,
        _ => return Err(Errno::EINVAL),
    };

    let (sync_ifidx, mut wantdown) = if pfsyncr.pfsyncr_syncdev[0] != 0 {
        // set
        let ifp0 = IfRef::unit(&pfsyncr.pfsyncr_syncdev).ok_or(Errno::ENXIO)?;
        let idx = ifp0.if_index.get();
        (idx, idx != sc.sc_sync_ifidx.get())
    } else {
        // del
        (0, true)
    };

    let mut syncpeer = pfsyncr.pfsyncr_syncpeer;
    if syncpeer.s_addr == INADDR_ANY {
        syncpeer.s_addr = INADDR_PFSYNC_GROUP;
    }

    netlock::lend_detached(|net| {
        let mut w = net.writer();
        let n = sc.sc_n.get_mut(&mut w);
        if syncpeer.s_addr != n.syncpeer.s_addr {
            wantdown = true;
        }

        if wantdown && sc.running() {
            return Err(Errno::EBUSY);
        }

        // commit
        n.syncpeer = syncpeer;
        sc.sc_sync_ifidx.set(sync_ifidx);
        sc.sc_maxupdates.set(maxupdates);
        sc.sc_defer.set(pfsyncr.pfsyncr_defer);

        Ok(())
    })
}

/// `pfsync_up(sc)`: the sync peer's group joined, the sync interface's hooks set, a bulk update
/// asked for and pf let in.
fn pfsync_up(sc: &'static Pfsync, net: &NetHeld<'_>) -> Result<(), Errno> {
    let ifp = &sc.sc_if;

    kassert!(!sc.running());

    let syncpeer = {
        let r = net.reader();
        let n = sc.sc_n.get(&r);

        if n.dead {
            return Err(Errno::ENXIO);
        }

        // coordinate with pfsync_down(). if sc_up is still up and we're here then something
        // else is tearing pfsync down.
        if n.up {
            return Err(Errno::EBUSY);
        }

        n.syncpeer
    };

    if syncpeer.s_addr == INADDR_ANY || syncpeer.s_addr == INADDR_BROADCAST {
        return Err(Errno::EDESTADDRREQ);
    }

    let ifp0 = IfRef::get(sc.sc_sync_ifidx.get()).ok_or(Errno::ENXIO)?;

    let inm = if in_multicast(syncpeer.s_addr) {
        if ifp0.if_flags.get() & IFF_MULTICAST == 0 {
            return Err(Errno::ENODEV);
        }
        Some(in_addmulti(&syncpeer, ifp0.ifp(), net).ok_or(Errno::ECONNABORTED)?)
    } else {
        None
    };

    {
        let mut w = net.writer();
        let n = sc.sc_n.get_mut(&mut w);
        n.up = true;
        n.inm = inm;
    }

    sc.sc_dst.set(syncpeer.s_addr);

    // commit
    sc.sc_refs.init(); // IFF_RUNNING kind of owns this

    // NCARP > 0: carp_group_demote_adj(&sc->sc_if, 1, "pfsync up"): not configured.

    if_linkstatehook_add(&ifp0, Pin::static_ref(&sc.sc_ltask));
    if_detachhook_add(&ifp0, Pin::static_ref(&sc.sc_dtask));

    ifp.if_flags.set(ifp.if_flags.get() | IFF_RUNNING);

    pfsync_bulk_req_evt(sc, PfsyncBulkReqEvent::Up, net);

    let old = {
        let w = PFSYNCIF_LK.lock();
        PFSYNCIF.store(&w, sc.entry.get().cloned())
    };
    kassert!(old.is_none());

    pfsync_syncif_check(sc, net); // try and push the bulk req state forward

    Ok(())
}

/// A packet of `len` bytes to fill, with `room` bytes and the link's header free before them;
/// `None` without memory.
pub(super) fn pfsync_mbuf(len: usize, room: usize) -> Option<MbufBox> {
    let link = usize::try_from(MAX_LINKHDR.load(Ordering::Relaxed)).unwrap_or(0);
    let mlen = link + room + len;

    let mut m = m_gethdr(M_DONTWAIT, MT_DATA)?;
    if mlen > MHLEN && !mclgetl(&mut m, M_DONTWAIT, mlen as u32) {
        return None;
    }

    m_align(&m, len as i32);
    m.m_len().set(len as u32);
    m.m_pkthdr().len.set(len as i32);

    Some(m)
}

/// The bytes of a packet of [`pfsync_mbuf`]'s, which nothing else has seen.
pub(super) fn pfsync_bytes(m: &mut Mbuf) -> &mut [u8] {
    match m.data_mut() {
        Some(b) => b,
        None => kpanic(format_args!("pfsync: a fresh mbuf that is shared")),
    }
}

/// The IP header (`sc_template` with its length and its id) and `struct pfsync_header` of a
/// datagram of `len` bytes, the two included.
pub(super) fn pfsync_headers(sc: &Pfsync, len: usize) -> [u8; PFSYNC_MINPKT] {
    let ip = Ip {
        ip_vhl: IPVERSION << 4 | (size_of::<Ip>() >> 2) as u8,
        ip_tos: IPTOS_LOWDELAY,
        ip_len: htons(len as u16),
        ip_id: htons(ip_randomid()),
        ip_off: htons(IP_DF),
        ip_ttl: PFSYNC_DFLTTL,
        ip_p: IPPROTO_PFSYNC as u8,
        ip_sum: 0,
        ip_src: InAddr { s_addr: INADDR_ANY },
        ip_dst: InAddr {
            s_addr: sc.sc_dst.get(),
        },
    };
    let ph = PfsyncHeader {
        version: PFSYNC_VERSION,
        len: htons((len - size_of::<Ip>()) as u16),
        ..PfsyncHeader::default()
    };

    let mut h = [0; PFSYNC_MINPKT];
    let _ = pod::put(&mut h, 0, &ip);
    let _ = pod::put(&mut h, size_of::<Ip>(), &ph);
    h
}

/// `pfsync_encap(sc, m)`: the headers put before the messages of `m`.
pub(super) fn pfsync_encap(sc: &Pfsync, m: MbufBox) -> Option<MbufBox> {
    let mut m = m_prepend(m, PFSYNC_MINPKT as i32, M_DONTWAIT)?;
    let len = m.m_pkthdr().len.get() as usize;

    pfsync_bytes(&mut m)[..PFSYNC_MINPKT].copy_from_slice(&pfsync_headers(sc, len));

    Some(m)
}

/// The slice a task's argument is. `panic(9)` for anything else.
fn pfsync_slice_arg(arg: &'static (dyn Any + Send + Sync)) -> &'static PfsyncSlice {
    match arg.downcast_ref::<PfsyncSlice>() {
        Some(s) => s,
        None => kpanic(format_args!("pfsync: a task of no slice")),
    }
}

/// The first SA of the slice's queue, taken off it with the queue's reference.
fn pfsync_tdb_first(s: &PfsyncSlice, m: &mut SliceGuard<'_>) -> Option<PoolArc<Tdb>> {
    let tdb = s.s_tdb_q.first(m).and_then(PoolArc::adopt)?;
    s.s_tdb_q.remove(m, &tdb);
    Some(tdb)
}

/// The queue's reference to an SA given back, under `s_mtx`. It is never the last one, whose
/// drop ends the transform's session: a queued SA is not deleted ([`pfsync_update_tdb`]), so
/// the tables hold it, and [`pfsync_delete_tdb`] takes `s_mtx` before they let it go.
fn pfsync_tdb_unref(tdb: PoolArc<Tdb>) {
    let last = PoolArc::try_last(tdb);
    kassert!(last.is_none());
    drop(last);
}

/// The first state of the slice's queue `q`, taken off it with the queue's reference and
/// marked so. It may be the last reference: of a state that pf forgot since it was queued.
fn pfsync_q_first(s: &PfsyncSlice, m: &mut SliceGuard<'_>, q: usize) -> Option<PfStateRef> {
    let st = s.s_qs[q].first(m).and_then(PoolArc::adopt)?;
    s.s_qs[q].remove(m, &st);
    kassert!(usize::from(st.sync.state.load(Ordering::Relaxed)) == q);
    st.sync.state.store(PFSYNC_S_NONE, Ordering::Relaxed);
    Some(st)
}

/// `pfsync_slice_drop(sc, s)`: what is queued is forgotten.
fn pfsync_slice_drop(s: &PfsyncSlice, m: &mut SliceGuard<'_>) {
    for q in 0..PFSYNC_S_COUNT {
        while let Some(st) = pfsync_q_first(s, m, q) {
            drop(st);
        }
    }

    while let Some(tdb) = pfsync_tdb_first(s, m) {
        {
            let mut g = tdb.lock();
            kassert!(g.has_flags(TDBF_PFSYNC));
            g.clr_flags(TDBF_PFSYNC);
        }
        pfsync_tdb_unref(tdb);
    }

    s.s_tmo.del();
    m.s_len = PFSYNC_MINPKT;
}

/// The messages of one kind at `off` of `buf`, `len` bytes each, after their subheader; none
/// at all if there is no message. `next` writes one where it is told, and is `false` when there
/// is none left. The offset of what follows.
fn pfsync_slice_msgs(
    buf: &mut [u8],
    off: usize,
    action: u8,
    len: usize,
    mut next: impl FnMut(&mut [u8]) -> bool,
) -> usize {
    let first = off + size_of::<PfsyncSubheader>();
    let mut end = first;
    // Past the end there is no room, and no message: `s_len` counted them all.
    while next(buf.get_mut(end..end + len).unwrap_or_default()) {
        end += len;
    }
    if end == first {
        return off;
    }

    let subh = PfsyncSubheader {
        action,
        len: (len >> 2) as u8,
        count: htons(((end - first) / len) as u16),
    };
    let _ = pod::put(buf, off, &subh);
    end
}

/// `pfsync_slice_write(s)`: the datagram of what is queued, which is queued no more; `None`
/// when nothing is, or without memory (it is forgotten then).
fn pfsync_slice_write(s: &PfsyncSlice, m: &mut SliceGuard<'_>) -> Option<MbufBox> {
    let len = m.s_len;
    if len == PFSYNC_MINPKT {
        return None;
    }

    let _ = task_del(s.softnet(), &s.s_task);

    let Some(mut pkt) = pfsync_mbuf(len, 0) else {
        pfsyncstat_inc(PfsyncCounters::PfsyncsOnomem);
        pfsync_slice_drop(s, m);
        return None;
    };

    let buf = pfsync_bytes(&mut pkt);
    buf[..PFSYNC_MINPKT].copy_from_slice(&pfsync_headers(s.sc(), len));

    let mut off = PFSYNC_MINPKT;
    for (q, kind) in PFSYNC_QS.iter().enumerate() {
        off = pfsync_slice_msgs(buf, off, kind.action, kind.len, |b| {
            let Some(st) = pfsync_q_first(s, m, q) else {
                return false;
            };
            // It may mark the state again.
            (kind.write)(&st, b);
            true
        });
    }
    off = pfsync_slice_msgs(buf, off, PFSYNC_ACT_TDB, size_of::<PfsyncTdb>(), |b| {
        let Some(tdb) = pfsync_tdb_first(s, m) else {
            return false;
        };
        {
            let mut g = tdb.lock();
            kassert!(g.has_flags(TDBF_PFSYNC));

            // get a consistent view of the counters
            let _ = pod::put(b, 0, &pfsync_out_tdb(&tdb, &g));

            g.clr_flags(TDBF_PFSYNC);
        }
        pfsync_tdb_unref(tdb);
        true
    });
    kassert!(off == len);

    s.s_tmo.del();
    m.s_len = PFSYNC_MINPKT;

    Some(pkt)
}

/// `pfsync_slice_tmo(arg)`: a second has passed since the first change.
fn pfsync_slice_tmo(v: &AnyArc) {
    if let Some(arg) = v.downcast_ref::<SliceArg>() {
        pfsync_slice_sched(arg.s);
    }
}

/// `pfsync_slice_sched(s)`: the slice is written and sent as soon as its softnet can.
fn pfsync_slice_sched(s: &'static PfsyncSlice) {
    let _ = task_add(s.softnet(), Pin::static_ref(&s.s_task));
}

/// `pfsync_slice_task(arg)`.
fn pfsync_slice_task(arg: &'static (dyn Any + Send + Sync)) {
    let s = pfsync_slice_arg(arg);

    let m = pfsync_slice_write(s, &mut s.s_mtx.lock());
    if let Some(m) = m {
        net_locked(|net| pfsync_sendout(s.sc(), m, net));
    }
}

/// `pfsync_slice_sendq(arg)`.
fn pfsync_slice_sendq(arg: &'static (dyn Any + Send + Sync)) {
    let s = pfsync_slice_arg(arg);

    let mut ml = mq_delist(&s.s_sendq);
    if ml_empty(&ml) {
        return;
    }

    net_locked(|net| {
        while let Some(m) = ml_dequeue(&mut ml) {
            pfsync_sendout(s.sc(), m, net);
        }
    });
}

/// Room in the slice's datagram for a message of `len` bytes, the `first` of its kind or not.
/// A datagram that would be longer than the interface's MTU is written and `s_send` sends it
/// (`pfsync_q_ins`'s and `pfsync_tdb_ins`'s common part).
fn pfsync_slice_grow(s: &'static PfsyncSlice, m: &mut SliceGuard<'_>, first: bool, len: usize) {
    const SLEN: usize = size_of::<PfsyncSubheader>();

    kassert!(m.s_len >= PFSYNC_MINPKT);

    let mut nlen = if first { SLEN + len } else { len };

    if m.s_len + nlen > s.sc().sc_if.if_mtu.get() as usize {
        if let Some(pkt) = pfsync_slice_write(s, m) {
            let dropped = mq_enqueue(&s.s_sendq, pkt);
            if !dropped {
                let _ = task_add(s.softnet(), Pin::static_ref(&s.s_send));
            }
        }
        // Everything that was queued is gone.
        nlen = SLEN + len;
    }

    m.s_len += nlen;
}

/// The slice's datagram without a message of `len` bytes, the `last` of its kind or not.
fn pfsync_slice_shrink(m: &mut SliceGuard<'_>, last: bool, len: usize) {
    m.s_len -= len;
    if last {
        m.s_len -= size_of::<PfsyncSubheader>();
    }
}

/// What is queued leaves within a second.
fn pfsync_slice_arm(s: &'static PfsyncSlice) {
    if !s.s_tmo.pending() {
        Pin::static_ref(&s.s_tmo).add_sec(1);
    }
}

/// `pfsync_q_ins(s, st, q)`: the state joins the slice's queue `q`, with a reference of the
/// queue's.
fn pfsync_q_ins(s: &'static PfsyncSlice, m: &mut SliceGuard<'_>, st: &PfStateRef, q: u8) {
    let i = usize::from(q);

    kassert!(st.sync.state.load(Ordering::Relaxed) == PFSYNC_S_NONE);

    let first = s.s_qs[i].is_empty(m);
    pfsync_slice_grow(s, m, first, PFSYNC_QS[i].len);

    PoolArc::park(st);
    s.s_qs[i].insert_tail(m, st.as_pin());
    st.sync.state.store(q, Ordering::Relaxed);

    pfsync_slice_arm(s);
}

/// `pfsync_q_del(s, st)`: the state leaves the queue it is on.
fn pfsync_q_del(s: &PfsyncSlice, m: &mut SliceGuard<'_>, st: &PfStateRef) {
    let i = usize::from(st.sync.state.load(Ordering::Relaxed));

    kassert!(i < PFSYNC_S_COUNT);

    st.sync.state.store(PFSYNC_S_NONE, Ordering::Relaxed);
    s.s_qs[i].remove(m, st);
    // Never the last: the caller has its own.
    let last = PoolArc::drop_parked(&**st);
    kassert!(last.is_none());
    drop(last);

    let last = s.s_qs[i].is_empty(m);
    pfsync_slice_shrink(m, last, PFSYNC_QS[i].len);
}

/// `pfsync_bulk_req_send(sc)`: a request for the state 0 of creator 0, which asks for them all.
fn pfsync_bulk_req_send(sc: &Pfsync, net: &NetHeld<'_>) {
    const LEN: usize = size_of::<PfsyncSubheader>() + size_of::<PfsyncUpdReq>();

    let m = pfsync_mbuf(LEN, PFSYNC_MINPKT).and_then(|mut m| {
        let subh = PfsyncSubheader {
            action: PFSYNC_ACT_UPD_REQ,
            len: (size_of::<PfsyncUpdReq>() >> 2) as u8,
            count: htons(1),
        };
        let ur = PfsyncUpdReq::default();

        let b = pfsync_bytes(&mut m);
        let _ = pod::put(b, 0, &subh);
        let _ = pod::put(b, size_of::<PfsyncSubheader>(), &ur);

        pfsync_encap(sc, m)
    });

    match m {
        Some(m) => pfsync_sendout(sc, m, net),
        None => sc.sc_if.if_xname.with_str(|n| {
            printf(format_args!("{}: unable to request bulk update\n", Str(n)));
        }),
    }
}

/// `pfsync_bulk_req_nstate(sc, nstate, seconds)`: the next state, and how long to wait in it (0
/// for ever).
fn pfsync_bulk_req_nstate(
    sc: &'static Pfsync,
    req: &mut PfsyncBulkReq,
    nstate: PfsyncBulkReqState,
    seconds: i32,
) {
    req.state = nstate;
    if seconds > 0 {
        Pin::static_ref(&sc.req_tmo).add_sec(seconds);
    } else {
        sc.req_tmo.del();
    }
}

/// `pfsync_bulk_req_invstate(sc, evt)`: `panic(9)`.
fn pfsync_bulk_req_invstate(sc: &Pfsync, state: PfsyncBulkReqState, evt: PfsyncBulkReqEvent) -> ! {
    sc.sc_if.if_xname.with_str(|n| {
        kpanic(format_args!(
            "{}: unexpected event {} in state {}",
            Str(n),
            PFSYNC_BULK_REQ_EVENT_NAMES[evt as usize],
            PFSYNC_BULK_REQ_STATE_NAMES[state as usize]
        ))
    })
}

/// How many seconds a bulk update may take to arrive: four times what `limit` states need, a
/// packet of `mtu` bytes every `PFSYNC_BULK_SND_IVAL_MS`.
fn pfsync_bulk_seconds(limit: u32, mtu: u32) -> i32 {
    // calculate the number of packets we expect
    let room = (mtu as usize).saturating_sub(PFSYNC_MINPKT);
    // An MTU with no room for a state divides by zero in the C, whose count is an int: with
    // room for one it is negative for a limit over INT_MAX (row 741).
    let states = (room / size_of::<PfsyncState>()).max(1);
    let t = limit / states as u32;

    // turn it into seconds
    let t = (t / (1000 / PFSYNC_BULK_SND_IVAL_MS)).max(1);

    i32::try_from(t).unwrap_or(i32::MAX).saturating_mul(4)
}

/// `pfsync_bulk_req_nstate_bulk(sc)`: the update has started.
fn pfsync_bulk_req_nstate_bulk(sc: &'static Pfsync, req: &mut PfsyncBulkReq) {
    let limit = PF_POOL_LIMITS[PF_LIMIT_STATES]
        .limit
        .load(Ordering::Relaxed);
    let t = pfsync_bulk_seconds(limit, sc.sc_if.if_mtu.get());

    pfsync_bulk_req_nstate(sc, req, PfsyncBulkReqState::Bulk, t);
}

/// `pfsync_bulk_req_nstate_done(sc)`: the update is over, or given up.
fn pfsync_bulk_req_nstate_done(sc: &'static Pfsync, req: &mut PfsyncBulkReq) {
    pfsync_bulk_req_nstate(sc, req, PfsyncBulkReqState::Done, 0);

    kassert!(req.demoted);
    req.demoted = false;
    // NCARP > 0: carp_group_demote_adj(&sc->sc_if, -32, "pfsync done"): not configured.
}

/// The first line of `pfsync_bulk_req_evt`.
fn pfsync_bulk_req_debug(sc: &Pfsync, req: &PfsyncBulkReq, evt: PfsyncBulkReqEvent) {
    pfsync_dprintf(
        sc,
        format_args!(
            "pfsync_bulk_req_evt state {} evt {}",
            PFSYNC_BULK_REQ_STATE_NAMES[req.state as usize],
            PFSYNC_BULK_REQ_EVENT_NAMES[evt as usize]
        ),
    );
}

/// `pfsync_bulk_req_evt(sc, evt)`: what the request does next. The interface going down is
/// [`pfsync_bulk_req_down`]. An event that cannot come in the state it finds is a `panic(9)`.
pub(super) fn pfsync_bulk_req_evt(sc: &'static Pfsync, evt: PfsyncBulkReqEvent, net: &NetHeld<'_>) {
    use PfsyncBulkReqEvent as E;
    use PfsyncBulkReqState as S;

    let mut w = sc.sc_bulk_req.write();
    let req = &mut *w;
    pfsync_bulk_req_debug(sc, req, evt);

    match (req.state, evt) {
        (S::None, E::Up) => {
            kassert!(!req.demoted);
            req.demoted = true;
            // NCARP > 0: carp_group_demote_adj(&sc->sc_if, 32, "pfsync start"): not configured.
            pfsync_bulk_req_nstate(sc, req, S::Start, 30);
        }

        (S::Start, E::Link) => {
            pfsync_bulk_req_send(sc, net);
            pfsync_bulk_req_nstate(sc, req, S::Sent, 2);
        }
        (S::Start, E::Tmo) => {
            pfsync_dprintf(sc, format_args!("timeout waiting for link"));
            pfsync_bulk_req_nstate_done(sc, req);
        }

        (S::Start | S::Sent, E::BusStart) => pfsync_bulk_req_nstate_bulk(sc, req),

        // Asked for again, from a peer that did not answer or that did not finish (the C
        // forgets a break in the second case: row 742).
        (S::Sent | S::Bulk, E::Tmo) => {
            let what = if req.state == S::Sent { "start" } else { "end" };
            req.tries += 1;
            if req.tries < PFSYNC_MAX_BULKTRIES {
                pfsync_bulk_req_send(sc, net);
                pfsync_bulk_req_nstate(sc, req, S::Sent, 2);
            } else {
                pfsync_dprintf(sc, format_args!("timeout waiting for bulk transfer {what}"));
                pfsync_bulk_req_nstate_done(sc, req);
            }
        }

        (S::Bulk, E::BusEnd) => pfsync_bulk_req_nstate_done(sc, req),

        // ignore this
        (S::Start | S::Sent | S::Done, E::BusEnd)
        | (S::Bulk | S::Done, E::BusStart)
        | (S::Sent | S::Bulk | S::Done, E::Link)
        // The timeout had started, and waited for the net lock while the request ended or the
        // interface went down (row 743).
        | (S::None | S::Done, E::Tmo) => {}

        (state, evt) => pfsync_bulk_req_invstate(sc, state, evt),
    }
}

/// `pfsync_bulk_req_evt(sc, PFSYNC_BREQ_EVT_DOWN)`: unconditionally move down. Called without
/// the net lock.
fn pfsync_bulk_req_down(sc: &'static Pfsync) {
    let mut w = sc.sc_bulk_req.write();
    let req = &mut *w;
    pfsync_bulk_req_debug(sc, req, PfsyncBulkReqEvent::Down);

    req.tries = 0;
    pfsync_bulk_req_nstate(sc, req, PfsyncBulkReqState::None, 0);

    // NCARP > 0: if it was, carp_group_demote_adj(&sc->sc_if, -32, "pfsync down"): not
    // configured.
    req.demoted = false;
}

/// `pfsync_bulk_req_tmo(arg)`.
fn pfsync_bulk_req_tmo(v: &AnyArc) {
    let Some(e) = v.downcast_ref::<PfsyncEntry>() else {
        return;
    };
    net_locked(|net| pfsync_bulk_req_evt(e.sc, PfsyncBulkReqEvent::Tmo, net));
}

/// The length of the messages of `PFSYNC_BUS_START` and `PFSYNC_BUS_END`.
const BUSLEN: usize = size_of::<PfsyncSubhBus>();

/// The length of a subheader and one state.
const STATELEN: usize = size_of::<PfsyncSubheader>() + size_of::<PfsyncState>();

/// A packet of a bulk update while it is filled.
struct BulkPkt {
    /// The packet, `space` bytes long until it is sent.
    m: MbufBox,
    /// `space`: the bytes the MTU leaves for messages.
    space: usize,
    /// `m->m_len`: how many of them there are.
    len: usize,
}

impl BulkPkt {
    /// An empty one of `space` bytes; `None` without memory.
    fn new(space: usize) -> Option<Self> {
        let m = pfsync_mbuf(space, PFSYNC_MINPKT)?;
        Some(Self { m, space, len: 0 })
    }

    /// `pfsync_bulk_snd_bus(sc, m, space, endtime, status)`: the update starts, or it is over;
    /// `false` when there is no room to say it.
    fn bus(&mut self, status: u8) -> bool {
        if self.space - self.len < BUSLEN {
            return false;
        }

        let h = PfsyncSubhBus {
            subh: PfsyncSubheader {
                action: PFSYNC_ACT_BUS,
                len: (size_of::<PfsyncBus>() >> 2) as u8,
                count: htons(1),
            },
            bus: PfsyncBus {
                creatorid: PF_STATUS.hostid.get(),
                status,
                ..PfsyncBus::default()
            },
        };
        let _ = pod::put(pfsync_bytes(&mut self.m), self.len, &h);
        self.len += BUSLEN;
        true
    }

    /// `pfsync_bulk_snd_states` and `pfsync_bulk_snd_sub`: the states of `span` that fit and
    /// that a peer may be told of, up to the update's last, after which its end is said if there
    /// is room. What is left is the next packet's, in [`PFSYNC_BULK_SND_IVAL_MS`].
    fn states(
        &mut self,
        sc: &'static Pfsync,
        snd: &mut PfsyncBulkSnd,
        mut span: Span<'_, PfStateQueue>,
    ) {
        const LEN: usize = size_of::<PfsyncState>();

        // The state that found no room, and whether the last one was reached.
        let mut next = None;
        let mut last = false;
        let buf = pfsync_bytes(&mut self.m);
        self.len = pfsync_slice_msgs(buf, self.len, PFSYNC_ACT_UPD, LEN, |b| {
            while !last {
                next = span.next();
                let Some(st) = next else {
                    return false;
                };
                let told = pfsync_told(&st);
                if told && b.is_empty() {
                    return false;
                }
                last = snd
                    .tail
                    .as_ref()
                    .is_some_and(|tail| core::ptr::eq(&raw const **tail, &raw const *st));
                if told {
                    pfsync_out_state(&st, b);
                    return true;
                }
            }
            false
        });

        if last && self.bus(PFSYNC_BUS_END) {
            pfsync_dprintf(sc, format_args!("bulk send done (pfsync_bulk_snd_states)"));
            snd.done();
            return;
        }
        // Without its last state the update has no end: the purge took it, as it may once the
        // interface goes down.
        snd.next = if last {
            None
        } else {
            next.and_then(|st| PoolArc::from_ref(&*st))
        };
        if !last && snd.next.is_none() {
            snd.done();
            return;
        }

        // there's still work to do
        pfsync_bulk_snd_again(sc);
    }

    /// The packet with its headers, as long as what it says; `None` without memory, or when it
    /// says nothing: no state was left that a peer may be told of, nor the update's last.
    fn finish(self, sc: &Pfsync) -> Option<MbufBox> {
        if self.len == 0 {
            return None;
        }
        self.m.m_len().set(self.len as u32);
        self.m.m_pkthdr().len.set(self.len as i32);
        pfsync_encap(sc, self.m)
    }
}

impl PfsyncBulkSnd {
    /// The update is over.
    fn done(&mut self) {
        self.next = None;
        self.tail = None;
    }

    /// The update is given up when the next packet has no room for what it is to say, `need`
    /// bytes. The C panics if that is the update's start or its end, and sends empty datagrams
    /// for ever if it is a state (row 760).
    fn fits(&mut self, sc: &Pfsync, space: usize, need: usize) -> bool {
        let fits = space >= need;
        if !fits {
            self.done();
            pfsync_oerror(sc);
        }
        fits
    }
}

/// Whether a peer that asks for a state may be told of it: one that is, and that did not end.
pub(super) fn pfsync_told(st: &PfState) -> bool {
    usize::from(st.timeout()) < PFTM_MAX && st.state_flags() & PFSTATE_NOSYNC == 0
}

/// `space`: how many bytes of messages a datagram has.
fn pfsync_bulk_space(sc: &Pfsync) -> usize {
    (sc.sc_if.if_mtu.get() as usize).saturating_sub(PFSYNC_MINPKT)
}

/// The next packet of the bulk update, in a while. Called with `snd_lock`, for an update that
/// is under way: `pfsync_down` ends it under that lock.
fn pfsync_bulk_snd_again(sc: &'static Pfsync) {
    Pin::static_ref(&sc.snd_tmo).add_msec(PFSYNC_BULK_SND_IVAL_MS.into());
}

/// `pfsync_bulk_snd_start(sc)`: a peer asks for all the states there are: the first packet of
/// them, and the timeout sends the rest. A peer that asks while an update is under way gets the
/// rest of that one.
pub(super) fn pfsync_bulk_snd_start(sc: &'static Pfsync, net: &NetHeld<'_>) {
    let space = pfsync_bulk_space(sc);

    let m = {
        let links = PF_STATE_LIST_RWL.read();
        let mut snd = sc.sc_bulk_snd.write();
        if snd.next.is_some() {
            return;
        }

        let span = PF_STATE_LIST.span(&links, &mut PF_STATE_LIST_MTX.lock());
        snd.tail = span.tail().and_then(|st| PoolArc::from_ref(&*st));

        let need = if snd.tail.is_some() { STATELEN } else { BUSLEN };
        if !snd.fits(sc, space, need) {
            return;
        }
        // The C keeps the ends of the list without an mbuf, and answers no request after that
        // (row 765).
        let Some(mut pkt) = BulkPkt::new(space) else {
            snd.done();
            return;
        };

        if snd.tail.is_some() {
            pfsync_dprintf(sc, format_args!("bulk send start (pfsync_bulk_snd_start)"));

            // start a bulk update, and fill it up with state updates.
            let _ = pkt.bus(PFSYNC_BUS_START);
            pkt.states(sc, &mut snd, span);
        } else {
            // list is empty
            pfsync_dprintf(sc, format_args!("bulk send empty (pfsync_bulk_snd_start)"));
            let _ = pkt.bus(PFSYNC_BUS_END);
        }

        pkt.finish(sc)
    };

    // The timeout's next packet waits for the net lock.
    if let Some(m) = m {
        pfsync_sendout(sc, m, net);
    }
}

/// `pfsync_bulk_snd_tmo(arg)`: the next packet of the bulk update.
fn pfsync_bulk_snd_tmo(v: &AnyArc) {
    let Some(e) = v.downcast_ref::<PfsyncEntry>() else {
        return;
    };
    let sc = e.sc;
    let space = pfsync_bulk_space(sc);
    let pkt = BulkPkt::new(space);

    let m = {
        let links = PF_STATE_LIST_RWL.read();
        let mut snd = sc.sc_bulk_snd.write();

        // The update is over: pfsync_down ended it while this waited for the lock, or another
        // began while its end was still to be said, and went out whole. The C says an end.
        if snd.tail.is_none() {
            return;
        }

        let Some(mut pkt) = pkt else {
            // retry later
            pfsync_bulk_snd_again(sc);
            return;
        };

        if let Some(next) = snd.next.take() {
            if !snd.fits(sc, space, STATELEN) {
                return;
            }
            pfsync_dprintf(sc, format_args!("bulk send again (pfsync_bulk_snd_tmo)"));

            // fill it up with state updates.
            let span = PF_STATE_LIST.span_from(&links, &mut PF_STATE_LIST_MTX.lock(), &next);
            let Some(span) = span else {
                // The purge took it, as it may once the interface goes down.
                snd.done();
                return;
            };
            pkt.states(sc, &mut snd, span);
        } else {
            // there was no space in the previous packet for a BUS END
            if !snd.fits(sc, space, BUSLEN) {
                return;
            }
            let _ = pkt.bus(PFSYNC_BUS_END);

            // this bulk is done
            pfsync_dprintf(sc, format_args!("bulk send done (pfsync_bulk_snd_tmo)"));
            snd.done();
        }

        pkt.finish(sc)
    };

    if let Some(m) = m {
        net_locked(|net| pfsync_sendout(sc, m, net));
    }
}

/// `f` with the net lock taken exclusively (`NET_LOCK()` .. `NET_UNLOCK()`).
pub(super) fn net_locked<R>(f: impl FnOnce(&NetHeld<'_>) -> R) -> R {
    netlock::lock();
    let r = netlock::lend_detached(f);
    netlock::unlock();
    r
}

/// `pfsync_down(sc)`: nothing of pfsync runs any more when it returns. Called with the net lock
/// taken detached, which it lets go and takes again.
fn pfsync_down(sc: &'static Pfsync) {
    let ifp = &sc.sc_if;

    kassert!(sc.running());

    // tearing down pfsync involves waiting for pfsync to stop running in various contexts
    // including softnet taskqs. this thread cannot hold netlock while waiting for a barrier in
    // softnet because softnet might be waiting for the netlock. sc->sc_up is used to coordinate
    // with pfsync_up.

    ifp.if_flags.set(ifp.if_flags.get() & !IFF_RUNNING);

    if let Some(ifp0) = IfRef::get(sc.sc_sync_ifidx.get()) {
        if_linkstatehook_del(&ifp0, &sc.sc_ltask);
        if_detachhook_del(&ifp0, &sc.sc_dtask);
    }

    // NCARP > 0: carp_group_demote_adj(&sc->sc_if, -1, "pfsync down"): not configured.

    netlock::unlock();

    let old = {
        let w = PFSYNCIF_LK.lock();
        PFSYNCIF.take(&w)
    };
    kassert!(
        old.as_ref()
            .zip(sc.entry.get())
            .is_some_and(|(old, e)| old.is(e))
    );
    drop(old);

    // stop pf producing work before cleaning up the timeouts and tasks
    smr::barrier(false);
    sc.sc_refs.finalize("pfsyncfini");

    pfsync_bulk_req_down(sc);

    // The timeout is armed only under snd_lock, for an update that is under way: not after
    // this. The C's may be, by a handler that found no mbuf (row 763).
    let snd = {
        let mut snd = sc.sc_bulk_snd.write();
        sc.snd_tmo.del();
        (snd.next.take(), snd.tail.take())
    };
    drop(snd);

    // Before their timeout is stopped: with none on the slice nothing arms it any more, and
    // nobody defers one now. The C takes them off after the barriers, and its task may arm the
    // timeout after it was deleted (row 922).
    let mut pds = OwnedList::<PfsyncDeferrals>::new();
    for s in &sc.sc_slices {
        let mut m = s.s_mtx.lock();
        while let Some(pd) = pfsync_deferral_first(s, &mut m) {
            pds.push(pd);
        }
    }

    for s in &sc.sc_slices {
        s.s_tmo.del();
        let _ = task_del(s.softnet(), &s.s_task);
        let _ = task_del(s.softnet(), &s.s_send);

        s.s_deferrals_tmo.del();
        let _ = task_del(s.softnet(), &s.s_deferrals_task);
    }
    // The C takes the barrier of one slice's timeout for one of them all; it waits for that
    // timeout alone (row 749). A handler that had started queues its task once more: the
    // softnets' barrier is after these.
    for s in &sc.sc_slices {
        s.s_tmo.barrier();
        s.s_deferrals_tmo.barrier();
    }
    sc.req_tmo.barrier(); // XXX proc
    sc.snd_tmo.barrier();
    net_tq_barriers("pfsyncbar");

    // pfsync is no longer running

    for s in &sc.sc_slices {
        // The lock is for an SA that is deleted meanwhile, which finds the slice by itself.
        pfsync_slice_drop(s, &mut s.s_mtx.lock());
        let _ = mq_purge(&s.s_sendq);
    }

    netlock::lock();
    netlock::lend_detached(|net| {
        let inm = {
            let mut w = net.writer();
            let n = sc.sc_n.get_mut(&mut w);
            n.up = false;
            n.inm.take()
        };
        if let Some(inm) = inm {
            in_delmulti(inm, net);
        }

        while let Some(pd) = pds.pop() {
            pfsync_defer_output(pd, net);
        }
    });
}

/// `pfsync_sendout(sc, m)`: the datagram `m` out of the sync interface.
pub(super) fn pfsync_sendout(sc: &Pfsync, m: MbufBox, net: &NetHeld<'_>) {
    let ifp = &sc.sc_if;
    let len = m.m_pkthdr().len.get();

    if ifp.if_bpf.is_set() {
        let _ = bpf_mtap(&ifp.if_bpf, &m, BPF_DIRECTION_OUT);
    }

    let imo = IpMoptions::output(sc.sc_sync_ifidx.get() as u16, PFSYNC_DFLTTL, 0);
    m.m_pkthdr().ph_rtableid.set(ifp.if_rdomain.get());

    let sent = ip_output(m, None, None, IP_RAWOUTPUT, Some(&imo), None, 0, net);
    if sent.is_ok() {
        if let Some(c) = ifp.if_counters.get() {
            counters_pkt(
                c,
                IfCounters::IfcOpackets,
                IfCounters::IfcObytes,
                len as u64,
            );
        }
        pfsyncstat_inc(PfsyncCounters::PfsyncsOpackets);
    } else {
        pfsync_oerror(sc);
    }
}

/// A datagram that did not go out.
fn pfsync_oerror(sc: &Pfsync) {
    if let Some(c) = sc.sc_if.if_counters.get() {
        counters_inc(c, IfCounters::IfcOerrors);
    }
    pfsyncstat_inc(PfsyncCounters::PfsyncsOerrors);
}

/// `pfsync_out_state(st, buf)`: the whole state (`INS`, `UPD`).
fn pfsync_out_state(st: &PfState, buf: &mut [u8]) {
    let mut sp = PfsyncState::default();
    {
        let _m = st.mtx_enter();
        pf_state_export(&mut sp, st);
    }
    let _ = pod::put(buf, 0, &sp);
}

/// `pfsync_out_iack(st, buf)`: the state's name, to the peer that inserted it.
fn pfsync_out_iack(st: &PfState, buf: &mut [u8]) {
    let iack = PfsyncInsAck {
        id: st.id.get(),
        creatorid: st.creatorid.get(),
    };
    let _ = pod::put(buf, 0, &iack);
}

/// `pfsync_out_upd_c(st, buf)`: what a packet changes of the state.
fn pfsync_out_upd_c(st: &PfState, buf: &mut [u8]) {
    let mut up = PfsyncUpdC {
        id: st.id.get(),
        creatorid: st.creatorid.get(),
        ..PfsyncUpdC::default()
    };
    {
        let _m = st.mtx_enter();
        let (mut src, mut dst) = (up.src, up.dst);
        pf_state_peer_hton(&st.src, &mut src);
        pf_state_peer_hton(&st.dst, &mut dst);
        (up.src, up.dst) = (src, dst);
        up.timeout = st.timeout();
    }
    let _ = pod::put(buf, 0, &up);
}

/// `pfsync_out_del(st, buf)`: the state's name; there is nothing more to tell of it.
fn pfsync_out_del(st: &PfState, buf: &mut [u8]) {
    let dp = PfsyncDelC {
        id: st.id.get(),
        creatorid: st.creatorid.get(),
    };
    let _ = pod::put(buf, 0, &dp);

    st.sync.state.store(PFSYNC_S_DEAD, Ordering::Relaxed);
}

/// `pfsync_out_tdb(tdb, buf)`: the SA as its message says it.
fn pfsync_out_tdb(tdb: &Tdb, m: &TdbGuard<'_>) -> PfsyncTdb {
    let Some(sync) = &m.tdb_sync else {
        kpanic(format_args!("pfsync_out_tdb: an SA that was not queued"));
    };

    // When a failover happens, the master's rpl is probably above what we see here (we may be
    // up to a second late), so increase it a bit for outbound tdbs to manage most such
    // situations: an offset that is likely to be larger than the number of packets we can see
    // in one second.
    let incr = if m.has_flags(TDBF_PFSYNC_RPL) {
        RPL_INCR
    } else {
        0
    };

    PfsyncTdb {
        spi: sync.spi,
        dst: *sync.dst.as_bytes(),
        rpl: htobe64(m.tdb_rpl.wrapping_add(incr)),
        cur_bytes: htobe64(tdb.tdb_cur_bytes.load(Ordering::Relaxed)),
        sproto: sync.sproto,
        updates: 0,
        rdomain: htons(tdb.tdb_rdomain as u16),
    }
}

/// `pfsync_slice_enter(sc, st)`: the state's slice, by the hash of its key on the wire, and
/// its mutex.
fn pfsync_slice_enter(
    sc: &'static Pfsync,
    st: &PfState,
) -> (&'static PfsyncSlice, SliceGuard<'static>) {
    let s = pfsync_slice(sc, st);
    (s, s.s_mtx.lock())
}

/// The slice of the state `st`.
fn pfsync_slice(sc: &'static Pfsync, st: &PfState) -> &'static PfsyncSlice {
    let Some(key) = st.key[PF_SK_WIRE].get() else {
        kpanic(format_args!("pfsync_slice_enter: a state with no key"));
    };
    &sc.sc_slices[usize::from(key.hash) % PFSYNC_NSLICES]
}

/// `panic(9)`: a hook found the state on a queue it cannot be on.
fn pfsync_invstate(hook: &str, st: &PfState) -> ! {
    kpanic(format_args!(
        "{hook}: state {:p} unexpected sync_state {}",
        core::ptr::from_ref(st),
        st.sync.state.load(Ordering::Relaxed)
    ))
}

/// A hook's `f` with the state's slice, its mutex held, while pfsync runs; nothing for a state
/// that is not told of (any more). Whether pfsync runs, as far as the state asks.
fn pfsync_hook(
    st: &PfState,
    f: impl FnOnce(&'static Pfsync, &'static PfsyncSlice, &mut SliceGuard<'static>),
) -> bool {
    if st.state_flags() & PFSTATE_NOSYNC != 0
        || st.sync.state.load(Ordering::Relaxed) == PFSYNC_S_DEAD
    {
        return true;
    }
    pfsync_with_slice(st, f)
}

/// `f` with the state's slice, its mutex held, if pfsync runs, which is the answer.
fn pfsync_with_slice(
    st: &PfState,
    f: impl FnOnce(&'static Pfsync, &'static PfsyncSlice, &mut SliceGuard<'static>),
) -> bool {
    let section = smr::read();
    let Some(sc) = PFSYNCIF.load(&section).map(|e| e.get().sc) else {
        return false;
    };
    let (s, mut m) = pfsync_slice_enter(sc, st);
    f(sc, s, &mut m);
    true
}

/// `pfsync_init_state(st, skw, sks, flags)`: called before `pf_state_insert`, with `skw` the
/// key of the state on the wire and `flags` how it came to be (`PFSYNC_SI_*`).
pub fn pfsync_init_state(st: &PfState, skw: &PfStateKeyRef, flags: i32) {
    if i32::from(skw.proto) == IPPROTO_PFSYNC {
        st.new_state_flags(PFSTATE_NOSYNC, 0);
    }

    if st.state_flags() & PFSTATE_NOSYNC != 0 {
        st.sync.state.store(PFSYNC_S_DEAD, Ordering::Relaxed);
        return;
    }

    if flags & PFSYNC_SI_IOCTL != 0 {
        // all good
        return;
    }

    // state came off the wire
    if flags & PFSYNC_SI_PFSYNC != 0 {
        let state = if st.state_flags() & PFSTATE_ACK != 0 {
            st.new_state_flags(0, PFSTATE_ACK);
            // peer wants an iack, not an insert
            PFSYNC_S_SYNC
        } else {
            PFSYNC_S_PFSYNC
        };
        st.sync.state.store(state, Ordering::Relaxed);
    }
}

/// `pfsync_insert_state(st)`: the state is in the state table. Called without its mutex.
pub fn pfsync_insert_state(st: &PfStateRef) {
    let up = pfsync_hook(st, |_, s, m| {
        match st.sync.state.load(Ordering::Relaxed) {
            q @ (PFSYNC_S_UPD_C | PFSYNC_S_NONE) => {
                if q == PFSYNC_S_UPD_C {
                    // we must have lost a race after insert
                    pfsync_q_del(s, m, st);
                }
                pfsync_q_ins(s, m, st, PFSYNC_S_INS);
            }
            PFSYNC_S_SYNC => {
                st.sync.state.store(PFSYNC_S_NONE, Ordering::Relaxed); // gross
                pfsync_q_ins(s, m, st, PFSYNC_S_IACK);
                pfsync_slice_sched(s); // the peer is waiting
            }
            // state was just inserted by pfsync
            PFSYNC_S_PFSYNC => st.sync.state.store(PFSYNC_S_NONE, Ordering::Relaxed),
            _ => pfsync_invstate("pfsync_insert_state", st),
        }
    });

    // A peer's state, while the interface goes down: the C leaves its mark, at which the next
    // hook that finds the interface up again panics (row 761). The net lock, which the peer's
    // datagram is read under, keeps it from coming up meanwhile.
    if !up
        && matches!(
            st.sync.state.load(Ordering::Relaxed),
            PFSYNC_S_SYNC | PFSYNC_S_PFSYNC
        )
    {
        st.sync.state.store(PFSYNC_S_NONE, Ordering::Relaxed);
    }
}

/// `pfsync_update_state(st)`: a packet changed the state, which the peers are told of within a
/// second; at once when it did so `sc_maxupdates` times, or when a peer spoke of the state in
/// the last two seconds, which means that both see its packets. Called without its mutex.
pub fn pfsync_update_state(st: &PfStateRef) {
    let _ = pfsync_hook(st, |sc, s, m| {
        let mut sync = false;

        match st.sync.state.load(Ordering::Relaxed) {
            // we're already handling it
            PFSYNC_S_UPD_C | PFSYNC_S_UPD => {
                let tcp = st.key[PF_SK_WIRE]
                    .get()
                    .is_some_and(|k| i32::from(k.proto) == IPPROTO_TCP);
                if tcp {
                    let n = st.sync.updates.load(Ordering::Relaxed).wrapping_add(1);
                    st.sync.updates.store(n, Ordering::Relaxed);
                    sync = u32::from(n) >= sc.sc_maxupdates.get();
                }
            }
            PFSYNC_S_INS | PFSYNC_S_DEL | PFSYNC_S_DEAD => {}

            q @ (PFSYNC_S_IACK | PFSYNC_S_NONE) => {
                if q == PFSYNC_S_IACK {
                    pfsync_q_del(s, m, st);
                }
                pfsync_q_ins(s, m, st, PFSYNC_S_UPD_C);
                st.sync.updates.store(0, Ordering::Relaxed);
            }
            _ => pfsync_invstate("pfsync_update_state", st),
        }

        if sync || getuptime() - st.sync.time.get() < 2 {
            pfsync_slice_sched(s);
        }
    });
}

/// `pfsync_delete_state(st)`: the state is out of the state table. Called without its mutex.
pub fn pfsync_delete_state(st: &PfStateRef) {
    // Ended by who marks it so (a peer, `pfctl -F states`), so nobody is told of the end; nor
    // of what it had to say before that. The C says it, with a timeout that the peers refuse
    // (row 920). An ack goes all the same: the peer's packet waits for it.
    let queued = |st: &PfState| {
        let q = st.sync.state.load(Ordering::Relaxed);
        matches!(q, PFSYNC_S_UPD_C | PFSYNC_S_INS | PFSYNC_S_UPD)
    };
    if st.state_flags() & PFSTATE_NOSYNC != 0 && queued(st) {
        let _ = pfsync_with_slice(st, |_, s, m| {
            if queued(st) {
                pfsync_q_del(s, m, st);
            }
        });
        return;
    }

    let _ = pfsync_hook(st, |_, s, m| {
        match st.sync.state.load(Ordering::Relaxed) {
            // let's pretend this never happened
            PFSYNC_S_INS => pfsync_q_del(s, m, st),

            q @ (PFSYNC_S_UPD_C | PFSYNC_S_UPD | PFSYNC_S_IACK | PFSYNC_S_NONE) => {
                if q != PFSYNC_S_NONE {
                    pfsync_q_del(s, m, st);
                }
                pfsync_q_ins(s, m, st, PFSYNC_S_DEL);
                st.sync.updates.store(0, Ordering::Relaxed);
            }
            // XXX we should count this
            PFSYNC_S_DEL | PFSYNC_S_DEAD => {}
            _ => pfsync_invstate("pfsync_delete_state", st),
        }
    });
}

/// `pfsync_clear_states(creatorid, ifname)`: `pfctl -F states`: the peers forget the states
/// that `creatorid` made on the interface `ifname`, on any if it is empty. Called without pf's
/// locks.
pub fn pfsync_clear_states(creatorid: u32, ifname: &[u8], net: &NetHeld<'_>) {
    let section = smr::read();
    let Some(sc) = PFSYNCIF.load(&section).map(|e| e.get().sc) else {
        return;
    };
    sc.sc_refs.take();
    drop(section);

    // strlcpy; the C sends what the mbuf had after the name (row 764).
    let mut name = [0; IFNAMSIZ];
    for (to, from) in name[..IFNAMSIZ - 1].iter_mut().zip(cstr(ifname)) {
        *to = *from;
    }
    let h = PfsyncSubhClr {
        subh: PfsyncSubheader {
            action: PFSYNC_ACT_CLR,
            len: (size_of::<PfsyncClr>() >> 2) as u8,
            count: htons(1),
        },
        clr: PfsyncClr {
            ifname: name,
            creatorid,
        },
    };

    let m = pfsync_mbuf(size_of::<PfsyncSubhClr>(), PFSYNC_MINPKT).and_then(|mut m| {
        let _ = pod::put(pfsync_bytes(&mut m), 0, &h);
        pfsync_encap(sc, m)
    });
    if let Some(m) = m {
        pfsync_sendout(sc, m, net);
    }

    sc.sc_refs.rele_wake();
}

/// `pfsync_state_in_use(st)`: the bulk update goes on from the state, or ends with it: the
/// purge leaves it on the state list. Its caller holds that list's links lock exclusively, and
/// the update moves with it held shared, so the answer stays true for as long as the caller
/// needs it. An interface that is going down asks for nothing: its update ends at the next
/// packet, and the handles it has keep the two states.
pub fn pfsync_state_in_use(st: &PfStateRef) -> bool {
    let sc = PFSYNCIF.load(&smr::read()).map(|e| e.get().sc);
    sc.is_some_and(|sc| {
        let snd = sc.sc_bulk_snd.read();
        let is = |s: &Option<PfStateRef>| s.as_ref().is_some_and(|s| PoolArc::ptr_eq(s, st));
        is(&snd.next) || is(&snd.tail)
    })
}

/// Whether the packet `m`, the first of the new state `st`, is to wait until the peers know the
/// state: `pf_test_rule`'s question for a packet that goes out, and what `pfsync_defer` asks
/// first in the C. The packet stays pf's, which has not done with it: it is
/// [`pfsync_defer`]'s when pf would send it.
pub fn pfsync_would_defer(st: &PfState, m: &Mbuf) -> bool {
    if st.state_flags() & PFSTATE_NOSYNC != 0 || m.m_flags().get() & (M_BCAST | M_MCAST) != 0 {
        return false;
    }
    PFSYNCIF
        .load(&smr::read())
        .is_some_and(|e| e.get().sc.sc_defer.get() != 0)
}

/// `pfsync_defer(st, m)`: the packet `m`, for which [`pfsync_would_defer`] answered yes, waits
/// until a peer says that it has the state `st` or says anything else of it, for
/// [`PFSYNC_DEFER_NSEC`] at most. The packet back, to be sent now, when pfsync went down
/// meanwhile, or without memory.
pub fn pfsync_defer(st: &PfStateRef, m: MbufBox) -> Result<(), MbufBox> {
    let section = smr::read();
    let sc = PFSYNCIF.load(&section).map(|e| e.get().sc);
    let Some(sc) = sc.filter(|sc| sc.sc_defer.get() != 0) else {
        return Err(m);
    };

    let mut m = Some(m);
    let pd = PFSYNC_DEFERRALS_POOL.get(PR_NOWAIT, || PfsyncDeferral {
        pd_entry: OwnedEntry::new(),
        pd_st: st.clone(),
        pd_m: LoanSlot::new(m.take().inspect(|m| {
            let flags = &m.m_pkthdr().pf.flags;
            flags.set(flags.get() | PF_TAG_GENERATED);
        })),
        pd_deadline: AtomicCell::new(),
    });
    let Some(pd) = pd else {
        return m.map_or(Ok(()), Err);
    };

    let (s, mut g) = pfsync_slice_enter(sc, st);
    pd.pd_deadline.set(getnsecuptime() + PFSYNC_DEFER_NSEC);
    g.s_deferrals.push(pd);
    let pd = g.s_deferrals.last();
    st.sync.defer.update(|d| d.set(pd));
    st.sync.deferred.store(true, Ordering::Relaxed);

    let sched = s.s_deferred.get();
    s.s_deferred.set(sched + 1);
    if sched == 0 {
        Pin::static_ref(&s.s_deferrals_tmo).add_nsec(PFSYNC_DEFER_NSEC);
    } else if sched >= PFSYNC_DEFER_LIMIT {
        s.s_deferrals_tmo.del();
        let _ = task_add(s.softnet(), Pin::static_ref(&s.s_deferrals_task));
    }

    pfsync_slice_sched(s);
    Ok(())
}

/// The peers are told of the new state `st` as soon as they can be, not within the second that a
/// change may wait: its first packet, for which [`pfsync_would_defer`] answered yes, is one that
/// pf must not leave here, and an answer to it may come back through a peer. In the C such a
/// packet waits (docs/OPENBSD_BUGS.md, 953, 954 and 961).
pub fn pfsync_tell(st: &PfState) {
    let section = smr::read();
    if let Some(e) = PFSYNCIF.load(&section) {
        pfsync_slice_sched(pfsync_slice(e.get().sc, st));
    }
}

/// The slice's oldest deferral, taken off it and off its state, to which it still refers.
fn pfsync_deferral_first(
    s: &PfsyncSlice,
    m: &mut SliceGuard<'_>,
) -> Option<PoolBox<PfsyncDeferral>> {
    let st = &m.s_deferrals.first()?.pd_st;
    st.sync.defer.update(|d| d.set(None));
    st.sync.deferred.store(false, Ordering::Relaxed);
    s.s_deferred.set(s.s_deferred.get() - 1);
    m.s_deferrals.pop()
}

/// `pfsync_deferred(sc, st)`: a peer has the state: its packet waits no more, if it does.
pub(super) fn pfsync_deferred(sc: &'static Pfsync, st: &PfStateRef, net: &NetHeld<'_>) {
    let pd = {
        let (s, mut m) = pfsync_slice_enter(sc, st);
        let pd = st.sync.defer.take();
        pd.is_some().then(|| {
            st.sync.deferred.store(false, Ordering::Relaxed);
            s.s_deferred.set(s.s_deferred.get() - 1);
            m.s_deferrals.take(pd)
        })
    };

    if let Some(pd) = pd {
        pfsync_defer_output(pd, net);
    }
}

/// `pfsync_deferrals_tmo(arg)`: the first of the slice's packets waited long enough.
fn pfsync_deferrals_tmo(v: &AnyArc) {
    if let Some(SliceArg { s }) = v.downcast_ref::<SliceArg>()
        && s.s_deferred.get() > 0
    {
        let _ = task_add(s.softnet(), Pin::static_ref(&s.s_deferrals_task));
    }
}

/// `pfsync_deferrals_task(arg)`: the packets that waited long enough are sent, and the oldest
/// ones while there are too many.
fn pfsync_deferrals_task(arg: &'static (dyn Any + Send + Sync)) {
    let s = pfsync_slice_arg(arg);
    let mut pds = OwnedList::<PfsyncDeferrals>::new();

    let now = getnsecuptime();
    {
        let mut m = s.s_mtx.lock();
        while let Some(deadline) = m.s_deferrals.first().map(|pd| pd.pd_deadline.get()) {
            if s.s_deferred.get() < PFSYNC_DEFER_LIMIT && now < deadline {
                // It was not old enough. Armed with the mutex held, so never after
                // pfsync_down took them all; the C lets it go first (row 922).
                Pin::static_ref(&s.s_deferrals_tmo).add_nsec(deadline - now);
                break;
            }
            if let Some(pd) = pfsync_deferral_first(s, &mut m) {
                pds.push(pd);
            }
        }
    }

    if pds.is_empty() {
        return;
    }

    net_locked(|net| {
        while let Some(pd) = pds.pop() {
            pfsync_defer_output(pd, net);
        }
    });
}

/// pf's route for the packet of a `route-to` state; a test's own in its place.
fn pfsync_route() -> Option<PfsyncRouteFn> {
    #[cfg(test)]
    if let Some(route) = tests::ROUTE.get() {
        return Some(route);
    }
    PFSYNC_ROUTE.get().copied()
}

/// `pfsync_defer_output(pd)`: the packet goes, on the way its state has it, with the header it
/// has: the C lets `ip_output` write that again (docs/OPENBSD_BUGS.md, row 925). The copy of a
/// `dup-to` state's is pf's to send, before it gives the packet (row 924).
fn pfsync_defer_output(pd: PoolBox<PfsyncDeferral>, net: &NetHeld<'_>) {
    let st = &pd.pd_st;
    let Some(m) = pd.pd_m.take() else {
        return;
    };
    let Some(key) = st.key[PF_SK_WIRE].get() else {
        kpanic(format_args!("pfsync_defer_output: a state with no key"));
    };

    if st.rt().rt == PF_ROUTETO {
        let Some(route) = pfsync_route() else {
            kpanic(format_args!("pfsync_defer_output: no pfsyncattach"));
        };
        let mut reason = 0;
        let (action, mut pdesc) = pf_setup_pdesc(key.af, st.conf.direction, None, m, &mut reason);
        // Not ours any more: the packet goes with its descriptor, and the state's reference with
        // the deferral. The C keeps the three for ever (row 921).
        if action == PF_PASS {
            route(&mut pdesc, st, net);
        }
        return;
    }

    // Nobody waits for the answer.
    let _ = match key.af {
        AF_INET => ip_output(m, None, None, IP_RAWOUTPUT, None, None, 0, net),
        AF_INET6 => ip6_output(m, None, None, 0, None, None, net),
        af => unhandled_af(i32::from(af)),
    };
    // The deferral ends here, its state's reference with it.
    drop(pd);
}

/// `pfsync_update_state_req(sc, st)`: a peer asked for the state, whole. The C panics when the
/// state's end was sent meanwhile (row 762): there is nothing to answer then.
pub(super) fn pfsync_update_state_req(sc: &'static Pfsync, st: &PfStateRef) {
    let (s, mut m) = pfsync_slice_enter(sc, st);

    match st.sync.state.load(Ordering::Relaxed) {
        q @ (PFSYNC_S_UPD_C | PFSYNC_S_IACK | PFSYNC_S_NONE) => {
            if q != PFSYNC_S_NONE {
                pfsync_q_del(s, &mut m, st);
            }
            pfsync_q_ins(s, &mut m, st, PFSYNC_S_UPD);
        }
        // we're already handling it
        PFSYNC_S_INS | PFSYNC_S_UPD | PFSYNC_S_DEL | PFSYNC_S_DEAD => {}
        _ => pfsync_invstate("pfsync_update_state_req", st),
    }

    pfsync_slice_sched(s);
}

/// `pfsync_slice_enter_tdb(sc, t)`: just use the first slice for all ipsec (for now) until it's
/// more obvious what property (eg, spi) we can distribute tdbs over slices with.
fn pfsync_slice_enter_tdb(sc: &'static Pfsync) -> (&'static PfsyncSlice, SliceGuard<'static>) {
    let s = &sc.sc_slices[0];
    (s, s.s_mtx.lock())
}

/// `pfsync_tdb_ins(s, tdb)`: the SA joins what the slice will send, with a reference of the
/// queue's.
fn pfsync_tdb_ins(s: &'static PfsyncSlice, m: &mut SliceGuard<'_>, tdb: &Tdb) {
    let first = s.s_tdb_q.is_empty(m);
    pfsync_slice_grow(s, m, first, size_of::<PfsyncTdb>());

    let Some(tdb) = PoolArc::from_ref(tdb) else {
        kpanic(format_args!("pfsync_tdb_ins: an SA of no pool"));
    };
    s.s_tdb_q.insert_tail(m, tdb.as_pin());
    tdb.tdb_updates.store(0, Ordering::Relaxed);
    PoolArc::forget(tdb);

    pfsync_slice_arm(s);
}

/// `pfsync_tdb_del(s, tdb)`: the SA leaves what the slice will send; the queue's reference is
/// the caller's to give back.
fn pfsync_tdb_del(s: &PfsyncSlice, m: &mut SliceGuard<'_>, tdb: &Tdb) {
    s.s_tdb_q.remove(m, tdb);

    let last = s.s_tdb_q.is_empty(m);
    pfsync_slice_shrink(m, last, size_of::<PfsyncTdb>());
}

/// `pfsync_update_tdb(tdb, output)`: a packet changed the SA's counters, which the peers are
/// told of within a second. Called with the net lock and without the SA's mutex. `output` is
/// whether the packet left, for [`pfsync_out_tdb`]: an SA goes one way, so what it was queued
/// with holds until it is sent. The C does not read it (OPENBSD_BUGS row 748).
pub fn pfsync_update_tdb<W: Witness + ?Sized>(net: &W, tdb: &Tdb, output: bool) {
    let section = smr::read();
    let Some(sc) = PFSYNCIF.load(&section).map(|e| e.get().sc) else {
        return;
    };
    let (s, mut m) = pfsync_slice_enter_tdb(sc);

    // TDBF_PFSYNC is only changed while the slice mtx is held
    if tdb.has_flags(TDBF_PFSYNC) {
        if tdb.tdb_updates.fetch_add(1, Ordering::Relaxed) + 1 >= sc.sc_maxupdates.get() {
            pfsync_slice_sched(s);
        }
        return;
    }

    {
        let mut g = tdb.lock();
        // Its pfsync_delete_tdb may have run: nothing would take it off again.
        if g.has_flags(TDBF_DELETED) {
            return;
        }
        let n = tdb.n.get(net);
        g.tdb_sync = Some(TdbSync {
            s,
            spi: n.tdb_spi,
            dst: n.tdb_dst,
            sproto: n.tdb_sproto,
        });
        g.clr_flags(TDBF_PFSYNC_RPL);
        g.set_flags(TDBF_PFSYNC | if output { TDBF_PFSYNC_RPL } else { 0 });
    }
    pfsync_tdb_ins(s, &mut m, tdb);

    // XXX no sync timestamp on tdbs to check
}

/// `pfsync_delete_tdb(tdb)`: the SA, marked `TDBF_DELETED`, leaves pfsync's queue, and no
/// slice holds it when this returns. It is found through the SA, so an interface that is going
/// down makes no difference.
pub fn pfsync_delete_tdb(tdb: &Tdb) {
    let Some(s) = tdb.lock().tdb_sync.as_ref().map(|sync| sync.s) else {
        return;
    };

    let mut m = s.s_mtx.lock();
    // TDBF_PFSYNC is only changed while the slice mtx is held
    if tdb.has_flags(TDBF_PFSYNC) {
        pfsync_tdb_del(s, &mut m, tdb);
        tdb.lock().clr_flags(TDBF_PFSYNC);

        // The caller still has its own reference, or the tables'.
        let last = PoolArc::drop_parked(tdb);
        kassert!(last.is_none());
        drop(last);
    }
}

/// `pfsync_sysctl_pfsyncstat(oldp, oldlenp, newp)`: `struct pfsyncstats`, read only.
fn pfsync_sysctl_pfsyncstat(req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    let pfsyncstat = PFSYNC_COUNTERS.read();

    rdstruct(req, bytes_of(&pfsyncstat))
}

/// `pfsync_sysctl(name, namelen, ...)`: `net.inet.pfsync`.
pub fn pfsync_sysctl(name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    // All sysctl names at this level are terminal.
    let [n] = *name else {
        return Err(Errno::ENOTDIR);
    };

    match n {
        PFSYNCCTL_STATS => pfsync_sysctl_pfsyncstat(req),
        _ => Err(Errno::ENOPROTOOPT),
    }
}

/// Forgets the running interface of an earlier test, whose record lives in that test's memory.
#[cfg(any(test, feature = "doubles"))]
pub fn pfsync_test_reset() {
    let w = PFSYNCIF_LK.lock();
    core::mem::forget(PFSYNCIF.take(&w));
}

/// The next packet of the bulk update sent, if its timeout is over: the thread that runs it is
/// down in the host tests. Whether it was. `bsd`'s differential test calls this.
#[cfg(any(test, feature = "doubles"))]
pub fn pfsync_test_bulk_again() -> bool {
    let sc = PFSYNCIF.load(&smr::read()).map(|e| e.get().sc);
    let due = sc.and_then(|sc| crate::time::timeout::take_due_proc(&sc.snd_tmo));
    due.map(|run| run()).is_some()
}

/// First packets are held back from now on (`ifconfig pfsync0 defer`). `bsd`'s differential
/// test calls this.
#[cfg(any(test, feature = "doubles"))]
pub fn pfsync_test_defer() {
    if let Some(e) = PFSYNCIF.load(&smr::read()) {
        e.get().sc.sc_defer.set(1);
    }
}

/// The first packets that wait have waited long enough: the clock stands still in the host
/// tests. `bsd`'s differential test calls this.
#[cfg(any(test, feature = "doubles"))]
pub fn pfsync_test_late() {
    let section = smr::read();
    for s in PFSYNCIF
        .load(&section)
        .iter()
        .flat_map(|e| &e.get().sc.sc_slices)
    {
        let m = s.s_mtx.lock();
        m.s_deferrals.iter().for_each(|pd| pd.pd_deadline.set(0));
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    use core::ptr;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::atomic::AtomicBool;
    use std::sync::{Mutex, MutexGuard, PoisonError};
    use std::time::Instant;
    use std::vec;
    use std::vec::Vec;

    use hal::user::bytes_of_mut;
    use sysdefs::base::endian::{htonl, ntohl};
    use sysdefs::base::pod::AbiPod;
    use sysdefs::net::if_::IFF_CANTCHANGE;
    use sysdefs::net::pfvar::{
        PF_DUPTO, PF_OUT, PF_REPLYTO, PF_SK_STACK, PFSTATE_ALLOWOPTS, PfAddr,
    };
    use sysdefs::netinet::in_::{IPPROTO_AH, IPPROTO_ESP};
    use sysdefs::netinet6::ip6_var::Ip6statCounters;

    use super::*;
    use crate::base::task::{run_next_by_hand, worklist_is_empty};
    use crate::net::if_::tests::{UBUF, as_user, with_smr_thread};
    use crate::net::if_::{if_clone_destroy, if_deactivate, if_ioctl};
    use crate::net::if_pfsync_input::pfsync_input4;
    use crate::net::mbuf::{MBUFPL, m_copyback, mq_len};
    use crate::net::pf::link::testinp::TestInp;
    use crate::net::pf::pd::testpd::Rng;
    use crate::net::pf::pfvar::{PF_STATUS, PfRuleRef, PfStatePeer};
    use crate::net::pf::pfvar_priv::{
        PF_STATE_KEY_PL, PF_STATE_PL, PfStateConf, PfStateHandles, PfStateKey, PfStateRt, pf_lock,
        testpf,
    };
    use crate::net::pf::purge::{pf_free_state, pf_remove_state, teststate};
    use crate::net::pf::rule::pf_default_rule_init;
    use crate::netinet::in_pcb::testinet::{self, InetDriver};
    use crate::netinet::ip_ipsp::testipsec::{self, put, su};
    use crate::netinet::ip_ipsp::{TDB_POOL, puttdb, tdb_alloc, tdb_delete, tdb_readdress};
    use crate::netinet::ip_var::{IPCOUNTERS, IpstatCounters};
    use crate::netinet::tcp_subr::testtcp;
    use crate::netinet6::ip6_var::IP6COUNTERS;
    use crate::proc::Thread;
    use crate::testutil::fail_pool;
    use crate::time::clock::ticks;
    use crate::time::{tc, timeout};

    type G = testinet::G;
    use PfsyncBulkReqEvent as E;
    use PfsyncBulkReqState as S;

    /// The address of the sync interface.
    const SRC: [u8; 4] = [10, 0, 3, 1];
    /// `224.0.0.240`.
    const GROUP: [u8; 4] = [224, 0, 0, 240];

    /// The clock's lock, the timeout wheel's, pf's turn and the network fixture's, in the order they are
    /// taken; no timeout of the test is left on the wheel.
    pub(crate) struct Held {
        p: &'static Thread<G>,
        _locks: [MutexGuard<'static, ()>; 4],
    }

    impl Drop for Held {
        fn drop(&mut self) {
            // A test that fails under the net lock or the kernel lock lets them go: no guard
            // holds them, and the next test would wait for a thread that is gone.
            if std::thread::panicking() {
                if netlock::held_detached() {
                    netlock::unlock();
                }
                hal::sync::klock::release_all();
            }
            timeout::timeout_test_reset();
            pfsync_test_reset();
            PF_STATUS.running.set(0);
        }
    }

    /// `pfsync_is_up()`: whether an interface runs.
    fn is_up() -> bool {
        PFSYNCIF.load(&smr::read()).is_some()
    }

    fn locked<T>(l: &'static Mutex<T>) -> MutexGuard<'static, T> {
        l.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Nothing steps the clock or ticks the wheel beside the test; the interface layer, and no
    /// pfsync interface; pf's default rule, and no state anywhere. Every test has pf's turn,
    /// with states or without: the states of another's would be told to this one's `pfsync0`.
    /// It is taken where pflow(4)'s tests take it, after the wheel's and before the network's.
    pub(crate) fn setup() -> Held {
        let [clock, wheel] = turns();
        let pf = teststate::setup();
        pf_default_rule_init(&mut pf_lock()).expect("a rule");
        let (net, p) = testtcp::setup();
        start();
        Held {
            p,
            _locks: [clock, wheel, pf, net],
        }
    }

    /// The clock's lock and the wheel's, which come before pf's.
    pub(crate) fn turns() -> [MutexGuard<'static, ()>; 2] {
        let clock = locked(&tc::tests::LOCK);
        let wheel = locked(&timeout::tests::LOCK);
        timeout::startup(100, 10_000, 10_000_000);
        [clock, wheel]
    }

    /// No timeout and no pfsync interface, whatever a test before left.
    fn start() {
        timeout::timeout_test_reset();
        pfsync_test_reset();
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| pfsyncattach::<G, TestInp>(1));
    }

    /// `pfsync0` up over `em9` with `defer`, its bulk update over, for a test of pf's that holds
    /// [`turns`], pf's and the memory's.
    #[cfg(feature = "pfsync")]
    pub(crate) struct Deferring(&'static Pfsync);

    #[cfg(feature = "pfsync")]
    impl Deferring {
        pub(crate) fn new() -> Self {
            start();
            let (sc, ..) = synced();
            assert_eq!(up(sc), Ok(()));
            evt(sc, E::BusStart);
            evt(sc, E::BusEnd);
            defer(sc, true);
            Self(sc)
        }

        /// The queues that the packets that wait were put in.
        pub(crate) fn waiting(&self) -> Vec<u32> {
            let of = |s: &PfsyncSlice| {
                let m = s.s_mtx.lock();
                let qid = |m: &Option<MbufBox>| m.as_ref().map_or(0, |m| m.m_pkthdr().pf.qid.get());
                let v = m.s_deferrals.iter().map(|pd| pd.pd_m.update(|m| qid(m)));
                v.collect::<Vec<_>>()
            };
            self.0.sc_slices.iter().flat_map(of).collect()
        }

        /// A peer has the state: its packet, if one waits, goes.
        pub(crate) fn acked(&self, st: &PfStateRef) {
            net_locked(|net| pfsync_deferred(self.0, st, net));
        }

        /// Whether a slice was to be sent at once; none is now.
        pub(crate) fn soon(&self) -> bool {
            let off = |s: &'static PfsyncSlice| task_del(s.softnet(), &s.s_task);
            self.0.sc_slices.iter().filter(|s| off(s)).count() != 0
        }

        /// Whether the change of `st` is to be told.
        pub(crate) fn tells(&self, st: &PfState) -> bool {
            mark(st) != PFSYNC_S_NONE
        }
    }

    #[cfg(feature = "pfsync")]
    impl Drop for Deferring {
        fn drop(&mut self) {
            if !std::thread::panicking() {
                assert_eq!(down(self.0), Ok(()));
            }
            timeout::timeout_test_reset();
            pfsync_test_reset();
        }
    }

    /// `f` under the kernel lock (the cloners' and the requests' context).
    pub(crate) fn klocked<R>(f: impl FnOnce() -> R) -> R {
        hal::sync::klock::kernel_lock();
        let r = f();
        hal::sync::klock::kernel_unlock();
        r
    }

    /// `ifconfig pfsync0 create`.
    pub(crate) fn create() -> &'static Pfsync {
        assert_eq!(klocked(|| PFSYNC_CLONER.create(0)), Ok(()));
        let ifp0 = klocked(|| IfRef::unit(&clone_name(b"pfsync", 0))).expect("created");
        pfsync_of(ifp0.ifp())
    }

    /// `ifconfig pfsync0 destroy`.
    fn destroy() -> Result<(), Errno> {
        klocked(|| with_smr_thread(|| if_clone_destroy(b"pfsync0")))
    }

    /// The driver's answer to a request, as `ifioctl` asks it, under both locks.
    fn req<T: AbiPod>(sc: &'static Pfsync, cmd: u64, arg: &mut T) -> Result<(), Errno> {
        klocked(|| {
            netlock::lock();
            let r = if_ioctl(&sc.sc_if, cmd, bytes_of_mut(core::slice::from_mut(arg)));
            netlock::unlock();
            r
        })
    }

    /// `SIOCSIFFLAGS` of `flags`, as `ifioctl` does it: the old flags come back with an error.
    fn flags(sc: &'static Pfsync, flags: i32) -> Result<(), Errno> {
        let ifp = &sc.sc_if;
        let old = ifp.if_flags.get();
        ifp.if_flags.set(old & IFF_CANTCHANGE | flags);
        let r = with_smr_thread(|| req(sc, SIOCSIFFLAGS, &mut Ifreq::zeroed()));
        if r.is_err() {
            ifp.if_flags.set(old);
        }
        r
    }

    /// `ifconfig pfsync0 up`.
    pub(crate) fn up(sc: &'static Pfsync) -> Result<(), Errno> {
        flags(sc, IFF_UP)
    }

    /// `ifconfig pfsync0 down`.
    pub(crate) fn down(sc: &'static Pfsync) -> Result<(), Errno> {
        flags(sc, 0)
    }

    /// `SIOCSETPFSYNC` of `r`.
    fn set(sc: &'static Pfsync, r: &Pfsyncreq) -> Result<(), Errno> {
        UserPtr::<Pfsyncreq>::new(UBUF).copyout(r).expect("copyout");
        let mut ifr = Ifreq::zeroed();
        ifr.set_ifr_data(UBUF as u64);
        req(sc, SIOCSETPFSYNC, &mut ifr)
    }

    /// `SIOCGETPFSYNC`.
    fn get(sc: &'static Pfsync) -> Pfsyncreq {
        let mut ifr = Ifreq::zeroed();
        ifr.set_ifr_data(UBUF as u64);
        assert_eq!(req(sc, SIOCGETPFSYNC, &mut ifr), Ok(()));
        UserPtr::<Pfsyncreq>::new(UBUF).copyin().expect("copyin")
    }

    fn mtu(sc: &'static Pfsync, mtu: i32) -> Result<(), Errno> {
        let mut ifr = Ifreq::zeroed();
        ifr.set_ifr_mtu(mtu);
        req(sc, SIOCSIFMTU, &mut ifr)
    }

    fn parent(name: &[u8]) -> IfParent {
        let mut p = IfParent::default();
        p.ifp_parent[..name.len()].copy_from_slice(name);
        p
    }

    /// A request for the sync interface `dev`, the rest as a fresh interface has it.
    fn syncdev(dev: &[u8]) -> Pfsyncreq {
        let mut r = Pfsyncreq {
            pfsyncr_maxupdates: 128,
            ..Pfsyncreq::default()
        };
        r.pfsyncr_syncdev[..dev.len()].copy_from_slice(dev);
        r
    }

    fn addr(a: [u8; 4]) -> InAddr {
        InAddr {
            s_addr: u32::from_ne_bytes(a),
        }
    }

    /// The sync interface `em9`.
    fn wire() -> (&'static Ifnet, &'static InetDriver) {
        testinet::iface(b"em9", SRC)
    }

    /// A `pfsync0` over [`wire`], down.
    pub(crate) fn synced() -> (&'static Pfsync, &'static Ifnet, &'static InetDriver) {
        let (ifp0, d) = wire();
        let sc = create();
        assert_eq!(set(sc, &syncdev(b"em9")), Ok(()));
        (sc, ifp0, d)
    }

    fn sent(d: &InetDriver) -> u32 {
        d.sent.load(Ordering::Relaxed)
    }

    pub(crate) fn stat(c: PfsyncCounters) -> u64 {
        PFSYNC_COUNTERS.read()[c as usize]
    }

    /// `req_state`, `req_tries`, `req_demoted`, and the seconds `req_tmo` has left.
    fn bulk(sc: &Pfsync) -> (S, u32, bool, Option<i32>) {
        let r = sc.sc_bulk_req.read();
        // `ticks` starts minutes before INT_MAX, and a bulk update may take longer.
        let left = || sc.req_tmo.time().wrapping_sub(ticks()) / timeout::hz();
        let wait = sc.req_tmo.pending().then(left);
        (r.state, r.tries, r.demoted, wait)
    }

    /// The name of `req_state`.
    pub(crate) fn bulk_state(sc: &Pfsync) -> &'static str {
        PFSYNC_BULK_REQ_STATE_NAMES[bulk(sc).0 as usize]
    }

    fn evt(sc: &'static Pfsync, e: E) {
        net_locked(|net| pfsync_bulk_req_evt(sc, e, net));
    }

    /// `n` seconds on the wheel.
    fn secs(n: i32) {
        for _ in 0..n * timeout::hz() {
            timeout::tick_once();
        }
    }

    /// `pfsync0` up over `em9`, its bulk update over, and no SA.
    struct Sas {
        sc: &'static Pfsync,
        s: &'static PfsyncSlice,
        d: &'static InetDriver,
        _turn: MutexGuard<'static, ()>,
        _held: Held,
    }

    fn sas() -> Sas {
        testipsec::clock();
        let held = setup();
        let turn = testipsec::setup();
        let (sc, _, d) = synced();
        assert_eq!(up(sc), Ok(()));
        evt(sc, E::BusStart);
        evt(sc, E::BusEnd);
        Sas {
            sc,
            s: &sc.sc_slices[0],
            d,
            _turn: turn,
            _held: held,
        }
    }

    impl Sas {
        /// `s_len`, and the SPIs of the queue in its order.
        fn queue(&self) -> (usize, Vec<u32>) {
            let m = self.s.s_mtx.lock();
            let spi = |t: &Tdb| {
                let g = t.lock();
                assert!(g.has_flags(TDBF_PFSYNC));
                ntohl(g.tdb_sync.as_ref().expect("a copy").spi)
            };
            (m.s_len, self.s.s_tdb_q.iter(&m).map(spi).collect())
        }

        /// The softnet has nothing left to do; how many datagrams left.
        fn softnet(&self) -> u32 {
            let before = sent(self.d);
            let tq = self.s.softnet();
            while !worklist_is_empty(tq) {
                run_next_by_hand(tq);
            }
            sent(self.d) - before
        }

        /// The records of the last datagram, which holds nothing but SAs.
        fn records(&self) -> Vec<PfsyncTdb> {
            let b = self.d.last.lock().expect("the datagram").clone();
            let n = (b.len() - 44) / TDBLEN;
            assert_eq!(b.len(), 44 + n * TDBLEN);
            assert_eq!(b[2..4], (b.len() as u16).to_be_bytes());
            assert_eq!(b[8..10], [255, 240]);
            assert_eq!(b[20..22], [6, 0]);
            assert_eq!(b[22..24], (b.len() as u16 - 20).to_be_bytes());
            assert_eq!(b[40..42], [15, 13]);
            assert_eq!(b[42..44], (n as u16).to_be_bytes());
            (0..n)
                .map(|i| pod::at(&b, 44 + i * TDBLEN).expect("a record"))
                .collect()
        }
    }

    const TDBLEN: usize = 52;
    /// How many SAs a datagram of 1500 bytes holds.
    const FULL: usize = 28;
    const A: u32 = 0x0a00_0001;
    const B: u32 = 0x0a00_0002;

    /// An SA from `A` to `B` on the tables.
    fn esp(spi: u32) -> PoolArc<Tdb> {
        net_locked(|net| put(&mut net.writer(), spi, A, B, IPPROTO_ESP))
    }

    fn esps(first: u32, n: u32) -> Vec<PoolArc<Tdb>> {
        (first..first + n).map(esp).collect()
    }

    /// What a packet that leaves does to its SA last.
    fn update(tdb: &Tdb) {
        net_locked(|net| pfsync_update_tdb(&net.reader(), tdb, true));
    }

    /// What a packet that came does.
    fn update_in(tdb: &Tdb) {
        net_locked(|net| pfsync_update_tdb(&net.reader(), tdb, false));
    }

    fn delete(tdb: &Tdb) {
        net_locked(|net| tdb_delete(&net.reader(), tdb));
    }

    /// The references of an SA on the tables that the test holds: two, and one more in a queue.
    fn refs(tdb: &PoolArc<Tdb>) -> (usize, bool) {
        (PoolArc::count(tdb), tdb.has_flags(TDBF_PFSYNC))
    }

    #[test]
    fn a_second_later_the_peers_know_the_sas() {
        let g = sas();
        assert_eq!(g.queue(), (40, vec![]));

        let mut v = esps(0x1000, 3);
        // An AH SA of another routing domain, to an IPv6 address.
        let mut six = SockaddrUnion::new();
        for (i, b) in six.as_bytes_mut().iter_mut().enumerate() {
            *b = 0x80 + i as u8;
        }
        six.set_sa_len(28);
        six.set_sa_family(AF_INET6);
        v.push(net_locked(|net| {
            let mut w = net.writer();
            let tdb = tdb_alloc(3);
            let n = tdb.n.get_mut(&mut w);
            n.tdb_spi = htonl(0x1003);
            n.tdb_dst = six;
            n.tdb_sproto = IPPROTO_AH as u8;
            puttdb(&mut w, &tdb);
            tdb
        }));

        for (i, tdb) in v.iter().enumerate() {
            assert_eq!(refs(tdb), (2, false));
            // The odd ones are incoming.
            if i % 2 == 1 {
                update_in(tdb);
            } else {
                update(tdb);
            }
            assert_eq!(refs(tdb), (3, true));
            // Again: it is there already.
            update(tdb);
            assert_eq!(refs(tdb), (3, true));
            assert_eq!(tdb.tdb_updates.load(Ordering::Relaxed), 1);
            let spis: Vec<u32> = (0x1000..=0x1000 + i as u32).collect();
            assert_eq!(g.queue(), (44 + (i + 1) * TDBLEN, spis));
        }
        assert!(g.s.s_tmo.pending());
        assert_eq!(g.softnet(), 0, "not yet");

        // What is sent is what they say when it is written.
        let at = |i: usize| 0x0102_0304_0506_0700 + i as u64;
        for (i, tdb) in v.iter().enumerate() {
            tdb.lock().tdb_rpl = at(i);
            tdb.tdb_cur_bytes.store(at(i) << 4, Ordering::Relaxed);
        }
        let opackets = stat(PfsyncCounters::PfsyncsOpackets);
        secs(2);
        assert_eq!(g.softnet(), 1);
        assert_eq!(stat(PfsyncCounters::PfsyncsOpackets), opackets + 1);

        for (i, r) in g.records().into_iter().enumerate() {
            let last = i == 3;
            let want = PfsyncTdb {
                spi: htonl(0x1000 + i as u32),
                dst: if last {
                    *six.as_bytes()
                } else {
                    *su(B).as_bytes()
                },
                rpl: (at(i) + if i % 2 == 1 { 0 } else { 16384 }).to_be(),
                cur_bytes: (at(i) << 4).to_be(),
                sproto: if last { IPPROTO_AH } else { IPPROTO_ESP } as u8,
                updates: 0,
                rdomain: if last { htons(3) } else { 0 },
            };
            assert_eq!(r, want, "{i}");
        }
        assert_eq!(g.records().len(), 4);

        // And that is all.
        for tdb in &v {
            assert_eq!(refs(tdb), (2, false));
        }
        assert_eq!(g.queue(), (40, vec![]));
        assert!(!g.s.s_tmo.pending());
        secs(2);
        assert_eq!(g.softnet(), 0);
        // The next change starts again.
        update(&v[1]);
        assert_eq!(g.queue(), (44 + TDBLEN, vec![0x1001]));
        assert!(g.s.s_tmo.pending());
        assert_eq!(down(g.sc), Ok(()));
    }

    /// A peer reads what the slice wrote.
    #[test]
    fn a_datagram_of_sas_goes_round() {
        let g = sas();
        let v = esps(0x1000, 5);
        for (i, tdb) in v.iter().enumerate() {
            tdb.lock().tdb_rpl = 1000 + i as u64;
            tdb.tdb_cur_bytes.store(5000 + i as u64, Ordering::Relaxed);
            update(tdb);
        }
        secs(2);
        assert_eq!(g.softnet(), 1);
        for tdb in &v {
            tdb.lock().tdb_rpl = 7;
            tdb.tdb_cur_bytes.store(8, Ordering::Relaxed);
        }

        let b = g.d.last.lock().expect("the datagram").clone();
        let mut m = crate::net::mbuf::tests::packet(&[b.len()]);
        assert_eq!(m_copyback(&mut m, 0, &b, M_DONTWAIT), Ok(()));
        m.m_pkthdr().ph_ifidx.set(g.sc.sc_sync_ifidx.get());
        PF_STATUS.running.set(1);
        let mut mp = Some(m);
        net_locked(|net| pfsync_input4(&mut mp, net));
        PF_STATUS.running.set(0);

        for (i, tdb) in v.iter().enumerate() {
            // The peer numbers past what this one may have sent since.
            assert_eq!(tdb.lock().tdb_rpl, 1000 + 16384 + i as u64);
            let bytes = tdb.tdb_cur_bytes.load(Ordering::Relaxed);
            assert_eq!(bytes, 5000 + i as u64);
        }
        assert_eq!(down(g.sc), Ok(()));
    }

    #[test]
    fn an_sa_is_sent_with_the_address_it_has_then() {
        let g = sas();
        let tdb = esp(0x1000);
        update(&tdb);
        // SADB_UPDATE, while it waits.
        let (src, dst) = (su(B + 1), su(B + 2));
        net_locked(|net| tdb_readdress(&mut net.writer(), &tdb, Some(&src), Some(&dst)));
        tdb.lock().tdb_rpl = 9;
        secs(2);
        assert_eq!(g.softnet(), 1);
        let [r] = g.records()[..] else {
            panic!("one record");
        };
        assert_eq!({ r.dst }, *dst.as_bytes());
        assert_eq!({ r.rpl }, (9 + 16384u64).to_be());
        assert_eq!(refs(&tdb), (2, false));

        // Counters at their end wrap, as the C's u_int64_t.
        tdb.lock().tdb_rpl = u64::MAX;
        update(&tdb);
        secs(2);
        assert_eq!(g.softnet(), 1);
        assert_eq!({ g.records()[0].rpl }, 16383u64.to_be());

        // The next message is an incoming SA's (the C's argument, row 748): its counter is the
        // window's, and a peer that had it larger would drop good packets.
        tdb.lock().tdb_rpl = 9;
        update_in(&tdb);
        secs(2);
        assert_eq!(g.softnet(), 1);
        assert_eq!({ g.records()[0].rpl }, 9u64.to_be());
        assert_eq!(down(g.sc), Ok(()));
    }

    /// `s_len` says what the queue makes, whatever comes and goes, and no datagram is larger
    /// than the MTU.
    #[test]
    fn the_length_is_the_queue_s() {
        let g = sas();
        let v = esps(0, 40);
        let mut rng = Rng(0x5a);
        let mut model: Vec<u32> = Vec::new();
        let (mut full, mut left) = (0, 0);
        for step in 0..3000 {
            let i = rng.below(v.len()) as u32;
            let tdb = &v[i as usize];
            if let Some(at) = model.iter().position(|&q| q == i) {
                if rng.below(4) == 0 {
                    pfsync_delete_tdb(tdb);
                    model.remove(at);
                    assert_eq!(refs(tdb), (2, false));
                } else {
                    update(tdb);
                }
            } else {
                update(tdb);
                if model.len() == FULL {
                    model.clear();
                    full += 1;
                }
                model.push(i);
                assert_eq!(refs(tdb), (3, true));
            }
            let len = if model.is_empty() {
                40
            } else {
                44 + model.len() * TDBLEN
            };
            assert_eq!(g.queue(), (len, model.clone()), "{step}");
            if mq_len(&g.s.s_sendq) == PFSYNC_SENDQ_LEN {
                left += g.softnet();
                assert_eq!(g.records().len(), FULL);
            }
        }
        left += g.softnet();
        assert!(full > 20, "{full}");
        assert_eq!(left, full);
        assert_eq!(down(g.sc), Ok(()));
        for tdb in &v {
            assert_eq!(refs(tdb), (2, false));
        }
    }

    #[test]
    fn sixteen_full_datagrams_wait_and_no_more() {
        let g = sas();
        let out = MBUFPL.nout();
        let v = esps(0, 40);
        // Each FULL of them, and the first of the next.
        for i in 0..FULL * 17 + 1 {
            update(&v[i % v.len()]);
        }
        assert_eq!(mq_len(&g.s.s_sendq), PFSYNC_SENDQ_LEN);
        assert_eq!(crate::net::mbuf::mq_drops(&g.s.s_sendq), 1);
        assert_eq!(MBUFPL.nout(), out + 16);
        assert_eq!(g.queue().1.len(), 1);
        assert_eq!(g.softnet(), 16);
        assert_eq!(MBUFPL.nout(), out);

        // A datagram that waits when the interface goes down is sent by its task, or freed when
        // the task is taken off before it runs.
        for taken_off in [false, true] {
            for tdb in &v[..=FULL] {
                update(tdb);
            }
            assert_eq!(mq_len(&g.s.s_sendq), 1);
            if taken_off {
                assert!(task_del(g.s.softnet(), &g.s.s_send));
            }
            assert_eq!(down(g.sc), Ok(()));
            assert_eq!(mq_len(&g.s.s_sendq), 0);
            assert_eq!(MBUFPL.nout(), out);
            for tdb in &v {
                assert_eq!(refs(tdb), (2, false));
            }
            assert_eq!(up(g.sc), Ok(()));
        }
        assert_eq!(down(g.sc), Ok(()));
    }

    #[test]
    fn a_datagram_that_no_mbuf_holds_is_forgotten() {
        let g = sas();
        let v = esps(0, FULL as u32 + 1);
        let onomem = stat(PfsyncCounters::PfsyncsOnomem);

        for tdb in &v[..3] {
            update(tdb);
        }
        secs(2);
        fail_pool("mbufpl", 1);
        assert_eq!(g.softnet(), 0);
        fail_pool("", 0);
        assert_eq!(stat(PfsyncCounters::PfsyncsOnomem), onomem + 1);
        assert_eq!(g.queue(), (40, vec![]));
        assert!(!g.s.s_tmo.pending());
        for tdb in &v {
            assert_eq!(refs(tdb), (2, false));
        }

        // A full one: the SA that did not fit is the first of the next.
        for tdb in &v[..FULL] {
            update(tdb);
        }
        fail_pool("mcl2k", 1);
        update(&v[FULL]);
        fail_pool("", 0);
        assert_eq!(stat(PfsyncCounters::PfsyncsOnomem), onomem + 2);
        assert_eq!(g.queue(), (44 + TDBLEN, vec![FULL as u32]));
        assert_eq!(mq_len(&g.s.s_sendq), 0);
        assert!(g.s.s_tmo.pending());
        assert_eq!(down(g.sc), Ok(()));
    }

    #[test]
    fn an_sa_that_changes_much_is_sent_at_once() {
        let g = sas();
        let tdb = esp(0x1000);
        // The limit of 3 twice: an SA that is queued again is counted from 0.
        for maxupdates in [3, 3, 1, 0] {
            let r = Pfsyncreq {
                pfsyncr_maxupdates: maxupdates,
                ..syncdev(b"em9")
            };
            assert_eq!(set(g.sc, &r), Ok(()));
            // The first change, and one less than the limit.
            for _ in 0..maxupdates.max(1) {
                update(&tdb);
                assert_eq!(g.softnet(), 0);
            }
            update(&tdb);
            assert!(g.s.s_task.pending());
            assert_eq!(g.softnet(), 1);
            assert_eq!(g.records().len(), 1);
            assert_eq!(refs(&tdb), (2, false));
        }

        // The datagram written because it is full takes the task with it.
        let v = esps(0x2000, FULL as u32);
        for tdb in &v {
            update(tdb);
            update(tdb);
        }
        assert!(g.s.s_task.pending() && !g.s.s_send.pending());
        update(&tdb);
        assert!(!g.s.s_task.pending() && g.s.s_send.pending());
        assert_eq!(g.softnet(), 1);
        assert_eq!(g.records().len(), FULL);
        assert_eq!(g.queue().1, [0x1000]);
        assert_eq!(down(g.sc), Ok(()));
    }

    #[test]
    fn a_deleted_sa_leaves_the_queue() {
        let g = sas();
        let items = TDB_POOL.nout();
        let v = esps(0x1000, 3);
        for tdb in &v {
            update(tdb);
        }
        delete(&v[1]);
        assert_eq!(PoolArc::count(&v[1]), 1, "the test's");
        assert_eq!(g.queue(), (44 + 2 * TDBLEN, vec![0x1000, 0x1002]));
        // A packet that still has it changes nothing any more.
        update(&v[1]);
        assert_eq!(refs(&v[1]), (1, false));
        assert_eq!(g.queue().1.len(), 2);

        // The queue does not keep an SA whose last user has gone.
        let first = v.into_iter().next().expect("three");
        assert_eq!(TDB_POOL.nout(), items + 2);
        delete(&first);
        drop(first);
        assert_eq!(TDB_POOL.nout(), items + 1);
        secs(2);
        assert_eq!(g.softnet(), 1);
        assert_eq!({ g.records()[0].spi }, htonl(0x1002));

        // One deleted when its slice is written, and one that never was in it.
        let (a, b) = (esp(0x1004), esp(0x1005));
        update(&a);
        secs(2);
        assert_eq!(g.softnet(), 1);
        delete(&a);
        delete(&b);
        assert_eq!((PoolArc::count(&a), PoolArc::count(&b)), (1, 1));
        assert_eq!(g.queue(), (40, vec![]));
        assert_eq!(down(g.sc), Ok(()));
    }

    /// An SA deleted between the end of `PFSYNCIF` and that of the slices, and later.
    #[test]
    fn a_delete_finds_the_slice_of_an_interface_that_goes_down() {
        let g = sas();
        let items = TDB_POOL.nout();
        let v = esps(0x1000, 4);
        for tdb in &v[..3] {
            update(tdb);
        }

        let old = PFSYNCIF.take(&PFSYNCIF_LK.lock());
        with_smr_thread(|| {
            drop(old);
            smr::barrier(false);
        });
        // Nothing is queued any more.
        update(&v[3]);
        assert_eq!(refs(&v[3]), (2, false));
        delete(&v[0]);
        assert_eq!(PoolArc::count(&v[0]), 1);
        assert_eq!(g.queue(), (44 + 2 * TDBLEN, vec![0x1001, 0x1002]));
        let entry = g.sc.entry.get().cloned();
        assert!(PFSYNCIF.store(&PFSYNCIF_LK.lock(), entry).is_none());

        assert_eq!(down(g.sc), Ok(()));
        assert_eq!(g.queue(), (40, vec![]));
        assert!(!g.s.s_tmo.pending() && !g.s.s_task.pending());
        assert_eq!(refs(&v[1]), (2, false));
        // Down, and then destroyed.
        delete(&v[1]);
        assert_eq!(destroy(), Ok(()));
        delete(&v[2]);
        delete(&v[3]);
        drop(v);
        assert_eq!(TDB_POOL.nout(), items);
    }

    /// The creator of the tests' states.
    const CREATOR: u32 = 0x0000_c0de;

    /// `pfsync0` up over `em9`, its bulk update over, and no state anywhere.
    pub(crate) struct States {
        pub(crate) sc: &'static Pfsync,
        pub(crate) d: &'static InetDriver,
        kif: testpf::TreeKif,
        rule: PfRuleRef,
        nout: u64,
        _held: Held,
    }

    pub(crate) fn states() -> States {
        let held = setup();
        let (sc, _, d) = synced();
        assert_eq!(up(sc), Ok(()));
        evt(sc, E::BusStart);
        evt(sc, E::BusEnd);
        States {
            sc,
            d,
            kif: testpf::TreeKif::new("em0"),
            rule: testpf::rule(),
            nout: PF_STATE_PL.nout(),
            _held: held,
        }
    }

    /// A datagram's messages, by subheader: the action, and the bytes of each.
    type Said = Vec<(u8, Vec<Vec<u8>>)>;

    /// The last datagram that left, whose headers and lengths are as they must be.
    pub(crate) fn said(d: &InetDriver) -> Said {
        let b = d.last.lock().expect("the datagram").clone();
        assert_eq!(b[2..4], (b.len() as u16).to_be_bytes());
        assert_eq!(b[8..10], [255, 240]);
        assert_eq!(b[20..22], [6, 0]);
        assert_eq!(b[22..24], (b.len() as u16 - 20).to_be_bytes());
        assert_eq!(b[24..40], [0; 16]);
        let mut v = Vec::new();
        let mut p = &b[40..];
        while !p.is_empty() {
            let (act, mlen) = (p[0], usize::from(p[1]) * 4);
            let len = mlen * usize::from(u16::from_be_bytes([p[2], p[3]]));
            assert_ne!(len, 0);
            v.push((
                act,
                p[4..4 + len].chunks(mlen).map(<[u8]>::to_vec).collect(),
            ));
            p = &p[4 + len..];
        }
        v
    }

    /// `f` between the end of `PFSYNCIF` and that of the rest: the interface goes down.
    pub(crate) fn going_down<R>(sc: &'static Pfsync, f: impl FnOnce() -> R) -> R {
        let old = PFSYNCIF.take(&PFSYNCIF_LK.lock());
        with_smr_thread(|| {
            drop(old);
            smr::barrier(false);
        });
        let r = f();
        let entry = sc.entry.get().cloned();
        assert!(PFSYNCIF.store(&PFSYNCIF_LK.lock(), entry).is_none());
        r
    }

    /// `st->sync_state`.
    pub(crate) fn mark(st: &PfState) -> u8 {
        st.sync.state.load(Ordering::Relaxed)
    }

    fn set_mark(st: &PfState, to: u8) {
        st.sync.state.store(to, Ordering::Relaxed);
    }

    /// The id and the creator of the state `n`, as the wire has them.
    fn name(n: u16) -> Vec<u8> {
        [
            &u64::from(n).to_be_bytes()[..],
            &htonl(CREATOR).to_ne_bytes(),
        ]
        .concat()
    }

    /// The state as an `INS` or an `UPD` says it.
    pub(crate) fn whole(st: &PfState) -> Vec<u8> {
        let mut sp = PfsyncState::default();
        pf_state_export(&mut sp, st);
        bytes_of(core::slice::from_ref(&sp)).to_vec()
    }

    /// One side of a state as an `UPD_C` says it, with its scrub part.
    fn side(p: &PfStatePeer) -> Vec<u8> {
        [
            &[0; 8][..],
            &p.seqlo.get().to_be_bytes(),
            &p.seqhi.get().to_be_bytes(),
            &p.seqdiff.get().to_be_bytes(),
            &p.max_win.get().to_be_bytes(),
            &p.mss.get().to_be_bytes(),
            &[p.state.get(), p.wscale.get(), 0, 0, 0, 0, 0, 0],
        ]
        .concat()
    }

    /// The state as an `UPD_C` says it.
    fn changes(st: &PfState) -> Vec<u8> {
        [
            &st.id.get().to_ne_bytes()[..],
            &side(&st.src),
            &side(&st.dst),
            &st.creatorid.get().to_ne_bytes(),
            &[0; 4],
            &[st.timeout(), 0, 0, 0],
        ]
        .concat()
    }

    impl States {
        /// The state `n`, of slice `n % 2`, which no peer spoke of for a while, and its key.
        fn fresh(&self, n: u16) -> (PfStateRef, PfStateKeyRef) {
            let st = teststate::state(&self.kif, &self.rule, None, &[], 1000);
            st.id.set(u64::from(n).to_be());
            st.creatorid.set(htonl(CREATOR));
            st.sync.time.set(getuptime() - 10);
            for (i, p) in [&st.src, &st.dst].into_iter().enumerate() {
                let x = u32::from(n) << 8 | i as u32;
                p.seqlo.set(x << 8 | 1);
                p.seqhi.set(x << 8 | 2);
                p.seqdiff.set(x << 8 | 3);
                p.max_win.set(n << 8 | 4);
                p.mss.set(n << 8 | 5);
                p.state.set(4);
                p.wscale.set(6);
            }
            (st, testpf::key(A, n, B, 80, n))
        }

        /// The state `n` with its key, on none of pf's indexes.
        fn bare(&self, n: u16) -> PfStateRef {
            let (st, key) = self.fresh(n);
            assert!(st.key[PF_SK_STACK].set(key.clone()).is_ok());
            assert!(st.key[PF_SK_WIRE].set(key).is_ok());
            st
        }

        fn bares(&self, n: impl Iterator<Item = u16>) -> Vec<PfStateRef> {
            n.map(|n| self.bare(n)).collect()
        }

        /// The state `n` put in pf's table, and pfsync told of it.
        pub(crate) fn insert(&self, n: u16) -> PfStateRef {
            let (st, key) = self.fresh(n);
            assert_eq!(teststate::insert(&st, key.clone(), key), Ok(()));
            #[cfg(not(feature = "pfsync"))]
            pfsync_insert_state(&st);
            st
        }

        /// The states `1..=n` put in pf's table, which the peers know.
        fn inserted(&self, n: u16) -> Vec<PfStateRef> {
            let v = (1..=n).map(|n| self.insert(n)).collect();
            self.settle();
            v
        }

        /// The state is over and pfsync told of it, as the purge ends one: off the list, but
        /// for one that the bulk update needs.
        pub(crate) fn purge(&self, st: &PfStateRef) {
            #[cfg(not(feature = "pfsync"))]
            pfsync_delete_state(st);
            let mut links = PF_STATE_LIST_RWL.write();
            let mut pf = pf_lock();
            let mut w = pf.state_write();
            pf_remove_state(&mut w, st);
            #[cfg(not(feature = "pfsync"))]
            if pfsync_state_in_use(st) {
                return;
            }
            pf_free_state(w.pf_mut(), &mut links, st);
        }

        /// The state is one of a rule that says `no-sync`.
        fn no_sync(&self, st: &PfState) {
            st.or_state_flags(&pf_lock().state_write(), PFSTATE_NOSYNC);
        }

        /// The state is over, and waits for the purge.
        fn remove(&self, st: &PfStateRef) {
            #[cfg(not(feature = "pfsync"))]
            pfsync_delete_state(st);
            pf_remove_state(&mut pf_lock().state_write(), st);
        }

        /// The softnets have nothing left to do; how many datagrams left.
        pub(crate) fn softnet(&self) -> u32 {
            let before = sent(self.d);
            for s in &self.sc.sc_slices {
                let tq = s.softnet();
                while !worklist_is_empty(tq) {
                    run_next_by_hand(tq);
                }
            }
            sent(self.d) - before
        }

        /// What is queued is sent, and forgotten.
        pub(crate) fn settle(&self) {
            secs(2);
            self.softnet();
            assert_eq!((self.queue(0), self.queue(1)), (vec![], vec![]));
        }

        /// What slice `i` has queued, the queue and the id of each, in the datagram's order.
        /// The slice's length is that datagram's, and it will be sent.
        pub(crate) fn queue(&self, i: usize) -> Vec<(u8, u64)> {
            let s = &self.sc.sc_slices[i];
            let mut v = Vec::new();
            let mut len = 40;
            let m = s.s_mtx.lock();
            for (q, mlen) in [(0u8, 12), (1, 84), (2, 12), (3, 264), (4, 264)] {
                let n = v.len();
                for st in s.s_qs[usize::from(q)].iter(&m) {
                    assert_eq!(mark(&st), q);
                    v.push((q, u64::from_be(st.id.get())));
                }
                if v.len() != n {
                    len += 4 + mlen * (v.len() - n);
                }
            }
            assert_eq!(m.s_len, len);
            assert!(len <= self.sc.sc_if.if_mtu.get() as usize);
            assert!(v.is_empty() || s.s_tmo.pending() || s.s_task.pending());
            v
        }

        /// The interface goes down, and no state is left out of its pool.
        pub(crate) fn end(self) {
            if self.sc.running() {
                assert_eq!(down(self.sc), Ok(()));
            }
            teststate::end_all();
            assert_eq!(PF_STATE_PL.nout(), self.nout);
        }
    }

    const NONE: u8 = PFSYNC_S_NONE;
    const IACK: u8 = PFSYNC_S_IACK;
    const UPD_C: u8 = PFSYNC_S_UPD_C;
    const DEL: u8 = PFSYNC_S_DEL;
    const INS: u8 = PFSYNC_S_INS;
    const UPD: u8 = PFSYNC_S_UPD;
    const SYNC: u8 = PFSYNC_S_SYNC;
    const PFSYNC: u8 = PFSYNC_S_PFSYNC;
    const DEAD: u8 = PFSYNC_S_DEAD;

    /// Every (hook, mark) of the C's four switches: the queue or the mark after, or its panic.
    #[test]
    fn what_each_hook_does_to_a_state() {
        const FROM: [u8; 9] = [NONE, SYNC, PFSYNC, IACK, UPD_C, DEL, INS, UPD, DEAD];
        const PANIC: u8 = 0;
        // No hook ends on the queue of the acks but the one that acks.
        const ACKS: u8 = 1 << 7 | IACK;
        type Hook = fn(&'static Pfsync, &PfStateRef);
        let g = states();
        let hooks: [(&str, Hook, [u8; 9]); 4] = [
            (
                "insert",
                |_, st| pfsync_insert_state(st),
                [INS, ACKS, NONE, PANIC, INS, PANIC, PANIC, PANIC, DEAD],
            ),
            (
                "update",
                |_, st| pfsync_update_state(st),
                [UPD_C, PANIC, PANIC, UPD_C, UPD_C, DEL, INS, UPD, DEAD],
            ),
            (
                "delete",
                |_, st| pfsync_delete_state(st),
                [DEL, PANIC, PANIC, DEL, DEL, DEL, NONE, DEL, DEAD],
            ),
            (
                "request",
                pfsync_update_state_req,
                [UPD, PANIC, PANIC, UPD, UPD, DEL, INS, UPD, DEAD],
            ),
        ];
        for (hook, f, want) in hooks {
            for (from, want) in FROM.into_iter().zip(want) {
                let st = g.bare(6);
                let s = &g.sc.sc_slices[0];
                if usize::from(from) < PFSYNC_S_COUNT {
                    pfsync_q_ins(s, &mut s.s_mtx.lock(), &st, from);
                } else {
                    set_mark(&st, from);
                }
                let r = catch_unwind(AssertUnwindSafe(|| f(g.sc, &st)));

                let what = std::format!("{hook} {from:#x}");
                assert_eq!(r.is_err(), want == PANIC, "{what}");
                let after = match want {
                    PANIC => from,
                    ACKS => IACK,
                    q => q,
                };
                assert_eq!(mark(&st), after, "{what}");
                let queued = usize::from(after) < PFSYNC_S_COUNT;
                let on = if queued { vec![(after, 6)] } else { vec![] };
                assert_eq!((g.queue(0), g.queue(1)), (on, vec![]), "{what}");
                assert_eq!(PoolArc::count(&st), 1 + usize::from(queued), "{what}");
                // The peer waits for an ack, and for what it asked for.
                let now = want == ACKS || (hook == "request" && want != PANIC);
                assert_eq!(s.s_task.pending(), now, "{what}");

                let _ = task_del(s.softnet(), &s.s_task);
                pfsync_slice_drop(s, &mut s.s_mtx.lock());
                assert_eq!(PoolArc::count(&st), 1, "{what}");
            }
        }

        // One that is not told of, whatever its mark.
        for from in [NONE, SYNC] {
            let st = g.bare(6);
            st.new_state_flags(PFSTATE_NOSYNC, 0);
            set_mark(&st, from);
            pfsync_insert_state(&st);
            pfsync_update_state(&st);
            pfsync_delete_state(&st);
            assert_eq!((mark(&st), g.queue(0)), (from, vec![]));
        }
        g.end();
    }

    #[test]
    fn a_state_starts_by_how_it_came() {
        let g = states();
        let (nosync, ack) = (PFSTATE_NOSYNC, PFSTATE_ACK);
        let other = PFSTATE_ALLOWOPTS;
        for (proto, flags, how, want, left) in [
            (6, other, 0, NONE, other),
            (6, ack, 0, NONE, ack),
            (6, 0, PFSYNC_SI_IOCTL, NONE, 0),
            (6, ack, PFSYNC_SI_IOCTL | PFSYNC_SI_PFSYNC, NONE, ack),
            (6, other, PFSYNC_SI_PFSYNC, PFSYNC, other),
            (6, other | ack, PFSYNC_SI_PFSYNC, SYNC, other),
            (6, nosync, 0, DEAD, nosync),
            (6, nosync | ack, PFSYNC_SI_PFSYNC, DEAD, nosync | ack),
            // pfsync's own datagrams.
            (240, other, 0, DEAD, other | nosync),
            (240, 0, PFSYNC_SI_IOCTL, DEAD, nosync),
            (240, ack, PFSYNC_SI_PFSYNC, DEAD, ack | nosync),
        ] {
            let (st, _) = g.fresh(1);
            st.new_state_flags(flags, 0);
            let key = PF_STATE_KEY_PL.get_homed(PR_NOWAIT, || {
                PfStateKey::new([PfAddr::default(); 2], [1, 2], 0, 0, AF_INET, proto)
            });
            pfsync_init_state(&st, &key.expect("a key"), how);
            assert_eq!(
                (mark(&st), st.state_flags()),
                (want, left),
                "{proto} {flags:#x} {how:#x}"
            );
        }
        g.end();
    }

    /// One of each message, in the order of the queues; and each slice's datagram apart.
    #[test]
    fn a_second_later_the_peers_know_the_states() {
        let g = states();
        let v = g.bares((2..=12).step_by(2));
        let [ins, upd_c, del, iack, second, dead] = &v[..] else {
            panic!("six");
        };
        pfsync_insert_state(ins);
        pfsync_update_state(upd_c);
        pfsync_delete_state(del);
        set_mark(iack, SYNC);
        pfsync_insert_state(iack);
        pfsync_update_state(second);
        // Its peers never heard of it.
        pfsync_insert_state(dead);
        pfsync_delete_state(dead);
        let odd = g.bares([1, 3].into_iter());
        pfsync_delete_state(&odd[0]);
        pfsync_insert_state(&odd[1]);

        assert_eq!(
            g.queue(0),
            [(IACK, 8), (UPD_C, 4), (UPD_C, 10), (DEL, 6), (INS, 2)]
        );
        assert_eq!(g.queue(1), [(DEL, 1), (INS, 3)]);
        assert_eq!(mark(dead), NONE);

        // What is sent is what they are then.
        upd_c.src.seqlo.set(0x0102_0304);
        ins.dst.state.set(9);
        upd_c.mtx_enter().update_timeout(3);
        let opackets = stat(PfsyncCounters::PfsyncsOpackets);
        // The ack does not wait.
        assert_eq!(g.softnet(), 1);
        assert_eq!(
            said(g.d),
            [
                (PFSYNC_ACT_INS_ACK, vec![name(8)]),
                (PFSYNC_ACT_UPD_C, vec![changes(upd_c), changes(second)]),
                (PFSYNC_ACT_DEL_C, vec![name(6)]),
                (PFSYNC_ACT_INS, vec![whole(ins)]),
            ]
        );
        assert_eq!(g.queue(0), []);
        assert!(!g.sc.sc_slices[0].s_tmo.pending());
        assert_eq!(g.queue(1).len(), 2);
        secs(2);
        assert_eq!(g.softnet(), 1);
        assert_eq!(
            said(g.d),
            [
                (PFSYNC_ACT_DEL_C, vec![name(1)]),
                (PFSYNC_ACT_INS, vec![whole(&odd[1])]),
            ]
        );
        assert_eq!(stat(PfsyncCounters::PfsyncsOpackets), opackets + 2);

        // Nothing is said of a state after its end.
        let marks = [ins, upd_c, del, iack, second, &odd[0], &odd[1]].map(|st| mark(st));
        assert_eq!(marks, [NONE, NONE, DEAD, NONE, NONE, DEAD, NONE]);
        for st in v.iter().chain(&odd) {
            assert_eq!(PoolArc::count(st), 1);
        }
        pfsync_update_state(del);
        pfsync_delete_state(del);
        secs(2);
        assert_eq!(g.softnet(), 0);

        // The last reference of a state may be the queue's.
        pfsync_delete_state(ins);
        let out = PF_STATE_PL.nout();
        drop((odd, v));
        assert_eq!(PF_STATE_PL.nout(), out - 7);
        secs(2);
        assert_eq!(g.softnet(), 1);
        assert_eq!(said(g.d), [(PFSYNC_ACT_DEL_C, vec![name(2)])]);
        assert_eq!(PF_STATE_PL.nout(), out - 8);
        g.end();
    }

    /// 1,460 bytes of messages: 5 whole states, 17 that changed, 121 that ended.
    #[test]
    fn a_datagram_that_is_full_goes_first() {
        let g = states();
        for (hook, act, n) in [
            (pfsync_insert_state as fn(&PfStateRef), PFSYNC_ACT_INS, 5),
            (pfsync_update_state, PFSYNC_ACT_UPD_C, 17),
            (pfsync_delete_state, PFSYNC_ACT_DEL_C, 121),
        ] {
            let v = g.bares((0..=n).map(|i| 2 + 2 * i));
            let (last, rest) = v.split_last().expect("some");
            for st in rest {
                hook(st);
            }
            assert_eq!(g.softnet(), 0);
            assert_eq!(g.queue(0).len(), rest.len());
            hook(last);
            assert_eq!(g.queue(0).len(), 1);
            assert_eq!(g.softnet(), 1);
            let [(a, msgs)] = &said(g.d)[..] else {
                panic!("one subheader");
            };
            assert_eq!((*a, msgs.len()), (act, rest.len()));
            for (st, m) in rest.iter().zip(msgs) {
                assert_eq!(m[..8], st.id.get().to_ne_bytes());
            }
            g.settle();
        }
        g.end();
    }

    #[test]
    fn a_state_that_changes_much_is_sent_at_once() {
        let g = states();
        let s = &g.sc.sc_slices[0];
        for maxupdates in [3, 3, 1, 0, 255] {
            let r = Pfsyncreq {
                pfsyncr_maxupdates: maxupdates,
                ..syncdev(b"em9")
            };
            assert_eq!(set(g.sc, &r), Ok(()));
            let st = g.bare(2);
            for _ in 0..maxupdates.max(1) {
                pfsync_update_state(&st);
                assert!(!s.s_task.pending());
            }
            pfsync_update_state(&st);
            assert!(s.s_task.pending(), "{maxupdates}");
            assert_eq!(g.softnet(), 1);
            assert_eq!((mark(&st), PoolArc::count(&st)), (NONE, 1));
        }

        // Whose packets say nothing of its state: never but by its peers.
        let (udp, _) = g.fresh(2);
        let key = PF_STATE_KEY_PL.get_homed(PR_NOWAIT, || {
            PfStateKey::new([PfAddr::default(); 2], [1, 2], 0, 0, AF_INET, 17)
        });
        assert!(udp.key[PF_SK_WIRE].set(key.expect("a key")).is_ok());
        for _ in 0..600 {
            pfsync_update_state(&udp);
        }
        assert!(!s.s_task.pending());

        // Both see its packets: they tell each other at once.
        for (ago, now) in [(2, false), (1, true), (0, true)] {
            udp.sync.time.set(getuptime() - ago);
            pfsync_update_state(&udp);
            assert_eq!(s.s_task.pending(), now, "{ago}");
            g.softnet();
        }
        drop(udp);
        g.end();
    }

    #[test]
    fn a_datagram_of_states_that_no_mbuf_holds_is_forgotten() {
        let g = states();
        let onomem = stat(PfsyncCounters::PfsyncsOnomem);
        let v = g.bares([2, 4, 6].into_iter());
        pfsync_insert_state(&v[0]);
        pfsync_update_state(&v[1]);
        pfsync_delete_state(&v[2]);
        secs(2);
        fail_pool("mbufpl", 1);
        assert_eq!(g.softnet(), 0);
        fail_pool("", 0);
        assert_eq!(stat(PfsyncCounters::PfsyncsOnomem), onomem + 1);
        assert_eq!(g.queue(0), []);
        assert!(!g.sc.sc_slices[0].s_tmo.pending());
        for st in &v {
            assert_eq!((mark(st), PoolArc::count(st)), (NONE, 1));
        }
        drop(v);

        // A full one: the state that did not fit is the first of the next.
        let v = g.bares((0..6).map(|i| 2 + 2 * i));
        fail_pool("mcl2k", 1);
        for st in &v {
            pfsync_insert_state(st);
        }
        fail_pool("", 0);
        assert_eq!(stat(PfsyncCounters::PfsyncsOnomem), onomem + 2);
        assert_eq!(g.queue(0), [(INS, 12)]);
        assert_eq!(g.softnet(), 0);
        drop(v);
        g.end();
    }

    /// The hooks in any order: a state is on the queue its mark says, once, with one
    /// reference, and the slices' lengths are their datagrams'.
    #[test]
    fn the_queues_hold_what_the_marks_say() {
        const N: usize = 24;
        let g = states();
        let mut r = Rng(0x05f5);
        for bytes in [1500, 700, 308] {
            assert_eq!(mtu(g.sc, bytes), Ok(()));
            let mut v = g.bares(0..N as u16);
            for step in 0..3000 {
                let i = r.below(N);
                let st = &v[i];
                match r.below(16) {
                    0..=3 if matches!(mark(st), NONE | UPD_C) => pfsync_insert_state(st),
                    0..=7 => pfsync_update_state(st),
                    8..=10 => pfsync_delete_state(st),
                    11 | 12 => pfsync_update_state_req(g.sc, st),
                    13 if r.below(8) == 0 => secs(1),
                    _ => {
                        if g.softnet() != 0 {
                            said(g.d);
                        }
                    }
                }
                let queued = g.queue(0).len() + g.queue(1).len();
                let refs: usize = v.iter().map(PoolArc::count).sum();
                assert_eq!(refs, N + queued, "{bytes} {step}");
                for (n, st) in v.iter_mut().enumerate() {
                    if mark(st) == DEAD {
                        *st = g.bare(n as u16);
                    }
                }
            }
            g.settle();
        }
        g.end();
    }

    #[test]
    fn down_forgets_what_is_queued() {
        let g = states();
        // Both slices: a full datagram that waits, and something of each queue.
        let v = g.bares(0..32);
        for st in &v[..12] {
            pfsync_insert_state(st);
        }
        for (i, st) in v[12..].iter().enumerate() {
            match i / 2 % 4 {
                0 => pfsync_update_state(st),
                1 => pfsync_delete_state(st),
                2 => pfsync_update_state_req(g.sc, st),
                _ => {
                    set_mark(st, SYNC);
                    pfsync_insert_state(st);
                }
            }
        }
        for s in &g.sc.sc_slices {
            assert!(s.s_tmo.pending() && s.s_task.pending() && s.s_send.pending());
            assert_ne!(mq_len(&s.s_sendq), 0);
        }
        // The softnets would send them while pfsync_down waits for the readers.
        for s in &g.sc.sc_slices {
            assert!(task_del(s.softnet(), &s.s_send));
            assert!(task_del(s.softnet(), &s.s_task));
        }
        let before = sent(g.d);
        let out = MBUFPL.nout();
        assert_eq!(down(g.sc), Ok(()));
        assert_eq!(sent(g.d), before);
        assert!(MBUFPL.nout() < out);
        for (i, s) in g.sc.sc_slices.iter().enumerate() {
            assert_eq!(g.queue(i), []);
            assert!(!s.s_tmo.pending() && !s.s_task.pending() && !s.s_send.pending());
            assert_eq!(mq_len(&s.s_sendq), 0);
        }
        for st in &v {
            assert_eq!((mark(st), PoolArc::count(st)), (NONE, 1));
        }
        // And nothing more comes.
        for st in &v {
            pfsync_update_state(st);
            pfsync_delete_state(st);
            assert_eq!(PoolArc::count(st), 1);
        }
        drop(v);
        g.end();
    }

    /// Whether a handler runs, whether the interface is down, and whether it was before the
    /// handler was done.
    static RUNS: AtomicBool = AtomicBool::new(false);
    static DOWN: AtomicBool = AtomicBool::new(false);
    static EARLY: AtomicBool = AtomicBool::new(false);

    /// A handler that takes its time, unless the interface goes down under it.
    fn slow(_: &AnyArc) {
        RUNS.store(true, Ordering::SeqCst);
        let start = std::time::Instant::now();
        while start.elapsed().as_millis() < 500 && !DOWN.load(Ordering::SeqCst) {
            std::thread::yield_now();
        }
        EARLY.store(DOWN.load(Ordering::SeqCst), Ordering::SeqCst);
    }

    /// `pfsync_down` waits for each timeout's handler that had started: either slice's (the C
    /// waits for the first one's alone, row 749), the request's and the bulk update's.
    #[test]
    fn down_waits_for_the_handlers() {
        let _g = setup();
        let (sc, _, _) = synced();
        let slices = [&sc.sc_slices[0].s_tmo, &sc.sc_slices[1].s_tmo].map(|to| (to, 0));
        let procs = [&sc.req_tmo, &sc.snd_tmo].map(|to| (to, TIMEOUT_PROC));
        for (n, (to, flags)) in slices.into_iter().chain(procs).enumerate() {
            assert_eq!(up(sc), Ok(()));
            to.del();
            let arg = MArc::erase(sc.entry.get().expect("a record").clone());
            to.set_shared(slow, arg, KCLOCK_NONE, flags);
            assert!(Pin::static_ref(to).add_msec(10));
            for b in [&RUNS, &DOWN, &EARLY] {
                b.store(false, Ordering::SeqCst);
            }

            std::thread::scope(|sp| {
                sp.spawn(move || {
                    // The softclock interrupt, or its thread, which goes on with the barrier.
                    if flags == 0 {
                        while !RUNS.load(Ordering::SeqCst) {
                            timeout::tick_once();
                        }
                    } else {
                        let due = (0..5).find_map(|_| {
                            timeout::tick_once();
                            timeout::take_due_proc(to)
                        });
                        due.expect("due")();
                        while !DOWN.load(Ordering::SeqCst) {
                            timeout::run_proc_barrier();
                            std::thread::yield_now();
                        }
                    }
                });
                while !RUNS.load(Ordering::SeqCst) {
                    std::thread::yield_now();
                }
                let r = down(sc);
                DOWN.store(true, Ordering::SeqCst);
                assert_eq!(r, Ok(()));
            });
            assert!(!EARLY.load(Ordering::SeqCst), "{n}: the handler still ran");
            assert!(!to.pending());
        }
    }

    /// One whose end nobody is told of takes with it what was to be said of it, but for an ack.
    #[test]
    fn a_state_that_ends_unsaid_leaves_its_queue() {
        let g = states();
        for (q, n) in [UPD_C, INS, UPD, IACK, NONE]
            .into_iter()
            .flat_map(|q| [(q, 1), (q, 2)])
        {
            let v = g.bares([2, 4].into_iter());
            for st in &v[..n] {
                match q {
                    UPD_C => pfsync_update_state(st),
                    INS => pfsync_insert_state(st),
                    UPD => pfsync_update_state_req(g.sc, st),
                    IACK => {
                        set_mark(st, SYNC);
                        pfsync_insert_state(st);
                    }
                    _ => {}
                }
                assert_eq!(mark(st), q);
            }
            g.no_sync(&v[0]);
            pfsync_delete_state(&v[0]);

            let mut left = Vec::new();
            if q == IACK {
                left.push((q, 2));
            }
            if n == 2 && q != NONE {
                left.push((q, 4));
            }
            let first = if q == IACK { (IACK, 2) } else { (NONE, 1) };
            assert_eq!((mark(&v[0]), PoolArc::count(&v[0])), first, "{q} {n}");
            assert_eq!(g.queue(0), left, "{q} {n}");
            let s = &g.sc.sc_slices[0];
            let _ = task_del(s.softnet(), &s.s_task);
            pfsync_slice_drop(s, &mut s.s_mtx.lock());
        }
        g.end();
    }

    #[test]
    fn a_state_a_peer_inserts_while_it_goes_down() {
        let g = states();
        let v = g.bares([2, 4, 6].into_iter());
        for (st, from) in v.iter().zip([PFSYNC, SYNC, NONE]) {
            set_mark(st, from);
        }
        going_down(g.sc, || v.iter().for_each(pfsync_insert_state));
        for st in &v {
            assert_eq!((mark(st), PoolArc::count(st)), (NONE, 1));
        }
        // Up again: the C panics at the first two.
        for st in &v {
            pfsync_update_state(st);
        }
        assert_eq!(g.queue(0), [(UPD_C, 2), (UPD_C, 4), (UPD_C, 6)]);
        drop(v);
        g.end();
    }

    #[test]
    fn a_peer_asks_for_a_state() {
        let g = states();
        let st = g.bare(2);
        // It waits for nothing, and says all of it, also when a change was to be sent.
        for first in [false, true] {
            if first {
                pfsync_update_state(&st);
            }
            pfsync_update_state_req(g.sc, &st);
            assert_eq!(g.softnet(), 1);
            assert_eq!(said(g.d), [(PFSYNC_ACT_UPD, vec![whole(&st)])]);
        }
        // Its end is on its way, and then said: the C panics at the second.
        pfsync_delete_state(&st);
        pfsync_update_state_req(g.sc, &st);
        assert_eq!(g.softnet(), 1);
        assert_eq!(said(g.d), [(PFSYNC_ACT_DEL_C, vec![name(2)])]);
        pfsync_update_state_req(g.sc, &st);
        assert_eq!(g.softnet(), 0);
        assert_eq!((mark(&st), PoolArc::count(&st)), (DEAD, 1));
        drop(st);
        g.end();
    }

    #[test]
    fn the_peers_forget_the_states_too() {
        let g = states();
        let clear = |name: &[u8]| {
            // What the next mbuf had before.
            let m = crate::net::mbuf::tests::packet(&[100]);
            let mut m = Some(m);
            if let Some(b) = m.as_mut().and_then(|m| m.data_mut()) {
                b.fill(0xa5);
            }
            drop(m);
            let before = sent(g.d);
            net_locked(|net| pfsync_clear_states(0x1234_5678, name, net));
            sent(g.d) - before
        };
        for (name, want) in [
            (&b""[..], [0; 16]),
            (b"em0", *b"em0\0\0\0\0\0\0\0\0\0\0\0\0\0"),
            (b"em0\0secret", *b"em0\0\0\0\0\0\0\0\0\0\0\0\0\0"),
            (b"abcdefghijklmnop", *b"abcdefghijklmno\0"),
        ] {
            assert_eq!(clear(name), 1);
            let msg = [&want[..], &0x1234_5678u32.to_ne_bytes()].concat();
            assert_eq!(said(g.d), [(PFSYNC_ACT_CLR, vec![msg])]);
        }
        let refs = g.sc.sc_refs.read();
        fail_pool("mbufpl", 2);
        net_locked(|net| pfsync_clear_states(1, b"", net));
        fail_pool("", 0);
        assert_eq!(g.sc.sc_refs.read(), refs);
        assert_eq!(down(g.sc), Ok(()));
        assert_eq!(clear(b""), 0);
        g.end();
    }

    /// A peer asks for all the states; how many datagrams that sent.
    fn ask(g: &States) -> u32 {
        let before = sent(g.d);
        net_locked(|net| pfsync_bulk_snd_start(g.sc, net));
        sent(g.d) - before
    }

    /// The handler of the bulk update's timeout, when its time is over.
    fn bulk_due(sc: &'static Pfsync) -> Option<impl FnOnce() + use<>> {
        (0..5).find_map(|_| {
            timeout::tick_once();
            timeout::take_due_proc(&sc.snd_tmo)
        })
    }

    /// The bulk update's next datagram, once its time is over.
    fn again(g: &States) -> u32 {
        let before = sent(g.d);
        bulk_due(g.sc).expect("armed")();
        sent(g.d) - before
    }

    /// The last datagram, one of a bulk update: `S` and `E` for its start and its end, and the
    /// states by their id.
    fn bulk_said(g: &States) -> std::string::String {
        let mut v = Vec::new();
        for (act, msgs) in said(g.d) {
            for m in msgs {
                v.push(match act {
                    PFSYNC_ACT_BUS => {
                        assert_eq!(m[..4], PF_STATUS.hostid.get().to_ne_bytes());
                        assert_eq!((m.len(), &m[4..8], &m[9..]), (12, &[0; 4][..], &[0; 3][..]));
                        match m[8] {
                            PFSYNC_BUS_START => "S".into(),
                            PFSYNC_BUS_END => "E".into(),
                            other => std::format!("{other}?"),
                        }
                    }
                    PFSYNC_ACT_UPD => {
                        let id = u64::from_be_bytes(*m.first_chunk().expect("an id"));
                        std::format!("{id}")
                    }
                    other => std::format!("act {other}"),
                });
            }
        }
        v.join(" ")
    }

    /// The ids of the update's next and last states; whether a packet is still to come.
    fn sending(sc: &Pfsync) -> (Option<u64>, Option<u64>, bool) {
        let snd = sc.sc_bulk_snd.read();
        let id = |st: &Option<PfStateRef>| st.as_ref().map(|st| u64::from_be(st.id.get()));
        (id(&snd.next), id(&snd.tail), sc.snd_tmo.pending())
    }

    const IDLE: (Option<u64>, Option<u64>, bool) = (None, None, false);

    #[test]
    fn a_bulk_update_goes_packet_by_packet() {
        let g = states();
        assert_eq!(ask(&g), 1);
        assert_eq!(bulk_said(&g), "E", "no state");
        assert_eq!(sending(g.sc), IDLE);

        for (bytes, n, want) in [
            (1500, 1, &["S 1 E"][..]),
            (1500, 5, &["S 1 2 3 4 5 E"]),
            (1500, 6, &["S 1 2 3 4 5", "6 E"]),
            (1500, 12, &["S 1 2 3 4 5", "6 7 8 9 10", "11 12 E"]),
            // No room for the end behind the last state.
            (1374, 9, &["S 1 2 3 4", "5 6 7 8 9", "E"]),
            (324, 2, &["S 1", "2 E"]),
            // Nor for a state behind the start.
            (323, 2, &["S", "1", "2", "E"]),
            (308, 2, &["S", "1", "2", "E"]),
        ] {
            let v = g.inserted(n);
            assert_eq!(mtu(g.sc, bytes), Ok(()));
            for (i, want) in want.iter().enumerate() {
                assert_eq!(if i == 0 { ask(&g) } else { again(&g) }, 1);
                assert_eq!(bulk_said(&g), *want, "{bytes} {n}");
            }
            assert_eq!(sending(g.sc), IDLE);
            // Each state whole.
            if bytes == 1500 && n == 1 {
                assert_eq!(said(g.d)[1], (PFSYNC_ACT_UPD, vec![whole(&v[0])]));
            }
            assert_eq!(mtu(g.sc, 1500), Ok(()));
            v.iter().for_each(|st| g.purge(st));
            g.settle();
        }

        // Asked again meanwhile, it goes on; with only its end left to say it starts again.
        let v = g.inserted(9);
        assert_eq!(mtu(g.sc, 1374), Ok(()));
        assert_eq!((ask(&g), ask(&g)), (1, 0));
        assert_eq!(sending(g.sc), (Some(5), Some(9), true));
        assert_eq!(again(&g), 1);
        assert_eq!(sending(g.sc), (None, Some(9), true));
        assert_eq!(ask(&g), 1);
        assert_eq!(bulk_said(&g), "S 1 2 3 4");
        assert_eq!((again(&g), again(&g)), (1, 1));
        assert_eq!(bulk_said(&g), "E");
        assert_eq!(sending(g.sc), IDLE);
        assert_eq!(mtu(g.sc, 1500), Ok(()));
        drop(v);
        g.end();
    }

    /// Nothing leaves while the locks of the state list, or the update's own, are held: the way
    /// out takes pf's.
    #[test]
    fn a_bulk_update_leaves_with_no_lock() {
        /// A driver that looks at the locks at each packet.
        #[derive(Default)]
        struct Looks {
            sc: std::sync::OnceLock<&'static Pfsync>,
            free: std::sync::atomic::AtomicU32,
            held: std::sync::atomic::AtomicU32,
        }
        impl NetDriver for Looks {
            fn ioctl(&self, ifp: &'static Ifnet, _: u64, _: &mut [u8]) -> Result<(), Errno> {
                ifp.if_flags.set(ifp.if_flags.get() | IFF_UP);
                Ok(())
            }
            fn output(
                &self,
                _: &'static Ifnet,
                _: MbufBox,
                _: SockaddrView<'_>,
                _: Option<&Rtentry>,
            ) -> Result<(), Errno> {
                let sc = self.sc.get().expect("set");
                let locks = [PF_STATE_LIST_RWL.status(), sc.sc_bulk_snd.status()];
                let n = if locks == [0; 2] {
                    &self.free
                } else {
                    &self.held
                };
                n.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
        }

        let g = states();
        let v = g.inserted(7);
        let d: &'static Looks = std::boxed::Box::leak(std::boxed::Box::default());
        assert!(d.sc.set(g.sc).is_ok());
        let _ = testinet::iface_with(b"em5", [10, 0, 5, 1], d);
        assert_eq!(down(g.sc), Ok(()));
        assert_eq!(set(g.sc, &syncdev(b"em5")), Ok(()));
        assert_eq!(up(g.sc), Ok(()));
        evt(g.sc, E::BusStart);
        evt(g.sc, E::BusEnd);

        let n = || [&d.free, &d.held].map(|n| n.load(Ordering::Relaxed));
        let before = n()[0];
        let _ = ask(&g);
        assert_eq!(n(), [before + 1, 0]);
        let _ = again(&g);
        assert_eq!(n(), [before + 2, 0]);
        assert_eq!(sending(g.sc), IDLE);
        drop(v);
        g.end();
    }

    #[test]
    fn an_mtu_too_small_for_a_bulk_update() {
        let g = states();
        let errors = || stat(PfsyncCounters::PfsyncsOerrors);
        let first = errors();
        // The start or the end is 16 bytes, a state with its subheader 268.
        for (bytes, said) in [(41, 0), (55, 0), (56, 1)] {
            assert_eq!(mtu(g.sc, bytes), Ok(()));
            assert_eq!(ask(&g), said, "{bytes}");
        }
        assert_eq!(errors(), first + 2);
        assert_eq!(mtu(g.sc, 1500), Ok(()));
        let v = g.inserted(7);
        for bytes in [41, 55, 56, 307] {
            let before = errors();
            assert_eq!(mtu(g.sc, bytes), Ok(()));
            assert_eq!(ask(&g), 0, "{bytes}");
            assert_eq!((errors(), sending(g.sc)), (before + 1, IDLE));
        }
        // One that gets smaller on the way: before a state, and before the end.
        for (bytes, packets, small) in [(1500, 1, 307), (308, 8, 55)] {
            assert_eq!(mtu(g.sc, bytes), Ok(()));
            assert_eq!(ask(&g), 1);
            for _ in 1..packets {
                assert_eq!(again(&g), 1);
            }
            let before = errors();
            assert_eq!(mtu(g.sc, small), Ok(()));
            assert_eq!(again(&g), 0);
            assert_eq!((errors(), sending(g.sc)), (before + 1, IDLE));
        }
        assert_eq!(mtu(g.sc, 1500), Ok(()));
        drop(v);
        g.end();
    }

    #[test]
    fn a_bulk_update_without_an_mbuf() {
        let g = states();
        let v = g.inserted(7);
        for pool in ["mbufpl", "mcl2k"] {
            fail_pool(pool, 1);
            assert_eq!(ask(&g), 0);
            fail_pool("", 0);
            // The C answers nobody after this.
            assert_eq!(sending(g.sc), IDLE);
            assert_eq!(ask(&g), 1);
            assert_eq!(bulk_said(&g), "S 1 2 3 4 5");

            for _ in 0..3 {
                let late = bulk_due(g.sc).expect("armed");
                fail_pool(pool, 1);
                let before = sent(g.d);
                late();
                fail_pool("", 0);
                assert_eq!(sent(g.d), before);
                assert_eq!(sending(g.sc), (Some(6), Some(7), true), "later");
            }
            assert_eq!(again(&g), 1);
            assert_eq!(bulk_said(&g), "6 7 E");
            assert_eq!(sending(g.sc), IDLE);
        }
        drop(v);
        g.end();
    }

    /// The states an update goes on from and ends with stay on the list when they end; the
    /// others go, and one that comes later is not of it.
    #[test]
    fn the_purge_leaves_a_bulk_update_s_states() {
        let g = states();
        let mut v = g.inserted(12);
        assert_eq!(ask(&g), 1);
        assert_eq!(sending(g.sc), (Some(6), Some(12), true));
        v.push(g.insert(13));

        let in_use = |v: &[PfStateRef]| -> Vec<u64> {
            let used = v.iter().filter(|st| pfsync_state_in_use(st));
            used.map(|st| u64::from_be(st.id.get())).collect()
        };
        assert_eq!(in_use(&v), [6, 12]);
        for n in [1, 6, 8, 12] {
            g.purge(&v[n - 1]);
        }
        let on = |n: usize| v[n - 1].entry_list.is_linked();
        assert_eq!([1, 6, 8, 12].map(on), [false, true, false, true]);
        // They ended, so they are not sent (the C sends them); the last is the last still.
        assert_eq!(again(&g), 1);
        assert_eq!(bulk_said(&g), "7 9 10 11 E");
        assert_eq!(sending(g.sc), IDLE);
        assert_eq!(in_use(&v), [0; 0]);
        for n in [6, 12] {
            g.purge(&v[n - 1]);
        }
        assert_eq!([6, 12].map(on), [false; 2]);
        g.settle();

        // While the interface goes down the purge takes them all the same: the update ends,
        // where the C reads what was freed.
        let live = teststate::listed();
        assert_eq!(live.len(), 9);
        assert_eq!(ask(&g), 1);
        assert_eq!(bulk_said(&g), "S 2 3 4 5 7");
        assert_eq!(sending(g.sc), (Some(9), Some(13), true));
        let late = bulk_due(g.sc).expect("armed");
        going_down(g.sc, || {
            assert_eq!(in_use(&live), [0; 0]);
            live.iter().for_each(|st| g.purge(st));
        });
        teststate::none();
        let before = sent(g.d);
        late();
        assert_eq!((sent(g.d), sending(g.sc)), (before, IDLE));
        drop((live, v));
        g.end();
    }

    /// Only what a peer may be told of is sent, and the update ends with its last state, sent or
    /// not.
    #[test]
    fn a_bulk_update_leaves_out_what_is_not_told_of() {
        let g = states();
        // `n`: no-sync; `u`: it ended, and the purge did not come yet; `.`: any other.
        for (bytes, list, want) in [
            (1500, "n", &["S E"][..]),
            (1500, "nun", &["S E"]),
            (1500, ".n.", &["S 1 3 E"]),
            (1500, "n.u", &["S 2 E"]),
            (1500, "nn....un.", &["S 3 4 5 6 9 E"]),
            (1500, "......nu", &["S 1 2 3 4 5", "6 E"]),
            // The rest is not told of: the first packet sees it, and says the end.
            (1500, ".....nun", &["S 1 2 3 4 5 E"]),
            // Nor where there is no room for the end behind the last that is sent.
            (324, ".n", &["S 1", "E"]),
            (308, "n.nn.u", &["S", "2", "5", "E"]),
        ] {
            let v = g.inserted(list.len() as u16);
            for (st, c) in v.iter().zip(list.chars()) {
                match c {
                    'n' => g.no_sync(st),
                    'u' => g.remove(st),
                    _ => {}
                }
            }
            g.settle();
            assert_eq!(mtu(g.sc, bytes), Ok(()));
            for (i, want) in want.iter().enumerate() {
                assert_eq!(if i == 0 { ask(&g) } else { again(&g) }, 1);
                assert_eq!(bulk_said(&g), *want, "{bytes} {list}");
            }
            assert_eq!(sending(g.sc), IDLE, "{bytes} {list}");
            assert_eq!(mtu(g.sc, 1500), Ok(()));
            v.iter().for_each(|st| g.purge(st));
            g.settle();
        }
        g.end();
    }

    /// What was left ends before its packet: one more says the end, and none is empty.
    #[test]
    fn a_bulk_update_whose_rest_ended() {
        let g = states();
        let v = g.inserted(8);
        assert_eq!(ask(&g), 1);
        v[5..].iter().for_each(|st| g.no_sync(st));
        assert_eq!(again(&g), 1);
        assert_eq!(bulk_said(&g), "E");
        assert_eq!(sending(g.sc), IDLE);
        v.iter().for_each(|st| g.purge(st));
        g.settle();
        drop(v);

        // Nor when the purge took the last one, as it may while the interface goes down: there
        // is nothing to say.
        let v = g.inserted(8);
        assert_eq!(ask(&g), 1);
        let late = bulk_due(g.sc).expect("armed");
        going_down(g.sc, || g.purge(&v[7]));
        v[5..7].iter().for_each(|st| g.no_sync(st));
        let before = sent(g.d);
        late();
        assert_eq!((sent(g.d), sending(g.sc)), (before, IDLE));
        drop(v);
        g.end();
    }

    /// The last state alone was purged: what is left is sent, and the update has no end to say.
    #[test]
    fn a_bulk_update_whose_last_state_went() {
        let g = states();
        let v = g.inserted(8);
        assert_eq!(ask(&g), 1);
        let late = bulk_due(g.sc).expect("armed");
        going_down(g.sc, || g.purge(&v[7]));
        let before = sent(g.d);
        late();
        assert_eq!(sent(g.d), before + 1);
        assert_eq!(bulk_said(&g), "6 7");
        assert_eq!(sending(g.sc), IDLE);
        drop(v);
        g.end();
    }

    /// An update that is asked for while the last one has only its end to say, and that fits one
    /// packet, is that end: the timeout of the last one finds nothing to say. The C says it
    /// again.
    #[test]
    fn the_end_of_a_bulk_update_is_said_once() {
        let g = states();
        let v = g.inserted(9);
        assert_eq!(mtu(g.sc, 1374), Ok(()));
        assert_eq!((ask(&g), again(&g)), (1, 1));
        assert_eq!(sending(g.sc), (None, Some(9), true));

        assert_eq!(mtu(g.sc, 1500), Ok(()));
        v[3..8].iter().for_each(|st| g.purge(st));
        assert_eq!(ask(&g), 1);
        assert_eq!(bulk_said(&g), "S 1 2 3 9 E");
        assert_eq!(sending(g.sc), (None, None, true));
        assert_eq!(again(&g), 0);
        assert_eq!(sending(g.sc), IDLE);
        g.settle();
        drop(v);
        g.end();
    }

    #[test]
    fn down_ends_a_bulk_update() {
        let g = states();
        let v = g.inserted(12);
        let refs = || v.iter().map(PoolArc::count).collect::<Vec<_>>();
        let before = refs();
        assert_eq!(ask(&g), 1);
        assert_ne!(refs(), before);
        assert_eq!(down(g.sc), Ok(()));
        assert_eq!(sending(g.sc), IDLE);
        assert!(bulk_due(g.sc).is_none());
        assert_eq!(refs(), before);

        // The handler had started, and waited for the lock while pfsync_down had it: it says
        // nothing, where the C says that the peer has all the states, and does not come back.
        assert_eq!(up(g.sc), Ok(()));
        for mbuf in [false, true] {
            assert_eq!(ask(&g), 1);
            let late = bulk_due(g.sc).expect("armed");
            g.sc.sc_bulk_snd.write().done();
            let before = sent(g.d);
            if !mbuf {
                fail_pool("mbufpl", 1);
            }
            late();
            fail_pool("", 0);
            assert_eq!((sent(g.d), sending(g.sc)), (before, IDLE));
        }
        drop(v);
        g.end();
    }

    /// A datagram of 28 bytes from this machine to a neighbour, `n` at its end.
    pub(crate) fn first_packet(n: u8) -> MbufBox {
        let mut b = vec![0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0];
        b.extend(SRC);
        b.extend([10, 0, 3, 9, 0, 1, 0, 2, 0, 8, 0, n]);
        mbuf(&b)
    }

    fn mbuf(b: &[u8]) -> MbufBox {
        let mut m = m_gethdr(M_DONTWAIT, MT_DATA).expect("an mbuf");
        assert_eq!(m_copyback(&mut m, 0, b, M_DONTWAIT), Ok(()));
        m
    }

    /// `ifconfig pfsync0 defer`, or `-defer`.
    pub(crate) fn defer(sc: &Pfsync, on: bool) {
        sc.sc_defer.set(on.into());
    }

    impl States {
        /// The state `n`'s first packet given to pfsync, which has it from here.
        fn defer(&self, st: &PfStateRef, n: u8) {
            let m = first_packet(n);
            assert!(pfsync_would_defer(st, &m));
            assert!(pfsync_defer(st, m).is_ok());
        }

        /// The first packets that wait in slice `i`, by what they end in. What the slice, the
        /// states and the packets say of them is the same.
        pub(crate) fn waiting(&self, i: usize) -> Vec<u8> {
            let s = &self.sc.sc_slices[i];
            let m = s.s_mtx.lock();
            let v: Vec<u8> = (m.s_deferrals.iter())
                .map(|pd| {
                    assert!(pd.pd_st.sync.deferred.load(Ordering::Relaxed));
                    assert!(pd.pd_st.sync.defer.update(|d| d.points_to(pd)));
                    pd.pd_m.update(|m| {
                        let m = m.as_ref().expect("a packet");
                        assert_eq!(m.m_pkthdr().pf.flags.get(), PF_TAG_GENERATED);
                        *m.data().last().expect("its number")
                    })
                })
                .collect();
            assert_eq!(v.len(), s.s_deferred.get() as usize);
            v
        }

        /// The first `n` packets that wait in slice `i` waited long enough.
        pub(crate) fn age(&self, i: usize, n: usize) {
            let m = self.sc.sc_slices[i].s_mtx.lock();
            m.s_deferrals
                .iter()
                .take(n)
                .for_each(|pd| pd.pd_deadline.set(0));
        }

        /// What the last datagram that left ends in, if it was a first packet.
        fn went(&self) -> Option<u8> {
            let b = self.d.last.lock().expect("the datagram");
            (b.len() == 28 && b[16..20] == [10, 0, 3, 9]).then(|| b[27])
        }
    }

    /// The deferrals' work of a slice's softnet, and how many datagrams left by it.
    fn late(g: &States, i: usize) -> u32 {
        let s = &g.sc.sc_slices[i];
        let before = sent(g.d);
        let _ = task_del(s.softnet(), &s.s_deferrals_task);
        pfsync_deferrals_task(s);
        sent(g.d) - before
    }

    /// Ticks until the slice's deferrals' timeout has run.
    fn ticks_to_task(s: &'static PfsyncSlice) -> u32 {
        for n in 1..=10 {
            timeout::tick_once();
            if s.s_deferrals_task.pending() {
                return n;
            }
        }
        panic!("it never ran");
    }

    #[test]
    fn a_first_packet_waits_until_a_peer_has_the_state() {
        let g = states();
        let out = MBUFPL.nout();
        let mut m = first_packet(0);
        let st = g.insert(2);

        // Which packets wait.
        assert!(!pfsync_would_defer(&st, &m), "not asked for");
        defer(g.sc, true);
        assert!(pfsync_would_defer(&st, &m));
        for flag in [M_BCAST, M_MCAST] {
            m.m_flags().set(m.m_flags().get() | flag);
            assert!(!pfsync_would_defer(&st, &m), "{flag:#x}");
            m = first_packet(0);
        }
        let quiet = g.bare(3);
        quiet.new_state_flags(PFSTATE_NOSYNC, 0);
        assert!(!pfsync_would_defer(&quiet, &m));
        going_down(g.sc, || {
            assert!(!pfsync_would_defer(&st, &m));
            // Down since pf asked: the packet is pf's again, as it was.
            m = pfsync_defer(&st, first_packet(0)).expect_err("back");
            assert_eq!(m.m_pkthdr().pf.flags.get(), 0);
        });
        fail_pool("pfdefer", 1);
        let r = pfsync_defer(&st, m);
        fail_pool("", 0);
        drop(r.expect_err("back"));
        assert_eq!((g.waiting(0), g.waiting(1)), (vec![], vec![]));
        assert_eq!(MBUFPL.nout(), out);

        // The peers are told of the state at once.
        let refs = PoolArc::count(&st);
        assert!(!g.sc.sc_slices[0].s_task.pending());
        g.defer(&st, 2);
        assert_eq!((g.waiting(0), g.waiting(1)), (vec![2], vec![]));
        assert_eq!(PoolArc::count(&st), refs + 1);
        assert!(g.sc.sc_slices[0].s_deferrals_tmo.pending());
        assert_eq!(g.softnet(), 1);
        assert_eq!(said(g.d), [(PFSYNC_ACT_INS, vec![whole(&st)])]);

        // Not this one.
        let other = g.insert(4);
        net_locked(|net| pfsync_deferred(g.sc, &other, net));
        assert_eq!(g.waiting(0), [2]);

        net_locked(|net| pfsync_deferred(g.sc, &st, net));
        assert_eq!(g.went(), Some(2));
        assert_eq!(g.waiting(0), []);
        assert_eq!(
            PoolArc::count(&st),
            refs - 1,
            "off the queue of the INS too"
        );
        assert!(!st.sync.deferred.load(Ordering::Relaxed));
        // Its timeout finds nothing to do.
        assert!(g.sc.sc_slices[0].s_deferrals_tmo.pending());
        (0..10).for_each(|_| timeout::tick_once());
        assert!(!g.sc.sc_slices[0].s_deferrals_task.pending());

        // Told again, it does nothing.
        let before = sent(g.d);
        net_locked(|net| pfsync_deferred(g.sc, &st, net));
        assert_eq!(sent(g.d), before);
        drop((st, other, quiet));
        g.end();
        assert_eq!(MBUFPL.nout(), out);
        assert_eq!(PFSYNC_DEFERRALS_POOL.nout(), 0);
    }

    #[test]
    fn a_first_packet_waits_twenty_milliseconds() {
        let g = states();
        let out = MBUFPL.nout();
        defer(g.sc, true);
        let s = &g.sc.sc_slices[0];
        let v = [2, 4, 6].map(|n| g.insert(n));

        // The first arms the timeout.
        let now = getnsecuptime();
        g.defer(&v[0], 2);
        assert!(s.s_deferrals_tmo.pending());
        let due = s.s_deferrals_tmo.time();
        g.defer(&v[1], 4);
        g.defer(&v[2], 6);
        assert_eq!(s.s_deferrals_tmo.time(), due);
        for pd in s.s_mtx.lock().s_deferrals.iter() {
            assert_eq!(pd.pd_deadline.get(), now + 20_000_000);
        }
        // Two ticks of 10 ms, and the one that has begun.
        assert_eq!(ticks_to_task(s), 3);

        // Too early for all of them: it comes back.
        assert_eq!(late(&g, 0), 0);
        assert_eq!(g.waiting(0), [2, 4, 6]);
        assert_eq!(ticks_to_task(s), 3);

        // Two are due: they go in the order they came, and it comes back for the third.
        g.age(0, 2);
        assert_eq!(late(&g, 0), 2);
        assert_eq!(g.went(), Some(4));
        assert_eq!(g.waiting(0), [6]);
        assert_eq!(ticks_to_task(s), 3);

        g.age(0, 1);
        assert_eq!(late(&g, 0), 1);
        assert_eq!(g.went(), Some(6));
        assert!(!s.s_deferrals_tmo.pending());
        assert_eq!(late(&g, 0), 0);

        // The next one arms it again; one whose state is over by then goes too.
        g.defer(&v[0], 2);
        g.purge(&v[0]);
        drop(v);
        assert_eq!(ticks_to_task(s), 3);
        g.age(0, 1);
        assert_eq!(late(&g, 0), 1);
        assert_eq!(g.went(), Some(2));
        g.end();
        assert_eq!(MBUFPL.nout(), out);
        assert_eq!(PFSYNC_DEFERRALS_POOL.nout(), 0);
    }

    /// At more than 128 the oldest ones go at once, and no more of them than it takes.
    #[test]
    fn too_many_first_packets_do_not_wait() {
        let g = states();
        let out = MBUFPL.nout();
        defer(g.sc, true);
        let s = &g.sc.sc_slices[0];
        let v: Vec<_> = (1..=130).map(|n| g.insert(2 * n)).collect();
        for (i, st) in v.iter().take(128).enumerate() {
            g.defer(st, i as u8);
        }
        assert!(s.s_deferrals_tmo.pending() && !s.s_deferrals_task.pending());
        g.defer(&v[128], 128);
        assert!(!s.s_deferrals_tmo.pending() && s.s_deferrals_task.pending());
        g.defer(&v[129], 129);

        assert_eq!(late(&g, 0), 3);
        assert_eq!(g.went(), Some(2));
        assert_eq!(g.waiting(0), (3..130).collect::<Vec<u8>>());
        assert!(s.s_deferrals_tmo.pending());

        // One that a peer has goes from among them.
        net_locked(|net| pfsync_deferred(g.sc, &v[64], net));
        assert_eq!(g.went(), Some(64));
        assert_eq!(g.waiting(0).len(), 126);

        // Down: they all go, in their order, and nothing comes back for them. What tells the
        // peers of the states goes before.
        g.softnet();
        let before = sent(g.d);
        assert_eq!(down(g.sc), Ok(()));
        assert_eq!(sent(g.d) - before, 126);
        assert_eq!(g.went(), Some(129));
        assert!(!s.s_deferrals_tmo.pending() && !s.s_deferrals_task.pending());
        assert_eq!(g.waiting(0), []);
        assert!(!v[3].sync.deferred.load(Ordering::Relaxed));
        drop(v);
        g.end();
        assert_eq!(MBUFPL.nout(), out);
        assert_eq!(PFSYNC_DEFERRALS_POOL.nout(), 0);
    }

    /// The first packets of both slices go when the interface does.
    #[test]
    fn a_destroy_lets_the_first_packets_go() {
        let g = states();
        let out = MBUFPL.nout();
        defer(g.sc, true);
        let v = [g.insert(1), g.insert(2)];
        g.defer(&v[0], 1);
        g.defer(&v[1], 2);
        assert_eq!((g.waiting(0), g.waiting(1)), (vec![2], vec![1]));
        // What tells the peers of the two states, before.
        assert_eq!(g.softnet(), 2);
        let before = sent(g.d);
        assert_eq!(destroy(), Ok(()));
        assert_eq!(sent(g.d) - before, 2);
        assert_eq!(g.went(), Some(1));
        drop(v);
        g.end();
        assert_eq!(MBUFPL.nout(), out);
        assert_eq!(PFSYNC_DEFERRALS_POOL.nout(), 0);
    }

    std::thread_local! {
        /// What [`pfsync_route`] answers this thread; `None` for pf's.
        pub(super) static ROUTE: core::cell::Cell<Option<PfsyncRouteFn>> =
            const { core::cell::Cell::new(None) };
    }

    /// What [`routed`] was given: the family, the direction, whether there was an
    /// interface, the state's id.
    static ROUTED: Mutex<Vec<(u8, u8, bool, u64)>> = Mutex::new(Vec::new());

    fn routed(pd: &mut PfPdesc<'_>, st: &PfState, _net: &NetHeld<'_>) {
        let seen = (pd.af, pd.dir, pd.kif.is_some(), u64::from_be(st.id.get()));
        locked(&ROUTED).push(seen);
    }

    /// The packet of a `route-to` state goes by pf's route; one that is not even a packet any
    /// more is lost whole, where the C keeps it, its state and its deferral for ever (row 921).
    /// Another goes by its family's output.
    #[test]
    fn a_first_packet_goes_the_way_its_state_says() {
        let g = states();
        let (out, states) = (MBUFPL.nout(), PF_STATE_PL.nout());
        defer(g.sc, true);
        let of = |id: u64, rt: u8, af: u8| {
            let conf = PfStateConf {
                direction: PF_OUT,
                ..PfStateConf::default()
            };
            let h = PfStateHandles {
                rule: g.rule.clone(),
                anchor: None,
                natrule: None,
                kif: g.kif.clone(),
                match_rules: OwnedList::new(),
            };
            let st = PF_STATE_PL.get_homed(PR_NOWAIT, || PfState::new(conf, h, 0, 0));
            let st = st.expect("a state");
            let addr = PfAddr::default();
            st.set_rt(PfStateRt { rt, addr });
            st.id.set(id.to_be());
            let key = PF_STATE_KEY_PL.get_homed(PR_NOWAIT, || {
                PfStateKey::new([PfAddr::default(); 2], [1, 2], 0, 0, af, 17)
            });
            assert!(st.key[PF_SK_WIRE].set(key.expect("a key")).is_ok());
            st
        };
        let six = || {
            let mut b = [0; 48];
            (b[0], b[5], b[6], b[7]) = (0x60, 8, 17, 64);
            (b[8], b[23], b[24], b[39]) = (0xfd, 1, 0xfd, 2);
            (b[41], b[43], b[45]) = (1, 2, 8);
            mbuf(&b)
        };
        let send = |st: &PfStateRef, m: MbufBox| {
            assert!(pfsync_would_defer(st, &m));
            assert!(pfsync_defer(st, m).is_ok());
            net_locked(|net| pfsync_deferred(g.sc, st, net));
            assert_eq!(PoolArc::count(st), 1);
        };

        ROUTE.set(Some(routed));

        send(&of(1, PF_ROUTETO, AF_INET), first_packet(1));
        send(&of(2, PF_ROUTETO, AF_INET6), six());
        send(&of(3, PF_ROUTETO, AF_INET), mbuf(&[0x45, 0, 0, 28]));
        let want = [(AF_INET, PF_OUT, false, 1), (AF_INET6, PF_OUT, false, 2)];
        assert_eq!(*locked(&ROUTED), want);

        // `reply-to` and `dup-to` go by the routes; the copy of the second is pf's (row 924).
        let noroute = || IP6COUNTERS.read()[Ip6statCounters::Ip6sNoroute as usize];
        for (rt, id) in [(0, 4), (PF_REPLYTO, 5), (PF_DUPTO, 6)] {
            let before = (sent(g.d), noroute());
            send(&of(id.into(), rt, AF_INET), first_packet(id));
            assert_eq!(g.went(), Some(id));
            send(&of(id.into(), rt, AF_INET6), six());
            assert_eq!((sent(g.d), noroute()), (before.0 + 1, before.1 + 1));
        }
        assert_eq!(locked(&ROUTED).len(), 2);

        ROUTE.set(None);
        g.end();
        assert_eq!((MBUFPL.nout(), PF_STATE_PL.nout()), (out, states));
        assert_eq!(PFSYNC_DEFERRALS_POOL.nout(), 0);
    }

    /// A first packet that waited leaves with the header it came with, IP options, `ip_id` and
    /// all, and is counted as nobody's of this system (docs/OPENBSD_BUGS.md, row 925).
    #[test]
    fn a_first_packet_leaves_as_it_came() {
        let g = states();
        let out = MBUFPL.nout();
        defer(g.sc, true);
        let st = g.insert(2);
        let local = || IPCOUNTERS.read()[IpstatCounters::IpsLocalout as usize];
        // Two words of options, a record of a route, and none.
        let options: [&[u8]; 2] = [&[7, 7, 4, 0, 0, 0, 0, 0], &[]];
        for (options, id) in options.into_iter().zip([0x1234u16, 0xfedc]) {
            let hlen = 20 + options.len();
            let mut b = vec![0x40 | (hlen / 4) as u8, 0x10, 0, (hlen + 8) as u8];
            b.extend(id.to_be_bytes());
            // IP_DF, 64 hops, UDP.
            b.extend([0x40, 0, 64, 17, 0, 0]);
            b.extend(SRC);
            b.extend([10, 0, 3, 9]);
            b.extend(options);
            b.extend([0, 1, 0, 2, 0, 8, 0, 9]);
            let sum = b[..hlen]
                .chunks(2)
                .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
                .sum::<u32>();
            let sum = !((sum & 0xffff) + (sum >> 16)) as u16;

            let before = local();
            let m = mbuf(&b);
            assert!(pfsync_would_defer(&st, &m));
            assert!(pfsync_defer(&st, m).is_ok());
            net_locked(|net| pfsync_deferred(g.sc, &st, net));
            b[10..12].copy_from_slice(&sum.to_be_bytes());
            assert_eq!(*g.d.last.lock().expect("the datagram"), b);
            assert_eq!(local(), before);
        }
        drop(st);
        g.end();
        assert_eq!(MBUFPL.nout(), out);
        assert_eq!(PFSYNC_DEFERRALS_POOL.nout(), 0);
    }

    #[test]
    fn there_is_one_interface_and_it_starts_down() {
        let _g = setup();
        for unit in [1, 7, -1] {
            assert_eq!(klocked(|| PFSYNC_CLONER.create(unit)), Err(Errno::ENXIO));
        }

        let sc = create();
        let ifp = &sc.sc_if;
        assert_eq!(ifp.if_type.get(), IFT_PFSYNC);
        assert_eq!(ifp.if_hdrlen.get(), 20);
        assert_eq!(ifp.if_mtu.get(), 1500);
        assert_eq!(ifp.if_flags.get() & (IFF_UP | IFF_RUNNING), 0);
        assert_eq!(ifp.if_xflags.get(), IFXF_CLONED | IFXF_MPSAFE);
        assert!(!is_up());

        let r = get(sc);
        assert_eq!(r.pfsyncr_syncdev, [0; IFNAMSIZ]);
        assert_eq!(r.pfsyncr_syncpeer, addr(GROUP));
        assert_eq!((r.pfsyncr_maxupdates, r.pfsyncr_defer), (128, 0));

        assert_eq!(destroy(), Ok(()));
        assert!(klocked(|| IfRef::unit(b"pfsync0")).is_none());
        // And again.
        let again = create();
        assert!(!ptr::eq(sc, again));
    }

    #[test]
    fn the_requests_answer_as_the_c_s() {
        let _g = setup();
        let (ifp0, _) = wire();
        let sc = create();
        let none = &mut Ifreq::zeroed();

        assert_eq!(req(sc, SIOCSIFADDR, none), Err(Errno::EOPNOTSUPP));
        assert_eq!(req(sc, 0, none), Err(Errno::ENOTTY));

        // No sync interface: no MTU, no parent.
        assert_eq!(mtu(sc, 1400), Err(Errno::EINVAL));
        let mut p = IfParent::default();
        assert_eq!(req(sc, SIOCGIFPARENT, &mut p), Err(Errno::EADDRNOTAVAIL));
        assert_eq!(
            req(sc, SIOCSIFPARENT, &mut parent(b"em8")),
            Err(Errno::ENXIO)
        );

        assert_eq!(req(sc, SIOCSIFPARENT, &mut parent(b"em9")), Ok(()));
        assert_eq!(sc.sc_sync_ifidx.get(), ifp0.if_index.get());
        p.ifp_name[0] = b'x';
        assert_eq!(req(sc, SIOCGIFPARENT, &mut p), Ok(()));
        assert_eq!(p.ifp_parent, parent(b"em9").ifp_parent);
        assert_eq!(p.ifp_name[0], b'x', "only the parent is written");

        for (m, want) in [
            (1500, Ok(())),
            (1501, Err(Errno::EINVAL)),
            (41, Ok(())),
            (40, Err(Errno::EINVAL)),
            (0, Err(Errno::EINVAL)),
            (-1, Err(Errno::EINVAL)),
        ] {
            let before = sc.sc_if.if_mtu.get();
            assert_eq!(mtu(sc, m), want, "{m}");
            let after = if want.is_ok() { m as u32 } else { before };
            assert_eq!(sc.sc_if.if_mtu.get(), after);
        }

        assert_eq!(req(sc, SIOCDIFPARENT, none), Ok(()));
        assert_eq!(sc.sc_sync_ifidx.get(), 0);

        // The flags of an interface that is down and stays down: the C's initial ENOTTY.
        assert_eq!(flags(sc, 0), Err(Errno::ENOTTY));
        assert_eq!(flags(sc, IFF_UP), Err(Errno::ENXIO));
    }

    #[test]
    fn a_set_is_checked_whole_before_it_changes_anything() {
        let g = setup();
        let _em = wire();
        let sc = create();
        let before = get(sc);

        // No user memory at 0: the superuser is asked first.
        let none = &mut Ifreq::zeroed();
        assert_eq!(
            as_user(g.p, || req(sc, SIOCSETPFSYNC, none)),
            Err(Errno::EPERM)
        );
        assert_eq!(req(sc, SIOCSETPFSYNC, none), Err(Errno::EFAULT));
        assert_eq!(req(sc, SIOCGETPFSYNC, none), Err(Errno::EFAULT));

        // OPENBSD_BUGS row 740: the C takes the two negative ones.
        for maxupdates in [256, i32::MAX, -1, i32::MIN] {
            let r = Pfsyncreq {
                pfsyncr_maxupdates: maxupdates,
                ..syncdev(b"em9")
            };
            assert_eq!(set(sc, &r), Err(Errno::EINVAL), "{maxupdates}");
        }
        assert_eq!(set(sc, &syncdev(b"em8")), Err(Errno::ENXIO));
        assert_eq!(get(sc), before);

        for (maxupdates, defer) in [(0, 1), (255, 0), (128, -1)] {
            let r = Pfsyncreq {
                pfsyncr_syncpeer: addr([10, 0, 3, 2]),
                pfsyncr_maxupdates: maxupdates,
                pfsyncr_defer: defer,
                ..syncdev(b"em9")
            };
            assert_eq!(set(sc, &r), Ok(()));
            assert_eq!(get(sc), r);
        }

        // No device and no peer: none, and the group.
        assert_eq!(set(sc, &syncdev(b"")), Ok(()));
        let r = get(sc);
        assert_eq!(r.pfsyncr_syncdev[0], 0);
        assert_eq!(r.pfsyncr_syncpeer, addr(GROUP));
    }

    #[test]
    fn what_stops_it_from_coming_up() {
        /// An interface that joins no group.
        struct NoMulti;
        impl NetDriver for NoMulti {
            fn ioctl(&self, _: &'static Ifnet, cmd: u64, _: &mut [u8]) -> Result<(), Errno> {
                if cmd == sysdefs::net::sockio::SIOCADDMULTI {
                    return Err(Errno::ENXIO);
                }
                Ok(())
            }
        }

        let _g = setup();
        let sc = create();
        let up_errno = |r: &Pfsyncreq| {
            assert_eq!(set(sc, r), Ok(()));
            let r = up(sc);
            assert!(!sc.running() && !is_up());
            assert_eq!(bulk(sc), (S::None, 0, false, None));
            r
        };
        let (ifp0, _) = wire();
        let _ = testinet::iface_with(b"em7", [10, 0, 7, 1], &NoMulti);

        assert_eq!(up_errno(&syncdev(b"")), Err(Errno::ENXIO));
        let broadcast = Pfsyncreq {
            pfsyncr_syncpeer: addr([255; 4]),
            ..syncdev(b"em9")
        };
        assert_eq!(up_errno(&broadcast), Err(Errno::EDESTADDRREQ));
        assert_eq!(up_errno(&syncdev(b"em7")), Err(Errno::ECONNABORTED));

        let had = ifp0.if_flags.get();
        ifp0.if_flags.set(had & !IFF_MULTICAST);
        assert_eq!(up_errno(&syncdev(b"em9")), Err(Errno::ENODEV));
        // A peer that is no group asks for no multicast.
        let peer = Pfsyncreq {
            pfsyncr_syncpeer: addr([10, 0, 3, 2]),
            ..syncdev(b"em9")
        };
        assert_eq!(set(sc, &peer), Ok(()));
        assert_eq!(up(sc), Ok(()));
        assert_eq!(down(sc), Ok(()));
        ifp0.if_flags.set(had);

        // Another thread is still taking it down, or it is being destroyed.
        let with = |f: fn(&mut PfsyncN)| {
            net_locked(|net| f(sc.sc_n.get_mut(&mut net.writer())));
        };
        with(|n| n.up = true);
        assert_eq!(up(sc), Err(Errno::EBUSY));
        with(|n| n.up = false);
        with(|n| n.dead = true);
        assert_eq!(up(sc), Err(Errno::ENXIO));
    }

    #[test]
    fn up_asks_for_the_states_and_down_leaves_nothing() {
        let _g = setup();
        let (sc, ifp0, d) = synced();
        let requests = stat(PfsyncCounters::PfsyncsOpackets);
        // Its address made the sync interface join a group already.
        let joined = d.addmulti.load(Ordering::Relaxed);

        for round in 1..=2u32 {
            assert_eq!(up(sc), Ok(()));
            assert!(sc.running() && is_up());
            assert_eq!(sc.sc_refs.read(), 1);
            assert_eq!(d.addmulti.load(Ordering::Relaxed), joined + round);
            assert_eq!(bulk(sc), (S::Sent, 0, true, Some(2)));
            assert_eq!(sent(d), round);

            // The request, as a peer reads it.
            let b = d.last.lock().expect("the packet").clone();
            assert_eq!(b.len(), 56);
            assert_eq!(b[..4], [0x45, 0x10, 0, 56]);
            assert_eq!(b[6..10], [0x40, 0, 255, 240]);
            assert_eq!(b[12..16], SRC);
            assert_eq!(b[16..20], GROUP);
            assert_eq!(b[20..24], [6, 0, 0, 36]);
            assert_eq!(b[24..40], [0; 16]);
            assert_eq!(b[40..44], [5, 3, 0, 1]);
            assert_eq!(b[44..], [0; 12]);

            // While it runs, the sync interface and the peer stay.
            assert_eq!(set(sc, &syncdev(b"")), Err(Errno::EBUSY));
            let peer = Pfsyncreq {
                pfsyncr_syncpeer: addr([10, 0, 3, 2]),
                ..syncdev(b"em9")
            };
            assert_eq!(set(sc, &peer), Err(Errno::EBUSY));
            assert_eq!(
                req(sc, SIOCDIFPARENT, &mut Ifreq::zeroed()),
                Err(Errno::EBUSY)
            );
            assert_eq!(req(sc, SIOCSIFPARENT, &mut parent(b"em9")), Ok(()));
            assert_eq!(set(sc, &syncdev(b"em9")), Ok(()));
            // Up again is nothing.
            assert_eq!(up(sc), Ok(()));
            assert_eq!(sent(d), round);

            assert_eq!(down(sc), Ok(()));
            assert!(!sc.running() && !is_up());
            assert_eq!(sc.sc_refs.read(), 0);
            assert_eq!(d.delmulti.load(Ordering::Relaxed), round);
            assert_eq!(bulk(sc), (S::None, 0, false, None));
            let n = net_locked(|net| {
                let r = net.reader();
                let n = sc.sc_n.get(&r);
                (n.up, n.inm.is_some())
            });
            assert_eq!(n, (false, false));
            assert_eq!(
                stat(PfsyncCounters::PfsyncsOpackets),
                requests + u64::from(round)
            );
        }
        assert_eq!(ifp0.if_index.get(), sc.sc_sync_ifidx.get());
    }

    #[test]
    fn it_waits_for_the_link() {
        let _g = setup();
        let (sc, ifp0, d) = synced();
        ifp0.if_link_state.set(sysdefs::net::if_::LINK_STATE_DOWN);
        assert_eq!(up(sc), Ok(()));
        assert_eq!(bulk(sc), (S::Start, 0, true, Some(30)));
        assert_eq!(sent(d), 0);

        // The hook, with the link still down and then up.
        let hook = || {
            netlock::lock();
            pfsync_syncif_link(sc);
            netlock::unlock();
        };
        hook();
        assert_eq!(bulk(sc).0, S::Start);
        ifp0.if_link_state
            .set(sysdefs::net::if_::LINK_STATE_FULL_DUPLEX);
        hook();
        assert_eq!(bulk(sc), (S::Sent, 0, true, Some(2)));
        assert_eq!(sent(d), 1);
        assert_eq!(down(sc), Ok(()));
    }

    #[test]
    fn the_sync_interface_goes_away() {
        let _g = setup();
        let (sc, ifp0, _) = synced();
        assert_eq!(up(sc), Ok(()));
        klocked(|| with_smr_thread(|| if_deactivate(ifp0)));
        assert!(!sc.running() && !is_up());
        assert_eq!(sc.sc_if.if_flags.get() & IFF_UP, 0);
        assert_eq!(sc.sc_sync_ifidx.get(), 0);
        assert_eq!(bulk(sc), (S::None, 0, false, None));
        // No reference is left: the destroy does not wait.
        assert_eq!(destroy(), Ok(()));
    }

    /// The detach hook sleeps in `pfsync_down` with `IFF_RUNNING` off already: a destroy of
    /// `pfsync0` that finds it so waits for the hook's reference (OPENBSD_BUGS row 744).
    #[test]
    fn the_sync_interface_s_detach_holds_pfsync0() {
        let _g = setup();
        let (sc, ifp0, _) = synced();
        assert_eq!(up(sc), Ok(()));
        let ifp = &sc.sc_if;
        let before = ifp.rt().if_refcnt.read();

        // As a datagram that is being read: the hook sleeps in `pfsync_down` until it is given
        // back, which the other CPU does once it has looked.
        sc.sc_refs.take();
        let seen = std::thread::scope(|s| {
            let other = s.spawn(|| {
                let start = Instant::now();
                let asleep = || ifp.if_flags.get() & (IFF_UP | IFF_RUNNING) == IFF_UP;
                while !asleep() && start.elapsed().as_secs() < 60 {
                    std::thread::yield_now();
                }
                let seen = asleep().then(|| ifp.rt().if_refcnt.read());
                sc.sc_refs.rele_wake();
                seen
            });
            klocked(|| with_smr_thread(|| if_deactivate(ifp0)));
            other.join().expect("the other CPU")
        });
        assert_eq!(seen, Some(before + 1));
        assert_eq!(ifp.rt().if_refcnt.read(), before);
        assert_eq!(destroy(), Ok(()));
    }

    #[test]
    fn a_destroy_takes_it_down() {
        let _g = setup();
        let (sc, _, d) = synced();
        assert_eq!(up(sc), Ok(()));
        assert_eq!(destroy(), Ok(()));
        assert!(!sc.running() && !is_up());
        assert_eq!(d.delmulti.load(Ordering::Relaxed), 1);
        assert!(!sc.req_tmo.pending());
        // PFSYNCIF's and the timeout's references to the record are back.
        assert_eq!(sc.entry.get().map(MArc::count), Some(1));
        assert_eq!(sc.sc_refs.read(), 0);
        // And it never comes up again, for a request that was on its way.
        let r = net_locked(|net| pfsync_up(sc, net));
        assert_eq!(r, Err(Errno::ENXIO));
    }

    /// A destroy gives back what each slice's timeout holds, whose other owner is here the
    /// test.
    #[test]
    fn a_destroy_frees_what_the_slices_timeouts_hold() {
        let _g = setup();
        let sc = create();
        let args = sc.sc_slices.each_ref().map(|s| {
            let arg = MArc::new(M_DEVBUF, M_WAITOK, SliceArg { s }).expect("memory");
            let held = MArc::erase(arg.clone());
            s.s_tmo.set_shared(pfsync_slice_tmo, held, KCLOCK_NONE, 0);
            arg
        });
        let counts = || args.each_ref().map(MArc::count);
        assert_eq!(counts(), [2; PFSYNC_NSLICES]);
        assert_eq!(destroy(), Ok(()));
        assert_eq!(counts(), [1; PFSYNC_NSLICES]);
    }

    /// Every (state, event) of the C's switch: the state after, whether it asks, the seconds
    /// it waits. The timeouts of `none` and `done` are the C's panics (OPENBSD_BUGS row 743).
    #[test]
    fn the_request_s_states_and_events() {
        let _g = setup();
        let (sc, _, d) = synced();
        assert_eq!(up(sc), Ok(()));
        // 100,000 states, 5 in a packet, 50 packets a second, four times over.
        let bulk_secs = 100_000 / 5 / 50 * 4;
        let same = |s, e| (s, e, s, false, None);
        for (state, e, next, asks, wait) in [
            (S::None, E::Up, S::Start, false, Some(30)),
            same(S::None, E::Tmo),
            (S::Start, E::Link, S::Sent, true, Some(2)),
            (S::Start, E::Tmo, S::Done, false, None),
            (S::Start, E::BusStart, S::Bulk, false, Some(bulk_secs)),
            same(S::Start, E::BusEnd),
            (S::Sent, E::BusStart, S::Bulk, false, Some(bulk_secs)),
            same(S::Sent, E::BusEnd),
            same(S::Sent, E::Link),
            (S::Sent, E::Tmo, S::Sent, true, Some(2)),
            same(S::Bulk, E::BusStart),
            same(S::Bulk, E::Link),
            (S::Bulk, E::BusEnd, S::Done, false, None),
            // The C ends here all the same (row 742).
            (S::Bulk, E::Tmo, S::Sent, true, Some(2)),
            same(S::Done, E::BusStart),
            same(S::Done, E::BusEnd),
            same(S::Done, E::Link),
            same(S::Done, E::Tmo),
        ] {
            let what = std::format!("{state:?} {e:?}");
            {
                let mut w = sc.sc_bulk_req.write();
                sc.req_tmo.del();
                *w = PfsyncBulkReq {
                    state,
                    tries: 0,
                    demoted: !matches!(state, S::None | S::Done),
                };
            }
            let before = sent(d);
            evt(sc, e);
            let tries = u32::from(asks && e == E::Tmo);
            let demoted = !matches!(next, S::None | S::Done);
            assert_eq!(bulk(sc), (next, tries, demoted, wait), "{what}");
            assert_eq!(sent(d) - before, u32::from(asks), "{what}");
        }
        assert_eq!(down(sc), Ok(()));
    }

    #[test]
    fn it_gives_up_after_twelve_requests() {
        let _g = setup();
        let (sc, _, d) = synced();
        assert_eq!(up(sc), Ok(()));
        // The peer starts and never ends, each time.
        for n in 1..12 {
            evt(sc, E::BusStart);
            assert_eq!(bulk(sc).0, S::Bulk);
            evt(sc, E::Tmo);
            assert_eq!(bulk(sc), (S::Sent, n, true, Some(2)));
            assert_eq!(sent(d), n + 1);
        }
        evt(sc, E::Tmo);
        assert_eq!(bulk(sc), (S::Done, 12, false, None));
        assert_eq!(sent(d), 12);
        // Down and up again, it has the twelve again.
        assert_eq!(down(sc), Ok(()));
        assert_eq!(bulk(sc), (S::None, 0, false, None));
        assert_eq!(up(sc), Ok(()));
        assert_eq!(bulk(sc), (S::Sent, 0, true, Some(2)));
        assert_eq!(down(sc), Ok(()));
    }

    /// The timeout has started and waits for the net lock while the peer's last message, or
    /// `ifconfig pfsync0 down`, comes first (OPENBSD_BUGS row 743).
    #[test]
    fn a_timeout_that_comes_too_late() {
        let _g = setup();
        let (sc, _, d) = synced();
        for ends in [true, false] {
            assert_eq!(up(sc), Ok(()));
            let asked = sent(d);
            secs(3);
            let late = timeout::take_due_proc(&sc.req_tmo).expect("due");
            if ends {
                evt(sc, E::BusStart);
                evt(sc, E::BusEnd);
            } else {
                // The interface's own barrier would wait for the thread that runs it.
                pfsync_bulk_req_down(sc);
            }
            let before = bulk(sc);
            late();
            assert_eq!(bulk(sc), before);
            assert_eq!(sent(d), asked);
            assert_eq!(down(sc), Ok(()));
        }

        // In time, it asks again.
        assert_eq!(up(sc), Ok(()));
        let asked = sent(d);
        secs(3);
        timeout::take_due_proc(&sc.req_tmo).expect("due")();
        assert_eq!(bulk(sc), (S::Sent, 1, true, Some(2)));
        assert_eq!(sent(d), asked + 1);
        assert_eq!(down(sc), Ok(()));
    }

    #[test]
    #[should_panic(expected = "pfsync0: unexpected event up in state sent")]
    fn an_event_that_cannot_be_is_the_c_s_panic() {
        let _g = setup();
        let (sc, _, _) = synced();
        assert_eq!(up(sc), Ok(()));
        evt(sc, E::Up);
    }

    /// The fixture lets go what a test that fails holds: the test above panics under the net
    /// lock, as others would that fail there.
    #[test]
    fn a_test_that_fails_leaves_no_lock() {
        let r = std::panic::catch_unwind(|| {
            let _g = setup();
            hal::sync::klock::kernel_lock();
            netlock::lock();
            panic!("a test that fails");
        });
        assert!(r.is_err());
        assert!(!netlock::held_detached());
        assert_eq!(hal::sync::klock::depth(), 0);
    }

    /// Four times the seconds the states need, whatever the MTU (OPENBSD_BUGS row 741: the C
    /// divides by zero below 304).
    #[test]
    fn how_long_an_update_may_take() {
        for (limit, mtu, want) in [
            (100_000, 1500, 1600),
            (100_000, 304, 8000),
            (100_000, 303, 8000),
            (100_000, 41, 8000),
            (100_000, 0, 8000),
            (0, 1500, 4),
            (3_000_000_000, 304, 240_000_000),
            (249, 1500, 4),
            (500, 1500, 8),
            (u32::MAX, 41, 343_597_380),
        ] {
            assert_eq!(pfsync_bulk_seconds(limit, mtu), want, "{limit} {mtu}");
        }
    }

    #[test]
    fn a_packet_that_cannot_leave_is_an_error() {
        let _g = setup();
        let (sc, ifp0, d) = synced();
        assert_eq!(up(sc), Ok(()));
        let c = |c: IfCounters| {
            let a = sc.sc_if.if_counters.get().expect("counters");
            a[c as usize].load(Ordering::Relaxed)
        };
        let sent0 = (c(IfCounters::IfcOpackets), c(IfCounters::IfcObytes));
        assert_eq!(sent0, (1, 56));

        // Without memory nothing is sent, and nothing is counted.
        let (asked, before) = (sent(d), stat(PfsyncCounters::PfsyncsOerrors));
        let out = MBUFPL.nout();
        fail_pool("mbufpl", 1);
        net_locked(|net| pfsync_bulk_req_send(sc, net));
        fail_pool("", 0);
        assert_eq!(sent(d), asked);

        // The sync interface has gone: no route.
        ifp0.if_flags.set(ifp0.if_flags.get() & !IFF_UP);
        sc.sc_sync_ifidx.set(0);
        net_locked(|net| pfsync_bulk_req_send(sc, net));
        sc.sc_sync_ifidx.set(ifp0.if_index.get());
        assert_eq!(sent(d), asked);
        assert_eq!(c(IfCounters::IfcOerrors), 1);
        assert_eq!(stat(PfsyncCounters::PfsyncsOerrors), before + 1);
        assert_eq!(
            (c(IfCounters::IfcOpackets), c(IfCounters::IfcObytes)),
            sent0
        );
        assert_eq!(MBUFPL.nout(), out);
        assert_eq!(down(sc), Ok(()));
    }

    /// A packet larger than an mbuf takes a cluster, with room for the headers before it.
    #[test]
    fn a_packet_s_mbuf() {
        let _g = setup();
        for (len, room) in [(16, 40), (MHLEN, 0), (MHLEN, 40), (1460, 40), (8960, 40)] {
            let out = MBUFPL.nout();
            let mut m = pfsync_mbuf(len, room).expect("an mbuf");
            assert_eq!(m.m_pkthdr().len.get(), len as i32);
            assert_eq!(pfsync_bytes(&mut m).len(), len);
            let before = ptr::from_ref(&*m);
            let m = m_prepend(m, room as i32, M_DONTWAIT).expect("room");
            assert!(ptr::eq(before, &*m), "{len} {room}: in the same mbuf");
            drop(m);
            assert_eq!(MBUFPL.nout(), out);
        }
        fail_pool("mcl2k", 1);
        assert!(pfsync_mbuf(1460, 40).is_none());
        fail_pool("", 0);
    }

    #[test]
    #[should_panic(expected = "not a pfsync interface")]
    fn another_driver_s_interface_is_not_a_softc() {
        let _g = setup();
        let (ifp, _) = wire();
        pfsync_of(ifp);
    }

    #[test]
    fn its_output_and_its_queue_drop() {
        let _g = setup();
        let sc = create();
        let out = MBUFPL.nout();
        let m = pfsync_mbuf(16, 0).expect("an mbuf");
        let dst = crate::net::route::tests::sin([10, 0, 3, 2]);
        let dst = SockaddrView::new(&dst).expect("an address");
        let r = sc.output(&sc.sc_if, m, dst, None);
        assert_eq!(r, Err(Errno::EAFNOSUPPORT));
        assert_eq!(MBUFPL.nout(), out);
    }

    #[test]
    fn the_sysctl_s_answers() {
        let _g = setup();
        let (sc, _, _) = synced();
        assert_eq!(up(sc), Ok(()));
        assert_eq!(down(sc), Ok(()));
        let ask = |name: &[i32], newp: usize, len: &mut usize| {
            let mut r = SysctlReq {
                oldp: UBUF,
                oldlenp: len,
                newp,
                newlen: newp.min(8),
            };
            pfsync_sysctl(name, &mut r)
        };
        let mut len = size_of::<Pfsyncstats>();
        assert_eq!(ask(&[PFSYNCCTL_STATS], 0, &mut len), Ok(()));
        assert_eq!(len, 128);
        let got = UserPtr::<Pfsyncstats>::new(UBUF).copyin().expect("copyin");
        assert_eq!(got.pfsyncs_opackets, stat(PfsyncCounters::PfsyncsOpackets));
        assert_eq!(got.pfsyncs_oerrors, stat(PfsyncCounters::PfsyncsOerrors));
        assert!(got.pfsyncs_opackets >= 1);
        assert_eq!(ask(&[PFSYNCCTL_STATS], UBUF, &mut len), Err(Errno::EPERM));
        assert_eq!(ask(&[0], 0, &mut len), Err(Errno::ENOPROTOOPT));
        assert_eq!(ask(&[2], 0, &mut len), Err(Errno::ENOPROTOOPT));
        assert_eq!(ask(&[], 0, &mut len), Err(Errno::ENOTDIR));
        assert_eq!(ask(&[1, 1], 0, &mut len), Err(Errno::ENOTDIR));
    }

    #[test]
    fn the_names_are_the_c_s() {
        for (e, name) in [
            (E::Up, "up"),
            (E::Down, "down"),
            (E::Tmo, "timeout"),
            (E::Link, "link"),
            (E::BusStart, "bus-start"),
            (E::BusEnd, "bus-end"),
        ] {
            assert_eq!(PFSYNC_BULK_REQ_EVENT_NAMES[e as usize], name);
        }
        for (s, name) in [
            (S::None, "none"),
            (S::Start, "start"),
            (S::Sent, "sent"),
            (S::Bulk, "bulk"),
            (S::Done, "done"),
        ] {
            assert_eq!(PFSYNC_BULK_REQ_STATE_NAMES[s as usize], name);
        }
        let c: Vec<_> = [
            PfsyncCounters::PfsyncsIpackets,
            PfsyncCounters::PfsyncsBadval,
            PfsyncCounters::PfsyncsOerrors,
        ]
        .iter()
        .map(|c| *c as usize)
        .collect();
        assert_eq!(c, [0, 10, 15]);
        assert_eq!(PFSYNC_MINPKT, 40);
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn the_queues_numbers_match_the_c_header() {
        let defs = crate::reftest::defines("sys/net/if_pfsync.h");
        let ours = crate::reftest::assert_defines!(defs;
            PFSYNC_S_IACK, PFSYNC_S_UPD_C, PFSYNC_S_DEL, PFSYNC_S_INS, PFSYNC_S_UPD,
            PFSYNC_S_COUNT, PFSYNC_S_NONE, PFSYNC_S_SYNC, PFSYNC_S_PFSYNC, PFSYNC_S_DEAD,
        );
        crate::reftest::assert_complete(&defs, "PFSYNC_S_", &ours);
    }

    /// `PFSYNC_ACTIONS`: each action's number has the name of `<net/if_pfsync.h>`.
    #[test]
    fn the_actions_names_are_the_c_s() {
        use sysdefs::net::if_pfsync::*;

        let table = [
            (PFSYNC_ACT_CLR, "CLR ST"),
            (PFSYNC_ACT_OINS, "INS ST OLD"),
            (PFSYNC_ACT_INS_ACK, "INS ST ACK"),
            (PFSYNC_ACT_OUPD, "UPD ST OLD"),
            (PFSYNC_ACT_UPD_C, "UPD ST COMP"),
            (PFSYNC_ACT_UPD_REQ, "UPD ST REQ"),
            (PFSYNC_ACT_DEL, "DEL ST"),
            (PFSYNC_ACT_DEL_C, "DEL ST COMP"),
            (PFSYNC_ACT_INS_F, "INS FR"),
            (PFSYNC_ACT_DEL_F, "DEL FR"),
            (PFSYNC_ACT_BUS, "BULK UPD STAT"),
            (PFSYNC_ACT_OTDB, "UPD TDB OLD"),
            (PFSYNC_ACT_EOF, "EOF"),
            (PFSYNC_ACT_INS, "INS ST"),
            (PFSYNC_ACT_UPD, "UPD ST"),
            (PFSYNC_ACT_TDB, "UPD TDB"),
        ];
        assert_eq!(table.len(), PFSYNC_ACTIONS.len());
        for (act, name) in table {
            assert_eq!(PFSYNC_ACTIONS[usize::from(act)], name);
        }
    }
}
/* </TESTS> */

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
 * Copyright (C) 2015-2020 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
 * Copyright (C) 2019-2020 Matt Dunwoodie <ncon@noconroy.net>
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
//! The WireGuard network interface, `wg(4)`: `net/if_wg.c` (the public interface of
//! `<net/if_wg.h>` is `sysdefs::net::if_wg`).
//!
//! Upstream: sys/net/if_wg.h @ 3ce1f3f79392
//! Upstream: sys/net/if_wg.c @ 3ce1f3f79392
//! LZ: sys/net/if_wg.rs@e8249449d905
//!
//! A `wg` interface ([`WgSoftc`], cloned by `ifconfig wg0 create`) owns a Noise identity
//! ([`super::wg_noise`]), a cookie checker ([`super::wg_cookie`]), a UDP socket per address
//! family and its peers ([`WgPeer`]): each with a Noise remote, a cookie maker, timers, an
//! endpoint and its allowed IPs, kept in an ART per family ([`super::art`]) for the choice of
//! peer of a sent packet and the source check of a received one.
//!
//! A packet sent is queued on the interface (`wg_output`), staged on its peer (`wg_qstart`)
//! and, once the peer has a session, given to the peer's crypt queue (`wg_queue_out`): a task
//! of the peer on `wg_crypt` encrypts the queue's packets in order (`wg_encap`), and one on the
//! interface's softnet queue sends them (`wg_deliver_out`). A datagram arrives through the UDP
//! sockets' upcall (`wg_input`): a handshake message goes to the `wg_handshake` task queue
//! (`wg_handshake`), a data message to the crypt queue the other way (`wg_decap`,
//! `wg_deliver_in`, which hands the inner packet to IPv4 or IPv6). The timers (`timeout(9)`)
//! drive rekeying, keepalives and the erasure of old keys.
//!
//! ## Deviations
//! - A packet that `wg_qstart` finds without a peer, or whose peer has no endpoint any more, is
//!   dropped and counted in `ifc_oqdrops` (D2, below). The C sends it to the peer `wg_output`
//!   found, an address it keeps, uncounted, in the packet's tag while the packet waits in
//!   `if_snd`; when the allowed IPs changed meanwhile, the packet goes here to the peer that
//!   owns its destination now. `wg_output` no longer allocates the tag, so its `ENOBUFS` is
//!   gone.
//! - Received data is decrypted in the packet's own storage as in the C, but a cluster shared
//!   with another mbuf is replaced by a copy first; the packet counts in `ifc_ierrors` when no
//!   cluster can be had for it.
//! - A packet the interface's limit refuses, or that does not encrypt or decrypt, is freed and
//!   counted at once. In the C it keeps its place in the peer's queue until the delivery finds
//!   it not done, so with both limits reached together the C counts a few more packets as
//!   `ifc_oqdrops` or `ifc_iqdrops` that are accepted here, or are `ifc_oerrors` or
//!   `ifc_ierrors`.
//! - `ifconfig wg0 up` starts the packets staged meanwhile on a peer that has a session, and
//!   leaves those of a peer without one queued until its handshake ends. The C queues both and
//!   adds no task: they wait for the next packet or keepalive of any peer of the interface,
//!   which here starts its own peer only, and are dropped then if there is still no session.
//! - `SIOCSWG`, and `up`, on an interface whose destruction has begun answer `ENXIO` (row 772).
//! - The softc of a destroyed interface is not freed (`docs/SCAFFOLDING.md`, U80: an
//!   `Ifnet` lives for ever until N9), only what it holds: the peers, the hash tables, the
//!   checker's rate limiters, the sockets, the task queues; its secrets are wiped. Its two
//!   rwlocks' `rwobjpl` items stay with it.
//! - C bugs fixed, `docs/OPENBSD_BUGS.md`: 544 (`p_unused_index` changed without a lock from
//!   the key pairs' mutex and the handshake's rwlock), 545 (the private key left in the freed
//!   softc), 670 (`wg_aip_lookup` reads the allowed IP after its SMR section), 671
//!   (`wg_handshake` works on the peer of a response or a cookie message with no reference,
//!   after `wg_peer_destroy` waited for its queue), 672 (the uncounted peer in the tag of a
//!   packet in `if_snd`), 673 (`wg_clone_destroy` frees the softc with its tasks and its
//!   handshake queue), 674 (a failed `wg_clone_create` leaves `wg_counter` raised), 675 (an
//!   `art_insert` without memory dereferenced), 676 (`wg_last_underload` unlocked), 678 (a
//!   description without its NUL read past `struct wg_peer_io`), 679 (`wg_input` logs the tag
//!   of a handshake message the full queue has freed), 770 (a received message decrypted in a
//!   cluster that another socket's queue shares), 772 (a peer made, or a socket bound, while
//!   `wg_clone_destroy` takes the interface down).
//! - `wg_index_drop` of an index that is not in the table is `panic(9)`, where the C
//!   dereferences the NULL its search ends with.
//! - `WGTEST` (`cookie_test`, `noise_test` in `wgattach`) is the test modules of
//!   [`super::wg_cookie`] and [`super::wg_noise`].
//!
//! ## Redesign
//! - Ownership. A peer is a counted item of `"wgpeer"` ([`PeerRef`]). Its place in the
//!   interface's tables, its allowed IPs, its session indexes in use, its five timeouts and its
//!   seven tasks each hold a handle, and [`wg_peer_destroy`] takes every one of them back; so a
//!   packet's input that found the peer just before keeps it alive, and finds its queues closed.
//!   The C frees the peer after its barriers and relies on nobody having kept the address.
//! - The packet path (D1). The C links one mbuf on two queues, the peer's serial queue and the
//!   interface's ring of 1,024, and keeps a done flag in its tag. Here a packet has one owner:
//!   the crypt queue of its peer and direction ([`CryptQueue`]), a list of the packets that wait
//!   for `wg_crypt` and a list of those done, with one drainer at a time, so the order is the
//!   order of arrival with no flag. The C's two limits stay: at most `MAX_QUEUED_PKT` packets of
//!   a peer and direction accepted and not delivered (`inflight`), at most as many of an
//!   interface and direction waiting for `wg_crypt` (`sc_encap_waiting`, `sc_decap_waiting`).
//!   Peers are encrypted for in parallel, one peer's packets by one CPU at a time (the C: by any
//!   that takes the next from the ring). A drainer gives its thread back every
//!   [`WG_CRYPT_BATCH`] packets, so one peer does not starve the others.
//! - The drain mark is cleared under the mutex that finds the queue empty, and a push adds the
//!   task under the same mutex: no packet is left behind without a task. `closed`, under it too,
//!   refuses the pushes and the tasks after a peer is taken down, so the barriers that follow
//!   are the last word on its queues.
//! - The peer of a sent packet is looked up again where it is used (D2): `wg_output` answers the
//!   sender's errors, `wg_qstart` finds the peer again and checks its endpoint again, both in
//!   one SMR section a packet, and nothing about it travels in the mbuf. So `wg_peer_destroy`
//!   has no reason to wait until `if_snd` is empty. The tag holds the outer addresses of a
//!   received packet only ([`WgEndpoint`]).
//! - Each lock owns what it guards. `sc_lock` opens the port and the table (`sc_conf`), the
//!   peers in order (`sc_peer_seq`) and each peer's allowed IPs and description, all read and
//!   written under it in the C; the functions that need it held take its witness. `sc_peer_lock`
//!   opens the hash table by public key, which the handshakes read. Both are lock objects
//!   (`SharedRwlock`): what they open is bound to them before the softc has its address. An
//!   allowed IP names its peer through a word read in the SMR section of the lookup.
//! - A session index is a node of the peer (`p_index`), in a bucket of `sc_index` while in use:
//!   which nodes are free is read under the same mutex (row 544).
//! - `p_counters_mtx` is two atomics; `t_handshake_last_sent` an atomic, written under
//!   `t_handshake_mtx` as in the C and read without it, as the C does; the family of the
//!   endpoint an atomic beside it, for the C's unlocked reads.
//! - What a request needs of the process glue (`suser`, the sockets) is a table of four
//!   functions, [`WgGlue`], published by [`wgattach`]: scaffolding (`docs/SCAFFOLDING.md`).
//! - Costs against the C. A data message in or out takes no more mutexes than the C's: at most
//!   four for its queues, as for the C's list and ring, fewer when several come together; the
//!   counters' is gone, and the endpoint's is always taken where the C compares first without
//!   it. A task's run costs a clone of its peer's handle and its mutex.
//!   A run of `wg_deliver_out` allocates one mbuf for the peer's address, which the C builds on
//!   its stack. A peer that is not the first of a `wg_qstart` pass takes `p_start_next`'s mutex.
//! - Items: `WgTag`, `WgRing`, `WgQueue` and their functions became [`CryptQueue`] and the
//!   endpoint in the tag; `wg_encap_worker` and `wg_decap_worker` are the peer's tasks;
//!   [`WgIndex`] is the peer's; the C's `CONTAINER_OF` (`WgPeer::of_remote`, `of_timers`) is the
//!   peer itself, passed.

use core::any::Any;
use core::fmt;
use core::mem::size_of;
use core::pin::Pin;
use core::ptr;
use core::slice;
use core::sync::atomic::{
    AtomicBool, AtomicI32, AtomicI64, AtomicU8, AtomicU16, AtomicU32, AtomicU64, AtomicUsize,
    Ordering,
};

use crypto::dh::curve25519::curve25519_generate_public;
use hal::cpu::intr::IPL_NET;
use hal::ds::pin::{pin_static, project};
use hal::ds::pinlist::{PinEntry, PinList};
use hal::mem::explicit_bzero_pod;
use hal::mem::malloc::{M_NOWAIT, MArray, MBox};
use hal::mem::pod;
use hal::mem::pool::{AnyArc, PR_NOWAIT, PoolArc, PoolHome, TypedPool};
use hal::random::{arc4random, arc4random_uniform};
use hal::sync::mutex::{Mutexed, MutexedGuard};
use hal::sync::netlock::{self, NETLOCK, NetHeld};
use hal::sync::once::OnceStatic;
use hal::sync::rwlock::{Guarded, RawRwlock, Rwlocked, SharedRwlock, WriteWitness};
use hal::sync::smr::{self, SmrArcLink, SmrArcWord, SmrCounted, SmrRead, SmrRef};
use hal::user::{UserPtr, bytes_of, zeroed};
use libkern::hash::siphash::{AtomicSiphashKey, SiphashKey};
use libkern::mem::timingsafe_bcmp::timingsafe_bcmp;
use libkern::string::strlcpy::strlcpy;
use sysdefs::base::errno::Errno;
use sysdefs::base::pod::AbiPod;
use sysdefs::base::syslog::{LOG_DEBUG, LOG_INFO, LOG_WARNING};
use sysdefs::base::types::InPort;
use sysdefs::net::bpf::{BPF_DIRECTION_IN, BPF_DIRECTION_OUT, DLT_LOOP};
use sysdefs::net::if_::{
    IFDESCRSIZE, IFF_BROADCAST, IFF_DEBUG, IFF_MULTICAST, IFF_NOARP, IFF_RUNNING, IFF_UP,
    IFQ_MAXPRIO, IFT_WIREGUARD, IFXF_CLONED, IFXF_MPSAFE, Ifreq,
};
use sysdefs::net::if_wg::{
    SIOCGWG, SIOCSWG, WG_INTERFACE_HAS_PORT, WG_INTERFACE_HAS_PRIVATE, WG_INTERFACE_HAS_PUBLIC,
    WG_INTERFACE_HAS_RTABLE, WG_INTERFACE_REPLACE_PEERS, WG_KEY_LEN, WG_PEER_HAS_ENDPOINT,
    WG_PEER_HAS_PKA, WG_PEER_HAS_PSK, WG_PEER_HAS_PUBLIC, WG_PEER_REMOVE, WG_PEER_REPLACE_AIPS,
    WG_PEER_SET_DESCRIPTION, WG_PEER_UPDATE, WgAipIo, WgDataIo, WgInterfaceIo, WgPeerEndpoint,
    WgPeerIo,
};
use sysdefs::net::mbuf::{
    M_BCAST, M_DONTWAIT, M_MCAST, M_WAIT, MHLEN, MLEN, MT_DATA, MT_SONAME, MT_SOOPTS,
};
use sysdefs::net::socket::{AF_INET, AF_INET6, AF_UNSPEC, SO_RTABLE, SOCK_DGRAM, SOL_SOCKET};
use sysdefs::net::sockio::{SIOCADDMULTI, SIOCDELMULTI, SIOCSIFADDR, SIOCSIFFLAGS, SIOCSIFMTU};
use sysdefs::netinet::in_::{
    INADDR_ANY, IP_SENDSRCADDR, IPPROTO_IP, IPPROTO_IPV6, InAddr, SockaddrIn,
};
use sysdefs::netinet::ip::{IPVERSION, Ip};
use sysdefs::netinet::ip6::{IPV6_VERSION, IPV6_VERSION_MASK, Ip6Hdr};
use sysdefs::netinet::udp::Udphdr;
use sysdefs::netinet6::in6::{IPV6_PKTINFO, In6Addr, In6Pktinfo, SockaddrIn6};
use sysdefs::time::_time::Timespec;
use sysdefs::time::time_::Timeval;

use super::art::{Art, ArtInsert, ArtItem, ArtPools};
use super::bpf::{bpf_mtap_af, bpfattach};
use super::if_::{
    M_DEVBUF, clone_name, if_alloc_sadl, if_attach, if_clone_attach, if_counters_alloc, if_detach,
    if_enqueue, net_tq, p2p_rtrequest,
};
use super::if_var::{Cloner, IfCounters, Ifnet, NetDriver, Netstack, counters_inc, counters_pkt};
use super::ifq::{Ifqueue, ifq_dequeue};
use super::mbuf::{
    M_MAXLOOP, MAX_HDR, Mbuf, MbufBox, MbufList, MbufQueue, PACKET_TAG_WIREGUARD, m_adj, m_align,
    m_clget, m_clget_hdr, m_copydata, m_get, m_gethdr, m_pullup, m_writable, ml_dequeue, ml_empty,
    ml_enqueue, ml_len, ml_purge, mq_delist, mq_empty, mq_enqueue, mq_purge, mq_push,
};
use super::mbuf2::{m_tag_find, m_tag_find_mut, m_tag_get, m_tag_prepend};
use super::pf::link::pf_pkt_addr_changed;
use super::proto::SockaddrView;
use super::route::Rtentry;
use super::sockbuf::sbcreatecontrol;
use super::socket::{Socket, sobind, soclose, socreate, solock, sosend, sosetopt};
use super::wg_cookie::{
    COOKIE_ENCRYPTED_SIZE, COOKIE_NONCE_SIZE, CookieChecker, CookieMacs, CookieMaker,
    cookie_checker_create_payload, cookie_checker_deinit, cookie_checker_update,
    cookie_checker_validate_macs, cookie_init, cookie_maker_consume_payload, cookie_maker_mac,
};
use super::wg_noise::{
    NOISE_AUTHTAG_LEN, NOISE_PUBLIC_KEY_LEN, NOISE_TIMESTAMP_LEN, NoiseLocal, NoiseRecv,
    NoiseRemote, NoiseUpcall, REJECT_AFTER_TIME, Secret, noise_consume_initiation,
    noise_consume_response, noise_create_initiation, noise_create_response, noise_local_keys,
    noise_local_lock_identity, noise_local_set_private, noise_remote_begin_session,
    noise_remote_clear, noise_remote_decrypt, noise_remote_encrypt, noise_remote_expire_current,
    noise_remote_init, noise_remote_keys, noise_remote_precompute, noise_remote_ready,
    noise_remote_set_psk,
};
use crate::assert::{kassert, kpanic};
use crate::base::prf::Str;
use crate::base::task::{
    SharedTaskFn, TASKQ_MPSAFE, Task, TaskqRef, task_add, taskq_barrier, taskq_create,
    taskq_del_barrier, taskq_destroy,
};
use crate::fs::subr::{hashinit, siphash_key};
use crate::netinet::if_ether::InAddrFmt;
use crate::netinet::in_pcb::{InpUpcall, set_nam, sotoinpcb, with_curproc};
use crate::netinet::ip_input::IPV4_INPUT;
use crate::netinet6::ip6_input::IPV6_INPUT;
use crate::netinet6::nd6::In6Ntop;
use crate::proc::{ProcGlue, suser};
use crate::time::ratecheck;
use crate::time::tc::{getmicrouptime, getnanotime, getnanouptime};
use crate::time::timeout::{KCLOCK_NONE, SharedFn, Timeout};

/// `DEFAULT_MTU`.
const DEFAULT_MTU: u32 = 1420;

/// `MAX_STAGED_PKT`: the packets of a peer that wait for a session.
const MAX_STAGED_PKT: u32 = 128;
/// `MAX_QUEUED_PKT`: the packets of a peer accepted and not delivered, and those of an
/// interface that wait for `wg_crypt`, in each direction.
const MAX_QUEUED_PKT: u32 = 1024;
/// `MAX_QUEUED_HANDSHAKES`.
const MAX_QUEUED_HANDSHAKES: u32 = 4096;
/// The packets a peer's crypt task handles before it gives its thread to another task (the
/// module's redesign).
const WG_CRYPT_BATCH: u32 = 64;

/// `HASHTABLE_PEER_SIZE`.
const HASHTABLE_PEER_SIZE: i32 = 1 << 11;
/// `HASHTABLE_INDEX_SIZE`.
const HASHTABLE_INDEX_SIZE: i32 = 1 << 13;
/// `MAX_PEERS_PER_IFACE`.
const MAX_PEERS_PER_IFACE: usize = 1 << 20;

/// `REKEY_TIMEOUT` (seconds).
const REKEY_TIMEOUT: i64 = 5;
/// `REKEY_TIMEOUT_JITTER`: 1/3 second, rounded for `arc4random_uniform` (milliseconds).
const REKEY_TIMEOUT_JITTER: u32 = 334;
/// `KEEPALIVE_TIMEOUT` (seconds).
const KEEPALIVE_TIMEOUT: i32 = 10;
/// `MAX_TIMER_HANDSHAKES`.
const MAX_TIMER_HANDSHAKES: i32 = (90 / REKEY_TIMEOUT) as i32;
/// `NEW_HANDSHAKE_TIMEOUT` (seconds).
const NEW_HANDSHAKE_TIMEOUT: i64 = REKEY_TIMEOUT + KEEPALIVE_TIMEOUT as i64;
/// `UNDERLOAD_TIMEOUT` (seconds).
const UNDERLOAD_TIMEOUT: i64 = 1;
/// `underload_interval`.
const UNDERLOAD_INTERVAL: Timeval = Timeval::new(UNDERLOAD_TIMEOUT, 0);
/// `REJECT_AFTER_TIME * 3`: how long a peer's keys live without a new session (seconds).
const ZERO_KEY_TIMEOUT: i32 = (REJECT_AFTER_TIME * 3) as i32;

/// `NSEC_PER_SEC`, signed.
const NSEC: i64 = 1_000_000_000;

/// `WG_PKT_INITIATION`: the first word of a message, little endian on the wire.
const WG_PKT_INITIATION: u32 = 1u32.to_le();
/// `WG_PKT_RESPONSE`.
const WG_PKT_RESPONSE: u32 = 2u32.to_le();
/// `WG_PKT_COOKIE`.
const WG_PKT_COOKIE: u32 = 3u32.to_le();
/// `WG_PKT_DATA`.
const WG_PKT_DATA: u32 = 4u32.to_le();

/// `struct wg_pkt_initiation`.
#[repr(C)]
#[derive(Clone, Copy)]
struct WgPktInitiation {
    /// `t`: `WG_PKT_INITIATION`.
    t: u32,
    /// `s_idx`: the sender's index.
    s_idx: u32,
    /// `ue`: the ephemeral public key.
    ue: [u8; NOISE_PUBLIC_KEY_LEN],
    /// `es`: the static public key, sealed.
    es: [u8; NOISE_PUBLIC_KEY_LEN + NOISE_AUTHTAG_LEN],
    /// `ets`: the timestamp, sealed.
    ets: [u8; NOISE_TIMESTAMP_LEN + NOISE_AUTHTAG_LEN],
    /// `m.mac1`.
    mac1: [u8; 16],
    /// `m.mac2`.
    mac2: [u8; 16],
}

sysdefs::abi_pod!(WgPktInitiation {
    t: u32,
    s_idx: u32,
    ue: [u8; NOISE_PUBLIC_KEY_LEN],
    es: [u8; NOISE_PUBLIC_KEY_LEN + NOISE_AUTHTAG_LEN],
    ets: [u8; NOISE_TIMESTAMP_LEN + NOISE_AUTHTAG_LEN],
    mac1: [u8; 16],
    mac2: [u8; 16],
});

/// `struct wg_pkt_response`.
#[repr(C)]
#[derive(Clone, Copy)]
struct WgPktResponse {
    /// `t`: `WG_PKT_RESPONSE`.
    t: u32,
    /// `s_idx`: the sender's index.
    s_idx: u32,
    /// `r_idx`: the receiver's index.
    r_idx: u32,
    /// `ue`: the ephemeral public key.
    ue: [u8; NOISE_PUBLIC_KEY_LEN],
    /// `en`: nothing, sealed.
    en: [u8; NOISE_AUTHTAG_LEN],
    /// `m.mac1`.
    mac1: [u8; 16],
    /// `m.mac2`.
    mac2: [u8; 16],
}

sysdefs::abi_pod!(WgPktResponse {
    t: u32,
    s_idx: u32,
    r_idx: u32,
    ue: [u8; NOISE_PUBLIC_KEY_LEN],
    en: [u8; NOISE_AUTHTAG_LEN],
    mac1: [u8; 16],
    mac2: [u8; 16],
});

/// `struct wg_pkt_cookie`.
#[repr(C)]
#[derive(Clone, Copy)]
struct WgPktCookie {
    /// `t`: `WG_PKT_COOKIE`.
    t: u32,
    /// `r_idx`: the receiver's index.
    r_idx: u32,
    /// `nonce`.
    nonce: [u8; COOKIE_NONCE_SIZE],
    /// `ec`: the cookie, sealed.
    ec: [u8; COOKIE_ENCRYPTED_SIZE],
}

sysdefs::abi_pod!(WgPktCookie {
    t: u32,
    r_idx: u32,
    nonce: [u8; COOKIE_NONCE_SIZE],
    ec: [u8; COOKIE_ENCRYPTED_SIZE],
});

/// `sizeof(struct wg_pkt_data)`: the type, the receiver's index and the nonce of a data
/// message, before its sealed packet.
const WG_PKT_DATA_LEN: usize = 16;
/// `offsetof(struct wg_pkt_data, r_idx)`.
const WG_PKT_DATA_IDX: usize = 4;
/// `offsetof(struct wg_pkt_data, nonce)`.
const WG_PKT_DATA_NONCE: usize = 8;
/// The length of a data message with nothing in it: a keepalive.
const WG_KEEPALIVE_LEN: usize = WG_PKT_DATA_LEN + NOISE_AUTHTAG_LEN;
/// `sizeof(struct cookie_macs)`: the end of a handshake message, which its MACs leave out.
const WG_MACS_LEN: usize = size_of::<CookieMacs>();

/// `WG_PKT_WITH_PADDING(n)`.
const fn wg_pkt_with_padding(n: usize) -> usize {
    (n + 15) & !15
}

/// `e_local` of a `struct wg_endpoint`: the `in_addr` or the `in6_pktinfo` a peer was last
/// reached from, as the bytes of the longest; all zero for none.
#[repr(C, align(4))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct WgLocal {
    /// The union's bytes.
    l_bytes: [u8; size_of::<In6Pktinfo>()],
}

sysdefs::abi_pod!(WgLocal {
    l_bytes: [u8; size_of::<In6Pktinfo>()]
});

impl WgLocal {
    /// `l_in = a`.
    fn of_in(a: InAddr) -> Self {
        let mut l = Self::default();
        l.l_bytes[..4].copy_from_slice(&a.s_addr.to_ne_bytes());
        l
    }

    /// `l_in6 = a`, no interface.
    fn of_in6(a: &In6Addr) -> Self {
        let mut l = Self::default();
        l.l_bytes[..16].copy_from_slice(&a.s6_addr);
        l
    }

    /// The bytes of `l_in` unless it is `INADDR_ANY`.
    fn l_in(&self) -> Option<&[u8]> {
        let a = &self.l_bytes[..4];
        (a != INADDR_ANY.to_ne_bytes()).then_some(a)
    }

    /// The bytes of `l_pktinfo6` unless `l_in6` is unspecified.
    fn l_pktinfo6(&self) -> Option<&[u8]> {
        (self.l_bytes[..16] != [0; 16]).then_some(&self.l_bytes[..])
    }
}

/// `struct wg_endpoint`: the outer addresses of a peer's packets: its own and, once it was
/// heard, ours. What the packet tag of a received datagram holds.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct WgEndpoint {
    /// `e_remote`.
    e_remote: WgPeerEndpoint,
    /// `e_local`.
    e_local: WgLocal,
}

sysdefs::abi_pod!(WgEndpoint {
    e_remote: WgPeerEndpoint,
    e_local: WgLocal
});

/// `sockaddr_ntop(sa)`: the text of a remote address for the log.
struct SaNtop(WgPeerEndpoint);

impl fmt::Display for SaNtop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let e = &self.0;
        if e.sa_len() < 2 {
            return f.write_str("bad sa");
        }
        match e.sa_family() {
            AF_INET => return InAddrFmt(e.sa_sin().sin_addr).fmt(f),
            AF_INET6 => return In6Ntop(e.sa_sin6().sin6_addr).fmt(f),
            af => write!(f, "{af} ")?,
        }
        let sa = e.sa_sa();
        let n = (usize::from(sa.sa_len) - 2).min(sa.sa_data.len());
        for b in &sa.sa_data[..n] {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// A counted handle to a peer.
type PeerRef = PoolArc<WgPeer>;

/// A task of a peer and what it runs.
type PeerTask = (fn(&WgPeer) -> &Task, SharedTaskFn);

/// A timeout of a peer and what it runs.
type PeerTimeout = (fn(&WgPeer) -> &Timeout, SharedFn);

/// What a [`WgIndex`] in use holds.
struct WgIndexUse {
    /// `i_key`: the index.
    i_key: u32,
    /// `i_value`: the peer; `None` while the node is free.
    i_value: Option<PeerRef>,
}

/// `struct wg_index`: one of a peer's session indexes.
struct WgIndex {
    /// `i_entry`: the bucket of `sc_index` (its mutex), while in use.
    i_entry: PinEntry<WgIndex>,
    /// The index and its peer (`sc_index`'s mutex).
    i_use: Guarded<WgIndexUse>,
}

hal::pin_adapter!(
    /// A bucket of `sc_index`, through `i_entry`.
    IndexChain: WgIndex, i_entry
);

impl WgIndex {
    /// A free node of an index of `sc`.
    fn new(sc: &WgSoftc) -> Self {
        Self {
            i_entry: PinEntry::new(),
            i_use: Guarded::new_mutexed(
                &sc.sc_index,
                WgIndexUse {
                    i_key: 0,
                    i_value: None,
                },
            ),
        }
    }
}

/// `sc_index`, `sc_index_mask`: what `sc_index_mtx` guards.
struct WgIndexTable {
    /// The buckets, a power of two of them; none once the interface is destroyed (and while a
    /// change that needs the mutex's guard as the lists' witness has them out).
    buckets: Option<MArray<PinList<IndexChain>>>,
}

impl WgIndexTable {
    /// The buckets, for a change; put back after it. `panic(9)` without them.
    fn take(&mut self) -> MArray<PinList<IndexChain>> {
        match self.buckets.take() {
            Some(b) => b,
            None => kpanic(format_args!("wg: a session index of a destroyed interface")),
        }
    }
}

/// `struct wg_timers`.
#[allow(
    clippy::struct_field_names,
    reason = "the C's member names, their t_ prefix included (rust-kernel.md)"
)]
struct WgTimers {
    /// `t_mtx` and `t_disabled`: blocks the `wg_timers_event_*` when a peer goes.
    t_mtx: Mutexed<bool>,
    /// `t_need_another_keepalive`: written under `t_mtx`, or by the keepalive's own timeout.
    t_need_another_keepalive: AtomicBool,
    /// `t_persistent_keepalive_interval`: written under `t_mtx`.
    t_persistent_keepalive_interval: AtomicU16,
    /// `t_new_handshake`.
    t_new_handshake: Timeout,
    /// `t_send_keepalive`.
    t_send_keepalive: Timeout,
    /// `t_retry_handshake`.
    t_retry_handshake: Timeout,
    /// `t_zero_key_material`.
    t_zero_key_material: Timeout,
    /// `t_persistent_keepalive`.
    t_persistent_keepalive: Timeout,
    /// `t_handshake_mtx` and `t_handshake_complete` (nanotime).
    t_handshake_mtx: Mutexed<Timespec>,
    /// `t_handshake_last_sent`: nanouptime in nanoseconds, less than 0 when a new handshake is
    /// wanted at once; written under `t_handshake_mtx`.
    t_handshake_last_sent: AtomicI64,
    /// `t_handshake_retries`.
    t_handshake_retries: AtomicI32,
}

impl WgTimers {
    /// `wg_timers_init`: enabled, nothing pending.
    const fn new() -> Self {
        Self {
            t_mtx: Mutexed::new(IPL_NET, false),
            t_need_another_keepalive: AtomicBool::new(false),
            t_persistent_keepalive_interval: AtomicU16::new(0),
            t_new_handshake: Timeout::unset(),
            t_send_keepalive: Timeout::unset(),
            t_retry_handshake: Timeout::unset(),
            t_zero_key_material: Timeout::unset(),
            t_persistent_keepalive: Timeout::unset(),
            t_handshake_mtx: Mutexed::new(IPL_NET, Timespec::ZERO),
            t_handshake_last_sent: AtomicI64::new(0),
            t_handshake_retries: AtomicI32::new(0),
        }
    }

    /// The five timeouts.
    fn all(&self) -> [&Timeout; 5] {
        [
            &self.t_new_handshake,
            &self.t_send_keepalive,
            &self.t_retry_handshake,
            &self.t_persistent_keepalive,
            &self.t_zero_key_material,
        ]
    }
}

/// What a [`CryptQueue`]'s mutex guards.
struct CryptIn {
    /// The packets that wait for `wg_crypt`, in order.
    ml: MbufList,
    /// A task is taking them.
    draining: bool,
    /// The peer is gone: no packet is accepted, no task added.
    closed: bool,
}

/// Why [`CryptQueue::push`] refused a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refused {
    /// The peer is gone.
    Closed,
    /// The C's serial queue full: `MAX_QUEUED_PKT` packets of the peer not delivered yet.
    Serial,
    /// The C's parallel queue full: as many of the interface waiting for `wg_crypt`.
    Parallel,
}

/// The packets of one peer in one direction between their arrival and their delivery: the C's
/// serial and parallel queues (`struct wg_queue`, `struct wg_ring`) as two lists, waiting and
/// done, with one drainer.
///
/// Invariants: `inflight` counts the packets accepted and not yet taken for delivery, wherever
/// they are; the interface's count of the direction (`waiting`, in the calls) those on `ml`,
/// over all its peers. While `draining` is unset and `closed` too, a non-empty `ml` has the
/// drainer's task pending (but for what `wg_up` left without a session, which waits for the
/// peer's next start: the end of its handshake, at the latest its next packet after that).
struct CryptQueue {
    /// The packets that wait and the drainer's state.
    inq: Mutexed<CryptIn>,
    /// The packets done, in order, for the softnet's task.
    outq: MbufQueue,
    /// The length of the C's serial queue.
    inflight: AtomicU32,
}

impl CryptQueue {
    /// An empty queue.
    const fn new() -> Self {
        Self {
            inq: Mutexed::new(
                IPL_NET,
                CryptIn {
                    ml: MbufList::new(),
                    draining: false,
                    closed: false,
                },
            ),
            outq: MbufQueue::new(MAX_QUEUED_PKT, IPL_NET),
            inflight: AtomicU32::new(0),
        }
    }

    /// Accepts `m` under the hold `g`, or gives it back with the reason.
    fn push(
        &self,
        g: &mut MutexedGuard<'_, CryptIn>,
        waiting: &AtomicU32,
        m: MbufBox,
    ) -> Result<(), (Refused, MbufBox)> {
        if g.closed {
            return Err((Refused::Closed, m));
        }
        // Raised under the mutex only, so it never passes the limit.
        if self.inflight.load(Ordering::Relaxed) >= MAX_QUEUED_PKT {
            return Err((Refused::Serial, m));
        }
        if waiting
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < MAX_QUEUED_PKT).then_some(n + 1)
            })
            .is_err()
        {
            return Err((Refused::Parallel, m));
        }
        self.inflight.fetch_add(1, Ordering::Relaxed);
        ml_enqueue(&mut g.ml, m);
        Ok(())
    }

    /// The next packet for the drainer, which `first` makes of the caller: `None` when another
    /// one drains, or when the queue is empty or closed, and then the caller is the drainer no
    /// more, in the same hold.
    fn take(&self, first: bool, waiting: &AtomicU32) -> Option<MbufBox> {
        let mut g = self.inq.lock();
        if first {
            if g.draining {
                return None;
            }
            g.draining = true;
        }
        let m = if g.closed {
            None
        } else {
            ml_dequeue(&mut g.ml)
        };
        if m.is_some() {
            waiting.fetch_sub(1, Ordering::Relaxed);
        } else {
            g.draining = false;
        }
        m
    }

    /// The drainer stops with packets perhaps left: `again` adds its task under the same hold.
    fn pause(&self, again: impl FnOnce()) {
        let mut g = self.inq.lock();
        g.draining = false;
        if !g.closed && !ml_empty(&g.ml) {
            again();
        }
    }

    /// One packet accepted is not in the queue any more.
    fn done(&self) {
        self.inflight.fetch_sub(1, Ordering::Relaxed);
    }

    /// No packet is accepted and no task added from now on.
    fn close(&self) {
        self.inq.lock().closed = true;
    }

    /// Frees what a closed queue still holds, once nobody drains or delivers it, and gives its
    /// packets back to both counts.
    fn purge(&self, waiting: &AtomicU32) {
        let mut ml = {
            let mut g = self.inq.lock();
            kassert!(g.closed && !g.draining);
            core::mem::take(&mut g.ml)
        };
        let left = ml_purge(&mut ml);
        waiting.fetch_sub(left, Ordering::Relaxed);
        let done = mq_purge(&self.outq);
        self.inflight.fetch_sub(left + done, Ordering::Relaxed);
    }
}

/// `struct wg_aip`: an allowed IP of a peer, a node of `sc_aip4` or `sc_aip6`, whose words
/// count it.
pub(crate) struct WgAip {
    /// `a_entry`: its peer's `p_aips` (`sc_lock`).
    a_entry: PinEntry<WgAip>,
    /// `a_peer`: changed under `sc_aip_lock`, read in SMR sections.
    a_peer: SmrArcWord<WgPeer>,
    /// `a_data`, whose address and length are also `a_node`'s.
    a_data: WgAipIo,
    /// The item's retirement link.
    smr: SmrArcLink,
    home: PoolHome<WgAip>,
}

hal::pool_home!(WgAip, home);

hal::pin_adapter!(
    /// `p_aip`, through `a_entry`.
    PeerAips: WgAip, a_entry
);

impl SmrCounted for WgAip {
    fn smr_link(&self) -> &SmrArcLink {
        &self.smr
    }
}

impl ArtItem for WgAip {
    fn addr(&self) -> &[u8; 16] {
        &self.a_data.a_addr.addr_bytes
    }

    fn plen(&self) -> u32 {
        // Checked by `wg_aip_add` before the item was made.
        self.a_data.a_cidr.unsigned_abs()
    }

    fn pools() -> &'static ArtPools<Self> {
        &WG_ART_POOLS
    }
}

/// `struct wg_peer`: a peer, a counted item of `"wgpeer"`.
#[allow(
    clippy::struct_field_names,
    reason = "the fields keep the C struct wg_peer's p_* names so the C can be grepped"
)]
pub(crate) struct WgPeer {
    /// `p_pubkey_entry`: its bucket of `sc_peer` (`sc_peer_lock`).
    p_pubkey_entry: PinEntry<WgPeer>,
    /// `p_seq_entry`: `sc_peer_seq` (`sc_lock`).
    p_seq_entry: PinEntry<WgPeer>,
    /// `p_id`.
    p_id: u64,
    /// `p_sc`.
    p_sc: &'static WgSoftc,
    /// `wg_handshake_taskq` and `wg_crypt_taskq`, which live while the peer does.
    p_tqs: WgTaskqs,

    /// `p_remote`.
    p_remote: NoiseRemote,
    /// `p_cookie`.
    p_cookie: CookieMaker,
    /// `p_timers`.
    p_timers: WgTimers,

    /// `p_counters_tx`.
    p_counters_tx: AtomicU64,
    /// `p_counters_rx`.
    p_counters_rx: AtomicU64,

    /// `p_endpoint_mtx` and `p_endpoint`.
    p_endpoint: Mutexed<WgEndpoint>,
    /// `p_endpoint.e_remote.r_sa.sa_family`, written under `p_endpoint`'s mutex.
    p_endpoint_af: AtomicU8,

    /// `p_send_initiation`.
    p_send_initiation: Task,
    /// `p_send_keepalive`.
    p_send_keepalive: Task,
    /// `p_clear_secrets`.
    p_clear_secrets: Task,
    /// `p_deliver_out`.
    p_deliver_out: Task,
    /// `p_deliver_in`.
    p_deliver_in: Task,
    /// The C's `sc_encap`, of this peer.
    p_encap: Task,
    /// The C's `sc_decap`, of this peer.
    p_decap: Task,

    /// `p_stage_queue`.
    p_stage_queue: MbufQueue,
    /// `p_encap_queue`.
    p_encap_queue: CryptQueue,
    /// `p_decap_queue`.
    p_decap_queue: CryptQueue,

    /// `p_index`, whose free ones are the C's `p_unused_index`.
    p_index: [WgIndex; 3],

    /// `p_aip` (`sc_lock`).
    p_aips: PinList<PeerAips>,

    /// `p_start_list`: the next peer of a `wg_qstart` pass.
    p_start_next: Mutexed<Option<PeerRef>>,
    /// `p_start_onlist`: the running `wg_qstart` pass has the peer (one pass at a time runs).
    p_start_onlist: AtomicBool,

    /// `p_description` (`sc_lock`).
    p_description: Guarded<[u8; IFDESCRSIZE]>,

    /// The item's retirement link.
    smr: SmrArcLink,
    home: PoolHome<WgPeer>,
}

hal::pool_home!(WgPeer, home);

hal::pin_adapter!(
    /// A bucket of `sc_peer`, through `p_pubkey_entry`.
    PeerHash: WgPeer, p_pubkey_entry
);

hal::pin_adapter!(
    /// `sc_peer_seq`, through `p_seq_entry`.
    PeerSeq: WgPeer, p_seq_entry
);

impl SmrCounted for WgPeer {
    fn smr_link(&self) -> &SmrArcLink {
        &self.smr
    }
}

impl WgPeer {
    /// A peer of `sc` whose public key is `public`, on no list, its tasks and timeouts not set.
    ///
    /// Inlined in the pool's initialisation: a peer is 6 KB, and its frame there is the one copy
    /// on the stack.
    #[inline(always)]
    fn new(sc: &'static WgSoftc, tqs: WgTaskqs, public: &[u8; WG_KEY_LEN], id: u64) -> Self {
        Self {
            p_pubkey_entry: PinEntry::new(),
            p_seq_entry: PinEntry::new(),
            p_id: id,
            p_sc: sc,
            p_tqs: tqs,
            p_remote: NoiseRemote::new(public),
            p_cookie: CookieMaker::new(public),
            p_timers: WgTimers::new(),
            p_counters_tx: AtomicU64::new(0),
            p_counters_rx: AtomicU64::new(0),
            p_endpoint: Mutexed::new(IPL_NET, WgEndpoint::default()),
            p_endpoint_af: AtomicU8::new(AF_UNSPEC),
            p_send_initiation: Task::unset(),
            p_send_keepalive: Task::unset(),
            p_clear_secrets: Task::unset(),
            p_deliver_out: Task::unset(),
            p_deliver_in: Task::unset(),
            p_encap: Task::unset(),
            p_decap: Task::unset(),
            p_stage_queue: MbufQueue::new(MAX_STAGED_PKT, IPL_NET),
            p_encap_queue: CryptQueue::new(),
            p_decap_queue: CryptQueue::new(),
            p_index: [WgIndex::new(sc), WgIndex::new(sc), WgIndex::new(sc)],
            p_aips: PinList::new(),
            p_start_next: Mutexed::new(IPL_NET, None),
            p_start_onlist: AtomicBool::new(false),
            p_description: Guarded::new(&sc.sc_lock, [0; IFDESCRSIZE]),
            smr: SmrArcLink::new(),
            home: PoolHome::new(),
        }
    }

    /// Whether the peer has an address to send to: one of a family there is a socket of.
    fn has_endpoint(&self) -> bool {
        let af = self.p_endpoint_af.load(Ordering::Relaxed);
        af == AF_INET || af == AF_INET6
    }

    /// The text of the peer's address, for the log.
    fn ntop(&self) -> SaNtop {
        SaNtop(self.p_endpoint.lock().e_remote)
    }

    /// The peer's tasks and what each runs.
    const TASKS: [PeerTask; 7] = [
        (
            |p| &p.p_send_initiation,
            |a| {
                wg_send_initiation(&peer_of(a));
            },
        ),
        (|p| &p.p_send_keepalive, |a| wg_send_keepalive(&peer_of(a))),
        (
            |p| &p.p_clear_secrets,
            |a| {
                wg_peer_clear_secrets(&peer_of(a));
            },
        ),
        (|p| &p.p_deliver_out, |a| wg_deliver_out(&peer_of(a))),
        (|p| &p.p_deliver_in, |a| wg_deliver_in(&peer_of(a))),
        (|p| &p.p_encap, |a| wg_encap_worker(&peer_of(a))),
        (|p| &p.p_decap, |a| wg_decap_worker(&peer_of(a))),
    ];

    /// The peer's timeouts and what each runs (`wg_timers_init`).
    const TIMEOUTS: [PeerTimeout; 5] = [
        (
            |p| &p.p_timers.t_new_handshake,
            |a| {
                wg_timers_run_new_handshake(&peer_of(a));
            },
        ),
        (
            |p| &p.p_timers.t_send_keepalive,
            |a| {
                wg_timers_run_send_keepalive(&peer_of(a));
            },
        ),
        (
            |p| &p.p_timers.t_retry_handshake,
            |a| {
                wg_timers_run_retry_handshake(&peer_of(a));
            },
        ),
        (
            |p| &p.p_timers.t_persistent_keepalive,
            |a| {
                wg_timers_run_persistent_keepalive(&peer_of(a));
            },
        ),
        (
            |p| &p.p_timers.t_zero_key_material,
            |a| {
                wg_timers_run_zero_key_material(&peer_of(a));
            },
        ),
    ];
}

/// The peer a task or a timeout was set for, counted for its run (a `task_add` or a
/// `timeout_add` takes the member pinned in its item).
fn peer_of(arg: &AnyArc) -> PeerRef {
    match arg.downcast_ref::<WgPeer>().and_then(PoolArc::from_ref) {
        Some(p) => p,
        None => kpanic(format_args!("wg: a task of no peer")),
    }
}

/// `wg_handshake_taskq` and `wg_crypt_taskq`.
#[derive(Clone)]
struct WgTaskqs {
    /// `wg_handshake_taskq`.
    handshake: TaskqRef,
    /// `wg_crypt_taskq`.
    crypt: TaskqRef,
}

/// `wg_counter` and the two task queues it counts for.
struct WgShared {
    /// `wg_counter`: the interfaces that exist.
    counter: usize,
    /// The task queues, while there is one.
    tqs: Option<WgTaskqs>,
}

/// `sc_handshake_queue`, and the queues the interface's tasks go to.
struct WgHandshakes {
    /// The messages.
    ml: MbufList,
    /// The task queues; `None` once [`wg_close`] has run: nothing is queued then.
    tqs: Option<WgTaskqs>,
}

/// What `sc_lock` guards beside the peers.
struct WgConf {
    /// The interface is being destroyed ([`wg_close`]): no peer is made and no socket bound any
    /// more.
    dead: bool,
    /// `sc_udp_port`: network order.
    port: u16,
    /// `sc_udp_rtable`.
    rtable: i32,
}

impl WgConf {
    /// The port and the routing table the sockets have, or are to have.
    fn bound(&mut self, port: u16, rtable: i32) {
        self.port = port;
        self.rtable = rtable;
    }
}

/// The interface's sockets, their type erased.
struct WgSockets {
    /// `sc_so4`.
    so4: Option<AnyArc>,
    /// `sc_so6`.
    so6: Option<AnyArc>,
}

/// `struct wg_softc`: a `wg` interface, its own driver.
#[allow(
    clippy::struct_field_names,
    reason = "the fields keep the C struct wg_softc's sc_* names so the C can be grepped"
)]
pub(crate) struct WgSoftc {
    /// `sc_if`.
    sc_if: Ifnet,
    /// `sc_secret`: the key of the peers' hash, made and wiped where it is.
    sc_secret: AtomicSiphashKey,

    /// `sc_lock`: the configuration.
    sc_lock: SharedRwlock,
    /// `sc_udp_port`, `sc_udp_rtable` (`sc_lock`).
    sc_conf: Guarded<WgConf>,
    /// `sc_local`.
    sc_local: NoiseLocal,
    /// `sc_cookie`.
    sc_cookie: CookieChecker,

    /// `sc_so_lock`, `sc_so4`, `sc_so6`.
    sc_so: Rwlocked<WgSockets>,

    /// `sc_aip_lock`: the writers of the two trees.
    sc_aip_lock: RawRwlock,
    /// `sc_aip_num`: written under `sc_aip_lock`.
    sc_aip_num: AtomicUsize,
    /// `sc_aip4`.
    sc_aip4: Art<WgAip>,
    /// `sc_aip6`.
    sc_aip6: Art<WgAip>,

    /// `sc_peer_lock`.
    sc_peer_lock: SharedRwlock,
    /// `sc_peer` (`sc_peer_lock`): the peers by public key, a power of two of buckets; none once
    /// the interface is destroyed (and while a change has them out).
    sc_peer: Guarded<Option<MArray<PinList<PeerHash>>>>,
    /// `sc_peer_seq` (`sc_lock`): the peers, oldest first.
    sc_peer_seq: PinList<PeerSeq>,
    /// `sc_peer_num`: written under `sc_lock`.
    sc_peer_num: AtomicUsize,

    /// `sc_index_mtx`, `sc_index`.
    sc_index: Mutexed<WgIndexTable>,

    /// `sc_handshake`.
    sc_handshake: Task,
    /// `sc_handshake_queue`.
    sc_handshake_queue: Mutexed<WgHandshakes>,
    /// The queue's length, written under its mutex.
    sc_handshake_len: AtomicU32,

    /// The packets that wait for `wg_crypt` to encrypt them: the length of `sc_encap_ring`.
    sc_encap_waiting: AtomicU32,
    /// The packets that wait for `wg_crypt` to decrypt them: the length of `sc_decap_ring`.
    sc_decap_waiting: AtomicU32,
}

/// `peer_counter`.
static PEER_COUNTER: AtomicU64 = AtomicU64::new(0);
/// `wg_aip_pool`.
static WG_AIP_POOL: TypedPool<WgAip> = TypedPool::new();
/// `wg_peer_pool`.
static WG_PEER_POOL: TypedPool<WgPeer> = TypedPool::new();
/// The tables and heaps of the trees of allowed IPs.
static WG_ART_POOLS: ArtPools<WgAip> = ArtPools::new();
/// `wg_counter`, `wg_handshake_taskq`, `wg_crypt_taskq`.
static WG_SHARED: Rwlocked<WgShared> = Rwlocked::new(
    "wg_counter",
    WgShared {
        counter: 0,
        tqs: None,
    },
);
/// `wg_last_underload`: microuptime (row 676: both threads of `wg_handshake` read and write it).
static WG_LAST_UNDERLOAD: Mutexed<Timeval> = Mutexed::new(IPL_NET, Timeval::new(0, 0));

/// `wg_cloner`.
static WG_CLONER: WgCloner = WgCloner;

/// `wg_cloner`'s type.
struct WgCloner;

/// `wg_socket_open(af, port, rtable, upcall)`.
type WgSocketOpen = fn(u8, u16, i32, &'static dyn InpUpcall) -> Result<(AnyArc, u16, i32), Errno>;

/// What the interface needs of the process glue: published by [`wgattach`]
/// (`docs/SCAFFOLDING.md`).
struct WgGlue {
    /// `suser(curproc)`.
    suser: fn() -> Result<(), Errno>,
    /// `wg_socket_open`: the socket, its port and its routing table.
    socket_open: WgSocketOpen,
    /// `sosend(so, nam, NULL, m, control, 0)`.
    sosend: fn(&AnyArc, &Mbuf, MbufBox, Option<MbufBox>) -> Result<(), Errno>,
    /// `wg_socket_close`.
    socket_close: fn(&AnyArc),
}

/// The glue.
static WG_GLUE: OnceStatic<WgGlue> = OnceStatic::new();

impl WgGlue {
    /// The functions of `G`.
    const fn of<G: ProcGlue>() -> Self {
        Self {
            suser: curproc_suser::<G>,
            socket_open: wg_socket_open::<G>,
            sosend: wg_sosend::<G>,
            socket_close: wg_socket_close::<G>,
        }
    }

    /// The functions published. An interface exists only after `wgattach`.
    fn get() -> &'static Self {
        match WG_GLUE.get() {
            Some(g) => g,
            None => kpanic(format_args!("wg: not attached")),
        }
    }
}

/// `WGPRINTF(level, sc, mtx, fmt, ...)`: a line of the interface's log, with `IFF_DEBUG` only;
/// the arguments are evaluated only then. An address is copied under its mutex, not printed
/// under it.
macro_rules! wgprintf {
    ($level:expr, $sc:expr, $($arg:tt)+) => {{
        let sc: &WgSoftc = $sc;
        if sc.sc_if.if_flags.get() & IFF_DEBUG != 0 {
            wg_log(sc, $level, format_args!($($arg)+));
        }
    }};
}

impl NoiseUpcall for WgSoftc {
    type Peer = PeerRef;

    fn remote(peer: &PeerRef) -> &NoiseRemote {
        &peer.p_remote
    }

    fn local(peer: &PeerRef) -> &NoiseLocal {
        &peer.p_sc.sc_local
    }

    fn identity(&self) -> &NoiseLocal {
        &self.sc_local
    }

    fn remote_get(&self, public: &[u8; NOISE_PUBLIC_KEY_LEN]) -> Option<PeerRef> {
        wg_peer_lookup(self, public)
    }

    fn index_set(&self, peer: &PeerRef) -> u32 {
        wg_index_set(self, peer)
    }

    fn index_drop(&self, index: u32) {
        wg_index_drop(self, index);
    }
}

impl InpUpcall for WgSoftc {
    fn upcall(
        &'static self,
        m: MbufBox,
        ip: Option<&Ip>,
        ip6: Option<&Ip6Hdr>,
        uh: &Udphdr,
        hlen: i32,
        _ns: Option<&mut Netstack>,
    ) -> Option<MbufBox> {
        wg_input(self, m, ip, ip6, uh.uh_sport, hlen);
        None
    }
}

impl NetDriver for WgSoftc {
    fn ioctl(&self, ifp: &'static Ifnet, cmd: u64, data: &mut [u8]) -> Result<(), Errno> {
        wg_ioctl(wg_of(ifp), cmd, data)
    }

    fn qstart(&self, ifq: &'static Ifqueue) {
        wg_qstart(self, ifq);
    }

    fn output(
        &self,
        ifp: &'static Ifnet,
        m: MbufBox,
        dst: SockaddrView<'_>,
        _rt: Option<&Rtentry>,
        _net: &NetHeld<'_>,
    ) -> Result<(), Errno> {
        wg_output(self, ifp, m, dst.family())
    }

    fn rtrequest(&self, ifp: &'static Ifnet, req: u8, rt: Option<&Rtentry>, net: &NetHeld<'_>) {
        if let Some(rt) = rt {
            p2p_rtrequest(ifp, req, rt, net);
        }
    }

    fn as_any(&self) -> Option<&(dyn Any + Send + Sync)> {
        Some(self)
    }
}

impl Cloner for WgCloner {
    fn name(&self) -> &'static [u8] {
        b"wg"
    }

    fn create(&'static self, unit: i32) -> Result<(), Errno> {
        wg_clone_create(unit)
    }

    fn has_destroy(&self) -> bool {
        true
    }

    fn destroy(&self, ifp: &'static Ifnet) -> Result<(), Errno> {
        wg_clone_destroy(ifp);
        Ok(())
    }
}

/// `ifp->if_softc` of a wg interface. `panic(9)` for an interface of another driver (the C's
/// cast would read another softc).
fn wg_of(ifp: &Ifnet) -> &'static WgSoftc {
    let sc = ifp
        .if_driver
        .get()
        .and_then(|d| (**d).as_any())
        .and_then(|a| a.downcast_ref::<WgSoftc>());
    match sc {
        Some(sc) => sc,
        None => ifp
            .if_xname
            .with_str(|n| kpanic(format_args!("{}: not a wg", Str(n)))),
    }
}

/// `WGPRINTF`'s line: `log(level, "%s: " fmt, sc->sc_if.if_xname, ...)`.
fn wg_log(sc: &WgSoftc, level: i32, args: fmt::Arguments<'_>) {
    sc.sc_if
        .if_xname
        .with_str(|n| hal::prf::log(level, format_args!("{}: {args}", Str(n))));
}

/// `counters_inc(sc->sc_if.if_counters, c)`.
fn wg_count(sc: &WgSoftc, c: IfCounters) {
    if let Some(cs) = sc.sc_if.if_counters.get() {
        counters_inc(cs, c);
    }
}

/// A handle to a peer read from one of its interface's lists, under the list's lock.
fn peer_ref(p: &WgPeer) -> PeerRef {
    match PoolArc::from_ref(p) {
        Some(p) => p,
        None => kpanic(format_args!("wg: a peer of no pool")),
    }
}

/// The bucket of `public` in the peers' table, which has `n` of them, a power of two.
fn wg_peer_bucket(sc: &WgSoftc, public: &[u8; WG_KEY_LEN], n: usize) -> usize {
    sc.sc_secret.hash24(public) as usize & (n - 1)
}

/// `ENXIO`, the answer for an interface that does not exist, once [`wg_close`] has begun its
/// destruction (row 772). `w`: `sc_lock` for writing, so the answer holds while it does.
fn wg_alive(sc: &WgSoftc, w: &WriteWitness<'_>) -> Result<(), Errno> {
    if sc.sc_conf.get(w).dead {
        return Err(Errno::ENXIO);
    }
    Ok(())
}

/// `wg_peer_create(sc, public)`: a peer of `sc`, on its tables, its timers enabled. `None` past
/// `MAX_PEERS_PER_IFACE`, without memory and on an interface that is being destroyed. `w`:
/// `sc_lock` for writing.
fn wg_peer_create(
    sc: &'static WgSoftc,
    w: &mut WriteWitness<'_>,
    public: &[u8; WG_KEY_LEN],
) -> Option<PeerRef> {
    if sc.sc_peer_num.load(Ordering::Relaxed) >= MAX_PEERS_PER_IFACE {
        return None;
    }
    // An interface that is being destroyed has no task queues: `wg_close` took them in the hold
    // of `sc_lock` that destroyed its peers (row 772).
    let tqs = sc.sc_handshake_queue.lock().tqs.clone()?;

    let peer = WG_PEER_POOL.get_homed(PR_NOWAIT, move || {
        WgPeer::new(
            sc,
            tqs,
            public,
            PEER_COUNTER.fetch_add(1, Ordering::Relaxed),
        )
    })?;

    noise_remote_init(sc, &peer);
    for (timeout, func) in WgPeer::TIMEOUTS {
        timeout(&peer).set_shared(func, PoolArc::erase(peer.clone()), KCLOCK_NONE, 0);
    }
    for (task, func) in WgPeer::TASKS {
        task(&peer).set_shared(func, PoolArc::erase(peer.clone()));
    }

    // The tables' reference, given back by wg_peer_destroy.
    PoolArc::park(&peer);
    {
        let mut pw = sc.sc_peer_lock.write();
        let hash = sc.sc_peer.get_mut(&mut pw).take();
        if let Some(t) = &hash {
            t[wg_peer_bucket(sc, public, t.len())].insert_head(&mut pw, peer.as_pin());
        }
        *sc.sc_peer.get_mut(&mut pw) = hash;
        sc.sc_peer_seq.insert_tail(w, peer.as_pin());
        sc.sc_peer_num.fetch_add(1, Ordering::Relaxed);
    }

    wgprintf!(LOG_INFO, sc, "Peer {} created\n", peer.p_id);
    Some(peer)
}

/// `wg_peer_lookup(sc, public)`: the peer whose public key is `public`.
fn wg_peer_lookup(sc: &WgSoftc, public: &[u8; WG_KEY_LEN]) -> Option<PeerRef> {
    let r = sc.sc_peer_lock.read();
    let t = sc.sc_peer.get(&r).as_ref()?;
    let mut peer_key = [0u8; WG_KEY_LEN];
    t[wg_peer_bucket(sc, public, t.len())]
        .iter(&r)
        .find(|p| {
            let _ = noise_remote_keys(&p.p_remote, Some(&mut peer_key), None);
            !timingsafe_bcmp(&peer_key, public)
        })
        .map(peer_ref)
}

/// `wg_peer_destroy(peer)`: the peer off its interface, nothing of it queued, pending or
/// running, its own references to itself given up: the caller's handle, or that of a packet's
/// input that found it just before, is the last. `w`: `sc_lock` for writing.
fn wg_peer_destroy(sc: &'static WgSoftc, w: &mut WriteWitness<'_>, peer: &PeerRef) {
    // Remove peer from the pubkey hashtable and disable all timeouts. After this, and flushing
    // the handshake queue, no more handshakes can be started.
    {
        let mut pw = sc.sc_peer_lock.write();
        let hash = sc.sc_peer.get_mut(&mut pw).take();
        if let Some(t) = &hash {
            let mut public = [0u8; WG_KEY_LEN];
            let _ = noise_remote_keys(&peer.p_remote, Some(&mut public), None);
            t[wg_peer_bucket(sc, &public, t.len())].remove(&mut pw, peer);
        }
        *sc.sc_peer.get_mut(&mut pw) = hash;
        sc.sc_peer_seq.remove(w, peer);
        sc.sc_peer_num.fetch_sub(1, Ordering::Relaxed);
    }

    wg_timers_disable(&peer.p_timers);

    taskq_barrier(&peer.p_tqs.handshake);

    // Now we drop all allowed ips, to drop all outgoing packets to the peer. Then drop all the
    // indexes to drop all incoming packets to the peer. Then no packet is queued on it any
    // more, and we can flush wg_crypt and then nettq to ensure nothing works on it.
    wg_aip_remove_all(sc, w, peer);

    noise_remote_clear(sc, &peer.p_remote);

    peer.p_encap_queue.close();
    peer.p_decap_queue.close();
    taskq_barrier(&peer.p_tqs.crypt);
    if let Some(tq) = net_tq(sc.sc_if.if_index.get()) {
        taskq_barrier(tq);
    }

    let _ = mq_purge(&peer.p_stage_queue);
    peer.p_encap_queue.purge(&sc.sc_encap_waiting);
    peer.p_decap_queue.purge(&sc.sc_decap_waiting);

    // The peer's references to itself.
    for t in peer.p_timers.all() {
        t.clear();
    }
    for (task, _) in WgPeer::TASKS {
        task(peer).clear();
    }

    wgprintf!(LOG_INFO, sc, "Peer {} destroyed\n", peer.p_id);
    // The tables' reference. The caller's is another: this is never the last. The peer's
    // secrets are wiped where they are when the last one drops it (`Secret`'s drop).
    drop(PoolArc::drop_parked(&**peer));
}

/// Every peer of `sc` destroyed, the oldest first.
fn wg_peer_destroy_all(sc: &'static WgSoftc, w: &mut WriteWitness<'_>) {
    while let Some(peer) = sc.sc_peer_seq.first(&*w).map(peer_ref) {
        wg_peer_destroy(sc, w, &peer);
    }
}

/// `wg_peer_set_endpoint_from_tag(peer, t)`: the peer roams to where a packet it authenticated
/// came from.
fn wg_peer_set_endpoint_from_tag(peer: &WgPeer, e: &WgEndpoint) {
    let mut g = peer.p_endpoint.lock();
    if *g != *e {
        *g = *e;
        peer.p_endpoint_af
            .store(e.e_remote.sa_family(), Ordering::Relaxed);
    }
}

/// `wg_peer_set_sockaddr(peer, remote)`.
fn wg_peer_set_sockaddr(peer: &WgPeer, remote: &WgPeerEndpoint) {
    let mut g = peer.p_endpoint.lock();
    g.e_remote = *remote;
    g.e_local = WgLocal::default();
    peer.p_endpoint_af
        .store(remote.sa_family(), Ordering::Relaxed);
}

/// `wg_peer_get_sockaddr(peer, remote)`: the peer's address, if it has one.
fn wg_peer_get_sockaddr(peer: &WgPeer) -> Option<WgPeerEndpoint> {
    let e = peer.p_endpoint.lock().e_remote;
    (e.sa_family() != AF_UNSPEC).then_some(e)
}

/// `wg_peer_clear_src(peer)`: the source address is chosen again.
fn wg_peer_clear_src(peer: &WgPeer) {
    peer.p_endpoint.lock().e_local = WgLocal::default();
}

/// `wg_peer_get_endpoint(peer, endpoint)`.
fn wg_peer_get_endpoint(peer: &WgPeer) -> WgEndpoint {
    *peer.p_endpoint.lock()
}

/// `wg_peer_counters_add(peer, tx, rx)`.
fn wg_peer_counters_add(peer: &WgPeer, tx: u64, rx: u64) {
    if tx != 0 {
        peer.p_counters_tx.fetch_add(tx, Ordering::Relaxed);
    }
    if rx != 0 {
        peer.p_counters_rx.fetch_add(rx, Ordering::Relaxed);
    }
}

/// `sc_aip4` or `sc_aip6`, by family; `EAFNOSUPPORT` for another.
fn wg_aip_root(sc: &WgSoftc, af: u8) -> Result<&Art<WgAip>, Errno> {
    match af {
        AF_INET => Ok(&sc.sc_aip4),
        AF_INET6 => Ok(&sc.sc_aip6),
        _ => Err(Errno::EAFNOSUPPORT),
    }
}

/// `wg_aip_add(sc, peer, d)`: the prefix `d` belongs to `peer`, from now on if it was another's.
/// `EAFNOSUPPORT`, `EINVAL` for a length its family does not have, `ENOBUFS`. `w`: `sc_lock`
/// for writing.
fn wg_aip_add(
    sc: &WgSoftc,
    w: &mut WriteWitness<'_>,
    peer: &PeerRef,
    d: &WgAipIo,
) -> Result<(), Errno> {
    let root = wg_aip_root(sc, d.a_af)?;

    // The C compares unsigned: a negative length is past them all.
    if u32::try_from(d.a_cidr).map_or(true, |n| n > root.art_alen()) {
        return Err(Errno::EINVAL);
    }

    let aip = WG_AIP_POOL
        .get_homed(PR_NOWAIT, || WgAip {
            a_entry: PinEntry::new(),
            a_peer: SmrArcWord::with(peer.clone()),
            a_data: *d,
            smr: SmrArcLink::new(),
            home: PoolHome::new(),
        })
        .ok_or(Errno::ENOBUFS)?;

    let aw = sc.sc_aip_lock.write();
    let g = smr::read();
    match root.art_insert(&aw, &g, aip.clone()) {
        Ok(ArtInsert::Inserted) => {
            peer.p_aips.insert_head(w, aip.as_pin());
            sc.sc_aip_num.fetch_add(1, Ordering::Relaxed);
        }
        Ok(ArtInsert::Exists(old, _)) => {
            if let Some(owner) = old.get().a_peer.load(&g)
                && !ptr::eq(owner.get(), &raw const **peer)
            {
                let old = old.arc();
                owner.get().p_aips.remove(w, &old);
                peer.p_aips.insert_head(w, old.as_pin());
                drop(old.a_peer.store(&aw, Some(peer.clone())));
            }
        }
        // The C dereferences the NULL (row 675).
        Err(_) => return Err(Errno::ENOBUFS),
    }
    Ok(())
}

/// `wg_aip_lookup(root, addr)`: the peer the longest prefix of `addr` belongs to, for the read
/// section `g` (row 670: the C reads it after its section).
fn wg_aip_lookup<'g>(
    root: &'g Art<WgAip>,
    addr: &[u8],
    g: &'g SmrRead,
) -> Option<SmrRef<'g, WgPeer>> {
    root.art_match(addr, g)?.get().a_peer.load(g)
}

/// `wg_aip_remove(sc, peer, d)`: the prefix `d` of `peer` gone: `EAFNOSUPPORT`, `ENOENT` when
/// nobody has it, `EXDEV` when another peer does. `w`: `sc_lock` for writing.
fn wg_aip_remove(
    sc: &WgSoftc,
    w: &mut WriteWitness<'_>,
    peer: &WgPeer,
    d: &WgAipIo,
) -> Result<(), Errno> {
    let root = wg_aip_root(sc, d.a_af)?;
    let addr = &d.a_addr.addr_bytes;
    let cidr = d.a_cidr.unsigned_abs();

    let aw = sc.sc_aip_lock.write();
    let aip = {
        let g = smr::read();
        let aip = root.art_lookup(addr, cidr, &g).ok_or(Errno::ENOENT)?;
        let owner = aip.get().a_peer.load(&g);
        if !owner.is_some_and(|p| ptr::eq(p.get(), peer)) {
            return Err(Errno::EXDEV);
        }
        let aip = aip.arc();
        if root.art_delete(&aw, &g, addr, cidr).is_none() {
            kpanic(format_args!(
                "art_delete failed to delete node {:p}",
                &raw const *aip
            ));
        }
        aip
    };

    sc.sc_aip_num.fetch_sub(1, Ordering::Relaxed);
    peer.p_aips.remove(w, &aip);
    Ok(())
}

/// Every allowed IP of `peer` removed.
fn wg_aip_remove_all(sc: &WgSoftc, w: &mut WriteWitness<'_>, peer: &WgPeer) {
    while let Some(d) = peer.p_aips.first(&*w).map(|a| a.a_data) {
        if let Err(e) = wg_aip_remove(sc, w, peer, &d) {
            kpanic(format_args!(
                "wg: peer {} does not own its allowed IP: {}",
                peer.p_id, e as i32
            ));
        }
    }
}

/// `suser(curproc)` through the glue `G`: `EPERM` without a current thread.
fn curproc_suser<G: ProcGlue>() -> Result<(), Errno> {
    G::with_curproc(|p| p.map_or(Err(Errno::EPERM), suser))
}

/// An mbuf of type `type_` holding the bytes of `v`, for a request of a socket.
fn wg_sockarg<T: AbiPod>(v: &T, type_: i32) -> Result<MbufBox, Errno> {
    let mut m = m_get(M_WAIT, type_).ok_or(Errno::ENOBUFS)?;
    set_nam(&mut m, v);
    Ok(m)
}

/// `wg_socket_open(so, af, port, rtable, upcall_arg)`: a UDP socket of `af` bound to `port` (0:
/// one the system chooses) in the routing table `rtable`, whose datagrams go to `upcall`; and
/// the port and table it got.
fn wg_socket_open<G: ProcGlue>(
    af: u8,
    port: u16,
    rtable: i32,
    upcall: &'static dyn InpUpcall,
) -> Result<(AnyArc, u16, i32), Errno> {
    let mhostnam = match af {
        AF_INET => wg_sockarg(
            &SockaddrIn {
                sin_len: size_of::<SockaddrIn>() as u8,
                sin_family: AF_INET,
                sin_port: port,
                sin_addr: InAddr { s_addr: INADDR_ANY },
                ..SockaddrIn::default()
            },
            MT_SONAME,
        )?,
        AF_INET6 => wg_sockarg(
            &SockaddrIn6 {
                sin6_len: size_of::<SockaddrIn6>() as u8,
                sin6_family: AF_INET6,
                sin6_port: port,
                ..SockaddrIn6::default()
            },
            MT_SONAME,
        )?,
        _ => return Err(Errno::EAFNOSUPPORT),
    };
    let mut mrtable = wg_sockarg(&rtable, MT_SOOPTS)?;

    with_curproc::<G, _>("wg_socket_open", |p| {
        let so = socreate(p, i32::from(af), SOCK_DGRAM, 0)?;

        let bound = (|| {
            let Some(inp) = sotoinpcb::<G>(&so) else {
                kpanic(format_args!("wg_socket_open: a UDP socket without a pcb"));
            };
            inp.set_upcall(upcall)?;
            sosetopt(&so, p, SOL_SOCKET, SO_RTABLE, Some(&mut *mrtable))?;
            let mut w = solock(&so);
            sobind(&so, &mut w, &mhostnam, p)?;
            Ok((inp.inp_lport.get(), inp.inp_rtableid.get() as i32))
        })();

        match bound {
            Ok((port, rtable)) => Ok((PoolArc::erase(so), port, rtable)),
            Err(e) => {
                wg_soclose(&so);
                Err(e)
            }
        }
    })
}

/// `wg_socket_close(so)` of a socket there is.
fn wg_socket_close<G: ProcGlue>(so: &AnyArc) {
    wg_soclose(wg_so::<G>(so));
}

/// `soclose(so, 0)`, which must not fail.
fn wg_soclose<G: ProcGlue>(so: &Socket<G>) {
    if soclose(so, 0).is_err() {
        kpanic(format_args!("Unable to close wg socket"));
    }
}

/// `sosend(so, nam, NULL, m, control, 0)`.
fn wg_sosend<G: ProcGlue>(
    so: &AnyArc,
    nam: &Mbuf,
    m: MbufBox,
    control: Option<MbufBox>,
) -> Result<(), Errno> {
    sosend(wg_so::<G>(so), Some(nam), None, Some(m), control, 0)
}

/// The socket [`wg_socket_open`] made.
fn wg_so<G: ProcGlue>(so: &AnyArc) -> &Socket<G> {
    match so.downcast_ref::<Socket<G>>() {
        Some(so) => so,
        None => kpanic(format_args!("wg: a socket of another glue")),
    }
}

/// `wg_bind(sc, portp, rtablep)`: the two sockets on one port, in place of those before; the
/// port and the routing table they got. `ENXIO` once the interface is being destroyed: nothing
/// would close them. `w`: `sc_lock` for writing.
fn wg_bind(
    sc: &'static WgSoftc,
    w: &WriteWitness<'_>,
    port0: u16,
    rtable0: i32,
) -> Result<(u16, i32), Errno> {
    wg_alive(sc, w)?;
    let glue = WgGlue::get();
    let mut retries = 0;
    loop {
        let (so4, port, rtable) = (glue.socket_open)(AF_INET, port0, rtable0, sc)?;
        let (so6, port, rtable) = match (glue.socket_open)(AF_INET6, port, rtable, sc) {
            Ok(v6) => v6,
            Err(e) => {
                (glue.socket_close)(&so4);
                if e == Errno::EADDRINUSE && port0 == 0 && retries < 100 {
                    retries += 1;
                    continue;
                }
                return Err(e);
            }
        };

        let mut so = sc.sc_so.write();
        for old in [so.so4.replace(so4), so.so6.replace(so6)]
            .into_iter()
            .flatten()
        {
            (glue.socket_close)(&old);
        }
        return Ok((port, rtable));
    }
}

/// `wg_unbind(sc)`.
fn wg_unbind(sc: &WgSoftc) {
    let mut so = sc.sc_so.write();
    for old in [so.so4.take(), so.so6.take()].into_iter().flatten() {
        (WgGlue::get().socket_close)(&old);
    }
}

/// Where a run of packets goes: the outer addresses, and the remote one as the name mbuf
/// `sosend` reads (the C's `peernam`, made on its stack for each packet).
struct WgDest {
    /// The addresses.
    e: WgEndpoint,
    /// `peernam`.
    nam: MbufBox,
}

impl WgDest {
    /// The destination `e`. The name is as long as the address says, whatever the user set:
    /// the socket refuses a wrong length.
    fn new(e: WgEndpoint) -> Self {
        let Some(mut nam) = m_get(M_WAIT, MT_SONAME) else {
            kpanic(format_args!("wg: no mbuf from a waiting m_get"));
        };
        let bytes = &e.e_remote.sa_bytes;
        nam.m_len()
            .set(u32::from(e.e_remote.sa_len()).min(MLEN as u32));
        if let Some(d) = nam.data_mut() {
            d.fill(0);
            let n = d.len().min(bytes.len());
            d[..n].copy_from_slice(&bytes[..n]);
        }
        Self { e, nam }
    }
}

/// `wg_send(sc, e, m)`: `m` to `d`, from the address the peer was last heard at if it is still
/// ours. `EAFNOSUPPORT` for a peer without an address, `ENOTCONN` for an interface without
/// sockets.
fn wg_send(sc: &WgSoftc, d: &WgDest, m: MbufBox) -> Result<(), Errno> {
    // Get local control address before locking
    let af = d.e.e_remote.sa_family();
    let control = match af {
        AF_INET => {
            d.e.e_local
                .l_in()
                .and_then(|a| sbcreatecontrol(a, IP_SENDSRCADDR, IPPROTO_IP))
        }
        AF_INET6 => {
            d.e.e_local
                .l_pktinfo6()
                .and_then(|a| sbcreatecontrol(a, IPV6_PKTINFO, IPPROTO_IPV6))
        }
        _ => return Err(Errno::EAFNOSUPPORT),
    };

    let so = sc.sc_so.read();
    let so = if af == AF_INET { &so.so4 } else { &so.so6 };
    match so {
        Some(so) => (WgGlue::get().sosend)(so, &d.nam, m, control),
        None => Err(Errno::ENOTCONN),
    }
}

/// `wg_send_buf(sc, e, buf, len)`: a handshake message to `e`; once more, from any address of
/// ours, if the one the peer knows is gone.
fn wg_send_buf(sc: &WgSoftc, e: &WgEndpoint, buf: &[u8]) {
    let mut d = WgDest::new(*e);
    let mut retry = false;
    loop {
        let mlen = buf.len() + MAX_HDR.load(Ordering::Relaxed) as usize;
        let Some(mut m) = m_gethdr(M_WAIT, MT_DATA) else {
            return;
        };
        if mlen > MHLEN {
            let _ = m_clget(&mut m, M_WAIT, mlen as u32);
        }
        m_align(&m, buf.len() as i32);
        m.m_pkthdr().len.set(buf.len() as i32);
        m.m_len().set(buf.len() as u32);
        match m.data_mut() {
            Some(b) => b.copy_from_slice(buf),
            None => kpanic(format_args!("wg_send_buf: a fresh mbuf read-only")),
        }

        // As we're sending a handshake packet here, we want high priority
        m.m_pkthdr().pf.prio.set(IFQ_MAXPRIO as u8);

        match wg_send(sc, &d, m) {
            // Retry if we couldn't bind to e->e_local
            Err(Errno::EADDRNOTAVAIL) if !retry => {
                d.e.e_local = WgLocal::default();
                retry = true;
            }
            Err(_) if retry => {
                wgprintf!(LOG_DEBUG, sc, "Unable to send packet\n");
                return;
            }
            _ => return,
        }
    }
}

/// `wg_tag_get(m)` and the endpoint of a received datagram: the packet tag of `m` made, or
/// written again when `m` came through another wg interface. `false` without memory for one.
fn wg_tag_set(m: &mut Mbuf, e: &WgEndpoint) -> bool {
    if let Some(t) = m_tag_find_mut(m, PACKET_TAG_WIREGUARD) {
        return pod::put(t.data_mut(), 0, e);
    }
    let Some(mut t) = m_tag_get(
        PACKET_TAG_WIREGUARD,
        size_of::<WgEndpoint>() as i32,
        M_DONTWAIT,
    ) else {
        return false;
    };
    let ok = pod::put(t.data_mut(), 0, e);
    m_tag_prepend(m, t);
    ok
}

/// The endpoint in the packet tag of `m`, a datagram [`wg_input`] queued.
fn wg_tag_endpoint(m: &Mbuf) -> WgEndpoint {
    match m_tag_find(m, PACKET_TAG_WIREGUARD, None).and_then(|t| pod::at(&t.bytes(), 0)) {
        Some(e) => e,
        None => kpanic(format_args!("wg: a datagram without its tag")),
    }
}

// The following section handles the timeout callbacks for a WireGuard session. These functions
// provide an "event based" model for controlling wg(8) session timers. All function calls occur
// after the specified event below.
//
// wg_timers_event_data_sent:
//	tx: data
// wg_timers_event_data_received:
//	rx: data
// wg_timers_event_any_authenticated_packet_sent:
//	tx: keepalive, data, handshake
// wg_timers_event_any_authenticated_packet_received:
//	rx: keepalive, data, handshake
// wg_timers_event_any_authenticated_packet_traversal:
//	tx, rx: keepalive, data, handshake
// wg_timers_event_handshake_initiated:
//	tx: initiation
// wg_timers_event_handshake_responded:
//	tx: response
// wg_timers_event_handshake_complete:
//	rx: response, confirmation data
// wg_timers_event_session_derived:
//	tx: response, rx: response
// wg_timers_event_want_initiation:
//	tx: data failed, old keys expiring
// wg_timers_event_reset_handshake_last_sent:
//	anytime we may immediately want a new handshake

/// `wg_timers_enable(t)`.
fn wg_timers_enable(peer: &PeerRef) {
    *peer.p_timers.t_mtx.lock() = false;
    wg_timers_run_persistent_keepalive(peer);
}

/// `wg_timers_disable(t)`: no event arms a timeout any more, and none is pending or running.
fn wg_timers_disable(t: &WgTimers) {
    {
        let mut disabled = t.t_mtx.lock();
        *disabled = true;
        t.t_need_another_keepalive.store(false, Ordering::Relaxed);
    }

    for to in t.all() {
        to.del_barrier();
    }
    // One that was running with another keepalive due may have armed itself again after its
    // deletion; nothing arms it now. In the C the kernel lock keeps the two apart (row 677,
    // withdrawn); here nothing leans on it.
    t.t_send_keepalive.del();
}

/// `wg_timers_set_persistent_keepalive(t, interval)`.
fn wg_timers_set_persistent_keepalive(peer: &PeerRef, interval: u16) {
    let t = &peer.p_timers;
    let disabled = t.t_mtx.lock();
    if !*disabled {
        t.t_persistent_keepalive_interval
            .store(interval, Ordering::Relaxed);
        wg_timers_run_persistent_keepalive(peer);
    }
}

/// `wg_timers_get_persistent_keepalive(t, interval)`: the interval, if there is one.
fn wg_timers_get_persistent_keepalive(t: &WgTimers) -> Option<u16> {
    let interval = t.t_persistent_keepalive_interval.load(Ordering::Relaxed);
    (interval > 0).then_some(interval)
}

/// `wg_timers_get_last_handshake(t, time)`.
fn wg_timers_get_last_handshake(t: &WgTimers) -> Timespec {
    *t.t_handshake_mtx.lock()
}

/// `getnanouptime` in nanoseconds.
fn wg_uptime() -> i64 {
    let now = getnanouptime();
    now.tv_sec * NSEC + now.tv_nsec
}

/// `wg_timers_expired_handshake_last_sent(t)`: more than `REKEY_TIMEOUT` ago (`ETIMEDOUT`).
fn wg_timers_expired_handshake_last_sent(t: &WgTimers) -> bool {
    wg_uptime() > t.t_handshake_last_sent.load(Ordering::Relaxed) + REKEY_TIMEOUT * NSEC
}

/// `wg_timers_check_handshake_last_sent(t)`: whether a handshake may be sent, and then one is
/// now.
fn wg_timers_check_handshake_last_sent(t: &WgTimers) -> bool {
    let _g = t.t_handshake_mtx.lock();
    let expired = wg_timers_expired_handshake_last_sent(t);
    if expired {
        t.t_handshake_last_sent
            .store(wg_uptime(), Ordering::Relaxed);
    }
    expired
}

/// The timeout `f` of `peer`, pinned with it.
fn wg_timeout(peer: &PeerRef, f: fn(&WgPeer) -> &Timeout) -> Pin<&Timeout> {
    project(peer.as_pin(), f)
}

/// `wg_timers_event_data_sent(t)`.
fn wg_timers_event_data_sent(peer: &PeerRef) {
    let msecs =
        NEW_HANDSHAKE_TIMEOUT as u64 * 1000 + u64::from(arc4random_uniform(REKEY_TIMEOUT_JITTER));

    let t = &peer.p_timers;
    let disabled = t.t_mtx.lock();
    if !*disabled && !t.t_new_handshake.pending() {
        wg_timeout(peer, |p| &p.p_timers.t_new_handshake).add_msec(msecs);
    }
}

/// `wg_timers_event_data_received(t)`.
fn wg_timers_event_data_received(peer: &PeerRef) {
    let t = &peer.p_timers;
    let disabled = t.t_mtx.lock();
    if !*disabled {
        if t.t_send_keepalive.pending() {
            t.t_need_another_keepalive.store(true, Ordering::Relaxed);
        } else {
            wg_timeout(peer, |p| &p.p_timers.t_send_keepalive).add_sec(KEEPALIVE_TIMEOUT);
        }
    }
}

/// `wg_timers_event_any_authenticated_packet_sent(t)`.
fn wg_timers_event_any_authenticated_packet_sent(t: &WgTimers) {
    t.t_send_keepalive.del();
}

/// `wg_timers_event_any_authenticated_packet_received(t)`.
fn wg_timers_event_any_authenticated_packet_received(t: &WgTimers) {
    t.t_new_handshake.del();
}

/// `wg_timers_event_any_authenticated_packet_traversal(t)`.
fn wg_timers_event_any_authenticated_packet_traversal(peer: &PeerRef) {
    let t = &peer.p_timers;
    let disabled = t.t_mtx.lock();
    if !*disabled && let Some(interval) = wg_timers_get_persistent_keepalive(t) {
        wg_timeout(peer, |p| &p.p_timers.t_persistent_keepalive).add_sec(i32::from(interval));
    }
}

/// `wg_timers_event_handshake_initiated(t)`.
fn wg_timers_event_handshake_initiated(peer: &PeerRef) {
    let msecs = REKEY_TIMEOUT as u64 * 1000 + u64::from(arc4random_uniform(REKEY_TIMEOUT_JITTER));

    let disabled = peer.p_timers.t_mtx.lock();
    if !*disabled {
        wg_timeout(peer, |p| &p.p_timers.t_retry_handshake).add_msec(msecs);
    }
}

/// `wg_timers_event_handshake_responded(t)`.
fn wg_timers_event_handshake_responded(t: &WgTimers) {
    let _g = t.t_handshake_mtx.lock();
    t.t_handshake_last_sent
        .store(wg_uptime(), Ordering::Relaxed);
}

/// `wg_timers_event_handshake_complete(t)`.
fn wg_timers_event_handshake_complete(peer: &PeerRef) {
    let t = &peer.p_timers;
    let disabled = t.t_mtx.lock();
    if !*disabled {
        {
            let mut complete = t.t_handshake_mtx.lock();
            t.t_retry_handshake.del();
            t.t_handshake_retries.store(0, Ordering::Relaxed);
            *complete = getnanotime();
        }
        wg_timers_run_send_keepalive(peer);
    }
}

/// `wg_timers_event_session_derived(t)`.
fn wg_timers_event_session_derived(peer: &PeerRef) {
    let disabled = peer.p_timers.t_mtx.lock();
    if !*disabled {
        wg_timeout(peer, |p| &p.p_timers.t_zero_key_material).add_sec(ZERO_KEY_TIMEOUT);
    }
}

/// `wg_timers_event_want_initiation(t)`.
fn wg_timers_event_want_initiation(peer: &PeerRef) {
    let disabled = peer.p_timers.t_mtx.lock();
    if !*disabled {
        wg_timers_run_send_initiation(peer, false);
    }
}

/// `wg_timers_event_reset_handshake_last_sent(t)`.
fn wg_timers_event_reset_handshake_last_sent(t: &WgTimers) {
    let _g = t.t_handshake_mtx.lock();
    t.t_handshake_last_sent
        .fetch_sub((REKEY_TIMEOUT + 1) * NSEC, Ordering::Relaxed);
}

/// `wg_timers_run_send_initiation(t, is_retry)`.
fn wg_timers_run_send_initiation(peer: &PeerRef, is_retry: bool) {
    let t = &peer.p_timers;
    if !is_retry {
        t.t_handshake_retries.store(0, Ordering::Relaxed);
    }
    if wg_timers_expired_handshake_last_sent(t) {
        task_add(
            &peer.p_tqs.handshake,
            project(peer.as_pin(), |p| &p.p_send_initiation),
        );
    }
}

/// `wg_timers_run_retry_handshake(t)`.
fn wg_timers_run_retry_handshake(peer: &PeerRef) {
    let (t, sc) = (&peer.p_timers, peer.p_sc);

    let retry = {
        let _g = t.t_handshake_mtx.lock();
        let retries = t.t_handshake_retries.load(Ordering::Relaxed);
        (retries <= MAX_TIMER_HANDSHAKES).then(|| {
            t.t_handshake_retries.store(retries + 1, Ordering::Relaxed);
            retries + 1
        })
    };

    if let Some(retries) = retry {
        wgprintf!(
            LOG_INFO,
            sc,
            "Handshake for peer {} ({}) did not complete after {} seconds, retrying (try {})\n",
            peer.p_id,
            peer.ntop(),
            REKEY_TIMEOUT,
            retries + 1
        );
        wg_peer_clear_src(peer);
        wg_timers_run_send_initiation(peer, true);
    } else {
        wgprintf!(
            LOG_INFO,
            sc,
            "Handshake for peer {} ({}) did not complete after {} retries, giving up\n",
            peer.p_id,
            peer.ntop(),
            MAX_TIMER_HANDSHAKES + 2
        );

        t.t_send_keepalive.del();
        let _ = mq_purge(&peer.p_stage_queue);
        if !t.t_zero_key_material.pending() {
            wg_timeout(peer, |p| &p.p_timers.t_zero_key_material).add_sec(ZERO_KEY_TIMEOUT);
        }
    }
}

/// `wg_timers_run_send_keepalive(t)`.
fn wg_timers_run_send_keepalive(peer: &PeerRef) {
    let t = &peer.p_timers;
    wg_task_keepalive(peer);
    if t.t_need_another_keepalive.load(Ordering::Relaxed) {
        t.t_need_another_keepalive.store(false, Ordering::Relaxed);
        wg_timeout(peer, |p| &p.p_timers.t_send_keepalive).add_sec(KEEPALIVE_TIMEOUT);
    }
}

/// `wg_timers_run_new_handshake(t)`.
fn wg_timers_run_new_handshake(peer: &PeerRef) {
    wgprintf!(
        LOG_INFO,
        peer.p_sc,
        "Retrying handshake with peer {} ({}) because we stopped hearing back after {} seconds\n",
        peer.p_id,
        peer.ntop(),
        NEW_HANDSHAKE_TIMEOUT
    );
    wg_peer_clear_src(peer);

    wg_timers_run_send_initiation(peer, false);
}

/// `wg_timers_run_zero_key_material(t)`.
fn wg_timers_run_zero_key_material(peer: &PeerRef) {
    wgprintf!(
        LOG_INFO,
        peer.p_sc,
        "Zeroing out keys for peer {} ({})\n",
        peer.p_id,
        peer.ntop()
    );
    task_add(
        &peer.p_tqs.handshake,
        project(peer.as_pin(), |p| &p.p_clear_secrets),
    );
}

/// `wg_timers_run_persistent_keepalive(t)`.
fn wg_timers_run_persistent_keepalive(peer: &PeerRef) {
    if wg_timers_get_persistent_keepalive(&peer.p_timers).is_some() {
        wg_task_keepalive(peer);
    }
}

/// `task_add(wg_crypt_taskq, &peer->p_send_keepalive)`.
fn wg_task_keepalive(peer: &PeerRef) {
    task_add(
        &peer.p_tqs.crypt,
        project(peer.as_pin(), |p| &p.p_send_keepalive),
    );
}

// The following functions handle handshakes

/// The MACs of the handshake message `pkt`, whose last two fields they are.
fn wg_macs<T: AbiPod>(peer: &WgPeer, pkt: &T) -> CookieMacs {
    let mut cm = CookieMacs::default();
    let buf = bytes_of(slice::from_ref(pkt));
    cookie_maker_mac(&peer.p_cookie, &mut cm, &buf[..buf.len() - WG_MACS_LEN]);
    cm
}

/// `wg_peer_send_buf(peer, buf, len)`: the handshake message `pkt` to the peer.
fn wg_peer_send_buf<T: AbiPod>(peer: &PeerRef, pkt: &T) {
    let buf = bytes_of(slice::from_ref(pkt));
    wg_peer_counters_add(peer, buf.len() as u64, 0);
    wg_timers_event_any_authenticated_packet_traversal(peer);
    wg_timers_event_any_authenticated_packet_sent(&peer.p_timers);
    wg_send_buf(peer.p_sc, &wg_peer_get_endpoint(peer), buf);
}

/// `wg_send_initiation(peer)`.
fn wg_send_initiation(peer: &PeerRef) {
    let sc = peer.p_sc;
    if !wg_timers_check_handshake_last_sent(&peer.p_timers) {
        return;
    }

    wgprintf!(
        LOG_INFO,
        sc,
        "Sending handshake initiation to peer {} ({})\n",
        peer.p_id,
        peer.ntop()
    );

    let mut pkt: WgPktInitiation = zeroed();
    if noise_create_initiation(
        sc,
        peer,
        &mut pkt.s_idx,
        &mut pkt.ue,
        &mut pkt.es,
        &mut pkt.ets,
    )
    .is_err()
    {
        return;
    }
    pkt.t = WG_PKT_INITIATION;
    CookieMacs {
        mac1: pkt.mac1,
        mac2: pkt.mac2,
    } = wg_macs(peer, &pkt);
    wg_peer_send_buf(peer, &pkt);
    wg_timers_event_handshake_initiated(peer);
}

/// `wg_send_response(peer)`.
fn wg_send_response(peer: &PeerRef) {
    let sc = peer.p_sc;
    wgprintf!(
        LOG_INFO,
        sc,
        "Sending handshake response to peer {} ({})\n",
        peer.p_id,
        peer.ntop()
    );

    let mut pkt: WgPktResponse = zeroed();
    if noise_create_response::<WgSoftc>(
        peer,
        &mut pkt.s_idx,
        &mut pkt.r_idx,
        &mut pkt.ue,
        &mut pkt.en,
    )
    .is_err()
        || noise_remote_begin_session(sc, &peer.p_remote).is_err()
    {
        return;
    }
    wg_timers_event_session_derived(peer);
    pkt.t = WG_PKT_RESPONSE;
    CookieMacs {
        mac1: pkt.mac1,
        mac2: pkt.mac2,
    } = wg_macs(peer, &pkt);
    wg_timers_event_handshake_responded(&peer.p_timers);
    wg_peer_send_buf(peer, &pkt);
}

/// `wg_send_cookie(sc, cm, idx, e)`.
fn wg_send_cookie(sc: &WgSoftc, cm: &CookieMacs, idx: u32, e: &WgEndpoint) {
    wgprintf!(
        LOG_DEBUG,
        sc,
        "Sending cookie response for denied handshake message\n"
    );

    let mut pkt: WgPktCookie = zeroed();
    pkt.t = WG_PKT_COOKIE;
    pkt.r_idx = idx;

    cookie_checker_create_payload(&sc.sc_cookie, cm, &mut pkt.nonce, &mut pkt.ec, &e.e_remote);

    wg_send_buf(sc, e, bytes_of(slice::from_ref(&pkt)));
}

/// `wg_send_keepalive(peer)`: the packets that wait for a session, or an empty one.
fn wg_send_keepalive(peer: &PeerRef) {
    if mq_empty(&peer.p_stage_queue) {
        let Some(m) = m_gethdr(M_DONTWAIT, MT_DATA) else {
            return;
        };
        mq_push(&peer.p_stage_queue, m);
    }
    wg_peer_start(peer);
}

/// What was staged on `peer` on its way, if there is a session; one asked for otherwise.
fn wg_peer_start(peer: &PeerRef) {
    if noise_remote_ready(&peer.p_remote).is_ok() {
        wg_queue_out(peer.p_sc, peer, true);
    } else {
        wg_timers_event_want_initiation(peer);
    }
}

/// `wg_peer_clear_secrets(peer)`.
fn wg_peer_clear_secrets(peer: &PeerRef) {
    noise_remote_clear(peer.p_sc, &peer.p_remote);
}

/// Whether handshake messages are more than can be answered: then only a sender that shows a
/// cookie is (`wg_handshake`'s `underload`).
fn wg_underload(sc: &WgSoftc) -> bool {
    let mut last = WG_LAST_UNDERLOAD.lock();
    if sc.sc_handshake_len.load(Ordering::Relaxed) >= MAX_QUEUED_HANDSHAKES / 8 {
        *last = getmicrouptime();
        return true;
    }
    if last.tv_sec == 0 {
        return false;
    }
    if !ratecheck(&mut last, &UNDERLOAD_INTERVAL) {
        return true;
    }
    *last = Timeval::new(0, 0);
    false
}

/// Whether the handshake message `buf` (an initiation or a response, `what`) from `e` passes
/// its MACs `cm`; a message refused under load is answered with a cookie for its sender's index
/// `s_idx`.
fn wg_validate_macs(
    sc: &WgSoftc,
    what: &str,
    buf: &[u8],
    cm: &CookieMacs,
    s_idx: u32,
    underload: bool,
    e: &WgEndpoint,
) -> bool {
    let buf = &buf[..buf.len() - WG_MACS_LEN];
    match cookie_checker_validate_macs(&sc.sc_cookie, cm, buf, underload, &e.e_remote) {
        Ok(()) => return true,
        Err(Errno::EINVAL) => wgprintf!(
            LOG_INFO,
            sc,
            "Invalid {} MAC from {}\n",
            what,
            SaNtop(e.e_remote)
        ),
        Err(Errno::ECONNREFUSED) => wgprintf!(
            LOG_DEBUG,
            sc,
            "Handshake ratelimited from {}\n",
            SaNtop(e.e_remote)
        ),
        Err(Errno::EAGAIN) => wg_send_cookie(sc, cm, s_idx, e),
        Err(err) => kpanic(format_args!("unexpected response: {}", err as i32)),
    }
    false
}

/// `wg_handshake(sc, m)`: one handshake message.
fn wg_handshake(sc: &'static WgSoftc, m: &Mbuf) {
    let underload = wg_underload(sc);
    let e = wg_tag_endpoint(m);
    let buf = m.data();

    let peer = match pod::at::<u32>(buf, 0) {
        Some(WG_PKT_INITIATION) => wg_handshake_initiation(sc, buf, underload, &e),
        Some(WG_PKT_RESPONSE) => wg_handshake_response(sc, buf, underload, &e),
        Some(WG_PKT_COOKIE) => {
            wg_handshake_cookie(sc, buf, &e);
            None
        }
        _ => kpanic(format_args!("invalid packet in handshake queue")),
    };

    if let Some(peer) = peer {
        wg_timers_event_any_authenticated_packet_received(&peer.p_timers);
        wg_timers_event_any_authenticated_packet_traversal(&peer);
    }
}

/// `wg_handshake`'s `WG_PKT_INITIATION`: the peer that sent it, answered; `None` when it is
/// refused.
fn wg_handshake_initiation(
    sc: &'static WgSoftc,
    buf: &[u8],
    underload: bool,
    e: &WgEndpoint,
) -> Option<PeerRef> {
    let init: WgPktInitiation = pod::at(buf, 0)?;
    let cm = CookieMacs {
        mac1: init.mac1,
        mac2: init.mac2,
    };
    if !wg_validate_macs(sc, "initiation", buf, &cm, init.s_idx, underload, e) {
        return None;
    }

    let Ok(peer) = noise_consume_initiation(sc, init.s_idx, &init.ue, &init.es, &init.ets) else {
        wgprintf!(
            LOG_INFO,
            sc,
            "Invalid handshake initiation from {}\n",
            SaNtop(e.e_remote)
        );
        return None;
    };

    wgprintf!(
        LOG_INFO,
        sc,
        "Receiving handshake initiation from peer {} ({})\n",
        peer.p_id,
        SaNtop(e.e_remote)
    );

    wg_peer_counters_add(&peer, 0, buf.len() as u64);
    wg_peer_set_endpoint_from_tag(&peer, e);
    wg_send_response(&peer);
    Some(peer)
}

/// `wg_handshake`'s `WG_PKT_RESPONSE`: the peer that sent it, its session begun; `None` when it
/// is refused.
fn wg_handshake_response(
    sc: &'static WgSoftc,
    buf: &[u8],
    underload: bool,
    e: &WgEndpoint,
) -> Option<PeerRef> {
    let resp: WgPktResponse = pod::at(buf, 0)?;
    let cm = CookieMacs {
        mac1: resp.mac1,
        mac2: resp.mac2,
    };
    if !wg_validate_macs(sc, "response", buf, &cm, resp.s_idx, underload, e) {
        return None;
    }

    let Some(peer) = wg_index_get(sc, resp.r_idx) else {
        wgprintf!(
            LOG_INFO,
            sc,
            "Unknown handshake response from {}\n",
            SaNtop(e.e_remote)
        );
        return None;
    };

    if noise_consume_response::<WgSoftc>(&peer, resp.s_idx, resp.r_idx, &resp.ue, &resp.en).is_err()
    {
        wgprintf!(
            LOG_INFO,
            sc,
            "Invalid handshake response from {}\n",
            SaNtop(e.e_remote)
        );
        return None;
    }

    wgprintf!(
        LOG_INFO,
        sc,
        "Receiving handshake response from peer {} ({})\n",
        peer.p_id,
        SaNtop(e.e_remote)
    );

    wg_peer_counters_add(&peer, 0, buf.len() as u64);
    wg_peer_set_endpoint_from_tag(&peer, e);
    if noise_remote_begin_session(sc, &peer.p_remote).is_ok() {
        wg_timers_event_session_derived(&peer);
        wg_timers_event_handshake_complete(&peer);
    }
    Some(peer)
}

/// `wg_handshake`'s `WG_PKT_COOKIE`: the cookie kept for the next handshake message.
fn wg_handshake_cookie(sc: &WgSoftc, buf: &[u8], e: &WgEndpoint) {
    let Some(cook) = pod::at::<WgPktCookie>(buf, 0) else {
        return;
    };

    let Some(peer) = wg_index_get(sc, cook.r_idx) else {
        wgprintf!(
            LOG_DEBUG,
            sc,
            "Unknown cookie index from {}\n",
            SaNtop(e.e_remote)
        );
        return;
    };

    if cookie_maker_consume_payload(&peer.p_cookie, &cook.nonce, &cook.ec).is_err() {
        wgprintf!(
            LOG_DEBUG,
            sc,
            "Could not decrypt cookie response from {}\n",
            SaNtop(e.e_remote)
        );
        return;
    }

    wgprintf!(
        LOG_DEBUG,
        sc,
        "Receiving cookie response from {}\n",
        SaNtop(e.e_remote)
    );
}

/// `wg_handshake_worker(sc)`: the interface's task on `wg_handshake`.
fn wg_handshake_worker(sc: &'static (dyn Any + Send + Sync)) {
    let Some(sc) = sc.downcast_ref::<WgSoftc>() else {
        kpanic(format_args!("wg: a handshake task of no interface"));
    };
    loop {
        // mq_dequeue(&sc->sc_handshake_queue)
        let m = {
            let mut g = sc.sc_handshake_queue.lock();
            let m = ml_dequeue(&mut g.ml);
            if m.is_some() {
                sc.sc_handshake_len.fetch_sub(1, Ordering::Relaxed);
            }
            m
        };
        let Some(m) = m else {
            return;
        };
        wg_handshake(sc, &m);
    }
}

/// `mq_enqueue(&sc->sc_handshake_queue, m)` and its `task_add`, in one hold: `false` when the
/// queue is full, or closed, and `m` freed.
fn wg_handshake_enqueue(sc: &'static WgSoftc, m: MbufBox) -> bool {
    let refused = {
        let mut g = sc.sc_handshake_queue.lock();
        let WgHandshakes { ml, tqs } = &mut *g;
        match tqs {
            None => Some(m),
            Some(tqs) => {
                let full = ml_len(ml) >= MAX_QUEUED_HANDSHAKES;
                let m = if full {
                    Some(m)
                } else {
                    ml_enqueue(ml, m);
                    sc.sc_handshake_len.fetch_add(1, Ordering::Relaxed);
                    None
                };
                task_add(&tqs.handshake, pin_static(&sc.sc_handshake));
                m
            }
        }
    };
    refused.is_none()
}

// The following functions handle encapsulation (encryption) and decapsulation (decryption). The
// wg_{en,de}cap functions will run in wg_crypt, while wg_deliver_{in,out} must be serialised and
// will run in nettq. The packets of a peer go from one to the other in order, through its
// CryptQueue.

/// `wg_encap(sc, m)`: the data message that carries `m`, a packet staged on `peer`; `None`, an
/// output error counted, without memory or a session.
fn wg_encap(sc: &WgSoftc, peer: &PeerRef, m: &Mbuf) -> Option<MbufBox> {
    let plain = m.m_pkthdr();
    let len = usize::try_from(plain.len.get()).unwrap_or(0);
    let plaintext_len = wg_pkt_with_padding(len);
    let out_len = WG_PKT_DATA_LEN + plaintext_len + NOISE_AUTHTAG_LEN;

    // A new packet with sufficient size to hold the encrypted data and headers: the inner one
    // may be shared (a socket keeps what TCP sends until it is acknowledged).
    let max_hdr = MAX_HDR.load(Ordering::Relaxed) as usize;
    let mut mc = m_clget_hdr(M_DONTWAIT, (out_len + max_hdr) as u32)?;
    m_align(&mc, out_len as i32);
    mc.m_len().set(out_len as u32);

    let Some(data) = mc.data_mut() else {
        kpanic(format_args!("wg_encap: a fresh mbuf read-only"));
    };
    let (hdr, buf) = data.split_at_mut(WG_PKT_DATA_LEN);
    m_copydata(m, 0, &mut buf[..len]);
    buf[len..plaintext_len].fill(0);

    let sent = match noise_remote_encrypt(&peer.p_remote, buf, plaintext_len) {
        Ok(sent) => sent,
        Err(Errno::EINVAL) => return None,
        Err(e) => kpanic(format_args!("unexpected result: {}", e as i32)),
    };
    hdr[..WG_PKT_DATA_IDX].copy_from_slice(&WG_PKT_DATA.to_ne_bytes());
    hdr[WG_PKT_DATA_IDX..WG_PKT_DATA_NONCE].copy_from_slice(&sent.r_idx.to_ne_bytes());
    // Wire format is little endian.
    hdr[WG_PKT_DATA_NONCE..].copy_from_slice(&sent.nonce.to_le_bytes());

    if sent.rekey {
        wg_timers_event_want_initiation(peer);
    }

    // A packet with length 0 is a keepalive packet
    if len == 0 {
        wgprintf!(
            LOG_DEBUG,
            sc,
            "Sending keepalive packet to peer {} ({})\n",
            peer.p_id,
            peer.ntop()
        );
    }

    let outer = mc.m_pkthdr();
    // Copy the flow hash from the inner packet to the outer packet, so that fq_codel can
    // properly separate streams, rather than falling back to random buckets.
    outer.ph_flowid.set(plain.ph_flowid.get());
    outer.pf.prio.set(plain.pf.prio.get());
    outer.ph_loopcnt.set(plain.ph_loopcnt.get());
    outer.len.set(out_len as i32);
    mc.m_flags().set(mc.flags() & !(M_MCAST | M_BCAST));

    // We would count ifc_opackets, ifc_obytes of m here, except if_snd already does that for
    // us, so no need to worry about it.
    wg_peer_counters_add(peer, out_len as u64, 0);
    Some(mc)
}

/// `wg_decap(sc, m)`: the packet inside the data message `m` that came for `peer`, with nothing
/// left when it is a keepalive; `None`, an input error counted, when it does not open or is not
/// from an address of the peer's.
fn wg_decap(sc: &WgSoftc, peer: &PeerRef, mut m: MbufBox) -> Option<MbufBox> {
    let ifp = &sc.sc_if;
    let len = usize::try_from(m.m_pkthdr().len.get()).unwrap_or(0);

    // The message is one mbuf's (`wg_input`'s m_pullup), decrypted where it is: its packet is
    // strictly smaller.
    let data = m_writable(&mut m, M_DONTWAIT)?.get_mut(..len)?;
    let r_idx = pod::at::<u32>(data, WG_PKT_DATA_IDX)?;
    // Wire format is little endian.
    let nonce = u64::from_le(pod::at::<u64>(data, WG_PKT_DATA_NONCE)?);
    let buf = data.get_mut(WG_PKT_DATA_LEN..)?;
    match noise_remote_decrypt(sc, &peer.p_remote, r_idx, nonce, buf) {
        Ok(NoiseRecv::Fresh) => {}
        Ok(NoiseRecv::Confirmed) => wg_timers_event_handshake_complete(peer),
        Ok(NoiseRecv::Rekey) => wg_timers_event_want_initiation(peer),
        Err(Errno::EINVAL) => return None,
        Err(e) => kpanic(format_args!("unexpected response: {}", e as i32)),
    }

    wg_peer_set_endpoint_from_tag(peer, &wg_tag_endpoint(&m));

    wg_peer_counters_add(peer, 0, len as u64);

    m_adj(&m, WG_PKT_DATA_LEN as i32);
    m_adj(&m, -(NOISE_AUTHTAG_LEN as i32));

    let ph = m.m_pkthdr();
    let len = ph.len.get();
    if let Some(cs) = ifp.if_counters.get() {
        counters_pkt(
            cs,
            IfCounters::IfcIpackets,
            IfCounters::IfcIbytes,
            u64::from(len.unsigned_abs()),
        );
    }

    // A packet with length 0 is a keepalive packet
    if len == 0 {
        wgprintf!(
            LOG_DEBUG,
            sc,
            "Receiving keepalive packet from peer {} ({})\n",
            peer.p_id,
            peer.ntop()
        );
        return Some(m);
    }

    // We can let the network stack handle the intricate validation of the IP header, we just
    // worry about the sizeof and the version, so we can read the source address in
    // wg_aip_lookup.
    //
    // We also need to trim the packet, as it was likely padded before encryption. While we could
    // drop it here, it will be more helpful to pass it to bpf_mtap and use the counters that
    // people are expecting in ipv4_input and ipv6_input. We can rely on ipv4_input and
    // ipv6_input to properly validate the headers.
    let Some((af, total, allowed)) = wg_inner(sc, m.data(), peer) else {
        wgprintf!(
            LOG_WARNING,
            sc,
            "Packet is neither IPv4 nor IPv6 from peer {} ({})\n",
            peer.p_id,
            peer.ntop()
        );
        return None;
    };
    ph.ph_family.set(af);
    if total < len {
        m_adj(&m, total - len);
    }

    if !allowed {
        wgprintf!(
            LOG_WARNING,
            sc,
            "Packet has unallowed source IP from peer {} ({})\n",
            peer.p_id,
            peer.ntop()
        );
        return None;
    }

    // tunneled packet was not offloaded
    ph.csum_flags.set(0);

    ph.ph_ifidx.set(ifp.if_index.get());
    ph.ph_rtableid.set(ifp.if_rdomain.get());
    m.m_flags().set(m.flags() & !(M_MCAST | M_BCAST));
    // NPF > 0
    pf_pkt_addr_changed(&m.m_pkthdr().pf);

    Some(m)
}

/// What the header of the decrypted packet `d` says: its family, its length (that of `d` when
/// the header's is too small to be one), and whether its source address is of `peer`; `None`
/// when it is of neither family, or too short for its header.
fn wg_inner(sc: &WgSoftc, d: &[u8], peer: &PeerRef) -> Option<(u8, i32, bool)> {
    let be16 = |o: usize| i32::from(u16::from_be_bytes([d[o], d[o + 1]]));
    let whole = d.len() as i32;
    let version = d.first()? >> 4;

    let (af, root, total, src) = if d.len() >= size_of::<Ip>() && version == IPVERSION {
        let total = be16(core::mem::offset_of!(Ip, ip_len));
        let total = if total >= size_of::<Ip>() as i32 {
            total
        } else {
            whole
        };
        let src = core::mem::offset_of!(Ip, ip_src);
        (AF_INET, &sc.sc_aip4, total, &d[src..src + 4])
    } else if d.len() >= size_of::<Ip6Hdr>() && d[0] & IPV6_VERSION_MASK == IPV6_VERSION {
        let total = be16(core::mem::offset_of!(Ip6Hdr, ip6_plen)) + size_of::<Ip6Hdr>() as i32;
        let src = core::mem::offset_of!(Ip6Hdr, ip6_src);
        (AF_INET6, &sc.sc_aip6, total, &d[src..src + 16])
    } else {
        return None;
    };

    let g = smr::read();
    let allowed = wg_aip_lookup(root, src, &g).is_some_and(|p| ptr::eq(p.get(), &raw const **peer));
    Some((af, total, allowed))
}

/// `wg_encap_worker`, of one peer: its packets encrypted in order.
fn wg_encap_worker(peer: &PeerRef) {
    let (sc, q) = (peer.p_sc, &peer.p_encap_queue);
    for i in 0..WG_CRYPT_BATCH {
        let Some(m) = q.take(i == 0, &sc.sc_encap_waiting) else {
            return;
        };
        let mc = wg_encap(sc, peer, &m);
        drop(m);
        wg_crypt_done(sc, q, mc, IfCounters::IfcOerrors, peer, |p| {
            &p.p_deliver_out
        });
    }
    q.pause(|| wg_task_crypt(peer, |p| &p.p_encap));
}

/// `wg_decap_worker`, of one peer: its data messages decrypted in order.
fn wg_decap_worker(peer: &PeerRef) {
    let (sc, q) = (peer.p_sc, &peer.p_decap_queue);
    for i in 0..WG_CRYPT_BATCH {
        let Some(m) = q.take(i == 0, &sc.sc_decap_waiting) else {
            return;
        };
        let m = wg_decap(sc, peer, m);
        wg_crypt_done(sc, q, m, IfCounters::IfcIerrors, peer, |p| &p.p_deliver_in);
    }
    q.pause(|| wg_task_crypt(peer, |p| &p.p_decap));
}

/// `task_add(wg_crypt_taskq, task)` of the peer's `task`.
fn wg_task_crypt(peer: &PeerRef, task: fn(&WgPeer) -> &Task) {
    task_add(&peer.p_tqs.crypt, project(peer.as_pin(), task));
}

/// `t->t_done = 1`: a packet of `q` done with, `m` what is to be delivered by `deliver`, on the
/// interface's softnet; `None` counts in `errors`, which the C does at the delivery.
fn wg_crypt_done(
    sc: &WgSoftc,
    q: &CryptQueue,
    m: Option<MbufBox>,
    errors: IfCounters,
    peer: &PeerRef,
    deliver: fn(&WgPeer) -> &Task,
) {
    let Some(m) = m else {
        q.done();
        wg_count(sc, errors);
        return;
    };
    // Never full: `inflight` counts what is on it, and has the same limit.
    if mq_enqueue(&q.outq, m) {
        q.done();
        wg_count(sc, errors);
        return;
    }
    if let Some(tq) = net_tq(sc.sc_if.if_index.get()) {
        task_add(tq, project(peer.as_pin(), deliver));
    }
}

/// `wg_deliver_out(peer)`: the encrypted packets sent.
fn wg_deliver_out(peer: &PeerRef) {
    let (sc, q) = (peer.p_sc, &peer.p_encap_queue);
    let mut dest = None;

    loop {
        let mut ml = mq_delist(&q.outq);
        if ml_empty(&ml) {
            return;
        }
        while let Some(m) = ml_dequeue(&mut ml) {
            q.done();
            // An empty packet's: a keepalive.
            let keepalive = m.m_pkthdr().len.get() as usize == WG_KEEPALIVE_LEN;
            let d = dest.get_or_insert_with(|| WgDest::new(wg_peer_get_endpoint(peer)));

            match wg_send(sc, d, m) {
                Ok(()) => {
                    wg_timers_event_any_authenticated_packet_traversal(peer);
                    wg_timers_event_any_authenticated_packet_sent(&peer.p_timers);

                    if !keepalive {
                        wg_timers_event_data_sent(peer);
                    }
                }
                Err(Errno::EADDRNOTAVAIL) => {
                    wg_peer_clear_src(peer);
                    dest = None;
                }
                Err(_) => {}
            }
        }
    }
}

/// `wg_deliver_in(peer)`: the decrypted packets received by the interface.
fn wg_deliver_in(peer: &PeerRef) {
    let (sc, q) = (peer.p_sc, &peer.p_decap_queue);
    let ifp = &sc.sc_if;

    loop {
        let mut ml = mq_delist(&q.outq);
        if ml_empty(&ml) {
            return;
        }
        while let Some(m) = ml_dequeue(&mut ml) {
            q.done();
            wg_timers_event_any_authenticated_packet_received(&peer.p_timers);
            wg_timers_event_any_authenticated_packet_traversal(peer);

            if m.m_pkthdr().len.get() == 0 {
                continue;
            }

            let af = m.m_pkthdr().ph_family.get();
            if ifp.if_bpf.is_set() {
                let _ = bpf_mtap_af(&ifp.if_bpf, u32::from(af), &m, BPF_DIRECTION_IN);
            }

            let input = match af {
                AF_INET => IPV4_INPUT.get(),
                AF_INET6 => IPV6_INPUT.get(),
                _ => kpanic(format_args!("invalid ph_family")),
            };
            {
                let w = NETLOCK.write();
                if let (Some(input), Some(net)) = (input, NetHeld::of(&w)) {
                    input(ifp, m, None, &net);
                }
            }

            wg_timers_event_data_received(peer);
        }
    }
}

/// `wg_queue_in(sc, peer, m)`: the data message `m` for `peer` to `wg_crypt`; one the peer has
/// no room for is dropped, and counted as the C does: `ifc_iqdrops` when either limit is
/// reached, `ifc_ierrors` too when it is the interface's (the C delivers it as not decrypted).
fn wg_queue_in(sc: &WgSoftc, peer: &PeerRef, m: MbufBox) {
    let q = &peer.p_decap_queue;
    let refused = {
        let mut g = q.inq.lock();
        let r = q.push(&mut g, &sc.sc_decap_waiting, m);
        if r.is_ok() && !g.draining {
            wg_task_crypt(peer, |p| &p.p_decap);
        }
        r
    };
    if let Err((why, m)) = refused {
        drop(m);
        if why != Refused::Closed {
            wg_count(sc, IfCounters::IfcIqdrops);
        }
        if why != Refused::Serial {
            wg_count(sc, IfCounters::IfcIerrors);
        }
    }
}

/// `wg_queue_out(sc, peer)`: every packet staged on `peer` to `wg_crypt`; `kick`: and its task,
/// which `wg_up` leaves out for a peer without a session. Those the peer has no room for are
/// `ifc_oqdrops`; those the interface has none for, `ifc_oerrors` (the C delivers them as not
/// encrypted).
///
/// We delist all staged packets and then add them to the queue. This can race with wg_qstart
/// when called from wg_send_keepalive, however wg_qstart will not race as it is serialised.
fn wg_queue_out(sc: &WgSoftc, peer: &PeerRef, kick: bool) {
    let q = &peer.p_encap_queue;
    let mut ml = mq_delist(&peer.p_stage_queue);
    let mut drops = MbufList::new();
    let mut errors = MbufList::new();

    {
        let mut g = q.inq.lock();
        while let Some(m) = ml_dequeue(&mut ml) {
            match q.push(&mut g, &sc.sc_encap_waiting, m) {
                Ok(()) => {}
                Err((Refused::Parallel, m)) => ml_enqueue(&mut errors, m),
                Err((Refused::Closed | Refused::Serial, m)) => ml_enqueue(&mut drops, m),
            }
        }
        if kick && !g.closed && !g.draining && !ml_empty(&g.ml) {
            wg_task_crypt(peer, |p| &p.p_encap);
        }
    }

    let cs = sc.sc_if.if_counters.get();
    for (ml, c) in [
        (&mut drops, IfCounters::IfcOqdrops),
        (&mut errors, IfCounters::IfcOerrors),
    ] {
        let n = ml_purge(ml);
        if let Some(cs) = cs.filter(|_| n > 0) {
            cs[c as usize].fetch_add(u64::from(n), Ordering::Relaxed);
        }
    }
}

/// `wg_index_set(sc, remote)`: a session index of `peer`, random and nobody else's.
fn wg_index_set(sc: &WgSoftc, peer: &PeerRef) -> u32 {
    let mut g = sc.sc_index.lock();
    let Some(i) = peer
        .p_index
        .iter()
        .position(|n| n.i_use.get(&g).i_value.is_none())
    else {
        kpanic(format_args!(
            "wg_index_set: peer {} has no index",
            peer.p_id
        ));
    };

    let t = g.take();
    // assign_id:
    let key = loop {
        let key = arc4random();
        let chain = &t[key as usize & (t.len() - 1)];
        if chain.iter(&g).all(|n| n.i_use.get(&g).i_key != key) {
            break key;
        }
    };
    *peer.p_index[i].i_use.get_mut(&mut g) = WgIndexUse {
        i_key: key,
        i_value: Some(peer.clone()),
    };
    let node = project(peer.as_pin(), WG_INDEX_NODES[i]);
    t[key as usize & (t.len() - 1)].insert_head(&mut g, node);
    g.buckets = Some(t);
    key
}

/// The nodes of a peer's indexes, for their pins.
const WG_INDEX_NODES: [fn(&WgPeer) -> &WgIndex; 3] =
    [|p| &p.p_index[0], |p| &p.p_index[1], |p| &p.p_index[2]];

/// `wg_index_get(sc, key0)`: the peer whose index is `key0`.
fn wg_index_get(sc: &WgSoftc, key0: u32) -> Option<PeerRef> {
    let g = sc.sc_index.lock();
    let t = g.buckets.as_ref()?;
    t[key0 as usize & (t.len() - 1)]
        .iter(&g)
        .map(|n| n.i_use.get(&g))
        .find(|u| u.i_key == key0)?
        .i_value
        .clone()
}

/// `wg_index_drop(sc, key0)`: the index `key0` is nobody's again. `panic(9)` when it was not in
/// use.
fn wg_index_drop(sc: &WgSoftc, key0: u32) {
    let peer = {
        let mut g = sc.sc_index.lock();
        let t = g.take();
        let chain = &t[key0 as usize & (t.len() - 1)];
        // Which peer's, and which of its nodes.
        let found = chain.iter(&g).find_map(|n| {
            let u = n.i_use.get(&g);
            let peer = u.i_value.as_ref().filter(|_| u.i_key == key0)?;
            let i = peer.p_index.iter().position(|x| ptr::eq(x, n))?;
            Some((peer.clone(), i))
        });
        let Some((peer, i)) = found else {
            kpanic(format_args!("wg_index_drop: no index {key0:#x}"));
        };
        let node = &peer.p_index[i];
        chain.remove(&mut g, node);
        let value = node.i_use.get_mut(&mut g).i_value.take();
        g.buckets = Some(t);
        (peer, value)
    };
    // Two of the peer's handles, dropped outside the mutex; the caller's keeps it.
    drop(peer);
}

/// `wg_input(sc, m, ip, ip6, uh, hlen, ns)`: a datagram on the interface's port, from `sport`
/// (all it reads of the C's `uh`): a handshake
/// message to its queue, a data message to the peer whose index it names, anything else an input
/// error.
fn wg_input(
    sc: &'static WgSoftc,
    mut m: MbufBox,
    ip: Option<&Ip>,
    ip6: Option<&Ip6Hdr>,
    sport: InPort,
    hlen: i32,
) {
    let mut e = WgEndpoint::default();
    if let Some(ip) = ip {
        e.e_remote.set_sa_sin(&SockaddrIn {
            sin_len: size_of::<SockaddrIn>() as u8,
            sin_family: AF_INET,
            sin_port: sport,
            sin_addr: ip.ip_src,
            ..SockaddrIn::default()
        });
        e.e_local = WgLocal::of_in(ip.ip_dst);
    } else if let Some(ip6) = ip6 {
        e.e_remote.set_sa_sin6(&SockaddrIn6 {
            sin6_len: size_of::<SockaddrIn6>() as u8,
            sin6_family: AF_INET6,
            sin6_port: sport,
            sin6_addr: ip6.ip6_src,
            ..SockaddrIn6::default()
        });
        e.e_local = WgLocal::of_in6(&ip6.ip6_dst);
    } else {
        return;
    }
    if !wg_tag_set(&mut m, &e) {
        return;
    }

    // m has a IP/IPv6 header of hlen length, we don't need it anymore.
    m_adj(&m, hlen);

    // Ensure mbuf is contiguous over full length of packet. This is done so we can directly read
    // the handshake values in wg_handshake, and so we can decrypt a transport packet by passing a
    // single buffer to noise_remote_decrypt in wg_decap.
    let whole = m.m_pkthdr().len.get();
    let Some(m) = m_pullup(m, whole) else {
        return;
    };

    let len = usize::try_from(whole).unwrap_or(0);
    let t = m.data().get(..len).and_then(|d| pod::at::<u32>(d, 0));
    match t {
        Some(WG_PKT_INITIATION) if len == size_of::<WgPktInitiation>() => {}
        Some(WG_PKT_RESPONSE) if len == size_of::<WgPktResponse>() => {}
        Some(WG_PKT_COOKIE) if len == size_of::<WgPktCookie>() => {}
        Some(WG_PKT_DATA) if len >= WG_KEEPALIVE_LEN => {
            let r_idx = pod::at::<u32>(m.data(), WG_PKT_DATA_IDX);
            match r_idx.and_then(|i| wg_index_get(sc, i)) {
                Some(peer) => wg_queue_in(sc, &peer, m),
                None => wg_count(sc, IfCounters::IfcIerrors),
            }
            return;
        }
        _ => {
            wg_count(sc, IfCounters::IfcIerrors);
            return;
        }
    }

    if !wg_handshake_enqueue(sc, m) {
        wgprintf!(
            LOG_DEBUG,
            sc,
            "Dropping handshakepacket from {}\n",
            SaNtop(e.e_remote)
        );
    }
}

/// The peer that `m`, a packet of family `af` the interface sends, goes to: the one its
/// destination address belongs to.
fn wg_output_peer<'g>(
    sc: &'g WgSoftc,
    af: u8,
    m: &Mbuf,
    g: &'g SmrRead,
) -> Option<SmrRef<'g, WgPeer>> {
    let (root, dst, len) = if af == AF_INET {
        (&sc.sc_aip4, core::mem::offset_of!(Ip, ip_dst), 4)
    } else {
        (&sc.sc_aip6, core::mem::offset_of!(Ip6Hdr, ip6_dst), 16)
    };
    wg_aip_lookup(root, m.data().get(dst..dst + len)?, g)
}

/// `wg_qstart(ifq)`: the packets of the send queue staged on their peers, then each of those
/// peers started, once.
fn wg_qstart(sc: &WgSoftc, ifq: &'static Ifqueue) {
    let ifp = &sc.sc_if;
    // start_list: its first peer; the others through p_start_next.
    let mut start: Option<PeerRef> = None;
    let mut others = 0;

    // We should be OK to modify p_start_next, p_start_onlist in this function as there should
    // only be one ifp->if_qstart invoked at a time.
    while let Some(m) = ifq_dequeue(ifq) {
        let af = m.m_pkthdr().ph_family.get();
        if ifp.if_bpf.is_set() {
            let _ = bpf_mtap_af(&ifp.if_bpf, u32::from(af), &m, BPF_DIRECTION_OUT);
        }

        let g = smr::read();
        // What wg_output found may have changed: this peer's word is the last.
        let Some(peer) = wg_output_peer(sc, af, &m, &g).filter(|p| p.get().has_endpoint()) else {
            drop(g);
            drop(m);
            wg_count(sc, IfCounters::IfcOqdrops);
            continue;
        };

        if mq_push(&peer.get().p_stage_queue, m) {
            wg_count(sc, IfCounters::IfcOqdrops);
        }
        if !peer.get().p_start_onlist.swap(true, Ordering::Relaxed)
            && let Some(next) = start.replace(peer.arc())
        {
            *peer.get().p_start_next.lock() = Some(next);
            others += 1;
        }
    }

    while let Some(peer) = start.take() {
        if others > 0 {
            others -= 1;
            start = peer.p_start_next.lock().take();
        }
        wg_peer_start(&peer);
        peer.p_start_onlist.store(false, Ordering::Relaxed);
    }
}

/// `wg_output(ifp, m, sa, rt)`: `m`, a packet for an address of family `af`, on the interface's
/// send queue if there is a peer to send it to. Every refusal is an output error.
fn wg_output(sc: &WgSoftc, ifp: &'static Ifnet, m: MbufBox, af: u8) -> Result<(), Errno> {
    if let Err(e) = wg_output_check(sc, &m, af) {
        wg_count(sc, IfCounters::IfcOerrors);
        return Err(e);
    }

    // We still have an issue with ifq that will count a packet that gets dropped in wg_qstart,
    // or not encrypted. These get counted as ofails or oqdrops, so the packet gets counted
    // twice.
    if_enqueue(ifp, m)
}

/// Whether [`wg_output`] can send `m`.
fn wg_output_check(sc: &WgSoftc, m: &Mbuf, af: u8) -> Result<(), Errno> {
    let ph = m.m_pkthdr();
    ph.ph_family.set(af);
    if af != AF_INET && af != AF_INET6 {
        return Err(Errno::EAFNOSUPPORT);
    }

    let (p_id, has_endpoint) = {
        let g = smr::read();
        let peer = wg_output_peer(sc, af, m, &g).ok_or(Errno::ENETUNREACH)?;
        (peer.get().p_id, peer.get().has_endpoint())
    };
    if !has_endpoint {
        wgprintf!(
            LOG_DEBUG,
            sc,
            "No valid endpoint has been configured or discovered for peer {}\n",
            p_id
        );
        return Err(Errno::EDESTADDRREQ);
    }

    let loopcnt = ph.ph_loopcnt.get();
    ph.ph_loopcnt.set(loopcnt.wrapping_add(1));
    if loopcnt > M_MAXLOOP {
        wgprintf!(LOG_DEBUG, sc, "Packet looped\n");
        return Err(Errno::ELOOP);
    }

    // As the C, which holds its peer in the mbuf and could not wait; pf holds a delayed packet
    // and sends it later, past the interface's queue.
    if ph.pf.delay.get() > 0 {
        wgprintf!(LOG_DEBUG, sc, "PF delay unsupported\n");
        return Err(Errno::EOPNOTSUPP);
    }
    Ok(())
}

/// A request's structure that holds keys, wiped where it is when it goes.
struct Wiped<T: AbiPod>(T);

impl<T: AbiPod> Wiped<T> {
    /// `copyin(uaddr, &x, sizeof(x))`, into its place.
    fn copyin(&mut self, uaddr: usize) -> Result<(), Errno> {
        UserPtr::<T>::new(uaddr).copyin_slice(slice::from_mut(&mut self.0))
    }

    /// `copyout(&x, uaddr, sizeof(x))`.
    fn copyout(&self, uaddr: usize) -> Result<(), Errno> {
        UserPtr::<T>::new(uaddr).copyout_slice(slice::from_ref(&self.0))
    }
}

impl<T: AbiPod> Drop for Wiped<T> {
    fn drop(&mut self) {
        explicit_bzero_pod(&mut self.0);
    }
}

/// `wg_ioctl_set(sc, data)`: `SIOCSWG`.
fn wg_ioctl_set(sc: &'static WgSoftc, data: &WgDataIo) -> Result<(), Errno> {
    (WgGlue::get().suser)()?;

    let mut iface = Wiped(WgInterfaceIo::default());
    let mut peer_o = Wiped(WgPeerIo::default());
    let mut w = sc.sc_lock.write();
    // The interface may have been destroyed while this waited for the lock (row 772): neither a
    // peer nor a key is left on it.
    wg_alive(sc, &w)?;

    let iface_p = data.wgd_interface;
    iface.copyin(iface_p)?;

    if iface.0.i_flags & WG_INTERFACE_REPLACE_PEERS != 0 {
        wg_peer_destroy_all(sc, &mut w);
    }

    if iface.0.i_flags & WG_INTERFACE_HAS_PRIVATE != 0 {
        wg_set_private(sc, &mut w, &iface.0.i_private);
    }

    wg_set_conf(sc, &mut w, &iface.0)?;

    let mut peer_p = iface_p.wrapping_add(size_of::<WgInterfaceIo>());
    for _ in 0..iface.0.i_peers_count {
        peer_o.copyin(peer_p)?;
        let aips = peer_p.wrapping_add(size_of::<WgPeerIo>());
        wg_set_peer(sc, &mut w, &peer_o.0, aips)?;
        // The next peer follows this one's allowed IPs.
        peer_p = aips.wrapping_add(peer_o.0.p_aips_count.wrapping_mul(size_of::<WgAipIo>()));
    }
    Ok(())
}

/// `SIOCSWG`'s private key: a new one makes the peers' static secrets again, ends their
/// sessions, and destroys the peer whose private key it is.
fn wg_set_private(sc: &'static WgSoftc, w: &mut WriteWitness<'_>, private: &[u8; WG_KEY_LEN]) {
    {
        let mut old = Secret::<WG_KEY_LEN>::zeroed();
        if noise_local_keys(&sc.sc_local, None, Some(&mut old)).is_ok()
            && !timingsafe_bcmp(&*old, private)
        {
            return;
        }
    }

    let mut public = [0u8; WG_KEY_LEN];
    if curve25519_generate_public(&mut public, private)
        && let Some(peer) = wg_peer_lookup(sc, &public)
    {
        wg_peer_destroy(sc, w, &peer);
    }

    let mut id = noise_local_lock_identity(&sc.sc_local);
    let has_identity = noise_local_set_private(&mut id, private).is_ok();
    // The peers are lent, not counted: none can be the last handle of one with the identity
    // locked.
    for peer in sc.sc_peer_seq.iter(&*w) {
        noise_remote_precompute(sc, &peer.p_remote, &id);
        wg_timers_event_reset_handshake_last_sent(&peer.p_timers);
        noise_remote_expire_current(&peer.p_remote);
    }
    cookie_checker_update(&sc.sc_cookie, has_identity.then_some(&public));
}

/// `SIOCSWG`'s port and routing table: the sockets are bound again when either changes.
fn wg_set_conf(
    sc: &'static WgSoftc,
    w: &mut WriteWitness<'_>,
    iface: &WgInterfaceIo,
) -> Result<(), Errno> {
    let conf = sc.sc_conf.get(&*w);
    let port = if iface.i_flags & WG_INTERFACE_HAS_PORT != 0 {
        iface.i_port.to_be()
    } else {
        conf.port
    };
    let rtable = if iface.i_flags & WG_INTERFACE_HAS_RTABLE != 0 {
        iface.i_rtable
    } else {
        conf.rtable
    };
    if port == conf.port && rtable == conf.rtable {
        return Ok(());
    }

    for peer in sc.sc_peer_seq.iter(&*w) {
        wg_peer_clear_src(peer);
    }

    let (port, rtable) = if sc.sc_if.if_flags.get() & IFF_RUNNING != 0 {
        wg_bind(sc, w, port, rtable)?
    } else {
        (port, rtable)
    };
    sc.sc_conf.get_mut(w).bound(port, rtable);
    Ok(())
}

/// `SIOCSWG`'s peer `peer_o`, whose allowed IPs are at the user address `aips`.
fn wg_set_peer(
    sc: &'static WgSoftc,
    w: &mut WriteWitness<'_>,
    peer_o: &WgPeerIo,
    aips: usize,
) -> Result<(), Errno> {
    let has = |flag: i32| peer_o.p_flags & flag != 0;

    // Peer must have public key
    if !has(WG_PEER_HAS_PUBLIC) {
        return Ok(());
    }

    // 0 = latest protocol, 1 = this protocol
    if peer_o.p_protocol_version > 1 {
        return Err(Errno::EPFNOSUPPORT);
    }

    // Get local public and check that peer key doesn't match
    let mut public = [0u8; WG_KEY_LEN];
    if noise_local_keys(&sc.sc_local, Some(&mut public), None).is_ok() && public == peer_o.p_public
    {
        return Ok(());
    }

    // Lookup peer, or create if it doesn't exist
    let peer = match wg_peer_lookup(sc, &peer_o.p_public) {
        Some(peer) => peer,
        // If we want to delete, no need creating a new one. Also, don't create a new one if we
        // only want to update.
        None if has(WG_PEER_REMOVE | WG_PEER_UPDATE) => return Ok(()),
        None => wg_peer_create(sc, w, &peer_o.p_public).ok_or(Errno::ENOMEM)?,
    };

    // Remove peer and continue if specified
    if has(WG_PEER_REMOVE) {
        wg_peer_destroy(sc, w, &peer);
        return Ok(());
    }

    if has(WG_PEER_HAS_ENDPOINT) {
        wg_peer_set_sockaddr(&peer, &peer_o.p_endpoint);
    }

    if has(WG_PEER_HAS_PSK) {
        // EEXIST: the key it has already.
        let _ = noise_remote_set_psk(&peer.p_remote, &peer_o.p_psk);
    }

    if has(WG_PEER_HAS_PKA) {
        wg_timers_set_persistent_keepalive(&peer, peer_o.p_pka);
    }

    if has(WG_PEER_REPLACE_AIPS) {
        wg_aip_remove_all(sc, w, &peer);
    }

    if has(WG_PEER_SET_DESCRIPTION) {
        // One without its NUL is cut at the structure's end (row 678).
        strlcpy(peer.p_description.get_mut(w), &peer_o.p_description);
    }

    for j in 0..peer_o.p_aips_count {
        let uaddr = aips.wrapping_add(j.wrapping_mul(size_of::<WgAipIo>()));
        let mut aip = WgAipIo::default();
        UserPtr::<WgAipIo>::new(uaddr).copyin_slice(slice::from_mut(&mut aip))?;
        wg_aip_add(sc, w, &peer, &aip)?;
    }
    Ok(())
}

/// `wg_ioctl_get(sc, data)`: `SIOCGWG`: the size of the answer, always, and the answer when it
/// fits. Without privilege, only the port and the routing table.
fn wg_ioctl_get(sc: &WgSoftc, data: &mut WgDataIo) -> Result<(), Errno> {
    let is_suser = (WgGlue::get().suser)().is_ok();
    let room = data.wgd_size;
    data.wgd_size = size_of::<WgInterfaceIo>();
    if room < data.wgd_size && !is_suser {
        return Ok(());
    }

    let iface_p = data.wgd_interface;
    let mut iface = Wiped(WgInterfaceIo::default());
    let mut peer_o = Wiped(WgPeerIo::default());

    let r = sc.sc_lock.read();

    let conf = sc.sc_conf.get(&r);
    if conf.port != 0 {
        iface.0.i_port = u16::from_be(conf.port);
        iface.0.i_flags |= WG_INTERFACE_HAS_PORT;
    }

    if conf.rtable != 0 {
        iface.0.i_rtable = conf.rtable;
        iface.0.i_flags |= WG_INTERFACE_HAS_RTABLE;
    }

    if !is_suser {
        return iface.copyout(iface_p);
    }

    let WgInterfaceIo {
        i_public,
        i_private,
        ..
    } = &mut iface.0;
    if noise_local_keys(&sc.sc_local, Some(i_public), Some(i_private)).is_ok() {
        iface.0.i_flags |= WG_INTERFACE_HAS_PUBLIC | WG_INTERFACE_HAS_PRIVATE;
    }

    data.wgd_size += size_of::<WgPeerIo>() * sc.sc_peer_num.load(Ordering::Relaxed)
        + size_of::<WgAipIo>() * sc.sc_aip_num.load(Ordering::Relaxed);
    if room < data.wgd_size {
        return Ok(());
    }

    let mut peer_p = iface_p.wrapping_add(size_of::<WgInterfaceIo>());
    for peer in sc.sc_peer_seq.iter(&r) {
        let out = &mut peer_o.0;
        out.p_flags = WG_PEER_HAS_PUBLIC;
        out.p_protocol_version = 1;

        if noise_remote_keys(
            &peer.p_remote,
            Some(&mut out.p_public),
            Some(&mut out.p_psk),
        )
        .is_ok()
        {
            out.p_flags |= WG_PEER_HAS_PSK;
        }

        let pka = wg_timers_get_persistent_keepalive(&peer.p_timers);
        out.p_pka = pka.unwrap_or(0);
        if pka.is_some() {
            out.p_flags |= WG_PEER_HAS_PKA;
        }

        let endpoint = wg_peer_get_sockaddr(peer);
        out.p_endpoint = endpoint.unwrap_or_default();
        if endpoint.is_some() {
            out.p_flags |= WG_PEER_HAS_ENDPOINT;
        }

        out.p_txbytes = peer.p_counters_tx.load(Ordering::Relaxed);
        out.p_rxbytes = peer.p_counters_rx.load(Ordering::Relaxed);

        out.p_last_handshake = wg_timers_get_last_handshake(&peer.p_timers);

        out.p_aips_count = 0;
        let mut aip_p = peer_p.wrapping_add(size_of::<WgPeerIo>());
        for aip in peer.p_aips.iter(&r) {
            UserPtr::<WgAipIo>::new(aip_p).copyout_slice(slice::from_ref(&aip.a_data))?;
            aip_p = aip_p.wrapping_add(size_of::<WgAipIo>());
            out.p_aips_count += 1;
        }

        out.p_description.fill(0);
        strlcpy(&mut out.p_description, peer.p_description.get(&r));

        peer_o.copyout(peer_p)?;

        peer_p = aip_p;
        iface.0.i_peers_count += 1;
    }

    iface.copyout(iface_p)
}

/// `wg_ioctl(ifp, cmd, data)`, under the net lock (`ifioctl`'s, detached), which the
/// configuration's requests let go: they have their own locks.
fn wg_ioctl(sc: &'static WgSoftc, cmd: u64, data: &mut [u8]) -> Result<(), Errno> {
    let ifp = &sc.sc_if;

    match cmd {
        SIOCSWG => {
            let req = pod::at::<WgDataIo>(data, 0).ok_or(Errno::EINVAL)?;
            netlock::unlock();
            let ret = wg_ioctl_set(sc, &req);
            netlock::lock();
            ret
        }
        SIOCGWG => {
            let mut req = pod::at::<WgDataIo>(data, 0).ok_or(Errno::EINVAL)?;
            netlock::unlock();
            let ret = wg_ioctl_get(sc, &mut req);
            netlock::lock();
            pod::put(data, 0, &req);
            ret
        }
        // Interface IOCTLs
        SIOCSIFADDR | SIOCSIFFLAGS => {
            if cmd == SIOCSIFADDR {
                ifp.if_flags.set(ifp.if_flags.get() | IFF_UP);
            }
            if ifp.if_flags.get() & IFF_UP != 0 {
                wg_up(sc)
            } else {
                wg_down(sc);
                Ok(())
            }
        }
        SIOCSIFMTU => {
            let mtu = pod::at::<Ifreq>(data, 0).ok_or(Errno::EINVAL)?.ifr_mtu();
            // Arbitrary limits
            match u32::try_from(mtu) {
                Ok(mtu @ 1..=9000) => {
                    ifp.if_mtu.set(mtu);
                    Ok(())
                }
                _ => Err(Errno::EINVAL),
            }
        }
        SIOCADDMULTI | SIOCDELMULTI => Ok(()),
        _ => Err(Errno::ENOTTY),
    }
}

/// `wg_up(sc)`: the sockets bound and the peers' timers enabled; under the net lock, let go
/// meanwhile.
fn wg_up(sc: &'static WgSoftc) -> Result<(), Errno> {
    let flags = &sc.sc_if.if_flags;

    // We use IFF_RUNNING as an exclusive access here. We also may want an exclusive sc_lock as
    // wg_bind may write to sc_udp_port. We also want to drop NET_LOCK as we want to call
    // socreate, sobind, etc. Once solock is no longer === NET_LOCK, we may be able to avoid this.
    if flags.get() & IFF_RUNNING != 0 {
        return Ok(());
    }
    flags.set(flags.get() | IFF_RUNNING);
    netlock::unlock();

    let ret = {
        let mut w = sc.sc_lock.write();
        let WgConf { port, rtable, .. } = *sc.sc_conf.get(&w);
        // If we successfully bind the socket, then enable the timers for the peer. This will
        // send all staged packets and a keepalive if necessary.
        wg_bind(sc, &w, port, rtable).map(|(port, rtable)| {
            sc.sc_conf.get_mut(&mut w).bound(port, rtable);
            for peer in sc.sc_peer_seq.iter(&w).map(peer_ref) {
                wg_timers_enable(&peer);
                wg_queue_out(sc, &peer, false);
                // Without a session they would only be dropped: they wait for the handshake,
                // whose end starts the peer. Asked after they are queued, so a session that
                // comes meanwhile is seen here or finds them there.
                if noise_remote_ready(&peer.p_remote).is_ok() {
                    wg_queue_out(sc, &peer, true);
                }
            }
        })
    };

    netlock::lock();
    if ret.is_err() {
        flags.set(flags.get() & !IFF_RUNNING);
    }
    ret
}

/// `wg_down(sc)`: the peers' timers and sessions ended, the sockets closed; under the net lock,
/// let go meanwhile.
fn wg_down(sc: &'static WgSoftc) {
    let flags = &sc.sc_if.if_flags;
    if flags.get() & IFF_RUNNING == 0 {
        return;
    }
    flags.set(flags.get() & !IFF_RUNNING);
    netlock::unlock();

    {
        // We only need a read lock here, as we aren't writing to anything that isn't granularly
        // locked.
        let r = sc.sc_lock.read();
        for peer in sc.sc_peer_seq.iter(&r) {
            let _ = mq_purge(&peer.p_stage_queue);
            wg_timers_disable(&peer.p_timers);
        }

        let tqs = sc.sc_handshake_queue.lock().tqs.clone();
        if let Some(tqs) = tqs {
            taskq_barrier(&tqs.handshake);
        }
        for peer in sc.sc_peer_seq.iter(&r) {
            noise_remote_clear(sc, &peer.p_remote);
            wg_timers_event_reset_handshake_last_sent(&peer.p_timers);
        }

        wg_unbind(sc);
    }
    netlock::lock();
}

/// `ncpus`, the threads of `wg_crypt`: a few in the host tests, whose machine counts 64 CPUs.
fn wg_ncrypt() -> u32 {
    if cfg!(test) {
        4
    } else {
        hal::cpu::ncpus() as u32
    }
}

/// The task queues for one more interface, made for the first. `ENOTRECOVERABLE` without them.
fn wg_shared_get() -> Result<WgTaskqs, Errno> {
    let mut s = WG_SHARED.write();
    if s.counter == 0 {
        let handshake = taskq_create(b"wg_handshake", 2, IPL_NET, TASKQ_MPSAFE);
        let crypt = taskq_create(b"wg_crypt", wg_ncrypt(), IPL_NET, TASKQ_MPSAFE);
        s.tqs = match (handshake, crypt) {
            (Some(handshake), Some(crypt)) => Some(WgTaskqs { handshake, crypt }),
            (handshake, crypt) => {
                for tq in [handshake, crypt].into_iter().flatten() {
                    taskq_destroy(tq);
                }
                None
            }
        };
    }
    let tqs = s.tqs.clone().ok_or(Errno::ENOTRECOVERABLE)?;
    s.counter += 1;
    Ok(tqs)
}

/// One interface less: the task queues go with the last.
fn wg_shared_put() {
    let tqs = {
        let mut s = WG_SHARED.write();
        kassert!(s.counter > 0);
        s.counter -= 1;
        if s.counter == 0 { s.tqs.take() } else { None }
    };
    if let Some(WgTaskqs { handshake, crypt }) = tqs {
        taskq_destroy(handshake);
        taskq_destroy(crypt);
    }
}

/// The softc of a new interface, its tasks on `tqs`; `None` without memory for one of its
/// parts.
fn wg_softc(tqs: WgTaskqs) -> Option<MBox<WgSoftc>> {
    let sc_cookie = CookieChecker::new().ok()?;
    let (peers, _) = hashinit::<PeerHash>(HASHTABLE_PEER_SIZE, M_DEVBUF, M_NOWAIT)?;
    let (index, _) = hashinit::<IndexChain>(HASHTABLE_INDEX_SIZE, M_DEVBUF, M_NOWAIT)?;

    // Lock objects, whose address does not change as the softc's does until it is in its box.
    let sc_lock = SharedRwlock::new("wg")?;
    let sc_peer_lock = SharedRwlock::new("wg_peer")?;
    MBox::new(
        M_DEVBUF,
        M_NOWAIT,
        WgSoftc {
            // A constant: 3 KB less in this function's frame.
            sc_if: const { Ifnet::new() },
            sc_secret: AtomicSiphashKey::zeroed(),
            sc_conf: Guarded::new(
                &sc_lock,
                WgConf {
                    dead: false,
                    port: 0,
                    rtable: 0,
                },
            ),
            sc_lock,
            sc_local: NoiseLocal::new(),
            sc_cookie,
            sc_so: Rwlocked::new(
                "wg_so",
                WgSockets {
                    so4: None,
                    so6: None,
                },
            ),
            sc_aip_lock: RawRwlock::new("wgaip"),
            sc_aip_num: AtomicUsize::new(0),
            sc_aip4: Art::new(32),
            sc_aip6: Art::new(128),
            sc_peer: Guarded::new(&sc_peer_lock, Some(peers)),
            sc_peer_lock,
            sc_peer_seq: PinList::new(),
            sc_peer_num: AtomicUsize::new(0),
            sc_index: Mutexed::new(
                IPL_NET,
                WgIndexTable {
                    buckets: Some(index),
                },
            ),
            sc_handshake: Task::unset(),
            sc_handshake_queue: Mutexed::new(
                IPL_NET,
                WgHandshakes {
                    ml: MbufList::new(),
                    tqs: Some(tqs),
                },
            ),
            sc_handshake_len: AtomicU32::new(0),
            sc_encap_waiting: AtomicU32::new(0),
            sc_decap_waiting: AtomicU32::new(0),
        },
    )
}

/// `wg_clone_create(ifc, unit)`: `wg<unit>` made, down, without key, port or peers.
fn wg_clone_create(unit: i32) -> Result<(), Errno> {
    let tqs = wg_shared_get()?;

    let Some(b) = wg_softc(tqs) else {
        // The C leaves the interface counted (row 674).
        wg_shared_put();
        return Err(Errno::ENOBUFS);
    };
    // Leaked: the deviation in the module's docs.
    let sc: &'static WgSoftc = MBox::leak(b);
    sc.sc_secret.store(siphash_key());
    sc.sc_handshake.set_ref(wg_handshake_worker, sc);

    // We've setup the softc, now we can setup the ifnet
    let ifp = &sc.sc_if;
    ifp.if_xname
        .set(clone_name(b"wg", u32::try_from(unit).unwrap_or(0)));

    ifp.if_mtu.set(DEFAULT_MTU);
    ifp.if_flags.set(IFF_BROADCAST | IFF_MULTICAST | IFF_NOARP);
    ifp.if_xflags.set(IFXF_CLONED | IFXF_MPSAFE);
    // Keep our workers active for longer.
    ifp.if_txmit.set(64);

    // if_ioctl, if_qstart, if_output, if_rtrequest: the driver's.
    if ifp.if_driver.set(sc).is_err() {
        kpanic(format_args!(
            "wg_clone_create: a fresh interface with a driver"
        ));
    }

    ifp.if_type.set(IFT_WIREGUARD);

    if_counters_alloc(ifp);
    if_attach(ifp);
    if_alloc_sadl(ifp);

    bpfattach(&ifp.if_bpf, ifp, DLT_LOOP, size_of::<u32>() as u32);

    wgprintf!(LOG_INFO, sc, "Interface created\n");

    Ok(())
}

/// The first step of [`wg_clone_destroy`], one hold of `sc_lock`: the interface dead, its
/// handshake queue closed and its peers destroyed. A request that waited for the lock, which
/// `if_detach` lets finish, finds it dead and makes no peer and binds no socket (row 772).
fn wg_close(sc: &'static WgSoftc) {
    let mut w = sc.sc_lock.write();
    sc.sc_conf.get_mut(&mut w).dead = true;

    // No message is queued, and no task added, once the queue has no task queues; what an input
    // that was running left goes with it (row 673). The task never takes sc_lock: the barrier
    // can wait for it here, as `wg_peer_destroy`'s does.
    let closed = {
        let mut g = sc.sc_handshake_queue.lock();
        sc.sc_handshake_len.store(0, Ordering::Relaxed);
        (g.tqs.take(), core::mem::take(&mut g.ml))
    };
    if let (Some(tqs), _) = &closed {
        taskq_del_barrier(&tqs.handshake, &sc.sc_handshake);
    }
    drop(closed);

    wg_peer_destroy_all(sc, &mut w);
}

/// `wg_clone_destroy(ifp)`.
fn wg_clone_destroy(ifp: &'static Ifnet) {
    let sc = wg_of(ifp);

    wg_close(sc);
    // The last sockets: none is bound any more.
    wg_unbind(sc);
    if_detach(ifp);

    wg_shared_put();

    wgprintf!(LOG_INFO, sc, "Interface destroyed\n");

    // hashfree(sc->sc_index), hashfree(sc->sc_peer)
    let index = sc.sc_index.lock().buckets.take();
    let peers = sc.sc_peer.get_mut(&mut sc.sc_peer_lock.write()).take();
    drop((index, peers));
    sc.sc_secret.store(SiphashKey::default());
    // The trees' tables went with their last allowed IP.
    cookie_checker_deinit(&sc.sc_cookie);
    // explicit_bzero of our private key, which the C leaves in the memory it frees (row 545).
    let _ = noise_local_set_private(
        &mut noise_local_lock_identity(&sc.sc_local),
        &[0; WG_KEY_LEN],
    );
    // free(sc, M_DEVBUF, sizeof(*sc)): kept (the module's deviations).
}

/// `wgattach(nwg)`: the `wg` cloner registered, its pools made, and what its interfaces need of
/// the glue `G` published.
pub fn wgattach<G: ProcGlue>(_nwg: i32) {
    // Set already by an earlier test's attach, to the same functions.
    let _ = WG_GLUE.set(WgGlue::of::<G>());

    if_clone_attach(&WG_CLONER);

    wg_pool_init();
}

/// `wgattach`'s pools: what is made already stays (the host tests').
fn wg_pool_init() {
    for r in [
        WG_AIP_POOL.init_recorded(IPL_NET, 0, "wgaip"),
        WG_PEER_POOL.init_recorded(IPL_NET, 0, "wgpeer"),
        WG_ART_POOLS.art_boot(),
        cookie_init(),
    ] {
        match r {
            Ok(()) | Err(Errno::EBUSY) => {}
            Err(e) => kpanic(format_args!("wgattach: no pools: {}", e as i32)),
        }
    }
}

// The wire formats, and the packet tag's data.
const _: () = {
    assert!(size_of::<WgPktInitiation>() == 148);
    assert!(size_of::<WgPktResponse>() == 92);
    assert!(size_of::<WgPktCookie>() == 64);
    assert!(size_of::<WgEndpoint>() == 48);
    assert!(HASHTABLE_PEER_SIZE.count_ones() == 1 && HASHTABLE_INDEX_SIZE.count_ones() == 1);
};

/// The interfaces an earlier test left forgotten: their number and their task queues, never
/// destroyed (they live in that test's memory, and so do the interfaces' tasks and timeouts),
/// and the underload's last time (`testing.md`, the test resets).
#[cfg(test)]
pub(crate) fn wg_test_reset() {
    let mut s = WG_SHARED.write();
    s.counter = 0;
    core::mem::forget(s.tqs.take());
    *WG_LAST_UNDERLOAD.lock() = Timeval::new(0, 0);
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests over the kernel's fixtures: the socket layer with UDP over IPv4 and IPv6, an
    // outer interface that keeps what it is given ([`Wire`]), and wg's two task queues with
    // threads of their own (`testutil`'s), so a handshake, a barrier and a destroyed interface
    // are the real ones. The softnets have no threads: a test that wants them runs inside
    // `with_smr_thread`; one that looks at the packets between two steps does not.
    //
    // bsd's eleven tests re-expressed, and what the redesign changed or fixed: one drainer per
    // queue and its end, the two limits, the second lookup of a sent packet's peer, the
    // teardown with everything pending, the indexes from two threads, the parser and the source
    // check over arbitrary datagrams, roaming, and the cookie under load.

    use core::mem::offset_of;
    use core::sync::atomic::AtomicBool;
    use std::boxed::Box;
    use std::sync::{Mutex, MutexGuard, PoisonError};
    use std::time::{Duration, Instant};
    use std::vec::Vec;

    use sysdefs::net::sockio::SIOCGIFMTU;

    use super::*;
    use crate::net::if_::tests::{UBUF, as_user};
    use crate::net::if_::{if_ioctl, if_put, if_unit, with_smr_thread};
    use crate::net::mbuf::{m_cat, m_copym, m_devget, m_split, mq_len};
    use crate::net::route::tests::grace;
    use crate::net::wg_cookie::ratelimit_nout;
    use crate::net::wg_noise::noise_remote_test_roles;
    use crate::net::wg_noise::tests::advance_uptime;
    use crate::netinet::in_pcb::testinet;
    use crate::netinet::ip_input::ipv4_input;
    use crate::netinet::ip_var::{IPCOUNTERS, IpstatCounters};
    use crate::netinet::udp_usrreq::testudp;
    use crate::netinet6::ip6_input::ipv6_input;
    use crate::proc::Thread;
    use crate::testutil;
    use crate::time::timeout;
    use sysdefs::net::mbuf::M_COPYALL;

    type G = testinet::G;

    /// RFC 7748, 6.1: Alice's private key and its public key.
    const ALICE_PRIVATE: &str = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
    const ALICE_PUBLIC: &str = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
    /// RFC 7748, 6.1: Bob's.
    const BOB_PRIVATE: &str = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
    const BOB_PUBLIC: &str = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";

    /// The outer interface's address: that of both wg interfaces' sockets.
    const OURS: [u8; 4] = [10, 9, 210, 1];
    /// Where wg0 (Alice) has Bob, and wg1 (Bob) has Alice: two hosts of the wire.
    const BOB_AT: [u8; 4] = [10, 9, 210, 2];
    const ALICE_AT: [u8; 4] = [10, 9, 210, 3];
    /// Their ports.
    const ALICE_PORT: u16 = 51820;
    const BOB_PORT: u16 = 51821;
    /// Their addresses in the tunnel.
    const TA: [u8; 4] = [10, 77, 0, 1];
    const TB: [u8; 4] = [10, 77, 0, 2];

    fn key(s: &str) -> [u8; WG_KEY_LEN] {
        core::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
    }

    fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
        m.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The driver of the outer interface: keeps the packets it is given.
    #[derive(Default)]
    struct Wire {
        sent: Mutex<Vec<Vec<u8>>>,
    }

    impl NetDriver for Wire {
        fn ioctl(&self, ifp: &'static Ifnet, cmd: u64, _data: &mut [u8]) -> Result<(), Errno> {
            if cmd == SIOCSIFADDR {
                ifp.if_flags.set(ifp.if_flags.get() | IFF_UP);
            }
            Ok(())
        }

        fn output(
            &self,
            _ifp: &'static Ifnet,
            m: MbufBox,
            _dst: SockaddrView<'_>,
            _rt: Option<&Rtentry>,
            _net: &NetHeld<'_>,
        ) -> Result<(), Errno> {
            lock(&self.sent).push(bytes(&m));
            Ok(())
        }
    }

    /// A test's world: its locks (the timecounter's, the timeout wheel's, the memory's, in that
    /// order), its root thread, the wire, and what the pools had out when it began.
    struct World {
        before: ([u64; 3], [u64; 11]),
        p: &'static Thread<G>,
        wire: &'static Wire,
        _mem: MutexGuard<'static, ()>,
        _wheel: MutexGuard<'static, ()>,
        _tc: MutexGuard<'static, ()>,
    }

    fn setup() -> World {
        let tc = crate::net::wg_noise::tests::setup();
        let wheel = timeout::tests::LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        timeout::startup(100, 10_000, 10_000_000);
        let (mem, p) = testudp::setup();
        timeout::timeout_test_reset();
        G::set_curproc(Some(p));
        // The protocols' input, published once for the process (`ip_init`'s).
        let _ = IPV4_INPUT.set(ipv4_input::<G>);
        let _ = IPV6_INPUT.set(ipv6_input::<G>);
        // wgattach but the cloner's list: made once for the process.
        let _ = WG_GLUE.set(WgGlue::of::<G>());
        wg_pool_init();
        wg_test_reset();
        // What a test before this one deferred and did not wait for.
        grace();

        let wire: &'static Wire = Box::leak(Box::default());
        testinet::iface_with(b"wgw0", OURS, wire);
        World {
            before: out(),
            p,
            wire,
            _mem: mem,
            _wheel: wheel,
            _tc: tc,
        }
    }

    /// `f` under the kernel lock (the cloners' and the requests' context).
    fn klocked<R>(f: impl FnOnce() -> R) -> R {
        hal::sync::klock::kernel_lock();
        let r = f();
        hal::sync::klock::kernel_unlock();
        r
    }

    /// `ifconfig wg<unit> create`.
    fn create(unit: i32) -> &'static WgSoftc {
        assert_eq!(klocked(|| WG_CLONER.create(unit)), Ok(()));
        let ifp = klocked(|| if_unit(&clone_name(b"wg", unit as u32))).expect("created");
        if_put(Some(ifp));
        wg_of(ifp)
    }

    /// `ifconfig wg<unit> destroy`, inside `with_smr_thread`.
    fn destroy(sc: &'static WgSoftc) {
        assert_eq!(klocked(|| WG_CLONER.destroy(&sc.sc_if)), Ok(()));
    }

    /// The interfaces destroyed beside the softnets' and SMR's threads.
    fn destroy_all(scs: &[&'static WgSoftc]) {
        with_smr_thread(|| {
            for sc in scs {
                destroy(sc);
            }
        });
        grace();
    }

    /// The interfaces of a test destroyed at its end, and their threads with the last; `held`,
    /// the test's handles to their peers, go after, so the last handle of each is dropped by this
    /// thread: what one of wg's defers to SMR is never collected on the host. Then every item is
    /// back in its pool.
    fn finish<T>(w: &World, scs: &[&'static WgSoftc], held: T) {
        destroy_all(scs);
        drop(held);
        grace();
        assert_eq!(out(), w.before, "items never given back");
        assert_eq!(WG_SHARED.read().counter, 0);
    }

    /// A request as `ifioctl` calls it: under the kernel lock and the net lock, detached.
    fn req<T: AbiPod>(sc: &'static WgSoftc, cmd: u64, data: &mut T) -> Result<(), Errno> {
        klocked(|| {
            netlock::lock();
            let r = if_ioctl(
                &sc.sc_if,
                cmd,
                hal::user::bytes_of_mut(slice::from_mut(data)),
            );
            netlock::unlock();
            r
        })
    }

    /// `ifconfig wgN up`, or `down`.
    fn set_up(sc: &'static WgSoftc, up: bool) -> Result<(), Errno> {
        let flags = &sc.sc_if.if_flags;
        flags.set(if up {
            flags.get() | IFF_UP
        } else {
            flags.get() & !IFF_UP
        });
        req(sc, SIOCSIFFLAGS, &mut Ifreq::zeroed())
    }

    /// The counter `c` of the interface.
    fn stat(sc: &WgSoftc, c: IfCounters) -> u64 {
        sc.sc_if.if_counters.get().expect("counters")[c as usize].load(Ordering::Relaxed)
    }

    /// Waits up to twenty seconds for `f`.
    fn eventually(what: &str, mut f: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !f() {
            assert!(Instant::now() < deadline, "never: {what}");
            std::thread::sleep(Duration::from_micros(200));
        }
    }

    /// An IPv4 allowed IP.
    fn aip(a: [u8; 4], cidr: i32) -> WgAipIo {
        let mut d = WgAipIo {
            a_af: AF_INET,
            a_cidr: cidr,
            ..WgAipIo::default()
        };
        d.a_addr.addr_bytes[..4].copy_from_slice(&a);
        d
    }

    /// An IPv6 one.
    fn aip6(a: In6Addr, cidr: i32) -> WgAipIo {
        let mut d = WgAipIo {
            a_af: AF_INET6,
            a_cidr: cidr,
            ..WgAipIo::default()
        };
        d.a_addr.set_addr_ipv6(a);
        d
    }

    /// An IPv6 address from its eight 16-bit words.
    fn a6(w: [u16; 8]) -> In6Addr {
        let mut b = [0u8; 16];
        for (b, w) in b.chunks_exact_mut(2).zip(w) {
            b.copy_from_slice(&w.to_be_bytes());
        }
        In6Addr::new(b)
    }

    /// The remote address `a`:`port`.
    fn ep(a: [u8; 4], port: u16) -> WgPeerEndpoint {
        let mut e = WgPeerEndpoint::default();
        e.set_sa_sin(&testudp::sin(a, port));
        e
    }

    /// The remote address [`a`]:`port`.
    fn ep6(a: In6Addr, port: u16) -> WgPeerEndpoint {
        let mut e = WgPeerEndpoint::default();
        e.set_sa_sin6(&testudp::sin6(a, port));
        e
    }

    /// A packet of `b`, contiguous.
    fn packet(b: &[u8]) -> MbufBox {
        if b.is_empty() {
            return testudp::pkt(b);
        }
        m_devget(b, 0).expect("an mbuf")
    }

    /// The whole of a packet's bytes.
    fn bytes(m: &Mbuf) -> Vec<u8> {
        let mut b = std::vec![0u8; m.m_pkthdr().len.get() as usize];
        m_copydata(m, 0, &mut b);
        b
    }

    /// The header of a UDP packet of `len` bytes from `src` to `dst`.
    fn ip_header(src: [u8; 4], dst: [u8; 4], len: usize) -> Vec<u8> {
        let mut h = std::vec![0x45, 0];
        h.extend_from_slice(&(len as u16).to_be_bytes());
        h.extend_from_slice(&[0, 0, 0, 0, 64, 17, 0, 0]);
        h.extend_from_slice(&src);
        h.extend_from_slice(&dst);
        h
    }

    /// The header of an IPv6 UDP packet with `plen` bytes of payload.
    fn ip6_header(src: In6Addr, dst: In6Addr, plen: usize) -> Vec<u8> {
        let mut h = std::vec![0x60, 0, 0, 0];
        h.extend_from_slice(&(plen as u16).to_be_bytes());
        h.extend_from_slice(&[17, 64]);
        h.extend_from_slice(&src.s6_addr);
        h.extend_from_slice(&dst.s6_addr);
        h
    }

    /// An inner IPv4 packet from `src` to `dst` with `data`.
    fn inner(src: [u8; 4], dst: [u8; 4], data: &[u8]) -> Vec<u8> {
        let mut p = ip_header(src, dst, 20 + data.len());
        p.extend_from_slice(data);
        p
    }

    /// The outer datagram that carries `payload` from `src`:`sport` to our `dport`.
    fn datagram(src: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut d = ip_header(src, OURS, 28 + payload.len());
        d.extend_from_slice(&sport.to_be_bytes());
        d.extend_from_slice(&dport.to_be_bytes());
        d.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        d.extend_from_slice(&[0, 0]);
        d.extend_from_slice(payload);
        d
    }

    /// `payload` from `src`:`sport` handed to the interface as its UDP socket does.
    fn deliver(sc: &'static WgSoftc, src: [u8; 4], sport: u16, payload: &[u8]) {
        let d = datagram(src, sport, ALICE_PORT, payload);
        let ip: Ip = pod::at(&d, 0).expect("an IP header");
        let uh: Udphdr = pod::at(&d, 20).expect("a UDP header");
        let r = sc.upcall(packet(&d), Some(&ip), None, &uh, 28, None);
        assert!(r.is_none(), "wg_input consumes the packet");
    }

    /// The same over IPv6, from [`src`]:`sport` to [`dst`].
    fn deliver6(sc: &'static WgSoftc, src: In6Addr, sport: u16, dst: In6Addr, payload: &[u8]) {
        let mut d = ip6_header(src, dst, 8 + payload.len());
        d.extend_from_slice(&sport.to_be_bytes());
        d.extend_from_slice(&ALICE_PORT.to_be_bytes());
        d.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        d.extend_from_slice(&[0, 0]);
        d.extend_from_slice(payload);
        let ip6: Ip6Hdr = pod::at(&d, 0).expect("an IPv6 header");
        let uh: Udphdr = pod::at(&d, 40).expect("a UDP header");
        let r = sc.upcall(packet(&d), None, Some(&ip6), &uh, 48, None);
        assert!(r.is_none(), "wg_input consumes the packet");
    }

    /// `v` in the user's memory at `at`.
    fn put<T: AbiPod>(at: usize, v: &T) {
        UserPtr::<T>::new(at)
            .copyout_slice(slice::from_ref(v))
            .expect("user memory");
    }

    /// A `T` of the user's memory at `at`.
    fn get<T: AbiPod>(at: usize) -> T {
        let mut v: T = zeroed();
        UserPtr::<T>::new(at)
            .copyin_slice(slice::from_mut(&mut v))
            .expect("user memory");
        v
    }

    /// `SIOCSWG` of `iface` and `peers`, their counts filled in.
    fn set(
        sc: &'static WgSoftc,
        iface: WgInterfaceIo,
        peers: &[(WgPeerIo, &[WgAipIo])],
    ) -> Result<(), Errno> {
        let mut at = UBUF;
        put(
            at,
            &WgInterfaceIo {
                i_peers_count: peers.len(),
                ..iface
            },
        );
        at += size_of::<WgInterfaceIo>();
        for (peer, aips) in peers {
            put(
                at,
                &WgPeerIo {
                    p_aips_count: aips.len(),
                    ..*peer
                },
            );
            at += size_of::<WgPeerIo>();
            for a in *aips {
                put(at, a);
                at += size_of::<WgAipIo>();
            }
        }
        req(
            sc,
            SIOCSWG,
            &mut WgDataIo {
                wgd_size: at - UBUF,
                wgd_interface: UBUF,
                ..WgDataIo::default()
            },
        )
    }

    /// `SIOCGWG` with room for `room` bytes: the size it answers.
    fn get_wg(sc: &'static WgSoftc, room: usize) -> usize {
        let mut data = WgDataIo {
            wgd_size: room,
            wgd_interface: UBUF,
            ..WgDataIo::default()
        };
        assert_eq!(req(sc, SIOCGWG, &mut data), Ok(()));
        data.wgd_size
    }

    /// The interface part of `ifconfig wgN wgkey <private> wgport <port>`.
    fn iface(private: &str, port: u16) -> WgInterfaceIo {
        WgInterfaceIo {
            i_flags: WG_INTERFACE_HAS_PRIVATE | WG_INTERFACE_HAS_PORT,
            i_port: port,
            i_private: key(private),
            ..WgInterfaceIo::default()
        }
    }

    /// `wgpeer <public> wgendpoint <e>`.
    fn peer_io(public: &[u8; WG_KEY_LEN], e: WgPeerEndpoint) -> WgPeerIo {
        WgPeerIo {
            p_flags: WG_PEER_HAS_PUBLIC | WG_PEER_HAS_ENDPOINT | WG_PEER_REPLACE_AIPS,
            p_public: *public,
            p_endpoint: e,
            ..WgPeerIo::default()
        }
    }

    /// A peer of `sc` whose public key is `[n; 32]`, with the allowed IPs `aips`.
    fn add_peer(sc: &'static WgSoftc, n: u8, aips: &[WgAipIo]) -> PeerRef {
        let mut w = sc.sc_lock.write();
        let p = wg_peer_create(sc, &mut w, &[n; WG_KEY_LEN]).expect("a peer");
        for a in aips {
            assert_eq!(wg_aip_add(sc, &mut w, &p, a), Ok(()));
        }
        p
    }

    /// Whether `p` is `q`.
    fn same(p: Option<PeerRef>, q: &PeerRef) -> bool {
        p.is_some_and(|p| PoolArc::ptr_eq(&p, q))
    }

    /// The peer the address `a` belongs to.
    fn lookup(sc: &WgSoftc, a: [u8; 4]) -> Option<PeerRef> {
        wg_aip_lookup(&sc.sc_aip4, &a, &smr::read()).map(SmrRef::arc)
    }

    /// The same over IPv6.
    fn lookup6(sc: &WgSoftc, a: In6Addr) -> Option<PeerRef> {
        wg_aip_lookup(&sc.sc_aip6, &a.s6_addr, &smr::read()).map(SmrRef::arc)
    }

    /// wg0, Alice, and wg1, Bob, each the other's only peer, with the allowed IPs `aips0` (of
    /// Bob on wg0) and `aips1`: the interfaces and Bob on wg0, Alice on wg1.
    fn pair(
        aips0: &[WgAipIo],
        aips1: &[WgAipIo],
    ) -> (&'static WgSoftc, PeerRef, &'static WgSoftc, PeerRef) {
        let (sc0, sc1) = (create(0), create(1));
        let bob = peer_io(&key(BOB_PUBLIC), ep(BOB_AT, BOB_PORT));
        let alice = peer_io(&key(ALICE_PUBLIC), ep(ALICE_AT, ALICE_PORT));
        assert_eq!(
            set(sc0, iface(ALICE_PRIVATE, ALICE_PORT), &[(bob, aips0)]),
            Ok(())
        );
        assert_eq!(
            set(sc1, iface(BOB_PRIVATE, BOB_PORT), &[(alice, aips1)]),
            Ok(())
        );
        let bob0 = wg_peer_lookup(sc0, &key(BOB_PUBLIC)).expect("bob on wg0");
        let alice1 = wg_peer_lookup(sc1, &key(ALICE_PUBLIC)).expect("alice on wg1");
        (sc0, bob0, sc1, alice1)
    }

    /// A handshake between the two peers without a message: `i` on `sci` the initiator.
    fn shake(sci: &WgSoftc, i: &PeerRef, scr: &WgSoftc, r: &PeerRef) {
        // Past the replay (TAI64N) and flood checks of an earlier one.
        advance_uptime(2 * crate::net::wg_noise::REJECT_INTERVAL);
        let mut s_idx = 0;
        let (mut ue, mut es, mut ets) = ([0; 32], [0; 48], [0; 28]);
        noise_create_initiation(sci, i, &mut s_idx, &mut ue, &mut es, &mut ets)
            .expect("initiation");
        let peer = noise_consume_initiation(scr, s_idx, &ue, &es, &ets).expect("consume");
        assert!(PoolArc::ptr_eq(&peer, r));
        let (mut rs, mut rr, mut rue, mut en) = (0, 0, [0; 32], [0; 16]);
        noise_create_response::<WgSoftc>(r, &mut rs, &mut rr, &mut rue, &mut en).expect("response");
        noise_remote_begin_session(scr, &r.p_remote).expect("responder keys");
        noise_consume_response::<WgSoftc>(i, rs, rr, &rue, &en).expect("consume response");
        noise_remote_begin_session(sci, &i.p_remote).expect("initiator keys");
    }

    /// Whether the peer has a next and a current key pair.
    fn sessions(peer: &WgPeer) -> (bool, bool) {
        let [next, current, _] = noise_remote_test_roles(&peer.p_remote);
        (next, current)
    }

    /// The packets done on `q`, taken as the softnet's task does, once there are `n`.
    fn done(q: &CryptQueue, n: u32) -> Vec<MbufBox> {
        eventually("the packets are done", || mq_len(&q.outq) >= n);
        let mut ml = mq_delist(&q.outq);
        let mut v = Vec::new();
        while let Some(m) = ml_dequeue(&mut ml) {
            q.done();
            v.push(m);
        }
        v
    }

    /// The data message that carries `p` from `peer` of `sc`: staged, encrypted, not sent. (A
    /// session just confirmed sends a keepalive of its own, which may be before it.)
    fn seal(sc: &WgSoftc, peer: &PeerRef, p: &[u8]) -> Vec<u8> {
        assert!(!mq_push(&peer.p_stage_queue, packet(p)));
        wg_queue_out(sc, peer, true);
        let len = WG_KEEPALIVE_LEN + wg_pkt_with_padding(p.len());
        loop {
            for m in done(&peer.p_encap_queue, 1) {
                if m.m_pkthdr().len.get() as usize == len {
                    return bytes(&m);
                }
            }
        }
    }

    /// An initiation from `peer` of `sc` as `wg_send_initiation` makes it, not sent.
    fn initiation(sc: &WgSoftc, peer: &PeerRef) -> WgPktInitiation {
        let mut pkt: WgPktInitiation = zeroed();
        noise_create_initiation(
            sc,
            peer,
            &mut pkt.s_idx,
            &mut pkt.ue,
            &mut pkt.es,
            &mut pkt.ets,
        )
        .expect("initiation");
        pkt.t = WG_PKT_INITIATION;
        CookieMacs {
            mac1: pkt.mac1,
            mac2: pkt.mac2,
        } = wg_macs(peer, &pkt);
        pkt
    }

    /// Whether nothing waits for the handshake threads and none has a message in hand.
    fn handshakes_done(sc: &WgSoftc) {
        eventually("the handshake queue empties", || {
            sc.sc_handshake_len.load(Ordering::Relaxed) == 0
        });
        let tqs = sc.sc_handshake_queue.lock().tqs.clone().expect("queues");
        taskq_barrier(&tqs.handshake);
    }

    /// What the pools have out: peers, allowed IPs, rate limiter entries; mbufs, tags, shared
    /// clusters and each cluster pool's.
    fn out() -> ([u64; 3], [u64; 11]) {
        (
            [WG_PEER_POOL.nout(), WG_AIP_POOL.nout(), ratelimit_nout()],
            crate::net::mbuf::tests::items_out(),
        )
    }

    /// Stops the crypt queue `q`: its drainer is busy, as far as a push and its task see.
    fn freeze(q: &CryptQueue, on: bool) {
        q.inq.lock().draining = on;
    }

    /// xorshift64*: the property tests' numbers, the same in every run.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    #[test]
    fn ioctl_numbers_layouts_and_the_log_s_addresses() {
        // _IOWR('i', 210, struct wg_data_io): IOC_INOUT, 32 bytes.
        assert_eq!(SIOCSWG, 0xc020_69d2);
        assert_eq!(SIOCGWG, 0xc020_69d3);
        assert_eq!(size_of::<WgDataIo>(), 32);
        assert_eq!(size_of::<WgInterfaceIo>(), 80);
        assert_eq!(offset_of!(WgInterfaceIo, i_port), 2);
        assert_eq!(offset_of!(WgInterfaceIo, i_peers_count), 72);
        assert_eq!(size_of::<WgPeerIo>(), 208);
        assert_eq!(offset_of!(WgPeerIo, p_endpoint), 76);
        assert_eq!(offset_of!(WgPeerIo, p_txbytes), 104);
        assert_eq!(offset_of!(WgPeerIo, p_last_handshake), 120);
        assert_eq!(offset_of!(WgPeerIo, p_description), 136);
        assert_eq!(offset_of!(WgPeerIo, p_aips_count), 200);
        assert_eq!(size_of::<WgAipIo>(), 24);
        assert_eq!(offset_of!(WgAipIo, a_addr), 8);
        assert_eq!(WG_PKT_INITIATION.to_ne_bytes(), [1, 0, 0, 0]);
        assert_eq!(WG_PKT_DATA.to_ne_bytes(), [4, 0, 0, 0]);
        for (n, padded) in [(0, 0), (1, 16), (16, 16), (1420, 1424)] {
            assert_eq!(wg_pkt_with_padding(n), padded);
        }
        assert_eq!(MAX_TIMER_HANDSHAKES, 18);

        let mut odd = WgPeerEndpoint::default();
        odd.sa_bytes[..4].copy_from_slice(&[4, 99, 0xab, 0xcd]);
        for (e, text) in [
            (ep(BOB_AT, 51820), "10.9.210.2"),
            (
                ep6(a6([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]), 51820),
                "2001:db8::1",
            ),
            (WgPeerEndpoint::default(), "bad sa"),
            (odd, "99 abcd"),
        ] {
            assert_eq!(std::format!("{}", SaNtop(e)), text);
        }
    }

    #[test]
    fn the_endpoint_in_the_tag_is_the_c_s_two_unions() {
        // union wg_remote is a sockaddr_in6 (28 bytes) and union wg_local an in6_pktinfo (20).
        assert_eq!(size_of::<WgPeerEndpoint>(), 28);
        assert_eq!(size_of::<WgLocal>(), 20);
        assert_eq!(size_of::<WgEndpoint>(), 48);
        assert_eq!(size_of::<In6Pktinfo>(), 20);
        let one = a6([0xfd00, 0, 0, 0, 0, 0, 0, 1]);

        let l = WgLocal::of_in6(&one);
        assert_eq!(l.l_pktinfo6().expect("an address")[..16], one.s6_addr);
        assert_eq!(l.l_pktinfo6().expect("an address")[16..], [0; 4]);
        assert_eq!(l.l_in(), Some(&[0xfd, 0, 0, 0][..]), "the first four bytes");
        let l = WgLocal::of_in(InAddr {
            s_addr: u32::from_ne_bytes(OURS),
        });
        assert_eq!(l.l_in(), Some(&OURS[..]));
        assert_eq!(WgLocal::default().l_in(), None);
        assert_eq!(WgLocal::default().l_pktinfo6(), None);

        // Through the tag, and written again in one that is there already.
        let _w = setup();
        let mut m = packet(b"x");
        for e in [
            WgEndpoint {
                e_remote: ep6(one, 1),
                e_local: WgLocal::of_in6(&one),
            },
            WgEndpoint {
                e_remote: ep(BOB_AT, 2),
                e_local: l,
            },
        ] {
            assert!(wg_tag_set(&mut m, &e));
            assert_eq!(wg_tag_endpoint(&m), e);
        }
    }

    #[test]
    fn allowed_ips_route_to_their_peer() {
        let w = setup();
        let sc = create(0);
        let pa = add_peer(sc, 1, &[aip([10, 77, 0, 2], 32), aip([10, 0, 0, 0], 8)]);
        let pb = add_peer(sc, 2, &[aip([10, 77, 0, 0], 16)]);
        assert_eq!(sc.sc_peer_num.load(Ordering::Relaxed), 2);
        assert!(same(wg_peer_lookup(sc, &[1; WG_KEY_LEN]), &pa));
        assert!(same(wg_peer_lookup(sc, &[2; WG_KEY_LEN]), &pb));
        assert!(wg_peer_lookup(sc, &[3; WG_KEY_LEN]).is_none());

        // The longest prefix wins.
        assert!(same(lookup(sc, [10, 77, 0, 2]), &pa));
        assert!(same(lookup(sc, [10, 77, 0, 3]), &pb));
        assert!(same(lookup(sc, [10, 1, 2, 3]), &pa));
        assert!(lookup(sc, [192, 168, 0, 1]).is_none());
        assert_eq!(sc.sc_aip_num.load(Ordering::Relaxed), 3);

        let net = a6([0xfd77, 0, 0, 0, 0, 0, 0, 0]);
        let host = a6([0xfd77, 0, 0, 0, 0, 0, 0, 2]);
        {
            let mut w = sc.sc_lock.write();
            let w = &mut w;
            // What an address may have for a length, and for a family (a negative one is past
            // every bound, as the C's unsigned comparison has it).
            for (d, e) in [
                (aip(TA, 33), Errno::EINVAL),
                (aip(TA, -1), Errno::EINVAL),
                (aip6(host, 129), Errno::EINVAL),
                (
                    WgAipIo {
                        a_af: 99,
                        ..aip(TA, 32)
                    },
                    Errno::EAFNOSUPPORT,
                ),
            ] {
                assert_eq!(wg_aip_add(sc, w, &pa, &d), Err(e), "{d:?}");
            }

            // Another's, nobody's, and one's own.
            let d = aip([10, 77, 0, 0], 16);
            assert_eq!(wg_aip_remove(sc, w, &pa, &d), Err(Errno::EXDEV));
            assert_eq!(wg_aip_remove(sc, w, &pb, &d), Ok(()));
            assert_eq!(wg_aip_remove(sc, w, &pb, &d), Err(Errno::ENOENT));
            assert_eq!(sc.sc_aip_num.load(Ordering::Relaxed), 2);

            // One another peer has moves; one's own again is nothing.
            for _ in 0..2 {
                assert_eq!(wg_aip_add(sc, w, &pb, &aip([10, 0, 0, 0], 8)), Ok(()));
            }
            assert_eq!(sc.sc_aip_num.load(Ordering::Relaxed), 2);
            assert_eq!(pa.p_aips.iter(&*w).count(), 1);
            assert_eq!(pb.p_aips.iter(&*w).count(), 1);

            // IPv6 has a tree of its own.
            for (p, d) in [
                (&pa, aip6(net, 32)),
                (&pb, aip6(host, 128)),
                (&pa, aip6(a6([0; 8]), 0)),
            ] {
                assert_eq!(wg_aip_add(sc, w, p, &d), Ok(()));
            }
        }
        assert!(same(lookup(sc, [10, 1, 2, 3]), &pb));
        assert!(same(lookup6(sc, host), &pb));
        assert!(same(lookup6(sc, net), &pa));
        assert!(same(lookup6(sc, a6([0x2001, 0, 0, 0, 0, 0, 0, 1])), &pa));
        assert!(lookup(sc, [0xfd, 0x77, 0, 0]).is_none());

        // Without memory for the item, or for a table of the tree: ENOBUFS, and nothing of it.
        grace();
        let held = out();
        for pool in ["wgaip", "art_table"] {
            let mut w = sc.sc_lock.write();
            testutil::fail_pool(pool, 1);
            let r = wg_aip_add(sc, &mut w, &pa, &aip([172, 16, 5, 0], 24));
            testutil::fail_pool(pool, 0);
            assert_eq!(r, Err(Errno::ENOBUFS), "{pool}");
        }
        grace();
        assert_eq!(out(), held);

        finish(&w, &[sc], (pa, pb));
    }

    #[test]
    fn peer_endpoints_keep_their_family() {
        let w = setup();
        let sc = create(0);
        let p = add_peer(sc, 1, &[]);
        assert_eq!(wg_peer_get_sockaddr(&p), None);
        assert!(!p.has_endpoint());

        let one = a6([0xfd00, 0, 0, 0, 0, 0, 0, 1]);
        let heard = WgEndpoint {
            e_remote: ep(BOB_AT, 1),
            e_local: WgLocal::of_in(InAddr { s_addr: 1 }),
        };
        for e in [ep6(one, 51820), ep(BOB_AT, 51820)] {
            wg_peer_set_endpoint_from_tag(&p, &heard);
            assert_eq!(wg_peer_get_endpoint(&p), heard);
            wg_peer_set_sockaddr(&p, &e);
            assert_eq!(wg_peer_get_sockaddr(&p), Some(e));
            assert!(p.has_endpoint());
            // A new remote forgets the local address.
            assert_eq!(wg_peer_get_endpoint(&p).e_local, WgLocal::default());
        }
        wg_peer_set_endpoint_from_tag(&p, &heard);
        wg_peer_clear_src(&p);
        assert_eq!(wg_peer_get_endpoint(&p).e_local, WgLocal::default());
        assert_eq!(wg_peer_get_endpoint(&p).e_remote, heard.e_remote);

        finish(&w, &[sc], p);
    }

    #[test]
    fn wg_send_needs_a_socket_of_the_family() {
        let w = setup();
        let sc = create(0);
        let one = a6([0xfd00, 0, 0, 0, 0, 0, 0, 1]);
        for (e_remote, e_local, e) in [
            (ep6(one, 1), WgLocal::default(), Errno::ENOTCONN),
            (ep6(one, 1), WgLocal::of_in6(&one), Errno::ENOTCONN),
            (ep(BOB_AT, 1), WgLocal::default(), Errno::ENOTCONN),
            (
                WgPeerEndpoint::default(),
                WgLocal::default(),
                Errno::EAFNOSUPPORT,
            ),
        ] {
            let d = WgDest::new(WgEndpoint { e_remote, e_local });
            assert_eq!(wg_send(sc, &d, packet(b"x")), Err(e));
        }
        finish(&w, &[sc], ());
    }

    #[test]
    fn siocswg_and_siocgwg_round_trip() {
        let w = setup();
        let sc = create(0);
        let e6 = ep6(a6([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2]), 51820);
        let aips = [
            aip([10, 77, 0, 2], 32),
            aip([10, 88, 0, 0], 16),
            aip6(a6([0xfd77, 0, 0, 0, 0, 0, 0, 2]), 128),
        ];
        let mut bob = WgPeerIo {
            p_psk: [7; WG_KEY_LEN],
            p_pka: 25,
            ..peer_io(&key(BOB_PUBLIC), ep(BOB_AT, 51820))
        };
        bob.p_flags |= WG_PEER_HAS_PSK | WG_PEER_HAS_PKA | WG_PEER_SET_DESCRIPTION;
        // Without its NUL: cut at the structure's end (row 678).
        bob.p_description = [b'd'; IFDESCRSIZE];
        let bare = WgPeerIo {
            p_endpoint: e6,
            ..peer_io(&[9; WG_KEY_LEN], e6)
        };
        let i = WgInterfaceIo {
            i_rtable: 0,
            ..iface(ALICE_PRIVATE, 51820)
        };
        assert_eq!(set(sc, i, &[(bob, &aips), (bare, &[])]), Ok(()));

        // ifconfig asks for the size first, with none.
        let want = size_of::<WgInterfaceIo>() + 2 * size_of::<WgPeerIo>() + 3 * 24;
        assert_eq!(get_wg(sc, 0), want);
        // Short of one byte: the size and nothing else.
        put(UBUF, &[0xaau8; 64]);
        assert_eq!(get_wg(sc, want - 1), want);
        assert_eq!(get::<[u8; 64]>(UBUF), [0xaa; 64]);

        assert_eq!(get_wg(sc, want), want);
        let i: WgInterfaceIo = get(UBUF);
        assert_eq!(
            i.i_flags,
            WG_INTERFACE_HAS_PORT | WG_INTERFACE_HAS_PUBLIC | WG_INTERFACE_HAS_PRIVATE
        );
        assert_eq!((i.i_port, i.i_peers_count), (51820, 2));
        assert_eq!(i.i_public, key(ALICE_PUBLIC), "of the private key");
        let mut clamped = key(ALICE_PRIVATE);
        crypto::dh::curve25519::curve25519_clamp_secret(&mut clamped);
        assert_eq!(i.i_private, clamped);

        let mut at = UBUF + size_of::<WgInterfaceIo>();
        let p: WgPeerIo = get(at);
        assert_eq!(
            p.p_flags,
            WG_PEER_HAS_PUBLIC | WG_PEER_HAS_PSK | WG_PEER_HAS_PKA | WG_PEER_HAS_ENDPOINT
        );
        assert_eq!(p.p_protocol_version, 1);
        assert_eq!(p.p_public, key(BOB_PUBLIC));
        assert_eq!(p.p_psk, [7; WG_KEY_LEN]);
        assert_eq!(p.p_pka, 25);
        assert_eq!(p.p_endpoint, ep(BOB_AT, 51820));
        assert_eq!(p.p_description[..IFDESCRSIZE - 1], [b'd'; IFDESCRSIZE - 1]);
        assert_eq!(p.p_description[IFDESCRSIZE - 1], 0);
        assert_eq!(p.p_aips_count, 3);
        at += size_of::<WgPeerIo>();
        let got: [WgAipIo; 3] = core::array::from_fn(|i| get(at + i * 24));
        for a in &aips {
            assert!(got.contains(a), "{a:?}");
        }
        at += 3 * 24;
        // Nothing of the first peer is left in the second's answer.
        let p: WgPeerIo = get(at);
        assert_eq!(p.p_flags, WG_PEER_HAS_PUBLIC | WG_PEER_HAS_ENDPOINT);
        assert_eq!(p.p_public, [9; WG_KEY_LEN]);
        assert_eq!((p.p_psk, p.p_pka, p.p_aips_count), ([0; 32], 0, 0));
        assert_eq!(p.p_endpoint, e6);
        assert_eq!(p.p_description, [0; IFDESCRSIZE]);

        // Without privilege: the port, and no set.
        as_user(w.p, || {
            assert_eq!(get_wg(sc, 0), size_of::<WgInterfaceIo>());
            assert_eq!(get_wg(sc, want), size_of::<WgInterfaceIo>());
            let i: WgInterfaceIo = get(UBUF);
            assert_eq!((i.i_flags, i.i_port), (WG_INTERFACE_HAS_PORT, 51820));
            assert_eq!((i.i_public, i.i_private), ([0; 32], [0; 32]));
            assert_eq!(
                set(sc, iface(BOB_PRIVATE, 1), &[]),
                Err(Errno::EPERM),
                "SIOCSWG is the superuser's"
            );
        });
        assert_eq!(sc.sc_conf.get(&sc.sc_lock.read()).port, 51820u16.to_be());

        // Our own public key is never a peer; one from the future is refused; one to update or
        // to remove is not made; and a peer without its key is passed over.
        let n = || sc.sc_peer_num.load(Ordering::Relaxed);
        let none = WgInterfaceIo::default();
        let flags = |p_flags, public| WgPeerIo {
            p_flags: WG_PEER_HAS_PUBLIC | p_flags,
            p_public: public,
            ..WgPeerIo::default()
        };
        assert_eq!(set(sc, none, &[(flags(0, key(ALICE_PUBLIC)), &[])]), Ok(()));
        assert_eq!(
            set(sc, none, &[(flags(WG_PEER_UPDATE, [5; 32]), &[])]),
            Ok(())
        );
        assert_eq!(
            set(sc, none, &[(flags(WG_PEER_REMOVE, [5; 32]), &[])]),
            Ok(())
        );
        assert_eq!(set(sc, none, &[(WgPeerIo::default(), &[])]), Ok(()));
        let future = WgPeerIo {
            p_protocol_version: 2,
            ..flags(0, [5; 32])
        };
        assert_eq!(set(sc, none, &[(future, &[])]), Err(Errno::EPFNOSUPPORT));
        assert_eq!(n(), 2);

        with_smr_thread(|| {
            // A peer removed, then all of them, in requests that make another.
            let one = [(flags(WG_PEER_REMOVE, [9; 32]), &[][..])];
            assert_eq!(set(sc, none, &one), Ok(()));
            assert_eq!(n(), 1);
            let replace = WgInterfaceIo {
                i_flags: WG_INTERFACE_REPLACE_PEERS,
                ..none
            };
            assert_eq!(set(sc, replace, &[(flags(0, [6; 32]), &[])]), Ok(()));
            assert_eq!((n(), sc.sc_aip_num.load(Ordering::Relaxed)), (1, 0));
            // The private key of a peer: the peer goes.
            assert_eq!(set(sc, none, &[(flags(0, key(BOB_PUBLIC)), &[])]), Ok(()));
            assert_eq!(n(), 2);
            assert_eq!(set(sc, iface(BOB_PRIVATE, 51820), &[]), Ok(()));
            assert_eq!(n(), 1);
            assert!(wg_peer_lookup(sc, &key(BOB_PUBLIC)).is_none());
        });
        finish(&w, &[sc], ());
    }

    #[test]
    fn a_request_whose_counts_run_past_its_memory_stops_there() {
        let w = setup();
        let sc = create(0);
        let end = testutil::USER_BASE + testutil::USER_LEN;
        let at = end - size_of::<WgInterfaceIo>() - size_of::<WgPeerIo>() - 2 * 24;
        let ask = |peers, aips| {
            put(
                at,
                &WgInterfaceIo {
                    i_peers_count: peers,
                    ..WgInterfaceIo::default()
                },
            );
            put(
                at + size_of::<WgInterfaceIo>(),
                &WgPeerIo {
                    p_aips_count: aips,
                    ..peer_io(&[3; WG_KEY_LEN], ep(BOB_AT, 1))
                },
            );
            put(end - 48, &aip([10, 1, 0, 0], 16));
            put(end - 24, &aip([10, 2, 0, 0], 16));
            let mut data = WgDataIo {
                wgd_size: 0,
                wgd_interface: at,
                ..WgDataIo::default()
            };
            req(sc, SIOCSWG, &mut data)
        };
        let n = || {
            (
                sc.sc_peer_num.load(Ordering::Relaxed),
                sc.sc_aip_num.load(Ordering::Relaxed),
            )
        };
        // The third allowed IP, or the second peer, is outside: what was before it stays, whole.
        assert_eq!(ask(1, usize::MAX), Err(Errno::EFAULT));
        assert_eq!(n(), (1, 2));
        assert_eq!(ask(2, 2), Err(Errno::EFAULT));
        assert_eq!(n(), (1, 2));
        // An address that wraps past the end of the space is no address either.
        assert_eq!(ask(usize::MAX, usize::MAX / 24), Err(Errno::EFAULT));
        assert_eq!(n(), (1, 2));
        assert_eq!(ask(1, 2), Ok(()));
        // The interface's own part outside.
        let mut data = WgDataIo {
            wgd_interface: end - 8,
            ..WgDataIo::default()
        };
        assert_eq!(req(sc, SIOCSWG, &mut data), Err(Errno::EFAULT));
        data.wgd_size = 4096;
        assert_eq!(req(sc, SIOCGWG, &mut data), Err(Errno::EFAULT));
        // Nothing is left locked.
        assert!(sc.sc_lock.try_write().is_some());
        finish(&w, &[sc], ());
    }

    #[test]
    fn an_interface_is_made_goes_up_and_down_and_answers_its_requests() {
        let w = setup();
        let sc = create(0);
        let ifp = &sc.sc_if;
        assert_eq!(&ifp.if_xname.get()[..4], b"wg0\0");
        assert_eq!(ifp.if_type.get(), IFT_WIREGUARD);
        assert_eq!(ifp.if_mtu.get(), 1420);
        assert_eq!(
            ifp.if_flags.get(),
            IFF_BROADCAST | IFF_MULTICAST | IFF_NOARP
        );
        assert_eq!(ifp.if_xflags.get(), IFXF_CLONED | IFXF_MPSAFE);

        let mut ifr = Ifreq::zeroed();
        for (mtu, r) in [
            (0, Err(Errno::EINVAL)),
            (-1, Err(Errno::EINVAL)),
            (9001, Err(Errno::EINVAL)),
            (9000, Ok(())),
            (1400, Ok(())),
        ] {
            ifr.set_ifr_mtu(mtu);
            assert_eq!(req(sc, SIOCSIFMTU, &mut ifr), r, "{mtu}");
        }
        assert_eq!(ifp.if_mtu.get(), 1400);
        assert_eq!(req(sc, SIOCGIFMTU, &mut ifr), Err(Errno::ENOTTY));
        assert_eq!(req(sc, SIOCADDMULTI, &mut ifr), Ok(()));

        // Up binds two sockets on one port the system chose; down closes them.
        for _ in 0..2 {
            assert_eq!(set_up(sc, true), Ok(()));
            assert_eq!(set_up(sc, true), Ok(()), "up already");
            assert_ne!(ifp.if_flags.get() & IFF_RUNNING, 0);
            assert_ne!(sc.sc_conf.get(&sc.sc_lock.read()).port, 0);
            {
                let so = sc.sc_so.read();
                assert!(so.so4.is_some() && so.so6.is_some());
            }
            assert_eq!(set_up(sc, false), Ok(()));
            assert_eq!(set_up(sc, false), Ok(()), "down already");
            assert_eq!(ifp.if_flags.get() & IFF_RUNNING, 0);
            let so = sc.sc_so.read();
            assert!(so.so4.is_none() && so.so6.is_none());
        }

        // A port another interface has: the request fails, and the interface keeps its own.
        let other = create(1);
        assert_eq!(set_up(sc, true), Ok(()));
        assert_eq!(set_up(other, true), Ok(()));
        let port = |sc: &WgSoftc| u16::from_be(sc.sc_conf.get(&sc.sc_lock.read()).port);
        let (mine, taken) = (port(sc), port(other));
        assert_ne!(mine, taken);
        let i = WgInterfaceIo {
            i_flags: WG_INTERFACE_HAS_PORT,
            i_port: taken,
            ..WgInterfaceIo::default()
        };
        assert_eq!(set(sc, i, &[]), Err(Errno::EADDRINUSE));
        assert_eq!(port(sc), mine);
        // Down, it is only written, and refused when the interface goes up, which it does not.
        assert_eq!(set_up(sc, false), Ok(()));
        assert_eq!(set(sc, i, &[]), Ok(()));
        assert_eq!(set_up(sc, true), Err(Errno::EADDRINUSE));
        assert_eq!(ifp.if_flags.get() & IFF_RUNNING, 0);
        finish(&w, &[sc, other], ());
    }

    #[test]
    fn a_peer_s_packets_come_out_as_they_went_in() {
        let w = setup();
        let (v6a, v6b) = (
            a6([0xfd77, 0, 0, 0, 0, 0, 0, 1]),
            a6([0xfd77, 0, 0, 0, 0, 0, 0, 2]),
        );
        let (sc0, bob0, sc1, alice1) = pair(
            &[aip(TB, 32), aip6(v6b, 128)],
            &[aip(TA, 32), aip6(v6a, 128)],
        );

        // An initiation whose MAC is not ours is nothing to anybody.
        let mut bad = initiation(sc0, &bob0);
        bad.mac1[0] ^= 1;
        deliver(sc1, ALICE_AT, ALICE_PORT, bytes_of(slice::from_ref(&bad)));
        handshakes_done(sc1);
        assert_eq!(sessions(&alice1), (false, false));
        assert_eq!(alice1.p_counters_rx.load(Ordering::Relaxed), 0);
        // The right one makes the responder's keys, which the first data message confirms.
        advance_uptime(2 * crate::net::wg_noise::REJECT_INTERVAL);
        let good = initiation(sc0, &bob0);
        deliver(sc1, ALICE_AT, ALICE_PORT, bytes_of(slice::from_ref(&good)));
        handshakes_done(sc1);
        assert_eq!(sessions(&alice1), (true, false));
        assert_eq!(alice1.p_counters_rx.load(Ordering::Relaxed), 148);
        assert!(alice1.p_timers.t_zero_key_material.pending());

        shake(sc0, &bob0, sc1, &alice1);
        assert_eq!(sessions(&bob0), (false, true));
        assert_eq!(sessions(&alice1).0, true);

        let mut v6 = ip6_header(v6a, v6b, 5);
        v6.extend_from_slice(b"hello");
        let long = inner(TA, TB, &[0x5a; 1400]);
        let rx = alice1.p_counters_rx.load(Ordering::Relaxed);
        let mut sealed = 0;
        for (n, p) in [&inner(TA, TB, b"ping")[..], &v6, &long, &[]]
            .into_iter()
            .enumerate()
        {
            let msg = seal(sc0, &bob0, p);
            assert_eq!(msg.len(), 32 + wg_pkt_with_padding(p.len()));
            assert_eq!(msg[..4], [4, 0, 0, 0]);
            assert_eq!(msg[8..16], (n as u64).to_le_bytes(), "the nonce");
            if p.len() > 20 {
                assert!(!msg.windows(20).any(|w| w == &p[..20]), "in the clear");
            }
            sealed += msg.len() as u64;

            deliver(sc1, ALICE_AT, ALICE_PORT, &msg);
            let got = done(&alice1.p_decap_queue, 1);
            assert_eq!(bytes(&got[0]), p);
            if !p.is_empty() {
                let ph = got[0].m_pkthdr();
                assert_eq!(ph.ph_ifidx.get(), sc1.sc_if.if_index.get());
                assert_eq!(
                    ph.ph_family.get(),
                    if p[0] >> 4 == 4 { AF_INET } else { AF_INET6 }
                );
            }
        }
        assert_eq!(sessions(&alice1), (false, true), "confirmed");
        assert_eq!(bob0.p_counters_tx.load(Ordering::Relaxed), sealed);
        assert_eq!(alice1.p_counters_rx.load(Ordering::Relaxed), rx + sealed);
        assert_eq!(stat(sc1, IfCounters::IfcIpackets), 4);
        assert_eq!(
            stat(sc1, IfCounters::IfcIbytes),
            (32 + 48 + 1424) as u64,
            "with their padding"
        );
        assert_eq!(stat(sc1, IfCounters::IfcIerrors), 0);
        // The answer the other way: the initiator reads it with its current keys.
        let msg = seal(sc1, &alice1, &inner(TB, TA, b"pong"));
        deliver(sc0, BOB_AT, BOB_PORT, &msg);
        assert_eq!(
            bytes(&done(&bob0.p_decap_queue, 1)[0]),
            inner(TB, TA, b"pong")
        );

        // A packet kept by its sender (a socket's, until it is acknowledged) is not touched.
        let mut kept = packet(&inner(TA, TB, &[0x33; 1000]));
        let twin = m_copym(&mut kept, 0, M_COPYALL, M_WAIT);
        assert!(!mq_push(&bob0.p_stage_queue, twin.expect("a copy")));
        wg_queue_out(sc0, &bob0, true);
        let msg = bytes(&done(&bob0.p_encap_queue, 1)[0]);
        assert_eq!(bytes(&kept), inner(TA, TB, &[0x33; 1000]));
        // Nor is a datagram whose cluster another mbuf shares, decrypted in a copy.
        let mut d = packet(&datagram(ALICE_AT, ALICE_PORT, BOB_PORT, &msg));
        let twin = m_copym(&mut d, 0, M_COPYALL, M_WAIT);
        let ip: Ip = pod::at(d.data(), 0).expect("an IP header");
        let uh: Udphdr = pod::at(d.data(), 20).expect("a UDP header");
        wg_input(sc1, twin.expect("a copy"), Some(&ip), None, uh.uh_sport, 28);
        let got = done(&alice1.p_decap_queue, 1);
        assert_eq!(bytes(&got[0]), bytes(&kept));
        assert_eq!(bytes(&d)[28..], msg);

        finish(&w, &[sc0, sc1], (got, d, kept, bob0, alice1));
    }

    /// A datagram the host tests' wire was given, as it reaches the other interface: from
    /// `src`, for us, without the checksum the other addresses were in.
    fn relay(sent: &[u8], src: [u8; 4]) {
        let mut d = sent.to_vec();
        assert_eq!(d[12..16], OURS);
        d[12..16].copy_from_slice(&src);
        d[16..20].copy_from_slice(&OURS);
        d[26..28].fill(0);
        testudp::input(packet(&d), 20, i32::from(AF_INET));
    }

    /// Relays what is on the wire between the two interfaces until `f`; the messages' types, in
    /// order.
    fn relay_until(w: &World, what: &str, mut f: impl FnMut() -> bool) -> Vec<u8> {
        let mut types = Vec::new();
        eventually(what, || {
            let sent = core::mem::take(&mut *lock(&w.wire.sent));
            for d in sent {
                types.push(d[28]);
                let src = if d[16..20] == BOB_AT {
                    ALICE_AT
                } else {
                    assert_eq!(d[16..20], ALICE_AT);
                    BOB_AT
                };
                relay(&d, src);
            }
            f()
        });
        types
    }

    #[test]
    fn a_tunnel_over_its_sockets() {
        let w = setup();
        let (sc0, bob0, sc1, alice1) = pair(&[aip(TB, 32)], &[aip(TA, 32)]);
        // wg1 does not know where Alice is until she speaks.
        wg_peer_set_sockaddr(&alice1, &WgPeerEndpoint::default());
        assert_eq!(set_up(sc0, true), Ok(()));
        assert_eq!(set_up(sc1, true), Ok(()));
        // The uptime is under REKEY_TIMEOUT.
        wg_timers_event_reset_handshake_last_sent(&bob0.p_timers);

        with_smr_thread(|| {
            let total = || IPCOUNTERS.read()[IpstatCounters::IpsTotal as usize];
            let before = total();
            // One packet: the handshake first, then it.
            let r = wg_output(sc0, &sc0.sc_if, packet(&inner(TA, TB, b"through")), AF_INET);
            assert_eq!(r, Ok(()));
            // IPv4 has it, which the wire's own datagrams never go to here. Not by the keepalive
            // that a received packet arms: wg1's empty answer to a new session may disarm it.
            let types = relay_until(&w, "the packet arrives", || total() > before);
            assert_eq!(stat(sc1, IfCounters::IfcIpackets), 1);
            assert_eq!(types[..3], [1, 2, 4], "initiation, response, data");
            assert_eq!(
                wg_peer_get_sockaddr(&alice1),
                Some(ep(ALICE_AT, ALICE_PORT))
            );

            // And back, on the session there is.
            let r = wg_output(sc1, &sc1.sc_if, packet(&inner(TB, TA, b"back")), AF_INET);
            assert_eq!(r, Ok(()));
            let types = relay_until(&w, "the answer arrives", || {
                bob0.p_timers.t_send_keepalive.pending()
            });
            assert!(types.iter().all(|&t| t == 4), "{types:?}");
            for (p, sc) in [(&bob0, sc0), (&alice1, sc1)] {
                assert_eq!(sessions(p), (false, true));
                assert_ne!(wg_timers_get_last_handshake(&p.p_timers), Timespec::ZERO);
                assert!(!p.p_timers.t_retry_handshake.pending());
                assert_eq!(stat(sc, IfCounters::IfcIerrors), 0);
                assert_eq!(stat(sc, IfCounters::IfcOerrors), 0);
            }

            // Down: the sessions end and nothing is pending; a packet asks for another later.
            assert_eq!(set_up(sc0, false), Ok(()));
            assert_eq!(sessions(&bob0), (false, false));
            assert!(bob0.p_timers.all().iter().all(|t| !t.pending()));
            let r = wg_output(sc0, &sc0.sc_if, packet(&inner(TA, TB, b"later")), AF_INET);
            assert_eq!(r, Ok(()));
            // It waits: a send queue runs while its interface does.
            let queued = || crate::net::ifq::ifq_len(&sc0.sc_if.rt().if_snd);
            assert_eq!((queued(), mq_len(&bob0.p_stage_queue)), (1, 0));
            // Up again: a new handshake, since wg_down forgot the last one's time, and both.
            // The responder takes one initiation a timestamp, and so many a second.
            advance_uptime(2 * crate::net::wg_noise::REJECT_INTERVAL);
            lock(&w.wire.sent).clear();
            let had = stat(sc1, IfCounters::IfcIpackets);
            assert_eq!(set_up(sc0, true), Ok(()));
            let r = wg_output(sc0, &sc0.sc_if, packet(&inner(TA, TB, b"last")), AF_INET);
            assert_eq!(r, Ok(()));
            let types = relay_until(&w, "both arrive", || {
                stat(sc1, IfCounters::IfcIpackets) >= had + 2
            });
            assert_eq!(types[..3], [1, 2, 4]);
            assert_eq!(queued(), 0);
        });
        finish(&w, &[sc0, sc1], (bob0, alice1));
    }

    #[test]
    fn a_busy_interface_asks_for_a_cookie() {
        let w = setup();
        let (sc0, bob0, sc1, alice1) = pair(&[], &[]);
        assert_eq!(set_up(sc0, true), Ok(()));
        assert_eq!(set_up(sc1, true), Ok(()));
        // The last underload is remembered from the first second of uptime on.
        advance_uptime(NSEC);
        // An eighth of the queue's limit waits, as far as wg_handshake sees.
        let busy = MAX_QUEUED_HANDSHAKES / 8;
        sc1.sc_handshake_len.fetch_add(busy, Ordering::Relaxed);
        let taken = || {
            eventually("the message is read", || {
                sc1.sc_handshake_len.load(Ordering::Relaxed) == busy
            });
            let tqs = sc1.sc_handshake_queue.lock().tqs.clone().expect("queues");
            taskq_barrier(&tqs.handshake);
        };

        let init = initiation(sc0, &bob0);
        assert_eq!(init.mac2, [0; 16]);
        deliver(sc1, ALICE_AT, ALICE_PORT, bytes_of(slice::from_ref(&init)));
        taken();
        assert_eq!(sessions(&alice1), (false, false));
        let sent = core::mem::take(&mut *lock(&w.wire.sent));
        assert_eq!(sent.len(), 1);
        assert_eq!((sent[0].len(), sent[0][28]), (28 + 64, 3), "a cookie");
        relay(&sent[0], BOB_AT);
        handshakes_done(sc0);

        // With the cookie the next one is answered, from the address the cookie is for only.
        advance_uptime(2 * crate::net::wg_noise::REJECT_INTERVAL);
        let init = initiation(sc0, &bob0);
        assert_ne!(init.mac2, [0; 16]);
        deliver(
            sc1,
            [10, 9, 210, 4],
            ALICE_PORT,
            bytes_of(slice::from_ref(&init)),
        );
        taken();
        assert_eq!(sessions(&alice1), (false, false));
        deliver(sc1, ALICE_AT, ALICE_PORT, bytes_of(slice::from_ref(&init)));
        taken();
        assert_eq!(sessions(&alice1), (true, false));
        // The load is remembered for UNDERLOAD_TIMEOUT.
        sc1.sc_handshake_len.fetch_sub(busy, Ordering::Relaxed);
        assert!(wg_underload(sc1));
        advance_uptime(NSEC + NSEC / 10);
        assert!(!wg_underload(sc1));
        assert!(!wg_underload(sc1));

        finish(&w, &[sc0, sc1], (bob0, alice1));
    }

    #[test]
    fn a_datagram_of_any_bytes_does_nothing() {
        let w = setup();
        let (sc0, bob0, sc1, alice1) = pair(&[aip(TB, 32)], &[aip(TA, 32)]);
        shake(sc0, &bob0, sc1, &alice1);
        let msg = seal(sc0, &bob0, &inner(TA, TB, b"first"));
        deliver(sc1, ALICE_AT, ALICE_PORT, &msg);
        assert_eq!(done(&alice1.p_decap_queue, 1).len(), 1);
        let endpoint = wg_peer_get_endpoint(&alice1);
        let r_idx: [u8; 4] = msg[4..8].try_into().expect("four bytes");
        let errors = || stat(sc1, IfCounters::IfcIerrors);

        let whole = [0, 148, 92, 64];
        for seed in 1..=20 {
            let mut rng = Rng(0x9e37_79b9_7f4a_7c15u64.wrapping_mul(seed));
            for _ in 0..200 {
                let mut p: Vec<u8> = (0..rng.below(200)).map(|_| rng.next() as u8).collect();
                // A type half of the time, an index of ours and a length of a message often.
                let ty = rng.below(6);
                if p.len() >= 4 && ty != 0 {
                    p[..4].copy_from_slice(&(ty as u32).to_le_bytes());
                }
                if p.len() >= 8 && rng.below(2) == 0 {
                    p[4..8].copy_from_slice(&r_idx);
                }
                if let Some(&n) = whole.get(ty).filter(|_| ty != 0 && rng.below(2) == 0) {
                    p.resize(n, 0xa5);
                    p[..4].copy_from_slice(&(ty as u32).to_le_bytes());
                }

                let was = errors();
                // Handshake messages are read elsewhere; everything else is an error, here or
                // where it is decrypted.
                let t = p
                    .get(..4)
                    .map(|t| u32::from_le_bytes(t.try_into().expect("four")));
                let handshake =
                    matches!((t, p.len()), (Some(1), 148) | (Some(2), 92) | (Some(3), 64));

                // In one mbuf, or in several.
                let d = datagram([10, 9, 210, 66], 6666, BOB_PORT, &p);
                let ip: Ip = pod::at(&d, 0).expect("an IP header");
                let uh: Udphdr = pod::at(&d, 20).expect("a UDP header");
                let mut m = packet(&d);
                if rng.below(2) == 0 && d.len() > 30 {
                    let at = 1 + rng.below(d.len() - 2);
                    let tail = m_split(&mut m, at as i32, M_WAIT);
                    m_cat(&mut m, tail);
                    m.m_pkthdr().len.set(d.len() as i32);
                }
                wg_input(sc1, m, Some(&ip), None, uh.uh_sport, 28);
                if handshake {
                    handshakes_done(sc1);
                    assert_eq!(errors(), was, "{p:02x?}");
                } else {
                    eventually("an input error", || errors() == was + 1);
                }
            }
        }
        // Neither the peer's address nor its session has moved.
        assert_eq!(wg_peer_get_endpoint(&alice1), endpoint);
        assert_eq!(sessions(&alice1), (false, true));
        assert_eq!(alice1.p_decap_queue.inflight.load(Ordering::Relaxed), 0);
        assert_eq!(stat(sc1, IfCounters::IfcIqdrops), 0);
        // Over neither IP: freed.
        wg_input(sc1, packet(&msg), None, None, 0, 0);

        finish(&w, &[sc0, sc1], (bob0, alice1));
    }

    #[test]
    fn a_packet_must_come_from_an_address_of_its_peer() {
        let w = setup();
        let (sc0, bob0, sc1, alice1) = pair(
            &[aip([0; 4], 0)],
            &[aip(TA, 32), aip6(a6([0xfd77, 0, 0, 0, 0, 0, 0, 0]), 64)],
        );
        // Another peer of wg1 with an address of its own inside Alice's IPv6 network.
        let net = |n| a6([0xfd77, 0, 0, 0, 0, 0, 0, n]);
        let other = add_peer(sc1, 7, &[aip([10, 77, 0, 7], 32), aip6(net(7), 128)]);
        shake(sc0, &bob0, sc1, &alice1);

        let v4 = |src, len: u16| {
            let mut p = inner(src, TB, &[1; 11]);
            p[2..4].copy_from_slice(&len.to_be_bytes());
            p
        };
        let v6 = |src, plen| {
            let mut p = ip6_header(src, net(2), plen);
            p.extend_from_slice(&[1; 11]);
            p
        };
        let mut five = v4(TA, 31);
        five[0] = 0x55;
        // The packet, and what is left of it, padding included, when it passes.
        for (what, p, left) in [
            ("its address", v4(TA, 31), Some(31)),
            ("its network", v6(net(1), 11), Some(51)),
            ("shorter than what came", v4(TA, 25), Some(25)),
            ("longer than what came", v4(TA, 1000), Some(32)),
            ("a length of no header", v4(TA, 19), Some(32)),
            ("a longer payload than came", v6(net(1), 1000), Some(64)),
            ("another peer's", v4([10, 77, 0, 7], 31), None),
            ("another peer's in its network", v6(net(7), 11), None),
            ("nobody's", v4([192, 168, 1, 1], 31), None),
            (
                "nobody's, v6",
                v6(a6([0x2001, 0, 0, 0, 0, 0, 0, 1]), 11),
                None,
            ),
            ("the other version", five, None),
        ] {
            let errors = stat(sc1, IfCounters::IfcIerrors);
            let msg = seal(sc0, &bob0, &p);
            deliver(sc1, ALICE_AT, ALICE_PORT, &msg);
            if let Some(left) = left {
                let got = done(&alice1.p_decap_queue, 1);
                let mut want = p;
                want.resize(wg_pkt_with_padding(want.len()), 0);
                assert_eq!(bytes(&got[0]), want[..left], "{what}");
            } else {
                eventually(what, || stat(sc1, IfCounters::IfcIerrors) == errors + 1);
                assert!(mq_empty(&alice1.p_decap_queue.outq), "{what}");
            }
        }

        // A header cut short: the padding is not a header (a sender that does not pad).
        for n in [1usize, 19] {
            assert!(wg_inner(sc1, &v4(TA, 31)[..n], &alice1).is_none());
        }
        assert!(wg_inner(sc1, &v6(net(1), 11)[..39], &alice1).is_none());
        assert!(wg_inner(sc1, &[], &alice1).is_none());

        finish(&w, &[sc0, sc1], (bob0, alice1, other));
    }

    #[test]
    fn a_peer_roams_to_what_it_authenticated_only() {
        let w = setup();
        let (sc0, bob0, sc1, alice1) = pair(&[aip(TB, 32)], &[aip(TA, 32)]);
        shake(sc0, &bob0, sc1, &alice1);
        let at = |a, port| WgEndpoint {
            e_remote: ep(a, port),
            e_local: WgLocal::of_in(InAddr {
                s_addr: u32::from_ne_bytes(OURS),
            }),
        };
        let away = [10, 9, 210, 40];
        let msg = seal(sc0, &bob0, &inner(TA, TB, b"one"));

        let mut forged = msg.clone();
        *forged.last_mut().expect("a tag") ^= 1;
        let errors = stat(sc1, IfCounters::IfcIerrors);
        deliver(sc1, away, 9, &forged);
        eventually("refused", || {
            stat(sc1, IfCounters::IfcIerrors) == errors + 1
        });
        assert_eq!(
            wg_peer_get_sockaddr(&alice1),
            Some(ep(ALICE_AT, ALICE_PORT))
        );

        deliver(sc1, away, 7, &msg);
        assert_eq!(done(&alice1.p_decap_queue, 1).len(), 1);
        assert_eq!(wg_peer_get_endpoint(&alice1), at(away, 7));
        // Again from elsewhere: a replay moves nothing.
        deliver(sc1, BOB_AT, 8, &msg);
        eventually("refused", || {
            stat(sc1, IfCounters::IfcIerrors) == errors + 2
        });
        assert_eq!(wg_peer_get_endpoint(&alice1), at(away, 7));

        // Over IPv6 too.
        let (src, dst) = (
            a6([0xfd00, 0, 0, 0, 0, 0, 0, 9]),
            a6([0xfd00, 0, 0, 0, 0, 0, 0, 1]),
        );
        let msg = seal(sc0, &bob0, &inner(TA, TB, b"two"));
        deliver6(sc1, src, 5, dst, &msg);
        assert_eq!(done(&alice1.p_decap_queue, 1).len(), 1);
        let e = WgEndpoint {
            e_remote: ep6(src, 5),
            e_local: WgLocal::of_in6(&dst),
        };
        assert_eq!(wg_peer_get_endpoint(&alice1), e);
        assert!(alice1.has_endpoint());

        finish(&w, &[sc0, sc1], (bob0, alice1));
    }

    #[test]
    fn packets_keep_their_order_whoever_encrypts_them() {
        let w = setup();
        let (sc0, bob0, sc1, alice1) = pair(&[aip(TB, 32)], &[aip(TA, 32)]);
        shake(sc0, &bob0, sc1, &alice1);
        const N: u64 = 2000;
        let stop = AtomicBool::new(false);
        std::thread::scope(|s| {
            // Beside the task: whoever calls the drainer, one drains.
            for _ in 0..4 {
                s.spawn(|| {
                    while !stop.load(Ordering::Relaxed) {
                        wg_encap_worker(&bob0);
                        std::thread::yield_now();
                    }
                });
            }
            let (mut sent, mut got) = (0u64, 0u64);
            while got < N {
                for _ in 0..(N - sent).min(17) {
                    let m = packet(&sent.to_be_bytes());
                    m.m_pkthdr().ph_flowid.set(sent as u16);
                    assert!(!mq_push(&bob0.p_stage_queue, m));
                    sent += 1;
                }
                wg_queue_out(sc0, &bob0, true);
                for m in done(&bob0.p_encap_queue, 1) {
                    assert_eq!(m.m_pkthdr().ph_flowid.get(), got as u16);
                    let nonce: u64 = pod::at(m.data(), WG_PKT_DATA_NONCE).expect("a nonce");
                    assert_eq!(u64::from_le(nonce), got, "sent in the order of its nonce");
                    got += 1;
                }
                // What is taken above may be all there is.
                if sent == N && got < N {
                    eventually("the rest", || mq_len(&bob0.p_encap_queue.outq) > 0);
                }
            }
            stop.store(true, Ordering::Relaxed);
        });
        assert_eq!(bob0.p_encap_queue.inflight.load(Ordering::Relaxed), 0);
        assert_eq!(sc0.sc_encap_waiting.load(Ordering::Relaxed), 0);
        assert_eq!(stat(sc0, IfCounters::IfcOqdrops), 0);
        finish(&w, &[sc0, sc1], (bob0, alice1));
    }

    #[test]
    fn a_push_that_races_the_end_of_the_drainer_is_not_left_behind() {
        let w = setup();
        let (sc0, bob0, sc1, alice1) = pair(&[], &[]);
        shake(sc0, &bob0, sc1, &alice1);
        let q = &alice1.p_decap_queue;
        const ROUNDS: u64 = 3000;
        // A keepalive that does not open: refused at once by the crypt thread.
        let mut junk = [0u8; WG_KEEPALIVE_LEN];
        junk[..4].copy_from_slice(&4u32.to_le_bytes());
        let mut rng = Rng(0x0dd0_beef_cafe_f00d);
        for i in 0..ROUNDS {
            let mut m = packet(&junk);
            assert!(wg_tag_set(&mut m, &WgEndpoint::default()));
            wg_queue_in(sc1, &alice1, m);
            // The drainer counts its last packet out, then looks at the queue once more: the
            // next push falls before, in, or after that look.
            let deadline = Instant::now() + Duration::from_secs(20);
            while q.inflight.load(Ordering::Relaxed) != 0 {
                assert!(Instant::now() < deadline, "packet {i} waits for nobody");
                core::hint::spin_loop();
            }
            for _ in 0..rng.below(64) {
                core::hint::spin_loop();
            }
        }
        assert_eq!(sc1.sc_decap_waiting.load(Ordering::Relaxed), 0);
        assert_eq!(stat(sc1, IfCounters::IfcIerrors), ROUNDS);
        finish(&w, &[sc0, sc1], (bob0, alice1));
    }

    #[test]
    fn the_queues_have_the_c_s_two_limits() {
        let w = setup();
        let (sc0, bob0, sc1, alice1) = pair(&[aip(TB, 32)], &[aip(TA, 32)]);
        shake(sc0, &bob0, sc1, &alice1);
        let other = add_peer(sc0, 9, &[]);
        let full = MAX_QUEUED_PKT as usize;
        let stage = |p: &PeerRef, n: usize| {
            for _ in 0..n {
                assert!(!mq_push(&p.p_stage_queue, packet(b"x")));
            }
            wg_queue_out(sc0, p, true);
        };
        let drops = || {
            (
                stat(sc0, IfCounters::IfcOqdrops),
                stat(sc0, IfCounters::IfcOerrors),
            )
        };
        let len = |a: &AtomicU32| a.load(Ordering::Relaxed) as usize;

        // Out: as many as a peer may have wait for wg_crypt.
        let q = &bob0.p_encap_queue;
        freeze(q, true);
        for _ in 0..full / 128 {
            stage(&bob0, 128);
        }
        assert_eq!((len(&q.inflight), len(&sc0.sc_encap_waiting)), (full, full));
        assert_eq!(drops(), (0, 0));
        // Its next one is over its own limit; another peer's over the interface's.
        stage(&bob0, 1);
        assert_eq!(drops(), (1, 0));
        stage(&other, 2);
        assert_eq!(drops(), (1, 2));
        // Encrypted and not sent, they still count for the peer, no more for the interface.
        freeze(q, false);
        wg_task_crypt(&bob0, |p| &p.p_encap);
        eventually("all encrypted", || mq_len(&q.outq) as usize == full);
        assert_eq!((len(&q.inflight), len(&sc0.sc_encap_waiting)), (full, 0));
        stage(&bob0, 3);
        assert_eq!(drops(), (4, 2));
        freeze(&other.p_encap_queue, true);
        stage(&other, 1);
        assert_eq!(drops(), (4, 2));
        assert_eq!(len(&sc0.sc_encap_waiting), 1);
        assert_eq!(done(q, full as u32).len(), full);
        assert_eq!(len(&q.inflight), 0);
        freeze(&other.p_encap_queue, false);

        // In: the same, and one over the interface's limit is an error too.
        let junk = || {
            let mut m = packet(&[4u8; WG_KEEPALIVE_LEN]);
            assert!(wg_tag_set(&mut m, &WgEndpoint::default()));
            m
        };
        let drops = || {
            (
                stat(sc1, IfCounters::IfcIqdrops),
                stat(sc1, IfCounters::IfcIerrors),
            )
        };
        let second = add_peer(sc1, 9, &[]);
        let q = &alice1.p_decap_queue;
        freeze(q, true);
        for _ in 0..full {
            wg_queue_in(sc1, &alice1, junk());
        }
        assert_eq!(drops(), (0, 0));
        assert_eq!((len(&q.inflight), len(&sc1.sc_decap_waiting)), (full, full));
        wg_queue_in(sc1, &alice1, junk());
        assert_eq!(drops(), (1, 0));
        wg_queue_in(sc1, &second, junk());
        assert_eq!(drops(), (2, 1));
        freeze(q, false);
        wg_task_crypt(&alice1, |p| &p.p_decap);
        eventually("all refused", || drops() == (2, 1 + full as u64));
        assert_eq!((len(&q.inflight), len(&sc1.sc_decap_waiting)), (0, 0));

        finish(&w, &[sc0, sc1], (bob0, alice1, other, second));
    }

    #[test]
    fn a_sent_packet_goes_to_the_peer_its_address_has_when_it_leaves() {
        let w = setup();
        let sc = create(0);
        let ifp = &sc.sc_if;
        let first = add_peer(sc, 1, &[aip(TB, 32)]);
        let second = add_peer(sc, 2, &[]);
        let ifq = &ifp.rt().if_snd;
        let send = || wg_output(sc, ifp, packet(&inner(TA, TB, b"x")), AF_INET);
        let counts = || {
            (
                stat(sc, IfCounters::IfcOerrors),
                stat(sc, IfCounters::IfcOqdrops),
            )
        };

        // The sender's own errors, each an output error.
        assert_eq!(send(), Err(Errno::EDESTADDRREQ));
        wg_peer_set_sockaddr(&first, &ep(BOB_AT, 1));
        let p = inner(TA, [192, 168, 1, 1], b"x");
        assert_eq!(
            wg_output(sc, ifp, packet(&p), AF_INET),
            Err(Errno::ENETUNREACH)
        );
        assert_eq!(wg_output(sc, ifp, packet(&p), 99), Err(Errno::EAFNOSUPPORT));
        assert_eq!(
            wg_output(sc, ifp, packet(&p), AF_INET6),
            Err(Errno::ENETUNREACH)
        );
        let m = packet(&inner(TA, TB, b"x"));
        m.m_pkthdr().pf.delay.set(1);
        assert_eq!(wg_output(sc, ifp, m, AF_INET), Err(Errno::EOPNOTSUPP));
        let m = packet(&inner(TA, TB, b"x"));
        m.m_pkthdr().ph_loopcnt.set(M_MAXLOOP + 1);
        assert_eq!(wg_output(sc, ifp, m, AF_INET), Err(Errno::ELOOP));
        assert_eq!(counts(), (6, 0));

        // Its peer still has the address when the packet leaves.
        assert_eq!(send(), Ok(()));
        wg_qstart(sc, ifq);
        assert_eq!(mq_len(&first.p_stage_queue), 1);
        let give = |p: &PeerRef| wg_aip_add(sc, &mut sc.sc_lock.write(), p, &aip(TB, 32));

        // Another has it, with nowhere to send to: dropped, and counted.
        assert_eq!(send(), Ok(()));
        assert_eq!(give(&second), Ok(()));
        wg_qstart(sc, ifq);
        assert_eq!(counts(), (6, 1));
        // With somewhere to: sent there.
        assert_eq!(give(&first), Ok(()));
        assert_eq!(send(), Ok(()));
        wg_peer_set_sockaddr(&second, &ep(BOB_AT, 2));
        assert_eq!(give(&second), Ok(()));
        wg_qstart(sc, ifq);
        assert_eq!(counts(), (6, 1));
        assert_eq!(mq_len(&second.p_stage_queue), 1);
        // Nobody has it.
        assert_eq!(send(), Ok(()));
        let r = wg_aip_remove(sc, &mut sc.sc_lock.write(), &second, &aip(TB, 32));
        assert_eq!(r, Ok(()));
        wg_qstart(sc, ifq);
        assert_eq!(counts(), (6, 2));
        assert_eq!(mq_len(&first.p_stage_queue), 1);
        assert_eq!(crate::net::ifq::ifq_len(ifq), 0);

        finish(&w, &[sc], (first, second));
    }

    #[test]
    fn a_pass_of_the_send_queue_starts_each_peer_once_after_its_last_packet() {
        let w = setup();
        let (sc0, bob0, sc1, alice1) = pair(&[aip(TB, 32)], &[aip(TA, 32)]);
        shake(sc0, &bob0, sc1, &alice1);
        let ifq = &sc0.sc_if.rt().if_snd;
        // Two more peers without a session.
        let others: Vec<PeerRef> = (2u8..4)
            .map(|n| {
                let p = add_peer(sc0, n, &[aip([10, 88, 0, n], 32)]);
                wg_peer_set_sockaddr(&p, &ep(BOB_AT, u16::from(n)));
                p
            })
            .collect();
        freeze(&bob0.p_encap_queue, true);
        // Three more than its stage holds to the first, and forty to each other, in turn.
        for i in 0..MAX_STAGED_PKT + 3 {
            let all = [TB, [10, 88, 0, 2], [10, 88, 0, 3]];
            for dst in &all[..if i < 40 { 3 } else { 1 }] {
                let dst = *dst;
                let m = packet(&inner(TA, dst, &i.to_be_bytes()));
                m.m_pkthdr().ph_family.set(AF_INET);
                assert_eq!(crate::net::ifq::ifq_enqueue(ifq, m), Ok(()));
            }
        }
        wg_qstart(sc0, ifq);
        assert_eq!(stat(sc0, IfCounters::IfcOqdrops), 3, "the oldest go");
        // The one with a session was started, once all its packets were there.
        assert!(mq_empty(&bob0.p_stage_queue));
        assert_eq!(ml_len(&bob0.p_encap_queue.inq.lock().ml), MAX_STAGED_PKT);
        for p in &others {
            assert_eq!(mq_len(&p.p_stage_queue), 40);
        }
        for p in others.iter().chain([&bob0]) {
            assert!(!p.p_start_onlist.load(Ordering::Relaxed));
            assert!(p.p_start_next.lock().is_none());
        }
        freeze(&bob0.p_encap_queue, false);
        finish(&w, &[sc0, sc1], (bob0, alice1, others));
    }

    #[test]
    fn a_destroyed_interface_leaves_nothing() {
        let w = setup();
        let (sc0, bob0, sc1, alice1) = pair(&[aip(TB, 32)], &[aip(TA, 32)]);
        shake(sc0, &bob0, sc1, &alice1);
        let msg = seal(sc0, &bob0, &inner(TA, TB, b"one"));
        let init = initiation(sc0, &bob0);

        // Everything there can be of a peer and an interface.
        assert_eq!(set_up(sc0, true), Ok(()));
        wg_timers_set_persistent_keepalive(&bob0, 25);
        wg_timers_event_data_sent(&bob0);
        wg_timers_event_data_received(&bob0);
        wg_timers_event_handshake_initiated(&bob0);
        wg_timers_event_session_derived(&bob0);
        wg_timers_event_any_authenticated_packet_traversal(&bob0);
        assert!(bob0.p_timers.all().iter().all(|t| t.pending()));
        freeze(&bob0.p_encap_queue, true);
        for _ in 0..5 {
            assert!(!mq_push(&bob0.p_stage_queue, packet(b"queued")));
        }
        wg_queue_out(sc0, &bob0, true);
        freeze(&bob0.p_encap_queue, false);
        assert!(!mq_push(&bob0.p_stage_queue, packet(b"staged")));
        for _ in 0..3 {
            deliver(sc1, ALICE_AT, ALICE_PORT, bytes_of(slice::from_ref(&init)));
        }
        deliver(sc1, ALICE_AT, ALICE_PORT, &msg);
        assert_eq!(WG_SHARED.read().counter, 2);
        let mut private = [0u8; WG_KEY_LEN];
        assert_eq!(
            noise_local_keys(&sc0.sc_local, None, Some(&mut private)),
            Ok(())
        );
        assert_ne!(private, [0; WG_KEY_LEN]);
        let zeroed = AtomicSiphashKey::zeroed().hash24(b"a peer");
        assert_ne!(sc0.sc_secret.hash24(b"a peer"), zeroed);

        destroy_all(&[sc0, sc1]);
        {
            let s = WG_SHARED.read();
            assert_eq!(s.counter, 0);
            assert!(s.tqs.is_none());
        }
        assert!(klocked(|| if_unit(&clone_name(b"wg", 0))).is_none());
        for sc in [sc0, sc1] {
            assert_eq!(sc.sc_peer_num.load(Ordering::Relaxed), 0);
            assert_eq!(sc.sc_aip_num.load(Ordering::Relaxed), 0);
            assert_eq!(sc.sc_encap_waiting.load(Ordering::Relaxed), 0);
            assert_eq!(sc.sc_decap_waiting.load(Ordering::Relaxed), 0);
            // The private key is not in what stays (row 545), nor the peers' hash key.
            assert!(noise_local_keys(&sc.sc_local, None, Some(&mut private)).is_err());
            assert_eq!(sc.sc_secret.hash24(b"a peer"), zeroed);
            assert!(lookup(sc, TA).is_none() && lookup(sc, TB).is_none());
        }

        // An input that found its peer just before: refused, whatever it still does.
        let late = |p: &PeerRef| {
            for q in [&p.p_encap_queue, &p.p_decap_queue] {
                assert_eq!(q.inflight.load(Ordering::Relaxed), 0);
                assert!(q.inq.lock().closed);
            }
            assert!(p.p_timers.all().iter().all(|t| !t.pending()));
        };
        late(&bob0);
        late(&alice1);
        let mut m = packet(&msg);
        assert!(wg_tag_set(&mut m, &WgEndpoint::default()));
        wg_queue_in(sc1, &alice1, m);
        assert!(!mq_push(&alice1.p_stage_queue, packet(b"late")));
        wg_peer_start(&alice1);
        wg_queue_out(sc1, &alice1, true);
        assert!(!mq_push(&alice1.p_stage_queue, packet(b"later")));
        wg_timers_event_data_sent(&alice1);
        wg_timers_event_data_received(&alice1);
        wg_timers_event_session_derived(&alice1);
        late(&alice1);
        assert!(!wg_handshake_enqueue(sc1, packet(b"late")));
        assert!(wg_peer_lookup(sc1, &key(ALICE_PUBLIC)).is_none());
        assert!(wg_index_get(sc1, 0).is_none());
        // Nor can it be configured.
        assert!(wg_peer_create(sc1, &mut sc1.sc_lock.write(), &[1; 32]).is_none());

        // The last handles: the peers go, with what was staged on them.
        drop((bob0, alice1));
        grace();
        assert_eq!(out(), w.before, "items never given back");
    }

    #[test]
    fn a_request_between_the_steps_of_a_destroy_is_refused() {
        // Row 772: SIOCSWG and SIOCSIFFLAGS have their reference to the interface, and wait for
        // sc_lock, when wg_clone_destroy takes it.
        let w = setup();
        let (sc0, bob0, sc1, alice1) = pair(&[aip(TB, 32)], &[aip(TA, 32)]);
        // One bound, and one down that would bind.
        assert_eq!(set_up(sc0, true), Ok(()));
        let bob = peer_io(&key(BOB_PUBLIC), ep(BOB_AT, BOB_PORT));
        let port = WgInterfaceIo {
            i_flags: WG_INTERFACE_HAS_PORT,
            i_port: ALICE_PORT + 7,
            ..WgInterfaceIo::default()
        };
        with_smr_thread(|| {
            for sc in [sc0, sc1] {
                klocked(|| wg_close(sc));
                let private = |sc: &WgSoftc| {
                    let mut k = [0u8; WG_KEY_LEN];
                    noise_local_keys(&sc.sc_local, None, Some(&mut k)).map(|()| k)
                };
                let had = private(sc);

                // A peer, a key and a port, as the requests ask for them.
                let none = WgInterfaceIo::default();
                assert_eq!(set(sc, none, &[(bob, &[aip(TB, 32)])]), Err(Errno::ENXIO));
                assert_eq!(set(sc, iface(BOB_PRIVATE, 7), &[]), Err(Errno::ENXIO));
                assert_eq!(set(sc, port, &[]), Err(Errno::ENXIO));
                assert_eq!(private(sc), had);

                // wg_unbind has run; `up` binds nothing after it.
                klocked(|| wg_unbind(sc));
                sc.sc_if
                    .if_flags
                    .set(sc.sc_if.if_flags.get() & !IFF_RUNNING);
                assert_eq!(set_up(sc, true), Err(Errno::ENXIO));
                assert_eq!(sc.sc_if.if_flags.get() & IFF_RUNNING, 0);
                assert_eq!(set_up(sc, false), Ok(()));

                // And below the requests: what makes a peer and what binds.
                {
                    let mut lock = sc.sc_lock.write();
                    assert!(wg_peer_create(sc, &mut lock, &[1; WG_KEY_LEN]).is_none());
                    assert_eq!(wg_bind(sc, &lock, 0, 0), Err(Errno::ENXIO));
                }
                let so = sc.sc_so.read();
                assert!(so.so4.is_none() && so.so6.is_none());
                assert_eq!(sc.sc_peer_num.load(Ordering::Relaxed), 0);
                assert_eq!(sc.sc_aip_num.load(Ordering::Relaxed), 0);
            }
        });
        // The rest of the destroy ends clean: no list is dropped with a peer on it.
        finish(&w, &[sc0, sc1], (bob0, alice1));
    }

    #[test]
    fn up_starts_what_was_staged_on_a_peer_with_a_session() {
        let w = setup();
        let (sc0, bob0, sc1, alice1) = pair(&[aip(TB, 32)], &[aip(TA, 32)]);
        let q = &bob0.p_encap_queue;
        let stage = || {
            for i in 0..3u8 {
                assert!(!mq_push(&bob0.p_stage_queue, packet(&[i; 8])));
            }
        };
        let is_data = |m: &MbufBox| {
            m.m_pkthdr().len.get() as usize == WG_KEEPALIVE_LEN + wg_pkt_with_padding(8)
        };

        // Without a session they wait, neither dropped nor counted.
        stage();
        assert_eq!(set_up(sc0, true), Ok(()));
        taskq_barrier(&bob0.p_tqs.crypt);
        assert_eq!(ml_len(&q.inq.lock().ml), 3);
        assert_eq!(sc0.sc_encap_waiting.load(Ordering::Relaxed), 3);
        // The keepalive that ends a handshake takes them with it.
        shake(sc0, &bob0, sc1, &alice1);
        wg_send_keepalive(&bob0);
        let sent = done(q, 4);
        assert_eq!(
            sent.iter().map(is_data).collect::<Vec<_>>(),
            [true, true, true, false]
        );
        drop(sent);

        // With one they go at once, nothing else sent on the interface. (Down but for the end of
        // the sessions, which wg_down does.)
        stage();
        wg_unbind(sc0);
        let flags = &sc0.sc_if.if_flags;
        flags.set(flags.get() & !IFF_RUNNING);
        assert_eq!(set_up(sc0, true), Ok(()));
        let sent = done(q, 3);
        assert_eq!(sent.iter().map(is_data).collect::<Vec<_>>(), [true; 3]);
        drop(sent);
        assert_eq!(q.inflight.load(Ordering::Relaxed), 0);
        assert_eq!(stat(sc0, IfCounters::IfcOerrors), 0);
        assert_eq!(stat(sc0, IfCounters::IfcOqdrops), 0);
        finish(&w, &[sc0, sc1], (bob0, alice1));
    }

    #[test]
    fn a_failed_create_leaves_no_interface_and_no_count() {
        let w = setup();
        // The first makes the network's own items once.
        finish(&w, &[create(0)], ());
        let before = out();
        let mut failed = 0;
        for skip in 0..64 {
            testutil::fail_pages(skip, 1);
            let r = klocked(|| wg_softc(wg_shared_get()?).ok_or(Errno::ENOBUFS));
            testutil::fail_pages(0, 0);
            match r {
                Ok(b) => {
                    // Nothing failed any more: what it takes was all tried.
                    drop(b);
                    wg_shared_put();
                    break;
                }
                Err(Errno::ENOBUFS) => wg_shared_put(),
                Err(e) => assert_eq!(e, Errno::ENOTRECOVERABLE),
            }
            failed += 1;
            assert_eq!(WG_SHARED.read().counter, 0);
            assert!(WG_SHARED.read().tqs.is_none());
        }
        assert!((3..64).contains(&failed), "{failed} places to fail at");
        assert_eq!(out(), before);

        // The cloner's own path (row 674): one that fails, one that does not.
        let held = create(1);
        testutil::fail_pages(0, 1);
        let r = klocked(|| wg_clone_create(0));
        testutil::fail_pages(0, 0);
        assert_eq!(r, Err(Errno::ENOBUFS));
        assert_eq!(WG_SHARED.read().counter, 1);
        assert!(klocked(|| if_unit(&clone_name(b"wg", 0))).is_none());
        let sc = create(0);
        assert_eq!(WG_SHARED.read().counter, 2);
        // A peer without memory for it.
        testutil::fail_pool("wgpeer", 1);
        assert!(wg_peer_create(sc, &mut sc.sc_lock.write(), &[1; 32]).is_none());
        testutil::fail_pool("wgpeer", 0);
        assert_eq!(sc.sc_peer_num.load(Ordering::Relaxed), 0);
        finish(&w, &[sc, held], ());
    }

    #[test]
    fn session_indexes_from_two_threads_are_each_peer_s_own() {
        let w = setup();
        let sc = create(0);
        let peers = [add_peer(sc, 1, &[]), add_peer(sc, 2, &[])];
        std::thread::scope(|s| {
            for p in &peers {
                s.spawn(move || {
                    for _ in 0..10_000 {
                        // A peer has three: a session's, and those of a handshake under way.
                        let keys: [u32; 3] = core::array::from_fn(|_| wg_index_set(sc, p));
                        for k in keys {
                            assert!(same(wg_index_get(sc, k), p));
                        }
                        for k in [keys[1], keys[0], keys[2]] {
                            wg_index_drop(sc, k);
                        }
                        assert!(!same(wg_index_get(sc, keys[0]), p));
                    }
                });
            }
        });
        finish(&w, &[sc], peers);
    }

    #[test]
    fn an_index_dropped_twice_is_a_panic() {
        let _w = setup();
        let sc = create(0);
        let p = add_peer(sc, 1, &[]);
        let k = wg_index_set(sc, &p);
        wg_index_drop(sc, k);
        // The interface is not used again: the panic had its table out.
        let twice = std::panic::AssertUnwindSafe(|| wg_index_drop(sc, k));
        let r = std::panic::catch_unwind(twice).expect_err("a panic");
        let what = r.downcast_ref::<std::string::String>().expect("a message");
        assert!(what.contains("wg_index_drop: no index"), "{what}");
    }

    #[test]
    fn a_peer_never_has_more_than_three_indexes() {
        let w = setup();
        let (sc0, bob0, sc1, alice1) = pair(&[], &[]);
        let used = |sc: &WgSoftc, p: &PeerRef| {
            let g = sc.sc_index.lock();
            p.p_index
                .iter()
                .filter(|n| n.i_use.get(&g).i_value.is_some())
                .count()
        };
        let mut rng = Rng(0x1234_5678_9abc_def1);
        for _ in 0..200 {
            match rng.below(6) {
                0 => shake(sc0, &bob0, sc1, &alice1),
                1 => shake(sc1, &alice1, sc0, &bob0),
                2 => {
                    let _ = initiation(sc0, &bob0);
                }
                3 => {
                    advance_uptime(2 * crate::net::wg_noise::REJECT_INTERVAL);
                    let i = initiation(sc1, &alice1);
                    let _ = noise_consume_initiation(sc0, i.s_idx, &i.ue, &i.es, &i.ets);
                }
                4 => noise_remote_clear(sc0, &bob0.p_remote),
                _ => noise_remote_expire_current(&alice1.p_remote),
            }
            assert!(used(sc0, &bob0) <= 3 && used(sc1, &alice1) <= 3);
        }
        shake(sc0, &bob0, sc1, &alice1);
        assert!(used(sc0, &bob0) > 0 && used(sc1, &alice1) > 0);
        noise_remote_clear(sc0, &bob0.p_remote);
        noise_remote_clear(sc1, &alice1.p_remote);
        assert_eq!((used(sc0, &bob0), used(sc1, &alice1)), (0, 0));
        finish(&w, &[sc0, sc1], (bob0, alice1));
    }

    #[test]
    fn the_timers_follow_the_events_until_they_are_disabled() {
        let w = setup();
        let sc = create(0);
        let p = add_peer(sc, 1, &[]);
        let t = &p.p_timers;
        let pending = || t.all().map(Timeout::pending);
        // new handshake, keepalive, retry, persistent keepalive, zero.
        assert_eq!(pending(), [false; 5]);
        wg_timers_event_data_sent(&p);
        assert_eq!(pending(), [true, false, false, false, false]);
        wg_timers_event_any_authenticated_packet_received(t);
        assert_eq!(pending(), [false; 5]);
        wg_timers_event_data_received(&p);
        assert_eq!(pending(), [false, true, false, false, false]);
        assert!(!t.t_need_another_keepalive.load(Ordering::Relaxed));
        wg_timers_event_data_received(&p);
        assert!(t.t_need_another_keepalive.load(Ordering::Relaxed));
        wg_timers_event_any_authenticated_packet_sent(t);
        assert_eq!(pending(), [false; 5]);
        wg_timers_event_any_authenticated_packet_traversal(&p);
        assert_eq!(pending(), [false; 5], "no interval");
        assert_eq!(wg_timers_get_persistent_keepalive(t), None);
        wg_timers_set_persistent_keepalive(&p, 25);
        assert_eq!(wg_timers_get_persistent_keepalive(t), Some(25));
        wg_timers_event_any_authenticated_packet_traversal(&p);
        assert_eq!(pending(), [false, false, false, true, false]);
        wg_timers_event_handshake_initiated(&p);
        wg_timers_event_session_derived(&p);
        assert_eq!(pending(), [false, false, true, true, true]);
        // A session: a keepalive to confirm it, and the other one that was due.
        wg_timers_event_handshake_complete(&p);
        assert_eq!(pending(), [false, true, false, true, true]);
        assert!(!t.t_need_another_keepalive.load(Ordering::Relaxed));

        // A handshake at most every REKEY_TIMEOUT, and at once when one is asked for.
        wg_timers_event_handshake_responded(t);
        assert!(!wg_timers_check_handshake_last_sent(t));
        wg_timers_event_reset_handshake_last_sent(t);
        assert!(wg_timers_check_handshake_last_sent(t));
        assert!(!wg_timers_check_handshake_last_sent(t));

        // The retries end, and what waited for the session goes.
        t.t_zero_key_material.del();
        // The session's keepalive has been staged too, and asked for a handshake.
        taskq_barrier(&p.p_tqs.crypt);
        assert_ne!(mq_purge(&p.p_stage_queue), 0);
        assert!(!mq_push(&p.p_stage_queue, packet(b"waits")));
        for _ in 0..=MAX_TIMER_HANDSHAKES {
            wg_timers_run_retry_handshake(&p);
            assert_eq!(mq_len(&p.p_stage_queue), 1);
        }
        assert!(!t.t_zero_key_material.pending());
        wg_timers_run_retry_handshake(&p);
        assert_eq!(mq_len(&p.p_stage_queue), 0);
        assert!(t.t_zero_key_material.pending());

        wg_timers_disable(t);
        assert_eq!(pending(), [false; 5]);
        wg_timers_event_data_sent(&p);
        wg_timers_event_data_received(&p);
        wg_timers_event_any_authenticated_packet_traversal(&p);
        wg_timers_event_handshake_initiated(&p);
        wg_timers_event_session_derived(&p);
        wg_timers_event_handshake_complete(&p);
        wg_timers_set_persistent_keepalive(&p, 7);
        assert_eq!(pending(), [false; 5]);
        assert_eq!(wg_timers_get_persistent_keepalive(t), Some(25));
        wg_timers_enable(&p);
        wg_timers_event_data_sent(&p);
        assert!(t.t_new_handshake.pending());

        finish(&w, &[sc], p);
    }
}
/* </TESTS> */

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
 * Copyright (c) 2008 Henning Brauer <henning@openbsd.org>
 * Copyright (c) 2008 Joerg Goltermann <jg@osn.de>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF MIND, USE, DATA OR PROFITS, WHETHER IN
 * AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT
 * OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/*
 * Copyright (c) 2011 Florian Obser <florian@narrans.de>
 * Copyright (c) 2011 Sebastian Benoit <benoit-lists@fb12.de>
 * Copyright (c) 2008 Henning Brauer <henning@openbsd.org>
 * Copyright (c) 2008 Joerg Goltermann <jg@osn.de>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF MIND, USE, DATA OR PROFITS, WHETHER IN
 * AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT
 * OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */
/* </LICENSES> */

/* <CODE> */
//! The flow export interface, pflow(4): `net/if_pflow.h` and `net/if_pflow.c`. When pf
//! removes a state created by a rule with the `pflow` option (`PFSTATE_PFLOW`), it hands the
//! state to [`export_pflow`], which turns it into flow records, one per direction that saw
//! traffic, on every `pflowN` interface. The records collect in a packet per kind and leave in
//! UDP datagrams, from `flowsrc` to the collector at `flowdst` (`ifconfig pflow0 flowsrc ..
//! flowdst ..`): NetFlow version 5, or IPFIX (`pflowproto 10`), whose templates are sent at
//! start-up and every `PFLOW_TMPL_TIMEOUT` seconds. A packet goes out when it is full or
//! `PFLOW_TIMEOUT` seconds after its first record, through a softnet task: the exporters run
//! under pf's locks, where a socket cannot be used.
//!
//! Upstream: sys/net/if_pflow.h @ 3ce1f3f79392
//! Upstream: sys/net/if_pflow.c @ 3ce1f3f79392
//! LZ: sys/net/if_pflow.rs@e8249449d905
//!
//! The records, headers and templates, `struct pflowreq` and `struct pflowstats` are
//! `sysdefs::net::if_pflow`'s.
//!
//! ## Deviations
//! - A destroyed interface's softc is not freed (the C frees it, if_pflow.c:378): the interface
//!   list and the index map lend it as `&'static`, as enc(4)'s and vlan(4)'s
//!   (docs/SCAFFOLDING.md). Its socket, its packets, its timeouts and its place on the list go
//!   back as in the C. Only `vmstat -m`'s `devbuf` shows it.
//! - The list of interfaces is walked inside an SMR read section; the C walks it outside one
//!   (if_pflow.c:951), so that the `smr_barrier` of a destroy waits for nobody
//!   (docs/OPENBSD_BUGS.md row 691).
//! - A change of version sends what is waiting and switches in one hold of `sc_mtx`; in the C a
//!   state exported between the two leaves records of the old version in a packet that is sent
//!   as the new one (row 692). `SIOCSIFMTU` sends and sets the MTU in one hold too.
//! - The templates' timer is set before their packet is built; in the C a failed allocation
//!   returns first, and no template is sent again until the next request (row 694).
//! - The templates' timeout asks for the version before it sends. In the C the kernel lock,
//!   which the request and its timeouts both hold, keeps one from waiting while the version
//!   goes back to 5; here the timeouts need `sc_mtx` alone.
//! - A record for which the packet cannot grow (no mbuf) is taken off, counted in
//!   `pflow_onomem` and not in `pflow_flows`; the C ignores the failure of `m_copyback`, counts
//!   the record and sends a packet that is shorter than its headers say. Only an IPv6
//!   packet after a negative MTU outgrows its cluster and asks for one (rows 694 and 696).
//! - The addresses are members, not allocations: the `ENOMEM` of `pflow_set` is gone.
//! - A state without its two keys (none reaches pflow: `pf_state_insert` attached both) exports
//!   nothing; the C follows the null pointer.
//! - A `SIOCSETPFLOW` that fails once its old socket is closed takes `IFF_RUNNING` off; the C
//!   leaves it, so `ifconfig` shows an interface that runs, every flow is built and none is
//!   sent (decision 63; row 693). The rest of a failed set is the C's.
//! - Three bugs of the C are kept, since a collector or `ifconfig` sees them. A flow over 4 GB
//!   is split over several version 5 records that each repeat the whole packet count (row 695).
//!   `SIOCSIFMTU` takes a negative MTU, which gives the largest packets, and an IPFIX datagram
//!   may be four bytes longer than the MTU, whose arithmetic leaves the set's header out (row
//!   696). A state pf translates from one address family to the other is exported as an IPv4
//!   NAT flow, the IPv6 end's first four bytes standing for its address (row 697).
//! - `PFLOWDEBUG` is not defined: `DPRINTF` expands to nothing and is not here.
//!
//! ## Redesign
//! - `struct pflow_softc` cast from `if_softc` -> [`Pflow`], the interface's [`NetDriver`]
//!   itself; what `sc_mtx` guards ([`PflowM`]) and what `sc_lock` guards ([`PflowP`]) are in
//!   their locks.
//! - `sc_mbuf`, `sc_mbuf_nat`, `sc_mbuf6` with `sc_count`, `sc_count4`, `sc_count4_nat`,
//!   `sc_count6` and three timeouts -> one [`PflowBuf`] and one timeout for each [`PflowSet`].
//!   The three `copy_flow_*_to_m` are [`pflow_add`], and `pflow_sendout_v5` and
//!   `pflow_sendout_ipfix` are [`pflow_sendout`], which asks the version; `sc_maxcount` and
//!   `sc_maxcount4` are one word, since only one version is spoken at a time.
//! - The headers are written when the packet leaves, not twice: a version 5 packet's
//!   `flow_sequence`, the count of flows before its first record, is the count now less its
//!   own.
//! - `copy_flow_*_data`, which fill both directions' records at once, are functions of one
//!   direction ([`Dir`]), called only for a direction that has bytes.
//! - `pflowif_list`, an `SMR_SLIST` through the softcs -> [`PFLOWIF_LIST`], a chain of counted
//!   records ([`PflowEntry`]) changed under [`PFLOWIF_LK`] (the C: the kernel lock). The
//!   timeouts hold the record too, so none can name a softc that is gone.
//! - `sc_tmpl_ipfix`, one copy per interface of constant bytes -> [`PFLOW_TMPL_IPFIX`].
//! - A destroyed interface is `dead` under `sc_mtx`: an exporter or a timeout that comes late
//!   returns, and nothing it could set again is waited for. The timeouts are deleted with a
//!   barrier; the C's `timeout_del` waits for no handler and relies on the kernel lock.
//! - Sockets are generic over the process glue and pf's hooks are not: the four things pflow
//!   does with a thread or a socket are [`PflowGlue`], published by [`pflowattach`].
//! - `pflow_sockaddr` replaces the two copies of an address by family.
//!
//! **Cost against the C**, an exported state: one record built per direction that is sent
//! instead of two always; one SMR section more for the walk; the same one `sc_mtx` per
//! interface. A datagram: the C's (one header mbuf prepended for IPFIX). **Lock and spl
//! transitions**: the C's, less the second hold of `sc_mtx` in `SIOCSIFMTU`.

use core::any::Any;
use core::marker::PhantomData;
use core::mem::size_of;
use core::pin::Pin;
use core::ptr;

use hal::cpu::intr::{IPL_MPFLOOR, IPL_NONE, IPL_SOFTNET};
use hal::mem::malloc::{M_WAITOK, MArc, MBox};
use hal::mem::pod;
use hal::mem::pool::{AnyArc, PoolArc};
use hal::sync::mutex::{Mutexed, MutexedGuard};
use hal::sync::netlock::{self, NetHeld};
use hal::sync::once::OnceStatic;
use hal::sync::percpu::Counters;
use hal::sync::rwlock::Rwlocked;
use hal::sync::smr::{self, SmrArcLink, SmrArcWord, SmrCounted, SmrRef};
use hal::user::{UserPtr, bytes_of};
use sysdefs::base::endian::{htonl, htons};
use sysdefs::base::errno::Errno;
use sysdefs::net::if_::{IFF_RUNNING, IFF_UP, IFT_PFLOW, IFXF_CLONED, Ifreq};
use sysdefs::net::if_pflow::{
    PFIX_IE_destinationIPv4Address, PFIX_IE_destinationIPv6Address,
    PFIX_IE_destinationTransportPort, PFIX_IE_egressInterface, PFIX_IE_flowEndMilliseconds,
    PFIX_IE_flowStartMilliseconds, PFIX_IE_ingressInterface, PFIX_IE_ipClassOfService,
    PFIX_IE_octetDeltaCount, PFIX_IE_packetDeltaCount, PFIX_IE_postNAPTDestinationTransportPort,
    PFIX_IE_postNAPTSourceTransportPort, PFIX_IE_postNATDestinationIPv4Address,
    PFIX_IE_postNATSourceIPv4Address, PFIX_IE_protocolIdentifier, PFIX_IE_sourceIPv4Address,
    PFIX_IE_sourceIPv6Address, PFIX_IE_sourceTransportPort, PFLOW_ENGINE_ID, PFLOW_ENGINE_TYPE,
    PFLOW_HDRLEN, PFLOW_IPFIX_HDRLEN, PFLOW_IPFIX_TMPL_IPV4_FIELD_COUNT, PFLOW_IPFIX_TMPL_IPV4_ID,
    PFLOW_IPFIX_TMPL_IPV6_FIELD_COUNT, PFLOW_IPFIX_TMPL_IPV6_ID,
    PFLOW_IPFIX_TMPL_NAT_IPV4_FIELD_COUNT, PFLOW_IPFIX_TMPL_NAT_IPV4_ID, PFLOW_IPFIX_TMPL_SET_ID,
    PFLOW_MASK_DSTIP, PFLOW_MASK_SRCIP, PFLOW_MASK_VERSION, PFLOW_MAXBYTES, PFLOW_MAXFLOWS,
    PFLOW_MINMTU, PFLOW_PROTO_5, PFLOW_PROTO_10, PFLOW_PROTO_DEFAULT, PFLOW_SET_HDRLEN,
    PFLOW_TIMEOUT, PFLOW_TMPL_TIMEOUT, PflowFlow, PflowHeader, PflowIpfixFlow4, PflowIpfixFlow6,
    PflowIpfixNatFlow4, PflowIpfixTmpl, PflowIpfixTmplIpv4, PflowIpfixTmplIpv6,
    PflowIpfixTmplNatIpv4, PflowSetHeader, PflowTmplFspec, PflowTmplHdr, PflowV10Header, Pflowreq,
    Pflowstats,
};
use sysdefs::net::mbuf::{M_DONTWAIT, M_WAIT, MCLBYTES, MT_SONAME};
use sysdefs::net::pfvar::{PF_IN, PF_OUT, PF_SK_STACK, PF_SK_WIRE};
use sysdefs::net::socket::{
    AF_INET, AF_INET6, MSG_DONTWAIT, NET_PFLOW_STATS, SOCK_DGRAM, SockaddrStorage,
};
use sysdefs::net::sockio::{
    SIOCGETPFLOW, SIOCSETPFLOW, SIOCSIFADDR, SIOCSIFDSTADDR, SIOCSIFFLAGS, SIOCSIFMTU,
};
use sysdefs::netinet::if_ether::ETHERMTU;
use sysdefs::netinet::in_::{INADDR_ANY, SockaddrIn};
use sysdefs::netinet::udp_var::Udpiphdr;
use sysdefs::netinet6::in6::{In6Addr, SockaddrIn6};

use crate::assert::kpanic;
use crate::base::prf::Str;
use crate::base::sysctl::{SysctlReq, structure};
use crate::base::task::{Task, task_add, taskq_del_barrier};
use crate::net::if_::{
    M_DEVBUF, clone_name, if_alloc_sadl, if_attach, if_clone_attach, if_counters_alloc, if_detach,
    net_tq,
};
use crate::net::if_var::{Cloner, IfCounters, Ifnet, NetDriver, counters_pkt};
use crate::net::mbuf::{
    Mbuf, MbufBox, MbufQueue, m_adj, m_clget_hdr, m_copyback, m_get, m_prepend, ml_dequeue,
    mq_delist, mq_enqueue, mq_purge,
};
use crate::net::pf::pfvar_priv::{PfState, PfStateKey};
use crate::net::proto::SockaddrView;
use crate::net::route::Rtentry;
use crate::net::socket::{Socket, sobind, soclose, socreate, solock, sosend};
use crate::proc::{ProcGlue, suser};
use crate::time::tc::{getnanotime, gettime, getuptime};
use crate::time::timeout::{KCLOCK_NONE, TIMEOUT_PROC, Timeout};

/// How many packets wait for the softnet task (`mq_init(&sc_outputqueue, 8192, ..)`).
const PFLOW_OUTPUTQ_MAX: u32 = 8192;

/// `pflow_ncounters`.
const PFLOW_NCOUNTERS: usize = 4;

/// A template's field: `id`, `len` bytes of the record.
const fn fspec(id: u16, len: u16) -> PflowTmplFspec {
    PflowTmplFspec {
        field_id: htons(id),
        len: htons(len),
    }
}

/// `sc_tmpl_ipfix`: the template set, the same for every interface: what the fields of each
/// kind of record are, in the order [`PflowIpfixFlow4`], [`PflowIpfixNatFlow4`] and
/// [`PflowIpfixFlow6`] have them.
static PFLOW_TMPL_IPFIX: PflowIpfixTmpl = PflowIpfixTmpl {
    set_header: PflowSetHeader {
        set_id: htons(PFLOW_IPFIX_TMPL_SET_ID),
        set_length: htons(size_of::<PflowIpfixTmpl>() as u16),
    },
    ipv4_tmpl: PflowIpfixTmplIpv4 {
        h: PflowTmplHdr {
            tmpl_id: htons(PFLOW_IPFIX_TMPL_IPV4_ID),
            field_count: htons(PFLOW_IPFIX_TMPL_IPV4_FIELD_COUNT),
        },
        src_ip: fspec(PFIX_IE_sourceIPv4Address, 4),
        dest_ip: fspec(PFIX_IE_destinationIPv4Address, 4),
        if_index_in: fspec(PFIX_IE_ingressInterface, 4),
        if_index_out: fspec(PFIX_IE_egressInterface, 4),
        packets: fspec(PFIX_IE_packetDeltaCount, 8),
        octets: fspec(PFIX_IE_octetDeltaCount, 8),
        start: fspec(PFIX_IE_flowStartMilliseconds, 8),
        finish: fspec(PFIX_IE_flowEndMilliseconds, 8),
        src_port: fspec(PFIX_IE_sourceTransportPort, 2),
        dest_port: fspec(PFIX_IE_destinationTransportPort, 2),
        tos: fspec(PFIX_IE_ipClassOfService, 1),
        protocol: fspec(PFIX_IE_protocolIdentifier, 1),
    },
    ipv4_nat_tmpl: PflowIpfixTmplNatIpv4 {
        h: PflowTmplHdr {
            tmpl_id: htons(PFLOW_IPFIX_TMPL_NAT_IPV4_ID),
            field_count: htons(PFLOW_IPFIX_TMPL_NAT_IPV4_FIELD_COUNT),
        },
        src_ip: fspec(PFIX_IE_sourceIPv4Address, 4),
        dest_ip: fspec(PFIX_IE_destinationIPv4Address, 4),
        if_index_in: fspec(PFIX_IE_ingressInterface, 4),
        if_index_out: fspec(PFIX_IE_egressInterface, 4),
        packets: fspec(PFIX_IE_packetDeltaCount, 8),
        octets: fspec(PFIX_IE_octetDeltaCount, 8),
        start: fspec(PFIX_IE_flowStartMilliseconds, 8),
        finish: fspec(PFIX_IE_flowEndMilliseconds, 8),
        post_src_ip: fspec(PFIX_IE_postNATSourceIPv4Address, 4),
        post_dest_ip: fspec(PFIX_IE_postNATDestinationIPv4Address, 4),
        post_src_port: fspec(PFIX_IE_postNAPTSourceTransportPort, 2),
        post_dest_port: fspec(PFIX_IE_postNAPTDestinationTransportPort, 2),
        src_port: fspec(PFIX_IE_sourceTransportPort, 2),
        dest_port: fspec(PFIX_IE_destinationTransportPort, 2),
        tos: fspec(PFIX_IE_ipClassOfService, 1),
        protocol: fspec(PFIX_IE_protocolIdentifier, 1),
    },
    ipv6_tmpl: PflowIpfixTmplIpv6 {
        h: PflowTmplHdr {
            tmpl_id: htons(PFLOW_IPFIX_TMPL_IPV6_ID),
            field_count: htons(PFLOW_IPFIX_TMPL_IPV6_FIELD_COUNT),
        },
        src_ip: fspec(PFIX_IE_sourceIPv6Address, 16),
        dest_ip: fspec(PFIX_IE_destinationIPv6Address, 16),
        if_index_in: fspec(PFIX_IE_ingressInterface, 4),
        if_index_out: fspec(PFIX_IE_egressInterface, 4),
        packets: fspec(PFIX_IE_packetDeltaCount, 8),
        octets: fspec(PFIX_IE_octetDeltaCount, 8),
        start: fspec(PFIX_IE_flowStartMilliseconds, 8),
        finish: fspec(PFIX_IE_flowEndMilliseconds, 8),
        src_port: fspec(PFIX_IE_sourceTransportPort, 2),
        dest_port: fspec(PFIX_IE_destinationTransportPort, 2),
        tos: fspec(PFIX_IE_ipClassOfService, 1),
        protocol: fspec(PFIX_IE_protocolIdentifier, 1),
    },
};

/// `enum pflowstat_counters`: the counters `net.pflow.stats` reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(
    clippy::enum_variant_names,
    reason = "the counters keep the C enum's pflow_* names so the C can be grepped"
)]
pub(crate) enum PflowstatCounters {
    /// `pflow_flows`: records put in a packet.
    PflowFlows,
    /// `pflow_packets`: packets sent on.
    PflowPackets,
    /// `pflow_onomem`: records and packets lost for want of an mbuf.
    PflowOnomem,
    /// `pflow_oerrors`: never counted, as in the C.
    PflowOerrors,
}

/// The packets the records collect in, one for each kind of record: a datagram holds one kind,
/// which its set header names. Version 5 has one kind, `V4`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PflowSet {
    /// IPv4 flows (`sc_mbuf`).
    V4,
    /// IPv4 flows of translated states (`sc_mbuf_nat`).
    Nat4,
    /// IPv6 flows (`sc_mbuf6`).
    V6,
}

/// The kinds of record.
const PFLOW_SETS: [PflowSet; 3] = [PflowSet::V4, PflowSet::Nat4, PflowSet::V6];

impl PflowSet {
    /// The template the IPFIX records of the kind follow.
    fn tmpl(self) -> u16 {
        match self {
            Self::V4 => PFLOW_IPFIX_TMPL_IPV4_ID,
            Self::Nat4 => PFLOW_IPFIX_TMPL_NAT_IPV4_ID,
            Self::V6 => PFLOW_IPFIX_TMPL_IPV6_ID,
        }
    }
}

/// A packet that is collecting records.
struct PflowBuf {
    /// The packet, room for its header at its start: none until a record comes.
    m: Option<MbufBox>,
    /// The records in it.
    count: u32,
}

/// What `sc_mtx` guards (`[m]`): what the exporters and the timeouts touch.
struct PflowM {
    /// `sc_version`: `PFLOW_PROTO_5` or `PFLOW_PROTO_10`.
    version: u8,
    /// `sc_maxcount` (version 5) or `sc_maxcount4`: the IPv4 records a packet takes.
    max4: u32,
    /// `sc_maxcount6`: the IPv6 records a packet takes.
    max6: u32,
    /// `sc_gcounter`: the records ever put in a packet.
    gcounter: u32,
    /// `sc_sequence`: the IPFIX records ever sent.
    sequence: u32,
    /// The interface is being destroyed: no record is taken, no timeout set.
    dead: bool,
    /// The packets, by [`PflowSet`].
    bufs: [PflowBuf; PFLOW_SETS.len()],
}

/// What `sc_lock` guards (`[p]`): the collector and the socket that reaches it.
struct PflowP {
    /// `sc_dying`.
    dying: bool,
    /// `so`: the socket (erased: [`PflowGlue`] knows its type), while there is a collector.
    so: Option<AnyArc>,
    /// `send_nam`: the collector's address as `sosend` takes it (`MT_SONAME`). An mbuf is not
    /// for two threads at once, so it is reached through the lock's writer alone
    /// (`Mutexed::get_mut`, which enters no mutex): the task that sends is one.
    send_nam: Mutexed<Option<MbufBox>>,
    /// `sc_flowsrc`: the address the datagrams leave from.
    flowsrc: Option<SockaddrStorage>,
    /// `sc_flowdst`: the collector's address.
    flowdst: Option<SockaddrStorage>,
}

/// `struct pflow_softc`: one pflow interface, its own driver.
#[allow(
    clippy::struct_field_names,
    reason = "the fields keep the C struct pflow_softc's sc_* names so the C can be grepped"
)]
pub(crate) struct Pflow {
    /// `sc_if`.
    sc_if: Ifnet,
    /// `sc_mtx`.
    sc_mtx: Mutexed<PflowM>,
    /// `sc_lock`: taken with the net lock not held, before it.
    sc_lock: Rwlocked<PflowP>,
    /// `sc_tmo`, `sc_tmo_nat`, `sc_tmo6`: when a packet has waited long enough, by
    /// [`PflowSet`].
    sc_tmo: [Timeout; PFLOW_SETS.len()],
    /// `sc_tmo_tmpl`: when to send the templates again.
    sc_tmo_tmpl: Timeout,
    /// `sc_outputqueue`: the datagrams that wait for `sc_outputtask`.
    sc_outputqueue: MbufQueue,
    /// `sc_outputtask`.
    sc_outputtask: Task,
}

impl Pflow {
    /// What `pflow_clone_create`'s zeroed softc holds before its fields are set, its locks and
    /// its queue made.
    const fn new() -> Self {
        Self {
            sc_if: Ifnet::new(),
            sc_mtx: Mutexed::new(
                IPL_MPFLOOR,
                PflowM {
                    version: PFLOW_PROTO_DEFAULT,
                    max4: 0,
                    max6: 0,
                    gcounter: 0,
                    sequence: 0,
                    dead: false,
                    bufs: [const { PflowBuf { m: None, count: 0 } }; PFLOW_SETS.len()],
                },
            ),
            sc_lock: Rwlocked::new(
                "pflowlk",
                PflowP {
                    dying: false,
                    so: None,
                    send_nam: Mutexed::new(IPL_NONE, None),
                    flowsrc: None,
                    flowdst: None,
                },
            ),
            sc_tmo: [const { Timeout::unset() }; PFLOW_SETS.len()],
            sc_tmo_tmpl: Timeout::unset(),
            sc_outputqueue: MbufQueue::new(PFLOW_OUTPUTQ_MAX, IPL_SOFTNET),
            sc_outputtask: Task::unset(),
        }
    }

    /// Whether the interface exports (`IFF_RUNNING`).
    #[inline]
    fn running(&self) -> bool {
        self.sc_if.if_flags.get() & IFF_RUNNING != 0
    }
}

/// An interface's place on [`PFLOWIF_LIST`], and what its timeouts hold.
struct PflowEntry {
    /// The interface.
    sc: &'static Pflow,
    /// `sc_next`.
    next: SmrArcWord<PflowEntry, MArc<PflowEntry>>,
    /// The record's retirement link.
    smr: SmrArcLink,
}

impl SmrCounted for PflowEntry {
    fn smr_link(&self) -> &SmrArcLink {
        &self.smr
    }
}

/// One direction of a state: which end of its keys is the source and which the destination,
/// and the interfaces the packets came in and went out by.
struct Dir {
    /// `src`: the source's index in the keys.
    src: usize,
    /// `dst`: the destination's.
    dst: usize,
    /// `if_index_in`.
    ifin: u16,
    /// `if_index_out`.
    ifout: u16,
}

impl Dir {
    /// The direction `i` of `st`: 0 is the first packet's, 1 the replies'.
    fn of(st: &PfState, i: usize) -> Self {
        let (src, dst) = if (st.conf.direction == PF_OUT) == (i == 1) {
            (0, 1)
        } else {
            (1, 0)
        };
        let (ifin, ifout) = (st.if_index_in.get(), st.if_index_out.get());
        let (ifin, ifout) = if i == 0 { (ifin, ifout) } else { (ifout, ifin) };
        Self {
            src,
            dst,
            ifin,
            ifout,
        }
    }
}

/// `struct if_clone pflow_cloner`: the `pflow` cloner.
pub(crate) struct PflowCloner;

/// The sockets of `G`: the one [`PflowGlue`].
struct PflowSockets<G>(PhantomData<fn() -> G>);

impl<G: ProcGlue> PflowSockets<G> {
    /// The value [`pflowattach`] publishes.
    const GLUE: &'static dyn PflowGlue = &Self(PhantomData);
}

/// `pflow_cloner`.
static PFLOW_CLONER: PflowCloner = PflowCloner;

/// `pflowif_list`: the interfaces, the newest first.
static PFLOWIF_LIST: SmrArcWord<PflowEntry, MArc<PflowEntry>> = SmrArcWord::new();

/// Who may change [`PFLOWIF_LIST`] (the C: who holds the kernel lock).
static PFLOWIF_LK: Mutexed<()> = Mutexed::new(IPL_NONE, ());

/// `pflow_counters`.
static PFLOW_COUNTERS: Counters<PFLOW_NCOUNTERS> = Counters::new();

/// The process glue's sockets, once [`pflowattach`] has run.
static PFLOW_GLUE: OnceStatic<&'static dyn PflowGlue> = OnceStatic::new();

/// What pflow does with the running thread and with sockets, whose types the process glue
/// gives: one implementation, [`pflowattach`]'s, until the glue goes (N9).
pub(crate) trait PflowGlue: Send + Sync {
    /// `suser(curproc)`.
    fn suser(&self) -> Result<(), Errno>;
    /// `socreate` of a datagram socket of `dst`'s family, bound to `src` when there is one.
    fn socket(&self, dst: &SockaddrStorage, src: Option<&SockaddrStorage>)
    -> Result<AnyArc, Errno>;
    /// `sosend(so, nam, NULL, m, NULL, 0)`.
    fn send(&self, so: &AnyArc, nam: &Mbuf, m: MbufBox) -> Result<(), Errno>;
    /// `soclose(so, MSG_DONTWAIT)`.
    fn close(&self, so: AnyArc) -> Result<(), Errno>;
}

impl<G: ProcGlue> PflowSockets<G> {
    /// The socket [`PflowGlue::socket`] made.
    fn of(so: &AnyArc) -> &Socket<G> {
        match so.downcast_ref::<Socket<G>>() {
            Some(so) => so,
            None => kpanic(format_args!("pflow: a socket of another glue")),
        }
    }
}

impl<G: ProcGlue> PflowGlue for PflowSockets<G> {
    fn suser(&self) -> Result<(), Errno> {
        G::with_curproc(|p| p.map_or(Err(Errno::EPERM), suser))
    }

    fn socket(
        &self,
        dst: &SockaddrStorage,
        src: Option<&SockaddrStorage>,
    ) -> Result<AnyArc, Errno> {
        G::with_curproc(|p| {
            let p = p.ok_or(Errno::EPERM)?;
            let so = socreate::<G>(p, i32::from(dst.ss_family), SOCK_DGRAM, 0)?;
            if let Some(src) = src {
                let mut nam = m_get(M_WAIT, MT_SONAME).ok_or(Errno::ENOBUFS)?;
                pflow_nam(&mut nam, src);
                let bound = {
                    let mut w = solock(&so);
                    sobind(&so, &mut w, &nam, p)
                };
                if let Err(e) = bound {
                    let _ = soclose(&so, MSG_DONTWAIT);
                    return Err(e);
                }
            }
            Ok(PoolArc::erase(so))
        })
    }

    fn send(&self, so: &AnyArc, nam: &Mbuf, m: MbufBox) -> Result<(), Errno> {
        sosend(Self::of(so), Some(nam), None, Some(m), None, 0)
    }

    fn close(&self, so: AnyArc) -> Result<(), Errno> {
        soclose(Self::of(&so), MSG_DONTWAIT)
    }
}

impl Cloner for PflowCloner {
    fn name(&self) -> &'static [u8] {
        b"pflow"
    }

    fn create(&'static self, unit: i32) -> Result<(), Errno> {
        pflow_clone_create(unit);
        Ok(())
    }

    fn has_destroy(&self) -> bool {
        true
    }

    fn destroy(&self, ifp: &'static Ifnet) -> Result<(), Errno> {
        pflow_clone_destroy(ifp)
    }
}

impl NetDriver for Pflow {
    /// `pflow_output`: drop packet.
    fn output(
        &self,
        _ifp: &'static Ifnet,
        m: MbufBox,
        _dst: SockaddrView<'_>,
        _rt: Option<&Rtentry>,
        _net: &NetHeld<'_>,
    ) -> Result<(), Errno> {
        drop(m);
        Err(Errno::EAFNOSUPPORT)
    }

    fn ioctl(&self, ifp: &'static Ifnet, cmd: u64, data: &mut [u8]) -> Result<(), Errno> {
        pflowioctl(pflow_of(ifp), cmd, data)
    }

    fn as_any(&self) -> Option<&(dyn Any + Send + Sync)> {
        Some(self)
    }
}

/// `pflowstat_inc(c)`.
#[inline]
fn pflowstat_inc(c: PflowstatCounters) {
    PFLOW_COUNTERS.inc(c as usize);
}

/// The process glue's sockets. `panic(9)` before [`pflowattach`]: no interface exists then.
fn glue() -> &'static dyn PflowGlue {
    match PFLOW_GLUE.get() {
        Some(g) => *g,
        None => kpanic(format_args!("pflow: not attached")),
    }
}

/// `ifp->if_softc` of a pflow interface: the [`Pflow`] its driver is. `panic(9)` for an
/// interface of another driver (the C's cast would read another softc).
fn pflow_of(ifp: &Ifnet) -> &'static Pflow {
    let sc = ifp
        .if_driver
        .get()
        .and_then(|d| (**d).as_any())
        .and_then(|a| a.downcast_ref::<Pflow>());
    match sc {
        Some(sc) => sc,
        None => ifp
            .if_xname
            .with_str(|n| kpanic(format_args!("{}: not a pflow interface", Str(n)))),
    }
}

/// `f` with the net lock taken exclusively (`NET_LOCK()` .. `NET_UNLOCK()`).
fn net_locked<R>(f: impl FnOnce(&NetHeld<'_>) -> R) -> R {
    netlock::lock();
    let r = netlock::lend_detached(f);
    netlock::unlock();
    r
}

/// `pflowattach(npflow)`: the pseudo-device's attach: the cloner registered, the sockets of the
/// glue `G` published.
pub fn pflowattach<G: ProcGlue>(_npflow: i32) {
    let _ = PFLOW_GLUE.set(PflowSockets::<G>::GLUE);
    if_clone_attach(&PFLOW_CLONER);
}

/// `pflow_output_process(arg)`: the softnet task that sends the datagrams which wait.
fn pflow_output_process(arg: &'static (dyn Any + Send + Sync)) {
    let Some(sc) = arg.downcast_ref::<Pflow>() else {
        return;
    };
    let mut ml = mq_delist(&sc.sc_outputqueue);
    // The C takes it shared; no one else ever does (`send_nam`'s note).
    let mut p = sc.sc_lock.write();
    while let Some(m) = ml_dequeue(&mut ml) {
        // The C drops the error too.
        let _ = pflow_sendout_mbuf(sc, &mut p, m);
    }
}

/// `pflow_clone_create(ifc, unit)`: `pflow<unit>` made, up but not running until it has a
/// collector, attached and listed.
fn pflow_clone_create(unit: i32) {
    let Some(sc) = MBox::new(M_DEVBUF, M_WAITOK, Pflow::new()) else {
        kpanic(format_args!("pflow_clone_create: out of memory"));
    };
    // Leaked: the deviation in the module's docs.
    let sc: &'static Pflow = MBox::leak(sc);
    let entry = PflowEntry {
        sc,
        next: SmrArcWord::new(),
        smr: SmrArcLink::new(),
    };
    let Some(entry) = MArc::new(M_DEVBUF, M_WAITOK, entry) else {
        kpanic(format_args!("pflow_clone_create: out of memory"));
    };

    *sc.sc_lock.write().send_nam.get_mut() = m_get(M_WAIT, MT_SONAME);

    let ifp = &sc.sc_if;
    // A cloner's unit is never negative.
    let n = u32::try_from(unit).unwrap_or(0);
    ifp.if_xname.set(clone_name(PFLOW_CLONER.name(), n));
    // if_softc, if_ioctl, if_output: the driver's.
    if ifp.if_driver.set(sc).is_err() {
        kpanic(format_args!(
            "pflow_clone_create: a fresh interface with a driver"
        ));
    }
    ifp.if_xflags.set(IFXF_CLONED);
    ifp.if_type.set(IFT_PFLOW);
    ifp.if_hdrlen.set(PFLOW_HDRLEN as u8);
    // Not running, need receiver.
    ifp.if_flags.set(IFF_UP);
    pflow_setmtu(sc, &mut sc.sc_mtx.lock(), ETHERMTU as i32);

    let handlers = [pflow_timeout, pflow_timeout_nat, pflow_timeout6];
    let timeouts = sc.sc_tmo.iter().zip(handlers);
    for (to, f) in timeouts.chain([(&sc.sc_tmo_tmpl, pflow_timeout_tmpl as fn(&AnyArc))]) {
        to.set_shared(f, MArc::erase(entry.clone()), KCLOCK_NONE, TIMEOUT_PROC);
    }
    sc.sc_outputtask.set_ref(pflow_output_process, sc);

    if_counters_alloc(ifp);
    if_attach(ifp);
    if_alloc_sadl(ifp);

    pflow_list_insert(entry);
}

/// `SMR_SLIST_INSERT_HEAD_LOCKED(&pflowif_list, pflowif, sc_next)`.
fn pflow_list_insert(new: MArc<PflowEntry>) {
    let w = PFLOWIF_LK.lock();
    let r = smr::read();
    drop(new.next.store(&w, PFLOWIF_LIST.load(&r).map(SmrRef::arc)));
    drop(r);
    drop(PFLOWIF_LIST.store(&w, Some(new)));
}

/// `SMR_SLIST_REMOVE_LOCKED(&pflowif_list, sc, pflow_softc, sc_next)`: the record's own next
/// word is left, so an exporter that stands on it walks on.
fn pflow_list_remove(sc: &Pflow) {
    let w = PFLOWIF_LK.lock();
    let r = smr::read();
    let mut word = &PFLOWIF_LIST;
    let e = loop {
        match word.load(&r) {
            Some(e) if ptr::eq(e.get().sc, sc) => break e.get(),
            Some(e) => word = &e.get().next,
            None => kpanic(format_args!(
                "pflow_clone_destroy: an interface not on the list"
            )),
        }
    };
    drop(word.store(&w, e.next.load(&r).map(SmrRef::arc)));
}

/// `pflow_clone_destroy(ifp)`: no request, exporter, timeout or task left on the interface;
/// what it owns given back; the interface detached. The error is `soclose`'s.
fn pflow_clone_destroy(ifp: &'static Ifnet) -> Result<(), Errno> {
    let sc = pflow_of(ifp);

    sc.sc_lock.write().dying = true;

    pflow_list_remove(sc);

    {
        let mut m = sc.sc_mtx.lock();
        pflow_flush(sc, &mut m);
        // An exporter that found the interface before it left the list, or a timeout that was
        // about to run, stops here: nothing below is set again.
        m.dead = true;
    }
    for to in sc.sc_tmo.iter().chain([&sc.sc_tmo_tmpl]) {
        to.del_barrier();
        to.clear();
    }

    if let Some(tq) = net_tq(ifp.if_index.get()) {
        taskq_del_barrier(tq, &sc.sc_outputtask);
    }
    mq_purge(&sc.sc_outputqueue);

    let so = {
        let mut p = sc.sc_lock.write();
        drop(p.send_nam.get_mut().take());
        p.flowdst = None;
        p.flowsrc = None;
        p.so.take()
    };
    let error = so.map_or(Ok(()), |so| glue().close(so));

    if_detach(ifp);
    // free(sc, M_DEVBUF, sizeof(*sc)): kept (the module's deviations).
    error
}

/// `pflowvalidsockaddr(sa, ignore_port)`: whether `sa` is an IPv4 or IPv6 address other than
/// the unspecified one, with a port unless `ignore_port`.
fn pflowvalidsockaddr(sa: Option<&SockaddrStorage>, ignore_port: bool) -> bool {
    let Some(sa) = sa else {
        return false;
    };
    let b = bytes_of(core::slice::from_ref(sa));
    match sa.ss_family {
        AF_INET => pod::at::<SockaddrIn>(b, 0).is_some_and(|sin| {
            sin.sin_addr.s_addr != INADDR_ANY && (ignore_port || sin.sin_port != 0)
        }),
        AF_INET6 => pod::at::<SockaddrIn6>(b, 0).is_some_and(|sin6| {
            sin6.sin6_addr != In6Addr::default() && (ignore_port || sin6.sin6_port != 0)
        }),
        _ => false,
    }
}

/// The address of `ss` alone, its length its family's, nothing after it: what the C's
/// `sizeof(struct sockaddr_in)` or `sockaddr_in6` bytes are. `None` for another family.
fn pflow_sockaddr(ss: &SockaddrStorage) -> Option<SockaddrStorage> {
    let len = match ss.ss_family {
        AF_INET => size_of::<SockaddrIn>(),
        AF_INET6 => size_of::<SockaddrIn6>(),
        _ => return None,
    };
    let mut b = [0u8; size_of::<SockaddrStorage>()];
    b[..len].copy_from_slice(&bytes_of(core::slice::from_ref(ss))[..len]);
    let mut sa: SockaddrStorage = pod::at(&b, 0)?;
    sa.ss_len = len as u8;
    Some(sa)
}

/// The address `sa` ([`pflow_sockaddr`]'s) written into the `MT_SONAME` mbuf `nam`.
fn pflow_nam(nam: &mut Mbuf, sa: &SockaddrStorage) {
    let sa = &bytes_of(core::slice::from_ref(sa))[..usize::from(sa.ss_len)];
    nam.m_len().set(sa.len() as u32);
    if let Some(b) = nam.data_mut() {
        b.copy_from_slice(sa);
    }
}

/// The socket closed, if there is one (the C ignores the error too).
fn pflow_close(p: &mut PflowP) {
    if let Some(so) = p.so.take() {
        let _ = glue().close(so);
    }
}

/// `pflow_set(sc, pflowr)`: the members of the request that its mask names taken, the socket
/// closed, kept or made as the addresses ask, and the version switched. `EINVAL` for an
/// unknown version, before anything changes; an error of the socket leaves the addresses set
/// and the interface without one, and so not running ([`pflow_request`]).
fn pflow_set(sc: &'static Pflow, p: &mut PflowP, req: &Pflowreq) -> Result<(), Errno> {
    let version = (req.addrmask & PFLOW_MASK_VERSION != 0).then_some(req.version);
    if version.is_some_and(|v| v != PFLOW_PROTO_5 && v != PFLOW_PROTO_10) {
        return Err(Errno::EINVAL);
    }

    pflow_flush(sc, &mut sc.sc_mtx.lock());

    if req.addrmask & PFLOW_MASK_DSTIP != 0 {
        if p.flowdst
            .is_some_and(|d| d.ss_family != req.flowdst.ss_family)
        {
            p.flowdst = None;
            pflow_close(p);
        }
        // Of another family: none, since the old one is gone.
        if let Some(d) = pflow_sockaddr(&req.flowdst) {
            p.flowdst = Some(d);
            if let Some(nam) = p.send_nam.get_mut() {
                pflow_nam(nam, &d);
            }
        }
    }

    if req.addrmask & PFLOW_MASK_SRCIP != 0 {
        pflow_close(p);
        p.flowsrc = pflow_sockaddr(&req.flowsrc);
    }

    let dst = p.flowdst.filter(|d| pflowvalidsockaddr(Some(d), false));
    match dst {
        Some(dst) if p.so.is_none() => {
            let src = p.flowsrc.filter(|s| pflowvalidsockaddr(Some(s), true));
            p.so = Some(glue().socket(&dst, src.as_ref())?);
        }
        Some(_) => {}
        None => pflow_close(p),
    }

    net_locked(|_| {
        let mut m = sc.sc_mtx.lock();
        // A state exported since the flush above left records of the old version.
        pflow_flush(sc, &mut m);

        // error check is above
        if let Some(v) = version {
            m.version = v;
        }

        pflow_setmtu(sc, &mut m, ETHERMTU as i32);

        if m.version == PFLOW_PROTO_5 {
            sc.sc_tmo_tmpl.del();
        } else {
            Pin::static_ref(&sc.sc_tmo_tmpl).add_sec(PFLOW_TMPL_TIMEOUT);
        }
    });

    Ok(())
}

/// The interface runs while it is up and has a socket; its templates go out when it starts.
fn pflow_set_running(sc: &'static Pflow, p: &PflowP) {
    net_locked(|_| {
        let flags = sc.sc_if.if_flags.get();
        if flags & IFF_UP != 0 && p.so.is_some() {
            sc.sc_if.if_flags.set(flags | IFF_RUNNING);
            let mut m = sc.sc_mtx.lock();
            // send templates on startup
            if m.version == PFLOW_PROTO_10 {
                let _ = pflow_sendout_ipfix_tmpl(sc, &mut m);
            }
        } else {
            sc.sc_if.if_flags.set(flags & !IFF_RUNNING);
        }
    });
}

/// `pflowioctl(ifp, cmd, data)`: `ENOTTY` for a request that is not pflow's. Called with the
/// net lock held (`ifioctl`'s detached holding), which is let go meanwhile: `sc_lock` comes
/// before it. `ENXIO` when the interface was destroyed while it waited.
fn pflowioctl(sc: &'static Pflow, cmd: u64, data: &mut [u8]) -> Result<(), Errno> {
    match cmd {
        SIOCSIFADDR | SIOCSIFDSTADDR | SIOCSIFFLAGS | SIOCSIFMTU | SIOCGETPFLOW | SIOCSETPFLOW => {}
        _ => return Err(Errno::ENOTTY),
    }

    // XXXSMP: enforce lock order
    netlock::unlock();
    let r = {
        let mut p = sc.sc_lock.write();
        if p.dying {
            Err(Errno::ENXIO)
        } else {
            pflow_request(sc, &mut p, cmd, data)
        }
    };
    netlock::lock();
    r
}

/// The body of [`pflowioctl`], under `sc_lock`, the net lock not held.
fn pflow_request(
    sc: &'static Pflow,
    p: &mut PflowP,
    cmd: u64,
    data: &mut [u8],
) -> Result<(), Errno> {
    let ifr = pod::at::<Ifreq>(data, 0).ok_or(Errno::EINVAL)?;
    match cmd {
        SIOCSIFMTU => {
            let mtu = ifr.ifr_mtu();
            // The C compares with a size_t: a negative MTU is a large one (row 696).
            if usize::try_from(mtu).is_ok_and(|mtu| mtu < PFLOW_MINMTU) {
                return Err(Errno::EINVAL);
            }
            net_locked(|_| {
                let mut m = sc.sc_mtx.lock();
                // What waits may hold more records than a smaller packet takes. The C's
                // if_mtu is unsigned: a negative MTU is a larger one here too.
                if (mtu as u32) < sc.sc_if.if_mtu.get() {
                    pflow_flush(sc, &mut m);
                }
                pflow_setmtu(sc, &mut m, mtu.min(MCLBYTES as i32));
            });
        }
        SIOCGETPFLOW => {
            let mut req = Pflowreq::default();
            if let Some(src) = p.flowsrc {
                req.flowsrc = src;
            }
            if let Some(dst) = p.flowdst {
                req.flowdst = dst;
            }
            req.version = sc.sc_mtx.lock().version;
            UserPtr::<Pflowreq>::new(ifr.ifr_data() as usize).copyout(&req)?;
        }
        SIOCSETPFLOW => {
            glue().suser()?;
            let req = UserPtr::<Pflowreq>::new(ifr.ifr_data() as usize).copyin()?;
            if let Err(e) = pflow_set(sc, p, &req) {
                // Decision 63: nothing is exported without a socket. An error that left the
                // socket open changed nothing.
                if p.so.is_none() {
                    pflow_set_running(sc, p);
                }
                return Err(e);
            }
            pflow_set_running(sc, p);
        }
        // SIOCSIFADDR, SIOCSIFDSTADDR, SIOCSIFFLAGS
        _ => pflow_set_running(sc, p),
    }
    Ok(())
}

/// `pflow_setmtu(sc, mtu_req)` and `pflow_calc_mtu`: how many records a packet takes, 30 at
/// most, so that its datagram is not over `mtu`, and the interface's MTU, the size of the
/// largest datagram. An IPv4 packet has room for as many NAT records as `max4` says, the
/// longer kind.
fn pflow_setmtu(sc: &Pflow, m: &mut PflowM, mtu: i32) {
    let v5 = m.version == PFLOW_PROTO_5;
    let hdr = size_of::<Udpiphdr>() + if v5 { PFLOW_HDRLEN } else { PFLOW_IPFIX_HDRLEN };
    // A negative MTU is a large one, as in the C's size_t.
    let room = usize::try_from(mtu)
        .unwrap_or(usize::MAX)
        .saturating_sub(hdr);
    let max = |size: usize| (room / size).min(PFLOW_MAXFLOWS as usize);
    let (n4, n6) = if v5 {
        (max(size_of::<PflowFlow>()), 0)
    } else {
        (
            max(size_of::<PflowIpfixNatFlow4>()),
            max(size_of::<PflowIpfixFlow6>()),
        )
    };
    (m.max4, m.max6) = (n4 as u32, n6 as u32);
    let records = if v5 {
        n4 * size_of::<PflowFlow>()
    } else {
        (n4 * size_of::<PflowIpfixNatFlow4>()).min(n6 * size_of::<PflowIpfixFlow6>())
    };
    sc.sc_if.if_mtu.set((hdr + records) as u32);
}

/// `pflow_get_mbuf(sc, set_id)`: an empty packet with a cluster, whose first `hdr` bytes are
/// kept for the header. `ENOBUFS`, counted, without one.
fn pflow_get_mbuf(hdr: &[u8]) -> Result<MbufBox, Errno> {
    let m = m_clget_hdr(M_DONTWAIT, MCLBYTES as u32).and_then(|mut m| {
        m.m_len().set(0);
        m.m_pkthdr().len.set(0);
        m_copyback(&mut m, 0, hdr, M_DONTWAIT).ok().map(|()| m)
    });
    if m.is_none() {
        pflowstat_inc(PflowstatCounters::PflowOnomem);
    }
    m.ok_or(Errno::ENOBUFS)
}

/// `copy_flow_data`: the version 5 record of the direction `i`, `octets` bytes long. The times
/// are milliseconds since the machine came up, in 32 bits.
fn copy_flow_data(st: &PfState, sk: &PfStateKey, i: usize, octets: u64) -> PflowFlow {
    let d = Dir::of(st, i);
    let (creation, expire) = (st.conf.creation, st.expire.get());
    let ms = |t: i32| htonl((t as u32).wrapping_mul(1000));
    PflowFlow {
        src_ip: sk.addr[d.src].addr32(0),
        dest_ip: sk.addr[d.dst].addr32(0),
        if_index_in: htons(d.ifin),
        if_index_out: htons(d.ifout),
        flow_packets: htonl(st.packets[i].get() as u32),
        flow_octets: htonl(octets as u32),
        // Pretend the flow was created or expired when the machine came up when creation is in
        // the future of the last time a package was seen or was created / expired before this
        // machine came up due to pfsync.
        flow_start: if creation < 0 || creation > expire {
            0
        } else {
            ms(creation)
        },
        flow_finish: if expire < 0 { 0 } else { ms(expire) },
        src_port: sk.port[d.src],
        dest_port: sk.port[d.dst],
        protocol: sk.proto,
        tos: st.rule.wire.tos,
        ..PflowFlow::default()
    }
}

/// When the flow of `st` started and ended, as IPFIX records have it: milliseconds since the
/// Epoch, in network order.
fn ipfix_times(st: &PfState) -> (i64, i64) {
    let boot = gettime() - getuptime();
    let (creation, expire) = (i64::from(st.conf.creation), i64::from(st.expire.get()));
    // Pretend the flow was created when the machine came up when creation is in the future of
    // the last time a package was seen due to pfsync.
    let start = if creation > expire { 0 } else { creation };
    (
        ((boot + start) * 1000).to_be(),
        ((boot + expire) * 1000).to_be(),
    )
}

/// `copy_flow_ipfix_4_data`: the IPv4 record of the direction `i`.
fn copy_flow_ipfix_4_data(
    st: &PfState,
    sk: &PfStateKey,
    (flow_start, flow_finish): (i64, i64),
    i: usize,
) -> PflowIpfixFlow4 {
    let d = Dir::of(st, i);
    PflowIpfixFlow4 {
        src_ip: sk.addr[d.src].addr32(0),
        dest_ip: sk.addr[d.dst].addr32(0),
        if_index_in: htonl(u32::from(d.ifin)),
        if_index_out: htonl(u32::from(d.ifout)),
        flow_packets: st.packets[i].get().to_be(),
        flow_octets: st.bytes[i].get().to_be(),
        flow_start,
        flow_finish,
        src_port: sk.port[d.src],
        dest_port: sk.port[d.dst],
        tos: st.rule.wire.tos,
        protocol: sk.proto,
    }
}

/// `copy_flow_ipfix_nat_4_data`: the record of the direction `i` of a translated state, whose
/// ends are `sk`'s before the translation and `skw`'s after it.
fn copy_flow_ipfix_nat_4_data(
    st: &PfState,
    sk: &PfStateKey,
    skw: &PfStateKey,
    (flow_start, flow_finish): (i64, i64),
    i: usize,
) -> PflowIpfixNatFlow4 {
    let d = Dir::of(st, i);
    PflowIpfixNatFlow4 {
        src_ip: sk.addr[d.src].addr32(0),
        dest_ip: sk.addr[d.dst].addr32(0),
        if_index_in: htonl(u32::from(d.ifin)),
        if_index_out: htonl(u32::from(d.ifout)),
        flow_packets: st.packets[i].get().to_be(),
        flow_octets: st.bytes[i].get().to_be(),
        flow_start,
        flow_finish,
        post_src_ip: skw.addr[d.src].addr32(0),
        post_dest_ip: skw.addr[d.dst].addr32(0),
        post_src_port: skw.port[d.src],
        post_dest_port: skw.port[d.dst],
        src_port: sk.port[d.src],
        dest_port: sk.port[d.dst],
        tos: st.rule.wire.tos,
        protocol: sk.proto,
    }
}

/// `copy_flow_ipfix_6_data`: the IPv6 record of the direction `i`.
fn copy_flow_ipfix_6_data(
    st: &PfState,
    sk: &PfStateKey,
    (flow_start, flow_finish): (i64, i64),
    i: usize,
) -> PflowIpfixFlow6 {
    let d = Dir::of(st, i);
    PflowIpfixFlow6 {
        src_ip: sk.addr[d.src].v6(),
        dest_ip: sk.addr[d.dst].v6(),
        if_index_in: htonl(u32::from(d.ifin)),
        if_index_out: htonl(u32::from(d.ifout)),
        flow_packets: st.packets[i].get().to_be(),
        flow_octets: st.bytes[i].get().to_be(),
        flow_start,
        flow_finish,
        src_port: sk.port[d.src],
        dest_port: sk.port[d.dst],
        tos: st.rule.wire.tos,
        protocol: sk.proto,
    }
}

/// `export_pflow(st)`: the flows of a state pf is done with, on every pflow interface. Called
/// under pf's locks or none; it never sleeps.
pub(crate) fn export_pflow(st: &PfState) {
    let key = |wire: bool| st.key[if wire { PF_SK_WIRE } else { PF_SK_STACK }].get();
    let (Some(sk), Some(skw)) = (
        key(st.conf.direction == PF_IN),
        key(st.conf.direction == PF_OUT),
    ) else {
        return;
    };

    let r = smr::read();
    let mut word = &PFLOWIF_LIST;
    while let Some(e) = word.load(&r) {
        let e = e.get();
        let mut m = e.sc.sc_mtx.lock();
        // Version 5 has IPv4 flows only.
        if sk.af == AF_INET || (sk.af == AF_INET6 && m.version == PFLOW_PROTO_10) {
            // The C drops the error too.
            let _ = export_pflow_if(e.sc, &mut m, st, sk, skw);
        }
        drop(m);
        word = &e.next;
    }
}

/// `export_pflow_if(st, sk, skw, sc)`: the state's flows on one interface, if it runs. Version
/// 5 counts bytes in 32 bits: a flow with more is split over several records.
fn export_pflow_if(
    sc: &'static Pflow,
    m: &mut PflowM,
    st: &PfState,
    sk: &PfStateKey,
    skw: &PfStateKey,
) -> Result<(), Errno> {
    if m.dead || !sc.running() {
        return Ok(());
    }

    if m.version == PFLOW_PROTO_10 {
        return pflow_pack_flow_ipfix(sc, m, st, sk, skw);
    }

    // flow > PFLOW_MAXBYTES need special handling
    let mut left = [st.bytes[0].get(), st.bytes[1].get()];
    for i in [0, 1] {
        while left[i] > PFLOW_MAXBYTES {
            let mut bytes = [0; 2];
            bytes[i] = PFLOW_MAXBYTES;
            pflow_pack_flow(sc, m, st, sk, bytes)?;
            left[i] -= PFLOW_MAXBYTES;
        }
    }
    pflow_pack_flow(sc, m, st, sk, left)
}

/// `copy_flow_to_m`, `copy_flow_ipfix_4_to_m` and `copy_flow_ipfix_6_to_m`: `record` added to
/// the packet of its kind, made for the first one, which goes when it is full. `ENOBUFS`, the
/// record lost, without an mbuf.
fn pflow_add(
    sc: &'static Pflow,
    m: &mut PflowM,
    set: PflowSet,
    record: &[u8],
) -> Result<(), Errno> {
    let hdr = if m.version == PFLOW_PROTO_5 {
        PFLOW_HDRLEN
    } else {
        PFLOW_SET_HDRLEN
    };
    let buf = &mut m.bufs[set as usize];
    let p = match &mut buf.m {
        Some(p) => p,
        none => {
            let p = pflow_get_mbuf(&[0; PFLOW_HDRLEN][..hdr])?;
            buf.count = 0;
            Pin::static_ref(&sc.sc_tmo[set as usize]).add_sec(PFLOW_TIMEOUT);
            none.insert(p)
        }
    };

    let off = (hdr + buf.count as usize * record.len()) as i32;
    if let Err(e) = m_copyback(p, off, record, M_DONTWAIT) {
        // Not even a part of it.
        let over = p.m_pkthdr().len.get() - off;
        if over > 0 {
            m_adj(p, -over);
        }
        pflowstat_inc(PflowstatCounters::PflowOnomem);
        return Err(e);
    }

    pflowstat_inc(PflowstatCounters::PflowFlows);
    m.gcounter = m.gcounter.wrapping_add(1);
    buf.count += 1;

    let max = match set {
        PflowSet::V6 => m.max6,
        PflowSet::V4 | PflowSet::Nat4 => m.max4,
    };
    if buf.count >= max {
        return pflow_sendout(sc, m, set);
    }
    Ok(())
}

/// `pflow_pack_flow(st, sk, sc)`: the version 5 records of the directions that have `bytes`.
fn pflow_pack_flow(
    sc: &'static Pflow,
    m: &mut PflowM,
    st: &PfState,
    sk: &PfStateKey,
    bytes: [u64; 2],
) -> Result<(), Errno> {
    let mut ret = Ok(());
    for (i, octets) in bytes.into_iter().enumerate() {
        if octets != 0 {
            let flow = copy_flow_data(st, sk, i, octets);
            ret = pflow_add(sc, m, PflowSet::V4, bytes_of(core::slice::from_ref(&flow)));
        }
    }
    ret
}

/// `pflow_pack_flow_ipfix(st, sk, skw, sc)`: the IPFIX records of the directions that saw
/// bytes, a translated IPv4 state's of the kind that has both ends.
fn pflow_pack_flow_ipfix(
    sc: &'static Pflow,
    m: &mut PflowM,
    st: &PfState,
    sk: &PfStateKey,
    skw: &PfStateKey,
) -> Result<(), Errno> {
    let is_nat = !ptr::eq(sk, skw);
    let times = ipfix_times(st);
    let mut ret = Ok(());
    for i in [0, 1] {
        if st.bytes[i].get() == 0 {
            continue;
        }
        ret = if sk.af == AF_INET6 {
            let flow = copy_flow_ipfix_6_data(st, sk, times, i);
            pflow_add(sc, m, PflowSet::V6, bytes_of(core::slice::from_ref(&flow)))
        } else if is_nat {
            let flow = copy_flow_ipfix_nat_4_data(st, sk, skw, times, i);
            pflow_add(
                sc,
                m,
                PflowSet::Nat4,
                bytes_of(core::slice::from_ref(&flow)),
            )
        } else {
            let flow = copy_flow_ipfix_4_data(st, sk, times, i);
            pflow_add(sc, m, PflowSet::V4, bytes_of(core::slice::from_ref(&flow)))
        };
    }
    ret
}

/// The interface of a timeout's record, its mutex held; `None` once it is being destroyed.
fn pflow_timed(arg: &AnyArc) -> Option<(&'static Pflow, MutexedGuard<'static, PflowM>)> {
    let sc = arg.downcast_ref::<PflowEntry>()?.sc;
    let m = sc.sc_mtx.lock();
    if m.dead {
        return None;
    }
    Some((sc, m))
}

/// `pflow_timeout(v)`: the IPv4 packet has waited long enough.
fn pflow_timeout(v: &AnyArc) {
    if let Some((sc, mut m)) = pflow_timed(v) {
        let _ = pflow_sendout(sc, &mut m, PflowSet::V4);
    }
}

/// `pflow_timeout_nat(v)`: the packet of translated flows.
fn pflow_timeout_nat(v: &AnyArc) {
    if let Some((sc, mut m)) = pflow_timed(v) {
        let _ = pflow_sendout(sc, &mut m, PflowSet::Nat4);
    }
}

/// `pflow_timeout6(v)`: the IPv6 packet.
fn pflow_timeout6(v: &AnyArc) {
    if let Some((sc, mut m)) = pflow_timed(v) {
        let _ = pflow_sendout(sc, &mut m, PflowSet::V6);
    }
}

/// `pflow_timeout_tmpl(v)`: the templates again; not when the interface has gone back to
/// version 5 since.
fn pflow_timeout_tmpl(v: &AnyArc) {
    if let Some((sc, mut m)) = pflow_timed(v)
        && m.version == PFLOW_PROTO_10
    {
        let _ = pflow_sendout_ipfix_tmpl(sc, &mut m);
    }
}

/// `pflow_flush(sc)`: every packet that holds a record sent. Under `sc_mtx`, which the C takes
/// here and gives back.
fn pflow_flush(sc: &'static Pflow, m: &mut PflowM) {
    for set in [PflowSet::Nat4, PflowSet::V4, PflowSet::V6] {
        let _ = pflow_sendout(sc, m, set);
    }
}

/// `pflow_sendout_v5(sc)` and `pflow_sendout_ipfix(sc, af, size, tmpl)`: the packet of the kind
/// `set`, if it holds a record, given its headers and to the task that sends it; dropped when
/// the interface no longer runs.
fn pflow_sendout(sc: &'static Pflow, m: &mut PflowM, set: PflowSet) -> Result<(), Errno> {
    sc.sc_tmo[set as usize].del();

    let buf = &mut m.bufs[set as usize];
    let count = buf.count;
    let Some(mut p) = buf.m.take() else {
        return Ok(());
    };
    if !sc.running() {
        return Ok(());
    }

    pflowstat_inc(PflowstatCounters::PflowPackets);
    if m.version == PFLOW_PROTO_5 {
        let tv = getnanotime();
        let h = PflowHeader {
            version: htons(u16::from(PFLOW_PROTO_5)),
            count: htons(count as u16),
            uptime_ms: htonl((getuptime() as u32).wrapping_mul(1000)),
            // XXX 2038
            time_sec: htonl(tv.tv_sec as u32),
            time_nanosec: htonl(tv.tv_nsec as u32),
            // The flows before the packet's first.
            flow_sequence: htonl(m.gcounter.wrapping_sub(count)),
            engine_type: PFLOW_ENGINE_TYPE,
            engine_id: PFLOW_ENGINE_ID,
            reserved1: 0,
            reserved2: 0,
        };
        pflow_put_hdr(&mut p, bytes_of(core::slice::from_ref(&h)))?;
    } else {
        let set_length = p.m_pkthdr().len.get() as u16;
        let h = PflowSetHeader {
            set_id: htons(set.tmpl()),
            set_length: htons(set_length),
        };
        pflow_put_hdr(&mut p, bytes_of(core::slice::from_ref(&h)))?;
        p = pflow_v10_hdr(p, m.sequence)?;
        m.sequence = m.sequence.wrapping_add(count);
    }
    pflow_enqueue(sc, p);
    Ok(())
}

/// The header `h` written at the start of the packet, where [`pflow_get_mbuf`] left room.
fn pflow_put_hdr(p: &mut Mbuf, h: &[u8]) -> Result<(), Errno> {
    let r = m_copyback(p, 0, h, M_DONTWAIT);
    if r.is_err() {
        pflowstat_inc(PflowstatCounters::PflowOnomem);
    }
    r
}

/// The `struct pflow_v10_header` of the set in `p`, in front of it. `ENOBUFS`, the packet
/// lost, without an mbuf for it.
fn pflow_v10_hdr(p: MbufBox, sequence: u32) -> Result<MbufBox, Errno> {
    let length = PFLOW_IPFIX_HDRLEN as u16 + p.m_pkthdr().len.get() as u16;
    let Some(mut p) = m_prepend(p, PFLOW_IPFIX_HDRLEN as i32, M_DONTWAIT) else {
        pflowstat_inc(PflowstatCounters::PflowOnomem);
        return Err(Errno::ENOBUFS);
    };
    let h10 = PflowV10Header {
        version: htons(u16::from(PFLOW_PROTO_10)),
        length: htons(length),
        // XXX 2038
        time_sec: htonl(gettime() as u32),
        flow_sequence: htonl(sequence),
        observation_dom: htonl(u32::from(PFLOW_ENGINE_TYPE)),
    };
    pflow_put_hdr(&mut p, bytes_of(core::slice::from_ref(&h10)))?;
    Ok(p)
}

/// The datagram `p` left for the interface's softnet task; dropped when 8,192 wait.
fn pflow_enqueue(sc: &'static Pflow, p: MbufBox) {
    if !mq_enqueue(&sc.sc_outputqueue, p)
        && let Some(tq) = net_tq(sc.sc_if.if_index.get())
    {
        task_add(tq, Pin::static_ref(&sc.sc_outputtask));
    }
}

/// `pflow_sendout_ipfix_tmpl(sc)`: the templates sent, and the timeout for the next time set,
/// while the interface runs.
fn pflow_sendout_ipfix_tmpl(sc: &'static Pflow, m: &mut PflowM) -> Result<(), Errno> {
    sc.sc_tmo_tmpl.del();

    if !sc.running() {
        return Ok(());
    }
    Pin::static_ref(&sc.sc_tmo_tmpl).add_sec(PFLOW_TMPL_TIMEOUT);

    let p = pflow_get_mbuf(bytes_of(core::slice::from_ref(&PFLOW_TMPL_IPFIX)))?;
    pflowstat_inc(PflowstatCounters::PflowPackets);
    let p = pflow_v10_hdr(p, m.sequence)?;
    pflow_enqueue(sc, p);
    Ok(())
}

/// `pflow_sendout_mbuf(sc, m)`: the datagram counted and sent to the collector; `EINVAL`, the
/// datagram dropped, when the socket is gone.
fn pflow_sendout_mbuf(sc: &Pflow, p: &mut PflowP, m: MbufBox) -> Result<(), Errno> {
    if let Some(c) = sc.sc_if.if_counters.get() {
        let len = m.m_pkthdr().len.get();
        counters_pkt(
            c,
            IfCounters::IfcOpackets,
            IfCounters::IfcObytes,
            len as u64,
        );
    }

    match (&p.so, p.send_nam.get_mut()) {
        (Some(so), Some(nam)) => glue().send(so, nam, m),
        _ => Err(Errno::EINVAL),
    }
}

/// `pflow_sysctl(name, namelen, oldp, oldlenp, newp, newlen)`: `net.pflow.stats`, read only.
pub fn pflow_sysctl(name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    use PflowstatCounters as C;

    let [n] = *name else {
        return Err(Errno::ENOTDIR);
    };

    match n {
        NET_PFLOW_STATS => {
            if req.newp != 0 {
                return Err(Errno::EPERM);
            }

            let c = PFLOW_COUNTERS.read();
            let pflowstats = Pflowstats {
                pflow_flows: c[C::PflowFlows as usize],
                pflow_packets: c[C::PflowPackets as usize],
                pflow_onomem: c[C::PflowOnomem as usize],
                pflow_oerrors: c[C::PflowOerrors as usize],
            };
            let mut sp = [0u8; size_of::<Pflowstats>()];
            sp.copy_from_slice(bytes_of(core::slice::from_ref(&pflowstats)));
            structure(req, &mut sp)
        }
        _ => Err(Errno::EOPNOTSUPP),
    }
}

/// The interfaces an earlier test left listed forgotten, never retired: their records live in
/// that test's memory (`testing.md`, the test resets).
#[cfg(test)]
pub(crate) fn pflow_test_reset() {
    let w = PFLOWIF_LK.lock();
    core::mem::forget(PFLOWIF_LIST.take(&w));
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::sync::{Mutex, MutexGuard, PoisonError};
    use std::vec::Vec;

    use hal::ds::owned::OwnedList;
    use hal::mem::pool::PR_NOWAIT;
    use hal::user::bytes_of_mut;
    use sysdefs::net::if_::IfData;
    use sysdefs::net::pfvar::{PfAddr, PfRuleWire};
    use sysdefs::netinet::in_::InAddr;

    use super::*;
    use crate::net::if_::tests::{UBUF, as_user, with_softnets};
    use crate::net::if_::{
        if_clone_destroy, if_getdata, if_ioctl, if_put, if_unit, test_ifnet, test_packet,
    };
    use crate::net::mbuf::{MBUFPL, m_copydata, mcl_nout};
    use crate::net::pf::pd::testpd::Rng;
    use crate::net::pf::pfvar_priv::{
        PF_STATE_KEY_PL, PF_STATE_PL, PfStateConf, PfStateHandles, PfStateKeyRef, PfStateRef,
        testpf,
    };
    use crate::net::route::tests::sin;
    use crate::netinet::in_pcb::testinet::{self, InetDriver};
    use crate::netinet::tcp_subr::testtcp;
    use crate::netinet::udp_usrreq::udp_init;
    use crate::proc::Thread;
    use crate::testutil::{fail_pool, fail_pool_after};
    use crate::time::{tc, timeout};

    type G = testinet::G;

    /// What a test holds until it ends: the clock's lock, the timeout wheel's, pf's turn and the
    /// network fixture's, in the order they are taken.
    struct Held {
        p: &'static Thread<G>,
        /// The mbufs and clusters out when the test began.
        out: (u64, u64),
        _locks: [MutexGuard<'static, ()>; 4],
    }

    /// The interfaces a test leaves are destroyed, what they have waiting dropped, and every
    /// packet of the test is back: the pools' counts are the whole process's.
    impl Drop for Held {
        fn drop(&mut self) {
            if std::thread::panicking() {
                return;
            }
            for unit in 0..=10 {
                if let Some(ifp) = attached(unit) {
                    let _ = flushed(pflow_of(ifp));
                    assert_eq!(destroy(unit, self.p), Ok(()));
                }
            }
            assert!(PFLOWIF_LIST.load(&smr::read()).is_none(), "a unit over 10");
            assert_eq!((MBUFPL.nout(), mcl_nout()), self.out, "all given back");
        }
    }

    /// The address of the tests' interface, for the regress's 127.0.0.1.
    const SRC: [u8; 4] = [10, 0, 2, 15];
    /// The collector, a neighbour on that interface.
    const DST: [u8; 4] = [10, 0, 2, 2];
    /// Its port in the regress.
    const PORT: u16 = 9996;

    /// `a` as a key's address.
    const fn v4(a: [u8; 4]) -> [u8; 16] {
        let mut b = [0; 16];
        (b[0], b[1], b[2], b[3]) = (a[0], a[1], a[2], a[3]);
        b
    }

    fn locked(l: &'static Mutex<()>) -> MutexGuard<'static, ()> {
        l.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Nothing steps the clock or ticks the wheel beside the test; pf's pools, the interface
    /// layer, UDP and no pflow interface.
    fn setup() -> (Held, &'static Thread<G>) {
        let clock = locked(&tc::tests::LOCK);
        let wheel = locked(&timeout::tests::LOCK);
        timeout::startup(100, 10_000, 10_000_000);
        let turn = testpf::setup();
        let (net, p) = testtcp::setup();
        timeout::timeout_test_reset();
        udp_init::<G>();
        pflow_test_reset();
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| pflowattach::<G>(1));
        let held = Held {
            p,
            out: (MBUFPL.nout(), mcl_nout()),
            _locks: [clock, wheel, turn, net],
        };
        (held, p)
    }

    /// Gives a lock back when it goes, also when a test fails under it: the next test's setup
    /// would wait for it for ever.
    struct Back(fn());

    impl Drop for Back {
        fn drop(&mut self) {
            (self.0)();
        }
    }

    /// `f` under the kernel lock (the cloners' and the requests' context).
    fn klocked<R>(f: impl FnOnce() -> R) -> R {
        hal::sync::klock::kernel_lock();
        let _back = Back(hal::sync::klock::kernel_unlock);
        f()
    }

    /// The interface `pflow<unit>`, if it is attached.
    fn attached(unit: u32) -> Option<&'static Ifnet> {
        let ifp = klocked(|| if_unit(&clone_name(b"pflow", unit)))?;
        if_put(Some(ifp));
        Some(ifp)
    }

    /// `ifconfig pflow<unit> create`.
    fn create(unit: u32) -> &'static Ifnet {
        assert_eq!(klocked(|| PFLOW_CLONER.create(unit as i32)), Ok(()));
        attached(unit).expect("created")
    }

    /// `ifconfig pflow<unit> destroy`, the softnets' `curproc` the thread `p`: their task may
    /// send what waits first.
    fn destroy(unit: u32, p: &'static Thread<G>) -> Result<(), Errno> {
        let name: Vec<u8> = clone_name(b"pflow", unit)
            .iter()
            .copied()
            .take_while(|c| *c != 0)
            .collect();
        let enter = || G::set_curproc(Some(p));
        klocked(|| with_softnets(enter, || if_clone_destroy(&name)))
    }

    /// The driver's answer to a request, as `if_ioctl` asks it, under both locks.
    fn req(ifp: &'static Ifnet, cmd: u64, ifr: &mut Ifreq) -> Result<(), Errno> {
        klocked(|| {
            netlock::lock();
            let _back = Back(netlock::unlock);
            if_ioctl(ifp, cmd, bytes_of_mut(core::slice::from_mut(ifr)))
        })
    }

    /// `SIOCSETPFLOW` of `r`.
    fn set(ifp: &'static Ifnet, r: &Pflowreq) -> Result<(), Errno> {
        UserPtr::<Pflowreq>::new(UBUF).copyout(r).expect("copyout");
        let mut ifr = Ifreq::zeroed();
        ifr.set_ifr_data(UBUF as u64);
        req(ifp, SIOCSETPFLOW, &mut ifr)
    }

    /// `SIOCGETPFLOW`.
    fn get(ifp: &'static Ifnet) -> Pflowreq {
        let mut ifr = Ifreq::zeroed();
        ifr.set_ifr_data(UBUF as u64);
        assert_eq!(req(ifp, SIOCGETPFLOW, &mut ifr), Ok(()));
        UserPtr::<Pflowreq>::new(UBUF).copyin().expect("copyin")
    }

    /// `ifconfig pflow0 mtu <mtu>`, as the driver is asked.
    fn mtu(ifp: &'static Ifnet, mtu: i32) -> Result<(), Errno> {
        let mut ifr = Ifreq::zeroed();
        ifr.set_ifr_mtu(mtu);
        req(ifp, SIOCSIFMTU, &mut ifr)
    }

    /// A `sockaddr_in` in a `sockaddr_storage`.
    fn ss(a: [u8; 4], port: u16) -> SockaddrStorage {
        let sin = SockaddrIn {
            sin_len: 16,
            sin_family: AF_INET,
            sin_port: port.to_be(),
            sin_addr: InAddr {
                s_addr: u32::from_ne_bytes(a),
            },
            ..SockaddrIn::default()
        };
        let mut s = SockaddrStorage::zeroed();
        assert!(pod::put(
            bytes_of_mut(core::slice::from_mut(&mut s)),
            0,
            &sin
        ));
        s
    }

    /// A `sockaddr_in6` of `a` in a `sockaddr_storage`.
    fn ss6(a: [u8; 16], port: u16) -> SockaddrStorage {
        let sin6 = SockaddrIn6 {
            sin6_len: 28,
            sin6_family: AF_INET6,
            sin6_port: port.to_be(),
            sin6_addr: In6Addr { s6_addr: a },
            ..SockaddrIn6::default()
        };
        let mut s = SockaddrStorage::zeroed();
        assert!(pod::put(
            bytes_of_mut(core::slice::from_mut(&mut s)),
            0,
            &sin6
        ));
        s
    }

    /// A request for the collector `dst`.
    fn to(dst: SockaddrStorage) -> Pflowreq {
        Pflowreq {
            flowdst: dst,
            addrmask: PFLOW_MASK_DSTIP,
            ..Pflowreq::default()
        }
    }

    /// A request for the version `version`.
    fn speak(version: u8) -> Pflowreq {
        Pflowreq {
            addrmask: PFLOW_MASK_VERSION,
            version,
            ..Pflowreq::default()
        }
    }

    /// The interface the datagrams leave by.
    fn wire() -> (&'static Ifnet, &'static InetDriver) {
        testinet::iface(b"em9", SRC)
    }

    /// `pflow<unit>` that sends version `version` to the collector (after [`wire`]), its first
    /// templates taken off.
    fn collector(unit: u32, version: u8) -> &'static Pflow {
        let ifp = create(unit);
        let r = Pflowreq {
            addrmask: PFLOW_MASK_DSTIP | PFLOW_MASK_VERSION,
            version,
            ..to(ss(DST, PORT))
        };
        assert_eq!(set(ifp, &r), Ok(()));
        let sc = pflow_of(ifp);
        assert!(sc.running());
        assert_eq!(datagrams(sc).len(), usize::from(version == PFLOW_PROTO_10));
        sc
    }

    /// The datagrams that wait for the task, taken off its queue.
    fn datagrams(sc: &Pflow) -> Vec<Vec<u8>> {
        let mut ml = mq_delist(&sc.sc_outputqueue);
        let mut v = Vec::new();
        while let Some(m) = ml_dequeue(&mut ml) {
            let mut b = std::vec![0; m.m_pkthdr().len.get() as usize];
            m_copydata(&m, 0, &mut b);
            v.push(b);
        }
        v
    }

    /// Every packet that holds a record sent, as a request does it.
    fn flushed(sc: &'static Pflow) -> Vec<Vec<u8>> {
        pflow_flush(sc, &mut sc.sc_mtx.lock());
        datagrams(sc)
    }

    /// The counters, as `netstat -s` reads them.
    fn stats() -> [u64; PFLOW_NCOUNTERS] {
        PFLOW_COUNTERS.read()
    }

    /// The packets and bytes sent, as `netstat -I` reads them (`if_getdata`).
    fn counted(ifp: &Ifnet) -> (u64, u64) {
        let mut d: IfData = hal::user::zeroed();
        if_getdata(ifp, &mut d);
        (d.ifi_opackets, d.ifi_obytes)
    }

    fn be16(b: &[u8], off: usize) -> u16 {
        u16::from_be_bytes([b[off], b[off + 1]])
    }

    fn be32(b: &[u8], off: usize) -> u32 {
        u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
    }

    /// What a state says of its flow. The default is the regress's (`flow.10_4`): 41,700 bytes
    /// from port 12345 to port 12346 over `lo0`, seen by the state its first packet made on
    /// the way in.
    struct Flow {
        dir: u8,
        ifs: (u16, u16),
        tos: u8,
        packets: [u64; 2],
        bytes: [u64; 2],
        times: (i32, i32),
    }

    impl Default for Flow {
        fn default() -> Self {
            Self {
                dir: PF_IN,
                ifs: (3, 3),
                tos: 0,
                packets: [0xe, 0xd],
                bytes: [0xa2e4, 0x2b0],
                times: (100, 160),
            }
        }
    }

    /// The addresses, the ports and the family of a key.
    #[derive(Clone, Copy)]
    struct Ends([[u8; 16]; 2], [u16; 2], u8);

    impl Ends {
        /// `flow.10_4`'s: as a state on the way in has them, the source first.
        const LO4: Self = Self([v4([10, 11, 12, 13]); 2], [0x3039, 0x303a], AF_INET);

        fn key(self) -> PfStateKeyRef {
            let addr = self.0.map(|addr8| PfAddr { addr8 });
            let port = self.1.map(u16::to_be);
            PF_STATE_KEY_PL
                .get_homed(PR_NOWAIT, || PfStateKey::new(addr, port, 0, 7, self.2, 6))
                .expect("a key")
        }
    }

    impl Flow {
        /// The state with one key for both sides.
        fn state(&self, ends: Ends) -> PfStateRef {
            let k = ends.key();
            self.with_keys(k.clone(), k)
        }

        /// The state of a translated flow.
        fn nat(&self, wire: Ends, stack: Ends) -> PfStateRef {
            self.with_keys(wire.key(), stack.key())
        }

        fn with_keys(&self, wire: PfStateKeyRef, stack: PfStateKeyRef) -> PfStateRef {
            let conf = PfStateConf {
                direction: self.dir,
                creation: self.times.0,
                ..PfStateConf::default()
            };
            let mut rule = PfRuleWire::zeroed();
            rule.tos = self.tos;
            let h = PfStateHandles {
                rule: testpf::rule_of(rule, |_| {}),
                anchor: None,
                natrule: None,
                kif: testpf::kif("em0"),
                match_rules: OwnedList::new(),
            };
            let st = PF_STATE_PL
                .get_homed(PR_NOWAIT, || PfState::new(conf, h, 0, 0))
                .expect("a state");
            assert!(st.key[PF_SK_WIRE].set(wire).is_ok());
            assert!(st.key[PF_SK_STACK].set(stack).is_ok());
            for i in [0, 1] {
                st.packets[i].set(self.packets[i]);
                st.bytes[i].set(self.bytes[i]);
            }
            st.expire.set(self.times.1);
            st.if_index_in.set(self.ifs.0);
            st.if_index_out.set(self.ifs.1);
            st
        }

        /// The two times as IPFIX has them, 16 bytes.
        fn ms(&self) -> Vec<u8> {
            let boot = gettime() - getuptime();
            let ms = |t: i32| ((boot + i64::from(t)) * 1000).to_be_bytes();
            [ms(self.times.0), ms(self.times.1)].concat()
        }
    }

    /// The bytes of an IPFIX datagram with one set `id` of `records`.
    fn ipfix(sequence: u32, id: u16, records: &[u8]) -> Vec<u8> {
        let len = records.len() as u16;
        [
            &10u16.to_be_bytes()[..],
            &(len + 20).to_be_bytes(),
            &(gettime() as u32).to_be_bytes(),
            &sequence.to_be_bytes(),
            &42u32.to_be_bytes(),
            &id.to_be_bytes(),
            &(len + 4).to_be_bytes(),
            records,
        ]
        .concat()
    }

    /// The bytes of a version 5 datagram of `count` records.
    fn v5(sequence: u32, count: u16, records: &[u8]) -> Vec<u8> {
        let tv = getnanotime();
        [
            &5u16.to_be_bytes()[..],
            &count.to_be_bytes(),
            &(getuptime() as u32).wrapping_mul(1000).to_be_bytes(),
            &(tv.tv_sec as u32).to_be_bytes(),
            &(tv.tv_nsec as u32).to_be_bytes(),
            &sequence.to_be_bytes(),
            &[42, 42, 0, 0],
            records,
        ]
        .concat()
    }

    /// `template.v10` of the regress, the elements by their numbers (RFC 5102).
    #[test]
    fn the_templates_are_the_regress_s_byte_for_byte() {
        // sourceIPv4Address(4) .. ipClassOfService(1), protocolIdentifier(1)
        const V4: [(u16, u16); 12] = [
            (8, 4),
            (12, 4),
            (10, 4),
            (14, 4),
            (2, 8),
            (1, 8),
            (152, 8),
            (153, 8),
            (7, 2),
            (11, 2),
            (5, 1),
            (4, 1),
        ];
        // The post-translation addresses and ports between the times and the ports.
        const POST: [(u16, u16); 4] = [(225, 4), (226, 4), (227, 2), (228, 2)];
        let nat: Vec<_> = [&V4[..8], &POST, &V4[8..]].concat();
        let v6: Vec<_> = [&[(27, 16), (28, 16)], &V4[2..]].concat();
        let mut want: Vec<u8> = Vec::new();
        let mut sizes: Vec<usize> = Vec::new();
        for (id, fields) in [(256u16, &V4[..]), (257, &nat), (258, &v6)] {
            want.extend(id.to_be_bytes());
            want.extend((fields.len() as u16).to_be_bytes());
            for (field, len) in fields {
                want.extend(field.to_be_bytes());
                want.extend(len.to_be_bytes());
            }
            sizes.push(fields.iter().map(|(_, len)| usize::from(*len)).sum());
        }
        let set = [
            &2u16.to_be_bytes()[..],
            &(want.len() as u16 + 4).to_be_bytes(),
            &want,
        ]
        .concat();
        assert_eq!(bytes_of(core::slice::from_ref(&PFLOW_TMPL_IPFIX)), &set[..]);
        // And the records are as long as their templates say.
        assert_eq!(
            sizes,
            [
                size_of::<PflowIpfixFlow4>(),
                size_of::<PflowIpfixNatFlow4>(),
                size_of::<PflowIpfixFlow6>()
            ]
        );
    }

    /// `ifconfig.ok` of the regress: each step's request, and what `ifconfig pflow0` reads
    /// after it.
    #[test]
    fn the_requests_answer_as_the_regress_s_ifconfig() {
        let (_g, p) = setup();
        let _em = wire();
        let ifp = create(0);
        assert_eq!(ifp.if_type.get(), IFT_PFLOW);
        assert_eq!(ifp.if_hdrlen.get(), 24);
        assert_eq!(ifp.if_xflags.get() & IFXF_CLONED, IFXF_CLONED);
        assert_eq!(req(ifp, SIOCSIFFLAGS, &mut Ifreq::zeroed()), Ok(()));

        let none = SockaddrStorage::zeroed();
        let (src, dst) = (ss(SRC, 0), ss(DST, PORT));
        let from = |flowsrc| Pflowreq {
            flowsrc,
            addrmask: PFLOW_MASK_SRCIP,
            ..Pflowreq::default()
        };
        let both = Pflowreq {
            flowsrc: src,
            addrmask: PFLOW_MASK_SRCIP | PFLOW_MASK_DSTIP,
            ..to(dst)
        };
        // A length the caller left out is the kernel's to give.
        let mut short = dst;
        short.ss_len = 0;
        const UP: i32 = 0x1;
        const RUN: i32 = 0x41;
        let bad = Err(Errno::EINVAL);
        let steps = [
            ("up", speak(5), Ok(()), UP, 1492, none, none, 5),
            (
                "invalid flowdst port",
                to(ss(DST, 0)),
                Ok(()),
                UP,
                1492,
                none,
                ss(DST, 0),
                5,
            ),
            ("flowdst set", to(short), Ok(()), RUN, 1492, none, dst, 5),
            ("flowsrc", from(src), Ok(()), RUN, 1492, src, dst, 5),
            ("unset flowdst", to(none), Ok(()), UP, 1492, src, none, 5),
            ("unset flowsrc", from(none), Ok(()), UP, 1492, none, none, 5),
            ("both", both, Ok(()), RUN, 1492, src, dst, 5),
            ("proto 9", speak(9), bad, RUN, 1492, src, dst, 5),
            ("proto 10", speak(10), Ok(()), RUN, 1448, src, dst, 10),
            ("proto 23", speak(23), bad, RUN, 1448, src, dst, 10),
            ("proto 5", speak(5), Ok(()), RUN, 1492, src, dst, 5),
            (
                "flowdst 0.0.0.0:0",
                to(ss([0; 4], 0)),
                Ok(()),
                UP,
                1492,
                src,
                ss([0; 4], 0),
                5,
            ),
            (
                "flowdst 0.0.0.0:1234",
                to(ss([0; 4], 1234)),
                Ok(()),
                UP,
                1492,
                src,
                ss([0; 4], 1234),
                5,
            ),
            (
                "flowsrc 0.0.0.0",
                from(ss([0; 4], 0)),
                Ok(()),
                UP,
                1492,
                ss([0; 4], 0),
                ss([0; 4], 1234),
                5,
            ),
        ];
        for (name, r, answer, flags, m, flowsrc, flowdst, version) in steps {
            assert_eq!(set(ifp, &r), answer, "{name}");
            assert_eq!(ifp.if_flags.get(), flags, "{name}: flags");
            assert_eq!(ifp.if_mtu.get(), m, "{name}: mtu");
            let want = Pflowreq {
                flowsrc,
                flowdst,
                version,
                ..Pflowreq::default()
            };
            assert_eq!(get(ifp), want, "{name}");
        }

        // Down and up again: it runs only while it is up.
        assert_eq!(set(ifp, &both), Ok(()));
        ifp.if_flags.set(IFF_RUNNING);
        assert_eq!(req(ifp, SIOCSIFFLAGS, &mut Ifreq::zeroed()), Ok(()));
        assert_eq!(ifp.if_flags.get(), 0);
        ifp.if_flags.set(IFF_UP);
        assert_eq!(req(ifp, SIOCSIFADDR, &mut Ifreq::zeroed()), Ok(()));
        assert_eq!(ifp.if_flags.get(), RUN);

        assert_eq!(destroy(0, p), Ok(()));
        assert!(attached(0).is_none());
        // The unit may be made again, with nothing of the old one.
        let ifp = create(0);
        assert_eq!(
            get(ifp),
            Pflowreq {
                version: 5,
                ..Pflowreq::default()
            }
        );
    }

    #[test]
    fn the_mtu_gives_the_most_records_a_packet_takes() {
        let (_g, _p) = setup();
        let _em = wire();
        // The request; if_mtu, sc_maxcount for version 5; if_mtu, sc_maxcount4 and
        // sc_maxcount6 for version 10.
        let cases = [
            (72, (52, 0), (44, 0, 0)),
            (99, (52, 0), (44, 0, 0)),
            (100, (100, 1), (44, 0, 0)),
            (110, (100, 1), (44, 1, 0)),
            (122, (100, 1), (110, 1, 1)),
            (1500, (1492, 30), (1448, 22, 18)),
            (2048, (1492, 30), (1994, 30, 25)),
            // Clamped at MCLBYTES.
            (9000, (1492, 30), (1994, 30, 25)),
            (i32::MAX, (1492, 30), (1994, 30, 25)),
            // Row 696: a size_t, so a large one.
            (-1, (1492, 30), (2024, 30, 30)),
            (i32::MIN, (1492, 30), (2024, 30, 30)),
        ];
        let ifp = create(0);
        let sc = pflow_of(ifp);
        for version in [5, 10] {
            assert_eq!(set(ifp, &speak(version)), Ok(()));
            for (ask, five, ten) in cases {
                assert_eq!(mtu(ifp, ask), Ok(()));
                let m = sc.sc_mtx.lock();
                if version == 5 {
                    assert_eq!((ifp.if_mtu.get(), m.max4), five, "{ask}");
                } else {
                    assert_eq!((ifp.if_mtu.get(), m.max4, m.max6), ten, "{ask}");
                }
            }
            let before = ifp.if_mtu.get();
            for ask in [71, 1, 0] {
                assert_eq!(mtu(ifp, ask), Err(Errno::EINVAL), "{ask}");
            }
            assert_eq!(ifp.if_mtu.get(), before);
        }
    }

    #[test]
    fn a_set_asks_the_superuser_before_it_reads_the_request() {
        let (_g, p) = setup();
        let _em = wire();
        let ifp = create(0);
        // No user memory at 0.
        let mut ifr = Ifreq::zeroed();
        let r = as_user(p, || req(ifp, SIOCSETPFLOW, &mut ifr));
        assert_eq!(r, Err(Errno::EPERM));
        assert_eq!(req(ifp, SIOCSETPFLOW, &mut ifr), Err(Errno::EFAULT));
        assert_eq!(req(ifp, SIOCGETPFLOW, &mut ifr), Err(Errno::EFAULT));
        assert_eq!(
            as_user(p, || set(ifp, &to(ss(DST, PORT)))),
            Err(Errno::EPERM)
        );
        // Anyone may ask.
        assert_eq!(as_user(p, || get(ifp)).flowdst, SockaddrStorage::zeroed());
        assert!(!pflow_of(ifp).running());
        assert_eq!(set(ifp, &to(ss(DST, PORT))), Ok(()));
        assert!(pflow_of(ifp).running());
    }

    #[test]
    fn other_requests_and_packets_are_refused() {
        let (_g, p) = setup();
        let ifp = create(1);
        let sc = pflow_of(ifp);
        for cmd in [sysdefs::net::sockio::SIOCGIFMTU, 0] {
            assert_eq!(req(ifp, cmd, &mut Ifreq::zeroed()), Err(Errno::ENOTTY));
        }
        let dst = sin([10, 0, 0, 1]);
        let view = SockaddrView::new(&dst).expect("an address");
        let before = MBUFPL.nout();
        let m = test_packet(0, 60);
        assert_eq!(
            crate::net::if_::tests::netted(|net| ifp.driver().output(ifp, m, view, None, net)),
            Err(Errno::EAFNOSUPPORT)
        );
        assert_eq!(MBUFPL.nout(), before, "the packet is freed");

        // A request that waited while the interface was destroyed.
        sc.sc_lock.write().dying = true;
        for cmd in [SIOCSIFFLAGS, SIOCSIFMTU, SIOCGETPFLOW, SIOCSETPFLOW] {
            assert_eq!(req(ifp, cmd, &mut Ifreq::zeroed()), Err(Errno::ENXIO));
        }
        assert_eq!(req(ifp, 0, &mut Ifreq::zeroed()), Err(Errno::ENOTTY));
        sc.sc_lock.write().dying = false;
        assert_eq!(destroy(1, p), Ok(()));
    }

    #[test]
    #[should_panic(expected = "not a pflow interface")]
    fn an_interface_of_another_driver_has_no_pflow_softc() {
        let (_g, _p) = setup();
        let (ifp, _d) = test_ifnet(b"tst0");
        let _ = pflow_of(ifp);
    }

    /// A set that fails once the old socket is closed: the addresses are the new ones, there
    /// is no socket, nothing of the version or the MTU changed, and the interface does not run
    /// (decision 63), so a flow is not built for nobody. One that fails before runs on.
    #[test]
    fn a_failed_set_leaves_the_addresses_no_socket_and_nothing_running() {
        let (_g, _p) = setup();
        let _em = wire();
        let ifp = create(0);
        let sc = pflow_of(ifp);
        assert_eq!(set(ifp, &to(ss(DST, PORT))), Ok(()));
        assert!(sc.sc_lock.read().so.is_some());
        assert_eq!(set(ifp, &speak(7)), Err(Errno::EINVAL));
        assert!(sc.running() && sc.sc_lock.read().so.is_some());

        // sobind: not an address of this machine.
        let r = Pflowreq {
            flowsrc: ss([192, 0, 2, 1], 0),
            addrmask: PFLOW_MASK_SRCIP | PFLOW_MASK_VERSION,
            version: 10,
            ..Pflowreq::default()
        };
        assert_eq!(set(ifp, &r), Err(Errno::EADDRNOTAVAIL));
        assert!(sc.sc_lock.read().so.is_none());
        assert_eq!(ifp.if_flags.get(), IFF_UP);
        let before = stats();
        export_pflow(&Flow::default().state(Ends::LO4));
        assert_eq!(stats(), before);
        let got = get(ifp);
        assert_eq!((got.flowsrc, got.flowdst), (r.flowsrc, ss(DST, PORT)));
        assert_eq!((got.version, ifp.if_mtu.get()), (5, 1492));

        // The next one mends it.
        let r = Pflowreq {
            flowsrc: ss(SRC, 0),
            ..r
        };
        assert_eq!(set(ifp, &r), Ok(()));
        assert!(sc.running() && sc.sc_lock.read().so.is_some());

        // socreate: no control block for the new family's socket.
        let six = to(ss6([0xfd; 16], PORT));
        fail_pool("inpcb", 1);
        assert_eq!(set(ifp, &six), Err(Errno::ENOBUFS));
        assert!(sc.sc_lock.read().so.is_none());
        assert_eq!(ifp.if_flags.get(), IFF_UP);
        assert_eq!(get(ifp).flowdst, six.flowdst);
    }

    /// `flow.10_4`, and the same flow in version 5: the regress's fields, every byte of the
    /// datagrams.
    #[test]
    fn an_ipv4_flow_is_two_records_byte_for_byte() {
        let (_g, _p) = setup();
        let _em = wire();
        let (five, ten) = (collector(5, 5), collector(10, 10));
        let f = Flow::default();
        let st = f.state(Ends::LO4);
        let flows = stats();
        export_pflow(&st);
        assert_eq!(stats()[0], flows[0] + 4, "two for each interface");
        assert_eq!(stats()[1], flows[1], "none sent yet");

        let a = [10, 11, 12, 13];
        let rec = |packets: u8, octets: [u8; 2], ports: [u8; 4]| {
            [
                &a[..],
                &a,
                &[0, 0, 0, 3, 0, 0, 0, 3],
                &[0, 0, 0, 0, 0, 0, 0, packets],
                &[0, 0, 0, 0, 0, 0, octets[0], octets[1]],
                &f.ms(),
                &ports,
                &[0, 6],
            ]
            .concat()
        };
        let there = rec(0xe, [0xa2, 0xe4], [0x30, 0x39, 0x30, 0x3a]);
        let back = rec(0xd, [0x02, 0xb0], [0x30, 0x3a, 0x30, 0x39]);
        assert_eq!(there.len(), 54);
        let sent = flushed(ten);
        assert_eq!(sent, [ipfix(0, 256, &[there, back].concat())]);

        let rec = |packets: u8, octets: [u8; 2], ports: [u8; 4]| {
            [
                &a[..],
                &a,
                &[0; 4],
                &[0, 3, 0, 3],
                &[0, 0, 0, packets],
                &[0, 0, octets[0], octets[1]],
                &100_000u32.to_be_bytes(),
                &160_000u32.to_be_bytes(),
                &ports,
                // pad1, tcp_flags, protocol, tos, the systems, the masks, pad2
                &[0, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            ]
            .concat()
        };
        let there = rec(0xe, [0xa2, 0xe4], [0x30, 0x39, 0x30, 0x3a]);
        let back = rec(0xd, [0x02, 0xb0], [0x30, 0x3a, 0x30, 0x39]);
        assert_eq!(there.len(), 48);
        assert_eq!(flushed(five), [v5(0, 2, &[there, back].concat())]);
        assert_eq!(stats()[1], flows[1] + 2);
        assert_eq!(stats()[2..], flows[2..]);
    }

    /// pf's removal of a state (`pf_remove_state`) hands its flow over when its rule says
    /// `pflow`, once, and not otherwise.
    #[test]
    fn a_state_pf_removes_is_exported_if_its_rule_says_pflow() {
        use sysdefs::net::pfvar::PFSTATE_PFLOW;

        use crate::net::pf::pfvar_priv::pf_lock;
        use crate::net::pf::purge::teststate;

        let (_g, _p) = setup();
        crate::net::pf::state::pf_test_reset();
        teststate::none();
        let _em = wire();
        let five = collector(5, 5);
        let (kif, rule) = (testpf::TreeKif::new("em0"), testpf::rule());
        // As a key has it: the network's order in memory.
        let from = |n: u8| u32::from_ne_bytes([10, 0, 0, n]);
        for (n, flags, flows) in [(1, 0, 0), (2, PFSTATE_PFLOW, 1)] {
            let st = teststate::state(&kif, &rule, None, &[], 60);
            st.or_state_flags(&pf_lock().state_write(), flags);
            st.packets[0].set(1);
            st.bytes[0].set(60);
            let k = testpf::key(from(n), 40_000, from(9), 22, n.into());
            assert_eq!(teststate::insert(&st, k.clone(), k), Ok(()));
            let before = stats()[0];
            teststate::remove(&st);
            assert_eq!(stats()[0] - before, flows, "state {n}");
            // It is unlinked: a second removal does nothing.
            teststate::remove(&st);
            assert_eq!(stats()[0] - before, flows, "state {n}, again");
        }
        let sent = flushed(five);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].len(), 24 + 48);
        assert_eq!(sent[0][24..32], [10, 0, 0, 2, 10, 0, 0, 9]);
        teststate::end_all();
    }

    /// `flow.10_6`; version 5 has no such flow.
    #[test]
    fn an_ipv6_flow_is_exported_in_version_10_alone() {
        let (_g, _p) = setup();
        let _em = wire();
        let (five, ten) = (collector(5, 5), collector(10, 10));
        let mut a = [0; 16];
        a[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        a[15] = 0x13;
        let f = Flow {
            bytes: [0xa3fc, 0x3b4],
            ..Flow::default()
        };
        export_pflow(&f.state(Ends([a; 2], [0x3039, 0x303a], AF_INET6)));
        let rec = |packets: u8, octets: [u8; 2], ports: [u8; 4]| {
            [
                &a[..],
                &a,
                &[0, 0, 0, 3, 0, 0, 0, 3],
                &[0, 0, 0, 0, 0, 0, 0, packets],
                &[0, 0, 0, 0, 0, 0, octets[0], octets[1]],
                &f.ms(),
                &ports,
                &[0, 6],
            ]
            .concat()
        };
        let there = rec(0xe, [0xa3, 0xfc], [0x30, 0x39, 0x30, 0x3a]);
        let back = rec(0xd, [0x03, 0xb4], [0x30, 0x3a, 0x30, 0x39]);
        assert_eq!(there.len(), 78);
        assert_eq!(
            flushed(ten),
            [ipfix(0, 258, &[there, back].concat())],
            "version 10"
        );
        assert!(flushed(five).is_empty());
    }

    /// A translated flow on the way out: the inner host's addresses, then the ones on the
    /// wire; the source is the key's second end.
    #[test]
    fn a_translated_flow_has_both_pairs_of_ends() {
        let (_g, _p) = setup();
        let _em = wire();
        let (five, ten) = (collector(5, 5), collector(10, 10));
        let (inner, outer, peer) = ([192, 168, 1, 9], [203, 0, 113, 5], [198, 51, 100, 7]);
        let f = Flow {
            dir: PF_OUT,
            ifs: (1, 2),
            tos: 0x10,
            packets: [3, 0x1_0000_0002],
            bytes: [500, 0x2_0000_0007],
            times: (7, 9),
        };
        let stack = Ends([v4(peer), v4(inner)], [443, 40_000], AF_INET);
        let wire = Ends([v4(peer), v4(outer)], [443, 61_234], AF_INET);
        export_pflow(&f.nat(wire, stack));

        let (p443, p40000, p61234) = ([1, 0xbb], [0x9c, 0x40], [0xef, 0x32]);
        let there = [
            &inner[..],
            &peer,
            &[0, 0, 0, 1, 0, 0, 0, 2],
            &3u64.to_be_bytes(),
            &500u64.to_be_bytes(),
            &f.ms(),
            &outer,
            &peer,
            &p61234,
            &p443,
            &p40000,
            &p443,
            &[0x10, 6],
        ]
        .concat();
        // The replies: the ends and the interfaces the other way round.
        let back = [
            &peer[..],
            &inner,
            &[0, 0, 0, 2, 0, 0, 0, 1],
            &0x1_0000_0002u64.to_be_bytes(),
            &0x2_0000_0007u64.to_be_bytes(),
            &f.ms(),
            &peer,
            &outer,
            &p443,
            &p61234,
            &p443,
            &p40000,
            &[0x10, 6],
        ]
        .concat();
        assert_eq!(there.len(), 66);
        assert_eq!(flushed(ten), [ipfix(0, 257, &[there, back].concat())]);

        // Version 5 knows the inner ends only, and splits the replies' bytes (row 695).
        let sent = flushed(five);
        assert_eq!(sent.len(), 1);
        let recs: Vec<_> = sent[0][24..].chunks(48).collect();
        let nums: Vec<_> = recs.iter().map(|r| (be32(r, 16), be32(r, 20))).collect();
        assert_eq!(
            nums,
            [(2, u32::MAX), (2, u32::MAX), (3, 500), (2, 9)],
            "the packets are cut to 32 bits and repeated"
        );
        assert_eq!(&recs[2][..8], [inner, peer].concat());
        assert_eq!(&recs[3][..8], [peer, inner].concat());
        assert_eq!(
            (recs[2][39], be16(recs[2], 12), be16(recs[2], 14)),
            (0x10, 1, 2)
        );
    }

    /// Row 697, kept: pf's translation between address families, exported as IPv4.
    #[test]
    fn a_flow_between_families_has_the_ipv6_end_s_first_four_bytes() {
        let (_g, _p) = setup();
        let _em = wire();
        let ten = collector(10, 10);
        let six = Ends([[0xab; 16], [0xcd; 16]], [80, 1024], AF_INET6);
        export_pflow(&Flow::default().nat(Ends::LO4, six));
        let sent = flushed(ten);
        assert_eq!(sent.len(), 1);
        assert_eq!(be16(&sent[0], 16), 257);
        assert_eq!(&sent[0][20..28], [[10, 11, 12, 13]; 2].concat());
        assert_eq!(
            &sent[0][20 + 48..20 + 56],
            [0xab, 0xab, 0xab, 0xab, 0xcd, 0xcd, 0xcd, 0xcd]
        );
        // The other way round it is an IPv6 flow, not a translated one.
        export_pflow(&Flow::default().nat(six, Ends::LO4));
        let sent = flushed(ten);
        assert_eq!((sent.len(), be16(&sent[0], 16)), (1, 258));
    }

    #[test]
    fn a_direction_without_bytes_has_no_record_and_a_lone_key_none_either() {
        let (_g, _p) = setup();
        let _em = wire();
        let scs = [collector(5, 5), collector(10, 10)];
        for (bytes, n) in [([0, 0], 0), ([9, 0], 1), ([0, 9], 1)] {
            let f = Flow {
                bytes,
                ..Flow::default()
            };
            export_pflow(&f.state(Ends::LO4));
            for (sc, size) in scs.iter().zip([48, 54]) {
                let sent = flushed(sc);
                assert_eq!(sent.len(), n, "{bytes:?}");
                for d in sent {
                    assert_eq!((d.len() - 20) / size, 1);
                }
            }
        }
        // No state reaches pflow with one key; the C would follow the null pointer.
        let before = stats();
        export_pflow(&testpf::state(&testpf::kif("em0"), PF_IN, 1));
        assert_eq!(stats(), before);
    }

    /// Version 5's times are since the machine came up; a state pfsync gave may be older than
    /// this machine.
    #[test]
    fn a_flow_older_than_the_machine_starts_at_its_boot() {
        let (_g, _p) = setup();
        let _em = wire();
        let (five, ten) = (collector(5, 5), collector(10, 10));
        let boot = gettime() - getuptime();
        // creation, expire; version 5's start and end; version 10's start and end.
        let cases = [
            ((5, 9), (5_000, 9_000), (5, 9)),
            ((-5, 9), (0, 9_000), (-5, 9)),
            ((9, 5), (0, 5_000), (0, 5)),
            ((-9, -5), (0, 0), (-9, -5)),
            // 32 bits of milliseconds.
            (
                (5_000_000, 5_000_001),
                (705_032_704, 705_033_704),
                (5_000_000, 5_000_001),
            ),
        ];
        for (times, want5, want10) in cases {
            let f = Flow {
                times,
                bytes: [1, 0],
                ..Flow::default()
            };
            export_pflow(&f.state(Ends::LO4));
            let d = &flushed(five)[0];
            assert_eq!((be32(d, 24 + 24), be32(d, 24 + 28)), want5, "{times:?}");
            let d = &flushed(ten)[0];
            let ms = |off: usize| {
                let b: [u8; 8] = d[off..off + 8].try_into().expect("eight bytes");
                i64::from_be_bytes(b)
            };
            let want = ((boot + want10.0) * 1000, (boot + want10.1) * 1000);
            assert_eq!((ms(20 + 32), ms(20 + 40)), want, "{times:?}");
        }
    }

    #[test]
    fn a_full_packet_goes_and_the_sequence_counts_the_flows() {
        let (_g, _p) = setup();
        let _em = wire();
        let (five, ten) = (collector(5, 5), collector(10, 10));
        let st = Flow::default().state(Ends::LO4);
        let (peer, stack) = (v4([1, 2, 3, 4]), Ends::LO4);
        let nat = Flow::default().nat(Ends([peer; 2], [1, 2], AF_INET), stack);
        // 30 records fill a version 5 packet, 22 an IPFIX one of either IPv4 kind.
        for n in 1..=11 {
            export_pflow(&st);
            assert_eq!(datagrams(ten).len(), usize::from(n == 11), "{n}");
        }
        for _ in 0..11 {
            export_pflow(&nat);
        }
        let sent = datagrams(ten);
        assert_eq!(sent.len(), 1);
        assert_eq!((be16(&sent[0], 16), be32(&sent[0], 8)), (257, 22));
        assert_eq!(sent[0].len(), 20 + 22 * 66);
        assert!(!ten.sc_tmo[PflowSet::Nat4 as usize].pending());

        let sent = datagrams(five);
        assert_eq!(sent.len(), 1);
        assert_eq!((be16(&sent[0], 2), be32(&sent[0], 16)), (30, 0));
        assert_eq!(sent[0].len() + 28, five.sc_if.if_mtu.get() as usize);
        assert_eq!(five.sc_mtx.lock().bufs[0].count, 14);
        let sent = flushed(five);
        assert_eq!((be16(&sent[0], 2), be32(&sent[0], 16)), (14, 30));

        // The templates leave the sequence as it is; IPv6 fills at 18.
        let six = Ends([[0xfd; 16]; 2], [1, 2], AF_INET6);
        let st = Flow::default().state(six);
        for _ in 0..9 {
            export_pflow(&st);
        }
        let _ = pflow_sendout_ipfix_tmpl(ten, &mut ten.sc_mtx.lock());
        let sent = datagrams(ten);
        let heads: Vec<_> = sent.iter().map(|d| (be16(d, 16), be32(d, 8))).collect();
        assert_eq!(heads, [(258, 44), (2, 62)]);
        assert_eq!(sent[0].len(), 20 + 18 * 78);
    }

    /// A packet that can take no record at all (an MTU of 72) takes one, as the C's.
    #[test]
    fn the_smallest_mtu_sends_each_flow_alone() {
        let (_g, _p) = setup();
        let _em = wire();
        for (version, hdr, size) in [(5, 24, 48), (10, 20, 54)] {
            // Made here: every interface that runs takes every flow.
            let sc = collector(u32::from(version), version);
            assert_eq!(mtu(&sc.sc_if, PFLOW_MINMTU as i32), Ok(()));
            export_pflow(&Flow::default().state(Ends::LO4));
            let sent: Vec<_> = datagrams(sc).iter().map(Vec::len).collect();
            assert_eq!(sent, [hdr + size; 2]);
        }
    }

    /// A larger MTU leaves the packet to fill up; a smaller one sends it.
    #[test]
    fn only_a_smaller_mtu_sends_what_waits() {
        let (_g, _p) = setup();
        let _em = wire();
        for version in [5, 10] {
            let sc = collector(u32::from(version), version);
            export_pflow(&Flow::default().state(Ends::LO4));
            // `None`: the one it has by then.
            for ask in [Some(1500), Some(2048), None, Some(-1)] {
                let ask = ask.unwrap_or_else(|| sc.sc_if.if_mtu.get() as i32);
                assert_eq!(mtu(&sc.sc_if, ask), Ok(()));
                assert!(datagrams(sc).is_empty(), "{ask}");
            }
            let ask = sc.sc_if.if_mtu.get() as i32 - 1;
            assert_eq!(mtu(&sc.sc_if, ask), Ok(()));
            assert_eq!(datagrams(sc).len(), 1);
        }
    }

    /// Row 692: what waits when the version or the MTU changes is sent as what it is.
    #[test]
    fn a_change_of_version_sends_what_waits_in_the_old_one() {
        let (_g, _p) = setup();
        let _em = wire();
        let sc = collector(0, 5);
        let ifp = &sc.sc_if;
        let st = Flow::default().state(Ends::LO4);
        export_pflow(&st);
        assert_eq!(set(ifp, &speak(10)), Ok(()));
        let sent = datagrams(sc);
        let versions: Vec<_> = sent.iter().map(|d| be16(d, 0)).collect();
        assert_eq!(versions, [5, 10], "the flows, then the templates");
        assert_eq!(sent[0].len(), 24 + 2 * 48);
        assert_eq!(sent[1].len(), 16 + size_of::<PflowIpfixTmpl>());
        assert!(sc.sc_tmo_tmpl.pending());

        export_pflow(&st);
        assert_eq!(mtu(ifp, 200), Ok(()));
        assert_eq!(datagrams(sc), {
            let _ = sc;
            let f = Flow::default();
            let st = f.state(Ends::LO4);
            // The same two records, sent by hand, one sequence later.
            export_pflow(&st);
            let mut again = flushed(sc);
            again[0][8..12].copy_from_slice(&[0; 4]);
            again
        });

        export_pflow(&st);
        assert_eq!(set(ifp, &speak(5)), Ok(()));
        let versions: Vec<_> = datagrams(sc).iter().map(|d| be16(d, 0)).collect();
        assert_eq!(versions, [10]);
        assert!(!sc.sc_tmo_tmpl.pending(), "no templates in version 5");
    }

    /// `n` seconds of clock ticks.
    fn secs(n: i32) {
        for _ in 0..n * timeout::hz() {
            timeout::tick_once();
        }
    }

    #[test]
    fn a_packet_waits_thirty_seconds_and_the_templates_go_again() {
        let (_g, _p) = setup();
        let _em = wire();
        let sc = collector(0, 10);
        export_pflow(&Flow::default().state(Ends::LO4));
        let tmo = &sc.sc_tmo[PflowSet::V4 as usize];
        assert!(tmo.pending() && sc.sc_tmo_tmpl.pending());
        secs(PFLOW_TIMEOUT - 1);
        assert!(timeout::take_due_proc(tmo).is_none());
        secs(2);
        timeout::take_due_proc(tmo).expect("due")();
        let sent = datagrams(sc);
        assert_eq!((sent.len(), be16(&sent[0], 16)), (1, 256));
        assert!(!tmo.pending());

        timeout::take_due_proc(&sc.sc_tmo_tmpl).expect("due")();
        let sent = datagrams(sc);
        assert_eq!((sent.len(), be16(&sent[0], 16)), (1, 2));
        assert!(sc.sc_tmo_tmpl.pending(), "and again");

        // Nothing comes of a timeout that finds the packet gone, the version changed or the
        // interface on its way out.
        let arg = {
            let r = smr::read();
            MArc::erase(PFLOWIF_LIST.load(&r).expect("listed").arc())
        };
        let all = [pflow_timeout, pflow_timeout_nat, pflow_timeout6];
        for f in all {
            f(&arg);
        }
        assert!(datagrams(sc).is_empty());
        sc.sc_mtx.lock().version = 5;
        pflow_timeout_tmpl(&arg);
        assert!(datagrams(sc).is_empty());
        sc.sc_mtx.lock().version = 10;
        export_pflow(&Flow::default().state(Ends::LO4));
        sc.sc_mtx.lock().dead = true;
        for f in all {
            f(&arg);
        }
        pflow_timeout_tmpl(&arg);
        export_pflow(&Flow::default().state(Ends::LO4));
        assert!(datagrams(sc).is_empty());
        assert_eq!(sc.sc_mtx.lock().bufs[0].count, 2);
    }

    #[test]
    fn an_interface_that_does_not_run_exports_nothing() {
        let (_g, _p) = setup();
        let _em = wire();
        let sc = collector(0, 10);
        let st = Flow::default().state(Ends::LO4);
        let before = (MBUFPL.nout(), mcl_nout(), stats());
        export_pflow(&st);
        sc.sc_if.if_flags.set(IFF_UP);
        assert!(flushed(sc).is_empty(), "dropped");
        export_pflow(&st);
        assert_eq!(pflow_sendout_ipfix_tmpl(sc, &mut sc.sc_mtx.lock()), Ok(()));
        assert!(!sc.sc_tmo_tmpl.pending());
        assert!(datagrams(sc).is_empty());
        assert_eq!((MBUFPL.nout(), mcl_nout()), (before.0, before.1));
        assert_eq!(
            stats(),
            [before.2[0] + 2, before.2[1], before.2[2], before.2[3]]
        );
    }

    #[test]
    fn what_no_mbuf_can_hold_is_counted_and_lost() {
        let (_g, _p) = setup();
        let _em = wire();
        let sc = collector(0, 10);
        let st = Flow {
            bytes: [9, 0],
            ..Flow::default()
        }
        .state(Ends::LO4);
        let (out, before) = ((MBUFPL.nout(), mcl_nout()), stats());
        // No packet to begin with.
        fail_pool("mbufpl", 1);
        export_pflow(&st);
        fail_pool("mbufpl", 0);
        assert_eq!(stats(), [before[0], before[1], before[2] + 1, before[3]]);
        assert!(sc.sc_mtx.lock().bufs[0].m.is_none());
        assert!(!sc.sc_tmo[0].pending());
        // No mbuf for the header in front: the packet is lost, its flows are not in the
        // sequence.
        export_pflow(&st);
        fail_pool("mbufpl", 1);
        assert!(flushed(sc).is_empty());
        fail_pool("mbufpl", 0);
        assert_eq!((MBUFPL.nout(), mcl_nout()), out);
        assert_eq!(
            stats(),
            [before[0] + 1, before[1] + 1, before[2] + 2, before[3]]
        );
        export_pflow(&st);
        let sent = flushed(sc);
        assert_eq!((sent.len(), be32(&sent[0], 8)), (1, 0));
        // The templates: their timer is set all the same (row 694).
        sc.sc_tmo_tmpl.del();
        fail_pool_after("mbufpl", 0, 1);
        let r = pflow_sendout_ipfix_tmpl(sc, &mut sc.sc_mtx.lock());
        fail_pool("mbufpl", 0);
        assert_eq!(r, Err(Errno::ENOBUFS));
        assert!(sc.sc_tmo_tmpl.pending());
        assert!(datagrams(sc).is_empty());
    }

    /// Only an IPv6 packet after a negative MTU outgrows its cluster (30 records of 78 bytes):
    /// a record that finds no mbuf there leaves nothing of itself, and the next ones follow the
    /// last whole one (row 694).
    #[test]
    fn a_record_that_outgrows_the_cluster_without_an_mbuf_is_lost_whole() {
        const SIZE: usize = size_of::<PflowIpfixFlow6>();
        let (_g, _p) = setup();
        let _em = wire();
        let sc = collector(0, 10);
        assert_eq!(mtu(&sc.sc_if, -1), Ok(()));
        assert_eq!(sc.sc_mtx.lock().max6, 30);
        let st = Flow {
            bytes: [9, 0],
            ..Flow::default()
        }
        .state(Ends([[7; 16], [8; 16]], [1, 2], AF_INET6));
        let fit = (MCLBYTES - PFLOW_SET_HDRLEN) / SIZE;
        assert_eq!(fit, 26);
        for _ in 0..fit {
            export_pflow(&st);
        }
        let before = stats();
        fail_pool("mbufpl", 1);
        export_pflow(&st);
        fail_pool("mbufpl", 0);
        assert_eq!(stats(), [before[0], before[1], before[2] + 1, before[3]]);
        for _ in 0..2 {
            export_pflow(&st);
        }
        let sent = flushed(sc);
        assert_eq!(sent.len(), 1);
        let d = &sent[0];
        assert_eq!(d.len(), 20 + (fit + 2) * SIZE);
        assert_eq!(usize::from(be16(d, 2)), d.len());
        assert_eq!(usize::from(be16(d, 18)), d.len() - 16);
        let mut records = d[20..].chunks(SIZE);
        let first = records.next().expect("a record");
        assert!(records.all(|r| r == first));
    }

    /// The task's work, end to end: the start-up templates in a UDP datagram on the
    /// interface to the collector, from the sender's address.
    #[test]
    fn the_task_sends_the_datagrams_to_the_collector() {
        let (_g, _p) = setup();
        let (_em, d) = wire();
        let ifp = create(0);
        let sc = pflow_of(ifp);
        let r = Pflowreq {
            flowsrc: ss(SRC, 5555),
            addrmask: PFLOW_MASK_SRCIP | PFLOW_MASK_DSTIP | PFLOW_MASK_VERSION,
            version: 10,
            ..to(ss(DST, PORT))
        };
        assert_eq!(set(ifp, &r), Ok(()));
        let tq = net_tq(ifp.if_index.get()).expect("a softnet");
        while !crate::base::task::worklist_is_empty(tq) {
            crate::base::task::run_next_by_hand(tq);
        }
        assert_eq!(d.sent.load(core::sync::atomic::Ordering::Relaxed), 1);
        let ip = d.last.lock().expect("the packet").clone();
        let tmpl = bytes_of(core::slice::from_ref(&PFLOW_TMPL_IPFIX));
        assert_eq!(ip.len(), 28 + 16 + tmpl.len());
        assert_eq!(ip[9], 17);
        assert_eq!((&ip[12..16], &ip[16..20]), (&SRC[..], &DST[..]));
        assert_eq!((be16(&ip, 20), be16(&ip, 22)), (5555, PORT));
        assert_eq!(ip[28..], ipfix(0, 2, &tmpl[4..]));
        // netstat -I pflow0
        let c = counted(ifp);
        assert_eq!(c.0, 1);
        assert_eq!(c.1, 16 + tmpl.len() as u64);

        // Without a socket they are dropped, and counted all the same.
        export_pflow(&Flow::default().state(Ends::LO4));
        pflow_flush(sc, &mut sc.sc_mtx.lock());
        pflow_close(&mut sc.sc_lock.write());
        while !crate::base::task::worklist_is_empty(tq) {
            crate::base::task::run_next_by_hand(tq);
        }
        assert_eq!(d.sent.load(core::sync::atomic::Ordering::Relaxed), 1);
        let c = counted(ifp);
        assert_eq!(c.0, 2);
    }

    /// The list's exporters: head insertions, and a removal in the middle that leaves the
    /// removed record's own link.
    #[test]
    fn an_exporter_on_a_destroyed_interface_walks_on() {
        let (_g, p) = setup();
        for unit in 0..3 {
            create(unit);
        }
        let listed = || {
            let r = smr::read();
            let mut v = Vec::new();
            let mut word = &PFLOWIF_LIST;
            while let Some(e) = word.load(&r) {
                v.push(ptr::from_ref(e.get().sc));
                word = &e.get().next;
            }
            v
        };
        let all = listed();
        assert_eq!(all.len(), 3);
        let middle = {
            let r = smr::read();
            let head = PFLOWIF_LIST.load(&r).expect("three").get();
            head.next.load(&r).map(SmrRef::arc).expect("two after it")
        };
        assert!(ptr::eq(middle.sc, all[1]));
        assert_eq!(destroy(1, p), Ok(()));
        assert_eq!(listed(), [all[0], all[2]]);
        let after = middle
            .next
            .load(&smr::read())
            .map(|e| ptr::from_ref(e.get().sc));
        assert_eq!(after, Some(all[2]));
        drop(middle);
        assert_eq!(destroy(2, p), Ok(()));
        assert_eq!(listed(), [all[2]]);
        assert_eq!(destroy(0, p), Ok(()));
        assert!(listed().is_empty());
    }

    #[test]
    fn destroy_gives_back_what_waits() {
        let (_g, p) = setup();
        let _em = wire();
        let other = collector(1, 5);
        let out = || (MBUFPL.nout(), mcl_nout());
        let before = out();
        for version in [5, 10] {
            let sc = collector(0, version);
            let six = Ends([[0xfd; 16]; 2], [1, 2], AF_INET6);
            let nat = Flow::default().nat(six, Ends::LO4);
            // A full packet on the queue, records of each kind in others.
            for _ in 0..16 {
                export_pflow(&Flow::default().state(Ends::LO4));
            }
            export_pflow(&Flow::default().state(six));
            export_pflow(&nat);
            let _ = flushed(other);
            assert!(sc.sc_tmo[0].pending() && out() != before);
            assert_eq!(sc.sc_tmo_tmpl.pending(), version == 10);
            let entry = PFLOWIF_LIST.load(&smr::read()).map(SmrRef::arc);
            let entry = entry.expect("the last one made");
            assert!(ptr::eq(entry.sc, sc));
            assert_eq!(MArc::count(&entry), 6, "the list, four timeouts, here");
            assert_eq!(destroy(0, p), Ok(()));
            assert!(attached(0).is_none());
            let mut timeouts = sc.sc_tmo.iter().chain([&sc.sc_tmo_tmpl]);
            assert!(!timeouts.any(Timeout::pending));
            assert_eq!(MArc::count(&entry), 1, "given back");
            let left: Vec<_> = {
                let r = smr::read();
                let e = PFLOWIF_LIST.load(&r).expect("the other one").get();
                [Some(e.sc), e.next.load(&r).map(|e| e.get().sc)]
                    .into_iter()
                    .flatten()
                    .collect()
            };
            assert_eq!(left.len(), 1);
            assert!(ptr::eq(left[0], other));
            assert_eq!(out(), before, "version {version}");
        }
        // The one that is left still exports.
        export_pflow(&Flow::default().state(Ends::LO4));
        assert_eq!(flushed(other).len(), 1);
    }

    #[test]
    fn the_sysctl_s_four_answers() {
        let (_g, _p) = setup();
        let _em = wire();
        let sc = collector(0, 5);
        export_pflow(&Flow::default().state(Ends::LO4));
        assert_eq!(flushed(sc).len(), 1);
        let ask = |name: &[i32], newp: usize, len: &mut usize| {
            let mut r = SysctlReq {
                oldp: UBUF,
                oldlenp: len,
                newp,
                newlen: newp.min(8),
            };
            pflow_sysctl(name, &mut r)
        };
        let mut len = size_of::<Pflowstats>();
        assert_eq!(ask(&[NET_PFLOW_STATS], 0, &mut len), Ok(()));
        assert_eq!(len, 32);
        let got = UserPtr::<Pflowstats>::new(UBUF).copyin().expect("copyin");
        let c = stats();
        assert_eq!(
            [
                got.pflow_flows,
                got.pflow_packets,
                got.pflow_onomem,
                got.pflow_oerrors
            ],
            c
        );
        assert!(c[0] >= 2 && c[1] >= 1 && c[3] == 0);
        // Without a buffer sysctl_struct() leaves the length alone.
        let mut none = 0;
        let mut r = SysctlReq {
            oldp: 0,
            oldlenp: &mut none,
            newp: 0,
            newlen: 0,
        };
        assert_eq!(pflow_sysctl(&[NET_PFLOW_STATS], &mut r), Ok(()));
        assert_eq!(none, 0);
        assert_eq!(ask(&[NET_PFLOW_STATS], UBUF, &mut len), Err(Errno::EPERM));
        assert_eq!(ask(&[99], 0, &mut len), Err(Errno::EOPNOTSUPP));
        assert_eq!(ask(&[], 0, &mut len), Err(Errno::ENOTDIR));
        assert_eq!(ask(&[NET_PFLOW_STATS, 1], 0, &mut len), Err(Errno::ENOTDIR));
    }

    /// Random states over random MTUs: every direction that has bytes is in exactly one
    /// datagram, whose lengths, counts and sequence are true, and which is not longer than the
    /// MTU while the MTU has room for a record. The C leaves an IPFIX set's header out of its
    /// arithmetic (row 696): four bytes more.
    #[test]
    fn no_datagram_is_longer_than_the_mtu_and_no_flow_is_lost() {
        let (_g, _p) = setup();
        let _em = wire();
        let sc = collector(0, 5);
        let mut rng = Rng(0x5eed_f10e);
        for round in 0..60 {
            let version = if rng.below(2) == 0 { 5 } else { 10 };
            assert_eq!(set(&sc.sc_if, &speak(version)), Ok(()));
            let ask = PFLOW_MINMTU + rng.below(MCLBYTES - PFLOW_MINMTU + 1);
            assert_eq!(mtu(&sc.sc_if, ask as i32), Ok(()));
            let _ = datagrams(sc);
            let (max4, max6, first) = {
                let m = sc.sc_mtx.lock();
                let first = if version == 5 { m.gcounter } else { m.sequence };
                (m.max4, m.max6, first)
            };
            let mut flows = 0u32;
            for _ in 0..rng.below(60) {
                let mut some = || match rng.below(3) {
                    0 => 0,
                    _ => rng.next() & PFLOW_MAXBYTES,
                };
                let bytes = [some(), some()];
                let f = Flow {
                    dir: if rng.below(2) == 0 { PF_IN } else { PF_OUT },
                    ifs: (rng.next() as u16, rng.next() as u16),
                    tos: rng.next() as u8,
                    packets: [rng.next(), rng.next()],
                    bytes,
                    times: (rng.next() as i32, rng.next() as i32),
                };
                let af = if rng.below(2) == 0 { AF_INET } else { AF_INET6 };
                let ends = Ends([[rng.next() as u8; 16]; 2], [rng.next() as u16; 2], af);
                if rng.below(2) == 0 {
                    export_pflow(&f.state(ends));
                } else {
                    export_pflow(&f.nat(ends, ends));
                }
                if af == AF_INET || version == 10 {
                    flows += bytes.iter().filter(|b| **b != 0).count() as u32;
                }
            }
            let mut sent = datagrams(sc);
            sent.extend(flushed(sc));
            let mut sequence = first;
            for d in &sent {
                let udp = d.len() + 28;
                let (n, max, slack) = if version == 5 {
                    assert_eq!((be16(d, 0), be32(d, 16)), (5, sequence));
                    let n = usize::from(be16(d, 2));
                    assert_eq!(d.len(), 24 + n * 48);
                    (n, max4, 0)
                } else {
                    assert_eq!((be16(d, 0), be32(d, 8)), (10, sequence));
                    assert_eq!(usize::from(be16(d, 2)), d.len());
                    assert_eq!(usize::from(be16(d, 18)), d.len() - 16);
                    let (size, max) = match be16(d, 16) {
                        256 => (54, max4),
                        257 => (66, max4),
                        258 => (78, max6),
                        id => panic!("a set of {id}"),
                    };
                    assert_eq!((d.len() - 20) % size, 0);
                    ((d.len() - 20) / size, max, 4)
                };
                assert!(n >= 1 && n <= 30.min(max.max(1) as usize), "{round}");
                assert!(max == 0 || udp <= ask + slack, "{round}: {udp} of {ask}");
                sequence = sequence.wrapping_add(n as u32);
            }
            assert_eq!(sequence.wrapping_sub(first), flows, "{round}");
        }
    }

    /// An address of a family that is neither IPv4 nor IPv6 is no address: it is not kept,
    /// and it is valid neither as a source nor as a destination.
    #[test]
    fn an_address_of_an_unknown_family_is_refused() {
        let mut a = ss(SRC, PORT);
        assert!(pflow_sockaddr(&a).is_some() && pflowvalidsockaddr(Some(&a), false));
        a.ss_family = 99;
        assert!(pflow_sockaddr(&a).is_none());
        for ignore_port in [false, true] {
            assert!(!pflowvalidsockaddr(Some(&a), ignore_port));
        }
    }
}
/* </TESTS> */

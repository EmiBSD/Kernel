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
//! C this is the interface itself and the bulk update it asks for; what comes in is
//! `kernel::net::if_pfsync_input`; pf's hooks, the queues, the deferrals and the bulk update it
//! answers with come in the next commits of N8.5j.
//! The wire structures, `struct pfsyncreq` and `struct pfsyncstats` are
//! `sysdefs::net::if_pfsync`'s.
//!
//! ## Deviations
//! - A destroyed interface's softc is not freed (the C frees it, if_pfsync.c:481): the index
//!   map lends it as `&'static`, as enc(4)'s (docs/SCAFFOLDING.md). Its timeout, its hooks and
//!   its multicast membership go back as in the C. Only `vmstat -m`'s `devbuf` shows it.
//! - `kstat(4)` and `carp(4)` are not configured (`NKSTAT` 0, `NCARP` 0), as in LZ: the
//!   slices' kstats, `if_addgroup(ifp, "carp")` and `carp_group_demote_adj` are not here, nor
//!   `sc_sync_if_down`, which only carp reads. A comment names each demotion where the C makes
//!   it.
//! - `SIOCSETPFSYNC` refuses a negative `pfsyncr_maxupdates` with `EINVAL`, as it refuses one
//!   over 255; the C stores it, a limit no count reaches (decision 63; docs/OPENBSD_BUGS.md row
//!   740).
//! - The wait for a bulk update is computed for at least one state a packet; with an MTU that
//!   has no room for one the C divides by zero (row 741).
//! - A bulk update that ended too late and is asked for again is waited for; in the C a missing
//!   `break` ends the wait at once (row 742).
//! - The bulk request's timeout that finds the request over, or the interface down, does
//!   nothing: it had started and waited for the net lock while the last message came in. The C
//!   panics (row 743).
//! - While the sync interface's detach takes pfsync down, a reference on `pfsync0` keeps
//!   `ifconfig pfsync0 destroy` waiting; the C frees the softc under it (row 744).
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
//! - `pfsync_bulk_req_evt`'s nested switches -> one `match` over the state and the event;
//!   `PFSYNC_BREQ_EVT_DOWN`, which every state takes and which has no net lock, is
//!   [`pfsync_bulk_req_down`].
//! - `suser(curproc)` needs the process glue's thread: [`pfsyncattach`] publishes the question
//!   ([`PFSYNC_SUSER`]), the only thing here that is generic.
//!
//! **Cost against the C**: the same allocations, lookups and copies. **Lock and spl
//! transitions**: the C's; `pfsync_up` and `pfsync_down` take [`PFSYNCIF_LK`] once each.

use core::any::Any;
use core::mem::{offset_of, size_of};
use core::pin::Pin;
use core::sync::atomic::Ordering;

use hal::cpu::intr::IPL_NONE;
use hal::mem::malloc::{M_CANFAIL, M_WAITOK, MArc, MBox};
use hal::mem::pod;
use hal::mem::pool::AnyArc;
use hal::sync::mutex::Mutexed;
use hal::sync::netlock::{self, NetHeld};
use hal::sync::once::OnceStatic;
use hal::sync::percpu::Counters;
use hal::sync::refcnt::Refcnt;
use hal::sync::rwlock::{Guarded, Rwlocked};
use hal::sync::smr::{self, SmrArcLink, SmrArcWord, SmrCounted};
use hal::user::{UserPtr, bytes_of};
use sysdefs::base::endian::htons;
use sysdefs::base::errno::Errno;
use sysdefs::net::bpf::{BPF_DIRECTION_OUT, DLT_PFSYNC};
use sysdefs::net::if_::{
    IFF_DEBUG, IFF_MULTICAST, IFF_RUNNING, IFF_UP, IFNAMSIZ, IFT_PFSYNC, IFXF_CLONED, IFXF_MPSAFE,
    IfParent, Ifreq, link_state_is_up,
};
use sysdefs::net::if_pfsync::{
    PFSYNC_ACT_UPD_REQ, PFSYNC_DFLTTL, PFSYNC_HDRLEN, PFSYNC_VERSION, PFSYNCCTL_STATS,
    PfsyncHeader, PfsyncSubheader, PfsyncUpdReq, Pfsyncreq, Pfsyncstats,
};
use sysdefs::net::mbuf::MT_DATA;
use sysdefs::net::pfvar::{PF_LIMIT_STATES, PfsyncState};
use sysdefs::net::sockio::{
    SIOCDIFPARENT, SIOCGETPFSYNC, SIOCGIFPARENT, SIOCSETPFSYNC, SIOCSIFADDR, SIOCSIFFLAGS,
    SIOCSIFMTU, SIOCSIFPARENT,
};
use sysdefs::netinet::if_ether::ETHERMTU;
use sysdefs::netinet::in_::{
    INADDR_ANY, INADDR_BROADCAST, INADDR_PFSYNC_GROUP, IPPROTO_PFSYNC, InAddr, in_multicast,
};
use sysdefs::netinet::ip::{IP_DF, IPTOS_LOWDELAY, IPVERSION, Ip};

use crate::assert::{kassert, kpanic};
use crate::base::prf::{Str, printf};
use crate::base::sysctl::{SysctlReq, rdstruct};
use crate::base::task::Task;
use crate::net::bpf::{bpf_mtap, bpfattach};
use crate::net::if_::{
    IfRef, M_DEVBUF, clone_name, if_alloc_sadl, if_attach, if_clone_attach, if_counters_alloc,
    if_detach, if_detachhook_add, if_detachhook_del, if_down, if_linkstatehook_add,
    if_linkstatehook_del, net_tq_barriers,
};
use crate::net::if_var::{
    AtomicCell, Cloner, IfCounters, Ifnet, NetDriver, counters_inc, counters_pkt,
};
use crate::net::ifq::{Ifqueue, ifq_purge};
use crate::net::mbuf::{
    M_DONTWAIT, MAX_LINKHDR, MHLEN, Mbuf, MbufBox, m_align, m_gethdr, m_prepend, mclgetl,
};
use crate::net::pf::pfvar::PF_POOL_LIMITS;
use crate::net::proto::SockaddrView;
use crate::net::route::Rtentry;
use crate::netinet::in_::{in_addmulti, in_delmulti};
use crate::netinet::in_var::InMulti;
use crate::netinet::ip_id::ip_randomid;
use crate::netinet::ip_output::ip_output;
use crate::netinet::ip_var::{IP_RAWOUTPUT, IpMoptions};
use crate::proc::{ProcGlue, suser};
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

/// `PFSYNC_BULK_SND_IVAL_MS`: how long a peer waits between two packets of a bulk update.
const PFSYNC_BULK_SND_IVAL_MS: u32 = 20;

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
pub fn pfsyncattach<G: ProcGlue>(_npfsync: i32) {
    let _ = PFSYNC_SUSER.set(suser_curproc::<G>);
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

    if_counters_alloc(ifp);
    if_attach(ifp);
    if_alloc_sadl(ifp);

    // NCARP > 0: if_addgroup(ifp, "carp"): not configured.

    bpfattach(&ifp.if_bpf, ifp, DLT_PFSYNC, PFSYNC_HDRLEN as u32);

    Ok(())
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
fn pfsync_encap(sc: &Pfsync, m: MbufBox) -> Option<MbufBox> {
    let mut m = m_prepend(m, PFSYNC_MINPKT as i32, M_DONTWAIT)?;
    let len = m.m_pkthdr().len.get() as usize;

    pfsync_bytes(&mut m)[..PFSYNC_MINPKT].copy_from_slice(&pfsync_headers(sc, len));

    Some(m)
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
    // An MTU with no room for a state divides by zero in the C (row 741).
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
        | (S::Sent | S::Bulk | S::Done, E::Link) => {}

        // The timeout had started, and waited for the net lock while the request ended or the
        // interface went down (row 743).
        (S::None | S::Done, E::Tmo) => {}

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

    sc.req_tmo.barrier(); // XXX proc
    net_tq_barriers("pfsyncbar");

    // pfsync is no longer running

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
    });
}

/// `pfsync_is_up()`.
pub fn pfsync_is_up() -> bool {
    PFSYNCIF.load(&smr::read()).is_some()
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
    let counters = ifp.if_counters.get();
    if sent.is_ok() {
        if let Some(c) = counters {
            counters_pkt(
                c,
                IfCounters::IfcOpackets,
                IfCounters::IfcObytes,
                len as u64,
            );
        }
        pfsyncstat_inc(PfsyncCounters::PfsyncsOpackets);
    } else {
        if let Some(c) = counters {
            counters_inc(c, IfCounters::IfcOerrors);
        }
        pfsyncstat_inc(PfsyncCounters::PfsyncsOerrors);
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
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    use core::ptr;
    use std::sync::{Mutex, MutexGuard, PoisonError};
    use std::vec::Vec;

    use hal::user::bytes_of_mut;
    use sysdefs::base::pod::AbiPod;
    use sysdefs::net::if_::IFF_CANTCHANGE;

    use super::*;
    use crate::net::if_::tests::{UBUF, as_user, with_smr_thread};
    use crate::net::if_::{if_clone_destroy, if_ioctl};
    use crate::net::mbuf::MBUFPL;
    use crate::netinet::in_pcb::testinet::{self, InetDriver};
    use crate::netinet::tcp_subr::testtcp;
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

    /// The clock's lock, the timeout wheel's and the network fixture's, in the order they are
    /// taken; no timeout of the test is left on the wheel.
    pub(crate) struct Held {
        p: &'static Thread<G>,
        _locks: [MutexGuard<'static, ()>; 3],
    }

    impl Drop for Held {
        fn drop(&mut self) {
            timeout::timeout_test_reset();
            pfsync_test_reset();
        }
    }

    fn locked(l: &'static Mutex<()>) -> MutexGuard<'static, ()> {
        l.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Nothing steps the clock or ticks the wheel beside the test; the interface layer, and no
    /// pfsync interface.
    pub(crate) fn setup() -> Held {
        let clock = locked(&tc::tests::LOCK);
        let wheel = locked(&timeout::tests::LOCK);
        timeout::startup(100, 10_000, 10_000_000);
        let (net, p) = testtcp::setup();
        timeout::timeout_test_reset();
        pfsync_test_reset();
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| pfsyncattach::<G>(1));
        Held {
            p,
            _locks: [clock, wheel, net],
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
        let left = (sc.req_tmo.time() - ticks()) / timeout::hz();
        (
            r.state,
            r.tries,
            r.demoted,
            sc.req_tmo.pending().then_some(left),
        )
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
        assert!(!pfsync_is_up());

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
            assert!(!sc.running() && !pfsync_is_up());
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

        for round in 1..=2u32 {
            assert_eq!(up(sc), Ok(()));
            assert!(sc.running() && pfsync_is_up());
            assert_eq!(sc.sc_refs.read(), 1);
            assert_eq!(d.addmulti.load(Ordering::Relaxed), round);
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
            assert!(!sc.running() && !pfsync_is_up());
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
        let (sc, _ifp0, _) = synced();
        assert_eq!(up(sc), Ok(()));
        klocked(|| {
            with_smr_thread(|| {
                netlock::lock();
                pfsync_syncif_detach(sc);
                netlock::unlock();
            });
        });
        assert!(!sc.running() && !pfsync_is_up());
        assert_eq!(sc.sc_if.if_flags.get() & IFF_UP, 0);
        assert_eq!(sc.sc_sync_ifidx.get(), 0);
        assert_eq!(bulk(sc), (S::None, 0, false, None));
        // No reference is left: the destroy does not wait.
        assert_eq!(destroy(), Ok(()));
    }

    #[test]
    fn a_destroy_takes_it_down() {
        let _g = setup();
        let (sc, _, d) = synced();
        assert_eq!(up(sc), Ok(()));
        assert_eq!(destroy(), Ok(()));
        assert!(!sc.running() && !pfsync_is_up());
        assert_eq!(d.delmulti.load(Ordering::Relaxed), 1);
        assert!(!sc.req_tmo.pending() && !sc.req_tmo.initialized());
        assert_eq!(sc.sc_refs.read(), 0);
        // And it never comes up again, for a request that was on its way.
        let r = net_locked(|net| pfsync_up(sc, net));
        assert_eq!(r, Err(Errno::ENXIO));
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
}
/* </TESTS> */

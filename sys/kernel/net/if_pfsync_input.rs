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
//! What `pfsync(4)` receives: the input half of `net/if_pfsync.c`. A datagram is a header and
//! a run of subheaders, each with the messages of one action behind it; the checks of the
//! datagram and of a subheader are here, and what the messages do to this machine's bulk
//! request, to pf's states and to its IPsec SAs.
//!
//! Upstream: sys/net/if_pfsync.h @ 3ce1f3f79392
//! Upstream: sys/net/if_pfsync.c @ 3ce1f3f79392
//! LZ: sys/net/if_pfsync.rs@e8249449d905
//!
//! `inetsw[]`'s pfsync row is `kernel::netinet::in_proto`'s `PfsyncProtocol`, which calls
//! [`pfsync_input4`].
//!
//! ## Deviations
//! - An update of a state that is not here is looked at as an insert is before it is inserted;
//!   the C lets a direction and an address family by that it refuses in an insert
//!   (docs/OPENBSD_BUGS.md, row 767).
//! - The states a compressed update speaks of that are not here are asked for in one packet,
//!   which is there from the first of them that an mbuf is found for: those before it are lost,
//!   each counted once, and those after it are asked for. In the C a later lack of an mbuf
//!   loses the ones noted so far too, and one is counted twice (row 766).
//! - A bulk update's status without a message (`count` 0) does nothing; the C reads one all the
//!   same (row 745).
//! - A header whose length does not cover the header itself is a bad length; the C goes on
//!   with a negative one (row 746).
//! - An SA's address is compared up to the 28 bytes a message has, whatever `sa_len` it says
//!   (row 747).
//! - An update that completes or closes a half open state takes it out of `states_halfopen`;
//!   the C leaves it counted until the system starts again (row 908).
//! - The messages of an action that is stepped over are not made contiguous first, so a lack
//!   of mbufs cannot end the datagram there.
//!
//! ## Redesign
//! - The checks of a subheader, inside `pfsync_input`'s loop -> [`pfsync_subh`], a function of
//!   the subheader and of the bytes left, whose answer ([`Subh`]) is the only way to a handler.
//! - `(const caddr_t buf, unsigned int mlen, unsigned int count)` -> [`Msgs`]: exactly the
//!   bytes of `count` messages of `mlen`, none shorter than its structure, read one by one by
//!   value (nothing on the wire is aligned).
//! - `pfsync_acts[]` stays an array of plain functions with their message's length, indexed by
//!   a byte of the wire (docs/ZERO_UNSAFE.md 0.11); an action without a function has no row.
//! - `pfsync_in_upd` and `pfsync_in_upd_c`'s judgement of a state's two sides, `pfsync_upd_tcp`
//!   and the rest of `pfsync_in_updates` -> [`pfsync_upd_peer`], one side.
//! - The request for states that grows by `m_prepend` -> [`UpdReqs`], a buffer with room for
//!   all that one datagram may ask, filled from its end: the wire's order is the C's.
//! - `pfsync_input` returned the packet for its caller to free, or `NULL` -> it takes it.
//!
//! **Cost against the C**: the same: per datagram one read section, one reference and at most
//! one copy a message to make it contiguous; per SA one lookup and its mutex; per state one
//! lookup under the state lock, as the C's, and its message copied out. `CLR` takes `pfs_mtx`
//! once a message, for its view of the state list, where the C has one view for them all (one
//! message a datagram is what a peer sends), and a reference of each state it ends.

use core::mem::size_of;
use core::sync::atomic::Ordering;

use hal::mem::pod;
use hal::mem::pool::PoolArc;
use hal::sync::netlock::{NetHeld, NetReader};
use hal::sync::smr;
use sysdefs::base::endian::{betoh64, htons, ntohl, ntohs};
use sysdefs::base::errno::Errno;
use sysdefs::base::pod::AbiPod;
use sysdefs::base::syslog::LOG_WARNING;
use sysdefs::net::if_pfsync::{
    PFSYNC_ACT_BUS, PFSYNC_ACT_CLR, PFSYNC_ACT_DEL, PFSYNC_ACT_DEL_C, PFSYNC_ACT_INS,
    PFSYNC_ACT_INS_ACK, PFSYNC_ACT_MAX, PFSYNC_ACT_TDB, PFSYNC_ACT_UPD, PFSYNC_ACT_UPD_C,
    PFSYNC_ACT_UPD_REQ, PFSYNC_BUS_END, PFSYNC_BUS_START, PFSYNC_DFLTTL, PFSYNC_VERSION, PfsyncBus,
    PfsyncClr, PfsyncDelC, PfsyncHeader, PfsyncInsAck, PfsyncSubheader, PfsyncTdb, PfsyncUpdC,
    PfsyncUpdReq,
};
use sysdefs::net::pfvar::{
    PF_SK_WIRE, PF_TCPS_PROXY_DST, PF_TCPS_PROXY_SRC, PFSTATE_NOSYNC, PFTM_MAX, PfsyncState,
    PfsyncStatePeer,
};
use sysdefs::net::socket::{AF_INET, AF_INET6};
use sysdefs::netinet::in_::{IPPROTO_DONE, IPPROTO_TCP};
use sysdefs::netinet::ip::Ip;
use sysdefs::netinet::ip_ipsp::{SPI_RESERVED_MAX, SockaddrUnion};

use crate::net::if_pfsync::{
    PFSYNC_MINPKT, PFSYNCIF, Pfsync, PfsyncBulkReqEvent, PfsyncCounters, pfsync_bulk_req_evt,
    pfsync_bulk_snd_start, pfsync_bytes, pfsync_deferred, pfsync_encap, pfsync_mbuf,
    pfsync_sendout, pfsync_told, pfsync_update_state, pfsync_update_state_req, pfsyncstat_inc,
};
use crate::net::if_var::{IfCounters, counters_pkt};
use crate::net::mbuf::{MbufBox, m_adj, m_pullup};
use crate::net::pf::export::{
    PFSYNC_SI_PFSYNC, pf_state_image_ok, pf_state_import, pf_state_peer_ntoh,
};
use crate::net::pf::pf_if::pfi_kif_find;
use crate::net::pf::pf_norm::pf_state_scrub_get;
use crate::net::pf::pf_ruleset::dpfprintf;
use crate::net::pf::pfvar::{PF_STATUS, PfStatePeer};
use crate::net::pf::pfvar_priv::{
    PF_STATE_LIST, PF_STATE_LIST_MTX, PF_STATE_LIST_RWL, PfStateRef, pf_lock, pf_state_read,
};
use crate::net::pf::purge::pf_remove_state;
use crate::net::pf::state::pf_find_state_byid;
use crate::netinet::ip_ipsp::gettdb;
use crate::netinet::tcp_seq::seq_gt;
use crate::time::tc::getuptime;

/// The messages behind a subheader: `count` of `mlen` bytes each, and no byte more.
#[derive(Clone, Copy)]
struct Msgs<'a> {
    /// `buf`.
    bytes: &'a [u8],
    /// `mlen`, at least the length of the action's structure.
    mlen: usize,
}

impl<'a> Msgs<'a> {
    /// The messages `bytes` holds; `None` when they are not `count` of `mlen` bytes, or `mlen`
    /// is less than `min`.
    fn new(bytes: &'a [u8], mlen: usize, count: usize, min: usize) -> Option<Self> {
        (mlen != 0 && mlen >= min && bytes.len() == mlen * count).then_some(Self { bytes, mlen })
    }

    /// `count`.
    fn count(self) -> usize {
        self.bytes.len() / self.mlen
    }

    /// Each message's structure, copied out; what a newer peer says after it is not looked at.
    fn iter<T: AbiPod>(self) -> impl Iterator<Item = T> {
        self.bytes
            .chunks_exact(self.mlen)
            .filter_map(|b| pod::at::<T>(b, 0))
    }
}

/// `struct pfsync_act`: what an action's messages do, and how long one is at least.
struct PfsyncAct {
    /// `in`.
    input: fn(&'static Pfsync, &NetHeld<'_>, Msgs<'_>),
    /// `len`.
    len: usize,
}

/// `pfsync_acts[]`, by action.
static PFSYNC_ACTS: [Option<PfsyncAct>; PFSYNC_ACT_MAX as usize] = {
    let mut acts = [const { None }; PFSYNC_ACT_MAX as usize];
    acts[PFSYNC_ACT_CLR as usize] = Some(PfsyncAct {
        input: pfsync_in_clr,
        len: size_of::<PfsyncClr>(),
    });
    acts[PFSYNC_ACT_INS_ACK as usize] = Some(PfsyncAct {
        input: pfsync_in_iack,
        len: size_of::<PfsyncInsAck>(),
    });
    acts[PFSYNC_ACT_UPD_C as usize] = Some(PfsyncAct {
        input: pfsync_in_upd_c,
        len: size_of::<PfsyncUpdC>(),
    });
    acts[PFSYNC_ACT_UPD_REQ as usize] = Some(PfsyncAct {
        input: pfsync_in_ureq,
        len: size_of::<PfsyncUpdReq>(),
    });
    acts[PFSYNC_ACT_DEL as usize] = Some(PfsyncAct {
        input: pfsync_in_del,
        len: size_of::<PfsyncState>(),
    });
    acts[PFSYNC_ACT_DEL_C as usize] = Some(PfsyncAct {
        input: pfsync_in_del_c,
        len: size_of::<PfsyncDelC>(),
    });
    acts[PFSYNC_ACT_BUS as usize] = Some(PfsyncAct {
        input: pfsync_in_bus,
        len: size_of::<PfsyncBus>(),
    });
    acts[PFSYNC_ACT_INS as usize] = Some(PfsyncAct {
        input: pfsync_in_ins,
        len: size_of::<PfsyncState>(),
    });
    acts[PFSYNC_ACT_UPD as usize] = Some(PfsyncAct {
        input: pfsync_in_upd,
        len: size_of::<PfsyncState>(),
    });
    acts[PFSYNC_ACT_TDB as usize] = Some(PfsyncAct {
        input: pfsync_in_tdb,
        len: size_of::<PfsyncTdb>(),
    });
    acts
};

/// What to do with the messages behind a subheader.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Subh {
    /// Hand them to the action's function.
    Run {
        /// The action, one with a row in [`PFSYNC_ACTS`].
        act: usize,
        /// The length of a message.
        mlen: usize,
        /// How many there are.
        count: usize,
    },
    /// Step over this many bytes (`pfsync_in_skip`).
    Skip {
        /// The length of them all.
        len: usize,
    },
    /// `badact`: nothing behind it can be understood.
    BadAct,
    /// `badlen`: the messages do not fit in what is left.
    BadLen,
}

/// The checks of a subheader, with `left` bytes of the datagram behind it.
fn pfsync_subh(subh: PfsyncSubheader, left: usize) -> Subh {
    let act = usize::from(subh.action);
    let mlen = usize::from(subh.len) << 2;
    let count = usize::from(ntohs(subh.count));
    let len = mlen * count;

    let known = PFSYNC_ACTS.get(act);
    let row = known.and_then(Option::as_ref);

    // subheaders are always followed by at least one message, so if the peer is new enough to
    // tell us how big its messages are then we know enough to skip them.
    let short = known.is_none() || row.is_some_and(|a| mlen < a.len);
    if short && len == 0 {
        return Subh::BadAct;
    }

    if len > left {
        return Subh::BadLen;
    }

    if short || row.is_none() {
        Subh::Skip { len }
    } else {
        Subh::Run { act, mlen, count }
    }
}

/// The checks of a datagram: from the sync interface, over no router, whole and of our version.
/// The packet, cut to the length its header gives, with that header first.
fn pfsync_input_header(sc: &Pfsync, m: MbufBox, ttl: u8, hlen: i32) -> Option<MbufBox> {
    const PHLEN: usize = size_of::<PfsyncHeader>();
    let bad = |c| {
        pfsyncstat_inc(c);
        None
    };

    if sc.sc_sync_ifidx.get() != m.m_pkthdr().ph_ifidx.get() {
        return bad(PfsyncCounters::PfsyncsBadif);
    }

    // verify that the IP TTL is 255.
    if ttl != PFSYNC_DFLTTL {
        return bad(PfsyncCounters::PfsyncsBadttl);
    }

    m_adj(&m, hlen);

    let plen = m.m_pkthdr().len.get() as usize;
    if plen < PHLEN {
        return bad(PfsyncCounters::PfsyncsHdrops);
    }
    let m = m_pullup(m, PHLEN as i32)?;

    let ph = pod::at::<PfsyncHeader>(m.data(), 0)?;
    if ph.version != PFSYNC_VERSION {
        return bad(PfsyncCounters::PfsyncsBadver);
    }

    // The C lets a length shorter than the header by (row 746).
    let len = usize::from(ntohs(ph.len));
    if len < PHLEN || plen < len {
        return bad(PfsyncCounters::PfsyncsBadlen);
    }
    m.m_pkthdr().len.set(len as i32);

    Some(m)
}

/// The loop of `pfsync_input` over the subheaders of `m`, from the first on. It ends with the
/// datagram, at a subheader it cannot follow, or without an mbuf.
fn pfsync_input_msgs(sc: &'static Pfsync, mut m: MbufBox, net: &NetHeld<'_>) -> Option<()> {
    const SLEN: usize = size_of::<PfsyncSubheader>();

    while let Some(left) = (m.m_pkthdr().len.get() as usize).checked_sub(SLEN) {
        m = m_pullup(m, SLEN as i32)?;
        let subh = pod::at::<PfsyncSubheader>(m.data(), 0)?;
        m_adj(&m, SLEN as i32);

        let len = match pfsync_subh(subh, left) {
            Subh::BadAct => {
                pfsyncstat_inc(PfsyncCounters::PfsyncsBadact);
                return None;
            }
            Subh::BadLen => {
                pfsyncstat_inc(PfsyncCounters::PfsyncsBadlen);
                return None;
            }
            Subh::Skip { len } => len,
            Subh::Run { act, mlen, count } => {
                let len = mlen * count;
                m = m_pullup(m, len as i32)?;
                let act = PFSYNC_ACTS.get(act)?.as_ref()?;
                (act.input)(
                    sc,
                    net,
                    Msgs::new(m.data().get(..len)?, mlen, count, act.len)?,
                );
                len
            }
        };
        m_adj(&m, len as i32);
    }

    Some(())
}

/// `pfsync_input(m, ttl, hlen)`: a datagram of the sync network, `hlen` bytes of IP header
/// before it.
fn pfsync_input(m: MbufBox, ttl: u8, hlen: i32, net: &NetHeld<'_>) {
    pfsyncstat_inc(PfsyncCounters::PfsyncsIpackets);

    if PF_STATUS.running.get() == 0 {
        return;
    }

    // pfsyncif is only set if it is up and running correctly.
    let section = smr::read();
    let Some(sc) = PFSYNCIF.load(&section).map(|e| e.get().sc) else {
        return;
    };

    let Some(m) = pfsync_input_header(sc, m, ttl, hlen) else {
        return;
    };

    // ok, it's serious now
    sc.sc_refs.take();
    drop(section);

    if let Some(c) = sc.sc_if.if_counters.get() {
        counters_pkt(
            c,
            IfCounters::IfcIpackets,
            IfCounters::IfcIbytes,
            m.m_pkthdr().len.get() as u64,
        );
    }

    m_adj(&m, size_of::<PfsyncHeader>() as i32);
    // Where it stopped is counted where it stopped.
    let _ = pfsync_input_msgs(sc, m, net);

    sc.sc_refs.rele_wake();
}

/// `pfsync_in_clr(sc, buf, len, count)`: the states of a creator, on an interface or on any,
/// are gone, as many as there were when the message was read. Nobody is told of it. The state
/// lock is let go between two messages, for the packets that wait.
fn pfsync_in_clr(_sc: &'static Pfsync, _net: &NetHeld<'_>, msgs: Msgs<'_>) {
    let links = PF_STATE_LIST_RWL.read();

    let mut pf = pf_lock();
    for clr in msgs.iter::<PfsyncClr>() {
        // Compared only: pf's lock keeps the kif while its address is.
        let kif = if clr.ifname[0] == 0 {
            None
        } else if let Some(kif) = pfi_kif_find(&pf, &clr.ifname) {
            Some(core::ptr::from_ref(kif))
        } else {
            continue;
        };

        // get a view of the state list
        let span = PF_STATE_LIST.span(&links, &mut PF_STATE_LIST_MTX.lock());

        let mut w = pf.state_write();
        for st in span {
            if clr.creatorid != st.creatorid.get()
                || kif.is_some_and(|kif| !core::ptr::eq(kif, &raw const *st.kif))
            {
                continue;
            }
            // Every state is an item of `PF_STATE_PL`, which is recorded.
            if let Some(st) = PoolArc::from_ref(&*st) {
                st.or_state_flags(&w, PFSTATE_NOSYNC);
                pf_remove_state(&mut w, &st);
            }
        }
    }
}

/// Whether the peers of a state are ones that pf has: the checks of a peer's update.
fn peers_ok(timeout: u8, src: &PfsyncStatePeer, dst: &PfsyncStatePeer) -> bool {
    usize::from(timeout) < PFTM_MAX
        && src.state <= PF_TCPS_PROXY_DST
        && dst.state <= PF_TCPS_PROXY_DST
}

/// `pfsync_in_ins(sc, buf, len, count)`: a peer's new states.
fn pfsync_in_ins(_sc: &'static Pfsync, _net: &NetHeld<'_>, msgs: Msgs<'_>) {
    let mut pf = pf_lock();
    for sp in msgs.iter::<PfsyncState>() {
        // check for invalid values
        if !pf_state_image_ok(&sp) {
            pfsyncstat_inc(PfsyncCounters::PfsyncsBadval);
            continue;
        }

        if pf_state_import(&mut pf, &sp, PFSYNC_SI_PFSYNC) == Err(Errno::ENOMEM) {
            // drop out, but process the rest of the actions
            break;
        }
    }
}

/// The state of `id` and `creatorid`, as a peer names it, with a reference.
fn pfsync_find_state(id: u64, creatorid: u32) -> Option<PfStateRef> {
    let r = pf_state_read();
    pf_find_state_byid(&*r, id, creatorid).and_then(PoolArc::from_ref)
}

/// `pfsync_in_iack(sc, buf, len, count)`: a peer has the states we told it of: their first
/// packets, held back for that, go.
fn pfsync_in_iack(sc: &'static Pfsync, net: &NetHeld<'_>, msgs: Msgs<'_>) {
    for ia in msgs.iter::<PfsyncInsAck>() {
        let st = pfsync_find_state(ia.id, ia.creatorid);
        if let Some(st) = st.filter(|st| st.sync.deferred.load(Ordering::Relaxed)) {
            pfsync_deferred(sc, &st, net);
        }
    }
}

/// `pfsync_upd_tcp`'s and `pfsync_in_updates`' judgement of one side of a state: what the peer
/// says of it is taken, or it is stale (`true`). A state never goes backwards, but for a TCP
/// one out of the SYN proxy (`proxy`, on the side that opened it); neither does the sequence
/// window of a TCP one.
///
/// As in the C, the peer's word is written as it is (`pf_state_peer_ntoh`), not through
/// `pf_set_protostate`; [`pfsync_in_updates`] takes the state out of `states_halfopen` after.
fn pfsync_upd_peer(tcp: bool, proxy: bool, ours: &PfStatePeer, theirs: &PfsyncStatePeer) -> bool {
    let (o, t) = (ours.state.get(), theirs.state);
    let from_proxy = proxy && o >= PF_TCPS_PROXY_SRC && t < PF_TCPS_PROXY_SRC;
    let stale =
        (o > t && !from_proxy) || (tcp && o == t && seq_gt(ours.seqlo.get(), ntohl(theirs.seqlo)));

    if !stale {
        pf_state_peer_ntoh(theirs, ours);
    }
    stale
}

/// `pfsync_in_updates(sc, st, src, dst, timeout)`: what a peer says of a state that is here.
/// A peer that is behind is told so. One that speaks of the state has it, so a first packet that
/// waits for that goes.
fn pfsync_in_updates(
    sc: &'static Pfsync,
    st: &PfStateRef,
    (src, dst): (&PfsyncStatePeer, &PfsyncStatePeer),
    timeout: u8,
    net: &NetHeld<'_>,
) {
    let peers = [(&st.src, src), (&st.dst, dst)];

    // Without the memory a side needs, the update is as if it had not come.
    let mut scrubs = [None, None];
    for (new, (ours, theirs)) in scrubs.iter_mut().zip(peers) {
        if theirs.scrub.scrub_flag != 0 && !ours.scrub.is_set() {
            *new = pf_state_scrub_get();
            if new.is_none() {
                return;
            }
        }
    }

    if st.sync.deferred.load(Ordering::Relaxed) {
        pfsync_deferred(sc, st, net);
    }

    let stale = {
        let g = st.mtx_enter();

        // attach the scrub memory if needed
        for (new, (ours, _)) in scrubs.iter_mut().zip(peers) {
            if let Some(scrub) = new.take() {
                // One that got it meanwhile keeps it; this goes back without the mutex.
                *new = ours.scrub.set(scrub).err();
            }
        }

        let tcp = st.key[PF_SK_WIRE]
            .get()
            .is_some_and(|k| i32::from(k.proto) == IPPROTO_TCP);
        let stale = [
            pfsync_upd_peer(tcp, tcp, &st.src, src),
            pfsync_upd_peer(tcp, false, &st.dst, dst),
        ];
        // The peer may have completed or closed what was half open here (row 908).
        st.uncount_half_open();

        let now = getuptime();
        st.sync.time.set(now);
        if stale != [true; 2] {
            st.expire.set(now as i32);
            g.update_timeout(timeout);
        }

        stale
    };

    if stale != [false; 2] {
        pfsyncstat_inc(PfsyncCounters::PfsyncsStale);
        pfsync_update_state(st);
    }
}

/// `pfsync_in_upd(sc, buf, len, count)`: a peer's states, whole, as they are now.
fn pfsync_in_upd(sc: &'static Pfsync, net: &NetHeld<'_>, msgs: Msgs<'_>) {
    for sp in msgs.iter::<PfsyncState>() {
        let (src, dst) = (sp.src, sp.dst);

        // check for invalid values
        if !peers_ok(sp.timeout, &src, &dst) {
            pfsyncstat_inc(PfsyncCounters::PfsyncsBadval);
            continue;
        }

        if let Some(st) = pfsync_find_state(sp.id, sp.creatorid) {
            pfsync_in_updates(sc, &st, (&src, &dst), sp.timeout, net);
            continue;
        }

        // insert the update: the C asks less of it than of an insert (row 767).
        if !pf_state_image_ok(&sp) {
            pfsyncstat_inc(PfsyncCounters::PfsyncsBadval);
            continue;
        }
        if pf_state_import(&mut pf_lock(), &sp, PFSYNC_SI_PFSYNC).is_err() {
            pfsyncstat_inc(PfsyncCounters::PfsyncsBadstate);
        }
    }
}

/// The states a peer spoke of that are not here, in the packet that asks it for them. They go
/// in from the packet's end to its start, as the C's `m_prepend`s put them.
struct UpdReqs {
    /// The packet, with room for a request of each state the peer spoke of.
    m: MbufBox,
    /// Where the last request put in starts.
    at: usize,
}

impl UpdReqs {
    /// `pfsync_upd_req_init(sc, count)`: a packet with room for `count`, which came in one
    /// datagram and take less room here; `None` without memory.
    fn new(count: usize) -> Option<Self> {
        let len = size_of::<PfsyncSubheader>() + size_of::<PfsyncUpdReq>() * count;
        let m = pfsync_mbuf(len, PFSYNC_MINPKT)?;
        Some(Self { m, at: len })
    }

    /// `v` before what there is.
    fn prepend<T: AbiPod>(&mut self, v: &T) {
        self.at -= size_of::<T>();
        let _ = pod::put(pfsync_bytes(&mut self.m), self.at, v);
    }

    /// The end of `pfsync_in_upd_c`: they are asked for.
    fn send(mut self, sc: &Pfsync, net: &NetHeld<'_>) {
        let len = self.m.m_pkthdr().len.get() as usize - self.at;
        self.prepend(&PfsyncSubheader {
            action: PFSYNC_ACT_UPD_REQ,
            len: (size_of::<PfsyncUpdReq>() >> 2) as u8,
            count: htons((len / size_of::<PfsyncUpdReq>()) as u16),
        });
        m_adj(&self.m, self.at as i32);

        match pfsync_encap(sc, self.m) {
            Some(m) => pfsync_sendout(sc, m, net),
            None => pfsyncstat_inc(PfsyncCounters::PfsyncsOnomem),
        }
    }
}

/// `pfsync_in_upd_c(sc, buf, len, count)`: what changed in a peer's states.
fn pfsync_in_upd_c(sc: &'static Pfsync, net: &NetHeld<'_>, msgs: Msgs<'_>) {
    let mut reqs = None;

    for up in msgs.iter::<PfsyncUpdC>() {
        let (src, dst) = (up.src, up.dst);

        // check for invalid values
        if !peers_ok(up.timeout, &src, &dst) {
            pfsyncstat_inc(PfsyncCounters::PfsyncsBadval);
            continue;
        }

        if let Some(st) = pfsync_find_state(up.id, up.creatorid) {
            pfsync_in_updates(sc, &st, (&src, &dst), up.timeout, net);
            continue;
        }

        // We don't have this state. Ask for it.
        if reqs.is_none() {
            reqs = UpdReqs::new(msgs.count());
        }
        match &mut reqs {
            Some(reqs) => reqs.prepend(&PfsyncUpdReq {
                id: up.id,
                creatorid: up.creatorid,
            }),
            None => pfsyncstat_inc(PfsyncCounters::PfsyncsOnomem),
        }
    }

    if let Some(reqs) = reqs {
        reqs.send(sc, net);
    }
}

/// `pfsync_in_ureq(sc, buf, len, count)`: a peer asks for states, or for them all (the state 0
/// of creator 0).
fn pfsync_in_ureq(sc: &'static Pfsync, net: &NetHeld<'_>, msgs: Msgs<'_>) {
    for ur in msgs.iter::<PfsyncUpdReq>() {
        if ur.id == 0 && ur.creatorid == 0 {
            pfsync_bulk_snd_start(sc, net);
            continue;
        }

        match pfsync_find_state(ur.id, ur.creatorid).filter(|st| pfsync_told(st)) {
            Some(st) => pfsync_update_state_req(sc, &st),
            None => pfsyncstat_inc(PfsyncCounters::PfsyncsBadstate),
        }
    }
}

/// The states a peer says are over, by id and creator, are so here. Nobody is told of it.
fn pfsync_in_remove(ids: impl Iterator<Item = (u64, u32)>) {
    let mut pf = pf_lock();
    let mut w = pf.state_write();
    for (id, creatorid) in ids {
        let st = pf_find_state_byid(&*w, id, creatorid).and_then(PoolArc::from_ref);
        let Some(st) = st else {
            pfsyncstat_inc(PfsyncCounters::PfsyncsBadstate);
            continue;
        };

        st.or_state_flags(&w, PFSTATE_NOSYNC);
        pf_remove_state(&mut w, &st);
    }
}

/// `pfsync_in_del(sc, buf, len, count)`.
fn pfsync_in_del(_sc: &'static Pfsync, _net: &NetHeld<'_>, msgs: Msgs<'_>) {
    pfsync_in_remove(msgs.iter::<PfsyncState>().map(|sp| (sp.id, sp.creatorid)));
}

/// `pfsync_in_del_c(sc, buf, len, count)`.
fn pfsync_in_del_c(_sc: &'static Pfsync, _net: &NetHeld<'_>, msgs: Msgs<'_>) {
    pfsync_in_remove(msgs.iter::<PfsyncDelC>().map(|sp| (sp.id, sp.creatorid)));
}

/// `pfsync_in_bus(sc, buf, len, count)`: a peer's bulk update starts or ends.
fn pfsync_in_bus(sc: &'static Pfsync, net: &NetHeld<'_>, msgs: Msgs<'_>) {
    // One message a subheader; with none the C reads what follows (row 745).
    match msgs.iter::<PfsyncBus>().next().map(|bus| bus.status) {
        Some(PFSYNC_BUS_START) => pfsync_bulk_req_evt(sc, PfsyncBulkReqEvent::BusStart, net),
        Some(PFSYNC_BUS_END) => pfsync_bulk_req_evt(sc, PfsyncBulkReqEvent::BusEnd, net),
        _ => {}
    }
}

/// `pfsync_update_net_tdb(pt)`: update an in-kernel tdb. Silently fail if no tdb is found.
fn pfsync_update_net_tdb(net: &NetReader<'_>, pt: &PfsyncTdb) {
    let mut dst = SockaddrUnion::new();
    *dst.as_bytes_mut() = pt.dst;

    // check for invalid values
    if ntohl(pt.spi) <= SPI_RESERVED_MAX || !matches!(dst.sa_family(), AF_INET | AF_INET6) {
        dpfprintf(
            LOG_WARNING,
            format_args!("pfsync_insert: PFSYNC_ACT_TDB_UPD: invalid value"),
        );
        pfsyncstat_inc(PfsyncCounters::PfsyncsBadstate);
        return;
    }

    let rdomain = u32::from(ntohs(pt.rdomain));
    if let Some(tdb) = gettdb(net, rdomain, pt.spi, &dst, pt.sproto) {
        let rpl = betoh64(pt.rpl);
        let cur_bytes = betoh64(pt.cur_bytes);

        // Neither replay nor byte counter should ever decrease.
        let mut g = tdb.lock();
        if rpl >= g.tdb_rpl && cur_bytes >= tdb.tdb_cur_bytes.load(Ordering::Relaxed) {
            g.tdb_rpl = rpl;
            tdb.tdb_cur_bytes.store(cur_bytes, Ordering::Relaxed);
        }
    }
}

/// `pfsync_in_tdb(sc, buf, len, count)`: how far a peer's SAs have come.
fn pfsync_in_tdb(_sc: &'static Pfsync, net: &NetHeld<'_>, msgs: Msgs<'_>) {
    let net = net.reader();
    for pt in msgs.iter::<PfsyncTdb>() {
        pfsync_update_net_tdb(&net, &pt);
    }
}

/// `pfsync_input4(mp, offp, proto, af, ns)`: `inetsw[]`'s input function for
/// `IPPROTO_PFSYNC`. The packet is taken, whatever it holds.
pub(crate) fn pfsync_input4(mp: &mut Option<MbufBox>, net: &NetHeld<'_>) -> i32 {
    if let Some(m) = mp.take()
        && let Some(ip) = pod::at::<Ip>(m.data(), 0)
    {
        pfsync_input(m, ip.ip_ttl, i32::from(ip.ip_hl()) << 2, net);
    }

    IPPROTO_DONE
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Datagrams as they come off the wire, whole and hostile, through `inetsw[]`'s function on
    // an interface that is up; and the checks of a subheader by themselves.

    use std::boxed::Box;
    use std::collections::{BTreeMap, BTreeSet};
    use std::vec;
    use std::vec::Vec;

    use hal::user::bytes_of;
    use sysdefs::base::endian::{htobe64, htonl, htons};
    use sysdefs::net::if_pfsync::{PFSYNC_ACT_EOF, PFSYNC_ACT_OINS};
    use sysdefs::net::pfvar::{
        PF_OUT, PF_PASS, PFSS_TIMESTAMP, PFSTATE_ACK, PFSYNC_SCRUB_FLAG_VALID, PFTM_TCP_CLOSING,
        PFTM_TCP_ESTABLISHED, PFTM_UNLINKED, PfsyncStateKey,
    };
    use sysdefs::netinet::in_::{IPPROTO_AH, IPPROTO_ESP};

    use super::*;
    use crate::net::if_pfsync::tests::{self as device, Held, States, bulk_state};
    use crate::net::if_pfsync::{PFSYNC_COUNTERS, PFSYNCS_NCOUNTERS, net_locked, pfsync_defer};
    use crate::net::mbuf::tests::packet;
    use crate::net::mbuf::{MBUFPL, m_copyback};
    use crate::net::pf::pd::testpd::Rng;
    use crate::net::pf::pf_test::testverdict;
    use crate::net::pf::pfvar::PF_STATE_SCRUB_PL;
    use crate::net::pf::purge::teststate;
    use crate::netinet::ip_ipsp::testipsec::{self, put, su};
    use crate::netinet::ip_ipsp::{Tdb, tdb_delete};
    use crate::testutil::{fail_pool, fail_pool_after};
    use PfsyncCounters as C;
    use sysdefs::net::mbuf::M_DONTWAIT;

    const TDB: u8 = PFSYNC_ACT_TDB;
    const BUS: u8 = PFSYNC_ACT_BUS;
    const TDBLEN: usize = 52;

    /// How long a message of `act` is at least, as `net/if_pfsync.h` lays it out; `None` for
    /// an action this machine has nothing to do for, whose messages it steps over.
    fn shortest(act: u8) -> Option<usize> {
        match act {
            PFSYNC_ACT_CLR => Some(20),
            PFSYNC_ACT_INS | PFSYNC_ACT_UPD | PFSYNC_ACT_DEL => Some(264),
            PFSYNC_ACT_UPD_C => Some(84),
            PFSYNC_ACT_INS_ACK | PFSYNC_ACT_UPD_REQ | PFSYNC_ACT_DEL_C | BUS => Some(12),
            TDB => Some(TDBLEN),
            _ => None,
        }
    }

    /// The least length of a message of `act` that is understood at all.
    fn least(act: u8) -> usize {
        let of_none = if act < PFSYNC_ACT_MAX { 0 } else { usize::MAX };
        shortest(act).unwrap_or(of_none)
    }

    /// pf runs, and lets out what pfsync itself sends. It judges nothing that pfsync hears
    /// either: these tests enter at `pfsync_input4`, past `ip_input`'s `pf_test`. The real
    /// verdict on both is smoke-pfsync's.
    fn pf_runs() {
        testverdict::answer(Some(Box::new(|_, _, _, m| (PF_PASS, Some(m)))));
        PF_STATUS.running.set(1);
    }

    /// `pfsync0` up over `em9` with pf running, and no SA or no state.
    struct Up {
        sc: &'static Pfsync,
        _sas: Option<testipsec::Turn>,
        _held: Held,
    }

    /// For the datagrams that speak of SAs, or of neither.
    fn setup() -> Up {
        testipsec::clock();
        let held = device::setup();
        let sas = testipsec::setup_held(held.memory());
        start(held, Some(sas))
    }

    /// For those that speak of states.
    fn setup_pf() -> Up {
        start(device::setup(), None)
    }

    fn start(held: Held, sas: Option<testipsec::Turn>) -> Up {
        let (sc, _, _) = device::synced();
        assert_eq!(device::up(sc), Ok(()));
        pf_runs();
        Up {
            sc,
            _sas: sas,
            _held: held,
        }
    }

    /// A subheader.
    fn sub(action: u8, mlen: usize, count: u16) -> Vec<u8> {
        let n = count.to_be_bytes();
        vec![action, (mlen / 4) as u8, n[0], n[1]]
    }

    /// The datagram of a peer that says `msgs`.
    fn frame(msgs: &[u8]) -> Vec<u8> {
        let mut b = vec![0x45, 0x10];
        b.extend(((40 + msgs.len()) as u16).to_be_bytes());
        b.extend([0, 1, 0x40, 0, 255, 240, 0, 0]);
        b.extend([10, 0, 3, 2, 224, 0, 0, 240]);
        b.extend([PFSYNC_VERSION, 0]);
        b.extend(((20 + msgs.len()) as u16).to_be_bytes());
        b.extend([0; 16]);
        b.extend(msgs);
        b
    }

    /// `b`, received on interface `idx` in mbufs of `lens` bytes.
    fn recv_on(idx: u32, b: &[u8], lens: &[usize]) {
        let mut m = packet(lens);
        assert_eq!(m.m_pkthdr().len.get(), b.len() as i32);
        assert_eq!(m_copyback(&mut m, 0, b, M_DONTWAIT), Ok(()));
        m.m_pkthdr().ph_ifidx.set(idx);
        let mut mp = Some(m);
        assert_eq!(net_locked(|net| pfsync_input4(&mut mp, net)), IPPROTO_DONE);
        assert!(mp.is_none());
    }

    /// `b`, received on the sync interface in one mbuf.
    fn recv(g: &Up, b: &[u8]) {
        recv_on(g.sc.sc_sync_ifidx.get(), b, &[b.len()]);
    }

    /// The counters `f` moved, and by how much; `ipackets` is said when it did not move.
    fn counted(f: impl FnOnce()) -> Vec<(usize, u64)> {
        let before = PFSYNC_COUNTERS.read();
        f();
        let after = PFSYNC_COUNTERS.read();
        (0..PFSYNCS_NCOUNTERS)
            .map(|i| (i, after[i] - before[i]))
            .filter(|&(_, n)| n != 0)
            .collect()
    }

    /// `ipackets`, and `c` once each.
    fn one(c: &[PfsyncCounters]) -> Vec<(usize, u64)> {
        let mut v = vec![(C::PfsyncsIpackets as usize, 1)];
        v.extend(c.iter().map(|&c| (c as usize, 1)));
        v
    }

    /// `if_ipackets` and `if_ibytes`.
    fn seen(sc: &Pfsync) -> (u64, u64) {
        let c = sc.sc_if.if_counters.get().expect("counters");
        let n = |i: IfCounters| c[i as usize].load(Ordering::Relaxed);
        (n(IfCounters::IfcIpackets), n(IfCounters::IfcIbytes))
    }

    /// A `BUS` message.
    fn bus(status: u8) -> Vec<u8> {
        let mut b = vec![0; 12];
        b[8] = status;
        b
    }

    /// An SA to `dst` at `spi` (host order) as a peer sees it.
    fn sa(spi: u32, dst: SockaddrUnion, proto: i32, rpl: u64, cur_bytes: u64) -> PfsyncTdb {
        PfsyncTdb {
            spi: htonl(spi),
            dst: *dst.as_bytes(),
            rpl: htobe64(rpl),
            cur_bytes: htobe64(cur_bytes),
            sproto: proto as u8,
            updates: 1,
            rdomain: 0,
        }
    }

    fn tdbs(v: &[PfsyncTdb]) -> Vec<u8> {
        let mut b = sub(TDB, TDBLEN, v.len() as u16);
        b.extend(bytes_of(v));
        b
    }

    /// `tdb_rpl`, `tdb_cur_bytes`.
    fn at(tdb: &Tdb) -> (u64, u64) {
        (
            tdb.lock().tdb_rpl,
            tdb.tdb_cur_bytes.load(Ordering::Relaxed),
        )
    }

    #[test]
    fn a_subheader_is_judged_by_itself() {
        for act in (0..=17).chain([0x80, 0xff]) {
            let min = least(act);
            for words in 0..=255u8 {
                for count in [0u16, 1, 2, 7, 255, 256, 0x8000, 0xffff] {
                    for left in [0, 1, 3, 4, 11, 12, 20, 51, 52, 53, 84, 264, 2000, 65511] {
                        let subh = PfsyncSubheader {
                            action: act,
                            len: words,
                            count: htons(count),
                        };
                        let (mlen, n) = (usize::from(words) * 4, usize::from(count));
                        let want = if mlen < min && (n == 0 || mlen == 0) {
                            Subh::BadAct
                        } else if mlen * n > left {
                            Subh::BadLen
                        } else if mlen < min || shortest(act).is_none() {
                            Subh::Skip { len: mlen * n }
                        } else {
                            Subh::Run {
                                act: usize::from(act),
                                mlen,
                                count: n,
                            }
                        };
                        assert_eq!(
                            pfsync_subh(subh, left),
                            want,
                            "{act} {words} {count} {left}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn messages_are_whole_or_are_not() {
        let b: Vec<u8> = (0..48).collect();
        for (n, mlen, count, min) in [
            (47, 16, 3, 12),
            (48, 16, 2, 12),
            (48, 12, 4, 16),
            (0, 0, 7, 0),
            (0, 8, 0, 12),
        ] {
            assert!(Msgs::new(&b[..n], mlen, count, min).is_none());
        }
        let status = |mlen, count| -> Vec<u8> {
            let m = Msgs::new(&b[..mlen * count], mlen, count, 12).expect("whole");
            m.iter::<PfsyncBus>().map(|b| b.status).collect()
        };
        assert_eq!(status(12, 4), [8, 20, 32, 44]);
        // A newer peer's longer messages: the first 12 bytes of each.
        assert_eq!(status(16, 3), [8, 24, 40]);
        assert_eq!(status(12, 0), [0; 0]);
    }

    #[test]
    fn every_check_counts_what_it_refuses() {
        let g = setup();
        let sc = g.sc;
        let idx = sc.sc_sync_ifidx.get();
        let before = seen(sc);

        assert_eq!(
            counted(|| recv_on(idx + 1, &frame(&[]), &[40])),
            one(&[C::PfsyncsBadif])
        );

        // A byte of the datagram changed.
        let with = |at: usize, v: u8| {
            let mut b = frame(&[]);
            b[at] = v;
            b
        };
        for (b, c, why) in [
            (with(8, 254), C::PfsyncsBadttl, "a router on the way"),
            (frame(&[])[..39].to_vec(), C::PfsyncsHdrops, "19 bytes"),
            (frame(&[])[..20].to_vec(), C::PfsyncsHdrops, "no header"),
            (with(0, 0x46), C::PfsyncsHdrops, "an IP option"),
            (with(20, 5), C::PfsyncsBadver, "an older peer"),
            (with(23, 21), C::PfsyncsBadlen, "a byte that is not there"),
            (with(22, 255), C::PfsyncsBadlen, "many"),
            // Row 746: the C goes on.
            (with(23, 19), C::PfsyncsBadlen, "less than the header"),
            (with(23, 0), C::PfsyncsBadlen, "nothing"),
        ] {
            assert_eq!(counted(|| recv(&g, &b)), one(&[c]), "{why}");
        }
        assert_eq!(seen(sc), before, "none was taken");

        let start = [sub(BUS, 12, 1), bus(PFSYNC_BUS_START)].concat();
        for (msgs, c, why) in [
            (vec![], None, "an empty one"),
            (vec![BUS, 3, 0], None, "a cut subheader"),
            (
                sub(16, 0, 1),
                Some(C::PfsyncsBadact),
                "no such action, no length",
            ),
            (
                sub(16, 4, 0),
                Some(C::PfsyncsBadact),
                "no such action, none of them",
            ),
            (sub(16, 4, 1), Some(C::PfsyncsBadlen), "no such action, cut"),
            (
                sub(BUS, 8, 0),
                Some(C::PfsyncsBadact),
                "short, none of them",
            ),
            (sub(BUS, 0, 9), Some(C::PfsyncsBadact), "short, no length"),
            (
                sub(BUS, 12, 1),
                Some(C::PfsyncsBadlen),
                "the message is not there",
            ),
            (
                sub(TDB, 1020, 0xffff),
                Some(C::PfsyncsBadlen),
                "67 megabytes",
            ),
            // The C has no function for these: whatever they say is stepped over.
            (sub(PFSYNC_ACT_OINS, 0, 0), None, "an old action"),
            (
                sub(PFSYNC_ACT_EOF, 20, 1),
                Some(C::PfsyncsBadlen),
                "an old one, cut",
            ),
        ] {
            // What came before it was done, what comes after a refusal is not looked at.
            let b = frame(&msgs);
            let want = c.map_or_else(|| one(&[]), |c| one(&[c]));
            assert_eq!(counted(|| recv(&g, &b)), want, "{why}");
        }
        assert_eq!(seen(sc).0, before.0 + 11);
        assert_eq!(bulk_state(sc), "sent");

        // Behind a refused subheader nothing is read; behind one stepped over it is.
        let b = frame(&[sub(16, 0, 1), start.clone()].concat());
        assert_eq!(counted(|| recv(&g, &b)), one(&[C::PfsyncsBadact]));
        assert_eq!(bulk_state(sc), "sent");
        let newer = [sub(200, 8, 2), vec![0xff; 16]].concat();
        let short = [sub(BUS, 8, 1), vec![PFSYNC_BUS_END; 8]].concat();
        let old = sub(PFSYNC_ACT_OINS, 0, 0);
        let b = frame(&[newer, short, old, start.clone()].concat());
        assert_eq!(counted(|| recv(&g, &b)), one(&[]));
        assert_eq!(bulk_state(sc), "bulk");

        // The packet is cut to the length its header gives.
        let mut b = frame(&[sub(BUS, 12, 1), bus(PFSYNC_BUS_END)].concat());
        b[23] = 20;
        let n = seen(sc);
        assert_eq!(counted(|| recv(&g, &b)), one(&[]));
        assert_eq!(bulk_state(sc), "bulk");
        assert_eq!(seen(sc), (n.0 + 1, n.1 + 20));

        // Nothing is asked of a pf that does not run, nor of an interface that is down.
        let n = seen(sc);
        let b = frame(&[sub(BUS, 12, 1), bus(PFSYNC_BUS_END)].concat());
        PF_STATUS.running.set(0);
        assert_eq!(counted(|| recv(&g, &b)), one(&[]));
        PF_STATUS.running.set(1);
        assert_eq!(bulk_state(sc), "bulk");
        assert_eq!(sc.sc_refs.read(), 1);
        assert_eq!(device::down(sc), Ok(()));
        assert_eq!(counted(|| recv(&g, &with(8, 1))), one(&[]));
        assert_eq!(seen(sc), n);
    }

    #[test]
    fn a_peer_says_where_its_bulk_update_is() {
        let g = setup();
        let say = |count, msgs: &[u8]| {
            let b = frame(&[&sub(BUS, 12, count)[..], msgs].concat());
            assert_eq!(counted(|| recv(&g, &b)), one(&[]));
            bulk_state(g.sc)
        };
        let two = [bus(PFSYNC_BUS_START), bus(PFSYNC_BUS_END)].concat();

        assert_eq!(say(1, &bus(PFSYNC_BUS_END)), "sent", "it has not started");
        assert_eq!(say(1, &bus(0)), "sent");
        assert_eq!(say(1, &bus(3)), "sent");
        // Row 745: with no message, the bytes behind the subheader are the next one's.
        assert_eq!(say(0, &[]), "sent");
        // Here three subheaders of an old action, for the C a message that says START.
        let stale = [1, 0, 0, 0, 1, 0, 0, 0, PFSYNC_BUS_START, 0, 0, 0];
        assert_eq!(say(0, &stale), "sent");
        // Only the first of several is read.
        assert_eq!(say(2, &two), "bulk");
        assert_eq!(say(1, &bus(PFSYNC_BUS_START)), "bulk");
        assert_eq!(say(1, &bus(PFSYNC_BUS_END)), "done");
        assert_eq!(say(1, &bus(PFSYNC_BUS_START)), "done");
        assert_eq!(device::down(g.sc), Ok(()));
    }

    #[test]
    fn an_sa_s_counters_only_go_up() {
        const A: u32 = 0x0a00_0001;
        const B: u32 = 0x0a00_0002;
        let g = setup();
        let (esp, ah) = net_locked(|net| {
            let mut w = net.writer();
            (
                put(&mut w, 0x1000, A, B, IPPROTO_ESP),
                put(&mut w, 0x1000, A, B, IPPROTO_AH),
            )
        });
        let one_sa = |rpl, cur| {
            let b = frame(&tdbs(&[sa(0x1000, su(B), IPPROTO_ESP, rpl, cur)]));
            assert_eq!(counted(|| recv(&g, &b)), one(&[]));
            at(&esp)
        };
        assert_eq!(one_sa(20, 200), (20, 200));
        assert_eq!(
            one_sa(19, 300),
            (20, 200),
            "the replay counter would go down"
        );
        assert_eq!(one_sa(30, 199), (20, 200), "the bytes would");
        assert_eq!(one_sa(20, 200), (20, 200));
        assert_eq!(one_sa(20, 201), (20, 201));
        assert_eq!(one_sa(1 << 40, 1 << 41), (1 << 40, 1 << 41));
        assert_eq!(at(&ah), (0, 0));

        // Another SPI, another domain, another address: silently no SA.
        let mut other = sa(0x1000, su(B), IPPROTO_AH, 5, 5);
        other.rdomain = htons(1);
        // Row 747: an address that says it is longer than the message.
        let mut long = su(B);
        long.set_sa_len(255);
        let none = [
            sa(0x1001, su(B), IPPROTO_AH, 5, 5),
            sa(0x1000, su(A), IPPROTO_AH, 5, 5),
            sa(0x1000, long, IPPROTO_AH, 5, 5),
            other,
        ];
        assert_eq!(counted(|| recv(&g, &frame(&tdbs(&none)))), one(&[]));
        assert_eq!(at(&ah), (0, 0));

        // A bad one is counted, and the ones after it are read.
        let some = [
            sa(255, su(B), IPPROTO_AH, 6, 6),
            sa(0x1000, SockaddrUnion::new(), IPPROTO_AH, 6, 6),
            sa(0x1000, su(B), IPPROTO_AH, 7, 8),
        ];
        assert_eq!(
            counted(|| recv(&g, &frame(&tdbs(&some)))),
            [
                (C::PfsyncsIpackets as usize, 1),
                (C::PfsyncsBadstate as usize, 2)
            ]
        );
        assert_eq!(at(&ah), (7, 8));

        // Longer messages, of a newer peer, in small mbufs.
        let mut msgs = sub(TDB, TDBLEN + 8, 2);
        for rpl in [9, 10] {
            msgs.extend(bytes_of(&[sa(0x1000, su(B), IPPROTO_AH, rpl, 100)]));
            msgs.extend([0xff; 8]);
        }
        let b = frame(&msgs);
        let idx = g.sc.sc_sync_ifidx.get();
        recv_on(idx, &b, &[20, 7, 13, 1, 60, 63]);
        assert_eq!(at(&ah), (10, 100));

        net_locked(|net| {
            let net = net.reader();
            tdb_delete(&net, &esp);
            tdb_delete(&net, &ah);
        });
        drop((esp, ah));
        assert_eq!(device::down(g.sc), Ok(()));
    }

    #[test]
    fn without_an_mbuf_it_stops() {
        let g = setup();
        let idx = g.sc.sc_sync_ifidx.get();
        let out = MBUFPL.nout();
        // 40 SAs over two mbufs: more than one can hold, so they are moved to a new one.
        let bad = [sa(1, su(1), IPPROTO_ESP, 0, 0); 40];
        let b = frame(&tdbs(&bad));
        let lens = [60, b.len() - 60];
        let badstate = vec![
            (C::PfsyncsIpackets as usize, 1),
            (C::PfsyncsBadstate as usize, 40),
        ];
        assert_eq!(counted(|| recv_on(idx, &b, &lens)), badstate);

        let mut m = packet(&lens);
        assert_eq!(m_copyback(&mut m, 0, &b, M_DONTWAIT), Ok(()));
        m.m_pkthdr().ph_ifidx.set(idx);
        fail_pool("mbufpl", 1);
        let moved = counted(|| {
            net_locked(|net| pfsync_input4(&mut Some(m), net));
        });
        fail_pool("", 0);
        assert_eq!(moved, one(&[]));
        assert_eq!(g.sc.sc_refs.read(), 1);
        assert_eq!(MBUFPL.nout(), out);
        assert_eq!(device::down(g.sc), Ok(()));
    }

    /// The creator of the states that come here, in the tests of them.
    const PEER: u32 = 0xbeef;
    /// What a slice says at once, and what it has queued.
    const NOTHING: [(u8, u64); 0] = [];

    /// `pfsync0` up over `em9` with pf running, and no state.
    fn table() -> States {
        let g = device::states();
        pf_runs();
        g
    }

    /// A subheader and its messages.
    fn msgs<T: AbiPod>(act: u8, v: &[T]) -> Vec<u8> {
        let mut b = sub(act, size_of::<T>(), v.len() as u16);
        b.extend(bytes_of(v));
        b
    }

    /// What the datagram of a peer that says `msgs` moves the counters by.
    fn tell(g: &States, msgs: &[u8]) -> Vec<(usize, u64)> {
        let b = frame(msgs);
        counted(|| recv_on(g.sc.sc_sync_ifidx.get(), &b, &[b.len()]))
    }

    /// `ipackets`, and `c` `n` times.
    fn some(c: PfsyncCounters, n: u64) -> Vec<(usize, u64)> {
        vec![(C::PfsyncsIpackets as usize, 1), (c as usize, n)]
    }

    /// The state `n` of a peer's: an established connection, on `em7`.
    fn image(n: u8) -> PfsyncState {
        let mut key = PfsyncStateKey {
            port: [htons(1000 + u16::from(n)), htons(80)],
            af: AF_INET,
            ..PfsyncStateKey::default()
        };
        for (a, host) in key.addr.iter_mut().zip([1, 2]) {
            a.addr8[..4].copy_from_slice(&[10, 0, 0, host]);
        }
        let mut ifname = [0; 16];
        ifname[..3].copy_from_slice(b"em7");
        PfsyncState {
            id: u64::from(n).to_be(),
            ifname,
            key: [key; 2],
            src: peer(4, 1000),
            dst: peer(4, 2000),
            rule: u32::MAX,
            anchor: u32::MAX,
            nat_rule: u32::MAX,
            creation: htonl(9),
            expire: htonl(77),
            creatorid: htonl(PEER),
            af: AF_INET,
            proto: 6,
            direction: PF_OUT,
            timeout: PFTM_TCP_ESTABLISHED as u8,
            ..PfsyncState::default()
        }
    }

    /// A side of a state, in `state` with `seqlo`.
    fn peer(state: u8, seqlo: u32) -> PfsyncStatePeer {
        PfsyncStatePeer {
            state,
            seqlo: htonl(seqlo),
            seqhi: htonl(seqlo.wrapping_add(500)),
            max_win: htons(64),
            ..PfsyncStatePeer::default()
        }
    }

    /// The source's and the destination's of a state, `side` being `this`.
    fn sides<T>(side: usize, this: T, other: T) -> (T, T) {
        if side == 0 {
            (this, other)
        } else {
            (other, this)
        }
    }

    /// `image(n)` changed by `f`.
    fn with(n: u8, f: impl FnOnce(&mut PfsyncState)) -> PfsyncState {
        let mut sp = image(n);
        f(&mut sp);
        sp
    }

    /// What changed in `sp`, as an `UPD_C` says it.
    fn changes(sp: &PfsyncState) -> PfsyncUpdC {
        PfsyncUpdC {
            id: sp.id,
            src: sp.src,
            dst: sp.dst,
            creatorid: sp.creatorid,
            timeout: sp.timeout,
            ..PfsyncUpdC::default()
        }
    }

    fn state_of(n: u8) -> Option<PfStateRef> {
        pfsync_find_state(u64::from(n).to_be(), htonl(PEER))
    }

    /// The ids of the creator's states that pf finds.
    fn here(creator: u32) -> Vec<u8> {
        let find = |n: &u8| pfsync_find_state(u64::from(*n).to_be(), htonl(creator)).is_some();
        (1..=40).filter(find).collect()
    }

    /// Nothing is to be said to the peers.
    fn quiet(g: &States) {
        assert_eq!(
            (&g.queue(0)[..], &g.queue(1)[..]),
            (&NOTHING[..], &NOTHING[..])
        );
    }

    /// The states an insert is refused for.
    fn bad_images() -> Vec<PfsyncState> {
        let key = |af1, af2| {
            with(9, |sp| {
                let mut key = sp.key;
                (key[0].af, key[1].af) = (af1, af2);
                sp.key = key;
            })
        };
        vec![
            with(9, |sp| sp.timeout = PFTM_MAX as u8),
            with(9, |sp| sp.timeout = 255),
            with(9, |sp| sp.src.state = PF_TCPS_PROXY_DST + 1),
            with(9, |sp| sp.dst.state = 255),
            with(9, |sp| sp.direction = PF_OUT + 1),
            with(9, |sp| sp.af = 0),
            with(9, |sp| sp.af = 99),
            key(AF_INET, 0),
            key(0, AF_INET6),
            key(99, AF_INET),
            key(99, 99),
        ]
    }

    #[test]
    fn a_peer_s_new_states() {
        let g = table();
        assert_eq!(
            tell(&g, &msgs(PFSYNC_ACT_INS, &[image(1), image(2)])),
            one(&[])
        );
        assert_eq!(here(PEER), [1, 2]);
        let st = state_of(1).expect("inserted");
        assert_eq!(device::mark(&st), 0xd0);
        assert_eq!((st.src.seqlo.get(), st.dst.seqlo.get()), (1000, 2000));
        assert_eq!(&st.kif.pfik_name[..4], b"em7\0");
        drop(st);

        // A bad one is counted, and the ones after it are read.
        let mut v = bad_images();
        let bad = v.len() as u64;
        v.push(image(3));
        assert_eq!(
            tell(&g, &msgs(PFSYNC_ACT_INS, &v)),
            some(C::PfsyncsBadval, bad)
        );
        assert_eq!(here(PEER), [1, 2, 3]);

        // Ones that pf has, or refuses by itself: silently.
        let dup = [image(1), with(5, |sp| sp.creatorid = 0), image(4)];
        assert_eq!(tell(&g, &msgs(PFSYNC_ACT_INS, &dup)), one(&[]));
        assert_eq!(here(PEER), [1, 2, 3, 4]);

        // Without memory the rest of them is left, but not the datagram.
        let b = [
            msgs(PFSYNC_ACT_INS, &[image(5), image(6), image(7)]),
            msgs(PFSYNC_ACT_INS, &[image(8)]),
        ]
        .concat();
        fail_pool_after("pfstate", 1, 1);
        assert_eq!(tell(&g, &b), one(&[]));
        fail_pool("", 0);
        assert_eq!(here(PEER), [1, 2, 3, 4, 5, 8]);

        // A newer peer's longer messages.
        let mut b = sub(PFSYNC_ACT_INS, 268, 2);
        for n in [9, 10] {
            b.extend(bytes_of(&[image(n)]));
            b.extend([0xff; 4]);
        }
        assert_eq!(tell(&g, &b), one(&[]));
        assert_eq!(here(PEER), [1, 2, 3, 4, 5, 8, 9, 10]);
        // Nobody is told what a peer said.
        quiet(&g);

        // A peer that waits for the ack has it, once pf tells pfsync of its states.
        let ack = with(11, |sp| sp.state_flags = htons(PFSTATE_ACK));
        assert_eq!(tell(&g, &msgs(PFSYNC_ACT_INS, &[ack])), one(&[]));
        assert_eq!(g.softnet(), 1);
        let name = [&11u64.to_be_bytes()[..], &PEER.to_be_bytes()].concat();
        assert_eq!(device::said(g.d), [(PFSYNC_ACT_INS_ACK, vec![name])]);
        let st = state_of(11).expect("inserted");
        assert_eq!(st.state_flags() & PFSTATE_ACK, 0);
        drop(st);
        quiet(&g);
        g.end();
    }

    #[test]
    fn an_update_inserts_what_an_insert_would() {
        let g = table();
        assert_eq!(
            tell(&g, &msgs(PFSYNC_ACT_UPD, &[image(1), image(2)])),
            one(&[])
        );
        assert_eq!(here(PEER), [1, 2]);
        // The C takes the ones whose direction or families alone are wrong.
        let mut v = bad_images();
        let bad = v.len() as u64;
        v.push(image(3));
        assert_eq!(
            tell(&g, &msgs(PFSYNC_ACT_UPD, &v)),
            some(C::PfsyncsBadval, bad)
        );
        assert_eq!(here(PEER), [1, 2, 3]);
        // pf's own refusals are counted here: no creator, and the connection of another state.
        let refused = [
            with(4, |sp| sp.creatorid = 0),
            with(5, |sp| sp.key = image(1).key),
            image(6),
        ];
        assert_eq!(
            tell(&g, &msgs(PFSYNC_ACT_UPD, &refused)),
            some(C::PfsyncsBadstate, 2)
        );
        assert_eq!(here(PEER), [1, 2, 3, 6]);
        quiet(&g);
        g.end();
    }

    /// The C's tests of an update, a side at a time: what a peer says is taken, or it is stale
    /// and the peer is told what is here.
    #[test]
    fn a_peer_s_update_of_a_state() {
        const TCP: u8 = 6;
        const UDP: u8 = 17;
        const BOTH: [bool; 2] = [true; 2];
        const NEITHER: [bool; 2] = [false; 2];
        let g = table();
        for (proto, ours, theirs, taken) in [
            (TCP, (4, 1000), (4, 1001), BOTH),
            (TCP, (4, 1000), (4, 1000), BOTH),
            (TCP, (4, 1000), (4, 999), NEITHER),
            (TCP, (4, 0xffff_fff0), (4, 5), BOTH),
            (TCP, (4, 5), (4, 0xffff_fff0), NEITHER),
            // Another state's numbers are not compared.
            (TCP, (4, 1000), (5, 1), BOTH),
            (TCP, (5, 1000), (4, 2000), NEITHER),
            // Back from the SYN proxy: only the side that opened it.
            (TCP, (PF_TCPS_PROXY_SRC, 1000), (4, 1), [true, false]),
            (TCP, (PF_TCPS_PROXY_DST, 1000), (10, 1), [true, false]),
            (TCP, (PF_TCPS_PROXY_DST, 1), (PF_TCPS_PROXY_SRC, 9), NEITHER),
            (TCP, (PF_TCPS_PROXY_SRC, 9), (PF_TCPS_PROXY_DST, 1), BOTH),
            (TCP, (10, 1), (4, 9), NEITHER),
            // No other protocol has numbers, or a proxy.
            (UDP, (2, 1000), (2, 1), BOTH),
            (UDP, (1, 1000), (2, 1), BOTH),
            (UDP, (2, 1), (1, 1000), NEITHER),
            (UDP, (PF_TCPS_PROXY_SRC, 1), (4, 9), NEITHER),
        ] {
            for (side, whole) in [(0, false), (1, false), (0, true), (1, true)] {
                // The other side is as it was, which is never stale; in the last round it is.
                for other_stale in [false, true] {
                    let what = std::format!("{proto} {ours:?} {theirs:?} {side} {other_stale}");
                    let mut sp = with(1, |sp| {
                        sp.proto = proto;
                        (sp.src, sp.dst) = sides(side, peer(ours.0, ours.1), peer(5, 7));
                    });
                    assert_eq!(tell(&g, &msgs(PFSYNC_ACT_INS, &[sp])), one(&[]));
                    let st = state_of(1).expect("inserted");
                    st.expire.set(-5);
                    st.sync.time.set(-5);

                    let other = peer(if other_stale { 3 } else { 5 }, 7);
                    (sp.src, sp.dst) = sides(side, peer(theirs.0, theirs.1), other);
                    sp.timeout = PFTM_TCP_CLOSING as u8;
                    let b = if whole {
                        msgs(PFSYNC_ACT_UPD, &[sp])
                    } else {
                        msgs(PFSYNC_ACT_UPD_C, &[changes(&sp)])
                    };
                    let stale = !taken[side] || other_stale;
                    let want = if stale {
                        one(&[C::PfsyncsStale])
                    } else {
                        one(&[])
                    };
                    assert_eq!(tell(&g, &b), want, "{what}");

                    let (this, that) = sides(side, &st.src, &st.dst);
                    let now = if taken[side] { theirs } else { ours };
                    assert_eq!((this.state.get(), this.seqlo.get()), now, "{what}");
                    assert_eq!((that.state.get(), that.seqlo.get()), (5, 7), "{what}");
                    let up = getuptime();
                    let (timeout, expire) = if !taken[side] && other_stale {
                        (PFTM_TCP_ESTABLISHED, -5)
                    } else {
                        (PFTM_TCP_CLOSING, up as i32)
                    };
                    assert_eq!(usize::from(st.timeout()), timeout, "{what}");
                    assert_eq!(
                        (st.expire.get(), st.sync.time.get()),
                        (expire, up),
                        "{what}"
                    );

                    // A peer that is behind is told at once.
                    let said = if stale { vec![(1, 1)] } else { vec![] };
                    let queued = [g.queue(0), g.queue(1)].concat();
                    assert_eq!((queued, g.softnet()), (said, u32::from(stale)), "{what}");
                    // Not one of the SYN proxy, whose end the server is told of.
                    st.src.state.set(4);
                    g.purge(&st);
                    g.settle();
                }
            }
        }
        g.end();
    }

    /// A half open state counts in `states_halfopen` until a peer says that it is established
    /// or closed, and its end here takes nothing more (docs/OPENBSD_BUGS.md, row 908).
    #[test]
    fn a_half_open_state_that_a_peer_completes_counts_no_more() {
        let open = || PF_STATUS.states_halfopen.load(Ordering::Relaxed);
        let g = table();
        let none = open();
        for whole in [false, true] {
            for (theirs, counts) in [
                // Behind, or as far as it is here.
                ((1, 5000), 1),
                ((2, 999), 1),
                ((2, 1001), 1),
                ((3, 1), 1),
                ((4, 1), 0),
                ((10, 1), 0),
            ] {
                for proto in [6, 17] {
                    let counted = if proto == 6 { 1 } else { 0 };
                    let mut sp = with(1, |sp| {
                        sp.proto = proto;
                        (sp.src, sp.dst) = (peer(2, 1000), peer(0, 0));
                    });
                    assert_eq!(tell(&g, &msgs(PFSYNC_ACT_INS, &[sp])), one(&[]));
                    assert_eq!(open(), none + counted);
                    let st = state_of(1).expect("inserted");

                    sp.src = peer(theirs.0, theirs.1);
                    let b = if whole {
                        msgs(PFSYNC_ACT_UPD, &[sp])
                    } else {
                        msgs(PFSYNC_ACT_UPD_C, &[changes(&sp)])
                    };
                    // However often it is said.
                    for _ in 0..3 {
                        let _ = tell(&g, &b);
                        assert_eq!(open(), none + counts * counted, "{theirs:?} {whole}");
                    }
                    g.purge(&st);
                    assert_eq!(open(), none, "{theirs:?} {whole}");
                    g.settle();
                }
            }
        }
        g.end();
    }

    #[test]
    fn an_update_brings_the_scrub_part() {
        let g = table();
        assert_eq!(tell(&g, &msgs(PFSYNC_ACT_INS, &[image(1)])), one(&[]));
        let st = state_of(1).expect("inserted");
        let scrubs = PF_STATE_SCRUB_PL.nout();
        let mut up = changes(&image(1));
        let mut side = peer(4, 3000);
        side.scrub.scrub_flag = PFSYNC_SCRUB_FLAG_VALID;
        side.scrub.pfss_ttl = 61;
        (up.src, up.dst) = (side, side);
        // Without memory for either side nothing of it is taken.
        for skip in [0, 1] {
            st.sync.time.set(-5);
            fail_pool_after("pfstscr", skip, 1);
            assert_eq!(tell(&g, &msgs(PFSYNC_ACT_UPD_C, &[up])), one(&[]));
            fail_pool("", 0);
            assert_eq!((st.src.seqlo.get(), st.sync.time.get()), (1000, -5));
            assert!(!st.src.scrub.is_set() && !st.dst.scrub.is_set());
            assert_eq!(PF_STATE_SCRUB_PL.nout(), scrubs);
        }
        for _ in 0..2 {
            assert_eq!(tell(&g, &msgs(PFSYNC_ACT_UPD_C, &[up])), one(&[]));
            for p in [&st.src, &st.dst] {
                assert_eq!(p.seqlo.get(), 3000);
                assert_eq!(p.scrub.get().map(|s| s.pfss_ttl.get()), Some(61));
            }
            assert_eq!(PF_STATE_SCRUB_PL.nout(), scrubs + 2);
        }
        drop(st);
        g.end();
        assert_eq!(PF_STATE_SCRUB_PL.nout(), scrubs);
    }

    /// What of the scrub part is taken: of a stale side nothing, but the memory is there from
    /// then on; and of its flags only the one that is the peer's to say.
    #[test]
    fn what_an_update_s_scrub_part_changes() {
        let g = table();
        let scrubs = PF_STATE_SCRUB_PL.nout();
        assert_eq!(tell(&g, &msgs(PFSYNC_ACT_INS, &[image(1)])), one(&[]));
        let st = state_of(1).expect("inserted");
        let part = |p: &PfStatePeer| {
            let s = p.scrub.get().expect("the memory");
            (s.pfss_flags.get(), s.pfss_ttl.get(), s.pfss_ts_mod.get())
        };
        let mut up = changes(&image(1));
        let say = |seqlo, flag| {
            let mut side = peer(4, seqlo);
            side.scrub.scrub_flag = flag;
            side.scrub.pfss_flags = 0xffff;
            side.scrub.pfss_ttl = 61;
            side.scrub.pfss_ts_mod = htonl(0x0102_0304);
            side
        };
        // Both behind; then ahead, with a flag that says that the part is not there.
        for (seqlo, flag, want, c) in [
            (
                1,
                PFSYNC_SCRUB_FLAG_VALID,
                (0, 0, 0),
                &[C::PfsyncsStale][..],
            ),
            (3000, PFSYNC_SCRUB_FLAG_VALID + 1, (0, 0, 0), &[]),
            (
                3000,
                PFSYNC_SCRUB_FLAG_VALID,
                (PFSS_TIMESTAMP, 61, 0x0102_0304),
                &[],
            ),
        ] {
            (up.src, up.dst) = (say(seqlo, flag), say(seqlo, flag));
            assert_eq!(tell(&g, &msgs(PFSYNC_ACT_UPD_C, &[up])), one(c));
            assert_eq!([&st.src, &st.dst].map(part), [want; 2], "{seqlo} {flag}");
            assert_eq!(PF_STATE_SCRUB_PL.nout(), scrubs + 2);
        }
        g.settle();
        drop(st);
        g.end();
    }

    /// An update that found its state just before that ended leaves it ended.
    #[test]
    fn an_update_of_a_state_that_ended() {
        let g = table();
        assert_eq!(tell(&g, &msgs(PFSYNC_ACT_INS, &[image(1)])), one(&[]));
        let st = state_of(1).expect("inserted");
        teststate::remove(&st);
        g.settle();
        st.expire.set(-5);
        net_locked(|net| {
            let says = (&peer(9, 1), &peer(9, 1));
            pfsync_in_updates(g.sc, &st, says, PFTM_TCP_CLOSING as u8, net);
        });
        assert_eq!((st.src.state.get(), st.dst.state.get()), (9, 9));
        assert_eq!(st.expire.get(), getuptime() as i32);
        assert_eq!(usize::from(st.timeout()), PFTM_UNLINKED);
        drop(st);
        g.end();
    }

    /// A state with something to be said of it ends here because a peer says so: nothing is
    /// said (row 920).
    #[test]
    fn a_peer_ends_a_state_that_is_queued() {
        let g = table();
        let del_c = PfsyncDelC {
            id: 1u64.to_be(),
            creatorid: htonl(PEER),
        };
        let clr = PfsyncClr {
            ifname: [0; 16],
            creatorid: htonl(PEER),
        };
        for b in [
            msgs(PFSYNC_ACT_DEL, &[image(1)]),
            msgs(PFSYNC_ACT_DEL_C, &[del_c]),
            msgs(PFSYNC_ACT_CLR, &[clr]),
        ] {
            assert_eq!(tell(&g, &msgs(PFSYNC_ACT_INS, &[image(1)])), one(&[]));
            let st = state_of(1).expect("inserted");
            pfsync_update_state(&st);
            assert_eq!([g.queue(0), g.queue(1)].concat(), [(1, 1)]);
            assert_eq!(tell(&g, &b), one(&[]));
            quiet(&g);
            assert_eq!(g.softnet(), 0);
            assert_eq!(here(PEER), [0; 0]);
            g.purge(&st);
        }
        g.end();
    }

    #[test]
    fn states_that_are_not_here_are_asked_for() {
        let g = table();
        assert_eq!(tell(&g, &msgs(PFSYNC_ACT_INS, &[image(1)])), one(&[]));
        let ids = |v: &[u8]| -> Vec<Vec<u8>> {
            let id = |n: &u8| [&u64::from(*n).to_be_bytes()[..], &PEER.to_be_bytes()].concat();
            v.iter().map(id).collect()
        };
        let mut bad = changes(&image(6));
        bad.timeout = PFTM_MAX as u8;
        let v = [
            changes(&image(5)),
            changes(&image(1)),
            bad,
            changes(&image(7)),
            changes(&image(8)),
        ];
        let b = msgs(PFSYNC_ACT_UPD_C, &v);

        // The C puts each before the ones there are.
        let sent = [
            (C::PfsyncsIpackets as usize, 1),
            (C::PfsyncsBadval as usize, 1),
            (C::PfsyncsOpackets as usize, 1),
        ];
        assert_eq!(sorted(tell(&g, &b)), sorted(sent.to_vec()));
        assert_eq!(device::said(g.d), [(PFSYNC_ACT_UPD_REQ, ids(&[8, 7, 5]))]);

        // Without an mbuf for one, the next has it; without any, each is counted.
        // The first mbuf is the datagram's own.
        fail_pool_after("mbufpl", 1, 1);
        let onomem = (C::PfsyncsOnomem as usize, 1);
        let want = [&sent[..], &[onomem]].concat();
        assert_eq!(sorted(tell(&g, &b)), sorted(want));
        fail_pool("", 0);
        assert_eq!(device::said(g.d), [(PFSYNC_ACT_UPD_REQ, ids(&[8, 7]))]);
        fail_pool_after("mbufpl", 1, 3);
        let want = vec![sent[0], sent[1], (onomem.0, 3)];
        assert_eq!(sorted(tell(&g, &b)), sorted(want));
        fail_pool("", 0);

        // As many as a datagram of 1,500 bytes speaks of; and each subheader's apart.
        let v: Vec<_> = (2..19).map(|n| changes(&image(n))).collect();
        let b = [msgs(PFSYNC_ACT_UPD_C, &v), msgs(PFSYNC_ACT_UPD_C, &v[..1])].concat();
        assert_eq!(tell(&g, &b[..4 + 84 * 17]), one(&[C::PfsyncsOpackets]));
        let all: Vec<u8> = (2..19).rev().collect();
        assert_eq!(device::said(g.d), [(PFSYNC_ACT_UPD_REQ, ids(&all))]);
        assert_eq!(tell(&g, &b), some(C::PfsyncsOpackets, 2));
        assert_eq!(device::said(g.d), [(PFSYNC_ACT_UPD_REQ, ids(&[2]))]);

        // Over jumbo frames, more than a small cluster holds: 300 of them, 3,604 bytes.
        let sync = crate::net::if_::IfRef::get(g.sc.sc_sync_ifidx.get()).expect("em9");
        sync.if_mtu.set(9000);
        let v: Vec<_> = (2..=250)
            .chain(2..=52)
            .map(|n| changes(&image(n)))
            .collect();
        let b = frame(&msgs(PFSYNC_ACT_UPD_C, &v));
        let lens: Vec<usize> = b.chunks(1999).map(<[u8]>::len).collect();
        let idx = g.sc.sc_sync_ifidx.get();
        assert_eq!(
            counted(|| recv_on(idx, &b, &lens)),
            one(&[C::PfsyncsOpackets])
        );
        let all: Vec<u8> = (2..=250).chain(2..=52).rev().collect();
        assert_eq!(device::said(g.d), [(PFSYNC_ACT_UPD_REQ, ids(&all))]);
        sync.if_mtu.set(1500);
        drop(sync);
        g.end();
    }

    fn sorted(mut v: Vec<(usize, u64)>) -> Vec<(usize, u64)> {
        v.sort_unstable();
        v
    }

    #[test]
    fn a_peer_asks_for_states() {
        let g = table();
        let v: Vec<PfStateRef> = (1..=4).map(|n| g.insert(n)).collect();
        g.settle();
        {
            let mut pf = pf_lock();
            let w = pf.state_write();
            v[2].or_state_flags(&w, PFSTATE_NOSYNC);
        }
        g.purge(&v[3]);
        g.settle();
        let ask = |n: u16| PfsyncUpdReq {
            id: u64::from(n).to_be(),
            creatorid: v[0].creatorid.get(),
        };
        let mut stranger = ask(1);
        stranger.creatorid = htonl(PEER);
        // The one that is told of, and those that are not: over, or never here.
        let reqs = [ask(1), ask(3), ask(4), ask(5), stranger, ask(2)];
        assert_eq!(
            tell(&g, &msgs(PFSYNC_ACT_UPD_REQ, &reqs)),
            some(C::PfsyncsBadstate, 4)
        );
        assert_eq!((g.queue(1), g.queue(0)), (vec![(4, 1)], vec![(4, 2)]));
        assert_eq!(g.softnet(), 2);
        // The slices may have a softnet each.
        let said = device::said(g.d);
        assert!(
            v[..2]
                .iter()
                .any(|st| said == [(PFSYNC_ACT_UPD, vec![device::whole(st)])])
        );

        // The state 0 of creator 0 is all of them, among others too.
        let all = PfsyncUpdReq::default();
        assert_eq!(
            sorted(tell(&g, &msgs(PFSYNC_ACT_UPD_REQ, &[all, ask(5)]))),
            sorted(one(&[C::PfsyncsOpackets, C::PfsyncsBadstate]))
        );
        let said = device::said(g.d);
        let n: Vec<_> = said.iter().map(|(act, m)| (*act, m.len())).collect();
        assert_eq!(n, [(BUS, 1), (PFSYNC_ACT_UPD, 2), (BUS, 1)]);
        drop(v);
        g.end();
    }

    #[test]
    fn a_peer_s_states_end() {
        let g = table();
        let v: Vec<_> = (1..=5).map(image).collect();
        assert_eq!(tell(&g, &msgs(PFSYNC_ACT_INS, &v)), one(&[]));
        let st = state_of(2).expect("inserted");
        let name = |n: u8| PfsyncDelC {
            id: u64::from(n).to_be(),
            creatorid: htonl(PEER),
        };
        let bad = |n| some(C::PfsyncsBadstate, n);
        assert_eq!(
            tell(&g, &msgs(PFSYNC_ACT_DEL_C, &[name(2), name(9), name(4)])),
            bad(1)
        );
        assert_eq!(here(PEER), [1, 3, 5]);
        assert_ne!(st.state_flags() & PFSTATE_NOSYNC, 0);
        assert_eq!(usize::from(st.timeout()), PFTM_UNLINKED);
        assert_eq!(
            tell(&g, &msgs(PFSYNC_ACT_DEL, &[image(1), image(1), image(5)])),
            bad(1)
        );
        assert_eq!(here(PEER), [3]);
        // Of another creator.
        let mut other = name(3);
        other.creatorid = htonl(1);
        assert_eq!(tell(&g, &msgs(PFSYNC_ACT_DEL_C, &[other])), bad(1));
        assert_eq!(here(PEER), [3]);
        quiet(&g);
        drop(st);
        g.end();
    }

    #[test]
    fn a_peer_clears_its_states() {
        let g = table();
        let on = |n, name: &[u8; 16], creator: u32| {
            with(n, |sp| {
                sp.ifname = *name;
                sp.creatorid = htonl(creator);
            })
        };
        let (em7, em8) = (
            b"em7\0\0\0\0\0\0\0\0\0\0\0\0\0",
            b"em8\0\0\0\0\0\0\0\0\0\0\0\0\0",
        );
        let long = b"abcdefghijklmnop";
        let clr = |creator: u32, ifname: &[u8; 16]| PfsyncClr {
            ifname: *ifname,
            creatorid: htonl(creator),
        };
        let v = [
            on(1, em7, PEER),
            on(2, em8, PEER),
            on(3, em7, 1),
            on(4, em7, PEER),
            on(5, long, 1),
            on(6, em8, 2),
            on(7, em7, 2),
        ];
        assert_eq!(tell(&g, &msgs(PFSYNC_ACT_INS, &v)), one(&[]));
        let mut left = [vec![1, 2, 4], vec![3, 5], vec![6, 7]];
        for (clrs, now) in [
            (vec![], [&[1, 2, 4][..], &[3, 5], &[6, 7]]),
            (
                vec![clr(PEER, b"em9\0\0\0\0\0\0\0\0\0\0\0\0\0")],
                [&[1, 2, 4], &[3, 5], &[6, 7]],
            ),
            (vec![clr(9, &[0; 16])], [&[1, 2, 4], &[3, 5], &[6, 7]]),
            (vec![clr(PEER, em7)], [&[2], &[3, 5], &[6, 7]]),
            (vec![clr(1, em8), clr(2, em7)], [&[2], &[3, 5], &[6]]),
            (
                vec![clr(2, em8), clr(1, em7), clr(2, em8)],
                [&[2], &[5], &[]],
            ),
            (vec![clr(PEER, &[0; 16])], [&[], &[5], &[]]),
            // The name has 16 bytes and no NUL, as the one the state came with.
            (vec![clr(1, long)], [&[], &[], &[]]),
        ] {
            let b = if clrs.is_empty() {
                sub(PFSYNC_ACT_CLR, 20, 0)
            } else {
                msgs(PFSYNC_ACT_CLR, &clrs)
            };
            assert_eq!(tell(&g, &b), one(&[]));
            let gone = left.concat();
            left = [PEER, 1, 2].map(here);
            assert_eq!(left, now);
            quiet(&g);
            // The states that went are only unlinked: the purge takes them off the list.
            for st in teststate::listed() {
                let n = u64::from_be(st.id.get()) as u8;
                let ended = !left.concat().contains(&n);
                assert_eq!(usize::from(st.timeout()) == PFTM_UNLINKED, ended);
                assert_eq!(st.state_flags() & PFSTATE_NOSYNC != 0, ended);
            }
            assert!(gone.len() >= left.concat().len());
        }
        g.end();
    }

    /// What a machine says of a state, heard by one that has none.
    #[test]
    fn a_state_goes_round() {
        let g = table();
        let last = || g.d.last.lock().expect("the datagram").clone();
        let st = g.insert(3);
        g.settle();
        let ins = last();
        let want = device::whole(&st);
        st.src.seqlo.set(st.src.seqlo.get() + 9);
        st.dst.state.set(7);
        let changed = (st.src.seqlo.get(), 7);
        pfsync_update_state(&st);
        g.settle();
        let upd_c = last();
        let (id, creatorid) = (st.id.get(), st.creatorid.get());
        g.purge(&st);
        g.settle();
        let del_c = last();
        drop(st);
        teststate::none();

        let hear = |b: &[u8]| {
            let idx = g.sc.sc_sync_ifidx.get();
            assert_eq!(counted(|| recv_on(idx, b, &[b.len()])), one(&[]));
            pfsync_find_state(id, creatorid)
        };
        let there = hear(&ins).expect("a state");
        // The rules are not the same ones, as far as the two know.
        let mut sp: PfsyncState = pod::at(&device::whole(&there), 0).expect("a state");
        let want: PfsyncState = pod::at(&want, 0).expect("a state");
        sp.rule = want.rule;
        (sp.creation, sp.expire) = (want.creation, want.expire);
        assert_eq!(
            bytes_of(core::slice::from_ref(&sp)),
            bytes_of(core::slice::from_ref(&want))
        );
        assert!(hear(&upd_c).is_some());
        assert_eq!((there.src.seqlo.get(), there.dst.state.get()), changed);
        assert!(hear(&del_c).is_none());
        quiet(&g);
        drop(there);
        g.end();
    }

    /// What the C's loop counts for the datagram `b`, read off the flat bytes.
    fn expected(b: &[u8]) -> Vec<(usize, u64)> {
        let mut n = [0u64; PFSYNCS_NCOUNTERS];
        n[C::PfsyncsIpackets as usize] = 1;
        let refused = (|| {
            if b[8] != 255 {
                return Some(C::PfsyncsBadttl);
            }
            let p = &b[20..];
            if p.len() < 20 {
                return Some(C::PfsyncsHdrops);
            }
            if p[0] != PFSYNC_VERSION {
                return Some(C::PfsyncsBadver);
            }
            let len = usize::from(u16::from_be_bytes([p[2], p[3]]));
            if len < 20 || p.len() < len {
                return Some(C::PfsyncsBadlen);
            }
            let mut p = &p[20..len];
            while p.len() >= 4 {
                let (act, mlen) = (p[0], usize::from(p[1]) * 4);
                let count = usize::from(u16::from_be_bytes([p[2], p[3]]));
                p = &p[4..];
                let min = least(act);
                if mlen < min && mlen * count == 0 {
                    return Some(C::PfsyncsBadact);
                }
                if mlen * count > p.len() {
                    return Some(C::PfsyncsBadlen);
                }
                if shortest(act).is_some_and(|min| mlen >= min) {
                    let mut asked = false;
                    for t in p[..mlen * count].chunks(mlen) {
                        match act {
                            TDB => {
                                let spi = u32::from_be_bytes([t[0], t[1], t[2], t[3]]);
                                if spi <= 255 || !matches!(t[5], AF_INET | AF_INET6) {
                                    n[C::PfsyncsBadstate as usize] += 1;
                                }
                            }
                            // There is no state here, and no bytes at random make one.
                            PFSYNC_ACT_UPD_REQ | PFSYNC_ACT_DEL | PFSYNC_ACT_DEL_C => {
                                n[C::PfsyncsBadstate as usize] += 1;
                            }
                            PFSYNC_ACT_INS | PFSYNC_ACT_UPD => {
                                n[C::PfsyncsBadval as usize] += 1;
                            }
                            // The two peers' states and the timeout.
                            PFSYNC_ACT_UPD_C if t[32] > 12 || t[64] > 12 || t[80] >= 20 => {
                                n[C::PfsyncsBadval as usize] += 1;
                            }
                            PFSYNC_ACT_UPD_C => asked = true,
                            _ => {}
                        }
                    }
                    if asked {
                        n[C::PfsyncsOpackets as usize] += 1;
                    }
                }
                p = &p[mlen * count..];
            }
            None
        })();
        if let Some(c) = refused {
            n[c as usize] += 1;
        }
        n.into_iter().enumerate().filter(|&(_, n)| n != 0).collect()
    }

    /// Mostly sound datagrams with something wrong in them, in mbufs of any lengths: each is
    /// counted as the C counts it, and leaves nothing behind.
    #[test]
    fn hostile_datagrams() {
        const STATES: [u8; 8] = [
            PFSYNC_ACT_CLR,
            PFSYNC_ACT_INS_ACK,
            PFSYNC_ACT_INS,
            PFSYNC_ACT_UPD,
            PFSYNC_ACT_UPD_C,
            PFSYNC_ACT_UPD_REQ,
            PFSYNC_ACT_DEL,
            PFSYNC_ACT_DEL_C,
        ];
        let g = setup_pf();
        let idx = g.sc.sc_sync_ifidx.get();
        let out = MBUFPL.nout();
        let mut r = Rng(0x5a5a);
        for case in 0..10_000 {
            let mut msgs = Vec::new();
            for _ in 0..r.below(5) {
                let act = match r.below(4) {
                    0 => [BUS, TDB][r.below(2)],
                    1 | 2 => STATES[r.below(8)],
                    _ => r.next() as u8,
                };
                let mlen = match r.below(4) {
                    0 | 1 => shortest(act).unwrap_or(12),
                    2 => r.below(70) * 4,
                    _ => 4,
                };
                let count = r.below(4);
                msgs.extend(sub(act, mlen, count as u16));
                let mut b = r.bytes(mlen * count);
                if act == PFSYNC_ACT_UPD_C && mlen >= 84 {
                    // Ones that pass, now and then: the state is asked for.
                    for (i, m) in b.chunks_mut(mlen).enumerate() {
                        [m[32], m[64], m[80]] = [i as u8, 13 - r.below(3) as u8, 19];
                    }
                }
                msgs.extend(b);
            }
            let mut b = frame(&msgs);
            // One byte in three datagrams of four, any but the IP header's length.
            if r.below(4) != 0 {
                let at = 1 + r.below(b.len() - 1);
                b[at] = r.next() as u8;
            }
            if r.below(8) == 0 {
                b.truncate(20 + r.below(b.len() - 19));
            }

            let mut lens = vec![20];
            let mut left = b.len() - 20;
            while left > 0 {
                let n = 1 + r.below(left.min(150));
                lens.push(n);
                left -= n;
            }

            let want = expected(&b);
            assert_eq!(counted(|| recv_on(idx, &b, &lens)), want, "{case}: {b:?}");
            assert_eq!(g.sc.sc_refs.read(), 1, "{case}");
            assert_eq!(MBUFPL.nout(), out, "{case}");
        }
        assert_eq!(device::down(g.sc), Ok(()));
    }

    /// The lengths of the mbufs that a datagram of `len` bytes comes in: its IP header, and the
    /// rest in pieces.
    fn pieces(r: &mut Rng, len: usize) -> Vec<usize> {
        let mut lens = vec![20];
        let mut left = len - 20;
        while left > 0 {
            let n = 1 + r.below(left.min(400));
            lens.push(n);
            left -= n;
        }
        lens
    }

    /// A side of a state as the C's rules see it: its state, its `seqlo`, whether it has the
    /// scrub part's memory.
    type Side = (u8, u32, bool);

    /// A state as those rules see it: its sides and its timeout.
    type Seen = ([Side; 2], u8);

    /// The C's rules for an update of `ours`, by the C's text: how it is then, and whether it
    /// was stale.
    fn updated(tcp: bool, ours: Seen, new: Seen) -> (Seen, bool) {
        let (mut now, mut stale) = (ours, 0);
        for (i, (o, n)) in ours.0.into_iter().zip(new.0).enumerate() {
            now.0[i].2 |= n.2;
            let behind = i32::from_ne_bytes(o.1.wrapping_sub(n.1).to_ne_bytes()) > 0;
            let back = o.0 > n.0 && !(tcp && i == 0 && o.0 >= 11 && n.0 < 11);
            if back || (tcp && o.0 == n.0 && behind) {
                stale += 1;
            } else {
                (now.0[i].0, now.0[i].1) = (n.0, n.1);
            }
        }
        if stale < 2 {
            now.1 = new.1;
        }
        (now, stale != 0)
    }

    /// Any messages of two peers about a dozen states, which are here or not: each does to the
    /// table, and counts, what the C's rules say, in mbufs of any lengths. The first packets of
    /// some of the states wait for them: an ack or an update of the state lets one go.
    #[test]
    fn a_table_s_life_as_the_peers_tell_it() {
        const ACTS: [u8; 8] = [
            PFSYNC_ACT_INS,
            PFSYNC_ACT_INS_ACK,
            PFSYNC_ACT_UPD,
            PFSYNC_ACT_UPD_C,
            PFSYNC_ACT_UPD_REQ,
            PFSYNC_ACT_DEL,
            PFSYNC_ACT_DEL_C,
            PFSYNC_ACT_CLR,
        ];
        let g = table();
        let idx = g.sc.sc_sync_ifidx.get();
        let scrubs = PF_STATE_SCRUB_PL.nout();
        let mut r = Rng(0x1dea);
        let mut model: BTreeMap<(u8, u8), Seen> = BTreeMap::new();
        // Those whose first packet waits, and how many wait of states that ended.
        let mut waiting: BTreeSet<(u8, u8)> = BTreeSet::new();
        let mut ended = 0;
        let mut done = [0; 5];
        device::defer(g.sc, true);
        for case in 0..4000 {
            if r.below(2) == 0 {
                let at = (1 + r.below(2) as u8, 1 + r.below(6) as u8);
                let id = u64::from(at.1).to_be();
                if let Some(st) = pfsync_find_state(id, htonl(at.0.into())) {
                    if waiting.insert(at) {
                        assert!(pfsync_defer(&st, device::first_packet(at.1)).is_ok());
                    }
                }
            }
            let mut went = 0;
            let mut n = [0u64; PFSYNCS_NCOUNTERS];
            n[C::PfsyncsIpackets as usize] = 1;
            let mut bad = |c: PfsyncCounters| n[c as usize] += 1;
            let mut b = Vec::new();
            for _ in 0..=r.below(3) {
                // A `CLR` ends many at once: seldom.
                let acts = if r.below(4) == 0 { 8 } else { 7 };
                let act = ACTS[r.below(acts)];
                let len = shortest(act).expect("one of these");
                // A newer peer's messages are longer.
                let extra = [0, 0, 0, 8][r.below(4)];
                let count = r.below(5);
                b.extend(sub(act, len + extra, count as u16));
                for _ in 0..count {
                    let (who, id) = (1 + r.below(2) as u8, 1 + r.below(6) as u8);
                    // The odd ones are TCP's; the first three are of `em7`.
                    let (tcp, em7) = (id % 2 == 1, id <= 3);
                    let mut side = || {
                        // One that the SYN proxy opened is told of its end: not the source.
                        let state = [0, 2, 4, 4, 9, 10, 11, 13][r.below(8)];
                        let mut p = peer(state, [1000, 2000, 0xffff_fff0][r.below(3)]);
                        p.scrub.scrub_flag = [0, 0, PFSYNC_SCRUB_FLAG_VALID, 7][r.below(4)];
                        p
                    };
                    let (src, dst) = (side(), side());
                    let timeout = [2, 4, 5, 19, 19, 20][r.below(6)];
                    let direction = u8::from(r.below(16) == 0) * 2 + PF_OUT;
                    let sp = with(id, |sp| {
                        let mut key = sp.key;
                        for k in &mut key {
                            k.port[0] = htons(1000 + 100 * u16::from(who) + u16::from(id));
                        }
                        sp.key = key;
                        sp.creatorid = htonl(who.into());
                        sp.ifname[2] = if em7 { b'7' } else { b'8' };
                        sp.proto = if tcp { 6 } else { 17 };
                        (sp.src, sp.dst, sp.timeout, sp.direction) = (src, dst, timeout, direction);
                    });
                    let seen: Seen = (
                        [src, dst].map(|p| (p.state, ntohl(p.seqlo), p.scrub.scrub_flag != 0)),
                        timeout,
                    );
                    let peers = src.state <= 12 && dst.state <= 12 && timeout < 20;
                    let at = (who, id);

                    match act {
                        PFSYNC_ACT_INS | PFSYNC_ACT_UPD | PFSYNC_ACT_UPD_C => {
                            let whole = act != PFSYNC_ACT_UPD_C;
                            let ours = model.get(&at).copied();
                            match ours {
                                _ if !peers => bad(C::PfsyncsBadval),
                                Some(ours) if act != PFSYNC_ACT_INS => {
                                    went += u32::from(waiting.remove(&at));
                                    let (now, stale) = updated(tcp, ours, seen);
                                    model.insert(at, now);
                                    if stale {
                                        bad(C::PfsyncsStale);
                                    }
                                }
                                _ if whole && direction > PF_OUT => bad(C::PfsyncsBadval),
                                None if whole => {
                                    model.insert(at, seen);
                                    done[0] += 1;
                                }
                                // A connection that is over on both sides makes room for
                                // the same one again (pf_state_key_attach).
                                Some((o, _)) if tcp && o.iter().all(|o| o.0 >= 9) => {
                                    ended += usize::from(waiting.remove(&at));
                                    model.insert(at, seen);
                                }
                                // Here already, or asked for.
                                _ => {}
                            }
                            if whole {
                                b.extend(bytes_of(&[sp]));
                            } else {
                                b.extend(bytes_of(&[changes(&sp)]));
                            }
                        }
                        PFSYNC_ACT_INS_ACK => {
                            let acked = waiting.remove(&at);
                            went += u32::from(acked);
                            done[3] += usize::from(acked);
                            let (id, creatorid) = (sp.id, sp.creatorid);
                            b.extend(bytes_of(&[PfsyncInsAck { id, creatorid }]));
                        }
                        PFSYNC_ACT_UPD_REQ => {
                            if !model.contains_key(&at) {
                                bad(C::PfsyncsBadstate);
                            }
                            let (id, creatorid) = (sp.id, sp.creatorid);
                            b.extend(bytes_of(&[PfsyncUpdReq { id, creatorid }]));
                        }
                        PFSYNC_ACT_DEL | PFSYNC_ACT_DEL_C => {
                            if model.remove(&at).is_none() {
                                bad(C::PfsyncsBadstate);
                            } else {
                                done[1] += 1;
                                ended += usize::from(waiting.remove(&at));
                            }
                            if act == PFSYNC_ACT_DEL {
                                b.extend(bytes_of(&[sp]));
                            } else {
                                let (id, creatorid) = (sp.id, sp.creatorid);
                                b.extend(bytes_of(&[PfsyncDelC { id, creatorid }]));
                            }
                        }
                        _ => {
                            let on = r.below(4);
                            let mut ifname = [0; 16];
                            if on != 0 {
                                ifname[..3].copy_from_slice([b"em7", b"em8", b"em9"][on - 1]);
                            }
                            let before = model.len();
                            model.retain(|&(w, id), _| {
                                w != who || (on != 0 && on != if id <= 3 { 1 } else { 2 })
                            });
                            done[2] += before - model.len();
                            let before = waiting.len();
                            waiting.retain(|at| model.contains_key(at));
                            ended += before - waiting.len();
                            let creatorid = sp.creatorid;
                            b.extend(bytes_of(&[PfsyncClr { ifname, creatorid }]));
                        }
                    }
                    b.extend(r.bytes(extra));
                }
            }

            let b = frame(&b);
            let lens = pieces(&mut r, b.len());
            // What it says itself is the other tests'.
            let said = C::PfsyncsOpackets as usize;
            let sent = g.d.sent.load(Ordering::Relaxed);
            let got: Vec<_> = counted(|| recv_on(idx, &b, &lens));
            let ours = got.iter().find(|&&(c, _)| c == said).map_or(0, |c| c.1);
            let sent = g.d.sent.load(Ordering::Relaxed) - sent;
            assert_eq!(sent - ours as u32, went, "{case}");
            let got: Vec<_> = got.into_iter().filter(|&(c, _)| c != said).collect();
            let want: Vec<_> = n.into_iter().enumerate().filter(|&(_, n)| n != 0).collect();
            assert_eq!(got, want, "{case}");

            let mut here = BTreeMap::new();
            for (who, id) in (1..=2).flat_map(|who| (1..=6).map(move |id| (who, id))) {
                let Some(st) = pfsync_find_state(u64::from(id).to_be(), htonl(who.into())) else {
                    continue;
                };
                let side = |p: &PfStatePeer| (p.state.get(), p.seqlo.get(), p.scrub.is_set());
                here.insert((who, id), ([&st.src, &st.dst].map(side), st.timeout()));
                let waits = st.sync.deferred.load(Ordering::Relaxed);
                assert_eq!(waits, waiting.contains(&(who, id)), "{case}");
                assert_eq!(
                    st.kif.pfik_name[..3],
                    *if id <= 3 { b"em7" } else { b"em8" }
                );
            }
            assert_eq!(here, model, "{case}");
            assert_eq!(g.sc.sc_refs.read(), 1, "{case}");
            let wait = g.waiting(0).len() + g.waiting(1).len();
            assert_eq!(wait, waiting.len() + ended, "{case}");

            // The purge comes now and then.
            if r.below(8) == 0 {
                (0..2).for_each(|i| g.age(i, usize::MAX));
                g.settle();
                assert_eq!((g.waiting(0), g.waiting(1)), (vec![], vec![]));
                done[4] += waiting.len();
                (waiting, ended) = (BTreeSet::new(), 0);
                for st in teststate::listed() {
                    if usize::from(st.timeout()) == PFTM_UNLINKED {
                        g.purge(&st);
                    }
                }
                g.settle();
                assert_eq!(teststate::listed().len(), model.len(), "{case}");
            }
        }
        // Each happened, often; an acknowledgement asked for, and one given, less so.
        let (told, acks) = done.split_at(3);
        assert!(told.iter().all(|&n| n > 300), "{done:?}");
        assert!(acks.iter().all(|&n| n > 50), "{done:?}");
        g.end();
        assert_eq!(PF_STATE_SCRUB_PL.nout(), scrubs);
    }

    /// Datagrams of messages about the states that are here, with bytes of them changed:
    /// whatever they do, no state is left that this machine could not have.
    #[test]
    fn hostile_datagrams_about_real_states() {
        let g = table();
        let idx = g.sc.sc_sync_ifidx.get();
        let mut r = Rng(0xbad);
        let mut ended = 0;
        for case in 0..3000 {
            let v: Vec<_> = (1..=1 + r.below(5) as u8).map(image).collect();
            let mut b = match r.below(5) {
                0 | 1 => msgs(PFSYNC_ACT_INS, &v),
                2 => msgs(PFSYNC_ACT_UPD, &v),
                3 => msgs(PFSYNC_ACT_UPD_C, &v.iter().map(changes).collect::<Vec<_>>()),
                _ => msgs(PFSYNC_ACT_DEL, &v),
            };
            for _ in 0..r.below(6) {
                let at = r.below(b.len());
                // Not the state of a SYN proxy, whose server is told of its end.
                b[at] = Some(r.next() as u8).filter(|&b| b != 12).unwrap_or(4);
            }
            let b = frame(&b);
            let lens = pieces(&mut r, b.len());
            recv_on(idx, &b, &lens);
            assert_eq!(g.sc.sc_refs.read(), 1, "{case}");

            for st in teststate::listed() {
                let timeout = usize::from(st.timeout());
                if timeout == PFTM_UNLINKED {
                    ended += 1;
                    g.purge(&st);
                    continue;
                }
                assert!(timeout < PFTM_MAX, "{case}");
                assert!(
                    st.src.state.get() <= 12 && st.dst.state.get() <= 12,
                    "{case}"
                );
                assert!(st.conf.direction <= PF_OUT, "{case}");
                assert_ne!(st.creatorid.get(), 0, "{case}");
                let key = st.key[PF_SK_WIRE].get().expect("a key");
                assert!([AF_INET, AF_INET6].contains(&key.af), "{case}");
            }
            // Not more than a few of them at a time.
            if teststate::listed().len() > 200 {
                teststate::listed().iter().for_each(|st| g.purge(st));
            }
            if case % 16 == 0 {
                g.settle();
            }
        }
        assert!(ended > 300, "{ended}");
        g.settle();
        g.end();
    }
}
/* </TESTS> */

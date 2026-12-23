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
//! request and to its IPsec SAs.
//!
//! Upstream: sys/net/if_pfsync.h @ 3ce1f3f79392
//! Upstream: sys/net/if_pfsync.c @ 3ce1f3f79392
//! LZ: sys/net/if_pfsync.rs@e8249449d905
//!
//! Status: unwired until N8.7 (decision 59): `inetsw[]`'s pfsync row is `bsd`'s, and
//! `kernel::netinet::in_proto`'s `PfsyncProtocol`, which calls [`pfsync_input4`], is on no
//! table yet.
//!
//! ## Deviations
//! - The actions on pf's states (`CLR`, `INS_ACK`, `UPD_C`, `UPD_REQ`, `DEL`, `DEL_C`, `INS`,
//!   `UPD`) have no row in [`PFSYNC_ACTS`]: their messages are stepped over, as the C steps
//!   over those of an action it has no function for. The next runs of N8.5j write them, before
//!   anything calls this.
//! - A bulk update's status without a message (`count` 0) does nothing; the C reads one all the
//!   same (docs/OPENBSD_BUGS.md, row 745).
//! - A header whose length does not cover the header itself is a bad length; the C goes on
//!   with a negative one (row 746).
//! - An SA's address is compared up to the 28 bytes a message has, whatever `sa_len` it says
//!   (row 747).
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
//! - `pfsync_input` returned the packet for its caller to free, or `NULL` -> it takes it.
//!
//! **Cost against the C**: the same: per datagram one read section, one reference and at most
//! one copy a message to make it contiguous; per SA one lookup and its mutex.

use core::mem::size_of;
use core::sync::atomic::Ordering;

use hal::mem::pod;
use hal::sync::netlock::{NetHeld, NetReader};
use hal::sync::smr;
use sysdefs::base::endian::{betoh64, ntohl, ntohs};
use sysdefs::base::pod::AbiPod;
use sysdefs::net::if_pfsync::{
    PFSYNC_ACT_BUS, PFSYNC_ACT_MAX, PFSYNC_ACT_TDB, PFSYNC_BUS_END, PFSYNC_BUS_START,
    PFSYNC_DFLTTL, PFSYNC_VERSION, PfsyncBus, PfsyncHeader, PfsyncSubheader, PfsyncTdb,
};
use sysdefs::net::socket::{AF_INET, AF_INET6};
use sysdefs::netinet::in_::IPPROTO_DONE;
use sysdefs::netinet::ip::Ip;
use sysdefs::netinet::ip_ipsp::{SPI_RESERVED_MAX, SockaddrUnion};

use crate::base::log::LOG_WARNING;
use crate::net::if_pfsync::{
    PFSYNCIF, Pfsync, PfsyncBulkReqEvent, PfsyncCounters, pfsync_bulk_req_evt, pfsyncstat_inc,
};
use crate::net::if_var::{IfCounters, counters_pkt};
use crate::net::mbuf::{MbufBox, m_adj, m_pullup};
use crate::net::pf::pf_ruleset::dpfprintf;
use crate::net::pf::pfvar::PF_STATUS;
use crate::netinet::ip_ipsp::gettdb;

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
    acts[PFSYNC_ACT_BUS as usize] = Some(PfsyncAct {
        input: pfsync_in_bus,
        len: size_of::<PfsyncBus>(),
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
pub fn pfsync_input4(mp: &mut Option<MbufBox>, net: &NetHeld<'_>) -> i32 {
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

    use std::sync::MutexGuard;
    use std::vec;
    use std::vec::Vec;

    use hal::user::bytes_of;
    use sysdefs::base::endian::{htobe64, htonl, htons};
    use sysdefs::net::if_pfsync::{PFSYNC_ACT_EOF, PFSYNC_ACT_OINS};
    use sysdefs::netinet::in_::{IPPROTO_AH, IPPROTO_ESP};

    use super::*;
    use crate::net::if_pfsync::tests::{self as device, Held, bulk_state};
    use crate::net::if_pfsync::{PFSYNC_COUNTERS, PFSYNCS_NCOUNTERS, net_locked};
    use crate::net::mbuf::tests::packet;
    use crate::net::mbuf::{M_DONTWAIT, MBUFPL, m_copyback};
    use crate::net::pf::pd::testpd::Rng;
    use crate::netinet::ip_ipsp::testipsec::{self, put, su};
    use crate::netinet::ip_ipsp::{Tdb, tdb_delete};
    use crate::testutil::fail_pool;
    use PfsyncCounters as C;

    const TDB: u8 = PFSYNC_ACT_TDB;
    const BUS: u8 = PFSYNC_ACT_BUS;
    const TDBLEN: usize = 52;

    /// `pfsync0` up over `em9` with pf running, and no SA.
    struct Up {
        sc: &'static Pfsync,
        _sas: MutexGuard<'static, ()>,
        _held: Held,
    }

    impl Drop for Up {
        fn drop(&mut self) {
            PF_STATUS.running.set(0);
        }
    }

    fn setup() -> Up {
        testipsec::clock();
        let held = device::setup();
        let sas = testipsec::setup();
        let (sc, _, _) = device::synced();
        assert_eq!(device::up(sc), Ok(()));
        PF_STATUS.running.set(1);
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
            let min = match act {
                BUS => 12,
                TDB => TDBLEN,
                0..PFSYNC_ACT_MAX => 0,
                _ => usize::MAX,
            };
            for words in 0..=255u8 {
                for count in [0u16, 1, 2, 7, 255, 256, 0x8000, 0xffff] {
                    for left in [0, 1, 3, 4, 11, 12, 51, 52, 53, 104, 2000, 65511] {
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
                        } else if mlen < min || !matches!(act, BUS | TDB) {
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
        let stale = [0, 0, 0, 0, 0, 0, 0, 0, PFSYNC_BUS_START, 0, 0, 0];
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
                let min = match act {
                    BUS => 12,
                    TDB => TDBLEN,
                    0..PFSYNC_ACT_MAX => 0,
                    _ => usize::MAX,
                };
                if mlen < min && mlen * count == 0 {
                    return Some(C::PfsyncsBadact);
                }
                if mlen * count > p.len() {
                    return Some(C::PfsyncsBadlen);
                }
                if act == TDB && mlen >= min {
                    for i in 0..count {
                        let t = &p[i * mlen..];
                        let spi = u32::from_be_bytes([t[0], t[1], t[2], t[3]]);
                        if spi <= 255 || !matches!(t[5], AF_INET | AF_INET6) {
                            n[C::PfsyncsBadstate as usize] += 1;
                        }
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
        let g = setup();
        let idx = g.sc.sc_sync_ifidx.get();
        let out = MBUFPL.nout();
        let mut r = Rng(0x5a5a);
        for case in 0..10_000 {
            let mut msgs = Vec::new();
            for _ in 0..r.below(5) {
                let act = match r.below(4) {
                    0 => BUS,
                    1 => TDB,
                    2 => r.below(16) as u8,
                    _ => r.next() as u8,
                };
                let mlen = match r.below(4) {
                    0 => 12,
                    1 => TDBLEN,
                    2 => r.below(20) * 4,
                    _ => 4,
                };
                let count = r.below(4);
                msgs.extend(sub(act, mlen, count as u16));
                msgs.extend(r.bytes(mlen * count));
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
}
/* </TESTS> */

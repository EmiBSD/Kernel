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
 * Copyright (c) 2001 Daniel Hartmeier
 * Copyright (c) 2002 - 2013 Henning Brauer <henning@openbsd.org>
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 *    - Redistributions of source code must retain the above copyright
 *      notice, this list of conditions and the following disclaimer.
 *    - Redistributions in binary form must reproduce the above
 *      copyright notice, this list of conditions and the following
 *      disclaimer in the documentation and/or other materials provided
 *      with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
 * FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * COPYRIGHT HOLDERS OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
 * BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN
 * ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 *
 * Effort sponsored in part by the Defense Advanced Research Projects
 * Agency (DARPA) and Air Force Research Laboratory, Air Force
 * Materiel Command, USAF, under agreement number F30602-01-2-0537.
 *
 */
/* </LICENSES> */
/* <CODE> */
//! What pf's rule evaluation asks of a packet beside the walk itself (`pf.c`, N8.5g1): the
//! window scale and the segment size in a TCP segment's options, the segment size a route
//! allows, the initial sequence number of a modulated connection,
//! the credentials of the packet's socket,
//!
//! Upstream: sys/net/pf.c @ 3ce1f3f79392
//! LZ: sys/net/pf.rs@e8249449d905
//!
//! ## Deviations
//! - A packet pf has already given away has no options (`pf_get_wscale`, `pf_get_mss`
//!   answer 0); the C dereferences its `m`. No caller asks for one.
//! - A control block found without a socket answers with nobody's ids; the C dereferences its
//!   `inp_socket`, which a block on a table always has.
//!
//! ## Redesign
//! - The options are pulled once into a slice of their own length ([`tcp_options`]), which
//!   bounds every read of them; LZ sliced one 40-byte array at each use.
//! - `pf_tcp_secret_ctx`, `pf_tcp_secret_init` and `pf_tcp_iss_off` are one cell of `PF_LOCK`
//!   ([`PfTcpIss`]), opened with the lock's exclusive witness: a set context is an initialised
//!   one. `pf_tcp_secret` is gone: the C keeps the 16 bytes and never reads them again, the
//!   context holds them absorbed. They are drawn into a local that is wiped.
//! - `PF_ASSERT_LOCKED()` and `NET_ASSERT_LOCKED()` are parameters: the functions that need a
//!   lock take its witness, and a caller without one does not compile.
//!   The C's pflog(4) is one: it calls `pf_socket_lookup` after `pf_test` gave `PF_LOCK` back
//!   (`docs/OPENBSD_BUGS.md` 600, open until N8.5i).
//! - `pf_socket_lookup` answers `true` where the C answers 1 and `false` where it answers -1;
//!   the caller keeps `pd->lookup.done`, as the C's does.

use core::sync::atomic::Ordering;

use ::crypto::hash::sha2::Sha512Ctx;
use hal::mem::explicit_bzero;
use hal::random::arc4random_buf;
use hal::sync::netlock::NetHeld;
use hal::sync::rwlock::Guarded;
use hal::user::bytes_of;
use sysdefs::base::types::{Gid, SaFamily, Uid};
use sysdefs::net::pfvar::{PF_IN, PF_WSCALE_FLAG, PfAddr};
use sysdefs::net::socket::{AF_INET, AF_INET6};
use sysdefs::netinet::in_::{IPPROTO_TCP, IPPROTO_UDP, SockaddrIn};
use sysdefs::netinet::ip::Ip;
use sysdefs::netinet::ip6::Ip6Hdr;
use sysdefs::netinet::tcp::{
    MAX_TCPOPTLEN, TCP_MAX_WINSHIFT, TCPOLEN_MAXSEG, TCPOLEN_WINDOW, TCPOPT_MAXSEG, TCPOPT_WINDOW,
    Tcphdr,
};
use sysdefs::netinet6::in6::SockaddrIn6;

use crate::net::if_::{IfRef, unhandled_af};
use crate::net::pf::pd::{PfPdesc, PfPdescHdr, pf_find_tcpopt, pf_pull_hdr};
use crate::net::pf::pfvar_priv::{PF_LOCK, PfWrite};
use crate::net::proto::SockaddrView;
use crate::net::route::rtalloc;
use crate::netinet::in_pcb::{in_pcblookup, in_pcblookup_listen};
use crate::netinet::tcp_subr::TCP_ISS;
use crate::netinet::tcp_usrreq::{tcb6table, tcbtable};
use crate::netinet::udp_usrreq::{udb6table, udbtable};
use crate::netinet6::in6_pcb::{in6_pcblookup, in6_pcblookup_listen};
use crate::proc::{NO_PID, ProcGlue};

/// The TCP header without its options.
const TH_LEN: usize = size_of::<Tcphdr>();
/// `sizeof(pf_tcp_secret)`.
const SECRET_LEN: usize = 16;

/// `pf_tcp_secret_ctx`, `pf_tcp_secret_init` and `pf_tcp_iss_off`. Not `Debug`: the context
/// is the secret.
struct PfTcpIss {
    /// The hash that has absorbed the secret; none before the first use.
    ctx: Option<Sha512Ctx>,
    /// What the calls so far have added: 4,096 each.
    off: u32,
}

/// The secret and the offset of [`pf_tcp_iss`].
static PF_TCP_ISS: Guarded<PfTcpIss> =
    Guarded::new_static(&PF_LOCK, PfTcpIss { ctx: None, off: 0 });

/// The ports of the packet's TCP or UDP header, in network order; zero for another header,
/// what the C's `memset` leaves in its union.
fn hdr_ports(pd: &PfPdesc<'_>) -> (u16, u16) {
    match &pd.hdr {
        PfPdescHdr::Tcp(th) => (th.th_sport, th.th_dport),
        PfPdescHdr::Udp(uh) => (uh.uh_sport, uh.uh_dport),
        _ => (0, 0),
    }
}

/// `pf_socket_lookup`: the user, the group and the process of the local socket the TCP or UDP
/// packet belongs to, the connected one or else the one that listens, into `pd.lookup`;
/// `false`, and nobody's ids there, when no socket is found. The caller sets `lookup.done`.
///
/// The packet's routing domain is the one it came with: when a rule changes the table while
/// the rules are evaluated, the socket found is not the one the packet ends at.
pub fn pf_socket_lookup<G: ProcGlue>(
    _pf: &PfWrite,
    _net: &NetHeld<'_>,
    pd: &mut PfPdesc<'_>,
) -> bool {
    pd.lookup.uid = Uid::MAX;
    pd.lookup.gid = Gid::MAX;
    pd.lookup.pid = NO_PID;
    let (table, table6) = match i32::from(pd.virtual_proto) {
        IPPROTO_TCP => (tcbtable::<G>(), tcb6table::<G>()),
        IPPROTO_UDP => (udbtable::<G>(), udb6table::<G>()),
        _ => return false,
    };
    // The far end and the near one: the packet's source is ours when it goes out.
    let (sport, dport) = hdr_ports(pd);
    let ((faddr, fport), (laddr, lport)) = if pd.dir == PF_IN {
        ((pd.src, sport), (pd.dst, dport))
    } else {
        ((pd.dst, dport), (pd.src, sport))
    };
    let (faddr, laddr) = (pd.ld_addr(faddr), pd.ld_addr(laddr));
    let rdomain = u32::from(pd.rdomain);
    let inp = match pd.af {
        AF_INET => {
            let (faddr, laddr) = (faddr.v4(), laddr.v4());
            in_pcblookup(table, faddr, fport, laddr, lport, rdomain)
                .or_else(|| in_pcblookup_listen(table, laddr, lport, None, rdomain))
        }
        AF_INET6 => {
            let (faddr, laddr) = (faddr.v6(), laddr.v6());
            in6_pcblookup(table6, &faddr, fport, &laddr, lport, rdomain)
                .or_else(|| in6_pcblookup_listen(table6, &laddr, lport, None, rdomain))
        }
        af => unhandled_af(i32::from(af)),
    };
    let Some(inp) = inp else {
        return false;
    };
    if let Some(so) = inp.socket_opt() {
        let (euid, _, egid, _, cpid) = so.creds();
        pd.lookup.uid = euid;
        pd.lookup.gid = egid;
        pd.lookup.pid = cpid;
    }
    true
}

/// The TCP options of the packet's segment, copied out of it into `buf`: none when the header
/// has fewer than `min` bytes of them, or the packet ends before they do.
fn tcp_options<'b>(
    pd: &PfPdesc<'_>,
    min: u8,
    buf: &'b mut [u8; MAX_TCPOPTLEN],
) -> Option<&'b [u8]> {
    let PfPdescHdr::Tcp(th) = &pd.hdr else {
        return None;
    };
    let olen = (usize::from(th.th_off()) << 2).checked_sub(TH_LEN)?;
    if olen < usize::from(min) {
        return None;
    }
    let opts = buf.get_mut(..olen)?;
    let off = i32::try_from(pd.off).ok()?.checked_add(TH_LEN as i32)?;
    pf_pull_hdr(pd.m.as_deref()?, off, opts, None, pd.af).then_some(&*opts)
}

/// The last option of kind `type_` in `opts` of at least `min` bytes, and what follows it: the
/// C reads every one and keeps the last.
fn last_tcpopt(opts: &[u8], type_: u8, min: u8) -> Option<&[u8]> {
    let mut last = None;
    let mut from = 0;
    while let Some(at) = pf_find_tcpopt(opts, from, type_, min) {
        last = opts.get(at..);
        from = at + usize::from(opts[at + 1]);
    }
    last
}

/// `pf_get_wscale`: the window scale the TCP segment offers, 14 at most, with
/// `PF_WSCALE_FLAG`; 0 when it offers none.
pub fn pf_get_wscale(pd: &PfPdesc<'_>) -> u8 {
    let mut buf = [0; MAX_TCPOPTLEN];
    let opts = tcp_options(pd, TCPOLEN_WINDOW, &mut buf);
    match opts.and_then(|o| last_tcpopt(o, TCPOPT_WINDOW, TCPOLEN_WINDOW)) {
        Some(&[_, _, shift, ..]) => shift.min(TCP_MAX_WINSHIFT) | PF_WSCALE_FLAG,
        _ => 0,
    }
}

/// `pf_get_mss`: the segment size the TCP segment offers; `mssdflt` when its options have
/// none, 0 when it has no room for one.
pub fn pf_get_mss(pd: &PfPdesc<'_>, mssdflt: u16) -> u16 {
    let mut buf = [0; MAX_TCPOPTLEN];
    let Some(opts) = tcp_options(pd, TCPOLEN_MAXSEG, &mut buf) else {
        return 0;
    };
    match last_tcpopt(opts, TCPOPT_MAXSEG, TCPOLEN_MAXSEG) {
        Some(&[_, _, hi, lo, ..]) => u16::from_be_bytes([hi, lo]),
        _ => mssdflt,
    }
}

/// `pf_calc_mss`: the segment size to answer the offer `offer` with towards `addr`: what the
/// interface of its route in table `rtableid` carries, `mssdflt` at least, `offer` at most,
/// and never less than the 64 bytes that hold the largest options.
pub fn pf_calc_mss(
    addr: &PfAddr,
    af: SaFamily,
    rtableid: i32,
    offer: u16,
    mssdflt: u16,
    net: &NetHeld<'_>,
) -> u16 {
    let route = |sa: &[u8]| rtalloc(SockaddrView::new(sa)?, 0, rtableid as u32, net);
    let (hlen, rt) = match af {
        AF_INET => {
            let dst = SockaddrIn {
                sin_len: size_of::<SockaddrIn>() as u8,
                sin_family: AF_INET,
                sin_addr: addr.v4(),
                ..SockaddrIn::default()
            };
            (size_of::<Ip>(), route(bytes_of(&[dst])))
        }
        AF_INET6 => {
            let dst = SockaddrIn6::with_addr(addr.v6());
            (size_of::<Ip6Hdr>(), route(bytes_of(&[dst])))
        }
        _ => (0, None),
    };

    let mut mss = i32::from(mssdflt);
    if let Some(ifp) = rt.as_ref().and_then(|rt| IfRef::get(rt.rt_ifidx.get())) {
        // An MTU smaller than the headers is a negative size here, as in the C.
        let room = ifp.if_mtu.get().wrapping_sub((hlen + TH_LEN) as u32);
        mss = mss.max(room as i32);
    }
    mss.min(i32::from(offer)).max(64) as u16
}

/// The hash of [`pf_tcp_iss`]: `prefix`, which has absorbed the secret, over the packet's
/// routing domain, ports and addresses; its first word as the machine reads it.
pub fn pf_tcp_iss_hash(prefix: &Sha512Ctx, pd: &PfPdesc<'_>) -> u32 {
    let (sport, dport) = hdr_ports(pd);
    let mut ctx = prefix.clone();
    ctx.update(&pd.rdomain.to_ne_bytes());
    ctx.update(&sport.to_ne_bytes());
    ctx.update(&dport.to_ne_bytes());
    let alen = match pd.af {
        AF_INET => 4,
        AF_INET6 => 16,
        _ => 0,
    };
    if alen != 0 {
        ctx.update(&pd.ld_addr(pd.src).addr8[..alen]);
        ctx.update(&pd.ld_addr(pd.dst).addr8[..alen]);
    }
    // `finalize` wipes the context, whose buffer still holds the secret.
    let [a, b, c, d, ..] = ctx.finalize();
    u32::from_ne_bytes([a, b, c, d])
}

/// `pf_tcp_iss`: the initial sequence number pf gives a connection whose numbers it
/// modulates: a keyed hash of the connection, the host's own `tcp_iss` and 4,096 more at each
/// call, so a peer that sees some cannot tell the next.
pub fn pf_tcp_iss(w: &mut PfWrite, pd: &PfPdesc<'_>) -> u32 {
    let iss = PF_TCP_ISS.get_mut(&mut **w);
    let ctx = match &mut iss.ctx {
        Some(ctx) => ctx,
        none => {
            // Keyed in its cell: no copy that holds the secret is left on the stack.
            let ctx = none.insert(Sha512Ctx::new());
            let mut secret = [0; SECRET_LEN];
            arc4random_buf(&mut secret);
            ctx.update(&secret);
            explicit_bzero(&mut secret);
            ctx
        }
    };
    iss.off = iss.off.wrapping_add(4096);
    pf_tcp_iss_hash(ctx, pd)
        .wrapping_add(TCP_ISS.load(Ordering::Relaxed))
        .wrapping_add(iss.off)
}

/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use hal::mem::pool::PoolArc;
    use hal::sync::klock::{kernel_lock, kernel_unlock};
    use hal::sync::netlock::NETLOCK;
    use sysdefs::net::pfvar::PF_OUT;
    use sysdefs::netinet::in_::InAddr;
    use sysdefs::netinet::tcp::{TCP_MSS, TCPOPT_EOL, TCPOPT_NOP};
    use sysdefs::netinet6::in6::In6Addr;

    use super::*;
    use crate::net::mbuf::{M_DONTWAIT, M_WAIT, MChainBuilder, MT_DATA, MbufBox, m_get, m_gethdr};
    use crate::net::pf::pd::testpd::{ICMP, ICMP6, Rng, TCP, UDP, desc, ip, setup};
    use crate::net::pf::pfvar_priv::pf_lock;
    use crate::net::pf::pfvar_priv::testpf;
    use crate::net::rtable::{rtable_add, rtable_l2set};
    use crate::net::socket::{SoInit, SocketRef, soalloc};
    use crate::netinet::in_pcb::{InpcbRef, Inpcbtable, in_pcballoc, in_pcbset_addr, testinet};
    use crate::netinet::tcp_subr::testtcp;
    use crate::netinet::udp_usrreq::testudp;
    use crate::netinet::udp_usrreq::udp_init;
    use crate::netinet6::in6_pcb::in6_pcbset_addr;

    const A: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0xff, 0xfe];
    const B: [u8; 16] = [0xfd, 3, 0xe, 0xb9, 9, 9, 8, 8, 7, 7, 6, 6, 5, 5, 0x12, 0x34];

    /// A segment with a window scale.
    const W: u8 = PF_WSCALE_FLAG;

    /// A TCP segment from port 0x1234 to port 0x5678 whose header says it has `olen` bytes of
    /// options, then `rest`: the options and the data.
    fn segment(olen: usize, rest: &[u8]) -> Vec<u8> {
        let mut s = std::vec![0u8; TH_LEN];
        s[..8].copy_from_slice(&[0x12, 0x34, 0x56, 0x78, 0, 0, 0, 1]);
        s[12] = (((TH_LEN + olen) / 4) << 4) as u8;
        s[13] = 2;
        s.extend_from_slice(rest);
        s
    }

    /// The packet `b` in a chain cut at `cuts`.
    fn chain(b: &[u8], cuts: &[usize]) -> MbufBox {
        let mut c = MChainBuilder::new();
        let mut at = 0;
        for &end in cuts.iter().chain([&b.len()]) {
            let mut m = if at == 0 {
                m_gethdr(M_DONTWAIT, MT_DATA).unwrap()
            } else {
                m_get(M_DONTWAIT, MT_DATA).unwrap()
            };
            m.m_len().set((end - at) as u32);
            m.data_mut().unwrap().copy_from_slice(&b[at..end]);
            if at == 0 {
                m.m_pkthdr().len.set(b.len() as i32);
            }
            c.push(m);
            at = end;
        }
        c.into_head().unwrap()
    }

    /// The options, the window scale and the segment size of each, `mssdflt` being 536.
    #[test]
    fn a_segments_options_give_its_scale_and_its_size() {
        let _s = setup();
        let table: [(&[u8], u8, u16); 16] = [
            (&[], 0, 0),
            (&[1, 1, 1, 1], 0, 536),
            (&[2, 4, 5, 0xb4], 0, 1460),
            (&[3, 3, 7, 1], W | 7, 536),
            (&[1, 3, 3, 0], W, 536),
            (&[3, 3, 14, 0], W | 0xe, 536),
            (&[3, 3, 15, 0], W | 0xe, 536),
            (&[3, 3, 255, 0], W | 0xe, 536),
            (&[2, 4, 0, 0], 0, 0),
            // Together, padded with the end of the options, which more options follow.
            (&[2, 4, 5, 0xb4, 0, 0, 0, 0, 3, 3, 6, 0], W | 6, 1460),
            // The last of two counts.
            (&[3, 3, 9, 1, 3, 3, 2, 1], W | 2, 536),
            (&[2, 4, 5, 0xb4, 2, 4, 2, 0x18], 0, 536),
            // Too short to be the option: stepped over by its own length, two at least.
            (&[3, 2, 1, 1, 2, 3, 1, 1], 0, 536),
            (&[8, 0, 3, 3, 4, 0, 2, 0, 2, 4, 5, 0x78], W | 4, 1400),
            // A length past the end ends the options, the option itself being whole.
            (&[3, 255, 5, 0, 2, 4, 5, 0xb4], W | 5, 536),
            (&[2, 255, 5, 0xb4, 3, 3, 7, 0], 0, 1460),
        ];
        for af in [AF_INET, AF_INET6] {
            for (opts, wscale, mss) in table {
                let pd = desc(&ip(af, TCP, &A, &B, &segment(opts.len(), opts)));
                assert_eq!(pf_get_wscale(&pd), wscale, "{af} {opts:?}");
                assert_eq!(pf_get_mss(&pd, 536), mss, "{af} {opts:?}");
            }
        }
    }

    /// The bytes that follow the options are not options, however much they look so.
    #[test]
    fn the_data_of_a_segment_is_not_read_as_options() {
        let _s = setup();
        let rest = [1, 1, 1, 1, 2, 4, 5, 0xb4, 3, 3, 7, 0];
        let pd = desc(&ip(AF_INET, TCP, &A, &B, &segment(4, &rest)));
        assert_eq!((pf_get_wscale(&pd), pf_get_mss(&pd, 536)), (0, 536));
        let pd = desc(&ip(AF_INET, TCP, &A, &B, &segment(8, &rest)));
        assert_eq!((pf_get_wscale(&pd), pf_get_mss(&pd, 536)), (0, 1460));
    }

    /// Headers no packet of `pf_setup_pdesc` has, or that lie: no option, and no panic.
    #[test]
    fn options_that_are_not_there_are_none() {
        let _s = setup();
        let opts = [2, 4, 5, 0xb4, 3, 3, 7, 0];
        let none = |pd: &PfPdesc<'_>, what: &str| {
            assert_eq!((pf_get_wscale(pd), pf_get_mss(pd, 536)), (0, 0), "{what}");
        };
        let good = ip(AF_INET, TCP, &A, &B, &segment(8, &opts));
        let pd = desc(&good);
        assert_eq!((pf_get_wscale(&pd), pf_get_mss(&pd, 536)), (0x87, 1460));

        // A header shorter than a TCP header, and one longer than the packet.
        for words in 0..5u8 {
            let mut pd = desc(&good);
            pd.hdr.bytes_mut()[12] = words << 4;
            none(&pd, "a header of fewer than five words");
        }
        let mut pd = desc(&good);
        pd.hdr.bytes_mut()[12] = 0xf0;
        none(&pd, "options past the packet");
        // Past the length of the network header, the bytes being there.
        let mut short = good.clone();
        short[2..4].copy_from_slice(&47u16.to_be_bytes());
        none(&desc(&short), "options past ip_len");
        // A later fragment.
        let mut frag = good.clone();
        frag[6..8].copy_from_slice(&1u16.to_be_bytes());
        none(&desc(&frag), "a fragment");
        // Offsets past everything.
        for off in [
            49,
            1 << 20,
            i32::MAX as u32 - 19,
            i32::MAX as u32,
            1 << 31,
            u32::MAX,
        ] {
            let mut pd = desc(&good);
            pd.off = off;
            none(&pd, "an offset past the packet");
        }
        // No packet and no TCP header.
        let mut pd = desc(&good);
        pd.m = None;
        none(&pd, "no packet");
        let mut pd = desc(&good);
        pd.hdr = PfPdescHdr::None;
        none(&pd, "no header");
        none(&desc(&ip(AF_INET, UDP, &A, &B, &[0xff; 60])), "UDP");
    }

    /// The options of a packet in any mbuf chain are those of the packet in one mbuf.
    #[test]
    fn options_cut_across_mbufs_are_whole() {
        let _s = setup();
        let opts = [1, 2, 4, 5, 0xb4, 1, 1, 3, 3, 7, 0, 0];
        for (af, h) in [(AF_INET, 20), (AF_INET6, 40)] {
            let b = ip(af, TCP, &A, &B, &segment(12, &opts));
            for cut in 1..12 {
                for more in [1, 2, 7] {
                    let at = h + TH_LEN + cut;
                    let end = (at + more).min(b.len() - 1);
                    let cuts: &[usize] = if end > at { &[h, at, end] } else { &[h, at] };
                    let mut pd = desc(&b);
                    pd.m = Some(chain(&b, cuts));
                    assert_eq!(pf_get_wscale(&pd), 0x87, "{af} {cuts:?}");
                    assert_eq!(pf_get_mss(&pd, 536), 1460, "{af} {cuts:?}");
                }
            }
        }
    }

    /// The options read as RFC 9293 lists them, one byte at a time, as a second opinion.
    fn reference(opts: &[u8]) -> (u8, Option<u16>) {
        let (mut wscale, mut mss) = (0, None);
        let mut i = 0;
        while i + 1 < opts.len() {
            let (kind, len) = (opts[i], usize::from(opts[i + 1]));
            if kind == TCPOPT_EOL || kind == TCPOPT_NOP {
                i += 1;
                continue;
            }
            if kind == 3 && len >= 3 && i + 3 <= opts.len() {
                wscale = 0x80 | opts[i + 2].min(14);
            }
            if kind == 2 && len >= 4 && i + 4 <= opts.len() {
                mss = Some(u16::from_be_bytes([opts[i + 2], opts[i + 3]]));
            }
            i += len.max(2);
        }
        (wscale, mss)
    }

    /// Any bytes for options, any header length, any offset, in a packet of any length: an
    /// answer, the reference's when the options are in the packet.
    #[test]
    fn any_options_are_answered_without_a_panic() {
        let _s = setup();
        let mut r = Rng(0x5067_3161);
        let (mut scales, mut sizes, mut whole) = (0, 0, 0);
        for i in 0..4000 {
            let af = if i % 2 == 0 { AF_INET } else { AF_INET6 };
            let mut rest = r.bytes(44);
            // Half the bytes small, so that the kinds and lengths of options are common.
            for b in &mut rest {
                if r.below(2) == 0 {
                    *b %= 5;
                }
            }
            rest.truncate(r.below(45));
            let olen = 4 * r.below(11);
            let mut pd = desc(&ip(af, TCP, &A, &B, &segment(olen, &rest)));
            if r.below(8) == 0 {
                pd.hdr.bytes_mut()[12] = r.next() as u8;
            }
            if r.below(16) == 0 {
                pd.off = r.next() as u32 >> r.below(32);
            }
            let th = match pd.hdr {
                PfPdescHdr::Tcp(th) => usize::from(th.th_off()) * 4,
                _ => unreachable!(),
            };
            let (scale, size) = (pf_get_wscale(&pd), pf_get_mss(&pd, TCP_MSS as u16));
            let h = if af == AF_INET { 20 } else { 40 };
            if pd.off != h || th < TH_LEN + 4 || th - TH_LEN > rest.len() {
                if pd.off == h {
                    assert_eq!((scale, size), (0, 0), "{th} {rest:?}");
                }
                continue;
            }
            whole += 1;
            let (wscale, mss) = reference(&rest[..th - TH_LEN]);
            assert_eq!(scale, wscale, "{rest:?}");
            assert_eq!(size, mss.unwrap_or(TCP_MSS as u16), "{rest:?}");
            scales += u32::from(scale != 0);
            sizes += u32::from(mss.is_some());
        }
        assert!(
            whole > 1000 && scales > 100 && sizes > 100,
            "{whole} {scales} {sizes}"
        );
    }

    /// `pf_calc_mss` of `addr` under the net lock.
    fn calc(addr: &PfAddr, af: SaFamily, table: i32, offer: u16, dflt: u16) -> u16 {
        let w = NETLOCK.read();
        let net = NetHeld::of(&w).expect("the net lock");
        pf_calc_mss(addr, af, table, offer, dflt, &net)
    }

    /// The offers and the defaults that have no route: the smaller, 64 at least.
    #[test]
    fn a_segment_size_without_a_route_is_the_default_or_the_offer() {
        use crate::netinet::ip_input::tests as ip4;
        let _t = testpf::setup();
        let _g = ip4::setup();
        let a = PfAddr { addr8: A };
        for (offer, dflt, want) in [
            (1460, 536, 536),
            (500, 536, 500),
            (536, 536, 536),
            (0, 536, 64),
            (63, 536, 64),
            (65, 536, 65),
            (1460, 0, 64),
            (u16::MAX, u16::MAX, u16::MAX),
        ] {
            for (af, table) in [
                (AF_INET, 0),
                (AF_INET6, 0),
                (AF_INET, -1),
                (AF_INET6, -1),
                (AF_INET, i32::MAX),
                (AF_INET, i32::MIN),
                (0, 0),
                (255, 0),
            ] {
                assert_eq!(
                    calc(&a, af, table, offer, dflt),
                    want,
                    "{af} {table} {offer}"
                );
            }
        }
    }

    /// The MTU of the route's interface less the headers, between the default and the offer.
    #[test]
    fn a_segment_size_follows_the_mtu_of_the_route() {
        use crate::netinet::{ip_input::tests as ip4, ip_output::tests::iface};
        let _t = testpf::setup();
        let _g = ip4::setup();
        let (ifp, _) = iface();
        let mut a = PfAddr::default();
        a.addr8[..4].copy_from_slice(&[10, 0, 2, 2]);
        for (mtu, offer, want) in [
            (1500, 9000, 1460),
            (1500, 1460, 1460),
            (1500, 1400, 1400),
            (1500, 0, 64),
            (9000, u16::MAX, 8960),
            (u32::from(u16::MAX), u16::MAX, 65495),
            // Below the default, below the headers, none.
            (500, 1460, 536),
            (39, 1460, 536),
            (0, 1460, 536),
            // Larger than any segment.
            (1 << 20, u16::MAX, u16::MAX),
        ] {
            ifp.if_mtu.set(mtu);
            assert_eq!(calc(&a, AF_INET, 0, offer, 536), want, "{mtu} {offer}");
        }
        // Another network has no route.
        ifp.if_mtu.set(1500);
        a.addr8[..4].copy_from_slice(&[192, 0, 2, 1]);
        assert_eq!(calc(&a, AF_INET, 0, 9000, 536), 536);
        ifp.if_mtu.set(1500);
    }

    #[test]
    fn an_ipv6_segment_size_allows_for_the_longer_header() {
        use crate::netinet6::icmp6::tests as ip6;
        use crate::netinet6::nd6::tests::peer6;
        let _t = testpf::setup();
        let (_g, ifp) = ip6::net6();
        let a = PfAddr::from_v6(peer6());
        assert_eq!(calc(&a, AF_INET6, 0, 9000, 536), 1440);
        ifp.if_mtu.set(1280);
        assert_eq!(calc(&a, AF_INET6, 0, 9000, 536), 1220);
        assert_eq!(calc(&a, AF_INET6, 0, 1000, 536), 1000);
        ifp.if_mtu.set(1500);
        assert_eq!(calc(&PfAddr { addr8: B }, AF_INET6, 0, 9000, 536), 536);
    }

    /// The bytes the C hashes, in its order: the secret, the routing domain, the ports, the
    /// addresses of the family.
    #[test]
    fn an_initial_sequence_number_hashes_the_secret_and_the_connection() {
        let _s = setup();
        let secret = *b"pf's own secret!";
        let mut prefix = Sha512Ctx::new();
        prefix.update(&secret);
        for (af, n) in [(AF_INET, 4), (AF_INET6, 16)] {
            let mut pd = desc(&ip(af, TCP, &A, &B, &segment(0, &[])));
            pd.rdomain = 0x0305;
            let mut b = secret.to_vec();
            b.extend(0x0305u16.to_ne_bytes());
            b.extend([0x12, 0x34, 0x56, 0x78]);
            b.extend(&A[..n]);
            b.extend(&B[..n]);
            let mut ctx = Sha512Ctx::new();
            ctx.update(&b);
            let d = ctx.finalize();
            let want = u32::from_ne_bytes([d[0], d[1], d[2], d[3]]);
            assert_eq!(pf_tcp_iss_hash(&prefix, &pd), want, "{af}");
            assert_eq!(
                pf_tcp_iss_hash(&prefix, &pd),
                want,
                "the prefix is not used up"
            );

            // Every member counts, and so does the secret.
            assert_ne!(pf_tcp_iss_hash(&Sha512Ctx::new(), &pd), want);
            pd.rdomain = 0x0306;
            assert_ne!(pf_tcp_iss_hash(&prefix, &pd), want);
            pd.rdomain = 0x0305;
            for at in [0, 1, 2, 3] {
                let mut pd = desc(&ip(af, TCP, &A, &B, &segment(0, &[])));
                pd.rdomain = 0x0305;
                pd.hdr.bytes_mut()[at] ^= 1;
                assert_ne!(pf_tcp_iss_hash(&prefix, &pd), want, "port byte {at}");
            }
            let mut c = A;
            c[n - 1] ^= 1;
            let mut pd = desc(&ip(af, TCP, &c, &B, &segment(0, &[])));
            pd.rdomain = 0x0305;
            assert_ne!(pf_tcp_iss_hash(&prefix, &pd), want, "the source");
            let mut pd = desc(&ip(af, TCP, &A, &c, &segment(0, &[])));
            pd.rdomain = 0x0305;
            assert_ne!(pf_tcp_iss_hash(&prefix, &pd), want, "the destination");
        }
    }

    #[test]
    fn each_initial_sequence_number_is_4096_after_the_last() {
        let _s = setup();
        let pd = desc(&ip(AF_INET, TCP, &A, &B, &segment(0, &[])));
        let mut w = pf_lock();
        pf_tcp_iss(&mut w, &pd);
        // The key was drawn at the first use, and is kept.
        let keyed = PF_TCP_ISS.get(&*w).ctx.clone();
        assert!(keyed.is_some() && keyed != Some(Sha512Ctx::new()));
        // Near the wrap of the offset.
        PF_TCP_ISS.get_mut(&mut *w).off = u32::MAX - 4096;
        let base = pf_tcp_iss(&mut w, &pd);
        for i in 1..4u32 {
            assert_eq!(pf_tcp_iss(&mut w, &pd), base.wrapping_add(4096 * i));
        }
        assert_eq!(PF_TCP_ISS.get(&*w).ctx, keyed);
        let host = TCP_ISS.load(Ordering::Relaxed);
        let key = keyed.unwrap();
        assert_eq!(
            base,
            pf_tcp_iss_hash(&key, &pd)
                .wrapping_add(host)
                .wrapping_sub(1)
        );
        // Another connection starts elsewhere.
        let other = desc(&ip(AF_INET, TCP, &B, &A, &segment(0, &[])));
        let step = pf_tcp_iss(&mut w, &other).wrapping_sub(base);
        assert_ne!(step, 4096 * 4);
    }

    type G = testinet::G;

    /// A socket opened by user `n`, group `n + 1`, process `n + 2` (the real ids differ), with
    /// a pcb in `table`.
    fn pcb(table: &'static Inpcbtable<G>, n: u32) -> (SocketRef<G>, InpcbRef<G>) {
        let so = soalloc(
            &testudp::UdpProto,
            M_WAIT,
            SoInit {
                so_type: sysdefs::net::socket::SOCK_DGRAM,
                state: 0,
                options: 0,
                linger: 0,
                timeo: 0,
                euid: n,
                ruid: 7,
                egid: n + 1,
                rgid: 8,
                cpid: n as i32 + 2,
            },
        )
        .unwrap();
        let inp = in_pcballoc(&so, table, M_WAIT).unwrap();
        (so, inp)
    }

    /// What `pf_socket_lookup` answers for the packet `b` going `dir` in domain `rdomain`:
    /// whether it found one, and the ids.
    fn lookup(b: &[u8], dir: u8, rdomain: u16) -> (bool, u32, u32, i32) {
        let mut pd = desc(b);
        (pd.dir, pd.rdomain) = (dir, rdomain);
        pd.lookup.uid = 12345;
        let n = NETLOCK.write();
        let net = NetHeld::of(&n).unwrap();
        let w = pf_lock();
        let found = pf_socket_lookup::<G>(&w, &net, &mut pd);
        assert_eq!(pd.lookup.done, 0, "the caller's");
        (found, pd.lookup.uid, pd.lookup.gid, pd.lookup.pid)
    }

    const NOBODY: (bool, u32, u32, i32) = (false, u32::MAX, u32::MAX, NO_PID);

    /// A connected socket of each protocol and family, and one that listens: the packets of
    /// each, in and out, find its user.
    #[test]
    fn a_packet_finds_the_credentials_of_its_socket() {
        let _t = testpf::setup();
        let _g = testtcp::setup();
        udp_init::<G>();
        // Table 4 is of domain 0; 5 is a domain of its own.
        rtable_add(4).unwrap();
        rtable_add(5).unwrap();
        kernel_lock();
        rtable_l2set(5, 5, 0);
        kernel_unlock();
        let (us, them) = ([10, 0, 2, 15], [10, 0, 2, 2]);
        let (us6, them6) = (In6Addr { s6_addr: A }, In6Addr { s6_addr: B });
        let pad = |a: [u8; 4]| {
            let mut b = [0u8; 16];
            b[..4].copy_from_slice(&a);
            b
        };
        // The local port 80 at our end, 0x9999 at theirs.
        let seg = |sport: u16, dport: u16| {
            let mut s = segment(0, &[]);
            s[..2].copy_from_slice(&sport.to_be_bytes());
            s[2..4].copy_from_slice(&dport.to_be_bytes());
            s
        };
        for (i, proto) in [TCP, UDP].into_iter().enumerate() {
            let n = 1000 * (i as u32 + 1);
            let (t4, t6) = if proto == TCP {
                (tcbtable::<G>(), tcb6table::<G>())
            } else {
                (udbtable::<G>(), udb6table::<G>())
            };
            // Connected 80 -> 0x9999, listening on our address at 81 and on any at 82.
            let zero = InAddr { s_addr: 0 };
            let socks: Vec<_> = [
                (testudp::sin(us, 80), testudp::sin(them, 0x9999)),
                (
                    testudp::sin(us, 81),
                    SockaddrIn {
                        sin_addr: zero,
                        ..testudp::sin(us, 0)
                    },
                ),
                (testudp::sin([0; 4], 82), testudp::sin([0; 4], 0)),
            ]
            .iter()
            .enumerate()
            .map(|(j, (l, f))| {
                let s = pcb(t4, n + 10 * j as u32);
                in_pcbset_addr(&s.1, f, l, 0).unwrap();
                s
            })
            .collect();
            let any = In6Addr::default();
            let socks6: Vec<_> = [
                (testudp::sin6(us6, 80), testudp::sin6(them6, 0x9999)),
                (testudp::sin6(us6, 81), testudp::sin6(any, 0)),
                (testudp::sin6(any, 82), testudp::sin6(any, 0)),
            ]
            .iter()
            .enumerate()
            .map(|(j, (l, f))| {
                let s = pcb(t6, n + 100 + 10 * j as u32);
                s.1.set_flags(crate::netinet::in_pcb::INP_IPV6);
                in6_pcbset_addr(&s.1, f, l, 0).unwrap();
                s
            })
            .collect();

            let held = |a: &[(SocketRef<G>, InpcbRef<G>)], b: &[(SocketRef<G>, InpcbRef<G>)]| {
                let all = a.iter().chain(b);
                all.map(|(_, inp)| PoolArc::count(inp)).collect::<Vec<_>>()
            };
            let before = held(&socks, &socks6);
            for (af, l, f, n) in [(AF_INET, pad(us), pad(them), n), (AF_INET6, A, B, n + 100)] {
                let who = |n: u32| (true, n, n + 1, n as i32 + 2);
                let pkt = |lport, fport, dir| {
                    let b = if dir == PF_IN {
                        ip(af, proto, &f, &l, &seg(fport, lport))
                    } else {
                        ip(af, proto, &l, &f, &seg(lport, fport))
                    };
                    lookup(&b, dir, 0)
                };
                for dir in [PF_IN, PF_OUT] {
                    let what = (af, proto, dir);
                    assert_eq!(pkt(80, 0x9999, dir), who(n), "connected {what:?}");
                    assert_eq!(pkt(81, 0x9999, dir), who(n + 10), "listening {what:?}");
                    assert_eq!(pkt(82, 0x9999, dir), who(n + 20), "on any {what:?}");
                    // A connected socket has no other peer, and nobody has port 83.
                    assert_eq!(pkt(80, 0x9998, dir), NOBODY, "{what:?}");
                    assert_eq!(pkt(83, 0x9999, dir), NOBODY, "{what:?}");
                }
                // The other way round the ends are not ours.
                let b = ip(af, proto, &f, &l, &seg(0x9999, 80));
                assert_eq!(lookup(&b, PF_OUT, 0), NOBODY);
                // A table of the socket's domain, another domain, and a protocol without
                // sockets.
                assert_eq!(lookup(&b, PF_IN, 4), who(n));
                assert_eq!(lookup(&b, PF_IN, 5), NOBODY);
                let icmp = if af == AF_INET { ICMP } else { ICMP6 };
                assert_eq!(
                    lookup(&ip(af, icmp, &f, &l, &seg(0x9999, 80)), PF_IN, 0),
                    NOBODY
                );
            }
            // The count each lookup took is given back.
            assert_eq!(held(&socks, &socks6), before);
            for (so, inp) in socks.into_iter().chain(socks6) {
                testinet::release(so, inp);
            }
        }
    }
}
/* </TESTS> */

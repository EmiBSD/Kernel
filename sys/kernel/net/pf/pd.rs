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
 * Copyright (c) 2016 Alexander Bluhm <bluhm@openbsd.org>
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
//! The packet descriptor (`struct pf_pdesc`, N8.5e): what pf knows about the packet it is
//! testing, where each field it may rewrite lives, and the reads that fill it
//! (`pf_pull_hdr`, `pf_find_tcpopt`) or are taken over it (`pf_pkt_hash`).
//!
//! Upstream: sys/net/pfvar_priv.h @ 3ce1f3f79392
//! Upstream: sys/net/pf.c @ 3ce1f3f79392
//! LZ: sys/net/pfvar_priv.rs@e8249449d905
//! LZ: sys/net/pf.rs@e8249449d905
//!
//! ## Deviations
//! - A store into the packet itself ([`PfLoc::Pkt`]: the IP header's addresses) needs an mbuf
//!   that can be written. The C writes through `mtod` even into a cluster another mbuf shares
//!   (a bpf(4) or bridge(4) copy then changes too). Here [`PfPdesc::make_writable`] gives the
//!   packet a cluster of its own once, before its first translation, `ENOBUFS` without one
//!   (the callers, N8.5g1 and N8.5g2, drop with `PFRES_MEMORY`, as `ip_input` does since
//!   N6.4c2); a store that still finds read-only data is a `panic(9)`. One flag test per
//!   translated packet.
//! - A location that is NULL, or does not fit what it points into, is a `panic(9)`; the C
//!   reads or writes there.
//! - `pf_pull_hdr` answers `PFRES_SHORT` for a first mbuf shorter than the family's IP header,
//!   where the C reads past it (its callers have pulled the header up).
//!
//! ## Redesign
//! - The C's pointers into the packet, the header copy and `pf_test_state_icmp`'s local copy
//!   of the quoted IP header (`src`, `dst`, `pcksum`, `sport`, `dport`; LZ: `PfLoc` with a raw
//!   `*mut u8` for the last, 40 `unsafe`) are offsets, [`PfLoc`], resolved against the slice
//!   they name at each load and store ([`PfPdesc::ld16`], [`PfPdesc::st16`], ...). The quoted
//!   IP header is the quoted descriptor's own member ([`PfPdesc::inner`]), so no location
//!   names another function's local.
//! - `hdr`, a union, is an enum of the same headers ([`PfPdescHdr`]) read through its bytes,
//!   as the union's members overlay each other: `icmp_id` and `icmp6_id` are the same two
//!   bytes, and a header that ends before a field is asked for has none (the C reads what
//!   `memset` left).
//! - `kif` borrows the caller's handle for the test; `m` is owned while the packet is tested,
//!   since `pf_translate_af` replaces it. No raw pointer, no `'static`.
//! - `pf_find_tcpopt` walks a slice and answers an offset into it, which bounds the options as
//!   the C's `eoh - opt` does.

use hal::user::{bytes_of, bytes_of_mut};
use sysdefs::base::endian::ntohs;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::{Gid, Pid, SaFamily, Uid};
use sysdefs::net::mbuf::M_DONTWAIT;
use sysdefs::net::pfvar::{PFRES_FRAG, PFRES_MAX, PFRES_SHORT, PfAddr};
use sysdefs::net::socket::{AF_INET, AF_INET6};
use sysdefs::netinet::icmp6::{Icmp6Hdr, MldHdr, NdNeighborSolicit};
use sysdefs::netinet::in_::{IPPROTO_TCP, IPPROTO_UDP};
use sysdefs::netinet::ip::{IP_OFFMASK, Ip};
use sysdefs::netinet::ip_icmp::Icmp;
use sysdefs::netinet::ip6::Ip6Hdr;
use sysdefs::netinet::tcp::{TCPOPT_EOL, TCPOPT_NOP, Tcphdr};
use sysdefs::netinet::udp::Udphdr;

use crate::assert::kpanic;
use crate::net::if_::unhandled_af;
use crate::net::mbuf::{Mbuf, MbufBox, m_copyback, m_copydata};
use crate::net::pf::pfvar::{PF_STATUS, PfiKif};
use crate::net::toeplitz::stoeplitz_n32;

/// `PF_OPT_OTHER`.
pub(crate) const PF_OPT_OTHER: u32 = 0x0001;
/// `PF_OPT_JUMBO`.
pub(crate) const PF_OPT_JUMBO: u32 = 0x0002;
/// `PF_OPT_ROUTER_ALERT`.
pub(crate) const PF_OPT_ROUTER_ALERT: u32 = 0x0004;
/// `PF_VPROTO_FRAGMENT`.
pub(crate) const PF_VPROTO_FRAGMENT: u16 = 256;

/// `REASON_SET(a, x)`: records the reason `x` and counts it, when the caller asks for one.
pub(crate) fn reason_set(a: Option<&mut u16>, x: u16) {
    if let Some(a) = a {
        *a = x;
        if usize::from(x) < PFRES_MAX {
            let c = &PF_STATUS.counters[usize::from(x)];
            c.set(c.get().wrapping_add(1));
        }
    }
}

/// `PF_ANEQ(a, b, c)`: the addresses differ in family `c`; `false` for any other family, as
/// `PF_AEQ` is too (`!PF_ANEQ != PF_AEQ`, `pf.c:3150`).
pub(crate) fn pf_aneq(a: &PfAddr, b: &PfAddr, c: SaFamily) -> bool {
    match c {
        AF_INET => a.addr32(0) != b.addr32(0),
        AF_INET6 => a != b,
        _ => false,
    }
}

/// Where a field of the packet lives: the C keeps a pointer to it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PfLoc {
    /// NULL.
    #[default]
    None,
    /// An offset into the descriptor's copy of the protocol header, `hdr`.
    Hdr(u8),
    /// An offset into the data of the packet's first mbuf (`mtod(pd->m, caddr_t) + off`).
    Pkt(u32),
    /// An offset into the descriptor's copy of a quoted IP header, `inner`
    /// (`pf_test_state_icmp`'s `h2` and `h2_6`).
    Inner(u8),
}

/// `pf_pdesc.hdr`: the copy of the protocol header.
#[derive(Clone, Copy, Debug, Default)]
pub enum PfPdescHdr {
    /// Nothing pulled yet.
    #[default]
    None,
    /// `tcp`.
    Tcp(Tcphdr),
    /// `udp`.
    Udp(Udphdr),
    /// `icmp`.
    Icmp(Icmp),
    /// `icmp6`.
    Icmp6(Icmp6Hdr),
    /// `mld`.
    Mld(MldHdr),
    /// `nd_ns`.
    NdNs(NdNeighborSolicit),
}

impl PfPdescHdr {
    /// The header's bytes.
    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::None => &[],
            Self::Tcp(h) => bytes_of(core::slice::from_ref(h)),
            Self::Udp(h) => bytes_of(core::slice::from_ref(h)),
            Self::Icmp(h) => bytes_of(core::slice::from_ref(h)),
            Self::Icmp6(h) => bytes_of(core::slice::from_ref(h)),
            Self::Mld(h) => bytes_of(core::slice::from_ref(h)),
            Self::NdNs(h) => bytes_of(core::slice::from_ref(h)),
        }
    }

    /// The header's bytes, to pull it or to rewrite a field.
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        match self {
            Self::None => &mut [],
            Self::Tcp(h) => bytes_of_mut(core::slice::from_mut(h)),
            Self::Udp(h) => bytes_of_mut(core::slice::from_mut(h)),
            Self::Icmp(h) => bytes_of_mut(core::slice::from_mut(h)),
            Self::Icmp6(h) => bytes_of_mut(core::slice::from_mut(h)),
            Self::Mld(h) => bytes_of_mut(core::slice::from_mut(h)),
            Self::NdNs(h) => bytes_of_mut(core::slice::from_mut(h)),
        }
    }
}

/// The IP header an ICMP error quotes, copied out of the packet.
#[derive(Clone, Copy, Debug, Default)]
pub enum PfInnerIp {
    /// None quoted.
    #[default]
    None,
    /// `h2`.
    Ip(Ip),
    /// `h2_6`.
    Ip6(Ip6Hdr),
}

impl PfInnerIp {
    /// The header's bytes.
    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::None => &[],
            Self::Ip(h) => bytes_of(core::slice::from_ref(h)),
            Self::Ip6(h) => bytes_of(core::slice::from_ref(h)),
        }
    }

    /// The header's bytes, to pull it or to rewrite an address.
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        match self {
            Self::None => &mut [],
            Self::Ip(h) => bytes_of_mut(core::slice::from_mut(h)),
            Self::Ip6(h) => bytes_of_mut(core::slice::from_mut(h)),
        }
    }
}

/// `pf_pdesc.lookup`: the credentials of the packet's socket, once looked up.
#[derive(Clone, Copy, Debug, Default)]
pub struct PfPdescLookup {
    /// `done`.
    pub done: i32,
    /// `uid`.
    pub uid: Uid,
    /// `gid`.
    pub gid: Gid,
    /// `pid`.
    pub pid: Pid,
}

/// `struct pf_pdesc`: what pf knows about the packet it is testing. `Default` is the C's
/// `memset(pd, 0, sizeof(*pd))`.
#[derive(Default)]
pub struct PfPdesc<'a> {
    /// `lookup`.
    pub lookup: PfPdescLookup,
    /// `tot_len`: make Mickey money.
    pub tot_len: u64,
    /// `nsaddr`: src address after NAT.
    pub nsaddr: PfAddr,
    /// `ndaddr`: dst address after NAT.
    pub ndaddr: PfAddr,
    /// `kif`: incoming interface; none when pflog(4) describes a packet (`pf.c:8052`).
    pub kif: Option<&'a PfiKif>,
    /// `m`: mbuf containing the packet; none once it was given away or lost.
    pub m: Option<MbufBox>,
    /// `src`: src address.
    pub src: PfLoc,
    /// `dst`: dst address.
    pub dst: PfLoc,
    /// `pcksum`: proto cksum.
    pub pcksum: PfLoc,
    /// `sport`.
    pub sport: PfLoc,
    /// `dport`.
    pub dport: PfLoc,
    /// `osport`.
    pub osport: u16,
    /// `odport`.
    pub odport: u16,
    /// `hash`.
    pub hash: u16,
    /// `nsport`: src port after NAT.
    pub nsport: u16,
    /// `ndport`: dst port after NAT.
    pub ndport: u16,
    /// `off`: protocol header offset.
    pub off: u32,
    /// `hdrlen`: protocol header length.
    pub hdrlen: u32,
    /// `p_len`: length of protocol payload.
    pub p_len: u32,
    /// `extoff`: extension header offset.
    pub extoff: u32,
    /// `fragoff`: fragment header offset.
    pub fragoff: u32,
    /// `jumbolen`: length from v6 jumbo header.
    pub jumbolen: u32,
    /// `badopts`: v4 options or v6 routing headers (`PF_OPT_*`).
    pub badopts: u32,
    /// `rdomain`: original routing domain.
    pub rdomain: u16,
    /// `virtual_proto`.
    pub virtual_proto: u16,
    /// `af`.
    pub af: SaFamily,
    /// `naf`.
    pub naf: SaFamily,
    /// `proto`.
    pub proto: u8,
    /// `tos`.
    pub tos: u8,
    /// `ttl`.
    pub ttl: u8,
    /// `dir`: direction.
    pub dir: u8,
    /// `sidx`: key index for source.
    pub sidx: u8,
    /// `didx`: key index for destination.
    pub didx: u8,
    /// `destchg`: flag set when destination changed.
    pub destchg: u8,
    /// `pflog`: flags for packet logging.
    pub pflog: u8,
    /// `hdr`.
    pub hdr: PfPdescHdr,
    /// The quoted IP header, in the descriptor of an ICMP error's quoted packet.
    pub inner: PfInnerIp,
}

/// `panic(9)` on a location with no `n` bytes behind it.
#[cold]
fn bad_loc(l: PfLoc, n: usize) -> ! {
    kpanic(format_args!("pf_pdesc: no {n} bytes at {l:?}"))
}

/// The bytes an address of family `af` takes; `panic(9)` for another, as `pf_addrcpy`.
fn addr_len(af: SaFamily) -> usize {
    match af {
        AF_INET => 4,
        AF_INET6 => 16,
        _ => unhandled_af(i32::from(af)),
    }
}

impl PfPdesc<'_> {
    /// The `n` bytes at `l`.
    fn at(&self, l: PfLoc, n: usize) -> &[u8] {
        let (b, o) = match l {
            PfLoc::None => bad_loc(l, n),
            PfLoc::Hdr(o) => (self.hdr.bytes(), usize::from(o)),
            PfLoc::Pkt(o) => match &self.m {
                Some(m) => (m.data(), o as usize),
                None => bad_loc(l, n),
            },
            PfLoc::Inner(o) => (self.inner.bytes(), usize::from(o)),
        };
        match b.get(o..).and_then(|b| b.get(..n)) {
            Some(b) => b,
            None => bad_loc(l, n),
        }
    }

    /// The `n` bytes at `l`, to write them.
    fn at_mut(&mut self, l: PfLoc, n: usize) -> &mut [u8] {
        let (b, o) = match l {
            PfLoc::None => bad_loc(l, n),
            PfLoc::Hdr(o) => (self.hdr.bytes_mut(), usize::from(o)),
            PfLoc::Pkt(o) => match self.m.as_mut() {
                Some(m) => match m.data_mut() {
                    Some(b) => (b, o as usize),
                    None => kpanic(format_args!("pf_pdesc: store into a shared packet")),
                },
                None => bad_loc(l, n),
            },
            PfLoc::Inner(o) => (self.inner.bytes_mut(), usize::from(o)),
        };
        match b.get_mut(o..).and_then(|b| b.get_mut(..n)) {
            Some(b) => b,
            None => bad_loc(l, n),
        }
    }

    /// The `N` bytes at `l`.
    fn ld<const N: usize>(&self, l: PfLoc) -> [u8; N] {
        match self.at(l, N).first_chunk::<N>() {
            Some(b) => *b,
            None => bad_loc(l, N),
        }
    }

    /// `*(u_int8_t *)l`.
    pub(crate) fn ld8(&self, l: PfLoc) -> u8 {
        u8::from_ne_bytes(self.ld(l))
    }

    /// `*(u_int8_t *)l = v`.
    pub(crate) fn st8(&mut self, l: PfLoc, v: u8) {
        self.at_mut(l, 1).copy_from_slice(&v.to_ne_bytes());
    }

    /// `*(u_int16_t *)l`, at any alignment.
    pub(crate) fn ld16(&self, l: PfLoc) -> u16 {
        u16::from_ne_bytes(self.ld(l))
    }

    /// `*(u_int16_t *)l = v`, at any alignment.
    pub(crate) fn st16(&mut self, l: PfLoc, v: u16) {
        self.at_mut(l, 2).copy_from_slice(&v.to_ne_bytes());
    }

    /// `*(u_int32_t *)l`, at any alignment.
    pub(crate) fn ld32(&self, l: PfLoc) -> u32 {
        u32::from_ne_bytes(self.ld(l))
    }

    /// `*(u_int32_t *)l = v`, at any alignment.
    pub(crate) fn st32(&mut self, l: PfLoc, v: u32) {
        self.at_mut(l, 4).copy_from_slice(&v.to_ne_bytes());
    }

    /// The address at `l`, of the packet's family `af`: an IPv4 address fills the first word
    /// and leaves the rest zero (the C reads no further than the family's bytes).
    pub(crate) fn ld_addr(&self, l: PfLoc) -> PfAddr {
        let n = addr_len(self.af);
        let mut a = PfAddr::zeroed();
        a.addr8[..n].copy_from_slice(self.at(l, n));
        a
    }

    /// `pf_addrcpy(l, a, af)`: the address `a` of family `af` stored at `l`.
    pub(crate) fn st_addr(&mut self, l: PfLoc, a: &PfAddr, af: SaFamily) {
        let n = addr_len(af);
        self.at_mut(l, n).copy_from_slice(&a.addr8[..n]);
    }

    /// Changes `*pd->pcksum` with `f` (`pf_cksum_fixup(pd->pcksum, ..)` and its siblings).
    pub(crate) fn with_pcksum(&mut self, f: impl FnOnce(&mut u16)) {
        let mut c = self.ld16(self.pcksum);
        f(&mut c);
        self.st16(self.pcksum, c);
    }

    /// `pd->hdr.tcp`; `panic(9)` when the packet has another header (the C reads its bytes as
    /// one).
    pub fn tcp(&self) -> &Tcphdr {
        match &self.hdr {
            PfPdescHdr::Tcp(th) => th,
            _ => kpanic(format_args!("pf_pdesc: no TCP header")),
        }
    }

    /// `pd->hdr.icmp.icmp_id`, the same two bytes as `pd->hdr.icmp6.icmp6_id`.
    pub fn icmp_id(&self) -> u16 {
        self.ld16(PfLoc::Hdr(HDR_ICMP_ID))
    }

    /// `pd->hdr.mld.mld_addr`, the same bytes as `pd->hdr.nd_ns.nd_ns_target`: zero when only
    /// the ICMPv6 header was pulled (a quoted packet's, whose descriptor the C had zeroed).
    pub(crate) fn icmp6_addr(&self) -> PfAddr {
        match &self.hdr {
            PfPdescHdr::Mld(h) => PfAddr::from_v6(h.mld_addr),
            PfPdescHdr::NdNs(h) => PfAddr::from_v6(h.nd_ns_target),
            _ => PfAddr::zeroed(),
        }
    }

    /// The packet given a first mbuf of its own when another shares its cluster: once before
    /// its first translation, so that every [`PfLoc::Pkt`] store lands in place.
    pub(crate) fn make_writable(&mut self) -> Result<(), Errno> {
        match self.m.as_mut() {
            Some(m) if m.is_readonly() => {
                // `m_copyback` gives the mbuf it writes a cluster of its own, contents kept;
                // the byte written is the one read.
                let Some(&b) = m.data().first() else {
                    return Err(Errno::ENOBUFS);
                };
                m_copyback(m, 0, &[b], M_DONTWAIT)
            }
            _ => Ok(()),
        }
    }
}

/// The offset of `icmp_id` in `struct icmp`, and of `icmp6_id` in `struct icmp6_hdr`.
pub(crate) const HDR_ICMP_ID: u8 = 4;
const _: () = {
    assert!(core::mem::offset_of!(Icmp, icmp_hun) == HDR_ICMP_ID as usize);
    assert!(core::mem::offset_of!(Icmp6Hdr, icmp6_dataun) == HDR_ICMP_ID as usize);
};

/// `pf_pull_hdr(m, off, p, len, reasonp, af)`: copies `p.len()` bytes at `off` of the packet
/// into `p`; `false`, with the reason, for a fragment that is not the first or a packet that
/// ends before (by its mbufs or by its IP header). `off` is measured from the start of the
/// chain, where the IP header of family `af` is.
pub(crate) fn pf_pull_hdr(
    m: &Mbuf,
    off: i32,
    p: &mut [u8],
    reason: Option<&mut u16>,
    af: SaFamily,
) -> bool {
    let d = m.data();
    let word =
        |i: usize| -> Option<u16> { Some(u16::from_ne_bytes(*d.get(i..)?.first_chunk::<2>()?)) };
    let iplen = match af {
        AF_INET => {
            let (Some(ip_len), Some(ip_off)) = (
                word(core::mem::offset_of!(Ip, ip_len)),
                word(core::mem::offset_of!(Ip, ip_off)),
            ) else {
                reason_set(reason, PFRES_SHORT);
                return false;
            };
            if ntohs(ip_off) & IP_OFFMASK != 0 {
                reason_set(reason, PFRES_FRAG);
                return false;
            }
            i64::from(ntohs(ip_len))
        }
        AF_INET6 => {
            let Some(plen) = word(core::mem::offset_of!(Ip6Hdr, ip6_plen)) else {
                reason_set(reason, PFRES_SHORT);
                return false;
            };
            i64::from(ntohs(plen)) + size_of::<Ip6Hdr>() as i64
        }
        _ => 0,
    };
    let end = i64::from(off) + p.len() as i64;
    if i64::from(m.m_pkthdr().len.get()) < end || iplen < end {
        reason_set(reason, PFRES_SHORT);
        return false;
    }
    m_copydata(m, off, p);
    true
}

/// `pf_find_tcpopt(opt, opts, hlen, type, min_typelen)`: the first option of kind `type_` and
/// at least `min_typelen` bytes long (by its own length byte) at or after `opt` in `opts`, as
/// an offset; at least `min_typelen` bytes follow it. The option's length may still pass the
/// end of `opts`.
pub(crate) fn pf_find_tcpopt(opts: &[u8], opt: usize, type_: u8, min_typelen: u8) -> Option<usize> {
    if min_typelen < 2 {
        return None;
    }
    let min = usize::from(min_typelen);
    let mut opt = opt;
    while let Some(&[kind, len, ..]) = opts.get(opt..).filter(|o| o.len() >= min) {
        // An EOL is stepped over as a NOP: some systems pad with zeroes and more options
        // follow.
        if kind == TCPOPT_EOL || kind == TCPOPT_NOP {
            opt += 1;
            continue;
        }
        if kind == type_ && len >= min_typelen {
            return Some(opt);
        }
        // Two at least, or a zero length would loop for ever.
        opt += usize::from(len.max(2));
    }
    None
}

/// `pf_pkt_hash`: the flow hash of a packet's addresses and, for TCP and UDP, its ports
/// (network order), the same for both directions.
pub(crate) fn pf_pkt_hash(
    af: SaFamily,
    proto: u8,
    src: &PfAddr,
    dst: &PfAddr,
    sport: u16,
    dport: u16,
) -> u16 {
    let mut hash = src.addr32(0) ^ dst.addr32(0);
    if af == AF_INET6 {
        for i in 1..4 {
            hash ^= src.addr32(i) ^ dst.addr32(i);
        }
    }
    if i32::from(proto) == IPPROTO_TCP || i32::from(proto) == IPPROTO_UDP {
        hash ^= u32::from(sport ^ dport);
    }
    stoeplitz_n32(hash)
}

/// The packet tests' fixtures: IP packets of both families over the mbuf double, a descriptor
/// of one as `pf_setup_pdesc` (N8.5g2) fills it, the full checksum of what is on the wire, and
/// a seeded generator.
#[cfg(test)]
pub(crate) mod testpd {
    use std::sync::MutexGuard;
    use std::vec::Vec;

    use hal::user::pod_from_bytes;
    use sysdefs::base::endian::{htons, ntohs};
    use sysdefs::net::socket::{AF_INET, AF_INET6};
    use sysdefs::netinet::in_::{IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_TCP, IPPROTO_UDP};

    use super::{PfLoc, PfPdesc, PfPdescHdr};
    use crate::net::mbuf::{MbufBox, m_copyback, m_copydata, m_gethdr, mclgetl};
    use crate::net::pf::pfvar_priv::testpf;
    use crate::netinet::in_cksum::in_cksum;
    use crate::netinet::in4_cksum::in4_cksum;
    use crate::netinet6::in6_cksum::in6_cksum;
    use sysdefs::net::mbuf::{M_DONTWAIT, MT_DATA};

    /// The protocols as the `u8` a header holds.
    pub(crate) const TCP: u8 = IPPROTO_TCP as u8;
    pub(crate) const UDP: u8 = IPPROTO_UDP as u8;
    pub(crate) const ICMP: u8 = IPPROTO_ICMP as u8;
    pub(crate) const ICMP6: u8 = IPPROTO_ICMPV6 as u8;

    /// The pf tests' turn and the mbufs' memory.
    pub(crate) struct Setup(
        #[allow(dead_code)] MutexGuard<'static, ()>,
        #[allow(dead_code)] MutexGuard<'static, ()>,
    );

    /// The pf pools, the mbuf pools and the IP ids (an empty table has none but 0, which
    /// `ip_randomid` never returns).
    pub(crate) fn setup() -> Setup {
        static IDS: std::sync::Once = std::sync::Once::new();
        let turn = testpf::setup();
        let mbufs = crate::net::mbuf::tests::setup();
        IDS.call_once(crate::netinet::ip_id::ip_randomid_init);
        Setup(turn, mbufs)
    }

    /// A seeded generator (splitmix64): the same numbers every run.
    pub(crate) struct Rng(pub(crate) u64);

    impl Rng {
        pub(crate) fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        /// A number below `n`.
        pub(crate) fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }

        pub(crate) fn bytes(&mut self, n: usize) -> Vec<u8> {
            (0..n).map(|_| self.next() as u8).collect()
        }
    }

    /// A packet of one mbuf holding `b`, in a cluster when `shared` asks for one.
    pub(crate) fn mbuf(b: &[u8], cluster: bool) -> MbufBox {
        let mut m = m_gethdr(M_DONTWAIT, MT_DATA).unwrap();
        if cluster || b.len() > 100 {
            assert!(mclgetl(&mut m, M_DONTWAIT, (b.len() + 64) as u32));
        }
        // Room for a longer network header to be prepended.
        m.data_add(32);
        m.m_len().set(b.len() as u32);
        m.data_mut().unwrap().copy_from_slice(b);
        m.m_pkthdr().len.set(b.len() as i32);
        m
    }

    /// An IP packet of family `af` (addresses of 4 or 16 bytes from `src`, `dst`) carrying
    /// `payload`, its transport checksum filled in.
    pub(crate) fn ip(af: u8, proto: u8, src: &[u8; 16], dst: &[u8; 16], payload: &[u8]) -> Vec<u8> {
        let mut p = Vec::new();
        if af == AF_INET {
            p.extend([0x45, 0]);
            p.extend(((20 + payload.len()) as u16).to_be_bytes());
            p.extend([0x12, 0x34, 0, 0, 64, proto, 0, 0]);
            p.extend(&src[..4]);
            p.extend(&dst[..4]);
        } else {
            p.extend([0x60, 0, 0, 0]);
            p.extend((payload.len() as u16).to_be_bytes());
            p.extend([proto, 64]);
            p.extend(src);
            p.extend(dst);
        }
        let off = p.len();
        p.extend(payload);
        let at = off + cksum_off(proto);
        p[at..at + 2].fill(0);
        let m = mbuf(&p, true);
        let c = cksum(&m, af, proto, off);
        p[at..at + 2]
            .copy_from_slice(&if proto == UDP && c == 0 { 0xffff } else { c }.to_ne_bytes());
        p
    }

    /// The checksum of the IPv4 header of `b` made right.
    pub(crate) fn sum4(b: &mut [u8]) {
        b[10..12].fill(0);
        let sum = in_cksum(&mbuf(b, true), i32::from(b[0] & 15) * 4);
        b[10..12].copy_from_slice(&sum.to_ne_bytes());
    }

    /// The UDP fragment of `data` at `off` of the IPv4 datagram `id`, whole but for a transport
    /// checksum; `bits` is `IP_MF`, `IP_DF`.
    pub(crate) fn frag4(id: u16, off: u16, bits: u16, data: &[u8]) -> Vec<u8> {
        let mut p = std::vec![0x45, 0];
        p.extend(((20 + data.len()) as u16).to_be_bytes());
        p.extend(id.to_be_bytes());
        p.extend((off >> 3 | bits).to_be_bytes());
        p.extend([64, UDP, 0, 0]);
        p.extend([192, 168, 1, 5]);
        p.extend([10, 0, 0, 1]);
        p.extend(data);
        sum4(&mut p);
        p
    }

    /// Where the checksum is in the header of `proto`.
    pub(crate) fn cksum_off(proto: u8) -> usize {
        match proto {
            TCP => 16,
            UDP => 6,
            _ => 2,
        }
    }

    /// The whole transport checksum of the packet in `m`: 0 when the one it carries is right.
    pub(crate) fn cksum(m: &MbufBox, af: u8, proto: u8, off: usize) -> u16 {
        let len = m.m_pkthdr().len.get() - off as i32;
        if af == AF_INET6 {
            in6_cksum(m, proto, off as u32, len as u32)
        } else {
            in4_cksum(m, if proto == ICMP { 0 } else { proto }, off as i32, len)
        }
    }

    /// The packet's bytes.
    pub(crate) fn contents(m: &MbufBox) -> Vec<u8> {
        let mut v = std::vec![0u8; m.m_pkthdr().len.get() as usize];
        m_copydata(m, 0, &mut v);
        v
    }

    /// The descriptor of the packet `b`, its header pulled and its locations set.
    pub(crate) fn desc(b: &[u8]) -> PfPdesc<'static> {
        let mut pd = PfPdesc::default();
        let (af, off, src, dst, proto) = if b[0] >> 4 == 4 {
            (AF_INET, 20u32, 12, 16, b[9])
        } else {
            (AF_INET6, 40u32, 8, 24, b[6])
        };
        (pd.af, pd.naf, pd.off, pd.proto) = (af, af, off, proto);
        pd.virtual_proto = u16::from(proto);
        pd.tot_len = b.len() as u64;
        pd.ttl = 64;
        pd.src = PfLoc::Pkt(src);
        pd.dst = PfLoc::Pkt(dst);
        let h = &b[off as usize..];
        let mut hb = [0u8; 28];
        let n = h.len().min(28);
        hb[..n].copy_from_slice(&h[..n]);
        (pd.hdr, pd.hdrlen) = match proto {
            TCP => (PfPdescHdr::Tcp(pod_from_bytes(&hb).unwrap()), 20),
            UDP => (PfPdescHdr::Udp(pod_from_bytes(&hb).unwrap()), 8),
            ICMP => {
                hb[8..].fill(0);
                (PfPdescHdr::Icmp(pod_from_bytes(&hb).unwrap()), 8)
            }
            _ => (PfPdescHdr::Icmp6(pod_from_bytes(&hb).unwrap()), 8),
        };
        if proto == TCP || proto == UDP {
            pd.sport = PfLoc::Hdr(0);
            pd.dport = PfLoc::Hdr(2);
        }
        pd.pcksum = PfLoc::Hdr(cksum_off(proto) as u8);
        pd.m = Some(mbuf(b, true));
        pd.nsaddr = pd.ld_addr(pd.src);
        pd.ndaddr = pd.ld_addr(pd.dst);
        pd
    }

    /// The header copy written back into the packet, as pf's `copyback` does.
    pub(crate) fn flush(pd: &mut PfPdesc<'_>) {
        let n = pd.hdrlen as usize;
        let off = pd.off as i32;
        let m = pd.m.as_mut().unwrap();
        m_copyback(m, off, &pd.hdr.bytes()[..n], M_DONTWAIT).unwrap();
    }

    /// The IPv6 or IPv4 length in the packet's network header, in host order.
    pub(crate) fn ip_len(b: &[u8]) -> usize {
        if b[0] >> 4 == 4 {
            usize::from(ntohs(u16::from_ne_bytes([b[2], b[3]])))
        } else {
            40 + usize::from(ntohs(u16::from_ne_bytes([b[4], b[5]])))
        }
    }

    /// `htons`, as the tests write a port.
    pub(crate) const fn port(p: u16) -> u16 {
        htons(p)
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use sysdefs::net::pfvar::PF_IN;
    use sysdefs::netinet::tcp::{TCPOPT_MAXSEG, TCPOPT_SACK, TCPOPT_TIMESTAMP};

    use super::testpd::{ICMP, ICMP6, Rng, TCP, UDP, contents, desc, ip, mbuf, setup};
    use super::*;
    use crate::net::mbuf::m_copym;
    use sysdefs::net::mbuf::M_COPYALL;

    const A4: [u8; 16] = [10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    const B4: [u8; 16] = [192, 168, 7, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    #[test]
    fn a_header_is_pulled_within_the_packet_and_its_ip_length() {
        let _s = setup();
        let count = |r: u16| PF_STATUS.counters[usize::from(r)].get();
        let b = ip(
            AF_INET,
            UDP,
            &A4,
            &B4,
            &[1, 2, 3, 4, 0, 12, 0, 0, 9, 9, 9, 9],
        );
        let m = mbuf(&b, false);
        let mut h = [0u8; 8];
        let mut why = 77u16;
        assert!(pf_pull_hdr(&m, 20, &mut h, Some(&mut why), AF_INET));
        assert_eq!((h.as_slice(), why), (&b[20..28], 77));
        // To the last byte, and one further.
        assert!(pf_pull_hdr(&m, 24, &mut h, Some(&mut why), AF_INET));
        let short = count(PFRES_SHORT);
        assert!(!pf_pull_hdr(&m, 25, &mut h, Some(&mut why), AF_INET));
        assert_eq!((why, count(PFRES_SHORT)), (PFRES_SHORT, short + 1));
        // Nobody asks for the reason: nothing is counted.
        assert!(!pf_pull_hdr(&m, 25, &mut h, None, AF_INET));
        assert_eq!(count(PFRES_SHORT), short + 1);
        // The IP length bounds it too, when the mbufs hold more.
        let mut b2 = b.clone();
        b2[2..4].copy_from_slice(&27u16.to_be_bytes());
        assert!(!pf_pull_hdr(
            &mbuf(&b2, false),
            20,
            &mut h,
            Some(&mut why),
            AF_INET
        ));
        // A later fragment has no protocol header; the first one has.
        let frag = count(PFRES_FRAG);
        b2 = b.clone();
        b2[6..8].copy_from_slice(&0x2001u16.to_be_bytes());
        assert!(!pf_pull_hdr(
            &mbuf(&b2, false),
            20,
            &mut h,
            Some(&mut why),
            AF_INET
        ));
        assert_eq!((why, count(PFRES_FRAG)), (PFRES_FRAG, frag + 1));
        b2[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        assert!(pf_pull_hdr(
            &mbuf(&b2, false),
            20,
            &mut h,
            Some(&mut why),
            AF_INET
        ));
        // IPv6's length does not count its own header.
        let b = ip(AF_INET6, UDP, &A4, &B4, &[1, 2, 3, 4, 0, 8, 0, 0]);
        assert!(pf_pull_hdr(&mbuf(&b, false), 40, &mut h, None, AF_INET6));
        assert_eq!(h, b[40..48]);
        assert!(!pf_pull_hdr(&mbuf(&b, false), 41, &mut h, None, AF_INET6));
        // A family pf does not know has no length, and a stub of a header is short.
        assert!(!pf_pull_hdr(&mbuf(&b, false), 40, &mut h, None, 7));
        assert!(!pf_pull_hdr(
            &mbuf(&b[..5], false),
            0,
            &mut h,
            Some(&mut why),
            AF_INET6
        ));
        assert_eq!(why, PFRES_SHORT);
    }

    #[test]
    fn a_tcp_option_is_found_and_malformed_ones_end_the_walk() {
        let sack = TCPOPT_SACK;
        let find = |o: &[u8], at: usize, min: u8| pf_find_tcpopt(o, at, sack, min);
        let mut o = std::vec![TCPOPT_NOP, TCPOPT_EOL, TCPOPT_MAXSEG, 4, 5, 180, sack, 10];
        o.extend([7; 8]);
        assert_eq!(find(&o, 0, 10), Some(6));
        assert_eq!(find(&o, 7, 10), None);
        // Fewer than the least length left, or an option that says it is shorter.
        assert_eq!(find(&o[..15], 0, 10), None);
        o[7] = 9;
        assert_eq!(find(&o, 0, 10), None);
        assert_eq!(find(&o, 0, 9), Some(6));
        // A least length below two finds nothing.
        assert_eq!(find(&o, 0, 1), None);
        // Lengths 0 and 1 step two bytes on, never less; one past the end ends the walk.
        assert_eq!(find(&[TCPOPT_TIMESTAMP, 0, sack, 2], 0, 2), Some(2));
        assert_eq!(find(&[TCPOPT_TIMESTAMP, 1, sack, 2], 0, 2), Some(2));
        assert_eq!(find(&[TCPOPT_TIMESTAMP, 200, sack, 2], 0, 2), None);
        // Its own length may pass the end: the caller bounds it.
        assert_eq!(find(&[sack, 200], 0, 2), Some(0));
        assert_eq!(find(&[], 0, 2), None);
        assert_eq!(find(&[sack], 0, 2), None);
        assert_eq!(find(&[sack, 2], 9, 2), None);
    }

    /// Seeded options: what is found lies whole in the options, of the kind and length asked
    /// for, and nothing before it was a match at a place the walk reaches.
    #[test]
    fn a_found_tcp_option_lies_within_the_options() {
        let mut r = Rng(1);
        for _ in 0..20_000 {
            let n = r.below(41);
            let o: Vec<u8> = (0..n).map(|_| (r.next() % 12) as u8).collect();
            let (at, min) = (r.below(n + 3), (r.next() % 12) as u8);
            let mut want = None;
            let mut i = at;
            while min >= 2 && i + usize::from(min) <= n {
                if o[i] <= 1 {
                    i += 1;
                } else if o[i] == 5 && o[i + 1] >= min {
                    want = Some(i);
                    break;
                } else {
                    i += usize::from(o[i + 1]).max(2);
                }
            }
            assert_eq!(
                pf_find_tcpopt(&o, at, 5, min),
                want,
                "{o:?} from {at}, {min}"
            );
        }
    }

    #[test]
    fn a_location_reads_and_writes_the_place_it_names() {
        let _s = setup();
        let b = ip(AF_INET, TCP, &A4, &B4, &[7u8; 20]);
        let mut pd = desc(&b);
        assert_eq!(pd.ld_addr(pd.src), PfAddr { addr8: A4 });
        assert_eq!(pd.ld_addr(pd.dst), PfAddr { addr8: B4 });
        // Four bytes only: the ports after the destination stay.
        pd.st_addr(PfLoc::Pkt(16), &PfAddr { addr8: [0xaa; 16] }, AF_INET);
        let mut want = b.clone();
        want[16..20].fill(0xaa);
        assert_eq!(contents(pd.m.as_ref().unwrap()), want);
        pd.st16(pd.sport, 0x1234);
        pd.st32(PfLoc::Hdr(4), 0xdead_beef);
        pd.st8(PfLoc::Hdr(13), 0x12);
        let PfPdescHdr::Tcp(th) = pd.hdr else {
            panic!("tcp")
        };
        assert_eq!(
            (th.th_sport, th.th_seq, th.th_flags),
            (0x1234, 0xdead_beef, 0x12)
        );
        assert_eq!(
            (
                pd.ld16(pd.sport),
                pd.ld32(PfLoc::Hdr(4)),
                pd.ld8(PfLoc::Hdr(13))
            ),
            (0x1234, 0xdead_beef, 0x12)
        );
        // The header copy is a copy: the packet keeps its bytes.
        assert_eq!(contents(pd.m.as_ref().unwrap()), want);
        // A quoted header of its own.
        let mut q = PfPdesc {
            af: AF_INET6,
            ..PfPdesc::default()
        };
        q.inner = PfInnerIp::Ip6(Ip6Hdr::zeroed());
        q.st_addr(PfLoc::Inner(24), &PfAddr { addr8: B4 }, AF_INET6);
        let PfInnerIp::Ip6(h) = q.inner else {
            panic!("ip6")
        };
        assert_eq!(h.ip6_dst.s6_addr, B4);
        assert_eq!(q.ld_addr(PfLoc::Inner(24)), PfAddr { addr8: B4 });
    }

    /// Every location out of what it names is a panic, never a byte of something else.
    #[test]
    fn a_location_out_of_range_panics() {
        let _s = setup();
        let refused = |f: &dyn Fn(&mut PfPdesc<'_>)| {
            let mut pd = desc(&ip(AF_INET, TCP, &A4, &B4, &[7u8; 20]));
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&mut pd))).is_err()
        };
        assert!(
            refused(&|pd| pd.st16(PfLoc::Hdr(19), 0)),
            "the header's last byte and one more"
        );
        assert!(!refused(&|pd| pd.st16(PfLoc::Hdr(18), 0)));
        assert!(refused(&|pd| _ = pd.ld32(PfLoc::Pkt(37))));
        assert!(!refused(&|pd| _ = pd.ld32(PfLoc::Pkt(36))));
        assert!(refused(&|pd| _ = pd.ld8(PfLoc::Pkt(u32::MAX))));
        assert!(refused(&|pd| _ = pd.ld8(PfLoc::None)));
        assert!(
            refused(&|pd| _ = pd.ld8(PfLoc::Inner(0))),
            "no quoted header"
        );
        assert!(refused(&|pd| {
            pd.m = None;
            pd.st8(PfLoc::Pkt(0), 0);
        }));
        assert!(refused(&|pd| {
            pd.af = 7;
            _ = pd.ld_addr(pd.src);
        }));
    }

    #[test]
    fn a_shared_packet_is_made_writable_once_and_its_copy_keeps_its_bytes() {
        let _s = setup();
        let b = ip(AF_INET, UDP, &A4, &B4, &[0, 1, 0, 2, 0, 8, 0, 0]);
        let mut pd = desc(&b);
        let copy = m_copym(pd.m.as_mut().unwrap(), 0, M_COPYALL, M_DONTWAIT).unwrap();
        let new = PfAddr { addr8: [9; 16] };
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pd.st_addr(PfLoc::Pkt(12), &new, AF_INET);
        }));
        assert!(r.is_err(), "a store into a shared cluster");
        pd.make_writable().unwrap();
        pd.make_writable().unwrap();
        pd.st_addr(PfLoc::Pkt(12), &new, AF_INET);
        let mut want = b.clone();
        want[12..16].fill(9);
        assert_eq!(contents(pd.m.as_ref().unwrap()), want);
        assert_eq!(contents(&copy), b);
        // Nothing to do for a packet of its own, nor for none.
        assert!(PfPdesc::default().make_writable().is_ok());
    }

    #[test]
    fn the_icmp_headers_overlay_each_other() {
        let _s = setup();
        let mut pd = desc(&ip(
            AF_INET,
            ICMP,
            &A4,
            &B4,
            &[8, 0, 0, 0, 0x12, 0x34, 0, 1],
        ));
        assert_eq!(pd.icmp_id().to_ne_bytes(), [0x12, 0x34]);
        pd = desc(&ip(
            AF_INET6,
            ICMP6,
            &A4,
            &B4,
            &[128, 0, 0, 0, 0x56, 0x78, 0, 1],
        ));
        assert_eq!(pd.icmp_id().to_ne_bytes(), [0x56, 0x78]);
        // Only the 8 bytes of the ICMPv6 header pulled: no address, zero as the C's.
        assert_eq!(pd.icmp6_addr(), PfAddr::zeroed());
        let mut ns = PfPdescHdr::NdNs(NdNeighborSolicit::default());
        ns.bytes_mut()[8..24].copy_from_slice(&B4);
        pd.hdr = ns;
        assert_eq!(pd.icmp6_addr(), PfAddr { addr8: B4 });
        let mut mld = PfPdescHdr::Mld(MldHdr::default());
        mld.bytes_mut()[8..24].copy_from_slice(&A4);
        pd.hdr = mld;
        assert_eq!(pd.icmp6_addr(), PfAddr { addr8: A4 });
        assert_eq!(pd.dir, 0);
        pd.dir = PF_IN;
    }

    #[test]
    fn both_directions_of_a_flow_hash_alike() {
        // Without the system's key every hash is 0.
        crate::testutil::stoeplitz_key();
        let mut r = Rng(2);
        let mut seen = [0u16; 3];
        for _ in 0..200 {
            let mut a = PfAddr::zeroed();
            let mut b = PfAddr::zeroed();
            a.addr8.copy_from_slice(&r.bytes(16));
            b.addr8.copy_from_slice(&r.bytes(16));
            let (p, q) = (r.next() as u16, r.next() as u16);
            for (i, (af, proto)) in [(AF_INET, TCP), (AF_INET6, UDP), (AF_INET6, ICMP6)]
                .into_iter()
                .enumerate()
            {
                let h = pf_pkt_hash(af, proto, &a, &b, p, q);
                assert_eq!(h, pf_pkt_hash(af, proto, &b, &a, q, p));
                seen[i] |= h;
                // The key's matrix is invertible: another port, or one bit of an address the
                // family has, is always another hash, and what is not hashed changes none.
                let port = pf_pkt_hash(af, proto, &a, &b, p ^ 0x0100, q);
                assert_eq!(port != h, proto != ICMP6);
                for byte in 0..16 {
                    let mut c = a;
                    c.addr8[byte] ^= 0x10;
                    let bit = pf_pkt_hash(af, proto, &c, &b, p, q);
                    assert_eq!(bit != h, af == AF_INET6 || byte < 4, "byte {byte}");
                }
            }
            // The words hashed: IPv4's first alone, the ports for TCP and UDP alone.
            let v4 = stoeplitz_n32(a.addr32(0) ^ b.addr32(0));
            assert_eq!(pf_pkt_hash(AF_INET, ICMP, &a, &b, p, q), v4);
            let x = a.addr32(0) ^ b.addr32(0) ^ u32::from(p ^ q);
            assert_eq!(pf_pkt_hash(AF_INET, UDP, &a, &b, p, q), stoeplitz_n32(x));
        }
        assert!(seen.iter().all(|&h| h != 0), "{seen:x?}");
    }

    #[test]
    fn addresses_differ_within_their_family_s_words() {
        let a = PfAddr { addr8: A4 };
        let mut b = a;
        b.addr8[15] = 1;
        assert!(!pf_aneq(&a, &b, AF_INET));
        assert!(pf_aneq(&a, &b, AF_INET6));
        assert!(pf_aneq(&a, &PfAddr { addr8: B4 }, AF_INET));
        assert!(
            !pf_aneq(&a, &PfAddr { addr8: B4 }, 7),
            "no family, no difference"
        );
    }
}
/* </TESTS> */

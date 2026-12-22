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
 * Copyright (c) 2001 Jean-Jacques Bernard-Gundol (jj@wabbitt.org)
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *   notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *   notice, this list of conditions and the following disclaimer in the
 *   documentation and/or other materials provided with the distribution.
 * 3. The name of the author may not be used to endorse or promote products
 *   derived from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! IPComp (`netinet/ip_ipcomp.c`, RFC 3173): the transform [`IpcompXform`], which compresses
//! the payload of a packet to send and puts its header before it ([`ipcomp_header`]), and undoes
//! both for a received one; and IPComp's counters. What it shares with ESP and AH (the header's
//! removal, enc(4)'s copy, the crypto request) is `ip_esp.rs`'s.
//!
//! Upstream: sys/netinet/ip_ipcomp.h @ 3ce1f3f79392
//! Upstream: sys/netinet/ip_ipcomp.c @ 3ce1f3f79392
//! LZ: sys/netinet/ip_ipcomp.rs@e8249449d905
//!
//! The two C files carry the same licence, kept once above. Written beside `bsd`'s running copy
//! and not wired yet (N8.6c1): nothing calls it until N8.7's flip (`docs/SCAFFOLDING.md`);
//! differential tests in `bsd`'s `sys/bsd/netinet/ip_esp.rs` hold the two to the same results.
//!
//! ## Deviations
//! - enc(4) gets an outgoing packet on the interface of the SA's routing domain, as from ESP and
//!   AH; the C looks in domain 0 (`docs/OPENBSD_BUGS.md` row 751).
//! - An SA whose session the framework refused has no transform, so its end does not end session
//!   0 (row 754).
//! - The next protocol of a received packet is written back in a cluster of the packet's own
//!   (`m_copyback`, row 493), so here the write can find none: the packet is then dropped
//!   (`ipcomps_hdrops`). The C writes into the shared cluster, which cannot fail.
//! - `DPRINTF` (`option ENCDEBUG`, not in GENERIC) prints nothing here.
//! - Kept as the C has them, each peer or statistics visible: `ipcomps_wrap` counts a header
//!   there was no mbuf for (row 753); behind IPv6 extension headers the next protocol taken and
//!   replaced is the fixed header's (row 755); and a payload that compresses to between its
//!   length and 4 bytes less goes out compressed without the header that says so (row 756).
//!
//! ## Redesign
//! - The transform is an [`IpsecXform`]: it takes the packet and gives it back, and the caller
//!   goes on with it (the C ends in `ipsec_common_input_cb` or `ipsp_process_done`); a refusal
//!   is counted where it is found, and the packet dropped with its owner.
//! - The header is read with `m_copydata` wherever it lies: the C's `m_pullup` of the IP and
//!   IPComp headers, which could fail, is not needed. The packet's own protocol byte too.
//! - What the family of the SA's destination decides, the longest packet and the place of the
//!   protocol's byte, is looked up once; the C switches on it twice, the second time with an
//!   error that cannot be.
//! - `struct ipcomp` is the four bytes that go on the wire: the C fills the structure in the
//!   mbuf through `mtod`, LZ through a raw pointer.
//! - `ipcompcounters` is the per-CPU [`IPCOMPCOUNTERS`] (LZ: an array of atomics in
//!   `ipsec_input.rs`).

use core::mem::offset_of;
use core::sync::atomic::AtomicU64;

use hal::sync::netlock::{NetReader, NetWriter};
use hal::sync::percpu::Counters;
use sysdefs::base::errno::Errno;
use sysdefs::net::pfkeyv2::SADB_X_CALG_DEFLATE;
use sysdefs::net::socket::AF_INET;
use sysdefs::netinet::in_::IPPROTO_IPCOMP;
use sysdefs::netinet::ip::Ip;
use sysdefs::netinet::ip_ipcomp::{IPCOMP_HLENGTH, IpcompCounters, Ipcompstat};
use sysdefs::netinet::ip_ipsp::{TdbCounters, XF_IPCOMP};
use sysdefs::netinet::ip6::Ip6Hdr;

use crate::crypto::crypto::crypto_getreq;
use crate::crypto::cryptodev::{CRD_F_COMP, Cryptoini};
use crate::crypto::xform::comp_algo_deflate;
use crate::net::mbuf::{M_DONTWAIT, Mbuf, MbufBox, m_copyback, m_copydata};
use crate::netinet::ip_esp::{
    ipsec_crypt, ipsec_freesession, ipsec_makespace, ipsec_maxpacket, ipsec_newsession,
    ipsec_output_tap, ipsec_strip_header, ipsec_unshare,
};
use crate::netinet::ip_ipsp::{IpsecInit, IpsecXform, Tdb, TdbN, tdb_account_bytes, tdbstat_add};

/// `IPCOMPS_NCOUNTERS`: the number of IPComp's counters.
pub const IPCOMPS_NCOUNTERS: usize = IpcompCounters::IpcompsNcounters as usize;

/// The header's length, as a packet's lengths are counted.
const HLEN: i32 = IPCOMP_HLENGTH as i32;

/// Where the fixed header of each IP names the next protocol: `ip_p` and `ip6_nxt`.
const IP_P: i32 = offset_of!(Ip, ip_p) as i32;
const IP6_NXT: i32 = offset_of!(Ip6Hdr, ip6_nxt) as i32;

/// `XF_IPCOMP` of `xformsw`: the IP payload compression protocol.
pub struct IpcompXform;

/// `ipcompcounters`: IPComp's statistics, per CPU.
pub static IPCOMPCOUNTERS: Counters<IPCOMPS_NCOUNTERS> = Counters::new();

/// `ipcompstat_inc(c)`.
#[inline]
pub fn ipcompstat_inc(c: IpcompCounters) {
    IPCOMPCOUNTERS.inc(c as usize);
}

/// `ipcompstat_add(c, v)`.
#[inline]
pub fn ipcompstat_add(c: IpcompCounters, v: u64) {
    IPCOMPCOUNTERS.add(c as usize, v);
}

/// `m->m_pkthdr.len`.
fn plen(m: &Mbuf) -> i32 {
    m.m_pkthdr().len.get()
}

/// Counts the refusal of a received packet, which its owner drops.
fn drop_input(c: IpcompCounters) -> Option<MbufBox> {
    ipcompstat_inc(c);
    None
}

/// Counts the refusal of a packet to send, which its owner drops, for the caller's `e`.
fn drop_output(c: IpcompCounters, e: Errno) -> Errno {
    ipcompstat_inc(c);
    e
}

/// `ipcomp_init`: sets the SA up with a compression algorithm, deflate or none (`EINVAL`), and
/// its session. On an error the SA is as it was.
fn ipcomp_init(net: &mut NetWriter<'_>, tdb: &Tdb, ii: &IpsecInit<'_>) -> Result<(), Errno> {
    let tcomp = match ii.ii_compalg {
        SADB_X_CALG_DEFLATE => &comp_algo_deflate,
        _ => return Err(Errno::EINVAL),
    };

    // Initialize crypto session
    let sid = ipsec_newsession(&[Cryptoini::new(tcomp.type_, 0, &[])])?;
    let n = tdb.n.get_mut(net);
    n.tdb_xform = Some(&IpcompXform);
    n.tdb_compalgxform = Some(tcomp);
    n.tdb_cryptoid = AtomicU64::new(sid);
    Ok(())
}

/// Runs the SA's algorithm over all that follows the first `at` bytes of the packet `m`, whose
/// IP headers take `skip`, compressing with [`CRD_F_COMP`] in `flags`, and answers the length of
/// the result, which took the place of what it read. A failure is counted, and the packet's
/// owner drops it.
fn ipcomp_crypt(m: &mut Mbuf, n: &TdbN, skip: i32, at: i32, flags: i32) -> Result<i32, Errno> {
    let mut crp = crypto_getreq(1)
        .ok_or_else(|| drop_output(IpcompCounters::IpcompsCrypto, Errno::ENOBUFS))?;
    let len = plen(m) - at;
    // As the C counts it, for the driver's `cc_bytes` alone: all of a packet to send, the
    // payload of a received one.
    crp.crp_ilen = if flags & CRD_F_COMP != 0 {
        plen(m)
    } else {
        len
    };
    if let Some(d) = crp.desc_mut().first_mut() {
        d.crd_alg = n.tdb_compalgxform.map_or(0, |c| c.type_);
        d.crd_flags = flags;
        d.crd_skip = at;
        d.crd_len = len;
        d.crd_inject = skip;
    }
    ipsec_crypt(m, n, &mut crp)?;
    Ok(crp.crp_olen)
}

/// `ipcomp_input`: the packet `m` with its payload decompressed and without the IPComp header,
/// which follows the `skip` bytes of its IP headers; the byte at `protoff`, which named IPComp,
/// names the payload's protocol again. `None` when it is refused, counted and dropped.
fn ipcomp_input(
    mut m: MbufBox,
    tdb: &Tdb,
    skip: i32,
    protoff: i32,
    net: &NetReader<'_>,
) -> Option<MbufBox> {
    let clen = ipcomp_crypt(&mut m, tdb.n.get(net), skip, skip + HLEN, 0).ok()?;

    // update the counters: what counts is the payload decompressed
    let ibytes = u64::from((plen(&m) - (skip + HLEN)).unsigned_abs());
    tdbstat_add(tdb, TdbCounters::TdbIbytes, ibytes);
    ipcompstat_add(IpcompCounters::IpcompsIbytes, ibytes);
    tdb_account_bytes(net, tdb, ibytes).ok()?;

    // In case it's not done already, adjust the size of the mbuf chain
    m.m_pkthdr().len.set(clen + HLEN + skip);

    // Keep the next protocol field, and remove the IPCOMP header from the mbuf.
    let mut nproto = [0u8; 1];
    m_copydata(&m, skip, &mut nproto);
    if ipsec_strip_header(&mut m, skip, HLEN).is_err()
        || m_copyback(&mut m, protoff, &nproto, M_DONTWAIT).is_err()
    {
        return drop_input(IpcompCounters::IpcompsHdrops);
    }
    Some(m)
}

/// `ipcomp_output`: the payload of the packet `m`, which follows the `skip` bytes of its IP
/// headers, compressed behind an IPComp header; or the packet without one when that would make
/// it no shorter (`ipcomps_minlen`). The IP header's protocol then names IPComp. On an error the
/// packet is counted and dropped.
fn ipcomp_output(m: MbufBox, tdb: &Tdb, skip: i32, net: &NetReader<'_>) -> Result<MbufBox, Errno> {
    let n = tdb.n.get(net);
    ipsec_output_tap(net, tdb, &m, 0);
    ipcompstat_inc(IpcompCounters::IpcompsOutput);

    // Check for the family's maximum packet size violations. Since compression is going to
    // reduce the size, no need to worry
    let af = n.tdb_dst.sa_family();
    let maxpacket = ipsec_maxpacket(af)
        .ok_or_else(|| drop_output(IpcompCounters::IpcompsNopf, Errno::EPFNOSUPPORT))?;
    if plen(&m) + HLEN > maxpacket {
        return Err(drop_output(IpcompCounters::IpcompsToobig, Errno::EMSGSIZE));
    }

    // Update the counters
    let rlen = plen(&m) - skip;
    let bytes = u64::from(rlen.unsigned_abs());
    ipcompstat_add(IpcompCounters::IpcompsObytes, bytes);
    tdb_account_bytes(net, tdb, bytes)?;

    let mut m = ipsec_unshare(m)
        .ok_or_else(|| drop_output(IpcompCounters::IpcompsHdrops, Errno::ENOBUFS))?;
    let olen = ipcomp_crypt(&mut m, n, skip, skip, CRD_F_COMP)?;
    if rlen <= olen + HLEN {
        // Compression was useless, we have lost time.
        ipcompstat_inc(IpcompCounters::IpcompsMinlen); // misnomer, but like to count
        return Ok(m);
    }

    // The next protocol moves from the IP header to the IPCOMP header.
    let nxt = if af == AF_INET { IP_P } else { IP6_NXT };
    let mut nh = [0u8; 1];
    m_copydata(&m, nxt, &mut nh);
    let no_space = || drop_output(IpcompCounters::IpcompsWrap, Errno::ENOBUFS);
    ipsec_makespace(&mut m, skip, HLEN)
        .ok_or_else(no_space)?
        .copy_from_slice(&ipcomp_header(nh[0], n.tdb_spi));
    m_copyback(&mut m, nxt, &[IPPROTO_IPCOMP as u8], M_DONTWAIT).map_err(|_| no_space())?;
    Ok(m)
}

impl IpsecXform for IpcompXform {
    fn xf_type(&self) -> u16 {
        XF_IPCOMP
    }

    fn init(&self, net: &mut NetWriter<'_>, tdb: &Tdb, ii: &IpsecInit<'_>) -> Result<(), Errno> {
        ipcomp_init(net, tdb, ii)
    }

    /// `ipcomp_zeroize`: used when IPCA is deleted.
    fn zeroize(&self, n: &mut TdbN) -> Result<(), Errno> {
        ipsec_freesession(n)
    }

    fn input(
        &self,
        m: MbufBox,
        tdb: &Tdb,
        skip: i32,
        protoff: i32,
        net: &NetReader<'_>,
    ) -> Option<MbufBox> {
        ipcomp_input(m, tdb, skip, protoff, net)
    }

    /// The byte that names the payload's protocol is the IP header's own, not the one at
    /// `protoff` (`docs/OPENBSD_BUGS.md` row 755).
    fn output(
        &self,
        m: MbufBox,
        tdb: &Tdb,
        skip: i32,
        _protoff: i32,
        net: &NetReader<'_>,
    ) -> Result<MbufBox, Errno> {
        ipcomp_output(m, tdb, skip, net)
    }
}

/// The IPComp header of a packet whose payload was the protocol `nh`: `nh`, a zero of flags and
/// the 16-bit CPI, which is the low half of the SA's `spi` (network order, as `tdb_spi`).
pub const fn ipcomp_header(nh: u8, spi: u32) -> [u8; IPCOMP_HLENGTH] {
    let [_, _, hi, lo] = spi.to_ne_bytes();
    [nh, 0, hi, lo]
}

// The counters are the structure's words, in its order.
const _: () = assert!(size_of::<Ipcompstat>() == IPCOMPS_NCOUNTERS * size_of::<u64>());
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The header; and the whole transform: what compresses, what does not and what the C sends
    // in between (row 756), what is refused and what a refusal leaves, `init`, enc(4)'s copy.
    // `bsd`'s `sys/bsd/netinet/ip_esp.rs` compares both directions with the running one.

    use core::sync::atomic::Ordering;
    use std::vec::Vec;
    use std::{assert, assert_eq, assert_ne, vec};

    use ::crypto::base::testutil::XorShift;
    use hal::mem::pool::PoolArc;
    use sysdefs::net::pfkeyv2::{SADB_EXT_LIFETIME_HARD, SADB_EXT_LIFETIME_SOFT, SADB_X_CALG_OUI};
    use sysdefs::netinet::ip_ipsp::{
        IpsecCounters, SockaddrUnion, TDBF_BYTES, TDBF_DELETED, TDBF_SOFT_BYTES,
    };

    use super::*;
    use crate::crypto::crypto::{crypto_freesession, crypto_unregister};
    use crate::crypto::cryptodev::CRYPTO_DEFLATE_COMP;
    use crate::net::mbuf::tests::{all_back, contents, packet, pattern};
    use crate::net::mbuf::{M_COPYALL, MAXMCLBYTES, MHLEN, m_copym};
    use crate::netinet::ip_esp::testxform::{chain, counted, enc_tapped, net, setup, shared, su6};
    use crate::netinet::ip_ipsp::testipsec::{expired, put, sa, su};
    use crate::netinet::ip_ipsp::{IPSEC_COUNTERS, tdb_alloc, tdb_init};
    use crate::testutil::{fail_pool, fail_pool_after};

    /// The CPI is its low half.
    const SPI: u32 = 0x1234;
    const HDROPS: usize = IpcompCounters::IpcompsHdrops as usize;
    const NOPF: usize = IpcompCounters::IpcompsNopf as usize;
    const WRAP: usize = IpcompCounters::IpcompsWrap as usize;
    const OUTPUT: usize = IpcompCounters::IpcompsOutput as usize;
    const IBYTES: usize = IpcompCounters::IpcompsIbytes as usize;
    const OBYTES: usize = IpcompCounters::IpcompsObytes as usize;
    const TOOBIG: usize = IpcompCounters::IpcompsToobig as usize;
    const CRYPTO: usize = IpcompCounters::IpcompsCrypto as usize;
    const MINLEN: usize = IpcompCounters::IpcompsMinlen as usize;
    const NOXFORM: usize = IpsecCounters::IpsecNoxform as usize;

    /// The SA `tdb` set up with the algorithm `alg`.
    fn init(tdb: &Tdb, alg: u8) -> Result<(), Errno> {
        let ii = IpsecInit {
            ii_compalg: alg,
            ..IpsecInit::default()
        };
        net(|net| tdb_init(net, tdb, XF_IPCOMP, &ii))
    }

    /// A deflate SA to `dst` on no table.
    fn comp(dst: SockaddrUnion) -> PoolArc<Tdb> {
        let tdb = net(|net| sa(net, SPI, su(1), dst, IPPROTO_IPCOMP));
        assert_eq!(init(&tdb, SADB_X_CALG_DEFLATE), Ok(()));
        tdb
    }

    /// Where a header of `skip` bytes, IPv4's or IPv6's, names the next protocol.
    fn protoff(skip: i32) -> i32 {
        if skip == 40 { 6 } else { 9 }
    }

    fn send(tdb: &Tdb, m: MbufBox, skip: i32) -> Result<MbufBox, Errno> {
        shared(|net| IpcompXform.output(m, tdb, skip, protoff(skip), net))
    }

    fn receive(tdb: &Tdb, m: MbufBox, skip: i32) -> Option<MbufBox> {
        shared(|net| IpcompXform.input(m, tdb, skip, protoff(skip), net))
    }

    /// `len` bytes that compress well.
    fn text(len: usize) -> Vec<u8> {
        b"the quick brown fox jumps over IPsec; "
            .iter()
            .copied()
            .cycle()
            .take(len)
            .collect()
    }

    fn deflate(data: &[u8]) -> Vec<u8> {
        (comp_algo_deflate.compress)(data)
            .expect("compressed")
            .to_vec()
    }

    #[test]
    fn the_header_carries_the_low_half_of_the_spi() {
        for (nh, spi, want) in [
            (4u8, 0x0000_1234u32, [4u8, 0, 0x12, 0x34]),
            (6, 0x0000_00ff, [6, 0, 0, 0xff]),
            (41, 0xdead_beef, [41, 0, 0xbe, 0xef]),
            // CPI 2, the well-known one of deflate.
            (17, 2, [17, 0, 0, 2]),
        ] {
            assert_eq!(ipcomp_header(nh, spi.to_be()), want);
        }
    }

    #[test]
    fn the_counters_index_the_structure_in_the_c_order() {
        let _t = setup();
        assert_eq!(IPCOMPS_NCOUNTERS, 17);
        let ((), moved) = counted(&IPCOMPCOUNTERS, || {
            ipcompstat_inc(IpcompCounters::IpcompsMinlen);
            ipcompstat_add(IpcompCounters::IpcompsObytes, 1400);
        });
        assert_eq!(moved, [(11, 1400), (15, 1)]);
    }

    #[test]
    fn a_payload_that_compresses_goes_out_smaller_and_comes_back() {
        let _t = setup();
        let mut rng = XorShift::new(3);
        for (skip, dst) in [(20usize, su(2)), (40, su6(2))] {
            let (tx, rx) = (comp(dst), comp(dst));
            for len in [90usize, 100, 1000, 1480, 5000, 65_000] {
                let mut clear = pattern(skip);
                clear.extend(text(len));
                let pieces = if len < 10_000 {
                    rng.split(&clear)
                } else {
                    vec![&clear[..skip], &clear[skip..30_000], &clear[30_000..]]
                };
                let (sealed, moved) =
                    counted(&IPCOMPCOUNTERS, || send(&tx, chain(&pieces), skip as i32));
                let sealed = contents(&sealed.expect("sent"));
                assert_eq!(moved, [(OUTPUT, 1), (OBYTES, len as u64)]);

                // The IP header names IPComp, IPComp's the payload.
                let nxt = protoff(skip as i32) as usize;
                let mut want = clear[..skip].to_vec();
                want[nxt] = 108;
                want.extend([clear[nxt], 0, 0x12, 0x34]);
                want.extend(deflate(&clear[skip..]));
                assert!(sealed == want, "{len} bytes");
                assert!(sealed.len() < clear.len());

                let pieces = rng.split(&sealed);
                let (got, moved) = counted(&IPCOMPCOUNTERS, || {
                    receive(&rx, chain(&pieces), skip as i32)
                });
                let got = got.expect("received");
                assert!(contents(&got) == clear, "{len} bytes");
                assert_eq!(plen(&got) as usize, clear.len());
                assert_eq!(moved, [(IBYTES, len as u64)], "decompressed");
            }
            let bytes = tx.tdb_cur_bytes.load(Ordering::Relaxed);
            assert_eq!(rx.tdb_cur_bytes.load(Ordering::Relaxed), bytes);
            assert_eq!(rx.counter(TdbCounters::TdbIbytes), bytes);
        }
        all_back();
    }

    #[test]
    fn a_payload_that_does_not_compress_goes_out_as_it_is() {
        let _t = setup();
        let mut rng = XorShift::new(4);
        let tdb = comp(su(2));
        for len in [0usize, 1, 4, 5, 20, 100, 1400] {
            let clear = [pattern(20), rng.bytes(len)].concat();
            let m = chain(&rng.split(&clear));
            let (got, moved) = counted(&IPCOMPCOUNTERS, || send(&tdb, m, 20));
            if len == 0 {
                // Nothing to compress: the framework refuses, as in the C.
                assert!(got.is_err());
                continue;
            }
            assert!(deflate(&clear[20..]).len() > len, "it grows");
            assert_eq!(contents(&got.expect("sent")), clear);
            assert_eq!(moved, [(OUTPUT, 1), (OBYTES, len as u64), (MINLEN, 1)]);
        }
        all_back();
    }

    /// Row 756 of `docs/OPENBSD_BUGS.md`, kept as the C has it: a payload that compresses to
    /// its own length or up to 4 bytes less has already been replaced when the header is found
    /// not to pay, and goes out compressed under the name of its protocol.
    #[test]
    fn a_payload_that_saves_no_more_than_the_header_goes_out_wrong() {
        let _t = setup();
        let mut rng = XorShift::new(5);
        let tdb = comp(su(2));
        let mut saved = [0u32; 7];
        for run in 0..40usize {
            for noise in [40usize, 60, 100] {
                let payload = [rng.bytes(noise), vec![7; run]].concat();
                let clear = [pattern(20), payload.clone()].concat();
                let small = deflate(&payload);
                let Some(less) = payload.len().checked_sub(small.len()) else {
                    continue;
                };
                saved[less.min(6)] += 1;
                let (got, moved) = counted(&IPCOMPCOUNTERS, || send(&tdb, chain(&[&clear]), 20));
                let got = contents(&got.expect("sent"));
                if less <= 4 {
                    assert_eq!(got, [&clear[..20], &small].concat());
                    assert_eq!(moved.last(), Some(&(MINLEN, 1)));
                } else {
                    assert_eq!(got[9], 108);
                    assert_eq!(got[24..], small);
                }
            }
        }
        assert!(
            saved[..5].iter().sum::<u32>() > 0 && saved[6] > 0,
            "{saved:?}"
        );
        all_back();
    }

    /// Row 755, kept too: behind an IPv6 extension header the protocol taken is the one of the
    /// fixed header, which then names IPComp where the extension header was. A received packet
    /// is put right at `protoff`, wherever it is.
    #[test]
    fn behind_an_extension_header_the_fixed_header_names_ipcomp() {
        let _t = setup();
        let (tx, rx) = (comp(su6(2)), comp(su6(2)));
        let mut clear = pattern(48);
        clear.extend(text(500));
        // The extension header's first byte, at 40, names the payload.
        let out = |m| shared(|net| IpcompXform.output(m, &tx, 48, 40, net));
        let sealed = contents(&out(chain(&[&clear])).expect("sent"));
        assert_eq!((sealed[6], sealed[40]), (108, clear[40]));
        assert_eq!(sealed[48..52], [clear[6], 0, 0x12, 0x34]);

        let mut wire = clear[..48].to_vec();
        wire[40] = 108;
        wire.extend([17, 0, 0x12, 0x34]);
        wire.extend(deflate(&clear[48..]));
        let input = |m| shared(|net| IpcompXform.input(m, &rx, 48, 40, net));
        let got = contents(&input(chain(&[&wire])).expect("received"));
        clear[40] = 17;
        assert_eq!(got, clear);
        all_back();
    }

    /// A stream cut short, changed in any byte, or that grows past the largest cluster: dropped
    /// and counted, or some bytes delivered; never more than a packet holds.
    #[test]
    fn a_stream_that_makes_no_sense_is_dropped() {
        let _t = setup();
        let rx = comp(su(2));
        let mut wire = pattern(20);
        wire[9] = 108;
        wire.extend([17, 0, 0x12, 0x34]);
        wire.extend(deflate(&[text(300), pattern(100)].concat()));
        let try_it = |bytes: &[u8]| {
            let before = rx.tdb_cur_bytes.load(Ordering::Relaxed);
            let m = chain(&[&bytes[..bytes.len().min(30)], &bytes[bytes.len().min(30)..]]);
            let mut moved = Vec::new();
            let (got, noxform) = counted(&IPSEC_COUNTERS, || {
                let (got, m) = counted(&IPCOMPCOUNTERS, || receive(&rx, m, 20));
                moved = m;
                got
            });
            let counted = rx.tdb_cur_bytes.load(Ordering::Relaxed) - before;
            match got {
                Some(m) => {
                    let len = plen(&m) as u64 - 20;
                    assert!(moved == [(IBYTES, len)] && noxform.is_empty() && counted == len);
                    true
                }
                None => {
                    assert!(moved.is_empty() && noxform == [(NOXFORM, 1)] && counted == 0);
                    false
                }
            }
        };
        assert!(try_it(&wire));
        for len in 20..wire.len() {
            assert!(!try_it(&wire[..len]), "cut to {len}");
        }
        let mut dropped = 0;
        for bit in 24 * 8..wire.len() * 8 {
            let mut bad = wire.clone();
            bad[bit / 8] ^= 1 << (bit % 8);
            dropped += u32::from(!try_it(&bad));
        }
        assert!(dropped > 0);

        // As much as a cluster holds comes in, a byte more does not.
        for (len, good) in [
            (MAXMCLBYTES, true),
            (MAXMCLBYTES + 1, false),
            (1 << 20, false),
        ] {
            let bomb = [&wire[..24], &deflate(&vec![0; len])].concat();
            assert_eq!(try_it(&bomb), good, "{len} bytes");
        }
        all_back();
    }

    #[test]
    fn a_packet_too_big_for_its_family_is_refused() {
        let _t = setup();
        for (skip, dst) in [(20usize, su(2)), (40, su6(2))] {
            let tdb = comp(dst);
            // The header is counted, though it may not be needed.
            for (len, good) in [(65_531 - skip, true), (65_532 - skip, false)] {
                let clear = [pattern(skip), text(len)].concat();
                let m = chain(&[&clear[..40_000], &clear[40_000..]]);
                let (got, moved) = counted(&IPCOMPCOUNTERS, || send(&tdb, m, skip as i32));
                if good {
                    assert!(got.is_ok());
                } else {
                    assert_eq!(got.err(), Some(Errno::EMSGSIZE));
                    assert_eq!(moved, [(OUTPUT, 1), (TOOBIG, 1)]);
                }
            }
        }
        let tdb = comp(SockaddrUnion::new());
        let (got, moved) = counted(&IPCOMPCOUNTERS, || send(&tdb, packet(&[60]), 20));
        assert_eq!(got.err(), Some(Errno::EPFNOSUPPORT));
        assert_eq!(moved, [(NOPF, 1), (OUTPUT, 1)]);
        assert_eq!(tdb.tdb_cur_bytes.load(Ordering::Relaxed), 0);
        all_back();
    }

    #[test]
    fn the_byte_lifetime_counts_the_payload_as_it_was() {
        let _t = setup();
        let clear = [pattern(20), text(1000)].concat();
        let sealed = contents(&send(&comp(su(2)), chain(&[&clear]), 20).expect("sent"));
        let limited = || {
            let tdb = net(|net| {
                let tdb = put(net, SPI, 1, 2, IPPROTO_IPCOMP);
                let n = tdb.n.get_mut(net);
                (n.tdb_soft_bytes, n.tdb_exp_bytes) = (1000, 2000);
                tdb.lock().set_flags(TDBF_BYTES | TDBF_SOFT_BYTES);
                tdb
            });
            init(&tdb, SADB_X_CALG_DEFLATE).expect("set up");
            tdb
        };
        expired();
        let (tx, rx) = (limited(), limited());
        assert!(receive(&rx, chain(&[&sealed]), 20).is_some());
        assert_eq!(expired(), [(SPI, SADB_EXT_LIFETIME_SOFT)]);
        assert!(receive(&rx, chain(&[&sealed]), 20).is_none());
        assert_eq!(expired(), [(SPI, SADB_EXT_LIFETIME_HARD)]);
        assert!(rx.has_flags(TDBF_DELETED) && !tx.has_flags(TDBF_DELETED));

        assert!(send(&tx, chain(&[&clear]), 20).is_ok());
        assert_eq!(expired(), [(SPI, SADB_EXT_LIFETIME_SOFT)]);
        let (got, moved) = counted(&IPCOMPCOUNTERS, || send(&tx, chain(&[&clear]), 20));
        assert_eq!(got.err(), Some(Errno::EINVAL));
        assert_eq!(moved, [(OUTPUT, 1), (OBYTES, 1000)]);
        assert_eq!(expired(), [(SPI, SADB_EXT_LIFETIME_HARD)]);
        drop((tx, rx));
        all_back();
    }

    /// Every item of every pool a packet takes, refused in turn, both ways, its cluster shared:
    /// the packet is dropped and counted once, nothing leaks, and the other holder keeps its
    /// bytes. A header there is no mbuf for counts as `ipcomps_wrap` (row 753).
    #[test]
    fn without_memory_the_packet_is_dropped() {
        let _t = setup();
        let tdb = comp(su(2));
        // What does not compress comes first and is longer than an mbuf, so that one that is
        // full stays full, and the header needs another.
        let noise = XorShift::new(6).bytes(400);
        let clear = [pattern(20), noise, text(1000)].concat();
        let sealed = contents(&send(&tdb, chain(&[&clear]), 20).expect("sent"));
        let mut seen = [0u32; IPCOMPS_NCOUNTERS];
        for (sending, lens) in [
            (true, &[1420usize][..]),
            (true, &[20, 1400]),
            (true, &[20, 100, 1300]),
            (true, &[MHLEN, 1420 - MHLEN]),
            (false, &[0]),
        ] {
            let (from, to) = if sending {
                (&clear, &sealed)
            } else {
                (&sealed, &clear)
            };
            for pool in ["mbufpl", "mcl2k", "cryptop"] {
                for share in [false, true] {
                    let mut refused = 0;
                    loop {
                        let mut at = 0;
                        let mut pieces = Vec::new();
                        for len in lens {
                            let end = if *len == 0 { from.len() } else { at + len };
                            pieces.push(&from[at..end]);
                            at = end;
                        }
                        let mut m = chain(&pieces);
                        let other =
                            share.then(|| m_copym(&mut m, 0, M_COPYALL, M_DONTWAIT).unwrap());
                        fail_pool_after(pool, refused, 1);
                        let mut moved = Vec::new();
                        let (got, noxform) = counted(&IPSEC_COUNTERS, || {
                            let (got, c) = counted(&IPCOMPCOUNTERS, || {
                                if sending {
                                    send(&tdb, m, 20).ok()
                                } else {
                                    receive(&tdb, m, 20)
                                }
                            });
                            moved = c;
                            got
                        });
                        fail_pool(pool, 0);
                        if let Some(other) = &other {
                            assert!(contents(other) == *from, "the other holder's bytes");
                        }
                        drop(other);
                        if let Some(m) = got {
                            assert!(contents(&m) == *to);
                            break;
                        }
                        let why: Vec<_> = moved
                            .iter()
                            .filter(|(c, _)| [HDROPS, CRYPTO, WRAP].contains(c))
                            .collect();
                        assert_eq!(why.len() + noxform.len(), 1, "{pool} {refused}: {moved:?}");
                        why.iter().for_each(|(c, _)| seen[*c] += 1);
                        all_back();
                        refused += 1;
                    }
                }
            }
        }
        assert!(
            seen[HDROPS] > 0 && seen[CRYPTO] > 0 && seen[WRAP] > 0,
            "{seen:?}"
        );
        all_back();
    }

    /// U2, row 751 of `docs/OPENBSD_BUGS.md`: enc(4) is the one of the SA's routing domain.
    #[test]
    fn enc_shows_the_packet_in_the_sa_s_domain() {
        let t = setup();
        let (enc0, tap) = enc_tapped(&t, 0);
        let clear = [pattern(20), text(200)].concat();
        drop(send(&comp(su(2)), chain(&[&clear]), 20).expect("sent"));
        let mut want = vec![0, 0, 0, 2, 0, 0, 0x12, 0x34, 0, 0, 0, 0];
        want.extend(&clear);
        assert_eq!(tap.packets(), [want], "in the clear, no protection claimed");
        assert_eq!(enc0.if_opackets().get(), 1);

        // An SA of domain 1, which has no enc(4).
        let other = net(|net| {
            let tdb = tdb_alloc(1);
            let n = tdb.n.get_mut(net);
            (n.tdb_spi, n.tdb_dst) = (SPI.to_be(), su(2));
            tdb
        });
        assert_eq!(init(&other, SADB_X_CALG_DEFLATE), Ok(()));
        drop(send(&other, chain(&[&clear]), 20).expect("sent"));
        assert!(tap.packets().is_empty());
        assert_eq!(enc0.if_opackets().get(), 1);
        drop(tap);
        all_back();
    }

    #[test]
    fn init_takes_deflate_alone_and_the_session_ends_with_the_sa() {
        let _t = setup();
        for alg in 0..=u8::MAX {
            let tdb = net(|net| sa(net, SPI, su(1), su(2), IPPROTO_IPCOMP));
            let good = alg == SADB_X_CALG_DEFLATE;
            assert_eq!(
                init(&tdb, alg),
                if good { Ok(()) } else { Err(Errno::EINVAL) }
            );
            shared(|net| assert_eq!(tdb.n.get(net).tdb_xform.is_some(), good));
        }
        assert_ne!(SADB_X_CALG_OUI, SADB_X_CALG_DEFLATE);

        let tdb = comp(su(2));
        let sid = shared(|net| tdb.n.get(net).tdb_cryptoid.load(Ordering::Relaxed));
        assert_ne!(sid, 0);
        drop(tdb);
        assert_eq!(crypto_freesession(sid), Err(Errno::EINVAL), "ended");

        // Row 754: no session, no transform to end one.
        assert_eq!(crypto_unregister(0, CRYPTO_DEFLATE_COMP), Ok(()));
        let tdb = net(|net| sa(net, SPI, su(1), su(2), IPPROTO_IPCOMP));
        assert_eq!(init(&tdb, SADB_X_CALG_DEFLATE), Err(Errno::EINVAL));
        shared(|net| {
            let n = tdb.n.get(net);
            assert!(n.tdb_xform.is_none() && n.tdb_compalgxform.is_none());
        });
    }

    /// A session the framework does not have any more: `ipsec_noxform`, both ways.
    #[test]
    fn a_request_that_fails_drops_the_packet() {
        let _t = setup();
        let tdb = comp(su(2));
        let clear = [pattern(20), text(200)].concat();
        let sealed = send(&tdb, chain(&[&clear]), 20).expect("sent");
        let sid = shared(|net| tdb.n.get(net).tdb_cryptoid.load(Ordering::Relaxed));
        assert_eq!(crypto_freesession(sid), Ok(()));
        let bytes = tdb.tdb_cur_bytes.load(Ordering::Relaxed);
        let (got, moved) = counted(&IPSEC_COUNTERS, || receive(&tdb, sealed, 20));
        assert!(got.is_none() && moved == [(NOXFORM, 1)]);
        assert_eq!(tdb.tdb_cur_bytes.load(Ordering::Relaxed), bytes);
        let m = chain(&[&clear]);
        let (got, moved) = counted(&IPSEC_COUNTERS, || send(&tdb, m, 20));
        assert_eq!(got.err(), Some(Errno::ENOENT));
        assert_eq!(moved, [(NOXFORM, 1)]);
        all_back();
    }
}
/* </TESTS> */

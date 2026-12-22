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
 * Angelos D. Keromytis (kermit@csd.uch.gr) and
 * Niels Provos (provos@physnet.uni-hamburg.de).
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
 * Additional features in 1999 by Angelos D. Keromytis.
 *
 * Copyright (C) 1995, 1996, 1997, 1998, 1999 John Ioannidis,
 * Angelos D. Keromytis and Niels Provos.
 * Copyright (c) 2001 Angelos D. Keromytis.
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
 * Angelos D. Keromytis (kermit@csd.uch.gr) and
 * Niels Provos (provos@physnet.uni-hamburg.de).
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
 * Copyright (c) 2001 Angelos D. Keromytis.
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
//! The parts of AH that read no security association (`netinet/ip_ah.c`, RFC 4302): the
//! headers of a packet as its authenticator covers them, their mutable fields and options
//! zeroed ([`ah_massage_headers`]), and AH's counters. The transform itself is N8.6c1c's.
//!
//! Upstream: sys/netinet/ip_ah.h @ 3ce1f3f79392
//! Upstream: sys/netinet/ip_ah.c @ 3ce1f3f79392
//! LZ: sys/netinet/ip_ah.rs@e8249449d905
//!
//! Written beside `bsd`'s running copy and not wired yet (N8.6c1a): nothing calls it until
//! N8.7's flip (`docs/SCAFFOLDING.md`); a differential test in `bsd`'s
//! `sys/bsd/netinet/ip_ah.rs` holds the two to the same packets.
//!
//! ## Deviations
//! - The length of an IPv4 option is checked against the header before the option is read or
//!   zeroed. The C (`ip_ah.c:297-322`) zeroes it, and takes the last address of a source
//!   route from it, before the check that then drops the packet (`docs/OPENBSD_BUGS.md` row
//!   560). The verdicts are the C's.
//! - The addresses that a type 0 routing header has left on output must lie inside that
//!   header, else the packet is dropped as for any other malformed header; with none left the
//!   header is final already and nothing changes. The C trusts `ip6r0_segleft` (row 483).
//! - The headers are written in place only in a cluster of the packet's own: a shared one is
//!   copied first (`m_writable`, row 562), which can fail with `ENOBUFS`.
//! - A length that no caller passes (`skip` shorter than the IP header, or longer than the
//!   packet) drops the packet instead of touching what is not a header.
//! - `DPRINTF` (`option ENCDEBUG`, not in GENERIC) prints nothing here.
//! - Kept as the C: the options kept are the five it names, the rest of an IPv4 header after an
//!   end-of-list option is covered as it is, and so is a routing header on input, whose length
//!   is not checked.
//!
//! ## Redesign
//! - `ah_massage_headers` takes the packet and gives it back, or drops it with the error (the
//!   C's `struct mbuf **`), and counts `ahs_hdrops` in one place, for every failure as the C.
//!   Its unused `alg` argument is gone.
//! - The work is two functions over the headers' bytes, [`massage_ip4`] and [`massage_ip6`],
//!   with no mbuf in them. The walks step over what is left of the headers, so an index past
//!   them has no form; the C's three copies of the length test are one.
//! - The IPv6 headers are changed where they are when the first mbuf holds them all, and
//!   otherwise in one `M_XDATA` copy, the IPv6 header included, written back once (the C and LZ
//!   write that header back on its own, twice with a routing header).
//! - LZ's `unsafe` slices of the mbuf are `m_writable`'s.
//! - `ahcounters` is the per-CPU [`AHCOUNTERS`] (LZ: an array of atomics in
//!   `ipsec_input.rs`).
//! - No key and no plaintext passes here: the headers are the packet's in clear.

use core::mem::{offset_of, take};

use hal::mem::malloc::{M_NOWAIT, MArray};
use hal::mem::pod;
use hal::sync::percpu::Counters;

use sysdefs::base::errno::Errno;
use sysdefs::base::types::SaFamily;
use sysdefs::net::socket::{AF_INET, AF_INET6};
use sysdefs::netinet::in_::{IPPROTO_DSTOPTS, IPPROTO_HOPOPTS, IPPROTO_ROUTING};
use sysdefs::netinet::ip::{
    IPOPT_EOL, IPOPT_LSRR, IPOPT_NOP, IPOPT_RA, IPOPT_SECURITY, IPOPT_SSRR, Ip,
};
use sysdefs::netinet::ip_ah::{Ahstat, AhstatCounters};
use sysdefs::netinet::ip6::{IP6OPT_MUTABLE, IP6OPT_PAD1, IPV6_VERSION, Ip6Ext, Ip6Hdr, Ip6Rthdr0};
use sysdefs::netinet6::in6::{IPV6_RTHDR_TYPE_0, In6Addr, in6_is_scope_embed};

use crate::net::mbuf::{M_DONTWAIT, MbufBox, m_copyback, m_copydata, m_pullup, m_writable};

/// `M_XDATA`: IPsec data (`malloc.h`).
const M_XDATA: i32 = 76;

/// `AHS_NCOUNTERS`: the number of AH's counters.
pub const AHS_NCOUNTERS: usize = AhstatCounters::AhsNcounters as usize;

/// Extended security, an IPv4 option that no router changes (RFC 1108).
const IPOPT_ESEC: u8 = 0x85;
/// Commercial security, likewise.
const IPOPT_CIPSO: u8 = 0x86;
/// The sender directed multi-destination delivery of RFC 1770, likewise.
const IPOPT_SDMDD: u8 = 0x95;

/// `ahcounters`: AH's statistics, per CPU.
pub static AHCOUNTERS: Counters<AHS_NCOUNTERS> = Counters::new();

/// `ahstat_inc(c)`.
#[inline]
pub fn ahstat_inc(c: AhstatCounters) {
    AHCOUNTERS.inc(c as usize);
}

/// `ahstat_add(c, v)`.
#[inline]
pub fn ahstat_add(c: AhstatCounters, v: u64) {
    AHCOUNTERS.add(c as usize, v);
}

/// Puts the first `skip` bytes of `m`, the headers before AH's, in the form its authenticator
/// is computed over: what changes on the way zeroed and, with `out`, a source route as the
/// final destination will see it. A packet of another family is given back as it is.
///
/// On an error the packet is gone and `ahs_hdrops` counted: `EINVAL` for headers that are not
/// well formed, `EMSGSIZE` for a jumbogram, `ENOBUFS` without memory.
pub fn ah_massage_headers(
    m: MbufBox,
    af: SaFamily,
    skip: i32,
    out: bool,
) -> Result<MbufBox, Errno> {
    let r = match af {
        AF_INET => massage_packet4(m, skip, out),
        AF_INET6 => massage_packet6(m, skip, out),
        _ => Ok(m),
    };
    if r.is_err() {
        ahstat_inc(AhstatCounters::AhsHdrops);
    }
    r
}

/// The IPv4 half: the header and its options made contiguous, which is the least painful way
/// of dealing with them.
fn massage_packet4(m: MbufBox, skip: i32, out: bool) -> Result<MbufBox, Errno> {
    let len = usize::try_from(skip).map_err(|_| Errno::EINVAL)?;
    let mut m = m_pullup(m, skip).ok_or(Errno::ENOBUFS)?;
    let data = m_writable(&mut m, M_DONTWAIT).ok_or(Errno::ENOBUFS)?;
    massage_ip4(data.get_mut(..len).ok_or(Errno::EINVAL)?, out)?;
    Ok(m)
}

/// The IPv6 half: the headers changed in the first mbuf when they are all there, else in a copy.
fn massage_packet6(mut m: MbufBox, skip: i32, out: bool) -> Result<MbufBox, Errno> {
    let len = usize::try_from(skip).map_err(|_| Errno::EINVAL)?;
    if skip > m.m_pkthdr().len.get() {
        return Err(Errno::EINVAL);
    }
    if m.m_len().get() as usize >= len {
        let data = m_writable(&mut m, M_DONTWAIT).ok_or(Errno::ENOBUFS)?;
        massage_ip6(&mut data[..len], out)?;
    } else {
        // `skip` is the sender's: never on the stack.
        let mut h = MArray::new(M_XDATA, M_NOWAIT, len, |_| 0u8).ok_or(Errno::ENOBUFS)?;
        m_copydata(&m, 0, &mut h);
        massage_ip6(&mut h, out)?;
        m_copyback(&mut m, 0, &h, M_NOWAIT)?;
    }
    Ok(m)
}

/// The IPv4 header and options `h`.
fn massage_ip4(h: &mut [u8], out: bool) -> Result<(), Errno> {
    let (ip, mut opts) = h
        .split_at_mut_checked(size_of::<Ip>())
        .ok_or(Errno::EINVAL)?;

    // Fix the IP header
    ip[offset_of!(Ip, ip_tos)] = 0;
    ip[offset_of!(Ip, ip_ttl)] = 0;
    ip[offset_of!(Ip, ip_sum)..][..2].fill(0);
    ip[offset_of!(Ip, ip_off)..][..2].fill(0);

    while let Some(&opt) = opts.first() {
        let olen = match opt {
            IPOPT_EOL => break,
            IPOPT_NOP => 1,
            // Type, length (of the two as well), data.
            _ => match opts.get(1) {
                Some(&olen) if olen >= 2 => usize::from(olen),
                _ => return Err(Errno::EINVAL),
            },
        };
        let (this, rest) = take(&mut opts)
            .split_at_mut_checked(olen)
            .ok_or(Errno::EINVAL)?;
        match opt {
            IPOPT_NOP | IPOPT_SECURITY | IPOPT_ESEC | IPOPT_CIPSO | IPOPT_RA | IPOPT_SDMDD => {}
            _ => {
                // On output, the destination of a source route is the last address in the
                // option: that is what the destination's IP header will look like.
                if out
                    && matches!(opt, IPOPT_LSRR | IPOPT_SSRR)
                    && olen >= 2 + 4
                    && let Some(last) = this.last_chunk::<4>()
                {
                    ip[offset_of!(Ip, ip_dst)..][..4].copy_from_slice(last);
                }
                // Zeroize all other options.
                this.fill(0);
            }
        }
        opts = rest;
    }
    Ok(())
}

/// The IPv6 header and the extension headers `h`.
fn massage_ip6(h: &mut [u8], out: bool) -> Result<(), Errno> {
    let (hdr, mut exts) = h
        .split_at_mut_checked(size_of::<Ip6Hdr>())
        .ok_or(Errno::EINVAL)?;
    let mut ip6: Ip6Hdr = pod::at(hdr, 0).ok_or(Errno::EINVAL)?;

    // We don't do IPv6 Jumbograms.
    if ip6.ip6_plen == 0 {
        return Err(Errno::EMSGSIZE);
    }

    // The class and the flow label go, the version stays.
    ip6.ip6_flow = 0;
    ip6.set_ip6_vfc(IPV6_VERSION);
    ip6.ip6_hlim = 0;
    clear_scope(&mut ip6.ip6_src);
    clear_scope(&mut ip6.ip6_dst);

    let mut nxt = ip6.ip6_nxt;
    while !exts.is_empty() {
        let ext: Ip6Ext = pod::at(exts, 0).ok_or(Errno::EINVAL)?;
        let len = (usize::from(ext.ip6e_len) + 1) << 3;

        match i32::from(nxt) {
            IPPROTO_HOPOPTS | IPPROTO_DSTOPTS => {
                let ext = exts.get_mut(..len).ok_or(Errno::EINVAL)?;
                zero_mutable_options(&mut ext[size_of::<Ip6Ext>()..])?;
            }
            // Always include routing headers in the computation. Only type 0 is known well
            // enough to give it its final form.
            IPPROTO_ROUTING => {
                if out && exts.get(2).copied().map(i32::from) == Some(IPV6_RTHDR_TYPE_0) {
                    let rh0 = exts.get_mut(..len).ok_or(Errno::EINVAL)?;
                    finish_rthdr0(rh0, &mut ip6.ip6_dst)?;
                }
            }
            _ => return Err(Errno::EINVAL),
        }

        nxt = ext.ip6e_nxt;
        exts = take(&mut exts).get_mut(len..).unwrap_or_default();
    }

    pod::put(hdr, 0, &ip6);
    Ok(())
}

/// The options of a hop-by-hop or destination options header, `opts` to its end: the ones that
/// may change on the way are zeroed, type and length too.
fn zero_mutable_options(mut opts: &mut [u8]) -> Result<(), Errno> {
    while let Some(&opt) = opts.first() {
        let olen = if opt == IP6OPT_PAD1 {
            1
        } else {
            usize::from(*opts.get(1).ok_or(Errno::EINVAL)?) + 2
        };
        let (this, rest) = take(&mut opts)
            .split_at_mut_checked(olen)
            .ok_or(Errno::EINVAL)?;
        if opt & IP6OPT_MUTABLE != 0 {
            this.fill(0);
        }
        opts = rest;
    }
    Ok(())
}

/// The type 0 routing header `rh0`, whole, of a packet to `dst`, and that destination, as the
/// final one will see them: `dst` is the last address left, and the header lists the hops
/// before it, the present destination first.
fn finish_rthdr0(rh0: &mut [u8], dst: &mut In6Addr) -> Result<(), Errno> {
    const ADDR: usize = size_of::<In6Addr>();

    let mut rh: Ip6Rthdr0 = pod::at(rh0, 0).ok_or(Errno::EINVAL)?;
    let segleft = usize::from(rh.ip6r0_segleft);
    if segleft == 0 {
        return Ok(());
    }
    let left = rh0
        .get_mut(size_of::<Ip6Rthdr0>()..)
        .and_then(|addrs| addrs.get_mut(..segleft * ADDR))
        .ok_or(Errno::EINVAL)?;

    let mut hop = *dst;
    for addr in left.as_chunks_mut::<ADDR>().0 {
        let mut next = In6Addr::new(*addr);
        clear_scope(&mut next);
        *addr = hop.s6_addr;
        hop = next;
    }
    *dst = hop;

    rh.ip6r0_segleft = 0;
    pod::put(rh0, 0, &rh);
    Ok(())
}

/// Scoped address handling: the zone that the kernel keeps in an address is not on the wire.
fn clear_scope(addr: &mut In6Addr) {
    if in6_is_scope_embed(addr) {
        addr.set_s6_addr16(1, 0);
    }
}

// The counters are the structure's words, in its order.
const _: () = assert!(size_of::<Ahstat>() == AHS_NCOUNTERS * size_of::<u64>());
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The headers as AH covers them, over the bytes and over packets: every IPv4 option kind
    // with every length and at every truncation, the source route on output, IPv6 options and
    // routing headers with every length and number of segments, random headers (nothing
    // outside them changes and nothing panics); packets in one mbuf, in several and in a
    // shared cluster; no memory at each allocation; and the count of a drop. `bsd`'s
    // `sys/bsd/netinet/ip_ah.rs` compares the packets with the running function's.

    use std::vec::Vec;
    use std::{assert, assert_eq, vec};

    use super::*;
    use crate::net::mbuf::tests::{all_back, contents, packet, setup};
    use crate::net::mbuf::{M_COPYALL, m_copym};
    use crate::testutil::{fail_pages, fail_pool, malloc_out};

    /// An IPv4 header with every field set, and `opts`.
    fn ip4(opts: &[u8]) -> Vec<u8> {
        let mut h = vec![
            0x45, 0xb8, 0x05, 0xdc, 0x12, 0x34, 0x40, 0x07, 64, 51, 0xab, 0xcd, 10, 0, 2, 15, 10,
            0, 2, 2,
        ];
        h.extend_from_slice(opts);
        h
    }

    /// The same header as covered: `opts` for its options, `dst` its destination.
    fn cooked4(opts: &[u8], dst: [u8; 4]) -> Vec<u8> {
        let mut h = vec![
            0x45, 0, 0x05, 0xdc, 0x12, 0x34, 0, 0, 0, 51, 0, 0, 10, 0, 2, 15,
        ];
        h.extend_from_slice(&dst);
        h.extend_from_slice(opts);
        h
    }

    const DST4: [u8; 4] = [10, 0, 2, 2];

    fn run4(opts: &[u8], out: bool) -> Result<Vec<u8>, Errno> {
        let mut h = ip4(opts);
        massage_ip4(&mut h, out).map(|()| h)
    }

    #[test]
    fn the_ipv4_header_loses_what_routers_change() {
        assert_eq!(run4(&[], false), Ok(cooked4(&[], DST4)));
        assert_eq!(run4(&[], true), Ok(cooked4(&[], DST4)));
        for len in 0..20 {
            assert_eq!(massage_ip4(&mut ip4(&[])[..len], true), Err(Errno::EINVAL));
        }
    }

    #[test]
    fn every_ipv4_option_kind_and_length() {
        for opt in 2..=255u8 {
            let kept = [0x82, 0x85, 0x86, 0x94, 0x95].contains(&opt);
            for room in 1..=40usize {
                for olen in 0..=255u8 {
                    if room == 1 && olen != 0 {
                        break; // no length byte
                    }
                    let mut opts = vec![0x5au8; room];
                    opts[0] = opt;
                    if room > 1 {
                        opts[1] = olen;
                    }
                    let fits = room > 1 && olen >= 2 && usize::from(olen) <= room;
                    // What follows the option: end of list, then bytes covered as they are.
                    if fits && usize::from(olen) < room {
                        opts[usize::from(olen)] = 0;
                    }
                    for out in [false, true] {
                        let got = run4(&opts, out);
                        if !fits {
                            assert_eq!(got, Err(Errno::EINVAL), "{opt:#x} {olen} of {room}");
                            continue;
                        }
                        let mut want = opts.clone();
                        if !kept {
                            want[..usize::from(olen)].fill(0);
                        }
                        let routed = out && (opt == 131 || opt == 137) && olen >= 6;
                        let dst = if routed {
                            let mut d = [0x5a; 4];
                            if olen == 6 {
                                d.copy_from_slice(&opts[2..6]);
                            }
                            d
                        } else {
                            DST4
                        };
                        assert_eq!(got, Ok(cooked4(&want, dst)), "{opt:#x} {olen} of {room}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_list_of_ipv4_options() {
        // NOP, a loose source route of two hops, router alert, record route, end, and rubbish.
        let opts = [
            1, 131, 11, 4, 192, 0, 2, 1, 192, 0, 2, 99, 0x94, 4, 0, 0, 7, 7, 4, 1, 2, 3, 4, 0,
        ];
        let mut want = [0u8; 24];
        want[0] = 1;
        want[12..16].copy_from_slice(&[0x94, 4, 0, 0]);
        assert_eq!(run4(&opts, false), Ok(cooked4(&want, DST4)));
        assert_eq!(run4(&opts, true), Ok(cooked4(&want, [192, 0, 2, 99])));
        // After the end of the list nothing is read nor changed.
        assert_eq!(
            run4(&[0, 7, 255, 131], true),
            Ok(cooked4(&[0, 7, 255, 131], DST4))
        );
    }

    /// Row 560 of `docs/OPENBSD_BUGS.md`: an option longer than the header, in a packet with
    /// data after it. The C zeroed `olen` bytes from the option, the data's too.
    #[test]
    fn an_option_longer_than_the_header_touches_nothing_after_it() {
        for opt in [7u8, 68, 131, 137, 0x82] {
            for olen in [5u8, 40, 255] {
                let mut all = ip4(&[opt, olen, 1, 2]);
                all.extend_from_slice(&[0xee; 300]);
                let (h, data) = all.split_at_mut(24);
                let before = h.to_vec();
                assert_eq!(massage_ip4(h, true), Err(Errno::EINVAL));
                assert_eq!(h[16..], before[16..], "neither the option nor ip_dst");
                assert!(data.iter().all(|b| *b == 0xee));
            }
        }
    }

    fn addr(last: u8) -> [u8; 16] {
        [
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last,
        ]
    }

    /// A link-local address with zone 3 in it, as the kernel keeps it.
    fn zoned(last: u8) -> [u8; 16] {
        [0xfe, 0x80, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last]
    }

    fn unzoned(last: u8) -> [u8; 16] {
        let mut a = zoned(last);
        a[3] = 0;
        a
    }

    /// An IPv6 header from a link-local address to `dst` with every field set, and `exts`.
    fn ip6(nxt: i32, dst: [u8; 16], exts: &[u8]) -> Vec<u8> {
        let mut h = vec![0x6a, 0xbc, 0xde, 0xf0, 0, 99, nxt as u8, 64];
        h.extend_from_slice(&zoned(1));
        h.extend_from_slice(&dst);
        h.extend_from_slice(exts);
        h
    }

    fn cooked6(nxt: i32, dst: [u8; 16], exts: &[u8]) -> Vec<u8> {
        let mut h = vec![0x60, 0, 0, 0, 0, 99, nxt as u8, 0];
        h.extend_from_slice(&unzoned(1));
        h.extend_from_slice(&dst);
        h.extend_from_slice(exts);
        h
    }

    fn run6(nxt: i32, exts: &[u8], out: bool) -> Result<Vec<u8>, Errno> {
        let mut h = ip6(nxt, addr(2), exts);
        massage_ip6(&mut h, out).map(|()| h)
    }

    #[test]
    fn the_ipv6_header_loses_what_routers_change() {
        for (dst, want) in [
            (addr(2), addr(2)),
            (zoned(7), unzoned(7)),
            // Multicast: link and interface scopes have a zone, a wider one none.
            (
                [0xff, 0x02, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            ),
            (
                [0xff, 0x0e, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                [0xff, 0x0e, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            ),
        ] {
            let mut h = ip6(17, dst, &[]);
            assert_eq!(massage_ip6(&mut h, false), Ok(()));
            assert_eq!(h, cooked6(17, want, &[]));
        }
        let mut jumbo = ip6(0, addr(2), &[17, 0, 0xc2, 4, 0, 1, 0, 0]);
        jumbo[4..6].fill(0);
        assert_eq!(massage_ip6(&mut jumbo, false), Err(Errno::EMSGSIZE));
        for len in 0..40 {
            let mut h = ip6(17, addr(2), &[]);
            assert_eq!(massage_ip6(&mut h[..len], true), Err(Errno::EINVAL));
        }
    }

    #[test]
    fn every_ipv6_option_kind_and_length() {
        for nxt in [IPPROTO_HOPOPTS, IPPROTO_DSTOPTS] {
            for opt in 1..=255u8 {
                for olen in 0..=255u8 {
                    // Sixteen bytes: the option, then as many Pad1 as are left.
                    let mut ext = [0u8; 16];
                    let end = 4 + usize::from(olen);
                    ext[..4].copy_from_slice(&[17, 1, opt, olen]);
                    ext[4..end.min(16)].fill(0x5a);
                    let got = run6(nxt, &ext, false);
                    if end > 16 {
                        assert_eq!(got, Err(Errno::EINVAL), "{opt:#x} {olen}");
                        continue;
                    }
                    if opt & 0x20 != 0 {
                        ext[2..end].fill(0);
                    }
                    assert_eq!(got, Ok(cooked6(nxt, addr(2), &ext)), "{opt:#x} {olen}");
                }
            }
        }
        // An option whose length byte would be past the header.
        assert_eq!(
            run6(IPPROTO_HOPOPTS, &[17, 0, 0, 0, 0, 0, 0, 5], false),
            Err(Errno::EINVAL)
        );
        // An options header longer than the headers, and one cut after its first byte.
        assert_eq!(
            run6(IPPROTO_HOPOPTS, &[17, 1, 0, 0, 0, 0, 0, 0], false),
            Err(Errno::EINVAL)
        );
        assert_eq!(run6(IPPROTO_HOPOPTS, &[17], false), Err(Errno::EINVAL));
        // Any other header between IPv6's and AH's.
        for nxt in [6, 17, 44, 50, 51, 59, 108, 135] {
            assert_eq!(
                run6(nxt, &[17, 0, 0, 0, 0, 0, 0, 0], true),
                Err(Errno::EINVAL)
            );
        }
    }

    /// A routing header of type `ty` with `segleft` segments left over `addrs`.
    fn rthdr(nxt: i32, ty: u8, segleft: u8, addrs: &[[u8; 16]]) -> Vec<u8> {
        let mut h = vec![nxt as u8, addrs.len() as u8 * 2, ty, segleft, 9, 9, 9, 9];
        for a in addrs {
            h.extend_from_slice(a);
        }
        h
    }

    #[test]
    fn a_type_0_routing_header_takes_its_final_form_on_output() {
        let addrs = [addr(11), zoned(12), addr(13)];
        let clear = [addr(11), unzoned(12), addr(13)];
        let next = [17, 0, 5, 2, 0, 0, 0, 0]; // a router alert after it
        for segleft in 0..=255u8 {
            let mut exts = rthdr(IPPROTO_DSTOPTS, 0, segleft, &addrs);
            exts.extend_from_slice(&next);
            // On input it is covered as it came.
            assert_eq!(
                run6(IPPROTO_ROUTING, &exts, false),
                Ok(cooked6(IPPROTO_ROUTING, addr(2), &exts))
            );
            let got = run6(IPPROTO_ROUTING, &exts, true);
            // The third address is the last that is inside; the options after it are not.
            let (dst, list) = match segleft {
                0 => (addr(2), addrs),
                1 => (clear[0], [addr(2), addrs[1], addrs[2]]),
                2 => (clear[1], [addr(2), clear[0], addrs[2]]),
                3 => (clear[2], [addr(2), clear[0], clear[1]]),
                _ => {
                    assert_eq!(got, Err(Errno::EINVAL), "{segleft} segments");
                    continue;
                }
            };
            let mut want = rthdr(IPPROTO_DSTOPTS, 0, 0, &list);
            want.extend_from_slice(&next);
            assert_eq!(got, Ok(cooked6(IPPROTO_ROUTING, dst, &want)));
        }
        // Another type is left alone, whatever it says.
        for ty in 1..=255 {
            let exts = rthdr(17, ty, 200, &addrs);
            assert_eq!(
                run6(IPPROTO_ROUTING, &exts, true),
                Ok(cooked6(IPPROTO_ROUTING, addr(2), &exts))
            );
        }
        // A header longer than the headers: type 0 is refused, another is covered as far as
        // it goes (the C's).
        let mut long = rthdr(17, 0, 1, &addrs[..1]);
        long[1] = 4;
        assert_eq!(run6(IPPROTO_ROUTING, &long, true), Err(Errno::EINVAL));
        assert!(run6(IPPROTO_ROUTING, &long, false).is_ok());
    }

    #[test]
    fn random_headers_change_in_their_mutable_bytes_only() {
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let mut byte = |small: bool| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            // Mostly small values, so that lengths often fit.
            if small && x & 0x300 != 0 {
                (x >> 24) as u8 % 9
            } else {
                (x >> 24) as u8
            }
        };
        let (mut ok4, mut ok6) = (0, 0);
        for round in 0..60_000usize {
            let out = round & 1 != 0;
            let mut h: Vec<u8> = (0..60).map(|_| byte(true)).collect();
            let before = h.clone();
            let hlen = 20 + round % 11 * 4;
            ok4 += u32::from(massage_ip4(&mut h[..hlen], out).is_ok());
            assert_eq!(h[hlen..], before[hlen..]);
            for i in (0..hlen).filter(|i| ![1, 6, 7, 8, 10, 11].contains(i)) {
                assert!(h[i] == before[i] || h[i] == 0 || (out && (16..20).contains(&i)));
            }

            let mut h: Vec<u8> = (0..120).map(|_| byte(true)).collect();
            h[6] = [0, 60, 43][round % 3];
            h[40] = [0, 60, 43][round / 3 % 3];
            let before = h.clone();
            let hlen = 40 + round % 9 * 8;
            let r = massage_ip6(&mut h[..hlen], out);
            ok6 += u32::from(r.is_ok());
            assert_eq!(h[hlen..], before[hlen..]);
            if r.is_err() {
                assert_eq!(h[..40], before[..40], "the header is written last");
            }
        }
        assert!(ok4 > 1000 && ok6 > 1000, "{ok4} and {ok6} accepted");
    }

    /// `bytes` in a packet of mbufs of `lens` bytes.
    fn packet_of(bytes: &[u8], lens: &[usize]) -> MbufBox {
        let mut m = packet(lens);
        assert_eq!(m.m_pkthdr().len.get() as usize, bytes.len());
        m_copyback(&mut m, 0, bytes, M_NOWAIT).expect("written");
        m
    }

    fn hdrops() -> u64 {
        AHCOUNTERS.read()[AhstatCounters::AhsHdrops as usize]
    }

    #[test]
    fn a_packet_is_massaged_wherever_its_headers_lie() {
        let _g = setup();
        let data = [0xee; 60];
        let opts = [131, 7, 4, 192, 0, 2, 9, 0];
        let hbh = [17, 0, 0x3e, 4, 1, 2, 3, 4];
        for (af, bytes, want, skip) in [
            (
                AF_INET,
                ip4(&opts),
                cooked4(&[0; 8], [192, 0, 2, 9]),
                28usize,
            ),
            (
                AF_INET6,
                ip6(0, zoned(5), &hbh),
                cooked6(0, unzoned(5), &[17, 0, 0, 0, 0, 0, 0, 0]),
                48,
            ),
            (
                AF_INET6,
                ip6(17, addr(5), &[]),
                cooked6(17, addr(5), &[]),
                40,
            ),
        ] {
            let all = [&bytes[..], &data].concat();
            let want = [&want[..], &data].concat();
            let before = hdrops();
            for first in [1, 10, 20, 27, 28, 40, 41, 47, 48, all.len()] {
                let lens: Vec<usize> = [first, all.len() - first]
                    .into_iter()
                    .filter(|l| *l != 0)
                    .collect();
                let m = packet_of(&all, &lens);
                let m = ah_massage_headers(m, af, skip as i32, true).expect("massaged");
                assert_eq!(contents(&m), want, "{first} bytes in the first mbuf");
                assert_eq!(m.m_pkthdr().len.get() as usize, all.len());
            }

            // A cluster another packet shares keeps its bytes.
            let long = [&all[..], &[0x11; 1200]].concat();
            let mut m = packet_of(&long, &[long.len()]);
            let other = m_copym(&mut m, 0, M_COPYALL, M_DONTWAIT).expect("a copy");
            assert!(m.is_readonly());
            let m = ah_massage_headers(m, af, skip as i32, true).expect("massaged");
            assert_eq!(contents(&m)[..want.len()], want);
            assert!(contents(&other) == long);
            assert_eq!(hdrops(), before);
        }
        all_back();
    }

    #[test]
    fn a_refused_packet_is_freed_and_counted_once() {
        let _g = setup();
        let v4 = [ip4(&[7, 9, 4, 0]), vec![0; 40]].concat();
        let v6 = [ip6(0, addr(2), &[17, 0, 0x3e, 5, 1, 2, 3, 4]), vec![0; 40]].concat();
        let jumbo = {
            let mut j = v6.clone();
            j[4..6].fill(0);
            j
        };
        for (af, bytes, skip, want) in [
            (AF_INET, &v4, 24, Errno::EINVAL),
            (AF_INET, &v4, 19, Errno::EINVAL),
            (AF_INET, &v4, -1, Errno::EINVAL),
            (AF_INET, &v4, 1000, Errno::ENOBUFS),
            (AF_INET6, &v6, 48, Errno::EINVAL),
            (AF_INET6, &v6, 39, Errno::EINVAL),
            (AF_INET6, &v6, -1, Errno::EINVAL),
            (AF_INET6, &v6, 1000, Errno::EINVAL),
            (AF_INET6, &jumbo, 48, Errno::EMSGSIZE),
        ] {
            for lens in [&[bytes.len()][..], &[30, bytes.len() - 30]] {
                let before = hdrops();
                let got = ah_massage_headers(packet_of(bytes, lens), af, skip, false);
                assert_eq!(got.err(), Some(want), "{af} {skip}");
                assert_eq!(hdrops(), before + 1);
                all_back();
            }
        }
        // Another family is not AH's to change.
        let m = ah_massage_headers(packet_of(&v4, &[v4.len()]), 0, 24, true).expect("as it was");
        assert_eq!(contents(&m), v4);
        drop(m);
        all_back();
    }

    /// Each allocation of the massage refused in turn: the packet is freed and counted once,
    /// and the packet it shares its clusters with keeps its bytes.
    #[test]
    fn a_packet_without_memory_is_freed_and_counted_once() {
        let _g = setup();
        let body = [0x11; 1200];
        let v4 = [&ip4(&[131, 7, 4, 192, 0, 2, 9, 0])[..], &body].concat();
        let v6 = [&ip6(0, addr(2), &[17, 0, 0x3e, 4, 1, 2, 3, 4])[..], &body].concat();

        let cases: [(SaFamily, &[u8], usize, i32, fn()); 5] = [
            // The copy of the cluster that holds the headers.
            (AF_INET, &v4, v4.len(), 28, || fail_pool("mcl2k", 1)),
            (AF_INET6, &v6, v6.len(), 48, || fail_pool("mcl2k", 1)),
            // The new mbuf of IPv4's m_pullup, the first one being shared (and too short).
            (AF_INET, &v4, 1100, 1208, || fail_pool("mbufpl", 1)),
            // The M_XDATA copy of IPv6's headers in two mbufs.
            (AF_INET6, &v6, 41, 48, || fail_pages(0, 1)),
            // Its write back into the second one, a shared cluster.
            (AF_INET6, &v6, 41, 48, || fail_pool("mcl2k", 1)),
        ];
        for (i, (af, bytes, first, skip, refuse)) in cases.into_iter().enumerate() {
            let lens: Vec<usize> = [first, bytes.len() - first]
                .into_iter()
                .filter(|l| *l != 0)
                .collect();
            let mut m = packet_of(bytes, &lens);
            let other = m_copym(&mut m, 0, M_COPYALL, M_DONTWAIT).expect("a copy");
            let before = hdrops();
            refuse();
            let got = ah_massage_headers(m, af, skip, true);
            fail_pool("", 0);
            fail_pages(0, 0);
            assert_eq!(got.err(), Some(Errno::ENOBUFS), "case {i}");
            assert_eq!(hdrops(), before + 1);
            assert!(contents(&other) == bytes, "case {i}: the other's bytes");
            assert_eq!(malloc_out(M_XDATA), 0);
            drop(other);
            all_back();
        }
    }

    #[test]
    fn the_counters_index_the_structure_in_the_c_order() {
        assert_eq!(AHS_NCOUNTERS, 19);
        let before = AHCOUNTERS.read();
        ahstat_inc(AhstatCounters::AhsOutfail);
        ahstat_add(AhstatCounters::AhsIbytes, 1400);
        let after = AHCOUNTERS.read();
        assert!(after[18] > before[18] && after[13] >= before[13] + 1400);
    }
}
/* </TESTS> */

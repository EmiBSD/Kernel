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
//! AH (`netinet/ip_ah.c`, RFC 4302): the transform [`AhXform`], which puts AH's header, with an
//! authenticator of the whole packet, behind the IP headers of a packet to send, and takes it off
//! a received one that proves to be its peer's; the headers of a packet as the authenticator
//! covers them, their mutable fields and options zeroed ([`ah_massage_headers`]); and AH's
//! counters. What it shares with ESP and IPComp (the window, the crypto request, the
//! authenticator's comparison, the header's removal, enc(4)'s copy) is `ip_esp.rs`'s.
//!
//! Upstream: sys/netinet/ip_ah.h @ 3ce1f3f79392
//! Upstream: sys/netinet/ip_ah.c @ 3ce1f3f79392
//! LZ: sys/netinet/ip_ah.rs@e8249449d905
//!
//! Written beside `bsd`'s running copy and not wired yet (N8.6c1): nothing calls it until
//! N8.7's flip (`docs/SCAFFOLDING.md`); differential tests in `bsd`'s
//! `sys/bsd/netinet/ip_ah.rs` (the headers) and `ip_esp.rs` (the transform) hold the two to the
//! same packets.
//!
//! ## Deviations
//! - The bytes of a received packet count, in the statistics and in the SA's lifetime, once its
//!   authenticator was found right; the C counts them first, so a forger ends an SA
//!   (`docs/OPENBSD_BUGS.md` row 750).
//! - An SA whose session the framework refused is as it was before `init`: it has no transform,
//!   so its end does not end session 0 (row 754).
//! - The writes into the headers of a packet that shares its clusters (the zeroed
//!   authenticator, the saved headers, the length and the protocol) go to clusters of its own
//!   (`m_copyback`, row 493), so here they can find none: the packet is then dropped
//!   (`ahs_hdrops`). The C writes into the shared cluster, which cannot fail.
//! - An SA of AH without its algorithm drops its packets (`ahs_noxform`); the C reads it through
//!   the `NULL` pointer. `ah_init` gives every such SA one.
//! - An SA with a replay window and without ESN sends 2^32 - 1 packets and no more, as in ESP:
//!   the next one is refused and counted (`ahs_wrap`). The C goes on from 0, which the peer's
//!   window drops (row 758, decision 67).
//! - A received packet counts the bytes of its payload, as one that is sent does. The C takes
//!   `ah_hl` words off for AH, two short of its length, and counts 8 bytes more (row 821,
//!   decision 68).
//! - Kept as the C has it, and visible to a peer: AH does not pad its header to 64 bits over
//!   IPv6, which the authenticators of SHA2 need there (row 822, decision 68).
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
//! - The transform is an [`IpsecXform`]: it takes the packet and gives it back, and the caller
//!   goes on with it (the C ends in `ipsec_common_input_cb` or `ipsp_process_done`). A refusal
//!   is counted where it is found and drops the packet, and the saved headers, with their
//!   owners (the C's `drop:` label).
//! - The crypto request is made by one function for both directions (the C writes it twice), and
//!   so is AH's payload length, which the output writes and the input asks for.
//! - `struct ah` is the bytes that go on the wire, written in the room `m_makespace` made (the C
//!   and LZ write the structure in the mbuf through a pointer). LZ keeps the key in a `malloc`ed
//!   block it wipes by hand; here it is a `SaKey`.
//! - The network lock's reader is an argument of every packet's path: it is what the SA's
//!   algorithm and key are read with.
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
//! - The key is lent from the SA for one crypto request, and is the only secret here: AH hides
//!   nothing, and the headers it saves are the packet's in clear. The authenticator computed for
//!   a received packet is compared through a copy that is wiped (`ipsec_icv_matches`).

use core::mem::{offset_of, take};
use core::sync::atomic::AtomicU64;

use hal::mem::malloc::{M_NOWAIT, M_WAITOK, MArray};
use hal::mem::pod;
use hal::mem::pool::PoolBox;
use hal::sync::netlock::{NetReader, NetWriter};
use hal::sync::percpu::Counters;

use sysdefs::base::endian::htonl;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::SaFamily;
use sysdefs::net::socket::{AF_INET, AF_INET6};
use sysdefs::netinet::in_::{IPPROTO_AH, IPPROTO_DSTOPTS, IPPROTO_HOPOPTS, IPPROTO_ROUTING};
use sysdefs::netinet::ip::{
    IPOPT_EOL, IPOPT_LSRR, IPOPT_NOP, IPOPT_RA, IPOPT_SECURITY, IPOPT_SSRR, Ip,
};
use sysdefs::netinet::ip_ah::{AH_FLENGTH, Ahstat, AhstatCounters};
use sysdefs::netinet::ip_ipsp::{
    AH_HMAC_INITIAL_RPL, AH_HMAC_MAX_HASHLEN, TDBF_ESN, TdbCounters, XF_AH,
};
use sysdefs::netinet::ip6::{IP6OPT_MUTABLE, IP6OPT_PAD1, IPV6_VERSION, Ip6Ext, Ip6Hdr, Ip6Rthdr0};
use sysdefs::netinet6::in6::{IPV6_RTHDR_TYPE_0, In6Addr, in6_is_scope_embed};

use crate::crypto::crypto::crypto_getreq;
use crate::crypto::cryptodev::{CRD_F_ESN, CRYPTO_ESN, CrpKey, Cryptoini, Cryptop};
use crate::crypto::xform::AuthHash;
use crate::net::mbuf::{
    M_AUTH, M_DONTWAIT, Mbuf, MbufBox, m_copyback, m_copydata, m_pullup, m_writable,
};
use crate::netinet::ip_esp::{
    Replay, ipsec_check_replay, ipsec_crypt, ipsec_freesession, ipsec_hmac, ipsec_icv_matches,
    ipsec_makespace, ipsec_maxpacket, ipsec_newsession, ipsec_next_seq, ipsec_output_tap,
    ipsec_strip_header, ipsec_unshare, klen,
};
use crate::netinet::ip_ipsp::{
    IpsecInit, IpsecXform, SaKey, Tdb, TdbN, tdb_account_bytes, tdbstat_add,
};

/// `M_XDATA`: IPsec data (`malloc.h`).
const M_XDATA: i32 = 76;

/// `AHS_NCOUNTERS`: the number of AH's counters.
pub const AHS_NCOUNTERS: usize = AhstatCounters::AhsNcounters as usize;

/// AH's header before the authenticator (the C's `rplen`): the next protocol, the length at
/// [`AH_HL`], two bytes reserved, the SPI and, at [`AH_RPL`], the sequence number.
const AH_HLEN: i32 = AH_RPL + size_of::<u32>() as i32;
/// Where the header has its length ([`ah_hl`]).
const AH_HL: i32 = 1;
/// Where it has the 32-bit sequence number.
const AH_RPL: i32 = AH_FLENGTH as i32;

/// Extended security, an IPv4 option that no router changes (RFC 1108).
const IPOPT_ESEC: u8 = 0x85;
/// Commercial security, likewise.
const IPOPT_CIPSO: u8 = 0x86;
/// The sender directed multi-destination delivery of RFC 1770, likewise.
const IPOPT_SDMDD: u8 = 0x95;

/// `XF_AH` of `xformsw`: the authentication header.
pub struct AhXform;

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

/// `m->m_pkthdr.len`.
fn plen(m: &Mbuf) -> i32 {
    m.m_pkthdr().len.get()
}

/// Counts the refusal of a received packet, which its owner drops.
fn drop_input(c: AhstatCounters) -> Option<MbufBox> {
    ahstat_inc(c);
    None
}

/// Counts the refusal of a packet to send, which its owner drops, for the caller's `e`.
fn drop_output(c: AhstatCounters, e: Errno) -> Errno {
    ahstat_inc(c);
    e
}

/// Counts the refusal of a received packet for its sequence number.
fn drop_replay(r: Replay) -> Option<MbufBox> {
    drop_input(match r {
        Replay::Wrapped => AhstatCounters::AhsWrap,
        Replay::Old | Replay::Duplicate => AhstatCounters::AhsReplay,
    })
}

/// `ah_hl` of a header with an authenticator of `alen` bytes: its length in 32-bit words, less
/// 2 (RFC 4302, 2.2). Every authenticator is whole words.
const fn ah_hl(alen: i32) -> u8 {
    ((AH_HLEN + alen - AH_FLENGTH as i32) / 4) as u8
}

/// `ah_init`: sets the SA up with an authenticator. `EINVAL` for one AH does not have and for a
/// key it does not take; the session's error otherwise. The SA is as it was then.
fn ah_init(net: &mut NetWriter<'_>, tdb: &Tdb, ii: &IpsecInit<'_>) -> Result<(), Errno> {
    let ahx = ipsec_hmac(ii.ii_authalg).ok_or(Errno::EINVAL)?;
    let key = ii.ii_authkey;
    if key.len() != usize::from(ahx.keysize) {
        return Err(Errno::EINVAL);
    }

    // Save the raw key: PF_KEY gives it back.
    let amxkey = SaKey::new(key, M_WAITOK).ok_or(Errno::ENOMEM)?;

    // Initialize crypto session: the authenticator, and ESN for it.
    let n = tdb.n.get_mut(net);
    let cri = [
        Cryptoini::new(ahx.type_, klen(key), key),
        Cryptoini::new(CRYPTO_ESN, 0, &[]),
    ];
    let esn = n.tdb_wnd > 0 && tdb.has_flags(TDBF_ESN);
    let sid = ipsec_newsession(&cri[..1 + usize::from(esn)])?;

    n.tdb_xform = Some(&AhXform);
    n.tdb_cryptoid = AtomicU64::new(sid);
    n.tdb_authalgxform = Some(ahx);
    n.tdb_amxkey = Some(amxkey);
    tdb.lock().tdb_rpl = AH_HMAC_INITIAL_RPL;
    Ok(())
}

/// `ah_zeroize`: the key wiped ([`SaKey`]'s drop) and the session, with its schedules, ended.
fn ah_zeroize(n: &mut TdbN) -> Result<(), Errno> {
    drop(n.tdb_amxkey.take());
    ipsec_freesession(n)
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

/// The request that authenticates a packet of `len` bytes, all of them, on the SA `tdb`: the
/// authenticator goes `at`, where the packet has zeroes, and with ESN covers `seqh` too, the high
/// half of the packet's number, which is not in it. `None` without memory.
fn ah_request(
    tdb: &Tdb,
    n: &TdbN,
    ahx: &AuthHash,
    len: i32,
    at: i32,
    seqh: u32,
) -> Option<PoolBox<Cryptop>> {
    let mut crp = crypto_getreq(1)?;
    crp.crp_ilen = len; // Total input length.
    let d = crp.desc_mut().first_mut()?;
    d.crd_alg = ahx.type_;
    d.crd_key = CrpKey::Second;
    d.crd_klen = n.tdb_amxkey.as_deref().map_or(0, klen);
    d.crd_skip = 0;
    d.crd_len = len;
    d.crd_inject = at;
    if n.tdb_wnd > 0 && tdb.has_flags(TDBF_ESN) {
        d.set_crd_esn(seqh.to_be_bytes());
        d.crd_flags |= CRD_F_ESN;
    }
    Some(crp)
}

/// A copy of the first `len` bytes of `m`, which the authentication changes. `None` without
/// memory. The length is the sender's to choose: never on the stack.
fn ah_save(m: &Mbuf, len: i32) -> Option<MArray<u8>> {
    let mut saved = MArray::new(M_XDATA, M_NOWAIT, usize::try_from(len).ok()?, |_| 0u8)?;
    m_copydata(m, 0, &mut saved);
    Some(saved)
}

/// `ah_input`: the packet `m` without the AH header that follows the `skip` bytes of its IP
/// headers, which are as they came but for the byte at `protoff`: it named AH, and names the
/// payload's protocol again. `None` when the packet is refused, counted and dropped.
fn ah_input(
    mut m: MbufBox,
    tdb: &Tdb,
    skip: i32,
    protoff: i32,
    net: &NetReader<'_>,
) -> Option<MbufBox> {
    let n = tdb.n.get(net);
    let Some(ahx) = n.tdb_authalgxform else {
        return drop_input(AhstatCounters::AhsNoxform);
    };
    let alen = i32::from(ahx.authsize);
    let len = plen(&m);
    if len < skip + AH_HLEN {
        return drop_input(AhstatCounters::AhsHdrops);
    }

    // Replay window checking, if applicable -- no value commitment.
    let mut seqh = 0;
    if n.tdb_wnd > 0 {
        match ipsec_check_replay(net, tdb, &m, skip + AH_RPL, false) {
            Ok(h) => seqh = h,
            Err(r) => return drop_replay(r),
        }
    }

    // Verify AH header length.
    let mut hl = [0u8; 1];
    m_copydata(&m, skip + AH_HL, &mut hl);
    if hl[0] != ah_hl(alen) || skip + AH_HLEN + alen > len {
        return drop_input(AhstatCounters::AhsBadauthl);
    }

    // The request, and the network headers, AH's and the authenticator as they came: the
    // computation wants them changed.
    let icvoff = skip + AH_HLEN;
    let Some(mut crp) = ah_request(tdb, n, ahx, len, icvoff, seqh) else {
        return drop_input(AhstatCounters::AhsCrypto);
    };
    let Some(mut saved) = ah_save(&m, icvoff + alen) else {
        return drop_input(AhstatCounters::AhsCrypto);
    };

    // Zeroize the authenticator on the packet, and "massage" its headers.
    let zeroes = [0u8; AH_HMAC_MAX_HASHLEN];
    if m_copyback(&mut m, icvoff, &zeroes[..alen as usize], M_DONTWAIT).is_err() {
        return drop_input(AhstatCounters::AhsHdrops);
    }
    let mut m = ah_massage_headers(m, n.tdb_dst.sa_family(), skip, false).ok()?;
    ipsec_crypt(&mut m, n, &mut crp).ok()?;
    drop(crp);

    // Verify authenticator.
    let (hdrs, icv) = saved.split_at_mut(icvoff as usize);
    if !ipsec_icv_matches(&m, icvoff, icv) {
        return drop_input(AhstatCounters::AhsBadauth);
    }

    // Update the counters: the payload's bytes, as the output counts them. The header and the
    // authenticator are inside the packet, checked above.
    let bytes = u64::from((len - skip - AH_HLEN - alen).unsigned_abs());
    tdbstat_add(tdb, TdbCounters::TdbIbytes, bytes);
    ahstat_add(AhstatCounters::AhsIbytes, bytes);
    tdb_account_bytes(net, tdb, bytes).ok()?;

    // Fix the Next Protocol field, and copy back the saved (uncooked) network headers.
    let (ip, ah) = hdrs.split_at_mut(skip as usize);
    let Some(proto) = usize::try_from(protoff).ok().and_then(|p| ip.get_mut(p)) else {
        return drop_input(AhstatCounters::AhsHdrops);
    };
    *proto = ah[0];
    if m_copyback(&mut m, 0, ip, M_DONTWAIT).is_err() {
        return drop_input(AhstatCounters::AhsHdrops);
    }

    // Replay window checking, if applicable: the number is taken.
    if n.tdb_wnd > 0
        && let Err(r) = ipsec_check_replay(net, tdb, &m, skip + AH_RPL, true)
    {
        return drop_replay(r);
    }

    // Remove the AH header from the mbuf.
    if ipsec_strip_header(&mut m, skip, AH_HLEN + alen).is_err() {
        return drop_input(AhstatCounters::AhsHdrops);
    }
    Some(m)
}

/// `ah_output`: the packet `m` with an AH header between the `skip` bytes of its IP headers and
/// their payload. The byte at `protoff`, which named the payload's protocol, names AH; the
/// length in the IP header is the caller's to write, as in the C, but the authenticator has the
/// one it will write. On an error the packet is counted and dropped.
fn ah_output(
    m: MbufBox,
    tdb: &Tdb,
    skip: i32,
    protoff: i32,
    net: &NetReader<'_>,
) -> Result<MbufBox, Errno> {
    let n = tdb.n.get(net);
    ipsec_output_tap(net, tdb, &m, htonl(u32::from(M_AUTH)));
    ahstat_inc(AhstatCounters::AhsOutput);

    let ahx = n
        .tdb_authalgxform
        .ok_or_else(|| drop_output(AhstatCounters::AhsNoxform, Errno::EINVAL))?;
    let alen = i32::from(ahx.authsize);
    let ahlen = AH_HLEN + alen;

    // Check for the family's maximum packet size violations.
    let af = n.tdb_dst.sa_family();
    let maxpacket = ipsec_maxpacket(af)
        .ok_or_else(|| drop_output(AhstatCounters::AhsNopf, Errno::EPFNOSUPPORT))?;
    if ahlen + plen(&m) > maxpacket {
        return Err(drop_output(AhstatCounters::AhsToobig, Errno::EMSGSIZE));
    }

    // Update the counters.
    let bytes = u64::from((plen(&m) - skip).unsigned_abs());
    ahstat_add(AhstatCounters::AhsObytes, bytes);
    tdb_account_bytes(net, tdb, bytes)?;

    let no_space = || drop_output(AhstatCounters::AhsHdrops, Errno::ENOBUFS);
    let mut m = ipsec_unshare(m).ok_or_else(no_space)?;

    // Inject and initialize the AH header, with an authenticator of zeroes. The number is taken
    // once there is room for it.
    let mut nxt = [0u8; 1];
    m_copydata(&m, protoff, &mut nxt);
    let ah = ipsec_makespace(&mut m, skip, ahlen).ok_or_else(no_space)?;
    let seq = ipsec_next_seq(net, tdb, n.tdb_wnd)
        .ok_or_else(|| drop_output(AhstatCounters::AhsWrap, Errno::EINVAL))?;
    ah.fill(0);
    ah[0] = nxt[0];
    ah[AH_HL as usize] = ah_hl(alen);
    ah[4..8].copy_from_slice(&n.tdb_spi.to_ne_bytes());
    ah[AH_RPL as usize..AH_HLEN as usize].copy_from_slice(&(seq as u32).to_be_bytes());

    // The request, and the network headers as they are.
    let no_crypto = || drop_output(AhstatCounters::AhsCrypto, Errno::ENOBUFS);
    let mut crp = ah_request(tdb, n, ahx, plen(&m), skip + AH_HLEN, (seq >> 32) as u32)
        .ok_or_else(no_crypto)?;
    let mut saved = ah_save(&m, skip).ok_or_else(no_crypto)?;

    // The header that is authenticated has the length the packet will have, and names AH. The
    // saved one only the latter: its length is fixed by our caller.
    let lenoff = if af == AF_INET {
        offset_of!(Ip, ip_len)
    } else {
        offset_of!(Ip6Hdr, ip6_plen)
    };
    let iplen = saved.get(lenoff..).and_then(|b| b.first_chunk::<2>());
    let iplen = iplen.map(|b| u16::from_be_bytes(*b).wrapping_add(ahlen as u16));
    let proto = usize::try_from(protoff).ok().and_then(|p| saved.get_mut(p));
    let (Some(iplen), Some(proto)) = (iplen, proto) else {
        return Err(drop_output(AhstatCounters::AhsHdrops, Errno::EINVAL));
    };
    *proto = IPPROTO_AH as u8;
    m_copyback(&mut m, lenoff as i32, &iplen.to_be_bytes(), M_DONTWAIT)
        .and_then(|()| m_copyback(&mut m, protoff, &[IPPROTO_AH as u8], M_DONTWAIT))
        .map_err(|_| no_space())?;

    // "Massage" the packet headers for crypto processing.
    let mut m = ah_massage_headers(m, af, skip, true)?;
    ipsec_crypt(&mut m, n, &mut crp)?;

    // Copy original headers (with the new protocol number) back in place.
    m_copyback(&mut m, 0, &saved, M_DONTWAIT).map_err(|_| no_space())?;
    Ok(m)
}

impl IpsecXform for AhXform {
    fn xf_type(&self) -> u16 {
        XF_AH
    }

    fn init(&self, net: &mut NetWriter<'_>, tdb: &Tdb, ii: &IpsecInit<'_>) -> Result<(), Errno> {
        ah_init(net, tdb, ii)
    }

    fn zeroize(&self, n: &mut TdbN) -> Result<(), Errno> {
        ah_zeroize(n)
    }

    fn input(
        &self,
        m: MbufBox,
        tdb: &Tdb,
        skip: i32,
        protoff: i32,
        net: &NetReader<'_>,
    ) -> Option<MbufBox> {
        ah_input(m, tdb, skip, protoff, net)
    }

    fn output(
        &self,
        m: MbufBox,
        tdb: &Tdb,
        skip: i32,
        protoff: i32,
        net: &NetReader<'_>,
    ) -> Result<MbufBox, Errno> {
        ah_output(m, tdb, skip, protoff, net)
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
    // `sys/bsd/netinet/ip_ah.rs` compares the packets with the running function's. The
    // transform's own are in `mod transform`.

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
        let _g = setup();
        assert_eq!(AHS_NCOUNTERS, 19);
        let before = AHCOUNTERS.read();
        ahstat_inc(AhstatCounters::AhsOutfail);
        ahstat_add(AhstatCounters::AhsIbytes, 1400);
        let after = AHCOUNTERS.read();
        assert!(after[18] > before[18] && after[13] >= before[13] + 1400);
    }

    mod transform {
        // AH itself: every authenticator over every shape of headers, the packet that leaves
        // compared byte by byte with an HMAC made here of the bare hash; two packets made
        // outside this tree; every bit turned; what is refused and what a refusal leaves; the
        // numbers, the lifetimes, no memory at each allocation, and `init`. `bsd`'s
        // `sys/bsd/netinet/ip_esp.rs` compares both directions with the running transform.

        use core::sync::atomic::Ordering;

        use ::crypto::base::testutil::{XorShift, hex};
        use ::crypto::hash::md5::Md5Ctx;
        use ::crypto::hash::rmd160::Rmd160Ctx;
        use ::crypto::hash::sha1::Sha1Ctx;
        use ::crypto::hash::sha2::{Sha256Ctx, Sha384Ctx, Sha512Ctx};
        use hal::mem::pool::PoolArc;
        use sysdefs::net::pfkeyv2::{
            SADB_AALG_MD5HMAC, SADB_AALG_SHA1HMAC, SADB_EALG_NULL, SADB_EXT_LIFETIME_HARD,
            SADB_EXT_LIFETIME_SOFT, SADB_X_AALG_RIPEMD160HMAC, SADB_X_AALG_SHA2_256,
            SADB_X_AALG_SHA2_384, SADB_X_AALG_SHA2_512,
        };
        use sysdefs::netinet::ip::IP_MAXPACKET;
        use sysdefs::netinet::ip_ipsp::{
            IpsecCounters, SockaddrUnion, TDB_SEEN_WORDS, TDBF_BYTES, TDBF_DELETED, TDBF_SOFT_BYTES,
        };

        use super::*;
        use crate::crypto::crypto::{crypto_freesession, crypto_get_driverid, crypto_unregister};
        use crate::crypto::cryptodev::{CRYPTO_ALGORITHM_MAX, CRYPTO_SHA1_HMAC};
        use crate::net::mbuf::tests::pattern;
        use crate::netinet::ip_esp::testxform::{
            Slow, chain, counted, enc_tapped, net, setup, shared, su6,
        };
        use crate::netinet::ip_ipsp::testipsec::{expired, keys_dropped, put, sa, su};
        use crate::netinet::ip_ipsp::{IPSEC_COUNTERS, tdb_init};
        use crate::testutil::fail_pool_after;

        const SPI: u32 = 0x4321;
        const HDROPS: usize = AhstatCounters::AhsHdrops as usize;
        const NOPF: usize = AhstatCounters::AhsNopf as usize;
        const BADAUTH: usize = AhstatCounters::AhsBadauth as usize;
        const AHNOXFORM: usize = AhstatCounters::AhsNoxform as usize;
        const WRAP: usize = AhstatCounters::AhsWrap as usize;
        const REPLAY: usize = AhstatCounters::AhsReplay as usize;
        const BADAUTHL: usize = AhstatCounters::AhsBadauthl as usize;
        const OUTPUT: usize = AhstatCounters::AhsOutput as usize;
        const IBYTES: usize = AhstatCounters::AhsIbytes as usize;
        const OBYTES: usize = AhstatCounters::AhsObytes as usize;
        const TOOBIG: usize = AhstatCounters::AhsToobig as usize;
        const CRYPTO: usize = AhstatCounters::AhsCrypto as usize;
        const NOXFORM: usize = IpsecCounters::IpsecNoxform as usize;

        /// An authenticator as PF_KEY names it, its key's length, the block its hash works on
        /// and what is sent of the result.
        #[derive(Clone, Copy, Debug)]
        struct Alg {
            id: u8,
            key: usize,
            block: usize,
            icv: usize,
        }

        const fn alg(id: u8, key: usize, block: usize, icv: usize) -> Alg {
            Alg {
                id,
                key,
                block,
                icv,
            }
        }

        const MD5: Alg = alg(SADB_AALG_MD5HMAC, 16, 64, 12);
        const SHA1: Alg = alg(SADB_AALG_SHA1HMAC, 20, 64, 12);
        const SHA256: Alg = alg(SADB_X_AALG_SHA2_256, 32, 64, 16);
        const SHA512: Alg = alg(SADB_X_AALG_SHA2_512, 64, 128, 32);
        const ALGS: [Alg; 6] = [
            MD5,
            SHA1,
            alg(SADB_X_AALG_RIPEMD160HMAC, 20, 64, 12),
            SHA256,
            alg(SADB_X_AALG_SHA2_384, 48, 128, 24),
            SHA512,
        ];

        impl Alg {
            /// AH's whole header.
            fn ahlen(self) -> usize {
                12 + self.icv
            }

            fn hash(self, data: &[u8]) -> Vec<u8> {
                macro_rules! hash {
                    ($ctx:ty, $len:expr) => {{
                        let mut ctx = <$ctx>::new();
                        ctx.update(data);
                        let mut digest = [0u8; $len];
                        ctx.finalize(&mut digest);
                        digest.to_vec()
                    }};
                }
                match self.id {
                    SADB_AALG_MD5HMAC => hash!(Md5Ctx, 16),
                    SADB_AALG_SHA1HMAC => hash!(Sha1Ctx, 20),
                    SADB_X_AALG_RIPEMD160HMAC => hash!(Rmd160Ctx, 20),
                    SADB_X_AALG_SHA2_256 => hash!(Sha256Ctx, 32),
                    SADB_X_AALG_SHA2_384 => hash!(Sha384Ctx, 48),
                    SADB_X_AALG_SHA2_512 => hash!(Sha512Ctx, 64),
                    id => panic!("{id}"),
                }
            }

            /// The authenticator of `data` (RFC 2104), cut.
            fn hmac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
                assert!(key.len() <= self.block);
                let pad = |with: u8| {
                    let mut k: Vec<u8> = key.iter().map(|b| b ^ with).collect();
                    k.resize(self.block, with);
                    k
                };
                let inner = self.hash(&[&pad(0x36)[..], data].concat());
                let mut icv = self.hash(&[&pad(0x5c)[..], &inner].concat());
                icv.truncate(self.icv);
                icv
            }
        }

        /// The IP headers of a packet, in their three forms.
        struct Shape {
            name: &'static str,
            /// Before AH: they name UDP at `protoff`.
            clear: Vec<u8>,
            protoff: usize,
            /// As the authenticator covers them: they name AH there.
            covered: Vec<u8>,
            /// What the rest of the sender, the routers on the way and the destination's IP
            /// input make of them.
            way: fn(&mut [u8]),
        }

        /// The headers `h` with the length of a packet of `total` bytes.
        fn with_len(h: &[u8], total: usize) -> Vec<u8> {
            let mut h = h.to_vec();
            let (at, len) = if h[0] >> 4 == 6 {
                (4, total - 40)
            } else {
                (2, total)
            };
            h[at..at + 2].copy_from_slice(&(len as u16).to_be_bytes());
            h
        }

        impl Shape {
            fn dst(&self) -> SockaddrUnion {
                if self.v6() { su6(2) } else { su(2) }
            }

            fn v6(&self) -> bool {
                self.clear[0] >> 4 == 6
            }

            fn skip(&self) -> usize {
                self.clear.len()
            }

            /// A packet of `payload` before AH.
            fn packet(&self, payload: &[u8]) -> Vec<u8> {
                let total = self.skip() + payload.len();
                [&with_len(&self.clear, total), payload].concat()
            }

            /// `sent`, which left [`ah_output`], as the destination's `ah_input` gets it.
            fn arrived(&self, sent: &[u8]) -> Vec<u8> {
                let mut m = with_len(&sent[..self.skip()], sent.len());
                (self.way)(&mut m);
                m.extend(&sent[self.skip()..]);
                m
            }

            /// The headers of `arrived`, naming UDP again, and `payload`: the packet delivered.
            fn delivered(&self, arrived: &[u8], payload: &[u8]) -> Vec<u8> {
                let mut m = arrived[..self.skip()].to_vec();
                m[self.protoff] = 17;
                m.extend(payload);
                m
            }

            /// What an authenticator of `a` covers of a packet of `payload` numbered `seq`, up
            /// to the high half of the number.
            fn covers(&self, a: Alg, payload: &[u8], seq: u32) -> Vec<u8> {
                let mut v = with_len(&self.covered, self.skip() + a.ahlen() + payload.len());
                v.extend(self.ah(a, seq, &vec![0; a.icv]));
                v.extend(payload);
                v
            }

            fn ah(&self, a: Alg, seq: u32, icv: &[u8]) -> Vec<u8> {
                let hl = (a.ahlen() / 4 - 2) as u8;
                let mut ah = vec![17, hl, 0, 0];
                ah.extend(SPI.to_be_bytes());
                ah.extend(seq.to_be_bytes());
                ah.extend(icv);
                ah
            }

            /// The packet that leaves [`ah_output`] for `clear`, a [`Self::packet`].
            fn sealed(&self, a: Alg, key: &[u8], clear: &[u8], seq: u64, esn: bool) -> Vec<u8> {
                let payload = &clear[self.skip()..];
                let mut covers = self.covers(a, payload, seq as u32);
                if esn {
                    covers.extend(((seq >> 32) as u32).to_be_bytes());
                }
                let icv = a.hmac(key, &covers);
                // The length is the caller's to write.
                let mut m = clear[..self.skip()].to_vec();
                m[self.protoff] = 51;
                m.extend(self.ah(a, seq as u32, &icv));
                m.extend(payload);
                m
            }
        }

        /// The IPv4 fields that routers and the sender's checksum write.
        fn way4(h: &mut [u8]) {
            (h[1], h[8]) = (0x23, 11);
            h[6..8].fill(0);
            h[10..12].copy_from_slice(&[0xbe, 0xef]);
        }

        /// The IPv6 ones, and the zones, which each end has its own of.
        fn way6(h: &mut [u8]) {
            h[..4].copy_from_slice(&[0x65, 0x43, 0x21, 0x07]);
            h[7] = 11;
            for a in [8, 24] {
                if h[a] == 0xfe {
                    h[a + 3] = 7;
                }
            }
        }

        fn shapes() -> [Shape; 5] {
            const SEC: [u8; 4] = [130, 4, 0xaa, 0xbb];
            let mut v = [
                Shape {
                    name: "ipv4",
                    clear: ip4(&[]),
                    protoff: 9,
                    covered: cooked4(&[], DST4),
                    way: way4,
                },
                // Security (kept), a record route and a source route (zeroed, and the final
                // destination the route's), no operation (kept), end of list.
                Shape {
                    name: "ipv4 with options",
                    clear: ip4(&[
                        &SEC[..],
                        &[7, 7, 4, 0, 0, 0, 0],
                        &[131, 7, 4, 192, 0, 2, 9],
                        &[1, 0],
                    ]
                    .concat()),
                    protoff: 9,
                    covered: cooked4(&[&SEC[..], &[0; 14], &[1, 0]].concat(), [192, 0, 2, 9]),
                    way: |h| {
                        way4(h);
                        h[16..20].copy_from_slice(&[192, 0, 2, 9]);
                        h[24..38].copy_from_slice(&[7, 7, 8, 10, 0, 2, 1, 131, 7, 8, 10, 0, 2, 2]);
                    },
                },
                Shape {
                    name: "ipv6",
                    clear: ip6(17, zoned(2), &[]),
                    protoff: 6,
                    covered: cooked6(51, unzoned(2), &[]),
                    way: way6,
                },
                // Hop-by-hop options, one that changes on the way, and destination options, one
                // that does not.
                Shape {
                    name: "ipv6 with options",
                    clear: ip6(
                        0,
                        addr(2),
                        &[60, 0, 0x3e, 4, 1, 2, 3, 4, 17, 0, 1, 4, 9, 9, 9, 9],
                    ),
                    protoff: 48,
                    covered: cooked6(
                        0,
                        addr(2),
                        &[60, 0, 0, 0, 0, 0, 0, 0, 51, 0, 1, 4, 9, 9, 9, 9],
                    ),
                    way: |h| {
                        way6(h);
                        h[44..48].copy_from_slice(&[5, 6, 7, 8]);
                    },
                },
                // Two hops left, which the packet visits before its last destination.
                Shape {
                    name: "ipv6 with a route",
                    clear: ip6(43, addr(2), &rthdr(17, 0, 2, &[addr(8), addr(9)])),
                    protoff: 40,
                    covered: cooked6(43, addr(9), &rthdr(51, 0, 0, &[addr(2), addr(8)])),
                    way: |h| {
                        way6(h);
                        h[24..40].copy_from_slice(&addr(9));
                        h[43] = 0;
                        h[48..64].copy_from_slice(&addr(2));
                        h[64..80].copy_from_slice(&addr(8));
                    },
                },
            ];
            for h in [&mut v[1].clear, &mut v[1].covered] {
                h[0] = 0x4a;
            }
            for h in &mut v[..2] {
                h.clear[9] = 17;
            }
            v
        }

        /// `len` bytes of a key, no two keys of a test the same.
        fn key(seed: u8, len: usize) -> Vec<u8> {
            (0..len)
                .map(|i| (i as u8).wrapping_mul(29) ^ seed)
                .collect()
        }

        fn init(tdb: &Tdb, a: u8, key: &[u8]) -> Result<(), Errno> {
            let ii = IpsecInit {
                ii_authalg: a,
                ii_authkey: key,
                ..IpsecInit::default()
            };
            net(|net| tdb_init(net, tdb, XF_AH, &ii))
        }

        /// An SA to `dst` on no table, with a replay window of `wnd` and, with `esn`, extended
        /// sequence numbers.
        fn keyed(a: Alg, key: &[u8], dst: SockaddrUnion, wnd: u8, esn: bool) -> PoolArc<Tdb> {
            let tdb = net(|net| {
                let tdb = sa(net, SPI, su(1), dst, IPPROTO_AH);
                tdb.n.get_mut(net).tdb_wnd = wnd;
                tdb
            });
            if esn {
                tdb.lock().set_flags(TDBF_ESN);
            }
            assert_eq!(init(&tdb, a.id, key), Ok(()), "{a:?}");
            assert_eq!(tdb.lock().tdb_rpl, 1);
            tdb
        }

        /// As [`keyed`], for packets of the shape `s`, with the tests' key and a window.
        fn ah(a: Alg, s: &Shape, esn: bool) -> PoolArc<Tdb> {
            keyed(a, &key(0xa5, a.key), s.dst(), 64, esn)
        }

        fn send(tdb: &Tdb, s: &Shape, m: MbufBox) -> Result<MbufBox, Errno> {
            shared(|net| AhXform.output(m, tdb, s.skip() as i32, s.protoff as i32, net))
        }

        fn receive(tdb: &Tdb, s: &Shape, m: MbufBox) -> Option<MbufBox> {
            shared(|net| AhXform.input(m, tdb, s.skip() as i32, s.protoff as i32, net))
        }

        /// Nothing of a packet counts for the SA.
        #[track_caller]
        fn untouched(tdb: &Tdb) {
            let g = tdb.lock();
            assert!((g.tdb_rpl, g.tdb_seen) == (1, [0; TDB_SEEN_WORDS]));
            drop(g);
            assert_eq!(tdb.tdb_cur_bytes.load(Ordering::Relaxed), 0);
            assert_eq!(tdb.counter(TdbCounters::TdbIbytes), 0);
        }

        #[test]
        fn every_authenticator_over_every_shape_of_headers() {
            let _t = setup();
            let mut rng = XorShift::new(3);
            for a in ALGS {
                let k = key(0xa5, a.key);
                for s in &shapes() {
                    for esn in [false, true] {
                        let (tx, rx) = (ah(a, s, esn), ah(a, s, esn));
                        let base = if esn { 0x7_0000_0000 } else { 0 };
                        tx.lock().tdb_rpl += base;
                        rx.lock().tdb_rpl += base;
                        for (seq, len) in (base + 1..).zip([0usize, 1, 13, 64, 700]) {
                            let what = std::format!("{a:?} {} {esn} {len}", s.name);
                            let payload = &pattern(1000)[1000 - len..];
                            let clear = s.packet(payload);
                            let m = chain(&rng.split(&clear));
                            let (m, moved) = counted(&AHCOUNTERS, || send(&tx, s, m));
                            let m = m.expect("sent");
                            let sent = contents(&m);
                            assert_eq!(m.m_pkthdr().len.get() as usize, sent.len());
                            assert!(sent == s.sealed(a, &k, &clear, seq, esn), "{what}");
                            let mut want = vec![(OUTPUT, 1), (OBYTES, len as u64)];
                            want.retain(|(_, n)| *n != 0);
                            assert_eq!(moved, want, "{what}");
                            drop(m);

                            let arrived = s.arrived(&sent);
                            let m = chain(&rng.split(&arrived));
                            let (m, moved) = counted(&AHCOUNTERS, || receive(&rx, s, m));
                            let m = m.unwrap_or_else(|| panic!("{what}: {moved:?}"));
                            assert!(contents(&m) == s.delivered(&arrived, payload), "{what}");
                            assert_eq!(m.m_pkthdr().len.get() as usize, s.skip() + len);
                            // The payload alone (row 821 of `docs/OPENBSD_BUGS.md`), here and
                            // in the SA, whose two ends agree.
                            let mut want = vec![(IBYTES, len as u64)];
                            want.retain(|(_, n)| *n != 0);
                            assert_eq!(moved, want, "{what}");
                            let bytes = |t: &Tdb| t.tdb_cur_bytes.load(Ordering::Relaxed);
                            assert_eq!(bytes(&rx), bytes(&tx), "{what}");
                            assert_eq!(bytes(&rx), rx.counter(TdbCounters::TdbIbytes));
                        }
                        let sum = 1 + 13 + 64 + 700;
                        assert_eq!(rx.tdb_cur_bytes.load(Ordering::Relaxed), sum);
                        assert_eq!(tx.lock().tdb_rpl, base + 6);
                        assert_eq!(rx.lock().tdb_rpl, base + 5);
                    }
                }
            }
            all_back();
        }

        /// Two packets as they arrive, made with Python's `hmac` from RFC 4302 alone: the
        /// authenticator does not come from this tree.
        #[test]
        fn packets_made_elsewhere_are_received() {
            let _t = setup();
            // IPv4 with a security option, a record route on its way and HMAC-SHA2-256-128.
            let wire = hex(
                "48100050123440003933ace0c0000201c6336407820401020707080a00020101
                            1105000000004321000000019aefebe0dfd5ea1c02dd9db88960c4ea0035d431
                            001493a1676f6c64656e207061636b65",
            );
            let k: Vec<u8> = (0..32).collect();
            let rx = keyed(SHA256, &k, su(2), 64, false);
            let m = shared(|net| AhXform.input(chain(&[&wire]), &rx, 32, 9, net));
            let mut want = wire[..32].to_vec();
            want[9] = 17;
            want.extend(&wire[32 + 28..]);
            assert_eq!(contents(&m.expect("received")), want);

            // IPv6 with an option that changed on its way, HMAC-SHA1-96 and extended sequence
            // numbers, the high half at 1.
            let wire = hex(
                "600b12340034003d20010db800000000000000000000000120010db800010000
                            000000000000000233003e0401020304110400000000432100000005c9ebb9d8
                            86e4d754bdc6bc7e1f90c35000140000676f6c64656e207061636b65",
            );
            let k: Vec<u8> = (0x40..0x40 + 20).collect();
            let rx = keyed(SHA1, &k, su6(2), 64, true);
            rx.lock().tdb_rpl = 0x1_0000_0001;
            let m = shared(|net| AhXform.input(chain(&[&wire]), &rx, 48, 40, net));
            let mut want = wire[..48].to_vec();
            want[40] = 17;
            want.extend(&wire[48 + 24..]);
            assert_eq!(contents(&m.expect("received")), want);
            assert_eq!(rx.lock().tdb_rpl, 0x1_0000_0005);
            all_back();
        }

        /// A bit changed anywhere: the packet is received if the authenticator covers the same
        /// all the same, which it does for what routers may change and nothing else, and
        /// refused otherwise; a refusal leaves the SA as it was, its count of bytes too (U1,
        /// row 750 of `docs/OPENBSD_BUGS.md`).
        #[test]
        fn a_changed_bit_is_received_only_where_routers_write() {
            let _t = setup();
            let payload = pattern(21);
            for a in [SHA1, SHA512] {
                for s in &shapes() {
                    for esn in [false, true] {
                        let tx = ah(a, s, esn);
                        tx.lock().tdb_rpl = 5;
                        let m = chain(&[&s.packet(&payload)]);
                        let arrived = s.arrived(&contents(&send(&tx, s, m).expect("sent")));
                        let (skip, icv) = (s.skip(), s.skip() + a.ahlen());
                        let covered = &s.covers(a, &payload, 5)[..skip];
                        let mut rx = ah(a, s, esn);
                        let mut taken = Vec::new();
                        for bit in 0..arrived.len() * 8 {
                            let (at, what) = (bit / 8, std::format!("{} bit {bit}", s.name));
                            let mut bad = arrived.clone();
                            bad[at] ^= 1 << (bit % 8);
                            let mut h = bad[..skip].to_vec();
                            let cooked = match s.v6() {
                                false => massage_ip4(&mut h, false),
                                true => massage_ip6(&mut h, false),
                            };
                            let m = chain(&[&bad[..icv - 3], &bad[icv - 3..]]);
                            let (got, moved) = counted(&AHCOUNTERS, || receive(&rx, s, m));
                            if at < skip && cooked == Ok(()) && h == covered {
                                let m = got.unwrap_or_else(|| panic!("{what}: {moved:?}"));
                                assert!(contents(&m) == s.delivered(&bad, &payload), "{what}");
                                rx = ah(a, s, esn);
                                taken.push(at);
                                continue;
                            }
                            let why = match at {
                                _ if cooked.is_err() => HDROPS,
                                _ if at == skip + 1 => BADAUTHL,
                                _ => BADAUTH,
                            };
                            assert!(got.is_none(), "{what}");
                            assert_eq!(moved, [(why, 1)], "{what}");
                            untouched(&rx);
                        }

                        // The bytes with a bit that may change, for the headers alone.
                        taken.dedup();
                        match s.name {
                            // The service, the fragment's, the time to live, the checksum.
                            "ipv4" => assert_eq!(taken, [1, 6, 7, 8, 10, 11]),
                            // The version (the IP input's to check), the class, the flow, the
                            // hop limit, and the zones.
                            "ipv6" => assert_eq!(taken, [0, 1, 2, 3, 7, 10, 11, 26, 27]),
                            // The option's type while it is one that changes, and its data.
                            "ipv6 with options" => {
                                assert_eq!(taken, [0, 1, 2, 3, 7, 10, 11, 42, 44, 45, 46, 47]);
                            }
                            // Nothing of a route that is at its end.
                            "ipv6 with a route" => assert_eq!(taken, [0, 1, 2, 3, 7, 10, 11]),
                            // Within the two options that are zeroed.
                            _ => assert!(taken.iter().all(|b| *b < 12 || (24..38).contains(b))),
                        }
                    }
                }
            }
            all_back();
        }

        #[test]
        fn a_packet_cut_short_is_dropped() {
            let _t = setup();
            for s in &shapes() {
                let (tx, rx) = (ah(SHA256, s, false), ah(SHA256, s, false));
                let payload = pattern(9);
                let m = send(&tx, s, chain(&[&s.packet(&payload)])).expect("sent");
                let arrived = s.arrived(&contents(&m));
                let skip = s.skip();
                for len in skip..arrived.len() {
                    let m = chain(&[&arrived[..len]]);
                    let (got, moved) = counted(&AHCOUNTERS, || receive(&rx, s, m));
                    let why = match len - skip {
                        0..12 => HDROPS,
                        12..28 => BADAUTHL,
                        _ => BADAUTH,
                    };
                    assert!(got.is_none(), "{} {len}", s.name);
                    assert_eq!(moved, [(why, 1)], "{} {len}", s.name);
                    untouched(&rx);
                }
                // The packet itself, once.
                assert!(receive(&rx, s, chain(&[&arrived])).is_some());
                assert_eq!(rx.lock().tdb_rpl, 1);
                assert_eq!(rx.tdb_cur_bytes.load(Ordering::Relaxed), 9);
                assert_eq!(rx.counter(TdbCounters::TdbIbytes), 9);
                let m = chain(&[&arrived]);
                let (got, moved) = counted(&AHCOUNTERS, || receive(&rx, s, m));
                assert!(got.is_none() && moved == [(REPLAY, 1)]);
                assert_eq!(rx.tdb_cur_bytes.load(Ordering::Relaxed), 9);
            }
            all_back();
        }

        #[test]
        fn extended_numbers_go_over_the_wrap_of_the_low_half() {
            let _t = setup();
            let s = &shapes()[0];
            for a in [SHA1, SHA512] {
                let (tx, rx) = (ah(a, s, true), ah(a, s, true));
                tx.lock().tdb_rpl = 0x3_ffff_fffe;
                rx.lock().tdb_rpl = 0x3_ffff_ff00;
                let clear = s.packet(&pattern(40));
                let sent: Vec<Vec<u8>> = (0..5)
                    .map(|_| s.arrived(&contents(&send(&tx, s, chain(&[&clear])).expect("sent"))))
                    .collect();
                assert_eq!(tx.lock().tdb_rpl, 0x4_0000_0003);
                // Late ones among them.
                for i in [1usize, 3, 0, 2, 4] {
                    assert!(receive(&rx, s, chain(&[&sent[i]])).is_some(), "{i}");
                }
                assert_eq!(rx.lock().tdb_rpl, 0x4_0000_0002);

                // A receiver that takes the numbers for others, or for short ones, finds the
                // authenticator wrong: the high half is under it.
                let other = ah(a, s, true);
                other.lock().tdb_rpl = 0x9_ffff_ff00;
                let short = ah(a, s, false);
                for (rx, m) in [(&other, &sent[1]), (&short, &sent[4])] {
                    let (got, moved) = counted(&AHCOUNTERS, || receive(rx, s, chain(&[m])));
                    assert!(got.is_none() && moved == [(BADAUTH, 1)]);
                }
            }

            // Without them an SA sends the last number and then nothing (row 758 of
            // `docs/OPENBSD_BUGS.md`): not a 0, which every window refuses.
            let (tx, rx) = (ah(SHA1, s, false), ah(SHA1, s, false));
            tx.lock().tdb_rpl = 0xffff_ffff;
            let clear = s.packet(&pattern(40));
            let last = contents(&send(&tx, s, chain(&[&clear])).expect("the last"));
            assert!(receive(&rx, s, chain(&[&s.arrived(&last)])).is_some());
            for _ in 0..2 {
                let (got, moved) = counted(&AHCOUNTERS, || send(&tx, s, chain(&[&clear])));
                assert_eq!(got.err(), Some(Errno::EINVAL));
                assert_eq!(moved, [(WRAP, 1), (OUTPUT, 1), (OBYTES, 40)]);
            }

            // Without a window it goes round, as in the C, for a peer that has none either.
            let loose = || keyed(SHA1, &key(0xa5, 20), su(2), 0, false);
            let (tx, other) = (loose(), loose());
            tx.lock().tdb_rpl = 1 << 32;
            let m = send(&tx, s, chain(&[&clear])).expect("sent");
            let arrived = s.arrived(&contents(&m));
            assert_eq!(arrived[28..32], [0; 4]);
            assert!(receive(&other, s, chain(&[&arrived])).is_some());
            let (got, moved) = counted(&AHCOUNTERS, || receive(&rx, s, chain(&[&arrived])));
            assert!(got.is_none() && moved == [(WRAP, 1)]);
            drop(m);
            all_back();
        }

        /// Without a window (`tdb_wnd` 0) every packet that verifies is taken, however old, and
        /// the extended numbers count for nothing.
        /// Two CPUs with a copy each of one packet: both find its number free, and it is good on
        /// both. One takes it; the window is asked again once the authenticator is known.
        #[test]
        fn a_number_taken_while_a_packet_is_verified_is_not_taken_again() {
            let _t = setup();
            let slow = Slow::attach();
            for s in &shapes() {
                for copy in [false, true] {
                    let (tx, rx) = (ah(SHA256, s, false), ah(SHA256, s, false));
                    let m = send(&tx, s, chain(&[&s.packet(&pattern(40))])).expect("sent");
                    let m = chain(&[&s.arrived(&contents(&m))]);
                    if copy {
                        slow.beside_a_copy(&rx);
                    }
                    let (got, moved) = counted(&AHCOUNTERS, || receive(&rx, s, m));
                    assert_eq!(got.is_some(), !copy, "{}: {moved:?}", s.name);
                    assert_eq!(moved.contains(&(REPLAY, 1)), copy, "{}: {moved:?}", s.name);
                    assert_eq!(rx.lock().tdb_rpl, 1);
                }
            }
            all_back();
        }

        #[test]
        fn an_sa_without_a_window_takes_a_packet_twice() {
            let _t = setup();
            let s = &shapes()[0];
            let k = key(1, SHA256.key);
            let sa = || keyed(SHA256, &k, su(2), 0, true);
            let (tx, rx) = (sa(), sa());
            tx.lock().tdb_rpl = 0x7_0000_0000;
            let clear = s.packet(&pattern(40));
            let sent = contents(&send(&tx, s, chain(&[&clear])).expect("sent"));
            assert_eq!(sent, s.sealed(SHA256, &k, &clear, 0x7_0000_0000, false));
            let arrived = s.arrived(&sent);
            for _ in 0..2 {
                let m = receive(&rx, s, chain(&[&arrived])).expect("received");
                assert_eq!(contents(&m), s.delivered(&arrived, &pattern(40)));
            }
            assert_eq!(rx.lock().tdb_rpl, 1);
            all_back();
        }

        /// The hard limit of bytes ends the SA at a packet of its peer's, and only at one (U1,
        /// row 750 of `docs/OPENBSD_BUGS.md`).
        #[test]
        fn the_byte_lifetime_ends_the_sa_at_a_packet_that_verified() {
            let _t = setup();
            let s = &shapes()[0];
            let limited = |soft, hard| {
                let tdb = net(|net| {
                    let tdb = put(net, SPI, 1, 2, IPPROTO_AH);
                    let n = tdb.n.get_mut(net);
                    (n.tdb_soft_bytes, n.tdb_exp_bytes, n.tdb_wnd) = (soft, hard, 64);
                    tdb.lock().set_flags(TDBF_BYTES | TDBF_SOFT_BYTES);
                    tdb
                });
                init(&tdb, SHA1.id, &key(0xa5, SHA1.key)).expect("set up");
                tdb
            };
            expired();

            // 60 bytes of payload count as 60 (row 821): soft at the first, hard at the second.
            let clear = s.packet(&pattern(60));
            let (tx, rx) = (ah(SHA1, s, false), limited(60, 120));
            let arrived: Vec<Vec<u8>> = (0..2)
                .map(|_| s.arrived(&contents(&send(&tx, s, chain(&[&clear])).expect("sent"))))
                .collect();
            let mut forged = arrived[1].clone();
            forged[50] ^= 1;
            for _ in 0..5 {
                assert!(receive(&rx, s, chain(&[&forged])).is_none());
            }
            assert_eq!(expired(), [], "a forger does not end an SA");
            assert!(receive(&rx, s, chain(&[&arrived[0]])).is_some());
            assert_eq!(expired(), [(SPI, SADB_EXT_LIFETIME_SOFT)]);
            assert!(!rx.has_flags(TDBF_DELETED));
            let m = chain(&[&arrived[1]]);
            let (got, moved) = counted(&AHCOUNTERS, || receive(&rx, s, m));
            assert!(got.is_none() && moved == [(IBYTES, 60)]);
            assert_eq!(expired(), [(SPI, SADB_EXT_LIFETIME_HARD)]);
            assert!(rx.has_flags(TDBF_DELETED));

            // And the sender's side, which counts the payload alone.
            let tx = limited(60, 120);
            assert!(send(&tx, s, chain(&[&clear])).is_ok());
            assert_eq!(expired(), [(SPI, SADB_EXT_LIFETIME_SOFT)]);
            let (got, moved) = counted(&AHCOUNTERS, || send(&tx, s, chain(&[&clear])));
            assert_eq!(got.err(), Some(Errno::EINVAL));
            assert_eq!(moved, [(OUTPUT, 1), (OBYTES, 60)]);
            assert_eq!(expired(), [(SPI, SADB_EXT_LIFETIME_HARD)]);
            drop((tx, rx));
            all_back();
        }

        #[test]
        fn a_packet_too_big_for_its_family_is_refused() {
            let _t = setup();
            for (s, skip) in [(&shapes()[0], 20), (&shapes()[2], 40)] {
                let tdb = ah(SHA256, s, false);
                let most = IP_MAXPACKET - SHA256.ahlen() - skip;
                let big = |len: usize| {
                    let m = s.packet(&vec![7; len]);
                    chain(&[&m[..skip], &m[skip..30_000], &m[30_000..]])
                };
                let m = send(&tdb, s, big(most)).expect("the biggest");
                assert_eq!(plen(&m) as usize, IP_MAXPACKET);
                drop(m);
                let m = big(most + 1);
                let (got, moved) = counted(&AHCOUNTERS, || send(&tdb, s, m));
                assert_eq!(got.err(), Some(Errno::EMSGSIZE));
                assert_eq!(moved, [(OUTPUT, 1), (TOOBIG, 1)]);
                assert_eq!(tdb.lock().tdb_rpl, 2, "no number spent");
            }
            all_back();
        }

        /// What no SA of the tables is: one of another family, and one without an algorithm.
        #[test]
        fn an_sa_that_is_not_whole_passes_nothing() {
            let _t = setup();
            let s = &shapes()[0];
            let clear = s.packet(&pattern(40));
            let tdb = ah(SHA1, s, false);
            net(|net| tdb.n.get_mut(net).tdb_dst = SockaddrUnion::new());
            let (got, moved) = counted(&AHCOUNTERS, || send(&tdb, s, chain(&[&clear])));
            assert_eq!(got.err(), Some(Errno::EPFNOSUPPORT));
            assert_eq!(moved, [(NOPF, 1), (OUTPUT, 1)]);
            assert_eq!(tdb.tdb_cur_bytes.load(Ordering::Relaxed), 0);

            let tdb = net(|net| sa(net, SPI, su(1), su(2), IPPROTO_AH));
            let (got, moved) = counted(&AHCOUNTERS, || send(&tdb, s, chain(&[&clear])));
            assert_eq!(got.err(), Some(Errno::EINVAL));
            assert_eq!(moved, [(AHNOXFORM, 1), (OUTPUT, 1)]);
            let (got, moved) = counted(&AHCOUNTERS, || receive(&tdb, s, chain(&[&clear])));
            assert!(got.is_none() && moved == [(AHNOXFORM, 1)]);

            // Nor does an offset outside the headers, which no caller has, name a protocol.
            let (tx, rx) = (ah(SHA1, s, false), ah(SHA1, s, false));
            let m = send(&tx, s, chain(&[&clear])).expect("sent");
            let arrived = s.arrived(&contents(&m));
            drop(m);
            for protoff in [-1, 20] {
                let (got, moved) = counted(&AHCOUNTERS, || {
                    shared(|net| AhXform.input(chain(&[&arrived]), &rx, 20, protoff, net))
                });
                assert!(got.is_none() && moved.contains(&(HDROPS, 1)));
            }
            all_back();
        }

        /// Runs `f` again and again, each time with one more allocation granted before one is
        /// refused, of each pool and of the pages of `malloc(9)`, until it needs no more. `f`
        /// says whether it went through; it is given what will be refused and what to call when
        /// the refusals are to begin, and calls [`fed`] when they are to end.
        fn starved(mut f: impl FnMut(&str, &dyn Fn()) -> bool) {
            for what in ["mbufpl", "mcl2k", "cryptop", "pages"] {
                let mut granted = 0;
                while !f(what, &|| match what {
                    "pages" => fail_pages(granted, 1),
                    pool => fail_pool_after(pool, granted, 1),
                }) {
                    granted += 1;
                }
                assert!(granted > 0 || matches!(what, "mbufpl" | "mcl2k"), "{what}");
            }
        }

        fn fed() {
            fail_pool("", 0);
            fail_pages(0, 0);
        }

        /// Every allocation a packet to send makes, refused in turn: the packet is dropped and
        /// counted once, nothing leaks, whoever has its cluster too keeps its bytes, and the
        /// number spent is never sent again.
        #[test]
        fn a_packet_to_send_without_memory_is_dropped() {
            let _t = setup();
            for s in &shapes() {
                let (tx, rx) = (ah(SHA256, s, false), ah(SHA256, s, false));
                let xdata = malloc_out(M_XDATA);
                for (len, cut, share) in [
                    (40usize, 0usize, false),
                    (40, s.skip(), false),
                    // The headers in two mbufs.
                    (1400, s.skip() - 2, false),
                    (1400, 0, true),
                    // The headers in an mbuf of their own, before the shared cluster.
                    (1400, s.skip(), true),
                ] {
                    let payload = pattern(len);
                    let clear = s.packet(&payload);
                    starved(|what, refuse| {
                        let mut m = chain(&[&clear[..cut], &clear[cut..]]);
                        let other =
                            share.then(|| m_copym(&mut m, 0, M_COPYALL, M_DONTWAIT).unwrap());
                        refuse();
                        let (got, moved) = counted(&AHCOUNTERS, || send(&tx, s, m));
                        fed();
                        if let Some(other) = other {
                            assert!(contents(&other) == clear);
                            // The rest of the sender may write in the packet: it is its own.
                            let mut next = got.as_deref().ok();
                            while let Some(m) = next {
                                assert!(!m.is_readonly());
                                next = m.m_next().get();
                            }
                        }
                        let e = match got {
                            Ok(m) => {
                                let arrived = s.arrived(&contents(&m));
                                let m = receive(&rx, s, chain(&[&arrived]));
                                let m = m.expect("a number never sent");
                                assert!(contents(&m) == s.delivered(&arrived, &payload));
                                return true;
                            }
                            Err(e) => e,
                        };
                        assert_eq!(e, Errno::ENOBUFS);
                        let counts = |c| moved.contains(&(c, 1));
                        assert!(counts(HDROPS) != counts(CRYPTO), "{what}: {moved:?}");
                        assert!(what == "pages" || counts(CRYPTO) == (what == "cryptop"));
                        all_back();
                        assert_eq!(malloc_out(M_XDATA), xdata);
                        false
                    });
                }
            }
            all_back();
        }

        /// The same of a received packet, whose cluster another holder has too.
        #[test]
        fn a_received_packet_without_memory_is_dropped() {
            let _t = setup();
            for s in &shapes() {
                let tx = ah(SHA256, s, false);
                let payload = pattern(1000);
                let m = send(&tx, s, chain(&[&s.packet(&payload)])).expect("sent");
                let arrived = s.arrived(&contents(&m));
                drop(m);
                starved(|what, refuse| {
                    let rx = ah(SHA256, s, false);
                    let xdata = malloc_out(M_XDATA);
                    let mut m = chain(&[&arrived]);
                    let other = m_copym(&mut m, 0, M_COPYALL, M_DONTWAIT).expect("a copy");
                    assert!(m.is_readonly(), "shared");
                    refuse();
                    let mut moved = Vec::new();
                    let (got, noxform) = counted(&IPSEC_COUNTERS, || {
                        let (got, ahs) = counted(&AHCOUNTERS, || receive(&rx, s, m));
                        moved = ahs;
                        got
                    });
                    fed();
                    assert!(contents(&other) == arrived, "the other holder's bytes");
                    drop(other);
                    assert_eq!(malloc_out(M_XDATA), xdata);
                    if let Some(m) = got {
                        assert!(contents(&m) == s.delivered(&arrived, &payload));
                        return true;
                    }
                    assert_eq!(noxform, []);
                    let counts = |c| moved.contains(&(c, 1));
                    assert!(counts(HDROPS) != counts(CRYPTO), "{what}: {moved:?}");
                    assert!(what == "pages" || counts(CRYPTO) == (what == "cryptop"));
                    all_back();
                    false
                });
            }
            all_back();
        }

        /// A session the framework does not have (any more): `ipsec_noxform`, both ways.
        #[test]
        fn a_request_that_fails_drops_the_packet() {
            let _t = setup();
            for s in &shapes() {
                let (tx, rx) = (ah(SHA1, s, false), ah(SHA1, s, false));
                let clear = s.packet(&pattern(40));
                let m = send(&tx, s, chain(&[&clear])).expect("sent");
                let m = chain(&[&s.arrived(&contents(&m))]);
                for tdb in [&tx, &rx] {
                    let sid = shared(|net| tdb.n.get(net).tdb_cryptoid.load(Ordering::Relaxed));
                    assert_eq!(crypto_freesession(sid), Ok(()));
                }
                let (got, moved) = counted(&IPSEC_COUNTERS, || receive(&rx, s, m));
                assert!(got.is_none() && moved == [(NOXFORM, 1)]);
                untouched(&rx);
                let (got, moved) = counted(&IPSEC_COUNTERS, || send(&tx, s, chain(&[&clear])));
                assert_eq!(got.err(), Some(Errno::ENOENT));
                assert_eq!(moved, [(NOXFORM, 1)]);
            }
            all_back();
        }

        /// enc(4) gets the packet as it was, `M_AUTH` in the network's byte order (row 752 of
        /// `docs/OPENBSD_BUGS.md`).
        #[test]
        fn enc_is_told_what_protects_a_packet() {
            let t = setup();
            let (_, tap) = enc_tapped(&t, 0);
            let s = &shapes()[1];
            let clear = s.packet(&pattern(40));
            drop(send(&ah(SHA1, s, false), s, chain(&[&clear])).expect("sent"));
            let mut want = vec![0, 0, 0, 2];
            want.extend(SPI.to_be_bytes());
            want.extend(u32::from(M_AUTH).to_be_bytes());
            want.extend(&clear);
            assert_eq!(tap.packets(), [want]);
            drop(tap);
            all_back();
        }

        #[test]
        fn init_takes_what_the_c_takes() {
            let _t = setup();
            let try_init = |a: u8, len: usize| {
                let tdb = net(|net| sa(net, SPI, su(1), su(2), IPPROTO_AH));
                let r = init(&tdb, a, &key(2, len));
                shared(|net| {
                    let n = tdb.n.get(net);
                    let sid = n.tdb_cryptoid.load(Ordering::Relaxed);
                    assert_eq!(n.tdb_xform.is_some(), r.is_ok());
                    assert_eq!(n.tdb_authalgxform.is_some(), r.is_ok());
                    assert_eq!(sid != 0, r.is_ok());
                    assert_eq!(n.tdb_amxkey.is_some(), r.is_ok());
                    if let Some(k) = &n.tdb_amxkey {
                        assert_eq!(**k, key(2, len));
                    }
                    assert!(n.tdb_encalgxform.is_none() && n.tdb_emxkey.is_none());
                });
                r
            };
            for id in 0..=u8::MAX {
                let known = ALGS.iter().find(|a| a.id == id);
                for len in 0..80 {
                    let want = match known {
                        Some(a) if a.key == len => Ok(()),
                        _ => Err(Errno::EINVAL),
                    };
                    assert_eq!(try_init(id, len), want, "{id} with {len} bytes");
                }
            }

            // A cipher asked for with it is nothing to AH.
            let tdb = net(|net| sa(net, SPI, su(1), su(2), IPPROTO_AH));
            let k = key(2, 20);
            let ii = IpsecInit {
                ii_encalg: SADB_EALG_NULL,
                ii_enckey: &k,
                ii_authalg: SHA1.id,
                ii_authkey: &k,
                ..IpsecInit::default()
            };
            assert_eq!(net(|net| tdb_init(net, &tdb, XF_AH, &ii)), Ok(()));
            shared(|net| assert!(tdb.n.get(net).tdb_emxkey.is_none()));
        }

        /// Row 754 of `docs/OPENBSD_BUGS.md`: an SA whose session could not be made has no
        /// transform to end it. The C's then ends session 0, which counts one off the first
        /// driver's.
        #[test]
        fn a_failed_session_leaves_the_sa_and_the_driver_alone() {
            let _t = setup();
            let s = &shapes()[0];
            let (tx, rx) = (ah(SHA1, s, false), ah(SHA1, s, false));
            // The driver has SHA1 no more, for a new session.
            assert_eq!(crypto_unregister(0, CRYPTO_SHA1_HMAC), Ok(()));
            keys_dropped();
            let tdb = net(|net| sa(net, SPI, su(1), su(2), IPPROTO_AH));
            for _ in 0..5 {
                assert_eq!(init(&tdb, SHA1.id, &key(2, 20)), Err(Errno::EINVAL));
                assert_eq!(keys_dropped(), [(20, true)], "wiped");
            }
            shared(|net| {
                let n = tdb.n.get(net);
                assert!(n.tdb_xform.is_none() && n.tdb_authalgxform.is_none());
                assert!(n.tdb_amxkey.is_none() && tdb.lock().tdb_rpl == 0);
            });
            drop(tdb);

            let clear = s.packet(&pattern(40));
            let m = send(&tx, s, chain(&[&clear])).expect("the old sessions work");
            assert!(receive(&rx, s, chain(&[&s.arrived(&contents(&m))])).is_some());
            drop(m);

            // Both still count: the slot of a driver that left is free with the last of them.
            assert_eq!(
                crypto_unregister(0, CRYPTO_ALGORITHM_MAX as i32 + 1),
                Ok(())
            );
            drop(tx);
            assert_eq!(crypto_get_driverid(0), Ok(1));
            drop(rx);
            assert_eq!(crypto_get_driverid(0), Ok(0));
            all_back();
        }

        #[test]
        fn the_key_is_wiped_and_the_session_ends_with_the_sa() {
            let _t = setup();
            for a in ALGS {
                let tdb = ah(a, &shapes()[0], true);
                let sid = shared(|net| tdb.n.get(net).tdb_cryptoid.load(Ordering::Relaxed));
                assert_ne!(sid, 0);
                keys_dropped();
                drop(tdb);
                assert_eq!(keys_dropped(), [(a.key, true)], "{a:?}");
                assert_eq!(crypto_freesession(sid), Err(Errno::EINVAL), "ended");
            }
        }
    }
}
/* </TESTS> */

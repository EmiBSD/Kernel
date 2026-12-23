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
 * Copyright (C) 1995, 1996, 1997, 1998, 1999 by John Ioannidis,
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
 * Additional features in 1999 by Angelos D. Keromytis.
 *
 * Copyright (C) 1995, 1996, 1997, 1998, 1999 by John Ioannidis,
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
/* </LICENSES> */

/* <CODE> */
//! ESP (`netinet/ip_esp.c`, RFC 4303): the transform [`EspXform`], which encrypts and
//! authenticates the payload of a packet to send, with the padding ([`esp_padding`]) and the
//! trailer ([`esp_trailer`]) it asks for, and undoes it for a received one that proves to be its
//! peer's; and ESP's counters. And what the three transforms share, ESP's, AH's and IPComp's:
//! the HMACs PF_KEY names ([`ipsec_hmac`]), their crypto sessions ([`ipsec_newsession`],
//! [`ipsec_freesession`]), the anti-replay window ([`checkreplaywindow`],
//! [`ipsec_check_replay`]) and the number of an outgoing packet ([`ipsec_next_seq`]), the
//! comparison of an authenticator
//! ([`ipsec_icv_matches`]), a crypto request run over a packet ([`ipsec_crypt`]) and again when
//! its session moved ([`ipsec_crypto_invoke`]), the copy of a packet with a shared cluster
//! ([`ipsec_unshare`]), the room for a header or a trailer ([`ipsec_makespace`]), the removal of
//! a header from the middle of a packet ([`ipsec_strip_header`]), the longest packet of a family
//! ([`ipsec_maxpacket`]) and enc(4)'s sight of an outgoing packet ([`ipsec_output_tap`]).
//!
//! Upstream: sys/netinet/ip_esp.h @ 3ce1f3f79392
//! Upstream: sys/netinet/ip_esp.c @ 3ce1f3f79392
//! LZ: sys/netinet/ip_esp.rs@e8249449d905
//!
//! Written beside `bsd`'s running copy and not wired yet (N8.6c1): nothing calls it until
//! N8.7's flip (`docs/SCAFFOLDING.md`); differential tests in `bsd`'s
//! `sys/bsd/netinet/ip_esp.rs` hold the two windows, the two strips and the two transforms to
//! the same results.
//!
//! ## Deviations
//! - The bytes of a received packet count, in the statistics and in the SA's lifetime, once its
//!   authenticator was found right; the C counts them first, so a forger ends an SA
//!   (`docs/OPENBSD_BUGS.md` row 750). An SA without an authenticator keeps the C's order.
//! - An SA whose session the framework refused is as it was before `init`: it has no transform,
//!   so its end does not end session 0 (row 754).
//! - The next protocol of a received packet is written back in a cluster of the packet's own
//!   (`m_copyback`, row 493), so here the write can find none: the packet is then dropped
//!   (`esps_hdrops`). The C writes into the shared cluster, which cannot fail.
//! - A crypto request is invoked again after `EAGAIN` only when the framework gave it a new
//!   session. The C's six loops (`ip_esp.c:508`, `:959` and AH's and IPComp's) retry for ever,
//!   the kernel lock held, when the migration made none; here the error comes back and the
//!   transform drops the packet as for any failed request (`docs/OPENBSD_BUGS.md` row 561).
//! - An SA with a replay window and without ESN sends 2^32 - 1 packets and no more: the next
//!   one, whose number on the wire would be 0 again, is refused and counted (`esps_wrap`), as
//!   RFC 4303 (3.3.3) asks of a sender whose peer checks for replays. The C goes on from 0, and
//!   the peer drops what comes with no word to anybody (row 758, decision 67). Without a window
//!   the numbers go round, as in the C. The error is the one of an SA whose bytes are spent.
//! - With AES-GMAC and ESN the authenticator covers the whole packet, as RFC 4543 has it; the
//!   C's software driver leaves the first four bytes of the payload out, on both sides, so
//!   whoever is on the path can change them (row 759, decision 67; `crypto/cryptosoft.rs`).
//! - The header strip writes a shared cluster only after taking a copy of its own
//!   (`m_writable`, row 562), so it can fail with `ENOBUFS`; and it refuses with `EINVAL` a
//!   header that is not inside the packet, which the transforms have checked before.
//! - `DPRINTF` (`option ENCDEBUG`, not in GENERIC) prints nothing here.
//! - `NPFSYNC`'s call, `pfsync_update_tdb`, is behind the feature `pfsync`, on by default since
//!   N8.5j (`docs/SCAFFOLDING.md`).
//! - A replay counter of 0 refuses every packet as old, with ESN too (the C, with ESN, takes it
//!   as a number of the subspace before the first and leaves the refusal to the
//!   authenticator). No SA has it: the counter starts at 1 and only grows.
//! - The window forgets no number that is still inside it, here and in `bsd`'s copy. The C
//!   clears it whole when it advances by more numbers than went by on a young SA (after packet
//!   1 alone, packet 3 makes 1 acceptable again; `docs/OPENBSD_BUGS.md` row 564); here only
//!   when it advances by more than its full 2100. And the C finds the word of a number from its
//!   low 32 bits, but 2^32 is no multiple of its [`TDB_REPLAYMAX`] numbers, so with ESN the
//!   bitmap shifts at each wrap: it forgets up to three numbers, or takes numbers never
//!   received for duplicates (row 563); here the word comes from the 64-bit number.
//!
//! ## Redesign
//! - `checkreplaywindow` takes the two fields of the TDB it works on as `&mut`, which only the
//!   holder of the TDB's mutex can lend: the C's `MUTEX_ASSERT_LOCKED(&tdb->tdb_mtx)` is their
//!   type. It answers the high half of the sequence number or a [`Replay`], for the C's codes 1
//!   to 3 and an out parameter. The C reasons on the two halves, in four cases; here the packet's
//!   64-bit number is the first one at or after the window's start with the low half received,
//!   and the cases are its order against the last number accepted.
//! - The window's test and `esp_trailer` name the counter of a refusal once, in the caller's
//!   `match` or in the error itself.
//! - The header strip was written three times in the C (ESP's, AH's, IPComp's input) and once in
//!   LZ (`esp_strip_header`, over `&'static Mbuf`s and one `ptr::copy`). Here the packet is
//!   borrowed whole and the packet's length is written once, at the end. The C unlinks the
//!   chain to trim one mbuf's tail; here its length is set, so nothing is unlinked.
//! - `espcounters` is the per-CPU [`ESPCOUNTERS`] (LZ: an array of atomics in
//!   `ipsec_input.rs`), beside the functions that count in it.
//! - What the C writes out in each transform's input and output is one function here:
//!   [`ipsec_check_replay`], [`ipsec_next_seq`] (each with the mutex and pfsync's call in it),
//!   [`ipsec_icv_matches`], [`ipsec_unshare`], [`ipsec_crypt`], [`ipsec_output_tap`] and, in
//!   `ip_ipsp.rs`, `tdb_account_bytes`.
//! - The transform is an [`IpsecXform`]: it takes the packet and gives it back, and the caller
//!   goes on with it (the C ends in `ipsec_common_input_cb` or `ipsp_process_done`, and `goto
//!   drop` frees it). A refusal is counted where it is found and drops the packet with its
//!   owner; so an unverified packet has one way out, and it is not to the caller.
//! - `init` finds the algorithms and checks the keys before it touches the SA, copies the keys
//!   and makes the session next, and writes the SA last. A key is a `SaKey`, wiped when it is
//!   dropped, so no error path has one to remember.
//! - The two descriptors of a request are built by one function each, for both directions
//!   (the C writes them four times); the list of the HMACs, which `ah_init` has too, is
//!   [`ipsec_hmac`].
//! - The authenticator computed for a received packet is compared through a copy that is wiped
//!   (the C leaves it on the stack): for a forged packet it is the right answer.
//! - The three bytes `esp_trailer` reads are decrypted plaintext, copied to the caller's stack;
//!   a cluster that the strip replaces, and its copy, hold the plaintext of the packet and are
//!   freed as any packet's (the C's rule: a packet is not wiped).

use core::sync::atomic::{AtomicU64, Ordering};

use hal::mem::malloc::M_WAITOK;
use hal::random::arc4random_buf;
use hal::sync::klock;
use hal::sync::netlock::{NetReader, NetWriter};
use hal::sync::percpu::Counters;
use libkern::mem::timingsafe_bcmp::timingsafe_bcmp;
use sysdefs::base::endian::htonl;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::SaFamily;
use sysdefs::net::bpf::BPF_DIRECTION_OUT;
use sysdefs::net::if_enc::Enchdr;
use sysdefs::net::pfkeyv2::{
    SADB_AALG_MD5HMAC, SADB_AALG_NONE, SADB_AALG_SHA1HMAC, SADB_EALG_3DESCBC, SADB_EALG_NONE,
    SADB_EALG_NULL, SADB_X_AALG_AES128GMAC, SADB_X_AALG_AES192GMAC, SADB_X_AALG_AES256GMAC,
    SADB_X_AALG_CHACHA20POLY1305, SADB_X_AALG_RIPEMD160HMAC, SADB_X_AALG_SHA2_256,
    SADB_X_AALG_SHA2_384, SADB_X_AALG_SHA2_512, SADB_X_EALG_AES, SADB_X_EALG_AESCTR,
    SADB_X_EALG_AESGCM16, SADB_X_EALG_AESGMAC, SADB_X_EALG_BLF, SADB_X_EALG_CAST,
    SADB_X_EALG_CHACHA20POLY1305,
};
use sysdefs::net::socket::{AF_INET, AF_INET6};
use sysdefs::netinet::in_::IPPROTO_ESP;
use sysdefs::netinet::ip::IP_MAXPACKET;
use sysdefs::netinet::ip_esp::{Espstat, EspstatCounters};
use sysdefs::netinet::ip_ipsp::{
    AH_HMAC_INITIAL_RPL, AH_HMAC_MAX_HASHLEN, IpsecCounters, TDB_REPLAYMAX, TDB_REPLAYWASTE,
    TDB_SEEN_WORDS, TDBF_ESN, TdbCounters, XF_ESP,
};
use sysdefs::netinet::ip6::IPV6_MAXPACKET;

use crate::crypto::crypto::{crypto_freesession, crypto_getreq, crypto_invoke, crypto_newsession};
use crate::crypto::cryptodev::{
    CRD_F_ENCRYPT, CRD_F_ESN, CRD_F_IV_EXPLICIT, CRYPTO_AES_CTR, CRYPTO_AES_GCM_16,
    CRYPTO_AES_GMAC, CRYPTO_CHACHA20_POLY1305, CRYPTO_ESN, CRYPTO_F_IMBUF, CrpData, CrpKey,
    CryptoBuf, Cryptodesc, Cryptoini, Cryptop,
};
use crate::crypto::xform::{
    AuthHash, EncXform, auth_hash_chacha20_poly1305, auth_hash_gmac_aes_128,
    auth_hash_gmac_aes_192, auth_hash_gmac_aes_256, auth_hash_hmac_md5_96,
    auth_hash_hmac_ripemd_160_96, auth_hash_hmac_sha1_96, auth_hash_hmac_sha2_256_128,
    auth_hash_hmac_sha2_384_192, auth_hash_hmac_sha2_512_256, enc_xform_3des, enc_xform_aes,
    enc_xform_aes_ctr, enc_xform_aes_gcm, enc_xform_aes_gmac, enc_xform_blf, enc_xform_cast5,
    enc_xform_chacha20_poly1305, enc_xform_null,
};
use crate::dev::rnd::Wiped;
use crate::net::bpf::bpf_mtap_hdr;
use crate::net::if_enc::enc_getif;
use crate::net::mbuf::{
    M_AUTH, M_CONF, M_DONTWAIT, Mbuf, MbufBox, m_adj, m_copyback, m_copydata, m_dup_pkt,
    m_getptr_mut, m_makespace, m_writable,
};
use crate::netinet::ip_ipsp::{
    IpsecInit, IpsecXform, SaKey, Tdb, TdbN, ipsecstat_inc, tdb_account_bytes, tdbstat_add,
};

/// `ESPS_NCOUNTERS`: the number of ESP's counters.
pub const ESPS_NCOUNTERS: usize = EspstatCounters::EspsNcounters as usize;

/// The ESP header before the IV: the SPI and, at [`ESP_SEQ`], the sequence number.
const ESP_HLEN: i32 = 8;

/// Where the header has the 32-bit sequence number.
const ESP_SEQ: i32 = 4;

/// Why [`checkreplaywindow`] refuses a sequence number; the C's codes 1, 2 and 3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Replay {
    /// The number is 0, or the 64-bit counter would wrap (`*_wrap`).
    Wrapped,
    /// Older than the window (`*_replay`).
    Old,
    /// Inside the window and received already (`*_replay`).
    Duplicate,
}

impl Replay {
    /// ESP's counter of the refusal.
    fn espstat(self) -> EspstatCounters {
        match self {
            Self::Wrapped => EspstatCounters::EspsWrap,
            Self::Old | Self::Duplicate => EspstatCounters::EspsReplay,
        }
    }
}

/// `XF_ESP` of `xformsw`: the encapsulating security payload.
pub struct EspXform;

/// `espcounters`: ESP's statistics, per CPU.
pub static ESPCOUNTERS: Counters<ESPS_NCOUNTERS> = Counters::new();

/// `espstat_inc(c)`.
#[inline]
pub fn espstat_inc(c: EspstatCounters) {
    ESPCOUNTERS.inc(c as usize);
}

/// `espstat_add(c, v)`.
#[inline]
pub fn espstat_add(c: EspstatCounters, v: u64) {
    ESPCOUNTERS.add(c as usize, v);
}

/// Runs `crp` over `d`, again whenever the framework moved it to a new session, which is stored
/// in the SA's `cryptoid` unless that is 0 (an SA being torn down). The caller holds the
/// kernel lock, as `crypto_invoke` asserts.
pub fn ipsec_crypto_invoke(
    crp: &mut Cryptop,
    d: &mut CrpData<'_>,
    cryptoid: &AtomicU64,
) -> Result<(), Errno> {
    loop {
        let sid = crp.crp_sid;
        match crypto_invoke(crp, d) {
            Err(Errno::EAGAIN) if crp.crp_sid != sid => {
                // Reset the session ID. The kernel lock orders it.
                if cryptoid.load(Ordering::Relaxed) != 0 {
                    cryptoid.store(crp.crp_sid, Ordering::Relaxed);
                }
            }
            r => return r,
        }
    }
}

/// The anti-replay check of the received packet `m` against the window of its SA, `tdb`, under
/// the SA's mutex: `off` is where the packet has its 32-bit sequence number, which the caller
/// knows to be inside it. As [`checkreplaywindow`]: before the authentication without `commit`,
/// after it with it. pfsync(4) is told of a number taken, with the net lock's witness `net`.
pub fn ipsec_check_replay(
    #[cfg_attr(not(feature = "pfsync"), allow(unused_variables))] net: &NetReader<'_>,
    tdb: &Tdb,
    m: &Mbuf,
    off: i32,
    commit: bool,
) -> Result<u32, Replay> {
    let mut seq = [0u8; 4];
    m_copydata(m, off, &mut seq);

    let mut g = tdb.lock();
    let esn = g.has_flags(TDBF_ESN);
    let w = &mut *g;
    let seqh = checkreplaywindow(
        esn,
        &mut w.tdb_rpl,
        &mut w.tdb_seen,
        u32::from_be_bytes(seq),
        commit,
    )?;
    drop(g);

    #[cfg(feature = "pfsync")]
    if commit {
        crate::net::if_pfsync::pfsync_update_tdb(net, tdb, false);
    }
    Ok(seqh)
}

/// The 64-bit sequence number of the next packet sent on the SA `tdb`, whose replay window is
/// `wnd` (`tdb_rpl++` under its mutex): the header carries the low half, the authenticator covers
/// the high one with ESN, and the counter-mode ciphers make their IV of the whole. No two packets
/// of an SA have the same. `None`, and none is taken, when the SA has a window and no ESN and the
/// low half would be 0 again: its numbers are spent. pfsync(4) is told of one taken, with the
/// net lock's witness `net`.
pub fn ipsec_next_seq(
    #[cfg_attr(not(feature = "pfsync"), allow(unused_variables))] net: &NetReader<'_>,
    tdb: &Tdb,
    wnd: u8,
) -> Option<u64> {
    let mut g = tdb.lock();
    let seq = g.tdb_rpl;
    if wnd > 0 && seq > u64::from(u32::MAX) && !g.has_flags(TDBF_ESN) {
        return None;
    }
    g.tdb_rpl = seq.wrapping_add(1);
    drop(g);

    #[cfg(feature = "pfsync")]
    crate::net::if_pfsync::pfsync_update_tdb(net, tdb, true);
    Some(seq)
}

/// Whether the authenticator the crypto framework computed, which it left at `off` of `m`, is
/// `icv`, the one the packet came with: compared in constant time (`timingsafe_bcmp`), whole.
/// Never for an empty `icv` or one longer than any authenticator. The copy of the one computed
/// is wiped: for a packet that was forged it is the answer its sender looks for.
pub fn ipsec_icv_matches(m: &Mbuf, off: i32, icv: &[u8]) -> bool {
    let mut calc = Wiped([0u8; AH_HMAC_MAX_HASHLEN]);
    match calc.get_mut(..icv.len()) {
        Some(calc) if !calc.is_empty() => {
            m_copydata(m, off, calc);
            !timingsafe_bcmp(icv, calc)
        }
        _ => false,
    }
}

/// The packet `m`, about to be encapsulated in place, with no mbuf that is read-only: itself,
/// or a copy when a cluster of it is shared. `None` when there is no memory for the copy; the
/// packet is freed then.
pub fn ipsec_unshare(m: MbufBox) -> Option<MbufBox> {
    let mut next = Some(&*m);
    while let Some(mi) = next {
        if mi.is_readonly() {
            return m_dup_pkt(&m, 0, M_DONTWAIT);
        }
        next = mi.m_next().get();
    }
    Some(m)
}

/// Makes room for `len` bytes at `at` of the packet `m`, which shares no cluster, and lends
/// them; what they hold is whatever the mbuf held. `None` when there is no mbuf for them.
pub fn ipsec_makespace(m: &mut Mbuf, at: i32, len: i32) -> Option<&mut [u8]> {
    let (mo, roff) = m_makespace(m, at, len)?;
    let (start, len) = (usize::try_from(roff).ok()?, usize::try_from(len).ok()?);
    mo.data_mut()?.get_mut(start..start + len)
}

/// The longest packet of the address family `af`; `None` for one IPsec does not have.
pub fn ipsec_maxpacket(af: SaFamily) -> Option<i32> {
    Some(match af {
        AF_INET => IP_MAXPACKET as i32,
        AF_INET6 => IPV6_MAXPACKET as i32,
        _ => return None,
    })
}

/// Shows enc(4) the packet `m`, which the SA `tdb` is about to encapsulate: counted on the
/// interface of the SA's routing domain, and tapped behind a `struct enchdr` with `flags`, the
/// protection it gets (`M_CONF`, `M_AUTH`) in the byte order each caller's C has (ESP the
/// host's, AH the network's: `docs/OPENBSD_BUGS.md` row 752).
pub fn ipsec_output_tap(net: &NetReader<'_>, tdb: &Tdb, m: &Mbuf, flags: u32) {
    let n = tdb.n.get(net);
    let Some(encif) = enc_getif(net, tdb.tdb_rdomain, n.tdb_tap) else {
        return;
    };
    let (packets, bytes) = (encif.if_opackets(), encif.if_obytes());
    packets.set(packets.get().wrapping_add(1));
    bytes.set(bytes.get().wrapping_add(plen(m) as u64));

    if encif.if_bpf.is_set() {
        let hdr = Enchdr {
            af: htonl(u32::from(n.tdb_dst.sa_family())),
            spi: n.tdb_spi,
            flags,
        };
        // Whether a filter wants the packet dropped does not count here, as in the C.
        let _ = bpf_mtap_hdr(&encif.if_bpf, &hdr.to_bytes(), m, BPF_DIRECTION_OUT);
    }
}

/// `m->m_pkthdr.len`.
fn plen(m: &Mbuf) -> i32 {
    m.m_pkthdr().len.get()
}

/// Removes the `hlen` bytes at `skip` of the packet `m`: the header of ESP, AH or IPComp, once
/// its transform is done with it. The bytes may start an mbuf, end one and go on in the next
/// ones, or lie inside one, whose rest is then moved down over them.
///
/// `EINVAL` when they are not inside the packet, `ENOBUFS` when the mbuf's cluster is shared
/// and there is none for a copy; the packet is as it was then, and the caller drops it.
pub fn ipsec_strip_header(m: &mut Mbuf, skip: i32, hlen: i32) -> Result<(), Errno> {
    let plen = plen(m);
    if skip < 0 || hlen < 0 || skip.checked_add(hlen).is_none_or(|end| end > plen) {
        return Err(Errno::EINVAL);
    }

    let (m1, roff) = m_getptr_mut(m, skip).ok_or(Errno::EINVAL)?;
    let (start, end) = (roff as usize, (roff + hlen) as usize);
    let len = m1.m_len().get() as usize;
    if roff == 0 {
        // The header is at the beginning of the mbuf, and may go on in the next.
        m_adj(m1, hlen);
    } else if end >= len {
        // It ends the mbuf: what is left of it is at the beginning of the rest of the chain.
        if let Some(next) = m1.m_next().get() {
            m_adj(next, (end - len) as i32);
        }
        m1.m_len().set(start as u32);
    } else {
        // It is inside the mbuf: the data after it moves over it.
        let data = m_writable(m1, M_DONTWAIT).ok_or(Errno::ENOBUFS)?;
        data.copy_within(end.., start);
        m1.m_len().set((len - (end - start)) as u32);
    }
    m.m_pkthdr().len.set(plen - hlen);
    Ok(())
}

/// Makes a crypto(9) session of the algorithms `cri`, under the kernel lock.
pub fn ipsec_newsession(cri: &[Cryptoini<'_>]) -> Result<u64, Errno> {
    klock::kernel_lock();
    let sid = crypto_newsession(cri, 0);
    klock::kernel_unlock();
    sid
}

/// Ends the crypto(9) session of an SA, whose id is 0 from then on, under the kernel lock.
pub fn ipsec_freesession(n: &mut TdbN) -> Result<(), Errno> {
    let sid = core::mem::take(n.tdb_cryptoid.get_mut());
    klock::kernel_lock();
    let r = crypto_freesession(sid);
    klock::kernel_unlock();
    r
}

/// The bits of `key`, as crypto(9) counts them. No key is longer than an algorithm's.
pub(crate) fn klen(key: &[u8]) -> i32 {
    key.len() as i32 * 8
}

/// The cipher PF_KEY names `alg`, if ESP has it.
fn esp_cipher(alg: u8) -> Option<&'static EncXform> {
    Some(match alg {
        SADB_EALG_NULL => &enc_xform_null,
        SADB_EALG_3DESCBC => &enc_xform_3des,
        SADB_X_EALG_AES => &enc_xform_aes,
        SADB_X_EALG_AESCTR => &enc_xform_aes_ctr,
        SADB_X_EALG_AESGCM16 => &enc_xform_aes_gcm,
        SADB_X_EALG_AESGMAC => &enc_xform_aes_gmac,
        SADB_X_EALG_CHACHA20POLY1305 => &enc_xform_chacha20_poly1305,
        SADB_X_EALG_BLF => &enc_xform_blf,
        SADB_X_EALG_CAST => &enc_xform_cast5,
        _ => return None,
    })
}

/// The HMAC PF_KEY names `alg`: AH's authenticators, all of them, and ESP's but for the ones
/// of its combined modes.
pub fn ipsec_hmac(alg: u8) -> Option<&'static AuthHash> {
    Some(match alg {
        SADB_AALG_MD5HMAC => &auth_hash_hmac_md5_96,
        SADB_AALG_SHA1HMAC => &auth_hash_hmac_sha1_96,
        SADB_X_AALG_RIPEMD160HMAC => &auth_hash_hmac_ripemd_160_96,
        SADB_X_AALG_SHA2_256 => &auth_hash_hmac_sha2_256_128,
        SADB_X_AALG_SHA2_384 => &auth_hash_hmac_sha2_384_192,
        SADB_X_AALG_SHA2_512 => &auth_hash_hmac_sha2_512_256,
        _ => return None,
    })
}

/// The authenticator PF_KEY names `alg`, if ESP has it.
fn esp_authenticator(alg: u8) -> Option<&'static AuthHash> {
    Some(match alg {
        SADB_X_AALG_AES128GMAC => &auth_hash_gmac_aes_128,
        SADB_X_AALG_AES192GMAC => &auth_hash_gmac_aes_192,
        SADB_X_AALG_AES256GMAC => &auth_hash_gmac_aes_256,
        SADB_X_AALG_CHACHA20POLY1305 => &auth_hash_chacha20_poly1305,
        _ => return ipsec_hmac(alg),
    })
}

/// `esp_init`: sets the SA up with a cipher, an authenticator or both. `EINVAL` for neither,
/// for one ESP does not have and for a key it does not take; the session's error otherwise.
/// The SA is as it was then.
fn esp_init(net: &mut NetWriter<'_>, tdb: &Tdb, ii: &IpsecInit<'_>) -> Result<(), Errno> {
    if ii.ii_encalg == SADB_EALG_NONE && ii.ii_authalg == SADB_AALG_NONE {
        return Err(Errno::EINVAL);
    }

    let espx = match ii.ii_encalg {
        SADB_EALG_NONE => None,
        alg => Some(esp_cipher(alg).ok_or(Errno::EINVAL)?),
    };
    let enckey = ii.ii_enckey;
    if let Some(x) = espx
        && !(usize::from(x.minkey)..=usize::from(x.maxkey)).contains(&enckey.len())
    {
        return Err(Errno::EINVAL);
    }

    // A combined mode authenticates with the key it encrypts with, whatever the message says.
    let (authalg, authkey) = match ii.ii_encalg {
        SADB_X_EALG_AESGCM16 | SADB_X_EALG_AESGMAC => {
            let alg = match enckey.len() {
                20 => SADB_X_AALG_AES128GMAC,
                28 => SADB_X_AALG_AES192GMAC,
                36 => SADB_X_AALG_AES256GMAC,
                _ => ii.ii_authalg,
            };
            (alg, enckey)
        }
        SADB_X_EALG_CHACHA20POLY1305 => (SADB_X_AALG_CHACHA20POLY1305, enckey),
        _ => (ii.ii_authalg, ii.ii_authkey),
    };
    let esph = match authalg {
        SADB_AALG_NONE => None,
        alg => Some(esp_authenticator(alg).ok_or(Errno::EINVAL)?),
    };
    if esph.is_some_and(|h| authkey.len() != usize::from(h.keysize)) {
        return Err(Errno::EINVAL);
    }

    // Save the raw keys: PF_KEY gives them back.
    let save = |key: &[u8]| SaKey::new(key, M_WAITOK).ok_or(Errno::ENOMEM);
    let emxkey = espx.map(|_| save(enckey)).transpose()?;
    let amxkey = esph.map(|_| save(authkey)).transpose()?;

    // Initialize crypto session: the cipher, the authenticator, and ESN for the latter.
    let n = tdb.n.get_mut(net);
    let mut cri = [Cryptoini::default(); 3];
    let mut ncri = 0;
    let esn = esph.is_some() && n.tdb_wnd > 0 && tdb.has_flags(TDBF_ESN);
    for ini in [
        espx.map(|x| Cryptoini::new(x.type_, klen(enckey), enckey)),
        esph.map(|h| Cryptoini::new(h.type_, klen(authkey), authkey)),
        esn.then(|| Cryptoini::new(CRYPTO_ESN, 0, &[])),
    ]
    .into_iter()
    .flatten()
    {
        cri[ncri] = ini;
        ncri += 1;
    }
    let sid = ipsec_newsession(&cri[..ncri])?;

    n.tdb_xform = Some(&EspXform);
    n.tdb_cryptoid = AtomicU64::new(sid);
    n.tdb_encalgxform = espx;
    n.tdb_authalgxform = esph;
    n.tdb_ivlen = espx.map_or(0, |x| x.ivsize);
    n.tdb_emxkey = emxkey;
    n.tdb_amxkey = amxkey;
    tdb.lock().tdb_rpl = AH_HMAC_INITIAL_RPL;
    Ok(())
}

/// `esp_zeroize`: the keys wiped ([`SaKey`]'s drop) and the session, with its schedules, ended.
fn esp_zeroize(n: &mut TdbN) -> Result<(), Errno> {
    drop(n.tdb_amxkey.take());
    drop(n.tdb_emxkey.take());
    ipsec_freesession(n)
}

/// The sizes of an SA's encapsulation: the header (SPI, sequence number and IV) and the
/// authenticator.
fn esp_sizes(n: &TdbN) -> (i32, i32) {
    let alen = n.tdb_authalgxform.map_or(0, |h| i32::from(h.authsize));
    (ESP_HLEN + i32::from(n.tdb_ivlen), alen)
}

/// The descriptor of the cipher `x` for a packet of `len` bytes, from its header at `skip` to
/// its authenticator: what is between the IV and the authenticator.
fn esp_cipher_desc(n: &TdbN, x: &EncXform, len: i32, skip: i32) -> Cryptodesc {
    let (hlen, alen) = esp_sizes(n);
    let mut d = Cryptodesc::EMPTY;
    d.crd_alg = x.type_;
    d.crd_key = CrpKey::First;
    d.crd_klen = n.tdb_emxkey.as_deref().map_or(0, klen);
    d.crd_skip = skip + hlen;
    d.crd_inject = d.crd_skip - i32::from(n.tdb_ivlen);
    // GMAC encrypts nothing.
    if x.type_ != CRYPTO_AES_GMAC {
        d.crd_len = len - (skip + hlen + alen);
    }
    d
}

/// The descriptor of the authenticator `h` for the same packet, whose sequence number is
/// `seqh` in its high half: all but the authenticator itself, which goes last.
fn esp_auth_desc(tdb: &Tdb, n: &TdbN, h: &AuthHash, len: i32, skip: i32, seqh: u32) -> Cryptodesc {
    let alen = i32::from(h.authsize);
    let mut d = Cryptodesc::EMPTY;
    d.crd_alg = h.type_;
    d.crd_key = CrpKey::Second;
    d.crd_klen = n.tdb_amxkey.as_deref().map_or(0, klen);
    d.crd_skip = skip;
    d.crd_inject = len - alen;
    d.crd_len = match n.tdb_encalgxform {
        // The cipher's descriptor covers the rest, which is authenticated encrypted.
        Some(x) if matches!(x.type_, CRYPTO_AES_GCM_16 | CRYPTO_CHACHA20_POLY1305) => ESP_HLEN,
        _ => len - (skip + alen),
    };
    if n.tdb_wnd > 0 && tdb.has_flags(TDBF_ESN) {
        d.set_crd_esn(seqh.to_be_bytes());
        d.crd_flags |= CRD_F_ESN;
    }
    d
}

/// Runs the request `crp`, its descriptors filled, over the packet `m` on the SA's session.
/// `ipsec_noxform` counts a failure.
pub fn ipsec_crypt(m: &mut Mbuf, n: &TdbN, crp: &mut Cryptop) -> Result<(), Errno> {
    crp.crp_flags = CRYPTO_F_IMBUF;
    crp.crp_sid = n.tdb_cryptoid.load(Ordering::Relaxed);
    let mut d = CrpData {
        buf: CryptoBuf::Mbuf(m),
        mac: None,
        keys: [&n.tdb_emxkey, &n.tdb_amxkey].map(|k| k.as_deref().unwrap_or_default()),
    };
    ipsec_crypto_invoke(crp, &mut d, &n.tdb_cryptoid)
        .inspect_err(|_| ipsecstat_inc(IpsecCounters::IpsecNoxform))
}

/// The bytes of a received packet's payload: in the statistics, and in the SA's lifetime.
fn esp_account_input(net: &NetReader<'_>, tdb: &Tdb, bytes: i32) -> Result<(), Errno> {
    let bytes = u64::from(bytes.unsigned_abs());
    tdbstat_add(tdb, TdbCounters::TdbIbytes, bytes);
    espstat_add(EspstatCounters::EspsIbytes, bytes);
    tdb_account_bytes(net, tdb, bytes)
}

/// Counts the refusal of a received packet, which its owner drops.
fn drop_input(c: EspstatCounters) -> Option<MbufBox> {
    espstat_inc(c);
    None
}

/// Counts the refusal of a packet to send, which its owner drops, for the caller's `e`.
fn drop_output(c: EspstatCounters, e: Errno) -> Errno {
    espstat_inc(c);
    e
}

/// `esp_input`: the packet `m` out of its ESP header and trailer, which follow the `skip`
/// bytes of its IP headers; the byte at `protoff`, which named ESP, names the payload's
/// protocol again. `None` when it is refused, counted and dropped.
///
/// The framework computes the authenticator over the packet as it came and decrypts it in
/// one request, as in the C (a combined mode knows no other way); nothing looks at a decrypted
/// byte, and no one gets the packet, before the authenticator is found right.
fn esp_input(
    mut m: MbufBox,
    tdb: &Tdb,
    skip: i32,
    protoff: i32,
    net: &NetReader<'_>,
) -> Option<MbufBox> {
    let n = tdb.n.get(net);
    let (esph, espx) = (n.tdb_authalgxform, n.tdb_encalgxform);
    let (hlen, alen) = esp_sizes(n);
    let len = plen(&m);

    let paylen = len - (skip + hlen + alen);
    if paylen <= 0 {
        return drop_input(EspstatCounters::EspsBadilen);
    }
    // Verify payload length is multiple of encryption algorithm block size.
    if espx.is_some_and(|x| paylen % i32::from(x.blocksize) != 0) {
        return drop_input(EspstatCounters::EspsBadilen);
    }

    // Replay window checking, if appropriate -- no value commitment.
    let mut seqh = 0;
    if n.tdb_wnd > 0 {
        match ipsec_check_replay(net, tdb, &m, skip + ESP_SEQ, false) {
            Ok(h) => seqh = h,
            Err(r) => return drop_input(r.espstat()),
        }
    }

    // The counters: without an authenticator every packet is taken for its sender's. A packet
    // that has one is counted below, once it proved to be.
    if esph.is_none() {
        esp_account_input(net, tdb, paylen).ok()?;
    }

    let Some(mut crp) = crypto_getreq(i32::from(esph.is_some()) + i32::from(espx.is_some())) else {
        return drop_input(EspstatCounters::EspsCrypto);
    };
    crp.crp_ilen = len; // Total input length
    let mut icv = [0u8; AH_HMAC_MAX_HASHLEN];
    let icv = &mut icv[..alen as usize];
    let mut desc = crp.desc_mut().iter_mut();
    if let Some(h) = esph
        && let Some(d) = desc.next()
    {
        *d = esp_auth_desc(tdb, n, h, len, skip, seqh);
        // Copy the authenticator: the one computed takes its place.
        m_copydata(&m, len - alen, icv);
    }
    if let Some(x) = espx
        && let Some(d) = desc.next()
    {
        *d = esp_cipher_desc(n, x, len, skip);
    }
    ipsec_crypt(&mut m, n, &mut crp).ok()?;
    drop(crp);

    // If authentication was performed, check now.
    if esph.is_some() {
        if !ipsec_icv_matches(&m, len - alen, icv) {
            return drop_input(EspstatCounters::EspsBadauth);
        }
        // Remove trailing authenticator
        m_adj(&m, -alen);
        esp_account_input(net, tdb, paylen).ok()?;
    }

    // Replay window checking, if appropriate: the number is taken.
    if n.tdb_wnd > 0
        && let Err(r) = ipsec_check_replay(net, tdb, &m, skip + ESP_SEQ, true)
    {
        return drop_input(r.espstat());
    }

    // Remove the ESP header and IV from the mbuf.
    if ipsec_strip_header(&mut m, skip, hlen).is_err() {
        return drop_input(EspstatCounters::EspsHdrops);
    }

    // The last three bytes of decrypted data tell the padding and the next protocol.
    let mut lastthree = [0u8; 3];
    m_copydata(&m, plen(&m) - 3, &mut lastthree);
    let (trim, nxt) = match esp_trailer(lastthree, plen(&m), skip) {
        Ok(t) => t,
        Err(c) => return drop_input(c),
    };

    // Trim the mbuf chain to remove the padding, and restore the Next Protocol field.
    m_adj(&m, -trim);
    if m_copyback(&mut m, protoff, &[nxt], M_DONTWAIT).is_err() {
        return drop_input(EspstatCounters::EspsHdrops);
    }
    Some(m)
}

/// `esp_output`: the payload of the packet `m`, which follows the `skip` bytes of its IP
/// headers, inside ESP: a header before it, the padding, the next protocol and the
/// authenticator after it. The byte at `protoff`, which named the payload's protocol, names ESP.
/// On an error the packet is counted and dropped.
fn esp_output(
    m: MbufBox,
    tdb: &Tdb,
    skip: i32,
    protoff: i32,
    net: &NetReader<'_>,
) -> Result<MbufBox, Errno> {
    let n = tdb.n.get(net);
    let (esph, espx) = (n.tdb_authalgxform, n.tdb_encalgxform);

    let conf = if espx.is_some() { M_CONF } else { 0 };
    let auth = if esph.is_some() { M_AUTH } else { 0 };
    ipsec_output_tap(net, tdb, &m, u32::from(conf | auth));

    let (hlen, alen) = esp_sizes(n);
    let rlen = plen(&m) - skip; // Raw payload length.
    // If no encryption, we have to be 4-byte aligned.
    let blks = espx.map_or(4, |x| usize::from(x.blocksize).max(4));
    let padding = esp_padding(blks, rlen.unsigned_abs() as usize) as i32;
    espstat_inc(EspstatCounters::EspsOutput);

    // Check for IP maximum packet size violations.
    let maxpacket = ipsec_maxpacket(n.tdb_dst.sa_family())
        .ok_or_else(|| drop_output(EspstatCounters::EspsNopf, Errno::EPFNOSUPPORT))?;
    if skip + hlen + rlen + padding + alen > maxpacket {
        return Err(drop_output(EspstatCounters::EspsToobig, Errno::EMSGSIZE));
    }

    // Update the counters.
    let bytes = u64::from(rlen.unsigned_abs());
    espstat_add(EspstatCounters::EspsObytes, bytes);
    tdb_account_bytes(net, tdb, bytes)?;

    let no_space = || drop_output(EspstatCounters::EspsHdrops, Errno::ENOBUFS);
    let mut m = ipsec_unshare(m).ok_or_else(no_space)?;

    // Inject and initialize the ESP header. The number is taken once there is room for it.
    let hdr = ipsec_makespace(&mut m, skip, hlen).ok_or_else(no_space)?;
    let seq = ipsec_next_seq(net, tdb, n.tdb_wnd) // used for both header and ESN
        .ok_or_else(|| drop_output(EspstatCounters::EspsWrap, Errno::EINVAL))?;
    hdr[..4].copy_from_slice(&n.tdb_spi.to_ne_bytes());
    hdr[4..8].copy_from_slice(&(seq as u32).to_be_bytes());

    // Add padding -- better to do it ourselves than use the crypto engine -- which describes
    // itself (1, 2, 3, ..), its length and the next protocol, which the IP header still has.
    let mut nxt = [0u8; 1];
    m_copydata(&m, protoff, &mut nxt);
    let end = plen(&m);
    let tail = ipsec_makespace(&mut m, end, padding + alen).ok_or_else(no_space)?;
    for (b, i) in tail.iter_mut().zip(1..padding - 1) {
        *b = i as u8;
    }
    tail[padding as usize - 2] = (padding - 2) as u8;
    tail[padding as usize - 1] = nxt[0];
    // Fix Next Protocol in IPv4/IPv6 header.
    m_copyback(&mut m, protoff, &[IPPROTO_ESP as u8], M_DONTWAIT).map_err(|_| no_space())?;

    let ndesc = i32::from(esph.is_some()) + i32::from(espx.is_some());
    let mut crp = crypto_getreq(ndesc)
        .ok_or_else(|| drop_output(EspstatCounters::EspsCrypto, Errno::ENOBUFS))?;
    let len = plen(&m);
    crp.crp_ilen = len; // Total input length.
    let mut desc = crp.desc_mut().iter_mut();
    if let Some(x) = espx
        && let Some(d) = desc.next()
    {
        *d = esp_cipher_desc(n, x, len, skip);
        d.crd_flags = CRD_F_ENCRYPT | CRD_F_IV_EXPLICIT;
        match x.type_ {
            // GCM & friends just require a NONCE (non-repeating!)
            CRYPTO_AES_CTR | CRYPTO_AES_GCM_16 | CRYPTO_AES_GMAC | CRYPTO_CHACHA20_POLY1305 => {
                d.crd_iv_mut()[..8].copy_from_slice(&seq.to_ne_bytes());
            }
            _ => arc4random_buf(&mut d.crd_iv_mut()[..usize::from(x.ivsize)]),
        }
    }
    if let Some(h) = esph
        && let Some(d) = desc.next()
    {
        *d = esp_auth_desc(tdb, n, h, len, skip, (seq >> 32) as u32);
    }
    ipsec_crypt(&mut m, n, &mut crp)?;
    Ok(m)
}

impl IpsecXform for EspXform {
    fn xf_type(&self) -> u16 {
        XF_ESP
    }

    fn init(&self, net: &mut NetWriter<'_>, tdb: &Tdb, ii: &IpsecInit<'_>) -> Result<(), Errno> {
        esp_init(net, tdb, ii)
    }

    fn zeroize(&self, n: &mut TdbN) -> Result<(), Errno> {
        esp_zeroize(n)
    }

    fn input(
        &self,
        m: MbufBox,
        tdb: &Tdb,
        skip: i32,
        protoff: i32,
        net: &NetReader<'_>,
    ) -> Option<MbufBox> {
        esp_input(m, tdb, skip, protoff, net)
    }

    fn output(
        &self,
        m: MbufBox,
        tdb: &Tdb,
        skip: i32,
        protoff: i32,
        net: &NetReader<'_>,
    ) -> Result<MbufBox, Errno> {
        esp_output(m, tdb, skip, protoff, net)
    }
}

/// Reads the ESP trailer of a decrypted packet of `pktlen` bytes (the authenticator gone)
/// whose IP header takes `skip`: `lastthree` are its last three bytes, the last one of the
/// padding, the padding's length and the next protocol. Answers how many bytes to trim from the
/// tail (padding, length and protocol) and the protocol; or the counter of the refusal:
/// `esps_badilen` when the padding is longer than the payload, `esps_badenc` when its last byte
/// is not its length, which says that the packet was not decrypted with the right key.
pub fn esp_trailer(
    lastthree: [u8; 3],
    pktlen: i32,
    skip: i32,
) -> Result<(i32, u8), EspstatCounters> {
    let [lastpad, padlen, nxt] = lastthree;
    let trim = i32::from(padlen) + 2;

    // Verify pad length
    if trim > pktlen.saturating_sub(skip) {
        return Err(EspstatCounters::EspsBadilen);
    }

    // Verify correct decryption by checking the last padding bytes
    if padlen != 0 && lastpad != padlen {
        return Err(EspstatCounters::EspsBadenc);
    }
    Ok((trim, nxt))
}

/// The bytes ESP appends to a payload of `rlen` bytes, so that it fills blocks of `blks`: the
/// padding, its length and the next protocol, so from 2 to `blks + 1`. `blks` is the cipher's
/// block size, at least 4.
pub const fn esp_padding(blks: usize, rlen: usize) -> usize {
    (blks - (rlen + 2) % blks) % blks + 2
}

/// The anti-replay check of the sequence number `seq` against the window that ends at `rpl`,
/// the highest number accepted (`tdb_rpl`), and whose numbers received are the bits of `seen`
/// (`tdb_seen`). Both are lent by the holder of the TDB's mutex. `commit` records the number,
/// and moves the window when it is a new highest one; without it nothing changes.
///
/// Answers the high half of the 64-bit number (`seqh`), which with `esn` is not in the packet
/// and which the authenticator then covers: the check goes before the authentication without
/// `commit` and after it with it.
pub fn checkreplaywindow(
    esn: bool,
    rpl: &mut u64,
    seen: &mut [u32; TDB_SEEN_WORDS],
    seq: u32,
    commit: bool,
) -> Result<u32, Replay> {
    const WINDOW: u64 = (TDB_REPLAYMAX - TDB_REPLAYWASTE) as u64;
    /// The word of `seen` that holds the 64-bit number `num`; its bit there is the number's
    /// low five bits, which differ among the 32 consecutive numbers of a word.
    ///
    /// Two numbers that share a word in different passes over the bitmap are `k * TDB_REPLAYMAX`
    /// apart (`k >= 1`) but for their places in the word, which differ by 31 at most: at least
    /// 2132 - 31 = 2101. So a word that the window enters holds nothing of the `WINDOW`
    /// numbers up to the one that enters it, and can be cleared; and an advance of `WINDOW` or
    /// less that ends in the word it left never went round, so there is nothing to clear. Both
    /// need the whole number: 2^32 is no multiple of `TDB_REPLAYMAX`, and places taken from
    /// the low half alone come closer than that over its wrap (row 563).
    const fn word(num: u64) -> usize {
        (num % TDB_REPLAYMAX as u64) as usize / 32
    }

    let last = *rpl;

    // Zero SN is not allowed: without ESN never, with it not before the first wrap.
    if seq == 0 && (!esn || last <= AH_HMAC_INITIAL_RPL) {
        return Err(Replay::Wrapped);
    }
    if last == 0 {
        return Err(Replay::Old);
    }

    // The window is [first, last]: shorter than WINDOW until that many numbers went by.
    let window = if last < WINDOW { last } else { WINDOW };
    let first = last - window + 1;

    // The packet's number: the first one not older than the window with this low half.
    let mut num = (first & !u64::from(u32::MAX)) | u64::from(seq);
    if num < first {
        // Don't let the high half wrap.
        num = num
            .checked_add(1 << 32)
            .ok_or(if esn { Replay::Wrapped } else { Replay::Old })?;
    }
    let seqh = (num >> 32) as u32;

    // Can't change the high half if not doing ESN.
    if !esn && u64::from(seqh) != last >> 32 {
        return Err(Replay::Old);
    }

    let idx = word(num);
    let packet = 1u32 << (31 - (seq & 31));

    if num > last {
        if commit {
            // The numbers the window enters were not received. Only an advance of more than
            // the full window leaves behind all that was, however short the window still is.
            if num - last > WINDOW {
                seen.fill(0);
            } else {
                let mut i = word(last);
                while i != idx {
                    i = (i + 1) % TDB_SEEN_WORDS;
                    seen[i] = 0;
                }
            }
            seen[idx] |= packet;
            *rpl = num;
        }
    } else {
        if seen[idx] & packet != 0 {
            return Err(Replay::Duplicate);
        }
        if commit {
            seen[idx] |= packet;
        }
    }
    Ok(seqh)
}

// The counters are the structure's words, in its order.
const _: () = assert!(size_of::<Espstat>() == ESPS_NCOUNTERS * size_of::<u64>());

/// The transforms' tests' fixture, ESP's, IPComp's and AH's: the mbufs' memory, the software
/// crypto driver, the SAs' tables, enc(4), and a bpf(4) descriptor that listens on it.
#[cfg(test)]
pub(crate) mod testxform {
    use std::sync::{Mutex, MutexGuard, PoisonError};
    use std::vec;
    use std::vec::Vec;

    use hal::mem::pool::PoolArc;
    use hal::sync::klock::{self, KernelWitness};
    use hal::sync::netlock::{NETLOCK, NetHeld, NetReader, NetWriter};
    use hal::sync::percpu::Counters;
    use sysdefs::base::errno::Errno;
    use sysdefs::base::types::{Dev, makedev};
    use sysdefs::net::bpf::{
        BIOCGBLEN, BIOCIMMEDIATE, BIOCSBLEN, BIOCSETIF, BpfHdr, bpf_wordalign,
    };
    use sysdefs::netinet::ip_ipsp::SockaddrUnion;
    use sysdefs::netinet6::in6::{In6Addr, SockaddrIn6};

    use crate::crypto::crypto::{crypto_get_driverid, crypto_register, crypto_test_reset};
    use crate::crypto::cryptodev::{
        CRYPTO_ALG_FLAG_SUPPORTED, CRYPTO_ALGORITHM_MAX, CrpData, CryptoDriver, Cryptoini, Cryptop,
    };
    use crate::crypto::cryptosoft::swcr_init;
    use crate::file::uio::{Iovec, Uio, UioRw, UioSeg};
    use crate::fs::spec::CLONE_SHIFT;
    use crate::fs::vnode::IO_NDELAY;
    use crate::net::bpf::{bpf_test_reset, bpfclose, bpfioctl, bpfopen, bpfread};
    use crate::net::if_::tests::ioctl_setup;
    use crate::net::if_enc::{enc_clone_create, enc_getif};
    use crate::net::if_var::Ifnet;
    use crate::net::mbuf::tests::packet;
    use crate::net::mbuf::{M_DONTWAIT, MbufBox, m_copyback};
    use crate::net::unix::tests::G;
    use crate::netinet::ip_esp::checkreplaywindow;
    use crate::netinet::ip_ipsp::{Tdb, testipsec};
    use crate::proc::Thread;
    use crate::testutil::{USER_BASE, crypto_serial, user_bytes};
    use crate::time::timeout;

    /// The tests' turns, taken in the order every test takes them, and the kernel lock, under
    /// which the framework calls a transform.
    pub(crate) struct Turn {
        p: &'static Thread<G>,
        _turns: [MutexGuard<'static, ()>; 4],
    }

    impl Drop for Turn {
        fn drop(&mut self) {
            klock::kernel_unlock();
        }
    }

    /// Empty tables of SAs and of enc(4) interfaces, and a software driver without sessions.
    pub(crate) fn setup() -> Turn {
        // Before the others: it takes the clock's lock, which ND's fixture holds as it waits
        // for the memory's.
        testipsec::clock();
        let wheel = timeout::tests::LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        timeout::startup(100, 10_000, 10_000_000);
        let (memory, p) = ioctl_setup();
        bpf_test_reset();
        let sas = testipsec::setup();
        let crypto = crypto_serial();
        crypto_test_reset();
        klock::kernel_lock();
        swcr_init();
        crate::net::mbuf::tests::count_from_here();
        Turn {
            p,
            _turns: [crypto, sas, memory, wheel],
        }
    }

    /// `f` with the exclusive net lock's writer, as PF_KEY has it.
    pub(crate) fn net<R>(f: impl FnOnce(&mut NetWriter<'_>) -> R) -> R {
        let w = NETLOCK.write();
        let held = NetHeld::of(&w).expect("the net lock's witness");
        f(&mut held.writer())
    }

    /// `f` with a shared holder's reader, as a packet has it.
    pub(crate) fn shared<R>(f: impl FnOnce(&NetReader<'_>) -> R) -> R {
        let r = NETLOCK.read();
        let held = NetHeld::of(&r).expect("the net lock's witness");
        f(&held.reader())
    }

    /// What `f` answers, and by how much it moved which counters of `c`.
    pub(crate) fn counted<const N: usize, R>(
        c: &Counters<N>,
        f: impl FnOnce() -> R,
    ) -> (R, Vec<(usize, u64)>) {
        let before = c.read();
        let r = f();
        let after = c.read();
        let moved = after.iter().zip(before).map(|(now, b)| now - b);
        (r, moved.enumerate().filter(|(_, n)| *n != 0).collect())
    }

    /// A packet of `data`, an mbuf for each of its `pieces` (one that is empty too).
    pub(crate) fn chain(pieces: &[&[u8]]) -> MbufBox {
        let lens: Vec<usize> = pieces.iter().map(|p| p.len()).collect();
        let mut m = packet(&lens);
        m_copyback(&mut m, 0, &pieces.concat(), M_DONTWAIT).expect("the bytes");
        assert_eq!(m.m_pkthdr().len.get() as usize, lens.iter().sum::<usize>());
        m
    }

    /// The IPv6 address `::<a>` as a `sockaddr_in6`.
    pub(crate) fn su6(a: u8) -> SockaddrUnion {
        let mut addr = [0; 16];
        addr[15] = a;
        SockaddrUnion::from_sin6(&SockaddrIn6::with_addr(In6Addr::new(addr)))
    }

    /// A card that has every algorithm and leaves a packet as it is, so that any authenticator
    /// is good. While it is at work another CPU may be done with a copy of the same packet.
    pub(crate) struct Slow {
        /// The SA whose number 1 that CPU takes, once.
        copy: Mutex<Option<PoolArc<Tdb>>>,
    }

    impl Slow {
        /// The card, attached: the sessions made from here on are on it.
        pub(crate) fn attach() -> &'static Self {
            static SLOW: Slow = Slow {
                copy: Mutex::new(None),
            };
            let hid = crypto_get_driverid(0).expect("an id");
            let algs = [CRYPTO_ALG_FLAG_SUPPORTED; CRYPTO_ALGORITHM_MAX + 1];
            crypto_register(hid, &algs, &SLOW).expect("registered");
            &SLOW
        }

        /// The next packet has a copy of number 1, on the SA `tdb`.
        pub(crate) fn beside_a_copy(&self, tdb: &PoolArc<Tdb>) {
            *self.copy() = Some(PoolArc::clone(tdb));
        }

        fn copy(&self) -> MutexGuard<'_, Option<PoolArc<Tdb>>> {
            self.copy.lock().unwrap_or_else(PoisonError::into_inner)
        }
    }

    impl CryptoDriver for Slow {
        fn newsession(
            &self,
            _w: &mut KernelWitness,
            _hid: u32,
            _cri: &[Cryptoini<'_>],
        ) -> Result<u32, Errno> {
            Ok(1)
        }

        fn process(
            &self,
            _w: &mut KernelWitness,
            _crp: &mut Cryptop,
            _d: &mut CrpData<'_>,
        ) -> Result<(), Errno> {
            if let Some(tdb) = self.copy().take() {
                let mut g = tdb.lock();
                let w = &mut *g;
                let first = checkreplaywindow(false, &mut w.tdb_rpl, &mut w.tdb_seen, 1, true);
                assert_eq!(first, Ok(0), "the copy is the first");
            }
            Ok(())
        }

        fn freesession(&self, _w: &mut KernelWitness, _sid: u64) -> Result<(), Errno> {
            Ok(())
        }
    }

    /// `enc<unit>`, made in routing domain 0, and a descriptor that listens on it.
    pub(crate) fn enc_tapped(t: &Turn, unit: u8) -> (&'static Ifnet, Tap) {
        enc_clone_create(i32::from(unit)).expect("enc(4)");
        let ifp = shared(|net| enc_getif(net, 0, u32::from(unit))).expect("attached");
        (ifp, Tap::on(t, &[b'e', b'n', b'c', b'0' + unit]))
    }

    /// A bpf(4) descriptor on an interface.
    pub(crate) struct Tap {
        d: Dev,
        p: &'static Thread<G>,
    }

    impl Tap {
        /// The descriptor's buffer, and where in the user double it is read to.
        const BLEN: usize = 8192;
        const UBUF: usize = USER_BASE + 0x2_9000;

        fn on(t: &Turn, name: &[u8]) -> Self {
            let tap = Self {
                d: makedev(23, 9 << CLONE_SHIFT),
                p: t.p,
            };
            bpfopen::<G>(tap.d, 0, 0, tap.p).expect("a descriptor");
            tap.ioctl(BIOCSBLEN, &(Self::BLEN as u32).to_ne_bytes());
            tap.ioctl(BIOCSETIF, name);
            tap.ioctl(BIOCIMMEDIATE, &1u32.to_ne_bytes());
            let mut blen = [0u8; 32];
            bpfioctl::<G>(tap.d, BIOCGBLEN, &mut blen, 0, tap.p).expect("BIOCGBLEN");
            assert_eq!(blen[..4], (Self::BLEN as u32).to_ne_bytes());
            tap
        }

        fn ioctl(&self, cmd: u64, arg: &[u8]) {
            let mut data = [0u8; 32];
            data[..arg.len()].copy_from_slice(arg);
            bpfioctl::<G>(self.d, cmd, &mut data, 0, self.p).expect("the request");
        }

        /// The packets captured since the last call, each behind its `struct enchdr`.
        pub(crate) fn packets(&self) -> Vec<Vec<u8>> {
            let mut iov = [Iovec {
                iov_base: core::ptr::without_provenance_mut(Self::UBUF),
                iov_len: Self::BLEN,
            }];
            let mut u = Uio {
                uio_iov: &mut iov,
                uio_offset: 0,
                uio_resid: Self::BLEN,
                uio_segflg: UioSeg::UIO_USERSPACE,
                uio_rw: UioRw::UIO_READ,
                uio_procp: Some(self.p),
            };
            bpfread::<G>(self.d, &mut u, IO_NDELAY).expect("bpfread");
            let got = Self::BLEN - u.uio_resid;
            let mut buf = vec![0u8; 0];
            if got > 0 {
                buf = user_bytes(Self::UBUF, got).expect("the buffer");
            }

            let mut packets = Vec::new();
            let mut at = 0;
            while at < buf.len() {
                let bh: BpfHdr = hal::mem::pod::at(&buf, at).expect("a header");
                assert_eq!(bh.bh_caplen, bh.bh_datalen, "whole");
                let (hdr, len) = (usize::from(bh.bh_hdrlen), bh.bh_caplen as usize);
                packets.push(buf[at + hdr..at + hdr + len].to_vec());
                at += bpf_wordalign(hdr + len);
            }
            packets
        }
    }

    impl Drop for Tap {
        fn drop(&mut self) {
            let _ = bpfclose::<G>(self.d, 0, 0, None);
        }
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The anti-replay window against a model that keeps every number received (in order,
    // shuffled, replayed, at both edges, far ahead, over the wrap of the low half with ESN);
    // the padding and the trailer over all their inputs; the header strip over every place in
    // chains of several shapes, shared clusters included, with and without a new one; the
    // retry of a crypto request over drivers that move, refuse or keep its session; the whole
    // transform (`mod transform`); and the counters. `bsd`'s `sys/bsd/netinet/ip_esp.rs` compares the window and the strip with the
    // running ones.

    use std::collections::BTreeSet;
    use std::vec::Vec;
    use std::{assert, assert_eq, vec};

    use hal::mem::pool::PoolBox;
    use sysdefs::netinet::in_::IPPROTO_ESP;

    use super::*;
    use crate::net::mbuf::tests::{all_back, contents, packet, pattern, setup};
    use crate::net::mbuf::{M_COPYALL, m_copyback, m_copym};
    use crate::netinet::ip_ipsp::testipsec::{sa, su};
    use crate::testutil::fail_pool;

    const WINDOW: u64 = 2100;

    /// xorshift64: the tests' numbers, the same in every run.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    /// The window under test beside the model: every number received, none ever forgotten, and
    /// the last one.
    struct Model {
        esn: bool,
        rpl: u64,
        seen: [u32; TDB_SEEN_WORDS],
        got: BTreeSet<u64>,
    }

    impl Model {
        fn new(esn: bool, rpl: u64) -> Self {
            Self {
                esn,
                rpl,
                seen: [0; TDB_SEEN_WORDS],
                got: BTreeSet::new(),
            }
        }

        /// RFC 4303's answer (3.4.3 and appendix A) for the low half `seq`: the number is the
        /// first one inside or after the window with that low half.
        fn want(&self, seq: u32) -> Result<u64, Replay> {
            let first = (self.rpl + 1).saturating_sub(WINDOW).max(1);
            let mut num = (first >> 32 << 32) + u64::from(seq);
            if seq == 0 && (!self.esn || self.rpl <= 1) {
                return Err(Replay::Wrapped);
            }
            if num < first {
                if !self.esn {
                    return Err(Replay::Old);
                }
                num += 1 << 32;
            }
            if self.got.contains(&num) {
                return Err(Replay::Duplicate);
            }
            Ok(num)
        }

        fn check(&mut self, seq: u32, commit: bool) -> Result<u32, Replay> {
            checkreplaywindow(self.esn, &mut self.rpl, &mut self.seen, seq, commit)
        }

        /// Checks `seq` as a transform does, before and after the authentication, against the
        /// model; the check alone changes nothing.
        fn receive(&mut self, seq: u32) -> Result<u32, Replay> {
            let want = self.want(seq);
            let before = (self.rpl, self.seen);
            let got = self.check(seq, false);
            assert_eq!(
                got,
                want.map(|n| (n >> 32) as u32),
                "{seq:#x} at {:#x}",
                self.rpl
            );
            assert!(
                before == (self.rpl, self.seen),
                "a check changed the window"
            );
            assert_eq!(self.check(seq, true), got);
            match want {
                Ok(num) => {
                    self.got.insert(num);
                    assert_eq!(self.rpl, before.0.max(num));
                }
                Err(_) => assert!(before == (self.rpl, self.seen), "a refusal changed it"),
            }
            got
        }
    }

    #[test]
    fn a_window_takes_each_number_once() {
        for esn in [false, true] {
            let mut w = Model::new(esn, AH_HMAC_INITIAL_RPL);
            assert_eq!(w.receive(0), Err(Replay::Wrapped));
            for seq in 1..=5000 {
                assert_eq!(w.receive(seq), Ok(0));
                assert_eq!(w.receive(seq), Err(Replay::Duplicate));
            }
            assert_eq!(w.rpl, 5000);
            // Both edges: 2901 is the oldest inside the window.
            assert_eq!(w.receive(2901), Err(Replay::Duplicate));
            if esn {
                // Older than the window is a number of the next subspace.
                assert_eq!(w.check(2900, false), Ok(1));
            } else {
                assert_eq!(w.receive(2900), Err(Replay::Old));
                assert_eq!(w.receive(1), Err(Replay::Old));
            }
        }
    }

    #[test]
    fn every_distance_behind_the_last_number() {
        for last in [2099u32, 2100, 2101, 2132, 5000, 0x8000_0000, u32::MAX] {
            for esn in [false, true] {
                let mut w = Model::new(esn, AH_HMAC_INITIAL_RPL);
                assert_eq!(w.receive(last), Ok(0));
                for dist in 0..u32::min(last, 2200) {
                    let seq = last - dist;
                    let want = match dist {
                        0 => Err(Replay::Duplicate),
                        1..2100 => Ok(0),
                        _ if esn => Ok(1),
                        _ => Err(Replay::Old),
                    };
                    assert_eq!(w.check(seq, false), want, "{dist} behind {last}");
                    assert_eq!(w.want(seq).map(|n| (n >> 32) as u32), want);
                }
                // Taken once each, from the oldest on.
                for dist in (1..u32::min(last, 2100)).rev() {
                    assert_eq!(w.receive(last - dist), Ok(0));
                    assert_eq!(w.receive(last - dist), Err(Replay::Duplicate));
                }
            }
        }
    }

    #[test]
    fn every_distance_ahead_of_the_last_number() {
        // The whole window behind it full, so that a word not cleared shows.
        let mut full = Model::new(false, AH_HMAC_INITIAL_RPL);
        for seq in 1..=4300 {
            assert_eq!(full.receive(seq), Ok(0));
        }
        for dist in 1..=2300u32 {
            let mut w = Model {
                got: full.got.clone(),
                ..full
            };
            let last = 4300 + dist;
            assert_eq!(w.receive(last), Ok(0));
            for seq in last - 2099..=last {
                assert_eq!(
                    w.check(seq, false).err(),
                    (seq <= 4300 || seq == last).then_some(Replay::Duplicate),
                    "{seq} after an advance of {dist}"
                );
            }
        }
    }

    #[test]
    fn shuffled_packets_against_the_model() {
        for (seed, esn, start) in [
            (1, false, AH_HMAC_INITIAL_RPL),
            (2, true, AH_HMAC_INITIAL_RPL),
            (3, false, 0xffff_0000),
            (4, true, 0x7_0000_4000),
            // Over the wrap of the low half, the first and a later one.
            (5, true, (1 << 32) - 3000),
            (6, true, (8 << 32) - 3000),
        ] {
            let mut rng = Rng(0x9e37_79b9_7f4a_7c15 ^ seed);
            let mut w = Model::new(esn, start);
            for _ in 0..40_000 {
                let seq = match rng.below(100) {
                    // The next ones, one of the window and just before it, a gap, a jump
                    0..45 => w.rpl + 1 + rng.below(3),
                    45..92 => w.rpl.saturating_sub(rng.below(2110)),
                    92..99 => w.rpl + rng.below(40),
                    _ => w.rpl + rng.below(4300),
                };
                if !esn && seq > u64::from(u32::MAX) {
                    continue;
                }
                // With ESN a number older than the window reads as one 2^32 ahead.
                if esn && seq + WINDOW <= w.rpl {
                    assert_eq!(w.check(seq as u32, false), Ok((seq >> 32) as u32 + 1));
                    continue;
                }
                let _ = w.receive(seq as u32);
            }
            if start & u64::from(u32::MAX) == (1 << 32) - 3000 {
                assert!(w.rpl >> 32 > start >> 32, "the low half wrapped");
            }
        }
    }

    /// Row 564 of `docs/OPENBSD_BUGS.md`: a young window keeps what it received when it
    /// advances by more numbers than went by. The C forgets it all and accepts 1 again.
    #[test]
    fn a_young_window_refuses_a_replay_after_a_gap() {
        for esn in [false, true] {
            let mut w = Model::new(esn, AH_HMAC_INITIAL_RPL);
            assert_eq!(w.receive(1), Ok(0));
            assert_eq!(w.receive(3), Ok(0));
            assert_eq!(w.receive(1), Err(Replay::Duplicate));
            // The one the gap left out is still welcome, once.
            assert_eq!(w.receive(2), Ok(0));
            assert_eq!(w.receive(2), Err(Replay::Duplicate));

            // From every age, by every kind of gap that keeps the last number in the window.
            for first in [1u32, 2, 31, 50, 1000, 2099, 2100, 2101] {
                for gap in [first, first + 1, 2068, 2098, 2099]
                    .into_iter()
                    .filter(|g| *g < 2100)
                {
                    let mut w = Model::new(esn, AH_HMAC_INITIAL_RPL);
                    for seq in 1..=first {
                        assert_eq!(w.receive(seq), Ok(0));
                    }
                    assert_eq!(w.receive(first + gap), Ok(0));
                    let oldest = (first + gap).saturating_sub(2099).max(1);
                    for seq in oldest..=first {
                        assert_eq!(
                            w.receive(seq),
                            Err(Replay::Duplicate),
                            "{seq} after {first} and a gap of {gap}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn the_low_half_wraps_with_esn_only() {
        let mut w = Model::new(false, AH_HMAC_INITIAL_RPL);
        assert_eq!(w.receive(u32::MAX), Ok(0));
        assert_eq!(w.receive(0), Err(Replay::Wrapped));
        assert_eq!(w.receive(1), Err(Replay::Old));

        let mut w = Model::new(true, AH_HMAC_INITIAL_RPL);
        assert_eq!(w.receive(u32::MAX - 3), Ok(0));
        assert_eq!(w.receive(0), Ok(1));
        assert_eq!(w.rpl, 1 << 32);
        assert_eq!(w.receive(2), Ok(1));
        // Behind, in the subspace before.
        assert_eq!(w.receive(u32::MAX), Ok(0));
        assert_eq!(w.receive(u32::MAX), Err(Replay::Duplicate));
        assert_eq!(w.receive(1), Ok(1));
        assert_eq!(w.receive(0), Err(Replay::Duplicate));
        assert_eq!(w.rpl, (1 << 32) + 2);

        // The 64-bit number never wraps.
        let mut w = Model::new(true, u64::MAX - 1);
        assert_eq!(w.check(5, true), Err(Replay::Wrapped));
        assert_eq!(w.check(u32::MAX, true), Ok(u32::MAX));
        assert_eq!(w.check(0, true), Err(Replay::Wrapped));
        assert_eq!(w.rpl, u64::MAX);

        // No SA has a counter of 0; it accepts nothing.
        for esn in [false, true] {
            let mut w = Model::new(esn, 0);
            assert_eq!(w.check(1, true), Err(Replay::Old));
            assert_eq!(w.rpl, 0);
        }
    }

    /// Row 563 of `docs/OPENBSD_BUGS.md`: over the wrap of the low half the window forgets
    /// nothing it received and refuses nothing new. The C accepts the three replays below, and
    /// after an advance of 2097 to 2100 over the wrap may refuse numbers never received.
    #[test]
    fn the_window_keeps_its_numbers_over_the_wrap() {
        const WRAP: u64 = 1 << 32;
        let filled = |last: u64| {
            let mut w = Model::new(true, last - 3000);
            for num in last - 2999..=last {
                assert_eq!(w.receive(num as u32), Ok((num >> 32) as u32));
            }
            w
        };

        // Everything received up to 0xffffffff, then the first of the next subspace.
        let mut w = filled(WRAP - 1);
        assert_eq!(w.receive(0), Ok(1));
        for replay in [0xffff_f7cf, 0xffff_f7ce, 0xffff_f7cd] {
            assert_eq!(w.receive(replay), Err(Replay::Duplicate), "{replay:#x}");
        }

        // One by one from there on, the whole window checked after each.
        for num in WRAP + 1..WRAP + 5000 {
            assert_eq!(w.check(num as u32, true), Ok(1));
            for old in num - (WINDOW - 1)..=num {
                assert_eq!(
                    w.check(old as u32, false),
                    Err(Replay::Duplicate),
                    "{old:#x} at {num:#x}"
                );
            }
        }

        // Advances over the wrap, the ones that end near the word they left among them: what
        // was received reads as received, and what was not as new.
        for last in WRAP - 70..WRAP {
            let from = filled(last);
            for dist in 2080..=2140 {
                let mut w = Model {
                    got: from.got.clone(),
                    ..from
                };
                let to = last + dist;
                assert_eq!(w.check(to as u32, true), Ok(1));
                for num in to - (WINDOW - 1)..to {
                    assert_eq!(
                        w.check(num as u32, false).is_err(),
                        num <= last,
                        "{num:#x} after {last:#x} and an advance of {dist}"
                    );
                }
            }
        }
    }

    #[test]
    fn the_padding_fills_the_block() {
        for blks in [4usize, 8, 16, 64] {
            for rlen in 0..400 {
                let padding = esp_padding(blks, rlen);
                assert!((2..blks + 2).contains(&padding));
                assert_eq!((rlen + padding) % blks, 0, "{rlen} in blocks of {blks}");
            }
        }
        assert_eq!(
            [14, 13, 0, 15, 16].map(|rlen| esp_padding(16, rlen)),
            [2, 3, 16, 17, 16]
        );
    }

    #[test]
    fn the_trailer_over_every_last_bytes() {
        for lastpad in 0..=255u8 {
            for padlen in 0..=255u8 {
                for payload in [0i32, 1, 2, 3, 100, 256, 257, 1500] {
                    let got = esp_trailer([lastpad, padlen, 6], 20 + payload, 20);
                    let want = if i32::from(padlen) + 2 > payload {
                        Err(EspstatCounters::EspsBadilen)
                    } else if padlen == 0 || padlen == lastpad {
                        Ok((i32::from(padlen) + 2, 6))
                    } else {
                        Err(EspstatCounters::EspsBadenc)
                    };
                    assert_eq!(got, want);
                }
            }
        }
        // What the padding writes, the trailer reads back.
        for rlen in 0..100usize {
            let padding = esp_padding(16, rlen);
            let padlen = (padding - 2) as u8;
            assert_eq!(
                esp_trailer([padlen, padlen, 17], (rlen + padding) as i32, 0),
                Ok((padding as i32, 17))
            );
        }
        // Lengths no packet has.
        assert_eq!(
            esp_trailer([0, 0, 0], i32::MIN, i32::MAX),
            Err(EspstatCounters::EspsBadilen)
        );
    }

    #[test]
    fn the_strip_at_every_place_of_a_chain() {
        let _g = setup();
        for lens in [
            &[120usize][..],
            &[40, 80],
            &[20, 8, 16, 60],
            &[30, 0, 5, 0, 70],
            &[20, 1500, 10],
        ] {
            let total: usize = lens.iter().sum();
            let data = pattern(total);
            for skip in (0..=total.min(130)).chain(total.saturating_sub(12)..=total) {
                for hlen in [0, 4, 8, 16, 24, 44] {
                    let mut m = packet(lens);
                    let got = ipsec_strip_header(&mut m, skip as i32, hlen as i32);
                    if skip + hlen > total {
                        assert_eq!(got, Err(Errno::EINVAL));
                        assert_eq!(contents(&m), data);
                        continue;
                    }
                    assert_eq!(got, Ok(()));
                    let mut want = data.clone();
                    want.drain(skip..skip + hlen);
                    assert!(contents(&m) == want, "{hlen} at {skip} of {lens:?}");
                    assert_eq!(m.m_pkthdr().len.get() as usize, total - hlen);
                }
            }
        }
        let mut m = packet(&[60]);
        for (skip, hlen) in [(-1, 8), (8, -1), (61, 0), (i32::MAX, 1), (0, i32::MAX)] {
            assert_eq!(ipsec_strip_header(&mut m, skip, hlen), Err(Errno::EINVAL));
        }
        drop(m);
        all_back();
    }

    #[test]
    fn the_strip_leaves_a_shared_cluster_alone() {
        let _g = setup();
        let data = pattern(1500);
        for skip in [0usize, 20, 700, 1480, 1492] {
            let mut m = packet(&[1500]);
            let other = m_copym(&mut m, 0, M_COPYALL, M_DONTWAIT).expect("a copy");
            assert!(m.is_readonly(), "the cluster is shared");
            assert_eq!(ipsec_strip_header(&mut m, skip as i32, 8), Ok(()));
            let mut want = data.clone();
            want.drain(skip..skip + 8);
            assert!(contents(&m) == want);
            assert!(contents(&other) == data, "the other holder's bytes");
        }
        all_back();
    }

    #[test]
    fn the_strip_without_a_cluster_changes_nothing() {
        let _g = setup();
        let data = pattern(1500);
        let mut m = packet(&[1500]);
        let other = m_copym(&mut m, 0, M_COPYALL, M_DONTWAIT).expect("a copy");
        assert!(m.is_readonly(), "the cluster is shared");
        fail_pool("mcl2k", 1);
        assert_eq!(ipsec_strip_header(&mut m, 20, 8), Err(Errno::ENOBUFS));
        assert!(contents(&m) == data && contents(&other) == data);
        assert_eq!((m.m_pkthdr().len.get(), m.m_len().get()), (1500, 1500));
        assert!(m.is_readonly(), "still shared");
        // With a cluster to be had the same call goes through.
        assert_eq!(ipsec_strip_header(&mut m, 20, 8), Ok(()));
        assert!(contents(&other) == data);
        drop((m, other));
        all_back();
    }

    #[test]
    fn a_writable_mbuf_is_its_own_data() {
        let _g = setup();
        let mut m = packet(&[1000, 200]);
        m_adj(&m, 100);
        let other = m_copym(&mut m, 0, M_COPYALL, M_DONTWAIT).expect("a copy");
        let data = m_writable(&mut m, M_DONTWAIT).expect("a cluster");
        assert_eq!(data, &pattern(1000)[100..]);
        data.fill(0xaa);
        assert!(!m.is_readonly());
        assert_eq!(contents(&other), pattern(1200)[100..]);
        assert_eq!(contents(&m)[..900], vec![0xaa; 900]);
        assert_eq!(contents(&m)[900..], pattern(1200)[1000..]);
        drop((m, other));
        all_back();
    }

    #[test]
    fn the_window_of_an_sa_is_checked_and_committed_under_its_mutex() {
        let _t = testxform::setup();
        let tdb = testxform::net(|net| sa(net, 1, su(1), su(2), IPPROTO_ESP));
        tdb.lock().tdb_rpl = AH_HMAC_INITIAL_RPL;
        // The sequence number at 24, over the end of the first mbuf.
        let with_seq = |seq: u32| {
            let mut m = packet(&[26, 40]);
            assert_eq!(
                m_copyback(&mut m, 24, &seq.to_be_bytes(), M_DONTWAIT),
                Ok(())
            );
            m
        };
        let check = |tdb: &Tdb, m: &Mbuf, off, commit| {
            testxform::shared(|net| ipsec_check_replay(net, tdb, m, off, commit))
        };
        let next = || testxform::shared(|net| ipsec_next_seq(net, &tdb, 64));
        let m = with_seq(7);
        assert_eq!(check(&tdb, &m, 24, false), Ok(0));
        assert_eq!(tdb.lock().tdb_rpl, 1, "only looked at");
        assert_eq!(check(&tdb, &m, 24, true), Ok(0));
        assert_eq!(tdb.lock().tdb_rpl, 7);
        for commit in [false, true] {
            assert_eq!(check(&tdb, &m, 24, commit), Err(Replay::Duplicate));
            assert_eq!(check(&tdb, &with_seq(0), 24, commit), Err(Replay::Wrapped));
        }

        // With ESN the answer is the high half the packet does not carry.
        tdb.lock().set_flags(TDBF_ESN);
        tdb.lock().tdb_rpl = 0x4_ffff_fff0;
        assert_eq!(check(&tdb, &with_seq(3), 24, true), Ok(5));
        assert_eq!(tdb.lock().tdb_rpl, 0x5_0000_0003);

        // Sending: each number once, the counter one past it.
        assert_eq!(next(), Some(0x5_0000_0003));
        assert_eq!(next(), Some(0x5_0000_0004));
        assert_eq!(tdb.lock().tdb_rpl, 0x5_0000_0005);
    }

    /// Row 758 of `docs/OPENBSD_BUGS.md`, fixed by decision 67: the last number of 32 bits is
    /// sent and the one after it is not, however often it is asked for, unless the SA has ESN or
    /// no window.
    #[test]
    fn a_number_never_goes_back_to_0_for_a_peer_with_a_window() {
        let _t = testxform::setup();
        let tdb = testxform::net(|net| sa(net, 1, su(1), su(2), IPPROTO_ESP));
        const LAST: u64 = 0xffff_ffff;
        let next = |wnd| testxform::shared(|net| ipsec_next_seq(net, &tdb, wnd));
        for wnd in [1, 64, u8::MAX] {
            tdb.lock().tdb_rpl = LAST;
            assert_eq!(next(wnd), Some(LAST));
            for _ in 0..3 {
                assert_eq!(next(wnd), None);
                assert_eq!(tdb.lock().tdb_rpl, LAST + 1, "none taken");
            }
        }
        assert_eq!(next(0), Some(LAST + 1));
        tdb.lock().set_flags(TDBF_ESN);
        assert_eq!(next(64), Some(LAST + 2));
    }

    #[test]
    fn an_authenticator_matches_whole_or_not_at_all() {
        let _g = setup();
        let data = pattern(100);
        for lens in [&[100usize][..], &[60, 40], &[50, 20, 5, 25]] {
            let m = packet(lens);
            for (off, len) in [(0usize, 12usize), (52, 16), (68, 32), (60, 24)] {
                let icv = &data[off..off + len];
                assert!(ipsec_icv_matches(&m, off as i32, icv));
                for i in 0..len * 8 {
                    let mut bad = icv.to_vec();
                    bad[i / 8] ^= 1 << (i % 8);
                    assert!(!ipsec_icv_matches(&m, off as i32, &bad), "bit {i}");
                }
            }
            assert!(!ipsec_icv_matches(&m, 0, &[]), "nothing proves nothing");
            assert!(
                !ipsec_icv_matches(&m, 0, &data[..33]),
                "no such authenticator"
            );
        }
        all_back();
    }

    #[test]
    fn a_packet_to_encapsulate_shares_no_cluster() {
        let _g = setup();
        // Nothing shared: the packet itself.
        let m0 = packet(&[40, 1000, 30]);
        let at = PoolBox::as_ptr(&m0);
        let m0 = ipsec_unshare(m0).expect("the packet");
        assert!(core::ptr::eq(PoolBox::as_ptr(&m0), at));

        // A shared cluster anywhere in the chain: a copy, the other holder left alone.
        for lens in [&[1000usize][..], &[40, 1000], &[40, 30, 1000, 20]] {
            let mut m = packet(lens);
            m.m_pkthdr().ph_ifidx.set(5);
            let other = m_copym(&mut m, 0, M_COPYALL, M_DONTWAIT).expect("a copy");
            let mut n = ipsec_unshare(m).expect("a copy of its own");
            let total = lens.iter().sum();
            assert_eq!(contents(&n), pattern(total));
            assert_eq!(n.m_pkthdr().len.get() as usize, total);
            assert_eq!(n.m_pkthdr().ph_ifidx.get(), 5, "the header came along");
            for byte in 0..total as i32 {
                assert_eq!(m_copyback(&mut n, byte, &[0], M_DONTWAIT), Ok(()));
            }
            assert_eq!(contents(&other), pattern(total));
        }

        // No memory: the packet is gone, and nothing with it.
        let mut m = packet(&[1000]);
        let other = m_copym(&mut m, 0, M_COPYALL, M_DONTWAIT).expect("a copy");
        fail_pool("mbufpl", 1);
        assert!(ipsec_unshare(m).is_none());
        fail_pool("mbufpl", 0);
        assert_eq!(contents(&other), pattern(1000));
        drop((m0, other));
        all_back();
    }

    #[test]
    fn enc_shows_an_outgoing_packet_behind_its_header() {
        let t = testxform::setup();
        let (enc0, tap) = testxform::enc_tapped(&t, 0);
        let tdb = testxform::net(|net| sa(net, 0x1234_5678, su(1), su(2), IPPROTO_ESP));
        let m = packet(&[20, 40]);
        testxform::shared(|net| ipsec_output_tap(net, &tdb, &m, 0x0c00));
        assert_eq!((enc0.if_opackets().get(), enc0.if_obytes().get()), (1, 60));

        let mut want = vec![0, 0, 0, 2, 0x12, 0x34, 0x56, 0x78];
        want.extend_from_slice(&0x0c00u32.to_ne_bytes());
        want.extend_from_slice(&pattern(60));
        assert_eq!(tap.packets(), [want]);

        // Another enc(4) interface than the SA's, and none at all.
        testxform::net(|net| tdb.n.get_mut(net).tdb_tap = 3);
        testxform::shared(|net| ipsec_output_tap(net, &tdb, &m, 0));
        assert_eq!(enc0.if_opackets().get(), 1);
        assert!(tap.packets().is_empty());
        // No listener: counted alone.
        drop(tap);
        testxform::net(|net| tdb.n.get_mut(net).tdb_tap = 0);
        testxform::shared(|net| ipsec_output_tap(net, &tdb, &m, 0));
        assert_eq!((enc0.if_opackets().get(), enc0.if_obytes().get()), (2, 120));
    }

    #[test]
    fn the_counters_index_the_structure_in_the_c_order() {
        let _t = testxform::setup();
        assert_eq!((ESPS_NCOUNTERS, TDB_SEEN_WORDS), (24, 67));
        let before = ESPCOUNTERS.read();
        espstat_inc(EspstatCounters::EspsHdrops);
        espstat_add(EspstatCounters::EspsObytes, 1400);
        let after = ESPCOUNTERS.read();
        let up: Vec<u64> = after.iter().zip(before).map(|(a, b)| a - b).collect();
        // `esps_hdrops` is the first member, `esps_obytes` the sixteenth.
        assert!(up[0] >= 1 && up[15] >= 1400);
    }

    mod transform {
        // ESP itself: the vectors of its RFCs and of the drafts the C's regress has, every suite
        // out and in again, what is refused and what a refusal leaves, and `init`. `bsd`'s
        // `sys/bsd/netinet/ip_esp.rs` compares both directions with the running transform.

        use ::crypto::aead::chachapoly_vectors::CHACHAPOLY_VECTORS;
        use ::crypto::base::testutil::{XorShift, hex};
        use ::crypto::mac::gmac::AesGmacCtx;
        use ::crypto::mac::gmac_vectors::GMAC_VECTORS;
        use hal::mem::pool::PoolArc;
        use sysdefs::net::pfkeyv2::{SADB_EXT_LIFETIME_HARD, SADB_EXT_LIFETIME_SOFT};
        use sysdefs::netinet::ip_ipsp::{
            SockaddrUnion, TDBF_BYTES, TDBF_DELETED, TDBF_SOFT_BYTES, XF_AH,
        };

        use super::testxform::{Slow, chain, counted, enc_tapped, net, setup, shared, su6};
        use super::*;
        use crate::crypto::crypto::{crypto_get_driverid, crypto_unregister};
        use crate::crypto::cryptodev::{CRYPTO_AES_CBC, CRYPTO_ALGORITHM_MAX};
        use crate::netinet::ip_ipsp::testipsec::{expired, keys_dropped, put};
        use crate::netinet::ip_ipsp::{IPSEC_COUNTERS, tdb_init};
        use crate::testutil::fail_pool_after;

        const SPI: u32 = 0x4321;
        const HDROPS: usize = EspstatCounters::EspsHdrops as usize;
        const BADILEN: usize = EspstatCounters::EspsBadilen as usize;
        const BADAUTH: usize = EspstatCounters::EspsBadauth as usize;
        const BADENC: usize = EspstatCounters::EspsBadenc as usize;
        const REPLAY: usize = EspstatCounters::EspsReplay as usize;
        const WRAP: usize = EspstatCounters::EspsWrap as usize;
        const OUTPUT: usize = EspstatCounters::EspsOutput as usize;
        const IBYTES: usize = EspstatCounters::EspsIbytes as usize;
        const OBYTES: usize = EspstatCounters::EspsObytes as usize;
        const NOPF: usize = EspstatCounters::EspsNopf as usize;
        const TOOBIG: usize = EspstatCounters::EspsToobig as usize;
        const CRYPTO: usize = EspstatCounters::EspsCrypto as usize;
        const NOXFORM: usize = IpsecCounters::IpsecNoxform as usize;

        /// A cipher and an authenticator as PF_KEY names them, and their keys' lengths.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        struct Suite {
            enc: (u8, usize),
            auth: (u8, usize),
        }

        const fn suite(enc: u8, enclen: usize, auth: u8, authlen: usize) -> Suite {
            Suite {
                enc: (enc, enclen),
                auth: (auth, authlen),
            }
        }

        const NO: (u8, usize) = (0, 0);
        const AES_SHA256: Suite = suite(SADB_X_EALG_AES, 16, SADB_X_AALG_SHA2_256, 32);
        const CTR_SHA1: Suite = suite(SADB_X_EALG_AESCTR, 20, SADB_AALG_SHA1HMAC, 20);
        const GCM: Suite = suite(SADB_X_EALG_AESGCM16, 20, 0, 0);
        const GMAC: Suite = suite(SADB_X_EALG_AESGMAC, 36, 0, 0);
        const CHACHA: Suite = suite(SADB_X_EALG_CHACHA20POLY1305, 36, 0, 0);
        const ONLY_SHA1: Suite = suite(0, 0, SADB_AALG_SHA1HMAC, 20);
        const NULL_MD5: Suite = suite(SADB_EALG_NULL, 0, SADB_AALG_MD5HMAC, 16);
        const NULL_ALONE: Suite = suite(SADB_EALG_NULL, 0, 0, 0);

        /// Every cipher with every authenticator, one of them missing too, and the combined
        /// modes.
        fn suites() -> Vec<Suite> {
            let ciphers = [
                NO,
                (SADB_EALG_NULL, 0),
                (SADB_EALG_3DESCBC, 24),
                (SADB_X_EALG_AES, 16),
                (SADB_X_EALG_AES, 24),
                (SADB_X_EALG_AES, 32),
                (SADB_X_EALG_AESCTR, 20),
                (SADB_X_EALG_AESCTR, 28),
                (SADB_X_EALG_AESCTR, 36),
                (SADB_X_EALG_BLF, 5),
                (SADB_X_EALG_BLF, 56),
                (SADB_X_EALG_CAST, 5),
                (SADB_X_EALG_CAST, 16),
            ];
            let hashes = [
                NO,
                (SADB_AALG_MD5HMAC, 16),
                (SADB_AALG_SHA1HMAC, 20),
                (SADB_X_AALG_RIPEMD160HMAC, 20),
                (SADB_X_AALG_SHA2_256, 32),
                (SADB_X_AALG_SHA2_384, 48),
                (SADB_X_AALG_SHA2_512, 64),
            ];
            let mut v: Vec<Suite> = ciphers
                .iter()
                .flat_map(|enc| hashes.iter().map(|auth| (*enc, *auth)))
                .filter(|(enc, auth)| (*enc, *auth) != (NO, NO))
                .map(|(enc, auth)| Suite { enc, auth })
                .collect();
            for alg in [SADB_X_EALG_AESGCM16, SADB_X_EALG_AESGMAC] {
                v.extend([20, 28, 36].map(|len| suite(alg, len, 0, 0)));
            }
            v.push(CHACHA);
            v
        }

        /// `len` bytes of a key, no two keys of a test the same.
        fn key(seed: u8, len: usize) -> Vec<u8> {
            (0..len)
                .map(|i| (i as u8).wrapping_mul(29) ^ seed)
                .collect()
        }

        /// The SA `tdb` set up with the algorithms of `s` and these keys.
        fn init(tdb: &Tdb, s: Suite, enckey: &[u8], authkey: &[u8]) -> Result<(), Errno> {
            let ii = IpsecInit {
                ii_encalg: s.enc.0,
                ii_authalg: s.auth.0,
                ii_enckey: enckey,
                ii_authkey: authkey,
                ..IpsecInit::default()
            };
            net(|net| tdb_init(net, tdb, XF_ESP, &ii))
        }

        /// An SA to `dst` on no table, with these keys, a replay window of `wnd` and, with
        /// `esn`, extended sequence numbers.
        fn keyed(
            s: Suite,
            enckey: &[u8],
            authkey: &[u8],
            dst: SockaddrUnion,
            wnd: u8,
            esn: bool,
        ) -> PoolArc<Tdb> {
            let tdb = net(|net| {
                let tdb = sa(net, SPI, su(1), dst, IPPROTO_ESP);
                tdb.n.get_mut(net).tdb_wnd = wnd;
                tdb
            });
            if esn {
                tdb.lock().set_flags(TDBF_ESN);
            }
            assert_eq!(init(&tdb, s, enckey, authkey), Ok(()), "{s:?}");
            assert_eq!(tdb.lock().tdb_rpl, 1);
            tdb
        }

        /// As [`keyed`], over IPv4 with the test's keys and a window.
        fn esp(s: Suite, esn: bool) -> PoolArc<Tdb> {
            keyed(s, &key(0x11, s.enc.1), &key(0xa5, s.auth.1), su(2), 64, esn)
        }

        fn send(tdb: &Tdb, m: MbufBox, skip: i32) -> Result<MbufBox, Errno> {
            shared(|net| EspXform.output(m, tdb, skip, protoff(skip), net))
        }

        fn receive(tdb: &Tdb, m: MbufBox, skip: i32) -> Option<MbufBox> {
            shared(|net| EspXform.input(m, tdb, skip, protoff(skip), net))
        }

        /// Where a header of `skip` bytes, IPv4's or IPv6's, names the next protocol.
        fn protoff(skip: i32) -> i32 {
            if skip == 40 { 6 } else { 9 }
        }

        /// The sizes the wire shows: the IV, the authenticator and what a payload is padded to.
        fn wire(s: Suite) -> (usize, usize, usize) {
            let (iv, blks) = match s.enc.0 {
                SADB_EALG_NONE | SADB_EALG_NULL => (0, 4),
                SADB_EALG_3DESCBC | SADB_X_EALG_BLF | SADB_X_EALG_CAST => (8, 8),
                SADB_X_EALG_AES => (16, 16),
                SADB_X_EALG_AESCTR => (8, 16),
                _ => (8, 4),
            };
            let icv = match (s.enc.0, s.auth.0) {
                (SADB_X_EALG_AESGCM16 | SADB_X_EALG_AESGMAC | SADB_X_EALG_CHACHA20POLY1305, _) => {
                    16
                }
                (_, SADB_AALG_NONE) => 0,
                (_, SADB_X_AALG_SHA2_256) => 16,
                (_, SADB_X_AALG_SHA2_384) => 24,
                (_, SADB_X_AALG_SHA2_512) => 32,
                _ => 12,
            };
            (iv, icv, blks)
        }

        /// The bytes of `sealed`, whose clear packet was `clear`: everything of the layout that
        /// needs no key.
        fn check_layout(s: Suite, sealed: &[u8], clear: &[u8], skip: usize, seq: u64) {
            let (iv, icv, blks) = wire(s);
            let proto = protoff(skip as i32) as usize;
            let mut ip = clear[..skip].to_vec();
            ip[proto] = 50;
            assert_eq!(sealed[..skip], ip, "the IP header but for the protocol");
            assert_eq!(sealed[skip..skip + 4], SPI.to_be_bytes());
            assert_eq!(sealed[skip + 4..skip + 8], (seq as u32).to_be_bytes());
            if iv == 8 && blks != 8 {
                assert_eq!(sealed[skip + 8..skip + 16], seq.to_ne_bytes(), "the nonce");
            }

            let rlen = clear.len() - skip;
            let body = &sealed[skip + 8 + iv..sealed.len() - icv];
            assert_eq!(body.len() % blks, 0);
            assert!((2..blks + 2).contains(&(body.len() - rlen)), "{s:?} {rlen}");
            if matches!(
                s.enc.0,
                SADB_EALG_NONE | SADB_EALG_NULL | SADB_X_EALG_AESGMAC
            ) {
                let pad = body.len() - rlen - 2;
                let mut want = clear[skip..].to_vec();
                want.extend(1..=pad as u8);
                want.extend([pad as u8, clear[proto]]);
                assert_eq!(body, want, "in the clear");
            } else if rlen >= 8 {
                assert!(!body.windows(8).any(|w| w == &clear[skip..skip + 8]));
            }
        }

        #[test]
        fn every_suite_gives_the_packet_back() {
            let _t = setup();
            let mut rng = XorShift::new(1);
            for s in suites() {
                for (skip, dst) in [(20usize, su(2)), (40, su6(2))] {
                    for esn in [false, true] {
                        let (enckey, authkey) = (key(0x11, s.enc.1), key(0xa5, s.auth.1));
                        let sa = || keyed(s, &enckey, &authkey, dst, 64, esn);
                        let (tx, rx) = (sa(), sa());
                        for (seq, len) in (1u64..).zip([0usize, 1, 2, 3, 13, 14, 15, 16, 61, 700]) {
                            let clear = pattern(skip + len);
                            let sealed =
                                send(&tx, chain(&rng.split(&clear)), skip as i32).expect("sent");
                            let bytes = contents(&sealed);
                            assert_eq!(sealed.m_pkthdr().len.get() as usize, bytes.len());
                            check_layout(s, &bytes, &clear, skip, seq);
                            // As the wire brings it: cut anywhere.
                            drop(sealed);
                            let m = chain(&rng.split(&bytes));
                            let m = receive(&rx, m, skip as i32)
                                .unwrap_or_else(|| panic!("{s:?} {len} bytes"));
                            assert!(contents(&m) == clear, "{s:?} {len} bytes");
                            assert_eq!(m.m_pkthdr().len.get() as usize, clear.len());
                        }
                        assert_eq!((tx.lock().tdb_rpl, rx.lock().tdb_rpl), (11, 10));
                    }
                }
            }
            all_back();
        }

        /// RFC 7634 appendix A; the ESP packets of draft-mcgrew-gcm-test-01, with and without
        /// extended sequence numbers, of all three key sizes, and of AES-GMAC (page 18).
        #[test]
        fn the_combined_modes_published_packets_are_received() {
            let _t = setup();
            let ip = pattern(20);
            let mut ran = 0;
            let mut run = |name: &str, alg, k: &[u8], header: &[u8], body: &[u8], tag: &[u8]| {
                // The additional data is the SPI, the high half with ESN, and the low half.
                let esn = header.len() == 12;
                let low = &header[header.len() - 4..];
                let be = |b: &[u8]| u64::from(u32::from_be_bytes(b.try_into().unwrap()));
                let high = if esn { be(&header[4..8]) } else { 0 };
                let seq = high << 32 | be(low);
                let tdb = keyed(suite(alg, k.len(), 0, 0), k, &[], su(2), 64, esn);
                tdb.lock().tdb_rpl = (seq - 1).max(1);
                let pieces = [&ip[..], &header[..4], low, body, tag];
                for i in 0..tag.len() {
                    let mut bad = tag.to_vec();
                    bad[i] ^= 0x80;
                    let m = chain(&[&ip, &header[..4], low, body, &bad]);
                    let (got, moved) = counted(&ESPCOUNTERS, || receive(&tdb, m, 20));
                    assert!(got.is_none() && moved == [(BADAUTH, 1)], "{name}");
                }
                let m = receive(&tdb, chain(&pieces), 20).unwrap_or_else(|| panic!("{name}"));
                assert_eq!(tdb.lock().tdb_rpl, seq.max(1), "{name}");
                ran += 1;
                contents(&m)
            };

            for v in &GMAC_VECTORS {
                if !v.name.starts_with("draft-mcgrew-gcm-test-01") {
                    continue;
                }
                let (k, iv, aad) = (hex(v.key), hex(v.iv), hex(v.aad));
                let (cipher, tag) = (hex(v.cipher), hex(v.tag));
                let got = if cipher.is_empty() {
                    // The additional data goes on with the IV and the payload.
                    run(v.name, SADB_X_EALG_AESGMAC, &k, &aad[..8], &aad[8..], &tag)
                } else {
                    let body = [iv, cipher].concat();
                    run(v.name, SADB_X_EALG_AESGCM16, &k, &aad, &body, &tag)
                };
                // The draft's DNS query from 192.168.1.2, 4 bytes shorter than its own IP header
                // says, before a padding of 1, 2 and the next header 1.
                if v.name.ends_with("page 6") {
                    let want = "45000048699a000080114db7c0a80102c0a801010a9bf15638d3010000010000
                                00000000045f736970045f756470037369700963796265726369747902646b00
                                00210001";
                    assert_eq!(got[20..], hex(want));
                    assert_eq!(got[9], 1);
                }
            }
            let v = CHACHAPOLY_VECTORS
                .iter()
                .find(|v| v.name == "RFC 7634 Appendix A")
                .expect("the vector");
            let body = [hex(v.iv), hex(v.cipher)].concat();
            let tag = hex(v.tag.expect("a tag"));
            let alg = SADB_X_EALG_CHACHA20POLY1305;
            let got = run(v.name, alg, &hex(v.key), &hex(v.aad), &body, &tag);
            // An echo request of 84 bytes; the padding is 1, 2 and the next header IPv4.
            assert_eq!(got[20..], hex(v.plain)[..84]);
            assert_eq!(got[9], 4);
            assert_eq!(ran, 18, "the 17 of the draft and the RFC's");
            all_back();
        }

        /// RFC 3602 section 4, cases 5 and 7: ESP with AES-CBC and no authenticator, in
        /// transport and in tunnel mode.
        #[test]
        fn the_aes_cbc_published_packets_are_received() {
            let _t = setup();
            let suite = suite(SADB_X_EALG_AES, 16, 0, 0);
            for (k, wire, clear, nxt) in [
                (
                    "90d382b410eeba7ad938c46cec1a82bf",
                    "4500007c08f200004032f9a5c0a87b03c0a87b640000432100000001
                     e96e8c08ab465763fd098d45dd3ff893
                     f663c25d325c18c6a9453e194e120849a4870b66cc6b9965330013b4898dc856
                     a4699e523a55db080b59ec3a8e4b7e52775b07d1db34ed9c538ab50c551b874a
                     a269add047ad2d5913ac19b7cfbad4a6",
                    "08000ebda70a00008e9c083db95b070008090a0b0c0d0e0f1011121314151617
                     18191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334353637",
                    1,
                ),
                (
                    "0123456789abcdef0123456789abcdef",
                    "4500008c090500004032f91ec0a87b03c0a87bc80000876500000002
                     f4e765244f6407adf13dc1380f673f37
                     773b5241a4c449225e4f3ce5ed611b0c237ca96cf74a93013c1b0ea1a0cf70f8
                     e4ecaec78ac53aad7a0f022b859243c647752e94a859352b8a4d4d2decd136e5
                     c177f132ad3fbfb2201ac9904c74ee0a109e0ca1e4dfe9d5a100b842f1c22f0d",
                    "45000054090400004001f988c0a87b03c0a87bc808009f76a90a0100b49c083d
                     02a2040008090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20212223
                     2425262728292a2b2c2d2e2f3031323334353637",
                    4,
                ),
            ] {
                let tdb = keyed(suite, &hex(k), &[], su(2), 64, false);
                let wire = hex(wire);
                let m = receive(&tdb, chain(&[&wire[..70], &wire[70..]]), 20).expect("received");
                let mut want = wire[..20].to_vec();
                want[9] = nxt;
                want.extend(hex(clear));
                assert_eq!(contents(&m), want);
            }
            all_back();
        }

        /// A bit changed anywhere from the SPI to the authenticator, and the packet cut short:
        /// nothing is delivered, and neither the window nor (U1, row 750 of
        /// `docs/OPENBSD_BUGS.md`) the SA's count of bytes takes it.
        #[test]
        fn a_forged_packet_is_dropped_and_leaves_the_sa_as_it_was() {
            let _t = setup();
            for s in [
                AES_SHA256,
                CTR_SHA1,
                ONLY_SHA1,
                NULL_MD5,
                suite(SADB_EALG_3DESCBC, 24, SADB_X_AALG_SHA2_512, 64),
                GCM,
                GMAC,
                CHACHA,
            ] {
                for esn in [false, true] {
                    let (tx, rx) = (esp(s, esn), esp(s, esn));
                    tx.lock().tdb_rpl = 5;
                    let clear = pattern(20 + 37);
                    let sealed = contents(&send(&tx, chain(&[&clear]), 20).expect("sent"));
                    let untouched = || {
                        let g = rx.lock();
                        assert!((g.tdb_rpl, g.tdb_seen) == (1, [0; TDB_SEEN_WORDS]));
                        drop(g);
                        assert_eq!(rx.tdb_cur_bytes.load(Ordering::Relaxed), 0);
                        assert_eq!(rx.counter(TdbCounters::TdbIbytes), 0);
                    };
                    for bit in 20 * 8..sealed.len() * 8 {
                        let mut bad = sealed.clone();
                        bad[bit / 8] ^= 1 << (bit % 8);
                        let m = chain(&[&bad[..50], &bad[50..]]);
                        let (got, moved) = counted(&ESPCOUNTERS, || receive(&rx, m, 20));
                        assert!(got.is_none(), "{s:?} bit {bit}");
                        assert_eq!(moved, [(BADAUTH, 1)], "{s:?} bit {bit}");
                        untouched();
                    }
                    for len in 28..sealed.len() {
                        let m = chain(&[&sealed[..len]]);
                        let (got, moved) = counted(&ESPCOUNTERS, || receive(&rx, m, 20));
                        assert!(got.is_none(), "{s:?} cut to {len}");
                        assert!(moved == [(BADAUTH, 1)] || moved == [(BADILEN, 1)]);
                        untouched();
                    }

                    // The packet itself, once.
                    let (iv, icv, _) = wire(s);
                    let paylen = (sealed.len() - 28 - iv - icv) as u64;
                    let (got, moved) =
                        counted(&ESPCOUNTERS, || receive(&rx, chain(&[&sealed]), 20));
                    assert_eq!(contents(&got.expect("the sender's")), clear);
                    assert_eq!(moved, [(IBYTES, paylen)]);
                    assert_eq!(rx.tdb_cur_bytes.load(Ordering::Relaxed), paylen);
                    assert_eq!(rx.counter(TdbCounters::TdbIbytes), paylen);
                    assert_eq!(rx.lock().tdb_rpl, 5);
                    let (got, moved) =
                        counted(&ESPCOUNTERS, || receive(&rx, chain(&[&sealed]), 20));
                    assert!(got.is_none() && moved == [(REPLAY, 1)]);
                    assert_eq!(rx.tdb_cur_bytes.load(Ordering::Relaxed), paylen);
                }
            }
            all_back();
        }

        /// Row 759 of `docs/OPENBSD_BUGS.md`, fixed by decision 67: with AES-GMAC the tag is
        /// RFC 4543's over the SPI, the number (whole, with extended ones), the IV and the
        /// payload with its trailer, and the first four bytes of the payload, which the C's
        /// driver leaves out with extended numbers, cannot be changed either.
        #[test]
        fn aes_gmac_with_extended_numbers_covers_the_whole_packet() {
            let _t = setup();
            for len in [20usize, 28, 36] {
                let s = suite(SADB_X_EALG_AESGMAC, len, 0, 0);
                let clear = pattern(20 + 37);
                for (esn, seq) in [(false, 7u64), (true, 0x5_0000_0007)] {
                    let (tx, rx) = (esp(s, esn), esp(s, esn));
                    tx.lock().tdb_rpl = seq;
                    rx.lock().tdb_rpl = seq - 1;
                    let sealed = contents(&send(&tx, chain(&[&clear]), 20).expect("sent"));
                    let (covered, tag) = sealed[20..].split_at(sealed.len() - 36);

                    let high = ((seq >> 32) as u32).to_be_bytes();
                    let high = if esn { &high[..] } else { &[] };
                    let aad = [&covered[..4], high, &covered[4..]].concat();
                    let mut lens = [0u8; 16];
                    lens[4..8].copy_from_slice(&(aad.len() as u32 * 8).to_be_bytes());
                    let mut ctx = AesGmacCtx::default();
                    ctx.init();
                    ctx.setkey(&key(0x11, len)).expect("a key");
                    ctx.reinit(&covered[8..16]);
                    ctx.update(&aad);
                    ctx.update(&lens);
                    let mut want = [0u8; 16];
                    ctx.finalize(&mut want);
                    assert_eq!(tag, want, "{len} bytes of key, esn {esn}");

                    // The payload begins behind the SPI, the number and the IV.
                    for bit in 36 * 8..40 * 8 {
                        let mut bad = sealed.clone();
                        bad[bit / 8] ^= 1 << (bit % 8);
                        let (got, moved) =
                            counted(&ESPCOUNTERS, || receive(&rx, chain(&[&bad]), 20));
                        assert!(got.is_none() && moved == [(BADAUTH, 1)], "bit {bit}");
                    }
                    let got = receive(&rx, chain(&[&sealed]), 20).expect("received");
                    assert_eq!(contents(&got), clear);
                }
            }
            all_back();
        }

        /// Without an authenticator the C's order stays: the bytes are counted first, and the
        /// trailer alone says whether the packet makes sense.
        #[test]
        fn without_an_authenticator_the_trailer_is_the_only_judge() {
            let _t = setup();
            let rx = esp(NULL_ALONE, false);
            let ip = pattern(20);
            for (seq, body, want) in [
                (1u32, &[9u8, 9, 9, 9, 1, 2, 2, 6][..], Ok(4usize)),
                (2, &[1, 2, 3, 4, 5, 6, 6, 17], Ok(0)),
                // No padding: the byte before the length is the payload's.
                (3, &[7, 7, 0, 17], Ok(2)),
                (4, &[1, 2, 3, 4, 5, 9, 6, 17], Err(BADENC)),
                (5, &[1, 2, 3, 4, 5, 6, 7, 17], Err(BADILEN)),
                (6, &[1, 1, 255, 17], Err(BADILEN)),
            ] {
                let hdr = [SPI.to_be_bytes(), seq.to_be_bytes()].concat();
                let bytes = rx.tdb_cur_bytes.load(Ordering::Relaxed);
                let m = chain(&[&ip, &hdr, body]);
                let (got, moved) = counted(&ESPCOUNTERS, || receive(&rx, m, 20));
                let len = body.len() as u64;
                match want {
                    Ok(n) => {
                        let mut clear = ip.clone();
                        clear[9] = body[body.len() - 1];
                        clear.extend(&body[..n]);
                        assert_eq!(contents(&got.expect("received")), clear);
                        assert_eq!(moved, [(IBYTES, len)]);
                    }
                    Err(c) => {
                        assert!(got.is_none());
                        assert_eq!(moved, [(c, 1), (IBYTES, len)]);
                    }
                }
                assert_eq!(rx.tdb_cur_bytes.load(Ordering::Relaxed), bytes + len);
                assert_eq!(rx.lock().tdb_rpl, u64::from(seq), "decrypted: received");
            }

            // Not whole blocks, nothing but the header, less than the header.
            for len in [9usize, 7, 6, 5, 3, 2, 1, 0] {
                let hdr = [SPI.to_be_bytes(), 9u32.to_be_bytes()].concat();
                let m = chain(&[&ip, &hdr, &vec![0; len]]);
                let (got, moved) = counted(&ESPCOUNTERS, || receive(&rx, m, 20));
                assert!(got.is_none() && moved == [(BADILEN, 1)], "{len} bytes");
                assert_eq!(rx.lock().tdb_rpl, 6, "{len} bytes: not received");
            }
            let m = chain(&[&ip, &SPI.to_be_bytes()]);
            let (got, moved) = counted(&ESPCOUNTERS, || receive(&rx, m, 20));
            assert!(got.is_none() && moved == [(BADILEN, 1)]);
            all_back();
        }

        /// The header, the IV and the authenticator with no payload between them: refused for
        /// its length, before anybody computes an authenticator.
        #[test]
        fn a_packet_without_a_payload_is_too_short() {
            let _t = setup();
            for s in [AES_SHA256, ONLY_SHA1, GCM, GMAC, CHACHA] {
                let rx = esp(s, false);
                let (iv, icv, _) = wire(s);
                let hdr = [SPI.to_be_bytes(), 1u32.to_be_bytes()].concat();
                let m = chain(&[&pattern(20), &hdr, &vec![0; iv + icv]]);
                let (got, moved) = counted(&ESPCOUNTERS, || receive(&rx, m, 20));
                assert!(got.is_none() && moved == [(BADILEN, 1)], "{s:?}: {moved:?}");
            }
            all_back();
        }

        /// A CBC cipher has a random IV for each packet: the same bytes sent again and again
        /// show no IV and no block of ciphertext twice.
        #[test]
        fn the_same_packet_in_cbc_never_looks_the_same() {
            let _t = setup();
            let clear = pattern(20 + 64);
            for enc in [
                (SADB_EALG_3DESCBC, 24),
                (SADB_X_EALG_AES, 16),
                (SADB_X_EALG_BLF, 16),
                (SADB_X_EALG_CAST, 16),
            ] {
                let s = Suite { enc, auth: NO };
                let tdb = esp(s, false);
                // The IV is as long as a block.
                let (block, _, _) = wire(s);
                let sent: Vec<Vec<u8>> = (0..16)
                    .map(|_| contents(&send(&tdb, chain(&[&clear]), 20).expect("sent")))
                    .collect();
                let mut seen: Vec<&[u8]> = sent
                    .iter()
                    .flat_map(|p| p[28..].chunks_exact(block))
                    .collect();
                let n = seen.len();
                assert!(n >= 16 * (1 + 64 / block));
                seen.sort_unstable();
                seen.dedup();
                assert_eq!(seen.len(), n, "{s:?}: a block twice");
            }
            all_back();
        }

        #[test]
        fn extended_numbers_go_over_the_wrap_of_the_low_half() {
            let _t = setup();
            for s in [AES_SHA256, ONLY_SHA1, GCM, GMAC, CHACHA] {
                let (tx, rx) = (esp(s, true), esp(s, true));
                tx.lock().tdb_rpl = 0x3_ffff_fffe;
                rx.lock().tdb_rpl = 0x3_ffff_ff00;
                let clear = pattern(60);
                let sent: Vec<Vec<u8>> = (0..5)
                    .map(|_| contents(&send(&tx, chain(&[&clear]), 20).expect("sent")))
                    .collect();
                assert_eq!(tx.lock().tdb_rpl, 0x4_0000_0003);
                // Late ones among them.
                for i in [1usize, 3, 0, 2, 4] {
                    let m = receive(&rx, chain(&[&sent[i]]), 20).expect("received");
                    assert_eq!(contents(&m), clear);
                }
                assert_eq!(rx.lock().tdb_rpl, 0x4_0000_0002);

                // A receiver that takes the numbers for others, or for short ones, finds the
                // authenticator wrong: the high half is under it.
                let other = esp(s, true);
                other.lock().tdb_rpl = 0x9_ffff_ff00;
                let short = esp(s, false);
                for (rx, m) in [(&other, &sent[1]), (&short, &sent[4])] {
                    let (got, moved) = counted(&ESPCOUNTERS, || receive(rx, chain(&[m]), 20));
                    assert!(got.is_none() && moved == [(BADAUTH, 1)], "{s:?}");
                }
            }

            // Without them an SA sends the last number and then nothing (row 758 of
            // `docs/OPENBSD_BUGS.md`): not a 0, which every window refuses.
            let (tx, rx) = (esp(AES_SHA256, false), esp(AES_SHA256, false));
            tx.lock().tdb_rpl = 0xffff_ffff;
            let sealed = send(&tx, packet(&[60]), 20).expect("the last");
            assert!(receive(&rx, sealed, 20).is_some());
            for _ in 0..2 {
                let (got, moved) = counted(&ESPCOUNTERS, || send(&tx, packet(&[60]), 20));
                assert_eq!(got.err(), Some(Errno::EINVAL));
                assert_eq!(moved, [(WRAP, 1), (OUTPUT, 1), (OBYTES, 40)]);
            }

            // Without a window it goes round, as in the C, for a peer that has none either.
            let k = |seed, len| key(seed, len);
            let loose = || keyed(AES_SHA256, &k(0x11, 16), &k(0xa5, 32), su(2), 0, false);
            let (tx, other) = (loose(), loose());
            tx.lock().tdb_rpl = 1 << 32;
            let sealed = contents(&send(&tx, packet(&[60]), 20).expect("sent"));
            assert_eq!(sealed[24..28], [0; 4]);
            assert!(receive(&other, chain(&[&sealed]), 20).is_some());
            let (got, moved) = counted(&ESPCOUNTERS, || receive(&rx, chain(&[&sealed]), 20));
            assert!(got.is_none() && moved == [(WRAP, 1)]);
            all_back();
        }

        /// Without a window (`tdb_wnd` 0) every packet that verifies is taken, however old, and
        /// the extended numbers count for nothing.
        /// Two CPUs with a copy each of one packet: both find its number free, and it is good on
        /// both. One takes it; the window is asked again once the authenticator is known.
        #[test]
        fn a_number_taken_while_a_packet_is_opened_is_not_taken_again() {
            let _t = setup();
            let slow = Slow::attach();
            for s in [AES_SHA256, GCM, ONLY_SHA1, NULL_ALONE] {
                for copy in [false, true] {
                    let (tx, rx) = (esp(s, false), esp(s, false));
                    let sealed = send(&tx, packet(&[60]), 20).expect("sent");
                    if copy {
                        slow.beside_a_copy(&rx);
                    }
                    let (got, moved) = counted(&ESPCOUNTERS, || receive(&rx, sealed, 20));
                    assert_eq!(got.is_some(), !copy, "{s:?}: {moved:?}");
                    assert_eq!(moved.contains(&(REPLAY, 1)), copy, "{s:?}: {moved:?}");
                    assert_eq!(rx.lock().tdb_rpl, 1);
                }
            }
            all_back();
        }

        #[test]
        fn an_sa_without_a_window_takes_a_packet_twice() {
            let _t = setup();
            for s in [AES_SHA256, GCM, NULL_ALONE] {
                let sa = || keyed(s, &key(1, s.enc.1), &key(2, s.auth.1), su(2), 0, true);
                let (tx, rx) = (sa(), sa());
                tx.lock().tdb_rpl = 0x7_0000_0000;
                let sealed = contents(&send(&tx, packet(&[60]), 20).expect("sent"));
                for _ in 0..2 {
                    let m = receive(&rx, chain(&[&sealed]), 20).expect("received");
                    assert_eq!(contents(&m), pattern(60));
                }
                assert_eq!(rx.lock().tdb_rpl, 1);
            }
            all_back();
        }

        /// The hard limit of bytes ends the SA at a packet of its peer's, and only at one (U1,
        /// row 750 of `docs/OPENBSD_BUGS.md`); without an authenticator, at any.
        #[test]
        fn the_byte_lifetime_ends_the_sa_at_a_packet_that_verified() {
            let _t = setup();
            let limited = |s: Suite, soft, hard| {
                let tdb = net(|net| {
                    let tdb = put(net, SPI, 1, 2, IPPROTO_ESP);
                    let n = tdb.n.get_mut(net);
                    (n.tdb_soft_bytes, n.tdb_exp_bytes, n.tdb_wnd) = (soft, hard, 64);
                    tdb.lock().set_flags(TDBF_BYTES | TDBF_SOFT_BYTES);
                    tdb
                });
                init(&tdb, s, &key(0x11, s.enc.1), &key(0xa5, s.auth.1)).expect("set up");
                tdb
            };
            expired();

            // 60 bytes of payload and 4 of trailer a packet: soft at the first, hard at the
            // second.
            let (tx, rx) = (esp(CTR_SHA1, false), limited(CTR_SHA1, 60, 100));
            let mut sealed = Vec::new();
            for _ in 0..2 {
                sealed.push(contents(&send(&tx, packet(&[20, 60]), 20).expect("sent")));
            }
            let mut forged = sealed[1].clone();
            forged[50] ^= 1;
            for _ in 0..5 {
                assert!(receive(&rx, chain(&[&forged]), 20).is_none());
            }
            assert_eq!(expired(), [], "a forger does not end an SA");
            assert!(receive(&rx, chain(&[&sealed[0]]), 20).is_some());
            assert_eq!(expired(), [(SPI, SADB_EXT_LIFETIME_SOFT)]);
            assert!(!rx.has_flags(TDBF_DELETED));
            let m = chain(&[&sealed[1]]);
            let (got, moved) = counted(&ESPCOUNTERS, || receive(&rx, m, 20));
            assert!(got.is_none() && moved == [(IBYTES, 64)]);
            assert_eq!(expired(), [(SPI, SADB_EXT_LIFETIME_HARD)]);
            assert!(rx.has_flags(TDBF_DELETED));
            drop(rx);

            // No authenticator: any packet of a good size counts.
            let rx = limited(NULL_ALONE, 1, 8);
            let bad = [&pattern(20)[..], &SPI.to_be_bytes(), &[0, 0, 0, 1], &[9; 8]].concat();
            assert!(receive(&rx, chain(&[&bad]), 20).is_none());
            assert_eq!(expired(), [(SPI, SADB_EXT_LIFETIME_HARD)]);
            drop(rx);

            // And the sender's side, whose payload counts without the padding.
            let tx = limited(CTR_SHA1, 60, 100);
            assert!(send(&tx, packet(&[20, 60]), 20).is_ok());
            assert_eq!(expired(), [(SPI, SADB_EXT_LIFETIME_SOFT)]);
            let (got, moved) = counted(&ESPCOUNTERS, || send(&tx, packet(&[20, 60]), 20));
            assert_eq!(got.err(), Some(Errno::EINVAL));
            assert_eq!(moved, [(OUTPUT, 1), (OBYTES, 60)]);
            assert_eq!(expired(), [(SPI, SADB_EXT_LIFETIME_HARD)]);
            drop((tx, sealed));
            all_back();
        }

        #[test]
        fn a_packet_too_big_for_its_family_is_refused() {
            let _t = setup();
            let s = CTR_SHA1;
            // A header of 16 bytes, blocks of 16 and an authenticator of 12.
            for (skip, dst) in [(20usize, su(2)), (40, su6(2))] {
                let tdb = keyed(s, &key(1, 20), &key(2, 20), dst, 64, false);
                let most = (IP_MAXPACKET - skip - 16 - 12) / 16 * 16 - 2;
                let lens = |rlen: usize| [skip, 30_000, rlen - 30_000];
                let m = send(&tdb, packet(&lens(most)), skip as i32).expect("the biggest");
                assert!((IP_MAXPACKET - 15..=IP_MAXPACKET).contains(&(plen(&m) as usize)));
                drop(m);
                let m = packet(&lens(most + 1));
                let (got, moved) = counted(&ESPCOUNTERS, || send(&tdb, m, skip as i32));
                assert_eq!(got.err(), Some(Errno::EMSGSIZE));
                assert_eq!(moved, [(OUTPUT, 1), (TOOBIG, 1)]);
                assert_eq!(tdb.lock().tdb_rpl, 2, "no number spent");
            }

            // No such family.
            let tdb = esp(s, false);
            net(|net| tdb.n.get_mut(net).tdb_dst = SockaddrUnion::new());
            let (got, moved) = counted(&ESPCOUNTERS, || send(&tdb, packet(&[60]), 20));
            assert_eq!(got.err(), Some(Errno::EPFNOSUPPORT));
            assert_eq!(moved, [(NOPF, 1), (OUTPUT, 1)]);
            assert_eq!(tdb.tdb_cur_bytes.load(Ordering::Relaxed), 0);
            all_back();
        }

        /// Every item of every pool a packet to send takes, refused in turn: the packet is
        /// dropped and counted, nothing leaks, and the number spent is never sent again.
        #[test]
        fn a_packet_to_send_without_memory_is_dropped() {
            let _t = setup();
            for s in [AES_SHA256, GCM, ONLY_SHA1] {
                let (tx, rx) = (esp(s, false), esp(s, false));
                for (lens, share) in [
                    (&[60usize][..], false),
                    (&[20, 40], false),
                    (&[20, 1400, 200], false),
                    (&[1500], true),
                    // Without a cipher nothing writes in the shared cluster.
                    (&[20, 1400, 200], true),
                ] {
                    let clear = pattern(lens.iter().sum());
                    for pool in ["mbufpl", "mcl2k", "cryptop"] {
                        let mut refused = 0;
                        loop {
                            let mut m = packet(lens);
                            let other =
                                share.then(|| m_copym(&mut m, 0, M_COPYALL, M_DONTWAIT).unwrap());
                            fail_pool_after(pool, refused, 1);
                            let (got, moved) = counted(&ESPCOUNTERS, || send(&tx, m, 20));
                            fail_pool(pool, 0);
                            if let Some(other) = &other {
                                assert_eq!(contents(other), clear);
                                // The rest of the sender may write in the packet: it is its own.
                                let mut next = got.as_deref().ok();
                                while let Some(m) = next {
                                    assert!(!m.is_readonly());
                                    next = m.m_next().get();
                                }
                            }
                            match got {
                                Ok(m) => {
                                    let m = receive(&rx, m, 20).expect("a number never sent");
                                    assert_eq!(contents(&m), clear);
                                    break;
                                }
                                Err(e) => {
                                    let c = if pool == "cryptop" { CRYPTO } else { HDROPS };
                                    assert_eq!(e, Errno::ENOBUFS);
                                    assert!(moved.contains(&(c, 1)), "{pool} {refused}");
                                    drop(other);
                                    all_back();
                                }
                            }
                            refused += 1;
                        }
                        assert!(refused > 0 || pool != "cryptop");
                    }
                }
            }
            all_back();
        }

        /// The same of a received packet, whose cluster another holder has too.
        #[test]
        fn a_received_packet_without_memory_is_dropped() {
            let _t = setup();
            for s in [AES_SHA256, GCM, ONLY_SHA1, NULL_MD5] {
                let tx = esp(s, false);
                let clear = pattern(1000);
                let sealed = contents(&send(&tx, chain(&[&clear]), 20).expect("sent"));
                for pool in ["mbufpl", "mcl2k", "cryptop"] {
                    let mut refused = 0;
                    loop {
                        let rx = esp(s, false);
                        let mut m = chain(&[&sealed]);
                        let other = m_copym(&mut m, 0, M_COPYALL, M_DONTWAIT).expect("a copy");
                        assert!(m.is_readonly(), "shared");
                        fail_pool_after(pool, refused, 1);
                        let mut moved = Vec::new();
                        let (got, noxform) = counted(&IPSEC_COUNTERS, || {
                            let (got, esps) = counted(&ESPCOUNTERS, || receive(&rx, m, 20));
                            moved = esps;
                            got
                        });
                        fail_pool(pool, 0);
                        assert!(contents(&other) == sealed, "the other holder's bytes");
                        drop(other);
                        if let Some(m) = got {
                            assert_eq!(contents(&m), clear);
                            break;
                        }
                        // One counter tells which: the request, its run, or the header's strip.
                        let c = if pool == "cryptop" { CRYPTO } else { HDROPS };
                        let once = moved.contains(&(c, 1)) != (noxform == [(NOXFORM, 1)]);
                        assert!(once, "{s:?} {pool} {refused}: {moved:?} {noxform:?}");
                        all_back();
                        refused += 1;
                    }
                }
            }
            all_back();
        }

        /// A session the framework does not have (any more): `ipsec_noxform`, both ways.
        #[test]
        fn a_request_that_fails_drops_the_packet() {
            let _t = setup();
            for s in [AES_SHA256, GCM, ONLY_SHA1] {
                let (tx, rx) = (esp(s, false), esp(s, false));
                let sealed = send(&tx, packet(&[60]), 20).expect("sent");
                for tdb in [&tx, &rx] {
                    let sid = shared(|net| tdb.n.get(net).tdb_cryptoid.load(Ordering::Relaxed));
                    assert_eq!(crypto_freesession(sid), Ok(()));
                }
                let (got, moved) = counted(&IPSEC_COUNTERS, || receive(&rx, sealed, 20));
                assert!(got.is_none() && moved == [(NOXFORM, 1)]);
                assert_eq!(rx.lock().tdb_rpl, 1);
                assert_eq!(rx.tdb_cur_bytes.load(Ordering::Relaxed), 0);
                let (got, moved) = counted(&IPSEC_COUNTERS, || send(&tx, packet(&[60]), 20));
                assert_eq!(got.err(), Some(Errno::ENOENT));
                assert_eq!(moved, [(NOXFORM, 1)]);
            }
            all_back();
        }

        #[test]
        fn enc_is_told_what_protects_a_packet() {
            let t = setup();
            let (_, tap) = enc_tapped(&t, 0);
            for (s, flags) in [
                (AES_SHA256, M_CONF | M_AUTH),
                (GCM, M_CONF | M_AUTH),
                // The C asks whether there is a cipher, not whether it hides anything.
                (NULL_MD5, M_CONF | M_AUTH),
                (NULL_ALONE, M_CONF),
                (ONLY_SHA1, M_AUTH),
            ] {
                let tdb = esp(s, false);
                drop(send(&tdb, packet(&[60]), 20).expect("sent"));
                let mut want = vec![0, 0, 0, 2];
                want.extend(SPI.to_be_bytes());
                want.extend(u32::from(flags).to_ne_bytes());
                want.extend(pattern(60));
                assert_eq!(tap.packets(), [want], "the packet in the clear");
            }
            drop(tap);
            all_back();
        }

        #[test]
        fn init_takes_what_the_c_takes() {
            let _t = setup();
            let try_init = |s: Suite| {
                let tdb = net(|net| sa(net, SPI, su(1), su(2), IPPROTO_ESP));
                let r = init(&tdb, s, &key(1, s.enc.1), &key(2, s.auth.1));
                shared(|net| {
                    let n = tdb.n.get(net);
                    assert_eq!(n.tdb_xform.is_some(), r.is_ok(), "{s:?}");
                    assert_eq!(n.tdb_cryptoid.load(Ordering::Relaxed) != 0, r.is_ok());
                    assert_eq!(n.tdb_encalgxform.is_some(), r.is_ok() && s.enc.0 != 0);
                    assert_eq!(n.tdb_emxkey.is_some(), n.tdb_encalgxform.is_some());
                    assert_eq!(n.tdb_amxkey.is_some(), n.tdb_authalgxform.is_some());
                    if let (Some(k), true) = (&n.tdb_emxkey, r.is_ok()) {
                        assert_eq!(**k, key(1, s.enc.1));
                    }
                });
                r
            };

            // Nothing, no such cipher, no such authenticator (AH's keyed ones among them).
            let sha1 = (SADB_AALG_SHA1HMAC, 20);
            assert_eq!(try_init(suite(0, 0, 0, 0)), Err(Errno::EINVAL));
            for alg in 1..=u8::MAX {
                let known = [
                    SADB_EALG_3DESCBC,
                    SADB_EALG_NULL,
                    SADB_X_EALG_AES,
                    SADB_X_EALG_AESCTR,
                    SADB_X_EALG_AESGCM16,
                    SADB_X_EALG_AESGMAC,
                    SADB_X_EALG_CHACHA20POLY1305,
                    SADB_X_EALG_BLF,
                    SADB_X_EALG_CAST,
                ]
                .contains(&alg);
                // Every length some key has.
                let any = [0, 16, 24, 36]
                    .iter()
                    .any(|len| try_init(suite(alg, *len, sha1.0, sha1.1)).is_ok());
                assert_eq!(any, known, "cipher {alg}");
                let known = [
                    SADB_AALG_MD5HMAC,
                    SADB_AALG_SHA1HMAC,
                    SADB_X_AALG_RIPEMD160HMAC,
                    SADB_X_AALG_SHA2_256,
                    SADB_X_AALG_SHA2_384,
                    SADB_X_AALG_SHA2_512,
                    // A combined mode's without its cipher: below.
                    SADB_X_AALG_AES128GMAC,
                    SADB_X_AALG_AES192GMAC,
                    SADB_X_AALG_AES256GMAC,
                    SADB_X_AALG_CHACHA20POLY1305,
                ]
                .contains(&alg);
                let any = [16, 20, 28, 32, 36, 48, 64]
                    .iter()
                    .any(|len| try_init(suite(0, 0, alg, *len)).is_ok());
                assert_eq!(any, known, "authenticator {alg}");
            }

            // The keys' lengths: a cipher's range, whose holes the framework refuses, and an
            // authenticator's one length.
            for (alg, good) in [
                (SADB_EALG_3DESCBC, vec![24]),
                (SADB_X_EALG_AES, vec![16, 24, 32]),
                (SADB_X_EALG_AESCTR, vec![20, 28, 36]),
                (SADB_X_EALG_AESGCM16, vec![20, 28, 36]),
                (SADB_X_EALG_CHACHA20POLY1305, vec![36]),
                (SADB_X_EALG_BLF, (5..=56).collect()),
                (SADB_X_EALG_CAST, (5..=16).collect()),
            ] {
                for len in 0..80 {
                    let r = try_init(suite(alg, len, 0, 0));
                    let want = if good.contains(&len) {
                        Ok(())
                    } else {
                        Err(Errno::EINVAL)
                    };
                    assert_eq!(r, want, "cipher {alg} with {len} bytes");
                }
            }
            for s in suites().iter().filter(|s| s.enc == NO) {
                for len in 0..80 {
                    let ok = try_init(suite(0, 0, s.auth.0, len)).is_ok();
                    assert_eq!(ok, len == s.auth.1, "authenticator {}", s.auth.0);
                }
            }

            // A combined mode's authenticator is its own, whatever is asked for with it.
            for s in [GCM, GMAC, CHACHA] {
                let s = Suite {
                    auth: (SADB_AALG_MD5HMAC, 3),
                    ..s
                };
                assert_eq!(try_init(s), Ok(()));
            }
            // AES-GMAC with a length no authenticator has is taken, as in the C, which looks at
            // no key of a cipher that has none to set; no packet goes through it.
            assert_eq!(
                try_init(suite(SADB_X_EALG_AESGMAC, 19, 0, 0)),
                Err(Errno::EINVAL)
            );
            assert_eq!(try_init(suite(SADB_X_EALG_AESGMAC, 21, 0, 0)), Ok(()));
            let tdb = esp(suite(SADB_X_EALG_AESGMAC, 21, 0, 0), false);
            assert!(send(&tdb, packet(&[60]), 20).is_err());

            // Nor does any through the authenticator of a combined mode alone, which the C's
            // `init` and the framework's session take too: the request has no cipher to go with.
            for (alg, len) in [
                (SADB_X_AALG_AES128GMAC, 20),
                (SADB_X_AALG_AES192GMAC, 28),
                (SADB_X_AALG_AES256GMAC, 36),
                (SADB_X_AALG_CHACHA20POLY1305, 36),
            ] {
                let tdb = esp(suite(0, 0, alg, len), false);
                let (got, moved) = counted(&IPSEC_COUNTERS, || send(&tdb, packet(&[60]), 20));
                assert_eq!(got.err(), Some(Errno::EINVAL));
                assert_eq!(moved, [(NOXFORM, 1)]);
                let (got, moved) = counted(&IPSEC_COUNTERS, || receive(&tdb, packet(&[80]), 20));
                assert!(got.is_none() && moved == [(NOXFORM, 1)]);
            }

            // No transform has the number.
            let tdb = net(|net| sa(net, SPI, su(1), su(2), IPPROTO_ESP));
            let r = net(|net| tdb_init(net, &tdb, XF_AH + 100, &IpsecInit::default()));
            assert_eq!(r, Err(Errno::EINVAL));
        }

        /// Row 754 of `docs/OPENBSD_BUGS.md`: an SA whose session could not be made has no
        /// transform to end it. The C's then ends session 0, which counts one off the first
        /// driver's.
        #[test]
        fn a_failed_session_leaves_the_sa_and_the_driver_alone() {
            let _t = setup();
            let s = suite(SADB_X_EALG_AES, 16, SADB_AALG_SHA1HMAC, 20);
            let (tx, rx) = (esp(s, false), esp(s, false));
            // The driver has AES no more, for a new session.
            assert_eq!(crypto_unregister(0, CRYPTO_AES_CBC), Ok(()));
            keys_dropped();
            let tdb = net(|net| sa(net, SPI, su(1), su(2), IPPROTO_ESP));
            for _ in 0..5 {
                let r = init(&tdb, s, &key(1, 16), &key(2, 20));
                assert_eq!(r, Err(Errno::EINVAL));
                assert_eq!(keys_dropped(), [(20, true), (16, true)], "wiped");
            }
            shared(|net| {
                let n = tdb.n.get(net);
                assert!(n.tdb_xform.is_none() && n.tdb_encalgxform.is_none());
                assert!(n.tdb_authalgxform.is_none() && n.tdb_emxkey.is_none());
                assert_eq!((n.tdb_ivlen, tdb.lock().tdb_rpl), (0, 0));
            });
            drop(tdb);

            let sealed = send(&tx, packet(&[60]), 20).expect("the old sessions work");
            assert!(receive(&rx, sealed, 20).is_some());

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
        fn the_keys_are_wiped_and_the_session_ends_with_the_sa() {
            let _t = setup();
            for s in [AES_SHA256, GCM, ONLY_SHA1, NULL_ALONE] {
                let tdb = esp(s, false);
                let sid = shared(|net| tdb.n.get(net).tdb_cryptoid.load(Ordering::Relaxed));
                assert_ne!(sid, 0);
                keys_dropped();
                drop(tdb);
                let mut want = Vec::new();
                if wire(s).1 != 0 {
                    // A combined mode authenticates with the cipher's.
                    want.push((if s.auth == NO { s.enc.1 } else { s.auth.1 }, true));
                }
                if s.enc.0 != SADB_EALG_NONE {
                    want.push((s.enc.1, true));
                }
                assert_eq!(keys_dropped(), want, "{s:?}");
                assert_eq!(crypto_freesession(sid), Err(Errno::EINVAL), "ended");
            }
        }
    }

    mod invoke {
        // `ipsec_crypto_invoke` over fake drivers of the framework.

        use std::sync::atomic::AtomicU32;

        use hal::sync::klock::{self, KernelWitness};

        use super::*;
        use crate::crypto::criov::Ciov;
        use crate::crypto::crypto::{
            crypto_get_driverid, crypto_getreq, crypto_newsession, crypto_register,
            crypto_test_reset, crypto_unregister,
        };
        use crate::crypto::cryptodev::{
            CRYPTO_AES_CBC, CRYPTO_ALG_FLAG_SUPPORTED, CRYPTO_ALGORITHM_MAX, CryptoBuf,
            CryptoDriver, Cryptoini,
        };
        use crate::testutil::{crypto_serial, install};

        /// Answers `process` to every request, and counts it.
        struct Fake {
            process: Result<(), Errno>,
            calls: AtomicU32,
        }

        impl CryptoDriver for Fake {
            fn newsession(
                &self,
                _w: &mut KernelWitness,
                _hid: u32,
                _cri: &[Cryptoini<'_>],
            ) -> Result<u32, Errno> {
                Ok(7)
            }

            fn process(
                &self,
                _w: &mut KernelWitness,
                _crp: &mut Cryptop,
                _d: &mut CrpData<'_>,
            ) -> Result<(), Errno> {
                self.calls.fetch_add(1, Ordering::Relaxed);
                self.process
            }

            fn freesession(&self, _w: &mut KernelWitness, _sid: u64) -> Result<(), Errno> {
                Ok(())
            }
        }

        static GONE: Fake = fake(Err(Errno::ERESTART));
        static OK: Fake = fake(Ok(()));
        static FAILS: Fake = fake(Err(Errno::EINVAL));
        static AGAIN: Fake = fake(Err(Errno::EAGAIN));

        const fn fake(process: Result<(), Errno>) -> Fake {
            Fake {
                process,
                calls: AtomicU32::new(0),
            }
        }

        fn driver(drv: &'static Fake) -> u32 {
            let mut algs = [0; CRYPTO_ALGORITHM_MAX + 1];
            algs[CRYPTO_AES_CBC as usize] = CRYPTO_ALG_FLAG_SUPPORTED;
            let id = crypto_get_driverid(0).expect("an id");
            crypto_register(id, &algs, drv).expect("registered");
            id
        }

        fn session() -> u64 {
            crypto_newsession(&[Cryptoini::new(CRYPTO_AES_CBC, 128, &[0x42; 16])], 0)
                .expect("a session")
        }

        /// One request on the session `sid`, the SA's id being `cryptoid`.
        fn run(sid: u64, cryptoid: &AtomicU64) -> (Result<(), Errno>, u64) {
            let mut crp = crypto_getreq(1).expect("a request");
            crp.crp_sid = sid;
            crp.desc_mut()[0].crd_alg = CRYPTO_AES_CBC;
            crp.desc_mut()[0].crd_klen = 128;
            let mut buf = [0u8; 32];
            let mut iov = [&mut buf[..]];
            let r = ipsec_crypto_invoke(
                &mut crp,
                &mut CrpData {
                    buf: CryptoBuf::Iov(Ciov::new(&mut iov)),
                    mac: None,
                    keys: [&[0x11; 16], &[]],
                },
                cryptoid,
            );
            (r, crp.crp_sid)
        }

        #[test]
        fn a_request_follows_its_session_and_never_spins() {
            install();
            let _g = crypto_serial();
            crypto_test_reset();
            klock::kernel_lock();

            // Two drivers; the last registered takes the first session, and goes away.
            let ok = driver(&OK);
            driver(&GONE);
            let sid = session();
            let cryptoid = AtomicU64::new(sid);
            let (r, now) = run(sid, &cryptoid);
            assert_eq!(r, Ok(()));
            assert_eq!(now >> 32, u64::from(ok));
            assert_eq!(
                cryptoid.load(Ordering::Relaxed),
                now,
                "the SA's new session"
            );
            assert_eq!(GONE.calls.load(Ordering::Relaxed), 1);
            assert_eq!(OK.calls.load(Ordering::Relaxed), 1);

            // An SA whose id is 0 keeps it (the C's test).
            let gone = driver(&GONE);
            let cryptoid = AtomicU64::new(0);
            let (r, now) = run(u64::from(gone) << 32, &cryptoid);
            assert_eq!((r, now >> 32), (Ok(()), u64::from(ok)));
            assert_eq!(cryptoid.load(Ordering::Relaxed), 0);

            // No driver left to move to: the C would never return.
            crypto_unregister(ok, CRYPTO_ALGORITHM_MAX as i32 + 1).expect("unregistered");
            let gone = driver(&GONE);
            let sid = u64::from(gone) << 32;
            let cryptoid = AtomicU64::new(sid);
            assert_eq!(run(sid, &cryptoid), (Err(Errno::EAGAIN), sid));
            assert_eq!(cryptoid.load(Ordering::Relaxed), sid);
            assert_eq!(GONE.calls.load(Ordering::Relaxed), 3);

            // A driver that answers EAGAIN itself, and one that fails: one call each.
            for (drv, want) in [(&AGAIN, Errno::EAGAIN), (&FAILS, Errno::EINVAL)] {
                let sid = u64::from(driver(drv)) << 32;
                let cryptoid = AtomicU64::new(sid);
                assert_eq!(run(sid, &cryptoid), (Err(want), sid));
                assert_eq!(drv.calls.load(Ordering::Relaxed), 1);
            }
            klock::kernel_unlock();
        }
    }
}
/* </TESTS> */

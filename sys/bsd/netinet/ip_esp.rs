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
//! The IP Encapsulating Security Payload (ESP, RFC 4303): `<netinet/ip_esp.h>` (the
//! statistics and the sysctl names) and `netinet/ip_esp.c` (the transform: SA setup with the
//! crypto framework, input decryption and authentication, output encryption, and the
//! anti-replay window shared with AH).
//!
//! Upstream: sys/netinet/ip_esp.h @ 3ce1f3f79392
//! Upstream: sys/netinet/ip_esp.c @ 3ce1f3f79392
//! LZ: sys/netinet/ip_esp.rs@e8249449d905
//!
//! The crypto framework is synchronous at this pin: `esp_input` and `esp_output` call
//! `crypto_invoke` and go on with the result in the same call.
//!
//! Status: `ported` (M9c).
//!
//! ## Deviations
//! - `espcounters` (`struct cpumem *`) is the static array of atomics `ESPCOUNTERS` in
//!   `netinet/ipsec_input.rs`, which defines the C's pointer; `esp_enable` is `ESP_ENABLE`
//!   there, `udpencap_enable`/`udpencap_port` are in `netinet/ipsec_output.rs`.
//! - The crypto request is the framework's [`Cryptop`] pool item (`crypto_getreq` returns it,
//!   `crypto_freereq` takes it back); the descriptors are indexed instead of being two
//!   pointers into the request. The packet and the TDB's raw keys are lent to the call beside
//!   it ([`CrpData`]), while the TDB is held; a descriptor names its key (`CrpKey`: the
//!   encryption key first, then the authentication key).
//! - The anti-replay window forgets no number that is still inside it (N8.6c1a), as the
//!   kernel's copy (`kernel::netinet::ip_esp`), which says why the arithmetic holds. The C
//!   clears it whole when a young SA advances by more numbers than went by, so a replay of one
//!   of them is delivered again (`docs/OPENBSD_BUGS.md` row 564); and with ESN it loses its
//!   place in the bitmap each time the low half wraps, so it may deliver up to three replays
//!   or drop new packets as duplicates (row 563).
//! - `checkreplaywindow` returns the C's codes (0..3) as an `i32` and the high half of the
//!   sequence number through `&mut u32`, as the C does: the callers switch on the code.
//! - The ESP header removal of `esp_input` moves bytes inside an mbuf with `ptr::copy` (the
//!   C's `memmove`), under a `// SAFETY:` naming the bounds.
//! - `NBPFILTER` is configured: `esp_output` counts the packet on the SA's `enc(4)`
//!   interface and taps it. `NPFSYNC` is: `pfsync_update_tdb`.
//! - `INET6` is configured (feature `inet6`): `esp_output`'s IPv6 size check.
//!
//! ## Redesign
//! - `checkreplaywindow` only (N8.6c1a): the word of `tdb_seen` that holds a sequence number is
//!   computed from the 64-bit number, once the case has told its high half, and the bitmap is
//!   cleared whole only by an advance of more than the full window. The rest of the file is
//!   LZ's port until N8.7 replaces it.

use core::ptr;
use core::sync::atomic::Ordering;

use crate::crypto::crypto::{
    crypto_freereq, crypto_freesession, crypto_getreq, crypto_invoke, crypto_newsession,
};
use crate::crypto::cryptodev::{
    CRD_F_ENCRYPT, CRD_F_ESN, CRD_F_IV_EXPLICIT, CRYPTO_AES_CTR, CRYPTO_AES_GCM_16,
    CRYPTO_AES_GMAC, CRYPTO_CHACHA20_POLY1305, CRYPTO_ESN, CRYPTO_F_IMBUF, CrpData, CrpKey,
    CryptoBuf, Cryptoini, Cryptop,
};
use crate::crypto::xform::{
    AuthHash, EncXform, auth_hash_chacha20_poly1305, auth_hash_gmac_aes_128,
    auth_hash_gmac_aes_192, auth_hash_gmac_aes_256, auth_hash_hmac_md5_96,
    auth_hash_hmac_ripemd_160_96, auth_hash_hmac_sha1_96, auth_hash_hmac_sha2_256_128,
    auth_hash_hmac_sha2_384_192, auth_hash_hmac_sha2_512_256, enc_xform_3des, enc_xform_aes,
    enc_xform_aes_ctr, enc_xform_aes_gcm, enc_xform_aes_gmac, enc_xform_blf, enc_xform_cast5,
    enc_xform_chacha20_poly1305, enc_xform_null,
};
use crate::dev::rnd::arc4random_buf;
use crate::kern::kern_lock::{mtx_enter, mtx_leave};
use crate::kern::kern_malloc::{free, malloc};
use crate::kern::subr_prf::panic;
use crate::kern::uipc_mbuf::{
    m_adj, m_copyback, m_copydata, m_dup_pkt, m_freem, m_getptr, m_makespace,
};
use crate::net::bpf::{BPF_DIRECTION_OUT, bpf_mtap_hdr};
use crate::net::if_enc::{Enchdr, enc_getif};
use crate::net::if_var::Netstack;
use crate::net::pfkeyv2::{
    SADB_AALG_MD5HMAC, SADB_AALG_SHA1HMAC, SADB_EALG_3DESCBC, SADB_EALG_NULL,
    SADB_EXT_LIFETIME_HARD, SADB_EXT_LIFETIME_SOFT, SADB_X_AALG_AES128GMAC, SADB_X_AALG_AES192GMAC,
    SADB_X_AALG_AES256GMAC, SADB_X_AALG_CHACHA20POLY1305, SADB_X_AALG_RIPEMD160HMAC,
    SADB_X_AALG_SHA2_256, SADB_X_AALG_SHA2_384, SADB_X_AALG_SHA2_512, SADB_X_EALG_AES,
    SADB_X_EALG_AESCTR, SADB_X_EALG_AESGCM16, SADB_X_EALG_AESGMAC, SADB_X_EALG_BLF,
    SADB_X_EALG_CAST, SADB_X_EALG_CHACHA20POLY1305, pfkeyv2_expire,
};
use crate::netinet::in_::{IPPROTO_DONE, IPPROTO_ESP};
use crate::netinet::ip::IP_MAXPACKET;
use crate::netinet::ip_ipsp::{
    AH_HMAC_INITIAL_RPL, AH_HMAC_MAX_HASHLEN, IpsecCounters, IpsecInit, TDB_REPLAYMAX,
    TDB_REPLAYWASTE, TDB_SEEN_WORDS, TDBF_BYTES, TDBF_ESN, TDBF_SOFT_BYTES, Tdb, TdbCounters,
    Xformsw, ipsecstat_inc, ipsp_address, tdb_delete, tdbstat_add,
};
#[cfg(feature = "inet6")]
use crate::netinet::ip6::IPV6_MAXPACKET;
use crate::netinet::ipsec_input::{ESPCOUNTERS, ipsec_common_input_cb};
use crate::netinet::ipsec_output::ipsp_process_done;
use crate::sys::endian::{htonl, ntohl};
use crate::sys::errno::Errno;
use crate::sys::malloc::M_NOWAIT;
use crate::sys::malloc::{M_WAITOK, M_XDATA};
use crate::sys::mbuf::m_set_next;
use crate::sys::mbuf::{M_AUTH, M_CONF, M_DONTWAIT, Mbuf, m_freemp, m_readonly, mtod, mut_of};
use crate::sys::mutex::mutex_assert_locked;
use crate::sys::socket::AF_INET;
#[cfg(feature = "inet6")]
use crate::sys::socket::AF_INET6;
use crate::sys::systm::{kernel_lock, kernel_unlock};
use hal::mem::explicit_bzero;
use libkern::mem::timingsafe_bcmp::timingsafe_bcmp;

/// `<netinet/ip_esp.h>`'s statistics, their counter indices and its sysctl names, `sysdefs`'s
/// since N8.0d: one definition for `bsd`'s IPsec and the kernel's (N8.6).
pub use sysdefs::netinet::ip_esp::{
    ESPCTL_ENABLE, ESPCTL_MAXID, ESPCTL_STATS, ESPCTL_UDPENCAP_ENABLE, ESPCTL_UDPENCAP_PORT,
    Espstat, EspstatCounters,
};

/// `espstat_inc(c)`.
pub fn espstat_inc(c: EspstatCounters) {
    ESPCOUNTERS[c as usize].fetch_add(1, Ordering::Relaxed);
}

/// `espstat_add(c, v)`.
pub fn espstat_add(c: EspstatCounters, v: u64) {
    ESPCOUNTERS[c as usize].fetch_add(v, Ordering::Relaxed);
}

/// `esp_attach`: called from the transformation initialization code.
pub fn esp_attach() -> i32 {
    0
}

/// Copies `key` into a new `malloc(M_XDATA)` buffer (the TDB's raw key).
fn esp_savekey(key: &[u8]) -> *mut u8 {
    let Some(p) = malloc(key.len().max(1), M_XDATA, M_WAITOK) else {
        panic(format_args!("esp_savekey: malloc(M_WAITOK) failed"));
    };
    // SAFETY: a fresh allocation of at least `key.len()` bytes.
    unsafe { ptr::copy_nonoverlapping(key.as_ptr(), p.as_ptr(), key.len()) };
    p.as_ptr()
}

/// `esp_init`: called when an SPI is being set up: picks the cipher and the authenticator,
/// saves the raw keys and creates the crypto session.
pub fn esp_init(tdbp: &Tdb, xsp: &'static Xformsw, ii: &mut IpsecInit<'_>) -> Result<(), Errno> {
    let mut txform: Option<&'static EncXform> = None;
    let mut thash: Option<&'static AuthHash> = None;

    if ii.ii_encalg == 0 && ii.ii_authalg == 0 {
        crate::ipsec_dprintf!(
            "esp_init",
            "neither authentication nor encryption algorithm given"
        );
        return Err(Errno::EINVAL);
    }

    if ii.ii_encalg != 0 {
        let t: &'static EncXform = match ii.ii_encalg {
            SADB_EALG_NULL => &enc_xform_null,
            SADB_EALG_3DESCBC => &enc_xform_3des,
            SADB_X_EALG_AES => &enc_xform_aes,
            SADB_X_EALG_AESCTR => &enc_xform_aes_ctr,
            SADB_X_EALG_AESGCM16 => &enc_xform_aes_gcm,
            SADB_X_EALG_AESGMAC => &enc_xform_aes_gmac,
            SADB_X_EALG_CHACHA20POLY1305 => &enc_xform_chacha20_poly1305,
            SADB_X_EALG_BLF => &enc_xform_blf,
            SADB_X_EALG_CAST => &enc_xform_cast5,
            _ => {
                crate::ipsec_dprintf!(
                    "esp_init",
                    "unsupported encryption algorithm {} specified",
                    ii.ii_encalg
                );
                return Err(Errno::EINVAL);
            }
        };

        if ii.ii_enckeylen < t.minkey {
            crate::ipsec_dprintf!(
                "esp_init",
                "keylength {} too small (min length is {}) for algorithm {}",
                ii.ii_enckeylen,
                t.minkey,
                t.name
            );
            return Err(Errno::EINVAL);
        }

        if ii.ii_enckeylen > t.maxkey {
            crate::ipsec_dprintf!(
                "esp_init",
                "keylength {} too large (max length is {}) for algorithm {}",
                ii.ii_enckeylen,
                t.maxkey,
                t.name
            );
            return Err(Errno::EINVAL);
        }

        if ii.ii_encalg == SADB_X_EALG_AESGCM16 || ii.ii_encalg == SADB_X_EALG_AESGMAC {
            match ii.ii_enckeylen {
                20 => ii.ii_authalg = SADB_X_AALG_AES128GMAC,
                28 => ii.ii_authalg = SADB_X_AALG_AES192GMAC,
                36 => ii.ii_authalg = SADB_X_AALG_AES256GMAC,
                _ => {}
            }
            ii.ii_authkeylen = ii.ii_enckeylen;
            ii.ii_authkey = ii.ii_enckey;
        } else if ii.ii_encalg == SADB_X_EALG_CHACHA20POLY1305 {
            ii.ii_authalg = SADB_X_AALG_CHACHA20POLY1305;
            ii.ii_authkeylen = ii.ii_enckeylen;
            ii.ii_authkey = ii.ii_enckey;
        }

        tdbp.tdb_encalgxform.set(Some(t));
        txform = Some(t);

        crate::ipsec_dprintf!("esp_init", "initialized TDB with enc algorithm {}", t.name);

        tdbp.tdb_ivlen.set(t.ivsize);
    }

    if ii.ii_authalg != 0 {
        let h: &'static AuthHash = match ii.ii_authalg {
            SADB_AALG_MD5HMAC => &auth_hash_hmac_md5_96,
            SADB_AALG_SHA1HMAC => &auth_hash_hmac_sha1_96,
            SADB_X_AALG_RIPEMD160HMAC => &auth_hash_hmac_ripemd_160_96,
            SADB_X_AALG_SHA2_256 => &auth_hash_hmac_sha2_256_128,
            SADB_X_AALG_SHA2_384 => &auth_hash_hmac_sha2_384_192,
            SADB_X_AALG_SHA2_512 => &auth_hash_hmac_sha2_512_256,
            SADB_X_AALG_AES128GMAC => &auth_hash_gmac_aes_128,
            SADB_X_AALG_AES192GMAC => &auth_hash_gmac_aes_192,
            SADB_X_AALG_AES256GMAC => &auth_hash_gmac_aes_256,
            SADB_X_AALG_CHACHA20POLY1305 => &auth_hash_chacha20_poly1305,
            _ => {
                crate::ipsec_dprintf!(
                    "esp_init",
                    "unsupported authentication algorithm {} specified",
                    ii.ii_authalg
                );
                return Err(Errno::EINVAL);
            }
        };

        if ii.ii_authkeylen != h.keysize {
            crate::ipsec_dprintf!(
                "esp_init",
                "keylength {} doesn't match algorithm {} keysize ({})",
                ii.ii_authkeylen,
                h.name,
                h.keysize
            );
            return Err(Errno::EINVAL);
        }

        tdbp.tdb_authalgxform.set(Some(h));
        thash = Some(h);

        crate::ipsec_dprintf!("esp_init", "initialized TDB with hash algorithm {}", h.name);
    }

    tdbp.tdb_xform.set(Some(xsp));
    tdbp.tdb_rpl.set(AH_HMAC_INITIAL_RPL);

    // Initialize crypto session: the C's chain (crie, cria, crin) is a run of this array.
    let mut cri: [Cryptoini<'_>; 3] = core::array::from_fn(|_| Cryptoini::default());
    let [crie, cria, crin] = &mut cri;

    if thash.is_some() {
        // Save the raw keys
        let authkey = &ii.ii_authkey[..usize::from(ii.ii_authkeylen).min(ii.ii_authkey.len())];
        tdbp.tdb_amxkeylen.set(ii.ii_authkeylen);
        tdbp.tdb_amxkey.set(esp_savekey(authkey));

        if tdbp.tdb_wnd.get() > 0 && tdbp.has_flags(TDBF_ESN) {
            crin.cri_alg = CRYPTO_ESN;
        }
    }

    if let Some(h) = thash {
        cria.cri_alg = h.type_;
        cria.cri_klen = i32::from(ii.ii_authkeylen) * 8;
        cria.cri_key = ii.ii_authkey;
    }

    if let Some(t) = txform {
        // Save the raw keys
        let enckey = &ii.ii_enckey[..usize::from(ii.ii_enckeylen).min(ii.ii_enckey.len())];
        tdbp.tdb_emxkeylen.set(ii.ii_enckeylen);
        tdbp.tdb_emxkey.set(esp_savekey(enckey));

        crie.cri_alg = t.type_;
        crie.cri_klen = i32::from(ii.ii_enckeylen) * 8;
        crie.cri_key = ii.ii_enckey;
        // XXX Rounds ?
    }

    // From crie, or from cria without a cipher; up to crin with ESN, to cria without, to
    // crie when there is no authenticator.
    let from = usize::from(txform.is_none());
    let to = if cri[2].cri_alg != 0 {
        3
    } else if thash.is_some() || txform.is_none() {
        2
    } else {
        1
    };

    kernel_lock();
    let r = crypto_newsession(&cri[from..to], 0);
    kernel_unlock();
    match r {
        Ok(sid) => {
            tdbp.tdb_cryptoid.set(sid);
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// Wipes and frees a TDB raw key.
fn esp_freekey(key: &core::cell::Cell<*mut u8>, len: u16) {
    if let Some(p) = ptr::NonNull::new(key.get()) {
        // SAFETY: a key of `len` bytes `esp_savekey` (or `ah_init`) allocated.
        explicit_bzero(unsafe { core::slice::from_raw_parts_mut(p.as_ptr(), usize::from(len)) });
        free(p, M_XDATA, usize::from(len).max(1));
        key.set(ptr::null_mut());
    }
}

/// `esp_zeroize`: paranoia: wipes the keys and frees the crypto session.
pub fn esp_zeroize(tdbp: &Tdb) -> Result<(), Errno> {
    esp_freekey(&tdbp.tdb_amxkey, tdbp.tdb_amxkeylen.get());
    esp_freekey(&tdbp.tdb_emxkey, tdbp.tdb_emxkeylen.get());

    kernel_lock();
    let error = crypto_freesession(tdbp.tdb_cryptoid.get());
    kernel_unlock();
    tdbp.tdb_cryptoid.set(0);
    error
}

/// Runs `crp` over `d`, making the session again when the framework migrated it (`EAGAIN`).
pub(crate) fn ipsec_crypto_invoke(
    tdb: &Tdb,
    crp: &mut Cryptop,
    d: &mut CrpData<'_>,
) -> Result<(), Errno> {
    loop {
        match crypto_invoke(crp, d) {
            Err(Errno::EAGAIN) => {
                // Reset the session ID
                if tdb.tdb_cryptoid.get() != 0 {
                    tdb.tdb_cryptoid.set(crp.crp_sid);
                }
            }
            r => return r,
        }
    }
}

/// The replay window check of `esp_input` and `ah_input`: counts and logs a failure;
/// `false` when the packet is to be dropped.
fn esp_replay_check(tdb: &Tdb, func: &str, chk_rpl: i32) -> bool {
    let _ = func;
    match chk_rpl {
        0 => true, // All's well
        1 => {
            crate::ipsec_dprintf!(
                func,
                "replay counter wrapped for SA {}/{:08x}",
                ipsp_address(&tdb.tdb_dst.get()),
                ntohl(tdb.tdb_spi.get())
            );
            espstat_inc(EspstatCounters::EspsWrap);
            false
        }
        2 => {
            crate::ipsec_dprintf!(
                func,
                "old packet received in SA {}/{:08x}",
                ipsp_address(&tdb.tdb_dst.get()),
                ntohl(tdb.tdb_spi.get())
            );
            espstat_inc(EspstatCounters::EspsReplay);
            false
        }
        3 => {
            crate::ipsec_dprintf!(
                func,
                "duplicate packet received in SA {}/{:08x}",
                ipsp_address(&tdb.tdb_dst.get()),
                ntohl(tdb.tdb_spi.get())
            );
            espstat_inc(EspstatCounters::EspsReplay);
            false
        }
        _ => {
            crate::ipsec_dprintf!(
                func,
                "bogus value from checkreplaywindow() in SA {}/{:08x}",
                ipsp_address(&tdb.tdb_dst.get()),
                ntohl(tdb.tdb_spi.get())
            );
            espstat_inc(EspstatCounters::EspsReplay);
            false
        }
    }
}

/// `esp_input`: ESP input processing, called (eventually) through the protocol switch.
pub fn esp_input(
    mp: &mut Option<&'static Mbuf>,
    tdb: &'static Tdb,
    skip: i32,
    protoff: i32,
    ns: Option<&mut Netstack>,
) -> i32 {
    let esph = tdb.tdb_authalgxform.get();
    let espx = tdb.tdb_encalgxform.get();
    let Some(m) = *mp else {
        return IPPROTO_DONE;
    };
    let mut esn: u32 = 0;
    let mut abuf = [0u8; AH_HMAC_MAX_HASHLEN];
    let mut lastthree = [0u8; 3];
    let mut aalg = [0u8; AH_HMAC_MAX_HASHLEN];

    'drop: {
        // Determine the ESP header length
        let hlen = 2 * 4 + i32::from(tdb.tdb_ivlen.get()); // "new" ESP
        let alen = esph.map_or(0, |h| i32::from(h.authsize));
        let plen = m.m_pkthdr().len.get() - (skip + hlen + alen);
        if plen <= 0 {
            crate::ipsec_dprintf!("esp_input", "invalid payload length");
            espstat_inc(EspstatCounters::EspsBadilen);
            break 'drop;
        }

        if let Some(espx) = espx {
            // Verify payload length is multiple of encryption algorithm block size.
            if plen & (i32::from(espx.blocksize) - 1) != 0 {
                crate::ipsec_dprintf!(
                    "esp_input",
                    "payload of {} octets not a multiple of {} octets, SA {}/{:08x}",
                    plen,
                    espx.blocksize,
                    ipsp_address(&tdb.tdb_dst.get()),
                    ntohl(tdb.tdb_spi.get())
                );
                espstat_inc(EspstatCounters::EspsBadilen);
                break 'drop;
            }
        }

        // Replay window checking, if appropriate -- no value commitment.
        if tdb.tdb_wnd.get() > 0 {
            let mut b = [0u8; 4];
            m_copydata(m, skip + 4, &mut b);
            let btsx = ntohl(u32::from_ne_bytes(b));

            mtx_enter(&tdb.tdb_mtx);
            let chk_rpl = checkreplaywindow(tdb, tdb.tdb_rpl.get(), btsx, &mut esn, false);
            mtx_leave(&tdb.tdb_mtx);
            if !esp_replay_check(tdb, "esp_input", chk_rpl) {
                break 'drop;
            }
        }

        // Update the counters
        tdb.tdb_cur_bytes.set(tdb.tdb_cur_bytes.get() + plen as u64);
        tdbstat_add(tdb, TdbCounters::TdbIbytes, plen as u64);
        espstat_add(EspstatCounters::EspsIbytes, plen as u64);

        // Hard expiration
        if tdb.has_flags(TDBF_BYTES) && tdb.tdb_cur_bytes.get() >= tdb.tdb_exp_bytes.get() {
            ipsecstat_inc(IpsecCounters::IpsecExctdb);
            let _ = pfkeyv2_expire(tdb, SADB_EXT_LIFETIME_HARD);
            tdb_delete(tdb);
            break 'drop;
        }

        // Notify on soft expiration
        mtx_enter(&tdb.tdb_mtx);
        if tdb.has_flags(TDBF_SOFT_BYTES) && tdb.tdb_cur_bytes.get() >= tdb.tdb_soft_bytes.get() {
            tdb.clr_flags(TDBF_SOFT_BYTES); // Turn off checking
            mtx_leave(&tdb.tdb_mtx);
            // may sleep in solock() for the pfkey socket
            let _ = pfkeyv2_expire(tdb, SADB_EXT_LIFETIME_SOFT);
        } else {
            mtx_leave(&tdb.tdb_mtx);
        }

        // Get crypto descriptors
        let Some(mut crp) = crypto_getreq(if esph.is_some() && espx.is_some() {
            2
        } else {
            1
        }) else {
            crate::ipsec_dprintf!("esp_input", "failed to acquire crypto descriptors");
            espstat_inc(EspstatCounters::EspsCrypto);
            break 'drop;
        };

        let crde = if let Some(esph) = esph {
            let crda = &mut crp.desc_mut()[0];

            // Authentication descriptor
            crda.crd_skip = skip;
            crda.crd_inject = m.m_pkthdr().len.get() - alen;

            crda.crd_alg = esph.type_;
            crda.crd_key = CrpKey::Second;
            crda.crd_klen = i32::from(tdb.tdb_amxkeylen.get()) * 8;

            if tdb.tdb_wnd.get() > 0 && tdb.has_flags(TDBF_ESN) {
                esn = htonl(esn);
                crda.set_crd_esn(esn.to_ne_bytes());
                crda.crd_flags |= CRD_F_ESN;
            }

            if espx.is_some_and(|x| {
                x.type_ == CRYPTO_AES_GCM_16 || x.type_ == CRYPTO_CHACHA20_POLY1305
            }) {
                crda.crd_len = hlen - i32::from(tdb.tdb_ivlen.get());
            } else {
                crda.crd_len = m.m_pkthdr().len.get() - (skip + alen);
            }

            // Copy the authenticator
            m_copydata(m, m.m_pkthdr().len.get() - alen, &mut abuf[..alen as usize]);
            1
        } else {
            0
        };

        // Crypto operation descriptor
        crp.crp_ilen = m.m_pkthdr().len.get(); // Total input length
        crp.crp_flags = CRYPTO_F_IMBUF;
        crp.crp_sid = tdb.tdb_cryptoid.get();

        // Decryption descriptor
        if let Some(espx) = espx {
            let crde = &mut crp.desc_mut()[crde];
            crde.crd_skip = skip + hlen;
            crde.crd_inject = skip + hlen - i32::from(tdb.tdb_ivlen.get());
            crde.crd_alg = espx.type_;
            crde.crd_key = CrpKey::First;
            crde.crd_klen = i32::from(tdb.tdb_emxkeylen.get()) * 8;
            // XXX Rounds ?

            if crde.crd_alg == CRYPTO_AES_GMAC {
                crde.crd_len = 0;
            } else {
                crde.crd_len = plen;
            }
        }

        // SAFETY: the TDB is held for the whole call; its keys live until `xf_zeroize`.
        let keys = unsafe { [tdb.tdb_emxkey(), tdb.tdb_amxkey()] };
        let mut d = CrpData {
            buf: CryptoBuf::Mbuf(mut_of(m)),
            mac: None,
            keys,
        };
        if let Err(error) = ipsec_crypto_invoke(tdb, &mut crp, &mut d) {
            let _ = error;
            crate::ipsec_dprintf!("esp_input", "crypto error {}", error as i32);
            ipsecstat_inc(IpsecCounters::IpsecNoxform);
            crypto_freereq(Some(crp));
            break 'drop;
        }

        // Release the crypto descriptors
        crypto_freereq(Some(crp));

        // If authentication was performed, check now.
        if let Some(esph) = esph {
            let authsize = usize::from(esph.authsize);
            // Copy the authenticator from the packet
            m_copydata(
                m,
                m.m_pkthdr().len.get() - authsize as i32,
                &mut aalg[..authsize],
            );

            // Verify authenticator
            if timingsafe_bcmp(&abuf[..authsize], &aalg[..authsize]) {
                crate::ipsec_dprintf!(
                    "esp_input",
                    "authentication failed for packet in SA {}/{:08x}",
                    ipsp_address(&tdb.tdb_dst.get()),
                    ntohl(tdb.tdb_spi.get())
                );
                espstat_inc(EspstatCounters::EspsBadauth);
                break 'drop;
            }

            // Remove trailing authenticator
            m_adj(m, -(authsize as i32));
        }

        // Replay window checking, if appropriate
        if tdb.tdb_wnd.get() > 0 {
            let mut b = [0u8; 4];
            m_copydata(m, skip + 4, &mut b);
            let btsx = ntohl(u32::from_ne_bytes(b));

            mtx_enter(&tdb.tdb_mtx);
            let chk_rpl = checkreplaywindow(tdb, tdb.tdb_rpl.get(), btsx, &mut esn, true);
            mtx_leave(&tdb.tdb_mtx);
            if chk_rpl == 0 {
                // All's well
                crate::net::if_pfsync::pfsync_update_tdb(tdb, false);
            }
            if !esp_replay_check(tdb, "esp_input", chk_rpl) {
                break 'drop;
            }
        }

        // Find beginning of ESP header
        let Some((m1, roff)) = m_getptr(m, skip) else {
            crate::ipsec_dprintf!(
                "esp_input",
                "bad mbuf chain, SA {}/{:08x}",
                ipsp_address(&tdb.tdb_dst.get()),
                ntohl(tdb.tdb_spi.get())
            );
            espstat_inc(EspstatCounters::EspsHdrops);
            break 'drop;
        };

        // Remove the ESP header and IV from the mbuf.
        esp_strip_header(m, m1, roff, hlen);

        // Save the last three bytes of decrypted data
        m_copydata(m, m.m_pkthdr().len.get() - 3, &mut lastthree);

        // Verify pad length
        if i32::from(lastthree[1]) + 2 > m.m_pkthdr().len.get() - skip {
            crate::ipsec_dprintf!(
                "esp_input",
                "invalid padding length {} for packet in SA {}/{:08x}",
                lastthree[1],
                ipsp_address(&tdb.tdb_dst.get()),
                ntohl(tdb.tdb_spi.get())
            );
            espstat_inc(EspstatCounters::EspsBadilen);
            break 'drop;
        }

        // Verify correct decryption by checking the last padding bytes
        if lastthree[1] != lastthree[0] && lastthree[1] != 0 {
            crate::ipsec_dprintf!(
                "esp_input",
                "decryption failed for packet in SA {}/{:08x}",
                ipsp_address(&tdb.tdb_dst.get()),
                ntohl(tdb.tdb_spi.get())
            );
            espstat_inc(EspstatCounters::EspsBadenc);
            break 'drop;
        }

        // Trim the mbuf chain to remove the padding
        m_adj(m, -(i32::from(lastthree[1]) + 2));

        // Restore the Next Protocol field
        let _ = m_copyback(m, protoff, &lastthree[2..3], M_NOWAIT);

        // Back to generic IPsec input processing
        return ipsec_common_input_cb(mp, tdb, skip, protoff, ns);
    }
    // drop:
    m_freemp(mp);
    IPPROTO_DONE
}

/// Removes the `hlen` bytes of a header (ESP, or AH) found at offset `roff` of `m1` in the
/// chain `m`, as `esp_input` and `ah_input` do: at the start of `m1`, straddling into the next
/// mbufs, or in its middle.
pub(crate) fn esp_strip_header(m: &'static Mbuf, m1: &'static Mbuf, roff: i32, hlen: i32) {
    if roff == 0 {
        // The ESP header was conveniently at the beginning of the mbuf
        m_adj(m1, hlen);
        // If m1 is the first mbuf, it has set M_PKTHDR and m_adj() has already adjusted the
        // packet header length for us.
        if !ptr::eq(m1, m) {
            m.m_pkthdr().len.set(m.m_pkthdr().len.get() - hlen);
        }
    } else if roff + hlen >= m1.m_len().get() as i32 {
        // Part or all of the ESP header is at the end of this mbuf, so first let's remove the
        // remainder of the ESP header from the beginning of the remainder of the mbuf chain,
        // if any.
        if roff + hlen > m1.m_len().get() as i32 {
            let adjlen = roff + hlen - m1.m_len().get() as i32;

            // Adjust the next mbuf by the remainder
            m_adj(m1.m_next().get(), adjlen);

            // The second mbuf is guaranteed not to have a pkthdr
            m.m_pkthdr().len.set(m.m_pkthdr().len.get() - adjlen);
        }

        // Now, let's unlink the mbuf chain for a second...
        let mo = m1.m_next().get();
        let _ = m_set_next(m1, None);

        // ...and trim the end of the first part of the chain...sick
        let adjlen = m1.m_len().get() as i32 - roff;
        m_adj(m1, -adjlen);
        // If m1 is the first mbuf, it has set M_PKTHDR and m_adj() has already adjusted the
        // packet header length for us.
        if !ptr::eq(m1, m) {
            m.m_pkthdr().len.set(m.m_pkthdr().len.get() - adjlen);
        }

        // Finally, let's relink
        let _ = m_set_next(m1, mo);
    } else {
        // The ESP header lies in the "middle" of the mbuf...do an overlapping copy of the
        // remainder of the mbuf over the ESP header.
        let base = mtod::<u8>(m1);
        let n = m1.m_len().get() as usize - (roff + hlen) as usize;
        // SAFETY: `roff + hlen < m_len` (the branch above), so both ranges lie inside the
        // mbuf's valid data; `ptr::copy` allows the overlap.
        unsafe { ptr::copy(base.add((roff + hlen) as usize), base.add(roff as usize), n) };
        m1.m_len().set(m1.m_len().get() - hlen as u32);
        m.m_pkthdr().len.set(m.m_pkthdr().len.get() - hlen);
    }
}

/// `esp_output`: ESP output routine, called by `ipsp_process_packet()`.
pub fn esp_output(
    m: &'static Mbuf,
    tdb: &'static Tdb,
    skip: i32,
    protoff: i32,
) -> Result<(), Errno> {
    let espx = tdb.tdb_encalgxform.get();
    let esph = tdb.tdb_authalgxform.get();
    let mut m = m;

    if let Some(encif) = enc_getif(tdb.tdb_rdomain.get(), tdb.tdb_tap.get()) {
        encif.if_opackets().set(encif.if_opackets().get() + 1);
        encif
            .if_obytes()
            .set(encif.if_obytes().get() + m.m_pkthdr().len.get() as u64);

        let if_bpf = &encif.if_bpf;
        if if_bpf.is_set() {
            let mut hdr = Enchdr {
                af: u32::from(tdb.tdb_dst.get().sa_family()).to_be(),
                spi: tdb.tdb_spi.get(),
                flags: 0,
            };

            // The C sets these two in host order, unlike ah_output and ipsec_input.
            if espx.is_some() {
                hdr.flags |= u32::from(M_CONF);
            }
            if esph.is_some() {
                hdr.flags |= u32::from(M_AUTH);
            }

            let _ = bpf_mtap_hdr(if_bpf, &hdr.to_bytes(), m, BPF_DIRECTION_OUT);
        }
    }

    let hlen = 2 * 4 + i32::from(tdb.tdb_ivlen.get());

    let rlen = m.m_pkthdr().len.get() - skip; // Raw payload length.
    let blks = match espx {
        Some(x) => i32::from(x.blocksize).max(4),
        None => 4, // If no encryption, we have to be 4-byte aligned.
    };

    let padding = ((blks - ((rlen + 2) % blks)) % blks) + 2;

    let alen = esph.map_or(0, |h| i32::from(h.authsize));
    espstat_inc(EspstatCounters::EspsOutput);

    let error: Errno = 'drop: {
        match tdb.tdb_dst.get().sa_family() {
            AF_INET => {
                // Check for IP maximum packet size violations.
                if skip + hlen + rlen + padding + alen > IP_MAXPACKET as i32 {
                    crate::ipsec_dprintf!(
                        "esp_output",
                        "packet in SA {}/{:08x} got too big",
                        ipsp_address(&tdb.tdb_dst.get()),
                        ntohl(tdb.tdb_spi.get())
                    );
                    espstat_inc(EspstatCounters::EspsToobig);
                    break 'drop Errno::EMSGSIZE;
                }
            }
            #[cfg(feature = "inet6")]
            AF_INET6 => {
                // Check for IPv6 maximum packet size violations.
                if (skip + hlen + rlen + padding + alen) as usize > IPV6_MAXPACKET {
                    crate::ipsec_dprintf!(
                        "esp_output",
                        "packet in SA {}/{:08x} got too big",
                        ipsp_address(&tdb.tdb_dst.get()),
                        ntohl(tdb.tdb_spi.get())
                    );
                    espstat_inc(EspstatCounters::EspsToobig);
                    break 'drop Errno::EMSGSIZE;
                }
            }
            _ => {
                crate::ipsec_dprintf!(
                    "esp_output",
                    "unknown/unsupported protocol family {}, SA {}/{:08x}",
                    tdb.tdb_dst.get().sa_family(),
                    ipsp_address(&tdb.tdb_dst.get()),
                    ntohl(tdb.tdb_spi.get())
                );
                espstat_inc(EspstatCounters::EspsNopf);
                break 'drop Errno::EPFNOSUPPORT;
            }
        }

        // Update the counters.
        tdb.tdb_cur_bytes
            .set(tdb.tdb_cur_bytes.get() + (m.m_pkthdr().len.get() - skip) as u64);
        espstat_add(
            EspstatCounters::EspsObytes,
            (m.m_pkthdr().len.get() - skip) as u64,
        );

        // Hard byte expiration.
        if tdb.has_flags(TDBF_BYTES) && tdb.tdb_cur_bytes.get() >= tdb.tdb_exp_bytes.get() {
            ipsecstat_inc(IpsecCounters::IpsecExctdb);
            let _ = pfkeyv2_expire(tdb, SADB_EXT_LIFETIME_HARD);
            tdb_delete(tdb);
            break 'drop Errno::EINVAL;
        }

        // Soft byte expiration.
        mtx_enter(&tdb.tdb_mtx);
        if tdb.has_flags(TDBF_SOFT_BYTES) && tdb.tdb_cur_bytes.get() >= tdb.tdb_soft_bytes.get() {
            tdb.clr_flags(TDBF_SOFT_BYTES); // Turn off checking
            mtx_leave(&tdb.tdb_mtx);
            // may sleep in solock() for the pfkey socket
            let _ = pfkeyv2_expire(tdb, SADB_EXT_LIFETIME_SOFT);
        } else {
            mtx_leave(&tdb.tdb_mtx);
        }

        // Loop through mbuf chain; if we find a readonly mbuf, copy the packet.
        let mut mi = Some(m);
        while let Some(x) = mi
            && !m_readonly(x)
        {
            mi = x.m_next().get();
        }

        if mi.is_some() {
            let Some(n) = m_dup_pkt(m, 0, M_DONTWAIT) else {
                crate::ipsec_dprintf!(
                    "esp_output",
                    "bad mbuf chain, SA {}/{:08x}",
                    ipsp_address(&tdb.tdb_dst.get()),
                    ntohl(tdb.tdb_spi.get())
                );
                espstat_inc(EspstatCounters::EspsHdrops);
                break 'drop Errno::ENOBUFS;
            };

            m_freem(m);
            m = n;
        }

        // Inject ESP header.
        let Some((mo, roff)) = m_makespace(m, skip, hlen) else {
            crate::ipsec_dprintf!(
                "esp_output",
                "failed to inject ESP header for SA {}/{:08x}",
                ipsp_address(&tdb.tdb_dst.get()),
                ntohl(tdb.tdb_spi.get())
            );
            espstat_inc(EspstatCounters::EspsHdrops);
            break 'drop Errno::ENOBUFS;
        };

        // Initialize ESP header.
        mtx_enter(&tdb.tdb_mtx);
        let replay64 = tdb.tdb_rpl.get(); // used for both header and ESN
        tdb.tdb_rpl.set(replay64.wrapping_add(1));
        mtx_leave(&tdb.tdb_mtx);
        let replay = htonl(replay64 as u32);
        // SAFETY: `m_makespace` made `hlen` contiguous bytes at `roff` of `mo`; the SPI and
        // the replay counter are its first 8.
        unsafe {
            let p = mtod::<u8>(mo).add(roff as usize);
            ptr::write_unaligned(p.cast::<u32>(), tdb.tdb_spi.get());
            ptr::write_unaligned(p.add(4).cast::<u32>(), replay);
        }

        crate::net::if_pfsync::pfsync_update_tdb(tdb, true);

        // Add padding -- better to do it ourselves than use the crypto engine, although
        // if/when we support compression, we'd have to do that.
        let Some((mo, roff)) = m_makespace(m, m.m_pkthdr().len.get(), padding + alen) else {
            crate::ipsec_dprintf!(
                "esp_output",
                "m_makespace() failed for SA {}/{:08x}",
                ipsp_address(&tdb.tdb_dst.get()),
                ntohl(tdb.tdb_spi.get())
            );
            espstat_inc(EspstatCounters::EspsHdrops);
            break 'drop Errno::ENOBUFS;
        };
        // SAFETY: `m_makespace` made `padding + alen` contiguous bytes at `roff` of `mo`.
        let pad = unsafe {
            core::slice::from_raw_parts_mut(
                mtod::<u8>(mo).add(roff as usize),
                (padding + alen) as usize,
            )
        };

        // Apply self-describing padding
        for (ilen, b) in pad[..(padding - 2) as usize].iter_mut().enumerate() {
            *b = (ilen + 1) as u8;
        }

        // Fix padding length and Next Protocol in padding itself.
        pad[(padding - 2) as usize] = (padding - 2) as u8;
        m_copydata(
            m,
            protoff,
            &mut pad[(padding - 1) as usize..padding as usize],
        );

        // Fix Next Protocol in IPv4/IPv6 header.
        let prot = [IPPROTO_ESP as u8];
        let _ = m_copyback(m, protoff, &prot, M_NOWAIT);

        // Get crypto descriptors.
        let Some(mut crp) = crypto_getreq(if esph.is_some() && espx.is_some() {
            2
        } else {
            1
        }) else {
            crate::ipsec_dprintf!("esp_output", "failed to acquire crypto descriptors");
            espstat_inc(EspstatCounters::EspsCrypto);
            break 'drop Errno::ENOBUFS;
        };

        let crda = if let Some(espx) = espx {
            let crde = &mut crp.desc_mut()[0];

            // Encryption descriptor.
            crde.crd_skip = skip + hlen;
            crde.crd_flags = CRD_F_ENCRYPT | CRD_F_IV_EXPLICIT;
            crde.crd_inject = skip + hlen - i32::from(tdb.tdb_ivlen.get());

            // Encryption operation.
            crde.crd_alg = espx.type_;
            crde.crd_key = CrpKey::First;
            crde.crd_klen = i32::from(tdb.tdb_emxkeylen.get()) * 8;
            // XXX Rounds ?

            if crde.crd_alg == CRYPTO_AES_GMAC {
                crde.crd_len = 0;
            } else {
                crde.crd_len = m.m_pkthdr().len.get() - (skip + hlen + alen);
            }

            // GCM & friends just require a NONCE (non-repeating!)
            if espx.type_ == CRYPTO_AES_CTR
                || espx.type_ == CRYPTO_AES_GCM_16
                || espx.type_ == CRYPTO_AES_GMAC
                || espx.type_ == CRYPTO_CHACHA20_POLY1305
            {
                crde.crd_iv_mut()[..8].copy_from_slice(&replay64.to_ne_bytes());
            } else {
                arc4random_buf(&mut crde.crd_iv_mut()[..usize::from(espx.ivsize)]);
            }
            1
        } else {
            0
        };

        // Crypto operation descriptor.
        crp.crp_ilen = m.m_pkthdr().len.get(); // Total input length.
        crp.crp_flags = CRYPTO_F_IMBUF;
        crp.crp_sid = tdb.tdb_cryptoid.get();

        if let Some(esph) = esph {
            let crda = &mut crp.desc_mut()[crda];
            // Authentication descriptor.
            crda.crd_skip = skip;
            crda.crd_inject = m.m_pkthdr().len.get() - alen;

            // Authentication operation.
            crda.crd_alg = esph.type_;
            crda.crd_key = CrpKey::Second;
            crda.crd_klen = i32::from(tdb.tdb_amxkeylen.get()) * 8;

            if tdb.tdb_wnd.get() > 0 && tdb.has_flags(TDBF_ESN) {
                let esn = htonl((replay64 >> 32) as u32);
                crda.set_crd_esn(esn.to_ne_bytes());
                crda.crd_flags |= CRD_F_ESN;
            }

            if espx.is_some_and(|x| {
                x.type_ == CRYPTO_AES_GCM_16 || x.type_ == CRYPTO_CHACHA20_POLY1305
            }) {
                crda.crd_len = hlen - i32::from(tdb.tdb_ivlen.get());
            } else {
                crda.crd_len = m.m_pkthdr().len.get() - (skip + alen);
            }
        }

        // SAFETY: the TDB is held for the whole call; its keys live until `xf_zeroize`.
        let keys = unsafe { [tdb.tdb_emxkey(), tdb.tdb_amxkey()] };
        let mut d = CrpData {
            buf: CryptoBuf::Mbuf(mut_of(m)),
            mac: None,
            keys,
        };
        if let Err(error) = ipsec_crypto_invoke(tdb, &mut crp, &mut d) {
            crate::ipsec_dprintf!("esp_output", "crypto error {}", error as i32);
            ipsecstat_inc(IpsecCounters::IpsecNoxform);
            crypto_freereq(Some(crp));
            break 'drop error;
        }

        // Release the crypto descriptors
        crypto_freereq(Some(crp));

        // Call the IPsec input callback.
        let error = ipsp_process_done(m, tdb);
        if error.is_err() {
            espstat_inc(EspstatCounters::EspsOutfail);
        }
        return error;
    };
    // drop:
    m_freem(m);
    Err(error)
}

/// `SEEN_SIZE`: the words of the anti-replay window.
const SEEN_SIZE: usize = TDB_SEEN_WORDS;

/// `checkreplaywindow`: the anti-replay check of sequence number `seq` against the window
/// ending at `t` (the TDB's `tdb_rpl`), committing it to the window with `commit`. `*seqh`
/// gets the high half of the 64-bit sequence number (ESN).
///
/// - return 0 on success
/// - return 1 for counter == 0
/// - return 2 for very old packet
/// - return 3 for packet within current window but already received
pub fn checkreplaywindow(tdb: &Tdb, t: u64, seq: u32, seqh: &mut u32, commit: bool) -> i32 {
    const WINDOW: u32 = TDB_REPLAYMAX - TDB_REPLAYWASTE;
    let mut window = WINDOW;
    let esn = tdb.has_flags(TDBF_ESN);

    mutex_assert_locked(&tdb.tdb_mtx, "checkreplaywindow");

    let tl = t as u32;
    let th = (t >> 32) as u32;

    // Zero SN is not allowed
    if (esn && seq == 0 && u64::from(tl) <= AH_HMAC_INITIAL_RPL && th == 0) || (!esn && seq == 0) {
        return 1;
    }

    if th == 0 && tl < window {
        window = tl;
    }
    // Current replay window starts here
    let wl = tl.wrapping_sub(window).wrapping_add(1);

    // The word of `tdb_seen` that holds a 64-bit number. Two numbers in one word from different
    // passes are at least TDB_REPLAYMAX - 31 = 2101 apart, more than the window: the kernel's
    // copy has the argument. It needs the high half, which each case below finds.
    let word = |high: u32, low: u32| {
        let num = (u64::from(high) << 32) | u64::from(low);
        (num % u64::from(TDB_REPLAYMAX)) as usize / 32
    };
    let packet = 1u32 << (31 - (seq & 31));

    // Clears the window between the last one and the word of `seq`, or all of it, and records
    // `seq`. Only an advance of more than the full window leaves behind all that was received,
    // however short the window still is.
    let advance = |seqh: u32| {
        let idx = word(seqh, seq);
        if seq.wrapping_sub(tl) > WINDOW {
            for w in &tdb.tdb_seen {
                w.set(0);
            }
        } else {
            let mut i = word(th, tl);

            while i != idx {
                i = (i + 1) % SEEN_SIZE;
                tdb.tdb_seen[i].set(0);
            }
        }
        tdb.tdb_seen[idx].set(tdb.tdb_seen[idx].get() | packet);
        tdb.tdb_rpl.set((u64::from(seqh) << 32) | u64::from(seq));
    };

    // We keep the high part intact when:
    // 1) the SN is within [wl, 0xffffffff] and the whole window is within one subspace;
    // 2) the SN is within [0, wl) and window spans two subspaces.
    if (tl >= window.wrapping_sub(1) && seq >= wl) || (tl < window.wrapping_sub(1) && seq < wl) {
        *seqh = th;
        if seq > tl {
            if commit {
                advance(*seqh);
            }
        } else {
            if tl - seq >= window {
                return 2;
            }
            let idx = word(th, seq);
            if tdb.tdb_seen[idx].get() & packet != 0 {
                return 3;
            }
            if commit {
                tdb.tdb_seen[idx].set(tdb.tdb_seen[idx].get() | packet);
            }
        }
        return 0;
    }

    // Can't wrap if not doing ESN
    if !esn {
        return 2;
    }

    // (3) SN is within [wl, 0xffffffff] and wl is within (0xffffffff-window+1, 0xffffffff].
    // This means we got a SN which is within our replay window, but in the previous
    // subspace.
    if tl < window.wrapping_sub(1) && seq >= wl {
        let idx = word(th.wrapping_sub(1), seq);
        if tdb.tdb_seen[idx].get() & packet != 0 {
            return 3;
        }
        *seqh = th.wrapping_sub(1);
        if commit {
            tdb.tdb_seen[idx].set(tdb.tdb_seen[idx].get() | packet);
        }
        return 0;
    }

    // (4) SN has wrapped and the last authenticated SN is in the old subspace.
    *seqh = th.wrapping_add(1);
    if *seqh == 0 {
        // Don't let high bit to wrap
        return 1;
    }
    if commit {
        advance(*seqh);
    }

    0
}

// LP64 sizes of the C structures.
const _: () = {
    assert!(size_of::<Espstat>() == EspstatCounters::EspsNcounters as usize * 8);
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests for ESP: the anti-replay window, and packets that go out through
    // `ipsp_process_packet` (the transform, `ipsp_process_done`, `ip_output` onto a test
    // Ethernet interface) and come back in through `esp46_input`, in transport and in tunnel
    // mode, with AES-CBC and HMAC-SHA2-256 and with AES-GCM, through the crypto framework's
    // software driver.

    use std::sync::MutexGuard;
    use std::vec::Vec;

    use super::*;
    use crate::crypto::crypto::crypto_test_reset;
    use crate::crypto::cryptosoft::swcr_init;
    use crate::net::ethertypes::{ETHERTYPE_ARP, ETHERTYPE_IP};
    use crate::net::if_::tests::test_packet;
    use crate::net::if_ethersubr::ether_input;
    use crate::net::ifq::ifq_dequeue;
    use crate::netinet::if_ether::{EtherArp, EtherHeader, arpintr};
    use crate::netinet::in_::{IPPROTO_ICMP, IPPROTO_IPV4};
    use crate::netinet::in_cksum::in_cksum;
    use crate::netinet::ip_input::tests::{
        ADDR, GATEWAY, OURS, PEER, bytes, configure, frame, sin, test_ether,
    };
    use crate::netinet::ip_ipsp::{
        IPSP_DF_INHERIT, IpsecInit, SockaddrUnion, TDBF_TUNNELING, XF_ESP, ipsp_reset, puttdb,
        tdb_alloc, tdb_init,
    };
    use crate::netinet::ip_var::mtod_ip;
    use crate::netinet::ipsec_input::{ESP_ENABLE, esp46_input};
    use crate::netinet::ipsec_output::ipsp_process_packet;
    use crate::sys::endian::htons;
    use crate::sys::socket::AF_INET;

    /// `f` under the net lock, as the C runs IPsec's input and output (the route lookups want the lock's proof).
    fn locked<R>(f: impl FnOnce() -> R) -> R {
        crate::sys::systm::net_lock();
        let r = f();
        crate::sys::systm::net_unlock();
        r
    }

    /// A TDB with replay window `wnd` and `rpl` as its counter, outside the tables.
    fn window(esn: bool, rpl: u64) -> Tdb {
        let t = Tdb::new();
        t.tdb_wnd.set(32);
        t.tdb_rpl.set(rpl);
        if esn {
            t.set_flags(TDBF_ESN);
        }
        t
    }

    /// `checkreplaywindow` under the TDB's mutex; the high half of the sequence number too.
    fn check(t: &Tdb, seq: u32, commit: bool) -> (i32, u32) {
        let mut seqh = 0;
        mtx_enter(&t.tdb_mtx);
        let r = checkreplaywindow(t, t.tdb_rpl.get(), seq, &mut seqh, commit);
        mtx_leave(&t.tdb_mtx);
        (r, seqh)
    }

    #[test]
    fn the_replay_window_accepts_new_numbers_once() {
        let t = window(false, AH_HMAC_INITIAL_RPL);

        assert_eq!(check(&t, 0, true).0, 1, "sequence number 0 is never valid");
        assert_eq!(check(&t, 1, false).0, 0, "first packet: checked");
        assert_eq!(check(&t, 1, true).0, 0, "then committed");
        assert_eq!(check(&t, 1, true).0, 3, "a duplicate");
        assert_eq!(check(&t, 5, true).0, 0, "ahead: the window moves");
        assert_eq!(t.tdb_rpl.get(), 5);
        assert_eq!(
            check(&t, 3, true).0,
            0,
            "behind, inside the window, not seen"
        );
        assert_eq!(check(&t, 3, false).0, 3, "seen now");
        assert_eq!(check(&t, 4, false).0, 0, "not seen, not committed");
        assert_eq!(check(&t, 4, false).0, 0, "still not seen");

        // Far ahead: the window starts over; old numbers are rejected.
        let far = 5 + TDB_REPLAYMAX + 10;
        assert_eq!(check(&t, far, true).0, 0);
        assert_eq!(t.tdb_rpl.get(), u64::from(far));
        assert_eq!(check(&t, 5, true).0, 2, "too old");
        let edge = far - (TDB_REPLAYMAX - TDB_REPLAYWASTE) + 1;
        assert_eq!(
            check(&t, edge, true).0,
            0,
            "the oldest number the window still covers"
        );
        assert_eq!(check(&t, edge - 1, true).0, 2, "one older");

        // Without ESN the counter cannot wrap.
        let t = window(false, 0xffff_fff0);
        assert_eq!(check(&t, 0xffff_fff8, true).0, 0);
        assert_eq!(check(&t, 3, true).0, 2);
    }

    #[test]
    fn with_esn_the_window_crosses_into_the_next_subspace() {
        let t = window(true, 0xffff_fff0);
        assert_eq!(check(&t, 0xffff_fffe, true), (0, 0));
        // Wrapped: the high half goes up.
        assert_eq!(check(&t, 2, true), (0, 1));
        assert_eq!(t.tdb_rpl.get(), (1 << 32) | 2);
        // A late packet of the previous subspace, inside the window.
        assert_eq!(check(&t, 0xffff_fff8, true), (0, 0));
        assert_eq!(
            check(&t, 0xffff_fff8, true).0,
            3,
            "a duplicate across the wrap"
        );
        assert_eq!(check(&t, 1, true), (0, 1));
    }

    /// Rows 563 and 564 of `docs/OPENBSD_BUGS.md`: the window refuses the replays that the C
    /// accepts, after a gap on a young SA and after the low half wraps with ESN.
    #[test]
    fn the_replay_window_forgets_nothing_it_received() {
        let t = window(false, AH_HMAC_INITIAL_RPL);
        assert_eq!(check(&t, 1, true).0, 0);
        assert_eq!(check(&t, 3, true).0, 0);
        assert_eq!(check(&t, 1, true).0, 3, "a replay after a gap");
        assert_eq!(check(&t, 2, true).0, 0, "the one the gap left out");

        // Everything received up to 0xffffffff, then the first of the next subspace.
        let t = window(true, 0xffff_ffff - 3000);
        for seq in 0xffff_ffff - 2999..=0xffff_ffff {
            assert_eq!(check(&t, seq, true), (0, 0));
        }
        assert_eq!(check(&t, 0, true), (0, 1));
        for replay in [0xffff_f7cf, 0xffff_f7ce, 0xffff_f7cd] {
            assert_eq!(check(&t, replay, true).0, 3, "a replay over the wrap");
        }
        // An advance over the wrap refuses no number of the gap.
        let t = window(true, 0xffff_ffff - 3000);
        for seq in 0xffff_ffff - 2999..=0xffff_ffe0 {
            assert_eq!(check(&t, seq, true), (0, 0));
        }
        assert_eq!(check(&t, 0xffff_ffe0u32.wrapping_add(2098), true), (0, 1));
        for ahead in 1..2098 {
            let seq = 0xffff_ffe0u32.wrapping_add(ahead);
            assert_eq!(check(&t, seq, true).0, 0, "{seq:#x} is new");
        }
    }

    /// Memory, the network with `tvio0` at 10.0.2.15/24, an empty SA database and the software
    /// crypto driver (under the crypto tests' lock).
    fn setup() -> (
        (MutexGuard<'static, ()>, MutexGuard<'static, ()>),
        MutexGuard<'static, ()>,
        &'static crate::net::if_var::Ifnet,
    ) {
        let g = crate::netinet::ip_input::tests::setup();
        let s = kernel::testutil::crypto_serial();
        crypto_test_reset();
        kernel_lock();
        swcr_init();
        kernel_unlock();
        ipsp_reset();
        ESP_ENABLE.store(1, core::sync::atomic::Ordering::Relaxed);
        let ifp = test_ether();
        configure(ifp, ADDR, [255, 255, 255, 0]);
        while let Some(m) = ifq_dequeue(ifp.if_snd()) {
            m_freem(m);
        }
        (g, s, ifp)
    }

    /// The cipher and authenticator of an SA.
    #[derive(Clone, Copy)]
    enum Suite {
        /// AES-128-CBC with HMAC-SHA2-256.
        CbcSha256,
        /// AES-128-GCM.
        Gcm,
    }

    const ENCKEY: [u8; 20] = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32,
        0x10, 0xca, 0xfe, 0xba, 0xbe,
    ];
    const AUTHKEY: [u8; 32] = [0x5a; 32];

    /// An ESP SA from us (10.0.2.15) to the gateway, set up by `tdb_init` (as `SADB_ADD` does)
    /// and put in the tables.
    fn esp_sa(suite: Suite, tunnel: bool) -> &'static Tdb {
        let t = tdb_alloc(0);
        t.tdb_spi.set(htonl(0x1234));
        t.tdb_sproto.set(IPPROTO_ESP as u8);
        t.tdb_src.set(SockaddrUnion::from_sin(&sin(ADDR)));
        t.tdb_dst.set(SockaddrUnion::from_sin(&sin(GATEWAY)));
        t.tdb_wnd.set(16);
        if tunnel {
            t.set_flags(TDBF_TUNNELING);
        }
        let mut ii = match suite {
            Suite::CbcSha256 => IpsecInit {
                ii_encalg: SADB_X_EALG_AES,
                ii_enckey: &ENCKEY[..16],
                ii_enckeylen: 16,
                ii_authalg: SADB_X_AALG_SHA2_256,
                ii_authkey: &AUTHKEY,
                ii_authkeylen: 32,
                ..IpsecInit::default()
            },
            Suite::Gcm => IpsecInit {
                ii_encalg: SADB_X_EALG_AESGCM16,
                ii_enckey: &ENCKEY,
                ii_enckeylen: 20,
                ..IpsecInit::default()
            },
        };
        tdb_init(t, XF_ESP, &mut ii).expect("esp_init");
        puttdb(t);
        t
    }

    /// An ICMP echo request from `src` to `dst` with a recognisable payload.
    fn icmp_packet(src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
        let mut p = std::vec![0u8; 20 + 8 + 37];
        p[0] = 0x45;
        let len = p.len() as u16;
        p[2..4].copy_from_slice(&len.to_be_bytes());
        p[6] = 0x40; // DF
        p[8] = 64;
        p[9] = IPPROTO_ICMP as u8;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20] = 8;
        for (i, b) in p[28..].iter_mut().enumerate() {
            *b = b"the quick brown fox jumps over IPsec"[i % 36];
        }
        // The header checksum (RFC 1071), computed here: no mbufs exist before the setup.
        let mut sum: u32 = p[..20]
            .chunks(2)
            .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
            .sum();
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        p[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        p
    }

    /// What `ip_output` sent on `ifp`: the IP packet of the frame, answering the gateway's ARP
    /// request first if the packet waits for it.
    fn sent(ifp: &'static crate::net::if_var::Ifnet) -> Vec<u8> {
        let m = ifq_dequeue(ifp.if_snd()).expect("a frame");
        let b = bytes(m);
        m_freem(m);
        if b[12..14] == ETHERTYPE_ARP.to_be_bytes() {
            let reply = EtherArp {
                ea_hdr: crate::net::if_arp::Arphdr {
                    ar_hrd: htons(crate::net::if_arp::ARPHRD_ETHER),
                    ar_pro: htons(ETHERTYPE_IP),
                    ar_hln: 6,
                    ar_pln: 4,
                    ar_op: htons(crate::net::if_arp::ARPOP_REPLY),
                },
                arp_sha: PEER,
                arp_spa: GATEWAY,
                arp_tha: OURS,
                arp_tpa: ADDR,
            };
            // SAFETY: an `ether_arp` is plain bytes.
            let arp = unsafe {
                core::slice::from_raw_parts(
                    ptr::from_ref(&reply).cast::<u8>(),
                    size_of::<EtherArp>(),
                )
            };
            locked(|| ether_input(ifp, frame(ifp, OURS, ETHERTYPE_ARP, arp), None));
            locked(|| arpintr());
            return sent(ifp);
        }
        assert_eq!(&b[12..14], &ETHERTYPE_IP.to_be_bytes());
        b[size_of::<EtherHeader>()..].to_vec()
    }

    /// Sends `inner` through the SA of `suite`/`tunnel`, checks the ESP packet on the wire, then
    /// feeds it back through `esp46_input` with an inbound SA of the same keys and returns the
    /// protocol it answers and the packet after it.
    fn round_trip(suite: Suite, tunnel: bool, inner: &[u8]) -> (i32, Vec<u8>) {
        let (_g, _s, ifp) = setup();

        let out = esp_sa(suite, tunnel);
        let m = test_packet(inner);
        // Under both locks, as `ip_output_ipsec_send` calls it (crypto(9) asserts the kernel's).
        locked(|| {
            kernel_lock();
            let r = ipsp_process_packet(m, out, i32::from(AF_INET), false, IPSP_DF_INHERIT);
            kernel_unlock();
            r
        })
        .expect("sent");
        assert_eq!(
            out.tdb_rpl.get(),
            AH_HMAC_INITIAL_RPL + 1,
            "one sequence number used"
        );
        let wire = sent(ifp);

        // On the wire: an IPv4 packet from us to the gateway carrying ESP, the SPI and sequence
        // number 1 after the header, and none of the plaintext.
        assert_eq!(wire[0], 0x45);
        assert_eq!(wire[9], IPPROTO_ESP as u8);
        assert_eq!(&wire[12..16], &ADDR);
        assert_eq!(&wire[16..20], &GATEWAY);
        assert_eq!(&wire[20..24], &0x1234u32.to_be_bytes());
        assert_eq!(&wire[24..28], &1u32.to_be_bytes());
        let fox = b"quick brown fox";
        assert!(!wire.windows(fox.len()).any(|w| w == fox), "encrypted");
        let m = test_packet(&wire);
        assert_eq!(in_cksum(m, 20), 0, "the outer header checksum");
        m_freem(m);

        // The way back: the same keys on an inbound SA (the outbound one gone).
        tdb_delete(out);
        let inb = esp_sa(suite, tunnel);
        let m = test_packet(&wire);
        m.m_pkthdr().ph_ifidx.set(ifp.if_index.get());
        let mut mp = Some(m);
        let mut off = 20;
        let prot = esp46_input(&mut mp, &mut off, IPPROTO_ESP, i32::from(AF_INET), None);
        let m = mp.expect("decrypted");
        assert_ne!(m.m_flags().get() & crate::sys::mbuf::M_CONF, 0);
        assert_ne!(m.m_flags().get() & crate::sys::mbuf::M_AUTH, 0);
        let back = bytes(m);
        m_freem(m);
        assert_eq!(
            inb.tdb_rpl.get(),
            1,
            "the window moved to the packet's number"
        );

        // A replay of the same packet is dropped.
        let m = test_packet(&wire);
        let mut mp = Some(m);
        let mut off = 20;
        let again = esp46_input(&mut mp, &mut off, IPPROTO_ESP, i32::from(AF_INET), None);
        assert_eq!(again, crate::netinet::in_::IPPROTO_DONE);
        assert!(mp.is_none());

        // A damaged packet fails authentication.
        let mut bad = wire.clone();
        let n = bad.len();
        bad[n - 20] ^= 1;
        bad[24..28].copy_from_slice(&2u32.to_be_bytes());
        let m = test_packet(&bad);
        let mut mp = Some(m);
        let mut off = 20;
        let r = esp46_input(&mut mp, &mut off, IPPROTO_ESP, i32::from(AF_INET), None);
        assert_eq!(r, crate::netinet::in_::IPPROTO_DONE);

        tdb_delete(inb);
        (prot, back)
    }

    #[test]
    fn esp_cbc_sha256_transport_mode_round_trip() {
        let inner = icmp_packet(ADDR, GATEWAY);
        let (prot, back) = round_trip(Suite::CbcSha256, false, &inner);
        assert_eq!(prot, IPPROTO_ICMP, "the next protocol is restored");
        assert_eq!(back.len(), inner.len());
        assert_eq!(&back[20..], &inner[20..], "the payload");
        let ip = mtod_ip(test_packet(&back));
        assert_eq!(ip.ip_p, IPPROTO_ICMP as u8);
        assert_eq!(usize::from(u16::from_be(ip.ip_len)), inner.len());
    }

    #[test]
    fn esp_gcm_transport_mode_round_trip() {
        let inner = icmp_packet(ADDR, GATEWAY);
        let (prot, back) = round_trip(Suite::Gcm, false, &inner);
        assert_eq!(prot, IPPROTO_ICMP);
        assert_eq!(&back[20..], &inner[20..]);
    }

    #[test]
    fn esp_cbc_sha256_tunnel_mode_round_trip() {
        let inner = icmp_packet([10, 77, 1, 1], [10, 77, 2, 1]);
        let (prot, back) = round_trip(Suite::CbcSha256, true, &inner);
        assert_eq!(prot, IPPROTO_IPV4, "an IP packet inside");
        assert_eq!(back[9], IPPROTO_IPV4 as u8, "the outer header says so");
        assert_eq!(&back[20..], &inner[..], "the inner packet, untouched");
    }

    #[test]
    fn esp_gcm_tunnel_mode_round_trip() {
        let inner = icmp_packet([10, 77, 1, 1], [10, 77, 2, 1]);
        let (prot, back) = round_trip(Suite::Gcm, true, &inner);
        assert_eq!(prot, IPPROTO_IPV4);
        assert_eq!(&back[20..], &inner[..]);
    }

    #[test]
    fn ipsec_hdrsz_counts_the_overhead() {
        let (_g, _s, _ifp) = setup();
        let t = esp_sa(Suite::CbcSha256, true);
        // SPI + sequence (8) + IV (16) + authenticator (16) + padding (16) + outer header (20).
        assert_eq!(
            crate::netinet::ipsec_output::ipsec_hdrsz(t),
            8 + 16 + 16 + 16 + 20
        );
        tdb_delete(t);
    }

    /// The kernel's window (`kernel::netinet::ip_esp`, unwired until N8.7) beside the running
    /// one, over the same numbers: the same verdict, high half, counter and bitmap after each,
    /// checked and committed, with and without ESN, ahead and behind by every kind of distance
    /// and over the wrap of the low half.
    #[test]
    fn the_kernels_replay_window_is_this_one() {
        use kernel::netinet::ip_esp::{Replay, checkreplaywindow as native};

        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut below = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        let mut verdicts = [0u32; 4];
        for (esn, start) in [
            (false, AH_HMAC_INITIAL_RPL),
            (true, AH_HMAC_INITIAL_RPL),
            (false, 2090),
            (true, 2090),
            (false, 0xffff_f000),
            (true, 0xffff_f000),
            (true, 0xffff_ffff),
            (true, 0x1_0000_0001),
            (true, 0xffff_fffe_ffff_f000),
            (true, 0xffff_ffff_ffff_f000),
            (false, 0x3_0000_1000),
        ] {
            for _ in 0..60 {
                let t = window(esn, start);
                let mut rpl = start;
                let mut seen = [0u32; TDB_SEEN_WORDS];
                for _ in 0..400 {
                    let seq = match below(16) {
                        0..5 => rpl.wrapping_add(1 + below(4)),
                        5..10 => rpl.wrapping_sub(below(2140)),
                        10..12 => rpl.wrapping_sub(2090 + below(20)),
                        12..14 => rpl.wrapping_add(2090 + below(50)),
                        14 => rpl.wrapping_add(below(6000)),
                        _ => below(1 << 32),
                    } as u32;
                    for commit in [false, true] {
                        let (code, seqh) = check(&t, seq, commit);
                        let got = native(esn, &mut rpl, &mut seen, seq, commit);
                        let want = match code {
                            0 => Ok(seqh),
                            1 => Err(Replay::Wrapped),
                            2 => Err(Replay::Old),
                            _ => Err(Replay::Duplicate),
                        };
                        verdicts[code as usize] += 1;
                        assert_eq!(got, want, "{seq:#x} at {:#x}, esn {esn}", t.tdb_rpl.get());
                        assert_eq!(rpl, t.tdb_rpl.get());
                        assert!(seen.iter().zip(&t.tdb_seen).all(|(n, b)| *n == b.get()));
                    }
                }
            }
        }
        assert!(verdicts.iter().all(|n| *n > 100), "{verdicts:?}");
    }

    /// The kernel's strip beside the running one: the same bytes and length for a header at
    /// every place of a chain.
    #[test]
    fn the_kernels_header_strip_is_this_one() {
        use crate::kern::uipc_mbuf::{m_get, m_gethdr};
        use crate::sys::mbuf::{MT_DATA, park, unpark};
        use kernel::netinet::ip_esp::ipsec_strip_header;

        let _g = crate::kern::uipc_mbuf::tests::setup();
        let chain = |lens: &[usize]| {
            let total: usize = lens.iter().sum();
            let head = m_gethdr(M_DONTWAIT, MT_DATA).expect("an mbuf");
            head.m_pkthdr().len.set(total as i32);
            let (mut last, mut next) = (head, 0u8);
            for (i, &len) in lens.iter().enumerate() {
                if i != 0 {
                    let m = m_get(M_DONTWAIT, MT_DATA).expect("an mbuf");
                    let _ = m_set_next(last, Some(m));
                    last = m;
                }
                last.m_len().set(len as u32);
                for b in mut_of(last).data_mut().expect("writable") {
                    *b = next;
                    next = next.wrapping_add(7);
                }
            }
            head
        };
        for lens in [&[100usize][..], &[20, 80], &[24, 4, 30, 42], &[60, 0, 40]] {
            for skip in 0..100i32 {
                for hlen in [4i32, 8, 24, 36] {
                    if skip + hlen > 100 {
                        continue;
                    }
                    let a = chain(lens);
                    let (m1, roff) = m_getptr(a, skip).expect("inside");
                    esp_strip_header(a, m1, roff, hlen);
                    let mut b = unpark(chain(lens));
                    ipsec_strip_header(&mut b, skip, hlen).expect("stripped");
                    let b = park(b);
                    assert_eq!(bytes(a), bytes(b), "{hlen} at {skip} of {lens:?}");
                    assert_eq!(a.m_pkthdr().len.get(), 100 - hlen);
                    assert_eq!(b.m_pkthdr().len.get(), 100 - hlen);
                    m_freem(a);
                    m_freem(b);
                }
            }
        }
    }

    mod ipsec_diff {
        // The kernel's ESP, AH and IPComp (`kernel::netinet::{ip_esp, ip_ah, ip_ipcomp}`,
        // unwired until N8.7) beside the running ones, on SAs with the same algorithms, keys and
        // numbers: the same bytes on the wire where nothing is random in them, each side's
        // packets received by the other, and the same verdict, packet, counters and window for
        // damaged ones. The differences are the ones decided for N8.6c1: a forged packet's bytes
        // are not counted (U1, row 750 of `docs/OPENBSD_BUGS.md`), AH counts the payload of a
        // received packet and not 8 bytes more (row 821), and rows 756 and 758.

        use core::sync::atomic::{AtomicU64, Ordering};
        #[cfg(feature = "inet6")]
        use std::vec;

        use hal::cpu::intr::IPL_SOFTNET;
        use hal::mem::pool::PoolArc;
        use hal::sync::netlock::{NETLOCK, NetHeld, NetReader};
        use hal::sync::percpu::Counters;
        use kernel::netinet::ip_ipsp::{self as native, IpsecXform};
        use kernel::netinet::{ip_ah, ip_esp, ip_ipcomp};
        use sysdefs::net::pfkeyv2::{
            SADB_AALG_MD5HMAC, SADB_AALG_SHA1HMAC, SADB_EALG_3DESCBC, SADB_EALG_NULL,
            SADB_X_AALG_RIPEMD160HMAC, SADB_X_AALG_SHA2_384, SADB_X_AALG_SHA2_512,
            SADB_X_CALG_DEFLATE, SADB_X_EALG_AESCTR, SADB_X_EALG_AESGMAC, SADB_X_EALG_BLF,
            SADB_X_EALG_CHACHA20POLY1305,
        };

        use super::*;
        use crate::net::if_var::Ifnet;
        use crate::netinet::in_::{IPPROTO_AH, IPPROTO_DONE, IPPROTO_IPCOMP, IPPROTO_UDP};
        use crate::netinet::ip_ah::{AhstatCounters, ah_input, ah_output};
        use crate::netinet::ip_ipcomp::{ipcomp_input, ipcomp_output};
        use crate::netinet::ip_ipsp::{XF_AH, XF_IPCOMP};
        use crate::netinet::ipsec_input::{AHCOUNTERS, ESPCOUNTERS, IPCOMPCOUNTERS, IPSECCOUNTERS};
        use crate::sys::mbuf::{MHLEN, park, unpark};

        const SPI: u32 = 0x4321;
        const IBYTES: usize = EspstatCounters::EspsIbytes as usize;
        const BADAUTH: usize = EspstatCounters::EspsBadauth as usize;

        /// xorshift64: the same numbers in every run.
        struct Rng(u64);

        impl Rng {
            fn below(&mut self, n: usize) -> usize {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                (self.0 % n as u64) as usize
            }

            fn bytes(&mut self, n: usize) -> Vec<u8> {
                (0..n).map(|_| self.below(256) as u8).collect()
            }
        }

        /// A packet of `p`: what its first mbuf does not hold follows in others.
        fn long_packet(p: &[u8]) -> &'static Mbuf {
            let (first, rest) = p.split_at(p.len().min(MHLEN));
            let m = test_packet(first);
            m_copyback(m, first.len() as i32, rest, M_DONTWAIT).expect("mbufs");
            m
        }

        /// The length of `p`'s IP header, with its options.
        fn hlen(p: &[u8]) -> usize {
            usize::from(p[0] & 15) * 4
        }

        /// The algorithms of an SA: a cipher and an authenticator with their keys' lengths, the
        /// latter alone for AH, or neither for IPComp.
        #[derive(Clone, Copy, Debug)]
        struct Algs {
            enc: (u8, usize),
            auth: (u8, usize),
        }

        /// The same SA on both sides.
        struct Pair {
            sproto: i32,
            here: &'static Tdb,
            there: PoolArc<native::Tdb>,
        }

        /// The counters one packet moved: the transform's own, and IPsec's `ipsec_noxform`.
        type Moved = (Vec<(usize, u64)>, u64);

        /// What a received packet came to: its protocol and its payload, or nothing.
        type Verdict = Option<(u8, Vec<u8>)>;

        /// The packet a transform gave back, as it is.
        type Given = Option<Vec<u8>>;

        fn witness<R>(f: impl FnOnce(&NetReader<'_>) -> R) -> R {
            let r = NETLOCK.read();
            let held = NetHeld::of(&r).expect("the net lock's witness");
            kernel_lock();
            let r = f(&held.reader());
            kernel_unlock();
            r
        }

        impl Pair {
            /// An SA from us to the gateway, on no table, with a window and, with `esn`,
            /// extended sequence numbers, the next or the last of which is `rpl`.
            fn new(sproto: i32, a: Algs, esn: bool, rpl: u64) -> Self {
                let (src, dst) = (sin(ADDR), sin(GATEWAY));
                let ends = (SockaddrUnion::from_sin(&src), SockaddrUnion::from_sin(&dst));
                Self::between(ends, sproto, a, esn, rpl)
            }

            /// The same between two addresses.
            fn between(
                (src, dst): (SockaddrUnion, SockaddrUnion),
                sproto: i32,
                a: Algs,
                esn: bool,
                rpl: u64,
            ) -> Self {
                // Made once for the process, as the kernel's own tests do.
                let _ = native::TDB_POOL.init_recorded(IPL_SOFTNET, 0, "tdb");
                let key = |seed: u8, len: usize| -> Vec<u8> {
                    (0..len)
                        .map(|i| (i as u8).wrapping_mul(31) ^ seed)
                        .collect()
                };
                let (enckey, authkey) = (key(0x3c, a.enc.1), key(0x96, a.auth.1));
                let (xf, comp) = match sproto {
                    IPPROTO_ESP => (XF_ESP, 0),
                    IPPROTO_AH => (XF_AH, 0),
                    _ => (XF_IPCOMP, SADB_X_CALG_DEFLATE),
                };
                let here = tdb_alloc(0);
                here.tdb_spi.set(htonl(SPI));
                here.tdb_sproto.set(sproto as u8);
                here.tdb_src.set(src);
                here.tdb_dst.set(dst);
                here.tdb_wnd.set(64);
                // The caller of the transform then hands the packet back as it is.
                here.set_flags(TDBF_TUNNELING | if esn { TDBF_ESN } else { 0 });
                let mut ii = IpsecInit {
                    ii_encalg: a.enc.0,
                    ii_enckey: &enckey,
                    ii_enckeylen: a.enc.1 as u16,
                    ii_authalg: a.auth.0,
                    ii_authkey: &authkey,
                    ii_authkeylen: a.auth.1 as u16,
                    ii_compalg: comp,
                };
                tdb_init(here, xf, &mut ii).expect("the running init");
                here.tdb_rpl.set(rpl);

                let there = native::tdb_alloc(0);
                let ii = native::IpsecInit {
                    ii_encalg: a.enc.0,
                    ii_enckey: &enckey,
                    ii_authalg: a.auth.0,
                    ii_authkey: &authkey,
                    ii_compalg: comp,
                };
                {
                    let w = NETLOCK.write();
                    let held = NetHeld::of(&w).expect("the net lock's witness");
                    let net = &mut held.writer();
                    let n = there.n.get_mut(net);
                    n.tdb_spi = htonl(SPI);
                    n.tdb_sproto = sproto as u8;
                    (n.tdb_src, n.tdb_dst) = (src, dst);
                    n.tdb_wnd = 64;
                    if esn {
                        there.lock().set_flags(TDBF_ESN);
                    }
                    native::tdb_init(net, &there, xf, &ii).expect("the kernel's init");
                }
                there.lock().tdb_rpl = rpl;
                Self {
                    sproto,
                    here,
                    there,
                }
            }

            /// The packet `p` through the running transform, off the wire of `ifp`.
            fn send_here(&self, ifp: &'static Ifnet, p: &[u8]) -> Vec<u8> {
                let (m, skip) = (long_packet(p), hlen(p) as i32);
                locked(|| {
                    kernel_lock();
                    let r = match self.sproto {
                        IPPROTO_ESP => esp_output(m, self.here, skip, 9),
                        IPPROTO_AH => ah_output(m, self.here, skip, 9),
                        _ => ipcomp_output(m, self.here, skip, 9),
                    };
                    kernel_unlock();
                    r
                })
                .expect("sent");
                sent(ifp)
            }

            /// The same through the kernel's, with the length that its caller puts in the header.
            fn send_there(&self, p: &[u8]) -> Vec<u8> {
                self.try_send_there(p).expect("sent")
            }

            fn try_send_there(&self, p: &[u8]) -> Result<Vec<u8>, Errno> {
                let m = unpark(long_packet(p));
                let skip = hlen(p) as i32;
                let m = witness(|net| self.xform().output(m, &self.there, skip, 9, net));
                let m = park(m?);
                let mut b = bytes(m);
                m_freem(m);
                let len = b.len() as u16;
                b[2..4].copy_from_slice(&len.to_be_bytes());
                Ok(b)
            }

            /// The kernel's transform.
            fn xform(&self) -> &'static dyn IpsecXform {
                match self.sproto {
                    IPPROTO_ESP => &ip_esp::EspXform,
                    IPPROTO_AH => &ip_ah::AhXform,
                    _ => &ip_ipcomp::IpcompXform,
                }
            }

            /// The packet `p`, received on `ifp`, through the running transform.
            fn receive_here(&self, ifp: &'static Ifnet, p: &[u8]) -> (Verdict, Moved) {
                let (got, moved) = self.take_here(ifp, p, hlen(p), 9);
                (got.map(|b| delivered(p, &b, true)), moved)
            }

            /// The same for one with `skip` bytes of headers, the last of which says what
            /// follows them at `protoff`.
            fn take_here(
                &self,
                ifp: &'static Ifnet,
                p: &[u8],
                skip: usize,
                protoff: usize,
            ) -> (Given, Moved) {
                let m = long_packet(p);
                m.m_pkthdr().ph_ifidx.set(ifp.if_index.get());
                let mut mp = Some(m);
                let read = |c: &[AtomicU64]| -> Vec<u64> {
                    c.iter().map(|c| c.load(Ordering::Relaxed)).collect()
                };
                let own = || match self.sproto {
                    IPPROTO_ESP => read(&ESPCOUNTERS),
                    IPPROTO_AH => read(&AHCOUNTERS),
                    _ => read(&IPCOMPCOUNTERS),
                };
                let noxform = || read(&IPSECCOUNTERS)[IpsecCounters::IpsecNoxform as usize];
                let before = (own(), noxform());
                let (skip, off) = (skip as i32, protoff as i32);
                let prot = locked(|| {
                    kernel_lock();
                    let prot = match self.sproto {
                        IPPROTO_ESP => esp_input(&mut mp, self.here, skip, off, None),
                        IPPROTO_AH => ah_input(&mut mp, self.here, skip, off, None),
                        _ => ipcomp_input(&mut mp, self.here, skip, off, None),
                    };
                    kernel_unlock();
                    prot
                });
                let moved = (moved(&before.0, &own()), noxform() - before.1);
                let got = mp.map(|m| {
                    let b = bytes(m);
                    m_freem(m);
                    assert_eq!(prot, i32::from(b[protoff]));
                    b
                });
                assert!(got.is_some() || prot == IPPROTO_DONE);
                (got, moved)
            }

            /// The same through the kernel's.
            fn receive_there(&self, p: &[u8]) -> (Verdict, Moved) {
                let (got, moved) = self.take_there(p, hlen(p), 9);
                (got.map(|b| delivered(p, &b, false)), moved)
            }

            fn take_there(&self, p: &[u8], skip: usize, protoff: usize) -> (Given, Moved) {
                let m = unpark(long_packet(p));
                let own = || match self.sproto {
                    IPPROTO_ESP => all(&ip_esp::ESPCOUNTERS),
                    IPPROTO_AH => all(&ip_ah::AHCOUNTERS),
                    _ => all(&ip_ipcomp::IPCOMPCOUNTERS),
                };
                let noxform = || all(&native::IPSEC_COUNTERS)[IpsecCounters::IpsecNoxform as usize];
                let before = (own(), noxform());
                let (skip, off) = (skip as i32, protoff as i32);
                let got = witness(|net| self.xform().input(m, &self.there, skip, off, net));
                let moved = (moved(&before.0, &own()), noxform() - before.1);
                let got = got.map(|m| {
                    let m = park(m);
                    let b = bytes(m);
                    m_freem(m);
                    b
                });
                (got, moved)
            }

            /// Both sides' window and count of bytes.
            fn state(&self) -> [(u64, u64); 2] {
                let (h, t) = (self.here, &self.there);
                let g = t.lock();
                assert!(
                    g.tdb_seen
                        .iter()
                        .zip(&h.tdb_seen)
                        .all(|(n, b)| *n == b.get())
                );
                [
                    (h.tdb_rpl.get(), h.tdb_cur_bytes.get()),
                    (g.tdb_rpl, t.tdb_cur_bytes.load(Ordering::Relaxed)),
                ]
            }

            fn end(self) {
                tdb_delete(self.here);
            }
        }

        /// What `b`, the packet a transform gave back for `p`, brought: its headers are as they
        /// came but for the protocol and, once `ipsec_common_input_cb` had it (`done`: the
        /// running transform ends in it, the kernel's gives the packet back before), the length
        /// and the checksum, which are then the packet's.
        fn delivered(p: &[u8], b: &[u8], done: bool) -> (u8, Vec<u8>) {
            let hlen = hlen(p);
            let mut want = p[..hlen].to_vec();
            want[9] = b[9];
            if done {
                want[2..4].copy_from_slice(&(b.len() as u16).to_be_bytes());
                want[10..12].fill(0);
                let words = want.chunks_exact(2);
                let sum: u32 = words
                    .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
                    .sum();
                let sum = (sum & 0xffff) + (sum >> 16);
                let sum = !((sum & 0xffff) + (sum >> 16)) as u16;
                want[10..12].copy_from_slice(&sum.to_be_bytes());
            }
            assert_eq!(b[..hlen], want);
            (b[9], b[hlen..].to_vec())
        }

        fn all<const N: usize>(c: &Counters<N>) -> Vec<u64> {
            c.read().to_vec()
        }

        fn moved(before: &[u64], after: &[u64]) -> Vec<(usize, u64)> {
            let d = after.iter().zip(before).map(|(a, b)| a - b);
            d.enumerate().filter(|(_, n)| *n != 0).collect()
        }

        /// An IPv4 packet of ours to the gateway with this payload of UDP's.
        fn datagram(payload: &[u8]) -> Vec<u8> {
            let mut p = icmp_packet(ADDR, GATEWAY)[..20].to_vec();
            p[2..4].copy_from_slice(&(20 + payload.len() as u16).to_be_bytes());
            p[9] = IPPROTO_UDP as u8;
            p.extend(payload);
            p
        }

        const NONE: (u8, usize) = (0, 0);
        const SHA1: (u8, usize) = (SADB_AALG_SHA1HMAC, 20);

        /// The suites with nothing random on the wire.
        const COUNTED: [Algs; 7] = [
            Algs {
                enc: (SADB_X_EALG_AESCTR, 36),
                auth: SHA1,
            },
            Algs {
                enc: (SADB_X_EALG_AESGCM16, 20),
                auth: NONE,
            },
            Algs {
                enc: (SADB_X_EALG_AESGMAC, 28),
                auth: NONE,
            },
            Algs {
                enc: (SADB_X_EALG_CHACHA20POLY1305, 36),
                auth: NONE,
            },
            Algs {
                enc: (SADB_EALG_NULL, 0),
                auth: (SADB_AALG_MD5HMAC, 16),
            },
            Algs {
                enc: NONE,
                auth: (SADB_X_AALG_SHA2_256, 32),
            },
            Algs {
                enc: (SADB_X_EALG_AESCTR, 20),
                auth: NONE,
            },
        ];

        /// The ones whose IV is random.
        const RANDOM: [Algs; 4] = [
            Algs {
                enc: (SADB_X_EALG_AES, 32),
                auth: (SADB_X_AALG_SHA2_256, 32),
            },
            Algs {
                enc: (SADB_EALG_3DESCBC, 24),
                auth: (SADB_X_AALG_SHA2_512, 64),
            },
            Algs {
                enc: (SADB_X_EALG_BLF, 16),
                auth: SHA1,
            },
            Algs {
                enc: (SADB_X_EALG_AES, 16),
                auth: NONE,
            },
        ];

        #[test]
        fn the_kernels_esp_writes_what_this_one_writes() {
            let (_g, _s, ifp) = setup();
            let mut rng = Rng(7);
            for a in COUNTED {
                for (esn, rpl) in [(false, 1), (true, 0x2_ffff_fffc)] {
                    let sa = Pair::new(IPPROTO_ESP, a, esn, rpl);
                    for len in [1usize, 2, 7, 14, 16, 30, 100, 255, 1300] {
                        let p = datagram(&rng.bytes(len));
                        let (here, there) = (sa.send_here(ifp, &p), sa.send_there(&p));
                        assert_eq!((here[9], there[9]), (50, 50));
                        assert!(here[20..] == there[20..], "{a:?} {len} bytes");
                    }
                    let [here, there] = sa.state();
                    assert_eq!(here, there);
                    assert_eq!(here.0, rpl + 9);
                    sa.end();
                }
            }
        }

        #[test]
        fn each_side_reads_the_others_packets() {
            let (_g, _s, ifp) = setup();
            let mut rng = Rng(8);
            for a in RANDOM.into_iter().chain(COUNTED) {
                for (esn, rpl) in [(false, 1), (true, 0x2_ffff_fffc)] {
                    let tx = Pair::new(IPPROTO_ESP, a, esn, rpl);
                    let rx = Pair::new(IPPROTO_ESP, a, esn, rpl.saturating_sub(1).max(1));
                    for len in [1usize, 14, 15, 64, 1300] {
                        let payload = rng.bytes(len);
                        let p = datagram(&payload);
                        let want = Some((IPPROTO_UDP as u8, payload));
                        let (here, there) = (tx.send_here(ifp, &p), tx.send_there(&p));
                        assert_eq!(here.len(), there.len());
                        // The one of each side that did not make it.
                        let (got, _) = rx.receive_there(&here);
                        assert!(got == want, "{a:?} {len} bytes, the kernel's");
                        let (got, _) = rx.receive_here(ifp, &there);
                        assert!(got == want, "{a:?} {len} bytes, the running one's");
                    }
                    let [here, there] = rx.state();
                    assert_eq!(here, there);
                    tx.end();
                    rx.end();
                }
            }
        }

        /// Packets as they were sent, sent again, late, and damaged in every way: bits changed,
        /// bytes put or taken at the end, random ones.
        #[test]
        fn the_kernels_esp_judges_a_packet_as_this_one_does() {
            let (_g, _s, ifp) = setup();
            let mut rng = Rng(9);
            let mut verdicts = std::collections::BTreeMap::new();
            for a in RANDOM.into_iter().chain(COUNTED) {
                for (esn, rpl) in [(false, 1), (true, 0x2_ffff_ffe0)] {
                    let tx = Pair::new(IPPROTO_ESP, a, esn, rpl);
                    let rx = Pair::new(IPPROTO_ESP, a, esn, rpl.saturating_sub(1).max(1));
                    let sealed: Vec<Vec<u8>> = (0..96)
                        .map(|_| {
                            let len = 1 + rng.below(90);
                            tx.send_there(&datagram(&rng.bytes(len)))
                        })
                        .collect();
                    let mut forged = 0;
                    for _ in 0..400 {
                        let mut p = sealed[rng.below(sealed.len())].clone();
                        match rng.below(6) {
                            0 | 1 => {}
                            2 | 3 => {
                                for _ in 0..=rng.below(3) {
                                    let at = 20 + rng.below(p.len() - 20);
                                    p[at] ^= 1 << rng.below(8);
                                }
                            }
                            4 => p.truncate(28 + rng.below(p.len() - 28)),
                            _ => {
                                let n = 1 + rng.below(40);
                                p.extend(rng.bytes(n));
                            }
                        }
                        let (here, mut moved_here) = rx.receive_here(ifp, &p);
                        let (there, moved_there) = rx.receive_there(&p);
                        assert!(here == there, "{a:?} esn {esn}: {p:x?}");
                        // U1: the C counts the bytes of a packet before it verifies it.
                        if moved_here.0.iter().any(|(c, _)| *c == BADAUTH) {
                            forged += moved_here
                                .0
                                .iter()
                                .map(|(c, n)| if *c == IBYTES { *n } else { 0 })
                                .sum::<u64>();
                            moved_here.0.retain(|(c, _)| *c != IBYTES);
                        }
                        assert_eq!(moved_here, moved_there, "{a:?}");
                        let [here, there] = rx.state();
                        assert_eq!(here, (there.0, there.1 + forged), "{a:?}");
                        for (c, _) in moved_there.0 {
                            *verdicts.entry(c).or_insert(0u32) += 1;
                        }
                    }
                    tx.end();
                    rx.end();
                }
            }
            for c in [
                EspstatCounters::EspsBadilen,
                EspstatCounters::EspsBadenc,
                EspstatCounters::EspsBadauth,
                EspstatCounters::EspsReplay,
                EspstatCounters::EspsIbytes,
            ] {
                assert!(
                    verdicts.get(&(c as usize)).is_some_and(|n| *n > 20),
                    "{verdicts:?}"
                );
            }
        }

        /// Row 758 of `docs/OPENBSD_BUGS.md`, decision 67: without ESN this side goes on from
        /// the number 0, which no window takes, and the kernel's sends no more.
        #[test]
        fn the_kernels_numbers_stop_where_this_ones_start_again() {
            let (_g, _s, ifp) = setup();
            let p = datagram(&[7; 40]);
            for (sproto, a, at) in [
                (IPPROTO_ESP, COUNTED[0], 24),
                (IPPROTO_ESP, COUNTED[5], 24),
                (IPPROTO_AH, AH[1], 28),
            ] {
                let number = at..at + 4;
                let sa = Pair::new(sproto, a, false, u64::from(u32::MAX));
                let (here, there) = (sa.send_here(ifp, &p), sa.send_there(&p));
                assert_eq!(here[20..], there[20..]);
                assert_eq!(here[number.clone()], [0xff; 4]);
                let here = sa.send_here(ifp, &p);
                assert_eq!(here[number], [0; 4]);
                assert_eq!(sa.try_send_there(&p), Err(Errno::EINVAL));
                sa.end();

                // The peer's answer to this side's packet, from either.
                let rx = Pair::new(sproto, a, false, 1);
                assert!(rx.receive_here(ifp, &here).0.is_none());
                assert!(rx.receive_there(&here).0.is_none());
                rx.end();
            }
        }

        /// Row 759 of `docs/OPENBSD_BUGS.md`, fixed by decision 67 in the driver both sides use:
        /// with AES-GMAC and extended sequence numbers the first bytes of the payload cannot be
        /// changed, whichever side sent the packet and whichever receives it.
        #[test]
        fn aes_gmac_covers_the_start_of_the_payload_on_both_sides() {
            let (_g, _s, ifp) = setup();
            let mut rng = Rng(11);
            let gmac = COUNTED[2];
            assert_eq!(gmac.enc.0, SADB_X_EALG_AESGMAC);
            for (esn, rpl) in [(false, 1), (true, 0x2_0000_0001)] {
                let tx = Pair::new(IPPROTO_ESP, gmac, esn, rpl);
                let rx = Pair::new(IPPROTO_ESP, gmac, esn, rpl.saturating_sub(1).max(1));
                let payload = rng.bytes(40);
                let p = datagram(&payload);
                let (here, there) = (tx.send_here(ifp, &p), tx.send_there(&p));
                assert_eq!(here[20..], there[20..]);
                for bit in 28 * 8..44 * 8 {
                    let mut bad = here.clone();
                    bad[bit / 8] ^= 1 << (bit % 8);
                    let (here, there) = (rx.receive_here(ifp, &bad), rx.receive_there(&bad));
                    assert!(here.0.is_none() && there.0.is_none(), "esn {esn} bit {bit}");
                    assert!(here.1.0.contains(&(BADAUTH, 1)));
                    assert_eq!(there.1.0, [(BADAUTH, 1)]);
                }
                let want = Some((IPPROTO_UDP as u8, payload));
                assert!(rx.receive_here(ifp, &there).0 == want);
                assert!(rx.receive_there(&here).0 == want);
                tx.end();
                rx.end();
            }
        }

        /// AH's authenticators.
        const AH: [Algs; 6] = [
            Algs {
                enc: NONE,
                auth: (SADB_AALG_MD5HMAC, 16),
            },
            Algs {
                enc: NONE,
                auth: SHA1,
            },
            Algs {
                enc: NONE,
                auth: (SADB_X_AALG_RIPEMD160HMAC, 20),
            },
            Algs {
                enc: NONE,
                auth: (SADB_X_AALG_SHA2_256, 32),
            },
            Algs {
                enc: NONE,
                auth: (SADB_X_AALG_SHA2_384, 48),
            },
            Algs {
                enc: NONE,
                auth: (SADB_X_AALG_SHA2_512, 64),
            },
        ];

        /// The options of IPv4's headers: none, one that no router writes, the record of a route
        /// with room left, and a source route with a hop to go.
        const OPTIONS: [&[u8]; 4] = [
            &[],
            &[148, 4, 0, 0],
            &[1, 7, 11, 8, 10, 0, 0, 7, 0, 0, 0, 0],
            &[131, 7, 4, 10, 9, 8, 7, 0],
        ];

        /// [`datagram`] with `options`, and something in each field that routers write.
        fn optioned(options: &[u8], payload: &[u8]) -> Vec<u8> {
            let mut p = datagram(payload);
            p[0] += (options.len() / 4) as u8;
            p[1] = 0x28;
            p[6] = 0x40;
            p.splice(20..20, options.iter().copied());
            let len = p.len() as u16;
            p[2..4].copy_from_slice(&len.to_be_bytes());
            p
        }

        /// The bytes of a packet that this side's `ip_output` leaves as the transform made them.
        fn unrouted(p: &[u8]) -> Vec<u8> {
            let mut p = p.to_vec();
            p[8] = 0;
            p[10..12].fill(0);
            p
        }

        #[test]
        fn the_kernels_ah_is_this_one() {
            let (_g, _s, ifp) = setup();
            let mut rng = Rng(12);
            for a in AH {
                for (esn, rpl) in [(false, 1), (true, 0x2_ffff_fff8)] {
                    let tx = Pair::new(IPPROTO_AH, a, esn, rpl);
                    let rx = Pair::new(IPPROTO_AH, a, esn, rpl.saturating_sub(1).max(1));
                    let mut received = 0;
                    for (options, len) in OPTIONS.into_iter().zip([1usize, 40, 0, 1300]) {
                        let payload = rng.bytes(len);
                        let p = optioned(options, &payload);
                        let (here, there) = (tx.send_here(ifp, &p), tx.send_there(&p));
                        assert_eq!(there[9], IPPROTO_AH as u8);
                        assert!(unrouted(&here) == unrouted(&there), "{a:?} {options:?}");

                        // The one of each side that did not make it. A source route with a hop to
                        // go is not at its end yet: the authenticator is of the packet there.
                        let ((a1, m1), (a2, m2)) =
                            (rx.receive_here(ifp, &there), rx.receive_there(&here));
                        assert!(a1 == a2, "{a:?} {options:?}");
                        if options.first() == Some(&131) {
                            assert!(a1.is_none() && m2.0 == [(AH_BADAUTH, 1)]);
                        } else {
                            assert!(a1 == Some((IPPROTO_UDP as u8, payload)));
                            assert_eq!(payload_counted(m1), m2);
                            received += len as u64;
                        }
                    }
                    let [here, there] = tx.state();
                    assert_eq!(here, there);
                    // The bytes of the three payloads.
                    assert_eq!(rx.state()[1].1, received);
                    tx.end();
                    rx.end();
                }
            }
        }

        const AH_IBYTES: usize = AhstatCounters::AhsIbytes as usize;
        const AH_BADAUTH: usize = AhstatCounters::AhsBadauth as usize;

        /// What this side counted for a packet it took, less the 8 bytes that are not of its
        /// payload (row 821 of `docs/OPENBSD_BUGS.md`, decision 68).
        fn payload_counted((mut own, noxform): Moved) -> Moved {
            for (c, n) in &mut own {
                *n -= if *c == AH_IBYTES { 8 } else { 0 };
            }
            own.retain(|(_, n)| *n != 0);
            (own, noxform)
        }

        /// Packets as they were sent, sent again, late, and damaged in every way, the IP header
        /// and its options too: the same verdict and the same packet of both.
        #[test]
        fn the_kernels_ah_judges_a_packet_as_this_one_does() {
            let (_g, _s, ifp) = setup();
            let mut rng = Rng(13);
            let mut verdicts = std::collections::BTreeMap::new();
            for a in AH {
                for (esn, rpl) in [(false, 1), (true, 0x2_ffff_ffe0)] {
                    let tx = Pair::new(IPPROTO_AH, a, esn, rpl);
                    let rx = Pair::new(IPPROTO_AH, a, esn, rpl.saturating_sub(1).max(1));
                    let sealed: Vec<Vec<u8>> = (0..96)
                        .map(|i| {
                            let len = rng.below(90);
                            tx.send_there(&optioned(OPTIONS[i % 3], &rng.bytes(len)))
                        })
                        .collect();
                    // The bytes that only this side counts.
                    let mut more = 0;
                    for _ in 0..400 {
                        let mut p = sealed[rng.below(sealed.len())].clone();
                        let hlen = hlen(&p);
                        match rng.below(7) {
                            0 | 1 => {}
                            // Anywhere but in the header's length, which `ip_input` checked.
                            2 | 3 => {
                                for _ in 0..=rng.below(3) {
                                    let at = 1 + rng.below(p.len() - 1);
                                    p[at] ^= 1 << rng.below(8);
                                }
                            }
                            4 => p[hlen - 1 - rng.below(hlen - 1)] ^= 1 << rng.below(8),
                            5 => p.truncate(hlen + 8 + rng.below(p.len() - hlen - 8)),
                            _ => {
                                let n = 1 + rng.below(40);
                                p.extend(rng.bytes(n));
                            }
                        }
                        let (here, mut moved_here) = rx.receive_here(ifp, &p);
                        let (there, moved_there) = rx.receive_there(&p);
                        assert!(here == there, "{a:?} esn {esn}: {p:x?}");
                        // U1: the C counts the bytes of a packet before it verifies it.
                        if here.is_none() {
                            more += moved_here
                                .0
                                .iter()
                                .map(|(c, n)| if *c == AH_IBYTES { *n } else { 0 })
                                .sum::<u64>();
                            moved_here.0.retain(|(c, _)| *c != AH_IBYTES);
                        } else {
                            more += 8;
                            moved_here = payload_counted(moved_here);
                        }
                        assert_eq!(moved_here, moved_there, "{a:?}: {p:x?}");
                        let [here, there] = rx.state();
                        assert_eq!(here, (there.0, there.1 + more), "{a:?}");
                        for (c, _) in moved_there.0 {
                            *verdicts.entry(c).or_insert(0u32) += 1;
                        }
                    }
                    tx.end();
                    rx.end();
                }
            }
            for c in [
                AhstatCounters::AhsBadauth,
                AhstatCounters::AhsBadauthl,
                AhstatCounters::AhsReplay,
                AhstatCounters::AhsHdrops,
                AhstatCounters::AhsIbytes,
            ] {
                assert!(
                    verdicts.get(&(c as usize)).is_some_and(|n| *n > 20),
                    "{verdicts:?}"
                );
            }
        }

        /// An IPv6 address of the documentation's prefix.
        #[cfg(feature = "inet6")]
        fn a6(last: u8) -> [u8; 16] {
            let mut a = [0; 16];
            a[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
            a[15] = last;
            a
        }

        /// A type 0 routing header by three hops, `left` of them still to go.
        #[cfg(feature = "inet6")]
        fn route6(left: u8, hops: [u8; 3]) -> Vec<u8> {
            let mut h = vec![IPPROTO_UDP as u8, 6, 0, left, 0, 0, 0, 0];
            h.extend(hops.into_iter().flat_map(a6));
            h
        }

        /// Over IPv6: what the kernel's transform sends, with what the way makes of it, is taken
        /// by this side's as by its own; and each packet, damaged anywhere in its headers or
        /// after them, has the same verdict, comes back the same and is counted the same.
        #[cfg(feature = "inet6")]
        #[test]
        fn the_kernels_ah_over_ipv6_is_judged_as_by_this_one() {
            use crate::netinet::in_::{IPPROTO_DSTOPTS, IPPROTO_HOPOPTS, IPPROTO_ROUTING};
            use crate::netinet6::in6::{In6Addr, SockaddrIn6};
            use crate::sys::socket::AF_INET6;

            let su6 = |last: u8| {
                SockaddrUnion::from_sin6(&SockaddrIn6 {
                    sin6_len: size_of::<SockaddrIn6>() as u8,
                    sin6_family: AF_INET6,
                    sin6_addr: In6Addr::new(a6(last)),
                    ..SockaddrIn6::default()
                })
            };
            // What follows the IPv6 header to send, the first one's number and where the last
            // one names UDP; and what arrives there with the destination it arrives with.
            let udp = IPPROTO_UDP as u8;
            let dstopts = [udp, 0, 1, 4, 9, 9, 9, 9];
            let mut hop = [[IPPROTO_DSTOPTS as u8, 0, 0x3e, 4, 1, 2, 3, 4], dstopts].concat();
            let sent = hop.clone();
            hop[4..8].copy_from_slice(&[5, 6, 7, 8]);
            let shapes: [(i32, Vec<u8>, usize, Vec<u8>, u8); 4] = [
                (IPPROTO_UDP, vec![], 6, vec![], 2),
                (IPPROTO_HOPOPTS, sent, 48, hop, 2),
                (
                    IPPROTO_ROUTING,
                    route6(0, [7, 8, 9]),
                    40,
                    route6(0, [7, 8, 9]),
                    2,
                ),
                (
                    IPPROTO_ROUTING,
                    route6(2, [7, 8, 9]),
                    40,
                    route6(0, [2, 7, 9]),
                    8,
                ),
            ];

            let (_g, _s, ifp) = setup();
            let mut rng = Rng(14);
            let (mut taken, mut refused) = (0, 0);
            for a in AH {
                for (esn, rpl) in [(false, 1), (true, 0x2_ffff_ffe0)] {
                    for (nxt, exts, protoff, arrived, dst) in &shapes {
                        let ends = (su6(1), su6(2));
                        let tx = Pair::between(ends, IPPROTO_AH, a, esn, rpl);
                        let first = rpl.saturating_sub(1).max(1);
                        let rx = Pair::between(ends, IPPROTO_AH, a, esn, first);
                        let (skip, off) = (40 + exts.len(), *protoff);
                        let sealed: Vec<Vec<u8>> = (0..40)
                            .map(|_| {
                                let len = rng.below(90);
                                let payload = rng.bytes(len);
                                let mut p = vec![0x60, 0, 0, 0, 0, 0, *nxt as u8, 64];
                                p[4..6].copy_from_slice(&((exts.len() + len) as u16).to_be_bytes());
                                p.extend(a6(1));
                                p.extend(a6(2));
                                p.extend(exts);
                                p.extend(&payload);
                                let m = unpark(long_packet(&p));
                                let m = witness(|net| {
                                    let (skip, off) = (skip as i32, off as i32);
                                    ip_ah::AhXform.output(m, &tx.there, skip, off, net)
                                });
                                let m = park(m.expect("sent"));
                                let mut b = bytes(m);
                                m_freem(m);
                                assert_eq!(b[off], IPPROTO_AH as u8);
                                let ahlen = 4 * (usize::from(b[skip + 1]) + 2);
                                assert!(b[skip + ahlen..] == payload);

                                // The caller's length, and the way's changes.
                                let len = (b.len() - 40) as u16;
                                b[4..6].copy_from_slice(&len.to_be_bytes());
                                b[..4].copy_from_slice(&[0x65, 0x43, 0x21, 0x07]);
                                b[7] = 11;
                                b[24..40].copy_from_slice(&a6(*dst));
                                b[40..skip].copy_from_slice(arrived);
                                b[off] = IPPROTO_AH as u8;
                                b
                            })
                            .collect();
                        // Of each packet three copies, damaged or not, and then itself, which is
                        // refused if one of the three was taken for it.
                        let (mut more, mut fresh) = (0, true);
                        for i in 0..4 * sealed.len() {
                            let whole = i % 4 == 3;
                            fresh |= i % 4 == 0;
                            let mut p = sealed[i / 4].clone();
                            match rng.below(5) {
                                _ if whole => {}
                                0 if rng.below(4) == 0 => {}
                                1 | 2 => {
                                    for _ in 0..=rng.below(2) {
                                        let at = rng.below(p.len());
                                        p[at] ^= 1 << rng.below(8);
                                    }
                                }
                                3 => p.truncate(skip + 8 + rng.below(p.len() - skip - 8)),
                                _ => {
                                    let n = 1 + rng.below(40);
                                    p.extend(rng.bytes(n));
                                }
                            }
                            let (here, mut moved_here) = rx.take_here(ifp, &p, skip, off);
                            let (there, moved_there) = rx.take_there(&p, skip, off);
                            // The length is the caller's there, and this side's own.
                            let there = there.map(|mut b| {
                                let len = (b.len() - skip) as u16;
                                b[4..6].copy_from_slice(&len.to_be_bytes());
                                b
                            });
                            assert!(here == there, "{a:?} esn {esn} {nxt}: {p:x?}");
                            if whole {
                                assert_eq!(there.is_some(), fresh);
                            }
                            if let Some(b) = &there {
                                assert_eq!(b[off], udp);
                                fresh = false;
                            }
                            if here.is_none() {
                                refused += 1;
                                for (_, n) in moved_here.0.iter().filter(|c| c.0 == AH_IBYTES) {
                                    more += n;
                                }
                                moved_here.0.retain(|(c, _)| *c != AH_IBYTES);
                            } else {
                                taken += 1;
                                more += 8;
                                moved_here = payload_counted(moved_here);
                            }
                            assert_eq!(moved_here, moved_there, "{a:?}: {p:x?}");
                            let [here, there] = rx.state();
                            assert_eq!(here, (there.0, there.1 + more), "{a:?}");
                        }
                        tx.end();
                        rx.end();
                    }
                }
            }
            assert!(
                taken == 6 * 2 * 4 * 40 && refused == 3 * taken,
                "{taken} and {refused}"
            );
        }

        /// IPComp both ways: the same bytes, but for the payloads this one sends compressed
        /// without a header to say so, which the kernel's leaves as they are (row 756 of
        /// `docs/OPENBSD_BUGS.md`, decision 67); and the same verdict for a damaged stream.
        #[test]
        fn the_kernels_ipcomp_is_this_one() {
            let (_g, _s, ifp) = setup();
            let mut rng = Rng(10);
            let a = Algs {
                enc: NONE,
                auth: NONE,
            };
            let sa = Pair::new(IPPROTO_IPCOMP, a, false, 0);
            let (mut compressed, mut wrong, mut dropped) = (0, 0, 0);
            for i in 0..600 {
                let noise = 1 + rng.below(120);
                let run = rng.below(if i % 3 == 0 { 1000 } else { 24 });
                let mut payload = rng.bytes(noise);
                payload.resize(noise + run, 7);
                let p = datagram(&payload);
                let (here, there) = (sa.send_here(ifp, &p), sa.send_there(&p));
                assert_eq!(here[9], there[9]);
                if there[9] != IPPROTO_IPCOMP as u8 {
                    assert!(there[20..] == payload, "{noise} and {run} bytes");
                    wrong += u32::from(here[20..] != payload);
                    continue;
                }
                assert!(here[20..] == there[20..], "{noise} and {run} bytes");
                compressed += 1;

                let want = Some((IPPROTO_UDP as u8, payload));
                assert!(sa.receive_here(ifp, &there).0 == want);
                assert!(sa.receive_there(&here).0 == want);
                let mut bad = there;
                match rng.below(3) {
                    0 => bad.truncate(24 + rng.below(bad.len() - 24)),
                    _ => {
                        let at = 20 + rng.below(bad.len() - 20);
                        bad[at] ^= 1 << rng.below(8);
                    }
                }
                let (here, there) = (sa.receive_here(ifp, &bad), sa.receive_there(&bad));
                assert!(here == there, "{bad:x?}");
                dropped += u32::from(there.0.is_none());
            }
            assert!(compressed > 100 && wrong > 5 && dropped > 20);
            let [here, there] = sa.state();
            assert_eq!(here, there);
            sa.end();
        }
    }
}
/* </TESTS> */

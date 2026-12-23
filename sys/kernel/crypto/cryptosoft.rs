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
 * The author of this code is Angelos D. Keromytis (angelos@cis.upenn.edu)
 *
 * This code was written by Angelos D. Keromytis in Athens, Greece, in
 * February 2000. Network Security Technologies Inc. (NSTI) kindly
 * supported the development of this code.
 *
 * Copyright (c) 2000 Angelos D. Keromytis
 *
 * Permission to use, copy, and modify this software with or without fee
 * is hereby granted, provided that this entire notice is included in
 * all source code copies of any software which is or includes a copy or
 * modification of this software.
 *
 * THIS SOFTWARE IS BEING PROVIDED "AS IS", WITHOUT ANY EXPRESS OR
 * IMPLIED WARRANTY. IN PARTICULAR, NONE OF THE AUTHORS MAKES ANY
 * REPRESENTATION OR WARRANTY OF ANY KIND CONCERNING THE
 * MERCHANTABILITY OF THIS SOFTWARE OR ITS FITNESS FOR ANY PARTICULAR
 * PURPOSE.
 */

/*
 * The author of this code is Angelos D. Keromytis (angelos@cis.upenn.edu)
 *
 * This code was written by Angelos D. Keromytis in Athens, Greece, in
 * February 2000. Network Security Technologies Inc. (NSTI) kindly
 * supported the development of this code.
 *
 * Copyright (c) 2000, 2001 Angelos D. Keromytis
 *
 * Permission to use, copy, and modify this software with or without fee
 * is hereby granted, provided that this entire notice is included in
 * all source code copies of any software which is or includes a copy or
 * modification of this software.
 *
 * THIS SOFTWARE IS BEING PROVIDED "AS IS", WITHOUT ANY EXPRESS OR
 * IMPLIED WARRANTY. IN PARTICULAR, NONE OF THE AUTHORS MAKES ANY
 * REPRESENTATION OR WARRANTY OF ANY KIND CONCERNING THE
 * MERCHANTABILITY OF THIS SOFTWARE OR ITS FITNESS FOR ANY PARTICULAR
 * PURPOSE.
 */
/* </LICENSES> */

/* <CODE> */
//! The software crypto driver: sessions made of one entry per algorithm ([`SwcrData`]), and the
//! processing of a request by running its descriptors against them: ciphers
//! ([`swcr_encdec`]), keyed-hash authenticators ([`swcr_authcompute`]), the combined
//! encrypt-and-authenticate transforms, AES-GCM and ChaCha20-Poly1305 ([`swcr_authenc`]), and
//! compression ([`swcr_compdec`]).
//!
//! Upstream: sys/crypto/cryptosoft.h @ 3ce1f3f79392, sys/crypto/cryptosoft.c @ 3ce1f3f79392
//! LZ: sys/crypto/cryptosoft.rs@e8249449d905
//!
//! ## Redesign
//! - The driver is a static, [`SWCR`], whose session table is a [`Guarded`] cell of the kernel
//!   lock (LZ: a `Vec` in a `StaticCell` that `with_sessions` opened with `unsafe`), opened
//!   with the witness crypto(9) calls its drivers with.
//! - A session is one `M_CRYPTO_DATA` array of its entries in the order of its algorithms (the
//!   C: a list, one `malloc(9)` an entry), and a context a block of its own, as the C's.
//!   Dropping a session is `swcr_freesession`: each context zeroes itself before its memory
//!   goes back, and a session half made when a step fails is freed the same way.
//! - `SWCR_UN` is [`SwcrUn`], whose authenticators are two variants: an HMAC has both its
//!   states and a combined mode's MAC one, so the C's `sw_ictx == 0` and `sw_octx == NULL`
//!   tests have nothing to test. `sw_klen` and `sw_size` go: nothing reads the first, and the
//!   second carried `swcr_compdec`'s result, which it returns.
//! - `swcr_encdec` runs one loop over the runs of whole blocks of an mbuf or of a segment,
//!   and one block routine from all of the C's four copies of it; a block that lies in two of
//!   them is copied out and back.
//! - The IV, the block copied out of the buffer, the padded HMAC key and the digest are each a
//!   [`Scratch`], and a packet's copy of an authenticator's context drops wiped, on every way
//!   out (the C wipes none of them, LZ on the last one only). CBC decryption's copy of the
//!   ciphertext block, which is public, is a plain array.
//! - N8.1b: a packet's context is started by its row and then made a copy of the session's
//!   where it lies ([`AuthCtx::copy_from`]), the outer one in the place of the inner one that
//!   `finalize` wiped, as the C's two `bcopy`s. A `clone`, as it was, builds the copy, keyed,
//!   in a frame of its own and moves it out.
//!
//! ## Deviations
//! - The header and the file share this module.
//! - A read-only mbuf (a cluster other mbufs share) gets storage of its own before its data is
//!   ciphered in place; the C writes the shared bytes (`docs/OPENBSD_BUGS.md` row 493). No
//!   cluster to be had for it is `ENOBUFS`.
//! - A packet's copy of an authenticator's context, made in its own variable as the C's `bcopy`
//!   into a `union authctx`, wipes itself on every path; the C's is wiped by its `Final` alone.
//! - The `m_copyback` of a block, of the IV and of the authentication tag report their error
//!   where the C ignores it.
//! - `swcr_newsession` does not modify the caller's key: the C XORs `cri_key` with the pads in
//!   place and back; here the padded key is built in a local. A key longer than the hash's
//!   block, whose pad length the C computes as a negative number, is `EINVAL` (row 492), as
//!   are a length longer than the key lent and a GMAC or ChaCha20-Poly1305 key of a bad size
//!   (the C's `Setkey`s are `void`).
//! - A negative `crd_len`, `CRYPTO_F_*` flags that disagree with the buffer lent, a missing or
//!   short place for the MAC of a uio, and data for AES-GMAC, whose cipher is `NULL` in the C,
//!   are `EINVAL`.
//! - `swcr_freesession` refuses the session number `swcr_sesnum`, which the C reads past the
//!   table (row 494).
//! - With ESN every byte of a combined mode's additional data is hashed. The C's first block
//!   takes eight bytes of the packet, and its loop then goes on sixteen further: the eight in
//!   between are left out. AES-GCM's and ChaCha20-Poly1305's data ends before them; AES-GMAC's
//!   does not, and the first four bytes of an ESP payload were anybody's to change (row 759,
//!   decision 67). So a system on OpenBSD's software driver and this one refuse each other's
//!   packets of an SA with AES-GMAC and extended sequence numbers, and of no other. OpenBSD's
//!   AES-NI driver hashes every byte (`aesni.c:509-535`), so with it the two now agree.
//! - The `hmac_ipad_buffer` and `hmac_opad_buffer` tables are arrays of the pad byte, and
//!   `swcr_id`, which only `swcr_init` uses, a local of it.

use core::cmp::min;
use core::ops::{Deref, DerefMut};

use hal::mem::explicit_bzero;
use hal::mem::malloc::{M_NOWAIT, MArray, MBox};
use hal::random::arc4random_buf;
use hal::sync::klock::KernelWitness;
use hal::sync::rwlock::Guarded;

use sysdefs::base::errno::Errno;

use crate::assert::kpanic;
use crate::crypto::criov::{Ciov, cuio_apply, cuio_copyback, cuio_copydata, cuio_getptr};
use crate::crypto::crypto::{crypto_get_driverid, crypto_register};
use crate::crypto::cryptodev::{
    AALG_MAX_RESULT_LEN, CRD_F_COMP, CRD_F_ENCRYPT, CRD_F_ESN, CRD_F_IV_EXPLICIT, CRD_F_IV_PRESENT,
    CRYPTO_3DES_CBC, CRYPTO_AES_128_GMAC, CRYPTO_AES_192_GMAC, CRYPTO_AES_256_GMAC, CRYPTO_AES_CBC,
    CRYPTO_AES_CTR, CRYPTO_AES_GCM_16, CRYPTO_AES_GMAC, CRYPTO_AES_XTS, CRYPTO_ALG_FLAG_SUPPORTED,
    CRYPTO_ALGORITHM_MAX, CRYPTO_BLF_CBC, CRYPTO_CAST_CBC, CRYPTO_CHACHA20_POLY1305,
    CRYPTO_CHACHA20_POLY1305_MAC, CRYPTO_DEFLATE_COMP, CRYPTO_ESN, CRYPTO_F_IMBUF, CRYPTO_MD5_HMAC,
    CRYPTO_NULL, CRYPTO_RIPEMD160_HMAC, CRYPTO_SHA1_HMAC, CRYPTO_SHA2_256_HMAC,
    CRYPTO_SHA2_384_HMAC, CRYPTO_SHA2_512_HMAC, CRYPTO_SW_SESSIONS, CRYPTOCAP_F_SOFTWARE, CrpData,
    CryptoBuf, CryptoDriver, Cryptodesc, Cryptoini, Cryptop, EALG_MAX_BLOCK_LEN, HMAC_IPAD_VAL,
    HMAC_MAX_BLOCK_LEN, HMAC_OPAD_VAL, M_CRYPTO_DATA,
};
use crate::crypto::xform::{
    AuthCtx, AuthHash, CompAlgo, EncXform, Kschedule, XFORM_IVSIZE, auth_hash_chacha20_poly1305,
    auth_hash_gmac_aes_128, auth_hash_gmac_aes_192, auth_hash_gmac_aes_256, auth_hash_hmac_md5_96,
    auth_hash_hmac_ripemd_160_96, auth_hash_hmac_sha1_96, auth_hash_hmac_sha2_256_128,
    auth_hash_hmac_sha2_384_192, auth_hash_hmac_sha2_512_256, comp_algo_deflate, enc_xform_3des,
    enc_xform_aes, enc_xform_aes_ctr, enc_xform_aes_gcm, enc_xform_aes_gmac, enc_xform_aes_xts,
    enc_xform_blf, enc_xform_cast5, enc_xform_chacha20_poly1305, enc_xform_null,
};
use crate::net::mbuf::{MAXMCLBYTES, Mbuf, m_adj, m_apply, m_copyback, m_copydata, m_getptr_mut};

/// `hmac_ipad_buffer`.
const HMAC_IPAD_BUFFER: [u8; HMAC_MAX_BLOCK_LEN] = [HMAC_IPAD_VAL; HMAC_MAX_BLOCK_LEN];
/// `hmac_opad_buffer`.
const HMAC_OPAD_BUFFER: [u8; HMAC_MAX_BLOCK_LEN] = [HMAC_OPAD_VAL; HMAC_MAX_BLOCK_LEN];

/// `SWCR_UN`: the algorithm-specific part of a software session entry.
pub enum SwcrUn {
    /// An algorithm with nothing to keep (`CRYPTO_ESN`).
    None,
    /// `SWCR_ENC`: a cipher.
    Enc {
        /// `SW_kschedule`: the key schedule.
        kschedule: Kschedule,
        /// `SW_exf`.
        exf: &'static EncXform,
    },
    /// `SWCR_AUTH` of an HMAC.
    Hmac {
        /// `SW_ictx`: the inner hash state after the key.
        ictx: MBox<AuthCtx>,
        /// `SW_octx`: the outer one.
        octx: MBox<AuthCtx>,
        /// `SW_axf`.
        axf: &'static AuthHash,
    },
    /// `SWCR_AUTH` of a combined mode's authenticator.
    Mac {
        /// `SW_ictx`: the state after the key.
        ictx: MBox<AuthCtx>,
        /// `SW_axf`.
        axf: &'static AuthHash,
    },
    /// `SWCR_COMP`: a compressor.
    Comp {
        /// `SW_cxf`.
        cxf: &'static CompAlgo,
    },
}

/// `struct swcr_data`: software session entry.
pub struct SwcrData {
    /// `sw_alg`: algorithm.
    pub sw_alg: i32,
    /// `SWCR_UN`.
    pub un: SwcrUn,
}

/// `struct swcr_list`: the entries of one session, in the order of its algorithms.
type SwcrList = MArray<SwcrData>;

/// The software crypto driver.
struct Swcr {
    /// `swcr_sessions`: the sessions by number, its length `swcr_sesnum`; entry 0 is never
    /// used and `None` is a free one. `None` until the first session.
    sessions: Guarded<Option<MArray<Option<SwcrList>>>>,
}

/// `N` bytes of a function's stack that may hold a key or a packet's data: wiped when they go.
struct Scratch<const N: usize>([u8; N]);

impl<const N: usize> Scratch<N> {
    const fn new() -> Self {
        Self([0; N])
    }
}

impl<const N: usize> Deref for Scratch<N> {
    type Target = [u8; N];

    fn deref(&self) -> &[u8; N] {
        &self.0
    }
}

impl<const N: usize> DerefMut for Scratch<N> {
    fn deref_mut(&mut self) -> &mut [u8; N] {
        &mut self.0
    }
}

impl<const N: usize> Drop for Scratch<N> {
    fn drop(&mut self) {
        explicit_bzero(&mut self.0);
    }
}

/// The software driver, registered by [`swcr_init`].
static SWCR: Swcr = Swcr {
    sessions: Guarded::new_kernel(None),
};

/// `COPYBACK`: writes `data` into the request's buffer at `off`.
fn copyback(buf: &mut CryptoBuf<'_>, off: i32, data: &[u8]) -> Result<(), Errno> {
    match buf {
        CryptoBuf::Mbuf(m) => m_copyback(m, off, data, M_NOWAIT),
        CryptoBuf::Iov(uio) => {
            cuio_copyback(uio, off, data);
            Ok(())
        }
    }
}

/// `COPYDATA`: reads the request's buffer at `off` into `out`.
fn copydata(buf: &CryptoBuf<'_>, off: i32, out: &mut [u8]) {
    match buf {
        CryptoBuf::Mbuf(m) => m_copydata(m, off, out),
        CryptoBuf::Iov(uio) => cuio_copydata(uio, off, out),
    }
}

/// `crd_len` as a count of bytes.
fn crd_len(crd: &Cryptodesc) -> Result<usize, Errno> {
    usize::try_from(crd.crd_len).map_err(|_| Errno::EINVAL)
}

/// The IV of a request, `ivlen` bytes: the descriptor's, a random one, or the buffer's when it
/// decrypts; written into the buffer when it encrypts and the caller has not.
fn swcr_iv(
    crd: &Cryptodesc,
    ivlen: usize,
    buf: &mut CryptoBuf<'_>,
) -> Result<Scratch<EALG_MAX_BLOCK_LEN>, Errno> {
    let mut iv = Scratch::new();
    let explicit = crd.crd_flags & CRD_F_IV_EXPLICIT != 0;

    if explicit {
        iv[..ivlen].copy_from_slice(&crd.crd_iv()[..ivlen]);
    }
    if crd.crd_flags & CRD_F_ENCRYPT != 0 {
        if !explicit {
            arc4random_buf(&mut iv[..ivlen]);
        }
        // Do we need to write the IV
        if crd.crd_flags & CRD_F_IV_PRESENT == 0 {
            copyback(buf, crd.crd_inject, &iv[..ivlen])?;
        }
    } else if !explicit {
        // Get IV off buf
        copydata(buf, crd.crd_inject, &mut iv[..ivlen]);
    }
    Ok(iv)
}

/// What a transform's `reinit` reads of the IV.
fn reinit_iv(iv: &[u8; EALG_MAX_BLOCK_LEN]) -> &[u8; XFORM_IVSIZE] {
    &iv.as_chunks().0[0]
}

/// A cipher at work on a request's data.
struct Cipher<'a> {
    ks: &'a mut Kschedule,
    /// `blks`: the transform's block size.
    blks: usize,
    encrypt: bool,
    /// CBC's previous ciphertext block, the IV before the first; `None` for a transform that
    /// provides a reinit method and handles its IV itself.
    prev: Option<Scratch<EALG_MAX_BLOCK_LEN>>,
}

impl Cipher<'_> {
    /// The actual encryption/decryption of one block, in place.
    #[inline]
    fn block(&mut self, blk: &mut [u8]) {
        let blks = blk.len();
        match (&mut self.prev, self.encrypt) {
            (None, true) => self.ks.encrypt(blk),
            (None, false) => self.ks.decrypt(blk),
            (Some(prev), true) => {
                // XOR with previous block/IV
                for (b, p) in blk.iter_mut().zip(prev.iter()) {
                    *b ^= p;
                }
                self.ks.encrypt(blk);
                // Keep encrypted block for XOR'ing with next block
                prev[..blks].copy_from_slice(blk);
            }
            (Some(prev), false) => {
                // Keep encrypted block for XOR'ing with next block
                let mut next = [0u8; EALG_MAX_BLOCK_LEN];
                next[..blks].copy_from_slice(blk);
                self.ks.decrypt(blk);
                // XOR with previous block/IV
                for (b, p) in blk.iter_mut().zip(prev.iter()) {
                    *b ^= p;
                }
                prev[..blks].copy_from_slice(&next[..blks]);
            }
        }
    }

    /// Every block of `run`.
    fn run(&mut self, run: &mut [u8]) {
        for blk in run.chunks_exact_mut(self.blks) {
            self.block(blk);
        }
    }

    /// The `len` bytes, whole blocks, at `skip` of an mbuf chain.
    fn mbuf(&mut self, m0: &mut Mbuf, skip: i32, len: usize) -> Result<(), Errno> {
        // Find beginning of data
        let (mut m, mut k) = mbuf_at(m0, skip)?;
        let mut i = len;

        while i > 0 {
            let room = m.m_len().get() as usize - k;
            if room == 0 {
                // Skip possibly empty mbufs
                m = m.next_mut().ok_or(Errno::EINVAL)?;
                k = 0;
                continue;
            }
            if room >= self.blks
                && let Some(data) = m.data_mut()
            {
                let n = min(room - room % self.blks, i);
                self.run(&mut data[k..k + n]);
                k += n;
                i -= n;
                continue;
            }

            // There's insufficient data at the end of the mbuf for a block, or the mbuf is
            // read-only: we have to do some copying. `m_copyback` gives a read-only mbuf
            // storage of its own, so its next blocks are run in place.
            let mut blk = Scratch::<EALG_MAX_BLOCK_LEN>::new();
            m_copydata(m, k as i32, &mut blk[..self.blks]);
            self.block(&mut blk.0[..self.blks]);
            m_copyback(m, k as i32, &blk[..self.blks], M_NOWAIT)?;
            i -= self.blks;

            // Advance pointer
            (m, k) = mbuf_at(m, (k + self.blks) as i32)?;
        }
        Ok(())
    }

    /// The `len` bytes, whole blocks, at `skip` of a uio.
    fn iov(&mut self, uio: &mut Ciov<'_>, skip: i32, len: usize) -> Result<(), Errno> {
        // Find beginning of data
        let mut count = skip;
        let (mut ind, k) = cuio_getptr(uio, count).ok_or(Errno::EINVAL)?;
        let mut k = k as usize;
        let mut i = len;

        while i > 0 {
            let room = uio.iov(ind).len() - k;
            if room == 0 {
                // The end of the current iov is aligned with the end of a cipher block.
                ind += 1;
                if ind >= uio.iovcnt() {
                    return Err(Errno::EINVAL);
                }
                k = 0;
                continue;
            }
            if room >= self.blks {
                let n = min(room - room % self.blks, i);
                self.run(&mut uio.iov_mut(ind)[k..k + n]);
                count += n as i32;
                k += n;
                i -= n;
                continue;
            }

            // There's insufficient data at the end: we have to do some copying.
            let mut blk = Scratch::<EALG_MAX_BLOCK_LEN>::new();
            cuio_copydata(uio, count, &mut blk[..self.blks]);
            self.block(&mut blk.0[..self.blks]);
            cuio_copyback(uio, count, &blk[..self.blks]);
            i -= self.blks;

            // Advance pointer
            count += self.blks as i32;
            let (i2, k2) = cuio_getptr(uio, count).ok_or(Errno::EINVAL)?;
            (ind, k) = (i2, k2 as usize);
        }
        Ok(())
    }
}

/// `m_getptr`, `EINVAL` past the chain.
fn mbuf_at(m: &mut Mbuf, loc: i32) -> Result<(&mut Mbuf, usize), Errno> {
    let (m, k) = m_getptr_mut(m, loc).ok_or(Errno::EINVAL)?;
    Ok((m, k as usize))
}

/// `swcr_encdec`: apply a symmetric encryption/decryption algorithm to the `crd_len` bytes
/// from `crd_skip` of the request's buffer.
fn swcr_encdec(crd: &Cryptodesc, sw: &mut SwcrData, buf: &mut CryptoBuf<'_>) -> Result<(), Errno> {
    let SwcrUn::Enc { kschedule: ks, exf } = &mut sw.un else {
        return Err(Errno::EINVAL);
    };
    let blks = usize::from(exf.blocksize);
    let len = crd_len(crd)?;

    // Check for non-padded data
    if len % blks != 0 || matches!(ks, Kschedule::None) {
        return Err(Errno::EINVAL);
    }

    // Initialize the IV
    let iv = swcr_iv(crd, usize::from(exf.ivsize), buf)?;

    // xforms that provide a reinit method perform all IV handling themselves.
    let prev = if exf.has_reinit {
        ks.reinit(reinit_iv(&iv));
        None
    } else {
        Some(iv)
    };
    let mut cipher = Cipher {
        ks,
        blks,
        encrypt: crd.crd_flags & CRD_F_ENCRYPT != 0,
        prev,
    };
    match buf {
        CryptoBuf::Mbuf(m) => cipher.mbuf(m, crd.crd_skip, len),
        CryptoBuf::Iov(uio) => cipher.iov(uio, crd.crd_skip, len),
    }
}

/// Injects the authentication data `mac`: at `inject` of an mbuf chain, in the caller's
/// `crp_mac` for a uio.
fn swcr_inject(d: &mut CrpData<'_>, inject: i32, mac: &[u8]) -> Result<(), Errno> {
    if let CryptoBuf::Mbuf(_) = d.buf {
        return copyback(&mut d.buf, inject, mac);
    }
    let out = d.mac.as_deref_mut().ok_or(Errno::EINVAL)?;
    out.get_mut(..mac.len())
        .ok_or(Errno::EINVAL)?
        .copy_from_slice(mac);
    Ok(())
}

/// `swcr_authcompute`: compute keyed-hash authenticator.
pub fn swcr_authcompute(crd: &Cryptodesc, sw: &SwcrData, d: &mut CrpData<'_>) -> Result<(), Errno> {
    let SwcrUn::Hmac { ictx, octx, axf } = &sw.un else {
        return Err(Errno::EINVAL);
    };
    crd_len(crd)?;
    let mut aalg = Scratch::<AALG_MAX_RESULT_LEN>::new();
    let mut ctx = (axf.ctx)();
    ctx.copy_from(ictx);
    let update = |b: &[u8]| {
        ctx.update(b);
        Ok(())
    };

    match &d.buf {
        CryptoBuf::Mbuf(m) => m_apply(m, crd.crd_skip, crd.crd_len, update)?,
        CryptoBuf::Iov(uio) => cuio_apply(uio, crd.crd_skip, crd.crd_len, update)?,
    }

    if crd.crd_flags & CRD_F_ESN != 0 {
        ctx.update(&crd.crd_esn());
    }

    ctx.finalize(&mut aalg);
    ctx.copy_from(octx);
    ctx.update(&aalg[..usize::from(axf.hashsize)]);
    ctx.finalize(&mut aalg);

    // Inject the authentication data
    swcr_inject(d, crd.crd_inject, &aalg[..usize::from(axf.authsize)])
}

/// `swcr_authenc`: apply a combined encryption-authentication transformation: a cipher
/// descriptor and its authenticator descriptor of `session`.
fn swcr_authenc(crp: &Cryptop, session: &mut [SwcrData], d: &mut CrpData<'_>) -> Result<(), Errno> {
    let mut cipher = None;
    let mut auth = None;

    for crd in crp.desc() {
        let si = swcr_find(session, crd)?;
        match (session[si].sw_alg, &session[si].un) {
            (
                CRYPTO_AES_GCM_16 | CRYPTO_AES_GMAC | CRYPTO_CHACHA20_POLY1305,
                SwcrUn::Enc { exf, .. },
            ) => cipher = Some((crd, si, *exf)),
            (
                CRYPTO_AES_128_GMAC
                | CRYPTO_AES_192_GMAC
                | CRYPTO_AES_256_GMAC
                | CRYPTO_CHACHA20_POLY1305_MAC,
                SwcrUn::Mac { axf, .. },
            ) => auth = Some((crd, si, *axf)),
            _ => return Err(Errno::EINVAL),
        }
    }
    let (Some((crde, swe, exf)), Some((crda, swa, axf))) = (cipher, auth) else {
        return Err(Errno::EINVAL);
    };
    let SwcrUn::Mac { ictx, .. } = &session[swa].un else {
        return Err(Errno::EINVAL);
    };
    let mut ctx = (axf.ctx)();
    ctx.copy_from(ictx);
    let SwcrUn::Enc { kschedule: ks, .. } = &mut session[swe].un else {
        return Err(Errno::EINVAL);
    };
    let encrypt = crde.crd_flags & CRD_F_ENCRYPT != 0;
    let (len_e, len_a) = (crd_len(crde)?, crd_len(crda)?);
    let blksz = usize::from(axf.blocksize);
    let hashsize = usize::from(axf.hashsize);

    // AES-GMAC's cipher has no functions: it authenticates only.
    if len_e > 0 && matches!(ks, Kschedule::None) {
        return Err(Errno::EINVAL);
    }

    // Initialize the IV, and supply MAC with it
    let iv = swcr_iv(crde, usize::from(exf.ivsize), &mut d.buf)?;
    ctx.reinit(reinit_iv(&iv));

    // Supply MAC with AAD
    let mut blk = Scratch::<EALG_MAX_BLOCK_LEN>::new();
    let mut aadlen = len_a as u32;
    let (mut i, mut oskip) = (0, 0);
    // Section 5 of RFC 4106 has the AAD made of {SPI, ESN, SN}, but the packet holds only
    // {SPI, SN}: the first block is put together here from the SPI, the descriptor's ESN and
    // the rest of the header. (RFC 4303, 3.3.2.1, has a plain authenticator hash the ESN after
    // the data instead, which `swcr_authcompute` does.)
    if crda.crd_flags & CRD_F_ESN != 0 {
        aadlen = aadlen.wrapping_add(4);
        // SPI
        copydata(&d.buf, crda.crd_skip, &mut blk[..4]);
        // ESN
        blk[4..8].copy_from_slice(&crda.crd_esn());
        i = 4; // loop below will start with an offset of 4
        oskip = 8; // and its output with one of 8
    }
    while i < len_a {
        let len = min(len_a - i, hashsize - oskip);
        copydata(
            &d.buf,
            crda.crd_skip + i as i32,
            &mut blk[oskip..oskip + len],
        );
        blk[oskip + len..hashsize].fill(0);
        ctx.update(&blk[..hashsize]);
        oskip = 0; // reset initial output offset
        i += len;
    }

    if exf.has_reinit {
        ks.reinit(reinit_iv(&iv));
    }

    // Do encryption/decryption with MAC
    let mut i = 0;
    while i < len_e {
        let len = min(len_e - i, blksz);
        let at = crde.crd_skip + i as i32;
        if len < blksz {
            blk[..blksz].fill(0);
        }
        copydata(&d.buf, at, &mut blk[..len]);
        if encrypt {
            ks.encrypt(&mut blk[..blksz]);
            ctx.update(&blk[..len]);
        } else {
            ctx.update(&blk[..len]);
            ks.decrypt(&mut blk[..blksz]);
        }
        copyback(&mut d.buf, at, &blk[..len])?;
        i += blksz;
    }

    // Do any required special finalization: the length block
    blk[..hashsize].fill(0);
    let len_e = len_e as u32;
    if crda.crd_alg == CRYPTO_CHACHA20_POLY1305_MAC {
        blk[..4].copy_from_slice(&aadlen.to_le_bytes());
        blk[8..12].copy_from_slice(&len_e.to_le_bytes());
    } else {
        blk[4..8].copy_from_slice(&aadlen.wrapping_mul(8).to_be_bytes());
        blk[12..16].copy_from_slice(&len_e.wrapping_mul(8).to_be_bytes());
    }
    ctx.update(&blk[..hashsize]);

    // Finalize MAC, and inject the authentication data
    let mut aalg = Scratch::<AALG_MAX_RESULT_LEN>::new();
    ctx.finalize(&mut aalg);
    swcr_inject(d, crda.crd_inject, &aalg[..usize::from(axf.authsize)])
}

/// `swcr_compdec`: apply a compression/decompression algorithm. The (de)compressed data
/// replaces the `crd_len` bytes at `crd_skip` of the buffer, which is extended or trimmed to
/// fit; the result is its length. Compressed data that is longer than the input, or that saves
/// less than the caller asked for (`crd_save`), is not written back (the caller sees the length
/// and keeps the original).
fn swcr_compdec(crd: &Cryptodesc, cxf: &CompAlgo, buf: &mut CryptoBuf<'_>) -> Result<usize, Errno> {
    let len = crd_len(crd)?;
    let comp = crd.crd_flags & CRD_F_COMP != 0;

    // We must handle the whole buffer of data in one time then if there is not all the data
    // in the mbuf, we must copy in a buffer.
    let mut data = MArray::new(M_CRYPTO_DATA, M_NOWAIT, len, |_| 0u8).ok_or(Errno::EINVAL)?;
    copydata(buf, crd.crd_skip, &mut data);
    let out = if comp {
        (cxf.compress)(&data)
    } else {
        (cxf.decompress)(&data)
    };
    drop(data);
    let out = out.map_err(|_| Errno::EINVAL)?;
    if out.is_empty() {
        return Err(Errno::EINVAL);
    }
    let result = out.len();

    if comp {
        // Check the compressed size when doing compression
        if result + usize::from(crd.crd_save) > len {
            // Compression was useless, we lost time
            return Ok(result);
        }
    } else if matches!(buf, CryptoBuf::Mbuf(_)) && result > MAXMCLBYTES {
        // Decompressed IP packet must fit into mbuf cluster.
        return Err(Errno::EMSGSIZE);
    }

    // Copy back the (de)compressed data. m_copyback is extending the mbuf as necessary.
    copyback(buf, crd.crd_skip, &out)?;
    if result < len {
        match buf {
            CryptoBuf::Mbuf(m) => m_adj(m, result as i32 - crd.crd_len),
            CryptoBuf::Iov(uio) => swcr_trim(uio, len - result),
        }
    }
    Ok(result)
}

/// Takes the last `adj` bytes off a uio, and the segments they empty.
fn swcr_trim(uio: &mut Ciov<'_>, mut adj: usize) {
    for ind in (0..uio.iovcnt()).rev() {
        let len = uio.iov(ind).len();
        if adj < len {
            uio.truncate(ind, len - adj);
            return;
        }
        adj -= len;
    }
}

/// `swcr_newsession`'s `enccommon`: a cipher's schedule from the key of `cri`.
fn swcr_enc(cri: &Cryptoini<'_>, exf: &'static EncXform) -> Result<SwcrUn, Errno> {
    let key = swcr_key(cri)?;
    let mut kschedule = (exf.schedule)().ok_or(Errno::EINVAL)?;
    kschedule.setkey(key).map_err(|_| Errno::EINVAL)?;
    Ok(SwcrUn::Enc { kschedule, exf })
}

/// `swcr_newsession`'s `authcommon`: the inner and outer states of an HMAC, the key XORed with
/// the pads and padded to the block size.
fn swcr_hmac(cri: &Cryptoini<'_>, axf: &'static AuthHash) -> Result<SwcrUn, Errno> {
    let key = swcr_key(cri)?;
    let rest = usize::from(axf.blocksize)
        .checked_sub(key.len())
        .ok_or(Errno::EINVAL)?;
    let state = |val: u8, buffer: &[u8; HMAC_MAX_BLOCK_LEN]| {
        let mut pad = Scratch::<HMAC_MAX_BLOCK_LEN>::new();
        let mut ctx = swcr_ctx(axf)?;
        for (p, k) in pad.iter_mut().zip(key) {
            *p = k ^ val;
        }
        ctx.update(&pad[..key.len()]);
        ctx.update(&buffer[..rest]);
        Ok::<_, Errno>(ctx)
    };
    Ok(SwcrUn::Hmac {
        ictx: state(HMAC_IPAD_VAL, &HMAC_IPAD_BUFFER)?,
        octx: state(HMAC_OPAD_VAL, &HMAC_OPAD_BUFFER)?,
        axf,
    })
}

/// `swcr_newsession`'s `authenccommon`: the state of a combined-mode authenticator, keyed.
fn swcr_mac(cri: &Cryptoini<'_>, axf: &'static AuthHash) -> Result<SwcrUn, Errno> {
    let key = swcr_key(cri)?;
    let mut ictx = swcr_ctx(axf)?;
    ictx.setkey(key).map_err(|_| Errno::EINVAL)?;
    Ok(SwcrUn::Mac { ictx, axf })
}

/// A context of `axf`, initialised (`Init`), in memory of its own.
fn swcr_ctx(axf: &AuthHash) -> Result<MBox<AuthCtx>, Errno> {
    MBox::new(M_CRYPTO_DATA, M_NOWAIT, (axf.ctx)()).ok_or(Errno::ENOBUFS)
}

/// The `cri_klen` bits of `cri_key`.
fn swcr_key<'k>(cri: &Cryptoini<'k>) -> Result<&'k [u8], Errno> {
    let klen = usize::try_from(cri.cri_klen / 8).map_err(|_| Errno::EINVAL)?;
    cri.cri_key.get(..klen).ok_or(Errno::EINVAL)
}

/// The algorithm-specific part of the entry of `cri` in a new session.
fn swcr_un(cri: &Cryptoini<'_>) -> Result<SwcrUn, Errno> {
    match cri.cri_alg {
        CRYPTO_3DES_CBC => swcr_enc(cri, &enc_xform_3des),
        CRYPTO_BLF_CBC => swcr_enc(cri, &enc_xform_blf),
        CRYPTO_CAST_CBC => swcr_enc(cri, &enc_xform_cast5),
        CRYPTO_AES_CBC => swcr_enc(cri, &enc_xform_aes),
        CRYPTO_AES_CTR => swcr_enc(cri, &enc_xform_aes_ctr),
        CRYPTO_AES_XTS => swcr_enc(cri, &enc_xform_aes_xts),
        CRYPTO_AES_GCM_16 => swcr_enc(cri, &enc_xform_aes_gcm),
        CRYPTO_AES_GMAC => Ok(SwcrUn::Enc {
            kschedule: Kschedule::None,
            exf: &enc_xform_aes_gmac,
        }),
        CRYPTO_CHACHA20_POLY1305 => swcr_enc(cri, &enc_xform_chacha20_poly1305),
        CRYPTO_NULL => swcr_enc(cri, &enc_xform_null),

        CRYPTO_MD5_HMAC => swcr_hmac(cri, &auth_hash_hmac_md5_96),
        CRYPTO_SHA1_HMAC => swcr_hmac(cri, &auth_hash_hmac_sha1_96),
        CRYPTO_RIPEMD160_HMAC => swcr_hmac(cri, &auth_hash_hmac_ripemd_160_96),
        CRYPTO_SHA2_256_HMAC => swcr_hmac(cri, &auth_hash_hmac_sha2_256_128),
        CRYPTO_SHA2_384_HMAC => swcr_hmac(cri, &auth_hash_hmac_sha2_384_192),
        CRYPTO_SHA2_512_HMAC => swcr_hmac(cri, &auth_hash_hmac_sha2_512_256),

        CRYPTO_AES_128_GMAC => swcr_mac(cri, &auth_hash_gmac_aes_128),
        CRYPTO_AES_192_GMAC => swcr_mac(cri, &auth_hash_gmac_aes_192),
        CRYPTO_AES_256_GMAC => swcr_mac(cri, &auth_hash_gmac_aes_256),
        CRYPTO_CHACHA20_POLY1305_MAC => swcr_mac(cri, &auth_hash_chacha20_poly1305),

        CRYPTO_DEFLATE_COMP => Ok(SwcrUn::Comp {
            cxf: &comp_algo_deflate,
        }),
        // nothing to do
        CRYPTO_ESN => Ok(SwcrUn::None),
        _ => Err(Errno::EINVAL),
    }
}

/// The session's entry of the descriptor's algorithm. Two instances of one algorithm in a
/// session cannot be told apart: the first is used, as in the C.
fn swcr_find(session: &[SwcrData], crd: &Cryptodesc) -> Result<usize, Errno> {
    session
        .iter()
        .position(|sw| sw.sw_alg == crd.crd_alg)
        .ok_or(Errno::EINVAL)
}

impl CryptoDriver for Swcr {
    /// `swcr_newsession`: generate a new software session.
    fn newsession(
        &self,
        w: &mut KernelWitness,
        _hid: u32,
        cri: &[Cryptoini<'_>],
    ) -> Result<u32, Errno> {
        if cri.is_empty() {
            return Err(Errno::EINVAL);
        }

        let table = self.sessions.get_mut(w);
        let old = table.as_deref_mut().unwrap_or_default();
        let free = old.iter().skip(1).position(Option::is_none);
        let i = match free {
            Some(n) => n + 1,
            None => {
                // We leave swcr_sessions[0] empty
                let (first, newnum) = match old.len() {
                    0 => (1, CRYPTO_SW_SESSIONS),
                    n => (n, 2 * n),
                };
                // Copy existing sessions
                let grown = MArray::new(M_CRYPTO_DATA, M_NOWAIT, newnum, |n| {
                    old.get_mut(n).and_then(Option::take)
                })
                .ok_or(Errno::ENOBUFS)?;
                *table = Some(grown);
                first
            }
        };

        let mut list: SwcrList = MArray::new(M_CRYPTO_DATA, M_NOWAIT, cri.len(), |_| SwcrData {
            sw_alg: 0,
            un: SwcrUn::None,
        })
        .ok_or(Errno::ENOBUFS)?;
        for (sw, c) in list.iter_mut().zip(cri) {
            *sw = SwcrData {
                sw_alg: c.cri_alg,
                un: swcr_un(c)?,
            };
        }

        let slot = table.as_deref_mut().and_then(|t| t.get_mut(i));
        *slot.ok_or(Errno::ENOBUFS)? = Some(list);
        u32::try_from(i).map_err(|_| Errno::ENOBUFS)
    }

    /// `swcr_process`: process a software request.
    fn process(
        &self,
        w: &mut KernelWitness,
        crp: &mut Cryptop,
        d: &mut CrpData<'_>,
    ) -> Result<(), Errno> {
        // The buffer lent is the one the flags say.
        if (crp.crp_flags & CRYPTO_F_IMBUF != 0) != matches!(d.buf, CryptoBuf::Mbuf(_)) {
            return Err(Errno::EINVAL);
        }

        // Entry 0 is never used.
        let session = self
            .sessions
            .get_mut(w)
            .as_deref_mut()
            .and_then(|t| t.get_mut(sid_lid(crp.crp_sid)))
            .and_then(Option::as_mut)
            .ok_or(Errno::ENOENT)?;

        // Go through crypto descriptors, processing as we go
        let mut olen = None;
        for crd in crp.desc() {
            let si = swcr_find(session, crd)?;
            let sw = &mut session[si];

            match sw.sw_alg {
                CRYPTO_NULL => {}
                // CRYPTO_AES_CBC is CRYPTO_RIJNDAEL128_CBC too.
                CRYPTO_3DES_CBC | CRYPTO_BLF_CBC | CRYPTO_CAST_CBC | CRYPTO_AES_CBC
                | CRYPTO_AES_CTR | CRYPTO_AES_XTS => swcr_encdec(crd, sw, &mut d.buf)?,
                CRYPTO_MD5_HMAC
                | CRYPTO_SHA1_HMAC
                | CRYPTO_RIPEMD160_HMAC
                | CRYPTO_SHA2_256_HMAC
                | CRYPTO_SHA2_384_HMAC
                | CRYPTO_SHA2_512_HMAC => swcr_authcompute(crd, sw, d)?,

                // One call does the whole request.
                CRYPTO_AES_GCM_16
                | CRYPTO_AES_GMAC
                | CRYPTO_AES_128_GMAC
                | CRYPTO_AES_192_GMAC
                | CRYPTO_AES_256_GMAC
                | CRYPTO_CHACHA20_POLY1305
                | CRYPTO_CHACHA20_POLY1305_MAC => return swcr_authenc(crp, session, d),

                CRYPTO_DEFLATE_COMP => {
                    let SwcrUn::Comp { cxf } = sw.un else {
                        return Err(Errno::EINVAL);
                    };
                    olen = Some(swcr_compdec(crd, cxf, &mut d.buf)?);
                }

                // Unknown/unsupported algorithm
                _ => return Err(Errno::EINVAL),
            }
        }
        if let Some(olen) = olen {
            crp.crp_olen = olen as i32;
        }
        Ok(())
    }

    /// `swcr_freesession`: free a session; its contexts are zeroed as they go.
    fn freesession(&self, w: &mut KernelWitness, sid: u64) -> Result<(), Errno> {
        self.sessions
            .get_mut(w)
            .as_deref_mut()
            .and_then(|t| t.get_mut(sid_lid(sid)))
            .and_then(Option::take)
            .map(drop)
            .ok_or(Errno::EINVAL)
    }
}

/// The session number of a session id, its low word.
fn sid_lid(sid: u64) -> usize {
    (sid & 0xffff_ffff) as usize
}

/// `swcr_init`: initialize the driver, called from the kernel main() with the kernel lock.
pub fn swcr_init() {
    let Ok(id) = crypto_get_driverid(CRYPTOCAP_F_SOFTWARE) else {
        // This should never happen
        kpanic(format_args!("Software crypto device cannot initialize!"));
    };

    let mut algs = [0; CRYPTO_ALGORITHM_MAX + 1];
    for alg in [
        CRYPTO_3DES_CBC,
        CRYPTO_BLF_CBC,
        CRYPTO_CAST_CBC,
        CRYPTO_MD5_HMAC,
        CRYPTO_SHA1_HMAC,
        CRYPTO_RIPEMD160_HMAC,
        CRYPTO_AES_CBC,
        CRYPTO_AES_CTR,
        CRYPTO_AES_XTS,
        CRYPTO_AES_GCM_16,
        CRYPTO_AES_GMAC,
        CRYPTO_DEFLATE_COMP,
        CRYPTO_NULL,
        CRYPTO_SHA2_256_HMAC,
        CRYPTO_SHA2_384_HMAC,
        CRYPTO_SHA2_512_HMAC,
        CRYPTO_AES_128_GMAC,
        CRYPTO_AES_192_GMAC,
        CRYPTO_AES_256_GMAC,
        CRYPTO_CHACHA20_POLY1305,
        CRYPTO_CHACHA20_POLY1305_MAC,
        CRYPTO_ESN,
    ] {
        algs[alg as usize] = CRYPTO_ALG_FLAG_SUPPORTED;
    }
    if crypto_register(id, &algs, &SWCR).is_err() {
        // The id is the one just given.
        kpanic(format_args!("Software crypto device cannot register!"));
    }
}

/// The sessions forgotten, never freed (`crypto_test_reset`).
#[cfg(any(test, feature = "doubles"))]
pub(super) fn swcr_test_reset(w: &mut KernelWitness) {
    core::mem::forget(SWCR.sessions.get_mut(w).take());
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Tests of the software crypto driver through the framework (`crypto_newsession` and
    // `crypto_invoke`) with known answers: AES-CBC (NIST SP 800-38A), AES-CTR (RFC 3686), AES-XTS
    // (IEEE 1619), the HMACs, AES-GCM (the GCM specification's test case 4 in the layout of an ESP
    // packet), ChaCha20-Poly1305 (RFC 8439 section 2.8.2), 3DES, Blowfish and CAST-128 in CBC
    // mode (`openssl enc`), over buffers that are one iovec, several iovecs and chains of mbufs
    // with blocks straddling the segments. OpenBSD's regress tables (`aesctr`, `aesxts`, `gmac`,
    // `chachapoly`) run whole, both ways.

    use std::boxed::Box;
    use std::sync::MutexGuard;
    use std::vec::Vec;
    use std::{format, vec};

    use ::crypto::aead::chachapoly_vectors::CHACHAPOLY_VECTORS;
    use ::crypto::base::testutil::{XorShift, hex};
    use ::crypto::cipher::aesctr_vectors::AESCTR_VECTORS;
    use ::crypto::cipher::aesxts_vectors::AESXTS_VECTORS;
    use ::crypto::mac::gmac_vectors::GMAC_VECTORS;
    use hal::sync::klock;

    use super::*;
    use crate::crypto::crypto::{
        crypto_freereq, crypto_freesession, crypto_getreq, crypto_invoke, crypto_newsession,
        crypto_test_reset,
    };
    use crate::crypto::cryptodev::{CRYPTO_F_IOV, CrpKey};
    use crate::net::mbuf::{
        M_COPYALL, M_DONTWAIT, MT_DATA, MbufBox, m_copym, m_get, m_gethdr, m_trailingspace,
        mclgetl, tests::setup as mbuf_setup,
    };
    use crate::testutil::{crypto_serial, malloc_out};

    /// The mbufs' memory and the crypto tests' turn, with the kernel lock held.
    struct Turn {
        _crypto: MutexGuard<'static, ()>,
        _memory: MutexGuard<'static, ()>,
    }

    impl Drop for Turn {
        fn drop(&mut self) {
            klock::kernel_unlock();
        }
    }

    /// The framework's state is global: one test at a time, each from an empty driver table with
    /// the software driver registered.
    fn fw() -> Turn {
        let memory = mbuf_setup();
        let crypto = crypto_serial();
        crypto_test_reset();
        klock::kernel_lock();
        swcr_init();
        Turn {
            _crypto: crypto,
            _memory: memory,
        }
    }

    /// `swcr_sesnum`.
    fn swcr_sesnum() -> usize {
        SWCR.sessions
            .get(&klock::witness())
            .as_deref()
            .map_or(0, <[_]>::len)
    }

    fn ini(alg: i32, key: &[u8]) -> Cryptoini<'_> {
        Cryptoini::new(alg, key.len() as i32 * 8, key)
    }

    fn desc(alg: i32, skip: i32, len: i32, inject: i32, flags: i32) -> Cryptodesc {
        let mut d = Cryptodesc::EMPTY;
        d.crd_skip = skip;
        d.crd_len = len;
        d.crd_inject = inject;
        d.crd_flags = flags;
        d.crd_alg = alg;
        d
    }

    fn with_iv(mut d: Cryptodesc, iv: &[u8]) -> Cryptodesc {
        d.crd_iv_mut()[..iv.len()].copy_from_slice(iv);
        d
    }

    /// `buf` split into segments of the given lengths, which cover it.
    fn split<'b>(mut buf: &'b mut [u8], cuts: &[usize]) -> Vec<&'b mut [u8]> {
        let mut segs = Vec::new();
        for &c in cuts {
            let (seg, rest) = buf.split_at_mut(c);
            segs.push(seg);
            buf = rest;
        }
        assert!(buf.is_empty(), "the cuts cover the buffer");
        segs
    }

    /// Runs the request `descs` over `buf`, with `flags`.
    fn run<'a>(
        sid: u64,
        buf: CryptoBuf<'a>,
        flags: i32,
        descs: &[Cryptodesc],
        mac: Option<&'a mut [u8]>,
    ) -> Result<i32, Errno> {
        let mut crp = crypto_getreq(descs.len() as i32).unwrap();
        crp.desc_mut().copy_from_slice(descs);
        crp.crp_sid = sid;
        crp.crp_flags = flags;
        let keys = [&[][..]; 2];
        let r = crypto_invoke(&mut crp, &mut CrpData { buf, mac, keys }).map(|()| crp.crp_olen);
        crypto_freereq(Some(crp));
        r
    }

    /// Runs the request over `buf` split into iovecs of the given lengths.
    fn run_iov(
        sid: u64,
        buf: &mut [u8],
        cuts: &[usize],
        descs: &[Cryptodesc],
        mac: Option<&mut [u8]>,
    ) -> Result<(), Errno> {
        let mut segs = split(buf, cuts);
        let uio = CryptoBuf::Iov(Ciov::new(&mut segs));
        run(sid, uio, CRYPTO_F_IOV, descs, mac).map(drop)
    }

    /// An mbuf chain with `data` split over segments of the given lengths (and room to grow).
    fn chain(data: &[u8], cuts: &[usize]) -> MbufBox {
        let mut next: Option<MbufBox> = None;
        let mut end = data.len();
        for (i, &c) in cuts.iter().enumerate().rev() {
            let mut m = if i == 0 {
                m_gethdr(M_DONTWAIT, MT_DATA).unwrap()
            } else {
                m_get(M_DONTWAIT, MT_DATA).unwrap()
            };
            if c > m_trailingspace(&m) as usize {
                assert!(mclgetl(&mut m, M_DONTWAIT, c as u32));
            }
            m.m_len().set(c as u32);
            m.data_mut().unwrap().copy_from_slice(&data[end - c..end]);
            end -= c;
            if let Some(n) = next.take() {
                drop(m.m_next.set(n));
            }
            next = Some(m);
        }
        assert_eq!(end, 0, "the cuts cover the data");
        let m = next.unwrap();
        m.m_pkthdr().len.set(data.len() as i32);
        m
    }

    fn chain_bytes(m: &Mbuf) -> Vec<u8> {
        let mut v = Vec::new();
        let mut p = Some(m);
        while let Some(x) = p {
            v.extend_from_slice(x.data());
            p = x.m_next().get();
        }
        v
    }

    /// Runs the request over the mbuf chain `m`; `crp_olen`.
    fn run_mbuf(sid: u64, m: &mut Mbuf, descs: &[Cryptodesc]) -> Result<i32, Errno> {
        run(sid, CryptoBuf::Mbuf(m), CRYPTO_F_IMBUF, descs, None)
    }

    fn pt48() -> Vec<u8> {
        (0..48).map(|i| ((i * 7 + 3) % 256) as u8).collect()
    }

    const ENC_EXPLICIT: i32 = CRD_F_ENCRYPT | CRD_F_IV_EXPLICIT | CRD_F_IV_PRESENT;
    const DEC_EXPLICIT: i32 = CRD_F_IV_EXPLICIT;

    /// CBC known answers: `(algorithm, key, ciphertext of pt48 under IV 00..)`.
    fn cbc_cases() -> Vec<(i32, Vec<u8>, usize, Vec<u8>)> {
        let k16: Vec<u8> = (0..16).map(|i| ((i * 3 + 1) % 256) as u8).collect();
        let aes = |n: usize| -> Vec<u8> { (0..n).map(|i| ((i * 11 + 2) % 256) as u8).collect() };
        vec![
            (
                CRYPTO_3DES_CBC,
                hex("0123456789abcdef23456789abcdef01456789abcdef0123"),
                8,
                hex(
                    "c1397d01f9d38a1c41b1b50eee2fba9b723441959e72ad963bf9e2da15a5038f8ad1a388f5275b36d17c8ee71c8bac06",
                ),
            ),
            (
                CRYPTO_BLF_CBC,
                k16.clone(),
                8,
                hex(
                    "22b7a722c76dcffdc66dbfd14485b0a1e1057ffa301f38d94236fdf655bf70a417e675cfd291cde2f254b88d5fa46d81",
                ),
            ),
            (
                CRYPTO_CAST_CBC,
                k16,
                8,
                hex(
                    "9dc49d75637f30360174714cfae00e0337e008494367c6702b2df927950d05ba627abb6297818c3051746f0f68c4c3ec",
                ),
            ),
            (
                CRYPTO_AES_CBC,
                aes(16),
                16,
                hex(
                    "399373ba48aa7aad4eef24f0fa0695894e7eefaa20301c0554766e08ce2c5df58c335a96b08765f39303d49ae70aac7b",
                ),
            ),
            (
                CRYPTO_AES_CBC,
                aes(24),
                16,
                hex(
                    "29481826e36ac4c5173b0ddfe1dde381dfdac2ace9f9603903445a2731466063431c4a852c2d64d47f9efc5b5f5ab5e5",
                ),
            ),
            (
                CRYPTO_AES_CBC,
                aes(32),
                16,
                hex(
                    "e9e2eb941a89270076e2dba770763c262a89e5c16cffa117ff754e0523da217efe6c3a49d188fdfa75716e01be75e537",
                ),
            ),
        ]
    }

    #[test]
    fn cbc_ciphers_over_one_and_several_iovecs() {
        let _g = fw();
        for (alg, key, ivlen, want) in cbc_cases() {
            let c = ini(alg, &key);
            let sid = crypto_newsession(&[c], 0).unwrap();
            let iv: Vec<u8> = (0..ivlen as u8).collect();
            let enc = with_iv(desc(alg, 0, 48, 0, ENC_EXPLICIT), &iv);
            let dec = with_iv(desc(alg, 0, 48, 0, DEC_EXPLICIT), &iv);

            // Odd cuts put blocks across the iovecs.
            for cuts in [
                vec![48usize],
                vec![7, 25, 16],
                vec![1, 47],
                vec![20, 0, 28],
                vec![3, 3, 3, 39],
            ] {
                let mut buf = pt48();
                run_iov(sid, &mut buf, &cuts, &[enc], None).unwrap();
                assert_eq!(buf, want, "alg {alg} key {} cuts {cuts:?}", key.len());
                run_iov(sid, &mut buf, &cuts, &[dec], None).unwrap();
                assert_eq!(buf, pt48(), "alg {alg} back, cuts {cuts:?}");
            }
            crypto_freesession(sid).unwrap();
        }
    }

    #[test]
    fn cbc_over_mbuf_chains_with_straddling_blocks() {
        let _g = fw();
        for (alg, key, ivlen, want) in cbc_cases() {
            let c = ini(alg, &key);
            let sid = crypto_newsession(&[c], 0).unwrap();
            let iv: Vec<u8> = (0..ivlen as u8).collect();
            let enc = with_iv(desc(alg, 0, 48, 0, ENC_EXPLICIT), &iv);
            let dec = with_iv(desc(alg, 0, 48, 0, DEC_EXPLICIT), &iv);

            for cuts in [
                vec![48usize],
                vec![5, 16, 11, 16],
                vec![1, 47],
                vec![17, 17, 14],
                vec![16, 0, 16, 0, 16],
                vec![0, 48],
            ] {
                let mut m = chain(&pt48(), &cuts);
                run_mbuf(sid, &mut m, &[enc]).unwrap();
                assert_eq!(chain_bytes(&m), want, "alg {alg} cuts {cuts:?}");
                run_mbuf(sid, &mut m, &[dec]).unwrap();
                assert_eq!(chain_bytes(&m), pt48(), "alg {alg} back, cuts {cuts:?}");
            }
            crypto_freesession(sid).unwrap();
        }
    }

    #[test]
    fn skip_and_a_partial_range_leave_the_rest_alone() {
        let _g = fw();
        let key: Vec<u8> = (0..16).map(|i| ((i * 11 + 2) % 256) as u8).collect();
        let c = ini(CRYPTO_AES_CBC, &key);
        let sid = crypto_newsession(&[c], 0).unwrap();
        let iv: Vec<u8> = (0..16u8).collect();
        let mut buf: Vec<u8> = (0..70).map(|i| (i as u8).wrapping_mul(3)).collect();
        let orig = buf.clone();
        // Encrypt bytes 10..42 (two blocks) only.
        let enc = with_iv(desc(CRYPTO_AES_CBC, 10, 32, 0, ENC_EXPLICIT), &iv);
        run_iov(sid, &mut buf, &[30, 40], &[enc], None).unwrap();
        assert_eq!(buf[..10], orig[..10]);
        assert_eq!(buf[42..], orig[42..]);
        assert_ne!(buf[10..42], orig[10..42]);
        // A length that is not a multiple of the block is refused before anything is touched.
        let bad = with_iv(desc(CRYPTO_AES_CBC, 0, 20, 0, ENC_EXPLICIT), &iv);
        let mut b2 = orig.clone();
        assert_eq!(
            run_iov(sid, &mut b2, &[70], &[bad], None),
            Err(Errno::EINVAL)
        );
        assert_eq!(b2, orig);
    }

    #[test]
    fn the_iv_is_written_to_and_read_from_the_buffer() {
        let _g = fw();
        let key: Vec<u8> = (0..16).map(|i| ((i * 11 + 2) % 256) as u8).collect();
        let c = ini(CRYPTO_AES_CBC, &key);
        let sid = crypto_newsession(&[c], 0).unwrap();
        let iv: Vec<u8> = (0..16u8).collect();
        // IV explicit but not present: it is injected before the data, which starts at 16.
        let mut buf = vec![0u8; 16 + 48];
        buf[16..].copy_from_slice(&pt48());
        let enc = with_iv(
            desc(CRYPTO_AES_CBC, 16, 48, 0, CRD_F_ENCRYPT | CRD_F_IV_EXPLICIT),
            &iv,
        );
        run_iov(sid, &mut buf, &[64], &[enc], None).unwrap();
        assert_eq!(buf[..16], iv[..]);
        assert_eq!(buf[16..], cbc_cases()[3].3[..]);
        // Decrypting without an explicit IV takes it from the buffer.
        let dec = desc(CRYPTO_AES_CBC, 16, 48, 0, 0);
        run_iov(sid, &mut buf, &[64], &[dec], None).unwrap();
        assert_eq!(buf[16..], pt48()[..]);
    }

    #[test]
    fn aes_ctr_rfc3686() {
        let _g = fw();
        // Test vector 1: 16-byte key and nonce, one block.
        let mut key = hex("ae6852f8121067cc4bf7a5765577f39e");
        key.extend_from_slice(&hex("00000030"));
        let c = ini(CRYPTO_AES_CTR, &key);
        let sid = crypto_newsession(&[c], 0).unwrap();
        let mut buf = b"Single block msg".to_vec();
        let d = with_iv(desc(CRYPTO_AES_CTR, 0, 16, 0, ENC_EXPLICIT), &[0; 8]);
        run_iov(sid, &mut buf, &[16], &[d], None).unwrap();
        assert_eq!(buf, hex("e4095d4fb7a7b3792d6175a3261311b8"));
        // Test vector 2: two blocks; CTR is its own inverse.
        let mut key = hex("7e24067817fae0d743d6ce1f32539163");
        key.extend_from_slice(&hex("006cb6db"));
        let c = ini(CRYPTO_AES_CTR, &key);
        let sid = crypto_newsession(&[c], 0).unwrap();
        let mut buf: Vec<u8> = (0..32).collect();
        let d = with_iv(
            desc(CRYPTO_AES_CTR, 0, 32, 0, ENC_EXPLICIT),
            &hex("c0543b59da48d90b"),
        );
        run_iov(sid, &mut buf, &[11, 21], &[d], None).unwrap();
        assert_eq!(
            buf,
            hex("5104a106168a72d9790d41ee8edad388eb2e1efc46da57c8fce630df9141be28")
        );
        let d = with_iv(
            desc(CRYPTO_AES_CTR, 0, 32, 0, DEC_EXPLICIT),
            &hex("c0543b59da48d90b"),
        );
        run_iov(sid, &mut buf, &[32], &[d], None).unwrap();
        assert_eq!(buf, (0..32).collect::<Vec<u8>>());
        // A 256-bit key and 96 of 100 bytes (the length must be a multiple of the block).
        let mut key: Vec<u8> = (0..32).collect();
        key.extend_from_slice(&hex("01020304"));
        let c = ini(CRYPTO_AES_CTR, &key);
        let sid = crypto_newsession(&[c], 0).unwrap();
        let data: Vec<u8> = (0..100).map(|i| ((i * 5 + 1) % 256) as u8).collect();
        let want = hex(
            "da560817d9101eebd67de41557ac33a0e7f818c7817c306a347cb1fee5190d41d3533d079b2397d6d61bd7248ac8c3562f6210bab010f17c1dfd4a56a1f5229d27b7c8476d7ea8333d37bd993d6f548c881c06c88fd34aa4d1805defc92eff66",
        );
        let mut buf = data[..96].to_vec();
        let d = with_iv(
            desc(CRYPTO_AES_CTR, 0, 96, 0, ENC_EXPLICIT),
            &hex("1112131415161718"),
        );
        run_iov(sid, &mut buf, &[96], &[d], None).unwrap();
        assert_eq!(buf, want);
        let mut bad = data.clone();
        let d = with_iv(
            desc(CRYPTO_AES_CTR, 0, 100, 0, ENC_EXPLICIT),
            &hex("1112131415161718"),
        );
        assert_eq!(
            run_iov(sid, &mut bad, &[100], &[d], None),
            Err(Errno::EINVAL)
        );
    }

    #[test]
    fn aes_xts_ieee_1619() {
        let _g = fw();
        // Vector 1: zero keys, sector 0, 32 zero bytes.
        let c = ini(CRYPTO_AES_XTS, &[0; 32]);
        let sid = crypto_newsession(&[c], 0).unwrap();
        let mut buf = vec![0u8; 32];
        let d = with_iv(desc(CRYPTO_AES_XTS, 0, 32, 0, ENC_EXPLICIT), &[0; 8]);
        run_iov(sid, &mut buf, &[32], &[d], None).unwrap();
        assert_eq!(
            buf,
            hex("917cf69ebd68b2ec9b9fe9a3eadda692cd43d2f59598ed858c02c2652fbf922e")
        );
        let d = with_iv(desc(CRYPTO_AES_XTS, 0, 32, 0, DEC_EXPLICIT), &[0; 8]);
        run_iov(sid, &mut buf, &[32], &[d], None).unwrap();
        assert_eq!(buf, vec![0u8; 32]);

        // The other key sizes and sectors against an independent XTS built on openssl's ECB.
        let pt: Vec<u8> = (0..64).map(|i| ((i * 3 + 1) % 256) as u8).collect();
        let k32: Vec<u8> = (0..32).map(|i| ((i * 13 + 5) % 256) as u8).collect();
        let k64: Vec<u8> = (0..64).map(|i| ((i * 13 + 5) % 256) as u8).collect();
        let cases = [
            (
                k32,
                0x1234u64,
                "74a72892904edcc17d28d41ddb175bb51febe143bfa6661c779b3ca05587fb679409eadc94e0769b62df63aed5bdff4cb1ea7493bf3865d8d32639bf7a8824d0",
            ),
            (
                k64,
                7,
                "cc6d52ebeb292ad3824b0e33e4a89f1b9925551c4347549fbe9ef6d3aac71b217c5bffe04ebdd79528b7ff82d745967955ae8c7b04de05794c21d0554e817661",
            ),
        ];
        for (key, sector, want) in cases {
            let c = ini(CRYPTO_AES_XTS, &key);
            let sid = crypto_newsession(&[c], 0).unwrap();
            let mut buf = pt.clone();
            let d = with_iv(
                desc(CRYPTO_AES_XTS, 0, 64, 0, ENC_EXPLICIT),
                &sector.to_le_bytes(),
            );
            run_iov(sid, &mut buf, &[9, 55], &[d], None).unwrap();
            assert_eq!(buf, hex(want), "key {}", key.len());
        }
        // A key that is not 32 or 64 bytes is refused when the session is made.
        let c = ini(CRYPTO_AES_XTS, &[0; 48]);
        assert_eq!(crypto_newsession(&[c], 0), Err(Errno::EINVAL));
    }

    /// A regress vector of a cipher: encrypted over two iovecs and over a chain of three mbufs,
    /// the first cut inside a block, and decrypted back, the IV given each time.
    fn cipher_vector(name: &str, alg: i32, key: &[u8], iv: &[u8], plain: &[u8], cipher: &[u8]) {
        let sid = crypto_newsession(&[ini(alg, key)], 0).expect(name);
        let len = plain.len();
        for (flags, from, to) in [(ENC_EXPLICIT, plain, cipher), (DEC_EXPLICIT, cipher, plain)] {
            let d = with_iv(desc(alg, 0, len as i32, 0, flags), iv);
            let mut buf = from.to_vec();
            run_iov(sid, &mut buf, &[7, len - 7], &[d], None).expect(name);
            assert_eq!(buf, to, "{name}");
            let mut m = chain(from, &[7, 6, len - 13]);
            run_mbuf(sid, &mut m, &[d]).expect(name);
            assert_eq!(chain_bytes(&m), to, "{name}");
        }
        crypto_freesession(sid).expect(name);
    }

    #[test]
    fn the_regress_vectors_of_aes_ctr() {
        let _g = fw();
        for v in &AESCTR_VECTORS {
            let (key, iv) = (hex(v.key), hex(v.iv));
            let (plain, cipher) = (hex(v.plain), hex(v.cipher));
            cipher_vector(v.name, CRYPTO_AES_CTR, &key, &iv, &plain, &cipher);
        }
    }

    #[test]
    fn the_regress_vectors_of_aes_xts() {
        let _g = fw();
        for v in &AESXTS_VECTORS {
            let (key, iv) = (hex(v.key), v.sector.to_ne_bytes());
            let (plain, cipher) = (hex(v.plain), hex(v.cipher));
            cipher_vector(v.name, CRYPTO_AES_XTS, &key, &iv, &plain, &cipher);
        }
    }

    #[test]
    fn null_transform_leaves_the_data() {
        let _g = fw();
        let c = ini(CRYPTO_NULL, &[]);
        let sid = crypto_newsession(&[c], 0).unwrap();
        let mut buf = pt48();
        let d = with_iv(desc(CRYPTO_NULL, 0, 48, 0, ENC_EXPLICIT), &[0; 4]);
        run_iov(sid, &mut buf, &[48], &[d], None).unwrap();
        assert_eq!(buf, pt48());
    }

    /// `(algorithm, MAC of 77 bytes under a 24-byte key, bytes on the wire)`.
    fn hmac_cases() -> Vec<(i32, &'static str, usize)> {
        vec![
            (CRYPTO_MD5_HMAC, "686a920987b128c29f2168fff2f292e4", 12),
            (
                CRYPTO_SHA1_HMAC,
                "566ab0b17c5b5e6ba9383fb40f66129075aaebde",
                12,
            ),
            (
                CRYPTO_RIPEMD160_HMAC,
                "f108a58c711e47cc18cd396761dc61e0e7f8830c",
                12,
            ),
            (
                CRYPTO_SHA2_256_HMAC,
                "273b13b4dba37652f2689dddb7b80f681ca6c77efb33bae7eab7f54e16a2d385",
                16,
            ),
            (
                CRYPTO_SHA2_384_HMAC,
                "544afb91fb4d2b8e08351dc4778f26e0373349e6e3d49d2d13c2a30a74217b532b3e702fa522be4deeded334525b5ac2",
                24,
            ),
            (
                CRYPTO_SHA2_512_HMAC,
                "db8ef2a017e6f2d7fd3385ad28224c68edef96d329df08f73f08c18d103c078fed91e2bd1b54718e583de1190c7c5c77d3b648effb8e2154d9634317e85f4fae",
                32,
            ),
        ]
    }

    fn hmac_msg() -> Vec<u8> {
        (0..77).map(|i| ((i * 9 + 4) % 256) as u8).collect()
    }

    fn hmac_key() -> Vec<u8> {
        (0..24).map(|i| ((i * 5 + 7) % 256) as u8).collect()
    }

    #[test]
    fn hmacs_into_the_mac_slot_of_an_iovec_request() {
        let _g = fw();
        for (alg, want, authsize) in hmac_cases() {
            let key = hmac_key();
            let c = ini(alg, &key);
            let sid = crypto_newsession(&[c], 0).unwrap();
            let mut buf = hmac_msg();
            let mut mac = vec![0xeeu8; 40];
            // Authenticate bytes 0..77, in three iovecs.
            let d = desc(alg, 0, 77, 0, 0);
            run_iov(sid, &mut buf, &[10, 40, 27], &[d], Some(&mut mac)).unwrap();
            assert_eq!(buf, hmac_msg(), "the data is untouched");
            assert_eq!(mac[..authsize], hex(want)[..authsize], "alg {alg}");
            assert!(
                mac[authsize..].iter().all(|b| *b == 0xee),
                "nothing past authsize"
            );
            // A skip: authenticating a suffix equals authenticating it alone.
            let mut data = vec![0xaau8; 5];
            data.extend_from_slice(&hmac_msg());
            let d = desc(alg, 5, 77, 0, 0);
            let mut mac2 = vec![0u8; 40];
            run_iov(sid, &mut data, &[30, 52], &[d], Some(&mut mac2)).unwrap();
            assert_eq!(mac2[..authsize], mac[..authsize]);
        }
    }

    #[test]
    fn hmacs_injected_into_an_mbuf_chain() {
        let _g = fw();
        for (alg, want, authsize) in hmac_cases() {
            let key = hmac_key();
            let c = ini(alg, &key);
            let sid = crypto_newsession(&[c], 0).unwrap();
            let mut m = chain(&hmac_msg(), &[13, 30, 34]);
            // Inject at the end: the chain grows by the MAC.
            let d = desc(alg, 0, 77, 77, 0);
            run_mbuf(sid, &mut m, &[d]).unwrap();
            let bytes = chain_bytes(&m);
            assert_eq!(bytes.len(), 77 + authsize, "alg {alg}");
            assert_eq!(bytes[..77], hmac_msg()[..]);
            assert_eq!(bytes[77..], hex(want)[..authsize], "alg {alg}");
        }
    }

    #[test]
    fn hmac_keys_of_up_to_a_block_and_not_more() {
        let _g = fw();
        // MD5's block is 64 bytes: a 64-byte key is used as is.
        let key64: Vec<u8> = (0..64).map(|i| ((i * 5 + 7) % 256) as u8).collect();
        let c = ini(CRYPTO_MD5_HMAC, &key64);
        let sid = crypto_newsession(&[c], 0).unwrap();
        let mut buf = hmac_msg();
        let mut mac = [0u8; 16];
        run_iov(
            sid,
            &mut buf,
            &[77],
            &[desc(CRYPTO_MD5_HMAC, 0, 77, 0, 0)],
            Some(&mut mac),
        )
        .unwrap();
        assert_eq!(mac[..12], hex("4ba61595f9dde4746b3bf94d9a2dff16")[..12]);
        // SHA-512's is 128.
        let key128: Vec<u8> = (0..128).map(|i| ((i * 5 + 7) % 256) as u8).collect();
        let c = ini(CRYPTO_SHA2_512_HMAC, &key128);
        let sid = crypto_newsession(&[c], 0).unwrap();
        let mut mac = [0u8; 32];
        run_iov(
            sid,
            &mut buf,
            &[77],
            &[desc(CRYPTO_SHA2_512_HMAC, 0, 77, 0, 0)],
            Some(&mut mac),
        )
        .unwrap();
        assert_eq!(
            mac[..],
            hex("2ea55a48adee55b97bbc0ad77b5f27f991a9057207918d7d5ddda0685a365c34")[..]
        );
        // Longer than the block (the C computes a negative pad length): refused.
        let c = ini(CRYPTO_MD5_HMAC, &[1u8; 65]);
        assert_eq!(crypto_newsession(&[c], 0), Err(Errno::EINVAL));
        // The caller's key is not modified (the C XORs it in place and back).
        let key = hmac_key();
        let c = ini(CRYPTO_SHA1_HMAC, &key);
        crypto_newsession(&[c], 0).unwrap();
        assert_eq!(key, hmac_key());
    }

    #[test]
    fn esn_is_authenticated_after_the_data() {
        let _g = fw();
        // With CRD_F_ESN the 4 high bytes of the sequence number go in after the data: the MAC is
        // that of data || esn.
        let key = hmac_key();
        let c = ini(CRYPTO_SHA1_HMAC, &key);
        let sid = crypto_newsession(&[c], 0).unwrap();
        let mut with_esn = hmac_msg();
        let mut mac_a = [0u8; 12];
        let mut d = desc(CRYPTO_SHA1_HMAC, 0, 77, 0, CRD_F_ESN);
        d.set_crd_esn([1, 2, 3, 4]);
        run_iov(sid, &mut with_esn, &[77], &[d], Some(&mut mac_a)).unwrap();
        // The same MAC over the 81 bytes, directly.
        let mut data = hmac_msg();
        data.extend_from_slice(&[1, 2, 3, 4]);
        let mut mac_b = [0u8; 12];
        run_iov(
            sid,
            &mut data,
            &[81],
            &[desc(CRYPTO_SHA1_HMAC, 0, 81, 0, 0)],
            Some(&mut mac_b),
        )
        .unwrap();
        assert_eq!(mac_a, mac_b);
    }

    const GCM_KEY: &str = "feffe9928665731c6d6a8f9467308308";
    const GCM_SALT: &str = "cafebabe";
    const GCM_IV: &str = "facedbaddecaf888";
    const GCM_AAD: &str = "feedfacedeadbeeffeedfacedeadbeefabaddad2";
    const GCM_P: &str = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255";
    const GCM_C: &str = "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091";
    const GCM_TAG: &str = "5bc94fbc3221a5db94fae95ae7121a47";

    /// A packet in the layout of ESP with an AEAD: `AAD (20) | IV (8) | payload (60) | tag (16)`.
    fn gcm_packet(payload: &[u8]) -> Vec<u8> {
        let mut p = hex(GCM_AAD);
        p.extend_from_slice(&[0; 8]);
        p.extend_from_slice(payload);
        p.extend_from_slice(&[0; 16]);
        p
    }

    #[test]
    fn aes_gcm_the_gcm_specification_test_case_4_in_an_esp_layout() {
        let _g = fw();
        let mut material = hex(GCM_KEY);
        material.extend_from_slice(&hex(GCM_SALT));
        let c = [
            ini(CRYPTO_AES_GCM_16, &material),
            ini(CRYPTO_AES_128_GMAC, &material),
        ];
        let sid = crypto_newsession(&c, 0).unwrap();

        // Encrypt: the IV is injected before the payload; the tag of an iovec request goes to
        // `crp_mac` (an mbuf request gets it at `crd_inject`).
        let enc = with_iv(
            desc(
                CRYPTO_AES_GCM_16,
                28,
                60,
                20,
                CRD_F_ENCRYPT | CRD_F_IV_EXPLICIT,
            ),
            &hex(GCM_IV),
        );
        let auth = desc(CRYPTO_AES_128_GMAC, 0, 20, 88, 0);
        let mut pkt = gcm_packet(&hex(GCM_P)[..60]);
        let mut tag = [0u8; 16];
        run_iov(sid, &mut pkt, &[104], &[auth, enc], Some(&mut tag)).unwrap();
        assert_eq!(pkt[20..28], hex(GCM_IV)[..], "the IV was written");
        assert_eq!(pkt[28..88], hex(GCM_C)[..]);
        assert_eq!(tag.to_vec(), hex(GCM_TAG));
        // Over several iovecs, the descriptors in the other order.
        let mut pkt = gcm_packet(&hex(GCM_P)[..60]);
        let mut tag = [0u8; 16];
        run_iov(sid, &mut pkt, &[50, 54], &[enc, auth], Some(&mut tag)).unwrap();
        assert_eq!(pkt[28..88], hex(GCM_C)[..]);
        assert_eq!(tag.to_vec(), hex(GCM_TAG));
        // No MAC slot, no tag.
        let mut pkt = gcm_packet(&hex(GCM_P)[..60]);
        assert_eq!(
            run_iov(sid, &mut pkt, &[104], &[auth, enc], None),
            Err(Errno::EINVAL)
        );

        // Decrypt: the tag is computed over the ciphertext (the caller compares it), the payload
        // comes out as plaintext; the IV is taken from the packet.
        let mut pkt = gcm_packet(&hex(GCM_C));
        pkt[20..28].copy_from_slice(&hex(GCM_IV));
        let dec = desc(CRYPTO_AES_GCM_16, 28, 60, 20, 0);
        let mut tag = [0u8; 16];
        run_iov(sid, &mut pkt, &[104], &[auth, dec], Some(&mut tag)).unwrap();
        assert_eq!(pkt[28..88], hex(GCM_P)[..60]);
        assert_eq!(tag.to_vec(), hex(GCM_TAG));
    }

    #[test]
    fn aes_gcm_over_an_mbuf_chain() {
        let _g = fw();
        let mut material = hex(GCM_KEY);
        material.extend_from_slice(&hex(GCM_SALT));
        let c = [
            ini(CRYPTO_AES_GCM_16, &material),
            ini(CRYPTO_AES_128_GMAC, &material),
        ];
        let sid = crypto_newsession(&c, 0).unwrap();
        let enc = with_iv(
            desc(
                CRYPTO_AES_GCM_16,
                28,
                60,
                20,
                CRD_F_ENCRYPT | CRD_F_IV_EXPLICIT,
            ),
            &hex(GCM_IV),
        );
        let auth = desc(CRYPTO_AES_128_GMAC, 0, 20, 88, 0);
        let pkt = gcm_packet(&hex(GCM_P)[..60]);
        let mut m = chain(&pkt, &[11, 25, 9, 59]);
        run_mbuf(sid, &mut m, &[auth, enc]).unwrap();
        let out = chain_bytes(&m);
        assert_eq!(out[28..88], hex(GCM_C)[..]);
        assert_eq!(out[88..], hex(GCM_TAG)[..]);
    }

    #[test]
    fn gmac_only_with_the_esp_gmac_pair_and_the_esn_kludge() {
        let _g = fw();
        // ESP with AES-GMAC: the "encryption" descriptor has length 0 and the authenticator covers
        // the whole packet; the tag is that of an AAD-only GCM (RFC 4543).
        let mut material = hex(GCM_KEY);
        material.extend_from_slice(&hex(GCM_SALT));
        let c = [
            ini(CRYPTO_AES_GMAC, &material),
            ini(CRYPTO_AES_128_GMAC, &material),
        ];
        let sid = crypto_newsession(&c, 0).unwrap();
        // Packet: AAD (20) | IV (8) | tag; the hashed data is the 20 bytes (the IV is a nonce
        // that is not authenticated as data).
        let mut pkt = hex(GCM_AAD);
        pkt.extend_from_slice(&[0; 8]);
        pkt.extend_from_slice(&[0; 16]);
        let enc = with_iv(
            desc(
                CRYPTO_AES_GMAC,
                28,
                0,
                20,
                CRD_F_ENCRYPT | CRD_F_IV_EXPLICIT,
            ),
            &hex(GCM_IV),
        );
        let auth = desc(CRYPTO_AES_128_GMAC, 0, 20, 28, 0);
        let mut tag = [0u8; 16];
        run_iov(sid, &mut pkt, &[44], &[auth, enc], Some(&mut tag)).unwrap();
        assert_eq!(pkt[20..28], hex(GCM_IV)[..]);
        assert_eq!(pkt[..20], hex(GCM_AAD)[..]);
        assert_eq!(tag.to_vec(), hex("346434fd51d5cd0c5887ec63e39b907a"));
    }

    #[test]
    fn chacha20_poly1305_rfc8439_2_8_2_in_an_esp_layout() {
        let _g = fw();
        let mut material: Vec<u8> = (0..32).map(|i| 0x80 + i as u8).collect();
        material.extend_from_slice(&hex("07000000"));
        let c = [
            ini(CRYPTO_CHACHA20_POLY1305, &material),
            ini(CRYPTO_CHACHA20_POLY1305_MAC, &material),
        ];
        let sid = crypto_newsession(&c, 0).unwrap();

        let aad = hex("50515253c0c1c2c3c4c5c6c7");
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let want = hex(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116",
        );
        // AAD (12) | IV (8) | payload (114) | tag (16)
        let mut pkt = aad.clone();
        pkt.extend_from_slice(&[0; 8]);
        pkt.extend_from_slice(pt);
        pkt.extend_from_slice(&[0; 16]);
        let enc = with_iv(
            desc(
                CRYPTO_CHACHA20_POLY1305,
                20,
                114,
                12,
                CRD_F_ENCRYPT | CRD_F_IV_EXPLICIT,
            ),
            &hex("4041424344454647"),
        );
        let auth = desc(CRYPTO_CHACHA20_POLY1305_MAC, 0, 12, 134, 0);
        let mut tag = [0u8; 16];
        let total = pkt.len();
        run_iov(
            sid,
            &mut pkt,
            &[40, total - 40],
            &[auth, enc],
            Some(&mut tag),
        )
        .unwrap();
        assert_eq!(pkt[20..134], want[..114]);
        assert_eq!(tag.to_vec(), hex("1ae10b594f09e26a7e902ecbd0600691"));

        // And back.
        let dec = desc(CRYPTO_CHACHA20_POLY1305, 20, 114, 12, 0);
        let mut tag2 = [0u8; 16];
        run_iov(sid, &mut pkt, &[total], &[auth, dec], Some(&mut tag2)).unwrap();
        assert_eq!(pkt[20..134], pt[..]);
        assert_eq!(tag2, tag);
    }

    /// A regress vector of a combined mode, `algs` its cipher and its authenticator, in the
    /// layout of ESP (`AAD | IV (8) | text | tag (16)`): the ciphertext is decrypted with the IV
    /// the packet holds, and the text that gives encrypted back, over iovecs and over a chain.
    /// The tag is the same each time. The plaintext.
    fn aead_vector(
        name: &str,
        algs: [i32; 2],
        key: &[u8],
        iv: &[u8],
        aad: &[u8],
        cipher: &[u8],
        tag: Option<&[u8]>,
    ) -> Vec<u8> {
        let sid = crypto_newsession(&algs.map(|a| ini(a, key)), 0).expect(name);
        let (at, len) = (aad.len() + 8, cipher.len());
        let auth = desc(algs[1], 0, aad.len() as i32, (at + len) as i32, 0);
        let crypt = |flags| desc(algs[0], at as i32, len as i32, aad.len() as i32, flags);
        let sealed = [aad, iv, cipher, &[0; 16]].concat();
        let cuts = [5, sealed.len() - 5];

        let mut pkt = sealed.clone();
        let mut mac = [0u8; 16];
        run_iov(sid, &mut pkt, &cuts, &[auth, crypt(0)], Some(&mut mac)).expect(name);
        if let Some(tag) = tag {
            assert_eq!(mac, tag, "{name}");
        }
        assert_eq!(pkt[..at], sealed[..at], "{name}");
        let plain = pkt[at..at + len].to_vec();

        let enc = with_iv(crypt(CRD_F_ENCRYPT | CRD_F_IV_EXPLICIT), iv);
        let opened = [aad, &[0; 8], &plain, &[0; 16]].concat();
        let mut pkt = opened.clone();
        let mut again = [0u8; 16];
        run_iov(sid, &mut pkt, &cuts, &[enc, auth], Some(&mut again)).expect(name);
        assert_eq!(pkt, sealed, "{name}");
        assert_eq!(again, mac, "{name}");

        let mut m = chain(&opened, &[5, 9, opened.len() - 14]);
        run_mbuf(sid, &mut m, &[enc, auth]).expect(name);
        let out = chain_bytes(&m);
        assert_eq!(out[..at + len], sealed[..at + len], "{name}");
        assert_eq!(out[at + len..], mac, "{name}");
        crypto_freesession(sid).expect(name);
        plain
    }

    #[test]
    fn the_regress_vectors_of_gmac() {
        let _g = fw();
        for v in &GMAC_VECTORS {
            let key = hex(v.key);
            let mac = match key.len() {
                20 => CRYPTO_AES_128_GMAC,
                28 => CRYPTO_AES_192_GMAC,
                _ => CRYPTO_AES_256_GMAC,
            };
            aead_vector(
                v.name,
                [CRYPTO_AES_GCM_16, mac],
                &key,
                &hex(v.iv),
                &hex(v.aad),
                &hex(v.cipher),
                Some(&hex(v.tag)),
            );
        }
    }

    #[test]
    fn the_regress_vectors_of_chachapoly() {
        let _g = fw();
        for v in &CHACHAPOLY_VECTORS {
            let tag = v.tag.map(hex);
            let plain = aead_vector(
                v.name,
                [CRYPTO_CHACHA20_POLY1305, CRYPTO_CHACHA20_POLY1305_MAC],
                &hex(v.key),
                &hex(v.iv),
                &hex(v.aad),
                &hex(v.cipher),
                tag.as_deref(),
            );
            assert_eq!(plain, hex(v.plain), "{}", v.name);
        }
    }

    #[test]
    fn session_errors() {
        let _g = fw();
        // An algorithm no driver supports.
        let c = ini(99, &[0; 16]);
        assert_eq!(crypto_newsession(&[c], 0), Err(Errno::EINVAL));
        // Bad key sizes.
        let c = ini(CRYPTO_AES_CBC, &[0; 17]);
        assert_eq!(crypto_newsession(&[c], 0), Err(Errno::EINVAL));
        let c = ini(CRYPTO_3DES_CBC, &[0; 16]);
        assert_eq!(crypto_newsession(&[c], 0), Err(Errno::EINVAL));
        let c = ini(CRYPTO_AES_128_GMAC, &[0; 21]);
        assert_eq!(crypto_newsession(&[c], 0), Err(Errno::EINVAL));
        // A failed session does not use up a slot.
        assert_eq!(swcr_sesnum(), CRYPTO_SW_SESSIONS);
        let used = SWCR
            .sessions
            .get(&klock::witness())
            .iter()
            .flat_map(|t| t.iter())
            .filter(|s| s.is_some())
            .count();
        assert_eq!(used, 0);

        // A request for a session that was freed or never made.
        let key = [7u8; 16];
        let c = ini(CRYPTO_AES_CBC, &key);
        let sid = crypto_newsession(&[c], 0).unwrap();
        crypto_freesession(sid).unwrap();
        let mut buf = vec![0u8; 16];
        let d = with_iv(desc(CRYPTO_AES_CBC, 0, 16, 0, ENC_EXPLICIT), &[0; 16]);
        assert_eq!(
            run_iov(sid, &mut buf, &[16], &[d], None),
            Err(Errno::ENOENT)
        );
        assert_eq!(crypto_freesession(sid), Err(Errno::EINVAL));
        // A descriptor whose algorithm is not in the session.
        let sid = crypto_newsession(&[c], 0).unwrap();
        let d = with_iv(desc(CRYPTO_BLF_CBC, 0, 16, 0, ENC_EXPLICIT), &[0; 8]);
        assert_eq!(
            run_iov(sid, &mut buf, &[16], &[d], None),
            Err(Errno::EINVAL)
        );
        // A buffer that is not the kind the flags say, either way.
        let d = with_iv(desc(CRYPTO_AES_CBC, 0, 16, 0, ENC_EXPLICIT), &[0; 16]);
        let mut segs = [&mut buf[..]];
        let uio = CryptoBuf::Iov(Ciov::new(&mut segs));
        assert_eq!(
            run(sid, uio, CRYPTO_F_IMBUF, &[d], None),
            Err(Errno::EINVAL)
        );
        let mut m = chain(&[0; 16], &[16]);
        let mbuf = CryptoBuf::Mbuf(&mut m);
        assert_eq!(run(sid, mbuf, CRYPTO_F_IOV, &[d], None), Err(Errno::EINVAL));
        assert_eq!((buf, chain_bytes(&m)), (vec![0; 16], vec![0; 16]));
    }

    #[test]
    fn sessions_are_reused_and_the_table_grows() {
        let _g = fw();
        let key = [3u8; 16];
        let c = ini(CRYPTO_AES_CBC, &key);
        let mut sids = Vec::new();
        // 32 slots with 0 unused: the 32nd session makes the table double.
        for _ in 0..40 {
            sids.push(crypto_newsession(&[c], 0).unwrap());
        }
        assert_eq!(swcr_sesnum(), 2 * CRYPTO_SW_SESSIONS);
        let numbers: Vec<u32> = sids.iter().map(|s| (*s & 0xffff_ffff) as u32).collect();
        assert_eq!(numbers, (1..=40).collect::<Vec<u32>>());
        // Freed numbers are used again, lowest first.
        crypto_freesession(sids[4]).unwrap();
        crypto_freesession(sids[1]).unwrap();
        let again = crypto_newsession(&[c], 0).unwrap();
        assert_eq!(again & 0xffff_ffff, 2);
        let again = crypto_newsession(&[c], 0).unwrap();
        assert_eq!(again & 0xffff_ffff, 5);
    }

    /// The contexts are the session's own: freeing it drops them, each zeroing itself first
    /// (`xform.rs`'s tests of the contexts), and gives every block back; so does a session
    /// that fails at its last algorithm.
    #[test]
    fn free_wipes_the_contexts() {
        let _g = fw();
        let key = hmac_key();
        // The table is made by the first session and stays.
        let sid = crypto_newsession(&[ini(CRYPTO_ESN, &[])], 0).unwrap();
        crypto_freesession(sid).unwrap();
        let held = malloc_out(M_CRYPTO_DATA);

        let c = [ini(CRYPTO_AES_CBC, &key[..16]), ini(CRYPTO_SHA1_HMAC, &key)];
        let sid = crypto_newsession(&c, 0).unwrap();
        // The entries, the schedule, the inner and the outer state.
        assert!(malloc_out(M_CRYPTO_DATA) > held);
        {
            let mut w = klock::witness();
            let list = SWCR.sessions.get_mut(&mut w).as_deref_mut().unwrap()[sid_lid(sid)]
                .as_mut()
                .unwrap();
            assert_eq!(list.len(), 2);
            let SwcrUn::Hmac { ictx, octx, .. } = &list[1].un else {
                panic!("an authenticator")
            };
            assert!(matches!(
                (&**ictx, &**octx),
                (AuthCtx::Sha1(_), AuthCtx::Sha1(_))
            ));
        }
        crypto_freesession(sid).unwrap();
        assert_eq!(malloc_out(M_CRYPTO_DATA), held);
        // The driver's own free of an empty slot reports it.
        assert_eq!(crypto_freesession(sid), Err(Errno::EINVAL));

        let bad = [c[0], c[1], ini(CRYPTO_AES_CBC, &key[..17])];
        assert_eq!(crypto_newsession(&bad, 0), Err(Errno::EINVAL));
        assert_eq!(malloc_out(M_CRYPTO_DATA), held);
    }

    /// A 20-byte "header" and a compressible payload, as IPComp hands them to the driver.
    fn ipcomp_packet() -> (Vec<u8>, Vec<u8>) {
        let hdr: Vec<u8> = (0..20).collect();
        let payload = b"payload compressed by IPComp, ".repeat(20);
        (hdr, payload)
    }

    #[test]
    fn deflate_compresses_and_decompresses_an_mbuf_chain() {
        let _g = fw();
        let sid = crypto_newsession(&[ini(CRYPTO_DEFLATE_COMP, &[])], 0).unwrap();
        let (hdr, payload) = ipcomp_packet();
        let packet = [hdr.clone(), payload.clone()].concat();
        let mut m = chain(&packet, &[50, 400, packet.len() - 450]);
        let plen = payload.len() as i32;

        // Compression replaces the payload and trims the chain.
        let olen = run_mbuf(
            sid,
            &mut m,
            &[desc(CRYPTO_DEFLATE_COMP, 20, plen, 20, CRD_F_COMP)],
        );
        let compressed = (comp_algo_deflate.compress)(&payload).unwrap();
        assert_eq!(olen, Ok(compressed.len() as i32));
        assert_eq!(chain_bytes(&m), [hdr.clone(), compressed.clone()].concat());

        // Decompression restores it, growing the chain.
        let clen = compressed.len() as i32;
        let olen = run_mbuf(sid, &mut m, &[desc(CRYPTO_DEFLATE_COMP, 20, clen, 20, 0)]);
        assert_eq!(olen, Ok(plen));
        assert_eq!(chain_bytes(&m), packet);

        // Garbage does not decompress.
        let mut bad = chain(&[hdr.clone(), vec![0xff; 8]].concat(), &[28]);
        assert_eq!(
            run_mbuf(sid, &mut bad, &[desc(CRYPTO_DEFLATE_COMP, 20, 8, 20, 0)]),
            Err(Errno::EINVAL)
        );
    }

    #[test]
    fn deflate_leaves_incompressible_data_alone() {
        let _g = fw();
        let sid = crypto_newsession(&[ini(CRYPTO_DEFLATE_COMP, &[])], 0).unwrap();
        let noise: Vec<u8> = (0..200u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        let mut m = chain(&noise, &[200]);
        let olen = run_mbuf(
            sid,
            &mut m,
            &[desc(CRYPTO_DEFLATE_COMP, 0, 200, 0, CRD_F_COMP)],
        )
        .unwrap();
        assert!(olen > 200, "the caller sees the useless size");
        assert_eq!(chain_bytes(&m), noise);
    }

    /// A result that saves less than `crd_save` leaves the data as it was, and one that saves
    /// as much replaces it. With 0 a result of the data's own length does, as in the C.
    #[test]
    fn a_result_that_saves_too_little_is_not_written() {
        let _g = fw();
        let sid = crypto_newsession(&[ini(CRYPTO_DEFLATE_COMP, &[])], 0).unwrap();
        let hdr: Vec<u8> = (0..20).collect();
        let noise: Vec<u8> = (0..100u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        let (mut written, mut left) = ([0; 6], [0; 6]);
        for run in 0..64 {
            let data = [&noise[..], &vec![7; run]].concat();
            let small = (comp_algo_deflate.compress)(&data).unwrap();
            for save in 0..6 {
                let len = data.len() as i32;
                let mut d = desc(CRYPTO_DEFLATE_COMP, 20, len, 20, CRD_F_COMP);
                d.crd_save = save as u8;
                let packet = [&hdr[..], &data].concat();
                let mut m = chain(&packet, &[50, packet.len() - 50]);
                assert_eq!(run_mbuf(sid, &mut m, &[d]), Ok(small.len() as i32));
                if small.len() + save <= data.len() {
                    written[save] += 1;
                    assert_eq!(chain_bytes(&m), [&hdr[..], &small].concat());
                } else {
                    left[save] += 1;
                    assert_eq!(chain_bytes(&m), packet, "a run of {run}, {save} asked");
                }
            }
        }
        // Each byte asked for leaves some data where it was.
        assert!(written.is_sorted_by(|a, b| a >= b) && written[5] > 0);
        assert!(
            written[0] > written[5] && left[0] > 0,
            "{written:?} {left:?}"
        );
    }

    #[test]
    fn deflate_trims_the_iovecs() {
        let _g = fw();
        let (hdr, payload) = ipcomp_packet();
        let clen = (comp_algo_deflate.compress)(&payload).unwrap().len();
        let end = 20 + clen;
        assert!(end < 100);
        let total = 20 + payload.len();
        let d = desc(
            CRYPTO_DEFLATE_COMP,
            20,
            payload.len() as i32,
            20,
            CRD_F_COMP,
        );

        // The result ends inside the first segment, inside the second, and at the end of it: the
        // segments after it are dropped, and the one it ends in is shortened.
        for (cuts, want) in [
            (vec![100, 100, 100, total - 300], vec![end]),
            (vec![30, 100, 100, total - 230], vec![30, end - 30]),
            (vec![30, end - 30, total - end], vec![30, end - 30]),
        ] {
            let mut packet = [hdr.clone(), payload.clone()].concat();
            let mut segs = split(&mut packet, &cuts);
            let mut buf = CryptoBuf::Iov(Ciov::new(&mut segs));
            assert_eq!(swcr_compdec(&d, &comp_algo_deflate, &mut buf), Ok(clen));
            let CryptoBuf::Iov(uio) = &buf else {
                panic!("the uio")
            };
            let lens: Vec<usize> = (0..uio.iovcnt()).map(|i| uio.iov(i).len()).collect();
            assert_eq!(lens, want, "cuts {cuts:?}");
            assert_eq!(
                (comp_algo_deflate.decompress)(&packet[20..end]).unwrap(),
                payload
            );
        }
    }

    /// `docs/OPENBSD_BUGS.md` row 493: a cluster two packets share is not written: the mbuf that
    /// is ciphered gets its own.
    #[test]
    fn a_shared_cluster_is_left_to_its_other_holder() {
        let _g = fw();
        let key: Vec<u8> = (0..16).map(|i| ((i * 11 + 2) % 256) as u8).collect();
        let iv: Vec<u8> = (0..16u8).collect();
        let sid = crypto_newsession(&[ini(CRYPTO_AES_CBC, &key)], 0).unwrap();
        let enc = with_iv(desc(CRYPTO_AES_CBC, 5, 48, 0, ENC_EXPLICIT), &iv);
        let mut data = vec![0xaa; 5];
        data.extend_from_slice(&pt48());
        data.resize(1500, 0xbb);
        let mut want = data.clone();
        want[5..53].copy_from_slice(&cbc_cases()[3].3);

        let mut m = chain(&data, &[1500]);
        let mut other = m_copym(&mut m, 0, M_COPYALL, M_DONTWAIT).unwrap();
        assert!(m.is_readonly() && other.is_readonly());
        run_mbuf(sid, &mut other, &[enc]).unwrap();
        assert_eq!(chain_bytes(&other), want);
        assert_eq!(chain_bytes(&m), data, "the other holder's bytes");
        assert!(!m.is_readonly(), "and the cluster is its alone");
    }

    /// The combined modes write through `m_copyback`, which does the same.
    #[test]
    fn a_shared_cluster_is_left_alone_by_the_combined_modes_too() {
        let _g = fw();
        let mut material = hex(GCM_KEY);
        material.extend_from_slice(&hex(GCM_SALT));
        let c = [
            ini(CRYPTO_AES_GCM_16, &material),
            ini(CRYPTO_AES_128_GMAC, &material),
        ];
        let sid = crypto_newsession(&c, 0).unwrap();
        let mut data = gcm_packet(&hex(GCM_C));
        data[20..28].copy_from_slice(&hex(GCM_IV));
        data.resize(1500, 0);
        let dec = desc(CRYPTO_AES_GCM_16, 28, 60, 20, 0);
        let auth = desc(CRYPTO_AES_128_GMAC, 0, 20, 88, 0);

        let mut m = chain(&data, &[1500]);
        let other = m_copym(&mut m, 0, M_COPYALL, M_DONTWAIT).unwrap();
        run_mbuf(sid, &mut m, &[auth, dec]).unwrap();
        let out = chain_bytes(&m);
        assert_eq!(out[28..88], hex(GCM_P)[..60]);
        assert_eq!(out[88..104], hex(GCM_TAG)[..]);
        assert_eq!(chain_bytes(&other), data);
    }

    /// RFC 4106 section 5 with extended sequence numbers: the packet has {SPI, SN}, the
    /// descriptor the ESN, and the tag is that of the AAD {SPI, ESN, SN}.
    #[test]
    fn the_combined_modes_put_the_esn_between_the_spi_and_the_sequence_number() {
        let _g = fw();
        let mut gcm = hex(GCM_KEY);
        gcm.extend_from_slice(&hex(GCM_SALT));
        let chacha: Vec<u8> = (0..36).map(|i| 0x80 + i as u8).collect();
        for (alg, mac, key) in [
            (CRYPTO_AES_GCM_16, CRYPTO_AES_128_GMAC, gcm),
            (
                CRYPTO_CHACHA20_POLY1305,
                CRYPTO_CHACHA20_POLY1305_MAC,
                chacha,
            ),
        ] {
            let sid = crypto_newsession(&[ini(alg, &key), ini(mac, &key)], 0).unwrap();
            let (spi, esn, sn) = ([1u8, 2, 3, 4], [5u8, 6, 7, 8], [9u8, 10, 11, 12]);
            // AAD of `n` bytes, then the IV and 37 bytes of data.
            let run_aad = |aad: &[u8], crda: Cryptodesc| {
                let n = aad.len() as i32;
                let mut pkt = [aad, &[7; 8], &pt48()[..37]].concat();
                let cuts = [3, 4, pkt.len() - 7];
                let mut tag = [0u8; 16];
                let enc = desc(alg, n + 8, 37, n, CRD_F_ENCRYPT | CRD_F_IV_EXPLICIT);
                let descs = [with_iv(enc, &[9; 8]), crda];
                run_iov(sid, &mut pkt, &cuts, &descs, Some(&mut tag)).unwrap();
                (pkt[aad.len()..].to_vec(), tag)
            };
            let mut crda = desc(mac, 0, 8, 0, CRD_F_ESN);
            crda.set_crd_esn(esn);
            assert_eq!(
                run_aad(&[spi, sn].concat(), crda),
                run_aad(&[spi, esn, sn].concat(), desc(mac, 0, 12, 0, 0)),
                "alg {alg}"
            );
        }
    }

    /// RFC 4543, 3.3: with extended sequence numbers AES-GMAC covers the SPI, the whole number
    /// and all that follows, whatever its length. The tag is the one of the same bytes in a row,
    /// which the published packets hold; and no bit of the packet is left out (the C leaves out
    /// eight bytes, `docs/OPENBSD_BUGS.md` row 759).
    #[test]
    fn gmac_with_the_esn_covers_every_byte_of_the_packet() {
        let _g = fw();
        let material = [hex(GCM_KEY), hex(GCM_SALT)].concat();
        let algs = [CRYPTO_AES_GMAC, CRYPTO_AES_128_GMAC].map(|a| ini(a, &material));
        let sid = crypto_newsession(&algs, 0).unwrap();
        let gmac = |data: &[u8], esn: Option<[u8; 4]>| {
            let n = data.len() as i32;
            let mut pkt = [data, &[0; 8]].concat();
            let cuts = [3, pkt.len() - 3];
            let enc = desc(
                CRYPTO_AES_GMAC,
                n + 8,
                0,
                n,
                CRD_F_ENCRYPT | CRD_F_IV_EXPLICIT,
            );
            let mut auth = desc(CRYPTO_AES_128_GMAC, 0, n, 0, 0);
            if let Some(esn) = esn {
                auth.set_crd_esn(esn);
                auth.crd_flags |= CRD_F_ESN;
            }
            let descs = [auth, with_iv(enc, &hex(GCM_IV))];
            let mut tag = [0u8; 16];
            run_iov(sid, &mut pkt, &cuts, &descs, Some(&mut tag)).unwrap();
            tag
        };

        let (spi, esn) = ([1u8, 2, 3, 4], [5u8, 6, 7, 8]);
        // The low half of the number, an IV and a payload, cut at every length.
        let rest: Vec<u8> = (0..100).map(|i| 0x40 ^ i as u8).collect();
        for len in 4..=rest.len() {
            let data = [&spi[..], &rest[..len]].concat();
            let tag = gmac(&data, Some(esn));
            let want = gmac(&[&spi[..], &esn, &rest[..len]].concat(), None);
            assert_eq!(tag, want, "{len} bytes behind the SPI");
            if len % 16 < 2 {
                for bit in 0..data.len() * 8 {
                    let mut other = data.clone();
                    other[bit / 8] ^= 1 << (bit % 8);
                    assert_ne!(gmac(&other, Some(esn)), tag, "bit {bit} of {len} bytes");
                }
            }
        }
    }

    /// What the C would read or write past, or call through NULL, is `EINVAL`, the buffer as it
    /// was where nothing had to be written first.
    #[test]
    fn requests_out_of_bounds_are_refused() {
        let _g = fw();
        let key = hmac_key();
        // A session of nothing; a key shorter than its length says; a negative length.
        assert_eq!(crypto_newsession(&[], 0), Err(Errno::EINVAL));
        for (alg, klen) in [
            (CRYPTO_AES_CBC, 256),
            (CRYPTO_SHA1_HMAC, 200),
            (CRYPTO_AES_256_GMAC, 288),
            (CRYPTO_SHA1_HMAC, -8),
        ] {
            let c = Cryptoini::new(alg, klen, &key);
            assert_eq!(crypto_newsession(&[c], 0), Err(Errno::EINVAL), "alg {alg}");
        }

        let c = [
            ini(CRYPTO_AES_CBC, &key),
            ini(CRYPTO_SHA1_HMAC, &key),
            ini(CRYPTO_DEFLATE_COMP, &[]),
        ];
        let sid = crypto_newsession(&c, 0).unwrap();
        let mut buf = pt48();
        // Negative lengths, a place past the end, and no place or a short one for the MAC.
        let enc = |skip, len| with_iv(desc(CRYPTO_AES_CBC, skip, len, 0, ENC_EXPLICIT), &[1; 16]);
        let mac = |len| desc(CRYPTO_SHA1_HMAC, 0, len, 0, 0);
        for d in [
            enc(0, -16),
            enc(49, 16),
            enc(-1, 16),
            desc(CRYPTO_DEFLATE_COMP, 0, -1, 0, CRD_F_COMP),
            mac(-1),
            mac(48),
        ] {
            assert_eq!(
                run_iov(sid, &mut buf, &[48], &[d], None),
                Err(Errno::EINVAL)
            );
            let mut m = chain(&pt48(), &[20, 28]);
            if d.crd_alg != CRYPTO_SHA1_HMAC || d.crd_len < 0 {
                assert_eq!(run_mbuf(sid, &mut m, &[d]), Err(Errno::EINVAL));
            }
            assert_eq!(chain_bytes(&m), pt48());
        }
        let mut short = [0u8; 11];
        assert_eq!(
            run_iov(sid, &mut buf, &[48], &[mac(48)], Some(&mut short)),
            Err(Errno::EINVAL)
        );
        assert_eq!((buf, short), (pt48(), [0; 11]));

        // AES-GMAC with data to encrypt; one half of a combined mode; a combined mode's half
        // with a plain cipher.
        let gkey = [3u8; 20];
        let c = [
            ini(CRYPTO_AES_GMAC, &gkey),
            ini(CRYPTO_AES_128_GMAC, &gkey),
            ini(CRYPTO_AES_CBC, &gkey[..16]),
        ];
        let sid = crypto_newsession(&c, 0).unwrap();
        let gmac = desc(CRYPTO_AES_GMAC, 32, 16, 0, ENC_EXPLICIT);
        let auth = desc(CRYPTO_AES_128_GMAC, 0, 16, 0, 0);
        for descs in [&[gmac, auth][..], &[gmac], &[auth], &[auth, enc(0, 16)]] {
            let mut buf = pt48();
            let mut tag = [0u8; 16];
            assert_eq!(
                run_iov(sid, &mut buf, &[48], descs, Some(&mut tag)),
                Err(Errno::EINVAL)
            );
            assert_eq!((buf, tag), (pt48(), [0; 16]));
        }
    }

    /// `docs/OPENBSD_BUGS.md` row 494: the session number one past the table, to free and to use.
    #[test]
    fn a_session_number_past_the_table_is_refused() {
        let _g = fw();
        let sid = crypto_newsession(&[ini(CRYPTO_ESN, &[])], 0).unwrap();
        let n = swcr_sesnum() as u64;
        let mut buf = [0u8; 16];
        for lid in [0, n, n + 1, 0xffff_ffff] {
            let sid = (sid & !0xffff_ffff) | lid;
            let d = desc(CRYPTO_ESN, 0, 0, 0, 0);
            assert_eq!(
                run_iov(sid, &mut buf, &[16], &[d], None),
                Err(Errno::ENOENT)
            );
            assert_eq!(crypto_freesession(sid), Err(Errno::EINVAL));
        }
    }

    /// A card that asks to restart every request.
    struct Card;

    impl CryptoDriver for Card {
        fn newsession(
            &self,
            _w: &mut KernelWitness,
            _hid: u32,
            _cri: &[Cryptoini<'_>],
        ) -> Result<u32, Errno> {
            Ok(100)
        }

        fn process(
            &self,
            _w: &mut KernelWitness,
            _crp: &mut Cryptop,
            _d: &mut CrpData<'_>,
        ) -> Result<(), Errno> {
            Err(Errno::ERESTART)
        }

        fn freesession(&self, _w: &mut KernelWitness, _sid: u64) -> Result<(), Errno> {
            Ok(())
        }
    }

    /// The path ESP takes when a card goes away under its SA: the session is made again on this
    /// driver from the request's descriptors and the keys lent with it, and the caller's second
    /// invocation does the work.
    #[test]
    fn a_request_migrates_from_a_card_with_its_keys() {
        let _g = fw();
        let hw = crypto_get_driverid(0).unwrap();
        let mut algs = [0; CRYPTO_ALGORITHM_MAX + 1];
        algs[CRYPTO_AES_CBC as usize] = CRYPTO_ALG_FLAG_SUPPORTED;
        algs[CRYPTO_SHA1_HMAC as usize] = CRYPTO_ALG_FLAG_SUPPORTED;
        crypto_register(hw, &algs, &Card).unwrap();

        let (_, ekey, _, want) = cbc_cases().swap_remove(3);
        let akey = hmac_key();
        let c = [ini(CRYPTO_AES_CBC, &ekey), ini(CRYPTO_SHA1_HMAC, &akey)];
        let sid = crypto_newsession(&c, 0).unwrap();
        assert_eq!(sid, (u64::from(hw) << 32) | 100);

        let iv: Vec<u8> = (0..16u8).collect();
        let mut crp = crypto_getreq(2).unwrap();
        crp.crp_sid = sid;
        crp.crp_flags = CRYPTO_F_IOV;
        crp.desc_mut()[0] = with_iv(desc(CRYPTO_AES_CBC, 0, 48, 0, ENC_EXPLICIT), &iv);
        crp.desc_mut()[0].crd_klen = 128;
        crp.desc_mut()[1] = desc(CRYPTO_SHA1_HMAC, 0, 48, 0, 0);
        crp.desc_mut()[1].crd_klen = akey.len() as i32 * 8;
        crp.desc_mut()[1].crd_key = CrpKey::Second;

        let mut buf = pt48();
        let mut mac = [0u8; 12];
        let mut segs = split(&mut buf, &[19, 29]);
        let mut d = CrpData {
            buf: CryptoBuf::Iov(Ciov::new(&mut segs)),
            mac: Some(&mut mac),
            keys: [&ekey, &akey],
        };
        assert_eq!(crypto_invoke(&mut crp, &mut d), Err(Errno::EAGAIN));
        assert_eq!(crp.crp_sid >> 32, 0, "the software driver's");
        crypto_invoke(&mut crp, &mut d).unwrap();
        assert_eq!(buf, want);
        // The MAC of the ciphertext, by a session of the driver's own.
        let sid = crypto_newsession(&c[1..], 0).unwrap();
        assert_eq!(sid >> 32, 0, "the card is gone");
        let mut again = [0u8; 12];
        let d = desc(CRYPTO_SHA1_HMAC, 0, 48, 0, 0);
        run_iov(sid, &mut buf, &[48], &[d], Some(&mut again)).unwrap();
        assert_eq!(mac, again);
    }

    /// Cuts of `len` bytes into up to seven segments, empty ones among them.
    fn cuts(r: &mut XorShift, len: usize) -> Vec<usize> {
        let mut at: Vec<usize> = (0..r.below(7)).map(|_| r.below(len + 1)).collect();
        at.push(len);
        at.sort_unstable();
        let mut from = 0;
        at.into_iter()
            .map(|a| {
                let c = a - from;
                from = a;
                c
            })
            .collect()
    }

    /// Every cipher and every authenticator gives over any layout of the buffer, segments or
    /// mbufs, what it gives over one piece; and a cipher's inverse gives the data back.
    #[test]
    fn random_layouts_give_what_one_piece_gives() {
        let _g = fw();
        let mut r = XorShift::new(0x0820_2612);
        let ciphers = [
            (CRYPTO_3DES_CBC, 24, 8),
            (CRYPTO_BLF_CBC, 16, 8),
            (CRYPTO_CAST_CBC, 16, 8),
            (CRYPTO_AES_CBC, 32, 16),
            (CRYPTO_AES_CTR, 20, 16),
            (CRYPTO_AES_XTS, 64, 16),
        ];
        let hmacs = hmac_cases().into_iter().map(|(alg, ..)| (alg, 24));
        let pairs = [
            (CRYPTO_AES_GCM_16, CRYPTO_AES_128_GMAC, 20),
            (CRYPTO_AES_GCM_16, CRYPTO_AES_192_GMAC, 28),
            (CRYPTO_AES_GCM_16, CRYPTO_AES_256_GMAC, 36),
            (CRYPTO_CHACHA20_POLY1305, CRYPTO_CHACHA20_POLY1305_MAC, 36),
            (CRYPTO_AES_GMAC, CRYPTO_AES_128_GMAC, 20),
        ];

        // Each case: the session's algorithms and keys, and a request made of a length.
        type Make = Box<dyn Fn(&mut XorShift, usize, bool) -> Vec<Cryptodesc>>;
        let mut cases: Vec<(Vec<(i32, usize)>, Make)> = Vec::new();
        for (alg, klen, blks) in ciphers {
            cases.push((
                vec![(alg, klen)],
                Box::new(move |r, len, enc| {
                    let skip = r.below(len / 2);
                    let n = (len - skip) / blks * blks;
                    let flags = if enc { ENC_EXPLICIT } else { DEC_EXPLICIT };
                    vec![with_iv(
                        desc(alg, skip as i32, n as i32, 0, flags),
                        &[5; 16],
                    )]
                }),
            ));
        }
        for (alg, klen) in hmacs {
            cases.push((
                vec![(alg, klen)],
                Box::new(move |r, len, _| {
                    let skip = r.below(len / 2);
                    vec![desc(alg, skip as i32, (len - skip) as i32, len as i32, 0)]
                }),
            ));
        }
        for (alg, mac, klen) in pairs {
            cases.push((
                vec![(alg, klen), (mac, klen)],
                Box::new(move |r, len, enc| {
                    let aad = r.below(len / 2);
                    let n = if alg == CRYPTO_AES_GMAC { 0 } else { len - aad };
                    let flags = if enc { ENC_EXPLICIT } else { DEC_EXPLICIT };
                    vec![
                        desc(mac, 0, aad as i32, len as i32, 0),
                        with_iv(desc(alg, aad as i32, n as i32, 0, flags), &[5; 8]),
                    ]
                }),
            ));
        }

        for (algs, make) in cases {
            let keys: Vec<Vec<u8>> = {
                // Both algorithms of a pair take the same material.
                let key = r.bytes(algs[0].1);
                algs.iter().map(|_| key.clone()).collect()
            };
            let c: Vec<Cryptoini<'_>> = algs.iter().zip(&keys).map(|(a, k)| ini(a.0, k)).collect();
            let sid = crypto_newsession(&c, 0).unwrap();
            let is_mac = algs.len() == 2 || hmac_cases().iter().any(|h| h.0 == algs[0].0);
            for round in 0..24 {
                let len = 40 + r.below(300);
                let data = r.bytes(len);
                let seed = r.next_u64();
                let enc = make(&mut XorShift::new(seed), len, true);
                let dec = make(&mut XorShift::new(seed), len, false);
                let what = format!("algs {algs:?} round {round}");

                let mut flat = data.clone();
                let mut mac = [0u8; 64];
                run_iov(sid, &mut flat, &[len], &enc, Some(&mut mac)).unwrap();

                let cuts_i = cuts(&mut r, len);
                let mut buf = data.clone();
                let mut mac_i = [0u8; 64];
                run_iov(sid, &mut buf, &cuts_i, &enc, Some(&mut mac_i)).unwrap();
                assert_eq!((&buf, mac_i), (&flat, mac), "{what} iovecs {cuts_i:?}");

                let cuts_m = cuts(&mut r, len);
                let mut m = chain(&data, &cuts_m);
                run_mbuf(sid, &mut m, &enc).unwrap();
                let out = chain_bytes(&m);
                assert_eq!(out[..len], flat[..], "{what} mbufs {cuts_m:?}");
                assert_eq!(
                    out[len..],
                    mac[..out.len() - len],
                    "{what} mbufs {cuts_m:?}"
                );
                assert_eq!(out.len() > len, is_mac);

                run_iov(sid, &mut buf, &cuts_m, &dec, Some(&mut mac_i)).unwrap();
                assert_eq!((&buf, mac_i), (&data, mac), "{what} back");
            }
            crypto_freesession(sid).unwrap();
        }
    }
}
/* </TESTS> */

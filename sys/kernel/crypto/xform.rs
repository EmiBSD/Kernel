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
 * The authors of this code are John Ioannidis (ji@tla.org),
 * Angelos D. Keromytis (kermit@csd.uch.gr),
 * Niels Provos (provos@physnet.uni-hamburg.de),
 * Damien Miller (djm@mindrot.org) and
 * Mike Belopuhov (mikeb@openbsd.org).
 *
 * This code was written by John Ioannidis for BSD/OS in Athens, Greece,
 * in November 1995.
 *
 * Ported to OpenBSD and NetBSD, with additional transforms, in December 1996,
 * by Angelos D. Keromytis.
 *
 * Additional transforms and features in 1997 and 1998 by Angelos D. Keromytis
 * and Niels Provos.
 *
 * Additional features in 1999 by Angelos D. Keromytis.
 *
 * AES XTS implementation in 2008 by Damien Miller
 *
 * AES-GCM-16 and Chacha20-Poly1305 AEAD modes by Mike Belopuhov.
 *
 * Copyright (C) 1995, 1996, 1997, 1998, 1999 by John Ioannidis,
 * Angelos D. Keromytis and Niels Provos.
 *
 * Copyright (C) 2001, Angelos D. Keromytis.
 *
 * Copyright (C) 2008, Damien Miller
 *
 * Copyright (C) 2010, 2015, Mike Belopuhov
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
//! The transform tables of the software crypto driver: for each cipher an [`EncXform`] (block
//! and IV sizes, key limits, the maker of its key schedule), for each authenticator an
//! [`AuthHash`] (sizes and the maker of its context), and the contexts themselves,
//! [`Kschedule`] and [`AuthCtx`], whose methods are the C's encrypt/decrypt/setkey/reinit and
//! Setkey/Reinit/Update/Final. `cryptosoft.c` drives them; `ip_esp.c`, `ip_ah.c` and
//! `ip_ipcomp.c` pick the rows by algorithm.
//!
//! Upstream: sys/crypto/xform.h @ 3ce1f3f79392, sys/crypto/xform.c @ 3ce1f3f79392
//! LZ: sys/crypto/xform.rs@e8249449d905
//!
//! ## Redesign
//! - `struct auth_hash`'s five functions over a `void *` context and `struct enc_xform`'s four
//!   (LZ: `fn` pointers over [`AuthCtx`] and [`Kschedule`], each checking at run time that the
//!   context was of its own kind, `bad_ctx`) are methods of the two enums: one exhaustive
//!   `match` each, over the contexts of the leaf crate `crypto`. A row's only function makes
//!   its context (`AuthHash::ctx`, `EncXform::schedule`), so a context can only be run by its
//!   own transform, and `bad_ctx` has no case left.
//! - Not traits (decision 46): the C copies an authenticator's context to the stack for every
//!   packet (`cryptosoft.c`'s `bcopy` of `sw_ictx` into a `union authctx`), which a `dyn`
//!   object cannot do without an allocation, and the set is closed, the union's own.
//! - What the C tells by a `NULL` function: a cipher with a `reinit` handles its IV itself
//!   ([`EncXform::has_reinit`]), and AES-GMAC, a "cipher" with no function at all, has the
//!   schedule [`Kschedule::None`].
//! - A [`Kschedule`] owns its context in one malloc(9) block of `M_CRYPTO_DATA`, as
//!   `swcr_newsession`'s `malloc(txf->ctxsize, M_CRYPTO_DATA, M_NOWAIT | M_ZERO)`, each of its
//!   own size (LZ: a `Box` of the enum, the size of the largest).
//! - The wipes: every context of the leaf crate zeroes itself when dropped, through
//!   `hal::mem::explicit_bzero`; [`AesCtrCtx`] and [`AesXtsCtx`] add their counter block and
//!   tweak. So a dropped [`AuthCtx`] or [`Kschedule`] is a wiped one. A context is made
//!   zeroed, put in its memory and keyed there: the `setkey`s write in place, since a move
//!   would leave a copy of the schedule that no `Drop` reaches.
//! - N8.1b: so is what a transform makes, as in the C: a cipher runs in place on the caller's
//!   block (LZ, and here until then, on a copy, with the result returned and copied back), the
//!   tweak of AES-XTS is encrypted where it stays, and `Final` writes at the front of the
//!   caller's buffer. The one secret block with a place of its own is AES-CTR's keystream,
//!   wiped as the C wipes it; AES-XTS xors the tweak into the data itself, so there is no
//!   second copy of it to wipe (the C's `block`), and out of line, since a release that
//!   inlined the two loops kept half of the tweak in the frame while the cipher ran.
//!
//! ## Deviations
//! - The header and the file share this module.
//! - The functions take slices where the C takes a pointer and a length (`Update`'s
//!   `u_int16_t` length is gone, and with it the 16-bit truncation of a long run), an IV is
//!   its 8 bytes ([`XFORM_IVSIZE`]), and a block is a slice of at least the block size.
//!   `setkey` returns `Result<(), Errno>` for the `int` (< 0 is failure); `Update` returns
//!   nothing, as the C's is always 0. `Final` writes `hashsize` bytes at the front of a
//!   buffer of `AALG_MAX_RESULT_LEN`, the one its callers have.
//! - `des3_setkey` and `blf_setkey` refuse a key shorter than the C reads (24 bytes, and 1
//!   byte); `AES_GMAC_Setkey`, `Chacha20_Poly1305_Setkey` and the AES setkeys report an invalid
//!   key size.
//! - [`CompAlgo`]'s `compress` and `decompress` return the output as a `Vec<u8>` or an error
//!   where the C returns its length (0 for failure) and the buffer through `u_int8_t **`;
//!   `deflate_compress` and `deflate_decompress` call `xform_ipcomp.c`'s `deflate_global`.
//! - The names of the tables are the C's, in lower case (`enc_xform_aes`).

use alloc::vec::Vec;

use hal::mem::explicit_bzero;
use hal::mem::malloc::{M_NOWAIT, MBox};

use ::crypto::aead::chachapoly::{
    CHACHA20_KEYSIZE, CHACHA20_NONCE, CHACHA20_SALT, Chacha20Ctx, Chacha20Poly1305Ctx,
    POLY1305_BLOCK_LEN, POLY1305_TAGLEN,
};
use ::crypto::cipher::aes::AesCtx;
use ::crypto::cipher::blf::BlfCtx;
use ::crypto::cipher::cast::CastKey;
use ::crypto::cipher::des_locl::DesKeySchedule;
use ::crypto::cipher::ecb3_enc::des_ecb3_encrypt;
use ::crypto::cipher::rijndael::RijndaelCtx;
use ::crypto::hash::md5::Md5Ctx;
use ::crypto::hash::rmd160::Rmd160Ctx;
use ::crypto::hash::sha1::Sha1Ctx;
use ::crypto::hash::sha2::{Sha256Ctx, Sha384Ctx, Sha512Ctx};
use ::crypto::mac::gmac::{AesGmacCtx, GMAC_BLOCK_LEN, GMAC_DIGEST_LEN};
use sysdefs::base::errno::Errno;

use crate::assert::kpanic;
use crate::crypto::cryptodev::{
    AALG_MAX_RESULT_LEN, CHACHA20_BLOCK_LEN, CRYPTO_3DES_CBC, CRYPTO_AES_128_GMAC,
    CRYPTO_AES_192_GMAC, CRYPTO_AES_256_GMAC, CRYPTO_AES_CBC, CRYPTO_AES_CTR, CRYPTO_AES_GCM_16,
    CRYPTO_AES_GMAC, CRYPTO_AES_XTS, CRYPTO_BLF_CBC, CRYPTO_CAST_CBC, CRYPTO_CHACHA20_POLY1305,
    CRYPTO_CHACHA20_POLY1305_MAC, CRYPTO_DEFLATE_COMP, CRYPTO_MD5_HMAC, CRYPTO_NULL,
    CRYPTO_RIPEMD160_HMAC, CRYPTO_SHA1_HMAC, CRYPTO_SHA2_256_HMAC, CRYPTO_SHA2_384_HMAC,
    CRYPTO_SHA2_512_HMAC, HMAC_MD5_BLOCK_LEN, HMAC_RIPEMD160_BLOCK_LEN, HMAC_SHA1_BLOCK_LEN,
    HMAC_SHA2_256_BLOCK_LEN, HMAC_SHA2_384_BLOCK_LEN, HMAC_SHA2_512_BLOCK_LEN, M_CRYPTO_DATA,
};
use crate::crypto::xform_ipcomp::deflate_global;

/// `AESCTR_NONCESIZE`.
pub const AESCTR_NONCESIZE: usize = 4;
/// `AESCTR_IVSIZE`.
pub const AESCTR_IVSIZE: usize = 8;
/// `AESCTR_BLOCKSIZE`.
pub const AESCTR_BLOCKSIZE: usize = 16;
/// `AES_XTS_BLOCKSIZE`.
pub const AES_XTS_BLOCKSIZE: usize = 16;
/// `AES_XTS_IVSIZE`.
pub const AES_XTS_IVSIZE: usize = 8;
/// `AES_XTS_ALPHA`: GF(2^128) generator polynomial.
pub const AES_XTS_ALPHA: u8 = 0x87;
/// The bytes of the IV a `reinit` takes: the `ivsize` of every transform that has one.
pub const XFORM_IVSIZE: usize = 8;

/// `union authctx`: the context of a hash or MAC in progress, made by its row
/// ([`AuthHash::ctx`], the C's `Init`). Copied onto the stack for a packet by
/// [`AuthCtx::copy_from`], and not `Clone`: a keyed one returned by value would be left behind
/// where it was made. Each context wipes itself when dropped.
// The C union is as big as its largest member too.
#[allow(clippy::large_enum_variant)]
pub enum AuthCtx {
    /// `md5ctx`.
    Md5(Md5Ctx),
    /// `sha1ctx`.
    Sha1(Sha1Ctx),
    /// `rmd160ctx`.
    Rmd160(Rmd160Ctx),
    /// `sha2_ctx` of SHA-256.
    Sha256(Sha256Ctx),
    /// `sha2_ctx` of SHA-384.
    Sha384(Sha384Ctx),
    /// `sha2_ctx` of SHA-512.
    Sha512(Sha512Ctx),
    /// `aes_gmac_ctx`.
    AesGmac(AesGmacCtx),
    /// `CHACHA20_POLY1305_CTX`.
    Chacha20Poly1305(Chacha20Poly1305Ctx),
}

impl AuthCtx {
    /// `Setkey`: `AES_GMAC_Setkey` or `Chacha20_Poly1305_Setkey`; a plain hash has none (the
    /// C's `NULL`) and refuses.
    pub fn setkey(&mut self, key: &[u8]) -> Result<(), Errno> {
        match self {
            AuthCtx::AesGmac(x) => x.setkey(key),
            AuthCtx::Chacha20Poly1305(x) => {
                let key = key.first_chunk().ok_or(Errno::EINVAL)?;
                x.setkey(key);
                Ok(())
            }
            AuthCtx::Md5(_)
            | AuthCtx::Sha1(_)
            | AuthCtx::Rmd160(_)
            | AuthCtx::Sha256(_)
            | AuthCtx::Sha384(_)
            | AuthCtx::Sha512(_) => Err(Errno::EINVAL),
        }
    }

    /// `Reinit`: starts a message under `iv`: `AES_GMAC_Reinit` or `Chacha20_Poly1305_Reinit`.
    /// `panic(9)` for a plain hash, where the C would call `NULL`.
    pub fn reinit(&mut self, iv: &[u8; XFORM_IVSIZE]) {
        match self {
            AuthCtx::AesGmac(x) => x.reinit(iv),
            AuthCtx::Chacha20Poly1305(x) => x.reinit(iv),
            AuthCtx::Md5(_)
            | AuthCtx::Sha1(_)
            | AuthCtx::Rmd160(_)
            | AuthCtx::Sha256(_)
            | AuthCtx::Sha384(_)
            | AuthCtx::Sha512(_) => kpanic(format_args!("xform: a hash has no Reinit")),
        }
    }

    /// `bcopy(sw_ictx, &ctx, axf->ctxsize)`: this context, one of the same row, becomes a copy
    /// of `source` where it lives. `panic(9)` for a context of another row, which the C would
    /// read as its own.
    pub fn copy_from(&mut self, source: &AuthCtx) {
        match (self, source) {
            (AuthCtx::Md5(x), AuthCtx::Md5(y)) => x.clone_from(y),
            (AuthCtx::Sha1(x), AuthCtx::Sha1(y)) => x.clone_from(y),
            (AuthCtx::Rmd160(x), AuthCtx::Rmd160(y)) => x.clone_from(y),
            (AuthCtx::Sha256(x), AuthCtx::Sha256(y)) => x.clone_from(y),
            (AuthCtx::Sha384(x), AuthCtx::Sha384(y)) => x.clone_from(y),
            (AuthCtx::Sha512(x), AuthCtx::Sha512(y)) => x.clone_from(y),
            (AuthCtx::AesGmac(x), AuthCtx::AesGmac(y)) => x.clone_from(y),
            (AuthCtx::Chacha20Poly1305(x), AuthCtx::Chacha20Poly1305(y)) => x.clone_from(y),
            _ => kpanic(format_args!("xform: a context of another algorithm")),
        }
    }

    /// `Update`: `data` hashed.
    pub fn update(&mut self, data: &[u8]) {
        match self {
            AuthCtx::Md5(x) => x.update(data),
            AuthCtx::Sha1(x) => x.update(data),
            AuthCtx::Rmd160(x) => x.update(data),
            AuthCtx::Sha256(x) => x.update(data),
            AuthCtx::Sha384(x) => x.update(data),
            AuthCtx::Sha512(x) => x.update(data),
            AuthCtx::AesGmac(x) => x.update(data),
            AuthCtx::Chacha20Poly1305(x) => x.update(data),
        }
    }

    /// `Final`: the digest, `hashsize` bytes at the front of `digest`.
    pub fn finalize(&mut self, digest: &mut [u8; AALG_MAX_RESULT_LEN]) {
        /// The front of `digest` as the place a `Final` writes to.
        fn front<const N: usize>(digest: &mut [u8; AALG_MAX_RESULT_LEN]) -> &mut [u8; N] {
            const { assert!(N <= AALG_MAX_RESULT_LEN) };
            &mut digest.as_chunks_mut().0[0]
        }
        match self {
            AuthCtx::Md5(x) => x.finalize(front(digest)),
            AuthCtx::Sha1(x) => x.finalize(front(digest)),
            AuthCtx::Rmd160(x) => x.finalize(front(digest)),
            AuthCtx::Sha256(x) => x.finalize(front(digest)),
            AuthCtx::Sha384(x) => x.finalize(front(digest)),
            AuthCtx::Sha512(x) => x.finalize(front(digest)),
            AuthCtx::AesGmac(x) => x.finalize(front(digest)),
            AuthCtx::Chacha20Poly1305(x) => x.finalize(front(digest)),
        }
    }
}

/// `struct aes_ctr_ctx`: the key schedule of AES-CTR and AES-GCM.
#[derive(Default)]
pub struct AesCtrCtx {
    /// `ac_key`.
    ac_key: AesCtx,
    /// `ac_block`: the counter block (nonce, IV, counter).
    ac_block: [u8; AESCTR_BLOCKSIZE],
}

impl AesCtrCtx {
    /// Zeroes the counter block and the key.
    fn zeroize(&mut self) {
        self.ac_key.zeroize();
        explicit_bzero(&mut self.ac_block);
    }
}

impl Drop for AesCtrCtx {
    /// Wipes the counter block (salt, IV, counter) and the key: the whole context is zeroed,
    /// as `swcr_freesession`'s `explicit_bzero` of the schedule does.
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// `struct aes_xts_ctx`: the key schedule of AES-XTS.
#[derive(Default)]
pub struct AesXtsCtx {
    /// `key1`: the data key.
    key1: RijndaelCtx,
    /// `key2`: the tweak key.
    key2: RijndaelCtx,
    /// `tweak`.
    tweak: [u8; AES_XTS_BLOCKSIZE],
}

impl AesXtsCtx {
    /// Zeroes the tweak and the two keys.
    fn zeroize(&mut self) {
        self.key1.zeroize();
        self.key2.zeroize();
        explicit_bzero(&mut self.tweak);
    }
}

impl Drop for AesXtsCtx {
    /// Wipes the tweak (`E_k2` of the block number, derived from the key) and the two keys:
    /// the whole context is zeroed, as `swcr_freesession` does.
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// The key schedule of a cipher (`sw_kschedule`), made by its row ([`EncXform::schedule`]):
/// the transform's own context, in malloc(9) memory of its own size (the C's `ctxsize`).
pub enum Kschedule {
    /// AES-GMAC: a "cipher" that encrypts nothing and has no function in the C.
    None,
    /// The NULL cipher: no key and the data left as it is.
    Null,
    /// 3DES: the three DES key schedules.
    Des3(MBox<[DesKeySchedule; 3]>),
    /// Blowfish.
    Blf(MBox<BlfCtx>),
    /// CAST-128.
    Cast(MBox<CastKey>),
    /// AES-CBC.
    Aes(MBox<AesCtx>),
    /// AES-CTR.
    AesCtr(MBox<AesCtrCtx>),
    /// AES-GCM: AES-CTR whose counter starts at 1.
    AesGcm(MBox<AesCtrCtx>),
    /// AES-XTS.
    AesXts(MBox<AesXtsCtx>),
    /// ChaCha20-Poly1305's cipher side.
    Chacha20(MBox<Chacha20Ctx>),
}

impl Kschedule {
    /// `setkey`: the schedule of `key`.
    pub fn setkey(&mut self, key: &[u8]) -> Result<(), Errno> {
        match self {
            Kschedule::None => Ok(()),
            Kschedule::Null => {
                null_setkey(key);
                Ok(())
            }
            Kschedule::Des3(k) => des3_setkey(k, key),
            Kschedule::Blf(k) => blf_setkey(k, key),
            Kschedule::Cast(k) => {
                cast5_setkey(k, key);
                Ok(())
            }
            Kschedule::Aes(k) => aes_setkey(k, key),
            Kschedule::AesCtr(k) | Kschedule::AesGcm(k) => aes_ctr_setkey(k, key),
            Kschedule::AesXts(k) => aes_xts_setkey(k, key),
            Kschedule::Chacha20(k) => chacha20_setkey(k, key),
        }
    }

    /// `reinit`: starts a message under `iv`, for a transform whose row says it has one
    /// ([`EncXform::has_reinit`]); nothing for the others.
    pub fn reinit(&mut self, iv: &[u8; XFORM_IVSIZE]) {
        match self {
            Kschedule::AesCtr(k) => aes_ctr_reinit(k, *iv),
            Kschedule::AesGcm(k) => aes_gcm_reinit(k, *iv),
            Kschedule::AesXts(k) => aes_xts_reinit(k, *iv),
            Kschedule::Chacha20(k) => k.reinit(iv),
            Kschedule::None
            | Kschedule::Null
            | Kschedule::Des3(_)
            | Kschedule::Blf(_)
            | Kschedule::Cast(_)
            | Kschedule::Aes(_) => {}
        }
    }

    /// `encrypt`: one block, in place. `panic(9)` for AES-GMAC, where the C would call `NULL`.
    #[inline]
    pub fn encrypt(&mut self, blk: &mut [u8]) {
        match self {
            Kschedule::None => kpanic(format_args!("xform: AES-GMAC encrypts nothing")),
            Kschedule::Null => null_encrypt(blk),
            Kschedule::Des3(k) => des3_encrypt(k, blk),
            Kschedule::Blf(k) => blf_encrypt(k, blk),
            Kschedule::Cast(k) => cast5_encrypt(k, blk),
            Kschedule::Aes(k) => aes_encrypt(k, blk),
            Kschedule::AesCtr(k) | Kschedule::AesGcm(k) => aes_ctr_crypt(k, blk),
            Kschedule::AesXts(k) => aes_xts_encrypt(k, blk),
            Kschedule::Chacha20(k) => chacha20_crypt(k, blk),
        }
    }

    /// `decrypt`: one block, in place. `panic(9)` for AES-GMAC, where the C would call `NULL`.
    #[inline]
    pub fn decrypt(&mut self, blk: &mut [u8]) {
        match self {
            Kschedule::None => kpanic(format_args!("xform: AES-GMAC decrypts nothing")),
            Kschedule::Null => null_decrypt(blk),
            Kschedule::Des3(k) => des3_decrypt(k, blk),
            Kschedule::Blf(k) => blf_decrypt(k, blk),
            Kschedule::Cast(k) => cast5_decrypt(k, blk),
            Kschedule::Aes(k) => aes_decrypt(k, blk),
            Kschedule::AesCtr(k) | Kschedule::AesGcm(k) => aes_ctr_crypt(k, blk),
            Kschedule::AesXts(k) => aes_xts_decrypt(k, blk),
            Kschedule::Chacha20(k) => chacha20_crypt(k, blk),
        }
    }
}

/// `struct auth_hash`: an authenticator.
pub struct AuthHash {
    /// `type`: the `CRYPTO_*` algorithm.
    pub type_: i32,
    /// `name`.
    pub name: &'static str,
    /// `keysize`.
    pub keysize: u16,
    /// `hashsize`.
    pub hashsize: u16,
    /// `authsize`: the bytes of the MAC that go on the wire.
    pub authsize: u16,
    /// `ctxsize`.
    pub ctxsize: u16,
    /// `blocksize`.
    pub blocksize: u16,
    /// `Init`: a fresh context.
    pub ctx: fn() -> AuthCtx,
}

/// `struct enc_xform`: a cipher.
pub struct EncXform {
    /// `type`: the `CRYPTO_*` algorithm.
    pub type_: i32,
    /// `name`.
    pub name: &'static str,
    /// `blocksize`.
    pub blocksize: u16,
    /// `ivsize`.
    pub ivsize: u16,
    /// `minkey`.
    pub minkey: u16,
    /// `maxkey`.
    pub maxkey: u16,
    /// `ctxsize`: 0 when the transform keeps no schedule.
    pub ctxsize: u16,
    /// `reinit != NULL`: the transform does all its IV handling itself.
    pub has_reinit: bool,
    /// The storage of a key schedule, zeroed (`malloc(ctxsize, M_CRYPTO_DATA, M_NOWAIT |
    /// M_ZERO)`); `None` when there is no memory.
    pub schedule: fn() -> Option<Kschedule>,
}

/// `struct comp_algo`: a compression algorithm.
pub struct CompAlgo {
    /// `type`: the `CRYPTO_*` algorithm.
    pub type_: i32,
    /// `name`.
    pub name: &'static str,
    /// `minlen`.
    pub minlen: usize,
    /// `compress`: the compressed form of the data, or why not.
    pub compress: fn(&[u8]) -> Result<Vec<u8>, Errno>,
    /// `decompress`.
    pub decompress: fn(&[u8]) -> Result<Vec<u8>, Errno>,
}

// Encryption instances

/// `enc_xform_3des`.
#[allow(non_upper_case_globals)] // the C name
pub static enc_xform_3des: EncXform = EncXform {
    type_: CRYPTO_3DES_CBC,
    name: "3DES",
    blocksize: 8,
    ivsize: 8,
    minkey: 24,
    maxkey: 24,
    ctxsize: 384,
    has_reinit: false,
    schedule: des3_schedule,
};

/// `enc_xform_blf`.
#[allow(non_upper_case_globals)] // the C name
pub static enc_xform_blf: EncXform = EncXform {
    type_: CRYPTO_BLF_CBC,
    name: "Blowfish",
    blocksize: 8,
    ivsize: 8,
    minkey: 5,
    maxkey: 56, // 448 bits, max key
    ctxsize: size_of::<BlfCtx>() as u16,
    has_reinit: false,
    schedule: blf_schedule,
};

/// `enc_xform_cast5`.
#[allow(non_upper_case_globals)] // the C name
pub static enc_xform_cast5: EncXform = EncXform {
    type_: CRYPTO_CAST_CBC,
    name: "CAST-128",
    blocksize: 8,
    ivsize: 8,
    minkey: 5,
    maxkey: 16,
    ctxsize: size_of::<CastKey>() as u16,
    has_reinit: false,
    schedule: cast5_schedule,
};

/// `enc_xform_aes`.
#[allow(non_upper_case_globals)] // the C name
pub static enc_xform_aes: EncXform = EncXform {
    type_: CRYPTO_AES_CBC,
    name: "AES",
    blocksize: 16,
    ivsize: 16,
    minkey: 16,
    maxkey: 32,
    ctxsize: size_of::<AesCtx>() as u16,
    has_reinit: false,
    schedule: aes_schedule,
};

/// `enc_xform_aes_ctr`.
#[allow(non_upper_case_globals)] // the C name
pub static enc_xform_aes_ctr: EncXform = EncXform {
    type_: CRYPTO_AES_CTR,
    name: "AES-CTR",
    blocksize: 16,
    ivsize: 8,
    minkey: 16 + 4,
    maxkey: 32 + 4,
    ctxsize: size_of::<AesCtrCtx>() as u16,
    has_reinit: true,
    schedule: aes_ctr_schedule,
};

/// `enc_xform_aes_gcm`.
#[allow(non_upper_case_globals)] // the C name
pub static enc_xform_aes_gcm: EncXform = EncXform {
    type_: CRYPTO_AES_GCM_16,
    name: "AES-GCM",
    blocksize: 1,
    ivsize: 8,
    minkey: 16 + 4,
    maxkey: 32 + 4,
    ctxsize: size_of::<AesCtrCtx>() as u16,
    has_reinit: true,
    schedule: aes_gcm_schedule,
};

/// `enc_xform_aes_gmac`.
#[allow(non_upper_case_globals)] // the C name
pub static enc_xform_aes_gmac: EncXform = EncXform {
    type_: CRYPTO_AES_GMAC,
    name: "AES-GMAC",
    blocksize: 1,
    ivsize: 8,
    minkey: 16 + 4,
    maxkey: 32 + 4,
    ctxsize: 0,
    has_reinit: false,
    schedule: || Some(Kschedule::None),
};

/// `enc_xform_aes_xts`.
#[allow(non_upper_case_globals)] // the C name
pub static enc_xform_aes_xts: EncXform = EncXform {
    type_: CRYPTO_AES_XTS,
    name: "AES-XTS",
    blocksize: 16,
    ivsize: 8,
    minkey: 32,
    maxkey: 64,
    ctxsize: size_of::<AesXtsCtx>() as u16,
    has_reinit: true,
    schedule: aes_xts_schedule,
};

/// `enc_xform_chacha20_poly1305`.
#[allow(non_upper_case_globals)] // the C name
pub static enc_xform_chacha20_poly1305: EncXform = EncXform {
    type_: CRYPTO_CHACHA20_POLY1305,
    name: "CHACHA20-POLY1305",
    blocksize: 1,
    ivsize: 8,
    minkey: 32 + 4,
    maxkey: 32 + 4,
    ctxsize: size_of::<Chacha20Ctx>() as u16,
    has_reinit: true,
    schedule: chacha20_schedule,
};

/// `enc_xform_null`.
#[allow(non_upper_case_globals)] // the C name
pub static enc_xform_null: EncXform = EncXform {
    type_: CRYPTO_NULL,
    name: "NULL",
    blocksize: 4,
    ivsize: 0,
    minkey: 0,
    maxkey: 256,
    ctxsize: 0,
    has_reinit: false,
    schedule: || Some(Kschedule::Null),
};

// Authentication instances

/// `auth_hash_hmac_md5_96`.
#[allow(non_upper_case_globals)] // the C name
pub static auth_hash_hmac_md5_96: AuthHash = AuthHash {
    type_: CRYPTO_MD5_HMAC,
    name: "HMAC-MD5",
    keysize: 16,
    hashsize: 16,
    authsize: 12,
    ctxsize: size_of::<Md5Ctx>() as u16,
    blocksize: HMAC_MD5_BLOCK_LEN as u16,
    ctx: || AuthCtx::Md5(Md5Ctx::new()),
};

/// `auth_hash_hmac_sha1_96`.
#[allow(non_upper_case_globals)] // the C name
pub static auth_hash_hmac_sha1_96: AuthHash = AuthHash {
    type_: CRYPTO_SHA1_HMAC,
    name: "HMAC-SHA1",
    keysize: 20,
    hashsize: 20,
    authsize: 12,
    ctxsize: size_of::<Sha1Ctx>() as u16,
    blocksize: HMAC_SHA1_BLOCK_LEN as u16,
    ctx: || AuthCtx::Sha1(Sha1Ctx::new()),
};

/// `auth_hash_hmac_ripemd_160_96`.
#[allow(non_upper_case_globals)] // the C name
pub static auth_hash_hmac_ripemd_160_96: AuthHash = AuthHash {
    type_: CRYPTO_RIPEMD160_HMAC,
    name: "HMAC-RIPEMD-160",
    keysize: 20,
    hashsize: 20,
    authsize: 12,
    ctxsize: size_of::<Rmd160Ctx>() as u16,
    blocksize: HMAC_RIPEMD160_BLOCK_LEN as u16,
    ctx: || AuthCtx::Rmd160(Rmd160Ctx::new()),
};

/// `auth_hash_hmac_sha2_256_128`.
#[allow(non_upper_case_globals)] // the C name
pub static auth_hash_hmac_sha2_256_128: AuthHash = AuthHash {
    type_: CRYPTO_SHA2_256_HMAC,
    name: "HMAC-SHA2-256",
    keysize: 32,
    hashsize: 32,
    authsize: 16,
    ctxsize: size_of::<Sha256Ctx>() as u16,
    blocksize: HMAC_SHA2_256_BLOCK_LEN as u16,
    ctx: || AuthCtx::Sha256(Sha256Ctx::new()),
};

/// `auth_hash_hmac_sha2_384_192`.
#[allow(non_upper_case_globals)] // the C name
pub static auth_hash_hmac_sha2_384_192: AuthHash = AuthHash {
    type_: CRYPTO_SHA2_384_HMAC,
    name: "HMAC-SHA2-384",
    keysize: 48,
    hashsize: 48,
    authsize: 24,
    ctxsize: size_of::<Sha384Ctx>() as u16,
    blocksize: HMAC_SHA2_384_BLOCK_LEN as u16,
    ctx: || AuthCtx::Sha384(Sha384Ctx::new()),
};

/// `auth_hash_hmac_sha2_512_256`.
#[allow(non_upper_case_globals)] // the C name
pub static auth_hash_hmac_sha2_512_256: AuthHash = AuthHash {
    type_: CRYPTO_SHA2_512_HMAC,
    name: "HMAC-SHA2-512",
    keysize: 64,
    hashsize: 64,
    authsize: 32,
    ctxsize: size_of::<Sha512Ctx>() as u16,
    blocksize: HMAC_SHA2_512_BLOCK_LEN as u16,
    ctx: || AuthCtx::Sha512(Sha512Ctx::new()),
};

/// `auth_hash_gmac_aes_128`.
#[allow(non_upper_case_globals)] // the C name
pub static auth_hash_gmac_aes_128: AuthHash = AuthHash {
    type_: CRYPTO_AES_128_GMAC,
    name: "GMAC-AES-128",
    keysize: 16 + 4,
    hashsize: GMAC_BLOCK_LEN as u16,
    authsize: GMAC_DIGEST_LEN as u16,
    ctxsize: size_of::<AesGmacCtx>() as u16,
    blocksize: AESCTR_BLOCKSIZE as u16,
    ctx: gmac_init,
};

/// `auth_hash_gmac_aes_192`.
#[allow(non_upper_case_globals)] // the C name
pub static auth_hash_gmac_aes_192: AuthHash = AuthHash {
    type_: CRYPTO_AES_192_GMAC,
    name: "GMAC-AES-192",
    keysize: 24 + 4,
    hashsize: GMAC_BLOCK_LEN as u16,
    authsize: GMAC_DIGEST_LEN as u16,
    ctxsize: size_of::<AesGmacCtx>() as u16,
    blocksize: AESCTR_BLOCKSIZE as u16,
    ctx: gmac_init,
};

/// `auth_hash_gmac_aes_256`.
#[allow(non_upper_case_globals)] // the C name
pub static auth_hash_gmac_aes_256: AuthHash = AuthHash {
    type_: CRYPTO_AES_256_GMAC,
    name: "GMAC-AES-256",
    keysize: 32 + 4,
    hashsize: GMAC_BLOCK_LEN as u16,
    authsize: GMAC_DIGEST_LEN as u16,
    ctxsize: size_of::<AesGmacCtx>() as u16,
    blocksize: AESCTR_BLOCKSIZE as u16,
    ctx: gmac_init,
};

/// `auth_hash_chacha20_poly1305`.
#[allow(non_upper_case_globals)] // the C name
pub static auth_hash_chacha20_poly1305: AuthHash = AuthHash {
    type_: CRYPTO_CHACHA20_POLY1305_MAC,
    name: "CHACHA20-POLY1305",
    keysize: (CHACHA20_KEYSIZE + CHACHA20_SALT) as u16,
    hashsize: POLY1305_BLOCK_LEN as u16,
    authsize: POLY1305_TAGLEN as u16,
    ctxsize: size_of::<Chacha20Poly1305Ctx>() as u16,
    blocksize: CHACHA20_BLOCK_LEN as u16,
    ctx: chachapoly_init,
};

// Compression instance

/// `comp_algo_deflate`.
#[allow(non_upper_case_globals)] // the C name
pub static comp_algo_deflate: CompAlgo = CompAlgo {
    type_: CRYPTO_DEFLATE_COMP,
    name: "Deflate",
    minlen: 90,
    compress: deflate_compress,
    decompress: deflate_decompress,
};

/// A zeroed context in malloc(9) memory of crypto(9)'s.
fn ctx_alloc<T: Default>() -> Option<MBox<T>> {
    MBox::new(M_CRYPTO_DATA, M_NOWAIT, T::default())
}

/// 3DES's schedule.
fn des3_schedule() -> Option<Kschedule> {
    ctx_alloc().map(Kschedule::Des3)
}

/// Blowfish's schedule.
fn blf_schedule() -> Option<Kschedule> {
    ctx_alloc().map(Kschedule::Blf)
}

/// CAST-128's schedule.
fn cast5_schedule() -> Option<Kschedule> {
    ctx_alloc().map(Kschedule::Cast)
}

/// AES-CBC's schedule.
fn aes_schedule() -> Option<Kschedule> {
    ctx_alloc().map(Kschedule::Aes)
}

/// AES-CTR's schedule.
fn aes_ctr_schedule() -> Option<Kschedule> {
    ctx_alloc().map(Kschedule::AesCtr)
}

/// AES-GCM's schedule.
fn aes_gcm_schedule() -> Option<Kschedule> {
    ctx_alloc().map(Kschedule::AesGcm)
}

/// AES-XTS's schedule.
fn aes_xts_schedule() -> Option<Kschedule> {
    ctx_alloc().map(Kschedule::AesXts)
}

/// ChaCha20-Poly1305's schedule.
fn chacha20_schedule() -> Option<Kschedule> {
    ctx_alloc().map(Kschedule::Chacha20)
}

// Encryption wrapper routines.

/// The first `N` bytes of `blk`: the block a cipher works on, in place.
fn block<const N: usize>(blk: &mut [u8]) -> &mut [u8; N] {
    match blk.first_chunk_mut() {
        Some(b) => b,
        None => kpanic(format_args!("xform: a block shorter than {N} bytes")),
    }
}

/// `des3_encrypt`.
fn des3_encrypt(ks: &[DesKeySchedule; 3], blk: &mut [u8]) {
    des_ecb3_encrypt(block(blk), &ks[0], &ks[1], &ks[2], true);
}

/// `des3_decrypt`: the schedules in the opposite order.
fn des3_decrypt(ks: &[DesKeySchedule; 3], blk: &mut [u8]) {
    des_ecb3_encrypt(block(blk), &ks[2], &ks[1], &ks[0], false);
}

/// `des3_setkey`: three DES keys of 8 bytes.
fn des3_setkey(sched: &mut [DesKeySchedule; 3], key: &[u8]) -> Result<(), Errno> {
    let keyed = match key.as_chunks().0.first_chunk::<3>() {
        Some(keys) => sched
            .iter_mut()
            .zip(keys)
            .try_for_each(|(ks, k)| ks.set_key(k)),
        None => Err(Errno::EINVAL),
    };
    if keyed.is_err() {
        sched.iter_mut().for_each(DesKeySchedule::zeroize);
    }
    keyed
}

/// `blf_encrypt`.
fn blf_encrypt(key: &BlfCtx, blk: &mut [u8]) {
    key.ecb_encrypt(&mut blk[..8]);
}

/// `blf_decrypt`.
fn blf_decrypt(key: &BlfCtx, blk: &mut [u8]) {
    key.ecb_decrypt(&mut blk[..8]);
}

/// `blf_setkey`.
fn blf_setkey(sched: &mut BlfCtx, key: &[u8]) -> Result<(), Errno> {
    if key.is_empty() {
        return Err(Errno::EINVAL);
    }
    sched.set_key(key);
    Ok(())
}

/// `null_setkey`.
fn null_setkey(_key: &[u8]) {}

/// `null_encrypt`.
fn null_encrypt(_blk: &mut [u8]) {}

/// `null_decrypt`.
fn null_decrypt(_blk: &mut [u8]) {}

/// `cast5_encrypt`.
fn cast5_encrypt(key: &CastKey, blk: &mut [u8]) {
    key.encrypt(block(blk));
}

/// `cast5_decrypt`.
fn cast5_decrypt(key: &CastKey, blk: &mut [u8]) {
    key.decrypt(block(blk));
}

/// `cast5_setkey`.
fn cast5_setkey(sched: &mut CastKey, key: &[u8]) {
    sched.set_key(key);
}

/// `aes_encrypt`.
fn aes_encrypt(key: &AesCtx, blk: &mut [u8]) {
    key.encrypt(block(blk));
}

/// `aes_decrypt`.
fn aes_decrypt(key: &AesCtx, blk: &mut [u8]) {
    key.decrypt(block(blk));
}

/// `aes_setkey`.
fn aes_setkey(sched: &mut AesCtx, key: &[u8]) -> Result<(), Errno> {
    sched.set_key(key)
}

/// `aes_ctr_reinit`.
fn aes_ctr_reinit(ctx: &mut AesCtrCtx, iv: [u8; AESCTR_IVSIZE]) {
    ctx.ac_block[AESCTR_NONCESIZE..AESCTR_NONCESIZE + AESCTR_IVSIZE].copy_from_slice(&iv);

    // reset counter
    ctx.ac_block[AESCTR_NONCESIZE + AESCTR_IVSIZE..].fill(0);
}

/// `aes_gcm_reinit`.
fn aes_gcm_reinit(ctx: &mut AesCtrCtx, iv: [u8; AESCTR_IVSIZE]) {
    aes_ctr_reinit(ctx, iv);
    ctx.ac_block[AESCTR_BLOCKSIZE - 1] = 1; // GCM starts with 1
}

/// `aes_ctr_crypt`: increments the counter and XORs the keystream block into `data`.
fn aes_ctr_crypt(ctx: &mut AesCtrCtx, data: &mut [u8]) {
    // increment counter
    for b in ctx.ac_block[AESCTR_NONCESIZE + AESCTR_IVSIZE..]
        .iter_mut()
        .rev()
    {
        *b = b.wrapping_add(1);
        if *b != 0 {
            // continue on overflow
            break;
        }
    }
    let mut keystream = [0u8; AESCTR_BLOCKSIZE];
    keystream.copy_from_slice(&ctx.ac_block);
    ctx.ac_key.encrypt(&mut keystream);
    for (d, k) in data[..AESCTR_BLOCKSIZE].iter_mut().zip(&keystream) {
        *d ^= k;
    }
    explicit_bzero(&mut keystream);
}

/// `aes_ctr_setkey`: the AES key followed by the 4-byte nonce.
fn aes_ctr_setkey(ctx: &mut AesCtrCtx, key: &[u8]) -> Result<(), Errno> {
    ctx.zeroize();
    let Some((key, nonce)) = key.split_last_chunk::<AESCTR_NONCESIZE>() else {
        return Err(Errno::EINVAL);
    };
    ctx.ac_key.set_key(key)?;
    ctx.ac_block[..AESCTR_NONCESIZE].copy_from_slice(nonce);
    Ok(())
}

/// `aes_xts_reinit`.
fn aes_xts_reinit(ctx: &mut AesXtsCtx, iv: [u8; AES_XTS_IVSIZE]) {
    // Prepare tweak as E_k2(IV). IV is specified as LE representation of a 64-bit block
    // number which we allow to be passed in directly.
    let blocknum = u64::from_ne_bytes(iv);
    ctx.tweak[..AES_XTS_IVSIZE].copy_from_slice(&blocknum.to_le_bytes());
    // Last 64 bits of IV are always zero
    ctx.tweak[AES_XTS_IVSIZE..].fill(0);

    ctx.key2.encrypt(&mut ctx.tweak);
}

/// `aes_xts_crypt`.
fn aes_xts_crypt(ctx: &mut AesXtsCtx, data: &mut [u8], do_encrypt: bool) {
    /// `data ^= tweak`. Out of line: the tweak is read where it lives before the cipher and
    /// again after it, as the C's loops do, and no byte of it waits in this frame meanwhile.
    #[inline(never)]
    fn whiten(data: &mut [u8; AES_XTS_BLOCKSIZE], tweak: &[u8; AES_XTS_BLOCKSIZE]) {
        for (d, t) in data.iter_mut().zip(tweak) {
            *d ^= t;
        }
    }

    let data: &mut [u8; AES_XTS_BLOCKSIZE] = block(data);

    whiten(data, &ctx.tweak);

    if do_encrypt {
        ctx.key1.encrypt(data);
    } else {
        ctx.key1.decrypt(data);
    }

    whiten(data, &ctx.tweak);

    // Exponentiate tweak: no branch on its bits, which are secret.
    let mut carry_in = 0u8;
    for t in &mut ctx.tweak {
        let carry_out = *t & 0x80;
        *t = (*t << 1) | carry_in;
        carry_in = carry_out >> 7;
    }
    ctx.tweak[0] ^= AES_XTS_ALPHA & carry_in.wrapping_neg();
}

/// `aes_xts_encrypt`.
fn aes_xts_encrypt(ctx: &mut AesXtsCtx, data: &mut [u8]) {
    aes_xts_crypt(ctx, data, true);
}

/// `aes_xts_decrypt`.
fn aes_xts_decrypt(ctx: &mut AesXtsCtx, data: &mut [u8]) {
    aes_xts_crypt(ctx, data, false);
}

/// `aes_xts_setkey`: two AES keys of 16 or 32 bytes.
fn aes_xts_setkey(ctx: &mut AesXtsCtx, key: &[u8]) -> Result<(), Errno> {
    let len = key.len();
    if len != 32 && len != 64 {
        return Err(Errno::EINVAL);
    }

    ctx.key1.set_key(&key[..len / 2])?;
    ctx.key2.set_key(&key[len / 2..])
}

/// `chacha20_setkey`.
fn chacha20_setkey(ctx: &mut Chacha20Ctx, key: &[u8]) -> Result<(), Errno> {
    ctx.set_key(key)
}

/// `chacha20_crypt`: a block of `CHACHA20_BLOCK_LEN` bytes.
fn chacha20_crypt(ctx: &mut Chacha20Ctx, data: &mut [u8]) {
    ctx.crypt(block(data));
}

// And now for auth.

/// `AES_GMAC_Init`.
fn gmac_init() -> AuthCtx {
    let mut x = AesGmacCtx::default();
    x.init();
    AuthCtx::AesGmac(x)
}

/// `Chacha20_Poly1305_Init`.
fn chachapoly_init() -> AuthCtx {
    let mut x = Chacha20Poly1305Ctx::default();
    x.init();
    AuthCtx::Chacha20Poly1305(x)
}

/// `deflate_compress`: compression through `xform_ipcomp.c`'s `deflate_global`.
fn deflate_compress(data: &[u8]) -> Result<Vec<u8>, Errno> {
    deflate_global(data, false)
}

/// `deflate_decompress`: decompression through `deflate_global`.
fn deflate_decompress(data: &[u8]) -> Result<Vec<u8>, Errno> {
    deflate_global(data, true)
}

// What the rows say of a schedule is what it is, and one IV size serves every `reinit`.
const _: () = {
    assert!(enc_xform_3des.ctxsize as usize == size_of::<[DesKeySchedule; 3]>());
    assert!(AESCTR_IVSIZE == XFORM_IVSIZE);
    assert!(AES_XTS_IVSIZE == XFORM_IVSIZE);
    assert!(CHACHA20_NONCE == XFORM_IVSIZE);
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Tests of the transform tables: the sizes each entry declares (which `ip_esp.c` and
    // `ip_ah.c` read), and the contexts run directly (the software driver's tests cover them
    // through sessions).

    use std::vec::Vec;
    use std::{assert, assert_eq};

    use ::crypto::base::testutil::{hex, hexn};
    use ::crypto::cipher::aesctr_vectors::AESCTR_VECTORS;
    use ::crypto::cipher::aesxts_vectors::AESXTS_VECTORS;

    use super::*;
    use crate::testutil;

    #[test]
    fn encryption_transform_sizes() {
        // (transform, algorithm, blocksize, ivsize, minkey, maxkey)
        let table: &[(&EncXform, i32, u16, u16, u16, u16)] = &[
            (&enc_xform_3des, CRYPTO_3DES_CBC, 8, 8, 24, 24),
            (&enc_xform_blf, CRYPTO_BLF_CBC, 8, 8, 5, 56),
            (&enc_xform_cast5, CRYPTO_CAST_CBC, 8, 8, 5, 16),
            (&enc_xform_aes, CRYPTO_AES_CBC, 16, 16, 16, 32),
            (&enc_xform_aes_ctr, CRYPTO_AES_CTR, 16, 8, 20, 36),
            (&enc_xform_aes_gcm, CRYPTO_AES_GCM_16, 1, 8, 20, 36),
            (&enc_xform_aes_gmac, CRYPTO_AES_GMAC, 1, 8, 20, 36),
            (&enc_xform_aes_xts, CRYPTO_AES_XTS, 16, 8, 32, 64),
            (
                &enc_xform_chacha20_poly1305,
                CRYPTO_CHACHA20_POLY1305,
                1,
                8,
                36,
                36,
            ),
            (&enc_xform_null, CRYPTO_NULL, 4, 0, 0, 256),
        ];
        for (x, alg, blocksize, ivsize, minkey, maxkey) in table {
            assert_eq!(x.type_, *alg, "{}", x.name);
            assert_eq!(
                (x.blocksize, x.ivsize, x.minkey, x.maxkey),
                (*blocksize, *ivsize, *minkey, *maxkey),
                "{}",
                x.name
            );
            // A transform has a schedule exactly when it has a setkey that needs one.
            assert_eq!(
                x.ctxsize == 0,
                x.name == "NULL" || x.name == "AES-GMAC",
                "{}",
                x.name
            );
        }
        assert_eq!(enc_xform_3des.ctxsize, 384);
        // The GMAC "cipher" has no functions at all.
        assert!(matches!(
            (enc_xform_aes_gmac.schedule)(),
            Some(Kschedule::None)
        ));
        // The modes with their own IV handling have a reinit.
        let reinit: Vec<&str> = table
            .iter()
            .filter(|t| t.0.has_reinit)
            .map(|t| t.0.name)
            .collect();
        assert_eq!(
            reinit,
            ["AES-CTR", "AES-GCM", "AES-XTS", "CHACHA20-POLY1305"]
        );
    }

    #[test]
    fn authentication_transform_sizes() {
        // (transform, algorithm, keysize, hashsize, authsize, blocksize)
        let table: &[(&AuthHash, i32, u16, u16, u16, u16)] = &[
            (&auth_hash_hmac_md5_96, CRYPTO_MD5_HMAC, 16, 16, 12, 64),
            (&auth_hash_hmac_sha1_96, CRYPTO_SHA1_HMAC, 20, 20, 12, 64),
            (
                &auth_hash_hmac_ripemd_160_96,
                CRYPTO_RIPEMD160_HMAC,
                20,
                20,
                12,
                64,
            ),
            (
                &auth_hash_hmac_sha2_256_128,
                CRYPTO_SHA2_256_HMAC,
                32,
                32,
                16,
                64,
            ),
            (
                &auth_hash_hmac_sha2_384_192,
                CRYPTO_SHA2_384_HMAC,
                48,
                48,
                24,
                128,
            ),
            (
                &auth_hash_hmac_sha2_512_256,
                CRYPTO_SHA2_512_HMAC,
                64,
                64,
                32,
                128,
            ),
            (&auth_hash_gmac_aes_128, CRYPTO_AES_128_GMAC, 20, 16, 16, 16),
            (&auth_hash_gmac_aes_192, CRYPTO_AES_192_GMAC, 28, 16, 16, 16),
            (&auth_hash_gmac_aes_256, CRYPTO_AES_256_GMAC, 36, 16, 16, 16),
            (
                &auth_hash_chacha20_poly1305,
                CRYPTO_CHACHA20_POLY1305_MAC,
                36,
                16,
                16,
                64,
            ),
        ];
        for (x, alg, keysize, hashsize, authsize, blocksize) in table {
            assert_eq!(x.type_, *alg, "{}", x.name);
            assert_eq!(
                (x.keysize, x.hashsize, x.authsize, x.blocksize),
                (*keysize, *hashsize, *authsize, *blocksize),
                "{}",
                x.name
            );
            // Only the combined-mode authenticators take a key and an IV themselves.
            let aead = x.name.starts_with("GMAC") || x.name.starts_with("CHACHA");
            let ctx = (x.ctx)();
            assert_eq!(
                matches!(ctx, AuthCtx::AesGmac(_) | AuthCtx::Chacha20Poly1305(_)),
                aead,
                "{}",
                x.name
            );
        }
    }

    fn mac(axf: &AuthHash, data: &[u8]) -> Vec<u8> {
        let mut ctx = (axf.ctx)();
        ctx.update(data);
        let mut out = [0u8; AALG_MAX_RESULT_LEN];
        ctx.finalize(&mut out);
        out[..usize::from(axf.hashsize)].to_vec()
    }

    #[test]
    fn the_hash_transforms_are_the_plain_hashes() {
        assert_eq!(
            mac(&auth_hash_hmac_md5_96, b"abc"),
            hex("900150983cd24fb0d6963f7d28e17f72")
        );
        assert_eq!(
            mac(&auth_hash_hmac_sha1_96, b"abc"),
            hex("a9993e364706816aba3e25717850c26c9cd0d89d")
        );
        assert_eq!(
            mac(&auth_hash_hmac_ripemd_160_96, b"abc"),
            hex("8eb208f7e05d987a9b044a8e98c6b087f15a0bfc")
        );
        assert_eq!(
            mac(&auth_hash_hmac_sha2_256_128, b"abc"),
            hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert_eq!(
            mac(&auth_hash_hmac_sha2_384_192, b"abc"),
            hex(
                "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
            )
        );
        assert_eq!(
            mac(&auth_hash_hmac_sha2_512_256, b"abc"),
            hex(
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
            )
        );
    }

    /// A schedule of `exf` for `key`.
    fn keyed(exf: &EncXform, key: &[u8]) -> Kschedule {
        let mut ks = (exf.schedule)().expect("memory");
        ks.setkey(key).expect("setkey");
        ks
    }

    /// The counter block of an AES-CTR or AES-GCM schedule.
    fn ctr(ks: &mut Kschedule) -> &mut AesCtrCtx {
        match ks {
            Kschedule::AesCtr(c) | Kschedule::AesGcm(c) => c,
            _ => panic!("an AES-CTR schedule"),
        }
    }

    /// `from` run through `f` in blocks of 16.
    fn blocks(from: &str, mut f: impl FnMut(&mut [u8])) -> Vec<u8> {
        let mut data = hex(from);
        data.chunks_exact_mut(16).for_each(&mut f);
        data
    }

    #[test]
    fn the_regress_vectors_of_aes_ctr() {
        testutil::install();
        for v in &AESCTR_VECTORS {
            let mut ks = keyed(&enc_xform_aes_ctr, &hex(v.key));
            ks.reinit(&hexn(v.iv));
            let out = blocks(v.plain, |b| ks.encrypt(b));
            assert_eq!(out, hex(v.cipher), "{}", v.name);
            ks.reinit(&hexn(v.iv));
            let out = blocks(v.cipher, |b| ks.decrypt(b));
            assert_eq!(out, hex(v.plain), "{}", v.name);
        }
    }

    #[test]
    fn the_regress_vectors_of_aes_xts() {
        testutil::install();
        for v in &AESXTS_VECTORS {
            let mut ks = keyed(&enc_xform_aes_xts, &hex(v.key));
            ks.reinit(&v.sector.to_ne_bytes());
            let out = blocks(v.plain, |b| ks.encrypt(b));
            assert_eq!(out, hex(v.cipher), "{}", v.name);
            ks.reinit(&v.sector.to_ne_bytes());
            let out = blocks(v.cipher, |b| ks.decrypt(b));
            assert_eq!(out, hex(v.plain), "{}", v.name);
        }
    }

    #[test]
    fn aes_ctr_counter_and_gcm_start() {
        testutil::install();
        let mut key = hex("ae6852f8121067cc4bf7a5765577f39e");
        key.extend_from_slice(&hex("00000030"));
        let mut ks = keyed(&enc_xform_aes_ctr, &key);
        ks.reinit(&[0; 8]);
        assert_eq!(
            ctr(&mut ks).ac_block,
            hex("00000030000000000000000000000000")[..]
        );
        // GCM's counter starts at 1.
        let mut ks = keyed(&enc_xform_aes_gcm, &key);
        ks.reinit(&[0; 8]);
        assert_eq!(
            ctr(&mut ks).ac_block,
            hex("00000030000000000000000000000001")[..]
        );
        // Each block advances the counter, with carry out of the low byte.
        let mut blk = [0u8; 16];
        ks.encrypt(&mut blk);
        assert_eq!(ctr(&mut ks).ac_block[15], 2);
        ctr(&mut ks).ac_block[12..].copy_from_slice(&[0, 0, 0xff, 0xff]);
        ks.encrypt(&mut blk);
        assert_eq!(ctr(&mut ks).ac_block[12..], [0, 1, 0, 0]);
    }

    #[test]
    fn setkey_refuses_what_the_c_would_read_past() {
        testutil::install();
        let cases: [(&EncXform, usize); 9] = [
            (&enc_xform_3des, 23),
            (&enc_xform_blf, 0),
            (&enc_xform_aes, 17),
            (&enc_xform_aes_ctr, 3),
            (&enc_xform_aes_ctr, 17),
            (&enc_xform_aes_gcm, 3),
            (&enc_xform_aes_xts, 31),
            (&enc_xform_aes_xts, 48),
            (&enc_xform_chacha20_poly1305, 35),
        ];
        for (exf, len) in cases {
            let mut ks = (exf.schedule)().expect("memory");
            let r = ks.setkey(&std::vec![0; len]);
            assert_eq!(r, Err(Errno::EINVAL), "{} {len}", exf.name);
        }
        let mut ctx = (auth_hash_gmac_aes_128.ctx)();
        assert_eq!(ctx.setkey(&[0; 18]), Err(Errno::EINVAL));
        assert_eq!(ctx.setkey(&[0; 20]), Ok(()));
        let mut ctx = (auth_hash_chacha20_poly1305.ctx)();
        assert_eq!(ctx.setkey(&[0; 35]), Err(Errno::EINVAL));
        // A plain hash takes no key.
        let mut ctx = (auth_hash_hmac_md5_96.ctx)();
        assert_eq!(ctx.setkey(&[0; 16]), Err(Errno::EINVAL));
    }

    #[test]
    fn a_refused_key_leaves_a_keyed_schedule_wiped() {
        // (transform, a good key's length, a bad one's)
        testutil::install();
        for (exf, good, bad) in [
            (&enc_xform_3des, 24, 23),
            (&enc_xform_aes, 32, 17),
            (&enc_xform_aes_ctr, 36, 3),
            (&enc_xform_aes_ctr, 36, 17),
            (&enc_xform_aes_gcm, 20, 3),
            (&enc_xform_chacha20_poly1305, 36, 35),
        ] {
            // What a wiped schedule encrypts is what one never keyed does.
            let run = |ks: &mut Kschedule| {
                let mut data = [0x5a; CHACHA20_BLOCK_LEN];
                ks.encrypt(&mut data);
                data
            };
            let unkeyed = run(&mut (exf.schedule)().expect("memory"));
            let mut ks = keyed(exf, &std::vec![0x61; good]);
            assert_ne!(run(&mut ks), unkeyed, "{}", exf.name);
            assert_eq!(ks.setkey(&std::vec![0x61; bad]), Err(Errno::EINVAL));
            assert_eq!(run(&mut ks), unkeyed, "{} {bad}", exf.name);
        }
    }

    #[test]
    fn the_ctr_and_xts_contexts_zero_their_counter_and_tweak() {
        // What their `Drop`s run when a session is freed (`swcr_freesession`'s bzero).
        testutil::install();
        let mut material = [0x61u8; 20];
        material[16..].copy_from_slice(&[1, 2, 3, 4]);
        let mut ks = keyed(&enc_xform_aes_ctr, &material);
        let c = ctr(&mut ks);
        assert_ne!(c.ac_block, [0; AESCTR_BLOCKSIZE]);
        c.zeroize();
        assert_eq!(c.ac_block, [0; AESCTR_BLOCKSIZE]);
        assert!(c.ac_key.sk.iter().all(|w| *w == 0));

        let mut ks = keyed(&enc_xform_aes_xts, &[0x62u8; 32]);
        ks.reinit(&[9u8; 8]);
        let Kschedule::AesXts(xts) = &mut ks else {
            panic!("an AES-XTS schedule")
        };
        assert_ne!(xts.tweak, [0; AES_XTS_BLOCKSIZE]);
        xts.zeroize();
        assert_eq!(xts.tweak, [0; AES_XTS_BLOCKSIZE]);
        assert!(
            xts.key1
                .ek
                .iter()
                .chain(xts.key2.ek.iter())
                .all(|w| *w == 0)
        );
    }

    #[test]
    fn auth_contexts_zero_their_hash_state() {
        // Dropping an `AuthCtx` (a freed session's `sw_ictx`/`sw_octx`, a packet's copy on the
        // stack) drops the context inside it, and each has a drop of its own, the wipe the leaf
        // crate's tests prove; none is a plain value a drop would leave as it was.
        use core::mem::needs_drop;
        assert!(needs_drop::<Md5Ctx>() && needs_drop::<Sha1Ctx>() && needs_drop::<Rmd160Ctx>());
        assert!(
            needs_drop::<Sha256Ctx>() && needs_drop::<Sha384Ctx>() && needs_drop::<Sha512Ctx>()
        );
        assert!(needs_drop::<AesGmacCtx>() && needs_drop::<Chacha20Poly1305Ctx>());
        // The schedules' too.
        assert!(needs_drop::<DesKeySchedule>() && needs_drop::<BlfCtx>());
        assert!(needs_drop::<CastKey>() && needs_drop::<AesCtx>() && needs_drop::<Chacha20Ctx>());
        // The combined modes wipe the context, keys and all, when they give the tag.
        let mut c = (auth_hash_gmac_aes_128.ctx)();
        c.setkey(&[0x36; 20]).expect("setkey");
        c.finalize(&mut [0; AALG_MAX_RESULT_LEN]);
        let AuthCtx::AesGmac(x) = &c else {
            panic!("a GMAC context")
        };
        assert!(x.k.sk.iter().all(|w| *w == 0));
    }

    #[test]
    #[should_panic(expected = "AES-GMAC encrypts nothing")]
    fn the_gmac_cipher_never_runs() {
        (enc_xform_aes_gmac.schedule)()
            .expect("no memory needed")
            .encrypt(&mut [0; 16]);
    }

    #[test]
    #[should_panic(expected = "a hash has no Reinit")]
    fn a_hash_has_no_reinit() {
        (auth_hash_hmac_sha1_96.ctx)().reinit(&[0; 8]);
    }

    #[test]
    fn a_context_copied_for_a_packet_goes_on_as_the_session_s() {
        for axf in [
            &auth_hash_hmac_md5_96,
            &auth_hash_hmac_sha1_96,
            &auth_hash_hmac_ripemd_160_96,
            &auth_hash_hmac_sha2_256_128,
            &auth_hash_hmac_sha2_384_192,
            &auth_hash_hmac_sha2_512_256,
            &auth_hash_gmac_aes_256,
            &auth_hash_chacha20_poly1305,
        ] {
            let mut session = (axf.ctx)();
            if session.setkey(&[7; 36]).is_ok() {
                session.reinit(&[1; 8]);
            }
            session.update(b"the padded key");
            // The packet's variable, used twice as by an HMAC's two states.
            let mut ctx = (axf.ctx)();
            let mut digests = [[0u8; AALG_MAX_RESULT_LEN]; 3];
            for digest in &mut digests[..2] {
                ctx.copy_from(&session);
                ctx.update(b"packet");
                ctx.finalize(digest);
            }
            session.update(b"packet");
            session.finalize(&mut digests[2]);
            assert_ne!(digests[0], [0; AALG_MAX_RESULT_LEN]);
            assert_eq!(digests[0], digests[1]);
            assert_eq!(digests[0], digests[2]);
        }
    }

    #[test]
    #[should_panic(expected = "a context of another algorithm")]
    fn a_context_is_copied_within_its_row() {
        (auth_hash_hmac_sha1_96.ctx)().copy_from(&(auth_hash_hmac_md5_96.ctx)());
    }

    #[test]
    fn the_null_cipher_leaves_the_data() {
        let mut ks = (enc_xform_null.schedule)().expect("no memory needed");
        assert_eq!(ks.setkey(&[]), Ok(()));
        let mut blk = [1, 2, 3, 4];
        ks.encrypt(&mut blk);
        ks.decrypt(&mut blk);
        assert_eq!(blk, [1, 2, 3, 4]);
    }
}
/* </TESTS> */

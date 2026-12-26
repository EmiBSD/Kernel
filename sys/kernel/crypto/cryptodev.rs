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
 *
 * Copyright (c) 2001 Theo de Raadt
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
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
 *
 * Effort sponsored in part by the Defense Advanced Research Projects
 * Agency (DARPA) and Air Force Research Laboratory, Air Force
 * Materiel Command, USAF, under agreement number F30602-01-2-0537.
 *
 */
/* </LICENSES> */

/* <CODE> */
//! `<crypto/cryptodev.h>`: the structures of the kernel crypto framework (`crypto(9)`): a
//! session is described by a slice of [`Cryptoini`]s, a request by a [`Cryptop`] with one
//! [`Cryptodesc`] per operation and the data lent for the call ([`CrpData`]), a driver by its
//! [`Cryptocap`] row and its [`CryptoDriver`] functions. The functions are in `crypto.rs`
//! (`crypto_*`) and `criov.rs` (`cuio_*`).
//!
//! Upstream: sys/crypto/cryptodev.h @ 3ce1f3f79392
//! LZ: sys/crypto/cryptodev.rs@e8249449d905
//!
//! ## Redesign
//! - `struct cryptoini`'s chain (`cri_next`; LZ: `Option<&Cryptoini>`) is a slice in the
//!   chain's order: `crypto_newsession` takes `&[Cryptoini]`. A step costs what the pointer
//!   did, and no link can be written past the descriptors (`docs/OPENBSD_BUGS.md` row 491).
//! - `struct cryptodesc` embeds no `CRD_INI`: `crd_alg`, `crd_klen`, `crd_rnd` are its own
//!   members, as the C's macros of those names pretend, and `crd_key`, a pointer into the
//!   caller's SA or volume, is [`CrpKey`], which of the call's two lent keys it is (no caller
//!   has more than two). So a descriptor holds no borrow, a request is a `'static` item of
//!   the `cryptop` pool again (LZ: a value over a `Vec`), and softraid(4) can keep one per
//!   work unit as the C's `cr_crp`.
//! - What a request borrows (`crp_buf`, `crp_mac`, the keys) is [`CrpData`], lent to
//!   `crypto_invoke` for the call and lent again when the caller repeats it on `EAGAIN`.
//!   [`CryptoBuf`] is the `void *crp_buf` whose type `crp_flags` tells in the C; the flags stay
//!   and are checked against it.
//! - `struct cryptocap`'s three function members are one trait, [`CryptoDriver`] (LZ: three
//!   `Option<fn>`); `cc_process == NULL` and `cc_newsession == NULL`, which the C writes and
//!   tests together, are `cc_driver == None`. Each method takes the kernel lock's exclusive
//!   witness, which is the `KERNEL_ASSERT_LOCKED()` and the `splvm()` the C calls them under.
//!
//! ## Deviations
//! - The union of `cri_iv` and `cri_esn` is one 64-byte array with accessors
//!   ([`Cryptodesc::crd_iv`], [`Cryptodesc::crd_esn`] and its setter), as the two are views of
//!   the same bytes.
//! - `cc_newsession`'s `u_int32_t *sidp` (the driver id in, the driver's session number out)
//!   is an argument and a result.
//! - `crp_ndesc` above `crp_ndescalloc`, which the C would walk past the array, is `panic(9)`
//!   ([`Cryptop::set_ndesc`]).
//! - `CHACHA20_BLOCK_LEN` is the constant of `chachapoly.h`, which `cryptodev.h` defines
//!   again with the same value.
//! - `#include <sys/task.h>` is dropped: this version of the framework has no queue of its own.
//! - A descriptor has a member of its own, [`Cryptodesc::crd_save`]: what a compression must
//!   save for its result to take the data's place. 0, what every caller but IPComp's leaves
//!   there, is the C's rule (`docs/OPENBSD_BUGS.md` row 756).

use hal::mem::malloc::MArray;
use hal::sync::klock::KernelWitness;

pub use ::crypto::aead::chachapoly::CHACHA20_BLOCK_LEN;
use sysdefs::base::errno::Errno;

use crate::assert::kpanic;
use crate::crypto::criov::Ciov;
use crate::net::mbuf::Mbuf;

/// `CRYPTO_DRIVERS_INITIAL`: some initial values.
pub const CRYPTO_DRIVERS_INITIAL: usize = 4;
/// `CRYPTO_DRIVERS_MAX`.
pub const CRYPTO_DRIVERS_MAX: usize = 128;
/// `CRYPTO_SW_SESSIONS`.
pub const CRYPTO_SW_SESSIONS: usize = 32;

/// `HMAC_MD5_BLOCK_LEN`: HMAC values.
pub const HMAC_MD5_BLOCK_LEN: usize = 64;
/// `HMAC_SHA1_BLOCK_LEN`.
pub const HMAC_SHA1_BLOCK_LEN: usize = 64;
/// `HMAC_RIPEMD160_BLOCK_LEN`.
pub const HMAC_RIPEMD160_BLOCK_LEN: usize = 64;
/// `HMAC_SHA2_256_BLOCK_LEN`.
pub const HMAC_SHA2_256_BLOCK_LEN: usize = 64;
/// `HMAC_SHA2_384_BLOCK_LEN`.
pub const HMAC_SHA2_384_BLOCK_LEN: usize = 128;
/// `HMAC_SHA2_512_BLOCK_LEN`.
pub const HMAC_SHA2_512_BLOCK_LEN: usize = 128;
/// `HMAC_MAX_BLOCK_LEN`: keep in sync.
pub const HMAC_MAX_BLOCK_LEN: usize = HMAC_SHA2_512_BLOCK_LEN;
/// `HMAC_IPAD_VAL`.
pub const HMAC_IPAD_VAL: u8 = 0x36;
/// `HMAC_OPAD_VAL`.
pub const HMAC_OPAD_VAL: u8 = 0x5C;

/// `DES3_BLOCK_LEN`: encryption algorithm block sizes.
pub const DES3_BLOCK_LEN: usize = 8;
/// `BLOWFISH_BLOCK_LEN`.
pub const BLOWFISH_BLOCK_LEN: usize = 8;
/// `CAST128_BLOCK_LEN`.
pub const CAST128_BLOCK_LEN: usize = 8;
/// `RIJNDAEL128_BLOCK_LEN`.
pub const RIJNDAEL128_BLOCK_LEN: usize = 16;
/// `EALG_MAX_BLOCK_LEN`: keep this updated.
pub const EALG_MAX_BLOCK_LEN: usize = 64;

/// `AALG_MAX_RESULT_LEN`: maximum hash algorithm result length; keep this updated.
pub const AALG_MAX_RESULT_LEN: usize = 64;

/// `CRYPTO_3DES_CBC`.
pub const CRYPTO_3DES_CBC: i32 = 1;
/// `CRYPTO_BLF_CBC`.
pub const CRYPTO_BLF_CBC: i32 = 2;
/// `CRYPTO_CAST_CBC`.
pub const CRYPTO_CAST_CBC: i32 = 3;
/// `CRYPTO_MD5_HMAC`.
pub const CRYPTO_MD5_HMAC: i32 = 4;
/// `CRYPTO_SHA1_HMAC`.
pub const CRYPTO_SHA1_HMAC: i32 = 5;
/// `CRYPTO_RIPEMD160_HMAC`.
pub const CRYPTO_RIPEMD160_HMAC: i32 = 6;
/// `CRYPTO_RIJNDAEL128_CBC`: 128 bit blocksize.
pub const CRYPTO_RIJNDAEL128_CBC: i32 = 7;
/// `CRYPTO_AES_CBC`: 128 bit blocksize -- the same as above.
pub const CRYPTO_AES_CBC: i32 = 7;
/// `CRYPTO_DEFLATE_COMP`: Deflate compression algorithm.
pub const CRYPTO_DEFLATE_COMP: i32 = 8;
/// `CRYPTO_NULL`.
pub const CRYPTO_NULL: i32 = 9;
/// `CRYPTO_SHA2_256_HMAC`.
pub const CRYPTO_SHA2_256_HMAC: i32 = 11;
/// `CRYPTO_SHA2_384_HMAC`.
pub const CRYPTO_SHA2_384_HMAC: i32 = 12;
/// `CRYPTO_SHA2_512_HMAC`.
pub const CRYPTO_SHA2_512_HMAC: i32 = 13;
/// `CRYPTO_AES_CTR`.
pub const CRYPTO_AES_CTR: i32 = 14;
/// `CRYPTO_AES_XTS`.
pub const CRYPTO_AES_XTS: i32 = 15;
/// `CRYPTO_AES_GCM_16`.
pub const CRYPTO_AES_GCM_16: i32 = 16;
/// `CRYPTO_AES_128_GMAC`.
pub const CRYPTO_AES_128_GMAC: i32 = 17;
/// `CRYPTO_AES_192_GMAC`.
pub const CRYPTO_AES_192_GMAC: i32 = 18;
/// `CRYPTO_AES_256_GMAC`.
pub const CRYPTO_AES_256_GMAC: i32 = 19;
/// `CRYPTO_AES_GMAC`.
pub const CRYPTO_AES_GMAC: i32 = 20;
/// `CRYPTO_CHACHA20_POLY1305`.
pub const CRYPTO_CHACHA20_POLY1305: i32 = 21;
/// `CRYPTO_CHACHA20_POLY1305_MAC`.
pub const CRYPTO_CHACHA20_POLY1305_MAC: i32 = 22;
/// `CRYPTO_ESN`: support for Extended Sequence Numbers.
pub const CRYPTO_ESN: i32 = 23;
/// `CRYPTO_ALGORITHM_MAX`: keep updated.
pub const CRYPTO_ALGORITHM_MAX: usize = 23;

/// `CRYPTO_ALG_FLAG_SUPPORTED`: algorithm flags: algorithm is supported.
pub const CRYPTO_ALG_FLAG_SUPPORTED: i32 = 0x01;

/// `CRD_F_ENCRYPT`: set when doing encryption.
pub const CRD_F_ENCRYPT: i32 = 0x01;
/// `CRD_F_IV_PRESENT`: when encrypting, IV is already in place, so don't copy.
pub const CRD_F_IV_PRESENT: i32 = 0x02;
/// `CRD_F_IV_EXPLICIT`: IV explicitly provided.
pub const CRD_F_IV_EXPLICIT: i32 = 0x04;
/// `CRD_F_COMP`: set when doing compression.
pub const CRD_F_COMP: i32 = 0x10;
/// `CRD_F_ESN`: set when ESN field is provided.
pub const CRD_F_ESN: i32 = 0x20;

/// `CRYPTO_F_IMBUF`: input/output are mbuf chains, otherwise contig.
pub const CRYPTO_F_IMBUF: i32 = 0x0001;
/// `CRYPTO_F_IOV`: input/output are uio.
pub const CRYPTO_F_IOV: i32 = 0x0002;

/// `CRYPTO_BUF_IOV`.
pub const CRYPTO_BUF_IOV: i32 = 0x1;
/// `CRYPTO_BUF_MBUF`.
pub const CRYPTO_BUF_MBUF: i32 = 0x2;

/// `CRYPTO_OP_DECRYPT`.
pub const CRYPTO_OP_DECRYPT: i32 = 0x0;
/// `CRYPTO_OP_ENCRYPT`.
pub const CRYPTO_OP_ENCRYPT: i32 = 0x1;

/// `CRYPTOCAP_F_CLEANUP`.
pub const CRYPTOCAP_F_CLEANUP: u8 = 0x01;
/// `CRYPTOCAP_F_SOFTWARE`.
pub const CRYPTOCAP_F_SOFTWARE: u8 = 0x02;
/// `CRYPTOCAP_F_MPSAFE`.
pub const CRYPTOCAP_F_MPSAFE: u8 = 0x04;

/// `M_CRYPTO_DATA` (`<sys/malloc.h>`): the malloc(9) type of crypto(9)'s memory.
pub(super) use sysdefs::base::malloc::M_CRYPTO_DATA;
/// The descriptors a request embeds (`crp_sdesc[2]`).
pub(super) const CRP_SDESC: usize = 2;

/// `struct cryptoini`: standard initialization structure beginning. One of a session's
/// algorithms; a session is a slice of them.
#[derive(Clone, Copy)]
pub struct Cryptoini<'a> {
    /// `cri_alg`: algorithm to use.
    pub cri_alg: i32,
    /// `cri_klen`: key length, in bits.
    pub cri_klen: i32,
    /// `cri_rnd`: algorithm rounds, where relevant.
    pub cri_rnd: i32,
    /// `cri_key`: key to use.
    pub cri_key: &'a [u8],
    /// The union of `cri_iv` (IV to use) and `cri_esn` (high-order ESN): the same bytes.
    u: [u8; EALG_MAX_BLOCK_LEN],
}

impl<'a> Cryptoini<'a> {
    /// The algorithm `alg` with the first `klen` bits of `key`, the rest zeroed.
    pub fn new(alg: i32, klen: i32, key: &'a [u8]) -> Self {
        Self {
            cri_alg: alg,
            cri_klen: klen,
            cri_key: key,
            ..Self::default()
        }
    }

    /// `cri_iv`: the IV.
    pub fn cri_iv(&self) -> &[u8; EALG_MAX_BLOCK_LEN] {
        &self.u
    }
}

impl Default for Cryptoini<'_> {
    fn default() -> Self {
        Self {
            cri_alg: 0,
            cri_klen: 0,
            cri_rnd: 0,
            cri_key: &[],
            u: [0; EALG_MAX_BLOCK_LEN],
        }
    }
}

/// `crd_key`: which of the keys lent with the request ([`CrpData::keys`]) a descriptor uses.
/// Only a session's migration reads it, to make the session again on another driver.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CrpKey {
    /// The first key.
    #[default]
    First,
    /// The second key (the authentication key of a request that encrypts too).
    Second,
}

/// `struct cryptodesc`: describe boundaries of a single crypto operation.
#[derive(Clone, Copy)]
pub struct Cryptodesc {
    /// `crd_skip`: how many bytes to ignore from start.
    pub crd_skip: i32,
    /// `crd_len`: how many bytes to process.
    pub crd_len: i32,
    /// `crd_inject`: where to inject results, if applicable.
    pub crd_inject: i32,
    /// `crd_flags`: `CRD_F_*`.
    pub crd_flags: i32,
    /// `crd_alg`: algorithm to use.
    pub crd_alg: i32,
    /// `crd_klen`: key length, in bits.
    pub crd_klen: i32,
    /// `crd_rnd`: algorithm rounds, where relevant.
    pub crd_rnd: i32,
    /// With `CRD_F_COMP`, how many bytes shorter than the data the result must be to take its
    /// place; the data stays as it is otherwise, and `crp_olen` tells.
    pub crd_save: u8,
    /// `crd_key`: key to use, one of those the call lends.
    pub crd_key: CrpKey,
    /// The union of `crd_iv` and `crd_esn`.
    u: [u8; EALG_MAX_BLOCK_LEN],
}

impl Cryptodesc {
    /// A zeroed descriptor, as `pool_get(PR_ZERO)` gives it.
    pub const EMPTY: Self = Self {
        crd_skip: 0,
        crd_len: 0,
        crd_inject: 0,
        crd_flags: 0,
        crd_alg: 0,
        crd_klen: 0,
        crd_rnd: 0,
        crd_save: 0,
        crd_key: CrpKey::First,
        u: [0; EALG_MAX_BLOCK_LEN],
    };

    /// `crd_iv`.
    pub fn crd_iv(&self) -> &[u8; EALG_MAX_BLOCK_LEN] {
        &self.u
    }

    /// `crd_iv`, writable.
    pub fn crd_iv_mut(&mut self) -> &mut [u8; EALG_MAX_BLOCK_LEN] {
        &mut self.u
    }

    /// `crd_esn`: the high-order ESN, the first four bytes of the union.
    pub fn crd_esn(&self) -> [u8; 4] {
        [self.u[0], self.u[1], self.u[2], self.u[3]]
    }

    /// Sets `crd_esn`.
    pub fn set_crd_esn(&mut self, esn: [u8; 4]) {
        self.u[..4].copy_from_slice(&esn);
    }

    /// `CRD_INI`: the descriptor's algorithm and key as a session is made with, `keys` being
    /// the request's (`crypto_invoke`'s migration).
    pub(super) fn ini<'k>(&self, keys: &[&'k [u8]; 2]) -> Cryptoini<'k> {
        Cryptoini {
            cri_alg: self.crd_alg,
            cri_klen: self.crd_klen,
            cri_rnd: self.crd_rnd,
            cri_key: match self.crd_key {
                CrpKey::First => keys[0],
                CrpKey::Second => keys[1],
            },
            u: self.u,
        }
    }
}

impl Default for Cryptodesc {
    fn default() -> Self {
        Self::EMPTY
    }
}

/// `struct cryptop`: structure describing complete operation, an item of the `cryptop` pool
/// (`crypto_getreq`).
pub struct Cryptop {
    /// `crp_sid`: session ID.
    pub crp_sid: u64,
    /// `crp_ilen`: input data total length.
    pub crp_ilen: i32,
    /// `crp_olen`: result total length.
    pub crp_olen: i32,
    /// `crp_alloctype`: type of buf to allocate if needed.
    pub crp_alloctype: i32,
    /// `crp_flags`: `CRYPTO_F_*`.
    pub crp_flags: i32,
    /// `crp_sdesc`: the two descriptors a request embeds (`crp_desc` when `crp_ldesc` is
    /// `None`).
    crp_sdesc: [Cryptodesc; CRP_SDESC],
    /// `crp_desc`, allocated: a request of more than two descriptors.
    crp_ldesc: Option<MArray<Cryptodesc>>,
    /// `crp_ndesc`: amount of descriptors to use.
    crp_ndesc: usize,
}

/// `panic(9)`: a request of `n` descriptors that has `have`.
#[cold]
fn too_many(n: usize, have: usize) -> ! {
    kpanic(format_args!("cryptop: {n} descriptors of {have}"))
}

impl Cryptop {
    /// A zeroed request of `num` descriptors, of the two it embeds; `panic(9)` for more. Made
    /// whole in one expression, with nothing in it that is copied from elsewhere, so that its
    /// 264 bytes are written once, into the pool's item: a request per packet pays each copy.
    #[inline]
    pub(super) fn new(num: usize) -> Self {
        if num > CRP_SDESC {
            too_many(num, CRP_SDESC);
        }
        Self {
            crp_sid: 0,
            crp_ilen: 0,
            crp_olen: 0,
            crp_alloctype: 0,
            crp_flags: 0,
            crp_sdesc: [Cryptodesc::EMPTY; CRP_SDESC],
            crp_ldesc: None,
            crp_ndesc: num,
        }
    }

    /// The request with the descriptors `ldesc`, all in use, in place of those it embeds.
    pub(super) fn with_ldesc(mut self, ldesc: MArray<Cryptodesc>) -> Self {
        self.crp_ndesc = ldesc.len();
        self.crp_ldesc = Some(ldesc);
        self
    }

    /// `crp_ndescalloc`: amount of descriptors allocated.
    pub fn crp_ndescalloc(&self) -> usize {
        self.crp_ldesc.as_ref().map_or(CRP_SDESC, |d| d.len())
    }

    /// `crp_ndesc`: amount of descriptors to use.
    pub fn crp_ndesc(&self) -> usize {
        self.crp_ndesc
    }

    /// Sets `crp_ndesc`; `panic(9)` above the descriptors allocated.
    pub fn set_ndesc(&mut self, n: usize) {
        if n > self.crp_ndescalloc() {
            too_many(n, self.crp_ndescalloc());
        }
        self.crp_ndesc = n;
    }

    /// `crp_desc[0..crp_ndesc]`: list of processing descriptors.
    pub fn desc(&self) -> &[Cryptodesc] {
        match &self.crp_ldesc {
            Some(d) => &d[..self.crp_ndesc],
            None => &self.crp_sdesc[..self.crp_ndesc],
        }
    }

    /// `crp_desc[0..crp_ndesc]`, to fill them.
    pub fn desc_mut(&mut self) -> &mut [Cryptodesc] {
        match &mut self.crp_ldesc {
            Some(d) => &mut d[..self.crp_ndesc],
            None => &mut self.crp_sdesc[..self.crp_ndesc],
        }
    }
}

/// `crp_buf`: the data a request works on, whose kind `crp_flags` names.
pub enum CryptoBuf<'a> {
    /// `CRYPTO_F_IMBUF`: an mbuf chain.
    Mbuf(&'a mut Mbuf),
    /// `CRYPTO_F_IOV`: a uio of kernel buffers.
    Iov(Ciov<'a>),
}

/// What a request borrows from its caller for the length of the call.
pub struct CrpData<'a> {
    /// `crp_buf`: data to be processed.
    pub buf: CryptoBuf<'a>,
    /// `crp_mac`: where the MAC goes for a non-mbuf buffer.
    pub mac: Option<&'a mut [u8]>,
    /// The keys the descriptors' `crd_key` name; an empty slice where there is none.
    pub keys: [&'a [u8]; 2],
}

/// `struct cryptocap`: crypto capabilities structure, a driver's row of `crypto_drivers`.
#[derive(Clone, Copy)]
pub struct Cryptocap {
    /// `cc_operations`: counter of how many ops done.
    pub cc_operations: u64,
    /// `cc_bytes`: counter of how many bytes done.
    pub cc_bytes: u64,
    /// `cc_sessions`: how many sessions allocated.
    pub cc_sessions: u32,
    /// `cc_alg`: symmetric/hash algorithms supported.
    pub cc_alg: [i32; CRYPTO_ALGORITHM_MAX + 1],
    /// `cc_flags`: `CRYPTOCAP_F_*`.
    pub cc_flags: u8,
    /// `cc_newsession`, `cc_process` and `cc_freesession`.
    pub cc_driver: Option<&'static dyn CryptoDriver>,
}

impl Cryptocap {
    /// A zeroed row: a driver id nobody has.
    pub const EMPTY: Self = Self {
        cc_operations: 0,
        cc_bytes: 0,
        cc_sessions: 0,
        cc_alg: [0; CRYPTO_ALGORITHM_MAX + 1],
        cc_flags: 0,
        cc_driver: None,
    };
}

/// `struct cryptocap`'s function members: what a crypto driver does. Each runs under the
/// kernel lock at `splvm`, which `w` is: a driver opens its own state with it, and may not
/// sleep.
pub trait CryptoDriver: Sync {
    /// `cc_newsession`: makes a session of the algorithms `cri` on the driver whose id is
    /// `hid`; its number in the driver, the low half of the framework's session id.
    fn newsession(
        &self,
        w: &mut KernelWitness,
        hid: u32,
        cri: &[Cryptoini<'_>],
    ) -> Result<u32, Errno>;

    /// `cc_process`: does the request `crp` over `d`. `ERESTART` asks the framework to move
    /// the session to another driver.
    fn process(
        &self,
        w: &mut KernelWitness,
        crp: &mut Cryptop,
        d: &mut CrpData<'_>,
    ) -> Result<(), Errno>;

    /// `cc_freesession`: frees the session `sid` (the framework's id).
    fn freesession(&self, w: &mut KernelWitness, sid: u64) -> Result<(), Errno>;
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The request's descriptors and the constants the C defines twice.

    use std::assert_eq;

    use super::*;

    #[test]
    fn a_request_lends_the_descriptors_in_use() {
        let mut crp = Cryptop::new(2);
        assert_eq!((crp.crp_ndesc(), crp.crp_ndescalloc()), (2, 2));
        crp.desc_mut()[1].crd_skip = 7;
        crp.set_ndesc(1);
        assert_eq!(crp.desc().len(), 1);
        crp.set_ndesc(2);
        assert_eq!(
            crp.desc()[1].crd_skip,
            7,
            "the array keeps what is not in use"
        );
    }

    #[test]
    #[should_panic(expected = "cryptop: 3 descriptors of 2")]
    fn a_request_never_uses_more_descriptors_than_it_has() {
        Cryptop::new(2).set_ndesc(3);
    }

    #[test]
    #[should_panic(expected = "cryptop: 3 descriptors of 2")]
    fn a_request_is_never_made_with_more_descriptors_than_it_has() {
        let _ = Cryptop::new(3);
    }

    #[test]
    fn a_descriptor_names_one_of_the_two_keys() {
        let keys: [&[u8]; 2] = [&[1, 2], &[3]];
        let mut d = Cryptodesc {
            crd_alg: CRYPTO_AES_XTS,
            crd_klen: 16,
            crd_rnd: 2,
            ..Cryptodesc::EMPTY
        };
        d.set_crd_esn([9, 8, 7, 6]);
        let i = d.ini(&keys);
        assert_eq!((i.cri_alg, i.cri_klen, i.cri_rnd), (CRYPTO_AES_XTS, 16, 2));
        assert_eq!(i.cri_key, [1, 2]);
        assert_eq!(
            i.cri_iv()[..5],
            [9, 8, 7, 6, 0],
            "the ESN is the IV's first bytes"
        );
        d.crd_key = CrpKey::Second;
        assert_eq!(d.ini(&keys).cri_key, [3]);
    }

    #[test]
    fn the_shared_constants_agree() {
        assert_eq!(CRYPTO_AES_CBC, CRYPTO_RIJNDAEL128_CBC);
        assert_eq!(CHACHA20_BLOCK_LEN, 64);
        assert_eq!(CRYPTO_ALGORITHM_MAX as i32, CRYPTO_ESN);
        assert_eq!(HMAC_MAX_BLOCK_LEN, HMAC_SHA2_512_BLOCK_LEN);
    }
}
/* </TESTS> */

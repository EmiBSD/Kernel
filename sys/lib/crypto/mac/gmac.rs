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
 * Copyright (c) 2010 Mike Belopuhov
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
/* </LICENSES> */

/* <CODE> */
//! The message authentication part of the Galois/Counter Mode (as described in RFC 4543)
//! using the AES cipher: GHASH over the data, then the tag is the hash xor the encrypted
//! first counter block. FIPS SP 800-38D describes the algorithm details. IPsec's
//! `AES-GMAC` and `AES-GCM` ESP transforms (RFC 4106, 4543) use it through `xform.c`.
//!
//! Upstream: sys/crypto/gmac.h @ 3ce1f3f79392, sys/crypto/gmac.c @ 3ce1f3f79392
//! LZ: sys/crypto/gmac.rs@f5985f1d055a
//!
//! ## Deviations
//! - The header and the file share this module; `GHASH_CTX` is [`GhashCtx`] and
//!   `AES_GMAC_CTX` is [`AesGmacCtx`].
//! - `ghash_update` is a `void (*)(GHASH_CTX *, uint8_t *, size_t)` global that machine
//!   dependent code may override with an optimised routine (amd64 does with PCLMULQDQ,
//!   `ghash_update_pclmul`, in `arch/amd64/amd64/aesni.c`, which is not ported). Here it is
//!   the method [`GhashCtx::update`], which is `ghash_update_mi`; the override waits for
//!   aesni.
//! - `ghash_gfmul` and `ghash_update_mi` work on the 16-byte blocks as byte arrays. The C
//!   casts the arrays to `uint32_t *` and uses the words only for the xors and as big-endian
//!   words in the multiplication, so the results are the same.
//! - `AES_GMAC_Setkey` returns `Result<(), Errno>` (`EINVAL` for an AES key of a size other
//!   than 16, 24 or 32 bytes) where the C returns `void` and ignores `AES_Setkey`'s result.
//!   The arguments are slices for pointer-and-length pairs.
//! - What the C leaves on the stack is wiped, once per `update` (`docs/OPENBSD_BUGS.md` row
//!   663): `ghash_gfmul`'s `v`, which ends as the subkey `H` times a constant, and its `z`,
//!   the product. They are the caller's, `update_mi`'s, so a message wipes them once and not
//!   once per block; `aes.rs` wipes what the AES block function works on.
//!
//! ## Redesign
//! - The functions over a context are methods: `ghash_update_mi` and `ghash_update` are
//!   [`GhashCtx::update_mi`] and [`GhashCtx::update`]; `AES_GMAC_Init`, `_Setkey`, `_Reinit`,
//!   `_Update` and `_Final` are [`AesGmacCtx::init`], [`AesGmacCtx::setkey`],
//!   [`AesGmacCtx::reinit`], [`AesGmacCtx::update`] and [`AesGmacCtx::finalize`] (LZ: free
//!   functions with the context first). The framework's `Init`, `Setkey`, `Reinit`, `Update`,
//!   `Final` order is unchanged, so keying stays a method on an initialised context.
//! - `update` returns nothing (LZ: `Result<(), Errno>` for the C's `int` that is always 0,
//!   which `xform.rs` still reports); `finalize` writes the tag and wipes the context in place,
//!   keys included (LZ: the context kept as it was).
//! - N8.1b: the subkey, the running hash and the tag are made where they stay, as in the C
//!   (each was a returned array before, with a copy left in the frame that made it). `setkey`
//!   encrypts `H` in the context; `ghash_gfmul` multiplies its first operand in place (LZ and
//!   the C: a third argument, which the one caller points at the first operand) and
//!   `update_mi` xors the data into `S`, where the C's `s` points; `finalize` encrypts the
//!   counter block in the caller's tag and xors the hash into it, so there is no `keystream`
//!   to wipe.
//! - [`GhashCtx`] (the hash subkey `H = E(K, 0)` and the running hash) zeroes itself when
//!   dropped, as the AES key in [`AesGmacCtx`] does (`docs/IDIOMS.md`); neither is `Copy` or
//!   `PartialEq` any more.
//! - Constant time: `ghash_gfmul` keeps the C's masks (each bit of `x` turned into an all-ones
//!   or all-zero word, the reduction by the low bit of `V` likewise), with no branch on the
//!   data or the key; the loops run over the 128 bit positions and the data length.
//! - N8.1 (decision 59): moved into the `crypto` leaf crate (`sys/lib/crypto/mac/`), which
//!   holds no state and allocates nothing; the module's paths are the crate's own
//!   (`crate::mac::..`, `sysdefs`, `libkern`), and of `hal` nothing but the guaranteed
//!   wipes (`cargo xtask hal-check`, C1).
//! - The wipes are guaranteed (N8.1): every word or array of words the C `explicit_bzero`s
//!   goes through `hal::mem::explicit_bzero_pod`, every byte buffer through
//!   `hal::mem::explicit_bzero`, and a nested context through its own `zeroize`, where
//!   `kernel::crypto::wipe` (an assignment of the default value, a best-effort wipe) did it
//!   before. No context is made `Copy` to be wiped whole.

use hal::mem::{explicit_bzero, explicit_bzero_pod};

use crate::base::clone::clone_in_place;
use crate::cipher::aes::AesCtx;
use sysdefs::base::errno::Errno;

/// `GMAC_BLOCK_LEN`.
pub const GMAC_BLOCK_LEN: usize = 16;
/// `GMAC_DIGEST_LEN`.
pub const GMAC_DIGEST_LEN: usize = 16;

/// `AESCTR_NONCESIZE`: bytes of salt at the end of the key material.
const AESCTR_NONCESIZE: usize = 4;

/// `GHASH_CTX`: the hash subkey and the running hash. Zeroed when dropped.
#[derive(Debug, Default)]
pub struct GhashCtx {
    /// `H`: hash subkey.
    pub h: [u8; GMAC_BLOCK_LEN],
    /// `S`: state.
    pub s: [u8; GMAC_BLOCK_LEN],
    /// `Z`: initial state.
    pub z: [u8; GMAC_BLOCK_LEN],
}

clone_in_place!(GhashCtx { h, s, z });

impl Drop for GhashCtx {
    /// Wipes the subkey and the state (`docs/IDIOMS.md`: a key schedule is zeroed when
    /// dropped).
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl GhashCtx {
    /// Zeroes the subkey and the state with `explicit_bzero`.
    pub(crate) fn zeroize(&mut self) {
        explicit_bzero(&mut self.h);
        explicit_bzero(&mut self.s);
        explicit_bzero(&mut self.z);
    }

    /// `ghash_update_mi`: the machine independent GHASH update: absorbs the whole blocks of
    /// `x` (a trailing partial block is ignored).
    pub fn update_mi(&mut self, x: &[u8]) {
        let Self { h, s, z } = self;
        let blocks = x.as_chunks::<GMAC_BLOCK_LEN>().0;

        // The first block is added to `Z`, each later one to the `S` before it.
        if !blocks.is_empty() {
            s.copy_from_slice(z);
        }
        let mut v = [0u32; 4];
        let mut product = [0u32; 4];
        for blk in blocks {
            for (s, b) in s.iter_mut().zip(blk) {
                *s ^= b;
            }
            ghash_gfmul(s, h, &mut v, &mut product);
        }
        explicit_bzero_pod(&mut v);
        explicit_bzero_pod(&mut product);
        z.copy_from_slice(s);
    }

    /// `ghash_update`: the GHASH update in use (see the deviations: always `update_mi`).
    pub fn update(&mut self, x: &[u8]) {
        self.update_mi(x);
    }
}

/// `AES_GMAC_CTX`: an authentication in progress. Its key and hash state are zeroed when it
/// drops.
#[derive(Debug, Default)]
pub struct AesGmacCtx {
    /// `ghash`.
    pub ghash: GhashCtx,
    /// `K`: the AES key.
    pub k: AesCtx,
    /// `J`: counter block.
    pub j: [u8; GMAC_BLOCK_LEN],
}

clone_in_place!(AesGmacCtx { ghash, k, j });

impl Drop for AesGmacCtx {
    /// Wipes the counter block (salt, IV) with the rest of the context: the C's
    /// `explicit_bzero` of the authenticator contexts when a session is freed.
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl AesGmacCtx {
    /// `AES_GMAC_Init`: clears the hash state and the counter block (not the key).
    pub fn init(&mut self) {
        explicit_bzero(&mut self.ghash.h);
        explicit_bzero(&mut self.ghash.s);
        explicit_bzero(&mut self.ghash.z);
        explicit_bzero(&mut self.j);
    }

    /// `AES_GMAC_Setkey`: the AES key (16, 24 or 32 bytes) followed by the 4-byte salt;
    /// `EINVAL` for another AES key size, the whole context left zeroed.
    pub fn setkey(&mut self, key: &[u8]) -> Result<(), Errno> {
        let Some((aes_key, salt)) = key.split_last_chunk::<AESCTR_NONCESIZE>() else {
            self.zeroize();
            return Err(Errno::EINVAL);
        };
        if let Err(e) = self.k.set_key(aes_key) {
            self.zeroize();
            return Err(e);
        }

        // copy out salt to the counter block
        self.j[..AESCTR_NONCESIZE].copy_from_slice(salt);

        // prepare a hash subkey
        self.k.encrypt(&mut self.ghash.h);
        Ok(())
    }

    /// `AES_GMAC_Reinit`: starts a message under the IV (8 bytes in IPsec), copied into the
    /// counter block after the salt.
    pub fn reinit(&mut self, iv: &[u8]) {
        // copy out IV to the counter block
        self.j[AESCTR_NONCESIZE..AESCTR_NONCESIZE + iv.len()].copy_from_slice(iv);
    }

    /// `AES_GMAC_Update`: authenticates `data`, zero-padding a last partial block.
    pub fn update(&mut self, data: &[u8]) {
        let (blocks, rest) = data.as_chunks::<GMAC_BLOCK_LEN>();

        if !blocks.is_empty() {
            self.ghash.update(blocks.as_flattened());
        }
        if !rest.is_empty() {
            let mut blk = [0u8; GMAC_BLOCK_LEN];
            blk[..rest.len()].copy_from_slice(rest);
            self.ghash.update(&blk);
        }
    }

    /// `AES_GMAC_Final`: writes the 16-byte tag: the hash xor the encryption of the counter
    /// block 1. The context, keys included, is wiped in place.
    pub fn finalize(&mut self, digest: &mut [u8; GMAC_DIGEST_LEN]) {
        // do one round of GCTR
        self.j[GMAC_BLOCK_LEN - 1] = 1;
        digest.copy_from_slice(&self.j);
        self.k.encrypt(digest);
        for (d, s) in digest.iter_mut().zip(&self.ghash.s) {
            *d ^= s;
        }
        self.zeroize();
    }

    /// Zeroes the hash state, the AES key and the counter block.
    pub(crate) fn zeroize(&mut self) {
        self.ghash.zeroize();
        self.k.zeroize();
        explicit_bzero(&mut self.j);
    }
}

/// `ghash_gfmul`: multiplies `x` by `y` in GF(2^128), in place. `v` and `z` are the working
/// words, the caller's, who wipes them once for all the blocks of a message. Never inlined, so
/// they stay in the one place that wipe clears.
#[inline(never)]
fn ghash_gfmul(
    x: &mut [u8; GMAC_BLOCK_LEN],
    y: &[u8; GMAC_BLOCK_LEN],
    v: &mut [u32; 4],
    z: &mut [u32; 4],
) {
    z.fill(0);
    for (w, b) in v.iter_mut().zip(y.as_chunks::<4>().0) {
        *w = u32::from_be_bytes(*b);
    }

    for i in 0..GMAC_BLOCK_LEN * 8 {
        // update Z
        let mut mask = u32::from(x[i >> 3] & (1 << (!i & 7)) != 0);
        mask = !mask.wrapping_sub(1);
        z[0] ^= v[0] & mask;
        z[1] ^= v[1] & mask;
        z[2] ^= v[2] & mask;
        z[3] ^= v[3] & mask;

        // update V
        mask = !(v[3] & 1).wrapping_sub(1);
        v[3] = (v[2] << 31) | (v[3] >> 1);
        v[2] = (v[1] << 31) | (v[2] >> 1);
        v[1] = (v[0] << 31) | (v[1] >> 1);
        v[0] = (v[0] >> 1) ^ (0xe1000000 & mask);
    }

    for (b, w) in x.as_chunks_mut::<4>().0.iter_mut().zip(z) {
        *b = w.to_be_bytes();
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Known-answer tests for GHASH and the GMAC context: the Galois/Counter Mode test cases 1 to
    // 4 of McGrew and Viega's specification (and its 192 and 256-bit key cases 10 and 16), run
    // the way `swcr_authenc` drives the authenticator: salt and key together, the IV, the
    // additional data, the ciphertext, the length block. GMAC-only tags (AAD with no ciphertext,
    // RFC 4543) come from an independent big-integer GHASH over `openssl`'s AES.

    use super::*;
    use crate::base::testutil::{hex, hexn};
    use crate::mac::gmac_vectors::GMAC_VECTORS;

    extern crate std;
    use std::vec::Vec;

    /// The tag `finalize` writes over what the buffer held.
    fn fin(ctx: &mut AesGmacCtx) -> [u8; GMAC_DIGEST_LEN] {
        let mut digest = [0xa5; GMAC_DIGEST_LEN];
        ctx.finalize(&mut digest);
        digest
    }

    /// The product `ghash_gfmul` leaves in its first operand.
    fn gfmul(x: &[u8; GMAC_BLOCK_LEN], y: &[u8; GMAC_BLOCK_LEN]) -> [u8; GMAC_BLOCK_LEN] {
        let mut product = *x;
        ghash_gfmul(&mut product, y, &mut [1; 4], &mut [1; 4]);
        product
    }

    /// Authenticates `aad` and `ct` under `key` and the 12-byte `iv` (4 of salt, 8 of IV): the
    /// tag the way the software crypto driver computes it.
    fn tag(key: &[u8], iv: &[u8], aad: &[u8], ct: &[u8]) -> [u8; GMAC_DIGEST_LEN] {
        let mut ctx = AesGmacCtx::default();
        let mut material = key.to_vec();
        material.extend_from_slice(&iv[..4]);

        ctx.init();
        assert_eq!(ctx.setkey(&material), Ok(()));
        ctx.reinit(&iv[4..]);
        ctx.update(aad);
        ctx.update(ct);

        // The length block: the bit lengths, big-endian, in the low word of each half.
        let mut blk = [0u8; GMAC_BLOCK_LEN];
        blk[4..8].copy_from_slice(&((aad.len() * 8) as u32).to_be_bytes());
        blk[12..16].copy_from_slice(&((ct.len() * 8) as u32).to_be_bytes());
        ctx.update(&blk);

        fin(&mut ctx)
    }

    fn k128() -> Vec<u8> {
        hex("feffe9928665731c6d6a8f9467308308")
    }

    fn iv() -> Vec<u8> {
        hex("cafebabefacedbaddecaf888")
    }

    fn a() -> Vec<u8> {
        hex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
    }

    /// OpenBSD's regress table, streamed a block at a time as its runner (and
    /// `swcr_authenc`) feeds the authenticator, and in one update for each part.
    #[test]
    fn the_regress_vectors() {
        for v in &GMAC_VECTORS {
            let (key, aad, ct) = (hex(v.key), hex(v.aad), hex(v.cipher));
            let mut blk = [0u8; GMAC_BLOCK_LEN];
            blk[4..8].copy_from_slice(&((aad.len() * 8) as u32).to_be_bytes());
            blk[12..16].copy_from_slice(&((ct.len() * 8) as u32).to_be_bytes());

            let mut ctx = AesGmacCtx::default();
            ctx.init();
            assert_eq!(ctx.setkey(&key), Ok(()), "{}", v.name);
            ctx.reinit(&hex(v.iv));
            for part in aad.chunks(GMAC_BLOCK_LEN).chain(ct.chunks(GMAC_BLOCK_LEN)) {
                ctx.update(part);
            }
            ctx.update(&blk);
            assert_eq!(fin(&mut ctx).to_vec(), hex(v.tag), "{}", v.name);

            let (key, salt) = key.split_at(key.len() - AESCTR_NONCESIZE);
            let iv = [salt, &hex(v.iv)].concat();
            assert_eq!(tag(key, &iv, &aad, &ct).to_vec(), hex(v.tag), "{}", v.name);
        }
    }

    #[test]
    fn gcm_spec_test_case_1() {
        // Zero key, no data: the tag is the encrypted counter block alone (the hash is zero).
        assert_eq!(
            tag(&[0; 16], &[0; 12], &[], &[]).to_vec(),
            hex("58e2fccefa7e3061367f1d57a4e7455a")
        );
    }

    #[test]
    fn gcm_spec_test_case_2() {
        let ct = hex("0388dace60b6a392f328c2b971b2fe78");
        assert_eq!(
            tag(&[0; 16], &[0; 12], &[], &ct).to_vec(),
            hex("ab6e47d42cec13bdf53a67b21257bddf")
        );
    }

    #[test]
    fn gcm_spec_test_case_3() {
        let ct = hex(
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e
                  21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985",
        );
        assert_eq!(
            tag(&k128(), &iv(), &[], &ct).to_vec(),
            hex("4d5c2af327cd64a62cf35abd2ba6fab4")
        );
    }

    #[test]
    fn gcm_spec_test_case_4_with_additional_data_and_a_partial_block() {
        let ct = hex(
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e
                  21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
        );
        assert_eq!(ct.len(), 60);
        assert_eq!(
            tag(&k128(), &iv(), &a(), &ct).to_vec(),
            hex("5bc94fbc3221a5db94fae95ae7121a47")
        );
    }

    #[test]
    fn gcm_spec_test_cases_10_and_16_with_192_and_256_bit_keys() {
        let k192 = hex("feffe9928665731c6d6a8f9467308308feffe9928665731c");
        let ct = hex(
            "3980ca0b3c00e841eb06fac4872a2757859e1ceaa6efd984628593b40ca1e19c
                  7d773d00c144c525ac619d18c84a3f4718e2448b2fe324d9ccda2710",
        );
        assert_eq!(
            tag(&k192, &iv(), &a(), &ct).to_vec(),
            hex("2519498e80f1478f37ba55bd6d27618c")
        );

        let mut k256 = k128();
        k256.extend_from_slice(&k128());
        let ct = hex(
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa
                  8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
        );
        assert_eq!(
            tag(&k256, &iv(), &a(), &ct).to_vec(),
            hex("76fc6ece0f4e1768cddf8853bb2d551b")
        );
    }

    #[test]
    fn gmac_only_tags() {
        let k192 = hex("feffe9928665731c6d6a8f9467308308feffe9928665731c");
        let mut k256 = k128();
        k256.extend_from_slice(&k128());
        assert_eq!(
            tag(&k128(), &iv(), &a(), &[]).to_vec(),
            hex("346434fd51d5cd0c5887ec63e39b907a")
        );
        assert_eq!(
            tag(&k192, &iv(), &a(), &[]).to_vec(),
            hex("c8253387e5f78673d538a60d50527a92")
        );
        assert_eq!(
            tag(&k256, &iv(), &a(), &[]).to_vec(),
            hex("9f6be07603c0b0bd1272854063e9c9ba")
        );
    }

    #[test]
    fn ghash_multiplication() {
        // x * 1, where the field's one is the bit pattern 0x80 0 0 ..., is x.
        let mut one = [0u8; 16];
        one[0] = 0x80;
        let x: [u8; 16] = hexn("0388dace60b6a392f328c2b971b2fe78");
        assert_eq!(gfmul(&x, &one), x);
        assert_eq!(gfmul(&one, &x), x);
        // And 0 * x is 0; the product commutes.
        assert_eq!(gfmul(&[0; 16], &x), [0; 16]);
        let y: [u8; 16] = hexn("66e94bd4ef8a2c3b884cfa59ca342b2e");
        assert_eq!(gfmul(&x, &y), gfmul(&y, &x));
        // The test case 2 hash: H = E(K, 0) = 66e94bd4ef8a2c3b884cfa59ca342b2e and the ciphertext
        // block c: GHASH(c || len) = c*H^2 + len*H; the first step c * H is
        // 5e2ec746917062882c85b0685353deb7 (the intermediate value of the spec's table).
        let out = gfmul(&hexn("0388dace60b6a392f328c2b971b2fe78"), &y);
        assert_eq!(out.to_vec(), hex("5e2ec746917062882c85b0685353deb7"));
    }

    #[test]
    fn the_subkey_and_the_hash_are_made_in_the_context() {
        // `setkey` encrypts `H` where it is: zero after `init`, E(K, 0) (the specification's test
        // case 2) after it.
        let mut ctx = AesGmacCtx::default();
        ctx.init();
        assert_eq!(ctx.setkey(&[0; 20]), Ok(()));
        let h: [u8; 16] = hexn("66e94bd4ef8a2c3b884cfa59ca342b2e");
        assert_eq!(ctx.ghash.h, h);
        // `ghash_update_mi`, of blocks one by one or together: S = (Z ^ X) * H for each, and Z
        // the last S; with no whole block, Z alone takes S's value, as the C's `bcopy` does.
        let x: Vec<u8> = (0..53u8).map(|i| i.wrapping_mul(5)).collect();
        let (mut whole, mut each) = (ctx.ghash.clone(), ctx.ghash.clone());
        whole.update_mi(&x);
        let mut want = [0u8; 16];
        for blk in x.as_chunks::<16>().0 {
            for (w, b) in want.iter_mut().zip(blk) {
                *w ^= b;
            }
            want = gfmul(&want, &h);
            each.update_mi(blk);
        }
        for g in [&whole, &each] {
            assert_eq!((g.h, g.s, g.z), (h, want, want));
        }
        each.z = [7; 16];
        each.update_mi(&x[..15]);
        assert_eq!((each.s, each.z), (want, want));
        // The first block is added to Z, not to S.
        each.z = [7; 16];
        each.update_mi(&x[..16]);
        let mut first = [7u8; 16];
        first.iter_mut().zip(&x).for_each(|(f, b)| *f ^= b);
        assert_eq!(each.s, gfmul(&first, &h));
    }

    #[test]
    fn bad_key_sizes_are_rejected() {
        let mut ctx = AesGmacCtx::default();
        ctx.init();
        // 4 bytes of salt after an AES key of 16, 24 or 32: the other lengths are errors.
        for len in [0usize, 3, 4, 19, 21, 27, 31, 37, 40] {
            assert_eq!(
                ctx.setkey(&std::vec![0u8; len]),
                Err(Errno::EINVAL),
                "{len}"
            );
        }
        assert_eq!(ctx.setkey(&[0u8; 20]), Ok(()));
        // A refused key leaves a keyed context zeroed.
        for len in [3usize, 21] {
            ctx.init();
            assert_eq!(ctx.setkey(&[0x66; 36]), Ok(()));
            assert_eq!(ctx.setkey(&std::vec![0x66; len]), Err(Errno::EINVAL));
            assert_eq!((ctx.ghash.h, ctx.j), ([0; 16], [0; 16]), "{len}");
            assert_eq!((ctx.k.sk, ctx.k.num_rounds), ([0; 60], 0), "{len}");
        }
    }

    /// xorshift64: the property tests' generator.
    fn next(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    fn bytes(st: &mut u64, n: usize) -> Vec<u8> {
        (0..n).map(|_| next(st) as u8).collect()
    }

    #[test]
    fn whole_block_splits_and_flipped_bits() {
        // `update` pads each call's partial block, so the data may be split anywhere on a block
        // boundary without changing the tag; and every single flipped bit of the key material,
        // the IV or the data changes it.
        let mut st = 0x5851_f42d_4c95_7f2du64;
        for i in 0..40 {
            let key = bytes(&mut st, [16, 24, 32][i % 3]);
            let iv = bytes(&mut st, 12);
            let len = (next(&mut st) % 80) as usize;
            let data = bytes(&mut st, len);
            let whole = tag(&key, &iv, &data, &[]);

            let cut = 16 * (next(&mut st) as usize % (data.len() / 16 + 1));
            let mut ctx = AesGmacCtx::default();
            let mut material = key.clone();
            material.extend_from_slice(&iv[..4]);
            ctx.init();
            assert_eq!(ctx.setkey(&material), Ok(()));
            ctx.reinit(&iv[4..]);
            ctx.update(&data[..cut]);
            ctx.update(&data[cut..]);
            let mut blk = [0u8; GMAC_BLOCK_LEN];
            blk[4..8].copy_from_slice(&((data.len() * 8) as u32).to_be_bytes());
            ctx.update(&blk);
            assert_eq!(fin(&mut ctx), whole, "cut at {cut} of {}", data.len());

            let bit = next(&mut st) as usize;
            let mut k2 = key.clone();
            let at = (bit / 8) % k2.len();
            k2[at] ^= 1 << (bit % 8);
            assert_ne!(tag(&k2, &iv, &data, &[]), whole);
            let mut iv2 = iv.clone();
            iv2[(bit / 8) % 12] ^= 1 << (bit % 8);
            assert_ne!(tag(&key, &iv2, &data, &[]), whole);
            if !data.is_empty() {
                let mut d2 = data.clone();
                let at = (bit / 8) % d2.len();
                d2[at] ^= 1 << (bit % 8);
                assert_ne!(tag(&key, &iv, &d2, &[]), whole);
            }
        }
    }

    #[test]
    fn finalize_wipes_the_context_in_place() {
        let mut ctx = AesGmacCtx::default();
        ctx.init();
        assert_eq!(ctx.setkey(&[0x11u8; 20]), Ok(()));
        ctx.reinit(&[0x22; 8]);
        ctx.update(b"some additional data");
        let _ = fin(&mut ctx);
        assert_eq!(
            (ctx.ghash.h, ctx.ghash.s, ctx.ghash.z, ctx.j),
            ([0; 16], [0; 16], [0; 16], [0; 16])
        );
        assert!(ctx.k.sk.iter().all(|w| *w == 0));
        assert!(ctx.k.sk_exp.iter().flatten().all(|w| *w == 0));
    }

    #[test]
    fn finalizing_twice_does_not_panic() {
        // The first finalize wipes the AES key (zero rounds); a second one must still be safe.
        let mut ctx = AesGmacCtx::default();
        ctx.init();
        assert_eq!(ctx.setkey(&[0x33u8; 20]), Ok(()));
        ctx.update(b"data");
        let _ = fin(&mut ctx);
        let _ = fin(&mut ctx);
        let _ = fin(&mut AesGmacCtx::default());
    }

    #[test]
    fn dropping_wipes_the_counter_block_too() {
        // What `Drop` runs: the salt and IV in `J` go with the keys.
        let mut ctx = AesGmacCtx::default();
        ctx.init();
        assert_eq!(ctx.setkey(&[0x44u8; 20]), Ok(()));
        ctx.reinit(&[0x55; 8]);
        assert_ne!(ctx.j, [0; GMAC_BLOCK_LEN]);
        ctx.zeroize();
        assert_eq!(ctx.j, [0; GMAC_BLOCK_LEN]);
    }
}
/* </TESTS> */

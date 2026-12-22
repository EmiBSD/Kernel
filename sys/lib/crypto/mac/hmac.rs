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

/*-
 * Copyright (c) 2008 Damien Bergamini <damien.bergamini@free.fr>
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
//! HMAC (RFC 2104) over MD5, SHA-1 and SHA-256, with the hash's state kept in the context
//! so that a message can be fed in pieces. (IPsec's `HMAC-*-96` does not use this file: the
//! software crypto driver precomputes the inner and outer states itself, see `cryptosoft.c`.)
//!
//! Upstream: sys/crypto/hmac.h @ 3ce1f3f79392, sys/crypto/hmac.c @ 3ce1f3f79392
//! LZ: sys/crypto/hmac.rs@f5985f1d055a
//!
//! ## Deviations
//! - The header and the file share this module; the contexts are [`HmacMd5Ctx`],
//!   [`HmacSha1Ctx`] and [`HmacSha256Ctx`].
//! - The three families are one `macro_rules!` expansion each, so the three bodies, identical
//!   but for the hash, are written once.
//! - The C leaves the padded key and the inner digest on the stack once more, in the block's
//!   words that every hash's transform works on; those are wiped here (`md5.rs`, `sha1.rs`,
//!   `sha2.rs`; `docs/OPENBSD_BUGS.md` row 664).
//!
//! ## Redesign
//! - Each context and its three functions are a type with methods (`docs/IDIOMS.md`, "a hash
//!   context"): `HMAC_*_Init(ctx, key, key_len)` is `init(key)`, `HMAC_*_Update` is `update`
//!   over a slice, and `HMAC_*_Final(digest, ctx)` is `finalize`. The old names were generated
//!   by the macro in LZ too, so no lineage row records them: they are `HmacMd5Ctx::init` ..
//!   `HmacSha256Ctx::finalize` here.
//! - N8.1b: the key and the MAC are made where the caller keeps them, as in the C. `init` keys
//!   the context in place (a constructor `new(key)` before, whose context, key and all, was
//!   built in its own frame and copied out), and hashes a long key into the context's `key`;
//!   `finalize` writes the MAC into the caller's buffer, which holds the inner digest until
//!   then, as the C's `digest` does (a returned array and a local for the inner digest
//!   before). No copy is left that the wipes do not reach.
//! - The macro takes the hash's context type and calls its methods (`new`, `update`,
//!   `finalize`) instead of being handed the hash's three C functions.
//! - The fields are private; `key_len` is a `usize`, so the copies of the key need no casts.
//! - Wiping: `k_ipad` and `k_opad` are wiped with `explicit_bzero` as in the C. In addition
//!   `finalize` wipes the whole context (the key the C leaves in it after `HMAC_*_Final`):
//!   more than the C wipes, never less, and no output changes.
//! - A context zeroes its key and inner hash when dropped (`docs/IDIOMS.md`, a key schedule
//!   wiped on drop), so one that is freed without a `finalize` leaves no key either; the
//!   contexts are therefore not `Copy`, nor `Clone` (N8.1b: only a test copied one).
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

use crate::hash::md5::{MD5_BLOCK_LENGTH, MD5_DIGEST_LENGTH, Md5Ctx};
use crate::hash::sha1::{SHA1_BLOCK_LENGTH, SHA1_DIGEST_LENGTH, Sha1Ctx};
use crate::hash::sha2::{SHA256_BLOCK_LENGTH, SHA256_DIGEST_LENGTH, Sha256Ctx};

/// Defines one HMAC family: the context type over a hash given by its context type and its
/// block and digest lengths, with `init`, `update` and `finalize`.
macro_rules! hmac_family {
    ($ctx_ty:ident, $hash_ctx:ty, $block:ident, $digest:ident, $name:literal) => {
        #[doc = concat!("`", $name, "`: an HMAC in progress, from `init` to `finalize`.")]
        ///
        /// `Default` is the wiped, all-zero context, not an HMAC under any key: `init` keys it
        /// where it lives.
        #[derive(Debug, PartialEq, Eq)]
        pub struct $ctx_ty {
            /// `ctx`: the inner hash.
            ctx: $hash_ctx,
            /// `key`: the key, hashed first if it was longer than a block.
            key: [u8; $block],
            /// `key_len`: bytes of `key` in use, at most a block.
            key_len: usize,
        }

        impl Default for $ctx_ty {
            fn default() -> Self {
                Self {
                    ctx: <$hash_ctx>::default(),
                    key: [0; $block],
                    key_len: 0,
                }
            }
        }

        impl Drop for $ctx_ty {
            /// Wipes the key (the inner hash wipes itself): an HMAC context freed with its
            /// session leaves no key material, as the C's `explicit_bzero` of the context.
            fn drop(&mut self) {
                self.zeroize();
            }
        }

        impl $ctx_ty {
            /// Zeroes the key and the inner hash in place.
            pub(crate) fn zeroize(&mut self) {
                explicit_bzero(&mut self.key);
                explicit_bzero_pod(&mut self.key_len);
                self.ctx.zeroize();
            }
        }

        impl $ctx_ty {
            #[doc = concat!("`", $name, "`'s `Init`: starts an HMAC under `key`, in this context.")]
            pub fn init(&mut self, key: &[u8]) {
                self.zeroize();
                if key.len() > $block {
                    self.ctx = <$hash_ctx>::new();
                    self.ctx.update(key);
                    self.ctx.finalize(&mut self.key.as_chunks_mut().0[0]);
                    self.key_len = $digest;
                } else {
                    self.key[..key.len()].copy_from_slice(key);
                    self.key_len = key.len();
                }

                let mut k_ipad = [0u8; $block];
                k_ipad[..self.key_len].copy_from_slice(&self.key[..self.key_len]);
                for b in k_ipad.iter_mut() {
                    *b ^= 0x36;
                }

                self.ctx = <$hash_ctx>::new();
                self.ctx.update(&k_ipad);

                explicit_bzero(&mut k_ipad);
            }

            #[doc = concat!("`", $name, "`'s `Update`: adds `data` to the message.")]
            pub fn update(&mut self, data: &[u8]) {
                self.ctx.update(data);
            }

            #[doc = concat!("`", $name, "`'s `Final`: writes the MAC of the message; the context is wiped.")]
            pub fn finalize(&mut self, digest: &mut [u8; $digest]) {
                let mut k_opad = [0u8; $block];

                // The inner digest, in the caller's buffer until the MAC takes its place.
                self.ctx.finalize(digest);

                k_opad[..self.key_len].copy_from_slice(&self.key[..self.key_len]);
                for b in k_opad.iter_mut() {
                    *b ^= 0x5c;
                }

                self.ctx = <$hash_ctx>::new();
                self.ctx.update(&k_opad);
                self.ctx.update(digest);
                self.ctx.finalize(digest);

                explicit_bzero(&mut k_opad);
                self.zeroize();
            }
        }
    };
}

hmac_family!(
    HmacMd5Ctx,
    Md5Ctx,
    MD5_BLOCK_LENGTH,
    MD5_DIGEST_LENGTH,
    "HMAC_MD5_CTX"
);

hmac_family!(
    HmacSha1Ctx,
    Sha1Ctx,
    SHA1_BLOCK_LENGTH,
    SHA1_DIGEST_LENGTH,
    "HMAC_SHA1_CTX"
);

hmac_family!(
    HmacSha256Ctx,
    Sha256Ctx,
    SHA256_BLOCK_LENGTH,
    SHA256_DIGEST_LENGTH,
    "HMAC_SHA256_CTX"
);
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Known-answer tests for HMAC-MD5, HMAC-SHA-1 (RFC 2202, test cases 1 to 7) and
    // HMAC-SHA-256 (RFC 4231, test cases 1 to 7); the cases are the RFCs', their expected
    // values agree with Python's `hmac`; a property test that random keys (shorter and longer
    // than a block) and random splits of the data give the one-shot MAC.

    use super::*;
    use crate::base::testutil::{XorShift, hex};

    extern crate std;
    use std::vec;
    use std::vec::Vec;

    /// A context of type `$ctx` keyed with `$key`.
    macro_rules! keyed {
        ($ctx:ty, $key:expr) => {{
            let mut ctx = <$ctx>::default();
            ctx.init($key);
            ctx
        }};
    }

    /// The MAC `finalize` writes over what the buffer held.
    macro_rules! mac {
        ($ctx:expr) => {{
            let mut digest = [0xa5; _];
            $ctx.finalize(&mut digest);
            digest
        }};
    }

    /// The key and the data of the seven test cases of RFC 4231; RFC 2202 shares the shapes with
    /// shorter keys (`keylen`: 16 for MD5, 20 for SHA-1, and 80 instead of 131 for the long ones).
    fn cases(
        short_key: usize,
        long_key: usize,
        long_msg_7: &'static [u8],
    ) -> Vec<(Vec<u8>, Vec<u8>)> {
        vec![
            (vec![0x0b; short_key], b"Hi There".to_vec()),
            (b"Jefe".to_vec(), b"what do ya want for nothing?".to_vec()),
            (vec![0xaa; short_key], vec![0xdd; 50]),
            ((1..=25).collect(), vec![0xcd; 50]),
            (vec![0x0c; short_key], b"Test With Truncation".to_vec()),
            (
                vec![0xaa; long_key],
                b"Test Using Larger Than Block-Size Key - Hash Key First".to_vec(),
            ),
            (vec![0xaa; long_key], long_msg_7.to_vec()),
        ]
    }

    fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; MD5_DIGEST_LENGTH] {
        let mut ctx = keyed!(HmacMd5Ctx, key);
        ctx.update(data);
        mac!(ctx)
    }

    fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; SHA1_DIGEST_LENGTH] {
        let mut ctx = keyed!(HmacSha1Ctx, key);
        ctx.update(data);
        mac!(ctx)
    }

    fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; SHA256_DIGEST_LENGTH] {
        let mut ctx = keyed!(HmacSha256Ctx, key);
        ctx.update(data);
        mac!(ctx)
    }

    #[test]
    fn rfc2202_hmac_md5() {
        let want = [
            "9294727a3638bb1c13f48ef8158bfc9d",
            "750c783e6ab0b503eaa86e310a5db738",
            "56be34521d144c88dbb8c733f0e8b3f6",
            "697eaf0aca3a3aea3a75164746ffaa79",
            "56461ef2342edc00f9bab995690efd4c",
            "6b1ab7fe4bd7bf8f0b62e6ce61b9d0cd",
            "6f630fad67cda0ee1fb1f562db3aa53e",
        ];
        let c = cases(
            16,
            80,
            b"Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data",
        );
        for (i, ((key, data), want)) in c.iter().zip(want).enumerate() {
            assert_eq!(hmac_md5(key, data).to_vec(), hex(want), "case {}", i + 1);
        }
    }

    #[test]
    fn rfc2202_hmac_sha1() {
        let want = [
            "b617318655057264e28bc0b6fb378c8ef146be00",
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
            "125d7342b9ac11cd91a39af48aa17b4f63f175d3",
            "4c9007f4026250c6bc8414f9bf50c86c2d7235da",
            "4c1a03424b55e07fe7f27be1d58bb9324a9a5a04",
            "aa4ae5e15272d00e95705637ce8a3b55ed402112",
            "e8e99d0f45237d786d6bbaa7965c7808bbff1a91",
        ];
        let c = cases(
            20,
            80,
            b"Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data",
        );
        for (i, ((key, data), want)) in c.iter().zip(want).enumerate() {
            assert_eq!(hmac_sha1(key, data).to_vec(), hex(want), "case {}", i + 1);
        }
    }

    #[test]
    fn rfc4231_hmac_sha256() {
        let want = [
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
            "a3b6167473100ee06e0c796c2955552bfa6f7c0a6a8aef8b93f860aab0cd20c5",
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
        ];
        let c = cases(
        20,
        131,
        b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.",
    );
        for (i, ((key, data), want)) in c.iter().zip(want).enumerate() {
            assert_eq!(hmac_sha256(key, data).to_vec(), hex(want), "case {}", i + 1);
        }
    }

    #[test]
    fn any_split_of_the_data_gives_the_same_mac() {
        let key = [0x42u8; 40];
        let data: Vec<u8> = (0..200).map(|i| (i * 3) as u8).collect();
        let whole = hmac_sha1(&key, &data);
        for chunk in [1usize, 13, 64, 65] {
            let mut ctx = keyed!(HmacSha1Ctx, &key);
            for piece in data.chunks(chunk) {
                ctx.update(piece);
            }
            assert_eq!(mac!(ctx), whole, "chunks of {chunk}");
            // finalize wipes the context, key included.
            assert_eq!(ctx, HmacSha1Ctx::default());
        }
    }

    #[test]
    fn random_keys_and_splits_give_the_one_shot_mac() {
        let mut rng = XorShift::new(0x686d_6163_7370_6c74);
        for _ in 0..150 {
            let key_len = rng.below(200);
            let key = rng.bytes(key_len);
            let len = rng.below(400);
            let data = rng.bytes(len);
            let (w5, w1, w256) = (
                hmac_md5(&key, &data),
                hmac_sha1(&key, &data),
                hmac_sha256(&key, &data),
            );
            let mut c5 = keyed!(HmacMd5Ctx, &key);
            for piece in rng.split(&data) {
                c5.update(piece);
            }
            let mut c1 = keyed!(HmacSha1Ctx, &key);
            for piece in rng.split(&data) {
                c1.update(piece);
            }
            let mut c256 = keyed!(HmacSha256Ctx, &key);
            for piece in rng.split(&data) {
                c256.update(piece);
            }
            assert_eq!(mac!(c5), w5, "md5, key {key_len}, data {len}");
            assert_eq!(mac!(c1), w1, "sha1, key {key_len}, data {len}");
            assert_eq!(mac!(c256), w256, "sha256, key {key_len}, data {len}");
        }
    }

    #[test]
    fn a_key_longer_than_the_block_is_hashed_first() {
        // The two are the same key to HMAC (RFC 2104): a long key is replaced by its digest.
        let long = [0x55u8; 100];
        let mut ctx = Sha1Ctx::new();
        ctx.update(&long);
        let mut digest = [0; SHA1_DIGEST_LENGTH];
        ctx.finalize(&mut digest);
        assert_eq!(hmac_sha1(&long, b"data"), hmac_sha1(&digest, b"data"));
        let ctx = keyed!(HmacSha1Ctx, &long);
        assert_eq!(ctx.key_len, SHA1_DIGEST_LENGTH);
    }

    #[test]
    fn zeroize_clears_the_key_and_the_inner_hash() {
        // What `Drop` runs when an HMAC context is freed.
        let mut ctx = keyed!(HmacSha1Ctx, b"a key");
        ctx.update(b"data");
        assert_ne!(ctx, HmacSha1Ctx::default());
        ctx.zeroize();
        assert_eq!(ctx, HmacSha1Ctx::default());
    }

    #[test]
    fn finalize_leaves_the_wiped_context() {
        // N8.1: `finalize` wipes through `zeroize` (the key, its length and the inner hash).
        let mut ctx = keyed!(HmacSha256Ctx, b"a key");
        ctx.update(b"data");
        let _: [u8; SHA256_DIGEST_LENGTH] = mac!(ctx);
        assert_eq!(ctx, HmacSha256Ctx::default());
    }

    #[test]
    fn init_keys_a_used_context_afresh() {
        // N8.1b: `init` keys the context where it lives, so a context may be keyed again: after a
        // MAC given up halfway, a shorter key leaves nothing of the longer one before it.
        let mut ctx = HmacSha256Ctx::default();
        for len in [100usize, 64, 65, 40, 7, 0] {
            let key: Vec<u8> = (0..len).map(|i| i as u8 ^ 0x5a).collect();
            ctx.init(&key);
            assert_eq!(ctx, keyed!(HmacSha256Ctx, &key), "key of {len}");
            ctx.update(b"data");
            let mut whole = keyed!(HmacSha256Ctx, &key);
            whole.update(b"data");
            assert_eq!(ctx, whole, "key of {len}");
            assert_eq!(mac!(whole), hmac_sha256(&key, b"data"), "key of {len}");
        }
    }
}
/* </TESTS> */

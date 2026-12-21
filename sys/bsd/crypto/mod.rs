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
/* </LICENSES> */

/* <CODE> */
//! `sys/crypto`: the kernel's cryptographic primitives and the crypto framework (`crypto(9)`).
//!
//! The primitives are the leaf crate `crypto` since N8.1 (decision 59), and `idgen` and
//! `xform_ipcomp` the kernel's: the `pub use` lines below keep LZ's paths
//! (`crate::crypto::sha2`, ...) for the framework, IPsec, wg and softraid files that stay in
//! `bsd` (docs/SCAFFOLDING.md), and go as those files move (N8.2, N8.3, N8.4, N8.7).

pub use ::crypto::aead::chachapoly;
pub use ::crypto::cipher::aes;
pub use ::crypto::cipher::blf;
pub use ::crypto::cipher::cast;
pub use ::crypto::cipher::chacha_private;
pub use ::crypto::hash::blake2s;
pub mod criov;
#[allow(clippy::module_inception)] // crypto.c, the file, in the crypto directory
pub mod crypto;
#[forbid(unsafe_code)]
pub mod cryptodev;
pub mod cryptosoft;
#[cfg(test)]
pub(crate) use ::crypto::base::testutil;
pub use ::crypto::cipher::des_locl;
pub use ::crypto::cipher::ecb_enc;
pub use ::crypto::cipher::ecb3_enc;
pub use ::crypto::cipher::podd;
pub use ::crypto::cipher::rijndael;
pub use ::crypto::cipher::set_key;
pub use ::crypto::cipher::sk;
pub use ::crypto::cipher::spr;
pub use ::crypto::dh::curve25519;
pub use ::crypto::hash::md5;
pub use ::crypto::hash::rmd160;
pub use ::crypto::hash::sha1;
pub use ::crypto::hash::sha2;
pub use ::crypto::mac::gmac;
pub use ::crypto::mac::hmac;
pub use ::crypto::mac::poly1305;
pub use kernel::crypto::idgen;
#[forbid(unsafe_code)]
pub mod xform;
pub use kernel::crypto::xform_ipcomp;

pub use kernel::crypto::wipe;
/* </CODE> */

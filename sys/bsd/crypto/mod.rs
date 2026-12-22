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
//! `sys/crypto`: LZ's paths of the kernel's cryptographic code, for the files that stay in
//! `bsd`.
//!
//! The primitives are the leaf crate `crypto` since N8.1 (decision 59); crypto(9), its software
//! driver, the transform tables and `idgen` are the kernel's (`kernel::crypto`, N8.2). The
//! `pub use` lines below keep LZ's paths (`crate::crypto::sha2`, `crate::crypto::xform`, ...)
//! for IPsec, wg, pf and softraid (docs/SCAFFOLDING.md), and go as those files move (N8.3, 6c,
//! N8.4, N8.7).

pub use ::crypto::aead::chachapoly;
#[cfg(test)]
pub(crate) use ::crypto::base::testutil;
pub use ::crypto::cipher::blf;
pub use ::crypto::cipher::rijndael;
pub use ::crypto::dh::curve25519;
pub use ::crypto::hash::blake2s;
pub use ::crypto::hash::md5;
pub use ::crypto::hash::sha1;
pub use ::crypto::hash::sha2;
pub use ::crypto::mac::hmac;
pub use kernel::crypto::criov;
pub use kernel::crypto::crypto;
pub use kernel::crypto::cryptodev;
pub use kernel::crypto::cryptosoft;
pub use kernel::crypto::idgen;
pub use kernel::crypto::xform;

pub use kernel::crypto::wipe;
/* </CODE> */

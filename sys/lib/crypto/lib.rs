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
//! The kernel's cryptographic primitives: OpenBSD's `sys/crypto` ciphers, hashes, MACs, the
//! ChaCha20-Poly1305 AEAD and the Curve25519 key exchange, in one leaf crate under `kernel` and
//! `bsd` (decision 59, N8.1).
//!
//! Grouped by purpose, the root holds this file only (hal-check L1): `cipher` (AES and
//! Rijndael, Blowfish, CAST-128, ChaCha20, DES and its tables), `hash` (MD5, SHA-1, SHA-2,
//! RIPEMD-160, BLAKE2s), `mac` (HMAC, Poly1305, GMAC), `aead` (ChaCha20-Poly1305 and
//! XChaCha20-Poly1305), `dh` (Curve25519), and `base` (the crate's `KASSERT(9)`, the in-place
//! `Clone` of its contexts and its host test helpers). A primitive's module keeps its C file's name (`sha2.c` is `hash::sha2`).
//!
//! The crate holds no state and allocates nothing: a context is the caller's value, and the
//! framework that owns sessions, drivers and the `enc_xform`/`auth_hash` tables (crypto(9),
//! `xform.c`) stays with the kernel. It depends on `sysdefs` (the errno values), `libkern`
//! (`timingsafe_bcmp`) and, of `hal`, on the two guaranteed wipes only,
//! `hal::mem::explicit_bzero` and `hal::mem::explicit_bzero_pod` (`cargo xtask hal-check`, rule
//! C1). It holds no `unsafe` and says so (`forbid` below).

#![no_std]
#![forbid(unsafe_code)]

#[forbid(unsafe_code)]
pub mod aead;
#[forbid(unsafe_code)]
pub mod base;
#[forbid(unsafe_code)]
pub mod cipher;
#[forbid(unsafe_code)]
pub mod dh;
#[forbid(unsafe_code)]
pub mod hash;
#[forbid(unsafe_code)]
pub mod mac;

#[cfg(test)]
extern crate std;
/* </CODE> */

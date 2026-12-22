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
//! The kernel's part of `sys/crypto`: crypto(9) (`crypto`, `cryptodev`, `criov`), its software
//! driver (`cryptosoft`), the transform tables (`xform`, with `xform_ipcomp`, deflate over
//! `libz`) and `idgen` (the IDGEN32 generators, state and clock). The primitives (ciphers,
//! hashes, MACs, the AEAD and Curve25519) are the leaf crate `crypto` since N8.1 (decision 59),
//! which every file of the kernel names directly (`::crypto::hash::sha2::..`): nothing of it is
//! re-exported here.

pub mod criov;
#[allow(clippy::module_inception)] // crypto.c, the file, in the crypto directory
pub mod crypto;
pub mod cryptodev;
pub mod cryptosoft;
pub mod idgen;
pub mod xform;
pub mod xform_ipcomp;

/// `explicit_bzero(&x, sizeof(x))` for a context that is a plain value: overwrites it with its
/// default (all zero) and keeps the compiler from proving the store dead, so the secret it held
/// does not outlive the call. The byte buffers use `hal::mem::explicit_bzero`.
///
/// Best effort (`core::hint::black_box` promises nothing); scaffolding (docs/SCAFFOLDING.md):
/// kept only for `bsd`'s `if_wg`, `wg_noise` and `wg_cookie` until they move (N8.4b). The kernel and the `crypto` leaf crate wipe with
/// `hal::mem::explicit_bzero_pod` and `hal::mem::explicit_bzero`.
pub fn wipe<T: Default>(x: &mut T) {
    *x = T::default();
    core::hint::black_box(&*x);
}
/* </CODE> */

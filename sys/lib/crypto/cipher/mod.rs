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
//! Group `cipher` of `crypto`: the block and stream ciphers, their key schedules and tables.

#[forbid(unsafe_code)]
pub mod aes;
#[cfg(any(test, feature = "testutil"))]
#[forbid(unsafe_code)]
pub mod aesctr_vectors;
#[cfg(any(test, feature = "testutil"))]
#[forbid(unsafe_code)]
pub mod aesxts_vectors;
#[forbid(unsafe_code)]
pub mod blf;
#[forbid(unsafe_code)]
pub mod cast;
#[forbid(unsafe_code)]
pub mod chacha_private;
#[forbid(unsafe_code)]
pub mod des_locl;
#[forbid(unsafe_code)]
pub mod ecb3_enc;
#[forbid(unsafe_code)]
pub mod ecb_enc;
#[forbid(unsafe_code)]
pub mod podd;
#[forbid(unsafe_code)]
pub mod rijndael;
#[forbid(unsafe_code)]
pub mod set_key;
#[forbid(unsafe_code)]
pub mod sk;
#[forbid(unsafe_code)]
pub mod spr;
/* </CODE> */

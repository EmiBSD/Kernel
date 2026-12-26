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
//! Group `base` of `sysdefs`: the basic types and the constants every header leans on.

#[forbid(unsafe_code)]
pub(crate) mod cabi;
#[forbid(unsafe_code)]
pub mod endian;
#[forbid(unsafe_code)]
pub mod errno;
#[forbid(unsafe_code)]
pub mod ioccom;
#[forbid(unsafe_code)]
pub mod kernel;
#[forbid(unsafe_code)]
pub mod limits;
#[forbid(unsafe_code)]
pub mod malloc;
#[forbid(unsafe_code)]
pub mod param;
#[forbid(unsafe_code)]
pub mod pod;
#[forbid(unsafe_code)]
pub mod pool;
#[cfg(test)]
#[allow(dead_code, unused_macros, unused_imports)]
pub(crate) mod reftest;
#[forbid(unsafe_code)]
pub mod syslimits;
#[forbid(unsafe_code)]
pub mod syslog;
#[forbid(unsafe_code)]
pub mod types;
#[forbid(unsafe_code)]
pub mod uuid;
/* </CODE> */

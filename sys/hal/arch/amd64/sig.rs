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
//! The signal frame on amd64: `hal::cpu::sig`'s, a panic that names its step until N10.4.12.
//! `sigreturn` is a security check (the cookie, the flags and the segments a program may set):
//! it lets nothing through meanwhile.

use crate::assert::hal_panic;
use crate::cpu::sig::{SigDelivery, SigreturnError};
use sysdefs::base::errno::Errno;
use sysdefs::sig::signal::Sigset;

/// `sendsig`.
pub(crate) fn sendsig(_d: &SigDelivery<'_>) -> Result<(), Errno> {
    hal_panic(format_args!("amd64 gap N10.4.12: sendsig"))
}

/// `sys_sigreturn`'s machine half.
pub(crate) fn sigreturn(_scp: usize, _cookie: u64) -> Result<Sigset, SigreturnError> {
    hal_panic(format_args!("amd64 gap N10.4.12: sigreturn"))
}
/* </CODE> */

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
 * Copyright (c) 1982, 1986, 1993, 1994
 *	The Regents of the University of California.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 *	@(#)uio.h	8.5 (Berkeley) 2/22/94
 */
/* </LICENSES> */

/* <CODE> */
//! `<sys/uio.h>`: `struct iovec`, one segment of a scatter/gather list, and the two enumerations
//! that say where a transfer's segments are and which way it goes.
//!
//! Upstream: sys/sys/uio.h @ 3ce1f3f79392
//! LZ: sys/sys/uio.rs@e8249449d905
//!
//! `struct uio` and `UIO_SMALLIOV`, which the header keeps for the kernel, are
//! `kernel::file::uio`'s, with `uiomove(9)`.
//!
//! ## Redesign
//! - N9.0.10b: moved from `kernel::file::uio` into `sysdefs` (decision 54), values and layout
//!   unchanged. An [`Iovec`] is data that names memory: the kernel fills some with addresses of
//!   its own (`UIO_SYSSPACE`), so it is not `AbiPod` (nothing copies one out by mistake), and
//!   [`Iovec::from_bytes`] is how one comes in.
//! - `c_abi!` binds every public item to its C name, and `crate::check` holds its value or
//!   layout to the header's in every build.

use core::ffi::c_void;
use core::ptr;

crate::c_abi! {
    after "sys/types.h";
    struct iovec = Iovec;
    enum uio_rw = UioRw;
    enum uio_seg = UioSeg;
    rust Iovec::SIZE;
}

/// `UIO_MAXIOV`: deprecated, use `IOV_MAX` instead.
pub const UIO_MAXIOV: usize = 1024;

/// `struct iovec`: one segment of a scatter/gather list.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Iovec {
    /// `iov_base`: base address (a user address under `UIO_USERSPACE`).
    pub iov_base: *mut c_void,
    /// `iov_len`: length.
    pub iov_len: usize,
}

impl Iovec {
    /// The structure's size in user space.
    pub const SIZE: usize = size_of::<Iovec>();

    /// An empty iovec.
    #[inline]
    pub const fn new() -> Self {
        Self {
            iov_base: ptr::null_mut(),
            iov_len: 0,
        }
    }

    /// The iovec read from its user-space bytes (`copyin`).
    #[inline]
    pub fn from_bytes(b: &[u8; Self::SIZE]) -> Self {
        let mut base = [0u8; size_of::<usize>()];
        let mut len = [0u8; size_of::<usize>()];
        base.copy_from_slice(&b[..size_of::<usize>()]);
        len.copy_from_slice(&b[size_of::<usize>()..]);
        Self {
            iov_base: ptr::without_provenance_mut(usize::from_ne_bytes(base)),
            iov_len: usize::from_ne_bytes(len),
        }
    }
}

impl Default for Iovec {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// `enum uio_rw`: the direction of a transfer.
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(non_camel_case_types, clippy::upper_case_acronyms)] // OpenBSD names, verbatim
pub enum UioRw {
    /// `UIO_READ`: from the kernel buffer to the iovecs.
    UIO_READ,
    /// `UIO_WRITE`: from the iovecs to the kernel buffer.
    UIO_WRITE,
}

/// `enum uio_seg`: segment flag values.
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(non_camel_case_types, clippy::upper_case_acronyms)] // OpenBSD names, verbatim
pub enum UioSeg {
    /// `UIO_USERSPACE`: from user data space.
    UIO_USERSPACE,
    /// `UIO_SYSSPACE`: from system space.
    UIO_SYSSPACE,
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    /// The sixteen bytes `readv(2)` copies in: the address, then the length.
    #[test]
    fn an_iovec_is_read_from_its_two_words() {
        let mut b = [0u8; Iovec::SIZE];
        b[..8].copy_from_slice(&0x7f00_1234_5678usize.to_ne_bytes());
        b[8..].copy_from_slice(&usize::MAX.to_ne_bytes());
        let v = Iovec::from_bytes(&b);
        assert_eq!(
            (v.iov_base.addr(), v.iov_len),
            (0x7f00_1234_5678, usize::MAX)
        );
        let v = Iovec::default();
        assert!(v.iov_base.is_null() && v.iov_len == 0);
    }
}
/* </TESTS> */

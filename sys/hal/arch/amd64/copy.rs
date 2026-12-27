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
//! amd64's copies to and from user memory (`copy.S`), whose faults come back as `EFAULT`.
//!
//! ## Deviations
//! - The contract alone (N10.4.1): every copy is a panic that names its step, N10.4.3, where
//!   the kernel's page fault recovers them. Before it `hal::user` answered `EFAULT` for amd64,
//!   which its caller could take for the user's mistake.

use crate::assert::hal_panic;
use crate::user::RawCopy;
use sysdefs::base::errno::Errno;

/// The copy nobody recovers yet.
fn gap(what: &str) -> ! {
    hal_panic(format_args!("amd64 gap N10.4.3: {what}"))
}

/// `copyin`.
pub(crate) fn copyin(_uaddr: usize, _kbuf: &mut [u8]) -> Result<(), Errno> {
    gap("copyin")
}

/// `copyin32`.
pub(crate) fn copyin32(_uaddr: usize) -> Result<u32, Errno> {
    gap("copyin32")
}

/// `copyout`.
pub(crate) fn copyout(_kbuf: &[u8], _uaddr: usize) -> Result<(), Errno> {
    gap("copyout")
}

/// `copyinstr`.
pub(crate) fn copyinstr(_uaddr: usize, _kbuf: &mut [u8]) -> Result<usize, Errno> {
    gap("copyinstr")
}

/// `copyoutstr`.
pub(crate) fn copyoutstr(_kbuf: &[u8], _uaddr: usize) -> Result<usize, Errno> {
    gap("copyoutstr")
}

/// `kcopy(kaddr, kbuf, len)`.
///
/// # Safety
///
/// `[kaddr, kaddr + kbuf.len())` holds no Rust object that anything writes during the copy.
pub(crate) unsafe fn kcopy_in(_kaddr: usize, _kbuf: &mut [u8]) -> Result<(), Errno> {
    gap("kcopy")
}

/// `kcopy(kbuf, kaddr, len)`.
///
/// # Safety
///
/// `[kaddr, kaddr + kbuf.len())` holds no Rust object that anything references during the copy.
pub(crate) unsafe fn kcopy_out(_kbuf: &[u8], _kaddr: usize) -> Result<(), Errno> {
    gap("kcopy")
}

/// The routine `kind` names over two addresses.
///
/// # Safety
///
/// Each kernel side is `len` bytes that hold no Rust object anything references during the copy.
pub(crate) unsafe fn copy_raw(
    _kind: RawCopy,
    _src: usize,
    _dst: usize,
    _len: usize,
) -> Result<(), Errno> {
    gap("a window's copy")
}
/* </CODE> */

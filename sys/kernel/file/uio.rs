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

/*
 * Copyright (c) 1996 Theo de Raadt
 * Copyright (c) 1982, 1986, 1989, 1993
 *	The Regents of the University of California.  All rights reserved.
 * (c) UNIX System Laboratories, Inc.
 * All or some portions of this file are derived from material licensed
 * to the University of California by American Telephone and Telegraph
 * Co. or Unix System Laboratories, Inc. and are reproduced herein with
 * the permission of UNIX System Laboratories, Inc.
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
 *	@(#)sys_generic.c	8.5 (Berkeley) 1/21/94
 */

/*
 * Copyright (c) 1982, 1986, 1991, 1993
 *	The Regents of the University of California.  All rights reserved.
 * (c) UNIX System Laboratories, Inc.
 * All or some portions of this file are derived from material licensed
 * to the University of California by American Telephone and Telegraph
 * Co. or Unix System Laboratories, Inc. and are reproduced herein with
 * the permission of UNIX System Laboratories, Inc.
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
 *	@(#)kern_subr.c	8.3 (Berkeley) 1/21/94
 */
/* </LICENSES> */

/* <CODE> */
//! `<sys/uio.h>`: scatter/gather I/O descriptions (`struct iovec`, `enum uio_rw`,
//! `enum uio_seg`, the kernel's `struct uio`), and `sys_generic.c`'s `iovec_copyin`, which
//! reads a user's iovec array for `readv(2)`, `writev(2)`, `preadv(2)` and `pwritev(2)`.
//!
//! Upstream: sys/sys/uio.h @ 3ce1f3f79392
//! Upstream: sys/kern/sys_generic.c @ 3ce1f3f79392
//! Upstream: sys/kern/kern_subr.c @ 3ce1f3f79392
//! LZ: sys/sys/uio.rs@3c62ede68802
//! LZ: sys/kern/sys_generic.rs@3c62ede68802
//! LZ: sys/kern/kern_subr.rs@3c62ede68802
//!
//! A [`Uio`] describes a transfer in progress: the iovecs not yet consumed, the file offset,
//! the bytes left, whose address space the iovecs name ([`UioSeg`]) and which way the bytes
//! flow ([`UioRw`]). The thread it is done for is the kernel's [`Thread`], generic over the
//! glue that carries `bsd`'s members ([`ProcGlue`]); `bsd` names the one instance it uses by
//! an alias (`sys/sys/uio.rs`), so its users write `Uio` as before. [`UioMove`] is the copy
//! the kernel's objects (a pipe, `uvm_io`'s window) ask of a uio: [`uiomove`]`(9)`,
//! which is here, with [`ureadc`], since N9.7. A `UIO_SYSSPACE` uio's iovecs are kernel
//! addresses that its builder vouches for (`hal::user::KcopyToken`'s contract).
//!
//! [`iovec_copyin`] copies `iovcnt` iovecs from userland into an [`IovBuf`]: the eight the
//! caller keeps on its stack, or a `malloc(M_IOV)` array past them (at most `IOV_MAX`), and
//! returns them with their total length, each length and the total bounded by `SSIZE_MAX`
//! (a read or write returns an `ssize_t`).
//!
//! ## Deviations
//! - `uio_iov`/`uio_iovcnt` are one mutable slice of iovecs: advancing to the next iovec
//!   (`uio->uio_iov++; uio->uio_iovcnt--`) shortens the slice, and [`Uio::uio_iovcnt`] is
//!   its length.
//! - `uio_procp` is `Option<&Thread>` (the C's NULL is `None`).
//! - [`Iovec::from_bytes`] is the reading of one user `struct iovec`; the structure is two
//!   words without padding, its `iov_base` an address word held and never followed here.
//! - `iovec_copyin`'s `mallocarray(M_WAITOK)` cannot fail in the C; here it is `ENOMEM` when
//!   `malloc(9)` answers nothing (LZ's, kept: before the allocator is registered).
//! - The userland prototypes (`readv`, `preadv`, ...) are not kernel material; `dofilereadv` and
//!   `dofilewritev` are with the read and write paths.
//! - [`ureadc`]'s store to a `UIO_SYSSPACE` iovec is a one-byte `kcopy` (the C's `*(char *)
//!   iov->iov_base = c`): an address that is not mapped is `EFAULT` where the C's store panics.
//! - `PMAP_CHECK_COPYIN` (the `check_copyin` wrappers of `copyin`) is not configured.
//! - The offset of a transfer that passes the greatest `off_t` wraps, as the C's does, in
//!   every profile (a checked sum would panic in the dev one: the offset is `pread(2)`'s).
//! - A resid that the iovecs do not cover is `panic(9)` in [`uiomove`]; the C reads the iovec
//!   past the last.
//!
//! ## Redesign
//! - LZ's `sys/sys/uio.rs` named `bsd`'s `Proc` in `uio_procp`; the types are the kernel's
//!   now, `Uio<'a, G>` generic over the glue, and `bsd`'s `sys/sys/uio.rs` re-exports them
//!   with `type Uio<'a> = kernel::file::uio::Uio<'a, BsdProcGlue>`, so its 98 users (the 5 frozen
//!   amd64 files among them, decision 44) keep their paths, struct literals and fields.
//! - LZ's `iovec_copyin(uiov, aiov, iovcnt)` returned the caller's stack array or a raw
//!   `malloc(M_IOV)` array as a slice, which an `unsafe fn iovec_free` gave back on every
//!   path that got one (`readv`, `writev`, `preadv`, `pwritev`, and its own error paths). The
//!   array is an [`IovBuf`] now: the caller's eight iovecs and, past them, an owned
//!   `MArray<Iovec>`, freed when the buffer goes out of scope, so no path can leak it or free
//!   it twice and `iovec_free` has nothing left to do.
//! - The user array is copied in chunks of `UIO_SMALLIOV` iovecs (the C copies it in one
//!   `copyin`, LZ one iovec at a time) and only then checked, as in the C: an array that
//!   faults part-way is `EFAULT` even when an earlier length was too long (LZ checked each
//!   iovec as it copied it and answered `EINVAL` there).
//! - `UioMove`, declared by `kernel::file::pipe` at N2.6, lives here with the type it moves bytes
//!   through; `kernel::file::pipe` re-exports it.
//! - N4.7a: [`Uio::kernel_write`], a `UIO_SYSSPACE` write out of borrowed kernel bytes (the
//!   C's `aiov.iov_base = buf` over a kernel buffer, `dosendsyslog`'s): the uio borrows the
//!   bytes, so the address its iovec carries outlives every `uiomove` through it.
//! - N4.7b: [`UioMove::set_resid`], the terminal's adjustment of `uio_resid` (the bridge's
//!   fifth member).
//! - N5.9t1: [`uiomove_window`], `uiomove(9)`'s walk for a kernel window no slice may be made
//!   of (tmpfs's `uiomove((void *)va + pgoff, sz, uio)` over its aobj's `kernel_map` range,
//!   `kernel::vm::km::ObjectWindow`; LZ: an `unsafe` slice over the range into `bsd`'s
//!   `uiomove`): each iovec chunk copies straight between the window and the iovec
//!   (`hal::user::ForeignWindow`'s raw legs: `copyout`/`copyin` for a user iovec, `kcopy` for
//!   a kernel one, the latter with `hal`'s `WindowKcopyToken`, which this module takes at boot
//!   and lends to no one: review 1's B2), one copy per byte as the C's, never a bounce;
//!   `vm::io`'s `PT_IO` write (its deviation) is the second user named.
//! - N9.7: `kern_subr.c`'s `uiomove` and `ureadc` came from `bsd`. [`uiomove`] moves a mutable
//!   slice both ways, and [`uiomove_out`] is the read out of bytes someone else may be
//!   reading (a socket's shared cluster, a symbolic link's block; N5.9t2's `uiomove_user_out`,
//!   which refused a kernel uio, with the kernel leg it lacked). They and [`uiomove_window`]
//!   are three legs over one walk (`uiomove_walk`); LZ's `uiomove` and `bsd`'s `uiomove_out` each
//!   had the walk again. `hal`'s one `KcopyToken` is this module's, in a private static that
//!   nothing reads but the kernel leg (decision 74, D3): no function here takes an
//!   address. [`ureadc`] takes the character as the byte it stores (LZ: the C's `int`), and its
//!   kernel store, an `unsafe` write through the iovec's raw pointer in LZ, is the token's copy.
//! - N6.7b3: [`Uio::kernel_readv`] and [`Uio::kernel_writev`], the one `UIO_SYSSPACE` uio over
//!   several kernel buffers the nfs server hands `VOP_READ` and `VOP_WRITE` (the C's iovec
//!   array over a reply's or a request's mbufs, `nfsrv_read`, `nfsrv_write`): the uio borrows
//!   every buffer, as [`Uio::kernel_read`] borrows its one, so each address it carries names
//!   bytes that exist (and, for a read, that nothing else reaches) for as long as it lives.
//! - N8.8a: a [`Uio`] is itself a [`UioMove`] (the copy through `FileGlue::uiomove`, which is
//!   [`uiomove`] but in the tests, whose glues make it fail), so a driver's read or write entry of the device switch's role
//!   (`kernel::dev::conf::CharDevice`) hands its uio straight to the kernel's driver, which
//!   moves bytes through `dyn UioMove`. `nonblock` is `false`: a device entry reads `IO_NDELAY` from
//!   its `ioflag`, never the file's flags.

use core::ffi::c_void;
use core::ptr;

use hal::mem::malloc::{M_WAITOK, MArray};
use hal::sync::once::OnceStatic;
use hal::user::{ForeignWindow, KcopyToken, UserPtr, WindowKcopyToken};
use sysdefs::base::errno::Errno;
use sysdefs::base::limits::SSIZE_MAX;
use sysdefs::base::syslimits::IOV_MAX;
use sysdefs::base::types::Off;

use crate::proc::{ProcGlue, Thread};

/// `UIO_SMALLIOV`: 8 on stack, else malloc.
pub const UIO_SMALLIOV: usize = 8;

/// `UIO_MAXIOV`: deprecated, use `IOV_MAX` instead.
pub const UIO_MAXIOV: usize = 1024;

/// `M_IOV`: the malloc type of large iovec arrays.
pub use sysdefs::base::malloc::M_IOV;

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
    pub const fn new() -> Self {
        Self {
            iov_base: ptr::null_mut(),
            iov_len: 0,
        }
    }

    /// The iovec read from its user-space bytes (`copyin`).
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

/// `struct uio`: a scatter/gather transfer in progress, for a thread of the glue `G`.
///
/// A `UIO_SYSSPACE` uio's iovecs are kernel buffers: whoever builds one vouches for them, as
/// in C (`uiomove` copies with `kcopy`, which catches a fault but not a wrong address).
pub struct Uio<'a, G: ProcGlue> {
    /// `uio_iov`/`uio_iovcnt`: the iovecs not yet consumed.
    pub uio_iov: &'a mut [Iovec],
    /// `uio_offset`: offset into file this uio corresponds to.
    pub uio_offset: Off,
    /// `uio_resid`: residual i/o count.
    pub uio_resid: usize,
    /// `uio_segflg`: see [`UioSeg`].
    pub uio_segflg: UioSeg,
    /// `uio_rw`: see [`UioRw`].
    pub uio_rw: UioRw,
    /// `uio_procp`: associated thread or NULL.
    pub uio_procp: Option<&'a Thread<G>>,
}

impl<G: ProcGlue> Uio<'_, G> {
    /// `uio_iovcnt`: number of iovecs left in the array.
    pub fn uio_iovcnt(&self) -> usize {
        self.uio_iov.len()
    }

    /// `uio->uio_iov++; uio->uio_iovcnt--`: steps past the first iovec, which there is.
    pub(crate) fn next_iov(&mut self) {
        let iovs = core::mem::take(&mut self.uio_iov);
        self.uio_iov = &mut iovs[1..];
    }

    /// `cnt` bytes of the first iovec were moved, which it had: the iovec, `uio_resid` and
    /// `uio_offset` advance, the last by the C's sum, which wraps past the greatest offset.
    fn advance(&mut self, cnt: usize) {
        let iov = &mut self.uio_iov[0];
        iov.iov_base = iov.iov_base.wrapping_byte_add(cnt);
        iov.iov_len -= cnt;
        self.uio_resid -= cnt;
        self.uio_offset = self.uio_offset.wrapping_add(cnt as Off);
    }

    /// Whether the copy that has just failed backed out of a wait (`fs::vnops::CopyBackout`):
    /// its caller makes the transfer again, so a write leaves no byte that nobody wrote.
    pub fn backed_out(&self) -> bool {
        self.uio_procp.is_some_and(Thread::copy_backed_out)
    }
}

impl<'a, G: ProcGlue> Uio<'a, G> {
    /// A `UIO_SYSSPACE` write out of the kernel bytes `buf` (`aiov.iov_base = buf; auio.uio_segflg
    /// = UIO_SYSSPACE; auio.uio_rw = UIO_WRITE`: `dosendsyslog`'s stashed message, its `"\r\n"`),
    /// its one iovec in `iov`, offset 0, all of `buf` to move. The uio borrows `buf` for as long
    /// as it lives, so the address the iovec carries names bytes that exist for every
    /// `uiomove` made through it; a write only reads them (`uiomove` copies out of a
    /// `UIO_WRITE` uio's iovecs), so a shared borrow is all it needs. The kernel's one way to
    /// build a `UIO_SYSSPACE` uio.
    pub fn kernel_write(
        iov: &'a mut [Iovec; 1],
        buf: &'a [u8],
        procp: Option<&'a Thread<G>>,
    ) -> Self {
        iov[0] = Iovec {
            iov_base: buf.as_ptr().cast_mut().cast::<c_void>(),
            iov_len: buf.len(),
        };
        Self {
            uio_iov: iov,
            uio_offset: 0,
            uio_resid: buf.len(),
            uio_segflg: UioSeg::UIO_SYSSPACE,
            uio_rw: UioRw::UIO_WRITE,
            uio_procp: procp,
        }
    }
}

impl<'a, G: ProcGlue> Uio<'a, G> {
    /// A `UIO_SYSSPACE` read into the kernel bytes `buf` (`aiov.iov_base = buf; auio.uio_segflg
    /// = UIO_SYSSPACE; auio.uio_rw = UIO_READ`: the vnode pager's `VOP_READ` of a page), its
    /// one iovec in `iov`, offset 0, all of `buf` to fill. The uio borrows `buf` mutably for as
    /// long as it lives, so the address the iovec carries names bytes that exist, and that
    /// nothing else reaches, for every `uiomove` made through it. With [`Uio::kernel_readv`],
    /// the kernel's ways to build a reading `UIO_SYSSPACE` uio.
    pub fn kernel_read(
        iov: &'a mut [Iovec; 1],
        buf: &'a mut [u8],
        procp: Option<&'a Thread<G>>,
    ) -> Self {
        iov[0] = Iovec {
            iov_base: buf.as_mut_ptr().cast::<c_void>(),
            iov_len: buf.len(),
        };
        Self {
            uio_iov: iov,
            uio_offset: 0,
            uio_resid: buf.len(),
            uio_segflg: UioSeg::UIO_SYSSPACE,
            uio_rw: UioRw::UIO_READ,
            uio_procp: procp,
        }
    }

    /// A `UIO_SYSSPACE` read into several kernel buffers, in order, one iovec each in `iov`
    /// (the nfs server's `VOP_READ` into a reply's data mbufs, `nfsrv_read`): offset 0, every
    /// byte of `bufs` to fill. `iov` holds at least as many iovecs as `bufs` yields
    /// (`panic(9)` otherwise, the caller's count gone wrong); the uio takes the first ones.
    /// Each buffer is borrowed mutably for as long as the uio lives, as
    /// [`Uio::kernel_read`]'s one, so every address the iovecs carry names bytes that exist,
    /// and that nothing else reaches, for every `uiomove` made through it.
    pub fn kernel_readv(
        iov: &'a mut [Iovec],
        bufs: impl IntoIterator<Item = &'a mut [u8]>,
        procp: Option<&'a Thread<G>>,
    ) -> Self {
        let (n, resid) = fill_iovecs(
            iov,
            bufs.into_iter()
                .map(|b| (b.as_mut_ptr().cast::<c_void>(), b.len())),
        );
        Self {
            uio_iov: &mut iov[..n],
            uio_offset: 0,
            uio_resid: resid,
            uio_segflg: UioSeg::UIO_SYSSPACE,
            uio_rw: UioRw::UIO_READ,
            uio_procp: procp,
        }
    }

    /// A `UIO_SYSSPACE` write out of several kernel buffers, in order, one iovec each in
    /// `iov` (the nfs server's `VOP_WRITE` out of a request's mbufs, `nfsrv_write`): offset 0,
    /// every byte of `bufs` to move. As [`Uio::kernel_readv`], `iov` has room for them all and
    /// the uio borrows every buffer for as long as it lives; a write only reads them, so shared
    /// borrows are all it needs ([`Uio::kernel_write`]'s argument).
    pub fn kernel_writev(
        iov: &'a mut [Iovec],
        bufs: impl IntoIterator<Item = &'a [u8]>,
        procp: Option<&'a Thread<G>>,
    ) -> Self {
        let (n, resid) = fill_iovecs(
            iov,
            bufs.into_iter()
                .map(|b| (b.as_ptr().cast_mut().cast::<c_void>(), b.len())),
        );
        Self {
            uio_iov: &mut iov[..n],
            uio_offset: 0,
            uio_resid: resid,
            uio_segflg: UioSeg::UIO_SYSSPACE,
            uio_rw: UioRw::UIO_WRITE,
            uio_procp: procp,
        }
    }
}

/// The iovecs of [`Uio::kernel_readv`] and [`Uio::kernel_writev`]: one per `(address,
/// length)` of `bufs`, from `iov[0]` on; the count and the bytes they cover.
fn fill_iovecs(
    iov: &mut [Iovec],
    bufs: impl Iterator<Item = (*mut c_void, usize)>,
) -> (usize, usize) {
    let mut n = 0;
    let mut resid = 0usize;
    for (base, len) in bufs {
        let Some(slot) = iov.get_mut(n) else {
            crate::assert::kpanic(format_args!("kernel uio: more than {n} buffers"));
        };
        *slot = Iovec {
            iov_base: base,
            iov_len: len,
        };
        resid += len;
        n += 1;
    }
    (n, resid)
}

/// Where [`iovec_copyin`] puts a user's iovecs: the `UIO_SMALLIOV` the caller keeps on its
/// stack (the C's `aiov[UIO_SMALLIOV]`), or, past them, a `malloc(M_IOV)` array this buffer
/// owns and frees when it goes out of scope (the C's `iovec_free`).
pub struct IovBuf {
    small: [Iovec; UIO_SMALLIOV],
    big: Option<MArray<Iovec>>,
}

impl IovBuf {
    /// An empty buffer (nothing allocated until `iovec_copyin` needs it).
    pub const fn new() -> Self {
        Self {
            small: [Iovec::new(); UIO_SMALLIOV],
            big: None,
        }
    }

    /// Room for `n` iovecs: the array this buffer made before when it holds them, else the
    /// stack part when they fit, else a new `mallocarray(n, M_IOV)` array (the one made
    /// before freed first): the C's `iov = aiov` or `mallocarray`, and `sendmmsg(2)`'s and
    /// `recvmmsg(2)`'s growth of the one array they keep across their messages. `ENOMEM` when
    /// the array cannot be had.
    fn room(&mut self, n: usize) -> Result<&mut [Iovec], Errno> {
        let have = self.big.as_ref().map_or(0, |b| b.len());
        if have < n && (have > 0 || n > UIO_SMALLIOV) {
            self.big = None;
            let Some(array) = MArray::new(M_IOV, M_WAITOK, n, |_| Iovec::new()) else {
                return Err(Errno::ENOMEM);
            };
            self.big = Some(array);
        }
        // No array: none was needed, so the `n` fit in the stack part.
        Ok(match self.big.as_mut() {
            Some(b) => &mut b[..n],
            None => &mut self.small[..n],
        })
    }

    /// Room for a copy of `iov`, which it holds: a write that may have to be made again gives
    /// each round its own (`kernel::fs::vnops::vn_write`). `ENOMEM` as [`IovBuf::room`].
    pub fn copy_of(&mut self, iov: &[Iovec]) -> Result<&mut [Iovec], Errno> {
        let copy = self.room(iov.len())?;
        copy.copy_from_slice(iov);
        Ok(copy)
    }

    /// `copyin(uiov, iov, n * sizeof(struct iovec))` of the `n` iovecs at `uiov` into
    /// [`IovBuf::room`] (none copied for `n` = 0): `sendmsg(2)`'s and `recvmsg(2)`'s copy of a
    /// message's array, which checks neither the count (the caller's `IOV_MAX`) nor the
    /// lengths (`sendit`'s and `recvit`'s, after their descriptor's). `EFAULT` when the array
    /// is not user memory.
    pub fn copyin(&mut self, uiov: UserPtr<Iovec>, n: usize) -> Result<&mut [Iovec], Errno> {
        let iov = self.room(n)?;
        // The C's one copyin of the whole array, a chunk of user words at a time.
        let mut at = UserPtr::<[u8; Iovec::SIZE]>::new(uiov.addr());
        for chunk in iov.chunks_mut(UIO_SMALLIOV) {
            let mut words = [[0u8; Iovec::SIZE]; UIO_SMALLIOV];
            let words = &mut words[..chunk.len()];
            at.copyin_slice(words)?;
            for (slot, word) in chunk.iter_mut().zip(words.iter()) {
                *slot = Iovec::from_bytes(word);
            }
            at = at.checked_add(chunk.len()).ok_or(Errno::EFAULT)?;
        }
        Ok(iov)
    }
}

impl Default for IovBuf {
    fn default() -> Self {
        Self::new()
    }
}

/// The `uio` of a read or a write, as the kernel's objects move bytes through it: a [`Uio`],
/// or one with a file's `FNONBLOCK` beside it.
pub trait UioMove {
    /// `uio_resid`: the bytes still to move.
    fn resid(&self) -> usize;
    /// `uiomove(buf, buf.len(), uio)`: moves `buf` (at most `resid` bytes of it) in the
    /// uio's direction: out of `buf` for a read, into it for a write. It may fault and
    /// sleep, so the pipe calls it with its lock released.
    fn uiomove(&mut self, buf: &mut [u8]) -> Result<(), Errno>;
    /// `fp->f_flag & FNONBLOCK` of the file the I/O is on, read now: the pipe asks at every
    /// check, as the C reads `f_flag` each time round its loops (`fcntl(F_SETFL)` from
    /// another thread changes it while a reader or a writer sleeps).
    fn nonblock(&self) -> bool;
    /// `uio_rw == UIO_WRITE`: the bytes flow out of the uio (`uiomove` fills `buf`); a read
    /// moves them into it. `uvm_io` asks which way to copy through its window.
    fn is_write(&self) -> bool;
    /// `uio->uio_resid = resid`, the iovecs left as they are: `ttwrite`'s give-back of what it
    /// copied in but did not queue (`uio_resid += cc`, "the uio structure inconsistent ... it
    /// doesn't matter"), and its `uio_resid = 0` under `FLUSHO`.
    fn set_resid(&mut self, resid: usize);
}

/// A uio moves its own bytes: `uiomove(9)` through the glue (`FileGlue::uiomove`), for a
/// device's read or write entry that hands its uio to a driver written over [`UioMove`].
impl<G: ProcGlue> UioMove for Uio<'_, G> {
    fn resid(&self) -> usize {
        self.uio_resid
    }

    fn uiomove(&mut self, buf: &mut [u8]) -> Result<(), Errno> {
        <G::FileGlue as crate::file::FileGlue>::uiomove(buf, self)
    }

    /// A device entry reads `IO_NDELAY` from its `ioflag`, never the file's flags.
    fn nonblock(&self) -> bool {
        false
    }

    fn is_write(&self) -> bool {
        self.uio_rw == UioRw::UIO_WRITE
    }

    fn set_resid(&mut self, resid: usize) {
        self.uio_resid = resid;
    }
}

/// `iovec_copyin(uiov, &iov, aiov, iovcnt, &resid)`: the `iovcnt` iovecs at `uiov` in
/// userland, copied into `buf` (its stack part when they fit, else an array of their own),
/// and their total length. `EINVAL` for no iovec, more than `IOV_MAX`, or a length (or the
/// total) past `SSIZE_MAX`; `EFAULT` when the array is not user memory.
pub fn iovec_copyin(
    uiov: UserPtr<Iovec>,
    buf: &mut IovBuf,
    iovcnt: u32,
) -> Result<(&mut [Iovec], usize), Errno> {
    let n = iovcnt as usize;
    if n > IOV_MAX || n == 0 {
        return Err(Errno::EINVAL);
    }
    let iov = buf.copyin(uiov, n)?;
    let resid = iovec_resid(iov)?;
    Ok((iov, resid))
}

/// The total length of the iovecs `iov`, `EINVAL` for a length or a total past `SSIZE_MAX`:
/// a read or a write returns an `ssize_t` (-1 on error), so neither may pass it
/// (`iovec_copyin`'s, `sendit`'s and `recvit`'s "Don't allow sum > SSIZE_MAX"). The sum
/// cannot wrap, since `SSIZE_MAX * 2 < SIZE_MAX`.
pub fn iovec_resid(iov: &[Iovec]) -> Result<usize, Errno> {
    let max = SSIZE_MAX.unsigned_abs();
    let mut resid: usize = 0;
    for v in iov {
        if v.iov_len > max {
            return Err(Errno::EINVAL);
        }
        resid += v.iov_len;
        if resid > max {
            return Err(Errno::EINVAL);
        }
    }
    Ok(resid)
}

/// `hal`'s one `KcopyToken`, the `UIO_SYSSPACE` legs' of [`uiomove`], [`uiomove_out`] and
/// [`ureadc`] (decision 74, D3): taken at boot by [`kcopy_take`], private to this module, never
/// lent.
static KCOPY: OnceStatic<&'static KcopyToken> = OnceStatic::new();

/// Takes `hal`'s one `KcopyToken` for this module: the boot calls it first of the tokens
/// (`kernel::base::init::register_early`, before any user process runs, so no other module of any crate can
/// take it), the host tests' doubles in `testutil::install`; another call keeps what is held.
/// `panic(9)` when the token is gone and was not stored here: someone else took it.
pub fn kcopy_take() {
    if KCOPY.get().is_some() {
        return;
    }
    match KcopyToken::take() {
        Some(t) => {
            let _ = KCOPY.set(t);
        }
        None => crate::assert::kpanic(format_args!(
            "kcopy_take: the kcopy token was taken by another"
        )),
    }
}

/// The token [`kcopy_take`] stored; `panic(9)` when the boot did not take it (a `UIO_SYSSPACE`
/// uio before the boot took it, which nothing makes).
fn kcopy() -> &'static KcopyToken {
    match KCOPY.get() {
        Some(t) => t,
        None => crate::assert::kpanic(format_args!(
            "uiomove: the kcopy token was not taken at boot"
        )),
    }
}

/// `hal`'s one `WindowKcopyToken`, the window leg's `UIO_SYSSPACE` copies' (review 1's B2):
/// taken at boot by [`window_kcopy_take`], private to this module, never lent.
static WINDOW_KCOPY: OnceStatic<&'static WindowKcopyToken> = OnceStatic::new();

/// Takes `hal`'s one `WindowKcopyToken` for [`uiomove_window`]'s kernel iovecs: the boot
/// calls it in `kernel::base::init::register_early` after `kcopy_take` (before any user process runs,
/// so no other module of any crate can take it first), the host tests' doubles in
/// `testutil::install`; another call keeps what is held. `panic(9)` when the token is gone
/// and was not stored here: someone else took it.
pub fn window_kcopy_take() {
    if WINDOW_KCOPY.get().is_some() {
        return;
    }
    match WindowKcopyToken::take() {
        Some(t) => {
            let _ = WINDOW_KCOPY.set(t);
        }
        None => crate::assert::kpanic(format_args!(
            "window_kcopy_take: the window kcopy token was taken by another"
        )),
    }
}

/// The token [`window_kcopy_take`] stored; `panic(9)` when the boot did not take it (a
/// `UIO_SYSSPACE` uio through a window before `register_early`, which nothing does).
fn window_kcopy() -> &'static WindowKcopyToken {
    match WINDOW_KCOPY.get() {
        Some(t) => t,
        None => crate::assert::kpanic(format_args!(
            "uiomove_window: the window kcopy token was not taken at boot"
        )),
    }
}

/// `uiomove((void *)va + off, len, uio)` where `va` is a kernel window onto pages no slice may
/// be made of (tmpfs's aobj mapped in `kernel_map`, `kernel::vm::km::ObjectWindow`): moves
/// `len` bytes (at most `uio_resid`) between the window's bytes from `off` and the iovecs of
/// `uio`, in the direction `uio_rw` says (`UIO_READ`: to the iovecs), advancing the iovecs,
/// `uio_resid` and `uio_offset`, as `uiomove(9)` (`kern_subr.c`) does: empty iovecs skipped,
/// `sched_pause(preempt)` before each user leg, one copy per byte straight between the window
/// and the iovec (`copyout`/`copyin` for `UIO_USERSPACE`, `kcopy` for `UIO_SYSSPACE`), the
/// first error returned with that iovec untouched. A `UIO_SYSSPACE` iovec names a kernel
/// buffer its builder vouches for ([`Uio`]'s contract, the one [`uiomove`] relies on);
/// its leg goes through the window's `kcopy_to`/`kcopy_from` with this module's
/// `WindowKcopyToken`, so no other code holding a window can copy onto a kernel address. A
/// range past the window's end panics (`ForeignWindow`'s bound).
pub fn uiomove_window<G: ProcGlue>(
    w: &ForeignWindow<'_>,
    off: usize,
    len: usize,
    uio: &mut Uio<'_, G>,
) -> Result<(), Errno> {
    let (seg, rw) = (uio.uio_segflg, uio.uio_rw);
    uiomove_walk(len, uio, |done, iov, cnt| {
        let at = off + done;
        match (seg, rw) {
            (UioSeg::UIO_USERSPACE, UioRw::UIO_READ) => w.copyout_at(at, iov.iov_base.addr(), cnt),
            (UioSeg::UIO_USERSPACE, UioRw::UIO_WRITE) => w.copyin_at(at, iov.iov_base.addr(), cnt),
            (UioSeg::UIO_SYSSPACE, UioRw::UIO_READ) => {
                w.kcopy_to(window_kcopy(), at, iov.iov_base.expose_provenance(), cnt)
            }
            (UioSeg::UIO_SYSSPACE, UioRw::UIO_WRITE) => {
                w.kcopy_from(window_kcopy(), at, iov.iov_base.expose_provenance(), cnt)
            }
        }
    })
}

/// `uiomove(buf, buf.len(), uio)` (`kern_subr.c`): moves `buf` (at most `uio_resid` bytes of
/// it) between the kernel and the iovecs of `uio`, in the direction `uio_rw` says (`UIO_READ`:
/// out of `buf`), advancing the iovecs, `uio_resid` and `uio_offset`; empty iovecs are skipped
/// and `sched_pause(preempt)` comes before each user leg. The first error is returned with
/// that iovec untouched and what was moved before it counted. A `UIO_SYSSPACE` iovec is a
/// kernel buffer of at least its length that the uio's builder vouches for ([`Uio`]'s contract):
/// the ones the kernel makes borrow it ([`Uio::kernel_read`] and its kin).
pub fn uiomove<G: ProcGlue>(buf: &mut [u8], uio: &mut Uio<'_, G>) -> Result<(), Errno> {
    let (seg, rw) = (uio.uio_segflg, uio.uio_rw);
    uiomove_walk(buf.len(), uio, |done, iov, cnt| {
        let buf = &mut buf[done..done + cnt];
        match (rw, seg) {
            (UioRw::UIO_READ, _) => leg_out(seg, iov, buf),
            (UioRw::UIO_WRITE, UioSeg::UIO_USERSPACE) => {
                UserPtr::<u8>::new(iov.iov_base.addr()).copyin_slice(buf)
            }
            (UioRw::UIO_WRITE, UioSeg::UIO_SYSSPACE) => {
                kcopy().kcopy_in(iov.iov_base.expose_provenance(), buf)
            }
        }
    })
}

/// [`uiomove`] of a read out of `buf`, bytes that others may be reading and no one writes
/// meanwhile (a socket's receive buffer, whose clusters may be shared; a symbolic link's block).
/// A uio that writes, which would copy into `buf`, is `panic(9)`.
pub fn uiomove_out<G: ProcGlue>(buf: &[u8], uio: &mut Uio<'_, G>) -> Result<(), Errno> {
    if uio.uio_rw != UioRw::UIO_READ {
        crate::assert::kpanic(format_args!("uiomove_out: not a read"));
    }
    let seg = uio.uio_segflg;
    uiomove_walk(buf.len(), uio, |done, iov, cnt| {
        leg_out(seg, iov, &buf[done..done + cnt])
    })
}

/// `src` to the start of `iov`, which has room for it: `copyout`, or `kcopy` for a kernel uio.
fn leg_out(seg: UioSeg, iov: &Iovec, src: &[u8]) -> Result<(), Errno> {
    match seg {
        UioSeg::UIO_USERSPACE => UserPtr::<u8>::new(iov.iov_base.addr()).copyout_slice(src),
        UioSeg::UIO_SYSSPACE => kcopy().kcopy_out(src, iov.iov_base.expose_provenance()),
    }
}

/// `ureadc(c, uio)` (`kern_subr.c`): gives the reader its next character; `EFAULT` when it
/// cannot be stored. With no room left (`uio_resid` 0, or no iovec), `panic(9)` under
/// `diagnostic` and `EINVAL` otherwise.
pub fn ureadc<G: ProcGlue>(c: u8, uio: &mut Uio<'_, G>) -> Result<(), Errno> {
    if uio.uio_resid == 0 {
        #[cfg(feature = "diagnostic")]
        crate::assert::kpanic(format_args!("ureadc: zero resid"));
        #[cfg(not(feature = "diagnostic"))]
        return Err(Errno::EINVAL);
    }
    let iov = loop {
        match uio.uio_iov.first() {
            None => {
                #[cfg(feature = "diagnostic")]
                crate::assert::kpanic(format_args!("ureadc: non-positive iovcnt"));
                #[cfg(not(feature = "diagnostic"))]
                return Err(Errno::EINVAL);
            }
            Some(iov) if iov.iov_len == 0 => uio.next_iov(),
            Some(iov) => break iov,
        }
    };
    leg_out(uio.uio_segflg, iov, &[c]).map_err(|_| Errno::EFAULT)?;
    uio.advance(1);
    Ok(())
}

/// `uiomove(9)`'s walk (`kern_subr.c`), the one body of [`uiomove`], [`uiomove_out`] and
/// [`uiomove_window`]: `n = min(len, uio_resid)` bytes over the iovecs, empty ones skipped,
/// `sched_pause(preempt)` before each user leg, `leg(done, iov, cnt)` moving `cnt` bytes
/// between the source at `done` and the iovec, then the iovec, `uio_resid` and `uio_offset`
/// advanced; the first error is returned with that iovec untouched.
fn uiomove_walk<G: ProcGlue>(
    len: usize,
    uio: &mut Uio<'_, G>,
    mut leg: impl FnMut(usize, &Iovec, usize) -> Result<(), Errno>,
) -> Result<(), Errno> {
    #[cfg(feature = "diagnostic")]
    if uio.uio_segflg == UioSeg::UIO_USERSPACE {
        let mine = G::with_curproc(|p| match (p, uio.uio_procp) {
            (Some(p), Some(q)) => core::ptr::eq(p, q),
            (None, None) => true,
            _ => false,
        });
        if !mine {
            crate::assert::kpanic(format_args!("uiomove: proc"));
        }
    }

    let user = uio.uio_segflg == UioSeg::UIO_USERSPACE;
    let mut n = len.min(uio.uio_resid);
    let mut done = 0;
    while n > 0 {
        let Some(iov) = uio.uio_iov.first() else {
            crate::assert::kpanic(format_args!(
                "uiomove: resid {} past the iovecs",
                uio.uio_resid
            ));
        };
        if iov.iov_len == 0 {
            uio.next_iov();
            continue;
        }
        let cnt = iov.iov_len.min(n);
        if user {
            crate::sched::sched_pause_preempt::<G>();
        }
        leg(done, iov, cnt)?;
        uio.advance(cnt);
        done += cnt;
        n -= cnt;
    }
    Ok(())
}

const _: () = assert!(size_of::<Iovec>() == 2 * size_of::<usize>());
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use super::*;
    use crate::fs::testfs::TestGlue;
    use crate::testutil;
    use crate::vm::aobj::{uao_create, uao_detach, uao_reference};
    use crate::vm::km::{ObjectWindow, uvm_map_object_window};
    use crate::vm::object::ObjRef;
    use hal::arch::current::param::PAGE_SIZE;
    use sysdefs::base::types::Vsize;

    /// Where each test keeps its user iovec arrays (the double's user memory is one space,
    /// shared by the tests running in parallel: each test has its own range, `0x4000` and
    /// `0x4200..0x4500` here, which no other test of the crate reads or writes).
    fn user_at(off: usize) -> usize {
        testutil::USER_BASE + off
    }

    /// Writes `iovs` (base, len) as user `struct iovec`s at `uaddr`.
    fn put_iovecs(uaddr: usize, iovs: &[(usize, usize)]) {
        let words: Vec<[u8; Iovec::SIZE]> = iovs
            .iter()
            .map(|&(base, len)| {
                let mut w = [0u8; Iovec::SIZE];
                w[..8].copy_from_slice(&base.to_ne_bytes());
                w[8..].copy_from_slice(&len.to_ne_bytes());
                w
            })
            .collect();
        UserPtr::<[u8; Iovec::SIZE]>::new(uaddr)
            .copyout_slice(&words)
            .unwrap();
    }

    fn view(iov: &[Iovec]) -> Vec<(usize, usize)> {
        iov.iter().map(|v| (v.iov_base.addr(), v.iov_len)).collect()
    }

    #[test]
    fn an_iovec_reads_its_two_words() {
        let mut b = [0u8; Iovec::SIZE];
        b[..8].copy_from_slice(&0x1234_5678usize.to_ne_bytes());
        b[8..].copy_from_slice(&42usize.to_ne_bytes());
        let v = Iovec::from_bytes(&b);
        assert_eq!(v.iov_base.addr(), 0x1234_5678);
        assert_eq!(v.iov_len, 42);
        assert_eq!(Iovec::SIZE, 16);
        assert!(Iovec::default().iov_base.is_null());
    }

    #[test]
    fn kernel_uios_over_several_buffers_move_them_in_order() {
        testutil::install();
        testutil::set_copy_kernel(true);
        // A read fills the buffers in turn, an empty one taking an iovec of its own (the nfs
        // server's data mbufs, one iovec each); the spare iovec is left out.
        let (mut a, mut b, mut c) = ([0u8; 3], [0u8; 0], [0u8; 5]);
        let mut iov = [Iovec::new(); 4];
        let mut uio =
            Uio::<TestGlue>::kernel_readv(&mut iov, [&mut a[..], &mut b[..], &mut c[..]], None);
        assert_eq!(uio.uio_iovcnt(), 3);
        assert_eq!(uio.uio_resid, 8);
        assert_eq!(uio.uio_offset, 0);
        assert_eq!(uio.uio_rw, UioRw::UIO_READ);
        assert_eq!(uio.uio_segflg, UioSeg::UIO_SYSSPACE);
        let mut src = *b"abcdefghij";
        testutil::test_uiomove(&mut src, &mut uio).unwrap();
        assert_eq!(uio.uio_resid, 0);
        assert_eq!(uio.uio_offset, 8);
        drop(uio);
        assert_eq!(&a, b"abc");
        assert_eq!(&c, b"defgh");

        // A write reads them in turn.
        let mut iov = [Iovec::new(); 2];
        let mut uio = Uio::<TestGlue>::kernel_writev(&mut iov, [&b"xy"[..], &b"z"[..]], None);
        assert_eq!(uio.uio_iovcnt(), 2);
        assert_eq!(uio.uio_resid, 3);
        assert_eq!(uio.uio_rw, UioRw::UIO_WRITE);
        let mut dst = [0u8; 4];
        testutil::test_uiomove(&mut dst, &mut uio).unwrap();
        assert_eq!(&dst, b"xyz\0");
        assert_eq!(uio.uio_resid, 0);
        testutil::set_copy_kernel(false);
    }

    #[test]
    fn up_to_eight_iovecs_stay_on_the_stack() {
        testutil::install();
        let at = user_at(0x4000);
        let want = [(0x1000, 3), (0x2000, 0), (0x3000, 10)];
        put_iovecs(at, &want);
        let before = testutil::malloc_out(M_IOV);
        let mut buf = IovBuf::new();
        let (iov, resid) = iovec_copyin(UserPtr::new(at), &mut buf, 3).unwrap();
        assert_eq!(view(iov), want);
        assert_eq!(resid, 13);
        assert!(buf.big.is_none());
        assert_eq!(testutil::malloc_out(M_IOV), before);

        let all: Vec<(usize, usize)> = (0..8).map(|i| (0x1000 * i, i)).collect();
        put_iovecs(at, &all);
        let (iov, resid) = iovec_copyin(UserPtr::new(at), &mut buf, 8).unwrap();
        assert_eq!(view(iov), all);
        assert_eq!(resid, 28);
        assert!(buf.big.is_none());
    }

    #[test]
    fn more_than_eight_take_an_array_freed_with_the_buffer() {
        testutil::install();
        let at = user_at(0x4200);
        let want: Vec<(usize, usize)> = (0..20).map(|i| (0x10_0000 + i * 64, i + 1)).collect();
        put_iovecs(at, &want);
        let before = testutil::malloc_out(M_IOV);
        let mut buf = IovBuf::new();
        let (iov, resid) = iovec_copyin(UserPtr::new(at), &mut buf, 20).unwrap();
        assert_eq!(view(iov), want);
        assert_eq!(resid, (1..=20).sum::<usize>());
        assert_eq!(
            testutil::malloc_out(M_IOV),
            before + (20 * Iovec::SIZE) as i64
        );
        drop(buf);
        assert_eq!(testutil::malloc_out(M_IOV), before);
    }

    #[test]
    fn a_message_buffer_grows_its_array_once_and_keeps_it() {
        testutil::install();
        let before = testutil::malloc_out(M_IOV);
        let size = |n: usize| (n * Iovec::SIZE) as i64;
        let mut buf = IovBuf::new();
        // No iovec: nothing read (a NULL array), the stack part.
        assert_eq!(buf.copyin(UserPtr::new(0), 0).map(|v| v.len()), Ok(0));
        assert_eq!(buf.room(UIO_SMALLIOV).map(|v| v.len()), Ok(UIO_SMALLIOV));
        assert!(buf.big.is_none());
        // Past the stack part: an array of that many.
        assert_eq!(buf.room(9).map(|v| v.len()), Ok(9));
        assert_eq!(testutil::malloc_out(M_IOV), before + size(9));
        // Fewer, even a few: the array kept (sendmmsg's and recvmmsg's `iov` after a growth).
        assert_eq!(buf.room(2).map(|v| v.len()), Ok(2));
        assert_eq!(buf.big.as_ref().map(|b| b.len()), Some(9));
        // More: the old array freed, a new one of the count.
        assert_eq!(buf.room(20).map(|v| v.len()), Ok(20));
        assert_eq!(testutil::malloc_out(M_IOV), before + size(20));
        drop(buf);
        assert_eq!(testutil::malloc_out(M_IOV), before);
    }

    #[test]
    fn the_count_is_checked_before_anything_is_read() {
        testutil::install();
        // A NULL array: the count alone decides.
        let null = UserPtr::new(0);
        let mut buf = IovBuf::new();
        assert_eq!(iovec_copyin(null, &mut buf, 0).err(), Some(Errno::EINVAL));
        let past = (IOV_MAX + 1) as u32;
        assert_eq!(
            iovec_copyin(null, &mut buf, past).err(),
            Some(Errno::EINVAL)
        );
        assert_eq!(
            iovec_copyin(null, &mut buf, u32::MAX).err(),
            Some(Errno::EINVAL)
        );
        // IOV_MAX itself is read.
        assert_eq!(
            iovec_copyin(null, &mut buf, IOV_MAX as u32).err(),
            Some(Errno::EFAULT)
        );
        assert_eq!(iovec_copyin(null, &mut buf, 1).err(), Some(Errno::EFAULT));
    }

    #[test]
    fn iov_max_iovecs_are_read_whole() {
        // 16 KiB: the memory file system's range, whose users hold MEMORY.
        let _g = testutil::memory();
        testutil::install();
        let at = user_at(0x1_0000);
        let want: Vec<(usize, usize)> = (0..IOV_MAX).map(|i| (i, 1)).collect();
        put_iovecs(at, &want);
        let mut buf = IovBuf::new();
        let (iov, resid) = iovec_copyin(UserPtr::new(at), &mut buf, IOV_MAX as u32).unwrap();
        assert_eq!(iov.len(), IOV_MAX);
        assert_eq!(view(iov), want);
        assert_eq!(resid, IOV_MAX);
    }

    #[test]
    fn a_length_or_the_total_past_ssize_max_is_einval() {
        testutil::install();
        let at = user_at(0x4400);
        let max = SSIZE_MAX.unsigned_abs();
        let mut buf = IovBuf::new();
        // The table of the C's checks: (lengths, answer).
        let cases: [(&[usize], Result<usize, Errno>); 6] = [
            (&[max], Ok(max)),
            (&[max + 1], Err(Errno::EINVAL)),
            (&[usize::MAX], Err(Errno::EINVAL)),
            (&[max / 2 + 1, max / 2 + 1], Err(Errno::EINVAL)),
            (&[max / 2, max / 2 + 1], Ok(max)),
            (&[1, 2, 3, 4, 5, 6, 7, 8, 9, max - 45], Ok(max)),
        ];
        for (lens, answer) in cases {
            let iovs: Vec<(usize, usize)> = lens.iter().map(|&l| (0x1000, l)).collect();
            put_iovecs(at, &iovs);
            let got =
                iovec_copyin(UserPtr::new(at), &mut buf, lens.len() as u32).map(|(_, resid)| resid);
            assert_eq!(got, answer, "{lens:?}");
        }
    }

    #[test]
    fn an_array_that_faults_part_way_is_efault_whatever_it_held() {
        // The memory's end, where wg(4)'s and the interfaces' tests write under MEMORY.
        let _g = testutil::memory();
        testutil::install();
        // Ten iovecs whose last two words lie past the double's user memory, the first with
        // a length past SSIZE_MAX: the C copies the whole array first, so the fault wins.
        let at = testutil::USER_BASE + testutil::USER_LEN - 9 * Iovec::SIZE;
        let mut iovs: Vec<(usize, usize)> = (0..9).map(|_| (0x1000, 1)).collect();
        iovs[0].1 = usize::MAX;
        put_iovecs(at, &iovs);
        let mut buf = IovBuf::new();
        assert_eq!(
            iovec_copyin(UserPtr::new(at), &mut buf, 10).err(),
            Some(Errno::EFAULT)
        );
        // The nine that are there: the length decides.
        assert_eq!(
            iovec_copyin(UserPtr::new(at), &mut buf, 9).err(),
            Some(Errno::EINVAL)
        );
    }

    /// Pages, `MEMORY` held, the kernel maps, and a window over a fresh aobj of `pages` pages
    /// (the object reference its entry holds taken, as tmpfs takes it).
    fn object_window(pages: usize) -> (std::sync::MutexGuard<'static, ()>, ObjectWindow) {
        let g = testutil::pages_install(16 << 20);
        testutil::kernel_maps_install();
        let Some(ObjRef::Aobj(aobj)) = uao_create(Vsize::new(pages * PAGE_SIZE), 0) else {
            panic!("no aobj");
        };
        uao_reference(&aobj);
        let w = uvm_map_object_window(aobj.clone(), 0, pages * PAGE_SIZE, 0).expect("the window");
        uao_detach(&aobj); // uao_create's: the entry's keeps it
        (g, w)
    }

    #[test]
    fn the_window_kcopy_token_is_this_modules_alone() {
        // Review 1's B2: once the boot (here the doubles' install) let this module take it,
        // no other code can: holding a window gives no copy onto a kernel address.
        testutil::install();
        assert!(WindowKcopyToken::take().is_none());
        window_kcopy_take(); // a second call keeps what is held
        let _ = window_kcopy();
    }

    #[test]
    fn a_window_moves_to_and_from_kernel_iovecs_as_uiomove_does() {
        let (_g, w) = object_window(2);
        let w = w.window();
        let pattern: Vec<u8> = (0..PAGE_SIZE + 100).map(|i| (i % 251) as u8).collect();
        // A UIO_SYSSPACE write into the window across its page boundary.
        let mut iov = [Iovec::new()];
        let mut wr = Uio::<TestGlue>::kernel_write(&mut iov, &pattern, None);
        wr.uio_offset = 4096;
        uiomove_window(w, 50, pattern.len(), &mut wr).unwrap();
        assert_eq!(
            (wr.uio_resid, wr.uio_offset),
            (0, 4096 + pattern.len() as Off)
        );
        assert_eq!(wr.uio_iov[0].iov_len, 0);
        // Read back through two iovecs, the middle one empty, len past the resid.
        let mut a = std::vec![0u8; 1000];
        let mut b = std::vec![0u8; pattern.len() - 1000];
        let mut iovs = [
            Iovec {
                iov_base: a.as_mut_ptr().cast(),
                iov_len: a.len(),
            },
            Iovec::new(),
            Iovec {
                iov_base: b.as_mut_ptr().cast(),
                iov_len: b.len(),
            },
        ];
        let mut rd = Uio::<TestGlue> {
            uio_iov: &mut iovs,
            uio_offset: 0,
            uio_resid: pattern.len(),
            uio_segflg: UioSeg::UIO_SYSSPACE,
            uio_rw: UioRw::UIO_READ,
            uio_procp: None,
        };
        uiomove_window(w, 50, 2 * PAGE_SIZE - 50, &mut rd).unwrap();
        assert_eq!((rd.uio_resid, rd.uio_offset), (0, pattern.len() as Off));
        assert_eq!(rd.uio_iovcnt(), 1, "the empty iovec was stepped over");
        assert_eq!(&a[..], &pattern[..1000]);
        assert_eq!(&b[..], &pattern[1000..]);
        let mut edge = [0u8; 4];
        w.read_at(PAGE_SIZE - 2, &mut edge).unwrap();
        assert_eq!(&edge[..], &pattern[PAGE_SIZE - 52..PAGE_SIZE - 48]);
    }

    #[test]
    fn a_window_moves_to_and_from_user_iovecs_and_a_fault_leaves_the_iovec() {
        let (_g, w) = object_window(1);
        let w = w.window();
        let ubuf = crate::fs::testfs::UBUF;
        UserPtr::<[u8; 12]>::new(ubuf)
            .copyout(b"user to page")
            .unwrap();
        let mut iovs = [Iovec {
            iov_base: core::ptr::without_provenance_mut(ubuf),
            iov_len: 12,
        }];
        let mut wr = Uio::<TestGlue> {
            uio_iov: &mut iovs,
            uio_offset: 0,
            uio_resid: 12,
            uio_segflg: UioSeg::UIO_USERSPACE,
            uio_rw: UioRw::UIO_WRITE,
            uio_procp: None,
        };
        uiomove_window(w, 100, 12, &mut wr).unwrap();
        let mut back = [0u8; 12];
        w.read_at(100, &mut back).unwrap();
        assert_eq!(&back, b"user to page");

        let mut iovs = [Iovec {
            iov_base: core::ptr::without_provenance_mut(ubuf + 64),
            iov_len: 7,
        }];
        let mut rd = Uio::<TestGlue> {
            uio_iov: &mut iovs,
            uio_offset: 9,
            uio_resid: 7,
            uio_segflg: UioSeg::UIO_USERSPACE,
            uio_rw: UioRw::UIO_READ,
            uio_procp: None,
        };
        uiomove_window(w, 105, 7, &mut rd).unwrap();
        assert_eq!(
            testutil::user_bytes(ubuf + 64, 7).as_deref(),
            Some(&b"to page"[..])
        );
        assert_eq!((rd.uio_resid, rd.uio_offset), (0, 16));

        // A user iovec outside user memory: EFAULT, the iovec and the counts untouched.
        let mut iovs = [Iovec {
            iov_base: core::ptr::without_provenance_mut(8),
            iov_len: 7,
        }];
        let mut bad = Uio::<TestGlue> {
            uio_iov: &mut iovs,
            uio_offset: 0,
            uio_resid: 7,
            uio_segflg: UioSeg::UIO_USERSPACE,
            uio_rw: UioRw::UIO_READ,
            uio_procp: None,
        };
        assert_eq!(uiomove_window(w, 0, 7, &mut bad), Err(Errno::EFAULT));
        assert_eq!((bad.uio_resid, bad.uio_iov[0].iov_len), (7, 7));
        // A window onto kernel-map space nothing maps: the page faults, EFAULT.
        let gone = crate::vm::km::test_window(
            sysdefs::base::types::Vaddr::new(testutil::KM_VA_BASE + (1 << 38)),
            PAGE_SIZE,
        );
        let mut k = [0u8; 16];
        let mut iov = [Iovec::new()];
        let mut kr = Uio::<TestGlue>::kernel_read(&mut iov, &mut k, None);
        assert_eq!(uiomove_window(&gone, 0, 16, &mut kr), Err(Errno::EFAULT));
        assert_eq!(kr.uio_resid, 16);
    }

    /// The boot (here the doubles' install) gives this module `hal`'s one kcopy token: no other
    /// code can take it, and taking again keeps what is held.
    #[test]
    fn the_kcopy_token_is_this_modules_alone() {
        testutil::install();
        let t = kcopy();
        assert!(KcopyToken::take().is_none(), "a second take");
        kcopy_take();
        assert!(core::ptr::eq(kcopy(), t));
    }

    /// Where these tests keep their 32 bytes of user memory (`hal::arch::host::copy`'s map),
    /// which they write one at a time, under the memory's lock.
    const AT: usize = 0x2_c000;

    fn setup() -> std::sync::MutexGuard<'static, ()> {
        testutil::install();
        testutil::memory()
    }

    /// A uio over `iovs` with an offset of 100 and all of their bytes left, of the thread that
    /// runs, as a system call makes it (`uiomove`'s check under `diagnostic`).
    fn uio(iovs: &mut [Iovec], seg: UioSeg, rw: UioRw) -> Uio<'_, TestGlue> {
        let resid = iovs.iter().map(|v| v.iov_len).sum();
        Uio {
            uio_iov: iovs,
            uio_offset: 100,
            uio_resid: resid,
            uio_segflg: seg,
            uio_rw: rw,
            uio_procp: None,
        }
    }

    fn iovec(base: usize, len: usize) -> Iovec {
        Iovec {
            iov_base: core::ptr::with_exposed_provenance_mut(base),
            iov_len: len,
        }
    }

    /// Three iovecs, of 3, 0 and 5 bytes, over kernel or user memory, and what they hold.
    struct Three {
        seg: UioSeg,
        at: [usize; 3],
        _kernel: Vec<u8>,
    }

    impl Three {
        const LEN: [usize; 3] = [3, 0, 5];

        /// The user side at `off` of the double's user memory, this test's own.
        fn new(seg: UioSeg, off: usize) -> Self {
            let mut kernel = std::vec![0u8; 32];
            let base = match seg {
                UioSeg::UIO_SYSSPACE => kernel.as_mut_ptr().expose_provenance(),
                UioSeg::UIO_USERSPACE => user_at(off),
            };
            let t = Self {
                seg,
                at: [base, base + 8, base + 16],
                _kernel: kernel,
            };
            t.fill(&[0xee; 32]);
            t
        }

        fn fill(&self, bytes: &[u8; 32]) {
            match self.seg {
                UioSeg::UIO_SYSSPACE => kcopy().kcopy_out(bytes, self.at[0]).unwrap(),
                UioSeg::UIO_USERSPACE => {
                    UserPtr::<u8>::new(self.at[0]).copyout_slice(bytes).unwrap()
                }
            }
        }

        fn all(&self) -> [u8; 32] {
            let mut b = [0u8; 32];
            match self.seg {
                UioSeg::UIO_SYSSPACE => kcopy().kcopy_in(self.at[0], &mut b).unwrap(),
                UioSeg::UIO_USERSPACE => {
                    UserPtr::<u8>::new(self.at[0]).copyin_slice(&mut b).unwrap()
                }
            }
            b
        }

        fn iovecs(&self) -> [Iovec; 3] {
            core::array::from_fn(|i| iovec(self.at[i], Self::LEN[i]))
        }
    }

    const SEGS: [UioSeg; 2] = [UioSeg::UIO_USERSPACE, UioSeg::UIO_SYSSPACE];

    /// A read of both movers, over user and kernel memory: the empty iovec skipped, a transfer
    /// that ends inside an iovec resumed there, `n` cut to `uio_resid`, a transfer with nothing
    /// left that moves nothing, and not a byte outside the iovecs.
    #[test]
    fn uiomove_reads_across_iovecs_and_no_further() {
        let _g = setup();
        for seg in SEGS {
            for out in [false, true] {
                let mv = |b: &[u8], u: &mut Uio<'_, TestGlue>| {
                    if out {
                        uiomove_out(b, u)
                    } else {
                        uiomove(&mut b.to_vec(), u)
                    }
                };
                let t = Three::new(seg, AT);
                let mut iovs = t.iovecs();
                let mut u = uio(&mut iovs, seg, UioRw::UIO_READ);
                assert_eq!(mv(b"", &mut u), Ok(()));
                assert_eq!((u.uio_resid, u.uio_offset, u.uio_iovcnt()), (8, 100, 3));
                assert_eq!(mv(b"abcdef", &mut u), Ok(()));
                assert_eq!((u.uio_resid, u.uio_offset, u.uio_iovcnt()), (2, 106, 1));
                assert_eq!(view(u.uio_iov), [(t.at[2] + 3, 2)]);
                // Longer than what is left.
                assert_eq!(mv(b"ghijkl", &mut u), Ok(()));
                assert_eq!((u.uio_resid, u.uio_offset), (0, 108));
                assert_eq!(mv(b"mnop", &mut u), Ok(()));
                assert_eq!((u.uio_resid, u.uio_offset), (0, 108));
                let mut want = [0xeeu8; 32];
                want[..3].copy_from_slice(b"abc");
                want[16..21].copy_from_slice(b"defgh");
                assert_eq!(t.all(), want, "{seg:?} {out}");
            }
        }
    }

    /// A write takes the iovecs' bytes in order and leaves the rest of the buffer as it was; a
    /// resid under the iovecs' lengths ends it early.
    #[test]
    fn uiomove_writes_from_iovecs() {
        let _g = setup();
        for seg in SEGS {
            let t = Three::new(seg, AT);
            t.fill(b"abc-----........defgh-----------");
            let mut iovs = t.iovecs();
            let mut u = uio(&mut iovs, seg, UioRw::UIO_WRITE);
            u.uio_resid = 7;
            let mut dst = [0u8; 10];
            assert_eq!(uiomove(&mut dst[..5], &mut u), Ok(()));
            assert_eq!((&dst, u.uio_resid), (b"abcde\0\0\0\0\0", 2));
            assert_eq!(uiomove(&mut dst[5..], &mut u), Ok(()));
            assert_eq!((&dst, u.uio_resid), (b"abcdefg\0\0\0", 0));
            assert_eq!((u.uio_offset, u.uio_iov[0].iov_len), (107, 1));
        }
    }

    /// `EFAULT` half way: what was moved before the bad iovec is counted, and that iovec, the
    /// resid and the offset stay at it. In both directions, over user and kernel memory.
    #[test]
    fn a_fault_half_way_leaves_the_uio_at_the_bad_iovec() {
        let _g = setup();
        for seg in SEGS {
            for rw in [UioRw::UIO_READ, UioRw::UIO_WRITE] {
                let t = Three::new(seg, AT);
                t.fill(b"abc-----........defgh-----------");
                let mut iovs = [iovec(t.at[0], 3), iovec(8, 4), iovec(t.at[2], 5)];
                let mut u = uio(&mut iovs, seg, rw);
                let mut buf = *b"0123456789AB";
                assert_eq!(uiomove(&mut buf, &mut u), Err(Errno::EFAULT));
                assert_eq!((u.uio_resid, u.uio_offset, u.uio_iovcnt()), (9, 103, 2));
                assert_eq!(view(u.uio_iov), [(8, 4), (t.at[2], 5)]);
                if rw == UioRw::UIO_READ {
                    assert_eq!(&t.all()[..4], b"012-");
                    assert_eq!(uiomove_out(&buf[3..], &mut u), Err(Errno::EFAULT));
                } else {
                    assert_eq!(&buf, b"abc3456789AB");
                }
                assert_eq!((u.uio_resid, u.uio_offset, u.uio_iovcnt()), (9, 103, 2));
                assert_eq!(&t.all()[16..21], b"defgh", "past the bad one");
            }
        }
    }

    /// The user addresses the copy refuses: NULL, one whose range wraps and one in the kernel's
    /// half: a user uio never names kernel memory.
    #[test]
    fn a_user_iovec_that_names_kernel_memory_is_efault() {
        let _g = setup();
        let mut secret = *b"kernel";
        for at in [0, secret.as_mut_ptr().expose_provenance(), usize::MAX - 2] {
            for rw in [UioRw::UIO_READ, UioRw::UIO_WRITE] {
                let mut iovs = [iovec(at, 6)];
                let mut u = uio(&mut iovs, UioSeg::UIO_USERSPACE, rw);
                let mut buf = *b"public";
                assert_eq!(uiomove(&mut buf, &mut u), Err(Errno::EFAULT));
                assert_eq!((&buf, u.uio_resid), (b"public", 6));
            }
        }
        assert_eq!(&secret, b"kernel");
    }

    #[test]
    fn a_read_out_of_shared_bytes_refuses_a_write() {
        let _g = setup();
        let mut iovs = [iovec(user_at(AT), 4)];
        let mut u = uio(&mut iovs, UioSeg::UIO_USERSPACE, UioRw::UIO_WRITE);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            uiomove_out(b"abcd", &mut u)
        }));
        assert!(r.is_err());
    }

    /// A resid the iovecs do not cover is a panic, never an address past the last iovec.
    #[test]
    fn a_resid_past_the_iovecs_panics() {
        let _g = setup();
        let mut b = [0u8; 2];
        let mut iovs = [iovec(b.as_mut_ptr().expose_provenance(), 2)];
        let mut u = uio(&mut iovs, UioSeg::UIO_SYSSPACE, UioRw::UIO_READ);
        u.uio_resid = 3;
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            uiomove(&mut [1, 2, 3], &mut u)
        }));
        assert!(r.is_err());
        assert_eq!(b, [1, 2]);
    }

    #[test]
    fn ureadc_fills_one_character_at_a_time() {
        let _g = setup();
        for seg in SEGS {
            let t = Three::new(seg, AT);
            let mut iovs = [iovec(t.at[1], 0), iovec(t.at[0], 2), iovec(8, 1)];
            let mut u = uio(&mut iovs, seg, UioRw::UIO_READ);
            assert_eq!(ureadc(b'x', &mut u), Ok(()));
            assert_eq!(ureadc(b'y', &mut u), Ok(()));
            assert_eq!((u.uio_resid, u.uio_offset), (1, 102));
            assert_eq!(&t.all()[..3], b"xy\xee");
            // The next iovec is not mapped.
            assert_eq!(ureadc(b'z', &mut u), Err(Errno::EFAULT));
            assert_eq!((u.uio_resid, u.uio_offset), (1, 102));
            assert_eq!(view(u.uio_iov), [(8, 1)]);
            // No room: a panic under `diagnostic`, else EINVAL.
            for (resid, iovcnt) in [(0, 1), (1, 0)] {
                let mut iovs = [iovec(t.at[0], 1)];
                let mut u = uio(&mut iovs[..iovcnt], seg, UioRw::UIO_READ);
                u.uio_resid = resid;
                let r =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| ureadc(b'z', &mut u)));
                if cfg!(feature = "diagnostic") {
                    assert!(r.is_err());
                } else {
                    assert_eq!(r.unwrap(), Err(Errno::EINVAL));
                }
            }
        }
    }

    #[test]
    fn an_offset_past_the_greatest_wraps() {
        let _g = setup();
        for seg in SEGS {
            // Each mover, from two bytes before the end of the offsets.
            for mover in 0..3 {
                let t = Three::new(seg, AT);
                let mut iovs = [iovec(t.at[0], 4)];
                let mut u = uio(&mut iovs, seg, UioRw::UIO_READ);
                u.uio_offset = Off::MAX - 1;
                let mut src = *b"abcd";
                match mover {
                    0 => assert_eq!(uiomove(&mut src, &mut u), Ok(())),
                    1 => assert_eq!(uiomove_out(&src, &mut u), Ok(())),
                    _ => {
                        for c in src {
                            assert_eq!(ureadc(c, &mut u), Ok(()));
                        }
                    }
                }
                assert_eq!((u.uio_resid, u.uio_offset), (0, Off::MIN + 2), "{mover}");
                assert_eq!(&t.all()[..5], b"abcd\xee");
            }
        }
    }

    #[test]
    #[ignore = "reads reference/openbsd-src (just test-ref)"]
    fn constants_match_the_c() {
        let defs = crate::reftest::defines("sys/sys/uio.h");
        let _ = crate::reftest::assert_defines!(defs; UIO_SMALLIOV, UIO_MAXIOV);
        let defs = crate::reftest::defines("sys/sys/malloc.h");
        let _ = crate::reftest::assert_defines!(defs; M_IOV);
    }
}
/* </TESTS> */

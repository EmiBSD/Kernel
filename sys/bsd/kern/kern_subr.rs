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
//! Kernel subroutines: `kern/kern_subr.c`.
//!
//! Upstream: sys/kern/kern_subr.c @ 3ce1f3f79392
//!
//! Status: `wip`. Milestone M5 ports `hashinit` and `hashfree`; M7b (`kern_descrip.c`) adds
//! `uiomove` and `ureadc`. The hook lists (`hook_establish`, `hook_disestablish`, `dohooks`)
//! arrive with their first user.
//!
//! ## Deviations
//! - `hashinit` returns the table as a slice (its length is `hashmask + 1`) instead of a
//!   pointer plus an out-parameter mask; callers mask with `len() - 1`.
//! - `uiomove(cp, n, uio)` takes the kernel buffer as a slice whose length is `n`.
//! - `PMAP_CHECK_COPYIN` (the `check_copyin` wrappers of `copyin`/`copyinstr`) is not
//!   configured: the pinned-syscall regions it checks arrive with `pinsyscalls`.
//! - N4.8b: `uiomove`'s `UIO_SYSSPACE` leg copies with `hal::user::KcopyToken` (the one
//!   holder of `kcopy` onto kernel addresses, taken here) where LZ called the machine's
//!   `unsafe` `kcopy` with the iovec's raw pointer; the vouching is the same (`struct uio`'s
//!   contract), now `hal`'s documented trust.
//! - The offset of a transfer that passes the greatest `off_t` wraps, as the C's does, in
//!   every profile (a checked sum would panic in the dev one: the offset is `pread(2)`'s).

use core::ptr::{self, NonNull};

use crate::kassert;
use crate::kern::kern_malloc::{free, mallocarray};
use crate::kern::sched_bsd::preempt;
use crate::kern::subr_prf::panic;
use crate::machine::copy::{copyin, copyout};
use crate::sys::errno::Errno;
use crate::sys::queue::{ListAdapter, ListHead};
use crate::sys::sched::sched_pause;
use crate::sys::types::Off;
use crate::sys::uio::{Uio, UioRw, UioSeg};
use hal::sync::once::OnceStatic;
use hal::user::KcopyToken;

/// `uio->uio_iov++; uio->uio_iovcnt--`: steps past the first iovec.
fn uio_next_iov(uio: &mut Uio<'_>) {
    let iov = core::mem::take(&mut uio.uio_iov);
    uio.uio_iov = &mut iov[1..];
}

/// `uiomove(cp, n, uio)`: moves `cp.len()` bytes (at most `uio_resid`) between the kernel
/// buffer `cp` and the iovecs of `uio`, in the direction `uio_rw` says (`UIO_READ`: to the
/// iovecs), advancing the iovecs, `uio_resid` and `uio_offset`.
pub fn uiomove(cp: &mut [u8], uio: &mut Uio<'_>) -> Result<(), Errno> {
    #[cfg(feature = "diagnostic")]
    if uio.uio_segflg == UioSeg::UIO_USERSPACE
        && !ptr::eq(
            uio.uio_procp.map_or(ptr::null(), ptr::from_ref),
            crate::machine::cpu::curproc().map_or(ptr::null(), ptr::from_ref),
        )
    {
        panic(format_args!("uiomove: proc"));
    }

    let mut n = cp.len().min(uio.uio_resid);
    let mut done = 0;

    while n > 0 {
        if uio.uio_iov.is_empty() {
            panic(format_args!(
                "uiomove: resid {} past the iovecs",
                uio.uio_resid
            ));
        }
        let mut cnt = uio.uio_iov[0].iov_len;
        if cnt == 0 {
            kassert!(uio.uio_iovcnt() > 0);
            uio_next_iov(uio);
            continue;
        }
        if cnt > n {
            cnt = n;
        }
        let iov = &mut uio.uio_iov[0];
        let buf = &mut cp[done..done + cnt];
        match uio.uio_segflg {
            UioSeg::UIO_USERSPACE => {
                sched_pause(preempt);
                if uio.uio_rw == UioRw::UIO_READ {
                    copyout(buf, iov.iov_base as usize)?;
                } else {
                    copyin(iov.iov_base as usize, buf)?;
                }
            }
            UioSeg::UIO_SYSSPACE => {
                // A UIO_SYSSPACE iovec is a kernel buffer of at least `iov_len` bytes its
                // builder vouches for (`struct uio`'s contract): the token's (N4.8b).
                let kva = iov.iov_base.expose_provenance();
                if uio.uio_rw == UioRw::UIO_READ {
                    kcopy_token().kcopy_out(buf, kva)?;
                } else {
                    kcopy_token().kcopy_in(kva, buf)?;
                }
            }
        }
        iov.iov_base = iov.iov_base.wrapping_byte_add(cnt);
        iov.iov_len -= cnt;
        uio.uio_resid -= cnt;
        // The C's sum, which wraps past the greatest offset.
        uio.uio_offset = uio.uio_offset.wrapping_add(cnt as Off);
        done += cnt;
        n -= cnt;
    }
    Ok(())
}

/// `uiomove(cp, n, uio)` of a read out of `cp`, bytes no one writes meanwhile (a socket's
/// receive buffer, whose clusters may be shared): a user uio through the kernel's checked
/// copy (`kernel::file::uio::uiomove_user_out`), a kernel one (nfs's `UIO_SYSSPACE`) through the
/// token's `kcopy_out`, as [`uiomove`] moves them.
pub fn uiomove_out(cp: &[u8], uio: &mut Uio<'_>) -> Result<(), Errno> {
    if uio.uio_rw != UioRw::UIO_READ {
        panic(format_args!("uiomove_out: not a read"));
    }
    if uio.uio_segflg == UioSeg::UIO_USERSPACE {
        return kernel::file::uio::uiomove_user_out(cp, uio);
    }
    let mut n = cp.len().min(uio.uio_resid);
    let mut done = 0;
    while n > 0 {
        if uio.uio_iov.is_empty() {
            panic(format_args!(
                "uiomove: resid {} past the iovecs",
                uio.uio_resid
            ));
        }
        let mut cnt = uio.uio_iov[0].iov_len;
        if cnt == 0 {
            kassert!(uio.uio_iovcnt() > 0);
            uio_next_iov(uio);
            continue;
        }
        if cnt > n {
            cnt = n;
        }
        let iov = &mut uio.uio_iov[0];
        // A UIO_SYSSPACE iovec is a kernel buffer of at least `iov_len` bytes its builder
        // vouches for (`struct uio`'s contract): the token's.
        kcopy_token().kcopy_out(&cp[done..done + cnt], iov.iov_base.expose_provenance())?;
        iov.iov_base = iov.iov_base.wrapping_byte_add(cnt);
        iov.iov_len -= cnt;
        uio.uio_resid -= cnt;
        // The C's sum, which wraps past the greatest offset.
        uio.uio_offset = uio.uio_offset.wrapping_add(cnt as Off);
        done += cnt;
        n -= cnt;
    }
    Ok(())
}

/// How long [`take_token`] waits for a concurrent first taker's store before it calls the
/// token stolen.
const TOKEN_TAKE_SPINS: u32 = 1 << 20;

/// Takes one of `hal`'s take-once tokens (`take`, its `take()`) into `slot`, once: the
/// shape of [`kcopy_take`] and ddb's `db_call_take`, which `hal_bridges_register` calls
/// first, before any code of the kernel or ABI crates runs, so none of them can hold the
/// token. Another call keeps what is held. `panic(9)` naming `what` when the token is gone
/// and was not stored here: someone else took it.
pub(crate) fn take_token<T: Sync + 'static>(
    slot: &OnceStatic<&'static T>,
    take: fn() -> Option<&'static T>,
    what: &str,
) {
    if slot.get().is_some() {
        return;
    }
    if let Some(t) = take() {
        let _ = slot.set(t);
        return;
    }
    // Taken already: by a first caller about to store it (two host test threads at once), or
    // by someone else.
    for _ in 0..TOKEN_TAKE_SPINS {
        if slot.get().is_some() {
            return;
        }
        core::hint::spin_loop();
    }
    panic(format_args!(
        "{what}: hal's token was taken outside bsd's boot"
    ));
}

/// The token [`take_token`] stored in `slot` at boot (the host tests, which have no boot,
/// take it here).
pub(crate) fn held_token<T: Sync + 'static>(
    slot: &OnceStatic<&'static T>,
    take: fn() -> Option<&'static T>,
    what: &str,
) -> &'static T {
    if let Some(t) = slot.get() {
        return t;
    }
    take_token(slot, take, what);
    match slot.get() {
        Some(t) => t,
        None => panic(format_args!("{what}: no token")),
    }
}

/// The one `hal::user::KcopyToken`, `uiomove`'s for its `UIO_SYSSPACE` leg (N4.8b).
static KCOPY: OnceStatic<&'static KcopyToken> = OnceStatic::new();

/// Takes `hal`'s one `KcopyToken` for `uiomove` and `/dev/mem` ([`take_token`]): a safe
/// copy onto any kernel address its holder names.
pub fn kcopy_take() {
    take_token(&KCOPY, KcopyToken::take, "kcopy");
}

/// The token [`kcopy_take`] stored at boot (the host tests, which have no boot, take it here).
pub(crate) fn kcopy_token() -> &'static KcopyToken {
    held_token(&KCOPY, KcopyToken::take, "kcopy")
}

/// Give next character to user as result of read.
pub fn ureadc(c: i32, uio: &mut Uio<'_>) -> Result<(), Errno> {
    if uio.uio_resid == 0 {
        #[cfg(feature = "diagnostic")]
        panic(format_args!("ureadc: zero resid"));
        #[cfg(not(feature = "diagnostic"))]
        return Err(Errno::EINVAL);
    }
    loop {
        if uio.uio_iovcnt() == 0 {
            #[cfg(feature = "diagnostic")]
            panic(format_args!("ureadc: non-positive iovcnt"));
            #[cfg(not(feature = "diagnostic"))]
            return Err(Errno::EINVAL);
        }
        if uio.uio_iov[0].iov_len == 0 {
            uio_next_iov(uio);
            continue;
        }
        break;
    }
    let iov = &mut uio.uio_iov[0];
    match uio.uio_segflg {
        UioSeg::UIO_USERSPACE => {
            let tmp = [c as u8];
            if copyout(&tmp, iov.iov_base as usize).is_err() {
                return Err(Errno::EFAULT);
            }
        }
        UioSeg::UIO_SYSSPACE => {
            // SAFETY: a UIO_SYSSPACE iovec is a kernel buffer of at least `iov_len` (> 0)
            // bytes its builder vouches for (`struct uio`'s contract).
            unsafe { iov.iov_base.cast::<u8>().write(c as u8) };
        }
    }
    iov.iov_base = iov.iov_base.wrapping_byte_add(1);
    iov.iov_len -= 1;
    uio.uio_resid -= 1;
    uio.uio_offset = uio.uio_offset.wrapping_add(1);
    Ok(())
}

/// The power of two the hash table of `elements` rounds up to.
pub fn hashsize(elements: i32) -> usize {
    let elements = elements as usize;
    if elements & (elements - 1) == 0 {
        elements
    } else {
        let mut hashsize = 1;
        while hashsize < elements {
            hashsize <<= 1;
        }
        hashsize
    }
}

/// `hashinit`: a table of `elements` (rounded up to a power of two) empty lists, allocated
/// from `type_` with `flags`; `None` when the allocation failed.
pub fn hashinit<A: ListAdapter>(
    elements: i32,
    type_: i32,
    flags: i32,
) -> Option<&'static [ListHead<A>]> {
    if elements <= 0 {
        panic(format_args!("hashinit: bad cnt"));
    }
    let hashsize = hashsize(elements);
    let hashtbl =
        mallocarray(hashsize, size_of::<ListHead<A>>(), type_, flags)?.cast::<ListHead<A>>();
    for i in 0..hashsize {
        // SAFETY: `hashsize` heads were just allocated at `hashtbl`.
        unsafe { ptr::write(hashtbl.as_ptr().add(i), ListHead::new()) };
    }
    // SAFETY: the heads are initialised and the allocation is never freed while the table
    // is in use (`hashfree` takes it back).
    Some(unsafe { core::slice::from_raw_parts(hashtbl.as_ptr(), hashsize) })
}

/// `hashfree`: releases a table `hashinit` made for `elements`.
///
/// # Safety
///
/// `hash` came from `hashinit` with the same `elements` and `type_`, its lists are empty,
/// and nothing uses it afterwards.
pub unsafe fn hashfree<A: ListAdapter>(hash: &'static [ListHead<A>], elements: i32, type_: i32) {
    if elements <= 0 {
        panic(format_args!("hashfree: bad cnt"));
    }
    let hashsize = hashsize(elements);
    let Some(p) = NonNull::new(hash.as_ptr().cast_mut().cast::<u8>()) else {
        return;
    };
    free(p, type_, hashsize * size_of::<ListHead<A>>());
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests for `kern_subr.c`: the hash table sizes, `uiomove` in both directions and both
    // segments across several iovecs, and `ureadc`. The host double's `copyin`/`copyout` copy
    // within its one address space, so "user" buffers are ordinary arrays.

    use core::ffi::c_void;
    use std::{assert, assert_eq, vec};

    use super::*;
    use crate::sys::uio::Iovec;

    /// `bsd` holds `hal`'s one kcopy token once its boot took it (here, the first
    /// `UIO_SYSSPACE` user's take): another take gets nothing, so no other crate can hold
    /// one, and taking again keeps what is held.
    #[test]
    fn the_kcopy_token_is_bsds_alone() {
        kcopy_take();
        let t = kcopy_token();
        assert!(KcopyToken::take().is_none(), "a second take");
        kcopy_take();
        assert!(core::ptr::eq(kcopy_token(), t));
    }

    #[test]
    fn sizes_round_up_to_powers_of_two() {
        assert_eq!(hashsize(1), 1);
        assert_eq!(hashsize(2), 2);
        assert_eq!(hashsize(3), 4);
        assert_eq!(hashsize(64), 64);
        assert_eq!(hashsize(65), 128);
    }

    fn iov(buf: &mut [u8]) -> Iovec {
        Iovec {
            iov_base: buf.as_mut_ptr().cast::<c_void>(),
            iov_len: buf.len(),
        }
    }

    fn uio<'a>(iovs: &'a mut [Iovec], seg: UioSeg, rw: UioRw) -> Uio<'a> {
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

    #[test]
    fn uiomove_reads_across_iovecs_and_skips_empty_ones() {
        let (mut a, mut b, mut c) = ([0u8; 3], [0u8; 0], [0u8; 5]);
        let mut iovs = [iov(&mut a), iov(&mut b), iov(&mut c)];
        let mut u = uio(&mut iovs, UioSeg::UIO_USERSPACE, UioRw::UIO_READ);

        let mut src = *b"abcdef";
        assert_eq!(uiomove(&mut src, &mut u), Ok(()));
        assert_eq!(u.uio_resid, 2);
        assert_eq!(u.uio_offset, 106);
        assert_eq!(u.uio_iovcnt(), 1);
        assert_eq!(u.uio_iov[0].iov_len, 2);

        // n is bounded by uio_resid.
        let mut more = *b"ghijkl";
        assert_eq!(uiomove(&mut more, &mut u), Ok(()));
        assert_eq!(u.uio_resid, 0);
        assert_eq!(uiomove(&mut more, &mut u), Ok(()));
        assert_eq!(&a, b"abc");
        assert_eq!(&c, b"defgh");
    }

    #[test]
    fn uiomove_writes_from_kernel_space() {
        let mut src = *b"hello, world";
        let (h, w) = src.split_at_mut(7);
        let mut iovs = [iov(h), iov(w)];
        let mut u = uio(&mut iovs, UioSeg::UIO_SYSSPACE, UioRw::UIO_WRITE);

        let mut dst = vec![0u8; 12];
        assert_eq!(uiomove(&mut dst[..10], &mut u), Ok(()));
        assert_eq!(&dst[..10], b"hello, wor");
        assert_eq!(u.uio_resid, 2);
        assert_eq!(uiomove(&mut dst[10..], &mut u), Ok(()));
        assert_eq!(&dst, b"hello, world");
        assert_eq!(u.uio_offset, 112);
    }

    #[test]
    fn uiomove_reports_a_fault() {
        let mut iovs = [Iovec {
            iov_base: core::ptr::null_mut(),
            iov_len: 4,
        }];
        let mut u = uio(&mut iovs, UioSeg::UIO_USERSPACE, UioRw::UIO_READ);
        assert_eq!(uiomove(&mut [1, 2, 3, 4], &mut u), Err(Errno::EFAULT));
        assert_eq!(u.uio_resid, 4);
    }

    #[test]
    fn ureadc_fills_one_character_at_a_time() {
        let (mut a, mut b) = ([0u8; 0], [0u8; 2]);
        for seg in [UioSeg::UIO_USERSPACE, UioSeg::UIO_SYSSPACE] {
            let mut iovs = [iov(&mut a), iov(&mut b)];
            let mut u = uio(&mut iovs, seg, UioRw::UIO_READ);
            assert_eq!(ureadc(i32::from(b'x'), &mut u), Ok(()));
            assert_eq!(ureadc(i32::from(b'y'), &mut u), Ok(()));
            assert_eq!(u.uio_resid, 0);
            assert_eq!(u.uio_offset, 102);
            #[cfg(not(feature = "diagnostic"))]
            assert_eq!(ureadc(i32::from(b'z'), &mut u), Err(Errno::EINVAL));
            assert!(b == *b"xy");
            b = [0; 2];
        }
    }

    #[test]
    fn an_offset_past_the_greatest_wraps() {
        let mut src = *b"abcd";
        for seg in [UioSeg::UIO_USERSPACE, UioSeg::UIO_SYSSPACE] {
            // Each mover, from two bytes before the end of the offsets.
            for mover in 0..3 {
                let mut a = [0u8; 4];
                let mut iovs = [iov(&mut a)];
                let mut u = uio(&mut iovs, seg, UioRw::UIO_READ);
                u.uio_offset = Off::MAX - 1;
                match mover {
                    0 => assert_eq!(uiomove(&mut src, &mut u), Ok(())),
                    1 if seg == UioSeg::UIO_USERSPACE => continue,
                    1 => assert_eq!(uiomove_out(&src, &mut u), Ok(())),
                    _ => {
                        for &c in &src {
                            assert_eq!(ureadc(i32::from(c), &mut u), Ok(()));
                        }
                    }
                }
                assert_eq!((u.uio_resid, u.uio_offset), (0, Off::MIN + 2), "{mover}");
                assert_eq!(a, src);
            }
        }
    }
}
/* </TESTS> */

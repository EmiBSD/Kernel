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
//! The event system calls (`kernel::file::event` and `kernel::file::select`: `kqueue(2)`,
//! `kevent(2)`, `select(2)`, `poll(2)` and their siblings).
//!
//! One function per system call, `abi`'s door into the kernel (decision 52): each takes the
//! system call's number and its arguments, typed as `syscalls.master` declares them and in its
//! order, and runs the kernel's own function through the prologue of every system call
//! ([`super`]'s `run`).

use hal::syscall::{Register, Rval, SysResult};
use hal::user::UserPtr;

use sysdefs::base::errno::Errno;
use sysdefs::proc::syscall::{
    SYS_kevent, SYS_kqueue, SYS_kqueue1, SYS_poll, SYS_ppoll, SYS_pselect, SYS_select,
};
use sysdefs::sig::signal::Sigset;

use super::run;
use crate::sig::{dosigsuspend, sigcantmask};

/// The signal mask at `umask` (`NULL`: none), copied in.
fn copyin_mask(umask: usize) -> Result<Option<Sigset>, Errno> {
    if umask == 0 {
        return Ok(None);
    }
    UserPtr::<Sigset>::new(umask).copyin().map(Some)
}

/// `kevent(2)`.
pub fn kevent(
    nr: Register,
    fd: i32,
    (changelist, nchanges): (usize, i32),
    (eventlist, nevents): (usize, i32),
    timeout: usize,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_kevent, rval, |p, rv| {
        rv[0] = crate::file::event::sys_kevent(
            &p,
            fd,
            UserPtr::new(changelist),
            nchanges,
            UserPtr::new(eventlist),
            nevents,
            timeout,
        )? as Register;
        Ok(())
    })
}

/// `kqueue(2)`.
pub fn kqueue(nr: Register, rval: &mut Rval) -> SysResult {
    run(nr, SYS_kqueue, rval, |p, rv| {
        rv[0] = crate::file::event::sys_kqueue(&p)? as Register;
        Ok(())
    })
}

/// `kqueue1(2)`.
pub fn kqueue1(nr: Register, flags: i32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_kqueue1, rval, |p, rv| {
        rv[0] = crate::file::event::sys_kqueue1(&p, flags)? as Register;
        Ok(())
    })
}

/// `select(2)`.
pub fn select(
    nr: Register,
    nd: i32,
    [r#in, ou, ex]: [usize; 3],
    tv: usize,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_select, rval, |p, rv| {
        let sets = [UserPtr::new(r#in), UserPtr::new(ou), UserPtr::new(ex)];
        rv[0] = crate::file::select::sys_select(&p, nd, sets, UserPtr::new(tv))? as Register;
        Ok(())
    })
}

/// `pselect(2)`.
pub fn pselect(
    nr: Register,
    nd: i32,
    [r#in, ou, ex]: [usize; 3],
    ts: usize,
    mask: usize,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_pselect, rval, |p, rv| {
        let sets = [UserPtr::new(r#in), UserPtr::new(ou), UserPtr::new(ex)];
        // The timeout is copied in and checked before the mask, as in the C.
        let tsp = crate::file::select::copyin_timespec(UserPtr::new(ts))?;
        let mask = copyin_mask(mask)?;
        let sigsuspend = mask.map(|m| move || dosigsuspend(&p, m & !sigcantmask()));
        let sigsuspend = sigsuspend.as_ref().map(|f| f as &dyn Fn());
        rv[0] = crate::file::select::dopselect(&p, nd, sets, tsp, sigsuspend)? as Register;
        Ok(())
    })
}

/// `poll(2)`.
pub fn poll(nr: Register, fds: usize, nfds: u32, timeout: i32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_poll, rval, |p, rv| {
        rv[0] = crate::file::select::sys_poll(&p, UserPtr::new(fds), nfds, timeout)? as Register;
        Ok(())
    })
}

/// `ppoll(2)`.
pub fn ppoll(
    nr: Register,
    fds: usize,
    nfds: u32,
    ts: usize,
    mask: usize,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_ppoll, rval, |p, rv| {
        let tsp = crate::file::select::copyin_timespec(UserPtr::new(ts))?;
        let mask = copyin_mask(mask)?;
        let sigsuspend = mask.map(|m| move || dosigsuspend(&p, m & !sigcantmask()));
        let sigsuspend = sigsuspend.as_ref().map(|f| f as &dyn Fn());
        rv[0] =
            crate::file::select::doppoll(&p, UserPtr::new(fds), nfds, tsp, sigsuspend)? as Register;
        Ok(())
    })
}
/* </CODE> */

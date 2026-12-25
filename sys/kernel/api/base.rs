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
//! The kernel's base services' system calls (`kernel::base`: `sysctl(2)`, `sendsyslog(2)`,
//! `reboot(2)`) and `getentropy(2)` (`kernel::dev::rnd`): `abi`'s door to them (decision 52),
//! one function per call, each through the prologue of every system call ([`super`]'s `run`).

use hal::syscall::{Register, Rval, SysResult};
use hal::user::UserPtr;

use sysdefs::proc::syscall::{SYS_getentropy, SYS_reboot, SYS_sendsyslog, SYS_sysctl};

use super::run;

/// `getentropy(2)`.
pub fn getentropy(nr: Register, buf: usize, nbyte: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_getentropy, rval, |_, rv| {
        crate::dev::rnd::sys_getentropy(buf, nbyte)?;
        rv[0] = 0;
        Ok(())
    })
}

/// `sendsyslog(2)`.
pub fn sendsyslog(
    nr: Register,
    buf: usize,
    nbyte: usize,
    flags: i32,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_sendsyslog, rval, |p, _| {
        crate::base::log::sys_sendsyslog(&p, buf, nbyte, flags)
    })
}

/// `sysctl(2)`.
#[allow(
    clippy::too_many_arguments,
    reason = "the call's shape: the number, six arguments, the return registers"
)]
pub fn sysctl(
    nr: Register,
    name: usize,
    namelen: u32,
    old: usize,
    oldlenp: usize,
    new: usize,
    newlen: usize,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_sysctl, rval, |p, _| {
        let (name, oldlenp) = (UserPtr::new(name), UserPtr::new(oldlenp));
        crate::base::sysctl::sys_sysctl(&p, name, namelen, old, oldlenp, new, newlen)
    })
}

/// `reboot(2)`: it returns only when `suser` refuses it.
pub fn reboot(nr: Register, opt: i32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_reboot, rval, |p, _| {
        let Err(e) = crate::base::reboot::sys_reboot(&p, opt);
        Err(e)
    })
}
/* </CODE> */

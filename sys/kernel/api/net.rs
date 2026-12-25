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
//! The socket system calls (`kernel::net`: `socket(2)`, `bind(2)`, `accept(2)`,
//! `sendmsg(2)`, ...).
//!
//! One function per system call, `abi`'s door into the kernel (decision 52): each takes the
//! system call's number and its arguments, typed as `syscalls.master` declares them and in its
//! order, and runs the kernel's own function through the prologue of every system call
//! ([`super`]'s `run`).

use hal::syscall::{Register, Rval, SysResult};
use hal::user::UserPtr;

use sysdefs::proc::syscall::{
    SYS_accept, SYS_accept4, SYS_bind, SYS_connect, SYS_getpeername, SYS_getsockname,
    SYS_getsockopt, SYS_listen, SYS_recvfrom, SYS_recvmmsg, SYS_recvmsg, SYS_sendmmsg, SYS_sendmsg,
    SYS_sendto, SYS_setsockopt, SYS_shutdown, SYS_socket, SYS_socketpair, SYS_ypconnect,
};

use super::run;
use crate::net::syscalls as ks;

/// `recvmsg(2)`.
pub fn recvmsg(nr: Register, s: i32, msg: usize, flags: i32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_recvmsg, rval, |p, rv| {
        rv[0] = ks::sys_recvmsg(&p, s, UserPtr::new(msg), flags)? as Register;
        Ok(())
    })
}

/// `sendmsg(2)`.
pub fn sendmsg(nr: Register, s: i32, msg: usize, flags: i32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_sendmsg, rval, |p, rv| {
        rv[0] = ks::sys_sendmsg(&p, s, UserPtr::new(msg), flags)? as Register;
        Ok(())
    })
}

/// `recvfrom(2)`.
#[allow(
    clippy::too_many_arguments,
    reason = "the call's shape: the number, six arguments, the return registers"
)]
pub fn recvfrom(
    nr: Register,
    s: i32,
    buf: usize,
    len: usize,
    flags: i32,
    from: usize,
    fromlenaddr: usize,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_recvfrom, rval, |p, rv| {
        rv[0] = ks::sys_recvfrom(
            &p,
            s,
            buf,
            len,
            flags,
            UserPtr::new(from),
            UserPtr::new(fromlenaddr),
        )? as Register;
        Ok(())
    })
}

/// `accept(2)`.
pub fn accept(nr: Register, s: i32, name: usize, anamelen: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_accept, rval, |p, rv| {
        rv[0] = ks::sys_accept(&p, s, UserPtr::new(name), UserPtr::new(anamelen))? as Register;
        Ok(())
    })
}

/// `getpeername(2)`.
pub fn getpeername(nr: Register, fdes: i32, asa: usize, alen: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_getpeername, rval, |p, _| {
        ks::sys_getpeername(&p, fdes, UserPtr::new(asa), UserPtr::new(alen))
    })
}

/// `getsockname(2)`.
pub fn getsockname(nr: Register, fdes: i32, asa: usize, alen: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_getsockname, rval, |p, _| {
        ks::sys_getsockname(&p, fdes, UserPtr::new(asa), UserPtr::new(alen))
    })
}

/// `accept4(2)`.
pub fn accept4(
    nr: Register,
    s: i32,
    name: usize,
    anamelen: usize,
    flags: i32,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_accept4, rval, |p, rv| {
        rv[0] =
            ks::sys_accept4(&p, s, UserPtr::new(name), UserPtr::new(anamelen), flags)? as Register;
        Ok(())
    })
}

/// `socket(2)`.
pub fn socket(nr: Register, domain: i32, r#type: i32, protocol: i32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_socket, rval, |p, rv| {
        rv[0] = ks::sys_socket(&p, domain, r#type, protocol)? as Register;
        Ok(())
    })
}

/// `connect(2)`.
pub fn connect(nr: Register, s: i32, name: usize, namelen: u32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_connect, rval, |p, _| {
        ks::sys_connect(&p, s, UserPtr::new(name), namelen)
    })
}

/// `bind(2)`.
pub fn bind(nr: Register, s: i32, name: usize, namelen: u32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_bind, rval, |p, _| {
        ks::sys_bind(&p, s, UserPtr::new(name), namelen)
    })
}

/// `setsockopt(2)`.
pub fn setsockopt(
    nr: Register,
    s: i32,
    level: i32,
    name: i32,
    val: usize,
    valsize: u32,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_setsockopt, rval, |p, _| {
        ks::sys_setsockopt(&p, s, level, name, UserPtr::new(val), valsize)
    })
}

/// `listen(2)`.
pub fn listen(nr: Register, s: i32, backlog: i32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_listen, rval, |p, _| ks::sys_listen(&p, s, backlog))
}

/// `recvmmsg(2)`.
pub fn recvmmsg(
    nr: Register,
    s: i32,
    mmsg: usize,
    vlen: u32,
    flags: i32,
    timeout: usize,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_recvmmsg, rval, |p, rv| {
        rv[0] = ks::sys_recvmmsg(
            &p,
            s,
            UserPtr::new(mmsg),
            vlen,
            flags,
            UserPtr::new(timeout),
        )? as Register;
        Ok(())
    })
}

/// `sendmmsg(2)`.
pub fn sendmmsg(
    nr: Register,
    s: i32,
    mmsg: usize,
    vlen: u32,
    flags: i32,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_sendmmsg, rval, |p, rv| {
        rv[0] = ks::sys_sendmmsg(&p, s, UserPtr::new(mmsg), vlen, flags)? as Register;
        Ok(())
    })
}

/// `getsockopt(2)`.
pub fn getsockopt(
    nr: Register,
    s: i32,
    level: i32,
    name: i32,
    val: usize,
    avalsize: usize,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_getsockopt, rval, |p, _| {
        ks::sys_getsockopt(
            &p,
            s,
            level,
            name,
            UserPtr::new(val),
            UserPtr::new(avalsize),
        )
    })
}

/// `sendto(2)`.
#[allow(
    clippy::too_many_arguments,
    reason = "the call's shape: the number, six arguments, the return registers"
)]
pub fn sendto(
    nr: Register,
    s: i32,
    buf: usize,
    len: usize,
    flags: i32,
    to: usize,
    tolen: u32,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_sendto, rval, |p, rv| {
        rv[0] = ks::sys_sendto(&p, s, buf, len, flags, UserPtr::new(to), tolen)? as Register;
        Ok(())
    })
}

/// `shutdown(2)`.
pub fn shutdown(nr: Register, s: i32, how: i32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_shutdown, rval, |p, _| ks::sys_shutdown(&p, s, how))
}

/// `socketpair(2)`.
pub fn socketpair(
    nr: Register,
    domain: i32,
    r#type: i32,
    protocol: i32,
    rsv: usize,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_socketpair, rval, |p, _| {
        ks::sys_socketpair(&p, domain, r#type, protocol, UserPtr::new(rsv))
    })
}

/// `ypconnect(2)`.
pub fn ypconnect(nr: Register, r#type: i32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_ypconnect, rval, |p, rv| {
        rv[0] = ks::sys_ypconnect(&p, r#type)? as Register;
        Ok(())
    })
}
/* </CODE> */

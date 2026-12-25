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
 * Copyright (c) 1982, 1986, 1989, 1990, 1993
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
 *	@(#)uipc_syscalls.c	8.4 (Berkeley) 2/21/94
 */

/*
 * Copyright (c) 1982, 1986, 1990, 1993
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
 *	@(#)sys_socket.c	8.1 (Berkeley) 6/10/93
 */
/* </LICENSES> */

/* <CODE> */
//! The call-site adapter of the socket system calls (`kernel::net::syscalls`,
//! `sys/kernel/net/syscalls.rs`), with 0 `unsafe`, while `sysent[]` and the system call
//! prologue are `bsd`'s.
//!
//! Upstream: sys/kern/uipc_syscalls.c @ 3ce1f3f79392
//! Upstream: sys/kern/sys_socket.c @ 3ce1f3f79392
//! LZ: sys/kern/uipc_syscalls.rs@3c62ede68802
//! LZ: sys/kern/sys_socket.rs@3c62ede68802
//!
//! Every decision the socket system calls make is the kernel crate's; this file holds what
//! `bsd`'s tables need to reach it: the `sysent[]` rows of the nineteen calls (each unpacks
//! its `struct sys_*_args` into the kernel function's typed arguments and puts its answer in
//! `retval[0]`), `setrtable(2)`'s and `getrtable(2)`'s rows over `kernel::proc::prot` (their
//! `Native` entries, `SOCKET_ENTRIES` until decision 52, are `kernel::api::net`'s:
//! `mi_syscall` on the same rows).
//!
//! ## Deviations
//! - The calls' deviations are `kernel::net::syscalls`'s (its `## Deviations`): `KTRACE`
//!   not configured, an mbuf or an iovec array that cannot be had.
//!
//! ## Redesign
//! - A call-site adapter, listed as such (the `pipe_glue` precedent): LZ's
//!   `uipc_syscalls.rs` and `sys_socket.rs` minus every decision, which moved to
//!   `sys/kernel/net/syscalls.rs` (N6.2b) and `sys/kernel/net/file.rs` (N6.2a). The rows keep
//!   LZ's names and signatures, which `cargo xtask gen-syscalls` finds for `init_sysent.rs`.
//!   nfs's `sockargs` and `getsock` are the kernel's (`park` makes the
//!   address mbuf the `&'static` nfs keeps).
//! - The interface layer's legs of the socket file (`BsdIfLegacy`, the `IfLegacy` row of
//!   `bridges.toml`), which `sys_socket.rs` held with `ifioctl`'s one `unsafe` call and N6.2b
//!   moved to `sys/net/if_.rs`, are gone (N6.3a2): the kernel's socket file calls the
//!   kernel's `ifioctl` and `net_tq` directly.
//! - N9.7: `socketops` is the kernel's (`kernel::net::file::SOCKETOPS`), and a file's socket is
//!   `kernel::file::FileData::socket`, lent for as long as the file is, where `fp_socket` made
//!   it `&'static`.

use hal::user::UserPtr;
use kernel::net::syscalls as ks;

use crate::sys::errno::Errno;
use crate::sys::proc::Proc;
use crate::sys::syscallargs::{
    SysAccept4Args, SysAcceptArgs, SysBindArgs, SysConnectArgs, SysGetpeernameArgs,
    SysGetsocknameArgs, SysGetsockoptArgs, SysListenArgs, SysRecvfromArgs, SysRecvmmsgArgs,
    SysRecvmsgArgs, SysSendmmsgArgs, SysSendmsgArgs, SysSendtoArgs, SysSetrtableArgs,
    SysSetsockoptArgs, SysShutdownArgs, SysSocketArgs, SysSocketpairArgs, SysYpconnectArgs,
};
use crate::sys::systm::{SysArgs, sysargs};
use crate::sys::types::Register;

/// `socket(2)` (`sysent[]`'s row: `kernel::net::syscalls::sys_socket`).
pub fn sys_socket(p: &Proc, v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysSocketArgs = sysargs(v);
    retval[0] =
        ks::sys_socket(p, uap.domain.get(), uap.r#type.get(), uap.protocol.get())? as Register;
    Ok(())
}

/// `bind(2)` (`sysent[]`'s row).
pub fn sys_bind(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysBindArgs = sysargs(v);
    ks::sys_bind(
        p,
        uap.s.get(),
        UserPtr::new(uap.name.get().addr()),
        uap.namelen.get(),
    )
}

/// `listen(2)` (`sysent[]`'s row).
pub fn sys_listen(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysListenArgs = sysargs(v);
    ks::sys_listen(p, uap.s.get(), uap.backlog.get())
}

/// `accept(2)` (`sysent[]`'s row).
pub fn sys_accept(p: &Proc, v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysAcceptArgs = sysargs(v);
    retval[0] = ks::sys_accept(
        p,
        uap.s.get(),
        UserPtr::new(uap.name.get().addr()),
        UserPtr::new(uap.anamelen.get().addr()),
    )? as Register;
    Ok(())
}

/// `accept4(2)` (`sysent[]`'s row).
pub fn sys_accept4(p: &Proc, v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysAccept4Args = sysargs(v);
    retval[0] = ks::sys_accept4(
        p,
        uap.s.get(),
        UserPtr::new(uap.name.get().addr()),
        UserPtr::new(uap.anamelen.get().addr()),
        uap.flags.get(),
    )? as Register;
    Ok(())
}

/// `connect(2)` (`sysent[]`'s row).
pub fn sys_connect(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysConnectArgs = sysargs(v);
    ks::sys_connect(
        p,
        uap.s.get(),
        UserPtr::new(uap.name.get().addr()),
        uap.namelen.get(),
    )
}

/// `socketpair(2)` (`sysent[]`'s row).
pub fn sys_socketpair(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysSocketpairArgs = sysargs(v);
    ks::sys_socketpair(
        p,
        uap.domain.get(),
        uap.r#type.get(),
        uap.protocol.get(),
        UserPtr::new(uap.rsv.get().addr()),
    )
}

/// `sendto(2)` (`sysent[]`'s row).
pub fn sys_sendto(p: &Proc, v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysSendtoArgs = sysargs(v);
    retval[0] = ks::sys_sendto(
        p,
        uap.s.get(),
        uap.buf.get().addr(),
        uap.len.get(),
        uap.flags.get(),
        UserPtr::new(uap.to.get().addr()),
        uap.tolen.get(),
    )? as Register;
    Ok(())
}

/// `sendmsg(2)` (`sysent[]`'s row).
pub fn sys_sendmsg(p: &Proc, v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysSendmsgArgs = sysargs(v);
    retval[0] = ks::sys_sendmsg(
        p,
        uap.s.get(),
        UserPtr::new(uap.msg.get().addr()),
        uap.flags.get(),
    )? as Register;
    Ok(())
}

/// `sendmmsg(2)` (`sysent[]`'s row).
pub fn sys_sendmmsg(p: &Proc, v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysSendmmsgArgs = sysargs(v);
    retval[0] = ks::sys_sendmmsg(
        p,
        uap.s.get(),
        UserPtr::new(uap.mmsg.get().addr()),
        uap.vlen.get(),
        uap.flags.get(),
    )? as Register;
    Ok(())
}

/// `recvfrom(2)` (`sysent[]`'s row).
pub fn sys_recvfrom(p: &Proc, v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysRecvfromArgs = sysargs(v);
    retval[0] = ks::sys_recvfrom(
        p,
        uap.s.get(),
        uap.buf.get().addr(),
        uap.len.get(),
        uap.flags.get(),
        UserPtr::new(uap.from.get().addr()),
        UserPtr::new(uap.fromlenaddr.get().addr()),
    )? as Register;
    Ok(())
}

/// `recvmsg(2)` (`sysent[]`'s row).
pub fn sys_recvmsg(p: &Proc, v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysRecvmsgArgs = sysargs(v);
    retval[0] = ks::sys_recvmsg(
        p,
        uap.s.get(),
        UserPtr::new(uap.msg.get().addr()),
        uap.flags.get(),
    )? as Register;
    Ok(())
}

/// `recvmmsg(2)` (`sysent[]`'s row).
pub fn sys_recvmmsg(p: &Proc, v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysRecvmmsgArgs = sysargs(v);
    retval[0] = ks::sys_recvmmsg(
        p,
        uap.s.get(),
        UserPtr::new(uap.mmsg.get().addr()),
        uap.vlen.get(),
        uap.flags.get(),
        UserPtr::new(uap.timeout.get().addr()),
    )? as Register;
    Ok(())
}

/// `shutdown(2)` (`sysent[]`'s row).
pub fn sys_shutdown(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysShutdownArgs = sysargs(v);
    ks::sys_shutdown(p, uap.s.get(), uap.how.get())
}

/// `setsockopt(2)` (`sysent[]`'s row).
pub fn sys_setsockopt(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysSetsockoptArgs = sysargs(v);
    ks::sys_setsockopt(
        p,
        uap.s.get(),
        uap.level.get(),
        uap.name.get(),
        UserPtr::new(uap.val.get().addr()),
        uap.valsize.get(),
    )
}

/// `getsockopt(2)` (`sysent[]`'s row).
pub fn sys_getsockopt(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysGetsockoptArgs = sysargs(v);
    ks::sys_getsockopt(
        p,
        uap.s.get(),
        uap.level.get(),
        uap.name.get(),
        UserPtr::new(uap.val.get().addr()),
        UserPtr::new(uap.avalsize.get().addr()),
    )
}

/// `getsockname(2)` (`sysent[]`'s row).
pub fn sys_getsockname(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysGetsocknameArgs = sysargs(v);
    ks::sys_getsockname(
        p,
        uap.fdes.get(),
        UserPtr::new(uap.asa.get().addr()),
        UserPtr::new(uap.alen.get().addr()),
    )
}

/// `getpeername(2)` (`sysent[]`'s row).
pub fn sys_getpeername(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysGetpeernameArgs = sysargs(v);
    ks::sys_getpeername(
        p,
        uap.fdes.get(),
        UserPtr::new(uap.asa.get().addr()),
        UserPtr::new(uap.alen.get().addr()),
    )
}

/// `setrtable(2)`: moves the process to routing table `rtableid`; only root may leave a
/// table other than 0 (`sysent[]`'s row: `kernel::proc::prot::sys_setrtable`).
pub fn sys_setrtable(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysSetrtableArgs = sysargs(v);
    kernel::proc::prot::sys_setrtable(p, uap.rtableid.get())
}

/// `getrtable(2)`: the process's routing table (`sysent[]`'s row:
/// `kernel::proc::prot::sys_getrtable`).
pub fn sys_getrtable(p: &Proc, _v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    retval[0] = kernel::proc::prot::sys_getrtable(p) as Register;
    Ok(())
}

/// `ypconnect(2)` (`sysent[]`'s row).
pub fn sys_ypconnect(p: &Proc, v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysYpconnectArgs = sysargs(v);
    retval[0] = ks::sys_ypconnect(p, uap.r#type.get())? as Register;
    Ok(())
}

/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    //! The glue's own checks: the `<netinet/in.h>` items the kernel's socket calls keep as
    //! constants until N6.4 are `bsd`'s, `ypconnect(2)`'s low port through the internet
    //! protocols' own option sets the C's flag, and a `Native` entry refuses another call's
    //! number.

    use core::mem::offset_of;

    use super::*;
    use crate::netinet::in_::{
        IP_PORTRANGE, IP_PORTRANGE_LOW, IPPORT_RESERVED, IPPROTO_IP, SockaddrIn,
    };

    #[test]
    fn the_kernels_netinet_constants_are_bsds() {
        assert_eq!(i32::from(ks::IPPORT_RESERVED), IPPORT_RESERVED);
        assert_eq!(ks::IPPROTO_IP, IPPROTO_IP);
        assert_eq!(ks::IP_PORTRANGE, IP_PORTRANGE);
        assert_eq!(ks::IP_PORTRANGE_LOW, IP_PORTRANGE_LOW);
        assert_eq!(ks::SOCKADDR_IN_SIZE, size_of::<SockaddrIn>());
        assert_eq!(ks::SIN_PORT_OFFSET, offset_of!(SockaddrIn, sin_port));
        assert_eq!(ks::SIN_ADDR_OFFSET, offset_of!(SockaddrIn, sin_addr));
        #[cfg(feature = "inet6")]
        {
            use sysdefs::netinet6::in6::SockaddrIn6;
            assert_eq!(ks::SOCKADDR_IN6_SIZE, size_of::<SockaddrIn6>());
            assert_eq!(ks::SIN_PORT_OFFSET, offset_of!(SockaddrIn6, sin6_port));
        }
    }
}
/* </TESTS> */

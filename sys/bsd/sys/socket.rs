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
 * Copyright (c) 1982, 1985, 1986, 1988, 1993, 1994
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
 *	@(#)socket.h	8.4 (Berkeley) 2/21/94
 */
/* </LICENSES> */

/* <CODE> */
//! Sockets: types, address families, options and the generic socket address,
//! `<sys/socket.h>`.
//!
//! Upstream: sys/sys/socket.h @ 3ce1f3f79392
//!
//! The structures cross the user/kernel boundary, so they are `#[repr(C)]` with the C's field
//! order, and their LP64 sizes are checked at compile time. Address families are
//! [`SaFamily`] (`sa_family_t`, the type of `sa_family`), which is what the network code
//! compares them with; the other constants are `i32`, the `int` the system calls take.
//!
//! Status: `wip`.
//!
//! ## Deviations
//! - `msg_iov` is a `*mut c_void` until `<sys/uio.h>` (`struct iovec`) is ported.
//! - `CTL_NET_NAMES`, `CTL_NET_RT_NAMES`, `CTL_NET_UNIX_NAMES`, `CTL_NET_UNIX_PROTO_NAMES`,
//!   `CTL_NET_LINK_NAMES`, `CTL_NET_LINK_IFRXQ_NAMES`, `CTL_NET_KEY_NAMES`,
//!   `CTL_NET_BPF_NAMES` and `CTL_NET_PFLOW_NAMES` (`struct ctlname` tables) come with
//!   `<sys/sysctl.h>`.
//! - `SA_LEN(x)` is `x.sa_len`.
//! - The userland prototypes (`socket`, `bind`, ...) have no kernel counterpart; the system
//!   calls come with `uipc_syscalls.c`.

use core::ffi::c_void;
use core::mem::size_of;

use crate::sys::time::Timeval;
use crate::sys::types::{Gid, Off, Pid, SaFamily, Socklen, Uid};

// Types

/// Stream socket.
pub const SOCK_STREAM: i32 = 1;
/// Datagram socket.
pub const SOCK_DGRAM: i32 = 2;
/// Raw-protocol interface.
pub const SOCK_RAW: i32 = 3;

// Address families.

/// Unspecified.
pub const AF_UNSPEC: SaFamily = 0;
/// Local to host.
pub const AF_UNIX: SaFamily = 1;
/// Internetwork: UDP, TCP, etc.
pub const AF_INET: SaFamily = 2;
/// Internal Routing Protocol.
pub const AF_ROUTE: SaFamily = 17;
/// Link layer interface.
pub const AF_LINK: SaFamily = 18;
/// IPv6.
pub const AF_INET6: SaFamily = 24;
/// Used by BPF to not rewrite headers in interface output routine.
#[allow(non_upper_case_globals)] // the C name
pub const pseudo_AF_HDRCMPLT: SaFamily = 31;
/// pflow.
#[allow(non_upper_case_globals)] // the C name
pub const pseudo_AF_PFLOW: SaFamily = 34;
// Protocol families, same as address families for now.

/// `PF_UNSPEC`.
pub const PF_UNSPEC: SaFamily = AF_UNSPEC;
/// `PF_UNIX`.
pub const PF_UNIX: SaFamily = AF_UNIX;
/// `PF_INET`.
pub const PF_INET: SaFamily = AF_INET;
/// `PF_LINK`.
pub const PF_LINK: SaFamily = AF_LINK;
/// `PF_INET6`.
pub const PF_INET6: SaFamily = AF_INET6;
/// `PF_BPF`.
pub const PF_BPF: SaFamily = pseudo_AF_HDRCMPLT;
/// `PF_PFLOW`.
pub const PF_PFLOW: SaFamily = pseudo_AF_PFLOW;

// PF_LINK - link layer or device tunables

/// net.link.ifrxq.
pub const NET_LINK_IFRXQ: i32 = 1;

/// net.link.ifrxq.pressure_return.
pub const NET_LINK_IFRXQ_PRESSURE_RETURN: i32 = 1;

// "Socket"-level control message types:

/// `struct linger`: structure used for manipulating linger option.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Linger {
    /// Option on/off.
    pub l_onoff: i32,
    /// Linger time.
    pub l_linger: i32,
}

/// `struct splice`: structure used for manipulating splice option.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Splice {
    /// Drain socket file descriptor.
    pub sp_fd: i32,
    /// If set, maximum bytes to splice.
    pub sp_max: Off,
    /// Idle timeout.
    pub sp_idle: Timeval,
}

/// `struct sockaddr`: structure used by kernel to store most addresses (`hal`'s image, the
/// one the kernel's interface requests carry: N6.3a).
pub use sysdefs::net::socket::Sockaddr;

/// `struct sockaddr_storage`: sockaddr type which can hold any sockaddr type available in the
/// system. RFC 2553 calls the first field `__ss_len`; OpenBSD picked `ss_len`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SockaddrStorage {
    /// Total length.
    pub ss_len: u8,
    /// Address family.
    pub ss_family: SaFamily,
    /// Align to quad.
    pub __ss_pad1: [u8; 6],
    /// Force alignment for stupid compilers.
    pub __ss_pad2: u64,
    /// Pad to a total of 256 bytes.
    pub __ss_pad3: [u8; 240],
}

impl SockaddrStorage {
    /// An all-zero `sockaddr_storage` (`AF_UNSPEC`, length 0).
    pub const fn zeroed() -> Self {
        Self {
            ss_len: 0,
            ss_family: AF_UNSPEC,
            __ss_pad1: [0; 6],
            __ss_pad2: 0,
            __ss_pad3: [0; 240],
        }
    }
}

impl Default for SockaddrStorage {
    fn default() -> Self {
        Self::zeroed()
    }
}

/// `struct sockproto`: structure used by kernel to pass protocol information in raw sockets.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sockproto {
    /// Address family.
    pub sp_family: u16,
    /// Protocol.
    pub sp_protocol: u16,
}

/// `struct sockpeercred`: read using getsockopt() with `SOL_SOCKET`, `SO_PEERCRED`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sockpeercred {
    /// Effective user id.
    pub uid: Uid,
    /// Effective group id.
    pub gid: Gid,
    /// Process id.
    pub pid: Pid,
}

/// `struct msghdr`: message header for recvmsg and sendmsg calls. Used value-result for
/// recvmsg, value only for sendmsg.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Msghdr {
    /// Optional address.
    pub msg_name: *mut c_void,
    /// Size of address.
    pub msg_namelen: Socklen,
    /// Scatter/gather array (`struct iovec *`).
    pub msg_iov: *mut c_void,
    /// # elements in `msg_iov`.
    pub msg_iovlen: u32,
    /// Ancillary data, see below.
    pub msg_control: *mut c_void,
    /// Ancillary data buffer len.
    pub msg_controllen: Socklen,
    /// Flags on received message.
    pub msg_flags: i32,
}

/// `struct mmsghdr`: one message of `recvmmsg`/`sendmmsg`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Mmsghdr {
    /// The message.
    pub msg_hdr: Msghdr,
    /// Bytes transferred.
    pub msg_len: u32,
}

/// `struct cmsghdr`: header for ancillary data objects in `msg_control` buffer. Used for
/// additional information with/about a datagram not expressible by flags. The format is a
/// sequence of message elements headed by cmsghdr structures, each followed by its data.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cmsghdr {
    /// Data byte count, including hdr.
    pub cmsg_len: Socklen,
    /// Originating protocol.
    pub cmsg_level: i32,
    /// Protocol-specific type.
    pub cmsg_type: i32,
}

// LP64 sizes of the C structures.
const _: () = {
    assert!(size_of::<Linger>() == 8);
    assert!(size_of::<Splice>() == 32);
    assert!(size_of::<Sockaddr>() == 16);
    assert!(size_of::<SockaddrStorage>() == 256);
    assert!(core::mem::align_of::<SockaddrStorage>() == 8);
    assert!(size_of::<Sockproto>() == 4);
    assert!(size_of::<Sockpeercred>() == 12);
    assert!(size_of::<Msghdr>() == 48);
    assert!(size_of::<Mmsghdr>() == 56);
    assert!(size_of::<Cmsghdr>() == 12);
};

/* </CODE> */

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
 * Copyright (C) 1995, 1996, 1997, and 1998 WIDE Project.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the project nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE PROJECT AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE PROJECT OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/*
 *	@(#)COPYRIGHT	1.1 (NRL) 17 January 1995
 *
 * NRL grants permission for redistribution and use in source and binary
 * forms, with or without modification, of the software and documentation
 * created at NRL provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgements:
 *	This product includes software developed by the University of
 *	California, Berkeley and its contributors.
 *	This product includes software developed at the Information
 *	Technology Division, US Naval Research Laboratory.
 * 4. Neither the name of the NRL nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THE SOFTWARE PROVIDED BY NRL IS PROVIDED BY NRL AND CONTRIBUTORS ``AS
 * IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
 * PARTICULAR PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL NRL OR
 * CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
 * EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
 * PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
 * PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
 * LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
 * NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 * The views and conclusions contained in the software and documentation
 * are those of the authors and should not be interpreted as representing
 * official policies, either expressed or implied, of the US Naval
 * Research Laboratory (NRL).
 */

/*
 * Copyright (c) 1982, 1986, 1990, 1993, 1995
 *	Regents of the University of California.  All rights reserved.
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
 */
/* </LICENSES> */

/* <CODE> */
//! IPv6 protocol control blocks: binding, connecting, lookups and notifications of
//! `INP_IPV6` pcbs: `netinet6/in6_pcb.c` (prototypes in `<netinet/in_pcb.h>`), the kernel's
//! since N6.5c (`kernel::netinet6::in6_pcb`), with LZ's signatures for `bsd`'s callers.
//!
//! Upstream: sys/netinet6/in6_pcb.c @ 3ce1f3f79392
//!
//! The licence block carries the NRL notice with its advertising clause, accepted as
//! BSD-4 (`.claude/rules/scope-and-stubs.md`).
//!
//! The lookups and the IPv6 hash are the kernel's since N6.4c1 (D-17's first half), the rest
//! (the address checks, connecting, the addresses of `getsockname(2)`/`getpeername(2)`, the
//! notifications, the route, the accepted connection's addresses) since N6.5c, with
//! `in_pcb.c`'s `#ifdef INET6` branches (`netinet/in_pcb.rs`'s adapters call the kernel's
//! `in_pcbbind_locked`, `in_pcbconnect` and `in_pcbrtentry` for both families). These
//! adapters take `bsd`'s shapes: the `&'static Inpcb` held by a count, the name mbuf, the
//! net lock's proof made through the `SaToken` (the hash's, the address check's and the
//! notification's went with their last callers, raw IPv6 and divert6, at N6.6b1: their tests
//! call the kernel's).
//!
//! ## Deviations
//! - `NSTOEPLITZ` is configured: the flow id of a connected or accepted pcb is the kernel's
//!   (`in6_pcb_newflow` at the end of `in6_pcbconnect` and `in6_pcbset_addr`, N6.6a1).

use core::mem::size_of;

use crate::kern::subr_prf::panic;
use crate::netinet::in_pcb::{Inpcb, Inpcbtable};
use crate::sys::errno::Errno;
use crate::sys::mbuf::{Mbuf, mut_of};
use kernel::netinet::in_pcb as k;
use kernel::netinet6::in6_pcb as k6;
use sysdefs::netinet6::in6::{In6Addr, SockaddrIn6};

pub use kernel::netinet6::in6_pcb::ZEROIN6_ADDR;

impl k::Hdr6 for crate::netinet::ip6::Ip6Hdr {
    fn from_bytes(b: [u8; 40]) -> Self {
        let mut src = [0; 16];
        let mut dst = [0; 16];
        src.copy_from_slice(&b[8..24]);
        dst.copy_from_slice(&b[24..40]);
        Self {
            ip6_flow: u32::from_ne_bytes([b[0], b[1], b[2], b[3]]),
            ip6_plen: u16::from_ne_bytes([b[4], b[5]]),
            ip6_nxt: b[6],
            ip6_hlim: b[7],
            ip6_src: In6Addr::new(src),
            ip6_dst: In6Addr::new(dst),
        }
    }
    fn to_bytes(&self) -> [u8; 40] {
        let mut b = [0; 40];
        b[0..4].copy_from_slice(&self.ip6_flow.to_ne_bytes());
        b[4..6].copy_from_slice(&self.ip6_plen.to_ne_bytes());
        b[6] = self.ip6_nxt;
        b[7] = self.ip6_hlim;
        b[8..24].copy_from_slice(&self.ip6_src.s6_addr);
        b[24..40].copy_from_slice(&self.ip6_dst.s6_addr);
        b
    }
}

/// Writes `sin6` as the address in `nam` (`nam->m_len = sizeof(struct sockaddr_in6)`, the
/// structure at `mtod(nam)`).
fn set_nam6(nam: &Mbuf, sin6: SockaddrIn6) {
    let nam = mut_of(nam);
    nam.m_len().set(size_of::<SockaddrIn6>() as u32);
    // An `MT_SONAME` mbuf of `MLEN` bytes, writable: the C's store cannot fail.
    let written = nam
        .data_mut()
        .is_some_and(|d| hal::mem::pod::put(d, 0, &sin6));
    if !written {
        panic(format_args!("set_nam6: a name mbuf without room"));
    }
}

/// `in6_setsockaddr(inp, nam)`: the kernel's local address of `inp`, into `nam`. This
/// services the getsockname(2) call.
pub fn in6_setsockaddr(inp: &Inpcb, nam: &Mbuf) {
    set_nam6(nam, k6::in6_setsockaddr(inp));
}

/// `in6_setpeeraddr(inp, nam)`: the kernel's foreign address of `inp`, into `nam`. This
/// services the getpeername(2) call.
pub fn in6_setpeeraddr(inp: &Inpcb, nam: &Mbuf) {
    set_nam6(nam, k6::in6_setpeeraddr(inp));
}

/// `in6_pcblookup`: the connected control block for `faddr.fport <-> laddr.lport`,
/// referenced (the kernel's lookup, held as `bsd` holds a pcb).
pub fn in6_pcblookup(
    table: &Inpcbtable,
    faddr: &In6Addr,
    fport: u16,
    laddr: &In6Addr,
    lport: u16,
    rtable: u32,
) -> Option<&'static Inpcb> {
    // The answer's count taken before the mutex is let go (in6_pcb.c:692-693).
    // The hash before the mutex (in6_pcb.c:680-683).
    let rdomain = kernel::net::rtable::rtable_l2(rtable);
    let (f, l) = (faddr.s6_addr, laddr.s6_addr);
    let hash = k6::in6_pcbhash(table, rdomain, &f, fport, &l, lport);
    let mut g = table.lock();
    let inp = k6::in6_pcbhash_lookup(&mut g, hash, rdomain, &f, fport, &l, lport);
    let inp = inp.map(|h| crate::netinet::in_pcb::legacy_hold(h, &g));
    drop(g);
    inp
}

/// `in6_pcblookup_listen`: the listening control block for `laddr.lport_arg`, referenced.
pub fn in6_pcblookup_listen(
    table: &Inpcbtable,
    laddr: &In6Addr,
    lport_arg: u16,
    m: Option<&Mbuf>,
    rtable: u32,
) -> Option<&'static Inpcb> {
    // pf's divert key before the mutex, the count before it is let go.
    let l = k6::in6_pcblookup_listen_keys(table, laddr, lport_arg, m, rtable)?;
    let mut g = table.lock();
    let inp = k6::in6_pcblookup_listen_held(&mut g, table, &l);
    let inp = inp.map(|h| crate::netinet::in_pcb::legacy_hold(h, &g));
    drop(g);
    inp
}

/// `in6_pcbset_addr(inp, fsin6, lsin6, rtableid)`: the kernel's (which sets the flow id).
pub fn in6_pcbset_addr(
    inp: &'static Inpcb,
    fsin6: &SockaddrIn6,
    lsin6: &SockaddrIn6,
    rtableid: u32,
) -> Result<(), Errno> {
    k6::in6_pcbset_addr(inp, fsin6, lsin6, rtableid)
}
/* </CODE> */

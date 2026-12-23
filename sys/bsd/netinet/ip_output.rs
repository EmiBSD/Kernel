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
 * Copyright (c) 1982, 1986, 1988, 1990, 1993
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
 *	@(#)ip_output.c	8.3 (Berkeley) 1/21/94
 */
/* </LICENSES> */

/* <CODE> */
//! IPv4 output as `bsd`'s last callers know it: `ip_output`, fragmentation and the header's
//! checksum with LZ's signatures over the kernel's (`kernel::netinet::ip_output`, N6.4a and
//! N6.4c1), for `bsd`'s pf and pfsync until their step of N8.7. IPsec's half
//! (`ip_output_ipsec_lookup`, `ip_output_ipsec_send`, `ip_output_ipsec_pmtu_update`) went with
//! IPsec (N8.7).
//!
//! Upstream: sys/netinet/ip_output.c @ 3ce1f3f79392
//!
//! `ip_ctloutput` (the `pr_ctloutput` of UDP and, behind `rip_ctloutput` and
//! `tcp_ctloutput`, of raw IP and TCP) is the kernel's alone since N6.6b1: its last `bsd`
//! caller, raw IP, moved, and the adapter that lent it the socket's IPv4 options went.
//!
//! Status: `ported` (M7b output path, M9a socket options); the output path the kernel's
//! since N6.4a, the socket options since N6.4c1.
//!
//! ## Deviations
//! - `ip_output`'s `struct route *`, `struct ip_moptions *` and `const struct ipsec_level
//!   *seclevel` are `Option`s; the error is a `Result`. The packet (and `opt`) are
//!   `&'static Mbuf`s, handed to the kernel's `ip_output` (the packet unparked, consumed),
//!   with the multicast options' interface, TTL and loopback switch lent as the kernel's
//!   `IpMoptions`.

use kernel::netinet::ip_ipsp::IpsecLevel;

use crate::net::if_var::Ifnet;
use crate::net::route::Route;
use crate::netinet::ip_var::IpMoptions;
use crate::sys::errno::Errno;
use crate::sys::mbuf::{Mbuf, MbufList, mut_of, unpark};

/// `ip_output(m, opt, ro, flags, imo, seclevel, ipsecflowinfo)`: IP output, the kernel's
/// (`kernel::netinet::ip_output::ip_output`) for `bsd`'s callers: the parked packet `m`
/// handed over (consumed), the socket's multicast options lent as the kernel's view, the net
/// lock the caller holds proved through the `SaToken`.
pub fn ip_output(
    m: &'static Mbuf,
    opt: Option<&Mbuf>,
    ro: Option<&mut Route>,
    flags: i32,
    imo: Option<&IpMoptions>,
    seclevel: Option<&IpsecLevel>,
    ipsecflowinfo: u32,
) -> Result<(), Errno> {
    kernel::netinet::ip_output::ip_output(
        unpark(m),
        opt.map(Mbuf::data),
        ro,
        flags,
        imo,
        seclevel,
        ipsecflowinfo,
        crate::net::if_::net_held("ip_output").net(),
    )
}

/// `ip_fragment`: splits `m0` into fragments for `mtu` on `ml`, the first (trimmed) one
/// first; on failure every fragment is freed (the kernel's, over `bsd`'s list).
pub fn ip_fragment(m0: &'static Mbuf, ml: &MbufList, ifp: &Ifnet, mtu: u64) -> Result<(), Errno> {
    // `u_long mtu`: the interfaces' and the routes' MTUs are `u_int`s.
    let mtu = u32::try_from(mtu).unwrap_or(u32::MAX);
    ml.change(|l| kernel::netinet::ip_output::ip_fragment(unpark(m0), l, ifp, mtu))
}

/// `in_hdr_cksum_out`: the IP header checksum, by the interface if it can or in software (the
/// kernel's, on the packet `bsd`'s caller owns).
pub fn in_hdr_cksum_out(m: &Mbuf, ifp: Option<&Ifnet>) {
    kernel::netinet::ip_output::in_hdr_cksum_out(mut_of(m), ifp);
}
/* </CODE> */

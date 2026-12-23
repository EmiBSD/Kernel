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
//! IPv6 output as `bsd`'s last callers know it: `ip6_output`, fragmentation and the output
//! checksums with LZ's signatures over the kernel's (`kernel::netinet6::ip6_output`, N6.5c;
//! the socket options' adapters, `ip6_ctloutput` and `ip6_raw_ctloutput`, went with raw IPv6
//! at N6.6b1), for `bsd`'s pf and pfsync until their step of N8.7. IPsec's half
//! (`ip6_output_ipsec_lookup`, `ip6_output_ipsec_send`, `ip6_output_ipsec_pmtu_update`) went
//! with IPsec (N8.7).
//!
//! Upstream: sys/netinet6/ip6_output.c @ 3ce1f3f79392
//!
//! ## Deviations
//! - `ip6_output`'s `struct route *`, `struct ip6_pktopts *`, `struct ip6_moptions *` and
//!   `const struct ipsec_level *` are `Option`s; the error is a `Result`. The packet is a
//!   `&'static Mbuf`, handed to the kernel's `ip6_output` (unparked, consumed), the options
//!   lent as the kernel's view (`Ip6Pktopts::as_opts`), the net lock the caller holds proved
//!   through the `SaToken`.

use kernel::netinet::ip_ipsp::IpsecLevel;

use crate::net::if_::net_held;
use crate::net::if_var::Ifnet;
use crate::net::route::Route;
use crate::netinet6::ip6_var::{Ip6Moptions, Ip6Pktopts};
use crate::sys::errno::Errno;
use crate::sys::mbuf::{Mbuf, MbufList, mut_of, unpark};

/// `ip6_output(m, opt, ro, flags, im6o, seclevel)`: IP6 output, the kernel's
/// (`kernel::netinet6::ip6_output::ip6_output`) for `bsd`'s callers: the parked packet `m`
/// handed over (consumed), the options lent as the kernel's view, the net lock the caller
/// holds proved through the `SaToken`.
pub fn ip6_output(
    m: &'static Mbuf,
    opt: Option<&Ip6Pktopts>,
    ro: Option<&mut Route>,
    flags: i32,
    im6o: Option<&Ip6Moptions>,
    seclevel: Option<&IpsecLevel>,
) -> Result<(), Errno> {
    kernel::netinet6::ip6_output::ip6_output(
        unpark(m),
        opt.map(Ip6Pktopts::as_opts),
        ro,
        flags,
        im6o,
        seclevel,
        net_held("ip6_output").net(),
    )
}

/// `ip6_fragment(m0, ml, hlen, nextproto, mtu)`: splits `m0` into fragments for `mtu` on `ml`
/// (the kernel's, over `bsd`'s list); consumes the packet, on error `ml` is purged.
pub fn ip6_fragment(
    m0: &'static Mbuf,
    ml: &MbufList,
    hlen: i32,
    nextproto: u8,
    mtu: u64,
) -> Result<(), Errno> {
    ml.change(|l| kernel::netinet6::ip6_output::ip6_fragment(unpark(m0), l, hlen, nextproto, mtu))
}

/// `in6_proto_cksum_out`: the upper-layer checksum of an outgoing packet (the kernel's, on the
/// packet `bsd`'s caller owns).
pub fn in6_proto_cksum_out(m: &Mbuf, ifp: Option<&Ifnet>) {
    kernel::netinet6::ip6_output::in6_proto_cksum_out(mut_of(m), ifp);
}
/* </CODE> */

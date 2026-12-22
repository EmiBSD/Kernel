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
 * Copyright (c) 2001 Jean-Jacques Bernard-Gundol (jj@wabbitt.org)
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *   notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *   notice, this list of conditions and the following disclaimer in the
 *   documentation and/or other materials provided with the distribution.
 * 3. The name of the author may not be used to endorse or promote products
 *   derived from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! The parts of IPComp that read no security association (`netinet/ip_ipcomp.c`, RFC 3173): the
//! header of an outgoing packet ([`ipcomp_header`]) and IPComp's counters. The removal of an
//! incoming one is `ip_esp.rs`'s `ipsec_strip_header`; the transform itself is N8.6c1b's.
//!
//! Upstream: sys/netinet/ip_ipcomp.h @ 3ce1f3f79392
//! Upstream: sys/netinet/ip_ipcomp.c @ 3ce1f3f79392
//! LZ: sys/netinet/ip_ipcomp.rs@e8249449d905
//!
//! The two C files carry the same licence, kept once above. Written beside `bsd`'s running copy
//! and not wired yet (N8.6c1a): nothing calls it until N8.7's flip (`docs/SCAFFOLDING.md`).
//!
//! ## Redesign
//! - `struct ipcomp` is the four bytes that go on the wire: the C fills the structure in the
//!   mbuf through `mtod`, LZ through a raw pointer.
//! - `ipcompcounters` is the per-CPU [`IPCOMPCOUNTERS`] (LZ: an array of atomics in
//!   `ipsec_input.rs`).

use hal::sync::percpu::Counters;

use sysdefs::netinet::ip_ipcomp::{IpcompCounters, Ipcompstat};

/// `IPCOMP_HLENGTH`: the length of the IPComp header.
pub const IPCOMP_HLENGTH: usize = 4;

/// `IPCOMPS_NCOUNTERS`: the number of IPComp's counters.
pub const IPCOMPS_NCOUNTERS: usize = IpcompCounters::IpcompsNcounters as usize;

/// `ipcompcounters`: IPComp's statistics, per CPU.
pub static IPCOMPCOUNTERS: Counters<IPCOMPS_NCOUNTERS> = Counters::new();

/// `ipcompstat_inc(c)`.
#[inline]
pub fn ipcompstat_inc(c: IpcompCounters) {
    IPCOMPCOUNTERS.inc(c as usize);
}

/// `ipcompstat_add(c, v)`.
#[inline]
pub fn ipcompstat_add(c: IpcompCounters, v: u64) {
    IPCOMPCOUNTERS.add(c as usize, v);
}

/// The IPComp header of a packet whose payload was the protocol `nh`: `nh`, a zero of flags and
/// the 16-bit CPI, which is the low half of the SA's `spi` (network order, as `tdb_spi`).
pub const fn ipcomp_header(nh: u8, spi: u32) -> [u8; IPCOMP_HLENGTH] {
    let [_, _, hi, lo] = spi.to_ne_bytes();
    [nh, 0, hi, lo]
}

// The counters are the structure's words, in its order.
const _: () = assert!(size_of::<Ipcompstat>() == IPCOMPS_NCOUNTERS * size_of::<u64>());
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::{assert, assert_eq};

    use super::*;

    #[test]
    fn the_header_carries_the_low_half_of_the_spi() {
        for (nh, spi, want) in [
            (4u8, 0x0000_1234u32, [4u8, 0, 0x12, 0x34]),
            (6, 0x0000_00ff, [6, 0, 0, 0xff]),
            (41, 0xdead_beef, [41, 0, 0xbe, 0xef]),
            // CPI 2, the well-known one of deflate.
            (17, 2, [17, 0, 0, 2]),
        ] {
            assert_eq!(ipcomp_header(nh, spi.to_be()), want);
        }
    }

    #[test]
    fn the_counters_index_the_structure_in_the_c_order() {
        assert_eq!(IPCOMPS_NCOUNTERS, 17);
        let before = IPCOMPCOUNTERS.read();
        ipcompstat_inc(IpcompCounters::IpcompsMinlen);
        ipcompstat_add(IpcompCounters::IpcompsObytes, 1400);
        let after = IPCOMPCOUNTERS.read();
        assert!(after[15] > before[15] && after[11] >= before[11] + 1400);
    }
}
/* </TESTS> */

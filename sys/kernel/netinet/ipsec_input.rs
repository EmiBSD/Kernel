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
 * The authors of this code are John Ioannidis (ji@tla.org),
 * Angelos D. Keromytis (kermit@csd.uch.gr) and
 * Niels Provos (provos@physnet.uni-hamburg.de).
 *
 * This code was written by John Ioannidis for BSD/OS in Athens, Greece,
 * in November 1995.
 *
 * Ported to OpenBSD and NetBSD, with additional transforms, in December 1996,
 * by Angelos D. Keromytis.
 *
 * Additional transforms and features in 1997 and 1998 by Angelos D. Keromytis
 * and Niels Provos.
 *
 * Additional features in 1999 by Angelos D. Keromytis.
 *
 * Copyright (C) 1995, 1996, 1997, 1998, 1999 by John Ioannidis,
 * Angelos D. Keromytis and Niels Provos.
 * Copyright (c) 2001, Angelos D. Keromytis.
 *
 * Permission to use, copy, and modify this software with or without fee
 * is hereby granted, provided that this entire notice is included in
 * all copies of any software which is or includes a copy or
 * modification of this software.
 * You may use this code under the GNU public license if you so wish. Please
 * contribute changes back to the authors under this freer than GPL license
 * so that we may further the use of strong encryption without limitations to
 * all.
 *
 * THIS SOFTWARE IS BEING PROVIDED "AS IS", WITHOUT ANY EXPRESS OR
 * IMPLIED WARRANTY. IN PARTICULAR, NONE OF THE AUTHORS MAKES ANY
 * REPRESENTATION OR WARRANTY OF ANY KIND CONCERNING THE
 * MERCHANTABILITY OF THIS SOFTWARE OR ITS FITNESS FOR ANY PARTICULAR
 * PURPOSE.
 */
/* </LICENSES> */

/* <CODE> */
//! IPsec input processing: `netinet/ipsec_input.c`'s walk over the extension headers of an
//! IPv6 packet, [`ipsec_protoff`]. The rest of the file (the input of ESP, AH and IPComp and
//! its sysctls) is written by N8.6c2b, over the kernel's `Tdb`; until then it is `bsd`'s.
//!
//! Upstream: sys/netinet/ipsec_input.c @ 3ce1f3f79392
//! LZ: sys/netinet/ipsec_input.rs@e8249449d905
//!
//! Status: unwired until N8.7 (decision 59).
//!
//! ## Deviations
//! - A header chain that ends past the packet is a malformed packet (-1): the C's
//!   `m_copydata` is `panic(9)` there. No caller reaches it: `ip_deliver` drops a packet
//!   shorter than its offset (ip_input.c:809), and every header the walk crosses to reach
//!   that offset is 8 bytes at least, so each two-byte copy is inside the packet.
//!
//! ## Redesign
//! - The C's `do` .. `while` over a `struct ip6_ext` copied out of the chain at each step ->
//!   the same walk with the bound checked before the copy; one function for both families.

use core::mem::{offset_of, size_of};

use sysdefs::net::socket::{AF_INET, AF_INET6};
use sysdefs::netinet::in_::IPPROTO_AH;
use sysdefs::netinet::ip::Ip;
use sysdefs::netinet::ip6::{Ip6Ext, Ip6Hdr};

use crate::net::if_::unhandled_af;
use crate::net::mbuf::{Mbuf, m_copydata};
use crate::netinet6::ip6_output::ip6_load;

/// `ipsec_protoff(m, off, af)`: find the offset of the next protocol field in the header
/// before the one at `off`: the IPv4 header's `ip_p`, or the `ip6_nxt` or `ip6e_nxt` that
/// leads to `off` in the packet's IPv6 header chain; -1 for a chain with no header there.
/// The IPv6 header is in the first mbuf.
pub fn ipsec_protoff(m: &Mbuf, off: i32, af: i32) -> i32 {
    const INET: i32 = AF_INET as i32;
    const INET6: i32 = AF_INET6 as i32;
    const HDR: i32 = size_of::<Ip6Hdr>() as i32;
    const EXT: i32 = size_of::<Ip6Ext>() as i32;

    match af {
        INET => return offset_of!(Ip, ip_p) as i32,
        INET6 => {}
        _ => unhandled_af(af),
    }

    if off < HDR {
        return -1;
    }

    if off == HDR {
        return offset_of!(Ip6Hdr, ip6_nxt) as i32;
    }

    // Chase down the header chain...
    let mut protoff = HDR;
    let mut nxt = i32::from(ip6_load(m).ip6_nxt);

    loop {
        if m.m_pkthdr().len.get() - protoff < EXT {
            return -1;
        }
        let mut ext = [0u8; size_of::<Ip6Ext>()];
        m_copydata(m, protoff, &mut ext);
        let len = i32::from(ext[offset_of!(Ip6Ext, ip6e_len)]);

        // Never less than 8: the walk ends.
        let end = protoff
            + if nxt == IPPROTO_AH {
                (len + 2) << 2
            } else {
                (len + 1) << 3
            };
        if end == off {
            return protoff + offset_of!(Ip6Ext, ip6e_nxt) as i32;
        }
        // Malformed packet check
        if end > off {
            return -1;
        }

        nxt = i32::from(ext[offset_of!(Ip6Ext, ip6e_nxt)]);
        protoff = end;
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests for `ipsec_protoff`: the chains of LZ's test, and random chains against a
    // walk over the packet's bytes.

    use std::vec::Vec;

    use sysdefs::netinet::in_::{IPPROTO_DSTOPTS, IPPROTO_ESP, IPPROTO_HOPOPTS, IPPROTO_ROUTING};

    use super::*;
    use crate::net::mbuf::m_pullup;
    use crate::net::mbuf::{MbufBox, m_devget};

    const V6: i32 = AF_INET6 as i32;

    /// An IPv6 header whose next header is `nxt`, then `rest`.
    fn bytes(nxt: i32, rest: &[u8]) -> Vec<u8> {
        let mut b = std::vec![0u8; 40];
        b[0] = 0x60;
        b[4..6].copy_from_slice(&(rest.len() as u16).to_be_bytes());
        b[6] = nxt as u8;
        b.extend_from_slice(rest);
        b
    }

    fn packet(b: &[u8]) -> MbufBox {
        m_pullup(m_devget(b, 0).expect("a packet"), 40).expect("a header")
    }

    /// An extension header of `len` bytes (a multiple of 8, or of 4 for AH) before `nxt`.
    fn ext(nxt: i32, len: usize, ah: bool) -> Vec<u8> {
        let mut e = std::vec![0xaa; len];
        e[0] = nxt as u8;
        e[1] = if ah { len / 4 - 2 } else { len / 8 - 1 } as u8;
        e
    }

    #[test]
    fn the_field_that_leads_to_an_offset_is_found() {
        let _g = crate::net::mbuf::tests::setup();
        let m = packet(&bytes(IPPROTO_ESP, &[0; 16]));
        assert_eq!(ipsec_protoff(&m, 20, i32::from(AF_INET)), 9);
        assert_eq!(ipsec_protoff(&m, 40, V6), 6);
        for off in [i32::MIN, -1, 0, 20, 39] {
            assert_eq!(ipsec_protoff(&m, off, V6), -1, "{off}");
        }

        let mut rest = ext(IPPROTO_DSTOPTS, 8, false);
        rest.extend(ext(IPPROTO_AH, 16, false));
        rest.extend(ext(IPPROTO_ROUTING, 24, true));
        rest.extend(ext(IPPROTO_ESP, 8, false));
        rest.extend([0; 16]);
        let m = packet(&bytes(IPPROTO_HOPOPTS, &rest));
        for (off, want) in [(48, 40), (64, 48), (88, 64), (96, 88)] {
            assert_eq!(ipsec_protoff(&m, off, V6), want, "{off}");
        }
        for off in [41, 44, 47, 52, 56, 63, 80, 95] {
            assert_eq!(ipsec_protoff(&m, off, V6), -1, "{off}");
        }
        // A chain that runs past the packet, which the C's m_copydata would panic on.
        let m = packet(&bytes(IPPROTO_HOPOPTS, &ext(IPPROTO_ESP, 8, false)));
        assert_eq!(ipsec_protoff(&m, 48, V6), 40);
        assert_eq!(ipsec_protoff(&m, 100, V6), -1);
        assert_eq!(ipsec_protoff(&m, i32::MAX, V6), -1);
        let m = packet(&bytes(IPPROTO_HOPOPTS, &[IPPROTO_ESP as u8]));
        assert_eq!(ipsec_protoff(&m, 48, V6), -1, "half a header");
    }

    #[test]
    #[should_panic(expected = "unhandled af")]
    fn another_family_is_a_panic() {
        let _g = crate::net::mbuf::tests::setup();
        let _ = ipsec_protoff(&packet(&bytes(0, &[])), 40, 17);
    }

    #[test]
    fn random_chains_agree_with_a_list_of_their_headers() {
        let _g = crate::net::mbuf::tests::setup();
        crate::testutil::set_random_seed(0x0ff5e7);
        let rnd = |n: usize| hal::random::arc4random() as usize % n;
        for _ in 0..1000 {
            let kinds = [
                IPPROTO_HOPOPTS,
                IPPROTO_DSTOPTS,
                IPPROTO_ROUTING,
                IPPROTO_AH,
            ];
            let n = 1 + rnd(6);
            let mut types: Vec<i32> = (0..n).map(|_| kinds[rnd(4)]).collect();
            types.push(IPPROTO_ESP);
            // Where each header starts, and the field that names it.
            let mut rest = Vec::new();
            let mut at = std::vec![(40usize, 6i32)];
            for w in types.windows(2) {
                let ah = w[0] == IPPROTO_AH;
                let len = if ah { 8 + 4 * rnd(9) } else { 8 + 8 * rnd(5) };
                let field = (40 + rest.len()) as i32;
                rest.extend(ext(w[1], len, ah));
                at.push((40 + rest.len(), field));
            }
            rest.extend([0; 8]);
            let b = bytes(types[0], &rest);
            let m = packet(&b);
            for off in 0..b.len() {
                let want = at.iter().find(|h| h.0 == off).map_or(-1, |h| h.1);
                // Inside the last header the walk reads the ESP header's bytes as an
                // extension's; the C does as well: only an offset that is a header is asked
                // for there.
                if off <= at[at.len() - 1].0 {
                    assert_eq!(ipsec_protoff(&m, off as i32, V6), want, "{off} in {b:?}");
                }
            }
        }
    }
}
/* </TESTS> */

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
 * Copyright (c) 2001 Daniel Hartmeier
 * Copyright (c) 2002 - 2013 Henning Brauer <henning@openbsd.org>
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 *    - Redistributions of source code must retain the above copyright
 *      notice, this list of conditions and the following disclaimer.
 *    - Redistributions in binary form must reproduce the above
 *      copyright notice, this list of conditions and the following
 *      disclaimer in the documentation and/or other materials provided
 *      with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
 * FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * COPYRIGHT HOLDERS OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
 * BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN
 * ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 *
 * Effort sponsored in part by the Defense Advanced Research Projects
 * Agency (DARPA) and Air Force Research Laboratory, Air Force
 * Materiel Command, USAF, under agreement number F30602-01-2-0537.
 *
 */
/* </LICENSES> */

/* <CODE> */
//! The incremental checksums of pf's rewrites (`pf.c`, N8.5e): a transport checksum fixed up
//! for a changed word or address (RFC 1624), and the patches that change a field of a packet
//! and its checksum together.
//!
//! Upstream: sys/net/pf.c @ 3ce1f3f79392
//! LZ: sys/net/pf.rs@e8249449d905
//!
//! ## Deviations
//! - The unaligned patches take the word path when the field starts on an even byte of the
//!   packet (`hi`) and the byte path otherwise, on every machine. The C also asks whether the
//!   pointer is aligned (`ALIGNED_POINTER`), which depends on where its caller's local copy
//!   landed; here a field is a byte array and has no alignment to ask for. Both paths write the
//!   same checksum: they add the same terms, and on a little-endian machine, which ours are,
//!   also the same one of zero's two representations (`the_paths_write_the_same_zero`).
//!
//! ## Redesign
//! - A patched field is a location of the descriptor ([`PfLoc`]) or, in the `_at` forms, bytes
//!   the caller holds apart from it (an option copied out of the packet, a field of a quoted
//!   packet's own descriptor); LZ's `_pd` variants, for a checksum the descriptor locates, are
//!   [`PfPdesc::with_pcksum`] around the plain functions.
//! - `pf_patch_32`'s refusal of UDP stays the C's `panic(9)`.
//!
//! The arithmetic: a one's complement sum is kept in the low half of a 32-bit word, its
//! carries (or the borrow of a subtraction) in the high half, and folded back in: once after
//! one term, twice after an address's sixteen. The byte order does not matter, since swapping
//! the bytes of every term swaps the bytes of the sum.

use sysdefs::base::endian::htons;
use sysdefs::base::types::SaFamily;
use sysdefs::net::pfvar::PfAddr;
use sysdefs::net::socket::{AF_INET, AF_INET6};
use sysdefs::netinet::in_::IPPROTO_UDP;

use crate::assert::kpanic;
use crate::net::if_::unhandled_af;
use crate::net::pf::pd::{PfLoc, PfPdesc};

/// `PF_HI`: a byte that is the high half of its 16-bit word in the packet (an even offset).
pub(crate) const PF_HI: bool = true;
/// `PF_LO`.
pub(crate) const PF_LO: bool = !PF_HI;

/// `PF_ALGNMNT(off)`: which half of its word the byte at `off` is.
pub(crate) const fn pf_algnmnt(off: usize) -> bool {
    off.is_multiple_of(2) == PF_HI
}

/// `proto == IPPROTO_UDP`, whose checksum 0 means "none".
fn is_udp(proto: u8) -> bool {
    i32::from(proto) == IPPROTO_UDP
}

/// Stores the folded sum `x`: UDP keeps an absent checksum absent and never writes a zero.
fn cksum_store(cksum: &mut u16, x: u32, proto: u8) {
    if is_udp(proto) {
        if *cksum == 0 {
            return;
        }
        if x == 0 {
            *cksum = 0xffff;
            return;
        }
    }
    *cksum = x as u16;
}

/// `pf_cksum_fixup`: the checksum after a covered word changed from `was` to `now`.
pub(crate) fn pf_cksum_fixup(cksum: &mut u16, was: u16, now: u16, proto: u8) {
    let x = (u32::from(*cksum) + u32::from(was)).wrapping_sub(u32::from(now));
    let x = x.wrapping_add(x >> 16) & 0xffff;
    cksum_store(cksum, x, proto);
}

/// `pf_cksum_uncover`: takes out of `cksum` a part of its coverage, whose own checksum is
/// `covered_cksum`.
pub(crate) fn pf_cksum_uncover(cksum: &mut u16, covered_cksum: u16, proto: u8) {
    pf_cksum_fixup(cksum, !covered_cksum, 0, proto);
}

/// `pf_cksum_cover`: adds to the coverage of `cksum` data it did not cover, whose own checksum
/// is `uncovered_cksum`.
pub(crate) fn pf_cksum_cover(cksum: &mut u16, uncovered_cksum: u16, proto: u8) {
    pf_cksum_fixup(cksum, 0, !uncovered_cksum, proto);
}

/// `pf_cksum_fixup_a`: the checksum after a covered address of family `af`, on an even offset
/// of its packet, changed from `a` to `an`.
pub(crate) fn pf_cksum_fixup_a(cksum: &mut u16, a: &PfAddr, an: &PfAddr, af: SaFamily, proto: u8) {
    let words = match af {
        AF_INET => 2,
        AF_INET6 => 8,
        _ => unhandled_af(i32::from(af)),
    };
    let mut x = u32::from(*cksum);
    for i in 0..words {
        x += u32::from(a.addr16(i)) + u32::from(!an.addr16(i));
    }
    // At most sixteen carries: two folds.
    x = (x & 0xffff) + (x >> 16);
    x = (x & 0xffff) + (x >> 16);
    cksum_store(cksum, x, proto);
}

/// `*pd->pcksum` fixed up for a word of the packet's protocol, changed from `was` to `now`.
fn fixup(pd: &mut PfPdesc<'_>, was: u16, now: u16) {
    let proto = pd.proto;
    pd.with_pcksum(|c| pf_cksum_fixup(c, was, now, proto));
}

/// `pf_patch_8` of a byte outside `pd`: `f` becomes `v`, the packet's checksum follows; the
/// number of fields rewritten. `hi` is the byte's half of its word ([`PF_HI`], [`PF_LO`]).
pub(crate) fn pf_patch_8_at(pd: &mut PfPdesc<'_>, f: &mut u8, v: u8, hi: bool) -> u32 {
    if *f == v {
        return 0;
    }
    let word = |b: u8| htons(u16::from(b) << if hi { 8 } else { 0 });
    fixup(pd, word(*f), word(v));
    *f = v;
    1
}

/// `pf_patch_8` of the byte at `f`.
pub(crate) fn pf_patch_8(pd: &mut PfPdesc<'_>, f: PfLoc, v: u8, hi: bool) -> u32 {
    let mut b = pd.ld8(f);
    let rewrite = pf_patch_8_at(pd, &mut b, v, hi);
    if rewrite != 0 {
        pd.st8(f, b);
    }
    rewrite
}

/// `pf_patch_16` of a field outside `pd`, on an even offset of its packet.
pub(crate) fn pf_patch_16_at(pd: &mut PfPdesc<'_>, f: &mut [u8; 2], v: u16) -> u32 {
    let was = u16::from_ne_bytes(*f);
    if was == v {
        return 0;
    }
    fixup(pd, was, v);
    *f = v.to_ne_bytes();
    1
}

/// `pf_patch_16` of the field at `f`, on an even offset of its packet.
pub(crate) fn pf_patch_16(pd: &mut PfPdesc<'_>, f: PfLoc, v: u16) -> u32 {
    let mut b = pd.ld16(f).to_ne_bytes();
    let rewrite = pf_patch_16_at(pd, &mut b, v);
    if rewrite != 0 {
        pd.st16(f, v);
    }
    rewrite
}

/// `pf_patch_16_unaligned` of a field outside `pd` at any offset of its packet: `hi` is the
/// half of its first byte.
pub(crate) fn pf_patch_16_unaligned(
    pd: &mut PfPdesc<'_>,
    f: &mut [u8; 2],
    v: u16,
    hi: bool,
) -> u32 {
    if hi {
        return pf_patch_16_at(pd, f, v);
    }
    patch_bytes(pd, f, &v.to_ne_bytes(), hi)
}

/// The byte path of the unaligned patches: each byte alone, its half alternating from `hi`.
fn patch_bytes(pd: &mut PfPdesc<'_>, f: &mut [u8], v: &[u8], hi: bool) -> u32 {
    let mut rewrite = 0;
    for (i, (fb, vb)) in f.iter_mut().zip(v).enumerate() {
        rewrite += pf_patch_8_at(pd, fb, *vb, hi == pf_algnmnt(i));
    }
    rewrite
}

/// `pf_patch_32` of a field outside `pd`, on an even offset of its packet. Never for UDP,
/// whose zero checksum the two half fixups would not keep apart: `panic(9)`, as the C.
pub(crate) fn pf_patch_32_at(pd: &mut PfPdesc<'_>, f: &mut [u8; 4], v: u32) -> u32 {
    if is_udp(pd.proto) {
        kpanic(format_args!("pf_patch_32: udp"));
    }
    // `*f != v` is not asked: true at every use.
    let was = u32::from_ne_bytes(*f);
    fixup(pd, (was >> 16) as u16, (v >> 16) as u16);
    fixup(pd, was as u16, v as u16);
    *f = v.to_ne_bytes();
    1
}

/// `pf_patch_32` of the field at `f`, on an even offset of its packet.
pub(crate) fn pf_patch_32(pd: &mut PfPdesc<'_>, f: PfLoc, v: u32) -> u32 {
    let mut b = pd.ld32(f).to_ne_bytes();
    let rewrite = pf_patch_32_at(pd, &mut b, v);
    pd.st32(f, v);
    rewrite
}

/// `pf_patch_32_unaligned` of a field outside `pd` at any offset of its packet: `hi` is the
/// half of its first byte.
pub(crate) fn pf_patch_32_unaligned(
    pd: &mut PfPdesc<'_>,
    f: &mut [u8; 4],
    v: u32,
    hi: bool,
) -> u32 {
    if hi {
        return pf_patch_32_at(pd, f, v);
    }
    patch_bytes(pd, f, &v.to_ne_bytes(), hi)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use super::*;
    use crate::net::pf::pd::testpd::{
        ICMP, ICMP6, Rng, TCP, UDP, cksum, cksum_off, contents, desc, flush, ip, setup,
    };
    use crate::netinet::in_cksum::in_cksum;

    /// A seeded packet of family `af` and protocol `proto`, its checksum right.
    fn packet(r: &mut Rng, af: u8, proto: u8) -> Vec<u8> {
        let (mut a, mut b) = ([0u8; 16], [0u8; 16]);
        a.copy_from_slice(&r.bytes(16));
        b.copy_from_slice(&r.bytes(16));
        // Not link-local or multicast: the pseudo header leaves an embedded scope out.
        (a[0], b[0]) = (0x20, 0x20);
        let n = 20 + r.below(40);
        ip(af, proto, &a, &b, &r.bytes(n))
    }

    const KINDS: [(u8, u8); 6] = [
        (AF_INET, TCP),
        (AF_INET, UDP),
        (AF_INET, ICMP),
        (AF_INET6, TCP),
        (AF_INET6, UDP),
        (AF_INET6, ICMP6),
    ];

    /// Every patch leaves the checksum a full recomputation gives, for both families and
    /// every protocol pf rewrites.
    #[test]
    fn every_patch_leaves_a_right_checksum() {
        let _s = setup();
        let mut r = Rng(11);
        for i in 0..600 {
            let (af, proto) = KINDS[i % KINDS.len()];
            let b = packet(&mut r, af, proto);
            let mut pd = desc(&b);
            let off = pd.off as usize;
            assert_eq!(cksum(pd.m.as_ref().unwrap(), af, proto, off), 0, "as built");
            // A byte of each half, a word, two words, all outside the checksum itself.
            let v = r.next();
            pf_patch_8(&mut pd, PfLoc::Hdr(0), v as u8, PF_HI);
            pf_patch_8(&mut pd, PfLoc::Hdr(1), (v >> 8) as u8, PF_LO);
            pf_patch_16(&mut pd, PfLoc::Hdr(4), (v >> 16) as u16);
            if proto == TCP {
                pf_patch_32(&mut pd, PfLoc::Hdr(8), (v >> 32) as u32);
            }
            // An address of the pseudo header, where there is one.
            if proto != ICMP {
                let mut new = PfAddr::zeroed();
                new.addr8.copy_from_slice(&r.bytes(16));
                new.addr8[0] = 0x20;
                let old = pd.ld_addr(pd.src);
                pd.with_pcksum(|c| pf_cksum_fixup_a(c, &old, &new, af, proto));
                pd.st_addr(pd.src, &new, af);
            }
            flush(&mut pd);
            let m = pd.m.as_ref().unwrap();
            assert_eq!(
                cksum(m, af, proto, off),
                0,
                "af {af} proto {proto} round {i}"
            );
            assert_eq!(contents(m)[off], v as u8);
        }
    }

    /// The word path and the byte path, at both halves: the same field and the same checksum
    /// (the low half's, its bytes swapped, may be the other representation of zero).
    #[test]
    fn the_word_and_byte_paths_agree() {
        let _s = setup();
        let mut r = Rng(12);
        let same = |a: u16, b: u16| a == b || (a % 0xffff == 0 && b % 0xffff == 0);
        for _ in 0..4000 {
            let mut pd = desc(&packet(&mut r, AF_INET, TCP));
            pd.st16(pd.pcksum, r.next() as u16);
            let c0 = pd.ld16(pd.pcksum);
            let (f, v) = (r.next() as u32, r.next() as u32);
            let (mut wide, mut bytes) = (f.to_ne_bytes(), f.to_ne_bytes());
            assert_eq!(pf_patch_32_unaligned(&mut pd, &mut wide, v, PF_HI), 1);
            let c1 = pd.ld16(pd.pcksum);
            pd.st16(pd.pcksum, c0);
            patch_bytes(&mut pd, &mut bytes, &v.to_ne_bytes(), PF_HI);
            assert_eq!((wide, bytes), (v.to_ne_bytes(), v.to_ne_bytes()));
            assert_eq!(pd.ld16(pd.pcksum), c1, "{c0:x} {f:x} -> {v:x}");
            // The low half: every byte in the other half of its word, the sum's bytes swapped.
            pd.st16(pd.pcksum, c0.swap_bytes());
            let mut low = f.to_ne_bytes();
            pf_patch_32_unaligned(&mut pd, &mut low, v, PF_LO);
            assert_eq!(low, v.to_ne_bytes());
            assert!(same(pd.ld16(pd.pcksum).swap_bytes(), c1));
            // Two bytes.
            pd.st16(pd.pcksum, c0);
            let mut w = (f as u16).to_ne_bytes();
            let n = pf_patch_16_unaligned(&mut pd, &mut w, v as u16, PF_HI);
            assert_eq!(n, u32::from(f as u16 != v as u16));
            let c1 = pd.ld16(pd.pcksum);
            pd.st16(pd.pcksum, c0.swap_bytes());
            let mut w = (f as u16).to_ne_bytes();
            pf_patch_16_unaligned(&mut pd, &mut w, v as u16, PF_LO);
            assert!(same(pd.ld16(pd.pcksum).swap_bytes(), c1));
        }
    }

    /// The module's first deviation: where the sum is zero, which has two representations, the
    /// two paths write the same one, for every pair of byte differences and every checksum
    /// that gives it.
    #[test]
    fn the_paths_write_the_same_zero() {
        // A difference `d` as a word's `was` and `now`, in the word's low or high byte.
        let pair = |d: i32, shift: u32| {
            let v = (d.unsigned_abs() << shift) as u16;
            if d >= 0 { (v, 0) } else { (0, v) }
        };
        let mut seen = [0u32; 2];
        for lo in -255..=255 {
            for hi in -255..=255 {
                let ((w0, n0), (w1, n1)) = (pair(lo, 0), pair(hi, 8));
                for sum in [-0xffff, 0, 0xffff, 0x1_fffe] {
                    let Ok(c) = u16::try_from(sum - lo - 256 * hi) else {
                        continue;
                    };
                    let (mut word, mut bytes) = (c, c);
                    pf_cksum_fixup(&mut word, w0 | w1, n0 | n1, TCP);
                    // The byte at the even offset first: the low one of the word.
                    pf_cksum_fixup(&mut bytes, w0, n0, TCP);
                    pf_cksum_fixup(&mut bytes, w1, n1, TCP);
                    assert_eq!(word, bytes, "{c:04x} {lo} {hi}");
                    assert!(word == 0 || word == 0xffff);
                    seen[usize::from(word != 0)] += 1;
                }
            }
        }
        assert!(seen.iter().all(|&n| n > 0));
    }

    #[test]
    fn udp_keeps_no_checksum_and_never_writes_zero() {
        // None stays none, whatever changes.
        let mut c = 0;
        pf_cksum_fixup(&mut c, 1, 2, UDP);
        assert_eq!(c, 0);
        let (a, b) = (PfAddr { addr8: [1; 16] }, PfAddr { addr8: [2; 16] });
        pf_cksum_fixup_a(&mut c, &a, &b, AF_INET6, UDP);
        assert_eq!(c, 0);
        // A result of zero: `0xffff` for UDP, itself for the others.
        for (proto, want) in [(UDP, 0xffff), (TCP, 0)] {
            let mut c = 5;
            pf_cksum_fixup(&mut c, 0, 5, proto);
            assert_eq!(c, want);
        }
        // Another protocol's zero is a checksum like any other.
        let mut c = 0;
        pf_cksum_fixup(&mut c, 0, 1, TCP);
        assert_eq!(c, 0xfffe);
    }

    #[test]
    fn a_covered_part_is_taken_out_and_put_back() {
        let _s = setup();
        let mut r = Rng(13);
        for _ in 0..200 {
            let b = packet(&mut r, AF_INET, ICMP);
            let pd = desc(&b);
            let m = pd.m.unwrap();
            // The IP header's checksum over the whole header, then over all but its first 12.
            let whole = in_cksum(&m, 20);
            let part = in_cksum(&m, 12);
            let mut c = whole;
            pf_cksum_uncover(&mut c, part, TCP);
            m.data_add(12);
            m.m_len().set(m.m_len().get() - 12);
            assert_eq!(c % 0xffff, in_cksum(&m, 8) % 0xffff);
            pf_cksum_cover(&mut c, part, TCP);
            assert_eq!(c % 0xffff, whole % 0xffff);
        }
    }

    #[test]
    fn an_unchanged_field_is_not_rewritten() {
        let _s = setup();
        let mut pd = desc(&packet(&mut Rng(4), AF_INET, UDP));
        let (c, p, b) = (pd.ld16(pd.pcksum), pd.ld16(pd.sport), pd.ld8(PfLoc::Hdr(0)));
        assert_eq!(pf_patch_16(&mut pd, PfLoc::Hdr(0), p), 0);
        assert_eq!(pf_patch_8(&mut pd, PfLoc::Hdr(0), b, PF_HI), 0);
        assert_eq!(pd.ld16(pd.pcksum), c);
        assert_eq!(pf_patch_16(&mut pd, PfLoc::Hdr(0), !p), 1);
        assert_eq!(pd.pcksum, PfLoc::Hdr(cksum_off(UDP) as u8));
    }

    #[test]
    #[should_panic(expected = "pf_patch_32: udp")]
    fn a_word_patch_of_udp_panics() {
        let _s = setup();
        let mut pd = desc(&packet(&mut Rng(5), AF_INET, UDP));
        pf_patch_32(&mut pd, PfLoc::Hdr(0), 0);
    }

    #[test]
    #[should_panic(expected = "unhandled af 7")]
    fn an_address_of_no_family_panics() {
        let mut c = 0;
        let a = PfAddr::zeroed();
        pf_cksum_fixup_a(&mut c, &a, &a, 7, TCP);
    }
}
/* </TESTS> */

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
 * The original version of this code was written by John Ioannidis
 * for BSD/OS in Athens, Greece, in November 1995.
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
 * Copyright (c) 2001 Angelos D. Keromytis.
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

/*
 * The authors of this code are John Ioannidis (ji@tla.org),
 * Angelos D. Keromytis (kermit@csd.uch.gr) and
 * Niels Provos (provos@physnet.uni-hamburg.de).
 *
 * The original version of this code was written by John Ioannidis
 * for BSD/OS in Athens, Greece, in November 1995.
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
 * Copyright (c) 2001 Angelos D. Keromytis.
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
//! The parts of ESP that read no security association (`netinet/ip_esp.c`, RFC 4303): the
//! anti-replay window ([`checkreplaywindow`], AH's too), the padding of an outgoing packet
//! ([`esp_padding`]) and the trailer of an incoming one ([`esp_trailer`]), the removal of a
//! header from the middle of a packet ([`ipsec_strip_header`]) and the retry of a crypto
//! request whose session moved ([`ipsec_crypto_invoke`]), both shared with AH and IPComp; and
//! ESP's counters. The transform itself is N8.6c1b's.
//!
//! Upstream: sys/netinet/ip_esp.h @ 3ce1f3f79392
//! Upstream: sys/netinet/ip_esp.c @ 3ce1f3f79392
//! LZ: sys/netinet/ip_esp.rs@e8249449d905
//!
//! Written beside `bsd`'s running copy and not wired yet (N8.6c1a): nothing calls it until
//! N8.7's flip (`docs/SCAFFOLDING.md`); differential tests in `bsd`'s
//! `sys/bsd/netinet/ip_esp.rs` hold the two windows and the two strips to the same results.
//!
//! ## Deviations
//! - A crypto request is invoked again after `EAGAIN` only when the framework gave it a new
//!   session. The C's six loops (`ip_esp.c:508`, `:959` and AH's and IPComp's) retry for ever,
//!   the kernel lock held, when the migration made none; here the error comes back and the
//!   transform drops the packet as for any failed request (`docs/OPENBSD_BUGS.md` row 561).
//! - The header strip writes a shared cluster only after taking a copy of its own
//!   (`m_writable`, row 562), so it can fail with `ENOBUFS`; and it refuses with `EINVAL` a
//!   header that is not inside the packet, which the transforms have checked before.
//! - A replay counter of 0 refuses every packet as old, with ESN too (the C, with ESN, takes it
//!   as a number of the subspace before the first and leaves the refusal to the
//!   authenticator). No SA has it: the counter starts at 1 and only grows.
//! - The window forgets no number that is still inside it, here and in `bsd`'s copy. The C
//!   clears it whole when it advances by more numbers than went by on a young SA (after packet
//!   1 alone, packet 3 makes 1 acceptable again; `docs/OPENBSD_BUGS.md` row 564); here only
//!   when it advances by more than its full 2100. And the C finds the word of a number from its
//!   low 32 bits, but 2^32 is no multiple of its [`TDB_REPLAYMAX`] numbers, so with ESN the
//!   bitmap shifts at each wrap: it forgets up to three numbers, or takes numbers never
//!   received for duplicates (row 563); here the word comes from the 64-bit number.
//!
//! ## Redesign
//! - `checkreplaywindow` takes the two fields of the TDB it works on as `&mut`, which only the
//!   holder of the TDB's mutex can lend: the C's `MUTEX_ASSERT_LOCKED(&tdb->tdb_mtx)` is their
//!   type. It answers the high half of the sequence number or a [`Replay`], for the C's codes 1
//!   to 3 and an out parameter. The C reasons on the two halves, in four cases; here the packet's
//!   64-bit number is the first one at or after the window's start with the low half received,
//!   and the cases are its order against the last number accepted.
//! - The window's test and `esp_trailer` name the counter of a refusal once, in the caller's
//!   `match` or in the error itself.
//! - The header strip was written three times in the C (ESP's, AH's, IPComp's input) and once in
//!   LZ (`esp_strip_header`, over `&'static Mbuf`s and one `ptr::copy`). Here the packet is
//!   borrowed whole and the packet's length is written once, at the end. The C unlinks the
//!   chain to trim one mbuf's tail; here its length is set, so nothing is unlinked.
//! - `espcounters` is the per-CPU [`ESPCOUNTERS`] (LZ: an array of atomics in
//!   `ipsec_input.rs`), beside the functions that count in it.
//! - No key passes here. The three bytes `esp_trailer` reads are decrypted plaintext, copied to
//!   the caller's stack; a cluster that the strip replaces, and its copy, hold the plaintext of
//!   the packet and are freed as any packet's (the C's rule: a packet is not wiped).

use core::sync::atomic::{AtomicU64, Ordering};

use hal::sync::percpu::Counters;

use sysdefs::base::errno::Errno;
use sysdefs::netinet::ip_esp::{Espstat, EspstatCounters};

use crate::crypto::crypto::crypto_invoke;
use crate::crypto::cryptodev::{CrpData, Cryptop};
use crate::net::mbuf::{M_DONTWAIT, Mbuf, m_adj, m_getptr_mut, m_writable};

/// `ESPS_NCOUNTERS`: the number of ESP's counters.
pub const ESPS_NCOUNTERS: usize = EspstatCounters::EspsNcounters as usize;

/// `TDB_REPLAYMAX`: the numbers the anti-replay bitmap has room for (`ip_ipsp.h`).
const TDB_REPLAYMAX: u32 = 2100 + TDB_REPLAYWASTE;
/// `TDB_REPLAYWASTE`: a word of them, being cleared while the window enters it (`ip_ipsp.h`).
const TDB_REPLAYWASTE: u32 = 32;
/// `SEEN_SIZE`: the words of the anti-replay bitmap, `tdb_seen`.
pub const SEEN_SIZE: usize = (TDB_REPLAYMAX as usize).div_ceil(32);
/// `AH_HMAC_INITIAL_RPL`: the replay counter of a new SA (`ip_ipsp.h`).
const AH_HMAC_INITIAL_RPL: u64 = 1;

/// Why [`checkreplaywindow`] refuses a sequence number; the C's codes 1, 2 and 3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Replay {
    /// The number is 0, or the 64-bit counter would wrap (`*_wrap`).
    Wrapped,
    /// Older than the window (`*_replay`).
    Old,
    /// Inside the window and received already (`*_replay`).
    Duplicate,
}

/// `espcounters`: ESP's statistics, per CPU.
pub static ESPCOUNTERS: Counters<ESPS_NCOUNTERS> = Counters::new();

/// `espstat_inc(c)`.
#[inline]
pub fn espstat_inc(c: EspstatCounters) {
    ESPCOUNTERS.inc(c as usize);
}

/// `espstat_add(c, v)`.
#[inline]
pub fn espstat_add(c: EspstatCounters, v: u64) {
    ESPCOUNTERS.add(c as usize, v);
}

/// Runs `crp` over `d`, again whenever the framework moved it to a new session, which is stored
/// in the SA's `cryptoid` unless that is 0 (an SA being torn down). The caller holds the
/// kernel lock, as `crypto_invoke` asserts.
pub fn ipsec_crypto_invoke(
    crp: &mut Cryptop,
    d: &mut CrpData<'_>,
    cryptoid: &AtomicU64,
) -> Result<(), Errno> {
    loop {
        let sid = crp.crp_sid;
        match crypto_invoke(crp, d) {
            Err(Errno::EAGAIN) if crp.crp_sid != sid => {
                // Reset the session ID. The kernel lock orders it.
                if cryptoid.load(Ordering::Relaxed) != 0 {
                    cryptoid.store(crp.crp_sid, Ordering::Relaxed);
                }
            }
            r => return r,
        }
    }
}

/// Removes the `hlen` bytes at `skip` of the packet `m`: the header of ESP, AH or IPComp, once
/// its transform is done with it. The bytes may start an mbuf, end one and go on in the next
/// ones, or lie inside one, whose rest is then moved down over them.
///
/// `EINVAL` when they are not inside the packet, `ENOBUFS` when the mbuf's cluster is shared
/// and there is none for a copy; the packet is as it was then, and the caller drops it.
pub fn ipsec_strip_header(m: &mut Mbuf, skip: i32, hlen: i32) -> Result<(), Errno> {
    let plen = m.m_pkthdr().len.get();
    if skip < 0 || hlen < 0 || skip.checked_add(hlen).is_none_or(|end| end > plen) {
        return Err(Errno::EINVAL);
    }

    let (m1, roff) = m_getptr_mut(m, skip).ok_or(Errno::EINVAL)?;
    let (start, end) = (roff as usize, (roff + hlen) as usize);
    let len = m1.m_len().get() as usize;
    if roff == 0 {
        // The header is at the beginning of the mbuf, and may go on in the next.
        m_adj(m1, hlen);
    } else if end >= len {
        // It ends the mbuf: what is left of it is at the beginning of the rest of the chain.
        if let Some(next) = m1.m_next().get() {
            m_adj(next, (end - len) as i32);
        }
        m1.m_len().set(start as u32);
    } else {
        // It is inside the mbuf: the data after it moves over it.
        let data = m_writable(m1, M_DONTWAIT).ok_or(Errno::ENOBUFS)?;
        data.copy_within(end.., start);
        m1.m_len().set((len - (end - start)) as u32);
    }
    m.m_pkthdr().len.set(plen - hlen);
    Ok(())
}

/// Reads the ESP trailer of a decrypted packet of `pktlen` bytes (the authenticator gone)
/// whose IP header takes `skip`: `lastthree` are its last three bytes, the last one of the
/// padding, the padding's length and the next protocol. Answers how many bytes to trim from the
/// tail (padding, length and protocol) and the protocol; or the counter of the refusal:
/// `esps_badilen` when the padding is longer than the payload, `esps_badenc` when its last byte
/// is not its length, which says that the packet was not decrypted with the right key.
pub fn esp_trailer(
    lastthree: [u8; 3],
    pktlen: i32,
    skip: i32,
) -> Result<(i32, u8), EspstatCounters> {
    let [lastpad, padlen, nxt] = lastthree;
    let trim = i32::from(padlen) + 2;

    // Verify pad length
    if trim > pktlen.saturating_sub(skip) {
        return Err(EspstatCounters::EspsBadilen);
    }

    // Verify correct decryption by checking the last padding bytes
    if padlen != 0 && lastpad != padlen {
        return Err(EspstatCounters::EspsBadenc);
    }
    Ok((trim, nxt))
}

/// The bytes ESP appends to a payload of `rlen` bytes, so that it fills blocks of `blks`: the
/// padding, its length and the next protocol, so from 2 to `blks + 1`. `blks` is the cipher's
/// block size, at least 4.
pub const fn esp_padding(blks: usize, rlen: usize) -> usize {
    (blks - (rlen + 2) % blks) % blks + 2
}

/// The anti-replay check of the sequence number `seq` against the window that ends at `rpl`,
/// the highest number accepted (`tdb_rpl`), and whose numbers received are the bits of `seen`
/// (`tdb_seen`). Both are lent by the holder of the TDB's mutex. `commit` records the number,
/// and moves the window when it is a new highest one; without it nothing changes.
///
/// Answers the high half of the 64-bit number (`seqh`), which with `esn` is not in the packet
/// and which the authenticator then covers: the check goes before the authentication without
/// `commit` and after it with it.
pub fn checkreplaywindow(
    esn: bool,
    rpl: &mut u64,
    seen: &mut [u32; SEEN_SIZE],
    seq: u32,
    commit: bool,
) -> Result<u32, Replay> {
    const WINDOW: u64 = (TDB_REPLAYMAX - TDB_REPLAYWASTE) as u64;
    /// The word of `seen` that holds the 64-bit number `num`; its bit there is the number's
    /// low five bits, which differ among the 32 consecutive numbers of a word.
    ///
    /// Two numbers that share a word in different passes over the bitmap are `k * TDB_REPLAYMAX`
    /// apart (`k >= 1`) but for their places in the word, which differ by 31 at most: at least
    /// 2132 - 31 = 2101. So a word that the window enters holds nothing of the `WINDOW`
    /// numbers up to the one that enters it, and can be cleared; and an advance of `WINDOW` or
    /// less that ends in the word it left never went round, so there is nothing to clear. Both
    /// need the whole number: 2^32 is no multiple of `TDB_REPLAYMAX`, and places taken from
    /// the low half alone come closer than that over its wrap (row 563).
    const fn word(num: u64) -> usize {
        (num % TDB_REPLAYMAX as u64) as usize / 32
    }

    let last = *rpl;

    // Zero SN is not allowed: without ESN never, with it not before the first wrap.
    if seq == 0 && (!esn || last <= AH_HMAC_INITIAL_RPL) {
        return Err(Replay::Wrapped);
    }
    if last == 0 {
        return Err(Replay::Old);
    }

    // The window is [first, last]: shorter than WINDOW until that many numbers went by.
    let window = if last < WINDOW { last } else { WINDOW };
    let first = last - window + 1;

    // The packet's number: the first one not older than the window with this low half.
    let mut num = (first & !u64::from(u32::MAX)) | u64::from(seq);
    if num < first {
        // Don't let the high half wrap.
        num = num
            .checked_add(1 << 32)
            .ok_or(if esn { Replay::Wrapped } else { Replay::Old })?;
    }
    let seqh = (num >> 32) as u32;

    // Can't change the high half if not doing ESN.
    if !esn && u64::from(seqh) != last >> 32 {
        return Err(Replay::Old);
    }

    let idx = word(num);
    let packet = 1u32 << (31 - (seq & 31));

    if num > last {
        if commit {
            // The numbers the window enters were not received. Only an advance of more than
            // the full window leaves behind all that was, however short the window still is.
            if num - last > WINDOW {
                seen.fill(0);
            } else {
                let mut i = word(last);
                while i != idx {
                    i = (i + 1) % SEEN_SIZE;
                    seen[i] = 0;
                }
            }
            seen[idx] |= packet;
            *rpl = num;
        }
    } else {
        if seen[idx] & packet != 0 {
            return Err(Replay::Duplicate);
        }
        if commit {
            seen[idx] |= packet;
        }
    }
    Ok(seqh)
}

// The counters are the structure's words, in its order.
const _: () = assert!(size_of::<Espstat>() == ESPS_NCOUNTERS * size_of::<u64>());
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The anti-replay window against a model that keeps every number received (in order,
    // shuffled, replayed, at both edges, far ahead, over the wrap of the low half with ESN);
    // the padding and the trailer over all their inputs; the header strip over every place in
    // chains of several shapes, shared clusters included, with and without a new one; the
    // retry of a crypto request over drivers that move, refuse or keep its session; and the
    // counters. `bsd`'s `sys/bsd/netinet/ip_esp.rs` compares the window and the strip with the
    // running ones.

    use std::collections::BTreeSet;
    use std::vec::Vec;
    use std::{assert, assert_eq, vec};

    use super::*;
    use crate::net::mbuf::tests::{all_back, contents, packet, pattern, setup};
    use crate::net::mbuf::{M_COPYALL, m_copym};
    use crate::testutil::fail_pool;

    const WINDOW: u64 = 2100;

    /// xorshift64: the tests' numbers, the same in every run.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    /// The window under test beside the model: every number received, none ever forgotten, and
    /// the last one.
    struct Model {
        esn: bool,
        rpl: u64,
        seen: [u32; SEEN_SIZE],
        got: BTreeSet<u64>,
    }

    impl Model {
        fn new(esn: bool, rpl: u64) -> Self {
            Self {
                esn,
                rpl,
                seen: [0; SEEN_SIZE],
                got: BTreeSet::new(),
            }
        }

        /// RFC 4303's answer (3.4.3 and appendix A) for the low half `seq`: the number is the
        /// first one inside or after the window with that low half.
        fn want(&self, seq: u32) -> Result<u64, Replay> {
            let first = (self.rpl + 1).saturating_sub(WINDOW).max(1);
            let mut num = (first >> 32 << 32) + u64::from(seq);
            if seq == 0 && (!self.esn || self.rpl <= 1) {
                return Err(Replay::Wrapped);
            }
            if num < first {
                if !self.esn {
                    return Err(Replay::Old);
                }
                num += 1 << 32;
            }
            if self.got.contains(&num) {
                return Err(Replay::Duplicate);
            }
            Ok(num)
        }

        fn check(&mut self, seq: u32, commit: bool) -> Result<u32, Replay> {
            checkreplaywindow(self.esn, &mut self.rpl, &mut self.seen, seq, commit)
        }

        /// Checks `seq` as a transform does, before and after the authentication, against the
        /// model; the check alone changes nothing.
        fn receive(&mut self, seq: u32) -> Result<u32, Replay> {
            let want = self.want(seq);
            let before = (self.rpl, self.seen);
            let got = self.check(seq, false);
            assert_eq!(
                got,
                want.map(|n| (n >> 32) as u32),
                "{seq:#x} at {:#x}",
                self.rpl
            );
            assert!(
                before == (self.rpl, self.seen),
                "a check changed the window"
            );
            assert_eq!(self.check(seq, true), got);
            match want {
                Ok(num) => {
                    self.got.insert(num);
                    assert_eq!(self.rpl, before.0.max(num));
                }
                Err(_) => assert!(before == (self.rpl, self.seen), "a refusal changed it"),
            }
            got
        }
    }

    #[test]
    fn a_window_takes_each_number_once() {
        for esn in [false, true] {
            let mut w = Model::new(esn, AH_HMAC_INITIAL_RPL);
            assert_eq!(w.receive(0), Err(Replay::Wrapped));
            for seq in 1..=5000 {
                assert_eq!(w.receive(seq), Ok(0));
                assert_eq!(w.receive(seq), Err(Replay::Duplicate));
            }
            assert_eq!(w.rpl, 5000);
            // Both edges: 2901 is the oldest inside the window.
            assert_eq!(w.receive(2901), Err(Replay::Duplicate));
            if esn {
                // Older than the window is a number of the next subspace.
                assert_eq!(w.check(2900, false), Ok(1));
            } else {
                assert_eq!(w.receive(2900), Err(Replay::Old));
                assert_eq!(w.receive(1), Err(Replay::Old));
            }
        }
    }

    #[test]
    fn every_distance_behind_the_last_number() {
        for last in [2099u32, 2100, 2101, 2132, 5000, 0x8000_0000, u32::MAX] {
            for esn in [false, true] {
                let mut w = Model::new(esn, AH_HMAC_INITIAL_RPL);
                assert_eq!(w.receive(last), Ok(0));
                for dist in 0..u32::min(last, 2200) {
                    let seq = last - dist;
                    let want = match dist {
                        0 => Err(Replay::Duplicate),
                        1..2100 => Ok(0),
                        _ if esn => Ok(1),
                        _ => Err(Replay::Old),
                    };
                    assert_eq!(w.check(seq, false), want, "{dist} behind {last}");
                    assert_eq!(w.want(seq).map(|n| (n >> 32) as u32), want);
                }
                // Taken once each, from the oldest on.
                for dist in (1..u32::min(last, 2100)).rev() {
                    assert_eq!(w.receive(last - dist), Ok(0));
                    assert_eq!(w.receive(last - dist), Err(Replay::Duplicate));
                }
            }
        }
    }

    #[test]
    fn every_distance_ahead_of_the_last_number() {
        // The whole window behind it full, so that a word not cleared shows.
        let mut full = Model::new(false, AH_HMAC_INITIAL_RPL);
        for seq in 1..=4300 {
            assert_eq!(full.receive(seq), Ok(0));
        }
        for dist in 1..=2300u32 {
            let mut w = Model {
                got: full.got.clone(),
                ..full
            };
            let last = 4300 + dist;
            assert_eq!(w.receive(last), Ok(0));
            for seq in last - 2099..=last {
                assert_eq!(
                    w.check(seq, false).err(),
                    (seq <= 4300 || seq == last).then_some(Replay::Duplicate),
                    "{seq} after an advance of {dist}"
                );
            }
        }
    }

    #[test]
    fn shuffled_packets_against_the_model() {
        for (seed, esn, start) in [
            (1, false, AH_HMAC_INITIAL_RPL),
            (2, true, AH_HMAC_INITIAL_RPL),
            (3, false, 0xffff_0000),
            (4, true, 0x7_0000_4000),
            // Over the wrap of the low half, the first and a later one.
            (5, true, (1 << 32) - 3000),
            (6, true, (8 << 32) - 3000),
        ] {
            let mut rng = Rng(0x9e37_79b9_7f4a_7c15 ^ seed);
            let mut w = Model::new(esn, start);
            for _ in 0..40_000 {
                let seq = match rng.below(100) {
                    // The next ones, one of the window and just before it, a gap, a jump
                    0..45 => w.rpl + 1 + rng.below(3),
                    45..92 => w.rpl.saturating_sub(rng.below(2110)),
                    92..99 => w.rpl + rng.below(40),
                    _ => w.rpl + rng.below(4300),
                };
                if !esn && seq > u64::from(u32::MAX) {
                    continue;
                }
                // With ESN a number older than the window reads as one 2^32 ahead.
                if esn && seq + WINDOW <= w.rpl {
                    assert_eq!(w.check(seq as u32, false), Ok((seq >> 32) as u32 + 1));
                    continue;
                }
                let _ = w.receive(seq as u32);
            }
            if start & u64::from(u32::MAX) == (1 << 32) - 3000 {
                assert!(w.rpl >> 32 > start >> 32, "the low half wrapped");
            }
        }
    }

    /// Row 564 of `docs/OPENBSD_BUGS.md`: a young window keeps what it received when it
    /// advances by more numbers than went by. The C forgets it all and accepts 1 again.
    #[test]
    fn a_young_window_refuses_a_replay_after_a_gap() {
        for esn in [false, true] {
            let mut w = Model::new(esn, AH_HMAC_INITIAL_RPL);
            assert_eq!(w.receive(1), Ok(0));
            assert_eq!(w.receive(3), Ok(0));
            assert_eq!(w.receive(1), Err(Replay::Duplicate));
            // The one the gap left out is still welcome, once.
            assert_eq!(w.receive(2), Ok(0));
            assert_eq!(w.receive(2), Err(Replay::Duplicate));

            // From every age, by every kind of gap that keeps the last number in the window.
            for first in [1u32, 2, 31, 50, 1000, 2099, 2100, 2101] {
                for gap in [first, first + 1, 2068, 2098, 2099]
                    .into_iter()
                    .filter(|g| *g < 2100)
                {
                    let mut w = Model::new(esn, AH_HMAC_INITIAL_RPL);
                    for seq in 1..=first {
                        assert_eq!(w.receive(seq), Ok(0));
                    }
                    assert_eq!(w.receive(first + gap), Ok(0));
                    let oldest = (first + gap).saturating_sub(2099).max(1);
                    for seq in oldest..=first {
                        assert_eq!(
                            w.receive(seq),
                            Err(Replay::Duplicate),
                            "{seq} after {first} and a gap of {gap}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn the_low_half_wraps_with_esn_only() {
        let mut w = Model::new(false, AH_HMAC_INITIAL_RPL);
        assert_eq!(w.receive(u32::MAX), Ok(0));
        assert_eq!(w.receive(0), Err(Replay::Wrapped));
        assert_eq!(w.receive(1), Err(Replay::Old));

        let mut w = Model::new(true, AH_HMAC_INITIAL_RPL);
        assert_eq!(w.receive(u32::MAX - 3), Ok(0));
        assert_eq!(w.receive(0), Ok(1));
        assert_eq!(w.rpl, 1 << 32);
        assert_eq!(w.receive(2), Ok(1));
        // Behind, in the subspace before.
        assert_eq!(w.receive(u32::MAX), Ok(0));
        assert_eq!(w.receive(u32::MAX), Err(Replay::Duplicate));
        assert_eq!(w.receive(1), Ok(1));
        assert_eq!(w.receive(0), Err(Replay::Duplicate));
        assert_eq!(w.rpl, (1 << 32) + 2);

        // The 64-bit number never wraps.
        let mut w = Model::new(true, u64::MAX - 1);
        assert_eq!(w.check(5, true), Err(Replay::Wrapped));
        assert_eq!(w.check(u32::MAX, true), Ok(u32::MAX));
        assert_eq!(w.check(0, true), Err(Replay::Wrapped));
        assert_eq!(w.rpl, u64::MAX);

        // No SA has a counter of 0; it accepts nothing.
        for esn in [false, true] {
            let mut w = Model::new(esn, 0);
            assert_eq!(w.check(1, true), Err(Replay::Old));
            assert_eq!(w.rpl, 0);
        }
    }

    /// Row 563 of `docs/OPENBSD_BUGS.md`: over the wrap of the low half the window forgets
    /// nothing it received and refuses nothing new. The C accepts the three replays below, and
    /// after an advance of 2097 to 2100 over the wrap may refuse numbers never received.
    #[test]
    fn the_window_keeps_its_numbers_over_the_wrap() {
        const WRAP: u64 = 1 << 32;
        let filled = |last: u64| {
            let mut w = Model::new(true, last - 3000);
            for num in last - 2999..=last {
                assert_eq!(w.receive(num as u32), Ok((num >> 32) as u32));
            }
            w
        };

        // Everything received up to 0xffffffff, then the first of the next subspace.
        let mut w = filled(WRAP - 1);
        assert_eq!(w.receive(0), Ok(1));
        for replay in [0xffff_f7cf, 0xffff_f7ce, 0xffff_f7cd] {
            assert_eq!(w.receive(replay), Err(Replay::Duplicate), "{replay:#x}");
        }

        // One by one from there on, the whole window checked after each.
        for num in WRAP + 1..WRAP + 5000 {
            assert_eq!(w.check(num as u32, true), Ok(1));
            for old in num - (WINDOW - 1)..=num {
                assert_eq!(
                    w.check(old as u32, false),
                    Err(Replay::Duplicate),
                    "{old:#x} at {num:#x}"
                );
            }
        }

        // Advances over the wrap, the ones that end near the word they left among them: what
        // was received reads as received, and what was not as new.
        for last in WRAP - 70..WRAP {
            let from = filled(last);
            for dist in 2080..=2140 {
                let mut w = Model {
                    got: from.got.clone(),
                    ..from
                };
                let to = last + dist;
                assert_eq!(w.check(to as u32, true), Ok(1));
                for num in to - (WINDOW - 1)..to {
                    assert_eq!(
                        w.check(num as u32, false).is_err(),
                        num <= last,
                        "{num:#x} after {last:#x} and an advance of {dist}"
                    );
                }
            }
        }
    }

    #[test]
    fn the_padding_fills_the_block() {
        for blks in [4usize, 8, 16, 64] {
            for rlen in 0..400 {
                let padding = esp_padding(blks, rlen);
                assert!((2..blks + 2).contains(&padding));
                assert_eq!((rlen + padding) % blks, 0, "{rlen} in blocks of {blks}");
            }
        }
        assert_eq!(
            [14, 13, 0, 15, 16].map(|rlen| esp_padding(16, rlen)),
            [2, 3, 16, 17, 16]
        );
    }

    #[test]
    fn the_trailer_over_every_last_bytes() {
        for lastpad in 0..=255u8 {
            for padlen in 0..=255u8 {
                for payload in [0i32, 1, 2, 3, 100, 256, 257, 1500] {
                    let got = esp_trailer([lastpad, padlen, 6], 20 + payload, 20);
                    let want = if i32::from(padlen) + 2 > payload {
                        Err(EspstatCounters::EspsBadilen)
                    } else if padlen == 0 || padlen == lastpad {
                        Ok((i32::from(padlen) + 2, 6))
                    } else {
                        Err(EspstatCounters::EspsBadenc)
                    };
                    assert_eq!(got, want);
                }
            }
        }
        // What the padding writes, the trailer reads back.
        for rlen in 0..100usize {
            let padding = esp_padding(16, rlen);
            let padlen = (padding - 2) as u8;
            assert_eq!(
                esp_trailer([padlen, padlen, 17], (rlen + padding) as i32, 0),
                Ok((padding as i32, 17))
            );
        }
        // Lengths no packet has.
        assert_eq!(
            esp_trailer([0, 0, 0], i32::MIN, i32::MAX),
            Err(EspstatCounters::EspsBadilen)
        );
    }

    #[test]
    fn the_strip_at_every_place_of_a_chain() {
        let _g = setup();
        for lens in [
            &[120usize][..],
            &[40, 80],
            &[20, 8, 16, 60],
            &[30, 0, 5, 0, 70],
            &[20, 1500, 10],
        ] {
            let total: usize = lens.iter().sum();
            let data = pattern(total);
            for skip in (0..=total.min(130)).chain(total.saturating_sub(12)..=total) {
                for hlen in [0, 4, 8, 16, 24, 44] {
                    let mut m = packet(lens);
                    let got = ipsec_strip_header(&mut m, skip as i32, hlen as i32);
                    if skip + hlen > total {
                        assert_eq!(got, Err(Errno::EINVAL));
                        assert_eq!(contents(&m), data);
                        continue;
                    }
                    assert_eq!(got, Ok(()));
                    let mut want = data.clone();
                    want.drain(skip..skip + hlen);
                    assert!(contents(&m) == want, "{hlen} at {skip} of {lens:?}");
                    assert_eq!(m.m_pkthdr().len.get() as usize, total - hlen);
                }
            }
        }
        let mut m = packet(&[60]);
        for (skip, hlen) in [(-1, 8), (8, -1), (61, 0), (i32::MAX, 1), (0, i32::MAX)] {
            assert_eq!(ipsec_strip_header(&mut m, skip, hlen), Err(Errno::EINVAL));
        }
        drop(m);
        all_back();
    }

    #[test]
    fn the_strip_leaves_a_shared_cluster_alone() {
        let _g = setup();
        let data = pattern(1500);
        for skip in [0usize, 20, 700, 1480, 1492] {
            let mut m = packet(&[1500]);
            let other = m_copym(&mut m, 0, M_COPYALL, M_DONTWAIT).expect("a copy");
            assert!(m.is_readonly(), "the cluster is shared");
            assert_eq!(ipsec_strip_header(&mut m, skip as i32, 8), Ok(()));
            let mut want = data.clone();
            want.drain(skip..skip + 8);
            assert!(contents(&m) == want);
            assert!(contents(&other) == data, "the other holder's bytes");
        }
        all_back();
    }

    #[test]
    fn the_strip_without_a_cluster_changes_nothing() {
        let _g = setup();
        let data = pattern(1500);
        let mut m = packet(&[1500]);
        let other = m_copym(&mut m, 0, M_COPYALL, M_DONTWAIT).expect("a copy");
        assert!(m.is_readonly(), "the cluster is shared");
        fail_pool("mcl2k", 1);
        assert_eq!(ipsec_strip_header(&mut m, 20, 8), Err(Errno::ENOBUFS));
        assert!(contents(&m) == data && contents(&other) == data);
        assert_eq!((m.m_pkthdr().len.get(), m.m_len().get()), (1500, 1500));
        assert!(m.is_readonly(), "still shared");
        // With a cluster to be had the same call goes through.
        assert_eq!(ipsec_strip_header(&mut m, 20, 8), Ok(()));
        assert!(contents(&other) == data);
        drop((m, other));
        all_back();
    }

    #[test]
    fn a_writable_mbuf_is_its_own_data() {
        let _g = setup();
        let mut m = packet(&[1000, 200]);
        m_adj(&m, 100);
        let other = m_copym(&mut m, 0, M_COPYALL, M_DONTWAIT).expect("a copy");
        let data = m_writable(&mut m, M_DONTWAIT).expect("a cluster");
        assert_eq!(data, &pattern(1000)[100..]);
        data.fill(0xaa);
        assert!(!m.is_readonly());
        assert_eq!(contents(&other), pattern(1200)[100..]);
        assert_eq!(contents(&m)[..900], vec![0xaa; 900]);
        assert_eq!(contents(&m)[900..], pattern(1200)[1000..]);
        drop((m, other));
        all_back();
    }

    #[test]
    fn the_counters_index_the_structure_in_the_c_order() {
        assert_eq!((ESPS_NCOUNTERS, SEEN_SIZE), (24, 67));
        let before = ESPCOUNTERS.read();
        espstat_inc(EspstatCounters::EspsHdrops);
        espstat_add(EspstatCounters::EspsObytes, 1400);
        let after = ESPCOUNTERS.read();
        let up: Vec<u64> = after.iter().zip(before).map(|(a, b)| a - b).collect();
        // `esps_hdrops` is the first member, `esps_obytes` the sixteenth.
        assert!(up[0] >= 1 && up[15] >= 1400);
    }

    mod invoke {
        // `ipsec_crypto_invoke` over fake drivers of the framework.

        use std::sync::atomic::AtomicU32;

        use hal::sync::klock::{self, KernelWitness};

        use super::*;
        use crate::crypto::criov::Ciov;
        use crate::crypto::crypto::{
            crypto_get_driverid, crypto_getreq, crypto_newsession, crypto_register,
            crypto_test_reset, crypto_unregister,
        };
        use crate::crypto::cryptodev::{
            CRYPTO_AES_CBC, CRYPTO_ALG_FLAG_SUPPORTED, CRYPTO_ALGORITHM_MAX, CryptoBuf,
            CryptoDriver, Cryptoini,
        };
        use crate::testutil::{crypto_serial, install};

        /// Answers `process` to every request, and counts it.
        struct Fake {
            process: Result<(), Errno>,
            calls: AtomicU32,
        }

        impl CryptoDriver for Fake {
            fn newsession(
                &self,
                _w: &mut KernelWitness,
                _hid: u32,
                _cri: &[Cryptoini<'_>],
            ) -> Result<u32, Errno> {
                Ok(7)
            }

            fn process(
                &self,
                _w: &mut KernelWitness,
                _crp: &mut Cryptop,
                _d: &mut CrpData<'_>,
            ) -> Result<(), Errno> {
                self.calls.fetch_add(1, Ordering::Relaxed);
                self.process
            }

            fn freesession(&self, _w: &mut KernelWitness, _sid: u64) -> Result<(), Errno> {
                Ok(())
            }
        }

        static GONE: Fake = fake(Err(Errno::ERESTART));
        static OK: Fake = fake(Ok(()));
        static FAILS: Fake = fake(Err(Errno::EINVAL));
        static AGAIN: Fake = fake(Err(Errno::EAGAIN));

        const fn fake(process: Result<(), Errno>) -> Fake {
            Fake {
                process,
                calls: AtomicU32::new(0),
            }
        }

        fn driver(drv: &'static Fake) -> u32 {
            let mut algs = [0; CRYPTO_ALGORITHM_MAX + 1];
            algs[CRYPTO_AES_CBC as usize] = CRYPTO_ALG_FLAG_SUPPORTED;
            let id = crypto_get_driverid(0).expect("an id");
            crypto_register(id, &algs, drv).expect("registered");
            id
        }

        fn session() -> u64 {
            crypto_newsession(&[Cryptoini::new(CRYPTO_AES_CBC, 128, &[0x42; 16])], 0)
                .expect("a session")
        }

        /// One request on the session `sid`, the SA's id being `cryptoid`.
        fn run(sid: u64, cryptoid: &AtomicU64) -> (Result<(), Errno>, u64) {
            let mut crp = crypto_getreq(1).expect("a request");
            crp.crp_sid = sid;
            crp.desc_mut()[0].crd_alg = CRYPTO_AES_CBC;
            crp.desc_mut()[0].crd_klen = 128;
            let mut buf = [0u8; 32];
            let mut iov = [&mut buf[..]];
            let r = ipsec_crypto_invoke(
                &mut crp,
                &mut CrpData {
                    buf: CryptoBuf::Iov(Ciov::new(&mut iov)),
                    mac: None,
                    keys: [&[0x11; 16], &[]],
                },
                cryptoid,
            );
            (r, crp.crp_sid)
        }

        #[test]
        fn a_request_follows_its_session_and_never_spins() {
            install();
            let _g = crypto_serial();
            crypto_test_reset();
            klock::kernel_lock();

            // Two drivers; the last registered takes the first session, and goes away.
            let ok = driver(&OK);
            driver(&GONE);
            let sid = session();
            let cryptoid = AtomicU64::new(sid);
            let (r, now) = run(sid, &cryptoid);
            assert_eq!(r, Ok(()));
            assert_eq!(now >> 32, u64::from(ok));
            assert_eq!(
                cryptoid.load(Ordering::Relaxed),
                now,
                "the SA's new session"
            );
            assert_eq!(GONE.calls.load(Ordering::Relaxed), 1);
            assert_eq!(OK.calls.load(Ordering::Relaxed), 1);

            // An SA whose id is 0 keeps it (the C's test).
            let gone = driver(&GONE);
            let cryptoid = AtomicU64::new(0);
            let (r, now) = run(u64::from(gone) << 32, &cryptoid);
            assert_eq!((r, now >> 32), (Ok(()), u64::from(ok)));
            assert_eq!(cryptoid.load(Ordering::Relaxed), 0);

            // No driver left to move to: the C would never return.
            crypto_unregister(ok, CRYPTO_ALGORITHM_MAX as i32 + 1).expect("unregistered");
            let gone = driver(&GONE);
            let sid = u64::from(gone) << 32;
            let cryptoid = AtomicU64::new(sid);
            assert_eq!(run(sid, &cryptoid), (Err(Errno::EAGAIN), sid));
            assert_eq!(cryptoid.load(Ordering::Relaxed), sid);
            assert_eq!(GONE.calls.load(Ordering::Relaxed), 3);

            // A driver that answers EAGAIN itself, and one that fails: one call each.
            for (drv, want) in [(&AGAIN, Errno::EAGAIN), (&FAILS, Errno::EINVAL)] {
                let sid = u64::from(driver(drv)) << 32;
                let cryptoid = AtomicU64::new(sid);
                assert_eq!(run(sid, &cryptoid), (Err(want), sid));
                assert_eq!(drv.calls.load(Ordering::Relaxed), 1);
            }
            klock::kernel_unlock();
        }
    }
}
/* </TESTS> */

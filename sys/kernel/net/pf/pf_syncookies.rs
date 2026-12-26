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

/* Copyright (c) 2016,2017 Henning Brauer <henning@openbsd.org>
 * Copyright (c) 2016 Alexandr Nedvedicky <sashan@openbsd.org>
 *
 * syncookie parts based on FreeBSD sys/netinet/tcp_syncache.c
 *
 * Copyright (c) 2001 McAfee, Inc.
 * Copyright (c) 2006,2013 Andre Oppermann, Internet Business Solutions AG
 * All rights reserved.
 *
 * This software was developed for the FreeBSD Project by Jonathan Lemon
 * and McAfee Research, the Security Research Division of McAfee, Inc. under
 * DARPA/SPAWAR contract N66001-01-C-8035 ("CBOSS"), as part of the
 * DARPA CHATS research program. [2001 McAfee, Inc.]
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! pf's SYN cookies (`pf_syncookies.c`, N8.5g2): when too many half-open connections fill the
//! state table (a SYN flood), pf answers a SYN itself with a cookie as its sequence number and
//! keeps nothing; the state is made only when an ACK brings a valid cookie back, from the SYN
//! pf then builds again. The flood is over when the half-open states, with the cookies still
//! in flight, are few again.
//!
//! The sequence number is a 24-bit MAC and, XORed with its high byte, the cookie byte: a 3-bit
//! MSS index, a 3-bit WSCALE index, one bit for SACK and one that tells which of the two
//! secrets signed it. A secret lives 15 seconds as the current one and as many as the other:
//! an ACK has that time to come back. References: RFC 4987, TCP SYN Flooding Attacks and
//! Common Mitigations; <http://cr.yp.to/syncookies.html>.
//!
//! Upstream: sys/net/pf_syncookies.c @ 3ce1f3f79392
//! LZ: sys/net/pf_syncookies.rs@e8249449d905
//!
//! ## Deviations
//! - `union pf_syncookie`'s bit-fields are where clang puts them on both machines, which are
//!   little-endian: `oddeven` bit 0, `sack_ok` bit 1, `wscale_idx` bits 2 to 4, `mss_idx` bits 5
//!   to 7. The byte is made and read by this module alone.
//! - The recreated SYN's scale is passed as its window, and the SYN carries no window scale
//!   option, since pf's segment builder has none to write (`pf_syncookies.c:370`): kept
//!   (docs/OPENBSD_BUGS.md, 851). Only pf reads that SYN.
//! - The scale is looked up with the flag that says there is one, so every scale is the table's
//!   last, 8 (`pf_syncookies.c:329-333`): kept (858), for the same reason.
//! - A new secret is stored before its slot is the current one, and `always` is the mode only
//!   once there is one; the C draws it into a slot already in use (`pf_syncookies.c:131-133,
//!   255-258`; 860).
//! - The mark of a recreated SYN is one of its pf flags, as `PF_TAG_SYNCOOKIE_RECREATED` is.
//!   The C puts it in the packet's tag, an id (`pf_syncookies.c:162, 372`): such a SYN matched
//!   the rules with the ruleset's second tag, and one that arrived with a tag whose id has that
//!   bit was never answered with a cookie (docs/OPENBSD_BUGS.md, 852; decision 68).
//! - The cookies in flight never fall below zero when the timeout forgets them between a
//!   check's test and its count; the C's counter wraps to 2^64 - 1 and the flood does not end
//!   until the slot is renewed.
//!
//! ## Redesign
//! - Each secret is an [`AtomicSiphashKey`] (LZ: a `Cell<SiphashKey>`, copied to the stack for
//!   every packet and never wiped): the hash starts from its words, a new one is drawn into a
//!   buffer wiped once stored, and replacing or clearing one overwrites its only storage.
//! - Atomics, not a lock, as in the C: the timeout renews a secret while packets on other CPUs
//!   are signed or checked with the other one, or, late, with the same. A word is one load or
//!   one store, so an ACK checked under a secret being renewed fails, as there.
//! - The cookie byte is a type made whole ([`PfSyncookie::new`]) and read by its parts, whose
//!   indexes cannot pass the tables: `pf_syncookie_recreate_syn`'s range test is the type's.
//! - `pf_syncookie_send` counts under `PF_LOCK`'s witness; the descriptor is only read.
//! - The timeout is a constant static; `pf_syncookies_init` sets only the water marks and the
//!   mode.

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering};

use hal::ds::pin::pin_static;
use hal::mem::explicit_bzero;
use libkern::hash::siphash::{AtomicSiphashKey, SIPHASH_KEY_LENGTH, SiphashKey};
use sysdefs::base::endian::ntohl;
use sysdefs::base::errno::Errno;
use sysdefs::base::syslog::LOG_WARNING;
use sysdefs::net::mbuf::PF_TAG_SYNCOOKIE_RECREATED;
use sysdefs::net::pfvar::{
    LCNT_SYNCOOKIES_SENT, LCNT_SYNCOOKIES_VALID, LCNT_SYNFLOODS, PF_SYNCOOKIES_ADAPTIVE,
    PF_SYNCOOKIES_ALWAYS, PF_SYNCOOKIES_HIWATPCT, PF_SYNCOOKIES_LOWATPCT, PF_SYNCOOKIES_MODE_MAX,
    PF_SYNCOOKIES_NEVER, PFSTATE_HIWAT, PfAddr,
};
use sysdefs::net::socket::{AF_INET, AF_INET6};
use sysdefs::netinet::in_::IPPROTO_TCP;
use sysdefs::netinet::tcp::{TH_ACK, TH_SYN};

use crate::assert::{kassert, kpanic};
use crate::dev::rnd::arc4random_buf;
use crate::net::mbuf::MbufBox;
use crate::net::pf::pd::PfPdesc;
use crate::net::pf::pf_ruleset::dpfprintf;
use crate::net::pf::pfvar::PF_STATUS;
use crate::net::pf::pfvar_priv::PfWrite;
use crate::net::pf::rule_aux::{pf_get_mss, pf_get_wscale};
use crate::net::pf::src_node::count;
use crate::net::pf::translate::{PfTcpSeg, pf_build_tcp, pf_send_tcp};
use crate::netinet::tcp_subr::TCP_MSSDFLT;
use crate::time::timeout::Timeout;

/// `union pf_syncookie`: the cookie byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PfSyncookie(u8);

impl PfSyncookie {
    /// The cookie signed with the secret `oddeven`, of the connection whose MSS and window
    /// scale are at these indexes of the tables; without SACK, as the C ("XXX").
    fn new(oddeven: usize, wscale_idx: usize, mss_idx: usize) -> Self {
        Self((oddeven & 1) as u8 | ((wscale_idx & 7) as u8) << 2 | ((mss_idx & 7) as u8) << 5)
    }

    /// The cookie in the sequence number `iss`.
    fn of(iss: u32) -> Self {
        Self((iss & 0xff ^ iss >> 24) as u8)
    }

    /// `flags.oddeven`: which of the two secrets.
    fn oddeven(self) -> usize {
        usize::from(self.0 & 1)
    }

    /// `flags.sack_ok`.
    fn sack_ok(self) -> bool {
        self.0 >> 1 & 1 != 0
    }

    /// `flags.wscale_idx`.
    fn wscale_idx(self) -> usize {
        usize::from(self.0 >> 2 & 7)
    }

    /// `flags.mss_idx`.
    fn mss_idx(self) -> usize {
        usize::from(self.0 >> 5)
    }
}

/// `PF_SYNCOOKIE_SECRET_LIFETIME`: seconds.
const PF_SYNCOOKIE_SECRET_LIFETIME: i32 = 15;

/// `pf_syncookie_status`.
struct PfSyncookieStatus {
    /// `keytimeout`.
    keytimeout: Timeout,
    /// `oddeven` (`volatile`): the slot of the current secret.
    oddeven: AtomicU32,
    /// `key[2]`.
    key: [AtomicSiphashKey; 2],
    /// `hiwat`: absolute, a number of states.
    hiwat: AtomicU32,
    /// `lowat`.
    lowat: AtomicU32,
}

static PF_SYNCOOKIE_STATUS: PfSyncookieStatus = PfSyncookieStatus {
    keytimeout: Timeout::new(pf_syncookie_rotate, ptr::null_mut()),
    oddeven: AtomicU32::new(0),
    key: [AtomicSiphashKey::zeroed(), AtomicSiphashKey::zeroed()],
    hiwat: AtomicU32::new(0),
    lowat: AtomicU32::new(0),
};

/// `pf_syncookie_msstab`: the MSS values most hosts send, those in between rounded down.
/// [An Analysis of TCP Maximum Segment Sizes, S. Alcock and R. Nelson, 2011]: .2%, .3%, 5%,
/// 7%, 7%, 20%, 15%, 45%.
const PF_SYNCOOKIE_MSSTAB: [u16; 8] = [216, 536, 1200, 1360, 1400, 1440, 1452, 1460];

/// `pf_syncookie_wstab`: the window scales most hosts send; index 0 is for no such option.
/// [WSCALE values histograms, Allman, 2012]: X, 10, 10, 35, 5, 6, 14, 10% by host; X, 11, 4, 5,
/// 5, 18, 49, 3% by connections.
const PF_SYNCOOKIE_WSTAB: [u8; 8] = [0, 0, 1, 2, 4, 6, 7, 8];

/// The slot of the current secret.
fn oddeven() -> usize {
    (PF_SYNCOOKIE_STATUS.oddeven.load(Ordering::Acquire) & 1) as usize
}

/// `pf_syncookies_init`: at `pfattach`, the water marks and no cookies.
pub fn pf_syncookies_init() {
    let st = &PF_SYNCOOKIE_STATUS;
    let pct = |p: u32| PFSTATE_HIWAT * p / 100;
    st.hiwat
        .store(pct(PF_SYNCOOKIES_HIWATPCT), Ordering::Relaxed);
    st.lowat
        .store(pct(PF_SYNCOOKIES_LOWATPCT), Ordering::Relaxed);
    // `NEVER` is a mode.
    let _ = pf_syncookies_setmode(PF_SYNCOOKIES_NEVER);
}

/// `pf_syncookies_setmode`: `EINVAL` for a mode there is not.
pub(crate) fn pf_syncookies_setmode(mode: u8) -> Result<(), Errno> {
    if mode > PF_SYNCOOKIES_MODE_MAX {
        return Err(Errno::EINVAL);
    }
    if PF_STATUS.syncookies_mode.get() == mode {
        return Ok(());
    }
    if mode == PF_SYNCOOKIES_ALWAYS {
        // Before the mode, which has packets signed at once.
        pf_syncookie_newkey();
        PF_STATUS.syncookies_active.set(1);
    }
    PF_STATUS.syncookies_mode.set(mode);
    Ok(())
}

/// `pf_syncookies_setwats`: `EINVAL` for a low water mark above the high one.
pub(crate) fn pf_syncookies_setwats(hiwat: u32, lowat: u32) -> Result<(), Errno> {
    if lowat > hiwat {
        return Err(Errno::EINVAL);
    }
    PF_SYNCOOKIE_STATUS.hiwat.store(hiwat, Ordering::Relaxed);
    PF_SYNCOOKIE_STATUS.lowat.store(lowat, Ordering::Relaxed);
    Ok(())
}

/// `pf_syncookies_getwats`: the high and the low water mark.
pub(crate) fn pf_syncookies_getwats() -> (u32, u32) {
    let st = &PF_SYNCOOKIE_STATUS;
    (
        st.hiwat.load(Ordering::Relaxed),
        st.lowat.load(Ordering::Relaxed),
    )
}

/// `pf_synflood_check`: the SYN in `pd` is to be answered with a cookie: always, or while a
/// flood is on, which this call may find out. Never the SYN pf made again from one.
pub(crate) fn pf_synflood_check(pd: &PfPdesc<'_>) -> bool {
    kassert!(i32::from(pd.proto) == IPPROTO_TCP);

    if let Some(m) = &pd.m
        && m.m_pkthdr().pf.flags.get() & PF_TAG_SYNCOOKIE_RECREATED != 0
    {
        return false;
    }

    let mode = PF_STATUS.syncookies_mode.get();
    if mode != PF_SYNCOOKIES_ADAPTIVE {
        return mode != PF_SYNCOOKIES_NEVER;
    }
    if PF_STATUS.syncookies_active.get() == 0
        && PF_STATUS.states_halfopen.load(Ordering::Relaxed)
            > PF_SYNCOOKIE_STATUS.hiwat.load(Ordering::Relaxed)
    {
        pf_syncookie_newkey();
        PF_STATUS.syncookies_active.set(1);
        dpfprintf(
            LOG_WARNING,
            format_args!("synflood detected, enabling syncookies"),
        );
        count(&PF_STATUS.lcounters[LCNT_SYNFLOODS]);
    }
    PF_STATUS.syncookies_active.get() != 0
}

/// `pf_syncookie_send`: answers the SYN in `pd` with a SYN|ACK whose sequence number is its
/// cookie.
pub(crate) fn pf_syncookie_send(_w: &PfWrite, pd: &PfPdesc<'_>, reason: &mut u16) {
    let mssdflt = TCP_MSSDFLT.load(Ordering::Relaxed) as u16;
    let mss = pf_get_mss(pd, mssdflt).max(mssdflt);
    let t = PfTcpSeg {
        af: pd.af,
        saddr: pd.ld_addr(pd.dst),
        daddr: pd.ld_addr(pd.src),
        sport: pd.ld16(pd.dport),
        dport: pd.ld16(pd.sport),
        seq: pf_syncookie_generate(pd, mss),
        ack: ntohl(pd.tcp().th_seq).wrapping_add(1),
        flags: TH_SYN | TH_ACK,
        mss,
        tag: true,
        rdom: pd.rdomain.into(),
        ..PfTcpSeg::default()
    };
    pf_send_tcp(None, &t, Some(reason));
    count(&PF_STATUS.syncookies_inflight[oddeven()]);
    count(&PF_STATUS.lcounters[LCNT_SYNCOOKIES_SENT]);
}

/// The sequence number of the SYN the ACK in `pd` answers for, and the one of pf's SYN|ACK it
/// acknowledges.
fn handshake(pd: &PfPdesc<'_>) -> (u32, u32) {
    let th = pd.tcp();
    let seq = ntohl(th.th_seq).wrapping_sub(1);
    (seq, ntohl(th.th_ack).wrapping_sub(1))
}

/// `pf_syncookie_validate`: the ACK in `pd` carries a cookie pf sent, under a secret that has
/// cookies in flight, which are then one less.
pub fn pf_syncookie_validate(pd: &PfPdesc<'_>) -> bool {
    kassert!(i32::from(pd.proto) == IPPROTO_TCP);

    let (seq, iss) = handshake(pd);
    let cookie = PfSyncookie::of(iss);
    let inflight = &PF_STATUS.syncookies_inflight[cookie.oddeven()];
    if inflight.get() == 0 {
        return false;
    }
    let hash = pf_syncookie_mac(pd, cookie, seq);
    if iss & !0xff != hash & !0xff {
        return false;
    }
    inflight.set(inflight.get().saturating_sub(1));
    count(&PF_STATUS.lcounters[LCNT_SYNCOOKIES_VALID]);
    true
}

/// `pf_syncookie_rotate`: a secret's time is over. The flood may be too; and once it is, and
/// no cookie is in flight, both secrets are wiped and no new one is made.
fn pf_syncookie_rotate(_arg: *mut c_void) {
    let st = &PF_STATUS;
    let inflight = || {
        let [a, b] = &st.syncookies_inflight;
        a.get().wrapping_add(b.get())
    };
    let over = |mode: u8| match mode {
        PF_SYNCOOKIES_NEVER => true,
        PF_SYNCOOKIES_ADAPTIVE => {
            let open = u64::from(st.states_halfopen.load(Ordering::Relaxed));
            open.wrapping_add(inflight()) < PF_SYNCOOKIE_STATUS.lowat.load(Ordering::Relaxed).into()
        }
        _ => false,
    };
    if st.syncookies_active.get() != 0 && over(st.syncookies_mode.get()) {
        st.syncookies_active.set(0);
        dpfprintf(LOG_WARNING, format_args!("syncookies disabled"));
    }

    // Nothing in flight any more.
    if st.syncookies_active.get() == 0 && st.syncookies_inflight.iter().all(|n| n.get() == 0) {
        for key in &PF_SYNCOOKIE_STATUS.key {
            key.store(SiphashKey::default());
        }
        return;
    }
    pf_syncookie_newkey();
}

/// `pf_syncookie_newkey`: the other slot gets a new secret and is the current one, for the
/// next 15 seconds; the cookies its last one signed are lost.
fn pf_syncookie_newkey() {
    let st = &PF_SYNCOOKIE_STATUS;
    let slot = oddeven() ^ 1;
    PF_STATUS.syncookies_inflight[slot].set(0);
    let mut secret = [0u8; SIPHASH_KEY_LENGTH];
    arc4random_buf(&mut secret);
    st.key[slot].store_bytes(&secret);
    explicit_bzero(&mut secret);
    // Release, with `oddeven`'s Acquire: who signs with this slot reads this secret.
    st.oddeven.store(slot as u32, Ordering::Release);
    let _ = pin_static(&st.keytimeout).add_sec(PF_SYNCOOKIE_SECRET_LIFETIME);
}

/// `pf_syncookie_mac`: the keyed hash of the connection in `pd`, the client's sequence number
/// and the cookie byte, under the secret the cookie names.
fn pf_syncookie_mac(pd: &PfPdesc<'_>, cookie: PfSyncookie, seq: u32) -> u32 {
    kassert!(i32::from(pd.proto) == IPPROTO_TCP);

    let n = match pd.af {
        AF_INET => 4,
        AF_INET6 => size_of::<PfAddr>(),
        _ => kpanic(format_args!("unknown address family")),
    };
    let mut ctx = PF_SYNCOOKIE_STATUS.key[cookie.oddeven()].siphash24();
    ctx.update(&pd.ld_addr(pd.src).addr8[..n]);
    ctx.update(&pd.ld_addr(pd.dst).addr8[..n]);
    ctx.update(&pd.ld16(pd.sport).to_ne_bytes());
    ctx.update(&pd.ld16(pd.dport).to_ne_bytes());
    ctx.update(&seq.to_ne_bytes());
    ctx.update(&[cookie.0]);
    // The two words of the digest, as the C loads them.
    let h = u64::from_ne_bytes(ctx.finalize());
    h as u32 ^ (h >> 32) as u32
}

/// The last of `tab`'s values that is not above `v`; the first when all are.
fn round_down<T: PartialOrd + Copy>(tab: &[T], v: T) -> usize {
    tab.iter().rposition(|t| *t <= v).unwrap_or(0)
}

/// `pf_syncookie_generate`: the sequence number that answers the SYN in `pd`, whose MSS is
/// `mss`.
fn pf_syncookie_generate(pd: &PfPdesc<'_>, mss: u16) -> u32 {
    let cookie = PfSyncookie::new(
        oddeven(),
        // Kept (OPENBSD_BUGS 858): with its flag, which is above the whole table.
        round_down(&PF_SYNCOOKIE_WSTAB, pf_get_wscale(pd)),
        round_down(&PF_SYNCOOKIE_MSSTAB, mss),
    );
    let hash = pf_syncookie_mac(pd, cookie, ntohl(pd.tcp().th_seq));
    // The cookie's bits do not show on the wire: XORed with the MAC's, which varies the
    // numbers more and makes them no stronger.
    hash & !0xff | u32::from(cookie.0) ^ hash >> 24
}

/// `pf_syncookie_recreate_syn`: the SYN whose cookie the ACK in `pd` carries, as far as the
/// cookie remembers it; `None`, with `PFRES_MEMORY`, without an mbuf.
pub(crate) fn pf_syncookie_recreate_syn(pd: &PfPdesc<'_>, reason: &mut u16) -> Option<MbufBox> {
    let (seq, iss) = handshake(pd);
    let cookie = PfSyncookie::of(iss);
    let t = PfTcpSeg {
        af: pd.af,
        saddr: pd.ld_addr(pd.src),
        daddr: pd.ld_addr(pd.dst),
        sport: pd.ld16(pd.sport),
        dport: pd.ld16(pd.dport),
        seq,
        flags: TH_SYN,
        // Kept (OPENBSD_BUGS 851): the scale, in the window's place.
        win: PF_SYNCOOKIE_WSTAB[cookie.wscale_idx()].into(),
        mss: PF_SYNCOOKIE_MSSTAB[cookie.mss_idx()],
        ttl: pd.ttl,
        sack: cookie.sack_ok(),
        rdom: pd.rdomain.into(),
        ..PfTcpSeg::default()
    };
    let m = pf_build_tcp(None, &t, Some(reason))?;
    let flags = &m.m_pkthdr().pf.flags;
    flags.set(flags.get() | PF_TAG_SYNCOOKIE_RECREATED);
    Some(m)
}

/// Gives the module the secrets `keys` (their two words), the slot `oddeven` current, for the
/// tests that need to know them.
#[cfg(test)]
pub(crate) fn pf_syncookie_test_keys(keys: [[u64; 2]; 2], oddeven: u32) {
    for (key, [k0, k1]) in PF_SYNCOOKIE_STATUS.key.iter().zip(keys) {
        key.store(SiphashKey { k0, k1 });
    }
    PF_SYNCOOKIE_STATUS
        .oddeven
        .store(oddeven, Ordering::Relaxed);
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::sync::{MutexGuard, PoisonError};
    use std::vec::Vec;

    use sysdefs::base::endian::ntohs;
    use sysdefs::net::pfvar::{PF_IN, PF_PASS};
    use sysdefs::netinet::tcp::{TCPOPT_MAXSEG, TCPOPT_NOP, TCPOPT_WINDOW};

    use super::*;
    use crate::net::mbuf::ml_dequeue;
    use crate::net::pf::hdr::pf_setup_pdesc;
    use crate::net::pf::pd::testpd::{self, TCP, contents, ip, mbuf, port};
    use crate::net::pf::pfvar_priv::pf_lock;
    use crate::netinet::ip_input::ip_send_test_take;
    use crate::netinet6::ip6_input::ip6_send_test_take;
    use crate::time::timeout;
    use sysdefs::net::mbuf::PF_TAG_GENERATED;

    /// The wheel's and the packets' turns; the cookies as at boot, before and after.
    struct Fix(
        #[allow(dead_code)] testpd::Setup,
        #[allow(dead_code)] MutexGuard<'static, ()>,
    );

    fn reset() {
        PF_SYNCOOKIE_STATUS.keytimeout.del();
        PF_STATUS.syncookies_mode.set(PF_SYNCOOKIES_NEVER);
        PF_STATUS.syncookies_active.set(0);
        PF_STATUS.states_halfopen.store(0, Ordering::Relaxed);
        for n in &PF_STATUS.syncookies_inflight {
            n.set(0);
        }
        // Fixed secrets, the even one current.
        let even = [0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210];
        pf_syncookie_test_keys([even, [1, 2]], 0);
    }

    impl Fix {
        fn new() -> Self {
            let wheel = timeout::tests::LOCK
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            timeout::startup(100, 10_000, 10_000_000);
            let s = testpd::setup();
            drop((ip_send_test_take(), ip6_send_test_take()));
            reset();
            pf_syncookies_init();
            Self(s, wheel)
        }
    }

    impl Drop for Fix {
        fn drop(&mut self) {
            reset();
        }
    }

    const A4: [u8; 16] = [192, 168, 1, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    const B4: [u8; 16] = [10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    const A6: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5];
    const B6: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

    /// A segment from port 40000 of the client to port 80 of the server.
    fn segment(af: u8, seq: u32, ack: u32, flags: u8, opts: &[u8]) -> Vec<u8> {
        let mut t = Vec::new();
        t.extend(40000u16.to_be_bytes());
        t.extend(80u16.to_be_bytes());
        t.extend(seq.to_be_bytes());
        t.extend(ack.to_be_bytes());
        t.extend([((20 + opts.len()) as u8) << 2, flags, 0x10, 0, 0, 0, 0, 0]);
        t.extend(opts);
        let (a, b) = if af == AF_INET { (A4, B4) } else { (A6, B6) };
        ip(af, TCP, &a, &b, &t)
    }

    fn describe(b: &[u8]) -> PfPdesc<'static> {
        let af = if b[0] >> 4 == 4 { AF_INET } else { AF_INET6 };
        let (v, pd) = pf_setup_pdesc(af, PF_IN, None, mbuf(b, true), &mut 0);
        assert_eq!(v, PF_PASS);
        pd
    }

    fn pd(af: u8, seq: u32, ack: u32, flags: u8, opts: &[u8]) -> PfPdesc<'static> {
        describe(&segment(af, seq, ack, flags, opts))
    }

    /// The one packet pf sent.
    fn sent() -> (MbufBox, Vec<u8>) {
        let (mut v4, mut v6) = (ip_send_test_take(), ip6_send_test_take());
        let m = ml_dequeue(&mut v4).or_else(|| ml_dequeue(&mut v6));
        assert!(v4.is_empty() && v6.is_empty());
        let m = m.expect("a packet sent");
        let b = contents(&m);
        (m, b)
    }

    /// What a wiped secret signs: a secret is known here by a hash under it.
    fn wiped() -> u64 {
        AtomicSiphashKey::zeroed().hash24(b"")
    }

    #[test]
    fn a_cookie_is_its_parts() {
        let c = PfSyncookie::new(1, 5, 7);
        assert_eq!(c.0, 0b1111_0101);
        assert_eq!((c.oddeven(), c.wscale_idx(), c.mss_idx()), (1, 5, 7));
        assert!(!c.sack_ok() && PfSyncookie(2).sack_ok());
    }

    /// The numbers `bsd`'s copy makes under the same secrets.
    #[test]
    fn cookies_match_the_known_answers() {
        let _f = Fix::new();
        let syn = pd(AF_INET, 1000, 0, TH_SYN, &[]);
        assert_eq!(pf_syncookie_generate(&syn, 1460), 0xa0ee_9744);
        for (c, mac) in [(0x5b, 0x29d2_5a23), (0x5a, 0x803d_9189)] {
            assert_eq!(pf_syncookie_mac(&syn, PfSyncookie(c), 0xdead_beef), mac);
        }
    }

    #[test]
    fn the_options_are_rounded_down_to_the_tables() {
        for (mss, i) in [
            (0, 0),
            (215, 0),
            (216, 0),
            (535, 0),
            (536, 1),
            (1459, 6),
            (1460, 7),
        ] {
            assert_eq!(round_down(&PF_SYNCOOKIE_MSSTAB, mss), i, "{mss}");
        }
        assert_eq!(round_down(&PF_SYNCOOKIE_MSSTAB, u16::MAX), 7);
        // No option, and a scale of 0, are the last 0 of the table, as the C's search ends.
        for (ws, i) in [(0, 1), (1, 2), (3, 3), (5, 4), (8, 7), (14, 7)] {
            assert_eq!(round_down(&PF_SYNCOOKIE_WSTAB, ws), i, "{ws}");
        }
    }

    /// The whole exchange: the SYN answered, the ACK checked, the SYN built again.
    #[test]
    fn a_connection_comes_back_from_its_cookie() {
        let _f = Fix::new();
        let opts = [TCPOPT_MAXSEG, 4, 5, 200, TCPOPT_NOP, TCPOPT_WINDOW, 3, 6];
        for af in [AF_INET, AF_INET6] {
            pf_syncookies_setmode(PF_SYNCOOKIES_ALWAYS).unwrap();
            let l = &PF_STATUS.lcounters;
            let before = (
                l[LCNT_SYNCOOKIES_SENT].get(),
                l[LCNT_SYNCOOKIES_VALID].get(),
            );
            let mut syn = pd(af, 0xffff_ffff, 0, TH_SYN, &opts);
            syn.rdomain = 3;
            assert!(pf_synflood_check(&syn));
            // Nor is one spared that comes with the tag of the mark's value.
            let tag = &syn.m.as_ref().unwrap().m_pkthdr().pf.tag;
            tag.set(PF_TAG_SYNCOOKIE_RECREATED.into());
            assert!(pf_synflood_check(&syn));
            pf_syncookie_send(&pf_lock(), &syn, &mut 0);
            assert_eq!(PF_STATUS.syncookies_inflight[oddeven()].get(), 1);

            // The SYN|ACK, back to the client: its MSS is the default, which is less than the
            // client's; the acknowledgement wraps.
            let (m, b) = sent();
            assert_ne!(m.m_pkthdr().pf.flags.get() & PF_TAG_GENERATED, 0);
            assert_eq!(m.m_pkthdr().ph_rtableid.get(), 3);
            let sa = describe(&b);
            assert_eq!((sa.osport, sa.odport), (port(80), port(40000)));
            let th = *sa.tcp();
            assert_eq!(
                (th.th_flags, ntohl(th.th_ack), th.th_win),
                (TH_SYN | TH_ACK, 0, 0)
            );
            assert_eq!(pf_get_mss(&sa, 512), 1480);

            // The ACK, and the SYN it brings back.
            let iss = ntohl(th.th_seq);
            let mut ack = pd(af, 0, iss.wrapping_add(1), TH_ACK, &[]);
            (ack.rdomain, ack.ttl) = (3, 61);
            assert!(pf_syncookie_validate(&ack));
            assert_eq!(PF_STATUS.syncookies_inflight[oddeven()].get(), 0);
            // Once: no cookie is in flight.
            assert!(!pf_syncookie_validate(&ack));
            let m = pf_syncookie_recreate_syn(&ack, &mut 0).unwrap();
            let h = m.m_pkthdr();
            // Marked, and with no tag that a rule could match.
            assert_eq!(
                (h.pf.flags.get(), h.pf.tag.get(), h.ph_rtableid.get()),
                (PF_TAG_SYNCOOKIE_RECREATED, 0, 3)
            );
            let mut again = describe(&contents(&m));
            assert_eq!(again.ttl, 61, "the client's");
            assert_eq!((again.osport, again.odport), (port(40000), port(80)));
            assert_eq!(again.nsaddr, syn.nsaddr);
            let th = *again.tcp();
            assert_eq!(
                (th.th_flags, ntohl(th.th_seq), th.th_ack),
                (TH_SYN, 0xffff_ffff, 0)
            );
            // 1480 is rounded down; the scale is in the window's place (851), and any scale is
            // the table's last (858).
            assert_eq!(pf_get_mss(&again, 512), 1460);
            assert_eq!((ntohs(th.th_win), pf_get_wscale(&again)), (8, 0));
            // That SYN is not answered with another cookie.
            again.m = Some(m);
            assert!(!pf_synflood_check(&again));
            let after = (
                l[LCNT_SYNCOOKIES_SENT].get(),
                l[LCNT_SYNCOOKIES_VALID].get(),
            );
            assert_eq!(after, (before.0 + 1, before.1 + 1));
            PF_STATUS.syncookies_mode.set(PF_SYNCOOKIES_NEVER);
        }
    }

    #[test]
    fn any_bit_of_the_ack_changed_is_refused() {
        let _f = Fix::new();
        for af in [AF_INET, AF_INET6] {
            for i in 0..2 {
                PF_SYNCOOKIE_STATUS.oddeven.store(i, Ordering::Relaxed);
                let iss = pf_syncookie_generate(&pd(af, 5000, 0, TH_SYN, &[]), 536);
                let check = |seq: u32, ack: u32| {
                    PF_STATUS.syncookies_inflight.iter().for_each(|n| n.set(1));
                    pf_syncookie_validate(&pd(af, seq, ack, TH_ACK, &[]))
                };
                assert!(check(5001, iss.wrapping_add(1)));
                for bit in 0..32 {
                    assert!(!check(5001, (iss ^ 1 << bit).wrapping_add(1)), "{bit}");
                    assert!(!check(5001 ^ 1 << bit, iss.wrapping_add(1)), "{bit}");
                }
                // Another connection's.
                PF_STATUS.syncookies_inflight.iter().for_each(|n| n.set(1));
                let mut b = segment(af, 5001, iss.wrapping_add(1), TH_ACK, &[]);
                b[if af == AF_INET { 15 } else { 23 }] ^= 1;
                assert!(!pf_syncookie_validate(&describe(&b)));
            }
        }
    }

    #[test]
    fn a_cookie_lives_until_its_secret_is_made_again() {
        let _f = Fix::new();
        PF_STATUS.syncookies_mode.set(PF_SYNCOOKIES_ALWAYS);
        PF_STATUS.syncookies_active.set(1);
        let sign = |i: usize| PF_SYNCOOKIE_STATUS.key[i].hash24(b"");
        let old = [sign(0), sign(1)];
        let iss = pf_syncookie_generate(&pd(AF_INET, 7, 0, TH_SYN, &[]), 1460);
        let valid = || pf_syncookie_validate(&pd(AF_INET, 8, iss.wrapping_add(1), TH_ACK, &[]));
        PF_STATUS.syncookies_inflight[0].set(3);
        PF_STATUS.syncookies_inflight[1].set(5);
        assert!(valid());

        // The first rotation takes the other slot over: its cookies are forgotten.
        pf_syncookie_rotate(ptr::null_mut());
        assert_eq!((oddeven(), sign(0)), (1, old[0]));
        assert!(sign(1) != old[1] && sign(1) != wiped());
        assert_eq!(PF_STATUS.syncookies_inflight[1].get(), 0);
        assert!(PF_SYNCOOKIE_STATUS.keytimeout.pending());
        assert!(valid());
        assert_eq!(PF_STATUS.syncookies_inflight[0].get(), 1);

        // The second makes the cookie's own again.
        pf_syncookie_rotate(ptr::null_mut());
        assert_eq!(oddeven(), 0);
        assert!(sign(0) != old[0] && sign(0) != wiped());
        assert!(!valid());
        PF_STATUS.syncookies_inflight[0].set(1);
        assert!(!valid());
    }

    #[test]
    fn a_flood_starts_and_ends_at_the_water_marks() {
        let _f = Fix::new();
        assert_eq!(pf_syncookies_getwats(), (25_000, 12_000));
        assert_eq!(pf_syncookies_setwats(10, 11), Err(Errno::EINVAL));
        assert_eq!(pf_syncookies_getwats(), (25_000, 12_000));
        pf_syncookies_setwats(10, 10).unwrap();
        assert_eq!(
            pf_syncookies_setmode(PF_SYNCOOKIES_MODE_MAX + 1),
            Err(Errno::EINVAL)
        );
        let syn = pd(AF_INET, 1, 0, TH_SYN, &[]);
        let open = |n: u32| PF_STATUS.states_halfopen.store(n, Ordering::Relaxed);
        open(100);
        assert!(!pf_synflood_check(&syn), "never");

        pf_syncookies_setmode(PF_SYNCOOKIES_ADAPTIVE).unwrap();
        assert!(!PF_SYNCOOKIE_STATUS.keytimeout.pending());
        let floods = PF_STATUS.lcounters[LCNT_SYNFLOODS].get();
        open(10);
        assert!(!pf_synflood_check(&syn), "at the mark");
        open(11);
        assert!(pf_synflood_check(&syn), "over it");
        assert!(PF_SYNCOOKIE_STATUS.keytimeout.pending());
        open(0);
        assert!(pf_synflood_check(&syn), "until the timeout finds it over");
        assert_eq!(PF_STATUS.lcounters[LCNT_SYNFLOODS].get(), floods + 1);

        // Ten between states and cookies: not below the low mark.
        open(4);
        PF_STATUS.syncookies_inflight[0].set(6);
        PF_STATUS.syncookies_inflight[1].set(0);
        pf_syncookie_rotate(ptr::null_mut());
        assert_eq!(PF_STATUS.syncookies_active.get(), 1);
        // Below it: over, but with a cookie in flight the secrets stay.
        PF_STATUS.syncookies_inflight[0].set(0);
        PF_STATUS.syncookies_inflight[1].set(5);
        pf_syncookie_rotate(ptr::null_mut());
        assert!(!pf_synflood_check(&syn));
        assert!(
            PF_SYNCOOKIE_STATUS
                .key
                .iter()
                .all(|k| k.hash24(b"") != wiped())
        );
        // The next one finds none: they are wiped, and the timeout is not armed again.
        PF_STATUS.syncookies_inflight.iter().for_each(|n| n.set(0));
        PF_SYNCOOKIE_STATUS.keytimeout.del();
        pf_syncookie_rotate(ptr::null_mut());
        assert!(
            PF_SYNCOOKIE_STATUS
                .key
                .iter()
                .all(|k| k.hash24(b"") == wiped())
        );
        assert!(!PF_SYNCOOKIE_STATUS.keytimeout.pending());
    }
}
/* </TESTS> */

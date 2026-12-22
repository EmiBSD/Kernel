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
 * Copyright (C) 2015-2020 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
 * Copyright (C) 2019-2020 Matt Dunwoodie <ncon@noconroy.net>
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
/* </LICENSES> */

/* <CODE> */
//! WireGuard's handshake MACs, cookies and initiation rate limiting: `<net/wg_cookie.h>` and
//! `net/wg_cookie.c`.
//!
//! Upstream: sys/net/wg_cookie.h @ 3ce1f3f79392
//! Upstream: sys/net/wg_cookie.c @ 3ce1f3f79392
//! LZ: sys/net/wg_cookie.rs@e8249449d905
//!
//! Every handshake message ends with two MACs ([`CookieMacs`]). `mac1` is keyed with the hash
//! of the receiver's static public key, so only someone who knows that key can make the
//! receiver do Diffie-Hellman work. `mac2` is keyed with a cookie: a responder under load
//! answers an initiation without a valid `mac2` with a cookie message (an XChaCha20-Poly1305
//! sealed MAC of the sender's address under a secret that changes every two minutes), and the
//! sender puts that cookie in `mac2` of its next attempt. A [`CookieMaker`] is the sender's
//! side, per peer; the [`CookieChecker`] is the receiver's, per interface, with a token bucket
//! per source address ([`Ratelimit`]) for initiations that carry a valid cookie.
//!
//! ## Deviations
//! - Two bugs of the C are fixed (docs/OPENBSD_BUGS.md): `cookie_maker_mac` writes the last
//!   `mac1` and its flag holding `cp_lock` for reading (542: it takes the lock for writing
//!   here), and `cookie_maker_consume_payload` and `cookie_checker_validate_macs` leave their
//!   copy of a cookie on the stack (543: it is a [`Secret`] here).
//! - After [`cookie_checker_deinit`] a rate limiter has no table and refuses every source,
//!   where the C would follow the freed one.
//! - `INET6` is configured, as in GENERIC.
//!
//! ## Redesign
//! - The locks own their data: `cp_lock` is [`CookieMaker`]'s only member, `cc_key_lock` and
//!   `cc_secret_lock` hold the checker's keys and its secret, `rl_lock` a rate limiter's table,
//!   its count and its last collection. LZ's `Cell`s, its two `unsafe impl Sync` and its "valid
//!   all zero" structures are gone: [`CookieMaker::new`] and [`CookieChecker::new`] make the
//!   values. A failed allocation of the second table drops the first (`ratelimit_deinit` in the
//!   C's error path).
//! - The table is an array of owned chains of pool items, so `LIST_REMOVE` and `pool_put` are the
//!   drop of an entry (LZ's four `unsafe`); the pool is this module's own, made by
//!   [`cookie_init`], where the C has `wgattach` make it and pass it in.
//! - A source is a [`WgPeerEndpoint`], what `if_wg.c` keeps its endpoints in, read through its
//!   views by family; LZ copied a `SockaddrStorage` out unaligned (two `unsafe`). What a source
//!   counts as is a family and eight bytes ([`RatelimitEntry`]), where the C has a union.
//! - The cookies, the secret and the keys are [`Secret`]s, wiped by their drop on every path.

use crypto::aead::chachapoly::{
    XCHACHA20POLY1305_NONCE_SIZE, xchacha20poly1305_decrypt, xchacha20poly1305_encrypt,
};
use crypto::hash::blake2s::Blake2sState;
use hal::cpu::intr::IPL_NET;
use hal::mem::malloc::{M_NOWAIT, MArray};
use hal::mem::pool::{BoxPool, PR_NOWAIT, PoolBox};
use hal::random::arc4random_buf;
use hal::sync::rwlock::Rwlocked;
use libkern::hash::siphash::{SipHash24, SiphashKey};
use libkern::mem::timingsafe_bcmp::timingsafe_bcmp;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::SaFamily;
use sysdefs::net::if_wg::WgPeerEndpoint;
use sysdefs::net::socket::{AF_INET, AF_INET6};

use super::if_::M_DEVBUF;
use super::wg_noise::Secret;
use crate::fs::subr::siphash_key;
use crate::time::clock::{Timespec, TimespecExt};
use crate::time::tc::getnanouptime;

/// `COOKIE_MAC_SIZE`.
pub const COOKIE_MAC_SIZE: usize = 16;
/// `COOKIE_KEY_SIZE`.
pub const COOKIE_KEY_SIZE: usize = 32;
/// `COOKIE_NONCE_SIZE`.
pub const COOKIE_NONCE_SIZE: usize = XCHACHA20POLY1305_NONCE_SIZE;
/// `COOKIE_COOKIE_SIZE`.
pub const COOKIE_COOKIE_SIZE: usize = 16;
/// `COOKIE_SECRET_SIZE`.
pub const COOKIE_SECRET_SIZE: usize = 32;
/// `COOKIE_INPUT_SIZE`.
pub const COOKIE_INPUT_SIZE: usize = 32;
/// `COOKIE_ENCRYPTED_SIZE`.
pub const COOKIE_ENCRYPTED_SIZE: usize = COOKIE_COOKIE_SIZE + COOKIE_MAC_SIZE;

/// `COOKIE_MAC1_KEY_LABEL`.
pub const COOKIE_MAC1_KEY_LABEL: &[u8] = b"mac1----";
/// `COOKIE_COOKIE_KEY_LABEL`.
pub const COOKIE_COOKIE_KEY_LABEL: &[u8] = b"cookie--";
/// `COOKIE_SECRET_MAX_AGE` (seconds).
pub const COOKIE_SECRET_MAX_AGE: i64 = 120;
/// `COOKIE_SECRET_LATENCY` (seconds).
pub const COOKIE_SECRET_LATENCY: i64 = 5;

// Constants for initiation rate limiting

/// `RATELIMIT_SIZE`.
pub const RATELIMIT_SIZE: usize = 1 << 13;
/// `RATELIMIT_SIZE_MAX`.
pub const RATELIMIT_SIZE_MAX: usize = RATELIMIT_SIZE * 8;
/// `NSEC_PER_SEC`.
pub const NSEC_PER_SEC: u64 = 1_000_000_000;
/// `INITIATIONS_PER_SECOND`.
pub const INITIATIONS_PER_SECOND: u64 = 20;
/// `INITIATIONS_BURSTABLE`.
pub const INITIATIONS_BURSTABLE: u64 = 5;
/// `INITIATION_COST`.
pub const INITIATION_COST: u64 = NSEC_PER_SEC / INITIATIONS_PER_SECOND;
/// `TOKEN_MAX`.
pub const TOKEN_MAX: u64 = INITIATION_COST * INITIATIONS_BURSTABLE;
/// `ELEMENT_TIMEOUT` (seconds).
pub const ELEMENT_TIMEOUT: i64 = 1;
/// `IPV4_MASK_SIZE`: use all 4 bytes of IPv4 address.
pub const IPV4_MASK_SIZE: usize = 4;
/// `IPV6_MASK_SIZE`: use top 8 bytes (/64) of IPv6 address.
pub const IPV6_MASK_SIZE: usize = 8;

/// `struct cookie_macs`: the two MACs at the end of a handshake message.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CookieMacs {
    /// `mac1`.
    pub mac1: [u8; COOKIE_MAC_SIZE],
    /// `mac2`.
    pub mac2: [u8; COOKIE_MAC_SIZE],
}

/// `struct ratelimit_entry`: the token bucket of one source address.
struct RatelimitEntry {
    /// `r_entry`: the next one of the bucket.
    next: Bucket,
    /// `r_af`.
    af: SaFamily,
    /// `r_in` (its `IPV4_MASK_SIZE` bytes, then zeros) or the top `IPV6_MASK_SIZE` bytes of
    /// `r_in6`.
    addr: [u8; IPV6_MASK_SIZE],
    /// `r_last_time`: nanouptime.
    last_time: Timespec,
    /// `r_tokens`.
    tokens: u64,
}

/// `LIST_HEAD(, ratelimit_entry)`: a bucket of `rl_table`, the head of its chain.
type Bucket = Option<PoolBox<RatelimitEntry>>;

/// What a rate limiter's `rl_lock` guards.
struct RatelimitTable {
    /// `rl_table`: `RATELIMIT_SIZE` buckets, none once [`ratelimit_deinit`] freed them.
    buckets: Option<MArray<Bucket>>,
    /// `rl_table_num`: the entries in them.
    num: usize,
    /// `rl_last_gc`: nanouptime.
    last_gc: Timespec,
}

impl Drop for RatelimitTable {
    fn drop(&mut self) {
        // Entry by entry: a chain dropped by its head would recurse.
        ratelimit_gc(self, true);
    }
}

/// `struct ratelimit`: the token buckets of the sources of one address family.
struct Ratelimit {
    /// `rl_secret`: the hash key of the table.
    secret: SiphashKey,
    /// `rl_lock` and what it guards.
    table: Rwlocked<RatelimitTable>,
}

/// What a maker's `cp_lock` guards.
struct MakerState {
    /// `cp_mac1_key`.
    mac1_key: Secret<COOKIE_KEY_SIZE>,
    /// `cp_cookie_key`.
    cookie_key: Secret<COOKIE_KEY_SIZE>,
    /// `cp_cookie`: the last cookie the peer sent.
    cookie: Secret<COOKIE_COOKIE_SIZE>,
    /// `cp_birthdate`: when it came, nanouptime.
    birthdate: Timespec,
    /// `cp_mac1_valid`: `mac1_last` waits for a cookie.
    mac1_valid: bool,
    /// `cp_mac1_last`.
    mac1_last: [u8; COOKIE_MAC_SIZE],
}

/// `struct cookie_maker`: the sender's side: the keys derived from the peer's public key and
/// the last cookie the peer sent.
pub struct CookieMaker {
    /// `cp_lock` and what it guards.
    state: Rwlocked<MakerState>,
}

impl CookieMaker {
    /// `cookie_maker_init`: a maker for the peer whose public key is `key`.
    pub fn new(key: &[u8; COOKIE_INPUT_SIZE]) -> Self {
        let mut state = MakerState {
            mac1_key: Secret::zeroed(),
            cookie_key: Secret::zeroed(),
            cookie: Secret::zeroed(),
            birthdate: Timespec::ZERO,
            mac1_valid: false,
            mac1_last: [0; COOKIE_MAC_SIZE],
        };
        // Whoever knows the public key can make these two: the value may move to its place.
        cookie_precompute_key(&mut state.mac1_key, key, COOKIE_MAC1_KEY_LABEL);
        cookie_precompute_key(&mut state.cookie_key, key, COOKIE_COOKIE_KEY_LABEL);
        Self {
            state: Rwlocked::new("cookie_maker", state),
        }
    }
}

/// What a checker's `cc_key_lock` guards.
struct CheckerKeys {
    /// `cc_mac1_key`.
    mac1: Secret<COOKIE_KEY_SIZE>,
    /// `cc_cookie_key`.
    cookie: Secret<COOKIE_KEY_SIZE>,
}

/// What a checker's `cc_secret_lock` guards.
struct CheckerSecret {
    /// `cc_secret_birthdate`: nanouptime.
    birthdate: Timespec,
    /// `cc_secret`.
    secret: Secret<COOKIE_SECRET_SIZE>,
}

/// `struct cookie_checker`: the receiver's side: the keys derived from our public key, the
/// rotating cookie secret and the rate limiters.
pub struct CookieChecker {
    /// `cc_ratelimit_v4`.
    ratelimit_v4: Ratelimit,
    /// `cc_ratelimit_v6`.
    ratelimit_v6: Ratelimit,
    /// `cc_key_lock` and what it guards.
    keys: Rwlocked<CheckerKeys>,
    /// `cc_secret_lock` and what it guards.
    secret: Rwlocked<CheckerSecret>,
}

impl CookieChecker {
    /// `cookie_checker_init`: a checker without keys; `ENOBUFS` when a rate limiter's table
    /// cannot be allocated. Without keys is not closed: until [`cookie_checker_update`] gives it
    /// one, and again after an update with none, its `mac1` key is 32 zero bytes, as the C's,
    /// with which anyone can make a `mac1` it takes. What refuses the message then is Noise, on
    /// a local without identity (`EINVAL` of [`super::wg_noise::noise_consume_initiation`] and
    /// [`super::wg_noise::noise_consume_response`]).
    pub fn new() -> Result<Self, Errno> {
        Ok(Self {
            ratelimit_v4: ratelimit_init()?,
            ratelimit_v6: ratelimit_init()?,
            keys: Rwlocked::new(
                "cookie_checker_key",
                CheckerKeys {
                    mac1: Secret::zeroed(),
                    cookie: Secret::zeroed(),
                },
            ),
            secret: Rwlocked::new(
                "cookie_checker_secret",
                CheckerSecret {
                    birthdate: Timespec::ZERO,
                    secret: Secret::zeroed(),
                },
            ),
        })
    }
}

/// `wg_ratelimit_pool`: the rate limiters' entries.
static RATELIMIT_POOL: BoxPool<RatelimitEntry> = BoxPool::new();

// Public Functions

/// Makes the rate limiters' pool, before the first [`CookieChecker`] (`wgattach`'s `pool_init`).
/// A pool made already stays (the host tests call this once each).
pub fn cookie_init() -> Result<(), Errno> {
    match RATELIMIT_POOL.init(IPL_NET, 0, "wgratelimit") {
        Ok(()) | Err(Errno::EBUSY) => Ok(()),
        Err(e) => Err(e),
    }
}

/// `cookie_checker_update`: the MAC and cookie keys for our public key `key`, or none (no
/// identity: the keys are zero, as in a new checker, [`CookieChecker::new`]).
pub fn cookie_checker_update(cc: &CookieChecker, key: Option<&[u8; COOKIE_INPUT_SIZE]>) {
    let mut keys = cc.keys.write();
    if let Some(key) = key {
        cookie_precompute_key(&mut keys.mac1, key, COOKIE_MAC1_KEY_LABEL);
        cookie_precompute_key(&mut keys.cookie, key, COOKIE_COOKIE_KEY_LABEL);
    } else {
        keys.mac1.clear();
        keys.cookie.clear();
    }
}

/// `cookie_checker_deinit`: frees the rate limiters' entries and tables, and wipes the keys and
/// the cookies' secret, which the C leaves in the memory it frees.
pub fn cookie_checker_deinit(cc: &CookieChecker) {
    ratelimit_deinit(&cc.ratelimit_v4);
    ratelimit_deinit(&cc.ratelimit_v6);
    cookie_checker_update(cc, None);
    cc.secret.write().secret.clear();
}

/// `cookie_checker_create_payload`: the body of a cookie message for the sender at `src`: a
/// random `nonce` and the cookie sealed under our cookie key, with the sender's `mac1` as
/// associated data.
pub fn cookie_checker_create_payload(
    cc: &CookieChecker,
    cm: &CookieMacs,
    nonce: &mut [u8; COOKIE_NONCE_SIZE],
    ecookie: &mut [u8; COOKIE_ENCRYPTED_SIZE],
    src: &WgPeerEndpoint,
) {
    let mut cookie = Secret::<COOKIE_COOKIE_SIZE>::zeroed();

    cookie_checker_make_cookie(cc, &mut cookie, src);
    arc4random_buf(nonce);

    let keys = cc.keys.read();
    xchacha20poly1305_encrypt(ecookie, &*cookie, &cm.mac1, nonce, &keys.cookie);
}

/// `cookie_maker_consume_payload`: opens a cookie message answering our last MAC'd message
/// and keeps the cookie for `mac2`. `ETIMEDOUT` when no message waits for one (or the cookie
/// was already taken), `EINVAL` when it does not open.
pub fn cookie_maker_consume_payload(
    cp: &CookieMaker,
    nonce: &[u8; COOKIE_NONCE_SIZE],
    ecookie: &[u8; COOKIE_ENCRYPTED_SIZE],
) -> Result<(), Errno> {
    let mut cookie = Secret::<COOKIE_COOKIE_SIZE>::zeroed();

    let mut state = cp.state.write();
    if !state.mac1_valid {
        return Err(Errno::ETIMEDOUT);
    }
    if !xchacha20poly1305_decrypt(
        &mut *cookie,
        ecookie,
        &state.mac1_last,
        nonce,
        &state.cookie_key,
    ) {
        return Err(Errno::EINVAL);
    }

    state.cookie.copy_from_slice(&*cookie);
    state.birthdate = getnanouptime();
    state.mac1_valid = false;
    Ok(())
}

/// `cookie_maker_mac`: the MACs of `buf` (a handshake message up to its MACs): `mac1` always,
/// `mac2` with the peer's cookie while it is fresh, zero otherwise.
pub fn cookie_maker_mac(cp: &CookieMaker, cm: &mut CookieMacs, buf: &[u8]) {
    let mut state = cp.state.write();

    cookie_macs_mac1(cm, buf, &state.mac1_key);

    state.mac1_last = cm.mac1;
    state.mac1_valid = true;

    if cookie_timer_expired(
        &state.birthdate,
        COOKIE_SECRET_MAX_AGE - COOKIE_SECRET_LATENCY,
        0,
    ) {
        cm.mac2 = [0; COOKIE_MAC_SIZE];
    } else {
        cookie_macs_mac2(cm, buf, &state.cookie);
    }
}

/// `explicit_bzero` of `p_cookie` before `wg_peer_destroy` frees the peer: the keys, the cookie
/// and the last `mac1`. `bsd`'s `pool_put` runs no drop; the kernel's `wg(4)` (N8.4b) drops the
/// peer and has no use for this.
pub fn cookie_maker_wipe(cp: &CookieMaker) {
    let mut state = cp.state.write();
    state.mac1_key.clear();
    state.cookie_key.clear();
    state.cookie.clear();
    state.birthdate = Timespec::ZERO;
    state.mac1_valid = false;
    state.mac1_last = [0; COOKIE_MAC_SIZE];
}

/// `cookie_checker_validate_macs`: checks the MACs of a received handshake message from
/// `src`. `EINVAL`: a bad `mac1` (drop it). Under load (`busy`): `EAGAIN` for a bad `mac2`
/// (send a cookie), `ECONNREFUSED` when the source is over its rate, `EAFNOSUPPORT` for an
/// address family without a rate limiter.
pub fn cookie_checker_validate_macs(
    cc: &CookieChecker,
    cm: &CookieMacs,
    buf: &[u8],
    busy: bool,
    src: &WgPeerEndpoint,
) -> Result<(), Errno> {
    let mut our_cm = CookieMacs::default();

    // Validate incoming MACs
    cookie_macs_mac1(&mut our_cm, buf, &cc.keys.read().mac1);

    // If mac1 is invalid, we want to drop the packet
    if timingsafe_bcmp(&our_cm.mac1, &cm.mac1) {
        return Err(Errno::EINVAL);
    }

    if !busy {
        return Ok(());
    }

    let mut cookie = Secret::<COOKIE_COOKIE_SIZE>::zeroed();
    cookie_checker_make_cookie(cc, &mut cookie, src);
    cookie_macs_mac2(&mut our_cm, buf, &cookie);

    // If the mac2 is invalid, we want to send a cookie response
    if timingsafe_bcmp(&our_cm.mac2, &cm.mac2) {
        return Err(Errno::EAGAIN);
    }

    // If the mac2 is valid, we may want rate limit the peer
    match src.sa_family() {
        AF_INET => ratelimit_allow(&cc.ratelimit_v4, src),
        AF_INET6 => ratelimit_allow(&cc.ratelimit_v6, src),
        _ => Err(Errno::EAFNOSUPPORT),
    }
}

// Private functions

/// `cookie_precompute_key`: `key = HASH(label || input)`.
fn cookie_precompute_key(
    key: &mut [u8; COOKIE_KEY_SIZE],
    input: &[u8; COOKIE_INPUT_SIZE],
    label: &[u8],
) {
    let mut blake = Blake2sState::<COOKIE_KEY_SIZE>::new();

    blake.update(label);
    blake.update(input);
    blake.finalize(key);
}

/// `cookie_macs_mac1`: `mac1 = MAC(key, buf)`.
fn cookie_macs_mac1(cm: &mut CookieMacs, buf: &[u8], key: &[u8; COOKIE_KEY_SIZE]) {
    let mut state = Blake2sState::<COOKIE_MAC_SIZE>::default();
    state.init_key(key);
    state.update(buf);
    state.finalize(&mut cm.mac1);
}

/// `cookie_macs_mac2`: `mac2 = MAC(cookie, buf || mac1)`.
fn cookie_macs_mac2(cm: &mut CookieMacs, buf: &[u8], key: &[u8; COOKIE_COOKIE_SIZE]) {
    let mut state = Blake2sState::<COOKIE_MAC_SIZE>::default();
    state.init_key(key);
    state.update(buf);
    state.update(&cm.mac1);
    state.finalize(&mut cm.mac2);
}

/// `cookie_timer_expired`: is `birthdate` unset, or more than `sec` seconds and `nsec`
/// nanoseconds of uptime ago? (The C's `ETIMEDOUT`.)
fn cookie_timer_expired(birthdate: &Timespec, sec: i64, nsec: i64) -> bool {
    !birthdate.is_set() || getnanouptime() > birthdate.add(Timespec::new(sec, nsec))
}

/// `cookie_checker_make_cookie`: the cookie of the source `src`: its address and port MAC'd
/// with the secret, made anew every `COOKIE_SECRET_MAX_AGE` seconds; random bytes, which no
/// `mac2` can have been made with, for a family without one.
fn cookie_checker_make_cookie(
    cc: &CookieChecker,
    cookie: &mut [u8; COOKIE_COOKIE_SIZE],
    src: &WgPeerEndpoint,
) {
    let mut state = Blake2sState::<COOKIE_COOKIE_SIZE>::default();

    {
        let mut guard = cc.secret.write();
        if cookie_timer_expired(&guard.birthdate, COOKIE_SECRET_MAX_AGE, 0) {
            arc4random_buf(&mut *guard.secret);
            guard.birthdate = getnanouptime();
        }
        state.init_key(&*guard.secret);
    }

    match src.sa_family() {
        AF_INET => {
            let sin = src.sa_sin();
            state.update(&sin.sin_addr.s_addr.to_ne_bytes());
            state.update(&sin.sin_port.to_ne_bytes());
            state.finalize(cookie);
        }
        AF_INET6 => {
            let sin6 = src.sa_sin6();
            state.update(&sin6.sin6_addr.s6_addr);
            state.update(&sin6.sin6_port.to_ne_bytes());
            state.finalize(cookie);
        }
        _ => arc4random_buf(cookie),
    }
}

/// `ratelimit_init`: an empty table and a random hash key; `ENOBUFS` without memory.
fn ratelimit_init() -> Result<Ratelimit, Errno> {
    let buckets =
        MArray::new(M_DEVBUF, M_NOWAIT, RATELIMIT_SIZE, |_| None).ok_or(Errno::ENOBUFS)?;
    Ok(Ratelimit {
        secret: siphash_key(),
        table: Rwlocked::new(
            "ratelimit_lock",
            RatelimitTable {
                buckets: Some(buckets),
                num: 0,
                last_gc: Timespec::ZERO,
            },
        ),
    })
}

/// `ratelimit_deinit`: frees every entry and the table.
fn ratelimit_deinit(rl: &Ratelimit) {
    let mut table = rl.table.write();
    ratelimit_gc(&mut table, true);
    table.buckets = None;
}

/// `ratelimit_gc`: frees the entries idle for more than `ELEMENT_TIMEOUT` (at most once per
/// `ELEMENT_TIMEOUT`), or all of them when `force`.
fn ratelimit_gc(table: &mut RatelimitTable, force: bool) {
    let expiry = if force {
        None
    } else {
        if !cookie_timer_expired(&table.last_gc, ELEMENT_TIMEOUT, 0) || table.num == 0 {
            return;
        }
        table.last_gc = getnanouptime();
        Some(getnanouptime().sub(Timespec::new(ELEMENT_TIMEOUT, 0)))
    };

    for bucket in table.buckets.iter_mut().flat_map(|b| b.iter_mut()) {
        // LIST_FOREACH_SAFE with a cursor: `link` is the link that leads to the entry.
        let mut link = bucket;
        loop {
            match link {
                None => break,
                Some(r) if expiry.is_none_or(|expiry| r.last_time < expiry) => {
                    *link = r.next.take();
                    table.num -= 1;
                }
                Some(r) => link = &mut r.next,
            }
        }
    }
}

/// `ratelimit_allow`: takes an initiation's cost from the bucket of the address of `src` (a
/// new one starts nearly full); `ECONNREFUSED` when it is empty, or no bucket can be made.
fn ratelimit_allow(rl: &Ratelimit, src: &WgPeerEndpoint) -> Result<(), Errno> {
    let af = src.sa_family();
    let mut addr = [0u8; IPV6_MASK_SIZE];
    let len = match af {
        AF_INET => {
            addr[..IPV4_MASK_SIZE].copy_from_slice(&src.sa_sin().sin_addr.s_addr.to_ne_bytes());
            IPV4_MASK_SIZE
        }
        AF_INET6 => {
            addr.copy_from_slice(&src.sa_sin6().sin6_addr.s6_addr[..IPV6_MASK_SIZE]);
            IPV6_MASK_SIZE
        }
        _ => return Err(Errno::ECONNREFUSED),
    };
    let key = SipHash24(&rl.secret, &addr[..len]);
    let index = key as usize & (RATELIMIT_SIZE - 1);

    let mut table = rl.table.write();
    let mut cur = match &mut table.buckets {
        Some(buckets) => buckets[index].as_deref_mut(),
        None => return Err(Errno::ECONNREFUSED),
    };

    while let Some(r) = cur {
        if r.af != af || r.addr != addr {
            cur = r.next.as_deref_mut();
            continue;
        }

        // If we get to here, we've found an entry for the endpoint. We apply standard token
        // bucket, by calculating the time lapsed since our last_time, adding that, ensuring
        // that we cap the tokens at TOKEN_MAX. If the endpoint has no tokens left (that is
        // tokens < INITIATION_COST) then we block the request, otherwise we subtract the
        // INITIATION_COST and return OK.
        let now = getnanouptime();
        let elapsed = now.sub(r.last_time).to_nsec();
        r.last_time = now;
        r.tokens = r.tokens.saturating_add(elapsed).min(TOKEN_MAX);
        if r.tokens < INITIATION_COST {
            return Err(Errno::ECONNREFUSED);
        }
        r.tokens -= INITIATION_COST;
        return Ok(());
    }

    // If we get to here, we didn't have an entry for the endpoint.
    ratelimit_gc(&mut table, false);

    // Hard limit on number of entries
    if table.num >= RATELIMIT_SIZE_MAX {
        return Err(Errno::ECONNREFUSED);
    }

    // Out of memory is a refusal too
    let mut r = RATELIMIT_POOL
        .get(PR_NOWAIT, || RatelimitEntry {
            next: None,
            af,
            addr,
            last_time: getnanouptime(),
            tokens: TOKEN_MAX - INITIATION_COST,
        })
        .ok_or(Errno::ECONNREFUSED)?;

    // Insert entry into the hashtable
    let table = &mut *table;
    if let Some(buckets) = &mut table.buckets {
        r.next = buckets[index].take();
        buckets[index] = Some(r);
        table.num += 1;
    }
    Ok(())
}

// A member of the wire structures of `if_wg.c`; the table's length is a mask plus one.
const _: () = {
    assert!(size_of::<CookieMacs>() == 2 * COOKIE_MAC_SIZE);
    assert!(align_of::<CookieMacs>() == 1);
    assert!(RATELIMIT_SIZE.is_power_of_two());
};

/// The rate limiters' entries out, for wg(4)'s tests.
#[cfg(test)]
pub(super) fn ratelimit_nout() -> u64 {
    RATELIMIT_POOL.nout()
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // `WGTEST`'s `cookie_ratelimit_timings_test` (the sleeps are timecounter advances),
    // `cookie_ratelimit_capacity_test` and `cookie_mac_test`, `mac1`/`mac2` vectors computed with
    // an independent BLAKE2s (Python's `hashlib`), and what the C does not test: the ages of a
    // cookie and of the secret, the collection of a full table, the allocations that fail.
    //
    // The C's `cookie_mac_test` repeats its last step for IPv6 with the IPv4 address
    // (wg_cookie.c:525); `cookie_mac_test_v6` gives it an IPv6 one.

    use std::sync::MutexGuard;

    use hal::random::arc4random;
    use sysdefs::netinet::in_::SockaddrIn;
    use sysdefs::netinet6::in6::SockaddrIn6;

    use super::*;
    use crate::net::wg_noise::tests::{advance_uptime, hex};
    use crate::testutil::{fail_pool, malloc_out};

    /// `MESSAGE_LEN`.
    const MESSAGE_LEN: usize = 64;

    /// The host doubles, the uptime this test's own, and the pool, made once for the process: its
    /// items are counted before and after.
    fn setup() -> MutexGuard<'static, ()> {
        let g = crate::net::wg_noise::tests::setup();
        cookie_init().expect("the pool");
        g
    }

    fn sa(sin: &SockaddrIn) -> WgPeerEndpoint {
        let mut ep = WgPeerEndpoint::default();
        ep.set_sa_sin(sin);
        ep
    }

    fn sa6(sin6: &SockaddrIn6) -> WgPeerEndpoint {
        let mut ep = WgPeerEndpoint::default();
        ep.set_sa_sin6(sin6);
        ep
    }

    /// An IPv4 source.
    fn v4(addr: u32, port: u16) -> WgPeerEndpoint {
        let mut sin = SockaddrIn {
            sin_len: size_of::<SockaddrIn>() as u8,
            sin_family: AF_INET,
            sin_port: port,
            ..SockaddrIn::default()
        };
        sin.sin_addr.s_addr = addr;
        sa(&sin)
    }

    /// `struct expected_results`: the result of the constant address and the sleep before it.
    const RL_EXPECTED: [(Result<(), Errno>, i64); 11] = {
        let cost = (NSEC_PER_SEC / INITIATIONS_PER_SECOND) as i64;
        [
            (Ok(()), 0),
            (Ok(()), 0),
            (Ok(()), 0),
            (Ok(()), 0),
            (Ok(()), 0),
            (Err(Errno::ECONNREFUSED), 0),
            (Ok(()), cost),
            (Err(Errno::ECONNREFUSED), 0),
            (Ok(()), cost * 2),
            (Ok(()), 0),
            (Err(Errno::ECONNREFUSED), 0),
        ]
    };

    #[test]
    fn cookie_ratelimit_timings_test() {
        let _g = setup();
        let before = RATELIMIT_POOL.nout();
        let rl = ratelimit_init().expect("ratelimit_init");

        let mut sin6 = SockaddrIn6 {
            sin6_family: AF_INET6,
            ..SockaddrIn6::default()
        };

        for (i, (result, sleep_time)) in RL_EXPECTED.iter().enumerate() {
            if *sleep_time != 0 {
                advance_uptime(*sleep_time);
            }

            // The first v4 ratelimit_allow is against a constant address, and should be
            // indifferent to the port.
            assert_eq!(
                ratelimit_allow(&rl, &v4(0x0102_0304, arc4random() as u16)),
                *result,
                "malicious v4, iter {i}"
            );

            // The second ratelimit_allow is to test that an arbitrary address is still allowed.
            assert_eq!(
                ratelimit_allow(&rl, &v4(0x0102_0305 + i as u32, arc4random() as u16)),
                Ok(()),
                "non-malicious v4, iter {i}"
            );

            // The first v6 ratelimit_allow is against a constant address, and should be
            // indifferent to the port. We also mutate the lower 64 bits of the address as we
            // want to ensure ratelimit occurs against the higher 64 bits (/64 network).
            sin6.sin6_addr.set_s6_addr32(0, 0x0102_0304);
            sin6.sin6_addr.set_s6_addr32(1, 0x0506_0708);
            sin6.sin6_addr.set_s6_addr32(2, i as u32);
            sin6.sin6_addr.set_s6_addr32(3, i as u32);
            sin6.sin6_port = arc4random() as u16;
            assert_eq!(
                ratelimit_allow(&rl, &sa6(&sin6)),
                *result,
                "malicious v6, iter {i}"
            );

            // Again, test that an address different to above is still allowed.
            sin6.sin6_addr.set_s6_addr32(0, 0x0102_0305 + i as u32);
            sin6.sin6_port = arc4random() as u16;
            assert_eq!(
                ratelimit_allow(&rl, &sa6(&sin6)),
                Ok(()),
                "non-malicious v6, iter {i}"
            );
        }
        assert_eq!(RATELIMIT_POOL.nout() - before, 24);
        drop(rl);
        assert_eq!(RATELIMIT_POOL.nout(), before);
    }

    /// Makes every entry of `rl`, and its last collection, `secs` seconds older.
    fn age(rl: &Ratelimit, secs: i64) {
        let table = &mut *rl.table.write();
        table.last_gc.tv_sec -= secs;
        for bucket in table.buckets.as_mut().expect("a table").iter_mut() {
            let mut cur = bucket.as_deref_mut();
            while let Some(r) = cur {
                r.last_time.tv_sec -= secs;
                cur = r.next.as_deref_mut();
            }
        }
    }

    #[test]
    fn cookie_ratelimit_capacity_test() {
        let _g = setup();
        let before = RATELIMIT_POOL.nout();
        let held = malloc_out(M_DEVBUF);
        let rl = ratelimit_init().expect("ratelimit_init");
        assert!(malloc_out(M_DEVBUF) > held);

        // Here we test that the ratelimiter has an upper bound on the number of addresses to be
        // limited
        for i in 0..RATELIMIT_SIZE_MAX as u32 {
            assert_eq!(
                ratelimit_allow(&rl, &v4(i, 1234)),
                Ok(()),
                "allow, iter {i}"
            );
        }
        let new = v4(RATELIMIT_SIZE_MAX as u32, 1234);
        assert_eq!(
            ratelimit_allow(&rl, &new),
            Err(Errno::ECONNREFUSED),
            "a new one is refused"
        );
        assert_eq!(
            ratelimit_allow(&rl, &v4(7, 1)),
            Ok(()),
            "a known one is not"
        );
        assert_eq!(rl.table.read().num, RATELIMIT_SIZE_MAX);
        assert_eq!(RATELIMIT_POOL.nout() - before, RATELIMIT_SIZE_MAX as u64);

        // One second on, exactly, nothing is old enough; a moment later the new one's arrival
        // empties the table, but for the entry used in between.
        age(&rl, ELEMENT_TIMEOUT);
        assert_eq!(ratelimit_allow(&rl, &new), Err(Errno::ECONNREFUSED));
        assert_eq!(ratelimit_allow(&rl, &v4(9, 1)), Ok(()));
        advance_uptime(1_000_000);
        assert_eq!(ratelimit_allow(&rl, &new), Ok(()));
        assert_eq!(rl.table.read().num, 2);
        assert_eq!(RATELIMIT_POOL.nout() - before, 2);

        // The collection runs once per ELEMENT_TIMEOUT at most.
        {
            let mut table = rl.table.write();
            table.last_gc = getnanouptime();
        }
        let idle = rl.table.read().last_gc;
        assert_eq!(ratelimit_allow(&rl, &v4(10, 1)), Ok(()));
        assert_eq!(rl.table.read().last_gc, idle);
        assert_eq!(rl.table.read().num, 3);

        ratelimit_deinit(&rl);
        assert_eq!(rl.table.read().num, 0);
        assert_eq!(RATELIMIT_POOL.nout(), before);
        assert_eq!(malloc_out(M_DEVBUF), held);
        // Without a table every source is refused, and a second deinit does nothing.
        assert_eq!(ratelimit_allow(&rl, &new), Err(Errno::ECONNREFUSED));
        ratelimit_deinit(&rl);
    }

    #[test]
    fn an_entry_that_cannot_be_made_is_a_refusal() {
        let _g = setup();
        let rl = ratelimit_init().expect("ratelimit_init");
        fail_pool("wgratelimit", 1);
        assert_eq!(
            ratelimit_allow(&rl, &v4(1, 1)),
            Err(Errno::ECONNREFUSED),
            "no memory"
        );
        fail_pool("wgratelimit", 0);
        assert_eq!(rl.table.read().num, 0);
        assert_eq!(ratelimit_allow(&rl, &v4(1, 1)), Ok(()));
        assert_eq!(rl.table.read().num, 1);
    }

    /// The four parties of `cookie_mac_test`: a maker and a checker over a random key, a random
    /// message and its MACs.
    fn mac_test() -> (CookieMaker, CookieChecker, [u8; MESSAGE_LEN], CookieMacs) {
        let mut shared = [0u8; COOKIE_INPUT_SIZE];
        let mut message = [0u8; MESSAGE_LEN];
        arc4random_buf(&mut shared);
        arc4random_buf(&mut message);

        let maker = CookieMaker::new(&shared);
        let checker = CookieChecker::new().expect("cookie_checker_allocate");
        cookie_checker_update(&checker, Some(&shared));

        let mut cm = CookieMacs {
            mac1: [1; COOKIE_MAC_SIZE],
            mac2: [1; COOKIE_MAC_SIZE],
        };
        cookie_maker_mac(&maker, &mut cm, &message);
        (maker, checker, message, cm)
    }

    /// A cookie message from `checker` to `src`, taken by `maker`.
    fn give_cookie(
        checker: &CookieChecker,
        maker: &CookieMaker,
        cm: &CookieMacs,
        src: &WgPeerEndpoint,
    ) -> Result<(), Errno> {
        let mut nonce = [0u8; COOKIE_NONCE_SIZE];
        let mut cookie = [0u8; COOKIE_ENCRYPTED_SIZE];
        cookie_checker_create_payload(checker, cm, &mut nonce, &mut cookie, src);
        cookie_maker_consume_payload(maker, &nonce, &cookie)
    }

    #[test]
    fn cookie_mac_test() {
        let _g = setup();
        let (maker, checker, message, mut cm) = mac_test();
        let mut nonce = [0u8; COOKIE_NONCE_SIZE];
        let mut cookie = [0u8; COOKIE_ENCRYPTED_SIZE];
        let src = v4(1, 51820);
        let spoofed = v4(!1, 51820);
        let validate = |cm: &CookieMacs, busy, src| {
            cookie_checker_validate_macs(&checker, cm, &message, busy, src)
        };

        // Check we have a null mac2
        assert_eq!(
            cm.mac2, [0; COOKIE_MAC_SIZE],
            "validate_macs_noload_mac2_zeroed"
        );

        // Validate all bytes are checked in mac1
        for i in 0..cm.mac1.len() {
            cm.mac1[i] = !cm.mac1[i];
            for busy in [false, true] {
                assert_eq!(
                    validate(&cm, busy, &src),
                    Err(Errno::EINVAL),
                    "validate_macs_noload_munge"
                );
            }
            cm.mac1[i] = !cm.mac1[i];
        }

        // Check we can successfully validate the MAC
        assert_eq!(
            validate(&cm, false, &src),
            Ok(()),
            "validate_macs_noload_normal"
        );

        // Check we get a EAGAIN if no mac2 and under load
        assert_eq!(
            validate(&cm, true, &src),
            Err(Errno::EAGAIN),
            "validate_macs_load_normal"
        );

        // Simulate a cookie message
        cookie_checker_create_payload(&checker, &cm, &mut nonce, &mut cookie, &src);

        // Validate all bytes are checked in cookie
        for i in 0..cookie.len() {
            cookie[i] = !cookie[i];
            assert_eq!(
                cookie_maker_consume_payload(&maker, &nonce, &cookie),
                Err(Errno::EINVAL),
                "consume_payload_munge"
            );
            cookie[i] = !cookie[i];
        }

        // Check we can actually consume the payload
        assert_eq!(
            cookie_maker_consume_payload(&maker, &nonce, &cookie),
            Ok(()),
            "consume_payload_normal"
        );

        // Check replay isn't allowed
        assert_eq!(
            cookie_maker_consume_payload(&maker, &nonce, &cookie),
            Err(Errno::ETIMEDOUT),
            "consume_payload_normal_replay"
        );

        // MAC message again, with MAC2
        cookie_maker_mac(&maker, &mut cm, &message);

        // Check we added a mac2
        assert_ne!(cm.mac2, [0; COOKIE_MAC_SIZE], "validate_macs_make_mac2");

        // Check we get OK if mac2 and under load
        assert_eq!(
            validate(&cm, true, &src),
            Ok(()),
            "validate_macs_load_normal_mac2"
        );

        // Check we get EAGAIN if we munge the source IP
        assert_eq!(
            validate(&cm, true, &spoofed),
            Err(Errno::EAGAIN),
            "validate_macs_load_spoofip_mac2"
        );

        // Check we get OK if mac2 and under load
        assert_eq!(
            validate(&cm, true, &src),
            Ok(()),
            "validate_macs_load_normal_mac2_retry"
        );

        // The rate limiter is behind a good mac2: the third of a burst of five passed, two more
        // do and then the source is refused, with the same message or another.
        for _ in 2..INITIATIONS_BURSTABLE {
            assert_eq!(validate(&cm, true, &src), Ok(()));
        }
        assert_eq!(validate(&cm, true, &src), Err(Errno::ECONNREFUSED));
        assert_eq!(validate(&cm, false, &src), Ok(()), "only under load");
    }

    #[test]
    fn a_cookie_lives_115_seconds_at_the_maker_and_120_at_the_checker() {
        let _g = setup();
        let (maker, checker, message, mut cm) = mac_test();
        let src = v4(1, 51820);
        assert_eq!(give_cookie(&checker, &maker, &cm, &src), Ok(()));
        cookie_maker_mac(&maker, &mut cm, &message);
        let good = cm;
        assert_ne!(good.mac2, [0; COOKIE_MAC_SIZE]);

        // A cookie expires COOKIE_SECRET_MAX_AGE - COOKIE_SECRET_LATENCY seconds after it came.
        let age = COOKIE_SECRET_MAX_AGE - COOKIE_SECRET_LATENCY;
        maker.state.write().birthdate.tv_sec -= age;
        cookie_maker_mac(&maker, &mut cm, &message);
        assert_eq!(cm, good, "exactly that old");
        maker.state.write().birthdate.tv_sec -= 1;
        cookie_maker_mac(&maker, &mut cm, &message);
        assert_eq!(cm.mac1, good.mac1);
        assert_eq!(cm.mac2, [0; COOKIE_MAC_SIZE], "expired cookie");

        // The secret is the same for COOKIE_SECRET_MAX_AGE seconds, and then the cookies made
        // with it are not good any more.
        let secret = || *checker.secret.read().secret;
        let first = secret();
        checker.secret.write().birthdate.tv_sec -= COOKIE_SECRET_MAX_AGE;
        assert_eq!(
            cookie_checker_validate_macs(&checker, &good, &message, true, &src),
            Ok(())
        );
        assert_eq!(secret(), first);
        checker.secret.write().birthdate.tv_sec -= 1;
        assert_eq!(
            cookie_checker_validate_macs(&checker, &good, &message, true, &src),
            Err(Errno::EAGAIN)
        );
        assert_ne!(secret(), first);
        assert_eq!(checker.secret.read().birthdate, getnanouptime());
    }

    #[test]
    fn a_wiped_maker_keeps_nothing() {
        let _g = setup();
        let (maker, checker, _, cm) = mac_test();
        assert_eq!(give_cookie(&checker, &maker, &cm, &v4(1, 51820)), Ok(()));
        {
            let state = maker.state.read();
            assert_ne!(*state.mac1_key, [0; COOKIE_KEY_SIZE]);
            assert_ne!(*state.cookie, [0; COOKIE_COOKIE_SIZE]);
        }
        cookie_maker_wipe(&maker);
        let state = maker.state.read();
        assert_eq!(*state.mac1_key, [0; COOKIE_KEY_SIZE]);
        assert_eq!(*state.cookie_key, [0; COOKIE_KEY_SIZE]);
        assert_eq!(*state.cookie, [0; COOKIE_COOKIE_SIZE]);
        assert_eq!(state.mac1_last, [0; COOKIE_MAC_SIZE]);
        assert!(!state.mac1_valid && !state.birthdate.is_set());
    }

    #[test]
    fn mac1_and_mac2_match_blake2s() {
        let _g = setup();
        let public: [u8; COOKIE_INPUT_SIZE] = core::array::from_fn(|i| i as u8 + 1);
        let message: [u8; MESSAGE_LEN] = core::array::from_fn(|i| i as u8);

        let mut key = [0u8; COOKIE_KEY_SIZE];
        cookie_precompute_key(&mut key, &public, COOKIE_MAC1_KEY_LABEL);
        assert_eq!(
            key.to_vec(),
            hex("121b33018813efaa1d3128cdec1392897828e98831f01822c250ddfdf7090183")
        );
        cookie_precompute_key(&mut key, &public, COOKIE_COOKIE_KEY_LABEL);
        assert_eq!(
            key.to_vec(),
            hex("2f87e1b72843ca5c7d1f3d56271f4a9e22cd2c8f01c86b1b88bd8fb7d7871de1")
        );

        // The maker's mac1 under the peer's key, and mac2 under a cookie it was given.
        let maker = CookieMaker::new(&public);
        assert_eq!(*maker.state.read().cookie_key, key);
        let cookie: [u8; COOKIE_COOKIE_SIZE] = core::array::from_fn(|i| 100 + i as u8);
        {
            let mut state = maker.state.write();
            *state.cookie = cookie;
            state.birthdate = getnanouptime();
        }
        let mut cm = CookieMacs::default();
        cookie_maker_mac(&maker, &mut cm, &message);
        assert_eq!(cm.mac1.to_vec(), hex("2e743ab5b23e1b0298b197f5c23943fd"));
        assert_eq!(cm.mac2.to_vec(), hex("9ee62d59a538b2d54f1c086f5a6f3693"));

        // A checker for the same public key accepts that mac1 and refuses any other.
        let checker = CookieChecker::new().expect("checker");
        let src = WgPeerEndpoint::default();
        let validate = || cookie_checker_validate_macs(&checker, &cm, &message, false, &src);
        assert_eq!(validate(), Err(Errno::EINVAL), "no key yet");
        cookie_checker_update(&checker, Some(&public));
        assert_eq!(validate(), Ok(()));
        cookie_checker_update(&checker, None);
        assert_eq!(validate(), Err(Errno::EINVAL));
        // No keys is a key of zeros, which anyone can use: Noise is what refuses then.
        let mut anyones = CookieMacs::default();
        cookie_macs_mac1(&mut anyones, &message, &[0; COOKIE_KEY_SIZE]);
        assert_eq!(
            cookie_checker_validate_macs(&checker, &anyones, &message, false, &src),
            Ok(())
        );
        let keys = checker.keys.read();
        assert_eq!((*keys.mac1, *keys.cookie), ([0; 32], [0; 32]), "wiped");
    }

    #[test]
    fn cookie_mac_test_v6() {
        let _g = setup();
        let (maker, checker, message, mut cm) = mac_test();
        let mut sin6 = SockaddrIn6 {
            sin6_family: AF_INET6,
            sin6_len: size_of::<SockaddrIn6>() as u8,
            sin6_port: 51820,
            ..SockaddrIn6::default()
        };
        sin6.sin6_addr.s6_addr[0] = 0x20;
        sin6.sin6_addr.s6_addr[1] = 0x01;
        sin6.sin6_addr.s6_addr[15] = 1;
        let validate = |cm: &CookieMacs, busy, sin6: &SockaddrIn6| {
            cookie_checker_validate_macs(&checker, cm, &message, busy, &sa6(sin6))
        };

        // Without load only mac1 counts.
        assert_eq!(validate(&cm, false, &sin6), Ok(()));
        // Under load, no mac2 means a cookie.
        assert_eq!(validate(&cm, true, &sin6), Err(Errno::EAGAIN));

        // The cookie of an IPv6 source is made from its address and port.
        assert_eq!(give_cookie(&checker, &maker, &cm, &sa6(&sin6)), Ok(()));
        cookie_maker_mac(&maker, &mut cm, &message);
        assert_ne!(cm.mac2, [0; COOKIE_MAC_SIZE]);
        assert_eq!(validate(&cm, true, &sin6), Ok(()));

        // Another address or another port is another cookie; the flow label is not looked at.
        let mut other = sin6;
        other.sin6_addr.s6_addr[15] = 2;
        assert_eq!(validate(&cm, true, &other), Err(Errno::EAGAIN));
        let mut other = sin6;
        other.sin6_port = 51821;
        assert_eq!(validate(&cm, true, &other), Err(Errno::EAGAIN));
        let mut other = sin6;
        other.sin6_flowinfo = 5;
        assert_eq!(validate(&cm, true, &other), Ok(()));
    }

    #[test]
    fn a_source_of_another_family_gets_no_cookie_that_works() {
        let _g = setup();
        let (maker, checker, message, mut cm) = mac_test();
        let src = WgPeerEndpoint::default();
        assert_eq!(src.sa_family(), 0);
        assert_eq!(
            cookie_checker_validate_macs(&checker, &cm, &message, false, &src),
            Ok(())
        );
        assert_eq!(give_cookie(&checker, &maker, &cm, &src), Ok(()));
        cookie_maker_mac(&maker, &mut cm, &message);
        assert_eq!(
            cookie_checker_validate_macs(&checker, &cm, &message, true, &src),
            Err(Errno::EAGAIN),
            "its cookie is random each time"
        );
        assert_eq!(
            ratelimit_allow(&checker.ratelimit_v4, &src),
            Err(Errno::ECONNREFUSED)
        );
    }

    #[test]
    fn ratelimit_v6_counts_a_slash_64() {
        let _g = setup();
        let rl = ratelimit_init().expect("ratelimit_init");

        let mut sin6 = SockaddrIn6 {
            sin6_family: AF_INET6,
            ..SockaddrIn6::default()
        };
        sin6.sin6_addr.set_s6_addr32(0, 0x0102_0304);
        sin6.sin6_addr.set_s6_addr32(1, 0);

        // INITIATIONS_BURSTABLE initiations pass, whatever the interface identifier or the port,
        // then the whole /64 is refused.
        for i in 0..INITIATIONS_BURSTABLE as u32 {
            sin6.sin6_addr.set_s6_addr32(3, i);
            sin6.sin6_port = i as u16;
            assert_eq!(ratelimit_allow(&rl, &sa6(&sin6)), Ok(()), "iter {i}");
        }
        sin6.sin6_addr.set_s6_addr32(3, 99);
        assert_eq!(ratelimit_allow(&rl, &sa6(&sin6)), Err(Errno::ECONNREFUSED));

        // The same bits as an IPv4 address are another source, and so is another /64.
        assert_eq!(ratelimit_allow(&rl, &v4(0x0102_0304, 0)), Ok(()));
        sin6.sin6_addr.set_s6_addr32(1, 0x0506_0709);
        assert_eq!(ratelimit_allow(&rl, &sa6(&sin6)), Ok(()));
        assert_eq!(rl.table.read().num, 3);
    }
}
/* </TESTS> */

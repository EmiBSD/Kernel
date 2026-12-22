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
//! The Noise protocol of WireGuard (`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`):
//! `<net/wg_noise.h>` and `net/wg_noise.c`.
//!
//! Upstream: sys/net/wg_noise.h @ 3ce1f3f79392
//! Upstream: sys/net/wg_noise.c @ 3ce1f3f79392
//! LZ: sys/net/wg_noise.rs@e8249449d905
//!
//! A [`NoiseLocal`] holds the interface's static key pair; a [`NoiseRemote`] holds a peer's
//! static public key, the pre-computed static-static Diffie-Hellman, the state of a handshake
//! in progress and up to three transport key pairs (next, current, previous). The initiator
//! calls [`noise_create_initiation`], the responder [`noise_consume_initiation`] and
//! [`noise_create_response`], the initiator [`noise_consume_response`]; both then derive the
//! transport keys with [`noise_remote_begin_session`] and move data with
//! [`noise_remote_encrypt`] and [`noise_remote_decrypt`]. The responder's new key pair waits as
//! the next one until the first data packet under it confirms the session.
//!
//! What Noise asks of the interface (`if_wg.c`) is the trait [`NoiseUpcall`]: the peer of a
//! public key, a session index for a peer, and an index given back.
//!
//! Locks, in the order they are taken: the local's identity (`l_identity_lock`), the remote's
//! handshake (`r_handshake_lock`), the remote's key pairs (`r_keypair_mtx`, `IPL_NET`), then
//! whatever the upcall takes. Each one owns what it guards. The AEAD of a data packet runs
//! under the key pairs' mutex, as in the C: one peer's packets are encrypted, and decrypted, one
//! at a time.
//!
//! ## Deviations
//! - Two bugs of the C are fixed (docs/OPENBSD_BUGS.md): `noise_consume_response` leaves its
//!   copy of the pre-shared key on the stack (540: it is a [`Secret`] here), and
//!   `noise_remote_encrypt` sends the one packet whose nonce is `REJECT_AFTER_MESSAGES`, which
//!   every receiver refuses (541: refused here, as the other three comparisons of the C with
//!   that limit do).
//! - The send counter stops at `u64::MAX` where the C's `atomic_inc_long_nv` would wrap to
//!   nonce 0 of the same key. A refused encryption consumes a nonce, as in the C, so the wrap
//!   needs more than 8,000 calls after the limit; [`noise_remote_ready`] keeps `if_wg.c` from
//!   making them.
//! - `noise_mix_ss` answers `EINVAL` for a missing static-static secret, where the C's private
//!   function says `ENOENT` and each of its callers turns that into `EINVAL`.
//!
//! ## Redesign
//! - The locks own their data: `l_identity_lock` is `NoiseLocal`'s [`Rwlocked`] identity,
//!   `r_handshake_lock` holds the handshake, `r_psk`, `r_ss`, `r_timestamp` and `r_last_init`,
//!   `r_keypair_mtx` the three key pairs and their roles. LZ's `Cell`s, its two `unsafe impl
//!   Sync` and its "valid all zero" structures are gone: [`NoiseLocal::new`] and
//!   [`NoiseRemote::new`] make the values, and [`noise_remote_init`] is what is left of the C's
//!   function, the static-static DH under the identity's lock.
//! - `struct noise_upcall` is the trait [`NoiseUpcall`], given to each call that needs it: the
//!   remote keeps no `r_local` and the local no `l_upcall`. Its `Peer` type is who holds a
//!   remote, so `u_index_set` receives the peer instead of a remote to go back from with
//!   `CONTAINER_OF`. The identity a handshake uses is not an argument beside the peer: it is
//!   [`NoiseUpcall::local`] of that peer (the C's `r_local`), so a peer cannot be paired with
//!   the identity of another interface (N8.4b).
//! - [`noise_local_lock_identity`] answers a guard, [`NoiseIdentity`], whose drop is
//!   `noise_local_unlock_identity`; what the C asserts with `rw_assert_wrlock` is an argument of
//!   that type.
//! - The key pairs are three slots and the C's three pointers are the names of slots; a free one
//!   is one that no role names, so `r_unused_keypairs` (and LZ's three `unsafe`) is gone. A
//!   rotation moves names, never a key pair, and [`noise_remote_begin_session`] writes the new
//!   one in its slot instead of copying a `struct noise_keypair` off the stack.
//! - `c_mtx` is gone: the counter lives under the key pairs' mutex, which the C holds wherever
//!   it takes `c_mtx`. One mutex per received packet, not two; the "racy read" the C accepts is
//!   an ordinary read. The AEAD borrows the key where LZ copied it out of its cell and wiped the
//!   copy, once per packet.
//! - Every local the C clears with `explicit_bzero` is a [`Secret`], wiped by its drop on every
//!   path, `?` included; so are the keys inside the handshake, the identity and the key pairs.
//! - [`noise_remote_encrypt`] and [`noise_remote_decrypt`] answer what they did: the C's
//!   `ESTALE` and `ECONNRESET`, errors that mean the packet was processed, are
//!   [`NoiseSent::rekey`], [`NoiseRecv::Rekey`] and [`NoiseRecv::Confirmed`]. `EINVAL`, the
//!   packet refused, is the only error.
//! - `noise_kdf` takes its outputs as arrays of 32 bytes, in order: the C's five `KASSERT`s on
//!   their lengths and on which may be absent are the types.
//! - `noise_remote_keypair_allocate`, `noise_remote_handshake_index_get` and
//!   `noise_counter_send`, one line each now, are written where they were called.

use core::ops::{Deref, DerefMut};

use crypto::aead::chachapoly::{
    CHACHA20POLY1305_AUTHTAG_SIZE, CHACHA20POLY1305_KEY_SIZE, chacha20poly1305_decrypt,
    chacha20poly1305_decrypt_inplace, chacha20poly1305_encrypt_inplace,
};
use crypto::dh::curve25519::{
    CURVE25519_KEY_SIZE, curve25519, curve25519_clamp_secret, curve25519_generate_public,
    curve25519_generate_secret,
};
use crypto::hash::blake2s::{BLAKE2S_HASH_SIZE, Blake2sState, blake2s, blake2s_hmac};
use hal::cpu::intr::IPL_NET;
use hal::mem::explicit_bzero;
use hal::random::arc4random_buf;
use hal::sync::mutex::Mutexed;
use hal::sync::rwlock::{Rwlocked, WriteGuard};
use libkern::mem::timingsafe_bcmp::timingsafe_bcmp;
use sysdefs::base::errno::Errno;

use crate::assert::kassert;
use crate::time::clock::{Timespec, TimespecExt};
use crate::time::tc::{getnanotime, getnanouptime};

/// `NOISE_PUBLIC_KEY_LEN`.
pub const NOISE_PUBLIC_KEY_LEN: usize = CURVE25519_KEY_SIZE;
/// `NOISE_SYMMETRIC_KEY_LEN`.
pub const NOISE_SYMMETRIC_KEY_LEN: usize = CHACHA20POLY1305_KEY_SIZE;
/// `NOISE_TIMESTAMP_LEN`: a TAI64N label, `sizeof(uint64_t) + sizeof(uint32_t)`.
pub const NOISE_TIMESTAMP_LEN: usize = size_of::<u64>() + size_of::<u32>();
/// `NOISE_AUTHTAG_LEN`.
pub const NOISE_AUTHTAG_LEN: usize = CHACHA20POLY1305_AUTHTAG_SIZE;
/// `NOISE_HASH_LEN`.
pub const NOISE_HASH_LEN: usize = BLAKE2S_HASH_SIZE;

// Protocol string constants

/// `NOISE_HANDSHAKE_NAME`: the Noise protocol name, the construction string.
pub const NOISE_HANDSHAKE_NAME: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
/// `NOISE_IDENTIFIER_NAME`: the WireGuard identifier.
pub const NOISE_IDENTIFIER_NAME: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";

// Constants for the counter

/// `COUNTER_BITS_TOTAL`.
pub const COUNTER_BITS_TOTAL: u64 = 8192;
/// `COUNTER_BITS`: the bits of one word of the window (`unsigned long`, 64 on both machines).
pub const COUNTER_BITS: u64 = u64::BITS as u64;
/// `COUNTER_NUM`: the words of the window.
pub const COUNTER_NUM: usize = (COUNTER_BITS_TOTAL / COUNTER_BITS) as usize;
/// `COUNTER_WINDOW_SIZE`.
pub const COUNTER_WINDOW_SIZE: u64 = COUNTER_BITS_TOTAL - COUNTER_BITS;

// Constants for the keypair

/// `REKEY_AFTER_MESSAGES`.
pub const REKEY_AFTER_MESSAGES: u64 = 1 << 60;
/// `REJECT_AFTER_MESSAGES`.
pub const REJECT_AFTER_MESSAGES: u64 = u64::MAX - COUNTER_WINDOW_SIZE - 1;
/// `REKEY_AFTER_TIME` (seconds).
pub const REKEY_AFTER_TIME: i64 = 120;
/// `REKEY_AFTER_TIME_RECV` (seconds).
pub const REKEY_AFTER_TIME_RECV: i64 = 165;
/// `REJECT_AFTER_TIME` (seconds).
pub const REJECT_AFTER_TIME: i64 = 180;
/// `REJECT_INTERVAL` (nanoseconds): fifty times per sec.
pub const REJECT_INTERVAL: i64 = 1_000_000_000 / 50;
/// `REJECT_INTERVAL_MASK`: 24 = floor(log2(`REJECT_INTERVAL`)).
pub const REJECT_INTERVAL_MASK: u64 = !((1u64 << 24) - 1);

/// `N` bytes of secret, wiped when they drop: the C's `explicit_bzero` before each `return`,
/// which no path can skip here. Not `Copy`, and filled in place: a move leaves the bytes behind
/// where they were, so a filled secret is lent, or copied into another with `copy_from_slice`,
/// never moved. Nor assigned: `*a = *b` and `*a = f()` go through a temporary of the
/// compiler's that no drop covers, whenever it cannot prove the two places apart.
pub(super) struct Secret<const N: usize>([u8; N]);

impl<const N: usize> Secret<N> {
    /// `N` zeros, to be filled where they are.
    pub(super) const fn zeroed() -> Self {
        Self([0; N])
    }

    /// `explicit_bzero` in place, for a secret that outlives its use.
    pub(super) fn clear(&mut self) {
        explicit_bzero(&mut self.0);
    }
}

impl<const N: usize> Deref for Secret<N> {
    type Target = [u8; N];

    fn deref(&self) -> &[u8; N] {
        &self.0
    }
}

impl<const N: usize> DerefMut for Secret<N> {
    fn deref_mut(&mut self) -> &mut [u8; N] {
        &mut self.0
    }
}

impl<const N: usize> Drop for Secret<N> {
    fn drop(&mut self) {
        self.clear();
    }
}

/// `enum noise_state_hs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NoiseStateHs {
    /// `HS_ZEROED`.
    HsZeroed,
    /// `CREATED_INITIATION`.
    CreatedInitiation,
    /// `CONSUMED_INITIATION`.
    ConsumedInitiation,
    /// `CREATED_RESPONSE`.
    CreatedResponse,
    /// `CONSUMED_RESPONSE`.
    ConsumedResponse,
}

/// `struct noise_handshake`: the state of a handshake in progress.
struct NoiseHandshake {
    /// `hs_state`.
    state: NoiseStateHs,
    /// `hs_local_index`.
    local_index: u32,
    /// `hs_remote_index`.
    remote_index: u32,
    /// `hs_e`: our ephemeral private key (initiator) or the peer's ephemeral public key
    /// (responder).
    e: Secret<NOISE_PUBLIC_KEY_LEN>,
    /// `hs_hash`: the handshake hash.
    hash: Secret<NOISE_HASH_LEN>,
    /// `hs_ck`: the chaining key.
    ck: Secret<NOISE_HASH_LEN>,
}

impl NoiseHandshake {
    /// No handshake (`HS_ZEROED` is zero).
    const fn new() -> Self {
        Self {
            state: NoiseStateHs::HsZeroed,
            local_index: 0,
            remote_index: 0,
            e: Secret::zeroed(),
            hash: Secret::zeroed(),
            ck: Secret::zeroed(),
        }
    }

    /// The C's struct assignment `*self = *hs`, from one place to the other.
    fn copy_from(&mut self, hs: &NoiseHandshake) {
        self.state = hs.state;
        self.local_index = hs.local_index;
        self.remote_index = hs.remote_index;
        self.e.copy_from_slice(&*hs.e);
        self.hash.copy_from_slice(&*hs.hash);
        self.ck.copy_from_slice(&*hs.ck);
    }

    /// `explicit_bzero(&r->r_handshake, sizeof(r->r_handshake))`.
    fn clear(&mut self) {
        self.state = NoiseStateHs::HsZeroed;
        self.local_index = 0;
        self.remote_index = 0;
        self.e.clear();
        self.hash.clear();
        self.ck.clear();
    }
}

/// `struct noise_counter`: a key pair's send counter and replay window, under the key pairs'
/// mutex (the C's `c_mtx` is nested in it).
struct NoiseCounter {
    /// `c_send`: the next nonce to send.
    send: u64,
    /// `c_recv`: the highest nonce received.
    recv: u64,
    /// `c_backtrack`: the replay bitmap.
    backtrack: [u64; COUNTER_NUM],
}

impl NoiseCounter {
    /// A counter that sent and received nothing.
    const fn new() -> Self {
        Self {
            send: 0,
            recv: 0,
            backtrack: [0; COUNTER_NUM],
        }
    }

    /// `bzero(&kp.kp_ctr, sizeof(kp.kp_ctr))`, in place.
    fn reset(&mut self) {
        self.send = 0;
        self.recv = 0;
        self.backtrack.fill(0);
    }
}

/// `struct noise_keypair`: a pair of transport keys.
struct NoiseKeypair {
    /// `kp_valid`.
    valid: bool,
    /// `kp_is_initiator`.
    is_initiator: bool,
    /// `kp_local_index`.
    local_index: u32,
    /// `kp_remote_index`.
    remote_index: u32,
    /// `kp_send`.
    send: Secret<NOISE_SYMMETRIC_KEY_LEN>,
    /// `kp_recv`.
    recv: Secret<NOISE_SYMMETRIC_KEY_LEN>,
    /// `kp_birthdate`: nanouptime.
    birthdate: Timespec,
    /// `kp_ctr`.
    ctr: NoiseCounter,
}

impl NoiseKeypair {
    /// An unused key pair.
    const fn new() -> Self {
        Self {
            valid: false,
            is_initiator: false,
            local_index: 0,
            remote_index: 0,
            send: Secret::zeroed(),
            recv: Secret::zeroed(),
            birthdate: Timespec::ZERO,
            ctr: NoiseCounter::new(),
        }
    }
}

/// One of a remote's three key pairs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Slot {
    /// The first.
    A,
    /// The second.
    B,
    /// The third.
    C,
}

/// A remote's key pairs (`r_keypair`) and which of them plays each role. The roles name
/// distinct slots; a slot no role names is free, its keys wiped.
struct Keypairs {
    /// `r_keypair`: 3: next, current, previous.
    slots: [NoiseKeypair; 3],
    /// `r_next`: the responder's new pair, until a packet confirms it.
    next: Option<Slot>,
    /// `r_current`.
    current: Option<Slot>,
    /// `r_previous`: still good for packets on their way.
    previous: Option<Slot>,
}

impl Keypairs {
    /// Three free slots.
    const fn new() -> Self {
        Self {
            slots: [const { NoiseKeypair::new() }; 3],
            next: None,
            current: None,
            previous: None,
        }
    }

    /// The key pair in `slot`.
    fn at(&self, slot: Slot) -> &NoiseKeypair {
        &self.slots[slot as usize]
    }

    /// The key pair in `slot`, to change it.
    fn at_mut(&mut self, slot: Slot) -> &mut NoiseKeypair {
        &mut self.slots[slot as usize]
    }

    /// `noise_remote_keypair_allocate`: a free slot, for a caller that has just emptied the role
    /// its new pair will take. The other two roles name at most two slots, so when they are
    /// [`Slot::A`] and [`Slot::B`] the third is free.
    fn free_slot(&self) -> Slot {
        let named = |s| [self.next, self.current, self.previous].contains(&Some(s));
        if !named(Slot::A) {
            Slot::A
        } else if !named(Slot::B) {
            Slot::B
        } else {
            Slot::C
        }
    }
}

/// What a remote's `r_handshake_lock` guards.
struct RemoteHs {
    /// `r_handshake`.
    handshake: NoiseHandshake,
    /// `r_psk`.
    psk: Secret<NOISE_SYMMETRIC_KEY_LEN>,
    /// `r_ss`: the static-static DH. Written with the local's identity locked too, on which it
    /// depends.
    ss: Secret<NOISE_PUBLIC_KEY_LEN>,
    /// `r_timestamp`: the newest initiation timestamp.
    timestamp: [u8; NOISE_TIMESTAMP_LEN],
    /// `r_last_init`: nanouptime.
    last_init: Timespec,
}

/// `struct noise_remote`: a peer as Noise sees it.
pub struct NoiseRemote {
    /// `r_public`: the peer's static public key.
    public: [u8; NOISE_PUBLIC_KEY_LEN],
    /// `r_handshake_lock` and what it guards.
    hs: Rwlocked<RemoteHs>,
    /// `r_keypair_mtx` and what it guards.
    kp: Mutexed<Keypairs>,
}

impl NoiseRemote {
    /// The first half of `noise_remote_init`: a remote for the peer whose static key is
    /// `public`, without handshake, pre-shared key or key pairs. [`noise_remote_init`]
    /// completes it once it is where it will live.
    pub const fn new(public: &[u8; NOISE_PUBLIC_KEY_LEN]) -> Self {
        Self {
            public: *public,
            hs: Rwlocked::new(
                "noise_handshake",
                RemoteHs {
                    handshake: NoiseHandshake::new(),
                    psk: Secret::zeroed(),
                    ss: Secret::zeroed(),
                    timestamp: [0; NOISE_TIMESTAMP_LEN],
                    last_init: Timespec::ZERO,
                },
            ),
            kp: Mutexed::new(IPL_NET, Keypairs::new()),
        }
    }
}

/// What a local's `l_identity_lock` guards: our static key pair.
struct LocalKeys {
    /// `l_has_identity`.
    has_identity: bool,
    /// `l_public`.
    public: [u8; NOISE_PUBLIC_KEY_LEN],
    /// `l_private`.
    private: Secret<NOISE_PUBLIC_KEY_LEN>,
}

/// `struct noise_local`: our static identity.
pub struct NoiseLocal {
    /// `l_identity_lock` and what it guards.
    id: Rwlocked<LocalKeys>,
}

impl NoiseLocal {
    /// `noise_local_init`: a local without identity. The upcall is an argument of the functions
    /// that make it.
    pub const fn new() -> Self {
        Self {
            id: Rwlocked::new(
                "noise_local_identity",
                LocalKeys {
                    has_identity: false,
                    public: [0; NOISE_PUBLIC_KEY_LEN],
                    private: Secret::zeroed(),
                },
            ),
        }
    }
}

impl Default for NoiseLocal {
    fn default() -> Self {
        Self::new()
    }
}

/// The identity locked for writing, by [`noise_local_lock_identity`]; its drop is
/// `noise_local_unlock_identity`.
pub struct NoiseIdentity<'a>(WriteGuard<'a, LocalKeys>);

/// What [`noise_remote_encrypt`] did with a packet it encrypted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoiseSent {
    /// The peer's session index, for the packet's header.
    pub r_idx: u32,
    /// The packet's nonce, for its header.
    pub nonce: u64,
    /// The C's `ESTALE`: the packet is good to send, and a new handshake is due.
    pub rekey: bool,
}

/// What [`noise_remote_decrypt`] did with a packet it accepted. In every case the packet is
/// decrypted and must be delivered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoiseRecv {
    /// The C's 0.
    Fresh,
    /// The C's `ESTALE`: a new handshake is due.
    Rekey,
    /// The C's `ECONNRESET`: it confirmed the next key pair, now the current one.
    Confirmed,
}

/// `struct noise_upcall`: what Noise asks of the interface, a value given to each call that
/// needs it and never stored.
pub trait NoiseUpcall {
    /// Who holds a remote: `CONTAINER_OF(r, struct wg_peer, p_remote)` as a type.
    type Peer;

    /// `&peer->p_remote`.
    fn remote(peer: &Self::Peer) -> &NoiseRemote;

    /// `r->r_local`: the identity of the interface `peer` belongs to. A call that needs both a
    /// peer and an identity takes the peer alone, so no peer is ever used with the identity of
    /// another interface.
    fn local(peer: &Self::Peer) -> &NoiseLocal;

    /// The interface's own identity: [`NoiseUpcall::local`] of every peer of its.
    fn identity(&self) -> &NoiseLocal;

    /// `u_remote_get`: the peer whose static public key is `public`, if the interface knows it.
    /// Called with the identity locked for reading.
    fn remote_get(&self, public: &[u8; NOISE_PUBLIC_KEY_LEN]) -> Option<Self::Peer>;

    /// `u_index_set`: a session index of its own for `peer`. Called with the remote's handshake
    /// locked for writing.
    fn index_set(&self, peer: &Self::Peer) -> u32;

    /// `u_index_drop`: gives the session index `index` back. Called with the remote's handshake
    /// locked for writing or with its key pairs' mutex held, at `IPL_NET`: it never sleeps.
    fn index_drop(&self, index: u32);
}

// Set/Get noise parameters

/// `noise_local_lock_identity`.
pub fn noise_local_lock_identity(l: &NoiseLocal) -> NoiseIdentity<'_> {
    NoiseIdentity(l.id.write())
}

/// `noise_local_set_private`: our static private key (clamped) and its public key; `ENXIO`
/// when the key has no public key (all zero).
pub fn noise_local_set_private(
    id: &mut NoiseIdentity<'_>,
    private: &[u8; NOISE_PUBLIC_KEY_LEN],
) -> Result<(), Errno> {
    let id = &mut *id.0;

    id.private.copy_from_slice(private);
    curve25519_clamp_secret(&mut id.private);
    id.has_identity = curve25519_generate_public(&mut id.public, private);

    if id.has_identity {
        Ok(())
    } else {
        Err(Errno::ENXIO)
    }
}

/// `noise_local_keys`: copies out our public and private keys; `ENXIO` without an identity.
pub fn noise_local_keys(
    l: &NoiseLocal,
    public: Option<&mut [u8; NOISE_PUBLIC_KEY_LEN]>,
    private: Option<&mut [u8; NOISE_PUBLIC_KEY_LEN]>,
) -> Result<(), Errno> {
    let id = l.id.read();
    if !id.has_identity {
        return Err(Errno::ENXIO);
    }
    if let Some(public) = public {
        *public = id.public;
    }
    if let Some(private) = private {
        private.copy_from_slice(&*id.private);
    }
    Ok(())
}

/// The second half of `noise_remote_init`: completes the remote of the new `peer`, seen from
/// its interface's identity.
pub fn noise_remote_init<U: NoiseUpcall>(up: &U, peer: &U::Peer) {
    let id = noise_local_lock_identity(U::local(peer));
    noise_remote_precompute(up, U::remote(peer), &id);
}

/// `noise_remote_set_psk`: sets the pre-shared key; `EEXIST` when it is the one already set.
pub fn noise_remote_set_psk(
    r: &NoiseRemote,
    psk: &[u8; NOISE_SYMMETRIC_KEY_LEN],
) -> Result<(), Errno> {
    let mut hs = r.hs.write();
    if !timingsafe_bcmp(&*hs.psk, psk) {
        return Err(Errno::EEXIST);
    }
    hs.psk.copy_from_slice(psk);
    Ok(())
}

/// `noise_remote_keys`: copies out the peer's public key and the pre-shared key; `ENOENT`
/// when there is no pre-shared key (it is all zero).
pub fn noise_remote_keys(
    r: &NoiseRemote,
    public: Option<&mut [u8; NOISE_PUBLIC_KEY_LEN]>,
    psk: Option<&mut [u8; NOISE_SYMMETRIC_KEY_LEN]>,
) -> Result<(), Errno> {
    static NULL_PSK: [u8; NOISE_SYMMETRIC_KEY_LEN] = [0; NOISE_SYMMETRIC_KEY_LEN];

    if let Some(public) = public {
        *public = r.public;
    }

    let hs = r.hs.read();
    if let Some(psk) = psk {
        psk.copy_from_slice(&*hs.psk);
    }
    if timingsafe_bcmp(&*hs.psk, &NULL_PSK) {
        Ok(())
    } else {
        Err(Errno::ENOENT)
    }
}

/// `noise_remote_precompute`: the static-static DH with the identity `id`, and the end of any
/// handshake in progress. To be called for every remote after [`noise_local_set_private`],
/// before the identity is unlocked.
pub fn noise_remote_precompute<U: NoiseUpcall>(up: &U, r: &NoiseRemote, id: &NoiseIdentity<'_>) {
    let id = &*id.0;
    let mut ss = Secret::<NOISE_PUBLIC_KEY_LEN>::zeroed();
    if !id.has_identity || !curve25519(&mut ss, &id.private, &r.public) {
        ss.clear();
    }

    let mut hs = r.hs.write();
    hs.ss.copy_from_slice(&*ss);
    noise_remote_handshake_index_drop(up, &hs.handshake);
    hs.handshake.clear();
}

// Handshake functions

/// `noise_create_initiation`: the initiator's first message to `peer`: our ephemeral public
/// key `ue`, our static public key encrypted (`es`) and the encrypted timestamp (`ets`);
/// `s_idx` is the session index the interface gave. `EINVAL` without an identity, or when a
/// Diffie-Hellman gives zero.
pub fn noise_create_initiation<U: NoiseUpcall>(
    up: &U,
    peer: &U::Peer,
    s_idx: &mut u32,
    ue: &mut [u8; NOISE_PUBLIC_KEY_LEN],
    es: &mut [u8; NOISE_PUBLIC_KEY_LEN + NOISE_AUTHTAG_LEN],
    ets: &mut [u8; NOISE_TIMESTAMP_LEN + NOISE_AUTHTAG_LEN],
) -> Result<(), Errno> {
    let r = U::remote(peer);
    let mut key = Secret::<NOISE_SYMMETRIC_KEY_LEN>::zeroed();

    let id = U::local(peer).id.read();
    let mut guard = r.hs.write();
    let RemoteHs {
        handshake: hs, ss, ..
    } = &mut *guard;

    if !id.has_identity {
        return Err(Errno::EINVAL);
    }
    noise_param_init(&mut hs.ck, &mut hs.hash, &r.public);

    // e
    curve25519_generate_secret(&mut hs.e, arc4random_buf);
    if !curve25519_generate_public(ue, &hs.e) {
        return Err(Errno::EINVAL);
    }
    noise_msg_ephemeral(&mut hs.ck, &mut hs.hash, ue);

    // es
    noise_mix_dh(&mut hs.ck, Some(&mut key), &hs.e, &r.public)?;

    // s
    es[..NOISE_PUBLIC_KEY_LEN].copy_from_slice(&id.public);
    noise_msg_encrypt(es, NOISE_PUBLIC_KEY_LEN, &key, &mut hs.hash);

    // ss
    noise_mix_ss(&mut hs.ck, &mut key, ss)?;

    // {t}
    ets[..NOISE_TIMESTAMP_LEN].copy_from_slice(&noise_tai64n_now());
    noise_msg_encrypt(ets, NOISE_TIMESTAMP_LEN, &key, &mut hs.hash);

    noise_remote_handshake_index_drop(up, hs);
    hs.state = NoiseStateHs::CreatedInitiation;
    hs.local_index = up.index_set(peer);
    *s_idx = hs.local_index;
    Ok(())
}

/// `noise_consume_initiation`: the responder's processing of an initiation: finds the peer
/// whose static key `es` carries, checks the timestamp against replays and floods, and keeps
/// the handshake for [`noise_create_response`]. `EINVAL` for a message that is not that peer's,
/// is a replay or comes too soon.
pub fn noise_consume_initiation<U: NoiseUpcall>(
    up: &U,
    s_idx: u32,
    ue: &[u8; NOISE_PUBLIC_KEY_LEN],
    es: &[u8; NOISE_PUBLIC_KEY_LEN + NOISE_AUTHTAG_LEN],
    ets: &[u8; NOISE_TIMESTAMP_LEN + NOISE_AUTHTAG_LEN],
) -> Result<U::Peer, Errno> {
    let mut hs = NoiseHandshake::new();
    let mut key = Secret::<NOISE_SYMMETRIC_KEY_LEN>::zeroed();
    let mut r_public = [0u8; NOISE_PUBLIC_KEY_LEN];
    let mut timestamp = [0u8; NOISE_TIMESTAMP_LEN];

    let id = up.identity().id.read();
    if !id.has_identity {
        return Err(Errno::EINVAL);
    }
    noise_param_init(&mut hs.ck, &mut hs.hash, &id.public);

    // e
    noise_msg_ephemeral(&mut hs.ck, &mut hs.hash, ue);

    // es
    noise_mix_dh(&mut hs.ck, Some(&mut key), &id.private, ue)?;

    // s
    noise_msg_decrypt(&mut r_public, es, &key, &mut hs.hash)?;

    // Lookup the remote we received from
    let peer = up.remote_get(&r_public).ok_or(Errno::EINVAL)?;
    let r = U::remote(&peer);

    // ss. The C reads r_ss with the identity locked only, which is what keeps it from changing;
    // here the handshake's lock owns it, taken once, a step earlier than the C takes it.
    let mut guard = r.hs.write();
    noise_mix_ss(&mut hs.ck, &mut key, &guard.ss)?;

    // {t}
    noise_msg_decrypt(&mut timestamp, ets, &key, &mut hs.hash)?;

    hs.e.copy_from_slice(ue);

    // We have successfully computed the same results, now we ensure that this is not an
    // initiation replay, or a flood attack

    // Replay
    if timestamp <= guard.timestamp {
        return Err(Errno::EINVAL);
    }
    guard.timestamp = timestamp;

    // Flood attack
    if !noise_timer_expired(&guard.last_init, 0, REJECT_INTERVAL) {
        return Err(Errno::EINVAL);
    }
    guard.last_init = getnanouptime();

    // Ok, we're happy to accept this initiation now
    noise_remote_handshake_index_drop(up, &guard.handshake);
    hs.state = NoiseStateHs::ConsumedInitiation;
    hs.local_index = up.index_set(&peer);
    hs.remote_index = s_idx;
    guard.handshake.copy_from(&hs);
    drop(guard);
    drop(id);
    Ok(peer)
}

/// `noise_create_response`: the responder's message after a consumed initiation: our
/// ephemeral public key `ue` and the empty encrypted payload `en`; `s_idx` is our session
/// index, `r_idx` the initiator's. `EINVAL` when no initiation was consumed.
pub fn noise_create_response<U: NoiseUpcall>(
    peer: &U::Peer,
    s_idx: &mut u32,
    r_idx: &mut u32,
    ue: &mut [u8; NOISE_PUBLIC_KEY_LEN],
    en: &mut [u8; NOISE_AUTHTAG_LEN],
) -> Result<(), Errno> {
    let mut key = Secret::<NOISE_SYMMETRIC_KEY_LEN>::zeroed();
    let mut e = Secret::<NOISE_PUBLIC_KEY_LEN>::zeroed();
    let r = U::remote(peer);

    let _id = U::local(peer).id.read();
    let mut guard = r.hs.write();
    let RemoteHs {
        handshake: hs, psk, ..
    } = &mut *guard;

    if hs.state != NoiseStateHs::ConsumedInitiation {
        return Err(Errno::EINVAL);
    }

    // e
    curve25519_generate_secret(&mut e, arc4random_buf);
    if !curve25519_generate_public(ue, &e) {
        return Err(Errno::EINVAL);
    }
    noise_msg_ephemeral(&mut hs.ck, &mut hs.hash, ue);

    // ee
    noise_mix_dh(&mut hs.ck, None, &e, &hs.e)?;

    // se
    noise_mix_dh(&mut hs.ck, None, &e, &r.public)?;

    // psk
    noise_mix_psk(&mut hs.ck, &mut hs.hash, &mut key, psk);

    // {}
    noise_msg_encrypt(en, 0, &key, &mut hs.hash);

    hs.state = NoiseStateHs::CreatedResponse;
    *r_idx = hs.remote_index;
    *s_idx = hs.local_index;
    Ok(())
}

/// `noise_consume_response`: the initiator's processing of a response to the initiation whose
/// index is `r_idx`; `s_idx` is the responder's index. `EINVAL` for a message that does not
/// answer it.
pub fn noise_consume_response<U: NoiseUpcall>(
    peer: &U::Peer,
    s_idx: u32,
    r_idx: u32,
    ue: &[u8; NOISE_PUBLIC_KEY_LEN],
    en: &[u8; NOISE_AUTHTAG_LEN],
) -> Result<(), Errno> {
    let mut hs = NoiseHandshake::new();
    let mut key = Secret::<NOISE_SYMMETRIC_KEY_LEN>::zeroed();
    let mut preshared_key = Secret::<NOISE_SYMMETRIC_KEY_LEN>::zeroed();
    let r = U::remote(peer);

    let id = U::local(peer).id.read();
    if !id.has_identity {
        return Err(Errno::EINVAL);
    }

    {
        let guard = r.hs.read();
        hs.copy_from(&guard.handshake);
        preshared_key.copy_from_slice(&*guard.psk);
    }

    if hs.state != NoiseStateHs::CreatedInitiation || hs.local_index != r_idx {
        return Err(Errno::EINVAL);
    }

    // e
    noise_msg_ephemeral(&mut hs.ck, &mut hs.hash, ue);

    // ee
    noise_mix_dh(&mut hs.ck, None, &hs.e, ue)?;

    // se
    noise_mix_dh(&mut hs.ck, None, &id.private, ue)?;

    // psk
    noise_mix_psk(&mut hs.ck, &mut hs.hash, &mut key, &preshared_key);

    // {}
    noise_msg_decrypt(&mut [], en, &key, &mut hs.hash)?;

    hs.remote_index = s_idx;

    // The handshake may have changed while the lock was free: only the one this message
    // answers moves on.
    let mut guard = r.hs.write();
    if guard.handshake.state != hs.state || guard.handshake.local_index != hs.local_index {
        return Err(Errno::EINVAL);
    }
    hs.state = NoiseStateHs::ConsumedResponse;
    guard.handshake.copy_from(&hs);
    Ok(())
}

/// `noise_remote_begin_session`: derives the transport key pair from a finished handshake and
/// installs it: as current for the initiator, as next (until confirmed) for the responder.
/// `EINVAL` when no handshake is finished.
pub fn noise_remote_begin_session<U: NoiseUpcall>(up: &U, r: &NoiseRemote) -> Result<(), Errno> {
    let mut send = Secret::<NOISE_SYMMETRIC_KEY_LEN>::zeroed();
    let mut recv = Secret::<NOISE_SYMMETRIC_KEY_LEN>::zeroed();

    let mut guard = r.hs.write();
    let hs = &mut guard.handshake;

    // We now derive the keypair from the handshake
    let is_initiator = match hs.state {
        NoiseStateHs::ConsumedResponse => {
            noise_kdf(&mut send, &mut [&mut recv], &[], Some(&hs.ck));
            true
        }
        NoiseStateHs::CreatedResponse => {
            noise_kdf(&mut recv, &mut [&mut send], &[], Some(&hs.ck));
            false
        }
        _ => return Err(Errno::EINVAL),
    };
    let birthdate = getnanouptime();

    // Now we need to add_new_keypair
    {
        let mut guard = r.kp.lock();
        let kps = &mut *guard;
        let next = kps.next.take();

        if is_initiator {
            let current = kps.current.take();
            let previous = kps.previous.take();
            if next.is_some() {
                kps.previous = next;
                noise_remote_keypair_free(up, kps, current);
            } else {
                kps.previous = current;
            }
            noise_remote_keypair_free(up, kps, previous);
        } else {
            let previous = kps.previous.take();
            noise_remote_keypair_free(up, kps, next);
            noise_remote_keypair_free(up, kps, previous);
        }

        let slot = kps.free_slot();
        if is_initiator {
            kps.current = Some(slot);
        } else {
            kps.next = Some(slot);
        }
        let kp = kps.at_mut(slot);
        kp.valid = true;
        kp.is_initiator = is_initiator;
        kp.local_index = hs.local_index;
        kp.remote_index = hs.remote_index;
        kp.send.copy_from_slice(&*send);
        kp.recv.copy_from_slice(&*recv);
        kp.birthdate = birthdate;
        kp.ctr.reset();
    }

    // The index is the key pair's now: the handshake goes without dropping it.
    hs.clear();
    Ok(())
}

/// `noise_remote_clear`: forgets the handshake and every key pair.
pub fn noise_remote_clear<U: NoiseUpcall>(up: &U, r: &NoiseRemote) {
    {
        let mut hs = r.hs.write();
        noise_remote_handshake_index_drop(up, &hs.handshake);
        hs.handshake.clear();
    }

    let mut guard = r.kp.lock();
    let kps = &mut *guard;
    for kp in [kps.next.take(), kps.current.take(), kps.previous.take()] {
        noise_remote_keypair_free(up, kps, kp);
    }
}

/// `explicit_bzero` of `p_remote` before `wg_peer_destroy` frees the peer: every secret of `r`,
/// its handshake and its key pairs wiped in place, with no index given back
/// ([`noise_remote_clear`] did that). `bsd`'s `pool_put` runs no drop; the kernel's `wg(4)`
/// (N8.4b) drops the peer and has no use for this. The peer's public key stays.
pub fn noise_remote_wipe(r: &NoiseRemote) {
    {
        let mut hs = r.hs.write();
        hs.handshake.clear();
        hs.psk.clear();
        hs.ss.clear();
        hs.timestamp = [0; NOISE_TIMESTAMP_LEN];
        hs.last_init = Timespec::ZERO;
    }
    let mut kps = r.kp.lock();
    for slot in [Slot::A, Slot::B, Slot::C] {
        let kp = kps.at_mut(slot);
        kp.send.clear();
        kp.recv.clear();
    }
    (kps.next, kps.current, kps.previous) = (None, None, None);
}

/// `noise_remote_expire_current`: invalidates the next and current key pairs (the identity
/// changed).
pub fn noise_remote_expire_current(r: &NoiseRemote) {
    let mut guard = r.kp.lock();
    let kps = &mut *guard;
    for slot in [kps.next, kps.current].into_iter().flatten() {
        kps.at_mut(slot).valid = false;
    }
}

/// `noise_remote_ready`: may we send with the current key pair? `EINVAL` when not.
pub fn noise_remote_ready(r: &NoiseRemote) -> Result<(), Errno> {
    let kps = r.kp.lock();
    match kps.current.map(|slot| kps.at(slot)) {
        Some(kp)
            if kp.valid
                && !noise_timer_expired(&kp.birthdate, REJECT_AFTER_TIME, 0)
                && kp.ctr.recv < REJECT_AFTER_MESSAGES
                && kp.ctr.send < REJECT_AFTER_MESSAGES =>
        {
            Ok(())
        }
        _ => Err(Errno::EINVAL),
    }
}

/// `noise_remote_encrypt`: encrypts `buf[..plain_len]` in place with the current key pair and
/// appends the tag (`buf` holds `plain_len + NOISE_AUTHTAG_LEN` bytes). `EINVAL`, and `buf` as
/// it was, when there is no key pair to send with.
pub fn noise_remote_encrypt(
    r: &NoiseRemote,
    buf: &mut [u8],
    plain_len: usize,
) -> Result<NoiseSent, Errno> {
    kassert!(buf.len() == plain_len + NOISE_AUTHTAG_LEN);

    let mut guard = r.kp.lock();
    let kps = &mut *guard;
    let slot = kps.current.ok_or(Errno::EINVAL)?;
    let kp = kps.at_mut(slot);

    // We confirm that our values are within our tolerances. We want:
    //  - a valid keypair
    //  - our keypair to be less than REJECT_AFTER_TIME seconds old
    //  - our receive counter to be less than REJECT_AFTER_MESSAGES
    //  - our send counter to be less than REJECT_AFTER_MESSAGES
    if !kp.valid
        || noise_timer_expired(&kp.birthdate, REJECT_AFTER_TIME, 0)
        || kp.ctr.recv >= REJECT_AFTER_MESSAGES
    {
        return Err(Errno::EINVAL);
    }
    let nonce = kp.ctr.send;
    kp.ctr.send = nonce.saturating_add(1);
    if nonce >= REJECT_AFTER_MESSAGES {
        return Err(Errno::EINVAL);
    }

    chacha20poly1305_encrypt_inplace(buf, plain_len, &[], nonce, &kp.send);

    // If our values are still within tolerances, but we are approaching the tolerances, we
    // notify the caller that they should establish a new keypair. The current keypair can
    // continue to be used until the tolerances are hit. We notify if:
    //  - our send counter is not less than REKEY_AFTER_MESSAGES
    //  - we're the initiator and our keypair is older than REKEY_AFTER_TIME seconds
    let rekey = nonce >= REKEY_AFTER_MESSAGES
        || (kp.is_initiator && noise_timer_expired(&kp.birthdate, REKEY_AFTER_TIME, 0));
    Ok(NoiseSent {
        r_idx: kp.remote_index,
        nonce,
        rekey,
    })
}

/// `noise_remote_decrypt`: decrypts `buf` (ciphertext and tag) in place with the key pair
/// whose local index is `r_idx`, then checks `nonce` against the replay window. `EINVAL` when
/// there is no such pair, it is too old, the packet is not authentic or it is a replay.
pub fn noise_remote_decrypt<U: NoiseUpcall>(
    up: &U,
    r: &NoiseRemote,
    r_idx: u32,
    nonce: u64,
    buf: &mut [u8],
) -> Result<NoiseRecv, Errno> {
    let mut guard = r.kp.lock();
    let kps = &mut *guard;

    // We retrieve the keypair corresponding to the provided index. We attempt the current
    // keypair first as that is most likely. Only a slot with a role is looked at: it would be
    // catastrophic to decrypt against a zero'ed keypair.
    let slot = [kps.current, kps.previous, kps.next]
        .into_iter()
        .flatten()
        .find(|&slot| kps.at(slot).local_index == r_idx)
        .ok_or(Errno::EINVAL)?;
    let kp = kps.at_mut(slot);

    // We confirm that our values are within our tolerances. These values are the same as the
    // encrypt routine.
    if noise_timer_expired(&kp.birthdate, REJECT_AFTER_TIME, 0)
        || kp.ctr.recv >= REJECT_AFTER_MESSAGES
    {
        return Err(Errno::EINVAL);
    }

    // Decrypt, then validate the counter. We don't want to validate the counter before
    // decrypting as we do not know the message is authentic prior to decryption.
    if !chacha20poly1305_decrypt_inplace(buf, &[], nonce, &kp.recv) {
        return Err(Errno::EINVAL);
    }
    if noise_counter_recv(&mut kp.ctr, nonce).is_err() {
        return Err(Errno::EINVAL);
    }

    // If we've received the handshake confirming data packet then move the next keypair into
    // current. If we do slide the next keypair in, then we skip the REKEY_AFTER_TIME_RECV
    // check. This is safe to do as a data packet can't confirm a session that we are an
    // INITIATOR of.
    if kps.next == Some(slot) {
        let previous = kps.previous.take();
        noise_remote_keypair_free(up, kps, previous);
        kps.previous = kps.current;
        kps.current = kps.next.take();
        return Ok(NoiseRecv::Confirmed);
    }

    // Similar to when we encrypt, we want to notify the caller when we are approaching our
    // tolerances. We notify if:
    //  - we're the initiator and the current keypair is older than REKEY_AFTER_TIME_RECV
    //    seconds.
    let rekey = kps.current.map(|slot| kps.at(slot)).is_some_and(|kp| {
        kp.valid && kp.is_initiator && noise_timer_expired(&kp.birthdate, REKEY_AFTER_TIME_RECV, 0)
    });
    Ok(if rekey {
        NoiseRecv::Rekey
    } else {
        NoiseRecv::Fresh
    })
}

// Private functions - these should not be called outside this file under any circumstances.

/// `noise_remote_keypair_free`: frees the slot `slot`, which the caller has just taken from its
/// role: gives its index back and wipes its keys.
fn noise_remote_keypair_free<U: NoiseUpcall>(up: &U, kps: &mut Keypairs, slot: Option<Slot>) {
    if let Some(slot) = slot {
        let kp = kps.at_mut(slot);
        up.index_drop(kp.local_index);
        kp.send.clear();
        kp.recv.clear();
    }
}

/// `noise_remote_handshake_index_drop`: gives back the index of the handshake in progress, if
/// there is one.
fn noise_remote_handshake_index_drop<U: NoiseUpcall>(up: &U, hs: &NoiseHandshake) {
    if hs.state != NoiseStateHs::HsZeroed {
        up.index_drop(hs.local_index);
    }
}

/// `noise_counter_recv`: records `recv` in the replay window; `EEXIST` for a replayed, too old
/// or exhausted nonce.
fn noise_counter_recv(ctr: &mut NoiseCounter, recv: u64) -> Result<(), Errno> {
    const WORDS: u64 = COUNTER_NUM as u64;

    // Check that the recv counter is valid
    if ctr.recv >= REJECT_AFTER_MESSAGES || recv >= REJECT_AFTER_MESSAGES {
        return Err(Errno::EEXIST);
    }

    // If the packet is out of the window, invalid
    if recv + COUNTER_WINDOW_SIZE < ctr.recv {
        return Err(Errno::EEXIST);
    }

    // If the new counter is ahead of the current counter, we'll need to zero out the bitmap
    // that has previously been used
    let index_recv = recv / COUNTER_BITS;
    let index_ctr = ctr.recv / COUNTER_BITS;
    if recv > ctr.recv {
        for i in 1..=(index_recv - index_ctr).min(WORDS) {
            ctr.backtrack[((index_ctr + i) % WORDS) as usize] = 0;
        }
        ctr.recv = recv;
    }

    let word = &mut ctr.backtrack[(index_recv % WORDS) as usize];
    let bit = 1u64 << (recv % COUNTER_BITS);
    if *word & bit != 0 {
        return Err(Errno::EEXIST);
    }
    *word |= bit;
    Ok(())
}

/// `noise_kdf`: HKDF over HMAC-BLAKE2s: extracts a secret from `x` under the chaining key `ck`,
/// then expands it into `a` and, after it, the outputs of `more` in order. `ck` is `None` when
/// `a` holds it: it is read before `a` is written, as the C's callers that pass it as both
/// rely on.
fn noise_kdf(
    a: &mut [u8; NOISE_HASH_LEN],
    more: &mut [&mut [u8; NOISE_HASH_LEN]],
    x: &[u8],
    ck: Option<&[u8; NOISE_HASH_LEN]>,
) {
    let mut sec = Secret::<NOISE_HASH_LEN>::zeroed();
    let mut out = Secret::<{ NOISE_HASH_LEN + 1 }>::zeroed();

    // Extract entropy from "x" into sec
    blake2s_hmac(&mut *sec, x, ck.unwrap_or(a));

    // Expand first key: key = sec, data = 0x1
    out[0] = 1;
    blake2s_hmac(a, &out[..1], &*sec);
    out[..NOISE_HASH_LEN].copy_from_slice(a);

    // Expand the others: key = sec, data = the one before || its number
    for (number, next) in (2u8..).zip(more) {
        out[NOISE_HASH_LEN] = number;
        blake2s_hmac(*next, &*out, &*sec);
        out[..NOISE_HASH_LEN].copy_from_slice(&**next);
    }
}

/// `noise_mix_dh`: mixes the DH of `private` and `public` into the chaining key, and derives
/// `key` when wanted; `EINVAL` for a DH of zero (a low-order point).
fn noise_mix_dh(
    ck: &mut [u8; NOISE_HASH_LEN],
    key: Option<&mut [u8; NOISE_SYMMETRIC_KEY_LEN]>,
    private: &[u8; NOISE_PUBLIC_KEY_LEN],
    public: &[u8; NOISE_PUBLIC_KEY_LEN],
) -> Result<(), Errno> {
    let mut dh = Secret::<NOISE_PUBLIC_KEY_LEN>::zeroed();

    if !curve25519(&mut dh, private, public) {
        return Err(Errno::EINVAL);
    }
    match key {
        Some(key) => noise_kdf(ck, &mut [key], &*dh, None),
        None => noise_kdf(ck, &mut [], &*dh, None),
    }
    Ok(())
}

/// `noise_mix_ss`: mixes the pre-computed static-static DH into the chaining key and derives
/// `key`; `EINVAL` when there is none (no identity, or a low-order peer key).
fn noise_mix_ss(
    ck: &mut [u8; NOISE_HASH_LEN],
    key: &mut [u8; NOISE_SYMMETRIC_KEY_LEN],
    ss: &[u8; NOISE_PUBLIC_KEY_LEN],
) -> Result<(), Errno> {
    static NULL_POINT: [u8; NOISE_PUBLIC_KEY_LEN] = [0; NOISE_PUBLIC_KEY_LEN];

    if !timingsafe_bcmp(ss, &NULL_POINT) {
        return Err(Errno::EINVAL);
    }
    noise_kdf(ck, &mut [key], ss, None);
    Ok(())
}

/// `noise_mix_hash`: `hash = HASH(hash || src)`.
fn noise_mix_hash(hash: &mut [u8; NOISE_HASH_LEN], src: &[u8]) {
    let mut blake = Blake2sState::<NOISE_HASH_LEN>::new();

    blake.update(hash);
    blake.update(src);
    blake.finalize(hash);
}

/// `noise_mix_psk`: mixes the pre-shared key into the chaining key, the hash and `key`.
fn noise_mix_psk(
    ck: &mut [u8; NOISE_HASH_LEN],
    hash: &mut [u8; NOISE_HASH_LEN],
    key: &mut [u8; NOISE_SYMMETRIC_KEY_LEN],
    psk: &[u8; NOISE_SYMMETRIC_KEY_LEN],
) {
    let mut tmp = Secret::<NOISE_HASH_LEN>::zeroed();

    noise_kdf(ck, &mut [&mut tmp, key], psk, None);
    noise_mix_hash(hash, &*tmp);
}

/// `noise_param_init`: the initial chaining key and hash for the responder's static key `s`.
fn noise_param_init(
    ck: &mut [u8; NOISE_HASH_LEN],
    hash: &mut [u8; NOISE_HASH_LEN],
    s: &[u8; NOISE_PUBLIC_KEY_LEN],
) {
    blake2s(ck, NOISE_HANDSHAKE_NAME, &[]);
    *hash = *ck;
    noise_mix_hash(hash, NOISE_IDENTIFIER_NAME);
    noise_mix_hash(hash, s);
}

/// `noise_msg_encrypt`: encrypts `dst[..src_len]` in place, the hash as associated data and a
/// zero nonce, appends the tag and mixes the ciphertext into the hash.
fn noise_msg_encrypt(
    dst: &mut [u8],
    src_len: usize,
    key: &[u8; NOISE_SYMMETRIC_KEY_LEN],
    hash: &mut [u8; NOISE_HASH_LEN],
) {
    // Nonce always zero for Noise_IK
    chacha20poly1305_encrypt_inplace(dst, src_len, hash, 0, key);
    noise_mix_hash(hash, &dst[..src_len + NOISE_AUTHTAG_LEN]);
}

/// `noise_msg_decrypt`: authenticates and decrypts `src` (ciphertext and tag) into `dst`, then
/// mixes the ciphertext into the hash; `EINVAL` when it is not authentic.
fn noise_msg_decrypt(
    dst: &mut [u8],
    src: &[u8],
    key: &[u8; NOISE_SYMMETRIC_KEY_LEN],
    hash: &mut [u8; NOISE_HASH_LEN],
) -> Result<(), Errno> {
    // Nonce always zero for Noise_IK
    if !chacha20poly1305_decrypt(dst, src, hash, 0, key) {
        return Err(Errno::EINVAL);
    }
    noise_mix_hash(hash, src);
    Ok(())
}

/// `noise_msg_ephemeral`: mixes an ephemeral public key into the hash and the chaining key.
fn noise_msg_ephemeral(
    ck: &mut [u8; NOISE_HASH_LEN],
    hash: &mut [u8; NOISE_HASH_LEN],
    src: &[u8; NOISE_PUBLIC_KEY_LEN],
) {
    noise_mix_hash(hash, src);
    noise_kdf(ck, &mut [], src, None);
}

/// `noise_tai64n_now`: the current time as a TAI64N label, its nanoseconds rounded down.
fn noise_tai64n_now() -> [u8; NOISE_TIMESTAMP_LEN] {
    let time = getnanotime();

    // Round down the nsec counter to limit precise timing leak.
    let nsec = time.tv_nsec as u64 & REJECT_INTERVAL_MASK;

    // https://cr.yp.to/libtai/tai64.html
    let sec = 0x4000_0000_0000_000a_u64.wrapping_add(time.tv_sec as u64);

    let mut output = [0u8; NOISE_TIMESTAMP_LEN];
    output[..size_of::<u64>()].copy_from_slice(&sec.to_be_bytes());
    output[size_of::<u64>()..].copy_from_slice(&(nsec as u32).to_be_bytes());
    output
}

/// `noise_timer_expired`: has more than `sec` seconds and `nsec` nanoseconds of uptime passed
/// since `birthdate`? (The C's `ETIMEDOUT`.)
fn noise_timer_expired(birthdate: &Timespec, sec: i64, nsec: i64) -> bool {
    // We don't really worry about a zeroed birthdate, to avoid the extra check on every
    // encrypt/decrypt. This does mean that r_last_init check may fail if getnanouptime is
    // < REJECT_INTERVAL from 0.
    getnanouptime() > birthdate.add(Timespec::new(sec, nsec))
}

// The KDF's outputs are the keys the ciphers take (the C's KASSERTs on a_len, b_len and c_len).
const _: () = {
    assert!(NOISE_SYMMETRIC_KEY_LEN == NOISE_HASH_LEN);
    assert!(NOISE_PUBLIC_KEY_LEN == NOISE_HASH_LEN);
    assert!(COUNTER_NUM.is_power_of_two());
};

/// Which key pairs `r` has: the next, the current and the previous one (the host tests of
/// `if_wg`, `bsd`'s until N8.4b).
#[cfg(any(test, feature = "doubles"))]
pub fn noise_remote_test_roles(r: &NoiseRemote) -> [bool; 3] {
    let kps = r.kp.lock();
    [kps.next, kps.current, kps.previous].map(|slot| slot.is_some())
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    // `WGTEST`'s `noise_counter_test`, `noise_handshake_test` and `noise_speed_test` (two peers
    // in memory, Alice the initiator and Bob the responder, whose upcalls hand back each
    // other's remote), vectors for the protocol constants and the KDF computed with an
    // independent BLAKE2s (Python's `hashlib` and `hmac`), a whole handshake computed without
    // this code (`a_whole_handshake_is_the_papers`), and what the C does not test: the replay
    // window against a model, the life of the session indices, the limits and the wipes.

    use std::boxed::Box;
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeSet;
    use std::ptr;
    use std::sync::MutexGuard;
    use std::vec::Vec;

    use super::*;
    use crate::testutil;
    use crate::time::tc::{nanouptime, tc_ticktock};

    /// `MESSAGE_LEN`.
    const MESSAGE_LEN: usize = 64;
    /// `LARGE_MESSAGE_LEN`.
    const LARGE_MESSAGE_LEN: usize = 1420;
    /// `T_LIM`.
    const T_LIM: u64 = COUNTER_WINDOW_SIZE + 1;

    /// The bytes of a hexadecimal string.
    pub(in crate::net) fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    /// Winds the timehands until `getnanouptime` is at least `ns` nanoseconds later than now. The
    /// dummy timecounter advances one microsecond per read; the caller holds the timecounter
    /// tests' lock ([`setup`]).
    pub(in crate::net) fn advance_uptime(ns: i64) {
        let until = getnanouptime().add(Timespec::new(ns / 1_000_000_000, ns % 1_000_000_000));
        for _ in 0..100_000 {
            if getnanouptime() >= until {
                return;
            }
            for _ in 0..1000 {
                let _ = nanouptime();
            }
            tc_ticktock();
        }
        panic!("the uptime does not advance: {:?}", getnanouptime());
    }

    /// The host doubles, the timecounter tests' lock (the uptime moves only by this test) and the
    /// uptime past the first 20 ms after boot, in which the flood check of
    /// `noise_consume_initiation` refuses every initiation (the C's own comment in
    /// `noise_timer_expired`).
    pub(in crate::net) fn setup() -> MutexGuard<'static, ()> {
        testutil::install();
        let g = crate::time::tc::tests::LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        advance_uptime(2 * REJECT_INTERVAL);
        g
    }

    /// xorshift64*: the property tests' numbers, the same in every run.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        /// A number below `n`.
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    /// `T(num, v, e)`.
    fn t(ctr: &mut NoiseCounter, num: u32, v: u64, e: Result<(), Errno>) {
        assert_eq!(
            noise_counter_recv(ctr, v),
            e,
            "noise_counter_test, test {num}: failed"
        );
    }

    const EEXIST: Result<(), Errno> = Err(Errno::EEXIST);

    #[test]
    fn noise_counter_test() {
        // T(test number, nonce, expected_response)
        let mut ctr = NoiseCounter::new(); // T_INIT
        for (num, nonce, expected) in [
            (1, 0, Ok(())),
            (2, 1, Ok(())),
            (3, 1, EEXIST),
            (4, 9, Ok(())),
            (5, 8, Ok(())),
            (6, 7, Ok(())),
            (7, 7, EEXIST),
            (8, T_LIM, Ok(())),
            (9, T_LIM - 1, Ok(())),
            (10, T_LIM - 1, EEXIST),
            (11, T_LIM - 2, Ok(())),
            (12, 2, Ok(())),
            (13, 2, EEXIST),
            (14, T_LIM + 16, Ok(())),
            (15, 3, EEXIST),
            (16, T_LIM + 16, EEXIST),
            (17, T_LIM * 4, Ok(())),
            (18, T_LIM * 4 - (T_LIM - 1), Ok(())),
            (19, 10, EEXIST),
            (20, T_LIM * 4 - T_LIM, EEXIST),
            (21, T_LIM * 4 - (T_LIM + 1), EEXIST),
            (22, T_LIM * 4 - (T_LIM - 2), Ok(())),
            (23, T_LIM * 4 + 1 - T_LIM, EEXIST),
            (24, 0, EEXIST),
            (25, REJECT_AFTER_MESSAGES, EEXIST),
            (26, REJECT_AFTER_MESSAGES - 1, Ok(())),
            (27, REJECT_AFTER_MESSAGES, EEXIST),
            (28, REJECT_AFTER_MESSAGES - 1, EEXIST),
            (29, REJECT_AFTER_MESSAGES - 2, Ok(())),
            (30, REJECT_AFTER_MESSAGES + 1, EEXIST),
            (31, REJECT_AFTER_MESSAGES + 2, EEXIST),
            (32, REJECT_AFTER_MESSAGES - 2, EEXIST),
            (33, REJECT_AFTER_MESSAGES - 3, Ok(())),
            (34, 0, EEXIST),
        ] {
            t(&mut ctr, num, nonce, expected);
        }

        ctr.reset();
        for i in 1..=COUNTER_WINDOW_SIZE {
            t(&mut ctr, 35, i, Ok(()));
        }
        t(&mut ctr, 36, 0, Ok(()));
        t(&mut ctr, 37, 0, EEXIST);

        ctr.reset();
        for i in 2..=COUNTER_WINDOW_SIZE + 1 {
            t(&mut ctr, 38, i, Ok(()));
        }
        t(&mut ctr, 39, 1, Ok(()));
        t(&mut ctr, 40, 0, EEXIST);

        ctr.reset();
        for i in (0..=COUNTER_WINDOW_SIZE).rev() {
            t(&mut ctr, 41, i, Ok(()));
        }

        ctr.reset();
        for i in (1..COUNTER_WINDOW_SIZE + 2).rev() {
            t(&mut ctr, 42, i, Ok(()));
        }
        t(&mut ctr, 43, 0, EEXIST);

        ctr.reset();
        for i in (1..=COUNTER_WINDOW_SIZE).rev() {
            t(&mut ctr, 44, i, Ok(()));
        }
        t(&mut ctr, 45, COUNTER_WINDOW_SIZE + 1, Ok(()));
        t(&mut ctr, 46, 0, EEXIST);

        ctr.reset();
        for i in (1..=COUNTER_WINDOW_SIZE).rev() {
            t(&mut ctr, 47, i, Ok(()));
        }
        t(&mut ctr, 48, 0, Ok(()));
        t(&mut ctr, 49, COUNTER_WINDOW_SIZE + 1, Ok(()));
    }

    #[test]
    fn counter_constants_are_the_headers() {
        assert_eq!(COUNTER_BITS, 64);
        assert_eq!(COUNTER_NUM, 128);
        assert_eq!(COUNTER_WINDOW_SIZE, 8128);
        assert_eq!(REJECT_AFTER_MESSAGES, u64::MAX - 8128 - 1);
        assert_eq!(NOISE_TIMESTAMP_LEN, 12);
        assert_eq!(REJECT_INTERVAL_MASK, 0xffff_ffff_ff00_0000);
    }

    #[test]
    fn the_replay_window_agrees_with_a_set_of_the_accepted_nonces() {
        for seed in 1..=20u64 {
            let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
            let mut ctr = NoiseCounter::new();
            let mut accepted = BTreeSet::new();
            let mut top = 0u64;
            if seed % 2 == 0 {
                // Half of the runs work next to the message limit.
                top = REJECT_AFTER_MESSAGES - 20 * COUNTER_WINDOW_SIZE;
                assert_eq!(noise_counter_recv(&mut ctr, top), Ok(()));
                accepted.insert(top);
            }
            for step in 0..10_000 {
                let nonce = match rng.below(16) {
                    // The next ones, and a few lost in between.
                    0..=6 => top + 1 + rng.below(4),
                    // Late ones, inside the window and around its edge.
                    7..=9 => top.saturating_sub(rng.below(COUNTER_WINDOW_SIZE)),
                    10 => top.saturating_sub(COUNTER_WINDOW_SIZE - 2 + rng.below(5)),
                    11 => top.saturating_sub(rng.below(4 * COUNTER_WINDOW_SIZE)),
                    // A repeat of one of the newest.
                    12 | 13 => {
                        let back = rng.below(200) as usize;
                        accepted.iter().rev().nth(back).copied().unwrap_or(top)
                    }
                    // A jump: within the bitmap, or past all of it.
                    14 => top + rng.below(COUNTER_BITS_TOTAL / 16),
                    // Rarely past everything, and the limit itself.
                    _ => match rng.below(40) {
                        0 => top.saturating_add(COUNTER_BITS_TOTAL + rng.below(100)),
                        1 => REJECT_AFTER_MESSAGES + rng.below(COUNTER_WINDOW_SIZE),
                        _ => top + rng.below(COUNTER_BITS),
                    },
                };
                let good = nonce < REJECT_AFTER_MESSAGES
                    && nonce + COUNTER_WINDOW_SIZE >= top
                    && !accepted.contains(&nonce);
                assert_eq!(
                    noise_counter_recv(&mut ctr, nonce).is_ok(),
                    good,
                    "seed {seed}, step {step}: nonce {nonce}, top {top}"
                );
                if good {
                    accepted.insert(nonce);
                    top = top.max(nonce);
                }
                assert_eq!(ctr.recv, top);
            }
            assert!(accepted.len() > 1000);
        }
    }

    /// A peer of the tests: the identity it is seen from, and its remote.
    type TestPeer<'a> = (&'a NoiseLocal, &'a NoiseRemote);

    /// `upcall_get`, `upcall_set`, `upcall_drop`: the remote is the upcall's argument, every
    /// index is 5.
    struct TestUpcall<'a>(&'a NoiseLocal, &'a NoiseRemote);

    impl<'a> NoiseUpcall for TestUpcall<'a> {
        type Peer = TestPeer<'a>;

        fn remote<'p>(peer: &'p TestPeer<'a>) -> &'p NoiseRemote {
            peer.1
        }

        fn local<'p>(peer: &'p TestPeer<'a>) -> &'p NoiseLocal {
            peer.0
        }

        fn identity(&self) -> &NoiseLocal {
            self.0
        }

        fn remote_get(&self, _public: &[u8; NOISE_PUBLIC_KEY_LEN]) -> Option<TestPeer<'a>> {
            Some((self.0, self.1))
        }

        fn index_set(&self, _peer: &TestPeer<'a>) -> u32 {
            5
        }

        fn index_drop(&self, _index: u32) {}
    }

    /// Alice's local and remote (Bob), Bob's local and remote (Alice).
    struct Peers {
        al: NoiseLocal,
        ar: NoiseRemote,
        bl: NoiseLocal,
        br: NoiseRemote,
    }

    /// The public key of `l`.
    fn public(l: &NoiseLocal) -> [u8; NOISE_PUBLIC_KEY_LEN] {
        let mut key = [0u8; NOISE_PUBLIC_KEY_LEN];
        noise_local_keys(l, Some(&mut key), None).expect("public key");
        key
    }

    /// `noise_handshake_init`: two locals with random keys, each with a remote for the other,
    /// sharing a random pre-shared key.
    fn noise_handshake_init() -> Box<Peers> {
        let (al, bl) = (NoiseLocal::new(), NoiseLocal::new());
        for l in [&al, &bl] {
            let mut private = [0u8; NOISE_PUBLIC_KEY_LEN];
            arc4random_buf(&mut private);
            noise_local_set_private(&mut noise_local_lock_identity(l), &private).expect("key");
        }
        let (ar, br) = (
            NoiseRemote::new(&public(&bl)),
            NoiseRemote::new(&public(&al)),
        );
        let p = Box::new(Peers { al, ar, bl, br });
        noise_remote_init(&TestUpcall(&p.al, &p.ar), &(&p.al, &p.ar));
        noise_remote_init(&TestUpcall(&p.bl, &p.br), &(&p.bl, &p.br));

        let mut psk = [0u8; NOISE_SYMMETRIC_KEY_LEN];
        arc4random_buf(&mut psk);
        noise_remote_set_psk(&p.ar, &psk).expect("psk");
        noise_remote_set_psk(&p.br, &psk).expect("psk");
        p
    }

    /// `struct noise_initiation`.
    struct Initiation {
        s_idx: u32,
        ue: [u8; NOISE_PUBLIC_KEY_LEN],
        es: [u8; NOISE_PUBLIC_KEY_LEN + NOISE_AUTHTAG_LEN],
        ets: [u8; NOISE_TIMESTAMP_LEN + NOISE_AUTHTAG_LEN],
    }

    impl Initiation {
        fn create<U: NoiseUpcall>(up: &U, peer: &U::Peer) -> Result<Initiation, Errno> {
            let mut m = Initiation {
                s_idx: 0,
                ue: [0; NOISE_PUBLIC_KEY_LEN],
                es: [0; NOISE_PUBLIC_KEY_LEN + NOISE_AUTHTAG_LEN],
                ets: [0; NOISE_TIMESTAMP_LEN + NOISE_AUTHTAG_LEN],
            };
            noise_create_initiation(up, peer, &mut m.s_idx, &mut m.ue, &mut m.es, &mut m.ets)
                .map(|()| m)
        }

        fn consume<U: NoiseUpcall>(&self, up: &U) -> Result<U::Peer, Errno> {
            noise_consume_initiation(up, self.s_idx, &self.ue, &self.es, &self.ets)
        }
    }

    /// `struct noise_response`.
    #[derive(Default)]
    struct Response {
        s_idx: u32,
        r_idx: u32,
        ue: [u8; NOISE_PUBLIC_KEY_LEN],
        en: [u8; NOISE_AUTHTAG_LEN],
    }

    impl Response {
        fn create(l: &NoiseLocal, r: &NoiseRemote) -> Result<Response, Errno> {
            let mut m = Response::default();
            noise_create_response::<TestUpcall<'_>>(
                &(l, r),
                &mut m.s_idx,
                &mut m.r_idx,
                &mut m.ue,
                &mut m.en,
            )
            .map(|()| m)
        }

        fn consume(&self, l: &NoiseLocal, r: &NoiseRemote) -> Result<(), Errno> {
            noise_consume_response::<TestUpcall<'_>>(
                &(l, r),
                self.s_idx,
                self.r_idx,
                &self.ue,
                &self.en,
            )
        }
    }

    /// The four messages' work and both sessions: `i` (over `il`, `ir`) initiates, `r` answers.
    fn sessions<'a, I, R>(
        (i, il, ir): (&I, &'a NoiseLocal, &'a NoiseRemote),
        (r, rl, rr): (&R, &'a NoiseLocal, &'a NoiseRemote),
    ) where
        I: NoiseUpcall<Peer = TestPeer<'a>>,
        R: NoiseUpcall<Peer = TestPeer<'a>>,
    {
        let init = Initiation::create(i, &(il, ir)).expect("create_initiation");
        assert!(ptr::eq(init.consume(r).expect("consume_initiation").1, rr));
        let resp = Response::create(rl, rr).expect("create_response");
        resp.consume(il, ir).expect("consume_response");
        noise_remote_begin_session(i, ir).expect("initiator's session");
        noise_remote_begin_session(r, rr).expect("responder's session");
    }

    /// A message of the bytes 0, 1, 2, ... with room for its tag.
    fn message() -> [u8; MESSAGE_LEN + NOISE_AUTHTAG_LEN] {
        let mut data = [0u8; MESSAGE_LEN + NOISE_AUTHTAG_LEN];
        for (i, b) in data.iter_mut().take(MESSAGE_LEN).enumerate() {
            *b = i as u8;
        }
        data
    }

    /// One message encrypted by `from` and decrypted by `to`.
    fn carry<U: NoiseUpcall>(from: &NoiseRemote, up: &U, to: &NoiseRemote) -> NoiseRecv {
        let mut data = message();
        let sent = noise_remote_encrypt(from, &mut data, MESSAGE_LEN).expect("encrypt");
        assert_ne!(data[..MESSAGE_LEN], message()[..MESSAGE_LEN]);
        let r = noise_remote_decrypt(up, to, sent.r_idx, sent.nonce, &mut data).expect("decrypt");
        assert_eq!(data[..MESSAGE_LEN], message()[..MESSAGE_LEN]);
        r
    }

    #[test]
    fn noise_handshake_test() {
        let _g = setup();
        let p = noise_handshake_init();
        let (au, bu) = (TestUpcall(&p.al, &p.ar), TestUpcall(&p.bl, &p.br));

        // Create initiation
        let mut init = Initiation::create(&au, &(&p.al, &p.ar)).expect("create_initiation");
        assert_eq!(init.s_idx, 5);

        // Check encrypted (es) validation
        for i in 0..init.es.len() {
            init.es[i] = !init.es[i];
            assert_eq!(
                init.consume(&bu).err(),
                Some(Errno::EINVAL),
                "consume_initiation_es"
            );
            init.es[i] = !init.es[i];
        }

        // Check encrypted (ets) validation
        for i in 0..init.ets.len() {
            init.ets[i] = !init.ets[i];
            assert_eq!(
                init.consume(&bu).err(),
                Some(Errno::EINVAL),
                "consume_initiation_ets"
            );
            init.ets[i] = !init.ets[i];
        }

        // No initiation consumed yet: there is nothing to answer.
        assert_eq!(Response::create(&p.bl, &p.br).err(), Some(Errno::EINVAL));

        // Consume initiation properly
        let r = init.consume(&bu).expect("consume_initiation");
        assert!(ptr::eq(r.1, &raw const p.br), "remote_lookup");

        // Replay initiation
        assert_eq!(
            init.consume(&bu).err(),
            Some(Errno::EINVAL),
            "consume_initiation_replay"
        );

        // Create response
        let mut resp = Response::create(&p.bl, &p.br).expect("create_response");
        assert_eq!((resp.s_idx, resp.r_idx), (5, init.s_idx));

        // Check encrypted (en) validation
        for i in 0..resp.en.len() {
            resp.en[i] = !resp.en[i];
            assert_eq!(
                resp.consume(&p.al, &p.ar),
                Err(Errno::EINVAL),
                "consume_response_en"
            );
            resp.en[i] = !resp.en[i];
        }

        // A response to another initiation, and a session before its time.
        resp.r_idx += 1;
        assert_eq!(resp.consume(&p.al, &p.ar), Err(Errno::EINVAL));
        resp.r_idx -= 1;
        assert_eq!(
            noise_remote_begin_session(&au, &p.ar),
            Err(Errno::EINVAL),
            "no handshake is finished"
        );

        // Consume response properly, once
        resp.consume(&p.al, &p.ar).expect("consume_response");
        assert_eq!(resp.consume(&p.al, &p.ar), Err(Errno::EINVAL));

        // Derive keys on both sides
        noise_remote_begin_session(&au, &p.ar).expect("promote_ar");
        noise_remote_begin_session(&bu, &p.br).expect("promote_br");

        // The transport keys match: Alice sends with what Bob receives with, and back.
        {
            let (a, b) = (p.ar.kp.lock(), p.br.kp.lock());
            let akp = a.at(a.current.expect("alice's current keypair"));
            let bkp = b.at(b.next.expect("bob's next keypair"));
            assert_eq!(*akp.send, *bkp.recv);
            assert_eq!(*akp.recv, *bkp.send);
            assert_ne!(*akp.send, *akp.recv);
            assert!(akp.is_initiator && !bkp.is_initiator);
        }

        // Since bob is responder, he must not encrypt until confirmed
        let mut data = message();
        assert_eq!(
            noise_remote_encrypt(&p.br, &mut data, MESSAGE_LEN),
            Err(Errno::EINVAL),
            "encrypt_kci_wait"
        );
        assert_eq!(data, message(), "a refused packet is left alone");

        // Alice now encrypt and gets bob to decrypt
        assert_eq!(carry(&p.ar, &bu, &p.br), NoiseRecv::Confirmed);

        // A replay of the same packet is refused by the counter, another index by the lookup.
        let sent = noise_remote_encrypt(&p.ar, &mut data, MESSAGE_LEN).expect("encrypt_again");
        let mut replay = data;
        assert_eq!(
            noise_remote_decrypt(&bu, &p.br, sent.r_idx + 1, sent.nonce, &mut data),
            Err(Errno::EINVAL),
            "no such index"
        );
        assert_eq!(
            noise_remote_decrypt(&bu, &p.br, sent.r_idx, sent.nonce, &mut data),
            Ok(NoiseRecv::Fresh)
        );
        assert_eq!(
            noise_remote_decrypt(&bu, &p.br, sent.r_idx, sent.nonce, &mut replay),
            Err(Errno::EINVAL),
            "replay"
        );
        // Shorter than a tag.
        assert_eq!(
            noise_remote_decrypt(&bu, &p.br, sent.r_idx, sent.nonce + 1, &mut replay[..15]),
            Err(Errno::EINVAL)
        );

        // Now bob has received confirmation, he can encrypt
        assert_eq!(carry(&p.br, &au, &p.ar), NoiseRecv::Fresh);

        // Clearing forgets every key pair.
        noise_remote_clear(&au, &p.ar);
        assert_eq!(noise_remote_ready(&p.ar), Err(Errno::EINVAL));
        assert_eq!(noise_remote_ready(&p.br), Ok(()));
        noise_remote_expire_current(&p.br);
        assert_eq!(noise_remote_ready(&p.br), Err(Errno::EINVAL));
        assert_eq!(
            noise_remote_encrypt(&p.br, &mut data, MESSAGE_LEN),
            Err(Errno::EINVAL)
        );
    }

    #[test]
    fn no_identity_no_handshake() {
        let _g = setup();
        let p = noise_handshake_init();
        // A remote of a local without identity has no static-static DH: no initiation.
        let l = NoiseLocal::new();
        assert_eq!(noise_local_keys(&l, None, None), Err(Errno::ENXIO));
        let r = NoiseRemote::new(&public(&p.al));
        let up = TestUpcall(&l, &r);
        noise_remote_init(&up, &(&l, &r));
        assert_eq!(*r.hs.read().ss, [0; NOISE_PUBLIC_KEY_LEN]);
        assert_eq!(
            Initiation::create(&up, &(&l, &r)).err(),
            Some(Errno::EINVAL),
            "no identity"
        );
        // Neither does it answer one, or take a response.
        let init =
            Initiation::create(&TestUpcall(&p.al, &p.ar), &(&p.al, &p.ar)).expect("initiation");
        assert_eq!(init.consume(&up).err(), Some(Errno::EINVAL));
        assert_eq!(
            Response::default().consume(&l, &r).err(),
            Some(Errno::EINVAL)
        );
        // The all-zero private key has no public key.
        assert_eq!(
            noise_local_set_private(&mut noise_local_lock_identity(&l), &[0; 32]),
            Err(Errno::ENXIO)
        );
        assert_eq!(noise_local_keys(&l, None, None), Err(Errno::ENXIO));
        // An identity, but a peer whose key is of low order: every DH with it is zero.
        assert_eq!(
            noise_local_set_private(&mut noise_local_lock_identity(&l), &[7; 32]),
            Ok(())
        );
        let low = NoiseRemote::new(&[0; NOISE_PUBLIC_KEY_LEN]);
        let up = TestUpcall(&l, &low);
        noise_remote_init(&up, &(&l, &low));
        assert_eq!(*low.hs.read().ss, [0; NOISE_PUBLIC_KEY_LEN]);
        assert_eq!(
            Initiation::create(&up, &(&l, &low)).err(),
            Some(Errno::EINVAL)
        );
        assert_eq!(
            noise_mix_ss(&mut [1; 32], &mut [1; 32], &[0; 32]),
            Err(Errno::EINVAL)
        );
        // The psk: the same one again is EEXIST, none is ENOENT.
        let (mut public, mut psk) = ([0u8; 32], [1u8; 32]);
        assert_eq!(
            noise_remote_keys(&r, Some(&mut public), Some(&mut psk)),
            Err(Errno::ENOENT)
        );
        assert_eq!((public, psk), (self::public(&p.al), [0; 32]));
        assert_eq!(noise_remote_set_psk(&r, &psk), Err(Errno::EEXIST));
        psk[0] = 1;
        assert_eq!(noise_remote_set_psk(&r, &psk), Ok(()));
        assert_eq!(noise_remote_keys(&r, None, Some(&mut public)), Ok(()));
        assert_eq!(public, psk);
    }

    #[test]
    fn the_private_key_is_clamped_and_kept() {
        let _g = setup();
        let l = NoiseLocal::new();
        let (mut public, mut private) = ([0u8; 32], [0u8; 32]);
        noise_local_set_private(&mut noise_local_lock_identity(&l), &[0xff; 32]).expect("key");
        noise_local_keys(&l, Some(&mut public), Some(&mut private)).expect("keys");
        let mut clamped = [0xffu8; 32];
        clamped[0] = 0xf8;
        clamped[31] = 0x7f;
        assert_eq!(private, clamped);
        let mut expected = [0u8; 32];
        assert!(curve25519_generate_public(&mut expected, &clamped));
        assert_eq!(public, expected);
    }

    #[test]
    fn a_wrong_preshared_key_ends_at_the_response() {
        let _g = setup();
        let p = noise_handshake_init();
        let (au, bu) = (TestUpcall(&p.al, &p.ar), TestUpcall(&p.bl, &p.br));
        noise_remote_set_psk(&p.br, &[9; NOISE_SYMMETRIC_KEY_LEN]).expect("psk");
        let init = Initiation::create(&au, &(&p.al, &p.ar)).expect("create_initiation");
        init.consume(&bu).expect("consume_initiation");
        let resp = Response::create(&p.bl, &p.br).expect("create_response");
        assert_eq!(resp.consume(&p.al, &p.ar), Err(Errno::EINVAL));
    }

    #[test]
    fn initiations_too_close_are_refused_after_their_timestamp_is_kept() {
        let _g = setup();
        let p = noise_handshake_init();
        let (au, bu) = (TestUpcall(&p.al, &p.ar), TestUpcall(&p.bl, &p.br));
        let first = Initiation::create(&au, &(&p.al, &p.ar)).expect("first");
        // The clock's label is rounded to 2^24 ns: 17 ms later it is another one.
        advance_uptime(17_000_000);
        let second = Initiation::create(&au, &(&p.al, &p.ar)).expect("second");
        let third_timestamp = {
            second.consume(&bu).expect("the newer one, first");
            assert_eq!(first.consume(&bu).err(), Some(Errno::EINVAL), "old");
            advance_uptime(17_000_000);
            let third = Initiation::create(&au, &(&p.al, &p.ar)).expect("third");
            let before = p.br.hs.read().timestamp;
            assert_eq!(
                third.consume(&bu).err(),
                Some(Errno::EINVAL),
                "17 ms after the second: a flood"
            );
            let after = p.br.hs.read().timestamp;
            assert!(after > before, "the refused one's timestamp is kept");
            // Later the same message is a replay, not a flood.
            advance_uptime(2 * REJECT_INTERVAL);
            assert_eq!(third.consume(&bu).err(), Some(Errno::EINVAL));
            after
        };
        let fourth = Initiation::create(&au, &(&p.al, &p.ar)).expect("fourth");
        fourth.consume(&bu).expect("a new one");
        assert!(p.br.hs.read().timestamp > third_timestamp);
    }

    /// An interface that keeps count of its session indices.
    struct Indices<'a> {
        local: &'a NoiseLocal,
        remote: &'a NoiseRemote,
        next: Cell<u32>,
        live: RefCell<BTreeSet<u32>>,
    }

    impl<'a> Indices<'a> {
        fn new((local, remote): TestPeer<'a>, first: u32) -> Self {
            Self {
                local,
                remote,
                next: Cell::new(first),
                live: RefCell::default(),
            }
        }

        /// The live indices are the ones the remote knows of, each once, and a free slot has no
        /// key.
        fn check(&self, what: &str) {
            let mut known = Vec::new();
            {
                let hs = self.remote.hs.read();
                if hs.handshake.state != NoiseStateHs::HsZeroed {
                    known.push(hs.handshake.local_index);
                }
            }
            let kps = self.remote.kp.lock();
            let roles = [kps.next, kps.current, kps.previous];
            for slot in roles.into_iter().flatten() {
                known.push(kps.at(slot).local_index);
                assert_ne!(*kps.at(slot).send, [0; 32], "{what}: a key in use");
            }
            for slot in [Slot::A, Slot::B, Slot::C] {
                if !roles.contains(&Some(slot)) {
                    assert_eq!(*kps.at(slot).send, [0; 32], "{what}: a free slot's key");
                    assert_eq!(*kps.at(slot).recv, [0; 32], "{what}: a free slot's key");
                }
            }
            known.sort_unstable();
            let live: Vec<u32> = self.live.borrow().iter().copied().collect();
            assert_eq!(live, known, "{what}");
            assert!(live.len() <= 3, "{what}: {live:?}");
        }
    }

    impl<'a> NoiseUpcall for Indices<'a> {
        type Peer = TestPeer<'a>;

        fn remote<'p>(peer: &'p TestPeer<'a>) -> &'p NoiseRemote {
            peer.1
        }

        fn local<'p>(peer: &'p TestPeer<'a>) -> &'p NoiseLocal {
            peer.0
        }

        fn identity(&self) -> &NoiseLocal {
            self.local
        }

        fn remote_get(&self, public: &[u8; NOISE_PUBLIC_KEY_LEN]) -> Option<TestPeer<'a>> {
            (*public == self.remote.public).then_some((self.local, self.remote))
        }

        fn index_set(&self, peer: &TestPeer<'a>) -> u32 {
            assert!(ptr::eq(peer.1, self.remote));
            let index = self.next.get();
            self.next.set(index + 1);
            assert!(self.live.borrow_mut().insert(index));
            index
        }

        fn index_drop(&self, index: u32) {
            assert!(self.live.borrow_mut().remove(&index), "{index} is not live");
        }
    }

    #[test]
    fn every_session_index_is_dropped_once() {
        let _g = setup();
        // What the random steps reached, over all the seeds.
        let (mut confirmed, mut refused) = (0, 0);
        for seed in 1..=8u64 {
            let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
            let p = noise_handshake_init();
            let (au, bu) = (
                Indices::new((&p.al, &p.ar), 1),
                Indices::new((&p.bl, &p.br), 1_000_000),
            );
            for _ in 0..60 {
                // One side of the two does it.
                let (a, b) = ((&au, &p.al, &p.ar), (&bu, &p.bl, &p.br));
                let ((iu, il, ir), (ru, rl, rr)) = if rng.below(2) == 0 { (a, b) } else { (b, a) };
                let what = match rng.below(8) {
                    0..=2 => {
                        advance_uptime(2 * REJECT_INTERVAL);
                        sessions((iu, il, ir), (ru, rl, rr));
                        "a session"
                    }
                    3 => {
                        advance_uptime(2 * REJECT_INTERVAL);
                        let init = Initiation::create(iu, &(il, ir)).expect("initiation");
                        if rng.below(2) == 0 {
                            init.consume(ru).expect("consume");
                        }
                        "a handshake left halfway"
                    }
                    4 if rng.below(3) == 0 => {
                        noise_remote_clear(iu, ir);
                        assert!(iu.live.borrow().is_empty());
                        "a clear"
                    }
                    5 if rng.below(3) == 0 => {
                        // The interface's key set again.
                        let mut private = [0u8; 32];
                        noise_local_keys(il, None, Some(&mut private)).expect("private");
                        let mut id = noise_local_lock_identity(il);
                        noise_local_set_private(&mut id, &private).expect("private");
                        noise_remote_precompute(iu, ir, &id);
                        noise_remote_expire_current(ir);
                        assert_eq!(noise_remote_ready(ir), Err(Errno::EINVAL));
                        "a new identity"
                    }
                    _ => {
                        let mut data = message();
                        match noise_remote_encrypt(ir, &mut data, MESSAGE_LEN) {
                            Ok(sent) => {
                                match noise_remote_decrypt(
                                    ru, rr, sent.r_idx, sent.nonce, &mut data,
                                ) {
                                    Ok(NoiseRecv::Confirmed) => confirmed += 1,
                                    Ok(_) => {}
                                    // The other side forgot the pair.
                                    Err(e) => assert_eq!(e, Errno::EINVAL),
                                }
                            }
                            Err(e) => {
                                assert_eq!(e, Errno::EINVAL);
                                refused += 1;
                            }
                        }
                        "a packet"
                    }
                };
                au.check(what);
                bu.check(what);
            }
            noise_remote_clear(&au, &p.ar);
            noise_remote_clear(&bu, &p.br);
            au.check("the end");
            bu.check("the end");
            assert!(au.live.borrow().is_empty() && bu.live.borrow().is_empty());
        }
        assert!(confirmed > 0 && refused > 0, "{confirmed} {refused}");
    }

    #[test]
    fn a_rotation_keeps_the_pairs_of_packets_on_their_way() {
        let _g = setup();
        let p = noise_handshake_init();
        let (au, bu) = (
            Indices::new((&p.al, &p.ar), 1),
            Indices::new((&p.bl, &p.br), 1_000_000),
        );
        let (a, b) = ((&au, &p.al, &p.ar), (&bu, &p.bl, &p.br));
        sessions(a, b);
        assert_eq!(carry(&p.ar, &bu, &p.br), NoiseRecv::Confirmed);

        // A packet of the first session, late.
        let mut late = message();
        let sent = noise_remote_encrypt(&p.ar, &mut late, MESSAGE_LEN).expect("encrypt");
        advance_uptime(2 * REJECT_INTERVAL);
        sessions(a, b);
        // The responder keeps sending under the first until the second is confirmed.
        assert_eq!(carry(&p.br, &au, &p.ar), NoiseRecv::Fresh);
        assert_eq!(carry(&p.ar, &bu, &p.br), NoiseRecv::Confirmed);
        assert_eq!(
            noise_remote_decrypt(&bu, &p.br, sent.r_idx, sent.nonce, &mut late),
            Ok(NoiseRecv::Fresh),
            "the first is the previous one now"
        );
        assert_eq!(late[..MESSAGE_LEN], message()[..MESSAGE_LEN]);

        // The responder's own session over an unconfirmed one: that becomes the previous.
        advance_uptime(2 * REJECT_INTERVAL);
        sessions(a, b);
        let unconfirmed = p.br.kp.lock().next;
        assert!(unconfirmed.is_some());
        advance_uptime(2 * REJECT_INTERVAL);
        sessions(b, a);
        {
            let kps = p.br.kp.lock();
            assert_eq!((kps.next, kps.previous), (None, unconfirmed));
            assert!(kps.at(kps.current.expect("current")).is_initiator);
        }
        au.check("alice");
        bu.check("bob");
    }

    /// Makes every key pair of `r` `secs` seconds older.
    fn age(r: &NoiseRemote, secs: i64) {
        for kp in &mut r.kp.lock().slots {
            kp.birthdate.tv_sec -= secs;
        }
    }

    /// Sets the counters of the current key pair of `r`.
    fn set_counters(r: &NoiseRemote, send: u64, recv: u64) {
        let mut kps = r.kp.lock();
        let slot = kps.current.expect("current");
        let ctr = &mut kps.at_mut(slot).ctr;
        (ctr.send, ctr.recv) = (send, recv);
    }

    #[test]
    fn a_key_pair_asks_for_a_new_one_and_then_expires() {
        let _g = setup();
        let p = noise_handshake_init();
        let (au, bu) = (TestUpcall(&p.al, &p.ar), TestUpcall(&p.bl, &p.br));
        sessions((&au, &p.al, &p.ar), (&bu, &p.bl, &p.br));
        assert_eq!(carry(&p.ar, &bu, &p.br), NoiseRecv::Confirmed);
        let encrypt = |r| {
            let mut data = message();
            noise_remote_encrypt(r, &mut data, MESSAGE_LEN).map(|sent| (sent, data))
        };
        let rekey = |r| encrypt(r).map(|(sent, _)| sent.rekey);

        // The uptime stands still between the windups, so the limits are exact: "more than".
        age(&p.ar, REKEY_AFTER_TIME);
        age(&p.br, REKEY_AFTER_TIME);
        assert_eq!((rekey(&p.ar), rekey(&p.br)), (Ok(false), Ok(false)));
        age(&p.ar, 1);
        age(&p.br, 1);
        assert_eq!(rekey(&p.ar), Ok(true), "the initiator's");
        assert_eq!(
            rekey(&p.br),
            Ok(false),
            "the responder leaves it to the other"
        );

        age(&p.ar, REKEY_AFTER_TIME_RECV - REKEY_AFTER_TIME - 1);
        age(&p.br, REKEY_AFTER_TIME_RECV - REKEY_AFTER_TIME - 1);
        assert_eq!(carry(&p.br, &au, &p.ar), NoiseRecv::Fresh);
        age(&p.ar, 1);
        age(&p.br, 1);
        assert_eq!(carry(&p.br, &au, &p.ar), NoiseRecv::Rekey);
        assert_eq!(carry(&p.ar, &bu, &p.br), NoiseRecv::Fresh);

        age(&p.ar, REJECT_AFTER_TIME - REKEY_AFTER_TIME_RECV - 1);
        assert_eq!(noise_remote_ready(&p.ar), Ok(()));
        let (sent, mut data) = encrypt(&p.br).expect("still good");
        assert!(rekey(&p.ar).is_ok());
        age(&p.ar, 1);
        assert_eq!(noise_remote_ready(&p.ar), Err(Errno::EINVAL));
        assert_eq!(rekey(&p.ar), Err(Errno::EINVAL));
        assert_eq!(
            noise_remote_decrypt(&au, &p.ar, sent.r_idx, sent.nonce, &mut data),
            Err(Errno::EINVAL),
            "nothing is taken under it either"
        );
    }

    #[test]
    fn the_last_nonce_is_the_one_before_the_limit() {
        let _g = setup();
        let p = noise_handshake_init();
        let (au, bu) = (TestUpcall(&p.al, &p.ar), TestUpcall(&p.bl, &p.br));
        sessions((&au, &p.al, &p.ar), (&bu, &p.bl, &p.br));
        assert_eq!(carry(&p.ar, &bu, &p.br), NoiseRecv::Confirmed);

        set_counters(&p.ar, REKEY_AFTER_MESSAGES - 1, 0);
        for rekey in [false, true] {
            let mut data = message();
            let sent = noise_remote_encrypt(&p.ar, &mut data, MESSAGE_LEN).expect("encrypt");
            assert_eq!(sent.rekey, rekey, "{}", sent.nonce);
        }

        set_counters(&p.ar, REJECT_AFTER_MESSAGES - 1, 0);
        assert_eq!(noise_remote_ready(&p.ar), Ok(()));
        let mut data = message();
        let sent = noise_remote_encrypt(&p.ar, &mut data, MESSAGE_LEN).expect("the last one");
        assert_eq!((sent.nonce, sent.rekey), (REJECT_AFTER_MESSAGES - 1, true));
        assert_eq!(
            noise_remote_decrypt(&bu, &p.br, sent.r_idx, sent.nonce, &mut data),
            Ok(NoiseRecv::Fresh)
        );
        // The C would send this one, whose nonce no receiver takes (OPENBSD_BUGS 541).
        assert_eq!(noise_remote_ready(&p.ar), Err(Errno::EINVAL));
        data = message();
        assert_eq!(
            noise_remote_encrypt(&p.ar, &mut data, MESSAGE_LEN),
            Err(Errno::EINVAL)
        );
        assert_eq!(data, message());
        // Refused ones move the counter, which never comes round to 0.
        assert_eq!(
            p.ar.kp.lock().slots.iter().map(|kp| kp.ctr.send).max(),
            Some(REJECT_AFTER_MESSAGES + 1)
        );
        set_counters(&p.ar, u64::MAX, 0);
        for _ in 0..2 {
            assert_eq!(
                noise_remote_encrypt(&p.ar, &mut data, MESSAGE_LEN),
                Err(Errno::EINVAL)
            );
        }

        // The receive counter at the limit stops both directions.
        set_counters(&p.br, 0, REJECT_AFTER_MESSAGES);
        assert_eq!(noise_remote_ready(&p.br), Err(Errno::EINVAL));
        assert_eq!(
            noise_remote_encrypt(&p.br, &mut data, MESSAGE_LEN),
            Err(Errno::EINVAL)
        );
        set_counters(&p.ar, 7, 0);
        data = message();
        let sent = noise_remote_encrypt(&p.ar, &mut data, MESSAGE_LEN).expect("encrypt");
        assert_eq!(
            noise_remote_decrypt(&bu, &p.br, sent.r_idx, sent.nonce, &mut data),
            Err(Errno::EINVAL)
        );
    }

    #[test]
    fn secrets_are_wiped_where_they_are() {
        let _g = setup();
        let mut s = Secret::<32>::zeroed();
        arc4random_buf(&mut *s);
        assert_ne!(*s, [0; 32]);
        s.clear();
        assert_eq!(*s, [0; 32]);
        // The other half is the drop, which runs `clear`.
        assert!(std::mem::needs_drop::<Secret<32>>());

        // A finished handshake leaves nothing behind, and neither does a clear.
        let p = noise_handshake_init();
        let (au, bu) = (TestUpcall(&p.al, &p.ar), TestUpcall(&p.bl, &p.br));
        sessions((&au, &p.al, &p.ar), (&bu, &p.bl, &p.br));
        assert_eq!(carry(&p.ar, &bu, &p.br), NoiseRecv::Confirmed);
        let wiped = |r: &NoiseRemote| {
            let hs = &r.hs.read().handshake;
            hs.state == NoiseStateHs::HsZeroed
                && (hs.local_index, hs.remote_index) == (0, 0)
                && [&hs.e, &hs.hash, &hs.ck].iter().all(|s| ***s == [0; 32])
        };
        assert!(wiped(&p.ar) && wiped(&p.br));
        advance_uptime(2 * REJECT_INTERVAL);
        sessions((&bu, &p.bl, &p.br), (&au, &p.al, &p.ar));
        Initiation::create(&au, &(&p.al, &p.ar)).expect("initiation");
        assert!(!wiped(&p.ar));
        noise_remote_clear(&au, &p.ar);
        assert!(wiped(&p.ar));
        for kp in &p.ar.kp.lock().slots {
            assert_eq!((*kp.send, *kp.recv), ([0; 32], [0; 32]));
        }
    }

    #[test]
    fn a_peer_about_to_go_keeps_no_secret() {
        let _g = setup();
        let p = noise_handshake_init();
        let (au, bu) = (TestUpcall(&p.al, &p.ar), TestUpcall(&p.bl, &p.br));
        sessions((&au, &p.al, &p.ar), (&bu, &p.bl, &p.br));
        assert_eq!(noise_remote_test_roles(&p.ar), [false, true, false]);
        assert_eq!(noise_remote_test_roles(&p.br), [true, false, false]);
        advance_uptime(2 * REJECT_INTERVAL);
        Initiation::create(&bu, &(&p.bl, &p.br)).expect("initiation");

        for r in [&p.ar, &p.br] {
            assert_ne!(*r.hs.read().psk, [0; 32]);
            assert_ne!(*r.hs.read().ss, [0; 32]);
            noise_remote_wipe(r);
            assert_eq!(noise_remote_test_roles(r), [false; 3]);
            for kp in &r.kp.lock().slots {
                assert_eq!((*kp.send, *kp.recv), ([0; 32], [0; 32]));
            }
            let hs = r.hs.read();
            let secrets = [&hs.handshake.e, &hs.handshake.hash, &hs.handshake.ck];
            assert!(secrets.iter().all(|s| ***s == [0; 32]));
            assert_eq!((*hs.psk, *hs.ss), ([0; 32], [0; 32]));
            assert_eq!(hs.timestamp, [0; NOISE_TIMESTAMP_LEN]);
        }
    }

    #[test]
    #[ignore = "WGTEST noise_speed_test: timings only"]
    fn noise_speed_test() {
        const SPEED_ITER: u32 = 1 << 16;
        let _g = setup();
        let p = noise_handshake_init();
        let (au, bu) = (TestUpcall(&p.al, &p.ar), TestUpcall(&p.bl, &p.br));
        sessions((&au, &p.al, &p.ar), (&bu, &p.bl, &p.br));

        for len in [MESSAGE_LEN, LARGE_MESSAGE_LEN] {
            let mut data = std::vec![0u8; len + NOISE_AUTHTAG_LEN];
            let start = std::time::Instant::now();
            for _ in 0..SPEED_ITER {
                noise_remote_encrypt(&p.ar, &mut data, len).expect("encrypt_akp");
            }
            std::println!(
                "noise_speed_test {SPEED_ITER} {len} byte encryptions: {:?}",
                start.elapsed()
            );
        }
    }

    /// `N` bytes of a hexadecimal string.
    fn arr<const N: usize>(s: &str) -> [u8; N] {
        hex(s).try_into().expect("the length")
    }

    #[test]
    fn a_whole_handshake_is_the_papers() {
        // Nothing here was computed by this repository's code. A script of plain Python writes the
        // protocol from the WireGuard paper (5.4.2, 5.4.3 and 5.4.5), X25519 from RFC 7748 and
        // ChaCha20-Poly1305 from RFC 8439, takes BLAKE2s and HMAC from `hashlib` and `hmac`, and
        // checks itself on the RFCs' vectors before it prints a number (7748: 5.2, iterated 1,000
        // times too, and 6.1; 8439: 2.3.2, 2.5.2 and 2.8.2; 7693: appendix B). The static keys
        // are those of RFC 7748, 6.1: Alice, `a`, initiates and Bob, `b`, responds.
        //
        // The messages are consumed, not created: a creator draws its ephemeral key, and
        // `noise_handshake_test` shows that what the creators make these consumers take.
        /// RFC 7748, 6.1: the private keys and the secret they share.
        const ALICE: &str = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
        const BOB: &str = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
        const SHARED: &str = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";
        /// Alice's ephemeral private key.
        const EI: &str = "e67f16f9a6c0d8fd7d1924217d875e35c6946ab2a93267d2fc34d9679a9d222c";
        /// Its public key.
        const EI_PUB: &str = "8e939430d23ef50013c58b1b456d414342386342228be2621c3a5bc39ef58b0f";
        /// Bob's ephemeral public key.
        const ER_PUB: &str = "3775a0d285e054f918fc561f439f157d0c840debf942a8097e673a4b92982c78";
        /// The pre-shared key.
        const PSK: &str = "505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f";
        /// The timestamp: 2026-12-22 00:00 UTC and 0x12000000 ns.
        const STAMP: &str = "400000006b29bd8a12000000";
        /// The initiation's encrypted static key.
        const ES: &str = "\
            0c9383c9f50abffd27128f22ab6c853e74ee790bebc0017a175e065efd6dd93eb3c845b0db43944e2696\
            f773fcd97b6b";
        /// The encrypted timestamp.
        const ETS: &str = "ab7403ec5ac8f6a019ed3b04fd3000a0869e9dc7b2ca717b9d1df07a";
        /// The chaining key after the initiation.
        const CK1: &str = "86e5041b996d4d89e653a2f71110574693ca52b1a78202458576d7f397dce247";
        /// The hash after the initiation.
        const HASH1: &str = "5993b891097162ffc6ce3445059e3f6bd02b68a32e256f553384967dfdd4b127";
        /// The response's encrypted nothing.
        const EN: &str = "6e834450a020f1ef37d6b0a26b3a1917";
        /// The chaining key after the response.
        const CK2: &str = "f58f0b41d2e17abd08ea41ae185559767c26302310248d96098588d537e1f1ce";
        /// The hash after the response.
        const HASH2: &str = "8b8f954fd0a17794f8a3d4872cd192df45f355201863399c2cf713d590e0fe7a";
        /// What Alice sends with and Bob receives with.
        const KEY_I: &str = "368a112aaadf2722b514f8dd054f18450f09f9433d7d987c000bd4bf71be5f0a";
        /// What Bob sends with and Alice receives with.
        const KEY_R: &str = "1df0ac5cddd0ac156cc639d7faa00f871df929d8313d08ba79760ba4cd85d47a";
        /// [`message`] from Alice, its nonce [`COUNTER`].
        const DATA_I: &str = "\
            6b8ddca8b27b3edfc8353e712b0a70c4e26339b8ffdc0aefd895b8be37abc64fd410d294f79674ba6523\
            0cf32677ee2fa86159a197db28fee92ee95e535be68572bad8551c144c8e202d4737cc953ba4";
        /// The same sealed with the other direction's key.
        const DATA_SWAPPED: &str = "\
            3c0e47ba9c61000285e5bca0a63f8a6f400190daeb3a11016dc63a2bfdb1c43113b0a156e405c9183655\
            30c000dcf03e08304f095bcbaac8136797d56627225584db4d144ff50037d5be10510b763671";
        /// The nonce of the data packets.
        const COUNTER: u64 = 0x0102_0304_0506_0708;
        /// The session indices: Alice's and Bob's.
        const A_IDX: u32 = 0x0a11_ce00;
        const B_IDX: u32 = 0x0b0b_0000;
        /// Initiations of the same script with one thing swapped, and their two parts.
        const SWAPPED_INITIATIONS: [(&str, &str, &str); 4] = [
            (
                "the construction and the identifier",
                "f217b514e66404303d80767366cc8bff1741b8b722a791a41ed1eaffb3fef881ee9fadb4faa872\
                 73451e4a55f31f0677",
                "435195d5626b34af594b7303c4e195d0d1934a4c61898cca10e664b0",
            ),
            (
                "the responder's static key and the initiator's in the hash",
                "0c9383c9f50abffd27128f22ab6c853e74ee790bebc0017a175e065efd6dd93e7cb7b8033a0398\
                 0b81a8a1c1f52ff2de",
                "ab7403ec5ac8f6a019ed3b0432c7cfd5e9316b271e26ab6133537b8f",
            ),
            (
                "es and ss",
                "718601c94a77c14c9faadbe5c75db43117b4ae10b6c1c1c2541bf664df219a9ad9e85994e7dd52\
                 ca1f4c80b01cf57444",
                "61fad9fa629e05c40b55420c551388fc754717aa5b2fe76cca665043",
            ),
            (
                "the chaining key and the key",
                "a8ad85ed249871db433ec22b3bfab1c43addf7e7375ef9c7d5e8c96afc860ceaf6634776b93bfe\
                 8b98b96868b3e38b56",
                "b8610c9d0763eabbaeb3f38dd772ac42bc9c4b9b0ef97faa2d540994",
            ),
        ];
        /// Responses to the good initiation with one thing swapped.
        const SWAPPED_RESPONSES: [(&str, &str); 3] = [
            ("ee and se", "db98b3068c0f6840397e4d6a63517099"),
            (
                "the pre-shared key and none",
                "98f30d7b44be139c7c3ff40e461a38a5",
            ),
            (
                "the hashed output and the key",
                "35fd8d1f4c5ec90d5e338de92eaee101",
            ),
        ];

        let _g = setup();
        let (al, bl) = (NoiseLocal::new(), NoiseLocal::new());
        for (l, private) in [(&al, ALICE), (&bl, BOB)] {
            noise_local_set_private(&mut noise_local_lock_identity(l), &arr(private)).expect("key");
        }
        let (ar, br) = (
            NoiseRemote::new(&public(&bl)),
            NoiseRemote::new(&public(&al)),
        );
        // Bob's upcall knows Alice by her static key, which only `es` carries.
        let (au, bu) = (TestUpcall(&al, &ar), Indices::new((&bl, &br), B_IDX));
        noise_remote_init(&au, &(&al, &ar));
        noise_remote_init(&bu, &(&bl, &br));
        for r in [&ar, &br] {
            assert_eq!(*r.hs.read().ss, arr(SHARED));
            noise_remote_set_psk(r, &arr(PSK)).expect("psk");
        }

        // The initiation, at Bob.
        let initiation = |es: &str, ets: &str| Initiation {
            s_idx: A_IDX,
            ue: arr(EI_PUB),
            es: arr(es),
            ets: arr(ets),
        };
        for (swapped, es, ets) in SWAPPED_INITIATIONS {
            let r = initiation(es, ets).consume(&bu);
            assert_eq!(r.err(), Some(Errno::EINVAL), "{swapped}");
            let hs = br.hs.read();
            assert_eq!(hs.handshake.state, NoiseStateHs::HsZeroed, "{swapped}");
            assert_eq!(hs.timestamp, [0; NOISE_TIMESTAMP_LEN], "{swapped}");
        }
        initiation(ES, ETS).consume(&bu).expect("initiation");
        {
            let mut guard = br.hs.write();
            assert_eq!(guard.timestamp, arr(STAMP));
            let hs = &mut guard.handshake;
            assert_eq!(hs.state, NoiseStateHs::ConsumedInitiation);
            assert_eq!((hs.local_index, hs.remote_index), (B_IDX, A_IDX));
            assert_eq!(*hs.e, arr(EI_PUB));
            assert_eq!((*hs.ck, *hs.hash), (arr(CK1), arr(HASH1)));
            // Bob as he is once he has answered.
            hs.state = NoiseStateHs::CreatedResponse;
            (*hs.ck, *hs.hash) = (arr(CK2), arr(HASH2));
        }

        // The response, at Alice as her initiation left her.
        {
            let hs = &mut ar.hs.write().handshake;
            hs.state = NoiseStateHs::CreatedInitiation;
            hs.local_index = A_IDX;
            *hs.e = arr(EI);
            (*hs.ck, *hs.hash) = (arr(CK1), arr(HASH1));
        }
        let response = |en: &str| Response {
            s_idx: B_IDX,
            r_idx: A_IDX,
            ue: arr(ER_PUB),
            en: arr(en),
        };
        for (swapped, en) in SWAPPED_RESPONSES {
            let r = response(en).consume(&al, &ar);
            assert_eq!(r, Err(Errno::EINVAL), "{swapped}");
        }
        response(EN).consume(&al, &ar).expect("response");
        {
            let hs = &ar.hs.read().handshake;
            assert_eq!(hs.state, NoiseStateHs::ConsumedResponse);
            assert_eq!((hs.local_index, hs.remote_index), (A_IDX, B_IDX));
            assert_eq!((*hs.ck, *hs.hash), (arr(CK2), arr(HASH2)));
        }

        // The transport keys, both ways, and a packet from Alice.
        noise_remote_begin_session(&au, &ar).expect("Alice's session");
        noise_remote_begin_session(&bu, &br).expect("Bob's session");
        {
            let (a, b) = (ar.kp.lock(), br.kp.lock());
            let akp = a.at(a.current.expect("Alice's current key pair"));
            let bkp = b.at(b.next.expect("Bob's next key pair"));
            assert_eq!((*akp.send, *akp.recv), (arr(KEY_I), arr(KEY_R)));
            assert_eq!((*bkp.send, *bkp.recv), (arr(KEY_R), arr(KEY_I)));
        }
        set_counters(&ar, COUNTER, 0);
        let mut data = message();
        let sent = noise_remote_encrypt(&ar, &mut data, MESSAGE_LEN).expect("encrypt");
        assert_eq!(
            (sent.r_idx, sent.nonce, sent.rekey),
            (B_IDX, COUNTER, false)
        );
        assert_eq!(data.to_vec(), hex(DATA_I));
        assert_eq!(
            noise_remote_decrypt(&bu, &br, B_IDX, COUNTER, &mut hex(DATA_SWAPPED)),
            Err(Errno::EINVAL),
            "the two directions' keys"
        );
        assert_eq!(
            noise_remote_decrypt(&bu, &br, B_IDX, COUNTER, &mut data),
            Ok(NoiseRecv::Confirmed)
        );
        assert_eq!(data[..MESSAGE_LEN], message()[..MESSAGE_LEN]);
    }

    #[test]
    fn construction_and_identifier_hashes() {
        // The WireGuard paper, 5.4: Ci = HASH(CONSTRUCTION), Hi = HASH(Ci || IDENTIFIER).
        let mut ck = [0u8; NOISE_HASH_LEN];
        let mut hash = [0u8; NOISE_HASH_LEN];
        let mut s = [0u8; NOISE_PUBLIC_KEY_LEN];
        s[0] = 9;
        noise_param_init(&mut ck, &mut hash, &s);
        assert_eq!(
            ck.to_vec(),
            hex("60e26daef327efc02ec335e2a025d2d016eb4206f87277f52d38d1988b78cd36")
        );
        // Hi, then HASH(Hi || s): the responder's static key mixed in.
        let mut hi = ck;
        noise_mix_hash(&mut hi, NOISE_IDENTIFIER_NAME);
        assert_eq!(
            hi.to_vec(),
            hex("2211b361081ac566691243db458ad5322d9c6c662293e8b70ee19c65ba079ef3")
        );
        assert_eq!(
            hash.to_vec(),
            hex("575bad75a5a30f85f58df113422a55d41873e357b40a3a2ea91f456c9508211a")
        );
    }

    #[test]
    fn kdf_expands_three_keys() {
        let ck: [u8; NOISE_HASH_LEN] =
            hex("60e26daef327efc02ec335e2a025d2d016eb4206f87277f52d38d1988b78cd36")
                .try_into()
                .expect("32 bytes");
        let x = [0x42u8; 32];
        let (mut a, mut b, mut c) = ([0u8; 32], [0u8; 32], [0u8; 32]);
        noise_kdf(&mut a, &mut [&mut b, &mut c], &x, Some(&ck));
        assert_eq!(
            a.to_vec(),
            hex("7c2e52a7caca44d65a8e13a5eedc5a1c053d4923396dde6808ca7381c9fa31d1")
        );
        assert_eq!(
            b.to_vec(),
            hex("32016483cdab35bc3625293aaf8a06aeff1505e5ad3f7bce2858ba7c24fbc9c3")
        );
        assert_eq!(
            c.to_vec(),
            hex("8ad1f3ddf2249e1bf68b8b5d329d6c5751696093facfa5a2f8993152009a41c8")
        );
        // Fewer outputs are prefixes of the same expansion; the chaining key may be the output.
        let mut ck2 = ck;
        noise_kdf(&mut ck2, &mut [], &x, None);
        assert_eq!(ck2, a);
        let (mut ck3, mut b2) = (ck, [0u8; 32]);
        noise_kdf(&mut ck3, &mut [&mut b2], &x, None);
        assert_eq!((ck3, b2), (a, b));
    }

    #[test]
    fn tai64n_labels_grow_and_are_rounded() {
        let _g = setup();
        let t = noise_tai64n_now();
        // 2^62 + 10 + seconds: the label starts with 0x40.
        assert_eq!(t[0], 0x40);
        let nsec = u32::from_be_bytes([t[8], t[9], t[10], t[11]]);
        assert_eq!(u64::from(nsec) & !REJECT_INTERVAL_MASK, 0);
        advance_uptime(17_000_000);
        assert!(noise_tai64n_now() > t);
    }
}
/* </TESTS> */

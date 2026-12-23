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
 * Copyright (c) 2011,2020 Theo de Raadt.
 * Copyright (c) 2008 Damien Miller.
 * Copyright (c) 1996, 1997, 2000-2002 Michael Shalayeff.
 * Copyright (c) 2013 Markus Friedl.
 * Copyright Theodore Ts'o, 1994, 1995, 1996, 1997, 1998, 1999.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, and the entire permission notice in its entirety,
 *    including the disclaimer of warranties.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. The name of the author may not be used to endorse or promote
 *    products derived from this software without specific prior
 *    written permission.
 *
 * ALTERNATIVELY, this product may be distributed under the terms of
 * the GNU Public License, in which case the provisions of the GPL are
 * required INSTEAD OF the above restrictions.  (This clause is
 * necessary due to a potential bad interaction between the GPL and
 * the restrictions contained in a BSD-style copyright.)
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED
 * WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT,
 * INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
 * STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED
 * OF THE POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! The kernel's random number generator and `/dev/random`: `dev/rnd.c`.
//!
//! Upstream: sys/dev/rnd.c @ 3ce1f3f79392
//! LZ: sys/dev/rnd.rs@e8249449d905
//!
//! The boot loader fills the image's `.openbsd.randomdata` section with seed material
//! (`hal::mem::randomdata`: `entropy_pool0`, `rs_buf0`, `__guard_local`): boot(8) mixes the
//! previous boot's `/etc/random.seed` with the machine's and the firmware's random sources.
//! The first `arc4random` call keys the ChaCha20 generator from that seed, so the kernel may
//! use it from early bootstrap on.
//!
//! Device drivers and the clock submit samples with [`enqueue_randomness`]: each lands in
//! one slot of the entropy input ring (`RING`) together with `cpu_rnd_messybits()`, the
//! timing noise of the moment. A timeout (`RND_TIMEOUT`) pulls a mix of the newest and the
//! oldest slots into the entropy pool (`ENTROPY_POOL`) through a twisted GFSR
//! (`add_entropy_words`). From time to time (`rnd_reinit`, every ten minutes, and when the
//! generator has handed out 1.6 MB) the pool is whitened by SHA-512 (`extract_entropy`),
//! mixed with the time, and XORed into the ChaCha20 state: the new key and IV. While the
//! kernel is `cold` every sample is dequeued and stirred in at once. [`random_start`] (from
//! `main`) wipes the boot seed, mixes in the message buffer and a slice of the kernel text,
//! stirs, and starts the periodic reseed.
//!
//! `/dev/random` (`cdevsw` 45, `cdev_random_init`): reads are served from the generator
//! (from a private ChaCha20 instance keyed from it past [`RND_MAIN_MAX_BYTES`]); writes are
//! mixed into the pool and reseed the generator. `getentropy(2)` is [`sys_getentropy`].
//!
//! Locks and cost: the generator (`rs`, `rs_buf`, `rs_have`, `rs_count`, `rs_initialized`) is
//! one `RsState` inside `RS`, `rndlock`'s mutex at `IPL_HIGH`; `arc4random` and
//! `arc4random_buf` take it once per call, as the C. `RS` is a leaf: under it run only
//! `nanotime`, SHA-512 and the lock-free ring and pool. The pool, the ring and
//! `extract_entropy`'s copy of the pool take no lock, as in C (below).
//!
//! ## Deviations
//! - The pool, the input ring, `extract_entropy`'s copy of the pool, `rnd_cold`,
//!   `rnd_slowextract` and `add_entropy_words`'s two statics are shared without a lock, as
//!   in C, which tolerates the races by design ("INTENTIONALLY not protected by any lock").
//!   Rust has no benign data race, so their words are atomics accessed `Relaxed` (plain
//!   loads and stores, the C's code); the C's two `atomic_*_int_nv` counters are `fetch_add`.
//! - `extract_entropy` hashes its copy of the pool one SHA-512 block at a time (the words in
//!   memory order, as the C's single `SHA512Update` over the array reads them): the same
//!   digest, for 8 KB more copying per stir (the atomic words into a byte block;
//!   docs/ROADMAP.md, N12).
//! - `suspend_randomness` and `resume_randomness` take the generator's lock where the C
//!   reaches `rs_count` and `_rs_seed` without it (one CPU runs at suspend and resume): the
//!   same effect, the access sound. `suspend_randomness` fills the pool through the
//!   generator in 64-byte pieces under that one hold and one `_rs_stir_if_needed`: the C's one
//!   `arc4random_buf` of the pool, byte for byte. `subr_suspend.c` is not ported, so nothing
//!   calls either yet (LZ's deviations, kept).
//! - `arc4random_ctx_new` keys the context in a slot of the caller's (`Option<Arc4randomCtx>`,
//!   in `randomread`'s or `vmcmd_randomize`'s frame) where the C `malloc`s it (`M_TEMP`), and
//!   `arc4random_ctx_free` wipes it there (`ChachaCtx`'s `Drop`, run in place) where the C
//!   wipes and frees it: the same stream and the same wipe, and the key is never moved. So
//!   `vmstat -m`'s `temp` row never counts a context (a `randomread` past 2 KB,
//!   `vmcmd_randomize` of a segment of 512 bytes or more): its `Requests` grows by one less
//!   per such read or segment than the C's, and `InUse`/`MemUse` leave out the 64 bytes while
//!   it lives. `malloc(9)` with `M_WAITOK` does not fail, so neither `arc4random_ctx_new` nor
//!   `randomread`/`randomwrite` can (LZ answered `ENOMEM` on a failure the C never sees; the
//!   kernel's buffer panics instead, as `ifmedia_ioctl`'s).
//! - `sys_getentropy` wipes its buffer on every return: the C returns a failing `copyout`'s
//!   error before its `explicit_bzero`, leaving up to 256 bytes of output on the kernel stack
//!   (docs/OPENBSD_BUGS.md row 456). Userland sees the same results.
//! - `cpu_rnd_messybits` is arm64's virtual counter through `hal::cpu::timer::readcnt64`
//!   (with its `isb` and the erratum's second read) folded with its bit reversal, the C's
//!   `mrs CNTVCT_EL0; rbit`: the same noise, two instructions more per sample (docs/ROADMAP.md,
//!   N12). On an Allwinner A64 (`agtimer`'s sun50i reader) `readcnt64` rereads the counter up
//!   to 150 times around the erratum's roll-over and `kassert`s that it found a good value
//!   (`agtimer_readcnt64_sun50i`), where the C's `cpu_rnd_messybits` reads it once and cannot
//!   fail: every sample may spin that long (`enqueue_randomness`'s from interrupt handlers
//!   too), and `extract_entropy` takes one under `RS` (`IPL_HIGH`) when `_rs_stir_if_needed`
//!   reseeds, where the `kassert` would panic with the generator's lock held. QEMU's `virt`
//!   is not affected. amd64's (`rdtsc`, `hi ^ lo`) is N10's.
//! - `random_start` mixes the 8 KB of text below `etext` in eight 1 KB pieces read by
//!   `hal::mem::randomdata::text_sample` (bounded by the image's record; the C reads them
//!   unchecked, through a `u_int32_t *` that is misaligned when the text ends off a word
//!   boundary: docs/OPENBSD_BUGS.md row 29); on a machine whose pmap keeps no record of its
//!   image (the host) none is mixed.
//! - The wipe of the boot seed (`_rs_clearseed`) is `hal::mem::randomdata::clear_seeds`, with
//!   its deviations (a page with no mapping panics; the direct map's view instead of a
//!   temporary mapping).
//! - While `rnd_cold`, `enqueue_randomness` stirs through `rnd_init`, which takes the
//!   generator's lock: a caller holding it would deadlock in C and panics here
//!   ("locking against myself"); none does (`RS` is a leaf, and `extract_entropy` feeds the
//!   ring with `add_event_data`, never `enqueue_randomness`, as the C).
//!
//! ## Redesign
//! - The generator's state is one `RsState` inside the mutex that guards it (`RS`,
//!   `Mutexed` at `IPL_HIGH`): LZ's `StaticCell`, its `unsafe fn rs_state`, the
//!   `rndlock_enter`/`rndlock_leave` pair and the host tests' spin flag are gone; a guard
//!   is the only way to the state. `_rs_stir(do_lock)` takes `Option<&mut RsState>`: `Some`
//!   is the caller's held state (`do_lock == 0`), `None` takes the lock.
//! - The input ring is one `Ring` (`rnd_event_space`, `rnd_event_prod`, `rnd_event_cons`),
//!   and the pool's operations are methods of `EntropyPool` over a ring given to them
//!   (`dequeue_from`, `extract`), so the host tests mix, dequeue and extract on instances of
//!   their own; the kernel has the one `RING`, `ENTROPY_POOL` and `EXTRACT_POOL`.
//! - `_rs_init` takes the key and IV as `&[u8; EBUFSIZE]` (the C's `KASSERT(n >= KEYSZ +
//!   IVSZ)` is the type) and keys the context it is given where that lives (`ChachaCtx::
//!   keysetup` and `ivsetup`), as the C keys `rs` and the `malloc`ed context: no keyed context
//!   is returned by value, so no moved-from copy of a key is left in a frame.
//!   `arc4random_ctx_new` keys its context with it, in the caller's `Option` slot, and
//!   `arc4random_ctx_free` empties the slot, wiping the context in place.
//! - Secrets the C wipes with `explicit_bzero` before returning (`_rs_stir`'s and
//!   `arc4random_ctx_new`'s key buffers, `extract_entropy`'s digest, `sys_getentropy`'s
//!   output, the read and write buffers) live in a `Wiped` array, whose `Drop` wipes it, so
//!   no return path skips the wipe; the read and write buffer is a `PoolBuf`
//!   (`malloc(POOLBYTES, M_TEMP, M_WAITOK)` as an `MArray`), wiped, then freed.
//!   `extract_entropy` and `RsState::_rs_seed`, which fill and read the seed, are out of line
//!   (N8.1b): a release that inlined them into `_rs_stir` kept the 40 bytes in registers and
//!   in slots of the frame no wipe reached, from the digest to the rekey.
//! - The boot seed and the kernel text are `hal::mem::randomdata`'s (the C's `entropy_pool0`,
//!   `rs_buf0`, `__guard_local`, `etext`, `_rs_clearseed`), read and wiped through its safe
//!   functions: no `unsafe` here (the crate forbids it).
//! - `randomread_filtops` and `randomwrite_filtops` are `RandomRead` and `RandomWrite`, two
//!   `Filter<G>` implementations, their tables `RndFiltops::<G>::READ` and `WRITE` (decision
//!   46). `randomread`, `randomwrite` and `randomkqfilter` are generic over the process glue
//!   for `yield` and the knote; the loops are `read_into` and `write_into`, which the tests
//!   drive without a scheduler.
//! - `KernelRandom` implements `hal::random::Random` over this module: the slot
//!   `hal::bridges::RANDOM` that `hal`'s ASID allocator and the kernel's modules draw from
//!   (`bsd`'s boot glue registers [`RANDOM`] there until N9).
//! - N8.8b: [`RandomDev`] is `/dev/random`'s row of the device switch, its entries the
//!   functions below.

use core::ffi::c_void;
use core::marker::PhantomData;
use core::mem::size_of;
use core::ops::{Deref, DerefMut};
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};

use hal::cpu::intr::IPL_HIGH;
use hal::cpu::timer::readcnt64;
use hal::ds::pin::pin_static;
use hal::mem::explicit_bzero;
use hal::mem::malloc::{M_WAITOK, MArray};
use hal::mem::randomdata::{self, POOL_SEED_WORDS, RS_SEED_BYTES};
use hal::sync::mutex::Mutexed;
use hal::user::UserPtr;
use sysdefs::base::errno::Errno;
use sysdefs::base::syslimits::GETENTROPY_MAX;
use sysdefs::base::types::Dev;
use sysdefs::file::filio::FIOASYNC;

use crate::assert::kpanic;
use crate::base::log::{Buf, msgbuf_header, msgbuf_read};
use crate::base::prf::printf;
use crate::base::reboot::COLD;
use crate::base::task::{SYSTQ, Task, task_add};
use crate::dev::conf::CharDevice;
use crate::file::event::{EVFILT_READ, EVFILT_WRITE, FILTEROP_ISFD, Filter, Filterops, Knote};
use crate::file::uio::{Uio, UioMove};
use crate::proc::{ProcGlue, Thread};
use crate::sched::r#yield;
use crate::time::clock::Timespec;
use crate::time::tc::{getnanotime, nanotime};
use crate::time::timeout::Timeout;
use ::crypto::cipher::chacha_private::ChachaCtx;
use ::crypto::hash::sha2::{SHA512_BLOCK_LENGTH, SHA512_DIGEST_LENGTH, Sha512Ctx};

// Stirring polynomial over GF(2), used in add_entropy_words(). The polynomial terms are
// chosen to be evenly spaced (minimum RMS distance from evenly spaced), except for the last
// tap, which is 1 to get the twisting happening as fast as possible. The resultant polynomial
// is 2^POOLWORDS + 2^POOL_TAP1 + 2^POOL_TAP2 + 2^POOL_TAP3 + 2^POOL_TAP4 + 1.

/// `POOLWORDS`: the entropy pool's size in 32-bit words.
pub const POOLWORDS: usize = 2048;
/// `POOLBYTES`: the entropy pool's size in bytes.
pub const POOLBYTES: usize = POOLWORDS * 4;
/// `POOLMASK`.
const POOLMASK: u32 = (POOLWORDS - 1) as u32;
/// `POOL_TAP1`.
const POOL_TAP1: u32 = 1638;
/// `POOL_TAP2`.
const POOL_TAP2: u32 = 1231;
/// `POOL_TAP3`.
const POOL_TAP3: u32 = 819;
/// `POOL_TAP4`.
const POOL_TAP4: u32 = 411;

/// `QEVLEN`: the entropy input ring's slots (a power of 2).
pub const QEVLEN: u32 = 128;
/// `QEVCONSUME`: how many events to consume at a time.
pub const QEVCONSUME: u32 = 8;

/// `KEYSZ`: the ChaCha20 key's bytes.
const KEYSZ: usize = 32;
/// `IVSZ`: the ChaCha20 IV's bytes.
const IVSZ: usize = 8;
/// `BLOCKSZ`: a ChaCha20 block.
const BLOCKSZ: usize = 64;
/// `RSBUFSZ`: the keystream buffer.
const RSBUFSZ: usize = 16 * BLOCKSZ;
/// `EBUFSIZE`: what `extract_entropy` returns, a key and an IV.
const EBUFSIZE: usize = KEYSZ + IVSZ;

/// `twist_table` (`add_entropy_words`): derived from IEEE 802.3 CRC-32.
const TWIST_TABLE: [u32; 8] = [
    0x0000_0000,
    0x3b6e_20c8,
    0x76dc_4190,
    0x4db2_6158,
    0xedb8_8320,
    0xd6d6_a3e8,
    0x9b64_c2b0,
    0xa00a_e278,
];

/// `RND_MAIN_MAX_BYTES`: the most bytes a read takes from the main ChaCha20 generator;
/// larger reads are served by a ChaCha20 instance of their own, keyed from it.
pub const RND_MAIN_MAX_BYTES: usize = 2048;

/// `malloc(9)`'s `M_TEMP`: the read and write buffer's type.
const M_TEMP: i32 = 127;

/// `struct rand_event`: one slot of the entropy input ring.
struct RandEvent {
    /// `re_time`: the sum of the `cpu_rnd_messybits()` of the samples that landed here.
    re_time: AtomicU32,
    /// `re_val`: the sum of the samples that landed here.
    re_val: AtomicU32,
}

impl RandEvent {
    /// An empty slot.
    const fn new() -> Self {
        Self {
            re_time: AtomicU32::new(0),
            re_val: AtomicU32::new(0),
        }
    }
}

/// The entropy input ring: `rnd_event_space[]` and its two counts, without a lock (see the
/// deviations).
struct Ring {
    /// `rnd_event_space[]`.
    space: [RandEvent; QEVLEN as usize],
    /// `rnd_event_prod`: the producer count.
    prod: AtomicU32,
    /// `rnd_event_cons`: the consumer count.
    cons: AtomicU32,
}

impl Ring {
    /// An empty ring.
    const fn new() -> Self {
        Self {
            space: [const { RandEvent::new() }; QEVLEN as usize],
            prod: AtomicU32::new(0),
            cons: AtomicU32::new(0),
        }
    }

    /// `add_event_data(val)` with `time` the moment's `cpu_rnd_messybits()`: adds both into
    /// the next slot, whose index it returns (the tests'; the C's returns nothing).
    fn add_event_data(&self, val: u32, time: u32) -> u32 {
        let e = self.prod.fetch_add(1, Ordering::Relaxed) & (QEVLEN - 1);
        let rep = &self.space[e as usize];
        let t = rep.re_time.load(Ordering::Relaxed);
        rep.re_time.store(t.wrapping_add(time), Ordering::Relaxed);
        let v = rep.re_val.load(Ordering::Relaxed);
        rep.re_val.store(v.wrapping_add(val), Ordering::Relaxed);
        e
    }

    /// Slot `e` (taken modulo the ring) as `dequeue_randomness`'s `buf[2]`: its time, then its
    /// value.
    fn slot(&self, e: u32) -> [u32; 2] {
        let ev = &self.space[(e & (QEVLEN - 1)) as usize];
        [
            ev.re_time.load(Ordering::Relaxed),
            ev.re_val.load(Ordering::Relaxed),
        ]
    }
}

/// `entropy_pool[]` with `add_entropy_words`'s `entropy_add_ptr` and `entropy_input_rotate`,
/// without a lock (see the deviations).
struct EntropyPool {
    /// `entropy_pool[]`.
    words: [AtomicU32; POOLWORDS],
    /// `entropy_add_ptr`: where the next word goes (counting down).
    add_ptr: AtomicU32,
    /// `entropy_input_rotate`: the rotation of the next input word.
    input_rotate: AtomicU8,
}

impl EntropyPool {
    /// An all-zero pool.
    const fn new() -> Self {
        Self {
            words: [const { AtomicU32::new(0) }; POOLWORDS],
            add_ptr: AtomicU32::new(0),
            input_rotate: AtomicU8::new(0),
        }
    }

    /// `add_entropy_words(buf, n)` on this pool: merges `buf` into the pool, using the
    /// polynomial to spread the bits.
    fn add_entropy_words(&self, buf: impl IntoIterator<Item = u32>) {
        for word in buf {
            let rotate = u32::from(self.input_rotate.load(Ordering::Relaxed));
            let mut w = word.rotate_left(rotate);
            let i = self.add_ptr.load(Ordering::Relaxed).wrapping_sub(1) & POOLMASK;
            self.add_ptr.store(i, Ordering::Relaxed);
            // Normally, we add 7 bits of rotation to the pool. At the beginning of the pool,
            // add an extra 7 bits rotation, so that successive passes spread the input bits
            // across the pool evenly.
            let next = (rotate + if i != 0 { 7 } else { 14 }) & 31;
            self.input_rotate.store(next as u8, Ordering::Relaxed);

            // XOR pool contents corresponding to polynomial terms.
            let at = |off: u32| self.words[((i + off) & POOLMASK) as usize].load(Ordering::Relaxed);
            w ^= at(POOL_TAP1) ^ at(POOL_TAP2) ^ at(POOL_TAP3) ^ at(POOL_TAP4) ^ at(1) ^ at(0);

            self.words[i as usize]
                .store((w >> 3) ^ TWIST_TABLE[(w & 7) as usize], Ordering::Relaxed);
        }
    }

    /// `dequeue_randomness` into this pool from `ring`: a mix of fresh entries from the
    /// producer end of the queue and entries from the consumer end, which are likely to have
    /// collected more damage.
    fn dequeue_from(&self, ring: &Ring) {
        // Some very new damage
        let startp = ring.prod.load(Ordering::Relaxed).wrapping_sub(QEVCONSUME);
        for i in 0..QEVCONSUME {
            self.add_entropy_words(ring.slot(startp.wrapping_add(i)));
        }
        // and some probably more damaged
        let startc = ring.cons.fetch_add(QEVCONSUME, Ordering::Relaxed);
        for i in 0..QEVCONSUME {
            self.add_entropy_words(ring.slot(startc.wrapping_add(i)));
        }
    }

    /// `extract_entropy` from this pool, through `copy` (`extract_pool[]`) and `ring`: the
    /// pool slammed through SHA-512, a key and an IV for the generator, then the pool
    /// modified so the next hash differs.
    fn extract(&self, ring: &Ring, copy: &[AtomicU32; POOLWORDS], buf: &mut [u8; EBUFSIZE]) {
        // INTENTIONALLY not protected by any lock. Races during the copy result in acceptable
        // input data; races during the hashing would create nasty data dependencies. We do
        // not rely on this as a benefit, but if it happens, cool.
        for (d, s) in copy.iter().zip(&self.words) {
            d.store(s.load(Ordering::Relaxed), Ordering::Relaxed);
        }

        // Hash the pool to get the output.
        let mut shactx = Sha512Ctx::new();
        let mut block = Wiped([0u8; SHA512_BLOCK_LENGTH]);
        for words in copy.chunks(SHA512_BLOCK_LENGTH / 4) {
            for (b, w) in block.0.as_chunks_mut::<4>().0.iter_mut().zip(words) {
                *b = w.load(Ordering::Relaxed).to_ne_bytes();
            }
            shactx.update(&block);
        }
        let mut digest = Wiped([0u8; SHA512_DIGEST_LENGTH]);
        shactx.finalize(&mut digest.0);

        // Copy data to destination buffer.
        buf.copy_from_slice(&digest[..EBUFSIZE]);

        // Modify pool so next hash will produce different results.
        ring.add_event_data(copy[0].load(Ordering::Relaxed), cpu_rnd_messybits());
        self.dequeue_from(ring);

        // Wipe data from memory (the digest and the block as they drop).
        for w in copy {
            w.store(0, Ordering::Relaxed);
        }
    }

    /// Word `i` of the pool (for the tests).
    #[cfg(test)]
    fn word(&self, i: usize) -> u32 {
        self.words[i].load(Ordering::Relaxed)
    }
}

/// A buffer of secrets, wiped when it drops: the C's `explicit_bzero` before a return,
/// which no return path here can skip (`hal::mem::explicit_bzero`'s stores, which the
/// compiler keeps). Filled where it is, never moved once it holds a secret.
pub(crate) struct Wiped<B: AsRef<[u8]> + AsMut<[u8]>>(pub(crate) B);

impl<B: AsRef<[u8]> + AsMut<[u8]>> Deref for Wiped<B> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl<B: AsRef<[u8]> + AsMut<[u8]>> DerefMut for Wiped<B> {
    fn deref_mut(&mut self) -> &mut [u8] {
        self.0.as_mut()
    }
}

impl<B: AsRef<[u8]> + AsMut<[u8]>> Drop for Wiped<B> {
    fn drop(&mut self) {
        explicit_bzero(self.0.as_mut());
    }
}

/// `malloc(POOLBYTES, M_TEMP, M_WAITOK)`: `randomread`'s and `randomwrite`'s buffer, freed
/// when it drops (inside a [`Wiped`], so wiped first).
struct PoolBuf(MArray<u8>);

impl PoolBuf {
    /// A zeroed buffer of `POOLBYTES`; `M_WAITOK` does not fail.
    fn new() -> Self {
        match MArray::new(M_TEMP, M_WAITOK, POOLBYTES, |_| 0u8) {
            Some(a) => Self(a),
            None => kpanic(format_args!("random: malloc(M_WAITOK) failed")),
        }
    }
}

impl AsRef<[u8]> for PoolBuf {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl AsMut<[u8]> for PoolBuf {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

/// The ChaCha20 generator's state: `rs`, `rs_buf`, `rs_have`, `rs_count` and
/// `_rs_stir_if_needed`'s `rs_initialized`, under `rndlock` ([`RS`]). Neither `Clone` nor
/// `Debug`: the key never leaves the lock.
struct RsState {
    /// `rs`: the ChaCha20 context of the random keystream.
    rs: ChachaCtx,
    /// `rs_buf`: keystream blocks (the seed from boot at first).
    rs_buf: [u8; RSBUFSZ],
    /// `rs_have`: valid bytes at the end of `rs_buf`.
    rs_have: usize,
    /// `rs_count`: bytes until the next reseed.
    rs_count: usize,
    /// `rs_initialized` (`_rs_stir_if_needed`): the boot seed has been taken.
    rs_initialized: bool,
}

impl RsState {
    /// The state before the first `arc4random`.
    const fn new() -> Self {
        Self {
            rs: ChachaCtx { input: [0; 16] },
            rs_buf: [0; RSBUFSZ],
            rs_have: 0,
            rs_count: 0,
            rs_initialized: false,
        }
    }

    /// `_rs_seed(buf, n)`: rekeys with `buf` mixed in and drops the buffered keystream. Never
    /// inlined: a seed is read where its owner wipes it, not kept in the caller's registers
    /// across the keystream.
    #[inline(never)]
    fn _rs_seed(&mut self, buf: &[u8]) {
        self._rs_rekey(Some(buf));

        // invalidate rs_buf
        self.rs_have = 0;
        self.rs_buf.fill(0);

        self.rs_count = 1_600_000;
    }

    /// `_rs_rekey(dat, datlen)`: refills `rs_buf` with keystream, XORs in the optional `dat`
    /// (at most a key and an IV of it), and takes the buffer's first bytes as the next key and
    /// IV at once (backtracking resistance), wiping them.
    fn _rs_rekey(&mut self, dat: Option<&[u8]>) {
        // KEYSTREAM_ONLY: fill rs_buf with the keystream.
        self.rs.keystream_bytes(&mut self.rs_buf);
        // mix in optional user provided data
        if let Some(dat) = dat {
            for (b, d) in self.rs_buf.iter_mut().zip(dat).take(EBUFSIZE) {
                *b ^= d;
            }
        }
        // immediately reinit for backtracking resistance
        _rs_init(&mut self.rs, seed_of(&self.rs_buf));
        self.rs_buf[..EBUFSIZE].fill(0);
        self.rs_have = RSBUFSZ - EBUFSIZE;
    }

    /// The copy loop of `_rs_random_buf`: hands out the buffered keystream (wiping what it
    /// gives), rekeying whenever the buffer runs dry.
    fn rs_fill(&mut self, buf: &mut [u8]) {
        let mut done = 0;
        while done < buf.len() {
            if self.rs_have > 0 {
                let m = (buf.len() - done).min(self.rs_have);
                let start = RSBUFSZ - self.rs_have;
                buf[done..done + m].copy_from_slice(&self.rs_buf[start..start + m]);
                self.rs_buf[start..start + m].fill(0);
                done += m;
                self.rs_have -= m;
            }
            if self.rs_have == 0 {
                self._rs_rekey(None);
            }
        }
    }
}

/// `struct arc4random_ctx`: a ChaCha20 generator of the caller's own, keyed by
/// [`arc4random_ctx_new`]; its state is wiped when it drops (see the deviations).
pub struct Arc4randomCtx(ChachaCtx);

/// The table of the two filters' operations (`randomread_filtops`, `randomwrite_filtops`).
struct RndFiltops<G>(PhantomData<fn() -> G>);

impl<G: ProcGlue> RndFiltops<G> {
    /// `&randomread_filtops`.
    const READ: Filterops<G> = Filterops::of::<RandomRead>();
    /// `&randomwrite_filtops`.
    const WRITE: Filterops<G> = Filterops::of::<RandomWrite>();
}

/// The read filter of `/dev/random` (`randomread_filtops`).
struct RandomRead;

/// The write filter of `/dev/random` (`randomwrite_filtops`).
struct RandomWrite;

/// The kernel's generator behind `hal::random`'s slot (`hal::bridges::RANDOM`).
pub struct KernelRandom;

/// rnd(4)'s row of the device switch, `cdev_random_init(1,random)`.
pub struct RandomDev<G>(PhantomData<fn() -> G>);

impl<G> RandomDev<G> {
    /// The row (zero-sized), for the machine's table.
    pub const NEW: Self = Self(PhantomData);
}

/// `rnd_event_space[]`, `rnd_event_prod`, `rnd_event_cons`: the entropy input ring.
static RING: Ring = Ring::new();
/// `rnd_cold`: every sample is dequeued and stirred in at once (until `cold` is over).
static RND_COLD: AtomicBool = AtomicBool::new(true);
/// `rnd_slowextract`: the dequeue timeout's delay, in tens of milliseconds.
static RND_SLOWEXTRACT: AtomicU32 = AtomicU32::new(1);

/// `entropy_pool[]` (and `add_entropy_words`'s pointer and rotation).
static ENTROPY_POOL: EntropyPool = EntropyPool::new();

/// `rnd_timeout`: runs `dequeue_randomness`.
static RND_TIMEOUT: Timeout = Timeout::new(dequeue_randomness, ptr::null_mut());

/// `extract_entropy`'s `extract_pool[]`: its copy of the pool (static, as in C: 8 KB is too
/// much for a kernel stack).
static EXTRACT_POOL: [AtomicU32; POOLWORDS] = [const { AtomicU32::new(0) }; POOLWORDS];

/// `rndreinit_timeout`: runs `rnd_reinit`.
static RNDREINIT_TIMEOUT: Timeout = Timeout::new(rnd_reinit, ptr::null_mut());
/// `rnd_task`: runs `rnd_init` on `systq`.
static RND_TASK: Task = Task::new(rnd_init, ptr::null_mut());

/// `rndlock` (`IPL_HIGH`) and what it guards: `rs`, `rs_buf`, `rs_have`, `rs_count`.
static RS: Mutexed<RsState> = Mutexed::new(IPL_HIGH, RsState::new());

/// [`KernelRandom`]'s one value, which `bsd`'s boot glue registers (`register_random`).
pub static RANDOM: KernelRandom = KernelRandom;

/// `cpu_rnd_messybits()` (arm64's `<machine/cpu.h>`): the virtual counter XORed with its bit
/// reversal, a cheap, fast-changing value (see the deviations).
fn cpu_rnd_messybits() -> u32 {
    let val = readcnt64();
    (val ^ val.reverse_bits()) as u32
}

/// `add_event_data(val)`: `val` and the timing of the moment into the next slot of the input
/// ring.
fn add_event_data(val: u32) {
    let _ = RING.add_event_data(val, cpu_rnd_messybits());
}

/// `enqueue_randomness`: submits a sample to the entropy input ring, from interrupt context
/// or not. While cold it is mixed in and stirred at once; afterwards a timeout dequeues the
/// ring, sooner the fuller it is.
pub fn enqueue_randomness(val: u32) {
    add_event_data(val);

    if RND_COLD.load(Ordering::Relaxed) {
        dequeue_randomness(ptr::null_mut());
        rnd_init(ptr::null_mut());
        if !COLD.load(Ordering::Relaxed) {
            RND_COLD.store(false, Ordering::Relaxed);
        }
    } else if !RND_TIMEOUT.pending()
        && RING
            .prod
            .load(Ordering::Relaxed)
            .wrapping_sub(RING.cons.load(Ordering::Relaxed))
            > QEVCONSUME
    {
        let slow = (RND_SLOWEXTRACT.load(Ordering::Relaxed) * 2).min(5000);
        RND_SLOWEXTRACT.store(slow, Ordering::Relaxed);
        let _ = pin_static(&RND_TIMEOUT).add_msec(u64::from(slow) * 10);
    }
}

/// `add_entropy_words(buf, n)`: merges words into the pool, using a polynomial to spread the
/// bits.
fn add_entropy_words(buf: impl IntoIterator<Item = u32>) {
    ENTROPY_POOL.add_entropy_words(buf);
}

/// `dequeue_randomness`: pulls entropy out of the queue and merges it into the pool with the
/// CRC (`rnd_timeout`'s function).
fn dequeue_randomness(_v: *mut c_void) {
    ENTROPY_POOL.dequeue_from(&RING);
}

/// `extract_entropy`: grabs the pool and slams it through SHA-512: a key and an IV for the
/// generator. Never inlined: `buf` then has the one address its owner wipes.
#[inline(never)]
fn extract_entropy(buf: &mut [u8; EBUFSIZE]) {
    ENTROPY_POOL.extract(&RING, &EXTRACT_POOL, buf);
}

/// The bytes of `ts` in memory order (`struct timespec`: `tv_sec`, then `tv_nsec`).
fn timespec_bytes(ts: &Timespec) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&ts.tv_sec.to_ne_bytes());
    b[8..].copy_from_slice(&ts.tv_nsec.to_ne_bytes());
    b
}

/// `suspend_randomness`: before a suspend, mixes in the time, forces a reseed at the next
/// use and refills the pool from the generator.
pub fn suspend_randomness() {
    let ts = getnanotime();
    enqueue_randomness(ts.tv_sec as u32);
    enqueue_randomness(ts.tv_nsec as u32);

    dequeue_randomness(ptr::null_mut());

    let mut chunk = Wiped([0u8; BLOCKSZ]);
    let mut rs = RS.lock();
    rs.rs_count = 0;
    // arc4random_buf(entropy_pool, sizeof(entropy_pool)), 64 bytes at a time.
    _rs_stir_if_needed(&mut rs, POOLBYTES);
    for words in ENTROPY_POOL.words.chunks(BLOCKSZ / 4) {
        rs.rs_fill(&mut chunk);
        for (w, b) in words.iter().zip(chunk.0.as_chunks::<4>().0) {
            w.store(u32::from_ne_bytes(*b), Ordering::Relaxed);
        }
    }
}

/// `resume_randomness(buf, buflen)`: after a resume, reseeds the generator with the loader's
/// fresh `buf` (when not empty: the C's `buf && buflen`) and mixes in the time.
pub fn resume_randomness(buf: &[u8]) {
    if !buf.is_empty() {
        RS.lock()._rs_seed(buf);
    }
    let ts = getnanotime();
    enqueue_randomness(ts.tv_sec as u32);
    enqueue_randomness(ts.tv_nsec as u32);

    dequeue_randomness(ptr::null_mut());
    RS.lock().rs_count = 0;
}

/// The key and IV at the start of a keystream buffer.
fn seed_of(buf: &[u8; RSBUFSZ]) -> &[u8; EBUFSIZE] {
    match buf.first_chunk::<EBUFSIZE>() {
        Some(seed) => seed,
        None => kpanic(format_args!("rnd: RSBUFSZ below EBUFSIZE")),
    }
}

/// `_rs_init(buf, n)`: keys the ChaCha20 context `rs` where it lives from the first `KEYSZ`
/// bytes of `buf`, the next `IVSZ` its IV (the C's `chacha_keysetup` and `chacha_ivsetup` on
/// `&rs` or on the `malloc`ed context): no copy of the key is built elsewhere and moved in.
fn _rs_init(rs: &mut ChachaCtx, buf: &[u8; EBUFSIZE]) {
    let (key, iv) = buf.split_at(KEYSZ);
    match (key.first_chunk::<KEYSZ>(), iv.first_chunk::<IVSZ>()) {
        (Some(key), Some(iv)) => {
            rs.keysetup(key);
            rs.ivsetup(iv, None);
        }
        _ => kpanic(format_args!("rnd: EBUFSIZE is not KEYSZ + IVSZ")),
    }
}

/// `_rs_stir(do_lock)`: reseeds the generator from SHA-512 of the pool and the time (early
/// in boot this is the best we can do: some architectures do not collect entropy well
/// then, but may have clock information, better than nothing). `locked` is the state when
/// the caller holds `rndlock` (`do_lock == 0`); `None` takes the lock here.
fn _rs_stir(locked: Option<&mut RsState>) {
    let mut buf = Wiped([0u8; EBUFSIZE]);

    extract_entropy(&mut buf.0);

    let ts = nanotime();
    for (b, t) in buf.iter_mut().zip(timespec_bytes(&ts)) {
        *b ^= t;
    }

    match locked {
        Some(rs) => rs._rs_seed(&buf),
        None => RS.lock()._rs_seed(&buf),
    }
    drop(buf);

    // encourage fast-dequeue again
    RND_SLOWEXTRACT.store(1, Ordering::Relaxed);
}

/// The first use's seeding (`_rs_stir_if_needed`'s `!rs_initialized` case): `pool` from the
/// boot loader's `entropy_pool0`, `rs_buf` from its `rs_buf0`, the generator keyed from the
/// latter.
fn boot_seed(rs: &mut RsState, pool: &EntropyPool) {
    for (w, seed) in pool.words.iter().zip(randomdata::pool_seed()) {
        w.store(seed, Ordering::Relaxed);
    }
    randomdata::rs_seed(&mut rs.rs_buf);
    // seeds cannot be cleaned yet, random_start() will do so
    _rs_init(&mut rs.rs, seed_of(&rs.rs_buf));
    rs.rs_count = 1024 * 1024 * 1024; // until main() runs
    rs.rs_initialized = true;
}

/// `_rs_stir_if_needed(len)`: on the first use, keys the generator from the boot seed (and
/// seeds the pool); afterwards reseeds once `rs_count` bytes have been handed out.
fn _rs_stir_if_needed(rs: &mut RsState, len: usize) {
    if !rs.rs_initialized {
        boot_seed(rs, &ENTROPY_POOL);
    } else if rs.rs_count <= len {
        _rs_stir(Some(rs));
    } else {
        rs.rs_count -= len;
    }
}

/// `_rs_random_buf`: fills `buf` from the generator.
fn _rs_random_buf(rs: &mut RsState, buf: &mut [u8]) {
    _rs_stir_if_needed(rs, buf.len());
    rs.rs_fill(buf);
}

/// `_rs_random_u32`: one word from the generator, its bytes in memory order.
fn _rs_random_u32(rs: &mut RsState) -> u32 {
    _rs_stir_if_needed(rs, size_of::<u32>());
    if rs.rs_have < size_of::<u32>() {
        rs._rs_rekey(None);
    }
    let start = RSBUFSZ - rs.rs_have;
    let mut val = [0u8; 4];
    val.copy_from_slice(&rs.rs_buf[start..start + 4]);
    rs.rs_buf[start..start + 4].fill(0);
    rs.rs_have -= size_of::<u32>();
    u32::from_ne_bytes(val)
}

/// `arc4random`: one word of randomness from the ChaCha20 generator.
pub fn arc4random() -> u32 {
    _rs_random_u32(&mut RS.lock())
}

/// `arc4random_buf`: fills a buffer of arbitrary length with ChaCha20-derived randomness.
pub fn arc4random_buf(buf: &mut [u8]) {
    _rs_random_buf(&mut RS.lock(), buf);
}

/// `arc4random_ctx_new`: a new ChaCha20 generator for the caller, keyed from the main one in
/// `slot`, the caller's storage (the C's `malloc`ed context): the slot takes an unkeyed
/// context and the key is written there, so no copy of it is moved (a context the slot held
/// is wiped first, as its `Drop`).
pub fn arc4random_ctx_new(slot: &mut Option<Arc4randomCtx>) -> &mut Arc4randomCtx {
    let mut keybuf = Wiped([0u8; KEYSZ + IVSZ]);

    arc4random_buf(&mut keybuf);
    let ctx = slot.insert(Arc4randomCtx(ChachaCtx::default()));
    _rs_init(&mut ctx.0, &keybuf.0);
    ctx
}

/// `arc4random_ctx_free`: the context in `slot` wiped where it lives (its `Drop`, which the
/// assignment runs in place) and the slot emptied, the C's `explicit_bzero` and `free`.
pub fn arc4random_ctx_free(slot: &mut Option<Arc4randomCtx>) {
    *slot = None;
}

/// `arc4random_ctx_buf`: fills `buf` from the caller's own generator.
pub fn arc4random_ctx_buf(ctx: &mut Arc4randomCtx, buf: &mut [u8]) {
    // KEYSTREAM_ONLY: chacha_encrypt_bytes(ctx, buf, buf, n) writes the keystream.
    ctx.0.keystream_bytes(buf);
}

/// `arc4random_uniform`: a uniformly distributed random number less than `upper_bound`,
/// avoiding "modulo bias".
///
/// Uniformity is achieved by generating new random numbers until the one returned is
/// outside the range `[0, 2**32 % upper_bound)`. This guarantees the selected random number
/// will be inside `[2**32 % upper_bound, 2**32)`, which maps back to `[0, upper_bound)`
/// after reduction modulo `upper_bound`.
pub fn arc4random_uniform(upper_bound: u32) -> u32 {
    if upper_bound < 2 {
        return 0;
    }

    // 2**32 % x == (2**32 - x) % x
    let min = upper_bound.wrapping_neg() % upper_bound;

    // This could theoretically loop forever but each retry has p > 0.5 (worst case, usually
    // far better) of selecting a number inside the range we need, so it should rarely need
    // to re-roll.
    let r = loop {
        let r = arc4random();
        if r >= min {
            break r;
        }
    };

    r % upper_bound
}

/// `rnd_init`: reseeds the generator (`rnd_task`'s function).
fn rnd_init(_null: *mut c_void) {
    _rs_stir(None);
}

/// `rnd_reinit`: called by timeout to mark the generator for stirring: queues `rnd_task`
/// and rearms itself in 10 minutes (per dm@'s suggestion).
fn rnd_reinit(_v: *mut c_void) {
    let _ = task_add(&SYSTQ, pin_static(&RND_TASK));
    let _ = pin_static(&RNDREINIT_TIMEOUT).add_sec(10 * 60);
}

/// `random_start`: starts the periodic services of the random subsystem, which pull entropy
/// forward, hash it, and reseed the generator as needed. `main` calls it once, with
/// `boothowto & RB_GOODRANDOM`.
pub fn random_start(goodseed: bool) {
    // !NO_PROPOLICE
    if !randomdata::guard_filled() {
        printf(format_args!(
            "warning: no entropy supplied by boot loader\n"
        ));
    }

    randomdata::clear_seeds();

    // Message buffer may contain data from previous boot
    if let Some(h) = msgbuf_header(Buf::Msgbuf) {
        let len = usize::try_from(h.msg_bufs).unwrap_or(0) / 4 * 4;
        // The ring's words, read a chunk at a time (no byte of it is reached outside log_mtx).
        let mut chunk = [0u8; 256];
        let mut off = 0;
        while off < len {
            let want = (len - off).min(chunk.len());
            let got = msgbuf_read(Buf::Msgbuf, off, &mut chunk[..want]) / 4 * 4;
            if got == 0 {
                break;
            }
            add_entropy_words(
                chunk[..got]
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|c| u32::from_ne_bytes(*c)),
            );
            off += got;
        }
    }
    // The 8 KB of text that start 128 KB below `etext`, 1 KB at a time (no 8 KB on main's
    // stack).
    let mut words = [0u32; 256];
    let step = size_of_val(&words);
    for back in (0..TEXT_SAMPLE / step).map(|i| TEXT_BACK - i * step) {
        if randomdata::text_sample(back, &mut words) {
            add_entropy_words(words);
        }
    }

    dequeue_randomness(ptr::null_mut());
    rnd_init(ptr::null_mut());
    rnd_reinit(ptr::null_mut());

    if goodseed {
        printf(format_args!("random: good seed from bootblocks\n"));
    } else {
        // XXX kernel should work harder here
        printf(format_args!(
            "random: boothowto does not indicate good seed\n"
        ));
    }
}

/// `random_start`'s text: `(u_int32_t *)etext - 32*1024`, 128 KB below `etext`.
const TEXT_BACK: usize = 32 * 1024 * 4;
/// And its length, `8192` bytes.
const TEXT_SAMPLE: usize = 8192;

/// `randomopen`.
pub fn randomopen(_dev: Dev, _flag: i32, _mode: i32) -> Result<(), Errno> {
    Ok(())
}

/// `randomclose`.
pub fn randomclose(_dev: Dev, _flag: i32, _mode: i32) -> Result<(), Errno> {
    Ok(())
}

/// `randomread`: random bytes from the generator, `POOLBYTES` at a time; a read of more
/// than [`RND_MAIN_MAX_BYTES`] is served by a ChaCha20 instance of its own.
pub fn randomread<G: ProcGlue>(
    _dev: Dev,
    uio: &mut dyn UioMove,
    _ioflag: i32,
) -> Result<(), Errno> {
    read_into(uio, r#yield::<G>)
}

/// `randomread`'s body, with `pause` its `yield()` between two chunks.
fn read_into(uio: &mut dyn UioMove, mut pause: impl FnMut()) -> Result<(), Errno> {
    let total = uio.resid();

    if total == 0 {
        return Ok(());
    }

    let mut buf = Wiped(PoolBuf::new());
    let mut lctx = None;
    if total > RND_MAIN_MAX_BYTES {
        arc4random_ctx_new(&mut lctx);
    }

    let mut ret = Ok(());
    while ret.is_ok() && uio.resid() > 0 {
        let n = POOLBYTES.min(uio.resid());
        let chunk = &mut buf[..n];

        match lctx.as_mut() {
            Some(ctx) => arc4random_ctx_buf(ctx, chunk),
            None => arc4random_buf(chunk),
        }
        ret = uio.uiomove(chunk);
        if ret.is_ok() && uio.resid() > 0 {
            pause();
        }
    }
    arc4random_ctx_free(&mut lctx);
    ret
}

/// `randomwrite`: mixes what is written into the pool and then reseeds the generator.
pub fn randomwrite<G: ProcGlue>(
    _dev: Dev,
    uio: &mut dyn UioMove,
    _flags: i32,
) -> Result<(), Errno> {
    write_into(uio, &ENTROPY_POOL, r#yield::<G>)
}

/// `randomwrite`'s body over `pool`, with `pause` its `yield()` between two chunks.
fn write_into(
    uio: &mut dyn UioMove,
    pool: &EntropyPool,
    mut pause: impl FnMut(),
) -> Result<(), Errno> {
    let mut newdata = false;

    if uio.resid() == 0 {
        return Ok(());
    }

    let mut buf = Wiped(PoolBuf::new());

    let mut ret = Ok(());
    while ret.is_ok() && uio.resid() > 0 {
        let n = POOLBYTES.min(uio.resid());

        ret = uio.uiomove(&mut buf[..n]);
        if ret.is_err() {
            break;
        }
        // The last word's missing bytes are zero (POOLBYTES is a whole number of words).
        let padded = n.next_multiple_of(size_of::<u32>());
        buf[n..padded].fill(0);
        pool.add_entropy_words(
            buf[..padded]
                .as_chunks::<4>()
                .0
                .iter()
                .map(|c| u32::from_ne_bytes(*c)),
        );
        if uio.resid() > 0 {
            pause();
        }
        newdata = true;
    }

    if newdata {
        rnd_init(ptr::null_mut());
    }

    ret
}

/// `randomkqfilter`: reading and writing are always possible.
pub fn randomkqfilter<G: ProcGlue>(_dev: Dev, kn: &Knote<G>) -> Result<(), Errno> {
    match kn.kn_filter().get() {
        EVFILT_READ => kn.kn_fop.set(Some(&RndFiltops::<G>::READ)),
        EVFILT_WRITE => kn.kn_fop.set(Some(&RndFiltops::<G>::WRITE)),
        _ => return Err(Errno::EINVAL),
    }

    Ok(())
}

/// `filt_randomdetach`: nothing to undo.
fn filt_randomdetach<G: ProcGlue>(_kn: &Knote<G>) {}

/// `filt_randomread`: [`RND_MAIN_MAX_BYTES`] can always be read.
fn filt_randomread<G: ProcGlue>(kn: &Knote<G>, _hint: i64) -> bool {
    kn.kn_data().set(RND_MAIN_MAX_BYTES as i64);
    true
}

/// `filt_randomwrite`: [`POOLBYTES`] can always be written.
fn filt_randomwrite<G: ProcGlue>(kn: &Knote<G>, _hint: i64) -> bool {
    kn.kn_data().set(POOLBYTES as i64);
    true
}

impl<G: ProcGlue> Filter<G> for RandomRead {
    const FLAGS: i32 = FILTEROP_ISFD;

    fn detach(kn: &Knote<G>) {
        filt_randomdetach(kn);
    }

    fn event(kn: &Knote<G>, hint: i64) -> bool {
        filt_randomread(kn, hint)
    }
}

impl<G: ProcGlue> Filter<G> for RandomWrite {
    const FLAGS: i32 = FILTEROP_ISFD;

    fn detach(kn: &Knote<G>) {
        filt_randomdetach(kn);
    }

    fn event(kn: &Knote<G>, hint: i64) -> bool {
        filt_randomwrite(kn, hint)
    }
}

/// `randomioctl`: `FIOASYNC` is accepted (there is no async flag in a softc, so it is a
/// no-op); anything else is `ENOTTY`.
pub fn randomioctl(_dev: Dev, cmd: u64, _data: &mut [u8], _flag: i32) -> Result<(), Errno> {
    match cmd {
        FIOASYNC => Ok(()),
        _ => Err(Errno::ENOTTY),
    }
}

impl<G: ProcGlue> CharDevice<G> for RandomDev<G> {
    fn open(&self, dev: Dev, oflags: i32, devtype: i32, _p: &Thread<G>) -> Result<(), Errno> {
        randomopen(dev, oflags, devtype)
    }

    fn close(
        &self,
        dev: Dev,
        fflag: i32,
        devtype: i32,
        _p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        randomclose(dev, fflag, devtype)
    }

    fn read(&self, dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        randomread::<G>(dev, uio, ioflag)
    }

    fn write(&self, dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        randomwrite::<G>(dev, uio, ioflag)
    }

    fn ioctl(
        &self,
        dev: Dev,
        cmd: u64,
        data: &mut [u8],
        fflag: i32,
        _p: &Thread<G>,
    ) -> Result<(), Errno> {
        randomioctl(dev, cmd, data, fflag)
    }

    fn kqfilter(&self, dev: Dev, kn: &Knote<G>) -> Result<(), Errno> {
        randomkqfilter(dev, kn)
    }
}

/// `getentropy(2)`: `nbyte` bytes of the generator copied out to `buf`, at most
/// `GETENTROPY_MAX` (else `EINVAL`); the kernel's copy is wiped on every return.
pub fn sys_getentropy(buf: usize, nbyte: usize) -> Result<(), Errno> {
    let mut out = Wiped([0u8; GETENTROPY_MAX]);
    let Some(bytes) = out.get_mut(..nbyte) else {
        return Err(Errno::EINVAL);
    };
    arc4random_buf(bytes);
    UserPtr::<u8>::new(buf).copyout_slice(bytes)
}

impl hal::random::Random for KernelRandom {
    fn random_u32(&self) -> u32 {
        arc4random()
    }

    fn random_buf(&self, buf: &mut [u8]) {
        arc4random_buf(buf);
    }

    fn enqueue_randomness(&self, val: u32) {
        enqueue_randomness(val);
    }
}

// The boot seed fills the pool and the keystream buffer exactly; SHA-512's output covers what
// extract_entropy returns ("need more bigger hash output"); a key and an IV are what the
// generator takes from its buffer.
const _: () = {
    assert!(POOL_SEED_WORDS == POOLWORDS);
    assert!(RS_SEED_BYTES == RSBUFSZ);
    assert!(SHA512_DIGEST_LENGTH >= EBUFSIZE);
    assert!(RSBUFSZ >= EBUFSIZE);
    assert!(POOLBYTES.is_multiple_of(size_of::<u32>()));
    assert!(TEXT_SAMPLE.is_multiple_of(256 * size_of::<u32>()) && TEXT_SAMPLE <= TEXT_BACK);
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use alloc::boxed::Box;
    use alloc::vec::Vec;

    use sysdefs::file::filio::FIONBIO;

    use super::*;
    use crate::file::event::EVFILT_TIMER;
    use crate::file::event::tests::Kg;
    use crate::testutil::{self, USER_BASE, malloc_out, user_bytes};
    use ::crypto::base::testutil::{hex, hexn};

    /// ChaCha20's keystream for the all-zero key and IV, block 0 (the published test vector
    /// of the original 64-bit-nonce construction).
    const ZERO_KEYSTREAM: [u8; 64] = [
        0x76, 0xb8, 0xe0, 0xad, 0xa0, 0xf1, 0x3d, 0x90, 0x40, 0x5d, 0x6a, 0xe5, 0x53, 0x86, 0xbd,
        0x28, 0xbd, 0xd2, 0x19, 0xb8, 0xa0, 0x8d, 0xed, 0x1a, 0xa8, 0x36, 0xef, 0xcc, 0x8b, 0x77,
        0x0d, 0xc7, 0xda, 0x41, 0x59, 0x7c, 0x51, 0x57, 0x48, 0x8d, 0x77, 0x24, 0xe0, 0x3f, 0xb8,
        0xd8, 0x4a, 0x37, 0x6a, 0x43, 0xb8, 0xf4, 0x15, 0x18, 0xa1, 0x1c, 0xc3, 0x87, 0xb6, 0x69,
        0xb2, 0xee, 0x65, 0x86,
    ];

    /// A generator keyed from `seed`, its boot seed taken, its reseed far away.
    fn seeded(seed: &[u8; EBUFSIZE]) -> RsState {
        let mut rs = RsState::new();
        _rs_init(&mut rs.rs, seed);
        rs.rs_initialized = true;
        rs.rs_count = usize::MAX;
        rs
    }

    /// A generator keyed from an all-zero seed, as on a boot without a loader seed.
    fn zero_seeded() -> RsState {
        seeded(&[0; EBUFSIZE])
    }

    /// The bytes handed out before `rs_have`: all zero once given (none left to backtrack).
    fn consumed_are_wiped(rs: &RsState) -> bool {
        rs.rs_buf[..RSBUFSZ - rs.rs_have].iter().all(|&b| b == 0)
    }

    #[test]
    fn a_seed_keys_chacha20_as_the_vectors_say() {
        // (seed: key then IV, bytes 40..64 of block 0): what the first rekey leaves to hand
        // out. The draft-agl vectors' TC1 and TC2 (the zero key, the key ending in 01, a zero
        // IV) and a sequential seed, from an independent ChaCha20 checked against RFC 8439
        // section 2.3.2's block.
        let mut tc2 = [0u8; EBUFSIZE];
        tc2[KEYSZ - 1] = 1;
        let seq: [u8; EBUFSIZE] = core::array::from_fn(|i| i as u8);
        let table: [([u8; EBUFSIZE], &str); 3] = [
            (
                [0; EBUFSIZE],
                "7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586",
            ),
            (tc2, "a5d1e7e20d42af2c53d792b1c43fea817e9ad275ae546963"),
            (seq, "41db6578c3e82a9349a2c3fced9d2315d68779ddf9373784"),
        ];
        for (seed, want) in table {
            let mut rs = seeded(&seed);
            rs._rs_rekey(None);
            let mut out = [0u8; 24];
            rs.rs_fill(&mut out);
            assert_eq!(out[..], hex(want)[..], "seed {seed:02x?}");
            // The first word the generator hands out after that rekey, in memory order.
            let mut rs = seeded(&seed);
            rs._rs_rekey(None);
            let w = hexn::<4>(&want[..8]);
            assert_eq!(_rs_random_u32(&mut rs), u32::from_ne_bytes(w));
        }
    }

    #[test]
    fn rekey_takes_the_next_key_from_the_keystream() {
        let mut rs = zero_seeded();
        rs._rs_rekey(None);

        // The first 40 bytes of the keystream became the key and the IV, and were wiped.
        let mut want = ChachaCtx::default();
        _rs_init(
            &mut want,
            seed_of(&{
                let mut b = [0u8; RSBUFSZ];
                b[..64].copy_from_slice(&ZERO_KEYSTREAM);
                b
            }),
        );
        assert_eq!(rs.rs.input, want.input);
        assert!(rs.rs_buf[..EBUFSIZE].iter().all(|&b| b == 0));
        assert_eq!(rs.rs_have, RSBUFSZ - EBUFSIZE);

        // What is handed out next is the keystream after them, wiped as it goes.
        let mut out = [0u8; 24];
        rs.rs_fill(&mut out);
        assert_eq!(out, ZERO_KEYSTREAM[EBUFSIZE..]);
        assert_eq!(rs.rs_have, RSBUFSZ - EBUFSIZE - 24);
        assert!(consumed_are_wiped(&rs));
    }

    #[test]
    fn rekey_leaves_no_byte_of_the_old_key() {
        let mut rs = seeded(&[0x5a; EBUFSIZE]);
        let old = rs.rs.input;
        rs._rs_rekey(None);
        // No key or IV word of the old state survives (the constants stay "expand 32-byte k").
        for (i, w) in old[4..].iter().enumerate() {
            if !(8..10).contains(&i) {
                assert!(!rs.rs.input[4..].contains(w), "old word {i} {w:#x} kept");
            }
        }
        // The next key's bytes are gone from the buffer.
        assert!(rs.rs_buf[..EBUFSIZE].iter().all(|&b| b == 0));
    }

    #[test]
    fn fill_rekeys_when_the_buffer_runs_dry() {
        let mut rs = zero_seeded();
        rs._rs_rekey(None);
        let mut big = [0u8; RSBUFSZ];
        rs.rs_fill(&mut big);
        // 984 buffered bytes, a rekey, then 40 more from the next buffer.
        assert_eq!(rs.rs_have, RSBUFSZ - EBUFSIZE - EBUFSIZE);
        assert_eq!(big[..24], ZERO_KEYSTREAM[EBUFSIZE..]);
        assert!(consumed_are_wiped(&rs));
    }

    #[test]
    fn consumed_keystream_is_wiped_after_every_draw() {
        let mut rs = zero_seeded();
        for n in [1usize, 3, 4, 64, 500, 1000, 2049] {
            let mut buf = alloc::vec![0u8; n];
            _rs_random_buf(&mut rs, &mut buf);
            assert!(consumed_are_wiped(&rs), "after {n} bytes");
            let _ = _rs_random_u32(&mut rs);
            assert!(consumed_are_wiped(&rs), "after a word");
        }
    }

    #[test]
    fn seed_mixes_the_data_into_the_next_key() {
        let mut a = zero_seeded();
        let mut b = zero_seeded();
        a._rs_seed(&[0u8; EBUFSIZE]);
        b._rs_seed(&[1u8; EBUFSIZE]);
        assert_ne!(a.rs.input, b.rs.input);
        assert_eq!(a.rs_have, 0);
        assert_eq!(a.rs_count, 1_600_000);
        assert!(a.rs_buf.iter().all(|&x| x == 0));

        // With zero data, the seed is the plain rekey; only the first EBUFSIZE bytes count.
        let mut c = zero_seeded();
        c._rs_rekey(None);
        assert_eq!(a.rs.input, c.rs.input);
        let mut d = zero_seeded();
        let mut long = [0u8; EBUFSIZE + 8];
        long[EBUFSIZE..].fill(0xff);
        d._rs_seed(&long);
        assert_eq!(d.rs.input, c.rs.input);
    }

    #[test]
    fn random_u32_takes_native_order_words_and_counts_them() {
        let mut rs = zero_seeded();
        rs._rs_rekey(None);
        let w = _rs_random_u32(&mut rs);
        let k = &ZERO_KEYSTREAM[EBUFSIZE..EBUFSIZE + 4];
        assert_eq!(w, u32::from_ne_bytes([k[0], k[1], k[2], k[3]]));
        assert_eq!(rs.rs_count, usize::MAX - 4);
    }

    #[test]
    fn the_first_use_takes_the_boot_seed() {
        // The host's loader seed is all zero (hal::mem::randomdata, no section).
        let pool = Box::new(EntropyPool::new());
        pool.add_entropy_words([0xdead_beef; 16]);
        let mut rs = RsState::new();
        boot_seed(&mut rs, &pool);
        assert!((0..POOLWORDS).all(|i| pool.word(i) == 0));
        assert_eq!(rs.rs.input, zero_seeded().rs.input);
        assert_eq!(rs.rs_count, 1 << 30);
        assert!(rs.rs_initialized);
    }

    #[test]
    fn pool_mixing_follows_the_twisted_gfsr() {
        let pool = Box::new(EntropyPool::new());
        // From an all-zero pool: the first word goes to the last slot, unrotated, and only
        // the twist touches it; the rotation moves on by 7.
        pool.add_entropy_words([1]);
        assert_eq!(pool.word(POOLWORDS - 1), TWIST_TABLE[1], "1 >> 3 is 0");
        assert_eq!(pool.input_rotate.load(Ordering::Relaxed), 7);
        assert_eq!(pool.add_ptr.load(Ordering::Relaxed), POOLMASK);

        // The second word is rotated by 7 and XORed with the taps, slot POOLWORDS - 1 among
        // them (i + 1).
        pool.add_entropy_words([0x8000_0001]);
        let i = POOLWORDS - 2;
        let w = 0x8000_0001u32.rotate_left(7) ^ pool.word(POOLWORDS - 1);
        assert_eq!(pool.word(i), (w >> 3) ^ TWIST_TABLE[(w & 7) as usize]);
        assert_eq!(pool.input_rotate.load(Ordering::Relaxed), 14);
    }

    #[test]
    fn pool_start_adds_the_extra_rotation() {
        let pool = Box::new(EntropyPool::new());
        pool.add_entropy_words(core::iter::repeat_n(0u32, POOLWORDS - 1));
        // POOLWORDS - 1 words: the pointer is at 1, the rotation moved 7 each time.
        assert_eq!(pool.add_ptr.load(Ordering::Relaxed), 1);
        let r = ((POOLWORDS - 1) * 7 % 32) as u8;
        assert_eq!(pool.input_rotate.load(Ordering::Relaxed), r);
        // The word at slot 0 adds 14.
        pool.add_entropy_words([0]);
        assert_eq!(pool.add_ptr.load(Ordering::Relaxed), 0);
        assert_eq!(pool.input_rotate.load(Ordering::Relaxed), (r + 14) & 31);
    }

    #[test]
    fn samples_land_in_the_input_ring() {
        // What viornd(4)'s interrupt does with the device's words: one sample each, added into
        // the slot the producer count names, its time beside it.
        let ring = Box::new(Ring::new());
        for (k, word) in [0x1234_5678u32, 0x9abc_def0, 0x0bad_cafe]
            .into_iter()
            .enumerate()
        {
            assert_eq!(ring.add_event_data(word, 7), k as u32);
            assert_eq!(ring.slot(k as u32), [7, word]);
        }
        // The ring wraps at QEVLEN: slot 0 sums its samples.
        for _ in 3..QEVLEN {
            ring.add_event_data(0, 0);
        }
        assert_eq!(ring.add_event_data(1, 1), 0);
        assert_eq!(ring.slot(0), [8, 0x1234_5679]);
        assert_eq!(ring.slot(QEVLEN), ring.slot(0));
    }

    #[test]
    fn dequeue_reaches_the_pool_and_moves_the_consumer() {
        let ring = Box::new(Ring::new());
        let pool = Box::new(EntropyPool::new());
        ring.add_event_data(0x5eed_0001, 3);
        pool.dequeue_from(&ring);
        assert_eq!(ring.cons.load(Ordering::Relaxed), QEVCONSUME);
        assert!((0..POOLWORDS).any(|i| pool.word(i) != 0));
        // Two passes of QEVCONSUME slots, two words each.
        assert_eq!(
            pool.add_ptr.load(Ordering::Relaxed),
            (POOLWORDS as u32).wrapping_sub(4 * QEVCONSUME) & POOLMASK
        );
    }

    #[test]
    fn extraction_changes_the_pool_and_wipes_its_copy() {
        let ring = Box::new(Ring::new());
        let pool = Box::new(EntropyPool::new());
        let copy = Box::new([const { AtomicU32::new(0) }; POOLWORDS]);
        pool.add_entropy_words([1, 2, 3]);
        let mut a = [0u8; EBUFSIZE];
        let mut b = [0u8; EBUFSIZE];
        pool.extract(&ring, &copy, &mut a);
        assert!(copy.iter().all(|w| w.load(Ordering::Relaxed) == 0));
        pool.extract(&ring, &copy, &mut b);
        assert_ne!(a, b);
        assert_eq!(ring.prod.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn wiped_zeroes_its_backing_on_drop() {
        /// Fills a wiped buffer, then leaves early through `?`.
        fn early(backing: &mut [u8; 8]) -> Result<(), Errno> {
            let mut w = Wiped(backing);
            w.fill(9);
            Err(Errno::EFAULT)?;
            Ok(())
        }

        let mut backing = [0xa5u8; 16];
        {
            let mut w = Wiped(&mut backing);
            w[3] = 7;
            assert_eq!(w.len(), 16);
        }
        assert_eq!(backing, [0; 16]);
        // An early return still runs it.
        let mut b = [1u8; 8];
        assert_eq!(early(&mut b), Err(Errno::EFAULT));
        assert_eq!(b, [0; 8]);
    }

    #[test]
    fn generator_moves_and_fills() {
        testutil::install();
        let a = arc4random();
        let b = arc4random();
        let c = arc4random();
        assert!(a != b || b != c);
        let mut buf = [0u8; 13];
        arc4random_buf(&mut buf);
        assert!(buf.iter().any(|&x| x != 0));
        let mut via = [0u8; 13];
        hal::random::Random::random_buf(&RANDOM, &mut via);
        assert_ne!(via, buf);
    }

    #[test]
    fn uniform_stays_below_the_bound() {
        testutil::install();
        assert_eq!(arc4random_uniform(0), 0);
        assert_eq!(arc4random_uniform(1), 0);
        for bound in [2u32, 3, 7, 16, 1 << 31, 1000, 0x8000_0001, u32::MAX] {
            for _ in 0..200 {
                assert!(arc4random_uniform(bound) < bound);
            }
        }
    }

    #[test]
    fn uniform_threshold_is_two_to_the_32_mod_bound() {
        for x in [2u32, 3, 7, 10, 16, 1 << 31, 1000, 0x8000_0001, u32::MAX] {
            assert_eq!(u64::from(x.wrapping_neg() % x), (1u64 << 32) % u64::from(x));
        }
    }

    #[test]
    fn contexts_stream_on_their_own() {
        testutil::install();
        let (mut sa, mut sb) = (None, None);
        let (mut x, mut y) = ([0u8; 64], [0u8; 64]);
        arc4random_ctx_buf(arc4random_ctx_new(&mut sa), &mut x);
        arc4random_ctx_buf(arc4random_ctx_new(&mut sb), &mut y);
        assert_ne!(x, y);
        // The stream goes on: the next block differs from the first.
        let mut z = [0u8; 64];
        if let Some(a) = sa.as_mut() {
            arc4random_ctx_buf(a, &mut z);
        }
        assert_ne!(x, z);
        arc4random_ctx_free(&mut sa);
        arc4random_ctx_free(&mut sb);
    }

    #[test]
    fn contexts_are_keyed_and_freed_in_their_slot() {
        testutil::install();
        let mut slot = None;
        // The reference handed back is the slot's own context: it was keyed there, not
        // built elsewhere and moved in (the key words are not all zero any more).
        let at = core::ptr::from_ref(arc4random_ctx_new(&mut slot));
        let held = slot.as_ref().map(core::ptr::from_ref);
        assert_eq!(held, Some(at));
        assert!(slot.as_ref().is_some_and(|c| c.0.input[4..12] != [0; 8]));
        // A second key in the same slot replaces the first (wiped by its `Drop` in place).
        let first = slot.as_ref().map(|c| c.0.input);
        arc4random_ctx_new(&mut slot);
        assert_ne!(slot.as_ref().map(|c| c.0.input), first);
        // Freed: the slot is empty; what it held was wiped where it lay (`ChachaCtx`'s `Drop`,
        // `zeroize_clears_the_state` in `crypto::chacha_private`).
        arc4random_ctx_free(&mut slot);
        assert!(slot.is_none());
    }

    /// A uio of `room` bytes: reads collect what moves, writes hand out `src`.
    struct Io {
        room: usize,
        src: Vec<u8>,
        got: Vec<u8>,
        write: bool,
    }

    impl UioMove for Io {
        fn resid(&self) -> usize {
            self.room
        }

        fn uiomove(&mut self, buf: &mut [u8]) -> Result<(), Errno> {
            let n = buf.len().min(self.room);
            if self.write {
                let done = self.src.len() - self.room;
                buf[..n].copy_from_slice(&self.src[done..done + n]);
            } else {
                self.got.extend_from_slice(&buf[..n]);
            }
            self.room -= n;
            Ok(())
        }

        fn nonblock(&self) -> bool {
            false
        }

        fn is_write(&self) -> bool {
            self.write
        }

        fn set_resid(&mut self, resid: usize) {
            self.room = resid;
        }
    }

    #[test]
    fn reads_on_both_sides_of_the_main_limit() {
        testutil::install();
        for len in [
            0usize,
            1,
            RND_MAIN_MAX_BYTES,
            RND_MAIN_MAX_BYTES + 1,
            POOLBYTES + 5,
        ] {
            let out = malloc_out(M_TEMP);
            let mut io = Io {
                room: len,
                src: Vec::new(),
                got: Vec::new(),
                write: false,
            };
            let mut pauses = 0;
            assert_eq!(read_into(&mut io, || pauses += 1), Ok(()));
            assert_eq!(io.got.len(), len);
            assert_eq!(io.room, 0);
            // A yield between two chunks, none after the last.
            assert_eq!(pauses, len.div_ceil(POOLBYTES).saturating_sub(1));
            if len >= 16 {
                assert!(io.got.iter().any(|&b| b != 0));
            }
            assert_eq!(malloc_out(M_TEMP), out, "the buffer freed ({len})");
        }
    }

    #[test]
    fn a_write_pads_its_last_word_with_zeros() {
        testutil::install();
        let data: Vec<u8> = (1..=7u8).collect();
        let pool = Box::new(EntropyPool::new());
        let mut io = Io {
            room: data.len(),
            src: data,
            got: Vec::new(),
            write: true,
        };
        let out = malloc_out(M_TEMP);
        assert_eq!(write_into(&mut io, &pool, || {}), Ok(()));
        assert_eq!(io.room, 0);
        assert_eq!(malloc_out(M_TEMP), out);
        // The same as the two words 01020304 and 05060700 in memory order.
        let want = Box::new(EntropyPool::new());
        want.add_entropy_words([
            u32::from_ne_bytes([1, 2, 3, 4]),
            u32::from_ne_bytes([5, 6, 7, 0]),
        ]);
        assert!((0..POOLWORDS).all(|i| pool.word(i) == want.word(i)));
        // Nothing to write: nothing mixed.
        let mut empty = Io {
            room: 0,
            src: Vec::new(),
            got: Vec::new(),
            write: true,
        };
        assert_eq!(write_into(&mut empty, &pool, || {}), Ok(()));
        assert!((0..POOLWORDS).all(|i| pool.word(i) == want.word(i)));
    }

    #[test]
    fn ioctl_accepts_fioasync_alone() {
        let dev = 0;
        assert_eq!(randomioctl(dev, FIOASYNC, &mut [0; 4], 0), Ok(()));
        assert_eq!(
            randomioctl(dev, FIONBIO, &mut [0; 4], 0),
            Err(Errno::ENOTTY)
        );
        assert_eq!(randomioctl(dev, 0, &mut [], 0), Err(Errno::ENOTTY));
    }

    #[test]
    fn getentropy_bounds_and_copies_out() {
        testutil::install();
        let at = USER_BASE + 0x3_f000;
        assert_eq!(sys_getentropy(at, GETENTROPY_MAX), Ok(()));
        let got = user_bytes(at, GETENTROPY_MAX).unwrap();
        assert!(got.iter().any(|&b| b != 0));
        assert_eq!(sys_getentropy(at, GETENTROPY_MAX + 1), Err(Errno::EINVAL));
        assert_eq!(sys_getentropy(at, 0), Ok(()));
        // A copyout that faults returns its error (the buffer is wiped as it drops: the
        // `Wiped` test above).
        assert_eq!(sys_getentropy(0, 16), Err(Errno::EFAULT));
    }

    #[test]
    fn filters_report_what_can_move() {
        let kn = Knote::<Kg>::detached();
        assert!(filt_randomread(&kn, 0));
        assert_eq!(kn.kn_data().get(), RND_MAIN_MAX_BYTES as i64);
        assert!(filt_randomwrite(&kn, 0));
        assert_eq!(kn.kn_data().get(), POOLBYTES as i64);
        assert!(<RandomRead as Filter<Kg>>::event(&kn, 0));
        assert_eq!(kn.kn_data().get(), RND_MAIN_MAX_BYTES as i64);
    }

    #[test]
    fn kqfilter_takes_read_and_write_alone() {
        let kn = Knote::<Kg>::detached();
        kn.kn_filter().set(EVFILT_READ);
        assert_eq!(randomkqfilter(0, &kn), Ok(()));
        kn.kn_filter().set(EVFILT_WRITE);
        assert_eq!(randomkqfilter(0, &kn), Ok(()));
        kn.kn_filter().set(EVFILT_TIMER);
        assert_eq!(randomkqfilter(0, &kn), Err(Errno::EINVAL));
    }
}
/* </TESTS> */

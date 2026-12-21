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
/* </LICENSES> */

/* <CODE> */
//! Host microbenchmarks of WireGuard's transport data path (decision 43; U16, N8.0c): what
//! `noise_remote_encrypt` and `noise_remote_decrypt` cost a packet, the calls `wg_encap` and
//! `wg_decap` make per packet (`sys/bsd/net/if_wg.rs:2412`, `:2488`), over bsd's Noise and
//! ChaCha20-Poly1305 on host memory and the kernel crate's doubles. Never part of a kernel
//! image; it measures and changes nothing. These rows are N8's "before": the lane that moves
//! wg(4) out of `bsd` deletes this file and writes the same op names over the kernel's shape
//! in `sys/kernel/benches/`.
//!
//! `cargo bench -p bsd --bench legacy_wg` (release: the `bench` profile) or with
//! `--profile dev`. Arguments: `list`; the names of the benches to run (all by default).
//!
//! The world: two peers in memory, Alice (the initiator) and Bob (the responder), each a
//! `NoiseLocal` with fixed private keys and a `NoiseRemote` for the other, sharing a fixed
//! pre-shared key, as `WGTEST`'s `noise_handshake_test` sets them up; the handshake is run
//! through the four messages in memory (`noise_create_initiation`, `_consume_initiation`,
//! `_create_response`, `_consume_response`), no socket, then `noise_remote_begin_session` on
//! both sides and one packet from Alice to Bob, which confirms Bob's key pair. The uptime is
//! wound past `REJECT_INTERVAL` first (the flood check of a fresh boot), and not again: the
//! key pair stays younger than `REKEY_AFTER_TIME` for the run.
//!
//! What an op is, and its cost against the C:
//! - `wg.encap`: `noise_remote_encrypt(alice, ..)` of one 1,400-byte packet padded to 1,408
//!   bytes as `wg_encap` pads it (a multiple of 16), in place with its 16-byte tag: the key
//!   pair's mutex, the checks of its age and counters, the send counter's increment,
//!   ChaCha20-Poly1305 and the key's copy wiped. The buffer is encrypted again at each op (its
//!   bytes do not change the cost). The C (`wg_noise.c`, `noise_remote_encrypt`): the same
//!   steps but the key's copy, no allocation: the C hands the key pair's own `kp_send` to the
//!   transform (`wg_noise.c:586-587`), while `bsd` copies it out of its cell and wipes the
//!   copy with `explicit_bzero` (`sys/bsd/net/wg_noise.rs`, `noise_remote_encrypt`; the same
//!   for `kp_recv` in `noise_remote_decrypt`). A kernel version without that copy is faster
//!   for a reason that is not N8's redesign, and the close reads the two rows with it in
//!   mind.
//! - `wg.decap`: `noise_remote_decrypt(bob, ..)` of one of those packets: the key pair found
//!   by index under its mutex, ChaCha20-Poly1305's decryption and tag check, the replay
//!   counter (`noise_counter_recv`). The counter is never reset: before each repetition's
//!   timed loop, as many packets as it has ops are encrypted by Alice, so the nonce advances
//!   by one per op, as on a live tunnel; the copy of a packet into the buffer `wg_decap`
//!   decrypts in place is inside the timed loop.

#![forbid(unsafe_code)]

use std::boxed::Box;
use std::cell::Cell;
use std::hint::black_box;
use std::ptr;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use std::vec::Vec;

use bsd::kern::kern_malloc::kmeminit;
use bsd::kern::kern_tc::{getnanouptime, nanouptime, tc_ticktock};
use bsd::kern::vm_bsd::{uvm_page_init, uvm_page_physload};
use bsd::machine::Machine;
use bsd::machine::cons::consinit;
use bsd::machine::pmap::Pmap;
use bsd::net::wg_noise::{
    NOISE_AUTHTAG_LEN, NOISE_PUBLIC_KEY_LEN, NOISE_SYMMETRIC_KEY_LEN, NOISE_TIMESTAMP_LEN,
    NoiseLocal, NoiseRemote, NoiseUpcall, REJECT_INTERVAL, noise_consume_initiation,
    noise_consume_response, noise_create_initiation, noise_create_response, noise_local_init,
    noise_local_keys, noise_local_lock_identity, noise_local_set_private,
    noise_local_unlock_identity, noise_remote_begin_session, noise_remote_decrypt,
    noise_remote_encrypt, noise_remote_init, noise_remote_set_psk,
};
use bsd::sys::param::{PAGE_MASK, PAGE_SIZE};
use bsd::sys::systm::PHYSMEM;
use bsd::sys::types::Vaddr;
use hal::vm::param::atop;
use hal::vm::uvmexp::UVMEXP;
use sysdefs::base::errno::Errno;

/// Ops per measurement (each about a microsecond or more), and the packets encrypted ahead
/// of each repetition of `wg.decap`.
const OPS: usize = 50_000;

/// Repetitions per bench.
const REPS: usize = 7;

/// The host memory loaded as the physical memory.
const BLOCK_BYTES: usize = 32 << 20;

/// The packet's length before padding, and after (`wg_encap` pads to a multiple of 16).
const PKT_LEN: usize = 1400;
const PADDED_LEN: usize = PKT_LEN.next_multiple_of(16);

thread_local! {
    /// Bob's remote for Alice, which Bob's local hands back when Alice's initiation names
    /// her public key (`u_remote_get`).
    static BOB_REMOTE: Cell<Option<&'static NoiseRemote>> = const { Cell::new(None) };
}

/// ns per op of `REPS` repetitions of `f` (which returns the time of `ops` ops): min, median,
/// max.
fn measure(ops: usize, mut f: impl FnMut() -> Duration) -> (f64, f64, f64) {
    black_box(f());
    let mut v: Vec<f64> = (0..REPS)
        .map(|_| f().as_nanos() as f64 / ops as f64)
        .collect();
    v.sort_by(f64::total_cmp);
    (v[0], v[v.len() / 2], v[v.len() - 1])
}

/// Stops the run with `why`.
fn fail(why: &str) -> ! {
    eprintln!("legacy_wg: {why}");
    std::process::exit(1);
}

/// A block of host memory as the physical memory, the page system and `kmeminit`, as bsd's
/// host tests bring them up (`setup_real_memory`), once for the process.
fn host_memory() {
    kernel::testutil::install();
    UVMEXP.pagesize.store(PAGE_SIZE as i32, Ordering::Relaxed);
    kernel::vm::page::uvm_setpagesize();
    let block: &'static mut [u8] = std::vec![0u8; BLOCK_BYTES + PAGE_SIZE].leak();
    let base = (block.as_ptr() as usize + PAGE_MASK) & !PAGE_MASK;
    let (start, end) = (atop(base), atop(base + BLOCK_BYTES));
    uvm_page_physload(start, end, start, end, 0);
    PHYSMEM.store(end - start, Ordering::Relaxed);
    let (mut s, mut e) = (Vaddr::new(0), Vaddr::new(0));
    uvm_page_init(&mut s, &mut e);
    <Machine as Pmap>::pmap_bootstrap_lazy();
    kmeminit();
    consinit();
}

/// The uptime wound past twice `REJECT_INTERVAL` (the timecounter of the host advances one
/// microsecond per read, the timehands at each `tc_ticktock`), so a first initiation is not
/// taken for a flood.
fn uptime_past_reject_interval() {
    let until = 2 * REJECT_INTERVAL;
    for _ in 0..100_000 {
        let now = getnanouptime();
        if now.tv_sec > 0 || now.tv_nsec >= until {
            return;
        }
        for _ in 0..1000 {
            black_box(nanouptime());
        }
        tc_ticktock();
    }
    fail("the uptime does not advance");
}

/// `u_remote_get`: Bob's remote for Alice (only Bob's local consumes an initiation here).
fn remote_get(
    _arg: *mut core::ffi::c_void,
    _public: &[u8; NOISE_PUBLIC_KEY_LEN],
) -> Option<&'static NoiseRemote> {
    BOB_REMOTE.get()
}

/// `u_index_set`: every session index is 5, as `WGTEST`'s.
fn index_set(_arg: *mut core::ffi::c_void, _r: &'static NoiseRemote) -> u32 {
    5
}

/// `u_index_drop`.
fn index_drop(_arg: *mut core::ffi::c_void, _idx: u32) {}

/// A local with the private key `private`.
fn local(private: u8, upcall: &NoiseUpcall) -> &'static NoiseLocal {
    let l: &'static NoiseLocal = Box::leak(Box::new(NoiseLocal::new()));
    noise_local_init(l, upcall);
    noise_local_lock_identity(l);
    let r = noise_local_set_private(l, &[private; NOISE_PUBLIC_KEY_LEN]);
    noise_local_unlock_identity(l);
    if let Err(e) = r {
        fail(&std::format!("noise_local_set_private: {e:?}"));
    }
    l
}

/// The public key of `l`.
fn public(l: &NoiseLocal) -> [u8; NOISE_PUBLIC_KEY_LEN] {
    let mut k = [0u8; NOISE_PUBLIC_KEY_LEN];
    if let Err(e) = noise_local_keys(l, Some(&mut k), None) {
        fail(&std::format!("noise_local_keys: {e:?}"));
    }
    k
}

/// Alice's remote (for Bob) and Bob's remote (for Alice), their handshake done and both key
/// pairs confirmed (the module's doc).
fn peers() -> (&'static NoiseRemote, &'static NoiseRemote) {
    let upcall = NoiseUpcall {
        u_arg: ptr::null_mut(),
        u_remote_get: remote_get,
        u_index_set: index_set,
        u_index_drop: index_drop,
    };
    let (al, bl) = (local(0x41, &upcall), local(0x42, &upcall));
    let ar: &'static NoiseRemote = Box::leak(Box::new(NoiseRemote::new()));
    let br: &'static NoiseRemote = Box::leak(Box::new(NoiseRemote::new()));
    noise_remote_init(ar, &public(bl), al);
    noise_remote_init(br, &public(al), bl);
    BOB_REMOTE.set(Some(br));
    let psk = [0x50u8; NOISE_SYMMETRIC_KEY_LEN];
    for r in [ar, br] {
        if let Err(e) = noise_remote_set_psk(r, &psk) {
            fail(&std::format!("noise_remote_set_psk: {e:?}"));
        }
    }

    let mut s_idx = 0u32;
    let mut ue = [0u8; NOISE_PUBLIC_KEY_LEN];
    let mut es = [0u8; NOISE_PUBLIC_KEY_LEN + NOISE_AUTHTAG_LEN];
    let mut ets = [0u8; NOISE_TIMESTAMP_LEN + NOISE_AUTHTAG_LEN];
    let step = |what: &str, r: Result<(), Errno>| {
        if let Err(e) = r {
            fail(&std::format!("{what}: {e:?}"));
        }
    };
    step(
        "noise_create_initiation",
        noise_create_initiation(ar, &mut s_idx, &mut ue, &mut es, &mut ets),
    );
    match noise_consume_initiation(bl, s_idx, &ue, &es, &ets) {
        Ok(r) if ptr::eq(r, br) => {}
        Ok(_) => fail("noise_consume_initiation: another remote"),
        Err(e) => fail(&std::format!("noise_consume_initiation: {e:?}")),
    }
    let (mut rs_idx, mut rr_idx) = (0u32, 0u32);
    let mut rue = [0u8; NOISE_PUBLIC_KEY_LEN];
    let mut en = [0u8; NOISE_AUTHTAG_LEN];
    step(
        "noise_create_response",
        noise_create_response(br, &mut rs_idx, &mut rr_idx, &mut rue, &mut en),
    );
    step(
        "noise_consume_response",
        noise_consume_response(ar, rs_idx, rr_idx, &rue, &en),
    );
    step("noise_remote_begin_session", noise_remote_begin_session(ar));
    step("noise_remote_begin_session", noise_remote_begin_session(br));

    // Alice's first packet confirms Bob's next key pair (ECONNRESET: it became current).
    let mut buf = std::vec![0u8; PADDED_LEN + NOISE_AUTHTAG_LEN];
    let (mut idx, mut nonce) = (0u32, 0u64);
    step(
        "noise_remote_encrypt",
        noise_remote_encrypt(ar, &mut idx, &mut nonce, &mut buf, PADDED_LEN),
    );
    if noise_remote_decrypt(br, idx, nonce, &mut buf) != Err(Errno::ECONNRESET) {
        fail("the first packet did not confirm Bob's key pair");
    }
    (ar, br)
}

fn main() {
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| a != "--bench")
        .collect();
    let names = ["wg.encap", "wg.decap"];
    if args.first().map(String::as_str) == Some("list") {
        for n in names {
            println!("{n}");
        }
        return;
    }
    let wanted = |n: &str| args.is_empty() || args.iter().any(|a| a == n);

    host_memory();
    uptime_past_reject_interval();
    let (alice, bob) = peers();

    println!("# bench min median max ns/op, spread (max-min)/median, reps {REPS}");
    let report = |name: &str, (min, med, max): (f64, f64, f64)| {
        println!(
            "{:<30} {:>12.1} {:>12.1} {:>12.1} {:>6.1}%",
            name,
            min,
            med,
            max,
            (max - min) / med * 100.0
        );
    };

    if wanted(names[0]) {
        let mut buf = std::vec![0u8; PADDED_LEN + NOISE_AUTHTAG_LEN];
        for (i, b) in buf[..PKT_LEN].iter_mut().enumerate() {
            *b = i as u8;
        }
        let (mut idx, mut nonce) = (0u32, 0u64);
        let mut failed = 0usize;
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                failed += usize::from(
                    noise_remote_encrypt(
                        alice,
                        &mut idx,
                        &mut nonce,
                        black_box(&mut buf),
                        PADDED_LEN,
                    )
                    .is_err(),
                );
            }
            t.elapsed()
        });
        if failed != 0 {
            fail(&std::format!("{failed} encryptions failed"));
        }
        report(names[0], r);
    }

    if wanted(names[1]) {
        let mut sealed: Vec<(u32, u64, Vec<u8>)> = (0..OPS)
            .map(|_| (0, 0, std::vec![0u8; PADDED_LEN + NOISE_AUTHTAG_LEN]))
            .collect();
        let mut buf = std::vec![0u8; PADDED_LEN + NOISE_AUTHTAG_LEN];
        let mut failed = 0usize;
        let r = measure(OPS, || {
            for (idx, nonce, b) in &mut sealed {
                for (i, x) in b[..PKT_LEN].iter_mut().enumerate() {
                    *x = i as u8;
                }
                if noise_remote_encrypt(alice, idx, nonce, b, PADDED_LEN).is_err() {
                    fail("an encryption failed while preparing wg.decap");
                }
            }
            let t = Instant::now();
            for (idx, nonce, b) in &sealed {
                buf.copy_from_slice(b);
                failed += usize::from(
                    noise_remote_decrypt(bob, *idx, *nonce, black_box(&mut buf)).is_err(),
                );
            }
            t.elapsed()
        });
        if failed != 0 {
            fail(&std::format!("{failed} decryptions failed"));
        }
        report(names[1], r);
    }
}
/* </CODE> */

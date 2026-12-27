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

/*
 * Copyright (c) 1995 Christopher G. Demetriou.  All rights reserved.
 * Copyright (c) 1982, 1986, 1989, 1991, 1992, 1993
 *	The Regents of the University of California.  All rights reserved.
 * (c) UNIX System Laboratories, Inc.
 * All or some portions of this file are derived from material licensed
 * to the University of California by American Telephone and Telegraph
 * Co. or Unix System Laboratories, Inc. and are reproduced herein with
 * the permission of UNIX System Laboratories, Inc.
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
 *	@(#)init_main.c	8.9 (Berkeley) 1/21/94
 */
/* </LICENSES> */

/* <CODE> */
//! The boot loader's random data: the seed boot(8) writes into the kernel's
//! `.openbsd.randomdata` section before the kernel runs (`dev/rnd.c`'s `entropy_pool0` and
//! `rs_buf0`, `kern/init_main.c`'s `__guard_local`), and the slice of kernel text `random_start`
//! mixes into the pool (`etext`). The generator itself is the kernel's (`kernel::dev::rnd`);
//! this module is the part of it that is the image's memory.
//!
//! Upstream: sys/dev/rnd.c @ 3ce1f3f79392
//! Upstream: sys/kern/init_main.c @ 3ce1f3f79392
//! LZ: sys/dev/rnd.rs@e8249449d905
//! LZ: sys/kern/init_main.rs@e8249449d905
//!
//! The section is a `PT_OPENBSD_RANDOMIZE` segment of the kernel's ELF image (arm64's
//! `kernel.ld`), which boot(8) fills with random bytes as it loads the image
//! (`loadfile_elf`'s `PT_OPENBSD_RANDOMIZE`: the previous boot's `/etc/random.seed` mixed with
//! the machine's and the firmware's sources). Three statics live there, private to this
//! module: `ENTROPY_POOL0` (2,048 words, the entropy pool's first contents), `RS_BUF0`
//! (1,024 bytes, the generator's first key and IV with the bytes after them) and
//! `GUARD_LOCAL` (`__guard_local`, the stack protector's guard in C, which Rust code never
//! reads; its being zero says no loader filled the segment). The kernel reads the two seeds
//! once, at the generator's first use ([`pool_seed`], [`rs_seed`]), asks [`guard_filled`] at
//! `random_start`, and wipes both seeds there ([`clear_seeds`], the C's `_rs_clearseed`).
//! [`text_sample`] reads the words of the kernel text below `etext` that `random_start` mixes
//! into the pool.
//!
//! The image maps the section read-only (it sits in the read-only data), so the wipe writes
//! through another mapping of the frames, one page at a time: on arm64 the direct map, on amd64,
//! whose direct map has the image's frames read-only too, a temporary read-write mapping of each
//! page, as the C on every machine. Every access to a seed, through either address, is an atomic
//! operation of the static's own width.
//!
//! ## Deviations
//! - `_rs_clearseed` panics ("_rs_clearseed") when a page of the seed has no physical address
//!   or its frame is outside the direct map; the C ignores `pmap_extract`'s answer, which
//!   cannot fail for the kernel image (LZ's deviation, kept).
//! - arm64's wipe writes through the direct map, which maps every frame of the image read-write
//!   for the kernel's run (its backend, see its deviations), where the C maps each page at
//!   a `km_alloc`'d address with `pmap_kenter_pa` and removes it after `explicit_bzero`: the
//!   same bytes are zero after it, without a mapping made and torn down per page. amd64's does
//!   what the C does ([`KernelMapper::clear_seeds`]).
//! - `text_sample` reads the text as bytes and makes each word with `u32::from_ne_bytes`, so
//!   an `etext` that ends off a 4-byte boundary reads the C's words without its misaligned
//!   `u_int32_t *` (OPENBSD_BUGS row 29, LZ's fix, kept). It answers `false`, and
//!   reads nothing, when the machine's pmap has no record of the image (the
//!   host) or the words asked for are not all text.
//! - On the host there is no section: the seeds stay zero unless a test of this module sets
//!   them, the wipe stores through the statics' own addresses and `text_sample` answers
//!   `false`.
//!
//! ## Redesign
//! - LZ's seeds were plain immutable statics in `bsd`'s `dev/rnd.rs` (`[u32; POOLWORDS]`,
//!   `[u8; RSBUFSZ]`), read with `ptr::read_volatile` so the compiler would not fold their
//!   zero initialisers, and `_rs_clearseed` mapped each page at a fresh kernel address
//!   (`km_alloc`, `pmap_kenter_pa`, `pmap_kremove`) to zero it through a `&mut [u8]` made from
//!   a raw pointer: six `unsafe` in `bsd`. `__guard_local` was `init_main.rs`'s static, read
//!   volatile by `random_start`. Here the three are atomics (an atomic holds an `UnsafeCell`,
//!   so the compiler assumes nothing of the bytes the loader wrote: no volatile read is
//!   needed), owned by this module and reached through four safe functions; the wipe views
//!   each page of a seed in the direct map as the same atomics (one `unsafe`, `alias`), and
//!   the text is read through the image record the pmap keeps (one `unsafe`,
//!   `text_sample`). The kernel's `forbid` crate reads and wipes the boot seed without a
//!   bridge.
//! - `etext` left `bsd`'s machine contract: the pmap already records the end of the text
//!   (`KernelImage::text_end`), and `text_sample` takes its bounds from there.

use core::mem::size_of;
use core::sync::atomic::{AtomicI64, AtomicU8, AtomicU32, Ordering};
use core::{ptr, slice};

#[cfg(target_os = "none")]
use crate::assert::hal_panic;
use crate::vm::pmap;
use sysdefs::base::param::PAGE_SIZE;
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
use sysdefs::base::types::Paddr;
#[cfg(target_os = "none")]
use sysdefs::base::types::Vaddr;
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
use {
    crate::vm::pmap::KernelMapper,
    sysdefs::base::types::Vsize,
    sysdefs::vm::mman::{PROT_READ, PROT_WRITE},
};

/// The words of the boot loader's entropy pool seed: `rnd.c`'s `POOLWORDS` (the kernel's
/// generator checks the equality at compile time).
pub const POOL_SEED_WORDS: usize = 2048;
/// The bytes of the generator's boot seed: `rnd.c`'s `RSBUFSZ`.
pub const RS_SEED_BYTES: usize = 1024;

/// `entropy_pool0[]`: the entropy pool's first contents, written by the boot loader.
// SAFETY: a section name places the static and nothing else. `.openbsd.randomdata` is the
// section the kernel's linker script gathers into the `PT_OPENBSD_RANDOMIZE` segment, which
// the boot loader fills with random bytes over exactly the segment's file size: an array of
// `AtomicU32` is valid whatever its bytes hold, and the loader writes before the kernel runs,
// so no Rust access races with it. The static is 4-byte aligned like the C's array.
#[cfg_attr(target_os = "none", unsafe(link_section = ".openbsd.randomdata"))]
static ENTROPY_POOL0: [AtomicU32; POOL_SEED_WORDS] = [const { AtomicU32::new(0) }; POOL_SEED_WORDS];

/// `rs_buf0[]`: the generator's first key and IV and the bytes after them, written by the
/// boot loader.
// SAFETY: as `ENTROPY_POOL0`'s: the section places the static in the segment the loader
// fills before the kernel runs, and any byte is a valid `AtomicU8`.
#[cfg_attr(target_os = "none", unsafe(link_section = ".openbsd.randomdata"))]
static RS_BUF0: [AtomicU8; RS_SEED_BYTES] = [const { AtomicU8::new(0) }; RS_SEED_BYTES];

/// `__guard_local` (`init_main.c`, `!NO_PROPOLICE`): the C's stack protector guard, filled by
/// the boot loader. Rust code has no stack protector; the kernel asks only whether it is zero.
// SAFETY: as `ENTROPY_POOL0`'s: the section places the static in the segment the loader fills
// before the kernel runs, and any eight bytes are a valid `AtomicI64` (the C's `long`).
#[cfg_attr(target_os = "none", unsafe(link_section = ".openbsd.randomdata"))]
// SAFETY: exporting a name is unsound only when it collides with another symbol or a foreign
// user misreads the object. `__guard_local` names no other symbol of the kernel image: its
// one definition moved here from `bsd`'s `kern/init_main.rs` in the same change, and no
// object of the image is compiled with a stack protector that would bring another. Nothing
// foreign reads it (the boot loader fills the segment by its program header, not by symbol).
// The host's test binaries get theirs from the C runtime, hence the kernel target only.
#[cfg_attr(target_os = "none", unsafe(export_name = "__guard_local"))]
static GUARD_LOCAL: AtomicI64 = AtomicI64::new(0);

/// A word of a boot seed: an atomic that [`clear_seeds`] zeroes, viewed in the direct map by
/// `alias`. Implemented for the seeds' two types alone, each valid at any bit pattern.
trait SeedWord: Sync + 'static {
    /// Stores zero (an atomic store, which the compiler does not remove: `explicit_bzero`'s
    /// guarantee).
    fn clear(&self);
}

impl SeedWord for AtomicU32 {
    fn clear(&self) {
        self.store(0, Ordering::Relaxed);
    }
}

impl SeedWord for AtomicU8 {
    fn clear(&self) {
        self.store(0, Ordering::Relaxed);
    }
}

/// The boot loader's entropy pool seed, word by word (`rnd.c`'s first use of the generator,
/// `_rs_stir_if_needed`, copies `entropy_pool0` into the pool).
pub fn pool_seed() -> impl Iterator<Item = u32> {
    ENTROPY_POOL0.iter().map(|w| w.load(Ordering::Relaxed))
}

/// The boot loader's generator seed into `out` (`_rs_stir_if_needed`'s copy of `rs_buf0` into
/// `rs_buf`).
pub fn rs_seed(out: &mut [u8; RS_SEED_BYTES]) {
    for (o, b) in out.iter_mut().zip(&RS_BUF0) {
        *o = b.load(Ordering::Relaxed);
    }
}

/// Whether the boot loader filled the segment: `__guard_local != 0` (`random_start`'s test,
/// whose failure prints "warning: no entropy supplied by boot loader").
pub fn guard_filled() -> bool {
    GUARD_LOCAL.load(Ordering::Relaxed) != 0
}

/// `_rs_clearseed(entropy_pool0)` and `_rs_clearseed(rs_buf0)`: both boot seeds zeroed, once
/// the generator has taken them (`random_start`). `__guard_local` is not wiped, as in C. amd64's
/// is [`KernelMapper::clear_seeds`].
#[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
pub fn clear_seeds() {
    clear(&ENTROPY_POOL0);
    clear(&RS_BUF0);
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
impl KernelMapper {
    /// [`clear_seeds`](self) on amd64, whose direct map has the frames of the kernel's image
    /// read-only: each page of the seeds is mapped read-write at `window`, a page of kernel space
    /// that the token's holder reserved with nothing mapped at it, zeroed there and taken off
    /// again.
    pub fn clear_seeds(&self, window: Vaddr) {
        self.clear_seed(&ENTROPY_POOL0, window);
        self.clear_seed(&RS_BUF0, window);
    }

    /// `_rs_clearseed(p, s)`.
    fn clear_seed<T: SeedWord>(&self, seed: &'static [T], window: Vaddr) {
        crate::assert::kassert!(window.as_usize().is_multiple_of(PAGE_SIZE));
        let mut rest = seed;
        while !rest.is_empty() {
            let (page, tail) = rest.split_at(page_words::<T>(rest.as_ptr().addr()).min(rest.len()));
            rest = tail;
            let at = page.as_ptr().addr();
            let Some(pa) = pmap::kernel().extract(Vaddr::new(at)) else {
                hal_panic(format_args!("_rs_clearseed"));
            };
            self.kenter(window, pa.trunc_page(), PROT_READ | PROT_WRITE);
            let to = ptr::with_exposed_provenance::<T>(window.as_usize() + at % PAGE_SIZE);
            // SAFETY: `page` lies in one page (`page_words`), whose frame is `pa`'s (the kernel
            // pmap's own answer), and that frame is mapped read-write at `window` from the
            // `kenter` above to the `kremove` below, by the token whose holder owns the address
            // (its contract). So `to`, at the same offset, is `page`'s bytes again: a slice of the
            // same element type, length and alignment, of initialised atomics. Every access to
            // the seeds, through either address, is an atomic operation of `T`'s width through a
            // shared reference (`T` is `AtomicU32` or `AtomicU8`, `SeedWord` is implemented for
            // no other, and the statics are this module's), so the two slices only meet in atomic
            // operations. The slice is last used by the loop below, before the mapping goes.
            let view = unsafe { slice::from_raw_parts(to, page.len()) };
            for w in view {
                w.clear();
            }
            self.kremove(window, Vsize::new(PAGE_SIZE));
        }
    }
}

/// Zeroes `seed` a page at a time, each page through its direct-map view (`_rs_clearseed`'s
/// loop over the pages of the seed).
#[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
fn clear<T: SeedWord>(seed: &'static [T]) {
    let mut rest = seed;
    while !rest.is_empty() {
        let n = page_words::<T>(rest.as_ptr().addr()).min(rest.len());
        let (page, tail) = rest.split_at(n);
        for w in alias(page) {
            w.clear();
        }
        rest = tail;
    }
}

/// How many `T`s from `addr` to the end of its page: a whole number, since `addr` is a `T`'s
/// (aligned) address and a `T`'s size divides the page size (`SeedWord`'s two types).
fn page_words<T>(addr: usize) -> usize {
    (PAGE_SIZE - addr % PAGE_SIZE) / size_of::<T>()
}

/// `seed` (inside one page) seen in the direct map: the same frame's bytes at the address the
/// kernel may write. Panics ("_rs_clearseed") when the page has no frame or the frame is not
/// wholly inside the direct map.
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
fn alias<T: SeedWord>(seed: &'static [T]) -> &'static [T] {
    let len = size_of_val(seed);
    let va = seed.as_ptr().addr();
    let Some(pa) = pmap::kernel().extract(Vaddr::new(va)) else {
        hal_panic(format_args!("_rs_clearseed"));
    };
    let at = pmap::direct_map(pa).as_usize();
    let last = len.saturating_sub(1);
    let one_page = va / PAGE_SIZE == (va + last) / PAGE_SIZE;
    let last_mapped =
        |(v, p): (usize, usize)| pmap::direct_unmap(Vaddr::new(v)) == Some(Paddr::new(p));
    let mapped = pmap::direct_unmap(Vaddr::new(at)) == Some(pa)
        && at
            .checked_add(last)
            .zip(pa.as_usize().checked_add(last))
            .is_some_and(last_mapped);
    if !one_page || !mapped || !at.is_multiple_of(align_of::<T>()) {
        hal_panic(format_args!("_rs_clearseed"));
    }
    // SAFETY: `[at, at + len)` is the direct map's view of the frame bytes behind `seed`: the
    // kernel pmap answered `pa` for `seed`'s first byte (`extract`, the image's own
    // translation), `seed` lies inside one page (checked above), so its other bytes follow
    // `pa` in the same frame, and both the first and the last byte of the view map back to
    // `pa` and `pa + len - 1` (`direct_unmap`, checked above), so the whole view is inside the
    // direct map, which the boot glue gave the pmap for the kernel's run (`BootstrapParams`,
    // decision 30's boot contract) and which maps every frame read-write and nothing unmaps.
    // The view has `seed`'s element type, length and alignment (`at` keeps the page offset,
    // checked above), so it holds the same initialised atomics. Soundness of the second view
    // rests on every access to those statics being atomic: `T` is `AtomicU32` or `AtomicU8`
    // (`SeedWord` is implemented for those alone), the statics are private to this module,
    // and every access through either address (here, `pool_seed`, `rs_seed` and `clear`) is
    // an atomic load or store of `T`'s width through a shared reference, never a plain read,
    // write or `&mut`; so the two `&[T]` only ever meet in atomic operations on the same
    // memory, none of which tears or races non-atomically. The statics live as long as the
    // kernel, hence `'static`.
    unsafe { slice::from_raw_parts(ptr::with_exposed_provenance::<T>(at), seed.len()) }
}

/// The host has no section and no second mapping: the seed itself.
#[cfg(not(target_os = "none"))]
fn alias<T: SeedWord>(seed: &'static [T]) -> &'static [T] {
    seed
}

/// The address of the `words` 32-bit words that start `back` bytes below the end of the text,
/// when all of them lie in the text `[start, text_end)`.
fn text_range(start: usize, text_end: usize, back: usize, words: usize) -> Option<usize> {
    let from = text_end.checked_sub(back)?;
    let to = from.checked_add(words.checked_mul(size_of::<u32>())?)?;
    (start <= from && to <= text_end).then_some(from)
}

/// The kernel text's words at `etext - back` into `out` (`random_start`'s
/// `add_entropy_words((u_int32_t *)etext - 32*1024, ..)`, with `back` the bytes below
/// `etext`). `false`, and `out` untouched, when the machine's pmap has no record of the image
/// or the words are not all inside the text.
pub fn text_sample(back: usize, out: &mut [u32]) -> bool {
    let Some((start, text_end)) = pmap::kernel_text() else {
        return false;
    };
    let Some(from) = text_range(start.as_usize(), text_end.as_usize(), back, out.len()) else {
        return false;
    };
    read_text(from, out);
    true
}

/// Copies the text's words at `from` (checked inside the text by `text_sample`) into `out`.
fn read_text(from: usize, out: &mut [u32]) {
    // SAFETY: `[from, from + 4 * out.len())` lies inside the kernel text `[start, text_end)`
    // that the pmap recorded at bootstrap from the linker script's `__text_start` and `_etext`
    // (`text_range`, checked by the caller), which the pmap maps readable for the kernel's run
    // and nothing unmaps; the text is initialised (the loader copied the image's text before
    // the kernel ran) and no code of this kernel writes it (ddb's `db_write_bytes`, the C's one
    // writer, is not ported), so the bytes do not change while the shared slice lives, which
    // ends with this function. The slice is of `u8`, which needs no alignment (an `etext` off
    // a word boundary reads correctly) and is valid at any bit pattern; its length is at most
    // the text's, far below `isize::MAX`.
    let text = unsafe {
        slice::from_raw_parts(ptr::with_exposed_provenance::<u8>(from), size_of_val(out))
    };
    for (w, b) in out.iter_mut().zip(text.as_chunks::<4>().0) {
        *w = u32::from_ne_bytes(*b);
    }
}

/// Stores `pool` and `rs` as the boot seeds and `guard` as `__guard_local`, as a boot loader
/// would (this module's tests; the host has no loader).
#[cfg(test)]
fn test_set_seed(pool: &[u32], rs: &[u8], guard: i64) {
    for (w, v) in ENTROPY_POOL0.iter().zip(pool) {
        w.store(*v, Ordering::Relaxed);
    }
    for (b, v) in RS_BUF0.iter().zip(rs) {
        b.store(*v, Ordering::Relaxed);
    }
    GUARD_LOCAL.store(guard, Ordering::Relaxed);
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::vec::Vec;

    /// The seeds are the process's statics: one test at a time touches them.
    static SEEDS: Mutex<()> = Mutex::new(());

    /// A loader's fill: a different word in every slot.
    fn filled() -> (Vec<u32>, Vec<u8>) {
        let mut x = 0x9e37_79b9_u32;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x
        };
        let pool: Vec<u32> = (0..POOL_SEED_WORDS).map(|_| next()).collect();
        let rs: Vec<u8> = (0..RS_SEED_BYTES).map(|_| next() as u8).collect();
        (pool, rs)
    }

    #[test]
    fn the_seeds_read_back_what_the_loader_wrote() {
        let _held = SEEDS.lock().unwrap();
        let (pool, rs) = filled();
        test_set_seed(&pool, &rs, 0x0123_4567_89ab_cdef);
        assert_eq!(pool_seed().collect::<Vec<_>>(), pool);
        let mut out = [0u8; RS_SEED_BYTES];
        rs_seed(&mut out);
        assert_eq!(&out[..], &rs[..]);
        assert!(guard_filled());
        test_set_seed(&[0; POOL_SEED_WORDS], &[0; RS_SEED_BYTES], 0);
    }

    #[test]
    fn clear_seeds_zeroes_both_seeds_and_keeps_the_guard() {
        let _held = SEEDS.lock().unwrap();
        let (pool, rs) = filled();
        test_set_seed(&pool, &rs, -1);
        clear_seeds();
        assert!(pool_seed().all(|w| w == 0));
        assert_eq!(pool_seed().count(), POOL_SEED_WORDS);
        let mut out = [0xa5u8; RS_SEED_BYTES];
        rs_seed(&mut out);
        assert!(out.iter().all(|&b| b == 0));
        // `_rs_clearseed` never touches `__guard_local`.
        assert!(guard_filled());
        test_set_seed(&[], &[], 0);
        assert!(!guard_filled());
    }

    #[test]
    fn a_seed_is_cleared_page_by_page() {
        // A page's worth from an aligned start, one word before a boundary, one byte before it.
        assert_eq!(page_words::<AtomicU32>(4 * PAGE_SIZE), PAGE_SIZE / 4);
        assert_eq!(page_words::<AtomicU32>(5 * PAGE_SIZE - 4), 1);
        assert_eq!(page_words::<AtomicU8>(5 * PAGE_SIZE - 1), 1);
        assert_eq!(page_words::<AtomicU8>(5 * PAGE_SIZE + 16), PAGE_SIZE - 16);
        // The pool's 8 KB from an address 12 bytes into a page spans three pages.
        let mut at = 7 * PAGE_SIZE + 12;
        let mut left = POOL_SEED_WORDS;
        let mut pages = 0;
        while left > 0 {
            let n = page_words::<AtomicU32>(at).min(left);
            assert_eq!((at + 4 * n - 1) / PAGE_SIZE, at / PAGE_SIZE);
            at += 4 * n;
            left -= n;
            pages += 1;
        }
        assert_eq!(pages, 3);
    }

    #[test]
    fn the_text_sample_stays_inside_the_text() {
        const K: usize = 1024;
        let (start, end) = (0x4000_0000, 0x4040_0123);
        // (back, words, the address read or None)
        let table: &[(usize, usize, Option<usize>)] = &[
            // random_start's: 8 KB from 128 KB below `etext`, off a word boundary.
            (128 * K, 2048, Some(end - 128 * K)),
            (128 * K, 256, Some(end - 128 * K)),
            // Exactly to the end of the text, and one word past it.
            (8, 2, Some(end - 8)),
            (8, 3, None),
            // Below the start of the text.
            (end - start, 1, Some(start)),
            (end - start + 1, 1, None),
            // Past address 0, and a word count whose bytes overflow.
            (end + 1, 1, None),
            (4, usize::MAX / 2, None),
            // No word: the end itself, read nowhere.
            (0, 0, Some(end)),
        ];
        for &(back, words, want) in table {
            assert_eq!(
                text_range(start, end, back, words),
                want,
                "{back:#x} {words}"
            );
        }
    }

    #[test]
    fn the_host_has_no_text_to_sample() {
        let mut out = [7u32; 16];
        assert!(!text_sample(128 * 1024, &mut out));
        assert_eq!(out, [7; 16]);
    }
}
/* </TESTS> */

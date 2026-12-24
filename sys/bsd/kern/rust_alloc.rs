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
//! The Rust global allocator over `malloc(9)`/`free(9)`: a project helper, not OpenBSD code.
//!
//! With it, `alloc::vec::Vec`, `alloc::boxed::Box` and friends work in kernel code: every
//! allocation becomes a `malloc(size, M_TEMP, M_NOWAIT)` in `kern/kern_malloc.rs` (nothing can
//! sleep yet) and every release a `free`. The size handed to `malloc` is raised to the
//! layout's alignment, so the bucket's natural alignment (a power of two, chunks carved
//! end-first out of page-aligned blocks) satisfies it; an alignment above `PAGE_SIZE` cannot be
//! met that way and is refused (the allocation fails, which Rust turns into
//! `handle_alloc_error`). `free` gets the same adjusted size, so `DIAGNOSTIC`'s size checks
//! hold.

use core::alloc::{GlobalAlloc, Layout};
use core::ptr::{self, NonNull};

use crate::kern::kern_malloc::{free, malloc};
use crate::sys::malloc::{M_NOWAIT, M_TEMP, M_ZERO};
use crate::sys::param::PAGE_SIZE;

/// The kernel's `GlobalAlloc`.
pub struct KernelAllocator;

/// What is asked of `malloc` for a layout: the size, raised to the alignment and to one.
fn request_size(layout: Layout) -> usize {
    layout.size().max(layout.align()).max(1)
}

// SAFETY: `malloc` hands out blocks nobody else uses until `free`; the bucket chunks are
// aligned to their power-of-two size and the page blocks to the page, which covers every
// alignment up to `PAGE_SIZE`; larger alignments are refused rather than mis-served.
unsafe impl GlobalAlloc for KernelAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.align() > PAGE_SIZE {
            return ptr::null_mut();
        }
        malloc(request_size(layout), M_TEMP, M_NOWAIT).map_or(ptr::null_mut(), NonNull::as_ptr)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if layout.align() > PAGE_SIZE {
            return ptr::null_mut();
        }
        malloc(request_size(layout), M_TEMP, M_NOWAIT | M_ZERO)
            .map_or(ptr::null_mut(), NonNull::as_ptr)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if let Some(p) = NonNull::new(ptr) {
            free(p, M_TEMP, request_size(layout));
        }
    }
}

/// The kernel's allocator, on bare metal; the host double keeps `std`'s.
#[cfg(target_os = "none")]
#[global_allocator]
static GLOBAL: KernelAllocator = KernelAllocator;
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::hint::black_box;
    use std::time::Instant;
    use std::vec::Vec;
    use std::{assert, assert_eq, println};

    use hal::arch::host::copy::{USER_BASE, user_bytes};

    use super::*;
    use crate::kern::kern_malloc::sysctl_malloc;
    use crate::sys::malloc::KERN_MALLOC_BUCKET;

    /// What the box of `alloc_box_bench` holds: 64 bytes, `malloc.small`'s size.
    type Boxed = [u64; 8];

    /// `kb_calls` of the bucket of `size` bytes (`kern.malloc.bucket`), through the host's user
    /// memory.
    fn bucket_calls(size: usize) -> u64 {
        let mut len = 72usize;
        let name = [KERN_MALLOC_BUCKET, size as i32];
        assert_eq!(sysctl_malloc(&name, USER_BASE, &mut len, 0, 0), Ok(()));
        let b = user_bytes(USER_BASE + 24, 8).expect("copied out");
        u64::from_ne_bytes(b.try_into().expect("eight bytes"))
    }

    /// What `drop(Box::new(value))` does where `KernelAllocator` is the global allocator:
    /// `alloc`, the value written, `dealloc`.
    #[inline(always)]
    fn box_trip(value: Boxed) {
        let layout = Layout::new::<Boxed>();
        // SAFETY: the layout is 64 bytes, not zero-sized. The block is checked for null; it is
        // `malloc`'s, aligned to its 64-byte bucket and this function's alone until the
        // `dealloc`, its last use, which gets the pointer and the layout of its `alloc`.
        unsafe {
            let p = KernelAllocator.alloc(layout).cast::<Boxed>();
            assert!(!p.is_null(), "no memory");
            p.write(black_box(value));
            KernelAllocator.dealloc(black_box(p).cast(), layout);
        }
    }

    /// The row `alloc.box` of `sys/bsd/benches/legacy_mem.rs` (decision 43, N9.0.2), here
    /// because `GlobalAlloc`'s methods are `unsafe fn` and the bench targets hold no `unsafe`:
    /// `cargo test -p bsd [--release] alloc_box_bench -- --ignored --nocapture`.
    #[test]
    #[ignore = "a benchmark, run by name (decision 43)"]
    fn alloc_box_bench() {
        const OPS: usize = 1_000_000;
        const REPS: usize = 7;

        let _g = crate::kern::subr_pool::tests::setup_real_memory();
        box_trip([0; 8]);
        let calls = bucket_calls(size_of::<Boxed>());
        let mut v: Vec<f64> = (0..=REPS)
            .map(|_| {
                let t = Instant::now();
                for i in 0..OPS {
                    box_trip([i as u64; 8]);
                }
                t.elapsed().as_nanos() as f64 / OPS as f64
            })
            .skip(1)
            .collect();
        // Each trip was one malloc(9) of the bucket (`just test-ref` runs other ignored tests
        // beside this one, which may add theirs).
        let ran = bucket_calls(size_of::<Boxed>()) - calls;
        assert!(ran >= (OPS * (REPS + 1)) as u64, "{ran} calls of malloc");
        v.sort_by(f64::total_cmp);
        let (min, med, max) = (v[0], v[REPS / 2], v[REPS - 1]);
        println!("# bench min median max ns/op, spread (max-min)/median, reps {REPS}");
        println!(
            "{:<30} {min:>12.1} {med:>12.1} {max:>12.1} {:>6.1}%",
            "alloc.box",
            (max - min) / med * 100.0
        );
    }
}
/* </TESTS> */

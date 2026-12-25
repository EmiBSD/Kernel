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
//! The kernel's `#[global_allocator]`: `Box`, `Vec` and their kin over `malloc(9)`.
//!
//! The kernel's own memory is [`MBox`](crate::mem::malloc::MBox)'s and its kin's, which name
//! their type and may wait. What the `alloc` crate allocates names neither: it is `M_TEMP`,
//! `M_NOWAIT`, and `M_CANFAIL`, since a length too large for `malloc(9)` is an answer the
//! caller of `try_reserve` can take, and `alloc`'s own panic for who did not ask.
//!
//! ## How a layout becomes a request
//!
//! `malloc(n)` is aligned to the power of two that holds `n`, up to a page ([`Kmem::malloc`]).
//! So a layout asks for its size or its alignment, whichever is larger, and for one byte at
//! least ([`request_size`]); one aligned past a page has no answer here and gets none. `dealloc`
//! computes the same number from the same layout, which is what `free` checks its block with
//! under `diagnostic`. `realloc` is the trait's own: a new block, the bytes, the old one back.
//!
//! LZ: sys/kern/rust_alloc.rs@e8249449d905
//!
//! ## Redesign
//! - `bsd`'s `kern/rust_alloc.rs`, over `malloc`'s addresses, here beside the allocator, so
//!   that `malloc` and `free` are not seen outside `hal::mem`. LZ asked without `M_CANFAIL`: a
//!   `try_reserve` past `MALLOC_MAX` was `panic(9)`.

use core::alloc::{GlobalAlloc, Layout};
use core::ptr::{self, NonNull};

use crate::arch::current::param::PAGE_SIZE;
use crate::mem::kmem::Kmem;
use sysdefs::base::malloc::{M_CANFAIL, M_NOWAIT, M_TEMP, M_ZERO};

/// The `GlobalAlloc` over an allocator: the kernel's, or a test's own.
struct KernelAllocator(&'static Kmem);

/// What is asked of `malloc` for a layout.
const fn request_size(layout: Layout) -> usize {
    let (size, align) = (layout.size(), layout.align());
    // An alignment is never 0.
    if size > align { size } else { align }
}

impl KernelAllocator {
    fn get(&self, layout: Layout, flags: i32) -> *mut u8 {
        if layout.align() > PAGE_SIZE {
            return ptr::null_mut();
        }
        self.0
            .malloc(request_size(layout), M_TEMP, M_NOWAIT | M_CANFAIL | flags)
            .map_or(ptr::null_mut(), NonNull::as_ptr)
    }
}

// SAFETY: `GlobalAlloc`'s contract, method by method. `alloc` answers null or a block of
// `Kmem::malloc` of at least `request_size` bytes, so at least the layout's size, that nobody
// else has until its `free`. Its alignment is that of the power of two that holds
// `request_size`, up to a page: `request_size` is at least the layout's alignment, itself a power
// of two no larger than a page (more is refused), so the block's is a multiple of it.
// `alloc_zeroed` is the same under `M_ZERO`, which zeroes `request_size` bytes. `dealloc` gives
// `free` a block that its caller vows came from this allocator with this layout and is used no
// more: the one handle to a block that `Kmem::free` asks for. `realloc` is the trait's own, over
// these three. None of them unwinds: a failure is null, and what `malloc` and `free` find
// broken is `panic(9)`, which in the kernel does not return.
unsafe impl GlobalAlloc for KernelAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.get(layout, 0)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        self.get(layout, M_ZERO)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if let Some(block) = NonNull::new(ptr) {
            self.0.free(block, M_TEMP, request_size(layout));
        }
    }
}

/// The kernel's allocator. The host's is `std`'s.
#[cfg(target_os = "none")]
#[global_allocator]
static GLOBAL: KernelAllocator = KernelAllocator(&crate::mem::kmem::KMEM);
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::mem::kmem::{KMEMSTATS, MALLOC_MAX};
    use crate::testutil;
    use std::hint::black_box;
    use std::time::Instant;
    use std::vec::Vec;

    fn layout(size: usize, align: usize) -> Layout {
        Layout::from_size_align(size, align).expect("a layout")
    }

    fn inuse(k: &Kmem) -> i64 {
        k.type_info(M_TEMP).expect("a type").ks_inuse
    }

    /// Every alignment to a page with sizes about it: a block aligned as asked, writable to its
    /// end, zero when asked, given back with the size it was asked with (`diagnostic` checks).
    #[test]
    fn every_layout_is_met_and_given_back() {
        let (k, arena) = testutil::kmem(64);
        let a = KernelAllocator(k);
        for align in (0..=12).map(|b| 1usize << b) {
            for size in [0, 1, align - 1, align, align + 1, 3 * align, 9000, 20_000] {
                let l = layout(size, align);
                for zeroed in [false, true] {
                    // SAFETY: the block is checked for null, read only where it was zeroed or
                    // written, within its size, and given back once with its layout.
                    unsafe {
                        let p = if zeroed {
                            a.alloc_zeroed(l)
                        } else {
                            a.alloc(l)
                        };
                        assert!(!p.is_null(), "{l:?}");
                        assert_eq!(p.addr() % align, 0, "{l:?}");
                        if zeroed {
                            let bytes = core::slice::from_raw_parts(p, size);
                            assert!(bytes.iter().all(|&b| b == 0), "{l:?}");
                        }
                        p.write_bytes(0xff, size);
                        a.dealloc(p, l);
                    }
                }
            }
        }
        assert_eq!(inuse(k), 0);
        assert!(arena.pages_out() < 64);
    }

    #[test]
    fn what_cannot_be_met_is_null() {
        let (k, _) = testutil::kmem(4);
        let a = KernelAllocator(k);
        for l in [
            // No alignment past a page, whatever the size.
            layout(1, 2 * PAGE_SIZE),
            // More than there is, more than there could be.
            layout(8 * PAGE_SIZE, 8),
            layout(MALLOC_MAX + 1, 8),
            layout(isize::MAX.unsigned_abs(), 1),
        ] {
            // SAFETY: no layout is of size zero, and nothing is done with the null.
            assert!(unsafe { a.alloc(l) }.is_null(), "{l:?}");
            // SAFETY: as above.
            assert!(unsafe { a.alloc_zeroed(l) }.is_null(), "{l:?}");
        }
        assert_eq!(inuse(k), 0);
    }

    /// `realloc` moves the bytes, up and down, across a bucket and to whole pages; one that
    /// cannot be met leaves the block as it was.
    #[test]
    fn realloc_keeps_the_bytes() {
        let (k, _) = testutil::kmem(16);
        let a = KernelAllocator(k);
        // SAFETY: each block is read and written within its size and alignment of 1; each
        // `realloc` and the `dealloc` get the last block with the layout it has.
        unsafe {
            let mut p = a.alloc(layout(10, 1));
            assert!(!p.is_null());
            for i in 0..10 {
                p.add(i).write(i as u8);
            }
            let mut size = 10;
            for new in [100, 5000, 20_000, 300, 10] {
                p = a.realloc(p, layout(size, 1), new);
                assert!(!p.is_null(), "{new}");
                size = new;
                for i in 0..10 {
                    assert_eq!(p.add(i).read(), i as u8, "{new}");
                }
            }
            assert!(a.realloc(p, layout(size, 1), 64 * PAGE_SIZE).is_null());
            assert_eq!(p.add(9).read(), 9);
            a.dealloc(p, layout(size, 1));
        }
        assert_eq!(inuse(k), 0);
    }

    /// What the box of `alloc_box_bench` holds: 64 bytes, `malloc.small`'s size.
    type Boxed = [u64; 8];

    /// What `drop(Box::new(value))` does where `KernelAllocator` is the global allocator:
    /// `alloc`, the value written, `dealloc`.
    #[inline(always)]
    fn box_trip(a: &KernelAllocator, value: Boxed) {
        let layout = Layout::new::<Boxed>();
        // SAFETY: the layout is 64 bytes, not zero-sized. The block is checked for null; it is
        // `malloc`'s, aligned to its 64-byte bucket and this function's alone until the
        // `dealloc`, its last use, which gets the pointer and the layout of its `alloc`.
        unsafe {
            let p = a.alloc(layout).cast::<Boxed>();
            assert!(!p.is_null(), "no memory");
            p.write(black_box(value));
            a.dealloc(black_box(p).cast(), layout);
        }
    }

    /// The row `alloc.box` beside `sys/kernel/benches/mem.rs`'s `malloc.*` (decision 43,
    /// N9.0.2), here because `GlobalAlloc`'s methods are `unsafe fn` and the bench targets hold
    /// no `unsafe`: `cargo test -p hal --features kmemstats [--release] alloc_box_bench --
    /// --ignored --nocapture`.
    #[test]
    #[ignore = "a benchmark, run by name (decision 43)"]
    fn alloc_box_bench() {
        const OPS: usize = 1_000_000;
        const REPS: usize = 7;

        let (k, _) = testutil::kmem(16);
        let a = KernelAllocator(k);
        box_trip(&a, [0; 8]);
        let calls = k.bucket_info(size_of::<Boxed>()).kb_calls;
        let mut v: Vec<f64> = (0..=REPS)
            .map(|_| {
                let t = Instant::now();
                for i in 0..OPS {
                    box_trip(&a, [i as u64; 8]);
                }
                t.elapsed().as_nanos() as f64 / OPS as f64
            })
            .skip(1)
            .collect();
        // Each trip was one malloc(9) of the bucket.
        let ran = k.bucket_info(size_of::<Boxed>()).kb_calls - calls;
        assert!(
            !KMEMSTATS || ran == (OPS * (REPS + 1)) as u64,
            "{ran} calls"
        );
        v.sort_by(f64::total_cmp);
        let (min, med, max) = (v[0], v[REPS / 2], v[REPS - 1]);
        std::println!("# bench min median max ns/op, spread (max-min)/median, reps {REPS}");
        std::println!(
            "{:<30} {min:>12.1} {med:>12.1} {max:>12.1} {:>6.1}%",
            "alloc.box",
            (max - min) / med * 100.0
        );
    }
}
/* </TESTS> */

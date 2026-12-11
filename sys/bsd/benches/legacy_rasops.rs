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
//! Host microbenchmarks of `bsd`'s rasops (N7.9ac2, U84): the "before" of the kernel's
//! `benches/dev.rs` rasops rows, the same loops over LZ's `dev/rasops/rasops.rs` and
//! `rasops32.rs` (`bsd`'s copy, which draws every console until the flip, N7.9ac4, when this
//! file goes with it), on an info built as that file's host tests build theirs, over leaked
//! host memory. Never part of a kernel image; it measures and changes nothing.
//!
//! `cargo bench -p bsd --bench legacy_rasops` (release: the `bench` profile) or with
//! `--profile dev`. Arguments: the names of the benches to run (all by default).
//!
//! What an op is (as in `kernel`'s `benches/dev.rs`: a 640 x 480 frame buffer of 32 bits, 30
//! rows of 80 cells of Spleen 8x16):
//! - `rasops.putchar32`: `ri_putchar` of `A` (white on blue) at a cell of the middle row.
//! - `rasops.eraserows32`: `ri_eraserows` of one row of cells.
//! - `rasops.scroll_vcons`: a hidden virtual screen's `copyrows(1, 0, 29)` as LZ's
//!   `rasops_vcons_copyrows` makes it: two moves of its cell store (`move_bs`, LZ's
//!   `ptr::copy`, the C's `memmove`), the scrollback's five screens and the shown one up a
//!   row (14,320 cells). `rasops_vcons_copyrows` is an `unsafe fn`, which this
//!   `forbid(unsafe_code)` target cannot call, so the row makes the same two moves over a
//!   store of the same size with `<[u64]>::copy_within` (the same `memmove`), without that
//!   function's own checks. On the host the `memmove` is the Mac's libc, which the kernel
//!   never had on arm64 (libkern's byte loop): this row's "before" is not the target's.

#![forbid(unsafe_code)]

use std::boxed::Box;
use std::cell::RefCell;
use std::hint::black_box;
use std::time::{Duration, Instant};
use std::vec;
use std::vec::Vec;

use bsd::dev::rasops::rasops::{RasopsInfo, rasops_init};
use kernel::dev::wscons::wsemul::WSATTR_WSCOLORS;

/// The calls of a primitive per timed call.
const PRIM: usize = 1000;

/// The grid: rows of Spleen 8x16 on 640 x 480.
const ROWS: usize = 30;

/// The grid: columns of Spleen 8x16 on 640 x 480.
const COLS: usize = 80;

/// The scrollback screens of a virtual screen (LZ's `RS_SCROLLBACK_SCREENS`).
const SB: usize = 5;

/// ns per op of `reps` repetitions of about `target` of wall time each: min, median, max.
fn measure(mut f: impl FnMut(), reps: usize, target: Duration) -> (f64, f64, f64) {
    let mut calls = 1usize;
    loop {
        let t = Instant::now();
        for _ in 0..calls * PRIM {
            f();
        }
        let wall = t.elapsed();
        if wall >= target / 4 || calls >= 1 << 20 {
            let per = wall.as_secs_f64() / calls as f64;
            calls = ((target.as_secs_f64() / per.max(1e-9)) as usize).max(3);
            break;
        }
        calls *= 4;
    }
    let mut v = Vec::with_capacity(reps);
    for _ in 0..reps {
        let t = Instant::now();
        for _ in 0..calls * PRIM {
            f();
        }
        v.push(t.elapsed().as_nanos() as f64 / (calls * PRIM) as f64);
    }
    v.sort_by(f64::total_cmp);
    (v[0], v[v.len() / 2], v[v.len() - 1])
}

/// An info for a 640 x 480 frame buffer of 32 bits, configured by `rasops_init` for `ROWS` by
/// `COLS`, drawing into leaked host memory (as `bsd`'s rasops tests' `test_ri`).
fn fixture() -> &'static RasopsInfo {
    let (width, height) = (640, 480);
    let stride = width * 4;
    let fb = Box::leak(vec![0x5a5a_5a5au32; (stride * height / 4) as usize].into_boxed_slice());
    let ri: &'static RasopsInfo = Box::leak(Box::new(RasopsInfo::new()));
    ri.ri_depth.set(32);
    ri.ri_bits.set(fb.as_mut_ptr().cast());
    ri.ri_width.set(width);
    ri.ri_height.set(height);
    ri.ri_stride.set(stride);
    rasops_init(ri, ROWS as i32, COLS as i32).expect("rasops_init");
    ri
}

/// `rasops_vcons_copyrows(scr, 1, 0, ROWS - 1)` of a screen not shown, on its store `bs` of
/// `(SB + 1) * ROWS * COLS` cells: the scrollback moved up a row (the whole screen moves),
/// then the shown screen at `rs_dispoffset`.
fn scroll(bs: &mut [u64]) {
    bs.copy_within(COLS..COLS + ROWS * SB * COLS, 0);
    let disp = ROWS * SB * COLS;
    bs.copy_within(disp + COLS..disp + ROWS * COLS, disp);
}

fn main() {
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| a != "--bench")
        .collect();
    kernel::testutil::install();

    let ri = fixture();
    let attr = ri
        .ri_pack_attr(7, 4, WSATTR_WSCOLORS)
        .expect("an attribute");
    let store = RefCell::new(vec![0u64; (SB + 1) * ROWS * COLS]);

    let benches: [(&str, &dyn Fn()); 3] = [
        ("rasops.putchar32", &|| {
            black_box(ri.ri_putchar(15, 40, u32::from(b'A'), attr).is_ok());
        }),
        ("rasops.eraserows32", &|| {
            black_box(ri.ri_eraserows(15, 1, attr).is_ok());
        }),
        ("rasops.scroll_vcons", &|| {
            scroll(black_box(&mut store.borrow_mut()));
        }),
    ];

    let reps = 7;
    let target = Duration::from_millis(300);
    println!("# bench min median max ns/op, reps {reps}");
    for (name, f) in benches {
        if !args.is_empty() && !args.iter().any(|x| x == name) {
            continue;
        }
        let (min, med, max) = measure(f, reps, target);
        println!("{name:<30} {min:>12.1} {med:>12.1} {max:>12.1}");
    }
    std::process::exit(0);
}
/* </CODE> */

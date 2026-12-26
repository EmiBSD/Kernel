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
//! `bsd`: what is left of the LZ tree, the boot of the image: `main()` and what it starts the
//! kernel with (`kern`, `net`), the configuration and the version (`conf`); the kernel binary's
//! entry is `stand/`. The kernel is `kernel`, the machine `hal`'s and
//! `kernel::{base, dev}::arm64`'s. It goes at N9 (`docs/ROADMAP.md`).

#![no_std]
// No `unsafe` in what is left (N9.4): the locks, lists and trees of LZ, which held it, are gone.
#![forbid(unsafe_code)]
// Whether an mbuf may cross CPUs is proved through the state key its header names, so through all
// of pf's objects; behind a socket or a process that proof is deeper than the default, 128.
#![recursion_limit = "256"]

// The host build (the tests) links std; bare-metal never does.
#[cfg(not(target_os = "none"))]
extern crate std;

#[cfg(feature = "alloc")]
extern crate alloc;

// Decision 40 (2026-10-17): the MULTIPROCESSOR kernel is the only one built and maintained.
// `multiprocessor` is a default feature (sys/Cargo.toml); a build that turns it off is refused
// here rather than compiling the uniprocessor branches bsd's inherited modules still carry,
// unbuilt, until N4 redesigns them.
#[cfg(not(feature = "multiprocessor"))]
compile_error!(
    "the uniprocessor kernel is not maintained (decision 40): keep `multiprocessor`, a default feature of bsd"
);

pub mod conf;
pub mod kern;
pub mod net;
/* </CODE> */

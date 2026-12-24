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
//! `bsd`: the OpenBSD kernel, re-implemented in Rust.
//!
//! The module tree mirrors `reference/openbsd-src/sys/` one directory at a time:
//! `sys` (headers → types), `kern`, `uvm`, `dev`, `ddb`, `net`, `netinet`, `netinet6`, `arch/<arch>`, with
//! `machine` as the `<machine/*.h>` contract between generic and architecture code. See
//! `docs/ARCHITECTURE.md`.

#![no_std]
// Whether an mbuf may cross CPUs is proved through the state key its header names, so through all
// of pf's objects; behind a socket or a process that proof is deeper than the default, 128.
#![recursion_limit = "256"]

// The host build (tests and the `arch/host` double) links std; bare-metal never does.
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

pub mod arch;
pub mod conf;
pub mod ddb;
pub mod dev;
pub mod kern;
pub mod machine;
pub mod net;
pub mod netinet;
pub mod netinet6;
pub mod sys;

#[cfg(test)]
#[forbid(unsafe_code)]
pub(crate) mod reftest;

/// LZ's path of the reference tests' `c_table`, for `dev/microcode/siop/siop.rs`, which stays
/// byte-identical to LZ's until its driver is frozen (N9.1).
#[cfg(test)]
pub(crate) mod crypto {
    pub(crate) use ::crypto::base::testutil;
}

/// Kernel panic entry point for bare-metal targets: `panic!("...")` anywhere in the kernel is
/// OpenBSD's `panic(9)`, in `kern/subr_prf.rs`. The message is the one `panic!` was given; the
/// Rust source location is left out, as the C prints only the message. On the host, std's panic
/// handler is used instead.
#[cfg(target_os = "none")]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    kern::subr_prf::panic(format_args!("{}", info.message()))
}
/* </CODE> */

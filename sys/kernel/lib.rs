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
//! The kernel: every decision the operating system makes, in safe Rust. `forbid(unsafe_code)`
//! at this root cannot be overridden below it: one `unsafe` anywhere in this crate fails the
//! build. The hardware and the runtime come from `hal`; what has not moved yet from the LZ
//! tree is reached only through a registered bridge (docs/ZERO_UNSAFE.md, section 0).
#![no_std]
#![forbid(unsafe_code)]
// Whether an mbuf may cross CPUs is proved through the state key its header names, so through all
// of pf's objects; behind a socket or a process that proof is deeper than the default, 128.
#![recursion_limit = "256"]
// `clippy::pedantic` is on in this crate (the user's decision of 2026-10-29, measured first:
// docs/JOURNAL.md). What it asks and this crate declines, each with its reason; the three cast
// lints are allowed until N11 types their sites one by one (docs/ROADMAP.md, N11).
#![warn(clippy::pedantic)]
#![allow(
    clippy::unreadable_literal,
    reason = "the hex tables of the ciphers and the constants of the C headers read as the C writes them"
)]
#![allow(
    clippy::doc_markdown,
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "the C's names in prose and the `Result`'s type say it; backticks and an `# Errors` section per function are noise"
)]
#![allow(
    clippy::must_use_candidate,
    reason = "a `#[must_use]` on every pure function is noise; the ones that matter carry it"
)]
#![allow(
    clippy::module_name_repetitions,
    clippy::similar_names,
    clippy::many_single_char_names,
    reason = "OpenBSD's names are kept so the C can be grepped (`uvm::uvm_fault::uvm_fault`, `p`, `pr`, `ps`)"
)]
#![allow(
    clippy::too_many_lines,
    clippy::inline_always,
    reason = "a function the C keeps whole stays whole; `#[inline(always)]` sits on the hot paths decision 43 measures"
)]
#![allow(
    clippy::used_underscore_items,
    clippy::pub_underscore_fields,
    reason = "the C's `_IOR`/`_IOW` names and the `_pad` fields of `#[repr(C)]` layouts, kept as the C spells them"
)]
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    reason = "typed one by one, 1,348 sites: abi's 235 (sysent.rs, the syscall arguments) in a slice of their own at the N5 close or the N6 start, the user's decision of 2026-10-29; kernel's 1,061 and hal's 52 at N11"
)]

// The host tests (and the doubles other crates' tests use) link std; a kernel image never
// does.
#[cfg(any(test, feature = "doubles"))]
extern crate std;
// A verbatim copy of bsd's helper: the modules moved so far use only part of it.
#[cfg(test)]
#[allow(dead_code, unused_macros, unused_imports)]
pub(crate) mod reftest;

extern crate alloc;

pub mod api;
pub mod assert;
pub mod base;
pub mod crypto;
pub mod ddb;
pub mod dev;
pub mod file;
pub mod fs;
pub mod kern;
pub mod net;
pub mod netinet;
pub mod netinet6;
pub mod proc;
pub mod sched;
#[cfg(feature = "qemu")]
pub mod selftest;
pub mod sig;
pub mod syscall;
#[cfg(any(test, feature = "doubles"))]
pub mod testutil;
pub mod time;
pub mod trap;
pub mod tty;
pub mod vm;

pub use kern::Kern;
/* </CODE> */

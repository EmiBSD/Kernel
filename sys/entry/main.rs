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
//! `entry`: the one door by which `hal`'s assembly enters Rust above it, and so the kernel's
//! binary, `/bsd`. `hal` calls it by two names resolved at link time and stores no pointer; the
//! crate calls down, and nothing is registered:
//!
//! - **a trap from userland** (`arch::<machine>::trap`; decision 56 as amended by decision 58,
//!   the user, 2026-11-27: every trap from userland is classified and dispatched by `entry`
//!   alone, and `kernel` never calls `entry`). `hal`'s EL0 handlers save the registers and call
//!   `entry_user_trap` with the frame, as `hal`'s `Arrival`, and the vector the CPU took; it
//!   classifies the event in a closed `match` and hands it down: `abi` for a system call,
//!   `kernel` (`kernel::trap`) for everything else a program can cause, `hal` for an interrupt
//!   and an `SError`; then it returns the exit token the kernel's AST loop got from `hal`'s gate,
//!   and `hal`'s assembly restores the registers;
//! - **the boot** (`boot`; decision 75, the user, 2026-12-26): `_start` calls `kernel_start` once,
//!   which calls the kernel's start. It is here and not in `kernel` because `kernel` holds no
//!   `unsafe`, not even an export's attribute, and never names `abi`; this crate is above every
//!   other one already, so it is also the one that links them into the image.
//!
//! Safe Rust with no assembly. The rules (docs/ENTRY.md, section 5; `cargo xtask entry-check`):
//! no `pub` item, no state, no registration, no loop, no table; nothing names this crate; the root
//! denies `unsafe_code` and two items, the attributes that export the two symbols, each in its own
//! file, allow it. Off the machine (the host's tests and checks) there is no trap, and `main` only
//! says what the binary is.
#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]
#![deny(unsafe_code)]
// `clippy::pedantic` is on, as in the kernel's other crates (the user's decision of
// 2026-10-29).
#![warn(clippy::pedantic)]

#[cfg(all(target_os = "none", target_arch = "aarch64"))]
mod arch;
mod boot;

/// Host build of the kernel image: there is nothing to run on macOS or Linux.
#[cfg(not(target_os = "none"))]
fn main() {
    eprintln!(
        "bsd: this is a kernel image. Build it with `just build`, boot it with `just run-<arch>`."
    );
    std::process::exit(2);
}
/* </CODE> */

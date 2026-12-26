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
//! The kernel image (`/bsd`): the crate that links `abi`, `entry`, `hal` and `kernel` into one
//! file, and its first function.
//!
//! OpenBSD's own boot loader (boot(8)/efiboot) starts `hal`'s entry code (arm64's `_start`,
//! `sys/hal/arch/arm64/start.S`, with the device tree), which calls [`kernel_start`] by name:
//! nothing can be registered before it, so this is one of the two symbols above `hal` that its
//! assembly names (decision 74; `cargo xtask hal-check`, H8). Its argument is what the loader
//! left, as `hal` lends it ([`LoaderArgs`]). amd64's `locore0.S`, frozen until N10, still calls
//! it `bootarg_main`.
//!
//! What is here is what no other crate can say: the image is the one that names both the kernel
//! and the ABI (`kernel` never names `abi`), and the build's facts (`vers.rs`, `build.rs`) belong
//! to a build and not to the kernel's code. It gives them to the kernel's start as values and
//! holds no logic and no state. `cargo xtask entry-check` (S1 to S4) holds it to that: one
//! `unsafe`, the attribute that exports `kernel_start`, and the names of the other crates that
//! this file writes, no more.

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]
#![deny(unsafe_code)]
#![warn(clippy::pedantic)]

#[forbid(unsafe_code)]
mod vers;

// The crate that classifies a trap from userland (decisions 56 and 58): named here, by the image
// alone, so the crate is linked; hal's assembly's `bl entry_user_trap` pulls its object in.
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
extern crate entry as _;

use hal::boot::{KernelStartFn, LoaderArgs};
use kernel::base::init::{AbiInfo, start};

use crate::vers::VERS;

/// What the ABI's table of system calls holds (decision 47: the ABI is linked into the image;
/// decision 56: it registers nothing).
static ABI: AbiInfo = AbiInfo {
    syscalls: abi::sysent::INFO.syscalls,
    native: abi::sysent::INFO.native,
    child_return: abi::arch::current::CHILD_RETURN,
};

/// The image's first function, called once by the machine's entry code (arm64: `_start`'s last
/// instruction) on the boot CPU and its boot stack, with the bootstrap page tables loaded and the
/// frame pointer zeroed (the end of `ddb`'s frame chain). Nobody else can: a [`LoaderArgs`] is
/// made by `hal`'s landing alone.
#[allow(
    unsafe_code,
    reason = "the exported name, which hal's `_start` calls: the crate's one unsafe"
)]
// SAFETY: `kernel_start` is defined once in the image: the linker refuses a second definition,
// and hal-check's H8 and entry-check's S1 keep the name to this function and to the one `bl` of
// hal's `start.S`. Its type is the one that caller assumes (the constant below).
#[unsafe(no_mangle)]
pub extern "C" fn kernel_start(args: LoaderArgs) -> ! {
    start(args, &ABI, &VERS)
}

/// `hal`'s assembly calls it by its name alone: its type is held here.
const _: KernelStartFn = kernel_start;

/// Host build of the kernel image: there is nothing to run on macOS or Linux.
#[cfg(not(target_os = "none"))]
fn main() {
    eprintln!(
        "bsd: this is a kernel image. Build it with `just build`, boot it with `just run-<arch>`."
    );
    std::process::exit(2);
}
/* </CODE> */

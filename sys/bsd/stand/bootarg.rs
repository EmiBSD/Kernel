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
//! The kernel's entry from OpenBSD's own boot loader (boot(8)/efiboot, M14), its only one
//! since the removal of Limine (2026-11-26).
//!
//! `hal`'s entry code runs first (arm64's `_start`, `sys/hal/arch/arm64/start.S`, which efiboot
//! enters with the device tree) and calls [`kernel_start`], the image's first function, by name:
//! nothing can be registered before it, so this is one of the two symbols above `hal` that its
//! assembly names (decision 74; `cargo xtask hal-check`, H8). Its argument is what the loader
//! left, as `hal` lends it ([`LoaderArgs`]), and goes whole to the machine's own function, as in
//! the C, where `_start` calls `initarm`, to the kernel's start (`kernel::base::init::start`),
//! with what the kernel cannot name: the facts of the ABI's table of system calls and the
//! build's strings. amd64's `locore0.S`, frozen until N10, still calls this function
//! `bootarg_main`.

use bsd::kern::kern_sysctl::VERS;
use hal::boot::{KernelStartFn, LoaderArgs};
use kernel::base::init::{AbiInfo, start};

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
#[unsafe(no_mangle)]
pub extern "C" fn kernel_start(args: LoaderArgs) -> ! {
    start(args, &ABI, &VERS)
}

/// `hal`'s assembly calls it by its name alone: its type is held here.
const _: KernelStartFn = kernel_start;
/* </CODE> */

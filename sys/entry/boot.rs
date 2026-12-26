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
//! The boot's door: `kernel_start`, the kernel's first function in Rust above `hal`.
//!
//! OpenBSD's own boot loader (boot(8)/efiboot) starts `hal`'s entry code (arm64's `_start`,
//! `sys/hal/arch/arm64/start.S`, with the device tree), which calls [`kernel_start`] by name:
//! nothing can be registered before it, so this is one of the two symbols above `hal` that its
//! assembly names (decisions 74 and 75; `cargo xtask hal-check`, H8), and both are this crate's.
//! Its argument is what the loader left, as `hal` lends it ([`LoaderArgs`]). amd64's `locore0.S`,
//! frozen until N10, still calls it `bootarg_main`.
//!
//! It makes one call, into the kernel's start, with what `kernel` cannot say itself, as a value:
//! the facts of the ABI's table of system calls (`kernel` never names `abi`). No logic, no state:
//! `cargo xtask entry-check` (S1 to S3) holds this file to its one `unsafe`, the attribute that
//! exports `kernel_start`, and to the names of the other crates that it writes, no more.

use hal::boot::{KernelStartFn, LoaderArgs};
use kernel::base::init::{AbiInfo, start};

/// What the ABI's table of system calls holds (decision 47: the ABI is linked into the image;
/// decision 56: it registers nothing).
static ABI: AbiInfo = AbiInfo {
    syscalls: abi::sysent::INFO.syscalls,
    native: abi::sysent::INFO.native,
    child_return: abi::arch::current::CHILD_RETURN,
};

/// The first function above `hal`, called once by the machine's entry code (arm64: `_start`'s last
/// instruction) on the boot CPU and its boot stack, with the bootstrap page tables loaded and the
/// frame pointer zeroed (the end of `ddb`'s frame chain). Nobody else can: a [`LoaderArgs`] is
/// made by `hal`'s landing alone, and the function is not `pub`: rustc gives a `#[no_mangle]`
/// function external linkage whatever its visibility, so the linker finds it and no Rust code can
/// name it.
#[allow(
    unsafe_code,
    reason = "the exported name, which hal's `_start` calls: the file's one unsafe"
)]
// SAFETY: `kernel_start` is defined once in the image: the linker refuses a second definition,
// and hal-check's H8 and entry-check's S1 keep the name to this function and to the one `bl` of
// hal's `start.S`. Its type is the one that caller assumes (the constant below).
#[unsafe(no_mangle)]
extern "C" fn kernel_start(args: LoaderArgs) -> ! {
    start(args, &ABI)
}

/// `hal`'s assembly calls it by its name alone: its type is held here.
const _: KernelStartFn = kernel_start;
/* </CODE> */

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
//! the C, where `_start` calls `initarm`: arm64's is
//! [`kernel::base::arm64::machdep::initarm`]; amd64's, `init_x86_64`, is N10's (its frozen
//! `locore0.S` still calls this function `bootarg_main`). Around it are the kernel's two groups of
//! registrations (`kernel::base::init`) and the image's own line about the ABI, before `main`.

use bsd::kern::init_main;
use bsd::kern::kern_sysctl::VERS;
use hal::boot::{KernelStartFn, LoaderArgs};
use kernel::assert::kpanic;
use kernel::base::arm64::machdep::initarm;
use kernel::base::init::{register_early, register_late};
use kernel::base::prf::printf;

/// The image's first function, called once by the machine's entry code (arm64: `_start`'s last
/// instruction) on the boot CPU and its boot stack, with the bootstrap page tables loaded and the
/// frame pointer zeroed (the end of `ddb`'s frame chain). Nobody else can: a [`LoaderArgs`] is
/// made by `hal`'s landing alone.
#[unsafe(no_mangle)]
pub extern "C" fn kernel_start(args: LoaderArgs) -> ! {
    // The first group of registrations, before anything reads what the loader left.
    register_early();
    // boot(8) passes only its flags: a self-test word is the preset the image builder wrote
    // into this kernel file (`xtask efiboot-image --selftest`).
    #[cfg(feature = "qemu")]
    kernel::selftest::preset_apply();
    if let Err(why) = initarm(args) {
        // `initarm`'s `panic(9)`s, all before the console: the text is in the message buffer,
        // and under feature `qemu` on the emulator's error output (`hal::boot::early_write`).
        kpanic(format_args!("{why}"));
    }
    // The second group, before main() and so before any user of a hal piece, on the boot CPU
    // with interrupts off, with what the ABI and the build say.
    register_late(abi::arch::current::CHILD_RETURN, &VERS);
    // What the ABI's table of system calls holds (decision 47: the ABI is linked into the
    // image; decision 56: it registers nothing).
    let info = abi::sysent::INFO;
    printf(format_args!(
        "abi: {} syscalls, {} native\n",
        info.syscalls, info.native
    ));
    init_main::main()
}

/// `hal`'s assembly calls it by its name alone: its type is held here.
const _: KernelStartFn = kernel_start;
/* </CODE> */

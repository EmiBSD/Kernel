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
//! arm64's emulator exit (feature `qemu`): the Arm semihosting call `SYS_EXIT`, which ends
//! QEMU with the status given in its parameter block, for `hal::cpu::qemu::exit`. Not an
//! OpenBSD file.
//!
//! LZ: sys/arch/arm64/arm64/qemu.rs@e8249449d905
//!
//! ## Redesign
//! - LZ's `qemu::exit(ExitStatus)` (`bsd`'s `arch/arm64/arm64/qemu.rs`, an `[[extra]]` there,
//!   reached by machdep's `boot()` and `Machine::exit`) -> this function behind
//!   `hal::cpu::qemu::exit`, so the kernel's `boot(9)` (N7.boot9) ends a smoke without naming
//!   `bsd`. It takes the status as its number: the outcome type is the face's.
//! - After the call, LZ parked the CPU with `bsd`'s `Machine::halt` (a masked `wfi` loop with
//!   its own `unsafe`); here the same loop is `hal`'s existing safe pieces, the interrupt
//!   mask's guard held for ever and [`cpu_wfi`].

#[cfg(feature = "qemu")]
use core::arch::asm;

#[cfg(feature = "qemu")]
use super::cpufunc::cpu_wfi;

/// Semihosting operation: one character on the emulator's error output (`x1` points at it).
pub(crate) const SYS_WRITEC: u32 = 0x03;
/// Semihosting operation: a NUL-ended string on the emulator's error output.
#[cfg(feature = "qemu")]
const SYS_WRITE0: u32 = 0x04;
/// Semihosting operation: exit the application.
pub(crate) const SYS_EXIT: u32 = 0x18;
/// Reason code: the application stopped on its own, with the exit code in the second word.
pub(crate) const ADP_STOPPED_APPLICATION_EXIT: u64 = 0x20026;

/// The first word at `va`, a page `hal::cpu::qemu::TlbWindow` keeps mapped (the self-check's
/// window), read once through its translation (an `asm!` load the compiler cannot merge
/// with another).
#[cfg(feature = "qemu")]
pub(crate) fn read_window(va: usize) -> u32 {
    let v: u32;
    // SAFETY: `va` is a `TlbWindow`'s: its `new` mapped it, read-write, to one of two pages
    // of kernel memory that live for ever (leaked slices of `AtomicU32`, initialised), its
    // `remap` replaces the entry without a gap (`kenter` over a valid entry), and only its
    // drop, which owns the value and so has not run while this `&TlbWindow` read runs,
    // removes it through the object. The kernel's `KernelMapper` token could also remove the
    // page directly (`kremove`; the window's space is `kernel::vm::km`'s, which hands it to
    // `tlb_window` alone and never unmaps it otherwise): the load would then fault, a data
    // abort at a kernel address that `uvm_fault` cannot serve, i.e. `panic(9)` in the trap,
    // never a read of memory the window does not name. `va` is page-aligned (checked by
    // `new`), so the word is aligned and inside the page: the `ldr` of an aligned word is
    // single-copy atomic, so a concurrent atomic store into the slice is no data race. It
    // only reads (`readonly`), uses no stack and leaves the flags alone.
    unsafe {
        asm!(
            "ldr {v:w}, [{a}]",
            a = in(reg) va,
            v = out(reg) v,
            options(readonly, nostack, preserves_flags),
        );
    }
    v
}

/// Whether the emulator answers semihosting calls: not under `--accel hvf`, where the CPU is
/// the host's, Apple's, and `hlt #0xf000` is UNDEFINED (`start.S`'s `SEMIHOSTED`).
#[cfg(feature = "qemu")]
fn semihosted() -> bool {
    (super::usertrap::midr() >> 24) & 0xff != super::trap::CPU_IMPL_APPLE
}

/// `text` up to its first NUL on the emulator's error output, for `hal::boot`'s marks and
/// early lines: nothing reaches the console, and nothing at all is written under `--accel hvf`.
/// Panics for a `text` without a NUL.
#[cfg(feature = "qemu")]
pub(crate) fn write0(text: &[u8]) {
    if !text.contains(&0) {
        crate::assert::hal_panic(format_args!("qemu: a string without its NUL"));
    }
    if !semihosted() {
        return;
    }
    // SAFETY: `hlt #0xf000` is the AArch64 semihosting trap, as in [`exit`]. For `SYS_WRITE0`
    // the emulator reads the bytes from `x1` up to the first NUL, which was just found inside
    // `text`, a borrow that outlives the instruction, and returns to the next instruction with
    // `x0` undefined (declared an output). It writes no memory of the guest, and the
    // instruction uses no stack (`nostack`) and leaves the flags alone (`preserves_flags`);
    // `readonly` tells the compiler `text`'s bytes must be in memory. Without a semihosting
    // handler it is UNDEFINED, a kernel trap like any other, as `exit` says; `semihosted` keeps
    // it from the one accelerator that has none.
    unsafe {
        asm!(
            "hlt #0xf000",
            inout("x0") u64::from(SYS_WRITE0) => _,
            in("x1") text.as_ptr(),
            options(nostack, preserves_flags, readonly),
        );
    }
}

/// Ends the emulator so that its process exits with `code`.
#[cfg(feature = "qemu")]
pub(crate) fn exit(code: u32) -> ! {
    let block: [u64; 2] = [ADP_STOPPED_APPLICATION_EXIT, u64::from(code)];
    // SAFETY: `hlt #0xf000` is the AArch64 semihosting trap. The emulator's handler reads the
    // two words `x1` points at (`block`, a local of this frame, alive for the whole
    // instruction and never written by it) and ends its process; it writes no memory the
    // compiler knows of and the instruction touches no stack (`nostack`) or flags
    // (`preserves_flags`). Without a semihosting handler `hlt` is UNDEFINED: the synchronous
    // exception it raises is a kernel trap like any other, whose panic goes down through
    // boot(9) and reaches this exit again (a recursive panic, then the halt); that case
    // exists only for an image built with feature `qemu` and run on hardware or under a QEMU
    // without `-semihosting-config enable=on`, which no recipe does. Either way the
    // instruction changes nothing in this program's memory, and the loop below keeps the
    // function from returning.
    unsafe {
        asm!(
            "hlt #0xf000",
            in("w0") SYS_EXIT,
            in("x1") block.as_ptr(),
            options(nostack, preserves_flags)
        );
    }
    let _masked = crate::cpu::intr_disable();
    loop {
        cpu_wfi();
    }
}
/* </CODE> */

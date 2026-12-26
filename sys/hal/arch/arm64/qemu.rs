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
    // removes it through the object. The kernel's `KernelMapper` token could also remove
    // the page directly (`kremove`; the window's space is `kernel::vm::km`'s, which hands
    // it to `tlb_window` alone and never unmaps it otherwise): the load would then fault, a
    // data abort at a kernel address that `uvm_fault` cannot serve, i.e. `panic(9)` in the
    // trap, never a read of memory the window does not name. (That nobody enters another
    // page there is the token's contract: [`write_window`]'s argument, which needs it.)
    // `va` is page-aligned (checked by `new`), so the word is aligned and inside the page:
    // the `ldr` of an aligned word is single-copy atomic, so a concurrent atomic store into
    // the slice is no data race. It only reads (`readonly`), uses no stack and leaves the
    // flags alone.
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

/// `word` stored as the first word at `va`, a page `hal::cpu::qemu::TlbWindow` keeps mapped
/// read-write, through its translation (an `asm!` store, as [`read_window`]'s load).
#[cfg(feature = "qemu")]
pub(crate) fn write_window(va: usize, word: u32) {
    // SAFETY: `va` is a `TlbWindow`'s, so what [`read_window`] says of it holds: a
    // page-aligned address that its `new` mapped read-write and only its drop removes,
    // which cannot run while this call borrows the value. That the store lands in one of
    // the two pages `new` was given, and in no other, rests on who owns the address, since
    // a holder of the kernel's `KernelMapper` token could enter another page there. The
    // token's contract is that its holder maps only addresses it owns, and this one is the
    // window's: `kernel::vm::km`, to which `bootstrap` handed the one token, reserved it in
    // `kernel_map` for the window alone (`tlb_window`, `new`'s one caller:
    // `km_alloc(kv_any, kp_none)`) and never gives it back, so nobody else is ever given
    // it, and the window's own `remap` enters `new`'s page. (Were the page removed through
    // the token, the store would fault, `panic(9)` in the trap, and write nothing.) Those
    // two pages are leaked slices of `AtomicU32`: memory that is shared, lives for ever and
    // holds integers, so no reference anywhere claims that it does not change and every bit
    // pattern is a value of it. The `str` of an aligned word is single-copy atomic, a
    // relaxed store to the slice's first element, so it races with no atomic access to the
    // slice. The instruction uses no stack and leaves the flags alone; the compiler is told
    // nothing about memory (neither `readonly` nor `nomem`), so it keeps no copy of the
    // page across it.
    unsafe {
        asm!(
            "str {v:w}, [{a}]",
            a = in(reg) va,
            v = in(reg) word,
            options(nostack, preserves_flags),
        );
    }
}

/// The eight bytes at `va`, read by one load instruction, for `hal::cpu::qemu`'s `phys_word`
/// and `fault_read`, whose checks are its premise: `va` is either inside the direct map or a
/// kernel address that nothing is mapped at. `None` when it is not a multiple of eight or is
/// in the device window (`probe_allowed`).
#[cfg(feature = "qemu")]
pub(crate) fn probe_word(va: usize) -> Option<u64> {
    if !crate::cpu::qemu::probe_allowed(sysdefs::base::types::Vaddr::new(va)) {
        return None;
    }
    let v: u64;
    // SAFETY: the load is the machine's, not a Rust access: it makes no reference, asserts
    // nothing about the bytes' type or initialisation, and what it returns is only a
    // number. It is an aligned `ldr` (checked above), single-copy atomic, so a store to the
    // same word by another CPU, or by code that holds a `&mut` to it, gives the old or the
    // new word and nothing else. So whatever the address, it changes no memory of the
    // program; what is left to say is what it reads, and that no device is read by it: the
    // device window is refused above.
    //
    // In the direct map (`phys_word`: `direct_unmap` gives the address back) the mapping is
    // never taken down, and is cached memory in whole gigabytes, of those the loader's
    // memory map says hold memory (`LoaderArgs::direct_map` says what a wrong map would
    // do). A gigabyte the map does not have has no translation. A hole in a gigabyte it
    // does have, or what lies past the end of memory in the last one, has a translation and
    // nothing behind it: the load is then an external abort, `panic(9)` in the trap, and no
    // value; the caller asks `PHYS_TO_VM_PAGE` first to stay off it
    // (`kernel::selftest::mem`'s `read_phys`).
    //
    // At a kernel address the pmap does not translate (`fault_read`: `extract` found none
    // just before) the load raises a data abort instead of reading: the trap serves it if
    // it is pageable kernel memory, as any first touch of it, and `panic(9)`s if not, so no
    // value is made up. That nobody maps the address between `extract` and the load is its
    // owner's: the caller reserved it (`km_alloc(kv_any, kp_none)`), and a holder of the
    // kernel's mapping token enters pages only at addresses it owns (`KernelMapper`'s
    // contract). For a caller that broke this the load would return a word of the page
    // mapped meanwhile, which is still only a number (or, past a full device window, read a
    // device's register, as any driver's safe register read does).
    //
    // It writes nothing (`readonly`; without `pure`, so it is made even if the value goes
    // unused), uses no stack and leaves the flags alone.
    unsafe {
        asm!(
            "ldr {v}, [{a}]",
            a = in(reg) va,
            v = out(reg) v,
            options(readonly, nostack, preserves_flags),
        );
    }
    Some(v)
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

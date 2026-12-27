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
//! The end of the emulator on amd64 (feature `qemu`): QEMU's `isa-debug-exit` device, a port
//! where a write of `v` ends the process with status `(v << 1) | 1`; and the first line of the
//! kernel, before its console: [`write0`], on the first serial port. Not an OpenBSD file.
//!
//! LZ: sys/arch/amd64/amd64/qemu.rs@e8249449d905
//!
//! ## Redesign
//! - The status is `hal::cpu::qemu`'s number; LZ took its enum through the machine's contract.

use core::arch::asm;
use core::sync::atomic::{AtomicBool, Ordering};

use super::cpufunc::{self, Sysregs};
use super::gdt::boot_guard;
use super::pio::{inb, outb};
use crate::cpu::qemu::probe_allowed;
use sysdefs::base::types::Vaddr;

/// The port xtask gives the device (`-device isa-debug-exit,iobase=0xf4,iosize=0x04`).
const ISA_DEBUG_EXIT_PORT: u16 = 0xf4;
/// The first serial port's (com(4)'s `com0`) data register.
const COM1: u16 = 0x3f8;
/// Its line status register (`com_lsr`), and the bit that says the data register takes a byte
/// (`LSR_TXRDY`).
const COM1_LSR: u16 = COM1 + 5;
const LSR_TXRDY: u8 = 0x20;
/// How often a byte asks for room before it is dropped: a port that is not there never has any.
const TX_TRIES: u32 = 100_000;

/// Whether the console has the port: nothing is written here any more.
static CLOSED: AtomicBool = AtomicBool::new(false);

/// Writes the bytes of `text` up to its NUL on the first serial port, as the firmware left it.
/// Nothing once the console works ([`close_early_line`]), which says the same text itself.
pub(crate) fn write0(text: &[u8]) {
    if CLOSED.load(Ordering::Relaxed) {
        return;
    }
    for &b in text.iter().take_while(|&&b| b != 0) {
        if b == b'\n' {
            put(b'\r');
        }
        put(b);
    }
}

/// One byte on the port, dropped when it has no room for it.
fn put(b: u8) {
    if (0..TX_TRIES).any(|_| inb(COM1_LSR) & LSR_TXRDY != 0) {
        outb(COM1, b);
    }
}

/// The console works, on this port or another.
pub(crate) fn close_early_line() {
    CLOSED.store(true, Ordering::Relaxed);
}

/// The first word at `va`, a page `hal::cpu::qemu::TlbWindow` keeps mapped (the self-check's
/// window), read once through its translation (an `asm!` load the compiler cannot merge with
/// another).
pub(crate) fn read_window(va: usize) -> u32 {
    let v: u32;
    // SAFETY: `va` is a `TlbWindow`'s: its `new` mapped it, read-write, to one of two pages of
    // kernel memory that live for ever (leaked slices of `AtomicU32`, initialised), its `remap`
    // replaces the entry in one store, and only its drop, which owns the value and so has not run
    // while this `&TlbWindow` read runs, removes it through the object. A holder of the kernel's
    // `KernelMapper` token could remove the page directly, or enter another there: the token's
    // contract is that its holder maps only addresses it owns, and this one is the window's alone
    // (`kernel::vm::km::tlb_window` reserved it and never gives it back). Were it removed, the
    // load would fault and read nothing. `va` is page-aligned (checked by `new`), so the word is
    // aligned and inside the page: an aligned `mov` of four bytes is atomic, so a concurrent
    // atomic store into the slice is no data race. It only reads (`readonly`), uses no stack and
    // leaves the flags alone.
    unsafe {
        asm!(
            "mov {v:e}, dword ptr [{a}]",
            a = in(reg) va,
            v = out(reg) v,
            options(readonly, nostack, preserves_flags),
        );
    }
    v
}

/// `word` stored as the first word at `va`, a page `hal::cpu::qemu::TlbWindow` keeps mapped
/// read-write, through its translation (an `asm!` store, as [`read_window`]'s load).
pub(crate) fn write_window(va: usize, word: u32) {
    // SAFETY: `va` is a `TlbWindow`'s, so what [`read_window`] says of it holds: a page-aligned
    // address, the window's alone by the token's contract, that `new` mapped read-write and only
    // the drop removes, which cannot run while this call borrows the value. So the store lands in
    // one of the two pages `new` was given: leaked slices of `AtomicU32`, memory that is shared,
    // lives for ever and holds integers, so no reference claims that it does not change and every
    // bit pattern is a value of it. An aligned `mov` of four bytes is atomic, a relaxed store to
    // the slice's first element, so it races with no atomic access to the slice. The instruction
    // uses no stack and leaves the flags alone; the compiler is told nothing about memory (neither
    // `readonly` nor `nomem`), so it keeps no copy of the page across it.
    unsafe {
        asm!(
            "mov dword ptr [{a}], {v:e}",
            a = in(reg) va,
            v = in(reg) word,
            options(nostack, preserves_flags),
        );
    }
}

/// The eight bytes at `va`, read by one load instruction, for `hal::cpu::qemu`'s `phys_word` and
/// `fault_read`, whose checks are its premise: `va` is either inside the direct map or a kernel
/// address that nothing is mapped at. `None` when it is not a multiple of eight or is in the device
/// window (`probe_allowed`).
pub(crate) fn probe_word(va: usize) -> Option<u64> {
    if !probe_allowed(Vaddr::new(va)) {
        return None;
    }
    let v: u64;
    // SAFETY: the load is the machine's, not a Rust access: it makes no reference, asserts nothing
    // about the bytes' type or initialisation, and what it returns is only a number. An aligned
    // `mov` of eight bytes (checked above) is atomic, so a store to the word by another CPU, or by
    // code that holds a `&mut` to it, gives the old or the new word and nothing else.
    //
    // In the direct map (`phys_word`: `direct_unmap` gives the address back) the mapping is never
    // taken down, and the whole word is in it, since a page's end is a multiple of eight. The
    // caller asks for managed pages alone (`kernel::selftest::mem`'s `read_phys`); for one that
    // does not, a hole of a gigabyte that has memory answers whatever the bus gives, still a
    // number.
    //
    // At a kernel address the pmap does not translate (`fault_read`: `extract` found none just
    // before) the load is a page fault: the trap serves it if it is pageable kernel memory, as any
    // first touch of it, and `panic(9)`s if not, so no value is made up. That nobody maps the
    // address between `extract` and the load is its owner's: the caller reserved it
    // (`km_alloc(kv_any, kp_none)`), and a holder of the kernel's mapping token enters pages only
    // at addresses it owns (`KernelMapper`'s contract). For a caller that broke this the load
    // would return a word of the page mapped meanwhile, still only a number.
    //
    // It writes nothing (`readonly`; without `pure`, so it is made even if the value goes unused),
    // uses no stack and leaves the flags alone.
    unsafe {
        asm!(
            "mov {v}, qword ptr [{a}]",
            a = in(reg) va,
            v = out(reg) v,
            options(readonly, nostack, preserves_flags),
        );
    }
    Some(v)
}

/// A non-maskable interrupt asked for (`int 2`), and whether what it interrupted has everything back:
/// the general registers, `%gs`'s base and `%cr2`. Its handler may enter the debugger.
pub(crate) fn nmi_and_back() -> bool {
    let want: [u64; 13] = core::array::from_fn(|i| 0x1111_1111_1111_1111 * (i as u64 + 1));
    let mut got = want;
    let before = Sysregs::read();
    // SAFETY: the gate of vector 2 is present from the landing on, and its stub runs on the NMI's own
    // stack, so nothing is pushed on this one, and gives back every register it interrupts
    // (`vector.S`); each that is named is an output all the same. `rbx` is the compiler's: its value
    // waits in `r15`, which the stub gives back too, while `rbx` has `r15`'s pattern, and `xchg` puts
    // each in its place before the block ends. The handler is Rust code, which may read and write
    // memory as any call may: neither `nomem` nor `readonly` is said, nor that the flags stay.
    unsafe {
        asm!(
            "xchg rbx, r15",
            "int 2",
            "xchg rbx, r15",
            inout("rax") got[0],
            inout("rcx") got[1],
            inout("rdx") got[2],
            inout("rsi") got[3],
            inout("rdi") got[4],
            inout("r8") got[5],
            inout("r9") got[6],
            inout("r10") got[7],
            inout("r11") got[8],
            inout("r12") got[9],
            inout("r13") got[10],
            inout("r14") got[11],
            inout("r15") got[12],
        );
    }
    let after = Sysregs::read();
    got == want && (after.gsbase, after.cr2) == (before.gsbase, before.cr2)
}

/// A push into the boot stack's guard page, as of a stack that ran over: the page fault cannot push
/// its frame either, so the CPU takes a double fault, on that one's stack.
pub(crate) fn push_on_guard() -> ! {
    // SAFETY: the block never ends, so what it leaves behind (the stack pointer) is nobody's again;
    // the locals of its callers stay where they are, unused. Every push of its own and of the CPU's
    // for the fault goes to the guard page, which is out of the kernel's map (`guard_stacks`) and
    // whose bytes nothing reads or writes, so while it is mapped no object is written either. Should
    // the debugger go on from the double fault, the push is made again.
    unsafe {
        asm!("mov rsp, {guard}", "2:", "push rax", "jmp 2b", guard = in(reg) boot_guard(),
            options(noreturn));
    }
}

/// Ends the emulator, whose process exits with `status`: an odd number, the only ones the device
/// can say. Without the device (or on a machine) the CPU is left parked, interrupts masked.
pub(crate) fn exit(status: u32) -> ! {
    outb(ISA_DEBUG_EXIT_PORT, (status >> 1) as u8);
    let _masked = cpufunc::intr_disable();
    loop {
        cpufunc::hlt();
    }
}
/* </CODE> */

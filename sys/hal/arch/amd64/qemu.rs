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

use core::sync::atomic::{AtomicBool, Ordering};

use super::cpufunc;
use super::pio::{inb, outb};
use crate::assert::hal_panic;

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

/// The first word of the self-check's window (`hal::cpu::qemu::TlbWindow::read`).
pub(crate) fn read_window(va: usize) -> u32 {
    hal_panic(format_args!(
        "amd64 gap N10.4.2: the self-test's read at {va:#x}"
    ))
}

/// The same window's first word written (`TlbWindow::write`).
pub(crate) fn write_window(va: usize, word: u32) {
    hal_panic(format_args!(
        "amd64 gap N10.4.2: the self-test's write of {word:#x} at {va:#x}"
    ))
}

/// The self-tests' load of a kernel address (`hal::cpu::qemu::{phys_word, fault_read}`), which
/// may fault: it waits for the trap that serves one.
pub(crate) fn probe_word(va: usize) -> Option<u64> {
    hal_panic(format_args!(
        "amd64 gap N10.4.3: the self-tests' load at {va:#x}"
    ))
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

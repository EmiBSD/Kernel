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
//! The host double of amd64's local APIC by its model specific registers (`hal::cpu::X2apic`): each
//! test thread has its 64, which read as they were written, and what was written is kept in order.

// The host double alone links std outside the tests (rust-kernel.md: the host doubles).
extern crate std;

use std::cell::RefCell;
use std::vec::Vec;

use crate::cpu::intr::x2apic_may_write;
use crate::cpu::ipi::{Command, Dest, words};

/// A thread's.
struct Regs {
    now: [u32; 64],
    log: Vec<(usize, u32)>,
}

std::thread_local! {
    static REGS: RefCell<Regs> = const { RefCell::new(Regs { now: [0; 64], log: Vec::new() }) };
}

/// The writes so far of the calling thread, as the offset in the page and the value; none after.
pub fn x2apic_written() -> Vec<(usize, u32)> {
    REGS.with_borrow_mut(|r| core::mem::take(&mut r.log))
}

/// The local APIC of the calling thread.
pub struct X2apic(());

impl X2apic {
    /// Its registers.
    pub fn enable() -> Self {
        Self(())
    }

    /// The register at `off` of the page.
    pub fn read(&self, off: usize) -> u32 {
        REGS.with_borrow(|r| r.now[off >> 4])
    }

    /// Writes it. The command register, 0x300, is a panic: `hal::cpu::ipi` writes it.
    pub fn write(&self, off: usize, v: u32) {
        x2apic_may_write(off);
        REGS.with_borrow_mut(|r| {
            r.now[off >> 4] = v;
            r.log.push((off, v));
        });
    }
}

/// A command, kept as its two halves in the order that the page's would be written in.
pub(crate) fn x2apic_command(dest: Dest, command: Command) {
    let (target, low) = words(dest, command);
    REGS.with_borrow_mut(|r| r.log.extend([(0x310, target), (0x300, low)]));
}
/* </CODE> */

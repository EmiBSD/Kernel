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

/*
 * Copyright 2002 (c) Wasabi Systems, Inc.
 * All rights reserved.
 *
 * Written by Frank van der Linden for Wasabi Systems, Inc.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgement:
 *      This product includes software developed for the NetBSD Project by
 *      Wasabi Systems, Inc.
 * 4. The name of Wasabi Systems, Inc. may not be used to endorse
 *    or promote products derived from this software without specific prior
 *    written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY WASABI SYSTEMS, INC. ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL WASABI SYSTEMS, INC
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

/*-
 * Copyright (c) 1991 The Regents of the University of California.
 * All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * William Jolitz.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 *	@(#)isa.c	7.2 (Berkeley) 5/13/91
 */
/* </LICENSES> */

/* <CODE> */
//! The two i8259s, the PC's first interrupt controllers: 16 lines, the second one's eight behind
//! line 2 of the first.
//!
//! Upstream: sys/arch/amd64/amd64/i8259.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/i8259.rs@e8249449d905
//!
//! They are programmed at boot, masked and with their vectors after the exceptions', on every
//! machine: one that uses its ioapics instead must not have an i8259's interrupt come in as an
//! exception. The sources that have one of their lines are `dev::amd64::intr`'s.
//!
//! ## Deviations
//! - What a line that has a source is masked for is kept when another line gets or loses its own:
//!   only the bits that change are written ([`route`]; OPENBSD_BUGS 1575). A line that no source has
//!   is never unmasked ([`hwunmask`]), whatever a CPU was still doing with it.
//! - LZ told the chipset which lines were by level (`ELCR`), as it had no ioapic for PCI's. This
//!   machine has it, and the register is the firmware's, as in the C.
//!
//! ## Redesign
//! - The ports and `i8259_imen` are one value under one lock, [`Icu`]. The C's stubs read and write
//!   its bytes from assembly, and `i8259_hwmask` from C without the interrupts masked; here each is
//!   one function, with them masked.
//! - `i8259_reinit_irqs` reads the CPU's sources; here who has a line is told line by line.

use hal::cpu::intr::IPL_NONE;
use hal::cpu::intr_disable;
use hal::dev::mmio::{Reg, RegBlock};
use hal::dev::pio::PortIo;
use hal::sync::mutex::Mutexed;

use crate::assert::kpanic;
use crate::dev::pio::{self, Chip};

/// `ICU_OFFSET`: the vector of the first line.
pub const ICU_OFFSET: u8 = 0x20;
/// `ICU_LEN`: how many lines there are.
pub const ICU_LEN: u32 = 16;
/// `IRQ_SLAVE`: the line of the first that the second is behind.
const IRQ_SLAVE: u32 = 2;

/// An i8259's two ports (`IO_ICU1`, `IO_ICU2`).
pub(super) struct I8259;

impl RegBlock for I8259 {
    const SIZE: usize = 2;
}

/// The commands' port.
const COMMAND: Reg<I8259, u8> = Reg::new(0);
/// The masks', and the last three bytes' of the set up.
const MASK: Reg<I8259, u8> = Reg::new(1);

/// OCW2, a specific end of interrupt, for the line in its low bits.
const EOI: u8 = 0x60;

/// Which lines are masked, a bit each (`i8259_imen`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Imen(u16);

impl Imen {
    /// `pin`'s bit; `panic(9)` for a line that there is not.
    fn bit(pin: u32) -> u16 {
        if pin >= ICU_LEN {
            kpanic(format_args!("i8259: no line {pin}"));
        }
        1 << pin
    }

    /// `pin` masked or not.
    fn with(self, pin: u32, masked: bool) -> Self {
        let bit = Self::bit(pin);
        Self(if masked { self.0 | bit } else { self.0 & !bit })
    }

    /// What it is once `pin` has a source, or has none: the line of the second chip is open while one
    /// of its own is anybody's in `routed`.
    fn routed(self, pin: u32, on: bool, routed: u16) -> Self {
        self.with(pin, !on).with(IRQ_SLAVE, routed < 0x100)
    }
}

/// The two chips.
struct Icu {
    first: PortIo<I8259>,
    second: PortIo<I8259>,
    imen: Imen,
    /// The lines that have a source.
    routed: u16,
}

/// The machine's, from [`default_setup`] on. At no level of its own: an interrupt's entry takes it
/// with the CPU's interrupts masked, and so does everybody else ([`with_icu`]).
static ICU: Mutexed<Option<Icu>> = Mutexed::new(IPL_NONE, None);

impl Icu {
    /// Writes the masks of the chip that has `pin`.
    fn write_mask(&self, pin: u32) {
        let [lo, hi] = self.imen.0.to_le_bytes();
        if pin > 7 {
            self.second.write(MASK, hi);
        } else {
            self.first.write(MASK, lo);
        }
    }
}

/// `f` on the chips, with this CPU's interrupts masked. `panic(9)` before [`default_setup`].
fn with_icu<R>(f: impl FnOnce(&mut Icu) -> R) -> R {
    let _masked = intr_disable();
    match ICU.lock().as_mut() {
        Some(icu) => f(icu),
        None => kpanic(format_args!("i8259: used before intr_default_setup")),
    }
}

/// `i8259_default_setup()`: both chips from the start, all masked.
pub fn default_setup() {
    let (first, second) = (
        pio::chip::<I8259>(Chip::Icu1),
        pio::chip::<I8259>(Chip::Icu2),
    );
    let chips = [
        (&first, ICU_OFFSET, 1 << IRQ_SLAVE),       // slave on line 2
        (&second, ICU_OFFSET + 8, IRQ_SLAVE as u8), // my slave ID
    ];
    for (io, vector, cascade) in chips {
        io.write(COMMAND, 0x11); // reset; program device, four bytes
        io.write(MASK, vector); // starting at this vector index
        io.write(MASK, cascade);
        io.write(MASK, 1); // 8086 mode
        io.write(MASK, 0xff); // leave interrupts masked
        io.write(COMMAND, 0x68); // special mask mode (if available)
        io.write(COMMAND, 0x0a); // read IRR by default
    }
    let _masked = intr_disable();
    *ICU.lock() = Some(Icu {
        first,
        second,
        imen: Imen(0xffff),
        routed: 0,
    });
}

/// `i8259_hwmask(pic, pin)`, `i8259_asm_mask(num)`.
pub fn hwmask(pin: u32) {
    with_icu(|icu| {
        icu.imen = icu.imen.with(pin, true);
        icu.write_mask(pin);
    });
}

/// `i8259_hwunmask(pic, pin)`, `i8259_asm_unmask(num)`. A line that has lost its source meanwhile
/// stays masked: nobody would answer it.
pub fn hwunmask(pin: u32) {
    with_icu(|icu| {
        icu.imen = icu.imen.with(pin, icu.routed & Imen::bit(pin) == 0);
        icu.write_mask(pin);
    });
}

/// `i8259_asm_ack1(num)`, `i8259_asm_ack2(num)`: the interrupt of `pin` is taken.
pub fn eoi(pin: u32) {
    with_icu(|icu| {
        if pin > 7 {
            icu.second.write(COMMAND, EOI | (pin % 8) as u8);
            // and the line it came by
            icu.first.write(COMMAND, EOI | IRQ_SLAVE as u8);
        } else {
            icu.first.write(COMMAND, EOI | pin as u8);
        }
    });
}

/// `i8259_setup(pic, ci, pin, idtvec, type)`, the `pic_addroute` and `pic_delroute` of both: `pin`
/// has a source, or has none.
pub fn route(pin: u32, on: bool) {
    with_icu(|icu| {
        let bit = Imen::bit(pin);
        icu.routed = if on {
            icu.routed | bit
        } else {
            icu.routed & !bit
        };
        icu.imen = icu.imen.routed(pin, on, icu.routed);
        icu.write_mask(0);
        icu.write_mask(8);
    });
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_is_a_bit() {
        let all = Imen(0xffff);
        assert_eq!(all.with(0, false), Imen(0xfffe));
        assert_eq!(all.with(15, false).with(15, true), all);
        assert_eq!(all.with(3, true), all);
    }

    #[test]
    #[should_panic(expected = "i8259: no line 16")]
    fn there_are_sixteen_lines() {
        Imen::bit(16);
    }

    #[test]
    fn the_second_chip_is_reached_while_a_line_of_it_is_used() {
        let imen = Imen(0xffff).routed(4, true, 1 << 4);
        assert_eq!(imen, Imen(0xffef), "line 4 alone");
        let imen = imen.routed(9, true, 1 << 4 | 1 << 9);
        assert_eq!(imen, Imen(0xfdeb), "and 9, through 2");
        // Line 4 is masked while its handlers run: what happens to 9 is not its matter.
        let imen = imen.with(4, true).routed(9, false, 1 << 4);
        assert_eq!(imen, Imen(0xffff));
        assert_eq!(imen.with(4, false), Imen(0xffef));
    }
}
/* </TESTS> */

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

/*-
 * Copyright (c) 1996, 1997 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Jason R. Thorpe of the Numerical Aerospace Simulation Facility,
 * NASA Ames Research Center.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE NETBSD FOUNDATION, INC. AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE FOUNDATION OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

/*-
 * Copyright (c) 1993, 1994, 1996, 1997
 *	Charles M. Hannum.  All rights reserved.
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
//! What the PC gives the ISA bus: which interrupts a device may have, and the pins that the machine
//! has them at.
//!
//! Upstream: sys/arch/amd64/isa/isa_machdep.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/isa/isa_machdep.rs@e8249449d905
//!
//! ## Deviations
//! - The DMA of the bus is isadma(4)'s (N10.6.12); the frozen file keeps it.
//!
//! ## Redesign
//! - `isa_chipset_tag_t`, always `NULL`, is [`ISA_CHIPSET`], the two routines that the bus calls;
//!   the third, [`isa_intr_establish`], its drivers call by name.
//! - `isa_intr_check` and `isa_intr_alloc` say which interrupts an ISA device may have at all, and
//!   keep no table of who has them. Two devices at one interrupt is `intr_establish`'s to say, which
//!   knows them (OPENBSD_BUGS row 1688).
//! - `isa_intr_disestablish` is `intr_disestablish`.

use core::sync::atomic::{AtomicBool, Ordering};

use crate::assert::kpanic;
use crate::dev::amd64::intr::{Establish, IntrHandle, Ist, Pic, intr_establish};
use crate::dev::amd64::ioapic::isa_pin;
use crate::dev::intr::IntrHandler;
use crate::dev::isa::isa::IsaChipset;

/// `ICU_LEN`: the interrupts that the two i8259s have.
const ICU_LEN: i32 = 16;
/// The interrupts that are never picked for a device: 0, 1 and 2, the system's, 8, the battery
/// clock's, and 13, the coprocessor's.
const NEVER_PICKED: u16 = !0xdef8;
/// Those that a device comes to use later: 6, fdc(4)'s, and 12, pms(4)'s.
const LEFT_FOR_LATER: u16 = 1 << 6 | 1 << 12;

/// `isa_has_been_seen`: the machine's one ISA bus has attached.
static ISA_HAS_BEEN_SEEN: AtomicBool = AtomicBool::new(false);

/// What the ISA bus asks of a PC.
pub static ISA_CHIPSET: IsaChipset = IsaChipset {
    attach_hook: isa_attach_hook,
    intr_check: isa_intr_check,
};

/// Whether an ISA bus attached already, at a bridge: mainbus attaches one of its own otherwise.
pub fn isa_has_been_seen() -> bool {
    ISA_HAS_BEEN_SEEN.load(Ordering::Relaxed)
}

/// `isa_attach_hook(parent, self, iba)`: the ISA bus attaches. `panic(9)` for a second one.
fn isa_attach_hook() {
    if ISA_HAS_BEEN_SEEN.swap(true, Ordering::Relaxed) {
        kpanic(format_args!("isaattach: ISA bus already seen!"));
    }
}

/// `isa_intr_check(ic, irq, IST_EDGE)`: whether an ISA device may have `irq`: one of the two
/// i8259s', and not the pin where the second is joined to the first (`LEGAL_IRQ`).
pub fn isa_intr_check(irq: i32) -> bool {
    (0..ICU_LEN).contains(&irq) && irq != 2
}

/// `isa_intr_alloc(ic, mask, type, &irq)`: an interrupt out of `mask`, a bit each, for a device
/// that can have any of them; `None` when none is left once the system's and those of devices that
/// attach later are taken out.
pub fn isa_intr_alloc(mask: u16) -> Option<u8> {
    let mask = mask & !NEVER_PICKED & !LEFT_FOR_LATER;
    (mask != 0).then(|| mask.trailing_zeros() as u8)
}

/// `isa_intr_establish(ic, irq, type, level, func, arg, what)`: `h` at each interrupt `irq` of the
/// ISA, which comes by an ioapic's pin when the firmware's table says so ([`isa_pin`]), or else by
/// the i8259s' line.
pub fn isa_intr_establish(
    irq: u8,
    ist: Ist,
    level: i32,
    h: IntrHandler,
    what: &'static str,
) -> Option<IntrHandle> {
    let (pic, pin) = match isa_pin(irq) {
        Some((ioapic, pin)) => (Pic::Ioapic(ioapic.unit()), pin),
        None => (Pic::I8259, irq.into()),
    };
    let want = Establish {
        legacy_irq: Some(irq),
        pic,
        pin,
        ist,
        level,
        cpu: None,
    };
    intr_establish(&want, h, what)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use super::*;

    #[test]
    fn a_device_may_have_the_i8259s_lines_but_the_one_that_joins_them() {
        let may: Vec<i32> = (-2..20).filter(|&i| isa_intr_check(i)).collect();
        assert_eq!(may, [0, 1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
        assert!(!isa_intr_check(i32::MAX) && !isa_intr_check(i32::MIN));
    }

    #[test]
    fn an_interrupt_is_picked_out_of_a_mask() {
        for (mask, want) in [
            (0xffff, Some(3)),
            (0, None),
            // com's, then lpt's.
            (1 << 4 | 1 << 3, Some(3)),
            (1 << 7, Some(7)),
            // The system's, and those of the diskette and the mouse.
            (0b111 | 1 << 8 | 1 << 13, None),
            (1 << 6 | 1 << 12, None),
            (1 << 12 | 1 << 14, Some(14)),
        ] {
            assert_eq!(isa_intr_alloc(mask), want, "{mask:#x}");
        }
    }
}
/* </TESTS> */

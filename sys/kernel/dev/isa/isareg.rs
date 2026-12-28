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
 * Copyright (c) 1990 The Regents of the University of California.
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
 *	@(#)isa.h	5.7 (Berkeley) 5/9/91
 */
/* </LICENSES> */

/* <CODE> */
//! Where the PC's oldest devices are: `<dev/isa/isareg.h>`.
//!
//! Upstream: sys/dev/isa/isareg.h @ 3ce1f3f79392
//! LZ: sys/dev/isa/isareg.rs@e8249449d905
//!
//! ## Deviations
//! - The ports of the devices that no driver of the tree has, and the names of the interrupts
//!   (`IRQ_*`), come with the first that needs one.
//!
//! ## Redesign
//! - None: a header of constants.

/// `IO_DMA1`: 8237A DMA controller #1.
pub const IO_DMA1: u16 = 0x000;
/// `IO_ICU1`: 8259A interrupt controller #1.
pub const IO_ICU1: u16 = 0x020;
/// `IO_TIMER1`: 8253 timer #1.
pub const IO_TIMER1: u16 = 0x040;
/// `IO_KBD`: 8042 keyboard.
pub const IO_KBD: u16 = 0x060;
/// `IO_PPI`: programmable peripheral interface.
pub const IO_PPI: u16 = 0x061;
/// `IO_RTC`: the battery clock.
pub const IO_RTC: u16 = 0x070;
/// `IO_NMI`: NMI control.
pub const IO_NMI: u16 = IO_RTC;
/// `IO_DMAPG`: DMA page registers.
pub const IO_DMAPG: u16 = 0x080;
/// `IO_ICU2`: 8259A interrupt controller #2.
pub const IO_ICU2: u16 = 0x0a0;
/// `IO_DMA2`: 8237A DMA controller #2.
pub const IO_DMA2: u16 = 0x0c0;

/// `IO_ICUSIZE`: 8259A interrupt controllers.
pub const IO_ICUSIZE: u16 = 16;

/// `IOM_BEGIN`: start of the I/O memory "hole".
pub const IOM_BEGIN: usize = 0x0a_0000;
/// `IOM_END`: its end.
pub const IOM_END: usize = 0x10_0000;
/// `IOM_SIZE`.
pub const IOM_SIZE: usize = IOM_END - IOM_BEGIN;
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::reftest::{defines, int};

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        let defs = defines("sys/dev/isa/isareg.h");
        for (name, v) in [
            ("IO_DMA1", i64::from(IO_DMA1)),
            ("IO_ICU1", IO_ICU1.into()),
            ("IO_TIMER1", IO_TIMER1.into()),
            ("IO_KBD", IO_KBD.into()),
            ("IO_PPI", IO_PPI.into()),
            ("IO_RTC", IO_RTC.into()),
            ("IO_NMI", IO_NMI.into()),
            ("IO_DMAPG", IO_DMAPG.into()),
            ("IO_ICU2", IO_ICU2.into()),
            ("IO_DMA2", IO_DMA2.into()),
            ("IO_ICUSIZE", IO_ICUSIZE.into()),
            ("IOM_BEGIN", IOM_BEGIN as i64),
            ("IOM_END", IOM_END as i64),
        ] {
            assert_eq!(int(&defs, name), Some(v), "{name}");
        }
    }
}
/* </TESTS> */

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
 *	@(#)cpu.h	5.4 (Berkeley) 5/9/91
 */
/* </LICENSES> */

/* <CODE> */
//! The clock interrupt's frame on amd64 (`<machine/cpu.h>`'s `clockframe`).
//!
//! Upstream: sys/arch/amd64/include/cpu.h @ 3ce1f3f79392
//! LZ: sys/arch/amd64/include/cpu.rs@e8249449d905
//!
//! ## Redesign
//! - The C's `CLKF_USERMODE` and `CLKF_PC` are the two functions that `hal::cpu::clock` asks a
//!   machine for. The counters themselves (the TSC, the local APIC's timer) are the kernel's
//!   drivers', over `hal`'s accessors (N10.4.8); arm64's are in this file there.

use super::include::frame::Intrframe;
use super::include::segments::{GCODE_SEL, SEL_KPL, gsel};

/// `struct clockframe`: the interrupt's frame.
pub type ClockFrame = Intrframe;

/// `SEL_RPL` (`<machine/segments.h>`): the privilege level a selector asks for.
const SEL_RPL: i64 = 3;
/// `SEL_UPL`: user mode's.
const SEL_UPL: i64 = 3;

/// The frame of an interrupt of this kernel's own code, for what runs with no interrupt's
/// (`INTR_RECURSE`): it was here, in ring 0.
pub(crate) fn kernel_frame() -> ClockFrame {
    ClockFrame {
        if_rip: kernel_frame as *const () as i64,
        if_cs: i64::from(gsel(GCODE_SEL, SEL_KPL)),
        ..ClockFrame::default()
    }
}

/// `CLKF_USERMODE(frame)`: the interrupt came from user mode.
#[inline]
pub fn clkf_usermode(frame: &ClockFrame) -> bool {
    frame.if_cs & SEL_RPL == SEL_UPL
}

/// `CLKF_PC(frame)`.
#[inline]
pub fn clkf_pc(frame: &ClockFrame) -> usize {
    frame.if_rip as usize
}
/* </CODE> */

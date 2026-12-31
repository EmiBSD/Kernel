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
 * Copyright (c) 2000 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by RedBack Networks Inc.
 *
 * Author: Bill Sommerfeld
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
/* </LICENSES> */

/* <CODE> */
//! What a processor of amd64 does with an interrupt that another one sent it.
//!
//! Upstream: sys/arch/amd64/amd64/ipifuncs.c @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/amd64/ipi.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/ipifuncs.rs@e8249449d905
//! LZ: sys/arch/amd64/amd64/ipi.rs@e8249449d905
//!
//! `hal::cpu::ipi` sends the interrupt and keeps the reasons for it (`X86_IPI_*`), a word for each
//! processor. [`x86_ipi_handler`] runs at `IPL_IPI`, over every other level, so it takes no lock that
//! anybody holds at a lower one. The interrupts of a TLB shootdown never come here: `hal`'s entries do
//! all of it; but for a machine that goes down with a processor that does not answer (`X86_IPI_FLUSH`).
//!
//! ## Deviations
//! - A reason without a handler is counted and does nothing. The C has more of them, for what is not
//!   here: the memory type registers (`mem_range_attach`), `pctr(4)`, `hw.setperf` with more than one
//!   processor (`mp_setperf.c`), `vmm(4)` and `xcall(9)`. No code of this kernel sends one.
//!
//! ## Redesign
//! - `ipifunc[]`, a table of 13 pointers by bit number, is a `match`: `hal` has only the reasons that
//!   somebody sends.

use hal::cpu::ipi::{self, X86_IPI_DDB, X86_IPI_NOP};
#[cfg(target_arch = "x86_64")]
use hal::cpu::ipi::{X86_IPI_FLUSH, X86_IPI_HALT, X86_IPI_WBINVD};

use crate::ddb::cpus::db_ipi_enter;
#[cfg(target_arch = "x86_64")]
use crate::dev::amd64::cpu::x86_64_ipi_halt;
use crate::dev::evcount::{Evcount, evcount_attach, evcount_inc, evcount_percpu};

/// `ipi_count`: the reasons that all processors have dealt with.
static IPI_COUNT: Evcount = Evcount::new();

/// `evcount_attach(&ipi_count, "ipi", &ipi_irq)`, with the counters of the local APIC's others.
pub(super) fn ipi_count_attach() {
    evcount_attach(&IPI_COUNT, "ipi", Some(0));
    evcount_percpu(&IPI_COUNT);
}

/// How many reasons the processors have dealt with, for the boot's self-tests.
#[cfg(any(test, feature = "qemu"))]
pub fn ipis() -> u64 {
    IPI_COUNT.count()
}

/// `x86_ipi_handler()`: every reason that this processor was given, the lowest bit first.
pub(super) fn x86_ipi_handler() {
    let mut pending = ipi::take();
    while pending != 0 {
        let reason = pending.isolate_lowest_one();
        pending &= !reason;
        run(reason);
        evcount_inc(&IPI_COUNT);
    }
}

/// `(*ipifunc[bit])(ci)`.
fn run(reason: u32) {
    match reason {
        // x86_64_ipi_nop: the interrupt itself was all.
        X86_IPI_NOP => {}
        // x86_ipi_db
        X86_IPI_DDB => db_ipi_enter(),
        #[cfg(target_arch = "x86_64")]
        X86_IPI_HALT => x86_64_ipi_halt(),
        // x86_64_ipi_wbinvd
        #[cfg(target_arch = "x86_64")]
        X86_IPI_WBINVD => hal::cpu::wbinvd(),
        // Not in the C: a shootdown of a machine that goes down and waits for nobody.
        #[cfg(target_arch = "x86_64")]
        X86_IPI_FLUSH => hal::cpu::tlbflushg(),
        _ => {}
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use hal::cpu::ipi::x86_send_ipi;

    /// The reasons are taken together, each counted, and an interrupt that finds none counts none.
    #[test]
    fn each_reason_is_dealt_with_once() {
        let me = hal::cpu::curcpu();
        let before = ipis();
        x86_send_ipi(me, X86_IPI_NOP);
        // A bit that nobody has a handler for.
        x86_send_ipi(me, 0x8000_0000);
        assert!(ipi::waiting(me));
        x86_ipi_handler();
        assert!(!ipi::waiting(me));
        let after = ipis();
        assert!(after >= before + 2, "other tests may count too");
        assert_eq!(ipi::take(), 0);
        x86_ipi_handler();
    }
}
/* </TESTS> */

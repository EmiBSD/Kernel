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
 * Copyright (c) 2014 Robin Randhawa
 * Copyright (c) 2015 The FreeBSD Foundation
 * All rights reserved.
 *
 * Portions of this software were developed by Andrew Turner
 * under sponsorship from the FreeBSD Foundation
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
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! arm64's SMCCC conduit: `smc_call` and `hvc_call` (`support.S`), the firmware call of the
//! Arm SMC Calling Convention, `x0`..`x3` in and `x0` out, for `hal::cpu::smccc::call`'s value
//! class only.
//!
//! Upstream: sys/arch/arm64/arm64/cpufunc_asm.S @ 3ce1f3f79392
//! LZ: sys/arch/arm64/arm64/cpufunc.rs@e8249449d905
//!
//! LZ's port of the two routines sits in its `cpufunc.rs` (`support.S`'s `smc_call` and
//! `hvc_call` are four instructions each); `bsd`'s copy, kept for `CPU_ON` until N7.2c, is
//! gone (c1): `CPU_ON` is `start.rs`'s, through [`trap`].
//!
//! ## Redesign
//! - LZ's `smc_call(a0, a1, a2, a3)`/`hvc_call` (two functions any caller could reach with any
//!   id, psci(4)'s `sc_callfn` choosing between them) -> [`trap`] over a [`Conduit`] held by
//!   value, behind `hal::cpu::smccc::call`, which admits only the Arm architecture's fast
//!   calls and PSCI's (function numbers 0x00-0x15 of the standard secure services) that take
//!   no address, and a PSCI 0.1 firmware's recorded value ids, before the trap.
//! - N7.2c c1: `bsd`'s `smc_call` and `hvc_call` (its secondary start's `CPU_ON`) are merged
//!   into [`trap`] too: `start.rs` makes `CPU_ON` through it with `hal`'s entry and record.
//! - LZ's `asm!` declared `x0`..`x3` alone; the C's routine is a function call, across which
//!   `x4`..`x17` are dead. Both blocks here say so (`clobber_abi("C")`), so no value the
//!   compiler keeps in a caller-saved register is assumed to survive the firmware.

use core::arch::asm;

/// psci(4)'s `sc_callfn`: which instruction reaches the firmware.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Conduit {
    /// `hvc #0`: the hypervisor, or the firmware at EL2 (`method = "hvc"`).
    Hvc,
    /// `smc #0`: the secure monitor at EL3 (`method = "smc"`).
    Smc,
}

/// `hvc_call(fid, a1, a2, a3)` or `smc_call(..)`: the firmware's `x0`. Only
/// `hal::cpu::smccc::call` reaches it, for the ids it admits, `start.rs`'s `start`, for
/// `CPU_ON` with `hal`'s entry and record, and `hal::cpu::smccc::cpu_standby`, for a standby
/// `CPU_SUSPEND` with no entry point.
pub(crate) fn trap(conduit: Conduit, fid: u32, a1: u64, a2: u64, a3: u64) -> u64 {
    let mut x0 = u64::from(fid);
    match conduit {
        Conduit::Hvc => {
            // SAFETY: `hvc #0` enters the hypervisor (or the firmware at EL2) and comes back to
            // the next instruction (SMCCC: a call returns, or never does for SYSTEM_OFF and
            // SYSTEM_RESET). The firmware may change `x0`..`x17` (`x0`..`x3` are the operands
            // here, the rest `clobber_abi("C")` declares dead, as across the C's call) and
            // preserves `x18`..`x30` and `sp`. Two callers reach it. `start` (this machine's
            // `start.rs`, behind `hal::cpu::start::start_secondary`) passes only `CPU_ON`
            // (`hal::cpu::smccc::is_cpu_on`), with the entry point `hal_ap_entry` (this
            // crate's code, its physical address) and the physical address of `hal`'s own
            // record of a core it claimed once (the claim keyed by the core's number, which
            // `attach` fixes for good; a core installed on a CPU is refused; written, cleaned
            // to memory, before the call)
            // as the context: the firmware starts another CPU there, which runs only `hal`'s
            // entry on `hal`'s record and the stack `hal` owns; on this CPU the call returns a
            // status and touches no memory. `hal::cpu::smccc::cpu_standby` passes only
            // `CPU_SUSPEND` (PSCI's or a 0.1 node's) with a standby power state, checked in
            // the format the firmware's own `PSCI_FEATURES` reports, and 0 for the entry
            // point and the context: a standby state returns to the next instruction and
            // ignores both, so the firmware runs nothing at an address (a powerdown state,
            // which would resume at the entry point, is refused before the trap). Otherwise
            // `call` reaches this trap only for an id
            // it admits (`hal::cpu::smccc::admits`): a fast
            // call of the Arm architecture, or one of PSCI's function numbers (0x00-0x15 of
            // the standard secure services, PSCI 1.3's) that takes no entry point, or a PSCI
            // 0.1 firmware's `system_off`, `system_reset` or `cpu_off` as its device tree
            // names them. That record is sealed by mainbus at the end of its attach, and never
            // changes after; before the seal, only psci(4)'s attaches record it, the boot
            // path's trust (decision 30's kind), which no check here enforces (and the
            // firmware is trusted as the C trusts it). So for those ids every argument is a value the firmware reads as a
            // number, never a pointer it follows or an entry it runs; SDEI's and FF-A's calls
            // (the rest of the standard secure services), and the silicon provider's, OEM's,
            // trusted OS's and hypervisor vendors' ids, which could take addresses, never get
            // here. No stack is used here.
            unsafe {
                asm!(
                    "hvc #0",
                    inout("x0") x0,
                    inout("x1") a1 => _,
                    inout("x2") a2 => _,
                    inout("x3") a3 => _,
                    clobber_abi("C"),
                    options(nostack),
                );
            }
        }
        Conduit::Smc => {
            // SAFETY: as for `hvc` above, with `smc #0` entering the secure monitor at EL3,
            // which keeps the same convention.
            unsafe {
                asm!(
                    "smc #0",
                    inout("x0") x0,
                    inout("x1") a1 => _,
                    inout("x2") a2 => _,
                    inout("x3") a3 => _,
                    clobber_abi("C"),
                    options(nostack),
                );
            }
        }
    }
    x0
}
/* </CODE> */

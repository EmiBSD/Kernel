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
 * Copyright (c) 2014 Andrew Turner
 * All rights reserved.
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
//! arm64's half of the kernel's door for a trap from user mode: what each class of `trap.c`'s
//! `do_el0_sync` does ([`undefined`] .. [`unknown`]), on the trap's token, and the answer to a
//! program's read of an identification register ([`id_value`]). `entry` classifies the trap
//! and calls these by name; the door they go through is `mi.rs`'s ([`enter`], [`fault`],
//! [`signal`], [`kill`]).
//!
//! Upstream: sys/arch/arm64/arm64/trap.c @ 3ce1f3f79392
//! LZ: sys/arch/arm64/arm64/trap.rs@e8249449d905
//!
//! ## Redesign
//! - Decision 56: each class is one function that spends the trap's token (`SyncTrap`), so one
//!   trap cannot be handled twice; the decode is `hal`'s, the choice of signal is here.
//! - N10.3: this file is the machine's; what every machine's trap asks of the kernel stays in
//!   `mi.rs`. Moved, not changed.

use core::sync::atomic::{AtomicU64, Ordering};

#[cfg(target_os = "none")]
use hal::arch::current::include::armreg::{ISS_DATA_DFSC_ALIGN, ISS_DATA_DFSC_MASK, accesstype};
#[cfg(target_os = "none")]
use hal::arch::current::usertrap::{Arrival, SyncTrap, Syndrome, midr};
#[cfg(target_os = "none")]
use hal::arch::current::vmparam::VM_MAXUSER_ADDRESS;
#[cfg(target_os = "none")]
use hal::syscall::UserRegs;
#[cfg(target_os = "none")]
use hal::vm::param::trunc_page;
#[cfg(target_os = "none")]
use sysdefs::sig::siginfo::{BUS_ADRALN, ILL_BTCFI, ILL_ILLOPC, TRAP_BRKPT, TRAP_TRACE};
#[cfg(target_os = "none")]
use sysdefs::sig::signal::{SIGBUS, SIGILL, SIGTRAP};

#[cfg(target_os = "none")]
use super::{UserFault, enter, fault, kill, signal};

/// `cpu_id_aa64pfr0`: the userland view of `ID_AA64PFR0_EL1`, which the CPU's attach fills
/// from the boot CPU and masks (`cpu_identify_cleanup`), [`id_value`]'s answer and
/// `sysctl machdep.id_aa64pfr0`'s.
pub static CPU_ID_AA64PFR0: AtomicU64 = AtomicU64::new(0);
/// `cpu_id_aa64pfr1`.
pub static CPU_ID_AA64PFR1: AtomicU64 = AtomicU64::new(0);
/// `cpu_id_aa64isar0`.
pub static CPU_ID_AA64ISAR0: AtomicU64 = AtomicU64::new(0);
/// `cpu_id_aa64isar1`.
pub static CPU_ID_AA64ISAR1: AtomicU64 = AtomicU64::new(0);
/// `cpu_id_aa64isar2`.
pub static CPU_ID_AA64ISAR2: AtomicU64 = AtomicU64::new(0);

/// The views' writers among the tests (this module's and the CPU driver's,
/// `dev::arm64::cpu`) take turns: the views are the process's.
#[cfg(test)]
pub(crate) static ID_VIEWS_TEST: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// `emulate_msr`'s answer to a program's read of `S3_0_C0_<crm>_<op2>` (op0 3, op1 0, CRn 0,
/// which the trap checked): the value it is told, `None` for a read the kernel does not answer
/// (then `SIGILL`). The kernel's computed views of the feature registers (`cpu_id_aa64*`),
/// `MPIDR_EL1`'s fixed value (bit 31 is RES1; the topology is not revealed), 0 for the others;
/// `MIDR_EL1` is the CPU's own, read live by `midr`.
pub fn id_value(crm: u8, op2: u8, midr: impl FnOnce() -> u64) -> Option<u64> {
    let id = |a: &AtomicU64| a.load(Ordering::Relaxed);
    #[allow(
        clippy::match_same_arms,
        reason = "the C keeps the cases apart: one switch case per register"
    )]
    Some(match (crm, op2) {
        // MIDR_EL1
        (0, 0) => midr(),
        // MPIDR_EL1: don't reveal the topology to userland. But return a valid value; Bit
        // 31 is RES1.
        (0, 5) => 0x8000_0000,
        // REVIDR_EL1
        (0, 6) => 0,
        // ID_AA64PFR0_EL1
        (4, 0) => id(&CPU_ID_AA64PFR0),
        // ID_AA64PFR1_EL1
        (4, 1) => id(&CPU_ID_AA64PFR1),
        // ID_AA64PFR2_EL1, ID_AA64ZFR0_EL1, ID_AA64SMFR0_EL1
        (4, 2 | 4 | 5) => 0,
        // ID_AA64ISAR0_EL1
        (6, 0) => id(&CPU_ID_AA64ISAR0),
        // ID_AA64ISAR1_EL1
        (6, 1) => id(&CPU_ID_AA64ISAR1),
        // ID_AA64ISAR2_EL1
        (6, 2) => id(&CPU_ID_AA64ISAR2),
        // ID_AA64MMFR0_EL1 .. ID_AA64MMFR4_EL1
        (7, 0..=4) => 0,
        _ => return None,
    })
}

/// `do_el0_sync`'s prologue for the trap `entry` classifies: `hal`'s half (the syndrome, the
/// interrupts, the counter, the frame recorded) on the token the assembly passed, then
/// `refreshcreds` ([`enter`]). The trap and its syndrome go back to `entry`, which matches on
/// the class and hands both to that class's function here.
#[cfg(target_os = "none")]
pub fn begin(a: Arrival) -> (SyncTrap, Syndrome) {
    let r = a.begin();
    enter();
    r
}

/// `EXCP_UNKNOWN` (an undefined instruction, `udf`): the branch predictor flushed, `SIGILL`
/// (`ILL_ILLOPC`) at the pc.
#[cfg(target_os = "none")]
#[allow(
    clippy::needless_pass_by_value,
    reason = "the SyncTrap is one trap's token: its class's handler spends it, so one trap cannot be handed to two handlers"
)]
pub fn undefined(t: SyncTrap, s: Syndrome) {
    crate::dev::machine::cpu::flush_bp();
    signal(SIGILL, s.esr, ILL_ILLOPC, t.pc());
}

/// `EXCP_SVE`: `sve_load(p)` (`hal`).
#[cfg(target_os = "none")]
#[allow(
    clippy::needless_pass_by_value,
    reason = "the SyncTrap is one trap's token: its class's handler spends it, so one trap cannot be handed to two handlers"
)]
pub fn sve(t: SyncTrap) {
    t.sve_load();
}

/// `EXCP_FP_SIMD`, `EXCP_TRAP_FP`: `fpu_load(p)` (`hal`), the thread's FP state loaded at its
/// first FP instruction since its last switch.
#[cfg(target_os = "none")]
#[allow(
    clippy::needless_pass_by_value,
    reason = "the SyncTrap is one trap's token: its class's handler spends it, so one trap cannot be handed to two handlers"
)]
pub fn fpu(t: SyncTrap) {
    t.fp_load();
}

/// `EXCP_BRANCH_TGT` (a BTI fault): the branch predictor flushed, `SIGILL` (`ILL_BTCFI`) at
/// the pc.
#[cfg(target_os = "none")]
#[allow(
    clippy::needless_pass_by_value,
    reason = "the SyncTrap is one trap's token: its class's handler spends it, so one trap cannot be handed to two handlers"
)]
pub fn bti(t: SyncTrap, s: Syndrome) {
    crate::dev::machine::cpu::flush_bp();
    signal(SIGILL, s.esr, ILL_BTCFI, t.pc());
}

/// `EXCP_MSR`: `emulate_msr`, a read of an identification register answered with the value
/// the kernel announces ([`id_value`]) and the instruction skipped, the decode and
/// the register's write `hal`'s on the trap's token (decision 56's U7, amended by the user's
/// lock: the list is the kernel's); any other access falls through to `EXCP_FPAC`'s `SIGILL`
/// (`ILL_ILLOPC`) at the pc, the branch predictor flushed.
#[cfg(target_os = "none")]
pub fn msr(t: SyncTrap, s: Syndrome) {
    let answered = t
        .id_read(s.esr)
        .and_then(|r| id_value(r.crm, r.op2, midr).map(|v| (r, v)));
    match answered {
        Some((r, v)) => t.id_answer(r, v),
        None => fpac(t, s),
    }
}

/// `EXCP_FPAC` (a pointer authentication failure): the branch predictor flushed, `SIGILL`
/// (`ILL_ILLOPC`) at the pc.
#[cfg(target_os = "none")]
#[allow(
    clippy::needless_pass_by_value,
    reason = "the SyncTrap is one trap's token: its class's handler spends it, so one trap cannot be handed to two handlers"
)]
pub fn fpac(t: SyncTrap, s: Syndrome) {
    crate::dev::machine::cpu::flush_bp();
    signal(SIGILL, s.esr, ILL_ILLOPC, t.pc());
}

/// `EXCP_SVC`: `svc_handler`'s machine half (`hal`: the counter, the barrier skipped, the
/// user's interrupts), handing out the trapping thread's registers, which `entry` gives the
/// ABI's handler (`abi::arch::current::svc`): the convention is the ABI's, decision 53.
#[cfg(target_os = "none")]
pub fn svc(t: SyncTrap) -> UserRegs {
    t.svc()
}

/// `EXCP_INSN_ABORT_L`, `EXCP_DATA_ABORT_L` (`exe`: an instruction abort): `udata_abort`, the
/// decode of the syndrome (the branch predictor flushed for a kernel address, an alignment
/// fault's `SIGBUS` at the address), then the fault on the process's map ([`fault`]: the
/// `MAP_STACK` check of the frame's stack pointer first, a fault it cannot serve signalled).
#[cfg(target_os = "none")]
#[allow(
    clippy::cast_possible_truncation,
    reason = "far is an address: 64 bits on the only machine this function is built for"
)]
#[allow(
    clippy::needless_pass_by_value,
    reason = "the SyncTrap is one trap's token: its class's handler spends it, so one trap cannot be handed to two handlers"
)]
pub fn udata_abort(t: SyncTrap, s: Syndrome, exe: bool) {
    let access = accesstype(s.esr, exe);
    let addr = s.far as usize;

    let va = trunc_page(addr);
    if va >= VM_MAXUSER_ADDRESS {
        crate::dev::machine::cpu::flush_bp();
    }

    if s.esr & ISS_DATA_DFSC_MASK == ISS_DATA_DFSC_ALIGN {
        signal(SIGBUS, s.esr, BUS_ADRALN, addr);
        return;
    }

    fault(UserFault {
        sp: t.sp(),
        va,
        access,
        trapno: s.esr,
        addr,
    });
}

/// `EXCP_PC_ALIGN`: the branch predictor flushed, `SIGBUS` (`BUS_ADRALN`) at the pc.
#[cfg(target_os = "none")]
#[allow(
    clippy::needless_pass_by_value,
    reason = "the SyncTrap is one trap's token: its class's handler spends it, so one trap cannot be handed to two handlers"
)]
pub fn pc_align(t: SyncTrap, s: Syndrome) {
    crate::dev::machine::cpu::flush_bp();
    signal(SIGBUS, s.esr, BUS_ADRALN, t.pc());
}

/// `EXCP_SP_ALIGN`: the branch predictor flushed, `SIGBUS` (`BUS_ADRALN`) at the stack
/// pointer.
#[cfg(target_os = "none")]
#[allow(
    clippy::needless_pass_by_value,
    reason = "the SyncTrap is one trap's token: its class's handler spends it, so one trap cannot be handed to two handlers"
)]
pub fn sp_align(t: SyncTrap, s: Syndrome) {
    crate::dev::machine::cpu::flush_bp();
    signal(SIGBUS, s.esr, BUS_ADRALN, t.sp());
}

/// `EXCP_BRK` (`brk`): `SIGTRAP` (`TRAP_BRKPT`) at the pc.
#[cfg(target_os = "none")]
#[allow(
    clippy::needless_pass_by_value,
    reason = "the SyncTrap is one trap's token: its class's handler spends it, so one trap cannot be handed to two handlers"
)]
pub fn breakpoint(t: SyncTrap, s: Syndrome) {
    signal(SIGTRAP, s.esr, TRAP_BRKPT, t.pc());
}

/// `EXCP_SOFTSTP_EL0` (a single step): `SIGTRAP` (`TRAP_TRACE`) at the pc.
#[cfg(target_os = "none")]
#[allow(
    clippy::needless_pass_by_value,
    reason = "the SyncTrap is one trap's token: its class's handler spends it, so one trap cannot be handed to two handlers"
)]
pub fn single_step(t: SyncTrap, s: Syndrome) {
    signal(SIGTRAP, s.esr, TRAP_TRACE, t.pc());
}

/// Any other class (`do_el0_sync`'s `default:`, "USERLAND MUST NOT PANIC MACHINE"): the class,
/// the syndrome and the registers printed, the branch predictor flushed, then the process
/// killed with `SIGILL` under the kernel lock ([`kill`]). Never returns.
#[cfg(target_os = "none")]
#[allow(
    clippy::needless_pass_by_value,
    reason = "the SyncTrap is one trap's token: its class's handler spends it, so one trap cannot be handed to two handlers"
)]
pub fn unknown(t: SyncTrap, s: Syndrome) -> ! {
    // panic("Unknown userland exception %x esr_el1 %lx", exception, esr);
    // only here to debug !?!?
    t.dump(s.class, s.esr);
    crate::dev::machine::cpu::flush_bp();
    kill(SIGILL)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    /// `emulate_msr`'s sixteen reads (`trap.c:233-299`), by CRm and op2, and what each is told:
    /// the kernel's views, MPIDR's fixed value, zeros, MIDR live; every other read of the
    /// identification space is not answered (`SIGILL`).
    #[test]
    fn the_id_reads_answered_are_the_cs_sixteen() {
        let _g = ID_VIEWS_TEST
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        CPU_ID_AA64PFR0.store(0x1100_0000_0011_1112, Ordering::Relaxed);
        CPU_ID_AA64PFR1.store(0x20, Ordering::Relaxed);
        CPU_ID_AA64ISAR0.store(0x0221_1000_1021_1120, Ordering::Relaxed);
        CPU_ID_AA64ISAR1.store(0x10_0001, Ordering::Relaxed);
        CPU_ID_AA64ISAR2.store(0x3, Ordering::Relaxed);
        const MIDR: u64 = 0x410f_d083;
        let want: [(u8, u8, u64); 16] = [
            (0, 0, MIDR),
            (0, 5, 0x8000_0000),
            (0, 6, 0),
            (4, 0, 0x1100_0000_0011_1112),
            (4, 1, 0x20),
            (4, 2, 0),
            (4, 4, 0),
            (4, 5, 0),
            (6, 0, 0x0221_1000_1021_1120),
            (6, 1, 0x10_0001),
            (6, 2, 0x3),
            (7, 0, 0),
            (7, 1, 0),
            (7, 2, 0),
            (7, 3, 0),
            (7, 4, 0),
        ];
        let mut answered = 0;
        for crm in 0..=15u8 {
            for op2 in 0..=7u8 {
                let w = want
                    .iter()
                    .find(|(c, o, _)| (*c, *o) == (crm, op2))
                    .map(|(_, _, v)| *v);
                assert_eq!(id_value(crm, op2, || MIDR), w, "CRm {crm} op2 {op2}");
                answered += usize::from(w.is_some());
            }
        }
        assert_eq!(answered, 16);
        // MIDR is read only for MIDR's own read.
        assert_eq!(
            id_value(4, 0, || unreachable!()),
            Some(0x1100_0000_0011_1112)
        );
        // Out of the fields' range (the decode never gives these): not answered.
        assert_eq!(id_value(16, 0, || MIDR), None);
        assert_eq!(id_value(0, 8, || MIDR), None);
    }
}
/* </TESTS> */

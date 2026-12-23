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
 * Copyright (c) 2016 Dale Rahn <drahn@dalerahn.com>
 * Copyright (c) 2017 Mark Kettenis <kettenis@openbsd.org>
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
//! arm64's identification registers and `cpu_init`'s writes, `hal::cpu::ident`'s machine
//! half: the thirteen read-only registers `cpu.c` reads to identify a CPU, its cache
//! geometry (`CSSELR_EL1`/`CCSIDR_EL1`), `RNDR`/`RNDRRS`, and the control registers
//! `cpu_init` sets on the running CPU, each feature only when the running CPU's own
//! identification register says it is there.
//!
//! Upstream: sys/arch/arm64/arm64/cpu.c @ 3ce1f3f79392
//! LZ: sys/arch/arm64/arm64/cpu.rs@e8249449d905
//!
//! ## Deviations
//! - Stricter than the C: [`read_ccsidr`] selects and reads with the interrupts masked
//!   (the C's `cpu_identify` does not mask them: an interrupt handler that selected another
//!   cache between the write of `CSSELR_EL1` and the read would change what it reads; none
//!   does).
//! - Stricter than the C: [`cpu_init`] sets pointer authentication, BTI and SVE only when
//!   the caller wants them (the C's test of the kernel's views, `cpu.c:1823-1856`) **and**
//!   the running CPU's own `ID_AA64ISAR1`/`ISAR2`/`PFR1`/`PFR0` has them; the C sets them on
//!   every CPU from the boot CPU's views, so on a CPU without the feature it writes bits that
//!   are reserved there. The keys follow the same rule: the C's `pmap_setpauthkeys` tests
//!   those views at every switch, so a CPU without the registers executes an undefined `msr`
//!   (`docs/OPENBSD_BUGS.md`, row 1041); here `cpu_init` records what this CPU has
//!   (`pauth_claim`).
//! - [`rndr`] answers `None` without trapping when the running CPU's `ID_AA64ISAR0` has no
//!   `RNDR` (the C arms its timeout only when the boot CPU has it, and the timeout runs on
//!   whichever CPU it fires).
//! - Kept from LZ (its listed deviation, OpenBSD's own fault, `cpu.c:1844-1856`): the SVE
//!   setup opens FP together with SVE around its write of `ZCR_EL1` and puts FP's trap back
//!   as it was; the C opens `ZEN` alone and dies with "FP exception in kernel" on a CPU with
//!   SVE (FP traps there on every CPU at this point).
//! - Not in the C: [`cpu_init`] runs once per CPU (a second call is refused before any
//!   register is touched): its first call on each CPU precedes every user thread there, which
//!   its `TTBR0_EL1` and `ZCR_EL1` writes rely on (no user pmap loaded, no FP state live). The
//!   C calls it again from SUSPEND's resume (not configured here).
//!
//! ## Redesign
//! - LZ's `cpu.rs` read each register where it used it (48 `READ_SPECIALREG`s, a macro over
//!   an `unsafe` block, and a dozen blocks of its own). Here the registers the identification
//!   reads are one snapshot ([`read`], one block), the cache geometry and `RNDR` one block
//!   each, and `cpu_init` is one function over a `want` the kernel computes from its views
//!   ([`Enable`]): five blocks, one per register group (`TTBR0`/`TCR`, `SCTLR`'s PAN,
//!   pointer authentication and BTI in one read-modify-write, `DIT`, the SVE window, the
//!   debug registers), each read-modify-write done in its block with the bits to clear and
//!   to set computed in Rust, so no caller outside `hal` writes a system register. The
//!   bits are `hal::cpu::ident::init_plan`'s, host-tested.

use core::arch::asm;

use super::include::armreg::{
    CPACR_FPEN_MASK, CPACR_FPEN_TRAP_EL0, CPACR_ZEN_MASK, CPACR_ZEN_TRAP_ALL1, CPACR_ZEN_TRAP_EL0,
    CSSELR_IND, CSSELR_LEVEL_SHIFT, DBG_MDSCR_TDCC, TCR_A1, tcr_t0sz,
};
use super::include::vmparam::USER_SPACE_BITS;
use core::sync::atomic::{AtomicU32, Ordering};

use crate::cpu::ident::{Enable, IdRegs, InitRefused, init_plan};
use crate::sync::percpu::PerCpu;

/// The running CPU's identification registers (`cpu_identify`'s and `cpu_attach`'s reads).
pub(crate) fn read() -> IdRegs {
    let (midr, mpidr, ctr, clidr): (u64, u64, u64, u64);
    let (isar0, isar1, isar2): (u64, u64, u64);
    let (mmfr0, mmfr1, mmfr2): (u64, u64, u64);
    let (pfr0, pfr1, zfr0): (u64, u64, u64);
    // SAFETY: thirteen `mrs` of registers that are read-only at EL1 and readable on every
    // ARMv8-A CPU: the identification registers (`MIDR`, `MPIDR`, `CTR`, `CLIDR`, the
    // `ID_AA64*` feature registers); `ID_AA64ISAR2`, `ID_AA64MMFR2` and `ID_AA64ZFR0` by
    // their encodings (the assembler may not know their names), which lie in the ID
    // register space that reads as zero where an extension is absent (the reserved ID
    // registers are RAZ at EL1 from ARMv8.0 on). No memory, no stack and no flags are
    // touched.
    unsafe {
        asm!(
            "mrs {midr}, midr_el1",
            "mrs {mpidr}, mpidr_el1",
            "mrs {ctr}, ctr_el0",
            "mrs {clidr}, clidr_el1",
            "mrs {isar0}, id_aa64isar0_el1",
            "mrs {isar1}, id_aa64isar1_el1",
            "mrs {isar2}, s3_0_c0_c6_2",
            "mrs {mmfr0}, id_aa64mmfr0_el1",
            "mrs {mmfr1}, id_aa64mmfr1_el1",
            "mrs {mmfr2}, s3_0_c0_c7_2",
            "mrs {pfr0}, id_aa64pfr0_el1",
            "mrs {pfr1}, id_aa64pfr1_el1",
            "mrs {zfr0}, s3_0_c0_c4_4",
            midr = out(reg) midr,
            mpidr = out(reg) mpidr,
            ctr = out(reg) ctr,
            clidr = out(reg) clidr,
            isar0 = out(reg) isar0,
            isar1 = out(reg) isar1,
            isar2 = out(reg) isar2,
            mmfr0 = out(reg) mmfr0,
            mmfr1 = out(reg) mmfr1,
            mmfr2 = out(reg) mmfr2,
            pfr0 = out(reg) pfr0,
            pfr1 = out(reg) pfr1,
            zfr0 = out(reg) zfr0,
            options(nomem, nostack, preserves_flags),
        );
    }
    IdRegs {
        midr,
        mpidr,
        ctr,
        clidr,
        isar0,
        isar1,
        isar2,
        mmfr0,
        mmfr1,
        mmfr2,
        pfr0,
        pfr1,
        zfr0,
    }
}

/// `CCSIDR_EL1` of cache level `level` (0 for L1), its instruction side when `instruction`.
pub(crate) fn read_ccsidr(level: u32, instruction: bool) -> u64 {
    let csselr =
        (u64::from(level & 0x7) << CSSELR_LEVEL_SHIFT) | if instruction { CSSELR_IND } else { 0 };
    let ccsidr: u64;
    // No interrupt handler runs between the selection and the read on this CPU.
    let _masked = crate::cpu::intr_disable();
    // SAFETY: `CSSELR_EL1` only selects which cache `CCSIDR_EL1` describes (a level below 8
    // and the side bit: the value is masked above); the `isb` makes the selection visible
    // to the read. Nothing else depends on the selector (it is read here only, with the
    // interrupts masked so no other code on this CPU moves it in between). No memory, no
    // stack and no flags are touched.
    unsafe {
        asm!(
            "msr csselr_el1, {sel}",
            "isb",
            "mrs {v}, ccsidr_el1",
            sel = in(reg) csselr,
            v = out(reg) ccsidr,
            options(nomem, nostack, preserves_flags),
        );
    }
    ccsidr
}

/// `__builtin_arm_rndrrs` (`reseeded`) or `__builtin_arm_rndr`: a random number, `None` when
/// the hardware has none to give now or when the running CPU has no `RNDR` at all.
pub(crate) fn rndr(reseeded: bool) -> Option<u64> {
    let val: u64;
    let ok: u64;
    // SAFETY: `ID_AA64ISAR0_EL1` is read first (read-only); `RNDR`/`RNDRRS` (by encoding,
    // the assembler may not know FEAT_RNG) are read only when its `RNDR` field is not zero,
    // so they exist on this CPU and do not trap; they return a value and set the flags
    // (`NZCV`), which `cset` turns into `ok`, so the flags are clobbered (no
    // `preserves_flags`). No memory and no stack are touched.
    unsafe {
        asm!(
            "mrs {v}, id_aa64isar0_el1",
            "ubfx {v}, {v}, #60, #4",
            "mov {ok}, #0",
            "cbz {v}, 3f",
            "cbz {rs}, 1f",
            "mrs {v}, s3_3_c2_c4_1",
            "b 2f",
            "1:",
            "mrs {v}, s3_3_c2_c4_0",
            "2:",
            "cset {ok}, ne",
            "3:",
            v = out(reg) val,
            ok = out(reg) ok,
            rs = in(reg) u64::from(reseeded),
            options(nomem, nostack),
        );
    }
    (ok != 0).then_some(val)
}

/// Whether each CPU (by number) has run `cpu_init`: its first call claims it (see
/// [`cpu_init`]'s premise).
static INITIALIZED: PerCpu<AtomicU32> = PerCpu::new();

/// `cpu_init` on the running CPU (see [`crate::cpu::ident::cpu_init`]), once per CPU: a second
/// call on a CPU is refused before any register is touched.
///
/// **The premise of its blocks.** The first call on each CPU is its `cpu_attach` (the boot
/// CPU, during autoconfiguration, before the first user process exists: `main` starts init
/// after `cpu_configure`) or its hatch (`cpu_init_secondary`, before the CPU runs a thread);
/// any earlier call is a kernel thread's on the boot CPU, which also precedes every user
/// process. So when the blocks run no user pmap is loaded on this CPU (`TTBR0_EL1` holds no
/// user table, so pointing it at the kernel's empty one and changing `T0SZ` loses no
/// translation in use) and no thread's FP or SVE state is live on it (only user threads
/// have one; the kernel is built without FP code). Every later call, which could find either,
/// is refused by the claim.
pub(crate) fn cpu_init(want: Enable) -> Result<(), InitRefused> {
    if INITIALIZED.get().swap(1, Ordering::Relaxed) != 0 {
        return Err(InitRefused);
    }
    let id = read();
    let plan = init_plan(&id, want);

    // The user half: the kernel's empty table, the user address space's size, the ASID from
    // `TTBR1_EL1`; then the TLB flushed.
    let pt0pa = super::pmap::kernel_pt0pa();
    let tcr_clear = tcr_t0sz(0x3f);
    let tcr_set = tcr_t0sz(64 - u64::from(USER_SPACE_BITS)) | TCR_A1;
    // SAFETY: the kernel runs in the upper half (`TTBR1_EL1`); the lower half gets the
    // kernel's own empty level-0 table (`kernel_pt0pa`, which maps nothing) and the user
    // address space's width, with the ASID taken from `TTBR1_EL1`, and the TLB is flushed
    // right after. No user pmap is loaded on this CPU (the function's premise: its first and
    // only call precedes every user process on it), so no translation in use is lost. The
    // kernel's own translations (the upper half) do not change, so no memory the compiler
    // knows of moves; no stack; the `bic`/`orr` leave the flags alone.
    unsafe {
        asm!(
            "msr ttbr0_el1, {pt0}",
            "isb",
            "mrs {t}, tcr_el1",
            "bic {t}, {t}, {clr}",
            "orr {t}, {t}, {set}",
            "msr tcr_el1, {t}",
            pt0 = in(reg) pt0pa,
            clr = in(reg) tcr_clear,
            set = in(reg) tcr_set,
            t = out(reg) _,
            options(nostack, preserves_flags),
        );
    }
    super::cpufunc::cpu_tlb_flush();

    // PAN, pointer authentication and BTI: one read-modify-write of SCTLR_EL1, the bits
    // `init_plan` chose from this CPU's own registers and the wishes.
    let (sctlr_clear, sctlr_set) = (plan.sctlr_clear, plan.sctlr_set);
    // SAFETY: each bit set or cleared is one this CPU implements (its ID register, read
    // above, has the feature): clearing `SPAN` makes every exception entry to EL1 set
    // PSTATE.PAN, after which the kernel reaches user memory only through the unprivileged
    // `ldtr`/`sttr` of the user copies (`copy.S`), which PAN does not stop; `EPAN` extends
    // PAN to execute-only user pages; the pointer authentication keys' enables change only
    // what the `PAC*`/`AUT*` instructions do, and the kernel is built without pointer
    // authentication (the keys are each process's, loaded by the pmap's switch); `BT0`/`BT1`
    // only make `PACIxSP` stricter branch targets. No memory the compiler knows of, no stack,
    // the flags alone.
    unsafe {
        asm!(
            "mrs {s}, sctlr_el1",
            "bic {s}, {s}, {clr}",
            "orr {s}, {s}, {set}",
            "msr sctlr_el1, {s}",
            clr = in(reg) sctlr_clear,
            set = in(reg) sctlr_set,
            s = out(reg) _,
            options(nostack, preserves_flags),
        );
    }

    // DIT, when this CPU has it.
    if plan.dit {
        // SAFETY: data independent timing exists on this CPU (its ID_AA64PFR0, above) and
        // changes only the timing of instructions, not their results. No memory, no stack;
        // PSTATE.DIT is not one of the flags the compiler tracks.
        unsafe { asm!(".arch armv8.4-a", "msr dit, #1", options(nomem, nostack)) };
    }

    // SVE's default 128-bit vector length, when wanted and this CPU has SVE.
    if plan.sve {
        // SAFETY: SVE exists on this CPU (its ID_AA64PFR0, `init_plan`). FP and SVE are
        // opened at EL1 just long enough to write `ZCR_EL1` (by encoding: the assembler wants
        // SVE for the name; the vector length 128 bits, `LEN` 0), then SVE traps again from
        // EL0 and EL1 and FP's trap is put back as it was read (a write of `ZCR_EL1` traps
        // while FP does, and FP traps here on every CPU: the module's deviations). Between
        // the two writes of `CPACR_EL1` only `ZCR_EL1` is written. No thread's FP or SVE
        // state is live on this CPU (the function's premise: its first and only call
        // precedes every user thread on it; the kernel is built without FP code), and EL0
        // stays trapped throughout, so no FP or SVE state is seen or lost through the
        // window. No memory the compiler knows of, no stack, the flags alone.
        unsafe {
            asm!(
                "mrs {c}, cpacr_el1",
                "and {f}, {c}, {fpen}",
                "bic {c}, {c}, {zfmask}",
                "orr {c}, {c}, {open}",
                "msr cpacr_el1, {c}",
                "isb",
                "msr s3_0_c1_c2_0, xzr",
                "bic {c}, {c}, {zfmask}",
                "orr {c}, {c}, {f}",
                "orr {c}, {c}, {zclosed}",
                "msr cpacr_el1, {c}",
                "isb",
                c = out(reg) _,
                f = out(reg) _,
                fpen = in(reg) CPACR_FPEN_MASK,
                zfmask = in(reg) CPACR_ZEN_MASK | CPACR_FPEN_MASK,
                open = in(reg) CPACR_ZEN_TRAP_EL0 | CPACR_FPEN_TRAP_EL0,
                zclosed = in(reg) CPACR_ZEN_TRAP_ALL1,
                options(nostack, preserves_flags),
            );
        }
    }

    // The keys this CPU has, for the pmap's switch (`pmap_setpauthkeys`).
    super::pmap::pauth_claim(plan.addr_keys, plan.generic_key);

    // The debug registers.
    // SAFETY: the monitor debug registers' reset state with EL0 accesses to the debug
    // communication channel trapped (`TDCC`), and the OS lock released (`OSLAR_EL1` 0);
    // every ARMv8-A CPU has both registers, and neither touches memory, the stack or the
    // flags.
    unsafe {
        asm!(
            "msr mdscr_el1, {m}",
            "msr oslar_el1, xzr",
            m = in(reg) DBG_MDSCR_TDCC,
            options(nomem, nostack, preserves_flags),
        );
    }
    Ok(())
}

/* </CODE> */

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
//! The identification of the executing CPU: its identification registers as one snapshot
//! ([`read`]), its caches' geometry ([`read_ccsidr`]), `RNDR` ([`rndr`]), the control
//! registers `cpu_init` sets on it ([`cpu_init`], each feature only when this CPU has it), the
//! Spectre-BHB table its returns to user mode install ([`set_bhb_mitigation`]) and the
//! `AT_HWCAP` bits ([`hwcap`]), for the kernel's `cpu(4)` (`kernel::dev::arm64::cpu`, N7.2c
//! c2); and, as far as `hal`'s own machine code depends on the identification,
//! `cpu.c`'s choice of the CVE-2025-10263 workaround (`cpu_mitigate_cve_2025_10263`),
//! which decides whether every broadcast TLB invalidation of the pmap is issued twice. The
//! list of affected processors and the rule that turns each CPU's identification into the
//! machine's setting are here, host-tested; the setting itself is the pmap's
//! (`arch/arm64/pmap/cpufunc.rs`, `REPEAT_TLBI`), whose only writer reads the model from the
//! running CPU's register ([`settle_tlbi_repeat`]). arm64 and the host (the list and the rule); amd64's shootdown is an IPI and has no
//! such erratum (N10).
//!
//! Upstream: sys/arch/arm64/arm64/cpu.c @ 3ce1f3f79392
//! LZ: sys/arch/arm64/arm64/cpu.rs@e8249449d905
//!
//! What the C does: every broadcast invalidation (`cpufunc_asm.S`'s four `cpu_tlb_flush*`;
//! `locore.S`'s `start_mmu`, which every CPU runs, the spin-table hatch included through its
//! `bl start_mmu` at `:448`, its `switch_mmu_kernel`, and `HIBERNATE`'s `cpu_park`,
//! `:471-520`, not configured here) is `tlbi; dsb ish` twice, the second pair between `CODEPATCH_START` and
//! `CODEPATCH_END(CPTAG_REPEAT_TLBI)`; `cpu_identify` calls `cpu_mitigate_cve_2025_10263(ci)`
//! on each CPU as it identifies (the boot CPU at its attach, each secondary on itself in
//! `cpu_init_secondary`), and for a processor not on the list `codepatch_nop` overwrites the
//! repeat with NOPs in the kernel text, for the whole machine. Before any identification the
//! repeat runs.
//!
//! ## Deviations
//! - U31 (the user, 2026-11-28: "corrige todos los bugs de LZ y/o OpenBSD y documéntalo"):
//!   on a machine with one listed CPU the repeat is on once that CPU has identified, in
//!   either order. The C (`cpu.c:641`, `codepatch_nop(CPTAG_REPEAT_TLBI)` for every CPU the
//!   switch does not return for) NOPs the repeat in the text for the whole machine as soon as
//!   one unlisted CPU identifies, and nothing writes it back, so on a machine with unlike
//!   cores the listed one runs without the workaround whichever identifies first: an unlisted
//!   little core after a Cortex-X2 patches it out under the X2; an unlisted boot CPU (a
//!   Cortex-A510 r1p2, say) patches it out at cpu0's identification, before the X2 beside it
//!   starts, and the X2's own identification returns without restoring it. Here the flag only
//!   rises ([`TlbiRepeat::settle`], one `fetch_max`): `NotNeeded` while no listed CPU has
//!   identified, `Needed` from the first one on, so both orders end with the repeat. Stricter
//!   than the C on such machines only, the same on every machine whose cores are all listed
//!   or all unlisted (QEMU's Cortex-A72: unlisted; `neoverse-n2`: listed).
//! - Kept from the C: between an application processor's start and its own identification,
//!   a machine whose boot CPU is unlisted runs without the repeat, while the new CPU, which
//!   may be a listed one, already takes part in the broadcasts (in the C the text stays
//!   patched after it too, U31).
//!
//! ## Redesign
//! - No code is patched (LZ computed the choice and dropped it, `let _ = keep;`, so no CPU
//!   ever had the repeat and no `unported!` said so: N7.2c c0, U30). The repeat is a branch
//!   in each broadcast flush on a flag of the pmap ([`TlbiRepeat`]), settled by `hal` from the
//!   running CPU's own `MIDR_EL1`: no caller passes a model (the pmap's writer reads the
//!   register itself; only the tests hand a `TlbiRepeat` of their own a value), so no safe code can switch the
//!   repeat off for a CPU that needs it, and the pmap's soundness argument ("after the
//!   flush's `dsb ish` no CPU holds the old translation") rests on this list alone. A real
//!   code patch (the C's shape: a `.codepatch` section, a writable alias of the kernel text,
//!   an instruction-cache sync, self-modifying code under `asm!` blocks the compiler inlines)
//!   would have cost four to six `unsafe` sites; the flag costs none.
//! - The three states are ordered so that settling is one `fetch_max`: `Unknown` (0, the
//!   repeat, before any identification), `NotNeeded` (1) and `Needed` (2); an unlisted CPU
//!   raises 0 to 1, a listed one anything to 2, and nothing lowers the flag.
//! - `cpu.c`'s `CPU_IMPL_*`, `CPU_PART_*` and `CPU_IMPL`/`CPU_PART`/`CPU_VAR`/`CPU_REV` the
//!   list needs are written here under LZ's names (the kernel's `cpu(4)` keeps its own whole
//!   table for the identification lines).
//! - N7.2c c2: LZ's `cpu.rs` read every identification and control register itself
//!   (`READ_SPECIALREG`/`WRITE_SPECIALREG` over `unsafe` blocks, a dozen `asm!` of its own).
//!   The kernel's driver, which holds no `unsafe`, reads them here: [`read`] is the thirteen
//!   registers `cpu_identify` and `cpu_attach` read, as one value ([`IdRegs`]); the C's
//!   decisions that read the kernel's views (`cpu_init`'s pointer authentication, BTI and SVE,
//!   `pmap_setpauthkeys`'s generic key) are its [`Enable`] argument, every other bit `hal`
//!   decides from the running CPU's own registers, and a wanted feature the running CPU
//!   lacks is not set (P79: no caller can set a reserved bit). The Spectre-BHB choice moves
//!   here from `arch/arm64/exception.rs` ([`BhbMitigation`], host-compiled), whose
//!   `set_bhb_mitigation` stays the machine's. The
//!   `AT_HWCAP` bits are arm64's `<machine/elf.h>` ([`hwcap`]), which the host compiles too,
//!   as `hal::cpu::timer` re-exports `<machine/timetc.h>`.

use core::sync::atomic::{AtomicU8, Ordering};

/// `CPU_IMPL_ARM`.
pub const CPU_IMPL_ARM: u64 = 0x41;
/// `CPU_IMPL_NVIDIA`.
pub const CPU_IMPL_NVIDIA: u64 = 0x4e;
/// `CPU_IMPL_QCOM`.
pub const CPU_IMPL_QCOM: u64 = 0x51;
/// `CPU_IMPL_MICROSOFT`.
pub const CPU_IMPL_MICROSOFT: u64 = 0x6d;

/// The parts (`CPU_PART_*`) the list names.
pub mod part {
    /// `CPU_PART_CORTEX_A55`.
    pub const CORTEX_A55: u64 = 0xd05;
    /// `CPU_PART_CORTEX_A76`.
    pub const CORTEX_A76: u64 = 0xd0b;
    /// `CPU_PART_NEOVERSE_N1`.
    pub const NEOVERSE_N1: u64 = 0xd0c;
    /// `CPU_PART_CORTEX_A77`.
    pub const CORTEX_A77: u64 = 0xd0d;
    /// `CPU_PART_CORTEX_A76AE`.
    pub const CORTEX_A76AE: u64 = 0xd0e;
    /// `CPU_PART_NEOVERSE_V1`.
    pub const NEOVERSE_V1: u64 = 0xd40;
    /// `CPU_PART_CORTEX_A78`.
    pub const CORTEX_A78: u64 = 0xd41;
    /// `CPU_PART_CORTEX_A78AE`.
    pub const CORTEX_A78AE: u64 = 0xd42;
    /// `CPU_PART_CORTEX_X1`.
    pub const CORTEX_X1: u64 = 0xd44;
    /// `CPU_PART_CORTEX_A510`.
    pub const CORTEX_A510: u64 = 0xd46;
    /// `CPU_PART_CORTEX_X2`.
    pub const CORTEX_X2: u64 = 0xd48;
    /// `CPU_PART_NEOVERSE_N2`.
    pub const NEOVERSE_N2: u64 = 0xd49;
    /// `CPU_PART_CORTEX_A78C`.
    pub const CORTEX_A78C: u64 = 0xd4b;
    /// `CPU_PART_CORTEX_X1C`.
    pub const CORTEX_X1C: u64 = 0xd4c;
    /// `CPU_PART_CORTEX_X3`.
    pub const CORTEX_X3: u64 = 0xd4e;
    /// `CPU_PART_NEOVERSE_V2`.
    pub const NEOVERSE_V2: u64 = 0xd4f;
    /// `CPU_PART_CORTEX_X4`.
    pub const CORTEX_X4: u64 = 0xd82;
    /// `CPU_PART_NEOVERSE_V3AE`.
    pub const NEOVERSE_V3AE: u64 = 0xd83;
    /// `CPU_PART_NEOVERSE_V3`.
    pub const NEOVERSE_V3: u64 = 0xd84;
    /// `CPU_PART_CORTEX_X925`.
    pub const CORTEX_X925: u64 = 0xd85;
    /// `CPU_PART_C1_ULTRA`.
    pub const C1_ULTRA: u64 = 0xd8c;
    /// `CPU_PART_C1_PREMIUM`.
    pub const C1_PREMIUM: u64 = 0xd90;

    // NVIDIA
    /// `CPU_PART_OLYMPUS`.
    pub const OLYMPUS: u64 = 0x010;

    // Qualcomm
    /// `CPU_PART_KRYO400_GOLD`.
    pub const KRYO400_GOLD: u64 = 0x804;
    /// `CPU_PART_KRYO400_SILVER`.
    pub const KRYO400_SILVER: u64 = 0x805;
}

use part::{
    C1_PREMIUM, C1_ULTRA, CORTEX_A55, CORTEX_A76, CORTEX_A76AE, CORTEX_A77, CORTEX_A78,
    CORTEX_A78AE, CORTEX_A78C, CORTEX_A510, CORTEX_X1, CORTEX_X1C, CORTEX_X2, CORTEX_X3, CORTEX_X4,
    CORTEX_X925, KRYO400_GOLD, KRYO400_SILVER, NEOVERSE_N1, NEOVERSE_N2, NEOVERSE_V1, NEOVERSE_V2,
    NEOVERSE_V3, NEOVERSE_V3AE, OLYMPUS,
};

/// The running CPU's identification registers, read at once ([`read`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IdRegs {
    /// `MIDR_EL1`: the implementer, variant, part and revision.
    pub midr: u64,
    /// `MPIDR_EL1`: the affinity, the CPU's id in the firmware's tables.
    pub mpidr: u64,
    /// `CTR_EL0`: the cache type.
    pub ctr: u64,
    /// `CLIDR_EL1`: the cache levels.
    pub clidr: u64,
    /// `ID_AA64ISAR0_EL1`.
    pub isar0: u64,
    /// `ID_AA64ISAR1_EL1`.
    pub isar1: u64,
    /// `ID_AA64ISAR2_EL1`.
    pub isar2: u64,
    /// `ID_AA64MMFR0_EL1`.
    pub mmfr0: u64,
    /// `ID_AA64MMFR1_EL1`.
    pub mmfr1: u64,
    /// `ID_AA64MMFR2_EL1`.
    pub mmfr2: u64,
    /// `ID_AA64PFR0_EL1`.
    pub pfr0: u64,
    /// `ID_AA64PFR1_EL1`.
    pub pfr1: u64,
    /// `ID_AA64ZFR0_EL1` (zero without SVE).
    pub zfr0: u64,
}

impl IdRegs {
    /// Every register zero.
    pub const ZERO: Self = Self {
        midr: 0,
        mpidr: 0,
        ctr: 0,
        clidr: 0,
        isar0: 0,
        isar1: 0,
        isar2: 0,
        mmfr0: 0,
        mmfr1: 0,
        mmfr2: 0,
        pfr0: 0,
        pfr1: 0,
        zfr0: 0,
    };
}

/// The decisions that the C takes from the kernel's views of the boot CPU's registers, in
/// `cpu_init` and, for the generic key, at every `pmap_setpauthkeys`
/// (`cpu_id_aa64isar1`/`isar2`, `pfr1`, `pfr0`, after `cpu_attach`'s masks: the Lenovo X13s's
/// pointer authentication is off there, `cpu.c:1748`): what the kernel wants
/// switched on. `hal` switches each on only where the running CPU has it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "one switch per feature of the CPU, as the C's tests"
)]
pub struct Enable {
    /// Pointer authentication's keys (`SCTLR_EnIA`, `EnDA`, `EnIB`, `EnDB`).
    pub pauth: bool,
    /// The generic key, which `PACGA` signs data with (no enable bit: its registers are loaded
    /// at each switch or left alone).
    pub pacga: bool,
    /// BTI's strict `PACIxSP` (`SCTLR_BT0`, `BT1`).
    pub bti: bool,
    /// SVE's default vector length (`ZCR_EL1`).
    pub sve: bool,
}

/// The Spectre-BHB mitigation `cpu_mitigate_spectre_bhb` chooses for a CPU: one of the
/// trampoline tables of arm64's `trampoline.S` (`trampoline_vectors_*`), numbered in its
/// order (the table's offset is the number times the table's size, `arch/arm64/exception.rs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BhbMitigation {
    /// `trampoline_vectors_none`: nothing (not vulnerable, or `ECBHB`, `CSV2_HCXT`).
    None = 0,
    /// `trampoline_vectors_loop_8`: Cortex-A57, A72.
    Loop8 = 1,
    /// `trampoline_vectors_loop_11`: Ampere-1 AC03.
    Loop11 = 2,
    /// `trampoline_vectors_loop_24`: Cortex-A76, A76AE, A77, Neoverse N1.
    Loop24 = 3,
    /// `trampoline_vectors_loop_32`: Cortex-A78 and its siblings, X1, X2, A710, Neoverse
    /// N2, V1.
    Loop32 = 4,
    /// `trampoline_vectors_loop_132`: Cortex-X3, X4, X925, Neoverse V2, V3, V3AE.
    Loop132 = 5,
    /// `trampoline_vectors_psci_hvc`: the firmware's `SMCCC_ARCH_WORKAROUND_3` through `hvc`.
    PsciHvc = 6,
    /// `trampoline_vectors_psci_smc`: the same through `smc`.
    PsciSmc = 7,
    /// `trampoline_vectors_clrbhb`: the `clrbhb` instruction.
    Clrbhb = 8,
}

/// A second [`cpu_init`] on a CPU: refused before any register is touched (the first call on
/// each CPU precedes every user thread on it; a later one could find a user pmap loaded or a
/// thread's FP state live, which its writes would break).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitRefused;

/// What `cpu_init` writes on a CPU: the `SCTLR_EL1` bits to clear and to set, and whether DIT
/// and SVE's vector length are set ([`init_plan`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "one per register the CPU may have, as the C's tests"
)]
pub struct InitPlan {
    /// `SCTLR_SPAN` when the CPU has PAN.
    pub sctlr_clear: u64,
    /// `SCTLR_EPAN` (EPAN), the four pointer authentication enables, `SCTLR_BT0`/`BT1`.
    pub sctlr_set: u64,
    /// `msr dit, #1`.
    pub dit: bool,
    /// `ZCR_EL1`'s default vector length.
    pub sve: bool,
    /// The four address keys' registers are there and enabled: the pmap's switch loads them.
    pub addr_keys: bool,
    /// The generic key's registers are there and wanted: the same.
    pub generic_key: bool,
}

/// `cpu_init`'s choices for the CPU whose registers are `id`, under the kernel's `want`
/// (P79): PAN and EPAN, and DIT, from `id` alone (`cpu.c:1812-1821`); pointer authentication,
/// BTI and SVE only when wanted (the C's test of the kernel's views, `cpu.c:1822-1856`) **and**
/// present in `id` (any of the three PAC algorithms, `BT`, `SVE`), and so the generic key (any
/// of the three algorithms' `GPA`, `GPI`, `GPA3`: `pmap_setpauthkeys`'s second test).
pub fn init_plan(id: &IdRegs, want: Enable) -> InitPlan {
    use armreg::{
        ID_AA64ISAR1_APA_MASK, ID_AA64ISAR1_APA_PAC, ID_AA64ISAR1_API_MASK, ID_AA64ISAR1_API_PAC,
        ID_AA64ISAR1_GPA_IMPL, ID_AA64ISAR1_GPA_MASK, ID_AA64ISAR1_GPI_IMPL, ID_AA64ISAR1_GPI_MASK,
        ID_AA64ISAR2_APA3_MASK, ID_AA64ISAR2_APA3_PAC, ID_AA64ISAR2_GPA3_IMPL,
        ID_AA64ISAR2_GPA3_MASK, ID_AA64MMFR1_PAN_EPAN, ID_AA64MMFR1_PAN_IMPL,
        ID_AA64MMFR1_PAN_MASK, ID_AA64PFR0_DIT_IMPL, ID_AA64PFR0_DIT_MASK, ID_AA64PFR0_SVE_IMPL,
        ID_AA64PFR0_SVE_MASK, ID_AA64PFR1_BT_IMPL, ID_AA64PFR1_BT_MASK, SCTLR_BT0, SCTLR_BT1,
        SCTLR_EPAN, SCTLR_EnDA, SCTLR_EnDB, SCTLR_EnIA, SCTLR_EnIB, SCTLR_SPAN,
    };
    let mut p = InitPlan::default();
    let pan = id.mmfr1 & ID_AA64MMFR1_PAN_MASK;
    if pan >= ID_AA64MMFR1_PAN_IMPL {
        p.sctlr_clear |= SCTLR_SPAN;
        if pan >= ID_AA64MMFR1_PAN_EPAN {
            p.sctlr_set |= SCTLR_EPAN;
        }
    }
    let pauth = id.isar1 & ID_AA64ISAR1_APA_MASK >= ID_AA64ISAR1_APA_PAC
        || id.isar1 & ID_AA64ISAR1_API_MASK >= ID_AA64ISAR1_API_PAC
        || id.isar2 & ID_AA64ISAR2_APA3_MASK >= ID_AA64ISAR2_APA3_PAC;
    if want.pauth && pauth {
        p.sctlr_set |= SCTLR_EnIA | SCTLR_EnDA | SCTLR_EnIB | SCTLR_EnDB;
        p.addr_keys = true;
    }
    let pacga = id.isar1 & ID_AA64ISAR1_GPA_MASK >= ID_AA64ISAR1_GPA_IMPL
        || id.isar1 & ID_AA64ISAR1_GPI_MASK >= ID_AA64ISAR1_GPI_IMPL
        || id.isar2 & ID_AA64ISAR2_GPA3_MASK >= ID_AA64ISAR2_GPA3_IMPL;
    p.generic_key = want.pacga && pacga;
    if want.bti && id.pfr1 & ID_AA64PFR1_BT_MASK >= ID_AA64PFR1_BT_IMPL {
        p.sctlr_set |= SCTLR_BT0 | SCTLR_BT1;
    }
    p.dit = id.pfr0 & ID_AA64PFR0_DIT_MASK >= ID_AA64PFR0_DIT_IMPL;
    p.sve = want.sve && id.pfr0 & ID_AA64PFR0_SVE_MASK >= ID_AA64PFR0_SVE_IMPL;
    p
}

/// `REPEAT_TLBI`'s value before any CPU has identified: the repeat runs (the C's text before
/// `codepatch_nop`).
const UNKNOWN: u8 = 0;
/// Every CPU identified so far is unlisted: the repeat is skipped.
const NOT_NEEDED: u8 = 1;
/// A listed CPU has identified: the repeat runs, for good.
const NEEDED: u8 = 2;

/// Whether the broadcast TLB invalidations are issued twice (`CPTAG_REPEAT_TLBI`): one byte
/// that only rises, `Unknown` -> `NotNeeded` -> `Needed` or `Unknown` -> `Needed` (see the
/// module's redesign). The pmap holds the machine's instance; tests make their own.
#[cfg_attr(not(target_os = "none"), allow(dead_code))] // the pmap's is arm64's; the host has the tests'
pub(crate) struct TlbiRepeat(AtomicU8);

#[cfg_attr(not(target_os = "none"), allow(dead_code))] // as the type
impl TlbiRepeat {
    /// The state before any identification: the repeat.
    pub(crate) const fn new() -> Self {
        Self(AtomicU8::new(UNKNOWN))
    }

    /// `cpu_mitigate_cve_2025_10263(ci)` for the CPU whose `MIDR_EL1` is `midr`: a listed
    /// processor makes the repeat stay for good; an unlisted one switches it off only while
    /// no listed one has identified (the module's first deviation, U31).
    ///
    /// `Relaxed`: the byte publishes no other data, every CPU sees its one modification
    /// order, and a secondary processor settles it before its `CPUF_IDENTIFIED` release
    /// store, so the boot CPU, which waits for that flag with an acquire load, reads the
    /// value the secondary left.
    pub(crate) fn settle(&self, midr: u64) {
        let state = if tlbi_repeat_needed(midr) {
            NEEDED
        } else {
            NOT_NEEDED
        };
        self.0.fetch_max(state, Ordering::Relaxed);
    }

    /// Whether the flushes issue the second `tlbi; dsb ish`: every state but `NotNeeded`.
    #[inline]
    pub(crate) fn repeat(&self) -> bool {
        self.0.load(Ordering::Relaxed) != NOT_NEEDED
    }
}

/// `CPU_IMPL(midr)`: the implementer.
pub(crate) const fn cpu_impl(midr: u64) -> u64 {
    (midr >> 24) & 0xff
}

/// `CPU_PART(midr)`: the primary part number.
pub(crate) const fn cpu_part(midr: u64) -> u64 {
    (midr >> 4) & 0xfff
}

/// `CPU_VAR(midr)`: the variant (the `r` of `rNpM`).
pub(crate) const fn cpu_var(midr: u64) -> u64 {
    (midr >> 20) & 0xf
}

/// `CPU_REV(midr)`: the revision (the `p` of `rNpM`).
pub(crate) const fn cpu_rev(midr: u64) -> u64 {
    midr & 0xf
}

/// The list of `cpu_mitigate_cve_2025_10263`: whether the processor whose `MIDR_EL1` is
/// `midr` needs the broadcast TLB invalidations repeated. Vulnerable: Arm's C1-Premium,
/// C1-Ultra, Cortex-A76, A76AE, A77, A78, A78AE, A78C, X1, X1C, X2, X3, X4, X925 and
/// Neoverse N1, N2, V1, V2, V3, V3AE, NVIDIA's Olympus, Qualcomm's Kryo 4xx Gold (Cortex-A76
/// derived) and Microsoft's Neoverse N2. Not vulnerable, but the repeat works around an
/// erratum: Cortex-A55 (#2441007), Kryo 4xx Silver (A55 derived, so #2441007 probably
/// applies) and Cortex-A510 before r1p2 (#2441009).
pub const fn tlbi_repeat_needed(midr: u64) -> bool {
    let part = cpu_part(midr);
    match cpu_impl(midr) {
        CPU_IMPL_ARM => match part {
            // Vulnerable, and (the Cortex-A55, not vulnerable) the repeat works around
            // erratum #2441007.
            C1_PREMIUM | C1_ULTRA | CORTEX_A76 | CORTEX_A76AE | CORTEX_A77 | CORTEX_A78
            | CORTEX_A78AE | CORTEX_A78C | CORTEX_X1 | CORTEX_X1C | CORTEX_X2 | CORTEX_X3
            | CORTEX_X4 | CORTEX_X925 | NEOVERSE_N1 | NEOVERSE_N2 | NEOVERSE_V1 | NEOVERSE_V2
            | NEOVERSE_V3 | NEOVERSE_V3AE | CORTEX_A55 => true,
            // Not vulnerable, but the repeat works around erratum #2441009 (fixed in r1p2).
            CORTEX_A510 => {
                let var = cpu_var(midr);
                var == 0 || (var == 1 && cpu_rev(midr) < 2)
            }
            _ => false,
        },
        CPU_IMPL_NVIDIA => part == OLYMPUS,
        CPU_IMPL_QCOM => matches!(part, KRYO400_GOLD | KRYO400_SILVER),
        CPU_IMPL_MICROSOFT => part == NEOVERSE_N2,
        _ => false,
    }
}

/// `cpu_mitigate_cve_2025_10263(ci)`, called by `cpu_identify` on the CPU that identifies:
/// settles the pmap's repeat from this CPU's own `MIDR_EL1`, which the pmap's writer reads.
#[cfg(target_os = "none")]
pub fn settle_tlbi_repeat() {
    crate::arch::current::pmap::cpufunc::settle_tlbi_repeat();
}

/// [`settle_tlbi_repeat`] on the host: its pmap issues no invalidation, so nothing is settled.
#[cfg(not(target_os = "none"))]
pub fn settle_tlbi_repeat() {}

/// The running CPU's identification registers (`READ_SPECIALREG` of `midr_el1`,
/// `mpidr_el1`, `ctr_el0`, `clidr_el1` and the nine `id_aa64*`), at once.
pub fn read() -> IdRegs {
    crate::arch::current::ident::read()
}

/// `CCSIDR_EL1` of the running CPU's cache level `level` (0 for L1; `CSSELR_EL1`'s level is
/// the level minus one), its instruction side when `instruction`: `cpu_identify`'s cache
/// lines. The selection and the read are made with the interrupts masked.
pub fn read_ccsidr(level: u32, instruction: bool) -> u64 {
    crate::arch::current::ident::read_ccsidr(level, instruction)
}

/// `__builtin_arm_rndrrs()` (`reseeded`) or `__builtin_arm_rndr()`: a random number from the
/// running CPU, `None` when the hardware has none to give now or the CPU has no `RNDR`
/// (`hal` reads its `ID_AA64ISAR0` first).
pub fn rndr(reseeded: bool) -> Option<u64> {
    crate::arch::current::ident::rndr(reseeded)
}

/// `cpu_init()` on the running CPU, once per CPU (a second call is [`InitRefused`]): the user
/// half's table and size (`TTBR0_EL1`, `TCR_EL1`'s `T0SZ` and `A1`) and a TLB flush; then
/// [`init_plan`]'s bits (PAN and EPAN and DIT when this CPU has them; pointer
/// authentication, BTI and SVE's default vector length when `want` asks for them and this
/// CPU has them); the debug registers' reset state and the OS lock released. The pointer
/// authentication keys themselves are a process's: the pmap's switch loads those the plan
/// says this CPU has.
pub fn cpu_init(want: Enable) -> Result<(), InitRefused> {
    crate::arch::current::ident::cpu_init(want)
}

/// `ci->ci_trampoline_vectors = (vaddr_t)trampoline_vectors_<m>`, the table the returns to
/// user mode of the CPU whose core it is install (`cpu_mitigate_spectre_bhb`), and its read.
#[cfg(target_os = "none")]
pub use crate::arch::current::exception::{bhb_mitigation, set_bhb_mitigation};
/// The host double's register file (tests), and the table choice recorded in the core.
#[cfg(not(target_os = "none"))]
pub use crate::arch::current::ident::{
    HostIdRegs, bhb_mitigation, regs, set_bhb_mitigation, set_regs,
};

/// `<machine/armreg.h>`'s fields, arm64's, on the host.
#[cfg(not(target_os = "none"))]
pub use crate::arch::current::armreg;
/// `<machine/elf.h>`'s bits, arm64's, on the host.
#[cfg(not(target_os = "none"))]
pub use crate::arch::current::elf as hwcap;
/// `<machine/armreg.h>`'s fields (the `ID_AA64*` features, `CTR_EL0`, `CLIDR_EL1`,
/// `CCSIDR_EL1`, `MPIDR_EL1`'s affinity) the kernel's `cpu(4)` decodes the registers with.
#[cfg(target_os = "none")]
pub use crate::arch::current::include::armreg;

/// `<machine/elf.h>`'s `AT_HWCAP` and `AT_HWCAP2` bits (`HWCAP_*`, `HWCAP2_*`), which
/// `cpu_identify_cleanup` computes from the identification registers.
#[cfg(target_os = "none")]
pub use crate::arch::current::include::elf as hwcap;
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    /// `CPU_IMPL_APPLE`.
    const CPU_IMPL_APPLE: u64 = 0x61;
    /// `CPU_PART_CORTEX_A72` (QEMU's default `cortex-a72`; not on the list).
    const CORTEX_A72: u64 = 0xd08;
    /// `CPU_PART_CORTEX_A710` (not on the list).
    const CORTEX_A710: u64 = 0xd47;
    /// `CPU_PART_FIRESTORM` (Apple; not on the list).
    const FIRESTORM: u64 = 0x023;

    /// `MIDR_EL1` of implementer `imp`, variant `var`, part `part`, revision `rev` (the
    /// architecture field 0xf, as every ARMv8 core reports).
    const fn midr(imp: u64, var: u64, part: u64, rev: u64) -> u64 {
        (imp << 24) | (var << 20) | (0xf << 16) | (part << 4) | rev
    }

    #[test]
    fn the_fields_decode_as_the_cs_macros() {
        // QEMU's cortex-a72 r0p3.
        let m = 0x410f_d083;
        assert_eq!(cpu_impl(m), CPU_IMPL_ARM);
        assert_eq!(cpu_part(m), CORTEX_A72);
        assert_eq!(cpu_var(m), 0);
        assert_eq!(cpu_rev(m), 3);
        assert_eq!(midr(CPU_IMPL_ARM, 0, CORTEX_A72, 3), m);
    }

    /// The list of `cpu.c:570-639`, one row per case of its switch, then the unlisted parts
    /// (the default `codepatch_nop`).
    #[test]
    fn the_list_is_the_cs() {
        let rows: &[(u64, u64, bool)] = &[
            (CPU_IMPL_ARM, C1_PREMIUM, true),
            (CPU_IMPL_ARM, C1_ULTRA, true),
            (CPU_IMPL_ARM, CORTEX_A76, true),
            (CPU_IMPL_ARM, CORTEX_A76AE, true),
            (CPU_IMPL_ARM, CORTEX_A77, true),
            (CPU_IMPL_ARM, CORTEX_A78, true),
            (CPU_IMPL_ARM, CORTEX_A78AE, true),
            (CPU_IMPL_ARM, CORTEX_A78C, true),
            (CPU_IMPL_ARM, CORTEX_X1, true),
            (CPU_IMPL_ARM, CORTEX_X1C, true),
            (CPU_IMPL_ARM, CORTEX_X2, true),
            (CPU_IMPL_ARM, CORTEX_X3, true),
            (CPU_IMPL_ARM, CORTEX_X4, true),
            (CPU_IMPL_ARM, CORTEX_X925, true),
            (CPU_IMPL_ARM, NEOVERSE_N1, true),
            (CPU_IMPL_ARM, NEOVERSE_N2, true),
            (CPU_IMPL_ARM, NEOVERSE_V1, true),
            (CPU_IMPL_ARM, NEOVERSE_V2, true),
            (CPU_IMPL_ARM, NEOVERSE_V3, true),
            (CPU_IMPL_ARM, NEOVERSE_V3AE, true),
            (CPU_IMPL_ARM, CORTEX_A55, true),
            (CPU_IMPL_NVIDIA, OLYMPUS, true),
            (CPU_IMPL_QCOM, KRYO400_GOLD, true),
            (CPU_IMPL_QCOM, KRYO400_SILVER, true),
            (CPU_IMPL_MICROSOFT, NEOVERSE_N2, true),
            // Unlisted: QEMU's default, the Cortex-A710 (numbered between the listed A510
            // and X2), an Apple core, and listed part numbers under another implementer.
            (CPU_IMPL_ARM, CORTEX_A72, false),
            (CPU_IMPL_ARM, CORTEX_A710, false),
            (CPU_IMPL_APPLE, FIRESTORM, false),
            (CPU_IMPL_NVIDIA, CORTEX_A76, false),
            (CPU_IMPL_MICROSOFT, CORTEX_A76, false),
            (CPU_IMPL_QCOM, NEOVERSE_N2, false),
            (CPU_IMPL_APPLE, NEOVERSE_N2, false),
        ];
        for &(imp, part, needed) in rows {
            for (var, rev) in [(0, 0), (1, 3), (4, 1)] {
                assert_eq!(
                    tlbi_repeat_needed(midr(imp, var, part, rev)),
                    needed,
                    "impl {imp:#x} part {part:#x} r{var}p{rev}"
                );
            }
        }
    }

    /// Cortex-A510: erratum #2441009, fixed in r1p2.
    #[test]
    fn the_a510_needs_it_before_r1p2() {
        for (var, rev, needed) in [
            (0, 0, true),
            (0, 3, true),
            (1, 0, true),
            (1, 1, true),
            (1, 2, false),
            (1, 3, false),
            (2, 0, false),
            (3, 1, false),
        ] {
            assert_eq!(
                tlbi_repeat_needed(midr(CPU_IMPL_ARM, var, CORTEX_A510, rev)),
                needed,
                "A510 r{var}p{rev}"
            );
        }
    }

    const A72: u64 = midr(CPU_IMPL_ARM, 0, CORTEX_A72, 3);
    const N2: u64 = midr(CPU_IMPL_ARM, 0, NEOVERSE_N2, 3);
    const X2: u64 = midr(CPU_IMPL_ARM, 2, CORTEX_X2, 0);
    const A510_FIXED: u64 = midr(CPU_IMPL_ARM, 1, CORTEX_A510, 2);

    #[test]
    fn before_any_identification_the_repeat_runs() {
        assert!(TlbiRepeat::new().repeat());
    }

    #[test]
    fn unlisted_cpus_alone_switch_it_off() {
        let f = TlbiRepeat::new();
        f.settle(A72);
        assert!(!f.repeat());
        f.settle(A72);
        f.settle(A510_FIXED);
        assert!(!f.repeat());
    }

    #[test]
    fn listed_cpus_keep_it() {
        let f = TlbiRepeat::new();
        f.settle(N2);
        assert!(f.repeat());
        f.settle(X2);
        assert!(f.repeat());
    }

    /// U31, the other order: an unlisted boot CPU first (the C NOPs the repeat at cpu0 and
    /// never writes it back), then a listed one: the repeat is on again.
    #[test]
    fn a_listed_cpu_after_unlisted_ones_turns_it_back_on() {
        let f = TlbiRepeat::new();
        f.settle(A510_FIXED);
        assert!(!f.repeat());
        f.settle(X2);
        assert!(f.repeat());
        f.settle(A72);
        assert!(f.repeat());
    }

    /// U31, the first order: the C NOPs the repeat at the unlisted CPU's identification
    /// (`cpu.c:641`); here a listed one identified before it keeps it.
    #[test]
    fn an_unlisted_cpu_after_a_listed_one_does_not_switch_it_off() {
        let f = TlbiRepeat::new();
        f.settle(X2);
        f.settle(A510_FIXED);
        assert!(f.repeat());
        f.settle(A72);
        assert!(f.repeat());
    }

    /// The host double answers what the test thread set: the registers, the cache geometry
    /// by level and side (none past level 7), `RNDR`; `cpu_init` records its `want`.
    #[test]
    fn the_host_registers_are_the_threads() {
        let mut r = HostIdRegs::INIT;
        r.id.midr = midr(CPU_IMPL_ARM, 0, CORTEX_A72, 3);
        r.id.isar0 = 0x1234;
        r.ccsidr[0] = [0x11, 0x22];
        r.ccsidr[1] = [0x33, 0];
        r.rndr = Some(0xfeed);
        set_regs(r);
        assert_eq!(read().midr, midr(CPU_IMPL_ARM, 0, CORTEX_A72, 3));
        assert_eq!(read().isar0, 0x1234);
        assert_eq!(read_ccsidr(0, false), 0x11);
        assert_eq!(read_ccsidr(0, true), 0x22);
        assert_eq!(read_ccsidr(1, false), 0x33);
        assert_eq!(read_ccsidr(9, false), 0);
        assert_eq!(rndr(true), Some(0xfeed));
        assert_eq!(regs().enabled, None);
        let want = Enable {
            pauth: true,
            pacga: false,
            bti: false,
            sve: true,
        };
        assert_eq!(cpu_init(want), Ok(()));
        assert_eq!(regs().enabled, Some(want));
        // Once per CPU: a second call is refused and changes nothing.
        assert_eq!(cpu_init(Enable::default()), Err(InitRefused));
        assert_eq!(regs().enabled, Some(want));
        set_regs(HostIdRegs::INIT);
        assert_eq!(rndr(false), None);
    }

    /// P79: PAN, EPAN and DIT from the CPU's own registers; pointer authentication, BTI and
    /// SVE only when wanted and present.
    #[test]
    fn cpu_init_sets_only_what_the_cpu_has_and_the_kernel_wants() {
        use armreg::*;
        let all = Enable {
            pauth: true,
            pacga: true,
            bti: true,
            sve: true,
        };
        // A CPU without any of them: nothing, whatever is wanted.
        assert_eq!(init_plan(&IdRegs::ZERO, all), InitPlan::default());
        // Every feature present.
        let id = IdRegs {
            mmfr1: ID_AA64MMFR1_PAN_EPAN,
            isar1: ID_AA64ISAR1_API_PAC,
            pfr1: ID_AA64PFR1_BT_IMPL,
            pfr0: ID_AA64PFR0_DIT_IMPL | ID_AA64PFR0_SVE_IMPL,
            ..IdRegs::ZERO
        };
        let p = init_plan(&id, all);
        assert_eq!(p.sctlr_clear, SCTLR_SPAN);
        assert_eq!(
            p.sctlr_set,
            SCTLR_EPAN | SCTLR_EnIA | SCTLR_EnDA | SCTLR_EnIB | SCTLR_EnDB | SCTLR_BT0 | SCTLR_BT1
        );
        assert!(p.dit && p.sve);
        // Not wanted (the Lenovo mask, no BTI or SVE in the views): PAN, EPAN, DIT stay.
        let p = init_plan(&id, Enable::default());
        assert_eq!((p.sctlr_clear, p.sctlr_set), (SCTLR_SPAN, SCTLR_EPAN));
        assert!(p.dit && !p.sve);
        // PAN without EPAN; pointer authentication by QARMA3 alone.
        let id = IdRegs {
            mmfr1: ID_AA64MMFR1_PAN_IMPL,
            isar2: ID_AA64ISAR2_APA3_PAC,
            ..IdRegs::ZERO
        };
        let p = init_plan(&id, all);
        assert_eq!(p.sctlr_clear, SCTLR_SPAN);
        assert_eq!(
            p.sctlr_set,
            SCTLR_EnIA | SCTLR_EnDA | SCTLR_EnIB | SCTLR_EnDB
        );
    }

    /// The keys the pmap's switch loads: the address keys and the generic one, each only when
    /// wanted and in this CPU's own registers, by any of its three algorithms, and neither
    /// from the other's field.
    #[test]
    fn the_keys_loaded_are_the_wanted_ones_the_cpu_has() {
        use armreg::*;
        let isar = |isar1, isar2| IdRegs {
            isar1,
            isar2,
            ..IdRegs::ZERO
        };
        // (ISAR1, ISAR2, the address keys, the generic key)
        let rows = [
            (0, 0, false, false),
            (ID_AA64ISAR1_APA_PAC, 0, true, false),
            (ID_AA64ISAR1_API_PAC, 0, true, false),
            (0, ID_AA64ISAR2_APA3_PAC, true, false),
            (ID_AA64ISAR1_GPA_IMPL, 0, false, true),
            (ID_AA64ISAR1_GPI_IMPL, 0, false, true),
            (0, ID_AA64ISAR2_GPA3_IMPL, false, true),
            (ID_AA64ISAR1_API_PAC | ID_AA64ISAR1_GPI_IMPL, 0, true, true),
        ];
        for (isar1, isar2, addr, generic) in rows {
            let id = isar(isar1, isar2);
            for (pauth, pacga) in [(false, false), (false, true), (true, false), (true, true)] {
                let want = Enable {
                    pauth,
                    pacga,
                    ..Enable::default()
                };
                let p = init_plan(&id, want);
                let row = std::format!("{isar1:#x} {isar2:#x} {want:?}");
                assert_eq!(p.addr_keys, addr && pauth, "{row}");
                assert_eq!(p.generic_key, generic && pacga, "{row}");
                // The registers are loaded exactly where the instructions are enabled.
                assert_eq!(p.sctlr_set != 0, p.addr_keys, "{row}");
            }
        }
    }

    /// A core's Spectre-BHB table reads back as set; none before.
    #[test]
    fn a_bhb_choice_reads_back() {
        let core: &'static crate::cpu::CpuCore =
            std::boxed::Box::leak(std::boxed::Box::new(crate::cpu::CpuCore::new()));
        assert_eq!(bhb_mitigation(core), None);
        for m in [
            BhbMitigation::None,
            BhbMitigation::Loop8,
            BhbMitigation::Loop132,
            BhbMitigation::PsciSmc,
            BhbMitigation::Clrbhb,
        ] {
            set_bhb_mitigation(core, m);
            assert_eq!(bhb_mitigation(core), Some(m));
        }
    }
}
/* </TESTS> */

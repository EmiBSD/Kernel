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
//! The identification of the executing CPU, as far as `hal`'s own machine code depends on
//! it: `cpu.c`'s choice of the CVE-2025-10263 workaround (`cpu_mitigate_cve_2025_10263`),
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
//!   list needs are written here under LZ's names (`bsd`'s `cpu.rs` keeps its own whole table
//!   for the identification lines until cpu.c moves, N7.2c c2).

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
}
/* </TESTS> */

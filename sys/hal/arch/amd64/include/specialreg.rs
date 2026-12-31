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
 * Copyright (c) 1991 The Regents of the University of California.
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
 *	@(#)specialreg.h	7.1 (Berkeley) 5/9/91
 */
/* </LICENSES> */

/* <CODE> */
//! amd64 `<machine/specialreg.h>`: the control registers' bits and the model specific registers'
//! numbers and bits. What `cpuid` answers is the kernel's (`kernel::dev::amd64::specialreg`).
//!
//! Upstream: sys/arch/amd64/include/specialreg.h @ 3ce1f3f79392
//! LZ: sys/arch/amd64/include/specialreg.rs@e8249449d905
//!
//! ## Deviations
//! - The registers and bits the kernel uses, not the header's all: a number comes with its first
//!   user.
//!
//! ## Redesign
//! - The header in two, by who reads it: a register's number is `hal`'s, whose named functions
//!   are the only ones that touch one (`msr.rs`); a processor's features, which any code may ask, are
//!   the kernel's. The instruction is `cpufunc.rs`'s `cpuid`.

// Bits in 386 special registers:

/// `CR0_PE`: Protected mode Enable.
pub const CR0_PE: u64 = 0x0000_0001;
/// `CR0_MP`: "Math" Present (NPX or NPX emulator).
pub const CR0_MP: u64 = 0x0000_0002;
/// `CR0_EM`: EMulate non-NPX coproc. (trap ESC only).
pub const CR0_EM: u64 = 0x0000_0004;
/// `CR0_TS`: Task Switched (if MP, trap ESC and WAIT).
pub const CR0_TS: u64 = 0x0000_0008;
/// `CR0_ET`: Extension Type (387 (if set) vs 287).
pub const CR0_ET: u64 = 0x0000_0010;
/// `CR0_NE`: Numeric Error enable (EX16 vs IRQ13).
pub const CR0_NE: u64 = 0x0000_0020;
/// `CR0_WP`: Write Protect (honor PG_RW in all modes).
pub const CR0_WP: u64 = 0x0001_0000;
/// `CR0_PG`: PaGing enable.
pub const CR0_PG: u64 = 0x8000_0000;
/// `CR0_DEFAULT`: what `mptramp.S` loads into an application processor's `CR0`.
pub const CR0_DEFAULT: u64 = CR0_PE | CR0_PG | CR0_NE | CR0_WP;

/// `CR4_PSE`: large (4MB) page size enable.
pub const CR4_PSE: u64 = 0x0000_0010;
/// `CR4_PAE`: physical address extension enable.
pub const CR4_PAE: u64 = 0x0000_0020;
/// `CR4_PGE`: page global enable.
pub const CR4_PGE: u64 = 0x0000_0080;
/// `CR4_OSFXSR`: enable fxsave/fxrestor and SSE.
pub const CR4_OSFXSR: u64 = 0x0000_0200;
/// `CR4_OSXMMEXCPT`: enable unmasked SSE exceptions.
pub const CR4_OSXMMEXCPT: u64 = 0x0000_0400;
/// `CR4_UMIP`: user mode instruction prevention.
pub const CR4_UMIP: u64 = 0x0000_0800;
/// `CR4_PCIDE`: enable process-context IDs.
pub const CR4_PCIDE: u64 = 0x0002_0000;
/// `CR4_OSXSAVE`: enable XSAVE and extended states.
pub const CR4_OSXSAVE: u64 = 0x0004_0000;
/// `CR4_SMEP`: supervisor mode exec protection.
pub const CR4_SMEP: u64 = 0x0010_0000;
/// `CR4_SMAP`: supervisor mode access prevention.
pub const CR4_SMAP: u64 = 0x0020_0000;
/// `CR4_PKE`: user-mode protection keys.
pub const CR4_PKE: u64 = 0x0040_0000;

/// `CR3_REUSE_PCID`: do not flush the PCID's TLB entries on load.
pub const CR3_REUSE_PCID: u64 = 1 << 63;
/// `CR3_PADDR`: the page-table address bits of `CR3`.
pub const CR3_PADDR: u64 = 0x7fff_ffff_ffff_f000;

// `MSR_SEV_STATUS` bits (`cpu_sev_guestmode`):

/// `SEV_STAT_ENABLED`: SEV is active.
pub const SEV_STAT_ENABLED: i32 = 0x0000_0001;
/// `SEV_STAT_ES_ENABLED`: SEV-ES is active.
pub const SEV_STAT_ES_ENABLED: i32 = 0x0000_0002;
/// `SEV_STAT_SNP_ACTIVE`: SEV-SNP is active.
pub const SEV_STAT_SNP_ACTIVE: i32 = 0x0000_0004;

/// `MSR_TSC_ADJUST`.
pub const MSR_TSC_ADJUST: u32 = 0x03b;
/// `MSR_BIOS_SIGN`.
pub const MSR_BIOS_SIGN: u32 = 0x08b;
/// `MSR_MPERF`: a count that goes at the TSC's rate while the CPU runs.
pub const MSR_MPERF: u32 = 0x0e7;
/// `MSR_APERF`: the same at the rate the CPU runs.
pub const MSR_APERF: u32 = 0x0e8;
/// `MSR_TEMPERATURE_TARGET_UNDOCUMENTED`: a mobile Core's.
pub const MSR_TEMPERATURE_TARGET_UNDOCUMENTED: u32 = 0x0ee;
/// `MSR_TEMPERATURE_TARGET_LOW_BIT_UNDOCUMENTED`: the throttling starts at 85 degrees.
pub const MSR_TEMPERATURE_TARGET_LOW_BIT_UNDOCUMENTED: u64 = 0x4000_0000;
/// `MSR_ARCH_CAPABILITIES`: which of the processor's known faults this one has not.
pub const MSR_ARCH_CAPABILITIES: u32 = 0x10a;
/// `MSR_THERM_STATUS`: the core's own thermometer.
pub const MSR_THERM_STATUS: u32 = 0x19c;
/// `MSR_THERM_STATUS_VALID_BIT`.
pub const MSR_THERM_STATUS_VALID_BIT: u64 = 0x8000_0000;
/// `MSR_THERM_STATUS_TEMP(msr)`: the degrees left to the throttling's.
pub const fn msr_therm_status_temp(msr: u64) -> u8 {
    (msr >> 16) as u8 & 0x7f
}
/// `MSR_TEMPERATURE_TARGET`.
pub const MSR_TEMPERATURE_TARGET: u32 = 0x1a2;
/// `MSR_TEMPERATURE_TARGET_TJMAX(msr)`: the degrees where the throttling starts.
pub const fn msr_temperature_target_tjmax(msr: u64) -> u8 {
    (msr >> 16) as u8
}
/// `MSR_MISC_ENABLE`.
pub const MSR_MISC_ENABLE: u32 = 0x1a0;
/// `MISC_ENABLE_FAST_STRINGS`.
pub const MISC_ENABLE_FAST_STRINGS: u64 = 1 << 0;
/// `MSR_CR_PAT`: the page attribute table.
pub const MSR_CR_PAT: u32 = 0x277;
/// `MSR_PERF_FIXED_CTR1`: CPU_CLK_Unhalted.Core.
pub const MSR_PERF_FIXED_CTR1: u32 = 0x30a;
/// `MSR_PERF_FIXED_CTR_CTRL`.
pub const MSR_PERF_FIXED_CTR_CTRL: u32 = 0x38d;
/// `MSR_PERF_FIXED_CTR_FC_1`: count ring 1.
pub const MSR_PERF_FIXED_CTR_FC_1: u64 = 0x1;
/// `MSR_PERF_FIXED_CTR_FC_MASK`.
pub const MSR_PERF_FIXED_CTR_FC_MASK: u64 = 0x3;
/// `MSR_PERF_FIXED_CTR_FC(_i, _v)`.
pub const fn msr_perf_fixed_ctr_fc(i: u64, v: u64) -> u64 {
    v << (4 * i)
}
/// `MSR_PERF_GLOBAL_CTRL`.
pub const MSR_PERF_GLOBAL_CTRL: u32 = 0x38f;
/// `MSR_PERF_GLOBAL_CTR1_EN`.
pub const MSR_PERF_GLOBAL_CTR1_EN: u64 = 1 << 33;
/// `IA32_DEBUG_INTERFACE`: silicon debug, through the processor's own pins.
pub const IA32_DEBUG_INTERFACE: u32 = 0xc80;
/// `IA32_DEBUG_INTERFACE_ENABLE`.
pub const IA32_DEBUG_INTERFACE_ENABLE: u64 = 0x0000_0001;
/// `IA32_DEBUG_INTERFACE_LOCK`: no write changes the register until the next reset.
pub const IA32_DEBUG_INTERFACE_LOCK: u64 = 0x4000_0000;
/// `IA32_DEBUG_INTERFACE_MASK`: the bits that a write keeps.
pub const IA32_DEBUG_INTERFACE_MASK: u64 = 0x8000_0000;
/// `MSR_CENT_TMTEMPERATURE`: VIA's thermometer.
pub const MSR_CENT_TMTEMPERATURE: u32 = 0x1423;
/// `MSR_PATCH_LEVEL`.
pub const MSR_PATCH_LEVEL: u32 = 0x0000_008b;
/// `MSR_APICBASE`: the local APIC's base address and mode.
pub const MSR_APICBASE: u32 = 0x01b;
/// `MSR_INT_PEN_MSG`: AMD's interrupt pending message.
pub const MSR_INT_PEN_MSG: u32 = 0xc001_0055;
/// `IPM_C1E_CMP_HLT`.
pub const IPM_C1E_CMP_HLT: u64 = 0x1000_0000;
/// `IPM_SMI_CMP_HLT`.
pub const IPM_SMI_CMP_HLT: u64 = 0x0800_0000;
/// `APICBASE_BSP`.
pub const APICBASE_BSP: u64 = 0x100;
/// `APICBASE_ENABLE_X2APIC`.
pub const APICBASE_ENABLE_X2APIC: u64 = 0x400;
/// `APICBASE_GLOBAL_ENABLE`.
pub const APICBASE_GLOBAL_ENABLE: u64 = 0x800;
/// `APICBASE_ADDRESS_MASK`.
pub const APICBASE_ADDRESS_MASK: u64 = 0x000f_ffff_ffff_f000;
/// `MSR_EFER`: Extended feature enable.
pub const MSR_EFER: u32 = 0xc000_0080;
/// `MSR_STAR`: the `syscall`/`sysret` segment selectors.
pub const MSR_STAR: u32 = 0xc000_0081;
/// `MSR_LSTAR`: the 64-bit `syscall` entry point.
pub const MSR_LSTAR: u32 = 0xc000_0082;
/// `MSR_CSTAR`: the compatibility-mode `syscall` entry point.
pub const MSR_CSTAR: u32 = 0xc000_0083;
/// `MSR_SFMASK`: the `RFLAGS` bits `syscall` clears.
pub const MSR_SFMASK: u32 = 0xc000_0084;
/// `MSR_FSBASE`: the `FS` segment base.
pub const MSR_FSBASE: u32 = 0xc000_0100;
/// `MSR_GSBASE`: the `GS` segment base.
pub const MSR_GSBASE: u32 = 0xc000_0101;
/// `MSR_KERNELGSBASE`: the `GS` base `swapgs` swaps in.
pub const MSR_KERNELGSBASE: u32 = 0xc000_0102;
/// `MSR_HWCR`.
pub const MSR_HWCR: u32 = 0xc001_0015;
/// `HWCR_TSCFREQSEL`.
pub const HWCR_TSCFREQSEL: u64 = 0x0100_0000;
/// `MSR_FP_CFG`: Floating Point Configuration.
pub const MSR_FP_CFG: u32 = 0xc001_1028;
/// `FP_CFG_9`: the floating point divider keeps nothing (AMD-SB-7053).
pub const FP_CFG_9: u64 = 1 << 9;
/// `MSR_DE_CFG`: Decode Configuration.
pub const MSR_DE_CFG: u32 = 0xc001_1029;
/// `DE_CFG_SERIALIZE_LFENCE`: `lfence` waits for what is before it.
pub const DE_CFG_SERIALIZE_LFENCE: u64 = 1 << 1;
/// `DE_CFG_SERIALIZE_9`: the Zenbleed bit.
pub const DE_CFG_SERIALIZE_9: u64 = 1 << 9;
/// `MSR_BP_CFG`.
pub const MSR_BP_CFG: u32 = 0xc001_102e;
/// `BP_CFG_33`: the operation cache's bit (AMD-SB-7052).
pub const BP_CFG_33: u64 = 1 << 33;
/// `MSR_SEV_GHCB`: the guest-hypervisor communication block of an SEV-ES guest
/// (`locore0.S`'s `#VC` termination request).
pub const MSR_SEV_GHCB: u32 = 0xc001_0130;
/// `MSR_PSTATEDEF(_n)`.
pub const fn msr_pstatedef(n: u32) -> u32 {
    0xc001_0064 + n
}
/// `PSTATEDEF_EN`.
pub const PSTATEDEF_EN: u64 = 0x8000_0000_0000_0000;
/// `EFER_SCE`: SYSCALL extension.
pub const EFER_SCE: u64 = 0x0000_0001;
/// `EFER_LME`: Long Mode Enabled.
pub const EFER_LME: u64 = 0x0000_0100;
/// `EFER_LMA`: Long Mode Active.
pub const EFER_LMA: u64 = 0x0000_0400;
/// `EFER_NXE`: No-Execute Enabled.
pub const EFER_NXE: u64 = 0x0000_0800;

/// `CPUIDECX_XSAVE`: XSAVE/XSTOR States.
pub const CPUIDECX_XSAVE: u32 = 0x0400_0000;
/// `XSAVE_XSAVEOPT`, in `cpuid` 0xd.1's `%eax`.
pub const XSAVE_XSAVEOPT: u32 = 0x01;
/// `XSAVE_XSAVES`.
pub const XSAVE_XSAVES: u32 = 0x08;
/// `XFEATURE_X87`: x87 FPU/MMX state, in `%xcr0`.
pub const XFEATURE_X87: u64 = 0x0000_0001;
/// `XFEATURE_SSE`: SSE state.
pub const XFEATURE_SSE: u64 = 0x0000_0002;
/// `XFEATURE_COMPRESSED`: compressed format, in the header of a saved area.
pub const XFEATURE_COMPRESSED: u64 = 1 << 63;
/// `XFEATURE_XCR0_MASK`: which bits are for XCR0, the states a program may know of: x87, SSE, AVX,
/// MPX, AVX-512, PKRU and AMX.
pub const XFEATURE_XCR0_MASK: u64 = XFEATURE_X87 | XFEATURE_SSE | 0x0006_02fc;

/// `CR4_DEFAULT`: the `CR4` bits every CPU runs with.
pub const CR4_DEFAULT: u64 = CR4_PAE | CR4_PGE | CR4_PSE | CR4_OSFXSR | CR4_OSXMMEXCPT;
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        let defs = crate::reftest::defines("sys/arch/amd64/include/specialreg.h");
        let ours: &[(&str, i64)] = &[
            ("CR0_PE", CR0_PE as i64),
            ("CR0_PG", CR0_PG as i64),
            ("CR0_NE", CR0_NE as i64),
            ("CR0_WP", CR0_WP as i64),
            ("CR4_PSE", CR4_PSE as i64),
            ("CR4_PAE", CR4_PAE as i64),
            ("CR4_PGE", CR4_PGE as i64),
            ("CR4_OSFXSR", CR4_OSFXSR as i64),
            ("CR4_OSXMMEXCPT", CR4_OSXMMEXCPT as i64),
            ("CR4_UMIP", CR4_UMIP as i64),
            ("CR4_PCIDE", CR4_PCIDE as i64),
            ("CR4_OSXSAVE", CR4_OSXSAVE as i64),
            ("CR4_SMEP", CR4_SMEP as i64),
            ("CR4_SMAP", CR4_SMAP as i64),
            ("CR4_PKE", CR4_PKE as i64),
            ("CPUIDECX_XSAVE", i64::from(CPUIDECX_XSAVE)),
            ("XSAVE_XSAVEOPT", i64::from(XSAVE_XSAVEOPT)),
            ("XSAVE_XSAVES", i64::from(XSAVE_XSAVES)),
            ("XFEATURE_X87", XFEATURE_X87 as i64),
            ("XFEATURE_SSE", XFEATURE_SSE as i64),
            ("XFEATURE_COMPRESSED", XFEATURE_COMPRESSED as i64),
            ("CR3_PADDR", CR3_PADDR as i64),
            ("MSR_EFER", i64::from(MSR_EFER)),
            ("EFER_SCE", EFER_SCE as i64),
            ("EFER_LME", EFER_LME as i64),
            ("EFER_LMA", EFER_LMA as i64),
            ("EFER_NXE", EFER_NXE as i64),
            ("MSR_APICBASE", i64::from(MSR_APICBASE)),
            ("APICBASE_ENABLE_X2APIC", APICBASE_ENABLE_X2APIC as i64),
            ("MSR_INT_PEN_MSG", i64::from(MSR_INT_PEN_MSG)),
            ("IPM_C1E_CMP_HLT", IPM_C1E_CMP_HLT as i64),
            ("IPM_SMI_CMP_HLT", IPM_SMI_CMP_HLT as i64),
            ("MSR_STAR", i64::from(MSR_STAR)),
            ("MSR_LSTAR", i64::from(MSR_LSTAR)),
            ("MSR_FSBASE", i64::from(MSR_FSBASE)),
            ("MSR_GSBASE", i64::from(MSR_GSBASE)),
            ("MSR_KERNELGSBASE", i64::from(MSR_KERNELGSBASE)),
            ("MSR_TSC_ADJUST", i64::from(MSR_TSC_ADJUST)),
            ("MSR_HWCR", i64::from(MSR_HWCR)),
            ("MSR_BIOS_SIGN", i64::from(MSR_BIOS_SIGN)),
            ("MSR_PERF_FIXED_CTR1", i64::from(MSR_PERF_FIXED_CTR1)),
            (
                "MSR_PERF_FIXED_CTR_CTRL",
                i64::from(MSR_PERF_FIXED_CTR_CTRL),
            ),
            ("MSR_PERF_GLOBAL_CTRL", i64::from(MSR_PERF_GLOBAL_CTRL)),
            ("MSR_PATCH_LEVEL", i64::from(MSR_PATCH_LEVEL)),
            ("HWCR_TSCFREQSEL", HWCR_TSCFREQSEL as i64),
            ("MSR_ARCH_CAPABILITIES", i64::from(MSR_ARCH_CAPABILITIES)),
            ("MSR_MISC_ENABLE", i64::from(MSR_MISC_ENABLE)),
            ("MSR_CSTAR", i64::from(MSR_CSTAR)),
            ("MSR_SFMASK", i64::from(MSR_SFMASK)),
            ("MSR_FP_CFG", i64::from(MSR_FP_CFG)),
            ("MSR_DE_CFG", i64::from(MSR_DE_CFG)),
            ("MSR_BP_CFG", i64::from(MSR_BP_CFG)),
            ("IA32_DEBUG_INTERFACE", i64::from(IA32_DEBUG_INTERFACE)),
            ("MSR_PERF_FIXED_CTR_FC_1", MSR_PERF_FIXED_CTR_FC_1 as i64),
            (
                "MSR_PERF_FIXED_CTR_FC_MASK",
                MSR_PERF_FIXED_CTR_FC_MASK as i64,
            ),
            ("MSR_PERF_GLOBAL_CTR1_EN", MSR_PERF_GLOBAL_CTR1_EN as i64),
            (
                "IA32_DEBUG_INTERFACE_ENABLE",
                IA32_DEBUG_INTERFACE_ENABLE as i64,
            ),
            (
                "IA32_DEBUG_INTERFACE_LOCK",
                IA32_DEBUG_INTERFACE_LOCK as i64,
            ),
            (
                "IA32_DEBUG_INTERFACE_MASK",
                IA32_DEBUG_INTERFACE_MASK as i64,
            ),
            ("FP_CFG_9", FP_CFG_9 as i64),
            ("DE_CFG_SERIALIZE_LFENCE", DE_CFG_SERIALIZE_LFENCE as i64),
            ("DE_CFG_SERIALIZE_9", DE_CFG_SERIALIZE_9 as i64),
            ("BP_CFG_33", BP_CFG_33 as i64),
            ("MSR_MPERF", i64::from(MSR_MPERF)),
            ("MSR_APERF", i64::from(MSR_APERF)),
            ("MSR_THERM_STATUS", i64::from(MSR_THERM_STATUS)),
            ("MSR_TEMPERATURE_TARGET", i64::from(MSR_TEMPERATURE_TARGET)),
            ("MSR_CENT_TMTEMPERATURE", i64::from(MSR_CENT_TMTEMPERATURE)),
            (
                "MSR_TEMPERATURE_TARGET_UNDOCUMENTED",
                i64::from(MSR_TEMPERATURE_TARGET_UNDOCUMENTED),
            ),
            (
                "MSR_TEMPERATURE_TARGET_LOW_BIT_UNDOCUMENTED",
                MSR_TEMPERATURE_TARGET_LOW_BIT_UNDOCUMENTED as i64,
            ),
            (
                "MSR_THERM_STATUS_VALID_BIT",
                MSR_THERM_STATUS_VALID_BIT as i64,
            ),
        ];
        for (name, value) in ours {
            assert_eq!(crate::reftest::int(&defs, name), Some(*value), "{name}");
        }
    }
}
/* </TESTS> */

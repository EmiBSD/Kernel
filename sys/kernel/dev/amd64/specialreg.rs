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
//! amd64 `<machine/specialreg.h>`, its half that `cpuid` answers: the processor's features, and
//! their names as identcpu(4) prints them. The registers are `hal`'s.
//!
//! Upstream: sys/arch/amd64/include/specialreg.h @ 3ce1f3f79392
//! LZ: sys/arch/amd64/include/specialreg.rs@e8249449d905
//!
//! ## Deviations
//! - The bits the kernel asks for, not the header's all; the names of all of them.
//!
//! ## Redesign
//! - The header in two, by who reads it (`hal`'s `specialreg.rs`). A `%b` text is the byte string
//!   that [`Bitmask`](crate::base::prf::Bitmask) takes: the base, then each bit's number and name.

// Leaf 1.

/// `CPUID_TSC`: has time stamp counter.
pub const CPUID_TSC: u32 = 0x0000_0010;
/// `CPUID_APIC`: has enabled APIC.
pub const CPUID_APIC: u32 = 0x0000_0200;
/// `CPUIDECX_MWAIT`: Monitor/Mwait.
pub const CPUIDECX_MWAIT: u32 = 0x0000_0008;
/// `CPUIDECX_EST`: enhanced SpeedStep.
pub const CPUIDECX_EST: u32 = 0x0000_0080;
/// `CPUIDECX_SDBG`: silicon debug.
pub const CPUIDECX_SDBG: u32 = 0x0000_0800;
/// `CPUIDECX_X2APIC`: the local APIC by registers.
pub const CPUIDECX_X2APIC: u32 = 0x0020_0000;
/// `CPUIDECX_XSAVE`: the extended states.
pub const CPUIDECX_XSAVE: u32 = 0x0400_0000;
/// `CPUIDECX_RDRAND`: RDRAND instruction.
pub const CPUIDECX_RDRAND: u32 = 0x4000_0000;
/// `CPUIDECX_HV`: running on hypervisor.
pub const CPUIDECX_HV: u32 = 0x8000_0000;

// Leaf 6.

/// `TPM_SENSOR`: digital temp sensor.
pub const TPM_SENSOR: u32 = 0x0000_0001;
/// `TPM_ARAT`: APIC Timer Always Running.
pub const TPM_ARAT: u32 = 0x0000_0004;
/// `TPM_PTS`: Intel Package Thermal Status.
pub const TPM_PTS: u32 = 0x0000_0040;
/// `TPM_EFFFREQ`: the effective frequency's registers.
pub const TPM_EFFFREQ: u32 = 0x0000_0001;

// Leaf 7.

/// `SEFF0EBX_TSC_ADJUST`: has IA32_TSC_ADJUST MSR.
pub const SEFF0EBX_TSC_ADJUST: u32 = 0x0000_0002;
/// `SEFF0EBX_SMEP`: Supervisor mode exec protection.
pub const SEFF0EBX_SMEP: u32 = 0x0000_0080;
/// `SEFF0EBX_RDSEED`: RDSEED instruction.
pub const SEFF0EBX_RDSEED: u32 = 0x0004_0000;
/// `SEFF0EBX_SMAP`: Supervisor mode access prevention.
pub const SEFF0EBX_SMAP: u32 = 0x0010_0000;
/// `SEFF0ECX_UMIP`: user mode instruction prevention.
pub const SEFF0ECX_UMIP: u32 = 0x0000_0004;
/// `SEFF0ECX_OSPKE`: the protection keys are on.
pub const SEFF0ECX_OSPKE: u32 = 0x0000_0010;
/// `SEFF0EDX_IBT`: Indirect Branch Tracking.
pub const SEFF0EDX_IBT: u32 = 0x0010_0000;
/// `SEFF0EDX_IBRS`: IBRS / IBPB Speculation Control.
pub const SEFF0EDX_IBRS: u32 = 0x0400_0000;
/// `SEFF0EDX_ARCH_CAP`: has IA32_ARCH_CAPABILITIES MSR.
pub const SEFF0EDX_ARCH_CAP: u32 = 0x2000_0000;

// Leaf 0xa: "Architectural Performance Monitoring".

/// `CPUIDEAX_VERID`: version ID.
pub const CPUIDEAX_VERID: u32 = 0x0000_00ff;
/// `CPUIDEAX_NUM_GC(cpuid)`: the number of general counters.
pub const fn cpuideax_num_gc(cpuid: u32) -> u32 {
    cpuid >> 8 & 0xff
}
/// `CPUIDEAX_BIT_GC(cpuid)`: their width.
pub const fn cpuideax_bit_gc(cpuid: u32) -> u32 {
    cpuid >> 16 & 0xff
}
/// `CPUIDEDX_NUM_FC(cpuid)`: the number of fixed-function counters.
pub const fn cpuidedx_num_fc(cpuid: u32) -> u32 {
    cpuid & 0x0000_001f
}
/// `CPUIDEDX_BIT_FC(cpuid)`: their width.
pub const fn cpuidedx_bit_fc(cpuid: u32) -> u32 {
    cpuid >> 5 & 0xff
}

// Leaves 0x80000001 and 0x80000007, and AMD's encryption's.

/// `CPUID_NXE`: No-Execute Extension.
pub const CPUID_NXE: u32 = 0x0010_0000;
/// `CPUID_RDTSCP`: RDTSCP / IA32_TSC_AUX available.
pub const CPUID_RDTSCP: u32 = 0x0800_0000;
/// `CPUIDECX_TOPEXT`: Topology extensions support.
pub const CPUIDECX_TOPEXT: u32 = 0x0040_0000;
/// `CPUIDEDX_ITSC`: Invariant TSC.
pub const CPUIDEDX_ITSC: u32 = 1 << 8;
/// `CPUIDEBX_IBPB`: Speculation Control IBPB (leaf 0x80000008).
pub const CPUIDEBX_IBPB: u32 = 1 << 12;
/// `CPUIDEBX_IBRS_ALWAYSON`: IBRS always on mode.
pub const CPUIDEBX_IBRS_ALWAYSON: u32 = 1 << 16;
/// `CPUID_AMD_SEV_CAP`.
pub const CPUID_AMD_SEV_CAP: u32 = 0x8000_001f;

/// `MSR_ARCH_CAPABILITIES`: its number, which the boot prints; `hal` reads it.
pub const MSR_ARCH_CAPABILITIES: u32 = 0x10a;
/// `ARCH_CAP_RDCL_NO`: Meltdown safe (`MSR_ARCH_CAPABILITIES`).
pub const ARCH_CAP_RDCL_NO: u32 = 1 << 0;
/// `ARCH_CAP_IBRS_ALL`: enhanced IBRS.
pub const ARCH_CAP_IBRS_ALL: u32 = 1 << 1;
/// `ARCH_CAP_MDS_NO`: microarch data-sampling.
pub const ARCH_CAP_MDS_NO: u32 = 1 << 5;
/// `ARCH_CAP_RFDS_NO`: RFDS safe.
pub const ARCH_CAP_RFDS_NO: u32 = 1 << 27;
/// `ARCH_CAP_RFDS_CLEAR`: use VERW for RFDS.
pub const ARCH_CAP_RFDS_CLEAR: u32 = 1 << 28;
/// `MISC_ENABLE_LIMIT_CPUID_MAXVAL`: `cpuid` answers no leaf over 3 (`MSR_MISC_ENABLE`).
pub const MISC_ENABLE_LIMIT_CPUID_MAXVAL: u64 = 1 << 22;

// The names, by leaf and register.

/// `CPUID_EDX_BITS`: leaf 1, `%edx`.
pub const CPUID_EDX_BITS: &[u8] = b"\
    \x10\x01FPU\x02VME\x03DE\x04PSE\x05TSC\x06MSR\x07PAE\x08MCE\x09CX8\x0aAPIC\x0cSEP\x0dMTRR\
    \x0ePGE\x0fMCA\x10CMOV\x11PAT\x12PSE36\x13PSN\x14CFLUSH\x16DS\x17ACPI\x18MMX\x19FXSR\
    \x1aSSE\x1bSSE2\x1cSS\x1dHTT\x1eTM\x20PBE";
/// `CPUID_ECX_BITS`: leaf 1, `%ecx`.
pub const CPUID_ECX_BITS: &[u8] = b"\
    \x10\x01SSE3\x02PCLMUL\x03DTES64\x04MWAIT\x05DS-CPL\x06VMX\x07SMX\x08EST\x09TM2\x0aSSSE3\
    \x0bCNXT-ID\x0cSDBG\x0dFMA3\x0eCX16\x0fxTPR\x10PDCM\x12PCID\x13DCA\x14SSE4.1\x15SSE4.2\
    \x16x2APIC\x17MOVBE\x18POPCNT\x19DEADLINE\x1aAES\x1bXSAVE\x1cOSXSAVE\x1dAVX\x1eF16C\
    \x1fRDRAND\x20HV";
/// `SEFF0_EBX_BITS`: leaf 7.0, `%ebx`.
pub const SEFF0_EBX_BITS: &[u8] = b"\
    \x10\x01FSGSBASE\x02TSC_ADJUST\x03SGX\x04BMI1\x05HLE\x06AVX2\x08SMEP\x09BMI2\x0aERMS\
    \x0bINVPCID\x0cRTM\x0dPQM\x0fMPX\x11AVX512F\x12AVX512DQ\x13RDSEED\x14ADX\x15SMAP\
    \x16AVX512IFMA\x17PCOMMIT\x18CLFLUSHOPT\x19CLWB\x1aPT\x1bAVX512PF\x1cAVX512ER\x1dAVX512CD\
    \x1eSHA\x1fAVX512BW\x20AVX512VL";
/// `SEFF0_ECX_BITS`: leaf 7.0, `%ecx`.
pub const SEFF0_ECX_BITS: &[u8] = b"\
    \x10\x01PREFETCHWT1\x02AVX512VBMI\x03UMIP\x04PKU\x06WAITPKG\x20PKS";
/// `SEFF0_EDX_BITS`: leaf 7.0, `%edx`.
pub const SEFF0_EDX_BITS: &[u8] = b"\
    \x10\x03AVX512FNNIW\x04AVX512FMAPS\x0aSRBDS_CTRL\x0bMD_CLEAR\x0eTSXFA\x15IBT\x1bIBRS,IBPB\
    \x1cSTIBP\x1dL1DF\x20SSBD";
/// `SEFF2_EDX_BITS`: leaf 7.2, `%edx`.
pub const SEFF2_EDX_BITS: &[u8] = b"\x10\x05BHI_CTRL";
/// `TPM_EAX_BITS`: leaf 6, `%eax`.
pub const TPM_EAX_BITS: &[u8] = b"\x10\x01SENSOR\x03ARAT\x07PTS";
/// `TPM_ECX_BITS`: leaf 6, `%ecx`.
pub const TPM_ECX_BITS: &[u8] = b"\x10\x01EFFFREQ";
/// `CPUIDE_EDX_BITS`: leaf 0x80000001, `%edx`.
pub const CPUIDE_EDX_BITS: &[u8] = b"\
    \x10\x14MPC\x15NXE\x17MMXX\x1aFFXSR\x1bPAGE1GB\x1cRDTSCP\x1eLONG\x1f3DNOW2\x203DNOW";
/// `CPUIDE_ECX_BITS`: leaf 0x80000001, `%ecx`.
pub const CPUIDE_ECX_BITS: &[u8] = b"\
    \x10\x01LAHF\x02CMPLEG\x03SVM\x04EAPICSP\x05AMCR8\x06ABM\x07SSE4A\x08MASSE\x093DNOWP\
    \x0aOSVW\x0bIBS\x0cXOP\x0dSKINIT\x10WDT\x11FMA4\x12TCE\x14NODEID\x16TBM\x17TOPEXT\x18CPCTR\
    \x1bDBKP\x1cPERFTSC\x1dPCTRL3\x1eMWAITX";
/// `CPUID_APMI_EDX_BITS`: leaf 0x80000007, `%edx`.
pub const CPUID_APMI_EDX_BITS: &[u8] = b"\x10\x08HWPSTATE\x09ITSC";
/// `CPUID_AMDSPEC_EBX_BITS`: leaf 0x80000008, `%ebx`.
pub const CPUID_AMDSPEC_EBX_BITS: &[u8] = b"\
    \x10\x04INVLPGB\x0dIBPB\x0fIBRS\x10STIBP\x11IBRS_ALL\x12STIBP_ALL\x13IBRS_PREF\x14IBRS_SM\
    \x19SSBD\x1aVIRTSSBD\x1bSSBDNR";
/// `CPUID_AMDSEV_EAX_BITS`: leaf 0x8000001f, `%eax`.
pub const CPUID_AMDSEV_EAX_BITS: &[u8] = b"\
    \x10\x01SME\x02SEV\x03PFLUSH_MSR\x04SEVES\x05SEVSNP\x06VMPL\x07RMPQUERY\x08VMPLSSS\
    \x09SECTSC\x0aTSCAUXVIRT\x0bHWECACHECOH\x0cREQ64BITHOST\x0dRESTINJ\x0eALTINJ\x0fDBGSTSW\
    \x10IBSDISALLOW\x11VTE\x12VMGEXITPARAM\x13VTOMMSR\x14IBSVIRT\x19VMSARPROT\x1aSMTPROT\
    \x1dSVSMPAGEMSR\x1eNVSMSR";
/// `CPUID_AMDSEV_ECX_BITS` and `CPUID_AMDSEV_EDX_BITS`: numbers, no bit with a name.
pub const NO_BITS: &[u8] = b"\x10";
/// `XSAVE_BITS`: leaf 0xd.1, `%eax`.
pub const XSAVE_BITS: &[u8] = b"\x10\x01XSAVEOPT\x02XSAVEC\x03XGETBV1\x04XSAVES\x05XFD";
/// `ARCH_CAP_MSR_BITS`: `MSR_ARCH_CAPABILITIES`.
pub const ARCH_CAP_MSR_BITS: &[u8] = b"\
    \x10\x02IBRS_ALL\x03RSBA\x04SKIP_L1DFL\x05SSB_NO\x06MDS_NO\x07IF_PSCHANGE\x08TSX_CTRL\
    \x09TAA_NO\x0aMCU_CONTROL\x0bMISC_PKG_CT\x0cENERGY_FILT\x0dDOITM\x0eSBDR_SSDP_N\
    \x0fFBSDP_NO\x10PSDP_NO\x12FB_CLEAR\x13FB_CLEAR_CT\x14RRSBA\x15BHI_NO\x16XAPIC_DIS\
    \x18OVERCLOCK\x19PBRSB_NO\x1aGDS_CTRL\x1bGDS_NO\x1cRFDS_NO\x1dRFDS_CLEAR";
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::format;
    use std::vec::Vec;

    use super::*;

    /// The bytes of a C string's text, its octal escapes read.
    fn unescape(s: &str, to: &mut Vec<u8>) {
        let mut b = s.bytes().peekable();
        while let Some(c) = b.next() {
            if c != b'\\' {
                to.push(c);
                continue;
            }
            let mut n = 0;
            for _ in 0..3 {
                let Some(d) = b.next_if(|d| (b'0'..b'8').contains(d)) else {
                    break;
                };
                n = n * 8 + (d - b'0');
            }
            to.push(n);
        }
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn the_bits_are_the_headers() {
        let defs = crate::reftest::defines("sys/arch/amd64/include/specialreg.h");
        for (name, ours) in [
            ("CPUID_TSC", CPUID_TSC),
            ("CPUID_APIC", CPUID_APIC),
            ("CPUIDECX_MWAIT", CPUIDECX_MWAIT),
            ("CPUIDECX_EST", CPUIDECX_EST),
            ("CPUIDECX_SDBG", CPUIDECX_SDBG),
            ("CPUIDECX_X2APIC", CPUIDECX_X2APIC),
            ("CPUIDECX_XSAVE", CPUIDECX_XSAVE),
            ("CPUIDECX_RDRAND", CPUIDECX_RDRAND),
            ("CPUIDECX_HV", CPUIDECX_HV),
            ("TPM_SENSOR", TPM_SENSOR),
            ("TPM_ARAT", TPM_ARAT),
            ("TPM_PTS", TPM_PTS),
            ("TPM_EFFFREQ", TPM_EFFFREQ),
            ("SEFF0EBX_TSC_ADJUST", SEFF0EBX_TSC_ADJUST),
            ("SEFF0EBX_SMEP", SEFF0EBX_SMEP),
            ("SEFF0EBX_RDSEED", SEFF0EBX_RDSEED),
            ("SEFF0EBX_SMAP", SEFF0EBX_SMAP),
            ("SEFF0ECX_UMIP", SEFF0ECX_UMIP),
            ("SEFF0ECX_OSPKE", SEFF0ECX_OSPKE),
            ("SEFF0EDX_IBT", SEFF0EDX_IBT),
            ("SEFF0EDX_IBRS", SEFF0EDX_IBRS),
            ("SEFF0EDX_ARCH_CAP", SEFF0EDX_ARCH_CAP),
            ("CPUIDEAX_VERID", CPUIDEAX_VERID),
            ("CPUID_NXE", CPUID_NXE),
            ("CPUID_RDTSCP", CPUID_RDTSCP),
            ("CPUIDECX_TOPEXT", CPUIDECX_TOPEXT),
            ("CPUIDEDX_ITSC", CPUIDEDX_ITSC),
            ("CPUIDEBX_IBPB", CPUIDEBX_IBPB),
            ("CPUIDEBX_IBRS_ALWAYSON", CPUIDEBX_IBRS_ALWAYSON),
            ("MSR_ARCH_CAPABILITIES", MSR_ARCH_CAPABILITIES),
            ("ARCH_CAP_RDCL_NO", ARCH_CAP_RDCL_NO),
            ("ARCH_CAP_IBRS_ALL", ARCH_CAP_IBRS_ALL),
            ("ARCH_CAP_MDS_NO", ARCH_CAP_MDS_NO),
            ("ARCH_CAP_RFDS_NO", ARCH_CAP_RFDS_NO),
            ("ARCH_CAP_RFDS_CLEAR", ARCH_CAP_RFDS_CLEAR),
        ] {
            assert_eq!(
                crate::reftest::int(&defs, name),
                Some(ours.into()),
                "{name}"
            );
        }
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn the_names_are_the_headers() {
        let h = crate::reftest::openbsd_src().join("sys/arch/amd64/include/specialreg.h");
        let h = std::fs::read_to_string(h).unwrap();
        for (name, ours) in [
            ("CPUID_EDX_BITS", CPUID_EDX_BITS),
            ("CPUID_ECX_BITS", CPUID_ECX_BITS),
            ("SEFF0_EBX_BITS", SEFF0_EBX_BITS),
            ("SEFF0_ECX_BITS", SEFF0_ECX_BITS),
            ("SEFF0_EDX_BITS", SEFF0_EDX_BITS),
            ("SEFF2_EDX_BITS", SEFF2_EDX_BITS),
            ("TPM_EAX_BITS", TPM_EAX_BITS),
            ("TPM_ECX_BITS", TPM_ECX_BITS),
            ("CPUIDE_EDX_BITS", CPUIDE_EDX_BITS),
            ("CPUIDE_ECX_BITS", CPUIDE_ECX_BITS),
            ("CPUID_APMI_EDX_BITS", CPUID_APMI_EDX_BITS),
            ("CPUID_AMDSPEC_EBX_BITS", CPUID_AMDSPEC_EBX_BITS),
            ("CPUID_AMDSEV_EAX_BITS", CPUID_AMDSEV_EAX_BITS),
            ("XSAVE_BITS", XSAVE_BITS),
            ("ARCH_CAP_MSR_BITS", ARCH_CAP_MSR_BITS),
        ] {
            let at = h.find(&format!("#define {name} ")).unwrap();
            let mut text = Vec::new();
            for line in h[at..].lines() {
                for s in line.split('"').skip(1).step_by(2) {
                    unescape(s, &mut text);
                }
                if !line.ends_with('\\') {
                    break;
                }
            }
            assert_eq!(ours, text, "{name}");
        }
    }
}
/* </TESTS> */

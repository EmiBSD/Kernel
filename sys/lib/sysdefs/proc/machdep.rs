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
//! The `machdep` sysctl names (`<machine/cpu.h>`): the first constants of this crate that are
//! one machine's, each machine in a module of its own; and which of them `pledge(2)` lets a
//! program read.
//!
//! Upstream: sys/arch/arm64/include/cpu.h @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/include/cpu.h @ 3ce1f3f79392
//! LZ: sys/arch/arm64/include/cpu.rs@e8249449d905
//! LZ: sys/arch/amd64/include/cpu.rs@e8249449d905
//!
//! `pledge_sysctl()` tests four of the names under `#ifdef`, since no machine has them all.
//! Here a name a machine does not define is `None`: the check is the same code on every
//! machine, and a host test covers each of its arms.
//!
//! ## Redesign
//! - The names of LZ's `sys/arch/arm64/include/cpu.rs`, with the values they have there: the two
//!   that `pledge(2)` tests since N8.9c, the rest since N9.0.11, taken from the file that serves
//!   them (`kernel::base::arm64::machdep`'s `cpu_sysctl`). `CPU_MAXID` and `CTL_MACHDEP_NAMES`
//!   are sysctl(8)'s, which has the header.
//! - [`MachdepNames`] is LZ's four `Option<i32>` constants of `machine::Cpu` as one value: the
//!   kernel crate has no machine trait and picks its machine's module.
//! - N9.0.7: `c_abi!` binds every public item to its C name, and `crate::check` holds its value
//!   or layout to the header's in every build.
//! - N10.1: amd64's names, from LZ's `sys/arch/amd64/include/cpu.rs`, each machine's held to its
//!   own `<machine/cpu.h>`.

crate::c_abi! {
    after "sys/types.h";
    amd64 after "sys/time.h";
    rust MachdepNames, arm64::NAMES, amd64::NAMES;
}

/// The names of `<machine/cpu.h>` that `pledge_sysctl()` tests, `None` where the machine does
/// not define one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MachdepNames {
    /// `CPU_CHR2BLK`: a character major converted into a block one.
    pub cpu_chr2blk: Option<i32>,
    /// `CPU_SSE`: whether the processor has SSE, for i386's libm.
    pub cpu_sse: Option<i32>,
    /// `CPU_ID_AA64ISAR0`: arm64's `ID_AA64ISAR0_EL1`, for libcrypto.
    pub cpu_id_aa64isar0: Option<i32>,
    /// `CPU_ID_AA64ISAR1`: arm64's `ID_AA64ISAR1_EL1`, for libcrypto.
    pub cpu_id_aa64isar1: Option<i32>,
}

/// arm64's names (`sys/arch/arm64/include/cpu.h`).
pub mod arm64 {
    use super::MachdepNames;

    /// `CPU_COMPATIBLE`: the root node's `compatible` property.
    pub const CPU_COMPATIBLE: i32 = 1;
    /// `CPU_ID_AA64ISAR0`: `ID_AA64ISAR0_EL1`.
    pub const CPU_ID_AA64ISAR0: i32 = 2;
    /// `CPU_ID_AA64ISAR1`: `ID_AA64ISAR1_EL1`.
    pub const CPU_ID_AA64ISAR1: i32 = 3;
    /// `CPU_ID_AA64ISAR2`: `ID_AA64ISAR2_EL1`.
    pub const CPU_ID_AA64ISAR2: i32 = 4;
    /// `CPU_ID_AA64MMFR0`: `ID_AA64MMFR0_EL1`.
    pub const CPU_ID_AA64MMFR0: i32 = 5;
    /// `CPU_ID_AA64MMFR1`: `ID_AA64MMFR1_EL1`.
    pub const CPU_ID_AA64MMFR1: i32 = 6;
    /// `CPU_ID_AA64MMFR2`: `ID_AA64MMFR2_EL1`.
    pub const CPU_ID_AA64MMFR2: i32 = 7;
    /// `CPU_ID_AA64PFR0`: `ID_AA64PFR0_EL1`.
    pub const CPU_ID_AA64PFR0: i32 = 8;
    /// `CPU_ID_AA64PFR1`: `ID_AA64PFR1_EL1`.
    pub const CPU_ID_AA64PFR1: i32 = 9;
    /// `CPU_ID_AA64SMFR0`: `ID_AA64SMFR0_EL1`.
    pub const CPU_ID_AA64SMFR0: i32 = 10;
    /// `CPU_ID_AA64ZFR0`: `ID_AA64ZFR0_EL1`.
    pub const CPU_ID_AA64ZFR0: i32 = 11;
    /// `CPU_LIDACTION`: what closing the lid does.
    pub const CPU_LIDACTION: i32 = 12;
    /// `CPU_LED_BLINK`: whether the LEDs blink.
    pub const CPU_LED_BLINK: i32 = 13;

    /// arm64 defines neither `CPU_CHR2BLK` nor `CPU_SSE`.
    pub const NAMES: MachdepNames = MachdepNames {
        cpu_chr2blk: None,
        cpu_sse: None,
        cpu_id_aa64isar0: Some(CPU_ID_AA64ISAR0),
        cpu_id_aa64isar1: Some(CPU_ID_AA64ISAR1),
    };
}

/// amd64's names (`sys/arch/amd64/include/cpu.h`); 9 and 11 are not used.
pub mod amd64 {
    use super::MachdepNames;

    /// `CPU_CONSDEV`: the `dev_t` of the console.
    pub const CPU_CONSDEV: i32 = 1;
    /// `CPU_BIOS`: the BIOS variables (`CTL_BIOS`).
    pub const CPU_BIOS: i32 = 2;
    /// `CPU_BLK2CHR`: a block major converted into a character one.
    pub const CPU_BLK2CHR: i32 = 3;
    /// `CPU_CHR2BLK`: a character major converted into a block one.
    pub const CPU_CHR2BLK: i32 = 4;
    /// `CPU_ALLOWAPERTURE`: whether `/dev/xf86` may be mapped.
    pub const CPU_ALLOWAPERTURE: i32 = 5;
    /// `CPU_CPUVENDOR`: cpuid's vendor string.
    pub const CPU_CPUVENDOR: i32 = 6;
    /// `CPU_CPUID`: cpuid's signature.
    pub const CPU_CPUID: i32 = 7;
    /// `CPU_CPUFEATURE`: cpuid's features.
    pub const CPU_CPUFEATURE: i32 = 8;
    /// `CPU_KBDRESET`: whether the keyboard may reset the machine.
    pub const CPU_KBDRESET: i32 = 10;
    /// `CPU_XCRYPT`: whether a program may use VIA's xcrypt.
    pub const CPU_XCRYPT: i32 = 12;
    /// `CPU_HIBERNATEDELAY`: how long after a suspend the machine hibernates.
    pub const CPU_HIBERNATEDELAY: i32 = 13;
    /// `CPU_LIDACTION`: what closing the lid does.
    pub const CPU_LIDACTION: i32 = 14;
    /// `CPU_FORCEUKBD`: whether ukbd(4) is made the console keyboard.
    pub const CPU_FORCEUKBD: i32 = 15;
    /// `CPU_TSCFREQ`: the time stamp counter's frequency.
    pub const CPU_TSCFREQ: i32 = 16;
    /// `CPU_INVARIANTTSC`: whether that counter is invariant.
    pub const CPU_INVARIANTTSC: i32 = 17;
    /// `CPU_PWRACTION`: what the power button does.
    pub const CPU_PWRACTION: i32 = 18;
    /// `CPU_RETPOLINE`: whether the processor needs retpolines.
    pub const CPU_RETPOLINE: i32 = 19;
    /// `CPU_VMMODE`: the virtualization mode.
    pub const CPU_VMMODE: i32 = 20;

    /// amd64 defines `CPU_CHR2BLK` alone of the four.
    pub const NAMES: MachdepNames = MachdepNames {
        cpu_chr2blk: Some(CPU_CHR2BLK),
        cpu_sse: None,
        cpu_id_aa64isar0: None,
        cpu_id_aa64isar1: None,
    };
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn each_machine_defines_these_names_and_not_the_others() {
        for (header, names) in [
            ("sys/arch/arm64/include/cpu.h", arm64::NAMES),
            ("sys/arch/amd64/include/cpu.h", amd64::NAMES),
        ] {
            let defs = crate::reftest::defines(header);
            for (name, value) in [
                ("CPU_CHR2BLK", names.cpu_chr2blk),
                ("CPU_SSE", names.cpu_sse),
                ("CPU_ID_AA64ISAR0", names.cpu_id_aa64isar0),
                ("CPU_ID_AA64ISAR1", names.cpu_id_aa64isar1),
            ] {
                let theirs = crate::reftest::int(&defs, name);
                assert_eq!(theirs, value.map(i64::from), "{header}: {name}");
            }
        }
    }
}
/* </TESTS> */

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
/* </LICENSES> */

/* <CODE> */
//! The `machdep` sysctl names that `pledge(2)` lets a program read (`<machine/cpu.h>`): the
//! first constants of this crate that are one machine's, each machine in a module of its own.
//!
//! Upstream: sys/arch/arm64/include/cpu.h @ 3ce1f3f79392
//! LZ: sys/arch/arm64/include/cpu.rs@e8249449d905
//!
//! `pledge_sysctl()` tests four of the names under `#ifdef`, since no machine has them all.
//! Here a name a machine does not define is `None`: the check is the same code on every
//! machine, and a host test covers each of its arms.
//!
//! ## Redesign
//! - Two constants of LZ's `sys/arch/arm64/include/cpu.rs`, with the values they have there.
//!   The rest of `CTL_MACHDEP`'s names are where they are read, the kernel's `cpu_sysctl`
//!   (`kernel::base::arm64::machdep`).
//! - [`MachdepNames`] is LZ's four `Option<i32>` constants of `machine::Cpu` as one value: the
//!   kernel crate has no machine trait and picks its machine's module.
//! - N9.0.7: `c_abi!` binds every public item to its C name, and `crate::check` holds its value
//!   or layout to the header's in every build.

crate::c_abi! {
    after "sys/types.h";
    rust MachdepNames, arm64::NAMES;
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

    /// `CPU_ID_AA64ISAR0`: `ID_AA64ISAR0_EL1`.
    pub const CPU_ID_AA64ISAR0: i32 = 2;
    /// `CPU_ID_AA64ISAR1`: `ID_AA64ISAR1_EL1`.
    pub const CPU_ID_AA64ISAR1: i32 = 3;

    /// arm64 defines neither `CPU_CHR2BLK` nor `CPU_SSE`.
    pub const NAMES: MachdepNames = MachdepNames {
        cpu_chr2blk: None,
        cpu_sse: None,
        cpu_id_aa64isar0: Some(CPU_ID_AA64ISAR0),
        cpu_id_aa64isar1: Some(CPU_ID_AA64ISAR1),
    };
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn arm64_defines_these_names_and_not_the_others() {
        let defs = crate::reftest::defines("sys/arch/arm64/include/cpu.h");
        for (name, value) in [
            ("CPU_CHR2BLK", arm64::NAMES.cpu_chr2blk),
            ("CPU_SSE", arm64::NAMES.cpu_sse),
            ("CPU_ID_AA64ISAR0", arm64::NAMES.cpu_id_aa64isar0),
            ("CPU_ID_AA64ISAR1", arm64::NAMES.cpu_id_aa64isar1),
        ] {
            assert_eq!(
                crate::reftest::int(&defs, name),
                value.map(i64::from),
                "{name}"
            );
        }
    }
}
/* </TESTS> */

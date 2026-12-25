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
 * Copyright (c) 2013, 2014 Andrew Turner
 * Copyright (c) 2015 The FreeBSD Foundation
 * All rights reserved.
 *
 * This software was developed by Andrew Turner under
 * sponsorship from the FreeBSD Foundation.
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
 *
 * $FreeBSD: head/sys/arm64/include/armreg.h 309248 2016-11-28 14:24:07Z andrew $
 */

/*-
 * Copyright (c) 2013, 2014 Andrew Turner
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
 *
 * $FreeBSD: head/sys/arm64/include/hypervisor.h 281494 2015-04-13 14:43:10Z andrew $
 */
/* </LICENSES> */

/* <CODE> */
//! arm64 `<machine/armreg.h>`: the bits of the system registers that `hal`'s machine code
//! reads (the exception entry, the trap, the system call and the signal frame).
//!
//! Upstream: sys/arch/arm64/include/armreg.h @ 3ce1f3f79392
//! Upstream: sys/arch/arm64/include/hypervisor.h @ 3ce1f3f79392
//! LZ: sys/arch/arm64/include/armreg.rs@e8249449d905
//! LZ: sys/arch/arm64/include/hypervisor.rs@e8249449d905
//!
//! ## Redesign
//! - N4.8b: the part of the header the trap code needs moves with it into `hal` (the
//!   `ESR_ELx` exception classes and syndrome bits, `INSN_SIZE`, the `PSR` bits, the
//!   `MDSCR_EL1` single-step bit); `bsd`'s `sys/arch/arm64/include/armreg.rs` keeps the whole
//!   header, with its `READ_SPECIALREG`/`WRITE_SPECIALREG` macros, for the CPU, timer and
//!   interrupt-controller code still there (N7). Values are the C's; `hal` reads the
//!   registers with its own `asm!` where it needs them.
//! - `trap.c`'s `accesstype`, a pure decode of the data-abort syndrome, sits beside the bits
//!   it reads, so the host tests check it (`sys/hal/arch/host/mod.rs` compiles this header).
//! - N7.2c c1: the bits of `SCTLR_EL1`, `TCR_EL1`, `CNTHCTL_EL2`, `ICC_SRE_EL2`, `CPACR_EL1`,
//!   `MPIDR_EL1` and `ID_AA64PFR0_EL1` that `start_mmu`, `drop_to_el1` and the secondary CPUs'
//!   entry use (`arch/arm64/start.rs`), and the five `HCR_EL2`/`CPTR_EL2` words of
//!   `<machine/hypervisor.h>` that `drop_to_el1` writes, beside them (so this module derives
//!   from LZ's `include/hypervisor.rs` too, whose notice it carries). Values are the C's.
//! - N7.2c c2: the bits `cpu_init` sets on the running CPU (`SCTLR_EL1`'s PAN, pointer
//!   authentication and BTI bits, `TCR_A1`, the `CPACR_EL1` trap values, `DBG_MDSCR_TDCC`),
//!   `CSSELR_EL1`'s fields (the cache geometry), and the `ID_AA64*` fields `hal` checks
//!   itself before it sets a feature or reads `RNDR` (`arch/arm64/ident.rs`), with the
//!   identification fields the kernel's CPU driver reads. Values are the C's.
//! - N9.12: what no code reads is not here (the names of the fields' other values, the
//!   registers of an EL2 kernel); the timer's and the GIC's bits are their drivers'
//!   (`kernel::dev::arm64::{agtimer, agintc}`).
//! - N9.11: `PSR_SS` and `DBG_MDSCR_KDE`, for the software step the debugger asks for
//!   (`arch/arm64/trap.rs`, `single_step`).

use sysdefs::vm::mman::{PROT_EXEC, PROT_READ, PROT_WRITE};

/// `INSN_SIZE`: every A64 instruction is four bytes.
pub const INSN_SIZE: usize = 4;

/// `ESR_ELx_ISS_MASK`: the instruction specific syndrome.
pub const ESR_ELX_ISS_MASK: u64 = 0x00ff_ffff;
/// `ISS_DATA_CM`: a cache maintenance instruction.
pub const ISS_DATA_CM: u64 = 0x01 << 8;
/// `ISS_DATA_WnR`: the access was a write.
pub const ISS_DATA_WNR: u64 = 0x01 << 6;
/// `ISS_DATA_DFSC_MASK`: the data fault status code.
pub const ISS_DATA_DFSC_MASK: u64 = 0x3f;
/// `ISS_DATA_DFSC_ALIGN`: alignment fault.
pub const ISS_DATA_DFSC_ALIGN: u64 = 0x21;
/// `ISS_BRK_COMMENT_MASK`: the immediate of a `brk` instruction.
pub const ISS_BRK_COMMENT_MASK: u64 = 0xffff;
/// `ISS_MSR_DIR`: a read (`mrs`).
pub const ISS_MSR_DIR: u64 = 0x01;
/// `ISS_MSR_Rt_SHIFT`.
pub const ISS_MSR_RT_SHIFT: u32 = 5;
/// `ISS_MSR_Rt_MASK`.
pub const ISS_MSR_RT_MASK: u64 = 0x1f << ISS_MSR_RT_SHIFT;
/// `ISS_MSR_CRm_SHIFT`.
pub const ISS_MSR_CRM_SHIFT: u32 = 1;
/// `ISS_MSR_CRm_MASK`.
pub const ISS_MSR_CRM_MASK: u64 = 0xf << ISS_MSR_CRM_SHIFT;
/// `ISS_MSR_CRn_SHIFT`.
pub const ISS_MSR_CRN_SHIFT: u32 = 10;
/// `ISS_MSR_CRn_MASK`.
pub const ISS_MSR_CRN_MASK: u64 = 0xf << ISS_MSR_CRN_SHIFT;
/// `ISS_MSR_OP1_SHIFT`.
pub const ISS_MSR_OP1_SHIFT: u32 = 14;
/// `ISS_MSR_OP1_MASK`.
pub const ISS_MSR_OP1_MASK: u64 = 0x7 << ISS_MSR_OP1_SHIFT;
/// `ISS_MSR_OP2_SHIFT`.
pub const ISS_MSR_OP2_SHIFT: u32 = 17;
/// `ISS_MSR_OP2_MASK`.
pub const ISS_MSR_OP2_MASK: u64 = 0x7 << ISS_MSR_OP2_SHIFT;
/// `ISS_MSR_OP0_SHIFT`.
pub const ISS_MSR_OP0_SHIFT: u32 = 20;
/// `ISS_MSR_OP0_MASK`.
pub const ISS_MSR_OP0_MASK: u64 = 0x3 << ISS_MSR_OP0_SHIFT;

/// `ISS_MSR_OP0(esr)` and its siblings: one field of a trapped `msr`/`mrs` syndrome.
pub const fn iss_msr_field(esr: u64, mask: u64, shift: u32) -> u64 {
    (esr & mask) >> shift
}

/// `ESR_ELx_EC_SHIFT`: the exception class field.
pub const ESR_ELX_EC_SHIFT: u32 = 26;
/// `ESR_ELx_EC_MASK`.
pub const ESR_ELX_EC_MASK: u64 = 0x3f << 26;

/// `ESR_ELx_EXCEPTION(esr)`: the exception class of a syndrome.
pub const fn esr_elx_exception(esr: u64) -> u32 {
    ((esr & ESR_ELX_EC_MASK) >> ESR_ELX_EC_SHIFT) as u32
}

/// `accesstype` (`trap.c`): the access an abort's syndrome describes, `PROT_EXEC` for an
/// instruction abort; a cache maintenance instruction reports `WnR` but reads.
pub const fn accesstype(esr: u64, exe: bool) -> i32 {
    if exe {
        return PROT_EXEC;
    }
    if (esr & ISS_DATA_CM) == 0 && (esr & ISS_DATA_WNR) != 0 {
        PROT_WRITE
    } else {
        PROT_READ
    }
}

/// `EXCP_UNKNOWN`: Unkwn exception.
pub const EXCP_UNKNOWN: u32 = 0x00;
/// `EXCP_FP_SIMD`: FP/SIMD trap.
pub const EXCP_FP_SIMD: u32 = 0x07;
/// `EXCP_BRANCH_TGT`: Branch target exception.
pub const EXCP_BRANCH_TGT: u32 = 0x0d;
/// `EXCP_SVC`: SVC trap.
pub const EXCP_SVC: u32 = 0x15;
/// `EXCP_MSR`: MSR/MRS trap.
pub const EXCP_MSR: u32 = 0x18;
/// `EXCP_SVE`: SVE trap.
pub const EXCP_SVE: u32 = 0x19;
/// `EXCP_FPAC`: Faulting PAC trap.
pub const EXCP_FPAC: u32 = 0x1c;
/// `EXCP_INSN_ABORT_L`: Instruction abort, from lower EL.
pub const EXCP_INSN_ABORT_L: u32 = 0x20;
/// `EXCP_INSN_ABORT`: Instruction abort, from same EL.
pub const EXCP_INSN_ABORT: u32 = 0x21;
/// `EXCP_PC_ALIGN`: PC alignment fault.
pub const EXCP_PC_ALIGN: u32 = 0x22;
/// `EXCP_DATA_ABORT_L`: Data abort, from lower EL.
pub const EXCP_DATA_ABORT_L: u32 = 0x24;
/// `EXCP_DATA_ABORT`: Data abort, from same EL.
pub const EXCP_DATA_ABORT: u32 = 0x25;
/// `EXCP_SP_ALIGN`: SP alignment fault.
pub const EXCP_SP_ALIGN: u32 = 0x26;
/// `EXCP_TRAP_FP`: Trapped FP exception.
pub const EXCP_TRAP_FP: u32 = 0x2c;
/// `EXCP_SOFTSTP_EL0`: Software Step, from lower EL.
pub const EXCP_SOFTSTP_EL0: u32 = 0x32;
/// `EXCP_SOFTSTP_EL1`: Software Step, from same EL.
pub const EXCP_SOFTSTP_EL1: u32 = 0x33;
/// `EXCP_WATCHPT_EL1`: Watchpoint, from same EL.
pub const EXCP_WATCHPT_EL1: u32 = 0x35;
/// `EXCP_BRK`: Breakpoint.
pub const EXCP_BRK: u32 = 0x3c;

/// `DBG_MDSCR_SS`: software step enable.
pub const DBG_MDSCR_SS: u64 = 0x1;
/// `DBG_MDSCR_KDE`: debug exceptions from the kernel's own exception level.
pub const DBG_MDSCR_KDE: u64 = 0x1 << 13;

/// `PSR_M_MASK`.
pub const PSR_M_MASK: u64 = 0x0000_001f;
/// `PSR_M_EL0t`: the EL0 mode (`SPSR_EL1.M`).
#[allow(non_upper_case_globals)]
pub const PSR_M_EL0t: u64 = 0x0000_0000;
/// `PSR_F`: FIQ masked.
pub const PSR_F: u64 = 0x0000_0040;
/// `PSR_I`: IRQ masked.
pub const PSR_I: u64 = 0x0000_0080;
/// `PSR_BTYPE`: the branch type of the last indirect branch (BTI).
pub const PSR_BTYPE: u64 = 0x0000_0c00;
/// `PSR_DIT`: data independent timing (a new program's, `setregs`).
pub const PSR_DIT: u64 = 0x0100_0000;
/// `PSR_C`: the carry flag, the system call's error flag.
pub const PSR_C: u64 = 0x2000_0000;

/// `PSR_M_EL1H`: the EL1 mode on `SP_EL1` (`SPSR_EL2.M`, `drop_to_el1`).
pub const PSR_M_EL1H: u64 = 0x0000_0005;
/// `PSR_A`: SError masked.
pub const PSR_A: u64 = 0x0000_0100;
/// `PSR_SS`: the return runs one instruction and takes a software step exception.
pub const PSR_SS: u64 = 0x0020_0000;
/// `PSR_D`: debug exceptions masked.
pub const PSR_D: u64 = 0x0000_0200;

/// `SCTLR_RES0`: the bits of `SCTLR_EL1` `start_mmu` clears.
pub const SCTLR_RES0: u64 = 0xffff_ffff_c822_2400;
/// `SCTLR_RES1`: the bits of `SCTLR_EL1` that read as one.
pub const SCTLR_RES1: u64 = 0x0000_0000_30d0_0800;
/// `SCTLR_M`: the MMU.
pub const SCTLR_M: u64 = 0x0000_0000_0000_0001;
/// `SCTLR_A`: alignment checking.
pub const SCTLR_A: u64 = 0x0000_0000_0000_0002;
/// `SCTLR_C`: the data cache.
pub const SCTLR_C: u64 = 0x0000_0000_0000_0004;
/// `SCTLR_SA`: stack alignment checking at EL1.
pub const SCTLR_SA: u64 = 0x0000_0000_0000_0008;
/// `SCTLR_SA0`: stack alignment checking at EL0.
pub const SCTLR_SA0: u64 = 0x0000_0000_0000_0010;
/// `SCTLR_CP15BEN`: AArch32 CP15 barriers.
pub const SCTLR_CP15BEN: u64 = 0x0000_0000_0000_0020;
/// `SCTLR_THEE`: ThumbEE.
pub const SCTLR_THEE: u64 = 0x0000_0000_0000_0040;
/// `SCTLR_ITD`: AArch32 IT instruction disable.
pub const SCTLR_ITD: u64 = 0x0000_0000_0000_0080;
/// `SCTLR_SED`: AArch32 SETEND disable.
pub const SCTLR_SED: u64 = 0x0000_0000_0000_0100;
/// `SCTLR_UMA`: EL0 access to the interrupt masks.
pub const SCTLR_UMA: u64 = 0x0000_0000_0000_0200;
/// `SCTLR_I`: the instruction cache.
pub const SCTLR_I: u64 = 0x0000_0000_0000_1000;
/// `SCTLR_DZE`: EL0 `dc zva`.
pub const SCTLR_DZE: u64 = 0x0000_0000_0000_4000;
/// `SCTLR_UCT`: EL0 reads of `CTR_EL0`.
pub const SCTLR_UCT: u64 = 0x0000_0000_0000_8000;
/// `SCTLR_nTWI`: EL0 `wfi` not trapped.
#[allow(non_upper_case_globals)]
pub const SCTLR_nTWI: u64 = 0x0000_0000_0001_0000;
/// `SCTLR_nTWE`: EL0 `wfe` not trapped.
#[allow(non_upper_case_globals)]
pub const SCTLR_nTWE: u64 = 0x0000_0000_0004_0000;
/// `SCTLR_WXN`: writable means never executable.
pub const SCTLR_WXN: u64 = 0x0000_0000_0008_0000;
/// `SCTLR_EOE`: EL0 big-endian data.
pub const SCTLR_EOE: u64 = 0x0000_0000_0100_0000;
/// `SCTLR_EE`: EL1 big-endian data.
pub const SCTLR_EE: u64 = 0x0000_0000_0200_0000;
/// `SCTLR_UCI`: EL0 cache maintenance.
pub const SCTLR_UCI: u64 = 0x0000_0000_0400_0000;
/// `SCTLR_SPAN`: PAN is not set on exception entry to EL1 while this is set.
pub const SCTLR_SPAN: u64 = 0x0000_0000_0080_0000;
/// `SCTLR_EnDA`: pointer authentication with the DA key.
#[allow(non_upper_case_globals)]
pub const SCTLR_EnDA: u64 = 0x0000_0000_0800_0000;
/// `SCTLR_EnIB`: pointer authentication with the IB key.
#[allow(non_upper_case_globals)]
pub const SCTLR_EnIB: u64 = 0x0000_0000_4000_0000;
/// `SCTLR_EnIA`: pointer authentication with the IA key.
#[allow(non_upper_case_globals)]
pub const SCTLR_EnIA: u64 = 0x0000_0000_8000_0000;
/// `SCTLR_EnDB`: pointer authentication with the DB key.
#[allow(non_upper_case_globals)]
pub const SCTLR_EnDB: u64 = 0x0000_0000_0000_2000;
/// `SCTLR_BT0`: PACIxSP are not compatible with BTI at EL0.
pub const SCTLR_BT0: u64 = 0x0000_0008_0000_0000;
/// `SCTLR_BT1`: the same at EL1.
pub const SCTLR_BT1: u64 = 0x0000_0010_0000_0000;
/// `SCTLR_EPAN`: enhanced PAN.
pub const SCTLR_EPAN: u64 = 0x0200_0000_0000_0000;

/// `TCR_T0SZ_SHIFT`.
pub const TCR_T0SZ_SHIFT: u32 = 0;
/// `TCR_T0SZ(x)`: the lower half's size field.
pub const fn tcr_t0sz(x: u64) -> u64 {
    x << TCR_T0SZ_SHIFT
}
/// `TCR_T1SZ(x)`: the upper half's size field.
pub const fn tcr_t1sz(x: u64) -> u64 {
    x << 16
}
/// `TCR_A1`: the ASID comes from `TTBR1_EL1`.
pub const TCR_A1: u64 = 1 << 22;
/// `TCR_AS`: 16-bit ASIDs.
pub const TCR_AS: u64 = 1 << 36;
/// `TCR_TG1_4K`: 4 KiB granules in the upper half.
pub const TCR_TG1_4K: u64 = 2 << 30;
/// `TCR_SH1_IS`: the upper half's walks inner shareable.
pub const TCR_SH1_IS: u64 = 0x3 << 28;
/// `TCR_ORGN1_WBWA`: the upper half's walks outer write-back.
pub const TCR_ORGN1_WBWA: u64 = 0x1 << 26;
/// `TCR_IRGN1_WBWA`: the upper half's walks inner write-back.
pub const TCR_IRGN1_WBWA: u64 = 0x1 << 24;
/// `TCR_TG0_4K`: 4 KiB granules in the lower half.
pub const TCR_TG0_4K: u64 = 0 << 14;
/// `TCR_SH0_IS`: the lower half's walks inner shareable.
pub const TCR_SH0_IS: u64 = 0x3 << 12;
/// `TCR_ORGN0_WBWA`: the lower half's walks outer write-back.
pub const TCR_ORGN0_WBWA: u64 = 0x1 << 10;
/// `TCR_IRGN0_WBWA`: the lower half's walks inner write-back.
pub const TCR_IRGN0_WBWA: u64 = 0x1 << 8;
/// `TCR_CACHE_ATTRS`.
pub const TCR_CACHE_ATTRS: u64 = TCR_IRGN0_WBWA | TCR_IRGN1_WBWA | TCR_ORGN0_WBWA | TCR_ORGN1_WBWA;
/// `TCR_SMP_ATTRS`.
pub const TCR_SMP_ATTRS: u64 = TCR_SH0_IS | TCR_SH1_IS;

/// `CNTHCTL_EL1PCEN`: EL1 access to the physical timer.
pub const CNTHCTL_EL1PCEN: u64 = 1 << 1;
/// `CNTHCTL_EL1PCTEN`: EL1 access to the physical counter.
pub const CNTHCTL_EL1PCTEN: u64 = 1 << 0;

/// `ICC_SRE_EL2_SRE`: the GICv3 system register interface at EL2.
pub const ICC_SRE_EL2_SRE: u64 = 1 << 0;
/// `ICC_SRE_EL2_EN`: EL1 access to `ICC_SRE_EL1`.
pub const ICC_SRE_EL2_EN: u64 = 1 << 3;

/// `CPACR_ZEN_MASK`: the SVE trap field of `CPACR_EL1` (0: EL0 and EL1 trap).
pub const CPACR_ZEN_MASK: u64 = 0x3 << 16;
/// `CPACR_FPEN_MASK`: the FP/SIMD trap field of `CPACR_EL1` (0: EL0 and EL1 trap).
pub const CPACR_FPEN_MASK: u64 = 0x3 << 20;
/// `CPACR_ZEN_TRAP_ALL1`: SVE traps from EL0 and EL1.
pub const CPACR_ZEN_TRAP_ALL1: u64 = 0;
/// `CPACR_ZEN_TRAP_EL0`: SVE traps from EL0 only.
pub const CPACR_ZEN_TRAP_EL0: u64 = 0x1 << 16;
/// `CPACR_FPEN_TRAP_EL0`: FP/SIMD traps from EL0 only.
pub const CPACR_FPEN_TRAP_EL0: u64 = 0x1 << 20;

/// `CSSELR_IND`: `CSSELR_EL1` selects the instruction cache of its level.
pub const CSSELR_IND: u64 = 1 << 0;
/// `CSSELR_LEVEL_SHIFT`: `CSSELR_EL1`'s level field (the level minus one).
pub const CSSELR_LEVEL_SHIFT: u32 = 1;

/// `DBG_MDSCR_TDCC`: EL0 accesses to the debug communication channel trap.
pub const DBG_MDSCR_TDCC: u64 = 0x1 << 12;

/// `MPIDR_AFF3`.
pub const MPIDR_AFF3: u64 = 0xFF << 32;
/// `MPIDR_AFF2`.
pub const MPIDR_AFF2: u64 = 0xFF << 16;
/// `MPIDR_AFF1`.
pub const MPIDR_AFF1: u64 = 0xFF << 8;
/// `MPIDR_AFF0`.
pub const MPIDR_AFF0: u64 = 0xFF;
/// `MPIDR_AFF`: the affinity fields, a CPU's id in the firmware's tables.
pub const MPIDR_AFF: u64 = MPIDR_AFF3 | MPIDR_AFF2 | MPIDR_AFF1 | MPIDR_AFF0;

/// Whether the CPU whose `MPIDR_EL1` is `mpidr` is the one a firmware table's `reg` (`hwid`)
/// names: their affinity fields are equal (`mainbus`/`cpu_attach`'s `fa_reg[0].addr ==
/// (mpidr & MPIDR_AFF)`). The secondary start's landing checks it; `start.S`'s spin entry
/// does the same `and` and `cmp` before it takes its record.
pub const fn mpidr_names(mpidr: u64, hwid: u64) -> bool {
    mpidr & MPIDR_AFF == hwid & MPIDR_AFF
}

/// `ID_AA64ISAR0_RNDR_MASK`: `RNDR`/`RNDRRS` (FEAT_RNG).
pub const ID_AA64ISAR0_RNDR_MASK: u64 = 0xf << 60;
/// `ID_AA64ISAR0_RNDR_IMPL`.
pub const ID_AA64ISAR0_RNDR_IMPL: u64 = 0x1 << 60;
/// `ID_AA64ISAR1_APA_MASK`: pointer authentication by the architected algorithm (QARMA5).
pub const ID_AA64ISAR1_APA_MASK: u64 = 0xf << 4;
/// `ID_AA64ISAR1_APA_PAC`.
pub const ID_AA64ISAR1_APA_PAC: u64 = 0x1 << 4;
/// `ID_AA64ISAR1_API_MASK`: pointer authentication by an implementation's algorithm.
pub const ID_AA64ISAR1_API_MASK: u64 = 0xf << 8;
/// `ID_AA64ISAR1_API_PAC`.
pub const ID_AA64ISAR1_API_PAC: u64 = 0x1 << 8;
/// `ID_AA64ISAR2_APA3_MASK`: pointer authentication by QARMA3.
pub const ID_AA64ISAR2_APA3_MASK: u64 = 0xf << 12;
/// `ID_AA64ISAR2_APA3_PAC`.
pub const ID_AA64ISAR2_APA3_PAC: u64 = 0x1 << 12;
/// `ID_AA64MMFR1_PAN_MASK`: privileged access never.
pub const ID_AA64MMFR1_PAN_MASK: u64 = 0xf << 20;
/// `ID_AA64MMFR1_PAN_IMPL`.
pub const ID_AA64MMFR1_PAN_IMPL: u64 = 0x1 << 20;
/// `ID_AA64MMFR1_PAN_EPAN`: enhanced PAN.
pub const ID_AA64MMFR1_PAN_EPAN: u64 = 0x3 << 20;
/// `ID_AA64PFR0_SVE_MASK`: the scalable vector extension.
pub const ID_AA64PFR0_SVE_MASK: u64 = 0xf << 32;
/// `ID_AA64PFR0_SVE_IMPL`.
pub const ID_AA64PFR0_SVE_IMPL: u64 = 0x1 << 32;
/// `ID_AA64PFR0_DIT_MASK`: data independent timing.
pub const ID_AA64PFR0_DIT_MASK: u64 = 0xf << 48;
/// `ID_AA64PFR0_DIT_IMPL`.
pub const ID_AA64PFR0_DIT_IMPL: u64 = 0x1 << 48;
/// `ID_AA64PFR1_BT_MASK`: branch target identification.
pub const ID_AA64PFR1_BT_MASK: u64 = 0xf;
/// `ID_AA64PFR1_BT_IMPL`.
pub const ID_AA64PFR1_BT_IMPL: u64 = 0x1;

/// `ID_AA64PFR0_GIC_SHIFT`.
pub const ID_AA64PFR0_GIC_SHIFT: u32 = 24;
/// `ID_AA64PFR0_GIC_BITS`.
pub const ID_AA64PFR0_GIC_BITS: u64 = 0x4;
/// `ID_AA64PFR0_GIC_CPUIF_EN`: the GICv3 CPU interface's system registers.
pub const ID_AA64PFR0_GIC_CPUIF_EN: u64 = 0x1 << ID_AA64PFR0_GIC_SHIFT;

/// `CPTR_RES1` (`<machine/hypervisor.h>`): `CPTR_EL2`'s bits that read as one.
pub const CPTR_RES1: u64 = 0x0000_32ff;
/// `HCR_TGE` (`<machine/hypervisor.h>`): EL2 traps general exceptions.
pub const HCR_TGE: u64 = 0x0000_0000_0800_0000;
/// `HCR_RW` (`<machine/hypervisor.h>`): EL1 is AArch64.
pub const HCR_RW: u64 = 0x0000_0000_8000_0000;
/// `HCR_E2H` (`<machine/hypervisor.h>`): the EL2 host.
pub const HCR_E2H: u64 = 0x0000_0004_0000_0000;
/// `HCR_APK` (`<machine/hypervisor.h>`): pointer authentication keys untrapped.
pub const HCR_APK: u64 = 0x0000_0100_0000_0000;
/// `HCR_API` (`<machine/hypervisor.h>`): pointer authentication instructions untrapped.
pub const HCR_API: u64 = 0x0000_0200_0000_0000;

// N7.2c c2: the identification fields the kernel's `cpu(4)` reads (`hal::cpu::ident::armreg`),
// from LZ's header, values the C's.

/// `CCSIDR_SETS_MASK`.
pub const CCSIDR_SETS_MASK: u64 = 0x0fff_e000;
/// `CCSIDR_SETS_SHIFT`.
pub const CCSIDR_SETS_SHIFT: u32 = 13;
/// `CCSIDR_SETS(reg)`: the number of sets (old 32-bit format).
pub const fn ccsidr_sets(reg: u64) -> u32 {
    (((reg & CCSIDR_SETS_MASK) >> CCSIDR_SETS_SHIFT) + 1) as u32
}
/// `CCSIDR_WAYS_MASK`.
pub const CCSIDR_WAYS_MASK: u64 = 0x0000_1ff8;
/// `CCSIDR_WAYS_SHIFT`.
pub const CCSIDR_WAYS_SHIFT: u32 = 3;
/// `CCSIDR_WAYS(reg)`: the associativity (old 32-bit format).
pub const fn ccsidr_ways(reg: u64) -> u32 {
    (((reg & CCSIDR_WAYS_MASK) >> CCSIDR_WAYS_SHIFT) + 1) as u32
}
/// `CCSIDR_LINE_MASK`.
pub const CCSIDR_LINE_MASK: u64 = 0x0000_0007;
/// `CCSIDR_LINE_SIZE(reg)`: the line size in bytes (old 32-bit format).
pub const fn ccsidr_line_size(reg: u64) -> u32 {
    1 << ((reg & CCSIDR_LINE_MASK) + 4)
}
/// `CCSIDR_CCIDX_SETS_MASK`.
pub const CCSIDR_CCIDX_SETS_MASK: u64 = 0x00ff_ffff_0000_0000;
/// `CCSIDR_CCIDX_SETS_SHIFT`.
pub const CCSIDR_CCIDX_SETS_SHIFT: u32 = 32;
/// `CCSIDR_CCIDX_SETS(reg)`: the number of sets (64-bit format, `FEAT_CCIDX`).
pub const fn ccsidr_ccidx_sets(reg: u64) -> u32 {
    (((reg & CCSIDR_CCIDX_SETS_MASK) >> CCSIDR_CCIDX_SETS_SHIFT) + 1) as u32
}
/// `CCSIDR_CCIDX_WAYS_MASK`.
pub const CCSIDR_CCIDX_WAYS_MASK: u64 = 0x0000_0000_00ff_fff8;
/// `CCSIDR_CCIDX_WAYS_SHIFT`.
pub const CCSIDR_CCIDX_WAYS_SHIFT: u32 = 3;
/// `CCSIDR_CCIDX_WAYS(reg)`: the associativity (64-bit format).
pub const fn ccsidr_ccidx_ways(reg: u64) -> u32 {
    (((reg & CCSIDR_CCIDX_WAYS_MASK) >> CCSIDR_CCIDX_WAYS_SHIFT) + 1) as u32
}
/// `CCSIDR_CCIDX_LINE_MASK`.
pub const CCSIDR_CCIDX_LINE_MASK: u64 = 0x0000_0000_0000_0007;
/// `CCSIDR_CCIDX_LINE_SIZE(reg)`: the line size in bytes (64-bit format).
pub const fn ccsidr_ccidx_line_size(reg: u64) -> u32 {
    1 << ((reg & CCSIDR_CCIDX_LINE_MASK) + 4)
}
/// `CLIDR_CTYPE_MASK`.
pub const CLIDR_CTYPE_MASK: u64 = 0x7;
/// `CLIDR_CTYPE_INSN`.
pub const CLIDR_CTYPE_INSN: u64 = 0x1;
/// `CLIDR_CTYPE_DATA`.
pub const CLIDR_CTYPE_DATA: u64 = 0x2;
/// `CLIDR_CTYPE_UNIFIED`.
pub const CLIDR_CTYPE_UNIFIED: u64 = 0x4;
/// `CTR_IL1P_SHIFT`.
pub const CTR_IL1P_SHIFT: u32 = 14;
/// `CTR_IL1P_MASK`.
pub const CTR_IL1P_MASK: u64 = 0x3 << CTR_IL1P_SHIFT;
/// `CTR_IL1P_AIVIVT`.
pub const CTR_IL1P_AIVIVT: u64 = 0x1 << CTR_IL1P_SHIFT;
/// `CTR_IL1P_VIPT`.
pub const CTR_IL1P_VIPT: u64 = 0x2 << CTR_IL1P_SHIFT;
/// `CTR_IL1P_PIPT`.
pub const CTR_IL1P_PIPT: u64 = 0x3 << CTR_IL1P_SHIFT;
/// `CNTV_CTL_IMASK`.
pub const CNTV_CTL_IMASK: u32 = 1 << 1;
/// `ID_AA64ISAR0_MASK`.
pub const ID_AA64ISAR0_MASK: u64 = 0xfffffffff0fffff0;
/// `ID_AA64ISAR0_AES_SHIFT`.
pub const ID_AA64ISAR0_AES_SHIFT: u32 = 4;
/// `ID_AA64ISAR0_AES_MASK`.
pub const ID_AA64ISAR0_AES_MASK: u64 = 0xf << ID_AA64ISAR0_AES_SHIFT;
/// `ID_AA64ISAR0_AES_BASE`.
pub const ID_AA64ISAR0_AES_BASE: u64 = 0x1 << ID_AA64ISAR0_AES_SHIFT;
/// `ID_AA64ISAR0_AES_PMULL`.
pub const ID_AA64ISAR0_AES_PMULL: u64 = 0x2 << ID_AA64ISAR0_AES_SHIFT;
/// `ID_AA64ISAR0_SHA1_SHIFT`.
pub const ID_AA64ISAR0_SHA1_SHIFT: u32 = 8;
/// `ID_AA64ISAR0_SHA1_MASK`.
pub const ID_AA64ISAR0_SHA1_MASK: u64 = 0xf << ID_AA64ISAR0_SHA1_SHIFT;
/// `ID_AA64ISAR0_SHA1_BASE`.
pub const ID_AA64ISAR0_SHA1_BASE: u64 = 0x1 << ID_AA64ISAR0_SHA1_SHIFT;
/// `ID_AA64ISAR0_SHA2_SHIFT`.
pub const ID_AA64ISAR0_SHA2_SHIFT: u32 = 12;
/// `ID_AA64ISAR0_SHA2_MASK`.
pub const ID_AA64ISAR0_SHA2_MASK: u64 = 0xf << ID_AA64ISAR0_SHA2_SHIFT;
/// `ID_AA64ISAR0_SHA2_BASE`.
pub const ID_AA64ISAR0_SHA2_BASE: u64 = 0x1 << ID_AA64ISAR0_SHA2_SHIFT;
/// `ID_AA64ISAR0_SHA2_512`.
pub const ID_AA64ISAR0_SHA2_512: u64 = 0x2 << ID_AA64ISAR0_SHA2_SHIFT;
/// `ID_AA64ISAR0_CRC32_SHIFT`.
pub const ID_AA64ISAR0_CRC32_SHIFT: u32 = 16;
/// `ID_AA64ISAR0_CRC32_MASK`.
pub const ID_AA64ISAR0_CRC32_MASK: u64 = 0xf << ID_AA64ISAR0_CRC32_SHIFT;
/// `ID_AA64ISAR0_CRC32_BASE`.
pub const ID_AA64ISAR0_CRC32_BASE: u64 = 0x1 << ID_AA64ISAR0_CRC32_SHIFT;
/// `ID_AA64ISAR0_ATOMIC_SHIFT`.
pub const ID_AA64ISAR0_ATOMIC_SHIFT: u32 = 20;
/// `ID_AA64ISAR0_ATOMIC_MASK`.
pub const ID_AA64ISAR0_ATOMIC_MASK: u64 = 0xf << ID_AA64ISAR0_ATOMIC_SHIFT;
/// `ID_AA64ISAR0_ATOMIC_IMPL`.
pub const ID_AA64ISAR0_ATOMIC_IMPL: u64 = 0x2 << ID_AA64ISAR0_ATOMIC_SHIFT;
/// `ID_AA64ISAR0_RDM_SHIFT`.
pub const ID_AA64ISAR0_RDM_SHIFT: u32 = 28;
/// `ID_AA64ISAR0_RDM_MASK`.
pub const ID_AA64ISAR0_RDM_MASK: u64 = 0xf << ID_AA64ISAR0_RDM_SHIFT;
/// `ID_AA64ISAR0_RDM_IMPL`.
pub const ID_AA64ISAR0_RDM_IMPL: u64 = 0x1 << ID_AA64ISAR0_RDM_SHIFT;
/// `ID_AA64ISAR0_SHA3_SHIFT`.
pub const ID_AA64ISAR0_SHA3_SHIFT: u32 = 32;
/// `ID_AA64ISAR0_SHA3_MASK`.
pub const ID_AA64ISAR0_SHA3_MASK: u64 = 0xf << ID_AA64ISAR0_SHA3_SHIFT;
/// `ID_AA64ISAR0_SHA3_IMPL`.
pub const ID_AA64ISAR0_SHA3_IMPL: u64 = 0x1 << ID_AA64ISAR0_SHA3_SHIFT;
/// `ID_AA64ISAR0_SM3_SHIFT`.
pub const ID_AA64ISAR0_SM3_SHIFT: u32 = 36;
/// `ID_AA64ISAR0_SM3_MASK`.
pub const ID_AA64ISAR0_SM3_MASK: u64 = 0xf << ID_AA64ISAR0_SM3_SHIFT;
/// `ID_AA64ISAR0_SM3_IMPL`.
pub const ID_AA64ISAR0_SM3_IMPL: u64 = 0x1 << ID_AA64ISAR0_SM3_SHIFT;
/// `ID_AA64ISAR0_SM4_SHIFT`.
pub const ID_AA64ISAR0_SM4_SHIFT: u32 = 40;
/// `ID_AA64ISAR0_SM4_MASK`.
pub const ID_AA64ISAR0_SM4_MASK: u64 = 0xf << ID_AA64ISAR0_SM4_SHIFT;
/// `ID_AA64ISAR0_SM4_IMPL`.
pub const ID_AA64ISAR0_SM4_IMPL: u64 = 0x1 << ID_AA64ISAR0_SM4_SHIFT;
/// `ID_AA64ISAR0_DP_SHIFT`.
pub const ID_AA64ISAR0_DP_SHIFT: u32 = 44;
/// `ID_AA64ISAR0_DP_MASK`.
pub const ID_AA64ISAR0_DP_MASK: u64 = 0xf << ID_AA64ISAR0_DP_SHIFT;
/// `ID_AA64ISAR0_DP_IMPL`.
pub const ID_AA64ISAR0_DP_IMPL: u64 = 0x1 << ID_AA64ISAR0_DP_SHIFT;
/// `ID_AA64ISAR0_FHM_SHIFT`.
pub const ID_AA64ISAR0_FHM_SHIFT: u32 = 48;
/// `ID_AA64ISAR0_FHM_MASK`.
pub const ID_AA64ISAR0_FHM_MASK: u64 = 0xf << ID_AA64ISAR0_FHM_SHIFT;
/// `ID_AA64ISAR0_FHM_IMPL`.
pub const ID_AA64ISAR0_FHM_IMPL: u64 = 0x1 << ID_AA64ISAR0_FHM_SHIFT;
/// `ID_AA64ISAR0_TS_SHIFT`.
pub const ID_AA64ISAR0_TS_SHIFT: u32 = 52;
/// `ID_AA64ISAR0_TS_MASK`.
pub const ID_AA64ISAR0_TS_MASK: u64 = 0xf << ID_AA64ISAR0_TS_SHIFT;
/// `ID_AA64ISAR0_TS_BASE`.
pub const ID_AA64ISAR0_TS_BASE: u64 = 0x1 << ID_AA64ISAR0_TS_SHIFT;
/// `ID_AA64ISAR0_TS_AXFLAG`.
pub const ID_AA64ISAR0_TS_AXFLAG: u64 = 0x2 << ID_AA64ISAR0_TS_SHIFT;
/// `ID_AA64ISAR0_TLB_SHIFT`.
pub const ID_AA64ISAR0_TLB_SHIFT: u32 = 56;
/// `ID_AA64ISAR0_TLB_MASK`.
pub const ID_AA64ISAR0_TLB_MASK: u64 = 0xf << ID_AA64ISAR0_TLB_SHIFT;
/// `ID_AA64ISAR0_TLB_IOS`.
pub const ID_AA64ISAR0_TLB_IOS: u64 = 0x1 << ID_AA64ISAR0_TLB_SHIFT;
/// `ID_AA64ISAR0_TLB_IRANGE`.
pub const ID_AA64ISAR0_TLB_IRANGE: u64 = 0x2 << ID_AA64ISAR0_TLB_SHIFT;
/// `ID_AA64ISAR0_RNDR_SHIFT`.
pub const ID_AA64ISAR0_RNDR_SHIFT: u32 = 60;
/// `ID_AA64ISAR1_MASK`.
pub const ID_AA64ISAR1_MASK: u64 = 0xffffffffffffffff;
/// `ID_AA64ISAR1_DPB_SHIFT`.
pub const ID_AA64ISAR1_DPB_SHIFT: u32 = 0;
/// `ID_AA64ISAR1_DPB_MASK`.
pub const ID_AA64ISAR1_DPB_MASK: u64 = 0xf << ID_AA64ISAR1_DPB_SHIFT;
/// `ID_AA64ISAR1_DPB_IMPL`.
pub const ID_AA64ISAR1_DPB_IMPL: u64 = 0x1 << ID_AA64ISAR1_DPB_SHIFT;
/// `ID_AA64ISAR1_DPB_DCCVADP`.
pub const ID_AA64ISAR1_DPB_DCCVADP: u64 = 0x2 << ID_AA64ISAR1_DPB_SHIFT;
/// `ID_AA64ISAR1_APA_SHIFT`.
pub const ID_AA64ISAR1_APA_SHIFT: u32 = 4;
/// `ID_AA64ISAR1_APA_EPAC`.
pub const ID_AA64ISAR1_APA_EPAC: u64 = 0x2 << ID_AA64ISAR1_APA_SHIFT;
/// `ID_AA64ISAR1_APA_EPAC2`.
pub const ID_AA64ISAR1_APA_EPAC2: u64 = 0x3 << ID_AA64ISAR1_APA_SHIFT;
/// `ID_AA64ISAR1_APA_FPAC`.
pub const ID_AA64ISAR1_APA_FPAC: u64 = 0x4 << ID_AA64ISAR1_APA_SHIFT;
/// `ID_AA64ISAR1_APA_FPAC_COMBINED`.
pub const ID_AA64ISAR1_APA_FPAC_COMBINED: u64 = 0x5 << ID_AA64ISAR1_APA_SHIFT;
/// `ID_AA64ISAR1_API_SHIFT`.
pub const ID_AA64ISAR1_API_SHIFT: u32 = 8;
/// `ID_AA64ISAR1_API_EPAC`.
pub const ID_AA64ISAR1_API_EPAC: u64 = 0x2 << ID_AA64ISAR1_API_SHIFT;
/// `ID_AA64ISAR1_API_EPAC2`.
pub const ID_AA64ISAR1_API_EPAC2: u64 = 0x3 << ID_AA64ISAR1_API_SHIFT;
/// `ID_AA64ISAR1_API_FPAC`.
pub const ID_AA64ISAR1_API_FPAC: u64 = 0x4 << ID_AA64ISAR1_API_SHIFT;
/// `ID_AA64ISAR1_API_FPAC_COMBINED`.
pub const ID_AA64ISAR1_API_FPAC_COMBINED: u64 = 0x5 << ID_AA64ISAR1_API_SHIFT;
/// `ID_AA64ISAR1_JSCVT_SHIFT`.
pub const ID_AA64ISAR1_JSCVT_SHIFT: u32 = 12;
/// `ID_AA64ISAR1_JSCVT_MASK`.
pub const ID_AA64ISAR1_JSCVT_MASK: u64 = 0xf << ID_AA64ISAR1_JSCVT_SHIFT;
/// `ID_AA64ISAR1_JSCVT_IMPL`.
pub const ID_AA64ISAR1_JSCVT_IMPL: u64 = 0x1 << ID_AA64ISAR1_JSCVT_SHIFT;
/// `ID_AA64ISAR1_FCMA_SHIFT`.
pub const ID_AA64ISAR1_FCMA_SHIFT: u32 = 16;
/// `ID_AA64ISAR1_FCMA_MASK`.
pub const ID_AA64ISAR1_FCMA_MASK: u64 = 0xf << ID_AA64ISAR1_FCMA_SHIFT;
/// `ID_AA64ISAR1_FCMA_IMPL`.
pub const ID_AA64ISAR1_FCMA_IMPL: u64 = 0x1 << ID_AA64ISAR1_FCMA_SHIFT;
/// `ID_AA64ISAR1_LRCPC_SHIFT`.
pub const ID_AA64ISAR1_LRCPC_SHIFT: u32 = 20;
/// `ID_AA64ISAR1_LRCPC_MASK`.
pub const ID_AA64ISAR1_LRCPC_MASK: u64 = 0xf << ID_AA64ISAR1_LRCPC_SHIFT;
/// `ID_AA64ISAR1_LRCPC_BASE`.
pub const ID_AA64ISAR1_LRCPC_BASE: u64 = 0x1 << ID_AA64ISAR1_LRCPC_SHIFT;
/// `ID_AA64ISAR1_LRCPC_LDAPUR`.
pub const ID_AA64ISAR1_LRCPC_LDAPUR: u64 = 0x2 << ID_AA64ISAR1_LRCPC_SHIFT;
/// `ID_AA64ISAR1_GPA_SHIFT`.
pub const ID_AA64ISAR1_GPA_SHIFT: u32 = 24;
/// `ID_AA64ISAR1_GPA_MASK`.
pub const ID_AA64ISAR1_GPA_MASK: u64 = 0xf << ID_AA64ISAR1_GPA_SHIFT;
/// `ID_AA64ISAR1_GPA_IMPL`.
pub const ID_AA64ISAR1_GPA_IMPL: u64 = 0x1 << ID_AA64ISAR1_GPA_SHIFT;
/// `ID_AA64ISAR1_GPI_SHIFT`.
pub const ID_AA64ISAR1_GPI_SHIFT: u32 = 28;
/// `ID_AA64ISAR1_GPI_MASK`.
pub const ID_AA64ISAR1_GPI_MASK: u64 = 0xf << ID_AA64ISAR1_GPI_SHIFT;
/// `ID_AA64ISAR1_GPI_IMPL`.
pub const ID_AA64ISAR1_GPI_IMPL: u64 = 0x1 << ID_AA64ISAR1_GPI_SHIFT;
/// `ID_AA64ISAR1_FRINTTS_SHIFT`.
pub const ID_AA64ISAR1_FRINTTS_SHIFT: u32 = 32;
/// `ID_AA64ISAR1_FRINTTS_MASK`.
pub const ID_AA64ISAR1_FRINTTS_MASK: u64 = 0xf << ID_AA64ISAR1_FRINTTS_SHIFT;
/// `ID_AA64ISAR1_FRINTTS_IMPL`.
pub const ID_AA64ISAR1_FRINTTS_IMPL: u64 = 0x1 << ID_AA64ISAR1_FRINTTS_SHIFT;
/// `ID_AA64ISAR1_SB_SHIFT`.
pub const ID_AA64ISAR1_SB_SHIFT: u32 = 36;
/// `ID_AA64ISAR1_SB_MASK`.
pub const ID_AA64ISAR1_SB_MASK: u64 = 0xf << ID_AA64ISAR1_SB_SHIFT;
/// `ID_AA64ISAR1_SB_IMPL`.
pub const ID_AA64ISAR1_SB_IMPL: u64 = 0x1 << ID_AA64ISAR1_SB_SHIFT;
/// `ID_AA64ISAR1_SPECRES_SHIFT`.
pub const ID_AA64ISAR1_SPECRES_SHIFT: u32 = 40;
/// `ID_AA64ISAR1_SPECRES_MASK`.
pub const ID_AA64ISAR1_SPECRES_MASK: u64 = 0xf << ID_AA64ISAR1_SPECRES_SHIFT;
/// `ID_AA64ISAR1_SPECRES_IMPL`.
pub const ID_AA64ISAR1_SPECRES_IMPL: u64 = 0x1 << ID_AA64ISAR1_SPECRES_SHIFT;
/// `ID_AA64ISAR1_BF16_SHIFT`.
pub const ID_AA64ISAR1_BF16_SHIFT: u32 = 44;
/// `ID_AA64ISAR1_BF16_MASK`.
pub const ID_AA64ISAR1_BF16_MASK: u64 = 0xf << ID_AA64ISAR1_BF16_SHIFT;
/// `ID_AA64ISAR1_BF16_BASE`.
pub const ID_AA64ISAR1_BF16_BASE: u64 = 0x1 << ID_AA64ISAR1_BF16_SHIFT;
/// `ID_AA64ISAR1_BF16_EBF`.
pub const ID_AA64ISAR1_BF16_EBF: u64 = 0x2 << ID_AA64ISAR1_BF16_SHIFT;
/// `ID_AA64ISAR1_DGH_SHIFT`.
pub const ID_AA64ISAR1_DGH_SHIFT: u32 = 48;
/// `ID_AA64ISAR1_DGH_MASK`.
pub const ID_AA64ISAR1_DGH_MASK: u64 = 0xf << ID_AA64ISAR1_DGH_SHIFT;
/// `ID_AA64ISAR1_DGH_IMPL`.
pub const ID_AA64ISAR1_DGH_IMPL: u64 = 0x1 << ID_AA64ISAR1_DGH_SHIFT;
/// `ID_AA64ISAR1_I8MM_SHIFT`.
pub const ID_AA64ISAR1_I8MM_SHIFT: u32 = 52;
/// `ID_AA64ISAR1_I8MM_MASK`.
pub const ID_AA64ISAR1_I8MM_MASK: u64 = 0xf << ID_AA64ISAR1_I8MM_SHIFT;
/// `ID_AA64ISAR1_I8MM_IMPL`.
pub const ID_AA64ISAR1_I8MM_IMPL: u64 = 0x1 << ID_AA64ISAR1_I8MM_SHIFT;
/// `ID_AA64ISAR1_XS_SHIFT`.
pub const ID_AA64ISAR1_XS_SHIFT: u32 = 56;
/// `ID_AA64ISAR1_XS_MASK`.
pub const ID_AA64ISAR1_XS_MASK: u64 = 0xf << ID_AA64ISAR1_XS_SHIFT;
/// `ID_AA64ISAR1_XS_IMPL`.
pub const ID_AA64ISAR1_XS_IMPL: u64 = 0x1 << ID_AA64ISAR1_XS_SHIFT;
/// `ID_AA64ISAR1_LS64_SHIFT`.
pub const ID_AA64ISAR1_LS64_SHIFT: u32 = 60;
/// `ID_AA64ISAR1_LS64_MASK`.
pub const ID_AA64ISAR1_LS64_MASK: u64 = 0xf << ID_AA64ISAR1_LS64_SHIFT;
/// `ID_AA64ISAR1_LS64_BASE`.
pub const ID_AA64ISAR1_LS64_BASE: u64 = 0x1 << ID_AA64ISAR1_LS64_SHIFT;
/// `ID_AA64ISAR1_LS64_V`.
pub const ID_AA64ISAR1_LS64_V: u64 = 0x2 << ID_AA64ISAR1_LS64_SHIFT;
/// `ID_AA64ISAR1_LS64_ACCDATA`.
pub const ID_AA64ISAR1_LS64_ACCDATA: u64 = 0x3 << ID_AA64ISAR1_LS64_SHIFT;
/// `ID_AA64ISAR2_MASK`.
pub const ID_AA64ISAR2_MASK: u64 = 0x00ff0000f0ffffff;
/// `ID_AA64ISAR2_WFXT_SHIFT`.
pub const ID_AA64ISAR2_WFXT_SHIFT: u32 = 0;
/// `ID_AA64ISAR2_WFXT_MASK`.
pub const ID_AA64ISAR2_WFXT_MASK: u64 = 0xf << ID_AA64ISAR2_WFXT_SHIFT;
/// `ID_AA64ISAR2_WFXT_IMPL`.
pub const ID_AA64ISAR2_WFXT_IMPL: u64 = 0x2 << ID_AA64ISAR2_WFXT_SHIFT;
/// `ID_AA64ISAR2_RPRES_SHIFT`.
pub const ID_AA64ISAR2_RPRES_SHIFT: u32 = 4;
/// `ID_AA64ISAR2_RPRES_MASK`.
pub const ID_AA64ISAR2_RPRES_MASK: u64 = 0xf << ID_AA64ISAR2_RPRES_SHIFT;
/// `ID_AA64ISAR2_RPRES_IMPL`.
pub const ID_AA64ISAR2_RPRES_IMPL: u64 = 0x1 << ID_AA64ISAR2_RPRES_SHIFT;
/// `ID_AA64ISAR2_GPA3_SHIFT`.
pub const ID_AA64ISAR2_GPA3_SHIFT: u32 = 8;
/// `ID_AA64ISAR2_GPA3_MASK`.
pub const ID_AA64ISAR2_GPA3_MASK: u64 = 0xf << ID_AA64ISAR2_GPA3_SHIFT;
/// `ID_AA64ISAR2_GPA3_IMPL`.
pub const ID_AA64ISAR2_GPA3_IMPL: u64 = 0x1 << ID_AA64ISAR2_GPA3_SHIFT;
/// `ID_AA64ISAR2_APA3_SHIFT`.
pub const ID_AA64ISAR2_APA3_SHIFT: u32 = 12;
/// `ID_AA64ISAR2_APA3_EPAC`.
pub const ID_AA64ISAR2_APA3_EPAC: u64 = 0x2 << ID_AA64ISAR2_APA3_SHIFT;
/// `ID_AA64ISAR2_APA3_EPAC2`.
pub const ID_AA64ISAR2_APA3_EPAC2: u64 = 0x3 << ID_AA64ISAR2_APA3_SHIFT;
/// `ID_AA64ISAR2_APA3_FPAC`.
pub const ID_AA64ISAR2_APA3_FPAC: u64 = 0x4 << ID_AA64ISAR2_APA3_SHIFT;
/// `ID_AA64ISAR2_APA3_FPAC_COMBINED`.
pub const ID_AA64ISAR2_APA3_FPAC_COMBINED: u64 = 0x5 << ID_AA64ISAR2_APA3_SHIFT;
/// `ID_AA64ISAR2_MOPS_SHIFT`.
pub const ID_AA64ISAR2_MOPS_SHIFT: u32 = 16;
/// `ID_AA64ISAR2_MOPS_MASK`.
pub const ID_AA64ISAR2_MOPS_MASK: u64 = 0xf << ID_AA64ISAR2_MOPS_SHIFT;
/// `ID_AA64ISAR2_MOPS_IMPL`.
pub const ID_AA64ISAR2_MOPS_IMPL: u64 = 0x1 << ID_AA64ISAR2_MOPS_SHIFT;
/// `ID_AA64ISAR2_BC_SHIFT`.
pub const ID_AA64ISAR2_BC_SHIFT: u32 = 20;
/// `ID_AA64ISAR2_BC_MASK`.
pub const ID_AA64ISAR2_BC_MASK: u64 = 0xf << ID_AA64ISAR2_BC_SHIFT;
/// `ID_AA64ISAR2_BC_IMPL`.
pub const ID_AA64ISAR2_BC_IMPL: u64 = 0x1 << ID_AA64ISAR2_BC_SHIFT;
/// `ID_AA64ISAR2_CLRBHB_SHIFT`.
pub const ID_AA64ISAR2_CLRBHB_SHIFT: u32 = 28;
/// `ID_AA64ISAR2_CLRBHB_MASK`.
pub const ID_AA64ISAR2_CLRBHB_MASK: u64 = 0xf << ID_AA64ISAR2_CLRBHB_SHIFT;
/// `ID_AA64ISAR2_CLRBHB_IMPL`.
pub const ID_AA64ISAR2_CLRBHB_IMPL: u64 = 0x1 << ID_AA64ISAR2_CLRBHB_SHIFT;
/// `ID_AA64ISAR2_RPRFM_SHIFT`.
pub const ID_AA64ISAR2_RPRFM_SHIFT: u32 = 48;
/// `ID_AA64ISAR2_RPRFM_MASK`.
pub const ID_AA64ISAR2_RPRFM_MASK: u64 = 0xf << ID_AA64ISAR2_RPRFM_SHIFT;
/// `ID_AA64ISAR2_RPRFM_IMPL`.
pub const ID_AA64ISAR2_RPRFM_IMPL: u64 = 0x1 << ID_AA64ISAR2_RPRFM_SHIFT;
/// `ID_AA64ISAR2_CSSC_SHIFT`.
pub const ID_AA64ISAR2_CSSC_SHIFT: u32 = 52;
/// `ID_AA64ISAR2_CSSC_MASK`.
pub const ID_AA64ISAR2_CSSC_MASK: u64 = 0xf << ID_AA64ISAR2_CSSC_SHIFT;
/// `ID_AA64ISAR2_CSSC_IMPL`.
pub const ID_AA64ISAR2_CSSC_IMPL: u64 = 0x1 << ID_AA64ISAR2_CSSC_SHIFT;
/// `ID_AA64MMFR0_ASID_BITS_SHIFT`.
pub const ID_AA64MMFR0_ASID_BITS_SHIFT: u32 = 4;
/// `ID_AA64MMFR0_ASID_BITS_MASK`.
pub const ID_AA64MMFR0_ASID_BITS_MASK: u64 = 0xf << ID_AA64MMFR0_ASID_BITS_SHIFT;
/// `ID_AA64MMFR0_ASID_BITS_16`.
pub const ID_AA64MMFR0_ASID_BITS_16: u64 = 0x2 << ID_AA64MMFR0_ASID_BITS_SHIFT;
/// `ID_AA64MMFR0_ECV_SHIFT`.
pub const ID_AA64MMFR0_ECV_SHIFT: u32 = 60;
/// `ID_AA64MMFR0_ECV_MASK`.
pub const ID_AA64MMFR0_ECV_MASK: u64 = 0xf << ID_AA64MMFR0_ECV_SHIFT;
/// `ID_AA64MMFR0_ECV_IMPL`.
pub const ID_AA64MMFR0_ECV_IMPL: u64 = 0x1 << ID_AA64MMFR0_ECV_SHIFT;
/// `ID_AA64MMFR0_ECV_CNTHCTL`.
pub const ID_AA64MMFR0_ECV_CNTHCTL: u64 = 0x2 << ID_AA64MMFR0_ECV_SHIFT;
/// `ID_AA64MMFR1_HAFDBS_SHIFT`.
pub const ID_AA64MMFR1_HAFDBS_SHIFT: u32 = 0;
/// `ID_AA64MMFR1_HAFDBS_MASK`.
pub const ID_AA64MMFR1_HAFDBS_MASK: u64 = 0xf << ID_AA64MMFR1_HAFDBS_SHIFT;
/// `ID_AA64MMFR1_HAFDBS_AF`.
pub const ID_AA64MMFR1_HAFDBS_AF: u64 = 0x1 << ID_AA64MMFR1_HAFDBS_SHIFT;
/// `ID_AA64MMFR1_HAFDBS_AF_DBS`.
pub const ID_AA64MMFR1_HAFDBS_AF_DBS: u64 = 0x2 << ID_AA64MMFR1_HAFDBS_SHIFT;
/// `ID_AA64MMFR1_VH_SHIFT`.
pub const ID_AA64MMFR1_VH_SHIFT: u32 = 8;
/// `ID_AA64MMFR1_VH_MASK`.
pub const ID_AA64MMFR1_VH_MASK: u64 = 0xf << ID_AA64MMFR1_VH_SHIFT;
/// `ID_AA64MMFR1_VH_IMPL`.
pub const ID_AA64MMFR1_VH_IMPL: u64 = 0x1 << ID_AA64MMFR1_VH_SHIFT;
/// `ID_AA64MMFR1_HPDS_SHIFT`.
pub const ID_AA64MMFR1_HPDS_SHIFT: u32 = 12;
/// `ID_AA64MMFR1_HPDS_MASK`.
pub const ID_AA64MMFR1_HPDS_MASK: u64 = 0xf << ID_AA64MMFR1_HPDS_SHIFT;
/// `ID_AA64MMFR1_HPDS_IMPL`.
pub const ID_AA64MMFR1_HPDS_IMPL: u64 = 0x1 << ID_AA64MMFR1_HPDS_SHIFT;
/// `ID_AA64MMFR1_LO_SHIFT`.
pub const ID_AA64MMFR1_LO_SHIFT: u32 = 16;
/// `ID_AA64MMFR1_LO_MASK`.
pub const ID_AA64MMFR1_LO_MASK: u64 = 0xf << ID_AA64MMFR1_LO_SHIFT;
/// `ID_AA64MMFR1_LO_IMPL`.
pub const ID_AA64MMFR1_LO_IMPL: u64 = 0x1 << ID_AA64MMFR1_LO_SHIFT;
/// `ID_AA64MMFR1_PAN_SHIFT`.
pub const ID_AA64MMFR1_PAN_SHIFT: u32 = 20;
/// `ID_AA64MMFR1_PAN_ATS1E1`.
pub const ID_AA64MMFR1_PAN_ATS1E1: u64 = 0x2 << ID_AA64MMFR1_PAN_SHIFT;
/// `ID_AA64MMFR1_SPECSEI_SHIFT`.
pub const ID_AA64MMFR1_SPECSEI_SHIFT: u32 = 24;
/// `ID_AA64MMFR1_SPECSEI_MASK`.
pub const ID_AA64MMFR1_SPECSEI_MASK: u64 = 0xf << ID_AA64MMFR1_SPECSEI_SHIFT;
/// `ID_AA64MMFR1_SPECSEI_IMPL`.
pub const ID_AA64MMFR1_SPECSEI_IMPL: u64 = 0x1 << ID_AA64MMFR1_SPECSEI_SHIFT;
/// `ID_AA64MMFR1_AFP_SHIFT`.
pub const ID_AA64MMFR1_AFP_SHIFT: u32 = 44;
/// `ID_AA64MMFR1_AFP_MASK`.
pub const ID_AA64MMFR1_AFP_MASK: u64 = 0xf << ID_AA64MMFR1_AFP_SHIFT;
/// `ID_AA64MMFR1_AFP_IMPL`.
pub const ID_AA64MMFR1_AFP_IMPL: u64 = 0x1 << ID_AA64MMFR1_AFP_SHIFT;
/// `ID_AA64MMFR1_ECBHB_SHIFT`.
pub const ID_AA64MMFR1_ECBHB_SHIFT: u32 = 60;
/// `ID_AA64MMFR1_ECBHB_MASK`.
pub const ID_AA64MMFR1_ECBHB_MASK: u64 = 0xf << ID_AA64MMFR1_ECBHB_SHIFT;
/// `ID_AA64MMFR1_ECBHB_IMPL`.
pub const ID_AA64MMFR1_ECBHB_IMPL: u64 = 0x1 << ID_AA64MMFR1_ECBHB_SHIFT;
/// `ID_AA64MMFR2_CCIDX_SHIFT`.
pub const ID_AA64MMFR2_CCIDX_SHIFT: u32 = 20;
/// `ID_AA64MMFR2_CCIDX_MASK`.
pub const ID_AA64MMFR2_CCIDX_MASK: u64 = 0xf << ID_AA64MMFR2_CCIDX_SHIFT;
/// `ID_AA64MMFR2_CCIDX_IMPL`.
pub const ID_AA64MMFR2_CCIDX_IMPL: u64 = 0x1 << ID_AA64MMFR2_CCIDX_SHIFT;
/// `ID_AA64MMFR2_AT_SHIFT`.
pub const ID_AA64MMFR2_AT_SHIFT: u32 = 32;
/// `ID_AA64MMFR2_AT_MASK`.
pub const ID_AA64MMFR2_AT_MASK: u64 = 0xf << ID_AA64MMFR2_AT_SHIFT;
/// `ID_AA64MMFR2_AT_IMPL`.
pub const ID_AA64MMFR2_AT_IMPL: u64 = 0x1 << ID_AA64MMFR2_AT_SHIFT;
/// `ID_AA64MMFR2_IDS_SHIFT`.
pub const ID_AA64MMFR2_IDS_SHIFT: u32 = 36;
/// `ID_AA64MMFR2_IDS_MASK`.
pub const ID_AA64MMFR2_IDS_MASK: u64 = 0xf << ID_AA64MMFR2_IDS_SHIFT;
/// `ID_AA64MMFR2_IDS_IMPL`.
pub const ID_AA64MMFR2_IDS_IMPL: u64 = 0x1 << ID_AA64MMFR2_IDS_SHIFT;
/// `ID_AA64PFR0_EL0_SHIFT`.
pub const ID_AA64PFR0_EL0_SHIFT: u32 = 0;
/// `ID_AA64PFR0_EL0_MASK`.
pub const ID_AA64PFR0_EL0_MASK: u64 = 0xf << ID_AA64PFR0_EL0_SHIFT;
/// `ID_AA64PFR0_EL1_SHIFT`.
pub const ID_AA64PFR0_EL1_SHIFT: u32 = 4;
/// `ID_AA64PFR0_EL1_MASK`.
pub const ID_AA64PFR0_EL1_MASK: u64 = 0xf << ID_AA64PFR0_EL1_SHIFT;
/// `ID_AA64PFR0_EL2_SHIFT`.
pub const ID_AA64PFR0_EL2_SHIFT: u32 = 8;
/// `ID_AA64PFR0_EL2_MASK`.
pub const ID_AA64PFR0_EL2_MASK: u64 = 0xf << ID_AA64PFR0_EL2_SHIFT;
/// `ID_AA64PFR0_EL3_SHIFT`.
pub const ID_AA64PFR0_EL3_SHIFT: u32 = 12;
/// `ID_AA64PFR0_EL3_MASK`.
pub const ID_AA64PFR0_EL3_MASK: u64 = 0xf << ID_AA64PFR0_EL3_SHIFT;
/// `ID_AA64PFR0_FP_SHIFT`.
pub const ID_AA64PFR0_FP_SHIFT: u32 = 16;
/// `ID_AA64PFR0_FP_MASK`.
pub const ID_AA64PFR0_FP_MASK: u64 = 0xf << ID_AA64PFR0_FP_SHIFT;
/// `ID_AA64PFR0_FP_HP`.
pub const ID_AA64PFR0_FP_HP: u64 = 0x1 << ID_AA64PFR0_FP_SHIFT;
/// `ID_AA64PFR0_FP_NONE`.
pub const ID_AA64PFR0_FP_NONE: u64 = 0xf << ID_AA64PFR0_FP_SHIFT;
/// `ID_AA64PFR0_ADV_SIMD_SHIFT`.
pub const ID_AA64PFR0_ADV_SIMD_SHIFT: u32 = 20;
/// `ID_AA64PFR0_ADV_SIMD_MASK`.
pub const ID_AA64PFR0_ADV_SIMD_MASK: u64 = 0xf << ID_AA64PFR0_ADV_SIMD_SHIFT;
/// `ID_AA64PFR0_ADV_SIMD_HP`.
pub const ID_AA64PFR0_ADV_SIMD_HP: u64 = 0x1 << ID_AA64PFR0_ADV_SIMD_SHIFT;
/// `ID_AA64PFR0_ADV_SIMD_NONE`.
pub const ID_AA64PFR0_ADV_SIMD_NONE: u64 = 0xf << ID_AA64PFR0_ADV_SIMD_SHIFT;
/// `ID_AA64PFR0_RAS_SHIFT`.
pub const ID_AA64PFR0_RAS_SHIFT: u32 = 28;
/// `ID_AA64PFR0_RAS_MASK`.
pub const ID_AA64PFR0_RAS_MASK: u64 = 0xf << ID_AA64PFR0_RAS_SHIFT;
/// `ID_AA64PFR0_RAS_IMPL`.
pub const ID_AA64PFR0_RAS_IMPL: u64 = 0x1 << ID_AA64PFR0_RAS_SHIFT;
/// `ID_AA64PFR0_RAS_IMPL_V1P1`.
pub const ID_AA64PFR0_RAS_IMPL_V1P1: u64 = 0x2 << ID_AA64PFR0_RAS_SHIFT;
/// `ID_AA64PFR0_SVE_SHIFT`.
pub const ID_AA64PFR0_SVE_SHIFT: u32 = 32;
/// `ID_AA64PFR0_AMU_SHIFT`.
pub const ID_AA64PFR0_AMU_SHIFT: u32 = 44;
/// `ID_AA64PFR0_AMU_MASK`.
pub const ID_AA64PFR0_AMU_MASK: u64 = 0xf << ID_AA64PFR0_AMU_SHIFT;
/// `ID_AA64PFR0_AMU_IMPL`.
pub const ID_AA64PFR0_AMU_IMPL: u64 = 0x1 << ID_AA64PFR0_AMU_SHIFT;
/// `ID_AA64PFR0_AMU_IMPL_V1P1`.
pub const ID_AA64PFR0_AMU_IMPL_V1P1: u64 = 0x2 << ID_AA64PFR0_AMU_SHIFT;
/// `ID_AA64PFR0_DIT_SHIFT`.
pub const ID_AA64PFR0_DIT_SHIFT: u32 = 48;
/// `ID_AA64PFR0_CSV2_SHIFT`.
pub const ID_AA64PFR0_CSV2_SHIFT: u32 = 56;
/// `ID_AA64PFR0_CSV2_MASK`.
pub const ID_AA64PFR0_CSV2_MASK: u64 = 0xf << ID_AA64PFR0_CSV2_SHIFT;
/// `ID_AA64PFR0_CSV2_IMPL`.
pub const ID_AA64PFR0_CSV2_IMPL: u64 = 0x1 << ID_AA64PFR0_CSV2_SHIFT;
/// `ID_AA64PFR0_CSV2_SCXT`.
pub const ID_AA64PFR0_CSV2_SCXT: u64 = 0x2 << ID_AA64PFR0_CSV2_SHIFT;
/// `ID_AA64PFR0_CSV2_HCXT`.
pub const ID_AA64PFR0_CSV2_HCXT: u64 = 0x3 << ID_AA64PFR0_CSV2_SHIFT;
/// `ID_AA64PFR0_CSV3_SHIFT`.
pub const ID_AA64PFR0_CSV3_SHIFT: u32 = 60;
/// `ID_AA64PFR0_CSV3_MASK`.
pub const ID_AA64PFR0_CSV3_MASK: u64 = 0xf << ID_AA64PFR0_CSV3_SHIFT;
/// `ID_AA64PFR0_CSV3_IMPL`.
pub const ID_AA64PFR0_CSV3_IMPL: u64 = 0x1 << ID_AA64PFR0_CSV3_SHIFT;
/// `ID_AA64PFR1_BT_SHIFT`.
pub const ID_AA64PFR1_BT_SHIFT: u32 = 0;
/// `ID_AA64PFR1_SSBS_SHIFT`.
pub const ID_AA64PFR1_SSBS_SHIFT: u32 = 4;
/// `ID_AA64PFR1_SSBS_MASK`.
pub const ID_AA64PFR1_SSBS_MASK: u64 = 0xf << ID_AA64PFR1_SSBS_SHIFT;
/// `ID_AA64PFR1_SSBS_PSTATE`.
pub const ID_AA64PFR1_SSBS_PSTATE: u64 = 0x1 << ID_AA64PFR1_SSBS_SHIFT;
/// `ID_AA64PFR1_SSBS_PSTATE_MSR`.
pub const ID_AA64PFR1_SSBS_PSTATE_MSR: u64 = 0x2 << ID_AA64PFR1_SSBS_SHIFT;
/// `ID_AA64PFR1_MTE_SHIFT`.
pub const ID_AA64PFR1_MTE_SHIFT: u32 = 8;
/// `ID_AA64PFR1_MTE_MASK`.
pub const ID_AA64PFR1_MTE_MASK: u64 = 0xf << ID_AA64PFR1_MTE_SHIFT;
/// `ID_AA64PFR1_MTE_IMPL`.
pub const ID_AA64PFR1_MTE_IMPL: u64 = 0x1 << ID_AA64PFR1_MTE_SHIFT;
/// `ID_AA64ZFR0_MASK`.
pub const ID_AA64ZFR0_MASK: u64 = 0x0ff0ff0f00ff00ff;
/// `ID_AA64ZFR0_SVEVER_SHIFT`.
pub const ID_AA64ZFR0_SVEVER_SHIFT: u32 = 0;
/// `ID_AA64ZFR0_SVEVER_MASK`.
pub const ID_AA64ZFR0_SVEVER_MASK: u64 = 0xf << ID_AA64ZFR0_SVEVER_SHIFT;
/// `ID_AA64ZFR0_SVEVER_SVE2`.
pub const ID_AA64ZFR0_SVEVER_SVE2: u64 = 0x1 << ID_AA64ZFR0_SVEVER_SHIFT;
/// `ID_AA64ZFR0_SVEVER_SVE2P1`.
pub const ID_AA64ZFR0_SVEVER_SVE2P1: u64 = 0x2 << ID_AA64ZFR0_SVEVER_SHIFT;
/// `ID_AA64ZFR0_AES_SHIFT`.
pub const ID_AA64ZFR0_AES_SHIFT: u32 = 4;
/// `ID_AA64ZFR0_AES_MASK`.
pub const ID_AA64ZFR0_AES_MASK: u64 = 0xf << ID_AA64ZFR0_AES_SHIFT;
/// `ID_AA64ZFR0_AES_BASE`.
pub const ID_AA64ZFR0_AES_BASE: u64 = 0x1 << ID_AA64ZFR0_AES_SHIFT;
/// `ID_AA64ZFR0_AES_PMULL`.
pub const ID_AA64ZFR0_AES_PMULL: u64 = 0x2 << ID_AA64ZFR0_AES_SHIFT;
/// `ID_AA64ZFR0_BITPERM_SHIFT`.
pub const ID_AA64ZFR0_BITPERM_SHIFT: u32 = 16;
/// `ID_AA64ZFR0_BITPERM_MASK`.
pub const ID_AA64ZFR0_BITPERM_MASK: u64 = 0xf << ID_AA64ZFR0_BITPERM_SHIFT;
/// `ID_AA64ZFR0_BITPERM_IMPL`.
pub const ID_AA64ZFR0_BITPERM_IMPL: u64 = 0x1 << ID_AA64ZFR0_BITPERM_SHIFT;
/// `ID_AA64ZFR0_BF16_SHIFT`.
pub const ID_AA64ZFR0_BF16_SHIFT: u32 = 20;
/// `ID_AA64ZFR0_BF16_MASK`.
pub const ID_AA64ZFR0_BF16_MASK: u64 = 0xf << ID_AA64ZFR0_BF16_SHIFT;
/// `ID_AA64ZFR0_BF16_BASE`.
pub const ID_AA64ZFR0_BF16_BASE: u64 = 0x1 << ID_AA64ZFR0_BF16_SHIFT;
/// `ID_AA64ZFR0_BF16_EBF`.
pub const ID_AA64ZFR0_BF16_EBF: u64 = 0x2 << ID_AA64ZFR0_BF16_SHIFT;
/// `ID_AA64ZFR0_SHA3_SHIFT`.
pub const ID_AA64ZFR0_SHA3_SHIFT: u32 = 32;
/// `ID_AA64ZFR0_SHA3_MASK`.
pub const ID_AA64ZFR0_SHA3_MASK: u64 = 0xf << ID_AA64ZFR0_SHA3_SHIFT;
/// `ID_AA64ZFR0_SHA3_IMPL`.
pub const ID_AA64ZFR0_SHA3_IMPL: u64 = 0x1 << ID_AA64ZFR0_SHA3_SHIFT;
/// `ID_AA64ZFR0_SM4_SHIFT`.
pub const ID_AA64ZFR0_SM4_SHIFT: u32 = 40;
/// `ID_AA64ZFR0_SM4_MASK`.
pub const ID_AA64ZFR0_SM4_MASK: u64 = 0xf << ID_AA64ZFR0_SM4_SHIFT;
/// `ID_AA64ZFR0_SM4_IMPL`.
pub const ID_AA64ZFR0_SM4_IMPL: u64 = 0x1 << ID_AA64ZFR0_SM4_SHIFT;
/// `ID_AA64ZFR0_I8MM_SHIFT`.
pub const ID_AA64ZFR0_I8MM_SHIFT: u32 = 44;
/// `ID_AA64ZFR0_I8MM_MASK`.
pub const ID_AA64ZFR0_I8MM_MASK: u64 = 0xf << ID_AA64ZFR0_I8MM_SHIFT;
/// `ID_AA64ZFR0_I8MM_IMPL`.
pub const ID_AA64ZFR0_I8MM_IMPL: u64 = 0x1 << ID_AA64ZFR0_I8MM_SHIFT;
/// `ID_AA64ZFR0_F32MM_SHIFT`.
pub const ID_AA64ZFR0_F32MM_SHIFT: u32 = 52;
/// `ID_AA64ZFR0_F32MM_MASK`.
pub const ID_AA64ZFR0_F32MM_MASK: u64 = 0xf << ID_AA64ZFR0_F32MM_SHIFT;
/// `ID_AA64ZFR0_F32MM_IMPL`.
pub const ID_AA64ZFR0_F32MM_IMPL: u64 = 0x1 << ID_AA64ZFR0_F32MM_SHIFT;
/// `ID_AA64ZFR0_F64MM_SHIFT`.
pub const ID_AA64ZFR0_F64MM_SHIFT: u32 = 56;
/// `ID_AA64ZFR0_F64MM_MASK`.
pub const ID_AA64ZFR0_F64MM_MASK: u64 = 0xf << ID_AA64ZFR0_F64MM_SHIFT;
/// `ID_AA64ZFR0_F64MM_IMPL`.
pub const ID_AA64ZFR0_F64MM_IMPL: u64 = 0x1 << ID_AA64ZFR0_F64MM_SHIFT;
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    /// The exception class sits in bits 31:26; the syndrome fields are the C's.
    #[test]
    fn syndrome_fields() {
        assert_eq!(esr_elx_exception(0x5600_0000), EXCP_SVC);
        assert_eq!(esr_elx_exception(0x9200_0021), EXCP_DATA_ABORT_L);
        assert_eq!(esr_elx_exception(0x9600_0045), EXCP_DATA_ABORT);
        assert_eq!(esr_elx_exception(0), EXCP_UNKNOWN);
        assert_eq!(esr_elx_exception(0xf200_f000), EXCP_BRK);
        // mrs x3, midr_el1: op0 3, op1 0, CRn 0, CRm 0, op2 0, Rt 3, a read.
        let esr = (3 << ISS_MSR_OP0_SHIFT) | (3 << ISS_MSR_RT_SHIFT) | ISS_MSR_DIR;
        assert_eq!(iss_msr_field(esr, ISS_MSR_OP0_MASK, ISS_MSR_OP0_SHIFT), 3);
        assert_eq!(iss_msr_field(esr, ISS_MSR_RT_MASK, ISS_MSR_RT_SHIFT), 3);
        assert_eq!(iss_msr_field(esr, ISS_MSR_CRN_MASK, ISS_MSR_CRN_SHIFT), 0);
    }

    /// `mpidr_names`: the affinity fields alone (U, MT and the reserved bits ignored), Aff3
    /// included.
    #[test]
    fn mpidr_names_compares_the_affinity() {
        for (mpidr, hwid, names) in [
            (0x8000_0000u64, 0, true), // bit 31 is RES1, not affinity
            (0x8000_0001, 1, true),
            (0x8000_0001, 2, false),
            (0xc100_0000 | 0x0001_0203, 0x0001_0203, true), // U and MT set
            (0x0000_0001_0000_0000, 0, false),              // Aff3
            (0x0000_0001_0000_0000, 0x1_0000_0000, true),
            (0x8000_0100, 0x0000_0001, false), // Aff1 against Aff0
            (0x0000_ff00_0000_0000, 0, true),  // bits 63:40 are not affinity
        ] {
            assert_eq!(mpidr_names(mpidr, hwid), names, "{mpidr:#x} {hwid:#x}");
        }
    }

    /// `accesstype`: an instruction abort executes; a data abort writes only with `WnR` set
    /// and no cache maintenance (LZ's `syndrome_to_access`).
    #[test]
    fn syndrome_to_access() {
        assert_eq!(accesstype(0, true), PROT_EXEC);
        assert_eq!(accesstype(0, false), PROT_READ);
        assert_eq!(accesstype(ISS_DATA_WNR, false), PROT_WRITE);
        assert_eq!(accesstype(ISS_DATA_WNR | ISS_DATA_CM, false), PROT_READ);
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn the_trap_s_bits_match_the_c_header() {
        let defs = crate::reftest::defines("sys/arch/arm64/include/armreg.h");
        for (name, value) in [
            ("INSN_SIZE", INSN_SIZE as i64),
            ("ISS_DATA_CM", ISS_DATA_CM as i64),
            ("ISS_DATA_WnR", ISS_DATA_WNR as i64),
            ("ISS_DATA_DFSC_MASK", ISS_DATA_DFSC_MASK as i64),
            ("ISS_BRK_COMMENT_MASK", ISS_BRK_COMMENT_MASK as i64),
            ("ESR_ELx_EC_SHIFT", ESR_ELX_EC_SHIFT as i64),
            ("EXCP_INSN_ABORT", EXCP_INSN_ABORT as i64),
            ("EXCP_DATA_ABORT", EXCP_DATA_ABORT as i64),
            ("EXCP_BRK", EXCP_BRK as i64),
            ("EXCP_WATCHPT_EL1", EXCP_WATCHPT_EL1 as i64),
            ("EXCP_SOFTSTP_EL1", EXCP_SOFTSTP_EL1 as i64),
            ("PSR_D", PSR_D as i64),
            ("PSR_SS", PSR_SS as i64),
            ("DBG_MDSCR_KDE", DBG_MDSCR_KDE as i64),
        ] {
            assert_eq!(crate::reftest::int(&defs, name), Some(value), "{name}");
        }
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn the_hypervisor_s_bits_match_the_c_header() {
        let defs = crate::reftest::defines("sys/arch/arm64/include/hypervisor.h");
        for (name, value) in [
            ("CPTR_RES1", CPTR_RES1),
            ("HCR_TGE", HCR_TGE),
            ("HCR_RW", HCR_RW),
            ("HCR_E2H", HCR_E2H),
            ("HCR_APK", HCR_APK),
            ("HCR_API", HCR_API),
        ] {
            assert_eq!(
                crate::reftest::int(&defs, name),
                Some(value as i64),
                "{name}"
            );
        }
    }
}
/* </TESTS> */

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
//! arm64's start of every CPU: the kernel's entry from boot(8) (`locore0.S`), the MMU bring-up
//! of `locore.S` (`drop_to_el1`, `start_mmu`), and `hal::cpu::start`'s machine half, a
//! secondary CPU's entry for PSCI `CPU_ON` and for a spin table, all in `start.S`; the record
//! that entry reads, the firmware call and the landing.
//!
//! Upstream: sys/arch/arm64/arm64/cpu.c @ 3ce1f3f79392
//! Upstream: sys/arch/arm64/arm64/locore.S @ 3ce1f3f79392
//! Upstream: sys/arch/arm64/arm64/locore0.S @ 3ce1f3f79392
//! LZ: sys/arch/arm64/arm64/cpu.rs@e8249449d905
//! LZ: sys/arch/arm64/arm64/locore.rs@e8249449d905
//! LZ: sys/arch/arm64/arm64/locore0.rs@e8249449d905
//!
//! **The boot CPU's way.** efiboot loads the kernel into a 64 MB block at a 2 MB boundary (its
//! `LOADADDR` puts physical address `p_paddr` at `efi_loadaddr + p_paddr`; `kernel.ld` links
//! the image with physical addresses from 0) and jumps to `_start` with the MMU on and an
//! identity map, `x0` the end of the loaded symbols, `x1` 0 and `x2` the flattened device tree
//! (its `exec.c`). `_start` drops to EL1, turns the MMU off, finds where it runs
//! (`get_virt_delta`), stores `esym`, builds the bootstrap page tables, turns the MMU on with
//! them, jumps to the kernel's virtual addresses, sets up the boot stack (`initstack`), zeroes
//! the BSS, builds the `arm64_bootparams` on the stack and calls the landing
//! (`arch/arm64/boot.rs`), then, with the `LoaderArgs` it returned, `kernel_start`, the image's
//! first function: the one name above `hal` in this crate's assembly beside `entry`'s
//! (`cargo xtask hal-check`, H8), since nothing can be registered before `_start` runs.
//!
//! **The entry's premise.** A CPU reaches `hal_ap_entry` only from the firmware's `CPU_ON`
//! that [`start`] made, with the physical address of its [`ApRecord`] as the context, or
//! `hal_ap_entry_spin` from a spin table [`start`] released, which reads the record from
//! [`AP_PENDING`]. The record's words were written by [`start`] alone, under the core's
//! claim (`hal::cpu::start`'s, keyed by the core's number, which `attach` fixes for good, so
//! one claim names one core; a core installed on a CPU is never claimed, a claimed core is
//! never installed, and nothing is started from a CPU with no installed core), from a registered
//! `&'static CpuCore`, an owned wired stack and
//! the kernel's `TTBR1_EL1`, and cleaned to memory before the start, so the entry reads them
//! with the MMU off. It enables the MMU on the boot CPU's identity table (`pagetable_l0_ttbr0`,
//! which nothing changes after boot) and the record's `TTBR1_EL1`, takes the spin table's record
//! by an exclusive pair (only the CPU the record names, only once), writes `TPIDR_EL1` with
//! the record's core (`hal::cpu::curcpu`'s premise, `arch/arm64/cpu.rs`), moves onto the
//! record's stack and branches to [`hal_ap_landing`] at its virtual address, which finds the
//! core in the registry again before anything reads it and calls the caller's `main`.
//!
//! ## Deviations
//! - The bootstrap tables: `TTBR1_EL1` is walked in four levels (`TCR_EL1.T1SZ` 16, where the
//!   C's 39-bit kernel has three), so `create_pagetables` adds a level-0 table for it, and maps
//!   beside the kernel's 64 MB block a direct map at [`DIRECT_BASE`] by 1 GB blocks
//!   (`build_l1_block_pagetable`, not in the C): the gigabytes of the kernel and of the device
//!   tree; the boot adds those of the rest of RAM (`boot.rs`) before `hal`'s pmap adopts the tables
//!   (docs/ARCHITECTURE.md, "The kernel's boot(8) entry (arm64)"). The kernel is linked at
//!   `0xffffffff80000000` (not `KERNBASE`), so its block is found from that address; all 32
//!   2 MB entries of the block are mapped (the C maps 31).
//! - The kernel's 2 MB blocks are global (`x14`, a new argument of
//!   `build_l2_block_pagetable`): the C's are `ATTR_nG` because `pmap_bootstrap` replaces
//!   them, while here they stay. The identity map in `TTBR0_EL1` keeps `ATTR_nG`.
//! - `_start` lives in `.text.locore0`, which `kernel.ld` puts first in the image (and asserts):
//!   the C's `_start` is first because `locore0.o` is linked first. efiboot cleans the data
//!   cache from the entry point to the end of the symbols, so the whole image must follow it.
//! - `_start` masks the interrupts first (`msr daifset`): the firmware may leave them unmasked
//!   after `ExitBootServices`, and the kernel expects them masked until it unmasks them itself.
//! - `SPSel` is set before the boot stack is (not in the C, whose loader enters on `SP_EL1`):
//!   the kernel's vectors are the "EL1h" ones.
//! - No proc0 trapframe is carved off the boot stack: proc0's u-area is a static of the kernel's.
//!   `initstack` is 64 KiB (`USPACE` in C). `kern_l1pt` is passed as the level-0 table's
//!   physical address (the C converts it with the delta of the wrong sign; nothing reads it).
//!   `esym` is aligned (`global_asm!` shares `.data` with the Rust objects). The C ends with
//!   `bl initarm; bl main`; here `kernel_start` runs both. `abort`, which nothing names, is
//!   not here.
//! - Stricter than the C: the spin table's record is taken by the CPU it names (its
//!   `MPIDR_EL1` affinity against the record's: `include/armreg.rs`'s `mpidr_names`, whose
//!   table test the landing's Rust check uses and `start.S`'s `and`/`cmp` mirror) and only
//!   once (an exclusive pair at the pending word with the caches on); a CPU released late,
//!   which reads the next CPU's record, parks. The C's `cpu_hatch_ci` is one word every
//!   released CPU reads, so a CPU that wakes after the boot CPU gave up on it and started
//!   the next one runs the next one's `cpu_info` and stack beside it. Kept from the C: the
//!   pending word is one for every caller and a start overwrites it (so a CPU that never
//!   came does not block the next one), so two spin-table starts made without waiting for
//!   the first's arrival (at once from two CPUs, or one after the other from one) leave one
//!   record pending: the first CPU parks while its start answered `Ok` (its
//!   caller's handshake then times out, ` failed to identify`). A matter of liveness, not of
//!   safety (each record is taken once, by its own CPU); the C's and the kernel's
//!   `cpu_attach` start the CPUs one at a time, from the boot CPU. The exclusive claim
//!   itself is assembly, checked only by reading: no smoke reaches a spin table (QEMU's
//!   `virt` is PSCI) and no host test runs `start.S`.
//! - The spin table's release page is mapped by the caller (the kernel's `map_device`, which
//!   refuses a managed frame; the C's `pmap_kenter_cache` of the zero page's slot maps any)
//!   and `start` writes the entry through it; no smoke reaches it (QEMU's `virt` is PSCI).
//! - Not in the C: the entry sets `SPSel` and traps FP and SVE (what `fpu_drop` leaves and
//!   `initarm` does on the boot CPU), as LZ's `cpu_hatch_entry` did.
//! - No `RETGUARD` (no retguard), no `.codepatch` sections and no `CODEPATCH` around
//!   `start_mmu`'s repeated `tlbi` (no codepatch): the repeat runs on every CPU, as the C's text before any CPU has
//!   identified (N7.2c c0); `start_mmu` runs once per CPU, before its identification.
//! - `mair` is this kernel's layout (`include/pte.rs`, deviations: 0 write-back, 1
//!   Device-nGnRE, 2 Device-nGnRnE, 3 non-cacheable, 4 write-through), and `tcr` has `T1SZ`
//!   16 (a 48-bit, four-level kernel half) where the C has `64 - VIRT_BITS` (39).
//! - Not in the C: from `drop_to_el1` until its landing installs the kernel's vectors, a CPU's
//!   exceptions go to `early_vectors` (`load_early_vectors`): there is no stack, no `curcpu()`
//!   and no console for a handler yet, so every one stops the CPU there (under feature `qemu`
//!   the emulator ends with status 37). The C has the loader's vectors until `start_mmu`, which
//!   loads the kernel's `exception_vectors` before a stack exists; here `start_mmu` loads none.
//! - Not in the C: the zone marks ([`crate::boot`]), under feature `qemu` alone.
//! - `drop_to_el1` points `VBAR_EL2` at `hyp_vectors` with `adr` alone: with the MMU off it
//!   is the physical address; the C subtracts `x29`, which `get_virt_delta` has not set yet
//!   when `drop_to_el1` runs.
//!
//! ## Redesign
//! - LZ's start was `bsd`'s: `machdep.rs`'s boot(8) `BootMp` (a `start: unsafe fn(index,
//!   arg)` any caller could hand any context) made PSCI `CPU_ON` itself with `cpufunc.rs`'s
//!   `smc_call`/`hvc_call` (an entry point and a context through instructions `hal`'s
//!   SMCCC door refuses to carry), printed the status and dropped it; `cpu_start_secondary`
//!   answered `true` whatever PSCI said (the C returns `status == PSCI_SUCCESS`, so its line
//!   is ` failed to spin up`); a spin-table processor was started through PSCI anyway, and
//!   without `/psci` none started. `locore.S`'s `cpu_hatch_secondary` then brought the MMU up
//!   with `cpu.rs`'s global `AP_TTBR1` and called `cpu_hatch_entry`, which set up the MMU a
//!   second time for a boot loader that no longer exists (Limine, decision 57: `AP_MAIR`,
//!   `AP_TCR`, `AP_SCTLR`, `switch_mmu_kernel_table`, a second stack switch). Here the entry
//!   point, the context and the stack are `hal`'s: [`start`] makes the `CPU_ON` call itself
//!   (the one entry-point id `hal`'s SMCCC trap carries, `hal::cpu::start` checks it) at
//!   `hal_ap_entry`'s physical address with its own record's, or releases a spin table at
//!   `hal_ap_entry_spin`'s, and returns the firmware's status; the MMU is set up once, by
//!   `start_mmu` (`MAIR_EL1`, `TCR_EL1`, `SCTLR_EL1` equal to the boot CPU's by
//!   construction).
//! - The context is the record's physical address and the record carries the kernel's
//!   `TTBR1_EL1`, as the C passes the `cpu_info`'s and reads `ci_ttbr1` there (LZ passed the
//!   virtual address and kept `TTBR1_EL1` in a global, a deviation it listed).
//! - U32 (the user, 2026-11-28): `drop_to_el1` (with `hyp_vectors`), `start_mmu` and its
//!   `mair`/`tcr`/`sctlr_set`/`sctlr_clear` words moved here from `bsd`'s `locore.S` with
//!   the secondary CPUs' entry; `switch_mmu_kernel`, dead since `hal`'s
//!   `hal_switch_mmu_kernel` (N3.1), is gone.
//! - N9.10: `_start` with the rest of `locore0.S`, `get_virt_delta`, `esym`, the boot page
//!   tables and `initstack` moved here from `bsd`, with the link script (`kernel.ld`), so every
//!   label the boot needs is `hal`'s own and one unit holds them all. The secondary CPUs' entry
//!   takes the identity table by its label again, as the C, by `adrp` with the MMU off (a
//!   physical address: no offset to subtract), where a word in `.data` (`AP_TTBR0`) that
//!   `start_mmu` stored stood in for it.

use core::arch::{asm, global_asm};
use core::mem::offset_of;
use core::ptr;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use super::include::armreg::{
    CNTHCTL_EL1PCEN, CNTHCTL_EL1PCTEN, CPACR_FPEN_MASK, CPACR_ZEN_MASK, CPTR_RES1, HCR_API,
    HCR_APK, HCR_E2H, HCR_RW, HCR_TGE, ICC_SRE_EL2_EN, ICC_SRE_EL2_SRE, ID_AA64PFR0_GIC_BITS,
    ID_AA64PFR0_GIC_CPUIF_EN, ID_AA64PFR0_GIC_SHIFT, MPIDR_AFF, PSR_A, PSR_D, PSR_F, PSR_I,
    PSR_M_EL1H, SCTLR_A, SCTLR_C, SCTLR_CP15BEN, SCTLR_DZE, SCTLR_EE, SCTLR_EOE, SCTLR_I,
    SCTLR_ITD, SCTLR_M, SCTLR_RES0, SCTLR_RES1, SCTLR_SA, SCTLR_SA0, SCTLR_SED, SCTLR_THEE,
    SCTLR_UCI, SCTLR_UCT, SCTLR_UMA, SCTLR_WXN, SCTLR_nTWE, SCTLR_nTWI, TCR_AS, TCR_CACHE_ATTRS,
    TCR_SMP_ATTRS, TCR_TG0_4K, TCR_TG1_4K, mpidr_names, tcr_t0sz, tcr_t1sz,
};
use super::include::pte::{
    ATTR_AF, ATTR_PXN, ATTR_UXN, ATTR_nG, L0_SHIFT, L0_TABLE, L1_BLOCK, L1_SHIFT, L1_TABLE,
    L2_BLOCK, L2_SHIFT, Ln_ADDR_MASK, MAIR_CI, MAIR_DEV_NGNRE, MAIR_DEV_NGNRNE, MAIR_WB, MAIR_WT,
    PTE_ATTR_WB, SH_INNER, attr_sh, mair_attr,
};
use super::pmap::backend::kernel_ttbr1;
use super::pmap::cpufunc::cpu_dcache_wb_range;
use super::qemu::{ADP_STOPPED_APPLICATION_EXIT, SYS_EXIT, SYS_WRITEC};
use crate::cpu::start::{StartError, StartMethod};
use crate::cpu::{CpuCore, MAXCPUS};
use sysdefs::base::param::{PAGE_SHIFT, PAGE_SIZE};
use sysdefs::base::types::Vaddr;

/// `locore.S`'s `mair`: this kernel's attribute layout (see the module's deviations).
const MAIR: u64 = mair_attr(MAIR_WB, 0)
    | mair_attr(MAIR_DEV_NGNRE, 1)
    | mair_attr(MAIR_DEV_NGNRNE, 2)
    | mair_attr(MAIR_CI, 3)
    | mair_attr(MAIR_WT, 4);
/// `locore.S`'s `tcr`: 48-bit halves with 4 KiB granules (see the module's deviations).
const TCR: u64 = tcr_t1sz(64 - 48)
    | tcr_t0sz(64 - 48)
    | TCR_AS
    | TCR_TG1_4K
    | TCR_TG0_4K
    | TCR_CACHE_ATTRS
    | TCR_SMP_ATTRS;
/// `locore.S`'s `sctlr_set`.
const SCTLR_SET: u64 = SCTLR_UCI
    | SCTLR_nTWE
    | SCTLR_nTWI
    | SCTLR_UCT
    | SCTLR_DZE
    | SCTLR_I
    | SCTLR_SED
    | SCTLR_SA0
    | SCTLR_SA
    | SCTLR_C
    | SCTLR_M
    | SCTLR_RES1;
/// `locore.S`'s `sctlr_clear`.
const SCTLR_CLEAR: u64 = SCTLR_EE
    | SCTLR_EOE
    | SCTLR_WXN
    | SCTLR_UMA
    | SCTLR_ITD
    | SCTLR_THEE
    | SCTLR_CP15BEN
    | SCTLR_A
    | SCTLR_RES0;

/// Where `start.S` puts the direct map of physical memory: level-0 slot 0 of `TTBR1_EL1`, below
/// `VM_MIN_KERNEL_ADDRESS` and the kernel image.
pub(crate) const DIRECT_BASE: usize = 0xffff_0000_0000_0000;

/// `initstack`'s size: 64 KiB (`USPACE` in C).
const INITSTACK_SIZE: usize = 64 * 1024;

/// The least stack a secondary CPU starts on: `USPACE`, the C's `km_alloc(USPACE, ..)`.
pub(crate) const STACK_MIN: usize = super::include::param::USPACE;

/// What the entry of a secondary CPU reads, with the MMU off, at the physical address the
/// start passed (the C's `cpu_info` members `ci_self`, `ci_ttbr1`, `ci_el1_stkend`,
/// `ci_mpidr`). One per CPU number; written only by [`start`] under the core's claim.
#[repr(C)]
pub(crate) struct ApRecord {
    /// `ci_ttbr1`: the kernel's `TTBR1_EL1`.
    ttbr1: AtomicU64,
    /// `ci_self`: the core's address, the CPU's `TPIDR_EL1`.
    core: AtomicUsize,
    /// `ci_el1_stkend`: the top of the CPU's stack, 16 bytes below its end.
    stack: AtomicUsize,
    /// `ci_mpidr`: the affinity of the CPU asked to start (`MPIDR_AFF` of its `reg`).
    hwid: AtomicU64,
}

impl ApRecord {
    const fn new() -> Self {
        Self {
            ttbr1: AtomicU64::new(0),
            core: AtomicUsize::new(0),
            stack: AtomicUsize::new(0),
            hwid: AtomicU64::new(0),
        }
    }
}

/// The records, by CPU number.
static AP_RECORDS: [ApRecord; MAXCPUS] = [const { ApRecord::new() }; MAXCPUS];

/// The spin table's pending record (the C's `cpu_hatch_ci`): the physical address of the
/// record the next released CPU takes, 0 when none waits. Written by [`start`], taken (set
/// to 0) by the CPU the record names, in `start.S`.
static AP_PENDING: AtomicU64 = AtomicU64::new(0);

/// `zone_mark`'s slot under feature `qemu` ([`crate::boot`]).
#[cfg(feature = "qemu")]
use crate::boot::BOOT_DIE;
/// Without the feature no instruction of `start.S` names it (its `.if` drops them), but
/// `global_asm!` wants every operand: any static of this file.
#[cfg(not(feature = "qemu"))]
use AP_PENDING as BOOT_DIE;

global_asm!(
    include_str!("start.S"),
    CPTR_RES1 = const CPTR_RES1,
    CNTHCTL_EL1 = const CNTHCTL_EL1PCTEN | CNTHCTL_EL1PCEN,
    PSR_EL1H_MASKED = const PSR_F | PSR_I | PSR_A | PSR_D | PSR_M_EL1H,
    ID_AA64PFR0_GIC_SHIFT = const ID_AA64PFR0_GIC_SHIFT,
    ID_AA64PFR0_GIC_BITS = const ID_AA64PFR0_GIC_BITS,
    ID_AA64PFR0_GIC_CPUIF_EN = const ID_AA64PFR0_GIC_CPUIF_EN >> ID_AA64PFR0_GIC_SHIFT,
    ICC_SRE_EL2_EN = const ICC_SRE_EL2_EN,
    ICC_SRE_EL2_SRE = const ICC_SRE_EL2_SRE,
    SCTLR_RES1 = const SCTLR_RES1,
    HCR_HOST = const HCR_E2H | HCR_TGE,
    HCR_GUEST = const HCR_RW | HCR_API | HCR_APK,
    MAIR = const MAIR,
    TCR = const TCR,
    SCTLR_SET = const SCTLR_SET,
    SCTLR_CLEAR = const SCTLR_CLEAR,
    CPACR_FPEN_MASK = const CPACR_FPEN_MASK,
    CPACR_ZEN_MASK = const CPACR_ZEN_MASK,
    MPIDR_AFF = const MPIDR_AFF,
    REC_TTBR1 = const offset_of!(ApRecord, ttbr1),
    REC_CORE = const offset_of!(ApRecord, core),
    REC_STACK = const offset_of!(ApRecord, stack),
    REC_HWID = const offset_of!(ApRecord, hwid),
    AP_PENDING = sym AP_PENDING,
    AP_LANDING = sym hal_ap_landing,
    QEMU = const cfg!(feature = "qemu") as u32,
    CPU_IMPL_APPLE = const super::trap::CPU_IMPL_APPLE,
    SYS_WRITEC = const SYS_WRITEC,
    SYS_EXIT = const SYS_EXIT,
    ADP_EXIT = const ADP_STOPPED_APPLICATION_EXIT,
    EARLY_TRAP_STATUS = const crate::boot::EARLY_TRAP_STATUS,
    BOOT_DIE = sym BOOT_DIE,
    DIE_SLOT = const crate::boot::DIE_SLOT,
    SCTLR_M = const SCTLR_M,
    DIRECT_BASE = const DIRECT_BASE,
    NORMAL_MEM = const PTE_ATTR_WB,
    PAGE_SIZE = const PAGE_SIZE,
    PAGE_SHIFT = const PAGE_SHIFT,
    ATTR_NG = const ATTR_nG,
    ATTR_AF_SH_INNER = const ATTR_AF | attr_sh(SH_INNER),
    ATTR_UXN = const ATTR_UXN,
    ATTR_XN = const ATTR_UXN | ATTR_PXN,
    L0_SHIFT = const L0_SHIFT,
    L1_SHIFT = const L1_SHIFT,
    L2_SHIFT = const L2_SHIFT,
    LN_ADDR_MASK = const Ln_ADDR_MASK,
    L0_TABLE = const L0_TABLE,
    L1_TABLE = const L1_TABLE,
    L1_BLOCK = const L1_BLOCK,
    L2_BLOCK = const L2_BLOCK,
    INITSTACK_SIZE = const INITSTACK_SIZE,
    BOOT_LANDING = sym super::boot::boot_landing,
);

// SAFETY: the declarations name the two entries of `start.S` (this crate's `global_asm!`
// above) with the type of a function taking and returning nothing, which is what their
// addresses are taken as; neither is ever called from Rust (they run only on a CPU the
// firmware or a spin table starts, with the MMU off, see the module's premise), so the
// signature is never relied on for a call.
unsafe extern "C" {
    /// The PSCI `CPU_ON` entry (`cpu_hatch_secondary` in C).
    fn hal_ap_entry();
    /// The spin table's entry (`cpu_hatch_secondary_spin` in C).
    fn hal_ap_entry_spin();
}

/// The physical address of a kernel virtual address (`pmap_extract(pmap_kernel(), va)`):
/// the image and the statics are always mapped, so `None` is a broken kernel map.
fn kernel_pa(va: usize) -> Result<u64, StartError> {
    crate::vm::pmap::kernel()
        .extract(Vaddr::new(va))
        .map(|pa| pa.as_usize() as u64)
        .ok_or(StartError::NotMapped)
}

/// `cpu_start_secondary`'s machine half for CPU `n` (`hal::cpu::start` checked the method,
/// the core and the stack, and holds the core's claim): every address the start needs is
/// found first (a failure leaves the record as it was), then `n`'s record is filled and
/// written back to memory, and the CPU is started at
/// `hal_ap_entry` by PSCI `CPU_ON` or at `hal_ap_entry_spin` through the spin table's
/// release address. The firmware's status is the result (0 for a spin table's release),
/// which `hal::cpu::start` reads.
pub(crate) fn start(
    n: usize,
    hwid: u64,
    how: &StartMethod<'_>,
    core: &'static CpuCore,
    stack_top: usize,
) -> Result<i32, StartError> {
    let ttbr1 = kernel_ttbr1();
    if ttbr1 == 0 {
        return Err(StartError::NotMapped);
    }
    let rec = &AP_RECORDS[n];
    let rec_va = ptr::from_ref(rec).addr();
    let rec_pa = kernel_pa(rec_va)?;
    let entry = match *how {
        StartMethod::Psci { .. } => kernel_pa(hal_ap_entry as *const () as usize)?,
        StartMethod::SpinTable { .. } => kernel_pa(hal_ap_entry_spin as *const () as usize)?,
    };
    rec.ttbr1.store(ttbr1, Ordering::Relaxed);
    rec.core.store(core.word(), Ordering::Relaxed);
    rec.stack.store(stack_top, Ordering::Relaxed);
    rec.hwid.store(hwid & MPIDR_AFF, Ordering::Release);
    // The entry reads these with its MMU and caches off (`cpu_dcache_wb_range(ci, sizeof(*ci))`).
    cpu_dcache_wb_range(rec_va, size_of::<ApRecord>());
    match *how {
        StartMethod::Psci { conduit, cpu_on } => {
            // `psci_cpu_on(ci->ci_mpidr, start_pa, ci_pa)`: the one call with an entry point
            // `hal`'s SMCCC trap carries (see its `// SAFETY:`): `hal_ap_entry`, this record.
            // PSCI's status is the low word of `x0`.
            Ok(super::smccc::trap(conduit, cpu_on, hwid, entry, rec_pa) as i32)
        }
        StartMethod::SpinTable { release, offset } => {
            // `cpu_hatch_ci`: the record the released CPU takes.
            AP_PENDING.store(rec_pa, Ordering::Release);
            cpu_dcache_wb_range(ptr::from_ref(&AP_PENDING).addr(), size_of::<u64>());
            // `*startvec = start`, through the caller's non-cacheable mapping of the page.
            release.write_at::<u64>(offset, entry);
            // `dsb sy; sev`: the release address's write completes, then the CPUs waiting in
            // `wfe` (the spinning one) wake.
            dsb_sy(true);
            Ok(0)
        }
    }
}

/// Where the entry branches once the CPU runs on its record's stack at its virtual address,
/// `TPIDR_EL1` the record's core (`core_word`): the core is looked up in the registry and its
/// claim (`hal::cpu::start::landing`) before anything reads `curcpu()`, and must be the one
/// installed and the one this CPU's `MPIDR_EL1` names in the record; then the vector table
/// and the caller's `main`. Otherwise the CPU parks. Called by `start.S` alone.
extern "C" fn hal_ap_landing(core_word: usize) -> ! {
    let Some((core, main)) = crate::cpu::start::landing(core_word) else {
        park()
    };
    let record = AP_RECORDS[core.number()].hwid.load(Ordering::Acquire);
    if !ptr::eq(crate::cpu::curcpu(), core) || !mpidr_names(super::cpu::hwid(), record) {
        park()
    }
    super::exception::install_vectors();
    if crate::boot::zone(crate::boot::Zone::ApLanding) {
        park()
    }
    main(core)
}

/// `dsb sy`, then `sev` when `event` (the C's `__asm volatile("dsb sy; sev")` and
/// `__asm volatile("dsb sy")`, `hal::cpu::start::event_publish` and `hal::cpu::barrier`).
pub(crate) fn dsb_sy(event: bool) {
    // SAFETY: a full-system barrier (every memory access before it completes before any
    // after it, which the compiler is told by leaving out `nomem`: it is a fence), then, when
    // `event`, an event that wakes the CPUs waiting in `wfe`; neither changes a register,
    // the stack or the flags (`cbz` reads `event` only).
    unsafe {
        asm!(
            "dsb sy",
            "cbz {e}, 1f",
            "sev",
            "1:",
            e = in(reg) u64::from(event),
            options(nostack, preserves_flags),
        );
    }
}

/// `wfe` (`hal::cpu::start`'s `event_wait`).
pub(crate) fn wfe() {
    // SAFETY: waits for an event or an interrupt (or returns at once if the event register
    // is set, which it clears); no memory, register, stack or flag changes. It is not a
    // fence: the caller's loop re-reads its flag with an acquire load.
    unsafe { asm!("wfe", options(nomem, nostack, preserves_flags)) };
}

/// A CPU with nothing to run (its record names no registered core, or another CPU): waits
/// for an interrupt for ever, with them masked (the C's `b .`).
fn park() -> ! {
    loop {
        super::cpufunc::cpu_wfi();
    }
}

/* </CODE> */

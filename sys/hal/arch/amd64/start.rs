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
/* </LICENSES> */

/* <CODE> */
//! amd64's start of the boot CPU: the kernel's 32-bit entry from boot(8), `locore0.S`, in
//! `start.S`, and the values that file is assembled with.
//!
//! Upstream: sys/arch/amd64/amd64/locore0.S @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/locore0.rs@e8249449d905
//!
//! **The boot CPU's way.** boot(8) loads the kernel at its physical addresses (from
//! `0x1000000`, `kernel.ld`) and calls `start` in 32-bit protected mode, paging off, with its
//! arguments on the stack. `start` writes them in [`BOOT_WORDS`] and copies the `bootarg` list
//! into [`BOOTINFO`], asks the CPU for NX, builds the bootstrap page tables after the kernel and
//! its symbols (the image at `KERNBASE`, an identity map of it, the first 4 GB of the direct
//! map, the recursive slot), turns PAE, long mode, NX and paging on, jumps to the higher half,
//! drops the identity map, takes the boot stack and calls the landing (`boot.rs`), then, with
//! the `LoaderArgs` it returned, `kernel_start`, the image's first function: the one name above
//! `hal` in this machine's boot (`cargo xtask hal-check`, H8).
//!
//! ## Deviations
//! - The direct map starts where the C's does: at one of 32 slots, by the random byte boot(8)
//!   wrote ([`super::boot::direct_base`]).
//! - The Meltdown probe is not here: `pg_g_kern` stays 0, so no kernel page is global (N10.7).
//!   Neither is the AMD SEV probe (`AMDSEV` is not configured): `pg_crypt` stays 0 and the
//!   frame masks keep their values. The `#VC` handler `locore_vc_trap32` is its `!AMDSEV`
//!   half, the termination request, and there is no GHCB remap.
//! - The bootstrap tables hold no proc0 stack (`UPAGES` pages in C): proc0's u-area is a static
//!   of the kernel's, and the boot stack is [`BOOTSTACK`] in `.bss`, 64 KiB over a guard page,
//!   where `main` runs. `proc0paddr` and its `pcb_cr3` are not set here (N10.4.6).
//! - The variables CPUID fills (`cpuid_level`, `cpu_vendor`, `cpu_id`, `cpu_feature`, ...) are
//!   not stored: the instruction answers the same later, to who names the CPU (N10.4.5).
//! - `atdevbase` is not relocated: the ISA hole is read through the direct map.
//! - `ssym` is not stored: it is the script's `__kernel_bss_end`.
//! - Not in the C's `#if`s: `KERNBASE` is slot 510 of its level-3 table and slot 0 of its
//!   level-2 one, checked at the end of this file, so the test of each is written out.
//! - From the jump to long mode to the landing's first line, which loads the tables of `gdt.rs`,
//!   no long-mode IDT is there: an exception among those few instructions resets the machine, as
//!   in the C.
//! - The code patches of this file (`stac` and `clac` have none here) are N10.7's.
//!
//! ## Redesign
//! - LZ's `start` wrote to nine `bsd` statics, one symbol each; here to one record of `hal`'s.
//! - LZ ended in `bootarg_main`, a function of its boot glue that never returned. The
//!   landing returns the kernel's one argument and `start.S` calls `kernel_start` with it, as
//!   arm64's does.

use core::arch::global_asm;
use core::mem::offset_of;

use super::boot::{BOOT_WORDS, BOOTARGC_MAX, BOOTINFO, BootWords, DIRECT_RAND, boot_landing};
use super::gdt::GuardedStack;
use super::include::param::{KERNBASE, KERNTEXTOFF};
use super::include::psl::PSL_MBO;
use super::include::pte::{NBPD_L2, PG_KR, PG_KW, PG_PS, PG_V};
use super::include::segments::{GCODE_SEL, NIDT, SDT_SYS386IGT, SEL_KPL, gsel};
use super::include::trap::T_VC;
use super::pmap::layout::{
    DIRECT_MAP_START_MASK, L4_SLOT_KERNBASE, NDML2_ENTRIES, NDML3_ENTRIES, NKL2_KIMG_ENTRIES,
    NKL3_KIMG_ENTRIES, NKL4_KIMG_ENTRIES, NPDPG, PDIR_SLOT_DIRECT, PDIR_SLOT_PTE, pl2_pi, pl3_pi,
};
use super::pmap::{PG_CRYPT, PG_G_KERN, PG_NX_BIT};
use sysdefs::base::param::{PAGE_MASK, PAGE_SHIFT, PAGE_SIZE};

/// `L3_SLOT_KERNBASE` (`genassym.cf`): the kernel image's slot in its level-3 table.
const L3_SLOT_KERNBASE: usize = pl3_pi(KERNBASE);

/// `TABLE_L2_ENTRIES`: the level-1 pages of the kernel image.
const TABLE_L2_ENTRIES: usize = NKL2_KIMG_ENTRIES + 1;
/// `TABLE_L3_ENTRIES`: the level-2 pages, of the identity map and of the image.
const TABLE_L3_ENTRIES: usize = 2 * NKL3_KIMG_ENTRIES;

/// `PROC0_PML4_OFF`: the PML4, first page of the bootstrap tables.
const PROC0_PML4_OFF: usize = 0;
/// `PROC0_PTP3_OFF`: the level-3 page (the C has proc0's `UPAGES` stack pages before it).
const PROC0_PTP3_OFF: usize = PROC0_PML4_OFF + PAGE_SIZE;
/// `PROC0_PTP2_OFF`.
const PROC0_PTP2_OFF: usize = PROC0_PTP3_OFF + NKL4_KIMG_ENTRIES * PAGE_SIZE;
/// `PROC0_PTP1_OFF`.
const PROC0_PTP1_OFF: usize = PROC0_PTP2_OFF + TABLE_L3_ENTRIES * PAGE_SIZE;
/// `PROC0_DMP3_OFF`: the direct map's level-3 page.
const PROC0_DMP3_OFF: usize = PROC0_PTP1_OFF + TABLE_L2_ENTRIES * PAGE_SIZE;
/// `PROC0_DMP2_OFF`: the direct map's level-2 pages (4 GB of 2 MB pages).
const PROC0_DMP2_OFF: usize = PROC0_DMP3_OFF + NDML3_ENTRIES * PAGE_SIZE;
/// The pages after the tables that `start` zeroes and maps with them, as the C's `TABLESIZE`: two
/// for SEV-ES's GHCB and the three of `early_pte_pages`, efifb's. Nothing here uses them:
/// `first_avail` is before them, so they are free memory from the landing on, which the kernel's
/// own window still shows after the tables, read-write and never executable.
const SPARE_PAGES: usize = 5;
/// `TABLESIZE`: the bootstrap tables and the spare pages after them.
const TABLESIZE: usize = (NKL4_KIMG_ENTRIES
    + TABLE_L3_ENTRIES
    + TABLE_L2_ENTRIES
    + 1
    + NDML3_ENTRIES
    + NDML2_ENTRIES
    + SPARE_PAGES)
    * PAGE_SIZE;

/// The bytes of the boot stack.
pub(super) const BOOTSTACK_SIZE: usize = 64 * 1024;

/// `CPUID_NXE` (`<machine/specialreg.h>`): leaf `0x80000001`'s bit of the no-execute pages.
const CPUID_NXE: u32 = 0x0010_0000;
/// `CR0_DEFAULT`: `CR0_PE`, `CR0_PG`, `CR0_NE` and `CR0_WP`.
const CR0_DEFAULT: u32 = 0x0000_0001 | 0x8000_0000 | 0x0000_0020 | 0x0001_0000;
/// `CR4_DEFAULT`: `CR4_PAE`, `CR4_PGE`, `CR4_PSE`, `CR4_OSFXSR` and `CR4_OSXMMEXCPT`.
const CR4_DEFAULT: u32 = 0x20 | 0x80 | 0x10 | 0x200 | 0x400;
/// `MSR_EFER`: the extended feature register, and its bits.
const MSR_EFER: u32 = 0xc000_0080;
/// `EFER_SCE`: `syscall` and `sysret`.
const EFER_SCE: u32 = 0x1;
/// `EFER_LME`: long mode is asked for.
const EFER_LME: u32 = 0x100;
/// `EFER_LMA`: long mode is on.
const EFER_LMA: u32 = 0x400;
/// `EFER_NXE`: the no-execute pages.
const EFER_NXE: u32 = 0x800;
/// `MSR_SEV_GHCB` (`<machine/specialreg.h>`).
const MSR_SEV_GHCB: u32 = 0xc001_0130;
/// `MSR_PROTO_TERMINATION_REQ` (`<machine/ghcb.h>`): the GHCB MSR protocol's termination
/// request.
const MSR_PROTO_TERMINATION_REQ: u32 = 0x100;

/// `locore0_bootstk`: the boot stack the landing and the kernel's `main` run on.
pub(super) static BOOTSTACK: GuardedStack<BOOTSTACK_SIZE> = GuardedStack::new();

global_asm!(
    include_str!("start.S"),
    KERNBASE = const KERNBASE,
    KERNBASE_LO = const KERNBASE & 0xffff_ffff,
    KERNBASE_HI = const KERNBASE >> 32,
    KERNTEXTOFF_OFF = const KERNTEXTOFF - KERNBASE,
    BOOT_WORDS = sym BOOT_WORDS,
    W_HOWTO = const offset_of!(BootWords, howto),
    W_BOOTDEV = const offset_of!(BootWords, bootdev),
    W_APIVER = const offset_of!(BootWords, apiver),
    W_CNVMEM = const offset_of!(BootWords, cnvmem),
    W_ESYM = const offset_of!(BootWords, esym),
    W_INFO_SIZE = const offset_of!(BootWords, info_size),
    BOOTINFO = sym BOOTINFO,
    BOOTINFO_MAX = const BOOTARGC_MAX,
    DIRECT_RAND = sym DIRECT_RAND,
    DIRECT_MAP_START_MASK = const DIRECT_MAP_START_MASK,
    BOOT_LANDING = sym boot_landing,
    PSL_MBO = const PSL_MBO,
    T_VC = const T_VC,
    SDT_SYS386IGT = const SDT_SYS386IGT,
    NIDT = const NIDT,
    CPUID_NXE = const CPUID_NXE,
    PG_NX = sym PG_NX_BIT,
    PG_CRYPT = sym PG_CRYPT,
    PG_G_KERN = sym PG_G_KERN,
    NBPG = const PAGE_SIZE,
    PGSHIFT = const PAGE_SHIFT,
    PGOFSET = const PAGE_MASK,
    PG_V = const PG_V,
    PG_KR = const PG_KR,
    PG_KW = const PG_KW,
    PG_PS = const PG_PS,
    NBPD_L2 = const NBPD_L2,
    NPDPG = const NPDPG,
    TABLESIZE = const TABLESIZE,
    PROC0_PML4_OFF = const PROC0_PML4_OFF,
    PROC0_PTP3_OFF = const PROC0_PTP3_OFF,
    PROC0_PTP2_OFF = const PROC0_PTP2_OFF,
    PROC0_PTP1_OFF = const PROC0_PTP1_OFF,
    PROC0_DMP3_OFF = const PROC0_DMP3_OFF,
    PROC0_DMP2_OFF = const PROC0_DMP2_OFF,
    NKL2_KIMG_ENTRIES = const NKL2_KIMG_ENTRIES,
    NKL3_KIMG_ENTRIES = const NKL3_KIMG_ENTRIES,
    NKL4_KIMG_ENTRIES = const NKL4_KIMG_ENTRIES,
    NDML2_ENTRIES = const NDML2_ENTRIES,
    NDML3_ENTRIES = const NDML3_ENTRIES,
    L3_SLOT_KERNBASE = const L3_SLOT_KERNBASE,
    L4_SLOT_KERNBASE = const L4_SLOT_KERNBASE,
    PDIR_SLOT_DIRECT = const PDIR_SLOT_DIRECT,
    PDIR_SLOT_PTE = const PDIR_SLOT_PTE,
    IOM_BEGIN = const 0x0a_0000,
    IOM_SIZE = const 0x6_0000,
    CR4_DEFAULT = const CR4_DEFAULT,
    MSR_EFER = const MSR_EFER,
    EFER_LME = const EFER_LME,
    EFER_SCE = const EFER_SCE,
    EFER_LMA = const EFER_LMA,
    EFER_NXE = const EFER_NXE,
    CR0_DEFAULT = const CR0_DEFAULT,
    GSEL_KCODE = const gsel(GCODE_SEL, SEL_KPL),
    MSR_PROTO_TERMINATION_REQ = const MSR_PROTO_TERMINATION_REQ,
    MSR_SEV_GHCB = const MSR_SEV_GHCB,
    BOOTSTACK = sym BOOTSTACK,
    BOOTSTACK_TOP = const size_of::<GuardedStack<BOOTSTACK_SIZE>>(),
    options(att_syntax)
);

const _: () = {
    // The kernel image's level-1 pages are filled from KERNTEXTOFF up, in one level-2 table.
    assert!(pl2_pi(KERNBASE) == 0 && L3_SLOT_KERNBASE == 510);
    // The bootstrap tables are mapped through the same level-1 pages as the image.
    assert!(TABLESIZE.is_multiple_of(PAGE_SIZE));
};
/* </CODE> */

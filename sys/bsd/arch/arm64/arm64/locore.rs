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
//! `arch/arm64/arm64/locore.S`, pulled in from the `.S` file next to this module (the file
//! keeps OpenBSD's licence block and layout; `{NAME}` placeholders are what `assym.h`,
//! `<machine/param.h>` and `<sys/syscall.h>` provide in C).
//!
//! Upstream: sys/arch/arm64/arm64/locore.S @ 3ce1f3f79392
//!
//! Status: `wip`. `kern_sig.c` brings `sigcode` (with `sigcodecall`, `sigcoderet`,
//! `esigcode`, `sigfill` and `sigfillsiz`), which `exec_sigcode_map` copies into every
//! process. M14 (track A3, boot(8)'s entry, `locore0.rs`) brings the boot half:
//! `get_virt_delta`, `abort`, `esym`, the boot page tables (`pagetable`) and `initstack`.
//! The `MULTIPROCESSOR` entry of the application processors, `cpu_hatch_secondary`, which
//! PSCI `CPU_ON` starts (`machdep.rs`'s boot(8) `BootMp`). N7.2c c1: `drop_to_el1` with
//! `hyp_vectors` and `start_mmu` with the `mair`/`tcr`/`sctlr` words are `hal`'s
//! (`sys/hal/arch/arm64/start.S`), which `locore0.S` and `cpu_hatch_secondary` call;
//! `switch_mmu_kernel` (dead since `hal`'s `hal_switch_mmu_kernel`, N3.1) is gone. `HIBERNATE`'s `cpu_park` and `SUSPEND`'s
//! `cpu_hatch_primary` are not configured.
//!
//! ## Deviations
//! - The trampoline is assembled inside the softfloat kernel: `.arch_extension fp` enables
//!   the `q` register moves for it alone, as the C file does, and `.arch_extension nofp`
//!   switches them off again.
//! - No `RETGUARD_SETUP`/`RETGUARD_CHECK` (no retguard).
//! - The page tables: two more than the C's five, `pagetable_l0_ttbr1` (four levels) and
//!   `pagetable_l1_direct` (the direct map), `locore0.rs`. `esym` is aligned (`global_asm!`
//!   shares `.data` with the Rust objects).
//! - `cpu_hatch_secondary` gets the `cpu_info`'s virtual address as PSCI's context (the C
//!   passes its physical address and reads `ci_self` and `ci_ttbr1` there with the MMU off,
//!   which needs the structure in physically contiguous memory): `TPIDR_EL1` is the context
//!   itself and the kernel's `TTBR1_EL1` comes from `cpu.rs`'s `AP_TTBR1`, which the boot
//!   processor cleaned to the point of coherency before `CPU_ON`. It then calls
//!   `cpu_hatch_bootarg`, which enters `cpu_hatch_entry` (the C calls `cpu_init_secondary`):
//!   there the processor takes the boot processor's `MAIR_EL1`, `TCR_EL1` and `SCTLR_EL1`
//!   and the kernel's empty `TTBR0_EL1`, as under Limine.

use core::arch::global_asm;
use core::mem::offset_of;
use core::ptr;

use crate::arch::arm64::arm64::cpu::{AP_TTBR1, cpu_hatch_entry};
use crate::arch::arm64::include::cpu::CpuInfo;
use crate::arch::arm64::include::frame::Sigframe;
use crate::arch::arm64::include::param::PAGE_SIZE;
use crate::sys::syscall::SYS_sigreturn;

/// `initstack`'s size: 64 KiB, as Limine's boot stack (`USPACE` in C; `locore0.rs`).
const INITSTACK_SIZE: usize = 64 * 1024;

global_asm!(
    include_str!("locore.S"),
    PAGE_SIZE = const PAGE_SIZE,
    INITSTACK_SIZE = const INITSTACK_SIZE,
    SF_SC = const offset_of!(Sigframe, sf_sc),
    SYS_SIGRETURN = const SYS_sigreturn,
    MULTIPROCESSOR = const cfg!(feature = "multiprocessor") as u32,
    AP_TTBR1 = sym AP_TTBR1,
    CI_EL1_STKEND = const offset_of!(CpuInfo, ci_el1_stkend),
    CPU_HATCH_BOOTARG = sym cpu_hatch_bootarg,
);

unsafe extern "C" {
    /// `sigcode[]`: the signal trampoline, copied into every process (`exec_sigcode_map`).
    static sigcode: [u8; 0];
    /// `sigcodecall[]`: the trampoline's `svc` instruction.
    static sigcodecall: [u8; 0];
    /// `sigcoderet[]`: the instruction after the trampoline's `sigreturn` system call (and
    /// the speculation barrier `svc_handler` skips).
    static sigcoderet: [u8; 0];
    /// `esigcode[]`: the end of the trampoline.
    static esigcode: [u8; 0];
    /// `sigfill[]`: the trap instruction the rest of the trampoline's page is filled with.
    static sigfill: [u8; 0];
    /// `sigfillsiz`: the size of `sigfill`.
    static sigfillsiz: i32;
}

/// `sigcode` .. `esigcode`: the signal trampoline's bytes.
pub fn sigcode_bytes() -> &'static [u8] {
    let start = ptr::addr_of!(sigcode).cast::<u8>();
    let end = ptr::addr_of!(esigcode).cast::<u8>();
    // SAFETY: `sigcode` and `esigcode` bracket the trampoline in `.text` (`locore.S`),
    // never written and alive for the kernel's lifetime.
    unsafe { core::slice::from_raw_parts(start, end as usize - start as usize) }
}

/// `sigcoderet - sigcode`.
pub fn sigcoderet_offset() -> usize {
    ptr::addr_of!(sigcoderet) as usize - ptr::addr_of!(sigcode) as usize
}

/// `sigcodecall - sigcode`: the `svc` instruction of the trampoline.
pub fn sigcodecall_offset() -> usize {
    ptr::addr_of!(sigcodecall) as usize - ptr::addr_of!(sigcode) as usize
}

/// `sigfill` .. `sigfill + sigfillsiz`.
pub fn sigfill_bytes() -> &'static [u8] {
    // SAFETY: `sigfillsiz` is a word in `.data` that the assembler initialised and nothing
    // writes.
    let len = unsafe { ptr::addr_of!(sigfillsiz).read() } as usize;
    // SAFETY: `sigfill` is followed by `sigfillsiz` bytes of instructions in `.text`.
    unsafe { core::slice::from_raw_parts(ptr::addr_of!(sigfill).cast::<u8>(), len) }
}

/// Where `cpu_hatch_secondary` goes once the MMU is on and the processor runs on its
/// `ci_el1_stkend` stack: the processor's entry under Limine, `cpu_hatch_entry`, with `ci`
/// its `cpu_info` (see the module's deviations).
///
/// # Safety
///
/// Only `cpu_hatch_secondary` calls it, once per application processor that
/// `machdep.rs`'s boot(8) `BootMp` started with `ci` as its context.
unsafe extern "C" fn cpu_hatch_bootarg(ci: *const CpuInfo) -> ! {
    // SAFETY: `ci` is what the boot processor passed to `BootMp::start` for this
    // processor (`cpu_start_secondary`), as `cpu_hatch_entry` requires.
    unsafe { cpu_hatch_entry(ci as usize) }
}
/* </CODE> */

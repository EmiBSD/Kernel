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
//! N7.2c c1: `drop_to_el1` with `hyp_vectors`, `start_mmu` with the `mair`/`tcr`/`sctlr`
//! words, and the `MULTIPROCESSOR` entry of the application processors,
//! `cpu_hatch_secondary` (and the spin tables' `cpu_hatch_secondary_spin` with
//! `cpu_hatch_ci`, which LZ had not ported), are `hal`'s (`sys/hal/arch/arm64/start.S`,
//! `start.rs`), which `locore0.S` calls; `switch_mmu_kernel` (dead since `hal`'s
//! `hal_switch_mmu_kernel`, N3.1) is gone. `HIBERNATE`'s `cpu_park` and `SUSPEND`'s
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

use core::arch::global_asm;
use core::mem::offset_of;
use core::ptr;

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
/* </CODE> */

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
//! keeps OpenBSD's licence block and layout; `{NAME}` placeholders are what `assym.h` and
//! `<machine/param.h>` provide in C).
//!
//! Upstream: sys/arch/arm64/arm64/locore.S @ 3ce1f3f79392
//!
//! Status: `wip`. The signal trampoline (`sigcode`, `sigfill`) is `hal`'s since N8.9b
//! (`sys/hal/arch/arm64/sigcode.S`, `hal::cpu::sig`). M14 (track A3, boot(8)'s entry,
//! `locore0.rs`) brings the boot half:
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
//! - No `RETGUARD_SETUP`/`RETGUARD_CHECK` (no retguard).
//! - The page tables: two more than the C's five, `pagetable_l0_ttbr1` (four levels) and
//!   `pagetable_l1_direct` (the direct map), `locore0.rs`. `esym` is aligned (`global_asm!`
//!   shares `.data` with the Rust objects).

use core::arch::global_asm;

use crate::arch::arm64::include::param::PAGE_SIZE;

/// `initstack`'s size: 64 KiB, as Limine's boot stack (`USPACE` in C; `locore0.rs`).
const INITSTACK_SIZE: usize = 64 * 1024;

global_asm!(
    include_str!("locore.S"),
    PAGE_SIZE = const PAGE_SIZE,
    INITSTACK_SIZE = const INITSTACK_SIZE,
);
/* </CODE> */

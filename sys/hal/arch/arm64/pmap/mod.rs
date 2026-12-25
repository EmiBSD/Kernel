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
//! arm64's pmap behind `hal::vm::pmap` (N3.1 commit 5): `backend` (the `PmapBackend`
//! implementation: pmaps, pte descriptors, pv lists, the mapping functions, the bootstrap),
//! `vp` (the vp tables through the direct map: the frame view, the walks, the descriptor links),
//! `asid` (the ASID pairs, generations and rollover), `cpufunc` (the TLB, cache and
//! translation-register instructions) and `layout` (the header's constants and the
//! arithmetic that needs no machine, pure, also compiled for the host tests). N3.1 commit 7's
//! `window`, the ABI module's executable window beside the image, went with the module at the
//! N5 close (decision 47).
//!
//! What arm64's own code (`bsd`'s `sys/arch/arm64/`, until it moves with its owners) names by
//! path: [`VMMAP_SIZE`] (`bus_space`'s device window, whose cursor only the kernel map's token
//! hands out since N7.0); the cache modes and the
//! vp geometry of [`layout`] (`bus_space`, `bus_dma`, `smmu`); [`init_lower_half`] (the boot
//! glue's `pmap_init`, after the pools); [`stolen_bounds`] (`pmap_steal_memory`'s
//! out-parameters); [`kernel_pt0pa`] (`cpu_init` and the secondary processors' start);
//! [`switch_mmu_kernel_table`] (the secondary processors' start, onto the kernel's tables);
//! [`postinit`] (`cpu_startup`'s `pmap_postinit`: the trampoline's tables, N4.8d);
//! [`asid_width`] (the probe's answer, never printed at boot).

mod asid;
pub(crate) mod backend;
pub(crate) mod cpufunc;
pub mod layout;
mod vp;

pub use asid::asid_width;
pub(crate) use asid::is_curpm;
pub use backend::postinit;
pub(crate) use backend::{Backend, PmapMd, pauth_claim, setpauthkeys_current};
// `VMMAP`, the device window's cursor, is the backend's alone since N7.0: only the kernel map's
// token hands its space out (`hal::vm::pmap::KernelMapper::device_va`).
pub use backend::{
    VMMAP_SIZE, init_lower_half, kernel_pt0pa, stolen_bounds, switch_mmu_kernel_table,
};
pub(crate) use vp::PvHead;
/* </CODE> */

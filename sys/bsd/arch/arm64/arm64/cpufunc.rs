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
 * Copyright (c) 2014 Robin Randhawa
 * Copyright (c) 2015 The FreeBSD Foundation
 * All rights reserved.
 *
 * Portions of this software were developed by Andrew Turner
 * under sponsorship from the FreeBSD Foundation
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
 */
/* </LICENSES> */

/* <CODE> */
//! arm64 TLB and cache maintenance: `arch/arm64/arm64/cpufunc_asm.S`.
//!
//! Upstream: sys/arch/arm64/arm64/cpufunc_asm.S @ 3ce1f3f79392
//!
//! Status: `wip`. Milestone M3 ports the TLB invalidations (`cpu_tlb_flush`,
//! `cpu_tlb_flush_asid`, `cpu_tlb_flush_all_asid`, `cpu_tlb_flush_asid_all`) and `cpu_setttb`.
//! M6 adds `cpu_icache_sync_range`, which reads the line sizes from `CTR_EL0` itself (the
//! C takes them from `cpu.c`'s probe). M7b adds `cpu_dcache_wb_range`,
//! `cpu_dcache_wbinv_range` and `cpu_dcache_inv_range` for `bus_dma`, which read
//! `dcache_line_size` from `CTR_EL0` the same way. M16f adds `cpu_idcache_wbinv_range`, for
//! `pmap_kenter_cache`'s non-cacheable mappings of managed pages (agintc's LPI and ITS
//! tables), with `idcache_line_size` from `CTR_EL0` too.
//!
//! N4.8b: `cpu_wfi`, the four TLB flushes and the cache operations that discard nothing
//! (`cpu_dcache_wb_range`, `cpu_dcache_wbinv_range`, `cpu_icache_sync_range`,
//! `cpu_idcache_wbinv_range`) are `hal`'s (`hal::arch::arm64::cpufunc`, over the pmap's own
//! copies), re-exported here. N7.2c c1: `support.S`'s two firmware calls (the secondary
//! start's `CPU_ON`) are gone into `hal`'s SMCCC trap, which `hal::cpu::start` uses with its
//! own entry and record. N7.11c: `cpu_dcache_inv_range` went with `bsd`'s `bus_dma` (the
//! kernel's tag cleans and invalidates at POSTREAD, `hal`'s `cpu_dcache_wbinv_range`), and
//! `cpu_setttb`, which nothing called (`hal`'s pmap switches the tables itself), with it;
//! this module is the re-exports alone.
//!
//! ## Deviations
//! - Each routine is an `asm!` block instead of a `.S` entry: they are a few instructions each
//!   and have no stack frame; the `RETGUARD` prologue has no meaning in Rust.
//! - The `CPTAG_REPEAT_TLBI` code patch (an erratum workaround that repeats the `tlbi` at
//!   run time on affected cores) is `hal`'s flag: the four flushes re-exported here are the
//!   pmap's (`hal::arch::arm64::pmap::cpufunc`, N7.2c c0), no text is patched.

pub use hal::arch::arm64::cpufunc::{
    cpu_dcache_wb_range, cpu_dcache_wbinv_range, cpu_icache_sync_range, cpu_idcache_wbinv_range,
    cpu_tlb_flush, cpu_tlb_flush_all_asid, cpu_tlb_flush_asid, cpu_tlb_flush_asid_all, cpu_wfi,
};
/* </CODE> */

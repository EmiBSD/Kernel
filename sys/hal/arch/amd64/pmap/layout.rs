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
 * Copyright (c) 1997 Charles D. Cranor and Washington University.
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
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * Copyright (c) 2001 Wasabi Systems, Inc.
 * All rights reserved.
 *
 * Written by Frank van der Linden for Wasabi Systems, Inc.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgement:
 *      This product includes software developed for the NetBSD Project by
 *      Wasabi Systems, Inc.
 * 4. The name of Wasabi Systems, Inc. may not be used to endorse
 *    or promote products derived from this software without specific prior
 *    written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY WASABI SYSTEMS, INC. ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL WASABI SYSTEMS, INC
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * Copyright (c) 1997 Charles D. Cranor and Washington University.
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
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * Copyright 2001 (c) Wasabi Systems, Inc.
 * All rights reserved.
 *
 * Written by Frank van der Linden for Wasabi Systems, Inc.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgement:
 *      This product includes software developed for the NetBSD Project by
 *      Wasabi Systems, Inc.
 * 4. The name of Wasabi Systems, Inc. may not be used to endorse
 *    or promote products derived from this software without specific prior
 *    written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY WASABI SYSTEMS, INC. ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL WASABI SYSTEMS, INC
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! amd64 `<machine/pmap.h>`'s layout: the PML4 slots, the page-table geometry, the recursive
//! mapping's addresses, the PTE bits the pmap adds and the composition of a leaf.
//!
//! Upstream: sys/arch/amd64/include/pmap.h @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/amd64/pmap.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/include/pmap.rs@3c62ede68802
//! LZ: sys/arch/amd64/amd64/pmap.rs@3c62ede68802
//!
//! Pure constants and `const fn`s, so the host tests compile this file by `#[path]`
//! (`sys/hal/arch/host/mod.rs`, D15): its two neighbours are reached as
//! `super::super::include`, the same path on the machine and on the host.
//!
//! ## Deviations
//! - `pm_pdir_intel` (the Meltdown PML4), PCID and the nested (EPT, RVI) pmaps are not
//!   configured: their constants are here, as the header's, and nothing uses them.
//!
//! ## Redesign
//! - LZ's `include/pmap.rs` holds this layout with `struct pmap`, `struct pv_entry`,
//!   `struct vm_page_md` and the inline frontends; those are `hal::vm::pmap`'s and the backend's
//!   (`backend.rs`) now, and this file keeps the layout alone.
//! - `kvtopte` (a pointer through the recursive mapping) and `ptp_va2o` (the offset of a PTP
//!   in `pm_obj`) are gone: the backend walks the tables through the direct map and the walk
//!   is the PTPs' index. The recursive slot stays installed (`locore0.S`'s protocol) and its
//!   addresses (`PTE_BASE`, `L2_BASE`, ...) stay, for the TLB entries they name.
//! - What the early mapping enters is a function of the screen's address and length
//!   ([`early_pages`]), and the slots that every address space has are a constant
//!   ([`KERNEL_SLOTS`]), so that the host tests ask them (N10.6.2).
//! - `protection_codes[]`, which `pmap_bootstrap` filled once, is [`protection_code`], a
//!   `const fn` of the protection and the machine's `pg_nx`/`pg_xo`; `pl_pi` (the index inside
//!   one table, the C's `pl1_pi`..`pl4_pi` by level) comes from the C file.

use core::ops::Range;

use super::super::include::pte::{
    L1_FRAME, L1_MASK, L1_SHIFT, L2_FRAME, L2_MASK, L2_SHIFT, L3_FRAME, L3_MASK, L3_SHIFT,
    L4_FRAME, L4_MASK, L4_SHIFT, NBPD_L1, NBPD_L2, NBPD_L3, NBPD_L4, PAGE_MASK_L2, PG_AVAIL1,
    PG_AVAIL2, PG_RO, PG_RW, PG_V, PdEntry,
};
use super::super::include::vmparam::{VM_MAX_KERNEL_ADDRESS, VM_MIN_KERNEL_ADDRESS};
use crate::vm::pmap::{PG_PMAP2, PMAP_MD0, PMAP_MD1, VmProt};
use sysdefs::base::param::{PAGE_MASK, PAGE_SIZE};

/// `VA_SIGN_MASK`: the sign-extension bits of a canonical address.
pub const VA_SIGN_MASK: usize = 0xffff_0000_0000_0000;

/// `VA_SIGN_NEG(va)`: sign-extends a kernel virtual address.
pub const fn va_sign_neg(va: usize) -> usize {
    va | VA_SIGN_MASK
}

/// `VA_SIGN_POS(va)`: strips the sign extension.
pub const fn va_sign_pos(va: usize) -> usize {
    va & !VA_SIGN_MASK
}

/// `L4_SLOT_PTE`: the PML4 slot of the recursive mapping.
pub const L4_SLOT_PTE: usize = 255;
/// `L4_SLOT_KERN`: the first PML4 slot of kernel virtual space.
pub const L4_SLOT_KERN: usize = 256;
/// `L4_SLOT_KERNBASE`: the PML4 slot of the kernel image.
pub const L4_SLOT_KERNBASE: usize = 511;

/// `DIRECT_MAP_PML4_SLOTS`: PML4 slots the direct map takes.
pub const DIRECT_MAP_PML4_SLOTS: usize = 4;
/// `DIRECT_MAP_START_CHOICES`: how many PML4 slots the direct map may start at.
pub const DIRECT_MAP_START_CHOICES: usize = 32;
/// `DIRECT_MAP_START_MASK`.
pub const DIRECT_MAP_START_MASK: usize = DIRECT_MAP_START_CHOICES - 1;
/// `DIRECT_MAP_RESERVED_PML4_SLOTS`.
pub const DIRECT_MAP_RESERVED_PML4_SLOTS: usize =
    DIRECT_MAP_PML4_SLOTS + DIRECT_MAP_START_CHOICES - 1;
/// `DIRECT_MAP_SIZE`: bytes the direct map covers.
pub const DIRECT_MAP_SIZE: usize = DIRECT_MAP_PML4_SLOTS * NBPD_L4;
/// `L4_SLOT_DIRECT`: the lowest PML4 slot of the direct map.
pub const L4_SLOT_DIRECT: usize = L4_SLOT_KERNBASE - DIRECT_MAP_RESERVED_PML4_SLOTS;
/// `L4_SLOT_EARLY`: the PML4 slot of the early mapping.
pub const L4_SLOT_EARLY: usize = L4_SLOT_DIRECT - 1;

/// The PML4 slots that are the same in every address space: the kernel's half, which each new pmap
/// copies from the kernel's (`pmap_pdp_ctor`). The early mapping's slot is one of them: the
/// firmware's screen is mapped there for good, and whoever's system call prints, prints on it.
pub const KERNEL_SLOTS: Range<usize> = PDIR_SLOT_PTE + 1..NTOPLEVEL_PDES;

/// `PDIR_SLOT_KERN`.
pub const PDIR_SLOT_KERN: usize = L4_SLOT_KERN;
/// `PDIR_SLOT_PTE`.
pub const PDIR_SLOT_PTE: usize = L4_SLOT_PTE;
/// `PDIR_SLOT_DIRECT`.
pub const PDIR_SLOT_DIRECT: usize = L4_SLOT_DIRECT;
/// `PDIR_SLOT_EARLY`.
pub const PDIR_SLOT_EARLY: usize = L4_SLOT_EARLY;

// The virtual addresses of the page tables and the page directory through the recursive
// mapping in slot L4_SLOT_PTE: PTE_BASE is the level-1 table of every address, L2_BASE the
// level-2 tables, and so on up to the PML4 itself at L4_BASE. Nothing reads through them; the
// TLB shootdown of a freed table names its page there, as the C does.

/// `PTE_BASE`: where every level-1 table is visible.
pub const PTE_BASE: usize = L4_SLOT_PTE * NBPD_L4;
/// `L1_BASE`.
pub const L1_BASE: usize = PTE_BASE;
/// `L2_BASE`: the level-2 tables.
pub const L2_BASE: usize = L1_BASE + L4_SLOT_PTE * NBPD_L3;
/// `L3_BASE`: the level-3 tables.
pub const L3_BASE: usize = L2_BASE + L4_SLOT_PTE * NBPD_L2;
/// `L4_BASE`: the PML4.
pub const L4_BASE: usize = L3_BASE + L4_SLOT_PTE * NBPD_L1;
/// `PDP_PDE`: the recursive entry itself.
pub const PDP_PDE: usize = L4_BASE + L4_SLOT_PTE * size_of::<PdEntry>();
/// `PDP_BASE`.
pub const PDP_BASE: usize = L4_BASE;

/// `pl1_pi(VA)`: the index inside the level-1 table.
pub const fn pl1_pi(va: usize) -> usize {
    (va_sign_pos(va) & L1_MASK) >> L1_SHIFT
}

/// `pl2_pi(VA)`.
pub const fn pl2_pi(va: usize) -> usize {
    (va_sign_pos(va) & L2_MASK) >> L2_SHIFT
}

/// `pl3_pi(VA)`.
pub const fn pl3_pi(va: usize) -> usize {
    (va_sign_pos(va) & L3_MASK) >> L3_SHIFT
}

/// `pl4_pi(VA)`.
pub const fn pl4_pi(va: usize) -> usize {
    (va_sign_pos(va) & L4_MASK) >> L4_SHIFT
}

/// `pl1_i(VA)`: the index of `va`'s level-1 entry counted from `PTE_BASE`.
pub const fn pl1_i(va: usize) -> usize {
    (va_sign_pos(va) & L1_FRAME) >> L1_SHIFT
}

/// `pl2_i(VA)`.
pub const fn pl2_i(va: usize) -> usize {
    (va_sign_pos(va) & L2_FRAME) >> L2_SHIFT
}

/// `pl3_i(VA)`.
pub const fn pl3_i(va: usize) -> usize {
    (va_sign_pos(va) & L3_FRAME) >> L3_SHIFT
}

/// `pl4_i(VA)`.
pub const fn pl4_i(va: usize) -> usize {
    (va_sign_pos(va) & L4_FRAME) >> L4_SHIFT
}

/// `PTP_MASK_INITIALIZER`: `ptp_masks[]`.
pub const PTP_MASKS: [usize; PTP_LEVELS] = [L1_FRAME, L2_FRAME, L3_FRAME, L4_FRAME];
/// `PTP_SHIFT_INITIALIZER`: `ptp_shifts[]`.
pub const PTP_SHIFTS: [u32; PTP_LEVELS] = [L1_SHIFT, L2_SHIFT, L3_SHIFT, L4_SHIFT];
/// `NKPTP_INITIALIZER`: `nkptp[]` at boot.
pub const NKPTP_INITIALIZER: [usize; PTP_LEVELS] = [
    NKL1_START_ENTRIES,
    NKL2_START_ENTRIES,
    NKL3_START_ENTRIES,
    NKL4_START_ENTRIES,
];
/// `NKPTPMAX_INITIALIZER`: `nkptpmax[]`.
pub const NKPTPMAX_INITIALIZER: [usize; PTP_LEVELS] = [
    NKL1_MAX_ENTRIES,
    NKL2_MAX_ENTRIES,
    NKL3_MAX_ENTRIES,
    NKL4_MAX_ENTRIES,
];
/// `NBPD_INITIALIZER`: `nbpd[]`.
pub const NBPD_INITIALIZER: [usize; PTP_LEVELS] = [NBPD_L1, NBPD_L2, NBPD_L3, NBPD_L4];
/// `PDES_INITIALIZER`: `normal_pdes[]`, the level 2, 3 and 4 tables through the recursive map.
pub const PDES_INITIALIZER: [usize; PTP_LEVELS - 1] = [L2_BASE, L3_BASE, L4_BASE];

/// `pl_i(va, lvl)`: the index of `va`'s level-`lvl` entry counted from that level's base.
pub const fn pl_i(va: usize, lvl: usize) -> usize {
    (va_sign_pos(va) & PTP_MASKS[lvl - 1]) >> PTP_SHIFTS[lvl - 1]
}

/// `pl<lvl>_pi(va)`: the index of `va`'s entry within one level-`lvl` table (`pl_i` counts
/// across the whole level).
pub const fn pl_pi(va: usize, lvl: usize) -> usize {
    pl_i(va, lvl) & (NTOPLEVEL_PDES - 1)
}

// NK*_MAX_ENTRIES: the maximum number of PTPs per level the kernel may use. NK*_KIMG_ENTRIES
// and ND*_ENTRIES: how many the kernel image and the direct map take at boot. NK*_START_ENTRIES:
// how many are there to begin with.

/// `NKL4_MAX_ENTRIES`.
pub const NKL4_MAX_ENTRIES: usize = 1;
/// `NKL3_MAX_ENTRIES`.
pub const NKL3_MAX_ENTRIES: usize = NKL4_MAX_ENTRIES * 512;
/// `NKL2_MAX_ENTRIES`.
pub const NKL2_MAX_ENTRIES: usize = NKL3_MAX_ENTRIES * 512;
/// `NKL1_MAX_ENTRIES`.
pub const NKL1_MAX_ENTRIES: usize = NKL2_MAX_ENTRIES * 512;

/// `NKL4_KIMG_ENTRIES`.
pub const NKL4_KIMG_ENTRIES: usize = 1;
/// `NKL3_KIMG_ENTRIES`.
pub const NKL3_KIMG_ENTRIES: usize = 1;
/// `NKL2_KIMG_ENTRIES`.
pub const NKL2_KIMG_ENTRIES: usize = 64;

/// `NDML4_ENTRIES`.
pub const NDML4_ENTRIES: usize = 1;
/// `NDML3_ENTRIES`.
pub const NDML3_ENTRIES: usize = 1;
/// `NDML2_ENTRIES`: 4GB.
pub const NDML2_ENTRIES: usize = 4;

/// `NKL4_START_ENTRIES`.
pub const NKL4_START_ENTRIES: usize = 0;
/// `NKL3_START_ENTRIES`.
pub const NKL3_START_ENTRIES: usize = 0;
/// `NKL2_START_ENTRIES`.
pub const NKL2_START_ENTRIES: usize = 0;
/// `NKL1_START_ENTRIES`: XXX.
pub const NKL1_START_ENTRIES: usize = 0;

/// `NTOPLEVEL_PDES`: entries in the top-level table.
pub const NTOPLEVEL_PDES: usize = PAGE_SIZE / size_of::<PdEntry>();
/// `NPDPG`: entries in a page of page-table entries.
pub const NPDPG: usize = PAGE_SIZE / size_of::<PdEntry>();

/// `PTP_LEVELS`: how many levels of page tables.
pub const PTP_LEVELS: usize = 4;

/// `PG_W`: "wired" mapping.
pub const PG_W: u64 = PG_AVAIL1;
/// `PG_PVLIST`: mapping has entry on pvlist.
pub const PG_PVLIST: u64 = PG_AVAIL2;

/// `PCID_KERN`: for `pmap_kernel()`.
pub const PCID_KERN: u64 = 0;
/// `PCID_PROC`: non-`pmap_kernel()`, U+K.
pub const PCID_PROC: u64 = 1;
/// `PCID_PROC_INTEL`: non-`pmap_kernel()`, U-K (meltdown).
pub const PCID_PROC_INTEL: u64 = 2;
/// `PCID_TEMP`: temp mapping of another non-`pmap_kernel()`.
pub const PCID_TEMP: u64 = 3;
/// `PCID_EFI`: EFI runtime services.
pub const PCID_EFI: u64 = 4;

/// `NPTECL`: number of PTEs per cache line.
pub const NPTECL: usize = 8;

/// `PMAP_TYPE_NORMAL`: a plain pmap.
pub const PMAP_TYPE_NORMAL: i32 = 1;
/// `PMAP_TYPE_EPT`: an Intel nested pmap (vmm).
pub const PMAP_TYPE_EPT: i32 = 2;
/// `PMAP_TYPE_RVI`: an AMD nested pmap (vmm).
pub const PMAP_TYPE_RVI: i32 = 3;

/// `PMAP_EFI`: an EFI runtime mapping.
pub const PMAP_EFI: i32 = PMAP_MD0;
/// `PMAP_NOCRYPT`: no memory encryption.
pub const PMAP_NOCRYPT: i32 = PMAP_MD1;

/// `PMAP_PA_MASK`: to remove the flags.
pub const PMAP_PA_MASK: usize = !PAGE_MASK;
/// `PMAP_NOCACHE`: set the non-cacheable bit.
pub const PMAP_NOCACHE: i32 = 0x1;
/// `PMAP_WC`: set page write combining.
pub const PMAP_WC: i32 = 0x2;

/// `PG_PMAP_WC`: the page is mapped write-combining (`PG_PMAP_MOD` and `PG_PMAP_REF` are
/// `hal::vm::pmap`'s, the same on every machine).
pub const PG_PMAP_WC: u32 = PG_PMAP2;

/// `pmap_valid_entry(E)`: is PDE or PTE valid?
pub const fn pmap_valid_entry(e: PdEntry) -> bool {
    e & PG_V != 0
}

/// `protection_codes[prot & 7]`: the PTE protection bits of a combination of `PROT_READ`
/// (1), `PROT_WRITE` (2) and `PROT_EXEC` (4), as `pmap_bootstrap` fills the C's table:
/// non-executable (`pg_nx`) unless `PROT_EXEC`, writable when `PROT_WRITE`, execute-only
/// (`pg_xo`, the PKU key) for `PROT_EXEC` alone.
pub const fn protection_code(prot: VmProt, pg_nx: u64, pg_xo: u64) -> u64 {
    match prot & 7 {
        0 => pg_nx,             // ---
        1 => PG_RO | pg_nx,     // -r-
        2 | 3 => PG_RW | pg_nx, // w--, wr-
        4 => pg_xo,             // --x
        5 => PG_RO,             // -rx
        _ => PG_RW,             // w-x, wrx
    }
}

/// The level-2 tables of the early mapping, each a gigabyte of 2 MB pages (`early_pte_pages` has
/// two).
pub const EARLY_L2_TABLES: usize = 2;

/// What the early mapping enters for a range of physical memory ([`early_pages`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EarlyPages {
    /// The first 2 MB page's physical address.
    pub first: usize,
    /// How many 2 MB pages, one at least.
    pub pages: usize,
    /// Where the range starts in the first page.
    pub off: usize,
}

/// The 2 MB pages that hold `[pa, pa + len)`, each within what an entry can name (`limit`): `None`
/// for an empty range, one that wraps or goes past `limit`, and one that its
/// [`EARLY_L2_TABLES`] have no room for.
///
/// The first and the last page may hold more than the range: what is beside a screen in its 2 MB
/// (the rest of its PCI BAR, as a rule). It is mapped too, as the C maps 2 GB from the first page
/// on, and nothing reaches it, since the mapping's value ends where the range does.
pub const fn early_pages(pa: usize, len: usize, limit: usize) -> Option<EarlyPages> {
    let off = pa & PAGE_MASK_L2;
    let first = pa - off;
    if len == 0 {
        return None;
    }
    let Some(span) = off.checked_add(len) else {
        return None;
    };
    let pages = span.div_ceil(NBPD_L2);
    if pages > EARLY_L2_TABLES * NPDPG {
        return None;
    }
    match first.checked_add(pages * NBPD_L2) {
        Some(end) if end <= limit => Some(EarlyPages { first, pages, off }),
        _ => None,
    }
}

/// Whether `a` and `b` have an address in common; an empty range has none.
pub const fn overlap(a: &Range<usize>, b: &Range<usize>) -> bool {
    let start = if a.start > b.start { a.start } else { b.start };
    let end = if a.end < b.end { a.end } else { b.end };
    start < end
}

/// How many gigabytes the direct map has for memory that ends at `end` (`pmap_bootstrap`'s
/// `ndmpdp`, over all its slots): whole ones, never fewer than `start.S` maps nor more than
/// [`DIRECT_MAP_SIZE`].
pub const fn direct_map_gigabytes(end: usize) -> usize {
    let gigs = end.div_ceil(NBPD_L3);
    if gigs < NDML2_ENTRIES {
        NDML2_ENTRIES
    } else if gigs > DIRECT_MAP_PML4_SLOTS * NPDPG {
        DIRECT_MAP_PML4_SLOTS * NPDPG
    } else {
        gigs
    }
}

/// The page-table pages a direct map of `gigs` gigabytes has beside `start.S`'s: a level-2 one
/// for each gigabyte past its four, a level-3 one for each slot past its first.
pub const fn direct_map_tables(gigs: usize) -> usize {
    gigs - NDML2_ENTRIES + gigs.div_ceil(NPDPG) - NDML3_ENTRIES
}

// The managed kernel window is one PML4 slot, `L4_SLOT_KERN`: `NKL4_MAX_ENTRIES` is 1.
const _: () = assert!(VM_MAX_KERNEL_ADDRESS - VM_MIN_KERNEL_ADDRESS == NBPD_L4);
const _: () = assert!(pl_i(VM_MIN_KERNEL_ADDRESS, PTP_LEVELS) == L4_SLOT_KERN);
// The early mapping's slot is the kernel's in every address space, and nobody else's.
const _: () = assert!(KERNEL_SLOTS.start <= L4_SLOT_EARLY && L4_SLOT_EARLY < KERNEL_SLOTS.end);
const _: () = assert!(L4_SLOT_KERN + NKL4_MAX_ENTRIES <= L4_SLOT_EARLY);
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::super::super::include::pte::PG_NX;
    use super::*;

    #[test]
    fn slot_layout() {
        assert_eq!(L4_SLOT_DIRECT, 511 - 35);
        assert_eq!(L4_SLOT_EARLY, L4_SLOT_DIRECT - 1);
        assert_eq!(DIRECT_MAP_SIZE, 4 << 39);
        assert_eq!(NTOPLEVEL_PDES, 512);
        assert!(DIRECT_MAP_START_CHOICES & DIRECT_MAP_START_MASK == 0);
    }

    #[test]
    fn recursive_mapping_indices() {
        // The PML4 maps itself in slot 255: its own address is L4_BASE + 255 * 8.
        assert_eq!(PTE_BASE, 0x0000_7f80_0000_0000);
        assert_eq!(
            L4_BASE,
            PTE_BASE + 255 * NBPD_L3 + 255 * NBPD_L2 + 255 * NBPD_L1
        );
        assert_eq!(PDP_PDE, L4_BASE + 255 * 8);
        let va = 0xffff_8000_0040_1000;
        assert_eq!(pl4_pi(va), 256);
        assert_eq!(pl3_pi(va), 0);
        assert_eq!(pl2_pi(va), 2);
        assert_eq!(pl1_pi(va), 1);
        assert_eq!(pl1_i(va), (256 << 27) | (2 << 9) | 1);
        assert_eq!(pl_i(va, 4), pl4_i(va));
        assert_eq!(pl4_i(va), 256);
        for lvl in 1..=PTP_LEVELS {
            assert!(pl_pi(va, lvl) < NTOPLEVEL_PDES);
        }
        assert_eq!(pl_pi(va, 1), pl1_pi(va));
        assert_eq!(pl_pi(va, 2), pl2_pi(va));
        assert_eq!(pl_pi(va, 4), pl4_pi(va));
    }

    const MB2: usize = NBPD_L2;
    const LIMIT: usize = 1 << 52;

    #[test]
    fn a_screen_s_pages_are_the_2_mb_ones_that_hold_it() {
        let row = |pa, len| {
            early_pages(pa, len, LIMIT).map(|p| {
                // Every byte of the range is in the pages, at `off` from their start.
                assert_eq!(p.first + p.off, pa);
                assert!(p.first % MB2 == 0 && p.off < MB2);
                assert!(p.off + len <= p.pages * MB2);
                // And no page is without one.
                assert!(p.off + len > (p.pages - 1) * MB2);
                (p.first, p.pages, p.off)
            })
        };
        // QEMU's standard VGA under OVMF: 1280x800 at 32 bits, 4,096,000 bytes, so that the second
        // page is not full.
        assert_eq!(row(0x8000_0000, 4_096_000), Some((0x8000_0000, 2, 0)));
        // Above 4 GB, as a 64-bit BAR may be.
        let high = 0x60_0000_0000;
        assert_eq!(row(high, 3840 * 2160 * 4), Some((high, 16, 0)));
        // Across a 1 GB line: the pages go on, whatever gigabyte each is in.
        let line = 0x40_4000_0000;
        assert_eq!(
            row(line - MB2, 3 * MB2),
            Some((line - MB2, 3, 0)),
            "over the line"
        );
        // Not at a 2 MB line, and a length that is no multiple of it.
        assert_eq!(row(0xe010_0000, MB2), Some((0xe000_0000, 2, 0x10_0000)));
        assert_eq!(row(0xe010_0000, 1), Some((0xe000_0000, 1, 0x10_0000)));
        assert_eq!(row(0xe01f_ffff, 2), Some((0xe000_0000, 2, 0x1f_ffff)));
    }

    #[test]
    fn a_screen_that_does_not_fit_is_refused() {
        let all = EARLY_L2_TABLES * NBPD_L3;
        assert_eq!(
            early_pages(0, all, LIMIT).map(|p| p.pages),
            Some(EARLY_L2_TABLES * NPDPG)
        );
        for (pa, len) in [
            (0xe000_0000, 0),
            (0, all + 1),
            (1, all),
            (usize::MAX - 1, 2),
            (MB2, usize::MAX),
            (LIMIT, 1),
            (LIMIT - MB2, MB2 + 1),
        ] {
            assert_eq!(early_pages(pa, len, LIMIT), None, "{pa:#x} {len:#x}");
        }
        assert!(early_pages(LIMIT - MB2, MB2, LIMIT).is_some());
    }

    #[test]
    fn every_address_space_has_the_kernel_s_slots() {
        for slot in [
            L4_SLOT_KERN,
            L4_SLOT_EARLY,
            L4_SLOT_DIRECT,
            L4_SLOT_DIRECT + DIRECT_MAP_RESERVED_PML4_SLOTS - 1,
            L4_SLOT_KERNBASE,
        ] {
            assert!(KERNEL_SLOTS.contains(&slot), "{slot}");
        }
        // Each pmap's own are the recursive one and what is below it.
        assert!(!KERNEL_SLOTS.contains(&L4_SLOT_PTE) && !KERNEL_SLOTS.contains(&0));
    }

    #[test]
    fn ranges_overlap_by_a_byte_or_not_at_all() {
        for (a, b, want) in [
            (0..4, 4..8, false),
            (0..5, 4..8, true),
            (5..6, 4..8, true),
            (4..8, 5..6, true),
            (7..9, 4..8, true),
            (8..9, 4..8, false),
            (5..5, 4..8, false),
            (4..8, 0..0, false),
        ] {
            assert_eq!(overlap(&a, &b), want, "{a:?} {b:?}");
            assert_eq!(overlap(&b, &a), want, "{b:?} {a:?}");
        }
    }

    #[test]
    fn protection_codes_are_the_c_table() {
        let codes: [u64; 8] = core::array::from_fn(|p| protection_code(p as VmProt, PG_NX, 0));
        assert_eq!(
            codes,
            [
                PG_NX,
                PG_RO | PG_NX,
                PG_RW | PG_NX,
                PG_RW | PG_NX,
                0,
                PG_RO,
                PG_RW,
                PG_RW
            ]
        );
        // Without NX the machine cannot refuse execution: no code carries the bit.
        assert!((0..8).all(|p| protection_code(p, 0, 0) & PG_NX == 0));
    }

    #[test]
    fn the_direct_map_has_every_gigabyte_with_memory() {
        const G: usize = 1 << 30;
        // (the memory's end, gigabytes mapped, new page-table pages)
        for (end, gigs, tables) in [
            (0, 4, 0),
            (256 << 20, 4, 0),
            (4 * G, 4, 0),
            // One byte into a gigabyte maps it.
            (4 * G + 1, 5, 1),
            (8 * G, 8, 4),
            // The first slot is full; the next needs its own level-3 page.
            (512 * G, 512, 508),
            // One page into a gigabyte maps it whole there too (OPENBSD_BUGS 1535).
            (512 * G + 4096, 513, 510),
            (513 * G, 513, 510),
            (DIRECT_MAP_SIZE, 2048, 2044 + 3),
            (usize::MAX, 2048, 2044 + 3),
        ] {
            assert_eq!(direct_map_gigabytes(end), gigs, "{end:#x}");
            assert_eq!(direct_map_tables(gigs), tables, "{end:#x}");
        }
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        let defs = crate::reftest::defines("sys/arch/amd64/include/pmap.h");
        let ours: &[(&str, i64)] = &[
            ("L4_SLOT_PTE", L4_SLOT_PTE as i64),
            ("L4_SLOT_KERN", L4_SLOT_KERN as i64),
            ("L4_SLOT_KERNBASE", L4_SLOT_KERNBASE as i64),
            ("DIRECT_MAP_PML4_SLOTS", DIRECT_MAP_PML4_SLOTS as i64),
            ("DIRECT_MAP_START_CHOICES", DIRECT_MAP_START_CHOICES as i64),
            ("NKL2_KIMG_ENTRIES", NKL2_KIMG_ENTRIES as i64),
            ("NDML2_ENTRIES", NDML2_ENTRIES as i64),
            ("PTP_LEVELS", PTP_LEVELS as i64),
            ("PCID_KERN", PCID_KERN as i64),
            ("PCID_PROC", PCID_PROC as i64),
            ("PCID_PROC_INTEL", PCID_PROC_INTEL as i64),
            ("PCID_TEMP", PCID_TEMP as i64),
            ("PCID_EFI", PCID_EFI as i64),
            ("NPTECL", NPTECL as i64),
            ("PMAP_TYPE_NORMAL", i64::from(PMAP_TYPE_NORMAL)),
            ("PMAP_TYPE_EPT", i64::from(PMAP_TYPE_EPT)),
            ("PMAP_TYPE_RVI", i64::from(PMAP_TYPE_RVI)),
            ("PMAP_NOCACHE", i64::from(PMAP_NOCACHE)),
            ("PMAP_WC", i64::from(PMAP_WC)),
        ];
        for (name, value) in ours {
            assert_eq!(crate::reftest::int(&defs, name), Some(*value), "{name}");
        }
    }
}
/* </TESTS> */

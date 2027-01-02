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
//! The firmware's screen before there is a pmap: [`map_early`] maps it for the console that a
//! machine without a serial line prints on from its first line.
//!
//! Upstream: sys/arch/amd64/amd64/pmap.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/pmap.rs@e8249449d905
//!
//! `start.S` has mapped the first 4 GB of the physical addresses, cached and read-only where the
//! kernel is; a screen may be above them, and wants another memory type. So it has a slot of the
//! top-level table to itself, `PDIR_SLOT_EARLY`, over three tables that are statics of this file.
//!
//! **Every address space has the slot.** The bootstrap adopts the table that it is written in, and
//! each new pmap copies the kernel's half of it, this slot too (`layout::KERNEL_SLOTS`, which a
//! constant assertion holds to contain it); every other processor starts on the kernel's own. So
//! whoever's system call prints finds the screen. The slot is written once, before all of them,
//! and never again.
//!
//! **What is never on the screen** is memory of the page system's or of the kernel's: the range is
//! refused when it touches the kernel's block, and [`not_the_screen`] stops the machine when a
//! page of it would be given out later, as free memory of boot(8)'s map or as a page table's. The
//! first page given out also closes [`map_early`], so that none can be before the screen is known.
//!
//! The entries are `PMAP_PG_WC`, UC-, as every mapping that asks for write combining: until the PAT
//! has it (N10.7.2), the writes are combined only where the firmware's MTRRs say so, and each is a
//! bus cycle of its own otherwise. The screen's driver maps it a second time when it attaches, with
//! the same type, and nothing is written through this mapping from then on. The two types may never
//! differ: N10.7.2 changes both or neither.
//!
//! ## Deviations
//! - The mapping stays. The C's is there until mainbus0 attaches, when `efifb_cnremap` maps the
//!   screen again and `pmap_clear_pml4_early` removes it.
//! - Only the 2 MB pages that hold the screen are mapped, not 2 GB from the first of them on, and
//!   never executable.
//! - The entries ask for write combining (UC-), as the driver's mapping does; the C's early ones name
//!   no memory type, so there the firmware's MTRRs alone give it.
//! - A page of the screen that boot(8)'s map calls free memory, or that would be a page table or
//!   another processor's start, stops the machine; the C looks at neither.
//!
//! ## Redesign
//! - LZ has no `pmap_set_pml4_early`: its efifb maps the screen through `bus_space`, after the
//!   bootstrap. Written here from the C.
//! - `pmap_set_pml4_early(pa)` gives an address; [`map_early`] gives the block as a value that
//!   ends where the screen does ([`Mmio`]), made from an [`EarlyMapping`], which only it can make.
//! - `early_pte_pages`, three pages that `init_x86_64` keeps after the kernel, are [`TABLES`].

use core::ops::Range;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use super::super::boot::started;
use super::super::include::param::{KERNBASE, KERNTEXTOFF};
use super::super::include::pte::{NBPD_L2, NBPD_L3, NBPD_L4, PG_PS, PG_RW, PG_V};
use super::layout::{
    EARLY_L2_TABLES, NDML2_ENTRIES, NPDPG, PDIR_SLOT_EARLY, PMAP_PA_MASK, early_pages, overlap,
    va_sign_neg,
};
use super::tables::{PMAP_PG_WC, entry, pg_crypt, pg_nx, set_direct_map};
use super::tlb::rcr3;
use crate::assert::hal_panic;
use crate::dev::mmio::{Mmio, Untyped};
use crate::vm::pmap::{PA_LIMIT, bootstrapped};
use sysdefs::base::errno::Errno;
use sysdefs::base::types::{Paddr, Vaddr};

/// A page table that is a static of the image.
#[repr(C, align(4096))]
struct Table([AtomicU64; NPDPG]);

impl Table {
    /// With no entry.
    const fn new() -> Self {
        Self([const { AtomicU64::new(0) }; NPDPG])
    }

    /// Its physical address: the image runs `KERNBASE` above where it is loaded.
    fn pa(&'static self) -> u64 {
        ptr::from_ref(self).addr().wrapping_sub(KERNBASE) as u64
    }
}

/// The three tables of the early mapping.
struct Tables {
    /// The slot's.
    l3: Table,
    /// Its first entries', a gigabyte each.
    l2: [Table; EARLY_L2_TABLES],
}

/// The screen's mapping, as [`map_early`] made it: only it can make one, and `hal::dev::mmio` makes
/// the block of it.
pub(crate) struct EarlyMapping {
    /// Where the first page is mapped.
    va: Vaddr,
    /// Where the screen starts in it.
    off: usize,
    /// The screen's bytes.
    len: usize,
    /// The mapping's, whole 2 MB pages.
    size: usize,
}

impl EarlyMapping {
    /// The first page's address, the screen's place in it, its length and the mapping's.
    pub(crate) fn parts(&self) -> (Vaddr, usize, usize, usize) {
        (self.va, self.off, self.len, self.size)
    }
}

/// `early_pte_pages`.
static TABLES: Tables = Tables {
    l3: Table::new(),
    l2: [const { Table::new() }; EARLY_L2_TABLES],
};

/// Whether [`map_early`] has mapped the screen: it does so once.
static MAPPED: AtomicBool = AtomicBool::new(false);

/// Whether memory has been given out ([`not_the_screen`]): no screen is mapped here any more.
static GIVEN_OUT: AtomicBool = AtomicBool::new(false);

/// The screen's physical addresses, `[start, end)`; empty without one.
static SCREEN: [AtomicUsize; 2] = [const { AtomicUsize::new(0) }; 2];

/// `pmap_set_pml4_early(pa)`: the `len` bytes of the firmware's screen at `pa` mapped for good,
/// read and write, never executable, before the pmap's bootstrap.
///
/// `EINVAL` for a range that [`early_pages`] refuses and for one that touches the kernel's block
/// (its image, its symbols, its first tables); `EBUSY` for a second call, once memory has been
/// given out, and after the bootstrap, when `map_device` maps any device.
///
/// That the range is a screen and not memory is the caller's word, which is the loader's, as for
/// every device (`sys/hal/mem/trust.rs`); what the word can be checked against comes later, and
/// [`not_the_screen`] does it.
pub fn map_early(pa: Paddr, len: usize) -> Result<Mmio<Untyped>, Errno> {
    let pa = pa.as_usize();
    let pages = early_pages(pa, len, PA_LIMIT).ok_or(Errno::EINVAL)?;
    let (base, after) = started().ok_or(Errno::EINVAL)?;
    if overlap(&(pa..pa + len), &(KERNTEXTOFF - KERNBASE..after)) {
        return Err(Errno::EINVAL);
    }
    if bootstrapped() || GIVEN_OUT.load(Ordering::Relaxed) || MAPPED.swap(true, Ordering::Relaxed) {
        return Err(Errno::EBUSY);
    }
    SCREEN[0].store(pa, Ordering::Relaxed);
    SCREEN[1].store(pa + len, Ordering::Relaxed);

    // Every level says read and write and no execution; the pages say the memory type.
    let table = PG_V | PG_RW | pg_nx() | pg_crypt();
    let page = table | PG_PS | PMAP_PG_WC;
    for i in 0..pages.pages {
        let to = (pages.first + i * NBPD_L2) as u64;
        TABLES.l2[i / NPDPG].0[i % NPDPG].store(to | page, Ordering::Relaxed);
    }
    for (e, l2) in TABLES.l3.0.iter().zip(&TABLES.l2) {
        e.store(l2.pa() | table, Ordering::Relaxed);
    }
    // The root is among the first tables, which `start` mapped with the first 4 GB.
    set_direct_map(base.as_usize(), NDML2_ENTRIES * NBPD_L3);
    let root = Paddr::new(rcr3() as usize & PMAP_PA_MASK);
    // Nothing was there, so no processor remembers anything of it.
    entry(root, PDIR_SLOT_EARLY).store(TABLES.l3.pa() | table, Ordering::Release);

    Ok(Mmio::early(&EarlyMapping {
        va: Vaddr::new(va_sign_neg(PDIR_SLOT_EARLY * NBPD_L4)),
        off: pages.off,
        len,
        size: pages.pages * NBPD_L2,
    }))
}

/// Stops the machine when physical `pages`, which are to be `what`, have a byte of the screen: the
/// loader has called the same addresses a screen and free memory, and whoever got them would share
/// them with what the kernel prints. From the first call on [`map_early`] refuses: a screen mapped
/// later would not have been compared with these pages.
pub(crate) fn not_the_screen(pages: &Range<usize>, what: &str) {
    GIVEN_OUT.store(true, Ordering::Relaxed);
    let [start, end] = &SCREEN;
    let screen = start.load(Ordering::Relaxed)..end.load(Ordering::Relaxed);
    if overlap(pages, &screen) {
        hal_panic(format_args!(
            "{what} at {:#x}-{:#x}: the firmware's screen is at {:#x}-{:#x}",
            pages.start, pages.end, screen.start, screen.end
        ));
    }
}
/* </CODE> */

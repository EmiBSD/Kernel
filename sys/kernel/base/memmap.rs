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
 * Copyright (c) 1996, 1997, 1998, 2000 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Charles M. Hannum and by Jason R. Thorpe of the Numerical Aerospace
 * Simulation Facility, NASA Ames Research Center.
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
 * THIS SOFTWARE IS PROVIDED BY THE NETBSD FOUNDATION, INC. AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE FOUNDATION OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

/*-
 * Copyright (c) 1982, 1987, 1990 The Regents of the University of California.
 * All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * William Jolitz.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 *	@(#)machdep.c	7.4 (Berkeley) 6/3/91
 */
/* </LICENSES> */

/* <CODE> */
//! amd64's memory, as boot(8)'s memory map says it: `init_x86_64`'s walk of `bios_memmap[]` into
//! `mem_clusters[]` (`machdep.c`) and the memory `uvm` is given of them; and which of it, and of the
//! kernel's addresses, is the kernel's own ([`KernelLayout`]: `amd64_pa_used` and mem(4)'s check of
//! `/dev/kmem`). Arithmetic alone, which the host tests run.
//!
//! Upstream: sys/arch/amd64/amd64/machdep.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/machdep.rs@e8249449d905
//!
//! **The rules.** Of each range that boot(8) calls free the whole pages are used, but:
//! - the first [`AVAIL_START`] bytes, which hold the trampolines of the other processors and of
//!   the way back from a suspend, and hibernate's page;
//! - the hole of the ISA bus, from 640 KB to 1 MB, and what is between the end of the BIOS's
//!   conventional memory and the hole;
//! - what is past the direct map's reach;
//! - a range that starts above 16 MB and is shorter than 32 MB: some firmwares write in the small
//!   ranges they call free between those they keep.
//!
//! A range on both sides of 16 MB is two, so that every page of a segment is in reach of ISA's
//! DMA or none is. `uvm` is given what is above the kernel and what is between 1 MB and the
//! kernel. The second is not in `physmem`, nor is the memory under the hole, which is given to
//! nobody.
//!
//! ## Deviations
//! What the walk makes sure of, whatever the map says (OPENBSD_BUGS 1532 to 1534):
//! - The list ends at `BIOS_MAP_END` or where its record ends.
//! - A free range whose end wraps is not memory; a range of another kind that wraps goes on to the
//!   end of the address space.
//! - A page that two free ranges have is used once, and one that a range of another kind touches
//!   is not used.
//! - Of more than [`VM_PHYSSEG_MAX`] ranges to use the largest are used, and the boot says how much
//!   memory that leaves out.
//! - What is between 1 MB and the kernel is used where the map calls it free.
//! - The conventional memory ends at the kilobyte that the BIOS says, or at the hole.
//!
//! And in what is used of a map:
//! - A free range that has memory on both sides of the ISA hole gives both sides of it.
//! - The rule of the 32 MB is asked last, of each piece that the other rules leave of a range.
//!
//! ## Redesign
//! - The C crops each range at one limit after another. Here what may not be used is one list of
//!   ranges ([`MemMap::closed`]), and a free range gives the pieces that the list leaves of it: what
//!   the machine keeps, what the firmware keeps and what is used already are one rule.
//! - `amd64_pa_used` (N10.4.4) reads the globals `kern_end` and `avail_start` in the C; here the start
//!   leaves them in one record, set once ([`KERNEL_LAYOUT`]). Before that every page is used.

use hal::cpu::intr::IPL_NONE;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use hal::vm::pmap::PA_LIMIT;
use sysdefs::base::param::PAGE_SIZE;
use sysdefs::base::types::Paddr;
use sysdefs::dev::biosvar::{BIOS_MAP_END, BIOS_MAP_FREE, BiosMemmap};

use crate::vm::page::{PG_DEV, PHYS_TO_VM_PAGE};

/// `VM_PHYSSEG_MAX`: how many segments of physical memory there may be, and so clusters.
pub const VM_PHYSSEG_MAX: usize = 16;

const PAGE: u64 = PAGE_SIZE as u64;
/// Where the memory that is used starts (`avail_start`): past the pages that low code is written
/// to, of which `HIBERNATE_HIBALLOC_PAGE`, 34, is the last: `MP_TRAMPOLINE` and `MP_TRAMP_DATA`
/// are 16 and 17, `ACPI_TRAMPOLINE` and `ACPI_TRAMP_DATA` 19 and 20.
pub const AVAIL_START: u64 = 35 * PAGE;
/// `IOM_BEGIN` (`<dev/isa/isareg.h>`): the start of the ISA bus's hole.
pub const IOM_BEGIN: u64 = 0xa_0000;
/// `IOM_END`: its end.
pub const IOM_END: u64 = 0x10_0000;
/// The end of what ISA's DMA reaches, where a range is split.
const ISA_END: u64 = 16 << 20;
/// The least that a range which starts above [`ISA_END`] must have to be used.
const LEAST_HIGH: u64 = 32 << 20;

/// The end of the physical addresses that a page table entry can hold (`PG_FRAME`): the bits above
/// say other things there.
pub const PA_END: u64 = PA_LIMIT as u64;

/// `[start, end)`, physical addresses on page boundaries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Range {
    /// The first address.
    pub start: u64,
    /// The first one after it.
    pub end: u64,
}

impl Range {
    /// The bytes in it.
    fn len(self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    /// The whole pages of `size` bytes at `addr`; `None` when there are none or the end wraps.
    fn whole_pages(addr: u64, size: u64) -> Option<Self> {
        let start = addr.checked_next_multiple_of(PAGE)?;
        let end = addr.checked_add(size)? & !(PAGE - 1);
        (start < end).then_some(Self { start, end })
    }

    /// Every page that `size` bytes at `addr` touch; `None` when there are no bytes.
    fn touched_pages(addr: u64, size: u64) -> Option<Self> {
        let end = addr.saturating_add(size);
        (size != 0).then(|| Self {
            start: addr & !(PAGE - 1),
            end: end.checked_next_multiple_of(PAGE).unwrap_or(u64::MAX),
        })
    }
}

/// A few ranges, at most [`VM_PHYSSEG_MAX`].
#[derive(Clone, Copy, Debug, Default)]
pub struct Ranges {
    r: [Range; VM_PHYSSEG_MAX],
    n: usize,
    /// The bytes of the ranges there was no room for.
    lost: u64,
}

impl Ranges {
    /// Adds `r`; when they are full it takes the place of the smallest, if that is smaller.
    fn push(&mut self, r: Range) {
        if let Some(free) = self.r.get_mut(self.n) {
            *free = r;
            self.n += 1;
            return;
        }
        self.lost += r.len();
        if let Some(least) = self.r.iter_mut().min_by_key(|r| r.len())
            && least.len() < r.len()
        {
            self.lost = self.lost - r.len() + least.len();
            *least = r;
        }
    }

    /// Them, in the order of the map.
    pub fn all(&self) -> &[Range] {
        &self.r[..self.n]
    }
}

/// boot(8)'s memory map and what the machine says of its own.
#[derive(Clone, Copy)]
pub struct MemMap<'a> {
    /// The map's record `i` (`bios_memmap[i]`), `None` past the last that boot(8) passed.
    pub get: &'a dyn Fn(usize) -> Option<BiosMemmap>,
    /// `biosbasemem`: the kilobytes of conventional memory, 0 when it is not known.
    pub conventional_kb: u32,
    /// `DIRECT_MAP_SIZE`: the end of the memory that the direct map can have.
    pub reach: u64,
}

impl MemMap<'_> {
    /// The records up to `BIOS_MAP_END`, or to the end of what was passed.
    fn records(&self) -> impl Iterator<Item = BiosMemmap> + '_ {
        (0..)
            .map_while(|i| (self.get)(i))
            .take_while(|m| m.r#type != BIOS_MAP_END)
    }

    /// What the free range that is record `at` may not have.
    fn closed(&self, at: usize) -> impl Iterator<Item = Range> + '_ {
        let conventional = (u64::from(self.conventional_kb) << 10) & !(PAGE - 1);
        let hole = match conventional {
            1..IOM_BEGIN => conventional,
            _ => IOM_BEGIN,
        };
        let r = |start, end| Range { start, end };
        let machine = [r(0, AVAIL_START), r(hole, IOM_END), r(self.reach, u64::MAX)];
        let map = self.records().enumerate().filter_map(move |(i, m)| {
            if m.r#type != BIOS_MAP_FREE {
                Range::touched_pages(m.addr, m.size)
            } else if i < at {
                Range::whole_pages(m.addr, m.size)
            } else {
                None
            }
        });
        machine.into_iter().chain(map)
    }

    /// `mem_clusters[]`: the memory of the machine that is used.
    pub fn clusters(&self) -> Ranges {
        let mut found = Ranges::default();
        for (at, m) in self.records().enumerate() {
            if m.r#type != BIOS_MAP_FREE {
                continue;
            }
            let Some(free) = Range::whole_pages(m.addr, m.size) else {
                continue;
            };
            let mut x = free.start;
            while x < free.end {
                // Where what is closed at `x` ends, or where the next that is closed starts.
                let (mut past, mut stop) = (x, free.end);
                for c in self.closed(at) {
                    if c.start > x {
                        stop = stop.min(c.start);
                    } else if c.end > x {
                        past = past.max(c.end);
                    }
                }
                if past == x {
                    store(
                        &mut found,
                        Range {
                            start: x,
                            end: stop,
                        },
                    );
                    past = stop;
                }
                x = past;
            }
        }
        found
    }
}

/// Keeps `r`, in two when it is on both sides of 16 MB, unless it is a small one above them.
fn store(found: &mut Ranges, r: Range) {
    if r.start > ISA_END && r.len() < LEAST_HIGH {
        return;
    }
    if r.start < ISA_END && r.end > ISA_END {
        found.push(Range { end: ISA_END, ..r });
        found.push(Range {
            start: ISA_END,
            ..r
        });
    } else {
        found.push(r);
    }
}

impl Ranges {
    /// `avail_end`: the end of the memory.
    pub fn end(&self) -> u64 {
        self.all().iter().map(|r| r.end).max().unwrap_or(0)
    }

    /// The end of the range that has the byte at `pa`, `None` when none has it.
    pub fn end_from(&self, pa: u64) -> Option<u64> {
        let has = |r: &&Range| r.start <= pa && pa < r.end;
        self.all().iter().find(has).map(|r| r.end)
    }

    /// The first `size` bytes of the memory under the hole, for the page tables of the low
    /// addresses.
    pub fn low(&self, size: u64) -> Option<u64> {
        let fits = |r: &&Range| r.end <= IOM_BEGIN && r.len() >= size;
        self.all().iter().find(fits).map(|r| r.start)
    }

    /// The bytes of the ranges that there was no room for.
    pub fn lost(&self) -> u64 {
        self.lost
    }

    /// What `uvm` is given, with the pages of it that `physmem` counts: every cluster above the
    /// kernel, from `first_avail` on, and the memory between the hole and the kernel, which starts
    /// at `kernel`.
    pub fn to_load(&self, kernel: u64, first_avail: u64) -> (Ranges, u64) {
        let (mut load, mut physmem) = (Ranges::default(), 0);
        for r in self.all() {
            let start = r.start.max(first_avail);
            if start < r.end {
                physmem += r.len() / PAGE;
                load.push(Range { start, end: r.end });
            }
        }
        for r in self.all() {
            let end = r.end.min(kernel);
            if r.start >= IOM_END && r.start < end {
                load.push(Range { end, ..*r });
            }
        }
        (load, physmem)
    }
}

/// `mem_clusters[]`, once the start has walked the map.
static CLUSTERS: OnceStatic<Ranges> = OnceStatic::new();

impl Ranges {
    /// Keeps the clusters for [`mem_clusters`]: for the crash dump, which writes them.
    pub fn keep(&self) {
        let _ = CLUSTERS.set(*self);
    }
}

/// `mem_clusters[]`, of which there are `mem_cluster_cnt`: none before the start.
pub fn mem_clusters() -> &'static [Range] {
    CLUSTERS.get().map_or(&[], Ranges::all)
}

/// `bios_memmap[]`: how many records boot(8) has room for, efiboot's.
const BIOS_MEMMAP_MAX: usize = 128;

/// boot(8)'s memory map, copied.
struct Kept {
    /// The records, the first `n`.
    map: [BiosMemmap; BIOS_MEMMAP_MAX],
    n: usize,
}

/// The machine's, for what reads it after the start: PCI's extents.
static KEPT: Mutexed<Kept> = Mutexed::new(
    IPL_NONE,
    Kept {
        map: [BiosMemmap {
            addr: 0,
            size: 0,
            r#type: BIOS_MAP_END,
        }; BIOS_MEMMAP_MAX],
        n: 0,
    },
);

impl MemMap<'_> {
    /// Keeps the map's records for [`bios_memmap`]; how many there was no room for.
    pub fn keep(&self) -> usize {
        let mut kept = KEPT.lock();
        let mut all = 0;
        for m in self.records() {
            if let Some(slot) = kept.map.get_mut(all) {
                *slot = m;
            }
            all += 1;
        }
        kept.n = all.min(BIOS_MEMMAP_MAX);
        all - kept.n
    }
}

/// `bios_memmap[i]`: record `i` of the memory map that the start kept, `None` past the last.
pub fn bios_memmap(i: usize) -> Option<BiosMemmap> {
    let kept = KEPT.lock();
    kept.map.get(..kept.n)?.get(i).copied()
}

/// Where the kernel is, once the start has placed it: addresses in the kernel's space, but for
/// `first_avail` and `avail_start`, which are physical.
#[derive(Clone, Copy, Debug)]
pub struct KernelLayout {
    /// `start`: the image's first byte.
    pub start: usize,
    /// `etext`: the end of its text.
    pub text_end: usize,
    /// `kern_end`: the end of the image and of what the start took after it, the first page tables.
    pub kern_end: usize,
    /// `kern_end - KERNBASE`: the same, in physical memory.
    pub first_avail: u64,
    /// `avail_start`: the end of the low memory that the start keeps.
    pub avail_start: u64,
    /// `pmap_direct_base` and `pmap_direct_end`: the whole of the direct map's addresses, whatever
    /// memory there is behind them.
    pub direct: (usize, usize),
}

/// The machine's: `init_x86_64` sets it once the pmap is up.
pub static KERNEL_LAYOUT: OnceStatic<KernelLayout> = OnceStatic::new();

impl KernelLayout {
    /// `amd64_pa_used`'s rules, `managed` being the first of them: the VM system has the page.
    pub fn pa_used(&self, pa: u64, managed: bool) -> bool {
        managed
            // Kernel is loaded here
            || (IOM_END < pa && pa < self.first_avail)
            // Low memory used for various bootstrap things
            || pa < self.avail_start
    }

    /// [`KernelLayout::pa_used`]'s answer to who reads what the firmware left, acpi(4) and bios(4):
    /// page 0 too, the BIOS's vectors and its data area, may be read. Nothing of the kernel's is
    /// there: what the start keeps under `avail_start` is from page 16 on ([`AVAIL_START`]), the
    /// first page tables are after the image, `uvm` is given no page under [`AVAIL_START`], and of
    /// what the loader left the kernel has copies of its own.
    pub fn firmware_pa_used(&self, pa: u64, managed: bool) -> bool {
        self.pa_used(pa, managed) && (managed || pa >= PAGE)
    }

    /// `mmrw`'s check of `/dev/kmem`: whether the `len` bytes at `va` may be read, or written when
    /// `write`: those of the image, but for a write to its text; those that the kernel's map gives
    /// (`kernacc`, `uvm_kernacc`'s answer); and those of the direct map.
    pub fn kmem_allows(
        &self,
        va: usize,
        len: usize,
        write: bool,
        kernacc: impl FnOnce() -> bool,
    ) -> bool {
        if va >= self.start && va < self.kern_end.saturating_sub(len) {
            return !(write && va < self.text_end);
        }
        kernacc() || (self.direct.0 <= va && va <= self.direct.1.saturating_sub(len))
    }
}

/// `amd64_pa_used(addr)`: whether the page at `pa` is used by the kernel or the system.
pub fn amd64_pa_used(pa: Paddr) -> bool {
    used_by(pa, KernelLayout::pa_used)
}

/// [`KernelLayout::firmware_pa_used`] of the machine's page at `pa`. What a program may map of
/// `/dev/mem` is [`amd64_pa_used`]'s.
pub fn firmware_pa_used(pa: Paddr) -> bool {
    used_by(pa, KernelLayout::firmware_pa_used)
}

/// What `rule` says of the machine's page at `pa`; before its layout is known, that it is used.
fn used_by(pa: Paddr, rule: fn(&KernelLayout, u64, bool) -> bool) -> bool {
    // Kernel manages these
    let managed = PHYS_TO_VM_PAGE(pa).is_some_and(|pg| pg.flags() & PG_DEV == 0);
    KERNEL_LAYOUT
        .get()
        .is_none_or(|l| rule(l, pa.as_usize() as u64, managed))
}

/// Why bytes that the firmware speaks of are not to be mapped ([`firmware_range`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotFirmware {
    /// They wrap, or go past [`PA_END`].
    Past,
    /// A page of them is the kernel's.
    Used,
}

/// Whether the `len` bytes at the physical address `pa`, which the firmware gave, may be mapped to
/// be read: every page of them is asked of `used` ([`firmware_pa_used`]). No byte is always allowed.
pub fn firmware_range(
    pa: u64,
    len: usize,
    used: impl Fn(Paddr) -> bool,
) -> Result<(), NotFirmware> {
    let Some(more) = len.checked_sub(1) else {
        return Ok(());
    };
    let last = pa
        .checked_add(more as u64)
        .filter(|&last| last < PA_END)
        .ok_or(NotFirmware::Past)?;
    if (pa / PAGE..=last / PAGE).any(|page| used(Paddr::new((page * PAGE) as usize))) {
        return Err(NotFirmware::Used);
    }
    Ok(())
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Maps as firmwares make them, with the C's loop beside, and maps no firmware should make: no
    // page is used that a rule closes, none twice, and the walk ends.

    use std::vec;
    use std::vec::Vec;

    use super::*;

    const K: u64 = 1 << 10;
    const M: u64 = 1 << 20;
    const G: u64 = 1 << 30;
    /// `DIRECT_MAP_SIZE`, 2 TB.
    const REACH: u64 = 4 << 39;
    const RES: u32 = 2;

    fn free(addr: u64, size: u64) -> BiosMemmap {
        entry(addr, size, BIOS_MAP_FREE)
    }

    fn entry(addr: u64, size: u64, t: u32) -> BiosMemmap {
        BiosMemmap {
            addr,
            size,
            r#type: t,
        }
    }

    fn clusters_kb(map: &[BiosMemmap], conventional_kb: u32) -> Ranges {
        MemMap {
            get: &|i| map.get(i).copied(),
            conventional_kb,
            reach: REACH,
        }
        .clusters()
    }

    #[test]
    fn the_map_is_kept_as_far_as_there_is_room() {
        let keep = |map: &[BiosMemmap]| {
            MemMap {
                get: &|i| map.get(i).copied(),
                conventional_kb: 0,
                reach: REACH,
            }
            .keep()
        };
        let long: Vec<_> = (1..=130).map(|i| free(i * M, K)).collect();
        assert_eq!(keep(&long), 2);
        assert_eq!(bios_memmap(127).map(|m| m.addr), Some(128 * M));
        assert!(bios_memmap(128).is_none());
        // A shorter one takes the place of all of it.
        assert_eq!(keep(&[free(0, K), entry(M, G, RES)]), 0);
        assert_eq!(
            bios_memmap(1).map(|m| (m.addr, m.size, m.r#type)),
            Some((M, G, RES))
        );
        assert!(bios_memmap(2).is_none());
    }

    fn clusters(map: &[BiosMemmap]) -> Vec<(u64, u64)> {
        pairs(&clusters_kb(map, 0))
    }

    fn pairs(r: &Ranges) -> Vec<(u64, u64)> {
        r.all().iter().map(|r| (r.start, r.end)).collect()
    }

    /// The C's loop (`machdep.c:1625-1694`), for ranges in order and apart.
    fn as_the_c(map: &[BiosMemmap]) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        for m in map {
            let (t, addr, size) = (m.r#type, m.addr, m.size);
            if t == BIOS_MAP_END {
                break;
            }
            if t != BIOS_MAP_FREE || size < PAGE {
                continue;
            }
            let (mut s1, mut e1) = (addr.next_multiple_of(PAGE), (addr + size) / PAGE * PAGE);
            let (mut s2, mut e2) = (0, 0);
            if s1 > 16 * M && e1.wrapping_sub(s1) < 32 * M {
                continue;
            }
            s1 = s1.max(AVAIL_START);
            e1 = e1.min(REACH);
            if s1 > e1 {
                continue;
            }
            if s1 < IOM_BEGIN && e1 > IOM_BEGIN {
                e1 = IOM_BEGIN;
            }
            if s1 < 16 * M && e1 > 16 * M {
                e2 = e1;
                e1 = 16 * M;
                s2 = e1;
            }
            if e1 - s1 >= PAGE {
                out.push((s1, e1));
            }
            if e2 - s2 >= PAGE {
                out.push((s2, e2));
            }
        }
        out
    }

    /// SeaBIOS on QEMU's q35 with 6 GB.
    fn q35() -> Vec<BiosMemmap> {
        vec![
            free(0, 0x9_fc00),
            entry(0x9_fc00, 0x400, RES),
            entry(0xf_0000, 0x1_0000, RES),
            free(M, 0x7ff_d000 - M),
            entry(0x7ff_d000, 0x3000, RES),
            entry(0xb000_0000, 0x1000_0000, RES),
            entry(0xfed1_c000, 0x4000, RES),
            entry(0xfffc_0000, 0x4_0000, RES),
            free(4 * G, 4 * G),
            entry(0xfd_0000_0000, 0x3_0000_0000, RES),
            entry(0, 0, BIOS_MAP_END),
            free(16 * G, 16 * G),
        ]
    }

    #[test]
    fn the_clusters_of_firmwares_maps() {
        // The firmware's map cut in pieces, as EDK2's: small ones above 16 MB are not used.
        let edk2 = vec![
            free(0, 0xa_0000),
            free(M, 0x70_0000),
            entry(0x80_0000, 0x8000, 4),
            free(0x80_8000, 0x8000),
            entry(0x81_0000, 0xf_0000, 4),
            free(0x90_0000, 0x7a00_0000),
            entry(0x7a90_0000, 0x40_0000, RES),
            free(0x7ad0_0000, 0x10_0000),
            free(0x7b00_0000, 32 * M),
            free(0x7d00_1000, 32 * M - 1),
            entry(0, 0, BIOS_MAP_END),
        ];
        for map in [q35(), edk2] {
            assert_eq!(clusters(&map), as_the_c(&map));
        }
        assert_eq!(
            clusters(&q35()),
            [
                (AVAIL_START, 0x9_f000),
                (M, 16 * M),
                (16 * M, 0x7ff_d000),
                (4 * G, 8 * G)
            ]
        );
    }

    #[test]
    fn each_rule() {
        // (the free ranges, what is used of them)
        type Pairs = &'static [(u64, u64)];
        let table: &[(Pairs, Pairs)] = &[
            // The low pages.
            (&[(0, 35 * PAGE)], &[]),
            (&[(0, 36 * PAGE)], &[(35 * PAGE, 36 * PAGE)]),
            // Whole pages alone.
            (&[(M + 1, 2 * PAGE)], &[(M + PAGE, M + 2 * PAGE)]),
            (&[(M + 1, PAGE)], &[]),
            // 32 MB above 16 MB, and any size at 16 MB itself and under it.
            (&[(20 * M, 32 * M - 1)], &[]),
            (&[(20 * M, 32 * M)], &[(20 * M, 52 * M)]),
            (&[(16 * M, PAGE)], &[(16 * M, 16 * M + PAGE)]),
            (&[(8 * M, PAGE)], &[(8 * M, 8 * M + PAGE)]),
            // The two sides of 16 MB.
            (&[(15 * M, 2 * M)], &[(15 * M, 16 * M), (16 * M, 17 * M)]),
            // The hole.
            (&[(0x9_0000, 0x2_0000)], &[(0x9_0000, 0xa_0000)]),
            (&[(0xa_0000, 0x6_0000)], &[]),
            // Both its sides.
            (
                &[(0x9_0000, 0x80_0000)],
                &[(0x9_0000, IOM_BEGIN), (IOM_END, 0x89_0000)],
            ),
            (&[(0, 16 * M)], &[(AVAIL_START, IOM_BEGIN), (M, 16 * M)]),
            // The direct map's reach.
            (&[(REACH - 64 * M, 2 * G)], &[(REACH - 64 * M, REACH)]),
            (&[(REACH, 2 * G)], &[]),
            // The 32 MB of what is left: 64 MB of which the reach leaves less, and as much.
            (&[(REACH - 32 * M + PAGE, 64 * M)], &[]),
            (&[(REACH - 32 * M, 64 * M)], &[(REACH - 32 * M, REACH)]),
        ];
        for (map, want) in table {
            let map: Vec<_> = map.iter().map(|&(a, s)| free(a, s)).collect();
            assert_eq!(clusters(&map), *want, "{map:x?}");
        }
    }

    #[test]
    fn a_map_that_is_wrong_gives_no_memory_it_must_not() {
        // A size that wraps is no memory; one that is kept goes to the end.
        assert_eq!(clusters(&[free(G, u64::MAX)]), []);
        assert_eq!(clusters(&[free(u64::MAX - 10, 5)]), []);
        assert_eq!(
            clusters(&[free(G, G), entry(G + 64 * M, u64::MAX, RES)]),
            [(G, G + 64 * M)]
        );
        // No end: what was passed is all there is.
        assert_eq!(clusters(&[free(G, G)]), [(G, 2 * G)]);
        assert_eq!(clusters(&[]), []);
        // Two free ranges that share memory give it once.
        assert_eq!(
            clusters(&[free(G, G), free(G + G / 2, G), free(G, G)]),
            [(G, 2 * G), (2 * G, 2 * G + G / 2)]
        );
        // What the firmware keeps is not free, before or after the range that says so, and not in
        // part either.
        let kept = entry(G + 128 * M + 1, 1, RES);
        let want = [(G, G + 128 * M), (G + 128 * M + PAGE, 2 * G)];
        assert_eq!(clusters(&[kept, free(G, G)]), want);
        assert_eq!(clusters(&[free(G, G), kept]), want);
        assert_eq!(clusters(&[free(G, G), entry(0, u64::MAX, 77)]), []);
        // Of 72 MB, what is kept leaves 32 MB before it, and a page less than that after it.
        assert_eq!(
            clusters(&[free(20 * M, 72 * M), entry(52 * M, 8 * M + PAGE, RES)]),
            [(20 * M, 52 * M)]
        );
    }

    #[test]
    fn the_conventional_memory_ends_where_the_bios_says() {
        let map = [free(0, 0xa_0000)];
        for (kb, end) in [
            (0, IOM_BEGIN),
            (639, 0x9_f000),
            (512, 512 * K),
            (640, IOM_BEGIN),
            (u32::MAX, IOM_BEGIN),
        ] {
            assert_eq!(pairs(&clusters_kb(&map, kb)), [(AVAIL_START, end)], "{kb}");
        }
        assert_eq!(pairs(&clusters_kb(&map, 64)), []);
    }

    #[test]
    fn of_too_many_ranges_the_largest_are_used() {
        // Twenty of 32 MB to 51 MB, a page apart; the four smallest are left out.
        let map: Vec<_> = (0..20)
            .map(|i| free(G + i * 64 * M, (32 + i) * M))
            .collect();
        let got = clusters_kb(&map, 0);
        assert_eq!(got.all().len(), VM_PHYSSEG_MAX);
        assert_eq!(got.lost(), (32 + 33 + 34 + 35) * M);
        assert!(got.all().iter().all(|r| r.len() >= 36 * M));
        assert_eq!(got.end(), G + 19 * 64 * M + 51 * M);
    }

    #[test]
    fn uvm_is_given_what_is_above_the_kernel_and_below_it() {
        let c = clusters_kb(&q35(), 639);
        let first = 40 * M + 3 * PAGE;
        let (load, physmem) = c.to_load(16 * M, first);
        assert_eq!(
            pairs(&load),
            [(first, 0x7ff_d000), (4 * G, 8 * G), (M, 16 * M)]
        );
        // The whole cluster of the kernel counts, and nothing below it.
        assert_eq!(physmem, (0x7ff_d000 - 16 * M + 4 * G) / PAGE);
        assert_eq!(c.end(), 8 * G);
        assert_eq!(c.end_from(first), Some(0x7ff_d000));
        assert_eq!(c.end_from(3 * G), None);
        assert_eq!(c.end_from(8 * G), None);
        assert_eq!(c.low(3 * PAGE), Some(AVAIL_START));
        assert_eq!(c.low(M), None);
        // What the firmware keeps between 1 MB and the kernel is not given.
        let c = clusters_kb(&[free(M, 63 * M), entry(8 * M, M, RES)], 0);
        let (load, _) = c.to_load(16 * M, 32 * M);
        assert_eq!(
            pairs(&load),
            [(32 * M, 64 * M), (M, 8 * M), (9 * M, 16 * M)]
        );
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn the_segments_are_the_c_header_s() {
        let defs = crate::reftest::defines("sys/arch/amd64/include/vmparam.h");
        let max = crate::reftest::int(&defs, "VM_PHYSSEG_MAX");
        assert_eq!(max, Some(VM_PHYSSEG_MAX as i64));
    }

    /// Numbers that are the same at each run.
    struct Any(u64);

    impl Any {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }

        /// Ranges one after another from the end of the hole on, of any kinds and lengths.
        fn right_map(&mut self) -> Vec<BiosMemmap> {
            let mut at = M;
            (0..self.below(12))
                .map(|_| {
                    let top = [4 * PAGE, 64 * M, 3 * G][self.below(3) as usize];
                    let e = entry(at, self.below(top), 1 + self.below(5) as u32);
                    // Ranges that share a page have a test of their own.
                    at = (at + e.size).next_multiple_of(PAGE);
                    e
                })
                .collect()
        }

        /// Any ranges at all, most of them by the places that have a rule.
        fn any_map(&mut self) -> Vec<BiosMemmap> {
            let near = [0, IOM_BEGIN, IOM_END, 16 * M, G, REACH, u64::MAX - 8 * PAGE];
            (0..self.below(24))
                .map(|_| {
                    let at = match self.below(8) {
                        7 => self.next(),
                        i => near[i as usize],
                    };
                    let size = match self.below(4) {
                        3 => self.next(),
                        i => self.below([4 * PAGE, 64 * M, 4 * G][i as usize]),
                    };
                    let at = at.saturating_add(self.below(8 * PAGE));
                    entry(at, size, 1 + self.below(3) as u32)
                })
                .collect()
        }
    }

    #[test]
    fn ranges_in_order_are_used_as_the_c_uses_them() {
        let mut any = Any(1);
        for _ in 0..4000 {
            let map = any.right_map();
            let want = as_the_c(&map);
            if want.len() <= VM_PHYSSEG_MAX {
                assert_eq!(clusters(&map), want, "{map:x?}");
            }
        }
    }

    #[test]
    fn no_page_is_used_that_a_rule_closes() {
        let mut any = Any(2);
        let mut used = 0;
        for _ in 0..4000 {
            let map = any.any_map();
            let got = clusters_kb(&map, any.below(700) as u32);
            used += got.all().len();
            for (i, r) in got.all().iter().enumerate() {
                assert!(r.start < r.end && r.start % PAGE == 0 && r.end % PAGE == 0);
                assert!(r.start >= AVAIL_START && r.end <= REACH);
                assert!(r.end <= IOM_BEGIN || r.start >= IOM_END);
                assert!(r.end <= 16 * M || r.start >= 16 * M);
                // In one free range, all of it, and apart from those of every other kind.
                assert!(map.iter().any(|m| {
                    let (t, a, s) = (m.r#type, m.addr, m.size);
                    let has = |e| a <= r.start && r.end <= e;
                    t == BIOS_MAP_FREE && a.checked_add(s).is_some_and(has)
                }));
                for m in &map {
                    let (t, a, s) = (m.r#type, m.addr, m.size);
                    let apart = s == 0 || a.saturating_add(s) <= r.start || a >= r.end;
                    assert!(t == BIOS_MAP_FREE || apart, "{r:x?} {map:x?}");
                }
                for o in &got.all()[..i] {
                    assert!(o.end <= r.start || r.end <= o.start);
                }
            }
            let (load, _) = got.to_load(16 * M, 40 * M);
            for r in load.all() {
                assert!(r.end <= 16 * M || r.start >= 40 * M);
                assert!(got.end_from(r.start) >= Some(r.end));
            }
        }
        assert!(used > 1000, "{used}");
    }

    /// A kernel of 32 MB at 16 MB, the first page tables after it, and 512 MB of memory.
    const LAYOUT: KernelLayout = KernelLayout {
        start: 0xffff_ffff_8100_0000,
        text_end: 0xffff_ffff_8180_0000,
        kern_end: 0xffff_ffff_8310_0000,
        first_avail: 0x310_0000,
        avail_start: 38 * PAGE,
        direct: (
            0xffff_8000_0000_0000,
            0xffff_8000_0000_0000 + REACH as usize,
        ),
    };

    #[test]
    fn the_pages_that_are_used() {
        for (pa, managed, used) in [
            (0, false, true),
            (38 * PAGE - 1, false, true),
            (38 * PAGE, false, false),
            (0xb_8000, false, false), // the screen
            (0xf_f000, false, false), // the BIOS
            (IOM_END, false, false),
            (IOM_END + 1, false, true),
            (IOM_END + PAGE, false, true),
            (0x30f_f000, false, true),
            (0x310_0000, false, false),
            (0x310_0000, true, true),
            (0x1fff_f000, true, true),
            (0xfee0_0000, false, false), // a device's registers
            (u64::MAX, false, false),
        ] {
            assert_eq!(LAYOUT.pa_used(pa, managed), used, "{pa:#x}, {managed}");
            // The firmware's readers have the same answer, but for page 0.
            let theirs = used && (managed || pa >= PAGE);
            let is = LAYOUT.firmware_pa_used(pa, managed);
            assert_eq!(is, theirs, "{pa:#x}, {managed}");
        }
        for (pa, managed, used) in [
            (0x40e, false, false),
            (PAGE - 1, false, false),
            (PAGE, false, true), // the next page is refused as before
            (16 * PAGE, false, true),
            (0, true, true),
        ] {
            assert_eq!(LAYOUT.firmware_pa_used(pa, managed), used, "{pa:#x}");
            assert!(LAYOUT.pa_used(pa, managed), "a program is given none");
        }
        // The machine's, of whoever asks before it is known.
        assert!(KERNEL_LAYOUT.get().is_none());
        assert!(amd64_pa_used(Paddr::new(0xfee0_0000)));
        assert!(firmware_pa_used(Paddr::new(0)));
    }

    #[test]
    fn the_addresses_that_dev_kmem_gives() {
        const LEN: usize = 0x200;
        let l = LAYOUT;
        let (lo, hi) = l.direct;
        // The address, whether a read and a write pass, and whether the kernel's map is asked.
        for (va, read, write, asked) in [
            (l.start - 1, false, false, true),
            (l.start, true, false, false),
            (l.text_end - LEN, true, false, false),
            (l.text_end - 1, true, false, false),
            (l.text_end, true, true, false),
            (l.kern_end - LEN - 1, true, true, false),
            (l.kern_end - LEN, false, false, true),
            (l.kern_end, false, false, true),
            (lo - 1, false, false, true),
            (lo, true, true, true),
            (lo + 0x1fff_f000, true, true, true), // the last page of the memory
            (lo + 0xfee0_0000, true, true, true), // past it: a device's registers
            (hi - LEN, true, true, true),
            (hi - LEN + 1, false, false, true),
            (0, false, false, true),
            (0x1000, false, false, true),
            (usize::MAX, false, false, true),
        ] {
            for (w, want) in [(false, read), (true, write)] {
                for map in [false, true] {
                    let mut was = false;
                    let got = l.kmem_allows(va, LEN, w, || {
                        was = true;
                        map
                    });
                    assert_eq!(got, want || (map && asked), "{va:#x}, write {w}, map {map}");
                    assert_eq!(was, asked, "{va:#x}");
                }
            }
        }
        // A length past all that there is.
        assert!(!l.kmem_allows(l.start, usize::MAX, false, || false));
        assert!(!l.kmem_allows(lo, usize::MAX, false, || false));
    }

    #[test]
    fn the_firmware_s_bytes_that_may_be_mapped() {
        use NotFirmware::{Past, Used};
        // The kernel's page here, and one of a table's middle.
        const KERNELS: u64 = 0x7000_1000;
        const TABLE: usize = 0x3000;
        for (pa, len, want) in [
            (0xf_0000, 0x1_0000, Ok(())),
            (KERNELS - PAGE, PAGE_SIZE, Ok(())),
            (KERNELS - 1, 1, Ok(())),
            (KERNELS - 1, 2, Err(Used)),
            (KERNELS - PAGE, TABLE, Err(Used)), // in the middle
            (KERNELS + PAGE - 1, 1, Err(Used)),
            (KERNELS + PAGE, TABLE, Ok(())),
            (PA_END - 1, 1, Ok(())),
            (PA_END - 1, 2, Err(Past)),
            (PA_END, 1, Err(Past)),
            (KERNELS | PA_END, 1, Err(Past)), // the page's address, and a bit above the frame
            (u64::MAX, 1, Err(Past)),
            (u64::MAX, 2, Err(Past)), // wraps
            (0, usize::MAX, Err(Past)),
            (KERNELS, 0, Ok(())), // nothing is read
            (u64::MAX, 0, Ok(())),
        ] {
            let used = |p: Paddr| p.as_usize() as u64 == KERNELS;
            assert_eq!(firmware_range(pa, len, used), want, "{pa:#x}, {len:#x}");
        }
        assert_eq!(PA_END, 1 << 52);
    }
}
/* </TESTS> */

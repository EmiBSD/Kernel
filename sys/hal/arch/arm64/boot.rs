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
 * Copyright (c) 2014 Patrick Wildt <patrick@blueri.se>
 * Copyright (c) 2021 Mark Kettenis <kettenis@openbsd.org>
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
 * Copyright (c) 2013 Andrew Turner <andrew@freebsd.org>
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
 *
 * $FreeBSD: head/sys/arm64/include/machdep.h 281494 2015-04-13 14:43:10Z andrew $
 */
/* </LICENSES> */

/* <CODE> */
//! The boot CPU's landing: the first Rust code of the kernel, between `start.S`'s `_start` and
//! the image's `kernel_start`. It takes what efiboot passed (`struct arm64_bootparams`, which
//! `_start` builds on the boot stack), maps and names the device tree, and hands the image a
//! [`LoaderArgs`], the one way any code above `hal` reaches what the loader left.
//!
//! Upstream: sys/arch/arm64/arm64/machdep.c @ 3ce1f3f79392
//! Upstream: sys/arch/arm64/include/bootconfig.h @ 3ce1f3f79392
//! LZ: sys/arch/arm64/arm64/machdep.rs@e8249449d905
//! LZ: sys/arch/arm64/include/bootconfig.rs@e8249449d905
//!
//! **The premise.** [`boot_landing`] is reached only from `start.S`, which holds its one
//! reference (a `sym` operand; the name is not exported): once, on the boot CPU, on
//! `initstack`, at EL1 on `SP_EL1` with the MMU on and the interrupts masked, the BSS clear and
//! the seven words of [`Arm64Bootparams`] on the stack below. The loader is trusted for what it
//! passes (efiboot, as in C): where it loaded the image, where its symbols end, that `x2`
//! names memory it keeps for the kernel. Nothing above `hal` is.
//!
//! **The direct map before the pmap's bootstrap.** `_start` maps the gigabytes of the kernel and
//! of the tree; [`BootRecord::direct_map`] adds others, by 1 GB blocks, until
//! `hal::vm::pmap::bootstrap` adopts the table. What it maps is read by
//! [`BootRecord::read_phys`] alone, which refuses the memory Rust objects live in.
//!
//! ## Deviations
//! - The C maps the tree at the first free kernel address and copies it into stolen pages
//!   (`initarm`); here it is read where efiboot left it, through the direct map
//!   (`hal::mem::fdtblob`). A tree inside the kernel's own 64 MB block is refused.
//! - The direct map is not in the C (`start.rs`, deviations); memory past the 512 GB of its one
//!   table is not reached.
//! - The C's `initarm` panics with no console for a missing tree; so does this, with its text.
//!
//! ## Redesign
//! - N9.10: LZ's `getbootinfo` was handed the parameters' address as a `usize` by the assembly
//!   and made everything of it: a reference to the words, the script's labels through a dozen
//!   `addr_of!`, `esym` read raw, the direct map's table through a pointer made by an `asm!`
//!   (`bootarg_direct_map`, an `unsafe fn` whose callers vouched that nobody else wrote it), a
//!   slice over the EFI memory map in the loader's memory. Here the landing takes the words
//!   once into a [`BootRecord`]; the labels are safe statics of the types their storage has (the
//!   table's entries atomics); the one read of loader memory is a copy ([`BootRecord::read_phys`])
//!   whose bounds and whose window in time are checked.
//! - `SPSel` is set by `start.S` before the first Rust instruction, where `getbootinfo` did it
//!   with the stack in use.
//! - `hal::mem::fdtblob` is given the tree here, before any code above `hal` runs, so none can
//!   name another: its `seal`, which closed that door later, is gone.

use core::ops::Range;
use core::ptr;
use core::sync::atomic::{AtomicU64, Ordering};

use super::include::pte::L2_SIZE;
use super::pmap::cpufunc::cpu_tlb_flush;
use super::pmap::layout::{VP_IDX1_CNT, direct_extend, loader_bytes_ok};
use super::start::DIRECT_BASE;
use crate::assert::hal_panic;
use crate::boot::{LoaderArgs, OutOfReach, Zone, zone};
use crate::mem::fdtblob;
use crate::sync::once::OnceStatic;
use crate::vm::pmap::{KernelImage, bootstrapped};
use sysdefs::base::types::{Paddr, Psize, Vaddr};

/// The block efiboot loads the kernel into.
const BLOCK_SIZE: usize = 64 * 1024 * 1024;
/// `struct fdt_head`'s bytes: what is mapped before the tree's size is known.
const FDT_HEAD_LEN: u64 = 40;

/// `struct arm64_bootparams`: `_start` builds it on the boot stack.
#[repr(C)]
pub(super) struct Arm64Bootparams {
    /// `modulep`: FreeBSD's module pointer, unused (whatever `x0` held).
    modulep: u64,
    /// `kern_l1pt`: the kernel's first page table (the level-0 `TTBR1_EL1` table here, its
    /// physical address).
    kern_l1pt: u64,
    /// `kern_delta`: physical minus virtual address of the kernel image.
    kern_delta: u64,
    /// `kern_stack`: the bottom of the boot stack (`initstack`).
    kern_stack: u64,
    /// `arg0`: `x0` at entry: efiboot's end of the loaded symbols, made virtual.
    arg0: u64,
    /// `arg1`: `x1` at entry (efiboot passes 0).
    arg1: u64,
    /// `arg2`: `x2` at entry: the physical address of the flattened device tree.
    arg2: u64,
}

const _: () = {
    assert!(size_of::<Arm64Bootparams>() == 56);
    assert!(core::mem::offset_of!(Arm64Bootparams, kern_delta) == 16);
    assert!(core::mem::offset_of!(Arm64Bootparams, arg2) == 48);
};

// SAFETY: every name is a label of this crate's own `start.S` or `kernel.ld`, one unit of the
// image each, and its type is its storage's. The seven bounds are addresses the script places:
// zero bytes are behind each reference, so nothing is read or claimed. `esym` is the aligned
// word `start.S` keeps in `.data` (`.balign 8`), written by `_start` before any Rust code and by
// nobody since; `pagetable_l1_direct` is a page of `.data`, 512 aligned words, whose entries the
// table walker reads while `BootRecord::direct_map` stores others: atomics, so every access of
// both is one whole word and no `&mut` to them ever exists. All of it is mapped read-write for
// the kernel's run (`.data`, or no bytes at all).
unsafe extern "C" {
    /// `__text_start`: the first byte of the image, `_start` itself (the script asserts it).
    safe static __text_start: [u8; 0];
    /// `_etext`: the end of the kernel text.
    safe static _etext: [u8; 0];
    /// `__rodata_start`: the first address of the read-only data.
    safe static __rodata_start: [u8; 0];
    /// `_erodata`: the end of the read-only data, page-aligned.
    safe static _erodata: [u8; 0];
    /// `__data_start`: the first address of the data.
    safe static __data_start: [u8; 0];
    /// `_end`: the end of the BSS.
    safe static _end: [u8; 0];
    /// `esym`: the end of the symbols boot(8) loaded, a virtual address.
    safe static esym: AtomicU64;
    /// The direct map's level-1 table (`start.S`'s `create_pagetables`).
    safe static pagetable_l1_direct: [AtomicU64; VP_IDX1_CNT];
}

/// The address of a script's label.
fn label(l: &'static [u8; 0]) -> Vaddr {
    Vaddr::new(ptr::from_ref(l).addr())
}

/// What the loader left, as [`LoaderArgs`] lends it.
pub struct BootRecord {
    /// `kern_delta`: physical minus virtual address of the image.
    phys_off: usize,
    /// The 64 MB block that holds the image, its symbols and free memory.
    block: Range<u64>,
    /// The device tree.
    fdt: Range<u64>,
    /// `esym`: the end of the symbols.
    symbols_end: Vaddr,
    /// Where physical address 0 is in the direct map.
    direct_base: Vaddr,
    /// The direct map's level-1 table, until the pmap adopts it.
    direct: &'static [AtomicU64; VP_IDX1_CNT],
}

/// The one record, made by [`boot_landing`].
static BOOT: OnceStatic<BootRecord> = OnceStatic::new();

/// The first Rust code (the module's premise): this CPU's vectors, the device tree mapped and
/// named (the C's first look at `config` in `initarm`), the record. Its value is `kernel_start`'s
/// argument, in the register the assembly leaves it in. Any failure is `panic(9)`: there is no
/// kernel without a tree.
pub(super) extern "C" fn boot_landing(abp: &Arm64Bootparams) -> LoaderArgs {
    super::exception::install_vectors();
    if zone(Zone::Landing) {
        hal_panic(format_args!("boot-die 6: hal's landing"));
    }

    let phys_off = abp.kern_delta as usize;
    // The bootloader has loaded us into a 64MB block.
    let memstart = label(&__text_start).as_usize().wrapping_add(phys_off) & !(L2_SIZE - 1);
    let block = memstart as u64..(memstart + BLOCK_SIZE) as u64;

    let Some(fdt) = tree(abp.arg2) else {
        hal_panic(format_args!("initarm: no FDT"));
    };
    if fdt.start < block.end && block.start < fdt.end {
        hal_panic(format_args!("initarm: the FDT is in the kernel's block"));
    }

    let _ = BOOT.set(BootRecord {
        phys_off,
        block,
        fdt,
        symbols_end: Vaddr::new(esym.load(Ordering::Relaxed) as usize),
        direct_base: Vaddr::new(DIRECT_BASE),
        direct: &pagetable_l1_direct,
    });
    match BOOT.get() {
        Some(r) => LoaderArgs::new(r),
        None => hal_panic(format_args!("boot_landing: no record")),
    }
}

/// The device tree at physical `config`: its header mapped, then all of it, and named to
/// `hal::mem::fdtblob`. `None` without one (address 0, a wrong magic, out of the direct map).
fn tree(config: u64) -> Option<Range<u64>> {
    if config == 0
        || !extend(
            &pagetable_l1_direct,
            config,
            config.checked_add(FDT_HEAD_LEN)?,
        )
    {
        return None;
    }
    // The direct map has no other name in the program: the pointer takes the provenance every
    // view of loader memory shares.
    let size = fdtblob::probe(ptr::with_exposed_provenance(DIRECT_BASE + config as usize));
    let end = config.checked_add(size as u64)?;
    (size != 0 && extend(&pagetable_l1_direct, config, end)).then_some(config..end)
}

/// Maps in `table`, the direct map's, the gigabytes of physical `[start, end)` it does not have
/// yet; `false` past the 512 GB it covers.
fn extend(table: &[AtomicU64; VP_IDX1_CNT], start: u64, end: u64) -> bool {
    match direct_extend(table, start, end) {
        Some(0) => true,
        // The walker sees the new entries before the next access through them.
        Some(_) => {
            cpu_tlb_flush();
            true
        }
        None => false,
    }
}

impl BootRecord {
    /// [`LoaderArgs::image`].
    pub(crate) fn image(&self) -> KernelImage {
        KernelImage {
            start: label(&__text_start),
            text_end: label(&_etext),
            rodata_start: label(&__rodata_start),
            rodata_end: label(&_erodata),
            data_start: label(&__data_start),
            end: label(&_end),
            phys_off: self.phys_off,
        }
    }

    /// [`LoaderArgs::symbols_end`].
    pub(crate) fn symbols_end(&self) -> Vaddr {
        self.symbols_end
    }

    /// [`LoaderArgs::load_block`].
    pub(crate) fn load_block(&self) -> (Paddr, Psize) {
        (
            Paddr::new(self.block.start as usize),
            Psize::new(BLOCK_SIZE),
        )
    }

    /// [`LoaderArgs::direct_base`].
    pub(crate) fn direct_base(&self) -> Vaddr {
        self.direct_base
    }

    /// [`LoaderArgs::direct_map`].
    pub(crate) fn direct_map(&self, start: u64, end: u64) -> bool {
        if bootstrapped() {
            hal_panic(format_args!(
                "direct_map: {start:#x}-{end:#x} after pmap_bootstrap"
            ));
        }
        extend(self.direct, start, end)
    }

    /// [`LoaderArgs::read_phys`].
    pub(crate) fn read_phys(&self, pa: u64, dst: &mut [u8]) -> Result<(), OutOfReach> {
        let refused = [self.block.clone(), self.fdt.clone()];
        if bootstrapped() || !loader_bytes_ok(self.direct, pa, dst.len(), &refused) {
            return Err(OutOfReach);
        }
        let src = ptr::with_exposed_provenance::<u8>(DIRECT_BASE + pa as usize);
        // SAFETY: `src` is `dst.len()` readable bytes: `loader_bytes_ok` found the whole range
        // in gigabytes the direct map has (blocks nothing removes before `pmap_bootstrap`,
        // which has not run: `bootstrapped`, and this CPU is the only one until long after it),
        // with no wrap. No Rust object is there: until the bootstrap the program's memory is the
        // image's (its statics, its literals and `initstack`), all in the 64 MB block, which is
        // refused, and no allocator has a page yet; the tree, which `fdtblob` views, is refused
        // too. So the read races no write and `dst`, a Rust object, does not overlap it. Any
        // byte is a `u8`; neither pointer needs alignment.
        unsafe { ptr::copy_nonoverlapping(src, dst.as_mut_ptr(), dst.len()) };
        Ok(())
    }
}
/* </CODE> */

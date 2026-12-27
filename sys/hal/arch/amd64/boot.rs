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
//! The boot CPU's landing: the first Rust code of the kernel, between `start.S`'s `start` and
//! the image's `kernel_start`. It checks what boot(8) passed and hands the image a
//! [`LoaderArgs`], the one way any code above `hal` reaches what the loader left.
//!
//! Upstream: sys/arch/amd64/amd64/machdep.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/machdep.rs@e8249449d905
//!
//! **The premise.** [`boot_landing`] is reached only from `start.S`, which holds its one
//! reference (a `sym` operand; the name is not exported): once, on the boot CPU, on the boot
//! stack, in long mode with the bootstrap tables, interrupts masked, the BSS cleared by boot(8)
//! before it jumped, [`BOOT_WORDS`] and [`BOOTINFO`] written. The loader is trusted for what it
//! passes, as in C. Nothing above `hal` is.
//!
//! **The direct map before the pmap's bootstrap** is the first 4 GB, which `start` mapped. The
//! bootstrap maps the rest (`pmap/backend.rs`): the loader and the firmware leave nothing above
//! them that the kernel reads before.
//!
//! ## Deviations
//! - A vector-less boot ("invalid /boot") and a list too long ("boot args too big") stop here,
//!   before the console, with the C's texts; the C finds them a little later in `init_x86_64`,
//!   before `cninit()` too.
//!
//! ## Redesign
//! - LZ's `getbootinfo` walked the list by raw pointers and left what it found in a dozen cells.
//!   The list stays here, one array of atomics that the assembly wrote; the kernel asks for its
//!   bytes ([`LoaderArgs::arg_list`]) and wipes what is secret in them
//!   ([`LoaderArgs::wipe_args`]).

use core::ptr;
use core::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering};

use super::include::param::{KERNBASE, KERNTEXTOFF};
use super::include::pte::NBPD_L4;
use super::pmap::layout::{DIRECT_MAP_START_MASK, PDIR_SLOT_DIRECT, va_sign_neg};
use crate::assert::hal_panic;
use crate::boot::{LoaderArgs, OutOfReach};
use crate::sync::once::OnceStatic;
use crate::vm::pmap::{KernelImage, bootstrapped};
use sysdefs::base::param::PAGE_SIZE;
use sysdefs::base::types::{Paddr, Psize, Vaddr};

/// `BOOTARGC_MAX`: the bytes of the argument list, one page.
pub(super) const BOOTARGC_MAX: usize = PAGE_SIZE;
/// `BAPIV_VECTOR` (`<stand/boot/bootarg.h>`): boot(8) passes a list of `bootarg`s.
const BAPIV_VECTOR: u32 = 0x2;
/// `BAPIV_BMEMMAP`: its memory map is in bytes.
const BAPIV_BMEMMAP: u32 = 0x8;
/// How much physical memory `start` maps in the direct map.
const DIRECT_BOOT_SIZE: u64 = 4 << 30;

/// boot(8)'s words, as `start` takes them off the loader's stack. Atomics, since the assembly
/// writes them: nothing folds a load into the 0 the compiler sees.
#[repr(C)]
pub(super) struct BootWords {
    /// `boothowto`: `RB_*`.
    pub(super) howto: AtomicU32,
    /// `bootdev`: the device boot(8) read the kernel from, `MAKEBOOTDEV`'s packing.
    pub(super) bootdev: AtomicU32,
    /// `bootapiver`: what the loader passes, `BAPIV_*`.
    pub(super) apiver: AtomicU32,
    /// `biosbasemem`: the kilobytes of conventional memory.
    pub(super) cnvmem: AtomicU32,
    /// `esym`: the end of the loaded symbols, a virtual address; 0 without any.
    pub(super) esym: AtomicU64,
    /// `bootinfo_size`: the bytes of the list boot(8) has, which may be more than were copied.
    pub(super) info_size: AtomicU32,
}

/// The one [`BootWords`].
pub(super) static BOOT_WORDS: BootWords = BootWords {
    howto: AtomicU32::new(0),
    bootdev: AtomicU32::new(0),
    apiver: AtomicU32::new(0),
    cnvmem: AtomicU32::new(0),
    esym: AtomicU64::new(0),
    info_size: AtomicU32::new(0),
};

/// `bootinfo[]`: the argument list, copied from the loader's page by `start`.
pub(super) static BOOTINFO: [AtomicU8; BOOTARGC_MAX] = [const { AtomicU8::new(0) }; BOOTARGC_MAX];

/// `pmap_direct_rand`: boot(8)'s random byte, by which the direct map starts at one of 32 slots.
// SAFETY: a section name places the static and nothing else. `.openbsd.randomdata` is the
// section the kernel's linker script gathers into the `PT_OPENBSD_RANDOMIZE` segment, which the
// boot loader fills with random bytes over exactly the segment's file size, before `start`
// runs: any byte is a valid `AtomicU8`, and no Rust access races with the loader. Nobody writes
// it again: `start` and [`direct_base`] read the same value.
#[unsafe(link_section = ".openbsd.randomdata")]
pub(super) static DIRECT_RAND: AtomicU8 = AtomicU8::new(0);

// SAFETY: every name is a label of this crate's own `kernel.ld`, an address the script places in
// the image: zero bytes are behind each reference, so nothing is read or claimed.
unsafe extern "C" {
    /// `__text_start`: the first byte of the image, `start` itself (the script asserts it).
    safe static __text_start: [u8; 0];
    /// `_etext`: the end of the kernel text.
    safe static _etext: [u8; 0];
    /// `__rodata_start`: the first address of the read-only data.
    safe static __rodata_start: [u8; 0];
    /// `_erodata`: the end of the read-only data, page-aligned.
    safe static _erodata: [u8; 0];
    /// `__data_start`: the first address of the data.
    safe static __data_start: [u8; 0];
    /// `_end`: the end of the image, on a 2 MB boundary.
    safe static _end: [u8; 0];
}

/// The address of a script's label.
fn label(l: &'static [u8; 0]) -> Vaddr {
    Vaddr::new(ptr::from_ref(l).addr())
}

/// `pmap_direct_base`: where physical address 0 is in the direct map, as `start` made it.
fn direct_base() -> Vaddr {
    let slot = usize::from(DIRECT_RAND.load(Ordering::Relaxed)) & DIRECT_MAP_START_MASK;
    Vaddr::new(va_sign_neg((PDIR_SLOT_DIRECT + slot) * NBPD_L4))
}

/// What the loader left, as [`LoaderArgs`] lends it.
pub struct BootRecord {
    /// The first page after the bootstrap tables; the spare pages after them are free memory.
    first_avail: u64,
    /// The bytes of the argument list, fewer than [`BOOTARGC_MAX`].
    args: usize,
    /// `esym`: the end of the loaded symbols, 0 without any.
    symbols_end: Vaddr,
    /// `KERNBASE`'s distance to physical 0, wrapping.
    phys_off: usize,
    /// Where physical 0 is in the direct map.
    direct_base: Vaddr,
    /// The physical memory `start` put in the direct map: from 0 to here.
    direct_end: u64,
}

/// The one record, made by [`boot_landing`].
static BOOT: OnceStatic<BootRecord> = OnceStatic::new();

/// The first Rust code (the module's premise): the CPU's descriptor tables, boot(8)'s version and
/// list checked, the record.
/// Its value is `kernel_start`'s argument. Any failure is `panic(9)`: there is no kernel without
/// a memory map, which only that list has.
pub(super) extern "C" fn boot_landing(first_avail: u64) -> LoaderArgs {
    // First, so that an exception from here on says what it was.
    super::gdt::init_boot_cpu();

    // We require the "new" vector form, as well as memory ranges to be given in bytes rather
    // than KB.
    let want = BAPIV_VECTOR | BAPIV_BMEMMAP;
    if BOOT_WORDS.apiver.load(Ordering::Relaxed) & want != want {
        hal_panic(format_args!("invalid /boot"));
    }
    let args = BOOT_WORDS.info_size.load(Ordering::Relaxed) as usize;
    if args >= BOOTARGC_MAX {
        hal_panic(format_args!("boot args too big"));
    }

    let _ = BOOT.set(BootRecord {
        first_avail,
        args,
        symbols_end: Vaddr::new(BOOT_WORDS.esym.load(Ordering::Relaxed) as usize),
        phys_off: KERNBASE.wrapping_neg(),
        direct_base: direct_base(),
        direct_end: DIRECT_BOOT_SIZE,
    });
    match BOOT.get() {
        Some(r) => LoaderArgs::new(r),
        None => hal_panic(format_args!("boot_landing: no record")),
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

    /// [`LoaderArgs::symbols_end`]: `esym`, 0 when boot(8) loaded none. It may be below the
    /// image's end: boot(8) does not know that `_end` is rounded up to 2 MB.
    pub(crate) fn symbols_end(&self) -> Vaddr {
        self.symbols_end
    }

    /// [`LoaderArgs::load_block`]: the image, the symbols and the bootstrap tables, which are in
    /// use. What is free is from its end on ([`LoaderArgs::first_avail`]).
    pub(crate) fn load_block(&self) -> (Paddr, Psize) {
        let start = KERNTEXTOFF - KERNBASE;
        let end = self.first_avail as usize;
        (Paddr::new(start), Psize::new(end - start))
    }

    /// [`LoaderArgs::direct_base`].
    pub(crate) fn direct_base(&self) -> Vaddr {
        self.direct_base
    }

    /// [`LoaderArgs::direct_map`]: `start` mapped the first 4 GB, and only the bootstrap maps
    /// more.
    pub(crate) fn direct_map(&self, start: u64, end: u64) -> bool {
        if bootstrapped() {
            hal_panic(format_args!(
                "direct_map: {start:#x}-{end:#x} after pmap_bootstrap"
            ));
        }
        start <= end && end <= self.direct_end
    }

    /// [`LoaderArgs::read_phys`].
    pub(crate) fn read_phys(&self, pa: u64, dst: &mut [u8]) -> Result<(), OutOfReach> {
        let (block, size) = self.load_block();
        let block = block.as_usize() as u64..(block.as_usize() + size.as_usize()) as u64;
        let end = pa
            .checked_add(dst.len() as u64)
            .filter(|&end| end <= self.direct_end && (end <= block.start || block.end <= pa));
        if bootstrapped() || end.is_none() {
            return Err(OutOfReach);
        }
        let src = ptr::with_exposed_provenance::<u8>(self.direct_base.as_usize() + pa as usize);
        // SAFETY: `src` is `dst.len()` readable bytes: the range, which does not wrap, is in the
        // first 4 GB (checked above), all of them mapped by `start.S` in the direct map, whose
        // entries nothing removes before `pmap_bootstrap`, which has not run (`bootstrapped`, and
        // this CPU is the only one until long after it), nor does it. No Rust object is there:
        // until the bootstrap the program's memory is the image's (its statics, its literals and
        // the boot stack), all in the kernel's block, which is refused, and no allocator has a
        // page yet. So the read races no write and `dst`, a Rust object, does not overlap it. Any
        // byte is a `u8`; neither pointer needs alignment. That it is memory, and not a device's
        // registers, is the loader's word: a load there would have the device's effect and give
        // a number, and break nothing of this program's.
        unsafe { ptr::copy_nonoverlapping(src, dst.as_mut_ptr(), dst.len()) };
        Ok(())
    }
}

/// What `start` made: where the direct map is, and the first address after the bootstrap tables,
/// and so after everything of the kernel's. `None` before the landing.
pub(super) fn started() -> Option<(Vaddr, usize)> {
    BOOT.get().map(|r| (r.direct_base, r.first_avail as usize))
}

/// What only this machine's boot loader passes.
impl LoaderArgs {
    /// `boothowto`.
    pub fn howto(&self) -> u32 {
        BOOT_WORDS.howto.load(Ordering::Relaxed)
    }

    /// `bootdev`.
    pub fn bootdev(&self) -> u32 {
        BOOT_WORDS.bootdev.load(Ordering::Relaxed)
    }

    /// `biosbasemem`: the kilobytes of conventional memory.
    pub fn conventional_kb(&self) -> u32 {
        BOOT_WORDS.cnvmem.load(Ordering::Relaxed)
    }

    /// `first_avail`: the first free physical address after the image, its symbols and the
    /// bootstrap tables.
    pub fn first_avail(&self) -> Paddr {
        Paddr::new(self.record().first_avail as usize)
    }

    /// The bytes of boot(8)'s argument list (`bootinfo[]`, `bootinfo_size` of them) from `at`
    /// on, copied into `dst`; `false`, and `dst` untouched, when it does not hold them all.
    pub fn arg_list(&self, at: usize, dst: &mut [u8]) -> bool {
        let Some(src) = self.args(at, dst.len()) else {
            return false;
        };
        for (d, s) in dst.iter_mut().zip(src) {
            *d = s.load(Ordering::Relaxed);
        }
        true
    }

    /// `explicit_bzero()` of `len` bytes of the list from `at` on: softraid's key, once the
    /// kernel has it. Whatever of the range the list does not hold is nobody's.
    pub fn wipe_args(&self, at: usize, len: usize) {
        for b in BOOTINFO.iter().skip(at).take(len) {
            b.store(0, Ordering::Relaxed);
        }
    }

    /// `len` bytes of the list from `at` on.
    fn args(&self, at: usize, len: usize) -> Option<&'static [AtomicU8]> {
        BOOTINFO[..self.record().args].get(at..at.checked_add(len)?)
    }
}
/* </CODE> */

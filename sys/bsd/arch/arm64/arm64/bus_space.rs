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
 * Copyright (c) 2001-2003 Opsycon AB  (www.opsycon.se / www.opsycon.com)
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
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS
 * OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY
 * DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 */
/* </LICENSES> */

/* <CODE> */
//! Simple generic bus access primitives: `arch/arm64/arm64/bus_space.c`.
//!
//! Upstream: sys/arch/arm64/arm64/bus_space.c @ 3ce1f3f79392
//! LZ: sys/arch/arm64/arm64/bus_space.rs@e8249449d905
//!
//! Status: `wip`. Milestone M2 ports `arm64_bs_tag`, `fdt_cons_bs_tag`, the single-register
//! accessors, `generic_space_map`/`unmap`/`region`/`vaddr`. M12 adds `generic_space_mmap`
//! and the `bus_private`/`_space_mmap` members of `arm64_bs_tag`, for the bridges that copy
//! it (`simplebus`, `pciecam`). The raw-multi accessors arrive with their drivers.
//!
//! ## Deviations
//! - `generic_space_map` maps through the kernel's `kernel::vm::km::map_device`
//!   (`pmap_kenter_cache` per page, by `hal`'s token) in the kernel half, from the `vmmap`
//!   window below `virtual_avail` (`VMMAP_SIZE`, 4 MiB) while it has room; the C's
//!   `km_alloc(kv_any)` takes every range from `kernel_map`. Before `uvm_km_init` (the early
//!   console of `consinit`, which the C maps with `pmap_bootstrap_bs_map`, stealing
//!   `virtual_avail` without a bound) only the window serves, and by `consinit` the PL011's
//!   page and what mapped before it leave about 2 MiB of it (554 pages, counted at
//!   N7.9ac0's review): a console frame buffer larger than that (1024x768 at 32 bpp is
//!   already 3 MiB) is not mapped, simplefb's early console stays off, and `simplefb_attach`
//!   later takes the console over with the early console's backing store unwritten (the
//!   failure the redesign below describes). QEMU's `ramfb` (800x600, 1.83 MiB) fits; the
//!   kernel's simplefb (N7.9a/c, `simplefb_cnattach`) owns the rest.
//! - From `uvm_km_init` on, a mapping that no longer fits in the `vmmap` window (a PCIe ECAM
//!   region is 256 MiB) takes its virtual range from `km_alloc(kv_any, kp_none, kd_nowait)`,
//!   as the C does for every mapping, and `generic_space_unmap` gives such a range back with
//!   `km_free`.
//! - From `pmap_bootstrap` on (the early console's map included) the flags map to three of
//!   the four memory types the C uses, as LZ wrote it: `BUS_SPACE_MAP_CACHEABLE` to
//!   write-back, `BUS_SPACE_MAP_PREFETCHABLE` to Device-nGnRE
//!   (`hal::dev::mmio::DevCache::Posted`) and anything else to Device-nGnRnE. The C
//!   (`bus_space.c`, `generic_space_map`) lets the later flag win: `BUS_SPACE_MAP_PREFETCHABLE`
//!   maps normal uncached memory (`PMAP_CACHE_CI`, `DevCache::Uncached`) and
//!   `BUS_SPACE_MAP_POSTED` Device-nGnRE, which LZ ignores; its early console asks
//!   `PMAP_CACHE_CI` too (`machdep.c`'s `pmap_bootstrap_bs_map`), where this one now gets
//!   Device-nGnRE (Device-nGnRnE through LZ's identity block before N7.9ac0). Kept because
//!   every boot maps through it (simplefb's frame buffer and the PCI BARs ask
//!   `BUS_SPACE_MAP_PREFETCHABLE`); closed when the kernel's bus maps translate the flags,
//!   simplebus's at N7.2b and pciecam's at N7.5 (docs/ZERO_UNSAFE.md 0.11, `struct
//!   bus_space`).
//!
//! ## Redesign
//! - LZ mapped nothing before `pmap_init`: `generic_space_map` returned the physical address
//!   as the handle when the range lay in the first GiB, the boot glue's identity device map
//!   in `TTBR0_EL1` (`machdep.rs`, `BOOTSTRAP_DEVICE_MAP_SIZE`), and `unported!` beyond it.
//!   Both failed the one caller that maps that early, simplefb's early console
//!   (`simplefb_init_cons`, from `consinit` when `stdout-path` names the frame buffer: the
//!   boot loader's `set tty fb0`). A frame buffer in RAM, above the first GiB (QEMU's
//!   `ramfb`), was refused, so no console attached at boot and `simplefb_attach` later took
//!   the console over with the early console's backing store still zeroed (character 0,
//!   below the font's first: `rasops32_putchar`'s "attempt to subtract with overflow", then
//!   a panic whose own console output faulted again until the stack ran out); one below it
//!   would have been drawn through the lower half that `pmap_init` gives to user address
//!   spaces (`hal::arch::arm64::pmap::init_lower_half`). Now every map goes through
//!   `map_device`, which serves from `pmap_bootstrap` on (the kernel's pluart(4) console maps
//!   there too), in the kernel half as the C's `pmap_bootstrap_bs_map` and
//!   `generic_space_map`; the flags take effect before `pmap_init` as after it.

use core::ptr;

use crate::arch::arm64::include::bus::{
    BUS_SPACE_MAP_CACHEABLE, BUS_SPACE_MAP_PREFETCHABLE, BusSpace, BusSpaceHandle,
};
use crate::arch::arm64::include::vmparam::VM_MIN_KERNEL_ADDRESS;
use crate::kern::vm_bsd::km_free;
use crate::machine::bus::{BusAddr, BusSize};
use crate::machine::pmap::{pmap_kernel, pmap_kremove, pmap_update};
use crate::sys::errno::Errno;
use crate::sys::types::{Off, Paddr, Vaddr, Vsize};
use hal::arch::arm64::pmap::VMMAP_SIZE;
use hal::dev::mmio::{DevCache, Untyped};
use hal::vm::param::{round_page, trunc_page};
use kernel::vm::km::{KP_NONE, KV_ANY, map_device};

/// `arm64_bs_tag`: the one bus space of the machine.
pub static ARM64_BS_TAG: BusSpace = BusSpace {
    bus_base: 0, // XXX
    bus_private: ptr::null_mut(),
    _space_read_1: generic_space_read_1,
    _space_write_1: generic_space_write_1,
    _space_read_2: generic_space_read_2,
    _space_write_2: generic_space_write_2,
    _space_read_4: generic_space_read_4,
    _space_write_4: generic_space_write_4,
    _space_read_8: generic_space_read_8,
    _space_write_8: generic_space_write_8,
    _space_map: generic_space_map,
    _space_unmap: generic_space_unmap,
    _space_subregion: generic_space_region,
    _space_vaddr: generic_space_vaddr,
    _space_mmap: generic_space_mmap,
};

/// `fdt_cons_bs_tag`: the tag the device-tree console attach uses.
pub static FDT_CONS_BS_TAG: &BusSpace = &ARM64_BS_TAG;

/// `generic_space_read_1`.
pub fn generic_space_read_1(_t: &'static BusSpace, h: BusSpaceHandle, o: BusSize) -> u8 {
    // SAFETY: `h` came from `generic_space_map`, which mapped the device at it.
    unsafe { ptr::read_volatile((h.0 + o) as *const u8) }
}

/// `generic_space_read_2`.
pub fn generic_space_read_2(_t: &'static BusSpace, h: BusSpaceHandle, o: BusSize) -> u16 {
    // SAFETY: as for `generic_space_read_1`.
    unsafe { ptr::read_volatile((h.0 + o) as *const u16) }
}

/// `generic_space_read_4`.
pub fn generic_space_read_4(_t: &'static BusSpace, h: BusSpaceHandle, o: BusSize) -> u32 {
    // SAFETY: as for `generic_space_read_1`.
    unsafe { ptr::read_volatile((h.0 + o) as *const u32) }
}

/// `generic_space_read_8`.
pub fn generic_space_read_8(_t: &'static BusSpace, h: BusSpaceHandle, o: BusSize) -> u64 {
    // SAFETY: as for `generic_space_read_1`.
    unsafe { ptr::read_volatile((h.0 + o) as *const u64) }
}

/// `generic_space_write_1`.
pub fn generic_space_write_1(_t: &'static BusSpace, h: BusSpaceHandle, o: BusSize, v: u8) {
    // SAFETY: as for `generic_space_read_1`.
    unsafe { ptr::write_volatile((h.0 + o) as *mut u8, v) }
}

/// `generic_space_write_2`.
pub fn generic_space_write_2(_t: &'static BusSpace, h: BusSpaceHandle, o: BusSize, v: u16) {
    // SAFETY: as for `generic_space_read_1`.
    unsafe { ptr::write_volatile((h.0 + o) as *mut u16, v) }
}

/// `generic_space_write_4`.
pub fn generic_space_write_4(_t: &'static BusSpace, h: BusSpaceHandle, o: BusSize, v: u32) {
    // SAFETY: as for `generic_space_read_1`.
    unsafe { ptr::write_volatile((h.0 + o) as *mut u32, v) }
}

/// `generic_space_write_8`.
pub fn generic_space_write_8(_t: &'static BusSpace, h: BusSpaceHandle, o: BusSize, v: u64) {
    // SAFETY: as for `generic_space_read_1`.
    unsafe { ptr::write_volatile((h.0 + o) as *mut u64, v) }
}

/// `generic_space_map`: maps `[offs, offs + size)` as device memory in the kernel half, from
/// `pmap_bootstrap` on (the C's `pmap_bootstrap_bs_map` during `consinit`, its
/// `generic_space_map` afterwards; see the module's deviations).
///
/// # Safety
///
/// As for `machine::bus::BusSpace::bus_space_map`.
pub unsafe fn generic_space_map(
    _t: &'static BusSpace,
    offs: BusAddr,
    size: BusSize,
    flags: u32,
) -> Result<BusSpaceHandle, Errno> {
    // The C: startpa = trunc_page(bpa); endpa = round_page(bpa + size); va = km_alloc(endpa
    // - startpa, &kv_any, &kp_none, &kd_nowait); pmap_kenter_cache each page. Here the kernel
    // map's owner chooses the range (the `vmmap` window, then `km_alloc`) and `hal`'s token
    // enters the pages (`kernel::vm::km::map_device`); the handle is the block's address.
    // LZ's translation of the flags, kept (see the module's deviations).
    let cache = if flags & BUS_SPACE_MAP_CACHEABLE != 0 {
        DevCache::Cacheable
    } else if flags & BUS_SPACE_MAP_PREFETCHABLE != 0 {
        DevCache::Posted
    } else {
        DevCache::Device
    };
    map_device::<Untyped>(Paddr::new(offs), size, cache).map(|m| BusSpaceHandle(m.into_legacy_va()))
}

/// `generic_space_unmap`: releases a mapping (`pmap_kremove`, and `km_free` for a range beyond
/// the `vmmap` window).
pub fn generic_space_unmap(_t: &'static BusSpace, bsh: BusSpaceHandle, size: BusSize) {
    // Every handle `generic_space_map` makes is in the kernel half (since N7.9ac0 there is no
    // identity handle any more). LZ's guard, kept for a handle below it, which was never
    // mapped here (a softc's handle still zero): nothing to release, where the C would pass
    // it to `pmap_kremove` and `km_free` as it is.
    if bsh.0 >= VM_MIN_KERNEL_ADDRESS {
        // pmap_kremove(va, endva - va), km_free: the vmmap range is not reused.
        let va = trunc_page(bsh.0);
        let endva = round_page(bsh.0 + size);
        // SAFETY: a range `generic_space_map` entered.
        unsafe { pmap_kremove(Vaddr::new(va), Vsize::new(endva - va)) };
        pmap_update(pmap_kernel());
        // A range beyond the vmmap window came from km_alloc.
        if va >= VM_MIN_KERNEL_ADDRESS + VMMAP_SIZE
            && let Some(kva) = core::ptr::NonNull::new(va as *mut u8)
        {
            km_free(kva, endva - va, &KV_ANY, &KP_NONE);
        }
    }
}

/// `generic_space_region`: a handle for `[offset, offset + size)` of an existing mapping.
pub fn generic_space_region(
    _t: &'static BusSpace,
    bsh: BusSpaceHandle,
    offset: BusSize,
    _size: BusSize,
) -> Result<BusSpaceHandle, Errno> {
    Ok(BusSpaceHandle(bsh.0 + offset))
}

/// `generic_space_vaddr`: the kernel virtual address behind a handle.
pub fn generic_space_vaddr(_t: &'static BusSpace, h: BusSpaceHandle) -> *mut u8 {
    h.0 as *mut u8
}

/// `generic_space_mmap`: the bus address is the physical address.
pub fn generic_space_mmap(
    _t: &'static BusSpace,
    addr: BusAddr,
    off: Off,
    _prot: i32,
    _flags: i32,
) -> Option<Paddr> {
    Some(Paddr::new(addr.wrapping_add(off as usize)))
}
/* </CODE> */

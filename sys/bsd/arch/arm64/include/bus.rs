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
 * Copyright (c) 2003-2004 Opsycon AB Sweden.  All rights reserved.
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
/* </LICENSES> */

/* <CODE> */
//! arm64 `<machine/bus.h>`: the bus access methods as a table of functions.
//!
//! Upstream: sys/arch/arm64/include/bus.h @ 3ce1f3f79392
//!
//! Status: `wip`. Milestone M2 ports `struct bus_space` with the single-register accessors,
//! map, unmap, subregion and vaddr, the `BUS_SPACE_MAP_*` flags and `bus_space_barrier`. The
//! raw-multi accessors arrive with the drivers that use them. M12 adds `bus_private` and
//! `_space_mmap` (`bus_space_mmap`), for the bridges that translate a child bus's addresses
//! (`simplebus`, `pciecam`). M16f adds the `bus_space_read_8`/`bus_space_write_8` macros as
//! free functions, for `agintc.c` (the machine contract has no 8-byte accessor: amd64's
//! drivers split such registers in two).
//! M7b added `bus_dma`: the `BUS_DMA_*` and `BUS_DMASYNC_*` flags, `bus_dma_segment_t`,
//! `struct bus_dma_tag` and `struct bus_dmamap`, whose functions were `arm64/bus_dma.rs`.
//! Since N7.11c arm64's DMA is the kernel's own tag (`kernel::dev::arm64::bus_dma`, the flags
//! and types of `kernel::dev::bus_dma`), and N7.14a deleted this half with arm64's legacy
//! `impl BusDma` (the machine contract's `BusDma` is amd64's alone, cfg `machine_x86`).
//!
//! ## Deviations
//! - A tag is a `&'static BusSpace` (C: `bus_space_tag_t`, a pointer to the table).
//! - `_space_map` is an `unsafe fn`, as in the machine contract.

use core::arch::asm;
use core::ffi::c_void;

use crate::machine::bus::{BusAddr, BusSize};
use crate::sys::errno::Errno;
use crate::sys::types::{Off, Paddr};

/// `BUS_SPACE_MAP_CACHEABLE`.
pub const BUS_SPACE_MAP_CACHEABLE: u32 = 0x01;
/// `BUS_SPACE_MAP_POSTED`: device memory with posted writes (nGnRE).
pub const BUS_SPACE_MAP_POSTED: u32 = 0x02;
/// `BUS_SPACE_MAP_LINEAR`.
pub const BUS_SPACE_MAP_LINEAR: u32 = 0x04;
/// `BUS_SPACE_MAP_PREFETCHABLE`.
pub const BUS_SPACE_MAP_PREFETCHABLE: u32 = 0x08;

/// `bus_space_handle_t`: the kernel virtual address of a mapped region, only ever produced by
/// `_space_map` or `_space_subregion`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BusSpaceHandle(pub(in crate::arch::arm64) usize);

/// `struct bus_space` (`bus_space_t`): one bus's access methods.
///
/// `Clone`/`Copy` for the bridges that copy their parent's tag and override `_space_map` and
/// `_space_mmap` (the C's `memcpy(&sc->sc_bus, sc->sc_iot, sizeof(sc->sc_bus))`).
#[derive(Clone, Copy)]
pub struct BusSpace {
    /// `bus_base`: the bus's base address.
    pub bus_base: BusAddr,
    /// `bus_private`: the bridge's softc, for its overridden functions; NULL in
    /// `arm64_bs_tag`.
    pub bus_private: *mut c_void,
    /// `_space_read_1`.
    pub _space_read_1: fn(&'static BusSpace, BusSpaceHandle, BusSize) -> u8,
    /// `_space_write_1`.
    pub _space_write_1: fn(&'static BusSpace, BusSpaceHandle, BusSize, u8),
    /// `_space_read_2`.
    pub _space_read_2: fn(&'static BusSpace, BusSpaceHandle, BusSize) -> u16,
    /// `_space_write_2`.
    pub _space_write_2: fn(&'static BusSpace, BusSpaceHandle, BusSize, u16),
    /// `_space_read_4`.
    pub _space_read_4: fn(&'static BusSpace, BusSpaceHandle, BusSize) -> u32,
    /// `_space_write_4`.
    pub _space_write_4: fn(&'static BusSpace, BusSpaceHandle, BusSize, u32),
    /// `_space_read_8`.
    pub _space_read_8: fn(&'static BusSpace, BusSpaceHandle, BusSize) -> u64,
    /// `_space_write_8`.
    pub _space_write_8: fn(&'static BusSpace, BusSpaceHandle, BusSize, u64),
    /// `_space_map`.
    pub _space_map:
        unsafe fn(&'static BusSpace, BusAddr, BusSize, u32) -> Result<BusSpaceHandle, Errno>,
    /// `_space_unmap`.
    pub _space_unmap: fn(&'static BusSpace, BusSpaceHandle, BusSize),
    /// `_space_subregion`.
    pub _space_subregion:
        fn(&'static BusSpace, BusSpaceHandle, BusSize, BusSize) -> Result<BusSpaceHandle, Errno>,
    /// `_space_vaddr`.
    pub _space_vaddr: fn(&'static BusSpace, BusSpaceHandle) -> *mut u8,
    /// `_space_mmap`: the physical address `mmap(2)` may map for `addr + off`, `None` for
    /// the C's `-1`.
    pub _space_mmap: fn(&'static BusSpace, BusAddr, Off, i32, i32) -> Option<Paddr>,
}

// SAFETY: a tag is written once, by `bus_space.c`'s static initialiser or by its bridge's
// attach before the tag is handed to any child, and only read afterwards; `bus_private` is
// only dereferenced by that bridge's own functions.
unsafe impl Sync for BusSpace {}
// SAFETY: as above.
unsafe impl Send for BusSpace {}

/// Two tags are equal when they are the same bus space: the C compares `bus_space_tag_t`
/// pointers (`com_attach_subr`'s `sc->sc_iot == comconsiot`).
impl PartialEq for BusSpace {
    fn eq(&self, other: &Self) -> bool {
        core::ptr::eq(self, other)
    }
}

/// `bus_space_read_8(t, h, o)`: the 8-byte register at `o` of `h`, through the tag.
pub fn bus_space_read_8(t: &'static BusSpace, h: BusSpaceHandle, o: BusSize) -> u64 {
    (t._space_read_8)(t, h, o)
}

/// `bus_space_write_8(t, h, o, v)`: writes `v` to the 8-byte register at `o` of `h`.
pub fn bus_space_write_8(t: &'static BusSpace, h: BusSpaceHandle, o: BusSize, v: u64) {
    (t._space_write_8)(t, h, o, v)
}

/// `bus_space_mmap(t, a, o, p, f)`: the physical address of byte `o` of the bus address
/// `a`, for `mmap(2)` of a device; `None` for the C's `-1`.
pub fn bus_space_mmap(t: &'static BusSpace, a: BusAddr, o: Off, p: i32, f: i32) -> Option<Paddr> {
    (t._space_mmap)(t, a, o, p, f)
}

/// `bus_space_copy_2`: `c` 16-bit locations from `h1 + o1` to `h2 + o2`, always forward
/// (overlapping ranges with the destination after the source are not a move), through the
/// handles' virtual addresses whatever the tag, as the C's inline function does.
pub fn bus_space_copy_2(
    _t: &'static BusSpace,
    h1: BusSpaceHandle,
    o1: BusSize,
    h2: BusSpaceHandle,
    o2: BusSize,
    c: usize,
) {
    let (s, d) = (h1.0 + o1, h2.0 + o2);
    for i in 0..c {
        // SAFETY: both handles come from `_space_map`/`_space_subregion`, which mapped the
        // device ranges at these virtual addresses; the caller's offsets and count stay in
        // its mappings, as in C.
        unsafe {
            let v = core::ptr::read_volatile((s + 2 * i) as *const u16);
            core::ptr::write_volatile((d + 2 * i) as *mut u16, v);
        }
    }
}

/// `bus_space_barrier`: a full system barrier (`dsb sy`), whatever the flags.
pub fn bus_space_barrier(
    _t: &'static BusSpace,
    _h: BusSpaceHandle,
    _offset: BusSize,
    _length: BusSize,
    _flags: u32,
) {
    // SAFETY: a barrier orders memory accesses and touches nothing else.
    unsafe { asm!("dsb sy", options(nostack, preserves_flags)) };
}
/* </CODE> */

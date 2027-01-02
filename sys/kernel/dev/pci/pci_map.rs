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
 * Copyright (c) 1998, 2000 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Charles M. Hannum; by William R. Studenmund; by Jason R. Thorpe.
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
/* </LICENSES> */

/* <CODE> */
//! PCI device mapping: `dev/pci/pci_map.c`. Decodes a device's base address registers
//! (BARs) and places a region the firmware left unassigned.
//!
//! Upstream: sys/dev/pci/pci_map.c @ 3ce1f3f79392
//! LZ: sys/dev/pci/pci_map.rs@e8249449d905
//!
//! Section 6.2.5.1 of the PCI specification, "Address Maps", says that firmware should
//! already have mapped the device in a reasonable way, and that a device which wants `2^n`
//! bytes hardwires the bottom `n` address bits to 0: writing all ones while the decoder is
//! disabled and reading back gives the size.
//!
//! ## Deviations
//! - The `basep`/`sizep`/`flagsp` out pointers are return values: `obsd_pci_io_find`,
//!   `obsd_pci_mem_find` and `pci_mapreg_info` return `(base, size, prefetchable)`,
//!   `pci_mapreg_assign` `(base, size)`, and `pci_mapreg_probe` the type bits (`None` for an
//!   unimplemented register).
//! - The "bad request" panics happen with or without `DIAGNOSTIC`, as in C; the `DEBUG`
//!   printfs are compiled under feature `debug`.
//! - `PCI_IO_START`, `PCI_MEM_START` and their ends are each machine's (`machine::pci_machdep`);
//!   arm64's are the C's `#ifndef` defaults.
//! - amd64's `bus_space_map` takes the addresses from `iomem_ex`: [`map_window`] does, and
//!   [`pci_mapreg_unmap`] gives them back.
//! - [`pci_mapreg_map`] fails with the host's or the mapping's error (`ENXIO` for a BAR no
//!   window of the host holds, `ENOMEM`, `EINVAL`) where the C returns `1` for a
//!   `bus_space_map` that failed; every caller tests the answer against 0 only. Stricter
//!   than the C: a BAR (or `maxsize`) shorter than the registers `R` names (`R::SIZE`) is
//!   refused with `EINVAL` before any space is taken (`km::map_device`), where the C maps it
//!   and the driver reads past the mapping (or, for ports, past the range).
//!
//! ## Redesign
//! - N7.5a: written in the kernel beside `bsd`'s (which the image uses until N7.5d). The
//!   configuration accesses are the host's methods ([`PciChipset::conf_read`], ...) where LZ
//!   called the machine's free functions; the `splhigh()`/`splx()` pairs around the sizing
//!   are one `SplGuard` scope each, the same span.
//! - `flagsp` (`BUS_SPACE_MAP_PREFETCHABLE` or 0) is a `bool`: the kernel maps through
//!   `hal::dev::mmio`, whose cache attribute the caller chooses from it; the bus space flag
//!   is not the kernel's.
//! - `pci_mapreg_assign` takes the bus's windows as counted extents ([`ExtentHandle`]) and
//!   calls the extent's own `alloc_subregion`.
//! - `pci_mapreg_map` (N7.10a.h, its first users the USB controllers' fronts): the C picks
//!   the bus space tag (`pa_iot` or `pa_memt`), whose map is the host's `_space_map`
//!   override (the window's translation, then the parent's map), and hands back the tag, the
//!   handle, the base and the size through out pointers. Here the host translates the BAR
//!   ([`PciChipset::translate`], in the space the type names) and `km::map_device` maps it,
//!   so the answer is the typed mapping (`hal::dev::mmio::Mmio`, whose length is the C's
//!   `*sizep`) and the BAR's base; the C's `flags` are the mapping's cache attribute
//!   (`DevCache`: `BUS_SPACE_MAP_PREFETCHABLE` is `Uncached`, 0 `Device`). The caller gives
//!   the mapping back with [`pci_mapreg_unmap`] (`bus_space_unmap`).
//! - `pci_mapreg_map_regs` (N10.3.2; uhci(4) first) is the same call for a driver whose
//!   registers may be behind an I/O BAR: the C's tag says at run time whether the handle is
//!   memory or a port, so the answer here is either (`hal::dev::regs::BusRegs`). An I/O BAR is a
//!   range of ports where the host says that its I/O space is the CPU's ports
//!   ([`PciChipset::io_is_ports`], amd64), and a mapping of the host's window everywhere else;
//!   [`pci_mapreg_unmap_regs`] gives either back.
//!   [`pci_mapreg_map`] stays for registers that are memory on every machine; of an I/O BAR
//!   behind ports it is refused, by the host's `translate` (`ENXIO`).

use hal::cpu::intr::splhigh;
use hal::dev::mmio::{DevCache, Mmio, RegBlock};
use hal::dev::regs::BusRegs;
use sysdefs::base::errno::Errno;

use crate::assert::kpanic;
pub use crate::dev::machine::pci_machdep::{PCI_IO_END, PCI_IO_START, PCI_MEM_END, PCI_MEM_START};
use crate::dev::pci::pcireg::{
    _pci_mapreg_typebits, PCI_COMMAND_IO_ENABLE, PCI_COMMAND_MASTER_ENABLE, PCI_COMMAND_MEM_ENABLE,
    PCI_COMMAND_STATUS_REG, PCI_MAPREG_END, PCI_MAPREG_MEM_ADDR_MASK, PCI_MAPREG_MEM_TYPE_32BIT,
    PCI_MAPREG_MEM_TYPE_32BIT_1M, PCI_MAPREG_MEM_TYPE_64BIT, PCI_MAPREG_START, PCI_MAPREG_TYPE,
    PCI_MAPREG_TYPE_IO, PCI_MAPREG_TYPE_MEM, pci_mapreg_io_addr, pci_mapreg_io_size,
    pci_mapreg_mem_prefetchable, pci_mapreg_mem_size, pci_mapreg_mem_type, pci_mapreg_mem64_addr,
    pci_mapreg_mem64_size,
};
use crate::dev::pci::pcivar::{
    PCI_FLAGS_IO_ENABLED, PCI_FLAGS_MEM_ENABLED, PciArgs, PciChipset, PciSpace, Pcireg, Pcitag,
};
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
use crate::dev::pio;
use crate::vm::km;

/// `printf` under `DEBUG`.
macro_rules! debug_printf {
    ($($arg:tt)*) => {
        #[cfg(feature = "debug")]
        crate::base::prf::printf(format_args!($($arg)*));
    };
}

/// `obsd_pci_io_find`: the base and size of the I/O BAR at `reg` (never prefetchable).
pub fn obsd_pci_io_find(
    pc: &dyn PciChipset,
    tag: Pcitag,
    reg: i32,
    _type_: Pcireg,
) -> Result<(u64, u64, bool), Errno> {
    // Can't check reg >= PCI_MAPREG_END: some devices have mapping registers way out in
    // left field.
    if reg < PCI_MAPREG_START || reg & 3 != 0 {
        kpanic(format_args!("pci_io_find: bad request"));
    }

    // Write all 1s while the device is disabled and see what we get back.
    let (address, mask) = {
        let _s = splhigh();
        let csr = pc.conf_read(tag, PCI_COMMAND_STATUS_REG);
        if csr & PCI_COMMAND_IO_ENABLE != 0 {
            pc.conf_write(tag, PCI_COMMAND_STATUS_REG, csr & !PCI_COMMAND_IO_ENABLE);
        }
        let address = pc.conf_read(tag, reg);
        pc.conf_write(tag, reg, 0xffff_ffff);
        let mask = pc.conf_read(tag, reg);
        pc.conf_write(tag, reg, address);
        if csr & PCI_COMMAND_IO_ENABLE != 0 {
            pc.conf_write(tag, PCI_COMMAND_STATUS_REG, csr);
        }
        (address, mask)
    };

    if PCI_MAPREG_TYPE(address) != PCI_MAPREG_TYPE_IO {
        debug_printf!("pci_io_find: expected type i/o, found mem\n");
        return Err(Errno::EINVAL);
    }

    if pci_mapreg_io_size(mask) == 0 {
        debug_printf!("pci_io_find: void region\n");
        return Err(Errno::ENOENT);
    }

    Ok((
        u64::from(pci_mapreg_io_addr(address)),
        u64::from(pci_mapreg_io_size(mask)),
        false,
    ))
}

/// `obsd_pci_mem_find`: the base, size and prefetchability of the memory BAR at `reg` (and
/// `reg + 4` for a 64-bit one).
pub fn obsd_pci_mem_find(
    pc: &dyn PciChipset,
    tag: Pcitag,
    reg: i32,
    type_: Pcireg,
) -> Result<(u64, u64, bool), Errno> {
    let is64bit = pci_mapreg_mem_type(type_) == PCI_MAPREG_MEM_TYPE_64BIT;

    // Can't check reg >= PCI_MAPREG_END (see obsd_pci_io_find).
    if reg < PCI_MAPREG_START || reg & 3 != 0 {
        kpanic(format_args!("pci_mem_find: bad request"));
    }

    if is64bit && reg + 4 >= PCI_MAPREG_END {
        kpanic(format_args!("pci_mem_find: bad 64-bit request"));
    }

    // Write all 1s while the device is disabled and see what we get back.
    let (address, mask, address1, mask1) = {
        let _s = splhigh();
        let csr = pc.conf_read(tag, PCI_COMMAND_STATUS_REG);
        if csr & PCI_COMMAND_MEM_ENABLE != 0 {
            pc.conf_write(tag, PCI_COMMAND_STATUS_REG, csr & !PCI_COMMAND_MEM_ENABLE);
        }
        let address = pc.conf_read(tag, reg);
        pc.conf_write(tag, reg, PCI_MAPREG_MEM_ADDR_MASK);
        let mask = pc.conf_read(tag, reg);
        pc.conf_write(tag, reg, address);
        let (mut address1, mut mask1): (Pcireg, Pcireg) = (0, 0xffff_ffff);
        if is64bit {
            address1 = pc.conf_read(tag, reg + 4);
            pc.conf_write(tag, reg + 4, 0xffff_ffff);
            mask1 = pc.conf_read(tag, reg + 4);
            pc.conf_write(tag, reg + 4, address1);
        }
        if csr & PCI_COMMAND_MEM_ENABLE != 0 {
            pc.conf_write(tag, PCI_COMMAND_STATUS_REG, csr);
        }
        (address, mask, address1, mask1)
    };

    if PCI_MAPREG_TYPE(address) != PCI_MAPREG_TYPE_MEM {
        debug_printf!("pci_mem_find: expected type mem, found i/o\n");
        return Err(Errno::EINVAL);
    }
    if type_ != u32::MAX && pci_mapreg_mem_type(address) != pci_mapreg_mem_type(type_) {
        debug_printf!(
            "pci_mem_find: expected mem type {:08x}, found {:08x}\n",
            pci_mapreg_mem_type(type_),
            pci_mapreg_mem_type(address)
        );
        return Err(Errno::EINVAL);
    }

    let waddress = (u64::from(address1) << 32) | u64::from(address);
    let wmask = (u64::from(mask1) << 32) | u64::from(mask);

    if (is64bit && pci_mapreg_mem64_size(wmask) == 0)
        || (!is64bit && pci_mapreg_mem_size(mask) == 0)
    {
        debug_printf!("pci_mem_find: void region\n");
        return Err(Errno::ENOENT);
    }

    match pci_mapreg_mem_type(address) {
        // The C's case of a 64-bit register on a platform with 32-bit addressing
        // needs nothing here: `bus_addr_t` is 64 bits on both machines.
        PCI_MAPREG_MEM_TYPE_32BIT | PCI_MAPREG_MEM_TYPE_32BIT_1M | PCI_MAPREG_MEM_TYPE_64BIT => {}
        _ => {
            debug_printf!("pci_mem_find: reserved mapping register type\n");
            return Err(Errno::EINVAL);
        }
    }

    // sizeof(u_int64_t) == sizeof(bus_addr_t): the 64-bit decoding.
    Ok((
        pci_mapreg_mem64_addr(waddress),
        pci_mapreg_mem64_size(wmask),
        pci_mapreg_mem_prefetchable(address),
    ))
}

/// `pci_mapreg_type`: the type bits of the BAR at `reg`.
pub fn pci_mapreg_type(pc: &dyn PciChipset, tag: Pcitag, reg: i32) -> Pcireg {
    _pci_mapreg_typebits(pc.conf_read(tag, reg))
}

/// `pci_mapreg_probe`: the type bits of the BAR at `reg`, `None` when the register is not
/// implemented.
pub fn pci_mapreg_probe(pc: &dyn PciChipset, tag: Pcitag, reg: i32) -> Option<Pcireg> {
    let (address, mask) = {
        let _s = splhigh();
        let csr = pc.conf_read(tag, PCI_COMMAND_STATUS_REG);
        let decode = PCI_COMMAND_IO_ENABLE | PCI_COMMAND_MEM_ENABLE;
        if csr & decode != 0 {
            pc.conf_write(tag, PCI_COMMAND_STATUS_REG, csr & !decode);
        }
        let address = pc.conf_read(tag, reg);
        pc.conf_write(tag, reg, 0xffff_ffff);
        let mask = pc.conf_read(tag, reg);
        pc.conf_write(tag, reg, address);
        if csr & decode != 0 {
            pc.conf_write(tag, PCI_COMMAND_STATUS_REG, csr);
        }
        (address, mask)
    };

    if mask == 0 {
        // unimplemented mapping register
        return None;
    }

    Some(_pci_mapreg_typebits(address))
}

/// `pci_mapreg_info`: the base, size and prefetchability of the BAR at `reg` of type
/// `type_`.
pub fn pci_mapreg_info(
    pc: &dyn PciChipset,
    tag: Pcitag,
    reg: i32,
    type_: Pcireg,
) -> Result<(u64, u64, bool), Errno> {
    if PCI_MAPREG_TYPE(type_) == PCI_MAPREG_TYPE_IO {
        obsd_pci_io_find(pc, tag, reg, type_)
    } else {
        obsd_pci_mem_find(pc, tag, reg, type_)
    }
}

/// `pci_mapreg_assign`: the BAR's base and size, a BAR the firmware left at 0 placed in the
/// bus's window, with decoding and bus mastering enabled.
pub fn pci_mapreg_assign(pa: &PciArgs, reg: i32, type_: Pcireg) -> Result<(u64, u64), Errno> {
    let place = pci_mapreg_place(pa, reg, type_)?;
    let decode = if PCI_MAPREG_TYPE(type_) == PCI_MAPREG_TYPE_IO {
        PCI_COMMAND_IO_ENABLE
    } else {
        PCI_COMMAND_MEM_ENABLE
    };
    // XXX Should this only be done for devices that do DMA?
    pci_command_enable(pa, decode | PCI_COMMAND_MASTER_ENABLE);
    Ok(place)
}

/// The bits `on` of the function's command word, set.
pub(super) fn pci_command_enable(pa: &PciArgs, on: Pcireg) {
    let csr = pa.pc.conf_read(pa.tag, PCI_COMMAND_STATUS_REG);
    pa.pc.conf_write(pa.tag, PCI_COMMAND_STATUS_REG, csr | on);
}

/// [`pci_mapreg_assign`]'s first half: the BAR's base and size, placed if the firmware left it at 0.
pub(super) fn pci_mapreg_place(pa: &PciArgs, reg: i32, type_: Pcireg) -> Result<(u64, u64), Errno> {
    let pc = pa.pc;
    let (mut base, size, _) = pci_mapreg_info(pc, pa.tag, reg, type_)?;
    // !__sparc64__
    if base == 0 {
        let (ex, start, end) = if PCI_MAPREG_TYPE(type_) == PCI_MAPREG_TYPE_IO {
            (pa.ioex.as_ref(), PCI_IO_START, PCI_IO_END)
        } else {
            (pa.memex.as_ref(), PCI_MEM_START, PCI_MEM_END)
        };
        // disabled because of invalid BAR
        let Some(ex) = ex else {
            return Err(Errno::EINVAL);
        };
        let start = start.max(ex.ex_start);
        let end = end.min(ex.ex_end);
        let Ok(b) = ex.alloc_subregion(start, end, size, size, 0, 0, 0) else {
            return Err(Errno::EINVAL);
        };
        base = b;

        pc.conf_write(pa.tag, reg, base as Pcireg);
        if pci_mapreg_mem_type(type_) == PCI_MAPREG_MEM_TYPE_64BIT {
            pc.conf_write(pa.tag, reg + 4, (base >> 32) as Pcireg);
        }
    }
    Ok((base, size))
}

/// What of a BAR [`pci_mapreg_map`] and [`pci_mapreg_map_regs`] map: the BAR at `reg` assigned
/// ([`pci_mapreg_assign`]), its space, its base and how much of it, at most `maxsize` bytes (0:
/// all). `EINVAL` when the bus does not decode that space, asked after the assignment as in C.
fn pci_mapreg_window(
    pa: &PciArgs,
    reg: i32,
    type_: Pcireg,
    maxsize: u64,
) -> Result<(PciSpace, u64, u64), Errno> {
    let (base, mut size) = pci_mapreg_assign(pa, reg, type_)?;

    let (space, enabled) = if PCI_MAPREG_TYPE(type_) == PCI_MAPREG_TYPE_IO {
        (PciSpace::Io, PCI_FLAGS_IO_ENABLED)
    } else {
        (PciSpace::Mem, PCI_FLAGS_MEM_ENABLED)
    };
    if pa.flags & enabled == 0 {
        return Err(Errno::EINVAL);
    }

    // The caller can request limitation of the mapping's size.
    if maxsize != 0 && size > maxsize {
        debug_printf!(
            "pci_mapreg_map: limited PCI mapping from {:x} to {:x}\n",
            size,
            maxsize
        );
        size = maxsize;
    }
    Ok((space, base, size))
}

/// `pci_mapreg_map(pa, reg, type, flags, &tag, &handle, &base, &size, maxsize)`: the BAR at
/// `reg` assigned ([`pci_mapreg_assign`]: placed if the firmware left it at 0, decoding and
/// bus mastering enabled), translated by the host in the space `type_` names and mapped as
/// `R`'s registers with the cache attribute `cache`, at most `maxsize` bytes of it (0: all);
/// the mapping (whose length is the size mapped) and the BAR's base. `EINVAL` when the bus
/// does not decode that space (`PCI_FLAGS_IO_ENABLED`, `PCI_FLAGS_MEM_ENABLED`), when the BAR
/// cannot be assigned, or when it is shorter than `R`; the host's `ENXIO` and the mapping's
/// `ENOMEM` otherwise (the module's deviations).
pub fn pci_mapreg_map<R: RegBlock>(
    pa: &PciArgs,
    reg: i32,
    type_: Pcireg,
    cache: DevCache,
    maxsize: u64,
) -> Result<(Mmio<R>, u64), Errno> {
    let (space, base, size) = pci_mapreg_window(pa, reg, type_, maxsize)?;
    let m = map_window::<R>(pa, space, base, size, cache)?;
    Ok((m, base))
}

/// [`pci_mapreg_map`] for registers that may be behind an I/O BAR: a range of ports when
/// `type_` is the I/O space and the host's is the CPU's ports ([`PciChipset::io_is_ports`];
/// `cache` says nothing of a port), the mapping otherwise. The same errors; `EINVAL` too for a
/// BAR past the last port.
pub fn pci_mapreg_map_regs<R: RegBlock>(
    pa: &PciArgs,
    reg: i32,
    type_: Pcireg,
    cache: DevCache,
    maxsize: u64,
) -> Result<(BusRegs<R>, u64), Errno> {
    let (space, base, size) = pci_mapreg_window(pa, reg, type_, maxsize)?;
    // Ports are amd64's alone; the hosts of the other machines answer `false`.
    #[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
    if space == PciSpace::Io && pa.pc.io_is_ports() {
        let len = usize::try_from(size).map_err(|_| Errno::EINVAL)?;
        return Ok((BusRegs::Port(pio::map(base, len)?), base));
    }
    let m = map_window::<R>(pa, space, base, size, cache)?;
    Ok((BusRegs::Mem(m), base))
}

/// The host's translation of `[base, base + size)` of `space`, mapped as `R`'s registers.
fn map_window<R: RegBlock>(
    pa: &PciArgs,
    space: PciSpace,
    base: u64,
    size: u64,
    cache: DevCache,
) -> Result<Mmio<R>, Errno> {
    let len = usize::try_from(size).map_err(|_| Errno::EINVAL)?;
    let phys = pa.pc.translate(space, base, size)?;
    #[cfg(target_arch = "x86_64")]
    pio::iomem_alloc(base, size)?;
    let m = km::map_device::<R>(phys, len, cache);
    #[cfg(target_arch = "x86_64")]
    if m.is_err() {
        pio::iomem_free(base, size);
    }
    m
}

/// `bus_space_unmap(tag, handle, size)` of registers that [`pci_mapreg_map`] mapped.
pub fn pci_mapreg_unmap<R: RegBlock>(m: Mmio<R>) {
    #[cfg(target_arch = "x86_64")]
    if let Some(pa) = km::kernel_frame(m.vaddr()) {
        pio::iomem_free(pa.as_usize() as u64, m.len() as u64);
    }
    km::unmap_device(m);
}

/// [`pci_mapreg_unmap`] of registers that [`pci_mapreg_map_regs`] mapped: ports go back to the
/// extent of the ports.
pub fn pci_mapreg_unmap_regs<R: RegBlock>(regs: BusRegs<R>) {
    match regs {
        BusRegs::Mem(m) => pci_mapreg_unmap(m),
        #[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
        BusRegs::Port(io) => pio::unmap(io),
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // LZ's three tests over the kernel's fake host (`FakeChipset`), and the C's cases: an I/O
    // BAR, a 32-bit and a 64-bit prefetchable memory BAR, the size from the mask, a type
    // mismatch, a void region, and a zero BAR placed in the bus's window.

    use super::*;
    use crate::base::extent::{EX_FILLED, EX_NOWAIT, EXTENT_TEST_LOCK, Extent};
    use crate::dev::device::M_DEVBUF;
    use crate::dev::pci::pcireg::{
        PCI_MAPREG_MEM_PREFETCHABLE_MASK, PCI_MAPREG_TYPE_IO, PCI_MAPREG_TYPE_MEM,
    };
    use crate::dev::pci::pcivar::{FakeChipset, PciChipsetRef, fake_bus};
    use crate::testutil;

    fn virtio_like() -> FakeChipset {
        let mut fake = FakeChipset::new();
        fake.add(0, 3, 0, 0x1000_1af4, 0x0200_0000)
            .bar(0, 0x20, PCI_MAPREG_TYPE_IO, 0xc040)
            .bar(1, 0x1000, PCI_MAPREG_TYPE_MEM, 0xfebd_1000)
            .bar(
                4,
                0x4000,
                PCI_MAPREG_TYPE_MEM | PCI_MAPREG_MEM_TYPE_64BIT | PCI_MAPREG_MEM_PREFETCHABLE_MASK,
                0x80_fe00_0000,
            );
        fake
    }

    fn args(pc: &'static FakeChipset, dev: u32) -> PciArgs {
        let r: PciChipsetRef = pc;
        let tag = pc.make_tag(0, dev, 0);
        PciArgs::new(&fake_bus(r), dev, 0, tag)
    }

    #[test]
    fn bar_sizes_are_decoded() {
        let mut fake = virtio_like();
        // Decoding is enabled; the probe must disable and restore it.
        fake.funcs
            .get_mut()
            .unwrap()
            .get_mut(&(0, 3, 0))
            .unwrap()
            .regs[1] = 0x7;
        let pc = fake.leak();
        let tag = pc.make_tag(0, 3, 0);

        let io = pci_mapreg_type(pc, tag, 0x10);
        assert_eq!(io, PCI_MAPREG_TYPE_IO);
        assert_eq!(
            pci_mapreg_info(pc, tag, 0x10, io),
            Ok((0xc040, 0x20, false))
        );

        let mem = pci_mapreg_type(pc, tag, 0x14);
        assert_eq!(mem, PCI_MAPREG_TYPE_MEM | PCI_MAPREG_MEM_TYPE_32BIT);
        assert_eq!(
            pci_mapreg_info(pc, tag, 0x14, mem),
            Ok((0xfebd_1000, 0x1000, false))
        );

        let mem64 = pci_mapreg_type(pc, tag, 0x20);
        assert_eq!(mem64, PCI_MAPREG_TYPE_MEM | PCI_MAPREG_MEM_TYPE_64BIT);
        assert_eq!(
            pci_mapreg_info(pc, tag, 0x20, mem64),
            Ok((0x80_fe00_0000, 0x4000, true))
        );
        // `-1` asks for any memory type, as the C's `(pcireg_t)-1`; the C takes `is64bit`
        // from the type asked for, not the one found, so only the low dword is read.
        assert_eq!(
            obsd_pci_mem_find(pc, tag, 0x20, u32::MAX),
            Ok((0xfe00_0000, 0x4000, true))
        );

        // The BARs and the command register read back as before.
        assert_eq!(pc.reg(0, 3, 0, 0x4), Some(0x7));
        assert_eq!(pc.reg(0, 3, 0, 0x10), Some(0xc041));
        assert_eq!(pc.reg(0, 3, 0, 0x14), Some(0xfebd_1000));
        assert_eq!(pc.reg(0, 3, 0, 0x24), Some(0x80));
    }

    #[test]
    fn probe_type_mismatch_and_void_regions() {
        let pc = virtio_like().leak();
        let tag = pc.make_tag(0, 3, 0);
        assert_eq!(pci_mapreg_probe(pc, tag, 0x10), Some(PCI_MAPREG_TYPE_IO));
        assert_eq!(
            pci_mapreg_probe(pc, tag, 0x20),
            Some(PCI_MAPREG_TYPE_MEM | PCI_MAPREG_MEM_TYPE_64BIT)
        );
        // BAR 2 (0x18) is not implemented.
        assert_eq!(pci_mapreg_probe(pc, tag, 0x18), None);
        // An I/O BAR asked for as memory, and the other way round.
        assert_eq!(
            pci_mapreg_info(pc, tag, 0x10, PCI_MAPREG_TYPE_MEM),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            pci_mapreg_info(pc, tag, 0x14, PCI_MAPREG_TYPE_IO),
            Err(Errno::EINVAL)
        );
        // A 32-bit BAR asked for as 64-bit.
        assert_eq!(
            pci_mapreg_info(
                pc,
                tag,
                0x14,
                PCI_MAPREG_TYPE_MEM | PCI_MAPREG_MEM_TYPE_64BIT
            ),
            Err(Errno::EINVAL)
        );
        // An unimplemented BAR decodes nothing: a void region.
        assert_eq!(
            pci_mapreg_info(pc, tag, 0x18, PCI_MAPREG_TYPE_MEM),
            Err(Errno::ENOENT)
        );
    }

    #[test]
    fn assign_enables_decoding_and_mastering() {
        let mut fake = virtio_like();
        fake.add(0, 4, 0, 0x1000_1af4, 0)
            .bar(0, 0x1000, PCI_MAPREG_TYPE_MEM, 0)
            .bar(
                1,
                0x2000,
                PCI_MAPREG_TYPE_MEM | PCI_MAPREG_MEM_TYPE_64BIT,
                0,
            )
            .bar(3, 0x20, PCI_MAPREG_TYPE_IO, 0);
        let pc = fake.leak();
        let pa = args(pc, 3);
        assert_eq!(
            pci_mapreg_assign(&pa, 0x14, PCI_MAPREG_TYPE_MEM),
            Ok((0xfebd_1000, 0x1000))
        );
        assert_eq!(
            pc.reg(0, 3, 0, 0x4),
            Some(PCI_COMMAND_MEM_ENABLE | PCI_COMMAND_MASTER_ENABLE)
        );

        // A BAR the firmware left at 0 needs an extent to be placed; there is none.
        let mut pa = args(pc, 4);
        assert_eq!(
            pci_mapreg_assign(&pa, 0x10, PCI_MAPREG_TYPE_MEM),
            Err(Errno::EINVAL)
        );
        assert_eq!(pc.reg(0, 4, 0, 0x4), Some(0));

        // With the bus's memory extent (its window free, the rest taken), the BAR is placed
        // at the window's first aligned address and written back; a 64-bit one gets its high
        // half written too.
        let _g = EXTENT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        testutil::install();
        let Some(ex) =
            Extent::create_shared(b"test pcimem", 0, u64::MAX, M_DEVBUF, EX_NOWAIT | EX_FILLED)
        else {
            panic!("extent_create");
        };
        assert_eq!(ex.free(0x1000_0800, 0x10_0000, EX_NOWAIT), Ok(()));
        pa.memex = Some(ex);
        assert_eq!(
            pci_mapreg_assign(&pa, 0x10, PCI_MAPREG_TYPE_MEM),
            Ok((0x1000_1000, 0x1000))
        );
        assert_eq!(pc.conf_read(pa.tag, 0x10), 0x1000_1000);
        assert_eq!(
            pci_mapreg_assign(&pa, 0x14, PCI_MAPREG_TYPE_MEM | PCI_MAPREG_MEM_TYPE_64BIT),
            Ok((0x1000_2000, 0x2000))
        );
        assert_eq!(pc.reg(0, 4, 0, 0x14), Some(0x1000_2004));
        assert_eq!(pc.reg(0, 4, 0, 0x18), Some(0));
        assert_eq!(
            pc.reg(0, 4, 0, 0x4),
            Some(PCI_COMMAND_MEM_ENABLE | PCI_COMMAND_MASTER_ENABLE)
        );
        // An I/O BAR left at 0 with no I/O extent: disabled, as the C's invalid BAR, and
        // the command register keeps I/O decoding off.
        assert_eq!(
            pci_mapreg_assign(&pa, 0x1c, PCI_MAPREG_TYPE_IO),
            Err(Errno::EINVAL)
        );
        assert_eq!(pc.reg(0, 4, 0, 0x1c), Some(PCI_MAPREG_TYPE_IO));
        assert_eq!(
            pc.reg(0, 4, 0, 0x4),
            Some(PCI_COMMAND_MEM_ENABLE | PCI_COMMAND_MASTER_ENABLE)
        );
        drop(pa);
    }

    /// Two pages of host memory, page aligned, as a device's frames (as `pci.rs`'s and
    /// `km`'s tests do).
    fn device_frames() -> sysdefs::base::types::Paddr {
        #[repr(C, align(4096))]
        struct DevPages([u8; 8192]);
        let p = std::boxed::Box::into_raw(std::boxed::Box::new(DevPages([0; 8192])));
        sysdefs::base::types::Paddr::new(p.expose_provenance())
    }

    // The BAR assigned, translated by the host's window and mapped: the mapping reaches the
    // frames the window names at the BAR's offset, as long as the BAR or `maxsize`; the bus
    // not decoding the space, a BAR no window holds and one shorter than its registers are
    // refused.
    #[test]
    fn map_reaches_the_bar_through_the_hosts_window() {
        use hal::dev::mmio::{DevCache, RegBlock, Untyped};

        use crate::dev::pci::pcivar::{PCI_FLAGS_IO_ENABLED, PciSpace};
        use crate::vm::km;

        /// A register block longer than the BAR.
        struct Big;
        impl RegBlock for Big {
            const SIZE: usize = 0x2000;
        }

        let _mem = testutil::pages_install(4 << 20);
        testutil::kernel_maps_install();
        let frames = device_frames();
        let mut fake = virtio_like();
        // The host's memory window: bus 0xfebd_0000 is the frames' first page; no I/O window.
        fake.ranges
            .push((PciSpace::Mem, 0xfebd_0000, frames.as_usize() as u64, 0x2000));
        let pc = fake.leak();
        let mut pa = args(pc, 3);

        let Ok((m, base)) =
            pci_mapreg_map::<Untyped>(&pa, 0x14, PCI_MAPREG_TYPE_MEM, DevCache::Device, 0)
        else {
            panic!("BAR 1 not mapped");
        };
        assert_eq!((base, m.len()), (0xfebd_1000, 0x1000));
        assert_eq!(
            pc.reg(0, 3, 0, 0x4),
            Some(PCI_COMMAND_MEM_ENABLE | PCI_COMMAND_MASTER_ENABLE),
            "assigned first"
        );
        m.write_at::<u32>(8, 0xc0ff_ee00);
        // The same frames through a mapping of the test's own: the BAR's page is the second.
        let Ok(own) = km::map_device::<Untyped>(
            sysdefs::base::types::Paddr::new(frames.as_usize() + 0x1000),
            0x10,
            DevCache::Device,
        ) else {
            panic!("the frames");
        };
        assert_eq!(own.read_at::<u32>(8), 0xc0ff_ee00);
        km::unmap_device(own);
        km::unmap_device(m);

        // `maxsize` limits the mapping.
        let Ok((m, _)) =
            pci_mapreg_map::<Untyped>(&pa, 0x14, PCI_MAPREG_TYPE_MEM, DevCache::Device, 0x100)
        else {
            panic!("BAR 1 not mapped");
        };
        assert_eq!(m.len(), 0x100);
        km::unmap_device(m);

        // Registers longer than the BAR.
        assert!(matches!(
            pci_mapreg_map::<Big>(&pa, 0x14, PCI_MAPREG_TYPE_MEM, DevCache::Device, 0),
            Err(Errno::EINVAL)
        ));
        // The I/O BAR: no window of the host holds it.
        assert!(matches!(
            pci_mapreg_map::<Untyped>(&pa, 0x10, PCI_MAPREG_TYPE_IO, DevCache::Device, 0),
            Err(Errno::ENXIO)
        ));
        // A bus that does not decode I/O: refused after the assignment, as the C.
        pa.flags &= !PCI_FLAGS_IO_ENABLED;
        assert!(matches!(
            pci_mapreg_map::<Untyped>(&pa, 0x10, PCI_MAPREG_TYPE_IO, DevCache::Device, 0),
            Err(Errno::EINVAL)
        ));
        drop(pa);
    }

    /// uhci(4)'s registers' size, the fake device's I/O BAR.
    struct IoRegs;
    impl RegBlock for IoRegs {
        const SIZE: usize = 0x20;
    }

    // An I/O BAR of a host whose I/O space is a window of memory, and a memory BAR: mapped,
    // whichever call the driver makes; the registers are the frames the window names.
    #[test]
    fn an_io_bar_behind_a_window_is_memory() {
        let _mem = testutil::pages_install(4 << 20);
        testutil::kernel_maps_install();
        let frames = device_frames();
        let mut fake = virtio_like();
        let cpu = frames.as_usize() as u64;
        fake.ranges.push((PciSpace::Io, 0xc000, cpu, 0x1000));
        fake.ranges.push((PciSpace::Mem, 0xfebd_0000, cpu, 0x2000));
        let pa = args(fake.leak(), 3);

        for (reg, type_, base, size) in [
            (0x10, PCI_MAPREG_TYPE_IO, 0xc040, 0x20),
            (0x14, PCI_MAPREG_TYPE_MEM, 0xfebd_1000, 0x1000),
        ] {
            let Ok((regs, at)) =
                pci_mapreg_map_regs::<IoRegs>(&pa, reg, type_, DevCache::Device, 0)
            else {
                panic!("the BAR at {reg:#x} not mapped");
            };
            assert_eq!((at, regs.len()), (base, size));
            regs.write_at::<u16>(4, 0xbeef);
            let BusRegs::Mem(m) = regs else {
                panic!("the BAR at {reg:#x} is not memory");
            };
            let Ok((own, _)) = pci_mapreg_map::<IoRegs>(&pa, reg, type_, DevCache::Device, 0)
            else {
                panic!("the BAR at {reg:#x} not mapped again");
            };
            assert_eq!(own.read_at::<u16>(4), 0xbeef);
            km::unmap_device(own);
            km::unmap_device(m);
        }
    }

    // The same I/O BAR where the host's I/O space is the CPU's ports: a range of ports at the
    // BAR's base, `maxsize` and the bus's flag as ever, a memory BAR still memory, and no way to
    // map a port number as if it were a physical address.
    #[test]
    fn an_io_bar_of_a_host_with_ports_is_ports() {
        use hal::dev::mmio::Untyped;
        use hal::dev::pio::{peek, port_test_reset};

        // The port space among the doubles, taken once for the process.
        testutil::install();
        let _mem = testutil::pages_install(4 << 20);
        testutil::kernel_maps_install();
        port_test_reset();
        let frames = device_frames();
        let mut fake = virtio_like();
        fake.add(0, 5, 0, 0x1000_1af4, 0)
            .bar(0, 0x20, PCI_MAPREG_TYPE_IO, 0x1_c040);
        fake.io_ports = true;
        fake.ranges
            .push((PciSpace::Mem, 0xfebd_0000, frames.as_usize() as u64, 0x2000));
        let pc = fake.leak();
        let mut pa = args(pc, 3);

        let map = |pa: &PciArgs, max| {
            pci_mapreg_map_regs::<Untyped>(pa, 0x10, PCI_MAPREG_TYPE_IO, DevCache::Device, max)
        };
        let Ok((regs, base)) = map(&pa, 0) else {
            panic!("the I/O BAR not mapped");
        };
        assert!(matches!(regs, BusRegs::Port(_)));
        assert_eq!((base, regs.len()), (0xc040, 0x20));
        assert_eq!(
            pc.reg(0, 3, 0, 0x4),
            Some(PCI_COMMAND_IO_ENABLE | PCI_COMMAND_MASTER_ENABLE),
            "assigned first"
        );
        regs.write_at::<u16>(0x1e, 0x1234);
        assert_eq!((peek(0xc05e), peek(0xc05f)), (0x34, 0x12));
        // The ports are one device's until it gives them back.
        assert!(matches!(map(&pa, 0x10), Err(Errno::EAGAIN)));
        pci_mapreg_unmap_regs(regs);
        assert!(matches!(map(&pa, 0x10), Ok((r, _)) if r.len() == 0x10));

        // Registers longer than the BAR, and a BAR past the last port.
        struct Long;
        impl RegBlock for Long {
            const SIZE: usize = 0x40;
        }
        assert!(matches!(
            pci_mapreg_map_regs::<Long>(&pa, 0x10, PCI_MAPREG_TYPE_IO, DevCache::Device, 0),
            Err(Errno::EINVAL)
        ));
        assert!(matches!(map(&args(pc, 5), 0), Err(Errno::EINVAL)));

        let mem =
            pci_mapreg_map_regs::<IoRegs>(&pa, 0x14, PCI_MAPREG_TYPE_MEM, DevCache::Device, 0);
        let Ok((regs @ BusRegs::Mem(_), 0xfebd_1000)) = mem else {
            panic!("the memory BAR is not memory");
        };
        pci_mapreg_unmap_regs(regs);

        assert!(matches!(
            pci_mapreg_map::<IoRegs>(&pa, 0x10, PCI_MAPREG_TYPE_IO, DevCache::Device, 0),
            Err(Errno::ENXIO)
        ));
        pa.flags &= !PCI_FLAGS_IO_ENABLED;
        assert!(matches!(map(&pa, 0), Err(Errno::EINVAL)));
    }
}
/* </TESTS> */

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
//! - amd64's `PCI_IO_START` and `PCI_MEM_START` (`<machine/pci_machdep.h>`: `0x400`,
//!   `0x100000`) arrive with N10; the values here are the C's `#ifndef` defaults, arm64's.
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
//! - `pci_mapreg_map` is not here yet: its first native user is virtio_pci (N7.3d), which
//!   maps the translated BAR ([`PciChipset::translate`]) itself; `bsd`'s legacy drivers map
//!   through `bsd`'s copy until N7.5d.

use hal::cpu::intr::splhigh;
use sysdefs::base::errno::Errno;

use crate::assert::kpanic;
use crate::dev::pci::pcireg::{
    _pci_mapreg_typebits, PCI_COMMAND_IO_ENABLE, PCI_COMMAND_MASTER_ENABLE, PCI_COMMAND_MEM_ENABLE,
    PCI_COMMAND_STATUS_REG, PCI_MAPREG_END, PCI_MAPREG_MEM_ADDR_MASK, PCI_MAPREG_MEM_TYPE_32BIT,
    PCI_MAPREG_MEM_TYPE_32BIT_1M, PCI_MAPREG_MEM_TYPE_64BIT, PCI_MAPREG_START, PCI_MAPREG_TYPE,
    PCI_MAPREG_TYPE_IO, PCI_MAPREG_TYPE_MEM, pci_mapreg_io_addr, pci_mapreg_io_size,
    pci_mapreg_mem_prefetchable, pci_mapreg_mem_size, pci_mapreg_mem_type, pci_mapreg_mem64_addr,
    pci_mapreg_mem64_size,
};
use crate::dev::pci::pcivar::{PciArgs, PciChipset, Pcireg, Pcitag};

/// `PCI_IO_START`: the lowest I/O address a BAR is placed at (the C's default, arm64's).
pub const PCI_IO_START: u64 = 0;
/// `PCI_IO_END`: the highest I/O address a BAR is placed at.
pub const PCI_IO_END: u64 = 0xffff_ffff;
/// `PCI_MEM_START`: the lowest memory address a BAR is placed at.
pub const PCI_MEM_START: u64 = 0;
/// `PCI_MEM_END`: the highest memory address a BAR is placed at.
pub const PCI_MEM_END: u64 = 0xffff_ffff;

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
        PCI_MAPREG_MEM_TYPE_32BIT | PCI_MAPREG_MEM_TYPE_32BIT_1M => {}
        PCI_MAPREG_MEM_TYPE_64BIT => {
            // The C's case of a 64-bit register on a platform with 32-bit addressing:
            // `bus_addr_t` is 64 bits on both machines, so nothing to do.
        }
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

    let mut csr = pc.conf_read(pa.tag, PCI_COMMAND_STATUS_REG);
    if PCI_MAPREG_TYPE(type_) == PCI_MAPREG_TYPE_IO {
        csr |= PCI_COMMAND_IO_ENABLE;
    } else {
        csr |= PCI_COMMAND_MEM_ENABLE;
    }
    // XXX Should this only be done for devices that do DMA?
    csr |= PCI_COMMAND_MASTER_ENABLE;
    pc.conf_write(pa.tag, PCI_COMMAND_STATUS_REG, csr);

    Ok((base, size))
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
}
/* </TESTS> */

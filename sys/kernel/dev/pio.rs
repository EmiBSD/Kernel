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
 * Copyright (c) 1996, 1997, 1998 The NetBSD Foundation, Inc.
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
/* </LICENSES> */

/* <CODE> */
//! The CPU's I/O ports as the kernel hands them out: `bus_space_map` of `X86_BUS_SPACE_IO`.
//! Compiled for amd64, the machine that has ports, and for the host tests.
//!
//! Upstream: sys/arch/amd64/amd64/bus_space.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/bus_space.rs@e8249449d905
//!
//! The port space is one value of `hal`'s (`hal::dev::pio::PortSpace`), taken at boot by
//! [`port_space_take`] and private to this module; a driver gets a range of it as its registers,
//! through its bus (`pci_mapreg_map_regs`).
//!
//! Who holds which ports is the extent `ioport` (`ioport_ex`, `amd64/bus_space.c`): a range that
//! touches one already mapped is refused, and [`unmap`] gives a range back. It is made with room
//! for 16 ranges of its own, since the console maps its ports before there is any memory;
//! [`mallocok`] lets it take more from the pool.
//!
//! ## Deviations
//! - A range of no port is refused (`EINVAL`): the C's extent would be asked for a region that
//!   ends before it starts.
//! - `iomem_ex`, the extent of the physical addresses, is here beside the ports', as in the C, and has
//!   the machine's memory ([`cpu_init_extents`]) and what the bus maps for a device
//!   ([`iomem_alloc`], which PCI's `pci_mapreg_map` calls). The mapping itself is `km::map_device`'s.
//!
//! ## Redesign
//! - A `bus_space_tag_t` with its table of functions is a type: a range of ports is `hal`'s `PortIo`,
//!   memory its `Mmio`, and a driver whose device may be in either has a `BusRegs`. The accessors are
//!   their methods, and a handle is the value itself, so nothing outlives what it names.

use core::ops::Range;
use core::sync::atomic::{AtomicBool, Ordering};
use hal::dev::mmio::{RegBlock, Untyped};
use hal::dev::pio::{PORT_SPACE_SIZE, PortIo, PortSpace};

use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;
use sysdefs::base::malloc::M_DEVBUF;

use crate::assert::kpanic;
use crate::base::extent::{
    EX_MALLOCOK, EX_NOCOALESCE, EX_NOWAIT, Extent, ExtentFixed, FixedRegions,
};
use crate::base::prf::printf;

/// The ports as this module holds them.
struct Ports {
    /// `hal`'s one [`PortSpace`]: private to this module, never lent.
    space: PortSpace,
    /// `ioport_ex`: the ranges that are mapped.
    ex: &'static Extent,
    /// `iomem_ex`: the physical addresses that are something's.
    iomem: &'static Extent,
}

/// The machine's ports, once the boot took them.
static PORTS: OnceStatic<Ports> = OnceStatic::new();
/// `ioport_ex_storage[]`: the descriptors of 16 ranges.
static IOPORT_EX_STORAGE: ExtentFixed<16> = ExtentFixed::new();
/// `iomem_ex_storage[]`: the same, of the physical addresses.
static IOMEM_EX_STORAGE: ExtentFixed<16> = ExtentFixed::new();
/// The last address that `iomem_ex` has.
const IOMEM_END: u64 = 0xffff_ffff_ffff;
/// `ioport_malloc_safe`: whether the extent may take memory for its descriptors.
static IOPORT_MALLOC_SAFE: AtomicBool = AtomicBool::new(false);

/// Takes `hal`'s one [`PortSpace`] for this module: the boot of a machine with ports calls it
/// before anything maps one (`x86_bus_space_init`), the host tests' doubles in
/// `testutil::install`; another call keeps what is held. `panic(9)` when the space is gone and was
/// not stored here.
pub fn port_space_take() {
    if PORTS.is_set() {
        return;
    }
    match PortSpace::take() {
        Some(space) => {
            let flags = EX_NOCOALESCE | EX_NOWAIT;
            let last = PORT_SPACE_SIZE as u64 - 1;
            let ex = IOPORT_EX_STORAGE.create(b"ioport", 0, last, M_DEVBUF, flags);
            let iomem = IOMEM_EX_STORAGE.create(b"iomem", 0, IOMEM_END, M_DEVBUF, flags);
            let (Some(ex), Some(iomem)) = (ex, iomem) else {
                kpanic(format_args!("port_space_take: no extent"));
            };
            let _ = PORTS.set(Ports { space, ex, iomem });
        }
        None => kpanic(format_args!(
            "port_space_take: the port space was taken by another"
        )),
    }
}

/// `x86_bus_space_mallocok()`: from here on more ranges may be mapped than the extent has room for
/// of its own. `cpu_startup` calls it, once `malloc(9)` works.
pub fn mallocok() {
    IOPORT_MALLOC_SAFE.store(true, Ordering::Relaxed);
}

/// The machine's ports. `panic(9)` when the boot did not take the port space.
fn ports() -> &'static Ports {
    let Some(ports) = PORTS.get() else {
        kpanic(format_args!("pio: the port space was not taken at boot"));
    };
    ports
}

/// The PC's chips whose ports the machine's own code uses beside the drivers of the buses. Their
/// ports are taken without a range of the extent, so that a driver may map the same ones later
/// (pcppi(4), the timer's).
#[derive(Clone, Copy, Debug)]
pub enum Chip {
    /// The i8254: `IO_TIMER1`.
    Timer,
    /// The mc146818: `IO_RTC`.
    Rtc,
    /// The first i8259: `IO_ICU1`.
    Icu1,
    /// The second: `IO_ICU2`.
    Icu2,
    /// The keyboard controller's command port, `IO_KBD + KBCMDP`, for the reset that it wires.
    KbdCommand,
    /// The host bridge's PCI mechanism #1: `PCI_MODE1_ADDRESS_REG` and `PCI_MODE1_DATA_REG`.
    PciConf,
}

/// The ports of `chip`, without an entry in the extent. `panic(9)` when the boot did not take the
/// port space, or when `R` is not the chip's.
pub fn chip<R: RegBlock>(chip: Chip) -> PortIo<R> {
    let (base, size) = match chip {
        Chip::Timer => (0x40, 4),
        Chip::Rtc => (0x70, 2),
        Chip::Icu1 => (0x20, 2),
        Chip::Icu2 => (0xa0, 2),
        Chip::KbdCommand => (0x64, 1),
        Chip::PciConf => (0xcf8, 8),
    };
    match ports().space.map(base, size) {
        Ok(io) => io,
        Err(e) => kpanic(format_args!("pio: {chip:?}: {e:?}")),
    }
}

/// The flags of every request to the extent.
fn ex_flags() -> i32 {
    if IOPORT_MALLOC_SAFE.load(Ordering::Relaxed) {
        EX_NOWAIT | EX_MALLOCOK
    } else {
        EX_NOWAIT
    }
}

/// `cpu_init_extents()`: the memory, whose clusters are `clusters`, is no device's: its addresses are
/// taken from `iomem_ex`. The boot calls it once.
pub fn cpu_init_extents(clusters: impl Iterator<Item = Range<u64>>) {
    for r in clusters {
        let size = r.end.saturating_sub(r.start);
        if ports()
            .iomem
            .alloc_region(r.start, size, EX_NOWAIT)
            .is_err()
        {
            // XXX What should we do?
            printf(format_args!(
                "WARNING: CAN'T ALLOCATE RAM ({:x}-{:x}) FROM IOMEM EXTENT MAP!\n",
                r.start,
                r.end.wrapping_sub(1)
            ));
        }
    }
}

/// `bus_space_map(X86_BUS_SPACE_MEM, base, size, ...)`'s first half: the `size` bytes of physical
/// addresses from `base` are the caller's from now on; `EAGAIN` when one of them is the memory's or
/// another device's, `EINVAL` when there is none or they go past the last address, `ENOMEM` when the
/// extent has no room. What is mapped to look at the firmware's tables, or for an instant, takes
/// none (`_bus_space_map`).
pub fn iomem_alloc(base: u64, size: u64) -> Result<(), Errno> {
    let last = size
        .checked_sub(1)
        .and_then(|more| base.checked_add(more))
        .filter(|&last| last <= IOMEM_END)
        .ok_or(Errno::EINVAL)?;
    ports()
        .iomem
        .alloc_region(base, last - base + 1, ex_flags())
}

/// `bus_space_unmap(X86_BUS_SPACE_MEM, h, size)`'s last half: gives back what [`iomem_alloc`] took.
pub fn iomem_free(base: u64, size: u64) {
    if ports().iomem.free(base, size, ex_flags()).is_err() {
        printf(format_args!(
            "bus_space_unmap: address 0x{base:x}, size 0x{size:x}\n"
        ));
        printf(format_args!("bus_space_unmap: can't free region\n"));
    }
}

/// `bus_space_map(X86_BUS_SPACE_IO, base, size, 0, &h)`: the `size` ports from `base` as `R`'s
/// registers. `EINVAL` when they go past the last port, are fewer than `R::SIZE` or none;
/// `EAGAIN` when one of them is mapped already; `ENOMEM` when the extent has no room. `panic(9)`
/// when the boot did not take the port space.
pub fn map<R: RegBlock>(base: u64, size: usize) -> Result<PortIo<R>, Errno> {
    let ports = ports();
    if size == 0 {
        return Err(Errno::EINVAL);
    }
    let io = ports
        .space
        .map(u16::try_from(base).map_err(|_| Errno::EINVAL)?, size)?;
    ports.ex.alloc_region(base, size as u64, ex_flags())?;
    Ok(io)
}

/// `_bus_space_map(X86_BUS_SPACE_IO, base, size, 0, &h)`: the `size` ports from `base`, which may be
/// another driver's, without an entry in the extent: for ACPI's interpreter, whose tables name the
/// ports that they touch. `EINVAL` when they go past the last port. There is nothing to give back.
pub fn lend<R: RegBlock>(base: u64, size: usize) -> Result<PortIo<R>, Errno> {
    let base = u16::try_from(base).map_err(|_| Errno::EINVAL)?;
    ports().space.map(base, size)
}

/// `bus_space_unmap(X86_BUS_SPACE_IO, h, size)`: the ports given back, all of the range.
pub fn unmap<R: RegBlock>(io: PortIo<R>) {
    let ports = ports();
    let (base, size) = ports.space.unmap(io);
    if ports.ex.free(base.into(), size as u64, ex_flags()).is_err() {
        printf(format_args!(
            "bus_space_unmap: port 0x{base:x}, size 0x{size:x}\n"
        ));
        printf(format_args!("bus_space_unmap: can't free region\n"));
    }
}

/// A range of ports whose registers no driver's layout names, accessed by a width that is known when
/// it runs: what ACPI's tables name (`sc_iot` with the handle of a register).
pub struct PortRange(PortIo<Untyped>);

impl PortRange {
    /// `bus_space_map(sc->sc_iot, base, size, 0, &ioh)`: the caller's from now on, as [`map`]'s.
    pub fn map(base: u64, size: usize) -> Result<Self, Errno> {
        map(base, size).map(Self)
    }

    /// `acpi_bus_space_map(sc->sc_iot, base, size, 0, &ioh)`: ports that may be another driver's, as
    /// [`lend`]'s.
    pub fn lend(base: u64, size: usize) -> Result<Self, Errno> {
        lend(base, size).map(Self)
    }

    /// Whether `width` ports at `off` are in the range.
    fn has(&self, off: usize, width: usize) -> bool {
        off <= self.0.len() && self.0.len() - off >= width
    }

    /// `bus_space_read_{1,2,4}(sc->sc_iot, ioh, off)`; `None` for another width or past the range.
    pub fn read(&self, off: usize, width: usize) -> Option<u32> {
        match width {
            _ if !self.has(off, width) => None,
            1 => Some(self.0.read_at::<u8>(off).into()),
            2 => Some(self.0.read_at::<u16>(off).into()),
            4 => Some(self.0.read_at::<u32>(off)),
            _ => None,
        }
    }

    /// `bus_space_write_{1,2,4}(sc->sc_iot, ioh, off, v)`; `None` as [`PortRange::read`].
    pub fn write(&self, off: usize, width: usize, v: u32) -> Option<()> {
        match width {
            _ if !self.has(off, width) => return None,
            1 => self.0.write_at::<u8>(off, v as u8),
            2 => self.0.write_at::<u16>(off, v as u16),
            4 => self.0.write_at::<u32>(off, v),
            _ => return None,
        }
        Some(())
    }
}

/// Host tests: every range that an earlier test mapped and did not give back is free again.
/// Called with the tests' memory held (`testutil::memory`), which every test that maps a port
/// holds.
#[cfg(not(target_os = "none"))]
pub fn pio_test_reset() {
    if let Some(ports) = PORTS.get() {
        ports.ex.test_clear();
        ports.iomem.test_clear();
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use hal::dev::pio::{peek, poke, port_test_reset, written};

    /// No port written, no range mapped, and the lock that every test that maps one holds.
    fn fresh() -> std::sync::MutexGuard<'static, ()> {
        // It takes the port space, once for the process: a take beside it could find it gone from
        // `hal` and not stored here yet.
        crate::testutil::install();
        let g = crate::testutil::memory();
        pio_test_reset();
        port_test_reset();
        g
    }

    #[test]
    fn a_port_has_one_holder() {
        let _g = fresh();
        let com1 = map::<Untyped>(0x3f8, 8).unwrap();
        for (base, size) in [(0x3f8, 8), (0x3ff, 1), (0x3f0, 9), (0x300, 0x200)] {
            assert!(
                matches!(map::<Untyped>(base, size), Err(Errno::EAGAIN)),
                "{base:#x}"
            );
        }
        // Its neighbours are free, and stay apart from it: each is given back alone.
        let below = map::<Untyped>(0x3f0, 8).unwrap();
        let above = map::<Untyped>(0x400, 8).unwrap();
        unmap(com1);
        let com1 = map::<Untyped>(0x3f8, 8).unwrap();
        for p in [below, com1, above] {
            unmap(p);
        }
        unmap(map::<Untyped>(0, PORT_SPACE_SIZE).unwrap());
        // Sixteen ranges before there is memory; the next has no room until one goes.
        let mut held: std::vec::Vec<_> = (0..16)
            .map(|i| map::<Untyped>(i * 0x10, 8).unwrap())
            .collect();
        assert!(matches!(map::<Untyped>(0x1000, 8), Err(Errno::ENOMEM)));
        held.drain(..1).for_each(unmap);
        assert!(map::<Untyped>(0x1000, 8).is_ok());
    }

    #[test]
    fn the_machine_s_memory_is_no_device_s() {
        let _g = fresh();
        let iomem = ports().iomem;
        cpu_init_extents([0x2_3000..0xa_0000, 0x10_0000..0x1_0000_0000].into_iter());
        for (start, size, free) in [
            (0x2_2000, 0x1000, true),
            (0x9_f000, 0x1000, false),
            (0xb_8000, 0x1000, true),
            (0xffff_f000, 0x2000, false),
            (0x1_0000_0000, 0x1000, true),
            (IOMEM_END - 0xfff, 0x1000, true),
        ] {
            let got = iomem.alloc_region(start, size, EX_NOWAIT);
            assert_eq!(got.is_ok(), free, "{start:#x}");
        }
        // What is taken already is said, and stays.
        cpu_init_extents(core::iter::once(0x2_3000..0x2_4000));
        assert!(iomem.alloc_region(0x2_3000, 1, EX_NOWAIT).is_err());
    }

    #[test]
    fn a_device_s_addresses_have_one_holder() {
        let _g = fresh();
        cpu_init_extents(core::iter::once(0x10_0000..0x8000_0000));
        assert_eq!(iomem_alloc(0xfebd_1000, 0x1000), Ok(()));
        for (base, size, want) in [
            (0xfebd_1000, 0x1000, Errno::EAGAIN),
            (0xfebd_0000, 0x1001, Errno::EAGAIN),
            (0x7fff_f000, 0x2000, Errno::EAGAIN),
            (0xfebd_2000, 0, Errno::EINVAL),
            (IOMEM_END, 2, Errno::EINVAL),
            (u64::MAX, 2, Errno::EINVAL),
        ] {
            assert_eq!(iomem_alloc(base, size), Err(want), "{base:#x}");
        }
        iomem_free(0xfebd_1000, 0x1000);
        assert_eq!(iomem_alloc(0xfebd_0000, 0x4000), Ok(()));
    }

    #[test]
    fn a_port_is_read_and_written_by_its_width() {
        let _g = fresh();
        for i in 0..4 {
            poke(0x600 + i, 0x11 * (i as u8 + 1));
        }
        let p = PortRange::map(0x600, 4).expect("free ports");
        assert_eq!(
            [1, 2, 4].map(|w| p.read(0, w)),
            [Some(0x11), Some(0x2211), Some(0x4433_2211)]
        );
        // Another width, or past the range.
        for (off, width) in [
            (0, 0),
            (0, 3),
            (0, 8),
            (1, 4),
            (3, 2),
            (4, 1),
            (usize::MAX, 1),
        ] {
            assert_eq!(p.read(off, width), None, "{off} {width}");
            assert_eq!(p.write(off, width, 0), None, "{off} {width}");
        }
        assert!(written().is_empty());
        assert_eq!(p.write(2, 2, 0xabcd_1234), Some(()));
        assert_eq!((peek(0x602), peek(0x603)), (0x34, 0x12));

        // They have their holder, though another may be lent them, and past the last port there is
        // none.
        assert_eq!(PortRange::map(0x602, 2).err(), Some(Errno::EAGAIN));
        assert!(PortRange::lend(0x602, 2).is_ok());
        assert_eq!(PortRange::lend(0xffff, 2).err(), Some(Errno::EINVAL));
        assert_eq!(PortRange::lend(0x1_0600, 1).err(), Some(Errno::EINVAL));
        pio_test_reset();
    }

    #[test]
    fn a_range_is_its_ports_and_ends_inside_the_space() {
        let _g = fresh();
        let p = map::<Untyped>(0xc040, 0x20).unwrap();
        assert_eq!(p.len(), 0x20);
        p.write_at::<u16>(0x1e, 0x1234);
        assert_eq!((peek(0xc05e), peek(0xc05f)), (0x34, 0x12));
        // The last port is 0xffff, and a base past it is not cut to 16 bits.
        assert!(map::<Untyped>(0xffff, 1).is_ok());
        for (base, size) in [
            (0xffff, 2),
            (0x1_0000, 1),
            (0x1_c040, 0x20),
            (u64::MAX, 1),
            (0x300, 0),
        ] {
            assert!(matches!(map::<Untyped>(base, size), Err(Errno::EINVAL)));
        }
        // Taken already: the second take keeps it.
        port_space_take();
        assert!(map::<Untyped>(0, 1).is_ok());
    }
}
/* </TESTS> */

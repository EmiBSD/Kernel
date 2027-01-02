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
/* </LICENSES> */

/* <CODE> */
//! Device registers behind either kind of address: [`BusRegs<R>`], mapped memory
//! ([`Mmio<R>`]) or, on a machine that has them, I/O ports (`hal::dev::pio::PortIo<R>`). What a
//! PCI driver whose registers may be behind an I/O BAR or a memory BAR holds.
//!
//! ## Redesign
//! - Not a port. The C's `bus_space_tag_t` says at run time which space a handle is in: a
//!   pointer to a table of functions on amd64 (two tables, `amd64/include/bus.h`), one table on
//!   arm64, where an I/O BAR is a window of memory. Here it is an `enum` with one arm per space
//!   the machine has, not a trait: the set is closed, and the C has no third. Each access on
//!   amd64 is one predictable branch and the access inlined, where the C calls through the
//!   table; on arm64 the one arm leaves nothing to test, and the access is [`Mmio`]'s.
//! - The widths are those that both spaces have ([`PortWord`]): there is no 64-bit port, and the
//!   C's `bus_space_read_8` of the I/O space is a `panic`. Here it does not compile.

#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
use crate::dev::pio::{PortIo, word::PortInsn};

use crate::dev::mmio::{Mmio, MmioWord, Reg, RegBlock};

/// The widths a register behind an I/O port is read and written in, a subset of
/// [`MmioWord`]'s: `u8`, `u16` and `u32`. Sealed, as that trait is.
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub trait PortWord: MmioWord + PortInsn {}
/// The widths a register behind an I/O BAR is read and written in, on a machine whose I/O
/// space is a window of memory: `u8`, `u16` and `u32`, as where it is ports. Sealed, as
/// [`MmioWord`] is.
#[cfg(all(target_os = "none", not(target_arch = "x86_64")))]
pub trait PortWord: MmioWord {}

impl PortWord for u8 {}
impl PortWord for u16 {}
impl PortWord for u32 {}

/// A device's registers, wherever its bus put them: `bus_space_tag_t` with
/// `bus_space_handle_t`.
pub enum BusRegs<R: RegBlock> {
    /// Registers mapped as memory.
    Mem(Mmio<R>),
    /// Registers behind I/O ports.
    #[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
    Port(PortIo<R>),
}

impl<R: RegBlock> BusRegs<R> {
    /// `bus_space_read_N(t, h, o)` of the register `r`.
    #[inline(always)]
    pub fn read<T: PortWord>(&self, r: Reg<R, T>) -> T {
        match self {
            Self::Mem(m) => m.read(r),
            #[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
            Self::Port(p) => p.read(r),
        }
    }

    /// `bus_space_write_N(t, h, o, v)` of the register `r`.
    #[inline(always)]
    pub fn write<T: PortWord>(&self, r: Reg<R, T>, v: T) {
        match self {
            Self::Mem(m) => m.write(r, v),
            #[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
            Self::Port(p) => p.write(r, v),
        }
    }

    /// `bus_space_read_N(t, h, off)` at a computed offset; `panic(9)` when the word does not lie
    /// inside the registers, or, in memory, is not aligned for `T`.
    #[inline]
    pub fn read_at<T: PortWord>(&self, off: usize) -> T {
        match self {
            Self::Mem(m) => m.read_at(off),
            #[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
            Self::Port(p) => p.read_at(off),
        }
    }

    /// `bus_space_write_N(t, h, off, v)` at a computed offset; `panic(9)` as
    /// [`BusRegs::read_at`].
    #[inline]
    pub fn write_at<T: PortWord>(&self, off: usize, v: T) {
        match self {
            Self::Mem(m) => m.write_at(off, v),
            #[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
            Self::Port(p) => p.write_at(off, v),
        }
    }

    /// `bus_space_read_multi_N(t, h, o, dst, dst.len())` of the register `r` (a FIFO): read once per
    /// element of `dst`. In memory that is a loop of single accesses; behind a port, what
    /// `PortIo::read_multi` does on the machine.
    #[inline]
    pub fn read_multi<T: PortWord>(&self, r: Reg<R, T>, dst: &mut [T]) {
        match self {
            Self::Mem(m) => {
                for d in dst {
                    *d = m.read(r);
                }
            }
            #[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
            Self::Port(p) => p.read_multi(r, dst),
        }
    }

    /// `bus_space_write_multi_N(t, h, o, src, src.len())`: every element of `src` written to the
    /// register `r`, in order, as [`BusRegs::read_multi`] reads.
    #[inline]
    pub fn write_multi<T: PortWord>(&self, r: Reg<R, T>, src: &[T]) {
        match self {
            Self::Mem(m) => {
                for &v in src {
                    m.write(r, v);
                }
            }
            #[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
            Self::Port(p) => p.write_multi(r, src),
        }
    }

    /// The registers' length in bytes: `pci_mapreg_map`'s `*sizep`.
    pub fn len(&self) -> usize {
        match self {
            Self::Mem(m) => m.len(),
            #[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
            Self::Port(p) => p.len(),
        }
    }

    /// Whether there is no register at all.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::boxed::Box;

    use sysdefs::base::param::PAGE_SIZE;
    use sysdefs::base::types::Paddr;

    use super::*;
    use crate::dev::mmio::DevCache;
    use crate::dev::pio::{peek, port_test_reset};
    use crate::testutil;

    /// A test device's layout.
    struct TestRegs;

    impl RegBlock for TestRegs {
        const SIZE: usize = 0x20;
    }

    const R8: Reg<TestRegs, u8> = Reg::new(0x03);
    const R16: Reg<TestRegs, u16> = Reg::new(0x06);
    const R32: Reg<TestRegs, u32> = Reg::new(0x1c);

    /// The device's registers in memory, in a page of the test's own.
    fn mem() -> BusRegs<TestRegs> {
        #[repr(C, align(4096))]
        struct DevPage([u8; PAGE_SIZE]);
        let frame =
            Paddr::new(Box::into_raw(Box::new(DevPage([0; PAGE_SIZE]))).expose_provenance());
        let m = &testutil::pmap_boot().mapper;
        let va = m.device_va(PAGE_SIZE).expect("the host's device window");
        BusRegs::Mem(
            m.map_device(va, frame, 0, TestRegs::SIZE, DevCache::Device)
                .unwrap(),
        )
    }

    /// The device's registers at ports 0xc040 to 0xc05f.
    fn ports() -> BusRegs<TestRegs> {
        port_test_reset();
        BusRegs::Port(
            crate::dev::pio::tests::SPACE
                .map(0xc040, TestRegs::SIZE)
                .unwrap(),
        )
    }

    #[test]
    fn a_driver_sees_no_difference_between_the_spaces() {
        for regs in [mem(), ports()] {
            assert_eq!((regs.len(), regs.is_empty()), (TestRegs::SIZE, false));
            regs.write(R8, 0x5a);
            regs.write(R16, 0x1234);
            regs.write(R32, 0xdead_beef);
            assert_eq!(
                (regs.read(R8), regs.read(R16), regs.read(R32)),
                (0x5a, 0x1234, 0xdead_beef)
            );
            assert_eq!(regs.read_at::<u8>(0x07), 0x12);
            regs.write_at::<u16>(0x1e, 0xcafe);
            assert_eq!(regs.read(R32), 0xcafe_beef);
        }
        assert_eq!((peek(0xc043), peek(0xc05f)), (0x5a, 0xca));
    }

    #[test]
    fn a_fifo_is_one_register_whatever_the_space() {
        for regs in [mem(), ports()] {
            regs.write(R32, 0x1122_3344);
            regs.write_at::<u16>(0x08, 0);
            regs.write_multi(R16, &[1, 2, 0xa55a]);
            assert_eq!(regs.read(R16), 0xa55a, "the last word, in one place");
            let mut dst = [0u16; 3];
            regs.read_multi(R16, &mut dst);
            assert_eq!(dst, [0xa55a; 3]);
            regs.write_multi::<u16>(R16, &[]);
            assert_eq!((regs.read(R16), regs.read(R32)), (0xa55a, 0x1122_3344));
            assert_eq!(regs.read_at::<u16>(0x08), 0, "the next register");
        }
    }

    #[test]
    #[should_panic(expected = "bus_space: a 2-byte access")]
    fn memory_refuses_an_offset_past_the_registers() {
        let _ = mem().read_at::<u16>(TestRegs::SIZE);
    }

    #[test]
    #[should_panic(expected = "bus_space: a 2-byte access")]
    fn ports_refuse_an_offset_past_the_registers() {
        let _ = ports().read_at::<u16>(TestRegs::SIZE);
    }
}
/* </TESTS> */

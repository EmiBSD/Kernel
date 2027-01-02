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
//! Device registers behind the CPU's I/O ports: `bus_space(9)`'s other space as a value,
//! [`PortIo<R>`], read and written through the same typed offsets as mapped registers
//! ([`Reg<R, T>`](crate::dev::mmio::Reg)). Compiled for amd64 and for the host tests: arm64 has
//! no port.
//!
//! A range is made only by [`PortSpace::map`], and the port space is one value, taken once
//! ([`PortSpace::take`]) by the kernel: `kernel::dev::pio` holds it. A range is checked once
//! against the layout `R` and the end of the space, so a register at a fixed offset costs one
//! instruction and no check; a computed offset is checked at each access, as in
//! [`Mmio`](crate::dev::mmio::Mmio).
//!
//! The trust boundary (`sys/hal/mem/trust.rs`): that the ports are those of the device that `R`
//! describes is the caller's word, as the physical range of a device mapping is. A port access
//! reaches no memory; what a device does when it is told to is the driver's to know.
//!
//! ## Redesign
//! - Not a port. In C a port is an integer in a `bus_space_handle_t` under the tag
//!   `X86_BUS_SPACE_IO`, whose function table (`amd64/include/bus.h`, `x86_bus_space_io_ops`)
//!   makes each access an indirect call. Here the space is the type, each access one
//!   instruction inlined.
//! - The C keeps the ranges apart with an extent (`ioport_ex`, `amd64/bus_space.c`). That
//!   accounting is the kernel's, where the extents are: this module does not refuse a range that
//!   overlaps another, which costs no memory safety (no port is memory).

use core::marker::PhantomData;
use core::mem::size_of;
use core::sync::atomic::{AtomicBool, Ordering};

use sysdefs::base::errno::Errno;

use crate::arch::current::pio as machine;
use crate::assert::hal_panic;
use crate::dev::mmio::{Reg, RegBlock};
use crate::dev::regs::PortWord;

use word::Port;

/// The host double's per-thread port space, for the tests of the drivers.
#[cfg(not(target_os = "none"))]
pub use crate::arch::current::pio::{
    TestDevice, peek, poke, port_test_device, port_test_reset, written,
};

/// The size of the port space: the ports are 16 bits (the C's `ioport_ex` goes from 0 to
/// `0xffff`).
pub const PORT_SPACE_SIZE: usize = 0x1_0000;

/// The instructions of each width, the supertrait of [`PortWord`] on a machine with ports.
pub(crate) mod word {
    use super::machine;

    /// The number of a port inside a [`PortIo`](super::PortIo), which alone makes one, at each
    /// access. [`PortInsn`]'s functions can be called by whoever can write the bound
    /// [`PortWord`](super::PortWord), so what they take is not a number but this: no code
    /// outside `hal::dev::pio` can have one. Nothing but its field makes it (no `Clone`,
    /// `Default` or `From`), and at run time it is the number.
    pub struct Port(pub(super) u16);

    /// The four port instructions of one width.
    pub trait PortInsn: Sized {
        /// `in`.
        fn input(port: Port) -> Self;
        /// `out`.
        fn output(port: Port, v: Self);
        /// `rep ins`: as many as `dst` holds, all from `port`.
        fn input_multi(port: Port, dst: &mut [Self]);
        /// `rep outs`: all of `src`, all to `port`.
        fn output_multi(port: Port, src: &[Self]);
    }

    /// `PortInsn` of `$t` by the machine's four functions of that width.
    macro_rules! port_insn {
        ($t:ty, $in:ident, $out:ident, $ins:ident, $outs:ident) => {
            impl PortInsn for $t {
                #[inline(always)]
                fn input(port: Port) -> Self {
                    machine::$in(port.0)
                }
                #[inline(always)]
                fn output(port: Port, v: Self) {
                    machine::$out(port.0, v);
                }
                #[inline(always)]
                fn input_multi(port: Port, dst: &mut [Self]) {
                    machine::$ins(port.0, dst);
                }
                #[inline(always)]
                fn output_multi(port: Port, src: &[Self]) {
                    machine::$outs(port.0, src);
                }
            }
        };
    }
    port_insn!(u8, inb, outb, insb, outsb);
    port_insn!(u16, inw, outw, insw, outsw);
    port_insn!(u32, inl, outl, insl, outsl);
}

/// A device's registers at consecutive ports: `bus_space_tag_t` and `bus_space_handle_t` of
/// the I/O space in one value. Made only by [`PortSpace::map`] and consumed by
/// [`PortSpace::unmap`]. `Send` and `Sync` by its fields: an access is one instruction, which
/// threads may run at once (as the C's CPUs do).
///
/// Its registers are read and written through it:
///
/// ```
/// use hal::dev::{mmio::Untyped, pio::PortIo, regs::PortWord};
/// fn outp<T: PortWord>(p: &PortIo<Untyped>, off: usize, v: T) {
///     p.write_at(off, v);
/// }
/// ```
///
/// There is no other way to a port. The instructions are functions of the widths, which the
/// bound [`PortWord`] brings with it, and they take a port that only a range makes, so the
/// number of one does not compile (E0308, mismatched types):
///
/// ```compile_fail,E0308
/// use hal::dev::regs::PortWord;
/// fn outp<T: PortWord>(p: u16, v: T) {
///     T::output(p, v);
/// }
/// ```
///
/// ```compile_fail,E0308
/// use hal::dev::regs::PortWord;
/// fn inp<T: PortWord>(p: u16) -> T {
///     T::input(p)
/// }
/// ```
///
/// The number is all that is wrong there: with the port left for the compiler to infer, the same
/// calls compile, as functions that nobody has a port to call with.
///
/// ```
/// use hal::dev::regs::PortWord;
/// fn outp<T: PortWord>(v: T) {
///     let _never_called = |p| T::output(p, v);
/// }
/// fn inp<T: PortWord>() {
///     let _never_called = |p| -> T { T::input(p) };
/// }
/// ```
///
/// A range keeps its layout, as a [`Reg`] does: that a layout is a value of another type whose
/// `SIZE` is larger does not make its range one of the other's (mismatched types):
///
/// ```
/// use core::marker::PhantomData;
/// use hal::dev::{mmio::RegBlock, pio::PortIo};
/// struct L<T>(PhantomData<T>);
/// type Sub = L<for<'a> fn(&'a u8)>;
/// type Sup = L<fn(&'static u8)>;
/// impl RegBlock for Sub {
///     const SIZE: usize = 8;
/// }
/// #[allow(coherence_leak_check)]
/// impl RegBlock for Sup {
///     const SIZE: usize = 0x1_0000;
/// }
/// fn layout(l: Sub) -> Sup {
///     l
/// }
/// fn same(m: PortIo<Sub>) -> PortIo<Sub> {
///     m
/// }
/// ```
///
/// ```compile_fail,E0308
/// use core::marker::PhantomData;
/// use hal::dev::{mmio::RegBlock, pio::PortIo};
/// struct L<T>(PhantomData<T>);
/// type Sub = L<for<'a> fn(&'a u8)>;
/// type Sup = L<fn(&'static u8)>;
/// impl RegBlock for Sub {
///     const SIZE: usize = 8;
/// }
/// #[allow(coherence_leak_check)]
/// impl RegBlock for Sup {
///     const SIZE: usize = 0x1_0000;
/// }
/// fn other(m: PortIo<Sub>) -> PortIo<Sup> {
///     m
/// }
/// ```
pub struct PortIo<R: RegBlock> {
    /// The first port.
    base: u16,
    /// How many ports; `base + len` is at most [`PORT_SPACE_SIZE`] and `len` at least `R::SIZE`.
    len: u32,
    /// Invariant in `R`: `len` is at least this layout's `SIZE`, and [`Reg`] says why that is
    /// not another's.
    _layout: PhantomData<fn(R) -> R>,
}

impl<R: RegBlock> PortIo<R> {
    /// `bus_space_read_N(t, h, o)` of the register `r`.
    #[inline(always)]
    pub fn read<T: PortWord>(&self, r: Reg<R, T>) -> T {
        T::input(self.port(r.offset()))
    }

    /// `bus_space_write_N(t, h, o, v)` of the register `r`.
    #[inline(always)]
    pub fn write<T: PortWord>(&self, r: Reg<R, T>, v: T) {
        T::output(self.port(r.offset()), v);
    }

    /// `bus_space_read_N(t, h, off)` at a computed offset; `panic(9)` when the word does not lie
    /// inside the range. An `off` not aligned for `T` is read as it is: the port space has no
    /// alignment, and the C asks for none.
    #[inline]
    pub fn read_at<T: PortWord>(&self, off: usize) -> T {
        self.check::<T>(off);
        T::input(self.port(off))
    }

    /// `bus_space_write_N(t, h, off, v)` at a computed offset; `panic(9)` as
    /// [`PortIo::read_at`].
    #[inline]
    pub fn write_at<T: PortWord>(&self, off: usize, v: T) {
        self.check::<T>(off);
        T::output(self.port(off), v);
    }

    /// `bus_space_read_multi_N(t, h, o, dst, dst.len())`: the register `r` read once per element
    /// of `dst` (a FIFO).
    #[inline]
    pub fn read_multi<T: PortWord>(&self, r: Reg<R, T>, dst: &mut [T]) {
        T::input_multi(self.port(r.offset()), dst);
    }

    /// `bus_space_write_multi_N(t, h, o, src, src.len())`: every element of `src` written to the
    /// register `r`, in order.
    #[inline]
    pub fn write_multi<T: PortWord>(&self, r: Reg<R, T>, src: &[T]) {
        T::output_multi(self.port(r.offset()), src);
    }

    /// The range's length in ports.
    pub fn len(&self) -> usize {
        self.len as usize
    }

    /// Whether the range has no port (an `Untyped` range of size 0).
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The port at `off`, an offset proved inside the range (a [`Reg`] of `R`, whose end is
    /// inside `R::SIZE`, or [`PortIo::check`]): `base + off` is below [`PORT_SPACE_SIZE`], so the
    /// 16-bit sum does not wrap.
    #[inline(always)]
    fn port(&self, off: usize) -> Port {
        Port(self.base.wrapping_add(off as u16))
    }

    /// Panics unless a `T` at `off` lies inside the range.
    #[inline]
    fn check<T: PortWord>(&self, off: usize) {
        let len = self.len();
        if off > len || len - off < size_of::<T>() {
            hal_panic(format_args!(
                "bus_space: a {}-byte access at {off:#x} of a {len:#x}-byte port range at {:#x}",
                size_of::<T>(),
                self.base
            ));
        }
    }
}

/// The CPU's port space, whose holder alone makes ranges of it. One value per kernel, neither
/// `Clone` nor `Copy`.
pub struct PortSpace(());

/// Whether the [`PortSpace`] was taken.
static TAKEN: AtomicBool = AtomicBool::new(false);

impl PortSpace {
    /// The port space, to its first taker only; `None` afterwards.
    pub fn take() -> Option<Self> {
        if TAKEN.swap(true, Ordering::AcqRel) {
            None
        } else {
            Some(Self(()))
        }
    }

    /// `bus_space_map(X86_BUS_SPACE_IO, base, len, 0, &h)`: the `len` ports from `base` as `R`'s
    /// registers. `EINVAL` when they go past the last port or are fewer than `R::SIZE`. There is
    /// nothing to map: a port is reached by its number.
    pub fn map<R: RegBlock>(&self, base: u16, len: usize) -> Result<PortIo<R>, Errno> {
        if len > PORT_SPACE_SIZE - usize::from(base) || len < R::SIZE {
            return Err(Errno::EINVAL);
        }
        Ok(PortIo {
            base,
            // At most `PORT_SPACE_SIZE`.
            len: len as u32,
            _layout: PhantomData,
        })
    }

    /// `bus_space_unmap`: the range given up, its first port and length handed back for the
    /// holder's accounting.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "the range is taken by value so that no access through it can follow"
    )]
    pub fn unmap<R: RegBlock>(&self, p: PortIo<R>) -> (u16, usize) {
        (p.base, p.len())
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    use std::vec;

    use super::*;
    use crate::dev::mmio::Untyped;

    /// A test device's layout: 0x20 ports.
    struct TestRegs;

    impl RegBlock for TestRegs {
        const SIZE: usize = 0x20;
    }

    const R8: Reg<TestRegs, u8> = Reg::new(0x01);
    const R16: Reg<TestRegs, u16> = Reg::new(0x02);
    const R32: Reg<TestRegs, u32> = Reg::new(0x04);
    const LAST: Reg<TestRegs, u32> = Reg::new(0x1c);

    /// The space for a test: the token itself is the process's, taken by one test below.
    pub(crate) const SPACE: PortSpace = PortSpace(());

    #[test]
    fn a_range_goes_between_threads_whatever_its_layout() {
        fn shared<T: Send + Sync>() {}
        // A layout that is neither: the marker holds none.
        struct Here(#[allow(dead_code, reason = "a layout is never made")] *const u8);
        impl RegBlock for Here {
            const SIZE: usize = 1;
        }
        shared::<PortIo<Here>>();
        shared::<crate::dev::mmio::Mmio<Here>>();
        shared::<Reg<Here, u8>>();
        shared::<crate::dev::regs::BusRegs<Here>>();
    }

    #[test]
    fn the_port_space_is_taken_once() {
        assert!(PortSpace::take().is_some());
        assert!(PortSpace::take().is_none());
        assert!(PortSpace::take().is_none());
    }

    #[test]
    fn a_range_ends_inside_the_space_and_holds_its_layout() {
        // (base, len, whether it maps as `Untyped`, whether as `TestRegs`)
        for (base, len, untyped, typed) in [
            (0u16, PORT_SPACE_SIZE, true, true),
            (0, PORT_SPACE_SIZE + 1, false, false),
            (1, PORT_SPACE_SIZE, false, false),
            (0xffe0, 0x20, true, true),
            (0xffe1, 0x20, false, false),
            (0xffff, 1, true, false),
            (0xffff, 2, false, false),
            (0xc040, 0x1f, true, false),
            (0xc040, 0, true, false),
            (0, usize::MAX, false, false),
        ] {
            let u = SPACE.map::<Untyped>(base, len);
            let t = SPACE.map::<TestRegs>(base, len);
            assert_eq!(u.is_ok(), untyped, "{base:#x} {len:#x}");
            assert_eq!(t.is_ok(), typed, "{base:#x} {len:#x} typed");
            for e in [u.err(), t.err()].into_iter().flatten() {
                assert_eq!(e, Errno::EINVAL);
            }
        }
        let p = SPACE.map::<TestRegs>(0xffe0, 0x20).unwrap();
        assert_eq!((p.len(), p.is_empty()), (0x20, false));
        assert_eq!(SPACE.unmap(p), (0xffe0, 0x20));
    }

    #[test]
    fn each_width_reaches_its_ports() {
        port_test_reset();
        // The last register of the range ends at the last port.
        let p = SPACE.map::<TestRegs>(0xffe0, TestRegs::SIZE).unwrap();
        p.write(R8, 0x7e);
        p.write(R16, 0xa55a);
        p.write(R32, 0xdead_beef);
        p.write(LAST, 0x0102_0304);
        assert_eq!(peek(0xffe1), 0x7e);
        assert_eq!((peek(0xffe2), peek(0xffe3)), (0x5a, 0xa5));
        assert_eq!(peek(0xffff), 0x01);
        assert_eq!(
            (p.read(R8), p.read(R16), p.read(R32), p.read(LAST)),
            (0x7e, 0xa55a, 0xdead_beef, 0x0102_0304)
        );
        // At computed offsets, aligned or not.
        assert_eq!(p.read_at::<u8>(4), 0xef);
        assert_eq!(p.read_at::<u16>(3), 0xefa5);
        assert_eq!(p.read_at::<u32>(0x1c), 0x0102_0304);
        p.write_at::<u16>(0x11, 0x1234);
        assert_eq!((peek(0xfff1), peek(0xfff2)), (0x34, 0x12));
    }

    #[test]
    fn the_multi_forms_stay_on_one_port() {
        port_test_reset();
        let p = SPACE.map::<TestRegs>(0x1f0, TestRegs::SIZE).unwrap();
        poke(0x1f2, 0xcd);
        poke(0x1f3, 0xab);
        let mut words = [0u16; 4];
        p.read_multi(R16, &mut words);
        assert_eq!(words, [0xabcd; 4]);
        p.write_multi(R16, &[1, 2, 3]);
        p.write_multi(R8, &[9, 8]);
        p.write_multi(R32, &[]);
        assert_eq!(
            written(),
            vec![(0x1f2, 1), (0x1f2, 2), (0x1f2, 3), (0x1f1, 9), (0x1f1, 8)]
        );
        // Nothing beside the port was written.
        assert_eq!(peek(0x1f4), 0xff);
        let mut none: [u8; 0] = [];
        p.read_multi(R8, &mut none);
    }

    #[test]
    fn a_test_s_device_answers_at_its_ports() {
        use core::cell::RefCell;
        use std::rc::Rc;

        /// Counts its reads and keeps the last byte that it is told.
        struct Counter(u8, u8);
        impl TestDevice for Counter {
            fn read(&mut self, _port: u16) -> u8 {
                self.0 += 1;
                self.0
            }
            fn write(&mut self, _port: u16, v: u8) {
                self.1 = v;
            }
        }
        port_test_reset();
        let dev = Rc::new(RefCell::new(Counter(0, 0)));
        port_test_device(0x60..0x61, dev.clone());
        let p = SPACE.map::<TestRegs>(0x60, TestRegs::SIZE).unwrap();
        assert_eq!([p.read_at::<u8>(0), p.read_at::<u8>(0)], [1, 2]);
        assert_eq!(p.read_at::<u8>(1), 0xff);
        p.write_at::<u8>(0, 0x5a);
        p.write_at::<u8>(1, 0xa5);
        assert_eq!((dev.borrow().1, peek(0x61)), (0x5a, 0xa5));
        assert_eq!(written(), vec![(0x60, 0x5a), (0x61, 0xa5)]);
        port_test_reset();
        assert_eq!(p.read_at::<u8>(0), 0xff);
    }

    #[test]
    #[should_panic(expected = "a 4-byte access at 0x1d of a 0x20-byte port range at 0xc040")]
    fn a_read_past_the_range_panics() {
        let p = SPACE.map::<TestRegs>(0xc040, TestRegs::SIZE).unwrap();
        let _ = p.read_at::<u32>(0x1d);
    }

    #[test]
    #[should_panic(expected = "a 1-byte access")]
    fn a_write_far_past_the_range_panics() {
        // The offset's low 16 bits alone would be inside.
        let p = SPACE.map::<TestRegs>(0xc040, TestRegs::SIZE).unwrap();
        p.write_at::<u8>(PORT_SPACE_SIZE, 0);
    }
}
/* </TESTS> */

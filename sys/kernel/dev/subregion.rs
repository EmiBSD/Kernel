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
//! Registers that several drivers have a part of each: `bus_space_subregion(9)`.
//!
//! Not an OpenBSD file. In the C a part is the card's handle with an offset added, and the card's
//! driver unmaps the whole when its ports are gone. Here a part is a value that counts: the
//! registers stay mapped while anybody has one of them, and who lets the last one go unmaps them.
//!
//! ## Redesign
//! - An access is checked against the whole, as any access of a `BusRegs` is, so no offset of a part
//!   reaches past what the card decodes.
//! - The drop of the last part is `bus_space_unmap`, which may sleep for the kernel's map. So a part
//!   is let go by a thread that holds no mutex, which the drop asserts (`assertwaitok`): a driver
//!   whose interrupt reads one keeps it inside a lock, its detach takes it out from there, and a part
//!   that is used beside a lock's guard is declared before it.

use hal::dev::mmio::Untyped;
use hal::dev::regs::{BusRegs, PortWord};
use hal::mem::malloc::{M_WAITOK, MArc};
use hal::sync::sleep::assertwaitok;

use crate::assert::kpanic;
use crate::dev::device::M_DEVBUF;
use crate::dev::pci::pci_map::pci_mapreg_unmap_regs;

/// The registers as they were mapped; `None` only inside the drop.
struct Whole(Option<BusRegs<Untyped>>);

impl Whole {
    fn regs(&self) -> &BusRegs<Untyped> {
        match &self.0 {
            Some(regs) => regs,
            None => kpanic(format_args!("subregion: registers already unmapped")),
        }
    }
}

impl Drop for Whole {
    /// `bus_space_unmap(t, h, size)`.
    fn drop(&mut self) {
        if let Some(regs) = self.0.take() {
            assertwaitok();
            #[cfg(test)]
            tests::UNMAPPED.with(|at| at.borrow_mut().push(hal::cpu::curcpu().cpl()));
            pci_mapreg_unmap_regs(regs);
        }
    }
}

/// A device's registers from one of them on, for as long as this is kept.
#[derive(Clone)]
pub struct Subregion {
    /// All of them.
    whole: MArc<Whole>,
    /// Where these begin.
    at: usize,
}

impl Subregion {
    /// All of `regs`, whose owner this is now.
    pub fn new(regs: BusRegs<Untyped>) -> Self {
        match MArc::new(M_DEVBUF, M_WAITOK, Whole(Some(regs))) {
            Some(whole) => Self { whole, at: 0 },
            None => kpanic(format_args!("subregion: malloc(M_WAITOK) failed")),
        }
    }

    /// `bus_space_subregion(t, h, at, len() - at, &nh)`: these from `at` on, when there are `need`
    /// bytes of them at least.
    pub fn part(&self, at: usize, need: usize) -> Option<Self> {
        if at.checked_add(need)? > self.len() {
            return None;
        }
        Some(Self {
            whole: self.whole.clone(),
            at: self.at + at,
        })
    }

    /// How many bytes there are.
    pub fn len(&self) -> usize {
        self.whole.regs().len() - self.at
    }

    /// Whether they begin at a multiple of `n`, as the card decodes them.
    pub fn is_aligned(&self, n: usize) -> bool {
        // A base address is aligned to what it covers, which is four bytes at least.
        self.at.is_multiple_of(n)
    }

    /// Whether there is none.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// `bus_space_read_N(t, h, off)`; `panic(9)` when it is not one of the registers.
    #[inline]
    pub fn read_at<T: PortWord>(&self, off: usize) -> T {
        self.whole.regs().read_at(self.at + off)
    }

    /// `bus_space_write_N(t, h, off, v)`; `panic(9)` as [`Subregion::read_at`].
    #[inline]
    pub fn write_at<T: PortWord>(&self, off: usize, v: T) {
        self.whole.regs().write_at(self.at + off, v);
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    use std::cell::RefCell;
    use std::vec::Vec;

    use hal::cpu::intr::IPL_NONE;
    use hal::dev::pio::{peek, port_test_reset};

    use super::*;
    use crate::dev::pio::{map, pio_test_reset};
    use crate::testutil;

    std::thread_local! {
        /// The interrupt level of each unmapping in this thread.
        pub(super) static UNMAPPED: RefCell<Vec<i32>> = const { RefCell::new(Vec::new()) };
    }

    /// How many were unmapped since the last question, each by who may sleep.
    pub(crate) fn unmapped() -> usize {
        let at = UNMAPPED.take();
        assert!(at.iter().all(|&l| l == IPL_NONE), "under a lock: {at:?}");
        at.len()
    }

    #[test]
    fn a_part_begins_where_it_says_and_ends_with_the_whole() {
        testutil::install();
        let _mem = testutil::pages_install(4 << 20);
        pio_test_reset();
        port_test_reset();
        let ports = || map::<Untyped>(0xd000, 0x20);
        let whole = Subregion::new(BusRegs::Port(ports().expect("free ports")));
        assert_eq!((whole.len(), whole.is_empty()), (0x20, false));

        let second = whole.part(8, 8).expect("the second port");
        second.write_at(1, 0x5au8);
        assert_eq!(peek(0xd009), 0x5a);
        assert_eq!(whole.read_at::<u8>(9), 0x5a);
        assert_eq!(second.len(), 0x18);
        // A part of a part counts from its own beginning.
        let third = second.part(8, 8).expect("the third");
        third.write_at(0, 0x17u8);
        assert_eq!((peek(0xd010), third.len()), (0x17, 0x10));

        // What does not hold what is needed is no part.
        for (at, need) in [(0x19, 8), (0x20, 1), (0x21, 0), (usize::MAX, 2)] {
            assert!(whole.part(at, need).is_none(), "{at:#x}");
        }
        assert!(whole.part(0x18, 8).is_some());

        // The ports are somebody's until the last part goes.
        drop(whole);
        drop(second);
        assert!(ports().is_err());
        assert_eq!(unmapped(), 0);
        drop(third);
        assert!(ports().is_ok());
        assert_eq!(unmapped(), 1);
    }
}
/* </TESTS> */

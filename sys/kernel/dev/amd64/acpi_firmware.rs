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
 * Copyright (c) 2005 Thorsten Lockert <tholo@sigmasoft.com>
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
//! What amd64's acpi(4) shares with the machine's firmware: the root pointer, found
//! ([`acpi_probe`]), and the global lock ([`acquire`], [`release`]). Compiled for the host tests too.
//!
//! Upstream: sys/arch/amd64/amd64/acpi_machdep.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/acpi_machdep.rs@e8249449d905
//!
//! ## Deviations
//! - The last candidate of an area is read whole where the area does not end with its page; one that
//!   would end past the area read is no root pointer.
//! - Without a FACS there is nobody to share the global lock with: it is taken, and no one waits.
//!
//! ## Redesign
//! - The search reads the firmware's memory through a function that answers a copy, so the host runs
//!   it over a memory of its own; who gives it decides what may be read (`bios(4)`'s
//!   `firmware_copy`). LZ kept the area mapped and made a slice of it.
//! - The global lock is a word of the FACS's mapping, changed by [`Mmio::compare_exchange_at`]; what it
//!   becomes is a function of what it was.

use core::mem::offset_of;
use core::ops::Deref;

use hal::dev::mmio::{Mmio, Untyped};
use hal::user::pod_from_bytes;

use crate::base::prf::printf;
use crate::dev::acpi::acpireg::{AcpiFacs, AcpiRsdp, AcpiRsdp1, RSDP_SIG};
use crate::dev::acpi::acpiutil::acpi_checksum;
use crate::dev::acpi::acpivar::{GL_BIT_OWNED, GL_BIT_PENDING};

/// `NBPG`.
const PAGE: usize = 0x1000;
/// `IOM_BEGIN` (`<dev/isa/isareg.h>`): the start of the ISA bus's hole.
const IOM_BEGIN: u64 = 0xa_0000;
/// Where the BIOS's data area has the segment of the extended one.
const EBDA_SEGMENT: usize = 0x40e;
/// `ACPI_BIOS_RSDP_WINDOW_BASE`.
const ACPI_BIOS_RSDP_WINDOW_BASE: u64 = 0xe_0000;
/// `ACPI_BIOS_RSDP_WINDOW_SIZE`.
const ACPI_BIOS_RSDP_WINDOW_SIZE: usize = 0x2_0000;
/// A root pointer is at a multiple of this from the start of its area.
const STEP: usize = 16;

/// Whether `b` starts with a root pointer that is whole and whose checksums are right.
fn is_rsdp(b: &[u8]) -> bool {
    // is there a valid signature?
    if !b.starts_with(RSDP_SIG) {
        return false;
    }
    // is the checksum valid?
    let sums = |len: usize| b.get(..len).is_some_and(|b| acpi_checksum(b) == 0);
    if !sums(size_of::<AcpiRsdp1>()) {
        return false;
    }
    // check the extended checksum as needed
    match pod_from_bytes::<AcpiRsdp1>(b).map(|r| r.revision) {
        Some(0) => true,
        Some(2..=4) => sums(size_of::<AcpiRsdp>()),
        _ => false,
    }
}

/// `acpi_scan(&handle, pa, len)`: the address of the first root pointer that starts in the `len`
/// bytes at `pa`. `read` copies the firmware's memory; `None` is memory that is not to be read.
fn acpi_scan<B: Deref<Target = [u8]>>(
    pa: u64,
    len: usize,
    read: &impl Fn(u64, usize) -> Option<B>,
) -> Option<u64> {
    // One that starts in the last bytes ends past them. An area that ends with its page has no more.
    let more = if (pa as usize).wrapping_add(len).is_multiple_of(PAGE) {
        0
    } else {
        size_of::<AcpiRsdp>() - STEP
    };
    let area = read(pa, len + more)?;
    let at = (0..len)
        .step_by(STEP)
        .find(|&at| area.get(at..).is_some_and(is_rsdp))?;
    Some(pa + at as u64)
}

/// `acpi_probe`: where the root pointer is: at `passed`, the address that the loader gave (0 for
/// none), in the extended BIOS data area, or in the BIOS's memory.
pub fn acpi_probe<B: Deref<Target = [u8]>>(
    passed: u64,
    read: impl Fn(u64, usize) -> Option<B>,
) -> Option<u64> {
    if passed != 0
        && let Some(at) = acpi_scan(passed, STEP, &read)
    {
        return Some(at);
    }

    let ebda = read(0, PAGE).and_then(|page| {
        let b = page.get(EBDA_SEGMENT..)?.first_chunk()?;
        Some(u64::from(u16::from_le_bytes(*b)) << 4)
    });
    match ebda {
        None => printf(format_args!("acpi: failed to map BIOS data area\n")),
        Some(ebda) if ebda != 0 && ebda < IOM_BEGIN => {
            if let Some(at) = acpi_scan(ebda, 1024, &read) {
                return Some(at);
            }
        }
        Some(_) => {}
    }

    acpi_scan(
        ACPI_BIOS_RSDP_WINDOW_BASE,
        ACPI_BIOS_RSDP_WINDOW_SIZE,
        &read,
    )
}

/// The global lock's place in the FACS.
const GLOBAL_LOCK: usize = offset_of!(AcpiFacs, global_lock);

/// Changes the global lock of `facs` to what `next` makes of it; what it was.
fn change(facs: &Mmio<Untyped>, next: impl Fn(u32) -> u32) -> u32 {
    let mut old = facs.read_at::<u32>(GLOBAL_LOCK);
    loop {
        match facs.compare_exchange_at(GLOBAL_LOCK, old, next(old)) {
            Ok(was) => return was,
            Err(is) => old = is,
        }
    }
}

/// `acpi_acquire_glk(&facs->global_lock)`: takes the global lock, or, when it is taken, sets the
/// pending bit and answers false: the firmware then says when it is free, for another try.
pub fn acquire(facs: Option<&Mmio<Untyped>>) -> bool {
    let Some(facs) = facs else {
        return true;
    };
    let taken = |old: u32| old & GL_BIT_OWNED != 0;
    let was = change(facs, |old| {
        (old & !GL_BIT_PENDING) | GL_BIT_OWNED | if taken(old) { GL_BIT_PENDING } else { 0 }
    });
    !taken(was)
}

/// `acpi_release_glk(&facs->global_lock)`: gives it back; whether the firmware waits for it, which is
/// then to be told.
pub fn release(facs: Option<&Mmio<Untyped>>) -> bool {
    facs.is_some_and(|facs| {
        change(facs, |old| old & !(GL_BIT_PENDING | GL_BIT_OWNED)) & GL_BIT_PENDING != 0
    })
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The root pointer's search over a memory of the test's own, which refuses what the machine's
    // does: the address passed, the extended BIOS data area, the BIOS's memory, and what is refused
    // in each. The global lock's words, by
    // the bits of ACPI's 5.2.10.1.

    use std::cell::RefCell;
    use std::vec;
    use std::vec::Vec;

    use super::*;
    use crate::base::memmap::{AVAIL_START, KernelLayout, firmware_range};
    use crate::testutil;
    use crate::vm::km;
    use hal::dev::mmio::DevCache;
    use sysdefs::base::types::Paddr;

    /// A root pointer of `revision`, its checksums right.
    fn rsdp(revision: u8) -> [u8; 36] {
        let mut b = [0u8; 36];
        b[..8].copy_from_slice(RSDP_SIG);
        b[15] = revision;
        b[16..20].copy_from_slice(&0x7fe1_4028_u32.to_le_bytes());
        b[8] = 0u8.wrapping_sub(b[..20].iter().fold(0, |s: u8, &x| s.wrapping_add(x)));
        b[20] = 36;
        b[24..32].copy_from_slice(&0x7fe1_40e8_u64.to_le_bytes());
        b[32] = 0u8.wrapping_sub(b.iter().fold(0, |s: u8, &x| s.wrapping_add(x)));
        b
    }

    /// The first MB and a page of high memory, with what was asked of it.
    struct Memory {
        low: Vec<u8>,
        high: Vec<u8>,
        asked: RefCell<Vec<(u64, usize)>>,
    }
    const HIGH: u64 = 0x7fe1_4000;
    /// Memory that the loader's map called free, and `uvm` has.
    const TAKEN: u64 = 0x7000_0000;

    /// Whose the page at `pa` is, on QEMU's q35 with 2 GB: what `firmware_copy` asks.
    fn used(pa: Paddr) -> bool {
        const LAYOUT: KernelLayout = KernelLayout {
            start: 0,
            text_end: 0,
            kern_end: 0,
            first_avail: 0x310_0000,
            avail_start: AVAIL_START + 3 * 0x1000,
            direct: (0, 0),
        };
        let pa = pa.as_usize() as u64;
        let managed = (0x310_0000..0x7fe0_0000).contains(&pa) || (0x2_6000..0x9_f000).contains(&pa);
        LAYOUT.firmware_pa_used(pa, managed)
    }

    impl Memory {
        fn new() -> Self {
            Self {
                low: vec![0; 0x10_0000],
                high: vec![0; 0x1000],
                asked: RefCell::new(Vec::new()),
            }
        }
        fn put(&mut self, pa: u64, b: &[u8]) {
            let (m, at) = if pa < HIGH {
                (&mut self.low, pa as usize)
            } else {
                (&mut self.high, (pa - HIGH) as usize)
            };
            m[at..at + b.len()].copy_from_slice(b);
        }
        fn ebda(&mut self, pa: u64) {
            self.put(0x40e, &((pa >> 4) as u16).to_le_bytes());
        }
        fn read(&self, pa: u64, len: usize) -> Option<Vec<u8>> {
            self.asked.borrow_mut().push((pa, len));
            firmware_range(pa, len, used).ok()?;
            let (m, at) = if pa < HIGH {
                (&self.low, pa as usize)
            } else {
                (&self.high, (pa - HIGH) as usize)
            };
            m.get(at..at + len).map(<[u8]>::to_vec)
        }
        fn probe(&self, passed: u64) -> Option<u64> {
            acpi_probe(passed, |pa, len| self.read(pa, len))
        }
    }

    #[test]
    fn the_address_passed_is_the_first_asked() {
        let mut m = Memory::new();
        m.put(HIGH + 0x14, &rsdp(2));
        m.put(0xf_0000, &rsdp(0));
        assert_eq!(m.probe(HIGH + 0x14), Some(HIGH + 0x14));
        // Read whole, no page but its own, and nothing else asked.
        assert_eq!(*m.asked.borrow(), [(HIGH + 0x14, 36)]);
    }

    #[test]
    fn one_that_is_not_there_is_searched_for() {
        let mut m = Memory::new();
        m.put(0xf_52a0, &rsdp(0));
        // No signature at the address passed; one past what is memory; none passed.
        for passed in [HIGH, HIGH + 0xff0, HIGH + 0x10_0000, TAKEN, 0x1000, 0] {
            assert_eq!(m.probe(passed), Some(0xf_52a0), "{passed:#x}");
        }
        // The whole area, and no byte past the first MB.
        assert_eq!(m.asked.borrow().last(), Some(&(0xe_0000, 0x2_0000)));
    }

    #[test]
    fn the_extended_data_area_comes_before_the_bios() {
        let mut m = Memory::new();
        m.put(0xf_0000, &rsdp(0));
        m.ebda(0x9_fc00);
        m.put(0x9_fc00 + 0x3c0, &rsdp(2));
        assert_eq!(m.probe(0), Some(0x9_ffc0));

        // Its first KB alone, at multiples of 16.
        let mut m = Memory::new();
        m.put(0xf_0000, &rsdp(0));
        m.ebda(0x9_f000);
        m.put(0x9_f000 + 1024, &rsdp(2));
        m.put(0x9_f008, &rsdp(2));
        assert_eq!(m.probe(0), Some(0xf_0000));

        // One that is said to be where the kernel has its own.
        for its in [0x1_0000, 0x5_0000] {
            m.ebda(its);
            m.put(its, &rsdp(2));
            assert_eq!(m.probe(0), Some(0xf_0000), "{its:#x}");
        }

        // A segment in the ISA hole is none.
        m.ebda(0xa_0000);
        m.put(0xa_0000, &rsdp(2));
        assert_eq!(m.probe(0), Some(0xf_0000));
        assert!(m.asked.borrow().iter().all(|&(pa, _)| pa != 0xa_0000));
    }

    #[test]
    fn a_root_pointer_is_whole_and_its_sums_right() {
        let at = |b: &[u8]| {
            let mut m = Memory::new();
            m.put(0xe_0010, b);
            m.probe(0)
        };
        for revision in [0, 2, 3, 4] {
            assert_eq!(at(&rsdp(revision)), Some(0xe_0010), "{revision}");
        }
        for revision in [1, 5, 255] {
            assert_eq!(at(&rsdp(revision)), None, "{revision}");
        }
        for wrong in [0, 9, 17] {
            let mut b = rsdp(2);
            b[wrong] ^= 1;
            assert_eq!(at(&b), None, "{wrong}");
        }
        // The extended sum is asked of a second revision alone.
        let (mut old, mut new) = (rsdp(0), rsdp(2));
        old[33] = 1;
        new[33] = 1;
        assert_eq!((at(&old), at(&new)), (Some(0xe_0010), None));

        // In the last 16 bytes there is no room for one.
        let mut m = Memory::new();
        m.put(0xf_fff0, &rsdp(0)[..16]);
        assert_eq!(m.probe(0), None);
    }

    #[test]
    fn a_machine_whose_low_memory_is_not_to_be_read_has_none() {
        testutil::install();
        let said = testutil::printf_count_here("acpi: failed to map BIOS data area\n");
        assert_eq!(acpi_probe(HIGH, |_, _| None::<Vec<u8>>), None);
        assert_eq!(
            testutil::printf_count_here("acpi: failed to map BIOS data area\n"),
            said + 1
        );
    }

    #[test]
    fn the_global_lock_is_taken_waited_for_and_given_back() {
        let _g = testutil::pages_install(4 << 20);
        testutil::kernel_maps_install();
        let page = std::boxed::Box::leak(std::boxed::Box::new(Page([0; 4096])));
        let pa = Paddr::new(core::ptr::from_mut(page).expose_provenance());
        let facs = km::map_device::<Untyped>(pa, 64, DevCache::Cacheable).expect("a mapping");
        let lock = |v: u32| facs.write_at::<u32>(16, v);
        let is = || facs.read_at::<u32>(16);

        // The word before; whether it is ours; the word after. The other bits stay.
        for (before, ours, after) in [
            (0, true, 2),
            (1, true, 2),
            (2, false, 3),
            (3, false, 3),
            (0xfc, true, 0xfe),
            (0xfe, false, 0xff),
        ] {
            lock(before);
            assert_eq!((acquire(Some(&facs)), is()), (ours, after), "{before:#x}");
        }
        for (before, waits, after) in [(2, false, 0), (3, true, 0), (0xff, true, 0xfc)] {
            lock(before);
            assert_eq!((release(Some(&facs)), is()), (waits, after), "{before:#x}");
        }
        assert!(acquire(None));
        assert!(!release(None));
        km::unmap_device(facs);
    }

    #[repr(C, align(4096))]
    struct Page([u8; 4096]);
}
/* </TESTS> */

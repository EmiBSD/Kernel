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
//! The check of the interrupts of amd64's PCI devices of the boot's self-tests (`selftest=pci`): a
//! device is made to interrupt by its pin, by its MSI and by a vector of its MSI-X table, and each is
//! seen to wait for the level, to run its handler once, and to come no more once that is gone. The
//! device is QEMU's e1000e (`--nic e1000e`), an 82574L, which interrupts when a register is written:
//! it needs no memory of ours, so no DMA map. No wait is for ever.
//!
//! Its pin is a line that others share, `ppb0`'s hotplug interrupt among them. Once the check's handler
//! is gone nobody on that line can make the device stop, and a line that stays asserted interrupts
//! again as soon as it is acknowledged: the processor does not get to the next instruction. So the
//! device interrupts then with the level raised, where the pin is masked at the first one, and is
//! quiet before the level goes back.
//!
//! ## Deviations
//! - None: OpenBSD has no such file.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use hal::cpu::curcpu;
use hal::cpu::intr::{IPL_BIO, IPL_HIGH, InIrq, splraise};
use hal::dev::mmio::{DevCache, Mmio, Untyped};
use hal::mem::malloc::{M_WAITOK, MArc};
use hal::mem::pool::AnyArc;

use super::intr::within;
use crate::base::prf::printf;
use crate::dev::device::M_DEVBUF;
use crate::dev::intr::IntrHandler;
use crate::dev::machine::intr::strays;
use crate::dev::pci::pci::pci_find_device;
use crate::dev::pci::pci_map::pci_mapreg_map;
use crate::dev::pci::pcidevs::PCI_VENDOR_INTEL;
use crate::dev::pci::pcireg::{PCI_MAPREG_START, PCI_MAPREG_TYPE_MEM, pci_product, pci_vendor};
use crate::dev::pci::pcivar::{PciArgs, PciIntr};
use crate::time::clock::delay;
use crate::time::tc::nsecuptime;

/// The 82574L's product number.
const PRODUCT: u32 = 0x10d3;
/// Its registers: the causes that are there and, by a write, the ones that are done with; the causes
/// that a write makes; the ones that interrupt; the ones that no longer do; and the causes' vectors.
const ICR: usize = 0xc0;
const ICS: usize = 0xc8;
const IMS: usize = 0xd0;
const IMC: usize = 0xd8;
const IVAR: usize = 0xe4;
/// How often it interrupts at most: by its pin or its MSI, and by [`VECTOR`].
const ITR: usize = 0xc4;
const EITR: usize = 0xe8 + 4 * VECTOR as usize;
/// The longest pause there is between two, 16.8 ms. QEMU's device sends the vector once more when the
/// pause ends, with no cause left: so after [`PAUSE_NSEC`] there may be one such.
const PAUSE: u32 = 0xffff;
/// Less than [`PAUSE`], whose unit is 256 ns.
const PAUSE_NSEC: u64 = 16_000_000;
/// A time after which the pause is over, in microseconds: an interrupt asked for before that waits.
const PAUSED: u32 = 20_000;
/// The cause of the first receive queue, and what says in `IVAR` that its vector is valid.
const RXQ0: u32 = 1 << 20;
const RXQ0_VALID: u32 = 1 << 3;
/// The MSI-X vector that the check uses: not the first, which a table that is not read would give too.
const VECTOR: u32 = 2;

/// The device, as its handler has it.
struct Nic {
    /// BAR 0.
    regs: Mmio<Untyped>,
    /// The interrupts that [`handler`] took.
    taken: AtomicU32,
    /// Those of them that had no cause.
    empty: AtomicU32,
    /// One ran at another level than its own.
    wrong: AtomicBool,
}

impl Nic {
    fn taken(&self) -> u32 {
        self.taken.load(Ordering::Relaxed)
    }

    /// The device interrupts, once: its handler ends the cause and lets no other through.
    fn fire(&self) {
        self.regs.write_at::<u32>(IMS, RXQ0);
        self.regs.write_at::<u32>(ICS, RXQ0);
    }

    /// The cause ends and no other interrupts.
    fn quiet(&self) {
        self.regs.write_at::<u32>(IMC, u32::MAX);
        self.regs.write_at::<u32>(ICR, u32::MAX);
        // The writes have arrived when this comes back.
        let _ = self.regs.read_at::<u32>(IMS);
    }
}

/// The device's interrupt, at `IPL_BIO`.
fn handler(arg: &AnyArc, _irq: &InIrq) -> i32 {
    let Some(nic) = arg.downcast_ref::<Nic>() else {
        return 0;
    };
    let cause = nic.regs.read_at::<u32>(ICR) & RXQ0;
    if curcpu().cpl() != IPL_BIO {
        nic.wrong.store(true, Ordering::Relaxed);
    }
    if cause == 0 {
        nic.empty.fetch_add(1, Ordering::Relaxed);
    }
    nic.quiet();
    nic.taken.fetch_add(1, Ordering::Relaxed);
    1
}

/// `nic` interrupts by `ih`, a vector of its table if `msix`; what went wrong, or `None`.
fn check_one(pa: &PciArgs, nic: &MArc<Nic>, ih: PciIntr, msix: bool) -> Option<&'static str> {
    nic.quiet();
    let h = IntrHandler::Shared(handler, MArc::erase(nic.clone()));
    let Some(e) = pa.pc.intr_establish(ih, IPL_BIO, None, h, "selftest") else {
        return Some("no handler");
    };
    let before = nic.taken();
    let empty = nic.empty.load(Ordering::Relaxed);

    delay(PAUSED);
    let level = splraise(IPL_BIO);
    let fired = nsecuptime();
    nic.fire();
    delay(1_000);
    let early = nic.taken() != before;
    drop(level);
    let came = within(200, || nic.taken() != before);
    // One interrupt, and no more after it.
    delay(1_000);

    pa.pc.intr_disestablish(e);
    let (last, stray) = (nic.taken(), strays());
    let empty = nic.empty.load(Ordering::Relaxed).wrapping_sub(empty);
    // A slow host may have let the pause end in between.
    let again = msix && nsecuptime().saturating_sub(fired) >= PAUSE_NSEC;
    let once = last.wrapping_sub(before) == 1 + empty && empty <= u32::from(again);

    delay(PAUSED);
    let level = splraise(IPL_HIGH);
    nic.fire();
    delay(1_000);
    nic.quiet();
    drop(level);
    let late = nic.taken() != last || strays() != stray;

    if early {
        Some("an interrupt that the level masks ran")
    } else if !came {
        Some("the device does not interrupt")
    } else if !once {
        Some("one cause, more interrupts")
    } else if late {
        Some("an interrupt after its handler went")
    } else {
        nic.wrong
            .load(Ordering::Relaxed)
            .then_some("a handler at another level")
    }
}

/// The function that the check uses, for [`pci_find_device`].
fn is_nic(pa: &PciArgs) -> i32 {
    (pci_vendor(pa.id) == PCI_VENDOR_INTEL && pci_product(pa.id) == PRODUCT).into()
}

/// The check, from `main` once the clocks run; prints a line for each way to interrupt.
pub fn pci_check() -> bool {
    let failed = |way: &str, why: &str| {
        printf(format_args!("selftest: pci {way} FAILED: {why}\n"));
        false
    };
    let Some(pa) = pci_find_device(is_nic) else {
        return failed("device", "no 82574L (--nic e1000e)");
    };
    let bar = pci_mapreg_map(
        &pa,
        PCI_MAPREG_START,
        PCI_MAPREG_TYPE_MEM,
        DevCache::Device,
        0,
    );
    let Ok((regs, _)) = bar else {
        return failed("device", "its registers do not map");
    };
    let nic = Nic {
        regs,
        taken: AtomicU32::new(0),
        empty: AtomicU32::new(0),
        wrong: AtomicBool::new(false),
    };
    let Some(nic) = MArc::new(M_DEVBUF, M_WAITOK, nic) else {
        return failed("device", "no memory");
    };
    nic.regs.write_at::<u32>(IVAR, RXQ0_VALID | VECTOR);
    nic.regs.write_at::<u32>(ITR, PAUSE);
    nic.regs.write_at::<u32>(EITR, PAUSE);

    // MSI-X is the last: the function has it on from there.
    let ways = [
        ("pin", pa.pc.intr_map(&pa)),
        ("msi", pa.pc.intr_map_msi(&pa)),
        ("msix", pa.pc.intr_map_msix(&pa, VECTOR)),
    ];
    let mut ok = true;
    for (way, ih) in ways {
        let Some(ih) = ih else {
            ok = failed(way, "the function has none");
            continue;
        };
        let what = pa.pc.intr_string(ih);
        match check_one(&pa, &nic, ih, way == "msix") {
            None => printf(format_args!(
                "selftest: pci {way} ok: one interrupt by {what}\n"
            )),
            Some(why) => ok = failed(way, why),
        }
    }
    ok
}
/* </CODE> */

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
 * Copyright (c) 2000 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by RedBack Networks Inc.
 *
 * Author: Bill Sommerfeld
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
//! The boot processor's local APIC: mapped, enabled, and its timer's rate measured.
//!
//! Upstream: sys/arch/amd64/amd64/lapic.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/lapic.rs@e8249449d905
//!
//! acpimadt(4) says where it is ([`lapic_boot_init`]); cpu0's attach turns it on and calibrates its
//! timer, which will be `hardclock`'s. Each processor reaches its own at the one address.
//!
//! ## Deviations
//! - The vectors of its interrupts, their counters (`clk_count`, `ipi_count`), `lapic_set_lvt`, the
//!   timer's interrupts and the end of an interrupt are N10.4.7's, visible gaps where the C has them,
//!   and so is the x2APIC, whose registers are MSRs: a machine whose firmware left it on stops here,
//!   since its page answers nothing; one whose hypervisor offers it runs by the page. The interrupts
//!   to other processors are N10.4.15's. The frozen file keeps them.
//! - The page is mapped by `km::map_device`, uncached, once the kernel has its maps. `local_apic`, a
//!   page of the kernel's image whose page table entry the C changes, is no more; the user's page
//!   tables have it with the other pages of N10.7.
//! - An address that is no device's is a `panic(9)`: the table is the firmware's.
//!
//! ## Redesign
//! - The registers are one value, [`Lapic`], set once, with the vectors that it is told
//!   (`hal`'s, whose table has them). `lapic_readreg` and `lapic_writereg` are its fields' accesses;
//!   the switch between the two kinds of APIC comes with the second.
//! - The rate and what the timer's arithmetic takes from it are one value, [`Rate`], a function of
//!   the measure, that the host runs. LZ kept three globals that were 0 before it.

use hal::cpu::intr_disable;
use hal::dev::mmio::{DevCache, Mmio};
use hal::sync::once::OnceStatic;
use sysdefs::base::types::Paddr;

use crate::assert::kpanic;
use crate::base::prf::{printf, unported};
use crate::dev::amd64::clock::{delay_is_i8254, gettick, i8254_period};
use crate::dev::amd64::i82489reg::{
    LAPIC_CCR_TIMER, LAPIC_DCR_TIMER, LAPIC_DCRT_DIV1, LAPIC_ICR_TIMER, LAPIC_ID, LAPIC_ID_SHIFT,
    LAPIC_LVTT, LAPIC_LVTT_M, LAPIC_LVTT_TM_ONESHOT, LAPIC_SVR, LAPIC_SVR_ENABLE, LocalApic,
};
use crate::dev::ic::i8253reg::TIMER_FREQ;
use crate::time::clock::delay;
use crate::time::timeout::hz;
use crate::vm::km;

/// The vectors of the local APIC's own interrupts, which `hal`'s table has.
#[derive(Clone, Copy, Debug)]
pub struct Vectors {
    /// `LAPIC_SPURIOUS_VECTOR`.
    pub spurious: u8,
    /// `LAPIC_TIMER_VECTOR`.
    pub timer: u8,
}

/// Which registers the processor's APIC answers by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApicMode {
    /// The page's.
    Page,
    /// The page's, though the processor, a hypervisor's, offers the x2APIC's.
    X2apicOffered,
    /// The x2APIC's: the firmware turned it on.
    X2apic,
}

/// The local APIC.
struct Lapic {
    /// `local_apic`.
    regs: Mmio<LocalApic>,
    vectors: Vectors,
}

/// The running processor's, from acpimadt(4)'s attach.
static LAPIC: OnceStatic<Lapic> = OnceStatic::new();

impl Lapic {
    /// `i82489_cpu_number()`.
    fn cpu_number(&self) -> u32 {
        self.regs.read(LAPIC_ID) >> LAPIC_ID_SHIFT
    }

    /// `lapic_enable()`.
    fn enable(&self) {
        let vector = u32::from(self.vectors.spurious);
        self.regs.write(LAPIC_SVR, LAPIC_SVR_ENABLE | vector);
    }

    /// `lapic_timer_oneshot(mask, cycles)`: the mode, the mask and the vector first, then the
    /// divisor; the count last, which starts the countdown again.
    fn timer_oneshot(&self, mask: u32, cycles: u32) {
        let vector = u32::from(self.vectors.timer);
        self.regs
            .write(LAPIC_LVTT, LAPIC_LVTT_TM_ONESHOT | mask | vector);
        self.regs.write(LAPIC_DCR_TIMER, LAPIC_DCRT_DIV1);
        self.regs.write(LAPIC_ICR_TIMER, cycles);
    }

    /// `lapic_gettick()`.
    fn gettick(&self) -> u32 {
        self.regs.read(LAPIC_CCR_TIMER)
    }
}

/// `lapic_boot_init(lapic_base)`: the running processor's local APIC, at `base`, by the registers
/// that the processor says it answers by.
#[cfg(target_arch = "x86_64")]
pub fn lapic_boot_init(base: Paddr) {
    use hal::cpu::{LAPIC_SPURIOUS_VECTOR, LAPIC_TIMER_VECTOR, msr};

    use crate::dev::amd64::acpi_machdep::is_device;
    use crate::dev::amd64::cpu::boot_cpu;
    use crate::dev::amd64::specialreg::{CPUIDECX_HV, CPUIDECX_X2APIC};

    let offered = CPUIDECX_HV | CPUIDECX_X2APIC;
    let mode = if msr::x2apic_enabled() {
        ApicMode::X2apic
    } else if boot_cpu().ecx & offered == offered {
        ApicMode::X2apicOffered
    } else {
        ApicMode::Page
    };
    let vectors = Vectors {
        spurious: LAPIC_SPURIOUS_VECTOR as u8,
        timer: LAPIC_TIMER_VECTOR as u8,
    };
    lapic_map(base, mode, vectors, is_device);
}

/// `lapic_map(lapic_base)`: the local APIC at `base`, which `is_device` says no part of the
/// kernel's memory is at.
pub fn lapic_map(
    base: Paddr,
    mode: ApicMode,
    vectors: Vectors,
    is_device: impl FnOnce(Paddr, usize) -> bool,
) {
    match mode {
        ApicMode::Page => {}
        ApicMode::X2apicOffered => {
            let _ = unported!("amd64 gap N10.4.7: the hypervisor's x2APIC");
        }
        ApicMode::X2apic => kpanic(format_args!(
            "amd64 gap N10.4.7: the x2APIC, which the firmware turned on"
        )),
    }
    let size = <LocalApic as hal::dev::mmio::RegBlock>::SIZE;
    if !is_device(base, size) {
        kpanic(format_args!(
            "lapic_map: 0x{:x} is not a device's",
            base.as_usize()
        ));
    }
    let regs = match km::map_device(base, size, DevCache::Device) {
        Ok(regs) => regs,
        Err(e) => kpanic(format_args!("lapic_map: 0x{:x}: {e:?}", base.as_usize())),
    };
    if LAPIC.set(Lapic { regs, vectors }).is_err() {
        kpanic(format_args!("lapic_map: mapped twice"));
    }
    let _ = unported!("amd64 gap N10.4.7: the local APIC's vectors and counters");
}

/// `lapic_cpu_number()`: the running processor's APIC's number; 0 on a machine where nothing said
/// that there is one.
pub fn lapic_cpu_number() -> u32 {
    LAPIC.get().map_or(0, Lapic::cpu_number)
}

/// The machine's, for what runs only where there is one.
fn lapic() -> &'static Lapic {
    match LAPIC.get() {
        Some(l) => l,
        None => kpanic(format_args!("lapic: no local APIC")),
    }
}

/// `lapic_enable()`: the running processor's local APIC takes interrupts.
pub fn lapic_enable() {
    lapic().enable();
}

/// How fast the timer counts, and what the time until an event is as its cycles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rate {
    /// `lapic_per_second`.
    pub per_second: u32,
    /// `lapic_timer_nsec_cycle_ratio`: the cycles of a nanosecond, 32 bits of it a fraction.
    pub nsec_cycle_ratio: u64,
    /// `lapic_timer_nsec_max`: the longest time that the product with it holds.
    pub nsec_max: u64,
}

impl Rate {
    /// A timer that counts `per_second`; `None` for one that does not count.
    fn new(per_second: u32) -> Option<Self> {
        // At least 4 for any rate but 0.
        let nsec_cycle_ratio = (u64::from(per_second) << 32) / 1_000_000_000;
        Some(Self {
            per_second,
            nsec_cycle_ratio,
            nsec_max: u64::MAX.checked_div(nsec_cycle_ratio)?,
        })
    }
}

/// `lapic_per_second` and the rest, once measured.
static RATE: OnceStatic<Rate> = OnceStatic::new();

/// The cycles of a second of a timer that went through `cycles` while the i8254 went through
/// `ticks`. No timer of 32 bits that is slower than 4 GHz is cut.
fn per_second(cycles: u32, ticks: u64) -> u32 {
    let rate = (TIMER_FREQ as u64 * u64::from(cycles)).checked_div(ticks);
    rate.map_or(0, |r| u32::try_from(r).unwrap_or(u32::MAX))
}

/// `wait_next_cycle()`: until a turn of the i8254 has ended, seen in what `gettick` reads.
fn wait_next_cycle(gettick: &mut impl FnMut() -> u32) {
    // The i8254's counter has 16 bits at most.
    let mut last = 1 << 16;
    loop {
        let tick = gettick();
        if tick > last {
            return;
        }
        last = tick;
    }
}

/// The cycles that `apic` goes through in `turns` turns of the i8254.
fn cycles_in(turns: u32, mut gettick: impl FnMut() -> u32, mut apic: impl FnMut() -> u32) -> u32 {
    // wait for current cycle to finish
    wait_next_cycle(&mut gettick);
    let start = apic();
    for _ in 0..turns {
        wait_next_cycle(&mut gettick);
    }
    start.wrapping_sub(apic())
}

/// `lapic_calibrate_timer(ci)`: measures the timer, once, against the i8254, whose rate is fixed, or
/// against `delay(9)` when a better clock waits; prints it as processor `name`'s.
pub fn lapic_calibrate_timer(name: &str) {
    let rate = RATE.get().copied().or_else(|| {
        let apic = lapic();
        // One shot, its interrupt masked, from a large number.
        apic.timer_oneshot(LAPIC_LVTT_M, 0x8000_0000);

        let measured = if delay_is_i8254() {
            let turns = hz().max(1).cast_unsigned();
            let period = i8254_period();
            let _masked = intr_disable();
            let cycles = cycles_in(turns, gettick, || apic.gettick());
            per_second(cycles, u64::from(turns) * u64::from(period))
        } else {
            let _masked = intr_disable();
            let start = apic.gettick();
            delay(1_000_000);
            start.wrapping_sub(apic.gettick())
        };
        Rate::new(measured)
    });
    printf(format_args!(
        "{name}: apic clock running at {}MHz\n",
        rate.map_or(0, |r| r.per_second) / (1000 * 1000)
    ));

    // XXX What do we do if this is zero?
    if let Some(rate) = rate {
        let _ = RATE.set(rate);
    }
    // initclock_func and startclock_func are said where `kernel::time` calls them (`clock`).
}

/// `lapic_per_second = per_second`: the processor or its hypervisor says how fast the timer counts, so
/// that [`lapic_calibrate_timer`] does not measure it.
pub fn lapic_rate_is(per_second: u32) {
    if let Some(rate) = Rate::new(per_second) {
        let _ = RATE.set(rate);
    }
}

/// The timer's rate, once measured.
pub fn lapic_rate() -> Option<&'static Rate> {
    RATE.get()
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    /// An i8254 of `period` ticks beside an APIC of `per_second`, both a function of one clock that
    /// each reading moves by `step` ticks.
    fn measure(period: u32, turns: u32, apic_hz: u64, step: u64) -> u32 {
        let now = Cell::new(0u64);
        let i8254 = || {
            now.set(now.get() + step);
            period - (now.get() % u64::from(period)) as u32
        };
        let apic = || 0x8000_0000u32.wrapping_sub((now.get() * apic_hz / 1_193_182) as u32);
        per_second(
            cycles_in(turns, i8254, apic),
            u64::from(turns) * u64::from(period),
        )
    }

    #[test]
    fn the_rate_is_measured_against_the_i8254() {
        for apic_hz in [66_000_000, 100_000_000, 1_000_000_000, 1_500_000_000] {
            // A second of turns at hz 100, and turns of the whole counter.
            for (period, turns) in [(11932, 100), (0x1_0000, 18)] {
                let got = u64::from(measure(period, turns, apic_hz, 3));
                let off = got.abs_diff(apic_hz);
                assert!(off * 10_000 < apic_hz, "{apic_hz} by {period}: {got}");
            }
        }
    }

    #[test]
    fn the_rate_of_what_was_counted() {
        assert_eq!(per_second(1_000_000_000, 1_193_200), 999_984_914);
        assert_eq!(per_second(0, 1_193_200), 0);
        assert_eq!(per_second(5, 0), 0, "no ticks");
        assert_eq!(per_second(u32::MAX, 1), u32::MAX);
    }

    #[test]
    fn nanoseconds_as_cycles() {
        assert_eq!(Rate::new(0), None);
        let r = Rate::new(1_000_000_000).unwrap();
        assert_eq!((r.nsec_cycle_ratio, r.nsec_max), (1 << 32, u32::MAX.into()));
        for per_second in [1, 24_000_000, 999_984_914, u32::MAX] {
            let r = Rate::new(per_second).unwrap();
            assert!(r.nsec_max.checked_mul(r.nsec_cycle_ratio).is_some());
            assert!(u128::from(r.nsec_max + 1) * u128::from(r.nsec_cycle_ratio) > u64::MAX.into());
        }
    }
}
/* </TESTS> */

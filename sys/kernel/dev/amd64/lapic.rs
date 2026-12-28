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
//! The processors' local APICs: mapped, enabled, and their timers' rate measured.
//!
//! Upstream: sys/arch/amd64/amd64/lapic.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/lapic.rs@e8249449d905
//!
//! acpimadt(4) says where it is ([`lapic_boot_init`]); cpu0's attach turns it on and calibrates its
//! timer, which is `hardclock`'s: one shot, set again at each interrupt for the next event
//! ([`Intrclock`]). Each processor reaches its own at the one address, or by the one set of model
//! specific registers when it is an x2APIC.
//!
//! The interrupts to other processors go by `hal::cpu::ipi`, which is told here how the APICs answer
//! ([`lapic_set`]), and what one does with them is `dev::amd64::ipi`'s. Each processor turns its own on
//! ([`lapic_enable`]), wires its pins ([`lapic_set_lvt`]) and starts its timer ([`lapic_startclock`]).
//!
//! ## Deviations
//! - The page is mapped by `km::map_device`, uncached, once the kernel has its maps. `local_apic`, a
//!   page of the kernel's image whose page table entry the C changes, is no more; the user's page
//!   tables have it with the other pages of N10.7.
//! - An address that is no device's is a `panic(9)`: the table is the firmware's.
//! - An NMI that the table wires to every processor is every processor's (OPENBSD_BUGS 1576).
//! - `mp_verbose`'s lines are not here. The gates of the vectors are `hal`'s, and who has which
//!   vector is `dev::amd64::intr`'s.
//!
//! ## Redesign
//! - The registers are one value, [`Lapic`], set once, with the vectors that it is told
//!   (`hal`'s, whose table has them). `lapic_readreg` and `lapic_writereg`, two functions chosen at
//!   boot, and the call that is patched into every interrupt's end, are a `match` on which kind it is
//!   ([`Regs`]).
//! - The rate and what the timer's arithmetic takes from it are one value, [`Rate`], a function of
//!   the measure, that the host runs. LZ kept three globals that were 0 before it.
//! - `mp_intrs`, the pins of the local APIC that the table lists, are [`Lint`]s, with the entry
//!   computed.

use core::sync::atomic::Ordering;

use hal::cpu::clock::ClockFrame;
use hal::cpu::ipi::{Apic, install};
use hal::cpu::{X2apic, intr_disable};
use hal::dev::mmio::{DevCache, Mmio, Reg};
use hal::mem::malloc::MArray;
use hal::sync::once::OnceStatic;
use sysdefs::base::types::Paddr;

use crate::assert::kpanic;
use crate::base::prf::printf;
use crate::dev::amd64::clock::{delay_is_i8254, gettick, i8254_period};
use crate::dev::amd64::i82489reg::{
    LAPIC_CCR_TIMER, LAPIC_DCR_TIMER, LAPIC_DCRT_DIV1, LAPIC_EOI, LAPIC_ICR_TIMER, LAPIC_ID,
    LAPIC_ID_SHIFT, LAPIC_LVINT0, LAPIC_LVINT1, LAPIC_LVT_MASKED, LAPIC_LVTT, LAPIC_LVTT_M,
    LAPIC_LVTT_TM_ONESHOT, LAPIC_SVR, LAPIC_SVR_ENABLE, LocalApic, X2APIC_ID_MASK,
};
use crate::dev::amd64::ipi::ipi_count_attach;
use crate::dev::evcount::{Evcount, evcount_attach, evcount_inc, evcount_percpu};
use crate::dev::ic::i8253reg::TIMER_FREQ;
use crate::time::clock::{PROFHZ, STATCLOCK_IS_RANDOMIZED, STATHZ, delay};
use crate::time::clockintr::{
    Intrclock, clockintr_cpu_init, clockintr_dispatch, clockintr_trigger,
};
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

/// How the processor's APIC answers.
enum Regs {
    /// `local_apic`: a page.
    Page(Mmio<LocalApic>),
    /// `x2apic_enabled`: model specific registers.
    #[cfg_attr(
        not(any(test, target_arch = "x86_64")),
        allow(dead_code, reason = "the boot of an amd64 machine makes it")
    )]
    X2apic(X2apic),
}

/// The local APIC.
struct Lapic {
    regs: Regs,
    vectors: Vectors,
}

/// The running processor's, from acpimadt(4)'s attach.
static LAPIC: OnceStatic<Lapic> = OnceStatic::new();

impl Lapic {
    /// `lapic_readreg(reg)`.
    #[inline]
    fn read(&self, reg: Reg<LocalApic, u32>) -> u32 {
        match &self.regs {
            Regs::Page(io) => io.read(reg),
            Regs::X2apic(msrs) => msrs.read(reg.offset()),
        }
    }

    /// `lapic_writereg(reg, val)`.
    #[inline]
    fn write(&self, reg: Reg<LocalApic, u32>, val: u32) {
        match &self.regs {
            Regs::Page(io) => io.write(reg, val),
            Regs::X2apic(msrs) => msrs.write(reg.offset(), val),
        }
    }

    /// `i82489_cpu_number()`, `x2apic_cpu_number()`.
    fn cpu_number(&self) -> u32 {
        let id = self.read(LAPIC_ID);
        match self.regs {
            Regs::Page(_) => id >> LAPIC_ID_SHIFT,
            Regs::X2apic(_) => id & X2APIC_ID_MASK,
        }
    }

    /// `lapic_enable()`.
    fn enable(&self) {
        let vector = u32::from(self.vectors.spurious);
        self.write(LAPIC_SVR, LAPIC_SVR_ENABLE | vector);
    }

    /// `lapic_timer_oneshot(mask, cycles)`: the mode, the mask and the vector first, then the
    /// divisor; the count last, which starts the countdown again.
    fn timer_oneshot(&self, mask: u32, cycles: u32) {
        let vector = u32::from(self.vectors.timer);
        self.write(LAPIC_LVTT, LAPIC_LVTT_TM_ONESHOT | mask | vector);
        self.write(LAPIC_DCR_TIMER, LAPIC_DCRT_DIV1);
        self.write(LAPIC_ICR_TIMER, cycles);
    }

    /// The interrupt that this processor took last is over.
    fn eoi(&self) {
        self.write(LAPIC_EOI, 0);
    }

    /// `lapic_set_lvt()` but the processor's own fix: an i8259 does not interrupt by the first pin
    /// where `ioapics` do; a pin that `lints` wire to processor `apicid` has their entry.
    #[cfg_attr(
        not(target_arch = "x86_64"),
        allow(dead_code, reason = "the boot of an amd64 machine calls it")
    )]
    fn set_lvt(&self, apicid: u32, ioapics: bool, lints: &[Option<Lint>]) {
        if ioapics {
            let lint0 = self.read(LAPIC_LVINT0);
            self.write(LAPIC_LVINT0, lint0 | LAPIC_LVT_MASKED);
        }
        let mine = |l: &&Lint| l.apicid.is_none_or(|id| id == apicid);
        for lint in lints.iter().flatten().filter(mine) {
            let pin = if lint.second {
                LAPIC_LVINT1
            } else {
                LAPIC_LVINT0
            };
            self.write(pin, lint.entry);
        }
    }

    /// `lapic_gettick()`.
    fn gettick(&self) -> u32 {
        self.read(LAPIC_CCR_TIMER)
    }
}

/// One of `mp_intrs`: what a pin of a processor's local APIC is told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lint {
    /// `cpu_id`; `None` is every processor.
    pub apicid: Option<u32>,
    /// `ioapic_pin`: LINT1, not LINT0.
    pub second: bool,
    /// `redir`: the entry.
    pub entry: u32,
}

/// `mp_intrs[]`; `None` is one that the table has wrong.
static LINTS: OnceStatic<MArray<Option<Lint>>> = OnceStatic::new();

/// `lapic_boot_init(lapic_base)`: the running processor's local APIC, at `base`, or by its registers
/// when the firmware turned them on or a hypervisor offers them: on a real machine that needs the
/// interrupts remapped too, which is not done here. Its counters.
#[cfg(target_arch = "x86_64")]
pub fn lapic_boot_init(base: Paddr) {
    use hal::cpu::{LAPIC_SPURIOUS_VECTOR, LAPIC_TIMER_VECTOR, msr};

    use crate::dev::amd64::acpi_machdep::is_device;
    use crate::dev::amd64::cpu::boot_cpu;
    use crate::dev::amd64::specialreg::{CPUIDECX_HV, CPUIDECX_X2APIC};

    let offered = CPUIDECX_HV | CPUIDECX_X2APIC;
    let regs = if msr::x2apic_enabled() || boot_cpu().ecx & offered == offered {
        Regs::X2apic(X2apic::enable())
    } else {
        lapic_map(base, is_device)
    };
    let vectors = Vectors {
        spurious: LAPIC_SPURIOUS_VECTOR as u8,
        timer: LAPIC_TIMER_VECTOR as u8,
    };
    lapic_set(Lapic { regs, vectors });
}

/// The registers are known: everybody's from here on, with the counters of the interrupts that they
/// give.
#[cfg_attr(
    not(target_arch = "x86_64"),
    allow(dead_code, reason = "the boot of an amd64 machine calls it")
)]
fn lapic_set(lapic: Lapic) {
    if LAPIC.set(lapic).is_err() {
        kpanic(format_args!("lapic_map: mapped twice"));
    }
    if let Some(l) = LAPIC.get() {
        // x86_ipi = i82489_ipi, or x2apic_ipi
        install(match &l.regs {
            Regs::Page(io) => Apic::Page(io),
            Regs::X2apic(_) => Apic::X2apic,
        });
    }
    evcount_attach(&CLK_COUNT, "clock", Some(0));
    evcount_percpu(&CLK_COUNT);
    ipi_count_attach();
}

/// `lapic_map(lapic_base)`: the page of the local APIC at `base`, which `is_device` says no part of
/// the kernel's memory is at.
#[cfg_attr(
    not(target_arch = "x86_64"),
    allow(dead_code, reason = "the boot of an amd64 machine calls it")
)]
fn lapic_map(base: Paddr, is_device: impl FnOnce(Paddr, usize) -> bool) -> Regs {
    let size = <LocalApic as hal::dev::mmio::RegBlock>::SIZE;
    if !is_device(base, size) {
        kpanic(format_args!(
            "lapic_map: 0x{:x} is not a device's",
            base.as_usize()
        ));
    }
    match km::map_device(base, size, DevCache::Device) {
        Ok(regs) => Regs::Page(regs),
        Err(e) => kpanic(format_args!("lapic_map: 0x{:x}: {e:?}", base.as_usize())),
    }
}

/// `mp_intrs` and `mp_nintrs`, once the table is read.
pub fn lints_set(lints: MArray<Option<Lint>>) {
    let _ = LINTS.set(lints);
}

/// `lapic_set_lvt()`: the running processor's own pins.
#[cfg(target_arch = "x86_64")]
pub fn lapic_set_lvt() {
    use hal::cpu::cpu_number;

    use crate::dev::amd64::cpu::identity;
    use crate::dev::amd64::{identcpu::Vendor, ioapic};

    let Some(l) = LAPIC.get() else {
        return;
    };
    // The local APIC's timer dies on a processor of these when it halts.
    let id = identity(cpu_number());
    if id.is_some_and(|id| id.vendor == Vendor::Amd && matches!(id.family, 0xf | 0x10)) {
        hal::cpu::msr::amd_fix_c1e();
    }
    let lints = LINTS.get().map_or(&[][..], |l| l);
    l.set_lvt(lapic_cpu_number(), ioapic::present(), lints);
}

/// Whether the firmware told of the local APICs, and the machine uses them.
pub fn present() -> bool {
    LAPIC.is_set()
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

/// `x2apic_enable()` of a processor that another one started: its APIC answers as the others' do.
#[cfg(target_arch = "x86_64")]
pub fn lapic_enter() {
    if matches!(lapic().regs, Regs::X2apic(_)) {
        let _ = X2apic::enable();
    }
}

/// `lapic_disable()`: the running processor's takes none any more, but what comes by its pins as they
/// were at the reset.
#[cfg_attr(
    not(target_arch = "x86_64"),
    allow(dead_code, reason = "an amd64 processor that stops calls it")
)]
pub fn lapic_disable() {
    if let Some(l) = LAPIC.get() {
        l.write(LAPIC_SVR, 0);
    }
}

/// The end of an interrupt that the local APIC gave this processor: it may give the next of as high
/// a vector. On a machine that has none there is none to end.
pub fn eoi() {
    if let Some(l) = LAPIC.get() {
        l.eoi();
    }
}

/// `clk_count`: the timer's interrupts, all processors'.
static CLK_COUNT: Evcount = Evcount::new();

/// `lapic_clockintr(frame)`: the timer's interrupt, at `IPL_CLOCK`.
pub fn clockintr(frame: &ClockFrame) {
    clockintr_dispatch(frame);
    evcount_inc(&CLK_COUNT);
}

/// How many interrupts the timer has given, for the boot's self-tests.
#[cfg(feature = "qemu")]
pub fn clock_interrupts() -> u64 {
    CLK_COUNT.count()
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

impl Rate {
    /// `lapic_timer_rearm`'s arithmetic: the cycles until `nsecs` from now, one at least.
    fn cycles(&self, nsecs: u64) -> u32 {
        // The product fits, and so does the timer's word: `nsec_max` is where it ends.
        let cycles = (nsecs.min(self.nsec_max) * self.nsec_cycle_ratio) >> 32;
        (cycles as u32).max(1)
    }
}

/// `lapic_timer_intrclock`.
struct LapicTimer {
    lapic: &'static Lapic,
    rate: &'static Rate,
}

/// The one, the same for all processors.
static TIMER: OnceStatic<LapicTimer> = OnceStatic::new();

impl Intrclock for LapicTimer {
    /// `lapic_timer_rearm(unused, nsecs)`: a new count, which is a new countdown.
    fn rearm(&self, nsecs: u64) {
        self.lapic.write(LAPIC_ICR_TIMER, self.rate.cycles(nsecs));
    }

    /// `lapic_timer_trigger(unused)`: unmasked from here on, and almost over.
    fn trigger(&self) {
        let _masked = intr_disable();
        self.lapic.timer_oneshot(0, 1);
    }
}

/// `initclock_func` and `startclock_func` once `lapic_calibrate_timer` has said that they are its:
/// whether the timer is `hardclock`'s.
pub fn lapic_is_clock() -> bool {
    RATE.is_set()
}

/// `lapic_initclocks()`, but the time counter of the i8254.
pub fn lapic_initclocks() {
    let hz = hz();
    STATHZ.store(hz, Ordering::Relaxed);
    PROFHZ.store(hz * 10, Ordering::Relaxed);
    STATCLOCK_IS_RANDOMIZED.store(true, Ordering::Relaxed);
}

/// `lapic_startclock()`: the running processor's timer, from now on.
pub fn lapic_startclock() {
    if let (Some(lapic), Some(rate)) = (LAPIC.get(), RATE.get()) {
        let _ = TIMER.set(LapicTimer { lapic, rate });
    }
    clockintr_cpu_init(TIMER.get().map(|t| t as &'static dyn Intrclock));
    clockintr_trigger();
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;
    use hal::cpu::x2apic_written;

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

    /// The offsets in the page of the registers that a test looks at.
    const EOI: usize = 0xb0;
    const LVTT: usize = 0x320;
    const LVINT0: usize = 0x350;
    const LVINT1: usize = 0x360;
    const ICR: usize = 0x380;
    const DCR: usize = 0x3e0;

    /// The calling thread's, as an x2APIC, with nothing written yet.
    fn lapic_of_the_test() -> &'static Lapic {
        x2apic_written();
        std::boxed::Box::leak(std::boxed::Box::new(Lapic {
            regs: Regs::X2apic(X2apic::enable()),
            vectors: Vectors {
                spurious: 0xef,
                timer: 0xc0,
            },
        }))
    }

    #[test]
    fn a_shot_starts_with_its_count() {
        let lapic = lapic_of_the_test();
        lapic.timer_oneshot(LAPIC_LVTT_M, 0x8000_0000);
        let want = [(LVTT, 0x1_00c0), (DCR, 0xb), (ICR, 0x8000_0000)];
        assert_eq!(x2apic_written(), want);

        let rate = std::boxed::Box::leak(std::boxed::Box::new(Rate::new(1_000_000_000).unwrap()));
        let timer = LapicTimer { lapic, rate };
        timer.trigger();
        assert_eq!(x2apic_written(), [(LVTT, 0xc0), (DCR, 0xb), (ICR, 1)]);
        // The countdown alone; never of 0, which would stop it.
        timer.rearm(10_000_000);
        timer.rearm(0);
        timer.rearm(u64::MAX);
        assert_eq!(
            x2apic_written(),
            [(ICR, 10_000_000), (ICR, 1), (ICR, u32::MAX)]
        );
        lapic.eoi();
        assert_eq!(x2apic_written(), [(EOI, 0)]);
    }

    #[test]
    fn the_pins_that_the_table_lists() {
        let lapic = lapic_of_the_test();
        let lint = |apicid, second, entry| {
            Some(Lint {
                apicid,
                second,
                entry,
            })
        };
        let lints = [
            lint(None, true, 0x400),
            None,
            lint(Some(3), false, 0x2400),
            lint(Some(4), true, 0xa400),
        ];
        lapic.set_lvt(4, false, &lints);
        assert_eq!(x2apic_written(), [(LVINT1, 0x400), (LVINT1, 0xa400)]);
        // The i8259's pin is shut where there are ioapics, unless it is an NMI's.
        lapic.write(LAPIC_LVINT0, 0x700);
        x2apic_written();
        lapic.set_lvt(3, true, &lints);
        let want = [(LVINT0, 0x1_0700), (LVINT1, 0x400), (LVINT0, 0x2400)];
        assert_eq!(x2apic_written(), want);
    }

    #[test]
    fn a_time_is_cycles() {
        // lapic_timer_rearm's: a product of 64 bits, its high half.
        for (per_second, nsecs, cycles) in [
            (1_000_000_000, 1, 1),
            (24_000_000, 1_000_000_000, 23_999_999),
            (24_000_000, 1, 1),
            (999_984_914, 10_000_000, 9_999_849),
        ] {
            assert_eq!(Rate::new(per_second).unwrap().cycles(nsecs), cycles);
        }
        for per_second in [1, 24_000_000, 999_984_914, u32::MAX] {
            let r = Rate::new(per_second).unwrap();
            assert_eq!(
                r.cycles(u64::MAX),
                r.cycles(r.nsec_max),
                "no more than it holds"
            );
            assert!(r.cycles(r.nsec_max) > u32::MAX / 2);
        }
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

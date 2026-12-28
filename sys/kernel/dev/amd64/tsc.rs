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
 * Copyright (c) 2008 The NetBSD Foundation, Inc.
 * Copyright (c) 2016,2017 Reyk Floeter <reyk@openbsd.org>
 * Copyright (c) 2017 Adam Steen <adam@adamsteen.com.au>
 * Copyright (c) 2017 Mike Belopuhov <mike@openbsd.org>
 * Copyright (c) 2019 Paul Irofti <paul@irofti.net>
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
//! The time stamp counter as a clock: its frequency, which some processors say and the others have
//! measured against a clock of ACPI's, a time counter of quality 2000 and `delay(9)`'s of quality
//! 5000. amd64's, and compiled for the host tests too, with a counter of theirs.
//!
//! Upstream: sys/arch/amd64/amd64/tsc.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/tsc.rs@e8249449d905
//!
//! Only a counter whose rate is constant and that never stops is a clock at all. One of unknown
//! frequency has quality -1000, which nobody chooses, until a measurement by a better clock succeeds
//! ([`cpu_recalibrate_tsc`], which the clocks of ACPI call when they attach).
//!
//! ## Deviations
//! - The test that the processors' counters go together (`tsc_test_sync_bp`, `tsc_test_sync_ap`) is
//!   N10.4.15's, with the first of them that is not the boot's; the frozen file keeps it. So
//!   [`tsc_reset_adjust`] has no caller yet: that test calls it on each processor.
//! - [`tsc_identify`] and [`tsc_timecounter_init`] are the boot processor's alone: what they find is
//!   every processor's, and N10.4.15 calls neither for the others.
//! - `tsc_freq_kvm`, what a hypervisor says of the frequency, needs pvbus(4), which is not ported:
//!   said on a machine that is one's guest and whose processor does not say it.
//! - Under feature `qemu` only (the user, 2026-10-04): the counter is taken for constant and invariant
//!   when leaf 1 of `cpuid` has it. The emulator's goes with the host's clock on every processor and
//!   does not say so in the leaf that is asked. And each measurement prints a line, for the smokes:
//!   `tsc: calibrated against acpihpet0: <N> Hz` or `tsc: calibration against <tc> failed`.
//! - A reference that starts again during the measurement has gone all of its turn, and a counter
//!   whose frequency is 0 after all is no time counter (OPENBSD_BUGS 1585).
//! - A measurement that succeeds after the counter was registered as one that nobody chooses makes it the
//!   active one, if it is the best then (`tc_requalify`, OPENBSD_BUGS 1588).
//! - A wait is an unsigned number of microseconds, and any of them has its cycles
//!   ([`delay_cycles`]).
//!
//! ## Redesign
//! - `tsc_timecounter`'s two readings and the number that tells a program which to use are two time
//!   counters, each with its own ([`Counter`]): which one it is, is chosen once ([`tsc_identify`]),
//!   and a reading asks nothing. What changes of it, its frequency and its quality, is [`Tsc`].
//! - What `tsc.c` reads of the CPU's record is a [`TscCpu`], which the identification gives it before
//!   it measures anything, since the counter may be the clock of that measurement.
//! - The arithmetic is functions of what the registers say ([`tsc_freq_cpuid`], [`tsc_freq_msr`]), and
//!   the measurement one of the three clocks it needs ([`Bench`]): the host runs both. What is known of
//!   the counter is asked with the counter and the wait at hand ([`Clocks`]): the host has its own.
//! - `tc_priv` is [`Tsc::reference`].

use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};

use hal::cpu::intr_disable;
#[cfg(target_arch = "x86_64")]
use hal::cpu::{TC_TSC_LFENCE, TC_TSC_RDTSCP, msr, rdtsc_lfence, rdtscp};
use hal::ds::link::Link;
use hal::sync::once::OnceStatic;

use crate::base::prf::{printf, unported};
use crate::dev::amd64::clock::delay_init;
use crate::dev::amd64::identcpu::{CpuidWords, Vendor};
use crate::dev::amd64::lapic::lapic_rate_is;
#[cfg(target_arch = "x86_64")]
use crate::dev::amd64::specialreg::SEFF0EBX_TSC_ADJUST;
use crate::time::clock::{delay, delay_cycles};
use crate::time::tc::{TcEntry, Timecounter, tc_init, tc_requalify};
#[cfg(not(target_arch = "x86_64"))]
use host::{TC_TSC_LFENCE, TC_TSC_RDTSCP, rdtsc_lfence, rdtscp};

/// `RECALIBRATE_MAX_RETRIES`.
const RECALIBRATE_MAX_RETRIES: u32 = 5;
/// `RECALIBRATE_SMI_THRESHOLD`: the cycles that a reading of the reference takes at most, unless
/// something took the processor meanwhile.
const RECALIBRATE_SMI_THRESHOLD: u64 = 50000;
/// `RECALIBRATE_DELAY_THRESHOLD`: the microseconds that a wait may be off.
const RECALIBRATE_DELAY_THRESHOLD: u64 = 50;
/// The microseconds of a measurement's wait.
const DELAY_USEC: u32 = 100_000;

/// How a processor's counter goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pace {
    /// There is none (no `CPUID_TSC`).
    None,
    /// Its rate may change, or it may stop.
    Varies,
    /// `CPUF_CONST_TSC` and `CPUF_INVAR_TSC`: its rate is one, and it does not stop.
    Steady,
}

/// What the identification of the processor knows of it when it comes to its counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TscCpu {
    /// `ci_vendor`.
    pub vendor: Vendor,
    /// `ci_family`.
    pub family: u32,
    /// `ci_model`.
    pub model: u32,
    /// `ci_cpuid_level`.
    pub level: u32,
    /// How its counter goes, if it has one.
    pub pace: Pace,
    /// `CPUID_RDTSCP`: an instruction reads the counter in its turn.
    pub rdtscp: bool,
    /// `CPUIDECX_HV`: the processor is a hypervisor's.
    pub guest: bool,
}

impl TscCpu {
    /// Whether the counter is a clock.
    fn is_clock(&self) -> bool {
        match self.pace {
            Pace::Steady => true,
            Pace::Varies => cfg!(feature = "qemu"),
            Pace::None => false,
        }
    }
}

/// `tsc_timecounter`'s hardware half, by either instruction.
struct Counter<const RDTSCP: bool>;

impl<const RDTSCP: bool> Timecounter for Counter<RDTSCP> {
    /// `tsc_get_timecount_lfence(tc)`, `tsc_get_timecount_rdtscp(tc)`.
    #[inline]
    fn get_timecount(&self) -> u32 {
        // The low half: it goes round every few seconds.
        if RDTSCP {
            rdtscp() as u32
        } else {
            rdtsc_lfence() as u32
        }
    }
    fn counter_mask(&self) -> u32 {
        !0
    }
    fn frequency(&self) -> u64 {
        TSC.frequency.load(Ordering::Relaxed)
    }
    fn name(&self) -> &'static str {
        "tsc"
    }
    fn quality(&self) -> i32 {
        TSC.quality.load(Ordering::Relaxed)
    }
    fn user(&self) -> i32 {
        if RDTSCP { TC_TSC_RDTSCP } else { TC_TSC_LFENCE }
    }
}

/// `tsc_timecounter`, read by `lfence; rdtsc`.
static BY_LFENCE: TcEntry = TcEntry::new(&Counter::<false>);
/// `tsc_timecounter`, read by `rdtscp`.
static BY_RDTSCP: TcEntry = TcEntry::new(&Counter::<true>);

/// What is known of the counter.
struct Tsc {
    /// `tsc_timecounter`, once the processor's counter is known to be a clock (`tsc_is_invariant`).
    entry: OnceStatic<&'static TcEntry>,
    /// `tsc_frequency`: its cycles of a second; 0 while nobody knows.
    frequency: AtomicU64,
    /// `tsc_timecounter.tc_quality`.
    quality: AtomicI32,
    /// `tsc_recalibrate`: the frequency is a measurement, and a better one may take its place.
    recalibrate: AtomicBool,
    /// `tsc_timecounter.tc_priv`: the clock that it is measured by.
    reference: Link<TcEntry>,
}

/// The counter and the wait that a measurement goes by.
#[derive(Clone, Copy)]
struct Clocks<'a> {
    /// `tsc_rdtsc()`.
    tsc: &'a dyn Fn() -> u64,
    /// `delay(9)`.
    delay: &'a dyn Fn(u32),
}

/// The machine's.
const CLOCKS: Clocks<'static> = Clocks {
    tsc: &tsc_rdtsc,
    delay: &delay,
};

impl Tsc {
    /// A counter that nothing is known of.
    const fn new() -> Self {
        Self {
            entry: OnceStatic::new(),
            frequency: AtomicU64::new(0),
            quality: AtomicI32::new(-1000),
            recalibrate: AtomicBool::new(false),
            reference: Link::new(),
        }
    }

    /// `calibrate_tsc_freq()`: measures the counter by its reference, if it has one and its frequency is
    /// not what the processor says. A time counter that is registered already is chosen by what was found.
    fn calibrate(&self, clocks: Clocks<'_>) {
        let (Some(reference), Some(&tc)) = (self.reference.get(), self.entry.get()) else {
            return;
        };
        if !self.recalibrate.load(Ordering::Relaxed) {
            return;
        }
        let measured = Bench {
            clocks,
            count: &|| reference.get_timecount(),
            mask: reference.counter_mask(),
            frequency: reference.frequency(),
        }
        .measure()
        .filter(|&f| f != 0);
        if let Some(frequency) = measured {
            self.frequency.store(frequency, Ordering::Relaxed);
            self.quality.store(2000, Ordering::Relaxed);
        }
        self.report(reference.name(), measured);
        if measured.is_some() {
            // For the test between processors (N10.4.15): `tc_reset_quality` lowers the registry's quality
            // and not `self.quality`, which is 2000 by now, so that a later measurement would make a counter
            // that failed the test the active one again. That test ends the measurements
            // (`self.recalibrate`) and lowers `self.quality` before it lowers the registry's.
            tc_requalify(tc);
        }
    }

    /// Under feature `qemu` only: what a measurement by the clock `reference` found.
    fn report(&self, reference: &str, measured: Option<u64>) {
        if cfg!(feature = "qemu") {
            match measured {
                Some(frequency) => printf(format_args!(
                    "tsc: calibrated against {reference}: {frequency} Hz\n"
                )),
                None => printf(format_args!(
                    "tsc: calibration against {reference} failed, quality {}\n",
                    self.quality.load(Ordering::Relaxed)
                )),
            }
        }
    }

    /// `cpu_recalibrate_tsc(tc)`.
    fn recalibrate_by(&self, tc: &'static TcEntry, clocks: Clocks<'_>) {
        // Prevent recalibration with a worse timecounter source
        let reference = self.reference.get();
        if reference.is_some_and(|r| r.quality() > tc.quality()) {
            return;
        }
        self.reference.set(Some(tc));
        self.calibrate(clocks);
    }

    /// `tsc_timecounter_init(ci, cpufreq)`.
    fn register(&self, cpufreq: u64, clocks: Clocks<'_>) {
        let Some(&tc) = self.entry.get() else {
            return;
        };
        // Newer CPUs don't require recalibration
        if self.frequency.load(Ordering::Relaxed) != 0 {
            self.quality.store(2000, Ordering::Relaxed);
        } else {
            self.recalibrate.store(true, Ordering::Relaxed);
            self.frequency.store(cpufreq, Ordering::Relaxed);
            self.calibrate(clocks);
        }
        if self.frequency.load(Ordering::Relaxed) != 0 {
            tc_init(tc);
        }
    }
}

/// The boot processor's, which is every processor's.
static TSC: Tsc = Tsc::new();

/// `tsc_rdtsc()`.
fn tsc_rdtsc() -> u64 {
    match TSC.entry.get() {
        Some(&tc) if core::ptr::eq(tc, &raw const BY_RDTSCP) => rdtscp(),
        _ => rdtsc_lfence(),
    }
}

/// `tsc_frequency`: the counter's cycles of a second; 0 while nobody knows.
pub fn tsc_frequency() -> u64 {
    TSC.frequency.load(Ordering::Relaxed)
}

/// `tsc_freq_cpuid(ci)`: the frequencies of the counter and of the crystal that the local APIC's timer
/// goes by, as leaf 0x15 of an Intel processor says them. `None` when it does not.
fn tsc_freq_cpuid(cpu: &TscCpu, leaf: impl FnOnce() -> CpuidWords) -> Option<(u64, u32)> {
    if cpu.vendor != Vendor::Intel || cpu.level < 0x15 {
        return None;
    }
    let r = leaf();
    let khz = match (r.ecx / 1000, cpu.model) {
        // Skylake mobile and desktop, Kabylake mobile and desktop, CML-H CML-S62 CML-S102, CML-U62:
        // 24.0 MHz
        (0, 0x4e | 0x5e | 0x8e | 0x9e | 0xa5 | 0xa6) => 24_000,
        // Atom Denverton: 25.0 MHz
        (0, 0x5f) => 25_000,
        // Atom Goldmont: 19.2 MHz
        (0, 0x5c) => 19_200,
        (khz, _) => khz,
    };
    // Less than 2^23 by less than 2^32, and then by less than 2^10.
    let count = (u64::from(khz) * u64::from(r.ebx)).checked_div(r.eax.into())?;
    (count != 0).then(|| (count.saturating_mul(1000), khz * 1000))
}

/// `tsc_freq_msr(ci)`: the counter's frequency as an AMD processor's performance state 0 defines it,
/// `pstate`, which is asked only of a processor that has it. `None` when it does not say.
fn tsc_freq_msr(cpu: &TscCpu, pstate: impl FnOnce() -> Option<u64>) -> Option<u64> {
    // All 10h+ CPUs have Core::X86::Msr:HWCR and the TscFreqSel bit.
    if cpu.vendor != Vendor::Amd || cpu.family < 0x10 {
        return None;
    }
    let def = pstate()?;
    // PPR for AMD Family 17h [...]:
    // Models 01h,08h B2, Rev 3.03, pp. 33, 139-140
    // Model 18h B1, Rev 3.16, pp. 36, 143-144
    // Model 60h A1, Rev 3.06, pp. 33, 155-157
    // Model 71h B0, Rev 3.06, pp. 28, 150-151
    //
    // PPR for AMD Family 19h [...]:
    // Model 21h B0, Rev 3.05, pp. 33, 166-167
    //
    // OSRR for AMD Family 17h processors, Models 00h-2Fh, Rev 3.03, pp. 130-131
    let (multiplier, divisor) = (def & 0xff, def >> 8 & 0x3f);
    match (cpu.family, multiplier, divisor) {
        // reserved
        (_, ..=0x0f, _) | (_, _, ..=0x07 | 0x2d..) => None,
        (_, _, 0x1b..) if divisor % 2 == 1 => None,
        // 200.0 MHz
        (0x17 | 0x19, ..) => Some(200_000_000 * multiplier / divisor),
        _ => None,
    }
}

/// `tsc_identify(ci)` of the boot processor, `cpu`: whether its counter is a clock, by which instruction it
/// is read and, where the processor says it, its frequency, with which `delay(9)` waits by it from now
/// on. `leaf` is what leaf 0x15 of `cpuid` answers and `pstate` the definition of AMD's performance
/// state 0, each read only from a processor that has it.
pub fn tsc_identify(
    cpu: &TscCpu,
    leaf: impl FnOnce() -> CpuidWords,
    pstate: impl FnOnce() -> Option<u64>,
) {
    if !cpu.is_clock() {
        return;
    }
    // Prefer RDTSCP where supported.
    let _ = TSC
        .entry
        .set(if cpu.rdtscp { &BY_RDTSCP } else { &BY_LFENCE });

    let known = if let Some((frequency, crystal)) = tsc_freq_cpuid(cpu, leaf) {
        lapic_rate_is(crystal);
        Some(frequency)
    } else {
        tsc_freq_msr(cpu, pstate)
    };
    match known {
        Some(frequency) => {
            TSC.frequency.store(frequency, Ordering::Relaxed);
            delay_init(tsc_delay, 5000);
        }
        None if cpu.guest => {
            let _ = unported!("tsc_freq_kvm (pvbus(4))");
        }
        None => {}
    }
}

/// What a measurement needs: the counter, the clock that it is measured by, and a wait.
struct Bench<'a> {
    /// The counter and the wait.
    clocks: Clocks<'a>,
    /// `tc->tc_get_timecount(tc)`.
    count: &'a dyn Fn() -> u32,
    /// `tc->tc_counter_mask`.
    mask: u32,
    /// `tc->tc_frequency`.
    frequency: u64,
}

impl Bench<'_> {
    /// `get_tsc_and_timecount(tc, &tsc, &count)`: a reading of both clocks at one moment; `None` when
    /// something took the processor in the middle of each try.
    fn read(&self) -> Option<(u64, u32)> {
        (0..RECALIBRATE_MAX_RETRIES).find_map(|_| {
            let tsc1 = (self.clocks.tsc)();
            let count = (self.count)();
            let tsc2 = (self.clocks.tsc)();
            (tsc2.wrapping_sub(tsc1) < RECALIBRATE_SMI_THRESHOLD).then_some((tsc2, count))
        })
    }

    /// `calculate_tc_delay(tc, count1, count2)`: the microseconds from one reading of the reference to
    /// the next, in which it may have started again once.
    fn usecs(&self, count1: u32, count2: u32) -> u64 {
        let delta = u64::from(count2.wrapping_sub(count1) & self.mask);
        // Less than 2^32 by less than 2^20.
        (delta * 1_000_000).checked_div(self.frequency).unwrap_or(0)
    }

    /// One wait seen by both clocks: the counter's cycles of a second. `None` when a reading fails, or
    /// when the wait was not of a tenth of a second by the reference.
    fn round(&self) -> Option<u64> {
        let (first, second) = {
            let _masked = intr_disable();
            let first = self.read();
            (self.clocks.delay)(DELAY_USEC);
            (first, self.read())
        };
        let ((tsc1, count1), (tsc2, count2)) = (first?, second?);
        let usecs = self.usecs(count1, count2);
        if usecs.abs_diff(DELAY_USEC.into()) > RECALIBRATE_DELAY_THRESHOLD {
            return None;
        }
        // calculate_tsc_freq
        Some(tsc2.wrapping_sub(tsc1).saturating_mul(1_000_000) / usecs)
    }

    /// `measure_tsc_freq(tc)`: the least of three rounds; `None` unless two of them were good.
    fn measure(&self) -> Option<u64> {
        // warmup the timers
        for _ in 0..3 {
            let _ = (self.count)();
            let _ = (self.clocks.tsc)();
        }
        let good = [(); 3].map(|()| self.round());
        let mut good = good.into_iter().flatten();
        let (one, two) = (good.next()?, good.next()?);
        Some(good.fold(one.min(two), u64::min))
    }
}

/// `cpu_recalibrate_tsc(tc)`: the clock `tc` attached, and the counter is measured by it unless the clock
/// that it was measured by is a better one.
pub fn cpu_recalibrate_tsc(tc: &'static TcEntry) {
    TSC.recalibrate_by(tc, CLOCKS);
}

/// `tsc_timecounter_init(ci, cpufreq)`: the counter is one of the time counters, if it is a clock: by the
/// frequency that the processor says or, until a better clock measures it, by `cpufreq`, what the
/// identification counted in its tenth of a second.
pub fn tsc_timecounter_init(cpufreq: u64) {
    TSC.register(cpufreq, CLOCKS);
}

/// `tsc_delay(usecs)`: `delay(9)` by the counter.
pub fn tsc_delay(usecs: u32) {
    let interval = delay_cycles(usecs, tsc_frequency());
    let start = tsc_rdtsc();
    while tsc_rdtsc().wrapping_sub(start) < interval {
        core::hint::spin_loop();
    }
}

/// `tsc_reset_adjust(tts)`: takes out what the firmware added to the counter of the processor this runs
/// on, whose `ci_feature_sefflags_ebx` is `sefflags_ebx`, and says how much it was. The test between
/// processors asks it of each.
#[cfg(target_arch = "x86_64")]
pub fn tsc_reset_adjust(sefflags_ebx: u32) -> i64 {
    if sefflags_ebx & SEFF0EBX_TSC_ADJUST != 0 {
        msr::tsc_adjust_reset()
    } else {
        0
    }
}

/// The host's counter: it goes 1000 cycles at each reading.
#[cfg(not(target_arch = "x86_64"))]
mod host {
    use core::sync::atomic::{AtomicU64, Ordering};

    pub const TC_TSC_LFENCE: i32 = 1;
    pub const TC_TSC_RDTSCP: i32 = 2;

    static NOW: AtomicU64 = AtomicU64::new(0);

    pub fn rdtsc_lfence() -> u64 {
        NOW.fetch_add(1000, Ordering::Relaxed)
    }

    pub fn rdtscp() -> u64 {
        rdtsc_lfence()
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use core::cell::Cell;
    use std::boxed::Box;
    use std::vec::Vec;

    use super::*;
    use crate::testutil;
    use crate::time::tc::tests::AtBoot;
    use crate::time::tc::timecounter;

    /// A processor of `vendor` that has all that a counter may have.
    fn cpu(vendor: Vendor, family: u32, model: u32) -> TscCpu {
        TscCpu {
            vendor,
            family,
            model,
            level: 0x16,
            rdtscp: true,
            pace: Pace::Steady,
            guest: false,
        }
    }

    /// Leaf 0x15.
    fn leaf(eax: u32, ebx: u32, ecx: u32) -> CpuidWords {
        CpuidWords {
            eax,
            ebx,
            ecx,
            edx: 0,
        }
    }

    #[test]
    fn what_intel_says_of_the_frequency() {
        let intel = |model| cpu(Vendor::Intel, 6, model);
        for (what, cpu, r, want) in [
            // The crystal's in the leaf: 38.4 MHz by 126 / 2.
            (
                "said",
                intel(0x8c),
                leaf(2, 126, 38_400_000),
                Some((2_419_200_000, 38_400_000)),
            ),
            (
                "Skylake",
                intel(0x5e),
                leaf(2, 250, 0),
                Some((3_000_000_000, 24_000_000)),
            ),
            (
                "Comet Lake",
                intel(0xa5),
                leaf(2, 216, 0),
                Some((2_592_000_000, 24_000_000)),
            ),
            (
                "Denverton",
                intel(0x5f),
                leaf(2, 176, 0),
                Some((2_200_000_000, 25_000_000)),
            ),
            (
                "Goldmont",
                intel(0x5c),
                leaf(3, 171, 0),
                Some((1_094_400_000, 19_200_000)),
            ),
            ("a model without one", intel(0x55), leaf(2, 216, 0), None),
            ("less than a kHz", intel(0x55), leaf(2, 216, 999), None),
            ("no numerator", intel(0x5e), leaf(2, 0, 0), None),
            ("no denominator", intel(0x5e), leaf(0, 250, 0), None),
            (
                "a ratio of nothing",
                intel(0x5e),
                leaf(u32::MAX, 1, 0),
                None,
            ),
            (
                "the most of everything",
                intel(0),
                leaf(1, u32::MAX, u32::MAX),
                Some((18_446_742_798_104_265_000, 4_294_967_000)),
            ),
        ] {
            assert_eq!(tsc_freq_cpuid(&cpu, || r), want, "{what}");
        }
        // The leaf is not asked of who does not have it.
        let old = TscCpu {
            level: 0x14,
            ..intel(0x5e)
        };
        for cpu in [old, cpu(Vendor::Amd, 0x17, 1), cpu(Vendor::Via, 6, 0xf)] {
            assert_eq!(tsc_freq_cpuid(&cpu, || unreachable!()), None);
        }
    }

    #[test]
    fn what_amd_says_of_the_frequency() {
        let zen = cpu(Vendor::Amd, 0x17, 1);
        let def = |multiplier: u64, divisor: u64| 1 << 63 | divisor << 8 | multiplier;
        for (what, cpu, def, want) in [
            // 200 MHz by 0x88 / 8: a Ryzen 1700X's 3.4 GHz.
            ("Zen", zen, Some(def(0x88, 8)), Some(3_400_000_000)),
            (
                "Zen 3",
                cpu(Vendor::Amd, 0x19, 0x21),
                Some(def(0x94, 8)),
                Some(3_700_000_000),
            ),
            (
                "half steps",
                zen,
                Some(def(0x90, 0x1a)),
                Some(1_107_692_307),
            ),
            (
                "the last divisor",
                zen,
                Some(def(0xff, 0x2c)),
                Some(1_159_090_909),
            ),
            ("an odd divisor", zen, Some(def(0x90, 0x1b)), None),
            ("a divisor too small", zen, Some(def(0x90, 7)), None),
            ("no divisor", zen, Some(def(0x90, 0)), None),
            ("a divisor too large", zen, Some(def(0x90, 0x2d)), None),
            ("a multiplier too small", zen, Some(def(0x0f, 8)), None),
            ("not in use", zen, None, None),
            (
                "another family",
                cpu(Vendor::Amd, 0x15, 1),
                Some(def(0x88, 8)),
                None,
            ),
        ] {
            assert_eq!(tsc_freq_msr(&cpu, || def), want, "{what}");
        }
        // The register is not read where it is not.
        for cpu in [cpu(Vendor::Amd, 0xf, 1), cpu(Vendor::Intel, 0x17, 1)] {
            assert_eq!(tsc_freq_msr(&cpu, || unreachable!()), None);
        }
    }

    /// Two clocks that go by the time, which a wait passes, and what goes wrong with a wait: how
    /// many microseconds it is off, and whether the processor is taken during the readings after it.
    struct World {
        now: Cell<u64>,
        tsc_hz: u64,
        tc_hz: u64,
        mask: u32,
        rounds: Vec<(i64, bool)>,
        waits: Cell<usize>,
    }

    impl World {
        fn new(tsc_hz: u64, tc_hz: u64, mask: u32, rounds: &[(i64, bool)]) -> Self {
            Self {
                now: Cell::new(1_000_000),
                tsc_hz,
                tc_hz,
                mask,
                rounds: rounds.to_vec(),
                waits: Cell::new(0),
            }
        }

        /// The cycles of a clock of `hz` until now, which is in nanoseconds.
        fn cycles(&self, hz: u64) -> u64 {
            (u128::from(self.now.get()) * u128::from(hz) / 1_000_000_000) as u64
        }

        fn measure(&self) -> Option<u64> {
            Bench {
                clocks: Clocks {
                    tsc: &|| {
                        let n = self.waits.get();
                        let taken = n > 0 && self.rounds.get(n - 1).is_some_and(|r| r.1);
                        self.now
                            .set(self.now.get() + if taken { 50_000 } else { 10 });
                        self.cycles(self.tsc_hz)
                    },
                    delay: &|usecs| {
                        let off = self.rounds.get(self.waits.get()).map_or(0, |r| r.0);
                        self.waits.set(self.waits.get() + 1);
                        let waited = i64::from(usecs) + off;
                        self.now.set(self.now.get() + waited.unsigned_abs() * 1000);
                    },
                },
                count: &|| self.cycles(self.tc_hz) as u32 & self.mask,
                mask: self.mask,
                frequency: self.tc_hz,
            }
            .measure()
        }
    }

    #[test]
    fn a_counter_is_measured_by_a_clock_whatever_it_reads() {
        const GOOD: (i64, bool) = (0, false);
        const LATE: (i64, bool) = (60, false);
        const EARLY: (i64, bool) = (-60, false);
        const TAKEN: (i64, bool) = (0, true);
        for tsc_hz in [1_000_000_000, 2_419_200_000, 5_800_000_000] {
            for (tc_hz, mask) in [
                (3_579_545, 0x00ff_ffff),
                (3_579_545, u32::MAX),
                (100_000_000, u32::MAX),
                (14_318_179, u32::MAX),
            ] {
                for (what, rounds, good) in [
                    ("all three", [GOOD, GOOD, GOOD], true),
                    ("two", [GOOD, LATE, GOOD], true),
                    ("off a little", [(40, false), (-40, false), GOOD], true),
                    ("one", [LATE, GOOD, EARLY], false),
                    ("none", [LATE, EARLY, LATE], false),
                    ("taken twice", [TAKEN, TAKEN, GOOD], false),
                ] {
                    // The clock from its start, and about to start again.
                    let turn = (u64::from(mask) + 1) * 1_000_000_000 / tc_hz;
                    for now in [1_000_000, turn - 50_000_000, turn - 150_000_000] {
                        let world = World::new(tsc_hz, tc_hz, mask, &rounds);
                        world.now.set(now);
                        let got = world.measure();
                        assert_eq!(
                            got.is_some(),
                            good,
                            "{what} {tsc_hz} {tc_hz} {now}: {got:?}"
                        );
                        assert_eq!(world.waits.get(), 3);
                        // Within the microseconds that the clock cannot tell.
                        let off = got.map_or(0, |f| f.abs_diff(tsc_hz));
                        assert!(off <= tsc_hz / 50_000, "{what} {tsc_hz} {tc_hz}: {got:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_clock_that_stands_still_measures_nothing() {
        let world = World::new(1_000_000_000, 0, u32::MAX, &[]);
        assert_eq!(world.measure(), None);
        let still = Bench {
            clocks: Clocks {
                tsc: &|| 7,
                delay: &|_| {},
            },
            count: &|| 7,
            mask: u32::MAX,
            frequency: 3_579_545,
        };
        assert_eq!(still.measure(), None);
    }

    /// A clock of `hz` that goes by a time in nanoseconds.
    struct Clock {
        now: &'static AtomicU64,
        name: &'static str,
        hz: u64,
        mask: u32,
        quality: i32,
    }

    impl Timecounter for Clock {
        fn get_timecount(&self) -> u32 {
            cycles(self.now, self.hz) as u32
        }
        fn counter_mask(&self) -> u32 {
            self.mask
        }
        fn frequency(&self) -> u64 {
            self.hz
        }
        fn name(&self) -> &'static str {
            self.name
        }
        fn quality(&self) -> i32 {
            self.quality
        }
    }

    /// The time counter of a processor whose counter goes by a time, too: what it says of itself is what
    /// is known of it.
    struct Stamp {
        now: &'static AtomicU64,
        known: Tsc,
    }

    impl Timecounter for Stamp {
        fn get_timecount(&self) -> u32 {
            cycles(self.now, STAMP_HZ) as u32
        }
        fn counter_mask(&self) -> u32 {
            u32::MAX
        }
        fn frequency(&self) -> u64 {
            self.known.frequency.load(Ordering::Relaxed)
        }
        fn name(&self) -> &'static str {
            "tsc"
        }
        fn quality(&self) -> i32 {
            self.known.quality.load(Ordering::Relaxed)
        }
    }

    /// What the counter of a [`Stamp`] really goes at.
    const STAMP_HZ: u64 = 2_000_000_000;

    fn cycles(now: &AtomicU64, hz: u64) -> u64 {
        let now = now.load(Ordering::Relaxed);
        (u128::from(now) * u128::from(hz) / 1_000_000_000) as u64
    }

    /// The boot: a timer of ACPI attaches, then the processor, whose counter is measured by the timer, and
    /// then an event timer, by which it is measured again. Each measurement succeeds or fails as
    /// `good` says. Which counter is active after each of the last two steps, and what is known of the
    /// processor's.
    fn boot(good: [bool; 2]) -> ([&'static str; 2], u64, i32) {
        // What the identification counted, a little off.
        const COUNTED: u64 = STAMP_HZ + 5_000_000;

        let _boot = AtBoot::new();
        let now: &'static AtomicU64 = Box::leak(Box::new(AtomicU64::new(1_000_000)));
        let clock = |name, hz, mask| -> &'static TcEntry {
            let quality = 1000;
            let hw = Clock {
                now,
                name,
                hz,
                mask,
                quality,
            };
            Box::leak(Box::new(TcEntry::new(Box::leak(Box::new(hw)))))
        };
        let timer = clock("acpitimer0", 3_579_545, 0x00ff_ffff);
        let hpet = clock("acpihpet0", 100_000_000, u32::MAX);
        let stamp: &'static Stamp = Box::leak(Box::new(Stamp {
            now,
            known: Tsc::new(),
        }));
        let tsc: &'static TcEntry = Box::leak(Box::new(TcEntry::new(stamp)));
        assert!(stamp.known.entry.set(tsc).is_ok());

        // A wait on a busy machine is late.
        let measuring = |good: bool, step: &dyn Fn(Clocks<'_>)| {
            step(Clocks {
                tsc: &|| {
                    now.fetch_add(10, Ordering::Relaxed);
                    cycles(now, STAMP_HZ)
                },
                delay: &|usecs| {
                    let usecs = u64::from(usecs) + if good { 0 } else { 60 };
                    now.fetch_add(usecs * 1000, Ordering::Relaxed);
                },
            });
        };
        tc_init(timer);
        measuring(true, &|c| stamp.known.recalibrate_by(timer, c));
        assert_eq!(timecounter().name(), "acpitimer0");
        measuring(good[0], &|c| stamp.known.register(COUNTED, c));
        let first = timecounter().name();
        tc_init(hpet);
        measuring(good[1], &|c| stamp.known.recalibrate_by(hpet, c));
        assert_eq!(tsc.frequency(), stamp.frequency());
        assert_eq!(tsc.quality(), stamp.quality());

        let off = if tsc.frequency() == COUNTED {
            5_000_000
        } else {
            // Within the microseconds that a clock of ACPI cannot tell.
            let off = tsc.frequency().abs_diff(STAMP_HZ);
            assert!(off <= STAMP_HZ / 50_000, "{off}");
            0
        };
        ([first, timecounter().name()], off, tsc.quality())
    }

    #[test]
    fn a_counter_that_only_the_second_clock_measures_is_the_active_one() {
        assert_eq!(boot([false, true]), (["acpitimer0", "tsc"], 0, 2000));
    }

    #[test]
    fn a_counter_that_no_clock_measures_leaves_the_best_of_them_active() {
        assert_eq!(
            boot([false, false]),
            (["acpitimer0", "acpihpet0"], 5_000_000, -1000)
        );
    }

    #[test]
    fn a_counter_that_was_measured_once_stays_the_active_one() {
        assert_eq!(boot([true, false]), (["tsc", "tsc"], 0, 2000));
        assert_eq!(boot([true, true]), (["tsc", "tsc"], 0, 2000));
    }

    #[test]
    fn a_program_is_told_the_reading_that_the_processor_has() {
        testutil::install();
        let ways: [(_, &dyn Timecounter, _); 2] = [
            (&BY_LFENCE, &Counter::<false>, TC_TSC_LFENCE),
            (&BY_RDTSCP, &Counter::<true>, TC_TSC_RDTSCP),
        ];
        for (tc, hw, user) in ways {
            assert_eq!(
                (hw.user(), hw.counter_mask(), hw.name()),
                (user, u32::MAX, "tsc")
            );
            // Before anything is known of it nobody chooses it.
            assert_eq!(hw.quality(), -1000);
            assert!(tc.get_timecount() != tc.get_timecount());
        }
        let shy = TscCpu {
            pace: Pace::Varies,
            ..cpu(Vendor::Amd, 0xf, 0x6b)
        };
        assert_eq!(shy.is_clock(), cfg!(feature = "qemu"));
        let without = TscCpu {
            pace: Pace::None,
            ..shy
        };
        assert!(!without.is_clock());
        assert!(cpu(Vendor::Intel, 6, 0x5e).is_clock());
    }
}
/* </TESTS> */

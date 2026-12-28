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
 * Copyright (c) 2003 Wasabi Systems, Inc.
 * All rights reserved.
 *
 * Written by Frank van der Linden for Wasabi Systems, Inc.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgement:
 *      This product includes software developed for the NetBSD Project by
 *      Wasabi Systems, Inc.
 * 4. The name of Wasabi Systems, Inc. may not be used to endorse
 *    or promote products derived from this software without specific prior
 *    written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY WASABI SYSTEMS, INC. ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL WASABI SYSTEMS, INC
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
//! The sensors of an amd64 processor (`hw.sensors.cpu0`): its thermometer, which Intel and VIA have, and
//! the frequency that it really runs at.
//!
//! Upstream: sys/arch/amd64/amd64/identcpu.c @ 3ce1f3f79392
//!
//! The boot processor's thermometer is read each five seconds. The frequency is what the processor's
//! cycles were, against those of a counter of constant rate, since the last reading, a second before:
//! one sensor for each core.
//!
//! ## Deviations
//! - The rate of a second or of a day is the same arithmetic, in 128 bits (OPENBSD_BUGS 1587).
//!
//! ## Redesign
//! - `ci_sensordev`, `ci_sensor`, `ci_hz_sensor`, `ci_hz_mperf` and `ci_hz_aperf` are one record,
//!   [`CpuSensors`], made only for a processor that has a sensor. Its tasks share it.
//! - What a register says becomes a value of a sensor in functions that the host runs.
//! - LZ named these functions and did not port them.

use core::sync::atomic::{AtomicU64, Ordering};

use hal::cpu::intr_disable;
#[cfg(target_arch = "x86_64")]
use hal::cpu::msr;
use hal::ds::pin::project;
use hal::mem::malloc::{M_WAITOK, MArc};
use hal::mem::pool::AnyArc;
use sysdefs::dev::sensors::{SENSOR_FINVALID, SENSOR_FREQ, SENSOR_TEMP};

use crate::assert::kpanic;
use crate::dev::amd64::identcpu::{Identity, Vendor};
use crate::dev::amd64::specialreg::{TPM_EFFFREQ, TPM_SENSOR};
use crate::dev::amd64::tsc::tsc_frequency;
use crate::dev::device::M_DEVBUF;
use crate::dev::sensors::{
    Ksensor, Ksensordev, sensor_attach_pin, sensor_task_register_shared, sensordev_install_pin,
};
use crate::kern::Kern;
use crate::sched::{sched_peg_curproc, sched_unpeg_curproc};
#[cfg(not(target_arch = "x86_64"))]
use host as msr;

/// `FREQ_50MHZ`: 50 MHz, which is the accuracy of the measurement, in the sensors' micro-hertz.
const FREQ_50MHZ: u128 = 50 * 1_000_000 * 1_000_000;

/// Whose thermometer it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Thermometer {
    /// Intel's, of a processor of this `ci_model`: the degrees that are left.
    Intel(u32),
    /// VIA's: the degrees.
    Via,
}

impl Thermometer {
    /// That of the processor `id`, when it is the boot's.
    fn of(id: &Identity, boot: bool) -> Option<Self> {
        match id.vendor {
            _ if !boot => None,
            Vendor::Intel if id.tpmflags & TPM_SENSOR != 0 => Some(Self::Intel(id.model)),
            Vendor::Via => Some(Self::Via),
            _ => None,
        }
    }
}

/// Where an Intel processor keeps the temperature at which it throttles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tjmax {
    /// Nowhere: it is 100 degrees.
    Unsaid,
    /// In a bit that Intel does not document: 85 degrees or 100.
    MobileBit,
    /// In `MSR_TEMPERATURE_TARGET`.
    Target,
}

impl Tjmax {
    /// That of the processors of `model`.
    ///
    /// Newer CPUs can tell you what their max temperature is. See:
    /// '64-ia-32-architectures-software-developer-vol-3c-part-3-manual.pdf'
    fn of(model: u32) -> Self {
        match model {
            // Only some Core family chips have MSR_TEMPERATURE_TARGET.
            0x0e => Self::MobileBit,
            ..=0x17 | 0x1c | 0x26 | 0x27 | 0x35 | 0x36 => Self::Unsaid,
            _ => Self::Target,
        }
    }
}

/// The sensors of one processor.
struct CpuSensors {
    /// The processor.
    cpu: usize,
    /// Its thermometer, if [`CpuSensors::temp`] is attached.
    thermometer: Option<Thermometer>,
    /// `ci_sensor`.
    temp: Ksensor,
    /// `ci_hz_sensor`.
    hz: Ksensor,
    /// `ci_hz_mperf`, `ci_hz_aperf`: the last reading of both counters. Only the sensor's task reads and
    /// writes them.
    cycles: [AtomicU64; 2],
    /// `ci_sensordev`.
    dev: Ksensordev,
}

impl CpuSensors {
    /// The record behind a task's handle.
    fn of(owner: &AnyArc) -> &Self {
        match owner.downcast_ref::<Self>() {
            Some(s) => s,
            None => kpanic(format_args!("cpu: a sensor of nobody's")),
        }
    }

    /// The thermometer says `degrees` Celsius, or nothing.
    fn set_degrees(&self, degrees: Option<i64>) {
        // micro degrees, kelvin
        self.temp
            .value
            .set(degrees.map_or(0, |d| d * 1_000_000 + 273_150_000));
        self.temp.flags.set(if degrees.is_some() {
            0
        } else {
            SENSOR_FINVALID
        });
    }

    /// Both counters say `now`, and the counter of constant rate goes at `tsc_hz`.
    fn set_cycles(&self, now: [u64; 2], tsc_hz: u64) {
        let [mdelta, adelta] = core::array::from_fn(|i| {
            now[i].wrapping_sub(self.cycles[i].swap(now[i], Ordering::Relaxed))
        });
        if let Some(value) = effective_frequency(mdelta, adelta, tsc_hz) {
            self.hz.value.set(value);
        }
    }
}

/// The value of the frequency's sensor when the processor had `adelta` cycles while the counter of
/// `tsc_hz` had `mdelta`; `None` when it slept all the time.
///
/// Refer to: 64-ia-32-architectures-software-developer-vol-3b-part-2-manual.pdf, Section 14.2 and OSRR
/// for AMD Family 17h processors Section 2.1.2. Round to 50Mhz which is the accuracy of this
/// measurement.
fn effective_frequency(mdelta: u64, adelta: u64, tsc_hz: u64) -> Option<i64> {
    let ratio = (u128::from(adelta) * 1_000_000).checked_div(mdelta.into())?;
    // Less than 2^84 by less than 2^64 may be more than 128 bits, and is then no frequency.
    let val = ratio.saturating_mul(tsc_hz.into());
    let val = val.saturating_add(FREQ_50MHZ / 2) / FREQ_50MHZ * FREQ_50MHZ;
    Some(i64::try_from(val).unwrap_or(i64::MAX))
}

/// What the thermometer `t` of the processor this runs on says, in degrees Celsius; `None` while it
/// cannot.
///
/// Since Westmere the temperature at which an Intel processor throttles can be read from the die; of an
/// older one it is guessed or asked of an undocumented register. The status says how far from it it is.
fn degrees(t: Thermometer) -> Option<i64> {
    match t {
        Thermometer::Intel(model) => {
            let max = match Tjmax::of(model) {
                Tjmax::MobileBit if msr::intel_mobile_tjmax_low() => 85,
                Tjmax::MobileBit | Tjmax::Unsaid => 100,
                Tjmax::Target => msr::intel_tjmax(),
            };
            msr::intel_degrees_left().map(|left| i64::from(max) - i64::from(left))
        }
        Thermometer::Via => Some(msr::via_degrees().into()),
    }
}

/// `intelcore_update_sensor(ci)`, `via_update_sensor(ci)`: reads the thermometer.
fn update_thermometer(owner: &AnyArc) {
    let s = CpuSensors::of(owner);
    s.set_degrees(s.thermometer.and_then(degrees));
}

/// `cpu_hz_update_sensor(ci)`: effective CPU frequency measurement, on the processor itself.
fn cpu_hz_update_sensor(owner: &AnyArc) {
    let s = CpuSensors::of(owner);
    sched_peg_curproc::<Kern>(s.cpu);
    let (mperf, aperf) = {
        let _masked = intr_disable();
        msr::effective_cycles()
    };
    s.set_cycles([mperf, aperf], tsc_frequency());
    sched_unpeg_curproc::<Kern>();
}

/// The sensors of the processor `id`, CPU `cpu`, whose device is `xname`, attached and read from now on
/// (`identifycpu` and the end of `cpu_attach`); `boot` when it is the one that boots.
pub fn cpu_sensors_attach(xname: &[u8; 16], cpu: usize, id: &Identity, boot: bool) {
    let thermometer = Thermometer::of(id, boot);
    // Check for effective frequency via MPERF, APERF
    let effective = id.tpm_ecxflags & TPM_EFFFREQ != 0 && id.place.smt == 0;
    if thermometer.is_none() && !effective {
        return;
    }
    let Some(s) = MArc::new(
        M_DEVBUF,
        M_WAITOK,
        CpuSensors {
            cpu,
            thermometer,
            temp: Ksensor::new(),
            hz: Ksensor::new(),
            cycles: [const { AtomicU64::new(0) }; 2],
            dev: Ksensordev::new(),
        },
    ) else {
        kpanic(format_args!("cpu{cpu}: no memory for its sensors"));
    };
    s.dev.xname.set(*xname);

    if thermometer.is_some() {
        s.temp.r#type.set(SENSOR_TEMP);
        let _ = sensor_task_register_shared(MArc::erase(s.clone()), update_thermometer, 5);
        sensor_attach_pin(&s.dev, project(s.as_pin(), |s| &s.temp));
    }
    if effective {
        s.hz.r#type.set(SENSOR_FREQ);
        let _ = sensor_task_register_shared(MArc::erase(s.clone()), cpu_hz_update_sensor, 1);
        sensor_attach_pin(&s.dev, project(s.as_pin(), |s| &s.hz));
    }
    sensordev_install_pin(project(s.as_pin(), |s| &s.dev));
    // A processor does not leave, and neither do its sensors.
    core::mem::forget(s);
}

/// The host's processor: at 65 degrees of the 105 where it throttles, and at 50 by VIA's thermometer.
#[cfg(not(target_arch = "x86_64"))]
mod host {
    pub fn effective_cycles() -> (u64, u64) {
        (0, 0)
    }

    pub fn intel_degrees_left() -> Option<u8> {
        intel_tjmax().checked_sub(65)
    }

    pub fn intel_tjmax() -> u8 {
        105
    }

    pub fn intel_mobile_tjmax_low() -> bool {
        true
    }

    pub fn via_degrees() -> u32 {
        50
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    /// A processor's sensors, attached to nothing.
    fn sensors() -> CpuSensors {
        CpuSensors {
            cpu: 0,
            thermometer: None,
            temp: Ksensor::new(),
            hz: Ksensor::new(),
            cycles: [const { AtomicU64::new(0) }; 2],
            dev: Ksensordev::new(),
        }
    }

    #[test]
    fn whose_thermometer_it_is() {
        let id = |vendor, tpmflags| Identity {
            vendor,
            tpmflags,
            model: 0x9e,
            ..Identity::default()
        };
        for (vendor, flags, boot, want) in [
            (
                Vendor::Intel,
                TPM_SENSOR,
                true,
                Some(Thermometer::Intel(0x9e)),
            ),
            (Vendor::Intel, TPM_SENSOR, false, None),
            (Vendor::Intel, !TPM_SENSOR, true, None),
            (Vendor::Via, 0, true, Some(Thermometer::Via)),
            (Vendor::Via, 0, false, None),
            (Vendor::Amd, !0, true, None),
        ] {
            assert_eq!(Thermometer::of(&id(vendor, flags), boot), want);
        }
    }

    #[test]
    fn who_says_where_it_throttles() {
        for (models, want) in [
            (&[0x0e][..], Tjmax::MobileBit),
            (
                &[0, 0x0f, 0x16, 0x17, 0x1c, 0x26, 0x27, 0x35, 0x36],
                Tjmax::Unsaid,
            ),
            (
                &[0x18, 0x1a, 0x1b, 0x1d, 0x25, 0x28, 0x34, 0x37, 0x9e, 0xb7],
                Tjmax::Target,
            ),
        ] {
            for &model in models {
                assert_eq!(Tjmax::of(model), want, "{model:#x}");
            }
        }
    }

    #[test]
    fn the_degrees_are_those_left_from_where_it_throttles() {
        for (thermometer, want) in [
            (Thermometer::Intel(0x9e), 65),
            (Thermometer::Intel(0x17), 60),
            (Thermometer::Intel(0x0e), 45),
            (Thermometer::Via, 50),
        ] {
            assert_eq!(degrees(thermometer), Some(want), "{thermometer:?}");
        }
    }

    #[test]
    fn degrees_are_micro_kelvin() {
        let s = sensors();
        for (degrees, want) in [
            (Some(0), (273_150_000, 0)),
            (Some(63), (336_150_000, 0)),
            (Some(-27), (246_150_000, 0)),
            (None, (0, SENSOR_FINVALID)),
            (Some(100), (373_150_000, 0)),
        ] {
            s.set_degrees(degrees);
            assert_eq!((s.temp.value.get(), s.temp.flags.get()), want);
        }
    }

    #[test]
    fn a_frequency_is_what_ran_against_what_went_by() {
        const GHZ: i64 = 1_000_000_000 * 1_000_000;
        for (mdelta, adelta, tsc, want) in [
            // At its rate, twice as fast, at a quarter.
            (3_000_000_000, 3_000_000_000, 3_000_000_000, Some(3 * GHZ)),
            (1_000_000, 2_000_000, 2_500_000_000, Some(5 * GHZ)),
            (4_000, 1_000, 3_200_000_000, Some(GHZ * 8 / 10)),
            // To the nearest 50 MHz.
            (1_000_000, 1_000_000, 2_424_999_999, Some(GHZ * 24 / 10)),
            (1_000_000, 1_000_000, 2_425_000_000, Some(GHZ * 245 / 100)),
            (1_000_000, 0, 2_425_000_000, Some(0)),
            // Asleep.
            (0, 0, 3_000_000_000, None),
            (0, 1, 3_000_000_000, None),
            // Two days of cycles, in one reading.
            (3 << 49, 3 << 49, 3_000_000_000, Some(3 * GHZ)),
            (1, u64::MAX, u64::MAX, Some(i64::MAX)),
            // The counter's rate is not known.
            (1_000_000, 1_000_000, 0, Some(0)),
        ] {
            assert_eq!(
                effective_frequency(mdelta, adelta, tsc),
                want,
                "{mdelta} {adelta} {tsc}"
            );
        }

        // From one reading to the next, over the end of both counters.
        let s = sensors();
        s.set_cycles([u64::MAX - 999, u64::MAX - 499], 1_000_000_000);
        s.set_cycles([1_000, 3_500], 1_000_000_000);
        assert_eq!(s.hz.value.get(), 2 * GHZ);
        // It slept: the last value stays.
        s.set_cycles([1_000, 3_500], 1_000_000_000);
        assert_eq!(s.hz.value.get(), 2 * GHZ);
    }
}
/* </TESTS> */

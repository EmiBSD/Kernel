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
//! acpitimer(4): the ACPI power management timer, a counter of 3.579545 MHz and 24 bits, or 32, that
//! the FADT names. amd64's, and compiled for the host tests too.
//!
//! Upstream: sys/dev/acpi/acpitimer.c @ 3ce1f3f79392
//! LZ: sys/dev/acpi/acpitimer.rs@e8249449d905
//!
//! acpi0 attaches it by name once ACPI is enabled, before the devices of its tables. It is a time
//! counter of quality 1000 and `delay(9)`'s clock of the same quality.
//!
//! ## Deviations
//! - A timer whose block is shorter than its register, at address 0 or not aligned is one that cannot
//!   be mapped; one that stands still is ": counter not incrementing" and no clock at all, as an HPET
//!   is (OPENBSD_BUGS 1582).
//! - A wait is an unsigned number of microseconds, and any of them has its cycles
//!   ([`crate::time::clock::delay_cycles`]).
//!
//! ## Redesign
//! - What the attachment finds (the register, its width, the device whose name is the counter's) is one
//!   value, set once: neither the time counter nor the wait has a softc to look for, and the counter's
//!   mask, name and private pointer are not changed after it is made.
//! - The readings that must be in order are a function of the register ([`settled`]), so that the host
//!   runs it.

use hal::dev::mmio::Untyped;
use hal::dev::regs::BusRegs;
use hal::sync::once::OnceStatic;

use crate::base::prf::printf;
use crate::dev::acpi::acpi::{acpi_map_address, acpi_softc};
use crate::dev::acpi::acpireg::{ACPI_FREQUENCY, AcpiFadt, FADT_TMR_VAL_EXT};
use crate::dev::acpi::acpivar::{Acpi, AcpiAttachArgs, AcpiSoftc};
use crate::dev::device::{
    CD_COCOVM, DV_DULL, DevRef, Devclass, Driver, Ident, Match, Typed, UnitTable,
};
#[cfg(target_arch = "x86_64")]
use crate::dev::machine::clock::delay_init;
#[cfg(target_arch = "x86_64")]
use crate::dev::machine::tsc::cpu_recalibrate_tsc;
use crate::time::clock::delay;
#[cfg(target_arch = "x86_64")]
use crate::time::clock::{delay_by, delay_cycles};
use crate::time::tc::{TcEntry, Timecounter, tc_init};

/// The timer that attached.
struct Pmtimer {
    /// `sc_iot` and `sc_ioh`.
    regs: BusRegs<Untyped>,
    /// `tc_counter_mask`.
    mask: u32,
    /// `sc_dev`: its name is the counter's.
    dev: DevRef,
}

impl Pmtimer {
    /// `acpitimer_read(sc)`.
    fn read(&self) -> u32 {
        settled(|| self.regs.read_at(0))
    }
}

/// acpitimer0's.
static PMTIMER: OnceStatic<Pmtimer> = OnceStatic::new();

/// `acpi_timecounter`'s hardware half.
struct AcpiTimecounter;

impl Timecounter for AcpiTimecounter {
    /// `acpi_get_timecount(tc)`.
    fn get_timecount(&self) -> u32 {
        PMTIMER.get().map_or(0, Pmtimer::read)
    }
    fn counter_mask(&self) -> u32 {
        PMTIMER.get().map_or(0, |t| t.mask)
    }
    fn frequency(&self) -> u64 {
        ACPI_FREQUENCY.into()
    }
    fn name(&self) -> &'static str {
        PMTIMER.get().map_or("acpitimer", |t| t.dev.xname())
    }
    fn quality(&self) -> i32 {
        1000
    }
}

/// `acpi_timecounter`.
pub static ACPI_TIMECOUNTER: TcEntry = TcEntry::new(&AcpiTimecounter);

/// `acpitimer_ca` with `acpitimer_cd`'s constants.
pub struct AcpitimerDriver;

/// The driver `cfdata[]`'s `acpitimer* at acpi?` row names.
pub static ACPITIMER: Typed<AcpitimerDriver> = Typed::NEW;

/// `acpitimer_cd`'s `cd_devs`.
static ACPITIMER_UNITS: UnitTable = UnitTable::new();

impl Driver for AcpitimerDriver {
    const NAME: &'static [u8] = b"acpitimer";
    const CLASS: Devclass = DV_DULL;
    const MODE: i32 = CD_COCOVM;
    type Bus = Acpi;
    type Softc = ();

    fn units() -> &'static UnitTable {
        &ACPITIMER_UNITS
    }
    fn softc(_id: &Ident<'_>) {}
    /// `acpitimermatch`: acpi0's `"acpitimer"`, which has no table.
    fn probe(_parent: Option<&DevRef>, _m: &Match, aaa: &AcpiAttachArgs) -> i32 {
        i32::from(aaa.name == Some(Self::NAME) && aaa.table.is_none())
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, _sc: &(), _aaa: &AcpiAttachArgs) {
        acpitimerattach(dev);
    }
}

/// The timer's register: the FADT's extended block when it has one, or the port of the old one.
/// `None` when there is no register of 32 bits there.
fn registers(f: &AcpiFadt) -> Option<BusRegs<Untyped>> {
    let len = usize::from(f.pm_tmr_len);
    let gas = f.x_pm_tmr_blk;
    let (gas, base) = if f.hdr.revision >= 3 && gas.address != 0 {
        (Some(gas), 0)
    } else {
        (None, f.pm_tmr_blk.into())
    };
    let at = gas.map_or(base, |g| g.address);
    if len < size_of::<u32>() || at == 0 || at % 4 != 0 {
        return None;
    }
    acpi_map_address(gas.as_ref(), base, len).ok()
}

/// `acpitimer_read(sc)`: the counter by its register `read`, which may be read while it changes: the
/// second of three readings that are in order.
fn settled(mut read: impl FnMut() -> u32) -> u32 {
    let mut u2 = read();
    let mut u3 = read();
    loop {
        let u1 = u2;
        u2 = u3;
        u3 = read();
        if u1 <= u2 && u2 <= u3 {
            return u2;
        }
    }
}

/// `acpitimerattach(parent, self, aux)`.
fn acpitimerattach(dev: &DevRef) {
    let fadt = acpi_softc().map(AcpiSoftc::fadt);
    let Some((fadt, regs)) = fadt.and_then(|f| Some((f, registers(&f)?))) else {
        printf(format_args!(": can't map i/o space\n"));
        return;
    };
    let (mask, bits) = if fadt.flags & FADT_TMR_VAL_EXT != 0 {
        (0xffff_ffff, 32)
    } else {
        (0x00ff_ffff, 24)
    };

    // Whoever waits by it, or measures another by it, never comes back if it does not count.
    let first: u32 = regs.read_at(0);
    delay(10);
    if regs.read_at::<u32>(0) == first {
        printf(format_args!(": counter not incrementing\n"));
        return;
    }
    printf(format_args!(": {ACPI_FREQUENCY} Hz, {bits} bits\n"));

    let dev = dev.clone();
    if PMTIMER.set(Pmtimer { regs, mask, dev }).is_ok() {
        tc_init(&ACPI_TIMECOUNTER);
        #[cfg(target_arch = "x86_64")]
        {
            delay_init(acpitimer_delay, 1000);
            cpu_recalibrate_tsc(&ACPI_TIMECOUNTER);
        }
    }
}

/// `acpitimer_delay(usecs)`: `delay(9)` by the timer.
#[cfg(target_arch = "x86_64")]
fn acpitimer_delay(usecs: u32) {
    if let Some(t) = PMTIMER.get() {
        let cycles = delay_cycles(usecs, ACPI_FREQUENCY.into());
        delay_by(cycles, t.mask, || t.read());
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::dev::acpi::acpireg::{
        ACPI_FREQUENCY, AcpiGas, GAS_SYSTEM_IOSPACE, GAS_SYSTEM_MEMORY,
    };
    use crate::testutil;
    use hal::dev::pio::{poke, port_test_reset};

    /// A FADT of `revision` with the two blocks.
    fn fadt(revision: u8, len: u8, port: u32, space: i32, address: u64) -> AcpiFadt {
        let mut f = hal::user::zeroed::<AcpiFadt>();
        f.hdr.revision = revision;
        f.pm_tmr_len = len;
        f.pm_tmr_blk = port;
        f.x_pm_tmr_blk = AcpiGas {
            address_space_id: u8::try_from(space).expect("a space"),
            register_bit_width: 32,
            register_bit_offset: 0,
            access_size: 3,
            address,
        };
        f
    }

    #[test]
    fn the_register_is_where_the_table_says_or_nowhere() {
        testutil::install();
        let _g = testutil::memory();
        const IO: i32 = GAS_SYSTEM_IOSPACE;
        // QEMU's: 0x608, by either block; the extended one is read from revision 3 on.
        for (what, f, port) in [
            ("both", fadt(3, 4, 0x700, IO, 0x608), Some(0x608_u16)),
            ("no extended one", fadt(3, 4, 0x608, IO, 0), Some(0x608)),
            ("an old table", fadt(1, 4, 0x608, IO, 0x700), Some(0x608)),
            ("no length", fadt(3, 0, 0x608, IO, 0x608), None),
            ("a short one", fadt(3, 3, 0x608, IO, 0x608), None),
            ("nowhere", fadt(1, 4, 0, IO, 0x608), None),
            ("not aligned", fadt(3, 4, 0x608, IO, 0x609), None),
            ("past the ports", fadt(3, 4, 0x608, IO, 0x1_0000), None),
            ("its last bytes", fadt(3, 8, 0x608, IO, 0xfffc), None),
            ("another space", fadt(3, 4, 0x608, 2, 0x608), None),
            (
                "no memory",
                fadt(3, 4, 0x608, GAS_SYSTEM_MEMORY, u64::MAX - 3),
                None,
            ),
        ] {
            crate::dev::pio::pio_test_reset();
            port_test_reset();
            for p in [0x608_u16, 0x700] {
                let [lo, hi] = p.to_le_bytes();
                poke(p, lo);
                poke(p + 1, hi);
            }
            let read = registers(&f).map(|r| r.read_at::<u16>(0));
            assert_eq!(read, port, "{what}");
        }
        crate::dev::pio::pio_test_reset();
        port_test_reset();
    }

    #[test]
    fn a_reading_is_the_middle_of_three_in_order() {
        for (readings, want, taken) in [
            (&[5_u32, 5, 5][..], 5, 3),
            (&[5, 6, 7], 6, 3),
            // One taken while the bits were changing, first, second and third.
            (&[0x1ff, 0x101, 0x102, 0x103], 0x102, 4),
            (&[0x100, 0x1ff, 0x101, 0x102, 0x103], 0x102, 5),
            (&[0x0ff, 0x100, 0x000, 0x101, 0x102], 0x101, 5),
            // The turn of a counter of 24 bits.
            (&[0xff_fffe, 0xff_ffff, 0, 1, 2], 1, 5),
        ] {
            let mut n = 0;
            let got = settled(|| {
                n += 1;
                readings[n - 1]
            });
            assert_eq!((got, n), (want, taken), "{readings:x?}");
        }
    }

    #[test]
    fn its_frequency_is_the_specifications() {
        assert_eq!(ACPI_FREQUENCY, 3_579_545);
    }
}
/* </TESTS> */

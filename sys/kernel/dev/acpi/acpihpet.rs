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
//! acpihpet(4): the High Precision Event Timer that ACPI's `HPET` table names, as a clock: its main
//! counter is started, its comparators are not used. amd64's, and compiled for the host tests too.
//!
//! Upstream: sys/dev/acpi/acpihpet.c @ 3ce1f3f79392
//! LZ: sys/dev/acpi/acpihpet.rs@e8249449d905
//!
//! The low 32 bits of the counter are a time counter of quality 1000, and `delay(9)`'s clock of quality
//! 2000. Its registers are saved on suspend and written again on resume.
//!
//! ## Deviations
//! - A table that ends before the timer's address, or that says address 0, is one whose registers
//!   cannot be mapped (OPENBSD_BUGS 1583).
//! - A timer that did not attach is let alone by suspend and resume, and one that was not suspended by
//!   resume (OPENBSD_BUGS 1584).
//! - A wait is an unsigned number of microseconds, and any of them has its cycles
//!   ([`crate::time::clock::delay_cycles`]).
//!
//! ## Redesign
//! - The start of the counter with its three complaints ([`start`]) and the two halves of a suspend
//!   ([`suspend`], [`resume`]) are functions of the registers, which the host gives as a table.
//! - What the attachment finds is one value, set once: that it is set is `acpihpet_attached`, and the
//!   time counter's frequency, name and private pointer are read from it.
//! - `struct hpet_regs` is what [`SAVED`] lists, register by register in the C's order.

use hal::cpu::intr::IPL_NONE;
use hal::dev::mmio::RegBlock;
use hal::dev::regs::BusRegs;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use hal::user::pod_from_bytes;
use sysdefs::base::errno::Errno;

use crate::base::prf::printf;
use crate::dev::acpi::acpi::acpi_map_address;
use crate::dev::acpi::acpidev::{
    HPET_CAPABILITIES, HPET_CONFIGURATION, HPET_INTERRUPT_STATUS, HPET_MAIN_COUNTER,
    HPET_MAX_PERIOD, HPET_REG_SIZE, HPET_TIMER0_COMPARE, HPET_TIMER0_CONFIG, HPET_TIMER0_INTERRUPT,
    HPET_TIMER1_COMPARE, HPET_TIMER1_CONFIG, HPET_TIMER1_INTERRUPT, HPET_TIMER2_COMPARE,
    HPET_TIMER2_CONFIG, HPET_TIMER2_INTERRUPT,
};
use crate::dev::acpi::acpireg::{AcpiGas, AcpiHpet, AcpiTableHeader, HPET_SIG};
use crate::dev::acpi::acpivar::{Acpi, AcpiAttachArgs};
use crate::dev::device::{
    CD_COCOVM, DV_DULL, DVACT_RESUME, DVACT_SUSPEND, DevRef, Devclass, Driver, Ident, Match, Typed,
    UnitTable,
};
#[cfg(target_arch = "x86_64")]
use crate::dev::machine::clock::{delay_fini, delay_init};
#[cfg(target_arch = "x86_64")]
use crate::dev::machine::tsc::cpu_recalibrate_tsc;
use crate::time::clock::delay;
#[cfg(target_arch = "x86_64")]
use crate::time::clock::{delay_by, delay_cycles};
use crate::time::tc::{TcEntry, Timecounter, tc_init};

sysdefs::abi_pod!(AcpiHpet {
    hdr: AcpiTableHeader,
    event_timer_block_id: u32,
    base_address: AcpiGas,
    hpet_number: u8,
    main_counter_min_clock_tick: u16,
    page_protection: u8,
});

/// `struct hpet_regs`: the registers that a suspend loses, in the order in which they are saved and
/// written again.
const SAVED: [usize; 12] = [
    HPET_CONFIGURATION,
    HPET_INTERRUPT_STATUS,
    HPET_MAIN_COUNTER,
    HPET_TIMER0_CONFIG,
    HPET_TIMER0_INTERRUPT,
    HPET_TIMER0_COMPARE,
    HPET_TIMER1_CONFIG,
    HPET_TIMER1_INTERRUPT,
    HPET_TIMER1_COMPARE,
    HPET_TIMER2_CONFIG,
    HPET_TIMER2_INTERRUPT,
    HPET_TIMER2_COMPARE,
];

/// The timer's registers.
struct Block;

impl RegBlock for Block {
    const SIZE: usize = HPET_REG_SIZE;
}

/// `bus_space_read_4` and `bus_space_write_4` of the timer's registers.
trait Registers {
    /// The word at `off`.
    fn read(&self, off: usize) -> u32;
    /// The word at `off` is `v` from now on.
    fn write(&self, off: usize, v: u32);
}

impl Registers for BusRegs<Block> {
    fn read(&self, off: usize) -> u32 {
        self.read_at(off)
    }
    fn write(&self, off: usize, v: u32) {
        self.write_at(off, v);
    }
}

/// The timer that attached: `struct acpihpet_softc`.
struct Hpet {
    /// `sc_iot` and `sc_ioh`.
    regs: BusRegs<Block>,
    /// `sc_conf`: the configuration register with the counter stopped.
    conf: u32,
    /// `tc_frequency`.
    frequency: u64,
    /// `sc_dev`: its name is the counter's.
    dev: DevRef,
    /// `sc_save`, from a suspend to the resume.
    save: Mutexed<Option<[u64; SAVED.len()]>>,
}

impl Hpet {
    /// The low 32 bits of the main counter.
    fn count(&self) -> u32 {
        self.regs.read_at(HPET_MAIN_COUNTER)
    }
}

/// The timer, and `acpihpet_attached`: only one attaches.
static HPET: OnceStatic<Hpet> = OnceStatic::new();

/// `hpet_timecounter`'s hardware half.
struct HpetTimecounter;

impl Timecounter for HpetTimecounter {
    /// `acpihpet_gettime(tc)`.
    fn get_timecount(&self) -> u32 {
        HPET.get().map_or(0, Hpet::count)
    }
    fn counter_mask(&self) -> u32 {
        0xffff_ffff
    }
    fn frequency(&self) -> u64 {
        HPET.get().map_or(0, |t| t.frequency)
    }
    fn name(&self) -> &'static str {
        HPET.get().map_or("acpihpet", |t| t.dev.xname())
    }
    fn quality(&self) -> i32 {
        1000
    }
}

/// `hpet_timecounter`.
pub static HPET_TIMECOUNTER: TcEntry = TcEntry::new(&HpetTimecounter);

/// `acpihpet_ca` with `acpihpet_cd`'s constants.
pub struct AcpihpetDriver;

/// The driver `cfdata[]`'s `acpihpet* at acpi?` row names.
pub static ACPIHPET: Typed<AcpihpetDriver> = Typed::NEW;

/// `acpihpet_cd`'s `cd_devs`.
static ACPIHPET_UNITS: UnitTable = UnitTable::new();

impl Driver for AcpihpetDriver {
    const NAME: &'static [u8] = b"acpihpet";
    const CLASS: Devclass = DV_DULL;
    const MODE: i32 = CD_COCOVM;
    type Bus = Acpi;
    type Softc = ();

    fn units() -> &'static UnitTable {
        &ACPIHPET_UNITS
    }
    fn softc(_id: &Ident<'_>) {}
    /// `acpihpet_match`: an HPET's table, and none attached yet.
    fn probe(_parent: Option<&DevRef>, _m: &Match, aaa: &AcpiAttachArgs) -> i32 {
        i32::from(!HPET.is_set() && aaa.table.is_some_and(is_hpet))
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, _sc: &(), aaa: &AcpiAttachArgs) {
        acpihpet_attach(dev, aaa.table.unwrap_or_default());
    }
    fn activate(dev: &DevRef, _sc: &(), act: i32) -> Option<Result<(), Errno>> {
        if let Some(hpet) = HPET.get().filter(|t| t.dev.unit() == dev.unit()) {
            acpihpet_activate(hpet, act);
        }
        Some(Ok(()))
    }
}

/// Whether `table` is an HPET's.
fn is_hpet(table: &[u8]) -> bool {
    table.starts_with(HPET_SIG)
}

/// The registers where `table` says.
fn registers(table: &[u8]) -> Option<BusRegs<Block>> {
    let gas = pod_from_bytes::<AcpiHpet>(table)?.base_address;
    if gas.address == 0 {
        return None;
    }
    acpi_map_address(Some(&gas), 0, HPET_REG_SIZE).ok()
}

/// The frequency of a counter with a tick every `period` femtoseconds, which must be some and at most
/// 100 ns.
fn frequency(period: u32) -> Option<u64> {
    (1..=HPET_MAX_PERIOD)
        .contains(&period)
        .then(|| 1_000_000_000_000_000 / u64::from(period))
}

/// Starts the main counter of `regs`: the configuration register with the counter stopped, `sc_conf`,
/// and the counter's frequency, or what is wrong with it, and then it is stopped.
fn start(regs: &impl Registers, delay: impl Fn(u32)) -> Result<(u32, u64), &'static str> {
    // Revisions 0x30 through 0x3a of the AMD SB700, with spread spectrum enabled, have an SMM based
    // HPET emulation that's subtly broken. The hardware is initialized upon first access of the
    // configuration register. Initialization takes some time during which the configuration register
    // returns 0xffffffff.
    if (0..1000).all(|_| regs.read(HPET_CONFIGURATION) == 0xffff_ffff) {
        return Err("disabled");
    }

    // enable hpet
    let conf = regs.read(HPET_CONFIGURATION) & !1;
    regs.write(HPET_CONFIGURATION, conf | 1);

    // make sure hpet is working
    let v1 = regs.read(HPET_MAIN_COUNTER);
    delay(1);
    let counts = regs.read(HPET_MAIN_COUNTER) != v1;
    let found = if counts {
        frequency(regs.read(HPET_CAPABILITIES + 4)).ok_or("invalid period")
    } else {
        Err("counter not incrementing")
    };
    if found.is_err() {
        regs.write(HPET_CONFIGURATION, conf);
    }
    Ok((conf, found?))
}

/// `DVACT_SUSPEND`: the counter stopped, and what the registers [`SAVED`] then have. Each is
/// `acpihpet_r`'s: 64 bits, the high half first.
fn suspend(regs: &impl Registers, conf: u32) -> [u64; SAVED.len()] {
    // stop, then save
    regs.write(HPET_CONFIGURATION, conf);
    SAVED.map(|off| {
        let hi = u64::from(regs.read(off + 4));
        hi << 32 | u64::from(regs.read(off))
    })
}

/// `DVACT_RESUME`: the registers with what [`suspend`] saved, and the counter started again.
fn resume(regs: &impl Registers, conf: u32, save: &[u64; SAVED.len()]) {
    // stop, restore, then restart
    regs.write(HPET_CONFIGURATION, conf);
    for (&off, &v) in SAVED.iter().zip(save) {
        // `acpihpet_w`: the high half first.
        regs.write(off + 4, (v >> 32) as u32);
        regs.write(off, v as u32);
    }
    regs.write(HPET_CONFIGURATION, conf | 1);
}

/// `acpihpet_attach(parent, self, aux)`.
fn acpihpet_attach(dev: &DevRef, table: &[u8]) {
    let Some(regs) = registers(table) else {
        printf(format_args!(": can't map i/o space\n"));
        return;
    };
    let (conf, frequency) = match start(&regs, delay) {
        Ok(found) => found,
        Err(why) => {
            printf(format_args!(": {why}\n"));
            return;
        }
    };
    printf(format_args!(": {frequency} Hz\n"));

    let hpet = Hpet {
        regs,
        conf,
        frequency,
        dev: dev.clone(),
        save: Mutexed::new(IPL_NONE, None),
    };
    if HPET.set(hpet).is_ok() {
        tc_init(&HPET_TIMECOUNTER);
        #[cfg(target_arch = "x86_64")]
        {
            delay_init(acpihpet_delay, 2000);
            cpu_recalibrate_tsc(&HPET_TIMECOUNTER);
        }
    }
}

/// `acpihpet_activate(self, act)` of the timer that attached.
fn acpihpet_activate(hpet: &Hpet, act: i32) {
    match act {
        DVACT_SUSPEND => {
            #[cfg(target_arch = "x86_64")]
            delay_fini(acpihpet_delay);
            let save = suspend(&hpet.regs, hpet.conf);
            *hpet.save.lock() = Some(save);
        }
        DVACT_RESUME => {
            let save = hpet.save.lock().take();
            if let Some(save) = save {
                resume(&hpet.regs, hpet.conf, &save);
                #[cfg(target_arch = "x86_64")]
                delay_init(acpihpet_delay, 2000);
            }
        }
        _ => {}
    }
}

/// `acpihpet_delay(usecs)`: `delay(9)` by the main counter.
#[cfg(target_arch = "x86_64")]
fn acpihpet_delay(usecs: u32) {
    if let Some(t) = HPET.get() {
        delay_by(delay_cycles(usecs, t.frequency), u32::MAX, || t.count());
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use core::cell::{Cell, RefCell};
    use std::vec::Vec;

    use super::*;
    use crate::dev::acpi::acpireg::GAS_SYSTEM_MEMORY;
    use crate::testutil;

    /// A timer: its registers, what was written, and how its counter goes.
    struct Fake {
        words: RefCell<[u32; HPET_REG_SIZE / 4]>,
        written: RefCell<Vec<(usize, u32)>>,
        /// Readings of the configuration register that find it not ready.
        busy: Cell<u32>,
        /// What the counter goes at each reading of it while it is enabled.
        step: u32,
    }

    impl Fake {
        fn new(period: u32, step: u32, busy: u32) -> Self {
            let mut words = [0; HPET_REG_SIZE / 4];
            // Its legacy replacement route is on, as some firmware leaves it.
            words[HPET_CONFIGURATION / 4] = 2;
            words[HPET_CAPABILITIES / 4 + 1] = period;
            Self {
                words: RefCell::new(words),
                written: RefCell::default(),
                busy: Cell::new(busy),
                step,
            }
        }
        fn conf(&self) -> u32 {
            self.words.borrow()[HPET_CONFIGURATION / 4]
        }
    }

    impl Registers for Fake {
        fn read(&self, off: usize) -> u32 {
            if off == HPET_CONFIGURATION && self.busy.get() > 0 {
                self.busy.set(self.busy.get() - 1);
                return u32::MAX;
            }
            let mut words = self.words.borrow_mut();
            let on = words[HPET_CONFIGURATION / 4] & 1 != 0;
            if off == HPET_MAIN_COUNTER && on {
                words[off / 4] = words[off / 4].wrapping_add(self.step);
            }
            words[off / 4]
        }
        fn write(&self, off: usize, v: u32) {
            self.words.borrow_mut()[off / 4] = v;
            self.written.borrow_mut().push((off, v));
        }
    }

    #[test]
    fn a_period_is_a_frequency() {
        for (period, want) in [
            // QEMU's, 10 ns.
            (10_000_000, Some(100_000_000)),
            // 14.318 MHz, the PC's.
            (69_841_279, Some(14_318_179)),
            (HPET_MAX_PERIOD, Some(10_000_000)),
            (HPET_MAX_PERIOD + 1, None),
            (u32::MAX, None),
            (1, Some(1_000_000_000_000_000)),
            (0, None),
        ] {
            assert_eq!(frequency(period), want, "{period}");
        }
    }

    #[test]
    fn a_counter_starts_or_says_why_not() {
        for (what, fake, want) in [
            (
                "a good one",
                Fake::new(10_000_000, 7, 0),
                Ok((2, 100_000_000)),
            ),
            (
                "slow to begin",
                Fake::new(10_000_000, 7, 999),
                Ok((2, 100_000_000)),
            ),
            (
                "never ready",
                Fake::new(10_000_000, 7, 1000),
                Err("disabled"),
            ),
            (
                "still",
                Fake::new(10_000_000, 0, 0),
                Err("counter not incrementing"),
            ),
            (
                "still, no period",
                Fake::new(0, 0, 0),
                Err("counter not incrementing"),
            ),
            ("no period", Fake::new(0, 7, 0), Err("invalid period")),
            (
                "too long",
                Fake::new(HPET_MAX_PERIOD + 1, 7, 0),
                Err("invalid period"),
            ),
        ] {
            let waits = Cell::new(0);
            let got = start(&fake, |usecs| waits.set(waits.get() + usecs));
            assert_eq!(got, want, "{what}");
            // Enabled if it is a clock, and as it was found if not.
            assert_eq!(fake.conf(), if want.is_ok() { 3 } else { 2 }, "{what}");
            assert_eq!(waits.get(), u32::from(want != Err("disabled")), "{what}");
        }
    }

    #[test]
    fn a_suspended_timer_comes_back_as_it_was() {
        let fake = Fake::new(10_000_000, 1, 0);
        let (conf, _) = start(&fake, |_| {}).expect("a good timer");
        for (n, off) in (1_u32..).zip(SAVED).skip(1) {
            fake.words.borrow_mut()[off / 4] = n;
            fake.words.borrow_mut()[off / 4 + 1] = n << 16;
        }
        fake.written.borrow_mut().clear();

        let save = suspend(&fake, conf);
        assert_eq!(*fake.written.borrow(), [(HPET_CONFIGURATION, 2)], "stopped");
        assert_eq!(save[0], 2);
        for (n, &v) in (1_u64..).zip(&save).skip(1) {
            assert_eq!(v, n << 48 | n);
        }

        // The sleep loses them.
        let before = *fake.words.borrow();
        *fake.words.borrow_mut() = [0xdead_beef; HPET_REG_SIZE / 4];
        fake.written.borrow_mut().clear();
        resume(&fake, conf, &save);
        let written = fake.written.borrow();
        assert_eq!(written[0], (HPET_CONFIGURATION, 2), "stopped first");
        assert_eq!(
            written.last(),
            Some(&(HPET_CONFIGURATION, 3)),
            "started last"
        );
        assert_eq!(written.len(), 2 + 2 * SAVED.len());
        for (pair, off) in written[1..].chunks(2).zip(SAVED) {
            assert_eq!((pair[0].0, pair[1].0), (off + 4, off), "high half first");
        }
        let now = fake.words.borrow();
        for off in SAVED.into_iter().skip(1).flat_map(|off| [off, off + 4]) {
            assert_eq!(now[off / 4], before[off / 4], "{off:x}");
        }
    }

    #[test]
    fn a_table_says_where_or_is_none() {
        assert!(is_hpet(b"HPET and more"));
        assert!(!is_hpet(b"FACP") && !is_hpet(b"HPE") && !is_hpet(b""));
        let mut table = [0_u8; size_of::<AcpiHpet>()];
        table[..4].copy_from_slice(HPET_SIG);
        assert!(registers(&table).is_none(), "at address 0");
        assert!(registers(&table[..table.len() - 1]).is_none(), "cut");
    }

    #[test]
    fn a_timer_that_is_not_aligned_is_not_mapped() {
        /// A page of memory for the registers of a device.
        #[repr(C, align(4096))]
        struct Page([u32; 1024]);

        let _g = testutil::pages_install(1 << 20);
        testutil::kernel_maps_install();
        // The whole page says a period of 10 ns.
        let page: *const Page =
            std::boxed::Box::leak(std::boxed::Box::new(Page([10_000_000; 1024])));
        let page = page.expose_provenance() as u64;
        // Its registers are of 64 bits.
        for (off, mapped) in [
            (0, true),
            (1, false),
            (2, false),
            (4, false),
            (7, false),
            (8, true),
            (0x400, true),
            (0x404, false),
        ] {
            let mut hpet = hal::user::zeroed::<AcpiHpet>();
            hpet.base_address.address_space_id = u8::try_from(GAS_SYSTEM_MEMORY).expect("a space");
            hpet.base_address.address = page + off;
            let regs = registers(hal::user::bytes_of(core::slice::from_ref(&hpet)));
            let period = regs.map(|r| r.read_at::<u32>(HPET_CAPABILITIES + 4));
            assert_eq!(period, mapped.then_some(10_000_000), "{off:#x}");
        }
    }
}
/* </TESTS> */

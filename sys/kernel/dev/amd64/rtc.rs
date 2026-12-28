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
 * Copyright (c) 1993, 1994 Charles M. Hannum.
 * Copyright (c) 1990 The Regents of the University of California.
 * All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * William Jolitz and Don Ahn.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 *	@(#)clock.c	7.2 (Berkeley) 5/12/91
 */

/*
 * Mach Operating System
 * Copyright (c) 1991,1990,1989 Carnegie Mellon University
 * All Rights Reserved.
 *
 * Permission to use, copy, modify and distribute this software and its
 * documentation is hereby granted, provided that both the copyright
 * notice and this permission notice appear in all copies of the
 * software, derivative works or modified versions, and any portions
 * thereof, and that both notices appear in supporting documentation.
 *
 * CARNEGIE MELLON ALLOWS FREE USE OF THIS SOFTWARE IN ITS "AS IS"
 * CONDITION.  CARNEGIE MELLON DISCLAIMS ANY LIABILITY OF ANY KIND FOR
 * ANY DAMAGES WHATSOEVER RESULTING FROM THE USE OF THIS SOFTWARE.
 *
 * Carnegie Mellon requests users of this software to return to
 *
 *  Software Distribution Coordinator  or  Software.Distribution@CS.CMU.EDU
 *  School of Computer Science
 *  Carnegie Mellon University
 *  Pittsburgh PA 15213-3890
 *
 * any improvements or extensions that they make and grant Carnegie Mellon
 * the rights to redistribute these changes.
 */

/*
  Copyright 1988, 1989 by Intel Corporation, Santa Clara, California.

        All Rights Reserved

Permission to use, copy, modify, and distribute this software and
its documentation for any purpose and without fee is hereby
granted, provided that the above copyright notice appears in all
copies and that both the copyright notice and this permission notice
appear in supporting documentation, and that the name of Intel
not be used in advertising or publicity pertaining to distribution
of the software without specific, written prior permission.

INTEL DISCLAIMS ALL WARRANTIES WITH REGARD TO THIS SOFTWARE
INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS,
IN NO EVENT SHALL INTEL BE LIABLE FOR ANY SPECIAL, INDIRECT, OR
CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM
LOSS OF USE, DATA OR PROFITS, WHETHER IN ACTION OF CONTRACT,
NEGLIGENCE, OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION
WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
*/
/* </LICENSES> */

/* <CODE> */
//! The PC's battery clock on amd64: the mc146818, its date, its alarm and the bytes of memory beside
//! them.
//!
//! Upstream: sys/arch/amd64/isa/clock.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/isa/clock.rs@e8249449d905
//!
//! The chip has 128 bytes behind two ports: the number of a byte goes to the first and its value is
//! read or written at the second. The first ten are the date and the alarm, in BCD, the next four
//! its registers, and the rest is memory that the firmware keeps what it wants in, the century among
//! it (`nvramreg`). It is `kernel::time`'s chip ([`Todr`]) from [`rtcinit`] on, of quality 0.
//!
//! ## Deviations
//! - A chip that does not answer (an update that never ends, or seconds that never read the same
//!   twice) is an error, as one whose battery is dead is (OPENBSD_BUGS 1580).
//! - The two accesses to the ports are one step, whoever does them, and so is what one operation
//!   reads or writes: the date with its century, the date set, the alarm (OPENBSD_BUGS 1581).
//! - Its periodic interrupt, the statistics clock's beside the i8254's (`rtcintr`, `rtcdrain`,
//!   `rtcstart`, `rtcstop`, the rate of `setstatclockrate`), is N10.4.7's: the frozen file keeps it.
//! - [`rtcalarm_suspend`], [`rtcalarm_resume`] and [`rtcalarm_fired`] have no caller yet: the machine's
//!   suspend calls them, and no step of N10 brings it.
//! - `CLOCK_DEBUG` is not configured.
//!
//! ## Redesign
//! - The ports are a value inside a mutex of the clocks' level: nobody else's access comes between a
//!   byte's number and the byte.
//! - What is done with the chip is written over [`Bytes`], 128 bytes that are read and written: the
//!   ports are, and so is the host tests' chip.
//! - `rtc_todr` and its two function pointers are [`Rtc`], a [`Todr`].

use core::sync::atomic::{AtomicI32, Ordering};

use hal::cpu::intr::IPL_CLOCK;
use hal::dev::mmio::{Reg, RegBlock};
use hal::dev::pio::PortIo;
use hal::sync::mutex::Mutexed;
use sysdefs::base::errno::Errno;
use sysdefs::time::time_::Timeval;

use crate::base::prf::printf;
use crate::dev::amd64::nvramreg::NVRAM_CENTURY;
use crate::dev::clock_subr::{ClockYmdhms, clock_secs_to_ymdhms, clock_ymdhms_to_secs};
use crate::dev::ic::mc146818reg::{
    MC_AHOUR, MC_AMIN, MC_ASEC, MC_DOM, MC_DOW, MC_HOUR, MC_MIN, MC_MONTH, MC_REGB, MC_REGB_24HR,
    MC_REGB_AIE, MC_REGC, MC_REGC_AF, MC_REGD, MC_REGD_VRT, MC_SEC, MC_YEAR, McTodregs,
    mc146818_gettod, mc146818_puttod,
};
use crate::dev::pio::{self, Chip};
use crate::time::clock::delay;
use crate::time::{Todr, UTC_OFFSET, todr_attach};

/// The mc146818's two ports, `IO_RTC`.
struct Mc146818;

impl RegBlock for Mc146818 {
    const SIZE: usize = 2;
}

/// The number of the byte that the other port has.
const INDEX: Reg<Mc146818, u8> = Reg::new(0);
/// That byte.
const DATA: Reg<Mc146818, u8> = Reg::new(1);

/// The chip's bytes, by number.
trait Bytes {
    /// `mc146818_read(sc, reg)`.
    fn get(&self, reg: u32) -> u32;
    /// `mc146818_write(sc, reg, datum)`.
    fn put(&self, reg: u32, datum: u32);
}

impl Bytes for PortIo<Mc146818> {
    fn get(&self, reg: u32) -> u32 {
        self.write(INDEX, reg as u8);
        delay(1);
        self.read(DATA).into()
    }

    fn put(&self, reg: u32, datum: u32) {
        self.write(INDEX, reg as u8);
        delay(1);
        self.write(DATA, datum as u8);
        delay(1);
    }
}

/// The chip's ports, from the first use, and the turn of who uses them.
static CHIP: Mutexed<Option<PortIo<Mc146818>>> = Mutexed::new(IPL_CLOCK, None);

/// `rtc_update_century`: patchable to control century byte handling:
/// 1: always update
/// -1: never touch
/// 0: try to figure out itself
pub static RTC_UPDATE_CENTURY: AtomicI32 = AtomicI32::new(0);

/// `f` with the chip, which nobody else has meanwhile, at the clocks' level.
fn with_chip<R>(f: impl FnOnce(&PortIo<Mc146818>) -> R) -> R {
    let mut chip = CHIP.lock();
    f(chip.get_or_insert_with(|| pio::chip(Chip::Rtc)))
}

/// `mc146818_read(NULL, reg)`: the byte `reg` of the chip.
pub fn mc146818_read(reg: u32) -> u32 {
    with_chip(|c| c.get(reg))
}

/// `mc146818_write(NULL, reg, datum)`.
pub fn mc146818_write(reg: u32, datum: u32) {
    with_chip(|c| c.put(reg, datum));
}

/// `rtcget(regs)`: the registers of the date and the alarm. `EINVAL` when the battery has been out,
/// so that they are nothing, or when the chip does not answer.
fn rtcget(c: &impl Bytes) -> Result<McTodregs, Errno> {
    if c.get(MC_REGD) & MC_REGD_VRT == 0 {
        return Err(Errno::EINVAL);
    }
    mc146818_gettod(|reg| c.get(reg)).ok_or(Errno::EINVAL)
}

/// `rtcput(regs)`.
fn rtcput(c: &impl Bytes, regs: &McTodregs) {
    mc146818_puttod(regs, |reg| c.get(reg), |reg, datum| c.put(reg, datum));
}

/// `bcdtobin(n)`.
const fn bcdtobin(n: u32) -> u8 {
    ((n >> 4 & 0x0f) * 10 + (n & 0x0f)) as u8
}

/// `bintobcd(n)`, of a number below 100.
const fn bintobcd(n: u32) -> u32 {
    (n / 10) << 4 & 0xf0 | (n % 10)
}

/// `cmoscheck()`: whether the memory's layout is "standard"-like (ie, not PS/2-like).
fn cmoscheck(c: &impl Bytes) -> bool {
    let sum = (0x10..=0x2d).fold(0, |sum: u16, i| sum.wrapping_add(c.get(i) as u16));
    u32::from(sum) == (c.get(0x2e) << 8) + c.get(0x2f)
}

/// The century that the chip's memory has, in BCD: 0 when it has none, or is not to be touched.
fn century(c: &impl Bytes) -> u32 {
    if RTC_UPDATE_CENTURY.load(Ordering::Relaxed) >= 0 && cmoscheck(c) {
        c.get(NVRAM_CENTURY)
    } else {
        0
    }
}

/// `clock_expandyear(clockyear)`: a two-digit year as read from the clock chip in full width. `cmos`
/// is [`century`]'s and `update` the variable [`RTC_UPDATE_CENTURY`]. The second value is the century
/// that the chip's memory is to have instead.
fn clock_expandyear(clockyear: u8, cmos: u32, update: &AtomicI32) -> (u16, Option<u8>) {
    let clockcentury: u8 = if clockyear < 70 { 20 } else { 19 };
    let year = u16::from(clockyear) + 100 * u16::from(clockcentury);
    if cmos == 0 {
        return (year, None);
    }
    let cmoscentury = bcdtobin(cmos);
    let updates = update.load(Ordering::Relaxed);
    if cmoscentury == clockcentury {
        if cmoscentury == 19 && updates == 0 {
            update.store(1, Ordering::Relaxed); // will update later in resettodr()
        }
        return (year, None);
    }
    // XXX note: saying "century is 20" might confuse the naive.
    printf(format_args!(
        "WARNING: NVRAM century is {cmoscentury} but RTC year is {year}\n"
    ));
    // Kludge to roll over century.
    if updates > 0 || (cmoscentury == 19 && clockcentury == 20 && year == 2000) {
        printf(format_args!(
            "WARNING: Setting NVRAM century to {clockcentury}\n"
        ));
        return (year, Some(clockcentury));
    }
    (year, None)
}

/// The seconds since 1970 of the date in `regs`, whose century is `cmos`'s, and the century to write,
/// as [`clock_expandyear`] says.
fn decode(regs: &McTodregs, cmos: u32, update: &AtomicI32) -> (i64, Option<u8>) {
    let of = |reg: u32| bcdtobin(regs[reg as usize]);
    let (dt_year, fix) = clock_expandyear(of(MC_YEAR), cmos, update);
    let dt = ClockYmdhms {
        dt_sec: of(MC_SEC),
        dt_min: of(MC_MIN),
        dt_hour: of(MC_HOUR),
        dt_day: of(MC_DOM),
        dt_mon: of(MC_MONTH),
        dt_year,
        dt_wday: 0,
    };
    (clock_ymdhms_to_secs(&dt), fix)
}

/// `rtcsettime`'s writes: the date `secs` after 1970, over what the chip has, so that the alarm
/// stays, and its century when `update` is above 0.
fn set_date(c: &impl Bytes, secs: i64, update: i32) {
    let mut regs = rtcget(c).unwrap_or_default();
    let dt = clock_secs_to_ymdhms(secs);
    for (reg, n) in [
        (MC_SEC, dt.dt_sec),
        (MC_MIN, dt.dt_min),
        (MC_HOUR, dt.dt_hour),
        (MC_DOM, dt.dt_day),
        (MC_MONTH, dt.dt_mon),
        (MC_YEAR, (dt.dt_year % 100) as u8),
    ] {
        regs[reg as usize] = bintobcd(n.into());
    }
    regs[MC_DOW as usize] = u32::from(dt.dt_wday) + 1;
    rtcput(c, &regs);
    if update > 0 {
        c.put(NVRAM_CENTURY, bintobcd(u32::from(dt.dt_year) / 100));
    }
}

/// `rtcalarm_suspend`'s writes: the alarm at the hour that is `secs` after 1970, and the chip to
/// interrupt then.
fn set_alarm(c: &impl Bytes, secs: i64) -> Result<(), Errno> {
    let mut regs = rtcget(c)?;
    let dt = clock_secs_to_ymdhms(secs);
    for (reg, n) in [
        (MC_ASEC, dt.dt_sec),
        (MC_AMIN, dt.dt_min),
        (MC_AHOUR, dt.dt_hour),
    ] {
        regs[reg as usize] = bintobcd(n.into());
    }
    rtcput(c, &regs);
    // An alarm that went off before: a reading of register C ends it.
    while c.get(MC_REGC) & MC_REGC_AF != 0 {}
    c.put(MC_REGB, MC_REGB_24HR | MC_REGB_AIE);
    Ok(())
}

/// The time that the chip has, in its own time zone.
pub fn now() -> Result<i64, Errno> {
    let (regs, cmos) = with_chip(|c| rtcget(c).map(|regs| (regs, century(c))))?;
    let (secs, fix) = decode(&regs, cmos, &RTC_UPDATE_CENTURY);
    if let Some(century) = fix {
        mc146818_write(NVRAM_CENTURY, bintobcd(century.into()));
    }
    Ok(secs)
}

/// The time zone that the chip's date is in, in seconds (`utc_offset`).
fn utc_offset() -> i64 {
    UTC_OFFSET.load(Ordering::Relaxed).into()
}

/// `rtc_todr`: the mc146818 as the time-of-day clock.
struct Rtc;

impl Todr for Rtc {
    fn quality(&self) -> i32 {
        0
    }

    /// `rtcgettime`.
    fn gettime(&self) -> Result<Timeval, Errno> {
        Ok(Timeval {
            tv_sec: now()? - utc_offset(),
            tv_usec: 0,
        })
    }

    /// `rtcsettime`.
    fn settime(&self, tv: &Timeval) -> Result<(), Errno> {
        let secs = tv.tv_sec.saturating_add(utc_offset());
        let update = RTC_UPDATE_CENTURY.load(Ordering::Relaxed);
        with_chip(|c| set_date(c, secs, update));
        Ok(())
    }
}

/// `rtcinit()`: the mc146818 is a time-of-day clock. `cpu_startup` calls it.
pub fn rtcinit() {
    todr_attach(&Rtc);
}

/// `rtcalarm_suspend(delta)`: the alarm, `delta` from now, to wake the machine. Its seconds count
/// alone: the chip has nothing less.
pub fn rtcalarm_suspend(delta: &Timeval) -> Result<(), Errno> {
    let secs = now()?.saturating_add(delta.tv_sec);
    with_chip(|c| set_alarm(c, secs))
}

/// `rtcalarm_resume()`.
pub fn rtcalarm_resume() {
    mc146818_write(MC_REGB, MC_REGB_24HR);
}

/// `rtcalarm_fired()`: whether the alarm went off.
pub fn rtcalarm_fired() -> bool {
    with_chip(|c| c.get(MC_REGB) & MC_REGB_AIE != 0 && c.get(MC_REGC) & MC_REGC_AF != 0)
}

/// The host tests' chip, for this file and nvram(4)'s.
#[cfg(test)]
pub(super) mod testrtc {
    use core::cell::{Cell, RefCell};

    use super::Bytes;
    use crate::dev::ic::mc146818reg::{
        MC_REGA, MC_REGA_UIP, MC_REGB, MC_REGB_SET, MC_REGC, MC_REGD, MC_REGD_VRT,
    };

    /// 128 bytes, whose register A says an update runs `busy` times, and whose date stands still while
    /// register B says it is being set.
    pub struct FakeRtc {
        /// The bytes.
        pub bytes: RefCell<[u8; 128]>,
        /// How many readings of register A find an update.
        pub busy: Cell<u32>,
        /// The dates written while the chip was not told that it was being set.
        pub torn: Cell<u32>,
    }

    impl FakeRtc {
        /// A chip whose battery is good, at `date`: year, month, day, hour, minute and second, in BCD.
        pub fn at(date: [u8; 6]) -> Self {
            let mut b = [0; 128];
            for (reg, v) in [9, 8, 7, 4, 2, 0].into_iter().zip(date) {
                b[reg] = v;
            }
            b[MC_REGD as usize] = MC_REGD_VRT as u8;
            Self {
                bytes: RefCell::new(b),
                busy: Cell::new(0),
                torn: Cell::new(0),
            }
        }

        /// The firmware's checksum of the memory put right.
        pub fn checked(self) -> Self {
            {
                let mut b = self.bytes.borrow_mut();
                let sum: u16 = b[0x10..=0x2d].iter().map(|&v| u16::from(v)).sum();
                [b[0x2e], b[0x2f]] = sum.to_be_bytes();
            }
            self
        }
    }

    impl Bytes for FakeRtc {
        fn get(&self, reg: u32) -> u32 {
            let mut b = self.bytes.borrow_mut();
            let v = u32::from(b[reg as usize]);
            match reg {
                MC_REGA if self.busy.get() > 0 => {
                    self.busy.set(self.busy.get() - 1);
                    v | MC_REGA_UIP
                }
                // It forgets what it says.
                MC_REGC => {
                    b[reg as usize] = 0;
                    v
                }
                _ => v,
            }
        }

        fn put(&self, reg: u32, datum: u32) {
            let mut b = self.bytes.borrow_mut();
            if reg < MC_REGA && u32::from(b[MC_REGB as usize]) & MC_REGB_SET == 0 {
                self.torn.set(self.torn.get() + 1);
            }
            b[reg as usize] = datum as u8;
        }
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::testrtc::FakeRtc;
    use super::*;
    use crate::dev::ic::mc146818reg::{MC_REGB_PIE, MC_REGC_PF};
    use crate::testutil;
    use hal::dev::pio::{poke, port_test_reset, written};

    /// 2026-12-28 03:04:05 UTC.
    const NOW: i64 = 1_798_427_045;
    /// The same in the chip.
    const NOW_BCD: [u8; 6] = [0x26, 0x12, 0x28, 0x03, 0x04, 0x05];

    #[test]
    fn bcd_conversions() {
        for (bcd, bin) in [
            (0x00, 0),
            (0x09, 9),
            (0x10, 10),
            (0x26, 26),
            (0x59, 59),
            (0x99, 99),
        ] {
            assert_eq!(bcdtobin(bcd), bin);
            assert_eq!(bintobcd(bin.into()), bcd);
        }
        for n in 0..100 {
            assert_eq!(u32::from(bcdtobin(bintobcd(n))), n);
        }
        // A byte that is no BCD is a number too, as in the C.
        assert_eq!(bcdtobin(0xff), 165);
    }

    /// The date of `chip`, in seconds, with the century's byte not asked.
    fn read(chip: &FakeRtc) -> Result<i64, Errno> {
        rtcget(chip).map(|regs| decode(&regs, 0, &AtomicI32::new(0)).0)
    }

    #[test]
    fn the_date_is_read() {
        for (date, secs) in [
            (NOW_BCD, NOW),
            // The leap day, the last second of a year and the first of the next, and the pivot.
            ([0x24, 0x02, 0x29, 0x12, 0x00, 0x00], 1_709_208_000),
            ([0x25, 0x12, 0x31, 0x23, 0x59, 0x59], 1_767_225_599),
            ([0x26, 0x01, 0x01, 0x00, 0x00, 0x00], 1_767_225_600),
            ([0x00, 0x03, 0x01, 0x00, 0x00, 0x00], 951_868_800),
            ([0x70, 0x01, 0x01, 0x00, 0x00, 0x00], 0),
            ([0x99, 0x12, 0x31, 0x23, 0x59, 0x59], 946_684_799),
            ([0x69, 0x12, 0x31, 0x23, 0x59, 0x59], 3_155_759_999),
        ] {
            assert_eq!(read(&FakeRtc::at(date)), Ok(secs), "{date:x?}");
        }
    }

    #[test]
    fn a_date_is_read_after_the_update_that_runs() {
        let chip = FakeRtc::at(NOW_BCD);
        chip.busy.set(300);
        assert_eq!(read(&chip), Ok(NOW));
        assert_eq!(chip.busy.get(), 0);
    }

    #[test]
    fn a_chip_without_a_battery_or_without_an_answer_has_no_date() {
        let chip = FakeRtc::at(NOW_BCD);
        chip.bytes.borrow_mut()[MC_REGD as usize] = 0;
        assert_eq!(read(&chip), Err(Errno::EINVAL));
        // No chip: every byte is 0xff, an update that never ends among them.
        let chip = FakeRtc::at(NOW_BCD);
        *chip.bytes.borrow_mut() = [0xff; 128];
        assert_eq!(read(&chip), Err(Errno::EINVAL));
        assert_eq!(set_alarm(&chip, NOW), Err(Errno::EINVAL));
    }

    #[test]
    fn a_date_that_is_none_is_read_to_a_number() {
        for date in [[0xff; 6], [0; 6], [0x26, 0x13, 0x32, 0x25, 0x61, 0x61]] {
            let regs = rtcget(&FakeRtc::at(date));
            let _ = regs.map(|r| decode(&r, 0xff, &AtomicI32::new(0)));
        }
    }

    #[test]
    fn the_century_is_the_memorys_when_that_is_checked() {
        let chip = FakeRtc::at(NOW_BCD);
        chip.bytes.borrow_mut()[0x10..0x20].fill(0x40);
        chip.bytes.borrow_mut()[NVRAM_CENTURY as usize] = 0x20;
        assert!(!cmoscheck(&chip));
        assert_eq!(century(&chip), 0);
        let chip = chip.checked();
        assert!(cmoscheck(&chip));
        assert_eq!(century(&chip), 0x20);
    }

    #[test]
    fn a_two_digit_year_gets_its_century() {
        testutil::install();
        // The year, the memory's century and `rtc_update_century`: the year whole, the century to
        // write, and the variable after it.
        for (clockyear, cmos, update, year, fix, after) in [
            (26, 0, 0, 2026, None, 0),
            (69, 0, 0, 2069, None, 0),
            (70, 0, 0, 1970, None, 0),
            (26, 0x20, 0, 2026, None, 0),
            (99, 0x19, 0, 1999, None, 1),
            (99, 0x19, 1, 1999, None, 1),
            // The turn of the century, and any other difference: a warning alone.
            (0, 0x19, 0, 2000, Some(20), 0),
            (1, 0x19, 0, 2001, None, 0),
            (1, 0x19, 1, 2001, Some(20), 1),
            (99, 0x20, 0, 1999, None, 0),
            (99, 0x20, 1, 1999, Some(19), 1),
        ] {
            let v = AtomicI32::new(update);
            let got = clock_expandyear(clockyear, cmos, &v);
            assert_eq!(got, (year, fix), "{clockyear} {cmos:x} {update}");
            assert_eq!(v.load(Ordering::Relaxed), after, "{clockyear} {cmos:x}");
        }
    }

    #[test]
    fn the_date_is_set_and_the_alarm_stays() {
        let chip = FakeRtc::at([0x99, 0x01, 0x01, 0, 0, 0]);
        {
            let mut b = chip.bytes.borrow_mut();
            [b[1], b[3], b[5]] = [0x11, 0x22, 0x13];
            b[MC_REGB as usize] = (MC_REGB_24HR | MC_REGB_PIE) as u8;
            b[NVRAM_CENTURY as usize] = 0x19;
        }
        set_date(&chip, NOW, 0);
        assert_eq!(read(&chip), Ok(NOW));
        {
            let b = chip.bytes.borrow();
            // Monday is the second day of the chip's week.
            assert_eq!(
                b[..10],
                [0x05, 0x11, 0x04, 0x22, 0x03, 0x13, 2, 0x28, 0x12, 0x26]
            );
            assert_eq!(
                u32::from(b[MC_REGB as usize]),
                MC_REGB_24HR | MC_REGB_PIE,
                "the updates go on"
            );
            assert_eq!(b[NVRAM_CENTURY as usize], 0x19);
        }
        assert_eq!(chip.torn.get(), 0);
        set_date(&chip, NOW, 1);
        assert_eq!(chip.bytes.borrow()[NVRAM_CENTURY as usize], 0x20);
        // A chip whose battery was out takes a date, and no alarm that was noise.
        chip.bytes.borrow_mut()[MC_REGD as usize] = 0;
        set_date(&chip, 0, 0);
        assert_eq!(chip.bytes.borrow()[..10], [0, 0, 0, 0, 0, 0, 5, 1, 1, 0x70]);
    }

    #[test]
    fn every_second_of_a_day_is_the_one_that_was_set() {
        let chip = FakeRtc::at(NOW_BCD);
        for secs in (0..86_400).step_by(37).map(|s| 951_782_400 + s) {
            set_date(&chip, secs, 0);
            assert_eq!(read(&chip), Ok(secs));
        }
    }

    #[test]
    fn the_alarm_is_set_and_the_one_before_is_forgotten() {
        let chip = FakeRtc::at(NOW_BCD);
        chip.bytes.borrow_mut()[MC_REGC as usize] = (MC_REGC_AF | MC_REGC_PF) as u8;
        // Past midnight.
        assert_eq!(set_alarm(&chip, NOW + 86_400 - 3 * 3600), Ok(()));
        let b = chip.bytes.borrow();
        assert_eq!([b[1], b[3], b[5]], [0x05, 0x04, 0x00]);
        assert_eq!(
            [b[0], b[2], b[4]],
            [0x05, 0x04, 0x03],
            "the hour is as it was"
        );
        assert_eq!(b[MC_REGC as usize], 0);
        assert_eq!(u32::from(b[MC_REGB as usize]), MC_REGB_24HR | MC_REGB_AIE);
    }

    #[test]
    fn a_byte_goes_through_the_two_ports() {
        testutil::install();
        let _g = testutil::memory();
        port_test_reset();
        poke(0x71, 0x5a);
        let io: PortIo<Mc146818> = pio::chip(Chip::Rtc);
        assert_eq!(io.get(0x32), 0x5a);
        assert_eq!(written(), [(0x70, 0x32)]);
        port_test_reset();
        io.put(0x0b, 0x82);
        assert_eq!(written(), [(0x70, 0x0b), (0x71, 0x82)]);
        port_test_reset();
    }
}
/* </TESTS> */

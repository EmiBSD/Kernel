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
 * Copyright (c) 1996 Carnegie-Mellon University.
 * All rights reserved.
 *
 * Author: Chris G. Demetriou
 *
 * Permission to use, copy, modify and distribute this software and
 * its documentation is hereby granted, provided that both the copyright
 * notice and this permission notice appear in all copies of the
 * software, derivative works or modified versions, and any portions
 * thereof, and that both notices appear in supporting documentation.
 *
 * CARNEGIE MELLON ALLOWS FREE USE OF THIS SOFTWARE IN ITS "AS IS"
 * CONDITION.  CARNEGIE MELLON DISCLAIMS ANY LIABILITY OF ANY KIND
 * FOR ANY DAMAGES WHATSOEVER RESULTING FROM THE USE OF THIS SOFTWARE.
 *
 * Carnegie Mellon requests users of this software to return to
 *
 *  Software Distribution Coordinator  or  Software.Distribution@CS.CMU.EDU
 *  School of Computer Science
 *  Carnegie Mellon University
 *  Pittsburgh PA 15213-3890
 *
 * any improvements or extensions that they make and grant Carnegie the
 * rights to redistribute these changes.
 */
/* </LICENSES> */

/* <CODE> */
//! pcppi(4), the PC speaker: a square wave from the third counter of the i8254, let through to the
//! speaker by two bits of port B of what was the i8255.
//!
//! Upstream: sys/dev/isa/pcppi.c @ 3ce1f3f79392
//! Upstream: sys/dev/isa/pcppivar.h @ 3ce1f3f79392
//! LZ: sys/dev/isa/pcppi.rs@e8249449d905
//! LZ: sys/dev/isa/pcppivar.rs@e8249449d905
//!
//! [`Pcppi::bell`] sounds one tone at a time: another one takes its place. It is the bell of the
//! keyboards that have none (pckbd's and hidkbd's hooks) and what spkr(4), its child, plays with.
//!
//! ## Deviations
//! - A bell that is waited for by polling (ddb's, or the console's) leaves alone who sleeps for the
//!   tone it cuts short, and that tone's timeout, which ends the sleep when it would have; and it is
//!   not heard at all when a processor that ddb stopped has the speaker.
//!
//! ## Redesign
//! - `struct pcppi_softc` less its device is a counted [`Pcppi`] (`pcppi_tag_t`), which the bell's
//!   hooks, the timeout and spkr(4) hold.
//! - `sc_bellactive`, `sc_bellpitch` and `sc_slp` are behind one mutex at `IPL_TTY`, the C's
//!   `spltty()`, slept on for the end of a tone. `sc_timeout` is the timeout's own state.
//! - `PCPPI_BELL_SLEEP` and `PCPPI_BELL_POLL` are an [`Until`]: how the end is waited for.

use core::ptr;

use hal::cpu::intr::{IPL_HIGH, IPL_TTY, splraise};
use hal::dev::mmio::Untyped;
use hal::dev::regs::BusRegs;
use hal::mem::malloc::{M_WAITOK, MArc, MBox};
use hal::mem::pool::AnyArc;
use hal::sync::mutex::{Mutexed, MutexedGuard};
use hal::sync::once::OnceStatic;
use hal::sync::sleep::{INFSLP, PCATCH, wakeup};
use sysdefs::base::errno::Errno;
use sysdefs::base::param::PZERO;

use crate::assert::kpanic;
use crate::base::prf::printf;
use crate::dev::autoconf::config_found_sm;
use crate::dev::device::{
    Aux, Bus, DV_DULL, DevRef, Devclass, Driver, Ident, M_DEVBUF, Match, UnitTable,
};
use crate::dev::hid::hidkbd::hidkbd_hookup_bell;
use crate::dev::ic::i8253reg::{
    TIMER_16BIT, TIMER_CNTR2, TIMER_FREQ, TIMER_MODE, TIMER_SEL2, TIMER_SQWAVE, timer_div,
};
use crate::dev::isa::isa::{Isa, IsaArgs, IsaRes};
use crate::dev::isa::isareg::{IO_PPI, IO_TIMER1};
use crate::dev::isa::pcppireg::PIT_SPKR;
use crate::dev::pckbc::pckbd::pckbd_hookup_bell;
use crate::dev::pio;
use crate::time::clock::delay;
use crate::time::timeout::{KCLOCK_NONE, Timeout};

/// `PCPPIPRI`.
const PCPPIPRI: i32 = PZERO - 1;
/// The i8254's ports.
const TIMER_NPORTS: usize = 4;

/// How whoever rings waits for the end of the tone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Until {
    /// It does not.
    Rung,
    /// `PCPPI_BELL_SLEEP`: synchronous; sleep for complete.
    Asleep,
    /// `PCPPI_BELL_POLL`: synchronous; poll for complete.
    Polled,
}

/// The tone that sounds.
struct Bell {
    /// `sc_bellactive`.
    active: bool,
    /// `sc_bellpitch`.
    pitch: i32,
    /// `sc_slp`: somebody sleeps for its end.
    slp: bool,
}

/// `struct pcppi_softc`: the speaker.
pub struct Pcppi {
    /// `sc_pit1_ioh`.
    timer: BusRegs<Untyped>,
    /// `sc_ppi_ioh`.
    ppi: BusRegs<Untyped>,
    /// The tone that sounds.
    bell: Mutexed<Bell>,
    /// `sc_bell_timeout`.
    timeout: OnceStatic<MBox<Timeout>>,
}

/// `pcppi_ca` with `pcppi_cd`: pcppi(4) at isa(4).
pub struct PcppiIsa;

/// The softc: the speaker, once attached.
pub struct PcppiSoftc(OnceStatic<MArc<Pcppi>>);

/// `struct pcppi_attach_args`.
pub struct PcppiAttachArgs {
    /// `pa_cookie`.
    pub cookie: MArc<Pcppi>,
}

/// pcppi, as its child's bus.
pub struct PcppiBus;

impl Bus for PcppiBus {
    type Args = PcppiAttachArgs;
    const MISS: &'static str = "not at pcppi";
}

/// `pcppi_cd.cd_devs`.
pub static PCPPI_UNITS: UnitTable = UnitTable::new();

/// The i8254's ports and port B; `None` when somebody has them.
fn map() -> Option<(BusRegs<Untyped>, BusRegs<Untyped>)> {
    let timer = pio::map(IO_TIMER1.into(), TIMER_NPORTS).ok()?;
    match pio::map(IO_PPI.into(), 1) {
        Ok(ppi) => Some((BusRegs::Port(timer), BusRegs::Port(ppi))),
        Err(_) => {
            pio::unmap(timer);
            None
        }
    }
}

/// Gives back what [`map`] had.
fn unmap(regs: (BusRegs<Untyped>, BusRegs<Untyped>)) {
    for r in [regs.0, regs.1] {
        if let BusRegs::Port(io) = r {
            pio::unmap(io);
        }
    }
}

/// `pcppi_match`: whether a speaker can be driven, for a row that asks for `asked`.
fn pcppi_match(asked: &IsaRes) -> bool {
    // If values are hardwired to something that they can't be, punt.
    if asked.iobase.is_some_and(|p| p != i32::from(IO_PPI))
        || asked.maddr.is_some()
        || asked.msize != 0
        || asked.irq.is_some()
        || asked.drq[0].is_some()
    {
        return false;
    }
    let Some(regs) = map() else {
        return false;
    };

    // Check for existence of PPI.  Realistically, this is either going to be here or nothing is
    // going to be here.
    //
    // We don't want to have any chance of changing speaker output, but many "combo chip" mock-PPI's
    // don't seem to support the top bit of Port B as a settable bit.  The bottom bit has to be
    // settable, since the speaker driver hardware still uses it.
    let ppi = &regs.1;
    let v = ppi.read_at::<u8>(0);
    let takes = |to: u8| {
        ppi.write_at(0, to);
        (ppi.read_at::<u8>(0) ^ to) & 0x01 == 0
    };
    let (changed, back) = (takes(v ^ 0x01), takes(v));

    // We assume that the programmable interval timer is there.
    unmap(regs);
    changed && back
}

impl Driver for PcppiIsa {
    const NAME: &'static [u8] = b"pcppi";
    const CLASS: Devclass = DV_DULL;
    type Bus = Isa;
    type Softc = PcppiSoftc;

    fn units() -> &'static UnitTable {
        &PCPPI_UNITS
    }

    fn softc(_id: &Ident<'_>) -> PcppiSoftc {
        PcppiSoftc(OnceStatic::new())
    }

    fn probe(_parent: Option<&DevRef>, _m: &Match, ia: &IsaArgs) -> i32 {
        if !pcppi_match(ia.res()) {
            return 0;
        }
        ia.claim(IsaRes {
            iobase: Some(IO_PPI.into()),
            iosize: Some(1),
            msize: 0,
            ..*ia.res()
        });
        1
    }

    /// `pcppi_attach`.
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &PcppiSoftc, _ia: &IsaArgs) {
        let Some(regs) = map() else {
            kpanic(format_args!("pcppi_attach: couldn't map"));
        };
        let Some(bell) = Pcppi::new(regs) else {
            kpanic(format_args!("pcppi_attach: no memory"));
        };
        printf(format_args!("\n"));
        let _ = sc.0.set(bell.clone());

        // Provide a beeper for the keyboard, if there isn't one already.
        pckbd_hookup_bell(pcppi_kbd_bell, MArc::erase(bell.clone()));
        hidkbd_hookup_bell(pcppi_kbd_bell, MArc::erase(bell.clone()));

        let pa = PcppiAttachArgs { cookie: bell };
        while config_found_sm(dev, &Aux::Typed(&pa), None, None).is_some() {}
    }
}

impl Pcppi {
    /// The speaker behind the i8254's ports and port B, silent. `None` without memory.
    fn new((timer, ppi): (BusRegs<Untyped>, BusRegs<Untyped>)) -> Option<MArc<Self>> {
        let sc = MArc::new(
            M_DEVBUF,
            M_WAITOK,
            Self {
                timer,
                ppi,
                bell: Mutexed::new(
                    IPL_TTY,
                    Bell {
                        active: false,
                        pitch: 0,
                        slp: false,
                    },
                ),
                timeout: OnceStatic::new(),
            },
        )?;
        let to = MBox::new(M_DEVBUF, M_WAITOK, Timeout::unset())?;
        to.set_shared(pcppi_bell_stop, MArc::erase(sc.clone()), KCLOCK_NONE, 0);
        let _ = sc.timeout.set(to);
        Some(sc)
    }

    /// What who sleeps for the end of a tone sleeps on.
    fn chan(&self) -> *const Mutexed<Bell> {
        ptr::from_ref(&self.bell)
    }

    /// The tone that sounds. For who polls, `None` after a millisecond if its holder does not let go:
    /// ddb stopped it.
    fn tone(&self, until: Until) -> Option<MutexedGuard<'_, Bell>> {
        if until != Until::Polled {
            return Some(self.bell.lock());
        }
        for _ in 0..100 {
            if let Some(b) = self.bell.lock_if_free() {
                return Some(b);
            }
            delay(10);
        }
        None
    }

    /// `pcppi_bell_stop`: disable bell.
    fn stop(&self, b: &mut Bell) {
        let v = self.ppi.read_at::<u8>(0);
        self.ppi.write_at(0, v & !PIT_SPKR);
        b.active = false;
    }

    /// The i8254's third counter gives a square wave of `pitch` hertz, and the speaker is enabled.
    fn start(&self, pitch: i32) {
        // A low pitch loses the high bits of its count, as an `outb` of them would.
        let [lsb, msb, ..] = timer_div(pitch).to_le_bytes();
        {
            let _s = splraise(IPL_HIGH);
            let mode = TIMER_SEL2 | TIMER_16BIT | TIMER_SQWAVE;
            self.timer.write_at(usize::from(TIMER_MODE), mode);
            self.timer.write_at(usize::from(TIMER_CNTR2), lsb);
            self.timer.write_at(usize::from(TIMER_CNTR2), msb);
        }
        let v = self.ppi.read_at::<u8>(0);
        self.ppi.write_at(0, v | PIT_SPKR);
    }

    /// `pcppi_bell`: a tone of `pitch` hertz for `period_ms` milliseconds in the place of the one that
    /// sounds; either 0 is silence.
    pub fn bell(&self, pitch: i32, period_ms: i32, until: Until) {
        let pitch = pitch.clamp(0, i32::MAX - TIMER_FREQ);
        let period = period_ms.clamp(0, i32::MAX / 1000).unsigned_abs();
        let Some(mut b) = self.tone(until) else {
            return;
        };
        if b.active && until != Until::Polled {
            if let Some(t) = self.timeout.get() {
                let _ = t.del();
            }
            if b.slp {
                wakeup(self.chan());
            }
        }
        if pitch == 0 || period == 0 {
            self.stop(&mut b);
            b.pitch = 0;
            return;
        }
        if !b.active || b.pitch != pitch {
            self.start(pitch);
        }
        b.pitch = pitch;
        b.active = true;

        if until == Until::Polled {
            drop(b);
            let _s = splraise(IPL_TTY);
            delay(period * 1000);
            if let Some(mut b) = self.tone(until) {
                self.stop(&mut b);
            }
            return;
        }
        if let Some(t) = self.timeout.get() {
            let _ = t.as_pin().add_msec(u64::from(period));
        }
        if until == Until::Asleep {
            b.slp = true;
            let _: Result<(), Errno> = b.sleep_nsec(self.chan(), PCPPIPRI | PCATCH, "bell", INFSLP);
            b.slp = false;
        }
    }
}

/// `pcppi_bell_stop`, as the timeout's function: the tone ends, and who sleeps for it is woken.
fn pcppi_bell_stop(arg: &AnyArc) {
    if let Some(sc) = arg.downcast_ref::<Pcppi>() {
        let mut b = sc.bell.lock();
        sc.stop(&mut b);
        if b.slp {
            wakeup(sc.chan());
        }
    }
}

/// `pcppi_kbd_bell`, the keyboards' bell. NB: volume ignored.
fn pcppi_kbd_bell(arg: &AnyArc, pitch: u32, period: u32, volume: u32, poll: i32) {
    if let Some(sc) = arg.downcast_ref::<Pcppi>() {
        let until = if poll != 0 {
            Until::Polled
        } else {
            Until::Rung
        };
        let pitch = if volume != 0 { pitch } else { 0 };
        // More than an `int` has is no pitch and no time.
        let int = |v: u32| i32::try_from(v).unwrap_or(0);
        sc.bell(int(pitch), int(period), until);
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    // The speaker over a timer and a port B that remember, and the attach over a machine whose root
    // is an isa(4) of the test's.

    use core::cell::RefCell;
    use std::boxed::Box;
    use std::rc::Rc;
    use std::sync::MutexGuard;
    use std::vec::Vec;
    use std::{assert_eq, vec};

    use hal::dev::pio::{TestDevice, port_test_device, port_test_reset};

    use super::*;
    use crate::dev::pio::pio_test_reset;
    use crate::testutil;

    /// The i8254 and port B.
    #[derive(Default)]
    pub(crate) struct Chips {
        /// Port B.
        pub(crate) ppi: u8,
        /// What bit 0 of it does: `Some(v)` when it is stuck.
        stuck: Option<u8>,
        /// The writes to the timer: port and byte.
        pub(crate) timer: Vec<(u16, u8)>,
        /// The frequency divisor at each start and stop of the speaker, 0 for a stop.
        pub(crate) heard: Vec<u16>,
    }

    impl TestDevice for Chips {
        fn read(&mut self, port: u16) -> u8 {
            assert_eq!(port, IO_PPI);
            self.ppi
        }
        fn write(&mut self, port: u16, v: u8) {
            if port != IO_PPI {
                self.timer.push((port - IO_TIMER1, v));
                return;
            }
            let was = self.ppi & PIT_SPKR == PIT_SPKR;
            self.ppi = match self.stuck {
                Some(bit) => v & !1 | bit,
                None => v,
            };
            let on = self.ppi & PIT_SPKR == PIT_SPKR;
            if on {
                let n = self.timer.len();
                assert_eq!(
                    self.timer[n - 3],
                    (TIMER_MODE, 0xb6),
                    "counter 2, square wave"
                );
                let (lsb, msb) = (self.timer[n - 2], self.timer[n - 1]);
                assert_eq!((lsb.0, msb.0), (TIMER_CNTR2, TIMER_CNTR2));
                self.heard.push(u16::from_le_bytes([lsb.1, msb.1]));
            } else if was {
                self.heard.push(0);
            }
        }
    }

    /// The speaker's chips, and the locks of the wheel and the memory.
    pub(crate) struct Speaker {
        pub(crate) chips: Rc<RefCell<Chips>>,
        made: RefCell<Vec<MArc<Pcppi>>>,
        _mem: MutexGuard<'static, ()>,
        _wheel: MutexGuard<'static, ()>,
    }

    impl Speaker {
        pub(crate) fn new() -> Self {
            let wheel = crate::time::timeout::tests::LOCK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            testutil::install();
            let mem = testutil::pages_install(4 << 20);
            pio_test_reset();
            port_test_reset();
            let chips = Rc::new(RefCell::new(Chips::default()));
            port_test_device(IO_TIMER1..IO_TIMER1 + 4, chips.clone());
            port_test_device(IO_PPI..IO_PPI + 1, chips.clone());
            Self {
                chips,
                made: RefCell::default(),
                _mem: mem,
                _wheel: wheel,
            }
        }

        /// The driver's side.
        pub(crate) fn pcppi(&self) -> MArc<Pcppi> {
            let sc = Pcppi::new(map().expect("the ports")).expect("memory");
            self.made.borrow_mut().push(sc.clone());
            sc
        }

        /// The divisors since the last question.
        pub(crate) fn heard(&self) -> Vec<u16> {
            core::mem::take(&mut self.chips.borrow_mut().heard)
        }
    }

    impl Drop for Speaker {
        fn drop(&mut self) {
            testutil::on_sleep(None);
            testutil::set_cold(true);
            for sc in self.made.borrow().iter() {
                if let Some(t) = sc.timeout.get() {
                    let _ = t.del();
                    t.clear();
                }
            }
            port_test_reset();
        }
    }

    fn pending(sc: &Pcppi) -> bool {
        sc.timeout.get().is_some_and(|t| t.pending())
    }

    /// The divisor of `hz`.
    pub(crate) fn div(hz: i32) -> u16 {
        timer_div(hz) as u16
    }

    #[test]
    fn a_speaker_is_a_bit_that_can_be_changed() {
        let s = Speaker::new();
        let any = IsaRes {
            iobase: None,
            iosize: None,
            maddr: None,
            msize: 0,
            irq: None,
            irq2: None,
            drq: [None; 2],
        };
        for ppi in [0, 0x31] {
            s.chips.borrow_mut().ppi = ppi;
            assert!(pcppi_match(&any));
            assert_eq!(s.chips.borrow().ppi, ppi, "as it was");
        }
        for bit in [0, 1] {
            s.chips.borrow_mut().stuck = Some(bit);
            assert!(!pcppi_match(&any), "stuck at {bit}");
        }
        s.chips.borrow_mut().stuck = None;
        assert!(pcppi_match(&IsaRes {
            iobase: Some(0x61),
            ..any
        }));
        for bad in [
            IsaRes {
                iobase: Some(0x62),
                ..any
            },
            IsaRes {
                irq: Some(1),
                ..any
            },
            IsaRes { msize: 1, ..any },
        ] {
            assert!(!pcppi_match(&bad));
        }
        // Somebody has the ports.
        let held = map().expect("free again after each probe");
        assert!(!pcppi_match(&any));
        unmap(held);
        let _ = map().expect("and after one that failed");
    }

    #[test]
    fn a_tone_ends_at_its_timeout_and_another_takes_its_place() {
        let s = Speaker::new();
        let sc = s.pcppi();
        sc.bell(440, 100, Until::Rung);
        assert_eq!(s.heard(), [div(440)]);
        assert!(pending(&sc));
        // The same pitch goes on; another starts again.
        sc.bell(440, 100, Until::Rung);
        assert_eq!(s.heard(), []);
        sc.bell(880, 100, Until::Rung);
        assert_eq!(s.heard(), [div(880)]);
        pcppi_bell_stop(&MArc::erase(sc.clone()));
        assert_eq!(s.heard(), [0]);
        assert_eq!(s.chips.borrow().ppi & PIT_SPKR, 0);

        // Silence stops the tone and its timeout.
        for (pitch, period) in [(0, 10), (440, 0), (-1, 10), (440, i32::MIN)] {
            sc.bell(440, 100, Until::Rung);
            assert_eq!(s.heard(), [div(440)]);
            sc.bell(pitch, period, Until::Rung);
            assert_eq!(s.heard(), [0], "{pitch} {period}");
            assert!(!pending(&sc));
        }
        // The largest and the smallest pitch have a count.
        sc.bell(i32::MAX, i32::MAX, Until::Rung);
        sc.bell(1, 1, Until::Rung);
        assert_eq!(s.heard(), [0, TIMER_FREQ as u16]);
    }

    #[test]
    fn a_tone_that_is_slept_for() {
        let s = Speaker::new();
        let sc = s.pcppi();
        testutil::set_cold(false);
        let (me, seen) = (sc.clone(), Rc::new(RefCell::new(Vec::new())));
        let log = seen.clone();
        testutil::on_sleep(Some(Box::new(move || {
            log.borrow_mut().push((me.bell.lock().slp, pending(&me)));
            pcppi_bell_stop(&MArc::erase(me.clone()));
        })));
        sc.bell(440, 100, Until::Asleep);
        assert_eq!(*seen.borrow(), [(true, true)]);
        assert_eq!(s.heard(), [div(440), 0]);
        assert!(!sc.bell.lock().slp);
    }

    #[test]
    fn a_polled_tone_leaves_the_sleeper_its_timeout() {
        let s = Speaker::new();
        let sc = s.pcppi();
        sc.bell(440, 100, Until::Rung);
        sc.bell.lock().slp = true;
        sc.bell(880, 1, Until::Polled);
        assert_eq!(s.heard(), [div(440), div(880), 0]);
        assert!(pending(&sc), "it ends the sleep");
        sc.bell.lock().slp = false;
        // Its holder was stopped: silence, and an end.
        let held = sc.bell.lock();
        sc.bell(880, 1, Until::Polled);
        drop(held);
        assert_eq!(s.heard(), []);
    }

    #[test]
    fn the_keyboards_bell() {
        let s = Speaker::new();
        let sc = s.pcppi();
        let arg = MArc::erase(sc.clone());
        pcppi_kbd_bell(&arg, 440, 1, 50, 1);
        pcppi_kbd_bell(&arg, 440, 100, 50, 0);
        pcppi_kbd_bell(&arg, 440, 100, 0, 0);
        pcppi_kbd_bell(&arg, u32::MAX, 100, 50, 0);
        assert_eq!(s.heard(), vec![div(440), 0, div(440), 0]);
    }
}
/* </TESTS> */

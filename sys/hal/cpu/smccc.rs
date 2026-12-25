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
//! The Arm SMC Calling Convention's value class: a call to the firmware (`hvc #0` to the
//! hypervisor or `smc #0` to the secure monitor, the conduit psci(4) reads from `/psci`'s
//! `method`) whose arguments are numbers only, `smc_call`/`hvc_call` of `support.S` for the
//! callers that hand the firmware no address.
//!
//! The firmware runs with the kernel's rights, so a call that gives it an address to run at
//! (an entry point) or to follow is as strong as a jump or a store there. [`call`] therefore
//! admits only what this module can classify, and answers every other id
//! `PSCI_NOT_SUPPORTED` (-1) without trapping ([`admits`]):
//! - fast calls of owning entity 0 (the Arm architecture: `SMCCC_VERSION`,
//!   `SMCCC_ARCH_FEATURES`, the three Spectre workarounds), and of owning entity 4 (the
//!   standard secure services) only PSCI's function numbers, 0x00 to 0x15 (PSCI 1.3's): the
//!   rest of entity
//!   4 holds SDEI (0x20-0x3F: `SDEI_EVENT_REGISTER` enters EL1 at an address it is given) and
//!   FF-A (0x60-0xEF: `FFA_RXTX_MAP` maps buffers at addresses it is given), among others; bits
//!   23:16 zero as the convention requires; minus the PSCI functions that take an entry point
//!   (`CPU_SUSPEND`, `CPU_ON`, `CPU_DEFAULT_SUSPEND`, `SYSTEM_SUSPEND`, in both their SMC32 and
//!   SMC64 forms), which are refused before anything else;
//! - a PSCI 0.1 firmware's own ids, which its device tree names (`arm,psci`) and psci(4)'s
//!   attach records here ([`record_psci_0_1`]): its `system_off`, `system_reset` and `cpu_off`
//!   are admitted, its `cpu_on` and `cpu_suspend` refused like their 1.x forms. Each attach
//!   replaces the record (`None` for a 1.x node), so the last node wins as the C's `psci_sc =
//!   sc` makes it, until mainbus seals it ([`seal_psci_0_1`]) at the end of its attach, once
//!   every device under it is attached, whether or not a psci node attached; a [`call`]
//!   before the seal reads the record as it is then and leaves it open (psci(4)'s attach asks
//!   the firmware's version right after its record). Once sealed the record never changes and
//!   a record fails, so once autoconfiguration has attached mainbus's devices no code can
//!   name an id of its choosing as one of these, nor widen what [`call`] admits. Before the seal the trust is the boot path's
//!   (decision 30's kind): nothing but psci(4)'s attach records, which no check here can
//!   enforce.
//!
//! Every other id (silicon provider, OEM, trusted OS, vendor hypervisor, a yielding call) is
//! refused: the C's `smccc()` hands any id to the firmware, but its only other user, scmi(4),
//! is not ported; when it is, it widens this door with its own decision. What stays trusted
//! is the firmware itself, as the C trusts it, and the 0.1 ids the device tree names. `CPU_ON`
//! is made by the code that owns the entry point and the context it hands over,
//! `hal::cpu::start` (N7.2c c1: `hal`'s entry, `hal`'s record), which reaches the machine's
//! trap itself after [`is_cpu_on`]; [`call`] still refuses it. `CPU_SUSPEND` reaches the
//! firmware only as [`cpu_standby`] (N7.2c c2, the idle loop's `cpu_psci_idle_cycle`): a
//! standby state, in the power-state format the firmware itself reports (`PSCI_FEATURES`),
//! with no entry point and no context, which a standby state ignores (it returns to the next
//! instruction); a powerdown state, which would resume at the entry point, is refused.
//!
//! The instruction is the machine's (`hal::arch::arm64::smccc`); the host double answers from
//! a per-thread fake firmware a test installs ([`set_firmware`]).
//!
//! The record is a seqlock of atomic words, the protocol of `docs/IDIOMS.md`'s timehands
//! row (`kernel::time::tc`'s `Timehands`) with writers that claim the generation by a
//! compare-and-swap and a seal: psci(4)'s attach and mainbus's seal are its writers, one at a
//! time (a second writer at once waits, so a record is never torn), and every call reads it
//! without a lock or a level change, as the C reads `psci_sc`, before the seal and after it
//! alike (after it the words never change).
//!
//! **The reset of last resort** ([`reset`]): psci(4)'s attach also records how the machine is
//! reset ([`record_reset`]: the conduit and `SYSTEM_RESET`'s id), for a panic that `reboot(9)`
//! cannot finish (`hal::panic`), which may take no lock and call nothing above this crate.
//!
//! ## Deviations
//! - Stricter than the C: an id outside the classes above answers `PSCI_NOT_SUPPORTED`
//!   without reaching the firmware (psci.c's `smccc()` passes any). No caller at the pin
//!   passes one.

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering, fence};

pub use crate::arch::current::smccc::Conduit;
#[cfg(not(target_os = "none"))]
pub use crate::arch::current::smccc::{FakeFirmware, set_firmware};

/// `PSCI_NOT_SUPPORTED` as the register the firmware answers with: what a refused call
/// returns.
pub const NOT_SUPPORTED: u64 = u64::MAX;

/// The fast-call bit of a function id (bit 31); a yielding call has it clear.
const FAST: u32 = 1 << 31;

/// The SMC64 bit of a function id (bit 30): the same function with 64-bit arguments.
const SMC64: u32 = 1 << 30;

/// The owning entity number of a fast call, bits 29:24.
const fn oen(fid: u32) -> u32 {
    (fid >> 24) & 0x3f
}

/// The Arm architecture's owning entity.
const OEN_ARCH: u32 = 0;

/// The standard secure services' owning entity (PSCI, SDEI, TRNG, FF-A, ...).
const OEN_STD_SECURE: u32 = 4;

/// PSCI's last function number in the standard secure services: 0x00 to 0x15, the
/// functions PSCI 1.3 defines (the numbers above it up to 0x1F are reserved for PSCI and
/// could one day take an address).
const PSCI_LAST: u32 = 0x15;

/// The PSCI functions whose arguments include an address the firmware runs at, by their
/// SMC32 ids (PSCI 1.1, section 5.1): `CPU_SUSPEND`, `CPU_ON`, `CPU_DEFAULT_SUSPEND` and
/// `SYSTEM_SUSPEND`.
const ENTRY_POINT_IDS: [u32; 4] = [0x8400_0001, 0x8400_0003, 0x8400_000c, 0x8400_000e];

/// A PSCI 0.1 firmware's function ids, as its device tree names them (0 for none).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Psci01Ids {
    /// `system_off`: admitted.
    pub system_off: u32,
    /// `system_reset`: admitted.
    pub system_reset: u32,
    /// `cpu_off`: admitted.
    pub cpu_off: u32,
    /// `cpu_on`: refused (an entry point).
    pub cpu_on: u32,
    /// `cpu_suspend`: refused (an entry point).
    pub cpu_suspend: u32,
}

/// The PSCI 0.1 ids psci(4)'s attaches recorded (`None`: a 1.x firmware, or no record): open
/// until [`Psci01Record::seal`], then fixed.
///
/// Invariant: the words (`present`, `ids`) and `sealed` are stored only by a writer, between
/// the compare-and-swap that made `seq` odd and the store that makes it even again (the
/// claim, which a second writer waits for); a writer stores the words only
/// while `sealed` is clear, and `seal` sets it. So once a seal has run no word changes
/// again, and a reader that loads the words between two loads of the same even `seq` has the
/// words of one record, the last one stored.
struct Psci01Record {
    /// Odd while a writer stores.
    seq: AtomicU32,
    /// Set by the seal: no record after it.
    sealed: AtomicBool,
    /// Whether the record holds a 0.1 firmware's ids.
    present: AtomicBool,
    /// `system_off`, `system_reset`, `cpu_off`, `cpu_on`, `cpu_suspend`.
    ids: [AtomicU32; 5],
}

impl Psci01Record {
    /// An open record, with no ids.
    const fn new() -> Self {
        Self {
            seq: AtomicU32::new(0),
            sealed: AtomicBool::new(false),
            present: AtomicBool::new(false),
            ids: [const { AtomicU32::new(0) }; 5],
        }
    }

    /// `f` as the one writer: `seq` made odd for its stores and even after; a writer that
    /// finds another under way waits for it.
    ///
    /// Neither a waiting writer nor a reader ([`Psci01Record::current`]) can spin for ever:
    /// the only writers, psci(4)'s attach and mainbus's seal, run inside `cpu_configure` at
    /// `splhigh` (arm64's `autoconf.c`: `mainbus` and every device under it attach there),
    /// so nothing interrupts a writer on its own CPU, and one on another CPU finishes its
    /// few stores. The host tests' threads are such other CPUs.
    fn write<R>(&self, f: impl FnOnce(&Self) -> R) -> R {
        let mut g = self.seq.load(Ordering::Relaxed);
        loop {
            if g & 1 != 0 {
                core::hint::spin_loop();
                g = self.seq.load(Ordering::Relaxed);
                continue;
            }
            match self.seq.compare_exchange_weak(
                g,
                g.wrapping_add(1),
                Ordering::Acquire,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(now) => g = now,
            }
        }
        fence(Ordering::Release);
        let r = f(self);
        self.seq.store(g.wrapping_add(2), Ordering::Release);
        r
    }

    /// Replaces the record with `ids` while it is open; `false` (nothing changed) once it is
    /// sealed.
    fn record(&self, ids: Option<Psci01Ids>) -> bool {
        self.write(|r| {
            if r.sealed.load(Ordering::Relaxed) {
                return false;
            }
            r.present.store(ids.is_some(), Ordering::Relaxed);
            let ids = ids.unwrap_or_default();
            let words = [
                ids.system_off,
                ids.system_reset,
                ids.cpu_off,
                ids.cpu_on,
                ids.cpu_suspend,
            ];
            for (w, v) in r.ids.iter().zip(words) {
                w.store(v, Ordering::Relaxed);
            }
            true
        })
    }

    /// Seals the record as it is (a second seal changes nothing).
    fn seal(&self) {
        self.write(|r| r.sealed.store(true, Ordering::Relaxed));
    }

    /// The ids recorded now: a read, which leaves an open record open.
    fn current(&self) -> Option<Psci01Ids> {
        loop {
            let g = self.seq.load(Ordering::Acquire);
            if g & 1 != 0 {
                core::hint::spin_loop();
                continue;
            }
            let present = self.present.load(Ordering::Relaxed);
            let [system_off, system_reset, cpu_off, cpu_on, cpu_suspend] =
                [0, 1, 2, 3, 4].map(|i| self.ids[i].load(Ordering::Relaxed));
            fence(Ordering::Acquire);
            if self.seq.load(Ordering::Relaxed) != g {
                continue;
            }
            return present.then_some(Psci01Ids {
                system_off,
                system_reset,
                cpu_off,
                cpu_on,
                cpu_suspend,
            });
        }
    }
}

/// The process's record of the PSCI 0.1 ids.
static PSCI_0_1: Psci01Record = Psci01Record::new();

/// Records the PSCI firmware's 0.1 ids (`None` for a 1.x node), psci(4)'s attach before its
/// first call, replacing an earlier attach's (the last node wins, as in the C); `false`
/// (nothing recorded) once [`seal_psci_0_1`] has sealed the record.
pub fn record_psci_0_1(ids: Option<Psci01Ids>) -> bool {
    PSCI_0_1.record(ids)
}

/// Seals the 0.1 record as the attaches left it (none if nothing was recorded): mainbus's
/// call at the end of its attach, so a machine without a psci node leaves no record open to
/// later code.
pub fn seal_psci_0_1() {
    PSCI_0_1.seal();
}

/// Whether `fid` is one of the standard entry-point functions, in either width.
pub fn takes_entry_point(fid: u32) -> bool {
    ENTRY_POINT_IDS.contains(&(fid & !SMC64))
}

/// PSCI's `CPU_ON` (SMC32; its SMC64 form has [`SMC64`] set).
const CPU_ON: u32 = 0x8400_0003;

/// `CPU_SUSPEND` (SMC32; `| SMC64` the 64-bit form, the C's `CPU_SUSPEND`).
const CPU_SUSPEND: u32 = 0x8400_0001;
/// `PSCI_FEATURES`.
const PSCI_FEATURES: u32 = 0x8400_000a;
/// `PSCI_FEATURE_POWER_STATE_EXT`: `PSCI_FEATURES(CPU_SUSPEND)`'s extended power-state format.
const PSCI_FEATURE_POWER_STATE_EXT: u64 = 1 << 1;
/// `PSCI_POWER_STATE_POWERDOWN`: the original format's state type bit.
const PSCI_POWER_STATE_POWERDOWN: u32 = 1 << 16;
/// `PSCI_POWER_STATE_EXT_POWERDOWN`: the extended format's state type bit.
const PSCI_POWER_STATE_EXT_POWERDOWN: u32 = 1 << 30;

/// The firmware's power-state format as its `PSCI_FEATURES(CPU_SUSPEND)` said: 0 not asked
/// yet, [`FORMAT_ORIGINAL`] or [`FORMAT_EXTENDED`]. Written only from the firmware's answer.
static SUSPEND_FORMAT: AtomicU8 = AtomicU8::new(0);
/// The original power-state format (also a firmware without `PSCI_FEATURES`, PSCI 0.1/0.2).
const FORMAT_ORIGINAL: u8 = 1;
/// The extended power-state format.
const FORMAT_EXTENDED: u8 = 2;

/// Why [`cpu_standby`] did not call the firmware.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StandbyRefused {
    /// The id is not PSCI's `CPU_SUSPEND` (in either width) nor a 0.1 node's.
    NotCpuSuspend,
    /// The state is a powerdown state in the firmware's format: it would resume at an entry
    /// point, and a standby call passes none.
    Powerdown,
}

/// Whether `fid` is `CPU_SUSPEND`: PSCI's in either width, or the one a 0.1 node names (and
/// not its `cpu_on`).
fn is_cpu_suspend_with(fid: u32, old: Option<&Psci01Ids>) -> bool {
    if fid & !SMC64 == CPU_SUSPEND {
        return true;
    }
    old.is_some_and(|ids| fid != 0 && fid == ids.cpu_suspend && fid != ids.cpu_on)
}

/// Whether `power_state` is a powerdown state in the format `extended` says.
const fn is_powerdown(power_state: u32, extended: bool) -> bool {
    let bit = if extended {
        PSCI_POWER_STATE_EXT_POWERDOWN
    } else {
        PSCI_POWER_STATE_POWERDOWN
    };
    power_state & bit != 0
}

/// `psci_cpu_suspend(power_state, 0, 0)` of `cpu_psci_idle_cycle`: the running CPU enters the
/// standby state `power_state` through `conduit` with `cpu_suspend` (psci(4)'s
/// `sc_cpu_suspend`) and comes back at the next instruction when it wakes; the firmware's
/// status. Refused without a call when `cpu_suspend` is not `CPU_SUSPEND` or `power_state` is
/// a powerdown state in the firmware's own format (`PSCI_FEATURES(CPU_SUSPEND)`, asked once;
/// the original format when the firmware has no answer, as `cpu_psci_init` reads it).
pub fn cpu_standby(
    conduit: Conduit,
    cpu_suspend: u32,
    power_state: u32,
) -> Result<u64, StandbyRefused> {
    if !is_cpu_suspend_with(cpu_suspend, PSCI_0_1.current().as_ref()) {
        return Err(StandbyRefused::NotCpuSuspend);
    }
    let extended = match SUSPEND_FORMAT.load(Ordering::Relaxed) {
        FORMAT_ORIGINAL => false,
        FORMAT_EXTENDED => true,
        _ => {
            // A value call (`admits` takes it): the answer is a number.
            // `int32_t features`: the low word of `x0`.
            let features =
                call(conduit, PSCI_FEATURES, u64::from(CPU_SUSPEND | SMC64), 0, 0) as u32;
            // `features == PSCI_NOT_SUPPORTED || (features & EXT) == 0`: the original format.
            // Stricter than the C: any error status (bit 31 set: -1, -2, ...) reads as the
            // original format, whose powerdown bit is 16, never as a flags word whose bit 1
            // would let a bit-16 powerdown state through.
            let ext = features & (1 << 31) == 0
                && u64::from(features) & PSCI_FEATURE_POWER_STATE_EXT != 0;
            SUSPEND_FORMAT.store(
                if ext {
                    FORMAT_EXTENDED
                } else {
                    FORMAT_ORIGINAL
                },
                Ordering::Relaxed,
            );
            ext
        }
    };
    if is_powerdown(power_state, extended) {
        return Err(StandbyRefused::Powerdown);
    }
    // No entry point and no context: a standby state ignores both (it returns here).
    Ok(crate::arch::current::smccc::trap(
        conduit,
        cpu_suspend,
        u64::from(power_state),
        0,
        0,
    ))
}

/// Forgets the firmware's power-state format (tests: each thread's fake firmware).
#[cfg(test)]
fn standby_test_reset() {
    SUSPEND_FORMAT.store(0, Ordering::Relaxed);
}

/// Whether `fid` is PSCI's `CPU_ON`, in either width, or the `cpu_on` a PSCI 0.1 node names
/// (`old`, its record), and not that node's `cpu_suspend`: the one entry-point function
/// `hal::cpu::start` hands the conduit, with its own entry and record.
pub(crate) fn is_cpu_on_with(fid: u32, old: Option<&Psci01Ids>) -> bool {
    if fid & !SMC64 == CPU_ON {
        return true;
    }
    old.is_some_and(|ids| fid != 0 && fid == ids.cpu_on && fid != ids.cpu_suspend)
}

/// [`is_cpu_on_with`] on the 0.1 record as it is now.
pub(crate) fn is_cpu_on(fid: u32) -> bool {
    is_cpu_on_with(fid, PSCI_0_1.current().as_ref())
}

/// Whether [`call`] hands `fid` to the firmware, given the PSCI 0.1 ids `old` recorded (see
/// the module's documentation).
fn admits_with(fid: u32, old: Option<&Psci01Ids>) -> bool {
    if takes_entry_point(fid) {
        return false;
    }
    if let Some(ids) = old
        && fid != 0
    {
        if fid == ids.cpu_on || fid == ids.cpu_suspend {
            return false;
        }
        if fid == ids.system_off || fid == ids.system_reset || fid == ids.cpu_off {
            return true;
        }
    }
    fid & FAST != 0
        && fid & 0x00ff_0000 == 0
        && match oen(fid) {
            OEN_ARCH => true,
            OEN_STD_SECURE => fid & 0xffff <= PSCI_LAST,
            _ => false,
        }
}

/// Whether [`call`] hands `fid` to the firmware, given the 0.1 record as it is now.
pub fn admits(fid: u32) -> bool {
    admits_with(fid, PSCI_0_1.current().as_ref())
}

/// An SMCCC call through `conduit` of the function `fid` with the value arguments `a1`..`a3`:
/// the value `x0` comes back with. An id this module does not admit answers
/// [`NOT_SUPPORTED`] without reaching the firmware (see the module's documentation).
pub fn call(conduit: Conduit, fid: u32, a1: u64, a2: u64, a3: u64) -> u64 {
    if !admits(fid) {
        return NOT_SUPPORTED;
    }
    crate::arch::current::smccc::trap(conduit, fid, a1, a2, a3)
}

/// PSCI's `SYSTEM_RESET`.
const SYSTEM_RESET: u32 = 0x8400_0009;

/// [`reset`]'s call: the function id, and above it [`RESET_HVC`] or [`RESET_SMC`]; 0 until
/// psci(4) recorded one.
static RESET: AtomicU64 = AtomicU64::new(0);
/// [`RESET`]'s conduit: `hvc`.
const RESET_HVC: u64 = 1 << 32;
/// [`RESET`]'s conduit: `smc`.
const RESET_SMC: u64 = 2 << 32;

/// Records that `fid` through `conduit` resets the machine, for [`reset`]: psci(4)'s attach, the
/// last node's, as in the C. `false`, nothing recorded, when `fid` is neither PSCI's
/// `SYSTEM_RESET` nor the `system_reset` of the 0.1 record, or [`call`] refuses it.
pub fn record_reset(conduit: Conduit, fid: u32) -> bool {
    let ids = PSCI_0_1.current();
    let is_reset = fid == SYSTEM_RESET || ids.is_some_and(|i| fid != 0 && fid == i.system_reset);
    if !is_reset || !admits_with(fid, ids.as_ref()) {
        return false;
    }
    let conduit = match conduit {
        Conduit::Hvc => RESET_HVC,
        Conduit::Smc => RESET_SMC,
    };
    RESET.store(conduit | u64::from(fid), Ordering::Relaxed);
    true
}

/// Resets the machine as recorded; returns when nothing is or the firmware did not. It takes no
/// lock.
#[cfg_attr(
    feature = "qemu",
    allow(
        dead_code,
        reason = "a panic ends the emulator there (`hal::panic::stop`)"
    )
)]
pub(crate) fn reset() {
    let word = RESET.load(Ordering::Relaxed);
    let conduit = match word & (RESET_HVC | RESET_SMC) {
        RESET_HVC => Conduit::Hvc,
        RESET_SMC => Conduit::Smc,
        _ => return,
    };
    // Its status changes nothing: it did not reset.
    let _ = call(conduit, word as u32, 0, 0, 0);
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::vec::Vec;

    std::thread_local! {
        static SEEN: RefCell<Vec<(Conduit, u32, u64, u64, u64)>> = const { RefCell::new(Vec::new()) };
    }

    fn fake(c: Conduit, fid: u32, a1: u64, a2: u64, a3: u64) -> u64 {
        SEEN.with(|s| s.borrow_mut().push((c, fid, a1, a2, a3)));
        0x1_0000
    }

    fn fake_invalid(c: Conduit, fid: u32, a1: u64, a2: u64, a3: u64) -> u64 {
        SEEN.with(|s| s.borrow_mut().push((c, fid, a1, a2, a3)));
        // PSCI_FEATURES: INVALID_PARAMETERS (-2), whose bit 1 is set.
        if fid == PSCI_FEATURES { 0xffff_fffe } else { 0 }
    }

    fn fake_ext(c: Conduit, fid: u32, a1: u64, a2: u64, a3: u64) -> u64 {
        SEEN.with(|s| s.borrow_mut().push((c, fid, a1, a2, a3)));
        // PSCI_FEATURES(CPU_SUSPEND): the extended format; CPU_SUSPEND: success.
        if fid == PSCI_FEATURES { 2 } else { 0 }
    }

    #[test]
    fn a_standby_reaches_the_firmware_without_an_entry_point() {
        // The serialised format cache is the process's: these cases run in one test.
        set_firmware(Some(fake_ext));
        SEEN.with(|s| s.borrow_mut().clear());
        standby_test_reset();
        // Extended format: bit 30 is the powerdown bit, bit 16 part of the state id.
        assert_eq!(
            cpu_standby(Conduit::Smc, 0xc400_0001, 1 << 30),
            Err(StandbyRefused::Powerdown)
        );
        assert_eq!(cpu_standby(Conduit::Smc, 0xc400_0001, (1 << 16) | 3), Ok(0));
        assert_eq!(
            cpu_standby(Conduit::Smc, 0x8400_0003, 0),
            Err(StandbyRefused::NotCpuSuspend)
        );
        let seen = SEEN.with(|s| s.borrow().clone());
        assert_eq!(
            seen,
            [
                (Conduit::Smc, PSCI_FEATURES, 0xc400_0001, 0, 0),
                (Conduit::Smc, 0xc400_0001, (1 << 16) | 3, 0, 0),
            ]
        );
        // Original format (no PSCI_FEATURES answer): bit 16 is the powerdown bit.
        set_firmware(Some(fake));
        standby_test_reset();
        assert_eq!(
            cpu_standby(Conduit::Hvc, 0x8400_0001, 1 << 16),
            Err(StandbyRefused::Powerdown)
        );
        standby_test_reset();
        set_firmware(None);
        assert_eq!(cpu_standby(Conduit::Hvc, 0x8400_0001, 2), Ok(u64::MAX));
        standby_test_reset();
        // An error status other than NOT_SUPPORTED (-2, bit 1 set) is the original format:
        // a bit-16 powerdown state is refused.
        set_firmware(Some(fake_invalid));
        assert_eq!(
            cpu_standby(Conduit::Smc, 0xc400_0001, 1 << 16),
            Err(StandbyRefused::Powerdown)
        );
        set_firmware(None);
        standby_test_reset();
        SEEN.with(|s| s.borrow_mut().clear());
    }

    #[test]
    fn entry_point_ids_are_refused_in_both_widths() {
        set_firmware(Some(fake));
        for id in [0x8400_0001u32, 0x8400_0003, 0x8400_000c, 0x8400_000e] {
            for fid in [id, id | SMC64] {
                assert!(takes_entry_point(fid), "{fid:#x}");
                assert_eq!(
                    call(Conduit::Smc, fid, 0x4000_0000, 0x4000_1000, 0),
                    NOT_SUPPORTED
                );
                assert_eq!(call(Conduit::Hvc, fid, 1, 0x4000_0000, 2), NOT_SUPPORTED);
            }
        }
        // A silicon provider's and a trusted OS's id are refused the same way.
        assert_eq!(
            call(Conduit::Smc, 0xc200_0010, 0x4000_0000, 0, 0),
            NOT_SUPPORTED
        );
        assert_eq!(call(Conduit::Smc, 0xb200_0001, 0, 0, 0), NOT_SUPPORTED);
        assert!(
            SEEN.with(|s| s.borrow().is_empty()),
            "a refused call trapped"
        );
        set_firmware(None);
    }

    #[test]
    fn value_calls_reach_the_firmware_with_their_arguments() {
        set_firmware(Some(fake));
        // PSCI_VERSION, SYSTEM_OFF, SYSTEM_RESET, PSCI_FEATURES, CPU_OFF, SMCCC_VERSION,
        // SMCCC_ARCH_FEATURES and WORKAROUND_2.
        let ids = [
            0x8400_0000u32,
            0x8400_0008,
            0x8400_0009,
            0x8400_000a,
            0x8400_0002,
            0x8000_0000,
            0x8000_0001,
            0x8000_7fff,
        ];
        for fid in ids {
            assert!(!takes_entry_point(fid), "{fid:#x}");
            assert_eq!(call(Conduit::Hvc, fid, 1, 2, 3), 0x1_0000);
        }
        let seen = SEEN.with(|s| s.borrow_mut().split_off(0));
        assert_eq!(seen.len(), ids.len());
        assert_eq!(seen[3], (Conduit::Hvc, 0x8400_000a, 1, 2, 3));
        set_firmware(None);
    }

    #[test]
    fn only_the_arch_and_standard_secure_fast_calls_are_admitted() {
        // The classes the module admits.
        for fid in [
            0x8000_0000u32,
            0x8000_8000,
            0x8000_3fff,
            0x8400_0000,
            0xc400_0008,
        ] {
            assert!(admits_with(fid, None), "{fid:#x}");
        }
        // Silicon provider (2), OEM (3), standard hypervisor (5), vendor hypervisor (6),
        // trusted application (48) and trusted OS (50) fast calls; a yielding call; a fast
        // call with bits 23:16 set.
        for fid in [
            0x8200_0001u32,
            0xc200_0010,
            0x8300_0000,
            0x8500_0000,
            0x8600_0001,
            0xb000_0000,
            0xb200_0001,
            0x0400_0000,
            0x8401_0000,
            // SDEI_EVENT_REGISTER, SDEI_EVENT_COMPLETE_AND_RESUME and FFA_RXTX_MAP, of the
            // standard secure services past PSCI's numbers; TRNG_VERSION beside them; 0x16,
            // PSCI's first number past 1.3's.
            0x8400_0016,
            0xc400_0021,
            0xc400_0026,
            0xc400_0066,
            0x8400_0050,
        ] {
            assert!(!admits_with(fid, None), "{fid:#x}");
        }
    }

    #[test]
    fn a_psci_0_1_firmware_s_ids_are_admitted_or_refused_by_kind() {
        let ids = Psci01Ids {
            system_off: 0x95c1_ba5e,
            system_reset: 0x95c1_ba5f,
            cpu_off: 0x95c1_ba5c,
            cpu_on: 0x8400_0005,
            cpu_suspend: 0x95c1_ba5b,
        };
        for fid in [ids.system_off, ids.system_reset, ids.cpu_off] {
            assert!(admits_with(fid, Some(&ids)), "{fid:#x}");
            assert!(!admits_with(fid, None), "{fid:#x} without the record");
        }
        // cpu_on and cpu_suspend are refused even where the class would admit them.
        assert!(!admits_with(ids.cpu_on, Some(&ids)));
        assert!(admits_with(ids.cpu_on, None));
        assert!(!admits_with(ids.cpu_suspend, Some(&ids)));
        // An id of 0 in the record names nothing.
        let none = Psci01Ids::default();
        assert!(!admits_with(0, Some(&none)));
        assert!(admits_with(0x8400_0000, Some(&none)));
        // A recorded system_off that is a standard entry point is still refused.
        let lying = Psci01Ids {
            system_off: 0xc400_0003,
            ..none
        };
        assert!(!admits_with(0xc400_0003, Some(&lying)));
    }

    #[test]
    fn before_the_seal_the_last_record_wins() {
        let a = Psci01Ids {
            system_off: 0x95c1_ba5e,
            ..Psci01Ids::default()
        };
        let b = Psci01Ids {
            system_off: 0x95c1_ba60,
            ..Psci01Ids::default()
        };
        let r = Psci01Record::new();
        assert_eq!(r.current(), None);
        assert!(r.record(Some(a)));
        assert_eq!(r.current(), Some(a));
        // A second node's record replaces the first's, as the C's `psci_sc = sc`.
        assert!(r.record(Some(b)));
        assert_eq!(r.current(), Some(b));
        assert!(!admits_with(a.system_off, r.current().as_ref()));
        assert!(admits_with(b.system_off, r.current().as_ref()));
        // A 1.x node after them clears it.
        assert!(r.record(None));
        assert_eq!(r.current(), None);
        // The seal keeps the last.
        assert!(r.record(Some(a)));
        r.seal();
        assert_eq!(r.current(), Some(a));
    }

    #[test]
    fn a_call_before_the_seal_does_not_freeze_the_record() {
        let ids = Psci01Ids {
            system_off: 0x95c1_ba5e,
            ..Psci01Ids::default()
        };
        // A read (what every call makes) before any record leaves the record open.
        let r = Psci01Record::new();
        assert_eq!(r.current(), None);
        assert!(r.record(Some(ids)));
        assert_eq!(r.current(), Some(ids));
        assert!(r.record(None));
        assert_eq!(r.current(), None);
    }

    #[test]
    fn a_record_after_the_seal_fails() {
        let ids = Psci01Ids {
            system_off: 0x95c1_ba5e,
            ..Psci01Ids::default()
        };
        // Sealed with none: a record fails and nothing is admitted on its account.
        let r = Psci01Record::new();
        r.seal();
        assert!(!r.record(Some(ids)));
        assert_eq!(r.current(), None);
        // Sealed with ids: a second seal or a record changes nothing.
        let r = Psci01Record::new();
        assert!(r.record(Some(ids)));
        r.seal();
        assert!(!r.record(None));
        r.seal();
        assert_eq!(r.current(), Some(ids));
        // The process's own: a call before the seal, then the seal; a record after it fails
        // and the SiP-looking id stays refused.
        let _ = call(Conduit::Hvc, 0x8400_0000, 0, 0, 0);
        assert!(!admits(0x95c1_ba5e));
        seal_psci_0_1();
        assert!(!record_psci_0_1(Some(ids)));
        assert!(!admits(0x95c1_ba5e));
    }

    /// A record whose five ids are all `v`.
    fn all(v: u32) -> Psci01Ids {
        Psci01Ids {
            system_off: v,
            system_reset: v,
            cpu_off: v,
            cpu_on: v,
            cpu_suspend: v,
        }
    }

    /// A reader's snapshot: none, or one record's five equal ids.
    fn one_record(ids: Option<Psci01Ids>) {
        if let Some(ids) = ids {
            let w = [
                ids.system_off,
                ids.system_reset,
                ids.cpu_off,
                ids.cpu_on,
                ids.cpu_suspend,
            ];
            assert!(w.iter().all(|&x| x == w[0]), "a torn record: {ids:?}");
            assert!(w[0] == 0xa || w[0] == 0xb, "{ids:?}");
        }
    }

    #[test]
    fn readers_never_mix_two_records_before_or_after_the_seal() {
        use std::sync::atomic::AtomicU64;
        let r = &Psci01Record::new();
        let stop = &AtomicBool::new(false);
        let reads = &AtomicU64::new(0);
        std::thread::scope(|s| {
            let readers: Vec<_> = (0..2)
                .map(|_| {
                    s.spawn(move || {
                        while !stop.load(Ordering::Acquire) {
                            one_record(r.current());
                            reads.fetch_add(1, Ordering::Relaxed);
                        }
                    })
                })
                .collect();
            // Two writers alternate A..A and B..B while the record is open.
            let writers: Vec<_> = [0xa, 0xb]
                .map(|v| {
                    s.spawn(move || {
                        for _ in 0..20_000 {
                            assert!(r.record(Some(all(v))));
                        }
                    })
                })
                .into_iter()
                .collect();
            for w in writers {
                w.join().unwrap();
            }
            let before = reads.load(Ordering::Relaxed);
            r.seal();
            let sealed = r.current();
            one_record(sealed);
            assert!(sealed.is_some());
            // After the seal the writers fail, and the readers see the sealed record only.
            let late: Vec<_> = [0xa, 0xb]
                .map(|v| {
                    s.spawn(move || {
                        for _ in 0..5_000 {
                            assert!(!r.record(Some(all(v))));
                            assert_eq!(r.current(), sealed);
                        }
                    })
                })
                .into_iter()
                .collect();
            for w in late {
                w.join().unwrap();
            }
            while reads.load(Ordering::Relaxed) < before + 1000 {
                std::thread::yield_now();
            }
            stop.store(true, Ordering::Release);
            for h in readers {
                h.join().unwrap();
            }
            assert_eq!(r.current(), sealed);
        });
    }

    #[test]
    fn without_a_firmware_every_call_is_unsupported() {
        set_firmware(None);
        assert_eq!(call(Conduit::Smc, 0x8400_0000, 0, 0, 0), NOT_SUPPORTED);
    }

    /// Only a reset is recorded as one: PSCI's `SYSTEM_RESET`, not another admitted id, an
    /// entry-point function or nothing.
    #[test]
    fn only_a_reset_is_recorded_as_the_reset() {
        for fid in [0, 0x8400_0008, 0x8400_0000, CPU_ON, 0xc200_0009, !0] {
            assert!(!record_reset(Conduit::Smc, fid), "{fid:#x}");
        }
        assert!(record_reset(Conduit::Hvc, SYSTEM_RESET));
        SEEN.with(|s| s.borrow_mut().clear());
        set_firmware(Some(fake));
        reset();
        set_firmware(None);
        SEEN.with(|s| assert_eq!(*s.borrow(), [(Conduit::Hvc, SYSTEM_RESET, 0, 0, 0)]));
    }
}
/* </TESTS> */

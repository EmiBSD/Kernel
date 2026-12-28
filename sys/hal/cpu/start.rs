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
//! The start of a secondary CPU (`cpu_start_secondary`'s firmware half): the firmware or the
//! spin table the caller names starts the CPU the firmware's tables call `hwid`, on a core
//! this module claims once, at an entry point, with a record and on a stack that are all
//! `hal`'s; the CPU lands in the caller's safe `main(core)`.
//!
//! What a caller cannot do here: hand the firmware an address of its choosing (the entry
//! point is `hal`'s own code, the context `hal`'s own record of the core), start anything from
//! a CPU with no installed core (before the boot CPU's `set_current`), start a core twice,
//! the running CPU's own core or a core installed on any CPU (the boot CPU's, which
//! `set_current` installed: two CPUs on one core would break every lock's owner word,
//! `hal::cpu::thread`'s E5), and, the converse, install a claimed core (`set_current`
//! refuses it), start a core the registry does not hold (`attach`), or give the
//! CPU a stack it still owns or a pageable one (the stack is moved into `hal` for good; a
//! fault on it would recurse in the fault handler). The `CPU_ON` id must be PSCI's, in either
//! width, or the one a PSCI 0.1 node names (`hal::cpu::smccc`'s record): the trap that
//! carries it is the SMCCC conduit's, which refuses every entry-point function to every
//! other caller.
//!
//! arm64 (`arch/arm64/start.rs`, `start.S`: PSCI `CPU_ON` and the spin table); the host's
//! double hands `CPU_ON` to the test's fake firmware and answers its status as is.
//!
//! **amd64** (`arch/amd64/mptramp.rs`, `mptramp.S`: INIT and STARTUP, by the local APIC) shares
//! what [`start_secondary`] promises: the claim, the checks of the registry and of the installed
//! cores, the memory's ownership and the landing's lookup. How the processor is started is its own
//! [`StartMethod`], and so are what its memory holds (its descriptor tables and their stacks beside
//! the one it lands on) and what a start answers: `Ok` means that the processor is in `main`. One
//! that did not answer keeps its claim and its memory ([`StartError::NoAnswer`]): it was told of
//! them.
//!
//! A host-tested module of `hal` with no C counterpart of its own: `cpu.c`'s
//! `cpu_start_secondary` and `locore.S`'s entry are what its machine half implements.
//!
//! ## Redesign
//! - LZ's `BootMp { start: unsafe fn(index, arg) }` (the boot protocol's start, `bsd`'s
//!   `bootarg_mp_start`: PSCI `CPU_ON` at `locore.S`'s entry with any `arg` its caller
//!   passed, the status printed and dropped) -> [`start_secondary`]: the checks above, the
//!   claim, the firmware's status as the result (the C's `return (status == PSCI_SUCCESS)`).

use core::ptr;

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
use crate::arch::current::mptramp as machine;
#[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
use crate::arch::current::start as machine;
#[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
use crate::cpu::smccc::{self, Conduit};
use crate::cpu::{CpuCore, MAXCPUS, by_number, curcpu};
#[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
use crate::dev::mmio::{Mmio, Untyped};
use crate::mem::kmbuf::{KmBuf, PageKind};
use crate::sync::slot::ReadMostly;

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub use crate::arch::current::mptramp::{StartMethod, start_page};

/// The size of the stack a secondary CPU starts on (`USPACE`, the C's `km_alloc(USPACE, ..)`):
/// what the caller allocates for [`ApStart::stack`].
pub const STACK: usize = machine::STACK_MIN;

/// The function a started CPU runs on its own stack, with interrupts masked, its core
/// installed (`curcpu()`) and the kernel's vector table: the caller's `cpu_init_secondary`.
pub type ApMain = fn(&'static CpuCore) -> !;

/// What a secondary CPU runs on: its core (attached), its stack (moved into `hal` for good,
/// wired, at least the machine's `USPACE`) and its `main`.
pub struct ApStart {
    /// The CPU's core, attached in the registry (`hal::cpu::attach`).
    pub core: &'static CpuCore,
    /// The CPU's kernel stack (`ci_el1_stkend`'s pages); its top is 16 bytes below its end.
    pub stack: KmBuf,
    /// What the CPU runs once it landed.
    pub main: ApMain,
}

/// How the firmware starts the CPU (the `/cpus` node's `enable-method`).
#[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
#[derive(Clone, Copy)]
pub enum StartMethod<'a> {
    /// `"psci"`: PSCI `CPU_ON` through `conduit`, `cpu_on` its id (psci(4)'s `sc_cpu_on`).
    Psci {
        /// psci(4)'s `sc_callfn`.
        conduit: Conduit,
        /// The `CPU_ON` function id.
        cpu_on: u32,
    },
    /// `"spin-table"`: the CPU spins on its release address until the entry point is written
    /// there. `release` maps the page that holds it (non-cacheable, the C's
    /// `PMAP_CACHE_CI`), `offset` is the address's offset in it.
    SpinTable {
        /// The release address's page, mapped by the caller.
        release: &'a Mmio<Untyped>,
        /// The release address's offset in `release` (8-byte aligned).
        offset: usize,
    },
}

/// Why a CPU was not started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartError {
    /// The `cpu_on` id is not PSCI's `CPU_ON` (in either width) nor a 0.1 node's.
    NotCpuOn,
    /// The core is not the registry's (`attach`) under its number.
    NotAttached,
    /// The core is the running CPU's, installed on another CPU, or was started before.
    CoreInUse,
    /// The stack is pageable or smaller than the machine's `USPACE`.
    Stack,
    /// The release address does not lie, 8-byte aligned, inside the spin table's mapping.
    BadRelease,
    /// The kernel's tables are not up (no `TTBR1_EL1`, no identity table, an address with no
    /// translation): a start before the pmap's bootstrap.
    NotMapped,
    /// The running CPU has no core installed (`set_current` has not run on the boot CPU):
    /// a core started now could be installed on this CPU next.
    NotInstalled,
    /// amd64: no page below 640 KB was kept for the other processors, or this one's local APIC cannot
    /// send commands yet.
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    NoStartPage,
    /// amd64: another processor is being started.
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    Busy,
    /// amd64: it did not come in a second, and was stopped again.
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    NoAnswer,
    /// The firmware refused: PSCI's status (`PSCI_INVALID_PARAMETERS`, `PSCI_ALREADY_ON`, ...).
    Firmware(i32),
}

/// `PSCI_SUCCESS`: the status of a start the firmware accepted (0 for a spin table's release
/// too).
const PSCI_SUCCESS: i32 = 0;

/// A started core's own: its `main` and the stack it runs on, kept for good.
struct ApSlot {
    /// What the core's landing calls.
    main: ApMain,
    /// The core's stack: owned here so that nothing frees it while the CPU runs on it.
    _stack: KmBuf,
}

/// The claims, by CPU number: `Some` from the start (and for good once it succeeded). The
/// number names one core for good: `attach` refuses a core attached before and a number
/// attached before, so a claim cannot be moved to another number by renumbering its core.
static AP_SLOTS: ReadMostly<[Option<ApSlot>; MAXCPUS]> = ReadMostly::new([const { None }; MAXCPUS]);

/// Whether `how` may reach the firmware: a `CPU_ON` id, a release offset inside its mapping.
#[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
fn method_ok(how: &StartMethod<'_>) -> Result<(), StartError> {
    match *how {
        StartMethod::Psci { cpu_on, .. } if smccc::is_cpu_on(cpu_on) => Ok(()),
        StartMethod::Psci { .. } => Err(StartError::NotCpuOn),
        StartMethod::SpinTable { release, offset } => {
            let fits = offset
                .checked_add(size_of::<u64>())
                .is_some_and(|end| end <= release.len());
            if fits && offset.is_multiple_of(size_of::<u64>()) {
                Ok(())
            } else {
                Err(StartError::BadRelease)
            }
        }
    }
}

/// `cpu_start_secondary(ci, method, data)`: starts the CPU the firmware calls `hwid` (the
/// `/cpus` node's `reg`) by `how`, to run `ap.main(ap.core)` on `ap.stack`. On an error the
/// claim is released and the stack freed, but for a CPU that did not answer (amd64's
/// `NoAnswer`); on success both are the CPU's for good. `Ok` means
/// the firmware accepted the start (PSCI's `PSCI_SUCCESS`; a spin table's release is
/// written), not that the CPU arrived: that is the caller's handshake.
pub fn start_secondary(hwid: u64, how: StartMethod<'_>, ap: ApStart) -> Result<(), StartError> {
    #[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
    method_ok(&how)?;
    if !crate::cpu::installed_here() {
        return Err(StartError::NotInstalled);
    }
    let ApStart { core, stack, main } = ap;
    let n = core.number();
    if !by_number(n).is_some_and(|c| ptr::eq(c, core)) {
        return Err(StartError::NotAttached);
    }
    // The running CPU's core, and any core installed on a CPU (the boot CPU's, which no
    // claim of this module records): two CPUs on one core would share its owner word.
    if ptr::eq(core, curcpu()) || crate::cpu::is_installed(core) {
        return Err(StartError::CoreInUse);
    }
    if stack.kind() != PageKind::Wired || stack.len() < machine::STACK_MIN {
        return Err(StartError::Stack);
    }
    // `ci_el1_stkend = kstack + USPACE - 16`: the pages stay where they are when the buffer
    // moves into the slot.
    let stack_top = stack.as_ptr().addr() + stack.len() - 16;
    AP_SLOTS.update(|slots| match &mut slots[n] {
        Some(_) => Err(StartError::CoreInUse),
        s @ None => {
            *s = Some(ApSlot {
                main,
                _stack: stack,
            });
            Ok(())
        }
    })?;
    // `return (status == PSCI_SUCCESS)`: the machine hands the firmware's status back as is.
    let r = match machine::start(n, hwid, &how, core, stack_top) {
        Ok(PSCI_SUCCESS) => Ok(()),
        Ok(status) => Err(StartError::Firmware(status)),
        Err(e) => Err(e),
    };
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    if r == Err(StartError::NoAnswer) {
        // Its tables and its stack are where that processor was told they are: they stay.
        return r;
    }
    if r.is_err() {
        // The claim is released and the stack freed (outside the cell).
        let old = AP_SLOTS.update(|slots| slots[n].take());
        drop(old);
    }
    r
}

/// `__asm volatile("dsb sy; sev")`: the caller's stores (a `CPUF_*` flag) complete, then
/// every CPU waiting in [`event_wait`] wakes (the handshake of `cpu_boot_secondary` and
/// `cpu_init_secondary`).
#[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
pub fn event_publish() {
    machine::dsb_sy(true);
}

/// `__asm volatile("wfe")`: waits for an event ([`event_publish`]) or an interrupt; it may
/// also return at once, so the caller re-reads its flag in a loop.
#[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
pub fn event_wait() {
    machine::wfe();
}

/// The running CPU was let go by the boot CPU: its zone mark ([`crate::boot`]), and whether this
/// image must stop it here (`--boot-die`, feature `qemu`; `false` in any other).
pub fn stops_after_go() -> bool {
    crate::boot::zone(crate::boot::Zone::ApGo)
}

/// Whether `core` is claimed (started, or being started): `set_current` refuses to install
/// it.
pub(crate) fn claimed(core: &CpuCore) -> bool {
    let n = core.number();
    by_number(n).is_some_and(|c| ptr::eq(c, core)) && AP_SLOTS.read()[n].is_some()
}

/// The landing's lookup: the registered core whose word the entry passed, and the `main` its
/// claim holds; `None` (the CPU parks) when the word names no registered core or no claimed
/// one.
#[cfg_attr(
    not(target_os = "none"),
    allow(
        dead_code,
        reason = "a machine's landing alone calls it outside the tests"
    )
)]
pub(crate) fn landing(core_word: usize) -> Option<(&'static CpuCore, ApMain)> {
    let core = crate::cpu::cores().find(|c| c.word() == core_word)?;
    let main = AP_SLOTS.read()[core.number()].as_ref()?.main;
    Some((core, main))
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use std::boxed::Box;
    use std::cell::RefCell;
    use std::vec::Vec;

    use crate::cpu::attach;
    use crate::cpu::smccc::set_firmware;

    std::thread_local! {
        static SEEN: RefCell<Vec<(Conduit, u32, u64, u64, u64)>> = const { RefCell::new(Vec::new()) };
        static ANSWER: core::cell::Cell<u64> = const { core::cell::Cell::new(0) };
    }

    fn fake(c: Conduit, fid: u32, a1: u64, a2: u64, a3: u64) -> u64 {
        SEEN.with(|s| s.borrow_mut().push((c, fid, a1, a2, a3)));
        ANSWER.with(core::cell::Cell::get)
    }

    fn never(_: &'static CpuCore) -> ! {
        unreachable!("a host test never lands a CPU")
    }

    /// A core of its own, attached at `n` (distinct per test: the registry is the process's).
    fn core_at(n: usize) -> &'static CpuCore {
        let c: &'static CpuCore = Box::leak(Box::new(CpuCore::new()));
        attach(c, n);
        c
    }

    fn stack(len: usize) -> KmBuf {
        KmBuf::alloc_wired(crate::testutil::page_memory(), len, true).unwrap()
    }

    fn ap(core: &'static CpuCore) -> ApStart {
        ApStart {
            core,
            stack: stack(machine::STACK_MIN),
            main: never,
        }
    }

    fn psci(cpu_on: u32) -> StartMethod<'static> {
        StartMethod::Psci {
            conduit: Conduit::Hvc,
            cpu_on,
        }
    }

    fn seen() -> Vec<(Conduit, u32, u64, u64, u64)> {
        SEEN.with(|s| s.borrow_mut().drain(..).collect())
    }

    /// Every entry-point function but `CPU_ON`, in both widths, and a value call, are refused
    /// before anything is claimed or reaches the firmware.
    #[test]
    fn only_cpu_on_reaches_the_firmware() {
        set_firmware(Some(fake));
        let core = core_at(180);
        for fid in [
            0x8400_0001u32,
            0xc400_0001,
            0x8400_000c,
            0xc400_000c,
            0x8400_000e,
            0xc400_000e,
            0x8400_0000,
            0x8000_0000,
        ] {
            assert_eq!(
                start_secondary(1, psci(fid), ap(core)),
                Err(StartError::NotCpuOn),
                "{fid:#x}"
            );
        }
        assert!(seen().is_empty());
        assert!(landing(core.word()).is_none(), "nothing claimed");
        set_firmware(None);
    }

    /// `CPU_ON` in either width reaches the firmware once, with the hardware id, `hal`'s entry
    /// and record; a success keeps the claim, so a second start of the core is refused.
    #[test]
    fn cpu_on_passes_hal_s_entry_and_record_once() {
        set_firmware(Some(fake));
        ANSWER.with(|a| a.set(0));
        let core = core_at(181);
        assert_eq!(start_secondary(0x101, psci(0xc400_0003), ap(core)), Ok(()));
        let calls = seen();
        assert_eq!(calls.len(), 1);
        let (c, fid, target, entry, ctx) = calls[0];
        assert_eq!((c, fid, target), (Conduit::Hvc, 0xc400_0003, 0x101));
        assert_eq!(
            (entry, ctx),
            (machine::FAKE_ENTRY, machine::FAKE_RECORD + 181)
        );
        assert!(landing(core.word()).is_some_and(|(c, _)| ptr::eq(c, core)));
        assert_eq!(
            start_secondary(0x101, psci(0x8400_0003), ap(core)),
            Err(StartError::CoreInUse)
        );
        assert!(seen().is_empty());
        set_firmware(None);
    }

    /// A firmware error is the result, and releases the claim and the stack: the core may be
    /// started again.
    #[test]
    fn a_firmware_error_frees_the_claim_and_the_stack() {
        set_firmware(Some(fake));
        let core = core_at(182);
        let before = crate::testutil::pages_out();
        ANSWER.with(|a| a.set((-4i64) as u64)); // PSCI_ALREADY_ON
        assert_eq!(
            start_secondary(0x102, psci(0x8400_0003), ap(core)),
            Err(StartError::Firmware(-4))
        );
        assert_eq!(crate::testutil::pages_out(), before, "the stack was freed");
        assert!(landing(core.word()).is_none(), "the claim was released");
        ANSWER.with(|a| a.set(0));
        assert_eq!(start_secondary(0x102, psci(0x8400_0003), ap(core)), Ok(()));
        assert_eq!(seen().len(), 2);
        set_firmware(None);
    }

    /// The running CPU's own core, a core the registry does not hold under its number, and a
    /// pageable or short stack are refused without a firmware call.
    #[test]
    fn the_core_and_the_stack_are_checked() {
        set_firmware(Some(fake));
        let own = core_at(183);
        crate::cpu::set_current(own);
        assert_eq!(
            start_secondary(1, psci(0x8400_0003), ap(own)),
            Err(StartError::CoreInUse)
        );
        let stray: &'static CpuCore = Box::leak(Box::new(CpuCore::new()));
        assert_eq!(
            start_secondary(1, psci(0x8400_0003), ap(stray)),
            Err(StartError::NotAttached)
        );
        let core = core_at(184);
        let short = ApStart {
            core,
            stack: stack(machine::STACK_MIN - crate::testutil::page_memory().page_size()),
            main: never,
        };
        assert_eq!(
            start_secondary(1, psci(0x8400_0003), short),
            Err(StartError::Stack)
        );
        let pageable = ApStart {
            core,
            stack: KmBuf::alloc_pageable(crate::testutil::page_memory(), machine::STACK_MIN)
                .unwrap(),
            main: never,
        };
        assert_eq!(
            start_secondary(1, psci(0x8400_0003), pageable),
            Err(StartError::Stack)
        );
        assert!(seen().is_empty());
        set_firmware(None);
    }

    /// A core installed on another CPU (the boot CPU's, which no claim of this module
    /// records) is refused from every other CPU, before the firmware is called (B1 of c1's
    /// review: a second CPU on cpu0's core).
    #[test]
    fn a_core_installed_elsewhere_is_refused() {
        let boot = core_at(186);
        crate::cpu::set_current(boot);
        let other = core_at(187);
        let refused = std::thread::spawn(move || {
            set_firmware(Some(fake));
            crate::cpu::set_current(other);
            let r = start_secondary(0, psci(0x8400_0003), ap(boot));
            let calls = seen();
            set_firmware(None);
            (r, calls.len())
        })
        .join()
        .unwrap();
        assert_eq!(refused, (Err(StartError::CoreInUse), 0));
        assert!(landing(boot.word()).is_none(), "nothing claimed");
    }

    /// A started core cannot be renumbered and started again (the closing review of c1: the
    /// claim is keyed by the core's number, which `attach` now fixes for good): the second
    /// attach panics, the number stays, and a second start is refused.
    #[test]
    fn a_started_core_is_not_renumbered_and_started_again() {
        set_firmware(Some(fake));
        ANSWER.with(|a| a.set(0));
        let core = core_at(188);
        assert_eq!(start_secondary(0x188, psci(0x8400_0003), ap(core)), Ok(()));
        let again = std::panic::catch_unwind(|| attach(core, 189));
        assert!(again.is_err(), "a second attach of the core panics");
        assert_eq!(core.number(), 188);
        assert!(by_number(189).is_none());
        assert_eq!(
            start_secondary(0x189, psci(0x8400_0003), ap(core)),
            Err(StartError::CoreInUse)
        );
        assert_eq!(seen().len(), 1, "one CPU_ON only");
        set_firmware(None);
    }

    /// The converse of the installed-core check: a core claimed by a start is never installed
    /// (the third review of c1: started, then installed on the boot CPU, it would run on two
    /// CPUs).
    #[test]
    #[should_panic(expected = "was started on another CPU")]
    fn a_started_core_is_never_installed() {
        set_firmware(Some(fake));
        ANSWER.with(|a| a.set(0));
        let core = core_at(190);
        assert_eq!(start_secondary(0x190, psci(0x8400_0003), ap(core)), Ok(()));
        assert!(claimed(core));
        crate::cpu::set_current(core);
    }

    /// A PSCI 0.1 node's `cpu_on` is `CPU_ON`; its `cpu_suspend` is not.
    #[test]
    fn a_psci_0_1_cpu_on_is_cpu_on() {
        let ids = smccc::Psci01Ids {
            system_off: 0x9500_0008,
            system_reset: 0x9500_0009,
            cpu_off: 0x9500_0002,
            cpu_on: 0x9500_0003,
            cpu_suspend: 0x9500_0001,
        };
        assert!(smccc::is_cpu_on_with(0x9500_0003, Some(&ids)));
        assert!(!smccc::is_cpu_on_with(0x9500_0001, Some(&ids)));
        assert!(!smccc::is_cpu_on_with(0x9500_0003, None));
        assert!(smccc::is_cpu_on_with(0x8400_0003, Some(&ids)));
        assert!(!smccc::is_cpu_on_with(
            0,
            Some(&smccc::Psci01Ids::default())
        ));
    }

    /// A spin table's release must lie, aligned, inside its mapping (the mapping itself is
    /// arm64's: the host's direct map stands in for it on an aarch64 host).
    #[cfg(target_arch = "aarch64")]
    #[test]
    fn a_spin_table_release_is_checked_and_written() {
        use crate::dev::mmio::DevCache;
        #[repr(C, align(4096))]
        struct Page([u8; 4096]);
        let mapper = &crate::testutil::pmap_boot().mapper;
        let frame = Box::into_raw(Box::new(Page([0; 4096])));
        let pa = sysdefs::base::types::Paddr::new(frame.expose_provenance());
        let va = mapper.device_va(4096).unwrap();
        let m = mapper
            .map_device::<Untyped>(va, pa, 0, 4096, DevCache::Uncached)
            .unwrap();
        let core = core_at(185);
        for offset in [4092, 4096, 3] {
            let how = StartMethod::SpinTable {
                release: &m,
                offset,
            };
            assert_eq!(
                start_secondary(0x105, how, ap(core)),
                Err(StartError::BadRelease)
            );
        }
        let how = StartMethod::SpinTable {
            release: &m,
            offset: 0x18,
        };
        assert_eq!(start_secondary(0x105, how, ap(core)), Ok(()));
        assert_eq!(m.read_at::<u64>(0x18), machine::FAKE_ENTRY_SPIN);
        assert_eq!(machine::pending(), machine::FAKE_RECORD + 185);
        let _ = mapper.unmap_device(m);
    }
}
/* </TESTS> */

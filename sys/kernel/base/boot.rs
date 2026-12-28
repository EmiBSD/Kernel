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
 * Copyright (c) 2014 Patrick Wildt <patrick@blueri.se>
 * Copyright (c) 2021 Mark Kettenis <kettenis@openbsd.org>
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
//! `boot(9)` on arm64: how the system goes down once `reboot()` (or ddb's `boot reboot`)
//! asked it to: the file systems synced once, then a power-off, a halt or a reset as `howto`
//! (`<sys/reboot.h>`'s `RB_*`) says, by psci(4)'s functions in the kernel's two slots
//! (`kernel::base::reboot::{powerdownfn, cpuresetfn}`).
//!
//! Upstream: sys/arch/arm64/arm64/machdep.c @ 3ce1f3f79392
//! LZ: sys/arch/arm64/arm64/machdep.rs@e8249449d905
//!
//! The C's two labels are two functions: [`boot`]'s steps up to `haltsys`'s
//! `config_suspend_all` are `go_down`, `haltsys` from the halt message on is `haltsys`, and
//! `doreset` is `doreset`; `RB_RESET` jumps to the last, a cold system to the second's start.
//! amd64's `boot()` is `base/amd64/boot.rs` (N10.4.14): the C writes two functions (amd64's has an
//! ACPI S5 prologue, a halt IPI, `acpi_powerdown`, `cnpollc` and `cpu_reset`), not one skeleton
//! with hooks.
//!
//! ## Deviations
//! - Under feature `qemu`, the wait for a key after "The operating system has halted" is the
//!   emulator's exit with the failure status (`hal::cpu::qemu::exit`), which `xtask smoke`
//!   checks after a panic (LZ's, kept).
//! - With no thread on the CPU, which the C cannot have there (`reboot`'s `KASSERT` covers it
//!   only under `diagnostic`), the sync is skipped (LZ's, kept).
//! - arm64 writes no dump for savecore(8) to read (below).
//!
//! ## Redesign
//! - N7.boot9: LZ's `boot()` of `bsd`'s `arch/arm64/arm64/machdep.rs` is the kernel's, generic over
//!   the process glue for `vfs_shutdown(curproc)` (`G::with_curproc`); `reboot` calls it directly.
//!   `waittime` moves with it ([`WAITTIME`]); `cold` and `boothowto` are `kernel::base::reboot`'s.
//! - `resettodr()` (LZ: `unported!`, its routine ported, `kern_time.rs`) is the kernel's
//!   (`kernel::time::resettodr`): the time written once to the best clock chip (on QEMU
//!   efi0's `SetTime`) when the system syncs on the way down and the time is not bad.
//! - `if_downall()` (LZ: `unported!`, its routine ported, `if_.rs`) is the kernel's
//!   (`kernel::net::if_::if_downall`): every interface that is up is taken down and its
//!   driver told (`SIOCSIFFLAGS`), under the net lock, after a non-cold panic too, as the C.
//! - `uvm_shutdown()` (LZ: `unported!`; `bsd`'s `vm_bsd.rs` had it) is the kernel's
//!   (`kernel::vm::page::uvm_shutdown`, `smr_flush`): a sleep until the SMR thread ran a
//!   grace period, nothing after a panic or in ddb. Then `splhigh()`, which LZ left as a
//!   comment ("M4"): interrupts blocked from here to the end, never lowered (the guard is
//!   kept in `boot`'s frame), so the power-down handlers that follow poll, as `cold = 1`
//!   tells them.
//! - `dumpsys()` and `dumpconf()`, which LZ never ported (it reported `dumpsys` here and
//!   `dumpconf (machdep.c)` in arm64's `autoconf.rs` as unported), are written from the C
//!   (`arm64/machdep.c:511-779`, the user's U19 and U25 of 2026-11-28): `dumpconf`, which is
//!   [`dump`](super::dump)'s for every machine since N10.4.10 (as `dumpsys` since N10.4.14), asks the
//!   dump partition's size once at boot (`bdevsw[].d_psize`, the device
//!   switch's `bdev_psize`) and places the dump at its end; `dumpsys` (`RB_DUMP`: a panic, ddb's
//!   `boot dump`/`boot crash`) asks again while `dumpsize` is 0, which on arm64 it always is:
//!   `cpu_dump_mempagecnt` returns 0, `cpu_dump` is `ENOSYS` (its header build and write are
//!   `#if 0` in the C) and the memory loop is `#if 0`, so arm64's C writes no page of memory
//!   and prints "dump to dev M,m not possible" (nothing without a dump device), as real
//!   OpenBSD 8.0 does. Every line of the C after that test is kept, unreached as there. The
//!   dump that writes memory is amd64's alone (`base/amd64/dump.rs`).
//! - `config_suspend_all(DVACT_POWERDOWN)` (LZ: `unported!`, its routine ported,
//!   `subr_autoconf.rs`) is the kernel's (`kernel::dev::autoconf`): every device under
//!   mainbus told the system powers down (sd(4) flushes a dirty cache and, with
//!   `RB_POWERDOWN` in `boothowto`, stops the disk; pci(4) puts its functions in their
//!   lowest power state where acpi(4) asked it to), on the cold path too (the user's U20:
//!   as the C, over a tree a panic may have cut in the middle of an attach); its answer is
//!   ignored, as the C's.
//! - `doreset` ends in the C's `for (;;) continue;` where LZ parked the CPU with `bsd`'s
//!   `Machine::halt` (a masked `wfi`): reached only when the reset failed.

use core::sync::atomic::{AtomicI32, Ordering};
use sysdefs::base::errno::Errno;
use sysdefs::base::types::{Daddr, Dev};
use sysdefs::proc::reboot::{
    RB_DUMP, RB_HALT, RB_NOSYNC, RB_POWERDOWN, RB_RESET, RB_TIMEBAD, RB_USERREQ,
};

use hal::cpu::intr::{SplGuard, splhigh};

use super::dump::dumpsys;
use super::prf::printf;
use super::reboot::{BOOTHOWTO, COLD, cpuresetfn, powerdownfn};
use crate::dev::autoconf::config_suspend_all;
use crate::dev::device::DVACT_POWERDOWN;
use crate::fs::subr::vfs_shutdown;
use crate::net::if_::if_downall;
use crate::proc::ProcGlue;
use crate::time::clock::delay;
use crate::time::resettodr;
use crate::vm::page::uvm_shutdown;

/// `waittime`: below zero until the file systems were synced on the way down, so a `boot`
/// entered again (a panic inside the sync) does not sync twice.
static WAITTIME: AtomicI32 = AtomicI32::new(-1);

/// `boot(9)`: halts, powers off or resets the machine as `howto` says. Never returns.
pub fn boot<G: ProcGlue>(howto: i32) -> ! {
    if howto & RB_RESET != 0 {
        doreset()
    }
    // The spl the way down raised, if it did, is never lowered: the guard lives in this
    // frame, which does not return.
    let (howto, _spl) = go_down::<G>(howto);
    haltsys(howto)
}

/// `boot` from its start to `haltsys`'s `config_suspend_all` included: on a cold system only
/// `RB_HALT` (unless the user asked) and the devices' power-down; otherwise the flags kept,
/// the sync once, the clock chip, the interfaces, SMR, the spl, `cold` and the dump first.
/// The `howto` to end with, and the raised spl's guard for the caller to keep.
fn go_down<G: ProcGlue>(howto: i32) -> (i32, Option<SplGuard>) {
    let mut howto = howto;
    let spl = if COLD.load(Ordering::Relaxed) {
        if howto & RB_USERREQ == 0 {
            howto |= RB_HALT;
        }
        None
    } else {
        BOOTHOWTO.store(howto, Ordering::Relaxed);
        if howto & RB_NOSYNC == 0 && WAITTIME.load(Ordering::Relaxed) < 0 {
            WAITTIME.store(0, Ordering::Relaxed);
            G::with_curproc(|p| {
                if let Some(p) = p {
                    vfs_shutdown(p);
                }
            });

            if howto & RB_TIMEBAD == 0 {
                resettodr();
            } else {
                printf(format_args!("WARNING: not updating battery clock\n"));
            }
        }
        if_downall();

        uvm_shutdown();
        let spl = splhigh();
        COLD.store(true, Ordering::Relaxed);

        if howto & RB_DUMP != 0 {
            dumpsys::<G>(cpu_dump);
        }
        Some(spl)
    };

    // haltsys:
    let _ = config_suspend_all(DVACT_POWERDOWN);
    (howto, spl)
}

/// `haltsys`, from the halt on: with `RB_HALT` the power-off `RB_POWERDOWN` asks for, then
/// the halt message and a key; then `doreset`.
fn haltsys(howto: i32) -> ! {
    if howto & RB_HALT != 0 {
        if howto & RB_POWERDOWN != 0 {
            printf(format_args!("\nAttempting to power down...\n"));
            delay(500_000);
            if let Some(powerdown) = powerdownfn() {
                powerdown();
            }
        }

        printf(format_args!("\n"));
        printf(format_args!("The operating system has halted.\n"));
        printf(format_args!("Please press any key to reboot.\n\n"));
        #[cfg(feature = "qemu")]
        {
            hal::cpu::qemu::exit(hal::cpu::qemu::ExitStatus::Failure)
        }
        #[cfg(not(feature = "qemu"))]
        {
            let _ = hal::cons::cngetc();
        }
    }
    doreset()
}

/// `doreset`: the machine's reset, then, if it returned, a spin for ever.
fn doreset() -> ! {
    printf(format_args!("rebooting...\n"));
    delay(500_000);
    if let Some(cpureset) = cpuresetfn() {
        cpureset();
    }
    printf(format_args!("reboot failed; spinning\n"));
    loop {
        core::hint::spin_loop();
    }
}

/// What arm64 writes of a dump: `cpu_dump()`'s headers, which its C builds in a block and does not
/// write (`#if 0`), answering `ENOSYS`, so nothing is built here either; and no memory, whose loop
/// is `#if 0` too. `dumpsys` never comes to it: a dump of no page is not possible.
fn cpu_dump(_dev: Dev, _dumplo: Daddr) -> Result<(), Errno> {
    Err(Errno::ENOSYS)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // `boot` itself never returns and ends in the process-wide reset slot: its steps before
    // the end (`go_down`) are tested here; the warm order (sync, clock chip, interfaces, SMR,
    // spl) is read against machdep.c:408-463 and run by the smokes.

    use super::*;
    use crate::base::dump::{DUMPLO, DUMPSIZE};
    use crate::dev::disk::DUMPDEV;
    use crate::fs::testfs::{self, TestGlue};
    use crate::testutil;
    use sysdefs::base::param::NODEV;
    use sysdefs::base::types::makedev;

    /// A cold system (`cold` is still set in the kernel's test process: nothing clears it)
    /// goes straight to `haltsys` (machdep.c:413-416): `RB_HALT` added unless the user asked,
    /// `boothowto` and `waittime` untouched, no spl raised; `haltsys`'s
    /// `config_suspend_all(DVACT_POWERDOWN)` (:440) still tells every device under mainbus,
    /// once each, a bus after its children.
    #[test]
    fn a_cold_system_halts_unless_the_user_asked_and_keeps_its_flags() {
        let (_machine, _child, kids) = crate::dev::autoconf::tests::powerdown_machine();
        assert!(COLD.load(Ordering::Relaxed));
        let howto_before = BOOTHOWTO.load(Ordering::Relaxed);
        let (howto, spl) = go_down::<TestGlue>(RB_DUMP);
        assert_eq!(howto, RB_DUMP | RB_HALT);
        assert!(spl.is_none());
        let pd = DVACT_POWERDOWN;
        assert_eq!(
            crate::dev::autoconf::tests::take_log(),
            [
                std::format!("activate tpc0 {pd}"),
                std::format!("activate tpc1 {pd}"),
                std::format!("activate tpc2 {pd}"),
                std::format!("activate tpd0 {pd}"),
            ]
        );
        let (howto, spl) = go_down::<TestGlue>(RB_USERREQ);
        assert_eq!(howto, RB_USERREQ);
        assert!(spl.is_none());
        assert_eq!(BOOTHOWTO.load(Ordering::Relaxed), howto_before);
        assert_eq!(WAITTIME.load(Ordering::Relaxed), -1);
        drop(kids);
    }

    /// arm64 has no dump: a dump device that has room for the headers is said to be no place for one,
    /// and what would write them answers `ENOSYS`.
    #[test]
    fn dumpsys_cannot_dump() {
        let (_g, _p) = testfs::test_thread();
        testfs::set_psize(1000);
        DUMPLO.store(0, Ordering::Relaxed);
        DUMPSIZE.store(0, Ordering::Relaxed);
        DUMPDEV.store(makedev(4, 17), Ordering::Relaxed);

        let line = "\ndump to dev 4,17 not possible\n";
        let before = testutil::printf_count_here(line);
        dumpsys::<TestGlue>(cpu_dump);
        assert_eq!(testutil::printf_count_here(line), before + 1);
        assert_eq!(DUMPLO.load(Ordering::Relaxed), 999);
        assert_eq!(cpu_dump(makedev(4, 17), 999), Err(Errno::ENOSYS));
        DUMPDEV.store(NODEV, Ordering::Relaxed);
        DUMPLO.store(0, Ordering::Relaxed);
    }
}
/* </TESTS> */

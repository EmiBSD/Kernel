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
 * Copyright (c) 1996, 1997, 1998, 2000 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Charles M. Hannum and by Jason R. Thorpe of the Numerical Aerospace
 * Simulation Facility, NASA Ames Research Center.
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

/*-
 * Copyright (c) 1982, 1987, 1990 The Regents of the University of California.
 * All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * William Jolitz.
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
 *	@(#)machdep.c	7.4 (Berkeley) 6/3/91
 */
/* </LICENSES> */

/* <CODE> */
//! boot(9) on amd64: how the machine stops, by whoever asks (`reboot(2)`, `panic(9)`, ddb, the power
//! button), `cpu_reset`, its last act; and the memory that a crash dump goes through
//! ([`DUMPMEM`]).
//!
//! Upstream: sys/arch/amd64/amd64/machdep.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/machdep.rs@e8249449d905
//!
//! [`boot`] has the C's three parts. The way down ([`go_down`]) writes what the disks do not have yet,
//! once, unless `RB_NOSYNC` or a machine that never finished starting says no, and tells every
//! device; `haltsys` powers off or waits for a key on the console; `doreset` resets the machine, by
//! the first of `cpu_reset`'s ways that it obeys.
//!
//! ## Deviations
//! - Under feature `qemu`, the wait for a key after "The operating system has halted" is the
//!   emulator's exit with the failure status, which the smokes read as a panic's (arm64's, too).
//! - With no thread on the CPU the disks are not synced (`OPENBSD_BUGS` row 1742). `reboot` asserts
//!   that there is one under feature `diagnostic`; without it, it comes here.
//! - While the devices are told that the power goes, the lock of acpi(4)'s interpreter and those of the
//!   PCI buses' lists and bridges are waited for a second at most, all together ([`LAST_WAIT`]): what
//!   needs one that does not come is left out. The drivers' own locks are asked for as always.
//! - [`dumpsys`] is a gap: it says so.
//! - A processor that answers no interrupt is not waited for either ([`going_down`]): 2^31
//!   cycles, a second or two at most, for the first answer that does not come, and then for none. All
//!   are still told of the pages that the devices' power-down unmaps, and to stop, for when they wake.
//!
//! ## Redesign
//! - As arm64's (`kernel::base::boot`): its two labels are functions, and the level that the way down
//!   raised is a guard in the frame of [`boot`], which never returns. Its reset comes with no line
//!   when it fails, since its last way cannot.
//! - `cpu_reset` leaves the kernel's IDT alone: the processor is given an empty one (`hal`'s
//!   `triple_fault`, `OPENBSD_BUGS` row 1741).
//! - LZ had `resettodr`, `if_downall`, `uvm_shutdown` and `config_suspend_all` as
//!   stubs; they are the kernel's here, as on arm64.
//! - `dumpconf` is every machine's ([`base::dump`](crate::base::dump)). `dumpmem_paddr` and
//!   `dumpmem_sz` are one record, set once; `dumpmem_vaddr` is its place in the direct map, which
//!   who copies a page asks `hal` for.

use core::sync::atomic::{AtomicI32, Ordering};

use hal::cpu::intr::{SplGuard, splhigh};
use hal::cpu::intr_disable;
use hal::cpu::ipi::{X86_IPI_HALT, going_down, x86_broadcast_ipi};
use hal::dev::mmio::{Reg, RegBlock};
use hal::sync::once::OnceStatic;
use sysdefs::base::types::Paddr;
use sysdefs::proc::reboot::{
    RB_DUMP, RB_HALT, RB_NOSYNC, RB_POWERDOWN, RB_RESET, RB_TIMEBAD, RB_USERREQ,
};

use crate::base::prf::{printf, unported};
use crate::base::reboot::{BOOTHOWTO, COLD, LAST_WAIT, cpuresetfn};
use crate::base::sysctl::LID_ACTION;
use crate::dev::acpi::acpi::{ACPI_ENABLED, acpi_powerdown, acpi_softc};
use crate::dev::acpi::acpireg::ACPI_STATE_S5;
use crate::dev::autoconf::config_suspend_all;
use crate::dev::device::DVACT_POWERDOWN;
use crate::dev::pio::{self, Chip};
use crate::fs::subr::vfs_shutdown;
use crate::net::if_::if_downall;
use crate::proc::ProcGlue;
use crate::time::clock::delay;
use crate::time::resettodr;
use crate::vm::page::uvm_shutdown;

/// `waittime`: below zero until the disks were synced on the way down, so a `boot` entered again (a
/// panic inside the sync) does not sync twice.
static WAITTIME: AtomicI32 = AtomicI32::new(-1);

/// The keyboard controller's command port (`KBCMDP`).
struct KbdCommand;

impl RegBlock for KbdCommand {
    const SIZE: usize = 1;
}

/// The port.
const COMMAND: Reg<KbdCommand, u8> = Reg::new(0);
/// `KBC_PULSE0`: the controller pulses its output 0.
const PULSE0: u8 = 0xfe;

/// Memory below 4 GB that a dump's pages go through, on a machine that has pages above.
#[derive(Clone, Copy, Debug)]
pub struct DumpMem {
    /// `dumpmem_paddr`.
    pub paddr: Paddr,
    /// `dumpmem_sz`: its bytes, whole pages, at most `MAXPHYS`.
    pub size: usize,
}

/// The machine's: `init_x86_64` takes it out of the memory, for good. `dumpsys` reads it.
pub static DUMPMEM: OnceStatic<DumpMem> = OnceStatic::new();

/// `boot(9)`: halts, powers off or resets the machine as `howto` says. Never returns.
pub fn boot<G: ProcGlue>(howto: i32) -> ! {
    if howto & RB_POWERDOWN != 0 {
        if let Some(sc) = acpi_softc() {
            sc.sc_state.store(ACPI_STATE_S5.into(), Ordering::Relaxed);
        }
        // A lid that closes now does nothing.
        LID_ACTION.store(0, Ordering::Relaxed);
    }
    if howto & RB_RESET != 0 {
        doreset()
    }
    // The level that the way down raised is never lowered: the guard lives in this frame.
    let (howto, _spl) = go_down::<G>(howto);
    haltsys(howto)
}

/// `boot` as far as the devices' power-down: on a cold system `RB_HALT`, unless the user asked, and
/// nothing else first; on another the flags kept, the disks synced and the clock chip set, once, the
/// interfaces down, the level raised, `cold` and the dump. The `howto` to end with, and the level: the
/// other processors have been told to stop.
fn go_down<G: ProcGlue>(howto: i32) -> (i32, Option<SplGuard>) {
    let mut howto = howto;
    let spl = if COLD.load(Ordering::Relaxed) {
        // If the system is cold, just halt, unless the user explicitly asked for reboot.
        if howto & RB_USERREQ == 0 {
            howto |= RB_HALT;
        }
        None
    } else {
        BOOTHOWTO.store(howto, Ordering::Relaxed);
        if howto & RB_NOSYNC == 0 && WAITTIME.swap(0, Ordering::Relaxed) < 0 {
            G::with_curproc(|p| {
                if let Some(p) = p {
                    vfs_shutdown(p);
                }
            });
            // If we've been adjusting the clock, the todr will be out of synch; adjust it now.
            if howto & RB_TIMEBAD == 0 {
                resettodr();
            } else {
                printf(format_args!("WARNING: not updating battery clock\n"));
            }
        }
        going_down();
        if_downall();

        uvm_shutdown();
        let spl = splhigh();
        COLD.store(true, Ordering::Relaxed);

        if howto & RB_DUMP != 0 {
            dumpsys();
        }
        Some(spl)
    };

    // haltsys:
    LAST_WAIT.start();
    let _ = config_suspend_all(DVACT_POWERDOWN);
    x86_broadcast_ipi(X86_IPI_HALT);
    (howto, spl)
}

/// `haltsys`, from the halt on: with `RB_HALT` the power off that `RB_POWERDOWN` asks for or, on a
/// machine that does not do it, the message and a key; then `doreset`.
fn haltsys(howto: i32) -> ! {
    if howto & RB_HALT != 0 {
        if ACPI_ENABLED.load(Ordering::Relaxed) != 0 {
            delay(500_000);
            if howto & RB_POWERDOWN != 0 {
                acpi_powerdown();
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
            use crate::dev::cons::{cngetc, cnpollc};

            cnpollc(true); // for proper keyboard command handling
            let _ = cngetc();
            cnpollc(false);
        }
    }
    doreset()
}

/// `doreset`. `cpureset_delay` is 0, as GENERIC has it: no `option CPURESET_DELAY`.
fn doreset() -> ! {
    // Not every way here is by `go_down`, and a driver's reset may unmap a page.
    going_down();
    printf(format_args!("rebooting...\n"));
    cpu_reset()
}

/// `cpu_reset()`: the machine starts again from its firmware: by what a driver knows (acpi(4)'s reset
/// register), else by the keyboard controller, else by a fault that the processor cannot deliver.
fn cpu_reset() -> ! {
    // Asked for before the interrupts are masked: its lock lowers the level again.
    let by_driver = cpuresetfn();
    let _masked = intr_disable();

    if let Some(reset) = by_driver {
        reset();
    }

    // The keyboard controller has 4 random output pins, one of which is connected to the RESET
    // pin on the CPU in many PCs. We tell the keyboard controller to pulse this line a couple of
    // times.
    let kbc = pio::chip::<KbdCommand>(Chip::KbdCommand);
    for _ in 0..2 {
        kbc.write(COMMAND, PULSE0);
        delay(100_000);
    }

    #[cfg(target_arch = "x86_64")]
    hal::cpu::triple_fault();
    #[cfg(not(target_arch = "x86_64"))]
    crate::assert::kpanic(format_args!("cpu_reset: the host is not reset"))
}

/// `dumpsys()`: the memory written to the dump device (`RB_DUMP`: a panic's way down, ddb's `boot dump`
/// and `boot crash`).
fn dumpsys() {
    let _ = unported!("amd64 gap N10.4.14: dumpsys, no crash dump is written");
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // `boot` never returns: its steps before the end are tested here. The warm order is read
    // against the C and run by the smokes, and so are the ways to reset.

    use super::*;
    use crate::base::reboot::last_wait_test_reset;
    use crate::dev::autoconf::tests::{powerdown_machine, take_log};
    use crate::fs::testfs::TestGlue;

    /// A cold system (as the test process is, always) goes straight to the halt, unless the user
    /// asked for the reboot: nothing synced, dumped or kept, no level raised, and every device
    /// told that the power goes, a bus after its children.
    #[test]
    fn a_cold_system_halts_unless_the_user_asked() {
        let (_machine, _child, _kids) = powerdown_machine();
        let _wait = last_wait_test_reset();
        assert!(COLD.load(Ordering::Relaxed));
        let kept = BOOTHOWTO.load(Ordering::Relaxed);
        for (howto, end) in [
            (0, RB_HALT),
            (RB_DUMP, RB_DUMP | RB_HALT),
            (RB_NOSYNC | RB_USERREQ, RB_NOSYNC | RB_USERREQ),
        ] {
            let (howto, spl) = go_down::<TestGlue>(howto);
            assert_eq!(howto, end);
            assert!(spl.is_none());
            let told = ["tpc0", "tpc1", "tpc2", "tpd0"]
                .map(|dev| std::format!("activate {dev} {DVACT_POWERDOWN}"));
            assert_eq!(take_log(), told);
        }
        assert_eq!(BOOTHOWTO.load(Ordering::Relaxed), kept);
        assert_eq!(WAITTIME.load(Ordering::Relaxed), -1);
    }

    /// The pulse's byte and its port are the C headers', read from `$OPENBSD_SRC`.
    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn the_reset_pulse_matches_reference() {
        use crate::reftest::{defines, int};

        let i8042 = defines("sys/dev/ic/i8042reg.h");
        assert_eq!(int(&i8042, "KBC_PULSE0"), Some(PULSE0.into()));
        let isa = defines("sys/dev/isa/isareg.h");
        let port = int(&isa, "IO_KBD").unwrap() + int(&i8042, "KBCMDP").unwrap();
        assert_eq!(port, 0x64);
        assert_eq!(COMMAND.offset(), 0);
    }
}
/* </TESTS> */

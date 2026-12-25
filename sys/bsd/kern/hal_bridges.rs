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
//! `bsd`'s implementations of the `hal` runtime's bridges, and their registration.
//!
//! The runtime in `hal` (docs/ZERO_UNSAFE.md 0.1) names nothing of `bsd`: what it needs from
//! the code still here arrives as one `&'static dyn Trait` per bridge, registered once. This
//! file is those implementations: each method is one call into the legacy function of the same
//! name and nothing else (a bridge carries no logic, section 0.3.2), with the C's modes spelled
//! out; the console, `printf(9)` and `arc4random(9)` are the kernel's own, only registered
//! here; `Errno` is one type on both sides (`sysdefs::base::errno`, which `crate::sys::errno`
//! re-exports).
//! It writes no `unsafe` (decision 30: the memory bridges are safe traits). `pool(9)` and
//! `malloc(9)` are `hal`'s own since N9.2 and N9.3: what is left of them here is the call that
//! installs what both ask of the kernel (`kernel::base::pool::install`).
//!
//! They are registered in two groups around the machine's early init, both on the boot CPU,
//! before interrupts and before any other CPU runs:
//!
//! - [`hal_bridges_first`], the first thing the image does (`stand`'s `kernel_start`): what the
//!   early init itself may need and what reads nothing. The seven take-once tokens, so no other
//!   code can hold one; the console table, `printf(9)` and the debugger, so a line, a panic or
//!   `boot -d` before `main()` goes where it goes later.
//! - [`hal_bridges_register`], by `stand::start_kernel` after the early init and the banner and
//!   just before `main()`: the rest, whose users are initialised from `main()` (after `uvm_init`,
//!   `kmeminit` and the pools). The trap handlers wait on purpose: an early fault must end in the
//!   debugger, not in `uvm_fault` with no kernel map.
//!
//! That is the boot contract `hal`'s soundness rests on (`sys/hal/bridges.rs`,
//! `sys/hal/mem/trust.rs`): what `hal`'s allocators ask is the kernel's own, installed once.
//! The interrupt controller (`hal::cpu::intr::IntrHardware`) is no bridge since N7.2a3: the
//! kernel's GIC driver installs itself at its attach (`hal::cpu::intr::install`).
//! Registering does not call them; a bridge is used only by a piece whose subsystem is up.

use kernel::base::prf::KernPrintf;
use kernel::ddb::machine::KernDebugger;

/// The kernel's scheduler as `hal::sync::sleep`'s sleeps (`kernel::sched::KernelSleep`).
static KERNEL_SLEEP: kernel::sched::KernelSleep<crate::kern::proc_glue::BsdProcGlue> =
    kernel::sched::KernelSleep::new();
/// What `hal`'s trap code asks for a kernel-mode fault (`hal::cpu::trap::KernelFault`, N4.8b):
/// the kernel's answer, over its threads.
static KERNEL_TRAP: kernel::trap::KernelTrap<crate::kern::proc_glue::BsdProcGlue> =
    kernel::trap::KernelTrap::new();
/// The kernel's `printf(9)`, `log(9)` and `panic(9)`; `bsd` only registers them while the
/// kernel cannot (N9).
static KERN_PRINTF: KernPrintf<crate::kern::proc_glue::BsdProcGlue> = KernPrintf::NEW;
/// The first group (the module docs), before the machine reads what the loader left: nothing
/// here reads anything, takes a lock or needs `curcpu()`. A second call changes nothing: a
/// token stays with its holder and each slot keeps its first implementation.
pub fn hal_bridges_first() {
    // hal's one kcopy token, first in bsd's boot (a safe copy onto any kernel address its
    // holder names, N4.8b): no code of the forbid crates has run, and an earlier take by
    // anyone panics the boot here, so none can hold it. The ABI is
    // linked into the image (decision 47) but can neither take nor hold the token:
    // `abi-check` R6 refuses `abi` any path into `hal::user`; no function of `abi` runs
    // before the first system call (the ABI registers nothing: `entry` calls its handler on
    // a trap from user mode, long after this function returns with every take below done); any
    // later take gets `None`; and R5 refuses `abi` a static of interior mutability that
    // could keep one.
    kernel::file::uio::kcopy_take();
    // And mm(4) its own (hal::user::PhysKcopyToken, N9.7): /dev/mem's copies of physical memory.
    kernel::dev::arm64::mem::mem_kcopy_take();
    // And ddb's `call` its token (hal::cpu::trap::DbCallToken, U28: a call of any kernel
    // address, whose faults come back), taken here for the same reason: only the debugger's
    // operator names those addresses.
    kernel::ddb::command::db_call_take();
    // And the kernel's window leg of uiomove its own token (hal::user::WindowKcopyToken,
    // N5.9t1), taken by kernel::file::uio here for the same reason.
    kernel::file::uio::window_kcopy_take();
    // And the SCSI midlayer its data token (hal::user::XsKcopyToken, N7.10c, the user's F1):
    // the adapters' copies of a transfer's data the kernel has only as an address, taken
    // here for the same reason.
    kernel::dev::scsi::scsiconf::xs_kcopy_take();
    // And the buffer layer its data token (hal::user::BufKcopyToken, N7.12b, the user's F1):
    // a disk driver's copies of a busy buffer's data the kernel has only as an address
    // (BufRef::data_read/data_write), taken here for the same reason.
    kernel::fs::buf::buf_kcopy_take();
    // And the publisher of the interface addresses' storage (hal::ds::link::SaToken, N6.3a): the
    // kernel's interface layer copies what a link names, so only bsd's internet protocols,
    // which own that storage, may make one name it; taken here for the same reason.
    crate::net::if_var::sa_token_take();
    // The console (N7.9b1): the kernel's console table, whose `cn_tab` the machine's
    // attach code selects; `bsd` only registers it while the kernel cannot (N9).
    let _ = hal::bridges::register_console(&kernel::dev::cons::CONSOLE);
    let _ = hal::bridges::register_printf(&KERN_PRINTF);
    // ddb's entry (`db_ktrap`) for the machine's trap code: a panic or `boot -d` in the early
    // init enters it.
    let _ = hal::cpu::trap::install_debugger(&KernDebugger);
}

/// The second group (the module docs), once, before `main()`; a second call changes nothing.
pub fn hal_bridges_register() {
    let _ = hal::bridges::register_sleep(&KERNEL_SLEEP);
    // What `hal`'s pool(9) and malloc(9) ask of the kernel (their pages, the uptime, yield()),
    // before the first of either; installed here while the kernel cannot name the threads' glue
    // (N9.14).
    let _ = kernel::base::pool::install::<crate::kern::proc_glue::BsdProcGlue>();
    // What the machine's trap code asks for a kernel-mode fault (N4.8b), before the first
    // thread runs.
    let _ = hal::cpu::trap::install(&KERNEL_TRAP);
    // `arc4random(9)` (N7.13): the kernel's generator, which `hal`'s own users (the ASID
    // allocator) reach through the slot; `bsd` only registers it while the kernel cannot (N9).
    let _ = hal::bridges::register_random(&kernel::dev::rnd::RANDOM);
    // The start of every new thread and the kernel's own threads: `kernel::proc::fork` (N4.6a),
    // with what `fork` returns in a child, the ABI's constant (decision 56, E1).
    let _ = kernel::proc::fork::init::<crate::kern::proc_glue::BsdProcGlue>(
        abi::arch::current::CHILD_RETURN,
    );
    // The device switch (the machine's cdevsw[] and bdevsw[]) for the special files, before the
    // first device vnode (cdevvp of the console, the root's bdevvp).
    let _ = kernel::dev::arm64::conf::conf_init();
    // The system's identity, for kernel::base::sysctl's `kern.*` and `hw.*` strings.
    crate::kern::kern_sysctl::sysctl_register_legacy();
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::assert;

    use super::*;

    #[test]
    fn the_first_group_twice_changes_nothing() {
        // The doubles first (they take the kernel's four tokens and fill the printf slot, once
        // for the process): what a slot holds stays, whoever comes after.
        kernel::testutil::install();
        hal_bridges_first();
        // A token taken by somebody else would be a panic here.
        hal_bridges_first();
        // Its holders keep them with no accessor: they are gone from hal, and the calls
        // above would have panicked had anybody else taken them.
        assert!(hal::cpu::trap::DbCallToken::take().is_none());
        assert!(hal::user::KcopyToken::take().is_none());
        assert!(hal::user::WindowKcopyToken::take().is_none());
        assert!(hal::user::PhysKcopyToken::take().is_none());
        assert!(hal::bridges::register_console(&kernel::dev::cons::CONSOLE).is_err());
        assert!(hal::bridges::register_printf(&KERN_PRINTF).is_err());
    }
}
/* </TESTS> */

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
//! arm64 (aarch64) machine-dependent code: OpenBSD `sys/arch/arm64/`.
//!
//! Layout follows OpenBSD: `arm64/` for `.c`/`.S` ports (`locore`, `machdep`, `pmap`, `trap`),
//! `include/` for header ports (the arch-only drivers of `dev/` are the kernel's since
//! N7.11a, `kernel::dev::arm64`, and `conf/`'s tables since N9.1); the
//! linker script is `hal`'s (`sys/hal/arch/arm64/kernel.ld`).

#[allow(clippy::module_inception)] // OpenBSD's layout: sys/arch/arm64/arm64/
pub mod arm64;
pub mod include;

use crate::machine::proc::MachineProc;
use crate::machine::{BootInfo, Console, Cpu};
use hal::boot::LoaderArgs;

/// The arm64 implementation of the machine interface.
pub struct Machine;

impl Cpu for Machine {
    fn early_init(args: &LoaderArgs, boot: &BootInfo) -> Result<(), &'static str> {
        arm64::machdep::initarm(args, boot)
    }

    /// arm64's entry from efiboot (`machdep.rs`'s `getbootinfo`, the `/chosen` half of
    /// `initarm`).
    fn getbootinfo(args: &LoaderArgs) -> Result<BootInfo, &'static str> {
        arm64::machdep::getbootinfo(args)
    }

    fn cpu_startup() {
        arm64::machdep::cpu_startup()
    }
}

impl Console for Machine {
    fn consinit() {
        arm64::machdep::consinit()
    }
}

impl MachineProc for Machine {
    type Pcb = include::pcb::Pcb;
    const PCB_INIT: include::pcb::Pcb = include::pcb::Pcb::new();
}

/* </CODE> */

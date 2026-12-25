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
//! Host test double for the machine interface. Not an OpenBSD architecture.
//!
//! Compiled whenever `target_os != "none"` so that `cargo test` runs on macOS/Linux and the
//! compiler proves the `machine` contract is complete. It prints to stdout. It must not grow logic: behaviour belongs in `kern/`.
//!
//! Its console is a `ConsDev` entry of the kernel's console table that writes to stdout and
//! reads nothing, so what a test prints shows up with `--nocapture`.

use std::io::Write;

use crate::machine::proc::MachineProc;
use crate::machine::{BootInfo, Console, Cpu};
use hal::boot::LoaderArgs;

use crate::sys::types::Dev;

/// The host implementation of the machine interface.
pub struct Machine;

/// The host console device: writes to stdout, reads nothing.
struct HostCons;

/// The one host console.
static HOSTCONS: HostCons = HostCons;

/// The host console's entry in the console table.
static HOSTCN: kernel::dev::cons::ConsReg = kernel::dev::cons::ConsReg::new();

impl kernel::dev::cons::ConsDev for HostCons {
    fn getc(&self, _dev: Dev) -> i32 {
        0
    }

    fn putc(&self, _dev: Dev, c: i32) {
        // A failed write to stdout has nowhere to be reported; the console is best effort.
        let _ = std::io::stdout().write_all(&[c as u8]);
    }
}

/// The host's `struct pcb`: nothing.
#[derive(Default)]
pub struct HostPcb;

impl MachineProc for Machine {
    type Pcb = HostPcb;
    const PCB_INIT: HostPcb = HostPcb;
}

impl Cpu for Machine {
    fn early_init(_args: &LoaderArgs, _boot: &BootInfo) -> Result<(), &'static str> {
        Ok(())
    }

    /// The host is not booted.
    fn getbootinfo(_args: &LoaderArgs) -> Result<BootInfo, &'static str> {
        Err("getbootinfo: the host is not booted")
    }

    fn cpu_startup() {}
}

impl Console for Machine {
    fn consinit() {
        use kernel::dev::cons::{CN_LOWPRI, cn_register, cn_select};
        cn_select(cn_register(&HOSTCN, &HOSTCONS, CN_LOWPRI));
    }
}

/* </CODE> */

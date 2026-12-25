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
//! The machine's part of the boot as a trait: its early init and `cpu_startup`.
//!
//! What else `<machine/cpu.h>` and `<machine/cpufunc.h>` declare is `hal`'s and the kernel's:
//! the running processor and its interrupt mask are `hal::cpu`'s, `struct cpu_info` its
//! `CpuCore` with the kernel's `cpu(4)` record (`kernel::dev::arm64::cpu`), the clock
//! `kernel::time::clock`'s, `boot(9)` `kernel::base::boot`'s and the emulator's exit
//! `hal::cpu::qemu`'s.

use crate::machine::Machine;
use crate::machine::bootinfo::BootInfo;

use hal::boot::LoaderArgs;

/// The boot CPU, from the bootloader's hand-off through `cpu_startup`.
pub trait Cpu {
    /// Earliest machine setup, called once by the boot glue before anything prints: OpenBSD's
    /// `init_x86_64` / `initarm`, as far as they are ported. It brings up the message buffer and
    /// the console (`consinit`), so everything after it can `printf`. The error is a fixed
    /// message because there is nowhere to print it yet; the glue turns it into a failure exit.
    ///
    /// Once, on the boot CPU, after [`Cpu::getbootinfo`], whose answer `boot` is: only the boot
    /// has a `LoaderArgs`.
    fn early_init(args: &LoaderArgs, boot: &BootInfo) -> Result<(), &'static str>;

    /// `getbootinfo` (amd64's `machdep.c`): the boot facts from the machine's own boot
    /// protocol, OpenBSD's boot(8)/efiboot hand-over, for the boot glue
    /// (`sys/bsd/stand/bootarg.rs`), out of what `hal`'s entry took from the loader (`args`). The
    /// host is not booted: an error. The error is a fixed message: there is no console yet.
    ///
    /// Once, on the boot CPU, before [`Cpu::early_init`].
    fn getbootinfo(args: &LoaderArgs) -> Result<BootInfo, &'static str>;

    /// `cpu_startup`: machine-dependent startup once the VM system is up; `main` calls it
    /// after `uvm_init`. It prints the memory sizes; the exec and physio maps, the buffer
    /// cache and the descriptor tables join it in later milestones.
    fn cpu_startup();
}

/// `cpu_startup` on the selected machine.
pub fn cpu_startup() {
    Machine::cpu_startup()
}

/* </CODE> */

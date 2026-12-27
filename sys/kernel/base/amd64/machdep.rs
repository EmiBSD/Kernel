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

/*-
 * Copyright (c) 1990 The Regents of the University of California.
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
 *	@(#)vmparam.h	5.9 (Berkeley) 5/12/91
 */
/* </LICENSES> */

/* <CODE> */
//! amd64's `machdep.c`: the machine from the loader's hand-over to a kernel that prints
//! ([`init_x86_64`]), its consoles ([`consinit`]), its part of `main` ([`cpu_startup`]), its own
//! part of `sysctl(2)`, `machdep.*` ([`cpu_sysctl`]), and its numbers for the virtual memory
//! system ([`VM_MACHINE`]).
//!
//! Upstream: sys/arch/amd64/amd64/machdep.c @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/include/vmparam.h @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/amd64/consinit.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/machdep.rs@e8249449d905
//! LZ: sys/arch/amd64/include/vmparam.rs@e8249449d905
//! LZ: sys/arch/amd64/amd64/consinit.rs@e8249449d905
//!
//! **The order of the start.** `hal`'s `locore0.S` and landing have brought the boot CPU to long
//! mode with the direct map of the first 4 GB, copied boot(8)'s argument list and refused a
//! loader that is not boot(8) ("invalid /boot", "boot args too big"). Then [`init_x86_64`]: the
//! CPU's record, the message buffer, the I/O ports, the page size, the argument list, the console,
//! the boot banner. What the C does after the console, from the memory map to the interrupts, is
//! the next steps'.
//!
//! ## Deviations
//! - [`init_x86_64`] stops where this step does. Not here yet, each said where the kernel reaches
//!   it: the memory (N10.4.2: `bios_memmap`, `mem_cluster[]`, `pmap_bootstrap`, the EFI memory
//!   map), the descriptor tables and `boot -d` (N10.4.3), `cpu_init_msrs`, `cpu_set_vendor`
//!   (N10.4.5) and `i8254_startclock` (N10.4.8), which nothing before those steps asks for.
//! - [`cpu_startup`] is a gap (N10.4.2), [`cpu_sysctl`] another (N10.4.14) and `amd64_iopl`, the
//!   one operation of [`sysarch`], a third (N10.4.11).
//! - The version is printed before the memory is ([`memory_gap`]), so that the boot says what it
//!   is; `cpu_startup` prints it, as the C, once it runs.
//! - The message buffer is a static of `kernel::base::log`, as on arm64: what `init_x86_64` prints
//!   before its console is in `dmesg(8)`, lost in the C.
//! - A `BOOTARG_BOOTSR` is wiped by its own length, whatever it is, where the C wipes the size it
//!   expects.
//! - wsdisplay(4)'s console, the first of the C's `constab[]`, arrives with its drivers: on a
//!   machine whose loader chose the screen (`tty pc0`) there is no console yet, and what the
//!   kernel prints is in the message buffer alone.
//! - The records of the disks, the memory map, the checksum's length, the MAC address, the EFI
//!   tables and the microcode are left in `hal`'s copy of the list for the step that reads them.
//!
//! ## Redesign
//! - LZ's `init_x86_64` took a `BootInfo` that two loaders' readers filled. There is one loader:
//!   the function takes `hal`'s [`LoaderArgs`], which it consumes, so that it runs once is its
//!   type, as arm64's `initarm`. `base::init` calls either as `machine_init`.
//! - `getbootinfo` reads the list through `kernel::base::bootinfo`, which bounds each record; the
//!   globals it wrote are their owners' (`dev::ic::com`, `dev::disk`, `dev::softraid`,
//!   `base::panic`).
//! - `consinit`, empty in the C because `init_x86_64` has run `cninit`, is empty here too; LZ's
//!   attached COM1 without asking the loader.

use core::sync::atomic::Ordering;

use hal::arch::current::param::{MACHINE, USPACE};
use hal::boot::{LoaderArgs, Zone};
use hal::vm::uvmexp::UVMEXP;
use sysdefs::base::errno::Errno;
use sysdefs::base::param::PAGE_SIZE;
use sysdefs::base::types::Paddr;
use sysdefs::dev::biosvar::{
    BOOTARG_BOOTDUID, BOOTARG_BOOTSR, BOOTARG_CONSDEV, BOOTARG_DDB, BiosBootduid, BiosConsdev,
    BiosDdb,
};
use sysdefs::proc::amd64::AMD64_IOPL;
use sysdefs::proc::reboot::RB_KDB;

use crate::assert::kpanic;
use crate::base::bootinfo::{BootArgs, com_console};
use crate::base::log::initmsgbuf;
use crate::base::panic::DB_CONSOLE;
use crate::base::prf::{printf, unported};
use crate::base::reboot::BOOTHOWTO;
use crate::base::sysctl::SysctlReq;
use crate::base::vers;
use crate::dev::amd64::cpu;
use crate::dev::cons::{cn_tab, cninit};
use crate::dev::disk::set_bootduid;
use crate::dev::ic::com::{com_constab, comcons_set};
use crate::dev::pio::port_space_take;
use crate::dev::softraid::{sr_set_bootkey, sr_set_bootuuid};
use crate::vm::init::VmMachine;
use crate::vm::page::{SegPolicy, SegStrat, uvm_setpagesize};
use crate::vm::types::UvmConstraintRange;

/// `VM_PHYSSEG_MAX`: how many segments of physical memory there may be.
const VM_PHYSSEG_MAX: usize = 16;

/// `isa_constraint`: what an ISA device reaches, 16 MB.
static ISA_CONSTRAINT: UvmConstraintRange = UvmConstraintRange {
    ucr_low: Paddr::new(0),
    ucr_high: Paddr::new(0x00ff_ffff),
};

/// `dma_constraint`: what every device that does DMA reaches, 4 GB.
static DMA_CONSTRAINT: UvmConstraintRange = UvmConstraintRange {
    ucr_low: Paddr::new(0),
    ucr_high: Paddr::new(0xffff_ffff),
};

/// The machine's numbers for the virtual memory system (`vm::init::machine`).
pub const VM_MACHINE: VmMachine = VmMachine {
    ldpgsz: 4096,
    uspace: USPACE,
    uspace_align: 0,
    have_uspace_guard: true,
    dma_constraint: &DMA_CONSTRAINT,
    md_constraints: &[&ISA_CONSTRAINT, &DMA_CONSTRAINT],
    segs: SegPolicy {
        max: VM_PHYSSEG_MAX,
        strat: SegStrat::Bigfirst,
    },
};

/// `sys_sysarch`'s `switch` (`sys_machdep.c`): the operations amd64 has. The shared half has
/// refused a pledged process already.
pub fn sysarch(op: i32) -> Result<(), Errno> {
    match op {
        AMD64_IOPL => Err(unported!("amd64 gap N10.4.11: amd64_iopl")),
        _ => Err(Errno::EINVAL),
    }
}

/// `cpu_sysctl(name, namelen, ...)`: the machine-dependent variables, the names below
/// `CTL_MACHDEP`. Called by `sysctl(2)`'s dispatcher under `sysctl_vslock`, which has checked
/// that only the superuser gives a new value.
pub fn cpu_sysctl(_name: &[i32], _req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    Err(unported!("amd64 gap N10.4.14: cpu_sysctl, machdep.*"))
}

/// `init_x86_64(first_avail)`: the machine from the loader's hand-over to a kernel that prints:
/// the boot CPU's record, the message buffer, the ports, the loader's arguments, the console.
/// `base::init` calls it once, on the boot CPU, before anything else of the kernel's runs; only
/// the boot has a [`LoaderArgs`], which this consumes. The error, as arm64's, is what a
/// `panic(9)` before the console would say; this one has none, since the C's two are the
/// landing's.
#[expect(
    clippy::needless_pass_by_value,
    clippy::unnecessary_wraps,
    reason = "LoaderArgs is the boot's token, and the shape is `machine_init`'s on every machine"
)]
pub fn init_x86_64(args: LoaderArgs) -> Result<(), &'static str> {
    // The per-CPU pointer: this CPU's record is the kernel's from here on, for everything below,
    // a panic(9) too.
    hal::cpu::set_current(&cpu::CPU_INFO_PRIMARY);
    // The message buffer, a static here: what is printed from now on is in `dmesg`. Its lock
    // raises the level, which asks `curcpu()`.
    initmsgbuf();

    // x86_bus_space_init(): the ports' half, before the console maps its own.
    port_space_take();

    // Initialize PAGE_SIZE-dependent variables.
    UVMEXP.pagesize.store(PAGE_SIZE as i32, Ordering::Relaxed);
    uvm_setpagesize();

    BOOTHOWTO.store(args.howto().cast_signed(), Ordering::Relaxed);
    getbootinfo(&args);

    // constab[]: wsdisplay(4)'s is first in the C (see the module's deviations).
    cninit(&[com_constab()]);
    if cn_tab().is_some() {
        // `hal`'s own line to COM1, which is the emulator's: the console has the port now.
        hal::boot::zone(Zone::Console);
    }

    printf(format_args!(
        "bsd: booted on {MACHINE} by boot(8) efiboot\n"
    ));
    if BOOTHOWTO.load(Ordering::Relaxed) & RB_KDB != 0 {
        crate::ddb::machine::db_enter();
    }
    Ok(())
}

/// `getbootinfo(bootinfo, bootinfo_size)`: what boot(8) says, each record to its owner.
fn getbootinfo(args: &LoaderArgs) {
    let read = |at: usize, dst: &mut [u8]| args.arg_list(at, dst);
    let list = BootArgs::new(&read);
    for q in list.records() {
        match q.ba_type {
            BOOTARG_CONSDEV => {
                if let Some(c) = list
                    .get::<BiosConsdev>(&q)
                    .and_then(|cdp| com_console(&cdp))
                {
                    comcons_set(c);
                }
            }
            BOOTARG_DDB => {
                if let Some(ddb) = list.get::<BiosDdb>(&q) {
                    DB_CONSOLE.store(ddb.db_console, Ordering::Relaxed);
                }
            }
            BOOTARG_BOOTDUID => {
                if let Some(d) = list.get::<BiosBootduid>(&q) {
                    set_bootduid(d.duid);
                }
            }
            BOOTARG_BOOTSR => {
                list.with_softraid(&q, |uuid, key| {
                    sr_set_bootuuid(uuid);
                    sr_set_bootkey(key);
                });
                let (at, len) = q.place();
                args.wipe_args(at, len);
            }
            // BOOTARG_MEMMAP, _DISKINFO, _CKSUMLEN, _BOOTMAC, _EFIINFO and _UCODE stay in the
            // list for the step that reads each; BOOTARG_APMINFO and _PCIINFO are i386's.
            _ => {}
        }
    }
}

/// Where this boot ends: the virtual memory system has no memory yet. It stands before
/// `main`'s `uvm_init()` and goes with N10.4.2, which gives it some.
pub fn memory_gap() {
    printf(format_args!("{}{}\n", vers::VERSION, vers::CODENAME));
    kpanic(format_args!(
        "amd64 gap N10.4.2: the memory map, pmap_bootstrap and what uvm_init needs"
    ));
}

/// `cpu_startup()`: machine-dependent startup code, once the virtual memory system is up. `main`
/// calls it once.
pub fn cpu_startup() {
    kpanic(format_args!("amd64 gap N10.4.2: cpu_startup"));
}

/// `consinit()`: nothing, as in the C (`amd64/consinit.c:30-34`): [`init_x86_64`] has run
/// `cninit`.
pub fn consinit() {}
/* </CODE> */

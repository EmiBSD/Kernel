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

use crate::machine::exec::MachineExec;
use crate::machine::proc::MachineProc;
use crate::machine::{BootInfo, Console, Cpu, MachineInfo, Pmap, VmParam};
use hal::boot::LoaderArgs;

use crate::sys::types::Vaddr;
use kernel::vm::types::UvmConstraintRange;

/// The arm64 implementation of the machine interface.
pub struct Machine;

impl MachineInfo for Machine {
    const MACHINE: &'static str = include::param::MACHINE;
    const MACHINE_ARCH: &'static str = include::param::MACHINE_ARCH;
}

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

impl VmParam for Machine {
    const VM_MIN_ADDRESS: usize = include::vmparam::VM_MIN_ADDRESS;
    const VM_MAXUSER_ADDRESS: usize = include::vmparam::VM_MAXUSER_ADDRESS;
    const VM_MAX_ADDRESS: usize = include::vmparam::VM_MAX_ADDRESS;
    const VM_MIN_KERNEL_ADDRESS: usize = include::vmparam::VM_MIN_KERNEL_ADDRESS;
    const VM_MAX_KERNEL_ADDRESS: usize = include::vmparam::VM_MAX_KERNEL_ADDRESS;
    const VM_PHYSSEG_MAX: usize = include::vmparam::VM_PHYSSEG_MAX;
    const VM_PHYSSEG_STRAT: i32 = include::vmparam::VM_PHYSSEG_STRAT;
    const VM_PHYSSEG_NOADD: bool = include::vmparam::VM_PHYSSEG_NOADD;
    const USRSTACK: usize = include::vmparam::USRSTACK;
    const MAXTSIZ: usize = include::vmparam::MAXTSIZ;
    const DFLDSIZ: usize = include::vmparam::DFLDSIZ;
    const MAXDSIZ: usize = include::vmparam::MAXDSIZ;
    const BRKSIZ: usize = include::vmparam::BRKSIZ;
    const DFLSSIZ: usize = include::vmparam::DFLSSIZ;
    const MAXSSIZ: usize = include::vmparam::MAXSSIZ;
    const STACKGAP_RANDOM: usize = include::vmparam::STACKGAP_RANDOM;
    const VM_MIN_STACK_ADDRESS: usize = include::vmparam::VM_MIN_STACK_ADDRESS;
}

impl Pmap for Machine {
    /// The bootloader's direct map (`hal::vm::pmap`'s arm64 backend, deviations).
    const HAVE_PMAP_DIRECT: bool = hal::vm::pmap::HAVE_PMAP_DIRECT;
    const PMAP_STEAL_MEMORY: bool = hal::vm::pmap::PMAP_STEAL_MEMORY;
    const PMAP_WC: usize = hal::vm::pmap::PMAP_WC;
    const PMAP_NOCACHE: usize = hal::vm::pmap::PMAP_NOCACHE;
    const PMAP_NOMMU: bool = hal::vm::pmap::PMAP_NOMMU;
    const UVM_MD_CONSTRAINTS: &'static [&'static UvmConstraintRange] =
        &arm64::machdep::UVM_MD_CONSTRAINTS;
    const DMA_CONSTRAINT: &'static UvmConstraintRange = &arm64::machdep::DMA_CONSTRAINT;

    /// `pmap_init`: the pools (`hal`); then, the bus space mapping through the kernel half
    /// from here on, the boot glue's identity map in `TTBR0_EL1` goes (the console lives in
    /// the kernel half from `pmap_bootstrap` on, the kernel's pluart(4)), and the lower half
    /// gets its translation registers. `hal` records that the boot CPU runs on the kernel
    /// pmap.
    fn pmap_init_md() {
        hal::vm::pmap::init();
        hal::arch::arm64::pmap::init_lower_half();
    }

    /// The bounds as `pmap_steal_memory` leaves them, without `pmap_virtual_space`'s side
    /// effect (once it ran, the vp tables are no longer stolen).
    fn pmap_steal_bounds() -> (Vaddr, Vaddr) {
        hal::arch::arm64::pmap::stolen_bounds()
    }

    /// `initarm` bootstraps the pmap (`machdep.rs`).
    fn pmap_bootstrap_lazy() {}
}

impl MachineExec for Machine {
    const LDPGSZ: usize = include::exec::LDPGSZ;
    const ARCH_ELFSIZE: usize = include::exec::ARCH_ELFSIZE;
    const ELF_TARG_CLASS: u8 = include::exec::ELF_TARG_CLASS;
    const ELF_TARG_DATA: u8 = include::exec::ELF_TARG_DATA;
    const ELF_TARG_MACH: u16 = include::exec::ELF_TARG_MACH;
    const HAVE_CPU_HWCAP: bool = true;
    const HAVE_CPU_HWCAP2: bool = true;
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

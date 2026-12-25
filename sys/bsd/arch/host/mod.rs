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
//! Its machine parameters mirror amd64's `<machine/param.h>` and `<machine/_types.h>`, so tests
//! see the page geometry of a real architecture (`just test-ref` checks that they stay equal).
//! Its console is a `ConsDev` entry of the kernel's console table that writes to stdout and
//! reads nothing, so what a test prints shows up with `--nocapture`.
//! Its pmap is `hal`'s host backend (`sys/hal/arch/host/pmap.rs`: a `BTreeMap` per pmap)
//! behind the same adapter as the machines' (`sys/machine/pmap.rs`); physical pages are
//! numbers, not memory, so zeroing and copying them do nothing, and boot memory comes from
//! the host allocator.

use std::io::Write;

use crate::kern::vm_bsd::VM_PSTRAT_BIGFIRST;
use crate::machine::proc::MachineProc;
use crate::machine::{BootInfo, Console, Cpu, MachineInfo, MachineParam, Pmap, VmParam};
use hal::boot::LoaderArgs;

use crate::sys::exec_elf::{ELFCLASS64, ELFDATA2LSB};
use crate::sys::types::{Dev, Paddr, Vaddr};
use kernel::vm::types::UvmConstraintRange;

/// The host implementation of the machine interface.
pub struct Machine;

/// Where the host pretends kernel virtual space starts (amd64's `VM_MIN_KERNEL_ADDRESS`).
const HOST_KVA_START: usize = 0xffff_8000_0000_0000;
/// Where it ends (amd64's `VM_MAX_KERNEL_ADDRESS`).
const HOST_KVA_END: usize = 0xffff_8080_0000_0000;

/// amd64's `isa_constraint`, so the tests see two DMA ranges.
static ISA_CONSTRAINT: UvmConstraintRange = UvmConstraintRange {
    ucr_low: Paddr::new(0),
    ucr_high: Paddr::new(0x00ff_ffff),
};
/// amd64's `dma_constraint`.
static DMA_CONSTRAINT: UvmConstraintRange = UvmConstraintRange {
    ucr_low: Paddr::new(0),
    ucr_high: Paddr::new(0xffff_ffff),
};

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

impl MachineInfo for Machine {
    const MACHINE: &'static str = "host";
    const MACHINE_ARCH: &'static str = "host";
}

impl MachineParam for Machine {
    const PAGE_SHIFT: usize = 12;
    const PAGE_SIZE: usize = 1 << Self::PAGE_SHIFT;
    const PAGE_MASK: usize = Self::PAGE_SIZE - 1;
    const KERNBASE: usize = 0xffff_ffff_8000_0000;
    const UPAGES: usize = 6;
    const USPACE: usize = Self::UPAGES * Self::PAGE_SIZE;
    const USPACE_ALIGN: usize = 0;
    const HAVE_USPACE_GUARD: bool = true;
    const NMBCLUSTERS: usize = 256 * 1024;
    const MSGBUFSIZE: usize = 32 * Self::PAGE_SIZE;
    const HAVE_ACPI: bool = true;
    const HAVE_FDT: bool = false;
    const ALIGNBYTES: usize = core::mem::size_of::<usize>() - 1;
    const STACKALIGNBYTES: usize = 15;
    const MAX_PAGE_SHIFT: usize = 12;
    const STRICT_ALIGNMENT: bool = false;

    fn aligned_pointer<T>(_p: usize) -> bool {
        true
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

impl VmParam for Machine {
    const VM_MIN_ADDRESS: usize = Self::PAGE_SIZE;
    const VM_MAXUSER_ADDRESS: usize = 0x0000_7f7f_ffff_c000;
    const VM_MAX_ADDRESS: usize = 0x0000_7fbf_dfef_f000;
    const VM_MIN_KERNEL_ADDRESS: usize = HOST_KVA_START;
    const VM_MAX_KERNEL_ADDRESS: usize = HOST_KVA_END;
    const VM_PHYSSEG_MAX: usize = 16;
    const VM_PHYSSEG_STRAT: i32 = VM_PSTRAT_BIGFIRST;
    const VM_PHYSSEG_NOADD: bool = true;
    const USRSTACK: usize = Self::VM_MAXUSER_ADDRESS;
    const MAXTSIZ: usize = 256 * 1024 * 1024;
    const DFLDSIZ: usize = 128 * 1024 * 1024;
    const MAXDSIZ: usize = 128 * 1024 * 1024 * 1024;
    const BRKSIZ: usize = 8 * 1024 * 1024 * 1024;
    const DFLSSIZ: usize = 2 * 1024 * 1024;
    const MAXSSIZ: usize = 32 * 1024 * 1024;
    const STACKGAP_RANDOM: usize = 256 * 1024;
    const VM_MIN_STACK_ADDRESS: usize = 0x0000_6000_0000_0000;
}

impl Pmap for Machine {
    const HAVE_PMAP_DIRECT: bool = hal::vm::pmap::HAVE_PMAP_DIRECT;
    const PMAP_WC: usize = hal::vm::pmap::PMAP_WC;
    const PMAP_NOCACHE: usize = hal::vm::pmap::PMAP_NOCACHE;
    const PMAP_NOMMU: bool = hal::vm::pmap::PMAP_NOMMU;
    const PMAP_STEAL_MEMORY: bool = hal::vm::pmap::PMAP_STEAL_MEMORY;
    const UVM_MD_CONSTRAINTS: &'static [&'static UvmConstraintRange] =
        &[&ISA_CONSTRAINT, &DMA_CONSTRAINT];
    const DMA_CONSTRAINT: &'static UvmConstraintRange = &DMA_CONSTRAINT;

    fn pmap_init_md() {
        hal::vm::pmap::init();
    }

    fn pmap_steal_bounds() -> (Vaddr, Vaddr) {
        hal::vm::pmap::virtual_space()
    }

    /// The host has no boot path: the pmap is bootstrapped on first use, once per process,
    /// over `hal`'s host backend. Its page provider reads `uvm`'s globals on each call, so the
    /// fresh memory every test loads (`setup_real_memory`) needs no reset here. A test process
    /// also gets the kernel crate's doubles of `hal`'s bridges first (`kernel::testutil`,
    /// heap-backed and once per process, as `pipe_glue`'s tests register them), so the pool
    /// of user pmaps never draws on a test's memory; outside the tests (`cargo check` of the
    /// host build, never run) no pool is made and `pmap_create` would panic.
    fn pmap_bootstrap_lazy() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            let _ = crate::machine::pmap::pmap_bootstrap(&hal::vm::pmap::BootstrapParams {
                direct_base: Vaddr::new(0),
                direct_end: Vaddr::new(usize::MAX),
                nx: false,
                first_avail: Paddr::new(0),
                image: None,
            });
            #[cfg(test)]
            {
                // The kernel's doubles, once per process inside every test's
                // `setup_real_memory` (`uvm_page_init`), before any other caller of
                // `kernel::testutil::install` in this binary. The kernel lock and the net lock
                // are `hal`'s own (N4.2, N6.0): no bridge of bsd's to register before them.
                kernel::testutil::install();
                hal::vm::pmap::init();
            }
        });
    }
}

impl crate::machine::exec::MachineExec for Machine {
    const LDPGSZ: usize = 4096;
    const ARCH_ELFSIZE: usize = 64;
    const ELF_TARG_CLASS: u8 = ELFCLASS64;
    const ELF_TARG_DATA: u8 = ELFDATA2LSB;
    #[cfg(target_arch = "aarch64")]
    const ELF_TARG_MACH: u16 = crate::sys::exec_elf::EM_AARCH64;
    #[cfg(not(target_arch = "aarch64"))]
    const ELF_TARG_MACH: u16 = crate::sys::exec_elf::EM_AMD64;
    const HAVE_CPU_HWCAP: bool = false;
    const HAVE_CPU_HWCAP2: bool = false;
}

impl Console for Machine {
    fn consinit() {
        use kernel::dev::cons::{CN_LOWPRI, cn_register, cn_select};
        cn_select(cn_register(&HOSTCN, &HOSTCONS, CN_LOWPRI));
    }
}

/* </CODE> */

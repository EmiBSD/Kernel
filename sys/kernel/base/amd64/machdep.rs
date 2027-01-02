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

/*
 * Written by Artur Grabowski <art@openbsd.org> Public Domain
 */
/* </LICENSES> */

/* <CODE> */
//! amd64's `machdep.c`: the machine from the loader's hand-over to a kernel that prints
//! ([`init_x86_64`]), its consoles ([`consinit`]), its part of `main` ([`cpu_startup`]), its own
//! part of `sysctl(2)`, `machdep.*` ([`cpu_sysctl`], whose names are `sysctl.rs`'s), and its numbers for the virtual memory
//! system ([`VM_MACHINE`]).
//!
//! Upstream: sys/arch/amd64/amd64/machdep.c @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/include/vmparam.h @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/amd64/consinit.c @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/include/exec.h @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/machdep.rs@e8249449d905
//! LZ: sys/arch/amd64/include/vmparam.rs@e8249449d905
//! LZ: sys/arch/amd64/amd64/consinit.rs@e8249449d905
//! LZ: sys/arch/amd64/include/exec.rs@e8249449d905
//!
//! **The order of the start.** `hal`'s `locore0.S` and landing have brought the boot CPU to long
//! mode with the direct map of the first 4 GB, copied boot(8)'s argument list and refused a
//! loader that is not boot(8) ("invalid /boot", "boot args too big"). Then [`init_x86_64`]: the
//! CPU's record, the message buffer, the processor's registers, the I/O ports, the i8254, the page size, the argument list, the console,
//! the boot banner, the memory ([`memory`]), `spl(9)` and the interrupts, all masked by the level.
//! The descriptor tables are `hal`'s, loaded before all that.
//!
//! ## Deviations
//! - What [`init_x86_64`] does not do yet is a visible gap where the C does it: `patinit`, which the
//!   C calls before the console and which is said after it (N10.7.2).
//! - [`cpu_startup`]'s microcode is N10.7.7's, its
//!   `cpu_tsx_disable` N10.7.4's, its pages that user mode's page tables share with the kernel, on a CPU with Meltdown
//!   (`pmap_enter_special`), N10.7's.
//! - `ddb_init` (the symbols that boot(8) loads) is not ported, as on arm64.
//! - `early_pte_pages`, the three pages that the C keeps at `first_avail` for efifb's first mapping
//!   of the screen, are not kept: they are free memory. `hal`'s `map_early`, which makes that mapping,
//!   has its own.
//! - The frame buffer of coreboot's tables is looked for before the console, by [`getbootinfo`], and
//!   not by the console: they are in memory that only the boot reads.
//! - A boot(8) that passes no memory map is a panic. What a map gives is `base::memmap`'s to say.
//! - The EFI memory map is copied first, before the kernel takes a page of the memory, into a static
//!   here; the C's copy is after `pmap_bootstrap`, in the pages after its tables. So the copy does
//!   not depend on where the loader's heap, which has the map, ends. One that is longer than the
//!   static is not kept, and that is said. The firmware's run-time services, `efi_machdep.c`, which
//!   read it, are not ported.
//! - So are the SMBIOS tables that the EFI firmware names (`dev::amd64::bios` has the room for them):
//!   their memory may be free by the same map. bios0 reads the copy.
//! - The message buffer is a static of `kernel::base::log` until the memory is loaded: what
//!   `init_x86_64` prints before that is in `dmesg(8)` too.
//! - A `BOOTARG_BOOTSR` is wiped by its own length, whatever it is.
//! - A console whose registers are memory, a serial port that the ACPI tables name, is there from
//!   [`cpu_startup`], when the kernel's map is: the C maps it before the memory is loaded. What was
//!   printed before is in the message buffer alone (N10.4.13).
//! - The records of the disks, the checksum's length, the MAC address and the microcode are left in
//!   `hal`'s copy of the list for the step that reads them.
//! - The local APIC holds every interrupt back from before the first `intr_enable` until
//!   `cpu_configure`'s `lcr8(0)`, when its registers are known and an interrupt can be ended.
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
//! - `mem_clusters[]` is a value of `base::memmap`, made by [`memory`], which gives the pmap and
//!   `uvm` their parts of it; LZ and the C keep a global that several functions edit.
//! - `kern_end` and `avail_start` are `base::memmap`'s `KERNEL_LAYOUT`, which [`memory`] sets once,
//!   and `bios_efiinfo` is [`bios_efiinfo`], the record's copy (N10.4.4), which [`getbootinfo`] makes,
//!   before the console, whose screen it names.

use core::sync::atomic::{AtomicI32, Ordering};

use hal::arch::current::param::{KERNBASE, KERNTEXTOFF, MACHINE, USPACE};
use hal::arch::current::pmap::layout::DIRECT_MAP_SIZE;
use hal::arch::current::vmparam::VM_MIN_KERNEL_ADDRESS;
use hal::boot::{LoaderArgs, Zone};
use hal::cpu::intr::{IPL_IPI, IPL_NONE, splraise_raw};
use hal::cpu::msr::cpu_init_msrs;
use hal::cpu::{hold_all_priorities, intr_enable};
use hal::ds::pin::pin_static;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use hal::user::DumpBounce;
use hal::vm::param::{atop, ptoa};
use hal::vm::pmap::{BootstrapParams, growkernel};
use hal::vm::uvmexp::UVMEXP;
use sysdefs::base::errno::Errno;
use sysdefs::base::param::PAGE_SIZE;
use sysdefs::base::syslimits::ARG_MAX as NCARGS;
use sysdefs::base::types::{Paddr, Vaddr};
use sysdefs::dev::biosvar::{
    BOOTARG_BOOTDUID, BOOTARG_BOOTMAC, BOOTARG_BOOTSR, BOOTARG_DDB, BOOTARG_EFIINFO,
    BOOTARG_MEMMAP, BiosBootduid, BiosBootmac, BiosDdb, BiosEfiinfo, BiosMemmap,
};
use sysdefs::proc::reboot::{RB_CONFIG, RB_KDB};

use super::sysctl::Machine;
use super::wscons_machdep::ws_constab;
use crate::assert::kpanic;
use crate::base::amd64::dump::DUMPMEM;
use crate::base::bootinfo::{BIOS_DISKS, BootArgs};
use crate::base::log::{initmsgbuf, keep_msgbuf};
use crate::base::memmap::{
    AVAIL_START, KERNEL_LAYOUT, KernelLayout, MemMap, VM_PHYSSEG_MAX, mem_clusters,
};
use crate::base::panic::DB_CONSOLE;
use crate::base::prf::{printf, unported};
use crate::base::reboot::BOOTHOWTO;
use crate::base::sysctl::SysctlReq;
use crate::base::vers;
use crate::dev::amd64::clock::{i8254_startclock, startclocks};
use crate::dev::amd64::efifb::efifb_find;
use crate::dev::amd64::intr::intr_default_setup;
use crate::dev::amd64::rtc::rtcinit;
use crate::dev::amd64::tsc::{tsc_frequency, tsc_is_invariant};
use crate::dev::amd64::{bios, cpu};
use crate::dev::cons::{cn_tab, cninit};
use crate::dev::disk::{set_bootduid, set_bootmac};
use crate::dev::ic::com::{com_constab, comcons_in_memory, comcons_set};
use crate::dev::pio::{cpu_init_extents, mallocok, port_space_take};
use crate::dev::softraid::{sr_set_bootkey, sr_set_bootuuid};
use crate::fs::bio::bufinit;
use crate::fs::buf::MAXPHYS;
use crate::kern::{Kern, PROC0};
use crate::sched::{CPUTYP_L, CPUTYP_SMT, SCHED_BLOCKCPU};
use crate::vm::init::VmMachine;
use crate::vm::km::{
    KvMap, install_submap, kernel_map, kernel_map_min, prealloc_lowmem_ptps, uvm_km_suballoc,
};
use crate::vm::map::VM_MAP_PAGEABLE;
use crate::vm::page::{
    PHYSMEM, SegPolicy, SegStrat, physload, uvm_page_physsteal_within, uvm_setpagesize,
};
use crate::vm::pmap::{pmap_bootstrap, pmap_postinit};
use crate::vm::types::UvmConstraintRange;

/// `USRIOSIZE`: the pages of the map user memory is wired through for physio.
const USRIOSIZE: usize = 300;
/// `VM_PHYS_SIZE`: the bytes of that map (`phys_map`).
const VM_PHYS_SIZE: usize = USRIOSIZE * PAGE_SIZE;

/// The pages that start the other processors: the page tables of the first 2 MB, one for each level
/// below the first, and the two that a processor starts at (`hal::cpu::start`).
const LOWMEM_PTPS: u64 = 5 * PAGE_SIZE as u64;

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

/// `kbd_reset`: what `wskbd(4)`'s reset key does (`machdep.kbdreset`).
pub const KBD_RESET: Option<&AtomicI32> = Some(&super::sysctl::KBD_RESET);

/// `cpu_sysctl(name, namelen, ...)`: the machine-dependent variables, the names below
/// `CTL_MACHDEP`. Called by `sysctl(2)`'s dispatcher under `sysctl_vslock`, which has checked
/// that only the superuser gives a new value.
pub fn cpu_sysctl(name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    Machine {
        cpu: cpu::boot_cpu(),
        tsc_frequency: tsc_frequency(),
        tsc_is_invariant: tsc_is_invariant(),
        need_retpoline: cpu::need_retpoline(),
        disks: &BIOS_DISKS,
    }
    .sysctl::<Kern>(name, req)
}

/// `init_x86_64(first_avail)`: the machine from the loader's hand-over to a kernel with memory:
/// the boot CPU's record, the message buffer, the ports, the loader's arguments, the console, the
/// memory map, the pmap.
/// `base::init` calls it once, on the boot CPU, before anything else of the kernel's runs; only
/// the boot has a [`LoaderArgs`], which this consumes. The error, as arm64's, is what a
/// `panic(9)` before the console would say; this one has none, since the C's two are the
/// landing's.
#[expect(
    clippy::needless_pass_by_value,
    reason = "LoaderArgs is the boot's token: its value ends here"
)]
pub fn init_x86_64(args: LoaderArgs) -> Result<(), &'static str> {
    // The per-CPU pointer: this CPU's record is the kernel's from here on, for everything below,
    // a panic(9) too.
    hal::cpu::set_current(&cpu::CPU_INFO_PRIMARY);
    // The message buffer, a static here: what is printed from now on is in `dmesg`. Its lock
    // raises the level, which asks `curcpu()`.
    initmsgbuf();

    cpu::cpu_set_vendor();
    cpu_init_msrs();

    // x86_bus_space_init(), before the console maps its ports.
    port_space_take();
    i8254_startclock();

    // Initialize PAGE_SIZE-dependent variables.
    UVMEXP.pagesize.store(PAGE_SIZE as i32, Ordering::Relaxed);
    uvm_setpagesize();

    BOOTHOWTO.store(args.howto().cast_signed(), Ordering::Relaxed);
    let disks_left = getbootinfo(&args);

    // A serial port whose registers are memory waits for cpu_startup, when the kernel can map
    // them; what is printed before is in `dmesg`.
    if !comcons_in_memory() {
        console_init();
    }

    printf(format_args!(
        "bsd: booted on {MACHINE} by boot(8) efiboot\n"
    ));
    if disks_left != 0 {
        printf(format_args!(
            "init_x86_64: {disks_left} disks of boot(8)'s list are too many: not looked for
"
        ));
    }
    // The C's is before the console: said here, where it can be read.
    let _ = unported!("amd64 gap N10.7.2: patinit");

    memory(&args);

    intr_default_setup();
    hal::cpu::fpu::fpuinit();

    // softintr_init(): its lists are made. The level goes down at the end of autoconfiguration.
    splraise_raw(IPL_IPI);
    // Both i8259s are masked; the local APIC is as the firmware left it, and is not mapped yet.
    hold_all_priorities();
    intr_enable();

    // ddb_init(): the symbols that boot(8) loads are not read (see the module's deviations).
    if BOOTHOWTO.load(Ordering::Relaxed) & RB_KDB != 0 {
        crate::ddb::machine::db_enter();
    }
    Ok(())
}

/// `getbootinfo(bootinfo, bootinfo_size)`: what boot(8) says, each record to its owner. How many
/// disks of its list there was no room for.
fn getbootinfo(args: &LoaderArgs) -> usize {
    let read = |at: usize, dst: &mut [u8]| args.arg_list(at, dst);
    let list = BootArgs::new(&read);
    // BOOTARG_DISKINFO, BOOTARG_CKSUMLEN and bootdev.
    let disks_left = BIOS_DISKS.lock().read(list, args.bootdev());
    // BOOTARG_CONSDEV: the last one's, as the C.
    if let Some(c) = list.com_console() {
        comcons_set(c);
    }
    // BOOTARG_EFIINFO: the last one's, as the C. The console's screen may be there.
    if let Some(info) = list
        .last(BOOTARG_EFIINFO)
        .and_then(|q| list.get::<BiosEfiinfo>(&q))
    {
        let _ = BIOS_EFIINFO.set(info);
    }
    efifb_find(bios_efiinfo(), &|at, dst| args.read_phys(at, dst).is_ok());
    for q in list.records() {
        match q.ba_type {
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
                let (at, len) = q.softraid_place();
                args.wipe_args(at, len);
            }
            BOOTARG_BOOTMAC => {
                if let Some(m) = list.get::<BiosBootmac>(&q) {
                    set_bootmac(m.mac);
                }
            }
            // BOOTARG_CONSDEV, _DISKINFO, _CKSUMLEN and _EFIINFO are above; BOOTARG_MEMMAP is
            // `memory`'s. BOOTARG_UCODE stays in the list for the step that reads it;
            // BOOTARG_APMINFO and _PCIINFO are i386's.
            _ => {}
        }
    }
    disks_left
}

/// The memory: boot(8)'s map to the clusters (`base::memmap`), the kernel's address space, the
/// pages `uvm` is given.
fn memory(args: &LoaderArgs) {
    let read = |at: usize, dst: &mut [u8]| args.arg_list(at, dst);
    let list = BootArgs::new(&read);

    let Some(map) = list.last(BOOTARG_MEMMAP) else {
        kpanic(format_args!("init_x86_64: boot(8) passed no memory map"));
    };
    let map = MemMap {
        get: &|i| list.get_nth::<BiosMemmap>(&map, i),
        conventional_kb: args.conventional_kb(),
        reach: DIRECT_MAP_SIZE as u64,
    };
    // bios_memmap[], which pci_init_extents reads.
    let left = map.keep();
    if left != 0 {
        printf(format_args!(
            "init_x86_64: {left} records of the memory map are too many: PCI does not see them\n"
        ));
    }
    let clusters = map.clusters();
    if clusters.lost() != 0 {
        printf(format_args!(
            "init_x86_64: more than {VM_PHYSSEG_MAX} ranges of memory, {}KB not used\n",
            clusters.lost() / 1024
        ));
    }

    // Relocate the EFI memory map, whose pages may be uvm's soon, and the SMBIOS tables, whose
    // pages may be too.
    if let Some(info) = bios_efiinfo() {
        keep_efi_mmap(args, info);
        bios::keep_firmware_smbios(info, &|at, dst| args.read_phys(at, dst).is_ok());
    }

    // Call pmap initialization to make the kernel's address space: before the pages are loaded
    // into the VM system.
    let first_avail = args.first_avail();
    let free_end = clusters
        .end_from(first_avail.as_usize() as u64)
        .unwrap_or(0);
    let direct_base = args.direct_base();
    let image = args.image();
    let (start, text_end) = (image.start.as_usize(), image.text_end.as_usize());
    let (first_avail, _) = pmap_bootstrap(&BootstrapParams {
        direct_base,
        direct_end: Vaddr::new(direct_base.as_usize() + clusters.end() as usize),
        first_avail,
        free_end: Paddr::new(free_end as usize),
        image: Some(image),
    });

    // Allocate these out of the 640KB base memory.
    let low = clusters.low(LOWMEM_PTPS);
    match low {
        Some(pa) => prealloc_lowmem_ptps(Paddr::new(pa as usize)),
        None => printf(format_args!(
            "init_x86_64: no memory below 640KB for the other processors' start\n"
        )),
    }

    // kern_end and avail_start.
    let _ = KERNEL_LAYOUT.set(KernelLayout {
        start,
        text_end,
        kern_end: KERNBASE + first_avail.as_usize(),
        first_avail: first_avail.as_usize() as u64,
        avail_start: low.map_or(AVAIL_START, |pa| pa + LOWMEM_PTPS),
        // pmap_direct_end = pmap_direct_base + DIRECT_MAP_SIZE, whatever memory there is.
        direct: (
            direct_base.as_usize(),
            direct_base.as_usize() + DIRECT_MAP_SIZE,
        ),
    });

    cpu_init_extents(clusters.all().iter().map(|r| r.start..r.end));

    // Load the clusters above the kernel, then the memory between the "hole" and the kernel.
    let kernel = (KERNTEXTOFF - KERNBASE) as u64;
    let (load, physmem) = clusters.to_load(kernel, first_avail.as_usize() as u64);
    PHYSMEM.fetch_add(physmem as usize, Ordering::Relaxed);
    for r in load.all() {
        physload(atop(r.start as usize), atop(r.end as usize));
    }
    if load.all().is_empty() {
        kpanic(format_args!("init_x86_64: can't find end of memory"));
    }
    clusters.keep();
    // Steal memory for the message buffer (at end of core).
    keep_msgbuf();
    // Steal some memory for a dump bouncebuffer if we have memory over the 32-bit barrier.
    let end_of = |c: &UvmConstraintRange| c.ucr_high.as_usize() + 1;
    if clusters.end() > end_of(&DMA_CONSTRAINT) as u64 {
        let (low, high) = (atop(end_of(&ISA_CONSTRAINT)), atop(end_of(&DMA_CONSTRAINT)));
        let Some((paddr, npg)) = uvm_page_physsteal_within(atop(MAXPHYS), low, high) else {
            kpanic(format_args!(
                "init_x86_64: no memory between 0xffffff-0xffffffff"
            ));
        };
        let memory = mem_clusters()
            .iter()
            .map(|r| r.start as usize..r.end as usize);
        let bounce = DumpBounce::keep(paddr, ptoa(npg), memory);
        if bounce.is_none_or(|b| DUMPMEM.set(b).is_err()) {
            // Whole pages of the memory just mapped, for a slot that nobody closed yet.
            kpanic(format_args!("init_x86_64: no crash dump through {paddr:?}"));
        }
    }

    growkernel(Vaddr::new(VM_MIN_KERNEL_ADDRESS + 32 * 1024 * 1024));
}

/// `bios_efiinfo`.
static BIOS_EFIINFO: OnceStatic<BiosEfiinfo> = OnceStatic::new();

/// `bios_efiinfo`: what the loader says of the EFI firmware, its tables' places first; `None` when
/// the machine has another one.
pub fn bios_efiinfo() -> Option<&'static BiosEfiinfo> {
    BIOS_EFIINFO.get()
}

/// The firmware's memory map (`mmap`), as `efi_machdep.c` reads it for the run-time services.
struct EfiMmap {
    /// The descriptors, in the first `len` bytes.
    bytes: [u8; EFI_MMAP_MAX],
    /// `mmap_size`, 0 when there is none.
    len: usize,
}

/// Room for it: QEMU's has about 100 descriptors of 48 bytes.
const EFI_MMAP_MAX: usize = 16 * 1024;

/// The machine's, filled in place by the boot.
static EFI_MMAP: Mutexed<EfiMmap> = Mutexed::new(
    IPL_NONE,
    EfiMmap {
        bytes: [0; EFI_MMAP_MAX],
        len: 0,
    },
);

/// Copies the firmware's memory map out of the loader's memory, which is free memory of the map:
/// before anything takes a page of it.
fn keep_efi_mmap(args: &LoaderArgs, info: &BiosEfiinfo) {
    let (start, size) = (info.mmap_start, info.mmap_size as usize);
    if start == 0 || size == 0 {
        return;
    }
    let mut map = EFI_MMAP.lock();
    let kept = match map.bytes.get_mut(..size) {
        Some(dst) => args.read_phys(start, dst).is_ok(),
        None => false,
    };
    if kept {
        map.len = size;
    } else {
        printf(format_args!(
            "init_x86_64: EFI memory map of {size} bytes not relocated\n"
        ));
    }
}

/// `cpu_startup()`: machine-dependent startup code, once the virtual memory system is up: the
/// system's name, the memory's sizes, the maps of exec and of physio, the buffer cache, `boot -c`.
/// `main` calls it once.
pub fn cpu_startup() {
    // proc0.p_addr = proc0paddr and curpcb = &proc0.p_addr->u_pcb, which init_x86_64 does in the
    // C: `hal`'s static u-area.
    hal::cpu::thread::boot_uarea(pin_static(&PROC0));
    pmap_postinit();

    // The console that `init_x86_64` could not map yet.
    if comcons_in_memory() {
        console_init();
    }

    printf(format_args!("{}{}\n", vers::VERSION, vers::CODENAME));
    startclocks();
    rtcinit();

    let physmem = ptoa(PHYSMEM.load(Ordering::Relaxed));
    printf(format_args!(
        "real mem = {physmem} ({}MB)\n",
        physmem / 1024 / 1024
    ));

    // Allocate a submap for exec arguments. This map effectively limits the number of
    // processes exec'ing at any time.
    let mut minaddr = kernel_map_min().as_usize();
    let mut submap = |size, flags| {
        let mut maxaddr = 0;
        uvm_km_suballoc(
            kernel_map(),
            &mut minaddr,
            &mut maxaddr,
            size,
            flags,
            false,
            None,
        )
    };
    install_submap(KvMap::Exec, submap(16 * NCARGS, VM_MAP_PAGEABLE));
    // Allocate a submap for physio
    install_submap(KvMap::Phys, submap(VM_PHYS_SIZE, 0));

    let free = ptoa(UVMEXP.free.load(Ordering::Relaxed).max(0) as usize);
    printf(format_args!(
        "avail mem = {free} ({}MB)\n",
        free / 1024 / 1024
    ));

    bufinit(PHYSMEM.load(Ordering::Relaxed));

    SCHED_BLOCKCPU.store(CPUTYP_SMT | CPUTYP_L, Ordering::Relaxed);

    if BOOTHOWTO.load(Ordering::Relaxed) & RB_CONFIG != 0 {
        #[cfg(feature = "boot_config")]
        crate::dev::autoconf::user_config();
        #[cfg(not(feature = "boot_config"))]
        printf(format_args!("kernel does not support -c; continuing..\n"));
    }

    // Safe for i/o port / memory space allocation to use malloc now.
    mallocok();

    let _ = unported!("amd64 gap N10.7.7: cpu_ucode_setup and cpu_ucode_apply");
    let _ = unported!("amd64 gap N10.7.4: cpu_tsx_disable");
    // enter_shared_special_pages() and cpu_enter_pages(): the TSS has its stacks and its empty I/O
    // map since `hal` loaded it; what is left is the pages that user mode's tables would share.
    let _ = unported!("amd64 gap N10.7: pmap_enter_special, for a CPU with Meltdown");
    // HIBERNATE: not configured.
}

/// `cninit()` over this machine's `constab[]`: the console is the kernel's from here on.
fn console_init() {
    cninit(&[ws_constab(), com_constab()]);
    if cn_tab().is_some() {
        // `hal`'s own line to COM1, which is the emulator's: the console has the port now.
        hal::boot::zone(Zone::Console);
    }
}

/// `consinit()`: nothing, as in the C (`amd64/consinit.c:30-34`): [`init_x86_64`] has run
/// `cninit`.
pub fn consinit() {}
/* </CODE> */

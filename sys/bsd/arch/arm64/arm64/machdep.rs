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
//! arm64 machine-dependent setup and shutdown: `arch/arm64/arm64/machdep.c`.
//!
//! Upstream: sys/arch/arm64/arm64/machdep.c @ 3ce1f3f79392
//! LZ: sys/arch/arm64/arm64/machdep.rs@3c62ede68802
//!
//! Status: `wip`. Milestone M2 ports what the console and a panic need: the part of `initarm`
//! that brings up the message buffer and the console, `consinit`, `boot`, `cold`, `waittime`,
//! `cpuresetfn` and `powerdownfn`; M3 adds the memory setup and `pmap_bootstrap`; M4 adds
//! `cpu_info_primary`, the per-CPU pointer and vector table setup of `initarm`, `fdt_init`
//! of the bootloader's device tree, `stdout_node`/`stdout_speed`, `fdt_find_cons` and the
//! console's receive interrupt.
//! `cpu_info[]`, the FDT setup, `dumpsys`, `sendsig`/`setregs`, the sysctl tree and the
//! bootstrap KVA helpers arrive with M4-b to M6. M11a adds `cpu_info[]`,
//! `cpu_idle_cycle_fcn`, `need_resched`'s `cpu_kick`, the `MULTIPROCESSOR` `signotify`
//! (`aston` and `cpu_unidle(p->p_cpu)`); `cpu_unidle` moved to `cpu.rs`, where the C has it.
//!
//! ## Deviations
//! - `cpu_sysctl` (M13, `machine::cpu::cpu_sysctl`) is ported whole. `CPU_LED_BLINK` does not
//!   call `blink_led_timeout` when it turns on: with no `blink_led` registered (the LED
//!   drivers and `blink_led_register` are not ported) the C returns from it at once.
//!   `lid_action` is the kernel's (`kernel::base::sysctl::LID_ACTION`, N7.12b), read by
//!   gpiokeys(4); aplsmc(4), its other reader in the C, is not ported.
//! - `start.S` (boot(8)'s entry; Limine did it until its removal, 2026-11-26) has set up
//!   EL1, the MMU and the direct map before `initarm` runs, so the C's page-table work is done
//!   there (`docs/ARCHITECTURE.md`). What it does not map is device memory, which nothing
//!   touches before `pmap_bootstrap`: from it on `bus_space` maps devices in the kernel half
//!   (`kernel::vm::km::map_device`, the C's `pmap_bootstrap_bs_map` and `km_alloc`). LZ's
//!   `initarm` installed a 1 GiB identity block of Device-nGnRnE memory in `TTBR0_EL1` for
//!   `bus_space` before `pmap_init`; it went in N7.9ac0, when its last user, the frame
//!   buffer's early console (`simplefb_init_cons`, when `stdout-path` names it), moved to the
//!   kernel half (`bus_space.rs`, redesign), and `TTBR0_EL1` keeps `start.S`'s identity
//!   table until `pmap_init` gives the lower half to user space. The PL011 maps there since
//!   N7.3c: `consinit` runs where the C runs it, right after
//!   `pmap_bootstrap`, and the kernel's pluart(4) maps the console in the kernel half; before
//!   it a line goes to the message buffer only, as in the C, and the three lines LZ's
//!   `initarm` says before that point (the EFI memory map not relocated, a usable region too
//!   small, a narrower `openbsd,dma-constraint`) are kept and printed right after `consinit`.
//! - The physical memory handed to `uvm` is `BootInfo`'s usable regions (`getbootinfo`,
//!   below), which already exclude the kernel, the device tree and the boot loader's own
//!   data: `initarm`'s `pmap_avail_fixup` and `pmap_physload_avail` have nothing left to do,
//!   and the direct map `pmap` uses is `start.S`'s (`hal::vm::pmap`'s arm64 backend,
//!   deviations). The memory is loaded before
//!   `pmap_bootstrap` (after it in the C) because `pmap_bootstrap` steals its tables from
//!   `vm_physmem[]`.
//! - The message buffer is a static area (`kern/subr_log.rs`, `init_static_msgbuf`) instead of
//!   reserved physical pages, until M3.
//! - `cpu_startup` prints the memory sizes, makes the exec and physio maps and sets up the
//!   buffer cache (`bufinit`); `cpu_init_extents` and `cpu_init_idt` are not there yet.
//! - `getbootinfo` sets `tpidr_el1` first thing, where the C sets it after the pmap bootstrap,
//!   so `curcpu()` works for everything that follows (the exception vectors are set by `hal`'s
//!   landing, as the C's `locore.S` sets them before `initarm`); `x18` is not loaded, as it is a
//!   general register here (`arm64/exception.rs`, deviations).
//! - `consinit` runs `pluart_init_cons` only: the other `*_init_cons` are drivers for hardware
//!   QEMU does not have (`deferred-driver`). The console's receive interrupt is
//!   `pluart_fdt_attach`'s since M8 (`pluart* at fdt?`, the kernel's since N7.3c).
//! - The UEFI system table and memory map reach `initarm` through `BootInfo` (`getbootinfo`
//!   reads efiboot's `openbsd,uefi-*` properties in `/chosen`); the system table's address,
//!   a local in C, is not kept (efi(4) reads `/chosen` itself, as the C's), and the
//!   memory map is relocated into a static buffer (`MMAP`) instead of stolen pages, handed down
//!   to `hal` once as a boot record (`hal::cpu::efi::set_boot_memory_map`, N7.2b2a).
//! - The bootargs parsing (`-a -c -d -s`) is `BootInfo::boothowto` in `sys/machine/bootinfo.rs`,
//!   shared with amd64 (Limine's command line served both architectures; arm64's is
//!   `/chosen`'s `bootargs` since its removal).
//! - boot(8)'s entry (M14, `hal`'s `start.S`): `getbootinfo` is the half of `initarm` that reads
//!   efiboot's `/chosen` and the memory (`collect_kernel_args`, `process_kernel_args`,
//!   `memreg_add`, `memreg_remove`, the EFI memory map walk, `/reserved-memory`, the 64 MB
//!   block), into the `BootInfo` the rest of `initarm` takes from either entry. The device
//!   tree is read in place through `start.S`'s direct map (efiboot leaves it in loader data,
//!   which is never given to uvm) instead of being mapped at the first free KVA and copied to
//!   stolen pages; the EFI memory map is copied from there. The direct map gains the gigabytes
//!   of RAM there (`LoaderArgs::direct_map`, not in the C; memory it cannot reach, past 512 GB,
//!   is listed as reserved). `openbsd,dma-constraint` is read but `dma_constraint` is a
//!   constant (every address): a narrower one is reported by `initarm`.
//! - `cpu_info[]` holds `CiPtr`s; `cpu_idle_cycle_fcn` is a `StaticCell` written at attach
//!   time.
//!
//! ## Redesign
//! - N3.1: the pmap is `hal`'s (`hal::vm::pmap`, through `machine::pmap`). The facts LZ wrote
//!   into the pmap's statics before `pmap_bootstrap` (`PMAP_DIRECT_BASE`/`END`,
//!   `PMAP_KERNEL_IMAGE_START`/`END`/`PHYS_OFF`) are its `BootstrapParams`; `setregs` set
//!   the pmap's branch-target guard (`hal::cpu::trap::set_exec_regs` since N8.9b). N3.1 commit 8: the image's
//!   section bounds (`__text_start`, `_etext`, `__rodata_start`, `_erodata`, `__data_start`,
//!   `_end`) go in `KernelImage`, for the pmap to map the image by section.
//! - N6.8 (the user's decision of 2026-11-15): `cpu_startup` prints the release's code name
//!   (`conf/vers.rs`'s `CODENAME`) on a line of its own after the version.
//! - N7.2b0: the device tree is read in place for the kernel's run (`hal::mem::fdtblob`; the
//!   C copies it into stolen memory mapped read-only, `arm64/machdep.c`'s `initarm`), so
//!   `initarm` refuses a tree any of whose frames lies in a usable region, before uvm is given
//!   them: what kept the frames out of the page allocator was the boot protocol alone.
//! - N7.2b0 review: `getbootinfo` takes `openbsd,sr-bootuuid` and `openbsd,sr-bootkey` (copied
//!   for softraid(4), wiped with `explicit_bzero`) before `fdt_init`, where the C wipes them
//!   after: `fdt_init` adopts the blob as a shared `&'static [u8]` for the run, and a write
//!   behind it would alias it, so the wipe goes through `hal`'s one mutable view
//!   (`fdtblob::with_boot_mut`) first (LZ's `bootarg_bzero` is gone). The kernel's
//!   `fdt_take_property` parses the borrowed blob with `fdt_init`'s own `check_head`, so the
//!   wipe and the install accept the same blobs; every other `/chosen` read stays after.
//!   N7.7f part D: the copies are the kernel's softraid(4)'s (`sr_set_bootuuid`,
//!   `sr_set_bootkey`, one lock each), the key through a stack copy wiped once handed over;
//!   `bsd`'s `SR_BOOTUUID`/`SR_BOOTKEY` cells and their two `unsafe` blocks are gone.
//! - Decision 56's U8 (E1): `setregs`' five writes of the running thread's trap frame through
//!   the raw `pcb_tf` (an `unsafe` block outside every borrow of the frame) are
//!   `hal::cpu::trap::set_exec_regs`, one borrow of `hal`'s `UserFrame`: the frame's
//!   uniqueness no longer rests on `bsd`'s call graph. N8.9b (U7b): the pmap's guard bit and
//!   the FP state's reset (this file's `write_bytes` of the pcb's block) are that call's too,
//!   and `setregs` is gone: exec (`kernel::proc::exec`) makes the call.
//! - N7.2b2a: the boot protocol's start asked the kernel's psci(4) for the conduit and the
//!   `CPU_ON` id and made the call with `cpufunc.rs`'s own firmware instructions. N7.2c c1:
//!   the secondary CPUs start through `hal::cpu::start` (the kernel's `cpu(4)`, `kernel::dev::arm64::cpu::cpu_start_secondary`),
//!   as the C's `cpu_start_secondary` starts them through psci(4) or a spin table. The boot
//!   protocol's record (no C counterpart) keeps only `/cpus`'s count and the boot CPU's
//!   affinity, for the boot banner's `bsd: N processors` line (EmiBSD's, which the smokes
//!   assert), now whatever the processors' `enable-method` (LZ printed it only with `/psci`):
//!   `initarm` no longer keeps it (`BOOT_MP`), its list goes (`BOOTARG_CPUS`,
//!   `BOOTARG_NCPUS`: `bootarg_mp_cpu` walks the tree), its start refuses (amd64's record,
//!   N10), and `KERN_DELTA`, read only for the old entry's physical address, goes.
//! - N7.2b2a: `cpuresetfn` and `powerdownfn` (two `StaticCell`s written through
//!   `machine::fdt`'s `Fdt::set_cpuresetfn`/`set_powerdownfn`, read here with an `unsafe` each)
//!   are the kernel's slots (`kernel::base::reboot::{cpuresetfn, powerdownfn}`), which psci(4)
//!   fills; `boot()` reads them through the getters.
//! - N7.boot9: `boot()` and `waittime` are the kernel's (`kernel::base::boot`, which
//!   `Machine::boot` and `kernel::base::reboot::reboot` call), and the emulator exit after
//!   "The operating system has halted" is `hal`'s (`hal::cpu::qemu::exit`; LZ's `qemu.rs`
//!   beside this file is gone).
//! - N7.3c: `consinit` moved from before the memory setup to right after `pmap_bootstrap`,
//!   the C's place (`machdep.c`'s `initarm` calls it after `pmap_bootstrap` and before
//!   `kmeminit_nkmempages` and `pmap_growkernel`; LZ loads the memory before the bootstrap,
//!   the C after the console, see the deviations): the kernel's pluart(4) maps the console
//!   with the kernel map's token there (`pmap_bootstrap_bs_map`'s place) and nothing
//!   remaps it at `pmap_init` (LZ's `pluartcn_remap` is gone). A `panic` before it reaches
//!   the message buffer only, as in the C.
//! - N7.12b: `lid_action` ([`LID_ACTION`]) is the kernel's (`kernel::base::sysctl`),
//!   re-exported for this file's `machdep.lidaction` row: its reader, gpiokeys(4), moved.
//! - N7.14a: the device tree is read through the kernel's reader directly
//!   (`kernel::dev::ofw::fdt`): a node is `Option<FdtNode>`, `fdt_get_reg` answers the
//!   `FdtReg`, and `fdt_find_cons` returns the kernel's node (`None` for the C's NULL).
//!   `bsd`'s adapter (`dev/ofw/fdt.rs`, a node as a pointer into the blob, made and taken
//!   apart by address arithmetic) is gone; its boot trio (`fdt_init`, `fdt_get_size`, the
//!   probe) is `hal`'s landing and `fdt_init(fdtblob::adopt())` here since N9.10.
//! - N9.10: what the loader left arrives as `hal`'s `LoaderArgs`, which only the boot has.
//!   `getbootinfo` and `initarm` were `unsafe fn`s over the address of `struct
//!   arm64_bootparams` (`include/bootconfig.rs`, gone) and over the script's labels (seven of
//!   them and `esym`, `extern` statics here); both are safe, and the parameters, the labels, the
//!   mapping and naming of the device tree, the vectors and `SPSel` are `hal`'s
//!   (`sys/hal/arch/arm64/boot.rs`, `start.S`). The EFI memory map was a slice over the
//!   loader's memory, copied by `initarm`; it is copied here, once, by `LoaderArgs::read_phys`,
//!   and its descriptors are read one at a time, so a map too long for `MMAP` still gives its
//!   memory. The tree is parsed once (`initarm` did it again). The message buffer is set up
//!   right after `curcpu()`, before anything can print, and the debugger is registered before
//!   both (`kern::hal_bridges::hal_bridges_first`): an exception between the two gives the CPU
//!   its `curcpu()` first ([`fault`], `db_ktrap`: `Cpu::panic_early`).

use core::ffi::CStr;
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering};

use crate::sys::staticcell::StaticCell;

use crate::arch::arm64::arm64::autoconf::BOOTMAC;
use crate::arch::arm64::include::armreg::{MPIDR_AFF, read_specialreg};
use crate::arch::arm64::include::cpu::{
    CPU_COMPATIBLE, CPU_ID_AA64ISAR0, CPU_ID_AA64ISAR1, CPU_ID_AA64ISAR2, CPU_ID_AA64MMFR0,
    CPU_ID_AA64MMFR1, CPU_ID_AA64MMFR2, CPU_ID_AA64PFR0, CPU_ID_AA64PFR1, CPU_ID_AA64SMFR0,
    CPU_ID_AA64ZFR0, CPU_LED_BLINK, CPU_LIDACTION, CiPtr, CpuInfo, MAXCPUS, curcpu,
    disable_irq_daif, enable_irq_daif,
};
use crate::arch::arm64::include::frame::Trapframe;
use crate::arch::arm64::include::param::PAGE_SIZE;
use crate::arch::arm64::include::vmparam::{VM_MIN_KERNEL_ADDRESS, VM_PHYS_SIZE, VM_PHYSSEG_MAX};
use crate::conf::vers::{CODENAME, VERSION};
use crate::dev::cfdrivers::pluart_init_cons;
use crate::kern::init_main::{BOOTHOWTO, PROC0};
use crate::kern::kern_malloc::{kmeminit_nkmempages, nkmempages};
use crate::kern::kern_sysctl::{sysctl_bounded_arr, sysctl_int, sysctl_rdquad, sysctl_rdstring};
use crate::kern::subr_log::init_static_msgbuf;
use crate::kern::vm_bsd::uvm_page_physload;
use crate::kprintf;
use crate::machine::bootinfo::{BootCpu, BootMp};
use crate::machine::bootinfo::{BootInfo, EfiMemmap, MemKind, MemMap, MemRegion};
use crate::machine::db_machdep::{db_enter, db_machine_init};
use crate::netinet::if_ether::ETHER_ADDR_LEN;
use crate::sys::buf::bufinit;
use crate::sys::errno::Errno;
use crate::sys::param::{NCARGS, roundup};
use crate::sys::proc::Proc;
use crate::sys::proc::ProcExt;
use crate::sys::reboot::RB_KDB;
use crate::sys::sysctl::SysctlBoundedArgs;
use crate::sys::systm::PHYSMEM;
use crate::sys::types::{Paddr, Psize, Vaddr};
use crate::unported;
use hal::boot::LoaderArgs;
use hal::mem::explicit_bzero;
use hal::mem::fdtblob;
use hal::user::pod_from_bytes;
use hal::vm::param::{atop, ptoa, round_page, trunc_page};
use hal::vm::pmap::BootstrapParams;
use hal::vm::uvmexp::UVMEXP;
use kernel::dev::arm64::cpu;
use kernel::dev::fdt::simplefb::simplefb_cnattach;
use kernel::dev::ofw::fdt::{
    FdtNode, FdtReg, OF_finddevice, OF_getprop, OF_getproplen, fdt_child_node, fdt_find_node,
    fdt_get_reg, fdt_init, fdt_is_compatible, fdt_next_node, fdt_node_property,
    fdt_node_property_int, fdt_take_property,
};
use kernel::dev::softraid::{sr_set_bootkey, sr_set_bootuuid};
use kernel::vm::km::{KvMap, install_submap};
use kernel::vm::km::{kernel_map, kernel_map_min, uvm_km_suballoc};
use kernel::vm::map::VM_MAP_PAGEABLE;
use kernel::vm::page::{VmPage, uvm_setpagesize};
use kernel::vm::types::UvmConstraintRange;
use sysdefs::dev::efi::{
    EFI_MEMORY_DESCRIPTOR_VERSION, EfiACPIMemoryNVS, EfiACPIReclaimMemory, EfiBootServicesCode,
    EfiBootServicesData, EfiConventionalMemory, EfiLoaderCode, EfiLoaderData, EfiMemoryDescriptor,
    EfiRuntimeServicesCode, EfiRuntimeServicesData, EfiUnusableMemory,
};
use sysdefs::dev::softraidvar::{SR_CRYPTO_MAXKEYBYTES, SR_UUID_MAX};

/// `dma_constraint`: every address, until the device tree narrows it
/// (`openbsd,dma-constraint`, M4).
pub static DMA_CONSTRAINT: UvmConstraintRange = UvmConstraintRange {
    ucr_low: Paddr::new(0),
    ucr_high: Paddr::new(usize::MAX),
};
/// `uvm_md_constraints[]`: the machine's DMA ranges.
pub static UVM_MD_CONSTRAINTS: [&UvmConstraintRange; 1] = [&DMA_CONSTRAINT];
/// The direct map covers at least this much, by the boot protocol's guarantee.
const DIRECT_MAP_MIN_SIZE: usize = 4 << 30;
/// `cpu_info_primary`: the boot CPU's `cpu_info`; its members `cpu.c` alone names are the
/// kernel's `cpu(4)` record (`kernel::dev::arm64::cpu`, N7.2c c2).
pub static CPU_INFO_PRIMARY: CpuInfo = CpuInfo::new();

/// `cpu_info[MAXCPUS]`: every attached CPU by unit, `cpu_info_primary` first.
pub static CPU_INFO: [CiPtr<CpuInfo>; MAXCPUS as usize] = {
    let mut a = [const { CiPtr::null() }; MAXCPUS as usize];
    a[0] = CiPtr::new(ptr::from_ref(&CPU_INFO_PRIMARY));
    a
};

/// `cpu_info_list` (`cpu.c`): the attached CPUs, linked through `ci_next`, headed by the
/// boot CPU.
pub fn cpu_info_list() -> &'static CpuInfo {
    &CPU_INFO_PRIMARY
}

/// The `cpu_info` of the application processor `unit` for the kernel's `cpu_attach`
/// (`ProcGlue::cpu_info_alloc`): `malloc(sizeof(*ci), M_DEVBUF, M_WAITOK | M_ZERO)`, never
/// freed (the C's live for ever), `ci_cpuid = unit`, `cpu_info[unit] = ci`, linked at
/// `cpu_info_list`'s tail, `ncpus++` (`cpu.c:1645-1652`).
pub fn cpu_info_alloc(unit: usize) -> &'static CpuInfo {
    let Some(p) = crate::kern::kern_malloc::malloc(
        size_of::<CpuInfo>(),
        crate::sys::malloc::M_DEVBUF,
        crate::sys::malloc::M_WAITOK | crate::sys::malloc::M_ZERO,
    ) else {
        crate::kern::subr_prf::panic(format_args!("cpu_attach: no memory for cpu_info"));
    };
    let ci = p.cast::<CpuInfo>();
    crate::kassert!(ci.as_ptr().is_aligned());
    // SAFETY: a fresh allocation of the right size and alignment, written once before use
    // and never freed (the C's `cpu_info`s live forever).
    let ci: &'static CpuInfo = unsafe {
        ci.write(CpuInfo::new());
        ci.as_ref()
    };
    ci.ci_cpuid.set(unit as u32);
    CPU_INFO[unit].set(ci);
    let mut last = cpu_info_list();
    // SAFETY: the list links `cpu_info`s that live forever.
    while let Some(next) = unsafe { last.ci_next.get().as_ref() } {
        last = next;
    }
    last.ci_next.set(ci);
    crate::kern::init_main::NCPUS.fetch_add(1, Ordering::Relaxed);
    ci
}

/// `proc0tf`: dummy trapframe for proc0.
static PROC0TF: StaticCell<Trapframe> = StaticCell::new(Trapframe::new());

/// `cold`: if set, still working on cold-start.
pub use crate::sys::systm::COLD;
/// `lid_action`: what closing the lid does (`machdep.lidaction`): the kernel's, for
/// gpiokeys(4) (N7.12b).
pub use kernel::base::sysctl::LID_ACTION;
/// `led_blink`: blink the LEDs (`machdep.led_blink`).
pub static LED_BLINK: AtomicI32 = AtomicI32::new(1);
/// Room for the relocated UEFI memory map (QEMU's has about 60 descriptors of 48 bytes).
const MMAP_MAX: usize = 16 * 1024;
/// `mmap`: the UEFI memory map, relocated by `getbootinfo` (see the module's deviations).
static MMAP: StaticCell<[u8; MMAP_MAX]> = StaticCell::new([0; MMAP_MAX]);
/// The bytes of a UEFI memory map too long for `mmap`, which `initarm` reports; 0 for none.
static MMAP_UNRELOCATED: AtomicU32 = AtomicU32::new(0);
/// `mmap_size`: bytes of `mmap` in use; 0 without UEFI.
pub static MMAP_SIZE: AtomicU32 = AtomicU32::new(0);
/// `mmap_desc_size`: the distance between two descriptors of `mmap`.
pub static MMAP_DESC_SIZE: AtomicU32 = AtomicU32::new(0);
/// `mmap_desc_ver`: the descriptors' version.
pub static MMAP_DESC_VER: AtomicU32 = AtomicU32::new(0);

/// `mmap`, `mmap_size` bytes long: the relocated UEFI memory map (empty without UEFI).
pub fn efi_mmap() -> &'static [u8] {
    let size = (MMAP_SIZE.load(Ordering::Acquire) as usize).min(MMAP_MAX);
    // SAFETY: `getbootinfo` writes the buffer once, on the boot CPU, before publishing
    // `MMAP_SIZE`; it is only read afterwards.
    unsafe { &MMAP.get()[..size] }
}

/// `initarm`, the half after `getbootinfo`: machine-dependent bootstrap, with memory as the
/// bootloader left it. Here: the pmap bootstrap, the physical memory, the console and the
/// `boot -d` hook.
///
/// Once, on the boot CPU, before anything else runs: only the boot has a [`LoaderArgs`].
pub fn initarm(args: &LoaderArgs, boot: &BootInfo) -> Result<(), &'static str> {
    // `openbsd,sr-bootuuid` and `openbsd,sr-bootkey` (efiboot's softraid boot volume and
    // key, copied into `sr_bootuuid`/`sr_bootkey` under NSOFTRAID): boot(8)'s entry copies
    // them (`getbootinfo`); without them the kernel's softraid's `SR_BOOT` stays zero.
    // The lines this part of `initarm` has to say wait for the console, which the C attaches
    // after `pmap_bootstrap` (see the module's deviations): the EFI memory map's length when
    // it is not relocated, and the usable regions skipped for being smaller than a page.
    let mut too_small = 0usize;
    // The memory map efiboot puts in /chosen (see the module's deviations); the system table's
    // address, a local of `initarm` in C, is read again from `/chosen` by `mainbus` and
    // `efi_attach`.
    // efi(4)'s `mmap`, `mmap_size` and `mmap_desc_size`, which `getbootinfo` relocated: `hal`'s
    // boot record, which the runtime services' install reads (N7.2b2a). It closes empty without
    // a map.
    let _ = hal::cpu::efi::set_boot_memory_map(efi_mmap(), MMAP_DESC_SIZE.load(Ordering::Relaxed));

    // The direct map is the bootloader's (see `hal::vm::pmap`'s arm64 backend).
    let regions = boot.memmap.regions();
    let map_end = regions
        .iter()
        .map(|r| r.base.as_usize() + r.length.as_usize())
        .max()
        .unwrap_or(0);
    // The kernel image by section, which pmap_bootstrap maps (`pmap_map_stolen`) and
    // pmap_extract translates (`hal::vm::pmap`'s arm64 backend), and the direct map:
    // pmap_bootstrap's parameters.
    let params = BootstrapParams {
        direct_base: Vaddr::new(boot.hhdm_offset),
        direct_end: Vaddr::new(
            boot.hhdm_offset + roundup(map_end, 1 << 30).max(DIRECT_MAP_MIN_SIZE),
        ),
        nx: false,
        first_avail: Paddr::new(0),
        image: Some(args.image()),
    };

    let usable = || regions.iter().filter(|r| r.kind == MemKind::Usable);

    // The device tree is read in place for the kernel's whole run (`hal::mem::fdtblob`, where
    // the C copies it into stolen memory), through the direct map: none of its frames may be
    // memory uvm is given.
    if let Some(tree) = fdtblob::adopt() {
        let Some(pa) = tree
            .as_ptr()
            .addr()
            .checked_sub(boot.hhdm_offset)
            .filter(|_| tree.as_ptr_range().end.addr() <= params.direct_end.as_usize())
        else {
            return Err("initarm: the device tree is outside the direct map");
        };
        let end = pa.saturating_add(tree.len());
        if usable().any(|r| {
            let base = r.base.as_usize();
            base < end && pa < base.saturating_add(r.length.as_usize())
        }) {
            return Err("initarm: the device tree lies in usable memory");
        }
    }

    UVMEXP.pagesize.store(PAGE_SIZE as i32, Ordering::Relaxed);
    uvm_setpagesize();

    // Make all physical memory available to UVM (pmap_physload_avail and the EFI memory map
    // loop of the C); before pmap_bootstrap, which steals from it (`hal::vm::pmap`'s arm64
    // backend).

    for r in usable() {
        if r.length.as_usize() < PAGE_SIZE {
            too_small += 1;
            continue;
        }
        let start = round_page(r.base.as_usize());
        let end = trunc_page(r.base.as_usize() + r.length.as_usize());
        if end <= start {
            continue;
        }
        uvm_page_physload(atop(start), atop(end), atop(start), atop(end), 0);
        PHYSMEM.fetch_add(atop(end - start), Ordering::Relaxed);
    }

    // Once, on the boot CPU, with the memory loaded and the MMU on (the C's ram_start and
    // ram_end, which `pmap_bootstrap` does not read, are not passed).
    let (_, _vstart) = crate::machine::pmap::pmap_bootstrap(&params);

    // The console, as the C attaches it: right after `pmap_bootstrap`, in the kernel's own
    // map (`pmap_bootstrap_bs_map`; see the module's deviations), before `kmeminit` and
    // `pmap_growkernel`, so nothing is printed before here but into the message buffer.
    consinit();
    if hal::boot::zone(hal::boot::Zone::Console) {
        crate::kern::subr_prf::panic(format_args!("boot-die 8: the console"));
    }

    let len = MMAP_UNRELOCATED.load(Ordering::Relaxed);
    if len != 0 {
        kprintf!("initarm: EFI memory map of {} bytes not relocated\n", len);
    }
    for _ in 0..too_small {
        kprintf!(" skipped - too small\n");
    }
    // `openbsd,dma-constraint`: `dma_constraint` is a constant here (every address, what
    // efiboot passes on QEMU); a narrower one is reported (see the module's deviations).
    // SAFETY: written by `getbootinfo` before `initarm`, on this CPU.
    if let Some((low, high)) = unsafe { BOOT_DMA_CONSTRAINT.read() }
        && (low != 0 || high != u64::MAX)
    {
        kprintf!(
            "initarm: dma constraint {:#x}-{:#x} not applied\n",
            low,
            high
        );
        let _ = unported!("dma_constraint from openbsd,dma-constraint");
    }

    // pmap_avail_fixup: nothing to fix up, the map is the bootloader's.

    // Make sure that we have enough KVA to initialize UVM. In particular, we need enough KVA
    // to be able to allocate the vm_page structures and nkmempages for malloc(9).
    kmeminit_nkmempages();
    let nkmempages = nkmempages();
    crate::machine::pmap::pmap_growkernel(Vaddr::new(
        VM_MIN_KERNEL_ADDRESS
            + 1024 * 1024 * 1024
            + PHYSMEM.load(Ordering::Relaxed) * size_of::<VmPage>()
            + ptoa(nkmempages),
    ));

    db_machine_init();

    // Firmware doesn't load symbols: ddb_init() (db_sym.c, db_elf.c) is not ported.

    if BOOTHOWTO.load(Ordering::Relaxed) & RB_KDB != 0 {
        db_enter();
    }
    Ok(())
}

/// The most usable ranges `getbootinfo` collects (`memreg[VM_PHYSSEG_MAX]` in C).
const NMEMREG: usize = VM_PHYSSEG_MAX;

/// `memreg[]`/`nmemreg`: the usable physical memory boot(8)'s entry gathers, a local of
/// `getbootinfo` here (file statics in C).
struct Memreg {
    reg: [FdtReg; NMEMREG],
    n: usize,
}

/// [`getbootinfo`] was called: what it writes ([`BOOTARGS`], [`BOOT_DMA_CONSTRAINT`], [`MMAP`]) is
/// written once.
static ENTERED: AtomicBool = AtomicBool::new(false);
/// `bootargs`: the kernel's copy of `/chosen`'s `bootargs` (boot(8)'s entry).
static BOOTARGS: StaticCell<[u8; 256]> = StaticCell::new([0; 256]);
/// `openbsd,dma-constraint` as boot(8) passed it, `(low, high)`; `initarm` reports a
/// narrower one (see the module's deviations).
static BOOT_DMA_CONSTRAINT: StaticCell<Option<(u64, u64)>> = StaticCell::new(None);

/// boot(8)'s entry (`Cpu::getbootinfo`): the half of `initarm` that reads what efiboot
/// passed: what `hal`'s landing took from it (`args`) and the device tree's `/chosen`
/// (`bootargs`, `openbsd,boothowto`, `openbsd,bootduid`, `openbsd,bootmac`, the softraid
/// boot volume and key, the UEFI memory map and system table, `openbsd,dma-constraint`),
/// and the physical memory: the EFI memory map's conventional and boot services memory (the
/// device tree's `/memory` without one), less `/reserved-memory`'s `no-map` regions and
/// the kernel's 64 MB block, whose part after the kernel and its symbols is usable too
/// (`pmap_physload_avail` in C). The direct map `start.S` began covers that memory
/// afterwards (see the module's deviations).
///
/// Once, on the boot CPU, before anything else: only the boot has a [`LoaderArgs`], and a second
/// call is refused.
pub fn getbootinfo(args: &LoaderArgs) -> Result<BootInfo, &'static str> {
    // Once: a second call would write the statics below under the references the first gave.
    if ENTERED.swap(true, Ordering::Relaxed) {
        return Err("getbootinfo: called twice");
    }
    // The C's `initarm` sets tpidr_el1 (and x18, its curcpu register) to cpu_info_primary after
    // the pmap's bootstrap. Here it comes first, so curcpu() works for everything below, a
    // panic(9)'s too; the exception vectors are the landing's (`hal`'s `boot.rs`).
    // tpidr_el1 names the boot CPU's cpu_info, whose head is its core (hal::cpu).
    hal::cpu::set_current(&CPU_INFO_PRIMARY.core);
    // The message buffer, a static here (the C's waits for its stolen pages): what is printed
    // from now on is in `dmesg`. Its lock raises the level, which asks `curcpu()`.
    init_static_msgbuf();
    // `arm_intr_func`: `hal::cpu::intr`'s defaults until a controller attaches and installs
    // itself (the kernel's ampintc or agintc; N7.2a2, N7.2a3).

    let image = args.image();
    let kernbase = image.start.as_usize();
    let kvo = image.phys_off;
    let kernel_phys = kernbase.wrapping_add(kvo);

    // The bootloader has loaded us into a 64MB block.
    let (block, block_size) = args.load_block();
    let memstart = block.as_usize();
    let memend = memstart + block_size.as_usize();

    // `openbsd,sr-bootuuid` and `openbsd,sr-bootkey` (efiboot's softraid boot volume and
    // key): copied for softraid(4) and wiped from the tree, as the C's `initarm` does, through
    // `hal`'s one mutable view of the blob, before `fdt_init` adopts it for the run and every
    // other `/chosen` property is read below.
    let _ = fdtblob::with_boot_mut(|blob| {
        let mut uuid = [0u8; SR_UUID_MAX];
        if fdt_take_property(blob, b"/chosen", b"openbsd,sr-bootuuid", &mut uuid) {
            sr_set_bootuuid(&uuid);
        }
        // The key's one copy outside the blob and softraid's own, wiped once handed over.
        let mut key = [0u8; SR_CRYPTO_MAXKEYBYTES];
        if fdt_take_property(blob, b"/chosen", b"openbsd,sr-bootkey", &mut key) {
            sr_set_bootkey(&key);
        }
        explicit_bzero(&mut key);
    });
    // A blob the landing took by its magic and the kernel's reader refuses.
    if fdt_init(fdtblob::adopt()) == 0 {
        return Err("initarm: corrupt FDT");
    }

    let mut howto = 0;
    let mut duid = None;
    let mut mmap_start = 0u64;
    let mut mmap_size = 0u32;
    let mut mmap_desc_size = 0u32;
    let mut mmap_desc_ver = 0u32;
    let mut system_table = 0u64;
    if let Some(node) = fdt_find_node(b"/chosen") {
        let be32 = |p: &[u8]| u32::from_be_bytes([p[0], p[1], p[2], p[3]]);
        let be64 = |p: &[u8]| u64::from_be_bytes([p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7]]);
        let prop = |name: &[u8]| fdt_node_property(Some(node), name).unwrap_or(&[]);

        let p = prop(b"bootargs");
        if !p.is_empty() {
            collect_kernel_args(p);
        }
        let p = prop(b"openbsd,boothowto");
        if p.len() == 4 {
            howto = be32(p) as i32;
        }
        let p = prop(b"openbsd,bootduid");
        if p.len() == 8 {
            let mut d = [0u8; 8];
            d.copy_from_slice(p);
            duid = Some(d);
        }
        let p = prop(b"openbsd,bootmac");
        if p.len() == ETHER_ADDR_LEN {
            let mut lladdr = [0u8; ETHER_ADDR_LEN];
            lladdr.copy_from_slice(p);
            // SAFETY: the boot CPU, before autoconfiguration reads it.
            unsafe { BOOTMAC.write(Some(lladdr)) };
        }
        // `openbsd,sr-bootuuid` and `openbsd,sr-bootkey` were taken before `fdt_init`.

        let p = prop(b"openbsd,uefi-mmap-start");
        if p.len() == 8 {
            mmap_start = be64(p);
        }
        let p = prop(b"openbsd,uefi-mmap-size");
        if p.len() == 4 {
            mmap_size = be32(p);
        }
        let p = prop(b"openbsd,uefi-mmap-desc-size");
        if p.len() == 4 {
            mmap_desc_size = be32(p);
        }
        let p = prop(b"openbsd,uefi-mmap-desc-ver");
        if p.len() == 4 {
            mmap_desc_ver = be32(p);
        }
        let p = prop(b"openbsd,uefi-system-table");
        if p.len() == 8 {
            system_table = be64(p);
        }
        let p = prop(b"openbsd,dma-constraint");
        if p.len() == 16 {
            // SAFETY: the boot CPU, before `initarm` reads it.
            unsafe { BOOT_DMA_CONSTRAINT.write(Some((be64(p), be64(&p[8..])))) };
        }
    }

    let cmdline = process_kernel_args();

    // The UEFI memory map, which efiboot left in loader data the kernel never hands to uvm:
    // read through the direct map, and relocated for efi(4) when it fits.
    let mapped = mmap_start != 0
        && mmap_size != 0
        && args.direct_map(mmap_start, mmap_start.saturating_add(u64::from(mmap_size)));
    let mut efi_memmap = None;
    if mapped && mmap_size as usize <= MMAP_MAX {
        // SAFETY: once (`ENTERED`), on the boot CPU, and no reference to the buffer exists yet:
        // `efi_mmap` lends its first `MMAP_SIZE` bytes, 0 until the store below.
        let map = unsafe { &mut MMAP.get_mut()[..mmap_size as usize] };
        if args.read_phys(mmap_start, map).is_err() {
            return Err("initarm: the EFI memory map is not the loader's memory");
        }
        MMAP_DESC_SIZE.store(mmap_desc_size, Ordering::Relaxed);
        MMAP_DESC_VER.store(mmap_desc_ver, Ordering::Relaxed);
        MMAP_SIZE.store(mmap_size, Ordering::Release);
        efi_memmap = Some(EfiMemmap {
            map: efi_mmap(),
            desc_size: mmap_desc_size,
            desc_ver: mmap_desc_ver,
        });
    } else if mapped {
        MMAP_UNRELOCATED.store(mmap_size, Ordering::Relaxed);
    }

    // Make all other physical memory available to UVM.
    let mut memreg = Memreg {
        reg: [FdtReg::default(); NMEMREG],
        n: 0,
    };
    // The descriptors, `mmap_desc_size` bytes apart, each copied out of the loader's memory.
    let descs = || {
        let n = if mapped {
            mmap_size.checked_div(mmap_desc_size).unwrap_or(0)
        } else {
            0
        };
        (0..u64::from(n)).filter_map(|i| {
            let off = i * u64::from(mmap_desc_size);
            let mut d = [0u8; size_of::<EfiMemoryDescriptor>()];
            if off + d.len() as u64 > u64::from(mmap_size) {
                return None;
            }
            args.read_phys(mmap_start + off, &mut d).ok()?;
            pod_from_bytes::<EfiMemoryDescriptor>(&d)
        })
    };
    if mapped
        && mmap_desc_ver == EFI_MEMORY_DESCRIPTOR_VERSION
        && mmap_desc_size as usize >= size_of::<EfiMemoryDescriptor>()
    {
        // Load all memory marked as EfiConventionalMemory, EfiBootServicesCode or
        // EfiBootServicesData. The initial 64MB memory block should be marked as
        // EfiLoaderData so it won't be added here.
        for desc in descs() {
            if desc.Type == EfiConventionalMemory
                || desc.Type == EfiBootServicesCode
                || desc.Type == EfiBootServicesData
            {
                memreg_add(
                    &mut memreg,
                    &FdtReg {
                        addr: desc.PhysicalStart,
                        size: ptoa(desc.NumberOfPages as usize) as u64,
                    },
                );
            }
        }
    } else {
        let Some(node) = fdt_find_node(b"/memory") else {
            return Err("initarm: no memory specified");
        };
        let mut i = 0;
        while memreg.n < NMEMREG {
            let Ok(reg) = fdt_get_reg(Some(node), i) else {
                break;
            };
            i += 1;
            if reg.size == 0 {
                continue;
            }
            memreg_add(&mut memreg, &reg);
        }
    }

    // Remove reserved memory.
    if let Some(node) = fdt_find_node(b"/reserved-memory") {
        let mut node = fdt_child_node(Some(node));
        while node.is_some() {
            if fdt_node_property(node, b"no-map").is_some()
                && let Ok(reg) = fdt_get_reg(node, 0)
                && reg.size != 0
            {
                memreg_remove(&mut memreg, &reg);
            }
            node = fdt_next_node(node);
        }
    }

    // Remove the initial 64MB block.
    memreg_remove(
        &mut memreg,
        &FdtReg {
            addr: memstart as u64,
            size: (memend - memstart) as u64,
        },
    );

    // The block: the kernel, its symbols and start.S's tables, then free memory.
    let image_end = args.symbols_end().as_usize().max(image.end.as_usize());
    let kernel_end = round_page(image_end)
        .wrapping_add(kvo)
        .clamp(memstart, memend);

    let mut memmap = MemMap::new();
    let mut push = |base: u64, end: u64, kind: MemKind| {
        end <= base
            || memmap.push(MemRegion {
                base: Paddr::new(base as usize),
                length: Psize::new((end - base) as usize),
                kind,
            })
    };
    let mut ok = push(
        memstart as u64,
        kernel_end as u64,
        MemKind::KernelAndModules,
    );
    if args.direct_map(kernel_end as u64, memend as u64) {
        ok &= push(kernel_end as u64, memend as u64, MemKind::Usable);
    }
    for r in &memreg.reg[..memreg.n] {
        // Memory the direct map cannot reach stays out of uvm's way (Reserved).
        let kind = if args.direct_map(r.addr, r.addr + r.size) {
            MemKind::Usable
        } else {
            MemKind::Reserved
        };
        ok &= push(r.addr, r.addr + r.size, kind);
    }
    // What uvm never gets, for the map's sake: the firmware's and efiboot's own memory.
    for desc in descs() {
        let t = desc.Type;
        let kind =
            if t == EfiConventionalMemory || t == EfiBootServicesCode || t == EfiBootServicesData {
                continue;
            } else if t == EfiLoaderCode || t == EfiLoaderData {
                MemKind::BootloaderReclaimable
            } else if t == EfiRuntimeServicesCode || t == EfiRuntimeServicesData {
                MemKind::ReservedMapped
            } else if t == EfiACPIReclaimMemory {
                MemKind::AcpiReclaimable
            } else if t == EfiACPIMemoryNVS {
                MemKind::AcpiNvs
            } else if t == EfiUnusableMemory {
                MemKind::BadMemory
            } else {
                MemKind::Reserved
            };
        let base = desc.PhysicalStart;
        let end = base + ptoa(desc.NumberOfPages as usize) as u64;
        // The kernel's block is listed above.
        if base < memend as u64 && end > memstart as u64 {
            continue;
        }
        ok &= push(base, end, kind);
    }
    if !ok {
        return Err("initarm: too many memory regions");
    }

    Ok(BootInfo {
        bootloader_name: c"boot(8)",
        bootloader_version: c"efiboot",
        cmdline,
        hhdm_offset: args.direct_base().as_usize(),
        kernel_phys: Paddr::new(kernel_phys),
        kernel_virt: Vaddr::new(kernbase),
        rsdp: None,
        dtb: fdtblob::adopt().map(|t| NonNull::from(t).cast()),
        memmap,
        efi_system_table: (system_table != 0).then(|| Paddr::new(system_table as usize)),
        // efiboot's SMBIOS table is the kernel's smbios(4) business (efi0's smbios0, not
        // ported): nothing reads it from here.
        smbios: None,
        efi_memmap,
        // efiboot's efi_framebuffer() puts the GOP frame buffer in the tree as
        // /chosen/framebuffer, where simplefb finds it, as in C: `BootInfo` carries none.
        // `/cpus`'s count for the boot banner (`bsd: N processors`): the processors start
        // through `hal::cpu::start` from `cpu_attach` (N7.2c c1), not through this record.
        mp: bootarg_mp(),
        howto,
        duid,
    })
}

/// The `reg` (the MPIDR affinity) of each `cpu` node of `/cpus` under boot(8), in tree
/// order, `MAXCPUS` at most, to `f` with its index; their count.
fn bootarg_cpus(mut f: impl FnMut(usize, u64)) -> usize {
    let cpus = fdt_find_node(b"/cpus");
    if cpus.is_none() {
        return 0;
    }
    let acells = fdt_node_property_int(cpus, b"#address-cells").unwrap_or(2) as usize;
    let mut n = 0;
    let mut node = fdt_child_node(cpus);
    while node.is_some() && n < MAXCPUS as usize {
        let is_cpu = fdt_node_property(node, b"device_type")
            .is_some_and(|t| t.starts_with(b"cpu\0") || t == b"cpu");
        if let Some(reg) = fdt_node_property(node, b"reg")
            && is_cpu
            && (acells == 1 || acells == 2)
            && reg.len() >= 4 * acells
        {
            let mut hwid = 0u64;
            for c in reg[..4 * acells].chunks(4) {
                hwid = (hwid << 32) | u64::from(u32::from_be_bytes([c[0], c[1], c[2], c[3]]));
            }
            f(n, hwid);
            n += 1;
        }
        node = fdt_next_node(node);
    }
    n
}

/// The processors under boot(8) (`MULTIPROCESSOR`): `/cpus`'s `cpu` nodes, counted for the
/// boot banner's `bsd: N processors` line whatever their `enable-method` (until N7.2c c1 only
/// with `/psci`, the one way LZ started them; the spin table is real now). Nothing starts a
/// processor through it on arm64 (`bootarg_mp_start`).
fn bootarg_mp() -> Option<BootMp> {
    let n = bootarg_cpus(|_, _| {});
    if n == 0 {
        return None;
    }
    Some(BootMp {
        bsp_hwid: read_specialreg!("mpidr_el1") & MPIDR_AFF,
        ncpus: n,
        cpu: bootarg_mp_cpu,
        start: bootarg_mp_start,
    })
}

/// [`BootMp::cpu`] under boot(8): processor `i` of `/cpus` (the tree walked again: nothing
/// on arm64 asks for one, the banner reads the count).
fn bootarg_mp_cpu(i: usize) -> BootCpu {
    let mut hwid = u64::MAX;
    bootarg_cpus(|k, h| {
        if k == i {
            hwid = h;
        }
    });
    BootCpu {
        processor_id: i as u32,
        hwid,
    }
}

/// [`BootMp::start`] under boot(8): refused. arm64's processors start through
/// `hal::cpu::start` (the kernel's `cpu(4)`, N7.2c c1, c2), which owns the entry
/// point, the context and the stack; the record's start is amd64's (N10).
fn bootarg_mp_start(i: usize, _arg: usize) {
    crate::kern::subr_prf::panic(format_args!(
        "bootarg_mp_start: cpu {i}: arm64 starts its processors through hal"
    ));
}

/// `collect_kernel_args`: make a local copy of the bootargs.
fn collect_kernel_args(args: &[u8]) {
    // SAFETY: the boot CPU, during boot(8)'s entry, before anything reads `BOOTARGS`.
    let buf = unsafe { BOOTARGS.get_mut() };
    let len = args.iter().position(|&c| c == 0).unwrap_or(args.len());
    let n = len.min(buf.len() - 1);
    buf[..n].copy_from_slice(&args[..n]);
    buf[n] = 0;
}

/// `process_kernel_args`: skips the kernel image's name in `bootargs` and returns the rest,
/// `boot_args` (the flags themselves are `BootInfo::boothowto`'s; the C parses them here,
/// and `start_kernel` prints the `bootargs:` line).
fn process_kernel_args() -> &'static CStr {
    // SAFETY: written by `collect_kernel_args` on this CPU, read-only from here on.
    let buf: &'static [u8; 256] = unsafe { BOOTARGS.get() };
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len() - 1);
    // Skip the kernel image filename.
    let mut cp = buf[..len].iter().position(|&c| c == b' ').unwrap_or(len);
    while cp < len && buf[cp] == b' ' {
        cp += 1;
    }
    CStr::from_bytes_until_nul(&buf[cp..]).unwrap_or(c"")
}

/// `memreg_add`: adds a range, merged with an adjacent one when it can be.
fn memreg_add(m: &mut Memreg, reg: &FdtReg) {
    for r in &mut m.reg[..m.n] {
        if reg.addr == r.addr + r.size {
            r.size += reg.size;
            return;
        }
        if reg.addr + reg.size == r.addr {
            r.addr = reg.addr;
            r.size += reg.size;
            return;
        }
    }
    if m.n >= NMEMREG {
        return;
    }
    m.reg[m.n] = *reg;
    m.n += 1;
}

/// `memreg_remove`: removes a range, splitting the one it falls inside.
fn memreg_remove(m: &mut Memreg, reg: &FdtReg) {
    let start = reg.addr;
    let end = reg.addr + reg.size;

    let mut i = 0;
    while i < m.n {
        let mut memstart = m.reg[i].addr;
        let mut memend = m.reg[i].addr + m.reg[i].size;

        if end <= memstart || start >= memend {
            i += 1;
            continue;
        }

        if start <= memstart {
            memstart = end.min(memend);
        }
        if end >= memend {
            memend = start.max(memstart);
        }

        if start > memstart && end < memend {
            if m.n < NMEMREG {
                m.reg[m.n] = FdtReg {
                    addr: end,
                    size: memend - end,
                };
                m.n += 1;
            }
            memend = start;
        }
        m.reg[i].addr = memstart;
        m.reg[i].size = memend - memstart;
        i += 1;
    }

    // Remove empty slots.
    let mut i = m.n;
    while i > 0 {
        i -= 1;
        if m.reg[i].size == 0 {
            m.reg.copy_within(i + 1..m.n, i);
            m.n -= 1;
        }
    }
}

/// `cpu_startup`: machine-dependent startup code (see the module's deviations).
pub fn cpu_startup() {
    // proc0.p_addr = proc0paddr, curpcb = &proc0paddr->u_pcb: hal's static u-area (E4).
    hal::cpu::thread::boot_uarea(hal::ds::pin::pin_static(&PROC0));

    // Give pmap a chance to set up a few more things now the vm is initialised: the
    // trampoline's tables (hal's `pmap_postinit`, N4.8d).
    hal::arch::arm64::pmap::postinit();

    // The message buffer mapping and initmsgbuf: the message buffer is static (M2).

    // Identify ourselves for the msgbuf (everything printed earlier will not be buffered).
    kprintf!("{}", VERSION);
    // The release's code name on a line of its own (N6.8; `conf/vers.rs`, Redesign).
    kprintf!("{}\n", CODENAME);

    let physmem = PHYSMEM.load(Ordering::Relaxed);
    kprintf!(
        "real mem  = {} ({}MB)\n",
        ptoa(physmem),
        ptoa(physmem) / 1024 / 1024
    );

    // Allocate a submap for exec arguments. This map effectively limits the number of
    // processes exec'ing at any time.
    let mut minaddr = kernel_map_min().as_usize();
    let mut maxaddr = 0;
    let exec_map = uvm_km_suballoc(
        kernel_map(),
        &mut minaddr,
        &mut maxaddr,
        16 * NCARGS,
        VM_MAP_PAGEABLE,
        false,
        None,
    );
    install_submap(KvMap::Exec, exec_map);

    // Allocate a submap for physio
    let phys_map = uvm_km_suballoc(
        kernel_map(),
        &mut minaddr,
        &mut maxaddr,
        VM_PHYS_SIZE,
        0,
        false,
        None,
    );
    install_submap(KvMap::Phys, phys_map);

    // Set up buffers, so they can be used to read disk labels.
    bufinit();

    let free = UVMEXP.free.load(Ordering::Relaxed).max(0) as usize;
    kprintf!(
        "avail mem = {} ({}MB)\n",
        ptoa(free),
        ptoa(free) / 1024 / 1024
    );

    // curpcb = &proc0paddr->u_pcb (hal::cpu::thread::boot_uarea, above).
    let curpcb = PROC0.pcb();
    curpcb.pcb_flags.set(0);
    curpcb.pcb_tf.set(PROC0TF.as_ptr());

    // sched_blockcpu = CPUTYP_L: __HAVE_CPU_TOPOLOGY (M5-b2).

    if crate::kern::init_main::BOOTHOWTO.load(Ordering::Relaxed) & crate::sys::reboot::RB_CONFIG
        != 0
    {
        #[cfg(feature = "boot_config")]
        crate::machine::autoconf::user_config();
        #[cfg(not(feature = "boot_config"))]
        kprintf!("kernel does not support -c; continuing..\n");
    }
    // HIBERNATE: not configured.
}

/// `consinit`: attaches the console, once.
pub fn consinit() {
    static CONSINIT_CALLED: AtomicBool = AtomicBool::new(false);

    if CONSINIT_CALLED.swap(true, Ordering::Relaxed) {
        return;
    }

    // amluart, cduart, com_fdt, exuart, imxuart, mvuart and qcuart consoles: hardware QEMU
    // virt does not have (deferred drivers).
    let _ = pluart_init_cons();
    // The frame buffer is the console only when /chosen's stdout-path names it; QEMU's
    // names the PL011 unless efiboot's `fb0` console is chosen.
    simplefb_init_cons();
}

/// `simplefb_init_cons`'s lookup: the node `/chosen` names as the console, if it is a
/// `simple-framebuffer`, and its first `reg`, handed to the kernel's simplefb
/// (`kernel::dev::fdt::simplefb::simplefb_cnattach`, which draws the early console); then USB
/// keyboards may become the console input device.
fn simplefb_init_cons() {
    let Some(node) = fdt_find_cons(b"simple-framebuffer") else {
        return;
    };

    let reg = fdt_get_reg(Some(node), 0).ok();
    let node = STDOUT_NODE.load(Ordering::Relaxed);
    if simplefb_cnattach::<crate::kern::proc_glue::BsdProcGlue>(node, reg).is_err() {
        return;
    }

    // Allow USB keyboards to become the console input device.
    kernel::dev::usb::ukbd::ukbd_cnattach();
}

/// `stdout_node`: the console's device tree node.
pub static STDOUT_NODE: AtomicI32 = AtomicI32::new(0);
/// `stdout_speed`: the speed `stdout-path` asked for, if any.
pub static STDOUT_SPEED: AtomicI32 = AtomicI32::new(0);

/// `fdt_find_cons`: the node of the console `/chosen`'s `stdout-path` (or the `serial0`
/// alias) names, if it is compatible with `name`; `None` for the C's NULL.
pub fn fdt_find_cons(name: &[u8]) -> Option<FdtNode> {
    let mut alias: &[u8] = b"serial0";
    let mut buf = [0u8; 128];
    let mut stdout: Option<&[u8]> = None;

    // First check if "stdout-path" is set.
    let node = fdt_find_node(b"/chosen");
    if node.is_some()
        && let Some(prop) = fdt_node_property(node, b"stdout-path")
        && !prop.is_empty()
    {
        let mut path = &prop[..prop.iter().position(|&c| c == 0).unwrap_or(prop.len())];
        if let Some(colon) = path.iter().position(|&c| c == b':') {
            let n = colon.min(buf.len() - 1);
            buf[..n].copy_from_slice(&path[..n]);
            let speed = &path[colon + 1..];
            STDOUT_SPEED.store(atoi(speed), Ordering::Relaxed);
            path = &buf[..n];
        }
        if path.first() != Some(&b'/') {
            // It's an alias.
            alias = path;
        } else {
            stdout = Some(path);
        }
    }

    // Perform alias lookup if necessary.
    let alias_buf;
    if stdout.is_none() {
        let node = fdt_find_node(b"/aliases");
        if node.is_some()
            && let Some(prop) = fdt_node_property(node, alias)
        {
            alias_buf = prop;
            stdout = Some(
                &alias_buf[..alias_buf
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(alias_buf.len())],
            );
        }
    }

    // Lookup the physical address of the interface.
    if let Some(stdout) = stdout {
        let node = fdt_find_node(stdout);
        if node.is_some() && fdt_is_compatible(node, name) {
            STDOUT_NODE.store(OF_finddevice(stdout), Ordering::Relaxed);
            return node;
        }
    }
    None
}

/// `atoi` of the speed after the colon of `stdout-path`.
fn atoi(s: &[u8]) -> i32 {
    let mut n: i32 = 0;
    for &c in s {
        if !c.is_ascii_digit() {
            break;
        }
        n = n.wrapping_mul(10).wrapping_add(i32::from(c - b'0'));
    }
    n
}

/// `need_resched`: asks `ci` to reschedule.
pub fn need_resched(ci: &CpuInfo) {
    ci.core.set_want_resched(1);

    // There's a risk we'll be called before the idle threads start
    // SAFETY: `ci_curproc` names a thread on the CPU, hence alive (a thread is freed only
    // after it switched away for good).
    if let Some(p) = unsafe { ci.curproc_ptr().as_ref() } {
        aston(p);
        cpu::cpu_kick(ci.ci_cpuid.get() as usize);
    }
}

/// `aston(p)`: `p->p_md.md_astpending = 1`.
pub fn aston(p: &Proc) {
    p.machine.md.md_astpending.store(1, Ordering::Relaxed);
}

/// `setsoftast()`: `aston(curcpu()->ci_curproc)`.
pub fn setsoftast() {
    // SAFETY: `ci_curproc` names the thread on this CPU, hence alive.
    if let Some(p) = unsafe { curcpu().curproc_ptr().as_ref() } {
        aston(p);
    }
}

/// `signotify(p)` (`<machine/cpu.h>`): notify the current process (p) that it has a signal
/// pending, process as soon as possible: `MULTIPROCESSOR`'s `aston(p)` and
/// `cpu_unidle(p->p_cpu)` (the kernel is always MP, decision 40; the C's uniprocessor
/// `setsoftast()` is not called here).
pub fn signotify(p: &Proc) {
    aston(p);
    if let Some(ci) = p.cpu() {
        cpu::cpu_unidle(ci.ci_cpuid.get() as usize);
    }
}

/// `clear_resched(ci)`.
pub fn clear_resched(ci: &CpuInfo) {
    ci.core.set_want_resched(0);
}

/// `cpu_idle_enter`: the idle thread checks the run queues with interrupts masked, so an
/// interrupt between the check and the `wfi` wakes the `wfi`.
pub fn cpu_idle_enter() {
    disable_irq_daif();
}

/// `cpu_idle_cycle`: `(*cpu_idle_cycle_fcn)()` (the kernel's `cpu(4)`'s, `cpu_wfi` or the
/// PSCI idle cycle `cpu_psci_init` chose), then let the pending interrupt in and mask again
/// for the next check.
pub fn cpu_idle_cycle() {
    cpu::cpu_idle_cycle();
    // SAFETY: the idle thread runs at IPL_NONE with nothing held: interrupts may come in.
    unsafe { enable_irq_daif() };
    disable_irq_daif();
}

/// `cpu_idle_leave`.
pub fn cpu_idle_leave() {
    // SAFETY: as for `cpu_idle_cycle`.
    unsafe { enable_irq_daif() };
}

/// `fault()` of the trap code (`hal::prf::Printf::fault`, through `bsd`'s `printf`):
/// `panicstr` claimed for this CPU's `ci_panicbuf`, the message formatted into it and printed
/// with `db_printf` (the `DDB` build's).
pub fn fault(args: core::fmt::Arguments<'_>) {
    // An exception before `getbootinfo` gave this CPU its `curcpu()`: without one the lines
    // below would fault again, for ever.
    <crate::machine::Machine as crate::machine::Cpu>::panic_early();
    let ci = curcpu();
    crate::kern::subr_prf::panicstr_claim(ci.ci_panicbuf.get().cast::<u8>());

    // SAFETY: this CPU's buffer, written only by this CPU, with no other reference alive.
    let buf = unsafe { &mut *ci.ci_panicbuf.get() };
    crate::kern::subr_prf::vsnprintf(buf, args);
    // Not in the C (feature `qemu`), as in `panic`: the text for a boot with no console yet.
    hal::boot::early_write(format_args!("fault: {}\n", crate::kern::subr_prf::Str(buf)));
    crate::kern::subr_prf::db_printf(format_args!("{}\n", crate::kern::subr_prf::Str(buf)));
}

/// `cpuctl_vars[]`: the `machdep` integers `sysctl_bounded_arr` serves.
static CPUCTL_VARS: [SysctlBoundedArgs; 1] =
    [SysctlBoundedArgs::new(CPU_LIDACTION, &LID_ACTION, 0, 2)];

/// `cpu_sysctl`: machine dependent system variables.
pub fn cpu_sysctl(
    name: &[i32],
    oldp: usize,
    oldlenp: &mut usize,
    newp: usize,
    newlen: usize,
    _p: &Proc,
) -> Result<(), Errno> {
    // all sysctl names at this level are terminal
    let [first] = *name else {
        return Err(Errno::ENOTDIR); // overloaded
    };

    let quad = |oldlenp: &mut usize, v: &AtomicU64| {
        sysctl_rdquad(oldp, oldlenp, newp, v.load(Ordering::Relaxed) as i64)
    };
    match first {
        CPU_COMPATIBLE => {
            let node = OF_finddevice(b"/");
            let len = OF_getproplen(node, b"compatible");
            if len <= 0 {
                return Err(Errno::EOPNOTSUPP);
            }
            let mut compatible = alloc::vec![0u8; len as usize];
            OF_getprop(node, b"compatible", &mut compatible);
            compatible[len as usize - 1] = 0;
            sysctl_rdstring(oldp, oldlenp, newp, &compatible)
        }
        CPU_ID_AA64ISAR0 => quad(oldlenp, &cpu::CPU_ID_AA64ISAR0),
        CPU_ID_AA64ISAR1 => quad(oldlenp, &cpu::CPU_ID_AA64ISAR1),
        CPU_ID_AA64ISAR2 => quad(oldlenp, &cpu::CPU_ID_AA64ISAR2),
        CPU_ID_AA64PFR0 => quad(oldlenp, &cpu::CPU_ID_AA64PFR0),
        CPU_ID_AA64PFR1 => quad(oldlenp, &cpu::CPU_ID_AA64PFR1),
        CPU_ID_AA64MMFR0 => quad(oldlenp, &cpu::CPU_ID_AA64MMFR0),
        CPU_ID_AA64MMFR1 => quad(oldlenp, &cpu::CPU_ID_AA64MMFR1),
        CPU_ID_AA64MMFR2 => quad(oldlenp, &cpu::CPU_ID_AA64MMFR2),
        CPU_ID_AA64SMFR0 => sysctl_rdquad(oldp, oldlenp, newp, 0),
        CPU_ID_AA64ZFR0 => quad(oldlenp, &cpu::CPU_ID_AA64ZFR0),
        CPU_LED_BLINK => {
            let error = sysctl_int(oldp, oldlenp, newp, newlen, &LED_BLINK);
            // If we were false and are now true, the C starts the timer
            // (blink_led_timeout); with no blink_led registered (blink_led_register and
            // the LED drivers are not ported) that function returns at once.
            error
        }
        _ => sysctl_bounded_arr(&CPUCTL_VARS, name, oldp, oldlenp, newp, newlen),
    }
}
/* </CODE> */

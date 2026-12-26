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

/*
 * Copyright (c) 2016 Dale Rahn <drahn@dalerahn.com>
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
 * Copyright (c) 2014 Patrick Wildt <patrick@blueri.se>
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
//! arm64's `machdep.c`: the machine from the loader's hand-over to a kernel that prints
//! ([`initarm`]), its console ([`consinit`]), its part of `main` ([`cpu_startup`]), its own part of
//! `sysctl(2)`, `machdep.*` ([`cpu_sysctl`]), and its numbers for the virtual memory system
//! ([`VM_MACHINE`]).
//!
//! Upstream: sys/arch/arm64/arm64/machdep.c @ 3ce1f3f79392
//! Upstream: sys/arch/arm64/include/cpu.h @ 3ce1f3f79392
//! Upstream: sys/arch/arm64/include/vmparam.h @ 3ce1f3f79392
//! Upstream: sys/arch/arm64/include/exec.h @ 3ce1f3f79392
//! LZ: sys/arch/arm64/arm64/machdep.rs@e8249449d905
//! LZ: sys/arch/arm64/include/cpu.rs@e8249449d905
//! LZ: sys/arch/arm64/include/vmparam.rs@e8249449d905
//! LZ: sys/arch/arm64/include/exec.rs@e8249449d905
//!
//! **The order of the start.** `hal`'s `start.S` and landing have set up EL1, the MMU, the
//! vectors and the direct map of the kernel's gigabyte and of the device tree's, and have checked
//! that there is a tree. Then [`initarm`]: the boot CPU's record, the message buffer, softraid's
//! boot key taken and wiped, the device tree adopted, `/chosen`, the firmware's memory map copied,
//! the memory gathered, `boothowto`, the tree's frames checked against it, the page size, the
//! memory loaded, `pmap_bootstrap`, the console, the kernel's address space grown, `boot -d`, the
//! boot banner. What another machine does before its `main` is its own function, called by the
//! image's first one (amd64's is `init_x86_64`, over boot(8)'s argument list); what `main` calls
//! by name in its machine's module is `consinit` and `cpu_startup`.
//!
//! **What is trusted.** The loader and the firmware, for which memory is free, as the C trusts
//! them: a range they call memory is mapped cached and given to uvm. Checked here: that a range is
//! not empty and does not wrap, that the direct map reaches it, that it is not the kernel's block,
//! a `no-map` region or the device tree. `hal` checks what it reads of the loader's memory
//! ([`LoaderArgs::read_phys`]).
//!
//! ## Deviations
//! - `start.S` has set up the MMU and the direct map before [`initarm`], so the C's page table work
//!   is done there (`docs/ARCHITECTURE.md`): `pmap_avail_fixup` and `pmap_physload_avail` have
//!   nothing left to do, since what follows the kernel in its 64 MB block is one more range of
//!   free memory. The memory is loaded before `pmap_bootstrap` (after the console in the C),
//!   because `pmap_bootstrap` steals its tables from it. Memory past the 512 GB of the direct
//!   map is not used.
//! - The device tree is read where efiboot left it, for the kernel's whole run
//!   (`hal::mem::fdtblob`), and not copied to stolen pages: a tree any of whose frames is
//!   memory uvm would get is refused. The firmware's memory map is copied into `hal`'s record
//!   (`hal::cpu::efi`), its one reader, and not into stolen pages; a map longer than the
//!   record gives its memory but no runtime services, with a line on the console.
//! - `openbsd,sr-bootuuid` and `openbsd,sr-bootkey` are taken and wiped before `fdt_init`, after
//!   it in the C: the tree is only shared from then on.
//! - A range of memory that goes past the last address is not memory; the C adds it as it wraps
//!   and stops in `uvm_page_physload` (`docs/OPENBSD_BUGS.md`, row 1260).
//! - Every range of a `no-map` node of `/reserved-memory` is taken out of the memory, where the
//!   C takes the first alone (row 1261), and a page that is reserved in part is not used, where
//!   the C uses the last page of a region that ends inside it (row 1262).
//! - `physmem` (`real mem` at boot, `hw.physmem`) counts the pages uvm is given; the C counts
//!   the kernel's whole 64 MB block (`pmap.c:2114`) and each other range (`machdep.c:1092`).
//!   Ours is smaller by what the block holds up to the end of the kernel's symbols, and moves
//!   with the size of the image (inherited).
//! - The message buffer is a static of `kernel::base::log`, not reserved physical pages, and
//!   works before the console does: what the C's `initarm` prints before `consinit` is lost, and
//!   here it is in `dmesg(8)`.
//! - `consinit` attaches the consoles of the drivers there are: pluart(4) and simplefb(4).
//!   `stdout_speed`, what `stdout-path` says after its colon, is not kept: the drivers that
//!   read it (com(4) at fdt, amluart(4), qcuart(4)) are not ported.
//! - `ddb_init` (the symbols boot(8) loads) is not ported (inherited).
//! - After the console the kernel prints four lines of its own, the boot banner (inherited).
//! - `dma_constraint` is a constant, every address, where the C narrows it to the device tree's
//!   `openbsd,dma-constraint` (efiboot writes it for the boards whose devices reach less than
//!   the whole memory): `bus_dma(9)` has no bounce pages yet, and a machine that needs them is
//!   told so at boot (inherited).
//! - `CPU_LED_BLINK` does not start `blink_led_timeout` when it turns on: no LED driver is
//!   ported, so no `blink_led` is ever registered, and with none the C's function returns at
//!   once.
//! - [`cpu_startup`] prints the release's code name on a line of its own after the version
//!   (`kernel::base::vers`; the user's decision of 2026-11-15).
//!
//! ## Redesign
//! - LZ's `initarm` was two functions: `getbootinfo` filled a loader-neutral `BootInfo` (the
//!   memory map with nine kinds of memory, the loader's name, the processors with a function to
//!   start them, ...), which `bsd`'s boot glue read, printed and passed to `early_init`. There is
//!   one loader and one reader: [`initarm`] is one function again, as the C's, over `hal`'s
//!   [`LoaderArgs`], which it consumes, so that it runs once is its type (LZ's `ENTERED` flag). Of
//!   the record what is read is left: [`Chosen`], and [`PhysMemory`], with the memory for uvm
//!   and the count the banner prints. The map no longer refuses to boot a machine whose firmware
//!   lists more than 256 ranges.
//! - What `getbootinfo` left for `initarm` in cells written through `unsafe` (`BOOTARGS`,
//!   `BOOT_DMA_CONSTRAINT`, `MMAP` and its three sizes) are values of one function: the arguments
//!   are a slice of the device tree, which is read in place; the map is `hal`'s.
//! - `memreg[]` and `nmemreg`, file statics, are [`Memreg`], a local, and the walk of the
//!   firmware's descriptors an iterator that yields ranges already checked ([`EfiMap::ranges`]).
//! - `proc0tf`, the dummy trap frame of `proc0`, is in `hal`'s u-area of `proc0`, set with its
//!   pcb (`hal`'s `switch.rs`, `set_boot_pcb`): [`cpu_startup`] writes no pcb.
//! - `fdt_find_cons` answers the console's node and its `OF_*` name, which `consinit` hands to the
//!   driver; LZ, as the C, left the second in a global (`stdout_node`) for the drivers.
//! - `sysctl(2)`'s dispatcher (`kernel::base::sysctl`) calls [`cpu_sysctl`] by its name, as the
//!   C's `switch` does (LZ's `bsd` registered it as a node, through a bridge). Another machine
//!   has its own `machdep.rs` with a function of this name and its own names below `machdep`
//!   (amd64 has `machdep.console_device`, `machdep.cpuvendor`, ...); the dispatcher then picks
//!   the machine's by `target_arch`.
//! - The request is a [`SysctlReq`], and the process, which the C passes and does not read, is
//!   not an argument.

use core::ops::Range;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};

use hal::arch::current::param::{MACHINE, USPACE};
use hal::arch::current::vmparam::VM_MIN_KERNEL_ADDRESS;
use hal::boot::{LoaderArgs, Zone};
use hal::cpu::MAXCPUS;
use hal::cpu::efi::set_boot_memory_map;
use hal::ds::pin::pin_static;
use hal::mem::{explicit_bzero, fdtblob};
use hal::user::pod_from_bytes;
use hal::vm::param::{atop, ptoa, round_page};
use hal::vm::pmap::BootstrapParams;
use hal::vm::uvmexp::UVMEXP;
use sysdefs::base::errno::Errno;
use sysdefs::base::param::PAGE_SIZE;
use sysdefs::base::syslimits::ARG_MAX as NCARGS;
use sysdefs::base::types::{Paddr, Vaddr};
use sysdefs::dev::efi::{
    EFI_MEMORY_DESCRIPTOR_VERSION, EfiBootServicesCode, EfiBootServicesData, EfiConventionalMemory,
    EfiMemoryDescriptor,
};
use sysdefs::dev::softraidvar::{SR_CRYPTO_MAXKEYBYTES, SR_UUID_MAX};
use sysdefs::proc::machdep::arm64::{CPU_ID_AA64ISAR0, CPU_ID_AA64ISAR1};
use sysdefs::proc::reboot::{RB_ASKNAME, RB_CONFIG, RB_KDB, RB_SINGLE};
use sysdefs::proc::sysctl::SysctlBoundedArgs;

use crate::assert::kpanic;
use crate::base::log::initmsgbuf;
use crate::base::malloc::nkmempages;
use crate::base::prf::{Str, printf, unported};
use crate::base::reboot::BOOTHOWTO;
use crate::base::sysctl::{LID_ACTION, SysctlReq, bounded_arr, int, rdquad, rdstring};
use crate::base::vers;
use crate::dev::arm64::autoconf::set_bootmac;
use crate::dev::arm64::cpu;
use crate::dev::arm64::mainbus::MPIDR_AFF;
use crate::dev::disk::set_bootduid;
use crate::dev::fdt::pluart_fdt::pluart_init_cons;
use crate::dev::fdt::simplefb::simplefb_cnattach;
use crate::dev::ofw::fdt::{
    FdtNode, FdtReg, OF_finddevice, OF_getprop, OF_getproplen, fdt_child_node, fdt_find_node,
    fdt_get_reg, fdt_init, fdt_is_compatible, fdt_next_node, fdt_node_property,
    fdt_node_property_int, fdt_take_property,
};
use crate::dev::softraid::{sr_set_bootkey, sr_set_bootuuid};
use crate::dev::usb::ukbd::ukbd_cnattach;
use crate::fs::bio::bufinit;
use crate::kern::{Kern, PROC0};
use crate::vm::init::VmMachine;
use crate::vm::km::{KvMap, install_submap, kernel_map, kernel_map_min, uvm_km_suballoc};
use crate::vm::map::VM_MAP_PAGEABLE;
use crate::vm::page::{PHYSMEM, SegPolicy, SegStrat, VmPage, physload, uvm_setpagesize};
use crate::vm::pmap::{pmap_bootstrap, pmap_postinit};
use crate::vm::types::UvmConstraintRange;

/// `VM_PHYSSEG_MAX`: how many segments of physical memory there may be.
const VM_PHYSSEG_MAX: usize = 32;
/// `USRIOSIZE`: the pages of the map user memory is wired through for physio.
const USRIOSIZE: usize = 300;
/// `VM_PHYS_SIZE`: the bytes of that map (`phys_map`).
const VM_PHYS_SIZE: usize = USRIOSIZE * PAGE_SIZE;

/// `dma_constraint`: every address (see the module's deviations).
static DMA_CONSTRAINT: UvmConstraintRange = UvmConstraintRange {
    ucr_low: Paddr::new(0),
    ucr_high: Paddr::new(usize::MAX),
};

/// The machine's numbers for the virtual memory system (`vm::init::machine`).
pub const VM_MACHINE: VmMachine = VmMachine {
    ldpgsz: 4096,
    uspace: USPACE,
    uspace_align: 0,
    have_uspace_guard: true,
    dma_constraint: &DMA_CONSTRAINT,
    md_constraints: &[&DMA_CONSTRAINT],
    segs: SegPolicy {
        max: VM_PHYSSEG_MAX,
        strat: SegStrat::Bsearch,
    },
};

/// `CPU_COMPATIBLE`: the root node's `compatible` property.
const CPU_COMPATIBLE: i32 = 1;
/// `CPU_ID_AA64ISAR2`: `ID_AA64ISAR2_EL1`.
const CPU_ID_AA64ISAR2: i32 = 4;
/// `CPU_ID_AA64MMFR0`: `ID_AA64MMFR0_EL1`.
const CPU_ID_AA64MMFR0: i32 = 5;
/// `CPU_ID_AA64MMFR1`: `ID_AA64MMFR1_EL1`.
const CPU_ID_AA64MMFR1: i32 = 6;
/// `CPU_ID_AA64MMFR2`: `ID_AA64MMFR2_EL1`.
const CPU_ID_AA64MMFR2: i32 = 7;
/// `CPU_ID_AA64PFR0`: `ID_AA64PFR0_EL1`.
const CPU_ID_AA64PFR0: i32 = 8;
/// `CPU_ID_AA64PFR1`: `ID_AA64PFR1_EL1`.
const CPU_ID_AA64PFR1: i32 = 9;
/// `CPU_ID_AA64SMFR0`: `ID_AA64SMFR0_EL1`.
const CPU_ID_AA64SMFR0: i32 = 10;
/// `CPU_ID_AA64ZFR0`: `ID_AA64ZFR0_EL1`.
const CPU_ID_AA64ZFR0: i32 = 11;
/// `CPU_LIDACTION`: what closing the lid does.
const CPU_LIDACTION: i32 = 12;
/// `CPU_LED_BLINK`: whether the LEDs blink.
const CPU_LED_BLINK: i32 = 13;

/// `led_blink`: whether the LEDs blink with the load.
static LED_BLINK: AtomicI32 = AtomicI32::new(1);

/// `cpuctl_vars[]`: the `machdep` integers `sysctl_bounded_arr` serves.
static CPUCTL_VARS: [SysctlBoundedArgs; 1] =
    [SysctlBoundedArgs::new(CPU_LIDACTION, &LID_ACTION, 0, 2)];

/// `cpu_sysctl(name, namelen, ...)`: the machine-dependent variables, the names below
/// `CTL_MACHDEP`. Called by `sysctl(2)`'s dispatcher under `sysctl_vslock`, which has checked
/// that only the superuser gives a new value.
pub fn cpu_sysctl(name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    // all sysctl names at this level are terminal
    let &[first] = name else {
        return Err(Errno::ENOTDIR); // overloaded
    };

    let id = |req: &mut SysctlReq<'_>, v: &AtomicU64| {
        rdquad(req, v.load(Ordering::Relaxed).cast_signed())
    };
    match first {
        CPU_COMPATIBLE => {
            let node = OF_finddevice(b"/");
            let len = match usize::try_from(OF_getproplen(node, b"compatible")) {
                Ok(len) if len > 0 => len,
                _ => return Err(Errno::EOPNOTSUPP),
            };
            let mut compatible = alloc::vec![0u8; len];
            OF_getprop(node, b"compatible", &mut compatible);
            compatible[len - 1] = 0;
            rdstring(req, &compatible)
        }
        CPU_ID_AA64ISAR0 => id(req, &cpu::CPU_ID_AA64ISAR0),
        CPU_ID_AA64ISAR1 => id(req, &cpu::CPU_ID_AA64ISAR1),
        CPU_ID_AA64ISAR2 => id(req, &cpu::CPU_ID_AA64ISAR2),
        CPU_ID_AA64PFR0 => id(req, &cpu::CPU_ID_AA64PFR0),
        CPU_ID_AA64PFR1 => id(req, &cpu::CPU_ID_AA64PFR1),
        CPU_ID_AA64MMFR0 => id(req, &cpu::CPU_ID_AA64MMFR0),
        CPU_ID_AA64MMFR1 => id(req, &cpu::CPU_ID_AA64MMFR1),
        CPU_ID_AA64MMFR2 => id(req, &cpu::CPU_ID_AA64MMFR2),
        CPU_ID_AA64SMFR0 => rdquad(req, 0),
        CPU_ID_AA64ZFR0 => id(req, &cpu::CPU_ID_AA64ZFR0),
        CPU_LED_BLINK => int(req, &LED_BLINK),
        _ => bounded_arr(&CPUCTL_VARS, name, req),
    }
}

/// The least the direct map is said to cover, whatever memory there is.
const DIRECT_MAP_MIN_SIZE: usize = 4 << 30;
/// How far the direct map reaches: one table of gigabytes.
const DIRECT_MAP_REACH: u64 = 512 << 30;
/// The UEFI's page (`NumberOfPages`).
const EFI_PAGE_SIZE: u64 = 4096;
/// `sizeof(bootargs)`.
const BOOTARGS_SIZE: usize = 256;

/// `memreg[]` and `nmemreg`: the physical memory `initarm` gathers, of ranges that are neither
/// empty nor wrap.
struct Memreg {
    reg: [FdtReg; VM_PHYSSEG_MAX],
    n: usize,
}

impl Memreg {
    /// No memory yet.
    const fn new() -> Self {
        Self {
            reg: [FdtReg { addr: 0, size: 0 }; VM_PHYSSEG_MAX],
            n: 0,
        }
    }

    /// The ranges, as `(start, end)`.
    fn ranges(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.reg[..self.n].iter().map(|r| (r.addr, r.addr + r.size))
    }

    /// `memreg_add(reg)`: adds a range, merged with an adjacent one when it can be; dropped, as
    /// in the C, when there is no room. An empty one, or one past the last address, is not memory
    /// (see the module's deviations).
    fn add(&mut self, reg: &FdtReg) {
        let Some(end) = reg.addr.checked_add(reg.size) else {
            return;
        };
        if reg.size == 0 {
            return;
        }
        for r in &mut self.reg[..self.n] {
            if reg.addr == r.addr + r.size {
                r.size += reg.size;
                return;
            }
            if end == r.addr {
                r.addr = reg.addr;
                r.size += reg.size;
                return;
            }
        }
        if let Some(r) = self.reg.get_mut(self.n) {
            *r = *reg;
            self.n += 1;
        }
    }

    /// `memreg_remove(reg)`: takes a range out, splitting the one it falls inside. A range past
    /// the last address goes up to it.
    fn remove(&mut self, reg: &FdtReg) {
        let (start, end) = (reg.addr, reg.addr.saturating_add(reg.size));

        // The part above a hole is added at the end, and seen again there: it is past the hole.
        let mut i = 0;
        while i < self.n {
            let mut memstart = self.reg[i].addr;
            let mut memend = memstart + self.reg[i].size;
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
                if let Some(r) = self.reg.get_mut(self.n) {
                    *r = FdtReg {
                        addr: end,
                        size: memend - end,
                    };
                    self.n += 1;
                }
                memend = start;
            }
            self.reg[i] = FdtReg {
                addr: memstart,
                size: memend - memstart,
            };
            i += 1;
        }

        // Remove empty slots.
        let mut kept = 0;
        for i in 0..self.n {
            if self.reg[i].size != 0 {
                self.reg[kept] = self.reg[i];
                kept += 1;
            }
        }
        self.n = kept;
    }
}

/// The firmware's memory map: `n` descriptors, each read with `get` (`None` for one that cannot
/// be).
struct EfiMap<'a> {
    n: u64,
    get: &'a dyn Fn(u64) -> Option<EfiMemoryDescriptor>,
}

impl EfiMap<'_> {
    /// The descriptors that name memory, in the map's order.
    fn ranges(&self) -> impl Iterator<Item = (EfiMemoryDescriptor, FdtReg)> + '_ {
        (0..self.n).filter_map(|i| {
            let d = (self.get)(i)?;
            let size = d.NumberOfPages.checked_mul(EFI_PAGE_SIZE)?;
            d.PhysicalStart.checked_add(size).filter(|_| size != 0)?;
            Some((
                d,
                FdtReg {
                    addr: d.PhysicalStart,
                    size,
                },
            ))
        })
    }
}

/// Whether the firmware gave the memory of `d` to the kernel: free, or its boot services', which
/// have ended.
fn is_ram(d: &EfiMemoryDescriptor) -> bool {
    d.Type == EfiConventionalMemory
        || d.Type == EfiBootServicesCode
        || d.Type == EfiBootServicesData
}

/// The physical memory of the machine, as the loader and the firmware describe it.
struct PhysMemory {
    /// The memory uvm gets, the rest of the kernel's own block first.
    usable: [(u64, u64); VM_PHYSSEG_MAX + 1],
    /// How many of `usable` there are.
    n: usize,
    /// How many ranges were found in all, usable or not (the boot banner's).
    found: usize,
    /// The end of the highest.
    top: u64,
}

impl PhysMemory {
    /// Counts `[start, end)`, which uvm gets when `usable`. An empty range is none.
    fn count(&mut self, start: u64, end: u64, usable: bool) {
        if end <= start {
            return;
        }
        self.found += 1;
        self.top = self.top.max(end);
        if usable && let Some(r) = self.usable.get_mut(self.n) {
            *r = (start, end);
            self.n += 1;
        }
    }

    /// The memory uvm gets.
    fn usable(&self) -> &[(u64, u64)] {
        &self.usable[..self.n]
    }

    /// Its bytes.
    fn usable_bytes(&self) -> u64 {
        self.usable().iter().map(|r| r.1 - r.0).sum()
    }

    /// Whether uvm gets a byte of `[start, end)`.
    fn usable_touches(&self, start: u64, end: u64) -> bool {
        self.usable().iter().any(|r| r.0 < end && start < r.1)
    }

    /// The middle of `initarm`: what the firmware's map calls free (`/memory` without one),
    /// less `/reserved-memory`'s `no-map` regions and the kernel's 64 MB `block`, whose part
    /// from `kernel_end` on is free too (the C's `pmap_physload_avail`). `reach` maps a range
    /// in the direct map and says whether it could: memory it cannot reach is not usable.
    fn gather(
        block: &Range<u64>,
        kernel_end: u64,
        efi: Option<&EfiMap<'_>>,
        reach: &dyn Fn(u64, u64) -> bool,
    ) -> Result<Self, &'static str> {
        // Make all other physical memory available to UVM.
        let mut memreg = Memreg::new();
        if let Some(efi) = efi {
            // The initial 64MB memory block should be marked as EfiLoaderData so it won't be
            // added here.
            for (_, reg) in efi.ranges().filter(|(d, _)| is_ram(d)) {
                memreg.add(&reg);
            }
        } else {
            let Some(node) = fdt_find_node(b"/memory") else {
                return Err("initarm: no memory specified");
            };
            for reg in regs(node) {
                memreg.add(&reg);
            }
        }

        // Remove reserved memory.
        let mut node = fdt_find_node(b"/reserved-memory").and_then(|n| fdt_child_node(Some(n)));
        while let Some(n) = node {
            if fdt_node_property(node, b"no-map").is_some() {
                for reg in regs(n) {
                    memreg.remove(&reg);
                }
            }
            node = fdt_next_node(node);
        }

        // Remove the initial 64MB block.
        memreg.remove(&FdtReg {
            addr: block.start,
            size: block.end - block.start,
        });

        let mut mem = Self {
            usable: [(0, 0); VM_PHYSSEG_MAX + 1],
            n: 0,
            found: 0,
            top: 0,
        };
        // The block: the kernel, its symbols and start.S's tables, then free memory.
        mem.count(block.start, kernel_end, false);
        if reach(kernel_end, block.end) {
            mem.count(kernel_end, block.end, true);
        }
        for (start, end) in memreg.ranges() {
            mem.count(start, end, reach(start, end));
        }
        // What uvm never gets: the firmware's and efiboot's own memory.
        for (_, reg) in efi
            .iter()
            .flat_map(|e| e.ranges())
            .filter(|(d, _)| !is_ram(d))
        {
            let (start, end) = (reg.addr, reg.addr + reg.size);
            // The kernel's block is counted above.
            if start >= block.end || end <= block.start {
                mem.count(start, end, false);
            }
        }
        Ok(mem)
    }
}

/// The ranges of `node`'s `reg` that are not empty.
fn regs(node: FdtNode) -> impl Iterator<Item = FdtReg> {
    (0..)
        .map_while(move |i| fdt_get_reg(Some(node), i).ok())
        .filter(|r| r.size != 0)
}

/// What efiboot leaves in the device tree's `/chosen`; zero, or `None`, for what is not there.
#[derive(Default)]
struct Chosen {
    /// `boot_args`: the kernel's arguments, after the name of its file.
    args: &'static [u8],
    /// `openbsd,boothowto`.
    howto: i32,
    /// `openbsd,bootduid`: the label of the disk the machine booted from.
    duid: Option<[u8; 8]>,
    /// `openbsd,uefi-mmap-start`, `-size`, `-desc-size` and `-desc-ver`: the firmware's memory
    /// map.
    mmap_start: u64,
    mmap_size: u32,
    mmap_desc_size: u32,
    mmap_desc_ver: u32,
    /// `openbsd,dma-constraint`.
    dma_constraint: Option<(u64, u64)>,
}

/// The big-endian number of a property of exactly its size, 0 for another.
fn be(p: &[u8], size: usize) -> u64 {
    if p.len() == size {
        p.iter().fold(0, |n, &b| n << 8 | u64::from(b))
    } else {
        0
    }
}

impl Chosen {
    /// Reads it. `openbsd,sr-bootuuid` and `openbsd,sr-bootkey` were taken before
    /// ([`take_softraid_boot`]), `openbsd,bootmac` goes where `diskconf` finds it, and
    /// `openbsd,uefi-system-table` is read by those who use it.
    fn read() -> Self {
        let Some(node) = fdt_find_node(b"/chosen") else {
            return Self::default();
        };
        let prop = |name: &[u8]| fdt_node_property(Some(node), name).unwrap_or(&[]);

        if let Ok(lladdr) = prop(b"openbsd,bootmac").try_into() {
            set_bootmac(lladdr);
        }
        Self {
            args: kernel_args(prop(b"bootargs")),
            howto: (be(prop(b"openbsd,boothowto"), 4) as u32).cast_signed(),
            duid: prop(b"openbsd,bootduid").try_into().ok(),
            mmap_start: be(prop(b"openbsd,uefi-mmap-start"), 8),
            mmap_size: be(prop(b"openbsd,uefi-mmap-size"), 4) as u32,
            mmap_desc_size: be(prop(b"openbsd,uefi-mmap-desc-size"), 4) as u32,
            mmap_desc_ver: be(prop(b"openbsd,uefi-mmap-desc-ver"), 4) as u32,
            dma_constraint: prop(b"openbsd,dma-constraint")
                .split_at_checked(8)
                .filter(|(_, high)| high.len() == 8)
                .map(|(low, high)| (be(low, 8), be(high, 8))),
        }
    }

    /// `boothowto`: what the loader asked for, with the flags of the kernel's arguments.
    fn boothowto(&self) -> i32 {
        self.howto | boot_flags(self.args)
    }
}

/// `collect_kernel_args` and the start of `process_kernel_args`: the arguments of `bootargs`,
/// 255 bytes at most, after the name of the kernel's file.
fn kernel_args(bootargs: &'static [u8]) -> &'static [u8] {
    let args = until_nul(&bootargs[..bootargs.len().min(BOOTARGS_SIZE - 1)]);
    // Skip the kernel image filename.
    let name = args.iter().position(|&c| c == b' ').unwrap_or(args.len());
    let args = &args[name..];
    let start = args.iter().position(|&c| c != b' ').unwrap_or(args.len());
    &args[start..]
}

/// The rest of `process_kernel_args`: the `RB_*` flags of the letters from the first `-` on. The
/// C prints a letter it does not know, where nothing is printed yet.
fn boot_flags(args: &[u8]) -> i32 {
    args.iter().skip_while(|&&c| c != b'-').fold(0, |howto, c| {
        howto
            | match c {
                b'a' => RB_ASKNAME,
                b'c' => RB_CONFIG,
                b'd' => RB_KDB,
                b's' => RB_SINGLE,
                _ => 0,
            }
    })
}

/// `s` up to its first NUL.
fn until_nul(s: &[u8]) -> &[u8] {
    &s[..s.iter().position(|&c| c == 0).unwrap_or(s.len())]
}

/// `openbsd,sr-bootuuid` and `openbsd,sr-bootkey`, efiboot's softraid(4) boot volume and its
/// key: handed to softraid(4) and wiped from the device tree, through `hal`'s one mutable view of
/// it, before anything adopts the tree for the kernel's run.
fn take_softraid_boot() {
    let _ = fdtblob::with_boot_mut(|blob| {
        let mut uuid = [0u8; SR_UUID_MAX];
        if fdt_take_property(blob, b"/chosen", b"openbsd,sr-bootuuid", &mut uuid) {
            sr_set_bootuuid(&uuid);
        }
        // The key's one copy outside the tree and softraid's own, wiped once handed over.
        let mut key = [0u8; SR_CRYPTO_MAXKEYBYTES];
        if fdt_take_property(blob, b"/chosen", b"openbsd,sr-bootkey", &mut key) {
            sr_set_bootkey(&key);
        }
        explicit_bzero(&mut key);
    });
}

/// How many processors the device tree has: `/cpus`'s `cpu` nodes with a `reg` of one address,
/// `MAXCPUS` at most (the boot banner's; `mainbus` attaches them).
fn processors() -> usize {
    let cpus = fdt_find_node(b"/cpus");
    if cpus.is_none() {
        return 0;
    }
    let cells = match fdt_node_property_int(cpus, b"#address-cells") {
        None | Some(2) => 2,
        Some(1) => 1,
        Some(_) => return 0,
    };
    core::iter::successors(fdt_child_node(cpus), |&n| fdt_next_node(Some(n)))
        .filter(|&n| {
            fdt_node_property(Some(n), b"device_type").is_some_and(|t| until_nul(t) == b"cpu")
                && fdt_node_property(Some(n), b"reg").is_some_and(|r| r.len() >= 4 * cells)
        })
        .take(MAXCPUS)
        .count()
}

/// `initarm(abp)`: the machine from the loader's hand-over to a kernel that prints: the boot
/// CPU's record, the message buffer, the device tree, the memory, the pmap, the console, `boot
/// -d`. The image's first function calls it once, on the boot CPU, before anything else of the
/// kernel's runs; only the boot has a [`LoaderArgs`], which this consumes. The error is what the
/// C's `panic(9)` says, whose caller this is: before the console there is nowhere to print it.
#[expect(
    clippy::needless_pass_by_value,
    reason = "LoaderArgs is the boot's token: taken by value, the machine is set up once"
)]
pub fn initarm(args: LoaderArgs) -> Result<(), &'static str> {
    // The per-CPU pointer: this CPU's record is the kernel's from here on, for everything below,
    // a panic(9) too; the exception vectors are the landing's (`hal`'s `boot.rs`).
    hal::cpu::set_current(&cpu::CPU_INFO_PRIMARY);
    // The message buffer, a static here (the C's waits for its stolen pages): what is printed
    // from now on is in `dmesg`. Its lock raises the level, which asks `curcpu()`.
    initmsgbuf();

    take_softraid_boot();
    // A tree the landing took by its magic and the kernel's reader refuses.
    let tree = fdtblob::adopt();
    if fdt_init(tree) == 0 {
        return Err("initarm: corrupt FDT");
    }
    let chosen = Chosen::read();

    // The UEFI memory map, which efiboot left in loader data the kernel never hands to uvm: read
    // through the direct map, and copied for efi(4), whose record it is, when there is room.
    let map_size = u64::from(chosen.mmap_size);
    let mapped = chosen.mmap_start != 0
        && map_size != 0
        && args.direct_map(
            chosen.mmap_start,
            chosen.mmap_start.saturating_add(map_size),
        );
    let relocated = !mapped
        || set_boot_memory_map(chosen.mmap_size as usize, chosen.mmap_desc_size, |map| {
            args.read_phys(chosen.mmap_start, map)
        })
        .map_err(|_| "initarm: the EFI memory map is not the loader's memory")?;

    let (block, block_size) = args.load_block();
    let block = block.as_usize() as u64..(block.as_usize() + block_size.as_usize()) as u64;
    let image = args.image();
    let image_end = args.symbols_end().as_usize().max(image.end.as_usize());
    let kernel_end =
        (round_page(image_end).wrapping_add(image.phys_off) as u64).clamp(block.start, block.end);

    // The descriptors, `mmap_desc_size` bytes apart, each copied out of the loader's memory.
    let step = u64::from(chosen.mmap_desc_size);
    let descriptor = |i: u64| {
        let mut d = [0u8; size_of::<EfiMemoryDescriptor>()];
        args.read_phys(chosen.mmap_start + i * step, &mut d).ok()?;
        pod_from_bytes::<EfiMemoryDescriptor>(&d)
    };
    let efi = (mapped
        && chosen.mmap_desc_ver == EFI_MEMORY_DESCRIPTOR_VERSION
        && step >= size_of::<EfiMemoryDescriptor>() as u64)
        .then(|| EfiMap {
            n: map_size / step,
            get: &descriptor,
        });
    let mem = PhysMemory::gather(&block, kernel_end, efi.as_ref(), &|start, end| {
        args.direct_map(start, end)
    })?;

    if hal::boot::zone(Zone::KernelStart) {
        kpanic(format_args!("boot-die 7: kernel_start"));
    }
    BOOTHOWTO.store(chosen.boothowto(), Ordering::Relaxed);
    if let Some(duid) = chosen.duid {
        set_bootduid(duid);
    }

    // The direct map is the loader's (`start.S`'s and the gigabytes added above).
    let direct_base = args.direct_base().as_usize();
    let direct_size = (mem.top.min(DIRECT_MAP_REACH) as usize).next_multiple_of(1 << 30);
    let direct_end = direct_base + direct_size.max(DIRECT_MAP_MIN_SIZE);

    // The device tree is read in place for the kernel's whole run (`hal::mem::fdtblob`, where
    // the C copies it into stolen memory), through the direct map: none of its frames may be
    // memory uvm is given.
    if let Some(tree) = tree {
        let Some(pa) = tree
            .as_ptr()
            .addr()
            .checked_sub(direct_base)
            .filter(|_| tree.as_ptr_range().end.addr() <= direct_end)
        else {
            return Err("initarm: the device tree is outside the direct map");
        };
        if mem.usable_touches(pa as u64, (pa + tree.len()) as u64) {
            return Err("initarm: the device tree lies in usable memory");
        }
    }

    UVMEXP.pagesize.store(PAGE_SIZE as i32, Ordering::Relaxed);
    uvm_setpagesize();

    // Make all physical memory available to UVM; before `pmap_bootstrap`, which steals from it.
    // What is said here waits for the console.
    let mut too_small = 0;
    for &(start, end) in mem.usable() {
        if end - start < PAGE_SIZE as u64 {
            too_small += 1;
            continue;
        }
        let (start, end) = (atop(round_page(start as usize)), atop(end as usize));
        if start < end {
            physload(start, end);
            PHYSMEM.fetch_add(end - start, Ordering::Relaxed);
        }
    }

    pmap_bootstrap(&BootstrapParams {
        direct_base: Vaddr::new(direct_base),
        direct_end: Vaddr::new(direct_end),
        nx: false,
        first_avail: Paddr::new(0),
        image: Some(image),
    });

    // The console, as the C attaches it: right after `pmap_bootstrap`, in the kernel's own map.
    // What was printed before is in the message buffer alone.
    consinit();
    if hal::boot::zone(Zone::Console) {
        kpanic(format_args!("boot-die 8: the console"));
    }

    if !relocated {
        printf(format_args!(
            "initarm: EFI memory map of {map_size} bytes not relocated\n"
        ));
    }
    for _ in 0..too_small {
        printf(format_args!(" skipped - too small\n"));
    }
    // `dma_constraint` is a constant here: a narrower one is reported (the module's deviations).
    if let Some((low, high)) = chosen.dma_constraint
        && (low != 0 || high != u64::MAX)
    {
        printf(format_args!(
            "initarm: dma constraint {low:#x}-{high:#x} not applied\n"
        ));
        let _ = unported!("dma_constraint from openbsd,dma-constraint");
    }

    // Make sure that we have enough KVA to initialize UVM. In particular, we need enough KVA to
    // be able to allocate the vm_page structures and nkmempages for malloc(9).
    hal::vm::pmap::growkernel(Vaddr::new(
        VM_MIN_KERNEL_ADDRESS
            + 1024 * 1024 * 1024
            + PHYSMEM.load(Ordering::Relaxed) * size_of::<VmPage>()
            + ptoa(nkmempages()),
    ));

    // Firmware doesn't load symbols: ddb_init() (db_sym.c, db_elf.c) is not ported.
    if BOOTHOWTO.load(Ordering::Relaxed) & RB_KDB != 0 {
        crate::ddb::machine::db_enter();
    }

    printf(format_args!(
        "bsd: booted on {MACHINE} by boot(8) efiboot\n"
    ));
    printf(format_args!(
        "bsd: boot(8) bootarg protocol, {} regions, {} MiB usable\n",
        mem.found,
        mem.usable_bytes() >> 20
    ));
    if !chosen.args.is_empty() {
        printf(format_args!("bootargs: {}\n", Str(chosen.args)));
    }
    let ncpus = processors();
    if ncpus != 0 {
        printf(format_args!(
            "bsd: {ncpus} processors, boot processor hwid {:#x}\n",
            hal::cpu::hwid() & MPIDR_AFF
        ));
    }
    Ok(())
}

/// `cpu_startup()`: machine-dependent startup code, once the virtual memory system is up: the
/// system's name, the memory's sizes, the maps of exec and of physio, the buffer cache, `boot -c`.
/// `main` calls it once.
pub fn cpu_startup() {
    // proc0.p_addr = proc0paddr, curpcb = &proc0paddr->u_pcb and curpcb->pcb_tf = &proc0tf:
    // `hal`'s static u-area.
    hal::cpu::thread::boot_uarea(pin_static(&PROC0));

    // Give pmap a chance to set up a few more things now the vm is initialised.
    pmap_postinit();

    // Identify ourselves for the msgbuf (everything printed earlier will not be buffered).
    let vers = vers::get();
    printf(format_args!("{}{}\n", vers.version, vers.codename));

    let physmem = ptoa(PHYSMEM.load(Ordering::Relaxed));
    printf(format_args!(
        "real mem  = {physmem} ({}MB)\n",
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

    // Set up buffers, so they can be used to read disk labels.
    bufinit(PHYSMEM.load(Ordering::Relaxed));

    let free = ptoa(UVMEXP.free.load(Ordering::Relaxed).max(0) as usize);
    printf(format_args!(
        "avail mem = {free} ({}MB)\n",
        free / 1024 / 1024
    ));

    if BOOTHOWTO.load(Ordering::Relaxed) & RB_CONFIG != 0 {
        #[cfg(feature = "boot_config")]
        crate::dev::arm64::autoconf::user_config();
        #[cfg(not(feature = "boot_config"))]
        printf(format_args!("kernel does not support -c; continuing..\n"));
    }
    // HIBERNATE: not configured.
}

/// `consinit()`: attaches the console, once: `initarm` calls it, and `main` again.
pub fn consinit() {
    static CONSINIT_CALLED: AtomicBool = AtomicBool::new(false);
    if CONSINIT_CALLED.swap(true, Ordering::Relaxed) {
        return;
    }

    // amluart, cduart, com_fdt, exuart, imxuart, mvuart and qcuart consoles: drivers that are
    // not ported.
    if let Some((node, stdout_node)) = fdt_find_cons(b"arm,pl011") {
        let _ = pluart_init_cons(Some(node), stdout_node);
    }
    // The frame buffer is the console only when /chosen's stdout-path names it; QEMU's
    // names the PL011 unless efiboot's `fb0` console is chosen.
    if let Some((node, stdout_node)) = fdt_find_cons(b"simple-framebuffer") {
        simplefb_init_cons(node, stdout_node);
    }
}

/// `simplefb_init_cons`: the frame buffer at the console's node draws the console from now on,
/// and USB keyboards may become its input device.
fn simplefb_init_cons(node: FdtNode, stdout_node: i32) {
    let reg = fdt_get_reg(Some(node), 0).ok();
    if simplefb_cnattach::<Kern>(stdout_node, reg).is_ok() {
        ukbd_cnattach();
    }
}

/// `fdt_find_cons(name)`: the node of the console that `/chosen`'s `stdout-path` names, a path or
/// an alias (`serial0` without one), if it is compatible with `name`; and the same node as the
/// `OF_*` calls name it, `stdout_node`.
fn fdt_find_cons(name: &[u8]) -> Option<(FdtNode, i32)> {
    // First check if "stdout-path" is set. What follows a colon is the port's speed.
    let stdout = fdt_find_node(b"/chosen")
        .and_then(|n| fdt_node_property(Some(n), b"stdout-path"))
        .filter(|p| !p.is_empty())
        .map(|p| p.split(|&c| c == 0 || c == b':').next().unwrap_or(&[]));
    let path = match stdout {
        Some(path) if path.first() == Some(&b'/') => path,
        // It's an alias.
        alias => {
            let aliases = fdt_find_node(b"/aliases")?;
            until_nul(fdt_node_property(
                Some(aliases),
                alias.unwrap_or(b"serial0"),
            )?)
        }
    };

    let node = fdt_find_node(path).filter(|&n| fdt_is_compatible(Some(n), name))?;
    Some((node, OF_finddevice(path)))
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The memory: the C's list of ranges, and the whole gathering over a firmware's map and over a
    // device tree. `/chosen` and the kernel's arguments, the console's node. Then `machdep.*`:
    // each name's answer, its refusal of a write, and the names below it. [`initarm`] itself needs
    // a loader: every smoke's boot runs it.

    use hal::user::UserPtr;
    use std::sync::MutexGuard;

    use super::*;
    use crate::dev::ofw::fdt::testfdt;
    use crate::testutil;

    const MB: u64 = 1 << 20;
    const GB: u64 = 1 << 30;

    /// `(addr, size)` as a range of a `reg`.
    fn reg(addr: u64, size: u64) -> FdtReg {
        FdtReg { addr, size }
    }

    /// A list of `ranges`, `(start, end)`, added in order.
    fn memreg(ranges: &[(u64, u64)]) -> Memreg {
        let mut m = Memreg::new();
        for &(start, end) in ranges {
            m.add(&reg(start, end - start));
        }
        m
    }

    /// The list as `(start, end)`.
    fn ranges(m: &Memreg) -> std::vec::Vec<(u64, u64)> {
        m.ranges().collect()
    }

    /// `memreg_add`: ranges that touch are one; an empty range and one that wraps are none; a
    /// full list drops the next one but still grows the ones it has.
    #[test]
    fn memreg_add_merges_and_refuses_what_is_no_memory() {
        let mut m = memreg(&[(0x1000, 0x2000), (0x5000, 0x6000)]);
        m.add(&reg(0x2000, 0x1000));
        m.add(&reg(0x4000, 0x1000));
        assert_eq!(ranges(&m), [(0x1000, 0x3000), (0x4000, 0x6000)]);
        m.add(&reg(0x9000, 0));
        m.add(&reg(u64::MAX - 0xfff, 0x1000));
        m.add(&reg(0x9000, u64::MAX));
        assert_eq!(ranges(&m).len(), 2);

        let mut m = Memreg::new();
        for i in 0..VM_PHYSSEG_MAX as u64 {
            m.add(&reg(i * 0x2000, 0x1000));
        }
        m.add(&reg(0x100_0000, 0x1000));
        assert_eq!(m.n, VM_PHYSSEG_MAX);
        m.add(&reg(0x1000, 0x800));
        assert_eq!(ranges(&m)[0], (0, 0x1800));
        assert_eq!(m.n, VM_PHYSSEG_MAX);
    }

    /// `memreg_remove`: what is left of `[0x4000, 0x8000)`, with a range below and one above.
    #[test]
    fn memreg_remove_cuts_and_splits() {
        let (lo, hi) = ((0x1000, 0x2000), (0xa000, 0xb000));
        type Ranges<'a> = &'a [(u64, u64)];
        let cases: [((u64, u64), Ranges<'_>); 9] = [
            ((0x2000, 0x4000), &[lo, (0x4000, 0x8000), hi]), // between two
            ((0x3000, 0x5000), &[lo, (0x5000, 0x8000), hi]), // the start
            ((0x4000, 0x5000), &[lo, (0x5000, 0x8000), hi]),
            ((0x7000, 0x9000), &[lo, (0x4000, 0x7000), hi]), // the end
            ((0x7000, 0x8000), &[lo, (0x4000, 0x7000), hi]),
            ((0x4000, 0x8000), &[lo, hi]), // all of it
            ((0x3000, 0x9000), &[lo, hi]),
            (
                (0x5000, 0x6000),
                &[lo, (0x4000, 0x5000), hi, (0x6000, 0x8000)], // the middle
            ),
            ((0, 0x10000), &[]), // every range
        ];
        for ((start, end), want) in cases {
            let mut m = memreg(&[lo, (0x4000, 0x8000), hi]);
            m.remove(&reg(start, end - start));
            assert_eq!(ranges(&m), want, "{start:#x}-{end:#x}");
        }
        // Past the last address: up to it.
        let mut m = memreg(&[lo, hi]);
        m.remove(&reg(0x1800, u64::MAX));
        assert_eq!(ranges(&m), [(0x1000, 0x1800)]);

        // A hole in a full list: the part above it has no room, the part below stays.
        let mut m = Memreg::new();
        for i in 0..VM_PHYSSEG_MAX as u64 {
            m.add(&reg(i * 0x10000, 0x4000));
        }
        m.remove(&reg(0x1000, 0x1000));
        assert_eq!((m.n, ranges(&m)[0]), (VM_PHYSSEG_MAX, (0, 0x1000)));
        assert_eq!(ranges(&m)[1], (0x10000, 0x14000));
    }

    /// A descriptor of the firmware's map.
    fn desc(ty: u32, start: u64, pages: u64) -> EfiMemoryDescriptor {
        EfiMemoryDescriptor {
            Type: ty,
            PhysicalStart: start,
            NumberOfPages: pages,
            ..EfiMemoryDescriptor::default()
        }
    }

    /// The gathering over the firmware's map `descs`, for a kernel whose block is
    /// `[1 GB, 1 GB + 64 MB)` and which ends 16 MB into it, on a direct map of 8 GB.
    fn gather(descs: Option<&[EfiMemoryDescriptor]>) -> Result<PhysMemory, &'static str> {
        let get = |i: u64| descs.and_then(|d| d.get(i as usize)).copied();
        let efi = descs.map(|d| EfiMap {
            n: d.len() as u64,
            get: &get,
        });
        PhysMemory::gather(
            &(GB..GB + 64 * MB),
            GB + 16 * MB,
            efi.as_ref(),
            &|_, end| end <= 8 * GB,
        )
    }

    /// What the firmware calls free and its boot services' memory is uvm's, the rest of the
    /// kernel's block first; everything else is counted alone, but the block's own ranges.
    #[test]
    fn the_firmware_s_map_gives_the_memory() {
        use sysdefs::dev::efi::{EfiLoaderCode, EfiLoaderData, EfiRuntimeServicesData};
        let _none = testfdt::empty();
        let mb = |n: u64| n * MB / EFI_PAGE_SIZE;
        let mem = gather(Some(&[
            desc(EfiLoaderData, GB, mb(64)), // the kernel's block, counted already
            desc(EfiConventionalMemory, GB + 64 * MB, mb(64)),
            desc(EfiBootServicesCode, GB + 128 * MB, mb(8)),
            desc(EfiBootServicesData, GB + 136 * MB, mb(8)),
            desc(EfiLoaderCode, GB + 144 * MB, mb(1)),
            desc(EfiConventionalMemory, 2 * GB, mb(1)),
            desc(EfiRuntimeServicesData, 3 * GB, mb(1)),
            desc(EfiConventionalMemory, 9 * GB, mb(1)), // out of the direct map
            // No memory: empty, and past the last address.
            desc(EfiConventionalMemory, 4 * GB, 0),
            desc(EfiConventionalMemory, 4 * GB, u64::MAX),
            desc(EfiConventionalMemory, u64::MAX - 0xfff, 1),
        ]))
        .unwrap();
        assert_eq!(
            mem.usable(),
            [
                (GB + 16 * MB, GB + 64 * MB),
                (GB + 64 * MB, GB + 144 * MB),
                (2 * GB, 2 * GB + MB),
            ]
        );
        assert_eq!(mem.usable_bytes(), 129 * MB);
        // The kernel, the three above, the one out of reach, the loader's and the firmware's.
        assert_eq!((mem.found, mem.top), (7, 9 * GB + MB));

        // A tree is refused where a byte of it is uvm's.
        assert!(mem.usable_touches(2 * GB - 1, 2 * GB + 1));
        assert!(mem.usable_touches(2 * GB + MB - 1, 3 * GB));
        assert!(!mem.usable_touches(2 * GB + MB, 3 * GB));
        assert!(!mem.usable_touches(GB, GB + 16 * MB));
    }

    /// Memory given in more ranges than the list has room for is cut as in the C, and the count
    /// goes on.
    #[test]
    fn a_long_map_boots_with_what_fits() {
        let _none = testfdt::empty();
        let descs: std::vec::Vec<_> = (0..400)
            .map(|i| desc(EfiConventionalMemory, 2 * GB + i * 2 * MB, 1))
            .collect();
        let mem = gather(Some(&descs)).unwrap();
        assert_eq!(mem.usable().len(), VM_PHYSSEG_MAX + 1);
        assert_eq!(mem.found, VM_PHYSSEG_MAX + 2);
    }

    /// Without a firmware's map the tree's `/memory` is the memory; `no-map` regions, every
    /// range of each, and the kernel's block are not.
    #[test]
    fn the_tree_s_memory_less_what_is_reserved() {
        /// `[start, start + len)` as cells of two words.
        fn cells(r: &[(u64, u64)]) -> std::vec::Vec<u32> {
            r.iter()
                .flat_map(|&(a, s)| [(a >> 32) as u32, a as u32, (s >> 32) as u32, s as u32])
                .collect()
        }
        let mut b = testfdt::FdtBuilder::new();
        b.begin(b"");
        b.prop_cells(b"#address-cells", &[2]);
        b.prop_cells(b"#size-cells", &[2]);
        b.begin(b"memory@40000000");
        b.prop(b"device_type", b"memory\0");
        b.prop_cells(b"reg", &cells(&[(GB, GB), (3 * GB, 0), (4 * GB, GB)]));
        b.end();
        b.begin(b"reserved-memory");
        b.prop_cells(b"#address-cells", &[2]);
        b.prop_cells(b"#size-cells", &[2]);
        b.prop(b"ranges", b"");
        b.begin(b"secure@50000000");
        b.prop_cells(
            b"reg",
            &cells(&[(GB + 256 * MB, MB), (4 * GB, MB), (5 * GB - MB, MB)]),
        );
        b.prop(b"no-map", b"");
        b.end();
        b.begin(b"shared@60000000");
        b.prop_cells(b"reg", &cells(&[(GB + 512 * MB, MB)]));
        b.end();
        b.end();
        b.end();
        let tree = testfdt::install(b.finish());
        let mem = gather(None).unwrap();
        assert_eq!(
            mem.usable(),
            [
                (GB + 16 * MB, GB + 64 * MB),
                (GB + 64 * MB, GB + 256 * MB),
                (4 * GB + MB, 5 * GB - MB),
                (GB + 257 * MB, 2 * GB),
            ]
        );
        assert_eq!((mem.found, mem.top), (5, 5 * GB - MB));
        drop(tree);

        let _none = testfdt::empty();
        assert_eq!(gather(None).err(), Some("initarm: no memory specified"));
    }

    /// The kernel's arguments: what follows its file's name, 255 bytes of it all at most.
    #[test]
    fn the_file_s_name_is_not_an_argument() {
        let cases: [(&'static [u8], &[u8]); 7] = [
            (b"", b""),
            (b"\0", b""),
            (b"sd0a:/bsd\0", b""),
            (b"sd0a:/bsd -s\0", b"-s"),
            (b"/bsd   -a -c\0 -d", b"-a -c"),
            (b" -s\0", b"-s"),
            (b"/bsd   ", b""),
        ];
        for (bootargs, want) in cases {
            assert_eq!(kernel_args(bootargs), want);
        }
        let long: &'static [u8] = std::vec![b' '; 254]
            .into_iter()
            .chain(*b"-sd")
            .collect::<std::vec::Vec<u8>>()
            .leak();
        assert_eq!(kernel_args(long), b"-");
    }

    /// The letters from the first `-` on are flags; others say nothing.
    #[test]
    fn boot_flags_are_the_letters_after_the_dash() {
        for (args, want) in [
            (&b""[..], 0),
            (b"-d", RB_KDB),
            (b"bsd -sc", RB_SINGLE | RB_CONFIG),
            (b"-a -x", RB_ASKNAME),
            (b"sacd", 0),
            // No word names a disk: the DUID is the loader's alone.
            (b"bootduid=4e564d45524f4f54 -s", RB_SINGLE),
        ] {
            assert_eq!(boot_flags(args), want);
        }
    }

    /// `/chosen`: each property of its size, and the loader's flags with the arguments'.
    #[test]
    fn chosen_is_read_by_size() {
        let mut b = testfdt::FdtBuilder::new();
        b.begin(b"");
        b.begin(b"chosen");
        b.prop(b"bootargs", b"bsd -s\0");
        b.prop_cells(b"openbsd,boothowto", &[RB_KDB as u32]);
        b.prop(b"openbsd,bootduid", b"EFIBOOT0");
        b.prop_cells(b"openbsd,uefi-mmap-start", &[1, 2]);
        b.prop_cells(b"openbsd,uefi-mmap-size", &[0xc00]);
        b.prop_cells(b"openbsd,uefi-mmap-desc-size", &[0, 48]); // 8 bytes: not its size
        b.prop_cells(b"openbsd,uefi-mmap-desc-ver", &[1]);
        b.prop_cells(b"openbsd,dma-constraint", &[0, 1, 2, 3]);
        b.end();
        b.end();
        let tree = testfdt::install(b.finish());
        let c = Chosen::read();
        assert_eq!(c.args, b"-s");
        assert_eq!(c.boothowto(), RB_KDB | RB_SINGLE);
        assert_eq!(c.duid, Some(*b"EFIBOOT0"));
        assert_eq!((c.mmap_start, c.mmap_size), (1 << 32 | 2, 0xc00));
        assert_eq!((c.mmap_desc_size, c.mmap_desc_ver), (0, 1));
        assert_eq!(c.dma_constraint, Some((1, 2 << 32 | 3)));
        drop(tree);

        let _none = testfdt::empty();
        let c = Chosen::read();
        assert_eq!((c.boothowto(), c.duid, c.mmap_start), (0, None, 0));
        assert!(c.args.is_empty() && c.dma_constraint.is_none());
    }

    /// `/cpus`'s processors: the nodes that are `cpu`s and have an address.
    #[test]
    fn processors_are_the_cpu_nodes() {
        let tree = |cells: Option<u32>| {
            let mut b = testfdt::FdtBuilder::new();
            b.begin(b"");
            b.begin(b"cpus");
            if let Some(n) = cells {
                b.prop_cells(b"#address-cells", &[n]);
            }
            for (ty, reg) in [
                (&b"cpu\0"[..], &[0u32, 0][..]),
                (b"cpu\0", &[0, 1]),
                (b"cpu-map\0", &[0, 2]),
                (b"cpu\0", &[3]),
                (b"cpu\0", &[]),
            ] {
                b.begin(b"cpu");
                b.prop(b"device_type", ty);
                b.prop_cells(b"reg", reg);
                b.end();
            }
            b.end();
            b.end();
            testfdt::install(b.finish())
        };
        for (cells, want) in [(None, 2), (Some(2), 2), (Some(1), 3), (Some(3), 0)] {
            let _t = tree(cells);
            assert_eq!(processors(), want, "{cells:?}");
        }
        let _none = testfdt::empty();
        assert_eq!(processors(), 0);
    }

    /// `fdt_find_cons`: the path or the alias of `stdout-path`, without the speed; `serial0`
    /// without a `stdout-path`; only a node of the driver's.
    #[test]
    fn the_console_is_the_node_stdout_path_names() {
        let tree = |stdout: Option<&[u8]>| {
            let mut b = testfdt::FdtBuilder::new();
            b.begin(b"");
            b.begin(b"pl011@9000000");
            b.prop(b"compatible", b"arm,pl011\0arm,primecell\0");
            b.end();
            b.begin(b"fb@1000");
            b.prop(b"compatible", b"simple-framebuffer\0");
            b.end();
            b.begin(b"aliases");
            b.prop(b"serial0", b"/pl011@9000000\0");
            b.prop(b"fb0", b"/fb@1000\0");
            b.end();
            b.begin(b"chosen");
            if let Some(p) = stdout {
                b.prop(b"stdout-path", p);
            }
            b.end();
            b.end();
            testfdt::install(b.finish())
        };
        let cases: [(Option<&[u8]>, Option<&[u8]>, Option<&[u8]>); 8] = [
            (None, Some(b"/pl011@9000000"), None),
            (Some(b""), Some(b"/pl011@9000000"), None),
            (Some(b"/pl011@9000000\0"), Some(b"/pl011@9000000"), None),
            (
                Some(b"/pl011@9000000:115200n8\0"),
                Some(b"/pl011@9000000"),
                None,
            ),
            (Some(b"serial0:9600\0"), Some(b"/pl011@9000000"), None),
            (Some(b"fb0\0"), None, Some(b"/fb@1000")),
            (Some(b"none\0"), None, None),
            (Some(b"/none\0"), None, None),
        ];
        for (stdout, pluart, fb) in cases {
            let _t = tree(stdout);
            for (name, want) in [(&b"arm,pl011"[..], pluart), (b"simple-framebuffer", fb)] {
                assert_eq!(
                    fdt_find_cons(name),
                    want.map(|p| (fdt_find_node(p).unwrap(), OF_finddevice(p))),
                    "{stdout:?}"
                );
            }
        }
        let _none = testfdt::empty();
        assert_eq!(fdt_find_cons(b"arm,pl011"), None);
    }

    /// This module's range of the user memory's double (the memory's lock is its turn).
    const U: usize = testutil::USER_BASE + 0x2_d100;

    /// The memory's lock, before the views' and the tree's, which a test may take after it.
    fn turn() -> MutexGuard<'static, ()> {
        testutil::install();
        testutil::memory()
    }

    /// Reads `machdep.<id>` into `len` bytes of room: the answer, the length and the bytes.
    fn read(id: i32, len: usize) -> (Result<(), Errno>, usize, std::vec::Vec<u8>) {
        let mut oldlen = len;
        let req = &mut SysctlReq {
            oldp: U,
            oldlenp: &mut oldlen,
            newp: 0,
            newlen: 0,
        };
        let r = cpu_sysctl(&[id], req);
        (r, oldlen, testutil::user_bytes(U, oldlen.min(len)).unwrap())
    }

    /// Writes the `int` `v` to `machdep.<id>`.
    fn write(id: i32, v: i32) -> Result<(), Errno> {
        UserPtr::<i32>::new(U + 0x40).copyout(&v).unwrap();
        cpu_sysctl(
            &[id],
            &mut SysctlReq {
                oldp: 0,
                oldlenp: &mut 0,
                newp: U + 0x40,
                newlen: 4,
            },
        )
    }

    /// The feature registers: the views the kernel computed, a quad each, read only.
    #[test]
    fn the_id_registers_are_the_kernel_s_views() {
        let _turn = turn();
        let _views = crate::trap::ID_VIEWS_TEST
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let views: [(i32, &AtomicU64); 9] = [
            (CPU_ID_AA64ISAR0, &cpu::CPU_ID_AA64ISAR0),
            (CPU_ID_AA64ISAR1, &cpu::CPU_ID_AA64ISAR1),
            (CPU_ID_AA64ISAR2, &cpu::CPU_ID_AA64ISAR2),
            (CPU_ID_AA64MMFR0, &cpu::CPU_ID_AA64MMFR0),
            (CPU_ID_AA64MMFR1, &cpu::CPU_ID_AA64MMFR1),
            (CPU_ID_AA64MMFR2, &cpu::CPU_ID_AA64MMFR2),
            (CPU_ID_AA64PFR0, &cpu::CPU_ID_AA64PFR0),
            (CPU_ID_AA64PFR1, &cpu::CPU_ID_AA64PFR1),
            (CPU_ID_AA64ZFR0, &cpu::CPU_ID_AA64ZFR0),
        ];
        for (id, var) in views {
            // A value of its own for each, so no name answers for another.
            let want = 0x8000_0000_0000_0000 | (id as u64) << 32 | 0x1111;
            let was = var.swap(want, Ordering::Relaxed);
            let (r, len, b) = read(id, 8);
            var.store(was, Ordering::Relaxed);
            assert_eq!((r, len), (Ok(()), 8), "machdep {id}");
            assert_eq!(b, want.to_ne_bytes(), "machdep {id}");
            assert_eq!(write(id, 1), Err(Errno::EPERM), "machdep {id}");
        }
        // SMFR0 is 0 whatever the CPU says.
        let (r, len, b) = read(CPU_ID_AA64SMFR0, 8);
        assert_eq!((r, len, b), (Ok(()), 8, std::vec![0; 8]));
        assert_eq!(read(CPU_ID_AA64SMFR0, 4).0, Err(Errno::ENOMEM));
    }

    /// `machdep.compatible`: the root's first string; none without a tree or a property.
    #[test]
    fn compatible_is_the_root_s_first_string() {
        let _turn = turn();
        let mut b = testfdt::FdtBuilder::new();
        b.begin(b"");
        b.prop(b"compatible", b"linux,dummy-virt\0emibsd,test\0");
        b.end();
        let tree = testfdt::install(b.finish());
        let (r, len, s) = read(CPU_COMPATIBLE, 64);
        assert_eq!((r, len), (Ok(()), 17));
        assert_eq!(s, b"linux,dummy-virt\0");
        assert_eq!(write(CPU_COMPATIBLE, 1), Err(Errno::EPERM));
        drop(tree);

        let _none = testfdt::empty();
        assert_eq!(read(CPU_COMPATIBLE, 64).0, Err(Errno::EOPNOTSUPP));
    }

    /// The two integers a superuser may set: the lid's within its bounds, the LEDs' any.
    #[test]
    fn the_integers_are_set_within_their_bounds() {
        let _turn = turn();
        let was = LID_ACTION.load(Ordering::Relaxed);
        assert_eq!(write(CPU_LIDACTION, 3), Err(Errno::EINVAL));
        assert_eq!(write(CPU_LIDACTION, -1), Err(Errno::EINVAL));
        assert_eq!(write(CPU_LIDACTION, was), Ok(()));
        let (r, len, _) = read(CPU_LIDACTION, 4);
        assert_eq!((r, len), (Ok(()), 4));

        assert_eq!(write(CPU_LED_BLINK, 0), Ok(()));
        assert_eq!(read(CPU_LED_BLINK, 4).2, 0i32.to_ne_bytes());
        assert_eq!(write(CPU_LED_BLINK, 1), Ok(()));
        assert_eq!(read(CPU_LED_BLINK, 4).2, 1i32.to_ne_bytes());
    }

    /// Every name is terminal, and one the machine does not have is not supported.
    #[test]
    fn other_names_are_refused() {
        let _turn = turn();
        let mut len = 0;
        let mut ask = |name: &[i32]| {
            cpu_sysctl(
                name,
                &mut SysctlReq {
                    oldp: 0,
                    oldlenp: &mut len,
                    newp: 0,
                    newlen: 0,
                },
            )
        };
        assert_eq!(ask(&[]), Err(Errno::ENOTDIR));
        assert_eq!(ask(&[CPU_LIDACTION, 0]), Err(Errno::ENOTDIR));
        assert_eq!(ask(&[0]), Err(Errno::EOPNOTSUPP));
        assert_eq!(ask(&[14]), Err(Errno::EOPNOTSUPP));
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn ctl_machdep_names_match_the_c_header() {
        let defs = crate::reftest::defines("sys/arch/arm64/include/cpu.h");
        let ours: &[(&str, i64)] = &[
            ("CPU_COMPATIBLE", i64::from(CPU_COMPATIBLE)),
            ("CPU_ID_AA64ISAR0", i64::from(CPU_ID_AA64ISAR0)),
            ("CPU_ID_AA64ISAR1", i64::from(CPU_ID_AA64ISAR1)),
            ("CPU_ID_AA64ISAR2", i64::from(CPU_ID_AA64ISAR2)),
            ("CPU_ID_AA64MMFR0", i64::from(CPU_ID_AA64MMFR0)),
            ("CPU_ID_AA64MMFR1", i64::from(CPU_ID_AA64MMFR1)),
            ("CPU_ID_AA64MMFR2", i64::from(CPU_ID_AA64MMFR2)),
            ("CPU_ID_AA64PFR0", i64::from(CPU_ID_AA64PFR0)),
            ("CPU_ID_AA64PFR1", i64::from(CPU_ID_AA64PFR1)),
            ("CPU_ID_AA64SMFR0", i64::from(CPU_ID_AA64SMFR0)),
            ("CPU_ID_AA64ZFR0", i64::from(CPU_ID_AA64ZFR0)),
            ("CPU_LIDACTION", i64::from(CPU_LIDACTION)),
            ("CPU_LED_BLINK", i64::from(CPU_LED_BLINK)),
            ("CPU_MAXID", 14),
        ];
        for (name, value) in ours {
            assert_eq!(crate::reftest::int(&defs, name), Some(*value), "{name}");
        }
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn the_memory_numbers_match_the_c_headers() {
        let mut defs = crate::reftest::defines("sys/arch/arm64/include/vmparam.h");
        defs.extend(crate::reftest::defines("sys/arch/arm64/include/exec.h"));
        defs.extend(crate::reftest::defines("sys/arch/arm64/include/param.h"));
        for (name, value) in [
            ("USPACE_ALIGN", VM_MACHINE.uspace_align),
            ("VM_PHYSSEG_MAX", VM_MACHINE.segs.max),
            ("USRIOSIZE", USRIOSIZE),
            ("__LDPGSZ", VM_MACHINE.ldpgsz),
        ] {
            assert_eq!(
                crate::reftest::int(&defs, name),
                Some(value as i64),
                "{name}"
            );
        }
    }
}
/* </TESTS> */

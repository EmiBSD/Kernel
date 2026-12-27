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
 * Copyright (c) 1997 Charles D. Cranor and Washington University.
 * All rights reserved.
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
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 * from: Id: uvm_init.c,v 1.1.2.3 1998/02/06 05:15:27 chs Exp
 */
/* </LICENSES> */

/* <CODE> */
//! Init the vm system: `uvm/uvm_init.c`.
//!
//! Upstream: sys/uvm/uvm_init.c @ 3ce1f3f79392
//! LZ: sys/uvm/uvm_init.rs@3c62ede68802
//!
//! ## Deviations
//! - `uvmexp_counters` (the C's per-CPU `COUNTERS_BOOT_MEMORY`) are the static atomics of
//!   `hal::vm::uvmexp`, so `uvm_init_percpu` does not call `counters_alloc_ncpus` (LZ's).
//! - `uvm_km_page_init` and `uvm_km_page_lateinit` (`!__HAVE_PMAP_DIRECT`'s single-page
//!   allocator) report themselves `unported`, as in LZ: both machines have a direct map.
//! - `averunnable.fscale` is a constant, `sysdefs::base::param::FSCALE`: `vm.loadavg` writes it (`vm::meter`).
//!
//! ## Redesign
//! - The C switches both `kernel_map` and `kmem_map` to a best-fit allocator; LZ switched
//!   `kernel_map` only ("kmem_map waits for kmeminit's suballoc", though `kmeminit` had run).
//!   Here both, as the C (`uvmexp.kmapent` may count a few entries more than LZ's under
//!   `kmem_map`'s best-fit; the main session's decision of 2026-10-18).
//! - The machine's numbers the virtual memory system needs and `hal` does not carry
//!   (`<machine/param.h>`'s `USPACE_ALIGN` and `HAVE_USPACE_GUARD`, `<machine/exec.h>`'s
//!   `__LDPGSZ`, `<machine/vmparam.h>`'s segment policy, `<machine/pmap.h>`'s
//!   `dma_constraint` and `uvm_md_constraints`) are one [`VmMachine`], a constant of the
//!   machine's `machdep` ([`machine`]). Until N9.12 `bsd`'s machine traits had them and
//!   `uvm_init` handed them down at boot. `<machine/vmparam.h>`'s values
//!   (`VM_MAXUSER_ADDRESS`, `DFLDSIZ`, `MAXSSIZ`, ...) are `hal`'s
//!   (`hal::arch::current::vmparam`).
//! - amd64 (N10) gives its own [`VmMachine`] and two things this file does not know: its
//!   `dma_constraint` depends on the machine it finds (4 GiB without an IOMMU), and its
//!   kernel map starts above the direct map, at an address known at boot
//!   (`vm_min_kernel_address`), which `uvm_maxkaddr` starts from too.

use core::sync::atomic::Ordering;

use hal::arch::current::vmparam::VM_MIN_KERNEL_ADDRESS;
use hal::cpu::intr::IPL_MPFLOOR;
use hal::vm::param::{round_page, trunc_page};
use hal::vm::uvmexp::UVMEXP;
use sysdefs::base::types::{Vaddr, Vsize};

use super::addr::uaddr_bestfit_create;
use super::amap::amap_init;
use super::anon::{uvm_anon_init, uvm_anon_init_percpu};
use super::aobj::{UAO_FLAG_KERNSWAP, uao_create};
use super::fault::uvmfault_init;
use super::km::{VM_KERNEL_SPACE_SIZE, kernel_map, kmem_map, uvm_km_init};
use super::map::{UaddrSlot, uvm_map_init, uvm_map_set_uaddr};
use super::page::{SegPolicy, uvm_page_init};
use super::pager::uvm_pager_init;
use super::pmap::{pmap_init, pmap_virtual_space};
use super::types::UvmConstraintRange;
use crate::assert::kpanic;
use crate::base::prf::unported;

/// The machine's constants of the virtual memory system.
#[derive(Clone, Copy, Debug)]
pub struct VmMachine {
    /// `__LDPGSZ`: the page size the linker assumes (`mmap(2)`'s alignment of a large
    /// anonymous mapping).
    pub ldpgsz: usize,
    /// `USPACE`: a thread's u-area (PCB and kernel stack).
    pub uspace: usize,
    /// `USPACE_ALIGN`: the u-area's alignment.
    pub uspace_align: usize,
    /// `__HAVE_USPACE_GUARD`: a guard page between the PCB and the stack.
    pub have_uspace_guard: bool,
    /// `dma_constraint`: the physical range every DMA-capable device reaches.
    pub dma_constraint: &'static UvmConstraintRange,
    /// `uvm_md_constraints[]`: the ranges the page allocator is asked for, lowest first.
    pub md_constraints: &'static [&'static UvmConstraintRange],
    /// `VM_PHYSSEG_MAX` and `VM_PHYSSEG_STRAT`: how many segments of physical memory, and how
    /// they are kept.
    pub segs: SegPolicy,
}

#[cfg(all(target_os = "none", target_arch = "aarch64"))]
static MACHINE: VmMachine = crate::base::machine::machdep::VM_MACHINE;

/// The host's, for the tests: amd64's numbers, no DMA constraint.
#[cfg(not(target_os = "none"))]
static MACHINE: VmMachine = VmMachine {
    ldpgsz: 4096,
    uspace: 5 * 4096,
    uspace_align: 0,
    have_uspace_guard: true,
    dma_constraint: &super::km::NO_CONSTRAINT,
    md_constraints: &[],
    segs: SegPolicy {
        max: 16,
        strat: super::page::SegStrat::Bigfirst,
    },
};

/// The machine's constants.
pub fn machine() -> &'static VmMachine {
    &MACHINE
}

/// `uvm_init`: brings the virtual memory system up, in the C's order. `main` calls it once, on
/// the boot processor, after the machine loaded its physical memory
/// (`vm::page::physload`) and started its pmap.
pub fn uvm_init() {
    // Ensure that the hardware set the page size.
    if UVMEXP.pagesize.load(Ordering::Relaxed) == 0 {
        kpanic(format_args!("uvm_init: page size not set"));
    }

    // The u-areas `fork1` gives its threads come from here.
    let _ = hal::cpu::thread::register_uarea_memory(&super::glue::UAREAS);

    // Init the page sub-system: the vm_page structures, stolen from the free memory, and the
    // page queues. What the pmap has left of the kernel's virtual space is for general use.
    uvm_page_init(machine().md_constraints);
    let (start, end) = pmap_virtual_space();

    // Init the map sub-system. Allocates the static pool of vm_map_entry structures that are
    // used for "special" kernel maps (e.g. kernel_map, kmem_map, etc...).
    uvm_map_init();

    // Setup the kernel's virtual memory data structures. This includes setting up the
    // kernel_map/kernel_object.
    uvm_km_init(
        Vaddr::new(VM_MIN_KERNEL_ADDRESS),
        Vaddr::new(round_page(start.as_usize())),
        Vaddr::new(trunc_page(end.as_usize())),
    );

    // step 4.5: init (tune) the fault recovery code.
    uvmfault_init();

    // Init the pmap module. The pmap module is free to allocate memory for its private use
    // (e.g. pvlists).
    pmap_init();

    // step 6: init uvm_km_page allocator memory.
    let _ = unported!("uvm_km_page_init");

    // Make kernel memory allocators ready for use. After this call the malloc memory allocator
    // can be used.
    crate::base::malloc::kmeminit();

    // step 7.5: init the dma allocator, which is backed by pools.
    crate::base::dma_alloc::dma_alloc_init();

    // Init all pagers and the pager_map.
    if uvm_pager_init().is_err() {
        kpanic(format_args!(
            "uvm_pager_init: cannot make the pager's pools"
        ));
    }

    // step 9: init anonymous memory system
    if amap_init(IPL_MPFLOOR).is_err() {
        // init amap module
        kpanic(format_args!("amap_init: cannot make the amap pools"));
    }

    // step 10: start uvm_km_page allocator thread.
    let _ = unported!("uvm_km_page_lateinit");

    // the VM system is now up! now that malloc is up we can enable paging of kernel objects.
    let _ = uao_create(Vsize::new(VM_KERNEL_SPACE_SIZE), UAO_FLAG_KERNSWAP);

    // DEADBEEF0 / DEADBEEF1: not configured.

    // Init anonymous memory systems.
    if uvm_anon_init(IPL_MPFLOOR).is_err() {
        kpanic(format_args!("uvm_anon_init: cannot make anonpl"));
    }

    // Switch kernel and kmem_map over to a best-fit allocator, instead of walking the tree
    // (SMALL_KERNEL is not configured).
    for map in [kernel_map(), kmem_map()] {
        uvm_map_set_uaddr(
            map,
            UaddrSlot::Any(3),
            Some(uaddr_bestfit_create(map.min_offset(), map.max_offset())),
        );
    }
}

/// `uvm_init_percpu`: the per-CPU parts, once the CPUs are known.
pub fn uvm_init_percpu() {
    // uvmexp_counters = counters_alloc_ncpus(uvmexp_counters, exp_ncounters): the uvmexp
    // counters are static atomics (see the module's deviations), so there is nothing to move
    // to per-CPU memory.
    uvm_anon_init_percpu();
}
/* </CODE> */

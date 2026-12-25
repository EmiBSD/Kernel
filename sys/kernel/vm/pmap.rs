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
 * Copyright (c) 2008-2009,2014-2016 Dale Rahn <drahn@dalerahn.com>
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
//! What the kernel asks of the machine's pmap beside its maps: the start ([`pmap_bootstrap`],
//! [`pmap_init`]) and the thread's half of the switch: `pmap_activate(p)`, `pmap_deactivate(p)`
//! and `pmap_purge(p)`, what `fork`, `exec` and `exit` ask of the MMU for a thread's address
//! space.
//!
//! Upstream: sys/arch/arm64/arm64/pmap.c @ 3ce1f3f79392
//! LZ: sys/arch/arm64/arm64/pmap.rs@3c62ede68802
//!
//! The pmap's own half (its count of threads, its ASID, the translation registers) is
//! `hal::vm::pmap`'s; which thread runs, and so whether the CPU changes its root now, is
//! decided here. The context switch loads the next thread's root inside `hal`
//! (`hal::cpu::thread::set_space`), so [`pmap_activate`] loads one only when the running
//! thread's space was replaced.
//!
//! ## Deviations
//! None.
//!
//! ## Redesign
//! - N9.8: these were hooks of the processes' glue over `bsd`'s `machine::pmap`, which kept
//!   `hal::vm::pmap::Switcher`, the token a load takes; they are functions, and the token is
//!   this module's, which nothing else can borrow.
//! - N9.12: `pmap_bootstrap` is here too (it was `bsd`'s adapter over the pmap, with `unsafe`
//!   wrappers of the kernel map's changes): it hands the two tokens the pmap gives once to
//!   their owners, the kernel map's to `vm::km` and the switch's to this file.
//! - [`pmap_activate`] is given the space: the child's `p_vmspace` is the child's alone to read.
//! - The machine's bodies are arm64's (amd64's `ci_proc_pmap` and `pcb_cr3` are N10's); the
//!   host, which switches nothing, does nothing.

#[cfg(feature = "qemu")]
use hal::cpu::intr::IPL_NONE;
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
use hal::cpu::thread::current_pin_of;
#[cfg(feature = "qemu")]
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use hal::vm::pmap::{BootstrapParams, Switcher};
use sysdefs::base::types::{Paddr, Vaddr};

#[cfg(all(target_os = "none", target_arch = "aarch64"))]
use crate::assert::kassert;
use crate::assert::kpanic;
use crate::proc::{ProcGlue, Thread};
#[cfg(feature = "qemu")]
use crate::vm::km::LegacyLend;
use crate::vm::map::Vmspace;

/// The context switch's token, from [`pmap_bootstrap`].
static SWITCHER: OnceStatic<Switcher> = OnceStatic::new();

/// The kernel map's token as the smokes' self-test borrows it, until it takes it
/// ([`selftest_lend`]).
#[cfg(feature = "qemu")]
static LEND: Mutexed<Option<LegacyLend>> = Mutexed::new(IPL_NONE, None);

/// `pmap_bootstrap`: starts the machine's pmap over the kernel's page system, and gives the two
/// tokens it makes to their owners. The machine's boot code calls it once, on the boot
/// processor, after it loaded the physical memory and before anything maps. The answer is the
/// first free physical page and the first free kernel virtual address.
pub fn pmap_bootstrap(params: &BootstrapParams) -> (Paddr, Vaddr) {
    let b = hal::vm::pmap::bootstrap(params, &crate::vm::page::PHYS_PAGES);
    let lend = crate::vm::km::adopt_mapper(b.mapper);
    if lend.is_err() || SWITCHER.set(b.switcher).is_err() {
        kpanic(format_args!("pmap_bootstrap: the tokens were kept already"));
    }
    #[cfg(feature = "qemu")]
    {
        *LEND.lock() = lend.ok();
    }
    (b.first_avail, b.virtual_avail)
}

/// The kernel map's lend, for the self-test of the kernel pmap, which `bsd` runs until N9.13:
/// there is one, and who takes it has it.
#[cfg(feature = "qemu")]
pub fn selftest_lend() -> Option<LegacyLend> {
    LEND.lock().take()
}

/// `pmap_init`: the pmap's own pools, once the page system is up. arm64 then leaves the boot's
/// identity map: every device is mapped in the kernel's half since [`pmap_bootstrap`], so the
/// lower half gets its registers for user space.
pub fn pmap_init() {
    hal::vm::pmap::init();
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    hal::arch::arm64::pmap::init_lower_half();
}

/// `pmap_postinit`: what the pmap sets up once the virtual memory system runs, before the first
/// return to user mode: arm64's trampoline tables. The machine's `cpu_startup` calls it once.
pub fn pmap_postinit() {
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    hal::arch::arm64::pmap::postinit();
}

/// `pmap_virtual_space`: the kernel's virtual space the pmap has not used, once the page
/// system has stolen its memory; it is uvm's from this call on.
pub fn pmap_virtual_space() -> (Vaddr, Vaddr) {
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    {
        hal::arch::arm64::pmap::stolen_bounds()
    }
    #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
    {
        hal::vm::pmap::virtual_space()
    }
}

/// The context switch's token; panics before [`pmap_bootstrap`].
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
fn switcher() -> &'static Switcher {
    match SWITCHER.get() {
        Some(s) => s,
        None => kpanic(format_args!("pmap: a pmap loaded before pmap_bootstrap")),
    }
}

/// `pmap_activate(p)`: the pmap of `vm`, the address space `p` was just given, is in use by one
/// more thread; it is this CPU's now when `p` is the running thread and the CPU is not on it
/// already (`pmap_setttb`, whose last line flushes the branch predictor). The caller names the
/// space: `p` may be a child being made, whose `p_vmspace` nobody but the child reads.
pub fn pmap_activate<G: ProcGlue>(p: &Thread<G>, vm: Option<&Vmspace>) {
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    {
        let Some(vm) = vm else {
            kpanic(format_args!(
                "pmap_activate: thread {} has no address space",
                p.p_tid.get()
            ))
        };
        let pm = vm.vm_map.pmap();
        pm.activate();
        if current_pin_of(p).is_some() && !pm.is_current() {
            pm.load(switcher());
            crate::dev::arm64::cpu::flush_bp();
        }
    }
    #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
    let _ = (p, vm);
}

/// `pmap_deactivate(p)`: the inverse, by the running thread, at its exit or before exec
/// replaces its space.
pub fn pmap_deactivate<G: ProcGlue>(p: &Thread<G>) {
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    {
        kassert!(current_pin_of(p).is_some());
        with_pmap(p, hal::vm::pmap::Pmap::deactivate);
    }
    #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
    let _ = p;
}

/// `pmap_purge(p)` (`__HAVE_PMAP_PURGE`): the last thread of a dying process, on its CPU, is
/// about to tear its address space down (`uvm_purge`); the process's ASID goes first.
pub fn pmap_purge<G: ProcGlue>(p: &Thread<G>) {
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    {
        kassert!(p.process().ps_threadcnt.get() == 0);
        kassert!(current_pin_of(p).is_some());
        with_pmap(p, hal::vm::pmap::Pmap::purge);
    }
    #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
    let _ = p;
}

/// `f` on the pmap of the running thread `p`'s own address space.
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
fn with_pmap<G: ProcGlue>(p: &Thread<G>, f: impl FnOnce(&hal::vm::pmap::Pmap)) {
    p.with_vmspace(|vm| match vm {
        Some(vm) => f(vm.vm_map.pmap()),
        None => kpanic(format_args!(
            "thread {} has no address space",
            p.p_tid.get()
        )),
    });
}
/* </CODE> */

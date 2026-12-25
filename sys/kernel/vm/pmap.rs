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
//! The thread's half of the machine's pmap switch: `pmap_activate(p)`, `pmap_deactivate(p)`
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
//!   this module's ([`adopt_switcher`], from the boot glue's `pmap_bootstrap`), which nothing
//!   else can borrow.
//! - [`pmap_activate`] is given the space: the child's `p_vmspace` is the child's alone to read.
//! - The machine's bodies are arm64's (amd64's `ci_proc_pmap` and `pcb_cr3` are N10's); the
//!   host, which switches nothing, does nothing.

#[cfg(all(target_os = "none", target_arch = "aarch64"))]
use hal::cpu::thread::current_pin_of;
use hal::sync::once::OnceStatic;
use hal::vm::pmap::Switcher;

#[cfg(all(target_os = "none", target_arch = "aarch64"))]
use crate::assert::{kassert, kpanic};
use crate::proc::{ProcGlue, Thread};
use crate::vm::map::Vmspace;

/// The context switch's token, from the boot glue's `pmap_bootstrap`.
static SWITCHER: OnceStatic<Switcher> = OnceStatic::new();

/// Adopts the context switch's token from the boot glue's `pmap_bootstrap` (once, on the boot
/// CPU, before any thread is given a space); a second token is handed back.
pub fn adopt_switcher(s: Switcher) -> Result<(), Switcher> {
    SWITCHER.set(s)
}

/// The context switch's token; panics before [`adopt_switcher`].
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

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
 *	@(#)cpu.h	5.4 (Berkeley) 5/9/91
 */
/* </LICENSES> */

/* <CODE> */
//! `hal::cpu`'s machine half on amd64: which CPU runs (`%gs`), its interrupts off and on, its
//! sleep.
//!
//! Upstream: sys/arch/amd64/include/cpu.h @ 3ce1f3f79392
//! LZ: sys/arch/amd64/include/cpu.rs@e8249449d905
//!
//! ## Redesign
//! - `curcpu()` is the load of `%gs:ci_self` the C does. In LZ `%gs` named the whole
//!   `struct cpu_info`, which `bsd` owned; here it names the runtime's [`CpuCore`] alone, whose
//!   last word is its own address. What else the C keeps in `cpu_info` is the kernel's `cpu(4)`'s
//!   (N10.4.5).
//! - The boot CPU's `%gs` is written by [`set_current`], from the kernel's first machine code,
//!   not by the assembly: until then [`current`] answers `None` and `hal::cpu::curcpu` the core
//!   of the boot.
//!
//! ## Deviations
//! - A second CPU's entry writes its own `%gs` before any Rust code runs there (N10.4.15).

use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use super::cpufunc;
use crate::cpu::{CORE_THIS, CpuCore};

/// Whether `%gs` names a core: `false` until the boot CPU's [`set_current`]. A second CPU starts
/// after it and writes its `%gs` first.
static INSTALLED: AtomicBool = AtomicBool::new(false);

/// The word of the core [`set_current`] installed, the boot CPU's; 0 before.
static INSTALLED_CORE: AtomicUsize = AtomicUsize::new(0);

/// `curcpu()`: `%gs:ci_self`; `None` before a core is installed.
#[inline]
pub(crate) fn current() -> Option<&'static CpuCore> {
    if !INSTALLED.load(Ordering::Relaxed) {
        return None;
    }
    let core: *const CpuCore;
    // SAFETY: `INSTALLED` is set, so this CPU's `%gs` base is the address of a `CpuCore` that
    // lives for ever: the boot CPU's, by `set_current`, the only writer of the register, before
    // it set the flag; a second CPU's, by its entry, before it runs Rust. The word at
    // `CORE_THIS` in it is that same address, which `set_current` stored first and nobody
    // changes, so the pointer is valid for a shared reference for ever.
    unsafe {
        asm!(
            "mov {}, gs:[{this}]",
            out(reg) core,
            this = const CORE_THIS,
            options(nostack, preserves_flags, readonly)
        );
        Some(&*core)
    }
}

/// Installs `c` as the running CPU's core, with the boot thread's pcb as its `ci_curpcb`
/// (`cpu_info_primary.ci_curpcb = &proc0.p_addr->u_pcb`), which the debugger's recovery needs before
/// there is a thread. Once: a second core on the same CPU panics, the same
/// one again is nothing.
pub(crate) fn set_current(c: &'static CpuCore) {
    if let Some(cur) = current() {
        if core::ptr::eq(cur, c) {
            return;
        }
        crate::assert::hal_panic(format_args!(
            "hal::cpu::set_current: this CPU's core is installed already"
        ));
    }
    c.set_this();
    super::gdt::name_core(c);
    super::msr::set_gsbase(c);
    INSTALLED_CORE.store(c.word(), Ordering::Release);
    INSTALLED.store(true, Ordering::Release);
    super::switch::set_boot_pcb();
}

/// Whether `c` is the core [`set_current`] installed.
#[expect(dead_code, reason = "hal::cpu::start's question, N10.4.15")]
pub(crate) fn is_installed(c: &CpuCore) -> bool {
    INSTALLED_CORE.load(Ordering::Acquire) == c.word()
}

/// `intr_disable()`: the interrupt state as it was, for [`intr_restore`].
#[inline]
pub(crate) fn intr_disable() -> u64 {
    cpufunc::intr_disable()
}

/// `intr_restore()`.
#[inline]
pub(crate) fn intr_restore(rflags: u64) {
    cpufunc::intr_restore(rflags);
}

/// `intr_enable()`.
#[inline]
pub(crate) fn intr_enable() {
    cpufunc::intr_enable();
}

/// The CPUs a per-CPU reader walks: the attached ones.
#[inline]
pub(crate) fn ncpus(attached: usize) -> usize {
    attached
}

/// The wait for an interrupt: `hlt`. With the interrupts masked it does not end, so an idle loop
/// needs the C's pair (`cpu_idle_cycle_hlt`: `sti; hlt`), which comes with it (N10.4.6).
pub(crate) fn cpu_wfi() {
    cpufunc::hlt();
}

/// `mfence`: every load and store before it is done before any after it, those of device
/// registers and of write-combining memory too.
pub(crate) fn barrier() {
    super::pmap::mfence();
}
/* </CODE> */

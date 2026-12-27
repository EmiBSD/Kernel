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
 * Copyright (c) 1995 Charles M. Hannum.  All rights reserved.
 * Copyright (c) 1982, 1986 The Regents of the University of California.
 * Copyright (c) 1989, 1990 William Jolitz
 * All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * the Systems Programming Group of the University of Utah Computer
 * Science Department, and William Jolitz.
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
 *	@(#)vm_machdep.c	7.3 (Berkeley) 5/13/91
 */

/*
 *	Utah $Hdr: vm_machdep.c 1.16.1.1 89/06/23$
 */
/* </LICENSES> */

/* <CODE> */
//! The context switch on amd64 (`cpu_switchto`, `cpu_fork`): `hal::cpu::thread`'s machine half.
//! N10.4.1 has the boot thread's u-area and what clears a CPU; the rest is a panic that names its
//! step, N10.4.6.
//!
//! Upstream: sys/arch/amd64/amd64/vm_machdep.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/vm_machdep.rs@e8249449d905
//!
//! ## Redesign
//! - `proc0`'s u-area is a static of the image, as arm64's; the C takes its pages after the
//!   kernel while it still has no memory system (`proc0paddr`).
//!
//! ## Deviations
//! - [`set_boot_pcb`] sets `ci_curpcb` alone. The rest of the C's `proc0` (`pcb_kstack`,
//!   `md_regs`, the FPU's save area) is N10.4.6's: no thread switches and none has a frame before
//!   it.

use core::ptr::{self, NonNull};
use core::sync::atomic::AtomicU8;

use super::include::param::USPACE;
use super::include::pcb::Pcb;
use crate::assert::hal_panic;
use crate::cpu::thread::{MachineSlot, UserStart};
use crate::vm::pmap::Pmap;

/// The boot thread's u-area: its pcb first, zero.
#[repr(C, align(4096))]
struct BootUarea([AtomicU8; USPACE]);

/// `proc0paddr`.
static PROC0_UAREA: BootUarea = BootUarea([const { AtomicU8::new(0) }; USPACE]);

/// The step of everything below that a second thread needs.
fn gap(what: &str) -> ! {
    hal_panic(format_args!("amd64 gap N10.4.6: {what}"))
}

/// The address of the boot thread's u-area.
pub(crate) fn boot_uarea_word() -> usize {
    ptr::from_ref(&PROC0_UAREA).expose_provenance()
}

/// `curpcb = &proc0paddr->u_pcb`.
pub(crate) fn set_boot_pcb() {
    crate::cpu::curcpu().set_curpcb(ptr::with_exposed_provenance::<()>(boot_uarea_word()));
}

/// The running thread's pcb (`ci_curpcb`), for `f`; `None` before the first thread.
pub(crate) fn with_curpcb<R>(f: impl FnOnce(Option<&Pcb>) -> R) -> R {
    let pcb = crate::cpu::curcpu().curpcb().cast::<Pcb>();
    // SAFETY: `ci_curpcb` is null or the running thread's pcb, at the bottom of its u-area, where
    // every address stored there points: `set_boot_pcb` stores `PROC0_UAREA`'s, a static whose
    // zero bytes are a `Pcb` with every member zero, page-aligned and larger than one, and
    // `clear_current_pcb` null; nothing else stores one before the switch (N10.4.6). This CPU
    // alone writes it. The running thread's u-area is not given back while it runs. A pcb is only
    // ever shared, its members cells that this thread writes, so the reference aliases no `&mut`;
    // it ends with `f`.
    let pcb = unsafe { pcb.as_ref() };
    f(pcb)
}

/// `TCB_GET(p)` (`pcb_fsbase`).
pub(crate) fn tcb_of(_slot: &MachineSlot) -> usize {
    gap("tcb_get")
}

/// `TCB_SET(p, addr)`.
pub(crate) fn set_tcb(_slot: &MachineSlot, _tcb: usize) {
    gap("tcb_set")
}

/// `TCB_INVALID(addr)`: the address must be canonical, in the lower half.
pub(crate) const fn tcb_invalid(addr: usize) -> bool {
    super::include::tcb::tcb_invalid(addr)
}

/// `ci_curpcb = NULL` of a CPU on which nothing runs yet.
pub fn clear_current_pcb() {
    let me = crate::cpu::curcpu();
    if !me.curproc().is_null() {
        hal_panic(format_args!("curpcb: this CPU runs a thread"));
    }
    me.set_curpcb(ptr::null());
}

/// `cpu_switchto(old, new)`.
pub(crate) fn switch(
    _old: Option<&MachineSlot>,
    _new_slot: NonNull<MachineSlot>,
    _new_thread: NonNull<()>,
    _new_pmap: *const Pmap,
) {
    gap("cpu_switchto")
}

/// `cpu_fork`'s pcb and frames.
pub(crate) fn thread_setup(
    _parent: &MachineSlot,
    _parent_runs: bool,
    _child: &MachineSlot,
    _user: UserStart,
    _start: usize,
    _arg: usize,
) {
    gap("cpu_fork")
}

/// The first frames of a second CPU's idle thread.
pub(crate) fn thread_restart(_t: &MachineSlot, _start: usize, _arg: usize) {
    gap("the first frame of an idle thread")
}
/* </CODE> */

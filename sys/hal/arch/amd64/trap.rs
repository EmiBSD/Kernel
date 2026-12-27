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
 * Copyright (c) 1998, 2000 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Charles M. Hannum.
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
 * Copyright (c) 1990 The Regents of the University of California.
 * All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * the University of Utah, and William Jolitz.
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
 *	@(#)trap.c	7.4 (Berkeley) 5/13/91
 */
/* </LICENSES> */

/* <CODE> */
//! amd64's trap code, `hal`'s half: the running thread's user frame, and what the debugger asks
//! of the machine.
//!
//! Upstream: sys/arch/amd64/amd64/trap.c @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/include/cpu.h @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/trap.rs@e8249449d905
//!
//! **The frame premise**, arm64's (`arch/arm64/trap.rs`): `p_md.md_regs` is null, or the frame
//! that the running thread's last entry from user mode saved at the top of its own kernel stack,
//! where it stays until the thread goes back.
//!
//! ## Redesign
//! - LZ gave each module `(*p).p_md.md_regs` as a raw pointer. Here a [`UserFrame`] is borrowed
//!   for one closure at a time and a second borrow on the same CPU panics.
//!
//! ## Deviations
//! - N10.4.1 has the frame and its readers. Not here, each a panic that names its step: the
//!   kernel's traps and the debugger's recovery (N10.4.3), `setregs` (N10.4.11).

use core::arch::asm;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, Ordering, compiler_fence};

use super::fault::Faulted;
use super::include::frame::Trapframe;
use crate::assert::hal_panic;
use crate::cpu::thread::with_current_slot;
use crate::cpu::trap::ExecSeed;
use crate::cpu::{MAXCPUS, cpu_number};
use crate::vm::pmap::Pmap;

/// Whether a CPU has its running thread's frame borrowed ([`UserFrame::with`]).
static USER_FRAME_BORROWED: [AtomicBool; MAXCPUS] = [const { AtomicBool::new(false) }; MAXCPUS];

/// The running thread's user frame (`p->p_md.md_regs`).
#[derive(Clone, Copy)]
#[repr(transparent)]
pub(crate) struct UserFrame(NonNull<Trapframe>);

impl UserFrame {
    /// `curproc->p_md.md_regs`; `None` without a running thread or for one that never came from
    /// user mode.
    pub(crate) fn current() -> Option<Self> {
        with_current_slot(|slot| {
            slot.and_then(|s| NonNull::new(s.md.md_regs.load(Ordering::Relaxed)))
        })
        .map(Self)
    }

    /// Runs `f` on the frame. A second borrow inside `f` panics.
    pub(crate) fn with<R>(self, f: impl FnOnce(&mut Trapframe) -> R) -> R {
        let borrowed = &USER_FRAME_BORROWED[cpu_number()];
        if borrowed.swap(true, Ordering::Relaxed) {
            hal_panic(format_args!("trap: the user frame is borrowed twice"));
        }
        compiler_fence(Ordering::Acquire);
        // SAFETY: the frame premise (the module's docs): the pointer is the running thread's
        // `md_regs`, the frame its entry saved on its own kernel stack, whole (every word of a
        // `Trapframe` is an integer) and alive while the thread is in the kernel, which it is
        // while it runs this. Only this thread uses it, here, and the flag refuses a second
        // reference while this one is alive: an interrupt on this CPU that asked would panic. A
        // thread does not leave its CPU inside `f`, which is `hal`'s own and never sleeps.
        let r = f(unsafe { &mut *self.0.as_ptr() });
        compiler_fence(Ordering::Release);
        borrowed.store(false, Ordering::Relaxed);
        r
    }
}

/// `PROC_PC(p)` of the running thread (`tf_rip`), 0 for one with no frame.
pub(crate) fn proc_pc() -> usize {
    UserFrame::current().map_or(0, |f| f.with(|tf| tf.tf_rip as usize))
}

/// `PROC_STACK(p)` of the running thread (`tf_rsp`), 0 for one with no frame.
pub(crate) fn proc_stack() -> usize {
    UserFrame::current().map_or(0, |f| f.with(|tf| tf.tf_rsp as usize))
}

/// Both at once.
pub(crate) fn proc_regs() -> (usize, usize) {
    UserFrame::current().map_or((0, 0), |f| {
        f.with(|tf| (tf.tf_rip as usize, tf.tf_rsp as usize))
    })
}

/// `setregs`.
pub(crate) fn set_exec_regs(_pm: &Pmap, _sp: usize, _entry: usize, _btcfi: bool, _seed: &ExecSeed) {
    hal_panic(format_args!("amd64 gap N10.4.11: setregs"))
}

/// The debugger's `call`, whose fault comes back as data.
pub(crate) fn call_recoverable(_fn_va: usize, _args: &[u64; 10]) -> Result<u64, Faulted> {
    hal_panic(format_args!("amd64 gap N10.4.3: ddb's recoverable call"))
}

/// The debugger's read of a word, whose fault comes back as data.
pub(crate) fn peek_recoverable(_addr: usize) -> Result<u64, Faulted> {
    hal_panic(format_args!("amd64 gap N10.4.3: ddb's recoverable read"))
}

/// The end of a debugger's step: nothing on amd64. The trap flag that `db_set_single_step` sets
/// in the frame is the whole of it (`<machine/db_machdep.h>`, db_machdep.h:62), and there is no
/// register beside it, as arm64's `MDSCR_EL1` is.
#[expect(dead_code, reason = "the end of the debugger's trap entry, N10.4.3")]
pub(crate) fn single_step(_frame: &mut Trapframe) {}

/// `breakpoint()`: `int3`, which has nobody to take it yet.
#[inline(always)]
pub(crate) fn breakpoint() {
    hal_panic(format_args!("amd64 gap N10.4.3: breakpoint"))
}

/// `__builtin_frame_address(0)`: `%rbp` of the function this is inlined in, a number: where a
/// trace starts, whose words are read through ddb's checked loads.
#[inline(always)]
pub(crate) fn frame_address() -> usize {
    let fp;
    // SAFETY: copies a register: no memory, no stack, no flags. `force-frame-pointers=yes` makes
    // it the frame's address in every function, and what it holds is not relied on: it leaves
    // here as an integer.
    unsafe { asm!("mov {}, rbp", out(reg) fp, options(nomem, nostack, preserves_flags)) };
    fp
}
/* </CODE> */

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

/*
 * This file may seem a bit stylized, but that so that it's easier to port.
 * Functions to be implemented here are:
 *
 * process_read_regs(proc, regs)
 *	Get the current user-visible register set from the process
 *	and copy it into the regs structure (<machine/reg.h>).
 *	The process is stopped at the time read_regs is called.
 *
 * process_write_regs(proc, regs)
 *	Update the current register set from the passed in regs
 *	structure.  Take care to avoid clobbering special CPU
 *	registers or privileged bits in the PSL.
 *	The process is stopped at the time write_regs is called.
 *
 * process_sstep(proc)
 *	Arrange for the process to trap after executing a single instruction.
 *
 * process_set_pc(proc)
 *	Set the process's program counter.
 */
/* </LICENSES> */

/* <CODE> */
//! amd64 `process_machdep.c`: a thread's user-visible registers, as a core dump (and ptrace(2), when
//! it is ported) reads them: `process_read_regs` and `process_read_fpregs`.
//!
//! Upstream: sys/arch/amd64/amd64/process_machdep.c @ 3ce1f3f79392
//!
//! ## Redesign
//! - As arm64's: the facade (`hal::cpu::thread::read_regs`) knows that the thread is stopped. The
//!   running one is read by [`running_regs`], another only by [`parked_regs`], under the
//!   scheduler's lock, once its context is live and no CPU runs it.
//! - The two register sets are one answer: a caller cannot pair the general registers of one moment
//!   with the floating point ones of another.
//!
//! ## Deviations
//! - The running thread's extended state is saved before it is read, if it is in the CPU, so it is
//!   the one it has now (OPENBSD_BUGS 1711).
//! - `process_write_regs` with its `check_context` (`machdep.c`), `process_write_fpregs`,
//!   `process_read_xstate_info`, `process_read_xstate`, `process_write_xstate`, `process_sstep` and
//!   `process_set_pc` are `PTRACE`'s alone, and ptrace(2) is not ported.

use core::sync::atomic::Ordering;

use super::fpu;
use super::include::frame::Trapframe;
use super::include::pcb::Pcb;
use super::include::reg::{Fpreg, Reg};
use super::switch::{with_curpcb, with_pcb_of};
use super::trap::UserFrame;
use super::vector::GSEL_UDATA;
use crate::cpu::thread::{MachineSlot, SchedHold};
use crate::cpu::{CPUPF_USERXSTATE, curcpu};
use crate::user::{bytes_of_mut, zeroed};

/// `process_get_pacmask`: amd64 has no pointer authentication and no such note in a core dump.
pub(crate) const PACMASK: Option<u64> = None;

/// `process_read_regs`: the program's registers in its frame. The four data segments are what every
/// program has there: `%fs` and `%gs` have a base besides, which no note tells.
fn regs(tf: &Trapframe) -> Reg {
    let data = GSEL_UDATA.into();
    Reg {
        r_rdi: tf.tf_rdi,
        r_rsi: tf.tf_rsi,
        r_rdx: tf.tf_rdx,
        r_rcx: tf.tf_rcx,
        r_r8: tf.tf_r8,
        r_r9: tf.tf_r9,
        r_r10: tf.tf_r10,
        r_r11: tf.tf_r11,
        r_r12: tf.tf_r12,
        r_r13: tf.tf_r13,
        r_r14: tf.tf_r14,
        r_r15: tf.tf_r15,
        r_rbp: tf.tf_rbp,
        r_rbx: tf.tf_rbx,
        r_rax: tf.tf_rax,
        r_rsp: tf.tf_rsp,
        r_rip: tf.tf_rip,
        r_rflags: tf.tf_rflags,
        r_cs: tf.tf_cs,
        r_ss: tf.tf_ss,
        r_ds: data,
        r_es: data,
        r_fs: data,
        r_gs: data,
    }
}

/// `process_read_fpregs`: the x87 and SSE registers that `pcb` has.
fn fpregs(pcb: &Pcb) -> Fpreg {
    let mut fp = zeroed::<Fpreg>();
    bytes_of_mut(core::slice::from_mut(&mut fp)).copy_from_slice(&pcb.pcb_savefpu.fxsave());
    fp
}

/// The registers of the running thread. `None` before the first thread or for one that never came
/// from user mode.
pub(crate) fn running_regs() -> Option<(Reg, Fpreg)> {
    let frame = UserFrame::current()?;
    with_curpcb(|pcb| {
        let pcb = pcb?;
        if curcpu().has_pflag(CPUPF_USERXSTATE) {
            fpu::fpusave(&pcb.pcb_savefpu);
        }
        Some((frame.with(|tf| regs(tf)), fpregs(pcb)))
    })
}

/// The registers of the thread whose slot is `slot`, which the caller
/// (`hal::cpu::thread::read_regs`) checked, under the scheduler's hold it still has, to have a live
/// context and to run on no CPU: its switch away saved the extended state. `None` without a u-area
/// or a frame.
pub(crate) fn parked_regs(_h: &SchedHold, slot: &MachineSlot) -> Option<(Reg, Fpreg)> {
    with_pcb_of(slot, |pcb| {
        let pcb = pcb?;
        let tf = slot.md.md_regs.load(Ordering::Relaxed);
        if tf.is_null() {
            return None;
        }
        // SAFETY: valid: `md_regs` of a thread that ran is its user frame, a whole and aligned
        // `Trapframe` at the top of its own u-area: `build_frames` writes one there before the
        // thread's first run, and every entry from user mode writes the same place; `proc0`'s is that
        // place of its static u-area, whose bytes are zero (`switch.rs`'s `set_boot_pcb`); no other
        // store of `md_regs` exists. The u-area cannot be given back meanwhile: `take_uarea` needs the
        // scheduler's lock, which `_h` holds, and refuses a live context (E4, E6 of
        // `hal::cpu::thread`). Not written meanwhile, and no `&mut` to it alive: only the thread
        // itself touches its frame (the entry's assembly, `UserFrame::with`, whose closures neither
        // sleep nor switch, so a thread that switched away left none open), and it runs on no CPU
        // and cannot be switched to while the lock is held (the switch is made under it). The
        // lock's acquire orders this read after the switch away that ended the thread's last
        // writes. Every word is an integer, so any bytes are a value.
        let tf = unsafe { tf.read() };
        Some((regs(&tf), fpregs(pcb)))
    })
}
/* </CODE> */

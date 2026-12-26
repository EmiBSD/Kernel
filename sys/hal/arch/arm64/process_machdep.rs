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
 * process_sstep(proc, sstep)
 *	Arrange for the process to trap or not trap depending on sstep
 *	after executing a single instruction.
 *
 * process_set_pc(proc)
 *	Set the process's program counter.
 */
/* </LICENSES> */
/* <CODE> */
//! arm64 `process_machdep.c`: a thread's user-visible registers, as a core dump (and ptrace,
//! when it is ported) reads them: `process_read_regs`, `process_read_fpregs` and
//! `process_get_pacmask`.
//!
//! Upstream: sys/arch/arm64/arm64/process_machdep.c @ 3ce1f3f79392
//!
//! ## Deviations
//! - Another thread's FP registers are the ones its last switch away saved. The C's
//!   `process_read_fpregs(q)` calls `fpu_save(q)` first, which stores this CPU's live
//!   registers in `q`'s pcb whenever the FPU is enabled here, so `q`'s could be the caller's
//!   (docs/OPENBSD_BUGS.md, row 802); here only the running thread's are saved, in its own.
//! - `process_write_regs`, `process_write_fpregs`, `process_sstep` and `process_set_pc` are
//!   `PTRACE`'s alone, whose register requests are not ported; `coredump_note_elf_md` is the
//!   kernel's (`kernel::proc::coredump_elf`), which writes the note from [`PACMASK`].
//!
//! ## Redesign
//! - The C reads any `struct proc` it is given, and its callers know that the thread is
//!   stopped. Here the facade (`hal::cpu::thread::read_regs`) knows it: the running thread is
//!   read by [`running_regs`], through its user frame's one borrow; another only by
//!   [`parked_regs`], under the scheduler's lock, once its context is live and no CPU runs it.
//! - The two register sets are one answer: a caller cannot pair the general registers of one
//!   moment with the FP registers of another.

use crate::arch::arm64::fpu;
use crate::arch::arm64::include::frame::Trapframe;
use crate::arch::arm64::include::pcb::{PCB_FPU, Pcb};
use crate::arch::arm64::include::reg::{Fpreg, Reg};
use crate::arch::arm64::include::vmparam::USER_SPACE_BITS;
use crate::arch::arm64::switch::{with_curpcb, with_pcb_of};
use crate::arch::arm64::trap::UserFrame;
use crate::cpu::thread::{MachineSlot, SchedHold};

/// `process_get_pacmask`: the bits of a user pointer a pointer authentication code may
/// occupy, the same for every thread (code and data).
pub(crate) const PACMASK: Option<u64> = Some(u64::MAX << USER_SPACE_BITS);

/// `struct reg` of a user frame and its thread's TCB.
fn regs(tf: &Trapframe, pcb: &Pcb) -> Reg {
    let mut r_reg = [0u64; 30];
    for (r, x) in r_reg.iter_mut().zip(tf.tf_x.iter()) {
        *r = *x as u64;
    }
    Reg {
        r_reg,
        r_lr: tf.tf_lr as u64,
        r_sp: tf.tf_sp as u64,
        r_pc: tf.tf_elr as u64,
        r_spsr: tf.tf_spsr as u64,
        r_tpidr: pcb.pcb_tcb.get().addr() as u64,
    }
}

/// `struct fpreg` of the thread whose pcb is `pcb`: zero when it never used the FPU. The
/// thread is the running one, whose live registers the caller saved, or a parked one.
fn fpregs(pcb: &Pcb) -> Fpreg {
    if pcb.pcb_flags.get() & PCB_FPU == 0 {
        return Fpreg::zeroed();
    }
    // SAFETY: valid and aligned: the block is a field of `pcb`, alive behind the borrow, and
    // always initialised (`Pcb::new`'s zeroes, a fresh u-area's, or what `fpu.rs` or a fork
    // stored; integers, any pattern valid). Not written meanwhile: only the thread the pcb
    // belongs to writes it, while it runs (its FP trap, `fpu::save` for a signal, a fork, an
    // exec, the switch away from it), and `fpregs` is called either by that thread itself,
    // which is here and not in one of those, or by `parked_regs`, under the scheduler's lock
    // for a thread no CPU runs, which no CPU can switch to before the lock is released. No
    // reference into the block is ever made (`fpu.rs` uses raw pointers), so this copy aliases
    // none.
    unsafe { pcb.pcb_fpstate.get().read() }
}

/// The registers of the running thread: its user frame's, and its FP state as it is now
/// (saved into its pcb first, as `fpu_save(curproc)` does). `None` before the first thread or
/// for one without a user frame.
pub(crate) fn running_regs() -> Option<(Reg, Fpreg)> {
    let frame = UserFrame::current()?;
    with_curpcb(|pcb| {
        let pcb = pcb?;
        if pcb.pcb_flags.get() & PCB_FPU != 0 {
            fpu::save(pcb);
        }
        Some((frame.with(|tf| regs(tf, pcb)), fpregs(pcb)))
    })
}

/// The registers of the thread whose slot is `slot`, which the caller
/// (`hal::cpu::thread::read_regs`) checked, under the scheduler's hold it still has, to have a
/// live context and to run on no CPU. `None` without a u-area or a frame.
pub(crate) fn parked_regs(_h: &SchedHold, slot: &MachineSlot) -> Option<(Reg, Fpreg)> {
    with_pcb_of(slot, |pcb| {
        let pcb = pcb?;
        let tf = pcb.pcb_tf.get();
        if tf.is_null() {
            return None;
        }
        // SAFETY: valid: `pcb_tf` of a thread that ran is its user frame, a whole, aligned
        // `struct trapframe` at the top of its own u-area (`build_frames` wrote one there
        // before the thread's first run and every entry from user mode writes the same place,
        // `UserFrame::make_current`; `proc0`'s is that place of its static u-area, whose bytes
        // are zero, `switch.rs`'s `set_boot_pcb`), and the u-area cannot be
        // given back meanwhile: `take_uarea` needs the scheduler's lock, which `_h` holds, and
        // refuses a live context (E4, E6 of `hal::cpu::thread`). Not written meanwhile, and no
        // `&mut` to it alive: only the thread itself touches its frame (the entry's assembly,
        // `UserFrame::with`, whose closures neither sleep nor switch, so a thread that switched
        // away left none open), and it runs on no CPU and cannot be switched to while the lock
        // is held (the switch is made under it). The lock's acquire orders this read after the
        // switch away that ended the thread's last writes.
        let tf = unsafe { tf.read() };
        Some((regs(&tf, pcb), fpregs(pcb)))
    })
}
/* </CODE> */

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
 * Copyright (c) 1994, 1995, 1998 Charles M. Hannum.  All rights reserved.
 * Copyright (c) 1990 William Jolitz.
 * Copyright (c) 1991 The Regents of the University of California.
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
 */

/*-
 * Copyright (c) 2000 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by RedBack Networks Inc.
 *
 * Author: Bill Sommerfeld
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
 * Copyright (c) 1999 Stefan Grefen
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgement:
 *      This product includes software developed by the NetBSD
 *      Foundation, Inc. and its contributors.
 * 4. Neither the name of The NetBSD Foundation nor the names of its
 *    contributors may be used to endorse or promote products derived
 *    from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY AUTHOR AND CONTRIBUTORS ``AS IS'' AND ANY
 * EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR AND CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! The floating point and "extended state" registers of an amd64 CPU: whose they are, where they
//! are saved, and with which instruction (`cpuswitch.S`).
//!
//! Upstream: sys/arch/amd64/amd64/fpu.c @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/amd64/cpu.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/fpu.rs@e8249449d905
//! LZ: sys/arch/amd64/amd64/cpu.rs@e8249449d905
//!
//! **Whose the registers are.** The state is switched eagerly. `CPUPF_USERXSTATE` in the CPU's
//! record says that the registers hold the running thread's user state; without it they hold the
//! clean one ([`with_cleandata`]). The switch saves the first in the old thread's pcb, loads the
//! clean one and takes the flag down, so the next thread finds nothing of the last one's; the way
//! back to user mode loads the thread's own from its pcb and puts the flag up. The kernel is built
//! for a target without these registers: between the two, no code of it touches them but this
//! file's.
//!
//! ## Redesign
//! - N10.4.12: the state's half of `sendsig` and of `sys_sigreturn` ([`copyout_state`],
//!   [`copyin_state`]). A user copy may sleep, so the words go through a buffer of one piece, and no
//!   reference to the pcb is alive meanwhile.
//! - LZ had `fxsave` alone. The instruction is chosen once, by [`cpu_init_xstate`], among the C's four
//!   ([`With`]), and the assembly compares a word for it: no code is patched.
//! - The area an instruction may write is checked before the first one is used: a size from `cpuid`
//!   that is more than the area's is a `panic(9)`.
//! - What differs from one processor to another is the caller's to say ([`Errata`]): `hal` knows no
//!   vendor.
//!
//! ## Deviations
//! - The extended states are the x87 and SSE registers, which `fxsave` has too: AVX, AVX-512 and the
//!   user's control-flow enforcement, with the code patches, are N10.7.2's. `%xcr0` lets no program
//!   use a state that is not saved.
//! - A first state that the processor refuses is a `panic(9)`.
//! - A new program's state has no user control-flow enforcement to turn on (`maybe_enable_user_cet`,
//!   N10.7.6).
//! - On a processor whose loads leave the x87 instruction pointer, data pointer and opcode as they
//!   are, every load resets them first (`fninit`), so they are zero after it (OPENBSD_BUGS 1561). A
//!   program there does not find its own again after a switch, as it does not on such a processor
//!   anyway.
//! - A program's state is loaded from the kernel's copy of it, in which the seven words after the
//!   header's first are zero once it is loaded (OPENBSD_BUGS 1710).
//! - A thread that begins has the clean state in its pcb with every instruction, `xsaves` too
//!   (OPENBSD_BUGS 1712).
//! - After a state that the processor refuses, the clean one is in the registers as in the pcb
//!   (OPENBSD_BUGS 1714).
//! - `xsetbv_user` is not here: only vmm(4), not ported, calls it. `savectx` neither: its callers
//!   stop a CPU and begin it again, for a suspend or for hibernation: neither is ported.

use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use sysdefs::base::errno::Errno;
use sysdefs::sig::siginfo::{FPE_FLTDIV, FPE_FLTINV, FPE_FLTOVF, FPE_FLTRES, FPE_FLTUND};

use super::cpufunc::cpuid;
use super::include::fpu::{FXSAVE_SIZE, INITIAL_MXCSR_MASK, SAVEFPU_SIZE, Savefpu};
use super::include::specialreg::{
    CPUIDECX_XSAVE, CR4_OSXSAVE, XFEATURE_SSE, XFEATURE_X87, XSAVE_XSAVEOPT, XSAVE_XSAVES,
};
use super::include::trap::T_XMM;
use super::switch::{with_curpcb, with_proc0_pcb};
use crate::assert::{hal_panic, kassert};
use crate::cpu::sig::SigreturnError;
use crate::cpu::{CPUPF_USERXSTATE, curcpu};
use crate::user::UserPtr;

/// The instruction that saves the state, and the one that loads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub(super) enum With {
    /// `fxsave64` and `fxrstor64`: every amd64 processor's.
    Fxsave = 0,
    /// `xsave64` and `xrstor64`.
    Xsave = 1,
    /// `xsaveopt64`, which leaves out what did not change since the last load, and `xrstor64`.
    Xsaveopt = 2,
    /// `xsaves64` and `xrstors64`, in the compact form.
    Xsaves = 3,
}

/// What `replacexsave` writes into the code in the C: a [`With`].
pub(super) static XSAVE_WITH: AtomicU32 = AtomicU32::new(With::Fxsave as u32);

/// The instruction that loads the state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub(super) enum Load {
    /// `fxrstor64`.
    Fxrstor = 0,
    /// `xrstor64`.
    Xrstor = 1,
    /// `xrstors64`: of an area that the kernel saved with `xsaves64`.
    Xrstors = 2,
}

/// Added to a [`Load`]: `fninit` before it ([`Errata::x87_pointers`]). Each such word is above every
/// plain one, which is how the assembly tells them apart with the comparison that it makes anyway.
pub(super) const LOAD_RESETS: u32 = 4;

/// What `replacexsave` writes into the code in the C for a load: a [`Load`], and [`LOAD_RESETS`].
pub(super) static XRSTOR_WITH: AtomicU32 = AtomicU32::new(Load::Fxrstor as u32);

/// What a processor does otherwise than the architecture says.
#[derive(Clone, Copy, Debug)]
pub struct Errata {
    /// `xsaves` may lose a state.
    pub xsaves: bool,
    /// A load leaves the x87 instruction pointer, data pointer and opcode as they are unless the
    /// state has an exception pending.
    pub x87_pointers: bool,
}

/// `xsave_mask`: the mask of enabled XSAVE features; 0 without XSAVE.
pub(super) static XSAVE_MASK: AtomicU64 = AtomicU64::new(0);

/// `fpu_save_len`: size of the area needed to save the FPU state and other XSAVE-supported state
/// components.
static FPU_SAVE_LEN: AtomicUsize = AtomicUsize::new(FXSAVE_SIZE);

/// `fpu_mxcsr_mask`: the mxcsr_mask for this host, taken from `fxsave` on the primary CPU; 0 before.
static FPU_MXCSR_MASK: AtomicU32 = AtomicU32::new(0);

// SAFETY: the routines of `cpuswitch.S`, by their symbols and with the prototypes they implement.
// The three functions are safe for every argument of their type: a `Savefpu` is on the 64-byte
// boundary the instructions want, its words are cells, which may be written through a shared
// reference, and a save writes at most `FPU_SAVE_LEN` bytes of it, which `cpu_init_xstate` checked
// against its size before it chose the instruction (`fxsave`'s 512 before that). A load changes the
// floating point registers alone, which this kernel's code does not use; of an area with anything
// in it, `hal_xrstor_kern`'s may trap, which is fatal, and `hal_xrstor_user`'s comes back with 1.
// The three labels are declared for their addresses and never called.
unsafe extern "C" {
    safe fn hal_xrstor_kern(sfp: &Savefpu);
    pub(super) safe fn hal_xrstor_user(sfp: &Savefpu) -> i32;
    safe fn hal_fpusave(sfp: &Savefpu);
    fn hal_xrstor_fault();
    fn hal_fxrstor_fault();
    fn hal_xrstor_resume();
}

/// Where a general protection fault at `rip` goes on: `xrstor_user`'s other end, when it is the load
/// of a state that the processor refused; `None` for every other fault.
pub(super) fn xrstor_recovery(rip: usize) -> Option<usize> {
    (rip == hal_xrstor_fault as *const () as usize
        || rip == hal_fxrstor_fault as *const () as usize)
        .then_some(hal_xrstor_resume as *const () as usize)
}

/// `fpu_cleandata`: the state with everything reset, in proc0's pcb, for `f`.
pub(super) fn with_cleandata<R>(f: impl FnOnce(&Savefpu) -> R) -> R {
    with_proc0_pcb(|pcb| f(&pcb.pcb_savefpu))
}

/// `fpureset()`: the clean state in this CPU's registers.
fn fpureset() {
    with_cleandata(|clean| hal_xrstor_kern(clean));
}

/// `fpusave(sfp)`: the registers in `sfp`, and still in the CPU.
pub(super) fn fpusave(sfp: &Savefpu) {
    hal_fpusave(sfp);
}

/// `fpusavereset(sfp)`: the registers in `sfp`, and the clean state in the CPU.
fn fpusavereset(sfp: &Savefpu) {
    hal_fpusave(sfp);
    fpureset();
}

/// `fxsave(&fx)`: the x87 and SSE registers as they are, whatever instruction the switch uses.
pub(super) fn fxsave() -> Savefpu {
    let fx = Savefpu::new();
    // SAFETY: the instruction writes 512 bytes at the 64-byte aligned start of `fx`, a local of that
    // size and more, whose words are cells. It does not trap: the start left `%cr0` without the
    // emulation bit and `%cr4` with `OSFXSR`. No flag and no register changes.
    unsafe { asm!("fxsave64 [{}]", in(reg) &raw const fx, options(nostack, preserves_flags)) };
    fx
}

/// `fpuinit(ci)`: Init the FPU.
pub fn fpuinit() {
    // SAFETY: the instruction resets the x87 unit, which the kernel's code does not use, and waits
    // for no exception of it; it touches neither memory nor a flag.
    unsafe { asm!("fninit", options(nomem, nostack, preserves_flags)) };
    let fx = fxsave();
    if FPU_MXCSR_MASK.load(Ordering::Relaxed) == 0 {
        let mask = match fx.mxcsr_mask() {
            0 => INITIAL_MXCSR_MASK,
            mask => mask,
        };
        FPU_MXCSR_MASK.store(mask, Ordering::Relaxed);
    }
}

/// `fpu_mxcsr_mask`: the bits of `%mxcsr` that a program may set.
pub fn mxcsr_mask() -> u32 {
    FPU_MXCSR_MASK.load(Ordering::Relaxed)
}

/// `lcr4(rcr4() | CR4_OSXSAVE); xsetbv(0, mask)`: the processor's extended states on, those that
/// this kernel saves.
fn enable_xsave() -> u64 {
    const MASK: u64 = XFEATURE_X87 | XFEATURE_SSE;
    // SAFETY: the instructions are ring 0's, where the kernel runs, on a processor that has XSAVE,
    // which both callers have just asked it. The bit of `%cr4` lets the instructions of XSAVE be
    // used and shows in `cpuid`; every other bit is written as it was read. `%xcr0` gets the two
    // components that every one of these processors has, the first of them obligatory, so the
    // write is not refused; what the kernel or a program did with the registers they name is as it
    // was. No memory is touched.
    unsafe {
        asm!(
            "mov {cr4}, cr4",
            "or {cr4}, {osxsave}",
            "mov cr4, {cr4}",
            "xsetbv",
            cr4 = out(reg) _,
            osxsave = const CR4_OSXSAVE,
            in("ecx") 0,
            in("eax") MASK as u32,
            in("edx") (MASK >> 32) as u32,
            options(nostack)
        );
    }
    MASK
}

/// Panics unless an area of `len` bytes, what `cpuid` says that a save writes, is no more than a
/// pcb has.
fn check_area(len: u32) {
    if len as usize > SAVEFPU_SIZE {
        hal_panic(format_args!(
            "cpu_init: the processor saves {len} bytes of extended state, a pcb has {SAVEFPU_SIZE}"
        ));
    }
}

/// `cpu_init(ci)`'s part of this, on the boot CPU, before a thread is made: which instruction saves
/// the state, how much it writes, and [the clean state](self), which every new thread begins with.
///
/// Once: what it chooses and the clean state are every CPU's, and another CPU's part of `cpu_init` is
/// [`cpu_init_xstate_ap`].
pub fn cpu_init_xstate(errata: Errata) {
    static DONE: AtomicBool = AtomicBool::new(false);
    if DONE.swap(true, Ordering::Relaxed) {
        hal_panic(format_args!("cpu_init_xstate: a second time"));
    }

    let mut with = With::Fxsave;
    if cpuid(0, 0).eax >= 0xd && cpuid(1, 0).ecx & CPUIDECX_XSAVE != 0 {
        let mask = enable_xsave();
        let len = cpuid(0xd, 0).ebx;
        check_area(len);
        // check for xsaves and xsaveopt
        let ext = cpuid(0xd, 1);
        with = if ext.eax & XSAVE_XSAVES != 0 && !errata.xsaves {
            check_area(ext.ebx);
            With::Xsaves
        } else if ext.eax & XSAVE_XSAVEOPT != 0 {
            With::Xsaveopt
        } else {
            With::Xsave
        };
        FPU_SAVE_LEN.store(len as usize, Ordering::Relaxed);
        XSAVE_MASK.store(mask, Ordering::Relaxed);
    }

    let load = match with {
        With::Fxsave => Load::Fxrstor,
        With::Xsave | With::Xsaveopt => Load::Xrstor,
        With::Xsaves => Load::Xrstors,
    };
    let resets = if errata.x87_pointers { LOAD_RESETS } else { 0 };
    XRSTOR_WITH.store(load as u32 | resets, Ordering::Relaxed);

    with_cleandata(|clean| {
        clean.set_initial();
        // The first load is not of an area that the kernel saved: with xsaves too, the plain form.
        let first = if with == With::Fxsave {
            with
        } else {
            With::Xsave
        };
        XSAVE_WITH.store(first as u32, Ordering::Relaxed);
        if hal_xrstor_user(clean) != 0 {
            hal_panic(format_args!(
                "cpu_init: the initial extended state is refused"
            ));
        }
        // xsaveopt must not be used here: it may leave out what has not changed.
        if with == With::Xsaves {
            XSAVE_WITH.store(with as u32, Ordering::Relaxed);
        }
        hal_fpusave(clean);
        XSAVE_WITH.store(with as u32, Ordering::Relaxed);
    });
}

/// `cpu_init(ci)`'s part of this, on every other CPU, before a thread runs there: the instructions that
/// the boot CPU chose turned on, and the clean state in the registers. A panic for a processor that
/// has not the same states, since a thread moves from one to the other with what it saved.
pub fn cpu_init_xstate_ap() {
    if XSAVE_MASK.load(Ordering::Relaxed) != 0 {
        if cpuid(0, 0).eax < 0xd || cpuid(1, 0).ecx & CPUIDECX_XSAVE == 0 {
            hal_panic(format_args!("cpu_init: no XSAVE here, and cpu0 has it"));
        }
        enable_xsave();
        let len = cpuid(0xd, 0).ebx as usize;
        let cpu0 = FPU_SAVE_LEN.load(Ordering::Relaxed);
        if len != cpu0 {
            hal_panic(format_args!(
                "cpu_init: {len} bytes of extended state here, {cpu0} on cpu0"
            ));
        }
    }
    fpureset();
}

/// Whether every load resets the x87 pointers first.
#[cfg(feature = "qemu")]
pub(super) fn load_resets() -> bool {
    XRSTOR_WITH.load(Ordering::Relaxed) & LOAD_RESETS != 0
}

/// `fpu_save_len`, and the name of the instruction that saves that much.
pub fn save_area() -> (usize, &'static str) {
    let with = match XSAVE_WITH.load(Ordering::Relaxed) {
        1 => "xsave",
        2 => "xsaveopt",
        3 => "xsaves",
        _ => "fxsave",
    };
    (FPU_SAVE_LEN.load(Ordering::Relaxed), with)
}

/// `initialize_thread_xstate(p)`: the clean state is the running thread's user state from now on,
/// in the CPU too.
pub(super) fn initialize_thread_xstate() {
    // Reset FPU state in PCB, whatever instruction saves the next one there
    with_curpcb(|pcb| {
        if let Some(pcb) = pcb {
            with_cleandata(|clean| pcb.pcb_savefpu.copy_from(clean));
        }
    });
    let xsaves = XSAVE_WITH.load(Ordering::Relaxed) == With::Xsaves as u32;
    if xsaves || curcpu().has_pflag(CPUPF_USERXSTATE) {
        // state in CPU is obsolete; reset it
        fpureset();
    }
    // The reset state _is_ the userspace state for this thread now
    curcpu().set_pflag(CPUPF_USERXSTATE);
}

/// How much of a program's stack its state takes in a signal's frame, and the boundary it begins on.
pub(super) fn user_area() -> (usize, usize) {
    let align = if XSAVE_WITH.load(Ordering::Relaxed) == With::Xsaves as u32 {
        64
    } else {
        16
    };
    (FPU_SAVE_LEN.load(Ordering::Relaxed), align)
}

/// The words of a state that one user copy moves: all of `fxsave`'s, and of `xsave`'s without AVX.
const USER_CHUNK: usize = (FXSAVE_SIZE + 64) / size_of::<u64>();

/// The pieces of a state of [`user_area`]'s length at the user address `uaddr`: the first word of
/// each, how many, and where it is.
fn pieces(uaddr: usize) -> impl Iterator<Item = (usize, usize, UserPtr<u64>)> {
    let words = FPU_SAVE_LEN.load(Ordering::Relaxed) / size_of::<u64>();
    (0..words).step_by(USER_CHUNK).map(move |at| {
        let to = uaddr.wrapping_add(at * size_of::<u64>());
        (at, USER_CHUNK.min(words - at), UserPtr::new(to))
    })
}

/// `sendsig`'s part: the running thread's state saved if it is in the CPU, and copied out to `uaddr`
/// (`copyoutfpu`). The copies may sleep, so each has its words in a buffer and not in the pcb.
pub(super) fn copyout_state(uaddr: usize) -> Result<(), Errno> {
    if curcpu().has_pflag(CPUPF_USERXSTATE) {
        with_curpcb(|pcb| {
            if let Some(pcb) = pcb {
                fpusave(&pcb.pcb_savefpu);
            }
        });
    }
    for (at, n, to) in pieces(uaddr) {
        let mut words = [0; USER_CHUNK];
        with_curpcb(|pcb| {
            if let Some(pcb) = pcb {
                pcb.pcb_savefpu.get_for_user(at, &mut words[..n]);
            }
        });
        to.copyout_slice(&words[..n])?;
    }
    Ok(())
}

/// `sigreturn`'s part: the state at the user address `uaddr` is the running thread's from now on, in
/// the CPU too; the clean one for an address of 0. A state that cannot be read, or that the
/// processor refuses, leaves the thread with the clean one.
///
/// What is loaded is the copy in the pcb: the program's own is read once.
pub(super) fn copyin_state(uaddr: usize) -> Result<(), SigreturnError> {
    // Current FPU state is obsolete; toss it and force a reload
    if curcpu().take_pflag(CPUPF_USERXSTATE) {
        fpureset();
    }
    if uaddr == 0 {
        // shouldn't happen, but handle it
        initialize_thread_xstate();
        return Ok(());
    }
    // The copy may sleep: the flag is down, so no switch saves anything over what is in.
    let copied = pieces(uaddr).try_for_each(|(at, n, from)| {
        let mut words = [0; USER_CHUNK];
        from.copyin_slice(&mut words[..n])?;
        with_curpcb(|pcb| {
            if let Some(pcb) = pcb {
                pcb.pcb_savefpu.set(at, &words[..n]);
            }
        });
        Ok::<_, Errno>(())
    });
    with_curpcb(|pcb| {
        let Some(pcb) = pcb else {
            return Err(SigreturnError::Fault);
        };
        if copied.is_ok() {
            load_programs(&pcb.pcb_savefpu)
        } else {
            with_cleandata(|clean| pcb.pcb_savefpu.copy_from(clean));
            Err(SigreturnError::Fault)
        }
    })
}

/// The state in `sfp`, the running thread's area, which has a program's words, in the CPU and the
/// thread's own; or, when the processor refuses it, the clean one in both and the flag still down.
pub(super) fn load_programs(sfp: &Savefpu) -> Result<(), SigreturnError> {
    if hal_xrstor_user(sfp) != 0 {
        with_cleandata(|clean| sfp.copy_from(clean));
        fpureset();
        return Err(SigreturnError::Mode);
    }
    sfp.clear_header();
    curcpu().set_pflag(CPUPF_USERXSTATE);
    Ok(())
}

/// The running thread's state in the CPU, as the way back to user mode puts it there: whether it
/// was not there yet. Nothing comes between the flag and the load: an interrupt neither switches the
/// kernel's threads nor uses these registers ([`fpu_kernel_enter`] is for `IPL_NONE`).
pub(crate) fn restore_current() -> bool {
    let me = curcpu();
    if me.has_pflag(CPUPF_USERXSTATE) {
        return false;
    }
    me.set_pflag(CPUPF_USERXSTATE);
    with_curpcb(|pcb| {
        if let Some(pcb) = pcb {
            hal_xrstor_kern(&pcb.pcb_savefpu);
        }
    });
    true
}

/// `fputrap(type)`: records the FPU state of the running thread and reinitializes it all except for
/// the control word. Returns the code to include in an SIGFPE.
///
/// Reinitializing the state allows naive SIGFPE handlers to longjmp without doing any fixups.
pub fn fputrap(kind: i32) -> i32 {
    let had = curcpu().take_pflag(CPUPF_USERXSTATE);
    kassert!(had);
    let (cw, sw, mxcsr) = with_curpcb(|pcb| {
        let Some(pcb) = pcb else {
            hal_panic(format_args!("fputrap: no thread"));
        };
        let sfp = &pcb.pcb_savefpu;
        fpusavereset(sfp);
        (sfp.fcw(), sfp.fsw(), sfp.mxcsr())
    });
    if kind == T_XMM {
        let control = mxcsr & !0x3f;
        // SAFETY: the instruction reads four bytes of a local. The value is the one that the
        // processor had in the register and has just stored, with the exceptions' flags cleared, so
        // no bit is reserved and it does not trap; it changes how the SSE registers' arithmetic
        // is done, which the kernel does none of.
        unsafe { asm!("ldmxcsr [{}]", in(reg) &raw const control, options(nostack, readonly)) };
        x86fpflags_to_siginfo(mxcsr)
    } else {
        // SAFETY: as above, two bytes, the x87 unit's control word as it had it; the unit is reset
        // first, so neither wait finds an exception pending.
        unsafe {
            asm!("fninit", "fwait", "fldcw word ptr [{}]", "fwait", in(reg) &raw const cw,
                options(nostack, readonly));
        }
        x86fpflags_to_siginfo(sw.into())
    }
}

/// `x86fpflags_to_siginfo(flags)`: the lowest set bit's; to punt if none is set.
const fn x86fpflags_to_siginfo(flags: u32) -> i32 {
    match (flags & 0x7f).trailing_zeros() {
        1 | 5 => FPE_FLTRES, // denormal operand, fp precision
        2 => FPE_FLTDIV,     // divide by zero
        3 => FPE_FLTOVF,     // fp overflow
        4 => FPE_FLTUND,     // fp underflow
        _ => FPE_FLTINV,     // invalid operation, stack fault
    }
}

const _: () = {
    assert!(x86fpflags_to_siginfo(0) == FPE_FLTINV);
    assert!(x86fpflags_to_siginfo(0x01) == FPE_FLTINV);
    assert!(x86fpflags_to_siginfo(0x02) == FPE_FLTRES);
    assert!(x86fpflags_to_siginfo(0x04) == FPE_FLTDIV);
    assert!(x86fpflags_to_siginfo(0x08) == FPE_FLTOVF);
    assert!(x86fpflags_to_siginfo(0x10) == FPE_FLTUND);
    assert!(x86fpflags_to_siginfo(0x20) == FPE_FLTRES);
    assert!(x86fpflags_to_siginfo(0x40) == FPE_FLTINV);
    assert!(x86fpflags_to_siginfo(0x80) == FPE_FLTINV);
    assert!(x86fpflags_to_siginfo(0x24) == FPE_FLTDIV);
};

/// `fpu_kernel_enter()`: the registers are the kernel's until [`fpu_kernel_exit`]: the running
/// thread's are saved, if they were here, and the clean ones loaded.
pub fn fpu_kernel_enter() {
    crate::cpu::intr::splassert(crate::cpu::intr::IPL_NONE, "fpu_kernel_enter");

    // save curproc's FPU state if we haven't already
    if curcpu().take_pflag(CPUPF_USERXSTATE) {
        with_curpcb(|pcb| {
            if let Some(pcb) = pcb {
                hal_fpusave(&pcb.pcb_savefpu);
            }
        });
    }
    fpureset();
}

/// `fpu_kernel_exit()`: make sure we don't leave anything in the registers.
pub fn fpu_kernel_exit() {
    fpureset();
}
/* </CODE> */

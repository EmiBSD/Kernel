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
//! A trap from user mode on amd64, as `hal`'s entry stubs hand it to the image (decision 56):
//! the token of the frame they saved and the way the CPU came in, what may be done with it, and what
//! the ways out ask of Rust.
//!
//! Upstream: sys/arch/amd64/amd64/trap.c @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/amd64/locore.S @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/trap.rs@e8249449d905
//! LZ: sys/arch/amd64/amd64/locore.rs@e8249449d905
//!
//! **The arrival premise**, arm64's: an [`Arrival`] has no constructor. The assembly of an arm of
//! `vector.S` for a program makes one, by passing the trap frame it has just built to the function it
//! calls, so what rests on "this is the frame of a trap from user mode, taken on this CPU, being
//! handled now" can be reached once for each trap: every function consumes the token. The
//! interrupts are masked when it is made and stay so until one of these functions lets them in.
//!
//! **Two kinds of frame.** A system call's, a trap's and an interrupt's is the running thread's, at
//! the top of its kernel stack ([`Arrival::mine`] checks it). A non-maskable interrupt's, a double
//! fault's and a machine check's is on that event's own stack: [`Arrival::special`] checks that, and
//! what it gives can be served and then left as it came, with no AST and no signal, since that stack
//! is the CPU's, not the thread's, which could not sleep there.
//!
//! ## Redesign
//! - arm64's file of this name is the shape: the stub calls the one symbol of `entry` with an
//!   [`Arrival`] and a [`UserVector`], and gets back the exit token. amd64 has more ways in:
//!   the `syscall` instruction is one of its own, and three vectors have their own stacks
//!   (the interrupt stack table).
//! - The C's `usertrap` has all of an exception. Here its prologue and what needs the machine are
//!   this file's, and the choice of a signal `kernel::trap`'s.
//!
//! ## Deviations
//! - `%cr2` is read with the interrupts still masked (OPENBSD_BUGS 1620).
//! - `verify_smap`, `verify_pkru` (N10.7.1, N10.7.2) and dt(4)'s `debug_trap` are not here.

use core::marker::PhantomData;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

use super::codepatch;
use super::cpufunc::{intr_disable, intr_enable, rcr2, read_rflags};
use super::fpu;
use super::gdt::is_special_frame;
use super::include::frame::Trapframe;
use super::include::proc::MDP_IRET;
use super::include::psl::PSL_I;
use super::include::segments::usermode;
use super::pmap::PG_NX_BIT;
use super::switch::load_segs;
use super::syscall::UserRegs;
use super::trap::{UserFrame, breakpoint, intr, pgex2access, special_trap, trap_print};
use crate::assert::hal_panic;
use crate::cpu::intr::IPL_NONE;
use crate::cpu::thread::with_current_slot;
use crate::cpu::usertrap::UserExit;
use crate::cpu::{CPUPF_USERSEGS, curcpu};
use crate::vm::pmap::VmProt;
use crate::vm::uvmexp::UVMEXP;

/// A trap from user mode, not classified yet: the frame its stub saved. Made by the stubs alone.
#[repr(transparent)]
pub struct Arrival(UserFrame);

/// How the CPU entered the kernel: the values are constants of `hal`'s own assembly, which passes the
/// one of the arm it is in.
#[repr(u64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserVector {
    /// The `syscall` instruction (`Xsyscall`): [`Arrival::syscall`].
    Syscall = 0,
    /// An exception (`alltraps`), whose number the frame has: [`Arrival::begin`].
    Trap = 1,
    /// A device's or another CPU's interrupt: [`Arrival::intr`].
    Intr = 2,
    /// The non-maskable interrupt, on its own stack: [`Arrival::special`], as the last two.
    Nmi = 3,
    /// A double fault, on its own stack.
    DoubleFault = 4,
    /// A machine check, on its own stack.
    MachineCheck = 5,
}

/// The type of the image's trap function, which the stubs assume.
pub type UserTrapFn = extern "C" fn(Arrival, UserVector) -> UserExit;

/// What the CPU said of the exception.
#[derive(Clone, Copy, Debug)]
pub struct Syndrome {
    /// `tf_trapno`: a `T_*` of `<machine/trap.h>`.
    pub trapno: u32,
    /// `tf_err`.
    pub err: u64,
    /// `%cr2`.
    pub cr2: u64,
}

impl Syndrome {
    /// `pgex2access(tf_err)`: what the program wanted of the page.
    pub fn access(&self) -> VmProt {
        pgex2access(self.err)
    }
}

/// `pg_nx != 0`: whether the processor tells a fetch from a read in an exception's error code.
pub fn tells_fetches() -> bool {
    PG_NX_BIT.load(Ordering::Relaxed) != 0
}

impl Arrival {
    /// The frame, which must be the running thread's.
    fn mine(self) -> UserFrame {
        if !self.0.is_current() {
            hal_panic(format_args!(
                "a trap from user mode: the frame is not the running thread's"
            ));
        }
        self.0
    }

    /// `usertrap()`'s prologue: `%cr2` read, the interrupts let in, the trap counted.
    pub fn begin(self) -> (SyncTrap, Syndrome) {
        let cr2 = rcr2();
        let frame = self.mine();
        intr_enable();
        UVMEXP.traps.fetch_add(1, Ordering::Relaxed);
        let (trapno, err) = frame.with(|tf| (tf.tf_trapno as u32, tf.tf_err as u64));
        #[cfg(feature = "qemu")]
        {
            let (rip, rcx) =
                frame.with(|tf| (tf.tf_rip.cast_unsigned(), tf.tf_rcx.cast_unsigned()));
            super::qemu::refusal_came(trapno, rip);
            super::qemu::way_out_came(rip, rcx);
        }
        (SyncTrap(frame), Syndrome { trapno, err, cr2 })
    }

    /// `Xsyscall`'s end and `syscall()`'s prologue: the interrupts let in, the thread to go back by
    /// `sysretq` unless something says otherwise meanwhile, the call counted; the registers, for the
    /// ABI's handler.
    pub fn syscall(self) -> UserRegs {
        let frame = self.mine();
        intr_enable();
        with_current_slot(|slot| {
            let Some(slot) = slot else { return };
            // The thread's own word: a load, and a store when it changes.
            let flags = slot.md.md_flags.load(Ordering::Relaxed);
            if flags & MDP_IRET != 0 {
                slot.md.md_flags.store(flags & !MDP_IRET, Ordering::Relaxed);
            }
        });
        UVMEXP.syscalls.fetch_add(1, Ordering::Relaxed);
        UserRegs(frame)
    }

    /// An interrupt taken in user mode, served inside the frame's borrow, as arm64's.
    pub fn intr(self) {
        self.mine().with_intr(intr);
    }

    /// A non-maskable interrupt, a double fault or a machine check taken in user mode. `panic(9)` for
    /// a frame that is not on a stack of theirs, or that the kernel's code was interrupted with.
    pub fn special(self) -> SpecialTrap {
        let cr2 = rcr2();
        let at = self.0.at();
        if !is_special_frame(at.as_ptr().addr()) {
            hal_panic(format_args!(
                "a special trap from user mode: the frame is on no special stack"
            ));
        }
        // SAFETY: the arrival premise: the frame is the one that the special arm of `vector.S` built
        // for the event being handled, whole, every word an integer, at the top of the stack that it
        // was just found on, a static's, whose memory lives for ever. The CPU is still on that stack,
        // under the frame, and a second event of the kind does not come before the `iretq` that ends
        // this one, so nothing writes over it. The token made here is the only way to the frame:
        // `Arrival` was consumed and no type here is `Clone`. It is used only while the event is
        // handled, since it can be left nowhere: it is not `Send`, so no static holds it, and the
        // function that has it returns to the stub, which alone reads the frame after that.
        let frame = unsafe { &mut *at.as_ptr() };
        if !usermode(frame.tf_cs.cast_unsigned()) {
            hal_panic(format_args!(
                "a special trap from user mode: the frame is the kernel's"
            ));
        }
        SpecialTrap {
            frame,
            cr2,
            _not_send: PhantomData,
        }
    }
}

/// An exception from user mode under way: its frame is the running thread's.
pub struct SyncTrap(UserFrame);

impl SyncTrap {
    /// `frame->tf_rip`: the `sv.sival_ptr` of most signals.
    pub fn pc(&self) -> usize {
        self.0.with(|tf| tf.tf_rip as usize)
    }

    /// `PROC_STACK(p)`.
    pub fn sp(&self) -> usize {
        self.0.with(|tf| tf.tf_rsp as usize)
    }

    /// `fputrap(type)`: the arithmetic exception's code, the running thread's state recorded and the
    /// CPU's reset.
    #[allow(
        clippy::unused_self,
        reason = "asked through the trap so that only the handler a trap from user mode entered can ask"
    )]
    pub fn fputrap(&self, trapno: u32) -> i32 {
        fpu::fputrap(trapno as i32)
    }

    /// `trap_print(frame, type)`: the description of a trap that cannot be.
    pub fn print(&self, s: &Syndrome) {
        self.0.with(|tf| trap_print(tf, s.trapno as i32, s.cr2));
    }
}

/// An event that has a stack of its own, taken in user mode, under way. The interrupts stay masked and
/// the thread does not sleep: the stack is the CPU's.
pub struct SpecialTrap {
    /// Its frame, on that stack.
    frame: &'static mut Trapframe,
    /// `%cr2` as it came.
    cr2: u64,
    /// The event is this CPU's, now.
    _not_send: PhantomData<*const ()>,
}

impl SpecialTrap {
    /// `kerntrap(frame)`, which is who the C gives these to, whoever was interrupted: a non-maskable
    /// interrupt to the debugger or to the log; the other two are fatal unless the debugger goes on.
    #[must_use = "the way out is still to be taken"]
    pub fn serve(self) -> Self {
        special_trap(self.frame, self.cr2);
        self
    }

    /// Back as it came: no AST is looked for and no signal taken, which waits for the thread's next
    /// way out. The special stub has one exit, whose registers and page table are those it saved.
    pub fn resume(self) -> UserExit {
        UserExit::as_arrived()
    }
}

/// What a way out to a program calls when this CPU has not the running thread's segments or extended
/// state: `.Lsyscall_restore_xstate` and `.Lsyscall_restore_fsbase`, `intr_user_exit`'s the same. The
/// interrupts are masked, and `frame` is the one that the program's registers are about to be loaded
/// from. Every thread comes here after a switch, so what the assembly rests on is checked here.
pub(super) extern "C" fn user_state(frame: &Trapframe) {
    let at = ptr::from_ref(frame);
    if curcpu().kern_rsp() != at.addr()
        || !UserFrame::current().is_some_and(|f| ptr::eq(f.at().as_ptr(), at))
    {
        hal_panic(format_args!(
            "the way out to user mode: the frame is not the running thread's"
        ));
    }
    if !codepatch::done() {
        hal_panic(format_args!(
            "the way out to user mode: the code is not patched yet"
        ));
    }
    fpu::restore_current();
    if !curcpu().has_pflag(CPUPF_USERSEGS) {
        load_segs();
    }
    #[cfg(feature = "qemu")]
    super::qemu::meet_refusal();
}

/// `DIAGNOSTIC`'s end of a way out that found the interrupts on or the priority level raised
/// (`.Lintr_user_exit_not_blocked`, `.Lsyscall_spl_not_lowered`, `.Luser_spl_not_lowered`): said, for
/// the debugger, and put right.
pub(super) extern "C" fn exit_wrong(frame: &Trapframe, syscall: u32) {
    static WARNED: AtomicBool = AtomicBool::new(false);
    let me = curcpu();
    let rflags = read_rflags();
    let warned = if rflags & PSL_I != 0 {
        let _ = intr_disable();
        if WARNED.swap(true, Ordering::Relaxed) {
            false
        } else {
            crate::prf::printf(format_args!(
                "WARNING: INTERRUPTS NOT BLOCKED ON INTERRUPT RETURN: {rflags:#x} {:#x}\n",
                me.cpl()
            ));
            true
        }
    } else {
        false
    };
    let level = me.cpl();
    if level != IPL_NONE {
        if syscall != 0 {
            crate::prf::printf(format_args!(
                "WARNING: SPL NOT LOWERED ON SYSCALL {} {} EXIT 0 {level:x}\n",
                frame.tf_err as i32, frame.tf_rdi as i32
            ));
        } else {
            crate::prf::printf(format_args!(
                "WARNING: SPL NOT LOWERED ON TRAP EXIT {level:x} 0\n"
            ));
        }
    }
    if (warned || level != IPL_NONE) && crate::cpu::trap::have_debugger() {
        breakpoint();
    }
    me.set_cpl(IPL_NONE);
}
/* </CODE> */

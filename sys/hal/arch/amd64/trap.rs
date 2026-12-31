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
//! where it stays until the thread goes back. It is always at one place, `pcb_kstack` less a frame:
//! `cpu_fork` names it before the thread runs, the switch tells the CPU, and the ways in of `vector.S`
//! build it there. So nothing stores `md_regs` again at each trap, as the C does; `usertrap.rs` checks
//! that the frame a trap brought is that one.
//!
//! **A trap from kernel mode** is one of two functions that only `vector.S` calls, with the frame
//! its stub built and the `%cr2` it read before anything else could fault: [`kerntrap`] on the
//! interrupted stack, [`special_trap`] on one that nothing else uses. The frame is theirs until
//! they return; no other code of `hal` or of the kernel knows where it is. What the C decides
//! from `pcb_onfault` is [`onfault_target`]'s.
//!
//! ## Redesign
//! - LZ gave each module `(*p).p_md.md_regs` as a raw pointer. Here a [`UserFrame`] is borrowed
//!   for one closure at a time and a second borrow on the same CPU panics.
//! - `uvm_fault` and `uvm_grow` are the kernel's, asked through `hal::cpu::trap`'s
//!   `KernelFault`, which chooses the map by the side of the address; the debugger is its
//!   `Debugger`.
//! - `__nofault_start[]`, the table a linker script gathers of the places a copy may resume at,
//!   is the two addresses `copy.rs` answers for.
//! - Why a page fault was refused is a value ([`Refused`]) that is printed only if nothing takes
//!   the fault: the C prints it first, and a fault that the debugger recovers has said so on the
//!   console and claimed `panicstr`.
//!
//! ## Deviations
//! - The debugger's `call` and its reads end with their fault as data ([`Faulted`]), as arm64's
//!   (`arch/arm64/trap.rs`, U28), where the C's debugger goes back to its prompt by `longjmp`. The
//!   debugger itself runs with no recovery armed.
//! - A copy's recovery is honoured at interrupt depth 0 only (OPENBSD_BUGS 1539): deeper, a fault
//!   is no copy's ([`armed_copy`]). `ci_inatomic` does not exist yet. Its users are the graphics
//!   drivers (`pagefault_disable`) and dt(4), whose `stacktrace_save_utrace` copies the user's
//!   frames at a depth above 0: when dt(4) comes, the depth a copy was armed at has to be kept
//!   beside `pcb_onfault`.
//! - The interrupts are for the handler as the interrupted code had them, masked or not; the C's
//!   stub unmasks them.
//! - `p_vmspace` is the kernel's to look at: without one the kernel's own map is asked, where the
//!   C refuses the fault.
//! - The lines of a fatal trap take no lock and are wrapped at the debugger's width, since what
//!   they interrupt may be `printf(9)`. The debugger is asked first, unless this CPU's panics are as
//!   deep as they may be (`crate::panic`).
//! - The machine's other cases are where their instructions are: `verify_smap` and
//!   `verify_pkru` N10.7. The traps from user mode are `usertrap.rs`'s and `kernel::trap`'s.
//! - `setregs` leaves alone the seed that an exec draws for its process: amd64 has no key made of it.
//!   Whether the program asked for no branch tracking is N10.7.6's.

use core::arch::{asm, global_asm};
use core::mem::offset_of;
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicBool, Ordering, compiler_fence};

use super::copy::{is_copy_fault, rdmsr_recovery};
use super::cpufunc::{Sysregs, intr_disable, intr_enable};
use super::fault::{FaultCause, Faulted, KernelException};
use super::fpu::xrstor_recovery;
use super::gdt::on_nmi_stack;
use super::include::frame::{Intrframe, Trapframe};
use super::include::i82489var::{LAPIC_IPI_VECTOR, LAPIC_TIMER_VECTOR};
use super::include::param::USPACE;
use super::include::pcb::Pcb;
use super::include::psl::{PSL_I, PSL_IOPL, PSL_T, PSL_USERSET};
use super::include::pte::{PGEX_I, PGEX_P, PGEX_W};
use super::include::segments::usermode;
use super::include::trap::{T_BPTFLT, T_NMI, T_PAGEFLT, T_PROTFLT, T_TRCTRAP};
use super::include::vmparam::{VM_MAXUSER_ADDRESS, VM_MIN_KERNEL_ADDRESS};
use super::pio::inb;
use super::start::BOOTSTACK_SIZE;
use super::switch::{set_exec_state, with_curpcb};
use super::vector::{GSEL_UCODE, GSEL_UDATA, stub_vector};
use crate::assert::hal_panic;
use crate::cpu::thread::with_current_slot;
use crate::cpu::trap::{
    DbCallToken, DbRecovery, ExecSeed, FaultSource, copy_recovery, db_call_recovery,
};
use crate::cpu::{MAXCPUS, cpu_number, curcpu};
use crate::panic::{DEPTH_MAX, fault};
use crate::vm::param::trunc_page;
use crate::vm::pmap::{Pmap, VmProt};
use crate::vm::uvmexp::UVMEXP;
use sysdefs::base::errno::Errno;
use sysdefs::base::syslog::LOG_CRIT;
use sysdefs::vm::mman::{PROT_EXEC, PROT_READ, PROT_WRITE};

/// The most a stack of the kernel's holds: the boot's, which is the largest.
const STACK_MAX: usize = if BOOTSTACK_SIZE > USPACE {
    BOOTSTACK_SIZE
} else {
    USPACE
};

/// The cause codes of [`DbFaultWords`].
const DBF_NONE: u64 = 0;
/// `FaultCause::UserAddress { exe: false }`.
const DBF_USER_ACCESS: u64 = 1;
/// `FaultCause::UserAddress { exe: true }`.
const DBF_USER_EXECUTE: u64 = 2;
/// `FaultCause::Abort`.
const DBF_ABORT: u64 = 3;
/// `FaultCause::Exception`, of the trap's number.
const DBF_EXCEPTION: u64 = 4;

/// Whether a CPU has its running thread's frame borrowed ([`UserFrame::with`]).
static USER_FRAME_BORROWED: [AtomicBool; MAXCPUS] = [const { AtomicBool::new(false) }; MAXCPUS];

/// A processor writes the line of its NMI ([`say_nmi`]).
static NMI_LINE: AtomicBool = AtomicBool::new(false);
/// How often another looks whether it may, before it writes its own anyway. A look is a load and a
/// `pause`, some tens of cycles or 140: from 10 milliseconds to 200 on a processor of 3 GHz, where a line
/// at 115,200 bits a second is 2.4.
const NMI_LINE_TURNS: u32 = 1 << 22;

/// What a [`UserFrame`] is lent as: the frame of a trap or of an interrupt, the same words under two
/// headers.
trait FrameView {}

impl FrameView for Trapframe {}
impl FrameView for Intrframe {}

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

    /// Whether it is the running thread's.
    pub(super) fn is_current(self) -> bool {
        Self::current().is_some_and(|current| current.0 == self.0)
    }

    /// Where it is.
    pub(super) fn at(self) -> NonNull<Trapframe> {
        self.0
    }

    /// Runs `f` on the frame. A second borrow inside `f` panics.
    pub(crate) fn with<R>(self, f: impl FnOnce(&mut Trapframe) -> R) -> R {
        self.lend(f)
    }

    /// The same, of an interrupt's.
    pub(super) fn with_intr<R>(self, f: impl FnOnce(&mut Intrframe) -> R) -> R {
        self.lend(f)
    }

    fn lend<F: FrameView, R>(self, f: impl FnOnce(&mut F) -> R) -> R {
        let borrowed = &USER_FRAME_BORROWED[cpu_number()];
        if borrowed.swap(true, Ordering::Relaxed) {
            hal_panic(format_args!("trap: the user frame is borrowed twice"));
        }
        compiler_fence(Ordering::Acquire);
        // SAFETY: the frame premise (the module's docs): the pointer is the running thread's
        // `md_regs`, the frame its entry saved on its own kernel stack, whole and alive while the
        // thread is in the kernel, which it is while it runs this. `F` is one of the two types above
        // (the trait is this file's), both 22 words and every word an integer (`vector.rs` checks
        // the sizes). Only this thread uses it, here, and the flag refuses a second
        // reference while this one is alive: an interrupt on this CPU that asked would panic. A
        // thread does not leave its CPU inside `f`, which is `hal`'s own and never sleeps.
        let r = f(unsafe { &mut *self.0.as_ptr().cast::<F>() });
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

/// `pgex2access(pgex)`: what the code that faulted wanted.
pub(super) fn pgex2access(pgex: u64) -> VmProt {
    if pgex & PGEX_W != 0 {
        PROT_WRITE
    } else if pgex & PGEX_I != 0 {
        PROT_EXEC
    } else {
        PROT_READ
    }
}

/// Why [`kpageflttrap`] left a fault: what the C says of it with `fault()`.
enum Refused {
    /// There is no thread.
    NoThread,
    /// `pcb_onfault` is no place a copy resumes at.
    Nofault(usize),
    /// The kernel executed a user address, or touched one that is mapped, outside a copy.
    User { exe: bool },
    /// `uvm_fault`'s answer, on the kernel's map or on the process's.
    Fault {
        kernel_map: bool,
        access: VmProt,
        error: Errno,
    },
}

impl Refused {
    /// The fault as the debugger's call hands it back.
    fn cause(&self) -> FaultCause {
        match self {
            Self::User { exe } => FaultCause::UserAddress { exe: *exe },
            _ => FaultCause::Abort,
        }
    }

    /// `fault(...)`: its line, for a fault at `cr2`; none without a thread, as in the C.
    fn say(&self, cr2: u64) {
        match self {
            Self::NoThread => {}
            Self::Nofault(onfault) => fault(format_args!("invalid pcb_nofault={onfault:x}")),
            Self::User { exe } => fault(format_args!(
                "attempt to {} user address {cr2:#x} in supervisor mode",
                if *exe { "execute" } else { "access" }
            )),
            Self::Fault {
                kernel_map,
                access,
                error,
            } => fault(format_args!(
                "uvm_fault({}, {cr2:#x}, 0, {access}) -> {:x}",
                if *kernel_map { "kernel_map" } else { "vm_map" },
                error.as_i32()
            )),
        }
    }
}

/// `pcb->pcb_onfault = onfault`: what it was; 0, and nothing, without a pcb.
fn set_onfault(onfault: usize) -> usize {
    with_curpcb(|pcb| pcb.map_or(0, |pcb| pcb.pcb_onfault.replace(onfault)))
}

/// `f` with no recovery armed: neither the debugger nor `uvm_fault` may resume in what they were
/// entered from.
fn unarmed<R>(f: impl FnOnce() -> R) -> R {
    let onfault = set_onfault(0);
    let r = f();
    set_onfault(onfault);
    r
}

/// `kpageflttrap(frame, cr2)`: page fault handler. `Ok` if the fault was handled, or its copy
/// resumes with an error; otherwise something was so broken that we should panic.
fn kpageflttrap(frame: &mut Trapframe, cr2: u64) -> Result<(), Refused> {
    let pgex = frame.tf_err as u64;
    let access = pgex2access(pgex);
    if curcpu().curproc().is_null() {
        return Err(Refused::NoThread);
    }

    // The debugger's call is the only recovery the C has none for: to it, none is armed.
    let copy = armed_copy();
    if let Some(onfault) = copy
        && !is_copy_fault(onfault)
    {
        return Err(Refused::Nofault(onfault));
    }

    if copy.is_none() && cr2 <= VM_MAXUSER_ADDRESS as u64 {
        // This will only trigger if SMEP is enabled
        if pgex & PGEX_I != 0 {
            return Err(Refused::User { exe: true });
        }
        // This will only trigger if SMAP is enabled
        if pgex & PGEX_P != 0 {
            return Err(Refused::User { exe: false });
        }
    }

    // It is only a kernel address space fault iff:
    //	1. when running in ring 0 and
    //	2. pcb_onfault not set or
    //	3. pcb_onfault set but supervisor space fault
    // The last can occur during an exec() copyin where the argument space is lazy-allocated.
    let va = trunc_page(cr2 as usize);
    let kernel_map = va >= VM_MIN_KERNEL_ADDRESS;
    let source = if kernel_map {
        FaultSource::Kernel
    } else {
        FaultSource::KernelUser
    };
    let served = match crate::cpu::trap::handler() {
        Some(h) => unarmed(|| h.page_fault(source, va, access)),
        None => Err(Errno::EFAULT),
    };
    let Err(error) = served else {
        return Ok(());
    };

    let refused = Refused::Fault {
        kernel_map,
        access,
        error,
    };
    match onfault_target(frame, &faulted(frame, cr2, refused.cause()), false) {
        Some(at) => {
            at.resume(frame);
            Ok(())
        }
        None => Err(refused),
    }
}

/// The trap of `frame`, a `cause`, as the debugger's call hands it back.
fn faulted(frame: &Trapframe, cr2: u64, cause: FaultCause) -> Faulted {
    Faulted {
        cause,
        trapno: frame.tf_trapno as u64,
        err: frame.tf_err as u64,
        cr2,
        rip: frame.tf_rip as u64,
    }
}

/// Where a fault resumes.
enum Resume {
    /// A copy's own end, on the stack as the fault left it.
    Copy(usize),
    /// The end of the debugger's call whose checkpoint is here.
    DbCall(usize),
}

impl Resume {
    fn resume(self, frame: &mut Trapframe) {
        match self {
            Self::Copy(at) => frame.tf_rip = at as i64,
            Self::DbCall(link) => {
                frame.tf_rip = db_fault_target() as i64;
                frame.tf_rsp = link as i64;
            }
        }
    }
}

/// The place where the running thread's copy resumes, `None` when a fault now is no copy's
/// ([`copy_recovery`]).
fn armed_copy() -> Option<usize> {
    let onfault = with_curpcb(|pcb| pcb.map_or(0, |pcb| pcb.pcb_onfault.get()));
    copy_recovery(curcpu().idepth(), onfault, db_fault_target())
}

/// What `pcb_onfault` says of a fault whose trap frame is `frame`: where the running thread
/// resumes, `None` when it may not. A copy's place is good for a page fault alone (not `db_only`),
/// when the fault is a copy's ([`armed_copy`]). The debugger's call's is good at the depth the call
/// started at, for any trap, its checkpoint checked first ([`db_call_recovery`]): a null or foreign
/// link is `panic(9)`, and `fault` is recorded in the pcb for the call to hand back.
fn onfault_target(frame: &Trapframe, fault: &Faulted, db_only: bool) -> Option<Resume> {
    if let Some(at) = armed_copy() {
        return (!db_only).then_some(Resume::Copy(at));
    }
    let idepth = curcpu().idepth();
    with_curpcb(|pcb| {
        let pcb = pcb?;
        if pcb.pcb_onfault.get() != db_fault_target() {
            return None;
        }
        let link = pcb.db_link.get();
        let at = ptr::from_ref(frame).addr();
        match db_call_recovery(idepth, pcb.db_idepth.get(), link, at, STACK_MAX) {
            DbRecovery::Resume => {
                pcb.db_fault.set(db_fault_words(fault));
                Some(Resume::DbCall(link))
            }
            DbRecovery::NotHere => None,
            DbRecovery::BadLink => hal_panic(format_args!(
                "ddb call: fault target armed with no checkpoint above the fault \
                 (link {link:#x}, frame {at:#x})"
            )),
        }
    })
}

/// `x86_nmi`: machine/parity/power fail/"kitchen sink" faults: the two ports that say why, in
/// the log. The C answers that the machine may go on.
fn x86_nmi() {
    let (p61, p70) = (inb(0x61), inb(0x70));
    crate::prf::log(
        LOG_CRIT,
        format_args!("NMI port 61 {p61:x}, port 70 {p70:x}\n"),
    );
}

/// The line that an NMI gets, among those of the other processors' NMIs one at a time: a button gives one
/// to all of them at once. What is written ([`Printf::fault`](crate::prf::Printf::fault)) takes no lock,
/// whose holder may be what the NMI interrupted, and an NMI does not come in on top of another, so the
/// processor that writes gets to the end of its line. The wait is bounded all the same: a line among
/// another's letters is better than none. The turns are these lines' own: the first processor in the
/// debugger writes its prompt while the others may still say theirs.
fn say_nmi() {
    let mine = (0..NMI_LINE_TURNS).any(|_| {
        let free = !NMI_LINE.load(Ordering::Relaxed) && !NMI_LINE.swap(true, Ordering::Acquire);
        if !free {
            core::hint::spin_loop();
        }
        free
    });
    crate::prf::fault(format_args!("NMI ... going to debugger"));
    if mine {
        NMI_LINE.store(false, Ordering::Release);
    }
}

/// `kerntrap`'s body: handler for exceptions, faults, and traps from supervisor mode, and for what
/// came by a special stack from a program.
fn trap(frame: &mut Trapframe, cr2: u64) {
    // verify_smap(): with SMAP (N10.7).
    UVMEXP.traps.fetch_add(1, Ordering::Relaxed);

    let kind = frame.tf_trapno as i32;
    let exception = FaultCause::Exception(KernelException(kind as u32));
    let refused = match kind {
        // allow page faults in kernel mode
        T_PAGEFLT => match kpageflttrap(frame, cr2) {
            Ok(()) => return,
            Err(refused) => Some(refused),
        },
        T_NMI => {
            // NMI can be hooked up to a pushbutton for debugging
            say_nmi();
            if !debugger(kind, frame) {
                x86_nmi();
            }
            return;
        }
        // rdmsr_safe(), of a register that this processor has not; xrstor_user(), of a state that it
        // refuses
        T_PROTFLT
            if let Some(at) = rdmsr_recovery(frame.tf_rip as usize)
                .or_else(|| xrstor_recovery(frame.tf_rip as usize)) =>
        {
            frame.tf_rip = at as i64;
            return;
        }
        // The debugger's own: its breakpoint, its step.
        T_BPTFLT | T_TRCTRAP if debugger(kind, frame) => return,
        _ => None,
    };

    // we_re_toast:
    let cause = refused.as_ref().map_or(exception, Refused::cause);
    if let Some(at) = onfault_target(frame, &faulted(frame, cr2, cause), true) {
        at.resume(frame);
        return;
    }
    if let Some(refused) = refused {
        refused.say(cr2);
    }
    if curcpu().panic_depth() < DEPTH_MAX
        && in_debugger(|| crate::cpu::trap::debugger_fault(kind, frame))
    {
        return;
    }
    trap_print(frame, kind, cr2);
    hal_panic(format_args!(
        "trap type {kind}, code={:x}, pc={:x}",
        frame.tf_err, frame.tf_rip
    ));
}

/// `db_ktrap(kind, code, frame)`, with no recovery armed; `false` without a debugger.
///
/// It stops the other processors, by the register that the interrupted code may have half written: a
/// non-maskable interrupt comes there too.
fn debugger(kind: i32, frame: &mut Trapframe) -> bool {
    in_debugger(|| crate::cpu::trap::debugger_ktrap(kind, frame))
}

/// Whether the debugger, entered by `f`, says that the kernel goes on: the one way there, which gives
/// the interrupted code its recovery and its command back.
fn in_debugger(f: impl FnOnce() -> Option<bool>) -> bool {
    let target = crate::cpu::ipi::target();
    let served = unarmed(f);
    crate::cpu::ipi::restore_target(target);
    served == Some(true)
}

/// `trap_print`: the fatal trap's description, before the panic. Each line whole, by the way of
/// `fault()`, which takes no lock: the trap may be `printf(9)`'s own.
pub(super) fn trap_print(frame: &Trapframe, kind: i32, cr2: u64) {
    let regs = Sysregs::read();
    let mode = if usermode(frame.tf_cs as u64) {
        "user"
    } else {
        "supervisor"
    };
    crate::prf::fault(format_args!(
        "{} in {mode} mode",
        KernelException(kind as u32)
    ));
    crate::prf::fault(format_args!(
        "trap type {kind} code {:x} rip {:x} cs {:x} rflags {:x} cr2 {cr2:x} cpl {:x} rsp {:x}",
        frame.tf_err,
        frame.tf_rip,
        frame.tf_cs,
        frame.tf_rflags,
        curcpu().cpl(),
        frame.tf_rsp
    ));
    crate::prf::fault(format_args!(
        "gsbase {:#x}  kgsbase {:#x}",
        regs.gsbase, regs.kgsbase
    ));
    if kind == T_TRCTRAP {
        crate::prf::fault(format_args!("dr6 {:x} dr7 {:x}", regs.dr6, regs.dr7));
    }
}

/// `kerntrap(frame)`: a trap of the kernel's code, from `vector.S`'s `alltraps_kern`, which the
/// CPU entered with interrupts masked. `%cr2` is `cr2`. Whether the return is without `iretq`: the
/// code it goes back to is on the NMI's stack, so the CPU must go on keeping the next NMI out;
/// not while that code is stepped, since `iretq` alone gives back the step's flag.
pub(super) extern "C" fn kerntrap(frame: &mut Trapframe, cr2: u64) -> u32 {
    #[cfg(feature = "diagnostic")]
    let level = curcpu().cpl();
    if frame.tf_rflags as u64 & PSL_I != 0 {
        intr_enable();
    }
    trap(frame, cr2);
    #[cfg(feature = "diagnostic")]
    spl_kept(level);
    let _ = intr_disable();
    u32::from(on_nmi_stack(frame.tf_rsp as u64) && frame.tf_rflags as u64 & PSL_T == 0)
}

/// `spl_lowered`: a trap ends at the priority level it began at.
#[cfg(feature = "diagnostic")]
fn spl_kept(level: i32) {
    let me = curcpu();
    if me.cpl() == level {
        return;
    }
    crate::prf::printf(format_args!(
        "WARNING: SPL NOT LOWERED ON TRAP EXIT {:x} {level:x}\n",
        me.cpl()
    ));
    if crate::cpu::trap::have_debugger() {
        breakpoint();
    }
    me.set_cpl(level);
}

/// An interrupt of the kernel's code, from `vector.S`'s `intr_common`, masked, and masked it
/// returns. Which vector it came by is what its entry pushed, in the word where the level it
/// interrupted (`if_ppl`) then goes.
pub(super) extern "C" fn kernintr(frame: &mut Intrframe) {
    intr(frame);
    let _ = intr_disable();
}

/// An interrupt whose frame is `frame`, of the kernel's code or of a program's.
pub(super) fn intr(frame: &mut Intrframe) {
    let vector = stub_vector(frame.if_ppl);
    frame.if_ppl = i64::from(curcpu().cpl());
    // `INTRSTUB` counts, the local APIC's own stubs do not.
    if i32::from(vector) != LAPIC_TIMER_VECTOR && i32::from(vector) < LAPIC_IPI_VECTOR {
        UVMEXP.intrs.fetch_add(1, Ordering::Relaxed);
    }
    crate::cpu::intr::dispatch_irq(frame, vector);
}

/// `kerntrap(frame)` on a special stack, from `vector.S`'s `alltraps_special`, and for a program from
/// `usertrap.rs`'s [`SpecialTrap`](super::usertrap::SpecialTrap): the interrupted
/// code may be anything, so nothing of it is relied on, and the interrupts stay masked, since the
/// `iretq` of one would let the next NMI in. What the thread has armed is not this trap's.
pub(super) extern "C" fn special_trap(frame: &mut Trapframe, cr2: u64) {
    unarmed(|| trap(frame, cr2));
}

/// `setregs`: every register of the running thread as a new program finds it. The seed and `btcfi`
/// are other machines' (the module's deviations).
pub(crate) fn set_exec_regs(_pm: &Pmap, sp: usize, entry: usize, _btcfi: bool, _seed: &ExecSeed) {
    set_exec_state();
    let Some(frame) = UserFrame::current() else {
        hal_panic(format_args!("setregs: the running thread has no frame"));
    };
    frame.with(|tf| {
        *tf = Trapframe {
            tf_rip: entry as i64,
            tf_cs: GSEL_UCODE.into(),
            tf_rflags: PSL_USERSET.cast_signed(),
            tf_rsp: sp as i64,
            tf_ss: GSEL_UDATA.into(),
            ..Trapframe::default()
        };
    });
}

/// `amd64_iopl`'s end: `PSL_IOPL` set or cleared in the running thread's flags, no other bit of them
/// touched. The kernel's `sysarch` asks who may (`kernel::base::amd64::sysarch`).
pub fn set_iopl(up: bool) {
    let Some(frame) = UserFrame::current() else {
        hal_panic(format_args!("sysarch: the running thread has no frame"));
    };
    frame.with(|tf| {
        if up {
            tf.tf_rflags |= PSL_IOPL.cast_signed();
        } else {
            tf.tf_rflags &= !PSL_IOPL.cast_signed();
        }
    });
}

/// What the trampoline returns, in `%rax` and `%rdx`.
#[repr(C)]
struct DbCallResult {
    /// The function's value (0 when it faulted).
    value: u64,
    /// 1 when the call faulted.
    faulted: u64,
}

/// A [`Faulted`] as the pcb keeps it (`Pcb::db_fault`): the cause, then `tf_trapno`, `tf_err`,
/// `%cr2` and `tf_rip`; cause 0 is none.
type DbFaultWords = [u64; 5];

/// `f` as the pcb keeps it.
fn db_fault_words(f: &Faulted) -> DbFaultWords {
    let cause = match f.cause {
        FaultCause::UserAddress { exe: false } => DBF_USER_ACCESS,
        FaultCause::UserAddress { exe: true } => DBF_USER_EXECUTE,
        FaultCause::Abort => DBF_ABORT,
        FaultCause::Exception(_) => DBF_EXCEPTION,
    };
    [cause, f.trapno, f.err, f.cr2, f.rip]
}

/// The fault the pcb keeps, `None` for none.
fn db_fault_of([cause, trapno, err, cr2, rip]: DbFaultWords) -> Option<Faulted> {
    let cause = match cause {
        DBF_NONE => return None,
        DBF_USER_ACCESS => FaultCause::UserAddress { exe: false },
        DBF_USER_EXECUTE => FaultCause::UserAddress { exe: true },
        DBF_EXCEPTION => FaultCause::Exception(KernelException(trapno as u32)),
        _ => FaultCause::Abort,
    };
    Some(Faulted {
        cause,
        trapno,
        err,
        cr2,
        rip,
    })
}

/// The address `hal_db_call` arms `pcb_onfault` with, its fault target (also what a fork must
/// not hand its child, `Pcb::copy_from`).
pub(crate) fn db_fault_target() -> usize {
    hal_db_fault as *const () as usize
}

// hal_db_call(fn, args, pcb): a checkpoint of the callee-saved registers and the stack pointer in
// its own frame, then, with a pcb (not null), that frame linked into the pcb's `db_link` (the
// previous link kept in the frame, so calls nest, and the pcb beside it), its fault target stored
// in `pcb_onfault`, and `fn(args[0], .., args[9])` called, six arguments in registers and four on
// the stack. The common way out disarms `pcb_onfault` and only then puts the previous link back,
// in the pcb the frame names, and returns { value, 0 }. The trap's recovery (`onfault_target`,
// which checked the link) resumes at the fault target `hal_db_fault` with the stack pointer at
// that frame, and it leaves by the same way with { 0, 1 }.
global_asm!(
    ".text",
    ".balign 16",
    ".globl hal_db_call",
    ".type hal_db_call, @function",
    "hal_db_call:",
    "    push rbp",
    "    mov rbp, rsp",
    "    push rbx",
    "    push r12",
    "    push r13",
    "    push r14",
    "    push r15",
    "    push rdx",                 // the pad: 16-byte aligned from here on
    "    push rdx",                 // [rsp + 8]: the pcb
    "    push 0",                   // [rsp]: the previous link
    "    test rdx, rdx",
    "    je 1f",
    "    mov rax, [rdx + {db_link}]",
    "    mov [rsp], rax",
    "    mov [rdx + {db_link}], rsp",
    "    lea rax, [rip + hal_db_fault]",
    "    mov [rdx + {pcb_onfault}], rax",
    "1:",
    "    mov r11, rdi",
    "    mov r10, rsi",
    "    push [r10 + 72]",
    "    push [r10 + 64]",
    "    push [r10 + 56]",
    "    push [r10 + 48]",
    "    mov rdi, [r10]",
    "    mov rsi, [r10 + 8]",
    "    mov rdx, [r10 + 16]",
    "    mov rcx, [r10 + 24]",
    "    mov r8, [r10 + 32]",
    "    mov r9, [r10 + 40]",
    "    xor eax, eax",
    "    call r11",
    "    add rsp, 32",
    "    xor edx, edx",
    "    jmp 2f",
    ".size hal_db_call, . - hal_db_call",
    ".globl hal_db_fault",
    ".type hal_db_fault, @function",
    "hal_db_fault:",
    "    cld",
    "    xor eax, eax",
    "    mov edx, 1",
    "2:",
    "    mov r11, [rsp + 8]",
    "    test r11, r11",
    "    je 3f",
    "    mov qword ptr [r11 + {pcb_onfault}], 0",
    "    mov r10, [rsp]",
    "    mov [r11 + {db_link}], r10",
    "3:",
    "    add rsp, 24",
    "    pop r15",
    "    pop r14",
    "    pop r13",
    "    pop r12",
    "    pop rbx",
    "    pop rbp",
    "    ret",
    "    lfence",
    ".size hal_db_fault, . - hal_db_fault",
    // hal_db_peek(addr, size): the `size` bytes at `addr` (1, 2, 4, and 8 for any other), one load;
    // hal_db_poke(addr, size, value): the low `size` bytes of `value` at `addr`, one store. ddb's
    // accesses, called only through hal_db_call, so a fault in one is recovered there.
    ".balign 16",
    ".globl hal_db_peek",
    ".type hal_db_peek, @function",
    "hal_db_peek:",
    "    cmp rsi, 1",
    "    je 1f",
    "    cmp rsi, 2",
    "    je 2f",
    "    cmp rsi, 4",
    "    je 4f",
    "    mov rax, [rdi]",
    "    ret",
    "1:  movzx eax, byte ptr [rdi]",
    "    ret",
    "2:  movzx eax, word ptr [rdi]",
    "    ret",
    "4:  mov eax, [rdi]",
    "    ret",
    "    lfence",
    ".size hal_db_peek, . - hal_db_peek",
    ".balign 16",
    ".globl hal_db_poke",
    ".type hal_db_poke, @function",
    "hal_db_poke:",
    "    cmp rsi, 1",
    "    je 1f",
    "    cmp rsi, 2",
    "    je 2f",
    "    cmp rsi, 4",
    "    je 4f",
    "    mov [rdi], rdx",
    "    ret",
    "1:  mov [rdi], dl",
    "    ret",
    "2:  mov [rdi], dx",
    "    ret",
    "4:  mov [rdi], edx",
    "    ret",
    "    lfence",
    ".size hal_db_poke, . - hal_db_poke",
    db_link = const offset_of!(Pcb, db_link),
    pcb_onfault = const offset_of!(Pcb, pcb_onfault),
);

// SAFETY: the items name this file's routine above by its symbols. `hal_db_call` keeps the
// System V prototype written here: three arguments in `%rdi`, `%rsi` and `%rdx`, the two-word
// result in `%rax` and `%rdx`. On both of its ways out (the function's return, and the fault
// target reached through the trap's recovery) it hands back `%rbx`, `%rbp`, `%r12` to `%r15` and
// the stack pointer as it found them, all from the frame it pushed on entry, and the direction
// flag clear: a function returns with it clear, and the fault target clears it. The trap reaches
// the target only with the stack pointer at that frame, which it found linked in the running
// thread's pcb above the fault, at the call's depth. The kernel is softfloat and keeps nothing in
// the vector registers. The caller-saved registers are dead across the call, as an `extern "C"`
// call says. The call site states what its arguments must be. The other three are declared for
// their addresses only and never called from Rust.
unsafe extern "C" {
    /// The trampoline above: `fn_va(args[0], .., args[9])` with the checkpoint taken.
    fn hal_db_call(fn_va: u64, args: *const u64, pcb: *const ()) -> DbCallResult;
    /// The trampoline's fault target; its address only.
    fn hal_db_fault();
    /// ddb's read; its address only, called by the trampoline.
    fn hal_db_peek();
    /// ddb's write; its address only, called by the trampoline.
    fn hal_db_poke();
}

/// ddb's `call` (`hal::cpu::trap::DbCallToken::call`) and its accesses ([`db_load`], [`db_store`],
/// [`peek_recoverable`]): the
/// function at `fn_va` called with `args` (ten `long`s, as the C's `db_fncall`), its value
/// returned; a fault in it that the trap recovers into the trampoline's target
/// ([`onfault_target`], at the depth the call started at) ends the call with [`Faulted`] instead
/// of a panic. The running thread's previous `pcb_onfault` and call depth are put back on both
/// ways. Its callers are the only ones: `fn_va` is the operator's address or one of this file's
/// two functions.
pub(crate) fn call_recoverable(fn_va: usize, args: &[u64; 10]) -> Result<u64, Faulted> {
    let idepth = curcpu().idepth();
    with_curpcb(|pcb| {
        let previous = pcb.map(|pcb| {
            (
                pcb.pcb_onfault.get(),
                pcb.db_idepth.replace(idepth),
                pcb.db_fault.replace([0; 5]),
            )
        });
        let at = pcb.map_or(ptr::null(), |pcb| ptr::from_ref(pcb).cast::<()>());
        // SAFETY: `fn_va` is one of three (this function's callers, all reached only through
        // the `DbCallToken`, whose one holder is ddb). Either the address the debugger's operator
        // typed (`db_fncall`, ddb's `call`): the C calls it as a function of ten `long`s, and
        // whether it names one, and what that function does, is the operator's (the token's
        // contract, `sys/hal/mem/trust.rs`). Or `hal_db_peek`, hal's own function of the
        // address ddb reads, which the contract leaves to ddb, and a size; the load reads the
        // bytes into a register, never as a Rust object, and a page that is not mapped is a fault
        // recovered below. Or `hal_db_poke`, the same with a value that it stores: the operator's
        // address again (`write`), whose memory is as much the operator's as what a called
        // function writes. `args` is ten words, borrowed for the call, which the trampoline only
        // reads. `at` is null or the running thread's pcb, alive for the call (`with_curpcb`; the
        // thread does not end inside a debugger's command), whose two members the trampoline
        // writes are cells. The trampoline links its checkpoint before it arms the target, and
        // the trap checks the link before it resumes there (at this call's depth, a frame above
        // the fault on the same stack; anything else is `panic(9)`). A call made from a debugger
        // nested in another call links its frame above the outer one's and puts the outer link
        // back when it ends, on both ways. What a fault abandons is the frames the called
        // function pushed below the trampoline's (the operator's choice, as the C's `longjmp`
        // abandons them; their locks and levels stay as the fault left them, and their
        // destructors never run); no frame of the debugger is among them, since the debugger
        // never runs with a recovery armed ([`unarmed`]); hal's two functions push none.
        let r = unsafe { hal_db_call(fn_va as u64, args.as_ptr(), at) };
        let recorded = pcb
            .zip(previous)
            .and_then(|(pcb, (onfault, depth, fault))| {
                pcb.pcb_onfault.set(onfault);
                pcb.db_idepth.set(depth);
                db_fault_of(pcb.db_fault.replace(fault))
            });
        if r.faulted != 0 {
            return Err(recorded.unwrap_or(Faulted {
                cause: FaultCause::Abort,
                trapno: 0,
                err: 0,
                cr2: 0,
                rip: 0,
            }));
        }
        Ok(r.value)
    })
}

/// ddb's read of the word at `addr` (`hal::cpu::trap::DbCallToken::peek`): `hal_db_peek` run
/// through [`call_recoverable`], so a fault in the load comes back as [`Faulted`], as the C's
/// `db_read_bytes` fault comes back through `db_recover`.
pub(crate) fn peek_recoverable(addr: usize) -> Result<u64, Faulted> {
    access(hal_db_peek, addr, size_of::<u64>(), 0)
}

/// ddb's read (`db_read_bytes`): the `size` bytes at `addr` by one load, of 8 bytes when `size` is
/// none of 1, 2 and 4. The address is one that ddb reads, by the token's contract, and a fault
/// comes back.
pub fn db_load(_token: &DbCallToken, addr: usize, size: usize) -> Result<u64, Faulted> {
    access(hal_db_peek, addr, size, 0)
}

/// ddb's write (`db_write_bytes`): the low `size` bytes of `value` at `addr` by one store, as
/// [`db_load`] reads them. The address is one that the operator typed after `write`, by the token's
/// contract. The kernel's text faults: it is `pmap::write_text`'s.
pub fn db_store(_token: &DbCallToken, addr: usize, size: usize, value: u64) -> Result<(), Faulted> {
    access(hal_db_poke, addr, size, value).map(|_| ())
}

/// `f`, one of `hal_db_peek` and `hal_db_poke`, of `addr`, `size` and `value`, run through
/// [`call_recoverable`].
fn access(f: unsafe extern "C" fn(), addr: usize, size: usize, value: u64) -> Result<u64, Faulted> {
    let args = [addr as u64, size as u64, value, 0, 0, 0, 0, 0, 0, 0];
    call_recoverable(f as *const () as usize, &args)
}

/// The end of a debugger's step: nothing on amd64. The trap flag that `db_set_single_step` sets
/// in the frame is the whole of it (`<machine/db_machdep.h>`, db_machdep.h:62), and there is no
/// register beside it, as arm64's `MDSCR_EL1` is.
pub(crate) fn single_step(_frame: &mut Trapframe) {}

/// `breakpoint()`: `int3`.
#[inline(always)]
pub(crate) fn breakpoint() {
    // SAFETY: the instruction raises a trap that `vector.S` takes on this stack, below the
    // caller's frame (the kernel is built without a red zone), and that saves and restores every
    // register. With a debugger registered it runs, and the trap resumes after the instruction,
    // with memory and registers as the debugger leaves them: what the operator changes at the
    // prompt is the operator's, as with any breakpoint. With none the trap ends in `panic(9)`.
    // Any code may do that, so any safe code may call this. Not `nomem`: the debugger reads the
    // kernel's memory, so the writes made before it are in place.
    unsafe { asm!("int3", options(nostack, preserves_flags)) };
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

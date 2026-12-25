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
 * Copyright (c) 2014 Andrew Turner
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
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/*
 * Copyright (c) 2015 Dale Rahn <drahn@dalerahn.com>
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
 * Copyright (c) 2011 Dale Rahn <drahn@openbsd.org>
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
//! arm64's exception handlers for kernel mode: `trap.c` (the synchronous exceptions and the
//! SErrors of EL1) and `intr.c`'s IRQ and FIQ entries, called by the assembly of
//! `exception.rs` with the trap frame it built; and what a trap from user mode (`entry`'s,
//! decision 56) shares with them: the user frame ([`UserFrame`], behind `usertrap.rs`'s
//! `Arrival`), the syndrome's read, the interrupt dispatch, the SError report, the
//! identification registers' emulation and the register dump.
//!
//! Upstream: sys/arch/arm64/arm64/trap.c @ 3ce1f3f79392
//! Upstream: sys/arch/arm64/arm64/ast.c @ 3ce1f3f79392
//! Upstream: sys/arch/arm64/arm64/intr.c @ 3ce1f3f79392
//! LZ: sys/arch/arm64/arm64/trap.rs@3c62ede68802
//! LZ: sys/arch/arm64/arm64/ast.rs@3c62ede68802
//! LZ: sys/arch/arm64/arm64/intr.rs@3c62ede68802
//!
//! The machine's decode is here: the syndrome and the fault address, which map a fault
//! belongs to (the top bit of the address, an unprivileged load or store, `pcb_onfault`), the
//! `pcb_onfault` recovery and its `ci_idepth == 0` rule, the instruction emulation of the ID
//! registers, the frame's fix-ups. A kernel-mode fault is asked of the registered
//! `hal::cpu::trap::KernelFault` (the kernel's); a trap from user mode is classified by
//! `entry`, which calls the kernel's `kernel::trap` itself, downward; the branch predictor
//! flush is the kernel's `cpu(4)`'s (its trap code calls it), Apple's SError report this
//! module's own test of the implementer (N7.2c c2: `ci_serror`); the kernel debugger is `hal::cpu::trap::Debugger`; the interrupt controller's dispatch is
//! `hal::cpu::intr::IntrHardware`'s.
//!
//! **The frame premise.** Every `extern "C"` handler here is reached only from the assembly
//! of `exception.S` (`sym` operands, no symbol another object could call), with `x0` the trap
//! frame it just saved on this CPU's kernel stack: a valid, aligned `struct trapframe` the
//! assembly reads again only after the handler returns. The frame of an entry from user mode
//! is saved by the EL0 handlers of `exception.S` and passed, as an `Arrival` (`usertrap.rs`),
//! a token only that assembly makes, to the one function it calls (`entry`'s
//! `entry_user_trap`, decision 58):
//! it is the thread's user context, which `pcb_tf` names (an entry from user mode starts on
//! an empty kernel stack, so its frame is always at the same place) and which the code a
//! trap calls out to reads and writes (`sendsig`, `sigreturn`, `PROC_PC`, `exec`'s
//! `setregs`): `hal` holds it as a [`UserFrame`], borrowed one closure at a time, never
//! across such a call; an interrupt's dispatch runs inside its borrow, so a handler that
//! reached the frame again would be `panic(9)`, never a second `&mut`. What the proof takes
//! from `entry` is the function's signature, which `entry` pins to `usertrap::UserTrapFn`
//! (decision 58). The kernel-mode handlers take `&mut Trapframe`: their frame
//! lies below the user frame on the kernel stack, and nothing names it but the handler.
//!
//! ## Deviations
//! - The `we_re_toast` path prints the syndrome and enters the debugger as the `DDB` build
//!   does, then panics with the same message as the non-`DDB` build: ddb-lite has no command
//!   loop to stay in, and returning would re-execute the faulting instruction (LZ's).
//! - `kdata_abort`'s unprivileged access with no thread running uses the kernel map where the
//!   C dereferences `p` (the trap handler's choice, `hal::cpu::trap::FaultSource::KernelUser`).
//! - U28 (the user, 2026-11-28, option B): ddb's `call` runs its function through
//!   [`call_recoverable`] (`hal::cpu::trap::DbCallToken::call`), a checkpoint linked into
//!   the running thread's pcb (`db_link`) and that thread's `pcb_onfault`, so a fault in
//!   the called function comes back to the command loop. The C recovers the same faults
//!   through ddb's `db_recover` (`db_ktrap` from `kdata_abort`'s `DDB` branch and from
//!   `we_re_toast`), at any interrupt depth; here the trap honours the call's target at the
//!   depth the call started at (`db_idepth`), so a session entered from an interrupt
//!   (a CPU stopped by `ARM_IPI_DDB`, then given ddb) recovers too, and an interrupt taken
//!   during the call that faults still panics. Both of `do_el1h_sync`'s ways honour it: an
//!   abort (`kdata_abort`) and a kernel exception (`we_re_toast`: a misaligned pc, an FP or
//!   branch-target trap). A copy routine's `pcb_onfault` keeps the C's rule (`ci_idepth ==
//!   0`, aborts only). The C prints its lines (`fault()`'s, `kdata_abort`'s `attempt` line)
//!   and claims `panicstr` before its debugger recovers; here nothing is printed or claimed
//!   on a recovered fault: the fault goes back as data ([`Faulted`]) and ddb prints the C's
//!   lines with `db_printf`; `panicstr` stays unclaimed (recorded). A fault at a kernel
//!   address, or by an unprivileged access, which the C does not recover (it panics), is
//!   recovered too (recorded). The debugger runs with no recovery armed: `do_el1h_sync`
//!   takes the running thread's `pcb_onfault` away around the debugger's trap entry (a
//!   breakpoint, a watchpoint, a step) and gives it back after, so a ddb level entered from a
//!   called function never resumes at that call's fault target.
//!
//! ## Redesign
//! - N4.8b: from `bsd` into `hal`. LZ called `uvm_fault`, `trapsignal`, `userret`, ... by
//!   name and read `ci_curproc`/`ci_curpcb` through raw pointers; here the machine-independent
//!   calls went through one registered trait of `hal::cpu::trap` (`KernelFault` since decision
//!   56's E2, the kernel-mode fault alone), the running thread's pcb
//!   through `hal::cpu::thread`'s `with_curpcb` (its premise E5), and the handlers are entered by
//!   `sym` (no `#[no_mangle]`). `fault()` is `crate::panic`'s (N9.11), `db_ktrap` the `Debugger` registration (absent:
//!   the C without `DDB`, `panic("No debugger in kernel")` for a kernel breakpoint).
//! - `ast.c`'s `ast()` and `intr.c`'s `arm_cpu_irq`/`arm_cpu_fiq` join the trap: the IRQ
//!   entry dispatches through `hal::cpu::intr::IntrHardware::dispatch_irq` (the controller's
//!   `arm_irq_dispatch`, which `bsd`'s GIC drivers register, N7).
//! - `cpu_id_aa64pfr0`, `pfr1`, `isar0`, `isar1`, `isar2` (`cpu.c`'s userland view of the ID
//!   registers, `emulate_msr`'s answers) were this module's statics until decision 56's E2:
//!   the values a program is told are the kernel's (`kernel::trap`), and `emulate_msr` is
//!   split: the decode of the trapped `mrs` and the answer's write are `usertrap.rs`'s
//!   (`SyncTrap::id_read`, `id_answer`, and `midr`), the list of the reads answered and the
//!   values the kernel's (decision 56's U7, amended by the user's lock of 2026-11-27: the
//!   list is not the ABI's).
//! - Decision 56 (E1): `ast()`'s machine-independent work (`refreshcreds`, `uvmexp.softs`,
//!   `mi_ast` with `ci_want_resched`, `userret`) is the kernel's `kernel::trap::ast`, asked
//!   in one call where it took three; the frame stays recorded here until the trap moves
//!   to `entry` (E2).
//! - Decision 56's U8 (E1): `exec`'s `setregs` wrote the running thread's frame through the
//!   raw `pcb_tf` (`bsd`'s arm64 `machdep.rs`, five writes outside any borrow, which the
//!   frame's uniqueness rested on as a fact of `bsd`'s call graph); its frame writes are
//!   [`set_exec_regs`], one borrow of the [`UserFrame`] (`hal::cpu::trap::set_exec_regs`), so
//!   every write of a user frame goes through [`UserFrame::with`]. N8.9b (U7b): it is the
//!   whole of `setregs`: the pmap's guard and the FP state's reset (`bsd` did both beside the
//!   call) are its first two steps, so the kernel's `exec` makes one safe call.
//! - Decision 56 (E2): the EL0 entries' handlers take an `Arrival` (`usertrap.rs`), the
//!   token of the frame the assembly saved, in place of the raw pointer, and reach the
//!   frame's mechanics (the prologue, the FPU traps, `svc_handler`'s half, the dispatch of an
//!   interrupt, the SError) only through it. Then the crate's step: the classification
//!   (`do_el0_sync`'s `switch`, `udata_abort`'s decode, `do_el0_error` and the EL0 IRQ and FIQ
//!   entries) is `entry`'s (`sys/entry/arch/arm64/trap.rs`), the kernel's half of
//!   `udata_abort` and the signals `kernel::trap`'s, and `ast()` (its `pcb_tf` store dropped,
//!   P5: the frame is always at one place) the kernel's loop's; `hal` keeps the frame, the
//!   mechanics and the kernel-mode handlers. `do_el0_sync`'s `KERNEL_UNLOCK` after `sigexit`,
//!   a deviation here, went with it (`kernel::trap::kill` never returns either).
//! - N9.11: the end of `db_ktrap` that arms the software step is [`single_step`], done where the
//!   debugger returns, so `MDSCR_EL1` and the frame that is resumed change in one place; `db_enter`'s
//!   `brk #0xf000` is [`breakpoint`] and `db_stack_dump`'s frame address [`frame_address`]:
//!   the three instructions ddb needs.
//! - N4.8d: `do_el0_sync` read the frame's `elr` or `sp` in the arm that used it, not once
//!   for every exception, and `udata_abort` handed `PROC_STACK(p)`, read from the frame it
//!   held, to the kernel's `MAP_STACK` check: a user fault borrows the frame once instead of
//!   twice, a system call not at all here (kept by `entry`'s `SyncTrap` calls).

use core::arch::{asm, global_asm};
use core::mem::offset_of;
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicBool, Ordering, compiler_fence};

use super::cpu::intr_enable;
use super::fpu;
use super::include::armreg::{
    EXCP_BRANCH_TGT, EXCP_BRK, EXCP_DATA_ABORT, EXCP_FP_SIMD, EXCP_FPAC, EXCP_INSN_ABORT,
    EXCP_SOFTSTP_EL1, EXCP_TRAP_FP, EXCP_WATCHPT_EL1, INSN_SIZE, ISS_BRK_COMMENT_MASK, PSR_DIT,
    PSR_M_EL0t, accesstype, esr_elx_exception,
};
use super::include::frame::Trapframe;
use super::include::param::USPACE;
use super::include::pcb::Pcb;
use super::switch::with_curpcb;
use crate::assert::hal_panic;
use crate::cpu::trap::{
    DbRecovery, ExecSeed, FaultCause, FaultSource, Faulted, KernelException, db_call_recovery,
};
use crate::cpu::{CORE_CURPCB, MAXCPUS, cpu_number, curcpu};
use crate::panic::fault;
use crate::vm::param::trunc_page;
use crate::vm::pmap::Pmap;
use crate::vm::uvmexp::UVMEXP;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::Register;

/// `READ_SPECIALREG(esr_el1)` and `READ_SPECIALREG(far_el1)`: the syndrome and the fault
/// address of the exception this CPU is handling.
#[inline]
pub(super) fn esr_far() -> (u64, u64) {
    let (esr, far): (u64, u64);
    // SAFETY: `mrs` of `ESR_EL1` and `FAR_EL1` reads two system registers of this CPU: no
    // memory, no stack, no flags; reading them changes nothing.
    unsafe {
        core::arch::asm!(
            "mrs {}, esr_el1",
            "mrs {}, far_el1",
            out(reg) esr,
            out(reg) far,
            options(nomem, nostack, preserves_flags)
        );
    };
    (esr, far)
}

/// Per CPU, whether a [`UserFrame`] is borrowed on it ([`UserFrame::with`]).
static USER_FRAME_BORROWED: [AtomicBool; MAXCPUS] = [const { AtomicBool::new(false) }; MAXCPUS];

/// The trap frame of the running thread's user context: the one `handle_el0_sync` or the
/// return to user mode (`do_ast`) saved at the top of its kernel stack, which `pcb_tf` names
/// from then on (`cpu_fork` points a new thread's at the frame it built in the same place).
///
/// The handler that got it and the code its calls out reach through `pcb_tf` (the signal
/// frame's `sendsig` and `sigreturn`, `PROC_PC`/`PROC_STACK`, `exec`'s `setregs`) all touch
/// it, so no reference to it is kept: each access borrows it for one
/// closure ([`Self::with`]) that calls nothing which reaches it again, and a second borrow on
/// the CPU while one is in progress is `panic(9)` rather than a second `&mut`.
#[derive(Clone, Copy)]
#[repr(transparent)]
pub(crate) struct UserFrame(NonNull<Trapframe>);

impl UserFrame {
    /// `p->p_addr->u_pcb.pcb_tf` of the running thread: `None` before the first thread or
    /// for a thread whose pcb names no frame.
    pub(crate) fn current() -> Option<Self> {
        with_curpcb(|pcb| pcb.and_then(|pcb| NonNull::new(pcb.pcb_tf.get()))).map(Self)
    }

    /// `p->p_addr->u_pcb.pcb_tf = frame`: this frame is the running thread's user context
    /// from here on.
    pub(super) fn make_current(self) {
        with_curpcb(|pcb| {
            if let Some(pcb) = pcb {
                pcb.pcb_tf.set(self.0.as_ptr());
            }
        });
    }

    /// `f` on the frame, borrowed for the call alone; `panic(9)` when this CPU borrows it
    /// already (a closure that reached it again).
    pub(crate) fn with<R>(self, f: impl FnOnce(&mut Trapframe) -> R) -> R {
        // The CPU's own flag, read and written by this CPU alone (the closure neither sleeps
        // nor switches, and an interrupt taken meanwhile runs on this CPU, which sees its own
        // stores in order): relaxed. The two compiler fences keep the closure's accesses to the
        // frame between the swap and the store: relaxed orders the flag for the hardware, not
        // the compiler's placement of plain accesses around it, and an interrupt on this CPU
        // must never see the flag clear while the frame is borrowed. They emit no instruction.
        let borrowed = &USER_FRAME_BORROWED[cpu_number()];
        if borrowed.swap(true, Ordering::Relaxed) {
            hal_panic(format_args!("trap: the user frame is borrowed twice"));
        }
        compiler_fence(Ordering::Acquire);
        // SAFETY: valid: the pointer is the frame `exception.S` saved for this EL0 entry (`x0`
        // of `handle_el0_sync`, `handle_el0_irq`, `handle_el0_fiq` and `handle_el0_error`, the
        // `Arrival` of the one call they make, `entry`'s `entry_user_trap` with the signature
        // `usertrap::UserTrapFn` its definer pins, a token only that assembly makes,
        // `usertrap.rs`: a whole, aligned `struct trapframe` it wrote at the top of the running
        // thread's kernel stack, alive until the handler returns and the assembly restores
        // from it), or the running thread's `pcb_tf`, which only ever names that same place:
        // `make_current` stores an EL0 entry's frame (an entry from user mode starts on an
        // empty kernel stack, so its frame is always at the top), `cpu_fork`
        // (`hal::cpu::thread::thread_setup`) the frame it built at the top of the child's u-area,
        // `bsd`'s `cpu_startup` `proc0`'s static one; the u-area is alive while its thread runs
        // (`hal::cpu::thread` E2, E4) and the kernel stack below never grows into the frame.
        // Unique: no reference to that storage is kept anywhere else: every EL0 entry (the
        // synchronous one, the IRQ and FIQ ones and the error) gives it to `hal` as an
        // `Arrival`, which `entry` cannot open, and every access in `hal` goes through this
        // function; the kernel's AST loop reaches it only through `hal`'s functions; the kernel-mode
        // handlers' `&mut Trapframe` are their own frames, below it on the stack; `exec`'s
        // `setregs` writes it through `set_exec_regs`, here (decision 56's U8: `bsd` wrote
        // through the raw pointer before); `bsd`'s arm64 `Machine::proc_pc` and `proc_stack`
        // still read another thread's `pcb_tf` raw (`sys/bsd/arch/arm64/mod.rs`), but only
        // amd64's files call them (N10), so on arm64 no such read happens; the ABI's handler (another crate's code) never gets this
        // function or a closure over the frame, only `syscall::UserRegs`, whose three
        // methods each borrow the frame here for a closure of `hal`'s own that indexes,
        // reads and writes the frame and calls nothing; the assembly reads it only after the
        // handler returned. The frame
        // belongs to the thread running on this CPU (`current` names this CPU's thread only);
        // another CPU reads a frame through `pcb_tf` in one place, `process_machdep.rs`'s
        // `parked_regs`, for a thread no CPU runs and under the lock every switch is made
        // under, so never this one while it runs here; and the flag above refused a second
        // borrow on this CPU. The reference ends with `f`.
        let r = f(unsafe { &mut *self.0.as_ptr() });
        compiler_fence(Ordering::Release);
        borrowed.store(false, Ordering::Relaxed);
        r
    }
}

/// `PROC_PC(p)` of the running thread (`hal::cpu::trap::proc_pc`): its user frame's `tf_elr`, 0
/// without one.
pub(crate) fn proc_pc() -> usize {
    UserFrame::current().map_or(0, |f| f.with(|tf| tf.tf_elr as usize))
}

/// `PROC_STACK(p)` of the running thread (`hal::cpu::trap::proc_stack`): its user frame's
/// `tf_sp`, 0 without one.
pub(crate) fn proc_stack() -> usize {
    UserFrame::current().map_or(0, |f| f.with(|tf| tf.tf_sp as usize))
}

/// `setregs` for the running thread, which is exec'ing (`hal::cpu::trap::set_exec_regs`):
/// `pm`, its new address space, guarded or not by branch target identification
/// (`pm_guarded`); its pointer authentication keys from `seed`, in `pm` and on this CPU
/// (`pmap_setpauthkeys`); its FP state reset; its user frame cleared whole, the stack pointer `sp`,
/// the link register and the pc the entry point `entry`, EL0 with data independent timing,
/// in one borrow. `panic(9)` for a thread with no frame (no exec runs before the first
/// thread).
pub(crate) fn set_exec_regs(pm: &Pmap, sp: usize, entry: usize, btcfi: bool, seed: &ExecSeed) {
    let Some(f) = UserFrame::current() else {
        hal_panic(format_args!("setregs: no trap frame"));
    };
    pm.set_guarded(btcfi);
    pm.set_exec_seed(seed);
    super::pmap::setpauthkeys_current(pm);
    fpu::reset_current();
    f.with(|tf| {
        *tf = Trapframe::default();
        tf.tf_sp = sp as Register;
        tf.tf_lr = entry as Register;
        // The pc a program starts at; the link register gets the same value, which no
        // program returns through (OpenBSD marks this choice as unsettled).
        tf.tf_elr = entry as Register;
        tf.tf_spsr = (PSR_M_EL0t | PSR_DIT) as Register;
    });
}

/// `PROC_PC(p)` and `PROC_STACK(p)` of the running thread in one borrow
/// (`hal::cpu::trap::proc_regs`, the system call prologue's), `(0, 0)` without a frame.
pub(crate) fn proc_regs() -> (usize, usize) {
    UserFrame::current().map_or((0, 0), |f| {
        f.with(|tf| (tf.tf_elr as usize, tf.tf_sp as usize))
    })
}

/// `curcpu()->ci_curpcb->pcb_onfault`: the running thread's fault recovery address, 0 for
/// none (or before the first thread).
#[inline]
fn pcb_onfault() -> usize {
    with_curpcb(|pcb| pcb.map_or(0, |pcb| pcb.pcb_onfault.get()))
}

/// `is_unpriv_ldst`: whether the instruction at `elr` (a kernel address) is an unprivileged
/// load or store (`ldtr`/`sttr` family), the only way the kernel may touch user addresses.
fn is_unpriv_ldst(elr: u64) -> bool {
    if (elr >> 63) == 1 {
        let insn_at = ptr::with_exposed_provenance::<u32>(elr as usize);
        // SAFETY: `elr` is the address of the instruction this CPU was executing at EL1 when
        // the abort was taken (the frame's `tf_elr`, an instruction abort's own address being
        // a user one, which the top-bit test above excludes): the kernel fetched it from there
        // an instant ago, so it lies in mapped kernel text (the image's text: nothing else
        // in the upper half executes at EL1, and it is never unmapped), which is readable at
        // EL1 and never written; an instruction address is 4-byte aligned. The read is
        // volatile: the word is not a Rust object.
        let insn = unsafe { ptr::read_volatile(insn_at) };
        return (insn & 0x3f20_0c00) == 0x3800_0800;
    }

    false
}

/// `kdata_abort`: a data or instruction abort taken at EL1.
fn kdata_abort(frame: &mut Trapframe, esr: u64, far: u64, exe: bool) {
    let access_type = accesstype(esr, exe);
    let va = trunc_page(far as usize);

    // The top bit tells us which range to use
    let unpriv = (far >> 63) == 0 && is_unpriv_ldst(frame.tf_elr as u64);
    let source = if (far >> 63) == 1 {
        FaultSource::Kernel
    } else if unpriv {
        // Only allow user-space access using unprivileged load/store instructions.
        FaultSource::KernelUser
    } else if pcb_onfault() != 0 {
        FaultSource::Kernel
    } else if crate::cpu::trap::have_debugger() {
        fault(format_args!(
            "attempt to {} user address 0x{:x} from EL1",
            if exe { "execute" } else { "access" },
            far
        ));
        let _ = crate::cpu::trap::debugger_fault(esr_elx_exception(esr) as i32, frame);
        FaultSource::Kernel
    } else {
        hal_panic(format_args!(
            "attempt to {} user address 0x{:x} from EL1",
            if exe { "execute" } else { "access" },
            far
        ));
    };

    // Handle referenced/modified emulation, then uvm_fault (and uvm_grow on a process's
    // map): the kernel's, on the map `source` names. Before the handler is registered no
    // fault is served.
    let error = match crate::cpu::trap::handler() {
        Some(h) => h.page_fault(source, va, access_type),
        None => Err(Errno::EFAULT),
    };

    if error.is_err() {
        // What the C would print before its debugger recovered the fault of a ddb `call`
        // (its `attempt` line for a privileged access to a user address, nothing otherwise).
        let cause = if (far >> 63) == 0 && !unpriv {
            FaultCause::UserAddress { exe }
        } else {
            FaultCause::Abort
        };
        let fault = Faulted {
            cause,
            esr,
            far,
            elr: frame.tf_elr as u64,
        };
        if let Some(onfault) = onfault_target(frame, &fault, false) {
            frame.tf_elr = onfault as Register;
            return;
        }
        hal_panic(format_args!(
            "uvm_fault failed: {:x} esr {:x} far {:x}",
            frame.tf_elr, esr, far
        ));
    }
}

/// `do_el1h_sync`: the synchronous exception handler for EL1, called from
/// `handle_el1h_sync` (`exception.S`) with the saved registers (the module's frame premise).
pub(crate) extern "C" fn do_el1h_sync(frame: &mut Trapframe) {
    // Read the ESR and FAR registers to get the exception details
    let (esr, far) = esr_far();

    intr_enable();
    UVMEXP.traps.fetch_add(1, Ordering::Relaxed);

    let exception = esr_elx_exception(esr);
    let toast = match exception {
        EXCP_FP_SIMD | EXCP_TRAP_FP | EXCP_BRANCH_TGT | EXCP_FPAC => {
            Some(kernel_exception(exception))
        }
        EXCP_INSN_ABORT => {
            kdata_abort(frame, esr, far, true);
            None
        }
        EXCP_DATA_ABORT => {
            kdata_abort(frame, esr, far, false);
            None
        }
        EXCP_BRK | EXCP_WATCHPT_EL1 | EXCP_SOFTSTP_EL1 => {
            // The debugger runs with no recovery armed (the module's deviations).
            let onfault = with_curpcb(|pcb| pcb.map_or(0, |pcb| pcb.pcb_onfault.replace(0)));
            let handled = crate::cpu::trap::debugger_ktrap(exception as i32, frame);
            with_curpcb(|pcb| {
                if let Some(pcb) = pcb {
                    pcb.pcb_onfault.set(onfault);
                }
            });
            if handled.is_none() {
                hal_panic(format_args!("No debugger in kernel"));
            }
            // Step over permanent breakpoints.
            if exception == EXCP_BRK && (esr & ISS_BRK_COMMENT_MASK) == 0xf000 {
                frame.tf_elr += INSN_SIZE as Register;
            }
            None
        }
        _ => Some(kernel_exception(exception)),
    };
    if let Some(kind) = toast {
        // A ddb `call`'s function hit it (S2 of U28's review): the call ends with the fault,
        // as the C's `db_recover` ends it from `we_re_toast`'s `db_ktrap`; ddb prints the
        // C's lines. A copy routine's `pcb_onfault` is not honoured here, as in the C.
        let faulted = Faulted {
            cause: FaultCause::Exception(kind),
            esr,
            far,
            elr: frame.tf_elr as u64,
        };
        if let Some(onfault) = onfault_target(frame, &faulted, true) {
            frame.tf_elr = onfault as Register;
            return;
        }
        fault(format_args!("{kind}"));
        // we_re_toast:
        crate::prf::printf(format_args!(
            "esr 0x{:08x} far 0x{:016x} elr 0x{:016x}",
            esr, far, frame.tf_elr
        ));
        let _ = crate::cpu::trap::debugger_fault(exception as i32, frame);
        hal_panic(format_args!(
            "esr 0x{:08x} far 0x{:016x} elr 0x{:016x}",
            esr, far, frame.tf_elr
        ));
    }
}

/// `CPU_IMPL_APPLE`: Apple's implementer code in `MIDR_EL1`.
pub(super) const CPU_IMPL_APPLE: u64 = 0x61;

/// `serror`: reports a system error interrupt taken at `elr` (the frame's) and calls the
/// CPU's handler, if any: `ci->ci_serror()`, which `cpu_identify` sets to `cpu_serror_apple`
/// on Apple's CPUs alone; here the running CPU's implementer, read from its `MIDR_EL1`,
/// decides it (`cpu.c:798-799`).
pub(super) fn serror(elr: Register) {
    let (esr, far) = esr_far();

    crate::prf::printf(format_args!("SError: {elr:x} esr {esr:x} far {far:0x}\n"));

    if (super::usertrap::midr() >> 24) & 0xff == CPU_IMPL_APPLE {
        cpu_serror_apple();
    }
}

/// `cpu_serror_apple`: Apple's L2 cache error registers.
fn cpu_serror_apple() {
    let (sts, adr, inf): (u64, u64, u64);
    // SAFETY: the running CPU is Apple's (its `MIDR_EL1` implementer, tested by the only
    // caller), whose implementation-defined L2 error registers `S3_3_C15_C8_0`, `C9_0` and
    // `C10_0` exist and are readable at EL1 (Apple's cores implement them, as `cpu.c` relies
    // on); the barriers complete the outstanding accesses first so the registers describe
    // them. Only reads: no memory, no stack, the flags alone.
    unsafe {
        asm!(
            "dsb sy",
            "isb",
            "mrs {s}, s3_3_c15_c8_0",
            "mrs {a}, s3_3_c15_c9_0",
            "mrs {i}, s3_3_c15_c10_0",
            s = out(reg) sts,
            a = out(reg) adr,
            i = out(reg) inf,
            options(nostack, preserves_flags),
        );
    }
    crate::prf::printf(format_args!("l2c_err_sts 0x{sts:x}\n"));
    crate::prf::printf(format_args!("l2c_err_adr 0x{adr:x}\n"));
    crate::prf::printf(format_args!("l2c_err_inf 0x{inf:x}\n"));
}

/// `do_el1h_error`: an SError taken at EL1, called from `handle_el1h_error` (`exception.S`).
pub(crate) extern "C" fn do_el1h_error(frame: &mut Trapframe) {
    serror(frame.tf_elr);
    hal_panic(format_args!("do_el1h_error"));
}

/// `dumpregs`: prints a trap frame.
pub fn dumpregs(frame: &Trapframe) {
    for i in (0..30).step_by(2) {
        crate::prf::printf(format_args!(
            "x{:02}: 0x{:016x} 0x{:016x}\n",
            i,
            frame.tf_x[i],
            frame.tf_x[i + 1]
        ));
    }
    crate::prf::printf(format_args!("sp: 0x{:016x}\n", frame.tf_sp));
    crate::prf::printf(format_args!("lr: 0x{:016x}\n", frame.tf_lr));
    crate::prf::printf(format_args!("pc: 0x{:016x}\n", frame.tf_elr));
    crate::prf::printf(format_args!("spsr: 0x{:016x}\n", frame.tf_spsr));
}

/// `arm_cpu_irq`: `ci_idepth` around the controller's dispatch (`arm_irq_dispatch`).
pub(super) fn irq(frame: &mut Trapframe) {
    let ci = curcpu();

    UVMEXP.intrs.fetch_add(1, Ordering::Relaxed);
    ci.idepth_add(1);
    crate::cpu::intr::dispatch_irq(frame);
    ci.idepth_add(-1);
}

/// `arm_cpu_fiq`: as [`irq`] (`arm_fiq_dispatch`).
pub(super) fn fiq(frame: &mut Trapframe) {
    let ci = curcpu();

    UVMEXP.intrs.fetch_add(1, Ordering::Relaxed);
    ci.idepth_add(1);
    crate::cpu::intr::dispatch_fiq(frame);
    ci.idepth_add(-1);
}

/// `arm_cpu_irq` from `handle_el1h_irq` (`exception.S`): an interrupt taken in kernel mode,
/// on its own frame.
pub(crate) extern "C" fn arm_cpu_irq(frame: &mut Trapframe) {
    irq(frame);
}

/// `arm_cpu_fiq` from `handle_el1h_fiq`.
pub(crate) extern "C" fn arm_cpu_fiq(frame: &mut Trapframe) {
    fiq(frame);
}

/// What the trampoline returns: the function's result, and whether its fault target cut it
/// short.
#[repr(C)]
struct DbCallResult {
    /// The function's `x0` (0 when it faulted).
    value: u64,
    /// 1 when the call faulted.
    faulted: u64,
}

/// A [`Faulted`] as the pcb keeps it (`Pcb::db_fault`): the cause, then `ESR_EL1`,
/// `FAR_EL1`, `ELR_EL1`; cause 0 is none.
type DbFaultWords = [u64; 4];

/// The cause codes of [`DbFaultWords`].
const DBF_NONE: u64 = 0;
/// `FaultCause::UserAddress { exe: false }`.
const DBF_USER_ACCESS: u64 = 1;
/// `FaultCause::UserAddress { exe: true }`.
const DBF_USER_EXECUTE: u64 = 2;
/// `FaultCause::Abort`.
const DBF_ABORT: u64 = 3;
/// `FaultCause::Exception`, its kind read again from the syndrome's class.
const DBF_EXCEPTION: u64 = 4;

/// The kernel exception of class `class` that `do_el1h_sync` gives up on.
fn kernel_exception(class: u32) -> KernelException {
    match class {
        EXCP_FP_SIMD | EXCP_TRAP_FP => KernelException::Fp,
        EXCP_BRANCH_TGT => KernelException::BranchTarget,
        EXCP_FPAC => KernelException::PointerAuth,
        _ => KernelException::Unknown(class),
    }
}

/// `f` as the pcb keeps it.
fn db_fault_words(f: &Faulted) -> DbFaultWords {
    let cause = match f.cause {
        FaultCause::UserAddress { exe: false } => DBF_USER_ACCESS,
        FaultCause::UserAddress { exe: true } => DBF_USER_EXECUTE,
        FaultCause::Abort => DBF_ABORT,
        FaultCause::Exception(_) => DBF_EXCEPTION,
    };
    [cause, f.esr, f.far, f.elr]
}

/// The fault the pcb keeps, `None` for none.
fn db_fault_of(w: DbFaultWords) -> Option<Faulted> {
    let cause = match w[0] {
        DBF_NONE => return None,
        DBF_USER_ACCESS => FaultCause::UserAddress { exe: false },
        DBF_USER_EXECUTE => FaultCause::UserAddress { exe: true },
        DBF_EXCEPTION => FaultCause::Exception(kernel_exception(esr_elx_exception(w[1]))),
        _ => FaultCause::Abort,
    };
    Some(Faulted {
        cause,
        esr: w[1],
        far: w[2],
        elr: w[3],
    })
}

/// The address `hal_db_call` arms `pcb_onfault` with, its fault target (also what a fork must
/// not hand its child, `Pcb::copy_from`).
pub(crate) fn db_fault_target() -> usize {
    hal_db_fault as *const () as usize
}

/// `curcpu()->ci_curpcb->pcb_onfault` for a fault whose trap frame is `frame`, when the
/// running thread may resume there: `None` when the trap must panic instead. A copy routine's
/// target is honoured at `ci_idepth == 0`, as the C's `kdata_abort`, and never on the toast
/// path (`db_only`), as the C's `we_re_toast`. A ddb call's (`hal_db_call`'s fault target) is
/// honoured at the depth the call started at, its checkpoint checked first
/// ([`db_call_recovery`]): a null or foreign link is `panic(9)`, never loaded; `fault` is
/// recorded in the pcb for the call to hand back.
fn onfault_target(frame: &Trapframe, fault: &Faulted, db_only: bool) -> Option<usize> {
    let idepth = curcpu().idepth();
    with_curpcb(|pcb| {
        let pcb = pcb?;
        let onfault = pcb.pcb_onfault.get();
        if onfault == 0 {
            return None;
        }
        if onfault != db_fault_target() {
            return (!db_only && idepth == 0).then_some(onfault);
        }
        let link = pcb.db_link.get();
        let at = ptr::from_ref(frame).addr();
        match db_call_recovery(idepth, pcb.db_idepth.get(), link, at, USPACE) {
            DbRecovery::Resume => {
                pcb.db_fault.set(db_fault_words(fault));
                Some(onfault)
            }
            DbRecovery::NotHere => None,
            DbRecovery::BadLink => hal_panic(format_args!(
                "ddb call: fault target armed with no checkpoint above the fault \
                 (link 0x{link:x}, frame 0x{at:x})"
            )),
        }
    })
}

/// The trampoline's fault target found no checkpoint in the running thread's pcb (it is
/// reached only after [`onfault_target`] checked one, so a pcb changed in between).
extern "C" fn hal_db_call_nolink() -> ! {
    hal_panic(format_args!(
        "ddb call: fault target reached with no checkpoint"
    ))
}

// hal_db_call(fn, args): a checkpoint of x19-x30 and sp in its own 112-byte frame, then, when
// a thread runs (`ci_curpcb` not null), that frame linked into the running thread's
// `db_link` (the previous link kept in the frame at #96, so calls nest; the pcb itself at
// #104, 0 for none), its fault target stored in `pcb_onfault`, and `fn(args[0], .., args[9])`
// called (eight arguments in x0-x7, two on the stack). The common way out disarms
// `pcb_onfault` and only then puts the previous link back, in the pcb the frame names, and
// returns { value, 0 }. The fault target `hal_db_fault`, reached through the trap's
// recovery (`onfault_target`, which checked the link), reloads sp from the running thread's
// link (a null pcb or link: `hal_db_call_nolink`, never loaded) and leaves by the same way
// with { 0, 1 }.
global_asm!(
    ".text",
    ".balign 4",
    ".global hal_db_call",
    ".type hal_db_call, %function",
    "hal_db_call:",
    "    sub sp, sp, #112",
    "    stp x19, x20, [sp, #0]",
    "    stp x21, x22, [sp, #16]",
    "    stp x23, x24, [sp, #32]",
    "    stp x25, x26, [sp, #48]",
    "    stp x27, x28, [sp, #64]",
    "    stp x29, x30, [sp, #80]",
    "    add x29, sp, #80",
    "    stp xzr, xzr, [sp, #96]",
    "    mrs x9, tpidr_el1",
    "    ldr x9, [x9, #{ci_curpcb}]",
    "    cbz x9, 1f",
    "    str x9, [sp, #104]",
    "    ldr x10, [x9, #{db_link}]",
    "    str x10, [sp, #96]",
    "    mov x10, sp",
    "    str x10, [x9, #{db_link}]",
    "    adr x10, hal_db_fault",
    "    str x10, [x9, #{pcb_onfault}]",
    "1:",
    "    mov x16, x0",
    "    mov x17, x1",
    "    ldp x10, x11, [x17, #64]",
    "    stp x10, x11, [sp, #-16]!",
    "    ldp x0, x1, [x17, #0]",
    "    ldp x2, x3, [x17, #16]",
    "    ldp x4, x5, [x17, #32]",
    "    ldp x6, x7, [x17, #48]",
    "    blr x16",
    "    add sp, sp, #16",
    "    mov x1, #0",
    "    b 2f",
    ".global hal_db_fault",
    ".type hal_db_fault, %function",
    "hal_db_fault:",
    "    mrs x9, tpidr_el1",
    "    ldr x9, [x9, #{ci_curpcb}]",
    "    cbz x9, 3f",
    "    ldr x10, [x9, #{db_link}]",
    "    cbz x10, 3f",
    "    mov sp, x10",
    "    mov x0, #0",
    "    mov x1, #1",
    "2:",
    "    ldr x9, [sp, #104]",
    "    cbz x9, 4f",
    "    str xzr, [x9, #{pcb_onfault}]",
    "    ldr x10, [sp, #96]",
    "    str x10, [x9, #{db_link}]",
    "4:",
    "    ldp x19, x20, [sp, #0]",
    "    ldp x21, x22, [sp, #16]",
    "    ldp x23, x24, [sp, #32]",
    "    ldp x25, x26, [sp, #48]",
    "    ldp x27, x28, [sp, #64]",
    "    ldp x29, x30, [sp, #80]",
    "    add sp, sp, #112",
    "    ret",
    "3:",
    "    bl {nolink}",
    ".size hal_db_call, . - hal_db_call",
    // hal_db_peek(addr): the word at `addr`, one load (ddb's read, called only through
    // hal_db_call, so a fault in the load is recovered there). `bti c` (hint #34, a no-op
    // without BTI) because it is reached by `blr`.
    ".balign 4",
    ".global hal_db_peek",
    ".type hal_db_peek, %function",
    "hal_db_peek:",
    "    hint #34",
    "    ldr x0, [x0]",
    "    ret",
    ".size hal_db_peek, . - hal_db_peek",
    ci_curpcb = const CORE_CURPCB,
    db_link = const offset_of!(Pcb, db_link),
    pcb_onfault = const offset_of!(Pcb, pcb_onfault),
    nolink = sym hal_db_call_nolink,
);

// SAFETY: the items name this file's routine above by its symbols. `hal_db_call` keeps the
// AAPCS64 prototype written here: two arguments in x0-x1 (`fn_va`, `args`), the two-word
// result in x0/x1 (`DbCallResult`, 16 bytes of two integers). On both of its paths out (the
// function's return, and the fault target reached through the trap's `pcb_onfault`
// recovery) it hands back x19-x30 and sp as it found them: both reload them from the 112-byte
// frame it pushed on entry and pop it. The fault path finds that frame through the running
// thread's `db_link`, which names the thread's innermost live call's frame: each call
// links its frame there on entry and puts the previous link back on both paths out, in the
// pcb its frame recorded (the calling thread's, wherever it runs then), after disarming
// `pcb_onfault`; the trap reaches the target only after `onfault_target` found that link
// to be a frame above the fault on the same stack, at the call's depth. d8-d15,
// callee-saved in the C convention, are not saved: the kernel is softfloat and keeps nothing
// in the FP/SIMD registers across a call. The caller-saved registers are dead across the
// call, as an `extern "C"` call says. The call site states what its arguments must be.
// `hal_db_fault` and `hal_db_peek` are declared for their addresses only
// ([`db_fault_target`], [`peek_recoverable`]) and never called from Rust.
unsafe extern "C" {
    /// The trampoline above: `fn_va(args[0], .., args[9])` with the checkpoint taken.
    fn hal_db_call(fn_va: u64, args: *const u64) -> DbCallResult;
    /// The trampoline's fault target; its address only.
    fn hal_db_fault();
    /// ddb's one-word read, `ldr x0, [x0]; ret`; its address only, called by the trampoline.
    fn hal_db_peek();
}

/// ddb's read of the word at `addr` (`hal::cpu::trap::DbCallToken::peek`, arm64's
/// `db_get_value`): [`hal_db_peek`] run through [`call_recoverable`], so a fault in the load
/// comes back as [`Faulted`] at the session's depth, as the C's `db_read_bytes` fault comes
/// back through `db_recover`. With no thread running nothing is armed: the load is a plain
/// one and a fault in it is not recovered.
pub(crate) fn peek_recoverable(addr: usize) -> Result<u64, Faulted> {
    let mut args = [0u64; 10];
    args[0] = addr as u64;
    call_recoverable(hal_db_peek as *const () as usize, &args)
}

/// The end of `db_ktrap` (`arch/arm64/arm64/db_interface.c`): "Enable debug exceptions in the
/// kernel when needed", for the step the debugger asked for in `frame`, which this CPU is about
/// to resume. `MDSCR_EL1` and the frame's `PSR_D` change together, here alone
/// (`crate::cpu::trap::step_state`, the rule); the register's other bits (`TDCC`) stay.
pub(crate) fn single_step(frame: &mut Trapframe) {
    // SAFETY: an `mrs` and an `msr` of `MDSCR_EL1`, this CPU's own register, which every ARMv8-A
    // CPU has: no memory, no stack, no flags. Of what is written, `step_state` changes the two
    // software-step bits alone and keeps the rest as `cpu_init` left it. Those two bits make the
    // CPU raise `EXCP_SOFTSTP_EL1` after one instruction of a context whose saved status has
    // `PSR_SS` set and `PSR_D` clear, which only this function leaves a frame with, and which the
    // `eret` that ends this trap restores; until then `PSTATE.D` is set, as at every exception
    // entry, so no step happens in between. That exception saves and restores what it uses like
    // any other and `do_el1h_sync` hands it to the registered debugger (which has just returned:
    // there is one), so the code stepped sees nothing of it. An interrupt between the two
    // instructions whose own trap enters ddb writes the same two bits for its frame, and this
    // write then gives them this frame's values; a step lost or taken early is the worst a race
    // of the two bits does, never an access to memory.
    unsafe {
        let mut mdscr: u64;
        asm!("mrs {}, mdscr_el1", out(reg) mdscr, options(nomem, nostack, preserves_flags));
        let spsr;
        (spsr, mdscr) = crate::cpu::trap::step_state(frame.tf_spsr as u64, mdscr);
        frame.tf_spsr = spsr as Register;
        asm!("msr mdscr_el1, {}", in(reg) mdscr, options(nomem, nostack, preserves_flags));
    }
}

/// `brk #0xf000`: the breakpoint `hal::cpu::trap::breakpoint` enters the debugger with; the
/// immediate is the one `do_el1h_sync` steps over.
#[inline(always)]
pub(crate) fn breakpoint() {
    // SAFETY: the instruction raises `EXCP_BRK`, which `do_el1h_sync` takes on this stack below
    // the caller's frame (the kernel is built without a red zone) and which saves and restores
    // every register it uses. With a debugger registered, `db_ktrap` runs, and the trap resumes
    // after the instruction (its immediate is 0xf000), with memory and registers as the debugger
    // leaves them: what the operator changes at the prompt is the operator's, as with any
    // breakpoint. With none (early in the boot), the trap never returns: `panic(9)`, "No debugger
    // in kernel". Any code may do that, so any safe code may call this. Not `nomem`: the
    // debugger reads the kernel's memory, so the writes made before it are in place.
    unsafe { asm!("brk #0xf000", options(nostack, preserves_flags)) };
}

/// `__builtin_frame_address(0)`: `x29` of the function this is inlined in, a number: where a
/// trace starts, whose words are read through ddb's checked loads.
#[inline(always)]
pub(crate) fn frame_address() -> usize {
    let fp;
    // SAFETY: copies a register: no memory, no stack, no flags. `force-frame-pointers=yes` makes
    // it the frame's address in every function, and what it holds is not relied on: it leaves
    // here as an integer.
    unsafe { asm!("mov {}, x29", out(reg) fp, options(nomem, nostack, preserves_flags)) };
    fp
}

/// ddb's `call` (`hal::cpu::trap::DbCallToken::call`) and its read ([`peek_recoverable`]):
/// the function at `fn_va` called with `args` (ten `long`s, as the C's `db_fncall`), its
/// `x0` returned; a fault in it that the trap recovers into the trampoline's target
/// ([`onfault_target`], at the depth the call started at) ends the call with [`Faulted`]
/// instead of a panic. The running thread's previous `pcb_onfault` and call depth are put
/// back on both paths. Its two callers are the only ones: `fn_va` is the operator's address
/// or `hal_db_peek`'s.
pub(crate) fn call_recoverable(fn_va: usize, args: &[u64; 10]) -> Result<u64, Faulted> {
    let idepth = curcpu().idepth();
    let previous = with_curpcb(|pcb| {
        pcb.map(|pcb| {
            (
                pcb.pcb_onfault.get(),
                pcb.db_idepth.replace(idepth),
                pcb.db_fault.replace([0; 4]),
            )
        })
    });
    // SAFETY: `fn_va` is one of two (this function's two callers, both reached only through
    // the `DbCallToken`, whose one holder is ddb). Either the address the debugger's operator
    // typed (`db_fncall`, ddb's `call`): the C calls it as a function of ten `long`s, and ddb
    // trusts its operator, so whether it names such a function, and what that function does,
    // is the operator's (the token's contract, `sys/hal/mem/trust.rs`). Or `hal_db_peek`,
    // hal's own function of one argument (one load of the word at `args[0]` and `ret`): the
    // address ddb reads (a frame chain, a panic's own frame, or the address the operator
    // typed after `trace`), which the token's contract leaves to ddb, as the C's
    // `db_read_bytes` reads it; the load reads the word as bytes into a register, never as a
    // Rust object, and a page that is not mapped is a fault recovered below. `args` is ten words, borrowed for the call, which the
    // trampoline only reads. The trampoline takes its checkpoint (x19-x30 and sp, in its own
    // frame) and links it into the running thread's pcb before it arms the target, so a fault
    // the trap recovers there always finds the checkpoint of this thread's innermost live
    // call, and the trap checks that link before it resumes at the target
    // (`onfault_target`: at this call's depth, a frame above the fault on the same stack;
    // anything else is `panic(9)`). A call made from a ddb level nested in another call (a
    // breakpoint in the called function) links its frame above the outer one's and puts the
    // outer link back when it ends, on both paths. What the fault path abandons is the
    // frames the called function pushed below the trampoline's frame (the operator's choice,
    // as the C's `longjmp` abandons them; their locks and levels stay as the fault left them,
    // as in the C): the exception entry returns normally (`tf_elr` set to the target, then
    // `eret`, which also restores the interrupt state the function had), and no frame of the
    // debugger lies between the trampoline and the function, since the debugger never runs
    // with a recovery armed (`do_el1h_sync` disarms it around its trap entry). x19-x30 and sp
    // are reloaded from the trampoline's own frame, above every abandoned frame; a function
    // that writes there is the operator's, as with any `call`. The abandoned frames' Rust
    // destructors never run (as no C cleanup runs past the C's `longjmp`): a guard or a
    // pinned node on one of them that something else still links to is left as the fault
    // found it, a dangling link when it was a stack node. That is the operator's risk of the
    // function they called, as in the C; `hal_db_peek` pushes no frame. Before the first
    // thread (no pcb) nothing is armed and the call is a plain one.
    let r = unsafe { hal_db_call(fn_va as u64, args.as_ptr()) };
    let recorded = with_curpcb(|pcb| {
        let pcb = pcb?;
        let (onfault, call_idepth, fault) = previous?;
        pcb.pcb_onfault.set(onfault);
        pcb.db_idepth.set(call_idepth);
        Some(pcb.db_fault.replace(fault))
    });
    if r.faulted != 0 {
        return Err(recorded.and_then(db_fault_of).unwrap_or(Faulted {
            cause: FaultCause::Abort,
            esr: 0,
            far: 0,
            elr: 0,
        }));
    }
    Ok(r.value)
}

/* </CODE> */

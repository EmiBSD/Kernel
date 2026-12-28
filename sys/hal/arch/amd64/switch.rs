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
//! amd64's half of `hal::cpu::thread`: the context switch of `cpuswitch.S`, `cpu_fork`'s frames,
//! the thread control block and the running thread's pcb.
//!
//! Upstream: sys/arch/amd64/amd64/vm_machdep.c @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/amd64/locore.S @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/amd64/machdep.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/vm_machdep.rs@e8249449d905
//! LZ: sys/arch/amd64/amd64/locore.rs@e8249449d905
//!
//! **What the assembly reaches.** This CPU's record at the offsets of `hal::cpu::CpuCore`, by
//! `%gs`; a thread's `p_stat`, `p_cpu` and `p_addr` in its [`MachineSlot`]; its pcb at `p_addr`. The
//! offsets are `offset_of!`s of the types themselves, so none is written twice.
//!
//! **What finds a switch half done.** `ci_curproc` is the new thread's from the first
//! instructions on, and `ci_curpcb` the old one's until the last, as in the C. An interrupt or a
//! trap between them runs on the old stack, or, once the interrupts are masked, not at all; a
//! non-maskable one runs on a stack of its own (`gdt.rs`) and finds its way by `%gs`'s base, not by
//! what this code had there. Each may write the old pcb (`pcb_onfault`), which is alive: its thread
//! is not freed before this CPU gives up the scheduler's lock, which the new thread does. The
//! kernel's half is the same in every page table, so the stacks and the records are mapped on both
//! sides of the write of `%cr3`.
//!
//! ## Redesign
//! - `proc0`'s u-area is a static of the image, as arm64's; the C takes its pages after the
//!   kernel while it still has no memory system (`proc0paddr`).
//! - The switch takes the two slots, the new thread and its pmap apart, as arm64's. `pcb_pmap` and
//!   `pcb_cr3` are written by [`switch`], under the scheduler's lock, from the pmap that the
//!   thread's slot keeps alive.
//! - "Not P_SYSTEM" is "not on the kernel's pmap": the threads that the flag marks are proc0's.
//! - LZ's switch had `fxsave` alone, and neither the refill of the return stack nor the
//!   comparison of `%cr3`; both are the C's, here again.
//! - `cpu_fork`'s `stack` and `tcb` come with the child's return, as arm64's (decision 56).
//!
//! ## Deviations
//! - `ci_kern_cr3`, `ci_user_cr3` and `CR3_REUSE_PCID` are N10.7.3's (Meltdown, PCID).
//! - No retguard, and no retpoline to replace: the trampoline calls one function, by its name.
//! - `ci_proc_pmap` is compared with the old thread's pmap (`DIAGNOSTIC`) before the switch, not
//!   in it.
//! - A thread that goes to user mode for the first time is a `panic(9)` ([`user_first_return`],
//!   N10.4.11).
//! - The page between the pcb and the stack of a u-area is the kernel's to take out
//!   (`kernel::vm::glue`), which it does on no machine yet.

use core::arch::global_asm;
use core::mem::offset_of;
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicU8, Ordering};

use super::fpu::{self, LOAD_RESETS, Load, With, XRSTOR_WITH, XSAVE_MASK, XSAVE_WITH};
use super::include::_types::_STACKALIGNBYTES;
use super::include::frame::{FRAMESIZE, Switchframe, Trapframe};
use super::include::param::USPACE;
use super::include::pcb::Pcb;
use super::include::proc::MDP_IRET;
use super::msr::set_fsbase;
use super::syscall::set_return;
use super::vector::GSEL_UDATA;
use crate::assert::hal_panic;
use crate::cpu::thread::{MachineSlot, UserStart, with_current_slot};
use crate::cpu::usertrap::UserExit;
use crate::cpu::{
    CORE_CURPCB, CORE_CURPROC, CORE_KERN_RSP, CORE_PFLAGS, CORE_PROC_PMAP, CORE_THIS,
    CPUPF_USERSEGS, CPUPF_USERXSTATE, curcpu,
};
use crate::random::arc4random;
use crate::vm::pmap::Pmap;
use sysdefs::base::param::{PAGE_MASK, PAGE_SIZE};
use sysdefs::proc::proc_::SONPROC;

/// The boot thread's u-area: its pcb first, zero.
#[repr(C, align(4096))]
struct BootUarea([AtomicU8; USPACE]);

/// `proc0paddr`.
static PROC0_UAREA: BootUarea = BootUarea([const { AtomicU8::new(0) }; USPACE]);

global_asm!(
    include_str!("cpuswitch.S"),
    CI_SELF = const CORE_THIS,
    CI_CURPROC = const CORE_CURPROC,
    CI_CURPCB = const CORE_CURPCB,
    CI_PFLAGS = const CORE_PFLAGS,
    CI_PROC_PMAP = const CORE_PROC_PMAP,
    CI_KERN_RSP = const CORE_KERN_RSP,
    P_STAT = const offset_of!(MachineSlot, stat),
    P_CPU = const offset_of!(MachineSlot, cpu),
    P_ADDR = const offset_of!(MachineSlot, addr),
    PCB_SAVEFPU = const offset_of!(Pcb, pcb_savefpu),
    PCB_CR3 = const offset_of!(Pcb, pcb_cr3),
    PCB_RSP = const offset_of!(Pcb, pcb_rsp),
    PCB_RBP = const offset_of!(Pcb, pcb_rbp),
    PCB_KSTACK = const offset_of!(Pcb, pcb_kstack),
    FRAMESIZE = const FRAMESIZE,
    SONPROC = const SONPROC,
    CPUPF_USERSEGS = const CPUPF_USERSEGS,
    CPUPF_USERXSTATE = const CPUPF_USERXSTATE,
    GSEL_UDATA = const GSEL_UDATA,
    PROC0_UAREA = sym PROC0_UAREA,
    XSAVE_WITH = sym XSAVE_WITH,
    XSAVE_MASK = sym XSAVE_MASK,
    XRSTOR_WITH = sym XRSTOR_WITH,
    LOAD_FXRSTOR = const Load::Fxrstor as u32,
    LOAD_XRSTOR = const Load::Xrstor as u32,
    LOAD_XRSTORS = const Load::Xrstors as u32,
    LOAD_RESETS = const LOAD_RESETS,
    WITH_FXSAVE = const With::Fxsave as u32,
    WITH_XSAVE = const With::Xsave as u32,
    WITH_XSAVEOPT = const With::Xsaveopt as u32,
    TRAMPOLINE_RUN = sym trampoline_run,
    USER_FIRST_RETURN = sym user_first_return,
    options(att_syntax)
);

// SAFETY: the routines of `cpuswitch.S`, by their symbols and with the prototypes they implement;
// `hal_cpu_switchto`'s call says what it needs. `hal_clear_segs` is safe: it loads the segment
// registers with a selector of the kernel's own table, which only a program's accesses go by, and
// leaves `%gs`'s base what it was, since no interrupt comes while it is not.
unsafe extern "C" {
    /// The switch: saves the old context, when there is one, and returns on the new thread's
    /// stack. See [`switch`].
    fn hal_cpu_switchto(oldslot: *const (), newslot: *const (), newproc: *const (), newpmap: usize);
    /// The segment registers as no program left them; the interrupts are masked after it.
    safe fn hal_clear_segs();
    /// Where a thread [`thread_setup`] built starts; its address only.
    fn hal_proc_trampoline();
}

/// The address of the boot thread's u-area.
pub(crate) fn boot_uarea_word() -> usize {
    ptr::from_ref(&PROC0_UAREA).expose_provenance()
}

/// `curpcb = &proc0paddr->u_pcb`; and, once `proc0` runs, the rest of the C's `proc0`: its kernel
/// stack's top (`pcb_kstack`) and `md_regs`, the zero frame there that a fork from it copies. It
/// runs on the boot stack, so nothing else is in that u-area.
pub(crate) fn set_boot_pcb() {
    let uarea = boot_uarea_word();
    curcpu().set_curpcb(ptr::with_exposed_provenance::<()>(uarea));
    with_current_slot(|slot| {
        let Some(slot) = slot else { return };
        let kstack = uarea + USPACE - 16;
        with_proc0_pcb(|pcb| pcb.pcb_kstack.set(kstack as u64));
        slot.md.md_regs.store(
            ptr::with_exposed_provenance_mut(kstack - FRAMESIZE),
            Ordering::Relaxed,
        );
    });
}

/// `proc0`'s pcb (`&proc0paddr->u_pcb`), for `f`.
pub(super) fn with_proc0_pcb<R>(f: impl FnOnce(&Pcb) -> R) -> R {
    // SAFETY: `PROC0_UAREA` is a static, so alive for ever, page-aligned and larger than a `Pcb`,
    // and its bytes were zero, a `Pcb` with every member zero; what writes them since goes through
    // a pcb's cells or, at the top of the u-area, through the frame that `set_boot_pcb` names. They
    // are atomics, so a shared static may be written. A pcb is only ever shared, so the reference
    // aliases no `&mut`; it ends with `f`.
    f(unsafe { &*ptr::with_exposed_provenance::<Pcb>(boot_uarea_word()) })
}

/// The pcb of the thread whose slot is `slot` (`p->p_addr->u_pcb`), for `f`; `None` when the slot
/// has no u-area. The caller holds the scheduler's lock or runs the thread.
fn with_pcb_of<R>(slot: &MachineSlot, f: impl FnOnce(Option<&Pcb>) -> R) -> R {
    let pcb = ptr::with_exposed_provenance::<Pcb>(slot.addr.load(Ordering::Relaxed));
    // SAFETY: `p_addr` is 0 or the exposed address of the u-area the slot owns (E4: a `UArea` from
    // the registered provider, `USPACE` bytes of zeroed kernel memory, page-aligned, that nothing
    // else references, or `PROC0_UAREA`; no safe function stores another address there), and zero
    // bytes are a `Pcb` with every member zero. It is given back only by `take_uarea`, under the
    // scheduler's lock and for a thread with no live context (E6: neither running nor suspended in a
    // switch); the callers hold the lock or run the thread (`thread_setup`, `thread_restart`, `switch`
    // and the two `tcb`s), so the u-area is alive for `f`. A pcb is only ever shared, its members
    // cells that the thread, its switch and `cpu_fork` before it runs write, one at a time, so the
    // reference aliases no `&mut`; it ends with `f`.
    let pcb = unsafe { pcb.as_ref() };
    f(pcb)
}

/// `&p->p_addr->u_pcb.pcb_rbp`, a number; `None` without a u-area.
pub(crate) fn saved_frame_addr(slot: &MachineSlot) -> Option<usize> {
    match slot.addr.load(Ordering::Relaxed) {
        0 => None,
        uarea => Some(uarea + offset_of!(Pcb, pcb_rbp)),
    }
}

/// The running thread's pcb (`ci_curpcb`), for `f`; `None` before the first thread.
pub(crate) fn with_curpcb<R>(f: impl FnOnce(Option<&Pcb>) -> R) -> R {
    let pcb = curcpu().curpcb().cast::<Pcb>();
    // SAFETY: `ci_curpcb` is null or a pcb at the bottom of a u-area (E5): `set_boot_pcb` stores
    // `PROC0_UAREA`'s, `clear_current_pcb` null, and the switch the new thread's `p_addr`, a u-area
    // that its slot owns (E4); this CPU alone writes it. It is the running thread's, whose u-area is
    // not given back while it runs (`take_uarea` refuses it, E4). In the switch itself, and in a
    // trap taken there, it is the old thread's until the new one's is stored: that one's is not
    // given back either, not even after its exit, before somebody takes the scheduler's lock, which
    // this CPU holds until the new thread runs. A thread that exits leaves its CPU's `ci_curpcb` with
    // that same switch, so none names a u-area past its end. A pcb is only ever shared, as above;
    // the reference ends with `f`.
    let pcb = unsafe { pcb.as_ref() };
    f(pcb)
}

/// `TCB_GET(p)` (`pcb_fsbase`), 0 without a u-area; the caller runs the thread or holds the
/// scheduler's lock.
pub(crate) fn tcb_of(slot: &MachineSlot) -> usize {
    with_pcb_of(slot, |pcb| {
        pcb.map_or(0, |pcb| pcb.pcb_fsbase.get() as usize)
    })
}

/// `TCB_SET(p, addr)` for the running thread, under the scheduler's lock: its pcb's word, which the
/// way back to user mode loads.
pub(crate) fn set_tcb(slot: &MachineSlot, tcb: usize) {
    reset_segs();
    with_pcb_of(slot, |pcb| {
        if let Some(pcb) = pcb {
            pcb.pcb_fsbase.set(tcb as u64);
        }
    });
}

/// `reset_segs()`: forces the userspace `%fs` base to be reloaded from the pcb on return from the
/// kernel, and resets the segment registers to their expected userspace value, as the switch does.
fn reset_segs() {
    if curcpu().take_pflag(CPUPF_USERSEGS) {
        clear_segs();
    }
}

/// `hal_clear_segs`, with the interrupts put back as they were.
pub(super) fn clear_segs() {
    let _masked = crate::cpu::intr_disable();
    hal_clear_segs();
}

/// `setregs`' part of the running thread's own: the clean extended state its user state now, `%fs`
/// based at 0, and the way out by `iretq`, which alone gives a program every register.
pub(super) fn set_exec_state() {
    fpu::initialize_thread_xstate();
    with_current_slot(|slot| {
        if let Some(slot) = slot {
            slot.md.md_flags.fetch_or(MDP_IRET, Ordering::Relaxed);
            set_tcb(slot, 0);
        }
    });
}

/// The running thread's segments in this CPU: what `reset_segs` and the switch leave is right but for
/// `%fs`'s base, the pcb's (`restore_fsbase`).
pub(super) fn load_segs() {
    with_curpcb(|pcb| {
        if let Some(pcb) = pcb {
            set_fsbase(pcb.pcb_fsbase.get() as usize);
        }
    });
    curcpu().set_pflag(CPUPF_USERSEGS);
}

/// `TCB_INVALID(addr)`: the address must be canonical, in the lower half.
pub(crate) const fn tcb_invalid(addr: usize) -> bool {
    super::include::tcb::tcb_invalid(addr)
}

/// `ci_curpcb = NULL` of a CPU on which nothing runs yet.
pub fn clear_current_pcb() {
    let me = curcpu();
    if !me.curproc().is_null() {
        hal_panic(format_args!("curpcb: this CPU runs a thread"));
    }
    me.set_curpcb(ptr::null());
}

/// `pm` as `ci_proc_pmap` has it: its address, 0 for the kernel's.
pub(super) fn proc_pmap_word(pm: &Pmap) -> usize {
    if pm.is_kernel() {
        0
    } else {
        ptr::from_ref(pm).addr()
    }
}

/// What `pmap_activate(p)` leaves in the pcb: whose address space it is.
pub(super) fn record_pmap(pcb: &Pcb, pm: &Pmap) {
    pcb.pcb_pmap.set(ptr::from_ref(pm));
    pcb.pcb_cr3.set(pm.cr3());
}

/// `cpu_switchto(old, new)`. Returns on the old thread's stack once a switch back to it is made. The
/// caller (`hal::cpu::thread::switch_to`, `exit_to_idle`) holds the scheduler's lock and checked the
/// token that `new_slot`, `new_thread` and `new_pmap` come from (E1, E3, E7).
pub(crate) fn switch(
    old: Option<&MachineSlot>,
    new_slot: NonNull<MachineSlot>,
    new_thread: NonNull<()>,
    new_pmap: *const Pmap,
) {
    // SAFETY: both come from a `Next` made under the scheduler's lock, which this CPU holds and has
    // not released since (the callers compared the token's generation with their hold's). The slot
    // is the new thread's, which is not freed while it is on a queue or chosen off one (E3); its
    // members are atomics. The pmap's address is null, or that of the counted handle in that slot or
    // of the kernel's pmap, a static (E7): whoever takes the handle out needs the lock, so the pmap
    // is alive for as long as this reference is used, before the switch. Neither is ever
    // borrowed mutably while a thread has it.
    let (slot, pm) = unsafe { (new_slot.as_ref(), new_pmap.as_ref()) };
    let Some(pm) = pm else {
        hal_panic(format_args!("cpu_switchto: the thread has no pmap"));
    };
    with_pcb_of(slot, |pcb| match pcb {
        Some(pcb) => record_pmap(pcb, pm),
        None => hal_panic(format_args!("cpu_switchto: the thread has no u-area")),
    });
    #[cfg(feature = "diagnostic")]
    verify_proc_pmap(old, pm);
    let proc_pmap = proc_pmap_word(pm);
    let old = old.map_or(ptr::null(), |s| ptr::from_ref(s).cast::<()>());
    // SAFETY: the assembly saves the callee-saved registers on the running stack, and that stack
    // and `%rbp` in the running thread's pcb (when `old` is given: the thread that runs this), writes
    // the new slot's `p_stat` and `p_cpu` and this CPU's record, saves the old thread's extended state
    // in its pcb's area, which is as large as the instruction needs (`fpu.rs`), loads proc0's, and
    // resumes on the stack that the new pcb saved, in the page table that `record_pmap` has just
    // written there, a live pmap's root. For the compiler it is an opaque `extern "C"` call that
    // keeps the callee-saved registers and the direction flag: when a later switch back to the
    // old thread resumes here, the registers and the stack are the ones saved here. What it reaches
    // is alive and touched by nothing else meanwhile:
    // - the new thread is on no other CPU, and none switches to it while this one holds the lock;
    //   its pcb's `pcb_rsp` is the switch frame that its last switch away saved, or the one that
    //   `thread_setup` or `thread_restart` built;
    // - the old thread is the running one: no other CPU switches to it, and nobody frees what it
    //   has, before this CPU releases the lock, which the new thread does, after the last use of
    //   the old one's stack and pcb here;
    // - an interrupt before the interrupts are masked runs on the old stack, below what was saved,
    //   and a non-maskable one on its own; what either finds is in the module's documentation;
    // - the kernel's half of the address space, where the code, both stacks, both pcbs and the
    //   CPU's record are, is the same in both page tables.
    unsafe {
        hal_cpu_switchto(
            old,
            new_slot.as_ptr().cast(),
            new_thread.as_ptr(),
            proc_pmap,
        );
    }
}

/// Verifies that `ci_proc_pmap` had been updated properly: it is the old thread's, when the switch
/// is about to change it.
#[cfg(feature = "diagnostic")]
fn verify_proc_pmap(old: Option<&MachineSlot>, new: &Pmap) {
    let theirs = old.map_or(ptr::null(), |slot| {
        with_pcb_of(slot, |pcb| {
            pcb.map_or(ptr::null(), |pcb| pcb.pcb_pmap.get())
        })
    });
    let theirs = if ptr::eq(theirs, crate::vm::pmap::kernel()) {
        0
    } else {
        theirs.addr()
    };
    if !super::pmap::backend::is_loaded(new) && curcpu().proc_pmap() != theirs {
        hal_panic(format_args!(
            "curcpu->ci_proc_pmap didn't point to previous pmap"
        ));
    }
}

/// `cpu_fork(p1, p2, stack, tcb, func, arg)`'s machine work: the parent's extended state saved, when
/// it is in this CPU, its pcb copied to the child's, the child's trap frame a copy of the parent's at
/// the top of its kernel stack (with what `user` gives), and below it a switch frame that returns
/// into the trampoline with `start` and `arg`.
pub(crate) fn thread_setup(
    parent: &MachineSlot,
    parent_runs: bool,
    child: &MachineSlot,
    user: UserStart,
    start: usize,
    arg: usize,
) {
    with_pcb_of(parent, |pcb1| {
        let Some(pcb1) = pcb1 else {
            hal_panic(format_args!("cpu_fork: the parent has no u-area"));
        };
        // Save the fpu h/w state to p1's pcb so that we can copy it.
        if parent_runs && curcpu().has_pflag(CPUPF_USERXSTATE) {
            fpu::fpusave(&pcb1.pcb_savefpu);
        }
        child.md.md_flags.store(
            parent.md.md_flags.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        with_pcb_of(child, |pcb| {
            let Some(pcb) = pcb else {
                hal_panic(format_args!("cpu_fork: the child has no u-area"));
            };
            pcb.copy_from(pcb1);
            let regs = parent.md.md_regs.load(Ordering::Relaxed);
            let Some(regs) = NonNull::new(regs) else {
                hal_panic(format_args!("cpu_fork: the parent has no trap frame"));
            };
            build_frames(child, pcb, Some((regs, user)), start, arg);
        });
    });
}

/// The first frames of another CPU's idle thread, which does not run anywhere: a trap frame of
/// zeros and the switch frame into the trampoline, with `start` and `arg`.
pub(crate) fn thread_restart(t: &MachineSlot, start: usize, arg: usize) {
    with_pcb_of(t, |pcb| {
        let Some(pcb) = pcb else {
            hal_panic(format_args!("cpu_hatch: the idle thread has no u-area"));
        };
        build_frames(t, pcb, None, start, arg);
    });
}

/// The frames of a thread about to start: where its kernel stack is (`pcb_kstack`, a random part of a
/// page below the u-area's end), its trap frame there (`md_regs`), `copy`'s with what its
/// [`UserStart`] gives, and the switch frame below it (`pcb_rsp`).
fn build_frames(
    slot: &MachineSlot,
    pcb: &Pcb,
    copy: Option<(NonNull<Trapframe>, UserStart)>,
    start: usize,
    arg: usize,
) {
    let uarea = slot.addr.load(Ordering::Relaxed);
    let kstack = kstack_top(uarea, arc4random());
    let tf = ptr::with_exposed_provenance_mut::<Trapframe>(kstack - FRAMESIZE);
    let sf = tf.cast::<Switchframe>().wrapping_sub(1);
    // SAFETY: `tf` and `sf` lie inside the thread's u-area (`kstack_top`, checked below for both ends
    // of what it answers), which is alive (as in `with_pcb_of`) and which nothing runs on: the
    // thread runs nowhere yet, so no reference into those bytes exists; both are on an 8-byte
    // boundary, all their words need. The copied frame is the parent's `md_regs`: the one of its
    // system call, on its own kernel stack while it runs `fork1`, or proc0's, zeros of its static
    // u-area. It is only read, once, and any words are a `Trapframe`.
    unsafe {
        tf.write(match copy {
            Some((from, user)) => {
                let mut frame = from.read();
                if user.stack != 0 {
                    frame.tf_rsp = user.stack as i64;
                }
                // `child_return`'s writes, made before the child ever runs (`UserStart::ret`).
                if let Some(r) = user.ret {
                    set_return(&mut frame, r.reg, r.value, r.error);
                }
                frame
            }
            None => Trapframe::default(),
        });
        sf.write(Switchframe {
            sf_r12: start as i64,
            sf_r13: arg as i64,
            sf_rip: hal_proc_trampoline as *const () as i64,
            ..Switchframe::default()
        });
    }
    if let Some((_, user)) = copy
        && user.tcb != 0
    {
        pcb.pcb_fsbase.set(user.tcb as u64);
    }
    slot.md.md_regs.store(tf, Ordering::Relaxed);
    pcb.pcb_kstack.set(kstack as u64);
    pcb.pcb_rsp.set(sf.addr() as u64);
    pcb.pcb_rbp.set(0);
}

/// `pcb_kstack` of the u-area at `uarea`: 16 bytes below its end, and up to a page less by `random`,
/// on the boundary a stack is kept on.
const fn kstack_top(uarea: usize, random: u32) -> usize {
    uarea + USPACE - 16 - (random as usize & PAGE_MASK & !_STACKALIGNBYTES)
}

const _: () = {
    const FRAMES: usize = FRAMESIZE + size_of::<Switchframe>();
    // The lowest and the highest place of a stack: the frames are above the pcb and below the end,
    // and the trampoline starts on a 16-byte boundary, where a call wants the stack.
    let (low, high) = (kstack_top(0, u32::MAX), kstack_top(0, 0));
    assert!(low - FRAMES > size_of::<Pcb>() + USPACE / 2 && high < USPACE);
    // The page after the first is a guard's.
    assert!(size_of::<Pcb>() <= PAGE_SIZE);
    assert!(low.is_multiple_of(16) && high.is_multiple_of(16) && FRAMESIZE.is_multiple_of(16));
    // The order in which cpuswitch.S pops: it ends with its return.
    assert!(offset_of!(Switchframe, sf_r15) == 0 && offset_of!(Switchframe, sf_r14) == 8);
    assert!(offset_of!(Switchframe, sf_r13) == 16 && offset_of!(Switchframe, sf_r12) == 24);
    assert!(offset_of!(Switchframe, sf_rbp) == 32 && offset_of!(Switchframe, sf_rbx) == 40);
    assert!(offset_of!(Switchframe, sf_rip) == 48);
    // A program's address: canonical, in the lower half.
    assert!(!tcb_invalid(0) && !tcb_invalid(0x7fff_ffff_ffff));
    assert!(tcb_invalid(0x8000_0000_0000) && tcb_invalid(usize::MAX));
};

/// What `hal_proc_trampoline` calls with the switch frame's `sf_r12` and `sf_r13`: the
/// machine-independent start (`hal::cpu::thread`'s trampoline, then the registered start). It
/// returns only for a thread that goes to user mode, with the exit gate's token.
extern "C" fn trampoline_run(start: usize, arg: usize) -> UserExit {
    crate::cpu::thread::trampoline(start, arg)
}

/// The way out of a thread that has never been in user mode.
extern "C" fn user_first_return() -> ! {
    hal_panic(format_args!(
        "amd64 gap N10.4.11: the first return to user mode"
    ))
}
/* </CODE> */

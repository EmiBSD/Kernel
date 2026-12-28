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
 * Copyright (c) 2016 Dale Rahn <drahn@dalerahn.com>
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
//! The running CPU: the members of `struct cpu_info` the runtime, the context switch and the
//! assembly reach ([`CpuCore`]), the running CPU's core (`curcpu()`), its index (for
//! [`crate::sync::percpu::PerCpu`]), a word that names it (the owner of a
//! [`crate::sync::mutex::Mutexed`]) and its scheduler's spin counter.
//!
//! Upstream: sys/arch/arm64/include/cpu.h @ 3ce1f3f79392
//! LZ: sys/arch/arm64/include/cpu.rs@3c62ede68802
//!
//! A [`CpuCore`] is what is left of `struct cpu_info` here: arm64's cpu(4) (the kernel's) makes
//! one per CPU and keeps the members only it names beside, by CPU number. A machine that keeps
//! a record around it (amd64's, until N10) holds it first (`#[repr(C)]`), so in both the
//! CPU's address is its core's: `TPIDR_EL1` (arm64) keeps naming the `cpu_info`, as
//! `curcpu()` reads it in the C, and the assembly reaches `ci_curproc` and `ci_curpcb` at
//! `offset_of!(CpuCore, ..)`, the same whether the code naming them is `bsd`'s or `hal`'s.
//!
//! **Before [`set_current`]** (the boot CPU before its `cpu_info` is installed, the ABI
//! module's own copy of `hal`, which never installs one): one CPU runs, the core of
//! [`BOOT_CORE`], index 0. No lock's mutual exclusion rests on the answer: the locks
//! compare-and-swap a word that is never 0 whatever core names it (`mutex.rs`, `rwlock.rs`),
//! so a wrong answer costs a diagnostic, never an aliased `&mut`.
//!
//! ## Redesign
//! - LZ's `cpu_info` keeps `ci_curproc` (an `AtomicPtr` wrapper), `ci_curpcb`,
//!   `ci_want_resched` and `ci_mutex_level` as its own fields, and the runtime reached the
//!   running CPU through the `CpuId` bridge (`curcpu()`, `cpu_number()`,
//!   `spc_spinning`, `panicstr || db_active`, `ncpusfound`). Those members are the
//!   [`CpuCore`] at the head of the machine's `cpu_info`, the running core is read from the
//!   machine's per-CPU register here (arm64 `TPIDR_EL1`, the host's thread), and the bridge
//!   is gone (N4.5a). `cpu_number()` is the core's copy of `ci_cpuid`, set by [`attach`];
//!   `ncpusfound` is one past the highest attached number (the per-CPU readers sum the
//!   copies of the CPUs that ever ran: a CPU in the device tree that never attached has an
//!   untouched copy); `panicstr || db_active` is [`crate::panic`]'s (N9.11).
//! - The registry of attached cores ([`attach`], [`cores`], [`by_number`]) replaces
//!   `CPU_INFO_FOREACH` and `cpuset_infos` for the runtime and the kernel crate, which cannot
//!   name the machine's `cpu_info`.
//! - N4.5c: `ci_cpl`, `ci_ipending` and `ci_idepth` are the core's too (`spl(9)`'s generic
//!   half is [`crate::cpu::intr`]'s), and the machine's interrupt mask is reached through
//!   [`intr_disable`], a guard whose drop is `intr_restore` (LZ: `bsd`'s `intr_disable()`
//!   and the `unsafe fn intr_restore(s)` it pairs with).
//! - N7.2a2: [`intr_disable`] and [`intr_enable`] are public, for the interrupt controllers in
//!   the kernel (`ampintc_setipl`'s section, `ampintc_attach`'s `intr_enable()`, and the IRQ
//!   dispatch's pair through [`crate::cpu::intr::unmasked`]). No `// SAFETY:` of `hal` rests
//!   on the mask staying up across a call out of `hal`: the lock sections that hold an
//!   [`IntrGuard`] (the kernel lock's depth and ticket, the mutexes' parking lots) call
//!   nothing outside `hal` under it, the soft interrupts' pass rests nothing on its guard
//!   (it calls the controller's `setipl` under it, as the C's `arm_do_pending_intr`, and at
//!   the end of an IRQ dispatch keeps it alive across `softintr::dispatch` with the
//!   interrupts on, its saved word only the dispatch's masked state to restore), and a lifted
//!   mask in any of them would cost a nested interrupt's deadlock, never memory safety.
//! - N7.2a3: `ci_mpidr` and `ci_midr` are the core's too ([`CpuCore::hwid`],
//!   [`CpuCore::midr`]), recorded when the kernel's `cpu(4)` attaches the CPU and identifies it
//!   (`kernel::dev::arm64::cpu`), for the kernel's GICv3 (its redistributors, routes and SGIs
//!   name a CPU by its
//!   affinity) and the ITS's Oryon test.
//! - N9.11: `ci_panicbuf` is the core's ([`crate::panic::PanicBuf`]), with how deep the CPU's
//!   panics are nested; LZ had it in `bsd`'s `cpu_info`, written through an `UnsafeCell`.

use core::marker::PhantomData;
use core::sync::atomic::{
    AtomicBool, AtomicI32, AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering,
};

use crate::arch::current::cpu as machine;
use crate::panic::PanicBuf;
use crate::sync::once::OnceStatic;

/// `MAXCPUS`: the most CPUs a kernel supports, at least the machine's (255 on amd64, 256 on
/// arm64). The kernel is always `MULTIPROCESSOR` (decision 40), so there is no one-CPU value.
pub const MAXCPUS: usize = 256;

/// The members of a CPU's `struct cpu_info` the runtime, the context switch and the
/// assembly reach (`#[repr(C)]`): the whole of what a CPU's register names on arm64 (N9.12),
/// first in amd64's `cpu_info` until N10.
///
/// Who touches what: `curproc` and `curpcb` are written by the CPU itself (the context
/// switch, `main`'s `curproc = &proc0`, a secondary CPU's start) and read by other CPUs
/// (`need_resched`, `cpu_unidle`, ddb), hence atomics; `want_resched` is set from any CPU
/// (`need_resched`) and cleared by the CPU; `mutex_level` and `spinning` are the CPU's own
/// counters (`DIAGNOSTIC`'s `ci_mutex_level`, `spc_spinning`), read by other CPUs only for
/// statistics; `number` is written by [`attach`] before the CPU runs anything.
#[repr(C)]
pub struct CpuCore {
    /// `ci_curproc`: the thread running on the CPU (its address), null before the first.
    curproc: AtomicPtr<()>,
    /// `ci_curpcb`: that thread's pcb, null before the first thread.
    curpcb: AtomicPtr<()>,
    /// `ci_want_resched`: the scheduler asks this CPU to reschedule.
    want_resched: AtomicI32,
    /// `ci_mutex_level` (`DIAGNOSTIC`): the mutexes this CPU holds.
    mutex_level: AtomicI32,
    /// `spc_spinning` of the runtime's locks: this CPU spins for a lock.
    spinning: AtomicU32,
    /// `ci_cpuid` as [`attach`] recorded it: [`cpu_number`] on this CPU.
    number: AtomicU32,
    /// `ci_cpl`: the current interrupt priority level (the CPU's own; `crate::cpu::intr`).
    cpl: AtomicI32,
    /// `ci_ipending`: the soft interrupts pending on this CPU, one bit per `SOFTINTR_*`
    /// (64 bits: amd64's width, its hardware sources share the word).
    ipending: AtomicU64,
    /// `ci_idepth`: the interrupt nesting depth.
    idepth: AtomicU32,
    /// `ci_trampoline_vectors` (arm64): the vector table the return to user mode installs in
    /// `VBAR_EL1`, the one of this CPU's Spectre-BHB mitigation (`exception.S`'s `return`
    /// reads it by offset); 0 before the machine chose one. Unused elsewhere.
    trampoline_vectors: AtomicUsize,
    /// `ci_mpidr` (arm64; N10's local APIC id): the CPU's hardware id as the firmware's tables
    /// name it, recorded by the machine's `cpu_attach` (0 before). Read by other CPUs (an
    /// interrupt routed or an IPI sent to this one).
    hwid: AtomicU64,
    /// `ci_midr` (arm64): the CPU's model as its `cpu_identify` read it (0 before).
    midr: AtomicU64,
    /// Not in the C: the core was attached ([`attach`]), set once by a compare-and-swap, so a
    /// core has one number for good (its [`cpu_number`], and the key of `hal::cpu::start`'s
    /// claim) whichever CPUs attach at once.
    attached: AtomicBool,
    /// `ci_panicbuf`: the CPU's first panic message (`crate::panic`), read by any CPU in ddb.
    panicbuf: PanicBuf,
    /// Not in the C: how many of the CPU's panics are under way, one inside the other. The
    /// CPU's own.
    panic_depth: AtomicU32,
    /// `ci_self` (amd64): the core's own address, which `curcpu()` loads from `%gs`, since no
    /// instruction gives the segment's base.
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    this: AtomicUsize,
    /// `ci_pflags` (amd64): what of the running thread's user state is in this CPU,
    /// [`CPUPF_USERSEGS`] and [`CPUPF_USERXSTATE`]. The CPU's own, as the next two.
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    pflags: AtomicU32,
    /// `ci_proc_pmap` (amd64): the active pmap when it is not the kernel's; 0 when it is. An
    /// address that is compared, never followed.
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    proc_pmap: AtomicUsize,
    /// `ci_kern_rsp` (amd64): where on its kernel stack a trap from the running thread's user mode
    /// begins.
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    kern_rsp: AtomicU64,
    /// `ci_scratch` (amd64): where the ways in from a program and out to it keep `%rax` for the
    /// few instructions that have no stack or need the register. The assembly's alone, with the
    /// interrupts masked; no non-maskable one uses it.
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    scratch: AtomicU64,
    /// `ci_kern_cr3` (amd64): the page table with the whole kernel, which a way in from a program
    /// loads when the program runs on another; 0 while there is only one (N10.7.3).
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    kern_cr3: AtomicU64,
    /// `ci_user_cr3` (amd64): the program's, when it has one of its own; 0 as the last.
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    user_cr3: AtomicU64,
    /// `ci_intr_rsp` (amd64): where on the CPU's trampoline stack the frame of an `iretq` to a
    /// program is built: under its top, where the CPU itself pushes one on the way in.
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    intr_rsp: AtomicU64,
}

impl CpuCore {
    /// A core before its CPU is attached: no thread, index 0.
    pub const fn new() -> Self {
        Self {
            curproc: AtomicPtr::new(core::ptr::null_mut()),
            curpcb: AtomicPtr::new(core::ptr::null_mut()),
            want_resched: AtomicI32::new(0),
            mutex_level: AtomicI32::new(0),
            spinning: AtomicU32::new(0),
            number: AtomicU32::new(0),
            cpl: AtomicI32::new(0),
            ipending: AtomicU64::new(0),
            idepth: AtomicU32::new(0),
            trampoline_vectors: AtomicUsize::new(0),
            hwid: AtomicU64::new(0),
            midr: AtomicU64::new(0),
            attached: AtomicBool::new(false),
            panicbuf: PanicBuf::new(),
            panic_depth: AtomicU32::new(0),
            #[cfg(all(target_os = "none", target_arch = "x86_64"))]
            this: AtomicUsize::new(0),
            #[cfg(all(target_os = "none", target_arch = "x86_64"))]
            pflags: AtomicU32::new(0),
            #[cfg(all(target_os = "none", target_arch = "x86_64"))]
            proc_pmap: AtomicUsize::new(0),
            #[cfg(all(target_os = "none", target_arch = "x86_64"))]
            kern_rsp: AtomicU64::new(0),
            #[cfg(all(target_os = "none", target_arch = "x86_64"))]
            scratch: AtomicU64::new(0),
            #[cfg(all(target_os = "none", target_arch = "x86_64"))]
            kern_cr3: AtomicU64::new(0),
            #[cfg(all(target_os = "none", target_arch = "x86_64"))]
            user_cr3: AtomicU64::new(0),
            #[cfg(all(target_os = "none", target_arch = "x86_64"))]
            intr_rsp: AtomicU64::new(0),
        }
    }

    /// `ci_cpl`: this CPU's interrupt priority level.
    #[inline]
    pub fn cpl(&self) -> i32 {
        self.cpl.load(Ordering::Relaxed)
    }

    /// `ci->ci_cpl = ipl`: the level's record, which the machine's `setipl` writes beside the
    /// interrupt controller's mask (`agintc_setipl`, `ampintc_setipl`, `crate::cpu::intr`'s
    /// default). The CPU's own word: only code running on this CPU writes it.
    #[inline]
    pub fn set_cpl(&self, ipl: i32) {
        self.cpl.store(ipl, Ordering::Relaxed);
    }

    /// `ci_ipending`: the soft interrupts pending on this CPU, and on amd64 the hardware's too.
    #[inline]
    pub fn ipending(&self) -> u64 {
        self.ipending.load(Ordering::Relaxed)
    }

    /// `ci->ci_ipending |= bits`.
    #[inline]
    pub fn mark_pending(&self, bits: u64) {
        self.ipending.fetch_or(bits, Ordering::Relaxed);
    }

    /// `ci->ci_ipending &= ~bits`.
    #[inline]
    pub fn clear_pending(&self, bits: u64) {
        self.ipending.fetch_and(!bits, Ordering::Relaxed);
    }

    /// `ci_idepth`: the interrupt nesting depth.
    #[inline]
    pub fn idepth(&self) -> u32 {
        self.idepth.load(Ordering::Relaxed)
    }

    /// `ci->ci_idepth++` (an interrupt handler's entry) or `--` (its exit), as `delta` says.
    #[inline]
    pub fn idepth_add(&self, delta: i32) {
        if delta >= 0 {
            self.idepth
                .fetch_add(delta.unsigned_abs(), Ordering::Relaxed);
        } else {
            self.idepth
                .fetch_sub(delta.unsigned_abs(), Ordering::Relaxed);
        }
    }

    /// A CPU's start (`cpu_init_secondary`): `ci_cpl = IPL_NONE`, `ci_ipending = 0`,
    /// `ci_idepth = 0`.
    pub fn reset_intr_state(&self) {
        self.cpl.store(0, Ordering::Relaxed);
        self.ipending.store(0, Ordering::Relaxed);
        self.idepth.store(0, Ordering::Relaxed);
    }

    /// `ci_curproc`: the address of the thread running on this CPU, null before the first.
    /// Compared, or turned back into a thread only by the code that put it there.
    #[inline]
    pub fn curproc(&self) -> *const () {
        self.curproc.load(Ordering::Relaxed)
    }

    /// `ci->ci_curproc = p`: what `main`'s `curproc = &proc0` and a secondary CPU's start do
    /// (the context switch writes it from assembly).
    #[inline]
    pub(crate) fn set_curproc(&self, p: *const ()) {
        self.curproc.store(p.cast_mut(), Ordering::Relaxed);
    }

    /// `ci_curpcb`: the running thread's pcb, null before the first thread.
    #[inline]
    pub fn curpcb(&self) -> *const () {
        self.curpcb.load(Ordering::Relaxed)
    }

    /// `ci->ci_curpcb = pcb` (`main`'s for `proc0`, a secondary CPU's start).
    #[inline]
    #[cfg_attr(
        not(target_os = "none"),
        allow(dead_code, reason = "the machine's switch alone writes it")
    )]
    pub(crate) fn set_curpcb(&self, pcb: *const ()) {
        self.curpcb.store(pcb.cast_mut(), Ordering::Relaxed);
    }

    /// `ci_want_resched`.
    #[inline]
    pub fn want_resched(&self) -> i32 {
        self.want_resched.load(Ordering::Relaxed)
    }

    /// `ci->ci_want_resched = v` (`need_resched` from any CPU, `clear_resched`).
    #[inline]
    pub fn set_want_resched(&self, v: i32) {
        self.want_resched.store(v, Ordering::Relaxed);
    }

    /// `ci_mutex_level`.
    #[inline]
    pub fn mutex_level(&self) -> i32 {
        self.mutex_level.load(Ordering::Relaxed)
    }

    /// `ci->ci_mutex_level += delta`.
    #[inline]
    pub fn add_mutex_level(&self, delta: i32) {
        self.mutex_level.fetch_add(delta, Ordering::Relaxed);
    }

    /// `ci->ci_mutex_level = 0` (a secondary CPU's start).
    pub fn reset_mutex_level(&self) {
        self.mutex_level.store(0, Ordering::Relaxed);
    }

    /// How many locks this CPU spins for now (`spc_spinning`).
    #[inline]
    pub fn spinning(&self) -> u32 {
        self.spinning.load(Ordering::Relaxed)
    }

    /// The CPU's index, as [`attach`] recorded it.
    #[inline]
    pub fn number(&self) -> usize {
        self.number.load(Ordering::Relaxed) as usize
    }

    /// Records the CPU's index ([`attach`]; the host's own cores).
    pub(crate) fn set_number(&self, n: usize) {
        self.number.store(n as u32, Ordering::Relaxed);
    }

    /// The word that names this CPU: its core's address (the C's `struct cpu_info *`).
    #[inline]
    pub fn word(&self) -> usize {
        core::ptr::from_ref(self).addr()
    }

    /// `ci_trampoline_vectors`: the address of the vector table the return to user mode
    /// installs, 0 before one was chosen (arm64).
    #[inline]
    pub fn trampoline_vectors(&self) -> usize {
        self.trampoline_vectors.load(Ordering::Relaxed)
    }

    /// `ci->ci_trampoline_vectors = va`: only the machine's exception code, with the address
    /// of one of its own tables (`arch/arm64/exception.rs`).
    #[cfg_attr(
        not(all(target_os = "none", target_arch = "aarch64")),
        allow(dead_code, reason = "arm64's exception code alone sets it")
    )]
    #[inline]
    pub(crate) fn set_trampoline_vectors(&self, va: usize) {
        self.trampoline_vectors.store(va, Ordering::Relaxed);
    }

    /// `ci_mpidr`: the hardware id recorded for this CPU (the executing CPU's own register is
    /// [`hwid`]); 0 before its `cpu_attach`.
    #[inline]
    pub fn hwid(&self) -> u64 {
        self.hwid.load(Ordering::Relaxed)
    }

    /// `ci->ci_mpidr = id`: the machine's `cpu_attach`, before the CPU starts.
    #[inline]
    pub fn set_hwid(&self, id: u64) {
        self.hwid.store(id, Ordering::Relaxed);
    }

    /// `ci_midr`: the model recorded for this CPU; 0 before its `cpu_identify`.
    #[inline]
    pub fn midr(&self) -> u64 {
        self.midr.load(Ordering::Relaxed)
    }

    /// `ci->ci_midr = midr`: the machine's `cpu_identify`.
    #[inline]
    pub fn set_midr(&self, midr: u64) {
        self.midr.store(midr, Ordering::Relaxed);
    }

    /// `ci_panicbuf`.
    pub(crate) fn panicbuf(&self) -> &PanicBuf {
        &self.panicbuf
    }

    /// `ci->ci_self = ci` (amd64): before the CPU's `%gs` names the core
    /// (`arch/amd64/cpu.rs`).
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    pub(crate) fn set_this(&self) {
        self.this.store(self.word(), Ordering::Relaxed);
    }

    /// How deep this CPU's panics are nested; 0 when it has not panicked.
    pub(crate) fn panic_depth(&self) -> u32 {
        self.panic_depth.load(Ordering::Relaxed)
    }

    /// One more panic of this CPU's begins: how deep it is.
    #[cfg(any(target_os = "none", test))]
    pub(crate) fn panic_deeper(&self) -> u32 {
        self.panic_depth.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// The nesting set to `depth`: the debugger's entry and end, and its prompt
    /// (`hal::cpu::trap`).
    pub(crate) fn set_panic_depth(&self, depth: u32) {
        self.panic_depth.store(depth, Ordering::Relaxed);
    }
}

/// `CPUPF_USERSEGS`: the CPU has the running thread's segments and `%fs` base.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub(crate) const CPUPF_USERSEGS: u32 = 0x01;
/// `CPUPF_USERXSTATE`: the CPU has the running thread's extended state.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub(crate) const CPUPF_USERXSTATE: u32 = 0x02;

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
impl CpuCore {
    /// Whether `ci_pflags` has `flag`.
    pub(crate) fn has_pflag(&self, flag: u32) -> bool {
        self.pflags.load(Ordering::Relaxed) & flag != 0
    }

    /// `ci->ci_pflags |= flag`: the way back to user mode's, which has just put the state there.
    pub(crate) fn set_pflag(&self, flag: u32) {
        self.pflags.fetch_or(flag, Ordering::Relaxed);
    }

    /// `ci->ci_pflags &= ~flag`: whether it was there.
    pub(crate) fn take_pflag(&self, flag: u32) -> bool {
        self.pflags.fetch_and(!flag, Ordering::Relaxed) & flag != 0
    }

    /// `ci_proc_pmap`.
    pub(crate) fn proc_pmap(&self) -> usize {
        self.proc_pmap.load(Ordering::Relaxed)
    }

    /// `ci->ci_proc_pmap = pm` (`pmap_activate`, `pmap_deactivate`; the switch's is the
    /// assembly's).
    pub(crate) fn set_proc_pmap(&self, pm: usize) {
        self.proc_pmap.store(pm, Ordering::Relaxed);
    }

    /// `ci_kern_rsp`: the address of the frame that a trap from the running thread's user mode
    /// makes.
    pub(crate) fn kern_rsp(&self) -> usize {
        self.kern_rsp.load(Ordering::Relaxed) as usize
    }

    /// `ci->ci_intr_rsp = rsp`: once, when the CPU's stacks are named (`gdt.rs`).
    pub(crate) fn set_intr_rsp(&self, rsp: u64) {
        self.intr_rsp.store(rsp, Ordering::Relaxed);
    }
}

impl Default for CpuCore {
    fn default() -> Self {
        Self::new()
    }
}

/// `CI_CURPROC` within the core: where the assembly finds `ci_curproc`
/// (from the address in the CPU's register, which is the core's).
pub const CORE_CURPROC: usize = core::mem::offset_of!(CpuCore, curproc);

/// `CI_CURPCB` within the core.
pub const CORE_CURPCB: usize = core::mem::offset_of!(CpuCore, curpcb);

/// `CI_TRAMPOLINE_VECTORS` within the core (arm64's `exception.S`).
pub const CORE_TRAMPOLINE_VECTORS: usize = core::mem::offset_of!(CpuCore, trampoline_vectors);

/// `CPU_INFO_SELF` within the core (amd64's `curcpu()`).
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub(crate) const CORE_THIS: usize = core::mem::offset_of!(CpuCore, this);

/// `CPU_INFO_PFLAGS` within the core (amd64's switch, as the next two).
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub(crate) const CORE_PFLAGS: usize = core::mem::offset_of!(CpuCore, pflags);

/// `CPU_INFO_PROC_PMAP` within the core.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub(crate) const CORE_PROC_PMAP: usize = core::mem::offset_of!(CpuCore, proc_pmap);

/// `CPU_INFO_KERN_RSP` within the core.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub(crate) const CORE_KERN_RSP: usize = core::mem::offset_of!(CpuCore, kern_rsp);

/// `CPU_INFO_SCRATCH` within the core (`vector.S`'s, as the next four).
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub(crate) const CORE_SCRATCH: usize = core::mem::offset_of!(CpuCore, scratch);

/// `CPU_INFO_KERN_CR3` within the core.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub(crate) const CORE_KERN_CR3: usize = core::mem::offset_of!(CpuCore, kern_cr3);

/// `CPU_INFO_USER_CR3` within the core.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub(crate) const CORE_USER_CR3: usize = core::mem::offset_of!(CpuCore, user_cr3);

/// `CPU_INFO_INTR_RSP` within the core.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub(crate) const CORE_INTR_RSP: usize = core::mem::offset_of!(CpuCore, intr_rsp);

/// `CPU_INFO_ILEVEL` within the core.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub(crate) const CORE_CPL: usize = core::mem::offset_of!(CpuCore, cpl);

/// The core that answers before [`set_current`] installed the boot CPU's.
pub static BOOT_CORE: CpuCore = CpuCore::new();

/// The attached cores, by number.
static CORES: [OnceStatic<&'static CpuCore>; MAXCPUS] = [const { OnceStatic::new() }; MAXCPUS];

/// One past the highest number [`attach`] recorded.
static NCORES: AtomicUsize = AtomicUsize::new(0);

/// `curcpu()`: the running CPU's core ([`BOOT_CORE`] before [`set_current`]).
#[inline]
pub fn curcpu() -> &'static CpuCore {
    machine::current().unwrap_or(&BOOT_CORE)
}

/// Installs `core` as the running CPU's (arm64: writes `TPIDR_EL1`; the host: the calling
/// thread's). The boot CPU's `initarm` calls it first thing; a secondary CPU's entry code
/// writes the register itself before any Rust code runs there (the machine's premise,
/// `arch/<machine>/cpu.rs`). Panics for a core `hal::cpu::start` claimed (started, or being
/// started, on another CPU): a claimed core is never installed.
pub fn set_current(core: &'static CpuCore) {
    // amd64 has no `hal::cpu::start`, so no claim, until N10.4.15.
    #[cfg(any(not(target_os = "none"), target_arch = "aarch64"))]
    if crate::cpu::start::claimed(core) {
        crate::assert::hal_panic(format_args!(
            "hal::cpu::set_current: cpu{}'s core was started on another CPU",
            core.number()
        ));
    }
    machine::set_current(core);
}

/// Whether the running CPU has a core installed (arm64: `set_current` ran on the boot CPU, or
/// `start.S` wrote this secondary's; the host: always, a thread runs as its own core when
/// none was installed). `hal::cpu::start` starts nothing from a CPU without one.
#[cfg_attr(
    all(target_os = "none", target_arch = "x86_64"),
    expect(dead_code, reason = "hal::cpu::start alone asks: N10.4.15")
)]
pub(crate) fn installed_here() -> bool {
    machine::current().is_some()
}

/// Whether `core` runs on a CPU as [`set_current`] installed it (arm64: the boot CPU's core;
/// the host: a core installed on a live thread). `hal::cpu::start` refuses such a core.
#[cfg_attr(
    all(target_os = "none", target_arch = "x86_64"),
    expect(dead_code, reason = "hal::cpu::start alone asks: N10.4.15")
)]
pub(crate) fn is_installed(core: &CpuCore) -> bool {
    machine::is_installed(core)
}

/// Records `core` as CPU `number`'s (`cpu_attach`'s `ci->ci_cpuid = dev->dv_unit`): its
/// [`cpu_number`] from now on, and the registry [`cores`] and [`by_number`] read. Panics for
/// a number at or past [`MAXCPUS`], a number attached twice, or a core attached before (under
/// any number: a core's number never changes, so `hal::cpu::start`'s claim, keyed by it,
/// names one core for good, and `cpu_number()` is stable on a running CPU).
pub fn attach(core: &'static CpuCore, number: usize) {
    if number >= MAXCPUS {
        crate::assert::hal_panic(format_args!(
            "cpu attach: number {number} is not below MAXCPUS {MAXCPUS}"
        ));
    }
    if core
        .attached
        .compare_exchange(false, true, Ordering::Relaxed, Ordering::Relaxed)
        .is_err()
    {
        crate::assert::hal_panic(format_args!(
            "cpu attach: the core of cpu{} attached again as cpu{number}",
            core.number()
        ));
    }
    core.set_number(number);
    // `ci->ci_trampoline_vectors = (vaddr_t)trampoline_vectors_none` (`cpu_attach`): the
    // table without a mitigation, until the CPU's identification chooses one. amd64 has none.
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    crate::arch::arm64::exception::attached(core);
    if CORES[number].set(core).is_err() {
        crate::assert::hal_panic(format_args!("cpu attach: cpu{number} attached twice"));
    }
    NCORES.fetch_max(number + 1, Ordering::Release);
}

/// `CPU_INFO_FOREACH`: the attached cores, in number order.
pub fn cores() -> impl Iterator<Item = &'static CpuCore> {
    CORES[..NCORES.load(Ordering::Acquire).min(MAXCPUS)]
        .iter()
        .filter_map(|c| c.get().copied())
}

/// The core attached as CPU `n`, if any.
pub fn by_number(n: usize) -> Option<&'static CpuCore> {
    CORES.get(n).and_then(|c| c.get().copied())
}

/// `ncpusfound` as the per-CPU readers walk it: one past the highest attached number (the
/// host: [`MAXCPUS`], every test thread being a CPU of its own), at least 1.
pub fn ncpus() -> usize {
    machine::ncpus(NCORES.load(Ordering::Acquire)).clamp(1, MAXCPUS)
}

/// The identifier the firmware's tables use for the executing CPU, readable before its
/// `cpu_info` exists: arm64's `MPIDR_EL1` (`READ_SPECIALREG(mpidr_el1)`, which mainbus
/// compares with a `/cpus` node's `reg`), N10's local APIC id. The raw register: masking it
/// (`MPIDR_AFF`) is the caller's. arm64's, and the host's, where a test sets it per thread
/// ([`set_hwid`]); amd64's is its local APIC's, which the kernel reads
/// (`kernel::dev::amd64::lapic`).
#[cfg(any(not(target_os = "none"), target_arch = "aarch64"))]
#[inline]
pub fn hwid() -> u64 {
    machine::hwid()
}

/// The host double's [`hwid`] for the calling thread from now on (tests only).
#[cfg(not(target_os = "none"))]
pub fn set_hwid(id: u64) {
    machine::set_hwid(id);
}

/// `cpu_wfi()`: the running CPU waits for an interrupt (arm64's `wfi`; on the host a
/// spin-loop hint): the idle and halt loops' wait (`cpu_idle_cycle_fcn`,
/// `cpu_suspend_cycle_fcn`).
pub fn cpu_wfi() {
    machine::cpu_wfi();
}

/// `bus_space_barrier(9)`, whatever the range and the direction: every memory access of the
/// caller, device registers among them, completes before any after it. arm64's `dsb sy`, which
/// is all its `bus_space_barrier` is; amd64's `mfence`, the strongest of the three its own
/// chooses from. Nothing in it is about a CPU's start: `hal::cpu::start`'s handshake uses it too.
pub fn barrier() {
    machine::barrier();
}

/// `cpu_number()`: the running CPU's index (0 before [`set_current`]).
#[inline]
pub fn cpu_number() -> usize {
    curcpu().number()
}

/// `curcpu()` as a word: distinct for every CPU, never 0 (a core's address).
#[inline]
pub(crate) fn curcpu_word() -> usize {
    curcpu().word()
}

/// `spc_spinning += delta`: the running CPU spins for a lock (1), or stopped (-1). A count for
/// the statistics clock and the scheduler's estimate: no lock and no reference rests on it.
#[inline]
pub fn spinning(delta: isize) {
    let s = &curcpu().spinning;
    if delta >= 0 {
        s.fetch_add(delta.unsigned_abs() as u32, Ordering::Relaxed);
    } else {
        s.fetch_sub(delta.unsigned_abs() as u32, Ordering::Relaxed);
    }
}

/// The machine's interrupts masked on this CPU (`intr_disable()`) until the guard drops
/// (`intr_restore(s)` of the state it saved). Not `Send`: the state is this CPU's.
#[must_use = "dropping the guard at once restores the interrupts"]
pub struct IntrGuard {
    /// The interrupt state `intr_disable` saved (arm64: `DAIF`).
    saved: u64,
    _not_send: PhantomData<*const ()>,
}

/// `intr_disable()`: masks the machine's interrupts on this CPU (arm64: IRQ and FIQ) until
/// the guard drops, which restores the state saved here.
#[inline]
pub fn intr_disable() -> IntrGuard {
    IntrGuard {
        saved: machine::intr_disable(),
        _not_send: PhantomData,
    }
}

impl Drop for IntrGuard {
    #[inline]
    fn drop(&mut self) {
        machine::intr_restore(self.saved);
    }
}

/// `intr_enable()`: unmasks the machine's interrupts on this CPU (arm64: IRQ and FIQ): a
/// controller's attach once its distributor is set up (`ampintc_attach`), the IRQ dispatch
/// around its handlers ([`crate::cpu::intr::unmasked`]). A guard alive meanwhile restores
/// the state it saved at its drop.
#[inline]
pub fn intr_enable() {
    machine::intr_enable();
}

/// Whether this CPU's interrupts are masked: amd64's idle loop refuses to wait then. On the host
/// double (each test thread's own mask, which `intr_disable`, `intr_enable` and the guards move) it
/// is for the tests of the interrupt paths, `hal`'s and the kernel's controllers'. arm64's build has
/// none.
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub fn intr_masked() -> bool {
    machine::intr_masked()
}

/// `s = intr_disable()` for a holder that keeps the state beyond one scope: the debugger's
/// mutex (`crate::sync::mutex::DbMutex`), entered and left by separate calls on its owner, which
/// alone stores and reads the state.
#[inline]
pub(crate) fn intr_disable_raw() -> u64 {
    machine::intr_disable()
}

/// `intr_restore(s)` of a state [`intr_disable_raw`] returned on this CPU (`DbMutex::leave`,
/// with what its owner's `enter` stored).
#[inline]
pub(crate) fn intr_restore_raw(s: u64) {
    machine::intr_restore(s);
}

/// `ci_mutex_level += delta` under `DIAGNOSTIC`.
#[cfg(feature = "diagnostic")]
pub(crate) fn mutex_level(delta: i32) {
    curcpu().add_mutex_level(delta);
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::boxed::Box;
    use std::thread;

    use super::*;
    use crate::cpu::past_caring;

    #[test]
    fn each_test_thread_is_a_cpu_of_its_own() {
        let me = curcpu();
        assert!(me.number() < MAXCPUS);
        assert_ne!(curcpu_word(), 0);
        assert!(core::ptr::eq(me, curcpu()));
        let other = thread::spawn(curcpu_word).join().unwrap();
        assert_ne!(other, curcpu_word());
        assert!(!past_caring());
        assert_eq!(ncpus(), MAXCPUS);
    }

    /// A CPU's state is found by its number, so no two live threads have the same one, however
    /// many threads there have been: one that has a witness of the kernel lock out is not
    /// taken for another that releases its own. Nor is one taken for a CPU that a test attached.
    #[test]
    fn no_two_live_threads_are_the_same_cpu() {
        use crate::sync::klock::{kernel_lock, kernel_unlock, witness};
        kernel_lock();
        let w = witness();
        let mine = cpu_number();
        // A number that a thread had and gave back, below those the tests attach.
        let number = || thread::spawn(cpu_number).join().expect("a thread");
        let theirs = core::iter::repeat_with(number).find(|&n| n < 100);
        let theirs = theirs.expect("a number");
        attach(Box::leak(Box::new(CpuCore::new())), theirs);
        for _ in 0..2 * MAXCPUS {
            let other = thread::spawn(|| {
                kernel_lock();
                kernel_unlock();
                cpu_number()
            });
            let other = other.join().expect("its lock is its own");
            assert!(other != mine && other != theirs, "{other}");
        }
        drop(w);
        kernel_unlock();
    }

    #[test]
    fn the_hardware_id_is_the_calling_threads() {
        assert_eq!(thread::spawn(hwid).join().unwrap(), 0);
        set_hwid(0x8000_0102);
        assert_eq!(hwid(), 0x8000_0102);
        let other = thread::spawn(|| {
            set_hwid(3);
            hwid()
        })
        .join()
        .unwrap();
        assert_eq!(other, 3);
        assert_eq!(hwid(), 0x8000_0102);
    }

    #[test]
    fn a_core_installed_on_a_thread_answers_there() {
        let core: &'static CpuCore = Box::leak(Box::new(CpuCore::new()));
        let seen = thread::spawn(move || {
            set_current(core);
            curcpu_word()
        })
        .join()
        .unwrap();
        assert_eq!(seen, core.word());
        assert_ne!(curcpu_word(), core.word());
    }

    #[test]
    fn attached_cores_are_found_by_number() {
        let core: &'static CpuCore = Box::leak(Box::new(CpuCore::new()));
        attach(core, MAXCPUS - 1);
        assert_eq!(core.number(), MAXCPUS - 1);
        assert!(by_number(MAXCPUS - 1).is_some_and(|c| core::ptr::eq(c, core)));
        assert!(cores().any(|c| core::ptr::eq(c, core)));
        assert!(by_number(MAXCPUS).is_none());
    }

    #[test]
    #[should_panic(expected = "attached again as cpu")]
    fn a_core_is_attached_once() {
        let a: &'static CpuCore = Box::leak(Box::new(CpuCore::new()));
        attach(a, MAXCPUS - 3);
        attach(a, MAXCPUS - 4);
    }

    #[test]
    #[should_panic(expected = "attached twice")]
    fn a_number_is_attached_once() {
        let a: &'static CpuCore = Box::leak(Box::new(CpuCore::new()));
        let b: &'static CpuCore = Box::leak(Box::new(CpuCore::new()));
        attach(a, MAXCPUS - 2);
        attach(b, MAXCPUS - 2);
    }

    #[test]
    fn the_spin_count_and_the_mutex_level_are_the_running_cpu_s() {
        let me = curcpu();
        spinning(1);
        assert_eq!(me.spinning(), 1);
        spinning(-1);
        assert_eq!(me.spinning(), 0);
        me.add_mutex_level(2);
        assert_eq!(me.mutex_level(), 2);
        me.reset_mutex_level();
        assert_eq!(me.mutex_level(), 0);
        me.set_want_resched(1);
        assert_eq!(me.want_resched(), 1);
        me.set_want_resched(0);
    }

    /// The host: a core runs on one host thread at a time; another thread's install is
    /// refused while the first holds it, and taken once that thread is gone.
    #[test]
    fn a_core_runs_on_one_host_thread() {
        let core: &'static CpuCore = Box::leak(Box::new(CpuCore::new()));
        let (hold_tx, hold_rx) = std::sync::mpsc::channel::<()>();
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        let holder = thread::spawn(move || {
            set_current(core);
            hold_tx.send(()).unwrap();
            go_rx.recv().unwrap();
        });
        hold_rx.recv().unwrap();
        let refused =
            thread::spawn(move || std::panic::catch_unwind(|| set_current(core)).is_err())
                .join()
                .unwrap();
        assert!(refused);
        go_tx.send(()).unwrap();
        holder.join().unwrap();
        let seen = thread::spawn(move || {
            set_current(core);
            curcpu_word()
        })
        .join()
        .unwrap();
        assert_eq!(seen, core.word());
    }
}
/* </TESTS> */

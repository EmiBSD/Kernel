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
/* </LICENSES> */

/* <CODE> */
//! The part of a thread the machine reaches by offset: `struct proc`'s `p_stat`, `p_cpu`,
//! `p_addr` and `p_md`, which both machines' context switch, syscall entry and exception
//! return read and write from assembly (`genassym.cf`'s `P_STAT`, `P_CPU`, `P_ADDR`,
//! `P_MD_ASTPENDING`, and amd64's `P_MD_REGS`, `P_MD_FLAGS`); and since N4.5a the
//! machine-independent half of the context switch: the scheduler's lock and its hold, the
//! chosen thread's token, `cpu_switchto`, `cpu_fork`'s and the trampoline's halves, and
//! `curproc`.
//!
//! Upstream: sys/arch/arm64/arm64/cpuswitch.S @ 3ce1f3f79392
//! LZ: sys/arch/arm64/arm64/cpuswitch.rs@3c62ede68802
//!
//! The kernel's thread (`kernel::proc::Thread`) is `#[repr(C)]` with a [`MachineSlot`] as
//! its first field, so a thread's address is its slot's: `ci_curproc` keeps holding the
//! thread, as `CPUVAR(CURPROC)` and `CI_CURPROC` do, and the assembly's offsets are
//! `offset_of!(MachineSlot, field)`, the same whether the code naming them is `bsd`'s or
//! `hal`'s, which cannot name the kernel's type. The machine halves of the switch are
//! `arch/<machine>/switch.rs` (arm64's; the host refuses a switch until its double).
//!
//! ## Redesign
//! - The four members are atomics: the switch writes `p_stat` (`SONPROC`) and `p_cpu` while
//!   `mi_switch` holds `sched_lock` but cannot present a witness from assembly, `signotify`
//!   reads `p_cpu` from another CPU without the lock (`cpu_unidle(p->p_cpu)`), and `sysctl`
//!   and ddb read `p_stat` unlocked. `cpu` holds the `cpu_info` word the switch stores
//!   (`hal::cpu::CpuCore::word`); `addr` the u-area's address, 0 before `cpu_fork` (an
//!   `Option` of a word would put a discriminant where the assembly reads the address).
//! - N4.2 writes the struct and its constructor only; N4.5 moves the switch, the trampoline
//!   and `cpu_fork` here (`hal::cpu::thread`). amd64's `Mdproc` is N10's (decision 44): this file
//!   names arm64's and the host's.
//! - N4.5a: `sched_lock`, the scheduler's mutex the C keeps in `sched_bsd.c`, is
//!   [`SCHED_LOCK`], a [`SharedMutex`] at `IPL_SCHED` whose guard is a [`SchedHold`]: the
//!   witness of the scheduler's queues (`hal::sync::rwlock::Witness`, `Exclusive`, `Divisible` by
//!   delegation to the guard). The C hands the lock from the thread that switches away to
//!   the one switched to: the mutex is the CPU's (its owner word names the CPU, not a
//!   thread), the old thread's frame keeps its hold dormant across the switch, and the new
//!   thread releases the lock with its own hold, the one it kept when it switched away, or a
//!   new thread's adopted one ([`SchedHold::adopt`], `proc_trampoline_mi`). The level to
//!   restore lives in each thread's hold (the guard keeps it), so nothing swaps it around the
//!   switch, where the C saves and puts back `MUTEX_OLDIPL(&sched_lock)`.
//! - N4.5a: [`Next`] names the thread a switch goes to, made under the hold from the thread
//!   pinned (`sched_chooseproc`'s result): two addresses and the generation of the hold it
//!   was made under (one relaxed add per lock, checked always since the closing review), which the switch compares (a token kept across
//!   an unlock is refused). [`ThreadLayout`] is what a thread type gives the switch: its
//!   slot. One thread type per kernel: the first one named is the only one accepted (a
//!   `TypeId` compared), so an address a switch stored is turned back into that type alone.
//! - Decision 56 (E1, the way out): the exit gate (`hal::cpu::usertrap`) reads the running
//!   thread's slot without the thread's type (`with_current_slot`, one `unsafe` resting on
//!   `slot_of`'s check at every store of `ci_curproc`), as `do_ast` reads
//!   `ci_curproc->p_md.md_astpending` by offset. The non-generic shape, and so the one
//!   `unsafe`, is for E2: there the loop runs behind the kernel's `dyn` door that `entry`
//!   calls (it cannot name the glue), and a gate generic over the thread type would cost an
//!   indirect call on every exit of a user interrupt until N9; in E1 the gate's only caller
//!   (`kernel::trap::user_exit`, a thread's first exit) is generic. `cpu_fork`'s `stack`, `tcb` and the
//!   child's return travel as a [`UserStart`]; the host's slot keeps an `md_astpending` (in
//!   its padding) so the kernel's loop runs in its tests.
//! - N9.10: the slot has a handle of the thread's pmap ([`set_space`]), where the C's switch
//!   follows `p->p_vmspace->vm_map.pmap` and the thread's own handle of its address space is
//!   under its process's lock, which a switch cannot take. [`Next::of`] reads it and the switch
//!   is given the address, with no call out of `hal`; a fork, an exec and an exit pay for it
//!   one uncontended lock and one reference more. 16 bytes a thread: the cell's key is a type.
//! - N9.8a: [`OwnSlot`], a value of a thread's that the thread alone reads and that costs it no
//!   lock (`p_vmspace`, which the C reads at every system call and user fault with one load),
//!   and [`current_pin_of`], the running thread pinned from a plain borrow of it.
//!   [`set_current_static`] takes the scheduler's lock for the thread it makes current, so
//!   that no writer of a thread not running yet ([`set_space`]) can cross it, and on the machine
//!   refuses one that sleeps or waits for a CPU (past caring neither: E8). Nobody else reads
//!   the slot: the scheduler, which weighs threads that wait for a CPU by their resident pages,
//!   asks the machine slot's pmap under its own lock ([`resident_count`]). N9.10's `set_pmap`
//!   is part of [`set_space`], the one writer of both.
//! - N8.9d: [`read_regs`], `process_read_regs` and `process_read_fpregs` of
//!   `process_machdep.c` in one answer, and [`PACMASK`], for the core dumps' register notes.
//!   The C's comment ("the process is stopped at the time read_regs is called") is a check:
//!   a thread that runs, or whose context is not live, has no registers to give.
//!
//! ## Soundness of the switch's tokens
//!
//! The premises the switch rests on (the reviewer's E, brief section 12), each upheld by the
//! kernel's scheduler (`kernel::sched`) and checked where a check is cheap:
//! - E1: a hold dormant in a suspended frame is resumed only by a switch made under the lock,
//!   so the frame that continues finds the lock held by the CPU it continues on, which the
//!   hold then releases ([`SchedHold`] holds no CPU: the mutex's owner word is the CPU that
//!   holds the lock when the hold drops).
//! - E2: a thread's memory is not freed while it is some CPU's current thread: the kernel's
//!   pool of threads refuses to free one (`BoxPool::init_checked`'s release check), after
//!   the thread's last switch away updated the CPU's current thread. A borrow of the current
//!   thread ([`with_current`]) spans the thread's own switches (its frame is suspended, not
//!   gone), and its box is dropped only by the reaper after `sched_exit`'s switch away, when
//!   no CPU runs it.
//! - E3: a thread on a run queue is never freed (its queue entry's drop panics while it is
//!   linked), and the thread a [`Next`] names was taken off a queue under the hold the switch
//!   is made under (the generation, compared always), so the addresses it holds are alive
//!   when the switch uses them.
//! - E4: a slot's `p_addr` (`MachineSlot::addr`) is 0 or the address of a u-area the slot
//!   owns: set only from 0, by [`MachineSlot::install_uarea`] with a [`UArea`] (minted by the
//!   registered [`UAreaMemory`] provider alone, under its contract, `sys/hal/mem/trust.rs`) or by
//!   [`boot_uarea`] with `hal`'s own `proc0` u-area; cleared only by
//!   [`MachineSlot::take_uarea`], under [`SCHED_LOCK`], for a thread with no live context
//!   (E6), which gives the memory back to its owner. `hal` writes through it
//!   ([`thread_setup`], [`thread_restart`]) only under the scheduler's hold, for a thread
//!   with no live context (E6), and reads
//!   the pcb of a thread that runs here, that the switch takes (the machine's switch refuses
//!   a thread without a u-area) or, under the lock, that no CPU runs ([`tcb_get`],
//!   [`read_regs`]); no safe function stores a caller's address there. `p_cpu` is
//!   compared, never followed.
//! - E5 (with K1 of the closing review): the running CPU's core (`TPIDR_EL1` on arm64) is
//!   installed once per CPU (`hal::cpu::set_current` refuses another core once one is
//!   installed). `curproc` and `curpcb` of a CPU that runs a thread change only by the
//!   switch: `ci_curpcb` is written by the switch (the new thread's u-area pcb), by
//!   [`boot_uarea`] (`proc0`'s, `hal`'s static) and cleared at a CPU's start by the
//!   machine's `clear_current_pcb`, only while `curproc` is null; `ci_curproc` by the switch
//!   and by [`set_current_static`], which takes a thread only on a CPU running none
//!   (`curproc` null, or the same thread again) and which no other CPU runs, past caring
//!   apart (E8's exception). So no safe call rewrites them under a
//!   running thread (whose context `switch_to` would then save elsewhere, or whose stack
//!   `take_uarea` would free), no caller-chosen address reaches either, and the switch checks
//!   both (`curproc` is the old thread, and on the machine `curpcb` its pcb). Not covered: a
//!   CPU that is suspended and resumed (`cpu_resume_secondary`, `unported!` in `bsd`'s
//!   arm64 `cpu.rs`): the C clears `curproc` and rebuilds a live idle frame on wake-up
//!   (arm64 `cpu.c` `cpu_init_secondary`, for power-up and wake-up alike), which
//!   `set_current_static` and E6 refuse; the port of the resume adds a `hal` "CPU powered
//!   down" reset of the core and the idle thread's context first.
//! - E6 (K2 of the closing review): a u-area is given back, or its first frames built, only
//!   while no context of its thread lives on it. The slot's context state says so in O(1):
//!   none, then fresh (`thread_setup`/`thread_restart`, refused for a live or dead thread),
//!   then live (a `Next` made of it, or `set_current_static`, which on the machine refuses one
//!   that is live already and not this CPU's own: it sleeps or is queued, with frames of its
//!   own; E8 names the exception), then dead (`exit_to_idle` from
//!   it, under the hold, so the lock's release on the next thread comes after this CPU left
//!   its stack). `take_uarea` refuses a live context (running, or suspended in a switch:
//!   frames, and pinned and linked items, are on that stack); `Next::of` refuses a dead
//!   thread, and on the machine one with no context; `install_uarea` refuses a thread with
//!   one. Premise: `sched_exit`'s caller leaves nothing pinned and linked on its stack (it
//!   never returns; the C's `exit1` holds nothing either), as the C frees the u-area only in
//!   the reaper after `exit2` (kern_exit.c:494) and runs `cpu_fork` on an `SIDL` child alone.
//! - E7: a slot's `pmap` is the thread's counted handle, reached only through a hold of
//!   [`SCHED_LOCK`] and written by [`set_space`] alone, and a slot is dropped only with its
//!   thread (E2, E3). A [`Next`]'s address comes from that handle under the hold the switch is
//!   made under (the generation, compared), so the handle is still there when the switch
//!   loads the pmap: whoever replaces it needs the lock. While the
//!   thread runs on the pmap nobody else takes the handle away (`set_space` refuses a thread
//!   that is queued, asleep or running elsewhere); and when the thread itself changes it, the
//!   old pmap is still the CPU's until the new one is loaded: its last handle's drop before
//!   that is `panic(9)` (the arm64 backend's `release` asks every CPU's record), whatever the
//!   callers do.
//! - E8: an [`OwnSlot`] inside a thread is read by that thread alone, while it runs, and
//!   written by [`set_space`] alone, under [`SCHED_LOCK`]: by the thread itself while it runs
//!   with none of its loans out, or by anybody while the thread has no context yet or is dead
//!   (E6). One thread runs on one CPU at a time (two would share its kernel stack: a `Next`
//!   is made of a thread taken off a queue, E3, and [`set_current_static`] refuses, under the
//!   lock, one that another CPU runs), and a thread that runs has a live context: whoever
//!   makes it run marks it so under the lock first. So a reader and a writer are never two
//!   CPUs at once. On the thread's own CPU only an interrupt comes between two of its instructions, and it
//!   ends before the thread goes on: it finds the loans as they are and leaves them so, or
//!   finds the slot being written and is `panic(9)` (the statistics clock, which reads one,
//!   is kept out by the lock's level). A thread that sleeps with a loan out keeps it: nobody
//!   else reads or writes the slot meanwhile. One that dies with a loan out took the frame
//!   that had it along (E6's premise: it left nothing of its stack to others): the count
//!   goes with the thread, and the writer that finds it dead does not ask for it.
//!
//!   The exception to this, to E5's "which no other CPU runs" and to E6's refusal of a live
//!   thread: past caring (`hal::cpu::past_caring`, a panic or ddb, the trust boundary of
//!   `hal::cpu::set_panicking`) [`set_current_static`] takes no lock and refuses only a dead
//!   thread. Its one caller there is ddb's `boot` typed on a CPU that runs no thread, one that
//!   hatches: `proc0` becomes its current thread, as the C's plain store has it, while `proc0`
//!   sleeps or another CPU runs it. The lock may be the one that a stopped CPU, or this one,
//!   holds for ever. It harms nothing there. The other CPUs are stopped in ddb. This one goes
//!   to `boot(9)`, which never returns, and it cannot leave `proc0` for another thread, whose
//!   context it would save over the real one: [`switch_to`] finds that `curpcb` is not
//!   `proc0`'s. And nobody changes `proc0`'s address space any more: `main` gives it
//!   its own before the first CPU hatches. So two CPUs at most read one slot that nobody writes.

use core::any::TypeId;
use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::num::NonZeroUsize;
use core::pin::Pin;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering as AtomicOrdering};
use core::sync::atomic::{AtomicU32, Ordering, compiler_fence};

use crate::assert::hal_panic;
use crate::cpu::intr::IPL_SCHED;
use crate::cpu::usertrap::UserExit;
use crate::sync::mutex::{Mutexed, MutexedGuard, SharedMutex};
use crate::sync::once::OnceStatic;
use crate::sync::rwlock::{Guarded, SchedKey};
use crate::vm::pmap::{Pmap, PmapRef};

/// `struct mdproc`: the machine's per-thread state.
#[cfg(target_os = "none")]
pub use crate::arch::current::include::proc::Mdproc;

/// `struct reg` and `struct fpreg` (`<machine/reg.h>`): the machine's register sets.
#[cfg(target_os = "none")]
pub use crate::arch::current::include::reg::{Fpreg, Reg};
/// The host double's are arm64's.
#[cfg(not(target_os = "none"))]
pub use crate::arch::host::reg::{Fpreg, Reg};

/// `struct mdproc` of the host tests: nothing of a machine's but the thread's TCB, which a
/// machine keeps in the thread's pcb (`pcb_tcb`) and the host's double keeps here, with the
/// thread, so a new thread starts with none whatever address it reuses. (The host's
/// `md_astpending` is the slot's `astpending`, in its padding: the host thread keeps its
/// size.)
#[cfg(not(target_os = "none"))]
#[derive(Debug, Default)]
pub struct Mdproc {
    /// The host's `pcb_tcb` ([`tcb_get`], [`tcb_set`]).
    pub(crate) tcb: core::sync::atomic::AtomicUsize,
}

#[cfg(not(target_os = "none"))]
impl Mdproc {
    /// All zero.
    pub const fn new() -> Self {
        Self {
            tcb: core::sync::atomic::AtomicUsize::new(0),
        }
    }
}

/// The members of a thread the machine reaches by offset, first in the thread
/// (`#[repr(C)]`), so their offsets are the same from the thread and from the slot. Its
/// members are `hal`'s: `p_addr` is written only as E4 says, the pmap as E7 does.
#[repr(C)]
pub struct MachineSlot {
    /// `p_stat`: the thread's `S*` state (`SONPROC` stored by the switch).
    pub(crate) stat: AtomicU8,
    /// The state of the thread's context on its u-area (E6): [`CTX_NONE`] before any frame,
    /// [`CTX_FRESH`] once `thread_setup`/`thread_restart` built the first ones,
    /// [`CTX_LIVE`] from its first run (a switch to it, `set_current_static`), [`CTX_DEAD`]
    /// once it switched away for good (`exit_to_idle`). Not the C's (a member of `hal`'s, in the
    /// padding after `p_stat`).
    pub(crate) ctx: AtomicU8,
    /// The host double's `md_astpending` ([`MachineSlot::aston`], the exit gate), in the
    /// padding before `p_cpu` (the machine's is `p_md`'s, where its assembly reads it).
    #[cfg(not(target_os = "none"))]
    pub(crate) astpending: core::sync::atomic::AtomicI32,
    /// `p_cpu`: the `cpu_info` word of the CPU the thread runs or last ran on, 0 before it
    /// first runs.
    pub(crate) cpu: AtomicUsize,
    /// `p_addr`: the address of the thread's u-area (`struct user`, whose `u_pcb` is first),
    /// 0 before `cpu_fork` (E4).
    pub(crate) addr: AtomicUsize,
    /// `p_md`.
    pub md: Mdproc,
    /// The slot's handle of the pmap the switch to the thread loads (`p_vmspace->vm_map.pmap`),
    /// under the scheduler's lock, written by [`set_space`] alone (E7). After `p_md`, so the
    /// offsets the assembly reads are the C's order's.
    pmap: Guarded<Option<PmapRef>, SchedKey>,
}

impl Default for MachineSlot {
    fn default() -> Self {
        Self::new()
    }
}

impl MachineSlot {
    /// A slot of a thread being made (`SIDL` is set by `fork1`): all zero, as a `static
    /// struct proc` holds.
    pub const fn new() -> Self {
        Self {
            stat: AtomicU8::new(0),
            ctx: AtomicU8::new(CTX_NONE),
            #[cfg(not(target_os = "none"))]
            astpending: core::sync::atomic::AtomicI32::new(0),
            cpu: AtomicUsize::new(0),
            addr: AtomicUsize::new(0),
            md: Mdproc::new(),
            pmap: Guarded::new_sched(None),
        }
    }

    /// The address of the pmap whose handle the slot keeps, null when it has none, for the
    /// switch made under `h` (E7). Not generic, so it is compiled here, where the cell's check
    /// folds away.
    fn pmap_of(&self, h: &SchedHold) -> *const Pmap {
        self.pmap
            .get(h)
            .as_ref()
            .map_or(core::ptr::null(), PmapRef::as_ptr)
    }

    /// `p_stat`.
    #[inline]
    pub fn stat(&self) -> u8 {
        self.stat.load(AtomicOrdering::Relaxed)
    }

    /// `p_stat = s`.
    #[inline]
    pub fn set_stat(&self, s: u8) {
        self.stat.store(s, AtomicOrdering::Relaxed);
    }

    /// `p_cpu` as the `cpu_info` word the switch stores: compared, never followed (E4).
    #[inline]
    pub fn cpu_word(&self) -> usize {
        self.cpu.load(AtomicOrdering::Relaxed)
    }

    /// `p_cpu = ci` as a CPU's word (`hal::cpu::CpuCore::word`).
    #[inline]
    pub fn set_cpu_word(&self, w: usize) {
        self.cpu.store(w, AtomicOrdering::Relaxed);
    }

    /// `p_addr` as a word (0: no u-area): compared or followed by its owner's code only.
    #[inline]
    pub fn addr_word(&self) -> usize {
        self.addr.load(AtomicOrdering::Relaxed)
    }

    /// `p->p_addr = uaddr` of `thread_new`: the slot takes `u` for good (until
    /// [`take_uarea`](Self::take_uarea)). Panics when the slot has one already, or for a
    /// thread whose context exists already (not [`CTX_NONE`]).
    pub fn install_uarea(&self, u: UArea) {
        if self.ctx.load(AtomicOrdering::Acquire) != CTX_NONE {
            hal_panic(format_args!("p_addr: the thread has a context already"));
        }
        let va = u.into_word();
        if self
            .addr
            .compare_exchange(0, va, AtomicOrdering::AcqRel, AtomicOrdering::Relaxed)
            .is_err()
        {
            hal_panic(format_args!("p_addr: the thread has a u-area already"));
        }
    }

    /// The reaper's `uvm_uarea_free(p)` and `p->p_addr = NULL`: the u-area given back, its
    /// owner's to free (drop), for a thread with no live context on it (E6: never run, only
    /// set up, or dead after its last switch away), under the scheduler's lock so no switch to
    /// or away from the thread is half made (E4); `None` for a slot without one. Panics for a
    /// thread whose context lives (running or suspended: frames of it are on the u-area) and
    /// for `proc0`'s static u-area, before anything changes.
    pub fn take_uarea(&self) -> Option<UArea> {
        let h = sched_lock();
        if self.ctx.load(AtomicOrdering::Acquire) == CTX_LIVE {
            hal_panic(format_args!("uvm_uarea_free: the thread's context lives"));
        }
        if self.addr_word() == crate::arch::current::switch::boot_uarea_word() {
            hal_panic(format_args!("uvm_uarea_free: proc0's u-area"));
        }
        let va = self.addr.swap(0, AtomicOrdering::AcqRel);
        drop(h);
        let va = NonZeroUsize::new(va)?;
        Some(UArea { va })
    }

    /// The context's state ([`CTX_NONE`], [`CTX_FRESH`], [`CTX_LIVE`], [`CTX_DEAD`]).
    #[inline]
    pub fn ctx(&self) -> u8 {
        self.ctx.load(AtomicOrdering::Acquire)
    }

    /// `aston(p)`: the thread takes an AST at its next return to user mode (arm64's
    /// `md_astpending`, which the exit gate, `hal::cpu::usertrap`, and `exception.S`'s
    /// `do_ast` read and clear); from any CPU. The host's double keeps the flag for the
    /// gate the kernel's tests pass.
    #[inline]
    pub fn aston(&self) {
        self.astpending().store(1, AtomicOrdering::Relaxed);
    }

    /// `md_astpending`: the machine's (`p_md`'s, which `exception.S` reads by offset), or
    /// the host double's.
    #[inline]
    pub(crate) fn astpending(&self) -> &core::sync::atomic::AtomicI32 {
        #[cfg(target_os = "none")]
        let a = &self.md.md_astpending;
        #[cfg(not(target_os = "none"))]
        let a = &self.astpending;
        a
    }
}

/// The kernel's u-areas (`uvm_uarea_alloc`/`uvm_uarea_free`), registered once with
/// [`register_uarea_memory`] (the kernel's `kernel::vm::glue`; the host tests' double).
///
/// The provider's contract (`sys/hal/mem/trust.rs`): `alloc` returns `None` or the address of
/// `USPACE` bytes (the machine's) of zeroed, wired kernel memory, at least 16-byte aligned,
/// mapped and writable, that nothing else references until `free` gets that address back.
/// `hal` checks the alignment of every answer.
pub trait UAreaMemory: Sync {
    /// `uvm_uarea_alloc()`: a u-area's address, `None` when memory is short.
    fn alloc(&self) -> Option<NonZeroUsize>;
    /// `uvm_uarea_free(va)`: the contract's other half, for an address `alloc` gave.
    fn free(&self, va: NonZeroUsize);
}

/// The registered u-area provider.
static UAREA_MEMORY: OnceStatic<&'static dyn UAreaMemory> = OnceStatic::new();

/// Registers the u-area provider, once; a second registration keeps the first.
pub fn register_uarea_memory(
    m: &'static dyn UAreaMemory,
) -> Result<(), crate::bridges::AlreadyRegistered> {
    UAREA_MEMORY
        .set(m)
        .map_err(|_| crate::bridges::AlreadyRegistered("UAreaMemory"))
}

/// A thread's u-area, owned (`uvm_uarea_alloc` to `uvm_uarea_free`): from the registered
/// provider alone, so its address is never a caller's (E4). Freed on drop; a slot keeps it
/// as its `p_addr` ([`MachineSlot::install_uarea`]).
#[derive(Debug)]
pub struct UArea {
    va: NonZeroUsize,
}

impl UArea {
    /// `uvm_uarea_alloc()`: `None` when memory is short or no provider is registered yet.
    pub fn alloc() -> Option<UArea> {
        let mem = UAREA_MEMORY.get()?;
        let va = mem.alloc()?;
        if !va.get().is_multiple_of(16) {
            hal_panic(format_args!(
                "UAreaMemory: a u-area at {:#x} is not 16-byte aligned",
                va.get()
            ));
        }
        Some(UArea { va })
    }

    /// The u-area's address (what `p_addr` holds once installed).
    pub fn addr(&self) -> usize {
        self.va.get()
    }

    /// The address, the value given up to a slot that owns it from now on.
    fn into_word(self) -> usize {
        let va = self.va.get();
        core::mem::forget(self);
        va
    }
}

impl Drop for UArea {
    /// `uvm_uarea_free`.
    fn drop(&mut self) {
        match UAREA_MEMORY.get() {
            Some(mem) => mem.free(self.va),
            None => hal_panic(format_args!("uvm_uarea_free: no UAreaMemory registered")),
        }
    }
}

/// `p->p_addr = proc0paddr` (`main`, the machine's `cpu_startup`): `t`, the running thread,
/// gets `hal`'s static `proc0` u-area (E4), and this CPU's `ci_curpcb` its pcb (`curpcb =
/// &proc0paddr->u_pcb`). Again on `t`, nothing; on another thread, `panic(9)`: the static
/// u-area is one thread's.
pub fn boot_uarea<T: ThreadLayout>(t: Pin<&'static T>) {
    static CLAIMED: AtomicUsize = AtomicUsize::new(0);
    check_type::<T>();
    let slot = slot_of(t.get_ref());
    if crate::cpu::curcpu().curproc() != core::ptr::from_ref(t.get_ref()).cast::<()>() {
        hal_panic(format_args!("proc0paddr: the thread is not this CPU's"));
    }
    let va = crate::arch::current::switch::boot_uarea_word();
    let me = core::ptr::from_ref(slot).addr();
    match CLAIMED.compare_exchange(0, me, AtomicOrdering::AcqRel, AtomicOrdering::Relaxed) {
        Ok(_) => {}
        Err(owner) if owner == me => {}
        Err(_) => hal_panic(format_args!(
            "proc0paddr: proc0's u-area is another thread's"
        )),
    }
    let _ = slot
        .addr
        .compare_exchange(0, va, AtomicOrdering::AcqRel, AtomicOrdering::Relaxed);
    if slot.addr_word() != va {
        hal_panic(format_args!("proc0paddr: the thread has another u-area"));
    }
    crate::arch::current::switch::set_boot_pcb();
}

/// A thread's context state (E6): no frame on its u-area yet.
pub const CTX_NONE: u8 = 0;
/// Its first frames built (`thread_setup`, `thread_restart`), never run.
pub const CTX_FRESH: u8 = 1;
/// It ran: running now or suspended in a switch, its frames live on its u-area.
pub const CTX_LIVE: u8 = 2;
/// It switched away for good (`exit_to_idle` from it): nothing of it runs or will run.
pub const CTX_DEAD: u8 = 3;

/// What a new thread's user context starts with besides the copy of its parent's trap frame
/// (`cpu_fork`'s `stack` and `tcb`, and the child's return): what [`thread_setup`] writes
/// into the copy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UserStart {
    /// The user stack pointer, when not 0 (`__tfork(2)`'s; else the parent's).
    pub stack: usize,
    /// The TCB, when not 0 (`__tfork(2)`'s; else the parent's).
    pub tcb: usize,
    /// For a child that returns to user mode from the system call that made it
    /// (`child_return`), what that call returns in the child, written into the copied frame
    /// (decision 56's U5: the C writes it when the child first runs, `syscall.c`'s
    /// `child_return`; nothing that can read the frame sees it before, the child having
    /// never run). `None` for a thread that starts elsewhere (a kernel thread).
    pub ret: Option<crate::syscall::ChildReturn>,
}

/// What the context switch needs of a thread type: the slot the machine reaches, which the
/// kernel's thread keeps first (`#[repr(C)]`; generic, so `kernel::proc`'s tests check the offset
/// 0), so the thread's
/// address is the slot's for the assembly that reads `ci_curproc` by offset).
pub trait ThreadLayout: Sync + 'static {
    /// The thread's [`MachineSlot`].
    fn machine(&self) -> &MachineSlot;
}

/// `t`'s slot, checked to be its own and first (`ThreadLayout` is a safe trait: an
/// implementation could name another value's slot): the slot's address must be the thread's,
/// which `ci_curproc` holds and the assembly reads by offset. One address compare; `panic(9)`
/// otherwise.
#[inline]
fn slot_of<T: ThreadLayout>(t: &T) -> &MachineSlot {
    let slot = t.machine();
    if core::ptr::from_ref(slot).addr() != core::ptr::from_ref(t).addr() {
        hal_panic(format_args!(
            "ThreadLayout: the slot is not the thread's first member"
        ));
    }
    slot
}

/// [`OwnSlot::loans`] while the slot is being written.
const WRITING: u32 = u32::MAX;

/// A value of type `V` that its thread, a `T`, owns, inside the thread (`p->p_vmspace`): read
/// by the thread itself while it runs, with no lock and no atomic read-modify-write
/// ([`with`](Self::with)), and changed by [`set_space`] alone (E8). Another thread that wants
/// the value asks who shares it (a process's own handle, under its lock), never the slot:
/// that is `panic(9)`.
///
/// The type names the thread's so that a slot has one owner: a `T` cannot be inside another
/// `T`, so the slot is among the bytes of one `T` at most.
pub struct OwnSlot<T, V> {
    /// The value.
    value: UnsafeCell<Option<V>>,
    /// How many [`with`](Self::with) of the thread are under way (they nest: a fault or an
    /// interrupt inside one), or [`WRITING`]. Only its thread touches it while it runs, so
    /// it is loaded and stored, never exchanged.
    loans: AtomicU32,
    /// The owner's type; a slot keeps no thread, so it is `Send` and `Sync` as `V` says.
    owner: PhantomData<fn(&T)>,
}

// SAFETY: a shared slot gives another thread two things, and `V` allows both: a `&V`, lent by
// the owner's `with` to a closure that may share it for the closure's time (`V: Sync`), and the
// value itself, taken out by whoever calls `set_space` on a thread not running, or put in for
// it (`V: Send`). The cell behind them is never read and written at once: E8, which `with` and
// `set_space` check, each at its access. `loans` is an atomic.
unsafe impl<T, V: Send + Sync> Sync for OwnSlot<T, V> {}

impl<T: ThreadLayout, V> OwnSlot<T, V> {
    /// A slot with nothing in it (a thread being made).
    pub const fn empty() -> Self {
        Self {
            value: UnsafeCell::new(None),
            loans: AtomicU32::new(0),
            owner: PhantomData,
        }
    }

    /// The value, for `f`, of the slot of `t`, the running thread (`None`: nothing was put
    /// there). It may sleep, fault and be interrupted inside `f`, and nest; it cannot change
    /// the slot there. `panic(9)` for a slot that is not `t`'s, or a `t` that does not run here.
    #[inline]
    pub fn with<R>(&self, t: &T, f: impl FnOnce(Option<&V>) -> R) -> R {
        self.check_inside(t);
        if !runs_here(t) {
            hal_panic(format_args!("OwnSlot: read by another thread"));
        }
        let _loan = Loan::take(&self.loans);
        // SAFETY: nobody writes the cell while this reference lives (E8). The slot is among
        // `t`'s bytes (`check_inside`), so `t` is its one owner (no `T` is inside a `T`), and
        // `t` is the thread this code runs on (`runs_here`).
        // The writer is `set_space`: another CPU's refuses `t`, whose context lives, for as
        // long as it runs or sleeps in `f`; this thread's own refuses while the loan taken
        // just above is counted, which is until `f` has returned or unwound; and one under way
        // when this began (this is an interrupt's code, over it) made `Loan::take` panic. `f`
        // is given the reference for a lifetime of its own choosing, so it cannot leave with
        // it. If `f` never returns, the thread is dead and so is every user of the reference.
        // The slot outlives it: `self` is borrowed for the call.
        let value = unsafe { &*self.value.get() };
        f(value.as_ref())
    }

    /// Checks that the slot is inside `t`: its first byte is one of `t`'s, and two values that
    /// are both alive and not empty overlap only when one is inside the other.
    #[inline]
    fn check_inside(&self, t: &T) {
        let at = core::ptr::from_ref(self)
            .addr()
            .wrapping_sub(core::ptr::from_ref(t).addr());
        if at >= size_of::<T>() {
            hal_panic(format_args!("OwnSlot: the slot is not the thread's"));
        }
    }
}

impl<T, V> core::fmt::Debug for OwnSlot<T, V> {
    /// The loans alone: the value is its thread's.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OwnSlot")
            .field("loans", &self.loans)
            .finish_non_exhaustive()
    }
}

/// One loan of an [`OwnSlot`], counted from [`Loan::take`] to its drop, on a panic's way out
/// too.
struct Loan<'a>(&'a AtomicU32);

impl<'a> Loan<'a> {
    /// Counts a loan of the running thread's; `panic(9)` while the slot is being written.
    #[inline]
    fn take(loans: &'a AtomicU32) -> Self {
        let n = loans.load(Ordering::Relaxed);
        if n >= WRITING - 1 {
            hal_panic(format_args!("OwnSlot: read while it is being written"));
        }
        loans.store(n + 1, Ordering::Relaxed);
        // The count is there before the value is read, for an interrupt on this CPU: it is
        // the compiler alone that could swap the two.
        compiler_fence(Ordering::SeqCst);
        Loan(loans)
    }
}

impl Drop for Loan<'_> {
    #[inline]
    fn drop(&mut self) {
        // The value's last use comes before the count says so (as above).
        compiler_fence(Ordering::SeqCst);
        // Loans end in the order opposite to their taking, so this is what `take` found.
        self.0
            .store(self.0.load(Ordering::Relaxed) - 1, Ordering::Relaxed);
    }
}

/// `SCHED_LOCK`: the scheduler's mutex (`sched_lock`), at `IPL_SCHED` from its making (the
/// C's `SCHED_LOCK_INIT` in `main`). It keeps the run and sleep queues and the threads'
/// `[S]` members; it is held across the context switch (the module's notes).
pub static SCHED_LOCK: SharedMutex = Mutexed::new(IPL_SCHED, ());

/// The generation of [`SCHED_LOCK`]'s holds: bumped by every
/// [`sched_lock`], recorded by a [`Next`] and compared by the switch.
static GENERATION: AtomicU32 = AtomicU32::new(0);

/// The thread type of this kernel: the first one a token named (see [`ThreadLayout`]).
static THREAD_TYPE: OnceStatic<TypeId> = OnceStatic::new();

/// The proof of holding [`SCHED_LOCK`] (`SCHED_LOCK()` ... `SCHED_UNLOCK()`), the scheduler's
/// witness; its drop releases the lock and restores the level its taking raised. Not `Send`:
/// it stays with the thread that holds it, across the switch (the module's notes, E1).
#[must_use = "dropping the hold at once releases the scheduler lock"]
pub struct SchedHold {
    /// Released by its drop; of [`SCHED_LOCK`] always ([`sched_lock`], `SchedHold::adopt`).
    _guard: MutexedGuard<'static, ()>,
}

impl SchedHold {
    /// The hold of a thread that did not take the lock: a new thread's first instructions,
    /// with the lock the switch to it kept (`proc_trampoline_mi`'s `mtx_leave`). Restores no
    /// level. Panics unless this CPU holds the lock.
    pub(crate) fn adopt() -> SchedHold {
        SchedHold {
            _guard: SCHED_LOCK.adopt(),
        }
    }

    /// The generation this hold was taken in.
    #[allow(
        clippy::unused_self,
        reason = "the generation is read through a hold so that only the holder of the scheduler lock can ask for it"
    )]
    fn generation(&self) -> u32 {
        GENERATION.load(Ordering::Relaxed)
    }
}

/// `SCHED_LOCK()`: takes the scheduler's lock (spinning while another CPU holds it), raising
/// the level to `IPL_SCHED`.
#[inline]
pub fn sched_lock() -> SchedHold {
    let g = SCHED_LOCK.lock();
    GENERATION.fetch_add(1, Ordering::Relaxed);
    SchedHold { _guard: g }
}

/// `SCHED_LOCK_ASSERT_LOCKED()`'s test: this CPU holds the scheduler's lock (or the kernel is
/// past caring, as `mtx_owned`).
#[inline]
pub fn sched_locked() -> bool {
    SCHED_LOCK.owned()
}

/// `SCHED_ASSERT_UNLOCKED()`'s test: this CPU does not hold the scheduler's lock (or the kernel is past
/// caring: [`Mutexed::unowned`]).
#[inline]
pub fn sched_unlocked() -> bool {
    SCHED_LOCK.unowned()
}

/// Accepts `T` as this kernel's thread type: the first type named is recorded, any other is
/// `panic(9)` (one thread type per kernel: an address stored by a switch of one type is never
/// read back as another).
#[inline]
pub(crate) fn check_type<T: 'static>() {
    let want = TypeId::of::<T>();
    let have = if let Some(t) = THREAD_TYPE.get() {
        *t
    } else {
        // A race of two first users records one of them; the other is compared below.
        let _ = THREAD_TYPE.set(want);
        match THREAD_TYPE.get() {
            Some(t) => *t,
            None => want,
        }
    };
    if have != want {
        hal_panic(format_args!(
            "hal::cpu::thread: a second thread type ({})",
            core::any::type_name::<T>()
        ));
    }
}

/// The thread a switch goes to (`sched_chooseproc`'s result): made under the scheduler's hold
/// from the thread, pinned, before it leaves its queue; consumed by the switch made under the
/// same hold (E3). Not `Send`, not `Clone`.
#[must_use = "a chosen thread is switched to"]
pub struct Next {
    /// The thread, with its provenance.
    thread: NonNull<()>,
    /// Its slot.
    slot: NonNull<MachineSlot>,
    /// The pmap its slot keeps (E7), null when it has none.
    pmap: *const Pmap,
    /// The hold's generation.
    generation: u32,
}

impl Next {
    /// `t`, chosen under `h`.
    pub fn of<T: ThreadLayout>(h: &SchedHold, t: Pin<&T>) -> Next {
        check_type::<T>();
        let t = t.get_ref();
        let slot = slot_of(t);
        // E4: the switch reads the pcb at `p_addr`; a thread without a u-area is refused here,
        // under the hold the switch is made under, so no `take_uarea` comes between (the
        // host's switch double reads none).
        if cfg!(target_os = "none") && slot.addr_word() == 0 {
            hal_panic(format_args!("cpu_switchto: the thread has no u-area"));
        }
        // E6: a dead thread never runs again, and on the machine a thread runs only from the
        // frames `thread_setup`/`thread_restart` built or a switch away saved (the host's
        // tests choose bare threads off their queues). Chosen, its context lives.
        match slot.ctx() {
            CTX_DEAD => hal_panic(format_args!("cpu_switchto: the thread is dead")),
            CTX_NONE if cfg!(target_os = "none") => {
                hal_panic(format_args!("cpu_switchto: the thread has no context"))
            }
            _ => slot.ctx.store(CTX_LIVE, AtomicOrdering::Release),
        }
        Next {
            thread: NonNull::from(t).cast(),
            slot: NonNull::from(slot),
            pmap: slot.pmap_of(h),
            generation: h.generation(),
        }
    }

    /// The thread's address (what `ci_curproc` will hold), compared, never followed.
    pub fn thread_addr(&self) -> usize {
        self.thread.addr().get()
    }

    /// The thread's slot address.
    #[cfg(test)]
    pub(crate) fn slot_addr(&self) -> usize {
        self.slot.addr().get()
    }

    /// Checks that `h` is the hold this token was made under: a token kept
    /// across an unlock and a new lock is `panic(9)`.
    #[inline]
    pub(crate) fn check(&self, h: &SchedHold) {
        if self.generation != h.generation() {
            hal_panic(format_args!(
                "switch: a Next of generation {} under hold {}",
                self.generation,
                h.generation()
            ));
        }
    }
}

/// `process_get_pacmask`: the bits of a user pointer the machine's pointer authentication may
/// use, for the machine's note of a core dump; `None` on a machine without that note.
#[cfg(target_os = "none")]
pub const PACMASK: Option<u64> = crate::arch::current::process_machdep::PACMASK;
/// `process_get_pacmask` of the host's double.
#[cfg(not(target_os = "none"))]
pub const PACMASK: Option<u64> = crate::arch::host::switch::PACMASK;

/// The start a new thread's trampoline calls with the scheduler's hold it adopted and the
/// two words its maker gave [`thread_setup`] (the C's `proc_trampoline_mi` and `func(arg)`):
/// registered once, by `kernel::proc::fork::init` (N4.6a; `bsd`'s `fork1` registered it before).
/// A start that returns leaves for user mode, and returns the exit gate's token
/// (`hal::cpu::usertrap::UserExit`): it ran the AST loop (decision 56).
static START: OnceStatic<fn(SchedHold, usize, usize) -> UserExit> = OnceStatic::new();

/// Registers the start of new threads, once; a second registration keeps the first.
pub fn register_start(
    f: fn(SchedHold, usize, usize) -> UserExit,
) -> Result<(), crate::bridges::AlreadyRegistered> {
    START
        .set(f)
        .map_err(|_| crate::bridges::AlreadyRegistered("thread start"))
}

/// `cpu_switchto(old, next)` under the scheduler's hold `h`: the running thread `old` leaves
/// this CPU (its FP state saved, its registers and stack in its pcb) and `next` runs. Returns
/// on `old`'s stack when a switch back to it is made, on whichever CPU, with `h` still
/// borrowed: the hold lies dormant in this suspended frame (E1) and its drop, after this
/// returns, releases the lock that CPU holds then. `next` must have been made under `h` (the
/// generation).
#[allow(
    clippy::needless_pass_by_value,
    reason = "Next is a one-shot token made under the hold and spent by the switch; by value keeps it from being reused"
)]
pub fn switch_to<T: ThreadLayout>(h: &mut SchedHold, old: Pin<&T>, next: Next) {
    check_type::<T>();
    next.check(h);
    let old = old.get_ref();
    let slot = slot_of(old);
    // The context saved is the running one: `old` must be this CPU's thread (E4), and on the
    // machine its pcb this CPU's `curpcb` (E5: the switch stores the stack pointer through
    // `curpcb`, which a CPU's start window leaves null until its first thread).
    if crate::cpu::curcpu().curproc() != core::ptr::from_ref(old).cast::<()>() {
        hal_panic(format_args!("cpu_switchto: old is not the running thread"));
    }
    #[cfg(target_os = "none")]
    if crate::cpu::curcpu().curpcb().addr() != slot.addr_word() {
        hal_panic(format_args!("cpu_switchto: curpcb is not old's pcb"));
    }
    crate::arch::current::switch::switch(Some(slot), next.slot, next.thread, next.pmap);
}

/// `sched_toidle`'s switch: the running context is not saved (the thread `old` is dead, or
/// none ran yet on this CPU) and `next` runs; the hold goes with it (the lock stays this
/// CPU's, released by `next`'s own hold), so this never returns. `old`, the running thread,
/// is marked dead under the hold (E6: its u-area can be given back once the lock is
/// released, which happens on `next`, after this CPU left `old`'s stack).
#[allow(
    clippy::needless_pass_by_value,
    reason = "Next is a one-shot token made under the hold and spent by the switch; by value keeps it from being reused"
)]
pub fn exit_to_idle<T: ThreadLayout>(h: SchedHold, old: Option<Pin<&T>>, next: Next) -> ! {
    check_type::<T>();
    next.check(&h);
    if let Some(old) = old {
        let old = old.get_ref();
        if crate::cpu::curcpu().curproc() != core::ptr::from_ref(old).cast::<()>() {
            hal_panic(format_args!("sched_toidle: old is not the running thread"));
        }
        slot_of(old).ctx.store(CTX_DEAD, AtomicOrdering::Release);
    } else if !crate::cpu::curcpu().curproc().is_null() {
        // A CPU's first switch: no thread ran here (a dead one names itself, above).
        hal_panic(format_args!("sched_toidle: a thread runs here"));
    }
    // The lock passes to `next`, whose dormant hold (or adopted one) releases it.
    core::mem::forget(h);
    crate::arch::current::switch::switch(None, next.slot, next.thread, next.pmap);
    hal_panic(format_args!("cpu_switchto returned"))
}

/// The running thread (`curproc`), pinned, for `f`; `panic(9)` when none runs (before the
/// first thread, on a CPU that has not started one).
pub fn with_current<T: ThreadLayout, R>(f: impl FnOnce(Pin<&T>) -> R) -> R {
    try_with_current(|p| match p {
        Some(p) => f(p),
        None => hal_panic(format_args!("curproc: no thread runs on this CPU")),
    })
}

/// The running thread (`curproc`), pinned, for `f`; `None` before the first thread.
pub fn try_with_current<T: ThreadLayout, R>(f: impl FnOnce(Option<Pin<&T>>) -> R) -> R {
    check_type::<T>();
    let p = crate::cpu::curcpu().curproc().cast::<T>();
    // SAFETY: `ci_curproc` is this CPU's word, written by this CPU alone: by the switch, with
    // a `Next`'s thread, and by `set_current_static`, with a `Pin<&'static T>`, both of the
    // kernel's one thread type (`check_type`, which `T` passed just above), or null. The
    // thread it names is the one running here, and a running thread is not freed (E2): its
    // pool refuses to free it while any CPU's `ci_curproc` names it, and the reaper frees a
    // dead thread only after its last switch away replaced it there. So the pointer is null
    // or names a live `T`. It was pinned when it was stored (a `Next` is made from `Pin<&T>`,
    // the static one is pinned), and a pinned value stays pinned for its whole life. Threads
    // are only ever shared (`&T`, their state atomics and cells under locks), so the shared
    // reference aliases no `&mut`; it lives for `f` alone, while this thread runs.
    let t = unsafe { p.as_ref().map(|t| Pin::new_unchecked(t)) };
    f(t)
}

/// Whether `t` is the thread running here: `curproc` is the address of its slot, its first
/// member ([`slot_of`]). Of any thread type: who has that slot is that thread.
#[inline]
fn runs_here<T: ThreadLayout>(t: &T) -> bool {
    let slot: *const MachineSlot = slot_of(t);
    crate::cpu::curcpu().curproc() == slot.cast()
}

/// `t` pinned, when it is the thread running here (`curproc`); `None` for any other thread.
/// For code that was lent the running thread plainly and calls one that wants it pinned.
#[inline]
pub fn current_pin_of<T: ThreadLayout>(t: &T) -> Option<Pin<&T>> {
    check_type::<T>();
    if !runs_here(t) {
        return None;
    }
    // SAFETY: `t` is a value already pinned. Its address is this CPU's `ci_curproc`, which
    // the switch stored from a `Next`, made of a `Pin<&U>`, or `set_current_static` from a
    // `Pin<&'static U>` (E5), `U` being the one thread type `check_type` accepts, so `T`. That
    // thread is alive (E2), as `t` is, and two live values of one type that is not empty (it
    // has a `MachineSlot`) at one address are one value. A pinned value stays pinned until it
    // is dropped, whoever borrows it, and the pin given out is no longer than the caller's
    // own borrow.
    Some(unsafe { Pin::new_unchecked(t) })
}

/// The running thread's address (`curproc` as a word, 0 when none runs): compared, never
/// followed (a lock's owner, a map's `busy`).
pub fn current_addr() -> usize {
    crate::cpu::curcpu().curproc().addr()
}

/// The running thread's [`MachineSlot`] (`curproc`'s `p_md`, `md_astpending` among it), for
/// `f`, without the thread's type; `None` when no thread runs here. For the exit gate
/// (`hal::cpu::usertrap`), which is not generic over the thread type, as the C's `do_ast`
/// reads `ci_curproc` by offset: from E2 the kernel's loop passes it behind the `dyn` door
/// `entry` calls, on every return to user mode; in E1 its one caller (a first exit) is
/// generic.
#[inline]
pub(crate) fn with_current_slot<R>(f: impl FnOnce(Option<&MachineSlot>) -> R) -> R {
    let p = crate::cpu::curcpu().curproc().cast::<MachineSlot>();
    // SAFETY: `ci_curproc` is this CPU's word, written by this CPU alone (E5): by the switch,
    // with a `Next`'s thread, and by `set_current_static`, with a `Pin<&'static T>`, or null.
    // Both took the thread's slot through `slot_of` before storing it (`Next::of`,
    // `set_current_static`), which refused a thread whose `ThreadLayout::machine` is not at
    // the thread's own address: so a non-null `ci_curproc` is the address of a live
    // `MachineSlot`, the first member of the thread it names (a value at the address of
    // another, not inside it, cannot overlap a non-empty thread). The thread is the one
    // running here and is not freed while it runs (E2), and it runs `f` (the caller is that
    // thread), so the slot outlives the reference, wherever the thread moves meanwhile.
    // Slots are only ever shared (`&MachineSlot`: threads are shared, its members atomics),
    // so the shared reference aliases no `&mut`; it ends with `f`.
    let slot = unsafe { p.as_ref() };
    f(slot)
}

/// `need_resched(ci)` for the CPU whose core is `c`, whichever it is, under the scheduler's
/// hold `h`: it reschedules at its next chance (`ci_want_resched`), and the thread it runs takes
/// an AST at its next return to user mode. Whether a thread runs there: the C kicks the CPU
/// then (`cpu_kick`), which is the caller's. For the running CPU, whose word needs no lock,
/// [`need_resched_here`].
pub fn need_resched(h: &SchedHold, c: &crate::cpu::CpuCore) -> bool {
    let _ = h;
    c.set_want_resched(1);
    let p = c.curproc().cast::<MachineSlot>();
    // SAFETY: a core's `ci_curproc` is null or the address of a thread whose first member is
    // its `MachineSlot`: the switch and `set_current_static`, its two writers (E5), stored it
    // after `slot_of` checked just that. The thread is alive for as long as the slot is used
    // here: while the core names it, either it lives for ever (`set_current_static` takes a
    // `&'static`) or a switch put it there, and then only another switch on that CPU takes it
    // off, which needs the scheduler's lock that `h` proves held by this CPU; and a thread
    // some CPU's `ci_curproc` names is not freed (E2: its pool refuses to). (Past caring the
    // lock excludes nobody: the trust boundary of `hal::cpu::past_caring`, as for all that
    // `h` guards.) The slot is only ever shared and `aston` writes one of its atomics, so no
    // `&mut` is aliased.
    match unsafe { p.as_ref() } {
        Some(slot) => {
            slot.aston();
            true
        }
        None => false,
    }
}

/// `need_resched(curcpu())`: the running CPU reschedules at its next chance, and the running
/// thread, if there is one, takes an AST at its next return to user mode.
pub fn need_resched_here() {
    crate::cpu::curcpu().set_want_resched(1);
    with_current_slot(|slot| {
        if let Some(slot) = slot {
            slot.aston();
        }
    });
}

/// `curproc = p` on this CPU for a thread that lives for ever (`main`'s `curproc = &proc0`),
/// or none (`None`: a secondary CPU before its idle thread runs). On the machine only a CPU
/// running no thread takes one (the C writes `curproc` in `main`, in ddb's `boot` and in the
/// switch alone, E5): `curproc` must be null or `t` already, else `panic(9)`; so no running
/// thread's `curproc` is rewritten under it. The host's tests set and clear it freely (each test
/// thread is a CPU of its own).
///
/// Panics everywhere for a dead thread and for one that another CPU runs, and on the machine for
/// one that has run and does not run here: it sleeps or waits for a CPU, and a switch alone
/// brings it back (E6). Past caring only the dead one is refused, and no lock is taken: ddb's
/// `boot` on a CPU without a thread must not wait for a CPU that ddb stopped (E8).
pub fn set_current_static<T: ThreadLayout>(t: Option<Pin<&'static T>>) {
    make_current(t, crate::cpu::past_caring());
}

/// [`set_current_static`], `past_caring` or not.
fn make_current<T: ThreadLayout>(t: Option<Pin<&'static T>>, past_caring: bool) {
    check_type::<T>();
    let me = crate::cpu::curcpu();
    let p = t.map_or(core::ptr::null(), |t| {
        core::ptr::from_ref(t.get_ref()).cast::<()>()
    });
    let here = me.curproc() == p;
    if cfg!(target_os = "none") && !me.curproc().is_null() && !here {
        hal_panic(format_args!("curproc: this CPU runs a thread already"));
    }
    // Under the scheduler's lock, so that a thread is made current by one CPU, and never while
    // `set_space` or `take_uarea` changes it as one that does not run (E6, E8).
    let h = (t.is_some() && !past_caring).then(sched_lock);
    if let Some(t) = t {
        if !past_caring && crate::cpu::cores().any(|c| !core::ptr::eq(c, me) && c.curproc() == p) {
            hal_panic(format_args!("curproc: the thread runs on another CPU"));
        }
        let slot = slot_of(t.get_ref());
        // The host's tests take a thread off its CPU and put it back without a switch.
        let may_live = here || past_caring || cfg!(not(target_os = "none"));
        if let Some(why) = not_to_be_current(slot.ctx(), may_live) {
            hal_panic(format_args!("curproc: {why}"));
        }
        // It runs here from now on (E6).
        slot.ctx.store(CTX_LIVE, AtomicOrdering::Release);
    }
    me.set_curproc(p);
    drop(h);
    // The host: a test thread that runs no thread any more gives its core up, so the next
    // test's thread can install it (one runner a core, `arch/host/cpu.rs`).
    #[cfg(not(target_os = "none"))]
    if p.is_null() {
        crate::arch::current::cpu::release_current();
    }
}

/// Why a thread whose context is `ctx` is not made current without a switch (E6): it is dead, or
/// it lives, asleep or in a queue, unless a live one is accepted (`may_live`: it runs here
/// already, or nobody cares any more).
const fn not_to_be_current(ctx: u8, may_live: bool) -> Option<&'static str> {
    match ctx {
        CTX_DEAD => Some("the thread is dead"),
        CTX_LIVE if !may_live => Some("the thread sleeps or waits for a CPU"),
        _ => None,
    }
}

/// Whether `t` is the running thread of any attached CPU (the release check of the threads'
/// pool, E2): an `ncpus` walk, for a thread being freed (the reaper's cold path).
pub fn running_anywhere<T: ThreadLayout>(t: &T) -> bool {
    let me = core::ptr::from_ref(t).cast::<()>();
    crate::cpu::curcpu().curproc() == me || crate::cpu::cores().any(|c| c.curproc() == me)
}

/// `TCB_GET(p)`: the thread control block address saved for `t` (0 before one is set), a
/// user address the kernel never follows. The running thread reads its own; another thread's
/// is read under the scheduler's lock, which [`tcb_set`] takes for the one write a running
/// thread makes, so a read from another CPU (`thrkill(2)`'s check) never races it, and
/// which keeps the thread's u-area from being given back meanwhile (E4, E6).
pub fn tcb_get<T: ThreadLayout>(t: &T) -> usize {
    let slot = slot_of(t);
    if crate::cpu::curcpu().curproc() == core::ptr::from_ref(t).cast() {
        return crate::arch::current::switch::tcb_of(slot);
    }
    let h = sched_lock();
    let tcb = crate::arch::current::switch::tcb_of(slot);
    drop(h);
    tcb
}

/// Where in memory `t`'s last switch away left its frame pointer (`&p->p_addr->u_pcb.pcb_rbp`), for
/// the debugger's trace, which reads the word as any other that it is given; `None` without a u-area.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub fn saved_frame_addr<T: ThreadLayout>(t: &T) -> Option<usize> {
    crate::arch::current::switch::saved_frame_addr(slot_of(t))
}

/// `process_read_regs(t)` and `process_read_fpregs(t)`: the user-visible registers of `t`, as
/// it will find them when it next returns to user mode. The running thread reads its own;
/// another thread's are read under the scheduler's lock and only once it left its
/// CPU: its context is live ([`CTX_LIVE`]) and no CPU runs it. `None` for any other
/// thread, whose registers are not in memory to be read: one still running (a thread that
/// marked itself stopped runs a few more instructions, up to its switch), one that never ran
/// (its frame is its parent's copy) or a dead one. The walk of the CPUs is the check's cost.
pub fn read_regs<T: ThreadLayout>(t: &T) -> Option<(Reg, Fpreg)> {
    let slot = slot_of(t);
    if crate::cpu::curcpu().curproc() == core::ptr::from_ref(t).cast() {
        #[cfg(target_os = "none")]
        return crate::arch::current::process_machdep::running_regs();
        #[cfg(not(target_os = "none"))]
        return Some(crate::arch::current::switch::regs_of(slot));
    }
    let h = sched_lock();
    let regs = if slot.ctx() == CTX_LIVE && !running_anywhere(t) {
        #[cfg(target_os = "none")]
        let regs = crate::arch::current::process_machdep::parked_regs(&h, slot);
        #[cfg(not(target_os = "none"))]
        let regs = Some(crate::arch::current::switch::regs_of(slot));
        regs
    } else {
        None
    };
    drop(h);
    regs
}

/// The registers [`read_regs`] answers for `t` from now on, for the kernel's host tests: a
/// thread with registers has run, so its context is live.
#[cfg(not(target_os = "none"))]
pub fn set_thread_regs<T: ThreadLayout>(t: &T, reg: Reg, fpreg: Fpreg) {
    let slot = slot_of(t);
    slot.ctx.store(CTX_LIVE, AtomicOrdering::Release);
    crate::arch::current::switch::set_regs(slot, &(reg, fpreg));
}

/// `TCB_SET(p, addr)`: `addr` is the TCB of `t` from now on: saved in its pcb under the
/// scheduler's lock and loaded at once into the register user space reads it from (arm64's
/// `TPIDR_EL0`). `t` must be the running thread, as the C's macro says: on the machine another
/// thread is `panic(9)` (its register is another CPU's, or loaded at its next switch); the
/// host's tests set any thread's.
pub fn tcb_set<T: ThreadLayout>(t: &T, addr: usize) {
    let slot = slot_of(t);
    if cfg!(target_os = "none") && crate::cpu::curcpu().curproc() != core::ptr::from_ref(t).cast() {
        hal_panic(format_args!("TCB_SET: not the running thread"));
    }
    let h = sched_lock();
    crate::arch::current::switch::set_tcb(slot, addr);
    drop(h);
}

/// `TCB_INVALID(addr)`: whether `addr` can never be a TCB on this machine (amd64: a
/// non-canonical address; arm64 and the host refuse none).
pub fn tcb_invalid(addr: usize) -> bool {
    crate::arch::current::switch::tcb_invalid(addr)
}

/// `cpu_fork(parent, child, stack, tcb, func, arg)`: the child's pcb and frames, so that its
/// first switch runs the trampoline with `start` and `arg` (the registered start's words),
/// its trap frame a copy of the parent's with what `user` says. The parent's FP state is
/// saved first when it is the running thread (the CPU holds it). Under the scheduler's hold
/// `h` (E4: no u-area is given back meanwhile); panics for a child whose context lives or
/// is dead (E6: the C's `cpu_fork` runs on an `SIDL` child alone, kern_fork.c:437, :583).
pub fn thread_setup<T: ThreadLayout>(
    h: &SchedHold,
    parent: Pin<&T>,
    child: Pin<&T>,
    user: UserStart,
    start: usize,
    arg: usize,
) {
    check_type::<T>();
    let _ = h;
    fresh(slot_of(child.get_ref()), "cpu_fork");
    let runs = crate::cpu::curcpu().curproc() == core::ptr::from_ref(parent.get_ref()).cast();
    crate::arch::current::switch::thread_setup(
        slot_of(parent.get_ref()),
        runs,
        slot_of(child.get_ref()),
        user,
        start,
        arg,
    );
}

/// The child's return [`thread_setup`] gave `t` (the host's record of what a machine writes
/// into the child's trap frame), for the kernel's tests of `cpu_fork`.
#[cfg(not(target_os = "none"))]
pub fn child_return_of<T: ThreadLayout>(t: &T) -> Option<crate::syscall::ChildReturn> {
    crate::arch::current::switch::child_return_of(slot_of(t))
}

/// `pmap_resident_count(p->p_vmspace->vm_map.pmap)` of any thread, for the scheduler, which
/// weighs under its lock threads that run elsewhere or wait for a CPU and may not read their
/// address space: the count of the pmap whose handle `t`'s machine slot keeps (E7), `None` for
/// a thread that has none. The count alone: neither the pmap nor its handle leaves.
///
/// The hold `h` is what makes it sound: [`set_space`], the one writer of the handle, needs the
/// same lock, so a thread that changes its space meanwhile (an exec on another CPU), a child
/// whose space is being given to it or a dead thread the reaper empties is found before or
/// after, with a pmap that its handle keeps alive, never one already freed. The number may be
/// the old space's or the new one's, and it moves while it is read: an estimate, as in the C.
pub fn resident_count<T: ThreadLayout>(h: &SchedHold, t: &T) -> Option<i64> {
    let pm = slot_of(t).pmap.get(h).as_ref()?;
    Some(pm.resident_count())
}

/// `p->p_vmspace = space`, with the pmap `pm` the switch loads for it, in one: `slot`, the
/// thread's own ([`OwnSlot`]), and its machine slot's handle (E7) change under one hold of the
/// scheduler's lock, so nobody finds one without the other: the handle's readers (the switch,
/// [`resident_count`]) hold that lock, and the slot's one reader is `t`, which is here or does
/// not run. The old value and the old handle, for the caller to drop with no lock held (each
/// may be the last). It loads nothing: the
/// running thread's caller does, as `pmap_activate`.
///
/// Panics (E7, E8) unless `t` runs here, or has no context yet ([`CTX_NONE`], a child being
/// made), or is dead ([`CTX_DEAD`], the reaper's): the C changes `p_vmspace` in those three
/// alone (`fork1` and `thread_fork`, exec's `uvmspace_exec`, the reaper). Panics too for a
/// running thread inside a [`OwnSlot::with`] of the slot, and for a slot that is not `t`'s.
pub fn set_space<T: ThreadLayout, V>(
    t: &T,
    slot: &OwnSlot<T, V>,
    space: Option<V>,
    pm: Option<PmapRef>,
) -> (Option<V>, Option<PmapRef>) {
    let machine = slot_of(t);
    slot.check_inside(t);
    let runs = runs_here(t);
    let mut h = sched_lock();
    if !runs && !matches!(machine.ctx(), CTX_NONE | CTX_DEAD) {
        hal_panic(format_args!(
            "p_vmspace: the thread neither runs here nor is new or dead"
        ));
    }
    if runs && slot.loans.load(Ordering::Relaxed) != 0 {
        hal_panic(format_args!("OwnSlot: changed while it is lent"));
    }
    slot.loans.store(WRITING, Ordering::Relaxed);
    // An interrupt on this CPU sees the mark before the value changes, and the value changed
    // before the mark goes: only the compiler could reorder them.
    compiler_fence(Ordering::SeqCst);
    // SAFETY: no reference into the cell is alive or made while this exclusive one is (E8).
    // References come from `with` alone, and `with` lets through only the slot's one owner,
    // running, which is `t` (`check_inside`; no `T` is inside a `T`). If `t` is the thread running here, it has none out
    // (the count was 0) and makes none before this ends, except in an interrupt, which finds
    // `WRITING` and panics. If it is not, its context is not live, read under the lock: it
    // never ran, or is dead and left its stack for good before the lock was free again, with
    // the frames that had references; and it cannot start to run before the lock is released,
    // as `Next::of` and `set_current_static` need it. Another `set_space` needs it too. What
    // the old thread did to the value on its CPU is seen here, and what is put here is seen
    // where the thread runs, through the same lock.
    let old = unsafe { core::mem::replace(&mut *slot.value.get(), space) };
    compiler_fence(Ordering::SeqCst);
    slot.loans.store(0, Ordering::Relaxed);
    let old_pm = core::mem::replace(machine.pmap.get_mut(&mut h), pm);
    drop(h);
    (old, old_pm)
}

/// The clean slate of a CPU that hatches (`cpu_init_secondary`: `ci_curproc = NULL`,
/// `ci_curpcb = NULL`): no thread and no pcb on the running CPU. Panics while the running
/// CPU runs a thread (`curproc` set), as [`set_current_static`] for a thread another CPU
/// runs: only a CPU with nothing on it yet is cleared.
pub fn clear_current<T: ThreadLayout>() {
    set_current_static::<T>(None);
    // The machine's `clear_current_pcb` (E5's writer, which refuses a CPU running a thread).
    #[cfg(target_os = "none")]
    crate::arch::current::switch::clear_current_pcb();
    #[cfg(not(target_os = "none"))]
    crate::cpu::curcpu().set_curpcb(core::ptr::null());
}

/// The frames of a thread that has never run and starts with `start` and `arg` (a secondary
/// CPU's idle thread, `cpu_init_secondary`), under the scheduler's hold `h` (E4); panics for
/// a thread whose context lives or is dead (E6).
pub fn thread_restart<T: ThreadLayout>(h: &SchedHold, t: Pin<&T>, start: usize, arg: usize) {
    check_type::<T>();
    let _ = h;
    fresh(slot_of(t.get_ref()), "cpu_init_secondary");
    crate::arch::current::switch::thread_restart(slot_of(t.get_ref()), start, arg);
}

/// The frames of `slot`'s thread are about to be built: refused (`panic(9)`, naming `what`)
/// for a context that lives (frames of it are on the u-area, running or suspended) or is
/// dead; the slot is [`CTX_FRESH`] from now on (E6).
fn fresh(slot: &MachineSlot, what: &str) {
    match slot.ctx() {
        CTX_NONE | CTX_FRESH => slot.ctx.store(CTX_FRESH, AtomicOrdering::Release),
        _ => hal_panic(format_args!(
            "{what}: the thread's context lives or is dead"
        )),
    }
}

/// The trampoline's machine-independent part (`proc_trampoline_mi`'s first step): the hold of
/// the lock the switch to this new thread kept, adopted, and the registered start called
/// with it and the two words; its token when it returns, for the first return to user mode. On amd64
/// it is a part of its one caller, `trampoline_run`: a call there could be the caller's last jump, and a
/// new thread's trace would not name where it began.
#[cfg_attr(target_arch = "x86_64", inline(always))]
pub(crate) fn trampoline(start: usize, arg: usize) -> UserExit {
    let hold = SchedHold::adopt();
    match START.get() {
        Some(f) => f(hold, start, arg),
        None => hal_panic(format_args!("proc_trampoline: no start registered")),
    }
}

const _: () = {
    assert!(core::mem::offset_of!(MachineSlot, stat) == 0);
};

// The host's `astpending` sits in the padding after `ctx`: the host's thread (and the pools'
// measured item sizes) keep their size.
#[cfg(not(target_os = "none"))]
const _: () = {
    assert!(
        core::mem::offset_of!(MachineSlot, astpending) < core::mem::offset_of!(MachineSlot, cpu)
    );
    assert!(core::mem::offset_of!(MachineSlot, pmap) == 4 * size_of::<usize>());
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    use core::mem::offset_of;
    use core::sync::atomic::Ordering;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::Arc;

    use super::*;

    #[repr(C)]
    struct Outer {
        machine: MachineSlot,
        tail: u64,
    }

    #[test]
    fn the_slot_is_at_the_start_of_what_embeds_it_first() {
        assert_eq!(offset_of!(Outer, machine), 0);
        assert_eq!(
            offset_of!(Outer, machine) + offset_of!(MachineSlot, cpu),
            offset_of!(MachineSlot, cpu)
        );
        let o = Outer {
            machine: MachineSlot::new(),
            tail: 1,
        };
        assert_eq!(o.machine.stat.load(Ordering::Relaxed), 0);
        assert_eq!(o.machine.addr.load(Ordering::Relaxed), 0);
        assert_eq!(o.tail, 1);
    }

    /// The hal tests' thread type (one per process: `check_type`).
    #[repr(C)]
    pub(crate) struct TestThread {
        pub(crate) machine: MachineSlot,
        pub(crate) n: u32,
        pub(crate) own: OwnSlot<Self, Arc<u32>>,
    }

    impl ThreadLayout for TestThread {
        fn machine(&self) -> &MachineSlot {
            &self.machine
        }
    }

    struct OtherThread(MachineSlot);

    impl ThreadLayout for OtherThread {
        fn machine(&self) -> &MachineSlot {
            &self.0
        }
    }

    /// The hold is the scheduler mutex's guard: the lock is this CPU's while it lives, and a
    /// `Guarded` cell keyed to it opens through it.
    #[test]
    fn the_hold_is_the_scheduler_lock_s_witness() {
        crate::testutil::install();
        static CELL: crate::sync::rwlock::Guarded<u32> =
            crate::sync::rwlock::Guarded::new_static_mutexed(&SCHED_LOCK, 0);
        let mut h = sched_lock();
        assert!(sched_locked());
        *CELL.get_mut(&mut h) += 1;
        assert!(*CELL.get(&h) >= 1);
        drop(h);
        assert!(!sched_locked());
    }

    /// A frame that did not take the lock adopts the hold of the CPU that holds it (a new
    /// thread's trampoline) and releases the lock with it.
    #[test]
    fn a_hold_is_adopted_where_the_lock_is_held() {
        crate::testutil::install();
        let h = sched_lock();
        // The switch: the taking frame's hold stays dormant, another frame releases.
        core::mem::forget(h);
        let adopted = SchedHold::adopt();
        drop(adopted);
        assert!(!sched_locked());
    }

    #[test]
    #[should_panic(expected = "does not hold it")]
    fn a_hold_is_not_adopted_where_the_lock_is_free() {
        crate::testutil::install();
        // This thread (a CPU of its own) does not hold the lock, whoever else may.
        let _h = SchedHold::adopt();
    }

    /// A chosen thread's token names it and its slot, and passes its hold's check.
    #[test]
    fn next_names_the_thread_and_its_slot() {
        crate::testutil::install();
        let t = core::pin::pin!(TestThread {
            machine: MachineSlot::new(),
            n: 7,
            own: OwnSlot::empty(),
        });
        let h = sched_lock();
        let next = Next::of(&h, t.as_ref());
        assert_eq!(next.thread_addr(), core::ptr::from_ref(&*t).addr());
        assert_eq!(next.slot_addr(), core::ptr::from_ref(&t.machine).addr());
        next.check(&h);
        assert_eq!(t.n, 7);
    }

    #[test]
    #[should_panic(expected = "a second thread type")]
    fn one_thread_type_per_kernel() {
        check_type::<TestThread>();
        check_type::<OtherThread>();
    }

    /// A token kept across an unlock is refused.
    #[test]
    #[should_panic(expected = "a Next of generation")]
    fn a_token_from_an_earlier_hold_is_refused() {
        crate::testutil::install();
        let t = core::pin::pin!(TestThread {
            machine: MachineSlot::new(),
            n: 0,
            own: OwnSlot::empty(),
        });
        let next = Next::of(&sched_lock(), t.as_ref());
        let h = sched_lock();
        next.check(&h);
    }

    /// `t`'s machine slot given `pm`, with no space: the old handle.
    fn set_pmap(t: &TestThread, pm: Option<PmapRef>) -> Option<PmapRef> {
        set_space(t, &t.own, None, pm).1
    }

    /// The scheduler is told the pages of any thread that has a pmap, whoever runs, and
    /// follows each change of the space.
    #[test]
    fn the_scheduler_weighs_a_thread_that_does_not_run_here() {
        crate::testutil::install();
        let t = test_thread();
        let count = || resident_count(&sched_lock(), t);
        assert_eq!(count(), None);
        assert!(set_pmap(t, Some(PmapRef::Kernel)).is_none());
        for ctx in [CTX_NONE, CTX_FRESH, CTX_LIVE, CTX_DEAD] {
            t.machine.ctx.store(ctx, AtomicOrdering::Release);
            assert_eq!(count(), Some(PmapRef::Kernel.resident_count()), "{ctx}");
        }
        assert!(matches!(set_pmap(t, None), Some(PmapRef::Kernel)));
        assert_eq!(count(), None);
        assert!(!sched_locked());
    }

    /// A thread's `Next` names no pmap until one is set, then the one whose handle the slot
    /// keeps, and the old handle comes back: a thread being made, and a dead one (the reaper's).
    #[test]
    fn a_new_and_a_dead_thread_take_a_pmap() {
        crate::testutil::install();
        let t = TestThread {
            machine: MachineSlot::new(),
            n: 0,
            own: OwnSlot::empty(),
        };
        let named = || {
            let ctx = t.machine.ctx.swap(CTX_NONE, AtomicOrdering::Relaxed);
            let next = Next::of(&sched_lock(), Pin::new(&t));
            t.machine.ctx.store(ctx, AtomicOrdering::Relaxed);
            next.pmap
        };
        assert!(named().is_null());
        assert!(set_pmap(&t, Some(PmapRef::Kernel)).is_none());
        assert_eq!(named(), PmapRef::Kernel.as_ptr());
        t.machine.ctx.store(CTX_DEAD, AtomicOrdering::Release);
        assert!(matches!(set_pmap(&t, None), Some(PmapRef::Kernel)));
        assert!(named().is_null());
        assert!(set_pmap(&t, None).is_none());
        assert!(!sched_locked());
    }

    /// A thread that a switch may be about to go to keeps its pmap (E7): one whose frames are
    /// built, and one that left its CPU.
    #[test]
    #[should_panic(expected = "neither runs here nor is new or dead")]
    fn a_thread_ready_to_run_keeps_its_pmap() {
        crate::testutil::install();
        let t = TestThread {
            machine: MachineSlot::new(),
            n: 0,
            own: OwnSlot::empty(),
        };
        t.machine.ctx.store(CTX_FRESH, AtomicOrdering::Release);
        let _ = set_pmap(&t, Some(PmapRef::Kernel));
    }

    #[test]
    #[should_panic(expected = "neither runs here nor is new or dead")]
    fn a_thread_that_left_its_cpu_keeps_its_pmap() {
        crate::testutil::install();
        let t = TestThread {
            machine: MachineSlot::new(),
            n: 0,
            own: OwnSlot::empty(),
        };
        t.machine.ctx.store(CTX_LIVE, AtomicOrdering::Release);
        let _ = set_pmap(&t, None);
    }

    /// The running thread is read back pinned, as the type that set it; no thread, `None`.
    #[test]
    fn the_current_thread_is_read_back_pinned() {
        let t: &'static TestThread = std::boxed::Box::leak(std::boxed::Box::new(TestThread {
            machine: MachineSlot::new(),
            n: 41,
            own: OwnSlot::empty(),
        }));
        assert!(try_with_current::<TestThread, _>(|p| p.is_none()));
        set_current_static(Some(crate::ds::pin::pin_static(t)));
        assert_eq!(current_addr(), core::ptr::from_ref(t).addr());
        assert_eq!(with_current::<TestThread, _>(|p| p.n), 41);
        assert!(running_anywhere(t));
        set_current_static::<TestThread>(None);
        assert_eq!(current_addr(), 0);
        assert!(!running_anywhere(t));
    }

    #[test]
    #[should_panic(expected = "no thread runs on this CPU")]
    fn no_current_thread_is_a_panic_for_with_current() {
        with_current::<TestThread, _>(|_| ());
    }

    /// The tests' u-area provider: leaked, page-aligned zero pages, never given back, which
    /// counts what it was asked to free.
    struct TestUAreas;

    /// A test u-area's page.
    #[repr(C, align(4096))]
    struct Page([u8; 4096]);

    std::thread_local! {
        /// How many u-areas the calling test thread gave back to the provider: the thread's
        /// own count, as the provider is the process's and other tests (a `should_panic`
        /// unwinding, a dead thread's take) give theirs back at the same time.
        static FREED_HERE: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
    }

    /// The u-areas this test thread gave back so far.
    fn freed_here() -> usize {
        FREED_HERE.with(core::cell::Cell::get)
    }

    impl UAreaMemory for TestUAreas {
        fn alloc(&self) -> Option<NonZeroUsize> {
            let b: &'static mut Page = std::boxed::Box::leak(std::boxed::Box::new(Page([0; 4096])));
            NonZeroUsize::new(core::ptr::from_mut(b).expose_provenance())
        }

        fn free(&self, _va: NonZeroUsize) {
            FREED_HERE.with(|n| n.set(n.get() + 1));
        }
    }

    static TEST_UAREAS: TestUAreas = TestUAreas;

    /// A thread of the tests, leaked.
    fn test_thread() -> &'static TestThread {
        std::boxed::Box::leak(std::boxed::Box::new(TestThread {
            machine: MachineSlot::new(),
            n: 0,
            own: OwnSlot::empty(),
        }))
    }

    /// E4: a slot takes a u-area once, gives it back once to its owner, and refuses a second
    /// one while it has one.
    #[test]
    fn a_slot_owns_its_u_area_from_install_to_take() {
        crate::testutil::install();
        let _ = register_uarea_memory(&TEST_UAREAS);
        let t = test_thread();
        let Some(u) = UArea::alloc() else {
            panic!("no u-area");
        };
        let va = u.addr();
        assert_ne!(va, 0);
        t.machine.install_uarea(u);
        assert_eq!(t.machine.addr_word(), va);
        let before = freed_here();
        let back = t.machine.take_uarea();
        assert_eq!(back.as_ref().map(UArea::addr), Some(va));
        assert_eq!(t.machine.addr_word(), 0);
        drop(back);
        assert_eq!(freed_here(), before + 1);
        assert!(t.machine.take_uarea().is_none());
    }

    #[test]
    #[should_panic(expected = "has a u-area already")]
    fn a_second_u_area_is_refused() {
        crate::testutil::install();
        let _ = register_uarea_memory(&TEST_UAREAS);
        let t = test_thread();
        let (Some(a), Some(b)) = (UArea::alloc(), UArea::alloc()) else {
            panic!("no u-area");
        };
        t.machine.install_uarea(a);
        t.machine.install_uarea(b);
    }

    /// E6: a thread chosen to run (its `Next` made) has a live context: suspended or running,
    /// its u-area is not given back.
    #[test]
    #[should_panic(expected = "context lives")]
    fn a_suspended_thread_keeps_its_u_area() {
        crate::testutil::install();
        let _ = register_uarea_memory(&TEST_UAREAS);
        let t = test_thread();
        let Some(u) = UArea::alloc() else {
            panic!("no u-area");
        };
        t.machine.install_uarea(u);
        let h = sched_lock();
        let _ = Next::of(&h, crate::ds::pin::pin_static(&*t));
        drop(h);
        assert_eq!(t.machine.ctx(), CTX_LIVE);
        let _ = t.machine.take_uarea();
    }

    /// E6: a dead thread gives its u-area back and is never chosen again; a thread with a
    /// context takes no new u-area.
    #[test]
    fn a_dead_thread_gives_its_u_area_back_and_never_runs() {
        crate::testutil::install();
        let _ = register_uarea_memory(&TEST_UAREAS);
        let t = test_thread();
        let (Some(a), Some(b)) = (UArea::alloc(), UArea::alloc()) else {
            panic!("no u-area");
        };
        t.machine.install_uarea(a);
        t.machine.ctx.store(CTX_DEAD, AtomicOrdering::Release);
        assert!(t.machine.take_uarea().is_some());
        let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            t.machine.install_uarea(b);
        }));
        assert!(refused.is_err());
        let chosen = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let h = sched_lock();
            let _ = Next::of(&h, crate::ds::pin::pin_static(&*t));
        }));
        assert!(chosen.is_err());
        // The panic left the scheduler lock held by this test thread's CPU: give it back.
        if sched_locked() {
            drop(SchedHold::adopt());
        }
    }

    /// E5: a thread another CPU runs cannot be made this CPU's current one.
    #[test]
    fn a_thread_running_elsewhere_is_not_made_current() {
        crate::testutil::install();
        let t = test_thread();
        let other: &'static crate::cpu::CpuCore =
            std::boxed::Box::leak(std::boxed::Box::new(crate::cpu::CpuCore::new()));
        crate::cpu::attach(other, 249);
        other.set_curproc(core::ptr::from_ref(t).cast());
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            set_current_static(Some(crate::ds::pin::pin_static(t)));
        }));
        assert!(r.is_err());
        other.set_curproc(core::ptr::null());
        set_current_static(Some(crate::ds::pin::pin_static(t)));
        set_current_static::<TestThread>(None);
    }

    /// E6: a thread is made current without a switch before its first run, or where it runs
    /// already; one that sleeps or is queued only past caring, and a dead one never.
    #[test]
    fn a_thread_that_waits_is_not_made_current() {
        for (ctx, may_live, refused) in [
            (CTX_NONE, false, false),
            (CTX_FRESH, false, false),
            (CTX_LIVE, false, true),
            (CTX_LIVE, true, false),
            (CTX_DEAD, false, true),
            (CTX_DEAD, true, true),
        ] {
            let why = not_to_be_current(ctx, may_live);
            assert_eq!(why.is_some(), refused, "{ctx} {may_live}");
        }
    }

    /// Past caring (ddb's `boot` on a CPU with no thread) a thread is made current without the
    /// scheduler's lock, which this CPU may hold or a stopped one, and though another CPU runs
    /// it; a dead one is refused all the same.
    #[test]
    fn past_caring_a_thread_is_made_current_with_no_lock() {
        crate::testutil::install();
        let t = test_thread();
        let pinned = crate::ds::pin::pin_static(t);
        let other: &'static crate::cpu::CpuCore =
            std::boxed::Box::leak(std::boxed::Box::new(crate::cpu::CpuCore::new()));
        crate::cpu::attach(other, 247);
        other.set_curproc(core::ptr::from_ref(t).cast());
        let h = sched_lock();
        make_current(Some(pinned), true); // with the lock taken it would be "locking against myself"
        assert!(sched_locked(), "still the hold's");
        assert_eq!(current_addr(), core::ptr::from_ref(t).addr());
        assert_eq!(t.machine.ctx(), CTX_LIVE);
        make_current::<TestThread>(None, true);
        t.machine.ctx.store(CTX_DEAD, AtomicOrdering::Release);
        let dead = catch_unwind(AssertUnwindSafe(|| make_current(Some(pinned), true)));
        assert!(dead.is_err());
        drop(h);
        other.set_curproc(core::ptr::null());
    }

    /// `need_resched`: the CPU named is asked, and the thread it runs, if any, is owed an AST;
    /// no other CPU's.
    #[test]
    fn a_cpu_asked_to_reschedule_owes_its_thread_an_ast() {
        crate::testutil::install();
        let ast = |t: &TestThread| t.machine.astpending().load(Ordering::Relaxed);
        let (t, mine) = (test_thread(), test_thread());
        let other: &'static crate::cpu::CpuCore =
            std::boxed::Box::leak(std::boxed::Box::new(crate::cpu::CpuCore::new()));
        let me = crate::cpu::curcpu();
        set_current_static(Some(crate::ds::pin::pin_static(mine)));

        let h = sched_lock();
        assert!(!need_resched(&h, other), "nothing runs there to kick");
        assert_eq!(other.want_resched(), 1);
        other.set_curproc(core::ptr::from_ref(t).cast());
        assert!(need_resched(&h, other));
        drop(h);
        assert_eq!((ast(t), ast(mine), me.want_resched()), (1, 0, 0));

        need_resched_here();
        assert_eq!((ast(mine), me.want_resched()), (1, 1));

        me.set_want_resched(0);
        set_current_static::<TestThread>(None);
        need_resched_here(); // no thread: the CPU alone is asked
        assert_eq!(crate::cpu::curcpu().want_resched(), 1);
        crate::cpu::curcpu().set_want_resched(0);
    }

    /// A `ThreadLayout` naming a slot that is not the value's first member is refused.
    #[test]
    fn a_slot_elsewhere_is_refused() {
        // `repr(C)`: the slot really is second (Rust's layout may reorder fields).
        #[repr(C)]
        struct Elsewhere {
            _tail: u64,
            slot: MachineSlot,
        }
        impl ThreadLayout for Elsewhere {
            fn machine(&self) -> &MachineSlot {
                &self.slot
            }
        }
        let e = Elsewhere {
            _tail: 0,
            slot: MachineSlot::new(),
        };
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = slot_of(&e);
        }));
        assert!(r.is_err());
        let t = TestThread {
            machine: MachineSlot::new(),
            n: 0,
            own: OwnSlot::empty(),
        };
        assert!(core::ptr::eq(slot_of(&t), &t.machine));
    }

    /// `TCB_SET` then `TCB_GET`: 0 before one is set; the running thread's read back as set,
    /// another thread's read under the scheduler's lock (the host's tests may set any
    /// thread's); no address is refused here.
    #[test]
    fn the_tcb_is_set_and_read_back() {
        let t = test_thread();
        let other = test_thread();
        set_current_static(Some(crate::ds::pin::pin_static(t)));
        assert_eq!(tcb_get(t), 0);
        tcb_set(t, 0x7f7f_1000);
        assert_eq!(tcb_get(t), 0x7f7f_1000);
        assert_eq!(tcb_get(other), 0, "another thread's has none yet");
        tcb_set(other, 0x2000);
        assert_eq!(tcb_get(other), 0x2000);
        assert_eq!(tcb_get(t), 0x7f7f_1000, "each thread its own");
        assert!(!tcb_invalid(0xffff_0000_0000_0000));
        set_current_static::<TestThread>(None);
    }

    /// Registers told apart by `n`.
    fn some_regs(n: u64) -> (Reg, Fpreg) {
        let mut reg: Reg = crate::user::zeroed();
        reg.r_pc = n;
        reg.r_reg[19] = n + 1;
        let mut fpreg = Fpreg::zeroed();
        fpreg.fp_reg[8] = u128::from(n) << 64;
        (reg, fpreg)
    }

    /// The registers of the running thread and of one that left its CPU are each thread's
    /// own; a thread another CPU runs, one that never ran and a dead one have none to read.
    #[test]
    fn registers_are_read_only_of_a_thread_at_rest() {
        crate::testutil::install();
        let t = test_thread();
        let other = test_thread();
        set_current_static(Some(crate::ds::pin::pin_static(t)));
        let (reg, fpreg) = some_regs(100);
        set_thread_regs(t, reg, fpreg);
        assert_eq!(read_regs(t), Some((reg, fpreg)));

        // Never run: nothing on its u-area, then only its first frames.
        assert_eq!(other.machine.ctx(), CTX_NONE);
        assert_eq!(read_regs(other), None);
        other.machine.ctx.store(CTX_FRESH, AtomicOrdering::Release);
        assert_eq!(read_regs(other), None);

        // At rest: its own, with its TCB.
        let (mut reg, fpreg) = some_regs(200);
        set_thread_regs(other, reg, fpreg);
        tcb_set(other, 0x3000);
        reg.r_tpidr = 0x3000;
        assert_eq!(read_regs(other), Some((reg, fpreg)));

        // Running on another CPU: marked stopped or not, it has not left it.
        let cpu: &'static crate::cpu::CpuCore =
            std::boxed::Box::leak(std::boxed::Box::new(crate::cpu::CpuCore::new()));
        crate::cpu::attach(cpu, 248);
        cpu.set_curproc(core::ptr::from_ref(other).cast());
        assert_eq!(read_regs(other), None);
        cpu.set_curproc(core::ptr::null());
        assert_eq!(read_regs(other), Some((reg, fpreg)));

        other.machine.ctx.store(CTX_DEAD, AtomicOrdering::Release);
        assert_eq!(read_regs(other), None);
        assert!(!sched_locked(), "the lock is released on every way out");
        set_current_static::<TestThread>(None);
    }

    /// A test thread, leaked, made this host thread's running one.
    fn running_thread() -> &'static TestThread {
        crate::testutil::install();
        let t = test_thread();
        set_current_static(Some(crate::ds::pin::pin_static(t)));
        t
    }

    /// `set_space` of `t`'s slot without a pmap: the old value.
    fn put(t: &TestThread, v: Option<Arc<u32>>) -> Option<Arc<u32>> {
        set_space(t, &t.own, v, None).0
    }

    /// What the running `t` reads in its slot.
    fn read(t: &TestThread) -> Option<u32> {
        t.own.with(t, |v| v.map(|v| **v))
    }

    fn loans(t: &TestThread) -> u32 {
        t.own.loans.load(Ordering::Relaxed)
    }

    /// The running thread reads what it put, nests its reads as a fault or an interrupt in
    /// one does, and gets the old value back when it changes it; the slot drops what it has.
    #[test]
    fn a_thread_reads_and_changes_its_own_slot() {
        let t = running_thread();
        assert_eq!(read(t), None);
        let one = Arc::new(1);
        assert!(put(t, Some(one.clone())).is_none());
        let both = t.own.with(t, |outer| {
            assert_eq!(loans(t), 1);
            let inner = read(t);
            assert_eq!(loans(t), 1);
            (outer.map(|v| **v), inner)
        });
        assert_eq!(both, (Some(1), Some(1)));
        assert_eq!(loans(t), 0);
        let old = put(t, Some(Arc::new(2)));
        assert!(old.is_some_and(|v| Arc::ptr_eq(&v, &one)));
        assert_eq!(read(t), Some(2));
        assert_eq!(put(t, None).as_deref(), Some(&2));
        assert_eq!(read(t), None);
        assert_eq!(Arc::strong_count(&one), 1);
        set_current_static::<TestThread>(None);
    }

    /// Nobody but its thread reads a slot: not another thread, not code with no thread.
    #[test]
    fn a_slot_is_not_read_by_another_thread() {
        let (t, other) = (running_thread(), test_thread());
        assert!(put(other, Some(Arc::new(3))).is_none());
        assert!(catch_unwind(AssertUnwindSafe(|| read(other))).is_err());
        assert_eq!(loans(other), 0);
        // Another thread's slot in the running thread's name.
        let named = catch_unwind(AssertUnwindSafe(|| other.own.with(t, |v| v.is_some())));
        assert!(named.is_err());
        let changed = catch_unwind(AssertUnwindSafe(|| set_space(t, &other.own, None, None)));
        assert!(changed.is_err());
        set_current_static::<TestThread>(None);
        assert!(catch_unwind(AssertUnwindSafe(|| read(t))).is_err());
        assert_eq!(put(other, None).as_deref(), Some(&3), "as it was put");
    }

    /// A slot is not changed under its own thread's loan, which then goes on reading it; and
    /// neither an early return nor a panic inside a loan leaves it counted.
    #[test]
    fn a_lent_slot_is_not_changed() {
        let t = running_thread();
        let _ = put(t, Some(Arc::new(4)));
        t.own.with(t, |v| {
            assert!(catch_unwind(AssertUnwindSafe(|| put(t, None))).is_err());
            assert_eq!(v.map(|v| **v), Some(4));
        });
        assert!(!sched_locked());
        let early = |odd: bool| {
            t.own.with(t, |v| {
                if odd {
                    return None;
                }
                v.map(|v| **v)
            })
        };
        assert_eq!((early(true), early(false)), (None, Some(4)));
        assert_eq!(loans(t), 0);
        let left = catch_unwind(AssertUnwindSafe(|| {
            t.own.with(t, |_| -> u32 { panic!("inside a loan") })
        }));
        assert!(left.is_err());
        assert_eq!(loans(t), 0);
        assert_eq!(put(t, None).as_deref(), Some(&4));
        set_current_static::<TestThread>(None);
    }

    /// An interrupt that comes while the slot is being written does not read it.
    #[test]
    fn a_slot_being_written_is_not_read() {
        let t = running_thread();
        t.own.loans.store(WRITING, Ordering::Relaxed);
        assert!(catch_unwind(AssertUnwindSafe(|| read(t))).is_err());
        assert!(catch_unwind(AssertUnwindSafe(|| put(t, None))).is_err());
        assert_eq!(loans(t), WRITING, "left to its writer");
        t.own.loans.store(0, Ordering::Relaxed);
        set_current_static::<TestThread>(None);
    }

    /// Of a thread that does not run here, only one being made or a dead one has its slot
    /// changed: not one ready to run, nor one that left its CPU. A loan a dead thread took
    /// along is forgotten.
    #[test]
    fn only_a_new_or_a_dead_thread_s_slot_is_changed_by_another() {
        crate::testutil::install();
        let t = test_thread();
        assert!(put(t, Some(Arc::new(5))).is_none());
        for ctx in [CTX_FRESH, CTX_LIVE] {
            t.machine.ctx.store(ctx, AtomicOrdering::Release);
            assert!(catch_unwind(AssertUnwindSafe(|| put(t, None))).is_err());
            assert!(!sched_locked());
        }
        t.machine.ctx.store(CTX_DEAD, AtomicOrdering::Release);
        t.own.loans.store(2, Ordering::Relaxed);
        assert_eq!(put(t, None).as_deref(), Some(&5));
        assert_eq!(loans(t), 0);
    }

    /// The value and the pmap change together, and both old ones come back; a refusal changes
    /// neither.
    #[test]
    fn the_space_and_its_pmap_change_together() {
        let t = running_thread();
        let named = || t.machine.pmap_of(&sched_lock());
        let kernel = || Some(PmapRef::Kernel);
        assert!(
            set_space(t, &t.own, Some(Arc::new(6)), kernel())
                .1
                .is_none()
        );
        assert_eq!((read(t), named()), (Some(6), PmapRef::Kernel.as_ptr()));
        t.own.with(t, |_| {
            let r = catch_unwind(AssertUnwindSafe(|| set_space(t, &t.own, None, None)));
            assert!(r.is_err());
        });
        assert_eq!((read(t), named()), (Some(6), PmapRef::Kernel.as_ptr()));
        let (old, old_pm) = set_space(t, &t.own, None, None);
        assert_eq!(old.as_deref(), Some(&6));
        assert!(matches!(old_pm, Some(PmapRef::Kernel)));
        assert!(named().is_null());
        set_current_static::<TestThread>(None);
    }

    /// The running thread is pinned from a plain borrow; no other thread is.
    #[test]
    fn only_the_running_thread_is_pinned() {
        let (t, other) = (running_thread(), test_thread());
        assert!(current_pin_of(t).is_some_and(|p| core::ptr::eq(p.get_ref(), t)));
        assert!(current_pin_of(other).is_none());
        set_current_static::<TestThread>(None);
        assert!(current_pin_of(t).is_none());
    }
}
/* </TESTS> */

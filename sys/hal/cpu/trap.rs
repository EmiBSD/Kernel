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
//! What the machine's trap code asks the rest of the kernel: the registrations behind the
//! exception entry for kernel mode (`arch/<machine>/trap.rs`).
//!
//! The machine keeps the decode (the syndrome and fault address, which map a fault belongs
//! to, the frame's fix-ups, `pcb_onfault`) and asks the kernel for a page fault taken in
//! kernel mode through one registered [`KernelFault`] (`uvm_fault` on the right map,
//! `uvm_grow`). A trap from user mode asks nothing here since decision 56's E2: `entry`
//! classifies it and calls the kernel (`kernel::trap`) itself, downward; a forked child's
//! first return asks nothing since E1. The machine's hooks the
//! C keeps in its `struct cpu_info` (`ci_flush_bp`, `ci_serror`, which the CPU and PSCI
//! drivers still in `bsd` choose and rewrite) are [`CpuHooks`]; the kernel debugger
//! (`db_ktrap`) is [`Debugger`]; `fault()`'s claim of the CPU's panic buffer is the hooks'
//! too.
//!
//! **Before registration** (early boot): a kernel page fault is a failed fault (the
//! `pcb_onfault` recovery, else `panic(9)`, as an unserved `uvm_fault`); the hooks do nothing
//! and no debugger answers (`db_ktrap` returns 0, as the C without `DDB`).
//!
//! ## Deviations
//! - The debugger IPI's entry (`ARM_IPI_DDB`'s `db_enter()`, [`db_enter`]) is marked on its
//!   CPU while it runs, and the debugger's trap entry takes the mark ([`take_ipi_entry`]):
//!   `bsd`'s `db_ktrap` drops an IPI entry that finds its CPU running (its own rule and
//!   deviation, `arch/arm64/arm64/db_interface.rs`, U17). The C cannot tell the IPI's trap
//!   from any other breakpoint. The mark is a fact about the trap, not a policy: `hal`
//!   decides nothing with it.
//!
//! ## Redesign
//! - Not a port: the C's `trap.c` calls `uvm_fault`, `trapsignal`, `userret`, ... by name.
//!   Here the machine code is `hal`'s and those are the kernel's, so they are reached through
//!   one trait registered once: the arrows go down, and what goes up is one audited
//!   registration.
//! - Decision 56 (E2): the trait was the kernel's whole answer to a trap (eight methods,
//!   seven of them for a trap from user mode); it is [`KernelFault`], the page fault of a
//!   kernel-mode trap alone. The rest is `kernel::trap`'s door, which `entry` calls downward,
//!   so on a trap from user mode `hal` calls the kernel for nothing (docs/ENTRY.md, R5);
//!   `FaultSource` lost its `User` arm (the user fault is `kernel::trap::fault`'s).
//! - `ci_flush_bp`, `ci_serror` (`struct cpu_info`'s function pointers) are [`CpuHooks`],
//!   whose methods act on the running CPU's choice: the PSCI driver rewrites the choice on
//!   its first call (`psci_flush_bp`), which a set-once slot per CPU could not hold. So is
//!   `fault()`'s `ci_panicbuf`, a member of the machine's `cpu_info` that only its owner
//!   names.

use core::sync::atomic::{AtomicU32, Ordering};

use crate::bridges::AlreadyRegistered;
use crate::sync::once::OnceStatic;
use crate::sync::percpu::PerCpu;
use crate::vm::pmap::VmProt;
use sysdefs::base::errno::Errno;

/// The machine's trap frame (`struct trapframe`), as the exception entry saved it.
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
pub use crate::arch::arm64::include::frame::Trapframe;

/// The host's trap frame: no exception entry runs there, so nothing is saved.
#[cfg(not(target_os = "none"))]
#[derive(Clone, Copy, Debug, Default)]
pub struct Trapframe;

/// Which map serves a page fault taken in kernel mode, as the machine decided from the fault
/// (the C's choice of `map` in `kdata_abort`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultSource {
    /// A kernel access to a user address by an unprivileged load or store
    /// (`kdata_abort`'s `&p->p_vmspace->vm_map`: the copy routines): the running process's
    /// map, `uvm_grow` when served.
    KernelUser,
    /// A kernel address, or a user one under `pcb_onfault` (`kdata_abort`'s `kernel_map`).
    Kernel,
}

/// What the machine's trap code asks the kernel for a page fault taken in kernel mode (the
/// machine-independent call of `trap.c`'s `kdata_abort`), registered once by the kernel's boot
/// path ([`install`]).
pub trait KernelFault: Sync {
    /// `pmap_fault_fixup(map->pmap, va, access)`, then `uvm_fault(map, va, 0, access)` and,
    /// for a process's map, `uvm_grow(p, va)` when it was served, on the map `source` names.
    /// `va` is the faulting page (`trunc_page(far)`); the error is `uvm_fault`'s.
    fn page_fault(&self, source: FaultSource, va: usize, access: VmProt) -> Result<(), Errno>;
}

/// The machine's per-CPU hooks a trap calls (`struct cpu_info`'s `ci_flush_bp` and
/// `ci_serror`), as the CPU code that chooses them registers them (`bsd`'s arm64 `cpu.c`
/// and its PSCI driver, N7). The defaults are a CPU that needs neither.
pub trait CpuHooks: Sync {
    /// `curcpu()->ci_flush_bp()`: the branch predictor flushed (Spectre-V2), as the running
    /// CPU's choice says.
    fn flush_bp(&self) {}
    /// `ci->ci_serror()`, when the running CPU has one: the implementation's own SError
    /// report.
    fn serror(&self) {}
    /// `fault(fmt, ...)` of the trap code: `panicstr` claimed for the running CPU's
    /// `ci_panicbuf`, `args` formatted into it and printed (`db_printf("%s\n")` under
    /// `DDB`), before the `panic(9)` or the debugger that follows. The default prints the
    /// line.
    fn fault(&self, args: core::fmt::Arguments<'_>) {
        crate::prf::printf(format_args!("{args}\n"));
    }
    /// `cpu_halt()`: the running CPU stops for good (an `ARM_IPI_HALT`, N7.2a2's interrupt
    /// controllers in the kernel); the machine's CPU code (`bsd`'s `cpu.c`, N7.2c) parks it.
    /// The default, with no CPU code registered, is `panic(9)`: nothing else can stop a CPU.
    fn halt(&self) {
        crate::assert::hal_panic(format_args!("cpu_halt: no CPU hooks"));
    }
}

/// The kernel debugger's entry from a trap (`db_ktrap`), registered by `ddb` (`bsd`'s, N9).
pub trait Debugger: Sync {
    /// `db_ktrap(type, frame)`: whether the debugger handled the trap.
    fn ktrap(&self, kind: i32, frame: &mut Trapframe) -> bool;
    /// `db_enter()`: enter the debugger on this CPU (an `ARM_IPI_DDB`, N7.2a2's interrupt
    /// controllers in the kernel). The default is the C without `DDB`: nothing.
    fn enter(&self) {}
}

/// The registered kernel-mode fault handler.
static HANDLER: OnceStatic<&'static dyn KernelFault> = OnceStatic::new();
/// The registered CPU hooks.
static HOOKS: OnceStatic<&'static dyn CpuHooks> = OnceStatic::new();
/// The registered debugger.
static DEBUGGER: OnceStatic<&'static dyn Debugger> = OnceStatic::new();

/// Registers the kernel-mode fault handler, once (a second registration keeps the first).
pub fn install(h: &'static dyn KernelFault) -> Result<(), AlreadyRegistered> {
    HANDLER.set(h).map_err(|_| AlreadyRegistered("KernelFault"))
}

/// Registers the CPU hooks, once.
pub fn install_cpu_hooks(h: &'static dyn CpuHooks) -> Result<(), AlreadyRegistered> {
    HOOKS.set(h).map_err(|_| AlreadyRegistered("CpuHooks"))
}

/// Registers the kernel debugger, once.
pub fn install_debugger(d: &'static dyn Debugger) -> Result<(), AlreadyRegistered> {
    DEBUGGER.set(d).map_err(|_| AlreadyRegistered("Debugger"))
}

/// `cpu_halt()`: the running CPU stops, through the registered CPU hooks (`panic(9)` before
/// them: [`CpuHooks::halt`]'s default).
pub fn cpu_halt() {
    match HOOKS.get() {
        Some(h) => h.halt(),
        None => crate::assert::hal_panic(format_args!("cpu_halt: no CPU hooks")),
    }
}

/// A fault inside a [`call_recoverable`] call: its address (`FAR_EL1`) and whether it was an
/// instruction fetch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Faulted {
    /// The faulting address.
    pub far: u64,
    /// An instruction fetch (`execute`), else a data access.
    pub exe: bool,
}

impl Faulted {
    /// The line the C's `kdata_abort` prints, through `fault()`, before its debugger recovers a
    /// fault at a user address (`attempt to %s user address 0x%llx from EL1`), for a
    /// recovered fault at a user address; nothing for one at a kernel address, which the C
    /// does not recover (it panics).
    pub fn report(&self) {
        if self.far >> 63 == 0 {
            crate::prf::printf(format_args!(
                "attempt to {} user address 0x{:x} from EL1\n",
                if self.exe { "execute" } else { "access" },
                self.far
            ));
        }
    }
}

/// ddb's `call` (U28, the user's option B of 2026-11-28): the function at `fn_va` called
/// with `args` (ten `long`s, as the C's `db_fncall`), its result; a fault in it ends the call
/// with [`Faulted`] instead of a panic (the machine's checkpoint and the running thread's
/// `pcb_onfault`, the trap's recovery). The C's ddb recovers the same faults through
/// `db_recover`'s `longjmp` from its trap entry; here only the called function's frames are
/// abandoned, never the debugger's. The address is the debugger's operator's: ddb trusts
/// them, as the C. The recovery is the trap's, at `ci_idepth == 0` only, as the C's
/// `kdata_abort`.
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
pub fn call_recoverable(fn_va: usize, args: [u64; 10]) -> Result<u64, Faulted> {
    crate::arch::current::trap::call_recoverable(fn_va, &args)
}

/// [`call_recoverable`] of the host double: a host thread cannot call a kernel address, so
/// the call faults at once at `fn_va`.
#[cfg(not(target_os = "none"))]
pub fn call_recoverable(fn_va: usize, args: [u64; 10]) -> Result<u64, Faulted> {
    let _ = args;
    Err(Faulted {
        far: fn_va as u64,
        exe: true,
    })
}

/// Per CPU, 1 while the debugger IPI's entry ([`db_enter`]) runs on it: its trap is the
/// IPI's, which [`take_ipi_entry`] reads (and clears). Its invariant: no other trap on that
/// CPU comes between the store and `db_ktrap`'s take. `do_el1h_sync` turns the interrupts on
/// before the debugger (`arch/arm64/trap.rs`), so it holds only because nothing outranks an
/// active IPI: no interrupt nests there whose own trap could take the mark. Once
/// `db_write_bytes` is ported, a breakpoint set on `DdbDebugger::enter` or `db_enter` would
/// be that other trap and take the mark (it would then be seen as the IPI's).
static IPI_ENTRY: PerCpu<AtomicU32> = PerCpu::new();

/// `db_enter()` of the debugger IPI (`ARM_IPI_DDB`, the interrupt controllers in the
/// kernel): into the registered debugger, the entry marked on this CPU meanwhile (the
/// module's deviations); nothing without one (the C without `DDB`).
pub fn db_enter() {
    if let Some(d) = DEBUGGER.get() {
        ipi_entry(|| d.enter());
    }
}

/// `enter` with this CPU's IPI entry marked: the trap it raises is the debugger IPI's.
fn ipi_entry(enter: impl FnOnce()) {
    IPI_ENTRY.get().store(1, Ordering::Relaxed);
    enter();
    IPI_ENTRY.get().store(0, Ordering::Relaxed);
}

/// Whether the trap being entered is the debugger IPI's ([`db_enter`]), the mark taken, so
/// it answers once: the debugger's trap entry asks it (`bsd`'s `db_ktrap`, which decides
/// what a stale one is; the module's deviations).
pub fn take_ipi_entry() -> bool {
    IPI_ENTRY.get().swap(0, Ordering::Relaxed) != 0
}

/// The registered kernel-mode fault handler, `None` before registration: the machine's trap
/// code alone asks it.
#[cfg_attr(
    not(all(target_os = "none", target_arch = "aarch64")),
    allow(dead_code, reason = "the machine's trap code alone calls it")
)]
#[inline]
pub(crate) fn handler() -> Option<&'static dyn KernelFault> {
    HANDLER.get().copied()
}

/// `curcpu()->ci_flush_bp()`: nothing before the hooks are registered.
#[cfg_attr(
    not(all(target_os = "none", target_arch = "aarch64")),
    allow(dead_code, reason = "the machine's trap code alone calls it")
)]
#[inline]
pub(crate) fn flush_bp() {
    if let Some(h) = HOOKS.get() {
        h.flush_bp();
    }
}

/// `fault(fmt, ...)`: the registered hooks' (the running CPU's panic buffer), a printed line
/// before.
#[cfg_attr(
    not(all(target_os = "none", target_arch = "aarch64")),
    allow(dead_code, reason = "the machine's trap code alone calls it")
)]
pub(crate) fn fault(args: core::fmt::Arguments<'_>) {
    match HOOKS.get() {
        Some(h) => h.fault(args),
        None => crate::prf::printf(format_args!("{args}\n")),
    }
}

/// `if (ci->ci_serror) ci->ci_serror()`.
#[cfg_attr(
    not(all(target_os = "none", target_arch = "aarch64")),
    allow(dead_code, reason = "the machine's SError entry alone calls it")
)]
pub(crate) fn serror() {
    if let Some(h) = HOOKS.get() {
        h.serror();
    }
}

/// `db_ktrap(kind, frame)` when a debugger is registered; `None` without one (the C built
/// without `DDB`).
#[cfg_attr(
    not(all(target_os = "none", target_arch = "aarch64")),
    allow(dead_code, reason = "the machine's trap code alone calls it")
)]
pub(crate) fn debugger_ktrap(kind: i32, frame: &mut Trapframe) -> Option<bool> {
    DEBUGGER.get().map(|d| d.ktrap(kind, frame))
}

/// Whether a debugger is registered (the C's `#ifdef DDB`).
#[cfg_attr(
    not(all(target_os = "none", target_arch = "aarch64")),
    allow(dead_code, reason = "the machine's trap code alone calls it")
)]
pub(crate) fn have_debugger() -> bool {
    DEBUGGER.is_set()
}

/// `PROC_PC(p)` of the running thread: the user program counter of its trap frame
/// (`pcb_tf`; the instruction after the `svc` during a system call), 0 for a thread with
/// none. The running thread's alone: no other thread's frame is read from this CPU.
#[cfg(any(not(target_os = "none"), target_arch = "aarch64"))]
pub fn proc_pc() -> usize {
    user_regs::proc_pc()
}

/// `PROC_STACK(p)` of the running thread: the user stack pointer of its trap frame, 0 for a
/// thread with none.
#[cfg(any(not(target_os = "none"), target_arch = "aarch64"))]
pub fn proc_stack() -> usize {
    user_regs::proc_stack()
}

/// `PROC_PC(p)` and `PROC_STACK(p)` of the running thread at once (the system call
/// prologue's `MAP_STACK` check and `pin_check`), `(0, 0)` for a thread with no frame: one
/// access to the frame where the two would take two.
#[cfg(any(not(target_os = "none"), target_arch = "aarch64"))]
pub fn proc_regs() -> (usize, usize) {
    user_regs::proc_regs()
}

/// `setregs`' frame writes for the running thread, which is exec'ing a new program: its user
/// registers cleared, the stack pointer `sp`, the pc (and the link register) the program's
/// entry point `entry`, the user mode (arm64: EL0 with data independent timing), in one
/// borrow of the frame (decision 56's U8). Called outside any borrow of the frame (`exec`
/// runs inside the system call's body); a nested borrow is `panic(9)`.
#[cfg(any(not(target_os = "none"), target_arch = "aarch64"))]
pub fn set_exec_regs(sp: usize, entry: usize) {
    user_regs::set_exec_regs(sp, entry);
}

/// The machine's user frame (arm64's `UserFrame`).
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
use crate::arch::arm64::trap as user_regs;
/// The host's double: the registers a test set.
#[cfg(not(target_os = "none"))]
use crate::arch::host::sig as user_regs;

/// The host double's knob for [`proc_pc`] and [`proc_stack`].
#[cfg(not(target_os = "none"))]
pub use crate::arch::host::sig::set_user_regs;
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    struct Hooks;
    impl CpuHooks for Hooks {}

    /// The hooks' defaults do nothing, and a second registration keeps the first.
    #[test]
    fn hooks_register_once() {
        flush_bp();
        serror();
        static H: Hooks = Hooks;
        let first = install_cpu_hooks(&H);
        assert!(first.is_ok() || first == Err(AlreadyRegistered("CpuHooks")));
        assert_eq!(install_cpu_hooks(&H), Err(AlreadyRegistered("CpuHooks")));
        flush_bp();
        serror();
    }

    /// The IPI's mark is seen by its trap, once, and by no other trap (U17: the debugger tells
    /// the IPI's entry from a breakpoint by it).
    #[test]
    fn the_debugger_ipi_entry_is_seen_once_by_its_own_trap() {
        // Not the IPI's (a breakpoint, `db_enter` of a panic).
        assert!(!take_ipi_entry());
        // The IPI's: seen, once.
        ipi_entry(|| {
            assert!(take_ipi_entry(), "the IPI's trap sees its mark");
            assert!(!take_ipi_entry(), "the mark answers once");
        });
        // The mark does not outlive the entry.
        ipi_entry(|| {});
        assert!(!take_ipi_entry());
    }

    /// U28: the host double cannot call a kernel address, so its recoverable call faults at
    /// once, at the address it was given, as an instruction fetch; the report of a kernel
    /// address prints nothing (the C does not recover one), of a user one the trap's line.
    #[test]
    fn the_host_double_s_recoverable_call_faults_at_its_address() {
        let r = call_recoverable(0x8, [0; 10]);
        assert_eq!(
            r,
            Err(Faulted {
                far: 0x8,
                exe: true
            })
        );
        let k = call_recoverable(0xffff_0000_0000_1000, [1; 10]);
        assert_eq!(k.map_err(|f| f.far), Err(0xffff_0000_0000_1000));
        // The report reaches the console double without panicking either way.
        Faulted {
            far: 0x8,
            exe: true,
        }
        .report();
        Faulted {
            far: 0xffff_0000_0000_1000,
            exe: false,
        }
        .report();
    }

    /// `setregs`' writes land in the running thread's frame (the host double's registers).
    #[test]
    fn exec_registers_are_the_running_thread_s() {
        set_user_regs(1, 2);
        set_exec_regs(0x7f00_0000, 0x1_0000);
        assert_eq!(proc_regs(), (0x1_0000, 0x7f00_0000));
        assert_eq!((proc_pc(), proc_stack()), (0x1_0000, 0x7f00_0000));
    }

    /// Without a debugger, a trap is not the debugger's.
    #[test]
    fn no_debugger_answers_none() {
        if !have_debugger() {
            assert_eq!(debugger_ktrap(0, &mut Trapframe), None);
        }
    }
}
/* </TESTS> */

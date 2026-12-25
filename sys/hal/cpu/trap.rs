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
//! first return asks nothing since E1. The C's per-CPU `ci_flush_bp` is the kernel's `cpu(4)`'s
//! (`kernel::dev::arm64::cpu::flush_bp`, which the kernel's trap code calls itself) and
//! `ci_serror` the machine's SError entry's own test of `MIDR_EL1` (N7.2c c2: the
//! `CpuHooks` bridge is gone); the kernel debugger
//! (`db_ktrap`) is [`Debugger`]; `fault()` is `crate::panic`'s.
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
//! - `ci_flush_bp`, `ci_serror` (`struct cpu_info`'s function pointers) were `CpuHooks`
//!   (N4.8b to N7.2c c2), over `bsd`'s `cpu.c`; with `cpu.c` the kernel's, the flush is the
//!   kernel's own call, `ci_serror` (Apple's report) the SError entry's test of the running
//!   CPU's implementer, `cpu_halt` the kernel's interrupt controllers' direct call.
//! - N9.11: `db_active` is on while a [`DbSession`] lives, which only the token's holder opens
//!   ([`DbCallToken::session`]); LZ's ddb wrote a public flag.
//! - N9.11: `db_ktrap`'s last step, which arms or disarms the software step, runs here when the
//!   debugger returns (`step_state` is its rule), not in ddb; ddb's other two instructions are
//!   [`breakpoint`] and [`frame_address`].

use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

#[cfg(all(target_os = "none", target_arch = "aarch64"))]
use crate::arch::current::trap::single_step;
use crate::bridges::AlreadyRegistered;
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
use crate::cpu::ident::armreg::{DBG_MDSCR_KDE, DBG_MDSCR_SS, PSR_D, PSR_SS};
use crate::panic::DbSession;
use crate::sync::once::OnceStatic;
use crate::sync::percpu::PerCpu;
use crate::vm::pmap::{Pmap, VmProt};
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

/// The kernel debugger's entry from a trap (`db_ktrap`), registered by `ddb` (`bsd`'s, N9).
pub trait Debugger: Sync {
    /// `db_ktrap(type, frame)`: whether the debugger handled the trap.
    fn ktrap(&self, kind: i32, frame: &mut Trapframe) -> bool;
    /// `db_enter()`: enter the debugger on this CPU (an `ARM_IPI_DDB`, N7.2a2's interrupt
    /// controllers in the kernel). The default is the C without `DDB`: nothing.
    fn enter(&self) {}
    /// A BREAK on the console's line (`pluart_intr`'s `UART_DR_BE`, `comintr`'s): `if
    /// (db_console) db_enter()`, the console's way into the debugger (`ddb.console`), not
    /// the debugger IPI's. The default is the C without `DDB`: nothing.
    fn console_break(&self) {}
    /// `db_console` (`ddb.console`): whether the console may enter the debugger, the gate a
    /// console keyboard's debugger key tests before its driver's routine or `db_enter()`
    /// (`wskbd_debugger`). The default is the C without `DDB`: never.
    fn console_enabled(&self) -> bool {
        false
    }
    /// `db_resize(cols, rows)`: the debugger's page is the console screen's size (the
    /// console display's `wsdisplay_cnattach`). The default is the C without `DDB`: nothing.
    fn resize(&self, cols: i32, rows: i32) {
        let _ = (cols, rows);
    }
}

/// The registered kernel-mode fault handler.
static HANDLER: OnceStatic<&'static dyn KernelFault> = OnceStatic::new();
/// The registered debugger.
static DEBUGGER: OnceStatic<&'static dyn Debugger> = OnceStatic::new();

/// Registers the kernel-mode fault handler, once (a second registration keeps the first).
pub fn install(h: &'static dyn KernelFault) -> Result<(), AlreadyRegistered> {
    HANDLER.set(h).map_err(|_| AlreadyRegistered("KernelFault"))
}

/// Registers the kernel debugger, once.
pub fn install_debugger(d: &'static dyn Debugger) -> Result<(), AlreadyRegistered> {
    DEBUGGER.set(d).map_err(|_| AlreadyRegistered("Debugger"))
}

/// A kernel exception the trap reports and gives up on (the C's `we_re_toast` cases), with
/// the line the C's `fault()` prints for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KernelException {
    /// `EXCP_FP_SIMD`, `EXCP_TRAP_FP`.
    Fp,
    /// `EXCP_BRANCH_TGT`.
    BranchTarget,
    /// `EXCP_FPAC`.
    PointerAuth,
    /// Any other class the kernel does not handle (its `ESR_ELx_EXCEPTION`).
    Unknown(u32),
}

impl fmt::Display for KernelException {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fp => f.write_str("FP exception in kernel"),
            Self::BranchTarget => f.write_str("Branch target exception in kernel"),
            // The C's spelling.
            Self::PointerAuth => f.write_str("Pointher authentication failure in kernel"),
            Self::Unknown(class) => write!(f, "Unknown kernel exception 0x{class:02x}"),
        }
    }
}

/// Why a [`DbCallToken::call`] was cut short: what the C prints before its debugger
/// recovers the same fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultCause {
    /// An abort at a user address by an ordinary (privileged) access: the C's `kdata_abort`
    /// prints `attempt to %s user address 0x%llx from EL1` before it enters the debugger.
    UserAddress {
        /// An instruction fetch (`execute`), else a data access.
        exe: bool,
    },
    /// Any other abort: at a kernel address, or by an unprivileged access (`ldtr`/`sttr`)
    /// at a user one. The C prints nothing (it panics: U28's recorded deviation).
    Abort,
    /// A kernel exception: the C's `fault()` line, then `we_re_toast`'s syndrome line.
    Exception(KernelException),
}

/// A fault inside a [`DbCallToken::call`]: its cause and the trap's registers (`ESR_EL1`,
/// `FAR_EL1`, the faulting `ELR_EL1`). Its `Display` is what the C prints for it, for ddb
/// to print with `db_printf` (`hal` prints nothing on a recovered fault).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Faulted {
    /// What the C prints.
    pub cause: FaultCause,
    /// The syndrome.
    pub esr: u64,
    /// The faulting address.
    pub far: u64,
    /// The faulting instruction's address.
    pub elr: u64,
}

impl fmt::Display for Faulted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.cause {
            FaultCause::UserAddress { exe } => writeln!(
                f,
                "attempt to {} user address 0x{:x} from EL1",
                if exe { "execute" } else { "access" },
                self.far
            ),
            FaultCause::Abort => Ok(()),
            // `fault()`'s line, then `we_re_toast`'s, which the C prints without a newline
            // (its `db_error` line follows on the same line).
            FaultCause::Exception(k) => write!(
                f,
                "{k}\nesr 0x{:08x} far 0x{:016x} elr 0x{:016x}",
                self.esr, self.far, self.elr
            ),
        }
    }
}

/// The right to ddb's `call` and ddb's reads (U28, the user's option B of 2026-11-28): a call
/// of any kernel address with ten words, and a read of the word at any address, whose faults
/// come back as [`Faulted`]; and to be in ddb ([`DbCallToken::session`]). One per kernel, taken once by `bsd`'s boot
/// (`hal_bridges_first`, beside `KcopyToken`, before any code of the kernel or ABI crates
/// runs: their later takes get `None`), for ddb only.
///
/// The holder's contract (`sys/hal/mem/trust.rs`): every address it passes to
/// [`DbCallToken::call`] is the one the debugger's operator typed after `call`, and every
/// address it passes to [`DbCallToken::peek`] is one ddb reads (a trace's frame chain, the
/// address typed after `trace` or `show mbuf`, `socket` and `route`, or one read there), which ddb trusts, as the C; nothing here checks that a
/// `call` address names a function of ten `long`s, or what a read address holds.
pub struct DbCallToken {
    _private: (),
}

/// The one token.
static DB_CALL_TOKEN: DbCallToken = DbCallToken { _private: () };
/// Whether [`DB_CALL_TOKEN`] was taken.
static DB_CALL_TAKEN: AtomicBool = AtomicBool::new(false);

impl DbCallToken {
    /// The token, to its first taker only; `None` afterwards.
    pub fn take() -> Option<&'static DbCallToken> {
        if DB_CALL_TAKEN.swap(true, Ordering::AcqRel) {
            None
        } else {
            Some(&DB_CALL_TOKEN)
        }
    }

    /// `db_active++`, and `db_active--` when the session is dropped: this CPU is in ddb, where
    /// no mutex excludes ([`crate::panic::past_caring`]). ddb opens one once it is the only CPU
    /// running (`db_enter_ddb`), and one inside another for a trap taken in ddb.
    pub fn session(&self) -> DbSession<'static> {
        DbSession::enter()
    }

    /// The operator typed a line at ddb's prompt: this CPU's debugger works, so the panics of what
    /// the line runs are counted from none (`crate::panic`'s bound).
    pub fn answered(&self) {
        crate::cpu::curcpu().set_panic_depth(0);
    }

    /// ddb's `call`: the function at `fn_va` called with `args` (ten `long`s, as the C's
    /// `db_fncall`), its result; a fault in it ends the call with [`Faulted`] instead of a
    /// panic (the machine's per-thread checkpoint and the running thread's `pcb_onfault`,
    /// the trap's recovery, at the interrupt depth the call started at: see
    /// `db_call_recovery`). The C's ddb recovers the same faults through `db_recover`'s
    /// `longjmp` from its trap entry, at any depth; here only the called function's frames
    /// are abandoned, never the debugger's. Before the first thread (no pcb) the call is a
    /// plain one and a fault in it panics.
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    pub fn call(&self, fn_va: usize, args: [u64; 10]) -> Result<u64, Faulted> {
        crate::arch::current::trap::call_recoverable(fn_va, &args)
    }

    /// ddb's read of the word at `addr` (`db_get_value`, arm64's trace): one load run through
    /// [`DbCallToken::call`]'s checkpoint, so a fault in it comes back as [`Faulted`] at the
    /// session's interrupt depth, as the C's `db_read_bytes` fault comes back through
    /// `db_recover`. Before the first thread (no pcb) the load is a plain one and a fault in
    /// it is not recovered.
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    pub fn peek(&self, addr: usize) -> Result<u64, Faulted> {
        crate::arch::current::trap::peek_recoverable(addr)
    }

    /// [`DbCallToken::peek`] of the host double: a host thread cannot read a kernel address,
    /// so the read faults at once at `addr`, as a data access.
    #[cfg(not(target_os = "none"))]
    pub fn peek(&self, addr: usize) -> Result<u64, Faulted> {
        let cause = if addr >> 63 == 0 {
            FaultCause::UserAddress { exe: false }
        } else {
            FaultCause::Abort
        };
        Err(Faulted {
            cause,
            esr: 0,
            far: addr as u64,
            elr: 0,
        })
    }

    /// [`DbCallToken::call`] of the host double: a host thread cannot call a kernel
    /// address, so the call faults at once at `fn_va`, as an instruction fetch.
    #[cfg(not(target_os = "none"))]
    pub fn call(&self, fn_va: usize, args: [u64; 10]) -> Result<u64, Faulted> {
        let _ = args;
        let cause = if fn_va >> 63 == 0 {
            FaultCause::UserAddress { exe: true }
        } else {
            FaultCause::Abort
        };
        Err(Faulted {
            cause,
            esr: 0,
            far: fn_va as u64,
            elr: fn_va as u64,
        })
    }
}

/// What the trap does with a fault while `pcb_onfault` holds a ddb call's fault target.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DbRecovery {
    /// Resume at the target: the call's checkpoint is a frame above the fault on this stack.
    Resume,
    /// Not this call's fault: the depth differs from the call's (an interrupt taken during
    /// it), so the trap's ordinary rule applies.
    NotHere,
    /// The target is armed but its link is null or names no frame above the fault on this
    /// stack (a forked child's inherited `pcb_onfault`, a corrupt pcb): `panic(9)`, and the
    /// link is never loaded.
    BadLink,
}

/// The rule behind [`DbRecovery`] (U28): a fault at interrupt depth `idepth`, its trap frame
/// at `frame`, while the running thread's innermost call started at `call_idepth` and linked
/// its checkpoint at `link`, on a kernel stack of at most `stack` bytes. The checkpoint is
/// the calling thread's (its pcb's, per thread), and it must lie above the fault's trap frame
/// on the same stack, 16-byte aligned, as the trampoline's frame is: the frames of the called
/// function, then the trap's, are pushed below it.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
pub(crate) const fn db_call_recovery(
    idepth: u32,
    call_idepth: u32,
    link: usize,
    frame: usize,
    stack: usize,
) -> DbRecovery {
    if idepth != call_idepth {
        return DbRecovery::NotHere;
    }
    if link == 0 || !link.is_multiple_of(16) || link <= frame || link - frame >= stack {
        return DbRecovery::BadLink;
    }
    DbRecovery::Resume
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

/// A console driver saw a BREAK on its line (the kernel's pluart(4)): into the registered
/// debugger when `ddb.console` allows it ([`Debugger::console_break`]), unmarked (the trap is
/// no IPI's); nothing without a debugger.
pub fn console_break() {
    if let Some(d) = DEBUGGER.get() {
        d.console_break();
    }
}

/// `db_console` of the registered debugger ([`Debugger::console_enabled`]); `false` without
/// one (the C without `DDB`).
pub fn db_console() -> bool {
    DEBUGGER.get().is_some_and(|d| d.console_enabled())
}

/// `db_resize(cols, rows)` of the console display: the registered debugger's page size
/// ([`Debugger::resize`]); nothing without a debugger.
pub fn db_resize(cols: i32, rows: i32) {
    if let Some(d) = DEBUGGER.get() {
        d.resize(cols, rows);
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

/// `db_ktrap(kind, frame)` when a debugger is registered; `None` without one (the C built
/// without `DDB`): a breakpoint, a watchpoint or a step. What the CPU's panics counted in the
/// debugger ends with it (`crate::panic`'s bound).
#[cfg_attr(
    not(all(target_os = "none", target_arch = "aarch64")),
    allow(dead_code, reason = "the machine's trap code alone calls it")
)]
pub(crate) fn debugger_ktrap(kind: i32, frame: &mut Trapframe) -> Option<bool> {
    let d = DEBUGGER.get()?;
    Some(ktrap_counted(*d, crate::cpu::curcpu(), 0, kind, frame))
}

/// [`debugger_ktrap`] of a fault that `crate::panic::fault` said, which counts as one more of the
/// CPU's nested panics for as long as the debugger runs.
#[cfg_attr(
    not(all(target_os = "none", target_arch = "aarch64")),
    allow(dead_code, reason = "the machine's trap code alone calls it")
)]
pub(crate) fn debugger_fault(kind: i32, frame: &mut Trapframe) -> Option<bool> {
    let d = DEBUGGER.get()?;
    Some(ktrap_counted(*d, crate::cpu::curcpu(), 1, kind, frame))
}

/// `d`'s `ktrap` with `core`'s panics `more` deeper, and as deep as before after it: it goes on
/// with the count of the panic it was entered from, so a debugger that faults before its prompt
/// meets the bound; [`DbCallToken::answered`] starts the count again.
fn ktrap_counted(
    d: &dyn Debugger,
    core: &crate::cpu::CpuCore,
    more: u32,
    kind: i32,
    frame: &mut Trapframe,
) -> bool {
    let depth = core.panic_depth();
    core.set_panic_depth(depth + more);
    let handled = d.ktrap(kind, frame);
    if handled {
        single_step(frame);
    }
    core.set_panic_depth(depth);
    handled
}

/// The host's `single_step` (`arch/arm64/trap.rs`): no register arms a step there.
#[cfg(not(target_os = "none"))]
fn single_step(_frame: &mut Trapframe) {}

/// The rule of the end of `db_ktrap`: the frame's saved status and `MDSCR_EL1` once the debugger
/// has returned, from what they were. A step (`PSR_SS`, `db_set_single_step`) needs the kernel's
/// debug exceptions enabled in both; without one they are off in both.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
pub(crate) const fn step_state(spsr: u64, mdscr: u64) -> (u64, u64) {
    if spsr & PSR_SS != 0 {
        (spsr & !PSR_D, mdscr | DBG_MDSCR_KDE | DBG_MDSCR_SS)
    } else {
        (spsr | PSR_D, mdscr & !(DBG_MDSCR_KDE | DBG_MDSCR_SS))
    }
}

/// `db_enter()`'s breakpoint: enters the registered debugger on this CPU, and goes on once the
/// operator lets it; without a debugger, `panic(9)` ("No debugger in kernel"), so its callers ask
/// first whether the console or an IPI may (`ddb.console`, `ARM_IPI_DDB`). Inlined, so the frame the
/// debugger shows first is its caller's.
#[cfg(any(not(target_os = "none"), target_arch = "aarch64"))]
#[inline(always)]
pub fn breakpoint() {
    debug::breakpoint();
}

/// The caller's frame address (`__builtin_frame_address(0)`), a number: where `db_stack_dump`'s
/// trace starts, its words read through [`DbCallToken::peek`].
#[cfg(any(not(target_os = "none"), target_arch = "aarch64"))]
#[inline(always)]
pub fn frame_address() -> usize {
    debug::frame_address()
}

/// Whether a debugger is registered (the C's `#ifdef DDB`).
#[cfg_attr(
    not(all(target_os = "none", target_arch = "aarch64")),
    allow(dead_code, reason = "the machine's trap code alone calls it")
)]
pub(crate) fn have_debugger() -> bool {
    DEBUGGER.is_set()
}

/// The bytes of a process's machine secret ([`ExecSeed`]): arm64's five pointer
/// authentication keys of two words.
pub const EXEC_SEED_BYTES: usize = 80;

/// The random bytes the machine wants for the process at each exec: arm64's
/// `pm_ap{ia,da,ib,db,ga}key`, low then high, in the order `setregs` draws them.
///
/// The kernel draws ([`ExecSeed::draw`], the C's five `arc4random_buf` in one) and `hal`
/// stores and loads. A secret: drawn where it lives, lent and never moved, copied or
/// printed (no `Copy`, `Clone` or `Debug`), and wiped by its drop.
pub struct ExecSeed {
    bytes: [u8; EXEC_SEED_BYTES],
    drawn: bool,
}

impl ExecSeed {
    /// A seed not drawn yet, which no pmap takes.
    pub const fn new() -> Self {
        Self {
            bytes: [0; EXEC_SEED_BYTES],
            drawn: false,
        }
    }

    /// Fills the bytes in place with `fill` (`arc4random_buf`).
    pub fn draw(&mut self, fill: impl FnOnce(&mut [u8])) {
        fill(&mut self.bytes);
        self.drawn = true;
    }

    /// The bytes, once they are drawn.
    pub(crate) fn drawn(&self) -> Option<&[u8; EXEC_SEED_BYTES]> {
        self.drawn.then_some(&self.bytes)
    }

    /// The bytes zeroed where they are, and the seed not drawn.
    fn wipe(&mut self) {
        crate::mem::explicit_bzero(&mut self.bytes);
        self.drawn = false;
    }
}

impl Default for ExecSeed {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for ExecSeed {
    fn drop(&mut self) {
        self.wipe();
    }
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

/// `setregs` for the running thread, which is exec'ing a new program: branch target
/// identification on `pm`'s executable pages when `btcfi` (`pm`: the pmap of the thread's new
/// address space; `EXEC_NOBTCFI` programs opt out; a machine without it ignores `btcfi`),
/// `seed` as the process's machine secret (arm64: its pointer authentication keys, in `pm`
/// and, where this CPU has them, in its registers; `panic(9)` for a seed not drawn or the
/// kernel pmap), the thread's FP state forgotten, its user registers cleared, the stack
/// pointer `sp`, the pc (and the link register) the program's entry point `entry`, the user
/// mode (arm64: EL0 with data independent timing), the registers in one borrow of the frame
/// (decision 56's U8).
/// Called outside any borrow of the frame (`exec` runs inside the system call's body); a
/// nested borrow is `panic(9)`.
#[cfg(any(not(target_os = "none"), target_arch = "aarch64"))]
pub fn set_exec_regs(pm: &Pmap, sp: usize, entry: usize, btcfi: bool, seed: &ExecSeed) {
    user_regs::set_exec_regs(pm, sp, entry, btcfi, seed);
}

/// The machine's breakpoint and frame address.
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
use crate::arch::arm64::trap as debug;
/// The host's double: the breakpoints are counted, a frame's address is 0.
#[cfg(not(target_os = "none"))]
use crate::arch::host::cpu as debug;

/// How many breakpoints the calling thread took, for the host tests of what enters ddb.
#[cfg(not(target_os = "none"))]
pub use crate::arch::host::cpu::breakpoints;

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

    /// A console BREAK with no debugger registered (the C without `DDB`) is nothing, and
    /// marks no IPI entry.
    #[test]
    fn a_console_break_without_a_debugger_is_nothing() {
        console_break();
        assert!(!take_ipi_entry());
        assert!(!db_console(), "no debugger, no ddb.console");
    }

    /// A step asked for (`PSR_SS`) unmasks the kernel's debug exceptions in the frame and turns
    /// them on in `MDSCR_EL1`; no step undoes both; nothing else of either changes.
    #[test]
    fn a_step_changes_the_frame_and_the_register_together() {
        use crate::cpu::ident::armreg::DBG_MDSCR_TDCC;

        let other = 0x6000_00c5;
        let on = DBG_MDSCR_KDE | DBG_MDSCR_SS;
        for psr_d in [0, PSR_D] {
            for mdscr in [0, on, DBG_MDSCR_TDCC, DBG_MDSCR_TDCC | DBG_MDSCR_SS] {
                assert_eq!(
                    step_state(other | PSR_SS | psr_d, mdscr),
                    (other | PSR_SS, mdscr | on)
                );
                assert_eq!(
                    step_state(other | psr_d, mdscr),
                    (other | PSR_D, mdscr & !on)
                );
            }
        }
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
    /// once, at the address it was given, as an instruction fetch; the lines are the C's.
    #[test]
    fn the_host_double_s_recoverable_call_faults_at_its_address() {
        let t = &DB_CALL_TOKEN;
        let r = t.call(0x8, [0; 10]);
        assert_eq!(
            r.map_err(|f| (f.cause, f.far)),
            Err((FaultCause::UserAddress { exe: true }, 0x8))
        );
        let k = t.call(0xffff_0000_0000_1000, [1; 10]);
        assert_eq!(
            k.map_err(|f| (f.cause, f.far)),
            Err((FaultCause::Abort, 0xffff_0000_0000_1000))
        );
        let line = |f: Faulted| {
            let mut s = std::string::String::new();
            fmt::write(&mut s, format_args!("{f}")).unwrap();
            s
        };
        assert_eq!(
            line(r.unwrap_err()),
            "attempt to execute user address 0x8 from EL1\n"
        );
        assert_eq!(line(k.unwrap_err()), "");
        // A read (the trace's) faults as a data access: the C's `access` line.
        assert_eq!(
            line(t.peek(0x8).unwrap_err()),
            "attempt to access user address 0x8 from EL1\n"
        );
        let toast = Faulted {
            cause: FaultCause::Exception(KernelException::Unknown(0x22)),
            esr: 0x8a00_0000,
            far: 0xffff_ff80_0010_0002,
            elr: 0xffff_ff80_0010_0002,
        };
        assert_eq!(
            line(toast),
            "Unknown kernel exception 0x22\nesr 0x8a000000 far 0xffffff8000100002 elr 0xffffff8000100002"
        );
    }

    /// U28 (B2): a ddb call's checkpoint is honoured only at the call's own depth, and only
    /// when the link is a frame above the fault on the same stack; a null link (a forked
    /// child's inherited target), one below the fault, one another stack's or misaligned is
    /// refused, never loaded.
    #[test]
    fn a_ddb_call_s_checkpoint_is_the_calling_thread_s_frame_above_the_fault() {
        const STACK: usize = 6 * 4096;
        let frame = 0xffff_ff80_0123_4000;
        let link = frame + 0x400;
        assert_eq!(
            db_call_recovery(0, 0, link, frame, STACK),
            DbRecovery::Resume
        );
        // A call made in a ddb session entered from an interrupt (S1): its depth, 1.
        assert_eq!(
            db_call_recovery(1, 1, link, frame, STACK),
            DbRecovery::Resume
        );
        // An interrupt taken during the call faulted: the trap's ordinary rule.
        assert_eq!(
            db_call_recovery(1, 0, link, frame, STACK),
            DbRecovery::NotHere
        );
        // No checkpoint on this thread (a child forked during the call).
        assert_eq!(db_call_recovery(0, 0, 0, frame, STACK), DbRecovery::BadLink);
        // Below the fault, at it, on another stack, misaligned.
        assert_eq!(
            db_call_recovery(0, 0, frame - 0x10, frame, STACK),
            DbRecovery::BadLink
        );
        assert_eq!(
            db_call_recovery(0, 0, frame, frame, STACK),
            DbRecovery::BadLink
        );
        assert_eq!(
            db_call_recovery(0, 0, frame + STACK, frame, STACK),
            DbRecovery::BadLink
        );
        assert_eq!(
            db_call_recovery(0, 0, link + 8, frame, STACK),
            DbRecovery::BadLink
        );
    }

    /// U28 (B1): the call's token goes to its first taker only.
    #[test]
    fn the_ddb_call_token_is_taken_once() {
        assert!(
            DbCallToken::take().is_some(),
            "the first take gets the token"
        );
        assert!(DbCallToken::take().is_none(), "a second take gets nothing");
    }

    /// `setregs`' writes land in the running thread's frame (the host double's registers).
    #[test]
    fn exec_registers_are_the_running_thread_s() {
        let _ = crate::testutil::pmap_boot();
        let pm = crate::vm::pmap::create().unwrap();
        let mut seed = ExecSeed::new();
        seed.draw(|b| b.fill(0x5a));
        set_user_regs(1, 2);
        set_exec_regs(&pm, 0x7f00_0000, 0x1_0000, true, &seed);
        assert_eq!(proc_regs(), (0x1_0000, 0x7f00_0000));
        assert_eq!((proc_pc(), proc_stack()), (0x1_0000, 0x7f00_0000));
        // The seed is the new address space's.
        assert_eq!(pm.exec_seed_words(), [0x5a5a_5a5a_5a5a_5a5a; 10]);
    }

    /// Every draw is a new secret: the bytes are `fill`'s, all of them.
    #[test]
    fn a_seed_is_what_was_drawn_last() {
        let mut next = 0u8;
        let mut count = |b: &mut [u8]| {
            for x in b.iter_mut() {
                next = next.wrapping_add(1);
                *x = next;
            }
        };
        let (mut a, mut b) = (ExecSeed::new(), ExecSeed::default());
        assert!(a.drawn().is_none(), "zeros are no seed");
        a.draw(&mut count);
        b.draw(&mut count);
        let (one, two) = (*a.drawn().unwrap(), *b.drawn().unwrap());
        assert_eq!((one[0], one[79]), (1, 80));
        assert_eq!((two[0], two[79]), (81, 160));
        a.draw(&mut count);
        assert_eq!(
            a.drawn().unwrap()[0],
            161,
            "a second draw replaces the first"
        );
    }

    /// What the drop does: the bytes zeroed where they are, and no seed left to take.
    #[test]
    fn a_wiped_seed_has_no_byte_left_and_is_not_drawn() {
        let mut seed = ExecSeed::new();
        seed.draw(|b| b.fill(0xa5));
        seed.wipe();
        assert_eq!(seed.bytes, [0; EXEC_SEED_BYTES]);
        assert!(seed.drawn().is_none());
    }

    /// A debugger over a CPU of the test's own, which faults in what it shows before its prompt, or
    /// answers `lines` lines whose commands fault, each in a debugger of its own.
    struct Ddb {
        core: crate::cpu::CpuCore,
        prompt: bool,
        lines: AtomicU32,
        /// The deepest that a panic was.
        deepest: AtomicU32,
    }

    impl Ddb {
        fn new(prompt: bool, lines: u32) -> Self {
            Self {
                core: crate::cpu::CpuCore::new(),
                prompt,
                lines: AtomicU32::new(lines),
                deepest: AtomicU32::new(0),
            }
        }

        /// A panic of the CPU's, or a fault that its trap says: into the debugger, while the panic
        /// has the whole of `panic()`.
        fn die(&self, fault: bool) {
            let depth = if fault {
                self.core.panic_depth() + 1
            } else {
                self.core.panic_deeper()
            };
            self.deepest.fetch_max(depth, Ordering::Relaxed);
            if depth <= crate::panic::DEPTH_MAX {
                ktrap_counted(self, &self.core, u32::from(fault), 0, &mut Trapframe);
            }
        }
    }

    impl Debugger for Ddb {
        fn ktrap(&self, _: i32, _: &mut Trapframe) -> bool {
            if self.prompt {
                if self.lines.load(Ordering::Relaxed) != 0 {
                    self.lines.fetch_sub(1, Ordering::Relaxed);
                    self.core.set_panic_depth(0); // `answered`
                    self.die(false);
                }
            } else {
                // the thread list, then the stack trace
                self.die(true);
            }
            true
        }
    }

    /// A debugger that faults before its prompt meets the panics' bound, whichever way it was
    /// entered; an operator whose every line panics never does; and the CPU's count is what it was
    /// when the debugger is left.
    #[test]
    fn a_debugger_without_a_prompt_ends_and_one_with_it_goes_on() {
        let max = crate::panic::DEPTH_MAX;
        for fault in [false, true] {
            let stuck = Ddb::new(false, 0);
            stuck.die(fault);
            assert_eq!(stuck.deepest.load(Ordering::Relaxed), max + 1);
            assert_eq!(stuck.core.panic_depth(), u32::from(!fault));

            let operated = Ddb::new(true, 50);
            operated.die(fault);
            assert_eq!(operated.lines.load(Ordering::Relaxed), 0);
            assert_eq!(operated.deepest.load(Ordering::Relaxed), 1);
            assert_eq!(operated.core.panic_depth(), u32::from(!fault));
        }
    }

    /// Without a debugger, a trap is not the debugger's.
    #[test]
    fn no_debugger_answers_none() {
        if !have_debugger() {
            assert_eq!(debugger_ktrap(0, &mut Trapframe), None);
            assert_eq!(debugger_fault(0, &mut Trapframe), None);
        }
    }
}
/* </TESTS> */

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
 * Copyright (c) 1982, 1986, 1989, 1993
 *	The Regents of the University of California.  All rights reserved.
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
 *	@(#)kern_xxx.c	8.2 (Berkeley) 11/14/93
 */
/* </LICENSES> */

/* <CODE> */
//! `<sys/syscall_mi.h>`: the machine-independent part of a system call, around the
//! trap's classification (`entry`, through `kernel::trap`), and the fault on a process's map
//! the trap code serves.
//!
//! Upstream: sys/sys/syscall_mi.h @ 3ce1f3f79392
//! Upstream: sys/kern/kern_xxx.c @ 3ce1f3f79392
//! LZ: sys/sys/syscall_mi.rs@3c62ede68802
//! LZ: sys/kern/kern_xxx.rs@3c62ede68802
//!
//! [`mi_syscall`] is the C's prologue around a system call's body: the thread's credentials
//! refreshed, the stack pointer checked to lie in a `MAP_STACK` mapping (`uvm_map_inentry`),
//! the call site checked against the pinned system calls ([`pin_check`]), `pledge(2)`, and
//! the kernel lock around the body unless the call is `SY_NOLOCK`. Every path into a system
//! call's body comes through it: `bsd`'s `Legacy` path (`sysent[]`) and each `Native`
//! entry of the ABI's table (`bsd`'s wrappers over the kernel's functions), the body
//! a closure over the row. The fault on a process's map is [`uvm_user_fault`], which
//! `kernel::trap` serves a trap from user mode and a kernel access to a user address with.
//!
//! ## Deviations
//! - `KTRACE` and dt(4) are not configured; `SYSCALL_DEBUG` is the feature `syscall_debug`.
//! - `SY_NOLOCK` is honoured as in C for the system calls whose bodies are audited for
//!   `MULTIPROCESSOR`; one not audited yet would be listed in [`SY_NOLOCK_DEFERRED`] and run
//!   under the kernel lock (LZ's; the list is empty since `__thrsleep(2)` and
//!   `__thrwakeup(2)` were ported).
//! - `mi_ast`'s `ADDUPROF` (the profiling clock, `subr_prof.c`) is reported (`unported!`).
//! - A fault of a copy made with a vnode lock held (`Thread::p_copyfault`) asks for another
//!   vnode's lock, or for a map that is busy, a hundred times and then fails; the C's asks for
//!   ever (docs/OPENBSD_BUGS.md, rows 1004 and 1064; [`uvm_user_fault`]). It fails at once
//!   where a process would have to bring the page in, which the C asks for (row 1080).
//!
//! ## Redesign
//! - N4.8b: from `bsd`'s `sys/sys/syscall_mi.rs` (which stays as the adapter of its callers,
//!   amd64's trap code among them) into the kernel, generic over the glue. `mi_syscall`
//!   takes the row's body as a closure and its lock as a value (`syscall_lock` over the
//!   row's `sy_flags`), so the table stays the caller's (`bsd`'s `sysent[]`, the ABI
//!   module's).
//! - The `MAP_STACK` check is made (LZ reported it `unported!` and went on: gap 1 of the
//!   brief, the user's decision 5 of N4.8): a system call whose stack pointer is not in a
//!   `MAP_STACK` mapping gets `SIGSEGV` (from `uvm_map_inentry`) and fails with `EPERM`, as
//!   in the C; a thread whose glue names no address space ([`ProcGlue::with_user_vmspace`],
//!   `None`) fails the check, so a glue cannot skip it by forgetting it.
//! - `pin_check` reads the pin tables through `hal::sync::slot::ReadMostly` (N4.6a) and the
//!   machine's facts (`PROC_PC`, the `sigcode` offsets) from `hal`; the tables' guards
//!   end before the kernel lock and the terminal are taken (a `ReadMostly` reader never
//!   waits).
//! - `pin_check`'s message goes to the process's controlling terminal with
//!   `kernel::tty::uprintf`, as the C's `uprintf` (LZ printed it on the console: it had no
//!   `uprintf`); a process without one, as diff-openbsd's `syscalls/entry` children, prints
//!   nothing.
//! - `KernelTrap<G>` implemented `hal`'s trap handler trait (`bsd`'s `BsdTrap` before, N4.8b
//!   b1): the fault on the map `hal` chose (`pmap_fault_fixup`, `uvm_fault`, `uvm_grow`, the
//!   `MAP_STACK` check of a user fault), `trapsignal`, `sigexit`, `refreshcreds`, `userret`,
//!   [`mi_syscall_return`] and [`mi_ast`], on the running thread; since decision 56's E1
//!   its `ast` is `ast()`'s whole work (`kernel::trap::ast`), and [`mi_child_return`] is
//!   called by the kernel's own `child_return` (`kernel::proc::fork`), not through `hal`.
//!   Decision 56 (E2): `KernelTrap` is `kernel::trap`'s, the kernel's door for a trap from
//!   user mode, and `syscall_return` went with it (the kernel's own table, not `hal`'s
//!   registry); the fault on a process's map is [`uvm_user_fault`], which the door's fault and
//!   the kernel access to a user address (`hal::cpu::trap::KernelFault`, `kernel::trap`'s
//!   impl) share.
//! - Decision 52 (N7): the `sysent[]` rows still `bsd`'s are reached through one bridge,
//!   [`LegacySyscalls`] (`bridges.toml`, paid by N9), which `kernel::api` calls for every
//!   system call, `Native` or `Legacy`: `mi_syscall` on the row for the thread on this CPU,
//!   as both machines' traps did in the C. It replaces the `KernelApi` table's
//!   `syscall_legacy` member and the `native_*` glue `bsd` filled that table with.
//! - N9.8: `kern_xxx.c`'s `scdebug_call` and `scdebug_ret` (`SYSCALL_DEBUG`) are here, beside
//!   the prologue that calls them, where they were `bsd`'s behind two hooks of the processes'
//!   glue; what they print of a call's row (its name, its arguments' size, whether it is
//!   `sys_nosys`) is asked of the rows' own bridge ([`LegacySyscalls::row`]).

use core::pin::Pin;
#[cfg(feature = "syscall_debug")]
use core::sync::atomic::AtomicI32;
use core::sync::atomic::Ordering;

use hal::bridges::AlreadyRegistered;
use hal::sync::once::OnceStatic;
use hal::syscall::{ENOSYS, Register, Rval, SysArgs, SysResult};
use sysdefs::base::errno::Errno;
use sysdefs::proc::syscall::{SYS_MAXSYSCALL, SYS_sigreturn};

use crate::assert::kpanic;
#[cfg(feature = "syscall_debug")]
use crate::base::prf::{Str, printf};
use crate::proc::acct::APINSYS;
use crate::proc::pledge::{pledge_fail_pinned, pledge_syscall};
use crate::proc::{
    COPYFAULT_ARMED, COPYFAULT_OFF, COPYFAULT_SERVED, COPYFAULT_TRIPPED, P_OWEUPC, PS_PLEDGE,
    PinTable, ProcGlue, SINGLE_DEEP, SINGLE_UNWIND, Thread,
};
use crate::vm::fault::{FaultError, FaultWait, uvm_fault_pause, uvm_fault_with};
use crate::vm::map::{Vmspace, uvm_map_inentry, uvm_map_inentry_sp};
use crate::vm::unix::uvm_grow;

pub mod flags;
pub mod names;

/// `SY_NOLOCK` (`<sys/systm.h>`): a system call whose body runs without the kernel lock.
pub const SY_NOLOCK: u8 = 0x01;

/// A number no system call has: `sys_nosys`, in the C's table. Its entry is not `SY_NOLOCK`.
pub const SY_NOSYS: u8 = 0x02;

/// `NOLOCK` system calls (`syscalls.master`) whose bodies are not audited for
/// `MULTIPROCESSOR`: [`mi_syscall`]'s callers keep the kernel lock for them although
/// `sysent` marks them `SY_NOLOCK` (see the module's deviations). LZ's M11e audit left only
/// the unported `__thrsleep(2)` and `__thrwakeup(2)`; their port (LZ 9fd12af2c575,
/// `kernel::sched::thrsleep`) takes the C's locks (the buckets' mutexes and `SCHED_LOCK`, as
/// `futex(2)`), so the table is empty and stays as the place for the next unaudited one.
pub const SY_NOLOCK_DEFERRED: &[i32] = &[];

/// `sigcoderet - sigcodecall`: how far past its system call instruction a thread's `PROC_PC`
/// lies during the call, the barrier behind it included ([`pin_check`] points back).
const SVC_LEN: usize = hal::cpu::sig::sigcoderet_offset() - hal::cpu::sig::sigcodecall_offset();

/// [`SY_NOLOCK_DEFERRED`] as a table indexed by system call number.
const SY_NOLOCK_DEFERRED_MAP: [bool; SYS_MAXSYSCALL] = {
    let mut map = [false; SYS_MAXSYSCALL];
    let mut i = 0;
    while i < SY_NOLOCK_DEFERRED.len() {
        map[SY_NOLOCK_DEFERRED[i] as usize] = true;
        i += 1;
    }
    map
};

/// How many times a fault made with a vnode lock held asks again, a pause of 5 ms before each
/// (`uvm_fault_pause`: 10 to 20 ms on a clock of 100 Hz), before it backs out: one to two
/// seconds. Whoever it waits for is in most cases reading or writing a file with that lock,
/// tens of milliseconds, or some hundreds on a loaded disk, and the copy then goes on with
/// its own lock held, as the C's: nobody sees half of it. Only what takes longer backs out,
/// and what would never end is over in about the time a person waits for a prompt.
const BACKOUT_POLLS: u32 = 100;

/// A command name as `%s` prints it: its bytes up to the NUL.
struct Comm<'a>(&'a [u8]);

impl core::fmt::Display for Comm<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for &b in self.0 {
            core::fmt::Write::write_char(f, char::from(b))?;
        }
        Ok(())
    }
}

/// The `sysent[]` rows still `bsd`'s, registered once at boot.
static LEGACY_SYSCALLS: OnceStatic<&'static dyn LegacySyscalls> = OnceStatic::new();

/// The `sysent[]` rows still `bsd`'s (LZ's `init_sysent.c` table and the row functions over
/// the kernel's): `bsd`'s boot glue registers its implementation before the ABI registers
/// its handler, so before the first system call. Paid by N9, when the rows leave `bsd`.
pub trait LegacySyscalls: Sync {
    /// `mi_syscall` on row `code` of `sysent[]` for the thread on this CPU, with `args` and
    /// the trap's return registers; `ENOSYS` for a number outside the table (the C's traps'
    /// `sys_nosys` choice).
    fn syscall(&self, code: Register, args: &SysArgs, rval: &mut Rval) -> SysResult;

    /// What `SYSCALL_DEBUG` prints of row `code`, `None` for a number outside the table
    /// (and for the rows of a test, which have none to tell).
    #[cfg(feature = "syscall_debug")]
    fn row(&self, _code: Register) -> Option<SyscallRow> {
        None
    }
}

/// Row `code` of `sysent[]` as `scdebug_call` and `scdebug_ret` ask for it.
#[cfg(feature = "syscall_debug")]
pub struct SyscallRow {
    /// `syscallnames[code]`.
    pub name: &'static str,
    /// `sy_argsize`, in bytes.
    pub argsize: usize,
    /// `sy_call == sys_nosys`: the call is not implemented.
    pub nosys: bool,
}

/// `SCDEBUG_CALLS`: show calls.
#[cfg(feature = "syscall_debug")]
pub const SCDEBUG_CALLS: i32 = 0x0001;
/// `SCDEBUG_RETURNS`: show returns.
#[cfg(feature = "syscall_debug")]
pub const SCDEBUG_RETURNS: i32 = 0x0002;
/// `SCDEBUG_ALL`: even syscalls that are implemented.
#[cfg(feature = "syscall_debug")]
pub const SCDEBUG_ALL: i32 = 0x0004;
/// `SCDEBUG_SHOWARGS`: show arguments to calls.
#[cfg(feature = "syscall_debug")]
pub const SCDEBUG_SHOWARGS: i32 = 0x0008;

/// `scdebug`: what `scdebug_call`/`scdebug_ret` show (`ddb` or a debugger may change it).
#[cfg(feature = "syscall_debug")]
pub static SCDEBUG: AtomicI32 = AtomicI32::new(SCDEBUG_CALLS | SCDEBUG_RETURNS | SCDEBUG_SHOWARGS);

/// Row `code` when `scdebug` has every bit of `what` and asks about the call: every call with
/// `SCDEBUG_ALL`, else only the out-of-range (`Some(None)`) and unimplemented ones.
#[cfg(feature = "syscall_debug")]
fn scdebug_row(what: i32, code: Register) -> Option<Option<SyscallRow>> {
    let scdebug = SCDEBUG.load(Ordering::Relaxed);
    let row = LEGACY_SYSCALLS.get().and_then(|rows| rows.row(code));
    let wanted = scdebug & SCDEBUG_ALL != 0 || row.as_ref().is_none_or(|r| r.nosys);
    (scdebug & what != 0 && wanted).then_some(row)
}

/// `scdebug_call`: prints a system call (`SYSCALL_DEBUG`), under the kernel lock as its caller
/// in the C holds it.
#[cfg(feature = "syscall_debug")]
fn scdebug_call<G: ProcGlue>(p: &Thread<G>, code: Register, args: &SysArgs) {
    hal::sync::klock::kernel_lock(); // KERNEL_LOCK()
    if let Some(row) = scdebug_row(SCDEBUG_CALLS, code) {
        let pr = p.process();
        printf(format_args!(
            "proc {} ({}): num ",
            pr.ps_pid,
            Str(&pr.comm())
        ));
        if let Some(row) = row {
            printf(format_args!("{code} call: {}", row.name));
            if SCDEBUG.load(Ordering::Relaxed) & SCDEBUG_SHOWARGS != 0 {
                printf(format_args!("("));
                let n = row.argsize / size_of::<Register>();
                for (i, a) in args.iter().take(n).enumerate() {
                    let sep = if i == 0 { "" } else { ", " };
                    printf(format_args!("{sep}{a:#x}"));
                }
                printf(format_args!(")"));
            }
        } else {
            printf(format_args!("OUT OF RANGE ({code})"));
        }
        printf(format_args!("\n"));
    }
    hal::sync::klock::kernel_unlock(); // KERNEL_UNLOCK()
}

/// `scdebug_ret`: prints a system call's return (`SYSCALL_DEBUG`), as [`scdebug_call`].
#[cfg(feature = "syscall_debug")]
fn scdebug_ret<G: ProcGlue>(
    p: &Thread<G>,
    code: Register,
    error: Result<(), Errno>,
    retval: &Rval,
) {
    hal::sync::klock::kernel_lock(); // KERNEL_LOCK()
    if let Some(row) = scdebug_row(SCDEBUG_RETURNS, code) {
        let pr = p.process();
        printf(format_args!(
            "proc {} ({}): num ",
            pr.ps_pid,
            Str(&pr.comm())
        ));
        if row.is_some() {
            // An off_t fits the one 64-bit register on both architectures.
            let error = error.err().map_or(0, |e| e as i32);
            printf(format_args!(
                "{code} ret: err = {error}, rv = {:#x}",
                retval[0]
            ));
        } else {
            printf(format_args!("OUT OF RANGE ({code})"));
        }
        printf(format_args!("\n"));
    }
    hal::sync::klock::kernel_unlock(); // KERNEL_UNLOCK()
}

/// Registers the `sysent[]` rows, once; a second call keeps the first and names it.
pub fn install_legacy_syscalls(imp: &'static dyn LegacySyscalls) -> Result<(), AlreadyRegistered> {
    LEGACY_SYSCALLS
        .set(imp)
        .map_err(|_| AlreadyRegistered("LegacySyscalls"))
}

/// System call `code` on its `sysent[]` row ([`LegacySyscalls::syscall`]); `ENOSYS` while
/// no row is registered (host tests that register none), as `hal`'s dispatch point answers
/// with no handler.
#[inline]
pub fn legacy_syscall(code: Register, args: &SysArgs, rval: &mut Rval) -> SysResult {
    match LEGACY_SYSCALLS.get() {
        Some(rows) => rows.syscall(code, args, rval),
        None => Err(ENOSYS),
    }
}

/// Whether system call `code` with `sysent[]` flags `sy_flags` runs under the kernel lock:
/// the C's `!(callp->sy_flags & SY_NOLOCK)`, plus the not yet audited
/// [`SY_NOLOCK_DEFERRED`] (and a number past the table, `sys_nosys`'s).
pub fn syscall_lock(sy_flags: u8, code: Register) -> bool {
    sy_flags & SY_NOLOCK == 0
        || usize::try_from(code)
            .ok()
            .and_then(|code| SY_NOLOCK_DEFERRED_MAP.get(code))
            .is_none_or(|&deferred| deferred)
}

/// The system call pin table entry of `code` in `pin` (`pn_pins[code]`), `None` past the table
/// (or for a negative number).
fn pin_entry(pin: &PinTable, code: Register) -> Option<u32> {
    usize::try_from(code)
        .ok()
        .and_then(|c| pin.pins.as_ref()?.get(c).copied())
}

/// `pin_check`'s decision for system call `code` whose call instruction is at `addr`, the
/// thread's `PROC_PC` being `pc` and its process's `ps_sigcoderet` `sigcoderet`, against
/// `libc` (`ps_libcpin`) and `prog` (`ps_pin`): `Ok` when the call may proceed, else the error
/// and the table that answered (`None`: neither).
fn pin_verdict<'t>(
    addr: usize,
    pc: usize,
    sigcoderet: usize,
    code: Register,
    libc: &'t PinTable,
    prog: &'t PinTable,
) -> Result<(), (Errno, Option<&'t PinTable>)> {
    let within = |pin: &PinTable| pin.pins.is_some() && addr >= pin.start && addr < pin.end;

    // System calls come from the following places, checks are ordered by most common case:
    // 1) dynamic binary: syscalls in libc.so (in the ps_libcpin region)
    // 2a) static binary: syscalls in main program (in the ps_pin region)
    // 2b) dynamic binary: syscalls in ld.so (in the ps_pin region)
    // 3) sigtramp, containing only sigreturn(2)
    let pin = if within(libc) {
        libc
    } else if within(prog) {
        prog
    } else if pc == sigcoderet {
        if code == SYS_sigreturn as Register {
            return Ok(());
        }
        return Err((Errno::EPERM, None)); // goto die
    } else {
        return Err((Errno::ENOSYS, None));
    };
    match pin_entry(pin, code) {
        None | Some(0) => Err((Errno::ENOSYS, Some(pin))),
        // correct location
        Some(off) if (off as usize).wrapping_add(pin.start) == addr => Ok(()),
        // multiple locations, hopefully a boring operation
        Some(u32::MAX) => Ok(()),
        Some(_) => Err((Errno::ENOSYS, Some(pin))),
    }
}

/// `pin_check`: check if a system call is entered from precisely the correct location.
#[inline]
pub fn pin_check<G: ProcGlue>(p: Pin<&Thread<G>>, code: Register) -> Result<(), Errno> {
    pin_check_at(p, code, hal::cpu::trap::proc_pc())
}

/// [`pin_check`] for a thread whose `PROC_PC(p)` is `pc` (`mi_syscall` read it with the stack
/// pointer, in one access to the frame).
#[inline]
fn pin_check_at<G: ProcGlue>(p: Pin<&Thread<G>>, code: Register, pc: usize) -> Result<(), Errno> {
    let pr = p.process();

    // point at start of syscall instruction
    let addr = pc.wrapping_sub(SVC_LEN);
    // The two tables, borrowed for the check (`hal::sync::slot::ReadMostly`: exec and exit
    // replace them only when no thread reads them).
    let ppin = pr.ps_pin.read();
    let plibcpin = pr.ps_libcpin.read();

    let (error, pin) = match pin_verdict(addr, pc, pr.ps_sigcoderet.get(), code, &plibcpin, &ppin) {
        Ok(()) => return Ok(()),
        Err(v) => v,
    };

    // die:
    // What the message prints, copied out of the tables so their read guards end here: a
    // `ReadMostly` reader must not sleep or wait (exec's and exit's replacement spins until
    // the readers leave), and `KERNEL_LOCK()` and the terminal may do both.
    let pinoff = pin
        .and_then(|pin| pin_entry(pin, code))
        .map_or(-1i64, i64::from);
    let is = |which: &PinTable| {
        if pin.is_some_and(|pin| core::ptr::eq(pin, which)) {
            "(Y)"
        } else {
            ""
        }
    };
    let shown = |t: &PinTable| (is(t), t.npins(), t.start, t.end);
    let (pin_y, pin_n, pin_start, pin_end) = shown(&ppin);
    let (libc_y, libc_n, libc_start, libc_end) = shown(&plibcpin);
    drop(ppin);
    drop(plibcpin);

    // KTRACE (KTR_PINSYSCALL): not configured.
    hal::sync::klock::kernel_lock(); // KERNEL_LOCK()
    // XXX remove or simplify this uprintf() call after OpenBSD 7.5 release
    let comm = pr.comm();
    crate::tty::uprintf(
        pr,
        format_args!(
            "{}[{}]: pinsyscalls addr {:x} code {}, pinoff {:#x} (pin{} {} {:x}-{:x} {:x}) \
         (libcpin{} {} {:x}-{:x} {:x}) error {}\n",
            Comm(&comm),
            pr.ps_pid,
            addr,
            code,
            pinoff as u32,
            pin_y,
            pin_n,
            pin_start,
            pin_end,
            pin_end.wrapping_sub(pin_start),
            libc_y,
            libc_n,
            libc_start,
            libc_end,
            libc_end.wrapping_sub(libc_start),
            error as i32
        ),
    );
    pr.ps_acflag.set(pr.ps_acflag.get() | APINSYS);

    // Try to stop threads immediately, because this process is suspect
    if p.has_sibling() {
        let _ = crate::sig::single_thread_set(&p, SINGLE_UNWIND | SINGLE_DEEP);
    }
    // Send uncatchable SIGABRT for coredump
    crate::sig::sigabort(p);
    hal::sync::klock::kernel_unlock(); // KERNEL_UNLOCK()
    Err(error)
}

/// `refreshcreds(p)`: refresh the thread's cache of the process's creds. This is an unlocked
/// access to `ps_ucred`, but the result is benign.
#[inline]
pub(crate) fn refreshcreds<G: ProcGlue>(p: &Thread<G>) {
    if p.cred_stale() {
        crate::proc::prot::dorefreshcreds(p);
    }
}

/// `uvm_map_inentry(p, &p->p_spinentry, PROC_STACK(p), ..., uvm_map_inentry_sp, ...)`: the
/// thread's stack pointer `sp` lies in a `MAP_STACK` mapping of `vm`, its address space; when
/// it does not, `uvm_map_inentry` has signalled the thread (`SIGSEGV`).
fn sp_in_map_stack<G: ProcGlue>(p: Pin<&Thread<G>>, vm: &Vmspace, sp: usize) -> bool {
    let map = &vm.vm_map;
    let mut ie = p.p_spinentry.get();
    let ok = uvm_map_inentry(
        p,
        map,
        &mut ie,
        sp,
        "sp",
        "not MAP_STACK",
        uvm_map_inentry_sp,
        map.sserial(),
    );
    p.p_spinentry.set(ie);
    ok
}

/// The system call prologue's `MAP_STACK` check of `p`, whose `PROC_STACK(p)` is `sp`: a
/// thread without an address space fails it (the glue cannot skip the check by naming none).
fn stack_in_map_stack<G: ProcGlue>(p: Pin<&Thread<G>>, sp: usize) -> bool {
    G::with_user_vmspace(&p, |vm| vm.is_some_and(|vm| sp_in_map_stack(p, vm, sp)))
}

/// `udata_abort`'s fault for `p`, whose `PROC_STACK(p)` is `sp`: the `MAP_STACK` check first
/// (a stack pointer outside one has had its `SIGSEGV`, and the fault is done), then `fault` on
/// `p`'s address space. A fault from user mode on a thread with no address space cannot be:
/// `panic(9)`, as the C's `p->p_vmspace` dereference would, rather than a fault answered
/// `Ok` that the thread takes again for ever.
pub(crate) fn user_page_fault<G: ProcGlue>(
    p: Pin<&Thread<G>>,
    sp: usize,
    fault: impl FnOnce(&Vmspace) -> Result<(), Errno>,
) -> Result<(), Errno> {
    G::with_user_vmspace(&p, |vm| {
        let Some(vm) = vm else {
            kpanic(format_args!("trap: a user fault with no address space"));
        };
        // SP must be within MAP_STACK space
        if !sp_in_map_stack(p, vm, sp) {
            return Ok(());
        }
        fault(vm)
    })
}

/// `udata_abort`'s and `kdata_abort`'s fault on a process's map for `p`, in its address space
/// `vm`: `pmap_fault_fixup` (the referenced/modified emulation), then `uvm_fault` and, when it
/// served the fault, `uvm_grow`.
///
/// A thread that holds a vnode lock across the copy that faulted has said so in its
/// `p_copyfault`: such a fault asks again as the C's does, but not for ever
/// ([`BACKOUT_POLLS`]). Then it fails with `EFAULT`, which the copy answers as for any address
/// that cannot be reached, and leaves [`COPYFAULT_TRIPPED`] for the holder to tell the two
/// apart; the word tripped, no other fault of that copy waits at all. A page that a process
/// has to bring in is asked for once: [`COPYFAULT_SERVED`].
pub(crate) fn uvm_user_fault<G: ProcGlue>(
    p: &Thread<G>,
    vm: &Vmspace,
    va: usize,
    access: hal::vm::pmap::VmProt,
) -> Result<(), Errno> {
    // Handle referenced/modified emulation
    #[cfg(target_arch = "aarch64")]
    if vm
        .vm_map
        .pmap()
        .fault_fixup(sysdefs::base::types::Vaddr::new(va), access)
    {
        return Ok(());
    }
    let (wait, mut polls) = match p.p_copyfault.get() {
        COPYFAULT_OFF => (FaultWait::Sleep, 0),
        COPYFAULT_ARMED => (FaultWait::BackOut, BACKOUT_POLLS),
        _ => (FaultWait::BackOut, 0),
    };
    loop {
        let why = match uvm_fault_with(&vm.vm_map, va, 0, access, Some(&p.p_ru), wait) {
            Ok(()) if uvm_grow(p, vm, va, wait) => return Ok(()),
            Err(FaultError::Errno(e)) => return Err(e),
            Ok(()) | Err(FaultError::WouldWait) => COPYFAULT_TRIPPED,
            Err(FaultError::Served) => COPYFAULT_SERVED,
        };
        if polls == 0 || why == COPYFAULT_SERVED {
            p.p_copyfault.set(why);
            return Err(Errno::EFAULT);
        }
        polls -= 1;
        uvm_fault_pause();
    }
}

/// `mi_syscall`: the MD setup for a system call has been done; here's the MI part. `lock`
/// is [`syscall_lock`] of the call's row, `body` its function over the arguments and the
/// return registers.
#[inline]
pub fn mi_syscall<G: ProcGlue>(
    p: Pin<&Thread<G>>,
    code: Register,
    lock: bool,
    argp: &SysArgs,
    retval: &mut Rval,
    body: impl FnOnce(&SysArgs, &mut Rval) -> Result<(), Errno>,
) -> Result<(), Errno> {
    // refresh the thread's cache of the process's creds
    refreshcreds(&p);

    #[cfg(feature = "syscall_debug")]
    scdebug_call(&p, code, argp);
    // dt(4), KTRACE: not configured.

    // PROC_PC and PROC_STACK, in one access to the frame.
    let (pc, sp) = hal::cpu::trap::proc_regs();

    // SP must be within MAP_STACK space
    if !stack_in_map_stack(p, sp) {
        return Err(Errno::EPERM);
    }

    pin_check_at(p, code, pc)?;

    let pledged = p.process().ps_flags.load(Ordering::Relaxed) & PS_PLEDGE != 0;
    if pledged && let Err((error, tval)) = pledge_syscall(&p, code as i32) {
        hal::sync::klock::kernel_lock(); // KERNEL_LOCK()
        let error = pledge_fail_pinned(p, error, tval);
        hal::sync::klock::kernel_unlock(); // KERNEL_UNLOCK()
        return Err(error);
    }
    if lock {
        hal::sync::klock::kernel_lock(); // KERNEL_LOCK()
    }
    let error = body(argp, retval);
    if lock {
        hal::sync::klock::kernel_unlock(); // KERNEL_UNLOCK()
    }

    error
}

/// `mi_syscall_return`: finish MI stuff on return, after the registers have been set.
#[inline]
pub fn mi_syscall_return<G: ProcGlue>(
    p: Pin<&Thread<G>>,
    code: Register,
    error: Result<(), Errno>,
    retval: &Rval,
) {
    #[cfg(feature = "syscall_debug")]
    scdebug_ret(&p, code, error, retval);
    #[cfg(not(feature = "syscall_debug"))]
    let _ = (code, error, retval);
    // dt(4), KTRACE: not configured.
    crate::sig::userret(p);
}

/// `mi_child_return`: finish MI stuff for a new process/thread to return.
#[inline]
pub fn mi_child_return<G: ProcGlue>(p: Pin<&Thread<G>>) {
    // TRACEPOINT(sched, on__cpu, NULL), SYSCALL_DEBUG, dt(4), KTRACE: not configured.
    crate::sig::userret(p);
}

/// `mi_ast`: do the specific processing necessary for an AST.
#[inline]
pub fn mi_ast<G: ProcGlue>(p: Pin<&Thread<G>>, resched: bool) {
    if p.p_flag.load(Ordering::Relaxed) & P_OWEUPC != 0 {
        // KERNEL_LOCK(); ADDUPROF(p); KERNEL_UNLOCK(): the profiling clock (subr_prof.c).
        let _ = crate::base::prf::unported!("mi_ast: ADDUPROF (subr_prof.c)");
    }
    if resched {
        crate::sched::preempt::<G>();
    }

    // XXX could move call to userret() here, but hppa calls ast() in syscall return and sh
    // calls it after userret()
}

/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::flags::FLAGS;
    use super::*;
    use crate::proc::cred::{CredRef, Ucred};
    use crate::proc::{process_alloc, procinit, thread_alloc};
    use crate::testutil;
    use hal::arch::current::param::PAGE_SIZE;
    use hal::ds::pin::pin_static;
    use hal::mem::malloc::{M_WAITOK, MArray};
    use hal::mem::pool::PoolBox;
    use sysdefs::proc::pledge::{PLEDGE_ERROR, PLEDGE_STDIO};
    use sysdefs::proc::syscall::{SYS_getpid, SYS_open, SYS_read};

    crate::test_file_glue!(Yf, Yg);
    crate::test_proc_glue!(Yg, Yf);

    /// A pin table of `[start, start + 0x1000)` with `pins` by system call number.
    fn table(start: usize, pins: &[u32]) -> PinTable {
        testutil::install();
        PinTable {
            start,
            end: start + 0x1000,
            pins: MArray::new(crate::vm::mmap::M_PINSYSCALL, M_WAITOK, pins.len(), |i| {
                pins[i]
            }),
        }
    }

    /// `pin_check`'s table, case by case (syscall_mi.h): libc's region first, the program's,
    /// then the signal trampoline's `sigreturn`; the entry 0 or past the table `ENOSYS`, the
    /// exact offset or `(u_int)-1` allowed, any other site `ENOSYS`, a non-`sigreturn` call
    /// from the trampoline `EPERM`.
    #[test]
    fn pin_check_is_the_cs_table() {
        // getpid (20) at libc + 0x40, read (3) anywhere in libc; nothing for 1.
        let mut libc_pins = [0u32; 32];
        libc_pins[SYS_getpid as usize] = 0x40;
        libc_pins[SYS_read as usize] = u32::MAX;
        let libc = table(0x1000_0000, &libc_pins);
        let mut prog_pins = [0u32; 32];
        prog_pins[SYS_getpid as usize] = 0x80;
        let prog = table(0x2000_0000, &prog_pins);
        let none = PinTable::NONE;
        let ret = 0x3000_0000;
        let getpid = SYS_getpid as Register;
        let read = SYS_read as Register;
        let sigreturn = SYS_sigreturn as Register;

        let which = |r: Result<(), (Errno, Option<&PinTable>)>| {
            r.map_err(|(e, t)| {
                (
                    e,
                    t.map(|t| {
                        if core::ptr::eq(t, &libc) {
                            "libc"
                        } else {
                            "prog"
                        }
                    }),
                )
            })
        };
        // libc, the exact site, any site for (u_int)-1, a wrong site, no entry, past it.
        assert_eq!(
            which(pin_verdict(0x1000_0040, 0, ret, getpid, &libc, &prog)),
            Ok(())
        );
        assert_eq!(
            which(pin_verdict(0x1000_0100, 0, ret, read, &libc, &prog)),
            Ok(())
        );
        assert_eq!(
            which(pin_verdict(0x1000_0044, 0, ret, getpid, &libc, &prog)),
            Err((Errno::ENOSYS, Some("libc")))
        );
        assert_eq!(
            which(pin_verdict(0x1000_0040, 0, ret, 1, &libc, &prog)),
            Err((Errno::ENOSYS, Some("libc")))
        );
        assert_eq!(
            which(pin_verdict(0x1000_0040, 0, ret, 32, &libc, &prog)),
            Err((Errno::ENOSYS, Some("libc")))
        );
        assert_eq!(
            which(pin_verdict(0x1000_0040, 0, ret, -1, &libc, &prog)),
            Err((Errno::ENOSYS, Some("libc")))
        );
        // The program's region (a static binary, ld.so).
        assert_eq!(
            which(pin_verdict(0x2000_0080, 0, ret, getpid, &libc, &prog)),
            Ok(())
        );
        assert_eq!(
            which(pin_verdict(0x2000_0040, 0, ret, getpid, &libc, &prog)),
            Err((Errno::ENOSYS, Some("prog")))
        );
        // The signal trampoline: sigreturn alone.
        assert_eq!(
            which(pin_verdict(0x5000_0000, ret, ret, sigreturn, &libc, &prog)),
            Ok(())
        );
        assert_eq!(
            which(pin_verdict(0x5000_0000, ret, ret, getpid, &libc, &prog)),
            Err((Errno::EPERM, None))
        );
        // Anywhere else, and a process with no tables at all.
        assert_eq!(
            which(pin_verdict(0x5000_0000, 0, ret, getpid, &libc, &prog)),
            Err((Errno::ENOSYS, None))
        );
        assert_eq!(
            which(pin_verdict(0x1000_0040, 0, ret, getpid, &none, &none)),
            Err((Errno::ENOSYS, None))
        );
    }

    /// `SY_NOLOCK` runs unlocked unless the call is one of the deferred ones; a number past
    /// the table is locked (`sys_nosys`).
    #[test]
    fn the_lock_follows_the_row_and_the_deferred_table() {
        assert!(syscall_lock(0, SYS_getpid as Register));
        assert!(!syscall_lock(SY_NOLOCK, SYS_getpid as Register));
        for &code in SY_NOLOCK_DEFERRED {
            assert!(syscall_lock(SY_NOLOCK, code as Register), "{code}");
        }
        assert!(syscall_lock(SY_NOLOCK, SYS_MAXSYSCALL as Register));
        assert!(syscall_lock(SY_NOLOCK, -1));
    }

    /// A thread whose glue names no address space fails the `MAP_STACK` check: `EPERM`, the
    /// body never runs (the check comes before `pin_check` and pledge, as in the C).
    #[test]
    fn no_map_stack_is_eperm_and_runs_nothing() {
        testutil::install();
        hal::sync::klock::kernel_lock();
        procinit::<Yg>(64, 64);
        let pr = process_alloc::<Yg>(4242);
        drop(pr.set_ucred(CredRef::new(Ucred::new())));
        let t = thread_alloc::<Yg>(&pr);
        drop(t.set_cred(pr.ucred()));
        hal::sync::klock::kernel_unlock();
        let t: &'static PoolBox<Thread<Yg>> = std::boxed::Box::leak(std::boxed::Box::new(t));
        let p = pin_static::<Thread<Yg>>(t);
        let mut ran = false;
        let r = mi_syscall(
            p,
            SYS_getpid as Register,
            true,
            &[0; 6],
            &mut [0; 2],
            |_, _| {
                ran = true;
                Ok(())
            },
        );
        assert_eq!(r, Err(Errno::EPERM));
        assert!(!ran, "the body ran past a failed MAP_STACK check");
        core::mem::forget(pr);
    }

    /// The glue of the tests that run the `MAP_STACK` check on a real address space: its
    /// threads' address space is the one the test thread set in [`VG_VM`].
    mod vmglue {
        std::thread_local! {
            pub(super) static VG_VM: core::cell::Cell<Option<&'static crate::vm::map::Vmspace>> =
                const { core::cell::Cell::new(None) };
        }

        crate::test_file_glue!(Vf, Vg);
        crate::test_proc_glue!(Vg, Vf, {
            fn with_user_vmspace<R>(
                _p: &crate::proc::Thread<Self>,
                f: impl FnOnce(Option<&crate::vm::map::Vmspace>) -> R,
            ) -> R {
                f(VG_VM.with(core::cell::Cell::get))
            }
        });
    }
    use vmglue::{VG_VM, Vg};

    /// A thread that the whole prologue lets by: the `curproc`, alone in its process, with
    /// `getpid(2)` pinned at [`PC_GETPID`] and `open(2)` at [`PC_OPEN`].
    struct OnStack {
        _pages: std::sync::MutexGuard<'static, ()>,
        p: Pin<&'static Thread<Vg>>,
        /// A `MAP_STACK` mapping of four pages.
        stk: usize,
        /// Another, a plain one.
        plain: usize,
    }

    /// Where the program's `getpid(2)` instruction is.
    const PC_GETPID: usize = 0x1000_0040;
    /// Where its `open(2)` instruction is.
    const PC_OPEN: usize = 0x1000_0048;

    fn on_stack(pid: sysdefs::base::types::Pid) -> OnStack {
        use crate::vm::map::{uvm_map_init, uvm_mapanon, uvmspace_alloc};
        use crate::vm::types::{UVM_FLAG_COPYONW, UVM_FLAG_FIXED, UVM_FLAG_STACK, uvm_mapflag};
        use hal::arch::current::vmparam::{VM_MAXUSER_ADDRESS, VM_MIN_ADDRESS};
        use sysdefs::vm::mman::{MADV_NORMAL, MAP_INHERIT_COPY, PROT_EXEC, PROT_READ, PROT_WRITE};

        let pages = testutil::pages_install(1024 * 4096);
        testutil::init_shared_once();
        let _ = crate::vm::anon::uvm_anon_init(0);
        let _ = crate::vm::amap::amap_init(0);
        let _ = crate::vm::aobj::uao_init();
        hal::vm::pmap::init();
        uvm_map_init();
        crate::vm::fault::uvmfault_init();

        let vm = uvmspace_alloc(VM_MIN_ADDRESS, VM_MAXUSER_ADDRESS, true, false);
        let rw = PROT_READ | PROT_WRITE;
        let flags = |extra| {
            uvm_mapflag(
                rw,
                rw | PROT_EXEC,
                MAP_INHERIT_COPY,
                MADV_NORMAL,
                UVM_FLAG_COPYONW | extra,
            )
        };
        let len = 4 * PAGE_SIZE;
        let mut stk = 0x4800_0000;
        uvm_mapanon(
            &vm.vm_map,
            &mut stk,
            len,
            0,
            flags(UVM_FLAG_FIXED | UVM_FLAG_STACK),
        )
        .expect("the stack");
        let mut plain = 0x4900_0000;
        uvm_mapanon(&vm.vm_map, &mut plain, len, 0, flags(UVM_FLAG_FIXED)).expect("plain");
        let vm: &'static crate::vm::map::VmspaceRef =
            std::boxed::Box::leak(std::boxed::Box::new(vm));
        VG_VM.with(|c| c.set(Some(&**vm)));

        hal::sync::klock::kernel_lock();
        procinit::<Vg>(64, 64);
        let pr = process_alloc::<Vg>(pid);
        drop(pr.set_ucred(CredRef::new(Ucred::new())));
        crate::sig::test_sigacts(&pr);
        let t = thread_alloc::<Vg>(&pr);
        drop(t.set_cred(pr.ucred()));
        hal::sync::klock::kernel_unlock();
        // libc's pins.
        let mut pins = [0u32; 32];
        pins[SYS_getpid as usize] = 0x40;
        pins[SYS_open as usize] = 0x48;
        drop(pr.ps_libcpin.replace(table(0x1000_0000, &pins)));
        let t: &'static PoolBox<Thread<Vg>> = std::boxed::Box::leak(std::boxed::Box::new(t));
        let p = pin_static::<Thread<Vg>>(t);
        {
            let mut g = pr.ps_mtx.lock();
            pr.ps_threads.insert_tail(&mut g, p);
        }
        pr.ps_threadcnt.set(1);
        Vg::set_curproc(Some(t));
        // SIGSEGV caught: trapsignal delivers it through the machine's frame (recorded).
        let mut sa = sysdefs::sig::signal::Sigaction {
            sa_handler: 0x4000,
            ..Default::default()
        };
        crate::sig::setsigvec(&p, sysdefs::sig::signal::SIGSEGV, &mut sa);
        core::mem::forget(pr);
        OnStack {
            _pages: pages,
            p,
            stk,
            plain,
        }
    }

    impl Drop for OnStack {
        fn drop(&mut self) {
            hal::cpu::trap::set_user_regs(0, 0);
            VG_VM.with(|c| c.set(None));
            Vg::set_curproc(None);
        }
    }

    /// `pledge_syscall` and `pledge_fail` at their place in the prologue (syscall_mi.h:167-172):
    /// a call the promises do not cover fails there and its body does not run; a covered one
    /// goes on to it, and so does either in a process that is not pledged.
    #[test]
    fn a_call_not_promised_runs_nothing() {
        let w = on_stack(4344);
        let sp = w.stk + 2 * PAGE_SIZE;
        // What the call answers, and whether its body ran, with the lock its row asks for.
        let call = |code: i32, pc: usize, lock: bool| {
            hal::cpu::trap::set_user_regs(pc, sp);
            let mut ran = None;
            let r = mi_syscall(w.p, code as Register, lock, &[0; 6], &mut [0; 2], |_, _| {
                ran = Some(hal::sync::klock::kernel_lock_held());
                Ok(())
            });
            assert!(
                !hal::sync::klock::kernel_lock_held(),
                "the lock was left taken"
            );
            (r, ran)
        };
        for lock in [false, true] {
            testutil::with_pledge(&w.p, PLEDGE_STDIO, || {
                // The thread's copy is the prologue's to take.
                w.p.p_pledge.set(None);
                assert_eq!(
                    call(SYS_open, PC_OPEN, lock),
                    (Err(Errno::ENOSYS), None),
                    "refused, under \"error\""
                );
                assert_eq!(w.p.p_pledge_syscall.get(), SYS_open);
                assert_eq!(call(SYS_getpid, PC_GETPID, lock), (Ok(()), Some(lock)));
                assert_eq!(w.p.p_pledge.get(), Some(PLEDGE_STDIO | PLEDGE_ERROR));
            });
            assert_eq!(
                call(SYS_open, PC_OPEN, lock),
                (Ok(()), Some(lock)),
                "not pledged"
            );
        }
        // The stack comes first: no promise is asked about.
        w.p.p_pledge_syscall.set(0);
        testutil::with_pledge(&w.p, PLEDGE_STDIO, || {
            hal::cpu::trap::set_user_regs(PC_OPEN, w.plain + PAGE_SIZE);
            let r = mi_syscall(
                w.p,
                SYS_open as Register,
                false,
                &[0; 6],
                &mut [0; 2],
                |_, _| Ok(()),
            );
            assert_eq!(r, Err(Errno::EPERM));
        });
        assert_eq!(w.p.p_pledge_syscall.get(), 0);
        let _ = hal::cpu::sig::take_sent();
    }

    /// The prologue's `MAP_STACK` check on the thread's own map: a stack pointer in a
    /// `MAP_STACK` mapping passes to the body; one in a plain anonymous mapping is `EPERM`
    /// before the body, with `uvm_map_inentry`'s `SIGSEGV` (syscall_mi.h:158-162).
    #[test]
    fn the_map_stack_check_reads_the_threads_map() {
        let w = on_stack(4343);
        let (p, stk, plain, pc) = (w.p, w.stk, w.plain, PC_GETPID);
        let _ = hal::cpu::sig::take_sent();
        let getpid = SYS_getpid as Register;

        hal::cpu::trap::set_user_regs(pc, stk + 2 * PAGE_SIZE);
        let mut ran = false;
        let r = mi_syscall(p, getpid, false, &[0; 6], &mut [0; 2], |_, _| {
            ran = true;
            Ok(())
        });
        assert_eq!(r, Ok(()));
        assert!(ran, "a MAP_STACK stack reaches the body");
        assert!(hal::cpu::sig::take_sent().is_empty());

        hal::cpu::trap::set_user_regs(pc, plain + PAGE_SIZE);
        let mut ran = false;
        let r = mi_syscall(p, getpid, false, &[0; 6], &mut [0; 2], |_, _| {
            ran = true;
            Ok(())
        });
        assert_eq!(r, Err(Errno::EPERM));
        assert!(!ran, "the body ran past a failed MAP_STACK check");
        let sent = hal::cpu::sig::take_sent();
        assert_eq!(sent.len(), 1, "SIGSEGV");
        assert_eq!(sent[0].sig, sysdefs::sig::signal::SIGSEGV);
    }

    /// Row 1004: a fault on a mapped file whose vnode lock is another thread's. With the
    /// thread's word off it asks for as long as it takes, as the C's, and is served; with the
    /// word armed it asks as long as [`BACKOUT_POLLS`] says, and is served if the lock is free
    /// by then, the word as it was; if not it fails with `EFAULT` and trips the word, which
    /// stays tripped, and then no fault asks twice; a fault that has no one to wait for leaves
    /// the word as it was.
    #[test]
    fn an_armed_copy_fault_does_not_wait_for_ever_for_a_vnode_lock() {
        use crate::vm::map::uvm_map;
        use crate::vm::types::{UVM_FLAG_FIXED, uvm_mapflag};
        use crate::vm::vnode::{uvn_attach, uvn_init};
        use sysdefs::vm::mman::{MADV_NORMAL, MAP_INHERIT_SHARE, PROT_READ};

        let w = on_stack(4345);
        let _ = uvn_init();
        let vm = VG_VM
            .with(core::cell::Cell::get)
            .expect("the address space");
        let vp = testutil::mem_vnode(std::vec![7u8; 3 * PAGE_SIZE]);
        hal::sync::klock::kernel_lock();
        let obj = uvn_attach(vp, PROT_READ).expect("attached");
        hal::sync::klock::kernel_unlock();
        let mut va = 0x4a00_0000;
        let flags = uvm_mapflag(
            PROT_READ,
            PROT_READ,
            MAP_INHERIT_SHARE,
            MADV_NORMAL,
            UVM_FLAG_FIXED,
        );
        uvm_map(&vm.vm_map, &mut va, 3 * PAGE_SIZE, Some(obj), 0, 0, flags).expect("mapped");
        let word = &w.p.p_copyfault;
        let fault = |page: usize| uvm_user_fault(&w.p, vm, va + page * PAGE_SIZE, PROT_READ);

        // Off, as a new thread's: every refusal of the lock is waited out.
        assert_eq!(word.get(), COPYFAULT_OFF);
        vp.refuse_lock(BACKOUT_POLLS + 1);
        assert_eq!(fault(0), Ok(()));
        assert_eq!((vp.refusals(), word.get()), (0, COPYFAULT_OFF));

        // Armed: contention that ends in time is the C's, a page read in with the copy's own
        // lock held.
        word.set(COPYFAULT_ARMED);
        vp.refuse_lock(BACKOUT_POLLS);
        assert_eq!(fault(1), Ok(()));
        assert_eq!((vp.refusals(), word.get()), (0, COPYFAULT_ARMED));

        // One refusal more ends it, and the next ends it at once while the word is tripped.
        vp.refuse_lock(BACKOUT_POLLS + 5);
        let t = std::time::Instant::now();
        assert_eq!(fault(2), Err(Errno::EFAULT));
        assert_eq!((vp.refusals(), word.get()), (4, COPYFAULT_TRIPPED));
        let least = std::time::Duration::from_millis(5) * BACKOUT_POLLS;
        assert!(t.elapsed() >= least, "a pause before each");
        assert_eq!(fault(2), Err(Errno::EFAULT));
        assert_eq!((vp.refusals(), word.get()), (3, COPYFAULT_TRIPPED));

        // Armed, with nothing to wait for: served; an address with no mapping: a plain EFAULT.
        vp.refuse_lock(0);
        word.set(COPYFAULT_ARMED);
        assert_eq!(fault(2), Ok(()));
        assert_eq!(fault(3), Err(Errno::EFAULT));
        assert_eq!(word.get(), COPYFAULT_ARMED);
        word.set(COPYFAULT_OFF);
    }

    /// Row 1064: msync(2) and mlock(2) of a mapping of a file keep the process's map busy while
    /// they wait for the file's vnode lock. Another thread of the process that has that lock,
    /// in a read(2), does not wait for them where its fault has to change the map: at the first
    /// write to a page of private memory, and where the stack has to grow. It backs out; the
    /// lock let go, both go on.
    #[test]
    fn an_armed_copy_fault_does_not_wait_for_a_busy_map() {
        use std::sync::mpsc::channel;
        use std::time::Duration;

        use crate::proc::resource::{Plimit, RLIMIT_STACK, lim_copy};
        use crate::vm::map::{uvm_map, uvm_map_clean, uvm_map_pageable, uvm_mapanon};
        use crate::vm::page::{PG_CLEAN, uvm_pagelookup};
        use crate::vm::pager::{PGO_CLEANIT, PGO_SYNCIO};
        use crate::vm::types::{UVM_FLAG_COPYONW, UVM_FLAG_FIXED, uvm_mapflag};
        use crate::vm::vnode::{LK_EXCLUSIVE, VnodeOps, uvn_attach, uvn_init};
        use hal::vm::uvmexp::UVMEXP;
        use sysdefs::vm::mman::{
            MADV_NORMAL, MAP_INHERIT_COPY, MAP_INHERIT_SHARE, PROT_READ, PROT_WRITE,
        };

        let w = on_stack(4348);
        let _ = uvn_init();
        UVMEXP.wiredmax.store(1024, Ordering::Relaxed);
        let vm = VG_VM
            .with(core::cell::Cell::get)
            .expect("the address space");
        let map = &vm.vm_map;
        let rw = PROT_READ | PROT_WRITE;
        let vp = testutil::mem_vnode(std::vec![7u8; 2 * PAGE_SIZE]);
        vp.lock_for_real();
        hal::sync::klock::kernel_lock();
        let obj = uvn_attach(vp, rw).expect("attached");
        hal::sync::klock::kernel_unlock();
        let mut va = 0x4a00_0000;
        let flags = uvm_mapflag(rw, rw, MAP_INHERIT_SHARE, MADV_NORMAL, UVM_FLAG_FIXED);
        uvm_map(map, &mut va, 2 * PAGE_SIZE, Some(obj.clone()), 0, 0, flags).expect("mapped");
        let word = &w.p.p_copyfault;
        let fault = |va: usize| uvm_user_fault(&w.p, vm, va, PROT_WRITE);
        // Private memory nobody has written to, a mapping for each call.
        let mut fresh = [0x4b00_0000, 0x4c00_0000];
        for at in &mut fresh {
            let flags = uvm_mapflag(
                rw,
                rw,
                MAP_INHERIT_COPY,
                MADV_NORMAL,
                UVM_FLAG_FIXED | UVM_FLAG_COPYONW,
            );
            uvm_mapanon(map, at, PAGE_SIZE, 0, flags).expect("private");
        }
        // Page 0 of the file dirty, for msync; page 1 not here, for mlock.
        assert_eq!(fault(va), Ok(()));
        let page = uvm_pagelookup(&*obj, 0).expect("resident");
        page.clear_bits(PG_CLEAN);
        // The stack: four pages, the first resident, of which one is accounted for.
        assert_eq!(fault(w.stk), Ok(()));
        let mut limits = Plimit::default();
        limits.pl_rlimit[RLIMIT_STACK].rlim_cur = 4 * PAGE_SIZE as u64;
        drop(w.p.process().set_limit(lim_copy(&limits)));
        vm.vm_maxsaddr.store(w.stk, Ordering::Relaxed);
        vm.vm_minsaddr
            .store(w.stk + 4 * PAGE_SIZE, Ordering::Relaxed);

        let end = va + 2 * PAGE_SIZE;
        let msync = || uvm_map_clean(map, va, end, PGO_CLEANIT | PGO_SYNCIO);
        let mlock = || uvm_map_pageable(map, va, end, false, None);
        let calls: [(&str, &(dyn Fn() -> Result<(), Errno> + Sync)); 2] =
            [("msync", &msync), ("mlock", &mlock)];
        for ((name, call), fresh) in calls.into_iter().zip(fresh) {
            vm.vm_ssize.store(1, Ordering::Relaxed);
            std::thread::scope(|s| {
                // The read's vnode lock. If the fault waits for ever, so that the test ends,
                // it is let go after ten seconds: that is the failure.
                let ((had, has), (done, over)) = (channel(), channel());
                let reader = s.spawn(move || {
                    VnodeOps::lock(vp, LK_EXCLUSIVE).unwrap();
                    had.send(()).unwrap();
                    let told = over.recv_timeout(Duration::from_secs(10));
                    VnodeOps::unlock(vp);
                    told.is_ok()
                });
                has.recv().unwrap();
                let other = s.spawn(call);
                while map.lock_try().is_some() {
                    std::thread::yield_now();
                }

                word.set(COPYFAULT_ARMED);
                let copied = (fault(fresh), word.get());
                // On the stack: what is accounted for needs no change, what is not does.
                vm.vm_ssize.store(4, Ordering::Relaxed);
                word.set(COPYFAULT_ARMED);
                let there = (fault(w.stk), word.get());
                vm.vm_ssize.store(1, Ordering::Relaxed);
                let grown = (fault(w.stk), word.get());
                word.set(COPYFAULT_OFF);
                let (busy, size) = (
                    map.lock_try().is_none(),
                    vm.vm_ssize.load(Ordering::Relaxed),
                );
                done.send(()).unwrap();

                let backed_out = (Err(Errno::EFAULT), COPYFAULT_TRIPPED);
                assert!(reader.join().unwrap(), "{name}: waited for the map");
                assert_eq!(copied, backed_out, "{name}: private memory");
                assert_eq!(there, (Ok(()), COPYFAULT_ARMED), "{name}: the stack");
                assert_eq!(grown, backed_out, "{name}: the stack grows");
                assert!(busy, "{name} still waits");
                assert_eq!(size, 1);
                // Nothing held, the faults wait and are served, and so is the other call.
                assert_eq!((fault(fresh), fault(w.stk)), (Ok(()), Ok(())));
                assert_eq!(vm.vm_ssize.load(Ordering::Relaxed), 4);
                assert_eq!(other.join().unwrap(), Ok(()), "{name}");
            });
        }
        assert_eq!(vp.nwrites(), 1, "msync wrote its page");
    }

    /// `vn_fault_in` brings a buffer in with nothing to wait for left: its pages, those of
    /// every iovec, though a vnode's lock is another's for a while; no more bytes than asked;
    /// and it ends at the first page no one can have, however long the buffer says it is.
    #[test]
    fn a_buffer_is_brought_in_as_far_as_it_can_be() {
        use crate::file::uio::{Iovec, UioRw};
        use crate::fs::vnops::vn_fault_in;
        use crate::vm::map::uvm_map;
        use crate::vm::types::{UVM_FLAG_FIXED, uvm_mapflag};
        use crate::vm::vnode::{uvn_attach, uvn_init};
        use sysdefs::vm::mman::{MADV_NORMAL, MAP_INHERIT_SHARE, PROT_READ};

        let w = on_stack(4346);
        let _ = uvn_init();
        let vm = VG_VM
            .with(core::cell::Cell::get)
            .expect("the address space");
        let vp = testutil::mem_vnode(std::vec![7u8; 4 * PAGE_SIZE]);
        hal::sync::klock::kernel_lock();
        let obj = uvn_attach(vp, PROT_READ).expect("attached");
        hal::sync::klock::kernel_unlock();
        let mut va = 0x4a00_0000;
        let flags = uvm_mapflag(
            PROT_READ,
            PROT_READ,
            MAP_INHERIT_SHARE,
            MADV_NORMAL,
            UVM_FLAG_FIXED,
        );
        uvm_map(&vm.vm_map, &mut va, 4 * PAGE_SIZE, Some(obj), 0, 0, flags).expect("mapped");
        let iov = |page: usize, off: usize, iov_len: usize| Iovec {
            iov_base: core::ptr::without_provenance_mut(va + page * PAGE_SIZE + off),
            iov_len,
        };
        let there = |page: usize| {
            vm.vm_map
                .pmap()
                .extract(sysdefs::base::types::Vaddr::new(va + page * PAGE_SIZE))
                .is_some()
        };
        let pages = || [there(0), there(1), there(2), there(3)];

        // Nine bytes across pages 0 and 1, of which eight are asked for: page 0 alone.
        vp.refuse_lock(2);
        vn_fault_in(&w.p, &[iov(0, PAGE_SIZE - 8, 9)], UioRw::UIO_WRITE, 8);
        assert_eq!(vp.refusals(), 0, "it waited for the lock");
        assert_eq!(pages(), [true, false, false, false]);
        // Two iovecs, the first empty.
        let two = [iov(0, 0, 0), iov(1, 4, PAGE_SIZE)];
        vn_fault_in(&w.p, &two, UioRw::UIO_WRITE, usize::MAX);
        assert_eq!(pages(), [true, true, true, false]);
        // To be written, a page mapped for reading cannot be had: nothing after it.
        vn_fault_in(&w.p, &[iov(3, 0, 8)], UioRw::UIO_READ, usize::MAX);
        assert_eq!(pages(), [true, true, true, false]);
        // Nor what comes after an iovec whose page cannot be had.
        let hole = [iov(4, 0, 8), iov(3, 0, 8)];
        vn_fault_in(&w.p, &hole, UioRw::UIO_WRITE, usize::MAX);
        assert_eq!(pages(), [true, true, true, false]);
        // A buffer said to be a gigabyte ends where its mapping does; one past user space
        // is nothing.
        vn_fault_in(&w.p, &[iov(3, 0, 1 << 30)], UioRw::UIO_WRITE, usize::MAX);
        assert_eq!(pages(), [true; 4]);
        let past = Iovec {
            iov_base: core::ptr::without_provenance_mut(usize::MAX - 4),
            iov_len: 100,
        };
        vn_fault_in(&w.p, &[past], UioRw::UIO_WRITE, usize::MAX);
    }

    /// A fault on a file whose vnode is being recycled for good polls while that lasts and
    /// then ends with the pager's error: the vnode is dead, the page gone (row 1063).
    #[test]
    fn a_fault_on_a_vnode_being_recycled_ends_with_it() {
        use crate::vm::map::uvm_map;
        use crate::vm::types::{UVM_FLAG_FIXED, uvm_mapflag};
        use crate::vm::vnode::{uvn_attach, uvn_init};
        use sysdefs::vm::mman::{MADV_NORMAL, MAP_INHERIT_SHARE, PROT_READ};

        let w = on_stack(4347);
        let _ = uvn_init();
        let vm = VG_VM
            .with(core::cell::Cell::get)
            .expect("the address space");
        let vp = testutil::mem_vnode(std::vec![7u8; PAGE_SIZE]);
        hal::sync::klock::kernel_lock();
        let obj = uvn_attach(vp, PROT_READ).expect("attached");
        hal::sync::klock::kernel_unlock();
        let mut va = 0x4a00_0000;
        let flags = uvm_mapflag(
            PROT_READ,
            PROT_READ,
            MAP_INHERIT_SHARE,
            MADV_NORMAL,
            UVM_FLAG_FIXED,
        );
        uvm_map(
            &vm.vm_map,
            &mut va,
            PAGE_SIZE,
            Some(obj.clone()),
            0,
            0,
            flags,
        )
        .expect("mapped");
        let word = &w.p.p_copyfault;

        // With a vnode lock held it does not poll for ever.
        vp.recycle(true);
        word.set(COPYFAULT_ARMED);
        assert_eq!(uvm_user_fault(&w.p, vm, va, PROT_READ), Err(Errno::EFAULT));
        let asked = BACKOUT_POLLS + 1;
        assert_eq!((word.get(), vp.recycle_waits()), (COPYFAULT_TRIPPED, asked));
        word.set(COPYFAULT_OFF);

        let end = std::thread::spawn(move || {
            while vp.recycle_waits() < asked + 3 {
                std::thread::yield_now();
            }
            vp.fail_io(true); // the dead vnode's VOP_READ
            vp.recycle(false);
        });
        assert_eq!(uvm_user_fault(&w.p, vm, va, PROT_READ), Err(Errno::EIO));
        end.join().unwrap();
        assert_eq!(obj.npages(), 0);
    }

    /// Row 1080: a page of a file that a process serves, which needs the file whose vnode the
    /// copy has locked. The page is not asked for with that lock held, and the fault does not
    /// ask twice: it backs out. The lock let go, the page is read; in memory, it is had with
    /// the lock held as any other.
    #[test]
    fn an_armed_copy_fault_asks_no_process_for_a_page() {
        use crate::vm::map::uvm_map;
        use crate::vm::types::{UVM_FLAG_FIXED, uvm_mapflag};
        use crate::vm::vnode::{VnodeOps, uvn_attach, uvn_init};
        use std::sync::atomic::AtomicU32;
        use sysdefs::vm::mman::{MADV_NORMAL, MAP_INHERIT_SHARE, PROT_READ, PROT_WRITE};

        let w = on_stack(4348);
        let _ = uvn_init();
        let vm = VG_VM
            .with(core::cell::Cell::get)
            .expect("the address space");
        let locked = testutil::mem_vnode(std::vec![1u8; 10]);
        let vp = testutil::mem_vnode(std::vec![7u8; PAGE_SIZE]);
        vp.serve();
        let seen = std::sync::Arc::new(AtomicU32::new(u32::MAX));
        let locks = seen.clone();
        vp.during_read(move || locks.store(locked.nlocked(), Ordering::Relaxed));
        hal::sync::klock::kernel_lock();
        let rw = PROT_READ | PROT_WRITE;
        let obj = uvn_attach(vp, rw).expect("attached");
        hal::sync::klock::kernel_unlock();
        let mut va = 0x4a00_0000;
        let flags = uvm_mapflag(rw, rw, MAP_INHERIT_SHARE, MADV_NORMAL, UVM_FLAG_FIXED);
        let map = &vm.vm_map;
        uvm_map(map, &mut va, PAGE_SIZE, Some(obj.clone()), 0, 0, flags).expect("mapped");
        let word = &w.p.p_copyfault;

        locked.lock(0).expect("locked");
        let t = std::time::Instant::now();
        // The second is another fault of the copy that has failed.
        for was in [COPYFAULT_ARMED, COPYFAULT_SERVED] {
            word.set(was);
            assert_eq!(uvm_user_fault(&w.p, vm, va, rw), Err(Errno::EFAULT));
            assert_eq!(word.get(), COPYFAULT_SERVED);
            assert!(w.p.copy_backed_out());
        }
        let polls = std::time::Duration::from_millis(5) * BACKOUT_POLLS;
        assert!(t.elapsed() < polls, "asked again and again");
        assert_eq!((seen.load(Ordering::Relaxed), obj.npages()), (u32::MAX, 0));

        locked.unlock();
        word.set(COPYFAULT_OFF);
        assert_eq!(uvm_user_fault(&w.p, vm, va, rw), Ok(()));
        assert_eq!(seen.load(Ordering::Relaxed), 0, "read with the lock held");
        locked.lock(0).expect("locked");
        word.set(COPYFAULT_ARMED);
        assert_eq!(uvm_user_fault(&w.p, vm, va, rw), Ok(()));
        assert_eq!(word.get(), COPYFAULT_ARMED);
        locked.unlock();
        word.set(COPYFAULT_OFF);
    }

    /// A fault from user mode on a thread with no address space cannot be: `panic(9)`, not a
    /// fault answered `Ok` that the thread would take again for ever.
    #[test]
    #[should_panic(expected = "trap: a user fault with no address space")]
    fn a_user_fault_without_an_address_space_panics() {
        testutil::install();
        hal::sync::klock::kernel_lock();
        procinit::<Yg>(64, 64);
        let pr = process_alloc::<Yg>(4244);
        let t = thread_alloc::<Yg>(&pr);
        hal::sync::klock::kernel_unlock();
        core::mem::forget(pr);
        let t: &'static PoolBox<Thread<Yg>> = std::boxed::Box::leak(std::boxed::Box::new(t));
        let _ = user_page_fault(pin_static::<Thread<Yg>>(t), 0x7f00_0000, |_| Ok(()));
    }

    /// Every deferred entry is a `NOLOCK` system call, listed once.
    #[test]
    fn deferred_entries_are_nolock() {
        for (i, &code) in SY_NOLOCK_DEFERRED.iter().enumerate() {
            assert!(
                FLAGS[code as usize] & SY_NOLOCK != 0,
                "{code} is not NOLOCK"
            );
            assert!(
                !SY_NOLOCK_DEFERRED[..i].contains(&code),
                "{code} listed twice"
            );
        }
    }

    /// The `NOLOCK` system calls that run without the kernel lock are the audited ones.
    #[test]
    fn audited_nolock_set() {
        use sysdefs::proc::syscall::*;

        let unlocked: std::vec::Vec<i32> = (0..SYS_MAXSYSCALL)
            .filter(|&c| !syscall_lock(FLAGS[c], c as Register))
            .map(|c| c as i32)
            .collect();
        let mut audited = std::vec![
            SYS_getentropy,
            SYS_getpid,
            SYS_getuid,
            SYS_geteuid,
            SYS_getppid,
            SYS_getegid,
            SYS_getgid,
            SYS_sigprocmask,
            SYS_gettimeofday,
            SYS_settimeofday,
            SYS_setitimer,
            SYS_getitimer,
            SYS_getgroups,
            SYS_futex,
            SYS_clock_gettime,
            SYS_clock_settime,
            SYS_clock_getres,
            SYS_nanosleep,
            SYS_sigsuspend,
            SYS_adjtime,
            SYS_getrlimit,
            SYS_utrace,
            SYS_issetugid,
            SYS_getresuid,
            SYS_getresgid,
            SYS_sched_yield,
            SYS_getthrid,
            SYS___thrsigdivert,
            SYS_adjfreq,
            // __thrsleep(2)/__thrwakeup(2): bucket mutexes and SCHED_LOCK, as futex(2)
            SYS___thrsleep,
            SYS___thrwakeup,
            SYS___set_tcb,
            SYS___get_tcb,
            // the `files` audit
            SYS_open,
            SYS_openat,
            SYS___pledge_open,
            SYS_stat,
            SYS_lstat,
            SYS_fstatat,
            SYS___realpath,
            SYS_dup,
            SYS_flock,
            SYS_lseek,
            SYS_kqueue,
            SYS_kqueue1,
            SYS_pipe,
            SYS_pipe2,
            SYS_getrtable,
            SYS_getdtablecount,
            // the `uvm` audit (setrlimit(2)'s RLIMIT_STACK change is mprotect's uvm_map_protect)
            SYS_munmap,
            SYS_mprotect,
            SYS_minherit,
            SYS_kbind,
            SYS_setrlimit,
            // pledge(2): ps_pledge is an atomic, the rest runs under ps_mtx (kern_pledge.c)
            SYS_pledge,
            // file I/O (vnodes, pipes, kqueues, sockets), umask(2) and fcntl(2): the `files`,
            // `net` and `netinet` audits
            SYS_read,
            SYS_write,
            SYS_close,
            SYS_fstat,
            SYS_ioctl,
            SYS_umask,
            SYS_select,
            SYS_dup2,
            SYS_fcntl,
            SYS_dup3,
            SYS_ppoll,
            SYS_pselect,
            SYS_readv,
            SYS_writev,
            SYS_pread,
            SYS_pwrite,
            SYS_preadv,
            SYS_pwritev,
            SYS_poll,
            SYS_closefrom,
            // sockets (the kern side, `net`, `netinet`), sendsyslog(2) over them
            SYS_recvmsg,
            SYS_sendmsg,
            SYS_recvfrom,
            SYS_accept,
            SYS_getpeername,
            SYS_getsockname,
            SYS_accept4,
            SYS_socket,
            SYS_connect,
            SYS_bind,
            SYS_setsockopt,
            SYS_listen,
            SYS_sendsyslog,
            SYS_recvmmsg,
            SYS_sendmmsg,
            SYS_getsockopt,
            SYS_sendto,
            SYS_shutdown,
            SYS_socketpair,
            SYS_ypconnect,
            SYS_setrtable,
            // kevent(2), mmap(2) and sysctl(2)
            SYS_kevent,
            SYS_mmap,
            SYS_sysctl,
        ];
        audited.sort_unstable();
        assert_eq!(unlocked, audited);
        // A number that is absent or past the table is locked (`sys_nosys`'s SIGSYS).
        assert!(syscall_lock(FLAGS[0], 0));
        assert!(syscall_lock(SY_NOLOCK, SYS_MAXSYSCALL as Register));
    }

    /// The numbers no system call has: every one that `<sys/syscall.h>` leaves out, and
    /// `swapctl(2)`; and a name for every number.
    #[test]
    fn absent_numbers() {
        let absent = |c: usize| FLAGS[c] & SY_NOSYS != 0;
        assert!(absent(0) && absent(26) && absent(45) && absent(193));
        let nfssvc = usize::from(absent(155));
        assert_eq!(
            nfssvc == 1,
            cfg!(not(any(feature = "nfsclient", feature = "nfsserver")))
        );
        assert_eq!(
            (0..SYS_MAXSYSCALL).filter(|&c| absent(c)).count(),
            125 + nfssvc
        );
        for c in (0..SYS_MAXSYSCALL).filter(|&c| c != 193 && c != 155) {
            assert_eq!(absent(c), names::SYSCALLNAMES[c].starts_with('#'), "{c}");
        }
        assert_eq!(names::SYSCALLNAMES[4], "write");
        assert_eq!((names::NARGS[4], names::NARGS[197]), (3, 6));
    }
}
/* </TESTS> */

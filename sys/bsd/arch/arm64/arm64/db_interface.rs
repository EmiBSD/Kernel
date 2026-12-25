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
 * Copyright (c) 1996 Scott K. Stevens
 *
 * Mach Operating System
 * Copyright (c) 1991,1990 Carnegie Mellon University
 * All Rights Reserved.
 *
 * Permission to use, copy, modify and distribute this software and its
 * documentation is hereby granted, provided that both the copyright
 * notice and this permission notice appear in all copies of the
 * software, derivative works or modified versions, and any portions
 * thereof, and that both notices appear in supporting documentation.
 *
 * CARNEGIE MELLON ALLOWS FREE USE OF THIS SOFTWARE IN ITS "AS IS"
 * CONDITION.  CARNEGIE MELLON DISCLAIMS ANY LIABILITY OF ANY KIND FOR
 * ANY DAMAGES WHATSOEVER RESULTING FROM THE USE OF THIS SOFTWARE.
 *
 * Carnegie Mellon requests users of this software to return to
 *
 *  Software Distribution Coordinator  or  Software.Distribution@CS.CMU.EDU
 *  School of Computer Science
 *  Carnegie Mellon University
 *  Pittsburgh PA 15213-3890
 *
 * any improvements or extensions that they make and grant Carnegie the
 * rights to redistribute these changes.
 *
 *	From: db_interface.c,v 2.4 1991/02/05 17:11:13 mrt (CMU)
 */
/* </LICENSES> */

/* <CODE> */
//! Interface to new debugger: `arch/arm64/arm64/db_interface.c`.
//!
//! Upstream: sys/arch/arm64/arm64/db_interface.c @ 3ce1f3f79392
//! LZ: sys/arch/arm64/arm64/db_interface.rs@e8249449d905
//!
//! Status: `wip`. Milestone M4 ports `ddb_regs`, `db_ktrap` and `db_enter` (ddb-lite: the
//! trap frame is saved and `db_trap` prints where the kernel stopped). M11c adds the register
//! table `db_regs[]`, the machine command table, `db_machine_init` and the `MULTIPROCESSOR`
//! entry and exit: `ddb_mp_mutex`, `ddb_state`, `ddb_active_cpu`,
//! `db_switch_cpu`/`db_switch_to_cpu`, `db_ktrap`'s `db_enter_ddb` loop, the `machine`
//! commands `cpuinfo`, `startcpu`, `stopcpu` and `ddbcpu`, `db_enter_ddb`, `db_startcpu` and
//! `db_stopcpu`, plus the `splhigh`/`splx` around `db_trap`. `db_validate_address`,
//! `db_read_bytes`/`db_write_bytes`, `db_write_text` and `db_branch_taken` (single-stepping
//! over branches) are not ported.
//!
//! ## Deviations
//! - A fault while a command loop runs (`db_recover`) cannot `longjmp` back into
//!   `db_command_loop`: `db_ktrap` prints `Faulted in DDB` and returns at once (before the
//!   `MULTIPROCESSOR` loop, where the C checks inside it), and `do_el1h_sync` panics.
//!   `db_active` is the boolean of `init_main.rs`, not a counter.
//! - With `MULTIPROCESSOR`, `db_ktrap` stays at `splhigh` for its whole `db_enter_ddb` loop,
//!   where the C drops back to the trapped level between iterations. A CPU that handed the
//!   debugger to another one (`machine ddbcpu`) waits in `db_enter_ddb` with interrupts on;
//!   at a low level it would run the console's interrupt and eat the active CPU's input.
//! - `db_regs[]`'s `x30` is `tf_lr`: the C's `tf_x[30]` is one past the end of `tf_x`. The body the C repeats inside its
//!   `MULTIPROCESSOR` loop is the private `db_ktrap_inddb`, so the uniprocessor kernel runs it
//!   once without the loop.
//! - `db_switch_cpu` is an `AtomicBool`, `ddb_active_cpu`/`db_switch_to_cpu` `AtomicU32`s (the
//!   C's `volatile` ints and longs); `cpu_info[]` is walked through `cpu_infos()`.
//! - With `MULTIPROCESSOR`, a trap raised by the debugger IPI (`ARM_IPI_DDB`'s `db_enter()`,
//!   marked by `hal::cpu::trap::db_enter`) is dropped when it finds its CPU running
//!   (`ci_ddb_paused == CI_DDB_RUNNING`, once the exit path of `db_enter_ddb` has run) or
//!   the session ending (`ddb_state == DDB_STATE_EXITING`, U24), both read under
//!   `ddb_mp_mutex` at `db_ktrap`'s start (`db_ipi_entry_stale`; counted nowhere), and the
//!   kernel goes on. The C enters from every
//!   DDB IPI: `db_stopcpu` sends a second IPI to a CPU still on its way in from the first
//!   (`reference/openbsd-src/sys/arch/arm64/arm64/db_interface.c:507`, amd64's the same),
//!   whose handler already took the reasons, and after `continue` that second IPI opens a new
//!   ddb session on its CPU by itself (smoke-ddbmp: "Stopped at ...Debugger::enter" after
//!   `continue`). The rule is the C's own wait condition (`db_enter_ddb` holds a CPU while
//!   its `ci_ddb_paused != CI_DDB_RUNNING`, db_interface.c:463-465): `CI_DDB_SHOULDSTOP`,
//!   `CI_DDB_STOPPED`, `CI_DDB_ENTERDDB` (a `machine ddbcpu` hand-off, which writes it after
//!   `db_stopcpu`'s IPI, db_interface.c:455-460) and `CI_DDB_INDDB` all enter. It rests on
//!   `CI_DDB_RUNNING` being written only under `ddb_mp_mutex` once ddb runs (the exit of
//!   `db_enter_ddb`, `db_startcpu`; `db_machine_init` before any IPI), so a session cannot
//!   end between the check and the state it reads; `CI_DDB_SHOULDSTOP` is written outside
//!   it (the first CPU in, after `db_mtx_leave`, db_interface.c:432-436), but only ever marks
//!   a CPU asked, before the IPI that asks it is sent, which can only make an entry enter.
//!   `CpuInfo` also starts at 0, which is `CI_DDB_RUNNING` (`arch/arm64/include/cpu.rs`'s
//!   `ci_ddb_paused: AtomicI32::new(0)` and `CI_DDB_RUNNING`), outside the mutex and before
//!   any IPI: harmless. U24 (the user, 2026-11-28) closes the C's window for IPI entries,
//!   which the C still has: a CPU still `CI_DDB_SHOULDSTOP` with the first CPU in's IPI
//!   pending when `continue` runs, that wins the mutex after `db_ktrap`'s
//!   `DDB_STATE_EXITING` store (made outside it, db_interface.c:166) and before the exit
//!   path's `db_mtx_enter` in `db_enter_ddb` (db_interface.c:444), turned `EXITING` into
//!   `NOT_RUNNING` (db_interface.c:128-130) and opened a new session; it now reads
//!   `DDB_STATE_EXITING` and is dropped. A non-IPI trap on a third CPU in that window still
//!   turns `EXITING` into `NOT_RUNNING` and opens its own session, as the C: a wanted one.
//!   No asked entry sees `DDB_STATE_EXITING`: it is stored only when the active CPU
//!   leaves without a `machine ddbcpu` switch (a hand-off, `startcpu` and `stopcpu` run while
//!   the state is `DDB_STATE_RUNNING`, on any number of CPUs and nested), and a new session
//!   begins with a non-IPI trap (a breakpoint, `sysctl ddb.trigger`, a panic's `db_enter`)
//!   whose `db_ktrap` turns it into `DDB_STATE_NOT_RUNNING` and whose `db_enter_ddb` stores
//!   `DDB_STATE_RUNNING` under the mutex before it sends any IPI.
//! - U27 (the user, 2026-11-28, "arréglalo, no quiero bugs", for the bug U24's review found):
//!   with `MULTIPROCESSOR`, a trap nested in the session of its own CPU (a `call` of a
//!   function that enters ddb, `db_trap_nested`: the session `DDB_STATE_RUNNING`, this CPU
//!   its active one and `CI_DDB_INDDB`) runs its command loop and returns to the outer one.
//!   It neither turns the state into `NOT_RUNNING` nor stores `DDB_STATE_EXITING` nor runs
//!   `db_enter_ddb`'s exit path, and its `continue` ends its own level only: the outer
//!   command loop goes on. A `machine ddbcpu` belongs to the level that asks for it
//!   (`db_nested_exit`): that level's exit leaves the request set and the loops ended, so
//!   the outer session hands ddb over; a request an inner level left pending is set aside
//!   while a later nested level runs and given back when it returns, so that level's own
//!   `continue` does not hand ddb over. Its entry keeps the outer level's state:
//!   `ddb_regs` (only a nested trap saves and restores it, so a session's last exit
//!   writes nothing to it) and `db_active` are the outer level's again when it returns.
//!   The C runs a nested trap as any other (db_interface.c:128-130, :166, :444): its exit
//!   stores `DDB_STATE_EXITING` and the exit path sets every CPU running while the outer
//!   level is still in ddb; its `continue` ends the outer command loop too (the one flag
//!   `db_cmd_loop_done`, set by `db_continue_cmd`, ddb/db_run.c:292, and cleared only at a
//!   loop's start, ddb/db_command.c:727); and the outer level writes the nested trap's
//!   frame back into its own (`ddb_regs = *regs` at each entry, db_interface.c:152, and
//!   `*regs = ddb_regs` at each exit, :162). Here that resumed the kernel at a bad address
//!   (`call` of `db_enter`, then `continue`: `panic: uvm_fault failed` in 4 of 4 boots).
//!   Had the session still run after a nested exit, a later `machine stopcpu` would have
//!   had its IPI dropped (`stopping` for ever, as U24 reads `EXITING`) and a later `machine
//!   ddbcpu` would have resumed every CPU with `db_switch_cpu` left set; and with U17's rule
//!   the C would have opened its own second, concurrent session on the other CPU (`EXITING`
//!   turned into `NOT_RUNNING`), which breaks `ddb_regs`' one CPU at a time.
//!
//! ## Redesign
//! - The stale debugger IPI is dropped (U17 and U24) and a nested trap returns to its outer
//!   session (U27): the deviations above, the user's decisions of 2026-11-28; everything
//!   else is LZ's.

use core::sync::atomic::Ordering;
#[cfg(feature = "multiprocessor")]
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32};

use crate::sys::staticcell::StaticCell;

#[cfg(feature = "multiprocessor")]
use crate::arch::arm64::arm64::intr::arm_send_ipi;
#[cfg(feature = "multiprocessor")]
use crate::arch::arm64::arm64::machdep::CPU_INFO;
use crate::arch::arm64::include::armreg::{
    DBG_MDSCR_KDE, DBG_MDSCR_SS, EXCP_BRK, EXCP_SOFTSTP_EL1, EXCP_WATCHPT_EL1, PSR_D, PSR_SS,
    read_specialreg, write_specialreg,
};
#[cfg(feature = "multiprocessor")]
use crate::arch::arm64::include::cpu::{
    CI_DDB_ENTERDDB, CI_DDB_INDDB, CI_DDB_RUNNING, CI_DDB_SHOULDSTOP, CI_DDB_STOPPED, CpuInfo,
    MAXCPUS, cpu_info_unit, cpu_number, curcpu,
};
#[cfg(feature = "multiprocessor")]
use crate::arch::arm64::include::db_machdep::DbExpr;
use crate::arch::arm64::include::db_machdep::DbRegs;
#[cfg(feature = "multiprocessor")]
use crate::arch::arm64::include::db_machdep::{
    DDB_STATE_EXITING, DDB_STATE_NOT_RUNNING, DDB_STATE_RUNNING,
};
#[cfg(feature = "multiprocessor")]
use crate::arch::arm64::include::intr::ARM_IPI_DDB;
use crate::db_reg_var;
#[cfg(feature = "multiprocessor")]
use crate::ddb::db_command::{DB_CMD_LOOP_DONE, DbResult};
use crate::ddb::db_command::{DB_RECOVER, DbCommand};
use crate::ddb::db_trap::db_trap;
use crate::ddb::db_variables::DbVariable;
use crate::kern::init_main::DB_ACTIVE;
#[cfg(feature = "multiprocessor")]
use crate::kern::kern_lock::{db_mtx_enter, db_mtx_leave};
use crate::kern::subr_prf::db_printf;
use crate::machine::intr::{splhigh, splx};
#[cfg(feature = "multiprocessor")]
use crate::sys::mutex::DbMutex;
use kernel::dev::cons::cnpollc;

/// `ddb_regs`: register state. Written by `db_ktrap` on the one CPU that is in the
/// debugger, read by `db_trace` and `db_trap` while it is.
pub static DDB_REGS: StaticCell<DbRegs> = StaticCell::new(DbRegs::new());

/// `db_regs[]`: the registers of `ddb_regs` as debugger variables. Each reads and writes its
/// field of the trap frame (`db_reg_var!`) where C points `valuep` at it; `x30` is `tf_lr`
/// (the C's `tf_x[30]` is one past the end of `tf_x`, which holds x0 to x29).
pub static DB_REGS: [DbVariable; 35] = [
    db_reg_var!(DDB_REGS, "x0", tf_x[0]),
    db_reg_var!(DDB_REGS, "x1", tf_x[1]),
    db_reg_var!(DDB_REGS, "x2", tf_x[2]),
    db_reg_var!(DDB_REGS, "x3", tf_x[3]),
    db_reg_var!(DDB_REGS, "x4", tf_x[4]),
    db_reg_var!(DDB_REGS, "x5", tf_x[5]),
    db_reg_var!(DDB_REGS, "x6", tf_x[6]),
    db_reg_var!(DDB_REGS, "x7", tf_x[7]),
    db_reg_var!(DDB_REGS, "x8", tf_x[8]),
    db_reg_var!(DDB_REGS, "x9", tf_x[9]),
    db_reg_var!(DDB_REGS, "x10", tf_x[10]),
    db_reg_var!(DDB_REGS, "x11", tf_x[11]),
    db_reg_var!(DDB_REGS, "x12", tf_x[12]),
    db_reg_var!(DDB_REGS, "x13", tf_x[13]),
    db_reg_var!(DDB_REGS, "x14", tf_x[14]),
    db_reg_var!(DDB_REGS, "x15", tf_x[15]),
    db_reg_var!(DDB_REGS, "x16", tf_x[16]),
    db_reg_var!(DDB_REGS, "x17", tf_x[17]),
    db_reg_var!(DDB_REGS, "x18", tf_x[18]),
    db_reg_var!(DDB_REGS, "x19", tf_x[19]),
    db_reg_var!(DDB_REGS, "x20", tf_x[20]),
    db_reg_var!(DDB_REGS, "x21", tf_x[21]),
    db_reg_var!(DDB_REGS, "x22", tf_x[22]),
    db_reg_var!(DDB_REGS, "x23", tf_x[23]),
    db_reg_var!(DDB_REGS, "x24", tf_x[24]),
    db_reg_var!(DDB_REGS, "x25", tf_x[25]),
    db_reg_var!(DDB_REGS, "x26", tf_x[26]),
    db_reg_var!(DDB_REGS, "x27", tf_x[27]),
    db_reg_var!(DDB_REGS, "x28", tf_x[28]),
    db_reg_var!(DDB_REGS, "x29", tf_x[29]),
    db_reg_var!(DDB_REGS, "x30", tf_lr),
    db_reg_var!(DDB_REGS, "sp", tf_sp),
    db_reg_var!(DDB_REGS, "spsr", tf_spsr),
    db_reg_var!(DDB_REGS, "elr", tf_elr),
    db_reg_var!(DDB_REGS, "lr", tf_lr),
];

/// `ddb_mp_mutex`: serialises the CPUs entering and leaving the debugger (`MULTIPROCESSOR`).
#[cfg(feature = "multiprocessor")]
pub static DDB_MP_MUTEX: DbMutex = DbMutex::new();

/// `ddb_state` (volatile): `DDB_STATE_*`, written under `ddb_mp_mutex`.
#[cfg(feature = "multiprocessor")]
pub static DDB_STATE: AtomicI32 = AtomicI32::new(DDB_STATE_NOT_RUNNING);

/// `ddb_active_cpu` (volatile): the CPU that runs the debugger while `DDB_STATE_RUNNING`.
#[cfg(feature = "multiprocessor")]
pub static DDB_ACTIVE_CPU: AtomicU32 = AtomicU32::new(0);

/// `db_switch_cpu`: `machine ddbcpu` asked to hand the debugger to `db_switch_to_cpu`.
#[cfg(feature = "multiprocessor")]
pub static DB_SWITCH_CPU: AtomicBool = AtomicBool::new(false);

/// `db_switch_to_cpu`: the CPU `machine ddbcpu` hands the debugger to.
#[cfg(feature = "multiprocessor")]
pub static DB_SWITCH_TO_CPU: AtomicU32 = AtomicU32::new(0);

/// `cpu_info[cpu]`, when that CPU is attached (`MULTIPROCESSOR`).
#[cfg(feature = "multiprocessor")]
fn cpu_info(cpu: u32) -> Option<&'static CpuInfo> {
    let ci = CPU_INFO.get(cpu as usize)?.get();
    // SAFETY: `cpu_info[]` holds null or a `cpu_info` that is never freed.
    unsafe { ci.as_ref() }
}

/// The attached CPUs with their numbers: the C's `for (i = 0; i < MAXCPUS; i++) if
/// (cpu_info[i] != NULL)`.
#[cfg(feature = "multiprocessor")]
fn cpu_infos() -> impl Iterator<Item = (u32, &'static CpuInfo)> {
    (0..MAXCPUS).filter_map(|i| cpu_info(i).map(|ci| (i, ci)))
}

/// `db_ktrap`: the debugger's entry from an exception of class `type_`; always returns
/// `true` (the kernel continues with `regs`).
pub fn db_ktrap(type_: i32, regs: &mut DbRegs) -> bool {
    // An exception before `getbootinfo` gave this CPU its `curcpu()`, which every lock below
    // asks for: without one it would fault again, for ever.
    <crate::machine::Machine as crate::machine::Cpu>::panic_early();
    let fault = !(type_ == EXCP_BRK as i32
        || type_ == EXCP_WATCHPT_EL1 as i32
        || type_ == EXCP_SOFTSTP_EL1 as i32
        || type_ == -1);
    if fault && DB_RECOVER.load(Ordering::Relaxed) {
        // db_error("Faulted in DDB; continuing...\n") longjmps back into the command loop in
        // C; without a longjmp the fault cannot be unwound (see the module's deviations).
        db_printf(format_args!("Faulted in DDB\n"));
        return true;
    }

    #[cfg(feature = "multiprocessor")]
    {
        db_mtx_enter(&DDB_MP_MUTEX);
        // Acquire: pairs with the `DDB_STATE_EXITING` store below, made outside the mutex,
        // so what the leaving CPU did before it is seen by a session this trap opens.
        let state = DDB_STATE.load(Ordering::Acquire);
        let paused = curcpu().ci_ddb_paused.load(Ordering::Relaxed);
        // A debugger IPI that finds this CPU no longer asked to stop is stale: dropped (see
        // the module's deviations).
        let stale = db_ipi_entry_stale(hal::cpu::trap::take_ipi_entry(), paused, state);
        // A trap on the CPU that runs the session (a `call` of a function that enters ddb)
        // is nested in it: the session stays as it is (see the module's deviations).
        let nested = !stale
            && db_trap_nested(
                state,
                DDB_ACTIVE_CPU.load(Ordering::Relaxed) == cpu_number(),
                paused,
            );
        if !stale && !nested && state == DDB_STATE_EXITING {
            DDB_STATE.store(DDB_STATE_NOT_RUNNING, Ordering::Relaxed);
        }
        db_mtx_leave(&DDB_MP_MUTEX);
        // Held across the loop, not only around db_trap (see the module's deviations).
        let s = splhigh();
        if nested {
            // A `machine ddbcpu` belongs to the level that asks for it: a request an inner
            // level left pending is set aside while this level runs (see the module's
            // deviations).
            let pending_switch = DB_SWITCH_CPU.swap(false, Ordering::Relaxed);
            let pending_done = DB_CMD_LOOP_DONE.load(Ordering::Relaxed);
            db_ktrap_inddb(type_, regs, true);
            let (switch, done) = db_nested_exit(
                DB_SWITCH_CPU.load(Ordering::Relaxed),
                pending_switch,
                pending_done,
            );
            DB_SWITCH_CPU.store(switch, Ordering::Relaxed);
            DB_CMD_LOOP_DONE.store(done, Ordering::Relaxed);
        } else {
            while !stale && db_enter_ddb() {
                db_ktrap_inddb(type_, regs, false);
                if !DB_SWITCH_CPU.load(Ordering::Relaxed) {
                    // Release: a CPU that opens the next session under the mutex (its
                    // Acquire load above) sees everything this one did in its session.
                    DDB_STATE.store(DDB_STATE_EXITING, Ordering::Release);
                }
            }
        }
        splx(s);
    }
    #[cfg(not(feature = "multiprocessor"))]
    db_ktrap_inddb(type_, regs, false);

    // Enable debug exceptions in the kernel when needed.
    let mut mdscr = read_specialreg!("mdscr_el1");
    if regs.tf_spsr as u64 & PSR_SS != 0 {
        mdscr |= DBG_MDSCR_KDE | DBG_MDSCR_SS;
        regs.tf_spsr &= !(PSR_D as isize);
    } else {
        mdscr &= !(DBG_MDSCR_KDE | DBG_MDSCR_SS);
        regs.tf_spsr |= PSR_D as isize;
    }
    // SAFETY: MDSCR_EL1 only arms or disarms software-step debug events for the kernel,
    // matching the frame about to be restored.
    unsafe { write_specialreg!("mdscr_el1", mdscr) };

    true
}

/// The part of `db_ktrap` the C repeats inside its `MULTIPROCESSOR` loop: this CPU is the one
/// in the debugger, with the exception frame in `ddb_regs`, at `splhigh`, with the console
/// polled. A `nested` trap (`db_trap_nested`) gives the outer level its `ddb_regs` back on
/// the way out; any other writes nothing to it after its session.
fn db_ktrap_inddb(type_: i32, regs: &mut DbRegs, nested: bool) {
    match type_ {
        // breakpoint, watchpoint, single-step, keyboard interrupt
        t if t == EXCP_BRK as i32
            || t == EXCP_WATCHPT_EL1 as i32
            || t == EXCP_SOFTSTP_EL1 as i32
            || t == -1 => {}
        _ => {
            // db_recover != 0: handled at the top of db_ktrap (see the module's deviations).
        }
    }

    // Should switch to kdb`s own stack here.

    // SAFETY: one CPU at a time runs this (the only one, or with MULTIPROCESSOR the one
    // `db_enter_ddb` let in under `ddb_mp_mutex`, or a trap nested in that CPU's own session,
    // which suspends the outer level on this CPU until it returns); the readers and writers
    // of `ddb_regs` (`db_reg_var!`'s variables, `pc_regs`/`set_pc_regs` and the single-step
    // pair, `db_trace`) run below on this CPU, each holding its reference for one access
    // only, so no reference to it is live in a suspended outer level; and this CPU copies
    // the frame back (and, nested, the outer level's frame into `ddb_regs`) before another
    // CPU is let in or the outer level goes on.
    let outer = unsafe {
        let outer = nested.then(|| DDB_REGS.read());
        DDB_REGS.write(*regs);
        outer
    };

    let s = splhigh();
    // A nested trap leaves the outer level in the debugger (see the module's deviations).
    let was_active = DB_ACTIVE.swap(true, Ordering::Relaxed);
    hal::cpu::set_db_active(true);
    cnpollc(true);
    db_trap(type_, 0 /* code */);
    cnpollc(false);
    DB_ACTIVE.store(was_active, Ordering::Relaxed);
    hal::cpu::set_db_active(was_active);
    splx(s);

    // SAFETY: as above; db_trap has returned, no other CPU is in the debugger yet, and no
    // reference to `ddb_regs` is live (each accessor's ended with its access).
    *regs = unsafe {
        let ours = DDB_REGS.read();
        if let Some(outer) = outer {
            DDB_REGS.write(outer);
        }
        ours
    };
}

/// Whether a trap is a stale debugger IPI, dropped by `db_ktrap` (the module's deviations):
/// the IPI's entry (`ipi_entry`, `hal::cpu::trap::take_ipi_entry`) on a CPU whose
/// `ci_ddb_paused` is `paused` = `CI_DDB_RUNNING`, which no CPU in or asked into ddb has, or
/// while `ddb_state` is `state` = `DDB_STATE_EXITING`, which no asked entry sees (U24).
#[cfg(feature = "multiprocessor")]
const fn db_ipi_entry_stale(ipi_entry: bool, paused: i32, state: i32) -> bool {
    ipi_entry && (paused == CI_DDB_RUNNING || state == DDB_STATE_EXITING)
}

/// Whether a trap is nested in the session its own CPU runs (`db_ktrap`, the module's
/// deviations): the session running (`state` = `DDB_STATE_RUNNING`), this CPU its active one
/// (`active_is_me`) and inside it (`paused` = `CI_DDB_INDDB`), as a `call` of a function that
/// enters ddb finds it. A CPU still on its way into a hand-off (`CI_DDB_ENTERDDB`,
/// `CI_DDB_SHOULDSTOP`) is not nested.
#[cfg(feature = "multiprocessor")]
const fn db_trap_nested(state: i32, active_is_me: bool, paused: i32) -> bool {
    state == DDB_STATE_RUNNING && active_is_me && paused == CI_DDB_INDDB
}

/// U27's hand-off rule for a nested level's exit: what `db_switch_cpu` and `db_cmd_loop_done`
/// become, from whether this level asked for a hand-off (`asked`, its own `machine ddbcpu`)
/// and what it found on entry (`pending_switch`, `pending_done`: a request an inner level
/// left for the outer one, set aside meanwhile). A level that asked keeps both set, so the
/// outer level's command loop ends and the outer session hands ddb over; any other gives
/// the outer level back what it had, its `continue` ending its own level only.
#[cfg(feature = "multiprocessor")]
const fn db_nested_exit(asked: bool, pending_switch: bool, pending_done: bool) -> (bool, bool) {
    if asked {
        (true, true)
    } else {
        (pending_switch, pending_done)
    }
}

/// `db_enter`: enters the debugger with `brk #0xf000`, which `do_el1h_sync` hands to
/// `db_ktrap` and then steps over.
pub fn db_enter() {
    // SAFETY: a breakpoint instruction; the exception handler returns past it.
    unsafe { core::arch::asm!("brk #0xf000", options(nomem, nostack, preserves_flags)) };
}

/// `cpu_info[addr]` for a ddb command's CPU argument: a valid, attached CPU other than this one.
#[cfg(feature = "multiprocessor")]
fn db_other_cpu(addr: DbExpr) -> Option<u32> {
    let cpu = u32::try_from(addr).ok().filter(|&c| c < MAXCPUS)?;
    (cpu_info(cpu).is_some() && cpu != cpu_number()).then_some(cpu)
}

/// `db_cpuinfo_cmd`: `machine cpuinfo`, every CPU's ddb state; `*` marks this one.
#[cfg(feature = "multiprocessor")]
pub fn db_cpuinfo_cmd(_addr: DbExpr, _have_addr: bool, _count: DbExpr, _modif: &[u8]) -> DbResult {
    for (i, ci) in cpu_infos() {
        db_printf(format_args!(
            "{}{:4}: ",
            if i == cpu_number() { '*' } else { ' ' },
            cpu_info_unit(ci)
        ));
        match ci.ci_ddb_paused.load(Ordering::Relaxed) {
            CI_DDB_RUNNING => db_printf(format_args!("running\n")),
            CI_DDB_SHOULDSTOP => db_printf(format_args!("stopping\n")),
            CI_DDB_STOPPED => db_printf(format_args!("stopped\n")),
            CI_DDB_ENTERDDB => db_printf(format_args!("entering ddb\n")),
            CI_DDB_INDDB => db_printf(format_args!("ddb\n")),
            paused => db_printf(format_args!("? ({paused})\n")),
        };
    }
    Ok(())
}

/// `db_startproc_cmd`: `machine startcpu [cpu]`, lets one held CPU (or all of them) run.
#[cfg(feature = "multiprocessor")]
pub fn db_startproc_cmd(addr: DbExpr, have_addr: bool, _count: DbExpr, _modif: &[u8]) -> DbResult {
    if have_addr {
        match db_other_cpu(addr) {
            Some(cpu) => db_startcpu(cpu),
            None => {
                db_printf(format_args!("Invalid cpu {}\n", addr as i32));
            }
        }
    } else {
        for (i, _) in cpu_infos() {
            if i != cpu_number() {
                db_startcpu(i);
            }
        }
    }
    Ok(())
}

/// `db_stopproc_cmd`: `machine stopcpu [cpu]`, holds one CPU (or all of them) in ddb.
#[cfg(feature = "multiprocessor")]
pub fn db_stopproc_cmd(addr: DbExpr, have_addr: bool, _count: DbExpr, _modif: &[u8]) -> DbResult {
    if have_addr {
        match db_other_cpu(addr) {
            Some(cpu) => db_stopcpu(cpu),
            None => {
                db_printf(format_args!("Invalid cpu {}\n", addr as i32));
            }
        }
    } else {
        for (i, _) in cpu_infos() {
            if i != cpu_number() {
                db_stopcpu(i);
            }
        }
    }
    Ok(())
}

/// `db_ddbproc_cmd`: `machine ddbcpu cpu`, hands the debugger to another CPU: it is stopped,
/// this command loop ends, and `db_enter_ddb` makes it the active CPU.
#[cfg(feature = "multiprocessor")]
pub fn db_ddbproc_cmd(addr: DbExpr, have_addr: bool, _count: DbExpr, _modif: &[u8]) -> DbResult {
    if have_addr {
        match db_other_cpu(addr) {
            Some(cpu) => {
                db_stopcpu(cpu);
                DB_SWITCH_TO_CPU.store(cpu, Ordering::Relaxed);
                DB_SWITCH_CPU.store(true, Ordering::Relaxed);
                DB_CMD_LOOP_DONE.store(true, Ordering::Relaxed);
            }
            None => {
                db_printf(format_args!("Invalid cpu {}\n", addr as i32));
            }
        }
    } else {
        db_printf(format_args!("CPU not specified\n"));
    }
    Ok(())
}

/// `db_enter_ddb`: decides, under `ddb_mp_mutex`, whether this CPU runs the debugger (`true`)
/// or leaves it (`false`). The first CPU in stops the others with `ARM_IPI_DDB`; the others
/// wait here until ddb is handed to them (`machine ddbcpu`) or everyone resumes.
#[cfg(feature = "multiprocessor")]
pub fn db_enter_ddb() -> bool {
    let me = cpu_number();

    db_mtx_enter(&DDB_MP_MUTEX);

    // If we are first in, grab ddb and stop all other CPUs
    if DDB_STATE.load(Ordering::Relaxed) == DDB_STATE_NOT_RUNNING {
        DDB_ACTIVE_CPU.store(me, Ordering::Relaxed);
        DDB_STATE.store(DDB_STATE_RUNNING, Ordering::Relaxed);
        curcpu()
            .ci_ddb_paused
            .store(CI_DDB_INDDB, Ordering::Relaxed);
        db_mtx_leave(&DDB_MP_MUTEX);
        for (i, ci) in cpu_infos() {
            if i != me && ci.ci_ddb_paused.load(Ordering::Relaxed) != CI_DDB_STOPPED {
                ci.ci_ddb_paused.store(CI_DDB_SHOULDSTOP, Ordering::Relaxed);
                arm_send_ipi(ci, ARM_IPI_DDB);
            }
        }
        return true;
    }

    // Leaving ddb completely.  Start all other CPUs and return 0
    if DDB_ACTIVE_CPU.load(Ordering::Relaxed) == me
        && DDB_STATE.load(Ordering::Relaxed) == DDB_STATE_EXITING
    {
        for (_, ci) in cpu_infos() {
            ci.ci_ddb_paused.store(CI_DDB_RUNNING, Ordering::Relaxed);
        }
        db_mtx_leave(&DDB_MP_MUTEX);
        return false;
    }

    // We're switching to another CPU.  db_ddbproc_cmd() has made sure
    // it is waiting for ddb, we just have to set ddb_active_cpu.
    if DDB_ACTIVE_CPU.load(Ordering::Relaxed) == me && DB_SWITCH_CPU.load(Ordering::Relaxed) {
        curcpu()
            .ci_ddb_paused
            .store(CI_DDB_SHOULDSTOP, Ordering::Relaxed);
        DB_SWITCH_CPU.store(false, Ordering::Relaxed);
        let to = DB_SWITCH_TO_CPU.load(Ordering::Relaxed);
        DDB_ACTIVE_CPU.store(to, Ordering::Relaxed);
        if let Some(ci) = cpu_info(to) {
            ci.ci_ddb_paused.store(CI_DDB_ENTERDDB, Ordering::Relaxed);
        }
    }

    // Wait until we should enter ddb or resume
    let ci = curcpu();
    let waiting = || {
        DDB_ACTIVE_CPU.load(Ordering::Relaxed) != me
            && ci.ci_ddb_paused.load(Ordering::Relaxed) != CI_DDB_RUNNING
    };
    while waiting() {
        if ci.ci_ddb_paused.load(Ordering::Relaxed) == CI_DDB_SHOULDSTOP {
            ci.ci_ddb_paused.store(CI_DDB_STOPPED, Ordering::Relaxed);
        }
        db_mtx_leave(&DDB_MP_MUTEX);

        // Busy wait without locking, we'll confirm with lock later
        while waiting() {
            core::hint::spin_loop(); // CPU_BUSY_CYCLE()
        }

        db_mtx_enter(&DDB_MP_MUTEX);
    }

    // Either enter ddb or exit
    if DDB_ACTIVE_CPU.load(Ordering::Relaxed) == me
        && DDB_STATE.load(Ordering::Relaxed) == DDB_STATE_RUNNING
    {
        ci.ci_ddb_paused.store(CI_DDB_INDDB, Ordering::Relaxed);
        db_mtx_leave(&DDB_MP_MUTEX);
        true
    } else {
        db_mtx_leave(&DDB_MP_MUTEX);
        false
    }
}

/// `db_startcpu`: lets `cpu`, held by ddb, run again.
#[cfg(feature = "multiprocessor")]
pub fn db_startcpu(cpu: u32) {
    if cpu != cpu_number()
        && let Some(ci) = cpu_info(cpu)
    {
        db_mtx_enter(&DDB_MP_MUTEX);
        ci.ci_ddb_paused.store(CI_DDB_RUNNING, Ordering::Relaxed);
        db_mtx_leave(&DDB_MP_MUTEX);
    }
}

/// `db_stopcpu`: asks `cpu` to stop in ddb with `ARM_IPI_DDB`, unless it is stopped already.
#[cfg(feature = "multiprocessor")]
pub fn db_stopcpu(cpu: u32) {
    db_mtx_enter(&DDB_MP_MUTEX);
    match cpu_info(cpu) {
        Some(ci)
            if cpu != cpu_number()
                && ci.ci_ddb_paused.load(Ordering::Relaxed) != CI_DDB_STOPPED =>
        {
            ci.ci_ddb_paused.store(CI_DDB_SHOULDSTOP, Ordering::Relaxed);
            db_mtx_leave(&DDB_MP_MUTEX);
            arm_send_ipi(ci, ARM_IPI_DDB);
        }
        _ => db_mtx_leave(&DDB_MP_MUTEX),
    }
}

/// `db_machine_command_table[]`: the `machine` commands, all of them `MULTIPROCESSOR` ones.
#[cfg(feature = "multiprocessor")]
pub const DB_MACHINE_COMMAND_TABLE: &[DbCommand] = &[
    DbCommand {
        name: "cpuinfo",
        fcn: Some(db_cpuinfo_cmd),
        flag: 0,
        more: None,
    },
    DbCommand {
        name: "startcpu",
        fcn: Some(db_startproc_cmd),
        flag: 0,
        more: None,
    },
    DbCommand {
        name: "stopcpu",
        fcn: Some(db_stopproc_cmd),
        flag: 0,
        more: None,
    },
    DbCommand {
        name: "ddbcpu",
        fcn: Some(db_ddbproc_cmd),
        flag: 0,
        more: None,
    },
];

/// `db_machine_command_table[]` without `MULTIPROCESSOR`: empty.
#[cfg(not(feature = "multiprocessor"))]
pub const DB_MACHINE_COMMAND_TABLE: &[DbCommand] = &[];

/// `db_machine_init`: machine-dependent debugger set-up: every CPU starts out running
/// (`MULTIPROCESSOR`).
pub fn db_machine_init() {
    #[cfg(feature = "multiprocessor")]
    for (_, ci) in cpu_infos() {
        ci.ci_ddb_paused.store(CI_DDB_RUNNING, Ordering::Relaxed);
    }
}

/// ddb's entry from `hal`'s trap code (`hal::cpu::trap::Debugger`, N4.8b): [`db_ktrap`].
pub struct DdbDebugger;

impl hal::cpu::trap::Debugger for DdbDebugger {
    fn ktrap(&self, kind: i32, frame: &mut DbRegs) -> bool {
        db_ktrap(kind, frame)
    }

    /// `db_enter()`: the kernel's GICv2 takes `ARM_IPI_DDB` (N7.2a2).
    fn enter(&self) {
        db_enter();
    }

    /// `if (db_console) db_enter()` of the kernel's pluart(4) on a BREAK (N7.3c).
    fn console_break(&self) {
        if crate::kern::subr_prf::DB_CONSOLE.load(Ordering::Relaxed) != 0 {
            db_enter();
        }
    }

    /// `db_console` of the kernel's `wskbd_debugger` (N7.9b4a).
    fn console_enabled(&self) -> bool {
        crate::kern::subr_prf::DB_CONSOLE.load(Ordering::Relaxed) != 0
    }

    /// `db_resize(cols, rows)` of the kernel's `wsdisplay_cnattach` (N7.9b3).
    fn resize(&self, cols: i32, rows: i32) {
        crate::ddb::db_output::db_resize(cols, rows);
    }
}

/// The debugger `initarm` registers.
pub static DDB_DEBUGGER: DdbDebugger = DdbDebugger;

// U17's and U24's rule as a table over the five states and the three session states, checked
// by every build (this file is built for the machine only, where no host test runs): an IPI
// entry is stale on a running CPU or while the session ends; a `machine ddbcpu` hand-off
// (`CI_DDB_ENTERDDB`) and every other asked state enter while ddb runs or starts, and a trap
// not the IPI's never is.
#[cfg(feature = "multiprocessor")]
const _: () = {
    const NOT: i32 = DDB_STATE_NOT_RUNNING;
    const RUN: i32 = DDB_STATE_RUNNING;
    const EXIT: i32 = DDB_STATE_EXITING;
    assert!(db_ipi_entry_stale(true, CI_DDB_RUNNING, NOT));
    assert!(db_ipi_entry_stale(true, CI_DDB_RUNNING, RUN));
    assert!(db_ipi_entry_stale(true, CI_DDB_RUNNING, EXIT));
    assert!(!db_ipi_entry_stale(true, CI_DDB_SHOULDSTOP, NOT));
    assert!(!db_ipi_entry_stale(true, CI_DDB_SHOULDSTOP, RUN));
    assert!(db_ipi_entry_stale(true, CI_DDB_SHOULDSTOP, EXIT));
    assert!(!db_ipi_entry_stale(true, CI_DDB_STOPPED, NOT));
    assert!(!db_ipi_entry_stale(true, CI_DDB_STOPPED, RUN));
    assert!(db_ipi_entry_stale(true, CI_DDB_STOPPED, EXIT));
    assert!(!db_ipi_entry_stale(true, CI_DDB_ENTERDDB, NOT));
    assert!(!db_ipi_entry_stale(true, CI_DDB_ENTERDDB, RUN));
    assert!(db_ipi_entry_stale(true, CI_DDB_ENTERDDB, EXIT));
    assert!(!db_ipi_entry_stale(true, CI_DDB_INDDB, NOT));
    assert!(!db_ipi_entry_stale(true, CI_DDB_INDDB, RUN));
    assert!(db_ipi_entry_stale(true, CI_DDB_INDDB, EXIT));
    let paused = [
        CI_DDB_RUNNING,
        CI_DDB_SHOULDSTOP,
        CI_DDB_STOPPED,
        CI_DDB_ENTERDDB,
        CI_DDB_INDDB,
    ];
    let mut i = 0;
    while i < paused.len() {
        assert!(!db_ipi_entry_stale(false, paused[i], NOT));
        assert!(!db_ipi_entry_stale(false, paused[i], RUN));
        assert!(!db_ipi_entry_stale(false, paused[i], EXIT));
        i += 1;
    }
    // A nested trap: only the active CPU inside its running session; never while the session
    // starts or ends, never on another CPU, never on a CPU still entering a hand-off.
    assert!(db_trap_nested(RUN, true, CI_DDB_INDDB));
    assert!(!db_trap_nested(NOT, true, CI_DDB_INDDB));
    assert!(!db_trap_nested(EXIT, true, CI_DDB_INDDB));
    assert!(!db_trap_nested(RUN, false, CI_DDB_INDDB));
    assert!(!db_trap_nested(RUN, true, CI_DDB_ENTERDDB));
    assert!(!db_trap_nested(RUN, true, CI_DDB_SHOULDSTOP));
    assert!(!db_trap_nested(RUN, true, CI_DDB_STOPPED));
    assert!(!db_trap_nested(RUN, true, CI_DDB_RUNNING));
    assert!(!db_trap_nested(NOT, false, CI_DDB_RUNNING));
    // U27's hand-off: a level that asked hands over; one that did not gives the outer level
    // back what it found (nothing pending: the outer loop goes on; an inner level's pending
    // request: still the outer level's to honour).
    let asked = db_nested_exit(true, false, false);
    assert!(asked.0 && asked.1);
    let asked_over_pending = db_nested_exit(true, true, true);
    assert!(asked_over_pending.0 && asked_over_pending.1);
    let own_continue = db_nested_exit(false, false, false);
    assert!(!own_continue.0 && !own_continue.1);
    let keeps_pending = db_nested_exit(false, true, true);
    assert!(keeps_pending.0 && keeps_pending.1);
};
/* </CODE> */

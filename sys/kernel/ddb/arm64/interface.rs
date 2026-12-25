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
//! Interface to the debugger: `arch/arm64/arm64/db_interface.c`.
//!
//! Upstream: sys/arch/arm64/arm64/db_interface.c @ 3ce1f3f79392
//! LZ: sys/arch/arm64/arm64/db_interface.rs@e8249449d905
//!
//! [`db_ktrap`] is the debugger's entry from an exception: it stops the other CPUs
//! ([`DbCpus::enter_ddb`]), copies the trap's registers into the debugger's state, runs
//! `db_trap` with the console polled, and hands the registers back. The `machine` commands
//! show, hold and release the CPUs, and hand the debugger to another one.
//! `db_validate_address`, `db_read_bytes`/`db_write_bytes`, `db_write_text` and
//! `db_branch_taken` (single-stepping over branches) are not ported.
//!
//! ## Deviations
//! - A fault while a command loop runs (`db_recover`) cannot `longjmp` back into
//!   `db_command_loop`: `db_ktrap` prints `Faulted in DDB` and returns at once (before the
//!   loop over `db_enter_ddb`, where the C checks inside it), and `do_el1h_sync` panics.
//!   `db_active` is a session of `hal`'s token (`DbCallToken::session`), not a counter.
//! - `db_ktrap` stays at `splhigh` for its whole `db_enter_ddb` loop,
//!   where the C drops back to the trapped level between iterations. A CPU that handed the
//!   debugger to another one (`machine ddbcpu`) waits in `db_enter_ddb` with interrupts on;
//!   at a low level it would run the console's interrupt and eat the active CPU's input.
//! - `db_regs[]`'s `x30` is `tf_lr`: the C's `tf_x[30]` is one past the end of `tf_x`.
//! - `db_switch_cpu` is an `AtomicBool`, `ddb_active_cpu`/`db_switch_to_cpu` `AtomicUsize`s (the
//!   C's `volatile` ints and longs).
//! - A trap raised by the debugger IPI (`ARM_IPI_DDB`'s `db_enter()`,
//!   marked by [`db_ipi_enter`]) is dropped when it finds its CPU running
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
//!   `db_enter_ddb`, `db_startcpu`), so a session cannot
//!   end between the check and the state it reads; `CI_DDB_SHOULDSTOP` is written outside
//!   it (the first CPU in, after `db_mtx_leave`, db_interface.c:432-436), but only ever marks
//!   a CPU asked, before the IPI that asks it is sent, which can only make an entry enter.
//!   U24 (the user, 2026-11-28) closes the C's window for IPI entries,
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
//!   a trap nested in the session of its own CPU (a `call` of a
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
//! - `db_machine_init` is gone: every CPU's state starts as running ([`DbCpus::new`]).
//! - What the CPUs share to take turns is one value, [`DbCpus`], with `ci_ddb_paused` a word
//!   for each CPU in it, not a member of `struct cpu_info`; so two host threads can take turns
//!   over one of their own (the tests).
//! - `ddb_regs` is a member of the debugger's state: a nested trap keeps the outer level's
//!   registers by value and puts them back.
//! - The IPI's mark ([`db_ipi_enter`]) was `hal`'s: both its ends are the debugger's.
//! - `MDSCR_EL1` is armed or disarmed by `hal`, on the way out of the trap, from the `spsr`
//!   of the frame it is about to restore (`hal::cpu::trap`).
//! - `db_ktrap` is the one method of `hal`'s `Debugger` ([`KernDebugger`]).

use core::marker::PhantomData;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicUsize, Ordering};

use hal::cpu::ident::armreg::{EXCP_BRK, EXCP_SOFTSTP_EL1, EXCP_WATCHPT_EL1};
use hal::cpu::intr::splhigh;
use hal::cpu::trap::{Debugger, Trapframe, breakpoint};
use hal::cpu::{by_number, cpu_number, ncpus};
use hal::sync::mutex::DbMutex;
use hal::sync::percpu::PerCpu;

use super::machdep::{
    DDB_STATE_EXITING, DDB_STATE_NOT_RUNNING, DDB_STATE_RUNNING, DbExpr, DbRegs, Reg,
};
use crate::ddb::command::{DbResult, DbRow, db_call_token};
use crate::ddb::output::db_printf;
use crate::ddb::trap::db_trap;
use crate::ddb::var::{Ddb, ddb};
use crate::ddb::variables::{DbVar, DbVariable};
use crate::dev::arm64::cpu::arm_send_ipi;
use crate::dev::arm64::intr::ARM_IPI_DDB;
use crate::dev::cons::cnpollc;
use crate::proc::ProcGlue;

/// `CI_DDB_RUNNING`: the CPU runs the kernel.
const CI_DDB_RUNNING: u32 = 0;
/// `CI_DDB_SHOULDSTOP`: it was asked to stop.
const CI_DDB_SHOULDSTOP: u32 = 1;
/// `CI_DDB_STOPPED`: it stopped.
const CI_DDB_STOPPED: u32 = 2;
/// `CI_DDB_ENTERDDB`: the debugger was handed to it.
const CI_DDB_ENTERDDB: u32 = 3;
/// `CI_DDB_INDDB`: it runs the debugger.
const CI_DDB_INDDB: u32 = 4;

/// What the CPUs share to take turns in the debugger (`MULTIPROCESSOR`).
struct DbCpus {
    /// `ddb_mp_mutex`: serialises the CPUs entering and leaving the debugger.
    mutex: DbMutex,
    /// `ddb_state` (volatile): `DDB_STATE_*`, written under the mutex but where said.
    state: AtomicI32,
    /// `ddb_active_cpu` (volatile): the CPU that runs the debugger while `DDB_STATE_RUNNING`.
    active_cpu: AtomicUsize,
    /// `db_switch_cpu`: `machine ddbcpu` asked to hand the debugger to `switch_to_cpu`.
    switch_cpu: AtomicBool,
    /// `db_switch_to_cpu`: the CPU `machine ddbcpu` hands the debugger to.
    switch_to_cpu: AtomicUsize,
    /// `ci_ddb_paused` (volatile): each CPU's `CI_DDB_*`.
    paused: PerCpu<AtomicU32>,
}

impl DbCpus {
    /// Every CPU runs (`db_machine_init`).
    const fn new() -> Self {
        Self {
            mutex: DbMutex::new(),
            state: AtomicI32::new(DDB_STATE_NOT_RUNNING),
            active_cpu: AtomicUsize::new(0),
            switch_cpu: AtomicBool::new(false),
            switch_to_cpu: AtomicUsize::new(0),
            paused: PerCpu::new(),
        }
    }

    /// CPU `cpu`'s `ci_ddb_paused`.
    fn paused(&self, cpu: usize) -> u32 {
        self.paused
            .cpu(cpu)
            .map_or(CI_DDB_RUNNING, |p| p.load(Ordering::Relaxed))
    }

    /// CPU `cpu`'s `ci_ddb_paused = state`.
    fn pause(&self, cpu: usize, state: u32) {
        if let Some(p) = self.paused.cpu(cpu) {
            p.store(state, Ordering::Relaxed);
        }
    }

    /// What a trap finds, under the mutex: whether it is a stale debugger IPI (`ipi_entry`: the
    /// trap is an IPI's), and whether it is nested in this CPU's own session. A trap that is
    /// neither opens the next session once the last one ends.
    fn trapped(&self, ipi_entry: bool) -> (bool, bool) {
        let me = cpu_number();
        self.mutex.enter();
        // Acquire: pairs with the `DDB_STATE_EXITING` store of `left`, made outside the mutex,
        // so what the leaving CPU did before it is seen by a session this trap opens.
        let state = self.state.load(Ordering::Acquire);
        let paused = self.paused(me);
        // A debugger IPI that finds this CPU no longer asked to stop is stale: dropped (see
        // the module's deviations).
        let stale = db_ipi_entry_stale(ipi_entry, paused, state);
        // A trap on the CPU that runs the session (a `call` of a function that enters ddb)
        // is nested in it: the session stays as it is (see the module's deviations).
        let active_is_me = self.active_cpu.load(Ordering::Relaxed) == me;
        let nested = !stale && db_trap_nested(state, active_is_me, paused);
        if !stale && !nested && state == DDB_STATE_EXITING {
            self.state.store(DDB_STATE_NOT_RUNNING, Ordering::Relaxed);
        }
        self.mutex.leave();
        (stale, nested)
    }

    /// This CPU's turn in the debugger is over: unless it hands the debugger to another CPU, the
    /// session ends.
    fn left(&self) {
        if !self.switch_cpu.load(Ordering::Relaxed) {
            // Release: a CPU that opens the next session under the mutex (`trapped`'s Acquire
            // load) sees everything this one did in its session.
            self.state.store(DDB_STATE_EXITING, Ordering::Release);
        }
    }

    /// `db_enter_ddb`: decides, under `ddb_mp_mutex`, whether this CPU runs the debugger (`true`)
    /// or leaves it (`false`). The first CPU in stops the others with `ARM_IPI_DDB`; the others
    /// wait here until ddb is handed to them (`machine ddbcpu`) or everyone resumes.
    fn enter_ddb(&self) -> bool {
        let me = cpu_number();

        self.mutex.enter();

        // If we are first in, grab ddb and stop all other CPUs
        if self.state.load(Ordering::Relaxed) == DDB_STATE_NOT_RUNNING {
            self.active_cpu.store(me, Ordering::Relaxed);
            self.state.store(DDB_STATE_RUNNING, Ordering::Relaxed);
            self.pause(me, CI_DDB_INDDB);
            self.mutex.leave();
            for cpu in cpus() {
                if cpu != me && self.paused(cpu) != CI_DDB_STOPPED {
                    self.pause(cpu, CI_DDB_SHOULDSTOP);
                    arm_send_ipi(cpu, ARM_IPI_DDB);
                }
            }
            return true;
        }

        let active_is_me = || self.active_cpu.load(Ordering::Relaxed) == me;

        // Leaving ddb completely.  Start all other CPUs and return 0
        if active_is_me() && self.state.load(Ordering::Relaxed) == DDB_STATE_EXITING {
            for paused in self.paused.iter() {
                paused.store(CI_DDB_RUNNING, Ordering::Relaxed);
            }
            self.mutex.leave();
            return false;
        }

        // We're switching to another CPU.  db_ddbproc_cmd() has made sure
        // it is waiting for ddb, we just have to set ddb_active_cpu.
        if active_is_me() && self.switch_cpu.load(Ordering::Relaxed) {
            self.pause(me, CI_DDB_SHOULDSTOP);
            self.switch_cpu.store(false, Ordering::Relaxed);
            let to = self.switch_to_cpu.load(Ordering::Relaxed);
            self.active_cpu.store(to, Ordering::Relaxed);
            self.pause(to, CI_DDB_ENTERDDB);
        }

        // Wait until we should enter ddb or resume
        let waiting = || !active_is_me() && self.paused(me) != CI_DDB_RUNNING;
        while waiting() {
            if self.paused(me) == CI_DDB_SHOULDSTOP {
                self.pause(me, CI_DDB_STOPPED);
            }
            self.mutex.leave();

            // Busy wait without locking, we'll confirm with lock later
            while waiting() {
                core::hint::spin_loop(); // CPU_BUSY_CYCLE()
            }

            self.mutex.enter();
        }

        // Either enter ddb or exit
        let enter = active_is_me() && self.state.load(Ordering::Relaxed) == DDB_STATE_RUNNING;
        if enter {
            self.pause(me, CI_DDB_INDDB);
        }
        self.mutex.leave();
        enter
    }

    /// `db_startcpu`: lets `cpu`, held by ddb, run again.
    fn startcpu(&self, cpu: usize) {
        if cpu != cpu_number() {
            self.mutex.enter();
            self.pause(cpu, CI_DDB_RUNNING);
            self.mutex.leave();
        }
    }

    /// `db_stopcpu`: asks `cpu` to stop in ddb with `ARM_IPI_DDB`, unless it is stopped already.
    fn stopcpu(&self, cpu: usize) {
        self.mutex.enter();
        let ask = cpu != cpu_number() && self.paused(cpu) != CI_DDB_STOPPED;
        if ask {
            self.pause(cpu, CI_DDB_SHOULDSTOP);
        }
        self.mutex.leave();
        if ask {
            arm_send_ipi(cpu, ARM_IPI_DDB);
        }
    }

    /// `machine ddbcpu`'s request: `cpu` gets the debugger once this command loop ends.
    fn switch_to(&self, cpu: usize) {
        self.switch_to_cpu.store(cpu, Ordering::Relaxed);
        self.switch_cpu.store(true, Ordering::Relaxed);
    }
}

/// The kernel debugger, as `hal`'s trap code enters it, over the process glue `G`.
pub struct KernDebugger<G>(PhantomData<fn() -> G>);

impl<G> KernDebugger<G> {
    /// The debugger `hal::cpu::trap::install_debugger` registers.
    pub const NEW: Self = Self(PhantomData);
}

/// A machine register as a debugger variable: the registers the debugger was entered with.
impl DbVariable for Reg {
    fn get(&self, ddb: &Ddb) -> DbExpr {
        ddb.with(|s| *s.regs.reg(*self))
    }

    fn set(&self, ddb: &Ddb, value: DbExpr) {
        ddb.with(|s| *s.regs.reg(*self) = value);
    }
}

/// A row of [`DB_REGS`].
const fn reg(name: &'static str, reg: &'static Reg) -> DbVar {
    DbVar { name, var: reg }
}

/// `db_regs[]`: the registers of `ddb_regs` as debugger variables.
pub static DB_REGS: [DbVar; 35] = [
    reg("x0", &Reg::X(0)),
    reg("x1", &Reg::X(1)),
    reg("x2", &Reg::X(2)),
    reg("x3", &Reg::X(3)),
    reg("x4", &Reg::X(4)),
    reg("x5", &Reg::X(5)),
    reg("x6", &Reg::X(6)),
    reg("x7", &Reg::X(7)),
    reg("x8", &Reg::X(8)),
    reg("x9", &Reg::X(9)),
    reg("x10", &Reg::X(10)),
    reg("x11", &Reg::X(11)),
    reg("x12", &Reg::X(12)),
    reg("x13", &Reg::X(13)),
    reg("x14", &Reg::X(14)),
    reg("x15", &Reg::X(15)),
    reg("x16", &Reg::X(16)),
    reg("x17", &Reg::X(17)),
    reg("x18", &Reg::X(18)),
    reg("x19", &Reg::X(19)),
    reg("x20", &Reg::X(20)),
    reg("x21", &Reg::X(21)),
    reg("x22", &Reg::X(22)),
    reg("x23", &Reg::X(23)),
    reg("x24", &Reg::X(24)),
    reg("x25", &Reg::X(25)),
    reg("x26", &Reg::X(26)),
    reg("x27", &Reg::X(27)),
    reg("x28", &Reg::X(28)),
    reg("x29", &Reg::X(29)),
    reg("x30", &Reg::Lr),
    reg("sp", &Reg::Sp),
    reg("spsr", &Reg::Spsr),
    reg("elr", &Reg::Elr),
    reg("lr", &Reg::Lr),
];

/// The kernel's CPUs in its debugger.
static DB_CPUS: DbCpus = DbCpus::new();

/// Per CPU, 1 while the debugger IPI's entry ([`db_ipi_enter`]) runs on it: its trap is the
/// IPI's, which [`take_ipi_entry`] reads (and clears). Its invariant: no other trap on that
/// CPU comes between the store and `db_ktrap`'s take. `do_el1h_sync` turns the interrupts on
/// before the debugger, so it holds only because nothing outranks an active IPI: no interrupt
/// nests there whose own trap could take the mark. Once `db_write_bytes` is ported, a
/// breakpoint set on [`db_ipi_enter`] or [`db_enter`] would be that other trap and take the
/// mark (it would then be seen as the IPI's).
static IPI_ENTRY: PerCpu<AtomicU32> = PerCpu::new();

/// `db_machine_command_table[]`: the `machine` commands, all of them `MULTIPROCESSOR` ones.
pub const DB_MACHINE_COMMAND_TABLE: &[DbRow] = &[
    DbRow::new("cpuinfo", 0, &db_cpuinfo_cmd),
    DbRow::new("startcpu", 0, &db_startproc_cmd),
    DbRow::new("stopcpu", 0, &db_stopproc_cmd),
    DbRow::new("ddbcpu", 0, &db_ddbproc_cmd),
];

impl<G: ProcGlue> Debugger for KernDebugger<G> {
    fn ktrap(&self, kind: i32, frame: &mut Trapframe) -> bool {
        db_ktrap::<G>(ddb(), kind, frame)
    }
}

/// The attached CPUs, this one among them: the C's `for (i = 0; i < MAXCPUS; i++) if
/// (cpu_info[i] != NULL)`.
fn cpus() -> impl Iterator<Item = usize> {
    let me = cpu_number();
    (0..ncpus()).filter(move |&n| n == me || by_number(n).is_some())
}

/// `db_ktrap`: the debugger's entry from an exception of class `kind`: whether the kernel goes
/// on with the registers of `frame`, which the debugger may have changed; `false` for a fault of
/// the debugger's own, which it leaves to the trap.
pub fn db_ktrap<G: ProcGlue>(ddb: &Ddb, kind: i32, frame: &mut Trapframe) -> bool {
    let kind_is = |k: u32| kind == k as i32;
    // breakpoint, watchpoint, single-step, keyboard interrupt
    let fault = !(kind_is(EXCP_BRK)
        || kind_is(EXCP_WATCHPT_EL1)
        || kind_is(EXCP_SOFTSTP_EL1)
        || kind == -1);
    if fault && ddb.recover.load(Ordering::Relaxed) {
        // db_error("Faulted in DDB; continuing...\n") longjmps back into the command loop in
        // C; without a longjmp the fault cannot be unwound (see the module's deviations).
        db_printf(ddb, format_args!("Faulted in DDB\n"));
        return false;
    }

    let cpus = &DB_CPUS;
    let (stale, nested) = cpus.trapped(take_ipi_entry());
    // Held across the loop, not only around db_trap (see the module's deviations).
    let _s = splhigh();
    if nested {
        // A `machine ddbcpu` belongs to the level that asks for it: a request an inner
        // level left pending is set aside while this level runs (see the module's
        // deviations).
        let pending_switch = cpus.switch_cpu.swap(false, Ordering::Relaxed);
        let pending_done = ddb.cmd_loop_done.load(Ordering::Relaxed);
        db_ktrap_inddb::<G>(ddb, kind, frame, true);
        let (switch, done) = db_nested_exit(
            cpus.switch_cpu.load(Ordering::Relaxed),
            pending_switch,
            pending_done,
        );
        cpus.switch_cpu.store(switch, Ordering::Relaxed);
        ddb.cmd_loop_done.store(done, Ordering::Relaxed);
    } else {
        while !stale && cpus.enter_ddb() {
            db_ktrap_inddb::<G>(ddb, kind, frame, false);
            cpus.left();
        }
    }
    true
}

/// The part of `db_ktrap` the C repeats inside its `MULTIPROCESSOR` loop: this CPU is the one
/// in the debugger, with the exception frame in `ddb_regs`, at `splhigh`, with the console
/// polled. A `nested` trap (`db_trap_nested`) gives the outer level its `ddb_regs` back on
/// the way out; any other writes nothing to it after its session.
fn db_ktrap_inddb<G: ProcGlue>(ddb: &Ddb, kind: i32, frame: &mut Trapframe, nested: bool) {
    // Should switch to kdb`s own stack here.

    let entered = DbRegs::load(frame);
    let outer = ddb.with(|s| core::mem::replace(&mut s.regs, entered));

    let s = splhigh();
    // A nested trap leaves the outer level in the debugger (see the module's deviations).
    let session = db_call_token().session();
    cnpollc(true);
    db_trap::<G>(ddb, kind);
    cnpollc(false);
    drop(session);
    drop(s);

    let ours = ddb.with(|s| {
        let ours = s.regs;
        if nested {
            s.regs = outer;
        }
        ours
    });
    ours.store(frame);
}

/// Whether a trap is a stale debugger IPI, dropped by `db_ktrap` (the module's deviations):
/// the IPI's entry (`ipi_entry`, [`take_ipi_entry`]) on a CPU whose
/// `ci_ddb_paused` is `paused` = `CI_DDB_RUNNING`, which no CPU in or asked into ddb has, or
/// while `ddb_state` is `state` = `DDB_STATE_EXITING`, which no asked entry sees (U24).
const fn db_ipi_entry_stale(ipi_entry: bool, paused: u32, state: i32) -> bool {
    ipi_entry && (paused == CI_DDB_RUNNING || state == DDB_STATE_EXITING)
}

/// Whether a trap is nested in the session its own CPU runs (`db_ktrap`, the module's
/// deviations): the session running (`state` = `DDB_STATE_RUNNING`), this CPU its active one
/// (`active_is_me`) and inside it (`paused` = `CI_DDB_INDDB`), as a `call` of a function that
/// enters ddb finds it. A CPU still on its way into a hand-off (`CI_DDB_ENTERDDB`,
/// `CI_DDB_SHOULDSTOP`) is not nested.
const fn db_trap_nested(state: i32, active_is_me: bool, paused: u32) -> bool {
    state == DDB_STATE_RUNNING && active_is_me && paused == CI_DDB_INDDB
}

/// U27's hand-off rule for a nested level's exit: what `db_switch_cpu` and `db_cmd_loop_done`
/// become, from whether this level asked for a hand-off (`asked`, its own `machine ddbcpu`)
/// and what it found on entry (`pending_switch`, `pending_done`: a request an inner level
/// left for the outer one, set aside meanwhile). A level that asked keeps both set, so the
/// outer level's command loop ends and the outer session hands ddb over; any other gives
/// the outer level back what it had, its `continue` ending its own level only.
const fn db_nested_exit(asked: bool, pending_switch: bool, pending_done: bool) -> (bool, bool) {
    if asked {
        (true, true)
    } else {
        (pending_switch, pending_done)
    }
}

/// `db_enter`: enters the debugger with a breakpoint, which the trap code hands to `db_ktrap`
/// and then steps over.
pub fn db_enter() {
    breakpoint();
}

/// `db_enter()` of the debugger IPI (`ARM_IPI_DDB`, the interrupt controllers' handlers): the
/// trap it raises is marked as the IPI's (the module's deviations).
pub fn db_ipi_enter() {
    IPI_ENTRY.get().store(1, Ordering::Relaxed);
    db_enter();
    IPI_ENTRY.get().store(0, Ordering::Relaxed);
}

/// Whether the trap being entered is the debugger IPI's ([`db_ipi_enter`]), the mark taken, so
/// it answers once.
fn take_ipi_entry() -> bool {
    IPI_ENTRY.get().swap(0, Ordering::Relaxed) != 0
}

/// `cpu_info[addr]` for a ddb command's CPU argument: a valid, attached CPU other than this one.
fn db_other_cpu(addr: DbExpr) -> Option<usize> {
    let cpu = usize::try_from(addr).ok()?;
    (cpu != cpu_number() && by_number(cpu).is_some()).then_some(cpu)
}

/// `db_cpuinfo_cmd`: `machine cpuinfo`, every CPU's ddb state; `*` marks this one.
fn db_cpuinfo_cmd(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    for cpu in cpus() {
        let mark = if cpu == cpu_number() { '*' } else { ' ' };
        db_printf(ddb, format_args!("{mark}{cpu:4}: "));
        match DB_CPUS.paused(cpu) {
            CI_DDB_RUNNING => db_printf(ddb, format_args!("running\n")),
            CI_DDB_SHOULDSTOP => db_printf(ddb, format_args!("stopping\n")),
            CI_DDB_STOPPED => db_printf(ddb, format_args!("stopped\n")),
            CI_DDB_ENTERDDB => db_printf(ddb, format_args!("entering ddb\n")),
            CI_DDB_INDDB => db_printf(ddb, format_args!("ddb\n")),
            paused => db_printf(ddb, format_args!("? ({paused})\n")),
        };
    }
    Ok(())
}

/// `to` each of the CPUs a command names: the one at `addr`, or every other one.
fn db_each_cpu(ddb: &Ddb, addr: DbExpr, have_addr: bool, to: impl Fn(usize)) -> DbResult {
    if have_addr {
        match db_other_cpu(addr) {
            Some(cpu) => to(cpu),
            None => {
                db_printf(ddb, format_args!("Invalid cpu {}\n", addr as i32));
            }
        }
    } else {
        cpus().filter(|&cpu| cpu != cpu_number()).for_each(to);
    }
    Ok(())
}

/// `db_startproc_cmd`: `machine startcpu [cpu]`, lets one held CPU (or all of them) run.
fn db_startproc_cmd(ddb: &Ddb, addr: DbExpr, have: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_each_cpu(ddb, addr, have, |cpu| DB_CPUS.startcpu(cpu))
}

/// `db_stopproc_cmd`: `machine stopcpu [cpu]`, holds one CPU (or all of them) in ddb.
fn db_stopproc_cmd(ddb: &Ddb, addr: DbExpr, have: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_each_cpu(ddb, addr, have, |cpu| DB_CPUS.stopcpu(cpu))
}

/// `db_ddbproc_cmd`: `machine ddbcpu cpu`, hands the debugger to another CPU: it is stopped,
/// this command loop ends, and `db_enter_ddb` makes it the active CPU.
fn db_ddbproc_cmd(ddb: &Ddb, addr: DbExpr, have: bool, _: DbExpr, _: &[u8]) -> DbResult {
    if !have {
        db_printf(ddb, format_args!("CPU not specified\n"));
        return Ok(());
    }
    db_each_cpu(ddb, addr, have, |cpu| {
        DB_CPUS.stopcpu(cpu);
        DB_CPUS.switch_to(cpu);
        ddb.end_command_loop();
    })
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::sync::mpsc::channel;
    use std::thread;

    use super::*;

    const NOT: i32 = DDB_STATE_NOT_RUNNING;
    const RUN: i32 = DDB_STATE_RUNNING;
    const EXIT: i32 = DDB_STATE_EXITING;

    /// U17's and U24's rule: an IPI entry is stale on a running CPU or while the session ends;
    /// a `machine ddbcpu` hand-off and every other asked state enter while ddb runs or starts,
    /// and a trap not the IPI's never is.
    #[test]
    fn a_stale_ipi_is_told_from_a_wanted_one() {
        for paused in [
            CI_DDB_RUNNING,
            CI_DDB_SHOULDSTOP,
            CI_DDB_STOPPED,
            CI_DDB_ENTERDDB,
            CI_DDB_INDDB,
        ] {
            for state in [NOT, RUN, EXIT] {
                assert_eq!(
                    db_ipi_entry_stale(true, paused, state),
                    paused == CI_DDB_RUNNING || state == EXIT,
                    "{paused} {state}"
                );
                assert!(!db_ipi_entry_stale(false, paused, state));
            }
        }
    }

    /// A nested trap: only the active CPU inside its running session; never while the session
    /// starts or ends, never on another CPU, never on a CPU still entering a hand-off.
    #[test]
    fn a_nested_trap_is_the_active_cpu_s_own() {
        assert!(db_trap_nested(RUN, true, CI_DDB_INDDB));
        assert!(!db_trap_nested(NOT, true, CI_DDB_INDDB));
        assert!(!db_trap_nested(EXIT, true, CI_DDB_INDDB));
        assert!(!db_trap_nested(RUN, false, CI_DDB_INDDB));
        for paused in [
            CI_DDB_ENTERDDB,
            CI_DDB_SHOULDSTOP,
            CI_DDB_STOPPED,
            CI_DDB_RUNNING,
        ] {
            assert!(!db_trap_nested(RUN, true, paused));
        }
        assert!(!db_trap_nested(NOT, false, CI_DDB_RUNNING));
    }

    /// U27's hand-off: a level that asked hands over; one that did not gives the outer level
    /// back what it found (nothing pending: the outer loop goes on; an inner level's pending
    /// request: still the outer level's to honour).
    #[test]
    fn a_nested_level_answers_for_its_own_request() {
        assert_eq!(db_nested_exit(true, false, false), (true, true));
        assert_eq!(db_nested_exit(true, true, true), (true, true));
        assert_eq!(db_nested_exit(false, false, false), (false, false));
        assert_eq!(db_nested_exit(false, true, true), (true, true));
    }

    /// The IPI's mark is seen by its trap, once, and by no other trap; the mark does not outlive
    /// the entry.
    #[test]
    fn the_ipi_s_entry_is_seen_once() {
        assert!(!take_ipi_entry());
        IPI_ENTRY.get().store(1, Ordering::Relaxed);
        assert!(take_ipi_entry());
        assert!(!take_ipi_entry());
        db_ipi_enter();
        assert!(!take_ipi_entry());
    }

    /// Two CPUs take turns: the second waits while the first runs the debugger, gets it when it
    /// is handed over, and both go on when the second leaves.
    #[test]
    fn a_session_is_handed_over_and_ends_for_both() {
        let cpus = &DbCpus::new();
        let (number, second) = channel();
        let (go, wait) = channel();
        thread::scope(|s| {
            let other = s.spawn(move || {
                let me = cpu_number();
                number.send(me).unwrap();
                wait.recv().unwrap();
                // The IPI's trap: asked to stop, so not stale.
                assert_eq!(cpus.trapped(true), (false, false));
                assert!(cpus.enter_ddb(), "the debugger is handed to it");
                assert_eq!(cpus.active_cpu.load(Ordering::Relaxed), me);
                assert_eq!(cpus.paused(me), CI_DDB_INDDB);
                // Its own trap now is nested; the session stays.
                assert_eq!(cpus.trapped(false), (false, true));
                assert_eq!(cpus.state.load(Ordering::Relaxed), RUN);
                cpus.left();
                assert!(!cpus.enter_ddb(), "it leaves");
            });
            let second = second.recv().unwrap();
            let me = cpu_number();
            assert_ne!(second, me);
            // An IPI nobody sent for: dropped.
            assert_eq!(cpus.trapped(true), (true, false));

            // First in: the debugger is this CPU's.
            assert_eq!(cpus.trapped(false), (false, false));
            cpus.active_cpu.store(me, Ordering::Relaxed);
            cpus.state.store(RUN, Ordering::Relaxed);
            cpus.pause(me, CI_DDB_INDDB);
            cpus.pause(second, CI_DDB_SHOULDSTOP);
            go.send(()).unwrap();
            while cpus.paused(second) != CI_DDB_STOPPED {
                thread::yield_now();
            }

            cpus.switch_to(second);
            cpus.left();
            assert_eq!(
                cpus.state.load(Ordering::Relaxed),
                RUN,
                "a hand-off is no exit"
            );
            assert!(!cpus.enter_ddb(), "it waits until the second leaves");
            other.join().unwrap();
            assert_eq!(cpus.paused(me), CI_DDB_RUNNING);
            assert_eq!(cpus.paused(second), CI_DDB_RUNNING);

            // The session is over: an IPI's entry is stale, a breakpoint opens the next one.
            cpus.pause(me, CI_DDB_SHOULDSTOP);
            assert_eq!(cpus.trapped(true), (true, false));
            assert_eq!(cpus.state.load(Ordering::Relaxed), EXIT);
            assert_eq!(cpus.trapped(false), (false, false));
            assert_eq!(cpus.state.load(Ordering::Relaxed), NOT);
            cpus.pause(me, CI_DDB_STOPPED);
            cpus.startcpu(me);
            assert_eq!(cpus.paused(me), CI_DDB_STOPPED, "never itself");
            cpus.startcpu(second);
            assert_eq!(cpus.paused(second), CI_DDB_RUNNING);
        });
    }

    /// Each register variable is its own word of the registers, `x30` and `lr` the same one.
    #[test]
    fn the_registers_are_variables() {
        let ddb = &Ddb::new();
        for (i, v) in DB_REGS.iter().enumerate() {
            v.var.set(ddb, i as DbExpr + 100);
        }
        for (i, v) in DB_REGS.iter().enumerate() {
            let want = if v.name == "x30" { 34 } else { i as DbExpr };
            assert_eq!(v.var.get(ddb), want + 100, "{}", v.name);
        }
        assert_eq!(ddb.with(|s| s.regs.pc()), 133);
    }

    /// The CPU a command names is another one, attached.
    #[test]
    fn a_command_s_cpu_is_another_one() {
        assert_eq!(db_other_cpu(cpu_number() as DbExpr), None);
        assert_eq!(db_other_cpu(-1), None);
        assert_eq!(db_other_cpu(DbExpr::MAX), None);
        assert!(cpus().any(|n| n == cpu_number()));
    }
}
/* </TESTS> */

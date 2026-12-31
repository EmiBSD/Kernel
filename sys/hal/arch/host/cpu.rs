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
//! The host's running CPU for `hal::cpu`: every host thread is a CPU of its own (its core
//! leaked at its first use, with a number that no other live thread has), unless a core was
//! installed on it ([`set_current`], what a host thread running as another CPU does), so two
//! test threads contend for a lock and update per-CPU copies as two CPUs do.

// The host double alone links std outside the tests (rust-kernel.md: the host doubles).
extern crate std;

use core::cell::Cell;
use std::boxed::Box;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, PoisonError};

use crate::cpu::trap::{FaultCause, Faulted, Trapframe};
use crate::cpu::{CpuCore, MAXCPUS, by_number};

/// The threads' own numbers are below this: those from here on are for the CPUs that tests
/// attach under a number of their choice.
const OWN_MAX: usize = MAXCPUS - 16;

/// Where the search for the next thread's number starts, and the numbers of the live threads.
static NUMBERS: Mutex<(usize, [bool; OWN_MAX])> = Mutex::new((0, [false; OWN_MAX]));

/// The number of a thread's own core, the thread's alone until it ends: the state of a CPU
/// (its witnesses of the kernel lock, its read sections) is found by it.
struct Number(usize);

impl Number {
    /// The next number that no live thread and no attached CPU has, in turn; with all of them
    /// taken, one that a thread shares.
    fn draw() -> Self {
        let mut numbers = NUMBERS.lock().unwrap_or_else(PoisonError::into_inner);
        let (next, used) = &mut *numbers;
        let from = *next;
        let mut turn = (0..OWN_MAX).map(|i| (from + i) % OWN_MAX);
        let n = turn
            .find(|&n| !used[n] && by_number(n).is_none())
            .unwrap_or(from);
        used[n] = true;
        *next = (n + 1) % OWN_MAX;
        Self(n)
    }
}

impl Drop for Number {
    fn drop(&mut self) {
        NUMBERS.lock().unwrap_or_else(PoisonError::into_inner).1[self.0] = false;
    }
}

/// The threads' own cores (leaked, each a CPU's for good): installed as far as
/// [`is_installed`] answers.
static OWNED: Mutex<BTreeSet<usize>> = Mutex::new(BTreeSet::new());

std::thread_local! {
    /// The number of [`OWN`], given back when the thread ends.
    static NUMBER: Number = Number::draw();
    /// The thread's own core, numbered at its first use.
    static OWN: &'static CpuCore = {
        let c: &'static CpuCore = Box::leak(Box::new(CpuCore::new()));
        c.set_number(NUMBER.with(|n| n.0));
        OWNED.lock().unwrap_or_else(PoisonError::into_inner).insert(core::ptr::from_ref(c).addr());
        c
    };
    /// The core the thread runs as: one installed on it, else its own, kept here at its
    /// first read so a read is one access to a `const` thread-local.
    static CURRENT: Cell<Option<&'static CpuCore>> = const { Cell::new(None) };
}

/// The running thread's core: the one installed on it, else its own.
#[inline]
pub(crate) fn current() -> Option<&'static CpuCore> {
    CURRENT.with(|cur| {
        if let Some(c) = cur.get() {
            Some(c)
        } else {
            let own = OWN.with(|c| *c);
            cur.set(Some(own));
            Some(own)
        }
    })
}

/// The installed cores and the host thread each is installed on (the address of that
/// thread's [`CLAIM`]): one runner per core, as one CPU runs one context at a time.
static CLAIMS: Mutex<BTreeMap<usize, usize>> = Mutex::new(BTreeMap::new());

/// The calling thread's claim on its installed core (the core's address, 0 for none), given
/// up when the thread ends (its destructor) or hands the core on ([`release_current`]).
struct Claim(Cell<usize>);

impl Drop for Claim {
    fn drop(&mut self) {
        let core = self.0.get();
        if core != 0 {
            let me = core::ptr::from_ref(self).addr();
            let mut claims = CLAIMS.lock().unwrap_or_else(PoisonError::into_inner);
            if claims.get(&core) == Some(&me) {
                claims.remove(&core);
            }
        }
    }
}

std::thread_local! {
    /// The calling thread's [`Claim`].
    static CLAIM: Claim = const { Claim(Cell::new(0)) };
}

/// Installs `c` on the calling thread. Panics when another live host thread runs `c` (a core
/// is one CPU: two runners would share its owner word and its per-CPU state); the thread's
/// previous claim, if any, is given up.
pub(crate) fn set_current(c: &'static CpuCore) {
    let core = core::ptr::from_ref(c).addr();
    CLAIM.with(|claim| {
        let me = core::ptr::from_ref(claim).addr();
        let mut claims = CLAIMS.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(&owner) = claims.get(&core)
            && owner != me
        {
            drop(claims);
            crate::assert::hal_panic(format_args!(
                "hal::cpu::set_current: the core runs on another host thread"
            ));
        }
        let old = claim.0.replace(core);
        if old != 0 && old != core && claims.get(&old) == Some(&me) {
            claims.remove(&old);
        }
        claims.insert(core, me);
    });
    CURRENT.with(|cur| cur.set(Some(c)));
}

/// Whether `c` is installed on a live host thread ([`set_current`]'s claim) or is a thread's
/// own core.
pub(crate) fn is_installed(c: &CpuCore) -> bool {
    let core = core::ptr::from_ref(c).addr();
    CLAIMS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .contains_key(&core)
        || OWNED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&core)
}

/// The calling thread gives its installed core up (the switch double hands it to the next
/// thread's host thread): the thread runs as no CPU until a core is installed again.
pub(crate) fn release_current() {
    CLAIM.with(|claim| {
        let me = core::ptr::from_ref(claim).addr();
        let core = claim.0.replace(0);
        if core != 0 {
            let mut claims = CLAIMS.lock().unwrap_or_else(PoisonError::into_inner);
            if claims.get(&core) == Some(&me) {
                claims.remove(&core);
            }
        }
    });
    CURRENT.with(|cur| cur.set(None));
}

std::thread_local! {
    /// The calling thread's interrupt mask (`PSTATE.I` of the CPU it stands for): a host
    /// thread takes no interrupts, but the mask is kept so a test can see who masks and
    /// unmasks ([`intr_masked`]). Clear when the thread starts.
    static MASKED: Cell<bool> = const { Cell::new(false) };
}

/// `intr_disable()` of the host double: the thread's mask set; the state it had (1 masked,
/// 0 not), what [`intr_restore`] takes back.
#[inline]
pub(crate) fn intr_disable() -> u64 {
    u64::from(MASKED.with(|m| m.replace(true)))
}

/// `intr_restore(s)` of the host double: the mask a [`intr_disable`] of this thread saved.
#[inline]
pub(crate) fn intr_restore(s: u64) {
    MASKED.with(|m| m.set(s != 0));
}

/// What an AST is handled under: the state that the exit gate found first (`do_ast`'s `x19`).
#[inline]
pub(crate) fn intr_for_ast(found: u64) {
    intr_restore(found);
}

/// `intr_enable()` of the host double: the thread's mask cleared.
#[inline]
pub(crate) fn intr_enable() {
    MASKED.with(|m| m.set(false));
}

/// Whether the calling thread's interrupts are masked (the tests of the interrupt paths,
/// through `hal::cpu::intr_masked`).
pub(crate) fn intr_masked() -> bool {
    MASKED.with(Cell::get)
}

/// `ncpusfound` as the per-CPU readers walk it: every slot, as any thread may be a CPU.
#[inline]
pub(crate) fn ncpus(_attached: usize) -> usize {
    MAXCPUS
}

std::thread_local! {
    /// The hardware id the calling thread's CPU answers ([`hwid`]), 0 until a test sets it.
    static HWID: Cell<u64> = const { Cell::new(0) };
    /// The breakpoints the calling thread took ([`breakpoints`]).
    static BREAKPOINTS: Cell<usize> = const { Cell::new(0) };
}

/// `brk #0xf000` of the host double: counted, no debugger answers.
pub(crate) fn breakpoint() {
    BREAKPOINTS.with(|n| n.set(n.get() + 1));
}

/// How many times the calling thread entered the debugger.
pub fn breakpoints() -> usize {
    BREAKPOINTS.with(Cell::get)
}

/// The frame address of the host double: 0, where a trace ends.
pub(crate) fn frame_address() -> usize {
    0
}

/// `single_step` of the host double: no register arms a step there.
pub(crate) fn single_step(_frame: &mut Trapframe) {}

/// ddb's recoverable call on the host double: a host thread cannot call a kernel address, so the
/// call faults at once at `fn_va`, as an instruction fetch.
pub(crate) fn call_recoverable(fn_va: usize, _args: &[u64; 10]) -> Result<u64, Faulted> {
    Err(faulted(fn_va, true))
}

/// ddb's checked read on the host double: a host thread cannot read a kernel address, so the read
/// faults at once at `addr`, as a data access.
pub(crate) fn peek_recoverable(addr: usize) -> Result<u64, Faulted> {
    Err(faulted(addr, false))
}

/// The fault of an access to `addr`, an instruction fetch when `exe`, at itself.
fn faulted(addr: usize, exe: bool) -> Faulted {
    Faulted {
        cause: if addr >> 63 == 0 {
            FaultCause::UserAddress { exe }
        } else {
            FaultCause::Abort
        },
        esr: 0,
        far: addr as u64,
        elr: if exe { addr as u64 } else { 0 },
    }
}

/// `cpu_wfi()` of the host double: a spin-loop hint (no CPU sleeps on the host).
pub(crate) fn cpu_wfi() {
    core::hint::spin_loop();
}

/// Nothing on the host, where no thread's translations are the tests' to drop.
pub(crate) fn forget_tlb() {}

/// `hal::cpu::barrier` of the host double: a fence.
pub(crate) fn barrier() {
    super::start::dsb_sy(false);
}

/// `MPIDR_EL1` of the host double: the value the calling thread's test set ([`set_hwid`]).
#[inline]
pub(crate) fn hwid() -> u64 {
    HWID.with(Cell::get)
}

/// The hardware id the calling thread reads from now on (the tests of a bus that tells the
/// boot CPU's node from the others).
pub(crate) fn set_hwid(id: u64) {
    HWID.with(|h| h.set(id));
}
/* </CODE> */

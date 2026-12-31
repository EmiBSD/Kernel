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
//! What amd64's processors tell one another: the check of every boot with more than one, that each
//! takes an interrupt and answers a shootdown, and `selftest=tlb`, that a shootdown does what it is for.
//!
//! In `selftest=tlb` a thread on every processor but the main thread's reads two addresses over and
//! over, so that its TLB has them: a page of the kernel and the last of a range of a program's, in an
//! address space that they all borrow. The main thread moves the first to another page and takes the
//! second away. Once it has done so each reader must find the new page and none: a processor that did
//! not hear of it reads on where nobody may read. The range is of one page, of four and of forty, which
//! are a shootdown of a page, of a range and of all there is.
//!
//! `selftest=storm` is the same without an end of its own: whoever types at the console sends the
//! processors an NMI and tells ddb its number, eight times (`set $tabstops = 1`, then 2 and so on). A
//! number that a round finds is a session of ddb that began and ended among the rounds; that round then
//! has every processor work once more and is said, for the next NMI to come. It ends after the last, or
//! fails when none comes. In which step of a round the NMI came is chance, and is not looked at.
//!
//! In `selftest=silent` a processor hangs with its interrupts masked when init has ended, holding nothing
//! ([`silence_one`]): the way down is what is checked, by the machine's end and by a page that moves
//! while it goes down ([`without_an_answer`]). It begins at the panic of a crash dump, or without one in
//! ddb, for its `boot`.
//!
//! LZ's `x86_ipi_selftest` (`amd64/ipi.rs`) asked its pmap for a shootdown of a page of the kernel's
//! text and looked at the counts; here a page is moved, which returns only when every processor has
//! answered.
//!
//! ## Deviations
//! - None: OpenBSD has no such file.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use hal::arch::current::vmparam::{VM_MAXUSER_ADDRESS, VM_MIN_ADDRESS};
use hal::cpu::intr::IPL_NONE;
use hal::cpu::ipi::{X86_IPI_NOP, x86_send_ipi};
use hal::cpu::qemu::TlbWindow;
use hal::mem::kmbuf::KmBuf;
use hal::sync::klock;
use hal::sync::mutex::Mutexed;
use hal::sync::slot::ReadMostly;
use hal::user::UserPtr;
use hal::vm::pmap::PMAP_WIRED;
use sysdefs::base::errno::Errno;
use sysdefs::base::param::PAGE_SIZE;
use sysdefs::base::types::Vaddr;
use sysdefs::vm::mman::PROT_READ;

use super::mem::with_page;
use super::running_cpus;
use super::sched::tlb_start;
use crate::base::prf::printf;
use crate::ddb::var::ddb;
use crate::dev::machine::ipi::ipis;
use crate::kern::Kern;
use crate::proc::Thread;
use crate::proc::thread::{kthread_create, kthread_exit};
use crate::sched::sched_peg_curproc;
use crate::time::clock::delay;
use crate::time::tc::nsecuptime;
use crate::vm::km::{page_memory, tlb_window, tlb_window_again};
use crate::vm::map::{VmspaceRef, uvmspace_alloc, uvmspace_free};
use crate::vm::page::{Owner, VmPage, uvm_pagealloc, uvm_pagefree, vm_page_to_phys};
use crate::vm::pmap::{pmap_activate, pmap_deactivate};
use crate::vm::types::UVM_PGA_ZERO;

/// How often both addresses are moved.
const ROUNDS: u32 = 24;
/// The sessions of ddb that `selftest=storm` waits for.
const SESSIONS: u32 = 8;
/// The longest that it waits for one, two minutes: whoever types is a program of a host that may be busy
/// with other machines, and types slowly.
const PATIENCE: u64 = 120_000_000_000;
/// How many pages of the program's are taken away at once, round by round.
const WIDTHS: [usize; 3] = [1, 4, 40];
/// The longest that anybody waits for the others, half a minute. An answer takes microseconds; but a
/// processor of the emulator is a thread of the host, which a busy one may leave aside for seconds, and all
/// of them have to have had their turn.
const LIMIT: u64 = 30_000_000_000;
/// The most threads: one for each processor but one.
const MAX_THREADS: usize = hal::cpu::MAXCPUS;

/// The first word of the kernel's page before it is moved.
const OLD: u32 = 0x1111_1111;
/// And after.
const NEW: u32 = 0x2222_2222;
/// The first word of each of the program's two pages.
const TAGS: [u32; 2] = [0x3333_3333, 0x4444_4444];

/// The steps of a round.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    /// Both addresses are mapped: the readers read them until the next.
    Mapped,
    /// The kernel's has moved, the program's is gone.
    Moved,
    /// The readers have let the window go.
    Over,
}

impl Step {
    /// The number of this step of `round`, from 1.
    const fn number(self, round: u32) -> u32 {
        round * 3 + self as u32 + 1
    }
}

/// The step that the main thread has reached.
static STAGE: AtomicU32 = AtomicU32::new(0);
/// How many rounds there are; the main thread changes it before the last step of a round.
static LAST: AtomicU32 = AtomicU32::new(ROUNDS);
/// How many readers have done what the step asks.
static ARRIVED: AtomicUsize = AtomicUsize::new(0);
/// How many threads are done with the address space.
static DONE: AtomicUsize = AtomicUsize::new(0);
/// The processor of each reader.
static CPUS: [AtomicUsize; MAX_THREADS] = [const { AtomicUsize::new(0) }; MAX_THREADS];
/// The kernel's address.
static WINDOW: ReadMostly<Option<TlbWindow>> = ReadMostly::new(None);
/// The address space that the readers borrow.
static SPACE: Mutexed<Option<VmspaceRef>> = Mutexed::new(IPL_NONE, None);
/// The first thing that was wrong: the processor, the round and what.
static WRONG: Mutexed<Option<(usize, u32, &'static str)>> = Mutexed::new(IPL_NONE, None);

/// The check of the boot, on the main thread, once every processor runs: an `X86_IPI_NOP` to each of
/// the others, and a page of the kernel moved, which each must acknowledge. It prints its line; nothing
/// with one processor.
///
/// The kernel's lock is let go meanwhile: a processor may be on its way to its first thread, which
/// waits for it.
pub fn x86_ipi_selftest() {
    if hal::cpu::ipi::others().next().is_none() {
        return;
    }
    let hold = klock::release_all();
    let said = answers();
    klock::acquire_count(hold);
    match said {
        Ok(cpus) => printf(format_args!(
            "x86_ipi_selftest: X86_IPI_NOP taken by {cpus} cpus, tlb shootdowns acknowledged\n"
        )),
        Err((n, what)) => {
            printf(format_args!("x86_ipi_selftest: FAILED: cpu{n}: {what}\n"));
        }
    }
}

/// How many processors took the interrupt; the first that did not, or what else was wrong.
fn answers() -> Result<usize, (usize, &'static str)> {
    let mut cpus = 0;
    for core in hal::cpu::ipi::others() {
        let before = ipis();
        x86_send_ipi(core, X86_IPI_NOP);
        let mut patience = 100_000;
        while hal::cpu::ipi::waiting(core) || ipis() == before {
            if patience == 0 {
                return Err((core.number(), "it did not take X86_IPI_NOP"));
            }
            patience -= 1;
            delay(10);
        }
        cpus += 1;
    }
    let me = hal::cpu::cpu_number();
    let window = window().ok_or((me, "no memory"))?;
    let before = window.read();
    window.remap();
    if (before, window.read()) != (OLD, NEW) {
        return Err((me, "its own page did not move"));
    }
    Ok(cpus)
}

/// A page of the kernel's full of `val`, for good.
fn page_of(val: u32) -> Option<&'static [AtomicU32]> {
    let b = KmBuf::alloc_wired(page_memory(), PAGE_SIZE, true)?;
    Some(b.leak_slice(|_| AtomicU32::new(val)))
}

/// An address of the kernel mapped to a page of [`OLD`], to be moved to one of [`NEW`].
fn window() -> Option<TlbWindow> {
    tlb_window(page_of(OLD)?, page_of(NEW)?)
}

/// The program's address.
const fn user_address() -> usize {
    VM_MIN_ADDRESS + 0x1000_0000
}

/// The width of the range in `round`.
const fn width(round: u32) -> usize {
    WIDTHS[round as usize % WIDTHS.len()]
}

/// `what` was wrong on this processor in `round`; only the first is kept.
fn wrong(round: u32, what: &'static str) {
    WRONG
        .lock()
        .get_or_insert((hal::cpu::cpu_number(), round, what));
}

/// Whether something was wrong, on any processor: the rest give up.
fn over() -> bool {
    WRONG.lock().is_some()
}

/// What ddb was told last by whoever types in `selftest=storm`.
fn told_last() -> i64 {
    ddb().out.tab_stop_width.load(Ordering::Relaxed).into()
}

/// Waits until `there` or until something is wrong, `round` having been going on for too long too. The
/// clock goes on while ddb has the processors: after a session of it the wait begins again.
fn wait_until(round: u32, what: &'static str, mut there: impl FnMut() -> bool) -> bool {
    let (mut start, mut session) = (nsecuptime(), told_last());
    let mut turns = 0u32;
    while !there() {
        turns = turns.wrapping_add(1);
        if turns.is_multiple_of(1024) {
            if over() {
                return false;
            }
            if session != told_last() {
                (start, session) = (nsecuptime(), told_last());
            }
            if nsecuptime().wrapping_sub(start) > LIMIT {
                wrong(round, what);
                return false;
            }
        }
        core::hint::spin_loop();
    }
    true
}

/// `selftest=tlb`, on the main thread; it prints its line. Whether every processor forgot what it had to.
pub fn tlb_check() -> bool {
    let Some(readers) = told("tlb", false) else {
        return false;
    };
    printf(format_args!(
        "selftest: tlb ok: {readers} cpus told {ROUNDS} times of a page of the kernel moved and of {}, {} and {} of a program taken away\n",
        WIDTHS[0], WIDTHS[1], WIDTHS[2]
    ));
    true
}

/// `selftest=storm`, on the main thread; it prints its lines. Whether every session of ddb came and every
/// processor forgot what it had to in every round, those among which they fell and one after the last.
pub fn storm_check() -> bool {
    LAST.store(u32::MAX, Ordering::Relaxed);
    let Some(readers) = told("storm", true) else {
        return false;
    };
    printf(format_args!(
        "selftest: storm ok: {SESSIONS} sessions of ddb in {} rounds, {readers} cpus told in each\n",
        LAST.load(Ordering::Relaxed)
    ));
    true
}

/// The rounds of the check `name`, with the sessions of `selftest=storm` or not: how many processors
/// were told, or `None` when there is nobody to tell or something was wrong, which it says.
fn told(name: &str, storm: bool) -> Option<usize> {
    let here = hal::cpu::cpu_number();
    let mut readers = 0;
    for (slot, n) in CPUS.iter().zip(running_cpus().filter(|&n| n != here)) {
        slot.store(n, Ordering::Relaxed);
        readers += 1;
    }
    if readers == 0 {
        printf(format_args!(
            "selftest: {name} FAILED: one cpu, nobody to tell\n"
        ));
        return None;
    }
    let vm = uvmspace_alloc(VM_MIN_ADDRESS, VM_MAXUSER_ADDRESS, true, true);
    *SPACE.lock() = Some(vm.clone());
    let mut made = 0;
    for me in 0..readers {
        if kthread_create::<Kern>(b"tlb", tlb_start(me)).is_err() {
            wrong(0, "kthread_create");
            break;
        }
        made += 1;
    }

    // A new thread first waits for the kernel's lock.
    let hold = klock::release_all();
    let pages = tagged_pages();
    match pages {
        [Some(a), Some(b)] => move_them(&vm, [a, b], readers, storm),
        _ => wrong(0, "no page"),
    }
    let ended = wait_for_the_end(made);
    klock::acquire_count(hold);
    for pg in pages.into_iter().flatten().filter(|_| ended) {
        uvm_pagefree(pg, Owner::None);
    }
    drop(SPACE.lock().take());
    uvmspace_free(vm);

    if let Some((n, round, what)) = *WRONG.lock() {
        printf(format_args!(
            "selftest: {name} FAILED: cpu{n}, round {round}: {what}\n"
        ));
        return None;
    }
    Some(readers)
}

/// Two pages with their tags; one that there was no memory for, or no way to write, is `None`.
fn tagged_pages() -> [Option<&'static VmPage>; 2] {
    TAGS.map(|tag| {
        let pg = uvm_pagealloc(Owner::None, 0, UVM_PGA_ZERO)?;
        if with_page(pg, |b| b[..4].copy_from_slice(&tag.to_ne_bytes())).is_none() {
            uvm_pagefree(pg, Owner::None);
            return None;
        }
        Some(pg)
    })
}

/// Whether every one of the `made` threads gave the address space back in time. The main thread's wait
/// is longer than theirs.
fn wait_for_the_end(made: usize) -> bool {
    let start = nsecuptime();
    while DONE.load(Ordering::Acquire) != made {
        if nsecuptime().wrapping_sub(start) > 3 * LIMIT {
            wrong(LAST.load(Ordering::Relaxed), "a thread did not end");
            return false;
        }
        core::hint::spin_loop();
    }
    true
}

/// The sessions of ddb that `selftest=storm` has had.
struct Sessions {
    /// How many.
    had: u32,
    /// When the last was found.
    since: u64,
}

impl Sessions {
    /// Whether ddb was told the next number since the last round.
    fn came(&self) -> bool {
        told_last() == i64::from(self.had) + 1
    }

    /// `round` is over but for its last step: whoever types is told of the session that it began with
    /// and the last round is known, or it is too late for the next.
    fn settle(&mut self, came: bool, round: u32, readers: usize) {
        let now = nsecuptime();
        if came {
            self.had += 1;
            self.since = now;
            if self.had == SESSIONS {
                LAST.store(round + 1, Ordering::Relaxed);
            }
        } else if now.wrapping_sub(self.since) > PATIENCE && !self.came() {
            wrong(round, "no session of ddb came");
        }
        if came || round == 0 {
            printf(format_args!(
                "selftest: storm: {} of {SESSIONS} sessions of ddb, {readers} cpus told after it\n",
                self.had
            ));
        }
    }
}

/// The main thread's rounds.
fn move_them(vm: &VmspaceRef, pages: [&'static VmPage; 2], readers: usize, storm: bool) {
    let pm = vm.vm_map.pmap();
    let step = |round: u32, step: Step| {
        ARRIVED.store(0, Ordering::Relaxed);
        STAGE.store(step.number(round), Ordering::Release);
        wait_until(round, "it waited for the others in vain", || {
            ARRIVED.load(Ordering::Acquire) == readers
        })
    };
    let mut sessions = Sessions {
        had: 0,
        since: nsecuptime(),
    };
    let (Some(old), Some(new)) = (page_of(OLD), page_of(NEW)) else {
        return wrong(0, "no memory");
    };
    let mut window = tlb_window(old, new);
    let mut round = 0;
    while round < LAST.load(Ordering::Relaxed) {
        let came = storm && sessions.came();
        let Some(w) = window else {
            return wrong(round, "no window");
        };
        drop(WINDOW.replace(Some(w)));
        let sva = user_address();
        let eva = sva + width(round) * PAGE_SIZE;
        let pa = vm_page_to_phys(pages[round as usize % 2]);
        let mapped = (sva..eva).step_by(PAGE_SIZE).all(|va| {
            pm.enter(Vaddr::new(va), pa, PROT_READ, PROT_READ | PMAP_WIRED)
                .is_ok()
        });
        if !mapped {
            wrong(round, "pmap_enter");
        }
        let mut going = mapped && step(round, Step::Mapped);
        if going {
            // They read on meanwhile.
            delay(200);
            if let Some(w) = WINDOW.read().as_ref() {
                w.remap();
            }
        }
        pm.remove(Vaddr::new(sva), Vaddr::new(eva));
        going = going && step(round, Step::Moved);
        if going && storm {
            sessions.settle(came, round, readers);
        }
        if !going || !step(round, Step::Over) {
            return;
        }
        // Its address shows the old page again for the next round.
        window = WINDOW
            .replace(None)
            .and_then(|w| tlb_window_again(w, old, new));
        round += 1;
    }
}

/// The index of the thread that hangs its processor, after the readers'.
const SILENT_THREAD: usize = MAX_THREADS;
/// Between a wait for an answer and none, in milliseconds.
const SILENCE: u64 = 500;
/// The processor that hangs.
static SILENT_CPU: AtomicUsize = AtomicUsize::new(0);
/// Whether it does.
static SILENT: AtomicBool = AtomicBool::new(false);

/// `selftest=silent`: another processor answers nothing from here on, neither an interrupt nor a
/// shootdown. By the thread whose end is the machine's, which goes on on the boot processor.
pub fn silence_one() {
    let mut cpus = running_cpus();
    let (Some(here), Some(there)) = (cpus.next(), cpus.next()) else {
        printf(format_args!(
            "selftest: silent: one cpu, nobody to silence\n"
        ));
        return;
    };
    sched_peg_curproc::<Kern>(here);
    let Some(w) = window() else {
        printf(format_args!("selftest: silent FAILED: no memory\n"));
        return;
    };
    drop(WINDOW.replace(Some(w)));
    SILENT_CPU.store(there, Ordering::Relaxed);
    if let Err(e) = kthread_create::<Kern>(b"silent", tlb_start(SILENT_THREAD)) {
        printf(format_args!(
            "selftest: silent FAILED: kthread_create: {e:?}\n"
        ));
        return;
    }
    let hold = klock::release_all();
    while !SILENT.load(Ordering::Acquire) {
        core::hint::spin_loop();
    }
    klock::acquire_count(hold);
    printf(format_args!("selftest: cpu{there} is silent\n"));
}

/// On the way down, after `going_down()`, with a processor that is silent: a page of the kernel's moves,
/// twice, though one that should say so does not. Nothing in any other boot.
pub fn without_an_answer() {
    if !SILENT.load(Ordering::Relaxed) {
        return;
    }
    let window = WINDOW.read();
    let Some(w) = window.as_ref() else {
        return;
    };
    let ms = || {
        let start = nsecuptime();
        w.remap();
        nsecuptime().wrapping_sub(start) / 1_000_000
    };
    let (first, second) = (ms(), ms());
    // 2^31 cycles, a second or two, for the answer that does not come, and then for none.
    if w.read() == NEW && first >= SILENCE && second < SILENCE {
        printf(format_args!(
            "selftest: a page moved without an answer: {first} ms, then {second} ms\n"
        ));
    } else {
        printf(format_args!(
            "selftest: silent FAILED: {first} ms, then {second} ms, the page reads {:#x}\n",
            w.read()
        ));
    }
}

/// The thread of [`silence_one`].
fn silent_thread() -> ! {
    sched_peg_curproc::<Kern>(SILENT_CPU.load(Ordering::Relaxed));
    klock::kernel_unlock();
    let _masked = hal::cpu::intr_disable();
    SILENT.store(true, Ordering::Release);
    loop {
        core::hint::spin_loop();
    }
}

/// Reader `me`, a thread of its own, or the one that hangs its processor.
pub(super) fn thread(me: usize) -> ! {
    if me == SILENT_THREAD {
        silent_thread()
    }
    sched_peg_curproc::<Kern>(CPUS[me].load(Ordering::Relaxed));
    let vm = SPACE.lock().clone();
    klock::kernel_unlock();
    if let Some(vm) = vm {
        hal::cpu::thread::with_current::<Thread<Kern>, _>(|p| {
            let p = p.get_ref();
            pmap_deactivate(p);
            let own = p.set_vmspace(Some(vm.clone()));
            pmap_activate(p, Some(&vm));
            read_them();
            pmap_deactivate(p);
            drop(p.set_vmspace(own));
            p.with_vmspace(|vm| pmap_activate(p, vm));
        });
    }
    klock::kernel_lock();
    DONE.fetch_add(1, Ordering::Release);
    kthread_exit::<Kern>(0)
}

/// The first word at the program's address `va`, as `copyin` finds it.
fn user_word(va: usize) -> Result<u32, Errno> {
    let mut word = [0u8; 4];
    UserPtr::<u8>::new(va).copyin_slice(&mut word)?;
    Ok(u32::from_ne_bytes(word))
}

/// A reader's rounds.
fn read_them() {
    let reached = |round: u32, step: Step| STAGE.load(Ordering::Acquire) >= step.number(round);
    let late = "the main thread did not go on";
    let mut round = 0;
    // The step that ends a round makes the number seen that was stored before it.
    while round < LAST.load(Ordering::Relaxed) {
        let va = user_address() + (width(round) - 1) * PAGE_SIZE;
        if !wait_until(round, late, || reached(round, Step::Mapped)) {
            return;
        }
        let window = WINDOW.read();
        let Some(w) = window.as_ref() else {
            return wrong(round, "no window");
        };
        if w.read() != OLD || user_word(va) != Ok(TAGS[round as usize % 2]) {
            return wrong(round, "it does not see what is mapped");
        }
        ARRIVED.fetch_add(1, Ordering::Release);
        // Both stay in the TLB until the main thread says that they are out of it.
        if !wait_until(round, late, || {
            let _ = (w.read(), user_word(va));
            reached(round, Step::Moved)
        }) {
            return;
        }
        if w.read() != NEW {
            return wrong(round, "it still reads the kernel's old page");
        }
        if user_word(va) != Err(Errno::EFAULT) {
            return wrong(round, "it still reads the program's page");
        }
        drop(window);
        ARRIVED.fetch_add(1, Ordering::Release);
        if !wait_until(round, late, || reached(round, Step::Over)) {
            return;
        }
        ARRIVED.fetch_add(1, Ordering::Release);
        round += 1;
    }
}
/* </CODE> */

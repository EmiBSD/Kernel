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
 * Copyright (c) 1982, 1986, 1989, 1991, 1993
 *	The Regents of the University of California.  All rights reserved.
 * (c) UNIX System Laboratories, Inc.
 * All or some portions of this file are derived from material licensed
 * to the University of California by American Telephone and Telegraph
 * Co. or Unix System Laboratories, Inc. and are reproduced herein with
 * the permission of UNIX System Laboratories, Inc.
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
 *	@(#)kern_fork.c	8.6 (Berkeley) 4/8/94
 */
/* </LICENSES> */

/* <CODE> */
//! Creating processes and threads: `kern/kern_fork.c`: `fork1` and its parts
//! (`thread_new`, `process_new`, `process_initialize`, `fork_thread_start`), `thread_fork`,
//! the pid and tid allocators (`allocpid`, `alloctid`, `ispidtaken`, `freepid`), the limits
//! (`fork_check_maxthread`, `nprocesses`, `nthreads`, `forkstat`), the system calls
//! `fork(2)`, `vfork(2)`, `__tfork(2)`, and the start of every new thread (the C's
//! `proc_trampoline` calling `func(arg)`).
//!
//! Upstream: sys/kern/kern_fork.c @ 3ce1f3f79392
//! LZ: sys/kern/kern_fork.rs@3c62ede68802
//!
//! What is still `bsd`'s is reached through the process glue ([`ProcGlue`]): the machine's
//! pmap (N10), the session's
//! terminal vnode (`session_has_tty_vnode`, N4.7b), `init`'s start (N9.1), `log(9)`. The
//! limits `maxprocess` and `maxthread` are [`MAXPROCESS`] and [`MAXTHREAD`] (N9.6).
//!
//! ## Deviations
//! - `ptrace(2)` is not ported (`sys_process.c`): no process asks for fork reports
//!   (`ps_ptmask`), so `fork(2)` never starts a child with [`Start::ForkReturn`]; a traced
//!   child's reparenting and report (`ps_opptr`, `ps_ptstat`) are reported once.
//! - `prof_fork` and `startprofclock` (`subr_prof.c`) are reported once.
//! - The pid is chosen before the process is made (`process_alloc(allocpid())`): the C's
//!   is not in the pid hash until `fork1` inserts it either.
//! - A new process gets the vnodes of its parent's unveils in the hold of the kernel lock that
//!   puts it on `allprocess`; the C gives them to it before the sleeps of the copy, and an
//!   unmount in between does not find it (docs/OPENBSD_BUGS.md 649).
//! - A new process gets the promises of its parent with the flags that say there are any, in
//!   one hold of the parent's `ps_mtx` and once its memory is made (`process_show`). The C
//!   copies the promises first, the flags after two sleeps and the memory after more, all
//!   without that lock: a sibling's first `pledge(2)` in between leaves a child with the flag
//!   and no promise, which its first call that needs one kills, or a child that is not pledged
//!   and has what the pledged process wrote (1018). It is one hold of that lock more than the
//!   C's on `fork(2)`. Whether its parent's unveils are locked is read there too, for the same
//!   reason (1021).
//! - A new process and its thread get the credentials their parent's process has once the
//!   memory is made, with `PS_SUGID` and `PS_SUGIDEXEC`, in that same hold; the C gives them
//!   those the forking thread cached when its system call started, and a sibling's
//!   `setuid(2)` meanwhile leaves a child with the privilege its memory was written without
//!   (1022). The process counted for the old real uid is then counted for the new one, with no
//!   look at `RLIMIT_NPROC`, as `setuid(2)` does with its own.
//! - A new process gets the root and current directories of its parent, and `PS_CHROOT` with
//!   them, in the hold of the kernel lock that puts it on `allprocess`; the C's `fdcopy` takes
//!   the directories, before the memory and more sleeps, and the flag comes earlier still. A
//!   sibling's `chroot(2)` meanwhile leaves a child outside the new root with what was written
//!   inside it (1023), and a `mount(2)`, which moves every process of that list off a directory
//!   it covers, leaves one below the mount (1026). So is whether it has its session's
//!   terminal (`PS_CONTROLT`), which the C reads before the memory: a child kept the terminal
//!   that a sibling's `TIOCNOTTY` or `setsid(2)` had given up meanwhile (1047).
//! - A new process gets the limits, the routing table, the nice value and `kbind(2)`'s address
//!   and cookie that its parent has once the memory is made: the limits and `kbind(2)`'s two
//!   words in the hold of `ps_mtx` that reads the promises. The C copies them first, and the
//!   two words without that lock (1024). The timer of a CPU limit follows the limits the
//!   process ends with. A `RLIMIT_STACK` raised between the memory and the limits is that of a
//!   stack still protected for the old one, where the C has it for a limit that is lowered.
//! - A new process gets its descriptors, and the umask with them, once its memory is made; the
//!   C copies them before it, and a descriptor that a sibling closes meanwhile stays open in a
//!   child whose memory was written after the `close(2)` (1025).
//!
//! ## Redesign
//! - The thread's start (`void (*func)(void *)` and `void *arg`, which `cpu_fork` writes in
//!   the switch frame and `proc_trampoline` calls) is a [`Start`], two machine words for
//!   `hal::cpu::thread::thread_setup`: fixed tags for the kernel's starts (`child_return`,
//!   `fork_return`, an idle thread, a ticket of `kernel::proc::thread`, `init`, the reaper,
//!   accounting) and, for a function of `bsd`'s, a tag naming its slot in a 64-slot table
//!   filed at first use (LZ's `STARTS`, moved here) with the argument's exposed address. No
//!   code address crosses into `hal`, nothing is allocated on `fork(2)`'s path, and the C's
//!   `arg ? arg : p` (a NULL argument is the new thread) is the argument word 0 replaced by the
//!   thread's address. [`thread_start`] is registered with `hal` once (the `ThreadStart`
//!   bridge of `bsd`'s fork is gone).
//! - The new thread's box stays `fork1`'s while it is made (linked on its process's thread
//!   list, `allproc` and the tid hash through its pin) and goes to its process's slot
//!   (`set_main_locked`) or tree (`insert_box_locked`) in the same `ps_mtx` section that puts
//!   it on a run queue: the process owns it before anything can run it, and no raw pointer
//!   names it (LZ's `thread_join` made the box's address a `&'static Proc`).
//! - `process_new` is two functions: `process_copy`, all that is copied from the parent, its
//!   memory last, and `process_show`, what must be read after that, up to `allprocess`.
//! - The process's machine secret (arm64's pointer authentication keys, in the pmap) is copied
//!   here with the memory, where both pmaps are at hand; the C's `cpu_fork` copies it at every
//!   fork, onto itself for a thread, which shares its pmap.
//! - `oldpids[128]` is a ring of atomics with an atomic index (the C's racy ring under no lock,
//!   kept racy: a heuristic that delays a pid's reuse); the two `lasttfm` rate limiters are
//!   `Mutexed<Timespec>`s (cold).
//! - `fork1` returns the child's pid, first thread's tid and process ([`ForkChild`]) for the
//!   C's `retval` and `rnewprocp`.
//! - `forkstat.sizkthread` is not accumulated, as the C's (LZ added the kernel threads'
//!   address-space size; the user's decision 13 of N4.6, `vmstat -f` changes for kernel
//!   threads only).
//! - `RLIMIT_NPROC` is enforced for users other than root (`EAGAIN`, as kern_fork.c:386-393;
//!   LZ reported it unported; the user's decision 12 of N4.6).
//! - Decision 56, E1 (the way out): [`thread_start`] returns the exit gate's token
//!   (`hal::cpu::usertrap::UserExit`): after every start that returns it runs the AST loop
//!   (`kernel::trap::user_exit`, the C's `do_ast` after `proc_trampoline`'s `func(arg)`), and
//!   `hal`'s trampoline goes straight to the restore. A forked child's `child_return` is the
//!   kernel's own (`KERNEL_UNLOCK`, then `mi_child_return`), where it went through `bsd`'s
//!   glue and `hal` (`ProcGlue::child_return`, gone); its return registers are the ABI's
//!   `hal::syscall::ChildReturn`, handed over once by [`init`] and given by `cpu_fork` to
//!   `hal::cpu::thread::thread_setup` (a `UserStart` with the user stack and TCB) for a
//!   child started `ChildReturn` or `ForkReturn`, which writes them while it builds the
//!   frame (U5).

use crate::time::clock::TimespecExt;
use core::ffi::c_void;
use core::pin::Pin;
use core::ptr;
use core::sync::atomic::{AtomicI32, AtomicU32, Ordering, fence};

use hal::cpu::intr::IPL_NONE;
use hal::cpu::thread::{SchedHold, UArea};
use hal::cpu::usertrap::UserExit;
use hal::mem::pool::PoolBox;
use hal::sync::klock;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use hal::syscall::ChildReturn;
use hal::user::UserPtr;
use hal::vm::uvmexp::UVMEXP;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::{Pid, Uid};
use sysdefs::vm::vmmeter::Forkstat;

use crate::assert::{kassert, kpanic};
use crate::file::descrip::{fdcopy, fdcopy_dirs, fdshare};
use crate::fs::unveil::{unveil_copy_names, unveil_copy_vnodes};
use crate::proc::cred::CredRef;
use crate::proc::pledge::pledge_fork;
use crate::proc::resource::{PlimitRef, RLIMIT_NPROC, lim_fork};
use crate::proc::{
    FORK_FORK, FORK_IDLE, FORK_NOZOMBIE, FORK_PPWAIT, FORK_PTRACE, FORK_SHAREFILES, FORK_SHAREVM,
    FORK_SYSTEM, FORK_VFORK, MAXPROCESS, MAXTHREAD, P_CPUPEG, P_SUSPSIG, P_SUSPSINGLE, P_SYSTEM,
    P_THREAD, PID_MAX, PS_CHROOT, PS_CONTROLT, PS_EMBRYO, PS_EXECPLEDGE,
    PS_FLAGS_INHERITED_ON_FORK, PS_ISPWAIT, PS_NOZOMBIE, PS_PLEDGE, PS_PPWAIT, PS_PROFIL,
    PS_STOPPING, PS_SUGID, PS_SUGIDEXEC, PS_SYSTEM, PS_TRACED, PinTable, ProcGlue, Process,
    ProcessRef, SIDL, THREAD_PID_OFFSET, TID_MASK, Thread,
};
use crate::time::clock::{self, Timespec};
use crate::vm::map::Vmspace;
use crate::vm::pmap::pmap_activate;

/// `SIGSEGV`.
const SIGSEGV: i32 = 11;
/// `SIGTRAP`.
const SIGTRAP: i32 = 5;
/// `PWAIT` (`<sys/param.h>`).
const PWAIT: i32 = 32;
/// `LOG_ERR` (`<sys/syslog.h>`).
pub const LOG_ERR: i32 = 3;

/// `nprocesses`: process 0.
pub static NPROCESSES: AtomicI32 = AtomicI32::new(1);
/// \[a\] `nthreads`: proc 0.
pub static NTHREADS: AtomicI32 = AtomicI32::new(1);
/// `forkstat`: the fork statistics (`kern.forkstat`, `vmstat -f`).
pub static FORKSTAT: Forkstat = Forkstat::new();

/// `fork_tfmrate`: print the 'table full' message once per 10 seconds.
const FORK_TFMRATE: Timespec = Timespec::new(10, 0);
/// `fork_check_maxthread`'s `lasttfm`.
static LASTTFM_THREAD: Mutexed<Timespec> = Mutexed::new(IPL_NONE, Timespec::ZERO);
/// `fork1`'s `lasttfm`.
static LASTTFM_PROCESS: Mutexed<Timespec> = Mutexed::new(IPL_NONE, Timespec::ZERO);

/// `oldpids`: the recently freed pids, not reused for a while.
static OLDPIDS: [AtomicI32; 128] = [const { AtomicI32::new(0) }; 128];
/// `freepid`'s `idx`.
static OLDPIDS_IDX: AtomicU32 = AtomicU32::new(0);
/// `allocpid`'s `first`: the first pid allocated is always 1.
static FIRSTPID: AtomicI32 = AtomicI32::new(1);

/// How many distinct `bsd` thread functions a [`Start::Legacy`] can name.
const NLEGACY: usize = 64;
/// The `bsd` thread functions started so far, by slot (filled at first use, never emptied).
static LEGACY: [OnceStatic<fn(*mut c_void)>; NLEGACY] = [const { OnceStatic::new() }; NLEGACY];

/// The start words' tags (`thread_setup`'s `start`).
const TAG_CHILD_RETURN: usize = 1;
/// [`Start::ForkReturn`].
const TAG_FORK_RETURN: usize = 2;
/// [`Start::Idle`].
const TAG_IDLE: usize = 3;
/// [`Start::Kernel`].
const TAG_KERNEL: usize = 4;
/// [`Start::Init`].
const TAG_INIT: usize = 5;
/// [`Start::Reaper`].
const TAG_REAPER: usize = 6;
/// [`Start::Acct`].
const TAG_ACCT: usize = 7;
/// [`Start::Smr`].
const TAG_SMR: usize = 8;
/// [`Start::NfsKqPoll`].
const TAG_NFSKQPOLL: usize = 9;
/// [`Start::NfsIod`].
const TAG_NFSIOD: usize = 10;
/// [`Start::Selftest`].
#[cfg(feature = "qemu")]
const TAG_SELFTEST: usize = 11;
/// [`Start::Legacy`]: the slot is added.
const TAG_LEGACY: usize = 0x100;

/// What a new thread runs first (`fork1`'s `func(arg)`, the switch frame's two words).
#[derive(Clone, Copy)]
pub enum Start {
    /// `child_return(p)`: a forked child returns to user mode.
    ChildReturn,
    /// `fork_return(p)`: as `ChildReturn`, after stopping for a tracer (`ptrace(2)`).
    ForkReturn,
    /// `sched_idle(ci)`: the idle thread of CPU `n`.
    Idle(usize),
    /// `kernel::proc::thread`'s start filed under a ticket.
    Kernel(usize),
    /// `start_init(p)`: process 1.
    Init,
    /// `reaper()`: the dead threads' reaper.
    Reaper,
    /// `acct_thread()`: accounting's free-space watcher.
    Acct,
    /// `smr_thread()`: the SMR thread (`kernel::base::smr`).
    Smr,
    /// `nfs_kqpoll()`: the NFS client's kqueue poller (`kernel::fs::nfs::nfs_kq`).
    NfsKqPoll,
    /// `nfssvc_iod()`: an NFS client's asynchronous I/O thread (`kernel::fs::nfs::nfs_syscalls`).
    NfsIod,
    /// A thread of the boot's self-tests, by its number (`kernel::selftest::sched`).
    #[cfg(feature = "qemu")]
    Selftest(usize),
    /// A function of `bsd`'s and its argument's exposed address (0: the new thread's own).
    Legacy(fn(*mut c_void), usize),
}

impl Start {
    /// The two words `thread_setup` stores (`start`, `arg`); a `Legacy` function is filed in
    /// its slot first (`panic(9)` past [`NLEGACY`] distinct functions). `me` is the new
    /// thread's address, which a `Legacy` argument of 0 becomes.
    pub fn words(self, me: usize) -> (usize, usize) {
        match self {
            Start::ChildReturn => (TAG_CHILD_RETURN, 0),
            Start::ForkReturn => (TAG_FORK_RETURN, 0),
            Start::Idle(n) => (TAG_IDLE, n),
            Start::Kernel(t) => (TAG_KERNEL, t),
            Start::Init => (TAG_INIT, 0),
            Start::Reaper => (TAG_REAPER, 0),
            Start::Acct => (TAG_ACCT, 0),
            Start::Smr => (TAG_SMR, 0),
            Start::NfsKqPoll => (TAG_NFSKQPOLL, 0),
            Start::NfsIod => (TAG_NFSIOD, 0),
            #[cfg(feature = "qemu")]
            Start::Selftest(n) => (TAG_SELFTEST, n),
            Start::Legacy(f, arg) => {
                let arg = if arg == 0 { me } else { arg };
                (TAG_LEGACY + legacy_slot(f), arg)
            }
        }
    }

    /// The start two words name (`None` for words no [`Start::words`] made).
    pub fn from_words(start: usize, arg: usize) -> Option<Start> {
        Some(match start {
            TAG_CHILD_RETURN => Start::ChildReturn,
            TAG_FORK_RETURN => Start::ForkReturn,
            TAG_IDLE => Start::Idle(arg),
            TAG_KERNEL => Start::Kernel(arg),
            TAG_INIT => Start::Init,
            TAG_REAPER => Start::Reaper,
            TAG_ACCT => Start::Acct,
            TAG_SMR => Start::Smr,
            TAG_NFSKQPOLL => Start::NfsKqPoll,
            TAG_NFSIOD => Start::NfsIod,
            #[cfg(feature = "qemu")]
            TAG_SELFTEST => Start::Selftest(arg),
            s if s >= TAG_LEGACY => {
                let f = *LEGACY.get(s - TAG_LEGACY)?.get()?;
                Start::Legacy(f, arg)
            }
            _ => return None,
        })
    }
}

/// The slot `f` is filed under: the first that holds it, or the first free one. Two pointers
/// to one function may compare unequal (copies in two codegen units): such a function takes
/// two slots, both of which call it, so the table only grows; `bsd` has about two dozen
/// thread functions, under the 64 slots even if each site's pointer were its own.
fn legacy_slot(f: fn(*mut c_void)) -> usize {
    for (i, slot) in LEGACY.iter().enumerate() {
        if slot.get().is_none() {
            // A racing claim of another function takes the slot first: look on.
            let _ = slot.set(f);
        }
        if slot.get().is_some_and(|g| ptr::fn_addr_eq(*g, f)) {
            return i;
        }
    }
    kpanic(format_args!(
        "cpu_fork: more than {NLEGACY} thread functions"
    ))
}

/// What `fork1` made (the C's `*retval` and `*rnewprocp`).
pub struct ForkChild<G: ProcGlue> {
    /// The new process's pid.
    pub pid: Pid,
    /// Its first thread's tid (without `THREAD_PID_OFFSET`).
    pub tid: Pid,
    /// The new process, counted.
    pub process: ProcessRef<G>,
}

/// `struct __tfork`: `__tfork(2)`'s parameters, as userland lays them out.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tfork {
    /// `tf_tcb`: the TCB address.
    pub tf_tcb: usize,
    /// `tf_tid`: where the new thread's id is copied out.
    pub tf_tid: usize,
    /// `tf_stack`: the new thread's stack.
    pub tf_stack: usize,
}

sysdefs::abi_pod!(Tfork {
    tf_tcb: usize,
    tf_tid: usize,
    tf_stack: usize
});

/// `kernel::proc::fork`'s registration: [`thread_start`] is the start of every new thread
/// (`hal::cpu::thread::register_start`), this glue makes the kernel's own threads
/// (`kernel::proc::thread`'s timeout and task threads), and `child` is what `fork` returns in
/// a child (the ABI's constant, `abi::arch::current::CHILD_RETURN`, which the image's boot
/// glue hands over), once, before the first fork (`main`, before `procinit`).
pub fn init<G: ProcGlue>(child: ChildReturn) -> Result<(), hal::bridges::AlreadyRegistered> {
    crate::proc::thread::install_ops::<G>();
    let _ = CHILD_RETURN.set(child);
    hal::cpu::thread::register_start(thread_start::<G>)
}

/// What `fork` returns in a forked child, the ABI's ([`init`]).
static CHILD_RETURN: OnceStatic<ChildReturn> = OnceStatic::new();

/// The child's return [`cpu_fork`] writes into the frame of a child that starts with `start`:
/// the ABI's for a child that returns from `fork` (`child_return`, `fork_return`), none
/// for a thread that starts elsewhere. `panic(9)` before [`init`].
fn child_return_for(start: Start) -> Option<ChildReturn> {
    match start {
        Start::ChildReturn | Start::ForkReturn => match CHILD_RETURN.get() {
            Some(r) => Some(*r),
            None => kpanic(format_args!("cpu_fork: no child return (fork::init)")),
        },
        _ => None,
    }
}

/// The start `hal::cpu::thread` calls on a new thread with the scheduler's hold its switch kept
/// and the two words `fork1` gave: `proc_trampoline_mi` (`kernel::sched::trampoline_mi`,
/// which releases the hold), then what [`Start`] names. When that returns the thread goes to
/// user mode (`child_return`, `start_init` after its `execve`; the C's `proc_trampoline`
/// takes `syscall_return` after any function that returns): the AST loop
/// (`kernel::trap::user_exit`, the C's `do_ast`) runs here, and its token goes back to the
/// trampoline for the return.
fn thread_start<G: ProcGlue>(hold: SchedHold, start: usize, arg: usize) -> UserExit {
    crate::sched::switched_in();
    crate::sched::trampoline_mi::<G>(hold);
    let Some(s) = Start::from_words(start, arg) else {
        kpanic(format_args!("proc_trampoline: no thread start {start:#x}"));
    };
    match s {
        Start::ChildReturn => child_return::<G>(),
        Start::ForkReturn => fork_return::<G>(),
        Start::Idle(n) => crate::sched::sched_idle::<G>(n),
        Start::Kernel(t) => crate::proc::thread::run(t),
        Start::Init => G::with_curproc(|p| match p {
            Some(p) => crate::base::init::start_init(p),
            None => kpanic(format_args!("start_init: no curproc")),
        }),
        Start::Reaper => crate::proc::exit::reaper::<G>(),
        Start::Acct => crate::proc::acct::acct_thread::<G>(),
        Start::Smr => crate::base::smr::thread::<G>(),
        Start::NfsKqPoll => crate::fs::nfs::nfs_kq::nfs_kqpoll::<G>(),
        Start::NfsIod => crate::fs::nfs::nfs_syscalls::nfssvc_iod::<G>(),
        #[cfg(feature = "qemu")]
        Start::Selftest(n) => crate::selftest::sched::thread(n),
        Start::Legacy(f, arg) => f(ptr::with_exposed_provenance_mut(arg)),
    }
    crate::trap::user_exit::<G>()
}

/// `child_return(p)`: the first thing a forked child runs, on itself: the kernel lock its
/// trampoline took (`proc_trampoline_mi`) released, then `mi_child_return`. Its return
/// registers (`fork` returns 0 with the error flag clear) were written while `cpu_fork` built
/// its frame (the ABI's [`ChildReturn`], decision 56's U5), where the C writes them here.
fn child_return<G: ProcGlue>() {
    klock::kernel_unlock();
    hal::cpu::thread::with_current::<Thread<G>, _>(crate::syscall::mi_child_return);
}

/// `fork_return`: the first thing a forked child runs when the parent asked `ptrace(2)` to
/// report forks: stop for the tracer, then return to user mode as `child_return` does.
fn fork_return<G: ProcGlue>() {
    hal::cpu::thread::with_current::<Thread<G>, _>(|p| {
        if p.process().ps_flags.load(Ordering::Relaxed) & PS_TRACED != 0 {
            crate::sig::psignal(p, SIGTRAP);
        }
    });
    child_return::<G>();
}

/// `fork(2)`: a new process; its pid.
pub fn sys_fork<G: ProcGlue>(p: Pin<&Thread<G>>) -> Result<Pid, Errno> {
    // ps_ptmask & PTRACE_FORK (flags |= FORK_PTRACE, start = ForkReturn): the ptrace event
    // mask is sys_process.c's, which is not ported, so no process asks for fork reports.
    fork1(p, FORK_FORK, Start::ChildReturn).map(|c| c.pid)
}

/// `vfork(2)`: the parent sleeps until the child execs or exits (`FORK_PPWAIT`).
pub fn sys_vfork<G: ProcGlue>(p: Pin<&Thread<G>>) -> Result<Pid, Errno> {
    fork1(p, FORK_VFORK | FORK_PPWAIT, Start::ChildReturn).map(|c| c.pid)
}

/// `__tfork(2)`: a new thread in the calling process with its own stack and TCB, from the
/// `psize` bytes of the parameters at `param` (the C reads `min(psize, sizeof)`, `EINVAL`
/// for 0 or more); its id.
#[allow(non_snake_case, reason = "the C name, sys___tfork")]
pub fn sys___tfork<G: ProcGlue>(
    p: Pin<&Thread<G>>,
    param: usize,
    psize: usize,
) -> Result<Pid, Errno> {
    let mut raw = [0u8; size_of::<Tfork>()];
    if psize == 0 || psize > raw.len() {
        return Err(Errno::EINVAL);
    }
    UserPtr::<u8>::new(param).copyin_slice(&mut raw[..psize])?;
    let tf = tfork_from_bytes(&raw);
    // KTRACE: not configured.
    if hal::cpu::thread::tcb_invalid(tf.tf_tcb) {
        return Err(Errno::EINVAL);
    }
    thread_fork(p, tf.tf_stack, tf.tf_tcb, UserPtr::new(tf.tf_tid))
}

/// The parameters of `__tfork(2)` from their bytes (a short copy leaves the rest zero).
fn tfork_from_bytes(raw: &[u8; size_of::<Tfork>()]) -> Tfork {
    let words: [usize; 3] = core::array::from_fn(|i| {
        const W: usize = size_of::<usize>();
        let mut w = [0u8; W];
        w.copy_from_slice(&raw[i * W..(i + 1) * W]);
        usize::from_ne_bytes(w)
    });
    Tfork {
        tf_tcb: words[0],
        tf_tid: words[1],
        tf_stack: words[2],
    }
}

/// `thread_new`: a thread of `pr` copying `parent`'s inheritable members, with the u-area `u`;
/// its box, which the caller keeps until the thread joins its process.
fn thread_new<G: ProcGlue>(parent: &Thread<G>, pr: &ProcessRef<G>, u: UArea) -> PoolBox<Thread<G>> {
    let p = crate::proc::thread_alloc::<G>(pr);

    p.set_stat(SIDL); // protect against others
    p.p_runpri.set(0);
    p.p_flag.store(0, Ordering::Relaxed);

    // The zeroed section is `thread_alloc`'s; the section copied from the parent
    // (p_startcopy .. p_endcopy):
    p.p_sigmask.set(parent.p_sigmask.get());
    p.set_name(&parent.name());
    p.p_slppri.set(parent.p_slppri.get());
    p.p_usrpri.set(parent.p_usrpri.get());
    p.p_estcpu.set(parent.p_estcpu.get());
    p.p_pledge_syscall.set(parent.p_pledge_syscall.get());
    p.p_pledge.set(parent.p_pledge.get());
    p.p_sigstk.set(parent.p_sigstk.get());
    p.p_prof_addr.set(parent.p_prof_addr.get());
    p.p_prof_ticks.set(parent.p_prof_ticks.get());

    // crhold(p->p_ucred): the thread's own copy of the parent's, and its reference.
    drop(p.set_cred(parent.cred_ref()));
    p.install_uarea(u);

    // p_sleep_to is named by the thread's tid, set once it has one (sleep_timeout_init).
    p
}

/// `process_initialize`: the parts of a process common to process 0 and a forked one, given
/// its first thread `p`: `p` joins `ps_threads`, the process takes its credentials, the
/// timeouts are set. The caller makes `p` the process's main thread (`set_main_static` for
/// process 0, `set_main_locked` at the end of `fork1`).
pub fn process_initialize<G: ProcGlue>(pr: &Process<G>, p: Pin<&Thread<G>>) {
    {
        let mut g = pr.ps_mtx.lock();
        pr.join_locked(&mut g, p);
    }
    pr.ps_threadcnt.set(1);

    // give the process the same creds as the initial thread
    drop(pr.set_ucred(p.cred_ref()));

    // prof_fork(pr): subr_prof.c.
    let _ = crate::base::prf::unported!("process_initialize: prof_fork (M6)");

    // A new process's lists (children, orphans) are empty; no sigio registration names its
    // pid yet (kernel::sig::sigio's registry).
    crate::time::itimer::realit_init(pr);
    crate::proc::resource::rucheck_init(pr);
}

/// What a process may do no more, or no longer is, for the child it is making.
struct Kept {
    /// The flags that say so.
    flags: u32,
    /// The credentials, when they are not those the child has.
    cred: Option<CredRef>,
    /// The promises of `pledge(2)`.
    pledge: u64,
    /// The promises of the next `execve(2)`.
    execpledge: u64,
    /// The resource limits.
    limit: PlimitRef,
    /// Where `kbind(2)` may be called from, and with what cookie.
    kbind: (usize, i64),
}

impl Kept {
    /// What `parent` has now, all in one hold of its `ps_mtx` and with no sleep in between, so
    /// a call of a sibling is in all of it or in nothing. The ids and their flags change under
    /// the kernel lock, which the fork holds.
    fn of<G: ProcGlue>(parent: &Process<G>, child: &Process<G>) -> Self {
        let _r = klock::reader();
        let g = parent.ps_mtx.lock();
        let (pledged, pledge, execpledge) = pledge_fork(&g, parent);
        let sugid = parent.ps_flags.load(Ordering::Relaxed) & (PS_SUGID | PS_SUGIDEXEC);
        // The child holds a reference to its own, so an equal address is the same credentials.
        let cred = g.ucred();
        let cred = (CredRef::as_ptr(cred).addr() != child.ucred_word()).then(|| cred.clone());
        Kept {
            flags: pledged | sugid,
            cred,
            pledge,
            execpledge,
            limit: g.limits().clone(),
            kbind: (parent.ps_kbind_addr.get(), parent.ps_kbind_cookie.get()),
        }
    }
}

/// `process_new`: the new process `pr` (made by `fork1` with its pid, `p` its first thread)
/// filled from `parent`, and placed on `allprocess`. `counted` is the real uid `fork1` counted
/// it for.
fn process_new<G: ProcGlue>(
    p: Pin<&Thread<G>>,
    pr: &ProcessRef<G>,
    parent: &ProcessRef<G>,
    flags: i32,
    counted: Uid,
) {
    process_copy(p, pr, parent, flags);
    process_show(p, pr, parent, flags, counted);
}

/// `process_new`'s copy of `parent` into `pr`, the memory last: a sibling of the forking thread
/// may restrict the process at any time before that and write its memory after. So what
/// restricts it is not read here but in [`process_show`]: the credentials the child has
/// meanwhile are the forking thread's, and it has no descriptors, no limits and no terminal.
///
/// Two restrictions are copied here all the same, since no sibling can add one during a fork:
/// the names of `unveil(2)`, whose call waits until the forking thread is back at the kernel's
/// edge (all but `unveil(NULL, NULL)`, whose lock is read in `process_show`), and the pins of
/// `pinsyscalls(2)`, which refuses a process with a second thread.
fn process_copy<G: ProcGlue>(
    p: Pin<&Thread<G>>,
    pr: &ProcessRef<G>,
    parent: &ProcessRef<G>,
    flags: i32,
) {
    // The zeroed section is `process_alloc`'s; the copied one (ps_startcopy .. ps_endcopy):
    pr.set_comm(&parent.comm());
    pr.ps_strings.set(parent.ps_strings.get());
    pr.ps_auxinfo.set(parent.ps_auxinfo.get());
    pr.ps_timekeep.set(parent.ps_timekeep.get());
    pr.ps_sigcode.set(parent.ps_sigcode.get());
    pr.ps_sigcoderet.set(parent.ps_sigcoderet.get());
    pr.ps_sigcookie.set(parent.ps_sigcookie.get());
    pr.ps_iflags.set(parent.ps_iflags.get());
    pr.ps_acflag.set(parent.ps_acflag.get());

    process_initialize(pr, p);

    // post-copy fixups
    {
        let mut w = klock::witness();
        drop(pr.set_pptr(&mut w, parent.clone()));
    }
    // WITNESS_SETCHILD: not configured.

    // bump references to the text vnode (for sysctl)
    let tvp = parent.textvp.get();
    pr.textvp.set(tvp);
    if let Some(vp) = tvp {
        crate::fs::subr::vref(vp);
    }
    // copy unveil if unveil is active: the names now, the vnodes once nothing sleeps any more
    unveil_copy_names(parent, pr);

    // PS_FLAGS_INHERITED_ON_FORK and PS_CONTROLT come with what each of them says
    // (process_show).
    drop(pr.ps_pin.replace(PinTable::duplicate(&parent.ps_pin)));
    drop(
        pr.ps_libcpin
            .replace(PinTable::duplicate(&parent.ps_libcpin)),
    );

    // Duplicate sub-structures as needed; the descriptors come after the memory
    // (process_show).
    crate::sig::sigactsinit(pr, parent);
    let Some(pvm) = parent.vmspace_share() else {
        kpanic(format_args!("process_new: the parent has no vmspace"));
    };
    let vm = if flags & FORK_SHAREVM != 0 {
        crate::vm::map::uvmspace_share(&pvm)
    } else {
        let vm = crate::vm::map::uvmspace_fork(&pvm);
        // cpu_fork's copy of the keys: what the parent signed is in the child's memory
        vm.vm_map.pmap().inherit_exec_seed(pvm.vm_map.pmap());
        vm
    };
    drop(pvm);
    let prev = pr.set_vmspace(Some(vm));
    kassert!(prev.is_none());
}

/// The end of `process_new`, once `pr` has its memory: the descriptors, what `parent` may do no
/// more, then `pr` among the others.
///
/// What `pledge(2)` and `unveil(2)` restrict only grows until an `execve(2)`, which is
/// single-threaded, so one read this late is never too wide: if the memory has what a sibling
/// wrote after its call had returned, that restriction is read here. `vfork(2)` copies the
/// memory as `fork(2)` does (`FORK_SHAREVM` is the kernel threads'), so its child has the same;
/// what the process writes later reaches a child only through a mapping they share.
///
/// Credentials can widen too (`seteuid(2)` back to the saved uid), and so may the child's: they
/// are what the process is by now, as if the fork had come after, and the child could have made
/// the change itself from those its memory was written under.
fn process_show<G: ProcGlue>(
    p: Pin<&Thread<G>>,
    pr: &ProcessRef<G>,
    parent: &ProcessRef<G>,
    flags: i32,
    counted: Uid,
) {
    // Increase reference counts on shared objects. fdcopy may sleep, so it comes first: what
    // follows is no older than the descriptors either.
    if flags & FORK_SHAREFILES != 0 {
        pr.set_fd(fdshare(parent));
    } else {
        pr.set_fd(fdcopy(parent));
    }

    let kept = Kept::of(parent, pr);
    pr.ps_flags.fetch_or(kept.flags, Ordering::Relaxed);
    pr.ps_pledge.store(kept.pledge, Ordering::Relaxed);
    pr.ps_execpledge.set(kept.execpledge);
    pr.ps_kbind_addr.set(kept.kbind.0);
    pr.ps_kbind_cookie.set(kept.kbind.1);
    pr.ps_rtableid.store(
        parent.ps_rtableid.load(Ordering::Relaxed),
        Ordering::Relaxed,
    );
    pr.ps_nice.set(parent.ps_nice.get());
    lim_fork(kept.limit, pr);
    if let Some(cred) = kept.cred {
        let ruid = cred.cr_ruid.get();
        drop(pr.set_ucred(cred.clone()));
        drop(p.set_cred(cred));
        // The count follows the real uid, as in setuid(2): exit gives back the child's own.
        if ruid != counted {
            crate::proc::chgproccnt::<G>(counted, -1);
            crate::proc::chgproccnt::<G>(ruid, 1);
        }
    }

    if parent.ps_flags.load(Ordering::Relaxed) & PS_PROFIL != 0 {
        let _ = crate::base::prf::unported!("process_new: startprofclock (subr_prof.c, M6)");
    }
    if flags & FORK_PTRACE != 0 {
        pr.ps_flags.fetch_or(
            parent.ps_flags.load(Ordering::Relaxed) & PS_TRACED,
            Ordering::Relaxed,
        );
    }
    if flags & FORK_NOZOMBIE != 0 {
        pr.ps_flags.fetch_or(PS_NOZOMBIE, Ordering::Relaxed);
    }
    if flags & FORK_SYSTEM != 0 {
        pr.ps_flags.fetch_or(PS_SYSTEM, Ordering::Relaxed);
    }

    // mark as embryo to protect against others
    pr.ps_flags.fetch_or(PS_EMBRYO, Ordering::Relaxed);

    // The directories and the unveils' vnodes, in the hold of the kernel lock that lists the
    // process: a mount replaces the first and an unmount takes the second in every process on
    // allprocess, and must not find this one missing. With them, whether the process is
    // chrooted, whether its unveils are locked and whether it has its session's terminal:
    // nothing sleeps from here until it joins its parent's group, so they are of one session.
    let mut w = klock::witness();
    if flags & FORK_SHAREFILES == 0 {
        fdcopy_dirs(&w, parent.fd(), pr.fd());
    }
    pr.ps_flags.fetch_or(
        parent.ps_flags.load(Ordering::Relaxed) & PS_CHROOT,
        Ordering::Relaxed,
    );
    if parent.session(&w).is_some_and(|s| !s.ttyvp.is_none()) {
        pr.ps_flags.fetch_or(
            parent.ps_flags.load(Ordering::Relaxed) & PS_CONTROLT,
            Ordering::Relaxed,
        );
    }
    unveil_copy_vnodes(&w, parent, pr);

    // Force visibility of all of the above changes
    fence(Ordering::Release); // membar_producer()

    // it's sufficiently inited to be globally visible
    G::tables().allprocess.insert_head(&mut w, pr.as_pin());
}

/// `ratecheck(lasttime, mininterval)` (`kern_time.c`) over the uptime of the last tick: true
/// when `mininterval` passed since `*last` (or `*last` is zero), which then becomes now.
pub fn ratecheck(last: &mut Timespec, mininterval: &Timespec) -> bool {
    let now = clock::getnanouptime();
    let delta = now.sub(*last);
    if delta >= *mininterval || *last == Timespec::ZERO {
        *last = now;
        return true;
    }
    false
}

/// `tablefull(tab)`: logs that a table is full.
fn tablefull<G: ProcGlue>(tab: &str) {
    G::log(LOG_ERR, format_args!("{tab}: table is full\n"));
}

/// `fork_check_maxthread`: one more thread for user `uid`, within `maxthread` (the last five
/// are root's); `EAGAIN` otherwise (and a "table is full" log, at most once per 10 seconds).
pub fn fork_check_maxthread<G: ProcGlue>(uid: Uid) -> Result<(), Errno> {
    let maxthread_local = MAXTHREAD.load(Ordering::Relaxed);
    let val = NTHREADS.fetch_add(1, Ordering::Relaxed) + 1;
    if (val > maxthread_local - 5 && uid != 0) || val > maxthread_local {
        if ratecheck(&mut LASTTFM_THREAD.lock(), &FORK_TFMRATE) {
            tablefull::<G>("thread");
        }
        NTHREADS.fetch_sub(1, Ordering::Relaxed);
        return Err(Errno::EAGAIN);
    }
    Ok(())
}

/// `fork1`'s statistics (`kern.forkstat`): a fork or a vfork counts with the size of the new
/// address space (data plus stack); anything else is a kernel thread, counted without one:
/// `sizkthread` is never added to, as the C's (kern_fork.c:440-449; decision 13 of N4.6).
fn forkstat_add(fs: &Forkstat, flags: i32, vmsize: u64) {
    if flags & FORK_FORK != 0 {
        fs.cntfork.fetch_add(1, Ordering::Relaxed);
        fs.sizfork.fetch_add(vmsize, Ordering::Relaxed);
    } else if flags & FORK_VFORK != 0 {
        fs.cntvfork.fetch_add(1, Ordering::Relaxed);
        fs.sizvfork.fetch_add(vmsize, Ordering::Relaxed);
    } else {
        fs.cntkthread.fetch_add(1, Ordering::Relaxed);
    }
}

/// `fork_thread_start`'s choice: the CPU a new thread starts on and its priority.
fn fork_cpu<G: ProcGlue>() -> usize {
    crate::sched::sched_choosecpu_fork::<G>()
}

/// `fork1`: a new process whose first thread starts with `start`, made on behalf of `curp`
/// (the running thread for `fork(2)`/`vfork(2)`, process 0's for a kernel thread).
pub fn fork1<G: ProcGlue>(
    curp: Pin<&Thread<G>>,
    flags: i32,
    start: Start,
) -> Result<ForkChild<G>, Errno> {
    fork1_with(curp, flags, start, &mut |_| {})
}

/// [`fork1`] that lends the new thread to `child` once it is linked
/// and before anything can run it: the C's `*rnewprocp` for a caller that keeps the thread.
pub fn fork1_with<G: ProcGlue>(
    curp: Pin<&Thread<G>>,
    flags: i32,
    start: Start,
    child: &mut dyn FnMut(Pin<&Thread<G>>),
) -> Result<ForkChild<G>, Errno> {
    let curpr = curp.process_ref().clone();
    let uid: Uid = curp.ucred().cr_ruid.get();

    kassert!(
        flags
            & !(FORK_FORK
                | FORK_VFORK
                | FORK_PPWAIT
                | FORK_PTRACE
                | FORK_IDLE
                | FORK_SHAREVM
                | FORK_SHAREFILES
                | FORK_NOZOMBIE
                | FORK_SYSTEM)
            == 0
    );

    fork_check_maxthread::<G>(uid)?;

    let maxprocess_local = MAXPROCESS.load(Ordering::Relaxed);
    let nprocesses = NPROCESSES.load(Ordering::Relaxed);
    if (nprocesses >= maxprocess_local - 5 && uid != 0) || nprocesses >= maxprocess_local {
        if ratecheck(&mut LASTTFM_PROCESS.lock(), &FORK_TFMRATE) {
            tablefull::<G>("process");
        }
        NTHREADS.fetch_sub(1, Ordering::Relaxed);
        return Err(Errno::EAGAIN);
    }
    NPROCESSES.fetch_add(1, Ordering::Relaxed);

    // Increment the count of processes running with this uid. Don't allow a nonprivileged
    // user to exceed their current limit.
    let count = crate::proc::chgproccnt::<G>(uid, 1);
    if uid != 0 && count as u64 > curp.lim_cur(RLIMIT_NPROC) {
        crate::proc::chgproccnt::<G>(uid, -1);
        NPROCESSES.fetch_sub(1, Ordering::Relaxed);
        NTHREADS.fetch_sub(1, Ordering::Relaxed);
        return Err(Errno::EAGAIN);
    }

    let Some(uaddr) = UArea::alloc() else {
        crate::proc::chgproccnt::<G>(uid, -1);
        NPROCESSES.fetch_sub(1, Ordering::Relaxed);
        NTHREADS.fetch_sub(1, Ordering::Relaxed);
        return Err(Errno::ENOMEM);
    };

    // From now on, we're committed to the fork and cannot fail.
    let pr = crate::proc::process_alloc::<G>(allocpid::<G>());
    let t = thread_new(&curp, &pr, uaddr);
    let p = t.as_pin();
    process_new(p, &pr, &curpr, flags, uid);

    // p_fd: the thread reads its process's table (`Thread::fd`).
    let vm = pr.vmspace_share();
    drop(p.set_vmspace(vm.clone()));
    if pr.ps_flags.load(Ordering::Relaxed) & PS_SYSTEM != 0 {
        p.p_flag.fetch_or(P_SYSTEM, Ordering::Relaxed);
    }

    if flags & FORK_PPWAIT != 0 {
        pr.ps_flags.fetch_or(PS_PPWAIT, Ordering::Relaxed);
        curpr.ps_flags.fetch_or(PS_ISPWAIT, Ordering::Relaxed);
    }

    // KTRACE: not configured.

    // Finish creating the child thread: cpu_fork copies and updates the pcb and makes the
    // child ready to run. A user fork exits to user mode via child_return on its first time
    // slice; a kernel thread runs its entry point.
    cpu_fork(curp, p, vm.as_deref(), (0, 0), start);

    let vmsize = vm.map_or(0, |vm| {
        (i64::from(vm.vm_dsize.load(Ordering::Relaxed))
            + i64::from(vm.vm_ssize.load(Ordering::Relaxed))) as u64
    });
    forkstat_add(&FORKSTAT, flags, vmsize);

    let tid = alloctid::<G>();
    p.p_tid.set(tid);
    crate::sched::sleep_timeout_init(&p);
    {
        let mut w = klock::witness();
        let tb = G::tables();
        tb.allproc.insert_head(&mut w, p);
        tb.tidhash(tid).insert_head(&mut w, p);
        tb.pidhash(pr.ps_pid).insert_head(&mut w, pr.as_pin());

        fork_join_pgrp(&mut w, &curpr, &pr);
        curpr.ps_children.insert_head(&mut w, pr.as_pin());
    }
    child(p);

    if pr.ps_flags.load(Ordering::Relaxed) & PS_TRACED != 0 {
        // ps_opptr, process_reparent, the ptrace status: sys_process.c.
        let _ = crate::base::prf::unported!("fork1: ptrace (process_reparent, ps_ptstat, M6)");
    }

    // For new processes, set accounting bits and mark as complete.
    pr.ps_start.set(clock::nanouptime());
    pr.ps_acflag.set(crate::proc::acct::AFORK);
    pr.ps_flags.fetch_and(!PS_EMBRYO, Ordering::Relaxed);

    // The process owns its main thread from here on; an idle thread is only assigned to its
    // CPU (and pegged), any other goes on a run queue in the same section, so nothing runs
    // the thread before its process has its box.
    {
        let mut g = pr.ps_mtx.lock();
        if let Start::Idle(n) = start {
            kassert!(flags & FORK_IDLE != 0);
            crate::sched::set_thread_cpu(&p, n);
            // for consistency mark idle procs as pegged
            p.p_flag.fetch_or(P_CPUPEG, Ordering::Relaxed);
        } else {
            fork_thread_start::<G>(p);
        }
        pr.set_main_locked(&mut g, t);
    }

    // Notify any interested parties about the new process.
    crate::file::event::knote_processfork(&curpr, pr.ps_pid);

    // Update stats now that we know the fork was successful.
    UVMEXP.forks.fetch_add(1, Ordering::Relaxed);
    if flags & FORK_PPWAIT != 0 {
        UVMEXP.forks_ppwait.fetch_add(1, Ordering::Relaxed);
    }
    if flags & FORK_SHAREVM != 0 {
        UVMEXP.forks_sharevm.fetch_add(1, Ordering::Relaxed);
    }

    // Preserve synchronization semantics of vfork: sleep on our process until the child
    // execs or exits (PS_ISPWAIT cleared). XXX Need to stop other rthreads in the parent
    if flags & FORK_PPWAIT != 0 {
        while curpr.ps_flags.load(Ordering::Relaxed) & PS_ISPWAIT != 0 {
            let _ = crate::sched::tsleep_nsec::<G>(
                ptr::from_ref::<Process<G>>(&curpr).addr(),
                PWAIT,
                "ppwait",
                hal::sync::sleep::INFSLP,
            );
        }
    }

    // If we're tracing the child, alert the parent too.
    if flags & FORK_PTRACE != 0 && curpr.ps_flags.load(Ordering::Relaxed) & PS_TRACED != 0 {
        crate::sig::psignal(curp, SIGTRAP);
    }

    Ok(ForkChild {
        pid: pr.ps_pid,
        tid,
        process: pr,
    })
}

/// `cpu_fork(parent, child, stack, tcb, func, arg)`: the child's address space `vm` activated
/// ([`pmap_activate`]; the caller gave it to the child and lends it here, since
/// only the child may read its `p_vmspace`) and its frames built by `hal` (the parent's pcb
/// and trap frame copied, the user stack and TCB when not 0, the return registers of a child
/// that returns from `fork`, the trampoline with the start's words). `cpu_exit` is empty on
/// both machines (amd64 and arm64 vm_machdep.c:116-118) and has no counterpart.
fn cpu_fork<G: ProcGlue>(
    parent: Pin<&Thread<G>>,
    child: Pin<&Thread<G>>,
    vm: Option<&Vmspace>,
    (stack, tcb): (usize, usize),
    s: Start,
) {
    let me = ptr::from_ref::<Thread<G>>(&child).expose_provenance();
    let (start, arg) = s.words(me);
    pmap_activate(&child, vm);
    let h = hal::cpu::thread::sched_lock();
    let user = hal::cpu::thread::UserStart {
        stack,
        tcb,
        ret: child_return_for(s),
    };
    hal::cpu::thread::thread_setup(&h, parent, child, user, start, arg);
    drop(h);
}

/// `fork_thread_start`: puts the new thread on a run queue (the caller holds its process's
/// `ps_mtx`, which comes before the scheduler's lock).
fn fork_thread_start<G: ProcGlue>(p: Pin<&Thread<G>>) {
    let cpu = fork_cpu::<G>();
    let mut h = hal::cpu::thread::sched_lock();
    // TRACEPOINT(sched, fork, ...): dt(4), not configured.
    crate::sched::setrunqueue(&mut h, Some(cpu), p, p.p_usrpri.get());
    drop(h);
}

/// `pr->ps_pgrp = curpr->ps_pgrp; LIST_INSERT_AFTER(curpr, pr, ps_pglist)`: the child `pr`
/// joins its parent's group right after the parent among the members (the order
/// `setpriority(PRIO_PGRP)` and `ttyinfo` read); a parent in no group leaves it in none.
pub fn fork_join_pgrp<G: ProcGlue>(
    w: &mut klock::KernelWitness,
    curpr: &Process<G>,
    pr: &ProcessRef<G>,
) {
    let pgrp = curpr.pgrp(&*w).cloned();
    if let Some(pg) = &pgrp {
        pg.pg_members.insert_after(w, curpr, pr.as_pin());
    }
    drop(pr.set_pgrp(w, pgrp));
}

/// `thread_fork`: a new thread of `curp`'s process that returns to user mode on `stack` with
/// `tcb` as its TCB; its id (offset by `THREAD_PID_OFFSET`), copied out to `tidptr` too when
/// that is not NULL (a fault there is a `SIGSEGV` to the caller, the thread is made).
pub fn thread_fork<G: ProcGlue>(
    curp: Pin<&Thread<G>>,
    stack: usize,
    tcb: usize,
    tidptr: UserPtr<Pid>,
) -> Result<Pid, Errno> {
    let pr = curp.process_ref().clone();

    if stack == 0 {
        return Err(Errno::EINVAL);
    }

    fork_check_maxthread::<G>(curp.ucred().cr_ruid.get())?;

    let Some(uaddr) = UArea::alloc() else {
        NTHREADS.fetch_sub(1, Ordering::Relaxed);
        return Err(Errno::ENOMEM);
    };

    // From now on, we're committed to the fork and cannot fail.
    let t = thread_new(&curp, &pr, uaddr);
    let p = t.as_pin();
    p.p_flag.fetch_or(P_THREAD, Ordering::Relaxed);
    crate::sig::sigstkinit(&p.p_sigstk);
    p.set_name(b"");

    // other links: p_p, made with the thread (thread_alloc).

    // local copies (p_fd: the thread reads its process's table, `Thread::fd`)
    drop(p.set_vmspace(pr.vmspace_share()));

    // Finish creating the child thread: it returns to user mode via child_return on its
    // first time slice. Its address space is the caller's.
    G::with_user_vmspace(&curp, |vm| {
        cpu_fork(curp, p, vm, (stack, tcb), Start::ChildReturn);
    });

    let tid = alloctid::<G>();
    p.p_tid.set(tid);
    crate::sched::sleep_timeout_init(&p);

    {
        let mut w = klock::witness();
        let tb = G::tables();
        tb.allproc.insert_head(&mut w, p);
        tb.tidhash(tid).insert_head(&mut w, p);
    }

    {
        let mut g = pr.ps_mtx.lock();
        pr.join_locked(&mut g, p);
        pr.ps_threadcnt.set(pr.ps_threadcnt.get() + 1);

        // if somebody else wants to take us to single threaded mode or suspend the process,
        // count ourselves in.
        if !pr.ps_single.get().is_null() || pr.ps_flags.load(Ordering::Relaxed) & PS_STOPPING != 0 {
            pr.ps_suspendcnt.set(pr.ps_suspendcnt.get() + 1);
            p.p_flag.fetch_or(
                curp.p_flag.load(Ordering::Relaxed) & (P_SUSPSINGLE | P_SUSPSIG),
                Ordering::Relaxed,
            );
        }
    }

    // Return tid to parent thread and copy it out to userspace
    let utid: Pid = tid + THREAD_PID_OFFSET;
    if !tidptr.is_null() && tidptr.copyout(&utid).is_err() {
        crate::sig::psignal(curp, SIGSEGV);
    }

    // The process owns the thread's box from here on; it goes on a run queue in the same
    // section (see `fork1`). This is `ps_mtx`'s second section of `thread_fork`, where the C
    // takes it once (kern_fork.c:590-603; `fork_thread_start`, :614, under SCHED_LOCK alone):
    // the box cannot move into the tree in the first section, because `p` (its pin) is still
    // needed after it for the tid's copyout and `fork_thread_start`, and the tree lends its
    // threads only under the guard; the copyout cannot move into the section (it may fault
    // and sleep, a mutex may not be held across it), nor before the join or after the
    // `setrunqueue` (the C's order: a sibling that reads the tid finds the thread on
    // `ps_threads`, and the new thread never runs before its tid is written). One
    // uncontended mutex more on `__tfork(2)`, not on fork(2)'s path.
    {
        let mut g = pr.ps_mtx.lock();
        fork_thread_start::<G>(p);
        pr.insert_box_locked(&mut g, t);
    }

    // Update stats now that we know the fork was successful.
    FORKSTAT.cnttfork.fetch_add(1, Ordering::Relaxed);
    UVMEXP.forks.fetch_add(1, Ordering::Relaxed);
    UVMEXP.forks_sharevm.fetch_add(1, Ordering::Relaxed);

    Ok(utid)
}

/// `alloctid`: an unused tid, at random in `[1, TID_MASK + 1]`.
pub fn alloctid<G: ProcGlue>() -> Pid {
    loop {
        let tid = 1 + (hal::random::arc4random() as Pid & TID_MASK);
        let r = klock::reader();
        if crate::proc::tfind::<G, _>(&r, tid).is_none() {
            return tid;
        }
    }
}

/// `ispidtaken`: whether `pid` is in use as a pid, a process group's id or a zombie's, or
/// was freed recently (`oldpids`).
pub fn ispidtaken<G: ProcGlue>(pid: Pid) -> bool {
    if OLDPIDS.iter().any(|o| o.load(Ordering::Relaxed) == pid) {
        return true;
    }
    let r = klock::reader();
    crate::proc::prfind::<G, _>(&r, pid).is_some()
        || crate::proc::pgfind::<G, _>(&r, pid).is_some()
        || crate::proc::zombiefind::<G, _>(&r, pid).is_some()
}

/// `allocpid`: an unused pid: 1 first, then at random in `[2, PID_MAX]`.
pub fn allocpid<G: ProcGlue>() -> Pid {
    // The first PID allocated is always 1.
    if FIRSTPID.swap(0, Ordering::Relaxed) == 1 {
        return 1;
    }
    loop {
        let pid = 2 + hal::random::arc4random_uniform((PID_MAX - 1) as u32) as Pid;
        if !ispidtaken::<G>(pid) {
            return pid;
        }
    }
}

/// `freepid`: remembers a freed pid so that it is not reused right away.
pub fn freepid(pid: Pid) {
    let idx = OLDPIDS_IDX.fetch_add(1, Ordering::Relaxed) as usize % OLDPIDS.len();
    OLDPIDS[idx].store(pid, Ordering::Relaxed);
}

/// The host tests' reset: `allocpid`'s first pid again, the ring and the rate limiters
/// emptied (`testing.md`'s rule: a global the tests touch).
#[cfg(any(test, feature = "doubles"))]
pub fn fork_test_reset() {
    FIRSTPID.store(1, Ordering::Relaxed);
    for o in &OLDPIDS {
        o.store(0, Ordering::Relaxed);
    }
    *LASTTFM_THREAD.lock() = Timespec::ZERO;
    *LASTTFM_PROCESS.lock() = Timespec::ZERO;
}

const _: () = {
    assert!(size_of::<Tfork>() == 3 * size_of::<usize>());
    assert!(TAG_LEGACY > TAG_NFSIOD);
    // process_show gives a child these and no other: one more has to be read there.
    let given = PS_SUGID | PS_SUGIDEXEC | PS_PLEDGE | PS_EXECPLEDGE | PS_CHROOT;
    assert!(given == PS_FLAGS_INHERITED_ON_FORK);
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::file::descrip::{fd_getfile, fdplock, fdrelease};
    use crate::file::event::tests::{Kg, T, open_obj};
    use crate::fs::vnode::{VDIR, Vnode};
    use crate::proc::chgproccnt;
    use crate::proc::cred::Ucred;
    use crate::proc::pledge::{pledge_flock, pledge_kill, pledge_syscall, restrict};
    use crate::proc::prot::sys_setresuid;
    use crate::proc::resource::{RLIM_INFINITY, RLIMIT_CORE, RLIMIT_CPU, Rlimit, dosetrlimit};
    use crate::sched::tests::{SchedGlue, VCPUS, run_as, setup, thread};
    use crate::vm::map::InentryCache;
    use hal::syscall::Gpr;
    use sysdefs::proc::pledge::{
        PLEDGE_ERROR, PLEDGE_FLOCK, PLEDGE_PROC, PLEDGE_RPATH, PLEDGE_STDIO,
    };
    use sysdefs::proc::syscall::SYS_getpid;
    use sysdefs::sig::siginfo::Sigval;

    /// What the tests register as the ABI's child return (the ABI's own is `x0 = 0`, carry
    /// clear: `abi::arch::arm64`'s tests).
    const TEST_CHILD: ChildReturn = ChildReturn {
        reg: Gpr::X0,
        value: 0,
        error: false,
    };

    /// `cpu_fork` gives `hal` the ABI's child return for a child that returns from `fork`
    /// (`child_return`, `fork_return`) and none for a thread that starts elsewhere, with the
    /// user stack and TCB beside it (U5: written while the frame is built).
    #[test]
    fn cpu_fork_writes_the_child_return_of_a_returning_child_only() {
        let _g = setup();
        let _ = CHILD_RETURN.set(TEST_CHILD);
        let me = thread(60, 50);
        run_as(VCPUS[0], me);
        for (tid, s, want) in [
            (61, Start::ChildReturn, Some(TEST_CHILD)),
            (62, Start::ForkReturn, Some(TEST_CHILD)),
            (63, Start::Reaper, None),
            (64, Start::Kernel(3), None),
        ] {
            let child = thread(tid, 50);
            cpu_fork::<SchedGlue>(me, child, None, (0, 0), s);
            assert_eq!(hal::cpu::thread::child_return_of(child.get_ref()), want);
        }
        hal::cpu::thread::set_current_static::<Thread<SchedGlue>>(None);
    }

    /// A forked child's first run releases the kernel lock its trampoline took and runs
    /// `mi_child_return` (`userret`) on itself; its registers are not touched here.
    #[test]
    fn child_return_releases_the_kernel_lock() {
        let _g = setup();
        let me = thread(65, 50);
        run_as(VCPUS[0], me);
        klock::kernel_lock();
        child_return::<SchedGlue>();
        assert!(!klock::kernel_lock_held());
        hal::cpu::thread::set_current_static::<Thread<SchedGlue>>(None);
    }

    fn legacy_a(_arg: *mut c_void) {}
    fn legacy_b(_arg: *mut c_void) {}

    #[test]
    fn start_words_round_trip_every_variant() {
        let me = 0xdead_0000;
        for s in [
            Start::ChildReturn,
            Start::ForkReturn,
            Start::Idle(3),
            Start::Kernel(7),
            Start::Init,
            Start::Reaper,
            Start::Acct,
            Start::Smr,
            Start::NfsKqPoll,
            Start::NfsIod,
            #[cfg(feature = "qemu")]
            Start::Selftest(3),
        ] {
            let (w0, w1) = s.words(me);
            let back = Start::from_words(w0, w1).unwrap();
            assert_eq!(back.words(me), (w0, w1));
        }
        assert!(Start::from_words(0, 0).is_none());
        assert!(Start::from_words(TAG_LEGACY + NLEGACY, 0).is_none());
    }

    #[test]
    fn a_legacy_start_with_arg_0_gets_the_thread_s_address() {
        let (wa, arg) = Start::Legacy(legacy_a, 0).words(0x1234_5000);
        assert_eq!(arg, 0x1234_5000);
        let (wb, arg) = Start::Legacy(legacy_b, 42).words(0x1234_5000);
        assert_eq!(arg, 42);
        assert_ne!(wa, wb);
        // the same function keeps its slot
        assert_eq!(Start::Legacy(legacy_a, 9).words(1).0, wa);
        match Start::from_words(wb, 42) {
            Some(Start::Legacy(f, 42)) => {
                assert!(ptr::fn_addr_eq(f, legacy_b as fn(*mut c_void)));
            }
            _ => panic!("not legacy_b"),
        }
    }

    #[test]
    fn tfork_parameters_are_read_by_psize() {
        let mut raw = [0u8; size_of::<Tfork>()];
        raw[..8].copy_from_slice(&0x1000usize.to_ne_bytes());
        raw[16..].copy_from_slice(&0x3000usize.to_ne_bytes());
        let tf = tfork_from_bytes(&raw);
        assert_eq!((tf.tf_tcb, tf.tf_tid, tf.tf_stack), (0x1000, 0, 0x3000));
    }

    #[test]
    fn freed_pids_stay_taken_for_a_while() {
        // The ring alone (no lookup: the pid is in it).
        freepid(77_777);
        assert!(OLDPIDS.iter().any(|o| o.load(Ordering::Relaxed) == 77_777));
        for i in 0..OLDPIDS.len() as Pid {
            freepid(80_000 + i);
        }
        assert!(!OLDPIDS.iter().any(|o| o.load(Ordering::Relaxed) == 77_777));
    }

    #[test]
    fn ratecheck_lets_one_through_per_interval() {
        crate::testutil::install();
        let mut last = Timespec::ZERO;
        // zero: the first message is always seen
        assert!(ratecheck(&mut last, &Timespec::new(3600, 0)));
        let after = last;
        if after != Timespec::ZERO {
            assert!(!ratecheck(&mut last, &Timespec::new(3600, 0)));
            assert_eq!(last, after);
        }
        assert!(ratecheck(&mut last, &Timespec::ZERO));
    }

    crate::test_file_glue!(Files, Procs);
    crate::test_proc_glue!(Procs, Files);

    /// A thread of a new process `pid` whose real and effective uid are `uid`, with an
    /// `RLIMIT_NPROC` of `nproc`.
    fn thread_as(pid: Pid, uid: Uid, nproc: u64) -> (ProcessRef<Procs>, PoolBox<Thread<Procs>>) {
        std::thread_local! {
            static MADE: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
        }
        crate::testutil::install();
        if !MADE.with(|m| m.replace(true)) {
            crate::proc::procinit::<Procs>(64, 64);
        }
        let pr = crate::proc::process_alloc::<Procs>(pid);
        let mut ids = crate::proc::cred::Ucred::new();
        ids.cr_uid.set(uid);
        ids.cr_ruid.set(uid);
        drop(pr.set_ucred(crate::proc::cred::CredRef::new(ids)));
        let mut limits = crate::proc::resource::Plimit::new();
        limits.pl_rlimit[RLIMIT_NPROC].rlim_cur = nproc;
        limits.pl_rlimit[RLIMIT_NPROC].rlim_max = nproc;
        drop(pr.set_limit(crate::proc::resource::PlimitRef::new(limits)));
        let t = crate::proc::thread_alloc::<Procs>(&pr);
        drop(t.set_cred(pr.ucred()));
        (pr, t)
    }

    /// `fork1`'s `LIST_INSERT_AFTER(curpr, pr, ps_pglist)`: after two forks of `parent` in a
    /// group where `other` joined later (`enterpgrp` inserts at the head) the members are
    /// other, parent, the second child, the first child: `setpriority(PRIO_PGRP)` answers from
    /// the last one, and `ttyinfo` breaks its ties in that order.
    #[test]
    fn a_forked_child_follows_its_parent_among_the_group_s_members() {
        let [parent, other, first, second] =
            [900, 901, 902, 903].map(|pid| thread_as(pid, 0, 64).0);
        klock::kernel_lock();
        let pg = crate::proc::pgrp_alloc::<Procs>();
        let sess = crate::proc::session_alloc::<Procs>();
        crate::proc::enternewpgrp(&parent, pg.clone(), Some(sess));
        {
            let mut w = klock::witness();
            pg.pg_members.insert_head(&mut w, other.as_pin());
            drop(other.set_pgrp(&mut w, Some(pg.clone())));
            fork_join_pgrp(&mut w, &parent, &first);
            fork_join_pgrp(&mut w, &parent, &second);
        }
        {
            let r = klock::reader();
            let pids: std::vec::Vec<Pid> = pg.pg_members.iter(&r).map(|p| p.ps_pid).collect();
            assert_eq!(pids, [901, 900, 903, 902]);
            for c in [&first, &second] {
                assert!(crate::proc::StaticOrPooled::ptr_eq(
                    c.pgrp(&r).expect("a group"),
                    &pg
                ));
            }
        }
        for pr in [parent, other, first, second] {
            crate::proc::leavepgrp(&pr);
        }
        klock::kernel_unlock();
    }

    /// The user's decision 12 of N4.6 (kern_fork.c:386-393): a user other than root over
    /// `RLIMIT_NPROC` gets `EAGAIN` from `fork1`, and every count it took is given back (the
    /// uid's processes, `nprocesses`, `nthreads`), whatever the flags.
    #[test]
    fn a_user_over_rlimit_nproc_gets_eagain_and_the_counts_roll_back() {
        // (processes the uid already has, its limit, the flags)
        let rows = [
            (0, 0, FORK_FORK),
            (1, 1, FORK_FORK),
            (3, 2, FORK_FORK),
            (2, 2, FORK_VFORK | FORK_PPWAIT),
            (0, 0, FORK_FORK | FORK_SHAREVM),
        ];
        for (i, &(already, nproc, flags)) in rows.iter().enumerate() {
            let uid: Uid = 1000 + i as Uid;
            let (_pr, t) = thread_as(500 + i as Pid, uid, nproc);
            for _ in 0..already {
                crate::proc::chgproccnt::<Procs>(uid, 1);
            }
            let processes = NPROCESSES.load(Ordering::Relaxed);
            let threads = NTHREADS.load(Ordering::Relaxed);
            let r = fork1::<Procs>(t.as_pin(), flags, Start::ChildReturn);
            assert_eq!(r.err(), Some(Errno::EAGAIN), "row {i}");
            assert_eq!(NPROCESSES.load(Ordering::Relaxed), processes, "row {i}");
            assert_eq!(NTHREADS.load(Ordering::Relaxed), threads, "row {i}");
            assert_eq!(crate::proc::chgproccnt::<Procs>(uid, 0), already, "row {i}");
        }
    }

    /// The thread of a process with memory, descriptors and signal actions, in a `fork(2)`
    /// older than any promise, and what the fixture holds.
    fn forking(pid: Pid) -> (std::sync::MutexGuard<'static, ()>, T) {
        let g = crate::vm::map::tests::setup();
        (g, furnished(crate::vm::map::tests::thread(pid)))
    }

    /// `p`, its process given signal actions and memory.
    fn furnished(p: T) -> T {
        crate::sig::test_sigacts(p.process());
        drop(
            p.process()
                .set_vmspace(Some(crate::vm::map::tests::user_vmspace())),
        );
        p
    }

    /// A second process, `pid`, with the limits of `first`'s: its own are all 0, the CPU time's
    /// too, whose timer each child would leave in the wheel for a later test's ticks.
    fn another(first: T, pid: Pid) -> T {
        let p = furnished(crate::file::event::tests::thread_of(pid));
        drop(p.process().set_limit(first.process().limit().unwrap()));
        p
    }

    /// `fork1`'s child `pid` of the process of `p`, up to `allprocess`: `lands` runs once the
    /// memory is made, as a sibling of `p` does while the copy sleeps.
    fn forked(p: T, pid: Pid, flags: i32, lands: impl FnOnce(&Process<Kg>)) -> T {
        let parent = p.process_ref();
        let uid = p.ucred().cr_ruid.get();
        chgproccnt::<Kg>(uid, 1);
        let pr = crate::proc::process_alloc::<Kg>(pid);
        let t = thread_new(p, &pr, UArea::alloc().expect("a u-area"));
        process_copy(t.as_pin(), &pr, parent, flags);
        assert_ne!(pr.vmspace_word(), 0);
        let shared = pr.vmspace_word() == parent.vmspace_word();
        assert_eq!(shared, flags & FORK_SHAREVM != 0);
        lands(parent);
        process_show(t.as_pin(), &pr, parent, flags, uid);
        core::mem::forget(pr);
        std::boxed::Box::leak(std::boxed::Box::new(t))
    }

    /// The flags of `fork(2)` and of `vfork(2)`.
    const FORKS: [i32; 2] = [FORK_FORK, FORK_VFORK | FORK_PPWAIT];

    /// What a child has of `pledge(2)`: its flags, its promises, its execpromises.
    fn promises(p: T) -> (u32, u64, u64) {
        let pr = p.process();
        (
            pr.ps_flags.load(Ordering::Relaxed) & (PS_PLEDGE | PS_EXECPLEDGE),
            pr.ps_pledge.load(Ordering::Relaxed),
            pr.ps_execpledge.get(),
        )
    }

    /// `docs/OPENBSD_BUGS.md` 1018, fixed: a sibling's `pledge(2)` that lands anywhere in a
    /// fork before the memory is made is the child's, whole. The C's child has the flag and no
    /// promise when it lands between its two reads, and neither when it lands after them.
    #[test]
    fn a_child_has_the_promises_its_memory_was_copied_under() {
        let (_g, p) = forking(700);
        let pr = p.process();
        let (a, b, c) = (
            PLEDGE_STDIO | PLEDGE_RPATH,
            PLEDGE_STDIO,
            PLEDGE_STDIO | PLEDGE_PROC,
        );
        for (i, flags) in FORKS.into_iter().enumerate() {
            let pid = 710 + 10 * i as Pid;
            pr.ps_flags
                .fetch_and(!(PS_PLEDGE | PS_EXECPLEDGE), Ordering::Relaxed);
            pr.ps_pledge.store(0, Ordering::Relaxed);
            pr.ps_execpledge.set(0);

            assert_eq!(promises(forked(p, pid, flags, |_| ())), (0, 0, 0));
            // The first of each, one at a time, then a narrower one.
            let child = forked(p, pid + 1, flags, |pr| {
                assert_eq!(restrict(pr, None, Some(c)), Ok(false));
            });
            assert_eq!(promises(child), (PS_EXECPLEDGE, 0, c));
            let child = forked(p, pid + 2, flags, |pr| {
                assert_eq!(restrict(pr, Some(a), None), Ok(false));
            });
            assert_eq!(promises(child), (PS_PLEDGE | PS_EXECPLEDGE, a, c));
            let child = forked(p, pid + 3, flags, |pr| {
                assert_eq!(restrict(pr, Some(b), Some(b)), Ok(true));
            });
            assert_eq!(promises(child), (PS_PLEDGE | PS_EXECPLEDGE, b, b));
            // And one made before the fork.
            let child = forked(p, pid + 4, flags, |_| ());
            assert_eq!(promises(child), (PS_PLEDGE | PS_EXECPLEDGE, b, b));
            // "pledge("")": no promise, and the flag that says so.
            let child = forked(p, pid + 5, flags, |pr| {
                assert_eq!(restrict(pr, Some(0), None), Ok(true));
            });
            assert_eq!(promises(child), (PS_PLEDGE | PS_EXECPLEDGE, 0, b));
        }
    }

    /// `docs/OPENBSD_BUGS.md` 1021, fixed: a sibling's `unveil(NULL, NULL)` that lands before
    /// the memory is made is the child's, though neither has unveiled a path. The C's child,
    /// with that memory, may still unveil what it likes.
    #[test]
    fn a_child_has_its_unveils_locked_as_its_memory_was() {
        let (_g, p) = forking(702);
        let done = &p.process().ps_uvdone;
        for (i, flags) in FORKS.into_iter().enumerate() {
            let pid = 740 + 10 * i as Pid;
            done.set(false);
            let locked = |t: T| t.process().ps_uvdone.get();
            assert!(!locked(forked(p, pid, flags, |_| ())));
            assert!(locked(forked(p, pid + 1, flags, |pr| pr
                .ps_uvdone
                .set(true))));
            assert!(locked(forked(p, pid + 2, flags, |_| ())));
        }
    }

    /// `cpu_fork`'s copy of the pointer authentication keys (`vm_machdep.c:79-83`): a child whose
    /// memory is a copy, `vfork(2)`'s too, has its parent's, and they stay when its parent
    /// execs; one that shares the memory shares the pmap. Two draws are two secrets.
    #[test]
    fn a_child_has_the_keys_its_memory_was_signed_with() {
        let (_g, p) = forking(703);
        let exec = |t: T| {
            let vm = t.process().vmspace_share().expect("memory");
            let mut seed = hal::cpu::trap::ExecSeed::new();
            seed.draw(crate::dev::rnd::arc4random_buf);
            hal::cpu::trap::set_exec_regs(vm.vm_map.pmap(), 0, 0, true, &seed);
        };
        let pmap = |t: T| {
            let vm = t.process().vmspace_share().expect("memory");
            let pm = vm.vm_map.pmap();
            (pm.as_ptr(), pm.exec_seed_words())
        };
        exec(p);
        let (parent, first) = pmap(p);
        assert!(first.iter().all(|&w| w != 0));
        let children = [0, 1].map(|i| forked(p, 760 + i, FORKS[i as usize], |_| ()));
        for child in children {
            let (pm, keys) = pmap(child);
            assert_ne!(pm, parent);
            assert_eq!(keys, first);
        }
        assert_eq!(
            pmap(forked(p, 762, FORK_FORK | FORK_SHAREVM, |_| ())),
            (parent, first)
        );

        exec(p);
        let (_, second) = pmap(p);
        assert!(first.iter().zip(&second).all(|(a, b)| a != b));
        assert_eq!(pmap(children[0]).1, first, "the child's stay");
    }

    /// The child of a `fork(2)` of `p` that meets a sibling's call half done: `half` has run
    /// and `rest` has not, both in one hold of `ps_mtx`.
    fn meets(p: T, pid: Pid, half: fn(&Process<Kg>), rest: fn(&Process<Kg>)) -> T {
        let pr = p.process();
        let (halfway, reached) = std::sync::mpsc::channel();
        std::thread::scope(|s| {
            forked(p, pid, FORK_FORK, |_| {
                s.spawn(move || {
                    let g = pr.ps_mtx.lock();
                    half(pr);
                    halfway.send(()).unwrap();
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    rest(pr);
                    drop(g);
                });
                reached.recv().unwrap();
            })
        })
    }

    /// A fork that meets a `pledge(2)` half stored waits for the rest.
    #[test]
    fn a_fork_waits_for_the_promises() {
        const NOW: u64 = PLEDGE_STDIO | PLEDGE_RPATH;
        let (_g, p) = forking(703);
        let child = meets(
            p,
            750,
            |pr| {
                pr.ps_flags
                    .fetch_or(PS_PLEDGE | PS_EXECPLEDGE, Ordering::Relaxed);
            },
            |pr| {
                pr.ps_pledge.store(NOW, Ordering::Relaxed);
                pr.ps_execpledge.set(PLEDGE_STDIO);
            },
        );
        let both = PS_PLEDGE | PS_EXECPLEDGE;
        assert_eq!(promises(child), (both, NOW, PLEDGE_STDIO));
    }

    /// `kbind(2)`'s address and cookie, as `p`'s process has them.
    fn kbind(p: T) -> (usize, i64) {
        let pr = p.process();
        (pr.ps_kbind_addr.get(), pr.ps_kbind_cookie.get())
    }

    /// A fork that meets the first `kbind(2)` half stored waits for the rest: a child with the
    /// new address and the old cookie would die at its next binding, as the C's can.
    #[test]
    fn a_fork_waits_for_kbind_s_two_words() {
        let (_g, p) = forking(707);
        let child = meets(
            p,
            751,
            |pr| pr.ps_kbind_addr.set(0x1000),
            |pr| pr.ps_kbind_cookie.set(77),
        );
        assert_eq!(kbind(child), (0x1000, 77));
    }

    /// `docs/OPENBSD_BUGS.md` 1024, fixed: the limits, the routing table, the nice value and
    /// `kbind(2)`'s pair that a sibling changes before the memory is made are the child's, and
    /// the timer of a CPU limit runs for a child that has one. The C's child has the old ones.
    #[test]
    fn a_child_has_the_limits_table_and_kbind_its_memory_was_copied_under() {
        let _w = crate::time::timeout::tests::LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (_g, first) = forking(708);
        let second = another(first, 709);
        // A sibling's CPU limit arms its own process's timer too, which a fork sets up.
        for p in [first, second] {
            crate::proc::resource::rucheck_init(p.process());
        }
        let one = |cur, max| Rlimit {
            rlim_cur: cur,
            rlim_max: max,
        };
        for (i, (flags, p)) in FORKS.into_iter().zip([first, second]).enumerate() {
            let (pid, pr) = (800 + 10 * i as Pid, p.process());
            let other = sibling(p);
            let limits = |which: usize, lim: Rlimit| {
                move |pr: &Process<Kg>| {
                    let old = pr.limit_word();
                    assert_eq!(dosetrlimit(other, which as u32, lim), Ok(()));
                    assert_ne!(pr.limit_word(), old);
                }
            };
            let timed = |t: T| t.process().ps_rucheck_to.pending();

            let child = forked(p, pid, flags, |_| ());
            assert_eq!(child.process().limit_word(), pr.limit_word());
            assert_eq!(kbind(child), (0, 0));
            assert!(!timed(child));

            let child = forked(p, pid + 1, flags, limits(RLIMIT_CORE, one(0, 0)));
            assert_eq!(
                child.process().limit_word(),
                pr.limit_word(),
                "the old limits"
            );
            assert_eq!(child.lim_cur(RLIMIT_CORE), 0);

            // A CPU limit that comes, then one that goes.
            let none = one(RLIM_INFINITY, RLIM_INFINITY);
            let cpu = one(3600, RLIM_INFINITY);
            let child = forked(p, pid + 2, flags, limits(RLIMIT_CPU, cpu));
            assert!(timed(child));
            child.process().ps_rucheck_to.del();
            let child = forked(p, pid + 3, flags, limits(RLIMIT_CPU, none));
            assert!(!timed(child));
            pr.ps_rucheck_to.del();

            let child = forked(p, pid + 4, flags, |pr| {
                pr.ps_rtableid.store(3, Ordering::Relaxed);
                pr.ps_nice.set(30);
                pr.ps_kbind_addr.set(0x2000);
                pr.ps_kbind_cookie.set(5);
            });
            let has = child.process();
            assert_eq!(has.ps_rtableid.load(Ordering::Relaxed), 3);
            assert_eq!(has.ps_nice.get(), 30);
            assert_eq!(kbind(child), (0x2000, 5));
        }
    }

    /// Another thread of the process of `p`, with the credentials `p` has.
    fn sibling(p: T) -> T {
        let t = thread_new(p, p.process_ref(), UArea::alloc().expect("a u-area"));
        std::boxed::Box::leak(std::boxed::Box::new(t))
    }

    /// The real, effective and saved uids of `cred`.
    fn uids(cred: &Ucred) -> (Uid, Uid, Uid) {
        (cred.cr_ruid.get(), cred.cr_uid.get(), cred.cr_svuid.get())
    }

    /// The processes counted for `uid`.
    fn counted(uid: Uid) -> i64 {
        chgproccnt::<Kg>(uid, 0)
    }

    /// `docs/OPENBSD_BUGS.md` 1022, fixed: a sibling's `setresuid(2)` that lands before the
    /// memory is made is the child's, process and thread, with `PS_SUGID`, and the child is
    /// counted for the user its exit takes it from. The C's child is root still.
    #[test]
    fn a_child_has_the_credentials_its_memory_was_copied_under() {
        const NOBODY: Uid = 1000;
        let (_g, first) = forking(704);
        let second = another(first, 705);
        for (i, (flags, p)) in FORKS.into_iter().zip([first, second]).enumerate() {
            let (pid, pr) = (760 + 10 * i as Pid, p.process());
            let other = sibling(p);
            chgproccnt::<Kg>(0, 1); // the process itself
            let base = (counted(0), counted(NOBODY));
            let sugid = |t: T| t.process().ps_flags.load(Ordering::Relaxed) & PS_SUGID != 0;
            let reaped = |t: T| {
                chgproccnt::<Kg>(t.process().ucred().cr_ruid.get(), -1);
            };

            // No call: the same credentials, and no count moves.
            let child = forked(p, pid, flags, |_| ());
            assert_eq!(child.process().ucred_word(), pr.ucred_word());
            assert!(!child.cred_stale() && !sugid(child));
            assert_eq!((counted(0), counted(NOBODY)), (base.0 + 1, base.1));
            reaped(child);

            // The effective uid alone: given up, then taken back from the saved one.
            let child = forked(p, pid + 1, flags, |_| {
                assert_eq!(sys_setresuid(other, Uid::MAX, NOBODY, Uid::MAX), Ok(()));
            });
            assert_eq!(uids(&child.process().ucred()), (0, NOBODY, 0));
            assert_eq!(uids(child.ucred()), (0, NOBODY, 0));
            assert!(!child.cred_stale() && sugid(child));
            assert_eq!((counted(0), counted(NOBODY)), (base.0 + 1, base.1));
            reaped(child);
            other.refresh_cred();
            p.refresh_cred();
            let child = forked(p, pid + 2, flags, |_| {
                assert_eq!(sys_setresuid(other, Uid::MAX, 0, Uid::MAX), Ok(()));
            });
            assert_eq!(uids(&child.process().ucred()), (0, 0, 0));
            assert_eq!(uids(child.ucred()), (0, 0, 0));
            reaped(child);
            other.refresh_cred();
            p.refresh_cred();

            // The three, for good.
            let child = forked(p, pid + 3, flags, |_| {
                assert_eq!(sys_setresuid(other, NOBODY, NOBODY, NOBODY), Ok(()));
            });
            assert_eq!(uids(&child.process().ucred()), (NOBODY, NOBODY, NOBODY));
            assert_eq!(uids(child.ucred()), (NOBODY, NOBODY, NOBODY));
            assert!(!child.cred_stale() && sugid(child));
            assert_eq!(counted(0), base.0 - 1);
            assert_eq!(counted(NOBODY), base.1 + 2, "the process and its child");
            assert!(!child.process().ps_rucheck_to.pending());
            reaped(child);
            reaped(p);
            assert_eq!((counted(0), counted(NOBODY)), (base.0 - 1, base.1));
        }
    }

    /// `docs/OPENBSD_BUGS.md` 1025, fixed: a descriptor that a sibling closes before the memory
    /// is made is not the child's, one that it opens is, and so is the umask it sets. The C's
    /// child has the closed one and not the other.
    #[test]
    fn a_child_has_the_descriptors_its_memory_was_copied_under() {
        let (_g, p) = forking(711);
        let other = sibling(p);
        let has = |t: T, fd: i32| fd_getfile(t.fd(), fd).is_some();
        for (i, flags) in FORKS.into_iter().enumerate() {
            let pid = 820 + 10 * i as Pid;
            let (kept, secret) = (open_obj(p, 1), open_obj(p, 2));
            let child = forked(p, pid, flags, |_| ());
            assert!(has(child, kept) && has(child, secret));

            let child = forked(p, pid + 1, flags, |_| {
                assert_eq!(fdrelease(other, fdplock(other.fd()), secret), Ok(()));
            });
            assert!(has(child, kept));
            assert!(!has(child, secret), "closed before the memory was made");

            let mut opened = -1;
            let child = forked(p, pid + 2, flags, |_| {
                opened = open_obj(other, 3);
                other.fd().set_cmask(0o077);
            });
            assert!(has(child, opened));
            assert_eq!(child.fd().cmask(), 0o077);

            for fd in [kept, opened] {
                assert_eq!(fdrelease(p, fdplock(p.fd()), fd), Ok(()));
            }
        }
    }

    /// A directory with one use, which a table's `fd_cdir` or `fd_rdir` holds.
    fn directory() -> &'static Vnode<Kg> {
        let vp = std::boxed::Box::leak(std::boxed::Box::new(Vnode::new_unpooled()));
        vp.set_vtype(VDIR);
        vp.set_usecount(1);
        vp
    }

    /// `docs/OPENBSD_BUGS.md` 1023 and 1026, fixed: a sibling's `chroot(2)` that lands before
    /// the memory is made is the child's, directories and flag, each directory with one use
    /// more; so is a directory that a mount moved the parent off. The C's child is where its
    /// parent was. A shared table has them already.
    #[test]
    fn a_child_is_inside_the_root_its_memory_was_copied_under() {
        let (_g, p) = forking(706);
        let same = |a: Option<&Vnode<Kg>>, b: &Vnode<Kg>| a.is_some_and(|a| ptr::eq(a, b));
        for (i, flags) in FORKS.into_iter().enumerate() {
            let (pid, pr) = (780 + 10 * i as Pid, p.process());
            let chrooted = |t: T| t.process().ps_flags.load(Ordering::Relaxed) & PS_CHROOT != 0;
            pr.ps_flags.fetch_and(!PS_CHROOT, Ordering::Relaxed);
            let (cwd, root, above) = (directory(), directory(), directory());
            p.fd().set_cdir(Some(cwd));
            p.fd().set_rdir(None);

            let child = forked(p, pid, flags, |_| ());
            assert!(same(child.fd().cdir(), cwd) && child.fd().rdir().is_none());
            assert!(!chrooted(child));
            assert_eq!(cwd.usecount(), 2);

            // chroot(2), as sys_chroot leaves the process.
            let child = forked(p, pid + 1, flags, |pr| {
                pr.fd().set_rdir(Some(root));
                pr.ps_flags.fetch_or(PS_CHROOT, Ordering::SeqCst);
            });
            assert!(same(child.fd().rdir(), root), "outside the root");
            assert!(same(child.fd().cdir(), cwd) && chrooted(child));
            assert_eq!((cwd.usecount(), root.usecount()), (3, 2));

            // mount(2), as checkdirs does with each process it finds.
            let child = forked(p, pid + 2, flags, |pr| pr.fd().set_cdir(Some(above)));
            assert!(same(child.fd().cdir(), above), "below the mount");
            assert_eq!((cwd.usecount(), above.usecount()), (3, 2));

            let child = forked(p, pid + 3, flags | FORK_SHAREFILES, |_| ());
            assert!(ptr::eq(child.fd(), p.fd()) && chrooted(child));
            assert_eq!((above.usecount(), root.usecount()), (2, 3));
        }
    }

    /// `docs/OPENBSD_BUGS.md` 1047, fixed: a sibling's `TIOCNOTTY` (or `setsid(2)`, which clears
    /// the same flag) that lands before the memory is made is the child's: it has no terminal.
    /// The C's child has it still. Without the call the child has its parent's, if the session
    /// has one.
    #[test]
    fn a_child_has_no_terminal_its_process_had_given_up() {
        let (_g, p) = forking(707);
        let pr = p.process();
        let controlt = |t: T| t.process().ps_flags.load(Ordering::Relaxed) & PS_CONTROLT != 0;
        crate::proc::enternewpgrp(
            p.process_ref(),
            crate::proc::pgrp_alloc::<Kg>(),
            Some(crate::proc::session_alloc::<Kg>()),
        );
        for (i, flags) in FORKS.into_iter().enumerate() {
            let pid = 860 + 10 * i as Pid;
            let terminal = |vp| {
                let r = klock::reader();
                pr.session(&r).unwrap().ttyvp.set(vp);
            };
            pr.ps_flags.fetch_or(PS_CONTROLT, Ordering::SeqCst);

            terminal(None);
            assert!(!controlt(forked(p, pid, flags, |_| ())), "no terminal");
            terminal(Some(directory())); // any vnode: nothing uses it
            assert!(controlt(forked(p, pid + 1, flags, |_| ())), "its parent's");
            let child = forked(p, pid + 2, flags, |pr| {
                pr.ps_flags.fetch_and(!PS_CONTROLT, Ordering::SeqCst);
            });
            assert!(!controlt(child), "given up");
            terminal(None);
        }
    }

    /// A thread and a child of a thread that has no copy of the promises have none either:
    /// their process's hold them, until their first call that a promise covers.
    #[test]
    fn a_thread_and_a_child_without_a_copy_are_held_to_the_promises() {
        let (_g, p) = forking(701);
        let held = PLEDGE_STDIO | PLEDGE_FLOCK | PLEDGE_ERROR;
        assert_eq!(p.p_pledge.get(), None);
        let child = forked(p, 730, FORK_FORK, |pr| {
            assert!(restrict(pr, Some(held), None).is_ok());
        });
        let sibling = thread_new(p, p.process_ref(), UArea::alloc().expect("a u-area"));
        for t in [child, &*sibling] {
            assert_eq!(t.p_pledge.get(), None);
            assert_eq!(pledge_flock(t), Ok(()), "promised");
            assert_eq!(pledge_kill(t, 1), Err(Errno::ENOSYS), "not promised");
            assert_eq!(pledge_syscall(t, SYS_getpid), Ok(()));
            assert_eq!(t.p_pledge.get(), Some(held));
            assert_eq!(pledge_flock(t), Ok(()));
        }
        core::mem::forget(sibling);
    }

    /// The user's decision 13 of N4.6 (kern_fork.c:440-449): a fork and a vfork count with
    /// their address space's size, a kernel thread (any other flags) without one:
    /// `sizkthread` stays 0.
    #[test]
    fn forkstat_counts_kernel_threads_without_their_size() {
        let fs = Forkstat::new();
        forkstat_add(&fs, FORK_FORK, 10);
        forkstat_add(&fs, FORK_FORK | FORK_SHAREVM, 5);
        forkstat_add(&fs, FORK_VFORK | FORK_PPWAIT, 7);
        forkstat_add(
            &fs,
            FORK_SHAREVM | FORK_SHAREFILES | FORK_NOZOMBIE | FORK_SYSTEM,
            99,
        );
        forkstat_add(&fs, FORK_IDLE | FORK_SHAREVM | FORK_SYSTEM, 99);
        let get32 = |a: &AtomicU32| a.load(Ordering::Relaxed);
        let get64 = |a: &core::sync::atomic::AtomicU64| a.load(Ordering::Relaxed);
        assert_eq!((get32(&fs.cntfork), get64(&fs.sizfork)), (2, 15));
        assert_eq!((get32(&fs.cntvfork), get64(&fs.sizvfork)), (1, 7));
        assert_eq!((get32(&fs.cntkthread), get64(&fs.sizkthread)), (2, 0));
        assert_eq!((get32(&fs.cnttfork), get64(&fs.siztfork)), (0, 0));
    }

    /// A forked thread starts with an empty `MAP_STACK` cache and no signal information,
    /// whatever its parent has and whatever its pool item held (OPENBSD_BUGS 940, 941: the C
    /// neither zeroes nor copies these).
    #[test]
    fn a_new_thread_has_no_range_and_no_signal_information() {
        let (pr, parent) = thread_as(520, 0, 100);
        let dirty = |t: &Thread<Procs>| {
            t.p_spinentry.set(InentryCache {
                start: 0x1000,
                end: 0x2000,
                serial: 7,
            });
            t.p_sisig.set(6);
            t.p_sitrapno.set(3);
            t.p_sicode.set(2);
            t.p_sigval.set(Sigval::from_int(5));
        };
        dirty(&parent);
        let old = crate::proc::thread_alloc::<Procs>(&pr);
        dirty(&old);
        drop(old);
        let child = thread_new::<Procs>(&parent, &pr, UArea::alloc().expect("a u-area"));
        assert_eq!(child.p_spinentry.get(), InentryCache::default());
        let si = (
            child.p_sisig.get(),
            child.p_sitrapno.get(),
            child.p_sicode.get(),
        );
        assert_eq!((si, child.p_sigval.get()), ((0, 0, 0), Sigval::default()));
    }
}
/* </TESTS> */

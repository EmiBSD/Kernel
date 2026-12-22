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
//! Host microbenchmarks of N4.2's hot paths (decision 43): the credentials' copy, hold and
//! refresh, a thread's uid and limit reads, a process's insertion into and removal from the
//! process list and its pid chain, over the kernel's host doubles (`kernel::testutil`, feature
//! `doubles`) and a recycling pool backend. Never part of a kernel image.
//!
//! `cargo bench -p kernel --features doubles --bench proc` (release) or with `--profile dev`.
//! Arguments: the names of the benches to run (all by default).
//!
//! What an op is (the "before" of each `Bench:` line is the same loop over LZ's functions, a
//! scratch test of `bsd`'s kern_prot.rs at the parent commit):
//! - `prim.cred-copy`: `crdup(cr)` then its drop (LZ: `crdup` + `crfree`).
//! - `prim.cred-ref`: `crhold(p->p_ucred)` then its drop: `Thread::cred_ref` under `ps_mtx`
//!   (LZ: `crfree(crhold(cr))`, two atomics).
//! - `prim.cred-refresh`: the process's credentials swapped to the other of two, then the
//!   thread's `dorefreshcreds` (here: `set_ucred` + `refresh_cred`, the ids copied; LZ: the
//!   `ps_ucred` store + `dorefreshcreds`, a pointer swap under the kernel lock).
//! - `prim.getuid`: `p->p_ucred->cr_uid` (here: the thread's own copy).
//! - `prim.lim-read`: `lim_cur(RLIMIT_NOFILE)` of a thread whose copy is current.
//! - `proc.list-insert-remove`: a process put on `allprocess` and its pid chain and taken
//!   off both, under the kernel lock's writer (LZ: four `LIST_*` macros, no lock object).
//! - `proc.thread-join-leave`: a thread box joins a process of eight threads and leaves it
//!   again under its `ps_mtx` (`thread_join`'s and `exit1`'s moves: the C's
//!   `TAILQ_INSERT_TAIL` and `TAILQ_REMOVE` of `ps_threads`).
//!
//! N4.3's descriptors (`kernel::file::descrip`), over a table of 19 open files (the "before" a
//! scratch test of `bsd`'s kern_descrip.rs at abfbed96, whose pools were `bsd`'s):
//! - `prim.fd-get`: `fd_getfile(fdp, 3)` then `FRELE`.
//! - `prim.fd-dup-close`: `dup(3)` as the C makes it (`fd_getfile`, `fdalloc`,
//!   `finishdup`) then `close` of the new descriptor (`fdrelease`).
//! - `fd.copy-20`: `fdcopy` of the table then its last handle dropped (LZ: `fdcopy` +
//!   `fdfree`).
//! - `fd.prepforexec-20`: `fdprepforexec` over the 19 descriptors, none close-on-exec.
//! - `prim.vn-read-offset`: `vn_read`'s use of the offset: `foffset(fp)` read, then the
//!   update `f_offset += n` under `f_mtx` (N4.3 review S3: the read takes no `f_mtx`, the
//!   update one section, as the C's).
//! - `prim.mutexed`: a `hal::Mutexed` taken and released (`fd_fplock`'s cost on these
//!   doubles; LZ's `mtx_enter`/`mtx_leave` over `bsd`'s was 3.0 ns in the same run as the
//!   "before").
//! - `prim.mplock`: the ticket lock of `kernel_lock` (`hal::sync::klock::MpLock`, a value of the
//!   bench's own: the host's kernel lock is a per-thread double) taken and released
//!   (`__mp_lock` + `__mp_unlock`).
//!
//! N4.5b's signals (`kernel::sig`; the "before" a scratch test of `bsd`'s kern_sig.rs at
//! 14a259df, the LZ shape):
//! - `sig.sigactsinit`: `fork1`'s copy of the parent's actions (`sigactsinit`), then its
//!   drop (LZ: `sigactsinit` + `sigactsfree`).
//! - `sig.ptsignal-pending`: a thread signal (`SIGUSR1`, default action) to a thread that is
//!   not running, which leaves it pending; the pending set then cleared.
//! - `sig.userret-empty`: `userret` of a thread with nothing pending (every return to user
//!   mode).
//!
//! N4.6b's sysctl core (`kernel::base::sysctl`; not a decision-43 hot path, BRIEF-N4.6 G6: the
//! numbers show what the registry and the dispatcher cost over the user-copy double):
//! - `prim.copyout-int`: one `int` copied out through the kernel's user-copy double (the
//!   floor every `sysctl.*` op below pays at least once).
//! - `sysctl.rdint`: `sysctl_rdint` of a 4-byte buffer.
//! - `sysctl.kern-ostype`: `kern_sysctl` of `KERN_OSTYPE`, a registered leaf (one slot
//!   load, one vtable call) into a 32-byte buffer: `sysctl_rdstring`'s two copies.
//! - `sysctl.kern-proc-pid`: `sysctl_doproc` of `KERN_PROC_PID` of one process among the
//!   bench's, one 648-byte `kinfo_proc` filled and copied out, under the kernel lock's
//!   reader (what `sysctl_vslock` gives the C).
//!
//! N8.9b's exec (`kernel::proc::exec`; the "before" of each is `bsd`'s `legacy_sec` bench at the
//! parent commit, over `bsd`'s kern_exec.rs and exec_elf.rs and its own malloc(9), where these
//! run over the doubles'):
//! - `exec.args-64`: `copyargs` of 64 arguments and 16 environment strings (8 bytes each and
//!   their NULs, already in the kernel buffer) onto a stack in the double's user memory:
//!   `argc`, the two vectors with their NULL ends, the strings, each through `copyout` and
//!   `copyoutstr`. The C (`kern_exec.c`, `copyargs`): one `copyout` per pointer and one
//!   `copyoutstr` per string, no allocation. It is not the copy in from the caller
//!   (`copy_strings`).
//! - `exec.elf-makecmds`: a package for a small static PIE (`exec_elf::testelf::static_pie`,
//!   11 program headers), its header copied in, `exec_elf_makecmds` over the image, the package
//!   dropped: what `check_exec` does for a program between the open and the limits. The C
//!   (`exec_elf.c`): the program headers read twice (the loader's and the notes'), a note, a
//!   dynamic section and a pin table read once, seven allocations and nine vmcmds in the
//!   package's own array. Not to be read against its "before": the doubles' malloc(9) gives
//!   every allocation a fresh page and never uses one again, so the seven allocations cost
//!   more here than the loader's own work.
//!
//! The test glue's hooks are the kernel's doubles (`kernel::test_file_glue!`), with their
//! record of `knote_fdclose` turned off.

#![forbid(unsafe_code)]

use std::boxed::Box;
use std::hint::black_box;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};
use std::vec::Vec;

use hal::mem::pool::{PoolBackend, RawPool};
use hal::sync::klock;
use kernel::file::descrip::{
    falloc, fd_getfile, fdalloc, fdcopy, fdinit, fdinsert, fdplock, fdprepforexec, fdrelease,
    filedesc_init, finishdup,
};
use kernel::file::{DTYPE_PIPE, File, FileOps, foffset};
use kernel::proc::cred::{CredRef, Ucred, crdup};
use kernel::proc::exec::{ExecPackage, copyargs, testimage};
use kernel::proc::exec_elf::{exec_elf_makecmds, testelf};
use kernel::proc::resource::{self, PlimitRef, RLIMIT_NOFILE, RLIMIT_STACK};
use kernel::proc::{self, ProcGlue, ProcTables, Process, Session};
use kernel::testutil;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::Off;
use sysdefs::base::types::Pid;
use sysdefs::proc::exec::PsStrings;

// ---------------------------------------------------------------------------------------
// The harness (vm.rs's).

/// One bench: its name, the ops one call of `f` makes, and `f`, which returns the time of
/// the part it measures (all of it, or a phase).
struct Bench<'a> {
    name: &'static str,
    ops: usize,
    f: Box<dyn FnMut() -> Duration + 'a>,
}

/// The calls of a primitive per timed call.
const PRIM: usize = 1000;

/// The arguments and environment strings of `exec.args-64`.
const ARGS: usize = 64;
const ENVS: usize = 16;

/// The new stack of `exec.args-64` in the host double's user memory.
const STACK: usize = testutil::USER_BASE + 0x1_0000;

/// Times `PRIM` calls of `f`.
fn prim(mut f: impl FnMut()) -> impl FnMut() -> Duration {
    move || {
        let t = Instant::now();
        for _ in 0..PRIM {
            f();
        }
        t.elapsed()
    }
}

/// ns per op of `reps` repetitions of about `target` of wall time each (after a
/// calibration that is the warm-up): min, median, max, and the calls per repetition.
fn measure(b: &mut Bench<'_>, reps: usize, target: Duration) -> (f64, f64, f64, usize) {
    let mut calls = 1usize;
    loop {
        let t = Instant::now();
        for _ in 0..calls {
            black_box((b.f)());
        }
        let wall = t.elapsed();
        if wall >= target / 4 || calls >= 1 << 24 {
            let per = wall.as_secs_f64() / calls as f64;
            calls = ((target.as_secs_f64() / per.max(1e-9)) as usize).max(3);
            break;
        }
        calls *= 4;
    }
    let mut v = Vec::with_capacity(reps);
    for _ in 0..reps {
        let mut t = Duration::ZERO;
        for _ in 0..calls {
            t += (b.f)();
        }
        v.push(t.as_nanos() as f64 / (calls * b.ops) as f64);
    }
    v.sort_by(f64::total_cmp);
    (v[0], v[v.len() / 2], v[v.len() - 1], calls)
}

// ---------------------------------------------------------------------------------------
// A pool backend that recycles its items (vm.rs's), registered before the doubles: the
// doubles' pool hands out a fresh zeroed page per item and never takes one back, which
// would time the host's page allocator and page faults, not extent(9). The ops below that
// take pool items (extent.alloc-free's descriptors) get them from here.

/// A page of the host.
const PAGE: usize = 4096;

/// A free list of items of one size, as addresses (the provenance exposed when they were
/// carved or given back).
struct FreeList {
    stride: usize,
    free: Mutex<Vec<usize>>,
}

impl FreeList {
    const fn new(stride: usize) -> Self {
        Self {
            stride,
            free: Mutex::new(Vec::new()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Vec<usize>> {
        self.free
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// An item: one given back, or a fresh slab carved into items.
    fn get(&self) -> Option<NonNull<u8>> {
        let mut free = self.lock();
        if free.is_empty() {
            let per = (64 * 1024 / self.stride).max(1);
            let mut rest: &'static mut [u8] = fresh(per * self.stride);
            while rest.len() >= self.stride {
                let (item, tail) = rest.split_at_mut(self.stride);
                free.push(
                    NonNull::from(item)
                        .cast::<u8>()
                        .as_ptr()
                        .expose_provenance(),
                );
                rest = tail;
            }
        }
        let addr = free.pop()?;
        NonNull::new(std::ptr::with_exposed_provenance_mut::<u8>(addr))
    }

    fn put(&self, item: NonNull<u8>) {
        self.lock().push(item.as_ptr().expose_provenance());
    }
}

/// `len` bytes of fresh, zeroed, page-aligned memory, leaked.
fn fresh(len: usize) -> &'static mut [u8] {
    // A byte block one page longer, cut at its first page boundary.
    let block: &'static mut [u8] = vec![0u8; len + PAGE].leak();
    let skip = block.as_ptr().addr().next_multiple_of(PAGE) - block.as_ptr().addr();
    let (_, tail) = block.split_at_mut(skip);
    let (run, _) = tail.split_at_mut(len);
    run
}

/// One pool of the recycling double.
struct BenchPool {
    items: FreeList,
    size: usize,
    nout: AtomicU64,
}

impl RawPool for BenchPool {
    fn get(&self, _flags: i32) -> Option<(NonNull<u8>, usize)> {
        let p = self.items.get()?;
        self.nout.fetch_add(1, Ordering::Relaxed);
        Some((p, self.size))
    }

    fn put(&self, item: NonNull<u8>) {
        self.nout.fetch_sub(1, Ordering::Relaxed);
        self.items.put(item);
    }

    fn nout(&self) -> u64 {
        self.nout.load(Ordering::Relaxed)
    }

    fn size(&self) -> usize {
        self.size
    }

    fn set_hiwat(&self, _n: u32) {}

    fn cache_init(&self) {}
}

/// The recycling pool backend.
struct BenchPools;

impl PoolBackend for BenchPools {
    fn create(
        &self,
        size: usize,
        align: usize,
        _ipl: i32,
        _flags: i32,
        _wchan: &'static str,
    ) -> Option<&'static dyn RawPool> {
        if align > PAGE {
            return None;
        }
        let size = size.max(1);
        let stride = size.next_multiple_of(align.max(16));
        Some(Box::leak(Box::new(BenchPool {
            items: FreeList::new(stride),
            size,
            nout: AtomicU64::new(0),
        })))
    }
}

static BENCH_POOLS: BenchPools = BenchPools;

// ---------------------------------------------------------------------------------------
// timeout(9).

// ---------------------------------------------------------------------------------------
// The processes' glue of this bench: no member of bsd's.

/// The bench's glue.
pub struct BenchGlue;

kernel::proc_glue_links!(BenchGlue);
kernel::test_file_glue!(BenchFiles, BenchGlue);

static TABLES: ProcTables<BenchGlue> = ProcTables::new();
static SCHED: kernel::sched::SchedTables<BenchGlue> = kernel::sched::SchedTables::new();

impl ProcGlue for BenchGlue {
    type ProcessG = ();
    type ThreadG = ();
    type PgrpG = ();
    type SessionG = ();
    type FileGlue = BenchFiles;
    kernel::proc_glue_link_types!();

    fn tables() -> &'static ProcTables<Self> {
        &TABLES
    }

    fn sched() -> &'static kernel::sched::SchedTables<Self> {
        &SCHED
    }

    fn session_hangup(_sess: &Session<Self>) {}
    fn session_placed(_sess: &Session<Self>) {}
    fn session_destroy(_sess: &Session<Self>) {}
    fn with_curproc<R>(f: impl FnOnce(Option<&proc::Thread<Self>>) -> R) -> R {
        f(None)
    }
    fn exit1(_p: &proc::Thread<Self>, _xexit: i32, xsig: i32, _flags: i32) -> ! {
        std::panic!("exit1 in a bench (signal {xsig})")
    }
    fn pledge_fail(_p: &proc::Thread<Self>, error: Errno, _code: u64) -> Errno {
        error
    }
    fn pledge_syscall(_p: &proc::Thread<Self>, _code: i32) -> Result<(), (Errno, u64)> {
        Ok(())
    }
    fn pledge_sysctl(_p: &proc::Thread<Self>, _mib: &[i32], _new: usize) -> Result<(), Errno> {
        Ok(())
    }
    fn pledge_adjtime(_p: &proc::Thread<Self>, _delta: usize) -> Result<(), Errno> {
        Ok(())
    }
    fn pledge_recvfd(
        _p: &proc::Thread<Self>,
        _fp: &kernel::file::File<Self::FileGlue>,
    ) -> Result<(), Errno> {
        Ok(())
    }
    fn pledge_sendfd(
        _p: &proc::Thread<Self>,
        _fp: &kernel::file::File<Self::FileGlue>,
    ) -> Result<(), Errno> {
        Ok(())
    }
    fn pledge_protexec(
        _p: &proc::Thread<Self>,
        _prot: kernel::vm::types::VmProt,
    ) -> Result<(), Errno> {
        Ok(())
    }
    /// The test glue keeps no interval timers: nothing is set, the old value stays zero.
    fn setitimer(
        _which: i32,
        _itv: Option<&kernel::time::Itimerval>,
        _olditv: Option<&mut kernel::time::Itimerval>,
    ) {
    }
    /// No per-CPU slice start: the uptime itself (no running part).
    fn spc_runtime() -> kernel::time::clock::Timespec {
        kernel::time::tc::nanouptime()
    }
    fn process_ref(pr: &Process<Self>) -> proc::ProcessRef<Self> {
        match hal::mem::pool::PoolArc::from_ref(pr) {
            Some(a) => proc::StaticOrPooled::Pooled(a),
            None => std::process::exit(1),
        }
    }
}

/// The bench's files' operations: nothing is read or written through them.
struct BenchOps;

impl FileOps<BenchFiles> for BenchOps {
    fn read(
        &self,
        _: &File<BenchFiles>,
        _: &mut kernel::file::uio::Uio<'_, BenchGlue>,
        _: i32,
    ) -> Result<(), Errno> {
        Ok(())
    }
    fn write(
        &self,
        _: &File<BenchFiles>,
        _: &mut kernel::file::uio::Uio<'_, BenchGlue>,
        _: i32,
    ) -> Result<(), Errno> {
        Ok(())
    }
    fn ioctl(
        &self,
        _: &File<BenchFiles>,
        _: u64,
        _: &mut [u8],
        _: &proc::Thread<BenchGlue>,
    ) -> Result<(), Errno> {
        Err(Errno::ENOTTY)
    }
    fn kqfilter(
        &self,
        _: &File<BenchFiles>,
        _: &kernel::file::event::Knote<BenchGlue>,
    ) -> Result<(), Errno> {
        Err(Errno::EINVAL)
    }
    fn stat(
        &self,
        _: &File<BenchFiles>,
        _: &mut sysdefs::file::stat::Stat,
        _: &proc::Thread<BenchGlue>,
    ) -> Result<(), Errno> {
        Ok(())
    }
    fn close(
        &self,
        _: &File<BenchFiles>,
        _: Option<&proc::Thread<BenchGlue>>,
    ) -> Result<(), Errno> {
        Ok(())
    }
    fn seek(
        &self,
        _: &File<BenchFiles>,
        _: &mut Off,
        _: i32,
        _: &proc::Thread<BenchGlue>,
    ) -> Result<(), Errno> {
        Err(Errno::ESPIPE)
    }
}

static BENCH_OPS: BenchOps = BenchOps;

fn ids(uid: u32) -> CredRef {
    let mut c = Ucred::new();
    c.cr_uid.set(uid);
    CredRef::new(c)
}

fn main() {
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| a != "--bench")
        .collect();
    let _ = hal::bridges::register_pool_backend(&BENCH_POOLS);
    testutil::install();
    klock::kernel_lock();
    proc::procinit::<BenchGlue>(1024, 1024);

    let pr = proc::process_alloc::<BenchGlue>(42, ());
    let a = ids(1000);
    let b = ids(1001);
    drop(pr.set_ucred(a.clone()));
    let mut lim = resource::lim_startup(7030, 1 << 30, 4096);
    lim.pl_rlimit[RLIMIT_STACK].rlim_cur = kernel::vm::glue::default_limits().stack.0;
    drop(pr.set_limit(PlimitRef::new(lim)));
    let t = proc::thread_alloc::<BenchGlue>(&pr, ());
    drop(t.set_cred(pr.ucred()));
    // N4.3: a table of 19 open files (descriptors 0..18).
    let _ = filedesc_init::<BenchFiles>();
    testutil::set_test_maxfiles(4096);
    testutil::set_file_log(false);
    pr.set_fd(fdinit());
    for _ in 0..19 {
        let mut g = fdplock(t.fd());
        let Ok((fp, fd)) = falloc(&t, &mut g) else {
            eprintln!("bench: falloc failed");
            std::process::exit(1);
        };
        fp.install(DTYPE_PIPE, &BENCH_OPS, testutil::TestFileData::default());
        fdinsert(&mut g, fd, 0, &fp);
        drop(g);
        let _ = fp.frele(Some(&t));
    }
    let other = proc::process_alloc::<BenchGlue>(4242, ());
    let pid: Pid = 4242;
    let joined = proc::process_alloc::<BenchGlue>(43, ());
    {
        let mut g = joined.ps_mtx.lock();
        for i in 0..8 {
            let b = proc::thread_alloc::<BenchGlue>(&joined, ());
            b.p_tid.set(100_000 + i);
            joined.join_locked(&mut g, b.as_pin());
            joined.insert_box_locked(&mut g, b);
        }
    }
    let leaver = std::cell::Cell::new(Some(proc::thread_alloc::<BenchGlue>(&joined, ())));
    // The joining thread's order number, as `exit1` reads it from the thread (`p_seq`).
    let next_seq = std::cell::Cell::new(8u64);

    let mainpr = proc::process_alloc::<BenchGlue>(44, ());
    let main = std::cell::Cell::new(Some(proc::thread_alloc::<BenchGlue>(&mainpr, ())));

    // N8.9b: the kernel buffer of exec.args-64, 80 strings of 8 bytes and their NULs, its
    // stack in the double's user memory, and the program of exec.elf-makecmds.
    let mut argbuf = Vec::new();
    for i in 0..ARGS + ENVS {
        argbuf.extend_from_slice(format!("arg{i:05}\0").as_bytes());
    }
    let mut arginfo = PsStrings {
        ps_nargvstr: ARGS as i32,
        ps_nenvstr: ENVS as i32,
        ..PsStrings::default()
    };

    let mut benches: Vec<Bench<'_>> = Vec::new();
    benches.push(Bench {
        name: "prim.cred-copy",
        ops: PRIM,
        f: Box::new(prim(|| drop(black_box(crdup(&a))))),
    });
    benches.push(Bench {
        name: "prim.cred-ref",
        ops: PRIM,
        f: Box::new(prim(|| drop(black_box(t.cred_ref())))),
    });
    let flip = std::cell::Cell::new(false);
    benches.push(Bench {
        name: "prim.cred-refresh",
        ops: PRIM,
        f: Box::new(prim(|| {
            flip.set(!flip.get());
            drop(pr.set_ucred(if flip.get() { b.clone() } else { a.clone() }));
            t.refresh_cred();
        })),
    });
    let t2 = &t;
    benches.push(Bench {
        name: "prim.getuid",
        ops: PRIM,
        f: Box::new(prim(|| {
            black_box(t2.ucred().cr_uid.get());
        })),
    });
    benches.push(Bench {
        name: "prim.lim-read",
        ops: PRIM,
        f: Box::new(prim(|| {
            black_box(t2.lim_cur(RLIMIT_NOFILE));
        })),
    });
    benches.push(Bench {
        name: "proc.list-insert-remove",
        ops: PRIM,
        f: Box::new(prim(|| {
            let tb = BenchGlue::tables();
            let mut w = klock::witness();
            tb.allprocess.insert_head(&mut w, other.as_pin());
            tb.pidhash(pid).insert_head(&mut w, other.as_pin());
            tb.pidhash(pid).remove(&mut w, &other);
            tb.allprocess.remove(&mut w, &other);
        })),
    });

    benches.push(Bench {
        name: "proc.thread-join-leave",
        ops: PRIM,
        f: Box::new(prim(|| {
            let Some(b) = leaver.take() else {
                return;
            };
            b.p_tid.set(100_100);
            let mut g = joined.ps_mtx.lock();
            joined.join_locked(&mut g, b.as_pin());
            joined.insert_box_locked(&mut g, b);
            let seq = next_seq.get();
            next_seq.set(seq + 1);
            let b = joined.take_box_locked(&mut g, seq);
            if let Some(b) = &b {
                joined.leave_locked(&mut g, b);
            }
            leaver.set(b);
        })),
    });

    // N4.6a: a main thread joins and leaves through its process's slot (fork1's
    // set_main_locked, exit1's leave, process_zap's take): no tree insert, no search.
    benches.push(Bench {
        name: "prim.main-thread",
        ops: PRIM,
        f: Box::new(prim(|| {
            let Some(b) = main.take() else {
                return;
            };
            let mut g = mainpr.ps_mtx.lock();
            mainpr.join_locked(&mut g, b.as_pin());
            mainpr.set_main_locked(&mut g, b);
            black_box(mainpr.main_thread(&g).is_some());
            let b = mainpr.take_main_locked(&mut g);
            if let Some(b) = &b {
                mainpr.leave_locked(&mut g, b);
            }
            main.set(b);
        })),
    });

    let t3 = &t;
    benches.push(Bench {
        name: "prim.fd-get",
        ops: PRIM,
        f: Box::new(prim(|| {
            if let Some(fp) = fd_getfile(t3.fd(), black_box(3)) {
                let _ = fp.frele(Some(t3));
            }
        })),
    });
    benches.push(Bench {
        name: "prim.fd-dup-close",
        ops: PRIM,
        f: Box::new(prim(|| {
            let Some(fp) = fd_getfile(t3.fd(), 3) else {
                return;
            };
            let mut g = fdplock(t3.fd());
            let Ok(new) = fdalloc(t3, &mut g, 0) else {
                return;
            };
            let _ = finishdup(t3, g, fp, 3, new, 0);
            let _ = fdrelease(t3, fdplock(t3.fd()), new);
        })),
    });
    let mtx = hal::sync::mutex::Mutexed::new(hal::cpu::intr::mpfloor(), 0u32);
    benches.push(Bench {
        name: "prim.mutexed",
        ops: PRIM,
        f: Box::new(prim(|| *black_box(&mtx).lock() += 1)),
    });
    let mpl: &'static hal::sync::klock::MpLock =
        Box::leak(Box::new(hal::sync::klock::MpLock::new()));
    benches.push(Bench {
        name: "prim.mplock",
        ops: PRIM,
        f: Box::new(prim(|| {
            let l = black_box(mpl);
            l.lock();
            l.unlock();
        })),
    });
    let Some(fpo) = fd_getfile(t3.fd(), 3) else {
        eprintln!("bench: no descriptor 3");
        std::process::exit(1);
    };
    let fpo: &'static _ = Box::leak(Box::new(fpo));
    benches.push(Bench {
        name: "prim.vn-read-offset",
        ops: PRIM,
        f: Box::new(prim(|| {
            black_box(foffset(fpo));
            fpo.advance_offset(black_box(1));
        })),
    });
    let pr3 = &pr;
    benches.push(Bench {
        name: "fd.copy-20",
        ops: PRIM,
        f: Box::new(prim(|| drop(black_box(fdcopy(pr3))))),
    });
    benches.push(Bench {
        name: "fd.prepforexec-20",
        ops: PRIM,
        f: Box::new(prim(|| fdprepforexec(t3))),
    });

    // N4.5b: the signals' paths over a process with its actions and a thread not running.
    kernel::sig::test_sigacts(&pr);
    let st: &'static proc::Thread<BenchGlue> =
        Box::leak(Box::new(proc::thread_alloc::<BenchGlue>(&pr, ())));
    let sp = hal::ds::pin::pin_static(st);
    let pr4 = &pr;
    benches.push(Bench {
        name: "sig.sigactsinit",
        ops: PRIM,
        f: Box::new(prim(|| {
            drop(black_box(kernel::sig::sigacts_copy(pr4, pr4)))
        })),
    });
    benches.push(Bench {
        name: "sig.ptsignal-pending",
        ops: PRIM,
        f: Box::new(prim(|| {
            kernel::sig::ptsignal(
                sp,
                black_box(sysdefs::sig::signal::SIGUSR1),
                kernel::sig::SignalType::STHREAD,
            );
            st.p_siglist.store(0, Ordering::Relaxed);
        })),
    });
    benches.push(Bench {
        name: "sig.userret-empty",
        ops: PRIM,
        f: Box::new(prim(|| kernel::sig::userret(black_box(sp)))),
    });

    // N4.6b: the sysctl core. A process in a session of its own, with its main thread, on
    // the lists (pid 4545), and a registered leaf.
    let listed = proc::process_alloc::<BenchGlue>(4545, ());
    drop(listed.set_ucred(ids(1000)));
    proc::enternewpgrp(
        &listed,
        proc::pgrp_alloc::<BenchGlue>(()),
        Some(proc::session_alloc::<BenchGlue>(())),
    );
    {
        let tb = BenchGlue::tables();
        let mut w = klock::witness();
        tb.allprocess.insert_head(&mut w, listed.as_pin());
        tb.pidhash(4545).insert_head(&mut w, listed.as_pin());
    }
    {
        let lt = proc::thread_alloc::<BenchGlue>(&listed, ());
        drop(lt.set_cred(listed.ucred()));
        let mut g = listed.ps_mtx.lock();
        listed.join_locked(&mut g, lt.as_pin());
        listed.set_main_locked(&mut g, lt);
    }
    static OSTYPE: kernel::base::sysctl::RdString = kernel::base::sysctl::RdString(b"EmiBSD");
    let _ = kernel::base::sysctl::register_kern(sysdefs::proc::sysctl::KERN_OSTYPE, &OSTYPE);
    let ubuf = testutil::USER_BASE + 0x7000;
    benches.push(Bench {
        name: "prim.copyout-int",
        ops: PRIM,
        f: Box::new(prim(|| {
            let _ = black_box(hal::user::UserPtr::<i32>::new(ubuf).copyout(&black_box(42)));
        })),
    });
    benches.push(Bench {
        name: "sysctl.rdint",
        ops: PRIM,
        f: Box::new(prim(|| {
            let mut len = 4usize;
            let mut req = kernel::base::sysctl::SysctlReq {
                oldp: ubuf,
                oldlenp: &mut len,
                newp: 0,
                newlen: 0,
            };
            let _ = black_box(kernel::base::sysctl::rdint(&mut req, black_box(42)));
        })),
    });
    benches.push(Bench {
        name: "sysctl.kern-ostype",
        ops: PRIM,
        f: Box::new(prim(|| {
            let mut len = 32usize;
            let mut req = kernel::base::sysctl::SysctlReq {
                oldp: ubuf,
                oldlenp: &mut len,
                newp: 0,
                newlen: 0,
            };
            let _ = black_box(kernel::base::sysctl::kern_sysctl(
                &t,
                &[sysdefs::proc::sysctl::KERN_OSTYPE],
                &mut req,
            ));
        })),
    });
    let kp_size = size_of::<sysdefs::proc::sysctl::KinfoProc>() as i32;
    benches.push(Bench {
        name: "sysctl.kern-proc-pid",
        ops: PRIM,
        f: Box::new(prim(|| {
            let mut len = kp_size as usize;
            let mut req = kernel::base::sysctl::SysctlReq {
                oldp: ubuf,
                oldlenp: &mut len,
                newp: 0,
                newlen: 0,
            };
            let name = [sysdefs::proc::sysctl::KERN_PROC_PID, 4545, kp_size, 1];
            let _ = black_box(kernel::base::sysctl::sysctl_doproc(&t, &name, &mut req));
        })),
    });

    // N8.9b's exec: see the module's docs.
    benches.push(Bench {
        name: "exec.args-64",
        ops: PRIM,
        f: Box::new(prim(|| {
            if copyargs(&mut arginfo, STACK, black_box(&argbuf)).is_err() {
                eprintln!("bench: copyargs failed");
                std::process::exit(1);
            }
        })),
    });
    testimage::set(&testelf::static_pie().bytes());
    benches.push(Bench {
        name: "exec.elf-makecmds",
        ops: PRIM,
        f: Box::new(prim(|| {
            let made = ExecPackage::new(b"bench").and_then(|mut pack| {
                pack.set_test_image();
                exec_elf_makecmds(&t, &mut pack)?;
                black_box(&pack);
                Ok(())
            });
            if let Err(e) = made {
                eprintln!("bench: the static PIE refused: {e:?}");
                std::process::exit(1);
            }
        })),
    });

    let reps = 7;
    let target = Duration::from_millis(300);
    println!("# bench min median max ns/op, spread (max-min)/median, calls/rep, reps {reps}");
    for bench in benches.iter_mut() {
        if !args.is_empty() && !args.iter().any(|x| x == bench.name) {
            continue;
        }
        let (min, med, max, calls) = measure(bench, reps, target);
        println!(
            "{:<30} {:>12.1} {:>12.1} {:>12.1} {:>6.1}% {:>8}",
            bench.name,
            min,
            med,
            max,
            (max - min) / med * 100.0,
            calls
        );
    }
    std::process::exit(0);
}
/* </CODE> */

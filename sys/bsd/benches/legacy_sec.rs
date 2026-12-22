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
//! Host microbenchmark of pledge(2) (decision 43; U16, N8.0c): what `pledge_syscall` costs
//! over bsd's `kern_pledge`, on host memory and the kernel crate's doubles. Never part of a
//! kernel image; it measures and changes nothing. This row is N8's "before": the lane that
//! moves pledge out of `bsd` deletes it here and writes the same op name over the kernel's
//! shape in `sys/kernel/benches/`, as N8.9b did with exec's rows (`proc.rs`, `fs.rs`) and
//! N8.9a with unveil's `namei.unveil-3` (`fs.rs`).
//!
//! `cargo bench -p bsd --bench legacy_sec` (release: the `bench` profile) or with
//! `--profile dev`. Arguments: `list`; the names of the benches to run (all by default).
//!
//! The world, in the order of bsd's host tests of the file: the page system, malloc(9), the
//! lock objects (`rw_obj_init`) and the anonymous objects (`uao_init`), the kernel lock taken
//! for the run, `procinit`, `filedesc_init`; a process of its own (pid 1, root's credentials,
//! `limit0` from `lim_startup`, a descriptor table, one thread), `curproc`. The system calls
//! are called as the system call layer calls them, their strings in the host double's user
//! memory.
//!
//! What an op is, and its cost against the C:
//! - `pledge.syscall-check`: `pledge_syscall(p, SYS_read, &mut tval)` for a process that
//!   called `pledge("stdio rpath", NULL)` through `sys_pledge`; `socket(2)`'s refusal
//!   (`EPERM` through the mask) is checked once outside the loop. The C
//!   (`kern_pledge.c:537-554`): one array index into `pledge_syscalls[]`, one read of
//!   `ps_pledge` into `p_pledge` and a mask. The op is about a nanosecond, so the rows print
//!   three decimals and the close compares this row in absolute ns, not in per cent.

#![forbid(unsafe_code)]

use std::boxed::Box;
use std::hint::black_box;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use std::vec::Vec;

use bsd::kern::kern_descrip::filedesc_init;
use bsd::kern::kern_malloc::kmeminit;
use bsd::kern::kern_pledge::{pledge_syscall, sys_pledge};
use bsd::kern::kern_resource::lim_startup;
use bsd::kern::proc_glue::{BsdProcessG, BsdThreadG, procinit};
use bsd::kern::vm_bsd::{uvm_page_init, uvm_page_physload};
use bsd::machine::cons::consinit;
use bsd::machine::pmap::Pmap;
use bsd::machine::{Cpu, Machine};
use bsd::sys::param::{PAGE_MASK, PAGE_SIZE};
use bsd::sys::proc::{Proc, ProcExt, Process};
use bsd::sys::resourcevar::{Plimit, PlimitRef};
use bsd::sys::systm::{PHYSMEM, SysArgs, kernel_lock};
use bsd::sys::types::{Register, Vaddr};
use hal::user::UserPtr;
use hal::vm::param::atop;
use hal::vm::uvmexp::UVMEXP;
use kernel::proc::cred::crget;
use kernel::testutil::USER_BASE;
use sysdefs::proc::syscall::{SYS_read, SYS_socket};

/// Ops per measurement of `pledge.syscall-check` (a few nanoseconds each).
const OPS_PLEDGE: usize = 10_000_000;

/// Repetitions per bench.
const REPS: usize = 7;

/// The host memory loaded as the physical memory.
const BLOCK_BYTES: usize = 32 << 20;

/// ns per op of `REPS` repetitions of `f` (which returns the time of `ops` ops): min, median,
/// max.
fn measure(ops: usize, mut f: impl FnMut() -> Duration) -> (f64, f64, f64) {
    black_box(f());
    let mut v: Vec<f64> = (0..REPS)
        .map(|_| f().as_nanos() as f64 / ops as f64)
        .collect();
    v.sort_by(f64::total_cmp);
    (v[0], v[v.len() / 2], v[v.len() - 1])
}

/// Stops the run with `why`.
fn fail(why: &str) -> ! {
    eprintln!("legacy_sec: {why}");
    std::process::exit(1);
}

/// A block of host memory as the physical memory, the page system, `kmeminit`, the lock
/// objects and the anonymous objects, as bsd's host tests bring them up
/// (`setup_real_memory`), once for the process.
fn host_memory() {
    kernel::testutil::install();
    UVMEXP.pagesize.store(PAGE_SIZE as i32, Ordering::Relaxed);
    kernel::vm::page::uvm_setpagesize();
    let block: &'static mut [u8] = std::vec![0u8; BLOCK_BYTES + PAGE_SIZE].leak();
    let base = (block.as_ptr() as usize + PAGE_MASK) & !PAGE_MASK;
    let (start, end) = (atop(base), atop(base + BLOCK_BYTES));
    uvm_page_physload(start, end, start, end, 0);
    PHYSMEM.store(end - start, Ordering::Relaxed);
    let (mut s, mut e) = (Vaddr::new(0), Vaddr::new(0));
    uvm_page_init(&mut s, &mut e);
    <Machine as Pmap>::pmap_bootstrap_lazy();
    kmeminit();
    consinit();
    // The lock objects (`main`'s `rw_obj_init`) and the anonymous objects' pool
    // (`uvm_km_init`'s `uao_init`), as `main` makes them.
    if hal::sync::rwlock::init_shared().is_err() {
        fail("rw_obj_init");
    }
    if kernel::vm::aobj::uao_init().is_err() {
        fail("uao_init");
    }
}

/// `s` and a NUL in the host double's user memory, in slot `slot` of 2 KiB at
/// `USER_BASE + 0xc000`, where the kernel's `copyinstr` reads a system call's strings; the
/// user address.
fn user_str(slot: usize, s: &[u8]) -> Register {
    let addr = USER_BASE + 0xc000 + slot * 2048;
    let mut b = s.to_vec();
    b.push(0);
    if UserPtr::<u8>::new(addr).copyout_slice(&b).is_err() {
        fail("the double's user memory");
    }
    addr as Register
}

/// A system call `f(p, args)`, stopping the run on an error.
fn syscall(
    what: &str,
    f: fn(&Proc, &SysArgs, &mut [Register; 2]) -> Result<(), sysdefs::base::errno::Errno>,
    p: &Proc,
    args: &[Register],
) -> Register {
    let mut v: SysArgs = [0; 6];
    v[..args.len()].copy_from_slice(args);
    let mut retval = [0; 2];
    if let Err(e) = f(p, &v, &mut retval) {
        fail(&std::format!("{what}: {e:?}"));
    }
    retval[0]
}

/// The thread of a process of its own (pid 1, root's credentials, `limit0`, a descriptor
/// table, one thread), made `curproc`; leaked, it lives for the run.
fn thread() -> &'static Proc {
    let pr: &'static Process = Box::leak(Box::new(Process::new(1, BsdProcessG::new())));
    let p: &'static Proc = Box::leak(Box::new(Proc::new_static(pr, BsdThreadG::new())));
    p.place();
    p.p_self.set(Some(p));
    pr.set_main_static(hal::ds::pin::pin_static(p));
    drop(p.set_cred(crget()));
    drop(pr.set_ucred(crget()));
    pr.set_fd(kernel::file::descrip::fdinit());
    // `limit0`, as `main` gives process 0 (`lim_startup`): `fdalloc` reads `RLIMIT_NOFILE`.
    let mut limit0 = Plimit::new();
    lim_startup(&mut limit0);
    let _ = pr.set_limit(PlimitRef::new(limit0));
    p.p_limit.clear();
    pr.ps_threadcnt.set(1);
    Machine::set_curproc(Machine::curcpu(), Some(p));
    p
}

fn main() {
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| a != "--bench")
        .collect();
    let names = ["pledge.syscall-check"];
    if args.first().map(String::as_str) == Some("list") {
        for n in names {
            println!("{n}");
        }
        return;
    }
    let wanted = |n: &str| args.is_empty() || args.iter().any(|a| a == n);

    host_memory();
    kernel_lock();
    procinit();
    filedesc_init();

    // The pledged process: pledge("stdio rpath", NULL).
    let pp = thread();
    syscall("pledge", sys_pledge, pp, &[user_str(0, b"stdio rpath"), 0]);
    let mut tval = 0u64;
    if pledge_syscall(pp, SYS_read, &mut tval).is_err() {
        fail("read(2) refused under stdio");
    }
    // The mask path refuses too: socket(2) needs inet, unix or dns.
    if pledge_syscall(pp, SYS_socket, &mut tval) != Err(sysdefs::base::errno::Errno::EPERM)
        || tval == 0
    {
        fail("socket(2) allowed under stdio rpath");
    }

    println!("# bench min median max ns/op, spread (max-min)/median, reps {REPS}");
    let report = |name: &str, (min, med, max): (f64, f64, f64)| {
        println!(
            "{:<30} {:>12.3} {:>12.3} {:>12.3} {:>6.1}%",
            name,
            min,
            med,
            max,
            (max - min) / med * 100.0
        );
    };

    if wanted(names[0]) {
        let r = measure(OPS_PLEDGE, || {
            let t = Instant::now();
            for _ in 0..OPS_PLEDGE {
                black_box(pledge_syscall(pp, black_box(SYS_read), &mut tval)).ok();
            }
            t.elapsed()
        });
        report(names[0], r);
    }
}
/* </CODE> */

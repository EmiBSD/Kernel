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
//! Host microbenchmarks of pledge(2), unveil(2) and exec's argument copy (decision 43; U16,
//! N8.0c): what `pledge_syscall`, the unveil checks of a path lookup and `copyargs` cost
//! over bsd's `kern_pledge`, `kern_unveil` and `kern_exec`, the kernel's tmpfs as the root
//! file system, on host memory and the kernel crate's doubles. Never part of a kernel image;
//! it measures and changes nothing. These rows are N8's "before": the lane that moves each
//! area out of `bsd` deletes its rows here and writes the same op names over the kernel's
//! shape in `sys/kernel/benches/`.
//!
//! `cargo bench -p bsd --bench legacy_sec` (release: the `bench` profile) or with
//! `--profile dev`. Arguments: `list`; the names of the benches to run (all by default).
//!
//! The world, in the order of bsd's host tests of the three files: the page system,
//! malloc(9), the lock objects (`rw_obj_init`) and the anonymous objects (`uao_init`), the
//! kernel lock taken for the run (the VOPs run under it, as the system calls that reach them
//! take it), `procinit`, `filedesc_init`, the device switch, `vfsinit`; two processes of
//! their own (pid 1, root's credentials, `limit0` from `lim_startup`, a descriptor table,
//! one thread), one for the unveil rows and one pledged, the first `curproc`; the kernel's
//! tmpfs mounted and made the root as `main` mounts one (the mount list, the root vnode, the
//! current directory). The system calls are called as the system call layer calls them,
//! their strings in the host double's user memory.
//!
//! What an op is, and its cost against the C:
//! - `pledge.syscall-check`: `pledge_syscall(p, SYS_read, &mut tval)` for a process that
//!   called `pledge("stdio rpath", NULL)` through `sys_pledge`; `socket(2)`'s refusal
//!   (`EPERM` through the mask) is checked once outside the loop. The C
//!   (`kern_pledge.c:537-554`): one array index into `pledge_syscalls[]`, one read of
//!   `ps_pledge` into `p_pledge` and a mask. The op is about a nanosecond, so the rows print
//!   three decimals and the close compares this row in absolute ns, not in per cent.
//! - `namei.unveil-3`: for the relative path `a/b/c` from `/u` (`c` a regular file), with
//!   four unveils (`/x` "rw", `/y` "rwc", `/z` "x" and `/u` "r", in that order, made by
//!   `sys_unveil`), what `namei` asks of unveil for a read, in its order
//!   (`vfs_lookup.c:221-222`, `:583`): `unveil_start_relative` at `/u` and the start
//!   directory's `unveil_check_component` at `/u`, then one `unveil_check_component` per
//!   component before its lookup (at `/u`, `/u/a` and `/u/a/b`: four checks in all, as the
//!   kernel's lookup test counts three for `a/c`, `sys/kernel/fs/lookup.rs:1358-1367`; the
//!   N8.0c brief's "three" missed the start's), then `unveil_check_final` with `c` and its
//!   directory. The vnodes are looked up once, before the unveils, outside the
//!   timed loop, and the `Nameidata` is made once (each op sets its match again). The C
//!   (`kern_unveil.c`): `unveil_lookup` is a linear walk of the process's unveil array for a
//!   vnode with unveils (`/u`, the fourth: four steps) and none for one without
//!   (`v_uvcount == 0`), no allocation.
//! - `exec.args-64`: `copyargs` of 64 arguments and 16 environment strings (8 bytes each and
//!   their NULs, already in the kernel buffer, as `copy_strings` leaves them) onto a stack in
//!   the host double's user memory: `argc`, the two vectors with their NULL ends, the
//!   strings, each through `copyout` and `copyoutstr`. The C (`kern_exec.c`, `copyargs`):
//!   one `copyout` per pointer and one `copyoutstr` per string, no allocation. It is not
//!   `execve`'s copy in of the vectors from the caller (`copy_strings`, private to
//!   `kern_exec.rs`).
//! - `exec.elf-makecmds` (N8.9b): a package for the kernel's small static PIE
//!   (`kernel::proc::exec_elf::testelf::static_pie`, 11 program headers), its header copied
//!   in, `exec_elf_makecmds` over the image, the package given back: what `check_exec` does
//!   for a program between the open and the limits. The C (`exec_elf.c`): the program headers
//!   read twice (the loader's and the notes'), a note, a dynamic section and a pin table read
//!   once, seven allocations and nine vmcmds in the package's own array.

#![forbid(unsafe_code)]

use std::boxed::Box;
use std::hint::black_box;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use std::vec::Vec;

use bsd::kern::exec_elf::exec_elf_makecmds;
use bsd::kern::kern_descrip::{filedesc_init, sys_close};
use bsd::kern::kern_exec::copyargs;
use bsd::kern::kern_malloc::kmeminit;
use bsd::kern::kern_pledge::{pledge_syscall, sys_pledge};
use bsd::kern::kern_resource::lim_startup;
use bsd::kern::kern_unveil::{unveil_check_component, unveil_check_final, unveil_start_relative};
use bsd::kern::proc_glue::{BsdProcessG, BsdThreadG, procinit};
use bsd::kern::vfs_init::{set_rootvnode, vfs_byname, vfsinit};
use bsd::kern::vfs_syscalls::{sys_mkdir, sys_open, sys_unveil};
use bsd::kern::vm_bsd::{uvm_init_limits, uvm_page_init, uvm_page_physload};
use bsd::machine::cons::consinit;
use bsd::machine::pmap::Pmap;
use bsd::machine::{Cpu, Machine};
use bsd::sys::exec::{ExecPackage, PsStrings};
use bsd::sys::namei::{LOOKUP, NiDirp, UNVEIL_READ, namei, ndinit};
use bsd::sys::param::{PAGE_MASK, PAGE_SIZE};
use bsd::sys::proc::{Proc, ProcExt, Process};
use bsd::sys::resourcevar::{Plimit, PlimitRef};
use bsd::sys::systm::{PHYSMEM, SysArgs, kernel_lock};
use bsd::sys::types::{Register, Vaddr};
use bsd::sys::vnode::Vnode;
use hal::user::UserPtr;
use hal::vm::param::atop;
use hal::vm::uvmexp::UVMEXP;
use kernel::fs::mount::{mountlist_insert_tail, vfs_mount_alloc, vfs_unbusy};
use kernel::fs::subr::vref;
use kernel::fs::tmpfs::testtmpfs;
use kernel::fs::tmpfs::tmpfs_vfsops::tmpfs_mount;
use kernel::fs::vops::{VFS_ROOT, vop_unlock};
use kernel::proc::cred::crget;
use kernel::proc::exec_elf::testelf;
use kernel::testutil::USER_BASE;
use sysdefs::file::fcntl::{O_CREAT, O_RDWR};
use sysdefs::proc::syscall::{SYS_read, SYS_socket};

/// Ops per measurement.
const OPS: usize = 1_000_000;

/// Ops per measurement of `pledge.syscall-check` (a few nanoseconds each).
const OPS_PLEDGE: usize = 10_000_000;

/// Ops per measurement of the two rows of exec (about a microsecond or more each).
const OPS_EXEC: usize = 100_000;

/// Repetitions per bench.
const REPS: usize = 7;

/// The host memory loaded as the physical memory.
const BLOCK_BYTES: usize = 32 << 20;

/// The arguments and environment strings of `exec.args-64`.
const ARGS: usize = 64;
const ENVS: usize = 16;

/// The new stack of `exec.args-64` in the host double's user memory.
const STACK: usize = USER_BASE + 0x1_0000;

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
    // (`uvm_km_init`'s `uao_init`): tmpfs keeps its files in anonymous objects.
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
    // `limit0`, as `main` gives process 0 (`lim_startup`, `uvm_init_limits`): `fdalloc` reads
    // `RLIMIT_NOFILE`, the loader `RLIMIT_STACK`.
    let mut limit0 = Plimit::new();
    lim_startup(&mut limit0);
    uvm_init_limits(&mut limit0);
    let _ = pr.set_limit(PlimitRef::new(limit0));
    p.p_limit.clear();
    pr.ps_threadcnt.set(1);
    Machine::set_curproc(Machine::curcpu(), Some(p));
    p
}

/// The kernel's tmpfs (1 MiB as the kernel's fixture, root's, mode 0755) mounted and made the
/// root and `p`'s current directory, as `main` makes the root file system its own.
fn tmpfs_root(p: &'static Proc) {
    let Some(conf) = vfs_byname(b"tmpfs") else {
        fail("no tmpfs in vfsconflist");
    };
    let mp = vfs_mount_alloc(None, conf);
    let mut data = testtmpfs::args(1 << 20, 0, 0, 0o755);
    let mut nd = ndinit(LOOKUP, 0, NiDirp::Sys(b"/"), p);
    let r = tmpfs_mount(mp, b"/", &mut data, &mut nd, p);
    vfs_unbusy(mp);
    if let Err(e) = r {
        fail(&std::format!("tmpfs_mount: {e:?}"));
    }
    mountlist_insert_tail(mp);
    let vp = match VFS_ROOT(mp) {
        Ok(vp) => vp,
        Err(e) => fail(&std::format!("VFS_ROOT: {e:?}")),
    };
    set_rootvnode(Some(vp));
    vref(vp);
    // A fresh table has no current directory: nothing to release.
    let _ = p.fd().replace_cdir(Some(vp));
    let _ = vop_unlock(vp);
}

/// The vnode `path` names (`namei`, a reference kept for the run).
fn lookup(p: &Proc, path: &'static [u8]) -> &'static Vnode {
    let mut nd = ndinit(LOOKUP, 0, NiDirp::Sys(path), p);
    if let Err(e) = namei(&mut nd) {
        fail(&std::format!("namei: {e:?}"));
    }
    match nd.ni_vp {
        Some(vp) => vp,
        None => fail("namei: no vnode"),
    }
}

fn main() {
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| a != "--bench")
        .collect();
    let names = [
        "pledge.syscall-check",
        "namei.unveil-3",
        "exec.args-64",
        "exec.elf-makecmds",
    ];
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
    let _ = kernel::fs::spec::register_devsw::<bsd::kern::proc_glue::BsdProcGlue>(
        &bsd::sys::specdev::BSD_DEVSW,
    );
    vfsinit();
    set_rootvnode(None);

    // The unveil process: the tree /u/a/b/c and /x, /y, /z, the vnodes, then the unveils.
    let up = thread();
    tmpfs_root(up);
    for (slot, dir) in [&b"/u"[..], b"/u/a", b"/u/a/b", b"/x", b"/y", b"/z"]
        .iter()
        .enumerate()
    {
        syscall("mkdir", sys_mkdir, up, &[user_str(slot, dir), 0o755]);
    }
    let fd = syscall(
        "open",
        sys_open,
        up,
        &[
            user_str(6, b"/u/a/b/c"),
            (O_CREAT | O_RDWR) as Register,
            0o644,
        ],
    );
    syscall("close", sys_close, up, &[fd]);
    let u = lookup(up, b"/u");
    let a = lookup(up, b"/u/a");
    let b = lookup(up, b"/u/a/b");
    let c = lookup(up, b"/u/a/b/c");
    for (slot, (path, perms)) in [
        (&b"/x"[..], &b"rw"[..]),
        (b"/y", b"rwc"),
        (b"/z", b"x"),
        (b"/u", b"r"),
    ]
    .into_iter()
    .enumerate()
    {
        syscall(
            "unveil",
            sys_unveil,
            up,
            &[user_str(2 * slot, path), user_str(2 * slot + 1, perms)],
        );
    }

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
    Machine::set_curproc(Machine::curcpu(), Some(up));

    // One lookup's checks first: a/b/c is readable under /u's unveil.
    let mut ni = ndinit(LOOKUP, 0, NiDirp::Sys(b"a/b/c"), up);
    ni.ni_unveil = UNVEIL_READ;
    ni.ni_dvp = Some(b);
    ni.ni_vp = Some(c);
    let unveil_op = |ni: &mut bsd::sys::namei::Nameidata<'_>| {
        // namei's order (`vfs_lookup.c:221-222`, `:583`): the start directory's component
        // after the relative start, then one check per component before its VOP_LOOKUP.
        unveil_start_relative(up, ni, u);
        unveil_check_component(up, ni, u);
        unveil_check_component(up, ni, u);
        unveil_check_component(up, ni, a);
        unveil_check_component(up, ni, b);
        unveil_check_final(up, ni)
    };
    if let Err(e) = unveil_op(&mut ni) {
        fail(&std::format!("a/b/c refused: {e:?}"));
    }

    // The kernel buffer of exec.args-64: 80 strings of 8 bytes and their NULs.
    let mut argbuf = Vec::new();
    for i in 0..ARGS + ENVS {
        argbuf.extend_from_slice(std::format!("arg{i:05}").as_bytes());
        argbuf.push(0);
    }
    let mut pack = ExecPackage::new(b"bench");
    let mut arginfo = PsStrings {
        ps_nargvstr: ARGS as i32,
        ps_nenvstr: ENVS as i32,
        ..PsStrings::default()
    };
    if !copyargs(&mut pack, &mut arginfo, STACK, &argbuf) {
        fail("copyargs failed");
    }

    // The program of exec.elf-makecmds.
    let image = testelf::static_pie().bytes();
    let makecmds = || {
        let mut pack = ExecPackage::new(b"bench");
        pack.ep_image = Some(&image);
        pack.ep_hdrvalid = pack.ep_hdr.len().min(image.len());
        pack.ep_hdr[..pack.ep_hdrvalid].copy_from_slice(&image[..pack.ep_hdrvalid]);
        let error = exec_elf_makecmds(up, &mut pack, None);
        black_box(&pack);
        error
    };
    if let Err(e) = makecmds() {
        fail(&std::format!("the static PIE refused: {e:?}"));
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

    if wanted(names[1]) {
        let mut failed = 0usize;
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                failed += usize::from(unveil_op(black_box(&mut ni)).is_err());
            }
            t.elapsed()
        });
        if failed != 0 {
            fail(&std::format!("{failed} unveil checks refused"));
        }
        report(names[1], r);
    }

    if wanted(names[2]) {
        let mut failed = 0usize;
        let r = measure(OPS_EXEC, || {
            let t = Instant::now();
            for _ in 0..OPS_EXEC {
                failed += usize::from(!copyargs(
                    &mut pack,
                    &mut arginfo,
                    STACK,
                    black_box(&argbuf),
                ));
            }
            t.elapsed()
        });
        if failed != 0 {
            fail(&std::format!("{failed} copyargs failed"));
        }
        report(names[2], r);
    }

    if wanted(names[3]) {
        let mut failed = 0usize;
        let r = measure(OPS_EXEC, || {
            let t = Instant::now();
            for _ in 0..OPS_EXEC {
                failed += usize::from(makecmds().is_err());
            }
            t.elapsed()
        });
        if failed != 0 {
            fail(&std::format!("{failed} programs refused"));
        }
        report(names[3], r);
    }
}
/* </CODE> */

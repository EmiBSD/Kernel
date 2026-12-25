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
//! The virtual memory system calls (`kernel::vm`: `break`, `mmap(2)` and its siblings,
//! `kbind(2)`, `pinsyscalls(2)`). As before decision 52, the address `mmap(2)` and
//! `mquery(2)` return comes back in the `Ok` (the ABI writes it in `rval[0]`): these calls run
//! over return registers of their own, and the trap's are left alone.
//!
//! One function per system call, `abi`'s door into the kernel (decision 52): each takes the
//! system call's number and its arguments, typed as `syscalls.master` declares them and in its
//! order, and runs the kernel's own function through the prologue of every system call
//! ([`super`]'s `run`).

use hal::syscall::{Register, SysResult};
use hal::user::UserPtr;

use sysdefs::base::errno::Errno;
use sysdefs::proc::syscall::{
    SYS_break, SYS_kbind, SYS_madvise, SYS_mimmutable, SYS_minherit, SYS_mlock, SYS_mlockall,
    SYS_mmap, SYS_mprotect, SYS_mquery, SYS_msync, SYS_munlock, SYS_munlockall, SYS_munmap,
    SYS_pinsyscalls,
};

use super::run;
use crate::assert::kpanic;
use crate::kern::Kern;
use crate::proc::Thread;
use crate::vm::map::Vmspace;
use crate::vm::mmap::MmapArgs;

/// `p->p_vmspace` of the running thread, lent to `f`; `panic(9)` for a thread without one,
/// whose null the C would follow.
fn space<R>(p: &Thread<Kern>, f: impl FnOnce(&Vmspace) -> R) -> R {
    p.with_vmspace(|vm| match vm {
        Some(vm) => f(vm),
        None => kpanic(format_args!(
            "thread {} has no address space",
            p.p_tid.get()
        )),
    })
}

/// [`run`] for a call that answers an address: over return registers of its own, the address
/// in the `Ok`.
fn run_addr(
    nr: Register,
    want: i32,
    body: impl FnOnce(&Thread<Kern>) -> Result<usize, Errno>,
) -> Result<usize, i32> {
    let mut rval = [0, 0];
    run(nr, want, &mut rval, |p, rv| {
        rv[0] = body(&p)?.cast_signed();
        Ok(())
    })?;
    Ok(rval[0].cast_unsigned())
}

/// `break(2)`, `obreak`.
pub fn obreak(nr: Register, nsize: usize) -> SysResult {
    run(nr, SYS_break, &mut [0, 0], |p, _| {
        space(&p, |vm| crate::vm::unix::sys_obreak(&p, vm, nsize))
    })
}

/// `mmap(2)`.
pub fn mmap(
    nr: Register,
    addr: usize,
    len: usize,
    prot: i32,
    flags: i32,
    fd: i32,
    pos: i64,
) -> Result<usize, i32> {
    run_addr(nr, SYS_mmap, |p| {
        let a = MmapArgs {
            addr,
            len,
            prot,
            flags,
            fd,
            pos,
        };
        space(&p, |vm| crate::vm::mmap::sys_mmap(p, vm, a))
    })
}

/// `mquery(2)`.
pub fn mquery(
    nr: Register,
    addr: usize,
    len: usize,
    prot: i32,
    flags: i32,
    fd: i32,
    pos: i64,
) -> Result<usize, i32> {
    run_addr(nr, SYS_mquery, |p| {
        let a = MmapArgs {
            addr,
            len,
            prot,
            flags,
            fd,
            pos,
        };
        space(&p, |vm| crate::vm::mmap::sys_mquery(p, vm, a))
    })
}

/// `munmap(2)`.
pub fn munmap(nr: Register, addr: usize, len: usize) -> SysResult {
    run(nr, SYS_munmap, &mut [0, 0], |p, _| {
        space(&p, |vm| crate::vm::mmap::sys_munmap(vm, addr, len))
    })
}

/// `mprotect(2)`.
pub fn mprotect(nr: Register, addr: usize, len: usize, prot: i32) -> SysResult {
    run(nr, SYS_mprotect, &mut [0, 0], |p, _| {
        space(&p, |vm| {
            crate::vm::mmap::sys_mprotect(&p, vm, addr, len, prot)
        })
    })
}

/// `madvise(2)`.
pub fn madvise(nr: Register, addr: usize, len: usize, behav: i32) -> SysResult {
    run(nr, SYS_madvise, &mut [0, 0], |p, _| {
        space(&p, |vm| crate::vm::mmap::sys_madvise(vm, addr, len, behav))
    })
}

/// `kbind(2)`.
pub fn kbind(nr: Register, param: usize, psize: usize, proc_cookie: u64) -> SysResult {
    run(nr, SYS_kbind, &mut [0, 0], |p, _| {
        space(&p, |vm| {
            crate::vm::mmap::sys_kbind(&p, vm, UserPtr::new(param), psize, proc_cookie)
        })
    })
}

/// `pinsyscalls(2)`.
pub fn pinsyscalls(nr: Register, base: usize, len: usize, pins: usize, npins: i32) -> SysResult {
    run(nr, SYS_pinsyscalls, &mut [0, 0], |p, _| {
        space(&p, |vm| {
            crate::vm::mmap::sys_pinsyscalls(&p, vm, base, len, UserPtr::new(pins), npins)
        })
    })
}

/// `mimmutable(2)`.
pub fn mimmutable(nr: Register, addr: usize, len: usize) -> SysResult {
    run(nr, SYS_mimmutable, &mut [0, 0], |p, _| {
        space(&p, |vm| crate::vm::mmap::sys_mimmutable(vm, addr, len))
    })
}

/// `mlock(2)`.
pub fn mlock(nr: Register, addr: usize, len: usize) -> SysResult {
    run(nr, SYS_mlock, &mut [0, 0], |p, _| {
        space(&p, |vm| crate::vm::mmap::sys_mlock(&p, vm, addr, len))
    })
}

/// `munlock(2)`.
pub fn munlock(nr: Register, addr: usize, len: usize) -> SysResult {
    run(nr, SYS_munlock, &mut [0, 0], |p, _| {
        space(&p, |vm| crate::vm::mmap::sys_munlock(vm, addr, len))
    })
}

/// `minherit(2)`.
pub fn minherit(nr: Register, addr: usize, len: usize, inherit: i32) -> SysResult {
    run(nr, SYS_minherit, &mut [0, 0], |p, _| {
        space(&p, |vm| {
            crate::vm::mmap::sys_minherit(vm, addr, len, inherit)
        })
    })
}

/// `msync(2)`.
pub fn msync(nr: Register, addr: usize, len: usize, flags: i32) -> SysResult {
    run(nr, SYS_msync, &mut [0, 0], |p, _| {
        space(&p, |vm| crate::vm::mmap::sys_msync(vm, addr, len, flags))
    })
}

/// `mlockall(2)`.
pub fn mlockall(nr: Register, flags: i32) -> SysResult {
    run(nr, SYS_mlockall, &mut [0, 0], |p, _| {
        space(&p, |vm| crate::vm::mmap::sys_mlockall(&p, vm, flags))
    })
}

/// `munlockall(2)`.
pub fn munlockall(nr: Register) -> SysResult {
    run(nr, SYS_munlockall, &mut [0, 0], |p, _| {
        space(&p, crate::vm::mmap::sys_munlockall)
    })
}
/* </CODE> */

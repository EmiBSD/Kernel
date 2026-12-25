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
//! pipe(2), pipe2(2) and the descriptor system calls (`kernel::file`: `read(2)`, `close(2)`,
//! `dup(2)`, `fcntl(2)`, `ioctl(2)`, ...), which write the trap's return registers as the
//! C's `retval`.
//!
//! One function per system call, `abi`'s door into the kernel (decision 52): each takes the
//! system call's number and its arguments, typed as `syscalls.master` declares them and in its
//! order, and runs the kernel's own function through the prologue of every system call
//! ([`super`]'s `run`).

use hal::syscall::{Register, Rval, SysResult};
use hal::user::UserPtr;

use sysdefs::proc::syscall::{
    SYS_close, SYS_closefrom, SYS_dup, SYS_dup2, SYS_dup3, SYS_fcntl, SYS_flock, SYS_fpathconf,
    SYS_fstat, SYS_getdtablecount, SYS_ioctl, SYS_pipe, SYS_pipe2, SYS_pread, SYS_preadv,
    SYS_pwrite, SYS_pwritev, SYS_read, SYS_readv, SYS_utrace, SYS_write, SYS_writev,
};

use super::run;
use crate::file::pipe::PIPES;

/// `pipe(2)` and `pipe2(2)`, by the number: the user address of the two descriptors and
/// `pipe2`'s flags (0 for `pipe`). The trap's return registers are left alone; another number
/// is `ENOSYS`.
pub fn pipe2(nr: Register, fdp: usize, flags: i32) -> SysResult {
    let rval = &mut [0, 0];
    if nr == SYS_pipe as Register {
        return run(nr, SYS_pipe, rval, |p, _| {
            PIPES.sys_pipe(&p, UserPtr::new(fdp))
        });
    }
    run(nr, SYS_pipe2, rval, |p, _| {
        PIPES.sys_pipe2(&p, UserPtr::new(fdp), flags)
    })
}

/// `read(2)`.
pub fn read(nr: Register, fd: i32, buf: usize, nbyte: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_read, rval, |p, rv| {
        rv[0] = crate::file::descrip::sys_read(&p, fd, buf, nbyte)? as Register;
        Ok(())
    })
}

/// `write(2)`.
pub fn write(nr: Register, fd: i32, buf: usize, nbyte: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_write, rval, |p, rv| {
        rv[0] = crate::file::descrip::sys_write(&p, fd, buf, nbyte)? as Register;
        Ok(())
    })
}

/// `close(2)`.
pub fn close(nr: Register, fd: i32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_close, rval, |p, _| {
        crate::file::descrip::sys_close(&p, fd)
    })
}

/// `getdtablecount(2)`.
pub fn getdtablecount(nr: Register, rval: &mut Rval) -> SysResult {
    run(nr, SYS_getdtablecount, rval, |p, rv| {
        rv[0] = crate::file::descrip::sys_getdtablecount(&p) as Register;
        Ok(())
    })
}

/// `dup(2)`.
pub fn dup(nr: Register, fd: i32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_dup, rval, |p, rv| {
        rv[0] = crate::file::descrip::sys_dup(&p, fd)? as Register;
        Ok(())
    })
}

/// `fstat(2)`.
pub fn fstat(nr: Register, fd: i32, sb: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_fstat, rval, |p, _| {
        crate::file::descrip::sys_fstat(&p, fd, sb)
    })
}

/// `ioctl(2)`.
pub fn ioctl(nr: Register, fd: i32, com: u64, data: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_ioctl, rval, |p, _| {
        crate::file::descrip::sys_ioctl(&p, fd, com, data)
    })
}

/// `dup2(2)`.
pub fn dup2(nr: Register, from: i32, to: i32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_dup2, rval, |p, rv| {
        rv[0] = crate::file::descrip::sys_dup2(&p, from, to)? as Register;
        Ok(())
    })
}

/// `fcntl(2)`.
pub fn fcntl(nr: Register, fd: i32, cmd: i32, arg: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_fcntl, rval, |p, rv| {
        rv[0] = crate::file::descrip::sys_fcntl(&p, fd, cmd, arg)?;
        Ok(())
    })
}

/// `dup3(2)`.
pub fn dup3(nr: Register, from: i32, to: i32, flags: i32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_dup3, rval, |p, rv| {
        rv[0] = crate::file::descrip::sys_dup3(&p, from, to, flags)? as Register;
        Ok(())
    })
}

/// `readv(2)`.
pub fn readv(nr: Register, fd: i32, iovp: usize, iovcnt: i32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_readv, rval, |p, rv| {
        rv[0] = crate::file::descrip::sys_readv(&p, fd, UserPtr::new(iovp), iovcnt)? as Register;
        Ok(())
    })
}

/// `writev(2)`.
pub fn writev(nr: Register, fd: i32, iovp: usize, iovcnt: i32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_writev, rval, |p, rv| {
        rv[0] = crate::file::descrip::sys_writev(&p, fd, UserPtr::new(iovp), iovcnt)? as Register;
        Ok(())
    })
}

/// `flock(2)`.
pub fn flock(nr: Register, fd: i32, how: i32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_flock, rval, |p, _| {
        crate::file::descrip::sys_flock(&p, fd, how)
    })
}

/// `pread(2)`.
pub fn pread(
    nr: Register,
    fd: i32,
    buf: usize,
    nbyte: usize,
    offset: i64,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_pread, rval, |p, rv| {
        rv[0] = crate::file::descrip::sys_pread(&p, fd, buf, nbyte, offset)? as Register;
        Ok(())
    })
}

/// `pwrite(2)`.
pub fn pwrite(
    nr: Register,
    fd: i32,
    buf: usize,
    nbyte: usize,
    offset: i64,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_pwrite, rval, |p, rv| {
        rv[0] = crate::file::descrip::sys_pwrite(&p, fd, buf, nbyte, offset)? as Register;
        Ok(())
    })
}

/// `preadv(2)`.
pub fn preadv(
    nr: Register,
    fd: i32,
    iovp: usize,
    iovcnt: i32,
    offset: i64,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_preadv, rval, |p, rv| {
        rv[0] = crate::file::descrip::sys_preadv(&p, fd, UserPtr::new(iovp), iovcnt, offset)?
            as Register;
        Ok(())
    })
}

/// `pwritev(2)`.
pub fn pwritev(
    nr: Register,
    fd: i32,
    iovp: usize,
    iovcnt: i32,
    offset: i64,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_pwritev, rval, |p, rv| {
        rv[0] = crate::file::descrip::sys_pwritev(&p, fd, UserPtr::new(iovp), iovcnt, offset)?
            as Register;
        Ok(())
    })
}

/// `fpathconf(2)`.
pub fn fpathconf(nr: Register, fd: i32, name: i32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_fpathconf, rval, |p, rv| {
        rv[0] = crate::file::descrip::sys_fpathconf(&p, fd, name)?;
        Ok(())
    })
}

/// `utrace(2)`.
pub fn utrace(nr: Register, label: usize, addr: usize, len: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_utrace, rval, |p, _| {
        // KTRACE: ktruser(curp, label, addr, len).
        let _ = (label, addr, len);
        crate::file::descrip::sys_utrace(&p)
    })
}

/// `closefrom(2)`.
pub fn closefrom(nr: Register, fd: i32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_closefrom, rval, |p, _| {
        crate::file::descrip::sys_closefrom(&p, fd)
    })
}
/* </CODE> */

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
//! The file system calls (`kernel::fs`: the sixty-four of `vfs_syscalls.c`, `__getcwd(2)`)
//! and the NFS server's `nfssvc(2)` (`kernel::fs::nfs`).
//!
//! One function per system call, `abi`'s door into the kernel (decision 52): each takes the
//! system call's number and its arguments, typed as `syscalls.master` declares them and in its
//! order, and runs the kernel's own function through the prologue of every system call
//! ([`super`]'s `run`).

use hal::syscall::{Register, Rval, SysResult};
use hal::user::UserPtr;

use sysdefs::proc::syscall::{
    SYS___getcwd, SYS___pledge_open, SYS___realpath, SYS_access, SYS_chdir, SYS_chflags,
    SYS_chflagsat, SYS_chmod, SYS_chown, SYS_chroot, SYS_faccessat, SYS_fchdir, SYS_fchflags,
    SYS_fchmod, SYS_fchmodat, SYS_fchown, SYS_fchownat, SYS_fhopen, SYS_fhstat, SYS_fhstatfs,
    SYS_fstatat, SYS_fstatfs, SYS_fsync, SYS_ftruncate, SYS_futimens, SYS_futimes, SYS_getdents,
    SYS_getfh, SYS_getfsstat, SYS_lchown, SYS_link, SYS_linkat, SYS_lseek, SYS_lstat, SYS_mkdir,
    SYS_mkdirat, SYS_mkfifo, SYS_mkfifoat, SYS_mknod, SYS_mknodat, SYS_mount, SYS_nfssvc, SYS_open,
    SYS_openat, SYS_pathconf, SYS_pathconfat, SYS_quotactl, SYS_readlink, SYS_readlinkat,
    SYS_rename, SYS_renameat, SYS_revoke, SYS_rmdir, SYS_stat, SYS_statfs, SYS_symlink,
    SYS_symlinkat, SYS_sync, SYS_truncate, SYS_umask, SYS_unlink, SYS_unlinkat, SYS_unmount,
    SYS_unveil, SYS_utimensat, SYS_utimes,
};

use super::run;
use crate::fs::syscalls as fs;
#[cfg(feature = "nfsserver")]
use crate::kern::Kern;

/// `open(2)`.
pub fn open(nr: Register, path: usize, flags: i32, mode: u32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_open, rval, |p, rv| {
        rv[0] = fs::sys_open(&p, UserPtr::new(path), flags, mode)? as Register;
        Ok(())
    })
}

/// `link(2)`.
pub fn link(nr: Register, path: usize, link: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_link, rval, |p, _| {
        fs::sys_link(&p, UserPtr::new(path), UserPtr::new(link))
    })
}

/// `unlink(2)`.
pub fn unlink(nr: Register, path: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_unlink, rval, |p, _| {
        fs::sys_unlink(&p, UserPtr::new(path))
    })
}

/// `chdir(2)`.
pub fn chdir(nr: Register, path: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_chdir, rval, |p, _| {
        fs::sys_chdir(&p, UserPtr::new(path))
    })
}

/// `fchdir(2)`.
pub fn fchdir(nr: Register, fd: i32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_fchdir, rval, |p, _| fs::sys_fchdir(&p, fd))
}

/// `mknod(2)`.
pub fn mknod(nr: Register, path: usize, mode: u32, dev: i32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_mknod, rval, |p, _| {
        fs::sys_mknod(&p, UserPtr::new(path), mode, dev)
    })
}

/// `chmod(2)`.
pub fn chmod(nr: Register, path: usize, mode: u32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_chmod, rval, |p, _| {
        fs::sys_chmod(&p, UserPtr::new(path), mode)
    })
}

/// `chown(2)`.
pub fn chown(nr: Register, path: usize, uid: u32, gid: u32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_chown, rval, |p, _| {
        fs::sys_chown(&p, UserPtr::new(path), uid, gid)
    })
}

/// `mount(2)`.
pub fn mount(
    nr: Register,
    r#type: usize,
    path: usize,
    flags: i32,
    data: usize,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_mount, rval, |p, _| {
        fs::sys_mount(&p, UserPtr::new(r#type), UserPtr::new(path), flags, data)
    })
}

/// `unmount(2)`.
pub fn unmount(nr: Register, path: usize, flags: i32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_unmount, rval, |p, _| {
        fs::sys_unmount(&p, UserPtr::new(path), flags)
    })
}

/// `access(2)`.
pub fn access(nr: Register, path: usize, amode: i32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_access, rval, |p, _| {
        fs::sys_access(&p, UserPtr::new(path), amode)
    })
}

/// `chflags(2)`.
pub fn chflags(nr: Register, path: usize, flags: u32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_chflags, rval, |p, _| {
        fs::sys_chflags(&p, UserPtr::new(path), flags)
    })
}

/// `fchflags(2)`.
pub fn fchflags(nr: Register, fd: i32, flags: u32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_fchflags, rval, |p, _| {
        fs::sys_fchflags(&p, fd, flags)
    })
}

/// `sync(2)`.
pub fn sync(nr: Register, rval: &mut Rval) -> SysResult {
    run(nr, SYS_sync, rval, |p, _| fs::sys_sync(&p))
}

/// `stat(2)`.
pub fn stat(nr: Register, path: usize, ub: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_stat, rval, |p, _| {
        fs::sys_stat(&p, UserPtr::new(path), UserPtr::new(ub))
    })
}

/// `lstat(2)`.
pub fn lstat(nr: Register, path: usize, ub: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_lstat, rval, |p, _| {
        fs::sys_lstat(&p, UserPtr::new(path), UserPtr::new(ub))
    })
}

/// `fstatat(2)`.
pub fn fstatat(
    nr: Register,
    fd: i32,
    path: usize,
    buf: usize,
    flag: i32,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_fstatat, rval, |p, _| {
        fs::sys_fstatat(&p, fd, UserPtr::new(path), UserPtr::new(buf), flag)
    })
}

/// `revoke(2)`.
pub fn revoke(nr: Register, path: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_revoke, rval, |p, _| {
        fs::sys_revoke(&p, UserPtr::new(path))
    })
}

/// `symlink(2)`.
pub fn symlink(nr: Register, path: usize, link: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_symlink, rval, |p, _| {
        fs::sys_symlink(&p, UserPtr::new(path), UserPtr::new(link))
    })
}

/// `readlink(2)`.
pub fn readlink(nr: Register, path: usize, buf: usize, count: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_readlink, rval, |p, rv| {
        rv[0] = fs::sys_readlink(&p, UserPtr::new(path), buf, count)? as Register;
        Ok(())
    })
}

/// `umask(2)`.
pub fn umask(nr: Register, newmask: u32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_umask, rval, |p, rv| {
        rv[0] = fs::sys_umask(&p, newmask)? as Register;
        Ok(())
    })
}

/// `chroot(2)`.
pub fn chroot(nr: Register, path: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_chroot, rval, |p, _| {
        fs::sys_chroot(&p, UserPtr::new(path))
    })
}

/// `getfsstat(2)`.
pub fn getfsstat(
    nr: Register,
    buf: usize,
    bufsize: usize,
    flags: i32,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_getfsstat, rval, |p, rv| {
        rv[0] = fs::sys_getfsstat(&p, UserPtr::new(buf), bufsize, flags)? as Register;
        Ok(())
    })
}

/// `statfs(2)`.
pub fn statfs(nr: Register, path: usize, buf: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_statfs, rval, |p, _| {
        fs::sys_statfs(&p, UserPtr::new(path), UserPtr::new(buf))
    })
}

/// `fstatfs(2)`.
pub fn fstatfs(nr: Register, fd: i32, buf: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_fstatfs, rval, |p, _| {
        fs::sys_fstatfs(&p, fd, UserPtr::new(buf))
    })
}

/// `fhstatfs(2)`.
pub fn fhstatfs(nr: Register, fhp: usize, buf: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_fhstatfs, rval, |p, _| {
        fs::sys_fhstatfs(&p, UserPtr::new(fhp), UserPtr::new(buf))
    })
}

/// `utimes(2)`.
pub fn utimes(nr: Register, path: usize, tptr: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_utimes, rval, |p, _| {
        fs::sys_utimes(&p, UserPtr::new(path), UserPtr::new(tptr))
    })
}

/// `futimes(2)`.
pub fn futimes(nr: Register, fd: i32, tptr: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_futimes, rval, |p, _| {
        fs::sys_futimes(&p, fd, UserPtr::new(tptr))
    })
}

/// `utimensat(2)`.
pub fn utimensat(
    nr: Register,
    fd: i32,
    path: usize,
    times: usize,
    flag: i32,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_utimensat, rval, |p, _| {
        fs::sys_utimensat(&p, fd, UserPtr::new(path), UserPtr::new(times), flag)
    })
}

/// `futimens(2)`.
pub fn futimens(nr: Register, fd: i32, times: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_futimens, rval, |p, _| {
        fs::sys_futimens(&p, fd, UserPtr::new(times))
    })
}

/// `fsync(2)`.
pub fn fsync(nr: Register, fd: i32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_fsync, rval, |p, _| fs::sys_fsync(&p, fd))
}

/// `getdents(2)`.
pub fn getdents(nr: Register, fd: i32, buf: usize, buflen: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_getdents, rval, |p, rv| {
        rv[0] = fs::sys_getdents(&p, fd, buf, buflen)? as Register;
        Ok(())
    })
}

/// `chflagsat(2)`.
pub fn chflagsat(
    nr: Register,
    fd: i32,
    path: usize,
    flags: u32,
    atflags: i32,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_chflagsat, rval, |p, _| {
        fs::sys_chflagsat(&p, fd, UserPtr::new(path), flags, atflags)
    })
}

/// `unveil(2)`.
pub fn unveil(nr: Register, path: usize, permissions: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_unveil, rval, |p, _| {
        fs::sys_unveil(&p, UserPtr::new(path), UserPtr::new(permissions))
    })
}

/// `__realpath(2)`.
pub fn realpath(nr: Register, pathname: usize, resolved: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS___realpath, rval, |p, _| {
        fs::sys___realpath(&p, UserPtr::new(pathname), UserPtr::new(resolved))
    })
}

/// `fchown(2)`.
pub fn fchown(nr: Register, fd: i32, uid: u32, gid: u32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_fchown, rval, |p, _| {
        fs::sys_fchown(&p, fd, uid, gid)
    })
}

/// `fchmod(2)`.
pub fn fchmod(nr: Register, fd: i32, mode: u32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_fchmod, rval, |p, _| fs::sys_fchmod(&p, fd, mode))
}

/// `__pledge_open(2)`.
pub fn pledge_open(nr: Register, path: usize, flags: i32, mode: u32, rval: &mut Rval) -> SysResult {
    run(nr, SYS___pledge_open, rval, |p, rv| {
        rv[0] = fs::sys___pledge_open(&p, UserPtr::new(path), flags, mode)? as Register;
        Ok(())
    })
}

/// `rename(2)`.
pub fn rename(nr: Register, from: usize, to: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_rename, rval, |p, _| {
        fs::sys_rename(&p, UserPtr::new(from), UserPtr::new(to))
    })
}

/// `mkfifo(2)`.
pub fn mkfifo(nr: Register, path: usize, mode: u32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_mkfifo, rval, |p, _| {
        fs::sys_mkfifo(&p, UserPtr::new(path), mode)
    })
}

/// `mkdir(2)`.
pub fn mkdir(nr: Register, path: usize, mode: u32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_mkdir, rval, |p, _| {
        fs::sys_mkdir(&p, UserPtr::new(path), mode)
    })
}

/// `rmdir(2)`.
pub fn rmdir(nr: Register, path: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_rmdir, rval, |p, _| {
        fs::sys_rmdir(&p, UserPtr::new(path))
    })
}

/// `quotactl(2)`.
pub fn quotactl(
    nr: Register,
    path: usize,
    cmd: i32,
    uid: i32,
    arg: usize,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_quotactl, rval, |p, _| {
        fs::sys_quotactl(&p, UserPtr::new(path), cmd, uid, arg)
    })
}

/// `getfh(2)`.
pub fn getfh(nr: Register, fname: usize, fhp: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_getfh, rval, |p, _| {
        fs::sys_getfh(&p, UserPtr::new(fname), UserPtr::new(fhp))
    })
}

/// `lseek(2)`.
pub fn lseek(nr: Register, fd: i32, offset: i64, whence: i32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_lseek, rval, |p, rv| {
        rv[0] = fs::sys_lseek(&p, fd, offset, whence)? as Register;
        Ok(())
    })
}

/// `truncate(2)`.
pub fn truncate(nr: Register, path: usize, length: i64, rval: &mut Rval) -> SysResult {
    run(nr, SYS_truncate, rval, |p, _| {
        fs::sys_truncate(p, UserPtr::new(path), length)
    })
}

/// `ftruncate(2)`.
pub fn ftruncate(nr: Register, fd: i32, length: i64, rval: &mut Rval) -> SysResult {
    run(nr, SYS_ftruncate, rval, |p, _| {
        fs::sys_ftruncate(p, fd, length)
    })
}

/// `pathconfat(2)`.
pub fn pathconfat(
    nr: Register,
    fd: i32,
    path: usize,
    name: i32,
    flag: i32,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_pathconfat, rval, |p, rv| {
        rv[0] = fs::sys_pathconfat(&p, fd, UserPtr::new(path), name, flag)?;
        Ok(())
    })
}

/// `pathconf(2)`.
pub fn pathconf(nr: Register, path: usize, name: i32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_pathconf, rval, |p, rv| {
        rv[0] = fs::sys_pathconf(&p, UserPtr::new(path), name)?;
        Ok(())
    })
}

/// `lchown(2)`.
pub fn lchown(nr: Register, path: usize, uid: u32, gid: u32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_lchown, rval, |p, _| {
        fs::sys_lchown(&p, UserPtr::new(path), uid, gid)
    })
}

/// `fhopen(2)`.
pub fn fhopen(nr: Register, fhp: usize, flags: i32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_fhopen, rval, |p, rv| {
        rv[0] = fs::sys_fhopen(&p, UserPtr::new(fhp), flags)? as Register;
        Ok(())
    })
}

/// `fhstat(2)`.
pub fn fhstat(nr: Register, fhp: usize, sb: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_fhstat, rval, |p, _| {
        fs::sys_fhstat(&p, UserPtr::new(fhp), UserPtr::new(sb))
    })
}

/// `__getcwd(2)`.
pub fn getcwd(nr: Register, buf: usize, len: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS___getcwd, rval, |p, _| {
        crate::fs::getcwd::sys___getcwd(&p, buf, len)
    })
}

/// `faccessat(2)`.
pub fn faccessat(
    nr: Register,
    fd: i32,
    path: usize,
    amode: i32,
    flag: i32,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_faccessat, rval, |p, _| {
        fs::sys_faccessat(&p, fd, UserPtr::new(path), amode, flag)
    })
}

/// `fchmodat(2)`.
pub fn fchmodat(
    nr: Register,
    fd: i32,
    path: usize,
    mode: u32,
    flag: i32,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_fchmodat, rval, |p, _| {
        fs::sys_fchmodat(&p, fd, UserPtr::new(path), mode, flag)
    })
}

/// `fchownat(2)`.
pub fn fchownat(
    nr: Register,
    fd: i32,
    path: usize,
    uid: u32,
    gid: u32,
    flag: i32,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_fchownat, rval, |p, _| {
        fs::sys_fchownat(&p, fd, UserPtr::new(path), uid, gid, flag)
    })
}

/// `linkat(2)`.
pub fn linkat(
    nr: Register,
    fd1: i32,
    path1: usize,
    fd2: i32,
    path2: usize,
    flag: i32,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_linkat, rval, |p, _| {
        fs::sys_linkat(&p, fd1, UserPtr::new(path1), fd2, UserPtr::new(path2), flag)
    })
}

/// `mkdirat(2)`.
pub fn mkdirat(nr: Register, fd: i32, path: usize, mode: u32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_mkdirat, rval, |p, _| {
        fs::sys_mkdirat(&p, fd, UserPtr::new(path), mode)
    })
}

/// `mkfifoat(2)`.
pub fn mkfifoat(nr: Register, fd: i32, path: usize, mode: u32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_mkfifoat, rval, |p, _| {
        fs::sys_mkfifoat(&p, fd, UserPtr::new(path), mode)
    })
}

/// `mknodat(2)`.
pub fn mknodat(
    nr: Register,
    fd: i32,
    path: usize,
    mode: u32,
    dev: i32,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_mknodat, rval, |p, _| {
        fs::sys_mknodat(&p, fd, UserPtr::new(path), mode, dev)
    })
}

/// `openat(2)`.
pub fn openat(
    nr: Register,
    fd: i32,
    path: usize,
    flags: i32,
    mode: u32,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_openat, rval, |p, rv| {
        rv[0] = fs::sys_openat(&p, fd, UserPtr::new(path), flags, mode)? as Register;
        Ok(())
    })
}

/// `readlinkat(2)`.
pub fn readlinkat(
    nr: Register,
    fd: i32,
    path: usize,
    buf: usize,
    count: usize,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_readlinkat, rval, |p, rv| {
        rv[0] = fs::sys_readlinkat(&p, fd, UserPtr::new(path), buf, count)? as Register;
        Ok(())
    })
}

/// `renameat(2)`.
pub fn renameat(
    nr: Register,
    fromfd: i32,
    from: usize,
    tofd: i32,
    to: usize,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_renameat, rval, |p, _| {
        fs::sys_renameat(&p, fromfd, UserPtr::new(from), tofd, UserPtr::new(to))
    })
}

/// `symlinkat(2)`.
pub fn symlinkat(nr: Register, path: usize, fd: i32, link: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_symlinkat, rval, |p, _| {
        fs::sys_symlinkat(&p, UserPtr::new(path), fd, UserPtr::new(link))
    })
}

/// `unlinkat(2)`.
pub fn unlinkat(nr: Register, fd: i32, path: usize, flag: i32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_unlinkat, rval, |p, _| {
        fs::sys_unlinkat(&p, fd, UserPtr::new(path), flag)
    })
}

/// `nfssvc(2)`: the NFS server's, with `NFSSERVER`; with `NFSCLIENT` alone it is only root's
/// to be refused, and with neither its number is no system call's ([`super::nosys`]).
pub fn nfssvc(nr: Register, flag: i32, argp: usize, rval: &mut Rval) -> SysResult {
    #[cfg(feature = "nfsserver")]
    return run(nr, SYS_nfssvc, rval, |p, _| {
        let procs = crate::fs::nfs::nfs_serv::nfsrv3_procs::<Kern>();
        crate::fs::nfs::nfssvc::sys_nfssvc(&p, flag, argp, &procs)
    });
    #[cfg(all(feature = "nfsclient", not(feature = "nfsserver")))]
    return run(nr, SYS_nfssvc, rval, |p, _| {
        let _ = (flag, argp);
        // Must be super user
        crate::proc::suser(&p)?;
        Err(sysdefs::base::errno::Errno::ENOSYS)
    });
    #[cfg(not(any(feature = "nfsclient", feature = "nfsserver")))]
    {
        let _ = (flag, argp);
        if nr != SYS_nfssvc as Register {
            return Err(hal::syscall::ENOSYS);
        }
        super::nosys(nr, rval)
    }
}
/* </CODE> */

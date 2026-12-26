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
 * Copyright (c) 1982, 1986, 1989, 1993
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
 *	@(#)vfs_vnops.c	8.5 (Berkeley) 12/8/94
 */
/* </LICENSES> */

/* <CODE> */
//! Common code for vnode operations: `vn_open` (permission checks and `VOP_OPEN` or
//! `VOP_CREATE`), `vn_close`, `vn_rdwr`, `vn_stat`, `vn_writechk`, `vn_fsizechk`,
//! `vn_marktext`, `vn_isunder`, and the file table's vnode operations (`vnops`: `vn_read`,
//! `vn_write`, `vn_ioctl`, `vn_kqfilter`, `vn_statfile`, `vn_closefile`, `vn_seek`).
//! `vn_lock` is `fs::vnode`'s.
//!
//! Upstream: sys/kern/vfs_vnops.c @ 3ce1f3f79392
//! LZ: sys/kern/vfs_vnops.rs@3c62ede68802
//!
//! ## Deviations
//! - `vn_fsizechk` returns the overrun instead of filling `*overrun`; `aresid` is an
//!   `Option<&mut usize>` (LZ's).
//! - The C keeps the vnode lock while it copies to or from the caller's memory, and a fault
//!   of that copy on a mapped file polls that file's lock for ever: two processes that
//!   read(2) crossed, mapped files never end, and neither can be killed (row 1004 of
//!   docs/OPENBSD_BUGS.md). Here the lock's holder arms its thread ([`CopyBackout`]); a fault
//!   that would wait for another thread asks for one to two seconds, as the C's does, so that
//!   contention that ends by itself ends as it did; then it fails the copy, and the holder
//!   drops the lock, brings the buffer in holding nothing ([`vn_fault_in`]) and goes on:
//!   - a read goes on where it was, under the lock again, so a read that had to back out may
//!     see a write made in between (in the C it did not end);
//!   - a write is undone by its file system, as for any copy that fails under `IO_UNIT`, and
//!     made again whole, so it stays one write: its offset and its `O_APPEND` position are
//!     read again;
//!   - `vn_rdwr` of user memory (the core dump) does its operation again.
//!
//!   A page of a file that a process serves (a FUSE daemon; an NFS server, which may be of
//!   this machine) is not asked for with the lock held at all: in the C the process, if it
//!   needs the file that is locked, and the copy wait for each other for ever (row 1080). The
//!   fault backs out at once, and the page is brought in holding nothing, as above.
//!
//!   Every page the copy needs has been brought in when it is made again, so it backs out
//!   again only if somebody took a page away in between (`msync(MS_INVALIDATE)`,
//!   `ftruncate(2)`). A transfer to which that happens does not spin: it pauses as the C's
//!   fault does, with nothing held, and ends there at a `SIGKILL` or when another thread ends
//!   the process ([`backed_out_again`]). No other signal ends it, as none does in the C. A
//!   write whose buffer a process serves does not even try a third time, since a buffer that
//!   does not fit in memory would never be there whole: it goes on in pieces, each copied to
//!   the kernel's memory before the lock is taken ([`write_in_pieces`]). It ends, but it is
//!   no longer one write: another process may read or write the file between two pieces, and an
//!   error after the first is a short write, but on NFS and FUSE, which leave part of a write
//!   that fails there and answer the error, as in the C.
//!
//!   What another process can see of it: undoing a write takes back the file's size and the
//!   call's offset, not the old bytes. So until the write is made again each byte of it may
//!   be read as the old one or as the new one, and it stays so if the process is killed there
//!   or the write made again meets another error. No byte is one that nobody wrote: where the
//!   C leaves zeros after a copy that failed, a block that had data keeps it if the copy
//!   backed out (`Uio::backed_out`; `ffs_write`, `ext2fs_write`, `msdosfs_write`,
//!   `nfs_write`); a bad address (`EFAULT`) leaves the C's zeros. A kqueue(2) `NOTE_WRITE` or
//!   `NOTE_EXTEND` tells of the write undone and again of the one made. It takes a copy that
//!   has waited for its one to two seconds: one that hung in the C, or a page that a very
//!   slow disk or a server that does not answer brings no sooner, where the C's write waits,
//!   whole, for as long as it takes.
//!
//!   A write that appends to an NFS or a FUSE file still waits as the C's, for ever if it is
//!   crossed with another, or if its buffer is of a file whose server waits for the one
//!   written: neither file system can take back the part it wrote. So do block devices, which
//!   only root opens.
//!
//! ## Redesign
//! - `vn_rdwr`'s `caddr_t base, int len, enum uio_seg segflg` (LZ: a raw pointer, a length
//!   and the segment, three arguments saying what one enum says) is [`RdwrBuf`] (D-N5.3-10):
//!   a kernel slice to read into or write from, or a user address and a length; the uio is
//!   built from it (`Uio::kernel_read`/`kernel_write`, or a `UIO_USERSPACE` iovec whose
//!   address is never followed here).
//! - The file table's operations are [`VnodeFileOps`], `struct fileops` as the kernel's
//!   `FileOps` (decision 46); the file's vnode is the glue's answer for its object
//!   ([`FileGlue::vnode_of`]: `(struct vnode *)fp->f_data`); each keeps the C's
//!   `KERNEL_LOCK()`/`KERNEL_UNLOCK()` (`hal::sync::klock`). `bsd`'s `vnops` table is the same
//!   operations over these functions.
//! - `vn_ioctl`'s `TIOCSCTTY` keeps the controlling terminal's vnode in the kernel's
//!   `Session::ttyvp` (D-N5.2-9).
//! - `vn_fsizechk`'s `psignal(uio->uio_procp, SIGXFSZ)` goes to a pinned thread: the glue pins
//!   the uio's (`ProcGlue::thread_pin`) there, at the overrun, so no other write pays for it.
//! - `vn_closefile`'s `VOP_ADVLOCK(vp, (caddr_t)fp, ...)` names the owner as
//!   [`LockOwner::File`] (D-N5.3-11).

use crate::file::LockOwner;
use core::ptr;
use core::sync::atomic::Ordering;

use hal::arch::current::param::{PAGE_MASK, PAGE_SIZE};
use hal::arch::current::vmparam::VM_MAXUSER_ADDRESS;
use hal::mem::malloc::{M_WAITOK, MArray};
use hal::sync::klock;
use sysdefs::base::errno::Errno;
use sysdefs::base::param::MAXPATHLEN;
use sysdefs::base::types::Off;
use sysdefs::dev::termios::TIOCSCTTY;
use sysdefs::file::fcntl::{
    F_FLOCK, F_UNLCK, FFSYNC, FNONBLOCK, FREAD, FWRITE, Flock, O_APPEND, O_CREAT, O_DIRECTORY,
    O_EXCL, O_NOFOLLOW, O_TRUNC,
};
use sysdefs::file::filio::{FIOASYNC, FIONREAD};
use sysdefs::file::stat::{
    S_BLKSIZE, S_IFBLK, S_IFCHR, S_IFDIR, S_IFIFO, S_IFLNK, S_IFREG, S_IFSOCK, Stat,
};
use sysdefs::file::uio::{Iovec, UioRw, UioSeg};
use sysdefs::fs::mount::{MNT_RDONLY, MNT_SYNCHRONOUS};
use sysdefs::proc::proc_::PS_SINGLEEXIT;
use sysdefs::proc::resource::RLIMIT_FSIZE;
use sysdefs::proc::unistd::{SEEK_CUR, SEEK_END, SEEK_SET};
use sysdefs::sig::signal::SIGXFSZ;
use sysdefs::vm::mman::{PROT_READ, PROT_WRITE};

use super::getcwd::vfs_getcwd_common;
use super::lookup::namei;
use super::namei::{
    BYPASSUNVEIL, CREATE, FOLLOW, KERNELPATH, LOCKLEAF, LOCKPARENT, LOOKUP, NOFOLLOW, Nameidata,
};
use super::subr::{vattr_null, vput, vref, vrele};
use super::vnode::{
    IO_APPEND, IO_NDELAY, IO_NODELOCKED, IO_NOLIMIT, IO_SYNC, IO_UNIT, LK_EXCLUSIVE, LK_RETRY,
    VA_EXCLUSIVE, VBAD, VBLK, VCHR, VDIR, VFIFO, VLNK, VNON, VREAD, VREG, VSOCK, VT_FUSEFS, VT_NFS,
    VTEXT, VWRITE, Vattr, Vnode, vn_lock,
};
use super::vops::{
    Cred, vop_abortop, vop_access, vop_advlock, vop_close, vop_create, vop_getattr, vop_ioctl,
    vop_kqfilter, vop_open, vop_read, vop_setattr, vop_unlock, vop_write,
};
use crate::assert::{kassert, kpanic};
use crate::file::event::Knote;
use crate::file::uio::{IovBuf, Uio};
use crate::file::{FIF_HASLOCK, FO_POSITION, File, FileGlue, FileOps};
use crate::proc::coredump::core_killed;
use crate::proc::exec::M_TEMP;
use crate::proc::{COPYFAULT_ARMED, COPYFAULT_OFF, COPYFAULT_SERVED, ProcGlue, Thread};
use crate::syscall::uvm_user_fault;
use crate::vm::fault::uvm_fault_pause;
use crate::vm::map::Vmspace;

/// The file operations of a `DTYPE_VNODE` file ([`VNOPS`]).
pub struct VnodeFileOps {
    /// Never read: it gives the table a size, so an address of its own (`kinfo_file.f_ops`).
    _id: u8,
}

/// `vnops`.
pub static VNOPS: VnodeFileOps = VnodeFileOps { _id: 1 };

/// The vnode a vnode file's object is (`(struct vnode *)fp->f_data`): `panic(9)` for another
/// object, which `vnops` is never installed with.
fn file_vnode<G: FileGlue>(fp: &File<G>) -> &'static Vnode<G::Proc> {
    match fp.data().and_then(G::vnode_of) {
        Some(vp) => vp,
        None => kpanic(format_args!("vnops: a file without a vnode")),
    }
}

/// `fp->f_cred`, as the vnode operations take it.
fn file_cred<G: FileGlue>(fp: &File<G>) -> Cred<'_> {
    Cred::real(fp.cred())
}

/// Common code for vnode open operations. Check permissions, and call the `VOP_OPEN` or
/// `VOP_CREATE` routine. `cmode` is the new file's mode under `O_CREAT`.
pub fn vn_open<G: ProcGlue>(
    ndp: &mut Nameidata<'_, G>,
    mut fmode: i32,
    cmode: u32,
) -> Result<(), Errno> {
    let p = ndp.ni_cnd.cn_proc;
    let cred = Cred::real(p.ucred());
    let mut va = Vattr::new();

    // The only valid flags to pass in here from NDINIT are KERNELPATH or BYPASSUNVEIL. This
    // function will override the nameiop based on the fmode and cmode flags, so validate that
    // our caller has not set other flags or operations in the nameidata structure.
    kassert!(ndp.ni_cnd.cn_flags & !(KERNELPATH | BYPASSUNVEIL) == 0);
    kassert!(ndp.ni_cnd.cn_nameiop == 0);

    if fmode & (FREAD | FWRITE) == 0 {
        return Err(Errno::EINVAL);
    }
    if fmode & (O_TRUNC | FWRITE) == O_TRUNC {
        return Err(Errno::EINVAL);
    }
    if fmode & (O_CREAT | O_DIRECTORY) == O_CREAT | O_DIRECTORY {
        return Err(Errno::EINVAL);
    }
    let vp: &'static Vnode<G>;
    if fmode & O_CREAT != 0 {
        ndp.ni_cnd.cn_nameiop = CREATE;
        ndp.ni_cnd.cn_flags |= LOCKPARENT | LOCKLEAF;
        if fmode & O_EXCL == 0 && fmode & O_NOFOLLOW == 0 {
            ndp.ni_cnd.cn_flags |= FOLLOW;
        }
        namei(ndp)?;
        let dvp = expect_vnode(ndp.ni_dvp);

        match ndp.ni_vp {
            None => {
                vattr_null(&mut va);
                va.va_type = VREG;
                va.va_mode = cmode;
                if fmode & O_EXCL != 0 {
                    va.va_vaflags |= VA_EXCLUSIVE;
                }
                let error = vop_create(dvp, &mut ndp.ni_vp, &mut ndp.ni_cnd, &mut va);
                vput(dvp);
                error?;
                fmode &= !O_TRUNC;
                vp = expect_vnode(ndp.ni_vp);
            }
            Some(nvp) => {
                let _ = vop_abortop(dvp, &mut ndp.ni_cnd);
                if ptr::eq(dvp, nvp) {
                    vrele(dvp);
                } else {
                    vput(dvp);
                }
                ndp.ni_dvp = None;
                vp = nvp;
                if fmode & O_EXCL != 0 {
                    vput(vp);
                    return Err(Errno::EEXIST);
                }
                if vp.vtype() == VDIR {
                    vput(vp);
                    return Err(Errno::EISDIR);
                }
                fmode &= !O_CREAT;
            }
        }
    } else {
        ndp.ni_cnd.cn_nameiop = LOOKUP;
        ndp.ni_cnd.cn_flags |= if fmode & O_NOFOLLOW != 0 {
            NOFOLLOW
        } else {
            FOLLOW
        } | LOCKLEAF;
        namei(ndp)?;
        vp = expect_vnode(ndp.ni_vp);
    }

    let error = 'bad: {
        if vp.vtype() == VSOCK {
            break 'bad Errno::EOPNOTSUPP;
        }
        if vp.vtype() == VLNK {
            break 'bad Errno::ELOOP;
        }
        if fmode & O_DIRECTORY != 0 && vp.vtype() != VDIR {
            break 'bad Errno::ENOTDIR;
        }
        if fmode & O_CREAT == 0 {
            if fmode & FREAD != 0
                && let Err(e) = vop_access(vp, VREAD, cred, p)
            {
                break 'bad e;
            }
            if fmode & FWRITE != 0 {
                if vp.vtype() == VDIR {
                    break 'bad Errno::EISDIR;
                }
                if let Err(e) = vn_writechk(vp).and_then(|()| vop_access(vp, VWRITE, cred, p)) {
                    break 'bad e;
                }
            }
        }
        if fmode & O_TRUNC != 0 && vp.vtype() == VREG {
            vattr_null(&mut va);
            va.va_size = 0;
            if let Err(e) = vop_setattr(vp, &mut va, cred, p) {
                break 'bad e;
            }
        }
        if let Err(e) = vop_open(vp, fmode, cred, p) {
            break 'bad e;
        }

        let mut vp = vp;
        // A cloning device's open made a clone (`VCLONED`): the parent's specinfo records it
        // (the C's `struct cloneinfo` in `v_data`), which is taken back here.
        if let Some(ci_vp) = super::spec::clone_restore(vp) {
            ndp.ni_vp = Some(ci_vp); // return cloned vnode
            let _ = vop_unlock(vp); // keep a reference
            vp = ci_vp; // for the increment below
        }

        if fmode & FWRITE != 0 {
            vp.set_writecount(vp.writecount() + 1);
        }
        return Ok(());
    };
    vput(vp);
    Err(error)
}

/// The vnode a successful `namei`/`VOP_CREATE` left in a `nameidata` slot.
fn expect_vnode<G: ProcGlue>(vp: Option<&'static Vnode<G>>) -> &'static Vnode<G> {
    match vp {
        Some(vp) => vp,
        None => kpanic(format_args!("vn_open: no vnode")),
    }
}

/// Check for write permissions on the specified vnode. Prototype text segments cannot be
/// written.
pub fn vn_writechk<G: ProcGlue>(vp: &'static Vnode<G>) -> Result<(), Errno> {
    // Disallow write attempts on read-only file systems; unless the file is a socket or a
    // block or character device resident on the file system.
    if let Some(mp) = vp.mount()
        && mp.flag() & MNT_RDONLY != 0
    {
        match vp.vtype() {
            VREG | VDIR | VLNK => return Err(Errno::EROFS),
            VNON | VCHR | VSOCK | VFIFO | VBAD | VBLK => {}
        }
    }
    // If there's shared text associated with the vnode, try to free it up once. If we fail,
    // we can't allow writing.
    if vp.flag() & VTEXT != 0 && !crate::vm::vnode::uvm_vnp_uncache(vp) {
        return Err(Errno::ETXTBSY);
    }

    Ok(())
}

/// Check whether a write operation would exceed the file size rlimit for the process, if
/// one should be applied for this operation. If a partial write should take place, the uio
/// is adjusted and the amount by which the request would have exceeded the limit is
/// returned. The thread (`uio_procp`) is the running one, and is pinned only for the signal:
/// `panic(9)` for a glue that cannot pin it, since the signal is never lost in silence.
pub fn vn_fsizechk<G: ProcGlue>(
    vp: &'static Vnode<G>,
    uio: &mut Uio<'_, G>,
    ioflag: i32,
) -> Result<usize, Errno> {
    let mut overrun = 0;
    if let Some(p) = uio.uio_procp
        && let Some(limit) = fsize_limit(vp, ioflag, p)
    {
        // if already at or over the limit, send the signal and fail
        if uio.uio_offset >= limit {
            match G::thread_pin(p) {
                Some(p) => crate::sig::psignal(p, SIGXFSZ),
                None => kpanic(format_args!("vn_fsizechk: the glue pins no thread")),
            }
            return Err(Errno::EFBIG);
        }

        // otherwise, clamp the write to stay under the limit
        let room = (limit - uio.uio_offset) as u64;
        if uio.uio_resid as u64 > room {
            overrun = (uio.uio_resid as u64 - room) as usize;
            uio.uio_resid = room as usize;
        }
    }

    Ok(overrun)
}

/// The size that a write of `p`'s may not take the file of `vp` past, if there is a limit for it
/// (`RLIMIT_FSIZE`).
fn fsize_limit<G: ProcGlue>(vp: &'static Vnode<G>, ioflag: i32, p: &Thread<G>) -> Option<Off> {
    if vp.vtype() != VREG || ioflag & IO_NOLIMIT != 0 {
        return None;
    }
    let limit = crate::proc::resource::lim_cur_proc(p, RLIMIT_FSIZE);
    Some(limit.min(Off::MAX as u64) as Off)
}

/// Mark a vnode as being the text image of a running process.
pub fn vn_marktext<G: ProcGlue>(vp: &'static Vnode<G>) {
    vp.flag_set(VTEXT);
}

/// Vnode close call.
pub fn vn_close<G: ProcGlue>(
    vp: &'static Vnode<G>,
    flags: i32,
    cred: Cred<'_>,
    p: Option<&Thread<G>>,
) -> Result<(), Errno> {
    if flags & FWRITE != 0 {
        vp.set_writecount(vp.writecount() - 1);
    }
    let _ = vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
    let error = vop_close(vp, flags, cred, p);
    vput(vp);
    error
}

/// The buffer of `vn_rdwr` (`caddr_t base, int len, enum uio_seg segflg`).
pub enum RdwrBuf<'b> {
    /// A kernel buffer to read into (`UIO_SYSSPACE`, `UIO_READ`).
    Kernel(&'b mut [u8]),
    /// A kernel buffer to write from (`UIO_SYSSPACE`, `UIO_WRITE`).
    KernelRead(&'b [u8]),
    /// `len` bytes at the user address `addr` (`UIO_USERSPACE`), either way.
    User {
        /// The user address.
        addr: usize,
        /// The length.
        len: usize,
    },
}

/// While it lives, a fault of this thread on user memory does not wait for ever for another
/// thread: after one to two seconds it fails with `EFAULT` and trips the guard
/// (`Thread::p_copyfault`, `kernel::syscall::uvm_user_fault`). Held around an operation
/// that copies to or from user memory under a vnode lock, by a caller that can do it again.
/// A page that a process has to bring in (FUSE, NFS) fails it at once: that process may be
/// waiting for the lock.
pub struct CopyBackout<'a, G: ProcGlue> {
    p: Option<&'a Thread<G>>,
    /// The word as the guard found it.
    was: i32,
}

impl<'a, G: ProcGlue> CopyBackout<'a, G> {
    /// Arms `p`; with no thread the guard does nothing and never trips.
    #[inline]
    pub fn arm(p: Option<&'a Thread<G>>) -> Self {
        let mut was = COPYFAULT_OFF;
        if let Some(p) = p {
            was = p.p_copyfault.get();
            p.p_copyfault.set(COPYFAULT_ARMED);
        }
        Self { p, was }
    }

    /// Whether a fault backed out since the guard was armed: the operation's error is not the
    /// caller's.
    #[inline]
    pub fn tripped(&self) -> bool {
        self.p.is_some_and(Thread::copy_backed_out)
    }

    /// [`Self::tripped`], and for a page that a process has to bring in.
    #[inline]
    pub fn served(&self) -> bool {
        self.p
            .is_some_and(|p| p.p_copyfault.get() == COPYFAULT_SERVED)
    }
}

impl<G: ProcGlue> Drop for CopyBackout<'_, G> {
    #[inline]
    fn drop(&mut self) {
        if let Some(p) = self.p {
            p.p_copyfault.set(self.was);
        }
    }
}

/// How much of its buffer a read that backed out brings in before it goes on: enough to move
/// some of it, without the pages of a buffer much greater than the file. And how much a write
/// in pieces ([`write_in_pieces`]) writes at a time.
pub const VN_FAULTIN_MAX: usize = 64 * 1024;

/// Brings in the pages of `p`'s buffer `iov`, at most `max` bytes of it, for a transfer that
/// had to back out ([`CopyBackout`]): to be written by a read, to be read by a write. The
/// caller holds no vnode lock, so the faults may wait. It stops at the first page that cannot
/// be had: the copy, done again, finds it and answers its own `EFAULT`.
pub fn vn_fault_in<G: ProcGlue>(p: &Thread<G>, iov: &[Iovec], rw: UioRw, max: usize) {
    kassert!(p.p_copyfault.get() == COPYFAULT_OFF);
    G::with_user_vmspace(p, |vm| {
        if let Some(vm) = vm {
            fault_in(p, vm, iov, rw, max);
        }
    });
}

/// [`vn_fault_in`] in `vm`, `p`'s address space.
fn fault_in<G: ProcGlue>(p: &Thread<G>, vm: &Vmspace, iov: &[Iovec], rw: UioRw, max: usize) {
    let access = if rw == UioRw::UIO_READ {
        PROT_WRITE
    } else {
        PROT_READ
    };
    let mut left = max;
    for v in iov {
        let len = v.iov_len.min(left);
        left -= len;
        let start = v.iov_base.addr();
        let Some(end) = start.checked_add(len).filter(|&e| e <= VM_MAXUSER_ADDRESS) else {
            return;
        };
        let mut va = start & !PAGE_MASK;
        while va < end {
            if uvm_user_fault(p, vm, va, access).is_err() {
                return;
            }
            va += PAGE_SIZE;
            crate::sched::sched_pause::<G>();
        }
    }
}

/// A transfer that brought its buffer in and had to back out all the same: another thread
/// takes the pages away as fast as they come. Pauses before the next round, as the C's fault
/// does, with no vnode locked. `EINTR` when there is to be none: a `SIGKILL` is pending, or
/// another thread is ending the process. No other signal ends it, as none does in the C: a
/// write that has backed out has to be made again, or what it was writing over may be lost
/// (`## Deviations`).
fn backed_out_again<G: ProcGlue>(p: &Thread<G>) -> Result<(), Errno> {
    core_killed(p)?;
    if p.process().ps_flags.load(Ordering::Relaxed) & PS_SINGLEEXIT != 0 {
        return Err(Errno::EINTR);
    }
    uvm_fault_pause();
    Ok(())
}

/// Package up an I/O request on a vnode into a uio and do it: `rw` of the buffer at
/// `offset`; the bytes not moved in `aresid`, or `EIO` when some were not and no `aresid`
/// was given.
#[allow(clippy::too_many_arguments, reason = "the C's signature")]
pub fn vn_rdwr<G: ProcGlue>(
    rw: UioRw,
    vp: &'static Vnode<G>,
    buf: RdwrBuf<'_>,
    offset: Off,
    ioflg: i32,
    cred: Cred<'_>,
    aresid: Option<&mut usize>,
    p: Option<&Thread<G>>,
) -> Result<(), Errno> {
    let mut aiov = [Iovec::new()];
    // User memory copied under the lock taken here: a fault may back out of it.
    let user = match buf {
        RdwrBuf::User { addr, len } if ioflg & IO_NODELOCKED == 0 => Some(Iovec {
            iov_base: ptr::without_provenance_mut(addr),
            iov_len: len,
        }),
        _ => None,
    };
    let mut auio = match buf {
        RdwrBuf::Kernel(b) if rw == UioRw::UIO_READ => Uio::kernel_read(&mut aiov, b, p),
        RdwrBuf::Kernel(b) => Uio::kernel_write(&mut aiov, b, p),
        RdwrBuf::KernelRead(b) if rw == UioRw::UIO_WRITE => Uio::kernel_write(&mut aiov, b, p),
        RdwrBuf::KernelRead(_) => kpanic(format_args!(
            "vn_rdwr: a read into a buffer lent for writing"
        )),
        RdwrBuf::User { addr, len } => {
            aiov[0] = Iovec {
                iov_base: ptr::without_provenance_mut(addr),
                iov_len: len,
            };
            Uio {
                uio_iov: &mut aiov,
                uio_offset: 0,
                uio_resid: len,
                uio_segflg: UioSeg::UIO_USERSPACE,
                uio_rw: rw,
                uio_procp: p,
            }
        }
    };
    let mut backouts = 0_u32;
    let mut error = loop {
        auio.uio_offset = offset;

        if ioflg & IO_NODELOCKED == 0 {
            let _ = vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
        }
        let backout = CopyBackout::arm(p.filter(|_| user.is_some()));
        let error = if rw == UioRw::UIO_READ {
            vop_read(vp, &mut auio, ioflg, cred)
        } else {
            vop_write(vp, &mut auio, ioflg, cred)
        };
        let again = error.is_err() && backout.tripped();
        drop(backout);
        if ioflg & IO_NODELOCKED == 0 {
            let _ = vop_unlock(vp);
        }

        // Backed out: all of it again, from the start. The iovec whose copy failed is there.
        if again
            && let (Some(v), Some(p)) = (user, p)
            && let Some(iov) = auio.uio_iov.first_mut()
        {
            *iov = v;
            auio.uio_resid = v.iov_len;
            if backouts != 0 {
                if let Err(e) = core_killed(p) {
                    break Err(e);
                }
                uvm_fault_pause();
            }
            backouts += 1;
            vn_fault_in(p, &[v], rw, v.iov_len);
            continue;
        }
        break error;
    };

    match aresid {
        Some(aresid) => *aresid = auio.uio_resid,
        None => {
            if auio.uio_resid != 0 && error.is_ok() {
                error = Err(Errno::EIO);
            }
        }
    }
    error
}

/// File table vnode read routine.
pub fn vn_read<G: FileGlue>(
    fp: &File<G>,
    uio: &mut Uio<'_, G::Proc>,
    fflags: i32,
) -> Result<(), Errno> {
    let vp = file_vnode(fp);
    let cred = file_cred(fp);
    let p = uio.uio_procp;

    klock::kernel_lock();

    // One round, and another after each that had to back out: each is a read of its own, whole
    // under the lock, of what is left.
    let mut brought_in = false;
    let error = loop {
        let count = uio.uio_resid;
        let _ = vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);

        let offset = if fflags & FO_POSITION == 0 {
            uio.uio_offset = fp.offset();
            uio.uio_offset
        } else {
            uio.uio_offset
        };

        // no wrap around of offsets except on character devices
        if vp.vtype() != VCHR && count as i64 > i64::MAX.wrapping_sub(offset) {
            let _ = vop_unlock(vp);
            break Err(Errno::EINVAL);
        }

        if vp.vtype() == VDIR {
            let _ = vop_unlock(vp);
            break Err(Errno::EISDIR);
        }

        let ioflag = if fp.flag() & FNONBLOCK != 0 {
            IO_NDELAY
        } else {
            0
        };
        let backout = CopyBackout::arm(p.filter(|_| vp.vtype() == VREG));
        let error = vop_read(vp, uio, ioflag, cred);
        let again = error.is_err() && backout.tripped();
        drop(backout);
        if fflags & FO_POSITION == 0 {
            fp.advance_offset((count - uio.uio_resid) as Off);
        }
        let _ = vop_unlock(vp);

        // The copy stopped at the head of what is left of the iovecs.
        if again && let Some(p) = p {
            if brought_in
                && uio.uio_resid == count
                && let Err(e) = backed_out_again(p)
            {
                break Err(e);
            }
            vn_fault_in(p, uio.uio_iov, UioRw::UIO_READ, VN_FAULTIN_MAX);
            brought_in = true;
            continue;
        }
        break error;
    };
    klock::kernel_unlock();
    error
}

/// Why a write under the lock was undone and is to be made again ([`CopyBackout`]).
#[derive(Clone, Copy, PartialEq, Eq)]
enum BackedOut {
    /// Its copy would have waited for another thread.
    Waits,
    /// Its copy would have asked a process for a page.
    Served,
}

/// What a write under the lock is ([`write_once`]).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Round {
    /// The whole of write(2)'s, whose copy waits for whom it must, as the C's.
    Waits,
    /// The whole of it, and a fault of its copy may back out.
    MayBackOut,
    /// A piece of it, out of the kernel's memory ([`write_in_pieces`]).
    Piece,
}

/// One write of `round` to `fp`'s vnode `vp`, whole, under its lock, at the file's offset
/// unless the caller gave one (`FO_POSITION`); the file's offset then moves by what was
/// written. When a fault of its copy backs out the file system has undone the write, and no
/// offset has moved. An error moves it as the C's does, by what the file system took and did
/// not give back; but not that of a piece, none of which is told as written.
fn write_once<G: FileGlue>(
    fp: &File<G>,
    vp: &'static Vnode<G::Proc>,
    round: &mut Uio<'_, G::Proc>,
    fflags: i32,
    ioflag: i32,
    what: Round,
) -> (Result<(), Errno>, Option<BackedOut>) {
    let count = round.uio_resid;
    let _ = vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
    if fflags & FO_POSITION == 0 {
        round.uio_offset = fp.offset();
    }
    let backout = CopyBackout::arm(round.uio_procp.filter(|_| what == Round::MayBackOut));
    let error = vop_write(vp, round, ioflag, file_cred(fp));
    let backed_out = match error {
        Err(_) if backout.served() => Some(BackedOut::Served),
        Err(_) if backout.tripped() => Some(BackedOut::Waits),
        _ => None,
    };
    drop(backout);
    let told = backed_out.is_none() && (error.is_ok() || what != Round::Piece);
    if told && fflags & FO_POSITION == 0 {
        if ioflag & IO_APPEND != 0 {
            fp.set_offset(round.uio_offset);
        } else {
            fp.advance_offset((count - round.uio_resid) as Off);
        }
    }
    let _ = vop_unlock(vp);
    (error, backed_out)
}

/// The write of `uio` in pieces of [`VN_FAULTIN_MAX`]: each is copied into the kernel's
/// memory with no vnode locked, where its faults may wait for whom they must, and written from
/// there under the lock. For a write whose buffer a process serves and does not stay in
/// memory until the lock is taken: it ends, however often its pages are taken away, but it is
/// no longer one write.
///
/// The bytes of a piece that failed do not count, whatever the file system says that it took.
/// After an error, what the pieces before it wrote is a short write, and the next one meets the
/// error. On a file system that cannot take a write back (`undoes` is false) the error itself is
/// the answer, as of the C's one write, which leaves part of it there too: there is no next one
/// for it, since NFS tells of a piece that its server refused at the piece after it, once.
///
/// At the limit on the size of a file it ends as the C's, which `vn_fsizechk` cuts there: only a
/// write that begins at the limit is a signal and an error.
fn write_in_pieces<G: FileGlue>(
    fp: &File<G>,
    vp: &'static Vnode<G::Proc>,
    uio: &mut Uio<'_, G::Proc>,
    fflags: i32,
    ioflag: i32,
    undoes: bool,
) -> Result<(), Errno> {
    let count = uio.uio_resid;
    let room = MArray::new(M_TEMP, M_WAITOK, count.min(VN_FAULTIN_MAX), |_| 0u8);
    let mut room = room.ok_or(Errno::ENOMEM)?;
    let (mut left, mut offset) = (count, uio.uio_offset);
    let limit = uio.uio_procp.and_then(|p| fsize_limit(vp, ioflag, p));
    let mut error = Ok(());
    while left != 0 {
        if left != count && limit.is_some_and(|limit| offset >= limit) {
            break;
        }
        let n = left.min(room.len());
        error = G::uiomove(&mut room[..n], uio);
        if error.is_err() {
            break;
        }
        let mut iov = [Iovec::new()];
        let mut piece = Uio::kernel_write(&mut iov, &room[..n], uio.uio_procp);
        piece.uio_offset = offset;
        (error, _) = write_once(fp, vp, &mut piece, fflags, ioflag, Round::Piece);
        if error.is_err() {
            break;
        }
        left -= n - piece.uio_resid;
        offset = piece.uio_offset;
        if piece.uio_resid != 0 {
            break;
        }
    }
    (uio.uio_offset, uio.uio_resid) = (offset, left);
    if undoes && left != count {
        return Ok(());
    }
    error
}

/// File table vnode write routine.
pub fn vn_write<G: FileGlue>(
    fp: &File<G>,
    uio: &mut Uio<'_, G::Proc>,
    fflags: i32,
) -> Result<(), Errno> {
    let vp = file_vnode(fp);
    let mut ioflag = IO_UNIT;

    klock::kernel_lock();

    // note: pwrite/pwritev are unaffected by O_APPEND
    if vp.vtype() == VREG && fp.flag() & O_APPEND != 0 && fflags & FO_POSITION == 0 {
        ioflag |= IO_APPEND;
    }
    if fp.flag() & FNONBLOCK != 0 {
        ioflag |= IO_NDELAY;
    }
    if fp.flag() & FFSYNC != 0
        || vp
            .mount()
            .is_some_and(|mp| mp.flag() & MNT_SYNCHRONOUS != 0)
    {
        ioflag |= IO_SYNC;
    }
    let count = uio.uio_resid;
    let p = uio.uio_procp;
    // An append to a file system that cannot undo part of it must not be done again.
    let undoes = !matches!(vp.tag(), VT_NFS | VT_FUSEFS);
    let what = if vp.vtype() == VREG && (undoes || ioflag & IO_APPEND == 0) {
        Round::MayBackOut
    } else {
        Round::Waits
    };

    // One round, and another after each that had to back out, which its file system has undone:
    // the whole write again, its offset read again. A copy consumes the iovecs, so each round
    // has its own.
    let mut iovs = IovBuf::new();
    let mut brought_in = false;
    let error = loop {
        let uio_iov = match iovs.copy_of(uio.uio_iov) {
            Ok(iov) => iov,
            Err(e) => break Err(e),
        };
        let mut round = Uio {
            uio_iov,
            uio_offset: uio.uio_offset,
            uio_resid: count,
            uio_segflg: uio.uio_segflg,
            uio_rw: uio.uio_rw,
            uio_procp: p,
        };
        let (error, backed_out) = write_once(fp, vp, &mut round, fflags, ioflag, what);
        if let (Some(why), Some(p)) = (backed_out, p) {
            if brought_in && why == BackedOut::Served {
                break write_in_pieces(fp, vp, uio, fflags, ioflag, undoes);
            }
            if brought_in && let Err(e) = backed_out_again(p) {
                break Err(e);
            }
            vn_fault_in(p, uio.uio_iov, UioRw::UIO_WRITE, usize::MAX);
            brought_in = true;
            continue;
        }
        (uio.uio_offset, uio.uio_resid) = (round.uio_offset, round.uio_resid);
        break error;
    };

    klock::kernel_unlock();
    error
}

/// File table wrapper for `vn_stat`.
pub fn vn_statfile<G: FileGlue>(
    fp: &File<G>,
    sb: &mut Stat,
    p: &Thread<G::Proc>,
) -> Result<(), Errno> {
    let vp = file_vnode(fp);

    klock::kernel_lock();
    let error = vn_stat(vp, sb, p);
    klock::kernel_unlock();

    error
}

/// vnode stat routine.
pub fn vn_stat<G: ProcGlue>(
    vp: &'static Vnode<G>,
    sb: &mut Stat,
    p: &Thread<G>,
) -> Result<(), Errno> {
    let mut va = Vattr::new();

    vop_getattr(vp, &mut va, Cred::real(p.ucred()), p)?;
    // Copy from vattr table
    *sb = Stat::default();
    sb.st_dev = va.va_fsid as i32;
    sb.st_ino = va.va_fileid;
    let mut mode = va.va_mode;
    mode |= match vp.vtype() {
        VREG => S_IFREG,
        VDIR => S_IFDIR,
        VBLK => S_IFBLK,
        VCHR => S_IFCHR,
        VLNK => S_IFLNK,
        VSOCK => S_IFSOCK,
        VFIFO => S_IFIFO,
        _ => return Err(Errno::EBADF),
    };
    sb.st_mode = mode;
    sb.st_nlink = va.va_nlink;
    sb.st_uid = va.va_uid;
    sb.st_gid = va.va_gid;
    sb.st_rdev = va.va_rdev;
    sb.st_size = va.va_size as Off;
    sb.st_atim = va.va_atime;
    sb.st_mtim = va.va_mtime;
    sb.st_ctim = va.va_ctime;
    sb.st_blksize = va.va_blocksize as i32;
    sb.st_flags = va.va_flags as u32;
    sb.st_gen = va.va_gen as u32;
    sb.st_blocks = (va.va_bytes / S_BLKSIZE as u64) as i64;
    Ok(())
}

/// File table vnode ioctl routine.
pub fn vn_ioctl<G: FileGlue>(
    fp: &File<G>,
    com: u64,
    data: &mut [u8],
    p: &Thread<G::Proc>,
) -> Result<(), Errno> {
    let vp = file_vnode(fp);
    let cred = Cred::real(p.ucred());
    let mut vattr = Vattr::new();
    let mut error = Err(Errno::ENOTTY);

    klock::kernel_lock();
    match vp.vtype() {
        VREG | VDIR => {
            if com == FIONREAD {
                error = vop_getattr(vp, &mut vattr, cred, p);
                if error.is_ok() {
                    let n = (vattr.va_size as i64).wrapping_sub(crate::file::foffset(fp));
                    if let Some(out) = data.get_mut(..size_of::<i32>()) {
                        out.copy_from_slice(&(n as i32).to_ne_bytes());
                    }
                }
            } else if com == FIOASYNC {
                // XXX
                error = Ok(()); // XXX
            }
        }

        VFIFO | VCHR | VBLK => {
            error = vop_ioctl(vp, com, data, fp.flag(), cred, p);
            if error.is_ok() && com == TIOCSCTTY {
                let ovp = {
                    let r = klock::reader();
                    p.process().session(&r).and_then(|s| {
                        let ovp = s.ttyvp.get();
                        s.ttyvp.set(Some(vp));
                        vref(vp);
                        ovp
                    })
                };
                // The reader is gone before vrele, which may sleep (VOP_INACTIVE).
                if let Some(ovp) = ovp {
                    vrele(ovp);
                }
            }
        }

        _ => {}
    }
    klock::kernel_unlock();

    error
}

/// File table vnode close routine.
pub fn vn_closefile<G: FileGlue>(fp: &File<G>, p: Option<&Thread<G::Proc>>) -> Result<(), Errno> {
    let vp = file_vnode(fp);

    klock::kernel_lock();
    if fp.f_iflags.load(Ordering::SeqCst) & FIF_HASLOCK != 0 {
        let mut lf = Flock {
            l_whence: SEEK_SET as i16,
            l_start: 0,
            l_len: 0,
            l_type: F_UNLCK,
            ..Flock::default()
        };
        let _ = vop_advlock(
            vp,
            LockOwner::File(fp.addr()),
            i32::from(F_UNLCK),
            &mut lf,
            F_FLOCK,
        );
    }
    let error = vn_close(vp, fp.flag(), file_cred(fp), p);
    klock::kernel_unlock();
    error
}

/// `vn_kqfilter(fp, kn)`: the vnode's `VOP_KQFILTER`.
pub fn vn_kqfilter<G: FileGlue>(fp: &File<G>, kn: &Knote<G::Proc>) -> Result<(), Errno> {
    klock::kernel_lock();
    let error = vop_kqfilter(file_vnode(fp), fp.flag(), kn);
    klock::kernel_unlock();
    error
}

/// `vn_seek(fp, offset, whence, p)`: the file table's `lseek` of a vnode.
pub fn vn_seek<G: FileGlue>(
    fp: &File<G>,
    offset: &mut Off,
    whence: i32,
    p: &Thread<G::Proc>,
) -> Result<(), Errno> {
    let cred = Cred::real(p.ucred());
    let vp = file_vnode(fp);
    let mut vattr = Vattr::new();

    if vp.vtype() == VFIFO {
        return Err(Errno::ESPIPE);
    }

    let _ = vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);

    let special = vp.vtype() == VCHR;

    let error = 'out: {
        let newoff = match whence {
            SEEK_CUR => fp.offset().wrapping_add(*offset),
            SEEK_END => {
                klock::kernel_lock();
                let error = vop_getattr(vp, &mut vattr, cred, p);
                klock::kernel_unlock();
                if let Err(e) = error {
                    break 'out Err(e);
                }
                offset.wrapping_add(vattr.va_size as Off)
            }
            SEEK_SET => *offset,
            _ => break 'out Err(Errno::EINVAL),
        };
        if !special && newoff < 0 {
            break 'out Err(Errno::EINVAL);
        }
        fp.set_offset(newoff);
        *offset = newoff;
        Ok(())
    };

    let _ = vop_unlock(vp);
    error
}

impl<G: FileGlue> FileOps<G> for VnodeFileOps {
    fn read(&self, fp: &File<G>, uio: &mut Uio<'_, G::Proc>, fflags: i32) -> Result<(), Errno> {
        vn_read(fp, uio, fflags)
    }
    fn write(&self, fp: &File<G>, uio: &mut Uio<'_, G::Proc>, fflags: i32) -> Result<(), Errno> {
        vn_write(fp, uio, fflags)
    }
    fn ioctl(
        &self,
        fp: &File<G>,
        com: u64,
        data: &mut [u8],
        p: &Thread<G::Proc>,
    ) -> Result<(), Errno> {
        vn_ioctl(fp, com, data, p)
    }
    fn kqfilter(&self, fp: &File<G>, kn: &Knote<G::Proc>) -> Result<(), Errno> {
        vn_kqfilter(fp, kn)
    }
    fn stat(&self, fp: &File<G>, st: &mut Stat, p: &Thread<G::Proc>) -> Result<(), Errno> {
        vn_statfile(fp, st, p)
    }
    fn close(&self, fp: &File<G>, p: Option<&Thread<G::Proc>>) -> Result<(), Errno> {
        vn_closefile(fp, p)
    }
    fn seek(
        &self,
        fp: &File<G>,
        off: &mut Off,
        whence: i32,
        p: &Thread<G::Proc>,
    ) -> Result<(), Errno> {
        vn_seek(fp, off, whence, p)
    }
}

/// Common code for vnode access operations.
///
/// Check if a directory can be found inside another in the hierarchy.
pub fn vn_isunder<G: ProcGlue>(
    lvp: &'static Vnode<G>,
    rvp: &'static Vnode<G>,
    p: &Thread<G>,
) -> bool {
    vfs_getcwd_common(lvp, Some(rvp), None, (MAXPATHLEN / 2) as i32, 0, p).is_ok()
}
/* </CODE> */
/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests for the vnode operations over the kernel's test file system: `vn_open`'s
    // checks and errors (LZ's open_stat_close and the cases of the C), `vn_stat`'s types,
    // `vn_rdwr`'s three buffers, `vn_writechk`, `vn_fsizechk`'s clamp, and the file table's
    // operations (`VnodeFileOps`: read, seek, ioctl, stat, close).

    use core::sync::atomic::Ordering as Mem;

    use super::*;
    use crate::file::descrip::{falloc, fdinsert, fdplock};
    use crate::file::{DTYPE_VNODE, FileRef};
    use crate::fs::namei::NiDirp;
    use crate::fs::subr::{vattr_null, vinvalbuf};
    use crate::fs::testfs::{
        A, F, S, SETATTRS, TestFiles, TestGlue, any_locked, node_of, test_thread, vget_node,
    };
    use crate::fs::vnode::V_SAVE;
    use crate::fs::vops::vop_setattr;
    use crate::testutil::{TestFileData, USER_BASE};
    use hal::sync::sleep::INFSLP;
    use sysdefs::sig::signal::{SIGKILL, SIGTERM, sigmask};

    type G = TestGlue;

    /// `vn_open(path, fmode)`: the vnode, locked and referenced, or the error.
    fn open(
        p: &'static Thread<G>,
        path: &'static [u8],
        fmode: i32,
    ) -> Result<&'static Vnode<G>, Errno> {
        let mut nd = crate::fs::lookup::ndinit(0, 0, NiDirp::Sys(path), p);
        vn_open(&mut nd, fmode, 0o644)?;
        Ok(nd.ni_vp.unwrap())
    }

    /// `vn_close` of a vnode `open` returned (locked).
    fn close(p: &'static Thread<G>, vp: &'static Vnode<G>, fmode: i32) {
        let _ = vop_unlock(vp);
        vn_close(vp, fmode, Cred::real(p.ucred()), Some(p)).unwrap();
    }

    #[test]
    fn open_stat_close() {
        let (_g, p) = test_thread();
        let vp = open(p, b"/f", FREAD).unwrap();
        assert!(node_of(vp).is_some_and(|n| n.idx == F));
        let uses = vp.usecount();
        let mut st = Stat::default();
        vn_stat(vp, &mut st, p).unwrap();
        assert_eq!(st.st_mode, S_IFREG | 0o755);
        assert_eq!(
            (st.st_ino, st.st_size, st.st_blksize, st.st_blocks),
            (105, 512, 512, 2)
        );
        assert_eq!((st.st_dev, st.st_nlink), (99, 1));
        close(p, vp, FREAD);
        assert_eq!(vp.usecount(), uses - 1);
        assert!(!any_locked());

        // The types: a directory, a socket.
        let mp = vp.mount().unwrap();
        let dvp = vget_node(mp, A).unwrap();
        vn_stat(dvp, &mut st, p).unwrap();
        assert_eq!(st.st_mode & S_IFDIR, S_IFDIR);
        vput(dvp);
        let svp = vget_node(mp, S).unwrap();
        vn_stat(svp, &mut st, p).unwrap();
        assert_eq!(st.st_mode & 0o170000, S_IFSOCK);
        vput(svp);
    }

    #[test]
    fn open_refuses_what_the_c_refuses() {
        let (_g, p) = test_thread();
        // The flags.
        assert_eq!(open(p, b"/f", 0).err(), Some(Errno::EINVAL));
        assert_eq!(open(p, b"/f", FREAD | O_TRUNC).err(), Some(Errno::EINVAL));
        assert_eq!(
            open(p, b"/a", FREAD | O_CREAT | O_DIRECTORY).err(),
            Some(Errno::EINVAL)
        );
        // What the name is.
        assert_eq!(
            open(p, b"/f", FREAD | O_CREAT | O_EXCL).err(),
            Some(Errno::EEXIST)
        );
        assert_eq!(open(p, b"/a", FREAD | O_CREAT).err(), Some(Errno::EISDIR));
        assert_eq!(open(p, b"/a", FWRITE).err(), Some(Errno::EISDIR));
        assert_eq!(
            open(p, b"/f", FREAD | O_DIRECTORY).err(),
            Some(Errno::ENOTDIR)
        );
        assert_eq!(open(p, b"/s", FREAD).err(), Some(Errno::EOPNOTSUPP));
        assert_eq!(open(p, b"/nope", FREAD).err(), Some(Errno::ENOENT));
        // A creation the file system cannot make, and one its directory refuses.
        crate::fs::testfs::set_create_error(Errno::EOPNOTSUPP);
        assert_eq!(
            open(p, b"/a/new", FWRITE | O_CREAT).err(),
            Some(Errno::EOPNOTSUPP)
        );
        assert_eq!(
            open(p, b"/a/c/d/new", FWRITE | O_CREAT).err(),
            Some(Errno::EACCES)
        );
        assert!(!any_locked());

        // O_TRUNC of a regular file truncates it (VOP_SETATTR), and a writer is counted.
        let before = SETATTRS.load(Mem::SeqCst);
        let vp = open(p, b"/f", FWRITE | O_TRUNC).unwrap();
        assert_eq!(SETATTRS.load(Mem::SeqCst), before + 1);
        assert_eq!(vp.writecount(), 1);
        close(p, vp, FWRITE);
        assert_eq!(vp.writecount(), 0);
        // On a read-only file system a regular file is not writable (vn_writechk).
        let mp = vp.mount().unwrap();
        mp.flag_set(MNT_RDONLY);
        assert_eq!(open(p, b"/f", FWRITE).err(), Some(Errno::EROFS));
        assert_eq!(vn_writechk(vp), Err(Errno::EROFS));
        mp.flag_clr(MNT_RDONLY);
        assert_eq!(vn_writechk(vp), Ok(()));
        assert!(!any_locked());
    }

    #[test]
    fn rdwr_takes_a_kernel_slice_or_a_user_range() {
        let (_g, p) = test_thread();
        let vp = open(p, b"/f", FREAD).unwrap();
        let _ = vop_unlock(vp);
        let cred = Cred::real(p.ucred());
        // The test file reads 64 bytes at most: 36 of 100 are left.
        let mut buf = [0u8; 100];
        let mut resid = 0;
        vn_rdwr(
            UioRw::UIO_READ,
            vp,
            RdwrBuf::Kernel(&mut buf),
            0,
            0,
            cred,
            Some(&mut resid),
            Some(p),
        )
        .unwrap();
        assert_eq!(resid, 36);
        // Without aresid a short transfer is EIO.
        assert_eq!(
            vn_rdwr(
                UioRw::UIO_READ,
                vp,
                RdwrBuf::Kernel(&mut buf),
                0,
                0,
                cred,
                None,
                Some(p)
            ),
            Err(Errno::EIO)
        );
        // A user range gets the bytes.
        let ub = USER_BASE + 0x6800;
        vn_rdwr(
            UioRw::UIO_READ,
            vp,
            RdwrBuf::User { addr: ub, len: 64 },
            0,
            0,
            cred,
            None,
            Some(p),
        )
        .unwrap();
        let mut out = [0u8; 64];
        hal::user::UserPtr::<u8>::new(ub)
            .copyin_slice(&mut out)
            .unwrap();
        assert!(out.iter().all(|&c| c == b'x'));
        // A write from a kernel slice: VOP_WRITE gets all of it, with the caller's flags (the
        // test file system records the size and the ioflag).
        assert_eq!(
            vn_rdwr(
                UioRw::UIO_WRITE,
                vp,
                RdwrBuf::KernelRead(&buf),
                0,
                crate::fs::vnode::IO_UNIT,
                cred,
                None,
                Some(p)
            ),
            Ok(())
        );
        assert_eq!(
            crate::fs::testfs::last_write(),
            Some((buf.len(), crate::fs::vnode::IO_UNIT))
        );
        assert!(!any_locked());
        vn_close(vp, FREAD, cred, Some(p)).unwrap();
    }

    #[test]
    fn fsizechk_clamps_a_write_at_the_limit() {
        let (_g, p) = test_thread();
        let mut limits = crate::proc::resource::Plimit::new();
        for l in &mut limits.pl_rlimit {
            l.rlim_cur = sysdefs::proc::resource::RLIM_INFINITY;
            l.rlim_max = sysdefs::proc::resource::RLIM_INFINITY;
        }
        limits.pl_rlimit[RLIMIT_FSIZE].rlim_cur = 1000;
        drop(
            p.process()
                .set_limit(crate::proc::resource::PlimitRef::new(limits)),
        );
        let vp = open(p, b"/f", FREAD).unwrap();
        let mut iov = [Iovec::new()];
        let buf = [0u8; 200];
        // A clamp sends no signal, so it asks for no pin (the glue has none for `p` yet).
        let mut uio = Uio::kernel_write(&mut iov, &buf, Some(p));
        uio.uio_offset = 900;
        assert_eq!(vn_fsizechk(vp, &mut uio, 0), Ok(100));
        assert_eq!(uio.uio_resid, 100);
        // No limit with IO_NOLIMIT, nor without a thread, nor for a directory.
        let mut uio = Uio::kernel_write(&mut iov, &buf, Some(p));
        uio.uio_offset = 900;
        assert_eq!(vn_fsizechk(vp, &mut uio, IO_NOLIMIT), Ok(0));
        uio.uio_procp = None;
        assert_eq!(vn_fsizechk(vp, &mut uio, 0), Ok(0));
        assert_eq!(uio.uio_resid, 200);
        // At the limit: the signal and EFBIG; a glue that cannot pin the thread for the signal
        // never goes on without it.
        let signal = || crate::sig::sigpending_all(p) & sysdefs::sig::signal::sigmask(SIGXFSZ) != 0;
        let mut uio = Uio::kernel_write(&mut iov, &buf, Some(p));
        uio.uio_offset = 1000;
        let unpinned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            vn_fsizechk(vp, &mut uio, 0)
        }));
        assert!(unpinned.is_err() && !signal());
        crate::testutil::pin_thread(p);
        crate::sig::test_sigacts(p.process());
        assert_eq!(vn_fsizechk(vp, &mut uio, 0), Err(Errno::EFBIG));
        assert!(signal());
        assert_eq!((uio.uio_offset, uio.uio_resid), (1000, 200));
        close(p, vp, FREAD);
    }

    /// A vnode file of `p` (descriptor and reference) on `vp`, as `vn_open`'s caller makes
    /// one.
    fn file_on(
        p: &'static Thread<G>,
        vp: &'static Vnode<G>,
        flag: i32,
    ) -> (FileRef<TestFiles>, i32) {
        let mut g = fdplock(p.fd());
        let (fp, fd) = falloc(p, &mut g).unwrap();
        fp.f_flag.store(flag as u32, Mem::SeqCst);
        fp.install(
            DTYPE_VNODE,
            &VNOPS,
            TestFileData {
                kvnode: Some(vp),
                ..TestFileData::default()
            },
        );
        fdinsert(&mut g, fd, 0, &fp);
        (fp, fd)
    }

    #[test]
    fn the_file_operations_of_a_vnode_file() {
        let (_g, p) = test_thread();
        let vp = open(p, b"/f", FREAD).unwrap();
        let _ = vop_unlock(vp);
        let (fp, _fd) = file_on(p, vp, FREAD);
        // read: the offset advances by what moved.
        let ub = USER_BASE + 0x6800;
        let mut iov = [Iovec {
            iov_base: core::ptr::without_provenance_mut(ub),
            iov_len: 8,
        }];
        let mut uio = Uio {
            uio_iov: &mut iov,
            uio_offset: 0,
            uio_resid: 8,
            uio_segflg: UioSeg::UIO_USERSPACE,
            uio_rw: UioRw::UIO_READ,
            uio_procp: Some(p),
        };
        VNOPS.read(&fp, &mut uio, 0).unwrap();
        assert_eq!(fp.offset(), 8);
        // seek: SET, CUR, END (the size, 512), and the refusals.
        let mut off = 10;
        VNOPS.seek(&fp, &mut off, SEEK_SET, p).unwrap();
        assert_eq!((off, fp.offset()), (10, 10));
        let mut off = 5;
        VNOPS.seek(&fp, &mut off, SEEK_CUR, p).unwrap();
        assert_eq!(fp.offset(), 15);
        let mut off = -2;
        VNOPS.seek(&fp, &mut off, SEEK_END, p).unwrap();
        assert_eq!(fp.offset(), 510);
        assert_eq!(VNOPS.seek(&fp, &mut 0, 9, p), Err(Errno::EINVAL));
        assert_eq!(VNOPS.seek(&fp, &mut -1, SEEK_SET, p), Err(Errno::EINVAL));
        // ioctl: FIONREAD is what is left after the offset.
        let mut data = [0u8; 4];
        VNOPS.ioctl(&fp, FIONREAD, &mut data, p).unwrap();
        assert_eq!(i32::from_ne_bytes(data), 512 - 510);
        assert_eq!(VNOPS.ioctl(&fp, FIOASYNC, &mut data, p), Ok(()));
        assert_eq!(VNOPS.ioctl(&fp, 0x1234, &mut data, p), Err(Errno::ENOTTY));
        // stat.
        let mut st = Stat::default();
        VNOPS.stat(&fp, &mut st, p).unwrap();
        assert_eq!(st.st_ino, 105);
        // close: the vnode's reference goes (vn_close).
        let uses = vp.usecount();
        VNOPS.close(&fp, Some(p)).unwrap();
        assert_eq!(vp.usecount(), uses - 1);
        assert!(!any_locked());
        core::mem::forget(fp);
    }

    /// Where the tests of a copy that backs out have their buffer.
    const UB: usize = USER_BASE + 0x6800;

    /// The user iovecs of `lens`, one after another from [`UB`].
    fn iovs<const N: usize>(lens: [usize; N]) -> [Iovec; N] {
        let mut at = UB;
        lens.map(|iov_len| {
            let iov_base = core::ptr::without_provenance_mut(at);
            at += iov_len;
            Iovec { iov_base, iov_len }
        })
    }

    /// A transfer of all of `iov` for `p`, from `offset`.
    fn user_uio<'a>(
        p: &'static Thread<G>,
        iov: &'a mut [Iovec],
        rw: UioRw,
        offset: Off,
    ) -> Uio<'a, G> {
        Uio {
            uio_resid: iov.iter().map(|v| v.iov_len).sum(),
            uio_iov: iov,
            uio_offset: offset,
            uio_segflg: UioSeg::UIO_USERSPACE,
            uio_rw: rw,
            uio_procp: Some(p),
        }
    }

    /// Counts the times a buffer is brought in on this thread ([`vn_fault_in`] asks for the
    /// address space) and asserts at each that no vnode is locked and that its faults may wait.
    fn count_fault_ins(p: &'static Thread<G>) -> std::rc::Rc<core::cell::Cell<usize>> {
        let n = std::rc::Rc::new(core::cell::Cell::new(0));
        let seen = n.clone();
        crate::fs::testfs::set_vmspace_hook(std::boxed::Box::new(move || {
            assert!(!any_locked(), "a vnode is locked while the buffer comes in");
            assert_eq!(p.p_copyfault.get(), COPYFAULT_OFF, "still armed");
            seen.set(seen.get() + 1);
        }));
        n
    }

    /// The bytes at [`UB`].
    fn user_bytes(n: usize) -> std::vec::Vec<u8> {
        let mut out = std::vec![0u8; n];
        hal::user::UserPtr::<u8>::new(UB)
            .copyin_slice(&mut out)
            .unwrap();
        out
    }

    /// Row 1004, a read: the second iovec's page would make the copy wait, three times. Each
    /// time the vnode is unlocked while the page comes in, and the read goes on: every byte
    /// once, the offset moved once by each. With `FO_POSITION` the file's offset stays.
    #[test]
    fn a_read_that_backs_out_goes_on_without_the_lock_held() {
        let (_g, p) = test_thread();
        let vp = open(p, b"/f", FREAD).unwrap();
        let _ = vop_unlock(vp);
        let bytes: std::vec::Vec<u8> = (0..200).collect();
        crate::fs::testfs::set_contents(F, &bytes);
        let (fp, _fd) = file_on(p, vp, FREAD);
        let brought = count_fault_ins(p);
        for (flags, from, offset) in [(0, 10, 130), (FO_POSITION, 50, 130)] {
            if flags == 0 {
                fp.set_offset(from);
            }
            crate::testutil::set_uiomove_busy(1, 3);
            let mut iov = iovs([50, 70]);
            let mut uio = user_uio(p, &mut iov, UioRw::UIO_READ, from);
            assert_eq!(VNOPS.read(&fp, &mut uio, flags), Ok(()));
            assert_eq!((uio.uio_resid, uio.uio_offset), (0, from + 120));
            assert_eq!(fp.offset(), offset, "the file's offset");
            assert_eq!(brought.replace(0), 3, "one fault-in a refusal");
            let from = from as usize;
            assert_eq!(user_bytes(120), &bytes[from..from + 120]);
            assert_eq!(p.p_copyfault.get(), COPYFAULT_OFF);
            assert!(!any_locked());
        }
        // The file ends before the buffer does: the bytes there are, as any read.
        crate::testutil::set_uiomove_busy(1, 1);
        let mut iov = iovs([50, 70]);
        let mut uio = user_uio(p, &mut iov, UioRw::UIO_READ, 100);
        assert_eq!(VNOPS.read(&fp, &mut uio, FO_POSITION), Ok(()));
        assert_eq!((uio.uio_resid, uio.uio_offset), (20, 200));
        assert_eq!(crate::testutil::uiomove_waits(), 0, "no copy waited locked");
        vn_close(vp, FREAD, Cred::real(p.ucred()), Some(p)).unwrap();
        core::mem::forget(fp);
    }

    /// A page that is taken away each time it comes in: the read moves nothing more and does
    /// not spin. It pauses with no vnode locked, where a `SIGKILL` ends it, or another thread
    /// that ends the process; no other signal does, as in the C.
    #[test]
    fn a_read_that_gets_nowhere_ends_at_a_kill() {
        let (_g, p) = test_thread();
        let vp = open(p, b"/f", FREAD).unwrap();
        let _ = vop_unlock(vp);
        crate::fs::testfs::set_contents(F, &[7; 200]);
        let (fp, _fd) = file_on(p, vp, FREAD);
        let brought = count_fault_ins(p);
        for (sig, flag, times, want) in [
            (SIGTERM, 0, 4, (Ok(()), 0, 120, 4)),
            (SIGKILL, 0, 20, (Err(Errno::EINTR), 70, 50, 1)),
            (0, PS_SINGLEEXIT, 20, (Err(Errno::EINTR), 70, 50, 1)),
        ] {
            let _pending = Pending::set(p, sig, flag);
            fp.set_offset(0);
            crate::testutil::set_uiomove_busy(1, times);
            let mut iov = iovs([50, 70]);
            let mut uio = user_uio(p, &mut iov, UioRw::UIO_READ, 0);
            let r = VNOPS.read(&fp, &mut uio, 0);
            let got = (r, uio.uio_resid, fp.offset(), brought.replace(0));
            assert_eq!(got, want, "signal {sig}, {times} times");
            assert!(!any_locked());
        }
        crate::testutil::set_uiomove_busy(0, 0);
        vn_close(vp, FREAD, Cred::real(p.ucred()), Some(p)).unwrap();
        core::mem::forget(fp);
    }

    /// A signal pending for a thread, or a flag of its process, while a test looks at it.
    struct Pending(&'static Thread<G>, u32);

    impl Pending {
        fn set(p: &'static Thread<G>, sig: i32, flag: u32) -> Self {
            let set = if sig == 0 { 0 } else { sigmask(sig) };
            p.p_siglist.store(set, Ordering::Relaxed);
            p.process().ps_flags.fetch_or(flag, Ordering::Relaxed);
            Self(p, flag)
        }
    }

    impl Drop for Pending {
        fn drop(&mut self) {
            self.0.p_siglist.store(0, Ordering::Relaxed);
            self.0
                .process()
                .ps_flags
                .fetch_and(!self.1, Ordering::Relaxed);
        }
    }

    /// Row 1004, a write: the copy backs out after its first iovec, once and more than once.
    /// Nothing counts as written, and it is made again whole, from its own offset or the
    /// file's: one write, whatever signal waits for it.
    #[test]
    fn a_write_that_backs_out_is_made_again_whole() {
        let (_g, p) = test_thread();
        crate::fs::testfs::keep_files();
        crate::fs::testfs::set_contents(F, &[b'-'; 40]);
        let vp = open(p, b"/f", FREAD | FWRITE).unwrap();
        let _ = vop_unlock(vp);
        let (fp, fd) = file_on(p, vp, FREAD | FWRITE);
        fp.set_offset(5);
        let bytes: std::vec::Vec<u8> = (100..130).collect();
        hal::user::UserPtr::<u8>::new(UB)
            .copyout_slice(&bytes)
            .unwrap();
        let brought = count_fault_ins(p);
        let write = |flags, offset| {
            let mut iov = iovs([10, 20]);
            let mut uio = user_uio(p, &mut iov, UioRw::UIO_WRITE, offset);
            crate::file::descrip::dofilewritev(p, fd, &mut uio, flags)
        };
        let filled = |at: usize| {
            let mut want = std::vec![b'-'; 40];
            want[at..at + 30].copy_from_slice(&bytes);
            Some(want)
        };
        for (flags, at, times, offset) in [(0, 5, 1, 35), (0, 5, 3, 35), (FO_POSITION, 8, 2, 5)] {
            let _pending = Pending::set(p, SIGTERM, 0);
            crate::fs::testfs::set_contents(F, &[b'-'; 40]);
            fp.set_offset(5);
            crate::testutil::set_uiomove_busy(1, times);
            assert_eq!(write(flags, 8), Ok(30), "not a short write");
            assert_eq!(fp.offset(), offset);
            assert_eq!(crate::fs::testfs::contents(F), filled(at));
            assert_eq!(brought.replace(0), times as usize);
            assert!(!any_locked());
            assert_eq!(p.p_copyfault.get(), COPYFAULT_OFF);
        }
        assert_eq!(crate::testutil::uiomove_waits(), 0, "no copy waited locked");

        // More iovecs than the stack holds, and an append.
        fp.f_flag.fetch_or(O_APPEND as u32, Ordering::Relaxed);
        crate::fs::testfs::set_contents(F, &[b'-'; 5]);
        crate::testutil::set_uiomove_busy(9, 1);
        let mut iov = iovs([3; 10]);
        let mut uio = user_uio(p, &mut iov, UioRw::UIO_WRITE, 0);
        assert_eq!(VNOPS.write(&fp, &mut uio, 0), Ok(()));
        assert_eq!((uio.uio_resid, uio.uio_offset, fp.offset()), (0, 35, 35));
        let mut want = std::vec![b'-'; 5];
        want.extend_from_slice(&bytes);
        assert_eq!(crate::fs::testfs::contents(F), Some(want));
        assert_eq!(brought.get(), 1);
        vn_close(vp, FREAD | FWRITE, Cred::real(p.ucred()), Some(p)).unwrap();
        core::mem::forget(fp);
    }

    /// The same on a real file system, ffs, over blocks that are there already: the first is
    /// copied, the copy of the second backs out. While the buffer comes in nothing is locked
    /// and the file has the first block new and the rest as it was; made again, the write is
    /// whole, and what it does not reach is as it was. An append past the end is undone, its
    /// blocks given back, and made again.
    #[test]
    fn a_write_to_ffs_that_backs_out_is_made_again_whole() {
        use crate::fs::ufs::ffs::testffs::{self, newfs, pattern};
        let (_g, p, mp) = testffs::setup(newfs::Image::new(newfs::FFS1_1G).finish());
        let vp = testffs::new_file(mp, p);
        let _ = vop_unlock(vp);
        let cred = Cred::real(p.ucred());
        let bs = newfs::FFS1_1G.bsize as usize;
        let mut old = pattern(3 * bs, 1);
        let b = RdwrBuf::Kernel(&mut old);
        vn_rdwr(UioRw::UIO_WRITE, vp, b, 0, IO_UNIT, cred, None, Some(p)).unwrap();
        testffs::sync(&[vp]);
        let read = move |n: usize| {
            let mut out = std::vec![0u8; n];
            let mut resid = 0;
            let b = RdwrBuf::Kernel(&mut out);
            let rw = UioRw::UIO_READ;
            vn_rdwr(rw, vp, b, 0, 0, Cred::NOCRED, Some(&mut resid), None).unwrap();
            out.truncate(n - resid);
            out
        };

        let new = pattern(2 * bs + 100, 77);
        hal::user::UserPtr::<u8>::new(UB)
            .copyout_slice(&new)
            .unwrap();
        let (fp, _fd) = file_on(p, vp, FREAD | FWRITE);
        let between = std::rc::Rc::new(core::cell::RefCell::new(std::vec::Vec::new()));
        let seen = between.clone();
        crate::fs::testfs::set_vmspace_hook(std::boxed::Box::new(move || {
            assert_eq!(p.p_copyfault.get(), COPYFAULT_OFF);
            seen.borrow_mut().push(read(4 * bs));
        }));
        let write = |append| {
            crate::testutil::set_uiomove_busy(1, 1);
            fp.f_flag.fetch_or(append as u32, Mem::Relaxed);
            let mut iov = iovs([2 * bs + 100]);
            let mut uio = user_uio(p, &mut iov, UioRw::UIO_WRITE, 0);
            let r = VNOPS.write(&fp, &mut uio, 0);
            (r, uio.uio_resid, fp.offset())
        };

        assert_eq!(write(0), (Ok(()), 0, 2 * bs as Off + 100));
        let mid = between.borrow_mut().pop().unwrap();
        assert!(between.borrow().is_empty(), "backed out once");
        assert_eq!(mid[..bs], new[..bs]);
        assert_eq!(mid[bs..], old[bs..]);
        let whole = [&new[..], &old[2 * bs + 100..]].concat();
        assert_eq!(read(4 * bs), whole);

        assert_eq!(write(O_APPEND), (Ok(()), 0, 5 * bs as Off + 100));
        assert_eq!(between.borrow_mut().pop().unwrap(), whole, "undone");
        assert_eq!(read(6 * bs), [&whole[..], &new[..]].concat());

        testffs::sync(&[vp]);
        core::mem::forget(fp);
    }

    /// `n` bytes, none of them zero, each other than the same byte of another `seed`'s (of the
    /// 250 before and after it).
    fn nonzero(n: usize, seed: usize) -> std::vec::Vec<u8> {
        (0..n).map(|i| ((i * 7 + seed) % 251) as u8 + 1).collect()
    }

    /// The file's bytes, read as another process reads them, at most `n`.
    fn read_all(vp: &'static Vnode<G>, n: usize) -> std::vec::Vec<u8> {
        let mut out = std::vec![0u8; n];
        let mut resid = 0;
        let b = RdwrBuf::Kernel(&mut out);
        let rw = UioRw::UIO_READ;
        vn_rdwr(rw, vp, b, 0, 0, Cred::NOCRED, Some(&mut resid), None).unwrap();
        out.truncate(n - resid);
        out
    }

    /// How the blocks are when the write that backs out finds them.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Blocks {
        /// On the disk only.
        Cold,
        /// In the cache, as on the disk.
        Cached,
        /// In the cache, with a write that the disk does not have yet.
        Delayed,
    }

    /// Writes over the file `vp` (unlocked) that back out, by a file system of blocks of `bs`
    /// bytes whose blocks 0 and 14 are found in two ways (directly and through an indirect
    /// block): what another process reads before the write is made again, and what is left
    /// when it never is, for the writer was killed, is at every byte the old one or the new
    /// one, in the cache and on the disk. A hole's old bytes are zeros (`holes`: the file
    /// system has them); where nothing was a hole there is no zero to read.
    fn writes_that_back_out(p: &'static Thread<G>, vp: &'static Vnode<G>, bs: usize, holes: bool) {
        let cred = Cred::real(p.ucred());
        let (fp, _fd) = file_on(p, vp, FREAD | FWRITE);
        let put = |off: usize, b: &[u8]| {
            let b = RdwrBuf::KernelRead(b);
            let off = off as Off;
            vn_rdwr(UioRw::UIO_WRITE, vp, b, off, IO_UNIT, cred, None, None).unwrap();
        };
        let forget_blocks = || {
            vn_lock(vp, LK_EXCLUSIVE | LK_RETRY).unwrap();
            vinvalbuf(vp, V_SAVE, cred, Some(p), 0, INFSLP).unwrap();
            let _ = vop_unlock(vp);
        };
        let set_size = |n: u64| {
            let mut va = Vattr::new();
            vattr_null(&mut va);
            va.va_size = n;
            vn_lock(vp, LK_EXCLUSIVE | LK_RETRY).unwrap();
            vop_setattr(vp, &mut va, cred, p).unwrap();
            let _ = vop_unlock(vp);
        };
        // The file ends in the middle of its block 17; blocks 5 and 15 may be holes.
        let size = 17 * bs + bs / 2;
        // (offset, the iovecs' lengths, how many of them are copied before one backs out)
        let writes = [
            ("a block, nothing copied", 14 * bs, [bs, 0, 0], 0),
            ("a block, half copied", 14 * bs, [bs / 2, bs / 2, 0], 1),
            ("a direct block", 0, [bs / 2, bs / 2, 0], 1),
            (
                "the second of three",
                13 * bs,
                [bs, bs / 4, 2 * bs - bs / 4],
                2,
            ),
            ("a part of a block", 14 * bs + 3, [bs / 4, bs / 4, 0], 1),
            ("a direct hole", 5 * bs, [bs / 2, bs / 2, 0], 1),
            ("a hole", 15 * bs, [bs, 0, 0], 0),
            ("half a hole", 15 * bs, [bs / 2, bs / 2, 0], 1),
            ("a part of a hole", 15 * bs + 9, [bs / 4, bs / 4, 0], 1),
            ("over the end", 17 * bs, [bs / 4, bs * 3 / 4, 0], 1),
            ("over the end by a part", 17 * bs, [bs / 4, bs / 2, 0], 1),
            ("at the end", size, [bs / 2, bs / 2, bs], 1),
            ("at the end, a block after", size, [bs / 2, bs / 2, bs], 2),
            ("past the end", 19 * bs, [bs / 2, bs / 2, 0], 1),
        ];
        let mut seed = 0;
        for (what, off, lens, skip) in writes {
            for blocks in [Blocks::Cold, Blocks::Cached, Blocks::Delayed] {
                for killed in [false, true] {
                    let name = std::format!("{what}, {blocks:?}, killed {killed}");
                    seed += 2;
                    // The blocks given back hold an earlier round's bytes on the disk.
                    set_size(0);
                    let mut old = nonzero(size, seed);
                    if holes {
                        old[5 * bs..6 * bs].fill(0);
                        old[15 * bs..16 * bs].fill(0);
                        put(0, &old[..5 * bs]);
                        put(6 * bs, &old[6 * bs..15 * bs]);
                        put(16 * bs, &old[16 * bs..]);
                    } else {
                        put(0, &old);
                    }
                    forget_blocks();
                    if blocks != Blocks::Cold {
                        assert_eq!(read_all(vp, 2 * size), old, "{name}");
                    }
                    if blocks == Blocks::Delayed {
                        for at in [2, 13 * bs + 2, 14 * bs + 2, 17 * bs + 2] {
                            let late = nonzero(5, seed + 100);
                            put(at, &late);
                            old[at..at + 5].copy_from_slice(&late);
                        }
                    }

                    let n: usize = lens.iter().sum();
                    let new = nonzero(n, seed + 1);
                    let mut after = old.clone();
                    after.resize(size.max(off + n), 0);
                    after[off..off + n].copy_from_slice(&new);
                    let either = {
                        let (old, after, name) = (old.clone(), after.clone(), name.clone());
                        move |got: &[u8], when: &str| {
                            assert_eq!(got.len(), size, "{name}: the size {when}");
                            let odd = (0..size).find(|&i| got[i] != old[i] && got[i] != after[i]);
                            assert_eq!(odd.map(|i| (i, got[i])), None, "{name}: {when}");
                        }
                    };
                    hal::user::UserPtr::<u8>::new(UB)
                        .copyout_slice(&new)
                        .unwrap();
                    let looks = std::rc::Rc::new(core::cell::Cell::new(0));
                    let (looked, look) = (looks.clone(), either.clone());
                    crate::fs::testfs::set_vmspace_hook(std::boxed::Box::new(move || {
                        look(&read_all(vp, 2 * size), "before it is made again");
                        looked.set(looked.get() + 1);
                    }));

                    let _pending = killed.then(|| Pending::set(p, SIGKILL, 0));
                    crate::testutil::set_uiomove_busy(skip, if killed { 20 } else { 1 });
                    let mut iov = iovs(lens);
                    fp.set_offset(off as Off);
                    let mut uio = user_uio(p, &mut iov, UioRw::UIO_WRITE, 0);
                    let r = VNOPS.write(&fp, &mut uio, 0);
                    crate::testutil::set_uiomove_busy(0, 0);
                    assert_eq!(looks.get(), 1, "{name}: backed out once");
                    for when in ["at the end", "on the disk"] {
                        let got = read_all(vp, 2 * size + 4 * bs);
                        if killed {
                            assert_eq!(r, Err(Errno::EINTR), "{name}");
                            either(&got, when);
                        } else {
                            assert_eq!(r, Ok(()), "{name}");
                            assert!(got == after, "{name}: made again, {when}");
                        }
                        forget_blocks();
                    }
                }
            }
        }
        core::mem::forget(fp);
    }

    /// [`writes_that_back_out`] on FFS: direct and indirect blocks, fragments and holes.
    #[test]
    fn an_ffs_write_that_backs_out_shows_old_or_new_bytes_only() {
        use crate::fs::ufs::ffs::testffs::{self, newfs};
        let (_g, p, mp) = testffs::setup(newfs::Image::new(newfs::FFS1_1G).finish());
        let vp = testffs::new_file(mp, p);
        let _ = vop_unlock(vp);
        writes_that_back_out(p, vp, newfs::FFS1_1G.bsize as usize, true);
    }

    /// [`writes_that_back_out`] on ext2fs.
    #[cfg(feature = "ext2fs")]
    #[test]
    fn an_ext2fs_write_that_backs_out_shows_old_or_new_bytes_only() {
        use crate::fs::ufs::ext2fs::testext2fs::{self, newfs};
        let (_g, p) = testext2fs::attach(newfs::mkfs(128));
        let vp = testext2fs::new_file(testext2fs::mount(0), p);
        let _ = vop_unlock(vp);
        writes_that_back_out(p, vp, newfs::B, true);
    }

    /// [`writes_that_back_out`] on msdosfs, whose files have no holes.
    #[cfg(feature = "msdosfs")]
    #[test]
    fn an_msdosfs_write_that_backs_out_shows_old_or_new_bytes_only() {
        use crate::fs::msdosfs::testmsdosfs::{self, mkfat};
        let image = mkfat::Image::new(mkfat::FAT12_1M);
        let bpc = image.bpc();
        let (_g, p) = testmsdosfs::attach(image.finish());
        let _mp = testmsdosfs::mount_root(p, 0);
        let vp = open(p, b"/f", FREAD | FWRITE | O_CREAT).unwrap();
        let _ = vop_unlock(vp);
        writes_that_back_out(p, vp, bpc, false);
    }

    /// The one end of a write whose pages are taken away each time: its process dies. Nothing
    /// was written, and no offset moved.
    #[test]
    fn a_write_that_gets_nowhere_ends_at_a_kill() {
        let (_g, p) = test_thread();
        crate::fs::testfs::keep_files();
        crate::fs::testfs::set_contents(F, &[b'-'; 40]);
        let vp = open(p, b"/f", FREAD | FWRITE).unwrap();
        let _ = vop_unlock(vp);
        let (fp, _fd) = file_on(p, vp, FREAD | FWRITE);
        fp.set_offset(5);
        let brought = count_fault_ins(p);
        for (sig, flag) in [(SIGKILL, 0), (0, PS_SINGLEEXIT)] {
            let _pending = Pending::set(p, sig, flag);
            crate::testutil::set_uiomove_busy(1, 20);
            let mut iov = iovs([10, 20]);
            let mut uio = user_uio(p, &mut iov, UioRw::UIO_WRITE, 0);
            let r = VNOPS.write(&fp, &mut uio, 0);
            assert_eq!((r, uio.uio_resid), (Err(Errno::EINTR), 30));
            assert_eq!((fp.offset(), brought.replace(0)), (5, 1));
            assert!(!any_locked());
        }
        assert_eq!(crate::fs::testfs::contents(F), Some(std::vec![b'-'; 40]));
        crate::testutil::set_uiomove_busy(0, 0);
        vn_close(vp, FREAD | FWRITE, Cred::real(p.ucred()), Some(p)).unwrap();
        core::mem::forget(fp);
    }

    /// An error of the copy's own (a buffer that is nobody's) is answered at once, as before:
    /// no fault-in, no restart, no offset moved.
    #[test]
    fn a_bad_buffer_is_efault_at_once() {
        let (_g, p) = test_thread();
        let vp = open(p, b"/f", FREAD | FWRITE).unwrap();
        let _ = vop_unlock(vp);
        let (fp, fd) = file_on(p, vp, FREAD | FWRITE);
        let brought = count_fault_ins(p);
        let bad = || Iovec {
            iov_base: core::ptr::without_provenance_mut(usize::MAX - 100),
            iov_len: 8,
        };
        let mut iov = [bad()];
        let mut uio = user_uio(p, &mut iov, UioRw::UIO_READ, 0);
        let r = crate::file::descrip::dofilereadv(p, fd, &mut uio, 0);
        assert_eq!(r, Err(Errno::EFAULT));
        let mut iov = [bad()];
        let mut uio = user_uio(p, &mut iov, UioRw::UIO_WRITE, 0);
        let r = crate::file::descrip::dofilewritev(p, fd, &mut uio, 0);
        assert_eq!(r, Err(Errno::EFAULT));
        assert_eq!((fp.offset(), brought.get()), (0, 0));
        assert!(!any_locked());
        vn_close(vp, FREAD | FWRITE, Cred::real(p.ucred()), Some(p)).unwrap();
        core::mem::forget(fp);
    }

    /// What each leg of this thread's copies finds, from now on: whether a vnode is locked,
    /// and whether its fault may back out. `f` runs at each.
    fn watch_copies(
        p: &'static Thread<G>,
        f: impl Fn(bool, bool) + 'static,
    ) -> std::rc::Rc<core::cell::RefCell<std::vec::Vec<(bool, bool)>>> {
        let legs = std::rc::Rc::new(core::cell::RefCell::new(std::vec::Vec::new()));
        let seen = legs.clone();
        crate::testutil::set_uiomove_hook(Some(std::rc::Rc::new(move || {
            let leg = (any_locked(), p.p_copyfault.get() != COPYFAULT_OFF);
            seen.borrow_mut().push(leg);
            f(leg.0, leg.1);
        })));
        legs
    }

    /// Row 1080, a read into the mapping of a file that a process serves: the page is never
    /// asked for with the vnode locked, and the read goes on from where it was.
    #[test]
    fn a_read_into_a_served_file_goes_on_without_the_lock_held() {
        let (_g, p) = test_thread();
        let vp = open(p, b"/f", FREAD).unwrap();
        let _ = vop_unlock(vp);
        let bytes: std::vec::Vec<u8> = (0..200).collect();
        crate::fs::testfs::set_contents(F, &bytes);
        let (fp, _fd) = file_on(p, vp, FREAD);
        let brought = count_fault_ins(p);
        crate::testutil::set_uiomove_served(1, 3);
        let mut iov = iovs([50, 70]);
        let mut uio = user_uio(p, &mut iov, UioRw::UIO_READ, 0);
        assert_eq!(VNOPS.read(&fp, &mut uio, 0), Ok(()));
        assert_eq!((uio.uio_resid, fp.offset(), brought.get()), (0, 120, 3));
        assert_eq!(user_bytes(120), &bytes[..120]);
        assert_eq!(crate::testutil::uiomove_waits(), 0);
        vn_close(vp, FREAD, Cred::real(p.ucred()), Some(p)).unwrap();
        core::mem::forget(fp);
    }

    /// Row 1080, a write from the mapping of a file that a process serves. It is undone, its
    /// buffer brought in with nothing locked, and made again whole. If a page is gone again by
    /// then it goes on in pieces, each copied in with nothing locked and written from the
    /// kernel's memory, so it ends whatever becomes of the pages. Then an error leaves what the
    /// pieces before it wrote, a short write.
    #[test]
    fn a_write_from_a_served_file_ends() {
        use crate::fs::testfs::{contents, last_write, set_contents, set_file_end};
        const N: usize = 40;
        const LEG: usize = 2000;
        const ALL: usize = N * LEG;
        const REST: usize = ALL - VN_FAULTIN_MAX;
        let (_g, p) = test_thread();
        crate::fs::testfs::keep_files();
        crate::testutil::set_copy_kernel(true);
        let vp = open(p, b"/f", FREAD | FWRITE).unwrap();
        let _ = vop_unlock(vp);
        let (fp, _fd) = file_on(p, vp, FREAD | FWRITE);
        let leg = nonzero(LEG, 3);
        hal::user::UserPtr::<u8>::new(UB)
            .copyout_slice(&leg)
            .unwrap();
        let all = leg.repeat(N);
        let brought = count_fault_ins(p);
        // Refused `times` from the second leg on; the last iovec is at `last`.
        let write = |times, last: usize, flags| {
            crate::testutil::set_uiomove_served(1, times);
            let mut iov = [iovs([LEG])[0]; N];
            iov[N - 1].iov_base = core::ptr::without_provenance_mut(last);
            let mut uio = user_uio(p, &mut iov, UioRw::UIO_WRITE, 5);
            let r = VNOPS.write(&fp, &mut uio, flags);
            assert!(!any_locked());
            assert_eq!(p.p_copyfault.get(), COPYFAULT_OFF);
            crate::testutil::set_uiomove_busy(0, 0);
            (r, uio.uio_resid, uio.uio_offset, fp.offset())
        };
        let fresh = || {
            set_contents(F, &[b'-'; 5]);
            fp.set_offset(5);
            brought.set(0);
        };
        let filled = |n: usize| Some([&[b'-'; 5], &all[..n]].concat());

        // Once: one write, whole.
        fresh();
        let end = 5 + ALL as Off;
        assert_eq!(write(1, UB, 0), (Ok(()), 0, end, end));
        assert_eq!(contents(F), filled(ALL));
        assert_eq!(last_write(), Some((ALL, IO_UNIT)));
        assert_eq!(brought.get(), 1);

        // And again: in pieces. No fault that may wait finds the vnode locked.
        for (flags, append, offset) in [(0, 0, end), (FO_POSITION, 0, 5), (0, O_APPEND, end)] {
            fresh();
            fp.f_flag
                .store((FREAD | FWRITE | append) as u32, Mem::Relaxed);
            let legs = watch_copies(p, |_, _| {});
            assert_eq!(write(9, UB, flags), (Ok(()), 0, end, offset));
            crate::testutil::set_uiomove_hook(None);
            assert_eq!(contents(F), filled(ALL));
            let ioflag = if append != 0 {
                IO_UNIT | IO_APPEND
            } else {
                IO_UNIT
            };
            assert_eq!(last_write(), Some((REST, ioflag)));
            assert_eq!(brought.get(), 1, "{flags:#x}");
            let mut want = std::vec![(true, true); 3];
            for n in [VN_FAULTIN_MAX.div_ceil(LEG), 8] {
                want.extend(std::vec![(false, false); n]);
                want.push((true, false)); // out of the kernel's memory
            }
            assert_eq!(*legs.borrow(), want);
        }
        assert_eq!(crate::testutil::uiomove_waits(), 3, "with nothing locked");
        fp.f_flag.store((FREAD | FWRITE) as u32, Mem::Relaxed);

        // An error once the pieces have begun: of the second, of the first; and a bad address.
        let first = 5 + VN_FAULTIN_MAX as Off;
        for (room, error, want, n) in [
            (70_000, Some(Errno::ENOSPC), (Ok(()), REST), VN_FAULTIN_MAX),
            (70_000, None, (Ok(()), ALL + 5 - 70_000), 70_000 - 5),
            (100, Some(Errno::EFBIG), (Err(Errno::EFBIG), ALL), 0),
        ] {
            fresh();
            let _legs = watch_copies(p, move |locked, _| {
                if !locked {
                    set_file_end(room, error);
                }
            });
            let at = 5 + n as Off;
            assert_eq!(write(9, UB, 0), (want.0, want.1, at, at), "{room}");
            crate::testutil::set_uiomove_hook(None);
            set_file_end(usize::MAX, None);
            assert_eq!(contents(F), filled(n), "{room}");
        }
        fresh();
        assert_eq!(write(9, 0x10, 0), (Ok(()), REST, first, first));
        assert_eq!(contents(F), filled(VN_FAULTIN_MAX));

        let _ = crate::testutil::uiomove_waits();
        crate::testutil::set_copy_kernel(false);
        vn_close(vp, FREAD | FWRITE, Cred::real(p.ucred()), Some(p)).unwrap();
        core::mem::forget(fp);
    }

    /// A write in pieces that ends early. The bytes of a piece that failed do not count, though the
    /// file system took them and kept some: a file system that can take a write back answers what
    /// the pieces before it wrote, and one that cannot (NFS, FUSE) the error. And the limit on the
    /// size of a file ends it there with no signal, as it does the C's one write.
    #[test]
    fn a_write_in_pieces_ends_as_one_write() {
        use crate::fs::testfs::{
            contents, set_contents, set_file_end, set_write_limited, set_write_takes,
        };
        const N: usize = 40;
        const LEG: usize = 2000;
        const ALL: usize = N * LEG;
        const PIECE: Off = VN_FAULTIN_MAX as Off;
        let (_g, p) = test_thread();
        crate::fs::testfs::keep_files();
        crate::testutil::set_copy_kernel(true);
        let vp = open(p, b"/f", FREAD | FWRITE).unwrap();
        let _ = vop_unlock(vp);
        let (fp, _fd) = file_on(p, vp, FREAD | FWRITE);
        crate::testutil::pin_thread(p); // for the signal
        crate::sig::test_sigacts(p.process());
        let all = nonzero(LEG, 3).repeat(N);
        hal::user::UserPtr::<u8>::new(UB)
            .copyout_slice(&all[..LEG])
            .unwrap();
        // What the write answers, what is left of it, and where the file's offset is: the write
        // is made there, whatever the uio says of it.
        let write = |at: Off| {
            fp.set_offset(at);
            crate::testutil::set_uiomove_served(1, 9);
            let mut iov = [iovs([LEG])[0]; N];
            let mut uio = user_uio(p, &mut iov, UioRw::UIO_WRITE, 2 * PIECE);
            let r = VNOPS.write(&fp, &mut uio, 0);
            assert!(!any_locked());
            crate::testutil::set_uiomove_busy(0, 0);
            (r, uio.uio_resid, fp.offset())
        };

        set_write_takes(true);
        let own = vp.tag();
        for (tag, undoes) in [(own, true), (VT_NFS, false), (VT_FUSEFS, false)] {
            vp.set_tag(tag);
            for good in [0, 1] {
                set_contents(F, &[]);
                let room = good * VN_FAULTIN_MAX + 100;
                let _legs = watch_copies(p, move |locked, _| {
                    if !locked {
                        set_file_end(room, Some(Errno::ENOSPC));
                    }
                });
                let r = if undoes && good != 0 {
                    Ok(())
                } else {
                    Err(Errno::ENOSPC)
                };
                let done = good * VN_FAULTIN_MAX;
                let what = (tag as i32, good);
                assert_eq!(write(0), (r, ALL - done, done as Off), "{what:?}");
                assert_eq!(contents(F), Some(all[..room].to_vec()), "{what:?}");
                crate::testutil::set_uiomove_hook(None);
                set_file_end(usize::MAX, None);
            }
        }
        vp.set_tag(own);
        set_write_takes(false);

        set_write_limited(true);
        let mut limits = crate::proc::resource::Plimit::new();
        for l in &mut limits.pl_rlimit {
            l.rlim_cur = sysdefs::proc::resource::RLIM_INFINITY;
            l.rlim_max = sysdefs::proc::resource::RLIM_INFINITY;
        }
        limits.pl_rlimit[RLIMIT_FSIZE].rlim_cur = 2 * PIECE as u64;
        let limits = crate::proc::resource::PlimitRef::new(limits);
        drop(p.process().set_limit(limits));
        let signal = || crate::sig::sigpending_all(p) & sysdefs::sig::signal::sigmask(SIGXFSZ) != 0;
        // It gets to the limit with its first piece, and in the middle of its second.
        for at in [PIECE, PIECE + 100, PIECE - 100] {
            let done = (2 * PIECE - at) as usize;
            assert_eq!(write(at), (Ok(()), ALL - done, 2 * PIECE), "{at}");
            assert!(!signal(), "{at}");
        }
        // One that begins there is refused, as before.
        let refused = (Err(Errno::EFBIG), ALL, 2 * PIECE);
        assert_eq!(write(2 * PIECE), refused);
        assert!(signal());
        p.p_siglist.store(0, Ordering::Relaxed);
        p.process().ps_siglist.store(0, Ordering::Relaxed);

        let _ = crate::testutil::uiomove_waits();
        crate::testutil::set_copy_kernel(false);
        vn_close(vp, FREAD | FWRITE, Cred::real(p.ucred()), Some(p)).unwrap();
        core::mem::forget(fp);
    }

    /// What cannot be done again waits as the C's: a device or a fifo, whose bytes are gone
    /// once read, and an append to a file system that cannot take a part of it back.
    #[test]
    fn what_cannot_be_done_again_never_backs_out() {
        let (_g, p) = test_thread();
        let vp = open(p, b"/f", FREAD | FWRITE).unwrap();
        let _ = vop_unlock(vp);
        let (fp, _fd) = file_on(p, vp, FREAD | FWRITE | O_APPEND);
        let brought = count_fault_ins(p);
        let go = |rw, flags| {
            crate::testutil::set_uiomove_busy(0, 1);
            let mut iov = iovs([10]);
            let mut uio = user_uio(p, &mut iov, rw, 0);
            let r = match rw {
                UioRw::UIO_READ => VNOPS.read(&fp, &mut uio, flags),
                UioRw::UIO_WRITE => VNOPS.write(&fp, &mut uio, flags),
            };
            (r, crate::testutil::uiomove_waits())
        };
        for t in [VCHR, VBLK, VFIFO] {
            vp.set_vtype(t);
            assert_eq!(go(UioRw::UIO_READ, 0), (Ok(()), 1), "read of {}", t as i32);
            assert_eq!(
                go(UioRw::UIO_WRITE, 0),
                (Ok(()), 1),
                "write to {}",
                t as i32
            );
        }
        vp.set_vtype(VREG);
        let tag = vp.tag();
        for t in [VT_NFS, VT_FUSEFS] {
            vp.set_tag(t);
            assert_eq!(go(UioRw::UIO_WRITE, 0), (Ok(()), 1), "append, {}", t as i32);
            // Positioned, it is not an append: it can be made again.
            let r = go(UioRw::UIO_WRITE, FO_POSITION);
            assert_eq!(r, (Ok(()), 0), "pwrite, {}", t as i32);
        }
        assert_eq!(brought.replace(0), 2);
        vp.set_tag(tag);
        assert_eq!(go(UioRw::UIO_WRITE, 0), (Ok(()), 0), "append");
        assert_eq!(brought.get(), 1);
        assert!(!any_locked());
        vn_close(vp, FREAD | FWRITE, Cred::real(p.ucred()), Some(p)).unwrap();
        core::mem::forget(fp);
    }

    /// `vn_rdwr` of user memory has no call to restart: it does its operation again itself,
    /// whole; under a lock its caller holds it cannot, and waits.
    #[test]
    fn rdwr_of_user_memory_is_done_again() {
        let (_g, p) = test_thread();
        let vp = open(p, b"/f", FREAD).unwrap();
        let _ = vop_unlock(vp);
        let cred = Cred::real(p.ucred());
        let brought = count_fault_ins(p);
        let go = |rw, ioflg| {
            crate::testutil::set_uiomove_busy(0, 2);
            let mut resid = 0;
            let user = RdwrBuf::User { addr: UB, len: 64 };
            let r = vn_rdwr(rw, vp, user, 0, ioflg, cred, Some(&mut resid), Some(p));
            (r, resid, crate::testutil::uiomove_waits())
        };
        assert_eq!(go(UioRw::UIO_READ, 0), (Ok(()), 0, 0));
        assert_eq!(user_bytes(64), [b'x'; 64]);
        assert_eq!(go(UioRw::UIO_WRITE, IO_UNIT), (Ok(()), 0, 0));
        assert_eq!(crate::fs::testfs::last_write(), Some((64, IO_UNIT)));
        assert_eq!(brought.replace(0), 4);
        let _ = vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
        assert_eq!(go(UioRw::UIO_READ, IO_NODELOCKED), (Ok(()), 0, 1));
        let _ = vop_unlock(vp);
        assert_eq!(brought.get(), 0);

        // Backed out with a block moved already: from the start of the buffer again.
        let bytes: std::vec::Vec<u8> = (0..700).map(|i| (i % 251) as u8).collect();
        crate::fs::testfs::set_contents(F, &bytes);
        crate::testutil::set_uiomove_busy(1, 1);
        let mut resid = 0;
        let user = RdwrBuf::User { addr: UB, len: 700 };
        let r = vn_rdwr(
            UioRw::UIO_READ,
            vp,
            user,
            0,
            0,
            cred,
            Some(&mut resid),
            Some(p),
        );
        assert_eq!((r, resid, brought.get()), (Ok(()), 0, 1));
        assert_eq!(user_bytes(700), bytes);

        crate::testutil::set_uiomove_busy(0, 0);
        assert!(!any_locked());
        vn_close(vp, FREAD, cred, Some(p)).unwrap();
    }

    /// The one end of a `vn_rdwr` whose pages are taken away each time: a `SIGKILL`.
    #[test]
    fn rdwr_that_gets_nowhere_ends_at_a_kill() {
        let (_g, p) = test_thread();
        let vp = open(p, b"/f", FREAD).unwrap();
        let _ = vop_unlock(vp);
        let cred = Cred::real(p.ucred());
        let brought = count_fault_ins(p);
        let user = || RdwrBuf::User { addr: UB, len: 64 };
        for (sig, times, want) in [
            (SIGTERM, 3, (Ok(()), 0, 3)),
            (SIGKILL, 1, (Ok(()), 0, 1)),
            (SIGKILL, 20, (Err(Errno::EINTR), 64, 1)),
        ] {
            p.p_siglist.store(sigmask(sig), Ordering::Relaxed);
            crate::testutil::set_uiomove_busy(0, times);
            let mut resid = 0;
            let rw = UioRw::UIO_READ;
            let r = vn_rdwr(rw, vp, user(), 0, 0, cred, Some(&mut resid), Some(p));
            assert_eq!((r, resid, brought.replace(0)), want, "{times} times");
            assert!(!any_locked());
        }
        p.p_siglist.store(0, Ordering::Relaxed);
        crate::testutil::set_uiomove_busy(0, 0);
        vn_close(vp, FREAD, cred, Some(p)).unwrap();
    }

    /// A guard inside another's life puts back what it found, tripped or not.
    #[test]
    fn a_nested_backout_guard_restores_the_outer_one() {
        use crate::proc::COPYFAULT_TRIPPED;
        let (_g, p) = test_thread();
        let word = &p.p_copyfault;
        let outer = CopyBackout::arm(Some(p));
        word.set(COPYFAULT_TRIPPED);
        {
            let inner = CopyBackout::arm(Some(p));
            assert_eq!((word.get(), inner.tripped()), (COPYFAULT_ARMED, false));
        }
        assert!(outer.tripped());
        drop(outer);
        assert_eq!(word.get(), COPYFAULT_OFF);
        let none = CopyBackout::<G>::arm(None);
        word.set(COPYFAULT_TRIPPED);
        assert!(!none.tripped());
        drop(none);
        assert_eq!(word.get(), COPYFAULT_TRIPPED);
        word.set(COPYFAULT_OFF);
    }
}
/* </TESTS> */

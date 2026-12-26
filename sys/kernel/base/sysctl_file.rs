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

/*-
 * Copyright (c) 1982, 1986, 1989, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * Mike Karels at Berkeley Software Design, Inc.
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
 *	@(#)kern_sysctl.c	8.4 (Berkeley) 4/14/94
 */
/* </LICENSES> */

/* <CODE> */
//! `kern.file` (`kern/kern_sysctl.c`: `fill_file`, `sysctl_file`): the open files as
//! `struct kinfo_file`s, by file (with the internet sockets of the protocols' tables), by
//! process and by user; what `fstat(1)`, `netstat(1)` and `kvm_getfiles(3)` read.
//!
//! Upstream: sys/kern/kern_sysctl.c @ 3ce1f3f79392
//! LZ: sys/kern/kern_sysctl.rs@3c62ede68802
//!
//! ## Privilege
//! Any user may read the table. What only root sees is decided once, `show_pointers`
//! (`suser(curproc)`): without it every kernel address is 0, but `so_pcb`, which is -1. The
//! file's offset and its five counters are root's and its opener's (the uid of its
//! credential); another user reads offset -1 and counters 0. Each element is zeroed before it
//! is filled, its two C padding holes are members of the structure, and at most the element
//! size is copied out.
//!
//! ## Locks
//! | walk | held |
//! |---|---|
//! | the protocols' tables | the table's mutex while its iterator moves; not held to fill one element: the shared net lock, then the socket's lock (`in_pcbsolock`), both let go before the copy out |
//! | the open files | a reference on the file (`fd_iterfile`), and the kernel lock around its fill and its copy out |
//! | the processes | the kernel lock for the walk; the process's `ps_refcnt` across what sleeps on it, so `exit1` waits before it unlinks it and the walk goes on from it |
//!
//! ## Redesign
//! - The C's nine arguments of `fill_file` are a [`Subject`] (a file, a vnode a process uses,
//!   a locked socket of a protocol's table) and, for a process's row, its [`Owner`]. The C's
//!   `so != NULL` ("it is already locked") is the lock itself, [`SoLocked`], lent with the
//!   socket: `soassertlocked` is that value.
//! - The C's `FILLIT` and `FILLINPTABLE` macros are the methods of [`FileWalk`], which holds
//!   what they advance.
//! - `f_data` is read through the glue's typed accessors (`vnode_of`, `socket_of`,
//!   `pipe_of`, `kqueue_of`); a file whose type and object disagree is `panic(9)` where the C
//!   would read the wrong structure.
//! - The walks are the C's, one step a process, a file or a pcb. A process's ids are read in
//!   one `ps_mtx` section a process, where the C reads `ps_ucred` with no lock for each row:
//!   the credential's handle is the mutex's. The size of a descriptor table, `slots`'s, is read
//!   again only at its end (the C's loop reads `fd_nfiles` at each step): a table only grows.
//! - More locks than the C's, each because the lock owns what is read: a mount's name
//!   (`mnt_stat`'s mutex), a UNIX socket's file count (`unp_gc_lock` for reading,
//!   [`unp_file_refs`]) and its peer's lock for `unp_nextref` ([`unp_kinfo`]).
//!
//! ## Deviations
//! - A copy out that fails ends the walk, and its error is the answer. The C's `break` leaves
//!   only the macro, so its walk goes on, each copy to the same address, which fails again:
//!   the answer is the same `EFAULT`, unless another thread maps that address meanwhile
//!   (docs/OPENBSD_BUGS.md, row 1180).
//! - `ps_tracevp` does not exist (`KTRACE` is not configured), so no `KERN_FILE_TRACE` row is
//!   made.
//! - The TCP members of a TCP socket without a control block stay zero (the C would follow
//!   NULL).
//! - `kf` is on the stack, not an `M_TEMP` allocation.

use core::ops::ControlFlow;
use core::pin::pin;
use core::ptr;
use core::sync::atomic::Ordering;

use hal::mem::pool::AnyArc;
use hal::sync::klock;
use hal::sync::netlock::NETLOCK;
use hal::user::{AbiBytes, UserPtr, bytes_of};
use libkern::string::strlcpy::strlcpy;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::{Gid, Pid, Uid};
use sysdefs::file::fcntl::{FREAD, FWRITE};
use sysdefs::net::socket::{AF_INET6, AF_UNIX, SOCK_RAW};
use sysdefs::net::un::SockaddrUn;
use sysdefs::netinet::in_::IPPROTO_TCP;
use sysdefs::netinet::ip6::Ip6Hdr;
use sysdefs::netinet6::in6::In6Addr;
use sysdefs::proc::proc_::{PS_EMBRYO, PS_EXITING, PS_SYSTEM};
use sysdefs::proc::sysctl::{
    KERN_FILE_BYFILE, KERN_FILE_BYPID, KERN_FILE_BYUID, KERN_FILE_CDIR, KERN_FILE_RDIR,
    KERN_FILE_TEXT, KERN_FILE_TRACE, KERN_FILESLOP, KI_UNPPATHLEN, KinfoFile,
};

use super::sysctl::SysctlReq;
use crate::assert::kpanic;
use crate::file::descrip::{Filedesc, fd_getfile, fd_iterfile, fdplock};
use crate::file::event::KqRef;
use crate::file::{DTYPE_KQUEUE, DTYPE_PIPE, DTYPE_SOCKET, DTYPE_VNODE, File, FileGlue, FileRef};
use crate::fs::vnode::{Vattr, Vnode, makeimode};
use crate::fs::vops::{Cred, vop_getattr};
use crate::net::if_::net_held;
use crate::net::socket::{SoLocked, Socket, isspliced, issplicedback, solock_shared};
use crate::net::unix::{unp_file_refs, unp_kinfo};
use crate::netinet::in_pcb::{
    Inpcb, InpcbRef, Inpcbtable, in_pcb_iterator, in_pcb_iterator_abort, in_pcbsolock,
};
use crate::netinet::tcp_var::{self, TcpKinfo};
use crate::proc::cred::CredRef;
use crate::proc::{ProcGlue, Process, ProcessRef, Thread, suser};

/// What a `kinfo_file` is of (the C's `fp`, `vp` and `so`, one of them not NULL).
enum Subject<'a, 'w, G: ProcGlue> {
    /// An open file, and the descriptor it was found through (none for `KERN_FILE_BYFILE`).
    File {
        /// The file, whose reference the caller holds.
        fp: &'a FileRef<G::FileGlue>,
        /// The table and the descriptor.
        at: Option<(&'a Filedesc<G::FileGlue>, i32)>,
    },
    /// A vnode a process uses with no descriptor: its text, its current or root directory.
    Vnode {
        /// The vnode.
        vp: &'static Vnode<G>,
        /// Which one: `KERN_FILE_TEXT`, `KERN_FILE_CDIR`, `KERN_FILE_RDIR`.
        fd: i32,
    },
    /// A socket of a protocol's table, which the caller locked.
    Socket {
        /// The socket.
        so: &'a Socket<G>,
        /// Its lock, as `in_pcbsolock` gave it.
        w: &'a mut SoLocked<'w>,
    },
}

/// The process of a `KERN_FILE_BYPID` or `KERN_FILE_BYUID` row.
#[derive(Clone, Copy, Debug)]
struct Owner {
    /// `ps_pid`.
    pid: Pid,
    /// `ps_ucred->cr_uid`.
    uid: Uid,
    /// `ps_ucred->cr_gid`.
    gid: Gid,
}

impl Owner {
    /// The process's ids, read in one `ps_mtx` section.
    fn of<G: ProcGlue>(pr: &Process<G>) -> Self {
        let g = pr.ps_mtx.lock();
        let cred = g.ucred();
        Self {
            pid: pr.ps_pid,
            uid: cred.cr_uid.get(),
            gid: cred.cr_gid.get(),
        }
    }
}

/// The output of a `sysctl_file` walk: the C's `kf`, `dp`, `buflen`, `elem_count` and
/// `needed`, which its `FILLIT` and `FILLINPTABLE` macros advance.
struct FileWalk<'a, G: ProcGlue> {
    /// The element being filled.
    kf: KinfoFile,
    /// `curproc`.
    p: &'a Thread<G>,
    /// Whether the reader sees kernel addresses, and every file's offset and counts.
    show_pointers: bool,
    /// Where the next element goes in the reader's buffer.
    dp: usize,
    /// The room left there.
    buflen: usize,
    /// The size of an element, at most `sizeof(struct kinfo_file)`.
    elem_size: usize,
    /// The elements that may still be copied out.
    elem_count: usize,
    /// The size of everything found, copied out or not.
    needed: usize,
}

impl<G: ProcGlue> FileWalk<'_, G> {
    /// Whether the buffer has room for one more element.
    fn room(&self) -> bool {
        self.buflen >= self.elem_size && self.elem_count > 0
    }

    /// Copies the filled `kf` out, and advances past its element.
    fn put(&mut self) -> Result<(), Errno> {
        UserPtr::<u8>::new(self.dp).copyout_slice(&self.kf.as_bytes()[..self.elem_size])?;
        self.dp += self.elem_size;
        self.buflen -= self.elem_size;
        self.elem_count -= 1;
        Ok(())
    }

    /// `FILLIT(fp, fdp, i, vp, pr)`: one element, filled when there is room and counted.
    fn fillit(
        &mut self,
        what: Subject<'_, '_, G>,
        pr: Option<(&Process<G>, Owner)>,
    ) -> Result<(), Errno> {
        if self.room() {
            fill_file(&mut self.kf, what, pr, self.p, self.show_pointers);
            self.put()?;
        }
        self.needed += self.elem_size;
        Ok(())
    }

    /// `FILLINPTABLE(table)`: the sockets of a protocol's table, which also holds the closed
    /// connections that no file refers to any more.
    fn fillinptable(&mut self, table: &Inpcbtable<G>) -> Result<(), Errno> {
        let iter = pin!(Inpcb::marker());
        let mut last: Option<InpcbRef<G>> = None;
        let mut g = table.lock();
        loop {
            last = in_pcb_iterator(table, &mut g, last, iter.as_ref());
            let Some(inp) = &last else {
                return Ok(());
            };
            if self.room() {
                drop(g);
                let filled = self.fill_pcb(inp);
                let copied = if filled { self.put() } else { Ok(()) };
                g = table.lock();
                if copied.is_err() {
                    in_pcb_iterator_abort(table, &mut g, last, iter.as_ref());
                    return copied;
                }
                if !filled {
                    // The socket went away: not an element.
                    continue;
                }
            }
            self.needed += self.elem_size;
        }
    }

    /// `kf` of the pcb's socket under the shared net lock and the socket's; `false` when the
    /// pcb has lost its socket.
    fn fill_pcb(&mut self, inp: &Inpcb<G>) -> bool {
        let net = NETLOCK.read();
        let held = net_held(&net);
        let Some(so) = inp.socket_opt() else {
            return false;
        };
        let Some(mut w) = in_pcbsolock(inp, &held) else {
            return false;
        };
        let what = Subject::Socket { so, w: &mut w };
        fill_file(&mut self.kf, what, None, self.p, self.show_pointers);
        true
    }

    /// Every internet socket, from the protocols' tables.
    fn fill_inet(&mut self) -> Result<(), Errno> {
        for table in [
            crate::netinet::tcp_usrreq::tcbtable::<G>(),
            crate::netinet::tcp_usrreq::tcb6table::<G>(),
            crate::netinet::udp_usrreq::udbtable::<G>(),
            crate::netinet::udp_usrreq::udb6table::<G>(),
            crate::netinet::raw_ip::rawcbtable::<G>(),
            crate::netinet6::raw_ip6::rawin6pcbtable::<G>(),
            crate::netinet::ip_divert::divbtable::<G>(),
            crate::netinet6::ip6_divert::divb6table::<G>(),
        ] {
            self.fillinptable(table)?;
        }
        Ok(())
    }

    /// `KERN_FILE_BYFILE`: every open file of the type `ty`, or of any for 0.
    fn fill_files(&mut self, ty: i32) -> Result<(), Errno> {
        // use the inp-tables to pick up closed connections, too
        if ty == DTYPE_SOCKET {
            self.fill_inet()?;
        }
        let mut last: Option<FileRef<G::FileGlue>> = None;
        loop {
            last = fd_iterfile(last, self.p);
            let Some(fp) = &last else {
                return Ok(());
            };
            if ty != 0 && fp.f_type() != ty {
                continue;
            }
            // The internet sockets came from the tables.
            if ty == DTYPE_SOCKET && socket_of::<G>(fp).is_some_and(Socket::is_inet) {
                continue;
            }
            klock::kernel_lock();
            let r = self.fillit(Subject::File { fp, at: None }, None);
            klock::kernel_unlock();
            if r.is_err() {
                if let Some(fp) = last {
                    let _ = fp.frele(Some(self.p));
                }
                return r;
            }
        }
    }

    /// `KERN_FILE_BYPID`: the files of the process `pid`, or of every process for -1.
    fn fill_pid(&mut self, pid: i32) -> Result<(), Errno> {
        // A arg of -1 indicates all processes
        if pid < -1 {
            return Err(Errno::EINVAL);
        }
        let mut matched = false;
        allprocess_foreach(
            |pr: &Process<G>| (pid < 0 || pr.ps_pid == pid).then(|| Owner::of(pr)),
            |pr, owner| {
                matched = true;
                match self.fill_process(pr, owner, true) {
                    // pid is unique, stop searching
                    Ok(()) if pid < 0 => ControlFlow::Continue(()),
                    r => ControlFlow::Break(r),
                }
            },
        )?;
        if matched { Ok(()) } else { Err(Errno::ESRCH) }
    }

    /// `KERN_FILE_BYUID`: the files of the processes of the user `uid`, or of every process
    /// for a negative one.
    fn fill_uid(&mut self, uid: i32) -> Result<(), Errno> {
        allprocess_foreach(
            |pr: &Process<G>| {
                let owner = Owner::of(pr);
                (uid < 0 || owner.uid == uid as u32).then_some(owner)
            },
            |pr, owner| match self.fill_process(pr, owner, false) {
                Ok(()) => ControlFlow::Continue(()),
                r => ControlFlow::Break(r),
            },
        )
    }

    /// The `KERN_FILE_BYPID` and `KERN_FILE_BYUID` body of one process: its text vnode (when
    /// `text`), its current and root directories, then every open descriptor.
    fn fill_process(&mut self, pr: &Process<G>, owner: Owner, text: bool) -> Result<(), Errno> {
        let row = Some((pr, owner));
        let fdp = pr.fd();
        if text && let Some(vp) = pr.textvp.get() {
            let fd = KERN_FILE_TEXT;
            self.fillit(Subject::Vnode { vp, fd }, row)?;
        }
        if let Some(vp) = fdp.cdir() {
            let fd = KERN_FILE_CDIR;
            self.fillit(Subject::Vnode { vp, fd }, row)?;
        }
        if let Some(vp) = fdp.rdir() {
            let fd = KERN_FILE_RDIR;
            self.fillit(Subject::Vnode { vp, fd }, row)?;
        }
        // ps_tracevp (KERN_FILE_TRACE) does not exist: KTRACE is not configured.
        let (mut next, mut nfiles) = (0, 0);
        loop {
            if next >= nfiles {
                nfiles = fdp.nfiles() as i32;
                if next >= nfiles {
                    return Ok(());
                }
            }
            let fd = next;
            next += 1;
            let Some(fp) = fd_getfile(fdp, fd) else {
                continue;
            };
            let at = Some((fdp, fd));
            let r = self.fillit(Subject::File { fp: &fp, at }, row);
            let _ = fp.frele(Some(self.p));
            r?;
        }
    }
}

/// `memcpy(kf->unp_path, un->sun_path, un->sun_len - offsetof(...))`: `addr` is the bytes of
/// a bound `struct sockaddr_un`. The copy is bounded by both buffers.
fn unp_path_copy(dst: &mut [u8; KI_UNPPATHLEN], addr: &[u8]) {
    let off = SockaddrUn::PATH_OFFSET;
    let Some(&sun_len) = addr.first() else {
        return;
    };
    let len = usize::from(sun_len)
        .min(addr.len())
        .saturating_sub(off)
        .min(KI_UNPPATHLEN);
    dst[..len].copy_from_slice(&addr[off..off + len]);
}

/// `fill_file`: `kf` of the subject `what`, for the reader `p`; `pr` is the process whose row
/// it is. Kernel addresses only with `show_pointers`, which is also what lets the reader see
/// the offset and the counts of a file another user opened.
fn fill_file<G: ProcGlue>(
    kf: &mut KinfoFile,
    what: Subject<'_, '_, G>,
    pr: Option<(&Process<G>, Owner)>,
    p: &Thread<G>,
    show_pointers: bool,
) {
    *kf = hal::user::zeroed::<KinfoFile>();

    match what {
        Subject::File { fp, at } => {
            fill_file_open::<G>(kf, fp, p, show_pointers);
            fill_file_object::<G>(kf, fp, p, show_pointers);
            if let Some((fdp, fd)) = at {
                kf.fd_fd = fd;
                kf.fd_ofileflags = u32::from(fdplock(fdp).ofileflags(fd));
            }
        }
        Subject::Vnode { vp, fd } => {
            kf.fd_fd = fd; // not really an fd
            // fake it
            kf.f_type = DTYPE_VNODE as u32;
            kf.f_flag = FREAD as u32;
            if fd == KERN_FILE_TRACE {
                kf.f_flag |= FWRITE as u32;
            }
            fill_file_vnode(kf, vp, p, show_pointers);
        }
        Subject::Socket { so, w } => {
            // fake it
            kf.f_type = DTYPE_SOCKET as u32;
            fill_file_socket(kf, so, w, show_pointers);
        }
    }

    // per-process information for KERN_FILE_BY[PU]ID
    if let Some((pr, owner)) = pr {
        kf.p_pid = owner.pid as u32;
        kf.p_uid = owner.uid;
        kf.p_gid = owner.gid;
        kf.p_tid = -1i32 as u32;
        strlcpy(&mut kf.p_comm, &pr.comm());
    }
}

/// The members of an open file itself.
fn fill_file_open<G: ProcGlue>(
    kf: &mut KinfoFile,
    fp: &FileRef<G::FileGlue>,
    p: &Thread<G>,
    show_pointers: bool,
) {
    let cred = fp.cred();
    kf.f_flag = fp.f_flag.load(Ordering::Relaxed);
    kf.f_iflags = fp.f_iflags.load(Ordering::Relaxed);
    kf.f_type = fp.f_type() as u32;
    // The C's count: the kernel's UNIX control block counts its socket's file while it is in
    // flight (`unp_file`), the C's does not.
    kf.f_count = fp.count() - unp_file_refs::<G>(fp);
    kf.f_uid = cred.cr_uid.get();
    kf.f_gid = cred.cr_gid.get();
    kf.f_usecount = 0;
    if show_pointers {
        kf.f_fileaddr = fp.addr() as u64;
        kf.f_ucred = CredRef::as_ptr(cred).addr() as u64;
        kf.f_ops = fp
            .installed()
            .map_or(0, |i| ptr::from_ref(i.ops).addr() as u64);
        kf.f_data = data_addr::<G>(fp) as u64;
    }

    if show_pointers || p.ucred().cr_uid.get() == cred.cr_uid.get() {
        let st = fp.stats();
        kf.f_offset = fp.offset() as u64;
        kf.f_rxfer = st.f_rxfer;
        kf.f_rwfer = st.f_wxfer;
        kf.f_seek = st.f_seek;
        kf.f_rbytes = st.f_rbytes;
        kf.f_wbytes = st.f_wbytes;
    } else {
        kf.f_offset = -1i64 as u64;
    }
}

/// `fp->f_data`'s address, 0 for a file without an object.
fn data_addr<G: ProcGlue>(fp: &File<G::FileGlue>) -> usize {
    let Some(d) = fp.data() else {
        return 0;
    };
    if let Some(vp) = G::FileGlue::vnode_of(d) {
        ptr::from_ref::<Vnode<G>>(vp).addr()
    } else if let Some(so) = G::FileGlue::socket_of(d) {
        ptr::from_ref::<Socket<G>>(so).addr()
    } else if let Some(end) = G::FileGlue::pipe_of(d) {
        end.pair().kinfo(end.dir()).addr
    } else {
        G::FileGlue::kqueue_of(d).map_or(0, KqRef::addr)
    }
}

/// `fp->f_data` as the object of its `f_type`: a file that says one type and holds another's
/// object is a kernel bug, and stops the machine where the C would read the wrong structure.
/// `None` for a file not set up yet.
fn file_object<'a, F: FileGlue, T>(
    fp: &'a File<F>,
    get: impl FnOnce(&'a F::Data) -> Option<T>,
) -> Option<T> {
    let d = fp.data()?;
    match get(d) {
        None => kpanic(format_args!(
            "file {:#x}: type {} without its object",
            fp.addr(),
            fp.f_type()
        )),
        object => object,
    }
}

/// The socket of a `DTYPE_SOCKET` file.
fn socket_of<G: ProcGlue>(fp: &File<G::FileGlue>) -> Option<&Socket<G>> {
    file_object(fp, G::FileGlue::socket_of).map(|so| &**so)
}

/// The members of the object an open file is of (the `switch (kf->f_type)`).
fn fill_file_object<G: ProcGlue>(
    kf: &mut KinfoFile,
    fp: &File<G::FileGlue>,
    p: &Thread<G>,
    show_pointers: bool,
) {
    match kf.f_type as i32 {
        DTYPE_VNODE => {
            if let Some(vp) = file_object(fp, G::FileGlue::vnode_of) {
                fill_file_vnode(kf, vp, p, show_pointers);
            }
        }
        DTYPE_SOCKET => {
            if let Some(so) = socket_of::<G>(fp) {
                fill_file_socket(kf, so, &mut solock_shared(so), show_pointers);
            }
        }
        DTYPE_PIPE => {
            if let Some(end) = file_object(fp, G::FileGlue::pipe_of) {
                let pipe = end.pair().kinfo(end.dir());
                if show_pointers {
                    kf.pipe_peer = pipe.peer as u64;
                }
                kf.pipe_state = pipe.state;
            }
        }
        DTYPE_KQUEUE => {
            if let Some(kq) = file_object(fp, G::FileGlue::kqueue_of) {
                kf.kq_count = kq.count() as u32;
                kf.kq_state = kq.state() as u32;
            }
        }
        _ => {}
    }
}

/// The `DTYPE_VNODE` case of `fill_file`.
fn fill_file_vnode<G: ProcGlue>(
    kf: &mut KinfoFile,
    vp: &'static Vnode<G>,
    p: &Thread<G>,
    show_pointers: bool,
) {
    kf.v_type = vp.vtype() as u32;
    kf.v_tag = vp.tag() as u32;
    kf.v_flag = vp.flag();
    if show_pointers {
        kf.v_un = vp.un_addr() as u64;
        kf.v_data = vp.data().addr() as u64;
    }
    if let Some(mp) = vp.mount() {
        if show_pointers {
            kf.v_mount = ptr::from_ref(mp).addr() as u64;
        }
        let (name, len) = mp.mntonname();
        strlcpy(&mut kf.f_mntonname, &name[..len]);
    }

    let mut va = Vattr::new();
    if vop_getattr(vp, &mut va, Cred::real(p.ucred()), p).is_ok() {
        kf.va_fileid = va.va_fileid;
        kf.va_mode = makeimode(va.va_type, va.va_mode);
        kf.va_size = va.va_size;
        kf.va_rdev = va.va_rdev as u32;
        kf.va_fsid = (va.va_fsid & 0xffff_ffff) as u32;
        kf.va_nlink = va.va_nlink;
    }
}

/// The `DTYPE_SOCKET` case of `fill_file`, the socket locked by `w`.
fn fill_file_socket<G: ProcGlue>(
    kf: &mut KinfoFile,
    so: &Socket<G>,
    w: &mut SoLocked<'_>,
    show_pointers: bool,
) {
    kf.so_type = so.so_type() as u32;
    kf.so_state = so.state() | so.so_snd.state() | so.so_rcv.state();
    kf.so_pcb = if show_pointers {
        match so.legacy_pcb() {
            // Not an internet socket: the control block counted in the socket's slot.
            0 => so.pcb_read().as_ref().map_or(0, AnyArc::addr) as u64,
            inp => inp as u64,
        }
    } else {
        -1i64 as u64
    };
    kf.so_protocol = so.proto().protocol() as u32;
    kf.so_family = so.dom_family() as u32;
    kf.so_rcv_cc = so.so_rcv.cc();
    kf.so_snd_cc = so.so_snd.cc();
    if isspliced(so) {
        if let Some(sp) = so.splice() {
            if show_pointers {
                kf.so_splice = so.splice_drain_addr() as u64;
            }
            kf.so_splicelen = sp.spliced_len();
        }
    } else if issplicedback(so) {
        kf.so_splicelen = -1;
    }

    let family = so.dom_family();
    if so.is_inet() {
        // The slot's reader is counted, not the pcb; nothing here sleeps.
        let slot = so.pcb_read();
        if let Some(inp) = slot.as_ref().and_then(|s| s.downcast_ref::<Inpcb<G>>()) {
            fill_file_inpcb(kf, so, inp, w, show_pointers);
        }
    } else if family == i32::from(AF_UNIX) {
        let Some(k) = unp_kinfo(so, w) else {
            return;
        };
        kf.f_msgcount = k.msgcount as u32;
        if show_pointers {
            kf.so_pcb = k.pcb as u64;
            kf.unp_conn = k.conn as u64;
            kf.unp_refs = k.refs as u64;
            kf.unp_nextref = k.nextref as u64;
            kf.v_un = k.vnode as u64;
            kf.unp_addr = k.addr as u64;
        }
        if let Some(sun) = k.sun {
            unp_path_copy(&mut kf.unp_path, bytes_of(core::slice::from_ref(&sun)));
        }
    }
}

/// The `AF_INET` and `AF_INET6` cases: the addresses and ports, a raw socket's protocol, and
/// a TCP socket's state and windows.
fn fill_file_inpcb<G: ProcGlue>(
    kf: &mut KinfoFile,
    so: &Socket<G>,
    inp: &Inpcb<G>,
    w: &mut SoLocked<'_>,
    show_pointers: bool,
) {
    let v6 = so.dom_family() == i32::from(AF_INET6);
    kf.inp_lport = u32::from(inp.inp_lport.get());
    kf.inp_fport = u32::from(inp.inp_fport.get());
    kf.inp_rtableid = inp.inp_rtableid.get();
    if v6 {
        let laddr: In6Addr = inp.inp_laddr6.get();
        let faddr: In6Addr = inp.inp_faddr6.get();
        kf.inp_laddru = core::array::from_fn(|i| laddr.s6_addr32(i));
        kf.inp_faddru = core::array::from_fn(|i| faddr.s6_addr32(i));
    } else {
        kf.inp_laddru[0] = inp.inp_laddr.get().s_addr;
        kf.inp_faddru[0] = inp.inp_faddr.get().s_addr;
    }
    if so.so_type() == SOCK_RAW {
        kf.inp_proto = u32::from(if v6 {
            inp.inp_ipv6.get::<Ip6Hdr>().ip6_nxt
        } else {
            inp.inp_ip.get().ip_p
        });
    }
    // intotcpcb(inp), which another protocol's pcb does not have (its inp_ppcb is NULL).
    if i32::from(so.proto().protocol()) != IPPROTO_TCP {
        return;
    }
    let Some(tp) = tcp_var::kinfo(inp, w) else {
        return;
    };
    let TcpKinfo {
        tcpcb,
        t_state,
        rcv_wnd,
        snd_wnd,
        snd_cwnd,
    } = tp;
    if show_pointers {
        kf.inp_ppcb = tcpcb as u64;
    }
    kf.t_state = t_state as u32;
    kf.t_rcv_wnd = rcv_wnd;
    kf.t_snd_wnd = snd_wnd;
    kf.t_snd_cwnd = snd_cwnd;
}

/// `LIST_FOREACH(pr, &allprocess, ps_list)` with `refcnt_take(&pr->ps_refcnt)` around the
/// work on a process, all under the kernel lock. `pick` chooses under the lock's reader, so
/// it must not sleep, among the processes that are not system, exiting or embryonic; the
/// `ps_refcnt` of the one it takes is held there, as the C does after its tests. `work` runs
/// without the reader (it may sleep) while that count keeps the process from `exit1`'s
/// unlink, so the walk goes on from it. `Break` ends the walk.
fn allprocess_foreach<G: ProcGlue, T>(
    mut pick: impl FnMut(&Process<G>) -> Option<T>,
    mut work: impl FnMut(&Process<G>, T) -> ControlFlow<Result<(), Errno>>,
) -> Result<(), Errno> {
    klock::kernel_lock();
    let mut last: Option<ProcessRef<G>> = None;
    let r = loop {
        let next = {
            let r = klock::reader();
            let list = &G::tables().allprocess;
            let mut cur = match &last {
                None => list.first(&r),
                Some(pr) => list.next(&r, pr),
            };
            loop {
                let Some(pr) = cur else {
                    break None;
                };
                let skip = PS_SYSTEM | PS_EMBRYO | PS_EXITING;
                if pr.ps_flags.load(Ordering::Relaxed) & skip == 0
                    && let Some(t) = pick(pr)
                {
                    pr.ps_refcnt.take();
                    break Some((G::process_ref(pr), t));
                }
                cur = list.next(&r, pr);
            }
        };
        if let Some(done) = last.take() {
            done.ps_refcnt.rele_wake();
        }
        let Some((pr, t)) = next else {
            break Ok(());
        };
        let flow = work(&pr, t);
        if let ControlFlow::Break(r) = flow {
            pr.ps_refcnt.rele_wake();
            break r;
        }
        last = Some(pr);
    };
    klock::kernel_unlock();
    r
}

/// `sysctl_file`: `kern.file`, for the calling thread `p` (`curproc`). `name` is the
/// operation, its argument, the size of an element and how many the reader wants. Without a
/// buffer, the answer is the size of what is there and `KERN_FILESLOP` elements more.
pub fn sysctl_file<G: ProcGlue>(
    p: &Thread<G>,
    name: &[i32],
    req: &mut SysctlReq<'_>,
) -> Result<(), Errno> {
    if name.len() > 4 {
        return Err(Errno::ENOTDIR);
    }
    let [op, arg, elem_size, elem_count] = *name else {
        return Err(Errno::EINVAL);
    };
    let elem_size = match usize::try_from(elem_size) {
        Ok(n) if (1..=size_of::<KinfoFile>()).contains(&n) => n,
        _ => return Err(Errno::EINVAL),
    };

    let sizing = req.oldp == 0;
    let mut w = FileWalk {
        kf: hal::user::zeroed::<KinfoFile>(),
        p,
        show_pointers: suser(p).is_ok(),
        dp: req.oldp,
        buflen: if sizing { 0 } else { *req.oldlenp },
        elem_size,
        // As the C's size_t: a negative count is no limit.
        elem_count: elem_count as usize,
        needed: 0,
    };
    match op {
        KERN_FILE_BYFILE => w.fill_files(arg)?,
        KERN_FILE_BYPID => w.fill_pid(arg)?,
        KERN_FILE_BYUID => w.fill_uid(arg)?,
        _ => return Err(Errno::EINVAL),
    }

    let needed = if sizing {
        w.needed + KERN_FILESLOP * elem_size
    } else {
        w.needed
    };
    let room = core::mem::replace(req.oldlenp, needed);
    if !sizing && room < needed {
        return Err(Errno::ENOMEM);
    }
    Ok(())
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // `kern.file` over the kernel's own fixtures: the element of each kind of object, what a
    // reader without privilege sees of them, the bounds of the four numbers of the name, the
    // size of the answer with a buffer and without, and the references that the walks give
    // back on every path.
    use std::sync::MutexGuard;
    use std::vec::Vec;
    use std::{assert, assert_eq};

    use hal::mem::pool::PoolArc;
    use sysdefs::base::endian::htons;
    use sysdefs::file::stat::Stat;
    use sysdefs::net::socket::{AF_INET, PF_ROUTE, SOCK_DGRAM, SOCK_STREAM};
    use sysdefs::netinet::in_::{IPPROTO_UDP, InAddr};

    use super::*;
    use crate::file::descrip::{falloc, fdfree, fdinsert};
    use crate::file::event::{Knote, kqueue_init, sys_kqueue};
    use crate::file::pipe::Pipes;
    use crate::file::uio::Uio;
    use crate::file::{DTYPE_DMABUF, File, FileOps};
    use crate::fs::testfs::{TestFiles, TestGlue, another_thread};
    use crate::net::unix::tests::{pair, teardown};
    use crate::netinet::in_pcb::sotoinpcb;
    use crate::netinet::tcp_fsm::TCPS_LISTEN;
    use crate::netinet::tcp_subr::testtcp;
    use crate::netinet::udp_usrreq::testudp;
    use crate::proc::cred::Ucred;
    use crate::testutil::{self, TestFileData, USER_BASE, user_bytes};
    use sysdefs::file::filedesc::UF_EXCLOSE;

    type G = TestGlue;
    type Fp = FileRef<TestFiles>;

    /// The reader's buffer (16 KiB of the double's memory, the memory lock's holder's: 25
    /// elements), and the word where `pipe(2)` puts its descriptors.
    const KF: usize = USER_BASE + 0x2_8000;
    const ROOM: usize = 0x3f00;
    const FDS: usize = KF + ROOM;
    /// `sizeof(struct kinfo_file)`.
    const SIZE: usize = size_of::<KinfoFile>();

    /// The operations of a file with no object.
    struct NoOps;

    impl FileOps<TestFiles> for NoOps {
        fn read(&self, _: &File<TestFiles>, _: &mut Uio<'_, G>, _: i32) -> Result<(), Errno> {
            Err(Errno::EOPNOTSUPP)
        }
        fn write(&self, _: &File<TestFiles>, _: &mut Uio<'_, G>, _: i32) -> Result<(), Errno> {
            Err(Errno::EOPNOTSUPP)
        }
        fn ioctl(
            &self,
            _: &File<TestFiles>,
            _: u64,
            _: &mut [u8],
            _: &Thread<G>,
        ) -> Result<(), Errno> {
            Err(Errno::ENOTTY)
        }
        fn kqfilter(&self, _: &File<TestFiles>, _: &Knote<G>) -> Result<(), Errno> {
            Err(Errno::EINVAL)
        }
        fn stat(&self, _: &File<TestFiles>, _: &mut Stat, _: &Thread<G>) -> Result<(), Errno> {
            Err(Errno::EOPNOTSUPP)
        }
        fn close(&self, _: &File<TestFiles>, _: Option<&Thread<G>>) -> Result<(), Errno> {
            Ok(())
        }
    }

    static NO_OPS: NoOps = NoOps;

    static PIPES: Pipes<G> = Pipes::new(testutil::page_memory());

    /// The network's fixture, the pools of pipes and kqueues, and root as `curproc`.
    fn setup() -> (MutexGuard<'static, ()>, &'static Thread<G>) {
        let r = testtcp::setup();
        let _ = kqueue_init::<G>();
        let _ = PIPES.init(9);
        r
    }

    /// A process `pid` of the user `uid`, group 20, on `allprocess`: its main thread.
    fn process(pid: Pid, uid: Uid) -> &'static Thread<G> {
        let p = another_thread(pid);
        let mut ids = Ucred::new();
        ids.cr_uid.set(uid);
        ids.cr_ruid.set(uid);
        ids.cr_gid.set(20);
        let pr = p.process_ref();
        drop(pr.set_ucred(CredRef::new(ids)));
        drop(p.set_cred(pr.ucred()));
        pr.set_comm(b"test");
        klock::kernel_lock();
        {
            let mut w = klock::witness();
            G::tables().allprocess.insert_head(&mut w, pr.as_pin());
        }
        klock::kernel_unlock();
        p
    }

    /// The process of `p` off `allprocess`, and its files closed.
    fn gone(p: &'static Thread<G>) {
        klock::kernel_lock();
        {
            let mut w = klock::witness();
            G::tables().allprocess.remove(&mut w, p.process());
        }
        klock::kernel_unlock();
        assert_eq!(p.process().ps_refcnt.read(), 1, "every walk gave it back");
        // Its own exit closes its files: `DIAGNOSTIC` asks that the running thread does.
        G::set_curproc(Some(p));
        fdfree(p);
    }

    /// A file of `p` with no object, of a type `fill_file` knows nothing of.
    fn plain(p: &Thread<G>) -> (Fp, i32) {
        let mut g = fdplock(p.fd());
        let (fp, fd) = falloc(p, &mut g).expect("falloc");
        fp.install(DTYPE_DMABUF, &NO_OPS, TestFileData::default());
        fp.f_flag.store((FREAD | FWRITE) as u32, Ordering::Relaxed);
        fdinsert(&mut g, fd, UF_EXCLOSE, &fp);
        (fp, fd)
    }

    /// `kern.file.<name>` read by `p` (made `curproc`) into `oldp`, `room` bytes: the error
    /// and the length given back.
    fn ask(
        p: &'static Thread<G>,
        name: &[i32],
        oldp: usize,
        room: usize,
    ) -> (Result<(), Errno>, usize) {
        G::set_curproc(Some(p));
        let mut len = room;
        let mut req = SysctlReq {
            oldp,
            oldlenp: &mut len,
            newp: 0,
            newlen: 0,
        };
        let depth = klock::depth();
        let r = sysctl_file(p, name, &mut req);
        assert_eq!(klock::depth(), depth, "the kernel lock given back");
        assert_eq!(hal::sync::netlock::status(), 0, "the net lock given back");
        (r, len)
    }

    /// The elements `p` reads for the operation `op` with the argument `arg`.
    fn read(p: &'static Thread<G>, op: i32, arg: i32) -> Vec<KinfoFile> {
        let name = [op, arg, SIZE as i32, i32::MAX];
        let (r, len) = ask(p, &name, KF, ROOM);
        assert_eq!(r, Ok(()));
        let b = user_bytes(KF, len).expect("the double's memory");
        (0..len / SIZE)
            .map(|i| hal::mem::pod::at::<KinfoFile>(&b, i * SIZE).expect("an element"))
            .collect()
    }

    /// Every member of `kinfo_file` that holds a kernel address, but `so_pcb`.
    fn addresses(kf: &KinfoFile) -> [(&'static str, u64); 14] {
        [
            ("f_fileaddr", kf.f_fileaddr),
            ("f_ucred", kf.f_ucred),
            ("f_ops", kf.f_ops),
            ("f_data", kf.f_data),
            ("v_un", kf.v_un),
            ("v_data", kf.v_data),
            ("v_mount", kf.v_mount),
            ("inp_ppcb", kf.inp_ppcb),
            ("unp_conn", kf.unp_conn),
            ("pipe_peer", kf.pipe_peer),
            ("so_splice", kf.so_splice),
            ("unp_refs", kf.unp_refs),
            ("unp_nextref", kf.unp_nextref),
            ("unp_addr", kf.unp_addr),
        ]
    }

    #[test]
    fn fill_file_reports_the_file_and_its_process() {
        let (_g, root) = setup();
        let p = process(42, 1000);
        // Its descriptor 3.
        for want in 0..3 {
            assert_eq!(plain(p).1, want);
        }
        let (fp, fd) = plain(p);
        fp.set_offset(77);

        G::set_curproc(Some(p));
        let mut kf = hal::user::zeroed::<KinfoFile>();
        let row = Some((p.process(), Owner::of(p.process())));
        let at = Some((p.fd(), fd));
        fill_file::<G>(&mut kf, Subject::File { fp: &fp, at }, row, p, false);
        assert_eq!((kf.fd_fd, kf.f_type, kf.f_count), (3, 5, 2));
        assert_eq!((kf.f_flag, kf.f_uid, kf.f_gid), (3, 1000, 20));
        assert_eq!(kf.fd_ofileflags, u32::from(UF_EXCLOSE));
        // The owner sees the offset; no pointers without root.
        assert_eq!((kf.f_offset, kf.f_fileaddr, kf.f_data), (77, 0, 0));
        assert_eq!((kf.p_pid, kf.p_uid, kf.p_tid), (42, 1000, u32::MAX));
        assert_eq!(kf.p_gid, 20);
        assert_eq!(&kf.p_comm[..5], b"test\0");

        // Another user does not, and a file with no process has none of its members.
        let other = process(43, 1001);
        G::set_curproc(Some(other));
        let what = Subject::File { fp: &fp, at: None };
        fill_file::<G>(&mut kf, what, None, other, false);
        assert_eq!((kf.f_offset, kf.f_fileaddr), (u64::MAX, 0));
        assert_eq!((kf.p_pid, kf.p_tid, kf.p_comm[0]), (0, 0, 0));
        assert_eq!((kf.fd_fd, kf.fd_ofileflags), (0, 0));

        // Root sees all of it.
        G::set_curproc(Some(root));
        let what = Subject::File { fp: &fp, at: None };
        fill_file::<G>(&mut kf, what, None, root, true);
        assert_eq!((kf.f_offset, kf.f_fileaddr), (77, fp.addr() as u64));
        assert_eq!(kf.f_ucred, CredRef::as_ptr(fp.cred()).addr() as u64);
        assert_ne!(kf.f_ops, 0);
        assert_eq!((kf.f_data, kf.p_pid), (0, 0), "a file with no object");

        drop(fp);
        gone(other);
        gone(p);
        teardown();
    }

    /// The security of the node: a reader without privilege sees no kernel address, of any
    /// object, and of another user's file neither the offset nor the counts; its own files'
    /// it does see. Root sees them all.
    #[test]
    fn an_unprivileged_reader_sees_no_address_nor_another_user_s_counts() {
        let (_g, root) = setup();
        let user = process(52, 1000);
        // Another user's process, with a file of every kind.
        let victim = process(51, 2000);
        G::set_curproc(Some(victim));
        let vp = victim.fd().cdir().expect("the root directory");
        {
            crate::fs::subr::vref(vp);
            let mut g = fdplock(victim.fd());
            let (fp, fd) = falloc(victim, &mut g).expect("falloc");
            let (ops, data) = TestFiles::vnode_file(vp);
            fp.install(DTYPE_VNODE, ops, data);
            fp.f_flag.store(FREAD as u32, Ordering::Relaxed);
            fdinsert(&mut g, fd, 0, &fp);
        }
        let ((a, _), (b, _)) = pair(victim, SOCK_STREAM);
        assert_eq!(PIPES.sys_pipe(victim, UserPtr::new(FDS)), Ok(()));
        sys_kqueue(victim).expect("kqueue");
        let nfiles = 6;
        for fd in 0..nfiles {
            let fp = fd_getfile(victim.fd(), fd).expect("open");
            fp.set_offset(77);
            let mut st = fp.stats();
            (st.f_rxfer, st.f_wxfer, st.f_seek) = (1, 2, 3);
            (st.f_rbytes, st.f_wbytes) = (4, 5);
        }

        let counts = |kf: &KinfoFile| {
            let xfers = (kf.f_rxfer, kf.f_rwfer, kf.f_seek);
            (kf.f_offset, xfers, kf.f_rbytes, kf.f_wbytes)
        };
        let kinds =
            |kfs: &[KinfoFile]| -> Vec<i32> { kfs.iter().map(|k| k.f_type as i32).collect() };
        let want = [
            DTYPE_VNODE, // the current directory
            DTYPE_VNODE,
            DTYPE_SOCKET,
            DTYPE_SOCKET,
            DTYPE_PIPE,
            DTYPE_PIPE,
            DTYPE_KQUEUE,
        ];

        for (op, arg) in [(KERN_FILE_BYPID, 51), (KERN_FILE_BYUID, 2000)] {
            let kfs = read(user, op, arg);
            assert_eq!(kinds(&kfs), want);
            for (i, kf) in kfs.iter().enumerate() {
                for (name, v) in addresses(kf) {
                    assert_eq!(v, 0, "{name} of the element {i}, by {op}");
                }
                if kf.f_type as i32 == DTYPE_SOCKET {
                    assert_eq!(kf.so_pcb, u64::MAX, "a socket's so_pcb");
                } else {
                    assert_eq!(kf.so_pcb, 0);
                }
                if i > 0 {
                    assert_eq!(kf.fd_fd, i as i32 - 1);
                    assert_eq!(counts(kf), (u64::MAX, (0, 0, 0), 0, 0), "element {i}");
                }
                assert_eq!((kf.p_pid, kf.p_uid, kf.p_gid), (51, 2000, 20));
            }
        }
        // By file too, where there is no process to name.
        for ty in [DTYPE_VNODE, DTYPE_SOCKET, DTYPE_PIPE, DTYPE_KQUEUE] {
            let kfs = read(user, KERN_FILE_BYFILE, ty);
            assert!(!kfs.is_empty(), "type {ty}");
            for kf in &kfs {
                assert_eq!(kf.f_type as i32, ty);
                for (name, v) in addresses(kf) {
                    assert_eq!(v, 0, "{name} of a file of type {ty}");
                }
                assert_eq!(counts(kf), (u64::MAX, (0, 0, 0), 0, 0));
                assert_eq!((kf.p_pid, kf.p_tid), (0, 0));
            }
        }

        // The files' own user sees their offsets and counts, and still no address.
        let own = read(victim, KERN_FILE_BYPID, 51);
        assert_eq!(kinds(&own), want);
        for kf in &own {
            assert!(addresses(kf).iter().all(|a| a.1 == 0));
        }
        for kf in &own[1..] {
            assert_eq!(counts(kf), (77, (1, 2, 3), 4, 5));
        }

        // Root sees the addresses and the counts.
        let all = read(root, KERN_FILE_BYPID, 51);
        assert_eq!(kinds(&all), want);
        for (fd, kf) in all[1..].iter().enumerate() {
            let fp = fd_getfile(victim.fd(), fd as i32).expect("open");
            assert_eq!(kf.f_fileaddr, fp.addr() as u64);
            assert_eq!(kf.f_ucred, CredRef::as_ptr(fp.cred()).addr() as u64);
            assert_eq!(kf.f_data, data_addr::<G>(&fp) as u64);
            assert_ne!((kf.f_ops, kf.f_data), (0, 0));
            assert_eq!(counts(kf), (77, (1, 2, 3), 4, 5));
        }
        for kf in &all[..2] {
            assert_eq!(kf.v_type, crate::fs::vnode::Vtype::VDIR as u32);
            assert_eq!(
                kf.v_mount,
                ptr::from_ref(vp.mount().expect("mounted")).addr() as u64
            );
            assert_eq!(kf.va_nlink, own[0].va_nlink);
        }
        assert_eq!(all[1].f_data, ptr::from_ref(vp).addr() as u64);
        assert_eq!(
            (all[0].fd_fd, all[0].f_flag),
            (KERN_FILE_CDIR, FREAD as u32)
        );
        // The two UNIX sockets: each one's pcb, connected to the other's.
        let (sa, sb) = (&all[2], &all[3]);
        assert_eq!(sa.f_data, PoolArc::as_ptr(&a).addr() as u64);
        assert_eq!(sb.f_data, PoolArc::as_ptr(&b).addr() as u64);
        assert_eq!((sa.unp_conn, sb.unp_conn), (sb.so_pcb, sa.so_pcb));
        assert!(sa.so_pcb != 0 && sa.so_pcb != u64::MAX);
        assert_eq!(sa.so_family, u32::from(AF_UNIX));
        // The two ends of the pipe.
        assert_eq!(
            (all[4].pipe_peer, all[5].pipe_peer),
            (all[5].f_data, all[4].f_data)
        );

        drop((a, b));
        gone(victim);
        gone(user);
        teardown();
    }

    #[test]
    fn sysctl_file_checks_and_sizes() {
        let (_g, root) = setup();
        let size = SIZE as i32;

        // The name's length, first.
        let name = |n: &[i32]| ask(root, n, 0, 0);
        for short in [&[][..], &[9], &[KERN_FILE_BYPID, -1, size]] {
            assert_eq!(name(short).0, Err(Errno::EINVAL));
        }
        assert_eq!(
            name(&[KERN_FILE_BYPID, -1, size, 1, 0]).0,
            Err(Errno::ENOTDIR)
        );
        // The element's size: 1 to the structure's.
        for bad in [size + 1, 0, -1, i32::MIN, i32::MAX] {
            let r = name(&[KERN_FILE_BYPID, -1, bad, 1]).0;
            assert_eq!(r, Err(Errno::EINVAL), "{bad}");
        }
        for fine in [1, size] {
            let r = name(&[KERN_FILE_BYPID, -1, fine, 1]).0;
            assert_eq!(r, Err(Errno::ESRCH), "{fine}: nothing is on the list");
        }
        // The process: -1 for all of them, and one that is there.
        for bad in [-2, i32::MIN] {
            assert_eq!(name(&[KERN_FILE_BYPID, bad, size, 1]).0, Err(Errno::EINVAL));
        }
        assert_eq!(
            name(&[KERN_FILE_BYPID, 999_999, size, 1]).0,
            Err(Errno::ESRCH)
        );
        // The operation.
        for bad in [9, 0, 4, -1] {
            assert_eq!(name(&[bad, 0, size, 1]).0, Err(Errno::EINVAL), "{bad}");
        }
        // An error leaves the length as it came.
        assert_eq!(ask(root, &[9, 0, size, 1], KF, 77).1, 77);

        // Nobody has this uid: only the slop is asked for.
        assert_eq!(
            name(&[KERN_FILE_BYUID, 54_321, size, 10]),
            (Ok(()), KERN_FILESLOP * SIZE)
        );
        assert_eq!(
            name(&[KERN_FILE_BYUID, 54_321, 1, 10]),
            (Ok(()), KERN_FILESLOP)
        );
        teardown();
    }

    /// The size of the answer: the slop with no buffer, what there is with one, `ENOMEM` with
    /// the size needed when it is short; and the count and the size of the elements.
    #[test]
    fn the_answer_is_sized_with_a_buffer_and_without() {
        let (_g, root) = setup();
        let p = process(61, 1000);
        // The current directory and three files.
        let files: Vec<Fp> = (0..3).map(|_| plain(p).0).collect();
        let name = |size: usize, count: i32| [KERN_FILE_BYPID, 61, size as i32, count];

        // No buffer: whatever the count.
        for count in [i32::MAX, 1, 0, -1] {
            let r = ask(root, &name(SIZE, count), 0, 12_345);
            assert_eq!(r, (Ok(()), (4 + KERN_FILESLOP) * SIZE), "{count}");
        }
        // Room for all of it, and for one byte less: three elements, and the size it needs.
        assert_eq!(ask(root, &name(SIZE, 10), KF, 4 * SIZE), (Ok(()), 4 * SIZE));
        let last = KF + 3 * SIZE;
        UserPtr::<u8>::new(last)
            .copyout_slice(&[0xa5; SIZE])
            .unwrap();
        assert_eq!(
            ask(root, &name(SIZE, 10), KF, 4 * SIZE - 1),
            (Err(Errno::ENOMEM), 4 * SIZE)
        );
        assert_eq!(user_bytes(last, SIZE).unwrap(), [0xa5; SIZE]);
        // The count stops the copies, not the answer's size; a negative one is no limit.
        for (count, copied) in [(3, 3), (0, 0), (-1, 4)] {
            UserPtr::<u8>::new(KF)
                .copyout_slice(&[0xa5; 5 * SIZE])
                .unwrap();
            assert_eq!(ask(root, &name(SIZE, count), KF, ROOM), (Ok(()), 4 * SIZE));
            let b = user_bytes(KF, 5 * SIZE).unwrap();
            let kept = b.iter().rev().take_while(|&&c| c == 0xa5).count();
            assert_eq!(kept, (5 - copied) * SIZE, "{count}");
        }
        // An element smaller than the structure: the first bytes of each, one after another.
        let whole = read(root, KERN_FILE_BYPID, 61);
        for size in [1, 24, SIZE - 1] {
            UserPtr::<u8>::new(KF)
                .copyout_slice(&[0xa5; 5 * SIZE])
                .unwrap();
            assert_eq!(ask(root, &name(size, 10), KF, ROOM), (Ok(()), 4 * size));
            let b = user_bytes(KF, 5 * SIZE).unwrap();
            for (i, kf) in whole.iter().enumerate() {
                assert_eq!(b[i * size..][..size], kf.as_bytes()[..size], "{size}: {i}");
            }
            assert!(b[4 * size..].iter().all(|&c| c == 0xa5), "{size}: no more");
        }
        drop(files);
        gone(p);
        teardown();
    }

    #[test]
    fn a_walk_skips_the_processes_that_come_and_go() {
        let (_g, root) = setup();
        let (p, q) = (process(71, 1000), process(72, 1000));
        let all = |op| -> Vec<u32> { read(root, op, -1).iter().map(|k| k.p_pid).collect() };
        // Each one's current directory, the last forked first; by user, -1 is everyone too.
        assert_eq!(all(KERN_FILE_BYPID), [72, 71]);
        assert_eq!(all(KERN_FILE_BYUID), [72, 71]);
        assert_eq!(read(root, KERN_FILE_BYUID, 1000).len(), 2);
        assert_eq!(read(root, KERN_FILE_BYUID, 1001).len(), 0);
        for flag in [PS_SYSTEM, PS_EMBRYO, PS_EXITING] {
            q.process().ps_flags.fetch_or(flag, Ordering::Relaxed);
            assert_eq!(all(KERN_FILE_BYPID), [71]);
            assert_eq!(all(KERN_FILE_BYUID), [71]);
            let one = [KERN_FILE_BYPID, 72, SIZE as i32, 1];
            assert_eq!(ask(root, &one, 0, 0).0, Err(Errno::ESRCH));
            q.process().ps_flags.fetch_and(!flag, Ordering::Relaxed);
        }
        gone(q);
        gone(p);
        teardown();
    }

    /// A copy out that fails ends the walk (docs/OPENBSD_BUGS.md, row 1180): its error is the
    /// answer, the length stays as it came, and the walk gives back what it holds.
    #[test]
    fn a_copy_that_fails_ends_the_walk_with_its_error() {
        let (_g, root) = setup();
        let p = process(81, 1000);
        let files: Vec<Fp> = (0..3).map(|_| plain(p).0).collect();
        // The buffer's first element is before the user's memory, which starts at its second.
        let before = USER_BASE - SIZE;
        for name in [
            [KERN_FILE_BYFILE, DTYPE_DMABUF, SIZE as i32, 2],
            [KERN_FILE_BYPID, 81, SIZE as i32, 2],
            [KERN_FILE_BYUID, 1000, SIZE as i32, 2],
        ] {
            assert_eq!(ask(root, &name, before, ROOM), (Err(Errno::EFAULT), ROOM));
            for fp in &files {
                assert_eq!(fp.count(), 2, "the table's and the test's: {name:?}");
            }
            assert_eq!(p.process().ps_refcnt.read(), 1, "{name:?}");
        }

        // A protocol's table: its marker is off the queue, and the pcb's count back.
        let (so, inp) = testtcp::conn();
        let count = PoolArc::count(&inp);
        let name = [KERN_FILE_BYFILE, DTYPE_SOCKET, SIZE as i32, 2];
        for _ in 0..2 {
            assert_eq!(ask(root, &name, before, ROOM), (Err(Errno::EFAULT), ROOM));
            assert_eq!(PoolArc::count(&inp), count);
        }
        assert_eq!(read(root, KERN_FILE_BYFILE, DTYPE_SOCKET).len(), 1);
        testtcp::close(so, inp);
        drop(files);
        gone(p);
        teardown();
    }

    #[test]
    fn a_pcb_whose_socket_let_go_is_no_element() {
        let (_g, root) = setup();
        let (so, inp) = testtcp::conn();
        let name = [KERN_FILE_BYFILE, DTYPE_SOCKET, SIZE as i32, 10];
        assert_eq!(ask(root, &name, KF, ROOM), (Ok(()), SIZE));
        // As a close that has cleared so_pcb and not yet taken the pcb off the table leaves it.
        let word = so.legacy_pcb();
        so.set_legacy_pcb(0);
        assert_eq!(ask(root, &name, KF, ROOM), (Ok(()), 0));
        // The size alone counts the pcbs, with no socket's lock.
        assert_eq!(ask(root, &name, 0, 0), (Ok(()), (1 + KERN_FILESLOP) * SIZE));
        so.set_legacy_pcb(word);
        testtcp::close(so, inp);
        teardown();
    }

    /// `KERN_FILE_BYFILE`'s walk of the TCP table over a listening socket, whose lock the walk
    /// takes under the shared net lock: the TCP members are the control block's, `inp_ppcb`
    /// its address for root and NULL for a user, `so_pcb` the pcb's or -1.
    #[test]
    fn kern_file_byfile_walks_a_tcp_socket_under_its_lock() {
        let (_g, root) = setup();
        let user = process(92, 1000);
        G::set_curproc(Some(root));
        let so = testtcp::socket(&testtcp::TcpProto);
        {
            // listen(2): the socket locked as `sys_listen` locks it.
            let mut w = crate::net::socket::solock(&so);
            crate::net::socket::solisten(&so, &mut w, 5).expect("listen");
        }
        let inp = sotoinpcb(&so).expect("attached");
        let lport = inp.inp_lport.get();
        assert_ne!(lport, 0, "listen bound an ephemeral port");
        // The control block as the kernel reads it under the socket's own lock.
        let kinfo = || {
            let mut w = crate::net::socket::solock(&so);
            tcp_var::kinfo(&inp, &mut w)
        };
        let want = kinfo().expect("a control block");
        assert_eq!(want.t_state, TCPS_LISTEN);
        assert_ne!(want.snd_cwnd, 0, "tcp_newtcpcb's window");
        assert_ne!(want.tcpcb, 0);

        for (p, show_pointers) in [(user, false), (root, true)] {
            let kfs = read(p, KERN_FILE_BYFILE, DTYPE_SOCKET);
            assert_eq!(kfs.len(), 1, "every pcb filled");
            let kf = &kfs[0];
            assert_eq!(kf.f_type, DTYPE_SOCKET as u32);
            assert_eq!(kf.so_family, u32::from(AF_INET));
            assert_eq!(kf.so_protocol, IPPROTO_TCP as u32);
            assert_eq!(kf.inp_lport, u32::from(lport));
            assert_eq!(kf.t_state, TCPS_LISTEN as u32, "{show_pointers}");
            assert_eq!(
                (kf.t_rcv_wnd, kf.t_snd_wnd, kf.t_snd_cwnd),
                (want.rcv_wnd, want.snd_wnd, want.snd_cwnd),
                "{show_pointers}"
            );
            if show_pointers {
                assert_eq!(kf.inp_ppcb, want.tcpcb as u64, "the control block");
                assert_eq!(kf.so_pcb, PoolArc::as_ptr(&inp).addr() as u64, "the pcb");
            } else {
                assert_eq!(kf.inp_ppcb, 0, "no pointers without show_pointers");
                assert_eq!(kf.so_pcb, u64::MAX, "no pointers without show_pointers");
            }
        }
        // The walk let the socket's lock go: the kernel's solock takes it again.
        assert_eq!(kinfo().map(|k| k.t_state), Some(TCPS_LISTEN));
        testtcp::close_listener(so, inp);
        gone(user);
        teardown();
    }

    /// The Internet members: the addresses, ports and table always, the pcb's address
    /// (`so_pcb`) only under show_pointers, no per-protocol block for UDP (the C's NULL), and
    /// no count of the pcb anywhere.
    #[test]
    fn kern_file_reports_an_inet_socket() {
        let (_g, root) = testudp::setup();
        let addr = |a: [u8; 4]| InAddr {
            s_addr: u32::from_ne_bytes(a),
        };
        let so = testudp::socket(&testudp::UdpProto);
        let inp = sotoinpcb(&so).expect("attached");
        {
            let g = inp.table().lock();
            inp.set_laddr(&g, addr([10, 0, 2, 15]));
            inp.set_lport(&g, htons(5353));
            inp.set_faddr(&g, addr([10, 0, 2, 2]));
            inp.set_fport(&g, htons(53));
        }
        let count = PoolArc::count(&inp);
        let fill = |show_pointers| {
            let mut kf = hal::user::zeroed::<KinfoFile>();
            let net = NETLOCK.read();
            let held = net_held(&net);
            let mut w = in_pcbsolock(&inp, &held).expect("attached");
            let what = Subject::Socket { so: &so, w: &mut w };
            fill_file::<G>(&mut kf, what, None, root, show_pointers);
            kf
        };
        let (kf, kfp) = (fill(false), fill(true));

        assert_eq!(kf.so_family, u32::from(AF_INET));
        assert_eq!(kf.so_protocol, IPPROTO_UDP as u32);
        assert_eq!(kf.so_type, SOCK_DGRAM as u32);
        assert_eq!(kf.inp_lport, u32::from(htons(5353)));
        assert_eq!(kf.inp_laddru[0], u32::from_ne_bytes([10, 0, 2, 15]));
        assert_eq!(kf.inp_fport, u32::from(htons(53)));
        assert_eq!(kf.inp_faddru[0], u32::from_ne_bytes([10, 0, 2, 2]));
        assert_eq!(kf.inp_rtableid, 0);
        assert_eq!(kf.so_pcb, u64::MAX, "no pointers without show_pointers");
        assert_eq!(kf.inp_ppcb, 0);
        assert_eq!(kfp.so_pcb, PoolArc::as_ptr(&inp).addr() as u64);
        assert_eq!(kfp.inp_ppcb, 0, "a UDP pcb has no per-protocol block");
        assert_eq!(PoolArc::count(&inp), count, "the fills counted nothing");
        assert_eq!(inp.legacy_count(), 1, "the socket's count only");
        drop(inp);
        testudp::close(so);
        teardown();
    }

    #[test]
    fn kern_file_reports_an_inet6_socket() {
        let (_g, root) = testudp::setup();
        let so = testudp::socket(&testudp::Udp6Proto);
        let inp = sotoinpcb(&so).expect("attached");
        // fd00:77::1, as a bind sets it.
        let mut ours = In6Addr::default();
        ours.s6_addr[..4].copy_from_slice(&[0xfd, 0, 0, 0x77]);
        ours.s6_addr[15] = 1;
        {
            let g = inp.table().lock();
            inp.set_laddr6(&g, ours);
            inp.set_lport(&g, htons(5353));
        }
        let user = process(95, 1000);
        for (p, pcb) in [
            (user, u64::MAX),
            (root, PoolArc::as_ptr(&inp).addr() as u64),
        ] {
            let kfs = read(p, KERN_FILE_BYFILE, DTYPE_SOCKET);
            assert_eq!(kfs.len(), 1);
            let kf = &kfs[0];
            assert_eq!(kf.so_family, u32::from(AF_INET6));
            assert_eq!(kf.inp_lport, u32::from(htons(5353)));
            for (i, w) in kf.inp_laddru.iter().enumerate() {
                assert_eq!(*w, ours.s6_addr32(i), "inp_laddru[{i}]");
            }
            assert_eq!(kf.inp_faddru, [0; 4]);
            assert_eq!((kf.inp_ppcb, kf.so_pcb), (0, pcb));
        }
        drop(inp);
        testudp::close(so);
        gone(user);
        teardown();
    }

    /// A socket that is neither an internet one nor a UNIX one, the routing socket: root sees
    /// its control block's address, as in the C, and nobody else does.
    #[test]
    fn a_routing_socket_s_pcb_is_root_s_to_see() {
        let (_g, root) = setup();
        let open = || {
            crate::net::socket::socreate::<G>(root, i32::from(PF_ROUTE), SOCK_RAW, 0)
                .expect("socket(AF_ROUTE)")
        };
        let socks = [open(), open()];
        let fill = |so: &Socket<G>, show_pointers| {
            let mut kf = hal::user::zeroed::<KinfoFile>();
            let mut w = crate::net::socket::solock(so);
            let what = Subject::Socket { so, w: &mut w };
            fill_file::<G>(&mut kf, what, None, root, show_pointers);
            kf
        };
        for so in &socks {
            let pcb = so.pcb().expect("attached").addr() as u64;
            let kf = fill(so, true);
            assert_eq!(kf.so_family, u32::from(PF_ROUTE));
            assert_eq!(kf.so_pcb, pcb);
            assert_eq!(fill(so, false).so_pcb, u64::MAX);
        }
        let seen = socks.each_ref().map(|so| fill(so, true).so_pcb);
        assert!(seen[0] != 0 && seen[0] != seen[1], "each its own");
        for so in &socks {
            assert_eq!(crate::net::socket::soclose(so, 0), Ok(()));
            assert_eq!(fill(so, true).so_pcb, 0, "none after the detach");
        }
        drop(socks);
        teardown();
    }

    #[test]
    #[should_panic(expected = "type 2 without its object")]
    fn a_file_whose_object_is_another_type_s_panics() {
        let (_g, root) = setup();
        let mut g = fdplock(root.fd());
        let (fp, _) = falloc(root, &mut g).expect("falloc");
        drop(g);
        fp.install(DTYPE_SOCKET, &NO_OPS, TestFileData::default());
        let _ = socket_of::<G>(&fp);
    }

    #[test]
    fn unp_path_copy_honours_sun_len() {
        let mut addr = [0u8; 16];
        addr[0] = 2 + 5;
        addr[1] = 1;
        addr[2..7].copy_from_slice(b"/sock");
        addr[7] = b'X';
        let mut path = [0u8; KI_UNPPATHLEN];
        unp_path_copy(&mut path, &addr);
        assert_eq!(&path[..6], b"/sock\0");

        // A sun_len past the address's bytes is cut at them.
        addr[0] = 200;
        let mut path = [0u8; KI_UNPPATHLEN];
        unp_path_copy(&mut path, &addr);
        assert_eq!(&path[..15], b"/sockX\0\0\0\0\0\0\0\0\0");
        // One shorter than its own head, and no address at all: nothing.
        for (len, addr) in [(1, &addr[..]), (0, &[])] {
            let mut head = addr.to_vec();
            if let Some(b) = head.first_mut() {
                *b = len;
            }
            let mut path = [0u8; KI_UNPPATHLEN];
            unp_path_copy(&mut path, &head);
            assert_eq!(path, [0; KI_UNPPATHLEN]);
        }
    }
}
/* </TESTS> */

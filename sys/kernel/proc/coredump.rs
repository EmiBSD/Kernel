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
 * Copyright (c) 1997 Theo de Raadt. All rights reserved.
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
 *	@(#)kern_sig.c	8.7 (Berkeley) 4/18/94
 */
/* </LICENSES> */

/* <CODE> */
//! `coredump(9)`: the core file of a process that a signal kills. Where it goes, whether the
//! process may have one, what file it may be, and the writing of it piece by piece
//! (`kern/kern_sig.c`, from `struct coredump_iostate` to `coredump_unmap`). What is written is
//! [`super::coredump_elf`]'s.
//!
//! Upstream: sys/kern/kern_sig.c @ 3ce1f3f79392
//! LZ: sys/kern/kern_sig.rs@e8249449d905
//!
//! ## Deviations
//! - `PS_SUGIDEXEC` counts as `PS_SUGID` when the place of the dump is decided
//!   (docs/OPENBSD_BUGS.md, row 803; decision 66): an exec takes `PS_SUGID` off a process
//!   whose real and effective ids still differ and leaves the other flag, which only
//!   `ptrace(2)` looks at.
//! - `RLIMIT_CORE` is the largest size of the file, as setrlimit(2) says (row 805; decision
//!   69): the C compares it with the u-area, the data and the stack, whatever is written. A
//!   core over it is not begun.
//! - A core in the working directory is the real user's from the lookup on (row 807; decision
//!   69): the C looks up and creates as the effective user, then wants a file of the real one
//!   and refuses its own, which stays, empty. Of the processes whose ids differ, only one
//!   that is root by its effective id, under `kern.nosuidcoredump` 0, has its core there. It
//!   is stricter in one case: over a core the real user already owns, but in a directory he
//!   may not search or of a mode that keeps him from writing it (0400), the C writes, since
//!   root opened it, and here the answer is `EACCES`. msdosfs, where every file has the
//!   mount's owner and mask, still refuses the new file and keeps it, empty, as the C, when
//!   that owner is not the real user or the mask lets others read or write.
//! - An older core that cannot be cut to nothing ends the dump and stays as it was (row 808;
//!   decision 69): the C ignores the error and writes over it, and what was longer follows
//!   the new core. The error may be the disk's, or `ENOSYS` from a fuse(4) file system
//!   without setattr: a core there that is not empty is never replaced.
//! - A dump under `/var/crash` says in its first note which effective ids the process had
//!   (row 806; decision 69): the C makes the notes once the thread is root and says 0.
//! - `SMALL_KERNEL`: not configured. `PMAP_CHECK_COPYIN` (amd64's alone: `check_copyin_count`
//!   set to 0 so that the text can be read): amd64 is N10's.
//!
//! ## Redesign
//! - Where the dump goes is a pure function of three facts ([`core_place`]), and its answer a
//!   type: the C's `incrash` could be any flag and says so in a comment.
//! - `segflg` and `isvnode` are one enum with the address ([`CoreData`]): kernel bytes are
//!   lent, and only user memory can come from a vnode.
//! - The vnode reference held while the file is written is a guard ([`CoreVnode`]).

use core::sync::atomic::{AtomicI32, Ordering};

use sysdefs::base::errno::Errno;
use sysdefs::base::param::MAXPATHLEN;
use sysdefs::base::syslog::LOG_ERR;
use sysdefs::base::types::{Off, Pid};
use sysdefs::file::fcntl::{FWRITE, O_CREAT, O_NOFOLLOW, O_NONBLOCK};
use sysdefs::file::stat::{S_IRUSR, S_IWUSR};
use sysdefs::file::uio::UioRw;
use sysdefs::proc::acct::ACORE;
use sysdefs::proc::proc_::{PS_COREDUMP, PS_SUGID, PS_SUGIDEXEC};
use sysdefs::proc::resource::RLIMIT_CORE;
use sysdefs::sig::signal::{SIGKILL, sigmask};

use super::coredump_elf::{CoreImage, coredump_elf};
use super::cred::CredRef;
use super::{ProcGlue, Thread, suser};
use crate::base::prf::{Str, snprintf};
use crate::fs::buf::MAXPHYS;
use crate::fs::lookup::ndinit;
use crate::fs::namei::{BYPASSUNVEIL, KERNELPATH, NiDirp, pathbuf_get};
use crate::fs::subr::{vattr_null, vref, vrele};
use crate::fs::vnode::{IO_UNIT, VREAD, VREG, VWRITE, Vattr, Vnode};
use crate::fs::vnops::{RdwrBuf, vn_close, vn_open, vn_rdwr};
use crate::fs::vops::{Cred, vop_getattr, vop_setattr, vop_unlock};
use crate::vm::map::{Vmspace, uvm_unmap};

/// Where a core dump under the system's control goes.
const CRASHDIR: &str = "/var/crash";

/// Where a core file goes (`incrash`: 0, or `KERNELPATH` and root's credentials).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CorePlace {
    /// `<name>.core` in the working directory, as the real user.
    Cwd,
    /// `/var/crash/<name>.core`, as root.
    Crash,
    /// `/var/crash/<name>/<pid>.core`, as root. If the program directory does not exist,
    /// dumps of that core will silently fail.
    CrashProgram,
}

impl CorePlace {
    /// Whether the file is the system's, not the process's.
    fn in_crash(self) -> bool {
        self != CorePlace::Cwd
    }
}

/// The reference to the core file's vnode, which outlives its `vn_close`.
struct CoreVnode<G: ProcGlue>(&'static Vnode<G>);

impl<G: ProcGlue> CoreVnode<G> {
    fn new(vp: &'static Vnode<G>) -> Self {
        vref(vp);
        CoreVnode(vp)
    }
}

impl<G: ProcGlue> Drop for CoreVnode<G> {
    fn drop(&mut self) {
        let _ = vrele(self.0);
    }
}

/// `struct coredump_iostate`: a core file being written.
#[allow(
    clippy::struct_field_names,
    reason = "the fields keep the C struct coredump_iostate's io_* names so the C can be grepped"
)]
pub struct CoredumpIostate<'a, G: ProcGlue> {
    /// `io_proc`: the dumping thread.
    io_proc: &'a Thread<G>,
    /// Its address space.
    io_vm: &'a Vmspace,
    /// `io_vp`.
    io_vp: CoreVnode<G>,
    /// `io_cred`: whom the file is written as.
    io_cred: CredRef,
    /// `io_offset`: where the next piece goes.
    io_offset: Off,
}

impl<G: ProcGlue> CoredumpIostate<'_, G> {
    /// How much of the file is written.
    pub fn offset(&self) -> Off {
        self.io_offset
    }
}

/// What [`coredump_write`] writes (`segflg`, `data`, `len`, `isvnode`).
#[derive(Clone, Copy)]
pub enum CoreData<'b> {
    /// The kernel's bytes.
    Kernel(&'b [u8]),
    /// The process's memory.
    User {
        /// Where.
        addr: usize,
        /// How much.
        len: usize,
        /// Whether a vnode is mapped there: a page of it that cannot be read (past the
        /// file's end, say) is left as a hole.
        isvnode: bool,
    },
}

impl CoreData<'_> {
    fn len(&self) -> usize {
        match *self {
            CoreData::Kernel(b) => b.len(),
            CoreData::User { len, .. } => len,
        }
    }

    /// The `len` bytes from `off` on, for the write.
    fn chunk(&self, off: usize, len: usize) -> RdwrBuf<'_> {
        match *self {
            CoreData::Kernel(b) => RdwrBuf::KernelRead(&b[off..off + len]),
            CoreData::User { addr, .. } => RdwrBuf::User {
                addr: addr + off,
                len,
            },
        }
    }

    fn is_vnode(&self) -> bool {
        matches!(*self, CoreData::User { isvnode: true, .. })
    }
}

/// `nosuidcoredump` (`kern.nosuidcoredump`): what a set-id process's core dump comes to: 0,
/// in its working directory if it is root's; 1, none; 2, `/var/crash`; 3, `/var/crash` and a
/// directory of the program's.
pub static NOSUIDCOREDUMP: AtomicI32 = AtomicI32::new(1);

/// Where the core of a process goes, or `EPERM` for nowhere. If the process has inconsistent
/// uids (`sugid`), `nosuidcoredump` determines the placement policy; one that is root's is
/// treated as any other when the policy is 0.
fn core_place(sugid: bool, root: bool, nosuidcoredump: i32) -> Result<CorePlace, Errno> {
    if !sugid || (root && nosuidcoredump == 0) {
        return Ok(CorePlace::Cwd);
    }
    match nosuidcoredump {
        3 => Ok(CorePlace::CrashProgram),
        2 => Ok(CorePlace::Crash),
        _ => Err(Errno::EPERM),
    }
}

/// The name of the core file in `name`: its length, or `EACCES` when it does not fit.
fn core_name(name: &mut [u8], place: CorePlace, comm: &[u8], pid: Pid) -> Result<usize, Errno> {
    let comm = Str(comm);
    let len = match place {
        CorePlace::Cwd => snprintf(name, format_args!("{comm}.core")),
        CorePlace::Crash => snprintf(name, format_args!("{CRASHDIR}/{comm}.core")),
        CorePlace::CrashProgram => snprintf(name, format_args!("{CRASHDIR}/{comm}/{pid}.core")),
    };
    if len >= name.len() {
        return Err(Errno::EACCES);
    }
    Ok(len)
}

/// Whom the core file is looked up, made and written as. The normal case uses the real UID.
/// If the sugid case is going to write into the controlled directory, we do so as root, from
/// the system's root directory: the process's own is given up.
fn core_cred<G: ProcGlue>(p: &Thread<G>, place: CorePlace) -> CredRef {
    let mut cred = p.ucred().clone();
    if !place.in_crash() {
        cred.cr_uid.set(cred.cr_ruid.get());
        cred.cr_gid.set(cred.cr_rgid.get());
        return CredRef::new(cred);
    }

    let fdp = p.fd();
    if let Some(rdir) = fdp.rdir() {
        fdp.set_rdir(None);
        let _ = vrele(rdir);
    }
    cred.cr_uid.set(0);
    cred.cr_gid.set(0);
    CredRef::new(cred)
}

/// Whether `vp`, open and locked, may be the core file: a regular file, with one name, that
/// `cred` owns and nobody else may read or write (`EACCES`); the answer is its size. Nothing
/// of the file is changed before this.
fn core_file_check<G: ProcGlue>(
    vp: &'static Vnode<G>,
    cred: &CredRef,
    p: &Thread<G>,
) -> Result<u64, Errno> {
    const OTHERS: i32 = ((VREAD | VWRITE) >> 3) | ((VREAD | VWRITE) >> 6);
    let mut vattr = Vattr::new();
    vop_getattr(vp, &mut vattr, Cred::real(cred), p)?;
    if vp.vtype() != VREG
        || vattr.va_nlink != 1
        || vattr.va_mode & OTHERS as u32 != 0
        || vattr.va_uid != cred.cr_uid.get()
    {
        return Err(Errno::EACCES);
    }
    Ok(vattr.va_size)
}

/// `VOP_SETATTR` of the size alone: cuts `vp`, open and locked, which holds `size` bytes, to
/// nothing. An error where there was nothing to cut is none: no old bytes are left, and a
/// fuse(4) file system without truncate(2) answers `ENOSYS`.
fn core_file_cut<G: ProcGlue>(
    vp: &'static Vnode<G>,
    size: u64,
    cred: &CredRef,
    p: &Thread<G>,
) -> Result<(), Errno> {
    let mut vattr = Vattr::new();
    vattr_null(&mut vattr);
    vattr.va_size = 0;
    match vop_setattr(vp, &mut vattr, Cred::real(cred), p) {
        Err(error) if size != 0 => Err(error),
        _ => Ok(()),
    }
}

/// `coredump`: dump core, into a file named "progname.core", unless the process was
/// setuid/setgid. The caller holds the kernel lock, and the process's other threads are
/// stopped (`single_thread_set`).
pub fn coredump<G: ProcGlue>(p: &Thread<G>) -> Result<(), Errno> {
    let pr = p.process();
    let nosuidcoredump = NOSUIDCOREDUMP.load(Ordering::Relaxed);

    pr.ps_flags.fetch_or(PS_COREDUMP, Ordering::Relaxed);

    // A thread that runs user code has an address space.
    G::with_user_vmspace(p, |vm| {
        coredump_of(p, vm.ok_or(Errno::EINVAL)?, nosuidcoredump)
    })
}

/// [`coredump`] of `vm`, `p`'s address space, with `kern.nosuidcoredump` as it was.
fn coredump_of<G: ProcGlue>(p: &Thread<G>, vm: &Vmspace, nosuidcoredump: i32) -> Result<(), Errno> {
    let pr = p.process();

    // A limit of 0 is no core, whatever its size would be: the map is not walked for it.
    let limit = p.lim_cur(RLIMIT_CORE);
    if limit == 0 {
        return Err(Errno::EFBIG);
    }

    let mut name = pathbuf_get::<G>().ok_or(Errno::ENOMEM)?;
    let sugid = pr.ps_flags.load(Ordering::Relaxed) & (PS_SUGID | PS_SUGIDEXEC) != 0;
    let place = core_place(sugid, suser(p).is_ok(), nosuidcoredump)?;
    let len = core_name(&mut name[..MAXPATHLEN], place, &pr.comm(), pr.ps_pid)?;
    // What the file will say of the process, before the thread is somebody else.
    let image = CoreImage::new(p, vm)?;
    // Don't dump if will exceed file size limit.
    if image.size() as u64 > limit {
        return Err(Errno::EFBIG);
    }
    let cred = core_cred(p, place);

    let kernelpath = if place.in_crash() { KERNELPATH } else { 0 };
    // The lookup asks the thread who it is, so it is the file's user meanwhile: root's lookup
    // would make a file, or open one, where the real user may not. Root under the system's
    // directory it stays.
    let own = p.set_cred(cred.clone());
    let mut nd = ndinit(0, BYPASSUNVEIL | kernelpath, NiDirp::Sys(&name[..len]), p);
    let opened = vn_open(
        &mut nd,
        O_CREAT | FWRITE | O_NOFOLLOW | O_NONBLOCK,
        S_IRUSR | S_IWUSR,
    );
    if !place.in_crash()
        && let Some(own) = own
    {
        drop(p.set_cred(own));
    }
    opened?;
    let Some(vp) = nd.ni_vp else {
        return Err(Errno::EIO);
    };

    // Don't dump to non-regular files, files with links, or files owned by someone else, nor
    // over an older core whose end would stay.
    let ready = core_file_check(vp, &cred, p).and_then(|size| core_file_cut(vp, size, &cred, p));
    if let Err(error) = ready {
        let _ = vop_unlock(vp);
        let _ = vn_close(vp, FWRITE, Cred::real(&cred), Some(p));
        return Err(error);
    }
    pr.ps_acflag.set(pr.ps_acflag.get() | ACORE);

    let _ = vop_unlock(vp);
    let io_vp = CoreVnode::new(vp);
    vn_close(vp, FWRITE, Cred::real(&cred), Some(p))?;
    let mut io = CoredumpIostate {
        io_proc: p,
        io_vm: vm,
        io_vp,
        io_cred: cred,
        io_offset: 0,
    };
    coredump_elf(p, &image, &mut io)
}

/// `EINTR` once a `SIGKILL` is pending for the thread or its process: the only signal that
/// ends a dump. (`fs::vnops`'s too, for the one that cannot get at the process's memory.)
pub(crate) fn core_killed<G: ProcGlue>(p: &Thread<G>) -> Result<(), Errno> {
    let pending =
        p.p_siglist.load(Ordering::Relaxed) | p.process().ps_siglist.load(Ordering::Relaxed);
    if pending & sigmask(SIGKILL) != 0 {
        return Err(Errno::EINTR);
    }
    Ok(())
}

/// `yield()`.
#[cfg(not(any(test, feature = "doubles")))]
pub(super) fn core_yield<G: ProcGlue>() {
    crate::sched::r#yield::<G>();
}

/// `yield()`: a host test's thread is not the scheduler's, so another thread's work is what
/// the test says it is (`tests::on_yield`).
#[cfg(any(test, feature = "doubles"))]
pub(super) fn core_yield<G: ProcGlue>() {
    #[cfg(test)]
    tests::yielded();
}

/// `coredump_write`: writes `data` at the end of the core file, in pieces of `MAXPHYS`. A
/// `SIGKILL` ends it (`EINTR`) between two. The process's memory is copied as the process
/// reads it, page faults and all.
pub fn coredump_write<G: ProcGlue>(
    io: &mut CoredumpIostate<'_, G>,
    data: CoreData<'_>,
) -> Result<(), Errno> {
    let p = io.io_proc;
    let len = data.len();
    let mut coffset = 0;

    loop {
        core_killed(p)?;

        // Rest of the loop sleeps with lock held, so...
        core_yield::<G>();

        let chunk = (len - coffset).min(MAXPHYS);
        let written = vn_rdwr(
            UioRw::UIO_WRITE,
            io.io_vp.0,
            data.chunk(coffset, chunk),
            io.io_offset + coffset as Off,
            IO_UNIT,
            Cred::real(&io.io_cred),
            None,
            Some(p),
        );
        if let Err(error) = written
            && (error != Errno::EFAULT || !data.is_vnode())
        {
            log_failure(p, error);
            return Err(error);
        }

        coffset += chunk;
        if coffset == len {
            break;
        }
    }

    io.io_offset += len as Off;
    Ok(())
}

/// A failed write's line of the system log.
fn log_failure<G: ProcGlue>(p: &Thread<G>, error: Errno) {
    let pr = p.process();
    let (comm, pid) = (pr.comm(), pr.ps_pid);
    let comm = Str(&comm);
    if error == Errno::ENOSPC {
        G::log(
            LOG_ERR,
            format_args!("coredump of {comm}({pid}) failed, filesystem full\n"),
        );
    } else {
        let error = error.as_i32();
        G::log(
            LOG_ERR,
            format_args!("coredump of {comm}({pid}), write failed: errno {error}\n"),
        );
    }
}

/// `coredump_unmap`: gives back `[start, end)` of the process's memory, which the file has.
pub fn coredump_unmap<G: ProcGlue>(io: &CoredumpIostate<'_, G>, start: usize, end: usize) {
    uvm_unmap(&io.io_vm.vm_map, start, end);
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    // Host tests for `coredump(9)`: who may have a core and where, what file it may be, the
    // limit, and the writing in pieces. The bytes are coredump_elf's tests'.

    use std::boxed::Box;
    use std::cell::RefCell;
    use std::vec::Vec;
    use std::{assert, assert_eq, vec};

    use hal::cpu::thread::set_thread_regs;
    use hal::user::zeroed;
    use sysdefs::base::types::Uid;
    use sysdefs::proc::wait::WCOREFLAG;
    use sysdefs::sig::signal::{SIGSEGV, SIGTERM};

    use super::*;
    use crate::fs::testfs::{self, Kind, ROOT, TestGlue, tree_add, tree_find};
    use crate::fs::vops::vop_unlock;
    use crate::proc::cred::Ucred;
    use crate::proc::exec::testexec::Fx;
    use crate::sig::sigexit_dump;
    use crate::testutil::USER_BASE;
    use sysdefs::proc::acct::AXSIG;
    use sysdefs::proc::proc_::P_WEXIT;

    std::thread_local! {
        /// What this thread's `core_yield` runs: the other threads' work meanwhile.
        static ON_YIELD: RefCell<Option<Box<dyn FnMut()>>> = const { RefCell::new(None) };
    }

    /// The dump gives the CPU up.
    pub(crate) fn yielded() {
        let f = ON_YIELD.with(|y| y.borrow_mut().take());
        if let Some(mut f) = f {
            f();
            ON_YIELD.with(|y| *y.borrow_mut() = Some(f));
        }
    }

    /// Runs `f` at every yield of this thread's dumps.
    pub(crate) fn on_yield(f: impl FnMut() + 'static) {
        ON_YIELD.with(|y| *y.borrow_mut() = Some(Box::new(f)));
    }

    /// Where the tests' memory is: 128 KiB of the copy double's, `mfs`'s image range, which
    /// the memory lock that [`Core`] holds keeps to one test at a time.
    pub(crate) const USER: usize = USER_BASE + 0x1_0000;

    /// A process `prog` (pid 1) of user 1000 with an address space, in `/`, on a file system
    /// that keeps its files.
    pub(crate) struct Core {
        pub(crate) fx: Fx,
    }

    impl Drop for Core {
        fn drop(&mut self) {
            ON_YIELD.with(|y| *y.borrow_mut() = None);
            NOSUIDCOREDUMP.store(1, Ordering::Relaxed);
            testfs::set_user_vmspace(None);
        }
    }

    impl Core {
        pub(crate) fn new() -> Self {
            let fx = Fx::with_vm();
            testfs::keep_files();
            fx.p.process().set_comm(b"prog");
            set_thread_regs(fx.p, zeroed(), zeroed());
            let core = Core { fx };
            core.ids(1000, 1000);
            core
        }

        pub(crate) fn p(&self) -> &'static Thread<TestGlue> {
            self.fx.p
        }

        /// The thread's real and effective ids, the groups 100 more.
        pub(crate) fn ids(&self, ruid: Uid, euid: Uid) {
            let mut c = Ucred::new();
            c.cr_ruid.set(ruid);
            c.cr_uid.set(euid);
            c.cr_svuid.set(euid + 1);
            c.cr_rgid.set(ruid + 100);
            c.cr_gid.set(euid + 100);
            c.cr_svgid.set(euid + 101);
            drop(self.p().set_cred(CredRef::new(c)));
        }

        fn flag(&self, flags: u32) {
            self.p()
                .process()
                .ps_flags
                .fetch_or(flags, Ordering::Relaxed);
        }

        /// The process may have a core again, as before the last one.
        fn again(&self) {
            let pr = self.p().process();
            pr.ps_flags
                .fetch_and(!(PS_COREDUMP | PS_SUGID | PS_SUGIDEXEC), Ordering::Relaxed);
            pr.ps_acflag.set(0);
            self.ids(1000, 1000);
            let _ = testfs::take_ops();
        }

        /// The core file `prog.core` in `dir`.
        pub(crate) fn file(&self, dir: usize) -> Option<usize> {
            tree_find(dir, b"prog.core")
        }

        /// The dump, which leaves no vnode locked or open for writing, and every count of the
        /// fixed tree's as it was.
        pub(crate) fn dump(&self) -> Result<(), Errno> {
            let before = testfs::usecounts();
            let r = coredump(self.p());
            assert!(!testfs::any_locked(), "nothing stays locked");
            assert_eq!(testfs::usecounts(), before, "nothing stays referenced");
            if let Some(vp) = self.file(ROOT).and_then(testfs::vnode_of) {
                assert_eq!((vp.usecount(), vp.writecount()), (0, 0));
            }
            r
        }

        /// `f` over the state of a core file at `/f`, whose file system keeps it.
        fn with_io<R>(&self, f: impl FnOnce(&mut CoredumpIostate<'_, TestGlue>) -> R) -> R {
            let mp = crate::fs::init::rootvnode::<TestGlue>()
                .and_then(Vnode::mount)
                .expect("the root's mount");
            let vp = testfs::vget_node(mp, testfs::F).expect("/f");
            let _ = vop_unlock(vp);
            testfs::set_contents(testfs::F, &[]);
            let mut io = CoredumpIostate {
                io_proc: self.p(),
                io_vm: self.fx.vm(),
                io_vp: CoreVnode::new(vp),
                io_cred: CredRef::new(self.p().ucred().clone()),
                io_offset: 0,
            };
            let r = f(&mut io);
            drop(io);
            let _ = vrele(vp);
            r
        }
    }

    /// The policy, all of it: a process with one set of ids has its core where it stands; one
    /// without is refused unless it is root's and the policy is 0, or the policy names the
    /// system's directory.
    #[test]
    fn the_place_of_a_core_is_the_policy_s() {
        use CorePlace::{Crash, CrashProgram, Cwd};
        for root in [false, true] {
            for nosuid in 0..4 {
                assert_eq!(
                    core_place(false, root, nosuid),
                    Ok(Cwd),
                    "not a set-id process"
                );
            }
        }
        let of = |root| [0, 1, 2, 3].map(|n| core_place(true, root, n));
        let eperm = Err(Errno::EPERM);
        assert_eq!(of(false), [eperm, eperm, Ok(Crash), Ok(CrashProgram)]);
        assert_eq!(of(true), [Ok(Cwd), eperm, Ok(Crash), Ok(CrashProgram)]);
    }

    #[test]
    fn the_name_is_the_program_s_and_must_fit() {
        let name = |place| {
            let mut b = [0; 64];
            let n = core_name(&mut b, place, b"prog", 77).expect("it fits");
            b[..n].to_vec()
        };
        assert_eq!(name(CorePlace::Cwd), b"prog.core");
        assert_eq!(name(CorePlace::Crash), b"/var/crash/prog.core");
        assert_eq!(name(CorePlace::CrashProgram), b"/var/crash/prog/77.core");
        // nine bytes and a NUL
        let fits = |n: usize| core_name(&mut vec![0; n], CorePlace::Cwd, b"prog", 1);
        assert_eq!((fits(10), fits(9)), (Ok(9), Err(Errno::EACCES)));
    }

    /// The core of an ordinary process: `prog.core` in its directory, its owner's alone, cut to
    /// what is written; the accounting says so.
    #[test]
    fn a_core_is_written_where_the_process_stands() {
        let core = Core::new();
        assert_eq!(core.dump(), Ok(()));
        let idx = core.file(ROOT).expect("the file");
        assert_eq!(testfs::node_attr(idx), (0o600, 1000, 1));
        let bytes = testfs::contents(idx).expect("written");
        assert_eq!(bytes[..4], *b"\x7fELF");
        let pr = core.p().process();
        assert_eq!(pr.ps_acflag.get() & ACORE, ACORE);
        assert_ne!(pr.ps_flags.load(Ordering::Relaxed) & PS_COREDUMP, 0);

        // over an older one, which was longer
        core.again();
        testfs::set_contents(idx, &vec![0xee; bytes.len() + 5000]);
        assert_eq!(core.dump(), Ok(()));
        assert_eq!(testfs::contents(idx), Some(bytes));
        assert_eq!(testfs::take_log(), []);
    }

    /// Row 808: an older core that cannot be cut is left as it was and there is no new one; a
    /// new file has nothing to cut.
    #[test]
    fn an_older_core_that_cannot_be_cut_is_left_alone() {
        let core = Core::new();
        testfs::set_setattr_error(Errno::ENOSYS);
        assert_eq!(core.dump(), Ok(()));
        let idx = core.file(ROOT).expect("the file");
        let bytes = testfs::contents(idx).expect("written");

        core.again();
        let older = vec![0xee; bytes.len() + 5000];
        testfs::set_contents(idx, &older);
        testfs::set_setattr_error(Errno::EIO);
        assert_eq!(core.dump(), Err(Errno::EIO));
        assert_eq!(testfs::contents(idx), Some(older));
        assert_eq!(core.p().process().ps_acflag.get() & ACORE, 0);

        core.again();
        assert_eq!(core.dump(), Ok(()));
        assert_eq!(testfs::contents(idx), Some(bytes));
    }

    /// `sigexit` says that a core was left only when one was, and a signal that leaves none
    /// tries nothing.
    #[test]
    fn the_exit_says_whether_there_is_a_core() {
        let core = Core::new();
        let p = core.p();
        let pr = p.process();
        assert_eq!(sigexit_dump(p, SIGTERM), SIGTERM);
        assert_eq!(core.file(ROOT), None);
        assert_eq!(p.p_sisig.get(), 0);
        assert_eq!(sigexit_dump(p, SIGSEGV), SIGSEGV | WCOREFLAG);
        assert!(core.file(ROOT).is_some());
        assert_eq!(p.p_sisig.get(), SIGSEGV);
        assert_ne!(p.p_flag.load(Ordering::Relaxed) & P_WEXIT, 0);
        assert_eq!(pr.ps_acflag.get(), AXSIG | ACORE);

        core.again();
        core.flag(PS_SUGID);
        assert_eq!(sigexit_dump(p, SIGSEGV), SIGSEGV);
        assert_eq!(pr.ps_acflag.get(), AXSIG);
    }

    /// `RLIMIT_CORE` is the largest size of the file (row 805), whatever the data and the
    /// stack are; over it there is no file, not even an empty one, and an older one stays.
    #[test]
    fn a_core_over_the_limit_makes_no_file() {
        let core = Core::new();
        let vm = core.fx.vm();
        vm.vm_dsize.store(1 << 20, Ordering::Relaxed);
        vm.vm_ssize.store(1 << 10, Ordering::Relaxed);
        let size = CoreImage::new(core.p(), vm).expect("room").size();
        for limit in [0, 1, size - 1] {
            core.fx.limit(RLIMIT_CORE, limit as u64);
            assert_eq!(core.dump(), Err(Errno::EFBIG));
            assert_eq!(core.file(ROOT), None);
        }
        assert_eq!(core.p().process().ps_acflag.get() & ACORE, 0);
        core.fx.limit(RLIMIT_CORE, size as u64);
        assert_eq!(core.dump(), Ok(()));
        let idx = core.file(ROOT).expect("the file");
        assert_eq!(testfs::contents(idx).map(|b| b.len()), Some(size));

        core.again();
        testfs::set_contents(idx, b"older");
        core.fx.limit(RLIMIT_CORE, size as u64 - 1);
        assert_eq!(core.dump(), Err(Errno::EFBIG));
        assert_eq!(testfs::contents(idx), Some(b"older".to_vec()));
    }

    /// What stands at the core's name and is not the process's own private file is left as it
    /// is: refused before anything of it is changed.
    #[test]
    fn what_is_not_a_private_file_is_left_alone() {
        let core = Core::new();
        let f = testfs::F;
        testfs::set_contents(f, b"mine");
        testfs::set_node_attr(f, 0o600, 1000, 1);
        type Case = (Kind, u32, Uid, u32, Result<(), Errno>);
        let bad = Err(Errno::EACCES);
        let cases: [Case; 14] = [
            (Kind::Lnk(b"/f"), 0o755, 1000, 1, Err(Errno::ELOOP)),
            (Kind::Dir, 0o700, 1000, 1, Err(Errno::EISDIR)),
            (Kind::Chr, 0o600, 1000, 1, bad),
            (Kind::Reg, 0o600, 1000, 2, bad),
            (Kind::Reg, 0o600, 1001, 1, bad),
            (Kind::Reg, 0o600, 0, 1, bad),
            (Kind::Reg, 0o640, 1000, 1, bad),
            (Kind::Reg, 0o620, 1000, 1, bad),
            (Kind::Reg, 0o604, 1000, 1, bad),
            (Kind::Reg, 0o602, 1000, 1, bad),
            (Kind::Reg, 0o644, 1000, 1, bad),
            (Kind::Reg, 0o600, 1000, 1, Ok(())),
            (Kind::Reg, 0o400, 1000, 1, Ok(())),
            (Kind::Reg, 0o711, 1000, 1, Ok(())),
        ];
        for (i, (kind, mode, uid, nlink, want)) in cases.into_iter().enumerate() {
            core.again();
            // a name of its own, since a removed one is still in the name cache
            let comm = std::format!("p{i}");
            core.p().process().set_comm(comm.as_bytes());
            let idx = tree_add(std::format!("{comm}.core").as_bytes(), ROOT, kind, None);
            testfs::set_node_attr(idx, mode, uid, nlink);
            testfs::set_contents(idx, b"theirs");
            assert_eq!(core.dump(), want, "case {i}");
            let cut = testfs::take_ops().iter().any(|o| o.op == "setattr");
            assert_eq!(cut, want.is_ok(), "case {i}: truncated only when it may be");
            assert_eq!(
                testfs::contents(idx) == Some(b"theirs".to_vec()),
                want.is_err()
            );
            assert_eq!(testfs::contents(f), Some(b"mine".to_vec()), "case {i}");
            let ac = core.p().process().ps_acflag.get() & ACORE != 0;
            assert_eq!(ac, want.is_ok(), "case {i}");
        }
    }

    /// A process with inconsistent ids has no core at 1, whichever of the two flags says so
    /// (row 803: the second is what an exec leaves of the first).
    #[test]
    fn a_set_id_process_has_no_core() {
        for flag in [PS_SUGID, PS_SUGIDEXEC] {
            let core = Core::new();
            core.flag(flag);
            assert_eq!(core.dump(), Err(Errno::EPERM));
            assert_eq!(core.file(ROOT), None);
            // root's own, only at 0
            core.ids(1000, 0);
            assert_eq!(core.dump(), Err(Errno::EPERM));
            assert_eq!(core.file(ROOT), None);
        }
    }

    /// At 2 and 3 its core is the system's: under the real root's `/var/crash`, not the
    /// process's, and root's alone. At 3 the program's directory must be there.
    #[test]
    fn a_set_id_core_goes_to_the_system_s_directory() {
        let core = Core::new();
        let p = core.p();
        let var = tree_add(b"var", ROOT, Kind::Dir, None);
        let crash = tree_add(b"crash", var, Kind::Dir, None);
        // chrooted to /a, which has a /var/crash of its own
        let fake = tree_add(b"var", testfs::A, Kind::Dir, None);
        let fake = tree_add(b"crash", fake, Kind::Dir, None);
        let mp = crate::fs::init::rootvnode::<TestGlue>()
            .and_then(Vnode::mount)
            .expect("the root's mount");
        let a = testfs::vget_node(mp, testfs::A).expect("/a");
        let _ = vop_unlock(a);
        p.fd().set_rdir(Some(a));
        let uses = a.usecount();

        core.flag(PS_SUGID);
        NOSUIDCOREDUMP.store(2, Ordering::Relaxed);
        assert_eq!(coredump(p), Ok(()));
        let idx = core.file(crash).expect("/var/crash/prog.core");
        assert_eq!(core.file(fake), None);
        assert_eq!(testfs::node_attr(idx), (0o600, 0, 1));
        assert!(p.fd().rdir().is_none(), "its root directory is given up");
        assert_eq!(a.usecount(), uses - 1);
        let c = p.ucred();
        assert_eq!(
            (c.cr_uid.get(), c.cr_gid.get()),
            (0, 0),
            "the thread is root"
        );
        assert_eq!((c.cr_ruid.get(), c.cr_rgid.get()), (1000, 1100));

        core.again();
        core.flag(PS_SUGID);
        NOSUIDCOREDUMP.store(3, Ordering::Relaxed);
        assert_eq!(core.dump(), Err(Errno::ENOENT));
        core.again();
        core.flag(PS_SUGID);
        core.p().process().set_comm(b"other");
        let dir = tree_add(b"other", crash, Kind::Dir, None);
        assert_eq!(core.dump(), Ok(()));
        assert!(tree_find(dir, b"1.core").is_some());
    }

    /// Row 807: the core of a process that is root by its effective id alone is its real
    /// user's, who makes the file, at 0 and at 0 only; at 1 it has none and at 2 and 3 it is
    /// root's, in the system's directory. The thread has its own ids back after.
    #[test]
    fn a_core_of_root_by_its_effective_id_is_its_real_user_s() {
        for flag in [PS_SUGID, PS_SUGIDEXEC] {
            let core = Core::new();
            let p = core.p();
            let var = tree_add(b"var", ROOT, Kind::Dir, None);
            let crash = tree_add(b"crash", var, Kind::Dir, None);
            let dir = tree_add(b"prog", crash, Kind::Dir, None);
            let at = |policy| {
                core.again();
                core.ids(1000, 0);
                core.flag(flag);
                NOSUIDCOREDUMP.store(policy, Ordering::Relaxed);
                core.dump()
            };
            assert_eq!(at(1), Err(Errno::EPERM));
            assert_eq!(core.file(crash), None);
            assert_eq!(at(2), Ok(()));
            let idx = core.file(crash).expect("/var/crash/prog.core");
            assert_eq!(testfs::node_attr(idx), (0o600, 0, 1));
            assert_eq!(at(3), Ok(()));
            let idx = tree_find(dir, b"1.core").expect("/var/crash/prog/1.core");
            assert_eq!(testfs::node_attr(idx), (0o600, 0, 1));
            assert_eq!(core.file(ROOT), None, "nothing where it stands");

            assert_eq!(at(0), Ok(()));
            let idx = core.file(ROOT).expect("prog.core");
            assert_eq!(testfs::node_attr(idx), (0o600, 1000, 1));
            assert!(testfs::contents(idx).is_some_and(|b| b.starts_with(b"\x7fELF")));
            let ops = testfs::take_ops();
            assert!(ops.iter().any(|o| o.op == "open"));
            assert!(ops.iter().all(|o| o.uid == 1000), "nothing of it as root");
            let c = p.ucred();
            assert_eq!((c.cr_uid.get(), c.cr_gid.get()), (0, 100), "its own again");
        }
    }

    /// Such a process gains no file that its real user could not write or make, and what is
    /// refused to any other is refused to it.
    #[test]
    fn a_core_goes_nowhere_its_real_user_may_not_write() {
        let core = Core::new();
        let p = core.p();
        NOSUIDCOREDUMP.store(0, Ordering::Relaxed);
        let dump = |comm: &[u8]| {
            core.again();
            core.ids(1000, 0);
            core.flag(PS_SUGID);
            p.process().set_comm(comm);
            let r = core.dump();
            let c = p.ucred();
            assert_eq!((c.cr_uid.get(), c.cr_gid.get()), (0, 100), "its own again");
            r
        };
        // a directory he may not write
        testfs::set_create_error(Errno::EACCES);
        assert_eq!(dump(b"none"), Err(Errno::EACCES));
        assert_eq!(tree_find(ROOT, b"none.core"), None);
        // root's file, another's, a second name, a link
        let bad = Err(Errno::EACCES);
        let cases = [
            (Kind::Reg, 0, 1, bad),
            (Kind::Reg, 1001, 1, bad),
            (Kind::Reg, 1000, 2, bad),
            (Kind::Lnk(b"/f"), 1000, 1, Err(Errno::ELOOP)),
        ];
        for (i, (kind, uid, nlink, want)) in cases.into_iter().enumerate() {
            let comm = std::format!("q{i}");
            let idx = tree_add(std::format!("{comm}.core").as_bytes(), ROOT, kind, None);
            testfs::set_node_attr(idx, 0o600, uid, nlink);
            testfs::set_contents(idx, b"theirs");
            assert_eq!(dump(comm.as_bytes()), want, "case {i}");
            assert_eq!(testfs::contents(idx), Some(b"theirs".to_vec()));
        }
        // his own, which he may not write now: it is he who is asked for
        let idx = tree_add(b"mine.core", ROOT, Kind::Reg, None);
        testfs::set_node_attr(idx, 0o400, 1000, 1);
        testfs::set_contents(idx, b"mine");
        testfs::set_deny_mode(VWRITE);
        assert_eq!(dump(b"mine"), Err(Errno::EACCES));
        assert_eq!(testfs::last_access_uid(), Some(1000));
        testfs::set_deny_mode(0);
        assert_eq!(testfs::contents(idx), Some(b"mine".to_vec()));
    }

    /// A process that hid its working directory from itself still leaves its core there.
    #[test]
    fn unveil_does_not_hide_the_directory_from_the_core() {
        let core = Core::new();
        testfs::unveil(core.p(), b"/a", b"rwc");
        let mut nd = ndinit(0, 0, NiDirp::Sys(b"prog.core"), core.p());
        let open = vn_open(&mut nd, O_CREAT | FWRITE, S_IRUSR | S_IWUSR);
        assert_eq!(open, Err(Errno::ENOENT), "to the process, nothing is there");
        assert_eq!(core.dump(), Ok(()));
        assert!(core.file(ROOT).is_some());
    }

    /// Pieces of `MAXPHYS`, each after a yield, one after the other in the file.
    #[test]
    fn a_long_piece_is_written_by_maxphys() {
        let core = Core::new();
        let data: Vec<u8> = (0..2 * MAXPHYS + 10).map(|i| (i % 251) as u8).collect();
        core.with_io(|io| {
            let sizes: &'static RefCell<Vec<Option<(usize, i32)>>> =
                Box::leak(Box::new(RefCell::new(Vec::new())));
            on_yield(|| sizes.borrow_mut().push(testfs::last_write()));
            coredump_write(io, CoreData::Kernel(b"head")).expect("written");
            coredump_write(io, CoreData::Kernel(&data)).expect("written");
            assert_eq!(io.offset() as usize, 4 + data.len());
            let one = |n| Some((n, IO_UNIT));
            assert_eq!(*sizes.borrow(), [None, one(4), one(MAXPHYS), one(MAXPHYS)]);
            assert_eq!(testfs::last_write(), one(10));
        });
        let file = testfs::contents(testfs::F).expect("kept");
        assert!(file[..4] == *b"head" && file[4..] == data[..]);
    }

    /// `SIGKILL`, for the thread or the process, ends the dump between two pieces; no other
    /// signal does.
    #[test]
    fn a_kill_ends_the_dump() {
        for process in [false, true] {
            let core = Core::new();
            let p = core.p();
            p.p_siglist.fetch_or(sigmask(SIGTERM), Ordering::Relaxed);
            let mut yields = 0;
            on_yield(move || {
                yields += 1;
                if yields == 2 {
                    let list = if process {
                        &p.process().ps_siglist
                    } else {
                        &p.p_siglist
                    };
                    list.fetch_or(sigmask(SIGKILL), Ordering::Relaxed);
                }
            });
            assert_eq!(core.dump(), Err(Errno::EINTR));
            let idx = core.file(ROOT).expect("what was written stays");
            assert_eq!(testfs::contents(idx).map(|b| b.len()), Some(64 + 56));
            assert_eq!(testfs::take_log(), [], "nothing is logged");
            p.p_siglist.store(0, Ordering::Relaxed);
            p.process().ps_siglist.store(0, Ordering::Relaxed);
        }
    }

    /// A failed write ends the dump and says so once, a full file system in its own words.
    #[test]
    fn a_failed_write_is_logged() {
        let line = |s: &str| [(LOG_ERR, std::string::String::from(s))];
        let cases = [
            (Some(Errno::ENOSPC), Errno::ENOSPC),
            (Some(Errno::EIO), Errno::EIO),
            (None, Errno::EIO), // a short write
        ];
        for (fails, want) in cases {
            let core = Core::new();
            testfs::set_file_end(100, fails);
            assert_eq!(core.dump(), Err(want));
            let text = if want == Errno::ENOSPC {
                "coredump of prog(1) failed, filesystem full\n"
            } else {
                "coredump of prog(1), write failed: errno 5\n"
            };
            assert_eq!(testfs::take_log(), line(text));
        }
    }

    /// A page that cannot be read is left as a hole when a vnode is mapped there (a mapping
    /// past the file's end), and ends the dump otherwise.
    #[test]
    fn a_fault_is_skipped_on_a_vnode_s_mapping_alone() {
        const NOWHERE: usize = USER_BASE + (64 << 20);
        let core = Core::new();
        core.with_io(|io| {
            let user = |isvnode| CoreData::User {
                addr: NOWHERE,
                len: 100,
                isvnode,
            };
            coredump_write(io, user(true)).expect("skipped");
            assert_eq!((io.offset(), testfs::take_log()), (100, vec![]));
            coredump_write(io, CoreData::Kernel(b"next")).expect("written");
            assert_eq!(coredump_write(io, user(false)), Err(Errno::EFAULT));
            assert_eq!(io.offset(), 104, "a failed piece does not count");
            assert_eq!(testfs::take_log().len(), 1);
        });
        let file = testfs::contents(testfs::F).expect("kept");
        assert!(file[..100].iter().all(|&b| b == 0) && file[100..] == *b"next");
    }
}
/* </TESTS> */

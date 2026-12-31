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
 * Copyright (C) 1993, 1994 Christopher G. Demetriou
 * Copyright (C) 1992 Wolfgang Solfrank.
 * Copyright (C) 1992 TooLs GmbH.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgement:
 *	This product includes software developed by TooLs GmbH.
 * 4. The name of TooLs GmbH may not be used to endorse or promote products
 *    derived from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY TOOLS GMBH ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL TOOLS GMBH BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
 * PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS;
 * OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
 * WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR
 * OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF
 * ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

/*-
 * Copyright (c) 1994 Christopher G. Demetriou
 * Copyright (c) 1993 Theo de Raadt
 * Copyright (c) 1992, 1993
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
 *	@(#)exec.h	8.3 (Berkeley) 1/21/94
 */
/* </LICENSES> */

/* <CODE> */
//! `kern_exec.c`: `execve(2)`, and `<sys/exec.h>`'s package and switch.
//!
//! Upstream: sys/kern/kern_exec.c @ 3ce1f3f79392
//! Upstream: sys/sys/exec.h @ 3ce1f3f79392
//! LZ: sys/kern/kern_exec.rs@e8249449d905
//! LZ: sys/sys/exec.rs@e8249449d905
//!
//! [`sys_execve`] has two halves with a point of no return between them. `prepare` finds
//! and checks the file ([`check_exec`], which asks the exec formats, `exec_conf.c`'s
//! `execsw[]`: scripts, then ELF, for the vmcmds that build the new image) and copies the
//! arguments in; any error there
//! is the caller's, its old image untouched. `commit` replaces the address space, the
//! descriptors, the signals and the credentials; an error there kills the process.
//!
//! The vmcmds and the stack's setup are [`crate::proc::exec_subr`]'s, the two formats
//! [`crate::proc::exec_script`]'s and [`crate::proc::exec_elf`]'s.
//!
//! ## Deviations
//! - `prof_exec` and `stopprofclock` (`subr_prof.c`) are not ported: the first is reported
//!   (LZ's gap, kept), the second has nothing to stop.
//! - `KTRACE` is not ported: no `KTR_EXECARGS`, `KTR_EXECENV` records and no
//!   `ktrcleartrace`.
//! - `sigobject`'s permanent read-only mapping in `kernel_map` is not made: only `coredump_elf`
//!   reads it (`sigcode_va`, `sigcode_sz`), and it writes the same bytes from the kernel's own
//!   code ([`sigcode_image`]).
//! - `ep_taddr` is 0 for a program without an executable segment; the C reads it from the
//!   stack uninitialised (OPENBSD_BUGS 643).
//! - A set-id exec builds the new credentials as a value and places a copy where the C edits
//!   a fresh `crcopy` in place; the ids that result are the C's.
//! - An exec works with the credentials its process has once its other threads have stopped
//!   ([`ExecTurn::take`]). The C's are those its thread cached when the system call started,
//!   before it waited for the kernel lock: a sibling's `setuid(2)` meanwhile is undone, and
//!   the new program has the privilege back (OPENBSD_BUGS 1027). A `seteuid(0)` back
//!   to the saved uid that returns meanwhile counts too, as if the exec had come after it.
//! - The promises that hold an exec are taken again at that same point. The C asks those of
//!   when the system call started: after a sibling's `pledge(2)` without "exec" the exec goes
//!   on, and the new program has no promises at all (OPENBSD_BUGS 1044). Refused
//!   there, the exec ends as the C's does when the call starts: its other threads stay stopped.
//! - Closed (LZ's): a set-id program started with descriptor 0, 1 or 2 closed gets `/dev/null`
//!   there; LZ had no `getnulldev` and killed it.
//!
//! ## Redesign
//! - The point of no return is a type: what `commit` calls may fail with an errno, but it
//!   returns [`Dead`], which has none, so nothing after it can answer the old image, and
//!   `sys_execve` has only `exit1` left to call.
//! - The flag pair every path had to clear (`PS_INEXEC` and the single-threaded state) is a
//!   guard, [`ExecTurn`].
//! - `struct exec_package` owns what it names: the open file ([`OpenVnode`], closed by its
//!   drop), the header, the vmcmds, the interpreter's name, the pin table, the script's
//!   descriptor. `bad:`, `freehdr:`, `exec_free_package` and `exec_abort`'s frees are those drops.
//!   `EXEC_HASFD`, `EXEC_HASARGL` and `EXEC_SKIPARG` are an `Option` being there.
//!   It is on `execve`'s stack as in the C, once: [`ExecPackage::new`] writes it there, and
//!   its header buffer ([`exec_header`]), which may fail, is made before it.
//! - `struct execsw` is the trait [`ExecFormat`], and the switch two static calls: the formats
//!   are the kernel's own and closed (`exec_conf.c`), so there is no table of pointers.
//! - The argument buffer is a [`KmBuf`] of [`exec_memory`] (`kv_exec`, `kp_pageable`): its
//!   strings are copied through slices (LZ: a slice from a raw pointer, 1 `unsafe`), and the
//!   shared trampoline page is written through the object window the kernel's `tmpfs` uses
//!   (LZ: 2 `unsafe`).
//! - N9.0.11: `EXEC_*` are `sysdefs::proc::exec`'s, bound to the header.

use core::ptr;
use core::sync::atomic::{AtomicI32, Ordering};

use hal::arch::current::vmparam::{
    MAXSSIZ, MAXTSIZ, STACKGAP_RANDOM, VM_MAXUSER_ADDRESS, VM_MIN_ADDRESS,
};
use hal::cpu::trap::{ExecSeed, set_exec_regs};
use hal::mem::kmbuf::{KmBuf, PageMemory};
use hal::mem::malloc::{M_WAITOK, MArray};
use hal::sync::klock;
use hal::sync::once::OnceStatic;
use hal::user::UserPtr;
use hal::vm::param::{atop, round_page, trunc_page};
use sysdefs::base::errno::Errno;
use sysdefs::base::param::{ALIGNBYTES, MAXPATHLEN, NCARGS, PAGE_MASK};
use sysdefs::base::syslimits::{ARG_MAX, PATH_MAX};
use sysdefs::base::types::Vsize;
use sysdefs::file::fcntl::{FREAD, FWRITE};
use sysdefs::file::stat::{S_IXGRP, S_IXOTH, S_IXUSR};
use sysdefs::file::uio::UioRw;
use sysdefs::fs::mount::{MNT_NOEXEC, MNT_NOSUID};
use sysdefs::fs::namei::UNVEIL_EXEC;
use sysdefs::proc::acct::AFORK;
use sysdefs::proc::exec::{
    EXEC_DESTR, EXEC_INDIR, EXEC_NOBTCFI, EXEC_PROFILE, EXEC_WXNEEDED, PsStrings,
};
use sysdefs::proc::exec_elf::ELF_AUX_WORDS;
use sysdefs::proc::pledge::PLEDGE_EXEC;
use sysdefs::proc::proc_::{
    PS_EXEC, PS_EXECPLEDGE, PS_INEXEC, PS_ISPWAIT, PS_PLEDGE, PS_PPWAIT, PS_SUGID, PS_SUGIDEXEC,
    PS_TRACED, PS_WAITEVENT, PSI_NOBTCFI, PSI_PROFILE, PSI_WXNEEDED,
};
use sysdefs::proc::resource::RLIMIT_DATA;
use sysdefs::proc::syscall::SYS_execve;
use sysdefs::sig::signal::{SIGABRT, SIGTRAP};
use sysdefs::time::_time::Timespec;
use sysdefs::vm::mman::{
    MADV_RANDOM, MAP_INHERIT_COPY, PROT_EXEC, PROT_NONE, PROT_READ, PROT_WRITE,
};

use crate::assert::kpanic;
use crate::base::prf::unported;
use crate::dev::rnd::{arc4random, arc4random_buf};
use crate::file::descrip::{
    closef, falloc, fd_getfile, fdinsert, fdplock, fdprepforexec, fdpunlock, fdremove,
};
use crate::file::event::knote_processexec;
use crate::file::{DTYPE_VNODE, File, FileGlue};
use crate::fs::getcwd::vfs_getcwd_common;
use crate::fs::lookup::{namei, ndinit};
use crate::fs::mount::Mount;
use crate::fs::namei::{
    BYPASSUNVEIL, EXECPATH, FOLLOW, LOCKLEAF, LOOKUP, NOFOLLOW, Nameidata, NiDirp, PathBuf,
    SAVENAME, pathbuf_get,
};
use crate::fs::spec::devsw;
use crate::fs::subr::{cdevvp, vput, vref, vrele};
use crate::fs::unveil::unveil_destroy;
use crate::fs::vnode::{GETCWD_CHECK_ACCESS, VEXEC, VREG, VSGID, VSUID, Vattr, Vnode};
use crate::fs::vnops::{RdwrBuf, vn_close, vn_rdwr};
use crate::fs::vops::{Cred, vop_access, vop_getattr, vop_open, vop_unlock};
use crate::proc::cred::{CredRef, Ucred};
use crate::proc::exec_elf::{Elf64, exec_elf_fixup};
use crate::proc::exec_script::{FakeArgs, FdName, Script, ScriptFd};
use crate::proc::exec_subr::{VmcmdSet, exec_process_vmcmds};
use crate::proc::pledge::pledge_recheck;
use crate::proc::prot::proc_cansugid;
use crate::proc::{
    EXIT_NORMAL, PinTable, ProcGlue, Process, SINGLE_DEEP, SINGLE_EXIT, SINGLE_UNWIND, Thread,
};
use crate::sched::wakeup_n;
use crate::sig::{execsigs, psignal, single_thread_clear, single_thread_set};
use crate::syscall::refreshcreds;
use crate::time::tc::timekeep_object;
use crate::vm::aobj::{uao_create, uao_reference};
use crate::vm::km::uvm_map_object_window;
use crate::vm::map::{
    Vmspace, uvm_map, uvm_map_immutable, uvm_map_protect, uvm_unmap, uvmspace_exec, uvmspace_free,
};
use crate::vm::object::ObjRef;
use crate::vm::types::{UVM_FLAG_COPYONW, uvm_mapflag};

/// `M_EXEC` (`<sys/malloc.h>`): argument lists and other memory used by exec.
pub use sysdefs::base::malloc::M_EXEC;
/// `M_TEMP` (`<sys/malloc.h>`): misc temporary data buffers.
pub use sysdefs::base::malloc::M_TEMP;

/// `ELF_RANDOMIZE_LIMIT` (`<sys/exec_elf.h>`): the most bytes `PT_OPENBSD_RANDOMIZE` segments
/// may ask for.
pub const ELF_RANDOMIZE_LIMIT: usize = 1024 * 1024;

/// `_STACKALIGNBYTES` (`<machine/_types.h>`): both machines keep the stack pointer 16-byte
/// aligned.
const STACKALIGNBYTES: usize = 15;

/// `exec_maxhdrsz` (`exec_conf.c`): the largest header a format looks at, which `init_exec`
/// computes over `execsw[]`.
const EXEC_MAXHDRSZ: usize = if Script::HDRSZ > Elf64::HDRSZ {
    Script::HDRSZ
} else {
    Elf64::HDRSZ
};

/// The executable, open for reading and unlocked (`ep_vp` between `VOP_OPEN` and
/// `vn_close`): its drop closes it.
pub struct OpenVnode<'a, P: ProcGlue> {
    vp: &'static Vnode<P>,
    p: &'a Thread<P>,
}

impl<'a, P: ProcGlue> OpenVnode<'a, P> {
    /// The vnode.
    pub fn vp(&self) -> &'static Vnode<P> {
        self.vp
    }

    /// The thread that opened it.
    pub fn thread(&self) -> &'a Thread<P> {
        self.p
    }

    /// The vnode becomes the object of the new file `fp` (`f_type`, `f_ops`, `f_data`), whose
    /// last close closes it.
    pub fn into_file(self, fp: &File<P::FileGlue>) {
        vnode_into_file(self.vp, fp);
        core::mem::forget(self);
    }
}

impl<P: ProcGlue> Drop for OpenVnode<'_, P> {
    fn drop(&mut self) {
        let _ = vn_close(self.vp, FREAD, Cred::real(self.p.ucred()), Some(self.p));
    }
}

/// `struct exec_package`: what an exec knows of the program it runs.
pub struct ExecPackage<'a, P: ProcGlue> {
    /// `ep_name`: file's name, as the caller gave it (without its NUL).
    pub ep_name: &'a [u8],
    /// `ep_hdr`: file's exec header, [`EXEC_MAXHDRSZ`] bytes of which the first `ep_hdrvalid`
    /// are the file's.
    ep_hdr: MArray<u8>,
    /// `ep_hdrvalid`: bytes of `ep_hdr` that are valid.
    pub ep_hdrvalid: usize,
    /// `ep_vp`: executable's vnode, open; none before `check_exec` opens it.
    pub ep_vp: Option<OpenVnode<'a, P>>,
    /// `ep_vap`: executable's attributes.
    pub ep_vap: Vattr,
    /// `ep_vmcmds`: vmcmds used to build the vmspace.
    pub ep_vmcmds: VmcmdSet<P>,
    /// `ep_taddr`: process's text address.
    pub ep_taddr: usize,
    /// `ep_tsize`: size of process's text.
    pub ep_tsize: usize,
    /// `ep_daddr`: process's data(+bss) address.
    pub ep_daddr: usize,
    /// `ep_dsize`: size of process's data(+bss).
    pub ep_dsize: usize,
    /// `ep_maxsaddr`: process's max stack address ("top").
    pub ep_maxsaddr: usize,
    /// `ep_minsaddr`: process's min stack address ("bottom").
    pub ep_minsaddr: usize,
    /// `ep_ssize`: size of process's stack.
    pub ep_ssize: usize,
    /// `ep_entry`: process's entry point.
    pub ep_entry: usize,
    /// `ep_entrymain` (`args.arg_entry`): the program's own entry point, `ld.so` or not.
    pub ep_entrymain: usize,
    /// `ep_phdraddr`: the program headers in the image.
    pub ep_phdraddr: usize,
    /// `ep_interpaddr`: where the interpreter (or the program) is loaded.
    pub ep_interpaddr: usize,
    /// `ep_flags`: `EXEC_*`.
    pub ep_flags: u32,
    /// `ep_fa`: a fake args vector for scripts (`EXEC_HASARGL`, and `EXEC_SKIPARG`: the user's
    /// `argv[0]` is not passed on).
    pub ep_fa: Option<FakeArgs>,
    /// `ep_fd`: a file descriptor we're holding (`EXEC_HASFD`).
    pub ep_fd: Option<ScriptFd<'a, P>>,
    /// `ep_auxinfo`: userspace auxinfo address.
    pub ep_auxinfo: usize,
    /// `ep_interp`: name of interpreter if any.
    pub ep_interp: Option<PathBuf>,
    /// `ep_pinstart`, `ep_pinend`, `ep_pins` and `ep_npins`: a static program's pin table.
    pub ep_pin: PinTable,
    /// `ep_execpath`: the userspace address of the program's real path, 0 for none.
    pub ep_execpath: usize,
}

impl<'a, P: ProcGlue> ExecPackage<'a, P> {
    /// The package of an exec of `name`, with `hdr` for its file's header ([`exec_header`]):
    /// nothing known of it yet. Not inlined and no `Result`: it is made where the caller keeps
    /// it, once, since all of an exec runs above it on the kernel stack.
    #[inline(never)]
    pub fn new(name: &'a [u8], hdr: MArray<u8>) -> Self {
        ExecPackage {
            ep_name: name,
            ep_hdr: hdr,
            ep_hdrvalid: 0,
            ep_vp: None,
            ep_vap: Vattr::new(),
            ep_vmcmds: VmcmdSet::new(),
            ep_taddr: 0,
            ep_tsize: 0,
            ep_daddr: 0,
            ep_dsize: 0,
            ep_maxsaddr: 0,
            ep_minsaddr: 0,
            ep_ssize: 0,
            ep_entry: 0,
            ep_entrymain: 0,
            ep_phdraddr: 0,
            ep_interpaddr: 0,
            ep_flags: 0,
            ep_fa: None,
            ep_fd: None,
            ep_auxinfo: 0,
            ep_interp: None,
            ep_pin: PinTable::NONE,
            ep_execpath: 0,
        }
    }

    /// The file's header, as far as the file has one: `ep_hdr[..ep_hdrvalid]`.
    pub fn hdr(&self) -> &[u8] {
        &self.ep_hdr[..self.ep_hdrvalid.min(self.ep_hdr.len())]
    }

    /// The file to load from, `ep_vp`'s; none before it is open.
    pub fn file(&self) -> Option<&'static Vnode<P>> {
        self.ep_vp.as_ref().map(|open| open.vp)
    }

    /// `bad:` of `check_exec`: the vmcmds killed, the loader's allocations
    /// (`exec_free_package`) freed and the file closed. The header stays.
    fn release(&mut self) {
        self.ep_vmcmds.kill();
        self.ep_interp = None;
        self.ep_pin = PinTable::NONE;
        self.ep_vp = None;
    }
}

/// `malloc(exec_maxhdrsz, M_EXEC, M_WAITOK)`: an [`ExecPackage`]'s header buffer. `ENOMEM` when
/// `malloc(9)` has none.
pub fn exec_header() -> Result<MArray<u8>, Errno> {
    MArray::new(M_EXEC, M_WAITOK, EXEC_MAXHDRSZ, |_| 0u8).ok_or(Errno::ENOMEM)
}

/// The arguments and the environment of an exec, copied in: `argp`, `NCARGS` bytes of the
/// strings one after the other, the arguments first.
struct ExecArgs {
    /// `argp`.
    buf: KmBuf,
    /// `dp - argp`: the bytes in use.
    dp: usize,
    /// `argc`: arguments.
    argc: usize,
    /// `envc`: environment strings.
    envc: usize,
}

impl ExecArgs {
    /// `km_alloc(NCARGS, &kv_exec, &kp_pageable, &kd_waitok)`: no arguments yet.
    fn new() -> Result<Self, Errno> {
        Ok(ExecArgs {
            buf: KmBuf::alloc_pageable(exec_memory(), NCARGS).ok_or(Errno::ENOMEM)?,
            dp: 0,
            argc: 0,
            envc: 0,
        })
    }

    /// `strlcpy(dp, arg, dstsize)`: one more argument, one of a script's fake ones. They are
    /// bounded by `MAXINTERP + MAXPATHLEN < NCARGS`, so no overflow can happen.
    fn push(&mut self, arg: &[u8]) {
        let end = self.dp + arg.len();
        self.buf[self.dp..end].copy_from_slice(arg);
        self.buf[end] = 0;
        self.dp = end + 1;
        self.argc += 1;
    }
}

/// What [`prepare`] found out of the new stack.
struct Prepared {
    /// The arguments and environment.
    args: ExecArgs,
    /// `sgap`: the random gap below the stack's top.
    sgap: usize,
    /// `len`: the bytes the arguments, the vectors and what is above them take, `sgap`
    /// included.
    len: usize,
}

/// `PS_INEXEC` ("leave me alone, I'm execing") and the process single-threaded, from the start
/// of an exec to its end; the drop gives both back.
struct ExecTurn<'a, P: ProcGlue>(&'a Thread<P>);

impl<'a, P: ProcGlue> ExecTurn<'a, P> {
    /// Get other threads to stop, if contested return `ERESTART`, so the syscall is restarted
    /// after halting in userret.
    ///
    /// The thread's credentials and promises are the process's from here on: those that could
    /// change them have stopped at the kernel's edge. Nothing of an exec reads them before
    /// this but the system call's own check, which is made again. Refused, there is no turn,
    /// whose end would let the other threads of a killed process go.
    fn take(p: &'a Thread<P>) -> Result<Self, Errno> {
        single_thread_set(p, SINGLE_UNWIND | SINGLE_DEEP).map_err(|_| Errno::ERESTART)?;
        refreshcreds(p);
        pledge_recheck(p, SYS_execve)?;
        p.process().ps_flags.fetch_or(PS_INEXEC, Ordering::Relaxed);
        Ok(ExecTurn(p))
    }

    /// The process is dead: neither is given back, `exit1` ends the threads itself.
    fn abandon(self) {
        core::mem::forget(self);
    }
}

impl<P: ProcGlue> Drop for ExecTurn<'_, P> {
    fn drop(&mut self) {
        let flags = &self.0.process().ps_flags;
        flags.fetch_and(!PS_INEXEC, Ordering::Relaxed);
        single_thread_clear(self.0);
    }
}

/// The exec failed past its point of no return: the old image is gone, and with it whoever
/// could read an errno. The process can only exit.
#[derive(Debug, PartialEq, Eq)]
struct Dead;

impl From<Errno> for Dead {
    fn from(_: Errno) -> Self {
        Dead
    }
}

/// `sigobject`: the shared sigcode object, created by the first `exec_sigcode_map` and
/// referenced forever after.
static SIGOBJECT: OnceStatic<ObjRef> = OnceStatic::new();

/// `stackgap_random`: if non-zero, the upper limit of the random gap size added to the fixed
/// stack position. Must be n^2 (`kern.stackgap_random`).
static STACKGAP: AtomicI32 = AtomicI32::new(STACKGAP_RANDOM as i32);

/// `struct execsw`: an executable format.
pub trait ExecFormat {
    /// `es_hdrsz`: size of header for this format.
    const HDRSZ: usize;

    /// `es_check`: checks whether the package's file is this format's, and prepares its exec:
    /// the package filled in and the vmcmds queued. On an error the file is left open and the
    /// header as it was (`ENOEXEC` for another format's file), unless the check marked the
    /// package `EXEC_DESTR`: everything but the header is then gone.
    fn check<'a, P: ProcGlue>(
        p: &'a Thread<P>,
        epp: &mut ExecPackage<'a, P>,
        ndp: &mut Nameidata<'_, P>,
    ) -> Result<(), Errno>;
}

/// `f_type`, `f_ops` and `f_data` of a file open on `vp`, whose use count goes with it.
fn vnode_into_file<P: ProcGlue>(vp: &'static Vnode<P>, fp: &File<P::FileGlue>) {
    let (ops, data) = P::FileGlue::vnode_file(vp);
    fp.install(DTYPE_VNODE, ops, data);
}

/// Where the exec's argument buffers come from: `kv_exec`, a submap whose users wait for space.
fn exec_memory() -> &'static dyn PageMemory {
    #[cfg(not(any(test, feature = "doubles")))]
    return crate::vm::km::exec_memory();
    // The host has no MMU, so km_alloc refuses pageable memory there.
    #[cfg(any(test, feature = "doubles"))]
    crate::testutil::page_memory()
}

/// check exec: given an "executable" described in the exec package's namei info, see what we
/// can do with it.
///
/// ON ENTRY: exec package with appropriate namei info, proc pointer of exec'ing proc, NO
/// SELF-LOCKED VNODES.
///
/// ON EXIT: error: nothing held, etc. exec header still allocated. ok: filled exec package,
/// its vnode open and unlocked.
///
/// Every exec looks its file up, so no caller can skip a check. A script's format calls this
/// again for its interpreter, on the same package.
pub fn check_exec<'a, P: ProcGlue>(
    p: &'a Thread<P>,
    epp: &mut ExecPackage<'a, P>,
    ndp: &mut Nameidata<'_, P>,
) -> Result<(), Errno> {
    ndp.ni_cnd.cn_nameiop = LOOKUP;
    ndp.ni_cnd.cn_flags = FOLLOW | LOCKLEAF | SAVENAME | EXECPATH;
    if epp.ep_flags & EXEC_INDIR != 0 {
        ndp.ni_cnd.cn_flags |= BYPASSUNVEIL;
    }

    ndp.ni_cnd.cn_rpi = 0;

    // If realpath calculations fail, execve proceeds without the information
    if let NiDirp::Sys(path) = ndp.ni_dirp
        && path.first().is_some_and(|&c| c != 0 && c != b'/')
    {
        match realpath_of_cwd(p, ndp.ni_cnd.cn_rpbuf.as_mut()) {
            Ok(len) => ndp.ni_cnd.cn_rpi = len,
            Err(_) => ndp.ni_cnd.cn_flags &= !EXECPATH,
        }
    }

    // first get the vnode
    namei(ndp)?;
    let vp = ndp.ni_vp.ok_or(Errno::ENOENT)?;

    let error = check_image(p, epp, ndp, vp);
    if error.is_err() {
        epp.release();
    }
    error
}

/// `check_exec` once `namei` found `vp` (locked).
fn check_image<'a, P: ProcGlue>(
    p: &'a Thread<P>,
    epp: &mut ExecPackage<'a, P>,
    ndp: &mut Nameidata<'_, P>,
    vp: &'static Vnode<P>,
) -> Result<(), Errno> {
    read_header(p, epp, vp)?;

    check_formats(p, epp, ndp)?;

    // check that entry point is sane
    let error = if epp.ep_entry > VM_MAXUSER_ADDRESS {
        Err(Errno::ENOEXEC)
    } else {
        Ok(())
    };
    // check limits
    if epp.ep_tsize > MAXTSIZ || epp.ep_dsize as u64 > p.lim_cur(RLIMIT_DATA) {
        return Err(Errno::ENOMEM);
    }
    error
}

/// The file `vp` (locked) opened into the package, unlocked, and its header read.
fn read_header<'a, P: ProcGlue>(
    p: &'a Thread<P>,
    epp: &mut ExecPackage<'a, P>,
    vp: &'static Vnode<P>,
) -> Result<(), Errno> {
    if let Err(error) = open_image(p, epp, vp) {
        // bad1: put the vnode (which we don't yet have open).
        vput(vp);
        return Err(error);
    }
    epp.ep_vp = Some(OpenVnode { vp, p });

    // unlock vp, we need it unlocked from here
    let _ = vop_unlock(vp);

    // now we have the file, get the exec header
    let mut resid = 0usize;
    vn_rdwr(
        UioRw::UIO_READ,
        vp,
        RdwrBuf::Kernel(&mut epp.ep_hdr),
        0,
        0,
        Cred::real(p.ucred()),
        Some(&mut resid),
        Some(p),
    )?;
    epp.ep_hdrvalid = EXEC_MAXHDRSZ.saturating_sub(resid);
    Ok(())
}

/// What `check_exec` asks of the locked vnode `vp`, in its order, up to `VOP_OPEN`; the
/// attributes stay in the package.
fn open_image<P: ProcGlue>(
    p: &Thread<P>,
    epp: &mut ExecPackage<'_, P>,
    vp: &'static Vnode<P>,
) -> Result<(), Errno> {
    let cred = Cred::real(p.ucred());

    // check for regular file
    if vp.vtype() != VREG {
        return Err(Errno::EACCES);
    }

    // get attributes
    vop_getattr(vp, &mut epp.ep_vap, cred, p)?;

    // Check mount point
    let mnt_flag = vp.mount().map_or(0, Mount::flag);
    if mnt_flag & MNT_NOEXEC != 0 {
        return Err(Errno::EACCES);
    }

    // SUID programs may not be started with execpromises
    if epp.ep_vap.va_mode & (VSUID | VSGID) != 0
        && p.process().ps_flags.load(Ordering::Relaxed) & PS_EXECPLEDGE != 0
    {
        return Err(Errno::EACCES);
    }

    if mnt_flag & MNT_NOSUID != 0 {
        epp.ep_vap.va_mode &= !(VSUID | VSGID);
    }

    // check access. for root we have to see if any exec bit on
    vop_access(vp, VEXEC, cred, p)?;
    if epp.ep_vap.va_mode & (S_IXUSR | S_IXGRP | S_IXOTH) == 0 {
        return Err(Errno::EACCES);
    }

    // try to open it
    vop_open(vp, FREAD, cred, p)
}

/// The exec switch: set up the vmcmds for creation of the process address space.
fn check_formats<'a, P: ProcGlue>(
    p: &'a Thread<P>,
    epp: &mut ExecPackage<'a, P>,
    ndp: &mut Nameidata<'_, P>,
) -> Result<(), Errno> {
    // shell scripts
    let error = Script::check(p, epp, ndp);
    if error.is_ok() || epp.ep_flags & EXEC_DESTR != 0 {
        return error;
    }
    // elf binaries
    let newerror = Elf64::check(p, epp, ndp);
    // make sure the first "interesting" error code is saved.
    if newerror.is_ok() || error == Err(Errno::ENOEXEC) {
        newerror
    } else {
        error
    }
}

/// The start of a relative path's real path: the current directory's into the lookup's
/// realpath buffer, NUL terminated; its length.
fn realpath_of_cwd<P: ProcGlue>(
    p: &Thread<P>,
    rpbuf: Option<&mut PathBuf>,
) -> Result<usize, Errno> {
    /// For `vfs_getcwd_common`.
    const CWDLEN: usize = MAXPATHLEN * 4;

    let rpbuf = rpbuf.ok_or(Errno::ENOENT)?;
    let mut cwdbuf = MArray::new(M_TEMP, M_WAITOK, CWDLEN, |_| 0u8).ok_or(Errno::ENOMEM)?;

    // vfs_getcwd_common fills this in backwards
    let mut bp = CWDLEN - 1;
    klock::kernel_lock();
    let error = match p.fd().cdir() {
        None => Err(Errno::ENOENT), // no root file system yet
        Some(cdir) => vfs_getcwd_common(
            cdir,
            None,
            Some((&mut cwdbuf[..], &mut bp)),
            (CWDLEN / 2) as i32,
            GETCWD_CHECK_ACCESS,
            p,
        ),
    };
    klock::kernel_unlock();
    error?;

    let cwd = &cwdbuf[bp..];
    let cwd = &cwd[..cwd.iter().position(|&c| c == 0).unwrap_or(cwd.len())];
    let to = rpbuf.get_mut(..=cwd.len()).ok_or(Errno::ENAMETOOLONG)?;
    to[..cwd.len()].copy_from_slice(cwd);
    to[cwd.len()] = 0;
    Ok(cwd.len())
}

/// exec system call. Never `Ok`: a program that started has its registers set already, so
/// there is nothing to return to it (`EJUSTRETURN`); any other error is the old image's.
pub fn sys_execve<P: ProcGlue>(
    p: &Thread<P>,
    path: UserPtr<u8>,
    argp: UserPtr<usize>,
    envp: UserPtr<usize>,
) -> Result<(), Errno> {
    if let Err(Dead) = execve(p, path, argp, envp)? {
        // the old process doesn't exist anymore. exit gracefully, noting failure.
        P::exit1(p, 0, SIGABRT, EXIT_NORMAL);
    }
    // set_exec_regs() sets up all the registers, so just 'return'
    Err(Errno::EJUSTRETURN)
}

/// [`sys_execve`] with everything it owns inside: nothing is alive once it returns, so
/// `exit1` leaves nothing behind.
fn execve<P: ProcGlue>(
    p: &Thread<P>,
    path: UserPtr<u8>,
    argp: UserPtr<usize>,
    envp: UserPtr<usize>,
) -> Result<Result<(), Dead>, Errno> {
    // Copy into kernel for realpath-like calculations
    let mut pathname = pathbuf_get::<P>().ok_or(Errno::ENOMEM)?;
    let len = path.copyinstr(&mut pathname[..])?;
    let pathname = &pathname[..len.saturating_sub(1)];

    // pool_get(&namei_pool, PR_WAITOK | PR_ZERO): a buffer of the pool starts zeroed.
    let rpbuf = pathbuf_get::<P>().ok_or(Errno::ENOMEM)?;

    let turn = ExecTurn::take(p)?;

    let mut nid = ndinit(LOOKUP, NOFOLLOW, NiDirp::Sys(pathname), p);
    nid.ni_pledge = PLEDGE_EXEC;
    nid.ni_unveil = UNVEIL_EXEC;
    nid.ni_cnd.cn_rpbuf = Some(rpbuf);
    nid.ni_cnd.cn_rpi = 0;

    // initialize the fields of the exec package.
    let hdr = exec_header()?;
    let mut pack = ExecPackage::new(pathname, hdr);

    let prep = prepare(p, &mut pack, &mut nid, argp, envp)?;
    let done = commit(p, &mut pack, &mut nid, prep);
    if done.is_err() {
        turn.abandon();
    }
    Ok(done)
}

/// Everything an exec does before its point of no return: the file found, checked and
/// described in `pack`, and the arguments copied in and measured against the new stack.
fn prepare<'a, P: ProcGlue>(
    p: &'a Thread<P>,
    pack: &mut ExecPackage<'a, P>,
    nid: &mut Nameidata<'_, P>,
    argp: UserPtr<usize>,
    envp: UserPtr<usize>,
) -> Result<Prepared, Errno> {
    // see if we can run it.
    check_exec(p, pack, nid)?;

    // allocate an argument buffer
    let mut args = ExecArgs::new()?;

    // Copy the fake args list, if there's one: the interpreter, its argument, the script. The
    // user's argv[0] then has no place.
    let mut cpp = argp;
    if let Some(fa) = &pack.ep_fa {
        args.push(fa.shell());
        if let Some(arg) = fa.arg() {
            args.push(arg);
        }
        match &pack.ep_fd {
            Some(fd) => args.push(FdName::new(fd.fd()).as_bytes()),
            None => args.push(pack.ep_name),
        }
        cpp = cpp.checked_add(1).ok_or(Errno::EFAULT)?;
    }

    // Now get argv & environment
    if argp.is_null() {
        return Err(Errno::EFAULT);
    }
    args.argc += copy_strings(cpp, &mut args.buf[..ARG_MAX], &mut args.dp)?;

    // must have at least one argument
    if args.argc == 0 {
        return Err(Errno::EINVAL);
    }

    // environment does not need to be there
    if !envp.is_null() {
        args.envc = copy_strings(envp, &mut args.buf[..ARG_MAX], &mut args.dp)?;
    }

    let strings = stack_align(args.dp);

    // If we have enabled random stackgap, the stack itself has already been moved from a
    // random location, but is still aligned to a page boundary. Provide the lower bits of
    // random placement now.
    let sgap = if STACKGAP.load(Ordering::Relaxed) == 0 {
        0
    } else {
        stack_align(arc4random() as usize & PAGE_MASK)
    };

    // Now check if args & environ fit into new stack
    let words = args.argc + args.envc + 2 + ELF_AUX_WORDS;
    let len = stack_align(
        words * size_of::<usize>()
            + size_of::<i64>()
            + strings
            + sgap
            + PATH_MAX
            + size_of::<PsStrings>(),
    );
    if len > pack.ep_ssize {
        // in effect, compare to initial limit
        return Err(Errno::ENOMEM);
    }

    // adjust "active stack depth" for process VSZ
    pack.ep_ssize = len; // maybe should go elsewhere, but...
    Ok(Prepared { args, sgap, len })
}

/// `(x + _STACKALIGNBYTES) & ~_STACKALIGNBYTES`.
const fn stack_align(x: usize) -> usize {
    (x + STACKALIGNBYTES) & !STACKALIGNBYTES
}

/// Copies a NULL-terminated vector of user strings (`argv` or `envp`) at `cpp` into `argbuf`
/// from `*dp` on; how many strings. `E2BIG` when they do not fit.
fn copy_strings(
    mut cpp: UserPtr<usize>,
    argbuf: &mut [u8],
    dp: &mut usize,
) -> Result<usize, Errno> {
    let mut n = 0;
    loop {
        let sp = cpp.copyin()?;
        if sp == 0 {
            return Ok(n);
        }
        *dp += UserPtr::<u8>::new(sp)
            .copyinstr(&mut argbuf[*dp..])
            .map_err(|error| match error {
                Errno::ENAMETOOLONG => Errno::E2BIG,
                error => error,
            })?;
        cpp = cpp.checked_add(1).ok_or(Errno::EFAULT)?;
        n += 1;
    }
}

/// we're committed: any further errors will kill the process. Runs the program `pack`
/// describes in `p`'s process, in the order of the C.
fn commit<P: ProcGlue>(
    p: &Thread<P>,
    pack: &mut ExecPackage<'_, P>,
    nid: &mut Nameidata<'_, P>,
    prep: Prepared,
) -> Result<(), Dead> {
    let pr = p.process();
    // The script's descriptor is the new image's: an exec that dies leaves it to exit1.
    let fd = pack.ep_fd.take().map(ScriptFd::keep);

    // kill the other threads now.
    let _ = single_thread_set(p, SINGLE_EXIT);

    // Clear profiling state in new image: prof_exec(pr) (see the module's deviations).
    let _ = unported!("execve: prof_exec (subr_prof.c)");

    // Prepare vmspace for remapping. Note that uvmspace_exec can replace ps_vmspace!
    fresh_vmspace(p);

    let stack = match replace_image(p, pack, nid, &prep) {
        Ok(stack) => stack,
        Err(error) => {
            // exec_abort: get rid of the (new) address space we have created, if any.
            P::with_user_vmspace(p, |vm| {
                if let Some(vm) = vm {
                    uvm_unmap(&vm.vm_map, VM_MIN_ADDRESS, VM_MAXUSER_ADDRESS);
                }
            });
            return Err(error.into());
        }
    };

    if pr.ps_flags.load(Ordering::Relaxed) & PS_SUGIDEXEC != 0 {
        crate::time::itimer::cancel_all_itimers(p);
    }

    // reset CPU time usage for the thread, but not the process
    p.p_tu.tu_runtime.set(Timespec::ZERO);
    p.p_tu.tu_ticks.iter().for_each(|ticks| ticks.set(0));

    p.set_name(b"");

    drop(prep);
    drop(nid.ni_cnd.take_pnbuf());
    pack.ep_vp = None;

    // notify others that we exec'd
    knote_processexec(pr);

    // map the process's timekeep page, needs to be before exec_elf_fixup
    exec_timekeep_map(p)?;

    // setup new registers and do misc. setup.
    exec_elf_fixup(p, pack)?;
    P::with_user_vmspace(p, |vm| {
        let vm = vm.ok_or(Dead)?;
        // the machine's secret of the new image (arm64: its pointer authentication keys),
        // wiped here once the pmap has it
        let mut seed = ExecSeed::new();
        seed.draw(arc4random_buf);
        set_exec_regs(
            vm.vm_map.pmap(),
            stack,
            pack.ep_entry,
            pack.ep_flags & EXEC_NOBTCFI == 0,
            &seed,
        );
        Ok::<(), Dead>(())
    })?;

    // map the process's signal trampoline code
    exec_sigcode_map(p)?;

    // __HAVE_EXEC_MD_MAP: neither arm64 nor amd64.

    if pr.ps_flags.load(Ordering::Relaxed) & PS_TRACED != 0 {
        hal::cpu::thread::with_current::<Thread<P>, _>(|p| psignal(p, SIGTRAP));
    }

    // 255 is no descriptor
    let descfd = fd.and_then(|fd| u8::try_from(fd).ok());
    p.p_descfd.set(descfd.unwrap_or(255));
    Ok(())
}

/// `uvmspace_exec(p, VM_MIN_ADDRESS, VM_MAXUSER_ADDRESS)`: `p`'s process gets an empty address
/// space, its own one emptied, or a new one when another process shares it.
fn fresh_vmspace<P: ProcGlue>(p: &Thread<P>) {
    // The loan of the old one ends here, before it is replaced.
    let nvm = P::with_user_vmspace(p, |vm| {
        uvmspace_exec(vm?, VM_MIN_ADDRESS, VM_MAXUSER_ADDRESS)
    });
    if let Some(nvm) = nvm {
        // install new vmspace and drop our ref to the old one.
        crate::vm::pmap::pmap_deactivate(p);
        let oldp = p.set_vmspace(Some(nvm.clone()));
        let ovm = p.process().set_vmspace(Some(nvm));
        drop(oldp);
        P::with_user_vmspace(p, |vm| crate::vm::pmap::pmap_activate(p, vm));
        if let Some(ovm) = ovm {
            uvmspace_free(ovm);
        }
    }
}

/// The package's segments noted in the empty address space `vm`, and its vmcmds run.
pub(crate) fn map_image<P: ProcGlue>(
    p: &Thread<P>,
    vm: &Vmspace,
    pack: &mut ExecPackage<'_, P>,
) -> Result<(), Errno> {
    // Now map address space
    let pages = |start: usize, size: usize| {
        let end = round_page(start.wrapping_add(size));
        atop(end.wrapping_sub(trunc_page(start))) as i32
    };
    vm.vm_taddr
        .store(trunc_page(pack.ep_taddr), Ordering::Relaxed);
    vm.vm_tsize
        .store(pages(pack.ep_taddr, pack.ep_tsize), Ordering::Relaxed);
    vm.vm_daddr
        .store(trunc_page(pack.ep_daddr), Ordering::Relaxed);
    vm.vm_dsize
        .store(pages(pack.ep_daddr, pack.ep_dsize), Ordering::Relaxed);
    vm.vm_dused.store(0, Ordering::Relaxed);
    vm.vm_ssize
        .store(pages(0, pack.ep_ssize), Ordering::Relaxed);
    vm.vm_maxsaddr.store(pack.ep_maxsaddr, Ordering::Relaxed);
    vm.vm_minsaddr.store(pack.ep_minsaddr, Ordering::Relaxed);

    // create the new process's VM space by running the vmcmds
    #[cfg(feature = "diagnostic")]
    if pack.ep_vmcmds.is_empty() {
        kpanic(format_args!("execve: no vmcmds"));
    }
    exec_process_vmcmds(p, &mut pack.ep_vmcmds)
}

/// What `execve` does between the empty address space and its last `goto exec_abort`: the
/// image mapped, the stack written, the process's state reset and its credentials changed.
/// Where the new stack pointer goes.
fn replace_image<P: ProcGlue>(
    p: &Thread<P>,
    pack: &mut ExecPackage<'_, P>,
    nid: &Nameidata<'_, P>,
    prep: &Prepared,
) -> Result<usize, Errno> {
    P::with_user_vmspace(p, |vm| {
        replace_image_in(p, vm.ok_or(Errno::EFAULT)?, pack, nid, prep)
    })
}

/// [`replace_image`] in `vm`, `p`'s address space.
fn replace_image_in<P: ProcGlue>(
    p: &Thread<P>,
    vm: &Vmspace,
    pack: &mut ExecPackage<'_, P>,
    nid: &Nameidata<'_, P>,
    prep: &Prepared,
) -> Result<usize, Errno> {
    let pr = p.process();

    map_image(p, vm, pack)?;

    // MACHINE_STACK_GROWS_UP: neither arm64 nor amd64.
    let execpath = pack.ep_minsaddr - prep.sgap - PATH_MAX;
    let strings = execpath - size_of::<PsStrings>();
    pr.ps_strings.set(strings);
    uvm_map_protect(
        p,
        &vm.vm_map,
        round_page(execpath + PATH_MAX),
        pack.ep_minsaddr,
        PROT_NONE,
        0,
        true,
        false,
    )?;

    // remember information about the process
    let mut arginfo = PsStrings {
        ps_nargvstr: prep.args.argc as i32,
        ps_nenvstr: prep.args.envc as i32,
        ..PsStrings::default()
    };

    let stack = pack.ep_minsaddr - prep.len;
    // Now copy argc, args & environ to new stack
    pack.ep_auxinfo = copyargs(&mut arginfo, stack, &prep.args.buf)?;
    pr.ps_auxinfo.set(pack.ep_auxinfo);

    // copy out the process's ps_strings structure
    UserPtr::new(strings).copyout(&arginfo)?;
    pack.ep_execpath = match nid.ni_cnd.rpbuf() {
        Some(rpbuf) if nid.ni_cnd.cn_rpi != 0 => {
            UserPtr::<u8>::new(execpath).copyoutstr(&rpbuf[..PATH_MAX])?;
            execpath
        }
        _ => 0,
    };

    reset_process(p, pack, nid);
    set_ids(p, &pack.ep_vap)?;
    Ok(stack)
}

/// The old image's state in the process, reset for the new one: the pin tables, the
/// descriptors, the signals, the TCB, the names, the text vnode, the flags and the pledge.
fn reset_process<P: ProcGlue>(
    p: &Thread<P>,
    pack: &mut ExecPackage<'_, P>,
    nid: &Nameidata<'_, P>,
) {
    let pr = p.process();

    // free old pintables, set new: the old tables go with their owners.
    let pin = core::mem::replace(&mut pack.ep_pin, PinTable::NONE);
    drop(pr.ps_pin.replace(pin));
    if pr.ps_libcpin.read().pins.is_some() {
        drop(pr.ps_libcpin.replace(PinTable::NONE));
    }

    // stopprofclock(pr): see the module's deviations.
    fdprepforexec(p); // handle close on exec and close on fork
    execsigs(p); // reset caught signals
    hal::cpu::thread::tcb_set(p, 0); // reset the TCB address
    pr.ps_kbind_addr.set(0); // reset the kbind bits
    pr.ps_kbind_cookie.set(0);
    let mut cookie = [0u8; size_of::<u64>()];
    arc4random_buf(&mut cookie);
    pr.ps_sigcookie.set(u64::from_ne_bytes(cookie));

    // set command name & other accounting info
    pr.set_comm(nid.ni_cnd.name_rest());
    pr.ps_acflag.set(pr.ps_acflag.get() & !AFORK);

    // record proc's vnode, for use by sysctl
    let otvp = pr.textvp.get();
    let vp = pack.ep_vp.as_ref().map(OpenVnode::vp);
    if let Some(vp) = vp {
        vref(vp);
    }
    pr.textvp.set(vp);
    if let Some(otvp) = otvp {
        vrele(otvp);
    }

    let mut iflags = pr.ps_iflags.get() & !(PSI_NOBTCFI | PSI_PROFILE | PSI_WXNEEDED);
    for (ep, psi) in [
        (EXEC_NOBTCFI, PSI_NOBTCFI),
        (EXEC_PROFILE, PSI_PROFILE),
        (EXEC_WXNEEDED, PSI_WXNEEDED),
    ] {
        if pack.ep_flags & ep != 0 {
            iflags |= psi;
        }
    }
    pr.ps_iflags.set(iflags);

    pr.ps_flags.fetch_or(PS_EXEC, Ordering::Relaxed);
    if pr.ps_flags.load(Ordering::Relaxed) & PS_PPWAIT != 0 {
        pr.ps_flags.fetch_and(!PS_PPWAIT, Ordering::Relaxed);
        wake_parent(pr);
    }

    // If process does execve() while it has a mismatched real, effective, or saved uid/gid,
    // we set PS_SUGIDEXEC.
    let cred = p.ucred();
    if cred.cr_uid.get() != cred.cr_ruid.get()
        || cred.cr_uid.get() != cred.cr_svuid.get()
        || cred.cr_gid.get() != cred.cr_rgid.get()
        || cred.cr_gid.get() != cred.cr_svgid.get()
    {
        pr.ps_flags.fetch_or(PS_SUGIDEXEC, Ordering::Relaxed);
    } else {
        pr.ps_flags.fetch_and(!PS_SUGIDEXEC, Ordering::Relaxed);
    }

    if pr.ps_flags.load(Ordering::Relaxed) & PS_EXECPLEDGE != 0 {
        let pledge = pr.ps_execpledge.get();
        p.p_pledge.set(Some(pledge));
        pr.ps_pledge.store(pledge, Ordering::Relaxed);
        pr.ps_flags.fetch_or(PS_PLEDGE, Ordering::Relaxed);
    } else {
        pr.ps_flags.fetch_and(!PS_PLEDGE, Ordering::Relaxed);
        p.p_pledge.set(None);
        pr.ps_pledge.store(0, Ordering::Relaxed);
        // Clear our unveil paths out so the child starts afresh
        unveil_destroy(pr);
        pr.ps_uvdone.set(false);
    }
}

/// The parent of a `vfork(2)`ed child waits no more (`PS_PPWAIT`): the child has its own
/// address space now.
fn wake_parent<P: ProcGlue>(pr: &Process<P>) {
    let r = klock::reader();
    if let Some(pptr) = pr.pptr(&r) {
        pptr.ps_flags.fetch_and(!PS_ISPWAIT, Ordering::Relaxed);
        pptr.ps_flags.fetch_or(PS_WAITEVENT, Ordering::Relaxed);
        wakeup_n::<P>(ptr::from_ref::<Process<P>>(pptr).addr(), -1);
    }
}

/// deal with set\[ug\]id, reset the saved ugids and update the process's copy of the creds if
/// the creds have been changed. `MNT_NOSUID` has already been used to disable s\[ug\]id.
fn set_ids<P: ProcGlue>(p: &Thread<P>, attr: &Vattr) -> Result<(), Errno> {
    let pr = p.process();
    if attr.va_mode & (VSUID | VSGID) != 0 && proc_cansugid(p) {
        pr.ps_flags
            .fetch_or(PS_SUGID | PS_SUGIDEXEC, Ordering::Relaxed);

        change_cred(p, |cred| {
            if attr.va_mode & VSUID != 0 {
                cred.cr_uid.set(attr.va_uid);
            }
            if attr.va_mode & VSGID != 0 {
                cred.cr_gid.set(attr.va_gid);
            }
        });

        // For set[ug]id processes, a few caveats apply to stdin, stdout, and stderr.
        std_descriptors(p)?;
    } else {
        pr.ps_flags.fetch_and(!PS_SUGID, Ordering::Relaxed);
    }

    let cred = p.ucred();
    let (uid, gid) = (cred.cr_uid.get(), cred.cr_gid.get());
    if uid != cred.cr_svuid.get() || gid != cred.cr_svgid.get() {
        // make sure we have unshared ucreds
        change_cred(p, |cred| {
            cred.cr_svuid.set(uid);
            cred.cr_svgid.set(gid);
        });
    }

    if p.cred_stale() {
        drop(pr.set_ucred(p.cred_ref()));
    }
    Ok(())
}

/// `p->p_ucred = cred = crcopy(cred)`, changed by `change`: the thread's alone.
fn change_cred<P: ProcGlue>(p: &Thread<P>, change: impl FnOnce(&mut Ucred)) {
    let mut cred = p.ucred().clone();
    change(&mut cred);
    drop(p.set_cred(CredRef::new(cred)));
}

/// Ensure that stdin, stdout, and stderr are already allocated. We do not want userland to
/// accidentally allocate descriptors in this range which has implied meaning to libc.
fn std_descriptors<P: ProcGlue>(p: &Thread<P>) -> Result<(), Errno> {
    let fdp = p.fd();
    let mut g = fdplock(fdp);
    for fd in 0..3 {
        // NOTE - This will never return NULL because of immature fds. The file descriptor table
        // is not shared because we're suid.
        if let Some(fp) = fd_getfile(fdp, fd) {
            let _ = fp.frele(Some(p));
            continue;
        }
        let (fp, indx) = falloc(p, &mut g)?;
        #[cfg(feature = "diagnostic")]
        if indx != fd {
            kpanic(format_args!("sys_execve: falloc indx != i"));
        }
        let flags = if fd == 0 { FREAD } else { FREAD | FWRITE };
        if let Err(error) = open_null(p, flags, &fp) {
            let _ = fdremove(&mut g, indx);
            let _ = closef(fp, Some(p));
            return Err(error);
        }
        fdinsert(&mut g, indx, 0, &fp);
        let _ = fp.frele(Some(p));
    }
    fdpunlock(g);
    Ok(())
}

/// The new file `fp` opened on `/dev/null` with `flags`.
fn open_null<P: ProcGlue>(p: &Thread<P>, flags: i32, fp: &File<P::FileGlue>) -> Result<(), Errno> {
    let vp = cdevvp::<P>(devsw::<P>().getnulldev())?.ok_or(Errno::ENXIO)?;
    if let Err(error) = vop_open(vp, flags, Cred::real(p.ucred()), p) {
        vrele(vp);
        return Err(error);
    }
    if flags & FWRITE != 0 {
        vp.set_writecount(vp.writecount() + 1);
    }
    fp.f_flag.store(flags.cast_unsigned(), Ordering::SeqCst);
    vnode_into_file(vp, fp);
    Ok(())
}

/// Copies `argc`, the argument and environment pointers and strings (from the kernel buffer
/// `argp`) to the new stack at `stack`, and records where they are in `arginfo`, whose counts
/// say how many there are. Where the auxiliary vector goes.
pub fn copyargs(arginfo: &mut PsStrings, stack: usize, argp: &[u8]) -> Result<usize, Errno> {
    const PTR: usize = size_of::<usize>();
    let argc = usize::try_from(arginfo.ps_nargvstr).unwrap_or(0);
    let envc = usize::try_from(arginfo.ps_nenvstr).unwrap_or(0);
    let mut cpp = stack;

    UserPtr::new(cpp).copyout(&argc)?;
    cpp += PTR;

    let mut dp = cpp + (argc + envc + 2 + ELF_AUX_WORDS) * PTR;
    let mut sp = argp;
    let mut strings = |cpp: &mut usize, n: usize| -> Result<(), Errno> {
        for _ in 0..n {
            UserPtr::new(*cpp).copyout(&dp)?;
            *cpp += PTR;
            let len = UserPtr::<u8>::new(dp).copyoutstr(sp)?;
            sp = &sp[len..];
            dp += len;
        }
        // the vector's NULL
        UserPtr::new(*cpp).copyout(&0usize)?;
        *cpp += PTR;
        Ok(())
    };

    // XXX don't copy them out, remap them!
    arginfo.ps_argvstr = cpp; // remember location of argv for later
    strings(&mut cpp, argc)?;

    arginfo.ps_envstr = cpp; // remember location of envp for later
    strings(&mut cpp, envc)?;

    Ok(cpp) // where auxinfo will be placed
}

/// `sigcode_sz`: the pages of the signal trampoline.
pub(crate) fn sigcode_size() -> usize {
    round_page(hal::cpu::sig::sigcode().len())
}

/// What the trampoline's pages hold, in `out`: the code, and traps after it.
pub(crate) fn sigcode_image(out: &mut [u8]) {
    sigcode_fill(out, hal::cpu::sig::sigcode(), hal::cpu::sig::sigfill());
}

/// `code` at the start of `out`, over `fill` repeated from there to the end.
fn sigcode_fill(out: &mut [u8], code: &[u8], fill: &[u8]) {
    for (b, f) in out.iter_mut().zip(fill.iter().cycle()) {
        *b = *f;
    }
    out[..code.len()].copy_from_slice(code);
}

/// `sigobject`, created by the first exec: the trampoline's page, the code followed by traps.
/// `panic(9)` when it cannot be made, as the C.
fn sigobject(sz: usize) -> &'static ObjRef {
    if let Some(obj) = SIGOBJECT.get() {
        return obj;
    }

    // sigobject is an anonymous memory object (just like SYSV shared memory) that we keep a
    // permanent reference to and that we map in all processes that need this sigcode. The
    // creation is simple, we create an object, map it in kernel space and copy out the sigcode
    // to it. Then we map it with PROT_EXEC into the process just the way sys_mmap would map it.
    let obj = uao_create(Vsize::new(sz), 0); // permanent reference
    let Some(ObjRef::Aobj(aobj)) = &obj else {
        kpanic(format_args!("can't create sigobject"));
    };
    uao_reference(aobj);
    let written = MArray::new(M_TEMP, M_WAITOK, sz, |_| 0)
        .ok_or(Errno::ENOMEM)
        .and_then(|mut image| {
            sigcode_image(&mut image);
            let window = uvm_map_object_window(aobj.clone(), 0, sz, MADV_RANDOM)?;
            window.window().write_at(0, &image)
        });
    if written.is_err() {
        kpanic(format_args!("can't map sigobject"));
    }

    // No other thread made one meanwhile, though the allocations above may sleep: the first
    // exec is init's, and nothing else can exec before it.
    let _ = SIGOBJECT.set(ObjRef::Aobj(aobj.clone()));
    match SIGOBJECT.get() {
        Some(obj) => obj,
        None => kpanic(format_args!("sigobject: not set")),
    }
}

/// `exec_sigcode_map`: map the signal trampoline into `p`'s new address space.
fn exec_sigcode_map<P: ProcGlue>(p: &Thread<P>) -> Result<(), Errno> {
    let pr = p.process();
    let sz = sigcode_size();

    let flags = uvm_mapflag(
        PROT_EXEC,
        PROT_READ | PROT_WRITE | PROT_EXEC,
        MAP_INHERIT_COPY,
        MADV_RANDOM,
        UVM_FLAG_COPYONW,
    );
    let addr = map_shared(p, sigobject(sz), sz, flags)?;
    pr.ps_sigcode.set(addr);

    // Calculate PC at point of sigreturn entry
    pr.ps_sigcoderet
        .set(addr + hal::cpu::sig::sigcoderet_offset());
    Ok(())
}

/// `exec_timekeep_map`: map the shared timekeep page (`timekeep_object`, which the first exec
/// makes and wires, the faults counted on `p`) into `p`'s new address space.
fn exec_timekeep_map<P: ProcGlue>(p: &Thread<P>) -> Result<(), Errno> {
    let sz = round_page(size_of::<sysdefs::time::timetc::Timekeep>());
    let object = timekeep_object(Some(&p.p_ru))?;
    let flags = uvm_mapflag(PROT_READ, PROT_READ, MAP_INHERIT_COPY, MADV_RANDOM, 0);
    let addr = map_shared(p, &object, sz, flags)?;
    p.process().ps_timekeep.set(addr);
    Ok(())
}

/// The first `sz` bytes of `object` mapped in `p`'s address space where the map chooses, and
/// immutable: where.
fn map_shared<P: ProcGlue>(
    p: &Thread<P>,
    object: &ObjRef,
    sz: usize,
    flags: u32,
) -> Result<usize, Errno> {
    P::with_user_vmspace(p, |vm| {
        let vm = vm.ok_or(Errno::ENOMEM)?;
        let mut addr = 0; // no hint
        object.reference();
        let uobj = Some(object.clone());
        if uvm_map(&vm.vm_map, &mut addr, sz, uobj, 0, 0, flags).is_err() {
            object.detach();
            return Err(Errno::ENOMEM);
        }
        let _ = uvm_map_immutable(&vm.vm_map, addr, addr + sz, true);
        Ok(addr)
    })
}

/// `stackgap_random` (`kern.stackgap_random`).
pub fn stackgap_random() -> i32 {
    STACKGAP.load(Ordering::Relaxed)
}

/// `sysctl_kern`'s `KERN_STACKGAPRANDOM`: a new `stackgap_random`: 0, or a power of two of at
/// least a word's alignment and under `MAXSSIZ`; anything else is `EINVAL`.
pub fn set_stackgap_random(stackgap: i32) -> Result<(), Errno> {
    let fits = match usize::try_from(stackgap) {
        Ok(0) => true,
        Ok(gap) => gap >= ALIGNBYTES && gap.is_power_of_two() && gap < MAXSSIZ,
        Err(_) => false,
    };
    if !fits {
        return Err(Errno::EINVAL);
    }
    STACKGAP.store(stackgap, Ordering::Relaxed);
    Ok(())
}

/// The machine the exec tests run on: a thread of the kernel's test file system
/// (`fs::testfs`) as `execve` finds one, on its process's list with signal actions.
#[cfg(test)]
pub(crate) mod testexec {
    use std::sync::MutexGuard;

    use super::*;
    use crate::fs::testfs::{self, TestGlue};
    use crate::testutil;

    /// The thread and the guard of the kernel's memory.
    pub(crate) struct Fx {
        _g: MutexGuard<'static, ()>,
        pub(crate) p: &'static Thread<TestGlue>,
    }

    impl Fx {
        /// A thread with no address space.
        pub(crate) fn new() -> Self {
            Self::on(testfs::test_thread())
        }

        /// A thread of a process with an empty address space, pages behind it.
        pub(crate) fn with_vm() -> Self {
            let fx = Self::on(testfs::test_thread_cached(16 << 20, 64));
            testutil::init_shared_once();
            let _ = crate::vm::anon::uvm_anon_init(0);
            let _ = crate::vm::amap::amap_init(0);
            let _ = crate::vm::aobj::uao_init();
            hal::vm::pmap::init();
            crate::vm::map::uvm_map_init();
            crate::vm::fault::uvmfault_init();
            let _ = crate::vm::vnode::uvn_init();
            let vm: &'static crate::vm::map::VmspaceRef =
                std::boxed::Box::leak(std::boxed::Box::new(crate::vm::map::tests::user_vmspace()));
            testfs::set_user_vmspace(Some(vm));
            fx
        }

        fn on((g, p): (MutexGuard<'static, ()>, &'static Thread<TestGlue>)) -> Self {
            // the files' bytes reach the kernel's buffers
            testutil::set_copy_kernel(true);
            let pr = p.process();
            crate::sig::test_sigacts(pr);
            let mut m = pr.ps_mtx.lock();
            pr.ps_threads
                .insert_tail(&mut m, hal::ds::pin::pin_static(p));
            drop(m);
            pr.ps_threadcnt.set(1);
            Fx { _g: g, p }
        }

        /// The process's address space.
        pub(crate) fn vm(&self) -> &crate::vm::map::Vmspace {
            testfs::user_vmspace().unwrap()
        }

        /// How many descriptors the process has open.
        pub(crate) fn nfiles(&self) -> usize {
            let fdp = self.p.fd();
            let open = |&fd: &usize| match fdp.ofile(fd) {
                Some(fp) => {
                    let _ = fp.frele(Some(self.p));
                    true
                }
                None => false,
            };
            (0..fdp.nfiles()).filter(open).count()
        }

        /// The process's limit `which` is `cur` bytes, the others are none.
        pub(crate) fn limit(&self, which: usize, cur: u64) {
            self.limits(&[(which, cur)]);
        }

        /// The process's limits are those of `set`, the others are none.
        pub(crate) fn limits(&self, set: &[(usize, u64)]) {
            let mut lim = crate::proc::resource::Plimit::new();
            for l in &mut lim.pl_rlimit {
                l.rlim_cur = sysdefs::proc::resource::RLIM_INFINITY;
                l.rlim_max = sysdefs::proc::resource::RLIM_INFINITY;
            }
            lim.pl_rlimit[sysdefs::proc::resource::RLIMIT_NOFILE].rlim_cur = 512;
            for &(which, cur) in set {
                lim.pl_rlimit[which].rlim_cur = cur;
            }
            let lim = crate::proc::resource::PlimitRef::new(lim);
            drop(self.p.process().set_limit(lim));
        }
    }

    impl Drop for Fx {
        fn drop(&mut self) {
            testutil::set_copy_kernel(false);
        }
    }

    /// The nameidata `execve` looks `path` up with.
    pub(crate) fn nid<'a>(p: &'a Thread<TestGlue>, path: &'a [u8]) -> Nameidata<'a, TestGlue> {
        let mut nid = ndinit(LOOKUP, NOFOLLOW, NiDirp::Sys(path), p);
        nid.ni_pledge = PLEDGE_EXEC;
        nid.ni_unveil = UNVEIL_EXEC;
        nid.ni_cnd.cn_rpbuf = pathbuf_get::<TestGlue>();
        nid
    }

    /// A package over the file `/f` holding `bytes`, as [`check_exec`] has it when it asks
    /// the formats: the file open, its header read.
    pub(crate) fn package(
        p: &'static Thread<TestGlue>,
        bytes: &[u8],
    ) -> ExecPackage<'static, TestGlue> {
        testfs::set_contents(testfs::F, bytes);
        let mut nd = ndinit(LOOKUP, FOLLOW | LOCKLEAF, NiDirp::Sys(b"/f"), p);
        assert_eq!(namei(&mut nd), Ok(()));
        let mut pack = ExecPackage::new(b"/f", exec_header().unwrap());
        assert_eq!(read_header(p, &mut pack, nd.ni_vp.unwrap()), Ok(()));
        pack
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests for `kern_exec.c`: the argument vectors copied in and the stack laid out;
    // `check_exec`'s checks in the C's order and what `prepare` gives back when it fails; the
    // guard of `PS_INEXEC`; an exec that dies past its point of no return; the process's
    // state, its credentials and descriptors 0 to 2 after one; the sysctl's validation.

    use core::pin::Pin;
    use std::string::String;
    use std::vec::Vec;
    use std::{assert, assert_eq, vec};

    use hal::ds::pin::pin_static;
    use hal::mem::pool::PoolBox;
    use sysdefs::proc::pledge::{PLEDGE_ERROR, PLEDGE_STDIO};
    use sysdefs::sig::signal::sigmask;

    use super::testexec::{Fx, nid};
    use super::*;
    use crate::fs::testfs::{
        self, B, F, TEST_NULLDEV, TestGlue, UBUF, UBUF_LEN, set_attr, set_contents, up,
    };
    use crate::net::pfkeyv2_parsemessage::testmsg::Rng;
    use crate::proc::chgproccnt;
    use crate::proc::exec_elf::testelf::static_pie;
    use crate::proc::pledge::restrict;
    use crate::proc::prot::sys_setresuid;
    use crate::sig::{Sigctx, cursig};
    use crate::testutil;
    use sysdefs::file::filedesc::UF_EXCLOSE;
    use sysdefs::proc::proc_::{P_SUSPSINGLE, SSLEEP, SSTOP};
    use sysdefs::proc::resource::RLIMIT_STACK;

    const W: usize = size_of::<usize>();

    /// User memory for a test's vectors, filled from [`UBUF`] on.
    struct User(usize);

    impl User {
        fn new() -> Self {
            User(UBUF)
        }

        /// `s` and its NUL: where.
        fn str(&mut self, s: &[u8]) -> usize {
            let at = self.0;
            let mut b = s.to_vec();
            b.push(0);
            self.0 += b.len();
            assert!(self.0 <= UBUF + UBUF_LEN);
            UserPtr::<u8>::new(at).copyout_slice(&b).unwrap();
            at
        }

        /// The words `v`, aligned: where.
        fn words(&mut self, v: &[usize]) -> UserPtr<usize> {
            let at = self.0.next_multiple_of(W);
            self.0 = at + v.len() * W;
            assert!(self.0 <= UBUF + UBUF_LEN);
            UserPtr::<usize>::new(at).copyout_slice(v).unwrap();
            UserPtr::new(at)
        }

        /// The NULL-terminated vector of `strings`.
        fn vector(&mut self, strings: &[&[u8]]) -> UserPtr<usize> {
            let mut v: Vec<usize> = strings.iter().map(|s| self.str(s)).collect();
            v.push(0);
            self.words(&v)
        }
    }

    /// The word at `a` in user memory.
    fn word_at(a: usize) -> usize {
        UserPtr::<usize>::new(a).copyin().unwrap()
    }

    /// The string at `a` in user memory.
    fn cstr_at(a: usize) -> Vec<u8> {
        let mut b = vec![0u8; UBUF_LEN];
        let n = UserPtr::<u8>::new(a).copyinstr(&mut b).unwrap();
        b.truncate(n - 1);
        b
    }

    /// The trampoline's pages: the code, and the trap instruction whole after it to the end of
    /// the last page.
    #[test]
    fn the_trampoline_s_pages_are_the_code_and_traps() {
        let mut page = [0xaa; 64];
        sigcode_fill(
            &mut page,
            &[1, 2, 3, 4, 5, 6, 7, 8],
            &[0xf0, 0xf1, 0xf2, 0xf3],
        );
        assert_eq!(page[..8], [1, 2, 3, 4, 5, 6, 7, 8]);
        assert!(page[8..].chunks(4).all(|c| c == [0xf0, 0xf1, 0xf2, 0xf3]));
        let mut odd = [0; 5];
        sigcode_fill(&mut odd, &[9], &[7, 8]);
        assert_eq!(odd, [9, 8, 7, 8, 7], "a last piece cut short");
    }

    #[test]
    fn copy_strings_gathers_a_vector() {
        let _fx = Fx::new();
        let mut u = User::new();
        let vector = u.vector(&[b"/sbin/init", b"-s"]);
        let mut argbuf = vec![0u8; ARG_MAX];
        let mut dp = 0;
        assert_eq!(copy_strings(vector, &mut argbuf, &mut dp), Ok(2));
        assert_eq!(dp, 11 + 3);
        assert_eq!(&argbuf[..dp], b"/sbin/init\0-s\0");

        // an empty vector
        let empty = u.vector(&[]);
        assert_eq!(copy_strings(empty, &mut argbuf, &mut dp), Ok(0));
        assert_eq!(dp, 11 + 3);

        // no room for the last string's NUL, or for the string at all: E2BIG
        for room in [13, 11, 5, 0] {
            let got = copy_strings(vector, &mut argbuf[..room], &mut 0);
            assert_eq!(got, Err(Errno::E2BIG), "{room} bytes");
        }
        assert_eq!(copy_strings(vector, &mut argbuf[..14], &mut 0), Ok(2));
        // a pointer or a vector outside the user's memory: EFAULT
        let wild = u.words(&[UBUF, 0x10, 0]);
        assert_eq!(copy_strings(wild, &mut argbuf, &mut 0), Err(Errno::EFAULT));
        let none = UserPtr::new(0x10);
        assert_eq!(copy_strings(none, &mut argbuf, &mut 0), Err(Errno::EFAULT));
    }

    #[test]
    fn copyargs_lays_out_the_stack() {
        let _fx = Fx::new();
        let args = b"init\0-s\0HOME=/\0";
        let base = UBUF;
        let mut arginfo = PsStrings {
            ps_nargvstr: 2,
            ps_nenvstr: 1,
            ..PsStrings::default()
        };

        let auxinfo = copyargs(&mut arginfo, base, args).unwrap();

        // argc, then argv[0..2] and NULL, envp[0] and NULL, then the auxiliary vector's room
        assert_eq!(word_at(base), 2);
        assert_eq!(arginfo.ps_argvstr, base + W);
        assert_eq!(arginfo.ps_envstr, base + 4 * W);
        assert_eq!(word_at(base + 3 * W), 0);
        assert_eq!(word_at(base + 5 * W), 0);
        assert_eq!(auxinfo, base + 6 * W);

        // the strings follow the vectors and the ELF_AUX_WORDS words
        let strings = base + W + (2 + 1 + 2 + ELF_AUX_WORDS) * W;
        assert_eq!(word_at(base + W), strings);
        assert_eq!(cstr_at(word_at(base + W)), b"init");
        assert_eq!(cstr_at(word_at(base + 2 * W)), b"-s");
        assert_eq!(cstr_at(word_at(base + 4 * W)), b"HOME=/");
        assert_eq!(word_at(base + 4 * W), strings + 8);
    }

    /// P4: random vectors copied in and laid out on a stack: what the program finds at
    /// `argc`, `argv` and `envp` is what the caller passed.
    #[test]
    fn the_new_stack_holds_the_caller_s_vectors() {
        let _fx = Fx::new();
        let mut rng = Rng(0xa595);
        for _ in 0..400 {
            let mut some = |most: u64| -> Vec<Vec<u8>> {
                let n = rng.below(most) as usize;
                (0..n)
                    .map(|_| {
                        let len = rng.below(24) as usize;
                        rng.bytes(len).iter().map(|b| b | 1).collect()
                    })
                    .collect()
            };
            let (argv, envp) = (some(9), some(9));
            let mut args = ExecArgs::new().unwrap();
            for (vector, n) in [(&argv, 0), (&envp, 1)] {
                let strings: Vec<&[u8]> = vector.iter().map(Vec::as_slice).collect();
                let at = User::new().vector(&strings);
                let got = copy_strings(at, &mut args.buf, &mut args.dp).unwrap();
                *[&mut args.argc, &mut args.envc][n] = got;
            }
            assert_eq!((args.argc, args.envc), (argv.len(), envp.len()));

            let mut arginfo = PsStrings {
                ps_nargvstr: args.argc as i32,
                ps_nenvstr: args.envc as i32,
                ..PsStrings::default()
            };
            let stack = UBUF;
            let auxinfo = copyargs(&mut arginfo, stack, &args.buf).unwrap();
            assert_eq!(word_at(stack), argv.len());
            let vector = |mut at: usize| {
                let mut v = Vec::new();
                while word_at(at) != 0 {
                    v.push(cstr_at(word_at(at)));
                    at += W;
                }
                (v, at + W)
            };
            let (got, end) = vector(stack + W);
            assert_eq!((got, arginfo.ps_argvstr), (argv, stack + W));
            assert_eq!(arginfo.ps_envstr, end);
            let (got, end) = vector(end);
            assert_eq!((got, auxinfo), (envp, end));
        }
    }

    /// The largest header a format reads, `init_exec`'s, holds each format's.
    #[test]
    fn the_header_is_large_enough_for_every_format() {
        assert_eq!(EXEC_MAXHDRSZ, 132);
        assert_eq!(EXEC_MAXHDRSZ, Script::HDRSZ.max(Elf64::HDRSZ));
        let _fx = Fx::new();
        let pack = ExecPackage::<TestGlue>::new(b"x", exec_header().unwrap());
        assert_eq!(pack.ep_hdr.len(), EXEC_MAXHDRSZ);
        assert!(pack.hdr().is_empty());
    }

    /// The process's `comm` is the path's last component; a script's is its interpreter's.
    #[test]
    fn exec_comm_is_the_last_component() {
        let fx = Fx::new();
        set_contents(F, &static_pie().bytes());
        set_contents(B, &static_pie().bytes());
        for (path, comm) in [(&b"/f"[..], &b"f"[..]), (b"/a/b", b"b"), (b"a/./b", b"b")] {
            let mut pack = ExecPackage::new(path, exec_header().unwrap());
            let mut nd = nid(fx.p, path);
            assert_eq!(check_exec(fx.p, &mut pack, &mut nd), Ok(()));
            assert_eq!(nd.ni_cnd.name_rest(), comm);
        }
    }

    /// `/f` checked under `change`: the error, after which nothing is held.
    fn refused(fx: &Fx, path: &[u8]) -> Errno {
        let (counts, files) = (testfs::usecounts(), fx.nfiles());
        let _ = (testfs::take_ops(), testfs::last_close());
        let mut pack = ExecPackage::new(path, exec_header().unwrap());
        let mut nd = nid(fx.p, path);
        let error = check_exec(fx.p, &mut pack, &mut nd).unwrap_err();
        assert!(pack.ep_vp.is_none() && pack.ep_vmcmds.is_empty());
        assert!(!testfs::any_locked());
        drop(nd);
        assert_eq!(testfs::usecounts(), counts, "{error:?}");
        assert_eq!(fx.nfiles(), files);
        // it was closed if, and only if, it was opened (row 644's rule)
        let opened = testfs::take_ops().iter().any(|op| op.op == "open");
        assert_eq!(testfs::last_close().is_some(), opened, "{error:?}");
        error
    }

    /// `check_exec`'s checks, in the C's order: each refused with everything before it right
    /// and everything after it wrong too.
    #[test]
    fn check_exec_refuses_in_the_c_s_order() {
        let fx = Fx::new();
        let pr = fx.p.process();
        assert_eq!(refused(&fx, b"/nosuch"), Errno::ENOENT);
        assert_eq!(refused(&fx, b"/a"), Errno::EACCES, "a directory");
        assert_eq!(refused(&fx, b"/s"), Errno::EACCES, "a socket");

        // From the last check to the first: what is broken stays broken, so each errno is
        // the first broken check's.
        // the header: 'x' bytes are no format
        assert_eq!(refused(&fx, b"/f"), Errno::ENOEXEC);
        // VOP_OPEN
        let eio = |on: bool| {
            if on {
                testfs::set_open_error(Errno::EIO, None);
            }
        };
        eio(true);
        let _ = testfs::take_ops();
        let mut pack = ExecPackage::new(b"/f", exec_header().unwrap());
        let mut nd = nid(fx.p, b"/f");
        assert_eq!(check_exec(fx.p, &mut pack, &mut nd), Err(Errno::EIO));
        assert!(!testfs::any_locked());
        drop((nd, pack));
        // no x bit at all, root too; VOP_OPEN is not reached
        set_attr(0o644, 0);
        eio(true);
        assert_eq!(refused(&fx, b"/f"), Errno::EACCES);
        // VOP_ACCESS
        testfs::set_deny_mode(VEXEC);
        assert_eq!(refused(&fx, b"/f"), Errno::EACCES);
        // a set-id program for a process with execpromises
        set_attr(0o4755, 0);
        testfs::set_deny_mode(0);
        pr.ps_flags.fetch_or(PS_EXECPLEDGE, Ordering::Relaxed);
        assert_eq!(refused(&fx, b"/f"), Errno::EACCES);
        pr.ps_flags.fetch_and(!PS_EXECPLEDGE, Ordering::Relaxed);
        eio(true);
        assert_eq!(
            refused_open(&fx),
            Errno::EIO,
            "the last word is VOP_OPEN's again"
        );
        // MNT_NOEXEC
        let mp = testfs::vnode_of(F).and_then(Vnode::mount).unwrap();
        mp.flag_set(MNT_NOEXEC);
        assert_eq!(refused(&fx, b"/f"), Errno::EACCES);
        mp.flag_clr(MNT_NOEXEC);
        // namei's own refusal: an unveiled process
        testfs::unveil(fx.p, b"/f", b"rwc");
        assert_eq!(refused(&fx, b"/f"), Errno::EACCES);
        unveil_destroy(pr);
        testfs::unveil(fx.p, b"/a", b"rwxc");
        assert_eq!(refused(&fx, b"/f"), Errno::ENOENT);
        unveil_destroy(pr);
    }

    /// [`refused`] for `/f` when `VOP_OPEN` itself fails (the double notes the call, nothing
    /// to close).
    fn refused_open(fx: &Fx) -> Errno {
        let counts = testfs::usecounts();
        let mut pack = ExecPackage::new(b"/f", exec_header().unwrap());
        let mut nd = nid(fx.p, b"/f");
        let error = check_exec(fx.p, &mut pack, &mut nd).unwrap_err();
        assert_eq!(testfs::last_close(), None);
        drop(nd);
        assert_eq!(testfs::usecounts(), counts);
        error
    }

    /// The checks behind the formats': a file open for writing, the entry point, the data
    /// limit; and what a program that passes leaves in the package.
    #[test]
    fn check_exec_checks_the_image() {
        let fx = Fx::new();
        let mut image = static_pie();
        set_contents(F, &image.bytes());

        // open for writing, by somebody who holds it: a file that is not a program's text yet,
        // since a text with a writer is `DIAGNOSTIC`'s panic
        let root = crate::fs::init::rootvnode::<TestGlue>().and_then(Vnode::mount);
        let vp = testfs::vget_node(root.unwrap(), F).unwrap();
        let _ = vop_unlock(vp);
        assert_eq!(vp.flag() & crate::fs::vnode::VTEXT, 0);
        vp.set_writecount(1);
        assert_eq!(refused(&fx, b"/f"), Errno::ETXTBSY);
        vp.set_writecount(0);
        vrele(vp);

        let counts = testfs::usecounts();
        {
            let mut pack = ExecPackage::new(b"/f", exec_header().unwrap());
            let mut nd = nid(fx.p, b"/f");
            assert_eq!(check_exec(fx.p, &mut pack, &mut nd), Ok(()));
            let vp = pack.ep_vp.as_ref().map(OpenVnode::vp).unwrap();
            assert!(vp.flag() & crate::fs::vnode::VTEXT != 0);
            assert!(!testfs::any_locked());
            assert_eq!(pack.ep_hdrvalid, EXEC_MAXHDRSZ);
            assert_eq!(pack.hdr(), &image.bytes()[..EXEC_MAXHDRSZ]);
            // the real path of an absolute path needs no current directory
            assert_eq!(nd.ni_cnd.cn_rpi, 2);
            assert_eq!(&nd.ni_cnd.rpbuf().unwrap()[..3], b"/f\0");
        }
        assert_eq!(testfs::usecounts(), counts);
        // a relative path's starts at the current directory's
        {
            let mut pack = ExecPackage::new(b"./f", exec_header().unwrap());
            let mut nd = nid(fx.p, b"./f");
            assert_eq!(check_exec(fx.p, &mut pack, &mut nd), Ok(()));
            let rp = nd.ni_cnd.rpbuf().unwrap();
            let len = rp.iter().position(|&c| c == 0).unwrap();
            assert_eq!(&rp[..len], b"/f", "{}", String::from_utf8_lossy(&rp[..len]));
        }

        fx.limit(RLIMIT_DATA, 0x22ff);
        assert_eq!(refused(&fx, b"/f"), Errno::ENOMEM);
        fx.limit(RLIMIT_DATA, 0x2300);
        let mut pack = ExecPackage::new(b"/f", exec_header().unwrap());
        let mut nd = nid(fx.p, b"/f");
        assert_eq!(check_exec(fx.p, &mut pack, &mut nd), Ok(()));
        drop((pack, nd));

        // an entry point past the user's addresses; the text limit answers before it
        image.e_entry = VM_MAXUSER_ADDRESS as u64 * 2;
        set_contents(F, &image.bytes());
        assert_eq!(refused(&fx, b"/f"), Errno::ENOEXEC);
        fx.limit(RLIMIT_DATA, 0x22ff);
        assert_eq!(refused(&fx, b"/f"), Errno::ENOMEM);
        // a file shorter than any header
        set_contents(F, b"#");
        assert_eq!(refused(&fx, b"/f"), Errno::ENOEXEC);
        set_contents(F, b"");
        assert_eq!(refused(&fx, b"/f"), Errno::ENOEXEC);
        // MNT_NOSUID takes the set-id bits off, it does not refuse
        fx.limit(RLIMIT_DATA, 0x2300);
        set_contents(F, &static_pie().bytes());
        set_attr(0o6755, 42);
        let mp = testfs::vnode_of(F).and_then(Vnode::mount).unwrap();
        for (flag, bits) in [(0, VSUID | VSGID), (MNT_NOSUID, 0)] {
            mp.flag_set(flag);
            let mut pack = ExecPackage::new(b"/f", exec_header().unwrap());
            let mut nd = nid(fx.p, b"/f");
            assert_eq!(check_exec(fx.p, &mut pack, &mut nd), Ok(()));
            assert_eq!(pack.ep_vap.va_mode & (VSUID | VSGID), bits);
            mp.flag_clr(flag);
        }
    }

    /// Every failure of `execve` before its point of no return: the errno, with the vnodes,
    /// the descriptors, the argument buffer's pages and `malloc(9)`'s blocks as they were and
    /// the process free to go on.
    #[test]
    fn a_failed_exec_leaves_the_old_image_whole() {
        let fx = Fx::new();
        let pr = fx.p.process();
        set_contents(F, &static_pie().bytes());
        set_contents(B, b"#!/f\n");
        let f = up(0, b"/f");
        let script = up(1, b"/a/b");
        let nosuch = up(2, b"/nosuch");
        let mut u = User::new();
        let argv = u.vector(&[b"f", b"-x"]);
        let none = u.vector(&[]);
        // 185 strings of 1,501 bytes: over ARG_MAX (512 KiB) as arguments and environment both
        let mut many = vec![u.str(&[b'a'; 1500]); 185];
        many.push(0);
        let big = u.words(&many);
        let null = UserPtr::<usize>::new(0);
        let wild = UserPtr::<usize>::new(0x10);

        let state = || {
            let ty = [M_EXEC, M_TEMP].map(testutil::malloc_out);
            let flags = pr.ps_flags.load(Ordering::Relaxed);
            let held = (testfs::usecounts(), fx.nfiles(), testutil::pages_out(), ty);
            (held, flags, pr.ps_single.get().is_null())
        };
        let before = state();
        let cases: [(&str, UserPtr<u8>, UserPtr<usize>, UserPtr<usize>, Errno); 9] = [
            ("no path", UserPtr::new(0), argv, null, Errno::EFAULT),
            ("no file", nosuch, argv, null, Errno::ENOENT),
            ("no argv", f, null, null, Errno::EFAULT),
            ("a wild argv", f, wild, null, Errno::EFAULT),
            ("an empty argv", f, none, null, Errno::EINVAL),
            ("a wild envp", f, argv, wild, Errno::EFAULT),
            ("too much", f, big, big, Errno::E2BIG),
            ("a script's too much", script, big, big, Errno::E2BIG),
            ("a script's wild envp", script, argv, wild, Errno::EFAULT),
        ];
        for (what, path, argv, envp, error) in cases {
            assert_eq!(execve(fx.p, path, argv, envp), Err(error), "{what}");
            assert_eq!(state(), before, "{what}");
            assert!(!testfs::any_locked(), "{what}");
        }
        // the arguments have to fit the stack's limit: ENOMEM
        fx.limit(RLIMIT_STACK, 4096);
        let once = execve(fx.p, f, big, null);
        assert_eq!((once, state()), (Err(Errno::ENOMEM), before));
        // no memory for the arguments: ENOMEM, and still nothing kept
        testutil::fail_pages(0, 1);
        let once = execve(fx.p, f, argv, null);
        assert_eq!((once, state()), (Err(Errno::ENOMEM), before));
    }

    /// `prepare`'s arguments for a script: the interpreter, its argument, the script's name,
    /// the caller's without its `argv[0]`; the script alone may be started with none.
    #[test]
    fn a_script_s_arguments_come_first() {
        let fx = Fx::new();
        set_contents(F, &static_pie().bytes());
        let mut u = User::new();
        let argv = u.vector(&[b"script", b"one", b"two"]);
        let envp = u.vector(&[b"A=b"]);
        for (line, deny, want) in [
            (
                &b"#!/f -e x\n"[..],
                0,
                &b"/f\0-e x\0/a/b\0one\0two\0A=b\0"[..],
            ),
            (b"#!/f\n", 0, b"/f\0/a/b\0one\0two\0A=b\0"),
            (
                b"#!/f\n",
                crate::fs::vnode::VREAD,
                b"/f\0/dev/fd/0\0one\0two\0A=b\0",
            ),
        ] {
            set_contents(B, line);
            testfs::set_deny_mode(deny);
            let mut pack = ExecPackage::new(b"/a/b", exec_header().unwrap());
            let mut nd = nid(fx.p, b"/a/b");
            let prep = prepare(fx.p, &mut pack, &mut nd, argv, envp).unwrap();
            assert_eq!(&prep.args.buf[..prep.args.dp], want);
            let argc = want.iter().filter(|&&c| c == 0).count() - 1;
            assert_eq!((prep.args.argc, prep.args.envc), (argc, 1));
            // the stack the arguments take, aligned, with the gap below its top
            assert!(prep.len.is_multiple_of(16) && prep.sgap.is_multiple_of(16));
            assert!(prep.sgap <= 4096 && pack.ep_ssize == prep.len);
            let words = argc + 1 + 2 + ELF_AUX_WORDS;
            let least = words * W + 8 + want.len() + PATH_MAX + size_of::<PsStrings>();
            assert!((least..least + 4096 + 48).contains(&prep.len));
        }
    }

    /// `ExecTurn`: the process is in an exec and single-threaded while it lives, and its drop
    /// gives both back; given up, neither.
    #[test]
    fn the_turn_marks_the_process() {
        let fx = Fx::new();
        let pr = fx.p.process();
        let inexec = || pr.ps_flags.load(Ordering::Relaxed) & PS_INEXEC != 0;
        assert!(!inexec() && pr.ps_single.get().is_null());
        let turn = ExecTurn::take(fx.p).ok().unwrap();
        assert!(inexec() && ptr::eq(pr.ps_single.get(), fx.p));
        drop(turn);
        assert!(!inexec() && pr.ps_single.get().is_null());
        ExecTurn::take(fx.p).ok().unwrap().abandon();
        assert!(inexec() && ptr::eq(pr.ps_single.get(), fx.p));
    }

    /// Past the point of no return there is no errno: the host's few user pages hold no new
    /// stack, so the exec dies copying the arguments, with the old address space gone, the
    /// new one emptied, everything the exec held given back, and the turn kept for `exit1`.
    #[test]
    fn an_exec_that_dies_leaves_nothing_behind() {
        let fx = Fx::with_vm();
        let pr = fx.p.process();
        // no segment whose bytes are copied to the user before the arguments are
        let mut image = static_pie();
        image
            .phdrs
            .retain(|pp| pp.p_type != sysdefs::proc::exec_elf::PT_OPENBSD_RANDOMIZE);
        image.phdrs[3].p_offset = 0x2000;
        image.phdrs[3].p_filesz = 0;
        set_contents(F, &image.bytes());
        set_contents(B, b"#!/f\n");
        testfs::set_deny_mode(crate::fs::vnode::VREAD); // the script is a descriptor
        let path = up(0, b"/a/b");
        let argv = User::new().vector(&[b"b"]);
        let (counts, pages) = (testfs::usecounts(), testutil::pages_out());
        let held = [M_EXEC, M_TEMP].map(testutil::malloc_out);

        assert_eq!(
            execve(fx.p, path, argv, UserPtr::new(0)),
            Ok(Err(Dead)),
            "no errno for the old image"
        );
        assert_eq!([M_EXEC, M_TEMP].map(testutil::malloc_out), held);
        assert_eq!(testutil::pages_out(), pages);
        assert!(!testfs::any_locked());
        assert!(pr.ps_flags.load(Ordering::Relaxed) & PS_INEXEC != 0);
        // the script's descriptor is exit1's to close, the program is closed
        assert_eq!(fx.nfiles(), 1);
        let now = testfs::usecounts();
        assert_eq!((now[B], now[F]), (counts[B] + 1, counts[F]));
        let g = fx.vm().vm_map.lock_read();
        assert_eq!(
            g.state()
                .addr
                .iter()
                .filter(|e| e.start() < e.end())
                .count(),
            0
        );
    }

    /// What `reset_process` leaves in the process.
    #[test]
    fn the_old_image_s_state_is_reset() {
        let fx = Fx::new();
        let pr = fx.p.process();
        set_contents(F, &static_pie().bytes());
        let counts = testfs::usecounts();
        // a descriptor closed on exec
        let mut g = fdplock(fx.p.fd());
        let (fp, fd) = falloc(fx.p, &mut g).unwrap();
        fdinsert(&mut g, fd, UF_EXCLOSE, &fp);
        fdpunlock(g);
        let _ = fp.frele(Some(fx.p));
        assert_eq!(fx.nfiles(), 1);
        pr.ps_kbind_addr.set(5);
        pr.ps_kbind_cookie.set(6);
        pr.ps_acflag.set(AFORK | 0x40);
        pr.ps_iflags.set(PSI_NOBTCFI | PSI_PROFILE | PSI_WXNEEDED);
        pr.ps_sigcookie.set(0);
        testfs::unveil(fx.p, b"/f", b"x"); // before the pledge, which does not cover it
        pr.ps_pledge.store(PLEDGE_EXEC, Ordering::Relaxed);
        fx.p.p_pledge.set(Some(PLEDGE_EXEC));
        pr.ps_flags
            .fetch_or(PS_PLEDGE | PS_SUGIDEXEC, Ordering::Relaxed);
        pr.ps_uvdone.set(true);

        let run = |flags: u32| {
            let mut pack = ExecPackage::new(b"/f", exec_header().unwrap());
            let mut nd = nid(fx.p, b"/f");
            assert_eq!(check_exec(fx.p, &mut pack, &mut nd), Ok(()));
            pack.ep_flags |= flags;
            reset_process(fx.p, &mut pack, &nd);
            assert!(pack.ep_pin.pins.is_none(), "the process's now");
        };
        run(EXEC_WXNEEDED);
        assert_eq!(fx.nfiles(), 0);
        assert_eq!(&pr.comm()[..], b"f");
        assert_eq!((pr.ps_kbind_addr.get(), pr.ps_kbind_cookie.get()), (0, 0));
        assert_eq!(pr.ps_acflag.get(), 0x40);
        assert_eq!(pr.ps_iflags.get(), PSI_WXNEEDED);
        assert!(pr.ps_sigcookie.get() != 0);
        assert_eq!(pr.ps_pin.read().npins(), 198);
        // the text vnode is referenced, once however many execs of it
        assert!(ptr::eq(
            pr.textvp.get().unwrap(),
            testfs::vnode_of(F).unwrap()
        ));
        assert_eq!(testfs::usecounts()[F], counts[F] + 1);
        let flags = pr.ps_flags.load(Ordering::Relaxed);
        assert_eq!(flags & (PS_EXEC | PS_PLEDGE | PS_SUGIDEXEC), PS_EXEC);
        assert_eq!(
            (fx.p.p_pledge.get(), pr.ps_pledge.load(Ordering::Relaxed)),
            (None, 0)
        );
        assert!(!pr.ps_uvdone.get() && !pr.ps_uvactive.get());
        let root = testfs::vnode_of(testfs::ROOT).unwrap();
        assert_eq!(root.uvcount(), 0);

        // execpromises become the promises, and what was unveiled stays
        testfs::unveil(fx.p, b"/f", b"x");
        pr.ps_uvdone.set(true);
        let execpromises = PLEDGE_EXEC | PLEDGE_STDIO;
        pr.ps_execpledge.set(execpromises);
        pr.ps_flags.fetch_or(PS_EXECPLEDGE, Ordering::Relaxed);
        run(EXEC_NOBTCFI | EXEC_PROFILE);
        assert_eq!(pr.ps_iflags.get(), PSI_NOBTCFI | PSI_PROFILE);
        assert_eq!(testfs::usecounts()[F], counts[F] + 1);
        assert_eq!(
            (fx.p.p_pledge.get(), pr.ps_pledge.load(Ordering::Relaxed)),
            (Some(execpromises), execpromises)
        );
        assert!(pr.ps_flags.load(Ordering::Relaxed) & PS_PLEDGE != 0);
        assert!(pr.ps_uvdone.get() && pr.ps_uvactive.get());
        assert_eq!(root.uvcount(), 1);
        unveil_destroy(pr);
        pr.ps_uvdone.set(false);

        // mismatched ids mark the exec, each pair on its own
        let ids: [fn(&mut Ucred); 4] = [
            |c| c.cr_ruid.set(1),
            |c| c.cr_svuid.set(1),
            |c| c.cr_rgid.set(1),
            |c| c.cr_svgid.set(1),
        ];
        for (i, mismatch) in ids.into_iter().enumerate() {
            let mut cred = Ucred::new();
            mismatch(&mut cred);
            drop(fx.p.set_cred(CredRef::new(cred)));
            run(0);
            let flags = pr.ps_flags.load(Ordering::Relaxed);
            assert!(flags & PS_SUGIDEXEC != 0, "pair {i}");
            drop(fx.p.set_cred(CredRef::new(Ucred::new())));
            run(0);
            assert_eq!(pr.ps_flags.load(Ordering::Relaxed) & PS_SUGIDEXEC, 0);
        }
    }

    /// `(uid, gid, svuid, svgid)` of the running thread's credentials.
    fn ids(p: &Thread<TestGlue>) -> (u32, u32, u32, u32) {
        let c = p.ucred();
        (
            c.cr_uid.get(),
            c.cr_gid.get(),
            c.cr_svuid.get(),
            c.cr_svgid.get(),
        )
    }

    /// The set-id bits: the effective and saved ids are the file's, the real ones stay, the
    /// process is marked and its new credentials are the thread's; not for a program without
    /// them, nor for a traced process.
    #[test]
    fn a_set_id_program_changes_the_ids() {
        let fx = Fx::new();
        let pr = fx.p.process();
        let mut caller = Ucred::new();
        for id in [
            &mut caller.cr_uid,
            &mut caller.cr_ruid,
            &mut caller.cr_svuid,
        ] {
            id.set(1000);
        }
        for id in [
            &mut caller.cr_gid,
            &mut caller.cr_rgid,
            &mut caller.cr_svgid,
        ] {
            id.set(100);
        }
        let start = || {
            let cred = CredRef::new(caller.clone());
            drop(pr.set_ucred(cred.clone()));
            drop(fx.p.set_cred(cred));
            pr.ps_flags
                .fetch_and(!(PS_SUGID | PS_SUGIDEXEC), Ordering::Relaxed);
        };
        let marks = || pr.ps_flags.load(Ordering::Relaxed) & (PS_SUGID | PS_SUGIDEXEC);
        let mut attr = Vattr::new();
        (attr.va_uid, attr.va_gid) = (7, 8);
        let both = PS_SUGID | PS_SUGIDEXEC;
        for (mode, want, marked) in [
            (0o755, (1000, 100, 1000, 100), 0),
            (0o755 | VSUID, (7, 100, 7, 100), both),
            (0o755 | VSGID, (1000, 8, 1000, 8), both),
            (0o755 | VSUID | VSGID, (7, 8, 7, 8), both),
        ] {
            start();
            attr.va_mode = mode;
            assert_eq!(set_ids(fx.p, &attr), Ok(()));
            assert_eq!((ids(fx.p), marks()), (want, marked), "mode {mode:o}");
            assert_eq!(fx.p.ucred().cr_ruid.get(), 1000);
            assert!(!fx.p.cred_stale(), "the process's are the thread's");
        }
        // a traced process keeps its own: PS_SUGID off, as for any other program
        start();
        pr.ps_flags
            .fetch_or(PS_TRACED | PS_SUGID, Ordering::Relaxed);
        assert_eq!(set_ids(fx.p, &attr), Ok(()));
        assert_eq!((ids(fx.p), marks()), ((1000, 100, 1000, 100), 0));
        pr.ps_flags.fetch_and(!PS_TRACED, Ordering::Relaxed);
        // a program without set-id bits run with other effective ids saves them
        let mut cred = caller.clone();
        cred.cr_uid.set(5);
        drop(fx.p.set_cred(CredRef::new(cred)));
        attr.va_mode = 0o755;
        assert_eq!(set_ids(fx.p, &attr), Ok(()));
        assert_eq!(ids(fx.p), (5, 100, 5, 100));
    }

    /// `OPENBSD_BUGS` 1027, fixed: a sibling's `setresuid(2)` that lands while the exec
    /// waits is the new program's, and `PS_SUGID` goes as for any other program; the process
    /// is counted for the user its exit takes it from. The C's program has the old ids back.
    #[test]
    fn an_exec_has_the_ids_its_process_was_left_with() {
        const NOBODY: u32 = 1000;
        let fx = Fx::new();
        let (p, pr) = (fx.p, fx.p.process());
        let counted = |uid| chgproccnt::<TestGlue>(uid, 0);
        let mut attr = Vattr::new();
        attr.va_mode = 0o755;
        let root = p.ucred().cr_ruid.get();
        assert_ne!(root, NOBODY);
        chgproccnt::<TestGlue>(root, 1); // the process itself
        let base = (counted(root), counted(NOBODY));

        // Alone: the credentials are not touched.
        let word = pr.ucred_word();
        let turn = ExecTurn::take(p).ok().unwrap();
        assert_eq!(set_ids(p, &attr), Ok(()));
        drop(turn);
        assert_eq!(pr.ucred_word(), word);

        // The exec has begun, with the thread's copy of before.
        let sibling = crate::proc::thread_alloc::<TestGlue>(p.process_ref());
        drop(sibling.set_cred(pr.ucred()));
        assert_eq!(sys_setresuid(&sibling, NOBODY, NOBODY, NOBODY), Ok(()));
        assert!(p.cred_stale() && p.ucred().cr_uid.get() == root);
        let word = pr.ucred_word();
        let turn = ExecTurn::take(p).ok().unwrap();
        assert_eq!(
            p.ucred().cr_uid.get(),
            NOBODY,
            "what the file is checked with"
        );
        assert_eq!(set_ids(p, &attr), Ok(()));
        drop(turn);
        assert_eq!(pr.ucred_word(), word, "written over");
        assert_eq!(pr.ps_flags.load(Ordering::Relaxed) & PS_SUGID, 0);
        assert_eq!((counted(root), counted(NOBODY)), (base.0 - 1, base.1 + 1));
        chgproccnt::<TestGlue>(pr.ucred().cr_ruid.get(), -1);
        assert_eq!((counted(root), counted(NOBODY)), (base.0 - 1, base.1));

        // execve(2) itself takes its turn before it looks the file up.
        let cred = CredRef::new(Ucred::new());
        drop(pr.set_ucred(cred));
        assert!(p.cred_stale());
        let argv = User::new().vector(&[b"b"]);
        let path = up(0, b"/none");
        assert!(execve(p, path, argv, UserPtr::new(0)).is_err());
        assert!(!p.cred_stale());
    }

    /// `OPENBSD_BUGS` 1044, fixed: a sibling's `pledge(2)` without "exec" that lands
    /// while the exec waits ends it as one that came first: `SIGABRT`, or `ENOSYS` in "error"
    /// mode. The C looks the file up and runs it, with no promises left. With the promises
    /// unchanged, or none, the exec goes on to the file, which is not there.
    ///
    /// Killed, the thread finds the signal on its way out: a sibling, which could be there first
    /// and take it, is still stopped.
    #[test]
    fn an_exec_is_held_to_the_promises_its_process_was_left_with() {
        const HELD: u64 = PLEDGE_STDIO | PLEDGE_EXEC;
        // The promises of when the call started, those the sibling leaves, and then what the
        // exec answers, the thread's own copy and whether the process is killed.
        let cases = [
            (None, None, Errno::ENOENT, None, false),
            (Some(HELD), None, Errno::ENOENT, Some(HELD), false),
            (Some(HELD), Some(HELD), Errno::ENOENT, Some(HELD), false),
            (
                Some(HELD),
                Some(PLEDGE_STDIO),
                Errno::EPERM,
                Some(PLEDGE_STDIO),
                true,
            ),
            (
                Some(HELD | PLEDGE_ERROR),
                Some(PLEDGE_STDIO | PLEDGE_ERROR),
                Errno::ENOSYS,
                Some(PLEDGE_STDIO | PLEDGE_ERROR),
                false,
            ),
            // The process's first pledge(2): its call was older than any promise.
            (
                None,
                Some(PLEDGE_STDIO),
                Errno::EPERM,
                Some(PLEDGE_STDIO),
                true,
            ),
        ];
        for (at_start, sibling_s, error, copy, killed) in cases {
            let fx = Fx::new();
            let (p, pr) = (fx.p, fx.p.process());
            testutil::pin_thread(p); // for the signal
            let abort = || {
                let sent =
                    pr.ps_siglist.load(Ordering::Relaxed) | p.p_siglist.load(Ordering::Relaxed);
                sent & sigmask(SIGABRT) != 0
            };
            if let Some(promises) = at_start {
                restrict(pr, Some(promises), None).unwrap();
                p.p_pledge.set(Some(promises)); // the system call's check
            }
            if let Some(promises) = sibling_s {
                restrict(pr, Some(promises), None).unwrap();
            }
            // A sibling stopped in a sleep, which the kill's own `single_thread_set`, inside the
            // exec's, finds stopped and the end of the exec puts back to sleep.
            let sibling = pin_static(PoolBox::leak(crate::proc::thread_alloc::<TestGlue>(
                p.process_ref(),
            )));
            sibling.p_wchan.set(1);
            sibling.set_stat(SSTOP);
            pr.ps_threads.insert_tail(&mut pr.ps_mtx.lock(), sibling);
            pr.ps_threadcnt.set(2);
            let argv = User::new().vector(&[b"b"]);
            let path = up(0, b"/none");
            let got = execve(p, path, argv, UserPtr::new(0));
            assert_eq!(got, Err(error), "{at_start:?} {sibling_s:?}");
            assert_eq!(p.p_pledge.get(), copy);
            assert_eq!(abort(), killed, "{at_start:?} {sibling_s:?}");
            // `userret` of the sibling, if it may run, and then of the thread. (`deep`: the
            // default action spares process 1, which the test's is.)
            let held = sibling.p_flag.load(Ordering::Relaxed) & P_SUSPSINGLE != 0;
            let takes = |t: Pin<&'static Thread<TestGlue>>| {
                TestGlue::set_curproc(Some(t.get_ref()));
                cursig(&t, &mut Sigctx::default(), true)
            };
            let first = if held { 0 } else { takes(sibling) };
            let then = takes(pin_static::<Thread<TestGlue>>(p));
            let want = if killed { (0, SIGABRT) } else { (0, 0) };
            assert_eq!((first, then), want, "{at_start:?} {sibling_s:?}");
            assert_eq!(held, killed, "{at_start:?} {sibling_s:?}");
            assert_eq!(pr.ps_single.get().is_null(), !killed);
            assert_eq!(pr.ps_suspendcnt.get(), 0);
            assert_eq!(sibling.stat(), if killed { SSTOP } else { SSLEEP });
            assert_eq!(pr.ps_flags.load(Ordering::Relaxed) & PS_INEXEC, 0);
        }
    }

    /// Closed (LZ's gap): a set-id program finds descriptors 0, 1 and 2 open, `/dev/null` in
    /// place of the closed ones, 0 for reading and the others for both; an open one is left
    /// alone, and a `/dev/null` that does not open is the exec's error.
    #[test]
    fn descriptors_0_to_2_are_there() {
        let fx = Fx::new();
        // 1 is the caller's
        let caller = {
            let mut g = fdplock(fx.p.fd());
            let (zero, fd0) = falloc(fx.p, &mut g).unwrap();
            let (one, fd1) = falloc(fx.p, &mut g).unwrap();
            assert_eq!((fd0, fd1), (0, 1));
            fdinsert(&mut g, fd1, 0, &one);
            let _ = fdremove(&mut g, fd0);
            let _ = closef(zero, Some(fx.p));
            fdpunlock(g);
            let at = core::ptr::from_ref::<File<_>>(&one).addr();
            let _ = one.frele(Some(fx.p));
            at
        };
        assert_eq!(fx.nfiles(), 1);
        assert_eq!(std_descriptors(fx.p), Ok(()));
        assert_eq!(fx.nfiles(), 3);
        for (fd, flags) in [(0, FREAD), (1, 0), (2, FREAD | FWRITE)] {
            let fp = fd_getfile(fx.p.fd(), fd).unwrap();
            let at = core::ptr::from_ref::<File<_>>(&fp).addr();
            assert_eq!(at == caller, fd == 1);
            if fd != 1 {
                assert_eq!(fp.f_flag.load(Ordering::SeqCst), flags.cast_unsigned());
                let vp = fp
                    .data()
                    .and_then(<TestGlue as ProcGlue>::FileGlue::vnode_of)
                    .unwrap();
                assert_eq!(vp.rdev(), TEST_NULLDEV);
                assert!(!testfs::any_locked());
            }
            let _ = fp.frele(Some(fx.p));
        }
    }

    /// `kern.stackgap_random`: 0 or a power of two no smaller than a word's alignment and
    /// under the largest stack.
    #[test]
    fn the_stack_gap_s_values() {
        let was = stackgap_random();
        assert_eq!(was, STACKGAP_RANDOM as i32);
        for (gap, ok) in [
            (0, true),
            (4, false),
            (7, false), // ALIGNBYTES itself, not a power of two
            (8, true),
            (24, false),
            (256 * 1024, true),
            (-1, false),
            (i32::MIN, false),
            (i32::MAX, false),
        ] {
            let got = set_stackgap_random(gap);
            assert_eq!(got.is_ok(), ok, "{gap}");
            assert!(ok || got == Err(Errno::EINVAL));
            assert!(!ok || stackgap_random() == gap);
        }
        if let Ok(most) = i32::try_from(MAXSSIZ) {
            assert_eq!(set_stackgap_random(most), Err(Errno::EINVAL));
        }
        assert_eq!(set_stackgap_random(was), Ok(()));
    }
}
/* </TESTS> */

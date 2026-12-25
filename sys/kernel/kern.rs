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
 * Copyright (c) 1986, 1989, 1991, 1993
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
 *	@(#)proc.h	8.8 (Berkeley) 1/21/94
 */

/*
 * Copyright (c) 1982, 1986, 1989, 1991, 1993
 *	The Regents of the University of California.  All rights reserved.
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
 *	@(#)kern_proc.c	8.4 (Berkeley) 1/4/94
 */

/*
 * Copyright (c) 1995 Christopher G. Demetriou.  All rights reserved.
 * Copyright (c) 1982, 1986, 1989, 1991, 1992, 1993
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
 *	@(#)init_main.c	8.9 (Berkeley) 1/21/94
 */

/*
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
 *	@(#)kern_descrip.c	8.6 (Berkeley) 4/19/94
 */

/*
 * Copyright (c) 1982, 1986, 1989, 1993
 *	The Regents of the University of California.  All rights reserved.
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
 *	@(#)file.h	8.2 (Berkeley) 8/20/94
 */
/* </LICENSES> */

/* <CODE> */
//! The kernel's processes and open files: [`Kern`], the one glue the kernel that boots
//! instantiates `kernel::proc` ([`ProcGlue`]) and `kernel::file` ([`FileGlue`]) with, the
//! tables they live in, and process 0 (`proc0`, `process0`, `pgrp0`, `session0`,
//! `sigacts0`).
//!
//! Upstream: sys/sys/proc.h @ 3ce1f3f79392
//! Upstream: sys/kern/kern_proc.c @ 3ce1f3f79392
//! Upstream: sys/kern/init_main.c @ 3ce1f3f79392
//! Upstream: sys/kern/kern_descrip.c @ 3ce1f3f79392
//! Upstream: sys/sys/file.h @ 3ce1f3f79392
//! LZ: sys/sys/proc.rs@3c62ede68802
//! LZ: sys/kern/kern_proc.rs@3c62ede68802
//! LZ: sys/kern/init_main.rs@3c62ede68802
//! LZ: sys/kern/kern_descrip.rs@3c62ede68802
//! LZ: sys/sys/file.rs@3c62ede68802
//!
//! Every function of the process, descriptor and network code takes the glue as a parameter,
//! so that a host test brings its own (`kernel::testutil`'s macros): lists of its own, a
//! `curproc` of its own, a copy it can make fail. This module is the other side: what those
//! hooks are when the kernel runs. The traits' defaults say the rest.
//!
//! ## Deviations
//! - Under QEMU (feature `qemu`) init's exit ends the run with init's status, the smokes'
//!   criterion, after `init exited with status ...`; the C panics, and so does this without
//!   the feature.
//!
//! ## Redesign
//! - N9.8: the glue was `bsd`'s (`kern/proc_glue.rs`'s `BsdProcGlue` and
//!   `kern/kern_descrip.rs`'s `BsdFileGlue`, two rows of `bridges.toml`) while what a process
//!   and a file point at was `bsd`'s. Nothing they call is any more, so one type implements
//!   both here, and `bsd`'s names are aliases of it for the files it still has.
//! - LZ's `PROC0`, `PROCESS0`, `PGRP0`, `SESSION0` and `SIGACTS0` were `init_main.rs`'s, and
//!   `ALLPROCESS`, `ALLPROC`, the hash tables and the pools statics of `kern_proc.rs` one by
//!   one: they are this file's statics, the lists one [`ProcTables`].
//! - With the doubles (a host test, `bsd`'s among them, or a bench) the tables are each
//!   thread's own, made at its first use: tests run side by side and none sees another's
//!   processes ([`proc_test_reset`], [`file_test_reset`]).

use core::pin::Pin;
use core::ptr;
use core::sync::atomic::Ordering;

use hal::mem::pool::PoolArc;

use sysdefs::sig::signal::SIGPIPE;

use crate::assert::kpanic;
use crate::base::log::LOG_ERR;
use crate::base::reboot::COLD;
use crate::file::event::KqRef;
use crate::file::pipe::PipeEnd;
use crate::file::{FileData, FileGlue, FileOps, FileTables, NUMFILES};
use crate::fs::subr::VfsTables;
use crate::fs::vnode::Vnode;
use crate::net::domain::NetTables;
use crate::net::socket::SocketRef;
use crate::proc::{
    Pgrp, PgrpRef, ProcGlue, ProcTables, Process, ProcessRef, Session, StaticOrPooled, Thread,
    curproc_pin,
};
use crate::sched::SchedTables;
use crate::sig::{Sigacts, SignalType, ptsignal};
use crate::vm::map::Vmspace;

/// The glue of the kernel's own processes and open files.
pub struct Kern;

crate::proc_glue_links!(Kern);
crate::file_glue_links!(Kern);
crate::ufs_glue_links!(Kern);

/// `proc0`: process slot for swapper (process 0's `static` thread, P4).
pub static PROC0: Thread<Kern> = Thread::new_static(&PROCESS0);
/// `process0`: process slot for kernel threads (a `static`, P4).
pub static PROCESS0: Process<Kern> = Process::new(0);
/// `sigacts0`: process 0's signal actions.
pub static SIGACTS0: Sigacts = Sigacts::new_static(&PROCESS0.ps_mtx);
/// `pgrp0`.
pub static PGRP0: Pgrp<Kern> = Pgrp::new();
/// `session0`.
pub static SESSION0: Session<Kern> = Session::new();

/// `allprocess`, `zombprocess`, `allproc`, the hash tables and the pools.
#[cfg(not(any(test, feature = "doubles")))]
static PROC_TABLES: ProcTables<Kern> = ProcTables::new();
/// The scheduler's queues and CPUs.
#[cfg(not(any(test, feature = "doubles")))]
static SCHED_TABLES: SchedTables<Kern> = SchedTables::new();
/// `filehead`, `fhdlk` and the descriptors' pools.
#[cfg(not(any(test, feature = "doubles")))]
static FILE_TABLES: FileTables<Kern> = FileTables::new(hal::cpu::intr::IPL_MPFLOOR, &NUMFILES);
/// The domains, the socket pools and the protocol timeouts.
static NET_TABLES: NetTables<Kern> = NetTables::new();
/// The vnode table, the mounts, the special-device aliases, the syncer's wheel, the
/// operations registry and the device switch.
pub static VFS_TABLES: VfsTables<Kern> = VfsTables::new();

#[cfg(any(test, feature = "doubles"))]
std::thread_local! {
    /// Each host thread's own process tables ([`proc_test_reset`] makes fresh ones).
    static TEST_PROC: core::cell::Cell<&'static ProcTables<Kern>> =
        core::cell::Cell::new(leaked(ProcTables::new()));
    /// Each host thread's own scheduler tables, made at its first use with the state of the
    /// thread's CPU (a host thread is a CPU of its own, `hal::cpu`).
    static TEST_SCHED: core::cell::Cell<Option<&'static SchedTables<Kern>>> =
        const { core::cell::Cell::new(None) };
    /// Each host thread's own open files ([`file_test_reset`] makes fresh ones).
    static TEST_FILE: core::cell::Cell<&'static FileTables<Kern>> =
        core::cell::Cell::new(leaked(FileTables::new(0, &NUMFILES)));
}

impl ProcGlue for Kern {
    type FileGlue = Kern;
    crate::proc_glue_link_types!();

    fn tables() -> &'static ProcTables<Self> {
        #[cfg(not(any(test, feature = "doubles")))]
        {
            &PROC_TABLES
        }
        #[cfg(any(test, feature = "doubles"))]
        {
            TEST_PROC.with(core::cell::Cell::get)
        }
    }

    fn sched() -> &'static SchedTables<Self> {
        #[cfg(not(any(test, feature = "doubles")))]
        {
            &SCHED_TABLES
        }
        #[cfg(any(test, feature = "doubles"))]
        {
            if let Some(t) = TEST_SCHED.with(core::cell::Cell::get) {
                return t;
            }
            let t = leaked(SchedTables::new());
            TEST_SCHED.with(|c| c.set(Some(t)));
            crate::sched::sched_cpu_join::<Kern>(hal::cpu::cpu_number());
            t
        }
    }

    fn cold() -> bool {
        COLD.load(Ordering::Relaxed) || hal::cpu::panicking()
    }

    fn with_curproc<R>(f: impl FnOnce(Option<&Thread<Self>>) -> R) -> R {
        hal::cpu::thread::try_with_current::<Thread<Self>, R>(|p| f(p.map(Pin::get_ref)))
    }

    fn process_ref(pr: &Process<Self>) -> ProcessRef<Self> {
        if ptr::eq(pr, &raw const PROCESS0) {
            return StaticOrPooled::Static(&PROCESS0);
        }
        match PoolArc::from_ref(pr) {
            Some(a) => StaticOrPooled::Pooled(a),
            None => kpanic(format_args!("process_ref: not a process")),
        }
    }

    /// The thread's own slot, which the running thread alone reads.
    #[inline]
    fn with_user_vmspace<R>(p: &Thread<Self>, f: impl FnOnce(Option<&Vmspace>) -> R) -> R {
        p.with_vmspace(f)
    }

    fn log(level: i32, args: core::fmt::Arguments<'_>) {
        crate::base::prf::log(level, args);
    }

    /// The thread of a write or of a broken promise is the running one: a `uio` names
    /// `curproc` or nobody, and `pledge(2)`'s checks are the thread's own.
    fn thread_pin(p: &Thread<Self>) -> Option<Pin<&Thread<Self>>> {
        Some(curproc_pin(p))
    }

    /// Under QEMU init's exit ends the run: the smokes' criterion. The C panics, as it has
    /// nothing to run, and so does the trait's own.
    #[cfg(feature = "qemu")]
    fn init_exited(xexit: i32, xsig: i32) -> ! {
        use hal::cpu::qemu::{ExitStatus, exit};
        crate::base::prf::printf(format_args!(
            "init exited with status {xexit} (signal {xsig})\n"
        ));
        exit(if xexit == 0 && xsig == 0 {
            ExitStatus::Success
        } else {
            ExitStatus::Failure
        })
    }

    fn pgrp_ref(pg: &Pgrp<Self>) -> PgrpRef<Self> {
        if ptr::eq(pg, &raw const PGRP0) {
            return StaticOrPooled::Static(&PGRP0);
        }
        match PoolArc::from_ref(pg) {
            Some(a) => StaticOrPooled::Pooled(a),
            None => kpanic(format_args!("pgrp_ref: not a group")),
        }
    }
}

impl FileGlue for Kern {
    type Proc = Kern;
    type Data = FileData<Kern>;
    type FileList = FileListLink;
    type InodeHash = InodeHashLink;
    type DqHash = DqHashLink;
    type DqFree = DqFreeLink;

    fn tables() -> &'static FileTables<Self> {
        #[cfg(not(any(test, feature = "doubles")))]
        {
            &FILE_TABLES
        }
        #[cfg(any(test, feature = "doubles"))]
        {
            TEST_FILE.with(core::cell::Cell::get)
        }
    }

    fn tablefull(tab: &str) {
        crate::base::prf::log(LOG_ERR, format_args!("{tab}: table is full\n"));
    }

    fn kqueue_file(kq: KqRef<Kern>) -> (&'static dyn FileOps<Self>, FileData<Kern>) {
        FileData::kqueue_file(kq)
    }

    fn vnode_file(vp: &'static Vnode<Kern>) -> (&'static dyn FileOps<Self>, FileData<Kern>) {
        FileData::vnode_file(vp)
    }

    fn pipe_file(end: PipeEnd<Kern>) -> (&'static dyn FileOps<Self>, FileData<Kern>) {
        FileData::pipe_file(end)
    }

    fn socket_file(so: SocketRef<Kern>) -> (&'static dyn FileOps<Self>, FileData<Kern>) {
        FileData::socket_file(so)
    }

    fn kqueue_of(d: &FileData<Kern>) -> Option<&KqRef<Kern>> {
        d.kqueue()
    }

    fn pipe_of(d: &FileData<Kern>) -> Option<&PipeEnd<Kern>> {
        d.pipe()
    }

    fn vnode_of(d: &FileData<Kern>) -> Option<&'static Vnode<Kern>> {
        d.vnode()
    }

    fn socket_of(d: &FileData<Kern>) -> Option<&SocketRef<Kern>> {
        d.socket()
    }

    fn sigpipe(p: &Thread<Kern>) {
        ptsignal(curproc_pin(p), SIGPIPE, SignalType::STHREAD);
    }

    fn net() -> &'static NetTables<Kern> {
        &NET_TABLES
    }

    fn vfs() -> &'static VfsTables<Kern> {
        &VFS_TABLES
    }
}

/// `v`, leaked: a host thread's tables, which no test frees.
#[cfg(any(test, feature = "doubles"))]
fn leaked<T>(v: T) -> &'static T {
    std::boxed::Box::leak(std::boxed::Box::new(v))
}

/// Fresh, empty process tables for this host thread, the uid table among them; the old ones
/// (and the processes and uid entries on them) are forgotten, never freed (`testing.md`, the
/// `*_test_reset` rule). The process-wide pools (`ucredpl`, `plimitpl`, `zombiepl`) are made
/// once and kept: their items come from `kernel::testutil`'s heap doubles, never from the
/// memory a test loads, which is checked here.
#[cfg(any(test, feature = "doubles"))]
pub fn proc_test_reset() {
    if crate::testutil::memory_is_the_doubles() == Some(false) {
        kpanic(format_args!(
            "proc_test_reset: the kernel's pools are not the heap doubles"
        ));
    }
    TEST_PROC.with(|c| c.set(leaked(ProcTables::new())));
}

/// Fresh, empty open files for this host thread, before its `filedesc_init`; the old ones are
/// forgotten, never freed.
#[cfg(any(test, feature = "doubles"))]
pub fn file_test_reset() {
    TEST_FILE.with(|c| c.set(leaked(FileTables::new(0, &NUMFILES))));
}
/* </CODE> */

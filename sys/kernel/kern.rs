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
//! - With the doubles (a host test or a bench) the tables are each
//!   thread's own, made at its first use: tests run side by side and none sees another's
//!   processes ([`proc_test_reset`], [`file_test_reset`]).

use core::pin::Pin;
use core::ptr;
use core::sync::atomic::Ordering;

use hal::mem::pool::PoolArc;

use sysdefs::sig::signal::SIGPIPE;

use crate::assert::kpanic;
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
        crate::base::prf::vlog::<Self>(Some(level), args);
    }

    /// The thread of a write or of a broken promise is the running one: a `uio` names
    /// `curproc` or nobody, and `pledge(2)`'s checks are the thread's own.
    fn thread_pin(p: &Thread<Self>) -> Option<Pin<&Thread<Self>>> {
        Some(curproc_pin(p))
    }

    /// Under QEMU init's exit ends the run: the smokes' criterion. The C panics, as it has
    /// nothing to run, and so does the trait's own; so does this one when the image asks for a
    /// crash dump (`selftest=dump`), which is that panic's; and one with a processor that hangs
    /// (`selftest=silent`) without a dump goes to ddb, where the smoke takes it down.
    #[cfg(feature = "qemu")]
    fn init_exited(xexit: i32, xsig: i32) -> ! {
        use hal::cpu::qemu::{ExitStatus, exit};
        let dump = crate::selftest::dump_requested();
        #[cfg(all(target_os = "none", target_arch = "x86_64"))]
        if crate::selftest::silent_requested() {
            crate::selftest::ipi::silence_one();
            if !dump {
                crate::ddb::machine::db_enter();
            }
        }
        if dump {
            kpanic(format_args!("init died (signal {xsig}, exit {xexit})"));
        }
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
        crate::base::prf::tablefull(tab);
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

/// The machine's slot is a thread's first member: `ci_curproc` names both (`hal::cpu::thread`).
const _: () = assert!(core::mem::offset_of!(Thread<Kern>, machine) == 0);
/// `procpl`'s item is a [`Thread`] and nothing else, of this size on the machine. N9.10: 1176 ->
/// 1192; N9.8a: 1192 -> 1168. amd64's machine slot has a word more: how a thread goes back to user mode
/// (`md_flags`).
#[cfg(target_os = "none")]
const _: () = assert!(
    size_of::<Thread<Kern>>()
        == if cfg!(target_arch = "x86_64") {
            1176
        } else {
            1168
        },
    "procpl's item changed size"
);
/// A process's address space is its counted handle where the C has the pointer, in the same
/// word: `processpl`'s item does not grow by it.
const _: () = assert!(
    size_of::<core::cell::Cell<Option<crate::vm::map::VmspaceRef>>>()
        == size_of::<*const Vmspace>()
);
/// What the pools of the files, the events and the credentials hold crosses CPUs.
const _: () = {
    const fn shared<T: Send + Sync>() {}
    shared::<crate::file::event::Knote<Kern>>();
    shared::<crate::file::event::Klist<Kern>>();
    shared::<crate::file::event::Kqueue<Kern>>();
    shared::<KqRef<Kern>>();
    shared::<FileData<Kern>>();
    shared::<crate::proc::cred::CredRef>();
};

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

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pool_items_are_the_measured_sizes() {
        // vmstat -m's item sizes, which userland reads, as each pool reports them (`pr_size`,
        // the size it was made with: a counted pool's item holds the count and the pool's
        // address beside the value, 16 bytes more than the value): pinned at the sizes this
        // shape has (64-bit), so a change that moves one is seen and said in its commit. The
        // thread may move (its machine part and the kernel's words), below a bound. N4.2 moved
        // them from LZ's shape (smoke-diag's table of 2026-10-10, arm64): procpl 632 -> 1072
        // on arm64, 1064 here (the thread's own credential copy and limit cache, the machine
        // part), processpl 1048 -> 1288, pgrppl 48 -> 152 (the pinned lists and the
        // kernel-lock key), sessionpl 144 -> 144, filepl 120 -> 176, ucredpl 104 -> 120,
        // plimitpl 152 -> 160, zombiepl 144 -> 144; on arm64 (the kernel target, measured by
        // a compile-time probe of the values' sizes) the others are as pinned here. N4.3 moved
        // the descriptors into the kernel: filepl 176 -> 184 (kernel::file's File, its object
        // and stats inside, a counted item), fdescpl (LZ's struct filedesc0) -> 520 (the
        // kernel's table, its slots and maps inline), processpl 1288 -> 1296 (ps_fd a set-once
        // counted handle), procpl 1064 -> 1056 (p_fd gone: a thread reads its process's).
        // The user accepted these sizes (N4.2's and N4.3's decision 1, 2026-10-22). N4.5a
        // moved the run queues and the sleep timeout into the kernel: procpl 1056 -> 1128
        // (p_runq a PinEntry and p_sleep_to the kernel's Timeout in kernel::proc's Thread,
        // where bsd's list entry and timeout were), then 1136 (p_cpuno +8, the CPU number
        // beside the slot), pending the user's word as N4.2's were. N4.4 (kqueue into
        // kernel::file::event) gave processpl 1296 -> 1360 (ps_klist and its kqueue pools in
        // kernel::proc's Process) and fdescpl 520 -> 560; at the merge of N4.4 and N4.5a
        // procpl 1136 -> 1168: p_kq +8 (a set-once counted kqueue in the kernel's Thread where
        // bsd's word was) and p_sleep_to's ToState +24 (N4.4's kernel Timeout state). N4.5b (signals into kernel::sig): processpl 1360 -> 1376 (ps_sigacts a
        // set-once handle of process 0's static or a sigapl box in kernel::proc's Process,
        // where the glue's link was); procpl unchanged (p_sigstk and p_sigval moved from the
        // glue into the thread); sigapl 424 -> 448 (kernel::sig's test pins it). Then the
        // sigio registrations moved into kernel::sig::sigio's registry: processpl 1376 -> 1360 and
        // pgrppl 152 -> 136 (ps_sigiolst and pg_sigiolst gone from the glue's members).
        // N4.7b (the terminal into kernel::tty): sessionpl 144 -> 160, s_ttyp a counted tty
        // handle under the kernel lock in kernel::proc's Session where the glue's link was.
        // N4.6a (the process core into kernel::{fork, exit}): processpl 1360 -> 1536 (+176,
        // the size pinned below; the parts are the fields' layouts): the pin tables are owned
        // tables in ReadMostly cells (2 x 64 where the glue's two `struct pinsyscall`s of
        // words were 2 x 32: +64), ps_rucheck_to is the kernel's Timeout (120 where bsd's was
        // 32: +88), PsMtx gains the main thread's slot (a tag and a pointer, 16) and
        // ps_opptr's counted handle (16): +32, and the glue's ps_mainproc word goes (-8);
        // procpl unchanged (p_exited moved from the glue into the kernel's Thread as
        // `exited`). Accepted under the user's rule for N4's sizes (reported, pinned here).
        // N4.8b (5cfef26e): procpl 1168 -> 1176 here only, the host double's Mdproc now
        // holding the thread's TCB word (a machine keeps it in its pcb); arm64's is unchanged.
        // N5.0 (dopipe into kernel::file::pipe): filepl 184 -> 176, bsd's BsdFileData::Pipe holds the
        // PipeEnd alone (the opener's uid and gid copies gone: pipe_stat reads f_cred), so the
        // object enum is 8 bytes smaller.
        // N9.7: filepl 176 -> 184, f_ops a `&'static dyn FileOps` (a table and a vtable word)
        // where it was the address of bsd's `struct fileops` of function pointers.
        // N8.8c (/dev/tty into the kernel): sessionpl 160 -> 248, s_verauthto the kernel's
        // Timeout itself in kernel::proc's Session (120: its queue entry, its lock's key and a
        // counted argument) where bsd's was a 32-byte name of one, kept in timeoutpl. No order
        // of the fields saves any of it: every member is a multiple of 8 but three words.
        // N8.9a (unveil(2) into the kernel): processpl 1536 -> 1560, ps_uvpaths an owned array
        // in a set-once cell of kernel::proc's Process (48: its address, length, malloc type
        // and allocator, the cell's state) where the glue's word was (8); the counts and flags
        // beside it shrank to two u32s and two bytes (from two words and an int).
        // N9.10 (the switch loads the pmap whose handle the thread's machine slot keeps): procpl
        // 1176 -> 1192, the counted handle (a tag and a pointer, 16) in hal's MachineSlot, on
        // arm64 too (`sys::proc` asserts it there); its cell is keyed to the scheduler's lock by its type, no word.
        // N9.8a (p_vmspace is the thread's own slot): procpl 1192 -> 1176, no lock's cell around
        // the handle and no word beside it for the readers without the lock; then 1168, p_self
        // gone.
        // N9.5 (the interval timers into the kernel): processpl 1560 -> 1664, ps_realit_to the
        // kernel's Timeout itself (120) where bsd's was a 32-byte name of one, kept in
        // timeoutpl (+88), and the key of the cell of the virtual and profiling timers (+16).
        // N9.3 (malloc(9) in hal): processpl 1664 -> 1616 and fdescpl 560 -> 536, whose owned
        // arrays and boxes no longer hold their allocator's address.
        crate::testutil::install();
        proc_test_reset();
        file_test_reset();
        crate::proc::procinit::<Kern>(64, 64);
        crate::file::descrip::filedesc_init::<Kern>().expect("the descriptors' pools");
        let (t, f) = (<Kern as ProcGlue>::tables(), <Kern as FileGlue>::tables());
        let size = |s: Option<usize>, name: &str| s.unwrap_or_else(|| panic!("{name} is not made"));
        let proc = size(t.procpl.item_size(), "procpl");
        assert!(proc <= 1168, "procpl {proc}");
        for (name, got, want) in [
            ("processpl", t.processpl.item_size(), 1616),
            ("pgrppl", t.pgrppl.item_size(), 136),
            ("sessionpl", t.sessionpl.item_size(), 248),
            ("filepl", f.filepl.item_size(), 184),
            ("fdescpl", f.fdescpl.item_size(), 536),
            ("ucredpl", crate::proc::cred::ucred_item_size(), 120),
            ("plimitpl", crate::proc::resource::plimit_item_size(), 160),
            ("zombiepl", crate::proc::rusage_item_size(), 144),
        ] {
            assert_eq!(size(got, name), want, "{name}");
        }
    }

    /// Process 0 and its group are `static`s, which no pool counts: the glue answers with
    /// them, and with a counted reference to any other's item.
    #[test]
    fn process_0_and_its_group_are_static_and_the_others_counted() {
        crate::testutil::install();
        proc_test_reset();
        crate::proc::procinit::<Kern>(64, 64);
        assert!(
            matches!(Kern::process_ref(&PROCESS0), StaticOrPooled::Static(p) if ptr::eq(p, &raw const PROCESS0))
        );
        assert!(
            matches!(Kern::pgrp_ref(&PGRP0), StaticOrPooled::Static(p) if ptr::eq(p, &raw const PGRP0))
        );
        let pr = crate::proc::process_alloc::<Kern>(7);
        let again = Kern::process_ref(&pr);
        assert!(StaticOrPooled::ptr_eq(&pr, &again));
        let pg = crate::proc::pgrp_alloc::<Kern>();
        assert!(StaticOrPooled::ptr_eq(&pg, &Kern::pgrp_ref(&pg)));
    }
}
/* </TESTS> */

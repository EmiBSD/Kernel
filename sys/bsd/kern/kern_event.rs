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
 * Copyright (c) 1999,2000,2001 Jonathan Lemon <jlemon@FreeBSD.org>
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
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 * $FreeBSD: src/sys/kern/kern_event.c,v 1.22 2001/02/23 20:32:42 jlemon Exp $
 */
/* </LICENSES> */

/* <CODE> */
//! `bsd`'s `kern_event.c` over the kernel's (`kernel::file::event`): the `sysent[]` rows of
//! `kqueue(2)`, `kqueue1(2)` and `kevent(2)`, the pools made at boot, and the host tests'
//! helpers for the modules whose objects deliver events.
//!
//! Upstream: sys/kern/kern_event.c @ 3ce1f3f79392
//! LZ: sys/kern/kern_event.rs@3c62ede68802
//!
//! ## Redesign
//! - N4.4: every decision of `kern_event.c` is `kernel::file::event`'s (`sys/kernel/file/event.rs`
//!   says what changed shape). This module keeps LZ's path, which the filters of 18 files and
//!   their callers import (their `use` lines unchanged), with 0 `unsafe` (LZ: 70).
//! - N9.7: `kqueueops` and its functions are the kernel's (`kernel::file::event::KQUEUEOPS`),
//!   and so are the `klist_*` calls, methods of `Klist` where their callers are.

use hal::user::UserPtr;

pub use kernel::file::event::{
    knote_processexec, knote_processexit, knote_processfork, kqpoll_done, kqpoll_exit, kqpoll_init,
    kqueue_register, kqueue_scan, kqueue_scan_setup,
};

use crate::kern::proc_glue::BsdProcGlue;
use crate::kern::subr_prf::panic;
use crate::sys::errno::Errno;
use crate::sys::event::{Klist, Knote};
use crate::sys::eventvar::KqRef;
use crate::sys::proc::Proc;
use crate::sys::syscallargs::{SysKeventArgs, SysKqueue1Args};
use crate::sys::systm::{SysArgs, sysargs};
use crate::sys::types::Register;

/// `kqueue_init`: the knote, kqueue and timer pools.
pub fn kqueue_init() {
    if kernel::file::event::kqueue_init::<BsdProcGlue>().is_err() {
        panic(format_args!("kqueue_init: cannot make the pools"));
    }
}

/// `kqueue_init_percpu`: the knote pool's per-CPU caches.
pub fn kqueue_init_percpu() {
    kernel::file::event::kqueue_init_percpu::<BsdProcGlue>();
}

/// `kqueue(2)`.
pub fn sys_kqueue(p: &Proc, _v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    retval[0] = kernel::file::event::sys_kqueue(p)? as Register;
    Ok(())
}

/// `kqueue1(2)`: `kqueue(2)` with `O_CLOEXEC` and `O_NONBLOCK`.
pub fn sys_kqueue1(p: &Proc, v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysKqueue1Args = sysargs(v);
    retval[0] = kernel::file::event::sys_kqueue1(p, uap.flags.get())? as Register;
    Ok(())
}

/// `kevent(2)`: registers the changes, then collects the pending events.
pub fn sys_kevent(p: &Proc, v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysKeventArgs = sysargs(v);
    retval[0] = kernel::file::event::sys_kevent(
        p,
        uap.fd.get(),
        UserPtr::new(uap.changelist.get().addr()),
        uap.nchanges.get(),
        UserPtr::new(uap.eventlist.get().addr()),
        uap.nevents.get(),
        uap.timeout.get().addr(),
    )? as Register;
    Ok(())
}

const _: () = {
    const fn send_sync<T: Send + Sync>() {}
    send_sync::<Knote>();
    send_sync::<Klist>();
    send_sync::<crate::sys::eventvar::Kqueue>();
    send_sync::<KqRef>();
};

/* </CODE> */

/* <TESTS> */
/// The host tests' helpers of the modules whose objects deliver events: a thread with a table,
/// a kqueue and a knote that it owns.
#[cfg(test)]
pub(crate) mod tests {
    use std::sync::MutexGuard;

    use super::*;
    use crate::kern::kern_descrip::{fdinit, filedesc_init};
    use crate::kern::kern_prot::crget;
    use crate::kern::proc_glue::procinit;
    use crate::kern::subr_pool::tests::setup_real_memory;

    /// Real memory, the process, file and kqueue pools.
    pub(crate) fn setup() -> MutexGuard<'static, ()> {
        let guard = setup_real_memory();
        crate::machine::cons::consinit();
        procinit();
        filedesc_init();
        kqueue_init();
        guard
    }

    /// A thread of a fresh process with credentials and a new descriptor table.
    pub(crate) fn thread() -> &'static Proc {
        let p = crate::kern::proc_glue::test_proc(1, crget());
        p.process().set_fd(fdinit());
        p
    }

    /// `dokqueue` without the descriptor: a kqueue on the thread's table.
    pub(crate) fn new_kqueue(p: &Proc) -> KqRef {
        let kq = kernel::file::event::kqueue_alloc::<BsdProcGlue>(p.process().fd_ref()).unwrap();
        kernel::file::event::fd_kqlist_insert(&kq);
        kq
    }

    /// `kqueue_close` of a kqueue made by `new_kqueue`.
    pub(crate) fn close_kqueue(p: &Proc, kq: KqRef) {
        kernel::file::event::kqueue_purge(Some(p), &kq);
        kernel::file::event::kqueue_terminate(Some(p), &kq);
        assert_eq!(kq.refs(), 1);
    }

    /// A knote a new kqueue of `p` owns, attached to no object, for a test that hooks it on
    /// an object's klist as a filter's attach does (the kqueue pools made if they are not):
    /// the kqueue and the knote, given back by [`owned_knote_drop`].
    pub(crate) fn owned_knote(p: &Proc) -> (KqRef, kernel::file::event::KnHold<BsdProcGlue>) {
        let _ = kernel::file::event::kqueue_init::<BsdProcGlue>();
        let kq = new_kqueue(p);
        let h = kernel::file::event::test_knote(&kq, 1);
        (kq, h)
    }

    /// Gives back an [`owned_knote`] (unhooked by the test) and its kqueue.
    pub(crate) fn owned_knote_drop(
        p: &Proc,
        kq: KqRef,
        h: kernel::file::event::KnHold<BsdProcGlue>,
    ) {
        kernel::file::event::test_knote_drop(&kq, h);
        close_kqueue(p, kq);
    }
}
/* </TESTS> */

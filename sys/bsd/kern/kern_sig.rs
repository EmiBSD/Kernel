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
//! Signals: `kern/kern_sig.c`, `bsd`'s half over `kernel::sig`.
//!
//! Upstream: sys/kern/kern_sig.c @ 3ce1f3f79392
//! LZ: sys/kern/kern_sig.rs@3c62ede68802
//!
//! N4.5b: the signals' logic is `kernel::sig` (`sys/kernel/sig/mod.rs`): the actions, the
//! generation and delivery of signals, job control and the debugger's stops,
//! single-threading and the system calls' bodies. What stays here is the names the rest of `bsd`
//! calls, with their LZ signatures over `bsd`'s `Proc` (`prsignal`, `ptsignal`), which pin a
//! thread where the kernel makes it runnable.
//!
//! ## Deviations
//! - `KTRACE` is not configured.
//!
//! ## Redesign
//! - N4.5b: the module is `bsd`'s edge of `kernel::sig` and `kernel::sig::sigio` (LZ: the whole of
//!   `kern_sig.c`, 17 `unsafe`: the `sigacts` pool item written in place, `initprocess`'s
//!   pointer, the sigio links); what it keeps is listed above, with 0 `unsafe`.
//! - N9.9: the `sysent[]` rows are gone: each call's body is `kernel::api::sig`'s, and with
//!   `sys_sigreturn`'s the machine's trait for it (`machine::MachineSignal`).
//! - N8.9d: `coredump`, a stub that stopped before the file, is `kernel::proc::coredump`, whole.

use crate::sys::malloc::M_SIGIO;
use crate::sys::proc::curproc_pin;
use crate::sys::proc::{Proc, Process};
use crate::sys::signalvar::SignalType;
use crate::sys::ttycom::{TIOCGPGRP, TIOCSPGRP};

pub use kernel::sig::sigio::{sigio_copy, sigio_free, sigio_freelist_process};
pub use kernel::sig::{
    SIGACTS_POOL, SIGPROP, cansignal, cursig, dosigsuspend, execsigs, initsiginfo, killpg1,
    postsig, postsig_done, proc_stop_finish, proc_stop_setup, proc_suspend_check,
    proc_suspend_check_locked, proc_trap, process_continue, process_stop, process_suspend_signal,
    setsigctx, setsigvec, siginit, sigismasked, signal_init, sigstkinit, single_thread_clear,
    single_thread_set,
};

/// `prsignal`: send the signal to the process `pr`.
pub fn prsignal(pr: &Process, signum: i32) {
    kernel::sig::prsignal(pr, signum);
}

/// `ptsignal`: `type_` = `SPROCESS`: process signal, can be diverted (sigwait());
/// `STHREAD`: thread signal, but should be propagated if unhandled. For the running thread `p`.
pub fn ptsignal(p: &Proc, signum: i32, type_: SignalType) {
    kernel::sig::ptsignal(curproc_pin(p), signum, type_);
}

// The ioctl numbers `kernel::sig::sigio` compares are `<sys/ttycom.h>`'s.
const _: () = {
    assert!(kernel::sig::sigio::TIOCSPGRP == TIOCSPGRP);
    assert!(kernel::sig::sigio::TIOCGPGRP == TIOCGPGRP);
    assert!(kernel::sig::sigio::M_SIGIO == M_SIGIO);
};

/* </CODE> */

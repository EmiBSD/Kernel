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
 * Copyright (c) 1986, 1988, 1991, 1993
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
 *	@(#)subr_prf.c	8.3 (Berkeley) 1/21/94
 */
/* </LICENSES> */

/* <CODE> */
//! What a `panic(9)` and a failed `splassert(9)` print and do: the part of `kern/subr_prf.c`
//! that decides.
//!
//! Upstream: sys/kern/subr_prf.c @ 3ce1f3f79392
//! LZ: sys/kern/subr_prf.rs@e8249449d905
//!
//! `hal::panic` begins a panic: it claims `panicstr` and keeps the CPU's message. [`panicked`] is
//! the rest: the line, a stack trace or ddb as `db_panic` says, and `reboot(9)`. [`splassert_fail`]
//! does what `splassert_ctl` says.
//!
//! ## Deviations
//! - `db_panic` starts at 0: a panic prints the stack trace and reboots, as OpenBSD does with
//!   `ddb.panic=0`, instead of waiting at the `ddb>` prompt (the headless boots and the smokes
//!   expect the reboot); `sysctl ddb.panic=1` enables the debugger. It stays an `AtomicBool`;
//!   `ddb_sysctl` reads and writes it as an `int`.
//! - [`splassert_fail`] asks `splassert_ctl > 0`, which in the C the `splassert()` macro does
//!   before it calls: the kernel's assertions come through `hal::cpu::intr::splassert`, which
//!   cannot see the variable, and leaves the level alone when the answer is no.
//!
//! ## Redesign
//! - `panic()` was one function in `bsd`, over a buffer of its own. What must hold when nothing
//!   else does is `hal`'s; this is reached through `hal::prf`'s slot, with a message that only
//!   `hal::panic` can make, so nothing prints a `panic:` line that did not claim `panicstr`.

use core::sync::atomic::{AtomicBool, AtomicI32, Ordering};

use hal::panic::PanicMsg;
use sysdefs::proc::reboot::{RB_AUTOBOOT, RB_DUMP, RB_NOSYNC};

use crate::assert::kpanic;
use crate::base::prf::printf;
use crate::base::reboot::reboot;
use crate::ddb::machine::db_enter;
use crate::ddb::output::{db_printf, db_stack_dump};
use crate::ddb::var::ddb;
use crate::proc::ProcGlue;

/// `db_panic`: enter ddb on panic.
pub static DB_PANIC: AtomicBool = AtomicBool::new(false);
/// `db_console`: whether a special key combination (machine dependent) enters ddb (0 or 1).
pub static DB_CONSOLE: AtomicI32 = AtomicI32::new(0);
/// `splassert_ctl`: what an spl assertion failure does: 1 prints, 2 adds a stack trace, 3 enters
/// ddb, anything else panics; 0 stays quiet.
pub static SPLASSERT_CTL: AtomicI32 = AtomicI32::new(1);

/// What `panic()` does once `panicstr` is claimed. Prints "panic: \<message\>" and reboots. If
/// called twice (i.e. a recursive call) we avoid trying to sync the disk and just reboot (to
/// avoid recursive panics).
#[inline(always)]
pub(super) fn panicked<G: ProcGlue>(msg: &PanicMsg<'_>) -> ! {
    reboot::<G>(before_reboot(msg))
}

/// [`panicked`] up to `reboot(9)`: its `howto`. In its caller's frame, as [`panicked`] is: every
/// frame of the panic itself is one less of its caller's in ddb's stack trace.
#[inline(always)]
fn before_reboot(msg: &PanicMsg<'_>) -> i32 {
    let mut bootopt = RB_AUTOBOOT | RB_DUMP;
    if msg.nosync() {
        bootopt |= RB_NOSYNC;
    }

    // do not trigger assertions, we know that we are inconsistent
    SPLASSERT_CTL.store(0, Ordering::Relaxed);

    db_printf(ddb(), format_args!("panic: {msg}\n"));

    if DB_PANIC.load(Ordering::Relaxed) {
        db_enter();
    } else {
        db_stack_dump(ddb());
    }
    bootopt
}

/// `splassert_fail`: reports an spl assertion failure. We print only the function name. The
/// file name is usually very long and would eat tons of space in the kernel. `false` when
/// `splassert_ctl` is not above 0: the check is off.
pub(super) fn splassert_fail(wantipl: i32, haveipl: i32, func: &str) -> bool {
    let ctl = SPLASSERT_CTL.load(Ordering::Relaxed);
    if ctl <= 0 {
        return false;
    }
    if hal::cpu::past_caring() {
        return true;
    }

    printf(format_args!(
        "splassert: {func}: want {wantipl} have {haveipl}\n"
    ));
    match ctl {
        1 => {}
        2 | 3 => {
            db_stack_dump(ddb());
            if ctl == 3 {
                db_enter();
            }
        }
        _ => kpanic(format_args!("spl assertion failure in {func}")),
    }
    true
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    // What a panic does by db_panic up to reboot(9), whose end the smokes' panics show
    // (smoke-boot's trap boot, smoke-ddbmp, smoke-bootdie); splassert_fail by splassert_ctl.

    use super::*;
    use crate::base::log;
    use hal::cpu::trap::breakpoints;

    use crate::ddb::var::tests::shown;
    use crate::dev::cons::tests::recording_console;
    use crate::testutil;

    /// The stack traces this thread has printed and its entries into the debugger.
    fn traces_and_entries() -> (usize, usize) {
        let traces = testutil::printf_count_here("Starting stack trace...\n");
        assert_eq!(testutil::printf_count_here("End of stack trace.\n"), traces);
        (traces, breakpoints())
    }

    /// `SPLASSERT_CTL`, `DB_PANIC` and `DB_CONSOLE` are the process's: one test at a time.
    pub(crate) fn switches() -> std::sync::MutexGuard<'static, ()> {
        static CTL: std::sync::Mutex<()> = std::sync::Mutex::new(());
        CTL.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[test]
    fn a_panic_prints_its_line_and_db_panic_decides_the_rest() {
        let _ctl = switches();
        let _b = log::tests::bufs();
        let _c = recording_console();
        testutil::install();
        // (db_panic, panicstr set already, (stack traces, entries into ddb), howto)
        for (db_panic, nosync, does, howto) in [
            (false, false, (1, 0), RB_AUTOBOOT | RB_DUMP),
            (false, true, (1, 0), RB_AUTOBOOT | RB_DUMP | RB_NOSYNC),
            (true, false, (0, 1), RB_AUTOBOOT | RB_DUMP),
        ] {
            DB_PANIC.store(db_panic, Ordering::Relaxed);
            let (traces, entries) = traces_and_entries();
            let got = before_reboot(&PanicMsg::double(format_args!("at {}", 3), nosync));
            assert_eq!((shown(), got), (b"panic: at 3\n".to_vec(), howto));
            assert_eq!(traces_and_entries(), (traces + does.0, entries + does.1));
            // No assertion is checked from then on.
            assert_eq!(SPLASSERT_CTL.swap(1, Ordering::Relaxed), 0);
        }
        DB_PANIC.store(false, Ordering::Relaxed);
    }

    #[test]
    fn splassert_ctl_decides_what_a_failure_does() {
        let _ctl = switches();
        testutil::install();
        assert_eq!(SPLASSERT_CTL.load(Ordering::Relaxed), 1);
        assert!(!DB_PANIC.load(Ordering::Relaxed));
        // (splassert_ctl, (stack traces, entries into ddb))
        for (ctl, does) in [(1, (0, 0)), (2, (1, 0)), (3, (1, 1))] {
            let (traces, entries) = traces_and_entries();
            SPLASSERT_CTL.store(ctl, Ordering::Relaxed);
            assert!(splassert_fail(7, ctl, "prf_test"));
            let line = std::format!("splassert: prf_test: want 7 have {ctl}\n");
            assert_eq!(testutil::printf_count(&line), 1);
            assert_eq!(
                traces_and_entries(),
                (traces + does.0, entries + does.1),
                "splassert_ctl {ctl}"
            );
        }
        // kern.splassert=0: nothing
        SPLASSERT_CTL.store(0, Ordering::Relaxed);
        let before = traces_and_entries();
        assert!(!splassert_fail(7, 0, "prf_test"));
        let quiet = testutil::printf_count("splassert: prf_test: want 7 have 0\n");
        assert_eq!((quiet, traces_and_entries()), (0, before));
        SPLASSERT_CTL.store(4, Ordering::Relaxed);
        let died = std::panic::catch_unwind(|| splassert_fail(7, 4, "prf_test"));
        SPLASSERT_CTL.store(1, Ordering::Relaxed);
        let msg = died.unwrap_err();
        assert_eq!(
            msg.downcast_ref::<std::string::String>().map(|s| &**s),
            Some("spl assertion failure in prf_test")
        );
    }
}
/* </TESTS> */

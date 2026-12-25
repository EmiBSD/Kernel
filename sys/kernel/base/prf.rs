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

/*-
 * Copyright (c) 1990, 1993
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
 *	@(#)tprintf.h	8.1 (Berkeley) 6/2/93
 */
/* </LICENSES> */

/* <CODE> */
//! `printf(9)`, `log(9)`, `snprintf(9)`, `tprintf(9)` and the visible stubs
//! (`.claude/rules/scope-and-stubs.md`): `kern/subr_prf.c`'s formatted output.
//!
//! Upstream: sys/kern/subr_prf.c @ 3ce1f3f79392
//! Upstream: sys/sys/tprintf.h @ 3ce1f3f79392
//! LZ: sys/kern/subr_prf.rs@e8249449d905
//! LZ: sys/sys/tprintf.rs@3c62ede68802
//!
//! Every caller of the image uses [`printf`] and [`log`], which are `hal::prf`'s: the lines of
//! `hal` and of this crate go through the one slot. What the boot puts in it is [`KernPrintf`],
//! and its output is made here. [`kprintf`] sends each character where its flags say
//! ([`kputchar`]): to the console or to the terminal `TIOCCONS` chose (`TOCONS`), to a
//! process's terminal (`TOTTY`), to the message buffer (`TOLOG`), so a line shows in `dmesg` and
//! on `/dev/klog`. `kprintf_mutex` keeps the console's lines whole. [`db_printf`] is ddb's:
//! paginated by the debugger's own output and kept in the message buffer while `db_log` says so.
//! What a `panic(9)` prints and does is `crate::base::panic`'s.
//!
//! [`unported!`] is for a gap: the first time a site runs it prints `unported: <name>` once, and
//! it evaluates to `Errno::ENOSYS`. [`tprintf_open`], [`tprintf`] and [`tprintf_close`]
//! (`NFSSERVER || NFSCLIENT` in the C; nfs's `nfs_msg` is their one caller) send a message to a
//! process's controlling terminal and to the log.
//!
//! ## Deviations
//! - The format engine is `core::fmt`: `fmt::Arguments` is the C's format and `va_list`, so
//!   `printf`/`vprintf` and `snprintf`/`vsnprintf` are one function each. `%b` is [`Bitmask`],
//!   `%s` of a byte string [`Str`].
//! - `v_putc` is fixed to `cnputc`, and `printf_flags` to `TOCONS | TOLOG` (`BOOT_QUIET` is not
//!   configured).
//! - A character for `constty` that would wait for that tty (held on this CPU, its state on
//!   another, or `SCHED_LOCK` held here: `tputchar_try`) goes to the console instead.
//! - The text of a `panic(9)` goes through its CPU's buffer as UTF-8 (`hal::panic`), so a byte
//!   of a name above 0x7f prints as two there; everywhere else it is the byte, as the C's.
//!
//! ## Redesign
//! - LZ's `printf`, `log` and their engine were `bsd`'s, and this crate's lines reached them over
//!   a bridge; they are here and `bsd` has none (N9.11). They need the log device's state and
//!   `constty`, which are the process glue's tables, so [`KernPrintf`] and the engine's console
//!   side are generic over it; what a caller names is not.
//! - `kprintf`'s modes are its callers' sinks, not flags of one: [`snprintf`] writes its buffer
//!   (`TOBUFONLY | TOCOUNT`), [`db_printf`] gives each character to the log and to ddb (`TODDB`).
//!   ddb's needs no glue that way, and skips `kputchar`'s `constty = NULL` after a panic: only
//!   `TOCONS` output reads `constty`, and it clears it itself.
//! - A character formatted on its own below U+0100 is one byte of output (`%c`, and [`Str`]'s):
//!   LZ printed a byte above 0x7f as `?` in `bsd` and as its UTF-8 pair in this crate.
//! - `tprintf_open`/`tprintf`/`tprintf_close` came first (N6.7a0), with a sink of their own;
//!   since N9.11 `tprintf` is `logpri` and `kprintf(TOLOG | TOTTY)`, as in the C. `tpr_t` was
//!   `sys/sys/tprintf.rs`'s `Tpr`.

use core::fmt;
use core::marker::PhantomData;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

use hal::bridges::AlreadyRegistered;
use hal::cpu::intr::{IPL_HIGH, splhigh};
use hal::panic::PanicMsg;
pub use hal::prf::{log, printf};
use hal::sync::klock;
use hal::sync::mutex::RawMutex;
use hal::sync::once::OnceStatic;

use crate::base::log::{Buf, LOG_ERR, LOG_INFO, log_open, logwakeup, msgbuf_putchar, msgbufmapped};
use crate::base::panic;
use crate::dev::cons::cnputc;
use crate::proc::{PS_CONTROLT, ProcGlue, SessionRef, Thread};
use crate::tty::{Tty, constty, session_tty, set_constty, tputchar, tputchar_try, ttycheckoutq};
use sysdefs::base::errno::Errno;

// flags for kprintf

/// To the console.
pub const TOCONS: i32 = 0x01;
/// To the process' tty.
pub const TOTTY: i32 = 0x02;
/// To the kernel message buffer.
pub const TOLOG: i32 = 0x04;

/// A C string as `printf(9)`'s `%s` prints it: its bytes up to the first NUL, if any, each as
/// a character: one above 0x7f is the Latin-1 character of the same number, which `printf`,
/// `log` and `snprintf` output as that byte again. The one printer of a name kept as bytes (an
/// extent's, a task queue's, a device's).
pub struct Str<'a>(pub &'a [u8]);

impl core::fmt::Display for Str<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for &c in self.0.iter().take_while(|&&c| c != 0) {
            core::fmt::Write::write_char(f, char::from(c))?;
        }
        Ok(())
    }
}

/// `%b` (subr_prf.c's `kprintf`): a value followed by the names of its set bits, from a
/// descriptor string of the form `"\x10\x01FLAG1\x02FLAG2..."`: the first byte is the base
/// (8, 10 or 16) the value is printed in, then each bit's number (a byte at most `' '`,
/// counted from 1, or a byte with the high bit set, counted from 0) followed by its name.
/// `Bitmask(0x5, b"\x10\x01READ\x02WRITE\x03EXEC")` prints `5<READ,EXEC>`; a zero value
/// prints its digits only. The kernel's one `%b` printer (mbuf's `m_print`, nvme's bio
/// status).
pub struct Bitmask<'a>(pub u64, pub &'a [u8]);

impl fmt::Display for Bitmask<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Some((&base, mut b)) = self.1.split_first() else {
            return Ok(());
        };
        let v = self.0;
        match base {
            8 => write!(f, "{v:o}")?,
            10 => write!(f, "{v}")?,
            16 => write!(f, "{v:x}")?,
            _ => return Ok(()),
        }
        if v == 0 {
            return Ok(());
        }
        let mut any = false;
        while let Some((&bit, rest)) = b.split_first() {
            b = rest;
            if bit == 0 {
                break;
            }
            let n = if bit & 0x80 != 0 {
                bit & 0x7f
            } else if bit <= b' ' {
                bit - 1
            } else {
                bit
            };
            let name_len = b.iter().take_while(|&&c| c > b' ' && c & 0x80 == 0).count();
            let (name, rest) = b.split_at(name_len);
            b = rest;
            if n < 64 && v & (1u64 << n) != 0 {
                f.write_str(if any { "," } else { "<" })?;
                for &c in name {
                    fmt::Write::write_char(f, char::from(c))?;
                }
                any = true;
            }
        }
        if any {
            f.write_str(">")?;
        }
        Ok(())
    }
}

/// The kernel's `printf(9)`, `log(9)` and `panic(9)`, for `hal::prf`'s slot: registered once by
/// the boot, before anything prints.
pub struct KernPrintf<G>(PhantomData<fn() -> G>);

impl<G> KernPrintf<G> {
    /// The one value (zero-sized).
    pub const NEW: Self = Self(PhantomData);
}

/// Every character a `core::fmt` run makes, one at a time and counted (`KPRINTF_PUTCHAR`).
struct Sink<F> {
    put: F,
    ret: usize,
}

impl<F: FnMut(u8)> Sink<F> {
    fn putchar(&mut self, c: u8) {
        self.ret += 1;
        (self.put)(c);
    }
}

/// `kprintf_mutex`: serialises console output (`MTX_NOWITNESS`).
static KPRINTF_MUTEX: RawMutex = RawMutex::new(IPL_HIGH);

/// The debugger's output ([`set_ddb_out`]).
static DDB_OUT: OnceStatic<&'static dyn DdbOut> = OnceStatic::new();

/// What `printf(9)` and `panic(9)` use of `ddb(4)` (option `DDB`) while the debugger is `bsd`'s.
pub trait DdbOut: Sync {
    /// `db_putchar(c)`: the debugger's paginated output.
    fn putchar(&self, c: u8);
    /// `db_log != 0`: whether ddb's output goes to the message buffer too.
    fn logs(&self) -> bool;
    /// `db_stack_dump()`.
    fn stack_dump(&self);
    /// `db_enter()`.
    fn enter(&self);
}

/// Installs the debugger's side, once, before anything prints.
pub fn set_ddb_out(out: &'static dyn DdbOut) -> Result<(), AlreadyRegistered> {
    DDB_OUT.set(out).map_err(|_| AlreadyRegistered("DdbOut"))
}

/// The debugger's side; `None` without one, as a kernel without option `DDB`.
pub(super) fn ddb_out() -> Option<&'static dyn DdbOut> {
    DDB_OUT.get().copied()
}

impl<F: FnMut(u8)> fmt::Write for Sink<F> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for c in s.bytes() {
            self.putchar(c);
        }
        Ok(())
    }

    /// `%c`: a character that is a byte is that byte.
    fn write_char(&mut self, c: char) -> fmt::Result {
        match u8::try_from(c) {
            Ok(b) => {
                self.putchar(b);
                Ok(())
            }
            Err(_) => self.write_str(c.encode_utf8(&mut [0; 4])),
        }
    }
}

impl<G: ProcGlue> hal::prf::Printf for KernPrintf<G> {
    fn printf(&self, args: fmt::Arguments<'_>) {
        vprintf::<G>(args);
    }

    /// `log`: write to the log buffer. Will not sleep (so safe to call from interrupt); will log
    /// to console if `/dev/klog` isn't open.
    fn log(&self, level: i32, args: fmt::Arguments<'_>) {
        vlog::<G>(Some(level), args);
    }

    fn fault(&self, args: fmt::Arguments<'_>) {
        db_printf(format_args!("{args}\n"));
    }

    fn panic(&self, msg: &PanicMsg<'_>) -> ! {
        panic::panicked::<G>(msg)
    }

    fn splassert_fail(&self, wantipl: i32, haveipl: i32, func: &str) -> bool {
        panic::splassert_fail(wantipl, haveipl, func)
    }
}

/// `tablefull`: warn that a system table is full.
pub fn tablefull(tab: &str) {
    log(LOG_ERR, format_args!("{tab}: table is full\n"));
}

/// [`log`]'s work, and [`addlog`]'s, which has no level to write first.
fn vlog<G: ProcGlue>(level: Option<i32>, args: fmt::Arguments<'_>) {
    {
        let _s = splhigh();
        if let Some(level) = level {
            logpri::<G>(level); // log the level first
        }
        kprintf::<G>(args, TOLOG, None);
    }
    if !log_open::<G>() {
        KPRINTF_MUTEX.enter();
        kprintf::<G>(args, TOCONS, None);
        KPRINTF_MUTEX.leave();
    }
    logwakeup::<G>(); // wake up anyone waiting for log msgs
}

/// `logpri`: log the priority level to the klog.
fn logpri<G: ProcGlue>(level: i32) {
    kprintf::<G>(format_args!("<{level}>"), TOLOG, None);
}

/// `addlog`: add info to previous log message.
pub fn addlog<G: ProcGlue>(args: fmt::Arguments<'_>) {
    vlog::<G>(None, args);
}

/// `kputchar`: print a single character on console or user terminal.
///
/// If console, then the last `MSGBUFS` chars are saved in msgbuf for inspection later (e.g.
/// dmesg/syslog).
pub fn kputchar<G: ProcGlue>(c: u8, flags: i32, tp: Option<&Tty<G>>) {
    kputchar_in(hal::cpu::panicking(), c, flags, tp);
}

/// [`kputchar`], `panicstr` being set or not: after a panic the console is the console again.
fn kputchar_in<G: ProcGlue>(panicking: bool, c: u8, flags: i32, tp: Option<&Tty<G>>) {
    if panicking {
        set_constty::<G>(None);
    }

    let db_active = hal::cpu::db_active();
    let cons = if flags & TOCONS != 0 && tp.is_none() && !db_active {
        constty::<G>()
    } else {
        None
    };
    // The constty leg never waits for the tty (tputchar_try): when the tty is held where this
    // character comes from, it goes to the console instead.
    let mut busy = false;
    let refused = if let Some(t) = cons.as_deref() {
        match tputchar_try(i32::from(c), t) {
            Some(r) => r < 0,
            None => {
                busy = true;
                false
            }
        }
    } else if flags & TOTTY != 0
        && let Some(t) = tp
    {
        tputchar(i32::from(c), t) < 0
    } else {
        false
    };
    if refused
        && flags & TOCONS != 0
        && let Some(t) = cons.as_deref().or(tp)
        && constty::<G>().is_some_and(|cons| ptr::eq(&*cons, t))
    {
        set_constty::<G>(None);
    }
    if flags & TOLOG != 0 {
        log_putchar(c);
    }
    if flags & TOCONS != 0 && (constty::<G>().is_none() || db_active || busy) && c != 0 {
        cnputc(i32::from(c));
    }
}

/// `kputchar`'s `TOLOG` leg: `c` to the message buffer, unless [`logs`] leaves it out.
fn log_putchar(c: u8) {
    if logs(c) && msgbufmapped() {
        msgbuf_putchar(Buf::Msgbuf, c);
    }
}

/// `db_printf`/`db_vprintf`: `ddb(4)`'s `printf`, paginated through `db_putchar` and logged
/// when `db_log` is set. Without a debugger it is [`printf`], as the C's `panic_printf`. Returns
/// how many characters ddb was given.
pub fn db_printf(args: fmt::Arguments<'_>) -> usize {
    let Some(ddb) = ddb_out() else {
        printf(args);
        return 0;
    };
    let logged = ddb.logs();
    format_to(args, |c| {
        if logged {
            log_putchar(c);
        }
        ddb.putchar(c);
    })
}

/// `vprintf`, and [`printf`]'s work: `args` to the console and the message buffer. Returns the
/// number of characters.
pub fn vprintf<G: ProcGlue>(args: fmt::Arguments<'_>) -> usize {
    KPRINTF_MUTEX.enter();
    let retval = kprintf::<G>(args, TOCONS | TOLOG, None);
    KPRINTF_MUTEX.leave();
    if !hal::cpu::panicking() {
        logwakeup::<G>();
    }
    retval
}

/// `snprintf`/`vsnprintf`: `args` into `buf`, cut to fit and NUL-terminated. Returns the length
/// the whole text has: `buf.len()` or more means that it was cut.
pub fn snprintf(buf: &mut [u8], args: fmt::Arguments<'_>) -> usize {
    let Some(tail) = buf.len().checked_sub(1) else {
        return format_to(args, |_| {});
    };
    let mut end = 0;
    let retval = format_to(args, |c| {
        if end < tail {
            buf[end] = c;
            end += 1;
        }
    });
    buf[end] = 0; // null terminate
    retval
}

/// `kprintf`: formats `args` and gives each character to [`kputchar`] with `oflags` and `tp`.
/// The caller holds `kprintf_mutex` for `TOCONS`. Returns the number of characters.
fn kprintf<G: ProcGlue>(args: fmt::Arguments<'_>, oflags: i32, tp: Option<&Tty<G>>) -> usize {
    #[cfg(feature = "diagnostic")]
    if oflags & TOCONS != 0 && !KPRINTF_MUTEX.owned() {
        crate::assert::kpanic(format_args!(
            "mutex {:p} not held in kprintf",
            &raw const KPRINTF_MUTEX
        ));
    }
    format_to(args, |c| kputchar::<G>(c, oflags, tp))
}

/// `kprintf`'s loop: each character of `args` to `put`; how many.
fn format_to(args: fmt::Arguments<'_>, put: impl FnMut(u8)) -> usize {
    let mut sink = Sink { put, ret: 0 };
    // The sink never fails; a `Display` that does ends the text there.
    let _ = fmt::Write::write_fmt(&mut sink, args);
    sink.ret
}

/// Reports the gap `name` once per `once` flag and yields `ENOSYS`; [`unported!`] is the way
/// to call it.
pub fn report_unported(name: &str, once: &AtomicBool) -> Errno {
    if !once.swap(true, Ordering::Relaxed) {
        printf(format_args!("unported: {name}\n"));
    }
    Errno::ENOSYS
}

/// `tpr_t`: a [`tprintf_open`] handle, the session whose controlling terminal gets the
/// message, counted (`SESSHOLD`, its drop `SESSRELE`), or `None` (the C's NULL) when the
/// process cannot be printed to.
pub type Tpr<G> = Option<SessionRef<G>>;

/// `tprintf_open(p)`: a tprintf handle on the process of `p` (XXX change s/proc/process):
/// its session, held, when it has a controlling terminal (`PS_CONTROLT` and `s_ttyvp`), else
/// `None`. The session is read under the kernel lock (`[K]`).
pub fn tprintf_open<G: ProcGlue>(p: &Thread<G>) -> Tpr<G> {
    let pr = p.process();
    if pr.ps_flags.load(Ordering::Relaxed) & PS_CONTROLT == 0 {
        return None;
    }
    let r = klock::reader();
    let sess = pr.session(&r)?;
    if sess.ttyvp.is_none() {
        return None;
    }
    // SESSHOLD: the group's counted reference to its session, cloned.
    pr.pgrp(&r).and_then(|pg| pg.pg_session.get(&r).clone())
}

/// `tprintf_close(sess)`: disposes of a [`tprintf_open`] handle (`SESSRELE`, the drop).
pub fn tprintf_close<G: ProcGlue>(sess: Tpr<G>) {
    drop(sess);
}

/// Whether `kputchar`'s `TOLOG` leg keeps the byte `c`: not NUL, CR or DEL.
const fn logs(c: u8) -> bool {
    c != 0 && c != b'\r' && c != 0o177
}

/// `tprintf(tpr, fmt, ...)`: given a [`tprintf_open`] handle, sends a message to the
/// controlling terminal of that process (when `ttycheckoutq` lets it, without waiting) and
/// always to the message buffer at `LOG_INFO` (`logpri`'s `<6>`), then wakes the log's
/// readers. The session's terminal is read under the kernel lock.
pub fn tprintf<G: ProcGlue>(tpr: &Tpr<G>, args: fmt::Arguments<'_>) {
    logpri::<G>(LOG_INFO);
    let tp = match tpr {
        Some(sess) if !sess.ttyvp.is_none() => session_tty(sess).filter(|t| ttycheckoutq(t, false)),
        _ => None,
    };
    kprintf::<G>(args, TOLOG | TOTTY, tp.as_deref());
    logwakeup::<G>();
}

/// `unported!("name")`: records that `name` is not ported yet (printed once per site) and
/// evaluates to `Errno::ENOSYS`.
macro_rules! unported {
    ($name:expr) => {{
        static ONCE: ::core::sync::atomic::AtomicBool =
            ::core::sync::atomic::AtomicBool::new(false);
        $crate::base::prf::report_unported($name, &ONCE)
    }};
}
pub(crate) use unported;
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    // The engine: what each printer gives the console, the message buffer, a terminal and ddb,
    // and snprintf's contract; tprintf's handles; the two Display adaptors and the stubs.

    use core::cell::RefCell;
    use std::boxed::Box;
    use std::format;
    use std::string::ToString;
    use std::vec::Vec;
    use std::{assert_eq, thread_local};

    use hal::prf::Printf;

    use super::*;
    use crate::base::log::{self, initmsgbuf, logclose, logopen, msgbuf_header, msgbuf_read};
    use crate::dev::cons::tests::{printed, recording_console};
    use crate::file::event::tests::Kg;
    use crate::fs::vnode::Vnode;
    use crate::testutil;
    use crate::tty::tests::{drain, setsid, test_tty, while_held, world};

    static KG: KernPrintf<Kg> = KernPrintf::NEW;

    thread_local! {
        static DDB: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    }

    /// The tests' debugger: the characters it is given, and `T` for a stack trace, `E` for an
    /// entry, by thread.
    struct FakeDdb;

    impl DdbOut for FakeDdb {
        fn putchar(&self, c: u8) {
            DDB.with(|d| d.borrow_mut().push(c));
        }
        fn logs(&self) -> bool {
            true
        }
        fn stack_dump(&self) {
            self.putchar(b'T');
        }
        fn enter(&self) {
            self.putchar(b'E');
        }
    }

    /// Installs the tests' debugger (for the process) and forgets what it was given.
    pub(crate) fn fake_ddb() {
        static FAKE: FakeDdb = FakeDdb;
        let _ = set_ddb_out(&FAKE);
        ddb_took();
    }

    /// What the debugger was given on this thread since the last call.
    pub(crate) fn ddb_took() -> Vec<u8> {
        DDB.with(|d| core::mem::take(&mut *d.borrow_mut()))
    }

    /// What `f` adds to the message buffer. The buffer is the process's and a test on another
    /// thread may write to it meanwhile, so `f` runs again until what it added is `want`, or a
    /// hundred times: the caller compares.
    fn logged(want: &[u8], mut f: impl FnMut()) -> Vec<u8> {
        let end = || msgbuf_header(Buf::Msgbuf).unwrap().msg_bufx as usize;
        let mut text = Vec::new();
        for _ in 0..100 {
            let before = end();
            f();
            text = std::vec![0; end().saturating_sub(before)];
            let n = msgbuf_read(Buf::Msgbuf, before, &mut text);
            text.truncate(n);
            if text == want {
                break;
            }
        }
        text
    }

    /// Each printer's destinations: `printf` the console and the log, `log(9)` the log with its
    /// level and the console while `/dev/klog` is closed, `addlog` the same without a level,
    /// `db_printf` ddb and the log.
    #[test]
    fn each_printer_reaches_the_c_s_destinations() {
        let _w = world(9040);
        let _b = log::tests::bufs();
        let _c = recording_console();
        fake_ddb();
        initmsgbuf();
        assert!(!hal::cpu::panicking());

        type Case<'a> = (&'a str, &'a dyn Fn(), &'a [u8], &'a [u8], &'a [u8]);
        let run = |cases: &[Case<'_>]| {
            for &(what, f, in_log, on_console, in_ddb) in cases {
                let text = logged(in_log, || {
                    printed();
                    ddb_took();
                    f();
                });
                assert_eq!(text, in_log, "{what}: the log");
                assert_eq!(printed(), on_console, "{what}: the console");
                assert_eq!(ddb_took(), in_ddb, "{what}: ddb");
            }
        };
        let addlog = || addlog::<Kg>(format_args!(" more\n"));
        let err = || KG.log(LOG_ERR, format_args!("logged {}\n", 1));
        run(&[
            (
                "printf",
                &|| KG.printf(format_args!("{} {}\n", "hello", 7)),
                b"hello 7\n",
                b"hello 7\n\r",
                b"",
            ),
            ("log", &err, b"<3>logged 1\n", b"logged 1\n\r", b""),
            ("addlog", &addlog, b" more\n", b" more\n\r", b""),
            (
                "db_printf",
                &|| assert_eq!(db_printf(format_args!("db {}", 1)), 4),
                b"db 1",
                b"",
                b"db 1",
            ),
            (
                "fault",
                &|| KG.fault(format_args!("fault")),
                b"fault\n",
                b"",
                b"fault\n",
            ),
            ("logpri", &|| logpri::<Kg>(LOG_ERR), b"<3>", b"", b""),
            // The log leaves out NUL, CR and DEL; the console NUL alone.
            (
                "control characters",
                &|| KG.printf(format_args!("a\0b\rc\x7f")),
                b"abc",
                b"ab\rc\x7f",
                b"",
            ),
        ]);
        logopen::<Kg>().unwrap();
        run(&[
            ("log, klog open", &err, b"<3>logged 1\n", b"", b""),
            ("addlog, klog open", &addlog, b" more\n", b"", b""),
        ]);
        logclose::<Kg>(None).unwrap();
    }

    /// `constty`: the console's characters go to that terminal instead, one that is held here to
    /// the console after all, and a terminal that refuses them stops being `constty`.
    #[test]
    fn a_console_redirected_to_a_terminal() {
        let _w = world(9041);
        let _b = log::tests::bufs();
        let _c = recording_console();
        let tp = test_tty();
        set_constty(hal::mem::pool::PoolArc::from_ref(&*tp));

        assert_eq!(vprintf::<Kg>(format_args!("to{}", "tty")), 5);
        assert_eq!(printed(), b"");
        assert_eq!(drain(&tp.t_outq), b"totty");

        while_held(&tp, || vprintf::<Kg>(format_args!("busy")));
        assert_eq!(printed(), b"busy");
        assert_eq!(drain(&tp.t_outq), b"");
        assert!(constty::<Kg>().is_some());

        // Closed: tputchar answers -1, constty goes and the same character is the console's.
        tp.t_state_clr(crate::tty::TS_ISOPEN);
        vprintf::<Kg>(format_args!("gone"));
        assert!(constty::<Kg>().is_none());
        assert_eq!(printed(), b"gone");
    }

    /// After a panic a terminal that works stops being `constty` too, at the first character.
    #[test]
    fn a_panic_takes_the_console_back_from_the_terminal() {
        let _w = world(9043);
        let _b = log::tests::bufs();
        let _c = recording_console();
        let tp = test_tty();
        set_constty(hal::mem::pool::PoolArc::from_ref(&*tp));
        kputchar_in::<Kg>(false, b'a', TOCONS, None);
        assert_eq!((printed(), drain(&tp.t_outq)), (std::vec![], b"a".to_vec()));
        kputchar_in::<Kg>(true, b'b', TOCONS, None);
        assert!(constty::<Kg>().is_none());
        assert_eq!((printed(), drain(&tp.t_outq)), (b"b".to_vec(), std::vec![]));
    }

    #[test]
    fn snprintf_cuts_terminates_and_counts_as_the_c() {
        // (the buffer's length, the text, the count, the buffer after)
        let cases: [(usize, &str, usize, &[u8]); 6] = [
            (8, "0123456789", 10, b"0123456\0"),
            (8, "abc", 3, b"abc\0\xaa\xaa\xaa\xaa"),
            (8, "0123456", 7, b"0123456\0"),
            (8, "01234567", 8, b"0123456\0"),
            (1, "xyz", 3, b"\0"),
            (0, "xyz", 3, b""),
        ];
        for (len, text, count, after) in cases {
            let mut buf = std::vec![0xaau8; len];
            assert_eq!(snprintf(&mut buf, format_args!("{text}")), count, "{text}");
            assert_eq!(buf, after, "{text} in {len}");
        }
    }

    /// `%s` stops at the NUL, and a byte that is not ASCII is output as it is.
    #[test]
    fn a_byte_string_prints_its_bytes() {
        assert_eq!(Str(b"abc\0def").to_string(), "abc");
        assert_eq!(Str(b"no nul").to_string(), "no nul");
        assert_eq!(format!("{}", Str(b"x")), "x");
        let mut buf = [0u8; 8];
        assert_eq!(snprintf(&mut buf, format_args!("{}", Str(b"\xff!"))), 2);
        assert_eq!(&buf[..3], b"\xff!\0");
        // A string that is UTF-8 already keeps its bytes, as a `%s` of them.
        assert_eq!(snprintf(&mut buf, format_args!("{}", "\u{e9}")), 2);
        assert_eq!(&buf[..3], b"\xc3\xa9\0");
    }

    /// `kprintf` counts the characters, those that no destination takes too.
    #[test]
    fn kprintf_counts_what_it_formats() {
        let _w = world(9042);
        assert_eq!(kprintf::<Kg>(format_args!("{:>5}", 42), 0, None), 5);
    }

    #[test]
    fn tablefull_logs_the_c_s_line() {
        testutil::install();
        tablefull("prf test");
        assert_eq!(testutil::printf_count("<3>prf test: table is full\n"), 1);
    }

    /// `tprintf_open` gives a handle only to a process with a controlling terminal and holds its
    /// session until `tprintf_close`; `tprintf` logs at `LOG_INFO`, and writes to the terminal
    /// once the session has one.
    #[test]
    fn tprintf_handles_follow_the_controlling_terminal() {
        /// The session's references (`s_count`).
        fn count(s: &SessionRef<Kg>) -> usize {
            match s {
                crate::proc::StaticOrPooled::Pooled(a) => hal::mem::pool::PoolArc::count(a),
                crate::proc::StaticOrPooled::Static(_) => 0,
            }
        }

        // The kernel lock is held (the session is `[K]`), as NFS holds it.
        let (p, _d) = world(9043);
        let _b = log::tests::bufs();
        let _c = recording_console();
        initmsgbuf();
        setsid(p);
        let pr = p.process();
        let sess = {
            let r = klock::reader();
            pr.pgrp(&r).unwrap().pg_session.get(&r).clone().unwrap()
        };
        let base = count(&sess);

        // No controlling terminal: no handle, and closing none is fine.
        assert!(tprintf_open(p).is_none());
        tprintf_close::<Kg>(None);
        // The flag without a controlling vnode is no terminal either.
        pr.ps_flags.fetch_or(PS_CONTROLT, Ordering::Relaxed);
        assert!(tprintf_open(p).is_none());
        assert_eq!(count(&sess), base);

        let vp: &'static Vnode<Kg> = Box::leak(Box::new(Vnode::new_unpooled()));
        sess.ttyvp.set(Some(vp));
        let handle = tprintf_open(p);
        assert!(
            handle
                .as_ref()
                .is_some_and(|h| crate::proc::StaticOrPooled::ptr_eq(h, &sess))
        );
        assert_eq!(count(&sess), base + 1, "the handle holds the session");

        let want = b"<6>nfs server not responding\n";
        let say = || tprintf(&handle, format_args!("nfs server not responding\n"));
        assert_eq!(logged(want, say), want, "without a terminal: the log");
        // The terminal gets the text, not the priority.
        let tp = test_tty();
        *sess.s_ttyp.get_mut(&mut klock::witness()) = Some(tp.clone());
        let text = logged(want, || {
            drain(&tp.t_outq);
            say();
        });
        assert_eq!(text, want);
        assert_eq!(drain(&tp.t_outq), b"nfs server not responding\r\r\n");
        // Without a handle the message still goes to the log.
        let text = logged(b"<6>x", || tprintf::<Kg>(&None, format_args!("x")));
        assert_eq!(text, b"<6>x");
        assert_eq!(printed(), b"", "never the console");

        tprintf_close(handle);
        assert_eq!(count(&sess), base);
        sess.ttyvp.set(None);
    }

    #[test]
    fn a_gap_is_printed_once_per_site() {
        testutil::install();
        let site = || unported!("prf test gap");
        assert_eq!(site(), Errno::ENOSYS);
        assert_eq!(site(), Errno::ENOSYS);
        assert_eq!(testutil::printf_count("unported: prf test gap\n"), 1);
    }

    #[test]
    fn bitmask_prints_the_set_bits_names_as_kprintf() {
        use std::format;
        let d = b"\x10\x01READ\x02WRITE\x03EXEC";
        for (v, want) in [
            (0x5, "5<READ,EXEC>"),
            (0x2, "2<WRITE>"),
            (0, "0"),
            (0x8, "8"),
        ] {
            assert_eq!(format!("{}", Bitmask(v, d)), want);
        }
        // Octal and decimal bases, a bit numbered from 0 by its high bit.
        assert_eq!(
            format!("{}", Bitmask(9, b"\x08\x01ONE\x04FOUR")),
            "11<ONE,FOUR>"
        );
        assert_eq!(format!("{}", Bitmask(0x40, b"\x0a\x86SIX")), "64<SIX>");
        assert_eq!(format!("{}", Bitmask(3, b"\x05")), "");
    }

    #[test]
    fn the_log_keeps_every_byte_but_nul_cr_and_del() {
        let cases = [
            (0u8, false),
            (b'\r', false),
            (0o177, false),
            (b'\n', true),
            (b'a', true),
            (0xff, true),
        ];
        for (c, kept) in cases {
            assert_eq!(logs(c), kept, "{c:#x}");
        }
    }
}
/* </TESTS> */

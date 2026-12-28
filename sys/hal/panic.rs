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
//! `panic(9)`'s core: the image's panic handler, `panicstr`, each CPU's panic buffer, and
//! whether the kernel is past caring about locks.
//!
//! Upstream: sys/kern/subr_prf.c @ 3ce1f3f79392
//! LZ: sys/kern/subr_prf.rs@e8249449d905
//!
//! A `panic!` of any crate of the image ends in the one handler here, with the message it was
//! given; the Rust source location is left out, as the C prints the message alone. What the
//! handler does itself is what no other crate may be trusted with or can do when nothing
//! works: it claims `panicstr`, keeps the first message of the CPU in its buffer
//! (`ci_panicbuf`) and counts how deep the CPU's panics are nested. The rest of `panic()`
//! (the line, the stack trace or ddb, `reboot(9)`) is the registered
//! [`Printf::panic`](crate::prf::Printf::panic)'s.
//!
//! **Past caring** ([`past_caring`], the C's `panicstr || db_active`): the mutexes stop
//! excluding and the kernel lock's release stops checking for witnesses, so that a CPU that
//! stopped with a lock held cannot deadlock the dump or the debugger. `panicstr` is written in
//! this file alone, by a panic and by the trap code's [`fault`]; `db_active` by a
//! [`DbSession`], which only the holder of ddb's one token can open
//! (`hal::cpu::trap::DbCallToken::session`). No function sets either from outside.
//!
//! **What a panic does, by the moment it comes:**
//! - before `printf(9)` is registered: the text goes to the emulator's error output (feature
//!   `qemu`) and the machine stops ([`stop`]);
//! - before `consinit`: as later, the console's characters going nowhere;
//! - on a CPU with no `curcpu()` yet: with [`BOOT_CORE`](crate::cpu::BOOT_CORE)'s buffer;
//! - inside a panic on the same CPU: the text is printed and not kept, and the reboot does not
//!   sync ([`PanicMsg::nosync`]);
//! - past [`DEPTH_MAX`] on the CPU: `panic()` itself is what fails, so the text goes to the polled
//!   console ([`crate::cons`]), which takes no lock, and the machine is reset
//!   ([`stop`]); if formatting that text panics, a fixed line and the reset; if the console panics,
//!   the reset alone. Each step does less than the last, so the reset is reached;
//! - on two CPUs at once: one of them has `panicstr`, the other does not sync; both print, their
//!   characters mixed, and both reboot, as in the C.
//!
//! ## Deviations
//! - The nesting is bounded ([`DEPTH_MAX`]). The C recurses until the stack faults, through ddb
//!   too: a fault in what ddb shows before its first prompt enters ddb again. Here a trap into ddb
//!   goes on with the CPU's count, and only a line that the operator typed starts it again
//!   (`hal::cpu::trap::DbCallToken::answered`): an operator's `call` that panics comes back to a
//!   prompt every time, and a ddb that cannot reach its prompt ends in the reset.
//! - That reset is, on arm64, PSCI's alone ([`crate::cpu::smccc`]): before psci(4) attaches, the CPU is
//!   parked. On amd64 it is `cpu_reset`'s last way, the fault that the processor cannot deliver
//!   (`cpu::triple_fault`), which needs nothing of the kernel's, at any moment of its start.
//! - A character that the 511-byte cut divides is dropped whole; the C keeps its first bytes.
//!
//! ## Redesign
//! - `panicstr` was a pointer to the text (LZ: `AtomicPtr<u8>`, with `hal`'s own flag set beside it by
//!   a public function); it is the word of the CPU that panicked first, 0 before, so claiming it and
//!   being past caring are one store. LZ had one buffer for every `panic()` and one per CPU for
//!   `fault()`; there is one a CPU, the C's, in its [`CpuCore`].
//! - The buffer's bytes are atomics: another CPU may read them (`show panic`) while this one
//!   writes, and no reference to the text is held while it is printed.
//! - The `#[panic_handler]` was in `bsd`, the last crate of the image. rustc compiles its debug
//!   checks of raw pointers (alignment, null) only into crates that can see a handler, so a dev
//!   image now has them here and in the kernel too (some 6,700 sites where there were 200,
//!   95 KB of text); a release image has none, before or after.

use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};

use crate::cons::{Cons, cnputs};
use crate::cpu::{BOOT_CORE, CpuCore, cores, curcpu};

/// `sizeof(ci->ci_panicbuf)`: a message of 511 bytes and its NUL.
pub const PANICBUFSIZE: usize = 512;

/// How deep a CPU's panics may nest and still have the whole of `panic()`: a deeper one has
/// [`last_words`] and the reset.
pub(crate) const DEPTH_MAX: u32 = 2;

/// `ci_panicbuf`: a CPU's panic message, up to its first NUL; empty while the CPU has not
/// panicked.
pub struct PanicBuf([AtomicU8; PANICBUFSIZE]);

impl PanicBuf {
    /// A CPU's before it panics.
    pub(crate) const fn new() -> Self {
        Self([const { AtomicU8::new(0) }; PANICBUFSIZE])
    }

    /// `ci_panicbuf[0] == '\0'`.
    pub fn is_empty(&self) -> bool {
        self.0[0].load(Ordering::Relaxed) == 0
    }

    /// `vsnprintf(ci->ci_panicbuf, sizeof(ci->ci_panicbuf), ..)`: `args`, cut at 511 bytes. By the
    /// buffer's own CPU.
    fn write(&self, args: fmt::Arguments<'_>) {
        let mut w = BufWriter { buf: self, len: 0 };
        // `BufWriter` never fails.
        let _ = fmt::Write::write_fmt(&mut w, args);
        self.0[w.len].store(0, Ordering::Relaxed);
    }
}

impl fmt::Display for PanicBuf {
    /// The message, from a copy: its CPU may be writing it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut text = [0u8; PANICBUFSIZE];
        let mut len = 0;
        for (to, from) in text.iter_mut().zip(&self.0) {
            *to = from.load(Ordering::Relaxed);
            if *to == 0 {
                break;
            }
            len += 1;
        }
        for chunk in text[..len].utf8_chunks() {
            f.write_str(chunk.valid())?;
        }
        Ok(())
    }
}

/// Where [`PanicBuf::write`] is.
struct BufWriter<'a> {
    buf: &'a PanicBuf,
    len: usize,
}

impl fmt::Write for BufWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let room = &self.buf.0[self.len..PANICBUFSIZE - 1];
        for (to, from) in room.iter().zip(s.bytes()) {
            to.store(from, Ordering::Relaxed);
            self.len += 1;
        }
        Ok(())
    }
}

/// `panicstr`: the word of the CPU that panicked first ([`CpuCore::word`], never 0), 0 while
/// none has.
struct Panicstr(AtomicUsize);

impl Panicstr {
    const fn new() -> Self {
        Self(AtomicUsize::new(0))
    }

    /// `atomic_cas_ptr(&panicstr, NULL, ci->ci_panicbuf) == NULL`: whether `core` is the first.
    fn claim(&self, core: &CpuCore) -> bool {
        self.0
            .compare_exchange(0, core.word(), Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// `panicstr != NULL`.
    #[inline]
    fn is_set(&self) -> bool {
        self.0.load(Ordering::Acquire) != 0
    }

    /// `panicstr == ci->ci_panicbuf`.
    fn is(&self, core: &CpuCore) -> bool {
        self.0.load(Ordering::Relaxed) == core.word()
    }
}

/// What a panic says, and what the C's `panic()` found when it began: made here only, for
/// [`Printf::panic`](crate::prf::Printf::panic).
pub struct PanicMsg<'a> {
    /// The CPU whose buffer has the message; `None` for a later panic of the CPU, which is
    /// printed as it is formatted.
    kept: Option<&'a PanicBuf>,
    args: fmt::Arguments<'a>,
    nosync: bool,
}

impl PanicMsg<'_> {
    /// Whether `panicstr` was set already: `bootopt |= RB_NOSYNC`.
    pub fn nosync(&self) -> bool {
        self.nosync
    }
}

#[cfg(not(target_os = "none"))]
impl<'a> PanicMsg<'a> {
    /// A test's message, of no panic: `panicstr` is not claimed.
    pub fn double(args: fmt::Arguments<'a>, nosync: bool) -> Self {
        Self {
            kept: None,
            args,
            nosync,
        }
    }
}

impl fmt::Display for PanicMsg<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kept {
            Some(buf) => fmt::Display::fmt(buf, f),
            None => f.write_fmt(self.args),
        }
    }
}

/// `db_active`: a CPU is in ddb, until this is dropped. A nested one leaves the outer
/// session's. Made by `hal::cpu::trap::DbCallToken::session`.
#[must_use = "dropping it at once leaves ddb"]
pub struct DbSession<'a> {
    flag: &'a AtomicBool,
    outer: bool,
}

impl DbSession<'static> {
    /// The kernel's.
    pub(crate) fn enter() -> Self {
        Self::on(&DB_ACTIVE)
    }
}

impl<'a> DbSession<'a> {
    fn on(flag: &'a AtomicBool) -> Self {
        let outer = flag.swap(true, Ordering::AcqRel);
        Self { flag, outer }
    }
}

impl Drop for DbSession<'_> {
    fn drop(&mut self) {
        self.flag.store(self.outer, Ordering::Release);
    }
}

/// The kernel's `panicstr`.
static PANICSTR: Panicstr = Panicstr::new();

/// The kernel's `db_active`.
static DB_ACTIVE: AtomicBool = AtomicBool::new(false);

/// The image's panic handler, and `panic()`: handle an unresolvable fatal error. What is not
/// here is [`Printf::panic`](crate::prf::Printf::panic)'s. One function, since every frame here
/// is one less of the caller's in ddb's stack trace.
#[cfg(target_os = "none")]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    let message = info.message();
    let args = format_args!("{message}");
    let core = curcpu();
    let depth = core.panic_deeper();
    if depth <= DEPTH_MAX {
        let msg = begin(&PANICSTR, core, args);
        // Not in the C: the text for a boot with no console yet.
        crate::boot::early_write(format_args!("panic: {args}\n"));
        if let Some(p) = crate::bridges::printf() {
            p.panic(&msg)
        }
    } else {
        last_words(depth, args);
    }
    stop()
}

/// A panic of `core`'s begins: `panicstr` claimed, `args` kept if they are the CPU's first.
#[cfg(any(target_os = "none", test))]
fn begin<'a>(panicstr: &Panicstr, core: &'a CpuCore, args: fmt::Arguments<'a>) -> PanicMsg<'a> {
    let nosync = !panicstr.claim(core);
    // All panic messages are printed, but only the first panic on a given CPU is written to
    // its panicbuf.
    let buf = core.panicbuf();
    let kept = buf.is_empty().then(|| {
        buf.write(args);
        buf
    });
    PanicMsg { kept, args, nosync }
}

/// What a panic nested `depth` deep, past [`DEPTH_MAX`], says before [`stop`]: `args`, on the
/// polled console. Formatting `args` may be what panics, and then the console: one deeper says
/// a fixed line, and the next nothing.
#[cfg_attr(
    not(any(target_os = "none", test)),
    allow(
        dead_code,
        reason = "the panic handler and the machine's trap code call it"
    )
)]
fn last_words(depth: u32, args: fmt::Arguments<'_>) {
    match depth.saturating_sub(DEPTH_MAX) {
        1 => {
            cnputs(b"panic: ");
            // `Cons` never fails.
            let _ = fmt::Write::write_fmt(&mut Cons, args);
            cnputs(b"\n");
            crate::boot::early_write(format_args!("panic: {args}\n"));
        }
        2 => cnputs(b"\npanic: the text of a panic panicked\n"),
        _ => {}
    }
}

/// The end of a panic that nothing above can finish: the emulator's exit with a failure
/// (feature `qemu`), else the machine reset, by its firmware or, on amd64, by a fault that the
/// processor cannot deliver; where the firmware does not, the CPU parked with its interrupts masked.
pub(crate) fn stop() -> ! {
    #[cfg(feature = "qemu")]
    crate::cpu::qemu::exit(crate::cpu::qemu::ExitStatus::Failure);
    #[cfg(all(not(feature = "qemu"), target_os = "none", target_arch = "x86_64"))]
    crate::cpu::triple_fault();
    #[cfg(not(any(feature = "qemu", all(target_os = "none", target_arch = "x86_64"))))]
    {
        crate::cpu::smccc::reset();
        let _masked = crate::cpu::intr_disable();
        loop {
            crate::cpu::cpu_wfi();
        }
    }
}

/// `fault(fmt, ...)` of the machine's trap code (`machdep.c`): `panicstr` claimed for this CPU, `args`
/// written to its buffer, whatever it held, and printed
/// ([`Printf::fault`](crate::prf::Printf::fault)). The `panic()` that follows then finds
/// `panicstr` set. A fault as deep as [`DEPTH_MAX`] in the CPU's panics ends as a panic there
/// would: the debugger that would take it is what faults.
#[cfg_attr(
    not(target_os = "none"),
    allow(dead_code, reason = "the machine's trap code alone calls it")
)]
pub(crate) fn fault(args: fmt::Arguments<'_>) {
    let core = curcpu();
    let depth = core.panic_depth() + 1;
    if depth > DEPTH_MAX {
        last_words(depth, args);
        stop();
    }
    PANICSTR.claim(core);
    let buf = core.panicbuf();
    buf.write(args);
    // Not in the C, as in `panic`.
    crate::boot::early_write(format_args!("fault: {buf}\n"));
    crate::prf::fault(format_args!("{buf}"));
}

/// The CPUs that panicked, with their messages, and whether each was the first (`panicstr ==
/// ci->ci_panicbuf`): what ddb's `show panic` walks `CPU_INFO_FOREACH` for. The core that
/// answers before a CPU has its own comes first, as it can be no other's.
pub fn messages() -> impl Iterator<Item = (bool, &'static CpuCore, &'static PanicBuf)> {
    core::iter::once(&BOOT_CORE)
        .chain(cores())
        .filter(|c| !c.panicbuf().is_empty())
        .map(|c| (PANICSTR.is(c), c, c.panicbuf()))
}

/// `panicstr != NULL`: the kernel panicked. Unlike [`past_caring`], ddb alone does not make it
/// true: `vfs_shutdown` syncs the file systems from ddb's `boot sync` but not after a panic, as
/// the C tests `panicstr` there.
#[inline]
pub fn panicking() -> bool {
    PANICSTR.is_set()
}

/// `db_active != 0`: a CPU is in ddb.
#[inline]
pub fn db_active() -> bool {
    DB_ACTIVE.load(Ordering::Acquire)
}

/// `panicstr || db_active`: after a panic or inside ddb the locks stop excluding, so a CPU
/// that stopped holding one cannot deadlock the debugger or the dump.
#[inline]
pub fn past_caring() -> bool {
    panicking() || db_active()
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::boxed::Box;
    use std::cell::RefCell;
    use std::string::{String, ToString};
    use std::vec::Vec;

    use super::*;
    use crate::cpu::smccc::{self, Conduit};
    use crate::testutil;

    /// A CPU of the test's own; its panics are not the process's, whose other tests' locks a
    /// real `panicstr` would open.
    fn cpu() -> &'static CpuCore {
        Box::leak(Box::new(CpuCore::new()))
    }

    #[test]
    fn the_first_cpu_has_panicstr_and_the_others_do_not_sync() {
        let (panicstr, a, b) = (Panicstr::new(), cpu(), cpu());
        assert!(!panicstr.is_set());
        let first = begin(&panicstr, a, format_args!("one {}", 1));
        assert!(!first.nosync() && panicstr.is_set());
        assert_eq!(first.to_string(), "one 1");
        let second = begin(&panicstr, b, format_args!("two"));
        assert!(second.nosync());
        assert_eq!(second.to_string(), "two");
        // Each CPU keeps its own message; the first one's is `panicstr`.
        assert_eq!(a.panicbuf().to_string(), "one 1");
        assert_eq!(b.panicbuf().to_string(), "two");
        assert!(panicstr.is(a) && !panicstr.is(b));
        assert!(!panicking(), "the kernel's own is untouched");
    }

    #[test]
    fn a_cpu_keeps_its_first_message() {
        let (panicstr, c) = (Panicstr::new(), cpu());
        assert!(!begin(&panicstr, c, format_args!("a")).nosync());
        let nested = begin(&panicstr, c, format_args!("b"));
        assert!(nested.nosync());
        assert_eq!(nested.to_string(), "b", "printed");
        assert_eq!(c.panicbuf().to_string(), "a", "and not kept");
    }

    std::thread_local! {
        /// What the thread's firmware was asked, and whether the text was out by then.
        static RESETS: RefCell<Vec<(u32, bool)>> = const { RefCell::new(Vec::new()) };
    }

    /// The panic past the bound: its text on the console, then the reset, and only a reset that
    /// comes back leaves the CPU to be parked. A panic while that text is formatted says the
    /// fixed line, and one in the console nothing: both reset too.
    #[test]
    fn a_panic_too_deep_says_its_text_then_resets() {
        /// `SYSTEM_RESET` that comes back.
        fn firmware(_: Conduit, fid: u32, _: u64, _: u64, _: u64) -> u64 {
            let said = testutil::console_saw(b"panic: too deep 3\n");
            RESETS.with(|r| r.borrow_mut().push((fid, said)));
            u64::MAX
        }
        testutil::install();
        assert!(smccc::record_reset(Conduit::Hvc, 0x8400_0009));
        smccc::set_firmware(Some(firmware));

        last_words(DEPTH_MAX, format_args!("the whole of panic()'s, not this"));
        assert!(!testutil::console_saw(b"not this"));
        last_words(DEPTH_MAX + 1, format_args!("too deep {}", 3));
        smccc::reset(); // `stop`'s, before it parks
        assert_eq!(RESETS.take(), [(0x8400_0009, true)]);

        last_words(DEPTH_MAX + 2, format_args!("its text panics"));
        assert!(testutil::console_saw(
            b"\npanic: the text of a panic panicked\n"
        ));
        last_words(DEPTH_MAX + 3, format_args!("the console panics"));
        assert!(!testutil::console_saw(b"its text panics"));
        assert!(!testutil::console_saw(b"the console panics"));
        smccc::set_firmware(None);
    }

    #[test]
    fn a_message_is_cut_at_511_bytes() {
        let text = "0123456789abcdef".repeat(40);
        for (len, kept) in [
            (0, 0),
            (1, 1),
            (510, 510),
            (511, 511),
            (512, 511),
            (640, 511),
        ] {
            let buf = PanicBuf::new();
            buf.write(format_args!("{}", &text[..len]));
            assert_eq!(buf.to_string(), &text[..kept], "{len}");
            assert_eq!(buf.is_empty(), len == 0);
        }
        // In pieces too, and a character is never half there.
        let buf = PanicBuf::new();
        buf.write(format_args!("{}{}é", &text[..500], &text[..10]));
        assert_eq!(buf.to_string().len(), 510);
        let buf = PanicBuf::new();
        buf.write(format_args!("{}é!", &text[..100]));
        assert!(buf.to_string().ends_with("é!"));
    }

    #[test]
    fn a_shorter_fault_replaces_the_text_whole() {
        let buf = PanicBuf::new();
        buf.write(format_args!("a long message"));
        buf.write(format_args!("short"));
        assert_eq!(buf.to_string(), "short");
    }

    #[test]
    fn a_nested_session_leaves_the_outer_one_in_ddb() {
        let flag = AtomicBool::new(false);
        let on = || flag.load(Ordering::Relaxed);
        {
            let _outer = DbSession::on(&flag);
            assert!(on());
            {
                let _inner = DbSession::on(&flag);
                assert!(on());
            }
            assert!(on(), "still the outer session's");
        }
        assert!(!on());
        assert!(!db_active(), "the kernel's own is untouched");
    }

    /// The text goes out twice (the emulator's error output, then the console), whether it is
    /// read from the buffer or formatted each time.
    #[test]
    fn a_message_reads_the_same_twice() {
        fn read(c: &CpuCore, args: fmt::Arguments<'_>) -> [String; 2] {
            let msg = begin(&Panicstr::new(), c, args);
            [msg.to_string(), msg.to_string()]
        }
        let c = cpu();
        for n in [255, 16] {
            let want = std::format!("x-{n:x}");
            assert_eq!(
                read(c, format_args!("x-{n:x}")),
                [want.as_str(), want.as_str()]
            );
        }
        assert_eq!(c.panicbuf().to_string(), "x-ff");
    }
}
/* </TESTS> */

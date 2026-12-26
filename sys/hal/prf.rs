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
/* </LICENSES> */

/* <CODE> */
//! `printf(9)` for `hal` and for the kernel's code that names no glue: the lines go where the
//! C's `printf` puts them, the console and the message buffer (`dmesg`).
//!
//! Not an OpenBSD file. `printf(9)`, its lock and the message buffer are the kernel's
//! (`kernel::base::prf`, above this crate), so they arrive through the [`Printf`] slot, which the
//! boot fills once, before the machine's early init (`kernel::base::init::register_early`).
//! [`crate::cons::Cons`] is the console primitive and skips the message buffer; a line the C prints with `printf` goes through [`printf`] instead.
//!
//! **Before registration** (the host tests that register none) a line is dropped and
//! counted ([`dropped`]), as the console drops a character before `consinit()`.
//!
//! ## Redesign
//! - Not a port: `printf(9)` is the kernel's, reached through one trait object that takes the
//!   formatted arguments (`format_args!`), so nothing is formatted twice and no buffer is
//!   needed here.

use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::bridges;
use crate::panic::PanicMsg;

/// The lines printed before `printf(9)` was registered.
static DROPPED: AtomicU64 = AtomicU64::new(0);

/// `printf(9)`, as the kernel implements it (`kernel::base::prf::KernPrintf`: the console and
/// the message buffer, under `printf`'s lock).
pub trait Printf: Sync {
    /// `printf(fmt, ...)`: `args` formatted onto the console and into the message buffer.
    fn printf(&self, args: fmt::Arguments<'_>);

    /// `log(level, fmt, ...)` (`log(9)`): `args` into the message buffer after its
    /// `<level>` priority, and onto the console while `/dev/klog` is closed. The default
    /// prints the line (a `printf` without a log).
    fn log(&self, level: i32, args: fmt::Arguments<'_>) {
        let _ = level;
        self.printf(args);
    }

    /// The end of `fault(fmt, ...)` of the machine's trap code (`crate::panic::fault`, which
    /// claimed `panicstr`): its message on a line of its own (`db_printf("%s\n")` under `DDB`),
    /// before the `panic(9)` or the debugger that follows. The default prints the line.
    fn fault(&self, args: fmt::Arguments<'_>) {
        self.printf(format_args!("{args}\n"));
    }

    /// `panic(9)` from where `panicstr` is claimed on (`crate::panic`): `panic: ` and the
    /// message, then ddb or a stack trace, then `reboot(9)`, without a sync if the message says
    /// so ([`PanicMsg::nosync`]). It may panic itself: the machine's handler counts. The
    /// default prints the line and stops the machine.
    fn panic(&self, msg: &PanicMsg<'_>) -> ! {
        self.printf(format_args!("panic: {msg}\n"));
        crate::panic::stop()
    }

    /// `splassert_fail(wantipl, haveipl, func)`: an `spl` assertion failed; the kernel's
    /// `splassert_ctl` decides what follows (print, a stack trace, ddb, `panic(9)`); `false`
    /// when it says that nobody checks (`splassert_ctl <= 0`), and then nothing was done. The
    /// default prints the C's line.
    fn splassert_fail(&self, wantipl: i32, haveipl: i32, func: &str) -> bool {
        self.printf(format_args!(
            "splassert: {func}: want {wantipl} have {haveipl}\n"
        ));
        true
    }
}

/// `printf(9)`: `args` to the console and the message buffer; dropped (and counted) before
/// `printf` is registered.
pub fn printf(args: fmt::Arguments<'_>) {
    match bridges::printf() {
        Some(p) => p.printf(args),
        None => {
            DROPPED.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// [`Printf::fault`]; dropped (and counted) before `printf` is registered.
#[cfg_attr(
    not(all(target_os = "none", target_arch = "aarch64")),
    allow(dead_code, reason = "the machine's trap code alone calls it")
)]
pub(crate) fn fault(args: fmt::Arguments<'_>) {
    match bridges::printf() {
        Some(p) => p.fault(args),
        None => {
            DROPPED.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// `splassert_fail(wantipl, haveipl, func)` (`hal::cpu::intr::splassert_check`'s report),
/// through the registered `printf`; nothing before it (no console yet). Whether the assertions
/// are on ([`Printf::splassert_fail`]), as they are before it (`splassert_ctl` starts at 1).
pub fn splassert_fail(wantipl: i32, haveipl: i32, func: &str) -> bool {
    bridges::printf().is_none_or(|p| p.splassert_fail(wantipl, haveipl, func))
}

/// `log(9)`: `args` at priority `level` (`LOG_ERR`, ...) into the message buffer, and onto the
/// console while nobody reads `/dev/klog`; dropped (and counted) before `printf` is
/// registered.
pub fn log(level: i32, args: fmt::Arguments<'_>) {
    match bridges::printf() {
        Some(p) => p.log(level, args),
        None => {
            DROPPED.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// The lines dropped because `printf(9)` was not registered yet.
pub fn dropped() -> u64 {
    DROPPED.load(Ordering::Relaxed)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil;

    #[test]
    fn a_line_reaches_printf() {
        testutil::install();
        printf(format_args!("prf{} ok\n", 7));
        assert!(testutil::printf_saw("prf7 ok\n"));
    }

    #[test]
    fn a_log_line_reaches_the_bridge() {
        testutil::install();
        // the double keeps `Printf::log`'s default: the line through its printf
        log(3, format_args!("prf log {}\n", 3));
        assert!(testutil::printf_saw("prf log 3\n"));
    }
}
/* </TESTS> */

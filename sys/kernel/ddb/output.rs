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
 * Mach Operating System
 * Copyright (c) 1993,1992,1991,1990 Carnegie Mellon University
 * All Rights Reserved.
 *
 * Permission to use, copy, modify and distribute this software and its
 * documentation is hereby granted, provided that both the copyright
 * notice and this permission notice appear in all copies of the
 * software, derivative works or modified versions, and any portions
 * thereof, and that both notices appear in supporting documentation.
 *
 * CARNEGIE MELLON ALLOWS FREE USE OF THIS SOFTWARE IN ITS "AS IS"
 * CONDITION.  CARNEGIE MELLON DISCLAIMS ANY LIABILITY OF ANY KIND FOR
 * ANY DAMAGES WHATSOEVER RESULTING FROM THE USE OF THIS SOFTWARE.
 *
 * Carnegie Mellon requests users of this software to return to
 *
 *  Software Distribution Coordinator  or  Software.Distribution@CS.CMU.EDU
 *  School of Computer Science
 *  Carnegie Mellon University
 *  Pittsburgh PA 15213-3890
 *
 * any improvements or extensions that they make and grant Carnegie Mellon
 * the rights to redistribute these changes.
 *
 * 	Author: David B. Golub, Carnegie Mellon University
 *	Date:	8/90
 */
/* </LICENSES> */

/* <CODE> */
//! Printf and character output for the debugger: `ddb/db_output.c` and `<ddb/db_output.h>`.
//!
//! Upstream: sys/ddb/db_output.c @ 3ce1f3f79392
//! Upstream: sys/ddb/db_output.h @ 3ce1f3f79392
//! LZ: sys/ddb/db_output.rs@e8249449d905
//!
//! Character output tracks the position in the line. To do this correctly, we should know how
//! wide the output device is; then we could zero the line position when the output device
//! wraps around to the start of the next line. Instead, we count the number of spaces printed
//! since the last printing character so that we don't print trailing spaces. This avoids most
//! of the wraparounds.
//!
//! [`db_printf`] is `subr_prf.c`'s, which the header declares.
//!
//! ## Deviations
//! - `db_more`'s `q` calls `db_error(0)`, which cannot unwind out of `db_printf` here
//!   (`docs/C_TO_RUST.md`, the `db_error` row): it sets [`DbOutput::quit`] instead, which
//!   drops every character `db_putchar` is given until `db_command_loop` clears it before its
//!   next prompt. Every walk that prints ends there too: it writes through a `core::fmt::Write`
//!   that fails (`command.rs`'s `DbOut`) or asks `quit`; what goes on in silence is a list with
//!   its own end.
//! - `db_format` returns the formatted bytes as a slice of `buf`; its `#` alternate form is
//!   Rust's (`0x`, `0o`), which differs from C's `%#lo` (`0`) for octal.
//! - `set $tabstops` takes any value, which counts as the nearest of the 1 to 16 that
//!   `sysctl ddb.tab_stop_width` takes. The C divides by 0, never leaves `db_force_whitespace` or
//!   prints two thousand million spaces (OPENBSD_BUGS, row 1165). A `$maxwidth` far below 0 does not wrap around in
//!   `db_end_line`.
//! - `db_stack_dump`'s limit is 128 frames: the C's 256, which counts two a frame on arm64
//!   (OPENBSD_BUGS, row 1183).
//!
//! ## Redesign
//! - The variables are a [`DbOutput`], a member of the debugger ([`Ddb`]); each is an atomic,
//!   since `sysctl ddb` writes some and `printf(9)` prints through the others from any CPU.
//! - `db_stack_dump` reads its own frame's address with `hal::cpu::trap::frame_address` and is
//!   not inlined, so the trace starts at the function that calls it.

use core::fmt::{self, Arguments};
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};

use hal::cpu::cpu_number;
use hal::cpu::trap::frame_address;

use super::command::db_error;
use super::machine::db_stack_trace_print;
use super::var::Ddb;
use crate::base::prf::{format_to, log_putchar, printf, snprintf};
use crate::dev::cons::{cngetc, cnputc};

/// Maximum line.
pub const DB_MAX_LINE: i32 = 24;
/// Maximum width.
pub const DB_MAX_WIDTH: i32 = 80;

/// Minimum max width.
const DB_MIN_MAX_WIDTH: i32 = 20;
/// Minimum max line.
const DB_MIN_MAX_LINE: i32 = 3;

/// The least width of a tab stop (`sysctl ddb.tab_stop_width`'s bounds, `db_usrreq.c`).
pub const DB_MIN_TAB_STOP: i32 = 1;
/// The greatest.
pub const DB_MAX_TAB_STOP: i32 = 16;

/// `CTRL(c)` as `db_output.c` defines it: `(c) & 0xff`, which on a byte is the byte itself.
#[allow(clippy::identity_op)] // the C expression, kept so the quirk stays visible
const fn ctrl(c: u8) -> u8 {
    c & 0xff
}

/// `DB_FORMAT_Z`: hexadecimal, whatever the radix.
pub const DB_FORMAT_Z: i32 = 1;
/// `DB_FORMAT_R`: in the current radix, signed.
pub const DB_FORMAT_R: i32 = 2;
/// `DB_FORMAT_N`: in the current radix, unsigned.
pub const DB_FORMAT_N: i32 = 3;
/// Should be plenty for all formats.
pub const DB_FORMAT_BUF_SIZE: usize = 64;

/// The output's variables.
pub struct DbOutput {
    /// `db_output_position`: output column.
    position: AtomicI32,
    /// `db_output_line`: output line number.
    line: AtomicI32,
    /// `db_last_non_space`: last non-space character.
    last_non_space: AtomicI32,
    /// `db_tab_stop_width`: how wide are tab stops?
    pub tab_stop_width: AtomicI32,
    /// `db_max_line`: output max lines.
    pub max_line: AtomicI32,
    /// `db_max_width`: output line width.
    pub max_width: AtomicI32,
    /// `db_radix`: output numbers radix.
    pub radix: AtomicI32,
    /// Set by `db_more`'s `q`: the output of the current command is dropped (C's `db_error(0)`
    /// from `db_more`). `db_command_loop` clears it before each prompt.
    pub quit: AtomicBool,
    /// `db_stack_dump`'s `intrace`: the CPU printing a trace, its number and 1; 0 for none.
    intrace: AtomicUsize,
}

impl DbOutput {
    /// Column 0 of the first line, with the defaults of `db_output.c`.
    pub(super) const fn new() -> Self {
        Self {
            position: AtomicI32::new(0),
            line: AtomicI32::new(0),
            last_non_space: AtomicI32::new(0),
            tab_stop_width: AtomicI32::new(8),
            max_line: AtomicI32::new(DB_MAX_LINE),
            max_width: AtomicI32::new(DB_MAX_WIDTH),
            radix: AtomicI32::new(16),
            quit: AtomicBool::new(false),
            intrace: AtomicUsize::new(0),
        }
    }

    /// `db_radix`.
    pub fn radix(&self) -> i32 {
        self.radix.load(Ordering::Relaxed)
    }

    /// Starts a page: `db_output_line = 0`.
    pub fn new_page(&self) {
        self.line.store(0, Ordering::Relaxed);
    }

    /// The end of a line was printed.
    fn new_line(&self) {
        self.position.store(0, Ordering::Relaxed);
        self.last_non_space.store(0, Ordering::Relaxed);
        self.line.fetch_add(1, Ordering::Relaxed);
    }

    /// `NEXT_TAB(i)`: the first tab stop after column `i`.
    fn next_tab(&self, i: i32) -> i32 {
        let w = self.tab_stop_width.load(Ordering::Relaxed);
        let w = w.clamp(DB_MIN_TAB_STOP, DB_MAX_TAB_STOP);
        (i / w).saturating_add(1).saturating_mul(w)
    }

    /// Test-only: numbers are read and printed in `radix`.
    #[cfg(test)]
    pub fn set_radix(&self, radix: i32) {
        self.radix.store(radix, Ordering::Relaxed);
    }
}

/// `db_force_whitespace`: force pending whitespace.
pub fn db_force_whitespace(ddb: &Ddb) {
    let position = ddb.out.position.load(Ordering::Relaxed);
    let mut last_print = ddb.out.last_non_space.load(Ordering::Relaxed);
    while last_print < position {
        let next_tab = ddb.out.next_tab(last_print);
        if next_tab <= position {
            while last_print < next_tab {
                // DON'T send a tab!!!
                cnputc(i32::from(b' '));
                last_print += 1;
            }
        } else {
            cnputc(i32::from(b' '));
            last_print += 1;
        }
    }
    ddb.out.last_non_space.store(position, Ordering::Relaxed);
}

/// `db_more`: pauses the output at the end of a page and waits for a key.
fn db_more(ddb: &Ddb) {
    for &p in b"--db_more--" {
        cnputc(i32::from(p));
    }
    let quit_output = match cngetc() as u8 {
        b' ' => {
            ddb.out.line.store(0, Ordering::Relaxed);
            false
        }
        c if c == b'q' || c == ctrl(b'c') => {
            ddb.out.line.store(0, Ordering::Relaxed);
            true
        }
        _ => {
            ddb.out.line.fetch_sub(1, Ordering::Relaxed);
            false
        }
    };
    for &p in b"\x08\x08\x08\x08\x08\x08\x08\x08\x08\x08\x08           \x08\x08\x08\x08\x08\x08\x08\x08\x08\x08\x08"
    {
        cnputc(i32::from(p));
    }
    if quit_output {
        let _ = db_error(ddb, None);
        ddb.out.quit.store(true, Ordering::Relaxed);
    }
}

/// `db_putchar`: prints `c`, keeping track of the column and the line, paginating every
/// `db_max_line` lines and wrapping at `db_max_width`.
pub fn db_putchar(ddb: &Ddb, c: i32) {
    if ddb.out.quit.load(Ordering::Relaxed) {
        return;
    }
    let max_line = ddb.out.max_line.load(Ordering::Relaxed);
    if max_line >= DB_MIN_MAX_LINE && ddb.out.line.load(Ordering::Relaxed) >= max_line - 1 {
        db_more(ddb);
        if ddb.out.quit.load(Ordering::Relaxed) {
            return;
        }
    }

    if c > i32::from(b' ') && c <= i32::from(b'~') {
        // Printing character. If we have spaces to print, print them first. Use tabs if
        // possible.
        db_force_whitespace(ddb);
        cnputc(c);
        let position = ddb
            .out
            .position
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        let max_width = ddb.out.max_width.load(Ordering::Relaxed);
        if max_width >= DB_MIN_MAX_WIDTH && position >= max_width - 1 {
            // auto new line
            cnputc(i32::from(b'\n'));
            ddb.out.new_line();
        }
        ddb.out
            .last_non_space
            .store(ddb.out.position.load(Ordering::Relaxed), Ordering::Relaxed);
    } else if c == i32::from(b'\n') {
        // Return
        cnputc(c);
        ddb.out.new_line();
    } else if c == i32::from(b'\t') {
        // assume tabs every 8 positions
        let position = ddb.out.position.load(Ordering::Relaxed);
        ddb.out
            .position
            .store(ddb.out.next_tab(position), Ordering::Relaxed);
    } else if c == i32::from(b' ') {
        // space
        ddb.out.position.fetch_add(1, Ordering::Relaxed);
    } else if c == 0o7 {
        // bell
        cnputc(c);
    }
    // other characters are assumed non-printing
}

/// `db_printf`, `db_vprintf` (`subr_prf.c`): `printf` through [`db_putchar`], and into the
/// message buffer while `db_log` is set. Returns how many characters it made.
pub fn db_printf(ddb: &Ddb, args: Arguments<'_>) -> usize {
    let logged = ddb.log.load(Ordering::Relaxed) != 0;
    format_to(args, |c| {
        if logged {
            log_putchar(c);
        }
        db_putchar(ddb, i32::from(c));
    })
}

/// `db_print_position`: the current output column.
pub fn db_print_position(ddb: &Ddb) -> i32 {
    ddb.out.position.load(Ordering::Relaxed)
}

/// `db_end_line`: ends the line unless `space` more columns fit.
pub fn db_end_line(ddb: &Ddb, space: i32) {
    let max_width = ddb.out.max_width.load(Ordering::Relaxed);
    if db_print_position(ddb) >= max_width.saturating_sub(space) {
        db_printf(ddb, format_args!("\n"));
    }
}

/// `db_format`: a replacement for the non-standard `%z`, `%n` and `%r` printf formats in
/// `db_printf`. `val` is the value we want printed, `format` one of `DB_FORMAT_[ZRN]`, `alt`
/// whether to provide an "alternate" format (`#` in the printf format), `width` the field
/// width (0 is the same as no width specifier). Returns the formatted bytes, a prefix of `buf`.
pub fn db_format<'a>(
    ddb: &Ddb,
    buf: &'a mut [u8],
    val: i64,
    format: i32,
    alt: bool,
    width: usize,
) -> &'a [u8] {
    let radix = ddb.out.radix();
    // The leading '-' is a nasty (and beautiful) idea from NetBSD
    let (sign, val) = if val < 0 && format != DB_FORMAT_N {
        ("-", val.wrapping_neg() as u64)
    } else {
        ("", val as u64)
    };
    if format == DB_FORMAT_Z || radix == 16 {
        if alt {
            snprintf(buf, format_args!("{sign}{val:#width$x}"));
        } else {
            snprintf(buf, format_args!("{sign}{val:width$x}"));
        }
    } else if radix == 8 {
        if alt {
            snprintf(buf, format_args!("{sign}{val:#width$o}"));
        } else {
            snprintf(buf, format_args!("{sign}{val:width$o}"));
        }
    } else {
        snprintf(buf, format_args!("{sign}{val:width$}"));
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    &buf[..end]
}

/// `printf(9)` as the writer of a trace, each line one call of it.
struct Printf;

impl fmt::Write for Printf {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.write_fmt(format_args!("{s}"))
    }

    fn write_fmt(&mut self, args: Arguments<'_>) -> fmt::Result {
        printf(args);
        Ok(())
    }
}

/// `db_stack_dump`: prints a stack trace of the current CPU through `printf`, guarding against
/// a fault while tracing.
#[inline(never)]
pub fn db_stack_dump(ddb: &Ddb) {
    let me = cpu_number() + 1;
    let intrace = &ddb.out.intrace;
    if let Err(tracing) = intrace.compare_exchange(0, me, Ordering::AcqRel, Ordering::Acquire) {
        if tracing == me {
            printf(format_args!("Faulted in traceback, aborting...\n"));
        } else {
            printf(format_args!("Parallel traceback, suppressed...\n"));
        }
        return;
    }

    printf(format_args!("Starting stack trace...\n"));
    db_stack_trace_print(
        ddb,
        frame_address(),
        true,
        128, /* low limit */
        b"",
        &mut Printf,
    );
    printf(format_args!("End of stack trace.\n"));
    intrace.store(0, Ordering::Release);
}

/// `trace/t tid`, on the console from outside the debugger, for the self-test of the switch.
#[cfg(all(feature = "qemu", target_os = "none", target_arch = "x86_64"))]
pub(crate) fn db_trace_thread(tid: i32) {
    db_stack_trace_print(
        crate::ddb::var::ddb(),
        tid as usize,
        true,
        16,
        b"t",
        &mut Printf,
    );
}

/// `db_resize`: sets the page size.
pub fn db_resize(ddb: &Ddb, cols: i32, rows: i32) {
    ddb.out.max_width.store(cols, Ordering::Relaxed);
    ddb.out.max_line.store(rows, Ordering::Relaxed);
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use super::*;
    use crate::ddb::var::tests::shown;
    use crate::dev::cons::tests::recording_console;

    /// A debugger whose tab stops are `width` columns apart, without pages.
    fn tabs(width: i32) -> Ddb {
        let ddb = Ddb::new();
        ddb.out.max_line.store(0, Ordering::Relaxed);
        ddb.out.tab_stop_width.store(width, Ordering::Relaxed);
        ddb
    }

    /// What the console is given for `text`.
    fn output(ddb: &Ddb, text: &[u8]) -> Vec<u8> {
        let _console = recording_console();
        for &c in text {
            db_putchar(ddb, i32::from(c));
        }
        shown()
    }

    #[test]
    fn tabs_and_columns() {
        let ddb = &tabs(8);
        assert_eq!(ddb.out.next_tab(0), 8);
        assert_eq!(ddb.out.next_tab(7), 8);
        assert_eq!(ddb.out.next_tab(8), 16);
        db_putchar(ddb, i32::from(b'\t'));
        assert_eq!(db_print_position(ddb), 8);
        db_putchar(ddb, i32::from(b' '));
        assert_eq!(db_print_position(ddb), 9);
        db_putchar(ddb, i32::from(b'x'));
        assert_eq!(db_print_position(ddb), 10);
        db_putchar(ddb, i32::from(b'\n'));
        assert_eq!(db_print_position(ddb), 0);
        assert_eq!(ddb.out.line.load(Ordering::Relaxed), 1);
        assert_eq!(ctrl(b'c'), b'c');
        // Blanks wait for a printing character: none are left at the end of a line.
        assert_eq!(output(ddb, b"a\tb  \n"), b"a       b\n");
    }

    /// `set $tabstops` with what is no width: the C divides by 0, never comes back or prints as
    /// many spaces as it says (row 1165).
    #[test]
    fn a_tab_stop_of_any_width_is_of_1_to_16() {
        for width in [0, -1, -8, i32::MIN] {
            let ddb = &tabs(width);
            assert_eq!(output(ddb, b"a\tb\n"), b"a b\n", "$tabstops = {width}");
        }
        for width in [i32::MAX, i32::MAX - 1, 0x4000_0001, 17] {
            let ddb = &tabs(width);
            let mut wide = std::vec![b' '; 18];
            (wide[0], wide[16], wide[17]) = (b'a', b'b', b'\n');
            assert_eq!(output(ddb, b"a\tb\n"), wide, "$tabstops = {width}");
            for i in [0, 1, 79, 0x4000_0001, i32::MAX - 1] {
                assert!(ddb.out.next_tab(i) > i, "$tabstops = {width}, column {i}");
            }
        }
    }

    /// `set $maxwidth` and `set $lines` take any value too: below the least that makes sense,
    /// lines do not wrap and pages do not end.
    #[test]
    fn a_width_and_a_page_of_any_size() {
        for n in [0, -1, i32::MIN, i32::MAX] {
            let ddb = &tabs(8);
            ddb.out.max_width.store(n, Ordering::Relaxed);
            ddb.out.max_line.store(n, Ordering::Relaxed);
            let line = [b'x'; 100];
            assert_eq!(output(ddb, &line), line, "$maxwidth = {n}");
            db_end_line(ddb, 12);
            db_end_line(ddb, -12);
        }
        let ddb = &tabs(8);
        let out = output(ddb, &[b'x'; 100]);
        assert_eq!(out.iter().position(|&c| c == b'\n'), Some(79));
    }

    /// The end of a page asks; without an answer the output goes on a line at a time.
    #[test]
    fn the_end_of_a_page_asks() {
        let ddb = &Ddb::new();
        db_resize(ddb, 80, 3);
        let out = output(ddb, b"1\n2\n3\n");
        let asked = out.windows(8).filter(|w| w == b"db_more-").count();
        assert_eq!(asked, 1);
        assert!(out.ends_with(b"3\n"));
    }

    #[test]
    fn format_variants() {
        let ddb = &Ddb::new();
        let mut buf = [0u8; DB_FORMAT_BUF_SIZE];
        let mut format =
            |val, format, alt, width| db_format(ddb, &mut buf, val, format, alt, width).to_vec();
        assert_eq!(format(255, DB_FORMAT_R, false, 0), b"ff");
        assert_eq!(format(-255, DB_FORMAT_R, true, 0), b"-0xff");
        assert_eq!(format(-1, DB_FORMAT_N, false, 0), b"ffffffffffffffff");
        assert_eq!(format(5, DB_FORMAT_Z, false, 4), b"   5");
        ddb.out.set_radix(8);
        assert_eq!(format(8, DB_FORMAT_R, false, 0), b"10");
        assert_eq!(format(8, DB_FORMAT_Z, false, 0), b"8");
        ddb.out.set_radix(10);
        assert_eq!(format(-12, DB_FORMAT_R, false, 0), b"-12");
    }
}
/* </TESTS> */

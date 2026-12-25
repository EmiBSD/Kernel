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
 *	Author: David B. Golub, Carnegie Mellon University
 *	Date:	7/90
 */
/* </LICENSES> */

/* <CODE> */
//! Character input and editing for the debugger: `ddb/db_input.c`.
//!
//! Upstream: sys/ddb/db_input.c @ 3ce1f3f79392
//! LZ: sys/ddb/db_input.rs@e8249449d905
//!
//! `db_readline` reads a line from the console with `cngetc`, echoing with `cnputc`, and
//! edits it emacs style: `^B`/`^F` move back and forward, `^A`/`^E` to the start and the end,
//! `^H` and DEL erase backwards, `^D` forwards, `^W` a word, `^K` to the end, `^U` the line,
//! `^T` swaps the last two characters, `^R` redraws, and `^P`/`^N` walk the history of the
//! last `DB_HISTORY_SIZE` bytes of lines. We don't track output position while editing input,
//! since input always ends with a new-line; the position is reset at the end.
//!
//! ## Deviations
//! - The line buffer is a slice and `db_lbuf_start`, `db_lbuf_end`, `db_lc`, `db_le` are
//!   indices into it ([`DbLine`]); `db_history_prev` is an `Option` for the C's NULL.
//! - `db_readline` NUL-terminates the line only when the NUL fits: a full line plus its
//!   newline fill the buffer, and C writes the NUL one byte past it. `^P`/`^N` stop copying
//!   a history line at the end of the buffer (they never reach it: history lines come from
//!   buffers of the same size).
//! - `db_check_interrupt`, which older ddb had here, is not in the pinned file.
//!
//! ## Redesign
//! - The history ring and its cursors are a [`DbHistory`], a member of the debugger's state,
//!   with the three things a key asks of it: the line before ([`DbHistory::back`]), the one
//!   after ([`DbHistory::forward`]) and a new one ([`DbHistory::save`]). Each works on the
//!   ring and the line alone: the echo and the wait for a key are outside the state's lock.

use super::output::{db_force_whitespace, db_putchar};
use super::var::{DB_HISTORY_SIZE, Ddb};
use crate::dev::cons::{cngetc, cnputc};

/// `CTRL(c)`: the control character of `c`.
const fn ctrl(c: u8) -> i32 {
    (c & 0x1f) as i32
}

/// `BLANK`.
const BLANK: i32 = b' ' as i32;
/// `BACKUP`.
const BACKUP: i32 = 0x08;

/// `DEL_FWD`: delete forwards.
const DEL_FWD: bool = false;
/// `DEL_BWD`: delete backwards.
const DEL_BWD: bool = true;

/// The longest line `^P` and `^N` bring back: `db_line`'s size.
const MAX_LINE: usize = 120;

/// The line being edited: `db_lbuf_start` (index 0), `db_lbuf_end`, `db_lc` and `db_le`.
struct DbLine<'a> {
    /// The input line buffer.
    buf: &'a mut [u8],
    /// `db_lbuf_end`: end of input line buffer (one byte is kept for the newline).
    end: usize,
    /// `db_lc`: current character.
    lc: usize,
    /// `db_le`: one past last character.
    le: usize,
}

/// The history ring: `db_history`, `db_history_curr`, `db_history_last`, `db_history_prev`.
pub struct DbHistory {
    /// `db_history`: lines, each ended by a NUL, wrapping around.
    buf: [u8; DB_HISTORY_SIZE],
    /// `db_history_curr`: start of current line.
    curr: usize,
    /// `db_history_last`: start of last line.
    last: usize,
    /// `db_history_prev`: start of previous line, `None` before the first.
    prev: Option<usize>,
}

impl DbHistory {
    /// No line.
    pub(super) const fn new() -> Self {
        Self {
            buf: [0; DB_HISTORY_SIZE],
            curr: 0,
            last: 0,
            prev: None,
        }
    }

    /// `INC_DB_CURR()`.
    fn inc_curr(&mut self) {
        self.curr = after(self.curr);
    }

    /// `DEC_DB_CURR()`.
    fn dec_curr(&mut self) {
        self.curr = self.curr.checked_sub(1).unwrap_or(DB_HISTORY_SIZE - 1);
    }

    /// `^P`: moves to the line before the current one and copies it into `line`; its length, 0
    /// before the oldest.
    fn back(&mut self, line: &mut [u8]) -> usize {
        self.dec_curr();
        while self.curr != self.last {
            self.dec_curr();
            if self.buf[self.curr] == 0 {
                break;
            }
        }
        let oldest = self.curr == self.last;
        self.inc_curr();
        if oldest { 0 } else { self.copy(line) }
    }

    /// `^N`: moves to the line after the current one and copies it into `line`; its length, 0
    /// after the newest, `None` if the current line is that already.
    fn forward(&mut self, line: &mut [u8]) -> Option<usize> {
        while self.curr != self.last {
            if self.buf[self.curr] == 0 {
                break;
            }
            self.inc_curr();
        }
        if self.curr == self.last {
            return None;
        }
        self.inc_curr();
        Some(if self.curr == self.last {
            0
        } else {
            self.copy(line)
        })
    }

    /// Copies the line at `db_history_curr` into `line`; its length.
    fn copy(&self, line: &mut [u8]) -> usize {
        let mut p = self.curr;
        let mut len = 0;
        while self.buf[p] != 0 && len < line.len() {
            line[len] = self.buf[p];
            len += 1;
            p = after(p);
        }
        len
    }

    /// A line was entered: saves it, unless it is empty or repeats the previous one unchanged.
    fn save(&mut self, line: &[u8]) {
        if Some(self.curr) == self.prev && self.repeats(line) {
            self.curr = self.last;
            return;
        }
        if !line.is_empty() {
            self.prev = Some(self.last);
            for &c in line.iter().chain(&[0]) {
                self.buf[self.last] = c;
                self.last = after(self.last);
            }
        }
        self.curr = self.last;
    }

    /// Whether the line at `db_history_curr` is `line`.
    fn repeats(&self, line: &[u8]) -> bool {
        let mut p = self.curr;
        for &c in line {
            if self.buf[p] == 0 || self.buf[p] != c {
                return false;
            }
            p = after(p);
        }
        self.buf[p] == 0
    }
}

/// The place of the ring after `p`.
fn after(p: usize) -> usize {
    if p + 1 == DB_HISTORY_SIZE { 0 } else { p + 1 }
}

/// `db_putstring`: echoes `s`.
fn db_putstring(s: &[u8]) {
    for &c in s {
        cnputc(i32::from(c));
    }
}

/// `db_putnchars`: echoes `c` `count` times.
fn db_putnchars(c: i32, count: usize) {
    for _ in 0..count {
        cnputc(c);
    }
}

impl DbLine<'_> {
    /// `db_delete`: delete N characters, forward or backward.
    fn db_delete(&mut self, n: usize, bwd: bool) {
        if bwd {
            self.lc -= n;
            db_putnchars(BACKUP, n);
        }
        for p in self.lc..self.le - n {
            self.buf[p] = self.buf[p + n];
            cnputc(i32::from(self.buf[p]));
        }
        db_putnchars(BLANK, n);
        db_putnchars(BACKUP, self.le - self.lc);
        self.le -= n;
    }

    /// `db_delete_line`: erases the whole line.
    fn db_delete_line(&mut self) {
        self.db_delete(self.le - self.lc, DEL_FWD);
        self.db_delete(self.lc, DEL_BWD);
        self.le = 0;
        self.lc = 0;
    }

    /// Puts the line of the history that `^P` or `^N` moved to in the place of this one:
    /// `with` is its buffer, `len` its length.
    fn replace(&mut self, with: &[u8], len: usize) {
        self.db_delete_line();
        self.buf[..len].copy_from_slice(&with[..len]);
        self.le = len;
        self.lc = len;
        db_putstring(&self.buf[..len]);
    }

    /// `db_inputchar`: handles one input character. Returns `true` at end-of-line.
    fn db_inputchar(&mut self, ddb: &Ddb, c: i32) -> bool {
        match c {
            c if c == ctrl(b'b') => {
                // back up one character
                if self.lc > 0 {
                    cnputc(BACKUP);
                    self.lc -= 1;
                }
            }
            c if c == ctrl(b'f') => {
                // forward one character
                if self.lc < self.le {
                    cnputc(i32::from(self.buf[self.lc]));
                    self.lc += 1;
                }
            }
            c if c == ctrl(b'a') => {
                // beginning of line
                while self.lc > 0 {
                    cnputc(BACKUP);
                    self.lc -= 1;
                }
            }
            c if c == ctrl(b'e') => {
                // end of line
                while self.lc < self.le {
                    cnputc(i32::from(self.buf[self.lc]));
                    self.lc += 1;
                }
            }
            c if c == ctrl(b'w') => {
                // erase trailing whitespace after the word
                while self.lc > 0 && i32::from(self.buf[self.lc - 1]) == BLANK {
                    self.db_delete(1, DEL_BWD);
                }
                // erase word back
                while self.lc > 0 && i32::from(self.buf[self.lc - 1]) != BLANK {
                    self.db_delete(1, DEL_BWD);
                }
            }
            c if c == ctrl(b'h') || c == 0o177 => {
                // erase previous character
                if self.lc > 0 {
                    self.db_delete(1, DEL_BWD);
                }
            }
            c if c == ctrl(b'd') => {
                // erase next character
                if self.lc < self.le {
                    self.db_delete(1, DEL_FWD);
                }
            }
            c if c == ctrl(b'k') => {
                // delete to end of line
                if self.lc < self.le {
                    self.db_delete(self.le - self.lc, DEL_FWD);
                }
            }
            c if c == ctrl(b'u') => {
                // delete line
                self.db_delete_line();
            }
            c if c == ctrl(b't') => {
                // twiddle last 2 characters
                if self.lc >= 2 {
                    self.buf.swap(self.lc - 2, self.lc - 1);
                    cnputc(BACKUP);
                    cnputc(BACKUP);
                    cnputc(i32::from(self.buf[self.lc - 2]));
                    cnputc(i32::from(self.buf[self.lc - 1]));
                }
            }
            c if c == ctrl(b'p') => {
                let mut line = [0; MAX_LINE];
                let line = &mut line[..self.buf.len().min(MAX_LINE)];
                let len = ddb.with(|s| s.history.back(line));
                self.replace(line, len);
            }
            c if c == ctrl(b'n') => {
                let mut line = [0; MAX_LINE];
                let line = &mut line[..self.buf.len().min(MAX_LINE)];
                if let Some(len) = ddb.with(|s| s.history.forward(line)) {
                    self.replace(line, len);
                }
            }
            c if c == ctrl(b'r') => {
                db_putstring(b"^R\n");
                if self.le > 0 {
                    db_putstring(&self.buf[..self.le]);
                    db_putnchars(BACKUP, self.le - self.lc);
                }
            }
            c if c == i32::from(b'\n') || c == i32::from(b'\r') => {
                ddb.with(|s| s.history.save(&self.buf[..self.le]));
                self.buf[self.le] = c as u8;
                self.le += 1;
                return true;
            }
            _ => {
                if self.le == self.end {
                    cnputc(0o7);
                } else if (i32::from(b' ')..=i32::from(b'~')).contains(&c) {
                    self.buf.copy_within(self.lc..self.le, self.lc + 1);
                    self.buf[self.lc] = c as u8;
                    self.lc += 1;
                    self.le += 1;
                    cnputc(c);
                    db_putstring(&self.buf[self.lc..self.le]);
                    db_putnchars(BACKUP, self.le - self.lc);
                }
            }
        }
        false
    }
}

/// `db_readline`: reads and edits a line from the console into `lstart`. Returns its length,
/// the newline included.
pub fn db_readline(ddb: &Ddb, lstart: &mut [u8]) -> usize {
    db_readline_from(ddb, lstart, cngetc)
}

/// The body of `db_readline`, reading characters from `getc`.
fn db_readline_from(ddb: &Ddb, lstart: &mut [u8], mut getc: impl FnMut() -> i32) -> usize {
    db_force_whitespace(ddb); // synch output position

    let end = lstart.len() - 1;
    let mut line = DbLine {
        buf: lstart,
        end,
        lc: 0,
        le: 0,
    };

    while !line.db_inputchar(ddb, getc()) {}

    db_putchar(ddb, i32::from(b'\n')); // synch output position

    if line.le < line.buf.len() {
        line.buf[line.le] = 0;
    }
    line.le
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use super::*;
    use crate::ddb::var::tests::shown;
    use crate::dev::cons::tests::recording_console;

    /// Runs `db_readline_from` on the keys `keys` with a buffer of `size` bytes; returns the line.
    fn read(ddb: &Ddb, keys: &[u8], size: usize) -> Vec<u8> {
        let mut buf = [0u8; 120];
        let mut it = keys.iter();
        let n = db_readline_from(ddb, &mut buf[..size], || {
            it.next().map_or(i32::from(b'\n'), |&c| c.into())
        });
        buf[..n].to_vec()
    }

    #[test]
    fn editing_keys() {
        let ddb = &Ddb::new();
        assert_eq!(read(ddb, b"trace\n", 120), b"trace\n");
        // ^H and DEL erase backwards
        assert_eq!(read(ddb, b"trax\x08ce\x7f\x7fce\r", 120), b"trace\r");
        // ^A, then insert at the start; ^E back at the end
        assert_eq!(read(ddb, b"ace\x01tr\x05!\n", 120), b"trace!\n");
        // ^B twice, ^D erases forwards, ^K to the end
        assert_eq!(read(ddb, b"abcd\x02\x02\x04\n", 120), b"abd\n");
        assert_eq!(read(ddb, b"abcd\x01\x06\x0b\n", 120), b"a\n");
        // ^W erases a word and the blanks after it, ^U the line, ^T twiddles
        assert_eq!(read(ddb, b"show all  \x17regs\n", 120), b"show regs\n");
        assert_eq!(read(ddb, b"junk\x15ok\n", 120), b"ok\n");
        assert_eq!(read(ddb, b"tarce\x02\x02\x14\n", 120), b"trace\n");
        // a full buffer rings the bell and keeps the room for the newline
        assert_eq!(read(ddb, b"abcdef\n", 4), b"abc\n");
    }

    #[test]
    fn history() {
        let ddb = &Ddb::new();
        assert_eq!(read(ddb, b"first\n", 120), b"first\n");
        assert_eq!(read(ddb, b"second\n", 120), b"second\n");
        // ^P walks back (a repeated line is not saved again), ^N forward again
        assert_eq!(read(ddb, b"\x10\n", 120), b"second\n");
        assert_eq!(read(ddb, b"\x10\x10\n", 120), b"first\n");
        // the history is now first, second, first
        assert_eq!(read(ddb, b"\x10\x10\n", 120), b"second\n");
        // now first, second, first, second: back three, forward one
        assert_eq!(read(ddb, b"\x10\x10\x10\x0e\n", 120), b"first\n");
    }

    /// The ring wraps: what is kept is the newest lines, whole, and `^P` stops at the oldest:
    /// 40 lines of 100 bytes fill it, and one of them is where the next goes.
    #[test]
    fn the_history_wraps_around() {
        let ddb = &Ddb::new();
        let line = |i: usize| std::format!("line {i:094}\n").into_bytes();
        for i in 0..100 {
            assert_eq!(read(ddb, &line(i), 120), line(i));
        }
        assert_eq!(read(ddb, &[&[0x10; 39][..], b"\n"].concat(), 120), line(61));
        assert_eq!(read(ddb, &[&[0x10; 200][..], b"\n"].concat(), 120), b"\n");
    }

    /// What the operator sees: the echo, the erased line and the one in its place.
    #[test]
    fn the_echo() {
        let ddb = &Ddb::new();
        let _console = recording_console();
        read(ddb, b"ab\x08c\n", 120);
        assert_eq!(shown(), b"ab\x08 \x08c\n");
        read(ddb, b"x\x10\n", 120);
        assert_eq!(shown(), b"x\x08 \x08ac\n");
        read(ddb, b"x\x0e\n", 120);
        assert_eq!(shown(), b"x\n");
    }
}
/* </TESTS> */

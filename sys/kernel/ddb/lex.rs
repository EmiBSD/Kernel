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
//! Lexical analyzer of the debugger's command language: `ddb/db_lex.c` and `<ddb/db_lex.h>`.
//!
//! Upstream: sys/ddb/db_lex.c @ 3ce1f3f79392
//! Upstream: sys/ddb/db_lex.h @ 3ce1f3f79392
//! LZ: sys/ddb/db_lex.rs@e8249449d905
//!
//! `db_read_line` reads one line from the console (`db_readline`, `input.rs`); `db_read_token`
//! cuts it into tokens, with one token and one character of push-back. A number token leaves its
//! value in `db_tok_number`, an identifier its text in `db_tok_string`. Numbers are read in
//! `db_radix` unless they start with `0o`, `0t` or `0x` (octal, decimal, hexadecimal).
//!
//! ## Deviations
//! - A function that reaches `db_error` returns a [`DbResult`].
//! - Line bytes are unsigned, as `char` is on arm64; on amd64 C reads bytes above 0x7f as
//!   negative, which both treat as white space before a token and as its end inside one.
//!
//! ## Redesign
//! - The line, the cursors, the push-back and the token are a [`DbLex`], a member of the
//!   debugger's state (`var.rs`'s rule: borrowed for one access). [`DbLex::lex`] is the whole
//!   of `db_lex` but what it prints, which its caller does with the state free again.
//! - `db_tok_string` is lent as a copy ([`DbTokString`]), so nothing refers to the lexer after
//!   the call.

use super::command::{DbResult, db_error};
use super::input::db_readline;
use super::machine::DbExpr;
use super::output::db_printf;
use super::var::Ddb;

/// The token values of `<ddb/db_lex.h>`, with the C's names.
#[allow(non_upper_case_globals)] // the C names
pub mod tokens {
    /// `tEOF`: end of input.
    pub const tEOF: i32 = -1;
    /// `tEOL`: end of line.
    pub const tEOL: i32 = 1;
    /// `tNUMBER`: a number, in `db_tok_number`.
    pub const tNUMBER: i32 = 2;
    /// `tIDENT`: an identifier, in `db_tok_string`.
    pub const tIDENT: i32 = 3;
    /// `tPLUS`: `+`.
    pub const tPLUS: i32 = 4;
    /// `tMINUS`: `-`.
    pub const tMINUS: i32 = 5;
    /// `tDOT`: `.`.
    pub const tDOT: i32 = 6;
    /// `tSTAR`: `*`.
    pub const tSTAR: i32 = 7;
    /// `tSLASH`: `/`.
    pub const tSLASH: i32 = 8;
    /// `tEQ`: `=`.
    pub const tEQ: i32 = 9;
    /// `tLPAREN`: `(`.
    pub const tLPAREN: i32 = 10;
    /// `tRPAREN`: `)`.
    pub const tRPAREN: i32 = 11;
    /// `tPCT`: `%`.
    pub const tPCT: i32 = 12;
    /// `tHASH`: `#`.
    pub const tHASH: i32 = 13;
    /// `tCOMMA`: `,`.
    pub const tCOMMA: i32 = 14;
    /// `tDITTO`: `"`.
    pub const tDITTO: i32 = 15;
    /// `tDOLLAR`: `$`.
    pub const tDOLLAR: i32 = 16;
    /// `tEXCL`: `!`.
    pub const tEXCL: i32 = 17;
    /// `tSHIFT_L`: `<<`.
    pub const tSHIFT_L: i32 = 18;
    /// `tSHIFT_R`: `>>`.
    pub const tSHIFT_R: i32 = 19;
    /// `tDOTDOT`: `..`.
    pub const tDOTDOT: i32 = 20;
}
pub use tokens::*;

/// `TOK_STRING_SIZE`: the size of `db_tok_string`.
pub const TOK_STRING_SIZE: usize = 120;

/// The size of `db_line`.
const DB_LINE_SIZE: usize = 120;

/// The lexer's state: `db_line`, `db_lp`, `db_endlp`, `db_look_char`, `db_look_token`,
/// `db_tok_number` and `db_tok_string`.
pub struct DbLex {
    /// `db_line`: the line being lexed.
    line: [u8; DB_LINE_SIZE],
    /// `db_lp`: the next character of `line`.
    lp: usize,
    /// `db_endlp`: the end of `line`.
    endlp: usize,
    /// `db_look_char`: a pushed-back character, 0 if none.
    look_char: i32,
    /// `db_look_token`: a pushed-back token, 0 if none.
    look_token: i32,
    /// `db_tok_number`: the value of the last `tNUMBER`.
    tok_number: DbExpr,
    /// `db_tok_string`: the text of the last `tIDENT`.
    tok_string: DbTokString,
}

/// `db_tok_string`: the text of a `tIDENT`.
#[derive(Clone, Copy)]
pub struct DbTokString {
    /// The bytes, NUL-terminated.
    buf: [u8; TOK_STRING_SIZE],
}

impl DbTokString {
    /// The identifier, without its NUL.
    pub fn as_bytes(&self) -> &[u8] {
        let len = self
            .buf
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.buf.len());
        &self.buf[..len]
    }
}

/// Why no token could be read: what `db_lex` prints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LexError {
    /// `db_error(msg)`: the command is abandoned.
    Abort(&'static str),
    /// `Bad character`: the rest of the line is dropped, and the token is `tEOF`.
    BadCharacter,
}

impl DbLex {
    /// No line.
    pub(super) const fn new() -> Self {
        Self {
            line: [0; DB_LINE_SIZE],
            lp: 0,
            endlp: 0,
            look_char: 0,
            look_token: 0,
            tok_number: 0,
            tok_string: DbTokString {
                buf: [0; TOK_STRING_SIZE],
            },
        }
    }

    /// `line`, whose first `len` bytes were read, is the line to lex.
    fn set_line(&mut self, line: [u8; DB_LINE_SIZE], len: usize) {
        self.line = line;
        self.lp = 0;
        self.endlp = len;
    }

    /// `db_flush_line`: empties `db_line`.
    fn db_flush_line(&mut self) {
        self.lp = 0;
        self.endlp = 0;
    }

    /// `db_read_char`: the next character of the line, the pushed-back one first; -1 at its end.
    fn db_read_char(&mut self) -> i32 {
        if self.look_char != 0 {
            core::mem::replace(&mut self.look_char, 0)
        } else if self.lp >= self.endlp {
            -1
        } else {
            let c = i32::from(self.line[self.lp]);
            self.lp += 1;
            c
        }
    }

    /// `db_unread_char`: pushes `c` back.
    fn db_unread_char(&mut self, c: i32) {
        self.look_char = c;
    }

    /// `db_flush_lex`: drops the rest of the line and the push-back.
    fn flush(&mut self) {
        self.db_flush_line();
        self.look_char = 0;
        self.look_token = 0;
    }

    /// `db_lex`: reads the next token of the line, its numbers in `radix`.
    fn lex(&mut self, radix: i32) -> Result<i32, LexError> {
        let mut c = self.db_read_char();
        while c <= i32::from(b' ') || c > i32::from(b'~') {
            if ends_line(c) {
                return Ok(tEOL);
            }
            c = self.db_read_char();
        }

        if is_digit(c) {
            return self.number(c, DbExpr::from(radix));
        }
        if is_alpha(c) || c == i32::from(b'_') || c == i32::from(b'\\') {
            return self.string(c);
        }

        // `c` is a graphic character here.
        Ok(match c as u8 {
            b'+' => tPLUS,
            b'-' => tMINUS,
            b'.' => {
                if self.next_is(b'.') {
                    tDOTDOT
                } else {
                    tDOT
                }
            }
            b'*' => tSTAR,
            b'/' => tSLASH,
            b'=' => tEQ,
            b'%' => tPCT,
            b'#' => tHASH,
            b'(' => tLPAREN,
            b')' => tRPAREN,
            b',' => tCOMMA,
            b'"' => tDITTO,
            b'$' => tDOLLAR,
            b'!' => tEXCL,
            b'<' if self.next_is(b'<') => tSHIFT_L,
            b'>' if self.next_is(b'>') => tSHIFT_R,
            _ => return Err(LexError::BadCharacter),
        })
    }

    /// Whether the next character is `want`, which is then taken; any other is pushed back.
    fn next_is(&mut self, want: u8) -> bool {
        let c = self.db_read_char();
        if c == i32::from(want) {
            return true;
        }
        self.db_unread_char(c);
        false
    }

    /// The number that starts with the digit `c`.
    fn number(&mut self, mut c: i32, radix: DbExpr) -> Result<i32, LexError> {
        let mut r = radix;
        if c == i32::from(b'0') {
            c = self.db_read_char();
            r = match u8::try_from(c) {
                Ok(b'O' | b'o') => 8,
                Ok(b'T' | b't') => 10,
                Ok(b'X' | b'x') => 16,
                _ => {
                    self.db_unread_char(c);
                    radix
                }
            };
            c = self.db_read_char();
        }
        let mut number: DbExpr = 0;
        while let Some(digit) = digit(c, r) {
            number = number.wrapping_mul(r).wrapping_add(digit);
            c = self.db_read_char();
        }
        self.tok_number = number;
        if is_digit(c) || is_alpha(c) || c == i32::from(b'_') {
            return Err(LexError::Abort("Bad character in number\n"));
        }
        self.db_unread_char(c);
        Ok(tNUMBER)
    }

    /// The identifier that starts with `c`: letters, digits, `_`, `:` and what `\` escapes.
    fn string(&mut self, mut c: i32) -> Result<i32, LexError> {
        let mut tok = [0u8; TOK_STRING_SIZE];
        let mut cp = 0;
        loop {
            if c == i32::from(b'\\') {
                c = self.db_read_char();
                if ends_line(c) {
                    return Err(LexError::Abort("Bad escape\n"));
                }
            }
            tok[cp] = c as u8;
            cp += 1;
            if cp == TOK_STRING_SIZE {
                return Err(LexError::Abort("String too long\n"));
            }
            c = self.db_read_char();
            let goes_on = is_alpha(c) || is_digit(c);
            if !goes_on && !matches!(u8::try_from(c), Ok(b'_' | b'\\' | b':')) {
                break;
            }
        }
        // tok[cp] = 0: the rest of the buffer is NUL.
        self.tok_string = DbTokString { buf: tok };
        self.db_unread_char(c);
        Ok(tIDENT)
    }
}

/// The value of the digit `c` in radix `r`: `0` to `7` in octal, `a` to `f` too in hexadecimal,
/// `0` to `9` in any other.
fn digit(c: i32, r: DbExpr) -> Option<DbExpr> {
    let c = u8::try_from(c).ok()?;
    let last = if r == 8 { b'7' } else { b'9' };
    let digit = match c {
        b'0'..=b'9' if c <= last => c - b'0',
        b'a'..=b'f' if r == 16 => c - b'a' + 10,
        b'A'..=b'F' if r == 16 => c - b'A' + 10,
        _ => return None,
    };
    Some(DbExpr::from(digit))
}

/// Whether `c` ends the line: a newline, or its end.
fn ends_line(c: i32) -> bool {
    c == i32::from(b'\n') || c == -1
}

/// Whether `c` is `[A-Za-z]`.
fn is_alpha(c: i32) -> bool {
    u8::try_from(c).is_ok_and(|c| c.is_ascii_alphabetic())
}

/// Whether `c` is `[0-9]`.
fn is_digit(c: i32) -> bool {
    u8::try_from(c).is_ok_and(|c| c.is_ascii_digit())
}

/// `db_read_line`: reads a line from the console into `db_line`. Returns its length with the
/// newline, 0 at end of input.
pub fn db_read_line(ddb: &Ddb) -> usize {
    let mut line = [0u8; DB_LINE_SIZE];
    let i = db_readline(ddb, &mut line);
    if i != 0 {
        ddb.with(|s| s.lex.set_line(line, i));
    }
    i
}

/// `db_unread_token`: pushes the token `t` back.
pub fn db_unread_token(ddb: &Ddb, t: i32) {
    ddb.with(|s| s.lex.look_token = t);
}

/// `db_read_token`: the next token, the pushed-back one first.
pub fn db_read_token(ddb: &Ddb) -> DbResult<i32> {
    let look = ddb.with(|s| core::mem::replace(&mut s.lex.look_token, 0));
    if look != 0 { Ok(look) } else { db_lex(ddb) }
}

/// `db_flush_lex`: drops the rest of the line and the push-back.
pub fn db_flush_lex(ddb: &Ddb) {
    ddb.with(|s| s.lex.flush());
}

/// `db_tok_number`: the value of the last `tNUMBER`.
pub fn db_tok_number(ddb: &Ddb) -> DbExpr {
    ddb.with(|s| s.lex.tok_number)
}

/// `db_tok_string`: the text of the last `tIDENT`.
pub fn db_tok_string(ddb: &Ddb) -> DbTokString {
    ddb.with(|s| s.lex.tok_string)
}

/// `db_lex`: reads the next token of the line.
pub fn db_lex(ddb: &Ddb) -> DbResult<i32> {
    let radix = ddb.out.radix();
    match ddb.with(|s| s.lex.lex(radix)) {
        Ok(t) => Ok(t),
        Err(LexError::Abort(msg)) => Err(db_error(ddb, Some(msg))),
        Err(LexError::BadCharacter) => {
            db_printf(ddb, format_args!("Bad character\n"));
            db_flush_lex(ddb);
            Ok(tEOF)
        }
    }
}

/// Test-only: makes `line` the line the lexer reads, as if `db_read_line` had read it.
#[cfg(test)]
pub fn db_set_line(ddb: &Ddb, line: &[u8]) {
    let mut buf = [0; DB_LINE_SIZE];
    buf[..line.len()].copy_from_slice(line);
    ddb.with(|s| {
        s.lex.flush();
        s.lex.set_line(buf, line.len());
    });
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec;
    use std::vec::Vec;

    use super::*;

    /// Every token of `line` up to `tEOL`, with the number or identifier each carried.
    fn lex_all(ddb: &Ddb, line: &[u8]) -> Vec<(i32, DbExpr, Vec<u8>)> {
        db_set_line(ddb, line);
        let mut out = Vec::new();
        loop {
            let t = db_read_token(ddb).unwrap();
            if t == tEOL || t == tEOF {
                out.push((t, 0, Vec::new()));
                return out;
            }
            let n = if t == tNUMBER { db_tok_number(ddb) } else { 0 };
            let s = if t == tIDENT {
                db_tok_string(ddb).as_bytes().to_vec()
            } else {
                Vec::new()
            };
            out.push((t, n, s));
        }
    }

    #[test]
    fn numbers_in_every_radix() {
        let ddb = &Ddb::new();
        let toks = lex_all(ddb, b"10 0x1f 0t99 0o17 017 ff\n");
        assert_eq!(toks[0], (tNUMBER, 0x10, vec![]));
        assert_eq!(toks[1], (tNUMBER, 0x1f, vec![]));
        assert_eq!(toks[2], (tNUMBER, 99, vec![]));
        assert_eq!(toks[3], (tNUMBER, 0o17, vec![]));
        // a leading 0 without a radix letter keeps db_radix
        assert_eq!(toks[4], (tNUMBER, 0x17, vec![]));
        // in radix 16, "ff" starts with a letter: an identifier
        assert_eq!(toks[5], (tIDENT, 0, b"ff".to_vec()));
        assert_eq!(toks[6].0, tEOL);

        ddb.out.set_radix(8);
        assert_eq!(lex_all(ddb, b"17\n")[0], (tNUMBER, 0o17, vec![]));
        ddb.out.set_radix(10);
        assert_eq!(lex_all(ddb, b"17 0x10\n")[0], (tNUMBER, 17, vec![]));
        assert_eq!(lex_all(ddb, b"17 0x10\n")[1], (tNUMBER, 16, vec![]));
    }

    /// `set $radix` takes any value: a number is decimal digits scaled by it, and one too long
    /// for a `long` wraps.
    #[test]
    fn a_radix_that_is_none_reads_decimal_digits() {
        let ddb = &Ddb::new();
        for (radix, value) in [(0, 9), (-1, 8), (i32::MIN, 9 - (1i64 << 31))] {
            ddb.out.set_radix(radix);
            assert_eq!(lex_all(ddb, b"19\n")[0], (tNUMBER, value, vec![]));
        }
        ddb.out.set_radix(i32::MAX);
        assert_eq!(lex_all(ddb, b"9999999999999999999\n")[0].0, tNUMBER);
    }

    #[test]
    fn bad_number_is_a_db_error() {
        let ddb = &Ddb::new();
        ddb.out.set_radix(10);
        db_set_line(ddb, b"12ab\n");
        assert!(db_read_token(ddb).is_err());
        // db_error flushed the line
        assert_eq!(db_read_token(ddb).unwrap(), tEOL);
        db_set_line(ddb, b"0o8\n");
        assert!(db_read_token(ddb).is_err());
    }

    #[test]
    fn identifiers_and_escapes() {
        let ddb = &Ddb::new();
        let toks = lex_all(ddb, b"show all_procs foo:bar \\1x\n");
        assert_eq!(toks[0], (tIDENT, 0, b"show".to_vec()));
        assert_eq!(toks[1], (tIDENT, 0, b"all_procs".to_vec()));
        assert_eq!(toks[2], (tIDENT, 0, b"foo:bar".to_vec()));
        assert_eq!(toks[3], (tIDENT, 0, b"1x".to_vec()));
        db_set_line(ddb, b"a\\");
        assert!(db_read_token(ddb).is_err());
        // The longest identifier leaves room for its NUL; the line holds one character more.
        assert_eq!(lex_all(ddb, &[b'a'; 119])[0], (tIDENT, 0, vec![b'a'; 119]));
        db_set_line(ddb, &[b'a'; 120]);
        assert!(db_read_token(ddb).is_err());
    }

    #[test]
    fn operators() {
        let ddb = &Ddb::new();
        let toks: Vec<i32> = lex_all(ddb, b"+ - . .. * / = % # ( ) , \" $ ! << >>\n")
            .into_iter()
            .map(|t| t.0)
            .collect();
        assert_eq!(
            toks,
            [
                tPLUS, tMINUS, tDOT, tDOTDOT, tSTAR, tSLASH, tEQ, tPCT, tHASH, tLPAREN, tRPAREN,
                tCOMMA, tDITTO, tDOLLAR, tEXCL, tSHIFT_L, tSHIFT_R, tEOL
            ]
        );
        // a lone '<' is a bad character: tEOF and the line is gone
        db_set_line(ddb, b"< 1\n");
        assert_eq!(db_read_token(ddb).unwrap(), tEOF);
        assert_eq!(db_read_token(ddb).unwrap(), tEOL);
    }

    #[test]
    fn push_back_and_flush() {
        let ddb = &Ddb::new();
        db_set_line(ddb, b"x 1\n");
        let t = db_read_token(ddb).unwrap();
        assert_eq!(t, tIDENT);
        db_unread_token(ddb, t);
        assert_eq!(db_read_token(ddb).unwrap(), tIDENT);
        db_flush_lex(ddb);
        assert_eq!(db_read_token(ddb).unwrap(), tEOL);
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        let defs = crate::reftest::defines("sys/ddb/db_lex.h");
        let ours: &[(&str, i64)] = &[
            ("TOK_STRING_SIZE", TOK_STRING_SIZE as i64),
            ("tEOF", tEOF.into()),
            ("tEOL", tEOL.into()),
            ("tNUMBER", tNUMBER.into()),
            ("tIDENT", tIDENT.into()),
            ("tPLUS", tPLUS.into()),
            ("tMINUS", tMINUS.into()),
            ("tDOT", tDOT.into()),
            ("tSTAR", tSTAR.into()),
            ("tSLASH", tSLASH.into()),
            ("tEQ", tEQ.into()),
            ("tLPAREN", tLPAREN.into()),
            ("tRPAREN", tRPAREN.into()),
            ("tPCT", tPCT.into()),
            ("tHASH", tHASH.into()),
            ("tCOMMA", tCOMMA.into()),
            ("tDITTO", tDITTO.into()),
            ("tDOLLAR", tDOLLAR.into()),
            ("tEXCL", tEXCL.into()),
            ("tSHIFT_L", tSHIFT_L.into()),
            ("tSHIFT_R", tSHIFT_R.into()),
            ("tDOTDOT", tDOTDOT.into()),
        ];
        for (name, value) in ours {
            assert_eq!(crate::reftest::int(&defs, name), Some(*value), "{name}");
        }
    }
}
/* </TESTS> */

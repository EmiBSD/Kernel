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
 * Copyright (c) 1996, 1997 Christopher G. Demetriou.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgement:
 *      This product includes software developed by Christopher G. Demetriou
 *	for the NetBSD Project.
 * 4. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! The `dumb` terminal emulation: printable characters, `BEL`, `BS`, `CR`, `HT`, `FF`, `VT`
//! and `LF`, wrapping at the right margin and scrolling at the bottom; no escape sequences.
//!
//! Upstream: sys/dev/wscons/wsemul_dumb.c @ 3ce1f3f79392
//! LZ: sys/dev/wscons/wsemul_dumb.rs@e8249449d905
//!
//! A display whose emulops lack `cursor`, `copycols`, `copyrows`, `erasecols` or
//! `eraserows` is "crippled" ([`WsEmulOps::crippled`]): every byte but `BEL` is then drawn
//! at the origin.
//!
//! Compiled with option `WSEMUL_DUMB` only (`files.wscons`), which amd64 and arm64
//! `GENERIC` do not set: `wsemul`'s list offers it with the cargo feature `wsemul_dumb`.
//!
//! ## Deviations
//! - The module is compiled on every build (its host tests run); only `wsemul`'s list
//!   depends on the feature.
//! - `attach` computes `crippled` for a new screen as `cnattach` does; the C leaves the
//!   member of the `malloc`ed state uninitialised (`wsemul_dumb.c:110-119`, then read at
//!   `:136`). A NULL screen type outside the console case (the C would dereference it,
//!   `:112`) yields `None`.
//! - `output` skips the byte of an `ABORT_FAILED_CURSOR` retry only when there is one (the
//!   C would run its loop over a wrapped count for an empty write, `:162-163`).
//! - BS's `ccol` (`:188-189`), VT's and the newline's `crow` (`:217-218`, `:240-241`) are
//!   read once and then changed: the C reads them twice, and a console write between the two
//!   reads makes the decrement wrap to `UINT_MAX`.
//! - `translate` returns no bytes, as the C's 0.
//!
//! ## Redesign
//! - N7.9b2 (U59, U67, U72): written into the kernel beside `bsd`'s copy, uncalled until the
//!   image flips to it (N7.9b5). The emulation is [`WsemulDumb`], a [`WsEmulator`]; its state
//!   a [`WsEmulState`] whose members are relaxed atomics (the console's output barges into
//!   it as the C's does); the console's state is a `static` with a `const fn new` (LZ's
//!   `StaticCell`), another screen's an `MBox` of `M_DEVBUF` that its [`WsEmulCookie`] frees
//!   (LZ's `Box`). The emulops and the host (the C's `emulops`/`emulcookie` and `cbcookie`
//!   members) are passed to each call.
//! - Cost against the C, per byte: one relaxed load or store per member the C reads or
//!   writes (plain `ldr`/`str` on arm64), one `dyn` call per emulop where the C makes one
//!   indirect call; no lock.

use core::sync::atomic::{AtomicBool, Ordering};

use hal::mem::malloc::{M_WAITOK, MBox};
use sysdefs::dev::wscons::ksym::{KbdT, KeysymT};

use crate::dev::device::M_DEVBUF;
use crate::dev::wscons::wsemul::{
    ABORT_FAILED_CURSOR, ABORT_OK, ASCII_BEL, ASCII_BS, ASCII_CR, ASCII_FF, ASCII_HT, ASCII_LF,
    ASCII_VT, WSEMUL_CLEARCURSOR, WSEMUL_CLEARSCREEN, WSEMUL_TRANSLATE_SIZE, WsEmulCookie,
    WsEmulHost, WsEmulOps, WsEmulState, WsEmulator, WsemulAbortstate, WsemulResetops,
    WsscreenDescr, wsemul_abort_cursor, wsemul_abort_other, wsemul_reset_abortstate,
    wsemul_resume_abort, wsemulop,
};
use crate::net::if_var::AtomicCell;

/// `wsemul_dumb_ops`: the dumb emulation.
pub struct WsemulDumb;

/// `struct wsemul_dumb_emuldata`: the state of one dumb screen, relaxed atomics, valid all
/// zero.
#[derive(Debug, Default)]
pub struct WsemulDumbEmuldata {
    /// `abortstate`.
    pub abortstate: WsemulAbortstate,
    /// `crippled`: the display lacks an emulop other than `putchar`.
    pub crippled: AtomicBool,
    /// `nrows`.
    pub nrows: AtomicCell<u32>,
    /// `ncols`.
    pub ncols: AtomicCell<u32>,
    /// `crow`.
    pub crow: AtomicCell<u32>,
    /// `ccol`.
    pub ccol: AtomicCell<u32>,
    /// `defattr`.
    pub defattr: AtomicCell<u32>,
}

impl WsemulDumbEmuldata {
    /// All zero, as the C's static console state before `cnattach`.
    pub const fn new() -> Self {
        Self {
            abortstate: WsemulAbortstate::new(),
            crippled: AtomicBool::new(false),
            nrows: AtomicCell::new(),
            ncols: AtomicCell::new(),
            crow: AtomicCell::new(),
            ccol: AtomicCell::new(),
            defattr: AtomicCell::new(),
        }
    }

    /// The members `cnattach` and `attach` set for a screen of type `type_` drawn through
    /// `ops`.
    fn init(&self, type_: &WsscreenDescr, ops: &dyn WsEmulOps, ccol: i32, crow: i32, defattr: u32) {
        self.nrows.set(type_.nrows as u32);
        self.ncols.set(type_.ncols as u32);
        self.crow.set(crow as u32);
        self.ccol.set(ccol as u32);
        self.defattr.set(defattr);
        self.crippled.store(ops.crippled(), Ordering::Relaxed);
        wsemul_reset_abortstate(&self.abortstate);
    }
}

/// `wsemul_dumb_ops`.
pub static WSEMUL_DUMB_OPS: WsemulDumb = WsemulDumb;

/// `wsemul_dumb_console_emuldata`.
static WSEMUL_DUMB_CONSOLE_EMULDATA: WsemulDumbEmuldata = WsemulDumbEmuldata::new();

impl WsEmulator for WsemulDumb {
    fn name(&self) -> &'static [u8] {
        b"dumb"
    }

    /// `wsemul_dumb_cnattach`.
    fn cnattach(
        &self,
        type_: &WsscreenDescr,
        ops: &dyn WsEmulOps,
        ccol: i32,
        crow: i32,
        defattr: u32,
    ) -> WsEmulCookie {
        let edp = &WSEMUL_DUMB_CONSOLE_EMULDATA;
        edp.init(type_, ops, ccol, crow, defattr);
        WsEmulCookie::Console(edp)
    }

    /// `wsemul_dumb_attach`.
    fn attach(
        &self,
        console: bool,
        type_: Option<&WsscreenDescr>,
        ops: &dyn WsEmulOps,
        ccol: i32,
        crow: i32,
        defattr: u32,
    ) -> Option<WsEmulCookie> {
        if console {
            return Some(WsEmulCookie::Console(&WSEMUL_DUMB_CONSOLE_EMULDATA));
        }
        let type_ = type_?;
        let edp = MBox::new(M_DEVBUF, M_WAITOK, WsemulDumbEmuldata::new())?;
        edp.init(type_, ops, ccol, crow, defattr);
        Some(WsEmulCookie::Dumb(edp))
    }
}

impl WsEmulState for WsemulDumbEmuldata {
    /// `wsemul_dumb_output`.
    fn output(
        &self,
        eo: &dyn WsEmulOps,
        host: Option<&dyn WsEmulHost>,
        data: &[u8],
        _kernel: bool,
    ) -> u32 {
        let edp = self;
        let was = &edp.abortstate;
        let mut data = data;
        let mut processed: u32 = 0;
        let mut rc = Ok(());

        if edp.crippled.load(Ordering::Relaxed) {
            for &c in data {
                wsemul_resume_abort(was);

                if u32::from(c) == ASCII_BEL {
                    if let Some(h) = host {
                        h.bell();
                    }
                } else {
                    rc = wsemulop(was, || eo.putchar(0, 0, u32::from(c), 0));
                    if rc.is_err() {
                        break;
                    }
                }
                processed = processed.wrapping_add(1);
            }
            if rc.is_err() {
                wsemul_abort_other(was);
            }
            return processed;
        }

        match was.state() {
            ABORT_FAILED_CURSOR => {
                // If we could not display the cursor back, we pretended not having been
                // able to display the last character. But this is a lie, so compensate
                // here.
                if let Some((_, rest)) = data.split_first() {
                    data = rest;
                }
                processed = processed.wrapping_add(1);
                wsemul_reset_abortstate(was);
            }
            // remove cursor image
            ABORT_OK
                if eo
                    .cursor(false, edp.crow.get() as i32, edp.ccol.get() as i32)
                    .is_err() =>
            {
                return 0;
            }
            _ => {}
        }

        for &byte in data {
            wsemul_resume_abort(was);

            let c = u32::from(byte);
            let mut newline = false;
            match c {
                ASCII_BEL => {
                    if let Some(h) = host {
                        h.bell();
                    }
                }
                ASCII_BS => {
                    let ccol = edp.ccol.get();
                    if ccol > 0 {
                        edp.ccol.set(ccol - 1);
                    }
                }
                ASCII_CR => edp.ccol.set(0),
                ASCII_HT => {
                    let ccol = edp.ccol.get();
                    let n =
                        (8 - (ccol & 7)).min(edp.ncols.get().wrapping_sub(ccol).wrapping_sub(1));
                    let (row, attr) = (edp.crow.get() as i32, edp.defattr.get());
                    rc = wsemulop(was, || eo.erasecols(row, ccol as i32, n as i32, attr));
                    if rc.is_ok() {
                        edp.ccol.set(ccol.wrapping_add(n));
                    }
                }
                ASCII_FF => {
                    let (nrows, attr) = (edp.nrows.get() as i32, edp.defattr.get());
                    rc = wsemulop(was, || eo.eraserows(0, nrows, attr));
                    if rc.is_ok() {
                        edp.ccol.set(0);
                        edp.crow.set(0);
                    }
                }
                ASCII_VT => {
                    let crow = edp.crow.get();
                    if crow > 0 {
                        edp.crow.set(crow - 1);
                    }
                }
                ASCII_LF => newline = true,
                _ => {
                    let (row, col, attr) = (
                        edp.crow.get() as i32,
                        edp.ccol.get() as i32,
                        edp.defattr.get(),
                    );
                    rc = wsemulop(was, || eo.putchar(row, col, c, attr));
                    if rc.is_ok() {
                        let ccol = edp.ccol.get().wrapping_add(1);
                        edp.ccol.set(ccol);
                        // if cur col is still on cur line, done; otherwise wrap the column
                        // around and go on as for a line feed.
                        if ccol >= edp.ncols.get() {
                            edp.ccol.set(0);
                            newline = true;
                        }
                    }
                }
            }

            if newline {
                let nrows = edp.nrows.get();
                // if the cur line isn't the last, incr and leave.
                let crow = edp.crow.get();
                if crow < nrows.wrapping_sub(1) {
                    edp.crow.set(crow.wrapping_add(1));
                } else {
                    let n: u32 = 1; // number of lines to scroll
                    let attr = edp.defattr.get();
                    rc = wsemulop(was, || {
                        eo.copyrows(n as i32, 0, nrows.wrapping_sub(n) as i32)
                    });
                    if rc.is_ok() {
                        rc = wsemulop(was, || {
                            eo.eraserows(nrows.wrapping_sub(n) as i32, n as i32, attr)
                        });
                    }
                    if rc.is_err() {
                        // undo wrap-at-eol processing if necessary
                        if c != ASCII_LF {
                            edp.ccol.set(edp.ncols.get().wrapping_sub(1));
                        }
                    } else {
                        edp.crow.set(edp.crow.get().wrapping_sub(n - 1));
                    }
                }
            }

            if rc.is_err() {
                break;
            }
            processed = processed.wrapping_add(1);
        }

        if rc.is_err() {
            wsemul_abort_other(was);
        } else {
            // put cursor image back
            rc = eo.cursor(true, edp.crow.get() as i32, edp.ccol.get() as i32);
            if rc.is_err() {
                // Fail the last character output, remembering that only the cursor
                // operation really needs to be done.
                wsemul_abort_cursor(was);
                processed = processed.wrapping_sub(1);
            }
        }

        if rc.is_ok() {
            wsemul_reset_abortstate(was);
        }

        processed
    }

    /// `wsemul_dumb_translate`: keys send nothing.
    fn translate<'a>(
        &self,
        _layout: KbdT,
        _in: KeysymT,
        buf: &'a mut [u8; WSEMUL_TRANSLATE_SIZE],
    ) -> &'a [u8] {
        &buf[..0]
    }

    /// `wsemul_dumb_detach`: the cursor; the state is freed by its cookie (the console's
    /// is not).
    fn detach(&self) -> (u32, u32) {
        (self.crow.get(), self.ccol.get())
    }

    /// `wsemul_dumb_resetop`.
    fn reset(&self, eo: &dyn WsEmulOps, op: WsemulResetops) {
        let edp = self;
        if edp.crippled.load(Ordering::Relaxed) {
            return;
        }

        match op {
            WSEMUL_CLEARSCREEN => {
                let _ = eo.eraserows(0, edp.nrows.get() as i32, edp.defattr.get());
                edp.ccol.set(0);
                edp.crow.set(0);
                let _ = eo.cursor(true, 0, 0);
            }
            WSEMUL_CLEARCURSOR => {
                let _ = eo.cursor(false, edp.crow.get() as i32, edp.ccol.get() as i32);
            }
            _ => {}
        }
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::dev::wscons::testutil::{FakeScreen, Op, Rig, descr};
    use crate::dev::wscons::wsemul::ABORT_FAILED_OTHER;

    fn rig(rows: usize, cols: usize) -> Rig {
        Rig::new(&WSEMUL_DUMB_OPS, rows, cols, 0)
    }

    fn edp(r: &Rig) -> &WsemulDumbEmuldata {
        match r.cookie() {
            WsEmulCookie::Dumb(b) => b,
            _ => panic!("not a dumb screen"),
        }
    }

    fn pos(r: &Rig) -> (u32, u32) {
        (edp(r).crow.get(), edp(r).ccol.get())
    }

    #[test]
    fn text_wraps_and_scrolls() {
        let mut r = rig(3, 5);
        assert_eq!(r.out(b"abcdefgh"), 8);
        assert_eq!(
            (r.scr().line(0), r.scr().line(1)),
            ("abcde".into(), "fgh".into())
        );
        assert_eq!(r.scr().cursor, Some((1, 3)));
        // A line feed on the last row scrolls everything up one row.
        r.out(b"ij\r\nkl");
        assert_eq!(r.scr().line(0), "fghij");
        assert_eq!((r.scr().line(1), r.scr().line(2)), ("".into(), "kl".into()));
        assert!(r.scr().log.contains(&Op::Copyrows(1, 0, 2)));
        assert!(r.scr().log.contains(&Op::Eraserows(2, 1, 0)));
        // LF keeps the column.
        r.out(b"\nmn");
        assert_eq!((r.scr().line(0), r.scr().line(1)), ("".into(), "kl".into()));
        assert_eq!(r.scr().line(2), "  mn");
        assert_eq!(pos(&r), (2, 4));
    }

    #[test]
    fn control_characters() {
        let mut r = rig(4, 20);
        r.out(b"ab\x08c\tX\x0bY\x07");
        assert_eq!(r.scr().line(0), "ac      XY");
        assert_eq!(r.scr().line(1), "");
        assert_eq!(r.scr().bells, 1);
        assert_eq!(pos(&r), (0, 10));
        assert_eq!(r.scr().cell(0, 9).0, u32::from(b'Y'));
        // A tab erases up to the next stop; the last column stays (n = ncols - ccol - 1).
        r.out(b"\r\x0c");
        assert_eq!((r.scr().line(0), pos(&r)), ("".into(), (0, 0)));
        r.out(b"\x0812345678901234567\t\t");
        assert_eq!(edp(&r).ccol.get(), 19);
        // Erase-then-move: BS at column 0 stays, VT at row 0 stays.
        r.out(b"\r\x08\x0b");
        assert_eq!(pos(&r), (0, 0));
    }

    #[test]
    fn a_failed_emulop_is_retried_without_redoing_the_rest() {
        let mut r = rig(2, 4);
        r.out(b"abcd");
        // Wrapping onto row 1 is a move; the next wrap scrolls (copyrows, eraserows).
        r.out(b"efgh");
        let calls = r.scr().calls;
        // Call order for "ij": cursor off, putchar i, putchar j, cursor on. Fail putchar j.
        r.fail_at(calls + 2);
        assert_eq!(r.out(b"ij"), 1);
        assert_eq!(edp(&r).abortstate.state(), ABORT_FAILED_OTHER);
        assert_eq!(edp(&r).abortstate.skip.get(), 0);
        // The tty layer sends "j" again; nothing done twice.
        assert_eq!(r.out(b"j"), 1);
        assert_eq!(r.scr().line(1), "ij");
        // A failing scroll: "l" wraps at the end of row 1; fail the eraserows of the scroll.
        r.out(b"k");
        let calls = r.scr().calls;
        // cursor off, putchar l, copyrows, eraserows (fails).
        r.fail_at(calls + 3);
        assert_eq!(r.out(b"l"), 0);
        assert_eq!(edp(&r).ccol.get(), 3); // wrap undone
        assert_eq!(edp(&r).abortstate.skip.get(), 2); // putchar and copyrows done
        assert_eq!(r.out(b"l"), 1);
        assert_eq!(
            (r.scr().line(0), r.scr().line(1)),
            ("ijkl".into(), "".into())
        );
        assert_eq!(
            r.scr()
                .log
                .iter()
                .filter(|o| matches!(o, Op::Copyrows(..)))
                .count(),
            2
        );
    }

    #[test]
    fn a_failed_cursor_reports_the_last_byte_unprocessed() {
        let mut r = rig(2, 8);
        let calls = r.scr().calls;
        // cursor off, putchar x, putchar y, cursor on (fails).
        r.fail_at(calls + 3);
        assert_eq!(r.out(b"xy"), 1);
        assert_eq!(edp(&r).abortstate.state(), ABORT_FAILED_CURSOR);
        // The retry of "y" only puts the cursor back.
        assert_eq!(r.out(b"y"), 1);
        assert_eq!(r.scr().line(0), "xy");
        assert_eq!(r.scr().cursor, Some((0, 2)));
    }

    #[test]
    fn a_crippled_display_draws_at_the_origin() {
        let mut r = Rig::on(&WSEMUL_DUMB_OPS, FakeScreen::putchar_only(2, 4), 0);
        assert!(edp(&r).crippled.load(Ordering::Relaxed));
        assert_eq!(r.out(b"ab\x07c"), 4);
        assert_eq!(r.scr().line(0), "c");
        assert_eq!(r.scr().bells, 1);
        // A crippled display ignores resets.
        r.cookie().reset(&r.scr, WSEMUL_CLEARSCREEN);
        assert_eq!(r.scr().line(0), "c");
    }

    #[test]
    fn console_translate_detach_and_reset() {
        crate::testutil::install();
        let scr = FakeScreen::new(2, 4);
        let d = descr(2, 4, 0);
        let edp = WSEMUL_DUMB_OPS.cnattach(&d, &scr, 1, 1, 7);
        let again = WSEMUL_DUMB_OPS.attach(true, None, &scr, 0, 0, 0);
        let Some(WsEmulCookie::Console(again)) = again else {
            panic!("the console's state");
        };
        assert!(core::ptr::addr_eq(again, &*edp));
        assert_eq!(edp.output(&scr, Some(&scr), b"z", true), 1);
        let mut buf = [0u8; WSEMUL_TRANSLATE_SIZE];
        assert!(edp.translate(0, b'a'.into(), &mut buf).is_empty());
        edp.reset(&scr, WSEMUL_CLEARSCREEN);
        assert_eq!(edp.detach(), (0, 0));
        let s = scr.lock();
        assert!(s.log.contains(&Op::Putchar(1, 1, u32::from(b'z'), 7)));
        assert!(
            s.log
                .ends_with(&[Op::Eraserows(0, 2, 7), Op::Cursor(true, 0, 0)])
        );
    }

    #[test]
    fn attach_without_a_type_fails() {
        crate::testutil::install();
        let scr = FakeScreen::new(2, 4);
        assert!(WSEMUL_DUMB_OPS.attach(false, None, &scr, 0, 0, 0).is_none());
    }
}
/* </TESTS> */

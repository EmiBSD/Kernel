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
 * Copyright (c) 1998
 *	Matthias Drochner.  All rights reserved.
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
 *
 */
/* </LICENSES> */

/* <CODE> */
//! The vt100 emulation's commands: scrolling, erasing, the `CSI` sequences, attributes, the
//! `DCS` strings and the ANSI and DEC modes.
//!
//! Upstream: sys/dev/wscons/wsemul_vt100_subr.c @ 3ce1f3f79392
//! LZ: sys/dev/wscons/wsemul_vt100_subr.rs@e8249449d905
//!
//! ## Deviations
//! - The `A3(modif1, modif2, c)` switch is a `match` on the triple.
//! - `min()` is libkern's `u_int min(u_int, u_int)` in C; the comparisons here are on
//!   `u32` with the C's conversions, and `int`/`u_int` mixes wrap as in C.
//! - `snprintf` of the `DSR` and tab stop reports is a fixed buffer [`ReportBuf`] that, as
//!   `snprintf`, keeps the first 19 bytes of a longer report.
//! - `vt100_selectattribute` returns `(attr, bkgdattr)`; `vt100_decmode` returns the result
//!   of its emulop as `Result`.
//! - A table index past its table (`tabs`, `dblwid`, `dcsarg`; only a racing writer of the
//!   console's state can make one) reads as 0 and writes nothing, where the C reads or
//!   writes past the allocation (`wsemul_vt100.rs`'s Deviations).
//! - `VT100_PRINTUNKNOWN`, `VT100_PRINTNOTIMPL` and `VT100_DEBUG` (debug options, off)
//!   print nothing.
//!
//! ## Redesign
//! - N7.9b2 (U59, U67, U72): written into the kernel beside `bsd`'s copy, uncalled until the
//!   image flips to it (N7.9b5). The functions keep the C's names and take a [`Vt`] (the
//!   state, the screen's emulops and host, the `kernel` flag) where the C takes `edp` and
//!   reaches `edp->emulops` and `edp->cbcookie`; `wsemul_vt100_handle_dcs`, which draws
//!   nothing, takes the state alone. The state's members are relaxed atomics
//!   (`wsemul_vt100.rs`'s Redesign), and `dblwid`/`tabs` are tables of atomic bytes
//!   moved and filled with the checked helpers of `wsemul_vt100.rs`.
//! - Cost against the C: the same steps; a member access is a relaxed load or store, an
//!   emulop one `dyn` call, a `memmove`/`memset` of `dblwid` a loop of byte accesses (as
//!   many as the C's bytes; rows, not characters).

use core::fmt::{self, Write};

use sysdefs::base::errno::Errno;

use crate::dev::wscons::wsemul::{
    HAVE_DOUBLE_WIDTH_HEIGHT, WSATTR_BLINK, WSATTR_HILIT, WSATTR_REVERSE, WSATTR_UNDERLINE,
    WSATTR_WSCOLORS, WSCOL_BLACK, WSCOL_CYAN, WSCOL_RED, WSCOL_WHITE, WSSCREEN_BLINK,
    WSSCREEN_HILIT, WSSCREEN_REVERSE, WSSCREEN_UNDERLINE, WSSCREEN_WSCOLORS, wsemulop,
};
use crate::dev::wscons::wsemul_vt100::{
    DCSTYPE_TABRESTORE, VTFL_APPLCURSOR, VTFL_CURSORON, VTFL_DECAWM, VTFL_DECOM, VTFL_INSERTMODE,
    VTFL_LASTCHAR, VTFL_NATCHARSET, VTFL_SAVEDCURS, Vt, WSEMUL_VT_ID1, WSEMUL_VT_ID2,
    WsemulVt100Emuldata, afill, aget, amove, aset, wsemul_vt100_output_normal, wsemul_vt100_reset,
};

/// `VTMODE_SET`.
pub const VTMODE_SET: i32 = 33;
/// `VTMODE_RESET`.
pub const VTMODE_RESET: i32 = 44;
/// `VTMODE_REPORT`.
pub const VTMODE_REPORT: i32 = 55;

/// The `char buf[20]` a report is `snprintf`ed into: keeps the first 19 bytes (the room
/// before the NUL) and counts the rest.
struct ReportBuf {
    buf: [u8; 20],
    len: usize,
}

impl ReportBuf {
    fn new() -> Self {
        Self {
            buf: [0; 20],
            len: 0,
        }
    }

    /// What the C sends: `n` clamped to `sizeof buf - 1`.
    fn bytes(&self) -> &[u8] {
        &self.buf[..self.len.min(self.buf.len() - 1)]
    }
}

impl Write for ReportBuf {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for &b in s.as_bytes() {
            if let Some(c) = self.buf.get_mut(self.len).filter(|_| self.len < 19) {
                *c = b;
            }
            self.len += 1;
        }
        Ok(())
    }
}

/// `wsemul_vt100_scrollup`: scroll up within scrolling region.
pub fn wsemul_vt100_scrollup(vt: &Vt, n: i32) -> Result<(), Errno> {
    let (e, eo, was) = (vt.e, vt.eo, &vt.e.abortstate);
    let nrows = e.scrreg_nrows.get();
    let n = if n as u32 > nrows { nrows as i32 } else { n };

    let start = e.scrreg_startrow.get();
    let help = nrows.wrapping_sub(n as u32) as i32;
    if help > 0 {
        let src = start.wrapping_add(n as u32) as i32;
        wsemulop(was, || eo.copyrows(src, start as i32, help))?;
    }
    let (row, attr) = (start.wrapping_add(help as u32) as i32, e.bkgdattr.get());
    wsemulop(was, || eo.eraserows(row, n, attr))?;
    if HAVE_DOUBLE_WIDTH_HEIGHT {
        if let Some(d) = e.dblwid() {
            let (start, n, help) = (start as usize, n as usize, help.max(0) as usize);
            if help > 0 {
                amove(d, start + n, start, help);
            }
            afill(d, start + help, n, 0);
        }
        e.check_dw();
    }

    Ok(())
}

/// `wsemul_vt100_scrolldown`: scroll down within scrolling region.
pub fn wsemul_vt100_scrolldown(vt: &Vt, n: i32) -> Result<(), Errno> {
    let (e, eo, was) = (vt.e, vt.eo, &vt.e.abortstate);
    let nrows = e.scrreg_nrows.get();
    let n = if n as u32 > nrows { nrows as i32 } else { n };

    let start = e.scrreg_startrow.get();
    let help = nrows.wrapping_sub(n as u32) as i32;
    if help > 0 {
        let dst = start.wrapping_add(n as u32) as i32;
        wsemulop(was, || eo.copyrows(start as i32, dst, help))?;
    }
    let attr = e.bkgdattr.get();
    wsemulop(was, || eo.eraserows(start as i32, n, attr))?;
    if HAVE_DOUBLE_WIDTH_HEIGHT {
        if let Some(d) = e.dblwid() {
            let (start, n, help) = (start as usize, n as usize, help.max(0) as usize);
            if help > 0 {
                amove(d, start, start + n, help);
            }
            afill(d, start, n, 0);
        }
        e.check_dw();
    }

    Ok(())
}

/// `wsemul_vt100_ed`: erase in display: cursor to end (0), beginning to cursor (1),
/// complete display (2).
pub fn wsemul_vt100_ed(vt: &Vt, arg: i32) -> Result<(), Errno> {
    let (e, eo, was) = (vt.e, vt.eo, &vt.e.abortstate);

    match arg {
        0 => {
            // cursor to end
            let (row, f, n, a) = e.erasecols_args(
                e.ccol.get(),
                e.cols_left().wrapping_add(1),
                e.bkgdattr.get(),
            );
            wsemulop(was, || eo.erasecols(row, f, n, a))?;
            let crow = e.crow.get();
            let n = e.nrows.get().wrapping_sub(crow).wrapping_sub(1) as i32;
            if n > 0 {
                let (row, attr) = (crow.wrapping_add(1) as i32, e.bkgdattr.get());
                wsemulop(was, || eo.eraserows(row, n, attr))?;
                if HAVE_DOUBLE_WIDTH_HEIGHT && let Some(d) = e.dblwid() {
                    afill(d, crow as usize + 1, n as usize, 0);
                }
            }
        }
        1 => {
            // beginning to cursor
            let crow = e.crow.get();
            if crow > 0 {
                let attr = e.bkgdattr.get();
                wsemulop(was, || eo.eraserows(0, crow as i32, attr))?;
            }
            let (row, f, n, a) =
                e.erasecols_args(0, e.ccol.get().wrapping_add(1), e.bkgdattr.get());
            wsemulop(was, || eo.erasecols(row, f, n, a))?;
            if HAVE_DOUBLE_WIDTH_HEIGHT
                && let Some(d) = e.dblwid()
                && crow > 0
            {
                afill(d, 0, crow as usize, 0);
            }
        }
        2 => {
            // complete display
            let (rows, attr) = (e.nrows.get() as i32, e.bkgdattr.get());
            wsemulop(was, || eo.eraserows(0, rows, attr))?;
            if HAVE_DOUBLE_WIDTH_HEIGHT && let Some(d) = e.dblwid() {
                afill(d, 0, e.nrows.get() as usize, 0);
            }
        }
        _ => {}
    }

    e.check_dw();

    Ok(())
}

/// `wsemul_vt100_el`: erase in line: cursor to end (0), beginning to cursor (1), complete
/// line (2).
pub fn wsemul_vt100_el(vt: &Vt, arg: i32) -> Result<(), Errno> {
    let e = vt.e;
    let (row, f, n, a) = match arg {
        // cursor to end
        0 => e.erasecols_args(
            e.ccol.get(),
            e.cols_left().wrapping_add(1),
            e.bkgdattr.get(),
        ),
        // beginning to cursor
        1 => e.erasecols_args(0, e.ccol.get().wrapping_add(1), e.bkgdattr.get()),
        // complete line
        2 => (
            e.crow.get() as i32,
            0,
            e.ncols.get() as i32,
            e.bkgdattr.get(),
        ),
        _ => return Ok(()),
    };
    wsemulop(&e.abortstate, || vt.eo.erasecols(row, f, n, a))
}

/// `u_int min(u_int, u_int)` of libkern, on the C's converted operands.
fn min(a: u32, b: u32) -> u32 {
    a.min(b)
}

/// `wsemul_vt100_handle_csi`: handle commands after CSI (ESC[).
#[allow(clippy::match_same_arms, reason = "the C keeps the cases apart")]
pub fn wsemul_vt100_handle_csi(vt: &Vt) -> Result<(), Errno> {
    let (e, eo, was) = (vt.e, vt.eo, &vt.e.abortstate);
    let inchar = vt.instate().inchar.get();
    // a character past 0xff ends in the default case
    let c: u8 = if inchar >= 0x100 { 0 } else { inchar as u8 };
    let mut rc = Ok(());
    let nargs = e.nargs.get().max(0) as usize;

    match (e.modif1.get(), e.modif2.get(), c) {
        (b'>', 0, b'c') => {
            // DA secondary
            vt.input(WSEMUL_VT_ID2);
        }
        // ED selective erase in display, DECSED selective erase in display
        (0 | b'?', 0, b'J') => rc = wsemul_vt100_ed(vt, e.arg(0)),
        // EL selective erase in line, DECSEL selective erase in line
        (0 | b'?', 0, b'K') => rc = wsemul_vt100_el(vt, e.arg(0)),
        (0, 0, b'h') => {
            // SM
            for n in 0..nargs {
                vt100_ansimode(e, e.arg(n), VTMODE_SET);
            }
        }
        (b'?', 0, b'h') => {
            // DECSM
            for n in 0..nargs {
                rc = vt100_decmode(vt, e.arg(n), VTMODE_SET);
                if rc.is_err() {
                    break;
                }
            }
        }
        (0, 0, b'l') => {
            // RM
            for n in 0..nargs {
                vt100_ansimode(e, e.arg(n), VTMODE_RESET);
            }
        }
        (b'?', 0, b'l') => {
            // DECRM
            for n in 0..nargs {
                rc = vt100_decmode(vt, e.arg(n), VTMODE_RESET);
                if rc.is_err() {
                    break;
                }
            }
        }
        (0, b'$', b'p') => {
            // DECRQM request mode ANSI
            vt100_ansimode(e, e.arg(0), VTMODE_REPORT);
        }
        (b'?', b'$', b'p') => {
            // DECRQM request mode DEC
            rc = vt100_decmode(vt, e.arg(0), VTMODE_REPORT);
        }
        (0 | b'?', 0, b'i') => {
            // MC printer controller mode: print screen (0), print cursor line (1), off
            // (4), on (5): ignored
        }
        (0, b'!', b'p') => {
            // DECSTR soft reset VT300 only
            wsemul_vt100_reset(e);
        }
        (0, b'"', b'p') => {
            // DECSCL: VT100 mode (61, no further arguments!), VT300 mode (62, 63);
            // 7-bit (1) or 8-bit (0, 2) controls: ignored
        }
        (0, b'"', b'q') => {
            // DECSCA select character attribute VT300: erasable (0, 1), not erasable (2):
            // ignored
        }
        (0, b'$', b'u') => {
            // DECRQTSR request terminal status report: ignored
        }
        (0, b'$', b'w') => {
            // DECRQPSR request presentation status report (VT300 only)
            match e.arg(0) {
                0 => {} // error
                1 => {} // cursor information report: ignored
                2 => {
                    // tab stop report
                    vt.input(b"\x1bP2$u");
                    let mut ps = false;
                    if let Some(tabs) = e.tabs() {
                        for i in 0..e.ncols.get() as usize {
                            if aget(tabs, i) != 0 {
                                let mut buf = ReportBuf::new();
                                let _ = write!(buf, "{}{}", if ps { "/" } else { "" }, i + 1);
                                vt.input(buf.bytes());
                                ps = true;
                            }
                        }
                    }
                    vt.input(b"\x1b\\");
                }
                _ => {}
            }
        }
        (0, b'$', b'}') => {
            // DECSASD select active status display: main display (0), status line (1):
            // ignored
        }
        (0, b'$', b'~') => {
            // DECSSDD select status line type: none (0), indicator (1), host-writable (2):
            // ignored
        }
        (0, b'&', b'u') => {
            // DECRQUPSS request user preferred supplemental set
            vt.input(b"\x1bP0!u%5\x1b\\");
        }
        (0, 0, b'@') => {
            // ICH insert character VT300 only
            let ccol = e.ccol.get();
            let n = min(e.def1_arg(0) as u32, e.cols_left().wrapping_add(1));
            let help = e.ncols_dw().wrapping_sub(ccol.wrapping_add(n)) as i32;
            if help > 0 {
                let (row, f, t, k) = e.copycols_args(ccol, ccol.wrapping_add(n), help as u32);
                rc = wsemulop(was, || eo.copycols(row, f, t, k));
            }
            if rc.is_ok() {
                let (row, f, k, a) = e.erasecols_args(ccol, n, e.bkgdattr.get());
                rc = wsemulop(was, || eo.erasecols(row, f, k, a));
            }
        }
        (0, 0, b'A') => {
            // CUU
            let n = e.rows_above();
            if n > 0 {
                e.crow.set(
                    e.crow
                        .get()
                        .wrapping_sub(min(e.def1_arg(0) as u32, n as u32)),
                );
            }
            e.check_dw();
        }
        (0, 0, b'B') => {
            // CUD
            let n = e.rows_below();
            if n > 0 {
                e.crow.set(
                    e.crow
                        .get()
                        .wrapping_add(min(e.def1_arg(0) as u32, n as u32)),
                );
            }
            e.check_dw();
        }
        (0, 0, b'C') => {
            // CUF
            e.ccol.set(
                e.ccol
                    .get()
                    .wrapping_add(min(e.def1_arg(0) as u32, e.cols_left())),
            );
        }
        (0, 0, b'D') => {
            // CUB
            let ccol = e.ccol.get();
            e.ccol
                .set(ccol.wrapping_sub(min(e.def1_arg(0) as u32, ccol)));
            e.flags_off(VTFL_LASTCHAR);
        }
        (0, 0, b'G' | b'`') => {
            // CHA, HPA
            e.ccol
                .set(min(e.def1_arg(0) as u32, e.ncols.get()).wrapping_sub(1));
        }
        (0, 0, b'H' | b'f') => {
            // CUP, HVP
            if e.flags.get() & VTFL_DECOM != 0 {
                e.crow.set(
                    e.scrreg_startrow
                        .get()
                        .wrapping_add(min(e.def1_arg(0) as u32, e.scrreg_nrows.get()))
                        .wrapping_sub(1),
                );
            } else {
                e.crow
                    .set(min(e.def1_arg(0) as u32, e.nrows.get()).wrapping_sub(1));
            }
            e.check_dw();
            e.ccol
                .set(min(e.def1_arg(1) as u32, e.ncols_dw()).wrapping_sub(1));
            e.flags_off(VTFL_LASTCHAR);
        }
        (0, 0, b'L' | b'M') => {
            // IL insert line, DL delete line
            let (crow, start, nrows) =
                (e.crow.get(), e.scrreg_startrow.get(), e.scrreg_nrows.get());
            if crow >= start && crow < start.wrapping_add(nrows) {
                let n = min(e.def1_arg(0) as u32, e.rows_below().wrapping_add(1) as u32) as i32;
                e.scrreg_nrows
                    .set(nrows.wrapping_sub(e.rows_above() as u32));
                e.scrreg_startrow.set(crow);
                rc = if c == b'L' {
                    wsemul_vt100_scrolldown(vt, n)
                } else {
                    wsemul_vt100_scrollup(vt, n)
                };
                e.scrreg_startrow.set(start);
                e.scrreg_nrows.set(nrows);
            } // else not within scrolling region, ignore the sequence
        }
        (0, 0, b'P') => {
            // DCH delete character
            let ccol = e.ccol.get();
            let n = min(e.def1_arg(0) as u32, e.cols_left().wrapping_add(1));
            let help = e.ncols_dw().wrapping_sub(ccol.wrapping_add(n)) as i32;
            if help > 0 {
                let (row, f, t, k) = e.copycols_args(ccol.wrapping_add(n), ccol, help as u32);
                rc = wsemulop(was, || eo.copycols(row, f, t, k));
            }
            if rc.is_ok() {
                let (row, f, k, a) =
                    e.erasecols_args(e.ncols_dw().wrapping_sub(n), n, e.bkgdattr.get());
                rc = wsemulop(was, || eo.erasecols(row, f, k, a));
            }
        }
        (0, 0, b'S') => {
            // SU scroll up
            let _ = wsemul_vt100_scrollup(vt, e.def1_arg(0));
        }
        (0, 0, b'T') => {
            // SD scroll down
            let _ = wsemul_vt100_scrolldown(vt, e.def1_arg(0));
        }
        (0, 0, b'X') => {
            // ECH erase character
            let n = min(e.def1_arg(0) as u32, e.cols_left().wrapping_add(1));
            let (row, f, k, a) = e.erasecols_args(e.ccol.get(), n, e.bkgdattr.get());
            rc = wsemulop(was, || eo.erasecols(row, f, k, a));
        }
        (0, 0, b'Z') => {
            // CBT
            if e.ccol.get() != 0 {
                for _ in 0..e.def1_arg(0) {
                    let mut n = (e.ccol.get() as i32).wrapping_sub(1);
                    if let Some(tabs) = e.tabs() {
                        while n > 0 && aget(tabs, n as usize) == 0 {
                            n -= 1;
                        }
                    } else {
                        n = (e.ccol.get() as i32).wrapping_sub(1) & !7;
                    }
                    e.ccol.set(n as u32);
                    if n == 0 {
                        break;
                    }
                }
            }
        }
        (0, 0, b'b') => {
            // REP
            //
            // We arbitrarily limit the repeat count to 65535 to avoid uninterruptible
            // flooding of the console. This matches current xterm behaviour.
            let n = min(e.def1_arg(0) as u32, 65535) as i32;
            let st = vt.instate();
            st.inchar.set(st.last_output.get());
            rc = wsemul_vt100_output_normal(vt, n);
        }
        (0, 0, b'c') => {
            // DA primary
            if e.arg(0) == 0 {
                vt.input(WSEMUL_VT_ID1);
            }
        }
        (0, 0, b'd') => {
            // VPA
            e.crow
                .set(min(e.def1_arg(0) as u32, e.nrows.get()).wrapping_sub(1));
        }
        (0, 0, b'g') => {
            // TBC
            if let Some(tabs) = e.tabs() {
                match e.arg(0) {
                    0 => aset(tabs, e.ccol.get() as usize, 0),
                    3 => afill(tabs, 0, e.ncols.get() as usize, 0),
                    _ => {}
                }
            }
        }
        (0, 0, b'm') => {
            // SGR select graphic rendition
            let mut flags = e.attrflags.get();
            let mut fgcol = e.fgcol.get();
            let mut bgcol = e.bgcol.get();
            for n in 0..nargs {
                let a = e.arg(n);
                match a {
                    0 => {
                        // reset
                        if n + 1 == nargs {
                            e.curattr.set(e.defattr.get());
                            e.bkgdattr.set(e.defattr.get());
                            e.attrflags.set(0);
                            e.fgcol.set(WSCOL_WHITE);
                            e.bgcol.set(WSCOL_BLACK);
                            return Ok(());
                        }
                        flags = 0;
                        fgcol = WSCOL_WHITE;
                        bgcol = WSCOL_BLACK;
                    }
                    1 => flags |= WSATTR_HILIT,       // bold
                    4 => flags |= WSATTR_UNDERLINE,   // underline
                    5 => flags |= WSATTR_BLINK,       // blink
                    7 => flags |= WSATTR_REVERSE,     // reverse
                    22 => flags &= !WSATTR_HILIT,     // ~bold VT300 only
                    24 => flags &= !WSATTR_UNDERLINE, // ~underline VT300 only
                    25 => flags &= !WSATTR_BLINK,     // ~blink VT300 only
                    27 => flags &= !WSATTR_REVERSE,   // ~reverse VT300 only
                    30..=37 => {
                        // fg color
                        flags |= WSATTR_WSCOLORS;
                        fgcol = a - 30;
                    }
                    39 => {
                        // reset fg color
                        fgcol = WSCOL_WHITE;
                        if bgcol == WSCOL_BLACK {
                            flags &= !WSATTR_WSCOLORS;
                        }
                    }
                    40..=47 => {
                        // bg color
                        flags |= WSATTR_WSCOLORS;
                        bgcol = a - 40;
                    }
                    49 => {
                        // reset bg color
                        bgcol = WSCOL_BLACK;
                        if fgcol == WSCOL_WHITE {
                            flags &= !WSATTR_WSCOLORS;
                        }
                    }
                    90..=97 => {
                        // bright foreground color
                        flags |= WSATTR_WSCOLORS;
                        fgcol = a - 82;
                    }
                    100..=107 => {
                        // bright background color
                        flags |= WSATTR_WSCOLORS;
                        bgcol = a - 92;
                    }
                    _ => {}
                }
            }
            if let Ok((attr, bkgdattr)) = vt100_selectattribute(vt, flags, fgcol, bgcol) {
                e.curattr.set(attr);
                e.bkgdattr.set(bkgdattr);
                e.attrflags.set(flags);
                e.fgcol.set(fgcol);
                e.bgcol.set(bgcol);
            }
        }
        (0, 0, b'n') => {
            // reports
            match e.arg(0) {
                5 => {
                    // DSR operating status: 0 = OK, 3 = malfunction
                    vt.input(b"\x1b[0n");
                }
                6 => {
                    // DSR cursor position report
                    let row = if e.flags.get() & VTFL_DECOM != 0 {
                        e.rows_above().max(0)
                    } else {
                        e.crow.get() as i32
                    };
                    let mut buf = ReportBuf::new();
                    let _ = write!(
                        buf,
                        "\x1b[{};{}R",
                        row.wrapping_add(1),
                        e.ccol.get().wrapping_add(1) as i32
                    );
                    vt.input(buf.bytes());
                }
                15 => {
                    // DSR printer status: 13 = no printer, 10 = ready, 11 = not ready
                    vt.input(b"\x1b[?13n");
                }
                25 => {
                    // UDK status - VT300 only: 20 = locked, 21 = unlocked
                    vt.input(b"\x1b[?21n");
                }
                26 => {
                    // keyboard dialect: 1 = north american, 7 = german
                    vt.input(b"\x1b[?27;1n");
                }
                _ => {}
            }
        }
        (0, 0, b'r') => {
            // DECSTBM set top/bottom margins
            let nrows = e.nrows.get();
            let help = min(e.def1_arg(0) as u32, nrows).wrapping_sub(1) as i32;
            let bottom = match e.arg(1) {
                0 => nrows,
                b => b as u32,
            };
            let n = min(bottom, nrows).wrapping_sub(help as u32) as i32;
            if n < 2 {
                // minimal scrolling region has 2 lines
                return Ok(());
            }
            e.scrreg_startrow.set(help as u32);
            e.scrreg_nrows.set(n as u32);
            e.crow.set(if e.flags.get() & VTFL_DECOM != 0 {
                help as u32
            } else {
                0
            });
            e.ccol.set(0);
        }
        (0, 0, b's') => {
            e.flags_on(VTFL_SAVEDCURS);
            e.savedcursor_row.set(e.crow.get());
            e.savedcursor_col.set(e.ccol.get());
        }
        (0, 0, b'u') => {
            if e.flags.get() & VTFL_SAVEDCURS != 0 {
                e.crow.set(e.savedcursor_row.get());
                e.ccol.set(e.savedcursor_col.get());
            }
        }
        (0, 0, b'y') => {
            // DECTST invoke confidence test (4): ignore
        }
        _ => {}
    }

    rc
}

/// `vt100_selectattribute`: get an attribute from the graphics driver, try to find
/// replacements if the desired appearance is not supported; `(attr, bkgdattr)`.
pub fn vt100_selectattribute(
    vt: &Vt,
    flags: i32,
    fgcol: i32,
    bgcol: i32,
) -> Result<(u32, u32), Errno> {
    let (mut flags, mut fgcol, mut bgcol) = (flags, fgcol, bgcol);
    let caps = vt.e.scrcapabilities.get();

    if flags & WSATTR_WSCOLORS != 0 && caps & WSSCREEN_WSCOLORS == 0 {
        flags &= !WSATTR_WSCOLORS; // colors ignored (impossible)
    }
    let bkgdattr = vt.eo.pack_attr(fgcol, bgcol, flags & WSATTR_WSCOLORS)?;

    if flags & WSATTR_HILIT != 0 && caps & WSSCREEN_HILIT == 0 {
        flags &= !WSATTR_HILIT;
        if caps & WSSCREEN_WSCOLORS != 0 {
            fgcol = WSCOL_RED;
            flags |= WSATTR_WSCOLORS;
        } // else bold ignored (impossible)
    }
    if flags & WSATTR_UNDERLINE != 0 && caps & WSSCREEN_UNDERLINE == 0 {
        flags &= !WSATTR_UNDERLINE;
        if caps & WSSCREEN_WSCOLORS != 0 {
            fgcol = WSCOL_CYAN;
            flags &= !WSATTR_UNDERLINE;
            flags |= WSATTR_WSCOLORS;
        } // else underline ignored (impossible)
    }
    if flags & WSATTR_BLINK != 0 && caps & WSSCREEN_BLINK == 0 {
        flags &= !WSATTR_BLINK; // blink ignored (impossible)
    }
    if flags & WSATTR_REVERSE != 0 && caps & WSSCREEN_REVERSE == 0 {
        flags &= !WSATTR_REVERSE;
        if caps & WSSCREEN_WSCOLORS != 0 {
            core::mem::swap(&mut fgcol, &mut bgcol);
            flags |= WSATTR_WSCOLORS;
        } // else reverse ignored (impossible)
    }
    let attr = vt.eo.pack_attr(fgcol, bgcol, flags)?;

    Ok((attr, bkgdattr))
}

/// `wsemul_vt100_handle_dcs`: handle device control sequences if the main state machine
/// told so by setting `edp.dcstype` to a nonzero value.
pub fn wsemul_vt100_handle_dcs(e: &WsemulVt100Emuldata) {
    match e.dcstype.get() {
        0 => return, // not handled
        DCSTYPE_TABRESTORE => {
            let ncols = e.ncols.get();
            let dcspos = e.dcspos.get().max(0) as usize;
            if let Some(tabs) = e.tabs() {
                afill(tabs, 0, ncols as usize, 0);
                let mut pos: i32 = 0;
                'out: {
                    let Some(dcsarg) = e.dcsarg() else {
                        break 'out;
                    };
                    for i in 0..dcspos {
                        match aget(dcsarg, i) {
                            c @ b'0'..=b'9' => {
                                pos = pos * 10 + i32::from(c - b'0');
                                if pos as u32 > ncols {
                                    break 'out;
                                }
                            }
                            b'/' => {
                                if pos > 0 {
                                    aset(tabs, pos as usize - 1, 1);
                                }
                                pos = 0;
                            }
                            _ => {}
                        }
                    }
                    if pos > 0 {
                        aset(tabs, pos as usize - 1, 1);
                    }
                }
            }
        }
        _ => {}
    }
    e.dcstype.set(0);
}

/// `vt100_ansimode`: set, reset or report ANSI mode `nr`; the report code (0 unknown, 1
/// set, 2 reset, 4 permanently reset).
#[allow(clippy::match_same_arms, reason = "the C keeps the cases apart")]
pub fn vt100_ansimode(e: &WsemulVt100Emuldata, nr: i32, op: i32) -> i32 {
    match nr {
        2 => 0, // KAM keyboard locked/unlocked
        3 => 0, // CRM control representation
        4 => {
            // IRM insert/replace characters
            if op == VTMODE_SET {
                e.flags_on(VTFL_INSERTMODE);
            } else if op == VTMODE_RESET {
                e.flags_off(VTFL_INSERTMODE);
            }
            if e.flags.get() & VTFL_INSERTMODE != 0 {
                1
            } else {
                2
            }
        }
        10 => 4, // HEM horizontal editing (permanently reset)
        12 => 4, // SRM local echo off/on: permanently reset ???
        20 => 0, // LNM newline = newline/linefeed
        _ => 0,
    }
}

/// `vt100_decmode`: set, reset or report DEC private mode `nr`.
#[allow(clippy::match_same_arms, reason = "the C keeps the cases apart")]
pub fn vt100_decmode(vt: &Vt, nr: i32, op: i32) -> Result<(), Errno> {
    let e = vt.e;
    let mut flags = e.flags.get();
    let mut rc = Ok(());

    // Set or clear `bit` of `flags` as `op` says.
    let apply = |flags: &mut i32, bit: i32| {
        if op == VTMODE_SET {
            *flags |= bit;
        } else if op == VTMODE_RESET {
            *flags &= !bit;
        }
    };

    match nr {
        1 => apply(&mut flags, VTFL_APPLCURSOR), // DECCKM application/nomal cursor keys
        2 => {}                                  // DECANM ANSI vt100/vt52
        // DECCOLM 132/80 cols, DECSCLM smooth/jump scroll, DECSCNM light/dark background
        3..=5 => {}
        6 => apply(&mut flags, VTFL_DECOM), // DECOM move within/outside margins
        7 => apply(&mut flags, VTFL_DECAWM), // DECAWM autowrap
        8 => {}                             // DECARM keyboard autorepeat
        18 => {}                            // DECPFF print form feed
        19 => {}                            // DECPEX printer extent: screen/scrolling region
        25 => {
            // DECTCEM text cursor on/off
            apply(&mut flags, VTFL_CURSORON);
            if flags != e.flags.get() {
                let (on, row, col) = (
                    flags & VTFL_CURSORON != 0,
                    e.crow.get() as i32,
                    e.ccol.get() as i32,
                );
                rc = wsemulop(&e.abortstate, || vt.eo.cursor(on, row, col));
            }
        }
        // DECNRCM use 7-bit NRC / 7/8 bit from DEC multilingual or ISO-latin-1
        42 => apply(&mut flags, VTFL_NATCHARSET),
        66 => {} // DECNKM numeric keypad
        68 => {} // DECKBUM keyboard usage data processing/typewriter
        _ => {}
    }
    e.flags.set(flags);

    rc
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_are_cut_as_snprintf_cuts_them() {
        let mut b = ReportBuf::new();
        let _ = write!(b, "\x1b[{};{}R", 12, 345);
        assert_eq!(b.bytes(), b"\x1b[12;345R");
        let mut b = ReportBuf::new();
        let _ = write!(b, "\x1b[{};{}R", 1234567890, 1234567890);
        assert_eq!(b.bytes(), b"\x1b[1234567890;123456");
    }
}
/* </TESTS> */

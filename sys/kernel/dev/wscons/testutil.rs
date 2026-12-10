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
//! Host test double for the terminal emulations (`wsemul_dumb`, `wsemul_vt100`). Not an
//! OpenBSD file.
//!
//! [`FakeScreen`] is a display screen: its [`WsEmulOps`] draw into a character grid, log
//! every call, and can be told to fail one call (to exercise the emulations' abort and
//! resume); as the emulations' [`WsEmulHost`] it counts the bells and records what they
//! send to the tty. [`Rig`] attaches an emulation to one.
//!
//! LZ: sys/dev/wscons/testutil.rs@e8249449d905
//!
//! ## Redesign
//!
//! LZ's double (`bsd`'s copy until N7.9b5, which took it with the flip) was a table of
//! `unsafe fn` emulops (`FAKE_EMULOPS`, `PUTCHAR_ONLY_EMULOPS`) over a `FakeScreen` reached
//! through the emulation's raw cookie, with `wsdisplay_emulbell` and `wsdisplay_emulinput`
//! standing in for `wsdisplay.c`'s callbacks. Here the screen is the emulation's
//! [`WsEmulOps`] and [`WsEmulHost`] itself, its grid and log behind a mutex ([`Screen`],
//! lent by [`FakeScreen::lock`]); `putchar_only` replaces the second table, the free
//! emulops became the trait's methods, and [`Rig::scr`] returns a copy of the grid
//! (`scr_mut`'s one use, failing a call, is [`Rig::fail_at`]).

use std::string::String;
use std::sync::{Mutex, MutexGuard};
use std::vec;
use std::vec::Vec;

use sysdefs::base::errno::Errno;

use crate::dev::wscons::wsemul::{WsEmulCookie, WsEmulHost, WsEmulOps, WsEmulator, WsscreenDescr};

/// One emulop call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Op {
    Cursor(bool, i32, i32),
    Putchar(i32, i32, u32, u32),
    Copycols(i32, i32, i32, i32),
    Erasecols(i32, i32, i32, u32),
    Copyrows(i32, i32, i32),
    Eraserows(i32, i32, u32),
}

/// What a fake screen shows and saw.
#[derive(Clone)]
pub(crate) struct Screen {
    pub rows: usize,
    pub cols: usize,
    /// `(character, attribute)` per cell, row-major; an erased cell holds a space.
    pub cells: Vec<(u32, u32)>,
    /// Where the cursor image is shown.
    pub cursor: Option<(i32, i32)>,
    /// The emulops that succeeded, in order.
    pub log: Vec<Op>,
    /// Emulop calls attempted so far (cursor, putchar, copy and erase).
    pub calls: usize,
    /// Fail the call whose number (counted by `calls`, from 0) this is, once.
    pub fail_at: Option<usize>,
    /// Bells rung.
    pub bells: usize,
    /// What the emulation sent to the tty.
    pub input: Vec<u8>,
}

impl Screen {
    /// The characters of row `r`, `'?'` for those that are not `char`s.
    pub fn row(&self, r: usize) -> String {
        self.cells[r * self.cols..(r + 1) * self.cols]
            .iter()
            .map(|&(c, _)| char::from_u32(c).unwrap_or('?'))
            .collect()
    }

    /// Row `r` without its trailing spaces.
    pub fn line(&self, r: usize) -> String {
        String::from(self.row(r).trim_end())
    }

    pub fn cell(&self, r: usize, c: usize) -> (u32, u32) {
        self.cells[r * self.cols + c]
    }

    /// Counts a call and fails it if it is the one `fail_at` names.
    fn call(&mut self) -> Result<(), Errno> {
        let n = self.calls;
        self.calls += 1;
        if self.fail_at == Some(n) {
            self.fail_at = None;
            return Err(Errno::EAGAIN);
        }
        Ok(())
    }

    fn check(&self, row: i32, col: i32, ncols: i32) {
        assert!(row >= 0 && (row as usize) < self.rows, "row {row}");
        assert!(
            col >= 0 && ncols >= 0 && (col + ncols) as usize <= self.cols,
            "cols {col}+{ncols}"
        );
    }
}

/// A fake display screen.
pub(crate) struct FakeScreen {
    s: Mutex<Screen>,
    /// Only `putchar` and `mapchar` do anything (a "crippled" display, for the dumb
    /// emulation): the C's table with the other entries NULL.
    crippled: bool,
}

impl FakeScreen {
    /// A `rows` x `cols` screen of spaces.
    pub fn new(rows: usize, cols: usize) -> Self {
        Self {
            s: Mutex::new(Screen {
                rows,
                cols,
                cells: vec![(u32::from(b' '), 0); rows * cols],
                cursor: None,
                log: Vec::new(),
                calls: 0,
                fail_at: None,
                bells: 0,
                input: Vec::new(),
            }),
            crippled: false,
        }
    }

    /// A screen that can only `putchar`.
    pub fn putchar_only(rows: usize, cols: usize) -> Self {
        Self {
            crippled: true,
            ..Self::new(rows, cols)
        }
    }

    /// The screen's contents and counts.
    pub fn lock(&self) -> MutexGuard<'_, Screen> {
        self.s.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl WsEmulOps for FakeScreen {
    fn cursor(&self, on: bool, row: i32, col: i32) -> Result<(), Errno> {
        if self.crippled {
            return Ok(());
        }
        let mut s = self.lock();
        s.call()?;
        s.check(row, col, 1);
        s.cursor = if on { Some((row, col)) } else { None };
        s.log.push(Op::Cursor(on, row, col));
        Ok(())
    }

    fn mapchar(&self, c: i32) -> (u32, i32) {
        (c as u32, 5)
    }

    fn putchar(&self, row: i32, col: i32, uc: u32, attr: u32) -> Result<(), Errno> {
        let mut s = self.lock();
        s.call()?;
        s.check(row, col, 1);
        let cols = s.cols;
        s.cells[row as usize * cols + col as usize] = (uc, attr);
        s.log.push(Op::Putchar(row, col, uc, attr));
        Ok(())
    }

    fn copycols(&self, row: i32, src: i32, dst: i32, n: i32) -> Result<(), Errno> {
        if self.crippled {
            return Ok(());
        }
        let mut s = self.lock();
        s.call()?;
        s.check(row, src, n);
        s.check(row, dst, n);
        let base = row as usize * s.cols;
        let (us, ud, un) = (src as usize, dst as usize, n as usize);
        s.cells.copy_within(base + us..base + us + un, base + ud);
        s.log.push(Op::Copycols(row, src, dst, n));
        Ok(())
    }

    fn erasecols(&self, row: i32, col: i32, n: i32, attr: u32) -> Result<(), Errno> {
        if self.crippled {
            return Ok(());
        }
        let mut s = self.lock();
        s.call()?;
        s.check(row, col, n);
        let base = row as usize * s.cols + col as usize;
        s.cells[base..base + n as usize].fill((u32::from(b' '), attr));
        s.log.push(Op::Erasecols(row, col, n, attr));
        Ok(())
    }

    fn copyrows(&self, src: i32, dst: i32, n: i32) -> Result<(), Errno> {
        if self.crippled {
            return Ok(());
        }
        let mut s = self.lock();
        s.call()?;
        assert!(src >= 0 && dst >= 0 && n >= 0);
        assert!((src + n) as usize <= s.rows && (dst + n) as usize <= s.rows);
        let w = s.cols;
        let (us, ud, un) = (src as usize, dst as usize, n as usize);
        s.cells.copy_within(us * w..(us + un) * w, ud * w);
        s.log.push(Op::Copyrows(src, dst, n));
        Ok(())
    }

    fn eraserows(&self, row: i32, n: i32, attr: u32) -> Result<(), Errno> {
        if self.crippled {
            return Ok(());
        }
        let mut s = self.lock();
        s.call()?;
        assert!(
            row >= 0 && n >= 0 && (row + n) as usize <= s.rows,
            "rows {row}+{n}"
        );
        let w = s.cols;
        s.cells[row as usize * w..(row + n) as usize * w].fill((u32::from(b' '), attr));
        s.log.push(Op::Eraserows(row, n, attr));
        Ok(())
    }

    fn pack_attr(&self, fg: i32, bg: i32, flags: i32) -> Result<u32, Errno> {
        Ok(attr(fg, bg, flags))
    }

    fn unpack_attr(&self, a: u32) -> (i32, i32, i32) {
        ((a >> 24) as i32, ((a >> 16) & 0xff) as i32, 0)
    }

    fn crippled(&self) -> bool {
        self.crippled
    }
}

impl WsEmulHost for FakeScreen {
    fn bell(&self) {
        self.lock().bells += 1;
    }

    fn input(&self, data: &[u8]) {
        self.lock().input.extend_from_slice(data);
    }
}

/// The attribute of `fg`/`bg`/`flags`: `fg << 24 | bg << 16 | flags`.
pub(crate) fn attr(fg: i32, bg: i32, flags: i32) -> u32 {
    ((fg as u32 & 0xff) << 24) | ((bg as u32 & 0xff) << 16) | (flags as u32 & 0xffff)
}

/// A screen type of `rows` x `cols` with capabilities `caps`.
pub(crate) fn descr(rows: usize, cols: usize, caps: i32) -> WsscreenDescr {
    let mut name = [0u8; 16];
    name[..4].copy_from_slice(b"fake");
    WsscreenDescr {
        name,
        ncols: cols as i32,
        nrows: rows as i32,
        fontwidth: 8,
        fontheight: 16,
        capabilities: caps,
    }
}

/// An emulation attached (not as console) to a fake screen, which is also its host;
/// detached on drop.
pub(crate) struct Rig {
    pub scr: FakeScreen,
    pub cookie: Option<WsEmulCookie>,
}

impl Rig {
    /// `emul` attached to a new `rows` x `cols` screen with capabilities `caps`, the cursor
    /// at the origin, default attribute 0.
    pub fn new(emul: &'static dyn WsEmulator, rows: usize, cols: usize, caps: i32) -> Self {
        Self::on(emul, FakeScreen::new(rows, cols), caps)
    }

    /// `emul` attached to `scr`.
    pub fn on(emul: &'static dyn WsEmulator, scr: FakeScreen, caps: i32) -> Self {
        crate::testutil::install();
        let (rows, cols) = {
            let s = scr.lock();
            (s.rows, s.cols)
        };
        let d = descr(rows, cols, caps);
        let cookie = emul.attach(false, Some(&d), &scr, 0, 0, 0);
        assert!(cookie.is_some());
        Self { scr, cookie }
    }

    /// The emulation's state.
    pub fn cookie(&self) -> &WsEmulCookie {
        match &self.cookie {
            Some(c) => c,
            None => panic!("detached"),
        }
    }

    /// Feeds `data` as userland output; the bytes processed.
    pub fn out(&mut self, data: &[u8]) -> u32 {
        self.cookie()
            .output(&self.scr, Some(&self.scr), data, false)
    }

    /// Feeds `data` until all of it is processed, as the tty layer retries.
    pub fn out_all(&mut self, data: &[u8]) {
        let mut rest = data;
        for _ in 0..1000 {
            if rest.is_empty() {
                return;
            }
            let n = self.out(rest) as usize;
            rest = &rest[n..];
        }
        panic!("output does not progress");
    }

    /// A copy of the screen as it is now.
    pub fn scr(&self) -> Screen {
        self.scr.lock().clone()
    }

    /// Fails the emulop call numbered `n` (counted by [`Screen::calls`]), once.
    pub fn fail_at(&self, n: usize) {
        self.scr.lock().fail_at = Some(n);
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        if let Some(c) = self.cookie.take() {
            let _ = c.detach();
        }
    }
}
/* </CODE> */

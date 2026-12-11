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
 * Copyright (c) 2009 Miodrag Vallat.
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

/*
 * Copyright (c) 2007, 2013 Miodrag Vallat.
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice, this permission notice, and the disclaimer below
 * appear in all copies.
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
 * Part of the UTF-8 state machine logic borrowed from citrus_utf8.c
 * under the following licence:
 */
/*-
 * Copyright (c) 2002-2004 Tim J. Robbins
 * All rights reserved.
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
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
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

/* public domain */
/* </LICENSES> */

/* <CODE> */
//! The interface between `wsdisplay(4)` and its terminal emulations (`vt100`, `dumb`): the
//! display's character operations, the emulation's table, the abort state that makes an
//! emulation's output restartable, the helpers the emulations share (UTF-8 decoding of the
//! output stream, keysym translation) and the list of emulations compiled in.
//!
//! Upstream: sys/dev/wscons/wsemulvar.h @ 3ce1f3f79392
//! Upstream: sys/dev/wscons/wsemul_subr.c @ 3ce1f3f79392
//! Upstream: sys/dev/wscons/wsemulconf.c @ 3ce1f3f79392
//! Upstream: sys/dev/wscons/ascii.h @ 3ce1f3f79392
//! Upstream: sys/dev/wscons/wscons_features.h @ 3ce1f3f79392
//! LZ: sys/dev/wscons/wsemulvar.rs@e8249449d905
//! LZ: sys/dev/wscons/wsemul_subr.rs@e8249449d905
//! LZ: sys/dev/wscons/wsemulconf.rs@e8249449d905
//! LZ: sys/dev/wscons/ascii.rs@e8249449d905
//! LZ: sys/dev/wscons/wscons_features.rs@e8249449d905
//!
//! An emulation is a [`WsEmulator`] (`struct wsemul_ops`'s `name`, `cnattach` and
//! `attach`): `cnattach` sets up the console's state, `attach` a screen's, and both give a
//! [`WsEmulCookie`] whose [`WsEmulState`] interprets the bytes written to the screen's tty
//! (`output`), turns a keysym into the bytes the tty reads (`translate`), acts on
//! wsdisplay's resets (`reset`) and gives back the cursor when the screen goes (`detach`).
//! The emulation draws through the screen's [`WsEmulOps`] (`struct wsdisplay_emulops`) and
//! rings the bell or answers the host through its [`WsEmulHost`] (`wsdisplay_emulbell` and
//! `wsdisplay_emulinput` on the C's `cbcookie`).
//!
//! The tty layer needs a character output to be atomic. Since this may expand to multiple
//! emulops operations, which may fail, each emulation keeps state of its current processing
//! ([`WsemulAbortstate`]), so that if an operation fails, the whole character from the tty
//! layer is reported as not having been output, while it has in fact been partly processed.
//! When the tty layer retransmits the character, this state is used to not retrigger the
//! emulops which have been issued successfully already ([`wsemulop`]). In the particular
//! case where every character was processed but displaying the cursor image back fails, the
//! emulation pretends it could not output the last character; when the tty layer tries
//! again (really to get the cursor image back), that character is skipped
//! (`ABORT_FAILED_CURSOR`).
//!
//! `wsemul_conf` lists the emulations in the C's order: `sun` (option `WSEMUL_SUN`), `vt100`
//! (unless option `WSEMUL_NO_VT100`), `dumb` (option `WSEMUL_DUMB`). The first is the
//! default. amd64 and arm64 `GENERIC` set none of these options, so the list is `vt100`
//! alone. The `HAVE_*` features of `wscons_features.h` are defined in a kernel built without
//! `SMALL_KERNEL` (every `GENERIC`).
//!
//! ## Deviations
//! - The options are the cargo features `wsemul_dumb` and `wsemul_no_vt100` (forwarded by
//!   `bsd`'s); `WSEMUL_SUN` has none, since `wsemul_sun.c` is not ported (only sparc64
//!   configurations set it). The emulations are compiled on every build, so their host tests
//!   run; the features only decide what the list offers. `WSEMUL_DEFAULT` (an option whose
//!   value is a name) is [`WSEMUL_DEFAULT`], `None` as in a kernel without it.
//! - Each `HAVE_*` macro is a `bool` constant, `true` as in a `GENERIC` kernel (no
//!   `SMALL_KERNEL` is built); the code tests them with a plain `if`. As the C does, a
//!   defined `HAVE_RESTARTABLE_EMULOPS` keeps the counts that let an output resume after a
//!   failed emulop (the C header's comment says the opposite of what its code does).
//! - `wsemul_getchar` takes the input as a slice it advances (the C's `inbuf`/`inlen` pair)
//!   and returns `Err(EAGAIN)` when the input ended before a complete character,
//!   `Err(EILSEQ)` when the last bytes were an ill-formed sequence, where the C returns those
//!   numbers. `translate` writes into a [`WSEMUL_TRANSLATE_SIZE`]-byte buffer the caller
//!   passes and returns the bytes, borrowed from that buffer or from a static string, where
//!   the C returns a count and a pointer into the emulation's state (`translatebuf`).
//! - `wsemul_pick` takes the name as bytes (up to a NUL), `None` for a NULL name, and
//!   returns `None` for the C's NULL.
//! - A display without `cursor`, `copycols`, `erasecols`, `copyrows` or `eraserows` (the C
//!   tests those pointers for NULL, `wsemul_dumb.c:93-97`) says so with
//!   [`WsEmulOps::crippled`]; the operations themselves are always present.
//!
//! ## Redesign
//! - N7.9b2 (U59, U67, U72): written into the kernel beside `bsd`'s copies (`wsemulvar`,
//!   `wsemul_subr`, `wsemulconf`, `ascii`, `wscons_features`), which `bsd`'s wsdisplay still
//!   uses until it moves (N7.9b3) and the image flips to these (N7.9b5); nothing calls this
//!   module yet but its tests.
//! - The C's tables of function pointers over `void *` cookies are traits (U72; LZ kept them
//!   as `unsafe fn` tables with a raw cookie, `BoundEmulops`): `struct wsdisplay_emulops` and
//!   its `emulcookie` are a `&dyn` [`WsEmulOps`]; `struct wsemul_ops` is split by its
//!   cookie into the class, [`WsEmulator`] (`name`, `cnattach`, `attach`, implemented by a
//!   unit type per emulation), and the instance, [`WsEmulState`] (`output`, `translate`,
//!   `detach`, `reset`, implemented by each emulation's state); `cbcookie` with
//!   `wsdisplay_emulbell`/`wsdisplay_emulinput` is a `&dyn` [`WsEmulHost`]. The emulops and
//!   the host are passed to each call instead of being kept in the state: the screen that
//!   owns them makes the call, and nothing in the state outlives them. N7.9ac2: `Any` is a
//!   supertrait of [`WsEmulOps`], so a driver takes its screen back from the `&dyn` the
//!   display's calls pass (the C casts the cookie back to its struct; a downcast is checked).
//! - The state the console path barges into is relaxed atomics (U67): the C writes an
//!   emulation's state from the tty's output and from kernel output (`cnputc`) with no lock
//!   between them, so the abort state ([`WsemulAbortstate`]) and the input state
//!   ([`WsemulInputstate`]) are [`AtomicCell`]s, and every member of the emulations' states
//!   too. Values may race exactly as the C's; memory cannot (every index is checked).
//! - What `attach` returns is a [`WsEmulCookie`]: the console's static state, or a state
//!   allocated with `malloc(9)` (`MBox`, `M_DEVBUF`) and freed when the cookie is dropped
//!   (the C's `free` in `detach`).
//! - The C's `WSEMULOP(rc, edp, was, rutin, args)` macro is [`wsemulop`], which takes the
//!   operation as a closure; the `static inline` abort helpers keep their names.
//! - The display's types the emulations read (`struct wsscreen_descr` without `textops`,
//!   the `WSCOL_*`, `WSATTR_*` and `WSSCREEN_*` values) are here until wsdisplay moves
//!   (N7.9b3), which may take them to its own module.
//! - Cost against the C: an emulop is one `dyn` call where the C makes one indirect call; a
//!   member read or write is a relaxed atomic access, a plain load or store on arm64.

use core::any::Any;
use core::ops::Deref;

use hal::mem::malloc::MBox;
use sysdefs::base::errno::Errno;
use sysdefs::dev::wscons::io::{WSEMUL_NAME_SIZE, WSSCREEN_NAME_SIZE};
#[allow(
    clippy::wildcard_imports,
    reason = "wsksymdef.h's keysyms, named as the C names them"
)]
use sysdefs::dev::wscons::ksym::*;

use crate::dev::wscons::wsemul_dumb::WsemulDumbEmuldata;
use crate::dev::wscons::wsemul_vt100::WsemulVt100Emuldata;
use crate::net::if_var::AtomicCell;

/// `HAVE_WSMOUSED_SUPPORT`: support for `wsmoused(8)`.
pub const HAVE_WSMOUSED_SUPPORT: bool = true;
/// `HAVE_BURNER_SUPPORT`: screen blanking, controlled by `wsconsctl(8)`.
pub const HAVE_BURNER_SUPPORT: bool = true;
/// `HAVE_SCROLLBACK_SUPPORT`: xterm-like shift-PgUp scrollback if the underlying wsdisplay
/// supports it.
pub const HAVE_SCROLLBACK_SUPPORT: bool = true;
/// `HAVE_JUMP_SCROLL`: jump scroll in the textmode emulation code.
pub const HAVE_JUMP_SCROLL: bool = true;
/// `HAVE_UTF8_SUPPORT`: UTF-8 mode and escape sequences in the textmode emulation code.
pub const HAVE_UTF8_SUPPORT: bool = true;
/// `HAVE_RESTARTABLE_EMULOPS`: `WSEMULOP` keeps the counts that let an output resume after
/// a failed emulop.
pub const HAVE_RESTARTABLE_EMULOPS: bool = true;
/// `HAVE_DOUBLE_WIDTH_HEIGHT`: the escape sequences for double width and height characters.
pub const HAVE_DOUBLE_WIDTH_HEIGHT: bool = true;

/// `ASCII_NUL`: nul.
pub const ASCII_NUL: u32 = 0x00;
/// `ASCII_BEL`: bell.
pub const ASCII_BEL: u32 = 0x07;
/// `ASCII_BS`: backspace.
pub const ASCII_BS: u32 = 0x08;
/// `ASCII_HT`: horizontal tab.
pub const ASCII_HT: u32 = 0x09;
/// `ASCII_LF`: line feed.
pub const ASCII_LF: u32 = 0x0a;
/// `ASCII_VT`: vertical tab.
pub const ASCII_VT: u32 = 0x0b;
/// `ASCII_FF`: form feed.
pub const ASCII_FF: u32 = 0x0c;
/// `ASCII_CR`: carriage return.
pub const ASCII_CR: u32 = 0x0d;
/// `ASCII_SO`: shift out.
pub const ASCII_SO: u32 = 0x0e;
/// `ASCII_SI`: shift in.
pub const ASCII_SI: u32 = 0x0f;
/// `ASCII_CAN`: cancel.
pub const ASCII_CAN: u32 = 0x18;
/// `ASCII_SUB`: substitute.
pub const ASCII_SUB: u32 = 0x1a;
/// `ASCII_ESC`: escape.
pub const ASCII_ESC: u32 = 0x1b;

/// `WSCOL_BLACK`: fg / bg values, identical to ANSI terminal color codes.
pub const WSCOL_BLACK: i32 = 0;
/// `WSCOL_RED`.
pub const WSCOL_RED: i32 = 1;
/// `WSCOL_GREEN`.
pub const WSCOL_GREEN: i32 = 2;
/// `WSCOL_BROWN`.
pub const WSCOL_BROWN: i32 = 3;
/// `WSCOL_BLUE`.
pub const WSCOL_BLUE: i32 = 4;
/// `WSCOL_MAGENTA`.
pub const WSCOL_MAGENTA: i32 = 5;
/// `WSCOL_CYAN`.
pub const WSCOL_CYAN: i32 = 6;
/// `WSCOL_WHITE`.
pub const WSCOL_WHITE: i32 = 7;

/// `WSATTR_REVERSE`: flag values of an attribute.
pub const WSATTR_REVERSE: i32 = 1;
/// `WSATTR_HILIT`.
pub const WSATTR_HILIT: i32 = 2;
/// `WSATTR_BLINK`.
pub const WSATTR_BLINK: i32 = 4;
/// `WSATTR_UNDERLINE`.
pub const WSATTR_UNDERLINE: i32 = 8;
/// `WSATTR_WSCOLORS`.
pub const WSATTR_WSCOLORS: i32 = 16;

/// `WSSCREEN_WSCOLORS`: minimal color capability.
pub const WSSCREEN_WSCOLORS: i32 = 1;
/// `WSSCREEN_REVERSE`: can display reversed.
pub const WSSCREEN_REVERSE: i32 = 2;
/// `WSSCREEN_HILIT`: can highlight (however).
pub const WSSCREEN_HILIT: i32 = 4;
/// `WSSCREEN_BLINK`: can blink.
pub const WSSCREEN_BLINK: i32 = 8;
/// `WSSCREEN_UNDERLINE`: can underline.
pub const WSSCREEN_UNDERLINE: i32 = 16;

/// The size of the buffer `translate` may fill: the vt100 emulation's `translatebuf`, four
/// bytes with `HAVE_UTF8_SUPPORT` (a UTF-8 sequence), one without.
pub const WSEMUL_TRANSLATE_SIZE: usize = 4;

/// `WSEMUL_DEFAULT`: the emulation `wsemul_pick` chooses for an empty name, when the kernel
/// configuration names one; otherwise the first of the list.
pub const WSEMUL_DEFAULT: Option<&[u8]> = None;

/// `struct wsscreen_descr` as the emulations read it: a screen type a display offers (its
/// `textops` is the [`WsEmulOps`] the screen passes to each call).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WsscreenDescr {
    /// `name`.
    pub name: [u8; WSSCREEN_NAME_SIZE],
    /// `ncols`.
    pub ncols: i32,
    /// `nrows`.
    pub nrows: i32,
    /// `fontwidth`.
    pub fontwidth: i32,
    /// `fontheight`.
    pub fontheight: i32,
    /// `capabilities`: `WSSCREEN_*`.
    pub capabilities: i32,
}

/// `enum wsemul_resetops`: what `reset` does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(non_camel_case_types)] // OpenBSD names, verbatim, for grep-ability
pub enum WsemulResetops {
    /// `WSEMUL_RESET`: reset the terminal state.
    WSEMUL_RESET,
    /// `WSEMUL_SYNCFONT`: the font changed; recompute the character tables.
    WSEMUL_SYNCFONT,
    /// `WSEMUL_CLEARSCREEN`: clear the screen and home the cursor.
    WSEMUL_CLEARSCREEN,
    /// `WSEMUL_CLEARCURSOR`: remove the cursor image.
    WSEMUL_CLEARCURSOR,
}

pub use WsemulResetops::*;

/// `struct wsemul_inputstate`: the decoder's state between two pieces of output: the
/// character being decoded (`inchar`), the lowest code point its length allows (`lbound`),
/// the bytes it still needs (`mbleft`) and the last character drawn (`last_output`, for
/// `REP`). Relaxed atomics, valid all zero.
#[derive(Debug, Default)]
pub struct WsemulInputstate {
    /// `inchar`.
    pub inchar: AtomicCell<u32>,
    /// `lbound`.
    pub lbound: AtomicCell<u32>,
    /// `mbleft`.
    pub mbleft: AtomicCell<u32>,
    /// `last_output`.
    pub last_output: AtomicCell<u32>,
}

impl WsemulInputstate {
    /// All zero.
    pub const fn new() -> Self {
        Self {
            inchar: AtomicCell::new(),
            lbound: AtomicCell::new(),
            mbleft: AtomicCell::new(),
            last_output: AtomicCell::new(),
        }
    }

    /// Every member set to 0, as a reset does.
    pub fn clear(&self) {
        self.inchar.set(0);
        self.lbound.set(0);
        self.mbleft.set(0);
        self.last_output.set(0);
    }
}

impl Clone for WsemulInputstate {
    /// The C's structure copy.
    fn clone(&self) -> Self {
        let s = Self::new();
        s.inchar.set(self.inchar.get());
        s.lbound.set(self.lbound.get());
        s.mbleft.set(self.mbleft.get());
        s.last_output.set(self.last_output.get());
        s
    }
}

/// `struct wsemul_abortstate`'s `state`: why the last output stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(non_camel_case_types)] // OpenBSD names, verbatim, for grep-ability
pub enum WsemulAbort {
    /// `ABORT_OK`.
    ABORT_OK,
    /// `ABORT_FAILED_CURSOR`: only the cursor image could not be put back.
    ABORT_FAILED_CURSOR,
    /// `ABORT_FAILED_JUMP_SCROLL`: a jump scroll failed.
    ABORT_FAILED_JUMP_SCROLL,
    /// `ABORT_FAILED_OTHER`: another emulop failed.
    ABORT_FAILED_OTHER,
}

pub use WsemulAbort::*;

impl WsemulAbort {
    /// The state a stored byte names (`ABORT_OK` for a value nothing stores).
    fn from_u8(v: u8) -> Self {
        match v {
            1 => ABORT_FAILED_CURSOR,
            2 => ABORT_FAILED_JUMP_SCROLL,
            3 => ABORT_FAILED_OTHER,
            _ => ABORT_OK,
        }
    }
}

/// `struct wsemul_abortstate`: what the last output did before an emulop failed: `skip`, the
/// emulops of the retried character already done; `done`, those done so far; `lines`, the
/// distance of a failed jump scroll. Relaxed atomics, valid all zero (`ABORT_OK`).
#[derive(Debug, Default)]
pub struct WsemulAbortstate {
    /// `state`, a [`WsemulAbort`] as a byte.
    state: AtomicCell<u8>,
    /// `skip`.
    pub skip: AtomicCell<i32>,
    /// `done`.
    pub done: AtomicCell<i32>,
    /// `lines`.
    pub lines: AtomicCell<i32>,
}

impl WsemulAbortstate {
    /// All zero, `ABORT_OK`.
    pub const fn new() -> Self {
        Self {
            state: AtomicCell::new(),
            skip: AtomicCell::new(),
            done: AtomicCell::new(),
            lines: AtomicCell::new(),
        }
    }

    /// `state`.
    pub fn state(&self) -> WsemulAbort {
        WsemulAbort::from_u8(self.state.get())
    }

    /// Sets `state`.
    fn set_state(&self, s: WsemulAbort) {
        self.state.set(s as u8);
    }
}

/// What `attach` and `cnattach` give: the emulation's state for one screen, which the
/// screen keeps (the C's `void *` cookie). The console's is a static; another screen's was
/// allocated by `attach` and is freed when the cookie drops (the C's `free` in `detach`).
pub enum WsEmulCookie {
    /// The console's static state (`wsemul_*_console_emuldata`).
    Console(&'static dyn WsEmulState),
    /// A vt100 screen's state.
    Vt100(MBox<WsemulVt100Emuldata>),
    /// A dumb screen's state.
    Dumb(MBox<WsemulDumbEmuldata>),
}

impl WsEmulCookie {
    /// `detach`: the cursor's `(crow, ccol)`; the state's tables are released and the
    /// state itself freed unless it is the console's.
    pub fn detach(self) -> (u32, u32) {
        WsEmulState::detach(&*self)
    }
}

impl Deref for WsEmulCookie {
    type Target = dyn WsEmulState;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Console(s) => *s,
            Self::Vt100(b) => &**b,
            Self::Dumb(b) => &**b,
        }
    }
}

/// What one byte did to the character being decoded.
enum Step {
    /// More bytes are needed.
    Next,
    /// A character is complete.
    Done,
    /// The sequence is ill-formed.
    Invalid,
}

/// `cyrillic_to_koi8`: Unicode Cyrillic to KOI8 translation table (starts at U+0400), from
/// RFC 2319.
#[rustfmt::skip]
pub static CYRILLIC_TO_KOI8: [u8; 96] = [
    // U+0400
    0x00, 0xb3, 0x00, 0x00, 0xb4, 0x00, 0xb6, 0xb7,
    // U+0408
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    // U+0410
    0xe1, 0xe2, 0xf7, 0xe7, 0xe4, 0xe5, 0xf6, 0xfa,
    // U+0418
    0xe9, 0xea, 0xeb, 0xec, 0xed, 0xee, 0xef, 0xf0,
    // U+0420
    0xf2, 0xf3, 0xf4, 0xf5, 0xe6, 0xe8, 0xe3, 0xfe,
    // U+0428
    0xfb, 0xfd, 0xff, 0xf9, 0xf8, 0xfc, 0xe0, 0xf1,
    // U+0430
    0xc1, 0xc2, 0xd7, 0xc7, 0xc4, 0xc5, 0xd6, 0xda,
    // U+0438
    0xc9, 0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf, 0xd0,
    // U+0440
    0xd2, 0xd3, 0xd4, 0xd5, 0xc6, 0xc8, 0xc3, 0xde,
    // U+0448
    0xdb, 0xdd, 0xdf, 0xd9, 0xd8, 0xdc, 0xc0, 0xd1,
    // U+0450
    0x00, 0xa3, 0x00, 0x00, 0xa4, 0x00, 0xa6, 0xa7,
    // U+0458
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// `unicode_to_latin2`: Europe to Latin-2 translation table (starts at U+0100).
#[rustfmt::skip]
pub static UNICODE_TO_LATIN2: [u8; 128] = [
    // U+0100
    0x00, 0x00, 0xc3, 0xe3, 0xa1, 0xb1, 0xc6, 0xe6,
    // U+0108
    0x00, 0x00, 0x00, 0x00, 0xc8, 0xe8, 0xcf, 0xef,
    // U+0110
    0xd0, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    // U+0118
    0xca, 0xea, 0xcc, 0xec, 0x00, 0x00, 0x00, 0x00,
    // U+0120
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    // U+0128
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    // U+0130
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    // U+0138
    0x00, 0xc5, 0xe5, 0x00, 0x00, 0xa5, 0xb5, 0x00,
    // U+0140
    0x00, 0xa3, 0xb3, 0xd1, 0xf1, 0x00, 0x00, 0xd2,
    // U+0148
    0xf2, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    // U+0150
    0xd5, 0xf5, 0x00, 0x00, 0xc0, 0xe0, 0x00, 0x00,
    // U+0158
    0xd8, 0xf8, 0xa6, 0xb6, 0x00, 0x00, 0xaa, 0xba,
    // U+0160
    0xa9, 0xb9, 0xde, 0xfe, 0xab, 0xbb, 0x00, 0x00,
    // U+0168
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xd9, 0xf9,
    // U+0170
    0xdb, 0xfb, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    // U+0178
    0x00, 0xac, 0xbc, 0xaf, 0xbf, 0xae, 0xbe, 0x00,
];

/// `unicode_to_latin7`: Baltic to Latin-7 translation table (starts at U+0100).
#[rustfmt::skip]
pub static UNICODE_TO_LATIN7: [u8; 128] = [
    // U+0100
    0xc2, 0xe2, 0x00, 0x00, 0xc0, 0xe0, 0xc3, 0xe3,
    // U+0108
    0x00, 0x00, 0x00, 0x00, 0xc8, 0xe8, 0x00, 0x00,
    // U+0110
    0x00, 0x00, 0xc7, 0xe7, 0x00, 0x00, 0xcb, 0xeb,
    // U+0118
    0xc6, 0xe6, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    // U+0120
    0x00, 0x00, 0xcc, 0xec, 0x00, 0x00, 0x00, 0x00,
    // U+0128
    0x00, 0x00, 0xce, 0xee, 0x00, 0x00, 0xc1, 0xe1,
    // U+0130
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xcd, 0xed,
    // U+0138
    0x00, 0x00, 0x00, 0xcf, 0xef, 0x00, 0x00, 0x00,
    // U+0140
    0x00, 0xd9, 0xf9, 0xd1, 0xf1, 0xd2, 0xf2, 0x00,
    // U+0148
    0x00, 0x00, 0x00, 0x00, 0xd4, 0xf4, 0x00, 0x00,
    // U+0150
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xaa, 0xba,
    // U+0158
    0x00, 0x00, 0xda, 0xfa, 0x00, 0x00, 0x00, 0x00,
    // U+0160
    0xd0, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    // U+0168
    0x00, 0x00, 0xdb, 0xfb, 0x00, 0x00, 0x00, 0x00,
    // U+0170
    0x00, 0x00, 0xd8, 0xf8, 0x00, 0x00, 0x00, 0x00,
    // U+0178
    0x00, 0xca, 0xea, 0xdd, 0xfd, 0xde, 0xfe, 0x00,
];

/// `wsemul_conf`: the emulations compiled in, the default first.
static WSEMUL_CONF: &[&dyn WsEmulator] = &[
    #[cfg(not(feature = "wsemul_no_vt100"))]
    &crate::dev::wscons::wsemul_vt100::WSEMUL_VT100_OPS,
    #[cfg(feature = "wsemul_dumb")]
    &crate::dev::wscons::wsemul_dumb::WSEMUL_DUMB_OPS,
];

/// `struct wsdisplay_emulops`: the character operations of a display screen, for the
/// glass-tty terminal emulations, with rows and columns counted from zero at the upper left
/// corner. `self` is the screen (the C's `emulcookie`).
///
/// The contract of an implementer: a `row`, a column or a count may be out of the screen's
/// range when a console write (`cnputc`, from any context and with no lock) races a
/// userland write on the same emulator state, as the C allows (`COLS_LEFT` and `ROWS_BELOW`
/// of `wsemul_vt100var.h:134` and `:112` wrap when the cursor moved under them, and the
/// emulations pass what they compute). The implementer clips every argument to its screen
/// and never panics on one; a negative or too large value draws less or nothing.
///
/// `Any` lets a display driver take back its own screen type from the `&dyn WsEmulOps`
/// the kernel hands to its `free_screen`, `show_screen`, `load_font` and `scrollback`
/// (the C's `cookie` pointer cast back to the driver's struct): `let a: &dyn Any = ops;`
/// then `a.downcast_ref::<Screen>()`, `None` for another driver's screen.
pub trait WsEmulOps: Any + Sync {
    /// `cursor`: turn the cursor image off or on at (`row`, `col`).
    fn cursor(&self, on: bool, row: i32, col: i32) -> Result<(), Errno>;
    /// `mapchar`: the glyph for character `c` and the quality of the mapping (0 for a
    /// substitute).
    fn mapchar(&self, c: i32) -> (u32, i32);
    /// `putchar`: draw `uc` with attribute `attr` at (`row`, `col`).
    fn putchar(&self, row: i32, col: i32, uc: u32, attr: u32) -> Result<(), Errno>;
    /// `copycols`: copy `ncols` cells of `row` from `srccol` to `dstcol`.
    fn copycols(&self, row: i32, srccol: i32, dstcol: i32, ncols: i32) -> Result<(), Errno>;
    /// `erasecols`: erase `ncols` cells of `row` from `startcol` with attribute `attr`.
    fn erasecols(&self, row: i32, startcol: i32, ncols: i32, attr: u32) -> Result<(), Errno>;
    /// `copyrows`: copy `nrows` rows from `srcrow` to `dstrow`.
    fn copyrows(&self, srcrow: i32, dstrow: i32, nrows: i32) -> Result<(), Errno>;
    /// `eraserows`: erase `nrows` rows from `row` with attribute `attr`.
    fn eraserows(&self, row: i32, nrows: i32, attr: u32) -> Result<(), Errno>;
    /// `pack_attr`: the attribute for colors `fg`/`bg` and `WSATTR_*` `flags`.
    fn pack_attr(&self, fg: i32, bg: i32, flags: i32) -> Result<u32, Errno>;
    /// `unpack_attr`: `(fg, bg, underline)` of an attribute.
    fn unpack_attr(&self, attr: u32) -> (i32, i32, i32);
    /// Whether the display lacks `cursor`, `copycols`, `erasecols`, `copyrows` or
    /// `eraserows` (the C's NULL entries; their methods then do nothing): the dumb
    /// emulation then draws every byte at the origin.
    fn crippled(&self) -> bool {
        false
    }
}

/// `cbcookie` with `wsdisplay_emulbell` and `wsdisplay_emulinput` (`wscons_callbacks.h`):
/// what an emulation calls back on the screen it draws.
pub trait WsEmulHost: Sync {
    /// `wsdisplay_emulbell`: ring the bell.
    fn bell(&self);
    /// `wsdisplay_emulinput`: send `data` to the screen's tty, as if typed (the answers to
    /// the host's queries).
    fn input(&self, data: &[u8]);
}

/// `struct wsemul_ops`'s class half: an emulation, by name, and how it attaches to a
/// screen.
pub trait WsEmulator: Sync {
    /// `name`.
    fn name(&self) -> &'static [u8];
    /// `cnattach`: set up the console's static state for a screen of type `type_` drawn
    /// through `ops`, the cursor at (`crow`, `ccol`), default attribute `defattr`. Allocates
    /// nothing (it runs before the allocator).
    fn cnattach(
        &self,
        type_: &WsscreenDescr,
        ops: &dyn WsEmulOps,
        ccol: i32,
        crow: i32,
        defattr: u32,
    ) -> WsEmulCookie;
    /// `attach`: the console's state (after `cnattach`), or a new screen's of type `type_`;
    /// `None` where the C returns NULL.
    fn attach(
        &self,
        console: bool,
        type_: Option<&WsscreenDescr>,
        ops: &dyn WsEmulOps,
        ccol: i32,
        crow: i32,
        defattr: u32,
    ) -> Option<WsEmulCookie>;
}

/// `struct wsemul_ops`'s instance half: one screen's emulation state.
pub trait WsEmulState: Sync {
    /// `output`: interpret `data` (kernel output with `kernel`), drawing through `ops` and
    /// calling back `host` (`None`: the C's NULL `cbcookie`, the console before its
    /// screen attaches); the number of bytes processed.
    fn output(
        &self,
        ops: &dyn WsEmulOps,
        host: Option<&dyn WsEmulHost>,
        data: &[u8],
        kernel: bool,
    ) -> u32;
    /// `translate`: the bytes keysym `in_` sends on keyboard layout `layout`, written into
    /// `buf` or a static string.
    fn translate<'a>(
        &self,
        layout: KbdT,
        in_: KeysymT,
        buf: &'a mut [u8; WSEMUL_TRANSLATE_SIZE],
    ) -> &'a [u8];
    /// `detach`'s work on the state: the cursor's `(crow, ccol)`, and the tables released
    /// (the state itself is freed by its [`WsEmulCookie`]).
    fn detach(&self) -> (u32, u32);
    /// `reset`.
    fn reset(&self, ops: &dyn WsEmulOps, op: WsemulResetops);
}

/// `wsemul_resume_abort`: the output resumes after an abort.
pub fn wsemul_resume_abort(was: &WsemulAbortstate) {
    was.set_state(ABORT_OK);
    was.done.set(0);
}

/// `wsemul_abort_cursor`: only the cursor image could not be put back.
pub fn wsemul_abort_cursor(was: &WsemulAbortstate) {
    was.set_state(ABORT_FAILED_CURSOR);
}

/// `wsemul_abort_jump_scroll`: a jump scroll of `lines` failed.
pub fn wsemul_abort_jump_scroll(was: &WsemulAbortstate, lines: i32) {
    was.set_state(ABORT_FAILED_JUMP_SCROLL);
    was.skip.set(was.done.get());
    was.lines.set(lines);
}

/// `wsemul_abort_other`: an emulop failed; the retry skips those done.
pub fn wsemul_abort_other(was: &WsemulAbortstate) {
    was.set_state(ABORT_FAILED_OTHER);
    was.skip.set(was.done.get());
}

/// `wsemul_reset_abortstate`: the output completed; `done` is left alone, as in the C.
pub fn wsemul_reset_abortstate(was: &WsemulAbortstate) {
    was.set_state(ABORT_OK);
    was.skip.set(0);
}

/// `WSEMULOP(rc, edp, was, rutin, args)`: run emulop `op` unless it is one the retried
/// character already did, and count it when it succeeds. Without
/// `HAVE_RESTARTABLE_EMULOPS`, run it and ignore its failure.
pub fn wsemulop(
    was: &WsemulAbortstate,
    op: impl FnOnce() -> Result<(), Errno>,
) -> Result<(), Errno> {
    if HAVE_RESTARTABLE_EMULOPS {
        let skip = was.skip.get();
        let rc = if skip != 0 {
            was.skip.set(skip.wrapping_sub(1));
            Ok(())
        } else {
            op()
        };
        if rc.is_ok() {
            was.done.set(was.done.get().wrapping_add(1));
        }
        rc
    } else {
        let _ = op();
        Ok(())
    }
}

/// `wsemul_getchar`: get characters from an input stream and update the input state.
/// Processing stops when the stream is empty (`Err(EAGAIN)`, or `Err(EILSEQ)` when an
/// ill-formed sequence was the last thing seen), or a complete character sequence has been
/// recognized, in which case it returns `Ok` with the character in `state.inchar`.
pub fn wsemul_getchar(
    inbuf: &mut &[u8],
    state: &WsemulInputstate,
    allow_utf8: bool,
) -> Result<(), Errno> {
    let Some((&first, rest)) = inbuf.split_first() else {
        return Err(Errno::EAGAIN);
    };

    // If we do not allow multibyte sequences, process as quickly as possible.
    if !HAVE_UTF8_SUPPORT || !allow_utf8 {
        state.inchar.set(u32::from(first));
        state.mbleft.set(0);
        *inbuf = rest;
        return Ok(());
    }

    let mut rc = Err(Errno::EAGAIN);
    let mut tmpchar = state.inchar.get();
    let mut lbound = state.lbound.get();
    let mut mbleft = state.mbleft.get();
    let mut buf = *inbuf;

    while let Some((&b, rest)) = buf.split_first() {
        buf = rest;
        let frag = u32::from(b);

        let step = if mbleft != 0 {
            // We are in the middle of a multibyte sequence: try to complete it.
            if frag & 0xc0 == 0x80 {
                tmpchar = (tmpchar << 6) | (frag & 0x3f);
                mbleft -= 1;
                if mbleft != 0 {
                    Step::Next
                } else if tmpchar < lbound
                    || (0xd800..0xe000).contains(&tmpchar)
                    || tmpchar >= 0x110000
                {
                    Step::Invalid
                } else {
                    Step::Done
                }
            } else {
                Step::Invalid
            }
        } else if frag & 0x80 == 0 {
            // A 7-bit character.
            tmpchar = frag;
            Step::Done
        } else {
            // The start of a new multibyte sequence, if well-formed.
            let start = if frag & 0xe0 == 0xc0 {
                Some((frag & 0x1f, 1, 0x80))
            } else if frag & 0xf0 == 0xe0 {
                Some((frag & 0x0f, 2, 0x800))
            } else if frag & 0xf8 == 0xf0 {
                Some((frag & 0x07, 3, 0x10000))
            } else {
                None
            };
            match start {
                Some((bits, left, bound)) => {
                    tmpchar = bits;
                    mbleft = left;
                    lbound = bound;
                    Step::Next
                }
                None => Step::Invalid,
            }
        };

        match step {
            Step::Next => {}
            Step::Done => {
                rc = Ok(());
                break;
            }
            Step::Invalid => {
                // Abort the ill-formed sequence and continue.
                mbleft = 0;
                tmpchar = 0;
                rc = Err(Errno::EILSEQ);
            }
        }
    }

    state.inchar.set(tmpchar);
    state.lbound.set(lbound);
    state.mbleft.set(mbleft);
    *inbuf = buf;
    rc
}

/// `wsemul_local_translate`: keysym to local 8-bit charset sequence translation function.
/// The keyboard layout is used as a hint to decide which latin charset to assume. Always
/// one byte.
#[allow(non_upper_case_globals)] // the keysym names (`KS_L7_AE`), verbatim, as patterns
pub fn wsemul_local_translate(
    unisym: u32,
    layout: KbdT,
    out: &mut [u8; WSEMUL_TRANSLATE_SIZE],
) -> usize {
    // Each table holds 128 entries and the arms below select 128 code points, so every
    // index is in bounds; `get` says so without a panic path.
    fn table(t: &[u8; 128], unisym: u32, base: u32) -> u8 {
        t.get(unisym.wrapping_sub(base) as usize)
            .copied()
            .unwrap_or(0)
    }
    let mut unisym = unisym;
    let enc = kb_encoding(layout);
    // Each arm below covers 128 code points under 0x10000, so `unisym as u16` is exact
    // where it is compared with the keysyms.
    match unisym >> 7 {
        0x01 => {
            // U+0080
            if matches!(enc, KB_LT | KB_LV) {
                match unisym as u16 {
                    KS_L7_AE => unisym = 0xaf,
                    KS_L7_Ostroke => unisym = 0xa8,
                    KS_L7_ae => unisym = 0xbf,
                    KS_L7_ostroke => unisym = 0xb8,
                    _ => {}
                }
            }
        }
        0x02 => match enc {
            // U+0100
            KB_LT | KB_LV => {
                let t = table(&UNICODE_TO_LATIN7, unisym, 0x100);
                if t != 0 {
                    unisym = u32::from(t);
                }
            }
            KB_TR => match unisym as u16 {
                KS_L5_Gbreve => unisym = 0xd0,
                KS_L5_gbreve => unisym = 0xf0,
                KS_L5_Idotabove => unisym = 0xdd,
                KS_L5_idotless => unisym = 0xfd,
                KS_L5_Scedilla => unisym = 0xde,
                KS_L5_scedilla => unisym = 0xfe,
                _ => {}
            },
            KB_PL | KB_SI => {
                let t = table(&UNICODE_TO_LATIN2, unisym, 0x100);
                if t != 0 {
                    unisym = u32::from(t);
                }
            }
            _ => {}
        },
        0x05 => {
            // U+0280
            if matches!(enc, KB_PL | KB_SI) {
                match unisym as u16 {
                    KS_L2_caron => unisym = 0xb7,
                    KS_L2_breve => unisym = 0xa2,
                    KS_L2_dotabove => unisym = 0xff,
                    KS_L2_ogonek => unisym = 0xb2,
                    KS_L2_dblacute => unisym = 0xbd,
                    _ => {}
                }
            }
        }
        0x08 => {
            // U+0400
            if let Some(&t) = CYRILLIC_TO_KOI8.get(unisym.wrapping_sub(0x400) as usize)
                && t != 0
            {
                unisym = u32::from(t);
            }
        }
        0x09 => {
            // U+0480
            if unisym == u32::from(KS_Cyrillic_GHEUKR) {
                unisym = 0xbd; // ukrainian GHE
            } else if unisym == u32::from(KS_Cyrillic_gheukr) {
                unisym = 0xad; // ukrainian ghe
            }
        }
        0x40 => {
            // U+2000
            if matches!(enc, KB_LT | KB_LV) {
                match unisym as u16 {
                    KS_L7_rightsnglquot => unisym = 0xff,
                    KS_L7_leftdblquot => unisym = 0xb4,
                    KS_L7_rightdblquot => unisym = 0xa1,
                    KS_L7_dbllow9quot => unisym = 0xa5,
                    _ => {}
                }
            }
        }
        _ => {}
    }

    out[0] = (unisym & 0xff) as u8;
    1
}

/// `wsemul_utf8_translate`: keysym to UTF-8 sequence translation function; the length
/// written to `out`, 0 for a surrogate or a code point past U+10FFFF. Without
/// `allow_utf8`, [`wsemul_local_translate`].
pub fn wsemul_utf8_translate(
    unisym: u32,
    layout: KbdT,
    out: &mut [u8; WSEMUL_TRANSLATE_SIZE],
    allow_utf8: bool,
) -> usize {
    if !HAVE_UTF8_SUPPORT || !allow_utf8 {
        return wsemul_local_translate(unisym, layout, out);
    }

    if unisym < 0x80 {
        // Fast path for plain ASCII characters.
        out[0] = unisym as u8;
        return 1;
    }

    let (headpat, length) = if unisym < 0x800 {
        (0xc0, 2)
    } else if unisym < 0x10000 {
        if (0xd800..0xe000).contains(&unisym) {
            return 0;
        }
        (0xe0, 3)
    } else {
        if unisym >= 0x110000 {
            return 0;
        }
        (0xf0, 4)
    };

    let mut unisym = unisym;
    for pos in (1..length).rev() {
        out[pos] = 0x80 | (unisym & 0x3f) as u8;
        unisym >>= 6;
    }
    out[0] = headpat | unisym as u8;

    length
}

/// The bytes of a C string up to its NUL (all of them when there is none).
fn cstr(s: &[u8]) -> &[u8] {
    &s[..s.iter().position(|&c| c == 0).unwrap_or(s.len())]
}

/// `wsemul_pick`: the emulation called `name`, compared over at most `WSEMUL_NAME_SIZE`
/// bytes; the default one for `None` or an empty name. `None` when there is no such
/// emulation.
pub fn wsemul_pick(name: Option<&[u8]>) -> Option<&'static dyn WsEmulator> {
    let mut name = name.map_or(&[][..], cstr);
    if name.is_empty() {
        // default
        match WSEMUL_DEFAULT {
            Some(d) => name = d,
            None => return WSEMUL_CONF.first().copied(),
        }
    }
    let name = &name[..name.len().min(WSEMUL_NAME_SIZE)];
    WSEMUL_CONF.iter().copied().find(|ops| {
        let ours = ops.name();
        &ours[..ours.len().min(WSEMUL_NAME_SIZE)] == name
    })
}

/// `wsemul_getname`: the name of the `idx`th emulation, `None` past the end.
pub fn wsemul_getname(idx: i32) -> Option<&'static [u8]> {
    let idx = usize::try_from(idx).ok()?;
    WSEMUL_CONF.get(idx).map(|ops| ops.name())
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    #[test]
    fn wsemulop_skips_what_was_done_and_counts_successes() {
        let was = WsemulAbortstate::new();
        wsemul_reset_abortstate(&was);
        wsemul_resume_abort(&was);
        assert_eq!(wsemulop(&was, || Ok(())), Ok(()));
        assert_eq!(wsemulop(&was, || Err(Errno::EAGAIN)), Err(Errno::EAGAIN));
        wsemul_abort_other(&was);
        assert_eq!((was.state(), was.skip.get()), (ABORT_FAILED_OTHER, 1));
        // The retry skips the first emulop without calling it, then calls the second.
        wsemul_resume_abort(&was);
        let mut called = 0;
        assert_eq!(
            wsemulop(&was, || {
                called += 1;
                Ok(())
            }),
            Ok(())
        );
        assert_eq!(
            wsemulop(&was, || {
                called += 10;
                Ok(())
            }),
            Ok(())
        );
        assert_eq!((called, was.skip.get(), was.done.get()), (10, 0, 2));
        wsemul_abort_jump_scroll(&was, 3);
        assert_eq!(
            (was.state(), was.skip.get(), was.lines.get()),
            (ABORT_FAILED_JUMP_SCROLL, 2, 3)
        );
        wsemul_abort_cursor(&was);
        assert_eq!(was.state(), ABORT_FAILED_CURSOR);
        // `done` survives a reset, as in the C.
        wsemul_reset_abortstate(&was);
        assert_eq!(
            (was.state(), was.skip.get(), was.done.get()),
            (ABORT_OK, 0, 2)
        );
    }

    /// Decodes all of `bytes` in UTF-8 mode, one `wsemul_getchar` call per character, and
    /// returns the characters and the errors that ended calls.
    fn decode(bytes: &[u8], state: &WsemulInputstate) -> (Vec<u32>, Vec<Errno>) {
        let mut chars = Vec::new();
        let mut errs = Vec::new();
        let mut buf = bytes;
        while !buf.is_empty() {
            match wsemul_getchar(&mut buf, state, true) {
                Ok(()) => chars.push(state.inchar.get()),
                Err(e) => errs.push(e),
            }
        }
        (chars, errs)
    }

    #[test]
    fn getchar_decodes_utf8() {
        let st = WsemulInputstate::new();
        let (chars, errs) = decode("aé€😀".as_bytes(), &st);
        assert_eq!(chars, [0x61, 0xe9, 0x20ac, 0x1f600]);
        assert!(errs.is_empty());
        assert_eq!(st.mbleft.get(), 0);
    }

    #[test]
    fn getchar_resumes_a_sequence_split_between_calls() {
        let st = WsemulInputstate::new();
        let euro = "€".as_bytes();
        let mut buf = &euro[..2];
        assert_eq!(wsemul_getchar(&mut buf, &st, true), Err(Errno::EAGAIN));
        assert!(buf.is_empty());
        assert_eq!(st.mbleft.get(), 1);
        let mut buf = &euro[2..];
        assert_eq!(wsemul_getchar(&mut buf, &st, true), Ok(()));
        assert_eq!(st.inchar.get(), 0x20ac);
    }

    #[test]
    fn getchar_rejects_ill_formed_sequences() {
        // A bad continuation byte aborts the sequence; a later character still decodes.
        let st = WsemulInputstate::new();
        let mut buf: &[u8] = &[0xc3, 0x41, 0x42];
        assert_eq!(wsemul_getchar(&mut buf, &st, true), Ok(()));
        assert_eq!(st.inchar.get(), 0x42);
        // Overlong, surrogate, past U+10FFFF, a stray continuation byte, 0xf8.
        for bad in [
            &[0xc0, 0x80][..],
            &[0xed, 0xa0, 0x80],
            &[0xf4, 0x90, 0x80, 0x80],
            &[0x80],
            &[0xf8],
        ] {
            let st = WsemulInputstate::new();
            let mut buf = bad;
            assert_eq!(
                wsemul_getchar(&mut buf, &st, true),
                Err(Errno::EILSEQ),
                "{bad:x?}"
            );
            assert_eq!((st.inchar.get(), st.mbleft.get()), (0, 0));
        }
        let mut buf: &[u8] = &[];
        assert_eq!(wsemul_getchar(&mut buf, &st, true), Err(Errno::EAGAIN));
    }

    #[test]
    fn getchar_without_utf8_takes_bytes() {
        let st = WsemulInputstate::new();
        let mut buf: &[u8] = &[0xc3, 0xa9];
        assert_eq!(wsemul_getchar(&mut buf, &st, false), Ok(()));
        assert_eq!((st.inchar.get(), buf.len()), (0xc3, 1));
    }

    #[test]
    fn utf8_translate_encodes() {
        let mut out = [0u8; WSEMUL_TRANSLATE_SIZE];
        for (c, s) in [('a', "a"), ('é', "é"), ('€', "€"), ('😀', "😀")] {
            let n = wsemul_utf8_translate(c as u32, KB_US, &mut out, true);
            assert_eq!(&out[..n], s.as_bytes());
        }
        assert_eq!(wsemul_utf8_translate(0xd800, KB_US, &mut out, true), 0);
        assert_eq!(wsemul_utf8_translate(0x110000, KB_US, &mut out, true), 0);
    }

    #[test]
    fn local_translate_follows_the_layout() {
        let mut out = [0u8; WSEMUL_TRANSLATE_SIZE];
        let mut tr = |u: u32, layout: KbdT| {
            assert_eq!(wsemul_utf8_translate(u, layout, &mut out, false), 1);
            out[0]
        };
        assert_eq!(tr(0x0410, KB_RU), 0xe1); // Cyrillic A to KOI8
        assert_eq!(tr(0x0451, KB_RU), 0xa3); // io
        assert_eq!(tr(0x0400, KB_RU), 0x00); // IE grave: no KOI8 code, low byte kept
        assert_eq!(tr(u32::from(KS_Cyrillic_GHEUKR), KB_UA), 0xbd);
        assert_eq!(tr(0x0105, KB_PL), 0xb1); // a ogonek to Latin-2
        assert_eq!(tr(0x0105, KB_LT), 0xe0); // a ogonek to Latin-7
        assert_eq!(tr(0x0105, KB_US), 0x05); // no hint: low byte
        assert_eq!(tr(u32::from(KS_L5_Gbreve), KB_TR), 0xd0);
        assert_eq!(tr(u32::from(KS_L2_caron), KB_SI), 0xb7);
        assert_eq!(tr(u32::from(KS_L7_AE), KB_LV), 0xaf);
        assert_eq!(tr(u32::from(KS_L7_dbllow9quot), KB_LT), 0xa5);
        assert_eq!(tr(0xe9, KB_FR), 0xe9);
    }

    /// The tables against `wsemul_subr.c`'s.
    #[test]
    #[ignore = "needs OPENBSD_SRC"]
    fn tables_match_the_c_file() {
        let path = crate::reftest::openbsd_src().join("sys/dev/wscons/wsemul_subr.c");
        let text = std::fs::read_to_string(path).unwrap();
        for (name, ours) in [
            ("cyrillic_to_koi8", &CYRILLIC_TO_KOI8[..]),
            ("unicode_to_latin2", &UNICODE_TO_LATIN2[..]),
            ("unicode_to_latin7", &UNICODE_TO_LATIN7[..]),
        ] {
            let start = text.find(&std::format!("{name}[] = {{")).unwrap();
            let body = &text[start..];
            let body = &body[body.find('{').unwrap() + 1..body.find("};").unwrap()];
            let values: Vec<u8> = body
                .lines()
                .map(|l| l.split("/*").next().unwrap())
                .flat_map(|l| l.split(','))
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .map(|t| u8::from_str_radix(t.trim_start_matches("0x"), 16).unwrap())
                .collect();
            assert_eq!(values, ours, "{name}");
        }
    }

    #[test]
    #[cfg(not(feature = "wsemul_no_vt100"))]
    fn the_default_list_is_vt100() {
        let vt100 = wsemul_pick(None).unwrap();
        assert_eq!(vt100.name(), b"vt100");
        assert!(core::ptr::addr_eq(wsemul_pick(Some(b"")).unwrap(), vt100));
        assert!(core::ptr::addr_eq(
            wsemul_pick(Some(b"vt100\0junk")).unwrap(),
            vt100
        ));
        assert!(wsemul_pick(Some(b"vt10")).is_none());
        assert!(wsemul_pick(Some(b"sun")).is_none());
        assert_eq!(
            wsemul_pick(Some(b"dumb")).is_some(),
            cfg!(feature = "wsemul_dumb")
        );
        assert_eq!(wsemul_getname(0), Some(&b"vt100"[..]));
        assert_eq!(wsemul_getname(-1), None);
        assert_eq!(wsemul_getname(WSEMUL_CONF.len() as i32), None);
    }

    /// `option WSEMUL_NO_VT100`: the table lacks vt100, and the default is the first left.
    #[test]
    #[cfg(feature = "wsemul_no_vt100")]
    fn without_vt100_the_list_lacks_it() {
        assert!(wsemul_pick(Some(b"vt100")).is_none());
        assert_eq!(
            wsemul_pick(None).map(|e| e.name()),
            cfg!(feature = "wsemul_dumb").then_some(&b"dumb"[..])
        );
    }

    /// The C defines every feature of `wscons_features.h` outside `SMALL_KERNEL`; a feature
    /// added upstream fails.
    #[test]
    #[ignore = "needs OPENBSD_SRC"]
    fn every_feature_of_the_c_header() {
        let path = crate::reftest::openbsd_src().join("sys/dev/wscons/wscons_features.h");
        let text = std::fs::read_to_string(path).unwrap();
        let ours = [
            ("HAVE_WSMOUSED_SUPPORT", HAVE_WSMOUSED_SUPPORT),
            ("HAVE_BURNER_SUPPORT", HAVE_BURNER_SUPPORT),
            ("HAVE_SCROLLBACK_SUPPORT", HAVE_SCROLLBACK_SUPPORT),
            ("HAVE_JUMP_SCROLL", HAVE_JUMP_SCROLL),
            ("HAVE_UTF8_SUPPORT", HAVE_UTF8_SUPPORT),
            ("HAVE_RESTARTABLE_EMULOPS", HAVE_RESTARTABLE_EMULOPS),
            ("HAVE_DOUBLE_WIDTH_HEIGHT", HAVE_DOUBLE_WIDTH_HEIGHT),
        ];
        let defined: std::vec::Vec<&str> = text
            .lines()
            .filter_map(|l| l.trim_start().strip_prefix("#define"))
            .map(str::trim)
            .collect();
        assert_eq!(defined.len(), ours.len());
        for (name, on) in ours {
            assert!(on && defined.contains(&name), "{name}");
        }
    }

    /// The constants against `<dev/wscons/ascii.h>` and `<dev/wscons/wsdisplayvar.h>`.
    #[test]
    #[ignore = "needs OPENBSD_SRC"]
    fn constants_match_the_c_headers() {
        let defs = crate::reftest::defines("sys/dev/wscons/ascii.h");
        crate::reftest::assert_defines!(defs;
            ASCII_NUL, ASCII_BEL, ASCII_BS, ASCII_HT, ASCII_LF, ASCII_VT, ASCII_FF, ASCII_CR,
            ASCII_SO, ASCII_SI, ASCII_CAN, ASCII_SUB, ASCII_ESC,
        );
        let defs = crate::reftest::defines("sys/dev/wscons/wsdisplayvar.h");
        crate::reftest::assert_defines!(defs;
            WSCOL_BLACK, WSCOL_RED, WSCOL_GREEN, WSCOL_BROWN, WSCOL_BLUE, WSCOL_MAGENTA,
            WSCOL_CYAN, WSCOL_WHITE, WSATTR_REVERSE, WSATTR_HILIT, WSATTR_BLINK,
            WSATTR_UNDERLINE, WSATTR_WSCOLORS, WSSCREEN_WSCOLORS, WSSCREEN_REVERSE,
            WSSCREEN_HILIT, WSSCREEN_BLINK, WSSCREEN_UNDERLINE,
        );
    }
}
/* </TESTS> */

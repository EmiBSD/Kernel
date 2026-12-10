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
//! The `vt100` terminal emulation (a VT220/VT320 subset with ANSI colours and UTF-8): its
//! state, the output state machine, attach and detach.
//!
//! Upstream: sys/dev/wscons/wsemul_vt100.c @ 3ce1f3f79392
//! Upstream: sys/dev/wscons/wsemul_vt100var.h @ 3ce1f3f79392
//! LZ: sys/dev/wscons/wsemul_vt100.rs@e8249449d905
//! LZ: sys/dev/wscons/wsemul_vt100var.rs@e8249449d905
//!
//! `output` decodes the bytes into characters (`wsemul_getchar`, UTF-8 in `ESC % G` mode)
//! and runs each through the state machine: C0/C1 controls first, then the printable
//! characters in the normal state, then one handler per escape state (`ESC`, `CSI`, the
//! `SCS` designations, `ESC #`, `ESC SP`, strings, `DCS`). Every handler is abortable: when
//! an emulop fails it returns the error without changing the state, so the tty layer's
//! retry of the same byte resumes it (`wsemul`'s abort state skips the emulops already
//! done). At the bottom of the scrolling region, a run of newlines is scrolled at once
//! (jump scroll).
//!
//! ## Deviations
//! - `WS_KERNEL_FG`/`BG`/`COLATTR`/`MONOATTR` (kernel options, unset in `GENERIC`) are their
//!   defaults: white on blue, no attribute.
//! - The `CSI` and `DCS` argument terminators read and write `args[nargs]` when ten
//!   arguments were already collected (`nargs == VT100_EMUL_NARGS`), one past the array
//!   (`wsemul_vt100.c:879`, `:886`, `:1087`, `:1105`); here that clamp is skipped, which is
//!   what the C's in-bounds case does for a non-negative argument (as LZ's).
//! - `output` skips the byte of an `ABORT_FAILED_CURSOR` retry only when there is one (the
//!   C would run its loop over a wrapped count for an empty write, `:1151`).
//! - A table index past its table (`tabs`, `dblwid`, a character table; only a racing
//!   writer of the console's state can make one, as the C's can) reads as 0 and writes
//!   nothing, where the C reads or writes past the allocation.
//! - `output` reads the processing state once per character, where the C reads it twice
//!   (`:1240`, `:1253`); a value nothing writes is the `DIAGNOSTIC` panic under feature
//!   `diagnostic`, and otherwise ends the sequence (the C indexes past `vt100_output`).
//! - A member tested and then changed is read once (BS's `ccol`, `:445-446`; RI's `crow`,
//!   `:597-598`; `nextline`'s `crow`; the insert mode's room; a single shift's
//!   `sschartab`): the C reads it twice, and a console write between the two reads (a `\r`
//!   from `printf`) makes BS's and RI's decrement wrap to `UINT_MAX`. `ESC`'s character is
//!   read once too.
//! - `console` exists in every kernel (the C has it only with `DIAGNOSTIC`); the `DIAGNOSTIC`
//!   checks are behind the `diagnostic` feature; `VT100_PRINTUNKNOWN` and
//!   `VT100_PRINTNOTIMPL` (debug options, off) print nothing.
//!
//! ## Redesign
//! - N7.9b2 (U59, U67, U72): written into the kernel beside `bsd`'s copy, uncalled until the
//!   image flips to it (N7.9b5). The emulation is [`WsemulVt100`], a [`WsEmulator`]; its
//!   state, [`WsemulVt100Emuldata`], a [`WsEmulState`]; `wsemul_vt100var.h` (the state and
//!   its macros) is merged here, its macros methods of the state.
//! - Every member of the state is a relaxed atomic (`AtomicCell`, U67): the console's
//!   output (`cnputc`, kernel output) barges into the state a tty's output is changing, with
//!   no lock, as in the C. Values may race as the C's; memory cannot: the `malloc`ed tables
//!   are `MArray`s of atomics, set once by `attach` (`OnceStatic`, so the console's static
//!   state needs no allocation at `cnattach`), every index is checked, and the arithmetic
//!   wraps as the C's `u_int`. `chartab_G[4]` and `savedchartab_G[4]` hold which table they
//!   point at (a [`Vt100Chartab`] as a byte), not a pointer.
//! - The console's tables are allocated by its first `attach` and kept: its `detach` (the
//!   C's `free` and NULL of each table) marks them absent (`tables`), so they read as the
//!   C's NULL until the next `attach`, which clears `dblwid` as the C's `M_ZERO` would and
//!   reinitialises the rest. The tables keep the first attach's size; no second attach of
//!   the console happens in the C (wsdisplay attaches one console display,
//!   `wsdisplay.c:705`, and refuses to delete the console's screen, `:486`), so that size is
//!   always the console screen's. Another screen's state is an `MBox` of `M_DEVBUF`
//!   (`M_NOWAIT`, as the C's), freed with its tables when its [`WsEmulCookie`] is dropped.
//! - The handlers take a [`Vt`]: the state, the screen's emulops, its host (the C's
//!   `cbcookie`) and the `kernel` flag; the input state they work on is `kstate` for kernel
//!   output and `instate` otherwise (the C passes a pointer to one of them beside `edp`).
//! - `vt100_output[]`, the table of the escape states' handlers, is a `match` on the state.
//! - Cost against the C, per character (the console's output path): the same steps; each
//!   member read or write is a relaxed atomic access (a plain `ldr`/`str` on arm64; an
//!   accessor call in a debug build), each emulop one `dyn` call where the C makes one
//!   indirect call, no lock and no spl. A `|=`/`&=` on `flags` is a load and a store, as the
//!   C's. A table read is an `OnceStatic::get` (an acquire load) and a bounds check beside the
//!   C's NULL test.

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};

use hal::mem::malloc::{M_NOWAIT, MArray, MBox};
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;
use sysdefs::dev::wscons::ksym::{KbdT, KeysymT};

use crate::assert::kassert;
use crate::dev::device::M_DEVBUF;
use crate::dev::wscons::wsemul::{
    ABORT_FAILED_CURSOR, ABORT_FAILED_JUMP_SCROLL, ABORT_OK, ASCII_BEL, ASCII_BS, ASCII_CAN,
    ASCII_CR, ASCII_ESC, ASCII_FF, ASCII_HT, ASCII_LF, ASCII_SI, ASCII_SO, ASCII_SUB, ASCII_VT,
    HAVE_DOUBLE_WIDTH_HEIGHT, HAVE_JUMP_SCROLL, HAVE_UTF8_SUPPORT, WSATTR_WSCOLORS, WSCOL_BLACK,
    WSCOL_BLUE, WSCOL_WHITE, WSEMUL_CLEARCURSOR, WSEMUL_CLEARSCREEN, WSEMUL_RESET, WSEMUL_SYNCFONT,
    WSEMUL_TRANSLATE_SIZE, WSSCREEN_WSCOLORS, WsEmulCookie, WsEmulHost, WsEmulOps, WsEmulState,
    WsEmulator, WsemulAbortstate, WsemulInputstate, WsemulResetops, WsscreenDescr,
    wsemul_abort_cursor, wsemul_abort_jump_scroll, wsemul_abort_other, wsemul_getchar,
    wsemul_reset_abortstate, wsemul_resume_abort, wsemulop,
};
use crate::dev::wscons::wsemul_vt100_chars::{vt100_initchartables, vt100_setnrc};
use crate::dev::wscons::wsemul_vt100_keys::wsemul_vt100_translate;
use crate::dev::wscons::wsemul_vt100_subr::{
    wsemul_vt100_ed, wsemul_vt100_handle_csi, wsemul_vt100_handle_dcs, wsemul_vt100_scrolldown,
    wsemul_vt100_scrollup,
};
use crate::net::if_var::AtomicCell;

/// `VT100_EMUL_NARGS`: max # of args to a command.
pub const VT100_EMUL_NARGS: usize = 10;
/// `VT100_EMUL_ARG_CLAMP`: max value of arg to a command.
pub const VT100_EMUL_ARG_CLAMP: i32 = 100000;

/// `VTFL_LASTCHAR`: printed last char on line (below cursor).
pub const VTFL_LASTCHAR: i32 = 0x001;
/// `VTFL_INSERTMODE`.
pub const VTFL_INSERTMODE: i32 = 0x002;
/// `VTFL_APPLKEYPAD`.
pub const VTFL_APPLKEYPAD: i32 = 0x004;
/// `VTFL_APPLCURSOR`.
pub const VTFL_APPLCURSOR: i32 = 0x008;
/// `VTFL_DECOM`: origin mode.
pub const VTFL_DECOM: i32 = 0x010;
/// `VTFL_DECAWM`: auto wrap.
pub const VTFL_DECAWM: i32 = 0x020;
/// `VTFL_CURSORON`.
pub const VTFL_CURSORON: i32 = 0x040;
/// `VTFL_NATCHARSET`: national replacement charset mode.
pub const VTFL_NATCHARSET: i32 = 0x080;
/// `VTFL_SAVEDCURS`: we have a saved cursor state.
pub const VTFL_SAVEDCURS: i32 = 0x100;
/// `VTFL_UTF8`: utf-8 character set.
pub const VTFL_UTF8: i32 = 0x200;

/// `DCS_MAXLEN`: the size of `dcsarg`.
pub const DCS_MAXLEN: usize = 256;
/// `DCSTYPE_TABRESTORE`: DCS2$t.
pub const DCSTYPE_TABRESTORE: i32 = 1;

/// `WSEMUL_VT_ID1`: response to primary DA request. Operating level: 61 = VT100,
/// 62 = VT200, 63 = VT300; extensions: 1 = 132 cols, 2 = printer port, 6 = selective erase,
/// 7 = soft charset, 8 = UDKs, 9 = NRC sets. VT100 = "033[?1;2c".
pub const WSEMUL_VT_ID1: &[u8] = b"\x1b[?62;6c";
/// `WSEMUL_VT_ID2`: response to secondary DA request: ident code 24 = VT320, firmware
/// version, hardware options 0 = no options.
pub const WSEMUL_VT_ID2: &[u8] = b"\x1b[>24;20;0c";

/// `VT100_EMUL_STATE_NORMAL`: normal processing.
pub const VT100_EMUL_STATE_NORMAL: u32 = 0;
/// `VT100_EMUL_STATE_ESC`: got ESC.
pub const VT100_EMUL_STATE_ESC: u32 = 1;
/// `VT100_EMUL_STATE_CSI`: got CSI (ESC[).
pub const VT100_EMUL_STATE_CSI: u32 = 2;
/// `VT100_EMUL_STATE_SCS94`: got ESC{()*+}.
pub const VT100_EMUL_STATE_SCS94: u32 = 3;
/// `VT100_EMUL_STATE_SCS94_PERCENT`: got ESC{()*+}%.
pub const VT100_EMUL_STATE_SCS94_PERCENT: u32 = 4;
/// `VT100_EMUL_STATE_SCS96`: got ESC{-./}.
pub const VT100_EMUL_STATE_SCS96: u32 = 5;
/// `VT100_EMUL_STATE_SCS96_PERCENT`: got ESC{-./}%.
pub const VT100_EMUL_STATE_SCS96_PERCENT: u32 = 6;
/// `VT100_EMUL_STATE_ESC_HASH`: got ESC#.
pub const VT100_EMUL_STATE_ESC_HASH: u32 = 7;
/// `VT100_EMUL_STATE_ESC_SPC`: got ESC<SPC>.
pub const VT100_EMUL_STATE_ESC_SPC: u32 = 8;
/// `VT100_EMUL_STATE_STRING`: waiting for ST (ESC\).
pub const VT100_EMUL_STATE_STRING: u32 = 9;
/// `VT100_EMUL_STATE_STRING_ESC`: waiting for ST, got ESC.
pub const VT100_EMUL_STATE_STRING_ESC: u32 = 10;
/// `VT100_EMUL_STATE_DCS`: got DCS (ESC P).
pub const VT100_EMUL_STATE_DCS: u32 = 11;
/// `VT100_EMUL_STATE_DCS_DOLLAR`: got DCS<p>$.
pub const VT100_EMUL_STATE_DCS_DOLLAR: u32 = 12;
/// `VT100_EMUL_STATE_ESC_PERCENT`: got ESC%.
pub const VT100_EMUL_STATE_ESC_PERCENT: u32 = 13;

/// `WS_KERNEL_FG`: the colour of kernel output.
const WS_KERNEL_FG: i32 = WSCOL_WHITE;
/// `WS_KERNEL_BG`.
const WS_KERNEL_BG: i32 = WSCOL_BLUE;
/// `WS_KERNEL_COLATTR`.
const WS_KERNEL_COLATTR: i32 = 0;
/// `WS_KERNEL_MONOATTR`.
const WS_KERNEL_MONOATTR: i32 = 0;

/// `wsemul_vt100_ops`: the vt100 emulation.
pub struct WsemulVt100;

/// The character table a `chartab_G` slot points at (stored as its value; 0 is NULL).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Vt100Chartab {
    /// `isolatin1tab`.
    Isolatin1 = 1,
    /// `decgraphtab`.
    Decgraph = 2,
    /// `dectechtab`.
    Dectech = 3,
    /// `nrctab`.
    Nrc = 4,
}

impl Vt100Chartab {
    /// The table a stored byte names, `None` for NULL.
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Isolatin1),
            2 => Some(Self::Decgraph),
            3 => Some(Self::Dectech),
            4 => Some(Self::Nrc),
            _ => None,
        }
    }

    /// The byte a slot stores for `t`.
    fn to_u8(t: Option<Self>) -> u8 {
        t.map_or(0, |t| t as u8)
    }
}

/// A table of bytes (`tabs`, `dblwid`, `dcsarg`), set once by `attach`.
type ByteTable = OnceStatic<MArray<AtomicU8>>;
/// A character table of 128 glyphs, set once by `attach`.
type GlyphTable = OnceStatic<MArray<AtomicU32>>;

/// `struct wsemul_vt100_emuldata`: the state of one vt100 screen, relaxed atomics, valid
/// all zero.
pub struct WsemulVt100Emuldata {
    /// `abortstate`.
    pub abortstate: WsemulAbortstate,
    /// `scrcapabilities`.
    pub scrcapabilities: AtomicCell<i32>,
    /// `nrows`.
    pub nrows: AtomicCell<u32>,
    /// `ncols`.
    pub ncols: AtomicCell<u32>,
    /// `crow`.
    pub crow: AtomicCell<u32>,
    /// `ccol`.
    pub ccol: AtomicCell<u32>,
    /// `defattr`: default attribute.
    pub defattr: AtomicCell<u32>,
    /// `kernattr`: attribute for kernel output.
    pub kernattr: AtomicCell<u32>,
    /// `console` (`DIAGNOSTIC` in C).
    pub console: AtomicBool,
    /// `state`: processing state (`VT100_EMUL_STATE_*`).
    pub state: AtomicCell<u32>,
    /// `flags`: `VTFL_*`.
    pub flags: AtomicCell<i32>,
    /// `curattr`: currently used attribute.
    pub curattr: AtomicCell<u32>,
    /// `bkgdattr`.
    pub bkgdattr: AtomicCell<u32>,
    /// `attrflags`: properties of curattr.
    pub attrflags: AtomicCell<i32>,
    /// `fgcol`.
    pub fgcol: AtomicCell<i32>,
    /// `bgcol`.
    pub bgcol: AtomicCell<i32>,
    /// `scrreg_startrow`.
    pub scrreg_startrow: AtomicCell<u32>,
    /// `scrreg_nrows`.
    pub scrreg_nrows: AtomicCell<u32>,
    /// Whether the tables below are this state's (from `attach` to `detach`); absent, they
    /// read as the C's NULL pointers.
    tables: AtomicBool,
    /// `tabs`: `ncols` tab stops.
    tabs: ByteTable,
    /// `dblwid`: `nrows` double width flags.
    dblwid: ByteTable,
    /// `dw`: the cursor row is double width.
    pub dw: AtomicCell<i32>,
    /// `chartab0`: the G set invoked into GL.
    pub chartab0: AtomicCell<i32>,
    /// `chartab1`: the G set invoked into GR.
    pub chartab1: AtomicCell<i32>,
    /// `chartab_G`.
    chartab_g: [AtomicCell<u8>; 4],
    /// `isolatin1tab`.
    isolatin1tab: GlyphTable,
    /// `decgraphtab`.
    decgraphtab: GlyphTable,
    /// `dectechtab`.
    dectechtab: GlyphTable,
    /// `nrctab`.
    nrctab: GlyphTable,
    /// `sschartab`: single shift.
    pub sschartab: AtomicCell<i32>,
    /// `nargs`.
    pub nargs: AtomicCell<i32>,
    /// `args`: numeric command args (CSI/DCS).
    pub args: [AtomicCell<i32>; VT100_EMUL_NARGS],
    /// `modif1`: {>?} in VT100_EMUL_STATE_CSI.
    pub modif1: AtomicCell<u8>,
    /// `modif2`: {!"$&} in VT100_EMUL_STATE_CSI.
    pub modif2: AtomicCell<u8>,
    /// `designating`: substate in VT100_EMUL_STATE_SCS*.
    pub designating: AtomicCell<i32>,
    /// `dcstype`: substate in VT100_EMUL_STATE_STRING.
    pub dcstype: AtomicCell<i32>,
    /// `dcsarg`.
    dcsarg: ByteTable,
    /// `dcspos`.
    pub dcspos: AtomicCell<i32>,
    /// `savedcursor_row`.
    pub savedcursor_row: AtomicCell<u32>,
    /// `savedcursor_col`.
    pub savedcursor_col: AtomicCell<u32>,
    /// `savedattr`.
    pub savedattr: AtomicCell<u32>,
    /// `savedbkgdattr`.
    pub savedbkgdattr: AtomicCell<u32>,
    /// `savedattrflags`.
    pub savedattrflags: AtomicCell<i32>,
    /// `savedfgcol`.
    pub savedfgcol: AtomicCell<i32>,
    /// `savedbgcol`.
    pub savedbgcol: AtomicCell<i32>,
    /// `savedchartab0`.
    pub savedchartab0: AtomicCell<i32>,
    /// `savedchartab1`.
    pub savedchartab1: AtomicCell<i32>,
    /// `savedchartab_G`.
    savedchartab_g: [AtomicCell<u8>; 4],
    /// `instate`: userland input state.
    pub instate: WsemulInputstate,
    /// `kstate`: kernel input state.
    pub kstate: WsemulInputstate,
}

impl WsemulVt100Emuldata {
    /// All zero and NULL, as the C's static console state before `cnattach`.
    pub const fn new() -> Self {
        Self {
            abortstate: WsemulAbortstate::new(),
            scrcapabilities: AtomicCell::new(),
            nrows: AtomicCell::new(),
            ncols: AtomicCell::new(),
            crow: AtomicCell::new(),
            ccol: AtomicCell::new(),
            defattr: AtomicCell::new(),
            kernattr: AtomicCell::new(),
            console: AtomicBool::new(false),
            state: AtomicCell::new(),
            flags: AtomicCell::new(),
            curattr: AtomicCell::new(),
            bkgdattr: AtomicCell::new(),
            attrflags: AtomicCell::new(),
            fgcol: AtomicCell::new(),
            bgcol: AtomicCell::new(),
            scrreg_startrow: AtomicCell::new(),
            scrreg_nrows: AtomicCell::new(),
            tables: AtomicBool::new(false),
            tabs: OnceStatic::new(),
            dblwid: OnceStatic::new(),
            dw: AtomicCell::new(),
            chartab0: AtomicCell::new(),
            chartab1: AtomicCell::new(),
            chartab_g: [const { AtomicCell::new() }; 4],
            isolatin1tab: OnceStatic::new(),
            decgraphtab: OnceStatic::new(),
            dectechtab: OnceStatic::new(),
            nrctab: OnceStatic::new(),
            sschartab: AtomicCell::new(),
            nargs: AtomicCell::new(),
            args: [const { AtomicCell::new() }; VT100_EMUL_NARGS],
            modif1: AtomicCell::new(),
            modif2: AtomicCell::new(),
            designating: AtomicCell::new(),
            dcstype: AtomicCell::new(),
            dcsarg: OnceStatic::new(),
            dcspos: AtomicCell::new(),
            savedcursor_row: AtomicCell::new(),
            savedcursor_col: AtomicCell::new(),
            savedattr: AtomicCell::new(),
            savedbkgdattr: AtomicCell::new(),
            savedattrflags: AtomicCell::new(),
            savedfgcol: AtomicCell::new(),
            savedbgcol: AtomicCell::new(),
            savedchartab0: AtomicCell::new(),
            savedchartab1: AtomicCell::new(),
            savedchartab_g: [const { AtomicCell::new() }; 4],
            instate: WsemulInputstate::new(),
            kstate: WsemulInputstate::new(),
        }
    }

    /// `wsemul_vt100_init`: the members `cnattach` and `attach` share.
    fn init(&self, type_: &WsscreenDescr, ccol: i32, crow: i32, defattr: u32) {
        self.scrcapabilities.set(type_.capabilities);
        self.nrows.set(type_.nrows as u32);
        self.ncols.set(type_.ncols as u32);
        self.crow.set(crow as u32);
        self.ccol.set(ccol as u32);
        self.defattr.set(defattr);
        wsemul_reset_abortstate(&self.abortstate);
    }

    /// `attach`'s tables: `tabs`, `dblwid` (zeroed), `dcsarg` and the four character tables
    /// (`malloc(M_NOWAIT)`: one that cannot be allocated stays absent, as the C's NULL),
    /// then the character tables filled from the font and the terminal reset.
    fn attach_tables(&self, eo: &dyn WsEmulOps) {
        alloc_table(&self.tabs, self.ncols.get() as usize, || AtomicU8::new(0));
        alloc_table(&self.dblwid, self.nrows.get() as usize, || AtomicU8::new(0));
        alloc_table(&self.dcsarg, DCS_MAXLEN, || AtomicU8::new(0));
        alloc_table(&self.isolatin1tab, 128, || AtomicU32::new(0));
        alloc_table(&self.decgraphtab, 128, || AtomicU32::new(0));
        alloc_table(&self.dectechtab, 128, || AtomicU32::new(0));
        alloc_table(&self.nrctab, 128, || AtomicU32::new(0));
        self.tables.store(true, Ordering::Relaxed);
        if HAVE_DOUBLE_WIDTH_HEIGHT {
            if let Some(d) = self.dblwid() {
                afill(d, 0, d.len(), 0);
            }
            self.dw.set(0);
        }
        vt100_initchartables(self, eo);
        wsemul_vt100_reset(self);
    }

    /// A table while the state has its tables.
    fn table<'a, T>(&'a self, t: &'a OnceStatic<MArray<T>>) -> Option<&'a [T]> {
        if self.tables.load(Ordering::Relaxed) {
            t.get().map(|a| &a[..])
        } else {
            None
        }
    }

    /// `tabs`, `None` for NULL.
    pub fn tabs(&self) -> Option<&[AtomicU8]> {
        self.table(&self.tabs)
    }

    /// `dblwid`, `None` for NULL.
    pub fn dblwid(&self) -> Option<&[AtomicU8]> {
        self.table(&self.dblwid)
    }

    /// `dcsarg`, `None` for NULL.
    pub fn dcsarg(&self) -> Option<&[AtomicU8]> {
        self.table(&self.dcsarg)
    }

    /// The table of a `chartab_G` slot, `None` for NULL.
    pub fn chartab(&self, slot: Option<Vt100Chartab>) -> Option<&[AtomicU32]> {
        let t = match slot? {
            Vt100Chartab::Isolatin1 => &self.isolatin1tab,
            Vt100Chartab::Decgraph => &self.decgraphtab,
            Vt100Chartab::Dectech => &self.dectechtab,
            Vt100Chartab::Nrc => &self.nrctab,
        };
        self.table(t)
    }

    /// `chartab_G[g]`.
    pub fn chartab_g(&self, g: i32) -> Option<Vt100Chartab> {
        let slot = usize::try_from(g)
            .ok()
            .and_then(|g| self.chartab_g.get(g))?;
        Vt100Chartab::from_u8(slot.get())
    }

    /// `chartab_G[g] = t`.
    pub fn set_chartab_g(&self, g: i32, t: Option<Vt100Chartab>) {
        if let Some(slot) = usize::try_from(g).ok().and_then(|g| self.chartab_g.get(g)) {
            slot.set(Vt100Chartab::to_u8(t));
        }
    }

    /// The input state of the stream being processed: the kernel's or userland's (the
    /// `instate` argument of the C's handlers).
    pub fn instate(&self, kernel: bool) -> &WsemulInputstate {
        if kernel { &self.kstate } else { &self.instate }
    }

    /// `flags |= bits`.
    pub fn flags_on(&self, bits: i32) {
        self.flags.set(self.flags.get() | bits);
    }

    /// `flags &= ~bits`.
    pub fn flags_off(&self, bits: i32) {
        self.flags.set(self.flags.get() & !bits);
    }

    /// `ARG(n)`.
    pub fn arg(&self, n: usize) -> i32 {
        self.args.get(n).map_or(0, AtomicCell::get)
    }

    /// `DEF1_ARG(n)`: the argument, 1 when absent (0).
    pub fn def1_arg(&self, n: usize) -> i32 {
        self.defx_arg(n, 1)
    }

    /// `DEFx_ARG(n, x)`: the argument, `x` when absent (0).
    pub fn defx_arg(&self, n: usize, x: i32) -> i32 {
        match self.arg(n) {
            0 => x,
            a => a,
        }
    }

    /// `ROWS_ABOVE`: rows between the scrolling region's top and the cursor; negative when
    /// the cursor is outside the scrolling region.
    pub fn rows_above(&self) -> i32 {
        (self.crow.get() as i32).wrapping_sub(self.scrreg_startrow.get() as i32)
    }

    /// `ROWS_BELOW`: rows between the cursor and the scrolling region's bottom; negative
    /// when the cursor is outside the scrolling region.
    pub fn rows_below(&self) -> i32 {
        (self
            .scrreg_startrow
            .get()
            .wrapping_add(self.scrreg_nrows.get()) as i32)
            .wrapping_sub(self.crow.get() as i32)
            .wrapping_sub(1)
    }

    /// `CHECK_DW`: note whether the cursor row is double width, and keep the cursor on its
    /// visible half.
    pub fn check_dw(&self) {
        if !HAVE_DOUBLE_WIDTH_HEIGHT {
            return;
        }
        let dbl = self
            .dblwid()
            .is_some_and(|d| aget(d, self.crow.get() as usize) != 0);
        if dbl {
            self.dw.set(1);
            let last = (self.ncols.get() >> 1).wrapping_sub(1);
            if self.ccol.get() > last {
                self.ccol.set(last);
            }
        } else {
            self.dw.set(0);
        }
    }

    /// The doubling shift of the cursor row, 0 without `HAVE_DOUBLE_WIDTH_HEIGHT`.
    fn dw_shift(&self) -> u32 {
        if HAVE_DOUBLE_WIDTH_HEIGHT {
            self.dw.get() as u32
        } else {
            0
        }
    }

    /// `NCOLS`: the columns of the cursor row (half of them on a double width row).
    pub fn ncols_dw(&self) -> u32 {
        self.ncols.get().wrapping_shr(self.dw_shift())
    }

    /// `COLS_LEFT`: columns right of the cursor.
    pub fn cols_left(&self) -> u32 {
        self.ncols_dw()
            .wrapping_sub(self.ccol.get())
            .wrapping_sub(1)
    }

    /// The cursor's column on the screen: `ccol`, doubled on a double width row.
    pub fn screen_col(&self) -> i32 {
        self.ccol.get().wrapping_shl(self.dw_shift()) as i32
    }

    /// `COPYCOLS(f, t, n)`: the `copycols` arguments (row, source, destination, count) for
    /// columns of the cursor row, doubled on a double width row.
    pub fn copycols_args(&self, f: u32, t: u32, n: u32) -> (i32, i32, i32, i32) {
        let dw = self.dw_shift();
        (
            self.crow.get() as i32,
            f.wrapping_shl(dw) as i32,
            t.wrapping_shl(dw) as i32,
            n.wrapping_shl(dw) as i32,
        )
    }

    /// `ERASECOLS(f, n, a)`: the `erasecols` arguments (row, start, count, attribute).
    pub fn erasecols_args(&self, f: u32, n: u32, a: u32) -> (i32, i32, i32, u32) {
        let dw = self.dw_shift();
        (
            self.crow.get() as i32,
            f.wrapping_shl(dw) as i32,
            n.wrapping_shl(dw) as i32,
            a,
        )
    }
}

impl Default for WsemulVt100Emuldata {
    fn default() -> Self {
        Self::new()
    }
}

/// One call's context for the handlers: the state, the screen's emulops, its host (the C's
/// `cbcookie`, `None` for NULL) and whether the output is the kernel's.
pub struct Vt<'a> {
    /// The state (`edp`).
    pub e: &'a WsemulVt100Emuldata,
    /// The screen's emulops (`emulops` and `emulcookie`).
    pub eo: &'a dyn WsEmulOps,
    /// The screen's callbacks (`cbcookie`).
    pub host: Option<&'a dyn WsEmulHost>,
    /// Kernel output.
    pub kernel: bool,
}

impl Vt<'_> {
    /// The input state of this output (`instate`).
    pub fn instate(&self) -> &WsemulInputstate {
        self.e.instate(self.kernel)
    }

    /// `wsdisplay_emulbell(edp->cbcookie)`.
    pub fn bell(&self) {
        if let Some(h) = self.host {
            h.bell();
        }
    }

    /// `wsdisplay_emulinput(edp->cbcookie, data, len)`.
    pub fn input(&self, data: &[u8]) {
        if let Some(h) = self.host {
            h.input(data);
        }
    }
}

/// `wsemul_vt100_ops`.
pub static WSEMUL_VT100_OPS: WsemulVt100 = WsemulVt100;

/// `wsemul_vt100_console_emuldata`.
static WSEMUL_VT100_CONSOLE_EMULDATA: WsemulVt100Emuldata = WsemulVt100Emuldata::new();

/// `malloc(n * sizeof(T), M_DEVBUF, M_NOWAIT)` of a table into `slot`, unless an earlier
/// `attach` of the console already set it; a failed allocation leaves it absent.
fn alloc_table<T>(slot: &OnceStatic<MArray<T>>, n: usize, mut init: impl FnMut() -> T) {
    if !slot.is_set()
        && let Some(a) = MArray::new(M_DEVBUF, M_NOWAIT, n, |_| init())
    {
        let _ = slot.set(a);
    }
}

/// `t[i]`, 0 past the table.
pub fn aget(t: &[AtomicU8], i: usize) -> u8 {
    t.get(i).map_or(0, |c| c.load(Ordering::Relaxed))
}

/// `t[i] = v`, nothing past the table.
pub fn aset(t: &[AtomicU8], i: usize, v: u8) {
    if let Some(c) = t.get(i) {
        c.store(v, Ordering::Relaxed);
    }
}

/// `memset(&t[from], v, n)`, cut at the table's end.
pub fn afill(t: &[AtomicU8], from: usize, n: usize, v: u8) {
    let end = from.saturating_add(n).min(t.len());
    for c in t.get(from..end).unwrap_or(&[]) {
        c.store(v, Ordering::Relaxed);
    }
}

/// `memmove(&t[dst], &t[src], n)`, cut at the table's end.
pub fn amove(t: &[AtomicU8], src: usize, dst: usize, n: usize) {
    let n = n
        .min(t.len().saturating_sub(src))
        .min(t.len().saturating_sub(dst));
    let copy = |i: usize| aset(t, dst + i, aget(t, src + i));
    if dst <= src {
        (0..n).for_each(copy);
    } else {
        (0..n).rev().for_each(copy);
    }
}

impl WsEmulator for WsemulVt100 {
    fn name(&self) -> &'static [u8] {
        b"vt100"
    }

    /// `wsemul_vt100_cnattach`.
    fn cnattach(
        &self,
        type_: &WsscreenDescr,
        ops: &dyn WsEmulOps,
        ccol: i32,
        crow: i32,
        defattr: u32,
    ) -> WsEmulCookie {
        let edp = &WSEMUL_VT100_CONSOLE_EMULDATA;
        edp.init(type_, ccol, crow, defattr);
        edp.console.store(true, Ordering::Relaxed);

        // attribute for kernel output
        let res = if type_.capabilities & WSSCREEN_WSCOLORS != 0 {
            ops.pack_attr(
                WS_KERNEL_FG,
                WS_KERNEL_BG,
                WS_KERNEL_COLATTR | WSATTR_WSCOLORS,
            )
        } else {
            ops.pack_attr(0, 0, WS_KERNEL_MONOATTR)
        };
        edp.kernattr.set(res.unwrap_or(defattr));

        edp.tables.store(false, Ordering::Relaxed);
        if HAVE_DOUBLE_WIDTH_HEIGHT {
            edp.dw.set(0);
        }
        wsemul_vt100_reset(edp);
        WsEmulCookie::Console(edp)
    }

    /// `wsemul_vt100_attach`: `None` when the state cannot be allocated.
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
            let edp = &WSEMUL_VT100_CONSOLE_EMULDATA;
            kassert!(edp.console.load(Ordering::Relaxed));
            edp.attach_tables(ops);
            return Some(WsEmulCookie::Console(edp));
        }
        let type_ = type_?;
        let edp = MBox::new(M_DEVBUF, M_NOWAIT, WsemulVt100Emuldata::new())?;
        edp.init(type_, ccol, crow, defattr);
        edp.attach_tables(ops);
        Some(WsEmulCookie::Vt100(edp))
    }
}

impl WsEmulState for WsemulVt100Emuldata {
    /// `wsemul_vt100_output`: interpret `data`; the number of bytes processed.
    fn output(
        &self,
        eo: &dyn WsEmulOps,
        host: Option<&dyn WsEmulHost>,
        data: &[u8],
        kernel: bool,
    ) -> u32 {
        let edp = self;
        let vt = Vt {
            e: edp,
            eo,
            host,
            kernel,
        };
        let was = &edp.abortstate;
        let mut data = data;
        let mut processed: u32 = 0;
        let mut rc: Result<(), Errno> = Ok(());

        if cfg!(feature = "diagnostic") && kernel && !edp.console.load(Ordering::Relaxed) {
            crate::assert::kpanic(format_args!(
                "wsemul_vt100_output: kernel output, not console"
            ));
        }

        match was.state() {
            ABORT_FAILED_CURSOR => {
                // If we could not display the cursor back, we pretended not having been
                // able to process the last byte. But this is a lie, so compensate here.
                if let Some((_, rest)) = data.split_first() {
                    data = rest;
                }
                processed = processed.wrapping_add(1);
                wsemul_reset_abortstate(was);
            }
            // remove cursor image if visible
            ABORT_OK
                if edp.flags.get() & VTFL_CURSORON != 0
                    && eo
                        .cursor(false, edp.crow.get() as i32, edp.screen_col())
                        .is_err() =>
            {
                return 0;
            }
            _ => {}
        }

        loop {
            if HAVE_JUMP_SCROLL {
                let lines: i32 = match was.state() {
                    // If we failed a previous jump scroll attempt, we need to try to resume
                    // it with the same distance. We can not recompute it since there might
                    // be more bytes in the tty ring, causing a different result.
                    ABORT_FAILED_JUMP_SCROLL => was.lines.get(),
                    // If we are at the bottom of the scrolling area, count newlines until
                    // an escape sequence appears.
                    ABORT_OK
                        if (edp.state.get() == VT100_EMUL_STATE_NORMAL || kernel)
                            && edp.rows_below() == 0 =>
                    {
                        wsemul_vt100_jump_scroll(edp, data, kernel) as i32
                    }
                    // Elsewhere in the scrolling area, or if we are recovering a
                    // non-scrolling failure, do not try to scroll (yet).
                    _ => 0,
                };

                if lines > 1 {
                    wsemul_resume_abort(was);
                    if wsemul_vt100_scrollup(&vt, lines).is_err() {
                        wsemul_abort_jump_scroll(was, lines);
                        return processed;
                    }
                    wsemul_reset_abortstate(was);
                    edp.crow.set(edp.crow.get().wrapping_sub(lines as u32));
                }
            }

            wsemul_resume_abort(was);

            let prev_count = data.len();
            let st = edp.state.get();
            let allow_utf8 = HAVE_UTF8_SUPPORT
                && st == VT100_EMUL_STATE_NORMAL
                && !kernel
                && edp.flags.get() & VTFL_UTF8 != 0;
            if wsemul_getchar(&mut data, vt.instate(), allow_utf8).is_err() {
                break;
            }
            let consumed = (prev_count - data.len()) as u32;

            let inchar = vt.instate().inchar.get();
            if inchar & !0xff == 0 && (inchar & 0x7f) < 0x20 {
                rc = wsemul_vt100_output_c0c1(&vt);
                if rc.is_err() {
                    break;
                }
                processed = processed.wrapping_add(consumed);
                continue;
            }

            if st == VT100_EMUL_STATE_NORMAL || kernel {
                rc = wsemul_vt100_output_normal(&vt, 1);
                if rc.is_err() {
                    break;
                }
                let s = vt.instate();
                s.last_output.set(s.inchar.get());
                processed = processed.wrapping_add(consumed);
                continue;
            }
            rc = match st {
                VT100_EMUL_STATE_ESC => wsemul_vt100_output_esc(&vt),
                VT100_EMUL_STATE_CSI => wsemul_vt100_output_csi(&vt),
                VT100_EMUL_STATE_SCS94 => {
                    wsemul_vt100_output_scs94(&vt);
                    Ok(())
                }
                VT100_EMUL_STATE_SCS94_PERCENT => {
                    wsemul_vt100_output_scs94_percent(&vt);
                    Ok(())
                }
                VT100_EMUL_STATE_SCS96 => {
                    wsemul_vt100_output_scs96(&vt);
                    Ok(())
                }
                VT100_EMUL_STATE_SCS96_PERCENT => {
                    wsemul_vt100_output_scs96_percent(&vt);
                    Ok(())
                }
                VT100_EMUL_STATE_ESC_HASH => wsemul_vt100_output_esc_hash(&vt),
                VT100_EMUL_STATE_ESC_SPC => {
                    wsemul_vt100_output_esc_spc(&vt);
                    Ok(())
                }
                VT100_EMUL_STATE_STRING => {
                    wsemul_vt100_output_string(&vt);
                    Ok(())
                }
                VT100_EMUL_STATE_STRING_ESC => {
                    wsemul_vt100_output_string_esc(&vt);
                    Ok(())
                }
                VT100_EMUL_STATE_DCS => {
                    wsemul_vt100_output_dcs(&vt);
                    Ok(())
                }
                VT100_EMUL_STATE_DCS_DOLLAR => {
                    wsemul_vt100_output_dcs_dollar(&vt);
                    Ok(())
                }
                VT100_EMUL_STATE_ESC_PERCENT => {
                    wsemul_vt100_output_esc_percent(&vt);
                    Ok(())
                }
                _ => {
                    wsemul_vt100_invalid_state(edp, st);
                    Ok(())
                }
            };
            if rc.is_err() {
                break;
            }
            processed = processed.wrapping_add(consumed);
        }

        if rc.is_err() {
            wsemul_abort_other(was);
        } else if edp.flags.get() & VTFL_CURSORON != 0 {
            // put cursor image back if visible
            rc = eo.cursor(true, edp.crow.get() as i32, edp.screen_col());
            if rc.is_err() {
                // Pretend the last byte hasn't been processed, while remembering that only
                // the cursor operation really needs to be done.
                wsemul_abort_cursor(was);
                processed = processed.wrapping_sub(1);
            }
        }

        if rc.is_ok() {
            wsemul_reset_abortstate(was);
        }

        processed
    }

    /// `wsemul_vt100_translate`.
    fn translate<'a>(
        &self,
        layout: KbdT,
        in_: KeysymT,
        buf: &'a mut [u8; WSEMUL_TRANSLATE_SIZE],
    ) -> &'a [u8] {
        wsemul_vt100_translate(self, layout, in_, buf)
    }

    /// `wsemul_vt100_detach`: the cursor, and the tables released (freed with the state
    /// unless it is the console's, whose tables read as NULL until its next `attach`).
    fn detach(&self) -> (u32, u32) {
        let pos = (self.crow.get(), self.ccol.get());
        self.tables.store(false, Ordering::Relaxed);
        pos
    }

    /// `wsemul_vt100_resetop`.
    fn reset(&self, eo: &dyn WsEmulOps, op: WsemulResetops) {
        let edp = self;
        match op {
            WSEMUL_RESET => wsemul_vt100_reset(edp),
            WSEMUL_SYNCFONT => vt100_initchartables(edp, eo),
            WSEMUL_CLEARSCREEN => {
                let vt = Vt {
                    e: edp,
                    eo,
                    host: None,
                    kernel: false,
                };
                let _ = wsemul_vt100_ed(&vt, 2);
                edp.ccol.set(0);
                edp.crow.set(0);
                let _ = eo.cursor(edp.flags.get() & VTFL_CURSORON != 0, 0, 0);
            }
            WSEMUL_CLEARCURSOR => {
                let _ = eo.cursor(false, edp.crow.get() as i32, edp.ccol.get() as i32);
            }
        }
    }
}

/// `wsemul_vt100_reset`: the terminal state of a hard reset.
pub fn wsemul_vt100_reset(edp: &WsemulVt100Emuldata) {
    edp.state.set(VT100_EMUL_STATE_NORMAL);
    edp.flags.set(VTFL_DECAWM | VTFL_CURSORON);
    edp.curattr.set(edp.defattr.get());
    edp.bkgdattr.set(edp.defattr.get());
    edp.attrflags.set(0);
    edp.fgcol.set(WSCOL_WHITE);
    edp.bgcol.set(WSCOL_BLACK);
    edp.scrreg_startrow.set(0);
    edp.scrreg_nrows.set(edp.nrows.get());
    if let Some(tabs) = edp.tabs() {
        let ncols = edp.ncols.get() as usize;
        afill(tabs, 0, ncols, 0);
        for i in (8..ncols).step_by(8) {
            aset(tabs, i, 1);
        }
    }
    edp.dcspos.set(0);
    edp.dcstype.set(0);
    edp.set_chartab_g(0, None);
    edp.set_chartab_g(1, Some(Vt100Chartab::Nrc)); // ???
    edp.set_chartab_g(2, Some(Vt100Chartab::Isolatin1));
    edp.set_chartab_g(3, Some(Vt100Chartab::Isolatin1));
    edp.chartab0.set(0);
    edp.chartab1.set(2);
    edp.sschartab.set(0);
    edp.instate.clear();
    edp.kstate.clear();
}

/// `wsemul_vt100_nextline`: move the cursor to the next line if possible. If the cursor is
/// at the bottom of the scroll area, then scroll it up. If the cursor is at the bottom of
/// the screen then don't move it down.
pub fn wsemul_vt100_nextline(vt: &Vt) -> Result<(), Errno> {
    let e = vt.e;
    if e.rows_below() == 0 {
        // Bottom of the scroll region.
        wsemul_vt100_scrollup(vt, 1)
    } else {
        let crow = e.crow.get();
        if crow.wrapping_add(1) < e.nrows.get() {
            // Cursor not at the bottom of the screen.
            e.crow.set(crow.wrapping_add(1));
        }
        e.check_dw();
        Ok(())
    }
}

/// `wsemul_vt100_output_normal`: draw the current character `count` times (more than once
/// for `REP`), through the character set it is invoked from.
pub fn wsemul_vt100_output_normal(vt: &Vt, count: i32) -> Result<(), Errno> {
    let e = vt.e;
    let oldsschartab = e.sschartab.get();
    let inchar = vt.instate().inchar.get();

    let dc = if HAVE_UTF8_SUPPORT && e.flags.get() & VTFL_UTF8 != 0 {
        vt.eo.mapchar(inchar as i32).0
    } else {
        let mut c = (inchar & 0xff) as u8;
        let ct = if c & 0x80 != 0 {
            c &= 0x7f;
            e.chartab_g(e.chartab1.get())
        } else if oldsschartab != 0 {
            let ct = e.chartab_g(oldsschartab);
            e.sschartab.set(0);
            ct
        } else {
            e.chartab_g(e.chartab0.get())
        };
        match e.chartab(ct).and_then(|t| t.get(usize::from(c))) {
            Some(g) => g.load(Ordering::Relaxed),
            None => u32::from(c),
        }
    };

    let mut rc = Ok(());
    for _ in 0..count {
        if e.flags.get() & (VTFL_LASTCHAR | VTFL_DECAWM) == (VTFL_LASTCHAR | VTFL_DECAWM) {
            wsemul_vt100_nextline(vt)?;
            e.ccol.set(0);
            e.flags_off(VTFL_LASTCHAR);
        }

        let (ccol, left) = (e.ccol.get(), e.cols_left());
        if e.flags.get() & VTFL_INSERTMODE != 0 && left != 0 {
            let (row, f, t, n) = e.copycols_args(ccol, ccol.wrapping_add(1), left);
            rc = wsemulop(&e.abortstate, || vt.eo.copycols(row, f, t, n));
            if rc.is_err() {
                break;
            }
        }

        let (row, col) = (e.crow.get() as i32, e.screen_col());
        let attr = if vt.kernel {
            e.kernattr.get()
        } else {
            e.curattr.get()
        };
        rc = wsemulop(&e.abortstate, || vt.eo.putchar(row, col, dc, attr));
        if rc.is_err() {
            break;
        }

        if e.cols_left() != 0 {
            e.ccol.set(e.ccol.get().wrapping_add(1));
        } else {
            e.flags_on(VTFL_LASTCHAR);
        }
    }

    if rc.is_err() {
        // undo potential sschartab update
        e.sschartab.set(oldsschartab);
    }
    rc
}

/// `wsemul_vt100_output_c0c1`: a C0 or C1 control character.
fn wsemul_vt100_output_c0c1(vt: &Vt) -> Result<(), Errno> {
    let e = vt.e;
    let mut rc = Ok(());

    match vt.instate().inchar.get() {
        ASCII_BEL => {
            if e.state.get() == VT100_EMUL_STATE_STRING {
                // acts as an equivalent to the ``ESC \'' string end
                wsemul_vt100_handle_dcs(e);
                e.state.set(VT100_EMUL_STATE_NORMAL);
            } else {
                vt.bell();
            }
        }
        ASCII_BS => {
            // One read: a console write between a test and a second read could leave 0.
            let ccol = e.ccol.get();
            if ccol > 0 {
                e.ccol.set(ccol - 1);
                e.flags_off(VTFL_LASTCHAR);
            }
        }
        ASCII_CR => e.ccol.set(0),
        ASCII_HT => {
            let ccol = e.ccol.get();
            if let Some(tabs) = e.tabs() {
                if e.cols_left() != 0 {
                    let ncols = e.ncols_dw();
                    let mut n = ccol.wrapping_add(1);
                    while n < ncols.wrapping_sub(1) && aget(tabs, n as usize) == 0 {
                        n += 1;
                    }
                    e.ccol.set(n);
                }
            } else {
                e.ccol
                    .set(ccol.wrapping_add((8 - (ccol & 7)).min(e.cols_left())));
            }
        }
        ASCII_SO => {
            // LS1
            e.flags_off(VTFL_UTF8);
            e.chartab0.set(1);
        }
        ASCII_SI => {
            // LS0
            e.flags_off(VTFL_UTF8);
            e.chartab0.set(0);
        }
        ASCII_ESC => {
            if vt.kernel {
                hal::prf::printf(format_args!(
                    "wsemul_vt100_output_c0c1: ESC in kernel output ignored\n"
                ));
            } else if e.state.get() == VT100_EMUL_STATE_STRING {
                // might be a string end
                e.state.set(VT100_EMUL_STATE_STRING_ESC);
            } else {
                // XXX cancel current escape sequence
                e.state.set(VT100_EMUL_STATE_ESC);
            }
        }
        ASCII_CAN | ASCII_SUB => {
            // cancel current escape sequence
            e.state.set(VT100_EMUL_STATE_NORMAL);
        }
        ASCII_LF | ASCII_VT | ASCII_FF => rc = wsemul_vt100_nextline(vt),
        _ => {
            // ASCII_NUL and the rest: ignore
        }
    }

    if e.cols_left() != 0 {
        e.flags_off(VTFL_LASTCHAR);
    }

    rc
}

/// The current character as a `char` for the handlers' matches (`'\0'` when it is none).
fn inchar(vt: &Vt) -> char {
    char::from_u32(vt.instate().inchar.get()).unwrap_or('\0')
}

/// `nargs = 0`, every argument 0 (the C's `memset` of `args`).
fn clear_args(e: &WsemulVt100Emuldata) {
    e.nargs.set(0);
    for a in &e.args {
        a.set(0);
    }
}

/// A processing state nothing writes: the C's `DIAGNOSTIC` panic under feature
/// `diagnostic`; otherwise the sequence ends (the C would index past `vt100_output`).
fn wsemul_vt100_invalid_state(e: &WsemulVt100Emuldata, st: u32) {
    if cfg!(feature = "diagnostic") {
        crate::assert::kpanic(format_args!("wsemul_vt100: invalid state {st}"));
    }
    e.state.set(VT100_EMUL_STATE_NORMAL);
}

/// `wsemul_vt100_output_esc`: the character after `ESC`.
#[allow(clippy::match_same_arms, reason = "the C keeps the cases apart")]
fn wsemul_vt100_output_esc(vt: &Vt) -> Result<(), Errno> {
    let e = vt.e;
    let mut newstate = VT100_EMUL_STATE_NORMAL;
    let mut rc = Ok(());
    let inchar = char::from_u32(vt.instate().inchar.get()).unwrap_or('\0');

    match inchar {
        '[' => {
            // CSI
            clear_args(e);
            e.modif1.set(0);
            e.modif2.set(0);
            newstate = VT100_EMUL_STATE_CSI;
        }
        '7' => {
            // DECSC
            e.flags_on(VTFL_SAVEDCURS);
            e.savedcursor_row.set(e.crow.get());
            e.savedcursor_col.set(e.ccol.get());
            e.savedattr.set(e.curattr.get());
            e.savedbkgdattr.set(e.bkgdattr.get());
            e.savedattrflags.set(e.attrflags.get());
            e.savedfgcol.set(e.fgcol.get());
            e.savedbgcol.set(e.bgcol.get());
            for (s, g) in e.savedchartab_g.iter().zip(&e.chartab_g) {
                s.set(g.get());
            }
            e.savedchartab0.set(e.chartab0.get());
            e.savedchartab1.set(e.chartab1.get());
        }
        '8' => {
            // DECRC
            if e.flags.get() & VTFL_SAVEDCURS != 0 {
                e.crow.set(e.savedcursor_row.get());
                e.ccol.set(e.savedcursor_col.get());
                e.curattr.set(e.savedattr.get());
                e.bkgdattr.set(e.savedbkgdattr.get());
                e.attrflags.set(e.savedattrflags.get());
                e.fgcol.set(e.savedfgcol.get());
                e.bgcol.set(e.savedbgcol.get());
                for (g, s) in e.chartab_g.iter().zip(&e.savedchartab_g) {
                    g.set(s.get());
                }
                e.chartab0.set(e.savedchartab0.get());
                e.chartab1.set(e.savedchartab1.get());
            }
        }
        '=' => e.flags_on(VTFL_APPLKEYPAD), // DECKPAM application mode
        '>' => e.flags_off(VTFL_APPLKEYPAD), // DECKPNM numeric mode
        'E' => {
            // NEL
            e.ccol.set(0);
            rc = wsemul_vt100_nextline(vt);
        }
        'D' => rc = wsemul_vt100_nextline(vt), // IND
        'H' => {
            // HTS
            if let Some(tabs) = e.tabs() {
                aset(tabs, e.ccol.get() as usize, 1);
            }
        }
        '~' => {
            // LS1R
            e.flags_off(VTFL_UTF8);
            e.chartab1.set(1);
        }
        'n' => {
            // LS2
            e.flags_off(VTFL_UTF8);
            e.chartab0.set(2);
        }
        '}' => {
            // LS2R
            e.flags_off(VTFL_UTF8);
            e.chartab1.set(2);
        }
        'o' => {
            // LS3
            e.flags_off(VTFL_UTF8);
            e.chartab0.set(3);
        }
        '|' => {
            // LS3R
            e.flags_off(VTFL_UTF8);
            e.chartab1.set(3);
        }
        'N' => {
            // SS2
            e.flags_off(VTFL_UTF8);
            e.sschartab.set(2);
        }
        'O' => {
            // SS3
            e.flags_off(VTFL_UTF8);
            e.sschartab.set(3);
        }
        'M' => {
            // RI
            let i = e.rows_above();
            if i > 0 {
                let crow = e.crow.get();
                if crow > 0 {
                    e.crow.set(crow - 1);
                }
                e.check_dw();
            } else if i == 0 {
                // Top of scroll region.
                rc = wsemul_vt100_scrolldown(vt, 1);
            }
        }
        'P' => {
            // DCS
            clear_args(e);
            newstate = VT100_EMUL_STATE_DCS;
        }
        'c' => {
            // RIS
            wsemul_vt100_reset(e);
            rc = wsemul_vt100_ed(vt, 2);
            if rc.is_ok() {
                e.ccol.set(0);
                e.crow.set(0);
            }
        }
        c @ ('(' | ')' | '*' | '+') => {
            // SCS
            e.designating.set(c as i32 - '(' as i32);
            newstate = VT100_EMUL_STATE_SCS94;
        }
        c @ ('-' | '.' | '/') => {
            // SCS
            e.designating.set(c as i32 - '-' as i32 + 1);
            newstate = VT100_EMUL_STATE_SCS96;
        }
        '#' => newstate = VT100_EMUL_STATE_ESC_HASH,
        ' ' => newstate = VT100_EMUL_STATE_ESC_SPC, // 7/8 bit
        ']' | '^' | '_' => {
            // OSC operating system command, PM privacy message, APC application program
            // command: ignored
            newstate = VT100_EMUL_STATE_STRING;
        }
        '<' => {}                                       // exit VT52 mode - ignored
        '%' => newstate = VT100_EMUL_STATE_ESC_PERCENT, // UTF-8 encoding sequences
        _ => {}
    }

    if e.cols_left() != 0 {
        e.flags_off(VTFL_LASTCHAR);
    }

    rc?;

    e.state.set(newstate);
    Ok(())
}

/// `wsemul_vt100_output_scs94`: designate a 94-character set.
fn wsemul_vt100_output_scs94(vt: &Vt) {
    let e = vt.e;
    let mut newstate = VT100_EMUL_STATE_NORMAL;
    let g = e.designating.get();
    let designate = |t| {
        e.flags_off(VTFL_UTF8);
        e.set_chartab_g(g, t);
    };

    match inchar(vt) {
        '%' => newstate = VT100_EMUL_STATE_SCS94_PERCENT, // probably DEC supplemental graphic
        'A' => designate(Some(Vt100Chartab::Nrc)),        // british / national
        'B' => designate(None),                           // ASCII
        // user preferred supplemental
        // XXX not really "user" preferred
        '<' => designate(Some(Vt100Chartab::Isolatin1)),
        '0' => designate(Some(Vt100Chartab::Decgraph)), // DEC special graphic
        '>' => designate(Some(Vt100Chartab::Dectech)),  // DEC tech
        _ => {}
    }

    e.state.set(newstate);
}

/// `wsemul_vt100_output_scs94_percent`.
fn wsemul_vt100_output_scs94_percent(vt: &Vt) {
    let e = vt.e;
    if inchar(vt) == '5' {
        // DEC supplemental graphic
        // XXX there are differences
        e.flags_off(VTFL_UTF8);
        e.set_chartab_g(e.designating.get(), Some(Vt100Chartab::Isolatin1));
    }

    e.state.set(VT100_EMUL_STATE_NORMAL);
}

/// `wsemul_vt100_output_scs96`: designate a 96-character set, or a national replacement
/// set.
fn wsemul_vt100_output_scs96(vt: &Vt) {
    let e = vt.e;
    let mut newstate = VT100_EMUL_STATE_NORMAL;

    let nrc = match inchar(vt) {
        '%' => {
            // probably portuguese
            newstate = VT100_EMUL_STATE_SCS96_PERCENT;
            None
        }
        'A' => {
            // ISO-latin-1 supplemental
            e.flags_off(VTFL_UTF8);
            e.set_chartab_g(e.designating.get(), Some(Vt100Chartab::Isolatin1));
            None
        }
        '4' => Some(1),        // dutch
        '5' | 'C' => Some(2),  // finnish
        'R' => Some(3),        // french
        'Q' => Some(4),        // french canadian
        'K' => Some(5),        // german
        'Y' => Some(6),        // italian
        'E' | '6' => Some(7),  // norwegian / danish
        'Z' => Some(9),        // spanish
        '7' | 'H' => Some(10), // swedish
        '=' => Some(11),       // swiss
        _ => None,
    };
    if let Some(nrc) = nrc {
        // what table ??? (an unknown one is ignored, as the default case does)
        let _ = vt100_setnrc(e, vt.eo, nrc);
    }

    e.state.set(newstate);
}

/// `wsemul_vt100_output_scs96_percent`.
fn wsemul_vt100_output_scs96_percent(vt: &Vt) {
    if inchar(vt) == '6' {
        // portuguese
        let _ = vt100_setnrc(vt.e, vt.eo, 8);
    }

    vt.e.state.set(VT100_EMUL_STATE_NORMAL);
}

/// `wsemul_vt100_output_esc_spc`: 7-bit (`F`) or 8-bit (`G`) controls, ignored.
fn wsemul_vt100_output_esc_spc(vt: &Vt) {
    vt.e.state.set(VT100_EMUL_STATE_NORMAL);
}

/// `wsemul_vt100_output_string`: a character of a string (OSC, PM, APC, DCS); kept in
/// `dcsarg` when a DCS is to be handled.
fn wsemul_vt100_output_string(vt: &Vt) {
    let e = vt.e;
    let inchar = vt.instate().inchar.get();
    let pos = e.dcspos.get();
    if let Some(dcsarg) = e.dcsarg()
        && e.dcstype.get() != 0
        && (pos as usize) < DCS_MAXLEN
        && inchar & !0xff == 0
    {
        aset(dcsarg, pos as usize, inchar as u8);
        e.dcspos.set(pos.wrapping_add(1));
    }

    e.state.set(VT100_EMUL_STATE_STRING);
}

/// `wsemul_vt100_output_string_esc`: `ESC` in a string; `ESC \` (ST) ends it.
fn wsemul_vt100_output_string_esc(vt: &Vt) {
    let e = vt.e;
    if inchar(vt) == '\\' {
        // ST complete
        wsemul_vt100_handle_dcs(e);
        e.state.set(VT100_EMUL_STATE_NORMAL);
    } else {
        e.state.set(VT100_EMUL_STATE_STRING);
    }
}

/// Collects one more digit `d` of the current argument, clamped (`-1`) once it would reach
/// `VT100_EMUL_ARG_CLAMP` (the CSI and DCS argument digit case).
fn vt100_arg_digit(e: &WsemulVt100Emuldata, d: u32) {
    let Some(a) = usize::try_from(e.nargs.get())
        .ok()
        .and_then(|n| e.args.get(n))
    else {
        return;
    };
    // Do not allow values to grow too large
    let v = a.get();
    if (0..VT100_EMUL_ARG_CLAMP / 10).contains(&v) {
        a.set(v * 10 + d as i32);
    } else {
        a.set(-1); // clamped
    }
}

/// Ends the current argument: applies the clamp and counts it (the CSI and DCS argument
/// terminator case).
fn vt100_arg_end(e: &WsemulVt100Emuldata) {
    let n = e.nargs.get();
    if let Some(a) = usize::try_from(n).ok().and_then(|n| e.args.get(n)) {
        // apply clamp
        if a.get() < 0 {
            a.set(VT100_EMUL_ARG_CLAMP);
        }
        e.nargs.set(n + 1);
    }
}

/// `wsemul_vt100_output_dcs`: the parameters and final character of a DCS.
#[allow(clippy::match_same_arms, reason = "the C keeps the cases apart")]
fn wsemul_vt100_output_dcs(vt: &Vt) {
    let e = vt.e;
    let mut newstate = VT100_EMUL_STATE_DCS;

    match inchar(vt) {
        c @ '0'..='9' => vt100_arg_digit(e, c as u32 - u32::from(b'0')), // argument digit
        ';' => vt100_arg_end(e),                                         // argument terminator
        c => {
            vt100_arg_end(e);
            newstate = VT100_EMUL_STATE_STRING;
            match c {
                '$' => newstate = VT100_EMUL_STATE_DCS_DOLLAR,
                // DECDLD soft charset; DECRQUPSS user preferred supplemental set ('u'
                // must follow - need another state); DECUDK program F6..F20: ignored
                '{' | '!' | '|' => {}
                _ => {}
            }
        }
    }

    e.state.set(newstate);
}

/// `wsemul_vt100_output_dcs_dollar`: `DCS ... $`.
#[allow(clippy::match_same_arms, reason = "the C keeps the cases apart")]
fn wsemul_vt100_output_dcs_dollar(vt: &Vt) {
    let e = vt.e;
    match inchar(vt) {
        // DECRSTS terminal state restore, DECRQSS control function request: ignored
        'p' | 'q' => {}
        't' => {
            // DECRSPS restore presentation state
            match e.arg(0) {
                0 => {} // error
                1 => {} // cursor information restore: ignored
                2 => {
                    // tab stop restore
                    e.dcspos.set(0);
                    e.dcstype.set(DCSTYPE_TABRESTORE);
                }
                _ => {}
            }
        }
        _ => {}
    }

    e.state.set(VT100_EMUL_STATE_STRING);
}

/// `wsemul_vt100_output_esc_percent`: `ESC % G` enters UTF-8 mode, `ESC % @` leaves it.
fn wsemul_vt100_output_esc_percent(vt: &Vt) {
    let e = vt.e;
    if HAVE_UTF8_SUPPORT {
        match inchar(vt) {
            'G' => {
                e.flags_on(VTFL_UTF8);
                e.instate.mbleft.set(0);
                e.kstate.mbleft.set(0);
            }
            '@' => e.flags_off(VTFL_UTF8),
            _ => {}
        }
    }
    e.state.set(VT100_EMUL_STATE_NORMAL);
}

/// `wsemul_vt100_output_esc_hash`: `ESC #`: line width and height, and the alignment
/// pattern.
fn wsemul_vt100_output_esc_hash(vt: &Vt) -> Result<(), Errno> {
    let e = vt.e;
    let (eo, was) = (vt.eo, &e.abortstate);

    match inchar(vt) {
        '5' => {
            // DECSWL single width, single height
            if HAVE_DOUBLE_WIDTH_HEIGHT
                && let Some(d) = e.dblwid()
                && e.dw.get() != 0
            {
                let (row, ncols) = (e.crow.get() as i32, e.ncols.get());
                let half = ncols / 2;
                for i in 0..half as i32 {
                    wsemulop(was, || eo.copycols(row, 2 * i, i, 1))?;
                }
                let (n, attr) = (ncols.wrapping_sub(half) as i32, e.bkgdattr.get());
                wsemulop(was, || eo.erasecols(row, half as i32, n, attr))?;
                aset(d, e.crow.get() as usize, 0);
                e.dw.set(0);
            }
        }
        '6' | '3' | '4' => {
            // DECDWL double width, single height; DECDHL double width, double height, top
            // half; DECDHL double width, double height, bottom half
            if HAVE_DOUBLE_WIDTH_HEIGHT
                && let Some(d) = e.dblwid()
                && e.dw.get() == 0
            {
                let (row, ncols, attr) = (e.crow.get() as i32, e.ncols.get(), e.bkgdattr.get());
                let half = ncols / 2;
                for i in (0..half as i32).rev() {
                    wsemulop(was, || eo.copycols(row, i, 2 * i, 1))?;
                }
                for i in 0..half as i32 {
                    wsemulop(was, || eo.erasecols(row, 2 * i + 1, 1, attr))?;
                }
                aset(d, e.crow.get() as usize, 1);
                e.dw.set(1);
                let last = (ncols >> 1).wrapping_sub(1);
                if e.ccol.get() > last {
                    e.ccol.set(last);
                }
            }
        }
        '8' => {
            // DECALN
            let attr = e.curattr.get();
            for i in 0..e.nrows.get() as i32 {
                for j in 0..e.ncols.get() as i32 {
                    wsemulop(was, || eo.putchar(i, j, u32::from(b'E'), attr))?;
                }
            }
            e.ccol.set(0);
            e.crow.set(0);
        }
        _ => {}
    }

    if e.cols_left() != 0 {
        e.flags_off(VTFL_LASTCHAR);
    }

    e.state.set(VT100_EMUL_STATE_NORMAL);
    Ok(())
}

/// `wsemul_vt100_output_csi`: the parameters, modifiers and final character of a CSI.
fn wsemul_vt100_output_csi(vt: &Vt) -> Result<(), Errno> {
    let e = vt.e;
    let mut newstate = VT100_EMUL_STATE_CSI;

    match inchar(vt) {
        c @ '0'..='9' => vt100_arg_digit(e, c as u32 - u32::from(b'0')), // argument digit
        ';' => vt100_arg_end(e),                                         // argument terminator
        c @ ('?' | '>') => e.modif1.set(c as u8),                        // DEC specific, DA query
        c @ ('!' | '"' | '$' | '&') => e.modif2.set(c as u8),
        _ => {
            // end of escape sequence
            let oargs = e.nargs.get();
            vt100_arg_end(e);
            if let Err(err) = wsemul_vt100_handle_csi(vt) {
                // undo nargs progress
                e.nargs.set(oargs);
                return Err(err);
            }
            newstate = VT100_EMUL_STATE_NORMAL;
        }
    }

    if e.cols_left() != 0 {
        e.flags_off(VTFL_LASTCHAR);
    }

    e.state.set(newstate);
    Ok(())
}

/// `wsemul_vt100_jump_scroll`: the number of lines the bytes in `data` would scroll before
/// the next escape sequence (at most one less than the scrolling region), counted on a
/// copy of the input state.
fn wsemul_vt100_jump_scroll(edp: &WsemulVt100Emuldata, data: &[u8], kernel: bool) -> u32 {
    let mut data = data;
    let mut lines: u32 = 0;
    let mut pos = edp.ccol.get();
    let tmpstate = edp.instate(kernel).clone(); // structure copy
    let ncols = edp.ncols_dw();
    let allow_utf8 = HAVE_UTF8_SUPPORT && !kernel && edp.flags.get() & VTFL_UTF8 != 0;
    let tabs = edp.tabs();

    while wsemul_getchar(&mut data, &tmpstate, allow_utf8).is_ok() {
        let mut c = tmpstate.inchar.get();
        // Only char causing a transition from VT100_EMUL_STATE_NORMAL to another state,
        // for now. Revisit this if this changes...
        if c == ASCII_ESC {
            break;
        }

        if edp.flags.get() & VTFL_DECAWM != 0 {
            match c {
                ASCII_BS => pos = pos.saturating_sub(1),
                ASCII_CR => pos = 0,
                ASCII_HT => {
                    if let Some(tabs) = tabs {
                        pos = pos.wrapping_add(1);
                        while pos < ncols.wrapping_sub(1) && aget(tabs, pos as usize) == 0 {
                            pos += 1;
                        }
                    } else {
                        pos = pos.wrapping_add(7) & !7;
                        if pos >= ncols {
                            pos = ncols.wrapping_sub(1);
                        }
                    }
                }
                _ => {
                    if !(c & !0xff == 0 && (c & 0x7f) < 0x20) {
                        let wrapped = pos >= ncols;
                        pos = pos.wrapping_add(1);
                        if wrapped {
                            pos = 0;
                            c = ASCII_LF;
                            tmpstate.inchar.set(c);
                        }
                    }
                }
            }
        }

        if matches!(c, ASCII_LF | ASCII_VT | ASCII_FF) {
            lines += 1;
            if lines >= edp.scrreg_nrows.get().wrapping_sub(1) {
                break;
            }
        }
    }

    lines
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::dev::wscons::testutil::{FakeScreen, Op, Rig, attr, descr};
    use crate::dev::wscons::wsemul::{
        WSATTR_HILIT, WSATTR_REVERSE, WSATTR_UNDERLINE, WSCOL_CYAN, WSCOL_GREEN, WSCOL_RED,
        WSSCREEN_BLINK, WSSCREEN_HILIT, WSSCREEN_REVERSE, WSSCREEN_UNDERLINE,
    };
    use std::string::String;
    use std::vec::Vec;

    const ALLCAPS: i32 =
        WSSCREEN_WSCOLORS | WSSCREEN_REVERSE | WSSCREEN_HILIT | WSSCREEN_BLINK | WSSCREEN_UNDERLINE;

    fn rig(rows: usize, cols: usize) -> Rig {
        Rig::new(&WSEMUL_VT100_OPS, rows, cols, ALLCAPS)
    }

    fn edp(r: &Rig) -> &WsemulVt100Emuldata {
        match r.cookie() {
            WsEmulCookie::Vt100(b) => b,
            _ => panic!("not a vt100 screen"),
        }
    }

    fn pos(r: &Rig) -> (u32, u32) {
        (edp(r).crow.get(), edp(r).ccol.get())
    }

    fn lines(r: &Rig) -> Vec<String> {
        let s = r.scr();
        (0..s.rows).map(|i| s.line(i)).collect()
    }

    fn region(r: &Rig) -> (u32, u32) {
        (edp(r).scrreg_startrow.get(), edp(r).scrreg_nrows.get())
    }

    #[test]
    fn text_wraps_at_the_margin() {
        let mut r = rig(3, 5);
        assert_eq!(r.out(b"abcde"), 5);
        // The last column holds the cursor until the next character (VTFL_LASTCHAR).
        assert_eq!(pos(&r), (0, 4));
        assert_ne!(edp(&r).flags.get() & VTFL_LASTCHAR, 0);
        r.out(b"fg");
        assert_eq!(lines(&r), ["abcde", "fg", ""]);
        assert_eq!(pos(&r), (1, 2));
        assert_eq!(r.scr().cursor, Some((1, 2)));
        // Without autowrap the last column is overwritten.
        r.out(b"\x1b[?7lxyzuvw");
        assert_eq!(r.scr().line(1), "fgxyw");
    }

    #[test]
    fn newlines_scroll_at_the_bottom_with_jump_scroll() {
        let mut r = rig(3, 8);
        r.out(b"one\r\ntwo\r\nthree");
        assert_eq!(lines(&r), ["one", "two", "three"]);
        // Two line feeds at the bottom: one scroll of two lines.
        r.out(b"\r\nfour\r\nfive");
        assert_eq!(lines(&r), ["three", "four", "five"]);
        assert!(r.scr().log.contains(&Op::Copyrows(2, 0, 1)));
        assert!(r.scr().log.contains(&Op::Eraserows(1, 2, 0)));
        assert_eq!(pos(&r), (2, 4));
    }

    #[test]
    fn control_characters() {
        let mut r = rig(4, 20);
        r.out(b"ab\x08c\tX\x07");
        assert_eq!(r.scr().line(0), "ac      X");
        assert_eq!(r.scr().bells, 1);
        r.out(b"\x0b1\x0c2\n3\r4");
        assert_eq!(
            lines(&r),
            ["ac      X", "         1", "          2", "4          3"]
        );
        // A tab stops at the last column.
        r.out(b"\t\t\t\t");
        assert_eq!(pos(&r), (3, 19));
        // CAN cancels an escape sequence.
        r.out(b"\r\x1b[\x18A");
        assert_eq!(r.scr().line(3), "A          3");
    }

    #[test]
    fn cursor_movement() {
        let mut r = rig(10, 40);
        r.out(b"\x1b[3;5H");
        assert_eq!(pos(&r), (2, 4));
        r.out(b"\x1b[2A\x1b[10C");
        assert_eq!(pos(&r), (0, 14));
        r.out(b"\x1b[B\x1b[100D");
        assert_eq!(pos(&r), (1, 0));
        r.out(b"\x1b[99;99f");
        assert_eq!(pos(&r), (9, 39));
        r.out(b"\x1b[7G\x1b[2d");
        assert_eq!(pos(&r), (1, 6));
        r.out(b"\x1b[H");
        assert_eq!(pos(&r), (0, 0));
        // Saved cursor: DECSC/DECRC and CSI s/u.
        r.out(b"\x1b[5;6H\x1b7\x1b[H\x1b8");
        assert_eq!(pos(&r), (4, 5));
        r.out(b"\x1b[s\x1b[H\x1b[u");
        assert_eq!(pos(&r), (4, 5));
        // RI at the top scrolls down; IND and NEL go down.
        r.out(b"\x1b[Htop\x1bM");
        assert_eq!(
            (r.scr().line(0), r.scr().line(1)),
            ("".into(), "top".into())
        );
        r.out(b"\x1bD\x1bE");
        assert_eq!(pos(&r), (2, 0));
    }

    #[test]
    fn erase_in_display_and_line() {
        let mut r = rig(4, 6);
        let fill = b"\x1b[Haaaaaa\x1b[2;1Hbbbbbb\x1b[3;1Hcccccc\x1b[4;1Hdddddd";
        r.out(fill);
        r.out(b"\x1b[2;3H\x1b[K");
        assert_eq!(lines(&r), ["aaaaaa", "bb", "cccccc", "dddddd"]);
        r.out(b"\x1b[3;3H\x1b[1K");
        assert_eq!(r.scr().line(2), "   ccc");
        r.out(b"\x1b[4;1H\x1b[2K");
        assert_eq!(r.scr().line(3), "");
        r.out(fill);
        r.out(b"\x1b[2;3H\x1b[J");
        assert_eq!(lines(&r), ["aaaaaa", "bb", "", ""]);
        r.out(fill);
        r.out(b"\x1b[2;3H\x1b[1J");
        assert_eq!(lines(&r), ["", "   bbb", "cccccc", "dddddd"]);
        r.out(b"\x1b[2J");
        assert_eq!(lines(&r), ["", "", "", ""]);
        // ECH erases in place.
        r.out(b"\x1b[Hxxxxxx\x1b[1;2H\x1b[3X");
        assert_eq!(r.scr().line(0), "x   xx");
    }

    #[test]
    fn sgr_attributes() {
        let mut r = rig(2, 20);
        r.out(b"\x1b[1;31;44mA\x1b[0mB\x1b[4;92mC\x1b[39;7mD\x1b[mE");
        let s = r.scr();
        let a = |c| s.cell(0, c).1;
        assert_eq!(
            a(0),
            attr(WSCOL_RED, WSCOL_BLUE, WSATTR_HILIT | WSATTR_WSCOLORS)
        );
        assert_eq!(a(1), 0);
        assert_eq!(
            a(2),
            attr(
                WSCOL_GREEN + 8,
                WSCOL_BLACK,
                WSATTR_UNDERLINE | WSATTR_WSCOLORS
            )
        );
        assert_eq!(
            a(3),
            attr(WSCOL_WHITE, WSCOL_BLACK, WSATTR_UNDERLINE | WSATTR_REVERSE)
        );
        assert_eq!(a(4), 0);
        // The background attribute erases in the background colour, without the flags.
        r.out(b"\x1b[1;45m\x1b[2K");
        assert_eq!(r.scr().cell(0, 0).1, attr(WSCOL_WHITE, 5, WSATTR_WSCOLORS));
    }

    #[test]
    fn sgr_replacements_on_a_poor_display() {
        // Colours but no reverse, highlight nor underline: reverse swaps the colours, bold is
        // red, underline cyan.
        let mut r = Rig::new(&WSEMUL_VT100_OPS, 2, 10, WSSCREEN_WSCOLORS);
        r.out(b"\x1b[7mR\x1b[0;1mB\x1b[0;4mU");
        assert_eq!(
            r.scr().cell(0, 0).1,
            attr(WSCOL_BLACK, WSCOL_WHITE, WSATTR_WSCOLORS)
        );
        assert_eq!(
            r.scr().cell(0, 1).1,
            attr(WSCOL_RED, WSCOL_BLACK, WSATTR_WSCOLORS)
        );
        assert_eq!(
            r.scr().cell(0, 2).1,
            attr(WSCOL_CYAN, WSCOL_BLACK, WSATTR_WSCOLORS)
        );
    }

    #[test]
    fn scrolling_region() {
        let mut r = rig(5, 4);
        r.out(b"\x1b[H0\x1b[2;1H1\x1b[3;1H2\x1b[4;1H3\x1b[5;1H4");
        // Rows 2 to 4 (1-based); the cursor homes.
        r.out(b"\x1b[2;4r");
        assert_eq!(pos(&r), (0, 0));
        assert_eq!(region(&r), (1, 3));
        r.out(b"\x1b[4;1H\nx");
        assert_eq!(lines(&r), ["0", "2", "3", "x", "4"]);
        // Reverse index at the region's top scrolls the region down.
        r.out(b"\x1b[2;1H\x1bM");
        assert_eq!(lines(&r), ["0", "", "2", "3", "4"]);
        // Origin mode: CUP is relative to the region.
        r.out(b"\x1b[?6h\x1b[1;1Hy\x1b[6n");
        assert_eq!(r.scr().line(1), "y");
        assert_eq!(r.scr().input, b"\x1b[1;2R");
        // A region smaller than two lines is refused.
        r.out(b"\x1b[3;3r");
        assert_eq!(region(&r), (1, 3));
        r.out(b"\x1b[r");
        assert_eq!(region(&r), (0, 5));
    }

    #[test]
    fn insert_and_delete_lines_and_characters() {
        let mut r = rig(4, 6);
        r.out(b"\x1b[H0\x1b[2;1H1\x1b[3;1H2\x1b[4;1H3");
        r.out(b"\x1b[2;1H\x1b[2L");
        assert_eq!(lines(&r), ["0", "", "", "1"]);
        r.out(b"\x1b[M");
        assert_eq!(lines(&r), ["0", "", "1", ""]);
        r.out(b"\x1b[Habcdef\x1b[1;2H\x1b[2@");
        assert_eq!(r.scr().line(0), "a  bcd");
        r.out(b"\x1b[3P");
        assert_eq!(r.scr().line(0), "acd");
        // Insert mode shifts the rest of the line right.
        r.out(b"\x1b[4hXY\x1b[4l");
        assert_eq!(r.scr().line(0), "aXYcd");
        // Scroll up and down (SU, SD) of the whole region.
        r.out(b"\x1b[S");
        assert_eq!(lines(&r), ["", "1", "", ""]);
        r.out(b"\x1b[2T");
        assert_eq!(lines(&r), ["", "", "", "1"]);
    }

    #[test]
    fn character_sets() {
        let mut r = rig(2, 20);
        // DEC special graphics in G0, back to ASCII.
        r.out(b"\x1b(0qx`\x1b(Bq");
        let s = r.scr();
        let row: Vec<u32> = (0..4).map(|c| s.cell(0, c).0).collect();
        assert_eq!(row, [0x2500, 0x2502, 0x25c6, u32::from(b'q')]);
        // DEC technical in G1, invoked with SO; SI returns to G0.
        r.out(b"\r\x1b)>\x0e\x7b\x0fa");
        assert_eq!(
            (r.scr().cell(0, 0).0, r.scr().cell(0, 1).0),
            (0x2190, u32::from(b'a'))
        );
        // Single shift 2 of G2 (ISO Latin-1 by default) for one character.
        r.out(b"\r\x1bNIJ");
        assert_eq!(
            (r.scr().cell(0, 0).0, r.scr().cell(0, 1).0),
            (0xc9, u32::from(b'J'))
        );
        // A national replacement set (german) in G1 replaces `[`.
        r.out(b"\r\x1b-K\x1b)A\x0e[\x0f[");
        assert_eq!(
            (r.scr().cell(0, 0).0, r.scr().cell(0, 1).0),
            (0xc4, u32::from(b'['))
        );
        // 8-bit bytes go through GR (G2): é in ISO Latin-1.
        r.out(b"\r\xe9");
        assert_eq!(r.scr().cell(0, 0).0, 0xe9);
    }

    #[test]
    fn utf8_mode() {
        let mut r = rig(2, 20);
        r.out("\x1b%Gé€😀".as_bytes());
        let s = r.scr();
        let row: Vec<u32> = (0..3).map(|c| s.cell(0, c).0).collect();
        assert_eq!(row, [0xe9, 0x20ac, 0x1f600]);
        // As in C, the bytes of a sequence a write leaves incomplete are not counted as
        // processed, although the input state took them: the tty layer sends them again, and
        // that first resend is ill-formed (dropped) before the next one draws the character.
        let euro = "€".as_bytes();
        assert_eq!(r.out(&euro[..1]), 0);
        assert_eq!(edp(&r).instate.mbleft.get(), 2);
        assert_eq!(r.out(euro), 0);
        assert_eq!(r.out(euro), 3);
        assert_eq!(r.scr().cell(0, 3).0, 0x20ac);
        // ESC % @ leaves UTF-8 mode: the bytes are Latin-1 again.
        r.out(b"\x1b%@\xc3\xa9");
        assert_eq!((r.scr().cell(0, 4).0, r.scr().cell(0, 5).0), (0xc3, 0xa9));
    }

    #[test]
    fn replies_to_the_host() {
        let mut r = rig(5, 20);
        r.out(b"\x1b[c");
        assert_eq!(r.scr().input, WSEMUL_VT_ID1);
        r.scr.lock().input.clear();
        r.out(b"\x1b[>c");
        assert_eq!(r.scr().input, WSEMUL_VT_ID2);
        r.scr.lock().input.clear();
        // CSI ? 15 n is not one the C answers.
        r.out(b"\x1b[3;7H\x1b[6n\x1b[5n\x1b[15n\x1b[?15n");
        assert_eq!(r.scr().input, b"\x1b[3;7R\x1b[0n\x1b[?13n");
    }

    #[test]
    fn tab_stops() {
        let mut r = rig(2, 30);
        r.out(b"\t");
        assert_eq!(pos(&r), (0, 8));
        // Clear all, set one at column 4, clear the one under the cursor.
        r.out(b"\x1b[3g\r\x1b[4C\x1bH\r\t");
        assert_eq!(pos(&r), (0, 4));
        r.out(b"\x1b[g\r\t");
        assert_eq!(pos(&r), (0, 29));
        // Restore stops at columns 3 and 10 (1-based) through DCS, then report them.
        r.out(b"\x1bP2$t3/10\x1b\\\r\t");
        assert_eq!(pos(&r), (0, 2));
        r.out(b"\x1b[2$w");
        assert_eq!(r.scr().input, b"\x1bP2$u3/10\x1b\\");
        // Backward tab.
        r.out(b"\x1b[20G\x1b[Z");
        assert_eq!(pos(&r), (0, 9));
    }

    #[test]
    fn double_width_alignment_and_repeat() {
        let mut r = rig(3, 8);
        r.out(b"abcd\x1b#6");
        assert_eq!(r.scr().row(0), "a b c d ");
        assert_eq!(pos(&r), (0, 3));
        r.out(b"\x1b#5");
        assert_eq!(r.scr().line(0), "abcd");
        r.out(b"\x1b#8");
        assert_eq!(lines(&r), ["EEEEEEEE", "EEEEEEEE", "EEEEEEEE"]);
        assert_eq!(pos(&r), (0, 0));
        r.out(b"\x1b[2Jx\x1b[3b");
        assert_eq!(r.scr().line(0), "xxxx");
    }

    #[test]
    fn osc_strings_are_swallowed() {
        let mut r = rig(2, 20);
        r.out(b"a\x1b]0;title\x07b\x1b]2;x\x1b\\c");
        assert_eq!(r.scr().line(0), "abc");
        assert_eq!(r.scr().bells, 0);
    }

    /// Every emulop of a run may fail once: the tty layer's retries (`out_all`) must end on
    /// the screen a run without failures draws.
    #[test]
    fn any_failed_emulop_is_resumed() {
        let data: &[u8] = b"hello\r\n\x1b[1;31mworld\x1b[0m\r\nthird\n\nx\x1b[2;3H\x1b[K\x1b[L\
        \x1b[2@ins\x1b[P\x1b[1;2r\x1b[2;1H\n\n\x1b[r\x1b[5;1H\r\n\r\n\r\nend\x1b#6!";
        let reference = {
            let mut r = rig(5, 9);
            r.out_all(data);
            let s = r.scr();
            (s.cells.clone(), pos(&r), s.cursor, s.calls)
        };
        for k in 0..reference.3 {
            let mut r = rig(5, 9);
            r.fail_at(r.scr().calls + k);
            r.out_all(data);
            let s = r.scr();
            assert_eq!(s.fail_at, None, "call {k} not reached");
            assert!(s.cells == reference.0, "screen after failing call {k}");
            assert_eq!((pos(&r), s.cursor), (reference.1, reference.2), "call {k}");
        }
    }

    #[test]
    fn console_kernel_output_and_resets() {
        crate::testutil::install();
        let scr = FakeScreen::new(3, 10);
        let d = descr(3, 10, ALLCAPS);
        let kattr = attr(WSCOL_WHITE, WSCOL_BLUE, WSATTR_WSCOLORS);
        let edp = WSEMUL_VT100_OPS.cnattach(&d, &scr, 0, 1, 0);
        // Before the real attach: no tables, no callbacks.
        assert_eq!(edp.output(&scr, None, b"k\x1b[c", true), 4);
        let again = WSEMUL_VT100_OPS.attach(true, None, &scr, 0, 0, 0);
        let Some(WsEmulCookie::Console(again)) = again else {
            panic!("the console's state");
        };
        assert!(core::ptr::addr_eq(again, &*edp));
        assert_eq!(edp.output(&scr, Some(&scr), b"\x1b(0q", false), 4);
        edp.reset(&scr, WSEMUL_CLEARCURSOR);
        assert_eq!(edp.detach(), (1, 4));
        {
            let s = scr.lock();
            // Kernel output is drawn with the kernel attribute and ignores escapes.
            assert!(s.log.contains(&Op::Putchar(1, 0, u32::from(b'k'), kattr)));
            assert!(s.log.contains(&Op::Putchar(1, 1, u32::from(b'['), kattr)));
            assert!(s.input.is_empty());
            // After attach the tables exist: DEC graphics work.
            assert!(s.log.contains(&Op::Putchar(1, 3, 0x2500, 0)));
            assert_eq!(s.cursor, None);
        }
        // After detach the console's tables read as NULL again: no DEC graphics.
        let edp = WSEMUL_VT100_OPS.cnattach(&d, &scr, 0, 2, 0);
        assert_eq!(edp.output(&scr, None, b"\x1b(0q", false), 4);
        assert!(
            scr.lock()
                .log
                .contains(&Op::Putchar(2, 0, u32::from(b'q'), 0))
        );
        let mut r = rig(2, 4);
        r.out(b"ab");
        r.cookie().reset(&r.scr, WSEMUL_CLEARSCREEN);
        assert_eq!(
            (lines(&r), pos(&r), r.scr().cursor),
            (std::vec!["".into(), "".into()], (0, 0), Some((0, 0)))
        );
    }

    #[test]
    fn a_failed_allocation_fails_the_attach() {
        crate::testutil::install();
        let scr = FakeScreen::new(2, 4);
        let d = descr(2, 4, ALLCAPS);
        assert!(
            WSEMUL_VT100_OPS
                .attach(false, None, &scr, 0, 0, 0)
                .is_none()
        );
        crate::testutil::fail_pages(0, 1);
        let failed = WSEMUL_VT100_OPS.attach(false, Some(&d), &scr, 0, 0, 0);
        crate::testutil::fail_pages(0, 0);
        assert!(failed.is_none());
        // A table that cannot be allocated is absent, as the C's NULL: without `tabs` a tab
        // goes to the next multiple of 8.
        crate::testutil::fail_pages(1, 1);
        let mut r = Rig::new(&WSEMUL_VT100_OPS, 2, 20, ALLCAPS);
        crate::testutil::fail_pages(0, 0);
        assert!(edp(&r).tabs().is_none() && edp(&r).dblwid().is_some());
        r.out(b"ab\t");
        assert_eq!(pos(&r), (0, 8));
    }

    #[test]
    fn region_and_column_helpers() {
        crate::testutil::install();
        let scr = FakeScreen::new(25, 80);
        let r = Rig::on(&WSEMUL_VT100_OPS, scr, ALLCAPS);
        let e = edp(&r);
        e.scrreg_startrow.set(5);
        e.scrreg_nrows.set(10);
        e.crow.set(2);
        assert_eq!((e.rows_above(), e.rows_below()), (-3, 12));
        e.crow.set(14);
        assert_eq!((e.rows_above(), e.rows_below()), (9, 0));
        e.ccol.set(79);
        assert_eq!(e.cols_left(), 0);
        aset(e.dblwid().unwrap(), 14, 1);
        e.check_dw();
        assert_eq!(
            (e.dw.get(), e.ccol.get(), e.ncols_dw(), e.cols_left()),
            (1, 39, 40, 0)
        );
        assert_eq!(e.copycols_args(1, 2, 3), (14, 2, 4, 6));
        e.args[0].set(0);
        e.args[1].set(7);
        assert_eq!((e.def1_arg(0), e.defx_arg(0, 9), e.def1_arg(1)), (1, 9, 7));
        // Indexes past the tables read 0 and write nothing.
        let t = e.tabs().unwrap();
        aset(t, 1000, 1);
        assert_eq!(aget(t, 1000), 0);
        afill(t, 75, 100, 1);
        assert_eq!((aget(t, 74), aget(t, 75), aget(t, 79)), (0, 1, 1));
        amove(t, 72, 78, 100);
        assert_eq!((aget(t, 78), aget(t, 79)), (1, 0));
    }

    /// Every constant against `<dev/wscons/wsemul_vt100var.h>`.
    #[test]
    #[ignore = "needs OPENBSD_SRC"]
    fn constants_match_the_c_header() {
        let defs = crate::reftest::defines("sys/dev/wscons/wsemul_vt100var.h");
        crate::reftest::assert_defines!(defs;
            VT100_EMUL_NARGS, VT100_EMUL_ARG_CLAMP, VTFL_LASTCHAR, VTFL_INSERTMODE,
            VTFL_APPLKEYPAD, VTFL_APPLCURSOR, VTFL_DECOM, VTFL_DECAWM, VTFL_CURSORON,
            VTFL_NATCHARSET, VTFL_SAVEDCURS, VTFL_UTF8, DCS_MAXLEN, DCSTYPE_TABRESTORE,
        );
        assert_eq!(defs["WSEMUL_VT_ID1"], "\"\\033[?62;6c\"");
        assert_eq!(defs["WSEMUL_VT_ID2"], "\"\\033[>24;20;0c\"");
    }
}
/* </TESTS> */

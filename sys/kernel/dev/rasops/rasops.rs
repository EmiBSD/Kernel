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
 * Copyright (c) 1999 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Andrew Doran.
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
 * THIS SOFTWARE IS PROVIDED BY THE NETBSD FOUNDATION, INC. AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE FOUNDATION OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! rasops, the raster operations of a frame buffer text console: OpenBSD
//! `sys/dev/rasops/rasops.c` (the generic operations, the configuration, the rotation, the
//! virtual screens, the write-only console, the fonts and the claim list), in the kernel.
//!
//! Upstream: sys/dev/rasops/rasops.c @ 3ce1f3f79392
//! Upstream: sys/dev/rasops/rasops.h @ 3ce1f3f79392
//! LZ: sys/dev/rasops/rasops.rs@e8249449d905
//!
//! A display driver fills a [`RasopsCfg`] (the caller's half of `struct rasops_info`) and
//! hands it, its [`FrameBuf`] and a `&'static` [`RasopsInfo`] to [`rasops_init`]. Without
//! `RI_VCONS` the info itself is the one screen's [`WsEmulOps`] (the C's cookie `ri`); with
//! it, every screen is a [`ScreenHandle`] ([`rasops_alloc_screen`], and the first one
//! `rasops_init` returns), and the display's `free_screen`, `show_screen`, `load_font`,
//! `list_font`, `scrollback` and `getchar` are [`rasops_free_screen`] and its siblings.
//! The displays (simplefb, viogpu) draw with it since the flip (N7.9ac4), which deleted
//! `bsd`'s copy; each depth's `putchar` (and 1 bit's column operations) is its own module
//! (`rasops1` to `rasops32`, `rasops_bitops`, `rasops_masks`).
//!
//! ## Deviations
//! - `RI_BSWAP` is not honoured (`NRASOPS_BSWAP` is 0 in arm64's configuration, as LZ's).
//! - At 24 bits the erases fill a pixel's three bytes (`rasops24::rasops24_fill`): the C's
//!   fill 32-bit words of the colour map's entry, a period of four bytes (OPENBSD_BUGS 107);
//!   centred, the full clear's pixels are in step with the cells' where `ri_bits` is not on
//!   a pixel of the line (OPENBSD_BUGS 108).
//! - `RASOPS_CLIPPING` is on: every operation clips its arguments to the screen with the C's
//!   own formulas (computed in 64 bits), as the [`WsEmulOps`] contract asks, the virtual
//!   screens' and the write-only console's too, which the C never clips
//!   (`docs/OPENBSD_BUGS.md` 84 to 86); `rasops_do_cursor` checks the cursor's cell again
//!   where it draws it, since a racing `rasops_cursor` may have stored another since its
//!   caller checked (row 84). `DEBUG`'s alignment checks stay off, as in the C.
//! - The rotated operations: the underline is a whole pixel at every depth, the bits of its
//!   pixel in their byte below 8 bits (the C stores 16 bits whatever the depth,
//!   OPENBSD_BUGS 83); `rasops_copychar` follows the rotation
//!   (the C maps every cell as `RI_ROTATE_CW`'s, OPENBSD_BUGS 87); a font rotated one way is
//!   not reused for the other (OPENBSD_BUGS 88); with both `RI_ROTATE_CW` and
//!   `RI_ROTATE_CCW` set the font is turned clockwise, as the cells, the cursor and the
//!   underline are (the C turns the font counter-clockwise, OPENBSD_BUGS 89; no driver of
//!   OpenBSD's sets both).
//! - [`rasops_init`] takes the frame buffer once: a second `rasops_init` of the same info is
//!   refused (`EBUSY`), and a failed one keeps it; a new geometry is [`rasops_reconfig`]'s,
//!   which keeps it. No arm64 driver initialises an info twice (simplefb's console has an
//!   info of its own); amd64's efifb does, three times on its console's, the second on the
//!   frame buffer mapped again (`efifb.c:385`, `:414`, `:212`), which N10 re-expresses when
//!   efifb moves (`docs/ROADMAP.md`, N10). A font height of 0 is refused (`EINVAL`) where the
//!   C divides by it, and a reconfiguration with no font (`EINVAL`) where the C reads `NULL`.
//! - [`rasops_getchar`] answers `EINVAL` where the C answers 1 (no screen shown), and for a
//!   cell off the screen, which the C reads unchecked; only the selection code reads it, and
//!   no error reaches userland.
//! - `erasecols` chooses its access widths by the offset in the frame buffer, not by the
//!   address: the same for every frame buffer whose mapping starts on a word (all of them).
//! - [`rasops_claim_framebuffer`] takes no device (the C records `rf_dev` and never reads
//!   it); `ri_hw` is gone (a driver keeps its own state).
//! - A screen's store is freed with its last handle (the wsdisplay's, after `free_screen`, or
//!   the switch state's while it is shown), not by `free_screen`: freeing the screen shown
//!   leaves it drawn, never a store the C has freed under `ri_bs`.
//!
//! ## Redesign
//! - N7.9ac2: `struct rasops_info`'s `Cell`s and raw pointers are [`RasopsInfo`]'s relaxed
//!   atomics (a console write from any context barges in as in the C, and never tears a
//!   word); the caller's half comes in through [`RasopsCfg`], the geometry goes out through
//!   [`RasopsInfo::geometry`], [`RasopsInfo::descr`] (LZ's `fill_descr`) and the getters.
//!   `ri_bits` is an offset into the [`FrameBuf`] the info owns (`ri_origbits` is its start),
//!   and every pixel is a `FrameBuf` access, checked against the mapping (LZ's `fb_w32`..
//!   `fb_r8` and `slow_bcopy` are gone): `copyrows` is one `copy`, `eraserows` one `fill`.
//! - The function tables the C fills per configuration (`ri_ops`, `ri_real_ops`,
//!   `ri_do_cursor` and the saved `ri_putchar`..`ri_pack_attr`) are a closed table: a [`Mode`]
//!   word (the depth, mono, the rotation, the write-only cursor and operations) that
//!   `rasops_reconfig` and `rasops_init` write, read once per operation and passed down, and
//!   a `match` (`docs/IDIOMS.md`). The virtual screens' operations are a type of their own,
//!   [`ScreenHandle`], whose `WsEmulOps` the display's screens hold.
//! - The cookies (`void *` cast back to `rasops_info` or `rasops_screen`) are gone: a driver
//!   takes its screen back from the `&dyn WsEmulOps` the display passes by `Any` (a screen
//!   of another driver, or of another info, is not taken).
//! - `ri_bs` and `rs_bs` are [`Cells`]: a write-only console's store is the driver's `static`
//!   cells, a screen's an `MArray<AtomicU64>` it owns (`cells.rs`).
//! - `ri_screens` was only inserted into and removed from: it is its count. `ri_active`,
//!   `ri_switchcookie` and the switch callback are one `Mutexed` state, which holds the
//!   shown screen alive. Locks against the C, which takes none: `show_screen` 1 (and
//!   `doswitch`'s when it switches at once), `doswitch` 1, `getchar` 1; none on a draw, none
//!   in `alloc_screen` or `free_screen` (the count is an atomic); `rasops_init` with
//!   `RI_VCONS` 1, once per attach, to make its first screen the shown one (the state is
//!   written only under its lock, at `IPL_HIGH` as for every taker, since the debugger's
//!   console switch may read it at any level).
//! - `ri_switchtask` is set once, with [`Task::set_ref`] on the `&'static` info.
//! - `rotatedfonts` and `rasops_framebuffers` are `Mutexed` lists of entries allocated
//!   before the lock (the C's `malloc(M_WAITOK)` of an entry) and kept for ever, as the C's;
//!   their walks are the C's, O(n). The C walks and grows them under the kernel lock that
//!   autoconf (match, attach) and the early console hold, which safe Rust cannot see; their
//!   `IPL_NONE` mutexes are taken at match and attach only, never on a draw:
//!   `rasops_rotate_font` 1 on a hit and 2 on a miss (the walk, then the insert after
//!   `wsfont_rotate` and the allocation, which may sleep and so run unlocked; two racing
//!   misses would rotate the font twice and keep both, where the kernel lock leaves one),
//!   `rasops_claim_framebuffer` 1, `rasops_check_framebuffer` 1.
//! - A glyph is read through [`Glyph`] (LZ's `glyph`): its index bounded to the font, its
//!   rows at the font's stride, a byte outside the font's data read as 0.
//! - N7.9ac3: every depth draws. The C's choice of `putchar` by depth and width
//!   (`rasopsN_init`) is the depth's arm of [`RasopsInfo::depth_putchar`], and `rasops1_init`'s
//!   choice of the bit operations for the columns and the cursor one more bit of the
//!   [`Mode`] word, read by the same `match`es. The cursor's cell is checked and turned in one
//!   place ([`RasopsInfo::cursor_cell`]) for rasops's cursor and the bit operations'. At 24
//!   bits the erases fill through `rasops24::rasops24_fill` (whole pixels), every other
//!   depth's with the C's words.

use alloc::boxed::Box;
use core::any::Any;
use core::pin::Pin;
use core::ptr;
use core::sync::atomic::Ordering::Relaxed;
use core::sync::atomic::{
    AtomicBool, AtomicI32, AtomicU8, AtomicU16, AtomicU32, AtomicU64, AtomicUsize,
};

use hal::cpu::intr::{IPL_HIGH, IPL_NONE, splhigh};
use hal::dev::fb::{FbRows, FrameBuf};
use hal::ds::link::Link;
use hal::ds::list::{List, ListEntry};
use hal::mem::malloc::{M_NOWAIT, M_WAITOK, MArc, MArray, MBox};
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::{Paddr, Psize};
use sysdefs::dev::wscons::io::{
    WSDISPLAY_FONTENC_ISO, WSDISPLAY_FONTORDER_KNOWN, WSDISPLAY_FONTORDER_L2R, WSSCREEN_NAME_SIZE,
    WsdisplayFont,
};

use crate::assert::kpanic;
use crate::base::prf::printf;
use crate::base::task::{SYSTQ, Task, task_add};
use crate::dev::device::M_DEVBUF;
use crate::dev::rasops::cells::{Cells, pack, unpack};
use crate::dev::rasops::rasops1::{
    rasops1_copycols, rasops1_do_cursor, rasops1_erasecols, rasops1_init, rasops1_putchar,
};
use crate::dev::rasops::rasops4::{rasops4_init, rasops4_putchar};
use crate::dev::rasops::rasops8::rasops8_putchar;
use crate::dev::rasops::rasops15::{rasops15_init, rasops15_putchar};
use crate::dev::rasops::rasops24::{rasops24_fill, rasops24_init, rasops24_putchar};
use crate::dev::rasops::rasops32::{rasops32_init, rasops32_putchar};
use crate::dev::wscons::wsdisplay::{
    NewScreen, WS_DEFAULT_BG, WS_DEFAULT_FG, WsSwitchCb, WsdisplayCharcell,
};
use crate::dev::wscons::wsemul::{
    WSATTR_BLINK, WSATTR_HILIT, WSATTR_REVERSE, WSATTR_UNDERLINE, WSATTR_WSCOLORS, WSSCREEN_HILIT,
    WSSCREEN_REVERSE, WSSCREEN_UNDERLINE, WSSCREEN_WSCOLORS, WsEmulOps, WsscreenDescr,
};
use crate::dev::wsfont::wsfont::{
    WsFont, wsfont_add, wsfont_enum, wsfont_find, wsfont_init, wsfont_lock, wsfont_map_unichar,
    wsfont_rotate, wsfont_unlock,
};

/// `RI_FULLCLEAR`: `eraserows` of the whole screen clears the margins too.
pub const RI_FULLCLEAR: i32 = 0x0001;
/// `RI_FORCEMONO`: monochrome output even when the depth has colours.
pub const RI_FORCEMONO: i32 = 0x0002;
/// `RI_BSWAP`: the frame buffer's pixels are byte-swapped (not honoured, see Deviations).
pub const RI_BSWAP: i32 = 0x0004;
/// `RI_CURSOR`: the cursor is drawn.
pub const RI_CURSOR: i32 = 0x0008;
/// `RI_CLEAR`: clear the whole frame buffer when configured.
pub const RI_CLEAR: i32 = 0x0010;
/// `RI_CLEARMARGINS`: clear the margins around the text area when configured.
pub const RI_CLEARMARGINS: i32 = 0x0020;
/// `RI_CENTER`: center the text area on the frame buffer.
pub const RI_CENTER: i32 = 0x0040;
/// `RI_CURSORCLIP`: the cursor is off the screen.
pub const RI_CURSORCLIP: i32 = 0x0080;
/// `RI_ROTATE_CW`: the display is turned a quarter clockwise.
pub const RI_ROTATE_CW: i32 = 0x0100;
/// `RI_ROTATE_CCW`: the display is turned a quarter counter-clockwise.
pub const RI_ROTATE_CCW: i32 = 0x0200;
/// `RI_CFGDONE`: `rasops_reconfig` has configured the info.
pub const RI_CFGDONE: i32 = 0x0400;
/// `RI_VCONS`: virtual screens, each with its own store of cells.
pub const RI_VCONS: i32 = 0x0800;
/// `RI_WRONLY`: the frame buffer is never read; the cells' store redraws it.
pub const RI_WRONLY: i32 = 0x1000;

/// `RS_SCROLLBACK_SCREENS`: the screens of scrollback each virtual screen keeps.
const RS_SCROLLBACK_SCREENS: usize = 5;

/// `NORMAL_BLACK` .. `NORMAL_WHITE`: the ANSI colours (R, G, B).
const NORMAL: [u32; 8] = [
    0x000000, 0x7f0000, 0x007f00, 0x7f7f00, 0x00007f, 0x7f007f, 0x007f7f, 0xc7c7c7,
];
/// `HILITE_BLACK` .. `HILITE_WHITE`: their highlighted colours.
const HILITE: [u32; 8] = [
    0x7f7f7f, 0xff0000, 0x00ff00, 0xffff00, 0x0000ff, 0xff00ff, 0x00ffff, 0xffffff,
];

/// The [`Mode`] word's bits: the depth's code in the low three ([`Depth::code`]).
const MODE_DEPTH: u16 = 0x7;
/// The monochrome attributes (`rasops_pack_mattr`).
const MODE_MONO: u16 = 0x8;
/// `RI_ROTATE_CW`'s operations.
const MODE_CW: u16 = 0x10;
/// `RI_ROTATE_CCW`'s operations.
const MODE_CCW: u16 = 0x20;
/// `ri_do_cursor` is `rasops_wronly_do_cursor` (`RI_VCONS`, or `RI_WRONLY` with a store).
const MODE_WRONLY_CURSOR: u16 = 0x40;
/// `ri_ops` holds the write-only operations (`RI_WRONLY` with a store, no `RI_VCONS`).
const MODE_WRONLY_OPS: u16 = 0x80;
/// The depth's bit operations draw the columns and the cursor (`rasops1_init`'s choice for a
/// font whose width is not a multiple of 8).
const MODE_BITOPS: u16 = 0x100;

/// A pixel layout rasops draws (`ri_depth`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Depth {
    /// 1 bit a pixel.
    D1,
    /// 4 bits a pixel.
    D4,
    /// 8 bits a pixel.
    D8,
    /// 15 bits in 16.
    D15,
    /// 16 bits a pixel.
    D16,
    /// 24 bits a pixel.
    D24,
    /// 32 bits a pixel.
    D32,
}

impl Depth {
    /// The layout of `ri_depth`, `None` for a depth rasops has no code for.
    pub const fn of(depth: i32) -> Option<Depth> {
        match depth {
            1 => Some(Depth::D1),
            4 => Some(Depth::D4),
            8 => Some(Depth::D8),
            15 => Some(Depth::D15),
            16 => Some(Depth::D16),
            24 => Some(Depth::D24),
            32 => Some(Depth::D32),
            _ => None,
        }
    }

    /// Its code in the [`Mode`] word (0 is none).
    const fn code(self) -> u16 {
        match self {
            Depth::D1 => 1,
            Depth::D4 => 2,
            Depth::D8 => 3,
            Depth::D15 => 4,
            Depth::D16 => 5,
            Depth::D24 => 6,
            Depth::D32 => 7,
        }
    }

    /// The layout of a [`Mode`] code.
    const fn from_code(c: u16) -> Option<Depth> {
        match c {
            1 => Some(Depth::D1),
            2 => Some(Depth::D4),
            3 => Some(Depth::D8),
            4 => Some(Depth::D15),
            5 => Some(Depth::D16),
            6 => Some(Depth::D24),
            7 => Some(Depth::D32),
            _ => None,
        }
    }
}

/// How the display is turned (`RI_ROTATE_CW` wins over `RI_ROTATE_CCW`, as in the C).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Rot {
    /// Not turned.
    None,
    /// A quarter clockwise.
    Cw,
    /// A quarter counter-clockwise.
    Ccw,
}

/// The operations an info draws with, as the configuration chose them: the C's `ri_ops`,
/// `ri_real_ops`, `ri_do_cursor` and the saved `ri_putchar`..`ri_pack_attr`, read once per
/// operation from the info's mode word and passed down.
#[derive(Clone, Copy, Debug)]
pub(super) struct Mode {
    /// The depth's `putchar` (`None` before a configuration succeeds).
    pub(super) depth: Option<Depth>,
    /// `rasops_pack_mattr` rather than `rasops_pack_cattr`.
    mono: bool,
    /// The rotated operations.
    pub(super) rot: Rot,
    /// `rasops_wronly_do_cursor` rather than `rasops_do_cursor`.
    wronly_cursor: bool,
    /// The write-only operations.
    wronly_ops: bool,
    /// Whose column operations and cursor: rasops's or the bit operations'.
    pub(super) cols: ColOps,
}

/// The family of a mode's `erasecols`, `copycols` and `do_cursor`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ColOps {
    /// rasops's own, a pixel at least a byte.
    Pixels,
    /// `rasops1_erasecols`, `rasops1_copycols` and `rasops1_do_cursor` (`rasops_bitops.h`),
    /// for the 1-bit depth whose font width is not a multiple of 8.
    Bits,
}

impl Mode {
    /// The mode of a word.
    const fn of(bits: u16) -> Mode {
        Mode {
            depth: Depth::from_code(bits & MODE_DEPTH),
            mono: bits & MODE_MONO != 0,
            rot: if bits & MODE_CW != 0 {
                Rot::Cw
            } else if bits & MODE_CCW != 0 {
                Rot::Ccw
            } else {
                Rot::None
            },
            wronly_cursor: bits & MODE_WRONLY_CURSOR != 0,
            wronly_ops: bits & MODE_WRONLY_OPS != 0,
            cols: if bits & MODE_BITOPS != 0 {
                ColOps::Bits
            } else {
                ColOps::Pixels
            },
        }
    }
}

/// `ri_updatecursor`: a driver's hook, called with the info after each cursor move.
pub struct UpdateCursor(pub fn(&RasopsInfo));

/// What a driver fills in before [`rasops_init`]: the caller's half of `struct rasops_info`.
#[derive(Clone, Copy, Default)]
pub struct RasopsCfg {
    /// `ri_depth`: bits a pixel.
    pub depth: i32,
    /// `ri_width`: pixels a line.
    pub width: i32,
    /// `ri_height`: lines.
    pub height: i32,
    /// `ri_stride`: bytes from a line to the next.
    pub stride: i32,
    /// `ri_flg`: `RI_*`.
    pub flg: i32,
    /// `ri_rnum`: bits of red (0: the depth's default).
    pub rnum: u8,
    /// `ri_gnum`: bits of green.
    pub gnum: u8,
    /// `ri_bnum`: bits of blue.
    pub bnum: u8,
    /// `ri_rpos`: the lowest bit of red.
    pub rpos: u8,
    /// `ri_gpos`: the lowest bit of green.
    pub gpos: u8,
    /// `ri_bpos`: the lowest bit of blue.
    pub bpos: u8,
    /// `ri_font`: the driver's own font (`None`: rasops picks one from wsfont).
    pub font: Option<&'static WsFont>,
    /// `ri_wsfcookie` with the driver's own `font`: the wsfont cookie it locked that font
    /// with, or -1 when the font is not wsfont's (`rasops.h`); kept as given, and unlocked
    /// when `WSDISPLAYIO_USEFONT` replaces the font. Ignored without `font`.
    pub wsfcookie: i32,
    /// `ri_bs`: the write-only console's store of `ri_rows * ri_cols` cells.
    pub bs: Option<&'static [AtomicU64]>,
}

/// A copy of an info's geometry, as `rasops_reconfig` computed it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RasopsGeom {
    /// `ri_depth`.
    pub depth: i32,
    /// `ri_width`.
    pub width: i32,
    /// `ri_height`.
    pub height: i32,
    /// `ri_stride`.
    pub stride: i32,
    /// `ri_flg`, with `RI_CURSOR` and `RI_CURSORCLIP`.
    pub flg: i32,
    /// `ri_rnum`, `ri_gnum`, `ri_bnum`.
    pub num: [u8; 3],
    /// `ri_rpos`, `ri_gpos`, `ri_bpos`.
    pub pos: [u8; 3],
    /// `ri_emuwidth`.
    pub emuwidth: i32,
    /// `ri_emuheight`.
    pub emuheight: i32,
    /// `ri_emustride`.
    pub emustride: i32,
    /// `ri_rows`.
    pub rows: i32,
    /// `ri_cols`.
    pub cols: i32,
    /// `ri_delta`.
    pub delta: i32,
    /// `ri_pelbytes`.
    pub pelbytes: i32,
    /// `ri_fontscale`.
    pub fontscale: i32,
    /// `ri_xscale`.
    pub xscale: i32,
    /// `ri_yscale`.
    pub yscale: i32,
    /// `ri_xorigin`.
    pub xorigin: i32,
    /// `ri_yorigin`.
    pub yorigin: i32,
    /// `ri_bits - ri_origbits`: the text area's first byte in the frame buffer.
    pub bits: usize,
    /// `ri_caps`.
    pub caps: i32,
    /// `ri_crow`.
    pub crow: i32,
    /// `ri_ccol`.
    pub ccol: i32,
}

/// `ri_active`, `ri_switchcookie` and `ri_switchcb`: the screen shown and the switch under
/// way.
struct Switch {
    /// `ri_active`.
    active: Option<MArc<RasopsScreen>>,
    /// `ri_switchcookie`: the screen `show_screen` asked for.
    target: Option<MArc<RasopsScreen>>,
    /// `ri_switchcb` with `ri_switchcbarg`.
    cb: Option<WsSwitchCb>,
}

/// `struct rasops_info`: a frame buffer's text console. The caller's fields come in through
/// [`RasopsCfg`]; the rest are `rasops_reconfig`'s and `rasops_init`'s. Every field is a
/// relaxed atomic or set once: the console draws from any context, with no lock, as the C.
pub struct RasopsInfo {
    /// `ri_depth`.
    pub(super) ri_depth: AtomicI32,
    /// `ri_width`.
    pub(super) ri_width: AtomicI32,
    /// `ri_height`.
    pub(super) ri_height: AtomicI32,
    /// `ri_stride`.
    pub(super) ri_stride: AtomicI32,
    /// `ri_flg` without `RI_CURSOR` and `RI_CURSORCLIP`.
    pub(super) ri_flg: AtomicI32,
    /// `ri_flg`'s `RI_CURSOR` and `RI_CURSORCLIP`, which `rasops_cursor` writes.
    curflg: AtomicI32,
    /// `ri_rnum`.
    pub(super) ri_rnum: AtomicU8,
    /// `ri_gnum`.
    pub(super) ri_gnum: AtomicU8,
    /// `ri_bnum`.
    pub(super) ri_bnum: AtomicU8,
    /// `ri_rpos`.
    pub(super) ri_rpos: AtomicU8,
    /// `ri_gpos`.
    pub(super) ri_gpos: AtomicU8,
    /// `ri_bpos`.
    pub(super) ri_bpos: AtomicU8,
    /// `ri_emuwidth`.
    pub(super) ri_emuwidth: AtomicI32,
    /// `ri_emuheight`.
    pub(super) ri_emuheight: AtomicI32,
    /// `ri_emustride`.
    pub(super) ri_emustride: AtomicI32,
    /// `ri_rows`.
    pub(super) ri_rows: AtomicI32,
    /// `ri_cols`.
    pub(super) ri_cols: AtomicI32,
    /// `ri_delta`.
    pub(super) ri_delta: AtomicI32,
    /// `ri_pelbytes`.
    pub(super) ri_pelbytes: AtomicI32,
    /// `ri_fontscale`.
    pub(super) ri_fontscale: AtomicI32,
    /// `ri_xscale`.
    pub(super) ri_xscale: AtomicI32,
    /// `ri_yscale`.
    pub(super) ri_yscale: AtomicI32,
    /// `ri_xorigin`.
    pub(super) ri_xorigin: AtomicI32,
    /// `ri_yorigin`.
    pub(super) ri_yorigin: AtomicI32,
    /// `ri_bits` as an offset from `ri_origbits`, the frame buffer's first byte.
    pub(super) ri_bits: AtomicUsize,
    /// `ri_crow`.
    pub(super) ri_crow: AtomicI32,
    /// `ri_ccol`.
    pub(super) ri_ccol: AtomicI32,
    /// `ri_caps`.
    pub(super) ri_caps: AtomicI32,
    /// `ri_wsfcookie`: the font's wsfont cookie (the driver's own font's, -1 if not wsfont's).
    pub(super) ri_wsfcookie: AtomicI32,
    /// `ri_devcmap`: the pixel value of each colour index.
    pub(super) ri_devcmap: [AtomicU32; 16],
    /// The [`Mode`] word.
    mode: AtomicU16,
    /// `ri_font`.
    pub(super) ri_font: Link<WsFont>,
    /// `ri_bits`'s mapping: the frame buffer, set by the first `rasops_init`.
    fb: OnceStatic<FrameBuf>,
    /// `ri_bs` of a write-only console: the driver's store.
    ri_bs: OnceStatic<&'static [AtomicU64]>,
    /// `ri_updatecursor`.
    ri_updatecursor: Link<UpdateCursor>,
    /// `ri_nscreens`.
    ri_nscreens: AtomicI32,
    /// `ri_active`, `ri_switchcookie`, `ri_switchcb`: taken by a switch and `getchar` (and the
    /// console's switch for the debugger, at any level).
    sw: Mutexed<Switch>,
    /// `ri_switchtask`: `rasops_doswitch` on the system queue.
    ri_switchtask: Task,
}

impl RasopsInfo {
    /// An info that `rasops_init` has not seen (all zero, a `static struct rasops_info`).
    pub const fn new() -> Self {
        Self {
            ri_depth: AtomicI32::new(0),
            ri_width: AtomicI32::new(0),
            ri_height: AtomicI32::new(0),
            ri_stride: AtomicI32::new(0),
            ri_flg: AtomicI32::new(0),
            curflg: AtomicI32::new(0),
            ri_rnum: AtomicU8::new(0),
            ri_gnum: AtomicU8::new(0),
            ri_bnum: AtomicU8::new(0),
            ri_rpos: AtomicU8::new(0),
            ri_gpos: AtomicU8::new(0),
            ri_bpos: AtomicU8::new(0),
            ri_emuwidth: AtomicI32::new(0),
            ri_emuheight: AtomicI32::new(0),
            ri_emustride: AtomicI32::new(0),
            ri_rows: AtomicI32::new(0),
            ri_cols: AtomicI32::new(0),
            ri_delta: AtomicI32::new(0),
            ri_pelbytes: AtomicI32::new(0),
            ri_fontscale: AtomicI32::new(0),
            ri_xscale: AtomicI32::new(0),
            ri_yscale: AtomicI32::new(0),
            ri_xorigin: AtomicI32::new(0),
            ri_yorigin: AtomicI32::new(0),
            ri_bits: AtomicUsize::new(0),
            ri_crow: AtomicI32::new(0),
            ri_ccol: AtomicI32::new(0),
            ri_caps: AtomicI32::new(0),
            ri_wsfcookie: AtomicI32::new(0),
            ri_devcmap: [const { AtomicU32::new(0) }; 16],
            mode: AtomicU16::new(0),
            ri_font: Link::new(),
            fb: OnceStatic::new(),
            ri_bs: OnceStatic::new(),
            ri_updatecursor: Link::new(),
            ri_nscreens: AtomicI32::new(0),
            sw: Mutexed::new(
                IPL_HIGH,
                Switch {
                    active: None,
                    target: None,
                    cb: None,
                },
            ),
            ri_switchtask: Task::unset(),
        }
    }

    /// The caller's fields of `cfg`, stored.
    fn store_cfg(&self, cfg: &RasopsCfg) {
        self.ri_depth.store(cfg.depth, Relaxed);
        self.ri_width.store(cfg.width, Relaxed);
        self.ri_height.store(cfg.height, Relaxed);
        self.ri_stride.store(cfg.stride, Relaxed);
        self.ri_flg
            .store(cfg.flg & !(RI_CURSOR | RI_CURSORCLIP), Relaxed);
        self.ri_rnum.store(cfg.rnum, Relaxed);
        self.ri_gnum.store(cfg.gnum, Relaxed);
        self.ri_bnum.store(cfg.bnum, Relaxed);
        self.ri_rpos.store(cfg.rpos, Relaxed);
        self.ri_gpos.store(cfg.gpos, Relaxed);
        self.ri_bpos.store(cfg.bpos, Relaxed);
    }

    /// The operations it draws with now.
    pub(super) fn mode(&self) -> Mode {
        Mode::of(self.mode.load(Relaxed))
    }

    /// A copy of its geometry.
    pub fn geometry(&self) -> RasopsGeom {
        RasopsGeom {
            depth: self.ri_depth.load(Relaxed),
            width: self.ri_width.load(Relaxed),
            height: self.ri_height.load(Relaxed),
            stride: self.ri_stride.load(Relaxed),
            flg: self.ri_flg.load(Relaxed) | self.curflg.load(Relaxed),
            num: [
                self.ri_rnum.load(Relaxed),
                self.ri_gnum.load(Relaxed),
                self.ri_bnum.load(Relaxed),
            ],
            pos: [
                self.ri_rpos.load(Relaxed),
                self.ri_gpos.load(Relaxed),
                self.ri_bpos.load(Relaxed),
            ],
            emuwidth: self.ri_emuwidth.load(Relaxed),
            emuheight: self.ri_emuheight.load(Relaxed),
            emustride: self.ri_emustride.load(Relaxed),
            rows: self.ri_rows.load(Relaxed),
            cols: self.ri_cols.load(Relaxed),
            delta: self.ri_delta.load(Relaxed),
            pelbytes: self.ri_pelbytes.load(Relaxed),
            fontscale: self.ri_fontscale.load(Relaxed),
            xscale: self.ri_xscale.load(Relaxed),
            yscale: self.ri_yscale.load(Relaxed),
            xorigin: self.ri_xorigin.load(Relaxed),
            yorigin: self.ri_yorigin.load(Relaxed),
            bits: self.ri_bits.load(Relaxed),
            caps: self.ri_caps.load(Relaxed),
            crow: self.ri_crow.load(Relaxed),
            ccol: self.ri_ccol.load(Relaxed),
        }
    }

    /// The screen type a driver offers wscons for this geometry, named `name` (cut to the
    /// field, NUL-terminated; LZ's `fill_descr`).
    pub fn descr(&self, name: &[u8]) -> WsscreenDescr {
        let (fw, fh) = self
            .ri_font
            .get()
            .map_or((0, 0), |f| (f.fontwidth() as i32, f.fontheight() as i32));
        let mut d = WsscreenDescr {
            name: [0; WSSCREEN_NAME_SIZE],
            ncols: self.ri_cols.load(Relaxed),
            nrows: self.ri_rows.load(Relaxed),
            fontwidth: fw,
            fontheight: fh,
            capabilities: self.ri_caps.load(Relaxed),
        };
        let n = name.len().min(WSSCREEN_NAME_SIZE - 1);
        d.name[..n].copy_from_slice(&name[..n]);
        d
    }

    /// `ri_devcmap[i]`, the pixel value of colour index `i` (taken modulo 16).
    pub fn devcmap(&self, i: u32) -> u32 {
        self.ri_devcmap[(i & 0xf) as usize].load(Relaxed)
    }

    /// `ri_font`.
    pub fn font(&self) -> Option<&'static WsFont> {
        self.ri_font.get()
    }

    /// `ri_wsfcookie`.
    pub fn wsfcookie(&self) -> i32 {
        self.ri_wsfcookie.load(Relaxed)
    }

    /// `ri_nscreens`.
    pub fn nscreens(&self) -> i32 {
        self.ri_nscreens.load(Relaxed)
    }

    /// The frame buffer `rasops_init` took (a driver's `dma_sync` and flush go through it).
    pub fn fb(&self) -> Option<&FrameBuf> {
        self.fb.get()
    }

    /// Sets `ri_updatecursor` (which `rasops_reconfig` clears).
    pub fn set_updatecursor(&self, hook: Option<&'static UpdateCursor>) {
        self.ri_updatecursor.set(hook);
    }

    /// The write-only console's store, if it has one.
    fn wronly_cells(&self) -> Option<Cells<'static>> {
        self.ri_bs.get().map(|s| Cells::of(s))
    }

    /// `ri_bits + rel`, an offset into the frame buffer (`None` before its start).
    pub(super) fn at(&self, rel: i64) -> Option<usize> {
        let bits = i64::try_from(self.ri_bits.load(Relaxed)).ok()?;
        usize::try_from(bits.checked_add(rel)?).ok()
    }

    /// Whether (`row`, `col`) is a cell of the frame buffer's own grid (the C's
    /// `RASOPS_CLIPPING` of a depth's `putchar`): the turned screen's columns are its rows.
    pub(super) fn in_grid(&self, m: Mode, row: i32, col: i32) -> bool {
        let (rows, cols) = (self.ri_rows.load(Relaxed), self.ri_cols.load(Relaxed));
        let (rows, cols) = if m.rot == Rot::None {
            (rows, cols)
        } else {
            (cols, rows)
        };
        (0..rows).contains(&row) && (0..cols).contains(&col)
    }

    /// The frame buffer's cell of the cursor (`ri_crow`, `ri_ccol`), turned as the display
    /// is; `None` for a cursor off the screen. The cell is read back from the info, where
    /// another CPU's `rasops_cursor` may have stored one off the screen since the caller
    /// checked its own (a console write racing a userland one): it is checked again, in 64
    /// bits.
    pub(super) fn cursor_cell(&self, m: Mode) -> Option<(i64, i64)> {
        let crow = i64::from(self.ri_crow.load(Relaxed));
        let ccol = i64::from(self.ri_ccol.load(Relaxed));
        let rows = i64::from(self.ri_rows.load(Relaxed));
        let cols = i64::from(self.ri_cols.load(Relaxed));
        if !(0..rows).contains(&crow) || !(0..cols).contains(&ccol) {
            return None;
        }
        Some(match m.rot {
            Rot::Cw => (ccol, rows - crow - 1),
            Rot::Ccw => (cols - ccol - 1, crow),
            Rot::None => (crow, ccol),
        })
    }

    /// The saved `ri_putchar`: the rotated `putchar` or the depth's.
    pub(super) fn ri_putchar(
        &self,
        m: Mode,
        row: i32,
        col: i32,
        uc: u32,
        attr: u32,
    ) -> Result<(), Errno> {
        match m.rot {
            Rot::None => self.depth_putchar(m, row, col, uc, attr),
            Rot::Cw | Rot::Ccw => rasops_putchar_rotated(self, m, row, col, uc, attr),
        }
    }

    /// `ri_real_ops.putchar`: the depth's.
    pub(super) fn depth_putchar(
        &self,
        m: Mode,
        row: i32,
        col: i32,
        uc: u32,
        attr: u32,
    ) -> Result<(), Errno> {
        match m.depth {
            Some(Depth::D1) => rasops1_putchar(self, m, row, col, uc, attr),
            Some(Depth::D4) => rasops4_putchar(self, m, row, col, uc, attr),
            Some(Depth::D8) => rasops8_putchar(self, m, row, col, uc, attr),
            Some(Depth::D15 | Depth::D16) => rasops15_putchar(self, m, row, col, uc, attr),
            Some(Depth::D24) => rasops24_putchar(self, m, row, col, uc, attr),
            Some(Depth::D32) => rasops32_putchar(self, m, row, col, uc, attr),
            // An info `rasops_reconfig` has not configured draws nothing.
            None => return Err(Errno::EINVAL),
        }
        Ok(())
    }

    /// The saved `ri_copycols`.
    fn ri_copycols(&self, m: Mode, row: i32, src: i32, dst: i32, num: i32) -> Result<(), Errno> {
        match m.rot {
            Rot::None if m.cols == ColOps::Bits => {
                rasops1_copycols(self, row, src, dst, num);
                Ok(())
            }
            Rot::None => rasops_copycols(self, row, src, dst, num),
            Rot::Cw | Rot::Ccw => {
                rasops_copycols_rotated(self, m, row, src, dst, num);
                Ok(())
            }
        }
    }

    /// The saved `ri_erasecols`.
    fn ri_erasecols(&self, m: Mode, row: i32, col: i32, num: i32, attr: u32) -> Result<(), Errno> {
        match m.rot {
            Rot::None if m.cols == ColOps::Bits => {
                rasops1_erasecols(self, row, col, num, attr);
                Ok(())
            }
            Rot::None => rasops_erasecols(self, row, col, num, attr),
            Rot::Cw | Rot::Ccw => rasops_erasecols_rotated(self, m, row, col, num, attr),
        }
    }

    /// The saved `ri_copyrows`.
    fn ri_copyrows(&self, m: Mode, src: i32, dst: i32, num: i32) -> Result<(), Errno> {
        match m.rot {
            Rot::None => rasops_copyrows(self, src, dst, num),
            Rot::Cw | Rot::Ccw => {
                rasops_copyrows_rotated(self, m, src, dst, num);
                Ok(())
            }
        }
    }

    /// The saved `ri_eraserows`.
    fn ri_eraserows(&self, m: Mode, row: i32, num: i32, attr: u32) -> Result<(), Errno> {
        match m.rot {
            Rot::None => rasops_eraserows(self, row, num, attr),
            Rot::Cw | Rot::Ccw => rasops_eraserows_rotated(self, m, row, num, attr),
        }
    }

    /// The saved `ri_pack_attr`: the colour or the monochrome packer, as configured.
    fn ri_pack_attr(&self, fg: i32, bg: i32, flg: i32) -> Result<u32, Errno> {
        if self.mode().mono {
            rasops_pack_mattr(fg, bg, flg)
        } else {
            rasops_pack_cattr(fg, bg, flg)
        }
    }

    /// `ri_do_cursor`: draw the cursor at (`ri_crow`, `ri_ccol`) on (`lit`) or off, with the
    /// cells of the screen shown (`bs`) for the write-only one.
    fn ri_do_cursor(&self, m: Mode, bs: Option<Cells<'_>>, lit: bool) -> Result<(), Errno> {
        if m.wronly_cursor {
            rasops_wronly_do_cursor(self, m, bs, lit)
        } else {
            if m.cols == ColOps::Bits {
                rasops1_do_cursor(self, m);
            } else {
                rasops_do_cursor(self, m);
            }
            Ok(())
        }
    }
}

impl Default for RasopsInfo {
    fn default() -> Self {
        Self::new()
    }
}

/// A glyph of a font, read row by row: the index bounded to the font, the rows at its
/// stride, a byte outside its data read as 0 (LZ's `glyph`).
pub(super) struct Glyph<'a> {
    /// The glyph's bytes, as far as the font's data holds them.
    bytes: &'a [u8],
    /// The font's bytes a row.
    stride: usize,
}

impl<'a> Glyph<'a> {
    /// The glyph of character `uc` (the C's `uc - firstchar`, bounded to `0..numchars`).
    pub(super) fn of(font: &'a WsFont, uc: u32) -> Glyph<'a> {
        let last = i64::from(font.numchars()).saturating_sub(1).max(0);
        let idx = (i64::from(uc) - i64::from(font.firstchar)).clamp(0, last);
        let stride = font.stride() as usize;
        let scale = font.fontheight() as usize * stride;
        let start = usize::try_from(idx).unwrap_or(0).saturating_mul(scale);
        let data = font.data();
        let bytes = data.get(start..).unwrap_or(&[]);
        Glyph {
            bytes: &bytes[..bytes.len().min(scale)],
            stride,
        }
    }

    /// Line `line`'s bits, the leftmost pixel in bit 31: the row's first bytes, at most four
    /// and at most its stride, most significant first.
    pub(super) fn row(&self, line: usize) -> u32 {
        let base = line.saturating_mul(self.stride);
        let mut v = 0u32;
        for k in 0..self.stride.min(4) {
            let b = self.bytes.get(base + k).copied().unwrap_or(0);
            v |= u32::from(b) << (24 - 8 * k);
        }
        v
    }
}

/// `struct rasops_screen`: a virtual screen, its store of cells with the scrollback above the
/// screen's own (`rs_dispoffset`).
struct RasopsScreen {
    /// `rs_ri`.
    ri: &'static RasopsInfo,
    /// `rs_bs`: `(rs_sbscreens + 1) * ri_rows * ri_cols` cells.
    rs_bs: MArray<AtomicU64>,
    /// `rs_visible`.
    rs_visible: AtomicBool,
    /// `rs_crow` (-1: no cursor).
    rs_crow: AtomicI32,
    /// `rs_ccol`.
    rs_ccol: AtomicI32,
    /// `rs_defattr`.
    rs_defattr: u32,
    /// `rs_sbscreens`.
    rs_sbscreens: usize,
    /// `rs_dispoffset`: the screen's first cell.
    rs_dispoffset: usize,
    /// `rs_visibleoffset`: the first cell shown (above `rs_dispoffset` while scrolled back).
    rs_visibleoffset: AtomicUsize,
}

impl RasopsScreen {
    /// The whole store.
    fn cells(&self) -> Cells<'_> {
        Cells::of(&self.rs_bs)
    }

    /// The screen's own cells, from `rs_dispoffset` (the C's `ri_bs` while it is shown).
    fn display(&self) -> Cells<'_> {
        self.cells().from(self.rs_dispoffset)
    }
}

/// A virtual screen of an info (`RI_VCONS`): the C's `struct rasops_screen *` cookie with the
/// `rasops_vcons_*` operations. The display's screens hold one each; the store is freed with
/// the last.
pub struct ScreenHandle(MArc<RasopsScreen>);

/// `struct rotatedfont`: a font and its rotation.
#[allow(
    clippy::struct_field_names,
    reason = "the fields keep the C struct rotatedfont's rf_* names so the C can be grepped"
)]
struct Rotatedfont {
    /// `rf_next`.
    rf_next: ListEntry<Rotatedfont>,
    /// `rf_cookie`: the font rotated.
    rf_cookie: i32,
    /// `rf_rotated`: its rotation.
    rf_rotated: i32,
    /// Which way (the C keeps one rotation per font, whichever came first).
    rf_ccw: bool,
}

hal::list_adapter!(
    /// `SLIST_HEAD(, rotatedfont)` through `rf_next`.
    RotatedfontList: Rotatedfont, rf_next
);

/// `struct rasops_framebuffer`: a frame buffer a console driver claimed.
#[allow(
    clippy::struct_field_names,
    reason = "the fields keep the C struct rasops_framebuffer's rf_* names so the C can be grepped"
)]
struct RasopsFramebuffer {
    /// `rf_list`.
    rf_list: ListEntry<RasopsFramebuffer>,
    /// `rf_base`.
    rf_base: Paddr,
    /// `rf_size`.
    rf_size: Psize,
}

hal::list_adapter!(
    /// `LIST_HEAD(, rasops_framebuffer)` through `rf_list`.
    FramebufferList: RasopsFramebuffer, rf_list
);

/// `rasops_cmap`: the ANSI colours (R, G, B), white up to 240, then the opposites of the
/// first 16 colours for the cursor.
pub static RASOPS_CMAP: [u8; 256 * 3] = {
    /// `_C(x)`: colour `x`'s three bytes at index `i`.
    const fn put(t: &mut [u8; 768], i: usize, x: u32) {
        t[i * 3] = ((x >> 16) & 0xff) as u8;
        t[i * 3 + 1] = ((x >> 8) & 0xff) as u8;
        t[i * 3 + 2] = (x & 0xff) as u8;
    }
    let mut t = [0u8; 768];
    let mut i = 0;
    while i < 8 {
        put(&mut t, i, NORMAL[i]);
        put(&mut t, 8 + i, HILITE[i]);
        put(&mut t, 240 + i, !HILITE[7 - i]);
        put(&mut t, 248 + i, !NORMAL[7 - i]);
        i += 1;
    }
    let mut i = 16;
    while i < 240 {
        put(&mut t, i, HILITE[7]);
        i += 1;
    }
    t
};

/// `rotatedfonts`: the fonts rotated so far, each kept for ever.
static ROTATEDFONTS: Mutexed<List<RotatedfontList>> = Mutexed::new(IPL_NONE, List::new());

/// `rasops_framebuffers`: the frame buffers claimed, each kept for ever.
static RASOPS_FRAMEBUFFERS: Mutexed<List<FramebufferList>> = Mutexed::new(IPL_NONE, List::new());

/// The C's `RASOPS_CLIPPING` of `copyrows` and `copycols`: `(src, dst, num)` inside `0..lim`,
/// `None` when nothing is left to copy.
pub(super) fn clip_copy(
    mut src: i64,
    mut dst: i64,
    mut num: i64,
    lim: i64,
) -> Option<(i64, i64, i64)> {
    if dst == src {
        return None;
    }
    if src < 0 {
        num += src;
        src = 0;
    }
    if src + num > lim {
        num = lim - src;
    }
    if dst < 0 {
        num += dst;
        dst = 0;
    }
    if dst + num > lim {
        num = lim - dst;
    }
    (num > 0).then_some((src, dst, num))
}

/// The C's `RASOPS_CLIPPING` of `eraserows` and `erasecols`: `(at, num)` inside `0..lim`.
pub(super) fn clip_erase(mut at: i64, mut num: i64, lim: i64) -> Option<(i64, i64)> {
    if at < 0 {
        num += at;
        at = 0;
    }
    if at + num > lim {
        num = lim - at;
    }
    (num > 0).then_some((at, num))
}

/// Whether `row` is a row of the screen (the C's `(unsigned)row >= (unsigned)ri_rows`).
pub(super) fn row_in(ri: &RasopsInfo, row: i32) -> bool {
    (0..ri.ri_rows.load(Relaxed)).contains(&row)
}

/// A count or an index the clips have made non-negative, as `usize`.
pub(super) fn ux(v: i64) -> usize {
    usize::try_from(v).unwrap_or(0)
}

/// `rasops_init`: configure `ri` for the frame buffer `fb` laid out as `cfg` says, with about
/// `wantrows` rows and `wantcols` columns, picking a font from wsfont unless `cfg` has one.
/// With `RI_VCONS` the first virtual screen is made, shown, and returned (the C's
/// `ri_active`, the console's screen); otherwise `None`, and `ri` itself is the screen.
pub fn rasops_init(
    ri: &'static RasopsInfo,
    cfg: &RasopsCfg,
    fb: FrameBuf,
    wantrows: i32,
    wantcols: i32,
) -> Result<Option<&'static ScreenHandle>, Errno> {
    if ri.fb.set(fb).is_err() {
        return Err(Errno::EBUSY);
    }
    ri.store_cfg(cfg);
    if let Some(bs) = cfg.bs {
        let _ = ri.ri_bs.set(bs);
    }

    if let Some(font) = cfg.font {
        ri.ri_font.set(Some(font));
        ri.ri_wsfcookie.store(cfg.wsfcookie, Relaxed);
    } else {
        // The largest font of the common widths the screen holds 120 (or 80) columns of.
        let width = cfg.width;
        let valid = |c: Option<i32>| c.filter(|&c| c > 0);
        wsfont_init();
        let mut cookie = None;
        if width >= 120 * 32 {
            cookie = valid(wsfont_find(None, 32, 0, 0));
        }
        if cookie.is_none() && width >= 120 * 16 {
            cookie = valid(wsfont_find(None, 16, 0, 0));
        }
        if cookie.is_none() && width > 80 * 12 {
            cookie = valid(wsfont_find(None, 12, 0, 0));
        }
        if cookie.is_none() {
            cookie = valid(wsfont_find(None, 8, 0, 0));
        }
        if cookie.is_none() {
            cookie = valid(wsfont_find(None, 0, 0, 0));
        }
        let Some(mut cookie) = cookie else {
            printf(format_args!("rasops_init: font table is empty\n"));
            return Err(Errno::EINVAL);
        };
        if cfg.flg & (RI_ROTATE_CW | RI_ROTATE_CCW) != 0 {
            cookie = rasops_rotate_font(cookie, cfg.flg & RI_ROTATE_CW == 0);
        }
        match wsfont_lock(cookie, WSDISPLAY_FONTORDER_L2R, WSDISPLAY_FONTORDER_L2R) {
            Ok((lc, font)) if lc > 0 => ri.ri_font.set(Some(font)),
            _ => {
                printf(format_args!("rasops_init: couldn't lock font\n"));
                return Err(Errno::EINVAL);
            }
        }
        ri.ri_wsfcookie.store(cookie, Relaxed);
    }

    rasops_reconfig(ri, wantrows, wantcols)?;

    ri.ri_nscreens.store(0, Relaxed);
    let mut first = None;
    if cfg.flg & RI_VCONS != 0 {
        let scr = rasops_new_screen(ri)?;
        let handle =
            MBox::new(M_DEVBUF, M_NOWAIT, ScreenHandle(scr.clone())).ok_or(Errno::ENOMEM)?;
        let old = ri.sw.lock().active.replace(scr);
        drop(old);
        ri.mode.fetch_or(MODE_WRONLY_CURSOR, Relaxed);
        first = Some(MBox::leak(handle));
    } else if cfg.flg & RI_WRONLY != 0
        && let Some(bs) = ri.wronly_cells()
    {
        ri.mode
            .fetch_or(MODE_WRONLY_CURSOR | MODE_WRONLY_OPS, Relaxed);
        if cfg.flg & RI_CLEAR != 0 {
            let attr = ri.ri_pack_attr(0, 0, 0).unwrap_or(0);
            let n = ux(i64::from(ri.ri_rows.load(Relaxed)) * i64::from(ri.ri_cols.load(Relaxed)));
            bs.fill(0, n.min(bs.len()), pack(u32::from(b' '), attr));
        }
    }

    ri.ri_switchtask.set_ref(rasops_doswitch_task, ri);
    rasops_init_devcmap(ri);
    Ok(first)
}

/// `rasops_reconfig`: lay the text area out again for about `wantrows` rows and `wantcols`
/// columns of the current font, and choose the operations; at `splhigh`, as the C.
pub fn rasops_reconfig(ri: &RasopsInfo, wantrows: i32, wantcols: i32) -> Result<(), Errno> {
    let _s = splhigh();

    let Some(font) = ri.ri_font.get() else {
        return Err(Errno::EINVAL);
    };
    let (fw, fh) = (i64::from(font.fontwidth()), i64::from(font.fontheight()));
    if !(4..=32).contains(&fw) {
        kpanic(format_args!("rasops_init: fontwidth assumptions botched!"));
    }
    if fh == 0 {
        return Err(Errno::EINVAL);
    }

    let depth = ri.ri_depth.load(Relaxed);
    let bpp = i64::from(if depth == 15 { 16 } else { depth });
    let flg = ri.ri_flg.load(Relaxed);
    let (width, height, stride) = (
        i64::from(ri.ri_width.load(Relaxed)),
        i64::from(ri.ri_height.load(Relaxed)),
        i64::from(ri.ri_stride.load(Relaxed)),
    );

    // A second configuration starts again from the frame buffer's first byte.
    ri.ri_bits.store(0, Relaxed);

    let wantrows = i64::from(wantrows.max(10));
    let wantcols = i64::from(wantcols.max(20));
    let mut emuwidth = (fw * wantcols).min(width);
    let emuheight = (fh * wantrows).min(height);
    // The text area's lines are whole 32-bit words.
    while (emuwidth * bpp) & 31 != 0 {
        emuwidth -= 1;
    }
    let rotated = flg & (RI_ROTATE_CW | RI_ROTATE_CCW) != 0;
    let (rows, cols) = if rotated {
        (emuwidth / fw, emuheight / fh)
    } else {
        (emuheight / fh, emuwidth / fw)
    };
    let emustride = (emuwidth * bpp) >> 3;
    let st = |a: &AtomicI32, v: i64| a.store(v as i32, Relaxed);
    st(&ri.ri_emuwidth, emuwidth);
    st(&ri.ri_emuheight, emuheight);
    st(&ri.ri_rows, rows);
    st(&ri.ri_cols, cols);
    st(&ri.ri_emustride, emustride);
    st(&ri.ri_delta, stride - emustride);
    ri.ri_ccol.store(0, Relaxed);
    ri.ri_crow.store(0, Relaxed);
    st(&ri.ri_pelbytes, bpp >> 3);
    st(&ri.ri_xscale, (fw * bpp) >> 3);
    st(&ri.ri_yscale, fh * stride);
    st(&ri.ri_fontscale, fh * i64::from(font.stride()));

    let Some(fb) = ri.fb.get() else {
        return Err(Errno::EINVAL);
    };
    let zero = |off: i64, len: i64| {
        if let (Ok(off), Ok(len)) = (usize::try_from(off), usize::try_from(len))
            && len > 0
        {
            let len = len.min(fb.len().saturating_sub(off));
            let _ = fb.fill::<u8>(
                FbRows {
                    off,
                    stride: len,
                    rows: 1,
                    len,
                },
                0,
            );
        }
    };

    let mut flg = flg;
    if flg & RI_CLEAR != 0 {
        zero(0, stride * height);
        flg &= !RI_CLEARMARGINS;
        ri.ri_flg.store(flg, Relaxed);
    }

    let mut bits = 0i64;
    if flg & RI_CENTER != 0 {
        let xoff = ((((width * bpp) >> 3) - emustride) >> 1) & !3;
        let yoff = ((height - emuheight) >> 1) * stride;
        bits = xoff + yoff;
        st(&ri.ri_yorigin, bits.checked_div(stride).unwrap_or(0));
        st(
            &ri.ri_xorigin,
            (bits.checked_rem(stride).unwrap_or(0) * 8)
                .checked_div(bpp)
                .unwrap_or(0),
        );
    } else {
        ri.ri_xorigin.store(0, Relaxed);
        ri.ri_yorigin.store(0, Relaxed);
    }
    ri.ri_bits.store(ux(bits), Relaxed);

    if flg & RI_CLEARMARGINS != 0 {
        zero(0, bits);
        let margin = stride - emustride;
        if let (Ok(off), Ok(len), Ok(lines)) = (
            usize::try_from(bits + emustride),
            usize::try_from(margin),
            usize::try_from(emuheight),
        ) && len > 0
        {
            let _ = fb.fill::<u8>(
                FbRows {
                    off,
                    stride: ux(stride),
                    rows: lines,
                    len,
                },
                0,
            );
        }
        let tail = bits + emuheight * stride;
        zero(tail, height * stride - tail);
    }

    ri.ri_updatecursor.set(None);
    let mono = depth < 8 || flg & RI_FORCEMONO != 0;
    ri.ri_caps.store(
        if mono {
            WSSCREEN_UNDERLINE | WSSCREEN_REVERSE
        } else {
            WSSCREEN_UNDERLINE | WSSCREEN_HILIT | WSSCREEN_WSCOLORS | WSSCREEN_REVERSE
        },
        Relaxed,
    );

    let refuse = |e: Errno| -> Result<(), Errno> {
        ri.ri_flg.fetch_and(!RI_CFGDONE, Relaxed);
        ri.mode.store(0, Relaxed);
        Err(e)
    };
    let mut bitops = false;
    let d = match Depth::of(depth) {
        Some(Depth::D1) => {
            bitops = rasops1_init(ri);
            Depth::D1
        }
        Some(Depth::D4) => {
            if let Err(e) = rasops4_init(ri) {
                return refuse(e);
            }
            Depth::D4
        }
        // `rasops8_init` chooses among the putchar of its widths; there is one here.
        Some(Depth::D8) => Depth::D8,
        Some(Depth::D32) => {
            rasops32_init(ri);
            Depth::D32
        }
        Some(d @ (Depth::D15 | Depth::D16)) => {
            rasops15_init(ri);
            d
        }
        Some(Depth::D24) => {
            rasops24_init(ri);
            Depth::D24
        }
        None => return refuse(Errno::EINVAL),
    };

    let mut bits = d.code();
    if mono {
        bits |= MODE_MONO;
    }
    if bitops {
        bits |= MODE_BITOPS;
    }
    if flg & RI_ROTATE_CW != 0 {
        bits |= MODE_CW;
    } else if flg & RI_ROTATE_CCW != 0 {
        bits |= MODE_CCW;
    }
    // The write-only operations and cursor are `rasops_init`'s, which sets them again.
    ri.mode.store(bits, Relaxed);
    ri.ri_flg.fetch_or(RI_CFGDONE, Relaxed);
    Ok(())
}

/// `rasops_mapchar`: the glyph of character `c` in the font, `('?', 0)` for one it lacks,
/// `(c, 5)` otherwise.
pub fn rasops_mapchar(ri: &RasopsInfo, c: i32) -> (u32, i32) {
    let Some(font) = ri.ri_font.get() else {
        return (u32::from(b'?'), 0);
    };
    let mut c = c;
    if font.encoding != WSDISPLAY_FONTENC_ISO {
        match wsfont_map_unichar(font, c) {
            Some(g) => c = g,
            None => return (u32::from(b'?'), 0),
        }
    }
    let rel = i64::from(c) - i64::from(font.firstchar);
    if rel < 0 || rel >= i64::from(font.numchars()) {
        return (u32::from(b'?'), 0);
    }
    (c as u32, 5)
}

/// `rasops_pack_cattr`: a colour attribute, `EINVAL` for blinking.
pub fn rasops_pack_cattr(fg: i32, bg: i32, flg: i32) -> Result<u32, Errno> {
    if flg & WSATTR_BLINK != 0 {
        return Err(Errno::EINVAL);
    }
    let (mut fg, mut bg) = if flg & WSATTR_WSCOLORS == 0 {
        (WS_DEFAULT_FG, WS_DEFAULT_BG)
    } else {
        (fg, bg)
    };
    if flg & WSATTR_REVERSE != 0 {
        core::mem::swap(&mut fg, &mut bg);
    }
    if flg & WSATTR_HILIT != 0 && fg < 8 {
        fg += 8;
    }
    Ok(((bg << 16) | (fg << 24) | (flg & WSATTR_UNDERLINE)) as u32)
}

/// `rasops_pack_mattr`: a monochrome attribute, `EINVAL` for blinking, highlighting or
/// colours.
pub fn rasops_pack_mattr(_fg: i32, _bg: i32, flg: i32) -> Result<u32, Errno> {
    if flg & (WSATTR_BLINK | WSATTR_HILIT | WSATTR_WSCOLORS) != 0 {
        return Err(Errno::EINVAL);
    }
    let (fg, bg) = if flg & WSATTR_REVERSE != 0 {
        (0, 1)
    } else {
        (1, 0)
    };
    Ok(((bg << 16) | (fg << 24) | (flg & WSATTR_UNDERLINE)) as u32)
}

/// `rasops_copyrows`: copy `num` text rows from `src` to `dst`, one move of the rectangle.
pub fn rasops_copyrows(ri: &RasopsInfo, src: i32, dst: i32, num: i32) -> Result<(), Errno> {
    let rows = i64::from(ri.ri_rows.load(Relaxed));
    let Some((src, dst, num)) = clip_copy(src.into(), dst.into(), num.into(), rows) else {
        return Ok(());
    };
    let (Some(fb), Some(font)) = (ri.fb.get(), ri.ri_font.get()) else {
        return Ok(());
    };
    let yscale = i64::from(ri.ri_yscale.load(Relaxed));
    let (Some(s), Some(d)) = (ri.at(src * yscale), ri.at(dst * yscale)) else {
        return Ok(());
    };
    let words = ux(i64::from(ri.ri_emustride.load(Relaxed)) >> 2);
    let _ = fb.copy::<u32>(
        s,
        FbRows {
            off: d,
            stride: ux(ri.ri_stride.load(Relaxed).into()),
            rows: ux(num) * font.fontheight() as usize,
            len: words * 4,
        },
    );
    Ok(())
}

/// `rasops_copycols`: copy `num` cells of `row` from column `src` to `dst`.
pub fn rasops_copycols(
    ri: &RasopsInfo,
    row: i32,
    src: i32,
    dst: i32,
    num: i32,
) -> Result<(), Errno> {
    if src == dst || !row_in(ri, row) {
        return Ok(());
    }
    let cols = i64::from(ri.ri_cols.load(Relaxed));
    let Some((src, dst, num)) = clip_copy(src.into(), dst.into(), num.into(), cols) else {
        return Ok(());
    };
    let (Some(fb), Some(font)) = (ri.fb.get(), ri.ri_font.get()) else {
        return Ok(());
    };
    let xscale = i64::from(ri.ri_xscale.load(Relaxed));
    let line = i64::from(row) * i64::from(ri.ri_yscale.load(Relaxed));
    let (Some(s), Some(d)) = (ri.at(line + src * xscale), ri.at(line + dst * xscale)) else {
        return Ok(());
    };
    let r = FbRows {
        off: d,
        stride: ux(ri.ri_stride.load(Relaxed).into()),
        rows: font.fontheight() as usize,
        len: ux(num * xscale),
    };
    if r.len.is_multiple_of(4) {
        let _ = fb.copy::<u32>(s, r);
    } else {
        let _ = fb.copy::<u8>(s, r);
    }
    Ok(())
}

/// `rasops_cursor`: take the cursor off where it was and put it at (`row`, `col`), drawn when
/// `on`; `bs` are the cells of the screen shown (the write-only cursor's).
fn rasops_cursor(
    ri: &RasopsInfo,
    m: Mode,
    bs: Option<Cells<'_>>,
    on: bool,
    row: i32,
    col: i32,
) -> Result<(), Errno> {
    let cur = ri.curflg.load(Relaxed);
    if cur & RI_CURSOR != 0 {
        if cur & RI_CURSORCLIP == 0 {
            ri.ri_do_cursor(m, bs, false)?;
        }
        ri.curflg.fetch_and(!RI_CURSOR, Relaxed);
    }

    let clip = !row_in(ri, row) || !(0..ri.ri_cols.load(Relaxed)).contains(&col);
    ri.curflg
        .store(if clip { RI_CURSORCLIP } else { 0 }, Relaxed);
    ri.ri_crow.store(row, Relaxed);
    ri.ri_ccol.store(col, Relaxed);

    if let Some(hook) = ri.ri_updatecursor.get() {
        (hook.0)(ri);
    }

    if on {
        if !clip {
            ri.ri_do_cursor(m, bs, true)?;
        }
        ri.curflg.fetch_or(RI_CURSOR, Relaxed);
    }
    Ok(())
}

/// `rasops_init_devcmap`: the pixel value of each of the 16 colour indexes, for the depth and
/// the channels' layout.
pub fn rasops_init_devcmap(ri: &RasopsInfo) {
    let depth = ri.ri_depth.load(Relaxed);
    let set = |i: usize, v: u32| ri.ri_devcmap[i].store(v, Relaxed);
    if depth == 1 || ri.ri_flg.load(Relaxed) & RI_FORCEMONO != 0 {
        set(0, 0);
        for i in 1..16 {
            set(i, 0xffff_ffff);
        }
        return;
    }
    match depth {
        4 => {
            for i in 0..16u32 {
                let c = i | (i << 4);
                set(i as usize, c | (c << 8) | (c << 16) | (c << 24));
            }
            return;
        }
        8 => {
            for i in 0..16u32 {
                set(i as usize, i | (i << 8) | (i << 16) | (i << 24));
            }
            return;
        }
        _ => {}
    }

    // A channel's `num` bits of colour byte `v`, at `pos`.
    let chan = |v: u8, num: u8, pos: u8| -> u32 {
        let v = u32::from(v);
        let c = if num <= 8 {
            v >> (8 - num)
        } else {
            v.checked_shl(u32::from(num - 8)).unwrap_or(0)
        };
        c.checked_shl(u32::from(pos)).unwrap_or(0)
    };
    let (rn, gn, bn) = (
        ri.ri_rnum.load(Relaxed),
        ri.ri_gnum.load(Relaxed),
        ri.ri_bnum.load(Relaxed),
    );
    let (rp, gp, bp) = (
        ri.ri_rpos.load(Relaxed),
        ri.ri_gpos.load(Relaxed),
        ri.ri_bpos.load(Relaxed),
    );
    for i in 0..16 {
        let p = &RASOPS_CMAP[i * 3..i * 3 + 3];
        let mut c = chan(p[0], rn, rp) | chan(p[1], gn, gp) | chan(p[2], bn, bp);
        if depth == 24 {
            c |= (c & 0xff) << 24;
        } else if depth <= 16 {
            c |= c << 16;
        }
        set(i, c);
    }
}

/// `rasops_unpack_attr`: `(fg, bg, underline)` of an attribute.
pub fn rasops_unpack_attr(attr: u32) -> (i32, i32, i32) {
    (
        ((attr >> 24) & 0xf) as i32,
        ((attr >> 16) & 0xf) as i32,
        (attr & WSATTR_UNDERLINE as u32) as i32,
    )
}

/// `rasops_eraserows`: fill `num` text rows from `row` with the attribute's background; the
/// whole frame buffer with `RI_FULLCLEAR` when every row is erased.
pub fn rasops_eraserows(ri: &RasopsInfo, row: i32, num: i32, attr: u32) -> Result<(), Errno> {
    let rows = i64::from(ri.ri_rows.load(Relaxed));
    let Some((row, num)) = clip_erase(row.into(), num.into(), rows) else {
        return Ok(());
    };
    let (Some(fb), Some(font)) = (ri.fb.get(), ri.ri_font.get()) else {
        return Ok(());
    };
    let clr = ri.devcmap(attr >> 16);
    let stride = ux(ri.ri_stride.load(Relaxed).into());
    let deep = ri.ri_depth.load(Relaxed) == 24;
    // The byte of a pixel each erased line starts at: 0 for the text area's lines, which
    // start on a cell.
    let mut phase = 0;
    let r = if num == rows && ri.ri_flg.load(Relaxed) & RI_FULLCLEAR != 0 && deep {
        // Every line from its first byte, as many bytes as the C's words (`stride & ~3`),
        // the padding too, its pixels in step with the cells': `RI_CENTER` may put
        // `ri_bits` on a byte that is not a pixel's first (docs/OPENBSD_BUGS.md 108).
        phase = (3 - ri.ri_bits.load(Relaxed) % stride.max(1) % 3) % 3;
        FbRows {
            off: 0,
            stride,
            rows: ux(ri.ri_height.load(Relaxed).into()),
            len: stride & !3,
        }
    } else if num == rows && ri.ri_flg.load(Relaxed) & RI_FULLCLEAR != 0 {
        // The C's words of every line, one after the other from the first byte.
        let len = (stride & !3) * ux(ri.ri_height.load(Relaxed).into());
        FbRows {
            off: 0,
            stride: len,
            rows: 1,
            len,
        }
    } else {
        let Some(off) = ri.at(row * i64::from(ri.ri_yscale.load(Relaxed))) else {
            return Ok(());
        };
        FbRows {
            off,
            stride,
            rows: ux(num) * font.fontheight() as usize,
            len: ux(i64::from(ri.ri_emustride.load(Relaxed)) >> 2) * 4,
        }
    };
    if deep {
        // Whole pixels: the C's words of the colour map's entry are a period of 4 bytes.
        rasops24_fill(fb, r, clr, phase);
    } else {
        let _ = fb.fill::<u32>(r, clr);
    }
    Ok(())
}

/// `rasops_do_cursor`: invert the pixels of the cell at (`ri_crow`, `ri_ccol`), rotated as the
/// display is ([`RasopsInfo::cursor_cell`]: checked again where it is drawn).
fn rasops_do_cursor(ri: &RasopsInfo, m: Mode) {
    let Some((row, col)) = ri.cursor_cell(m) else {
        return;
    };
    let (Some(fb), Some(font)) = (ri.fb.get(), ri.ri_font.get()) else {
        return;
    };
    let xscale = ux(ri.ri_xscale.load(Relaxed).into());
    let Some(rp) = ri.at(row * i64::from(ri.ri_yscale.load(Relaxed)) + col * xscale as i64) else {
        return;
    };
    let stride = ux(ri.ri_stride.load(Relaxed).into());
    // At most 32 pixels of 32 bits: `rasops_reconfig` keeps a font at 32 pixels or less.
    if xscale.is_multiple_of(4) && xscale <= 128 {
        let mut w = [0u32; 32];
        let w = &mut w[..xscale / 4];
        for l in 0..font.fontheight() as usize {
            let off = rp + l * stride;
            if fb.get(off, w) {
                for x in w.iter_mut() {
                    *x = !*x;
                }
                let _ = fb.put(off, w);
            }
        }
    } else if xscale <= 128 {
        let mut b = [0u8; 128];
        let b = &mut b[..xscale];
        for l in 0..font.fontheight() as usize {
            let off = rp + l * stride;
            if fb.get(off, b) {
                for x in b.iter_mut() {
                    *x = !*x;
                }
                let _ = fb.put(off, b);
            }
        }
    }
}

/// `rasops_erasecols`: fill `num` cells of `row` from `col` with the attribute's background,
/// in the widest words the run allows, as the C.
pub fn rasops_erasecols(
    ri: &RasopsInfo,
    row: i32,
    col: i32,
    num: i32,
    attr: u32,
) -> Result<(), Errno> {
    if !row_in(ri, row) {
        return Ok(());
    }
    let cols = i64::from(ri.ri_cols.load(Relaxed));
    let Some((col, num)) = clip_erase(col.into(), num.into(), cols) else {
        return Ok(());
    };
    let (Some(fb), Some(font)) = (ri.fb.get(), ri.ri_font.get()) else {
        return Ok(());
    };
    let xscale = i64::from(ri.ri_xscale.load(Relaxed));
    let Some(mut off) =
        ri.at(i64::from(row) * i64::from(ri.ri_yscale.load(Relaxed)) + col * xscale)
    else {
        return Ok(());
    };
    let num = ux(num * xscale);
    let stride = ux(ri.ri_stride.load(Relaxed).into());
    let height = font.fontheight() as usize;
    let clr = ri.devcmap(attr >> 16);
    let rect = |off: usize, len: usize| FbRows {
        off,
        stride,
        rows: height,
        len,
    };
    if ri.ri_depth.load(Relaxed) == 24 {
        // Whole pixels: the C's words of the colour map's entry are a period of 4 bytes.
        rasops24_fill(fb, rect(off, num), clr, 0);
        return Ok(());
    }
    if num <= 32 {
        let w = num | ux(xscale);
        if w.is_multiple_of(4) {
            let _ = fb.fill::<u32>(rect(off, num), clr);
        } else if w.is_multiple_of(2) {
            let _ = fb.fill::<u16>(rect(off, num), clr as u16);
        } else {
            let _ = fb.fill::<u8>(rect(off, num), clr as u8);
        }
        return Ok(());
    }
    // The odd bytes before the first word and after the last, then the words.
    let slop1 = (4 - (off & 3)) & 3;
    let slop2 = (num - slop1) & 3;
    let body = num - slop1 - slop2;
    if slop1 & 1 != 0 {
        let _ = fb.fill::<u8>(rect(off, 1), clr as u8);
        off += 1;
    }
    if slop1 & 2 != 0 {
        let _ = fb.fill::<u16>(rect(off, 2), clr as u16);
        off += 2;
    }
    let _ = fb.fill::<u32>(rect(off, body), clr);
    off += body;
    if slop2 & 1 != 0 {
        let _ = fb.fill::<u8>(rect(off, 1), clr as u8);
        off += 1;
    }
    if slop2 & 2 != 0 {
        let _ = fb.fill::<u16>(rect(off, 2), clr as u16);
    }
    Ok(())
}

/// `rasops_rotate_font`: the cookie of font `cookie` turned a quarter (counter-clockwise when
/// `ccw`), rotated once and remembered; `cookie` itself when wsfont cannot rotate it.
fn rasops_rotate_font(cookie: i32, ccw: bool) -> i32 {
    let known = ROTATEDFONTS
        .lock()
        .iter()
        .find(|f| f.rf_cookie == cookie && f.rf_ccw == ccw)
        .map(|f| f.rf_rotated);
    if let Some(rotated) = known {
        return rotated;
    }
    let Some(ncookie) = wsfont_rotate(cookie, ccw) else {
        return cookie;
    };
    let entry = MBox::new(
        M_DEVBUF,
        M_WAITOK,
        Rotatedfont {
            rf_next: ListEntry::new(),
            rf_cookie: cookie,
            rf_rotated: ncookie,
            rf_ccw: ccw,
        },
    );
    if let Some(entry) = entry {
        ROTATEDFONTS.lock().insert_head(MBox::leak(entry));
    }
    ncookie
}

/// `rasops_copychar`: copy the cell (`srcrow`, `srccol`) of the turned screen onto (`dstrow`,
/// `dstcol`), in the frame buffer's own rows and columns.
fn rasops_copychar(ri: &RasopsInfo, m: Mode, srcrow: i64, dstrow: i64, srccol: i64, dstcol: i64) {
    let (Some(fb), Some(font)) = (ri.fb.get(), ri.ri_font.get()) else {
        return;
    };
    let (rows, cols) = (
        i64::from(ri.ri_rows.load(Relaxed)),
        i64::from(ri.ri_cols.load(Relaxed)),
    );
    // The frame buffer's (row, column) of a turned cell, as `rasops_putchar_rotated` maps it.
    let map = |row: i64, col: i64| match m.rot {
        Rot::Ccw => (cols - col - 1, row),
        Rot::Cw | Rot::None => (col, rows - row - 1),
    };
    let (yscale, xscale) = (
        i64::from(ri.ri_yscale.load(Relaxed)),
        i64::from(ri.ri_xscale.load(Relaxed)),
    );
    let (sr, sc) = map(srcrow, srccol);
    let (dr, dc) = map(dstrow, dstcol);
    let (Some(s), Some(d)) = (
        ri.at(sr * yscale + sc * xscale),
        ri.at(dr * yscale + dc * xscale),
    ) else {
        return;
    };
    let r = FbRows {
        off: d,
        stride: ux(ri.ri_stride.load(Relaxed).into()),
        rows: font.fontheight() as usize,
        len: ux(xscale),
    };
    if r.len.is_multiple_of(4) {
        let _ = fb.copy::<u32>(s, r);
    } else {
        let _ = fb.copy::<u8>(s, r);
    }
}

/// `rasops_putchar_rotated`: draw `uc` at (`row`, `col`) of the turned screen with the depth's
/// `putchar` on the frame buffer's cell, then its underline, which is a column there.
fn rasops_putchar_rotated(
    ri: &RasopsInfo,
    m: Mode,
    row: i32,
    col: i32,
    uc: u32,
    attr: u32,
) -> Result<(), Errno> {
    let (rows, cols) = (ri.ri_rows.load(Relaxed), ri.ri_cols.load(Relaxed));
    if !(0..rows).contains(&row) || !(0..cols).contains(&col) {
        return Ok(());
    }
    let (row, col) = if m.rot == Rot::Cw {
        (rows - row - 1, col)
    } else {
        (row, cols - col - 1)
    };
    ri.depth_putchar(m, col, row, uc, attr & !(WSATTR_UNDERLINE as u32))?;

    if attr & WSATTR_UNDERLINE as u32 == 0 {
        return Ok(());
    }
    let (Some(fb), Some(font)) = (ri.fb.get(), ri.ri_font.get()) else {
        return Ok(());
    };
    // The underline is a column of the frame buffer's cell: its first pixel clockwise, its
    // last counter-clockwise; pixel `x` of the line, a whole pixel of every depth.
    let fw = i64::from(font.fontwidth());
    let x = i64::from(row) * fw + if m.rot == Rot::Ccw { fw - 1 } else { 0 };
    let line = i64::from(col) * i64::from(ri.ri_yscale.load(Relaxed));
    let c = ri.devcmap(attr >> 24);
    let stride = ux(ri.ri_stride.load(Relaxed).into());
    let rows = font.fontheight() as usize;
    let column = |bytes: i64, len: usize| {
        ri.at(line + bytes).map(|off| FbRows {
            off,
            stride,
            rows,
            len,
        })
    };
    // A sub-byte pixel: its bits in its byte, the others kept.
    let bits_in_byte = |byte: i64, mask: u8| {
        if let Some(off) = ri.at(line + byte) {
            let mut b = [0u8];
            for l in 0..rows {
                if fb.get(off + l * stride, &mut b) {
                    b[0] = (b[0] & !mask) | (c as u8 & mask);
                    let _ = fb.put(off + l * stride, &b);
                }
            }
        }
    };
    match m.depth {
        Some(Depth::D32) => {
            if let Some(r) = column(x * 4, 4) {
                let _ = fb.fill::<u32>(r, c);
            }
        }
        Some(Depth::D24) => {
            if let Some(r) = column(x * 3, 3) {
                let px = [(c >> 16) as u8, (c >> 8) as u8, c as u8];
                for l in 0..r.rows {
                    let _ = fb.put(r.off + l * stride, &px);
                }
            }
        }
        Some(Depth::D15 | Depth::D16) => {
            if let Some(r) = column(x * 2, 2) {
                let _ = fb.fill::<u16>(r, c as u16);
            }
        }
        Some(Depth::D8) => {
            if let Some(r) = column(x, 1) {
                let _ = fb.fill::<u8>(r, c as u8);
            }
        }
        // Two pixels a byte, the left one in the high nibble (`rasops4.rs`).
        Some(Depth::D4) => bits_in_byte(x / 2, if x % 2 == 0 { 0xf0 } else { 0x0f }),
        // Eight pixels a byte, the left one in the low bit (`rasops_masks.rs`).
        Some(Depth::D1) => bits_in_byte(x / 8, 1 << (x % 8)),
        None => {}
    }
    Ok(())
}

/// `rasops_erasecols_rotated`: a blank in each cell.
fn rasops_erasecols_rotated(
    ri: &RasopsInfo,
    m: Mode,
    row: i32,
    col: i32,
    num: i32,
    attr: u32,
) -> Result<(), Errno> {
    if !row_in(ri, row) {
        return Ok(());
    }
    let cols = i64::from(ri.ri_cols.load(Relaxed));
    let Some((col, num)) = clip_erase(col.into(), num.into(), cols) else {
        return Ok(());
    };
    for c in col..col + num {
        rasops_putchar_rotated(ri, m, row, c as i32, u32::from(b' '), attr)?;
    }
    Ok(())
}

/// `rasops_copyrows_rotated`: each cell of each row, in the order that reads a cell before
/// it is overwritten.
fn rasops_copyrows_rotated(ri: &RasopsInfo, m: Mode, src: i32, dst: i32, num: i32) {
    let rows = i64::from(ri.ri_rows.load(Relaxed));
    let Some((src, dst, num)) = clip_copy(src.into(), dst.into(), num.into(), rows) else {
        return;
    };
    let cols = i64::from(ri.ri_cols.load(Relaxed));
    let copy = |roff: i64| {
        for col in 0..cols {
            rasops_copychar(ri, m, src + roff, dst + roff, col, col);
        }
    };
    if src > dst {
        (0..num).for_each(copy);
    } else {
        (0..num).rev().for_each(copy);
    }
}

/// `rasops_copycols_rotated`: each cell, in the order that reads a cell before it is
/// overwritten.
fn rasops_copycols_rotated(ri: &RasopsInfo, m: Mode, row: i32, src: i32, dst: i32, num: i32) {
    if !row_in(ri, row) {
        return;
    }
    let cols = i64::from(ri.ri_cols.load(Relaxed));
    let Some((src, dst, num)) = clip_copy(src.into(), dst.into(), num.into(), cols) else {
        return;
    };
    let row = i64::from(row);
    let copy = |coff: i64| rasops_copychar(ri, m, row, row, src + coff, dst + coff);
    if src > dst {
        (0..num).for_each(copy);
    } else {
        (0..num).rev().for_each(copy);
    }
}

/// `rasops_eraserows_rotated`: a blank in each cell of each row.
fn rasops_eraserows_rotated(
    ri: &RasopsInfo,
    m: Mode,
    row: i32,
    num: i32,
    attr: u32,
) -> Result<(), Errno> {
    let rows = i64::from(ri.ri_rows.load(Relaxed));
    let Some((row, num)) = clip_erase(row.into(), num.into(), rows) else {
        return Ok(());
    };
    let cols = ri.ri_cols.load(Relaxed);
    for r in row..row + num {
        for c in 0..cols {
            rasops_putchar_rotated(ri, m, r as i32, c, u32::from(b' '), attr)?;
        }
    }
    Ok(())
}

/// The store and state of a new virtual screen of `ri` (`rasops_alloc_screen`'s body): all
/// blanks, or the write-only console's cells for the first screen, shown when it is the only
/// one.
fn rasops_new_screen(ri: &'static RasopsInfo) -> Result<MArc<RasopsScreen>, Errno> {
    let page = ux(i64::from(ri.ri_rows.load(Relaxed)) * i64::from(ri.ri_cols.load(Relaxed)));
    let sbscreens = RS_SCROLLBACK_SCREENS;
    let ncells = page.checked_mul(sbscreens + 1).ok_or(Errno::ENOMEM)?;
    let defattr = ri.ri_pack_attr(0, 0, 0)?;
    let blank = pack(u32::from(b' '), defattr);
    let visible = ri.ri_nscreens.load(Relaxed) == 0;

    let bs =
        MArray::new(M_DEVBUF, M_NOWAIT, ncells, |_| AtomicU64::new(blank)).ok_or(Errno::ENOMEM)?;
    let dispoffset = page * sbscreens;
    if visible && let Some(src) = ri.wronly_cells() {
        let n = page.min(src.len());
        Cells::of(&bs).copy_from(dispoffset, src, 0, n);
    }
    let scr = MArc::new(
        M_DEVBUF,
        M_NOWAIT,
        RasopsScreen {
            ri,
            rs_bs: bs,
            rs_visible: AtomicBool::new(visible),
            rs_crow: AtomicI32::new(-1),
            rs_ccol: AtomicI32::new(-1),
            rs_defattr: defattr,
            rs_sbscreens: sbscreens,
            rs_dispoffset: dispoffset,
            rs_visibleoffset: AtomicUsize::new(dispoffset),
        },
    )
    .ok_or(Errno::ENOMEM)?;
    ri.ri_nscreens.fetch_add(1, Relaxed);
    Ok(scr)
}

/// `rasops_alloc_screen`: a new virtual screen of `ri`, blank, its cursor at the origin.
pub fn rasops_alloc_screen(ri: &'static RasopsInfo) -> Result<NewScreen, Errno> {
    let scr = rasops_new_screen(ri)?;
    let defattr = scr.rs_defattr;
    Ok(NewScreen {
        ops: Box::new(ScreenHandle(scr)),
        ccol: 0,
        crow: 0,
        defattr,
    })
}

/// The virtual screen of `ri` drawn through `ops`, `None` for another's.
fn screen_of<'a>(ri: &RasopsInfo, ops: &'a dyn WsEmulOps) -> Option<&'a RasopsScreen> {
    let any: &dyn Any = ops;
    any.downcast_ref::<ScreenHandle>()
        .map(|h| &*h.0)
        .filter(|s| ptr::eq(s.ri, ri))
}

/// `rasops_free_screen`: the screen drawn through `ops` is given up (its store goes with its
/// last handle); another driver's is left alone.
pub fn rasops_free_screen(ri: &RasopsInfo, ops: &dyn WsEmulOps) {
    if screen_of(ri, ops).is_some() {
        ri.ri_nscreens.fetch_sub(1, Relaxed);
    }
}

/// `rasops_show_screen`: show the screen drawn through `ops`, at once, or later by the system
/// task queue when there is a callback `cb` to tell (`EAGAIN`); `EINVAL` for a screen not
/// `ri`'s.
pub fn rasops_show_screen(
    ri: &'static RasopsInfo,
    ops: &dyn WsEmulOps,
    _waitok: bool,
    cb: Option<WsSwitchCb>,
) -> Result<(), Errno> {
    let Some(handle) = (ops as &dyn Any).downcast_ref::<ScreenHandle>() else {
        return Err(Errno::EINVAL);
    };
    if !ptr::eq(handle.0.ri, ri) {
        return Err(Errno::EINVAL);
    }
    let old = {
        let mut sw = ri.sw.lock();
        if cb.is_some() {
            sw.cb = cb;
        }
        sw.target.replace(handle.0.clone())
    };
    drop(old);
    if cb.is_some() {
        task_add(&SYSTQ, Pin::static_ref(&ri.ri_switchtask));
        return Err(Errno::EAGAIN);
    }
    rasops_doswitch(ri);
    Ok(())
}

/// The switch task's function: `rasops_doswitch` of the info it was set with.
fn rasops_doswitch_task(target: &'static (dyn Any + Send + Sync)) {
    if let Some(ri) = target.downcast_ref::<RasopsInfo>() {
        rasops_doswitch(ri);
    }
}

/// Every cell of `scr` from `voff` drawn on the frame buffer.
fn rasops_redraw(ri: &RasopsInfo, m: Mode, scr: &RasopsScreen, voff: usize) {
    let cells = scr.cells().from(voff);
    let (rows, cols) = (ri.ri_rows.load(Relaxed), ri.ri_cols.load(Relaxed));
    for row in 0..rows {
        for col in 0..cols {
            let i = ux(i64::from(row) * i64::from(cols) + i64::from(col));
            if let Some(cell) = cells.get(i) {
                let (uc, attr) = unpack(cell);
                let _ = ri.ri_putchar(m, row, col, uc, attr);
            }
        }
    }
}

/// `rasops_doswitch`: show the screen `show_screen` asked for: the cursor off, the screen
/// shown before hidden, the frame buffer redrawn from the new one's cells, its cursor on,
/// then the switch's callback told.
pub fn rasops_doswitch(ri: &RasopsInfo) {
    let (old, scr, cb) = {
        let mut sw = ri.sw.lock();
        let Some(scr) = sw.target.clone() else {
            return;
        };
        let old = sw.active.replace(scr.clone());
        (old, scr, sw.cb.take())
    };
    let m = ri.mode();
    let _ = rasops_cursor(
        ri,
        m,
        old.as_deref().map(RasopsScreen::display),
        false,
        0,
        0,
    );
    if let Some(o) = &old {
        o.rs_visible.store(false, Relaxed);
    }
    let _ = ri.ri_eraserows(m, 0, ri.ri_rows.load(Relaxed), scr.rs_defattr);
    scr.rs_visible.store(true, Relaxed);
    scr.rs_visibleoffset.store(scr.rs_dispoffset, Relaxed);
    rasops_redraw(ri, m, &scr, scr.rs_dispoffset);
    let crow = scr.rs_crow.load(Relaxed);
    if crow != -1 {
        let _ = rasops_cursor(
            ri,
            m,
            Some(scr.display()),
            true,
            crow,
            scr.rs_ccol.load(Relaxed),
        );
    }
    drop(old);
    if let Some(cb) = cb {
        let _ = cb.call(Ok(()), false);
    }
}

/// `rasops_getchar`: the cell at (`row`, `col`) of the screen shown; `EINVAL` when none is
/// shown or the cell is off the screen.
pub fn rasops_getchar(ri: &RasopsInfo, row: i32, col: i32) -> Result<WsdisplayCharcell, Errno> {
    let cols = ri.ri_cols.load(Relaxed);
    if !row_in(ri, row) || !(0..cols).contains(&col) {
        return Err(Errno::EINVAL);
    }
    let sw = ri.sw.lock();
    let scr = sw.active.as_ref().ok_or(Errno::EINVAL)?;
    let i = ux(i64::from(row) * i64::from(cols) + i64::from(col));
    let (uc, attr) = unpack(scr.display().get(i).ok_or(Errno::EINVAL)?);
    Ok(WsdisplayCharcell { uc, attr })
}

/// `rasops_vcons_putchar`: the cell stored, and drawn when the screen is shown (scrolled back
/// to its own cells first).
fn rasops_vcons_putchar(
    scr: &RasopsScreen,
    row: i32,
    col: i32,
    uc: u32,
    attr: u32,
) -> Result<(), Errno> {
    let ri = scr.ri;
    let cols = ri.ri_cols.load(Relaxed);
    if !row_in(ri, row) || !(0..cols).contains(&col) {
        return Ok(());
    }
    let visible = scr.rs_visible.load(Relaxed);
    if visible && scr.rs_visibleoffset.load(Relaxed) != scr.rs_dispoffset {
        rasops_scrollback_screen(ri, scr, 0);
    }
    let i = ux(i64::from(row) * i64::from(cols) + i64::from(col));
    scr.display().set(i, pack(uc, attr));
    if !visible {
        return Ok(());
    }
    ri.ri_putchar(ri.mode(), row, col, uc, attr)
}

/// `rasops_vcons_copycols`: the cells moved, and the frame buffer's (or, write-only, the
/// cells redrawn).
fn rasops_vcons_copycols(
    scr: &RasopsScreen,
    row: i32,
    src: i32,
    dst: i32,
    num: i32,
) -> Result<(), Errno> {
    let ri = scr.ri;
    if !row_in(ri, row) {
        return Ok(());
    }
    let cols = i64::from(ri.ri_cols.load(Relaxed));
    let Some((src, dst, num)) = clip_copy(src.into(), dst.into(), num.into(), cols) else {
        return Ok(());
    };
    let line = i64::from(row) * cols;
    let d = scr.display();
    d.copy_within(ux(line + src), ux(line + dst), ux(num));
    if !scr.rs_visible.load(Relaxed) {
        return Ok(());
    }
    let m = ri.mode();
    if ri.ri_flg.load(Relaxed) & RI_WRONLY == 0 {
        return ri.ri_copycols(m, row, src as i32, dst as i32, num as i32);
    }
    for col in dst..dst + num {
        if let Some(cell) = d.get(ux(line + col)) {
            let (uc, attr) = unpack(cell);
            ri.ri_putchar(m, row, col as i32, uc, attr)?;
        }
    }
    Ok(())
}

/// `rasops_vcons_erasecols`: blanks stored, and erased when the screen is shown.
fn rasops_vcons_erasecols(
    scr: &RasopsScreen,
    row: i32,
    col: i32,
    num: i32,
    attr: u32,
) -> Result<(), Errno> {
    let ri = scr.ri;
    if !row_in(ri, row) {
        return Ok(());
    }
    let cols = i64::from(ri.ri_cols.load(Relaxed));
    let Some((col, num)) = clip_erase(col.into(), num.into(), cols) else {
        return Ok(());
    };
    scr.display().fill(
        ux(i64::from(row) * cols + col),
        ux(num),
        pack(u32::from(b' '), attr),
    );
    if !scr.rs_visible.load(Relaxed) {
        return Ok(());
    }
    ri.ri_erasecols(ri.mode(), row, col as i32, num as i32, attr)
}

/// `rasops_vcons_copyrows`: the rows moved in the store (a scroll of the whole screen pushes
/// its top rows into the scrollback), and on the frame buffer: moved, or, write-only, each
/// cell that changes redrawn.
fn rasops_vcons_copyrows(scr: &RasopsScreen, src: i32, dst: i32, num: i32) -> Result<(), Errno> {
    let ri = scr.ri;
    let rows = i64::from(ri.ri_rows.load(Relaxed));
    let Some((src, dst, num)) = clip_copy(src.into(), dst.into(), num.into(), rows) else {
        return Ok(());
    };
    let cols = i64::from(ri.ri_cols.load(Relaxed));
    let sb = scr.rs_sbscreens;
    let all = scr.cells();
    if dst == 0 && src + num == rows && sb > 0 {
        all.copy_within(ux(src * cols), 0, ux(rows * cols) * sb);
    }

    let d = scr.display();
    let visible = scr.rs_visible.load(Relaxed);
    let m = ri.mode();
    if ri.ri_flg.load(Relaxed) & RI_WRONLY == 0 || !visible {
        d.copy_within(ux(src * cols), ux(dst * cols), ux(num * cols));
        if !visible {
            return Ok(());
        }
        return ri.ri_copyrows(m, src as i32, dst as i32, num as i32);
    }

    // Write-only: each destination cell whose contents change is stored and drawn, the rows
    // walked so that a source row is read before it is overwritten.
    let srcofs = (src - dst) * cols;
    for mv in 0..num {
        let row = if srcofs > 0 {
            dst + mv
        } else {
            dst + num - 1 - mv
        };
        for col in 0..cols {
            let off = row * cols + col;
            let (Some(old), Some(new)) = (d.get(ux(off)), d.get(ux(off + srcofs))) else {
                continue;
            };
            if old == new {
                continue;
            }
            d.set(ux(off), new);
            let (uc, attr) = unpack(new);
            ri.ri_putchar(m, row as i32, col as i32, uc, attr)?;
        }
    }
    Ok(())
}

/// `rasops_vcons_eraserows`: blank rows stored, and erased when the screen is shown.
fn rasops_vcons_eraserows(scr: &RasopsScreen, row: i32, num: i32, attr: u32) -> Result<(), Errno> {
    let ri = scr.ri;
    let rows = i64::from(ri.ri_rows.load(Relaxed));
    let Some((row, num)) = clip_erase(row.into(), num.into(), rows) else {
        return Ok(());
    };
    let cols = i64::from(ri.ri_cols.load(Relaxed));
    scr.display()
        .fill(ux(row * cols), ux(num * cols), pack(u32::from(b' '), attr));
    if !scr.rs_visible.load(Relaxed) {
        return Ok(());
    }
    ri.ri_eraserows(ri.mode(), row as i32, num as i32, attr)
}

/// `rasops_wronly_putchar`: the cell stored and drawn.
fn rasops_wronly_putchar(
    ri: &RasopsInfo,
    m: Mode,
    bs: Cells<'_>,
    row: i32,
    col: i32,
    uc: u32,
    attr: u32,
) -> Result<(), Errno> {
    let cols = ri.ri_cols.load(Relaxed);
    if !row_in(ri, row) || !(0..cols).contains(&col) {
        return Ok(());
    }
    bs.set(
        ux(i64::from(row) * i64::from(cols) + i64::from(col)),
        pack(uc, attr),
    );
    ri.ri_putchar(m, row, col, uc, attr)
}

/// `rasops_wronly_copycols`: the cells moved, then each drawn from the store.
fn rasops_wronly_copycols(
    ri: &RasopsInfo,
    m: Mode,
    bs: Cells<'_>,
    row: i32,
    src: i32,
    dst: i32,
    num: i32,
) -> Result<(), Errno> {
    if !row_in(ri, row) {
        return Ok(());
    }
    let cols = i64::from(ri.ri_cols.load(Relaxed));
    let Some((src, dst, num)) = clip_copy(src.into(), dst.into(), num.into(), cols) else {
        return Ok(());
    };
    let line = i64::from(row) * cols;
    bs.copy_within(ux(line + src), ux(line + dst), ux(num));
    for col in dst..dst + num {
        if let Some(cell) = bs.get(ux(line + col)) {
            let (uc, attr) = unpack(cell);
            ri.ri_putchar(m, row, col as i32, uc, attr)?;
        }
    }
    Ok(())
}

/// `rasops_wronly_erasecols`: blanks stored, the cells erased.
fn rasops_wronly_erasecols(
    ri: &RasopsInfo,
    m: Mode,
    bs: Cells<'_>,
    row: i32,
    col: i32,
    num: i32,
    attr: u32,
) -> Result<(), Errno> {
    if !row_in(ri, row) {
        return Ok(());
    }
    let cols = i64::from(ri.ri_cols.load(Relaxed));
    let Some((col, num)) = clip_erase(col.into(), num.into(), cols) else {
        return Ok(());
    };
    bs.fill(
        ux(i64::from(row) * cols + col),
        ux(num),
        pack(u32::from(b' '), attr),
    );
    ri.ri_erasecols(m, row, col as i32, num as i32, attr)
}

/// `rasops_wronly_copyrows`: the rows moved, then each cell of them drawn from the store.
fn rasops_wronly_copyrows(
    ri: &RasopsInfo,
    m: Mode,
    bs: Cells<'_>,
    src: i32,
    dst: i32,
    num: i32,
) -> Result<(), Errno> {
    let rows = i64::from(ri.ri_rows.load(Relaxed));
    let Some((src, dst, num)) = clip_copy(src.into(), dst.into(), num.into(), rows) else {
        return Ok(());
    };
    let cols = i64::from(ri.ri_cols.load(Relaxed));
    bs.copy_within(ux(src * cols), ux(dst * cols), ux(num * cols));
    for row in dst..dst + num {
        for col in 0..cols {
            if let Some(cell) = bs.get(ux(row * cols + col)) {
                let (uc, attr) = unpack(cell);
                ri.ri_putchar(m, row as i32, col as i32, uc, attr)?;
            }
        }
    }
    Ok(())
}

/// `rasops_wronly_eraserows`: blank rows stored, the rows erased.
fn rasops_wronly_eraserows(
    ri: &RasopsInfo,
    m: Mode,
    bs: Cells<'_>,
    row: i32,
    num: i32,
    attr: u32,
) -> Result<(), Errno> {
    let rows = i64::from(ri.ri_rows.load(Relaxed));
    let Some((row, num)) = clip_erase(row.into(), num.into(), rows) else {
        return Ok(());
    };
    let cols = i64::from(ri.ri_cols.load(Relaxed));
    bs.fill(ux(row * cols), ux(num * cols), pack(u32::from(b' '), attr));
    ri.ri_eraserows(m, row as i32, num as i32, attr)
}

/// `rasops_wronly_do_cursor`: the cell at the cursor drawn again from the store, its colours
/// swapped when the cursor is `lit`.
fn rasops_wronly_do_cursor(
    ri: &RasopsInfo,
    m: Mode,
    bs: Option<Cells<'_>>,
    lit: bool,
) -> Result<(), Errno> {
    let (row, col) = (ri.ri_crow.load(Relaxed), ri.ri_ccol.load(Relaxed));
    let off = i64::from(row) * i64::from(ri.ri_cols.load(Relaxed)) + i64::from(col);
    let Some(cell) = bs.and_then(|bs| bs.get(usize::try_from(off).ok()?)) else {
        return Ok(());
    };
    let (uc, mut attr) = unpack(cell);
    if lit {
        let fg = (attr >> 24) & 0xf;
        let bg = (attr >> 16) & 0xf;
        attr = (attr & 0xffff) | (fg << 16) | (bg << 24);
    }
    ri.ri_putchar(m, row, col, uc, attr)
}

/// `rasops_add_font`: `font` (its `glyphs` copied in by the display) added to wsfont, when its
/// metrics are the current font's and it is ISO-encoded; `EEXIST` when wsfont refuses it.
fn rasops_add_font(
    cur: &WsFont,
    font: &mut WsdisplayFont,
    glyphs: MArray<u8>,
) -> Result<(), Errno> {
    if font.fontwidth != cur.fontwidth() || font.fontheight != cur.fontheight() {
        return Err(Errno::EINVAL);
    }
    if font.encoding != WSDISPLAY_FONTENC_ISO {
        return Err(Errno::EINVAL);
    }
    let f = WsFont::loaded(font, glyphs)?;
    // A name collision, or the list full.
    wsfont_add(f).map_err(|_| Errno::EEXIST)?;
    // Not to be stored in the display's list.
    font.index = -1;
    Ok(())
}

/// `rasops_use_font`: the font named in `font` (an empty name: the first of the current
/// metrics) locked and drawn with from now on; `ENOENT` when no font has the name, `EINVAL`
/// when it has other metrics.
fn rasops_use_font(ri: &RasopsInfo, cur: &WsFont, font: &WsdisplayFont) -> Result<(), Errno> {
    let len = font
        .name
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(font.name.len());
    let name = (len > 0).then_some(&font.name[..len]);
    let Some(cookie) = wsfont_find(name, cur.fontwidth() as i32, cur.fontheight() as i32, 0) else {
        return Err(if wsfont_find(name, 0, 0, 0).is_none() {
            Errno::ENOENT
        } else {
            Errno::EINVAL
        });
    };
    let Ok((_, wsf)) = wsfont_lock(cookie, WSDISPLAY_FONTORDER_KNOWN, WSDISPLAY_FONTORDER_KNOWN)
    else {
        return Err(Errno::EINVAL);
    };
    let _ = wsfont_unlock(ri.ri_wsfcookie.load(Relaxed));
    ri.ri_wsfcookie.store(cookie, Relaxed);
    ri.ri_font.set(Some(wsf));
    ri.ri_fontscale
        .store((wsf.fontheight() * wsf.stride()) as i32, Relaxed);
    Ok(())
}

/// `rasops_load_font` (`WSDISPLAYIO_LDFONT` and `WSDISPLAYIO_USEFONT`): with `glyphs`, add the
/// font userland sent; without, draw with the font it names.
pub fn rasops_load_font(
    ri: &RasopsInfo,
    font: &mut WsdisplayFont,
    glyphs: Option<MArray<u8>>,
) -> Result<(), Errno> {
    let Some(cur) = ri
        .ri_font
        .get()
        .filter(|_| ri.ri_flg.load(Relaxed) & RI_CFGDONE != 0)
    else {
        return Err(Errno::EINVAL);
    };
    match glyphs {
        Some(glyphs) => rasops_add_font(cur, font, glyphs),
        None => rasops_use_font(ri, cur, font),
    }
}

/// `rasops_list_font` (`WSDISPLAYIO_LISTFONT`): the `font.index`th font of wsfont's list, its
/// record without the cookie and the data; `EINVAL` past the last.
pub fn rasops_list_font(ri: &RasopsInfo, font: &mut WsdisplayFont) -> Result<(), Errno> {
    if ri.ri_flg.load(Relaxed) & RI_CFGDONE == 0 || ri.ri_font.get().is_none() {
        return Err(Errno::EINVAL);
    }
    if font.index < 0 {
        return Err(Errno::EINVAL);
    }
    let mut cnt = font.index;
    let mut found = None;
    wsfont_enum(|f| {
        if cnt == 0 {
            found = Some(f);
            return true;
        }
        cnt -= 1;
        false
    });
    let f = found.ok_or(Errno::EINVAL)?;
    let index = font.index;
    *font = f.abi();
    font.index = index;
    Ok(())
}

/// `rasops_scrollback` of one screen: show its cells `lines` rows further down (up when
/// negative), within its scrollback; 0 returns to its own cells.
fn rasops_scrollback_screen(ri: &RasopsInfo, scr: &RasopsScreen, lines: i32) {
    let disp = scr.rs_dispoffset;
    let old = scr.rs_visibleoffset.load(Relaxed);
    let new = if lines == 0 {
        disp
    } else {
        let cols = i64::from(ri.ri_cols.load(Relaxed));
        let off = i64::try_from(old).unwrap_or(i64::MAX) + i64::from(lines) * cols;
        ux(off.clamp(0, i64::try_from(disp).unwrap_or(i64::MAX)))
    };
    scr.rs_visibleoffset.store(new, Relaxed);
    if new == old {
        return;
    }
    let m = ri.mode();
    let _ = rasops_cursor(ri, m, Some(scr.display()), false, 0, 0);
    let _ = ri.ri_eraserows(m, 0, ri.ri_rows.load(Relaxed), scr.rs_defattr);
    rasops_redraw(ri, m, scr, new);
    let crow = scr.rs_crow.load(Relaxed);
    if crow != -1 && new == disp {
        let _ = rasops_cursor(
            ri,
            m,
            Some(scr.display()),
            true,
            crow,
            scr.rs_ccol.load(Relaxed),
        );
    }
}

/// `rasops_scrollback`: scroll the screen drawn through `ops` (another driver's is left
/// alone).
pub fn rasops_scrollback(ri: &RasopsInfo, ops: &dyn WsEmulOps, lines: i32) {
    if let Some(scr) = screen_of(ri, ops) {
        rasops_scrollback_screen(ri, scr, lines);
    }
}

/// `rasops_claim_framebuffer`: the frame buffer at `base` of `size` bytes has a console
/// driver.
pub fn rasops_claim_framebuffer(base: Paddr, size: Psize) {
    let entry = MBox::new(
        M_DEVBUF,
        M_WAITOK,
        RasopsFramebuffer {
            rf_list: ListEntry::new(),
            rf_base: base,
            rf_size: size,
        },
    );
    if let Some(entry) = entry {
        RASOPS_FRAMEBUFFERS.lock().insert_head(MBox::leak(entry));
    }
}

/// `rasops_check_framebuffer`: whether a claimed frame buffer holds `base`.
pub fn rasops_check_framebuffer(base: Paddr) -> bool {
    RASOPS_FRAMEBUFFERS.lock().iter().any(|rf| {
        base >= rf.rf_base && base.as_usize() - rf.rf_base.as_usize() < rf.rf_size.as_usize()
    })
}

/// The C's cookie `ri`: the one screen of an info without `RI_VCONS`, drawn directly (or
/// through the write-only operations).
impl WsEmulOps for RasopsInfo {
    fn cursor(&self, on: bool, row: i32, col: i32) -> Result<(), Errno> {
        rasops_cursor(self, self.mode(), self.wronly_cells(), on, row, col)
    }

    fn mapchar(&self, c: i32) -> (u32, i32) {
        rasops_mapchar(self, c)
    }

    fn putchar(&self, row: i32, col: i32, uc: u32, attr: u32) -> Result<(), Errno> {
        let m = self.mode();
        match self.wronly_cells().filter(|_| m.wronly_ops) {
            Some(bs) => rasops_wronly_putchar(self, m, bs, row, col, uc, attr),
            None => self.ri_putchar(m, row, col, uc, attr),
        }
    }

    fn copycols(&self, row: i32, srccol: i32, dstcol: i32, ncols: i32) -> Result<(), Errno> {
        let m = self.mode();
        match self.wronly_cells().filter(|_| m.wronly_ops) {
            Some(bs) => rasops_wronly_copycols(self, m, bs, row, srccol, dstcol, ncols),
            None => self.ri_copycols(m, row, srccol, dstcol, ncols),
        }
    }

    fn erasecols(&self, row: i32, startcol: i32, ncols: i32, attr: u32) -> Result<(), Errno> {
        let m = self.mode();
        match self.wronly_cells().filter(|_| m.wronly_ops) {
            Some(bs) => rasops_wronly_erasecols(self, m, bs, row, startcol, ncols, attr),
            None => self.ri_erasecols(m, row, startcol, ncols, attr),
        }
    }

    fn copyrows(&self, srcrow: i32, dstrow: i32, nrows: i32) -> Result<(), Errno> {
        let m = self.mode();
        match self.wronly_cells().filter(|_| m.wronly_ops) {
            Some(bs) => rasops_wronly_copyrows(self, m, bs, srcrow, dstrow, nrows),
            None => self.ri_copyrows(m, srcrow, dstrow, nrows),
        }
    }

    fn eraserows(&self, row: i32, nrows: i32, attr: u32) -> Result<(), Errno> {
        let m = self.mode();
        match self.wronly_cells().filter(|_| m.wronly_ops) {
            Some(bs) => rasops_wronly_eraserows(self, m, bs, row, nrows, attr),
            None => self.ri_eraserows(m, row, nrows, attr),
        }
    }

    fn pack_attr(&self, fg: i32, bg: i32, flags: i32) -> Result<u32, Errno> {
        self.ri_pack_attr(fg, bg, flags)
    }

    fn unpack_attr(&self, attr: u32) -> (i32, i32, i32) {
        rasops_unpack_attr(attr)
    }
}

/// The `rasops_vcons_*` operations of a virtual screen.
impl WsEmulOps for ScreenHandle {
    fn cursor(&self, on: bool, row: i32, col: i32) -> Result<(), Errno> {
        let scr = &*self.0;
        scr.rs_crow.store(if on { row } else { -1 }, Relaxed);
        scr.rs_ccol.store(if on { col } else { -1 }, Relaxed);
        if !scr.rs_visible.load(Relaxed) {
            return Ok(());
        }
        rasops_cursor(scr.ri, scr.ri.mode(), Some(scr.display()), on, row, col)
    }

    fn mapchar(&self, c: i32) -> (u32, i32) {
        rasops_mapchar(self.0.ri, c)
    }

    fn putchar(&self, row: i32, col: i32, uc: u32, attr: u32) -> Result<(), Errno> {
        rasops_vcons_putchar(&self.0, row, col, uc, attr)
    }

    fn copycols(&self, row: i32, srccol: i32, dstcol: i32, ncols: i32) -> Result<(), Errno> {
        rasops_vcons_copycols(&self.0, row, srccol, dstcol, ncols)
    }

    fn erasecols(&self, row: i32, startcol: i32, ncols: i32, attr: u32) -> Result<(), Errno> {
        rasops_vcons_erasecols(&self.0, row, startcol, ncols, attr)
    }

    fn copyrows(&self, srcrow: i32, dstrow: i32, nrows: i32) -> Result<(), Errno> {
        rasops_vcons_copyrows(&self.0, srcrow, dstrow, nrows)
    }

    fn eraserows(&self, row: i32, nrows: i32, attr: u32) -> Result<(), Errno> {
        rasops_vcons_eraserows(&self.0, row, nrows, attr)
    }

    fn pack_attr(&self, fg: i32, bg: i32, flags: i32) -> Result<u32, Errno> {
        let ri = self.0.ri;
        ri.ri_pack_attr(fg, bg, flags)
    }

    fn unpack_attr(&self, attr: u32) -> (i32, i32, i32) {
        rasops_unpack_attr(attr)
    }
}

/// Host tests: the rotated-font and claim lists forgotten (their entries stay, leaked).
#[cfg(test)]
pub(crate) fn rasops_test_reset() {
    let rot = ROTATEDFONTS.lock();
    while rot.pop_head().is_some() {}
    drop(rot);
    let fbs = RASOPS_FRAMEBUFFERS.lock();
    while fbs.pop_head().is_some() {}
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    // LZ's eight tests over the kernel's info, and the redesign's own: the margins and the
    // full clear, the write-only scroll that redraws only what changes, the scrollback, the
    // fonts userland loads, a switch finished by the task queue and its callback told once,
    // a turned display (both ways) against the depth's own drawing, and arguments off the
    // screen in every family drawing nothing.

    use std::boxed::Box;
    use std::sync::MutexGuard;
    use std::vec;
    use std::vec::Vec;

    use hal::dev::dma::{DmaBuf, DmaReq};
    use hal::mem::malloc::{M_WAITOK, MArray};
    use sysdefs::dev::wscons::io::{WSDISPLAY_FONTENC_ISO, WSDISPLAY_FONTORDER_L2R, WsdisplayFont};

    use super::*;
    use crate::base::task::task_del;
    use crate::dev::pv::virtio::FakeDma;
    use crate::dev::wscons::wsemul::{WSCOL_BLUE, WSCOL_WHITE};

    /// The tests share wsfont's list (under its tests' lock) and rasops's lists.
    pub(crate) fn setup() -> MutexGuard<'static, ()> {
        let g = crate::dev::wsfont::wsfont::tests::setup();
        rasops_test_reset();
        g
    }

    static DMA: FakeDma = FakeDma::new();

    /// A frame buffer of `len` bytes, every byte 0x5a.
    pub(crate) fn fb(len: usize) -> FrameBuf {
        let d = DmaBuf::alloc(
            &DMA,
            &DmaReq {
                size: len,
                ..DmaReq::default()
            },
        )
        .expect("frame buffer");
        let f = FrameBuf::from_dma(d);
        assert!(f.put(0, &vec![0x5au8; len]));
        f
    }

    /// A fresh info, for ever, as a driver's softc holds one.
    pub(crate) fn info() -> &'static RasopsInfo {
        Box::leak(Box::new(RasopsInfo::new()))
    }

    /// The layout of a `depth`-bit frame buffer of `width` by `height`, `pad` bytes past each
    /// line.
    pub(crate) fn cfg(depth: i32, width: i32, height: i32, pad: i32, flg: i32) -> RasopsCfg {
        RasopsCfg {
            depth,
            width,
            height,
            // 15 bits are stored in 16 (`rasops_reconfig`'s `bpp`).
            stride: width * if depth == 15 { 16 } else { depth } / 8 + pad,
            flg,
            ..RasopsCfg::default()
        }
    }

    /// An info configured as `c` on a fresh frame buffer, for `rows` by `cols`.
    pub(crate) fn init(
        c: &RasopsCfg,
        rows: i32,
        cols: i32,
    ) -> (&'static RasopsInfo, Option<&'static ScreenHandle>) {
        let ri = info();
        let s = rasops_init(ri, c, fb((c.stride * c.height) as usize), rows, cols).expect("init");
        (ri, s)
    }

    /// A font of `numchars` glyphs from `firstchar` 32, `w` by `h`, `stride` bytes a row, its
    /// bytes a pattern, as LDFONT would give it.
    pub(crate) fn synth(w: u32, h: u32, stride: u32, numchars: i32) -> &'static WsFont {
        let mut f = WsdisplayFont {
            firstchar: 32,
            numchars,
            encoding: WSDISPLAY_FONTENC_ISO,
            fontwidth: w,
            fontheight: h,
            stride,
            bitorder: WSDISPLAY_FONTORDER_L2R,
            byteorder: WSDISPLAY_FONTORDER_L2R,
            ..WsdisplayFont::default()
        };
        f.name[..5].copy_from_slice(b"synth");
        let n = (h * stride) as usize * numchars as usize;
        let data = MArray::new(M_DEVBUF, M_WAITOK, n, |i| (i as u8).wrapping_mul(37) ^ 0x5a)
            .expect("glyphs");
        Box::leak(Box::new(WsFont::loaded(&f, data).expect("font")))
    }

    /// The 32-bit word at byte `off` of the frame buffer.
    pub(crate) fn px(ri: &RasopsInfo, off: usize) -> u32 {
        let mut w = [0u32];
        assert!(ri.fb().expect("fb").get(off, &mut w));
        w[0]
    }

    /// Every word of the frame buffer.
    pub(crate) fn words(ri: &RasopsInfo) -> Vec<u32> {
        let fb = ri.fb().expect("fb");
        let mut v = vec![0u32; fb.len() / 4];
        assert!(fb.get(0, &mut v));
        v
    }

    /// The byte of pixel (`x`, `y`) of the frame buffer's cell (`row`, `col`), 32 bits.
    pub(crate) fn cell_px(ri: &RasopsInfo, row: i32, col: i32, x: usize, y: usize) -> usize {
        let g = ri.geometry();
        g.bits
            + (row * g.yscale) as usize
            + (col * g.xscale) as usize
            + y * g.stride as usize
            + x * 4
    }

    /// The value of pixel (`x`, `y`) of the frame buffer (from its first byte), whatever the
    /// depth: the bit, the nibble (the left pixel in the high one), the byte, the 16-bit word,
    /// the three bytes (`c >> 16`, `c >> 8`, `c`) or the 32-bit word.
    pub(crate) fn pixel_at(ri: &RasopsInfo, x: usize, y: usize) -> u32 {
        let g = ri.geometry();
        let fb = ri.fb().expect("fb");
        let line = y * g.stride as usize;
        let mut b = [0u8; 4];
        match g.depth {
            1 => {
                assert!(fb.get(line + x / 8, &mut b[..1]));
                u32::from(b[0] >> (x % 8)) & 1
            }
            4 => {
                assert!(fb.get(line + x / 2, &mut b[..1]));
                u32::from(b[0] >> (4 * (1 - x % 2))) & 0xf
            }
            8 => {
                assert!(fb.get(line + x, &mut b[..1]));
                u32::from(b[0])
            }
            15 | 16 => {
                assert!(fb.get(line + 2 * x, &mut b[..2]));
                u32::from(u16::from_le_bytes([b[0], b[1]]))
            }
            24 => {
                assert!(fb.get(line + 3 * x, &mut b[..3]));
                (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2])
            }
            _ => {
                assert!(fb.get(line + 4 * x, &mut b));
                u32::from_le_bytes(b)
            }
        }
    }

    /// The value [`pixel_at`] reads of a pixel drawn in `devcmap` value `c` at `depth`.
    pub(crate) fn pixel_of(depth: i32, c: u32) -> u32 {
        match depth {
            1 => c & 1,
            4 => c & 0xf,
            8 => c & 0xff,
            15 | 16 => c & 0xffff,
            24 => c & 0xff_ffff,
            _ => c,
        }
    }

    /// Whether any pixel of cell (`row`, `col`) is `color`.
    fn drawn(ri: &RasopsInfo, row: i32, col: i32, color: u32) -> bool {
        let f = ri.font().expect("font");
        (0..f.fontheight() as usize).any(|y| {
            (0..f.fontwidth() as usize).any(|x| px(ri, cell_px(ri, row, col, x, y)) == color)
        })
    }

    #[test]
    fn colormap() {
        assert_eq!(&RASOPS_CMAP[0..3], &[0, 0, 0]);
        assert_eq!(&RASOPS_CMAP[3..6], &[0x7f, 0, 0]);
        assert_eq!(&RASOPS_CMAP[21..24], &[0xc7, 0xc7, 0xc7]);
        assert_eq!(&RASOPS_CMAP[45..48], &[0xff, 0xff, 0xff]);
        assert_eq!(&RASOPS_CMAP[300..303], &[0xff, 0xff, 0xff]);
        assert_eq!(&RASOPS_CMAP[720..723], &[0, 0, 0]);
        assert_eq!(&RASOPS_CMAP[765..768], &[0xff, 0xff, 0xff]);
    }

    #[test]
    fn attributes() {
        assert_eq!(rasops_pack_cattr(0, 0, WSATTR_BLINK), Err(Errno::EINVAL));
        let a = rasops_pack_cattr(WSCOL_BLUE, WSCOL_WHITE, WSATTR_WSCOLORS | WSATTR_UNDERLINE);
        assert_eq!(
            a.map(rasops_unpack_attr),
            Ok((WSCOL_BLUE, WSCOL_WHITE, WSATTR_UNDERLINE))
        );
        let un = |r: Result<u32, Errno>| r.map(rasops_unpack_attr);
        assert_eq!(
            un(rasops_pack_cattr(1, 2, 0)),
            Ok((WS_DEFAULT_FG, WS_DEFAULT_BG, 0))
        );
        assert_eq!(
            un(rasops_pack_cattr(1, 2, WSATTR_WSCOLORS | WSATTR_REVERSE)),
            Ok((2, 1, 0))
        );
        assert_eq!(
            un(rasops_pack_cattr(1, 2, WSATTR_WSCOLORS | WSATTR_HILIT)),
            Ok((9, 2, 0))
        );
        assert_eq!(rasops_pack_mattr(0, 0, WSATTR_HILIT), Err(Errno::EINVAL));
        assert_eq!(un(rasops_pack_mattr(5, 5, WSATTR_REVERSE)), Ok((0, 1, 0)));
        assert_eq!(un(rasops_pack_mattr(5, 5, 0)), Ok((1, 0, 0)));
    }

    #[test]
    fn geometry_and_font_choice() {
        let _g = setup();
        let (ri, s) = init(&cfg(32, 640, 480, 0, 0), 50, 160);
        assert!(s.is_none());
        let f = ri.font().expect("font");
        assert_eq!((f.fontwidth(), f.fontheight()), (8, 16));
        let g = ri.geometry();
        assert_eq!((g.cols, g.rows), (80, 30));
        assert_eq!((g.xscale, g.yscale), (32, 16 * 640 * 4));
        assert_ne!(g.flg & RI_CFGDONE, 0);
        let d = ri.descr(b"std");
        assert_eq!(
            (&d.name[..4], d.ncols, d.nrows, d.fontwidth, d.fontheight),
            (&b"std\0"[..], 80, 30, 8, 16)
        );
        assert_eq!(
            d.capabilities,
            WSSCREEN_UNDERLINE | WSSCREEN_HILIT | WSSCREEN_WSCOLORS | WSSCREEN_REVERSE
        );
        // The frame buffer is taken once.
        let again = rasops_init(ri, &cfg(32, 640, 480, 0, 0), fb(640 * 480 * 4), 25, 80);
        assert_eq!(again.err(), Some(Errno::EBUSY));

        let (ri, _) = init(&cfg(32, 1280, 800, 0, RI_CENTER), 50, 160);
        let f = ri.font().expect("font");
        assert_eq!((f.fontwidth(), f.fontheight()), (12, 24));
        let g = ri.geometry();
        assert_eq!((g.cols, g.rows), (106, 33));
        assert_eq!(
            (g.emuwidth, g.xorigin, g.emuheight, g.yorigin),
            (1280, 0, 800, 0)
        );

        let c = RasopsCfg {
            stride: 4000,
            ..cfg(32, 1000, 700, 0, RI_CENTER)
        };
        let (ri, _) = init(&c, 25, 80);
        let g = ri.geometry();
        assert_eq!((g.cols, g.rows), (80, 25));
        assert_eq!((g.xorigin, g.yorigin, g.bits), (20, 50, 80 + 50 * 4000));

        let (ri, _) = init(&cfg(32, 1920, 640, 0, 0), 50, 160);
        assert_eq!(ri.font().map(WsFont::fontwidth), Some(16));

        let ri = info();
        let r = rasops_init(ri, &cfg(2, 640, 480, 0, 0), fb(640 * 480 / 4), 25, 80);
        assert_eq!(r.err(), Some(Errno::EINVAL));
        assert_eq!(ri.geometry().flg & RI_CFGDONE, 0);
    }

    #[test]
    fn devcmap_follows_the_channel_layout() {
        let _g = setup();
        let ri = info();
        let c = RasopsCfg {
            depth: 32,
            rnum: 8,
            gnum: 8,
            bnum: 8,
            rpos: 16,
            gpos: 8,
            bpos: 0,
            ..RasopsCfg::default()
        };
        ri.store_cfg(&c);
        rasops_init_devcmap(ri);
        assert_eq!(
            [ri.devcmap(0), ri.devcmap(1), ri.devcmap(4), ri.devcmap(15)],
            [0, 0x7f_0000, 0x7f, 0xff_ffff]
        );
        ri.store_cfg(&RasopsCfg {
            depth: 16,
            rnum: 5,
            gnum: 6,
            bnum: 5,
            rpos: 11,
            gpos: 5,
            bpos: 0,
            ..RasopsCfg::default()
        });
        rasops_init_devcmap(ri);
        assert_eq!(ri.devcmap(9), 0xf800_f800);
        ri.store_cfg(&RasopsCfg {
            depth: 1,
            ..RasopsCfg::default()
        });
        rasops_init_devcmap(ri);
        assert_eq!((ri.devcmap(0), ri.devcmap(3)), (0, 0xffff_ffff));
        // rasops32's default channels: red in the low byte.
        let (ri, _) = init(&cfg(32, 640, 480, 0, 0), 25, 80);
        assert_eq!((ri.devcmap(1), ri.devcmap(4)), (0x7f, 0x7f_0000));
    }

    #[test]
    fn erase_and_copy_on_the_frame_buffer() {
        let _g = setup();
        let (ri, _) = init(&cfg(32, 640, 480, 0, 0), 25, 80);
        let blue = ri.devcmap(WSCOL_BLUE as u32);
        let bg = 0x5a5a_5a5a;
        let attr = ri
            .pack_attr(WSCOL_WHITE, WSCOL_BLUE, WSATTR_WSCOLORS)
            .expect("attr");
        ri.eraserows(2, 2, attr).expect("eraserows");
        assert_eq!(px(ri, cell_px(ri, 2, 0, 0, 0)), blue);
        assert_eq!(px(ri, cell_px(ri, 3, 79, 7, 15)), blue);
        assert_eq!(px(ri, cell_px(ri, 4, 0, 0, 0)), bg);
        assert_eq!(px(ri, cell_px(ri, 1, 0, 0, 15)), bg);
        ri.erasecols(6, 5, 3, attr).expect("erasecols");
        assert_eq!(px(ri, cell_px(ri, 6, 4, 7, 0)), bg);
        assert_eq!(px(ri, cell_px(ri, 6, 5, 0, 0)), blue);
        assert_eq!(px(ri, cell_px(ri, 6, 7, 7, 15)), blue);
        assert_eq!(px(ri, cell_px(ri, 6, 8, 0, 0)), bg);
        ri.copyrows(2, 10, 1).expect("copyrows");
        assert_eq!(px(ri, cell_px(ri, 10, 40, 3, 8)), blue);
        assert_eq!(px(ri, cell_px(ri, 11, 40, 3, 8)), bg);
        ri.copycols(6, 5, 20, 1).expect("copycols");
        assert_eq!(px(ri, cell_px(ri, 6, 20, 0, 0)), blue);
        assert_eq!(px(ri, cell_px(ri, 6, 21, 0, 0)), bg);
        ri.cursor(true, 10, 0).expect("cursor");
        assert_eq!(px(ri, cell_px(ri, 10, 0, 2, 2)), !blue);
        ri.cursor(false, 10, 0).expect("cursor");
        assert_eq!(px(ri, cell_px(ri, 10, 0, 2, 2)), blue);
        // A wide erase: the C's byte, half-word and word pieces.
        ri.erasecols(12, 1, 30, attr).expect("erasecols");
        assert_eq!(px(ri, cell_px(ri, 12, 0, 7, 0)), bg);
        assert_eq!(px(ri, cell_px(ri, 12, 30, 7, 15)), blue);
        assert_eq!(px(ri, cell_px(ri, 12, 31, 0, 0)), bg);
    }

    #[test]
    fn margins_and_the_full_clear() {
        let _g = setup();
        let c = RasopsCfg {
            stride: 4016,
            ..cfg(32, 1000, 700, 0, RI_CENTER | RI_CLEARMARGINS)
        };
        let (ri, _) = init(&c, 25, 80);
        let g = ri.geometry();
        assert_eq!(px(ri, 0), 0);
        assert_eq!(px(ri, g.bits - 4), 0);
        assert_eq!(px(ri, g.bits), 0x5a5a_5a5a);
        assert_eq!(px(ri, g.bits + g.emustride as usize - 4), 0x5a5a_5a5a);
        assert_eq!(px(ri, g.bits + g.emustride as usize), 0);
        assert_eq!(px(ri, (c.stride * c.height) as usize - 4), 0);

        let (ri, _) = init(&cfg(32, 640, 480, 4, RI_FULLCLEAR), 25, 80);
        let attr = ri
            .pack_attr(WSCOL_WHITE, WSCOL_BLUE, WSATTR_WSCOLORS)
            .expect("attr");
        let blue = ri.devcmap(WSCOL_BLUE as u32);
        ri.eraserows(0, ri.geometry().rows, attr)
            .expect("eraserows");
        assert!(words(ri).iter().all(|&w| w == blue));
    }

    #[test]
    fn virtual_screens_keep_a_backing_store() {
        let _g = setup();
        let (ri, s) = init(
            &cfg(32, 640, 480, 0, RI_VCONS | RI_WRONLY | RI_CLEAR),
            25,
            80,
        );
        let first = s.expect("the first screen");
        assert_eq!(ri.nscreens(), 1);
        let white = ri.devcmap(WSCOL_WHITE as u32);
        let attr = first
            .pack_attr(WSCOL_WHITE, WSCOL_BLUE, WSATTR_WSCOLORS)
            .expect("attr");
        first.putchar(3, 4, u32::from(b'X'), attr).expect("putchar");
        assert_eq!(
            rasops_getchar(ri, 3, 4),
            Ok(WsdisplayCharcell {
                uc: u32::from(b'X'),
                attr
            })
        );
        assert!(drawn(ri, 3, 4, white));
        let rows = ri.geometry().rows;
        first.copyrows(1, 0, rows - 1).expect("copyrows");
        assert_eq!(rasops_getchar(ri, 2, 4).map(|c| c.uc), Ok(u32::from(b'X')));
        assert_eq!(rasops_getchar(ri, 3, 4).map(|c| c.uc), Ok(u32::from(b' ')));
        assert!(drawn(ri, 2, 4, white) && !drawn(ri, 3, 4, white));
        assert_eq!(rasops_getchar(ri, rows, 0), Err(Errno::EINVAL));

        // A second screen is hidden: what it draws stays in its cells.
        let second = rasops_alloc_screen(ri).expect("alloc");
        assert_eq!(ri.nscreens(), 2);
        let before = words(ri);
        second
            .ops
            .putchar(0, 0, u32::from(b'Y'), attr)
            .expect("putchar");
        assert_eq!(words(ri), before);
        // Shown, the frame buffer is drawn again from them.
        rasops_show_screen(ri, &*second.ops, true, None).expect("show");
        assert_eq!(rasops_getchar(ri, 0, 0).map(|c| c.uc), Ok(u32::from(b'Y')));
        assert!(drawn(ri, 0, 0, white) && !drawn(ri, 2, 4, white));
        rasops_show_screen(ri, first, true, None).expect("show");
        assert!(drawn(ri, 2, 4, white) && !drawn(ri, 0, 0, white));
        rasops_free_screen(ri, &*second.ops);
        drop(second);
        assert_eq!(ri.nscreens(), 1);
    }

    #[test]
    fn write_only_scroll_redraws_only_the_cells_that_change() {
        let _g = setup();
        let (ri, s) = init(
            &cfg(32, 640, 480, 0, RI_VCONS | RI_WRONLY | RI_CLEAR),
            25,
            80,
        );
        let scr = s.expect("screen");
        let a = scr.pack_attr(0, 0, 0).expect("attr");
        let white = ri.devcmap(WS_DEFAULT_FG as u32);
        scr.putchar(0, 0, u32::from(b'A'), a).expect("putchar");
        scr.putchar(1, 0, u32::from(b'A'), a).expect("putchar");
        scr.putchar(1, 1, u32::from(b'B'), a).expect("putchar");
        // A pixel the scroll must not touch: its cell does not change.
        let poison = cell_px(ri, 0, 0, 0, 0);
        assert!(ri.fb().expect("fb").put(poison, &[0xdead_beefu32]));
        let rows = ri.geometry().rows;
        scr.copyrows(1, 0, rows - 1).expect("copyrows");
        assert_eq!(px(ri, poison), 0xdead_beef);
        assert_eq!(rasops_getchar(ri, 0, 1).map(|c| c.uc), Ok(u32::from(b'B')));
        assert!(drawn(ri, 0, 1, white) && !drawn(ri, 1, 1, white));
    }

    #[test]
    fn scrollback_shows_the_rows_scrolled_off_and_comes_back() {
        let _g = setup();
        let (ri, s) = init(&cfg(32, 640, 480, 0, RI_VCONS | RI_CLEAR), 25, 80);
        let scr = s.expect("screen");
        let a = scr.pack_attr(0, 0, 0).expect("attr");
        let white = ri.devcmap(WS_DEFAULT_FG as u32);
        scr.putchar(0, 0, u32::from(b'Q'), a).expect("putchar");
        let rows = ri.geometry().rows;
        scr.copyrows(1, 0, rows - 1).expect("copyrows");
        scr.eraserows(rows - 1, 1, a).expect("eraserows");
        assert!(!drawn(ri, 0, 0, white));
        rasops_scrollback(ri, scr, -1);
        assert!(drawn(ri, 0, 0, white));
        // Another driver's screen is left alone.
        rasops_scrollback(ri, ri, 1);
        assert!(drawn(ri, 0, 0, white));
        // A write shows the screen's own cells again.
        scr.putchar(5, 5, u32::from(b' '), a).expect("putchar");
        assert!(!drawn(ri, 0, 0, white));
    }

    #[test]
    fn fonts_are_added_listed_and_used() {
        let _g = setup();
        let (ri, _) = init(&cfg(32, 640, 480, 0, 0), 25, 80);
        let rec = |name: &[u8], w: u32, h: u32, encoding: i32| {
            let mut f = WsdisplayFont {
                firstchar: 32,
                numchars: 2,
                encoding,
                fontwidth: w,
                fontheight: h,
                stride: 1,
                bitorder: WSDISPLAY_FONTORDER_L2R,
                byteorder: WSDISPLAY_FONTORDER_L2R,
                ..WsdisplayFont::default()
            };
            f.name[..name.len()].copy_from_slice(name);
            f
        };
        let glyphs =
            |n: usize| Some(MArray::new(M_DEVBUF, M_WAITOK, n, |_| 0xffu8).expect("glyphs"));
        let iso = WSDISPLAY_FONTENC_ISO;
        assert_eq!(
            rasops_load_font(ri, &mut rec(b"x", 8, 8, iso), glyphs(16)),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            rasops_load_font(ri, &mut rec(b"x", 8, 16, 1), glyphs(32)),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            rasops_load_font(ri, &mut rec(b"x", 8, 16, iso), glyphs(5)),
            Err(Errno::EINVAL)
        );
        let mut f = rec(b"bars", 8, 16, iso);
        assert_eq!(rasops_load_font(ri, &mut f, glyphs(32)), Ok(()));
        assert_eq!(f.index, -1);
        assert_eq!(
            rasops_load_font(ri, &mut rec(b"bars", 8, 16, iso), glyphs(32)),
            Err(Errno::EEXIST)
        );

        // Used by name, it draws: every pixel of its glyphs is the foreground.
        assert_eq!(
            rasops_load_font(ri, &mut rec(b"bars", 0, 0, iso), None),
            Ok(())
        );
        assert_eq!(ri.font().map(WsFont::name), Some(&b"bars"[..]));
        let a = ri.pack_attr(0, 0, 0).expect("attr");
        ri.putchar(0, 0, 33, a).expect("putchar");
        let white = ri.devcmap(WS_DEFAULT_FG as u32);
        assert!((0..16).all(|y| (0..8).all(|x| px(ri, cell_px(ri, 0, 0, x, y)) == white)));
        // A character past its two glyphs draws its last one, never past its data.
        ri.putchar(1, 0, 200, a).expect("putchar");
        assert!((0..16).all(|y| (0..8).all(|x| px(ri, cell_px(ri, 1, 0, x, y)) == white)));

        assert_eq!(
            rasops_load_font(ri, &mut rec(b"nope", 0, 0, iso), None),
            Err(Errno::ENOENT)
        );
        assert_eq!(
            rasops_load_font(ri, &mut rec(b"Spleen 12x24", 0, 0, iso), None),
            Err(Errno::EINVAL)
        );
        assert_eq!(rasops_load_font(ri, &mut rec(b"", 0, 0, iso), None), Ok(()));
        assert_eq!(ri.font().map(WsFont::fontwidth), Some(8));
        // Before a configuration nothing is loaded.
        assert_eq!(
            rasops_load_font(info(), &mut rec(b"", 0, 0, iso), None),
            Err(Errno::EINVAL)
        );
    }

    #[test]
    fn mapchar_and_font_listing() {
        let _g = setup();
        let (ri, _) = init(&cfg(32, 640, 480, 0, 0), 25, 80);
        assert_eq!(ri.mapchar(i32::from(b'A')), (65, 5));
        assert_eq!(ri.mapchar(0x10), (u32::from(b'?'), 0));
        assert_eq!(ri.mapchar(0x263a), (u32::from(b'?'), 0));
        let mut f = WsdisplayFont {
            index: 1,
            ..WsdisplayFont::default()
        };
        assert_eq!(rasops_list_font(ri, &mut f), Ok(()));
        assert_eq!(&f.name[..12], b"Spleen 12x24");
        assert_eq!((f.index, f.cookie, f.data), (1, 0, 0));
        f.index = 50;
        assert_eq!(rasops_list_font(ri, &mut f), Err(Errno::EINVAL));
        f.index = -1;
        assert_eq!(rasops_list_font(ri, &mut f), Err(Errno::EINVAL));
    }

    #[test]
    fn framebuffer_claims() {
        let _g = setup();
        assert!(!rasops_check_framebuffer(Paddr::new(0x7000_1000)));
        rasops_claim_framebuffer(Paddr::new(0x7000_0000), Psize::new(0x10_0000));
        assert!(rasops_check_framebuffer(Paddr::new(0x7000_0000)));
        assert!(rasops_check_framebuffer(Paddr::new(0x7000_1000)));
        assert!(!rasops_check_framebuffer(Paddr::new(0x7010_0000)));
        assert!(!rasops_check_framebuffer(Paddr::new(0x6fff_ffff)));
    }

    #[test]
    fn a_depth_rasops_does_not_draw_is_refused() {
        // Every depth the C draws has its code; another (2 bits) is refused as the C's
        // `default:` refuses it, the info left unconfigured.
        let _g = setup();
        let ri = info();
        let r = rasops_init(ri, &cfg(2, 640, 480, 0, 0), fb(640 * 480 / 4), 25, 80);
        assert_eq!(r.err(), Some(Errno::EINVAL));
        assert_eq!(ri.geometry().flg & RI_CFGDONE, 0);
        assert_eq!(ri.putchar(0, 0, u32::from(b'A'), 0), Err(Errno::EINVAL));
    }

    static SWITCHED: AtomicI32 = AtomicI32::new(0);

    fn switched(_unit: i32, e: Result<(), Errno>, _waitok: bool) -> Result<(), Errno> {
        assert_eq!(e, Ok(()));
        SWITCHED.fetch_add(1, Relaxed);
        Ok(())
    }

    #[test]
    fn a_switch_with_a_callback_finishes_on_the_task_queue() {
        let _g = setup();
        let (ri, s) = init(&cfg(32, 640, 480, 0, RI_VCONS), 25, 80);
        let first = s.expect("screen");
        let second = rasops_alloc_screen(ri).expect("alloc");
        let n = SWITCHED.load(Relaxed);
        let cb = WsSwitchCb::test_new(0, switched);
        assert_eq!(
            rasops_show_screen(ri, &*second.ops, true, Some(cb)),
            Err(Errno::EAGAIN)
        );
        // The system queue's task, run here in its worker's place.
        if task_del(&SYSTQ, &ri.ri_switchtask) {
            rasops_doswitch(ri);
        }
        while SWITCHED.load(Relaxed) == n {
            std::thread::yield_now();
        }
        assert_eq!(SWITCHED.load(Relaxed), n + 1);
        assert_eq!(rasops_getchar(ri, 0, 0).map(|c| c.uc), Ok(u32::from(b' ')));
        // The callback is told once: a later switch at once does not call it again.
        assert_eq!(rasops_show_screen(ri, first, true, None), Ok(()));
        assert_eq!(SWITCHED.load(Relaxed), n + 1);
        // A screen that is not this info's is refused, and not counted when freed.
        assert_eq!(rasops_show_screen(ri, ri, true, None), Err(Errno::EINVAL));
        let (_, other) = init(&cfg(32, 640, 480, 0, RI_VCONS), 25, 80);
        let other = other.expect("screen");
        assert_eq!(
            rasops_show_screen(ri, other, true, None),
            Err(Errno::EINVAL)
        );
        rasops_free_screen(ri, other);
        assert_eq!(ri.nscreens(), 2);
    }

    #[test]
    fn arguments_off_the_screen_draw_nothing() {
        let _g = setup();
        let bad = [i32::MIN, -1, 30, 80, 1000, i32::MAX];
        for flg in [0, RI_VCONS, RI_VCONS | RI_WRONLY, RI_ROTATE_CW] {
            let (ri, s) = init(&cfg(32, 640, 480, 0, flg), 25, 80);
            let ops: &dyn WsEmulOps = match s {
                Some(h) => h,
                None => ri,
            };
            let a = ops
                .pack_attr(WSCOL_WHITE, WSCOL_BLUE, WSATTR_WSCOLORS)
                .expect("attr");
            let before = words(ri);
            for &v in &bad {
                let g = ri.geometry();
                let row_bad = v < 0 || v >= g.rows;
                let col_bad = v < 0 || v >= g.cols;
                if row_bad {
                    ops.putchar(v, 0, u32::from(b'A'), a).expect("putchar");
                    ops.erasecols(v, 0, 3, a).expect("erasecols");
                    ops.copycols(v, 0, 3, 3).expect("copycols");
                    ops.cursor(true, v, 0).expect("cursor");
                    ops.cursor(false, v, 0).expect("cursor");
                }
                if col_bad {
                    ops.putchar(0, v, u32::from(b'A'), a).expect("putchar");
                }
                ops.eraserows(v, -3, a).expect("eraserows");
                ops.erasecols(0, 0, i32::MIN, a).expect("erasecols");
                ops.copyrows(0, 1, -v.saturating_abs()).expect("copyrows");
                if v >= g.rows {
                    ops.eraserows(v, 5, a).expect("eraserows");
                    ops.copyrows(v, 0, 5).expect("copyrows");
                }
                if v == i32::MIN {
                    ops.eraserows(v, 5, a).expect("eraserows");
                    ops.copyrows(0, v, 5).expect("copyrows");
                }
            }
            assert_eq!(words(ri), before, "flags {flg:#x}");
        }
    }

    #[test]
    fn a_turned_display_draws_the_cell_the_turn_maps_to() {
        let _g = setup();
        for flg in [RI_ROTATE_CW, RI_ROTATE_CCW] {
            let c = cfg(32, 640, 480, 0, flg | RI_CLEAR);
            let (ri, _) = init(&c, 25, 80);
            let (twin, _) = init(&c, 25, 80);
            let g = ri.geometry();
            let a = ri
                .pack_attr(WSCOL_WHITE, WSCOL_BLUE, WSATTR_WSCOLORS)
                .expect("attr");
            // The turned screen's (1, 2) is the frame buffer's cell the turn maps it to.
            ri.putchar(1, 2, u32::from(b'A'), a).expect("putchar");
            let (fr, fc) = if flg == RI_ROTATE_CW {
                (2, g.rows - 2)
            } else {
                (g.cols - 3, 1)
            };
            rasops32_putchar(twin, twin.mode(), fr, fc, u32::from(b'A'), a);
            let drawn = words(ri);
            assert_eq!(drawn, words(twin));
            assert_ne!(drawn.iter().filter(|&&w| w != 0).count(), 0);
            // The cursor inverts that cell, then puts it back.
            ri.cursor(true, 1, 2).expect("cursor");
            assert_ne!(words(ri), drawn);
            ri.cursor(false, 1, 2).expect("cursor");
            assert_eq!(words(ri), drawn);
            // copycols moves the turned cell: what putchar draws at (1, 5).
            ri.copycols(1, 2, 5, 1).expect("copycols");
            twin.putchar(1, 5, u32::from(b'A'), a).expect("putchar");
            assert_eq!(words(ri), words(twin));
            // The underline is a column of whole pixels of the foreground.
            ri.putchar(0, 0, u32::from(b' '), a | WSATTR_UNDERLINE as u32)
                .expect("putchar");
            let white = ri.devcmap(WSCOL_WHITE as u32);
            let f = ri.font().expect("font");
            let (r, col, x) = if flg == RI_ROTATE_CW {
                (0, g.rows - 1, 0)
            } else {
                (g.cols - 1, 0, f.fontwidth() as usize - 1)
            };
            assert!(
                (0..f.fontheight() as usize).all(|y| px(ri, cell_px(ri, r, col, x, y)) == white)
            );
        }
    }

    #[test]
    fn the_turned_underline_is_one_column_of_whole_pixels_at_every_depth() {
        let _g = setup();
        for depth in [1, 4, 8, 15, 16, 24, 32] {
            for flg in [RI_ROTATE_CW, RI_ROTATE_CCW] {
                let (ri, _) = init(&cfg(depth, 640, 480, 0, flg), 25, 80);
                let g = ri.geometry();
                let mono = depth < 8;
                let a = ri
                    .pack_attr(
                        WSCOL_WHITE,
                        WSCOL_BLUE,
                        if mono { 0 } else { WSATTR_WSCOLORS },
                    )
                    .expect("attr");
                ri.putchar(0, 0, u32::from(b' '), a | WSATTR_UNDERLINE as u32)
                    .expect("putchar");
                let f = ri.font().expect("font");
                let (fw, fh) = (f.fontwidth() as usize, f.fontheight() as usize);
                // The frame buffer's cell and the underline's column in it.
                let (fr, fc, ux) = if flg == RI_ROTATE_CW {
                    (0, g.rows as usize - 1, 0)
                } else {
                    (g.cols as usize - 1, 0, fw - 1)
                };
                let fg = pixel_of(depth, ri.devcmap(a >> 24));
                let bg = pixel_of(depth, ri.devcmap(a >> 16));
                assert_ne!(fg, bg);
                for y in 0..fh {
                    for x in 0..fw {
                        let want = if x == ux { fg } else { bg };
                        let got = pixel_at(ri, fc * fw + x, fr * fh + y);
                        assert_eq!(got, want, "depth {depth}, flags {flg:#x}, ({x}, {y})");
                    }
                }
                // The pixels on either side of the cell are as they were (bytes of 0x5a).
                let old = |x: usize| match depth {
                    1 => (0x5a >> (x % 8)) & 1,
                    4 => (0x5a >> (4 * (1 - x % 2))) & 0xf,
                    _ => pixel_of(depth, 0x5a5a_5a5a),
                };
                for x in [fc * fw, (fc + 1) * fw + 1] {
                    if let Some(x) = x.checked_sub(1).filter(|&x| x < g.emuwidth as usize) {
                        assert_eq!(pixel_at(ri, x, fr * fh), old(x), "depth {depth}, x {x}");
                    }
                }
            }
        }
    }

    #[test]
    fn both_turns_draw_as_the_clockwise_one() {
        let _g = setup();
        let (cw, _) = init(&cfg(32, 640, 480, 0, RI_ROTATE_CW | RI_CLEAR), 25, 80);
        let both = RI_ROTATE_CW | RI_ROTATE_CCW | RI_CLEAR;
        let (ri, _) = init(&cfg(32, 640, 480, 0, both), 25, 80);
        // The font turned clockwise, the one the clockwise display has.
        assert_eq!(ri.wsfcookie(), cw.wsfcookie());
        for r in [cw, ri] {
            let a = r
                .pack_attr(WSCOL_WHITE, WSCOL_BLUE, WSATTR_WSCOLORS)
                .expect("attr");
            r.putchar(1, 2, u32::from(b'A'), a | WSATTR_UNDERLINE as u32)
                .expect("putchar");
            r.cursor(true, 3, 4).expect("cursor");
        }
        assert_eq!(words(ri), words(cw));
    }

    /// An info on a centred, padded frame buffer whose every word holds its own index, and
    /// those words: what a copy moves is then told apart from what it leaves.
    fn numbered() -> (&'static RasopsInfo, Vec<u32>) {
        let (ri, _) = init(&cfg(32, 700, 500, 12, RI_CENTER), 25, 80);
        let fb = ri.fb().expect("fb");
        let w: Vec<u32> = (0..fb.len() as u32 / 4).collect();
        assert!(fb.put(0, &w));
        (ri, w)
    }

    /// The frame buffer's words `before` with `n` bytes copied at each of `lines` pixel lines
    /// from `src` to `dst` (byte offsets of the first line, a stride apart), every source read
    /// before any destination is written: the result of the C's copies however they overlap.
    fn moved(
        before: &[u32],
        src: usize,
        dst: usize,
        lines: usize,
        n: usize,
        stride: usize,
    ) -> Vec<u32> {
        let mut m = before.to_vec();
        for l in 0..lines {
            for k in 0..n / 4 {
                m[(dst + l * stride) / 4 + k] = before[(src + l * stride) / 4 + k];
            }
        }
        m
    }

    #[test]
    fn overlapping_copies_move_the_pixels_as_the_c() {
        let _g = setup();
        // Rows down (the C walks the lines from the last) and up (from the first), overlapping,
        // on a frame buffer whose margins and padding must stay as they were.
        for (src, dst, num) in [(2, 5, 10), (5, 2, 10), (0, 1, 24), (1, 0, 24)] {
            let (ri, before) = numbered();
            let g = ri.geometry();
            assert!(g.stride > g.emustride && g.bits > 0);
            let (fh, stride) = (g.yscale / g.stride, g.stride as usize);
            // The count the C's clipping leaves.
            let n = num.min(g.rows - src.max(dst));
            assert!(n > 0);
            ri.copyrows(src, dst, num).expect("copyrows");
            let want = moved(
                &before,
                g.bits + (src * g.yscale) as usize,
                g.bits + (dst * g.yscale) as usize,
                (n * fh) as usize,
                g.emustride as usize,
                stride,
            );
            assert_ne!(want, before);
            assert_eq!(words(ri), want, "copyrows({src}, {dst}, {num})");
        }
        // Columns right and left, overlapping, in one row.
        for (src, dst, num) in [(4, 9, 20), (9, 4, 20), (0, 1, 79), (1, 0, 79)] {
            let (ri, before) = numbered();
            let g = ri.geometry();
            let (fh, stride) = (g.yscale / g.stride, g.stride as usize);
            let line = g.bits + (3 * g.yscale) as usize;
            let n = num.min(g.cols - src.max(dst));
            assert!(n > 0);
            ri.copycols(3, src, dst, num).expect("copycols");
            let want = moved(
                &before,
                line + (src * g.xscale) as usize,
                line + (dst * g.xscale) as usize,
                fh as usize,
                (n * g.xscale) as usize,
                stride,
            );
            assert_ne!(want, before);
            assert_eq!(words(ri), want, "copycols(3, {src}, {dst}, {num})");
        }
    }

    #[test]
    fn a_drivers_own_font_keeps_the_drivers_cookie() {
        let _g = setup();
        // A font that is not wsfont's: -1, as rasops.h asks of the driver.
        let c = RasopsCfg {
            font: Some(&crate::dev::wsfont::spleen8x16::SPLEEN8X16),
            wsfcookie: -1,
            ..cfg(32, 640, 480, 0, 0)
        };
        let (ri, _) = init(&c, 25, 80);
        assert_eq!(ri.wsfcookie(), -1);
        // A font the driver locked through wsfont: its cookie, for USEFONT to unlock later.
        wsfont_init();
        let cookie = wsfont_find(None, 8, 0, 0).expect("cookie");
        let (_, font) =
            wsfont_lock(cookie, WSDISPLAY_FONTORDER_L2R, WSDISPLAY_FONTORDER_L2R).expect("lock");
        let c = RasopsCfg {
            font: Some(font),
            wsfcookie: cookie,
            ..cfg(32, 640, 480, 0, 0)
        };
        let (ri, _) = init(&c, 25, 80);
        assert_eq!(ri.wsfcookie(), cookie);
        assert!(ri.font().is_some_and(|f| core::ptr::eq(f, font)));
    }

    #[test]
    fn a_cursor_stored_off_the_screen_is_not_drawn() {
        // A `cursor` racing another stores its cell, clipped or not, before the other's
        // `rasops_do_cursor` reads it back: that read sees any value, and draws nothing for
        // one off the screen, whatever the turn (no overflow in `rows - crow - 1`).
        let _g = setup();
        for flg in [0, RI_ROTATE_CW, RI_ROTATE_CCW] {
            let (ri, _) = init(&cfg(32, 640, 480, 0, flg), 25, 80);
            let g = ri.geometry();
            let bad_rows = [i32::MIN, -1, g.rows, i32::MAX];
            let bad_cols = [i32::MIN, -1, g.cols, i32::MAX];
            let before = words(ri);
            for &row in &bad_rows {
                for &col in &bad_cols {
                    ri.ri_crow.store(row, Relaxed);
                    ri.ri_ccol.store(col, Relaxed);
                    rasops_do_cursor(ri, ri.mode());
                    ri.ri_crow.store(row, Relaxed);
                    ri.ri_ccol.store(0, Relaxed);
                    rasops_do_cursor(ri, ri.mode());
                    ri.ri_crow.store(0, Relaxed);
                    ri.ri_ccol.store(col, Relaxed);
                    rasops_do_cursor(ri, ri.mode());
                }
            }
            assert_eq!(words(ri), before, "flags {flg:#x}");
            // A cell on the screen is still inverted.
            ri.ri_crow.store(3, Relaxed);
            ri.ri_ccol.store(4, Relaxed);
            rasops_do_cursor(ri, ri.mode());
            assert_ne!(words(ri), before, "flags {flg:#x}");
        }
    }

    /// Every pixel of the frame buffer, `width * height` values as [`pixel_at`] reads them,
    /// decoded from one read of its bytes.
    fn pixels(ri: &RasopsInfo) -> Vec<u32> {
        let g = ri.geometry();
        let fb = ri.fb().expect("fb");
        let mut b = vec![0u8; fb.len()];
        assert!(fb.get(0, &mut b));
        let (w, h, stride) = (g.width as usize, g.height as usize, g.stride as usize);
        let mut v = Vec::with_capacity(w * h);
        for y in 0..h {
            let line = &b[y * stride..];
            for x in 0..w {
                v.push(match g.depth {
                    1 => u32::from(line[x / 8] >> (x % 8)) & 1,
                    4 => u32::from(line[x / 2] >> (4 * (1 - x % 2))) & 0xf,
                    8 => u32::from(line[x]),
                    15 | 16 => u32::from(u16::from_le_bytes([line[2 * x], line[2 * x + 1]])),
                    24 => {
                        (u32::from(line[3 * x]) << 16)
                            | (u32::from(line[3 * x + 1]) << 8)
                            | u32::from(line[3 * x + 2])
                    }
                    _ => u32::from_le_bytes([
                        line[4 * x],
                        line[4 * x + 1],
                        line[4 * x + 2],
                        line[4 * x + 3],
                    ]),
                });
            }
        }
        v
    }

    /// The reference renderer: the frame buffer as one value a pixel, each operation applied
    /// from the font's bits, the colour map and the geometry, with no code of the drawing.
    struct Model<'a> {
        ri: &'a RasopsInfo,
        font: &'static WsFont,
        px: Vec<u32>,
        g: RasopsGeom,
        /// The emulation area's first pixel.
        x0: usize,
        y0: usize,
        fw: usize,
        fh: usize,
    }

    impl<'a> Model<'a> {
        fn new(ri: &'a RasopsInfo) -> Self {
            let g = ri.geometry();
            let font = ri.font().expect("font");
            let bpp = if g.depth == 15 { 16 } else { g.depth as usize };
            let stride = g.stride as usize;
            let (x0, y0) = (g.bits % stride * 8 / bpp, g.bits / stride);
            Self {
                ri,
                font,
                px: pixels(ri),
                g,
                x0,
                y0,
                fw: font.fontwidth() as usize,
                fh: font.fontheight() as usize,
            }
        }

        fn colour(&self, idx: u32) -> u32 {
            pixel_of(self.g.depth, self.ri.devcmap(idx))
        }

        fn fill(&mut self, x: usize, y: usize, w: usize, h: usize, v: u32) {
            let width = self.g.width as usize;
            for yy in y..y + h {
                self.px[yy * width + x..yy * width + x + w].fill(v);
            }
        }

        /// Whether bit `x` of line `y` of glyph `uc` is set: the index bounded to the font,
        /// the bytes past the stride (or past four) and past the data clear.
        fn bit(&self, uc: u32, x: usize, y: usize) -> bool {
            let f = self.font;
            let idx = (i64::from(uc) - i64::from(f.firstchar)).clamp(0, i64::from(f.numchars()) - 1)
                as usize;
            let stride = f.stride() as usize;
            if x / 8 >= stride.min(4) {
                return false;
            }
            let at = (idx * self.fh + y) * stride + x / 8;
            f.data().get(at).is_some_and(|b| b & (0x80 >> (x % 8)) != 0)
        }

        fn putchar(&mut self, row: i32, col: i32, uc: u32, attr: u32) {
            let (fg, bg) = (self.colour(attr >> 24), self.colour(attr >> 16));
            let stamp = matches!(self.g.depth, 15 | 16 | 24) && matches!(self.fw, 8 | 12 | 16);
            let blank = if stamp {
                uc == u32::MAX
            } else {
                uc == u32::from(b' ')
            };
            let (x, y) = self.cell(row, col);
            let width = self.g.width as usize;
            for l in 0..self.fh {
                for k in 0..self.fw {
                    let on = !blank && fg != bg && self.bit(uc, k, l);
                    self.px[(y + l) * width + x + k] = if on { fg } else { bg };
                }
            }
            if attr & WSATTR_UNDERLINE as u32 != 0 {
                let l = if self.g.depth == 32 { 1 } else { 2 };
                if let Some(l) = self.fh.checked_sub(l) {
                    self.fill(x, y + l, self.fw, 1, fg);
                }
            }
        }

        fn cell(&self, row: i32, col: i32) -> (usize, usize) {
            (
                self.x0 + col as usize * self.fw,
                self.y0 + row as usize * self.fh,
            )
        }

        fn erasecols(&mut self, row: i32, col: i32, num: i32, attr: u32) {
            let bg = self.colour(attr >> 16);
            let (x, y) = self.cell(row, col);
            self.fill(x, y, num as usize * self.fw, self.fh, bg);
        }

        fn eraserows(&mut self, row: i32, num: i32, attr: u32) {
            let bg = self.colour(attr >> 16);
            if num == self.g.rows && self.g.flg & RI_FULLCLEAR != 0 {
                self.px.fill(bg);
                return;
            }
            let (x, y) = self.cell(row, 0);
            let w = self.g.emuwidth as usize;
            self.fill(x, y, w, num as usize * self.fh, bg);
        }

        fn copy(&mut self, (sx, sy): (usize, usize), (dx, dy): (usize, usize), w: usize, h: usize) {
            let width = self.g.width as usize;
            let mut rect = Vec::with_capacity(w * h);
            for l in 0..h {
                rect.extend_from_slice(&self.px[(sy + l) * width + sx..][..w]);
            }
            for l in 0..h {
                self.px[(dy + l) * width + dx..][..w].copy_from_slice(&rect[l * w..][..w]);
            }
        }

        fn copycols(&mut self, row: i32, src: i32, dst: i32, num: i32) {
            let (w, h) = (num as usize * self.fw, self.fh);
            self.copy(self.cell(row, src), self.cell(row, dst), w, h);
        }

        fn copyrows(&mut self, src: i32, dst: i32, num: i32) {
            let (w, h) = (self.g.emuwidth as usize, num as usize * self.fh);
            self.copy(self.cell(src, 0), self.cell(dst, 0), w, h);
        }

        /// The cursor drawn or taken away: every bit of the cell's pixels inverted.
        fn invert(&mut self, row: i32, col: i32) {
            let mask = pixel_of(self.g.depth, u32::MAX);
            let (x, y) = self.cell(row, col);
            let width = self.g.width as usize;
            for l in 0..self.fh {
                for p in &mut self.px[(y + l) * width + x..][..self.fw] {
                    *p ^= mask;
                }
            }
        }
    }

    /// One step of the table test's script: what the drawing is asked, which the model
    /// applies too.
    #[derive(Clone, Copy, Debug)]
    enum Op {
        Put(i32, i32, u32, usize),
        Cursor(bool, i32, i32),
        EraseCols(i32, i32, i32, usize),
        EraseRows(i32, i32, usize),
        CopyCols(i32, i32, i32, i32),
        CopyRows(i32, i32, i32),
    }

    /// Every depth, font width and flag set against [`Model`], the whole frame buffer after
    /// each step.
    ///
    /// What it proves and what it does not: [`pixels`] and [`Model`] share the code's layout
    /// assumptions (1 bit: bit `x % 8` of byte `x / 8`, the low bit leftmost; 4 bits: the
    /// high nibble leftmost; 15/16 bits: little-endian words; 24 bits: the bytes `c >> 16`,
    /// `c >> 8`, `c`; a glyph row: `min(stride, 4)` bytes, the leftmost pixel in the top
    /// bit), so it ties every depth and width to that layout, not to the C's. The C's
    /// layout is tied only by U83's parity script, `bsd`'s `rasops_parity` test until the
    /// flip and, since, [`the_c_layout_as_lzs_rasops_drew_it`] (the script's digests as
    /// `bsd`'s copy drew them), which covers the 8x16 and 12x24 fonts alone and keeps off
    /// the C bugs this module fixes: no underline at 24 bits, no erase but a grey's at 24 bits, no
    /// overlapping right-to-left column copy at 1 bit, no rotation. So the generic widths
    /// at 15, 16 and 24 bits are proved against this model only, and the rotated underline
    /// by its own tests. The layouts were checked against the C by hand at N7.9ac3's review
    /// (MBE is a bit reversal on a little-endian machine; the stamps match rasops4.c:196-206,
    /// rasops8.c:166-176, rasops15.c:186-197 and rasops24.c:205-226 after the swap32).
    #[test]
    fn every_depth_and_width_draws_as_the_reference_renderer() {
        use crate::dev::wscons::wsemul::{WSCOL_BLACK, WSCOL_GREEN, WSCOL_RED};

        let _g = setup();
        // Every width the C has a case for and an odd one, at their usual strides, and two
        // fonts LDFONT may load: a stride narrower than the width, one wider.
        let fonts = [
            synth(5, 8, 1, 96),
            synth(6, 12, 1, 96),
            synth(8, 16, 1, 96),
            synth(12, 24, 2, 96),
            synth(16, 32, 2, 96),
            synth(32, 32, 4, 96),
            synth(12, 16, 1, 96),
            synth(8, 16, 2, 96),
        ];
        let (w, h) = (192, 160);
        let mut runs = 0;
        for depth in [1, 4, 8, 15, 16, 24, 32] {
            for font in fonts {
                for flg in [0, RI_FULLCLEAR | RI_CENTER] {
                    let bpp = if depth == 15 { 16 } else { depth };
                    let c = RasopsCfg {
                        font: Some(font),
                        stride: w * bpp / 8,
                        ..cfg(depth, w, h, 0, flg)
                    };
                    let ri = info();
                    let r = rasops_init(ri, &c, fb((c.stride * h) as usize), 50, 160);
                    let fw = font.fontwidth();
                    if depth == 4 && !matches!(fw, 8 | 12 | 16) {
                        assert_eq!(r.err(), Some(Errno::EINVAL), "depth 4, width {fw}");
                        continue;
                    }
                    r.expect("init");
                    let g = ri.geometry();
                    let mono = depth < 8;
                    let attrs = if mono {
                        [
                            WSATTR_UNDERLINE,
                            0,
                            WSATTR_REVERSE,
                            WSATTR_REVERSE | WSATTR_UNDERLINE,
                        ]
                        .map(|fl| ri.pack_attr(WSCOL_WHITE, WSCOL_BLACK, fl).expect("attr"))
                    } else {
                        [
                            (WSCOL_WHITE, WSCOL_BLUE, WSATTR_UNDERLINE),
                            (WSCOL_RED, WSCOL_BLACK, 0),
                            (WSCOL_GREEN, WSCOL_BLUE, WSATTR_HILIT),
                            (WSCOL_WHITE, WSCOL_RED, WSATTR_REVERSE | WSATTR_UNDERLINE),
                        ]
                        .map(|(f, b, fl)| ri.pack_attr(f, b, fl | WSATTR_WSCOLORS).expect("attr"))
                    };
                    let (rows, cols) = (g.rows, g.cols);
                    assert!(rows >= 4 && cols >= 5, "{rows}x{cols}");
                    let script = [
                        Op::EraseRows(0, rows, 1),
                        Op::Put(0, 0, u32::from(b'A'), 0),
                        Op::Put(1, 1, u32::from(b'#'), 1),
                        Op::Put(1, 2, u32::from(b' '), 0),
                        Op::Put(0, 1, u32::from(b'g'), 2),
                        Op::Put(0, 2, u32::from(b'q'), 3),
                        Op::Put(2, 0, 0x2000, 0),
                        Op::Put(2, 1, 3, 1),
                        Op::Put(2, 2, u32::from(b'~'), 0),
                        Op::Put(2, 3, u32::from(b'@'), 2),
                        Op::Cursor(true, 1, 1),
                        Op::Cursor(false, 1, 1),
                        Op::Cursor(true, 0, 2),
                        Op::Cursor(true, 2, 3),
                        Op::Cursor(false, 2, 3),
                        Op::EraseCols(1, 2, 2, 3),
                        Op::CopyCols(0, 0, 1, 3),
                        Op::CopyCols(2, 2, 0, 2),
                        Op::CopyRows(0, 1, 2),
                        Op::CopyRows(2, 0, 1),
                        Op::EraseRows(rows - 1, 1, 2),
                        Op::EraseRows(1, 1, 3),
                        Op::EraseRows(0, rows, 3),
                    ];
                    let mut m = Model::new(ri);
                    let mut cursor: Option<(i32, i32)> = None;
                    for (i, op) in script.iter().enumerate() {
                        match *op {
                            Op::Put(row, col, uc, a) => {
                                ri.putchar(row, col, uc, attrs[a]).expect("putchar");
                                m.putchar(row, col, uc, attrs[a]);
                            }
                            Op::Cursor(on, row, col) => {
                                ri.cursor(on, row, col).expect("cursor");
                                if let Some((r0, c0)) = cursor.take() {
                                    m.invert(r0, c0);
                                }
                                if on {
                                    m.invert(row, col);
                                    cursor = Some((row, col));
                                }
                            }
                            Op::EraseCols(row, col, num, a) => {
                                ri.erasecols(row, col, num, attrs[a]).expect("erasecols");
                                m.erasecols(row, col, num, attrs[a]);
                            }
                            Op::EraseRows(row, num, a) => {
                                ri.eraserows(row, num, attrs[a]).expect("eraserows");
                                m.eraserows(row, num, attrs[a]);
                            }
                            Op::CopyCols(row, src, dst, num) => {
                                ri.copycols(row, src, dst, num).expect("copycols");
                                m.copycols(row, src, dst, num);
                            }
                            Op::CopyRows(src, dst, num) => {
                                ri.copyrows(src, dst, num).expect("copyrows");
                                m.copyrows(src, dst, num);
                            }
                        }
                        let got = pixels(ri);
                        if got != m.px {
                            let at = got.iter().zip(&m.px).position(|(a, b)| a != b);
                            let at = at.unwrap_or(0);
                            panic!(
                                "depth {depth}, font {fw}x{} stride {}, flags {flg:#x}, step {i} \
                                 {op:?}: pixel ({}, {}) is {:#x}, the reference {:#x}",
                                font.fontheight(),
                                font.stride(),
                                at % w as usize,
                                at / w as usize,
                                got[at],
                                m.px[at]
                            );
                        }
                    }
                    runs += 1;
                }
            }
        }
        // 7 depths x 8 fonts x 2 flags, less depth 4's three widths it refuses.
        assert_eq!(runs, 7 * 8 * 2 - 3 * 2);
    }

    /// [`the_c_layout_as_lzs_rasops_drew_it`]'s digests: (depth, width, height, digest), as
    /// `bsd`'s copy of LZ's rasops drew the script at N7.9ac3's merge (ce332969).
    const PARITY_GOLDEN: [(i32, i32, i32, u64); 14] = [
        (1, 640, 480, 0xd7dc_e99a_91c7_3f29),
        (1, 1280, 800, 0x1534_586f_a863_0868),
        (4, 640, 480, 0xd27b_3646_a909_38e7),
        (4, 1280, 800, 0xd92b_3b33_5f7a_e03d),
        (8, 640, 480, 0xce90_adac_9940_9997),
        (8, 1280, 800, 0x62fb_e168_15bc_05b6),
        (15, 640, 480, 0x923a_70dc_7c72_cfa1),
        (15, 1280, 800, 0x4130_239f_4ace_c3a1),
        (16, 640, 480, 0x3847_b38c_62b1_dc81),
        (16, 1280, 800, 0x8f4f_ab43_0bf8_9b01),
        (24, 640, 480, 0x5c36_acd4_a612_4247),
        (24, 1280, 800, 0x0e45_2225_f904_61e4),
        (32, 640, 480, 0x024a_430d_2899_7193),
        (32, 1280, 800, 0x7956_c6a3_c235_1d42),
    ];

    /// One step of [`the_c_layout_as_lzs_rasops_drew_it`]'s script.
    #[derive(Clone, Copy, Debug)]
    enum Step {
        Put(i32, i32, u8, usize),
        Cursor(bool, i32, i32),
        EraseCols(i32, i32, i32, usize),
        EraseRows(i32, i32, usize),
        CopyCols(i32, i32, i32, i32),
        CopyRows(i32, i32, i32),
    }

    /// FNV-1a over 64-bit words: `h` with `w` folded in.
    fn fold(h: u64, w: u64) -> u64 {
        (h ^ w).wrapping_mul(0x0000_0100_0000_01b3)
    }

    /// The digest of U83's parity script at `depth`, `width` x `height` (the geometry
    /// choosing the font: 8x16 at 640x480, 12x24 at 1280x800): the four packed attributes,
    /// then the whole frame buffer (as little-endian 64-bit words) after every step, folded.
    fn parity_digest(depth: i32, width: i32, height: i32) -> u64 {
        use crate::dev::wscons::wsemul::{WSCOL_BLACK, WSCOL_GREEN, WSCOL_RED};

        let (ri, _) = init(&cfg(depth, width, height, 0, 0), 50, 160);
        let g = ri.geometry();
        let (rows, cols) = (g.rows, g.cols);
        let specs: [(i32, i32, i32); 4] = if depth < 8 {
            [
                (WSCOL_WHITE, WSCOL_BLACK, WSATTR_UNDERLINE),
                (WSCOL_WHITE, WSCOL_BLACK, 0),
                (WSCOL_WHITE, WSCOL_BLACK, WSATTR_REVERSE),
                (WSCOL_WHITE, WSCOL_BLACK, WSATTR_REVERSE | WSATTR_UNDERLINE),
            ]
        } else if depth == 24 {
            [
                (WSCOL_WHITE, WSCOL_BLACK, WSATTR_WSCOLORS),
                (WSCOL_RED, WSCOL_BLUE, WSATTR_WSCOLORS),
                (WSCOL_GREEN, WSCOL_BLACK, WSATTR_WSCOLORS | WSATTR_HILIT),
                (WSCOL_BLACK, WSCOL_WHITE, WSATTR_WSCOLORS),
            ]
        } else {
            [
                (WSCOL_WHITE, WSCOL_BLUE, WSATTR_WSCOLORS | WSATTR_UNDERLINE),
                (WSCOL_RED, WSCOL_BLACK, WSATTR_WSCOLORS),
                (WSCOL_GREEN, WSCOL_BLUE, WSATTR_WSCOLORS | WSATTR_HILIT),
                (WSCOL_WHITE, WSCOL_RED, WSATTR_WSCOLORS | WSATTR_REVERSE),
            ]
        };
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        let attrs = specs.map(|(f, b, fl)| {
            let a = ri.pack_attr(f, b, fl).expect("attr");
            h = fold(h, u64::from(a));
            a
        });
        let erase = usize::from(depth < 8);
        let mut script = vec![Step::EraseRows(0, rows, erase)];
        for (i, ch) in b"EmiBSD rasops parity: {[|]} ~_@".iter().enumerate() {
            let i = i32::try_from(i).expect("column");
            let a = usize::try_from(i).expect("index");
            script.push(Step::Put(0, i, *ch, a % 4));
            script.push(Step::Put(1, i + 2, *ch, (a + 1) % 4));
        }
        script.extend([
            Step::Put(2, 0, b'g', 0),
            Step::Put(2, cols - 1, b'W', 2),
            Step::Put(rows - 1, cols - 1, b'#', 3),
            Step::Cursor(true, 1, 1),
            Step::Cursor(false, 1, 1),
            Step::Cursor(true, 0, 5),
            Step::Cursor(true, 2, 7),
            Step::Cursor(false, 2, 7),
            Step::EraseCols(0, 3, 4, erase),
            Step::CopyCols(0, 0, 10, 4),
            Step::CopyCols(1, 5, 2, 6),
            Step::CopyRows(0, 3, 2),
            Step::CopyRows(1, 2, 3),
            Step::CopyRows(4, 1, 2),
            Step::EraseRows(rows - 1, 1, erase),
            Step::EraseRows(2, 1, erase),
        ]);
        let fb = ri.fb().expect("fb");
        let mut bytes = vec![0u8; fb.len()];
        for step in &script {
            match *step {
                Step::Put(r, c, ch, a) => ri.putchar(r, c, u32::from(ch), attrs[a]),
                Step::Cursor(on, r, c) => ri.cursor(on, r, c),
                Step::EraseCols(r, c, n, a) => ri.erasecols(r, c, n, attrs[a]),
                Step::EraseRows(r, n, a) => ri.eraserows(r, n, attrs[a]),
                Step::CopyCols(r, s, d, n) => ri.copycols(r, s, d, n),
                Step::CopyRows(s, d, n) => ri.copyrows(s, d, n),
            }
            .expect("step");
            assert!(fb.get(0, &mut bytes));
            for w in bytes.chunks(8) {
                let mut b = [0u8; 8];
                b[..w.len()].copy_from_slice(w);
                h = fold(h, u64::from_le_bytes(b));
            }
        }
        h
    }

    /// U83 kept past the flip (N7.9ac4): while `bsd`'s copy of LZ's rasops existed, its
    /// `rasops_parity` test drew one script with both rasops at every depth and compared the
    /// frame buffers byte for byte after every step; it is the one test that ties this
    /// module's pixel layout to the C's (the reference renderer below shares the drawing's
    /// own assumptions). `bsd`'s copy went with the flip, so the script is kept here and its
    /// result as `bsd`'s rasops drew it, recorded before the deletion: a digest per depth and
    /// geometry of the packed attributes and of the whole frame buffer after every step
    /// (`parity_digest`; recorded from `bsd`'s side at the merge of N7.9ac3, ce332969, by
    /// `rasops_parity_every_depth` run alone, which passed, so the two sides agreed at every
    /// step, and whose kernel side folded to the same 14 digests; in the full suite it failed
    /// at 15 bits, `bsd`'s shared stamp, docs/OPENBSD_BUGS.md 104, left 565 by its 16-bit
    /// tests). The
    /// script keeps off the C bugs this module fixes, as `rasops_parity` did
    /// (docs/OPENBSD_BUGS.md 97, 106, 107: no right-to-left overlapping column copy at 1 bit,
    /// no underline at 24 bits, only greys erased there; 84 and 81: no argument off the
    /// screen, no character outside the font; no rotation).
    #[test]
    fn the_c_layout_as_lzs_rasops_drew_it() {
        let _g = setup();
        let mut diffs = Vec::new();
        for &(depth, w, h, want) in &PARITY_GOLDEN {
            let got = parity_digest(depth, w, h);
            if got != want {
                diffs.push(std::format!(
                    "depth {depth} {w}x{h}: {got:#018x}, not {want:#018x}"
                ));
            }
        }
        assert!(diffs.is_empty(), "{}", diffs.join("\n"));
    }
}
/* </TESTS> */

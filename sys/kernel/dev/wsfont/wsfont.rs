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
//! The raster font list: `dev/wsfont/wsfont.c` and `<dev/wsfont/wsfont.h>`, `wsfont(9)`.
//!
//! Upstream: sys/dev/wsfont/wsfont.c @ 3ce1f3f79392
//! Upstream: sys/dev/wsfont/wsfont.h @ 3ce1f3f79392
//! LZ: sys/dev/wsfont/wsfont.rs@e8249449d905
//!
//! Fonts usable on raster frame buffers are kept in one list, the built-in ones first.
//! [`wsfont_find`] can be called with any of the parameters as 0 (or `None`), meaning we
//! don't care about that aspect of the font. It returns a cookie which we can use with the
//! other functions. When more flexibility is required, [`wsfont_enum`] should be used. The
//! last two parameters to [`wsfont_lock`] are the bit order and byte order required
//! (`WSDISPLAY_FONTORDER_L2R` or `WSDISPLAY_FONTORDER_R2L`):
//!
//! ```text
//! let cookie = wsfont_find(None, 8, 16, 0).ok_or(...)?;     // "unable to get 8x16 font"
//! let (_, font) = wsfont_lock(cookie, WSDISPLAY_FONTORDER_L2R,
//!     WSDISPLAY_FONTORDER_R2L)?;                              // "unable to lock font"
//! ... do stuff with font.data() ...
//! wsfont_unlock(cookie);
//! ```
//!
//! The built-in fonts are what the C picks without `FONT_*` options on amd64 and arm64
//! (neither `SMALL_KERNEL`): Spleen 8x16, 12x24, 16x32 and 32x64, with cookies 4, 6, 7 and 8.
//! This kernel is not `SMALL_KERNEL`, so the bit-reversal, byte-reversal and Unicode-to-IBM
//! code is in. Nothing calls this list yet: `bsd`'s copy (`sys/bsd/dev/wsfont/wsfont.rs`)
//! serves the consoles until the kernel's rasops replaces `bsd`'s (N7.9a/c).
//!
//! ## Deviations
//! - The `FONT_*` options are not offered: GENERIC sets none, so the font list is the default
//!   set above. The other fonts (`gallant12x22`, `spleen5x8`, `spleen6x12`, `spleen8x16-ibm`)
//!   were never ported; their entries of `builtin_fonts` come with them.
//! - The rotation code (`NRASOPS_ROTATION > 0`: [`wsfont_rotate`] and its helpers) is always
//!   built. amd64's GENERIC has it through `inteldrm`; arm64's does not, but a font is only
//!   rotated when a driver asks for a rotated display, so the code is inert there.
//! - Failures: [`wsfont_find`], [`wsfont_map_unichar`] and [`wsfont_rotate`] return `None`
//!   for the C's -1 (nothing found); [`wsfont_add`] returns `EEXIST` for a duplicate and
//!   `ENOSPC` for a full list (both -1 in C); [`wsfont_lock`] returns `ENOENT` for an unknown
//!   cookie and `EBUSY` when a locked font would need its order changed (-1 in C) and
//!   otherwise the new lock count with the font; [`wsfont_unlock`] returns `ENOENT` for an
//!   unknown cookie. `ENOMEM` (from [`wsfont_add`] and a reversing [`wsfont_lock`]) happens
//!   only before `malloc(9)` exists: the blocks are asked `M_WAITOK`, as the C's.
//! - [`wsfont_enum`] takes a closure (returning `true` to stop) instead of a callback and its
//!   `void *` argument; it runs under the list's lock, as the C's callback at `splhigh`, so it
//!   may not call this module again (the C's could).
//! - The glyph maps' `void *chars` with its element `width` is an enum of slices
//!   ([`GlyphChars`]).
//! - [`wsfont_rotate`] of a cookie no font has returns `None`; the C dereferences the `NULL`
//!   that `wsfont_find0` gives it (`wsfont.c:401-404`; `docs/OPENBSD_BUGS.md` row 74; LZ's port
//!   already returned `None`).
//! - [`wsfont_add`] and a reversing [`wsfont_lock`] allocate before they take the list's lock:
//!   the C's `wsfont_add` calls `malloc(M_WAITOK)` at `splhigh` (`wsfont.c:493-521`), a sleep
//!   at a raised level that `assertwaitok`'s `splassert` reports (`docs/OPENBSD_BUGS.md` row
//!   75). A font refused as a duplicate or as one too many frees those blocks again.
//! - The rotation reads a glyph's rows `stride` bytes apart and its bits up to `fontwidth`:
//!   for a font whose `stride` is narrower than its width (`rasops_add_font` does not refuse
//!   one) the C would read past the end of the last glyph (`wsfont.c:307`, `:335`); latent,
//!   since rasops rotates only the font `rasops_init` finds, the built-ins first. Here a byte past
//!   the font's data reads as 0 (`docs/OPENBSD_BUGS.md` row 76); inside the data the result is
//!   the C's. A rotated size that overflows `usize` fails the rotation (`None`) where the C's
//!   `mallocarray` panics; no font within `WSDISPLAY_MAXFONTSZ` comes near it.
//!
//! ## Redesign
//! - A font is a [`WsFont`]: the C's `struct wsdisplay_font` metrics with its glyphs owned
//!   ([`Glyphs`]: a built-in's immutable `static`, or the `malloc(9)` block a loaded or rotated
//!   font came with), never a `void *data`. Its invariant (the glyphs are `stride *
//!   fontheight * numchars` bytes) is checked once, by [`WsFont::loaded`] for a font from
//!   userland and by the tests for the built-ins; every read is a slice.
//! - LZ's entries hold a `Cell<*mut WsdisplayFont>`, and `wsfont_lock` reverses a font's bits
//!   or bytes in place (the built-ins' glyphs are `StaticCell`s for that). Here glyph data is
//!   immutable: a lock that needs the other order, with nobody holding the font, makes a
//!   reversed copy and points the entry's [`Link`] at it (`docs/IDIOMS.md`, "glyph data
//!   immutable"); the old font is never freed, since a console may still draw with the
//!   `&'static` it was lent. The leak is bounded because rasops, the only caller, asks
//!   `WSDISPLAY_FONTORDER_L2R` or `KNOWN` (0, which never reverses): a font flips at most
//!   once, from `R2L` to `L2R`, and never back, so it leaves at most one copy behind. A
//!   caller that alternated the orders would leak a copy per flip. The copy is made outside
//!   the lock and installed only if the entry still holds the font it was made from,
//!   unlocked; otherwise it is freed and the lock starts again. That
//!   path takes the list's lock twice where the C raises `splhigh` once: the C reverses in
//!   place and allocates nothing (one font of the other order, once per font; the common
//!   lock, a font already in order, takes it once).
//! - The list and its counters (`fontlist`, `again` of `wsfont_init`, `cookiegen`) are one
//!   [`Fontlist`] inside a [`Mutexed`] at `IPL_HIGH` (the C's `splhigh` around every access,
//!   with the kernel lock serialising the rest): LZ's `unsafe impl Sync` wrappers go. Entries
//!   are `&'static` ([`hal::ds::list::List`], a TAILQ of leaked `MBox`es and the built-in
//!   statics): the C never frees one. A lock count is an atomic changed only under the lock.
//!   `wsfont_add` takes the font by value with its glyphs (the C's `copy` argument is gone:
//!   the caller's record is always the list's from then on), and returns the listed font, so
//!   [`wsfont_rotate`] reads the rotated copy's metrics from it as the C reads its `newfont`.
//! - The entry's `flg` (`WSFONT_BUILTIN`, `WSFONT_STATIC`) is gone: the C sets it and never
//!   reads it.
//! - Walks (`wsfont_find`, `wsfont_find0`, `wsfont_enum`, the count of `wsfont_add`) are
//!   [`List::iter`], O(1) a step, as `TAILQ_FOREACH`; `wsfont_add` takes the lock once where
//!   the C raises `splhigh` twice (its own and `wsfont_find`'s).

use core::sync::atomic::{AtomicU16, Ordering};

use hal::cpu::intr::IPL_HIGH;
use hal::ds::link::Link;
use hal::ds::list::{List, ListEntry};
use hal::mem::malloc::{M_WAITOK, MArray, MBox};
use hal::sync::mutex::Mutexed;
use sysdefs::base::errno::Errno;
use sysdefs::dev::wscons::io::{
    WSDISPLAY_FONTENC_IBM, WSDISPLAY_FONTENC_ISO, WSDISPLAY_MAXFONTCOUNT, WSFONT_NAME_SIZE,
    WsdisplayFont,
};

use super::{spleen8x16, spleen12x24, spleen16x32, spleen32x64};
use crate::assert::kpanic;
use crate::dev::device::M_DEVBUF;

/// A font of the list: `struct wsdisplay_font`'s metrics and its glyphs.
///
/// Invariant: `numchars >= 0` and the glyphs are `stride * fontheight * numchars` bytes
/// (made by [`WsFont::loaded`], which checks it, or by a built-in's `static`, which the tests
/// check), so a glyph `n < numchars` is `data()[n * stride * fontheight..][..stride *
/// fontheight]`. The fields the size and the glyphs' layout rest on (`numchars`,
/// `fontwidth`, `fontheight`, `stride`, the glyphs) are read through getters and written
/// only by this module (and the built-ins' statics beside it), so no holder of a font can
/// break the invariant.
pub struct WsFont {
    /// `name`, NUL-padded.
    pub name: [u8; WSFONT_NAME_SIZE],
    /// `firstchar`: the character of the first glyph.
    pub firstchar: i32,
    /// `numchars`: how many glyphs.
    pub(super) numchars: i32,
    /// `encoding`: `WSDISPLAY_FONTENC_*`.
    pub encoding: i32,
    /// `fontwidth`, in pixels.
    pub(super) fontwidth: u32,
    /// `fontheight`, in pixels.
    pub(super) fontheight: u32,
    /// `stride`: the bytes of one row of a glyph.
    pub(super) stride: u32,
    /// `bitorder`: `WSDISPLAY_FONTORDER_*`.
    pub bitorder: i32,
    /// `byteorder`: `WSDISPLAY_FONTORDER_*`.
    pub byteorder: i32,
    /// `data`: the glyphs.
    pub(super) glyphs: Glyphs,
}

impl WsFont {
    /// A font from userland's record (`WSDISPLAYIO_LDFONT`) and the glyphs copied in for it:
    /// `EINVAL` when `numchars` is negative or the glyphs are not `stride * fontheight *
    /// numchars` bytes (computed without overflow). The record's `index`, `cookie` and `data`
    /// are not kept.
    pub fn loaded(f: &WsdisplayFont, glyphs: MArray<u8>) -> Result<Self, Errno> {
        let numchars = usize::try_from(f.numchars).map_err(|_| Errno::EINVAL)?;
        let size = (f.stride as usize)
            .checked_mul(f.fontheight as usize)
            .and_then(|row| row.checked_mul(numchars))
            .ok_or(Errno::EINVAL)?;
        if size != glyphs.len() {
            return Err(Errno::EINVAL);
        }
        Ok(Self {
            name: f.name,
            firstchar: f.firstchar,
            numchars: f.numchars,
            encoding: f.encoding,
            fontwidth: f.fontwidth,
            fontheight: f.fontheight,
            stride: f.stride,
            bitorder: f.bitorder,
            byteorder: f.byteorder,
            glyphs: Glyphs::Loaded(glyphs),
        })
    }

    /// The same metrics over other glyphs of the same size.
    fn with_glyphs(&self, glyphs: Glyphs) -> Self {
        Self {
            name: self.name,
            firstchar: self.firstchar,
            numchars: self.numchars,
            encoding: self.encoding,
            fontwidth: self.fontwidth,
            fontheight: self.fontheight,
            stride: self.stride,
            bitorder: self.bitorder,
            byteorder: self.byteorder,
            glyphs,
        }
    }

    /// `numchars`: how many glyphs (never negative).
    pub const fn numchars(&self) -> i32 {
        self.numchars
    }

    /// `fontwidth`, in pixels.
    pub const fn fontwidth(&self) -> u32 {
        self.fontwidth
    }

    /// `fontheight`, in pixels.
    pub const fn fontheight(&self) -> u32 {
        self.fontheight
    }

    /// `stride`: the bytes of one row of a glyph.
    pub const fn stride(&self) -> u32 {
        self.stride
    }

    /// The glyphs, `stride * fontheight * numchars` bytes.
    pub fn data(&self) -> &[u8] {
        match &self.glyphs {
            Glyphs::Static(d) => d,
            Glyphs::Loaded(d) => d,
        }
    }

    /// The name, without its NUL padding.
    pub fn name(&self) -> &[u8] {
        let len = self
            .name
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(self.name.len());
        &self.name[..len]
    }

    /// The record userland is given (`WSDISPLAYIO_LSFONT`'s struct copy): the metrics, with
    /// `index`, `cookie` and `data` 0 ("don't leak kernel pointers"; the caller sets `index`).
    pub fn abi(&self) -> WsdisplayFont {
        WsdisplayFont {
            name: self.name,
            index: 0,
            firstchar: self.firstchar,
            numchars: self.numchars,
            encoding: self.encoding,
            fontwidth: self.fontwidth,
            fontheight: self.fontheight,
            stride: self.stride,
            bitorder: self.bitorder,
            byteorder: self.byteorder,
            _pad0: [0; 4],
            cookie: 0,
            data: 0,
        }
    }
}

/// Where a font's glyphs live.
pub(super) enum Glyphs {
    /// A built-in font's `static` table.
    Static(&'static [u8]),
    /// The `malloc(9)` block a loaded, reversed or rotated font came with.
    Loaded(MArray<u8>),
}

/// `struct font`: an entry of the font list, `&'static` once listed (never freed).
struct FontEnt {
    /// `chain`.
    chain: ListEntry<FontEnt>,
    /// `font`: the font, repointed to a reversed copy by [`wsfont_lock`].
    font: Link<WsFont>,
    /// `lockcount`: changed only under [`FONTLIST`]'s lock.
    lockcount: AtomicU16,
    /// `cookie`.
    cookie: u16,
}

impl FontEnt {
    /// `BUILTIN_FONT(f, c)`.
    const fn builtin(font: &'static WsFont, cookie: u16) -> Self {
        Self {
            chain: ListEntry::new(),
            font: Link::to(font),
            lockcount: AtomicU16::new(0),
            cookie,
        }
    }
}

hal::list_adapter!(
    /// `TAILQ_HEAD(, font)` through `chain`.
    FontChain: FontEnt, chain
);

/// The list and what the C keeps beside it, all under [`FONTLIST`]'s lock.
struct Fontlist {
    /// `fontlist`.
    list: List<FontChain>,
    /// `again` of `wsfont_init`: the built-ins are listed.
    again: bool,
    /// `cookiegen` of `wsfont_add`: the next loaded font's cookie.
    cookiegen: u16,
}

/// One way a level-2 glyph map holds its glyph numbers (`chars` with its `width`).
#[derive(Clone, Copy)]
pub enum GlyphChars {
    /// 1-byte entries.
    W1(&'static [u8]),
    /// 2-byte entries.
    W2(&'static [u16]),
    /// 4-byte entries.
    W4(&'static [u32]),
}

/// `struct wsfont_level1_glyphmap`: the high byte of a Unicode character picks a level-2
/// table.
pub struct WsfontLevel1Glyphmap {
    /// `level2`.
    level2: &'static [Option<&'static WsfontLevel2Glyphmap>],
    /// `base`: high byte for first level2 entry.
    base: i32,
    /// `size`: number of level2 entries.
    size: i32,
}

/// `struct wsfont_level2_glyphmap`: the low byte picks the glyph.
pub struct WsfontLevel2Glyphmap {
    /// `base`: low byte for first character.
    base: i32,
    /// `size`: number of characters.
    size: i32,
    /// `chars` and `width`: the character number entries.
    chars: GlyphChars,
}

/// `fontlist`, `again` and `cookiegen`, at `IPL_HIGH` (the C's `splhigh`).
static FONTLIST: Mutexed<Fontlist> = Mutexed::new(
    IPL_HIGH,
    Fontlist {
        list: List::new(),
        again: false,
        cookiegen: 666,
    },
);

/// `builtin_fonts`: our list of built-in fonts.
static BUILTIN_FONTS: [FontEnt; 4] = [
    FontEnt::builtin(&spleen8x16::SPLEEN8X16, 4),
    FontEnt::builtin(&spleen12x24::SPLEEN12X24, 6),
    FontEnt::builtin(&spleen16x32::SPLEEN16X32, 7),
    FontEnt::builtin(&spleen32x64::SPLEEN32X64, 8),
];

/// `reverse`: reverse the bit order in a byte.
static REVERSE: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = (i as u8).reverse_bits();
        i += 1;
    }
    t
};

/*
 * Unicode to font encoding mappings
 *
 * To save memory, font encoding tables use a two level lookup. First the high byte of the
 * Unicode is used to lookup the level 2 table, then the low byte indexes that table. Level 2
 * tables that are not needed are omitted (NULL), and both level 1 and level 2 tables have
 * base and size attributes to keep their size down.
 */

/// `ibm437_chars_0`: the IBM 437 maps.
#[rustfmt::skip]
static IBM437_CHARS_0: [u8; 256] = [
     0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15,
    16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
    32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47,
    48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63,
    64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79,
    80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95,
    96, 97, 98, 99, 100,101,102,103,104,105,106,107,108,109,110,111,
    112,113,114,115,116,117,118,119,120,121,122,123,124,125,126,127,
     0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
     0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
    255,173,155,156, 0, 157, 0,  0,  0,  0, 166,174,170, 0,  0,  0,
     0, 241,253, 0,  0,  0,  0, 249, 0,  0, 167,175,172,171, 0, 168,
     0,  0,  0,  0, 142,143,146,128, 0, 144, 0,  0,  0,  0,  0,  0,
     0, 165, 0,  0,  0,  0, 153, 0,  0,  0,  0,  0, 154, 0,  0,  0,
    133,160,131, 0, 132,134,145,135,138,130,136,137,141,161,140,139,
     0, 164,149,162,147, 0, 148,246, 0, 151,163,150,129, 0,  0, 152,
];
/// `ibm437_chars_1`.
static IBM437_CHARS_1: [u8; 1] = [159];
/// `ibm437_chars_3`.
#[rustfmt::skip]
static IBM437_CHARS_3: [u8; 50] = [
    226, 0,  0,  0,  0, 233, 0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
    228, 0,  0, 232, 0,  0, 234, 0,  0,  0,  0,  0,  0,  0, 224,225,
     0, 235,238, 0,  0,  0,  0,  0,  0, 230, 0,  0,  0, 227, 0,  0,
    229,231,
];
/// `ibm437_chars_32`.
#[rustfmt::skip]
static IBM437_CHARS_32: [u8; 41] = [
    252, 0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
     0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
     0,  0,  0,  0,  0,  0,  0,  0, 158,
];
/// `ibm437_chars_34`.
#[rustfmt::skip]
static IBM437_CHARS_34: [u8; 97] = [
    237, 0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
     0,  0,  0, 248,250,251, 0,  0,  0, 236, 0,  0,  0,  0,  0,  0,
     0,  0,  0,  0, 239, 0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
     0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
     0,  0,  0, 247, 0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
     0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,240,  0,  0,243,
    242,
];
/// `ibm437_chars_35`.
#[rustfmt::skip]
static IBM437_CHARS_35: [u8; 18] = [
    169, 0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
    244,245,
];
/// `ibm437_chars_37`.
#[rustfmt::skip]
static IBM437_CHARS_37: [u8; 161] = [
    196,205,179,186, 0,  0,  0,  0,  0,  0,  0,  0, 218,213,214,201,
    191,184,183,187,192,212,211,200,217,190,189,188,195,198, 0,  0,
    199, 0,  0, 204,180,181, 0,  0, 182, 0,  0, 185,194, 0,  0, 209,
    210, 0,  0, 203,193, 0,  0, 207,208, 0,  0, 202,197, 0,  0, 216,
     0,  0, 215, 0,  0,  0,  0,  0,  0,  0,  0, 206, 0,  0,  0,  0,
     0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
     0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
     0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
    223, 0,  0,  0, 220, 0,  0,  0, 219, 0,  0,  0, 221, 0,  0,  0,
    222,176,177,178, 0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
    254,
];

/// `ibm437_level2_0`.
static IBM437_LEVEL2_0: WsfontLevel2Glyphmap = WsfontLevel2Glyphmap {
    base: 0,
    size: 256,
    chars: GlyphChars::W1(&IBM437_CHARS_0),
};
/// `ibm437_level2_1`.
static IBM437_LEVEL2_1: WsfontLevel2Glyphmap = WsfontLevel2Glyphmap {
    base: 146,
    size: 1,
    chars: GlyphChars::W1(&IBM437_CHARS_1),
};
/// `ibm437_level2_3`.
static IBM437_LEVEL2_3: WsfontLevel2Glyphmap = WsfontLevel2Glyphmap {
    base: 147,
    size: 50,
    chars: GlyphChars::W1(&IBM437_CHARS_3),
};
/// `ibm437_level2_32`.
static IBM437_LEVEL2_32: WsfontLevel2Glyphmap = WsfontLevel2Glyphmap {
    base: 127,
    size: 41,
    chars: GlyphChars::W1(&IBM437_CHARS_32),
};
/// `ibm437_level2_34`.
static IBM437_LEVEL2_34: WsfontLevel2Glyphmap = WsfontLevel2Glyphmap {
    base: 5,
    size: 97,
    chars: GlyphChars::W1(&IBM437_CHARS_34),
};
/// `ibm437_level2_35`.
static IBM437_LEVEL2_35: WsfontLevel2Glyphmap = WsfontLevel2Glyphmap {
    base: 16,
    size: 18,
    chars: GlyphChars::W1(&IBM437_CHARS_35),
};
/// `ibm437_level2_37`.
static IBM437_LEVEL2_37: WsfontLevel2Glyphmap = WsfontLevel2Glyphmap {
    base: 0,
    size: 161,
    chars: GlyphChars::W1(&IBM437_CHARS_37),
};

/// `ibm437_level1`.
static IBM437_LEVEL1: [Option<&WsfontLevel2Glyphmap>; 38] = [
    Some(&IBM437_LEVEL2_0),
    Some(&IBM437_LEVEL2_1),
    None,
    Some(&IBM437_LEVEL2_3),
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    Some(&IBM437_LEVEL2_32),
    None,
    Some(&IBM437_LEVEL2_34),
    Some(&IBM437_LEVEL2_35),
    None,
    Some(&IBM437_LEVEL2_37),
];

/// `encodings`: indexed by `WSDISPLAY_FONTENC_*`.
static ENCODINGS: [WsfontLevel1Glyphmap; 2] = [
    // WSDISPLAY_FONTENC_ISO
    WsfontLevel1Glyphmap {
        level2: &[],
        base: 0,
        size: 0,
    },
    // WSDISPLAY_FONTENC_IBM
    WsfontLevel1Glyphmap {
        level2: &IBM437_LEVEL1,
        base: 0,
        size: IBM437_LEVEL1.len() as i32,
    },
];

/// `wsfont_revbit` and `wsfont_revbyte`: a copy of `font` in the orders asked (`Some`), its
/// bits reversed in each byte and (for a stride over 1) its bytes reversed in each row;
/// `None` when the blocks cannot be had (before `malloc(9)` exists).
fn wsfont_reversed(
    font: &WsFont,
    bitorder: Option<i32>,
    byteorder: Option<i32>,
) -> Option<MBox<WsFont>> {
    let src = font.data();
    let stride = font.stride as usize;
    let revbyte = byteorder.is_some() && stride > 1;
    let glyphs = MArray::new(M_DEVBUF, M_WAITOK, src.len(), |i| {
        // The data is whole rows of `stride` bytes (the invariant), so the mirror of byte
        // `i` in its row is in the data too.
        let j = if revbyte {
            let col = i % stride;
            i - col + (stride - 1 - col)
        } else {
            i
        };
        let b = src[j];
        if bitorder.is_some() {
            REVERSE[usize::from(b)]
        } else {
            b
        }
    })?;
    let mut copy = font.with_glyphs(Glyphs::Loaded(glyphs));
    if let Some(order) = bitorder {
        copy.bitorder = order;
    }
    if let Some(order) = byteorder {
        copy.byteorder = order;
    }
    MBox::new(M_DEVBUF, M_WAITOK, copy)
}

/// `wsfont_enum`: enumerate the list of fonts; `cb` returns `true` to stop. `cb` runs under
/// the list's lock (the C's `splhigh`) and may not call this module.
pub fn wsfont_enum(mut cb: impl FnMut(&'static WsFont) -> bool) {
    let fonts = FONTLIST.lock();

    for ent in &fonts.list {
        if let Some(font) = ent.font.get()
            && cb(font)
        {
            break;
        }
    }
}

/// The byte of glyph data at `i`, 0 past the end (a font whose stride is narrower than its
/// width: `docs/OPENBSD_BUGS.md` row 76).
fn glyph_byte(glyphs: &[u8], i: usize) -> u8 {
    glyphs.get(i).copied().unwrap_or(0)
}

/// `wsfont_rotate_cw`: rotate the font a bit at a time into `newbits` (zeroed,
/// `numchars * newstride * fontwidth` bytes).
fn wsfont_rotate_cw(font: &WsFont, newbits: &mut [u8], newstride: usize) {
    let glyphs = font.data();
    let stride = font.stride as usize;
    let (fw, fh) = (font.fontwidth as usize, font.fontheight as usize);

    for n in 0..usize::try_from(font.numchars).unwrap_or(0) {
        let ch = n * stride * fh;

        for r in 0..fh {
            for b in 0..fw {
                let rb = glyph_byte(glyphs, ch + stride * r + b / 8);
                if rb & (0x80 >> (b % 8)) != 0 {
                    let rrb = newstride - 1 - r / 8 + n * newstride * fw + newstride * b;
                    newbits[rrb] |= 1 << (r % 8);
                }
            }
        }
    }
}

/// `wsfont_rotate_ccw`: rotate the font a bit at a time, as [`wsfont_rotate_cw`].
fn wsfont_rotate_ccw(font: &WsFont, newbits: &mut [u8], newstride: usize) {
    let glyphs = font.data();
    let stride = font.stride as usize;
    let (fw, fh) = (font.fontwidth as usize, font.fontheight as usize);

    for n in 0..usize::try_from(font.numchars).unwrap_or(0) {
        let ch = n * stride * fh;

        for r in 0..fh {
            for b in 0..fw {
                let bb = fw - 1 - b;
                let rb = glyph_byte(glyphs, ch + stride * r + b / 8);
                if rb & (0x80 >> (b % 8)) != 0 {
                    let rrb = r / 8 + n * newstride * fw + newstride * bb;
                    newbits[rrb] |= 1 << (7 - (r % 8));
                }
            }
        }
    }
}

/// `wsfont_rotate_internal`: a rotated copy of `font`, added to the list; `None` if the list
/// refuses it (it has it already, or is full) or the blocks cannot be had.
fn wsfont_rotate_internal(font: &WsFont, ccw: bool) -> Option<&'static WsFont> {
    // Allocate a buffer big enough for the rotated font.
    let newstride = (font.fontheight as usize).div_ceil(8);
    let nbytes = usize::try_from(font.numchars)
        .ok()?
        .checked_mul(newstride)?
        .checked_mul(font.fontwidth as usize)?;
    let mut newbits = MArray::new(M_DEVBUF, M_WAITOK, nbytes, |_| 0u8)?;

    if ccw {
        wsfont_rotate_ccw(font, &mut newbits, newstride);
    } else {
        wsfont_rotate_cw(font, &mut newbits, newstride);
    }

    // Duplicate the existing font, with the new glyphs and sizes: `numchars * newstride *
    // fontwidth` bytes, the new `stride * fontheight * numchars`.
    let mut newfont = font.with_glyphs(Glyphs::Loaded(newbits));
    newfont.stride = newstride as u32;
    newfont.fontwidth = font.fontheight;
    newfont.fontheight = font.fontwidth;

    // If we seem to have rotated this font already, drop the new one...
    wsfont_add(newfont).ok()
}

/// `wsfont_rotate`: the cookie of a rotated copy of font `cookie` (made and listed now);
/// `None` for a cookie no font has (the C dereferences `NULL`: `docs/OPENBSD_BUGS.md` row 74).
pub fn wsfont_rotate(cookie: i32, ccw: bool) -> Option<i32> {
    let origfont = {
        let fonts = FONTLIST.lock();
        wsfont_find0(&fonts, cookie).map(|(_, font)| font)
    }?;

    let font = wsfont_rotate_internal(origfont, ccw)?;

    wsfont_find(
        Some(font.name()),
        font.fontwidth as i32,
        font.fontheight as i32,
        font.stride as i32,
    )
}

/// `wsfont_init`: initialize list with `WSFONT_BUILTIN` fonts.
pub fn wsfont_init() {
    let mut fonts = FONTLIST.lock();
    if fonts.again {
        return;
    }
    fonts.again = true;

    for ent in &BUILTIN_FONTS {
        fonts.list.insert_tail(ent);
    }
}

/// `wsfont_find0`: find a font by cookie, with its entry. Called under the list's lock.
fn wsfont_find0(fonts: &Fontlist, cookie: i32) -> Option<(&'static FontEnt, &'static WsFont)> {
    fonts
        .list
        .iter()
        .find(|ent| i32::from(ent.cookie) == cookie)
        .and_then(|ent| Some((ent, ent.font.get()?)))
}

/// The first font of `fonts` that matches; 0 (or `None`) matches anything. Called under the
/// list's lock.
fn find(
    fonts: &Fontlist,
    name: Option<&[u8]>,
    width: i32,
    height: i32,
    stride: i32,
) -> Option<&'static FontEnt> {
    fonts.list.iter().find(|ent| {
        let Some(font) = ent.font.get() else {
            return false;
        };
        (height == 0 || font.fontheight as i32 == height)
            && (width == 0 || font.fontwidth as i32 == width)
            && (stride == 0 || font.stride as i32 == stride)
            && name.is_none_or(|name| font.name() == name)
    })
}

/// `wsfont_find`: find a font, by its name without the NUL padding; 0 (or `None`) matches
/// anything.
pub fn wsfont_find(name: Option<&[u8]>, width: i32, height: i32, stride: i32) -> Option<i32> {
    let fonts = FONTLIST.lock();
    find(&fonts, name, width, height, stride).map(|ent| i32::from(ent.cookie))
}

/// `wsfont_add`: add a font, with its glyphs, to the list (for good); the listed font.
/// `EEXIST` when the list has one of the same name and metrics, `ENOSPC` when it is full;
/// either way the font is freed, as the C's callers free theirs.
pub fn wsfont_add(font: WsFont) -> Result<&'static WsFont, Errno> {
    // The blocks are had before the lock: the C sleeps for them at `splhigh`
    // (`docs/OPENBSD_BUGS.md` row 75).
    let font = MBox::new(M_DEVBUF, M_WAITOK, font).ok_or(Errno::ENOMEM)?;
    let mut ent = MBox::new(
        M_DEVBUF,
        M_WAITOK,
        FontEnt {
            chain: ListEntry::new(),
            font: Link::new(),
            lockcount: AtomicU16::new(0),
            cookie: 0,
        },
    )
    .ok_or(Errno::ENOMEM)?;
    let mut fonts = FONTLIST.lock();

    // Don't allow exact duplicates
    if find(
        &fonts,
        Some(font.name()),
        font.fontwidth as i32,
        font.fontheight as i32,
        font.stride as i32,
    )
    .is_some()
    {
        return Err(Errno::EEXIST);
    }

    let fontc = fonts.list.iter().count();
    if fontc >= WSDISPLAY_MAXFONTCOUNT as usize {
        return Err(Errno::ENOSPC);
    }

    ent.cookie = fonts.cookiegen;
    fonts.cookiegen = fonts.cookiegen.wrapping_add(1);
    let font = MBox::leak(font);
    ent.font.set(Some(font));

    // Now link into the list and return
    fonts.list.insert_tail(MBox::leak(ent));
    Ok(font)
}

/// `wsfont_lock`: lock a given font and return the new lock count with the font. This fails
/// if the cookie is invalid, or if the font is already locked and the bit/byte order
/// requested by the caller differs. An unlocked font of the other order is replaced by a
/// reversed copy (the glyphs are never written).
pub fn wsfont_lock(
    cookie: i32,
    bitorder: i32,
    byteorder: i32,
) -> Result<(i32, &'static WsFont), Errno> {
    loop {
        let fonts = FONTLIST.lock();
        let (ent, font) = wsfont_find0(&fonts, cookie).ok_or(Errno::ENOENT)?;
        let newbit = (bitorder != 0 && bitorder != font.bitorder).then_some(bitorder);
        let newbyte = (byteorder != 0 && byteorder != font.byteorder).then_some(byteorder);

        if newbit.is_none() && newbyte.is_none() {
            let lc = ent.lockcount.load(Ordering::Relaxed).wrapping_add(1);
            ent.lockcount.store(lc, Ordering::Relaxed);
            return Ok((i32::from(lc), font));
        }
        if ent.lockcount.load(Ordering::Relaxed) != 0 {
            return Err(Errno::EBUSY);
        }
        drop(fonts);

        // The copy is made outside the lock, then installed if the entry still holds the
        // font it was made from and nobody locked it meanwhile; otherwise it is freed and
        // the lock starts again.
        let copy = wsfont_reversed(font, newbit, newbyte).ok_or(Errno::ENOMEM)?;
        let fonts = FONTLIST.lock();
        if ent.font.points_to(font) && ent.lockcount.load(Ordering::Relaxed) == 0 {
            let copy = MBox::leak(copy);
            ent.font.set(Some(copy));
            ent.lockcount.store(1, Ordering::Relaxed);
            return Ok((1, copy));
        }
        drop(fonts);
    }
}

/// `wsfont_unlock`: unlock a given font and return the new lock count. Panics when the font
/// is not locked, as the C.
pub fn wsfont_unlock(cookie: i32) -> Result<i32, Errno> {
    let fonts = FONTLIST.lock();

    let (ent, _) = wsfont_find0(&fonts, cookie).ok_or(Errno::ENOENT)?;
    let lc = ent.lockcount.load(Ordering::Relaxed);
    if lc == 0 {
        drop(fonts);
        kpanic(format_args!("wsfont_unlock: font not locked"));
    }
    ent.lockcount.store(lc - 1, Ordering::Relaxed);

    Ok(i32::from(lc - 1))
}

/// `wsfont_map_unichar`: remap Unicode character to glyph; `None` when the font has none.
pub fn wsfont_map_unichar(font: &WsFont, c: i32) -> Option<i32> {
    if font.encoding == WSDISPLAY_FONTENC_ISO {
        return Some(c);
    }

    let map1 = ENCODINGS.get(usize::try_from(font.encoding).ok()?)?;
    let hi = (c >> 8) - map1.base;
    if hi < 0 || hi >= map1.size {
        return None;
    }
    let map2 = map1.level2[hi as usize]?;
    let lo = (c & 255) - map2.base;
    if lo < 0 || lo >= map2.size {
        return None;
    }
    let lo = lo as usize;
    let c = match map2.chars {
        GlyphChars::W1(t) => i32::from(t[lo]),
        GlyphChars::W2(t) => i32::from(t[lo]),
        GlyphChars::W4(t) => t[lo] as i32,
    };

    (c != 0 || lo == 0).then_some(c)
}

const _: () = assert!(WSDISPLAY_FONTENC_IBM as usize == 1);

/// Forgets every font an earlier test added (they are unlinked, not freed), and the lock
/// counts and reversed copies of the built-ins, for the host tests (`testing.md`).
#[cfg(any(test, feature = "doubles"))]
pub fn wsfont_test_reset() {
    let mut fonts = FONTLIST.lock();
    while fonts.list.pop_head().is_some() {}
    fonts.again = false;
    fonts.cookiegen = 666;
    let builtins: [&'static WsFont; 4] = [
        &spleen8x16::SPLEEN8X16,
        &spleen12x24::SPLEEN12X24,
        &spleen16x32::SPLEEN16X32,
        &spleen32x64::SPLEEN32X64,
    ];
    for (ent, font) in BUILTIN_FONTS.iter().zip(builtins) {
        ent.font.set(Some(font));
        ent.lockcount.store(0, Ordering::Relaxed);
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    // LZ's five tests over the kernel's list, and the redesign's own: a reversal makes a
    // copy and leaves the static glyphs as they were, a locked font refuses the other order,
    // the ninth font and a duplicate are refused, `WsFont::loaded`'s size check, the
    // rotation of a listed font and of a cookie nobody has.

    use std::sync::{Mutex, MutexGuard};
    use std::vec::Vec;

    use sysdefs::dev::wscons::io::{WSDISPLAY_FONTORDER_L2R, WSDISPLAY_FONTORDER_R2L};

    use super::*;
    use crate::testutil;

    /// The tests share the process's one list.
    pub(crate) fn setup() -> MutexGuard<'static, ()> {
        static LOCK: Mutex<()> = Mutex::new(());
        let g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        testutil::install();
        wsfont_test_reset();
        g
    }

    /// A font of `numchars` blank glyphs, from userland's record as LDFONT gives it.
    fn loaded(name: &[u8], w: u32, h: u32, stride: u32, numchars: i32) -> WsFont {
        let mut f = WsdisplayFont {
            fontwidth: w,
            fontheight: h,
            stride,
            numchars,
            encoding: WSDISPLAY_FONTENC_ISO,
            bitorder: WSDISPLAY_FONTORDER_L2R,
            byteorder: WSDISPLAY_FONTORDER_L2R,
            ..WsdisplayFont::default()
        };
        f.name[..name.len()].copy_from_slice(name);
        let size = (stride * h) as usize * numchars as usize;
        let glyphs = MArray::new(M_DEVBUF, M_WAITOK, size, |i| i as u8).expect("glyphs");
        WsFont::loaded(&f, glyphs).expect("a well-formed font")
    }

    /// A font with no glyphs over static data, for the pure functions.
    fn bare(encoding: i32) -> WsFont {
        WsFont {
            name: [0; WSFONT_NAME_SIZE],
            firstchar: 0,
            numchars: 0,
            encoding,
            fontwidth: 0,
            fontheight: 0,
            stride: 0,
            bitorder: WSDISPLAY_FONTORDER_L2R,
            byteorder: WSDISPLAY_FONTORDER_L2R,
            glyphs: Glyphs::Static(&[]),
        }
    }

    #[test]
    fn builtin_fonts_are_found() {
        let _g = setup();
        wsfont_init();
        wsfont_init(); // idempotent

        assert_eq!(wsfont_find(None, 8, 16, 0), Some(4));
        assert_eq!(wsfont_find(None, 12, 0, 0), Some(6));
        assert_eq!(wsfont_find(None, 16, 0, 0), Some(7));
        assert_eq!(wsfont_find(None, 32, 0, 0), Some(8));
        assert_eq!(
            wsfont_find(None, 0, 0, 0),
            Some(4),
            "the first font of the list"
        );
        assert_eq!(wsfont_find(Some(b"Spleen 12x24"), 0, 0, 2), Some(6));
        assert_eq!(wsfont_find(Some(b"Spleen 12x24"), 8, 0, 0), None);
        assert_eq!(wsfont_find(None, 5, 8, 0), None);

        let mut names = Vec::new();
        wsfont_enum(|f| {
            names.push(f.name().to_vec());
            false
        });
        assert_eq!(
            names,
            [
                b"Spleen 8x16".to_vec(),
                b"Spleen 12x24".to_vec(),
                b"Spleen 16x32".to_vec(),
                b"Spleen 32x64".to_vec(),
            ]
        );
        let mut seen = 0;
        wsfont_enum(|_| {
            seen += 1;
            true
        });
        assert_eq!(seen, 1, "the callback stops the walk");
    }

    #[test]
    fn builtin_fonts_hold_their_glyphs() {
        for (font, len) in [
            (&spleen8x16::SPLEEN8X16, spleen8x16::SPLEEN8X16_DATA_LEN),
            (&spleen12x24::SPLEEN12X24, spleen12x24::SPLEEN12X24_DATA_LEN),
            (&spleen16x32::SPLEEN16X32, spleen16x32::SPLEEN16X32_DATA_LEN),
            (&spleen32x64::SPLEEN32X64, spleen32x64::SPLEEN32X64_DATA_LEN),
        ] {
            let size = (font.stride * font.fontheight) as usize * font.numchars as usize;
            assert_eq!(font.data().len(), size, "{:?}", font.name());
            assert_eq!(len, size);
            assert_eq!(font.stride, font.fontwidth.div_ceil(8));
            assert_eq!((font.firstchar, font.numchars), (32, 224));
        }
    }

    #[test]
    fn lock_and_unlock() {
        let _g = setup();
        wsfont_init();

        let (lc, font) = wsfont_lock(4, WSDISPLAY_FONTORDER_L2R, WSDISPLAY_FONTORDER_L2R)
            .expect("spleen 8x16 locks");
        assert_eq!(lc, 1);
        assert!(core::ptr::eq(font, &spleen8x16::SPLEEN8X16), "no copy");
        assert_eq!((font.fontwidth, font.fontheight, font.stride), (8, 16, 1));
        assert_eq!(font.firstchar, 32);
        assert_eq!(font.numchars, 224);
        // 'A' is glyph 33.
        let glyphs = font.data();
        assert_ne!(glyphs[33 * 16..34 * 16].iter().fold(0, |a, &b| a | b), 0);
        assert_eq!(glyphs[..16], [0; 16], "the space is blank");

        assert_eq!(wsfont_lock(4, 0, 0).map(|(lc, _)| lc), Ok(2));
        assert_eq!(wsfont_unlock(4), Ok(1));
        assert_eq!(wsfont_unlock(4), Ok(0));
        assert_eq!(wsfont_lock(99, 0, 0).err(), Some(Errno::ENOENT));
        assert_eq!(wsfont_unlock(99), Err(Errno::ENOENT));
    }

    #[test]
    #[should_panic(expected = "wsfont_unlock: font not locked")]
    fn unlocking_an_unlocked_font_panics() {
        let _g = setup();
        wsfont_init();
        let _ = wsfont_unlock(6);
    }

    #[test]
    fn a_reversal_makes_a_copy() {
        let _g = setup();
        wsfont_init();
        let before = spleen8x16::SPLEEN8X16_DATA;

        let (lc, font) = wsfont_lock(4, WSDISPLAY_FONTORDER_R2L, 0).expect("reversed");
        assert_eq!(lc, 1);
        assert!(!core::ptr::eq(font, &spleen8x16::SPLEEN8X16), "a copy");
        assert_eq!(font.bitorder, WSDISPLAY_FONTORDER_R2L);
        assert_eq!(font.byteorder, WSDISPLAY_FONTORDER_L2R);
        assert_eq!(font.name(), b"Spleen 8x16");
        let want: Vec<u8> = before.iter().map(|&b| b.reverse_bits()).collect();
        assert_eq!(font.data(), &want[..]);
        assert_eq!(
            spleen8x16::SPLEEN8X16_DATA,
            before,
            "the static is untouched"
        );
        assert_eq!(spleen8x16::SPLEEN8X16.bitorder, WSDISPLAY_FONTORDER_L2R);

        // Locked: the same order locks again, the other is refused as the C's -1.
        let (lc, again) = wsfont_lock(4, WSDISPLAY_FONTORDER_R2L, 0).expect("same order");
        assert_eq!(lc, 2);
        assert!(core::ptr::eq(font, again));
        assert_eq!(
            wsfont_lock(4, WSDISPLAY_FONTORDER_L2R, 0).err(),
            Some(Errno::EBUSY)
        );
        assert_eq!(
            wsfont_lock(4, 0, WSDISPLAY_FONTORDER_R2L).err(),
            Some(Errno::EBUSY)
        );
        assert_eq!(wsfont_unlock(4), Ok(1));
        assert_eq!(wsfont_unlock(4), Ok(0));

        // Byte order, on a font two bytes wide: each row's bytes swap places.
        let (_, wide) = wsfont_lock(6, 0, WSDISPLAY_FONTORDER_R2L).expect("reversed bytes");
        let src = spleen12x24::SPLEEN12X24.data();
        assert_eq!(wide.byteorder, WSDISPLAY_FONTORDER_R2L);
        assert!(
            wide.data()
                .chunks_exact(2)
                .zip(src.chunks_exact(2))
                .all(|(w, s)| w[0] == s[1] && w[1] == s[0])
        );
        assert_eq!(wsfont_unlock(6), Ok(0));
    }

    #[test]
    fn the_ninth_font_and_a_duplicate_are_refused() {
        let _g = setup();
        wsfont_init();

        assert_eq!(
            wsfont_add(loaded(b"Spleen 8x16", 8, 16, 1, 2)).err(),
            Some(Errno::EEXIST),
            "the name and metrics of a built-in"
        );
        for (i, name) in [b"test a", b"test b", b"test c", b"test d"]
            .iter()
            .enumerate()
        {
            let font = wsfont_add(loaded(*name, 8, 16, 1, 2)).expect("room for it");
            assert_eq!(font.name(), *name);
            assert_eq!(wsfont_find(Some(&name[..]), 0, 0, 0), Some(666 + i as i32));
        }
        assert_eq!(
            wsfont_add(loaded(b"test e", 8, 16, 1, 2)).err(),
            Some(Errno::ENOSPC)
        );
        assert_eq!(wsfont_find(Some(b"test e"), 0, 0, 0), None);
        assert_eq!(
            wsfont_add(loaded(b"test a", 8, 16, 1, 2)).err(),
            Some(Errno::EEXIST)
        );

        let (_, font) = wsfont_lock(667, 0, 0).expect("a loaded font locks");
        assert_eq!(font.data(), &(0..32).collect::<Vec<u8>>()[..]);
        assert_eq!(wsfont_unlock(667), Ok(0));
    }

    #[test]
    fn a_loaded_font_reverses_whole_rows() {
        let _g = setup();
        wsfont_init();

        // Two glyphs of two rows of three bytes, 0 to 11; the row sizes come from the font
        // itself, which no holder can change (the size fields are private).
        let font = wsfont_add(loaded(b"three", 24, 2, 3, 2)).expect("added");
        assert_eq!(font.stride(), 3);
        let (lc, rev) =
            wsfont_lock(666, WSDISPLAY_FONTORDER_R2L, WSDISPLAY_FONTORDER_R2L).expect("reversed");
        assert_eq!(lc, 1);
        let want: Vec<u8> = [2u8, 1, 0, 5, 4, 3, 8, 7, 6, 11, 10, 9]
            .iter()
            .map(|b| b.reverse_bits())
            .collect();
        assert_eq!(rev.data(), &want[..]);
        assert_eq!(
            font.data(),
            &(0..12).collect::<Vec<u8>>()[..],
            "the old font stays"
        );
        assert_eq!(wsfont_unlock(666), Ok(0));
    }

    #[test]
    fn a_loaded_font_is_its_size() {
        testutil::install();
        let f = WsdisplayFont {
            fontwidth: 8,
            fontheight: 16,
            stride: 1,
            numchars: 2,
            ..WsdisplayFont::default()
        };
        let short = MArray::new(M_DEVBUF, M_WAITOK, 31, |_| 0u8).expect("glyphs");
        assert_eq!(WsFont::loaded(&f, short).err(), Some(Errno::EINVAL));
        let negative = WsdisplayFont { numchars: -1, ..f };
        let none = MArray::new(M_DEVBUF, M_WAITOK, 0, |_| 0u8).expect("glyphs");
        assert_eq!(WsFont::loaded(&negative, none).err(), Some(Errno::EINVAL));
        let huge = WsdisplayFont {
            stride: u32::MAX,
            fontheight: u32::MAX,
            numchars: i32::MAX,
            ..f
        };
        let none = MArray::new(M_DEVBUF, M_WAITOK, 0, |_| 0u8).expect("glyphs");
        assert_eq!(WsFont::loaded(&huge, none).err(), Some(Errno::EINVAL));

        let font = loaded(b"Tiny", 8, 16, 1, 2);
        let abi = font.abi();
        assert_eq!((abi.index, abi.cookie, abi.data), (0, 0, 0));
        assert_eq!((abi.fontwidth, abi.fontheight, abi.numchars), (8, 16, 2));
        assert_eq!(&abi.name[..5], b"Tiny\0");
    }

    #[test]
    fn unicode_maps() {
        let font = bare(WSDISPLAY_FONTENC_ISO);
        assert_eq!(wsfont_map_unichar(&font, 0x263a), Some(0x263a));

        let font = bare(WSDISPLAY_FONTENC_IBM);
        assert_eq!(wsfont_map_unichar(&font, 'A' as i32), Some(65));
        assert_eq!(wsfont_map_unichar(&font, 0xe9), Some(130)); // e acute
        assert_eq!(wsfont_map_unichar(&font, 0x2500), Some(196)); // box drawing
        assert_eq!(wsfont_map_unichar(&font, 0x3a3), Some(228)); // capital sigma
        assert_eq!(wsfont_map_unichar(&font, 0), Some(0), "lo == 0 maps to 0");
        assert_eq!(wsfont_map_unichar(&font, 0x80), None);
        assert_eq!(wsfont_map_unichar(&font, 0x263a), None);
        assert_eq!(wsfont_map_unichar(&font, -1), None);

        assert_eq!(wsfont_map_unichar(&bare(7), 'A' as i32), None);
        assert_eq!(wsfont_map_unichar(&bare(-1), 'A' as i32), None);
    }

    #[test]
    fn rotation_turns_rows_into_columns() {
        // Row 0 has the leftmost pixel set, row 1 the rightmost.
        static GLYPHS: [u8; 2] = [0x80, 0x01];
        let font = WsFont {
            numchars: 1,
            fontwidth: 8,
            fontheight: 2,
            stride: 1,
            glyphs: Glyphs::Static(&GLYPHS),
            ..bare(WSDISPLAY_FONTENC_ISO)
        };
        let newstride = 1;
        let mut cw = [0u8; 8];
        wsfont_rotate_cw(&font, &mut cw, newstride);
        // Clockwise: column b of the original becomes row b, row r becomes column (h - 1 - r).
        assert_eq!(cw[0], 0x01);
        assert_eq!(cw[7], 0x02);
        let mut ccw = [0u8; 8];
        wsfont_rotate_ccw(&font, &mut ccw, newstride);
        assert_eq!(ccw[7], 0x80);
        assert_eq!(ccw[0], 0x40);

        // A stride narrower than the width: row 0's second byte is row 1's (as the C reads
        // it), row 1's is past the data and reads clear (the C reads past the font).
        let narrow = WsFont {
            fontwidth: 16,
            ..font
        };
        let mut cw = [0u8; 16];
        wsfont_rotate_cw(&narrow, &mut cw, newstride);
        assert_eq!(cw[0], 0x01);
        assert_eq!(cw[8..], [0, 0, 0, 0, 0, 0, 0, 0x01]);
    }

    #[test]
    fn a_listed_font_rotates() {
        let _g = setup();
        wsfont_init();

        assert_eq!(wsfont_rotate(99, false), None, "the C dereferences NULL");
        let cookie = wsfont_rotate(4, false).expect("a rotated 8x16");
        assert_eq!(cookie, 666);
        assert_eq!(wsfont_find(Some(b"Spleen 8x16"), 16, 8, 2), Some(666));
        let (_, font) = wsfont_lock(cookie, 0, 0).expect("locks");
        assert_eq!((font.fontwidth, font.fontheight, font.stride), (16, 8, 2));
        assert_eq!(font.data().len(), 224 * 8 * 2);
        assert_eq!(wsfont_unlock(cookie), Ok(0));
        assert_eq!(
            wsfont_rotate(4, false),
            None,
            "a second rotation is a duplicate"
        );
        assert!(wsfont_rotate(4, true).is_none(), "ccw has the same metrics");
    }

    #[test]
    fn bit_reversal_table() {
        assert_eq!(REVERSE[0x01], 0x80);
        assert_eq!(REVERSE[0xc0], 0x03);
        assert_eq!(REVERSE[0xff], 0xff);
    }
}
/* </TESTS> */

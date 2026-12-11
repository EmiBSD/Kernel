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
//! The frame buffer self-tests, `selftest=fb` and `selftest=wscons` (QEMU only, feature
//! `qemu`): `bsd`'s `kern/selftest.rs`'s `fb_attached`, `fb_check` and `wscons_grid`, moved
//! with the displays at N7.9a/c (U80).
//!
//! A display driver of the kernel (simplefb, viogpu) records its device and its rasops info
//! once `rasops_init` has laid the screen out ([`fb_attached`]; the first one wins), where it
//! finds its `wsdisplay` child. After autoconfiguration (the boot glue, behind the command
//! line's `selftest=fb`) [`fb_check`] draws `EmiBSD M13` on a new screen of that info, as
//! wsdisplay draws: a screen from `alloc_screen`, shown with `show_screen`, then the
//! screen's `mapchar`, `pack_attr` and `putchar`, in bright white on blue at row 1, column
//! 2. It prints where the text is in pixels and how many pixels are the foreground colour
//! (the glyphs' set bits), which `xtask`'s `--screenshot-after` checks against a QEMU
//! screendump (`tools/xtask/src/hwopts.rs`). `selftest=wscons`'s [`wscons_grid`] prints the
//! character grid of that info (origin, cell, size), for `--screen-text`. The lines are
//! `bsd`'s, byte for byte.
//!
//! ## Redesign
//! - `bsd` recorded the driver's `wsemuldisplaydev_attach_args` in a `StaticCell` and cast
//!   the access cookie back to `rasops_info` (five `unsafe`); here the driver hands its
//!   `&'static` [`RasopsInfo`] to a [`OnceStatic`], and the screen comes from rasops's own
//!   [`rasops_alloc_screen`] and [`rasops_show_screen`], which are both drivers'
//!   `alloc_screen` and `show_screen`.
//! - The drawing is split from its printing ([`fb_draw`] returns what the line says), so a
//!   host test checks the numbers against the pixels.

use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;

use crate::base::prf::printf;
use crate::dev::device::DevRef;
use crate::dev::rasops::rasops::{
    RASOPS_CMAP, RasopsInfo, rasops_alloc_screen, rasops_show_screen,
};
use crate::dev::wscons::wsemul::{WSATTR_HILIT, WSATTR_WSCOLORS, WSCOL_BLUE, WSCOL_WHITE};

/// The text [`fb_check`] draws.
pub const FB_TEXT: &[u8] = b"EmiBSD M13";

/// The first frame buffer that attached.
pub struct FbAttached {
    /// The device's name (`simplefb0`, `viogpu0`).
    xname: [u8; 16],
    /// Its rasops info, laid out by `rasops_init`.
    ri: &'static RasopsInfo,
}

/// What [`fb_draw`] drew: the text's box in pixels and its foreground pixel count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FbText {
    /// The box's left edge.
    pub x: usize,
    /// The box's top edge.
    pub y: usize,
    /// The box's width.
    pub w: usize,
    /// The box's height (one row of the font).
    pub h: usize,
    /// The glyphs' set bits: the pixels drawn in the foreground colour.
    pub ink: u32,
}

/// Why [`fb_draw`] drew nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FbFail {
    /// The info has no font (`rasops_init` did not finish).
    NoScreenType,
    /// `alloc_screen`, `show_screen` or `pack_attr` failed.
    Setup(Errno),
    /// A `putchar` failed.
    Putchar(Errno),
}

/// What [`fb_attached`] recorded.
static FB_ATTACHED: OnceStatic<FbAttached> = OnceStatic::new();

/// Records the frame buffer `dev` draws through `ri`; the first one wins.
pub fn fb_attached(dev: &DevRef, ri: &'static RasopsInfo) {
    let _ = FB_ATTACHED.set(FbAttached {
        xname: *dev.xname_bytes(),
        ri,
    });
}

/// A NUL-terminated name as `%s` prints it.
fn cstr(b: &[u8]) -> &str {
    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    core::str::from_utf8(&b[..n]).unwrap_or("?")
}

/// The set bits of glyph `idx` of a font whose glyphs are `fh` rows of `stride` bytes, over
/// the first `fw` columns of each row (bit 7 of a row's first byte is column 0); none for a
/// glyph outside `data`.
fn glyph_ink(data: &[u8], idx: usize, stride: usize, fw: usize, fh: usize) -> u32 {
    let size = stride * fh;
    let Some(glyph) = idx
        .checked_mul(size)
        .and_then(|off| data.get(off..off.checked_add(size)?))
    else {
        return 0;
    };
    let mut ink = 0;
    for line in glyph.chunks_exact(stride.max(1)) {
        for x in 0..fw {
            if line.get(x / 8).is_some_and(|b| b & (0x80 >> (x % 8)) != 0) {
                ink += 1;
            }
        }
    }
    ink
}

/// Draws [`FB_TEXT`] on a new screen of `ri`, shown, at row 1, column 2, bright white on
/// blue; where it is and how many pixels it inked.
pub fn fb_draw(ri: &'static RasopsInfo) -> Result<FbText, FbFail> {
    let font = ri.font().ok_or(FbFail::NoScreenType)?;
    let scr = rasops_alloc_screen(ri).map_err(FbFail::Setup)?;
    rasops_show_screen(ri, &*scr.ops, false, None).map_err(FbFail::Setup)?;
    let attr = scr
        .ops
        .pack_attr(WSCOL_WHITE, WSCOL_BLUE, WSATTR_WSCOLORS | WSATTR_HILIT)
        .map_err(FbFail::Setup)?;

    let (row, col) = (1, 2);
    let (fw, fh) = (font.fontwidth() as usize, font.fontheight() as usize);
    let stride = font.stride() as usize;
    let mut ink = 0u32;
    for (i, &c) in (0i32..).zip(FB_TEXT) {
        let (g, _) = scr.ops.mapchar(i32::from(c));
        scr.ops
            .putchar(row, col + i, g, attr)
            .map_err(FbFail::Putchar)?;
        if c != b' '
            && let Ok(idx) = usize::try_from(i64::from(g) - i64::from(font.firstchar))
        {
            ink += glyph_ink(font.data(), idx, stride, fw, fh);
        }
    }
    // The screen stays shown, as in `bsd`: the info's switch state holds it once this handle
    // goes.

    let geom = ri.geometry();
    Ok(FbText {
        x: usize::try_from(geom.xorigin).unwrap_or(0) + 2 * fw,
        y: usize::try_from(geom.yorigin).unwrap_or(0) + fh,
        w: FB_TEXT.len() * fw,
        h: fh,
        ink,
    })
}

/// `selftest=fb`: [`fb_draw`] on the frame buffer that attached, and its two lines.
pub fn fb_check() {
    let Some(fb) = FB_ATTACHED.get() else {
        printf(format_args!("selftest: fb: no frame buffer attached\n"));
        return;
    };
    let xname = cstr(&fb.xname);
    let t = match fb_draw(fb.ri) {
        Ok(t) => t,
        Err(FbFail::NoScreenType) => {
            printf(format_args!("selftest: fb: {xname}: no screen type\n"));
            return;
        }
        Err(FbFail::Setup(e)) => {
            printf(format_args!(
                "selftest: fb: {xname}: screen setup failed: {e:?}\n"
            ));
            return;
        }
        Err(FbFail::Putchar(e)) => {
            printf(format_args!(
                "selftest: fb: {xname}: putchar failed: {e:?}\n"
            ));
            return;
        }
    };

    let fg = &RASOPS_CMAP[15 * 3..16 * 3];
    let b = WSCOL_BLUE as usize * 3;
    let bg = &RASOPS_CMAP[b..b + 3];
    printf(format_args!(
        "selftest: fb text at x={} y={} w={} h={} ink={} fg={:02x}{:02x}{:02x} bg={:02x}{:02x}{:02x}\n",
        t.x, t.y, t.w, t.h, t.ink, fg[0], fg[1], fg[2], bg[0], bg[1], bg[2]
    ));
    let g = fb.ri.geometry();
    let (fw, fh) = fb
        .ri
        .font()
        .map_or((0, 0), |f| (f.fontwidth(), f.fontheight()));
    printf(format_args!(
        "selftest: fb drew '{}' on {} ({}x{}, {} bpp, {}x{} font)\n",
        cstr(FB_TEXT),
        xname,
        g.width,
        g.height,
        g.depth,
        fw,
        fh
    ));
}

/// `selftest=wscons`: where the first frame buffer's `wsdisplay` screens draw, for a
/// screenshot of text written to `/dev/ttyC0` (`just smoke-wscons`): the pixel origin of the
/// character grid, the cell size and the grid's size. Draws nothing.
pub fn wscons_grid() {
    let Some(fb) = FB_ATTACHED.get() else {
        printf(format_args!("selftest: wscons: no frame buffer attached\n"));
        return;
    };
    let g = fb.ri.geometry();
    let (fw, fh) = fb
        .ri
        .font()
        .map_or((0, 0), |f| (f.fontwidth(), f.fontheight()));
    printf(format_args!(
        "selftest: wscons grid x={} y={} cw={} ch={} cols={} rows={} on {}\n",
        g.xorigin,
        g.yorigin,
        fw,
        fh,
        g.cols,
        g.rows,
        cstr(&fb.xname)
    ));
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The drawing on a host frame buffer: the box and the ink count against the pixels the
    // glyphs set, a font-less info, and the glyph counter's bounds.

    use std::boxed::Box;

    use super::*;
    use crate::dev::rasops::rasops::RI_VCONS;
    use crate::dev::rasops::rasops::tests::{cell_px, cfg, init, px, setup};

    #[test]
    fn glyph_ink_counts_set_bits_in_bounds() {
        // Two glyphs of two rows, stride 2, width 10.
        let data = [0xff, 0xc0, 0x80, 0x00, 0x01, 0x40, 0x00, 0x00];
        assert_eq!(glyph_ink(&data, 0, 2, 10, 2), 10 + 1);
        assert_eq!(glyph_ink(&data, 1, 2, 10, 2), 1 + 1);
        // Past the data: nothing.
        assert_eq!(glyph_ink(&data, 2, 2, 10, 2), 0);
        assert_eq!(glyph_ink(&data, usize::MAX, 2, 10, 2), 0);
    }

    #[test]
    fn fb_draw_inks_the_text_where_it_says() {
        let _g = setup();
        let c = cfg(32, 320, 240, 0, RI_VCONS);
        let (ri, _) = init(&c, 50, 160);
        let t = fb_draw(ri).expect("drawn");
        let f = ri.font().expect("font");
        let (fw, fh) = (f.fontwidth() as usize, f.fontheight() as usize);
        assert_eq!((t.w, t.h), (FB_TEXT.len() * fw, fh));
        let geom = ri.geometry();
        assert_eq!(t.x, geom.xorigin as usize + 2 * fw);
        assert_eq!(t.y, geom.yorigin as usize + fh);
        assert!(t.ink > 0);

        // The foreground pixels of the text's cells are the ink count.
        let fg = ri.devcmap(15);
        let mut n = 0u32;
        for i in 0..FB_TEXT.len() {
            for y in 0..fh {
                for x in 0..fw {
                    if px(ri, cell_px(ri, 1, 2 + i as i32, x, y)) == fg {
                        n += 1;
                    }
                }
            }
        }
        assert_eq!(n, t.ink);
    }

    #[test]
    fn fb_draw_without_a_font_draws_nothing() {
        let ri: &'static RasopsInfo = Box::leak(Box::new(RasopsInfo::new()));
        assert_eq!(fb_draw(ri), Err(FbFail::NoScreenType));
    }
}
/* </TESTS> */

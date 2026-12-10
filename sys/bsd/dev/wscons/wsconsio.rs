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
//! `<dev/wscons/wsconsio.h>` as `bsd` names it: `sysdefs::dev::wscons::io` (N7.9b1)
//! re-exported, and `struct wsdisplay_font` with its four ioctls, whose kernel pointers stay
//! `bsd`'s until rasops and wsfont move (N7.9a/c).
//!
//! Upstream: sys/dev/wscons/wsconsio.h @ 3ce1f3f79392
//!
//! ## Deviations
//! - `wsdisplay_font`'s `cookie` and `data` stay pointers: the kernel's own fonts are statics
//!   that point at their glyphs (`dev/wsfont`), and the ioctls that hand a font out clear both
//!   (`rasops_list_font`).

pub use sysdefs::dev::wscons::io::*;

use core::ffi::c_void;
use core::mem::size_of;
use core::ptr;

use crate::machine::copy::AbiPod;
use crate::sys::ioccom::{_iow, _iowr};

/// `struct wsdisplay_font`: a raster font, the kernel's (`wsfont(9)`'s list, a font a
/// display uses) and the argument of the font ioctls.
///
/// The glyphs are `numchars` cells of `fontheight` rows of `stride` bytes, starting at
/// `firstchar`; `cookie` and `data` are kernel pointers (the ioctls that hand a font out
/// clear them).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct WsdisplayFont {
    /// `name`.
    pub name: [u8; WSFONT_NAME_SIZE],
    /// `index`.
    pub index: i32,
    /// `firstchar`.
    pub firstchar: i32,
    /// `numchars`.
    pub numchars: i32,
    /// `encoding`: `WSDISPLAY_FONTENC_*`.
    pub encoding: i32,
    /// `fontwidth`.
    pub fontwidth: u32,
    /// `fontheight`.
    pub fontheight: u32,
    /// `stride`.
    pub stride: u32,
    /// `bitorder`: `WSDISPLAY_FONTORDER_*`.
    pub bitorder: i32,
    /// `byteorder`: `WSDISPLAY_FONTORDER_*`.
    pub byteorder: i32,
    /// The four bytes the C compiler leaves before the pointers.
    pub _pad0: u32,
    /// `cookie`.
    pub cookie: *mut c_void,
    /// `data`: the glyphs.
    pub data: *mut c_void,
}

impl WsdisplayFont {
    /// A font with no glyphs and every field zero (`memset(font, 0, sizeof(*font))`).
    pub const fn zeroed() -> Self {
        Self {
            name: [0; WSFONT_NAME_SIZE],
            index: 0,
            firstchar: 0,
            numchars: 0,
            encoding: 0,
            fontwidth: 0,
            fontheight: 0,
            stride: 0,
            bitorder: 0,
            byteorder: 0,
            _pad0: 0,
            cookie: ptr::null_mut(),
            data: ptr::null_mut(),
        }
    }

    /// The font's name, up to its NUL.
    pub fn name(&self) -> &[u8] {
        let len = self
            .name
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(self.name.len());
        &self.name[..len]
    }
}

// SAFETY: a font is plain data plus two pointers the kernel owns; whoever changes a font
// (wsfont_lock's bit and byte reversal) does so with no lock held on it, as in C.
unsafe impl Send for WsdisplayFont {}

// SAFETY: integers, a byte array and two pointers, the padding named (`_pad0`); any bytes
// are a valid value (the pointers are never dereferenced from an ioctl argument).
unsafe impl AbiPod for WsdisplayFont {}

/// `WSDISPLAYIO_LDFONT`.
pub const WSDISPLAYIO_LDFONT: u64 = _iow::<WsdisplayFont>(b'W', 77);
/// `WSDISPLAYIO_LSFONT`.
pub const WSDISPLAYIO_LSFONT: u64 = _iowr::<WsdisplayFont>(b'W', 78);
/// `WSDISPLAYIO_DELFONT`.
pub const WSDISPLAYIO_DELFONT: u64 = _iow::<WsdisplayFont>(b'W', 79);
/// `WSDISPLAYIO_USEFONT`.
pub const WSDISPLAYIO_USEFONT: u64 = _iow::<WsdisplayFont>(b'W', 80);

const _: () = {
    assert!(size_of::<WsdisplayFont>() == 88);
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn font_ioctls_encode_the_88_byte_structure() {
        // _IOW('W', 77, struct wsdisplay_font)
        assert_eq!(WSDISPLAYIO_LDFONT, 0x8058_574d);
        assert_eq!(WSDISPLAYIO_LSFONT, 0xc058_574e);
    }
}
/* </TESTS> */

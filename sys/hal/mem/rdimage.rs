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
 * Copyright (c) 2011 Matthew Dempsky <matthew@dempsky.org>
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
//! The root ramdisk the kernel carries, for rd(4) (`kernel::dev::rd`): the array
//! `rdsetroot(8)` fills in the kernel's ELF file.
//!
//! Upstream: sys/dev/rd.c @ 3ce1f3f79392
//! LZ: sys/dev/rd.rs@e8249449d905
//!
//! With the feature `miniroot` (the C's `option MINIROOTSIZE`) the kernel is `bsd.rd`: it holds
//! `rd_root_image[ROOTBYTES]` and `rd_root_size` under those symbol names, by which
//! `cargo xtask rdsetroot` (`usr.sbin/rdsetroot`) finds them to copy a file system in. The size
//! is the build's `EMIBSD_MINIROOTSIZE`, in sectors.
//!
//! ## Redesign
//! - The C's `char rd_root_image[]`, a raw pointer in LZ, is an array of atomic words lent as a
//!   slice: the RAM disk is written as it is read, by any CPU, with no lock of its own. The
//!   banner is in its first words, the same bytes in the file.
//! - Only the two symbol names are `unsafe` (a name the linker sees); the array is here and
//!   not in the driver because the driver's crate has no `unsafe`.
//!
//! ## Deviations
//! - A kernel without the feature has no image ([`rd_root`] is empty), where the C's rd(4), which
//!   only the RAMDISK kernels configure, always has one, of 512 sectors by default.

use core::sync::atomic::AtomicU64;
#[cfg(feature = "miniroot")]
use core::sync::atomic::{AtomicU32, Ordering};

/// `MINIROOTSIZE`: the image's size in sectors, `EMIBSD_MINIROOTSIZE` when the build sets it,
/// the C's 512 otherwise.
#[cfg(any(test, feature = "miniroot"))]
const MINIROOTSIZE: usize = match option_env!("EMIBSD_MINIROOTSIZE") {
    Some(text) => parse_sectors(text),
    None => 512,
};

/// The decimal number in `text`, at least 1; anything else does not compile.
#[cfg(any(test, feature = "miniroot"))]
const fn parse_sectors(text: &str) -> usize {
    let digits = text.as_bytes();
    assert!(!digits.is_empty(), "EMIBSD_MINIROOTSIZE is empty");
    let mut n = 0usize;
    let mut i = 0;
    while i < digits.len() {
        assert!(
            digits[i].is_ascii_digit(),
            "EMIBSD_MINIROOTSIZE is not a number"
        );
        n = n * 10 + (digits[i] - b'0') as usize;
        i += 1;
    }
    assert!(n > 0, "EMIBSD_MINIROOTSIZE is zero");
    n
}

/// `ROOTBYTES`: the image's size in bytes (`MINIROOTSIZE << DEV_BSHIFT`).
#[cfg(any(test, feature = "miniroot"))]
const ROOTBYTES: usize = MINIROOTSIZE << 9;

/// The image's words: a whole number of sectors is one of words.
#[cfg(any(test, feature = "miniroot"))]
const ROOTWORDS: usize = ROOTBYTES / size_of::<u64>();

/// An image not filled yet: the C's `"|This is the root ramdisk!\n"`, then zeros. Not all zero,
/// so the array is file contents of the ELF's data segment, which `rdsetroot` can write.
#[cfg(any(test, feature = "miniroot"))]
const fn unfilled<const N: usize>() -> [AtomicU64; N] {
    let banner = b"|This is the root ramdisk!\n";
    let mut image = [const { AtomicU64::new(0) }; N];
    let mut w = 0;
    while w * 8 < banner.len() {
        let mut bytes = [0u8; 8];
        let mut i = 0;
        while i < 8 && w * 8 + i < banner.len() {
            bytes[i] = banner[w * 8 + i];
            i += 1;
        }
        image[w] = AtomicU64::new(u64::from_ne_bytes(bytes));
        w += 1;
    }
    image
}

/// `rd_root_image[ROOTBYTES]`.
// SAFETY: `export_name` asks that no other symbol of the link has this name, or one would be
// used for the other: the name is defined here alone (the C's rd.c is not linked, and a second
// definition is a link error). The item is plain memory of a type every CPU may read and
// write; the tool that looks for the name changes the file, before any code runs.
#[cfg(feature = "miniroot")]
#[unsafe(export_name = "rd_root_image")]
static ROOT_IMAGE: [AtomicU64; ROOTWORDS] = unfilled();

/// `rd_root_size`: the image's size in bytes, which `rdsetroot` reads.
// SAFETY: as `rd_root_image`'s.
#[cfg(feature = "miniroot")]
#[unsafe(export_name = "rd_root_size")]
static ROOT_SIZE: AtomicU32 = AtomicU32::new(ROOTBYTES as u32);

/// The root image and its size in bytes, for rd(4): no words and 0 in a kernel without one.
pub fn rd_root() -> (&'static [AtomicU64], u32) {
    #[cfg(feature = "miniroot")]
    return (&ROOT_IMAGE, ROOT_SIZE.load(Ordering::Relaxed));
    #[cfg(not(feature = "miniroot"))]
    (&[], 0)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use core::sync::atomic::Ordering;
    use std::vec::Vec;

    use super::*;

    /// `rdsetroot(8)` finds the array by its symbol and a person by its first bytes.
    #[test]
    fn an_unfilled_image_starts_with_the_c_s_banner() {
        let image = unfilled::<ROOTWORDS>();
        let bytes: Vec<u8> = image
            .iter()
            .flat_map(|w| w.load(Ordering::Relaxed).to_ne_bytes())
            .collect();
        assert_eq!(bytes.len(), MINIROOTSIZE * 512);
        assert!(bytes.starts_with(b"|This is the root ramdisk!\n\0"));
        assert!(bytes[27..].iter().all(|&b| b == 0));
    }

    #[test]
    fn the_size_is_a_number_of_sectors() {
        assert_eq!(parse_sectors("65536"), 65536);
        assert_eq!(parse_sectors("1"), 1);
    }

    #[cfg(not(feature = "miniroot"))]
    #[test]
    fn a_kernel_without_the_option_has_no_image() {
        assert_eq!((rd_root().0.len(), rd_root().1), (0, 0));
    }
}
/* </TESTS> */

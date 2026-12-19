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
//! rd(4)'s `bsd` side, `dev/rd.c`: the image `rdsetroot(8)` fills, under the C's symbol
//! names, `rdattach` (`pdevinit[]`) and the names the device switch (`bdevsw[17]`,
//! `cdevsw[47]`) knows, bound to the kernel's driver (`kernel::dev::rd`, N7.12b part E).
//!
//! Upstream: sys/dev/rd.c @ 3ce1f3f79392
//! LZ: sys/dev/rd.rs@e8249449d905
//!
//! ## Deviations
//! - None of its own; the driver's are the kernel module's. `MINIROOTSIZE` is the cargo
//!   feature `miniroot` (M14c, `bsd.rd`): the kernel then holds the C's
//!   `rd_root_image[ROOTBYTES]` and `rd_root_size`, under those symbol names so that
//!   `rdsetroot` (`cargo xtask rdsetroot`, `tools/xtask/src/rdsetroot.rs`) finds them in the
//!   ELF and copies the miniroot file system in, as `usr.sbin/rdsetroot` does. The size is
//!   the build-time number `EMIBSD_MINIROOTSIZE` (sectors; the C takes `option
//!   MINIROOTSIZE=n` from the kernel configuration), 512 by default. The kernel then roots
//!   on `rd0a` by itself (`rdattach` calls `swapconf_rdroot`, the C's `config bsd root on
//!   rd0a`). Without the feature the image is empty and `rd0` still attaches.
//!
//! ## Redesign
//! - N7.12b part E (the flip): the driver, its softc, the strategy, the label and the
//!   ioctls are the kernel's (`kernel::dev::rd`'s documentation has the shape); LZ's softc,
//!   `cfattach`, raw image pointer and their `unsafe` are gone. What stays is what the
//!   device switch (N8) and `pdevinit[]` (N9) name, in sd's shape (`scsi/sd.rs`), and the
//!   image itself: [`ROOT_IMAGE`] is `[AtomicU64; ROOTBYTES / 8]` (no `UnsafeCell`, no
//!   `unsafe impl Sync`, no pointer), its banner in its first words (`from_ne_bytes`, the
//!   same file bytes on both machines), lent to the kernel as a slice; the two
//!   `export_name`s are this file's only `unsafe` (`unsafe_left`, N9: their home is the
//!   kernel binary's crate).

use core::sync::atomic::AtomicU32;
#[cfg(feature = "miniroot")]
use core::sync::atomic::{AtomicU64, Ordering};

use kernel::dev::autoconf::config_attach_by_hand;
use kernel::dev::device::{Aux, Typed};
use kernel::dev::rd as krd;
use kernel::dev::rd::RdDriver;

use crate::kern::proc_glue::BsdProcGlue;
use crate::sys::buf::{Buf, token_of};
use crate::sys::device::{CFATTACH_NATIVE, Cfdata, Cfdriver, DV_DISK, FSTATE_NOTFOUND};
use crate::sys::errno::Errno;
use crate::sys::param::DEV_BSHIFT;
use crate::sys::proc::Proc;
use crate::sys::types::{Daddr, Dev};
use crate::sys::uio::Uio;

/// `MINIROOTSIZE`: the size of the compiled-in image, in sectors: `EMIBSD_MINIROOTSIZE`
/// when the build sets it, the C's default 512 otherwise.
pub const MINIROOTSIZE: usize = match option_env!("EMIBSD_MINIROOTSIZE") {
    Some(text) => parse_sectors(text),
    None => 512,
};

/// The decimal number in `text`, at least 1 (a compile-time error otherwise).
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

/// `ROOTBYTES`: the default size of the compiled-in image, in bytes.
pub const ROOTBYTES: usize = MINIROOTSIZE << DEV_BSHIFT;

/// `NRD`: rd(4) units (`pseudo-device rd 1`).
pub const NRD: i32 = 1;

/// The image's words: `ROOTBYTES` is a whole number of sectors, so of words.
#[cfg(feature = "miniroot")]
const ROOTWORDS: usize = ROOTBYTES / 8;

/// `rd_root_image[ROOTBYTES]` (feature `miniroot`): the compiled-in image, `rdsetroot`'s
/// target, under the C's symbol name. Not all zero, so it is file contents in the ELF's data
/// segment (the C's `"|This is the root ramdisk!\n"`, in its first words).
#[cfg(feature = "miniroot")]
#[unsafe(export_name = "rd_root_image")]
static ROOT_IMAGE: [AtomicU64; ROOTWORDS] = {
    let banner = b"|This is the root ramdisk!\n";
    let mut image = [const { AtomicU64::new(0) }; ROOTWORDS];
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
};

/// `rd_root_size` (feature `miniroot`): the image's size in bytes, `ROOTBYTES`, the symbol
/// `rdsetroot` reads.
#[cfg(feature = "miniroot")]
#[unsafe(export_name = "rd_root_size")]
static RD_ROOT_SIZE: AtomicU32 = AtomicU32::new(ROOTBYTES as u32);

/// `rd_root_size` without the feature: no image.
#[cfg(not(feature = "miniroot"))]
static RD_ROOT_SIZE: AtomicU32 = AtomicU32::new(0);

/// `rd_cd`'s name, which `rdattach`'s row prints (UKC); the row's driver is the kernel's
/// ([`RD`], `Cfdata::native`).
pub static RD_CD: Cfdriver = Cfdriver::new(b"rd", DV_DISK, 0);

/// rd(4), the kernel's driver over `bsd`'s glue: the attachment of `rdattach`'s row.
pub static RD: Typed<RdDriver<BsdProcGlue>> = Typed::NEW;

/// `rdattach`'s fake `cf`.
static RD_CF: Cfdata = Cfdata::new(
    &CFATTACH_NATIVE,
    &RD_CD,
    0,
    FSTATE_NOTFOUND,
    &[],
    0,
    &[],
    0,
    0,
)
.native(&RD);

/// `rd_root_size`: the image's size in bytes, 0 without one (the selftest's `rd0: no
/// image`).
pub fn rd_root_size() -> u32 {
    RD_ROOT_SIZE.load(core::sync::atomic::Ordering::Relaxed)
}

/// `rdattach(num)`: lends the kernel's driver the image and attaches the one unit there is.
pub fn rdattach(_num: i32) {
    // Feature `miniroot`: the compiled-in image makes this kernel `bsd.rd`, rooted on rd0a
    // (`config bsd root on rd0a swap on rd0b`).
    #[cfg(feature = "miniroot")]
    {
        krd::rd_root_image_set(&ROOT_IMAGE, RD_ROOT_SIZE.load(Ordering::Relaxed) as usize);
        crate::conf::swapgeneric::swapconf_rdroot();
    }
    // There's only one rd_root_image, so only attach one rd.
    let num = 1i32;

    // XXX: Fake up more?

    for i in 0..num {
        // Allocate the softc and initialize it, attach it to the device tree (rd_cd's array
        // of exactly `num` units, alldevs), and finish initializing (rd_attach, no parent):
        // the kernel's attach by hand, in the C's order.
        let _ = config_attach_by_hand(&RD_CF, i, &Aux::Typed(&()));
    }
}

/// `rdopen`.
pub fn rdopen(dev: Dev, flag: i32, fmt: i32, _p: &Proc) -> Result<(), Errno> {
    krd::rdopen::<BsdProcGlue>(dev, flag, fmt)
}

/// `rdclose`.
pub fn rdclose(dev: Dev, flag: i32, fmt: i32, _p: Option<&Proc>) -> Result<(), Errno> {
    krd::rdclose(dev, flag, fmt)
}

/// `rdstrategy`: the buffer goes to the kernel as its counted token.
pub fn rdstrategy(bp: &'static Buf) {
    krd::rdstrategy(token_of(bp));
}

/// `rdread`.
pub fn rdread(dev: Dev, uio: &mut Uio<'_>, ioflag: i32) -> Result<(), Errno> {
    krd::rdread(dev, uio, ioflag)
}

/// `rdwrite`.
pub fn rdwrite(dev: Dev, uio: &mut Uio<'_>, ioflag: i32) -> Result<(), Errno> {
    krd::rdwrite(dev, uio, ioflag)
}

/// `rdioctl`.
pub fn rdioctl(dev: Dev, cmd: u64, data: &mut [u8], fflag: i32, _p: &Proc) -> Result<(), Errno> {
    krd::rdioctl::<BsdProcGlue>(dev, cmd, data, fflag)
}

/// `rddump`: the dump's address as a number.
pub fn rddump(dev: Dev, blkno: Daddr, va: *mut u8, size: usize) -> Result<(), Errno> {
    krd::rddump(dev, blkno, va.expose_provenance(), size)
}

/// `rdsize`.
pub fn rdsize(dev: Dev) -> Daddr {
    krd::rdsize(dev)
}
/* </CODE> */

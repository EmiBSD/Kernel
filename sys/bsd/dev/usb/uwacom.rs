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
 * Copyright (c) 2016 Frank Groeneveld <frank@frankgroeneveld.nl>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */
/* </LICENSES> */

/* <CODE> */
//! uwacom(4)'s `bsd` side, `dev/usb/uwacom.c`: the names `cfdata[]` knows, bound to the
//! kernel's driver (`kernel::dev::usb::uwacom`, N7.10b): `uwacom_cd` and [`UWACOM`]
//! (`cfdata[]`'s row, `Cfdata::native`).
//!
//! Upstream: sys/dev/usb/uwacom.c @ 3ce1f3f79392
//! LZ: sys/dev/usb/uwacom.rs@e8249449d905
//!
//! ## Deviations
//! - None of its own; the driver's are the kernel module's.
//!
//! ## Redesign
//! - N7.10b (the flip): the driver and its two report layouts are the kernel's
//!   (`kernel::dev::usb::uwacom`'s documentation has the shape); LZ's `bsd` copy and its
//!   `unsafe` are gone. What stays is what `cfdata[]` (N9) names, in the shape of sd's
//!   (`scsi/sd.rs`).

use kernel::dev::device::Typed;
use kernel::dev::usb::uwacom::UwacomDriver;

use crate::kern::proc_glue::BsdProcGlue;
use crate::sys::device::{Cfdriver, DV_DULL};

/// `uwacom_cd`'s name, which `cfdata[]`'s `uwacom*` row prints (UKC); the row's driver is the
/// kernel's ([`UWACOM`], `Cfdata::native`).
pub static UWACOM_CD: Cfdriver = Cfdriver::new(b"uwacom", DV_DULL, 0);

/// uwacom(4), the kernel's driver over `bsd`'s glue: `cfdata[]`'s row.
pub static UWACOM: Typed<UwacomDriver<BsdProcGlue>> = Typed::NEW;
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::assert_eq;

    use super::*;

    #[test]
    fn the_driver_name_is_the_c_s() {
        assert_eq!(UWACOM_CD.cd_name, b"uwacom".as_slice());
    }
}
/* </TESTS> */

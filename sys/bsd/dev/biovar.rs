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
 * Copyright (c) 2002 Niklas Hallqvist.  All rights reserved.
 * Copyright (c) 2005 Marco Peereboom.  All rights reserved.
 * Copyright (c) 2012 Joel Sing <jsing@openbsd.org>.  All rights reserved.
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
 */
/* </LICENSES> */

/* <CODE> */
//! `<dev/biovar.h>`: the bio(4) ioctl interface of RAID controllers and volume managers.
//!
//! Upstream: sys/dev/biovar.h @ 3ce1f3f79392
//!
//! Devices getting ioctls through this interface use ioctl class `'B'` and command numbers
//! starting from 32, lower ones are reserved for generic ioctls. All ioctl data are structures
//! which start with a `struct bio`. `kern_pledge.c`'s `pledge_ioctl` allows `BIOCINQ`,
//! `BIOCDISK`, `BIOCINSTALLBOOT` and friends for the `disklabel` promise.
//!
//! The constants and every structure are `sysdefs::dev::biovar`'s, re-exported under LZ's
//! path for the `bsd` code that still names it (`kern_pledge.rs`'s commands): the
//! structures with a user pointer were LZ's `*mut c_void` ones until softraid's CRYPTO
//! discipline, their last user, took the kernel's (N7.7f part D).
//!
//! ## Deviations
//! - The `_KERNEL` prototypes (`bio_register`, `bio_unregister`, `bio_status_init`,
//!   `bio_status`, `bio_info`, `bio_warn`, `bio_error`) are functions of `dev/bio.c`; they
//!   belong to its port (`kernel::dev::bio`), not here.
//! - The anonymous `struct { bdp_percent; bdp_seconds }` that is `bioc_disk`'s `bd_patrol` is
//!   the named `BiocDiskPatrol`.
//! - The layouts, the user pointers as `usize` and the sizes and offsets checked against
//!   the C compiler's are `sysdefs::dev::biovar`'s.

pub use sysdefs::dev::biovar::{
    BIO_MSG_COUNT, BIO_MSG_ERROR, BIO_MSG_INFO, BIO_MSG_LEN, BIO_MSG_WARN, BIO_STATUS_ERROR,
    BIO_STATUS_SUCCESS, BIO_STATUS_UNKNOWN, BIOC_ALARM, BIOC_BLINK, BIOC_CREATERAID, BIOC_CRMAXLEN,
    BIOC_CVUNKNOWN, BIOC_CVUNKNOWN_S, BIOC_CVWRITEBACK, BIOC_CVWRITEBACK_S, BIOC_CVWRITETHROUGH,
    BIOC_CVWRITETHROUGH_S, BIOC_DELETERAID, BIOC_DEVLIST, BIOC_DISCIPLINE, BIOC_DISK,
    BIOC_GASTATUS, BIOC_GPSTATUS, BIOC_INQ, BIOC_INSTALLBOOT, BIOC_PATROL, BIOC_SADISABLE,
    BIOC_SAENABLE, BIOC_SASILENCE, BIOC_SATEST, BIOC_SBALARM, BIOC_SBBLINK, BIOC_SBUNBLINK,
    BIOC_SCBOOTABLE, BIOC_SCDEVT, BIOC_SCFORCE, BIOC_SCNOAUTOASSEMBLE, BIOC_SDCLEARMETA,
    BIOC_SDFAILED, BIOC_SDFAILED_S, BIOC_SDHOTSPARE, BIOC_SDHOTSPARE_S, BIOC_SDINVALID,
    BIOC_SDINVALID_S, BIOC_SDOFFLINE, BIOC_SDOFFLINE_S, BIOC_SDONLINE, BIOC_SDONLINE_S,
    BIOC_SDREBUILD, BIOC_SDREBUILD_S, BIOC_SDSCRUB, BIOC_SDSCRUB_S, BIOC_SDUNUSED, BIOC_SDUNUSED_S,
    BIOC_SETSTATE, BIOC_SOIN, BIOC_SOINOUT_FAILED, BIOC_SOINOUT_OK, BIOC_SOINVALID, BIOC_SOOUT,
    BIOC_SPAUTO, BIOC_SPDISABLE, BIOC_SPMANUAL, BIOC_SPMAUTO, BIOC_SPMDISABLED, BIOC_SPMMANUAL,
    BIOC_SPSABORTED, BIOC_SPSACTIVE, BIOC_SPSREADY, BIOC_SPSSTOPPED, BIOC_SPSTART, BIOC_SPSTOP,
    BIOC_SSHOTSPARE, BIOC_SSOFFLINE, BIOC_SSONLINE, BIOC_SSOTHER_DEVT, BIOC_SSOTHER_UNUSED,
    BIOC_SSREBUILD, BIOC_SVBUILDING, BIOC_SVBUILDING_S, BIOC_SVDEGRADED, BIOC_SVDEGRADED_S,
    BIOC_SVINVALID, BIOC_SVINVALID_S, BIOC_SVOFFLINE, BIOC_SVOFFLINE_S, BIOC_SVONLINE,
    BIOC_SVONLINE_S, BIOC_SVREBUILD, BIOC_SVREBUILD_S, BIOC_SVSCRUB, BIOC_SVSCRUB_S, BIOC_VOL,
    BIOCALARM, BIOCBLINK, BIOCCREATERAID, BIOCDELETERAID, BIOCDISCIPLINE, BIOCDISK, BIOCINQ,
    BIOCINSTALLBOOT, BIOCLOCATE, BIOCPATROL, BIOCSETSTATE, BIOCVOL, Bio, BioLocate, BioMsg,
    BioStatus, BiocAlarm, BiocBlink, BiocCreateraid, BiocDeleteraid, BiocDiscipline, BiocDisk,
    BiocDiskPatrol, BiocInq, BiocInstallboot, BiocPatrol, BiocSetstate, BiocVol,
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_have_openbsd_values() {
        // The values the C compiler computes for _IOWR('B', n, struct ...) on LP64.
        assert_eq!(BIOCLOCATE, 0xc2c0_4200);
        assert_eq!(BIOCINQ, 0xc2d0_4220);
        assert_eq!(BIOCDISK, 0xc330_4221);
        assert_eq!(BIOCVOL, 0xc310_4222);
        assert_eq!(BIOCALARM, 0xc2c0_4223);
        assert_eq!(BIOCBLINK, 0xc2c0_4224);
        assert_eq!(BIOCSETSTATE, 0xc2d0_4225);
        assert_eq!(BIOCCREATERAID, 0xc2e8_4226);
        assert_eq!(BIOCDELETERAID, 0xc2d0_4227);
        assert_eq!(BIOCDISCIPLINE, 0xc2d8_4228);
        assert_eq!(BIOCINSTALLBOOT, 0xc2e0_4229);
        assert_eq!(BIOCPATROL, 0xc2d0_422a);
    }

    /// Every `BIOC_*_S` and the like: a string constant equals the C string literal.
    macro_rules! assert_strings {
    ($defs:expr; $($name:ident),* $(,)?) => {{
        let mut names: std::vec::Vec<&'static str> = std::vec::Vec::new();
        $(
            names.push(stringify!($name));
            assert_eq!(
                $defs.get(stringify!($name)).map(|s| s.as_str()),
                Some(std::format!("{:?}", $name).as_str()),
                "{}",
                stringify!($name)
            );
        )*
        names
    }};
}

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        let defs = crate::reftest::defines("sys/dev/biovar.h");
        let mut ours = crate::reftest::assert_defines!(defs;
        BIO_MSG_COUNT, BIO_MSG_LEN, BIO_MSG_INFO, BIO_MSG_WARN, BIO_MSG_ERROR,
        BIO_STATUS_UNKNOWN, BIO_STATUS_SUCCESS, BIO_STATUS_ERROR,
        BIOC_SDONLINE, BIOC_SDOFFLINE, BIOC_SDFAILED, BIOC_SDREBUILD, BIOC_SDHOTSPARE,
        BIOC_SDUNUSED, BIOC_SDSCRUB, BIOC_SDINVALID,
        BIOC_SVONLINE, BIOC_SVOFFLINE, BIOC_SVDEGRADED, BIOC_SVBUILDING, BIOC_SVSCRUB,
        BIOC_SVREBUILD, BIOC_SVINVALID,
        BIOC_CVUNKNOWN, BIOC_CVWRITEBACK, BIOC_CVWRITETHROUGH,
        BIOC_SADISABLE, BIOC_SAENABLE, BIOC_SASILENCE, BIOC_GASTATUS, BIOC_SATEST,
        BIOC_SBUNBLINK, BIOC_SBBLINK, BIOC_SBALARM,
        BIOC_SSOTHER_UNUSED, BIOC_SSOTHER_DEVT,
        BIOC_SSONLINE, BIOC_SSOFFLINE, BIOC_SSHOTSPARE, BIOC_SSREBUILD);
        ours.extend(crate::reftest::assert_defines!(defs;
        BIOC_CRMAXLEN, BIOC_SCFORCE, BIOC_SCDEVT, BIOC_SCNOAUTOASSEMBLE, BIOC_SCBOOTABLE,
        BIOC_SOINVALID, BIOC_SOIN, BIOC_SOOUT, BIOC_SOINOUT_FAILED, BIOC_SOINOUT_OK,
        BIOC_SDCLEARMETA,
        BIOC_SPSTOP, BIOC_SPSTART, BIOC_GPSTATUS, BIOC_SPDISABLE, BIOC_SPAUTO, BIOC_SPMANUAL,
        BIOC_SPMAUTO, BIOC_SPMMANUAL, BIOC_SPMDISABLED,
        BIOC_SPSSTOPPED, BIOC_SPSREADY, BIOC_SPSACTIVE, BIOC_SPSABORTED));
        ours.extend(crate::reftest::assert_defines!(defs;
        BIOC_INQ, BIOC_DISK, BIOC_VOL, BIOC_ALARM, BIOC_BLINK, BIOC_SETSTATE,
        BIOC_CREATERAID, BIOC_DELETERAID, BIOC_DISCIPLINE, BIOC_INSTALLBOOT, BIOC_PATROL,
        BIOC_DEVLIST));
        ours.extend(assert_strings!(defs;
        BIOC_SDONLINE_S, BIOC_SDOFFLINE_S, BIOC_SDFAILED_S, BIOC_SDREBUILD_S,
        BIOC_SDHOTSPARE_S, BIOC_SDUNUSED_S, BIOC_SDSCRUB_S, BIOC_SDINVALID_S,
        BIOC_SVONLINE_S, BIOC_SVOFFLINE_S, BIOC_SVDEGRADED_S, BIOC_SVBUILDING_S,
        BIOC_SVSCRUB_S, BIOC_SVREBUILD_S, BIOC_SVINVALID_S,
        BIOC_CVUNKNOWN_S, BIOC_CVWRITEBACK_S, BIOC_CVWRITETHROUGH_S));
        // The ioctl numbers are _IOWR expressions, which the helper does not evaluate:
        // `commands_have_openbsd_values` pins their values, this pins the expressions.
        let ioctls = [
            ("BIOCLOCATE", "_IOWR('B', 0, struct bio_locate)"),
            ("BIOCINQ", "_IOWR('B', 32, struct bioc_inq)"),
            ("BIOCDISK", "_IOWR('B', 33, struct bioc_disk)"),
            ("BIOCVOL", "_IOWR('B', 34, struct bioc_vol)"),
            ("BIOCALARM", "_IOWR('B', 35, struct bioc_alarm)"),
            ("BIOCBLINK", "_IOWR('B', 36, struct bioc_blink)"),
            ("BIOCSETSTATE", "_IOWR('B', 37, struct bioc_setstate)"),
            ("BIOCCREATERAID", "_IOWR('B', 38, struct bioc_createraid)"),
            ("BIOCDELETERAID", "_IOWR('B', 39, struct bioc_deleteraid)"),
            ("BIOCDISCIPLINE", "_IOWR('B', 40, struct bioc_discipline)"),
            ("BIOCINSTALLBOOT", "_IOWR('B', 41, struct bioc_installboot)"),
            ("BIOCPATROL", "_IOWR('B', 42, struct bioc_patrol)"),
        ];
        for (name, text) in ioctls {
            assert_eq!(defs.get(name).map(|s| s.as_str()), Some(text), "{name}");
            ours.push(name);
        }
        crate::reftest::assert_complete(&defs, "BIO", &ours);
    }
}
/* </TESTS> */

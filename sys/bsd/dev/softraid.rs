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
 * Copyright (c) 2007, 2008, 2009 Marco Peereboom <marco@peereboom.us>
 * Copyright (c) 2008 Chris Kuethe <ckuethe@openbsd.org>
 * Copyright (c) 2009 Joel Sing <jsing@openbsd.org>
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
//! softraid(4)'s `bsd` side, `dev/softraid.c`: the name `cfdata[]` knows, bound to the
//! kernel's driver (`kernel::dev::softraid`, N7.7f), and the factory of the two disciplines
//! `bsd` still implements: [`SOFTRAID_CD`], [`SOFTRAID`] (`cfdata[]`'s row,
//! `Cfdata::native`) and [`softraid_init`].
//!
//! Upstream: sys/dev/softraid.c @ 3ce1f3f79392
//! LZ: sys/dev/softraid.rs@e8249449d905
//!
//! ## Deviations
//! - None of its own; the driver's are the kernel module's, CRYPTO's and RAID 1C's their
//!   own files'.
//!
//! ## Redesign
//! - N7.7f part D (the flip): the framework (metadata, work units and ccbs, the SCSI
//!   emulation, the bio(4) commands, the boot assembly, hot spares, rebuild and sensors) and
//!   RAID 0, 1, 5, 6 and CONCAT are the kernel's (`kernel::dev::softraid`'s documentation
//!   has the shape); LZ's `bsd` copy, `softraidvar.rs`, the five disciplines' files and
//!   their `unsafe` are gone. What stays is what `cfdata[]` names (N9), in sd's shape
//!   (`scsi/sd.rs`): the stub name and the kernel's driver over `bsd`'s glue
//!   (`BsdProcGlue`); and the factory the kernel's `sr_discipline_init` asks for levels
//!   `'C'` and `0x1C` ([`BsdSrDisciplines`], the `SrLegacyDisciplines` bridge of
//!   `bridges.toml`), registered by [`softraid_init`] before `config_rootfound("softraid")`,
//!   until crypto(9) and with it CRYPTO and RAID 1C move (N8).

use kernel::dev::device::Typed;
use kernel::dev::softraid::{SoftraidDriver, SrLegacyDisciplines, sr_legacy_disciplines};
use kernel::dev::softraidvar::DisciplineKind;

use crate::dev::softraid_crypto::sr_crypto_discipline_init;
use crate::dev::softraid_raid1c::sr_raid1c_discipline_init;
use crate::kern::proc_glue::BsdProcGlue;
use crate::sys::device::{CD_COCOVM, Cfdriver, DV_DULL};

/// `softraid_cd`'s name, which `cfdata[]`'s `softraid0` row prints (UKC); the row's driver
/// is the kernel's ([`SOFTRAID`], `Cfdata::native`).
pub static SOFTRAID_CD: Cfdriver = Cfdriver::new(b"softraid", DV_DULL, CD_COCOVM);

/// softraid(4), the kernel's driver over `bsd`'s glue: `cfdata[]`'s row.
pub static SOFTRAID: Typed<SoftraidDriver<BsdProcGlue>> = Typed::NEW;

/// The disciplines `bsd` makes for the kernel's softraid: CRYPTO (`'C'`) and RAID 1C
/// (`0x1C`), `sr_discipline_init`'s `#ifdef CRYPTO` arms.
struct BsdSrDisciplines;

impl SrLegacyDisciplines for BsdSrDisciplines {
    /// `sr_crypto_discipline_init` for `'C'`, `sr_raid1c_discipline_init` for `0x1C`.
    fn make(&self, level: i32) -> Option<DisciplineKind> {
        if level == i32::from(b'C') {
            Some(sr_crypto_discipline_init::<BsdProcGlue>())
        } else if level == 0x1C {
            Some(sr_raid1c_discipline_init::<BsdProcGlue>())
        } else {
            None
        }
    }
}

/// The factory [`softraid_init`] registers.
static BSD_SR_DISCIPLINES: BsdSrDisciplines = BsdSrDisciplines;

/// Registers `bsd`'s disciplines with the kernel's softraid; `init_main` calls it before
/// `config_rootfound("softraid")`, whose attach assembles the boot volumes (a CRYPTO one
/// among them).
pub fn softraid_init() {
    sr_legacy_disciplines(&BSD_SR_DISCIPLINES);
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use kernel::dev::softraid::sr_discipline_init;
    use kernel::dev::softraidvar::{SR_MD_CRYPTO, SR_MD_RAID1C};

    use super::*;

    /// The factory makes CRYPTO for `'C'` and RAID 1C for `0x1C`, nothing else.
    #[test]
    fn the_factory_makes_crypto_and_raid1c_only() {
        let c = BSD_SR_DISCIPLINES.make(i32::from(b'C')).expect("CRYPTO");
        assert_eq!((c.name, c.r#type), ("CRYPTO", SR_MD_CRYPTO));
        let r = BSD_SR_DISCIPLINES.make(0x1C).expect("RAID 1C");
        assert_eq!((r.name, r.r#type), ("RAID 1C", SR_MD_RAID1C));
        for level in [0, 1, 5, 6, i32::from(b'c'), 0x1B, -1] {
            assert!(BSD_SR_DISCIPLINES.make(level).is_none(), "level {level}");
        }
    }

    /// Once registered, the kernel's `sr_discipline_init` reaches the factory for the two
    /// levels and keeps its own for the others.
    #[test]
    fn the_kernel_asks_the_registered_factory() {
        softraid_init();
        let c = sr_discipline_init(i32::from(b'C')).expect("CRYPTO");
        assert_eq!(c.name, "CRYPTO");
        let r = sr_discipline_init(0x1C).expect("RAID 1C");
        assert_eq!(r.name, "RAID 1C");
        let one = sr_discipline_init(1).expect("RAID 1");
        assert_eq!(one.name, "RAID 1");
        assert!(sr_discipline_init(7).is_none());
    }
}
/* </TESTS> */

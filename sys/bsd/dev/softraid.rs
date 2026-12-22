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
//! kernel's driver (`kernel::dev::softraid`, N7.7f): [`SOFTRAID_CD`] and [`SOFTRAID`]
//! (`cfdata[]`'s row, `Cfdata::native`).
//!
//! Upstream: sys/dev/softraid.c @ 3ce1f3f79392
//! LZ: sys/dev/softraid.rs@e8249449d905
//!
//! ## Deviations
//! - None of its own; the driver's are the kernel modules'.
//!
//! ## Redesign
//! - N7.7f part D (the flip): the framework (metadata, work units and ccbs, the SCSI
//!   emulation, the bio(4) commands, the boot assembly, hot spares, rebuild and sensors) and
//!   RAID 0, 1, 5, 6 and CONCAT are the kernel's (`kernel::dev::softraid`'s documentation
//!   has the shape); LZ's `bsd` copy, `softraidvar.rs`, the five disciplines' files and
//!   their `unsafe` are gone. What stays is what `cfdata[]` names (N9), in sd's shape
//!   (`scsi/sd.rs`): the stub name and the kernel's driver over `bsd`'s glue
//!   (`BsdProcGlue`). The factory of CRYPTO and RAID 1C (`BsdSrDisciplines`,
//!   with its bridge) went when the two moved into the kernel (N8.3).

use kernel::dev::device::Typed;
use kernel::dev::softraid::SoftraidDriver;

use crate::kern::proc_glue::BsdProcGlue;
use crate::sys::device::{CD_COCOVM, Cfdriver, DV_DULL};

/// `softraid_cd`'s name, which `cfdata[]`'s `softraid0` row prints (UKC); the row's driver
/// is the kernel's ([`SOFTRAID`], `Cfdata::native`).
pub static SOFTRAID_CD: Cfdriver = Cfdriver::new(b"softraid", DV_DULL, CD_COCOVM);

/// softraid(4), the kernel's driver over `bsd`'s glue: `cfdata[]`'s row.
pub static SOFTRAID: Typed<SoftraidDriver<BsdProcGlue>> = Typed::NEW;
/* </CODE> */

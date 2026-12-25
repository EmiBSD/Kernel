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
 * Copyright (c) 2009 Miodrag Vallat.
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
//! What arm64 gives autoconfiguration (`kernel::dev::autoconf`): the tables of
//! [`ioconf`](super::ioconf), as they are or as `boot -c` left them, the machine's root bus and
//! the boot words `subr_autoconf.c` reads.
//!
//! Upstream: sys/arch/arm64/arm64/autoconf.c @ 3ce1f3f79392
//! LZ: sys/arch/arm64/arm64/autoconf.rs@e8249449d905
//!
//! ## Redesign
//! - `cfdata[]` is not written before autoconfiguration, as UKC does in the C (LZ: a
//!   `StaticCell` handed out once by an `unsafe fn`): the machine's tables are constant and
//!   [`user_config`] edits an owned copy, which it publishes once ([`EDITED`]). Without
//!   `boot -c` nothing is copied.
//! - `device_register` has no body in the C for this machine; [`KernConfig`]'s is empty.
//!
//! ## Deviations
//! - `boot -c` needs memory for its copy of the tables, which the C edits in place: without it
//!   the prompt does not start, and says so.
//! - `cpu_configure`, `diskconf` and `unmap_startup` are not here yet (`bsd`'s machdep).

use core::sync::atomic::Ordering;

use hal::sync::once::OnceStatic;

use super::conf::SWAPDEV;
use super::ioconf::IOCONF;
use super::mainbus::MAINBUS;
#[cfg(feature = "boot_config")]
use crate::base::prf::printf;
use crate::base::reboot::BOOTHOWTO;
use crate::dev::autoconf::{ConfigGlue, RowTable};
use crate::dev::device::{Aux, DevRef, DriverOps, Ioconf, UnitTable};
use crate::dev::disk::Nam2blk;
#[cfg(feature = "boot_config")]
use crate::dev::userconf::{self, IoconfEdit};
use crate::fs::init::rootvp;
use crate::kern::Kern;

/// The tables `boot -c` left, when the kernel was booted with it.
static EDITED: OnceStatic<Ioconf> = OnceStatic::new();

/// `ioconf.c`'s tables: `boot -c`'s once it has edited them, the machine's otherwise.
pub fn ioconf() -> &'static Ioconf {
    EDITED.get().unwrap_or(&IOCONF)
}

/// `user_config()`: `boot -c`'s `UKC>` prompt over a copy of the machine's tables, which are the
/// kernel's from then on. The machine's `cpu_startup` calls it once, before anything has read
/// [`ioconf`].
#[cfg(feature = "boot_config")]
pub fn user_config() {
    let Some(mut t) = IoconfEdit::new(&IOCONF) else {
        printf(format_args!("userconf: out of memory; continuing..\n"));
        return;
    };
    userconf::user_config(&mut t);
    let _ = EDITED.set(t.freeze());
}

/// The machine's side of `subr_autoconf.c`, for `config_init`.
pub struct KernConfig;

/// The one there is.
pub static KERN_CONFIG: KernConfig = KernConfig;

impl ConfigGlue for KernConfig {
    fn with_rows(&self, f: &mut dyn FnMut(&dyn RowTable)) {
        f(ioconf());
    }
    fn roots(&self) -> &'static [i16] {
        ioconf().roots
    }
    fn mainbus(&self) -> &'static UnitTable {
        MAINBUS.units()
    }
    fn device_register(&self, _dev: &DevRef, _aux: &Aux<'_>) {}
    fn boothowto(&self) -> i32 {
        BOOTHOWTO.load(Ordering::Relaxed)
    }
    fn root_mounted(&self) -> bool {
        rootvp::<Kern>().is_some()
    }
    fn nam2blk(&self) -> &'static [Nam2blk] {
        ioconf().nam2blk
    }
    fn swapdev(&self) -> i32 {
        SWAPDEV
    }
    fn boothowto_or(&self, flags: i32) {
        BOOTHOWTO.fetch_or(flags, Ordering::Relaxed);
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    /// A kernel booted without `-c` reads the machine's own tables, copied nowhere.
    #[test]
    fn the_tables_are_the_machine_s_until_boot_c_edits_them() {
        assert!(core::ptr::eq(ioconf(), &IOCONF));
        KERN_CONFIG.with_rows(&mut |t| {
            assert_eq!(t.len(), IOCONF.cfdata.len());
            assert_eq!(t.row(0).driver().name(), b"mainbus");
        });
        assert_eq!(KERN_CONFIG.roots(), [0, 11]);
        assert_eq!(KERN_CONFIG.nam2blk().len(), 5);
        assert_eq!(KERN_CONFIG.swapdev(), SWAPDEV);
    }

    /// `disable viornd` at the prompt: the frozen copy's row is disabled, the machine's is not.
    #[cfg(feature = "boot_config")]
    #[test]
    fn an_edited_copy_leaves_the_machine_s_tables_alone() {
        use crate::dev::device::{ConfigRow, FSTATE_DSTAR, FSTATE_STAR};
        use crate::dev::userconf::UkcTables;

        const VIORND: usize = 71;
        let mut t = IoconfEdit::new(&IOCONF).unwrap();
        assert_eq!(t.name(VIORND), b"viornd");
        t.set_fstate(VIORND, FSTATE_DSTAR);
        t.set_pdev_count(0, -1);
        let edited = t.freeze();
        assert_eq!(edited.cfdata.len(), IOCONF.cfdata.len());
        assert_eq!(edited.cfdata[VIORND].fstate(), FSTATE_DSTAR);
        assert_eq!(edited.pdevinit[0].count, -1);
        assert_eq!(IOCONF.cfdata[VIORND].fstate(), FSTATE_STAR);
        assert_eq!(IOCONF.pdevinit[0].count, 1);
    }
}
/* </TESTS> */

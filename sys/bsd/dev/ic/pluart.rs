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
 * Copyright (c) 2014 Patrick Wildt <patrick@blueri.se>
 * Copyright (c) 2005 Dale Rahn <drahn@dalerahn.com>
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
//! `pluart(4)`'s `bsd` side, `dev/ic/pluart.c`: the names `cfdata[]` and the machine's
//! `consinit` know, bound to the kernel's driver (`kernel::dev::ic::pluart`, N7.3c), and
//! `pluart_init_cons`, which puts the kernel's row in com's slot of the device switch.
//!
//! Upstream: sys/dev/ic/pluart.c @ 3ce1f3f79392
//! Upstream: sys/dev/ic/pluartvar.h @ 3ce1f3f79392
//! LZ: sys/dev/ic/pluart.rs@e8249449d905
//!
//! ## Deviations
//! - com's major is found by comparing function addresses with `ptr::fn_addr_eq`, as `com`
//!   does (`docs/C_TO_RUST.md`, LZ's).
//! - `pluart_init_cons` (the C's `pluart_fdt.c`) lives here, beside the KLUDGE it makes in
//!   the switch, until machdep's `consinit` moves (N9); it hands the kernel's `pluartcnattach`
//!   the node `fdt_find_cons` found (machdep's `stdout_node`), which the FDT attachment
//!   compares, and makes the kernel's `pluartcons` the console (`cn_register`, `cn_select`).
//!
//! ## Redesign
//! - N7.3c: the softc, the interrupt, the soft interrupt, the tty glue and the console's
//!   registers are the kernel's (`kernel::dev::ic::pluart`'s documentation has the shape),
//!   and so is the FDT attachment (`kernel::dev::fdt::pluart_fdt`); LZ's seventeen `unsafe`
//!   here are gone. What stays is what `cfdata[]` and `consinit` (machdep, N9) name:
//!   `pluart_cd` (the name `cfdata[]`'s two rows print) and `pluart_init_cons`. N7.9b1: `pluartcons`, its three `fn(Dev)` routines
//!   and the empty `pluartcnprobe`/`pluartcninit` are the kernel's (`PLUARTCONS`, a
//!   `kernel::dev::cons::ConsDev`), entered in the kernel's console table.
//!   `pluartcn_remap` is gone: the console is mapped in the kernel half from `pmap_bootstrap`
//!   on, as the C's (`pmap_bootstrap_bs_map`).
//! - N7.14b (U92): `PLUART` (the kernel's `PluartDriver`, its chain of ports) is gone with the
//!   hand-written `DriverOps`: `cfdata[]`'s two rows name the kernel's typed attachments here,
//!   [`PLUART_FDT`] and [`PLUART_ACPI`].
//! - N8.8b: `pluartdev` and the switch's entry points over the kernel's are gone: the row is
//!   the kernel's (`PluartRow`). The KLUDGE (`cdevsw[maj] = pluartdev`) sets the serial slot
//!   that the switch's lookup reads (`sys::specdev::serial_row_set`), once.

use kernel::dev::ic::pluart as kpluart;
use sysdefs::base::types::Paddr;

use crate::dev::ic::com::comopen;
use crate::kern::proc_glue::BsdProcGlue;
use crate::machine::fdt::{fdt_find_cons, stdout_node};
use crate::sys::device::{Cfdriver, DV_TTY};
use crate::sys::errno::Errno;
use crate::sys::specdev::{SERIAL_MAJOR, legacy_major_of, serial_row_set};
use crate::sys::termios::B115200;
use crate::sys::ttydefaults::TTYDEF_CFLAG;
use crate::sys::types::makedev;
use kernel::dev::cons::{CN_MIDPRI, cn_entry, cn_register, cn_select};
use kernel::dev::ofw::fdt::fdt_get_reg;

pub use kernel::dev::ic::pluart::{Hw, Pl011, Pluart};

/// `pluart_cd`'s name, which `cfdata[]`'s two `pluart*` rows print (UKC); their drivers are
/// the kernel's ([`PLUART_FDT`], [`PLUART_ACPI`], `Cfdata::native`).
pub static PLUART_CD: Cfdriver = Cfdriver::new(b"pluart", DV_TTY, 0);

/// The kernel's pluart(4) on the device tree over `bsd`'s glue: `cfdata[]`'s `pluart* at
/// fdt?` row names it.
pub static PLUART_FDT: kernel::dev::device::Typed<
    kernel::dev::fdt::pluart_fdt::PluartFdt<BsdProcGlue>,
> = kernel::dev::device::Typed::NEW;

/// The kernel's pluart(4) on ACPI over `bsd`'s glue: `cfdata[]`'s `pluart* at acpi?` row
/// names it.
pub static PLUART_ACPI: kernel::dev::device::Typed<
    kernel::dev::acpi::pluart_acpi::PluartAcpi<BsdProcGlue>,
> = kernel::dev::device::Typed::NEW;

/// `pluartdev`: the kernel's row, which the console puts in com's slot.
static PLUART_ROW: kpluart::PluartRow<BsdProcGlue> = kpluart::PluartRow::NEW;

/// `pluart_init_cons` (`pluart_fdt.c`) with `pluartcnattach`'s half that is the console
/// table's: the PL011 `/chosen` names becomes the console (the kernel's `pluartcnattach`
/// maps it), in com's character device slot. `ENOMEM` when its registers cannot be mapped,
/// `ENXIO` when no `com` slot exists, as the C's.
pub fn pluart_init_cons() -> Result<(), Errno> {
    let Some(node) = fdt_find_cons(b"arm,pl011") else {
        return Ok(());
    };
    let Ok(reg) = fdt_get_reg(Some(node), 0) else {
        return Ok(());
    };

    kpluart::pluartcnattach(
        stdout_node(),
        Paddr::new(reg.addr as usize),
        B115200 as i32,
        TTYDEF_CFLAG,
    )?;

    // Look for major of com(4) to replace (the lookup's slot is that major's).
    if legacy_major_of(comopen) != Some(SERIAL_MAJOR) {
        return Err(Errno::ENXIO);
    }

    let cn = cn_register(&kpluart::PLUARTCN, &kpluart::PLUARTCONS, CN_MIDPRI);
    cn_select(cn);
    cn_entry(cn).cn_dev.set(makedev(SERIAL_MAJOR, 0));
    serial_row_set(&PLUART_ROW); // KLUDGE

    Ok(())
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cfdata_s_rows_print_the_driver_s_name() {
        assert_eq!(PLUART_CD.cd_name, b"pluart");
    }
}
/* </TESTS> */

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
//! `pluart(4)`'s `bsd` side, `dev/ic/pluart.c`: the names the device switch, the console
//! table and the machine's `consinit` know, bound to the kernel's driver
//! (`kernel::dev::ic::pluart`, N7.3c): `pluartopen` .. `pluarttty` (the switch's row, com's
//! slot 8, which the console takes over: `pluartdev`), the `consdev` and its three polled
//! routines, and `pluart_init_cons`.
//!
//! Upstream: sys/dev/ic/pluart.c @ 3ce1f3f79392
//! Upstream: sys/dev/ic/pluartvar.h @ 3ce1f3f79392
//! LZ: sys/dev/ic/pluart.rs@e8249449d905
//!
//! ## Deviations
//! - `pluartcnattach`'s KLUDGE (`cdevsw[maj] = pluartdev`) goes through
//!   `machine::conf::cdevsw_set`; com's major is found by comparing function addresses with
//!   `ptr::fn_addr_eq`, as `com` and the ptys do (`docs/C_TO_RUST.md`, LZ's).
//! - `pluart_init_cons` (the C's `pluart_fdt.c`) lives here, beside the console table it
//!   writes, until the console table moves (N7.9b); it hands the kernel's `pluartcnattach`
//!   the node `fdt_find_cons` found (machdep's `stdout_node`), which the FDT attachment
//!   compares.
//!
//! ## Redesign
//! - N7.3c: the softc, the interrupt, the soft interrupt, the tty glue and the console's
//!   registers are the kernel's (`kernel::dev::ic::pluart`'s documentation has the shape),
//!   and so is the FDT attachment (`kernel::dev::fdt::pluart_fdt`); LZ's seventeen `unsafe`
//!   here are gone. What stays is what the device switch (N8), the console table (N7.9b) and
//!   `consinit` (machdep, N9) name: the switch's entry points over the kernel's with
//!   [`PLUART`] (the `tty_pty.rs` shape), `pluartdev`, `pluartcons` and its `fn(Dev)`
//!   routines, `pluart_cd` (the name `cfdata[]`'s two rows print) and `pluart_init_cons`.
//!   `pluartcn_remap` is gone: the console is mapped in the kernel half from `pmap_bootstrap`
//!   on, as the C's (`pmap_bootstrap_bs_map`).

use core::cell::Cell;
use core::ptr;

use kernel::dev::ic::pluart as kpluart;
use sysdefs::base::types::Paddr;

use crate::dev::cons::{CN_MIDPRI, Consdev, set_cn_tab};
use crate::dev::ic::com::comopen;
use crate::dev::ofw::fdt::{FdtReg, fdt_get_reg};
use crate::kern::proc_glue::BsdProcGlue;
use crate::kern::tty::TtyUio;
use crate::machine::conf::{cdevsw, cdevsw_set, nchrdev};
use crate::machine::fdt::{fdt_find_cons, stdout_node};
use crate::sys::conf::{Cdevsw, DevTypeOpen, cdev_tty_init};
use crate::sys::device::{Cfdriver, DV_TTY};
use crate::sys::errno::Errno;
use crate::sys::param::NODEV;
use crate::sys::proc::Proc;
use crate::sys::termios::B115200;
use crate::sys::tty::Tty;
use crate::sys::ttydefaults::TTYDEF_CFLAG;
use crate::sys::types::{Dev, makedev};
use crate::sys::uio::Uio;

pub use kernel::dev::ic::pluart::{Hw, Pl011, Pluart, PluartDriver};

/// `pluart_cd`'s name, which `cfdata[]`'s two `pluart*` rows print (UKC); the FDT row's
/// driver is the kernel's ([`PLUART`], `Cfdata::native`), the ACPI row's units this table's
/// (N7.11).
pub static PLUART_CD: Cfdriver = Cfdriver::new(b"pluart", DV_TTY, 0);

/// The kernel's pluart(4) over `bsd`'s glue: `cfdata[]`'s FDT row and the switch's entry
/// points name it; the ACPI attachment's ports join its chain.
pub static PLUART: PluartDriver<BsdProcGlue> = PluartDriver::new();

/// `pluartdev`: `cdev_tty_init(3/*XXX NUART */ ,pluart)`, the character device the console
/// installs in com's slot.
pub const PLUARTDEV: Cdevsw = cdev_tty_init(
    3, // XXX NUART
    pluartopen,
    pluartclose,
    pluartread,
    pluartwrite,
    pluartioctl,
    pluartstop,
    pluarttty,
);

/// `pluartcons`: the console device `pluartcnattach` installs.
static PLUARTCONS: Consdev = Consdev {
    cn_probe: None,
    cn_init: None,
    cn_getc: pluartcngetc,
    cn_putc: pluartcnputc,
    cn_pollc: pluartcnpollc,
    cn_bell: None,
    cn_dev: Cell::new(NODEV),
    cn_pri: Cell::new(CN_MIDPRI),
};

/// `pluartopen`: open a port (the kernel's).
pub fn pluartopen(dev: Dev, flag: i32, mode: i32, p: &Proc) -> Result<(), Errno> {
    kpluart::pluartopen(&PLUART, dev, flag, mode, p)
}

/// `pluartclose`.
pub fn pluartclose(dev: Dev, flag: i32, mode: i32, p: Option<&Proc>) -> Result<(), Errno> {
    kpluart::pluartclose(&PLUART, dev, flag, mode, p)
}

/// `pluartread`.
pub fn pluartread(dev: Dev, uio: &mut Uio<'_>, flag: i32) -> Result<(), Errno> {
    kpluart::pluartread(&PLUART, dev, &mut TtyUio { uio }, flag)
}

/// `pluartwrite`.
pub fn pluartwrite(dev: Dev, uio: &mut Uio<'_>, flag: i32) -> Result<(), Errno> {
    kpluart::pluartwrite(&PLUART, dev, &mut TtyUio { uio }, flag)
}

/// `pluartioctl`.
pub fn pluartioctl(dev: Dev, cmd: u64, data: &mut [u8], flag: i32, p: &Proc) -> Result<(), Errno> {
    kpluart::pluartioctl(&PLUART, dev, cmd, data, flag, p)
}

/// `pluartstop`.
pub fn pluartstop(tp: &Tty, flag: i32) -> Result<(), Errno> {
    kpluart::pluartstop(tp, flag)
}

/// `pluarttty`.
pub fn pluarttty(dev: Dev) -> Option<&'static Tty> {
    kpluart::pluarttty(&PLUART, dev)
}

// serial console

/// `pluartcnprobe`: nothing to probe; the console is attached explicitly.
pub fn pluartcnprobe(_cp: &Consdev) {}

/// `pluartcninit`: nothing to do; `pluartcnattach` did it.
pub fn pluartcninit(_cp: &Consdev) {}

/// `pluartcngetc` of the console table.
fn pluartcngetc(_dev: Dev) -> i32 {
    kpluart::pluartcngetc()
}

/// `pluartcnputc` of the console table.
fn pluartcnputc(_dev: Dev, c: i32) {
    kpluart::pluartcnputc(c);
}

/// `pluartcnpollc` of the console table.
fn pluartcnpollc(_dev: Dev, on: bool) {
    kpluart::pluartcnpollc(on);
}

/// `pluart_init_cons` (`pluart_fdt.c`) with `pluartcnattach`'s half that is the console
/// table's: the PL011 `/chosen` names becomes the console (the kernel's `pluartcnattach`
/// maps it), in com's character device slot. `ENOMEM` when its registers cannot be mapped,
/// `ENXIO` when no `com` slot exists, as the C's.
pub fn pluart_init_cons() -> Result<(), Errno> {
    let node = fdt_find_cons(b"arm,pl011");
    if node.is_null() {
        return Ok(());
    }
    let mut reg = FdtReg::default();
    if fdt_get_reg(node, 0, &mut reg).is_err() {
        return Ok(());
    }

    kpluart::pluartcnattach(
        stdout_node(),
        Paddr::new(reg.addr as usize),
        B115200 as i32,
        TTYDEF_CFLAG,
    )?;

    // Look for major of com(4) to replace.
    let n = nchrdev();
    let Some(maj) = (0..n).find(|&maj| ptr::fn_addr_eq(cdevsw(maj).d_open, comopen as DevTypeOpen))
    else {
        return Err(Errno::ENXIO);
    };

    set_cn_tab(&PLUARTCONS);
    PLUARTCONS.cn_dev.set(makedev(maj, 0));
    cdevsw_set(maj, PLUARTDEV); // KLUDGE

    Ok(())
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_switch_row_is_a_tty_s() {
        assert_eq!(PLUARTDEV.d_type, crate::sys::conf::D_TTY);
        assert_eq!(PLUARTCONS.cn_pri.get(), CN_MIDPRI);
        assert_eq!(PLUART_CD.cd_name, b"pluart");
    }
}
/* </TESTS> */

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
 * Copyright (c) 2020 Mark Kettenis <kettenis@openbsd.org>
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
//! ipmi(4) on the device tree in the kernel: `dev/fdt/ipmi_fdt.c`. An `ipmi-kcs` node is a
//! KCS interface (IPMI 2.0) in memory space at its first `reg`, with optional `reg-size`
//! (the register width) and `reg-spacing` properties; the rest is the kernel's
//! [`ipmi_attach_common`].
//!
//! Upstream: sys/dev/fdt/ipmi_fdt.c @ 3ce1f3f79392
//! LZ: sys/dev/fdt/ipmi_fdt.rs@e8249449d905
//!
//! arm64's GENERIC has `ipmi* at fdt?` (`cfdata[]`'s row, `Cfdata::native`); QEMU's `virt`
//! has no `ipmi-kcs` node, so it attaches nowhere in the smokes.
//!
//! ## Deviations
//! - None: the attach arguments are the C's, the registers mapped through the node's bus
//!   (`fa_iot`, [`FdtBusRef::map`]).
//!
//! ## Redesign
//! - `ipmi_fdt_ca` with `ipmi_cd`'s constants (LZ: a `Cfattach` over `IpmiSoftc`, two
//!   `unsafe` for the aux and the softc) -> [`IpmiFdtDriver`], a [`Driver`] on the
//!   [`Fdt`] bus ([`IPMI_FDT`] is what `cfdata[]`'s row names): the bus's [`FdtArgs`] by
//!   type, the softc ([`IpmiFdt`]) the core's cell. Its units are `ipmi_cd`'s,
//!   [`IPMI_CD_UNITS`], the core's (the C's `ipmi_cd` is `ipmi.c`'s). The ACPI attachment,
//!   `bsd`'s until N7.11a, numbers from its legacy row's `IPMI_CD`; the two never both
//!   attach on one boot: arm64's kernel gets either the firmware's device tree, with no
//!   `acpi` node, or the one efiboot makes from the ACPI tables (`efi_acpi()`,
//!   efiboot.c:639), with no `ipmi-kcs` node, so the units are the C's
//!   (docs/SCAFFOLDING.md, paid at N7.11a).
//! - `ipmi_activate` is the kernel's over the softc's core.

use hal::dev::mmio::{DevCache, Mmio, Untyped};
use hal::mem::malloc::MArc;
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;

use crate::base::prf::printf;
use crate::dev::arm64::fdt::{Fdt, FdtArgs, FdtBusRef};
use crate::dev::device::{DV_DULL, DevRef, Devclass, Driver, Ident, Match, Typed, UnitTable};
use crate::dev::ipmi::{
    IPMI_CD_UNITS, IpmiAttach, IpmiAttachArgs, IpmiCore, ipmi_activate, ipmi_attach_common,
};
use crate::dev::ipmivar::IPMI_IF_KCS;
use crate::dev::ofw::fdt::{OF_getpropint, OF_is_compatible};

/// `ipmi_fdt_ca` with `ipmi_cd`'s constants.
pub struct IpmiFdtDriver;

/// The device's softc (`struct ipmi_softc`'s place): the core the attach made, if any.
pub struct IpmiFdt {
    /// The core, for `ipmi_activate`.
    core: OnceStatic<MArc<IpmiCore>>,
}

/// The driver `cfdata[]`'s `ipmi* at fdt?` row names (`Cfdata::native`).
pub static IPMI_FDT: Typed<IpmiFdtDriver> = Typed::NEW;

/// `ipmi_fdt_match(parent, match, aux)`: an `ipmi-kcs` node.
pub fn ipmi_fdt_match(fa: &FdtArgs) -> i32 {
    i32::from(OF_is_compatible(fa.node, b"ipmi-kcs"))
}

/// `ipmi_fdt_attach`'s attach arguments for `node`, whose first register is at `addr`: KCS,
/// revision 2.0, no interrupt, the width and spacing the node gives (1 by default), memory
/// space.
pub fn ipmi_fdt_args(node: i32, addr: u64) -> IpmiAttachArgs {
    IpmiAttachArgs {
        iaa_if_type: IPMI_IF_KCS,
        iaa_if_rev: 0x20,
        iaa_if_irq: -1,
        iaa_if_iosize: OF_getpropint(node, b"reg-size", 1) as usize,
        iaa_if_iospacing: OF_getpropint(node, b"reg-spacing", 1) as usize,
        iaa_if_iobase: addr,
        iaa_if_iotype: b'm',
    }
}

/// `ipmi_fdt_attach(parent, self, aux)`: a KCS interface at the node's first register; the
/// core, `None` when the node has no registers or the attach stopped.
pub fn ipmi_fdt_attach(unit: i32, xname: &[u8; 16], fa: &FdtArgs) -> Option<MArc<IpmiCore>> {
    let Some(reg) = fa.reg().first() else {
        printf(format_args!(": no registers\n"));
        return None;
    };

    let ia = ipmi_fdt_args(fa.node, reg.addr);
    let map = |_iotype: u8, addr: u64, size: usize| map(&fa.bus, addr, size);
    ipmi_attach_common(&IpmiAttach {
        unit,
        xname: *xname,
        ia,
        map: &map,
    })
}

/// `bus_space_map(ia->iaa_memt, iobase, size, 0, &sc->sc_ioh)`: the node's bus's tag (the
/// C's `iaa_memt = faa->fa_iot`).
fn map(bus: &FdtBusRef, addr: u64, size: usize) -> Option<Mmio<Untyped>> {
    bus.map(addr, size as u64, DevCache::Device).ok()
}

impl Driver for IpmiFdtDriver {
    const NAME: &'static [u8] = b"ipmi";
    const CLASS: Devclass = DV_DULL;
    type Bus = Fdt;
    type Softc = IpmiFdt;
    fn units() -> &'static UnitTable {
        &IPMI_CD_UNITS
    }
    fn softc(_id: &Ident<'_>) -> IpmiFdt {
        IpmiFdt {
            core: OnceStatic::new(),
        }
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, fa: &FdtArgs) -> i32 {
        ipmi_fdt_match(fa)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &IpmiFdt, fa: &FdtArgs) {
        if let Some(core) = ipmi_fdt_attach(dev.unit(), dev.xname_bytes(), fa) {
            // The softc is new and this is its one attach: the cell is empty.
            let _ = sc.core.set(core);
        }
    }
    fn activate(_dev: &DevRef, sc: &IpmiFdt, act: i32) -> Option<Result<(), Errno>> {
        Some(
            sc.core
                .get()
                .map_or(Ok(()), |core| ipmi_activate(core, act)),
        )
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The match and the attach arguments over a tree with two KCS nodes, one with the
    // optional properties and one without.

    use std::vec::Vec;

    use super::*;
    use crate::dev::ofw::fdt::OF_finddevice;
    use crate::dev::ofw::fdt::testfdt::{FdtBuilder, install};

    fn tree() -> Vec<u8> {
        let mut b = FdtBuilder::new();
        b.begin(b"");
        b.prop_cells(b"#address-cells", &[2]);
        b.prop_cells(b"#size-cells", &[2]);
        b.begin(b"kcs@1e789000");
        b.prop(b"compatible", b"ipmi-kcs\0");
        b.prop_cells(b"reg", &[0, 0x1e78_9000, 0, 0x8]);
        b.prop_cells(b"reg-size", &[4]);
        b.prop_cells(b"reg-spacing", &[4]);
        b.end();
        b.begin(b"kcs@2000");
        b.prop(b"compatible", b"ipmi-kcs\0");
        b.end();
        b.end();
        b.finish()
    }

    #[test]
    fn a_kcs_node_gives_the_c_attach_arguments() {
        let _t = install(tree());
        let wide = OF_finddevice(b"/kcs@1e789000");
        let ia = ipmi_fdt_args(wide, 0x1e78_9000);
        assert_eq!(
            (
                ia.iaa_if_type,
                ia.iaa_if_rev,
                ia.iaa_if_irq,
                ia.iaa_if_iotype
            ),
            (IPMI_IF_KCS, 0x20, -1, b'm')
        );
        assert_eq!(
            (ia.iaa_if_iosize, ia.iaa_if_iospacing, ia.iaa_if_iobase),
            (4, 4, 0x1e78_9000)
        );
        let plain = ipmi_fdt_args(OF_finddevice(b"/kcs@2000"), 0x2000);
        assert_eq!((plain.iaa_if_iosize, plain.iaa_if_iospacing), (1, 1));
    }

    #[test]
    fn the_driver_numbers_from_ipmi_cd() {
        use crate::dev::device::DriverOps;
        assert!(core::ptr::eq(IPMI_FDT.units(), &IPMI_CD_UNITS));
        assert_eq!(
            (IPMI_FDT.name(), IPMI_FDT.class(), IPMI_FDT.mode()),
            (&b"ipmi"[..], DV_DULL, 0)
        );
    }
}
/* </TESTS> */

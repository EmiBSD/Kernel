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
 * Copyright (c) 2018 Patrick Wildt <patrick@blueri.se>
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
//! ipmi(4) at acpi in the kernel: `dev/acpi/ipmi_acpi.c`. A device whose `_HID` is
//! `IPI0001` is a BMC's system interface: `_IFT` gives the interface type, `_SRV` the IPMI
//! revision (BCD, in its high byte) and `_CRS` the registers: the first I/O port or fixed
//! 32-bit memory descriptor is the base, a second one of the same kind sets the register
//! spacing. The interrupts are ignored (the driver polls). The rest is the kernel's
//! `ipmi_attach_common` ([`crate::dev::ipmi`]).
//!
//! Upstream: sys/dev/acpi/ipmi_acpi.c @ 3ce1f3f79392
//! LZ: sys/dev/acpi/ipmi_acpi.rs@e8249449d905
//!
//! amd64's GENERIC has `ipmi0 at acpi? disable` (enabled with `boot -c`), arm64's `ipmi* at
//! acpi?`. QEMU's `isa-ipmi-kcs` (amd64 `q35`) puts an `IPI0001` device in its DSDT, whose
//! `_CRS` is `IO(Decode16, 0xca2, 0xca3, 1, 2)`: a range whose `_MAX` is the last port, where
//! a fixed device's `_CRS` has `_MAX` equal to `_MIN`. The C takes `_MAX`, so there ipmi0
//! maps 0xca3 and every command fails ("sendcmd fails", "no SDRs IPMI disabled"); this port
//! does the same, as OpenBSD 8.0 does on the same machine (`smoke-ipmi`).
//!
//! ## Deviations
//! - `_IFT` and `_SRV` are truncated to `int` as the C's assignments do.
//! - An I/O space interface (`_CRS`'s first descriptor an I/O port) is a failed map on
//!   arm64 (`ipmi_attach_common`'s `bus_space_map(..) failed` line and its stop), where the
//!   C maps through acpi0's `sc_iot`, which arm64's `acpi_machdep.c` leaves NULL, and
//!   crashes (`docs/OPENBSD_BUGS.md` 409). A memory one maps through acpi0's memory tag
//!   (arm64's [`acpi_bus_space_map`]).
//!
//! ## Redesign
//! - `struct ipmi_acpi_softc` (LZ: a `#[repr(C)]` softc of `Cell`s behind the device
//!   header, an `unsafe impl Softc`, the match's and the attach's aux and softc casts, the
//!   core found back by unit for the activate, `ipmi_core`) -> [`IPMI_ACPI`], a typed driver
//!   of the [`Acpi`] bus over `ipmi_cd`'s units ([`IPMI_CD_UNITS`], the FDT attachment's
//!   table, as the C's one `ipmi_cd`), whose softc ([`IpmiAcpi`]) keeps the core the attach
//!   made, for `ipmi_activate`, as ipmi_fdt's does. The C's `sc_acpi`, `sc_devnode`,
//!   `sc_ift`, `sc_srv`, `sc_iobase`, `sc_iospacing` and `sc_iotype`, read only while the
//!   device attaches, are the attach's locals: the namespace's answers under acpi(4)'s lock
//!   and the `_CRS` walk's state ([`IpmiAcpiRes`]).

use hal::dev::mmio::{Mmio, Untyped};
use hal::mem::malloc::MArc;
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;

use crate::base::prf::printf;
use crate::dev::acpi::acpi::{acpi_lock, acpi_matchhids};
use crate::dev::acpi::acpireg::ACPI_DEV_IPMI;
use crate::dev::acpi::acpivar::{Acpi, AcpiAttachArgs};
use crate::dev::acpi::amltypes::AML_OBJTYPE_BUFFER;
use crate::dev::acpi::dsdt::{
    AcpiResource, LR_EXTIRQ, LR_MEM32FIXED, SR_IOPORT, SR_IRQ, aml_crstype, aml_evalinteger,
    aml_evalname, aml_parse_resource,
};
use crate::dev::arm64::acpi_machdep::acpi_bus_space_map;
use crate::dev::device::{DV_DULL, DevRef, Devclass, Driver, Ident, Match, Typed};
use crate::dev::ipmi::{
    IPMI_CD_UNITS, IpmiAttach, IpmiAttachArgs, IpmiCore, ipmi_activate, ipmi_attach_common,
};

/// `ipmi_acpi_hids[]`.
pub const IPMI_ACPI_HIDS: [&str; 1] = [ACPI_DEV_IPMI];

/// `ipmi_acpi_ca` with `ipmi_cd`'s constants.
pub struct IpmiAcpiDriver;

/// The device's softc (`struct ipmi_softc`'s place): the core the attach made, if any.
pub struct IpmiAcpi {
    /// The core, for `ipmi_activate`.
    core: OnceStatic<MArc<IpmiCore>>,
}

/// The `_CRS` walk's state: the C's `sc_ift`, `sc_iobase`, `sc_iospacing` and `sc_iotype`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IpmiAcpiRes {
    /// `sc_ift`: `_IFT`, for the messages.
    pub ift: i32,
    /// `sc_iobase`: the first register.
    pub iobase: u64,
    /// `sc_iospacing`: the distance between two registers.
    pub iospacing: i32,
    /// `sc_iotype`: `b'i'` (I/O ports), `b'm'` (memory) or 0 (no usable resources).
    pub iotype: u8,
}

/// The driver `cfdata[]`'s `ipmi* at acpi?` row names (`Cfdata::native`).
pub static IPMI_ACPI: Typed<IpmiAcpiDriver> = Typed::NEW;

/// `ipmi_acpi_match(parent, match, aux)`: an `IPI0001` device.
pub fn ipmi_acpi_match(aa: &AcpiAttachArgs) -> i32 {
    // sanity
    acpi_matchhids(aa, &IPMI_ACPI_HIDS, "ipmi")
}

/// `bus_space_map(iaa_iot or iaa_memt, addr, size, 0, &ioh)`: acpi0's memory tag maps
/// physical addresses as they are; arm64's acpi0 has no I/O tag (`sc_iot` is NULL), so an
/// I/O space interface maps nothing (`docs/OPENBSD_BUGS.md` 409).
fn ipmi_acpi_map(iotype: u8, addr: u64, size: usize) -> Option<Mmio<Untyped>> {
    if iotype != b'm' {
        return None;
    }
    acpi_bus_space_map(addr, size).ok()
}

/// `ipmi_acpi_attach(parent, self, aux)`: the interface from `_IFT`, `_SRV` and `_CRS`,
/// then `ipmi_attach_common`; the core, `None` when the attach stopped.
pub fn ipmi_acpi_attach(
    unit: i32,
    xname: &[u8; 16],
    name: &str,
    aa: &AcpiAttachArgs,
) -> Option<MArc<IpmiCore>> {
    let mut w = acpi_lock();

    let Ok(ift) = aml_evalinteger(&mut w, aa.node, b"_IFT", &[]) else {
        printf(format_args!(": no _IFT\n"));
        return None;
    };
    let mut r = IpmiAcpiRes {
        ift: ift as i32,
        ..IpmiAcpiRes::default()
    };

    let srv = aml_evalinteger(&mut w, aa.node, b"_SRV", &[]).unwrap_or(0) as i32;

    let Ok(res) = aml_evalname(&mut w, aa.node, b"_CRS", &[]) else {
        printf(format_args!(": no _CRS method\n"));
        return None;
    };
    if res.r#type(&w) != AML_OBJTYPE_BUFFER {
        printf(format_args!(
            ": invalid _CRS object (type {} len {})\n",
            res.r#type(&w),
            res.length(&w)
        ));
        return None;
    }

    aml_parse_resource(&w, &res, &mut |i, crs| {
        ipmi_acpi_parse_crs(i, crs, &mut r, name)
    });
    drop(res);
    drop(w);

    if r.iotype == 0 {
        printf(format_args!(
            "{}: incomplete resources (ift {})\n",
            name, r.ift
        ));
        return None;
    }

    let ia = IpmiAttachArgs {
        iaa_if_type: r.ift,
        iaa_if_rev: srv >> 4,
        iaa_if_irq: -1,
        iaa_if_iosize: 1,
        iaa_if_iospacing: r.iospacing.max(0) as usize,
        iaa_if_iobase: r.iobase,
        iaa_if_iotype: r.iotype,
    };

    ipmi_attach_common(&IpmiAttach {
        unit,
        xname: *xname,
        ia,
        map: &ipmi_acpi_map,
    })
}

/// `ipmi_acpi_parse_crs(crsidx, crs, arg)`: the base from the first I/O port or fixed
/// memory descriptor, the spacing from a second one; interrupts are skipped. -1 (and no
/// usable resources) on anything else. `name` is the device's, for the messages.
pub fn ipmi_acpi_parse_crs(
    crsidx: i32,
    crs: &AcpiResource<'_>,
    r: &mut IpmiAcpiRes,
    name: &str,
) -> i32 {
    let r#type = aml_crstype(crs);

    let (addr, iotype): (u64, u8) = match r#type {
        // Ignore for now.
        SR_IRQ => return 0,
        SR_IOPORT => (u64::from(crs.sr_ioport__max()), b'i'),
        LR_MEM32FIXED => (u64::from(crs.lr_m32fixed__bas()), b'm'),
        // Ignore for now.
        LR_EXTIRQ => return 0,
        _ => {
            printf(format_args!(
                "\n{}: unexpected resource #{} type {}",
                name, crsidx, r#type
            ));
            r.iotype = 0;
            return -1;
        }
    };

    match crsidx {
        0 => {
            r.iobase = addr;
            r.iospacing = 1;
            r.iotype = iotype;
        }
        1 => {
            if r.iotype != iotype {
                printf(format_args!(
                    "\n{}: unexpected resource #{} type {}\n",
                    name, crsidx, r#type
                ));
                r.iotype = 0;
                return -1;
            }
            if addr <= r.iobase {
                r.iotype = 0;
                return -1;
            }
            r.iospacing = (addr - r.iobase) as i32;
        }
        _ => {
            printf(format_args!(
                "\n{}: invalid resource #{} type {} (ift {})",
                name, crsidx, r#type, r.ift
            ));
            r.iotype = 0;
            return -1;
        }
    }

    0
}

impl Driver for IpmiAcpiDriver {
    const NAME: &'static [u8] = b"ipmi";
    const CLASS: Devclass = DV_DULL;
    type Bus = Acpi;
    type Softc = IpmiAcpi;
    fn units() -> &'static crate::dev::device::UnitTable {
        &IPMI_CD_UNITS
    }
    fn softc(_id: &Ident<'_>) -> IpmiAcpi {
        IpmiAcpi {
            core: OnceStatic::new(),
        }
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, aa: &AcpiAttachArgs) -> i32 {
        ipmi_acpi_match(aa)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &IpmiAcpi, aa: &AcpiAttachArgs) {
        if let Some(core) = ipmi_acpi_attach(dev.unit(), dev.xname_bytes(), dev.xname(), aa) {
            // The softc is new and this is its one attach: the cell is empty.
            let _ = sc.core.set(core);
        }
    }
    fn activate(_dev: &DevRef, sc: &IpmiAcpi, act: i32) -> Option<Result<(), Errno>> {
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
    use super::*;
    use std::vec::Vec;

    /// `IO(Decode16, min, max, aln, len)`.
    fn io(min: u16, max: u16, len: u8) -> Vec<u8> {
        let mut d = std::vec![0x47, 1];
        d.extend_from_slice(&min.to_le_bytes());
        d.extend_from_slice(&max.to_le_bytes());
        d.extend_from_slice(&[1, len]);
        d
    }

    /// `Memory32Fixed(ReadWrite, bas, len)`.
    fn mem32(bas: u32, len: u32) -> Vec<u8> {
        let mut d = std::vec![0x86, 9, 0, 1];
        d.extend_from_slice(&bas.to_le_bytes());
        d.extend_from_slice(&len.to_le_bytes());
        d
    }

    /// `IRQNoFlags() {n}`.
    fn irq(n: u8) -> Vec<u8> {
        let m = 1u16 << n;
        let mut d = std::vec![0x22];
        d.extend_from_slice(&m.to_le_bytes());
        d
    }

    fn parse(descs: &[Vec<u8>]) -> (IpmiAcpiRes, Vec<i32>) {
        let mut r = IpmiAcpiRes::default();
        let rcs = descs
            .iter()
            .enumerate()
            .map(|(i, d)| ipmi_acpi_parse_crs(i as i32, &AcpiResource::new(d), &mut r, "ipmi0"))
            .collect();
        (r, rcs)
    }

    #[test]
    fn one_io_descriptor_gives_the_base() {
        // QEMU's isa-ipmi-kcs: a range of two ports; the C takes its maximum (module docs).
        let (r, rcs) = parse(&[io(0xca2, 0xca3, 2)]);
        assert_eq!(rcs, [0]);
        assert_eq!((r.iobase, r.iospacing), (0xca3, 1));

        let (r, rcs) = parse(&[io(0xca2, 0xca2, 2)]);
        assert_eq!(rcs, [0]);
        assert_eq!((r.iotype, r.iobase, r.iospacing), (b'i', 0xca2, 1));
    }

    #[test]
    fn two_registers_set_the_spacing() {
        let (r, rcs) = parse(&[io(0xca2, 0xca2, 1), io(0xca6, 0xca6, 1)]);
        assert_eq!(rcs, [0, 0]);
        assert_eq!((r.iobase, r.iospacing), (0xca2, 4));

        let (r, rcs) = parse(&[mem32(0xfe00_0000, 1), mem32(0xfe00_0004, 1)]);
        assert_eq!(rcs, [0, 0]);
        assert_eq!((r.iotype, r.iobase, r.iospacing), (b'm', 0xfe00_0000, 4));
    }

    #[test]
    fn interrupts_are_skipped_and_mismatches_refused() {
        let (r, rcs) = parse(&[irq(10)]);
        assert_eq!(rcs, [0]);
        assert_eq!(r.iotype, 0);

        // An I/O port then memory, a second register below the first, a third one.
        let (r, rcs) = parse(&[io(0xca2, 0xca2, 1), mem32(0xfe00_0000, 1)]);
        assert_eq!((rcs[1], r.iotype), (-1, 0));
        let (r, rcs) = parse(&[io(0xca3, 0xca3, 1), io(0xca2, 0xca2, 1)]);
        assert_eq!((rcs[1], r.iotype), (-1, 0));
        let (r, rcs) = parse(&[io(1, 1, 1), io(2, 2, 1), io(3, 3, 1)]);
        assert_eq!((rcs[2], r.iotype), (-1, 0));
    }

    #[test]
    fn the_driver_numbers_from_ipmi_cd() {
        use crate::dev::device::DriverOps;
        assert!(core::ptr::eq(IPMI_ACPI.units(), &IPMI_CD_UNITS));
        assert_eq!(
            (IPMI_ACPI.name(), IPMI_ACPI.class(), IPMI_ACPI.mode()),
            (&b"ipmi"[..], DV_DULL, 0)
        );
    }

    #[test]
    fn only_memory_maps_on_arm64() {
        assert!(ipmi_acpi_map(b'i', 0xca2, 1).is_none());
        assert!(ipmi_acpi_map(0, 0xca2, 1).is_none());
    }
}
/* </TESTS> */

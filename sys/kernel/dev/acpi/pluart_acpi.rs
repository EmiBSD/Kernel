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
 * Copyright (c) 2018 Mark Kettenis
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
//! The PL011 on ACPI (`ARMH0011`, the SBSA UART of arm64 servers and QEMU `virt` with
//! `acpi=on`) in the kernel: `dev/acpi/pluart_acpi.c`. It maps the registers `_CRS` gives,
//! establishes the interrupt through `acpi_intr_establish` and attaches the generic
//! pluart(4), as the console when the SPCR table names its address.
//!
//! Upstream: sys/dev/acpi/pluart_acpi.c @ 3ce1f3f79392
//! LZ: sys/dev/acpi/pluart_acpi.rs@e8249449d905
//!
//! The attachment is [`PluartAcpi`] (`cfdata[]`'s `pluart* at acpi?`, `Cfdata::native`), a
//! typed driver on acpi0's [`AcpiAttachArgs`] over [`pluart_acpi_match`] and
//! [`pluart_acpi_attach`]. The units are the one `pluart_cd`'s ([`PLUART_UNITS`]), shared
//! with the FDT attachment (`PluartFdt`), as in the C, where both `cfattach` name the one
//! driver.
//!
//! ## Deviations
//! - None in what is printed or attached: the lines and their order are the C's.
//!
//! ## Redesign
//! - `struct pluart_acpi_softc` (LZ: a `#[repr(C)]` softc with `sc_acpi`, `sc_node`,
//!   `sc_addr` and `sc_ih` in `Cell`s, an `unsafe impl Softc`, four `unsafe` for the aux,
//!   the softc and acpi0's softc, one for the SPCR's bytes, and a trampoline from the softc
//!   to the port's interrupt) -> no softc of its own: the device's softc is pluart(4)'s
//!   (`PluartDev`, the port once attached); acpi0 is [`acpi_softc`], the node's name is read
//!   under acpi(4)'s lock, the registers' address is passed to [`pluart_acpi_is_console`]
//!   (the C's `sc_addr`, read only there), the interrupt handle is the port's
//!   ([`Pluart::set_irq`]) and the handler is `pluart_intr` over the port's counted handle
//!   (`IntrHandler::Shared`), as the FDT attachment's. The SPCR is read through a
//!   `sysdefs::abi_pod!` layout (`hal::user::pod_from_bytes`).
//! - N7.14b (U92): `pluart_acpi_ca` is the typed `Driver` [`PluartAcpi`] (`type Bus = Acpi`,
//!   the softc pluart(4)'s `PluartDev`, the units `PLUART_UNITS`), where N7.11a part D had the
//!   FDT attachment's hand-written `DriverOps` (`PluartDriver`) dispatch on the arguments'
//!   type; its attach names the port in the device's softc.

use core::marker::PhantomData;

use hal::cpu::intr::IPL_TTY;
use hal::sync::once::OnceStatic;
use hal::user::pod_from_bytes;

use crate::base::prf::{Str, printf};
use crate::dev::acpi::acpi::{acpi_lock, acpi_matchhids, acpi_softc};
use crate::dev::acpi::acpireg::{AcpiGas, AcpiSpcr, AcpiTableHeader, GAS_SYSTEM_MEMORY, SPCR_SIG};
use crate::dev::acpi::acpivar::{Acpi, AcpiAttachArgs};
use crate::dev::acpi::dsdt::{aml_node, cstr};
use crate::dev::arm64::acpi_machdep::acpi_intr_establish;
use crate::dev::device::{DV_TTY, DevRef, Devclass, Driver, Ident, Match, UnitTable};
use crate::dev::ic::pluart::{Hw, PLUART_UNITS, Pl011, Pluart, PluartDev, pluart_intr};
use crate::dev::intr::IntrHandler;
use crate::proc::ProcGlue;

/// `pluart_hids[]`.
pub const PLUART_HIDS: [&str; 1] = ["ARMH0011"];

/// `pluart_acpi_ca` with `pluart_cd`: pluart(4) on ACPI, over `G`'s processes (the tty's).
/// `bsd`'s `conf/ioconf.rs` names its one `Typed<PluartAcpi<..>>` (`sys/bsd/dev/cfdrivers.rs`'s
/// `PLUART_ACPI`).
pub struct PluartAcpi<G>(PhantomData<fn() -> G>);

sysdefs::abi_pod!(AcpiSpcr {
    hdr: AcpiTableHeader,
    interface_type: u8,
    reserved1: [u8; 3],
    base_address: AcpiGas,
    interrupt_type: u8,
    irq: u8,
    gsiv: u32,
    baud_rate: u8,
    parity: u8,
    stop_bits: u8,
    flow_control: u8,
    terminal_type: u8,
    reserved2: u8,
    pci_device_id: u16,
    pci_vendor_id: u16,
    pci_bus: u8,
    pci_device: u8,
    pci_function: u8,
    pci_flags: u32,
    pci_segment: u8,
    reserved3: u32,
});

/// `pluart_acpi_match(parent, match, aux)`: an `ARMH0011` with registers and an interrupt.
pub fn pluart_acpi_match(aaa: &AcpiAttachArgs) -> i32 {
    if aaa.naddr < 1 || aaa.nirq < 1 {
        return 0;
    }
    acpi_matchhids(aaa, &PLUART_HIDS, "pluart")
}

/// `pluart_acpi_attach(parent, self, aux)`: the device `xname`, unit `unit`; its port (for
/// the device's softc), `None` when the registers cannot be mapped or the interrupt
/// established (the C's early returns).
pub fn pluart_acpi_attach<G: ProcGlue>(
    xname: &[u8; 16],
    unit: i32,
    aaa: &AcpiAttachArgs,
) -> Option<&'static Pluart<G>> {
    if let Some(node) = aaa.node {
        let w = acpi_lock();
        if let Some(n) = aml_node(&w, node) {
            printf(format_args!(" {}", Str(cstr(n.name()))));
        }
    }

    printf(format_args!(
        " addr 0x{:x}/0x{:x}",
        aaa.addr[0], aaa.size[0]
    ));
    printf(format_args!(" irq {}", aaa.irq[0]));

    let Ok(regs) = aaa.map::<Pl011>(0) else {
        printf(format_args!(": can't map registers\n"));
        return None;
    };
    // `sc->sc.sc_hwflags |= COM_HW_SBSA`, which the C sets after the establishment: the
    // port is made with its facts, and nothing reads them in between.
    let sc = Pluart::new(
        xname,
        unit,
        regs,
        Hw {
            sbsa: true,
            ..Hw::default()
        },
    );

    let Some(ih) = acpi_intr_establish(
        aaa.irq[0] as i32,
        aaa.irq_flags[0] as i32,
        IPL_TTY,
        IntrHandler::Shared(pluart_intr::<G>, sc.handle().clone()),
        sc.xname(),
    ) else {
        printf(format_args!(": can't establish interrupt\n"));
        return None;
    };
    sc.set_irq(ih);

    sc.attach_common(pluart_acpi_is_console(aaa.addr[0]));
    Some(sc)
}

impl<G: ProcGlue> Driver for PluartAcpi<G> {
    const NAME: &'static [u8] = b"pluart";
    const CLASS: Devclass = DV_TTY;
    type Bus = Acpi;
    type Softc = PluartDev<G>;

    fn units() -> &'static UnitTable {
        &PLUART_UNITS
    }
    fn softc(_id: &Ident<'_>) -> PluartDev<G> {
        PluartDev {
            port: OnceStatic::new(),
        }
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, aaa: &AcpiAttachArgs) -> i32 {
        pluart_acpi_match(aaa)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &PluartDev<G>, aaa: &AcpiAttachArgs) {
        if let Some(port) = pluart_acpi_attach::<G>(dev.xname_bytes(), dev.unit(), aaa) {
            let _ = sc.port.set(port);
        }
    }
}

/// Whether the SPCR `table` names system memory at `addr`.
pub fn spcr_names(table: &[u8], addr: u64) -> bool {
    if !table.starts_with(SPCR_SIG) {
        return false;
    }
    let Some(spcr) = pod_from_bytes::<AcpiSpcr>(table) else {
        return false;
    };
    let base = spcr.base_address;
    i32::from(base.address_space_id) == GAS_SYSTEM_MEMORY && base.address == addr
}

/// `pluart_acpi_is_console(sc)`: whether an SPCR among acpi0's tables names the UART whose
/// registers are at `addr` (the C's `sc_addr`).
pub fn pluart_acpi_is_console(addr: u64) -> bool {
    let Some(acpi) = acpi_softc() else {
        return false;
    };
    let w = acpi_lock();
    acpi.sc_tables
        .get(&w)
        .iter()
        .any(|q| spcr_names(q.q_table, addr))
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;
    use std::vec::Vec;

    /// An SPCR of `len` bytes whose base address is `space`:`addr`.
    fn spcr(space: u8, addr: u64, len: usize) -> Vec<u8> {
        let mut t = vec![0u8; len];
        t[..4].copy_from_slice(SPCR_SIG);
        // `base_address` follows the header (36 bytes) and four bytes of interface type.
        t[40] = space;
        t[44..52].copy_from_slice(&addr.to_le_bytes());
        t
    }

    #[test]
    fn the_spcr_names_its_uart_in_system_memory() {
        let t = spcr(0, 0x0900_0000, size_of::<AcpiSpcr>());
        assert!(spcr_names(&t, 0x0900_0000));
        assert!(!spcr_names(&t, 0x0900_1000));
    }

    #[test]
    fn other_spaces_tables_and_short_spcrs_name_nothing() {
        // System I/O space.
        assert!(!spcr_names(&spcr(1, 0x3f8, size_of::<AcpiSpcr>()), 0x3f8));
        // Another table.
        let mut t = spcr(0, 0x0900_0000, size_of::<AcpiSpcr>());
        t[..4].copy_from_slice(b"MCFG");
        assert!(!spcr_names(&t, 0x0900_0000));
        // Cut short of a whole SPCR.
        assert!(!spcr_names(&spcr(0, 0x0900_0000, 60), 0x0900_0000));
    }

    #[test]
    fn match_needs_a_range_and_an_interrupt() {
        let mut aaa = AcpiAttachArgs::new();
        assert_eq!(pluart_acpi_match(&aaa), 0);
        aaa.naddr = 1;
        assert_eq!(pluart_acpi_match(&aaa), 0);
        aaa.nirq = 1;
        // No `_HID`: still not ours.
        assert_eq!(pluart_acpi_match(&aaa), 0);
    }
}
/* </TESTS> */

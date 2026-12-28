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
//! com(4) at acpi(4): the serial ports that the firmware's namespace names, a PC's own among them,
//! and DesignWare's UART in AMD's and HiSilicon's machines.
//!
//! Upstream: sys/dev/acpi/com_acpi.c @ 3ce1f3f79392
//!
//! ## Deviations
//! - Registers in memory are checked to be a device's before they are mapped (`acpi_pa_ok`), as
//!   every other range the firmware names.
//! - DesignWare's status register is read only when the range reaches it.
//!
//! ## Redesign
//! - `struct com_acpi_softc` is com(4)'s own softc: acpi0 is asked for its table
//!   ([`acpi_spcr_names`]), the node is read under acpi(4)'s lock, and the interrupt is the line's.
//! - What the attach finds out of the device is one value ([`Kind`]), and the properties that say
//!   how wide and how far apart its registers are, are read before they are mapped.

use core::marker::PhantomData;

use hal::cpu::intr::IPL_TTY;
use hal::mem::pool::AnyArc;
use sysdefs::base::errno::Errno;
use sysdefs::dev::termios::B115200;

use crate::base::prf::{Str, printf};
use crate::dev::acpi::acpi::{acpi_getpropint, acpi_lock, acpi_matchhids, acpi_spcr_names};
use crate::dev::acpi::acpivar::{Acpi, AcpiAttachArgs, AcpiSpace};
use crate::dev::acpi::dsdt::{aml_node, cstr};
use crate::dev::device::{CD_COCOVM, DV_TTY, DevRef, Devclass, Driver, Ident, Match, UnitTable};
use crate::dev::ic::com::{ComConsole, Place, Uart, com_map, com_probe};
use crate::dev::ic::com_tty::{COM_UNITS, Com, ComHw, ComSoftc, comintr, comintr_designware};
use crate::dev::ic::comreg::COM_FREQ;
use crate::dev::intr::IntrHandler;
use crate::dev::machine::acpi_machdep::{acpi_intr_establish, acpi_pa_ok};
use crate::proc::ProcGlue;

/// `com_hids[]`.
const COM_HIDS: [&str; 3] = ["AMDI0020", "HISI0031", "PNP0501"];
/// `ACPIDEVCF_ADDR_UNK`: a row that takes any address.
const ADDR_UNK: i64 = -1;

/// `com_acpi_ca` with `com_cd`: com(4) at acpi(4), over `G`'s processes (the tty's).
pub struct ComAcpi<G>(PhantomData<fn() -> G>);

/// What the device's `_HID` says of its UART.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Kind {
    /// `com_acpi_is_designware(aaa->aaa_dev)`.
    designware: bool,
    /// Its clock, when no property tells it.
    freq: i32,
}

impl Kind {
    fn of(aaa: &AcpiAttachArgs) -> Self {
        let hid = aaa.dev.as_ref().map_or(&b""[..], |d| d.as_bytes());
        Self {
            designware: hid == b"AMDI0020" || hid == b"HISI0031",
            freq: if hid == b"AMDI0020" {
                48_000_000
            } else {
                COM_FREQ
            },
        }
    }
}

/// Where the first range of `aaa` says the registers are, bytes side by side.
fn place_of(aaa: &AcpiAttachArgs) -> Option<Place> {
    let place = Place {
        size: usize::try_from(aaa.size[0]).ok()?,
        mmio: aaa.space[0] == AcpiSpace::Mem,
        ..Place::at(aaa.addr[0])
    };
    (!place.mmio || acpi_pa_ok(place.addr, place.size)).then_some(place)
}

/// `com_acpi_match(parent, match, aux)`: `addr` is the row's.
fn com_acpi_match(aaa: &AcpiAttachArgs, addr: i64) -> i32 {
    if aaa.naddr < 1 || aaa.nirq < 1 {
        return 0;
    }
    if addr != ADDR_UNK && u64::try_from(addr) != Ok(aaa.addr[0]) {
        return 0;
    }
    if acpi_matchhids(aaa, &COM_HIDS, "com") == 0 {
        return 0;
    }
    i32::from(Kind::of(aaa).designware || place_of(aaa).is_some_and(|p| com_probe(&p)))
}

/// `com_acpi_attach(parent, self, aux)`: the device `xname`, unit `unit`.
fn com_acpi_attach<G: ProcGlue>(
    xname: &[u8; 16],
    unit: i32,
    sc: &ComSoftc<G>,
    aaa: &AcpiAttachArgs,
) {
    let kind = Kind::of(aaa);
    let mut place = place_of(aaa);
    let mut freq = kind.freq;
    if let Some(node) = aaa.node {
        let mut w = acpi_lock();
        if let Some(n) = aml_node(&w, node) {
            printf(format_args!(" {}", Str(cstr(n.name()))));
        }
        // An int and two bytes are kept of what the firmware says.
        let mut prop = |name: &[u8], or: u64| acpi_getpropint(&mut w, node, name, or);
        freq = prop(b"clock-frequency", freq.unsigned_abs().into()) as i32;
        if kind.designware
            && let Some(p) = &mut place
        {
            p.reg_width = prop(b"reg-io-width", 4) as u8;
            p.reg_shift = prop(b"reg-shift", 2) as u8;
        }
    }
    printf(format_args!(
        " addr 0x{:x}/0x{:x}",
        aaa.addr[0], aaa.size[0]
    ));
    printf(format_args!(" irq {}", aaa.irq[0]));

    let Some((place, (port, mut console))) = place.and_then(|p| Some((p, com_map(&p).ok()?)))
    else {
        printf(format_args!(": can't map registers\n"));
        return;
    };
    if kind.designware && acpi_spcr_names(place.addr) {
        // The firmware's console, whether the loader chose it or not.
        console = Some(ComConsole {
            rate: B115200 as i32,
            freq,
            mmio: place.mmio,
            reg_width: place.reg_width,
            reg_shift: place.reg_shift,
            ..ComConsole::at(unit.unsigned_abs(), place.addr)
        });
    }

    let (uart, intr): (_, fn(&AnyArc, &_) -> i32) = if kind.designware {
        (Uart::Ns16550, comintr_designware::<G>)
    } else {
        (Uart::Unknown, comintr::<G>)
    };
    let com = Com::new(
        xname,
        unit,
        ComHw {
            port,
            uart,
            freq,
            fifolen: 0,
            console,
        },
    );
    let Some(ih) = acpi_intr_establish(
        aaa.irq[0] as i32,
        aaa.irq_flags[0] as i32,
        IPL_TTY,
        IntrHandler::Shared(intr, com.handle().clone()),
        com.xname(),
    ) else {
        printf(format_args!(": can't establish interrupt\n"));
        return;
    };
    com.set_intr(ih);
    com.attach_subr(sc);
}

impl<G: ProcGlue> Driver for ComAcpi<G> {
    const NAME: &'static [u8] = b"com";
    const CLASS: Devclass = DV_TTY;
    const MODE: i32 = CD_COCOVM;
    type Bus = Acpi;
    type Softc = ComSoftc<G>;

    fn units() -> &'static UnitTable {
        &COM_UNITS
    }
    fn softc(_id: &Ident<'_>) -> ComSoftc<G> {
        ComSoftc::new()
    }
    fn probe(_parent: Option<&DevRef>, m: &Match, aaa: &AcpiAttachArgs) -> i32 {
        com_acpi_match(aaa, m.row().loc(0).unwrap_or(ADDR_UNK))
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &ComSoftc<G>, aaa: &AcpiAttachArgs) {
        com_acpi_attach(dev.xname_bytes(), dev.unit(), sc, aaa);
    }
    fn activate(_dev: &DevRef, sc: &ComSoftc<G>, act: i32) -> Option<Result<(), Errno>> {
        Some(sc.activate(act))
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The match, over com.rs's port that answers as COM1 does and by name alone, and the attach
    // that cannot have its registers; the rest of it is `Com::attach_subr`'s, which `com_tty`
    // proves, and the boot's.

    use super::*;
    use crate::dev::acpi::acpivar::AcpiId;
    use crate::dev::acpi::dsdt::aml_root;
    use crate::dev::ic::com::Port;
    use crate::dev::ic::com::tests::com1;
    use crate::file::event::tests::Kg;
    use crate::testutil::printf_count;

    /// The device `hid` with one range and one interrupt.
    fn device(hid: &[u8], space: AcpiSpace, addr: u64) -> AcpiAttachArgs {
        let mut aaa = AcpiAttachArgs::new();
        aaa.dev = Some(AcpiId::new(hid));
        aaa.node = Some(aml_root());
        aaa.addr[0] = addr;
        aaa.size[0] = 8;
        aaa.space[0] = space;
        aaa.naddr = 1;
        aaa.irq[0] = 4;
        aaa.nirq = 1;
        aaa
    }

    #[test]
    fn a_pcs_port_is_taken_by_the_row_of_its_address() {
        let (_, _g) = com1();
        let com = device(b"PNP0501", AcpiSpace::Io, 0x3f8);
        assert_eq!(com_acpi_match(&com, 0x3f8), 1);
        assert_eq!(com_acpi_match(&com, ADDR_UNK), 1);
        assert_eq!(com_acpi_match(&com, 0x2f8), 0);
        assert_eq!(com_acpi_match(&com, -2), 0);
        // A range or an interrupt short, or somebody else's device.
        assert_eq!(
            com_acpi_match(&AcpiAttachArgs { naddr: 0, ..com }, 0x3f8),
            0
        );
        let com = device(b"PNP0501", AcpiSpace::Io, 0x3f8);
        assert_eq!(com_acpi_match(&AcpiAttachArgs { nirq: 0, ..com }, 0x3f8), 0);
        assert_eq!(
            com_acpi_match(&device(b"PNP0303", AcpiSpace::Io, 0x3f8), 0x3f8),
            0
        );
    }

    #[test]
    fn a_range_that_cannot_be_a_uarts_is_not_probed() {
        let (_, _g) = com1();
        for (addr, size) in [(0x1_0000, 8), (0xfffc, 8), (u64::MAX, 8), (0x3f8, 0)] {
            let mut com = device(b"PNP0501", AcpiSpace::Io, addr);
            com.size[0] = size;
            assert_eq!(com_acpi_match(&com, ADDR_UNK), 0, "{addr:#x}/{size}");
        }
    }

    #[test]
    fn a_device_whose_registers_are_anothers_attaches_with_no_line() {
        let (_, _g) = com1();
        let taken = Port::map(&Place::at(0x3f8)).ok().unwrap();
        let far = device(b"PNP0501", AcpiSpace::Io, 0xfffc);
        for com in [device(b"PNP0501", AcpiSpace::Io, 0x3f8), far] {
            let com = AcpiAttachArgs { node: None, ..com };
            let said = printf_count(": can't map registers\n");
            let sc = ComSoftc::<Kg>::new();
            com_acpi_attach(b"com0\0\0\0\0\0\0\0\0\0\0\0\0", 0, &sc, &com);
            assert_eq!(printf_count(": can't map registers\n"), said + 1);
            assert!(sc.com().is_none());
        }
        taken.unmap();
    }

    #[test]
    fn designwares_is_known_by_its_name() {
        for (hid, freq) in [(&b"AMDI0020"[..], 48_000_000), (b"HISI0031", COM_FREQ)] {
            let uart = device(hid, AcpiSpace::Mem, 0xfedc_9000);
            let kind = Kind {
                designware: true,
                freq,
            };
            assert_eq!(Kind::of(&uart), kind);
            // Nothing is read before it attaches.
            assert_eq!(com_acpi_match(&uart, ADDR_UNK), 1);
        }
        let kind = Kind::of(&device(b"PNP0501", AcpiSpace::Io, 0x3f8));
        assert_eq!((kind.designware, kind.freq), (false, COM_FREQ));
    }
}
/* </TESTS> */

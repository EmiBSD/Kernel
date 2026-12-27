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
//! The PL011 on the device tree in the kernel: `dev/fdt/pluart_fdt.c`.
//!
//! Upstream: sys/dev/fdt/pluart_fdt.c @ 3ce1f3f79392
//! LZ: sys/dev/fdt/pluart_fdt.rs@e8249449d905
//!
//! The FDT attachment of pluart(4), [`PluartFdt`] (`cfdata[]`'s `pluart* at fdt?`):
//! a node compatible with `arm,pl011` gets its registers mapped through its bus, its clock
//! read (`uartclk`, for the divisor `pluart_param` programs), its interrupt established at
//! `IPL_TTY` with the port's counted handle, its `default` pin state applied, and the
//! common attach ([`Pluart::attach_common`]), as the console when it is the node
//! `pluartcnattach` was given; [`pluart_init_cons`] gives it, with the rest of
//! `pluartcnattach` (`pluart.c`): the console table's entry and com's slot of the switch.
//!
//! The clock is read and enabled through the kernel's `ofw_clock(9)`
//! ([`crate::dev::ofw::ofw_clock`]: `clock_enable_all`, `clock_get_frequency`). On QEMU's
//! `virt` the PL011's `clocks` are the root's `apb-pclk`, a 24 MHz `fixed-clock`.
//!
//! The ACPI attachment (`pluart* at acpi?`, [`crate::dev::acpi::pluart_acpi`]) is a driver
//! of its own, `PluartAcpi`, over the same units ([`PLUART_UNITS`]), as the C's two
//! `cfattach` of one `pluart_cd`.
//!
//! ## Deviations
//! - The registers are mapped before the interrupt is established (the C establishes first,
//!   `pluart_fdt.c:80-86`): the handler's port holds its mapping. A failed map is the C's
//!   `panic("pluartattach: bus_space_map failed!")`, now before the establishment.
//! - The console is the node `pluartcnattach` was given (`pluart::cons_node`), where the C
//!   compares machdep's `stdout_node`, the node `fdt_find_cons` found and handed it.
//!
//! ## Redesign
//! - `pluart_fdt_ca` (LZ: a `Cfattach` over `PluartSoftc`, three `unsafe` for the aux and
//!   the softc, one for the interrupt's `'static` name, one `bus_space_map`) -> the
//!   typed [`Driver`] [`PluartFdt`] (N7.14b, U92; N7.3c to N7.14a: a hand-written
//!   `DriverOps` on the chain `PluartDriver`, which also served the ACPI attachment by the
//!   arguments' type): the bus's [`FdtArgs`], the port
//!   made by [`Pluart::new`] over the bus's mapping ([`FdtBusRef::map`]), the interrupt
//!   `IntrHandler::Shared` over the port's handle, its name the port's own.
//! - LZ's `unported!("pluart_fdt_attach: clock_enable_all, clock_get_frequency
//!   (ofw_clock.c)")`, which printed in the attach line and left `sc_clkfreq` 0 (the divisor
//!   never programmed), is closed: the attach line is the C's, `pluart0 at mainbus0: rev 1,
//!   16 byte fifo`. N7.3c wrote the part of `ofw_clock.c` it calls here; since N7.3e it is
//!   the kernel's `ofw_clock` module, the whole file (its provider registry with it).

use core::marker::PhantomData;

use sysdefs::base::errno::Errno;
use sysdefs::base::types::{Paddr, makedev};

use crate::assert::kpanic;
use crate::base::prf::printf;
use crate::dev::cons::{CN_MIDPRI, cn_entry, cn_register, cn_select};
use crate::dev::device::{DV_TTY, DevRef, Devclass, Driver, Ident, Match, UnitTable};
use crate::dev::ic::pluart::{
    Hw, PLUART_UNITS, PLUARTCN, PLUARTCONS, Pl011, Pluart, PluartDev, PluartRow, cons_node,
    pluart_intr, pluartcnattach,
};
use crate::dev::intr::IntrHandler;
use crate::dev::machine::conf::{SERIAL, SERIAL_MAJOR};
use crate::dev::machine::fdt::{Fdt, FdtArgs, FdtBusRef};
use crate::dev::machine::intr::arm_intr_establish_fdt;
use crate::dev::ofw::fdt::{FdtNode, OF_getpropint, OF_is_compatible, fdt_get_reg};
use crate::dev::ofw::ofw_clock::{clock_enable_all, clock_get_frequency};
use crate::dev::ofw::ofw_pinctrl::pinctrl_byname;
use crate::kern::Kern;
use crate::proc::ProcGlue;
use hal::cpu::intr::IPL_TTY;
use hal::dev::mmio::DevCache;
use hal::sync::once::OnceStatic;
use sysdefs::dev::termios::{B115200, TTYDEF_CFLAG};

/// `pluart_fdt_ca` with `pluart_cd`: pluart(4) on the device tree, over `G`'s processes (the
/// tty's); the machine's table has its `Typed` static.
pub struct PluartFdt<G>(PhantomData<fn() -> G>);

/// `pluart_fdt_match`: a node compatible with `arm,pl011`.
pub fn pluart_fdt_match(fa: &FdtArgs) -> i32 {
    i32::from(OF_is_compatible(fa.node, b"arm,pl011"))
}

impl<G: ProcGlue> Driver for PluartFdt<G> {
    const NAME: &'static [u8] = b"pluart";
    const CLASS: Devclass = DV_TTY;
    type Bus = Fdt;
    type Softc = PluartDev<G>;

    fn units() -> &'static UnitTable {
        &PLUART_UNITS
    }
    fn softc(_id: &Ident<'_>) -> PluartDev<G> {
        PluartDev {
            port: OnceStatic::new(),
        }
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, fa: &FdtArgs) -> i32 {
        pluart_fdt_match(fa)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &PluartDev<G>, fa: &FdtArgs) {
        if let Some(port) = pluart_fdt_attach::<G>(dev.xname_bytes(), dev.unit(), fa) {
            let _ = sc.port.set(port);
        }
    }
}

/// What the node says about the chip before it is mapped: SBSA (no clock to read) or the
/// PL011's `uartclk` (its clocks enabled), and the revision `arm,primecell-periphid` gives.
pub fn pluart_fdt_hw(node: i32) -> Hw {
    let mut hw = Hw::default();
    if OF_is_compatible(node, b"arm,sbsa-uart") {
        hw.sbsa = true;
    } else {
        clock_enable_all(node);
        hw.clkfreq = clock_get_frequency(node, Some(b"uartclk"));
    }

    let periphid = OF_getpropint(node, b"arm,primecell-periphid", 0);
    if periphid != 0 {
        hw.hwrev = ((periphid >> 20) & 0x0f) as u8;
    }
    hw
}

/// `pluart_fdt_attach`: the node's registers mapped, the port made, its interrupt
/// established, its pins set, and the common attach.
/// The device `xname`, unit `unit`; its port (for the device's softc), `None` when the node
/// has no registers.
pub fn pluart_fdt_attach<G: ProcGlue>(
    xname: &[u8; 16],
    unit: i32,
    fa: &FdtArgs,
) -> Option<&'static Pluart<G>> {
    let Some(reg) = fa.reg().first() else {
        printf(format_args!(": no registers\n"));
        return None;
    };

    let hw = pluart_fdt_hw(fa.node);

    let Ok(regs) = map(&fa.bus, reg.addr, reg.size) else {
        kpanic(format_args!("pluartattach: bus_space_map failed!"))
    };
    let sc = Pluart::new(xname, unit, regs, hw);

    if let Some(ih) = arm_intr_establish_fdt(
        fa.node,
        IPL_TTY,
        IntrHandler::Shared(pluart_intr::<G>, sc.handle().clone()),
        sc.xname(),
    ) {
        sc.set_irq(ih);
    }

    pinctrl_byname(fa.node, b"default");

    sc.attach_common(cons_node() == fa.node);
    Some(sc)
}

/// `pluartdev`: the row the console puts in com's slot.
static PLUART_ROW: PluartRow<Kern> = PluartRow::NEW;

/// `pluart_init_cons` with the end of `pluartcnattach`: the PL011 at `node`, the console
/// `/chosen` names (`fdt_find_cons("arm,pl011")`'s; `None` when it names none), becomes the
/// console, in com's character device slot; `stdout` is that node as machdep's `stdout_node`.
/// `ENOMEM` when its registers cannot be mapped, `ENXIO` when another console driver has the
/// slot, as the C's (whose loop then finds no `comopen`).
pub fn pluart_init_cons(node: Option<FdtNode>, stdout: i32) -> Result<(), Errno> {
    if node.is_none() {
        return Ok(());
    }
    let Ok(reg) = fdt_get_reg(node, 0) else {
        return Ok(());
    };

    pluartcnattach(
        stdout,
        Paddr::new(reg.addr as usize),
        B115200 as i32,
        TTYDEF_CFLAG,
    )?;

    // Look for major of com(4) to replace: its slot, unless a console driver has it.
    if SERIAL.is_taken() {
        return Err(Errno::ENXIO);
    }

    let cn = cn_register(&PLUARTCN, &PLUARTCONS, CN_MIDPRI);
    cn_select(cn);
    cn_entry(cn).cn_dev.set(makedev(SERIAL_MAJOR, 0));
    let _ = SERIAL.take(&PLUART_ROW); // KLUDGE

    Ok(())
}

/// `bus_space_map(sc->sc_iot, faa->fa_reg[0].addr, faa->fa_reg[0].size, 0, &sc->sc_ioh)`.
fn map(bus: &FdtBusRef, addr: u64, size: u64) -> Result<hal::dev::mmio::Mmio<Pl011>, Errno> {
    bus.map::<Pl011>(addr, size, DevCache::Device)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The node's facts over a tree shaped as QEMU's `virt` (the PL011's `clocks` twice the
    // root's 24 MHz `apb-pclk`, `clock-names = "uartclk", "apb_pclk"`), with an unregistered
    // controller's clock and a fixed factor beside it (the clocks themselves are
    // `ofw_clock`'s tests).

    use std::vec::Vec;

    use super::*;
    use crate::dev::ic::pluart::CONS_NODE_LOCK;
    use crate::dev::machine::fdt::FdtBus;
    use crate::dev::ofw::fdt::testfdt::{FdtBuilder, install};
    use crate::dev::ofw::fdt::{OF_finddevice, fdt_find_node};

    const APB: u32 = 0x8000;
    const FF: u32 = 0x8001;
    const PROV: u32 = 0x8002;

    fn tree() -> Vec<u8> {
        let mut b = FdtBuilder::new();
        b.begin(b"");
        b.prop_cells(b"#address-cells", &[2]);
        b.prop_cells(b"#size-cells", &[2]);
        b.begin(b"apb-pclk");
        b.prop(b"compatible", b"fixed-clock\0");
        b.prop_cells(b"#clock-cells", &[0]);
        b.prop_cells(b"clock-frequency", &[24_000_000]);
        b.prop_cells(b"phandle", &[APB]);
        b.end();
        b.begin(b"ff");
        b.prop(b"compatible", b"fixed-factor-clock\0");
        b.prop_cells(b"#clock-cells", &[0]);
        b.prop_cells(b"clocks", &[APB]);
        b.prop_cells(b"clock-mult", &[2]);
        b.prop_cells(b"clock-div", &[3]);
        b.prop_cells(b"phandle", &[FF]);
        b.end();
        b.begin(b"cru");
        b.prop(b"compatible", b"vendor,cru\0");
        b.prop_cells(b"#clock-cells", &[1]);
        b.prop_cells(b"phandle", &[PROV]);
        b.end();
        b.begin(b"pl011@9000000");
        b.prop(b"compatible", b"arm,pl011\0arm,primecell\0");
        b.prop_cells(b"reg", &[0, 0x0900_0000, 0, 0x1000]);
        b.prop_cells(b"clocks", &[APB, APB]);
        b.prop(b"clock-names", b"uartclk\0apb_pclk\0");
        b.end();
        b.begin(b"nonames");
        b.prop(b"compatible", b"arm,pl011\0");
        b.prop_cells(b"clocks", &[APB]);
        b.end();
        b.begin(b"provided");
        b.prop(b"compatible", b"arm,pl011\0");
        b.prop_cells(b"clocks", &[PROV, 7, FF]);
        b.prop(b"clock-names", b"apb\0uartclk\0");
        b.prop_cells(b"arm,primecell-periphid", &[0x0024_1011]);
        b.end();
        b.begin(b"sbsa");
        b.prop(b"compatible", b"arm,sbsa-uart\0arm,pl011\0");
        b.prop_cells(b"clocks", &[APB]);
        b.prop(b"clock-names", b"uartclk\0");
        b.prop_cells(b"arm,primecell-periphid", &[0x0034_1011]);
        b.end();
        b.begin(b"other");
        b.prop(b"compatible", b"arm,pl031\0");
        b.end();
        b.end();
        b.finish()
    }

    #[test]
    fn the_uart_clock_of_a_virt_shaped_node_is_the_fixed_clocks() {
        let _t = install(tree());
        let uart = OF_finddevice(b"/pl011@9000000");
        assert_eq!(
            pluart_fdt_hw(uart),
            Hw {
                sbsa: false,
                hwrev: 0,
                clkfreq: 24_000_000,
            }
        );
        // No clock-names: no `uartclk`, so no divisor.
        assert_eq!(pluart_fdt_hw(OF_finddevice(b"/nonames")).clkfreq, 0);
    }

    #[test]
    fn an_unregistered_controller_s_entry_is_skipped_by_its_cells() {
        let _t = install(tree());
        let node = OF_finddevice(b"/provided");
        // Entry 0 is the controller's (none registered: 0, and nothing to enable); entry 1,
        // past its one specifier cell, the fixed factor's 24 MHz * 2 / 3.
        let hw = pluart_fdt_hw(node);
        assert_eq!((hw.clkfreq, hw.hwrev, hw.sbsa), (16_000_000, 2, false));
    }

    #[test]
    fn an_sbsa_uart_reads_no_clock_and_takes_its_revision() {
        let _t = install(tree());
        let hw = pluart_fdt_hw(OF_finddevice(b"/sbsa"));
        assert_eq!(
            hw,
            Hw {
                sbsa: true,
                hwrev: 3,
                clkfreq: 0,
            }
        );
    }

    /// Another console's node, or one without registers, leaves com's slot and the console as
    /// they are, and is no error (the C's `return`s).
    #[test]
    fn no_node_or_no_registers_makes_no_console() {
        let _t = install(tree());
        let _c = CONS_NODE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let before = (SERIAL.is_taken(), cons_node());
        assert_eq!(pluart_init_cons(None, 0), Ok(()));
        let node = fdt_find_node(b"/nonames");
        assert!(node.is_some());
        assert_eq!(pluart_init_cons(node, 7), Ok(()));
        assert_eq!((SERIAL.is_taken(), cons_node()), before);
    }

    /// A page of host memory standing for the PL011's registers, its transmitter empty
    /// (`FR.TXFE`), and its address for the node's `reg`.
    fn device_page() -> u64 {
        #[repr(C, align(4096))]
        struct DevPage([u8; 4096]);
        let mut page = std::boxed::Box::new(DevPage([0; 4096]));
        page.0[0x18] = 0x80;
        std::boxed::Box::into_raw(page).expose_provenance() as u64
    }

    #[test]
    fn the_attach_maps_the_node_and_takes_the_console_by_cons_node() {
        use crate::dev::autoconf::{TREE, autoconf_test_reset, config_attach_by_hand};
        use crate::dev::device::{Aux, ConfigRow, DriverOps, Typed};
        use crate::dev::ic::pluart::{cons_node_test_set, pluart_sc};
        use crate::file::event::tests::Kg;
        use sysdefs::base::types::makedev;

        /// The attachment, as the machine's table names it.
        static FDT: Typed<PluartFdt<Kg>> = Typed::NEW;
        /// Its fake `cfdata` row.
        struct Row;
        impl ConfigRow for Row {
            fn driver(&'static self) -> &'static dyn DriverOps {
                &FDT
            }
            fn parents(&self) -> &'static [i16] {
                &[]
            }
            fn starunit1(&self) -> i16 {
                0
            }
            fn unit(&self) -> i16 {
                0
            }
            fn set_unit(&self, _unit: i16) {}
            fn fstate(&self) -> i16 {
                0
            }
            fn set_fstate(&self, _fstate: i16) {}
        }
        static ROW: Row = Row;

        let _g = crate::testutil::pages_install(4 << 20);
        crate::testutil::kernel_maps_install();
        // No node of an earlier test, no pluart unit (their memory is forgotten).
        autoconf_test_reset();
        PLUART_UNITS.forget(&mut TREE.lock());
        let (a, b) = (device_page(), device_page());
        let mut t = FdtBuilder::new();
        t.begin(b"");
        t.prop_cells(b"#address-cells", &[2]);
        t.prop_cells(b"#size-cells", &[2]);
        for (name, pa) in [(&b"uart@a"[..], a), (&b"uart@b"[..], b)] {
            t.begin(name);
            t.prop(b"compatible", b"arm,pl011\0");
            t.prop_cells(b"reg", &[(pa >> 32) as u32, pa as u32, 0, 0x1000]);
            t.end();
        }
        t.begin(b"noreg");
        t.prop(b"compatible", b"arm,pl011\0");
        t.end();
        t.end();
        let _t = install(t.finish());
        let bus = FdtBus::root();
        let name = |s: &[u8]| {
            let mut n = [0u8; 16];
            n[..s.len()].copy_from_slice(s);
            n
        };
        let _c = CONS_NODE_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let was = cons_node();

        // No registers: the C's line, a device without a port.
        let noreg = FdtArgs::of_node(OF_finddevice(b"/noreg"), &bus, 2, 2);
        assert!(pluart_fdt_attach::<Kg>(&name(b"pluartf0"), 39, &noreg).is_none());
        assert!(crate::testutil::printf_count(": no registers\n") >= 1);
        let _d40 = config_attach_by_hand(&ROW, 40, &Aux::Typed(&noreg));
        assert!(pluart_sc::<Kg>(makedev(8, 40)).is_none());

        // The node `pluartcnattach` was given is the console; another one is not.
        let ua = FdtArgs::of_node(OF_finddevice(b"/uart@a"), &bus, 2, 2);
        let ub = FdtArgs::of_node(OF_finddevice(b"/uart@b"), &bus, 2, 2);
        cons_node_test_set(ua.node);
        // The typed driver's attach names its port in the device's softc, where the device
        // entry points find it by unit.
        let _d41 = config_attach_by_hand(&ROW, 41, &Aux::Typed(&ua));
        let pa = pluart_sc::<Kg>(makedev(8, 41)).unwrap();
        let pb = pluart_fdt_attach::<Kg>(&name(b"pluartf2"), 42, &ub).unwrap();
        cons_node_test_set(was);
        assert!(pa.is_console());
        assert!(!pb.is_console());
        assert!(crate::testutil::printf_count("pluart41: console\n") >= 1);
        assert_eq!(crate::testutil::printf_count("pluartf2: console\n"), 0);
        // The port's registers are the node's: attach_common's writes landed there.
        assert_eq!(pa.regs().read(crate::dev::ic::pluart::UART_ICR), 0x7ff);
        // A port made outside a device is in no unit.
        assert!(pluart_sc::<Kg>(makedev(8, 42)).is_none());
    }

    #[test]
    fn a_node_is_ours_when_compatible_with_arm_pl011() {
        // Memory first, then the tree (plrtc's order of the two locks): the bus is malloc'd.
        let _g = crate::testutil::pages_install(4 << 20);
        crate::testutil::kernel_maps_install();
        let _t = install(tree());
        let bus = FdtBus::root();
        let uart = FdtArgs::of_node(OF_finddevice(b"/pl011@9000000"), &bus, 2, 2);
        assert_eq!(pluart_fdt_match(&uart), 1);
        assert_eq!(uart.reg().len(), 1);
        let other = FdtArgs::of_node(OF_finddevice(b"/other"), &bus, 2, 2);
        assert_eq!(pluart_fdt_match(&other), 0);
    }
}
/* </TESTS> */

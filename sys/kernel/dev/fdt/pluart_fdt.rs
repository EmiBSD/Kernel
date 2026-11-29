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

/*
 * Copyright (c) 2016 Mark Kettenis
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
//! The PL011 on the device tree in the kernel: `dev/fdt/pluart_fdt.c`, with the part of
//! `dev/ofw/ofw_clock.c` it calls (the clock's frequency by name, and the clocks' enable).
//!
//! Upstream: sys/dev/fdt/pluart_fdt.c @ 3ce1f3f79392
//! Upstream: sys/dev/ofw/ofw_clock.c @ 3ce1f3f79392
//! LZ: sys/dev/fdt/pluart_fdt.rs@e8249449d905
//!
//! The FDT attachment of [`PluartDriver`] (`cfdata[]`'s `pluart* at fdt?`, `Cfdata::native`):
//! a node compatible with `arm,pl011` gets its registers mapped through its bus, its clock
//! read (`uartclk`, for the divisor `pluart_param` programs), its interrupt established at
//! `IPL_TTY` with the port's counted handle, its `default` pin state applied, and the
//! common attach ([`Pluart::attach_common`]), as the console when it is the node
//! `pluartcnattach` was given. `pluart_init_cons` is `bsd`'s (`fdt_find_cons`, the console
//! table: `sys/bsd/dev/ic/pluart.rs`).
//!
//! The clock reader is `ofw_clock.c`'s `clock_get_frequency`, `clock_get_frequency_idx`,
//! `clock_get_frequency_cells`, `clock_next_clock` and `clock_enable_idx(node, -1)`
//! (`clock_enable_all`), written from the C (LZ has no `ofw_clock.rs`; U19, U55): a `clocks`
//! entry is read in place in the tree (the C copies the property with `malloc`); a
//! `fixed-clock` answers its `clock-frequency`, a `fixed-factor-clock` its parent's scaled by
//! `clock-mult`/`clock-div`; a phandle of any other node is a clock provider's, which the C
//! finds among the drivers that called `clock_register`: no provider is ported, so the
//! frequency is 0 and the gap reported once (`unported!`), and `clock_enable_all` reports
//! the same for such a node and does nothing for a fixed one (the C's `clock_enable_cells`
//! enables registered providers only). On QEMU's `virt` the PL011's `clocks` are the root's
//! `apb-pclk`, a 24 MHz `fixed-clock`: nothing is reported there.
//!
//! ## Deviations
//! - The registers are mapped before the interrupt is established (the C establishes first,
//!   `pluart_fdt.c:80-86`): the handler's port holds its mapping. A failed map is the C's
//!   `panic("pluartattach: bus_space_map failed!")`, now before the establishment.
//! - The console is the node `pluartcnattach` was given (`pluart::cons_node`), where the C
//!   compares machdep's `stdout_node`, the node `fdt_find_cons` found and handed it.
//! - Fixed (C): a `fixed-factor-clock` whose `clock-div` is 0 answers 0 where the C divides
//!   by zero (`ofw_clock.c:71`), and a chain of `fixed-factor-clock`s deeper than
//!   [`CLOCK_DEPTH`] (a cycle in a broken tree) answers 0 where the C recurses without end
//!   (the note to LandingZone).
//!
//! ## Redesign
//! - `pluart_fdt_ca` (LZ: a `Cfattach` over `PluartSoftc`, three `unsafe` for the aux and
//!   the softc, one for the interrupt's `'static` name, one `bus_space_map`) -> the
//!   [`DriverOps`] of [`PluartDriver`]: the bus's [`FdtArgs`] read back by type, the port
//!   made by [`Pluart::new`] over the bus's mapping ([`FdtBusRef::map`]), the interrupt
//!   `IntrHandler::Shared` over the port's handle, its name the port's own.
//! - LZ's `unported!("pluart_fdt_attach: clock_enable_all, clock_get_frequency
//!   (ofw_clock.c)")`, which printed in the attach line and left `sc_clkfreq` 0 (the divisor
//!   never programmed), is closed: the attach line is the C's, `pluart0 at mainbus0: rev 1,
//!   16 byte fifo`.

use sysdefs::base::errno::Errno;

use crate::assert::kpanic;
use crate::base::prf::{printf, unported};
use crate::dev::arm64::fdt::{FdtArgs, FdtBusRef};
use crate::dev::arm64::intr::arm_intr_establish_fdt;
use crate::dev::device::{
    Aux, DV_TTY, DevRef, Devclass, DriverOps, Ident, M_DEVBUF, Match, UnitTable,
};
use crate::dev::ic::pluart::{
    Hw, PLUART_UNITS, Pl011, Pluart, PluartDev, PluartDriver, cons_node, pluart_intr,
};
use crate::dev::intr::IntrHandler;
use crate::dev::ofw::fdt::{
    OF_getindex, OF_getnodebyphandle, OF_getpropint, OF_is_compatible, fdt_node_property,
    of_fdt_node,
};
use crate::dev::ofw::ofw_pinctrl::pinctrl_byname;
use crate::proc::ProcGlue;
use hal::cpu::intr::IPL_TTY;
use hal::dev::mmio::DevCache;
use hal::mem::malloc::{M_NOWAIT, MArc};
use hal::mem::pool::AnyArc;
use hal::sync::once::OnceStatic;

/// How deep a chain of `fixed-factor-clock`s is followed (the deviations).
pub const CLOCK_DEPTH: u32 = 8;

/// The big-endian cell `i` of a property's bytes.
fn cell(cells: &[u8], i: usize) -> Option<u32> {
    let b = cells.get(i * 4..i * 4 + 4)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

/// A clock provider the C would find among `clock_register`'s drivers: none is ported.
fn clock_provider_gap() {
    let _ = unported!("clock provider (ofw_clock.c clock_register)");
}

/// `clock_get_frequency_cells(cells)`: the frequency of the clock whose phandle is the first
/// of `cells` (its specifier after it): a `fixed-clock`'s `clock-frequency`, a
/// `fixed-factor-clock`'s parent scaled, 0 for no node; a provider's is the gap (0, reported).
fn clock_get_frequency_cells(cells: &[u8], depth: u32) -> u32 {
    let Some(phandle) = cell(cells, 0) else {
        return 0;
    };
    let node = OF_getnodebyphandle(phandle);
    if node == 0 {
        return 0;
    }

    if OF_is_compatible(node, b"fixed-clock") {
        return OF_getpropint(node, b"clock-frequency", 0);
    }

    if OF_is_compatible(node, b"fixed-factor-clock") {
        let mult = OF_getpropint(node, b"clock-mult", 1);
        let div = OF_getpropint(node, b"clock-div", 1);
        if div == 0 || depth >= CLOCK_DEPTH {
            return 0;
        }
        let freq = clock_get_frequency_at(node, None, depth + 1);
        // The C's uint32_t arithmetic.
        return freq.wrapping_mul(mult) / div;
    }

    // cd->cd_get_frequency(cd->cd_cookie, &cells[1]) of a registered provider.
    clock_provider_gap();
    0
}

/// `clock_next_clock(cells)`: the entry after the one `cells` starts with (its phandle's node
/// says how many specifier cells it has, `#clock-cells`); `None` for a phandle of no node.
fn clock_next_clock(cells: &[u8]) -> Option<&[u8]> {
    let node = OF_getnodebyphandle(cell(cells, 0)?);
    if node == 0 {
        return None;
    }
    let ncells = OF_getpropint(node, b"#clock-cells", 0) as usize;
    Some(cells.get((ncells + 1) * 4..).unwrap_or(&[]))
}

/// The node's `clocks` property, `None` without one (the C's `len <= 0`).
fn clocks(node: i32) -> Option<&'static [u8]> {
    fdt_node_property(of_fdt_node(node), b"clocks").filter(|p| p.len() >= 4)
}

/// `clock_get_frequency_idx(node, idx)`: the frequency of the node's `idx`th clock, 0 when it
/// has none.
fn clock_get_frequency_idx(node: i32, idx: i32, depth: u32) -> u32 {
    let Some(mut clock) = clocks(node) else {
        return 0;
    };
    let mut idx = idx;
    while clock.len() >= 4 {
        if idx == 0 {
            return clock_get_frequency_cells(clock, depth);
        }
        let Some(next) = clock_next_clock(clock) else {
            break;
        };
        clock = next;
        idx -= 1;
    }
    0
}

/// `clock_get_frequency(node, name)` at `depth` of a `fixed-factor-clock` chain.
fn clock_get_frequency_at(node: i32, name: Option<&[u8]>, depth: u32) -> u32 {
    let idx = OF_getindex(node, name, b"clock-names");
    if idx == -1 {
        return 0;
    }
    clock_get_frequency_idx(node, idx, depth)
}

/// `clock_get_frequency(node, name)`: the frequency of the clock `clock-names` calls `name`
/// (the first one for `None`), 0 when there is none.
pub fn clock_get_frequency(node: i32, name: Option<&[u8]>) -> u32 {
    clock_get_frequency_at(node, name, 0)
}

/// `clock_enable_all(node)` (`clock_enable_idx(node, -1)`, `clock_do_enable_idx`): every
/// clock of the node enabled through its provider; a fixed clock has nothing to enable (no
/// provider is registered for it, the C's `clock_enable_cells` does nothing), any other is
/// the provider gap (reported).
pub fn clock_enable_all(node: i32) {
    let Some(mut clock) = clocks(node) else {
        return;
    };
    while clock.len() >= 4 {
        if let Some(phandle) = cell(clock, 0) {
            let n = OF_getnodebyphandle(phandle);
            if n != 0
                && !OF_is_compatible(n, b"fixed-clock")
                && !OF_is_compatible(n, b"fixed-factor-clock")
            {
                // cd->cd_enable(cd->cd_cookie, &cells[1], 1) of a registered provider.
                clock_provider_gap();
            }
        }
        let Some(next) = clock_next_clock(clock) else {
            break;
        };
        clock = next;
    }
}

/// `pluart_fdt_match`: a node compatible with `arm,pl011`.
pub fn pluart_fdt_match(fa: &FdtArgs) -> i32 {
    i32::from(OF_is_compatible(fa.node, b"arm,pl011"))
}

impl<G: ProcGlue> DriverOps for PluartDriver<G> {
    fn name(&self) -> &'static [u8] {
        b"pluart"
    }
    fn class(&self) -> Devclass {
        DV_TTY
    }
    fn mode(&self) -> i32 {
        0
    }
    fn units(&self) -> &'static UnitTable {
        &PLUART_UNITS
    }
    fn make_softc(&self, _id: &Ident<'_>) -> AnyArc {
        match MArc::new(
            M_DEVBUF,
            M_NOWAIT,
            PluartDev::<G> {
                port: OnceStatic::new(),
            },
        ) {
            Some(sc) => MArc::erase(sc),
            None => kpanic(format_args!(
                "config_make_softc: allocation for device softc failed"
            )),
        }
    }
    fn probe(&self, _parent: Option<&DevRef>, _m: &Match, aux: &Aux<'_>) -> i32 {
        FdtArgs::of_aux(aux).map_or(0, pluart_fdt_match)
    }
    fn attach(&self, _parent: Option<&DevRef>, dev: &DevRef, aux: &Aux<'_>) {
        let Some(fa) = FdtArgs::of_aux(aux) else {
            kpanic(format_args!("{}: not a device-tree node", dev.xname()));
        };
        if let Some(sc) = pluart_fdt_attach(self, dev.xname_bytes(), dev.unit(), fa)
            && let Some(d) = dev.softc().downcast_ref::<PluartDev<G>>()
        {
            let _ = d.port.set(sc);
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
    drv: &PluartDriver<G>,
    xname: &[u8; 16],
    unit: i32,
    fa: &FdtArgs,
) -> Option<&'static Pluart<G>> {
    let Some(reg) = fa.reg().first() else {
        printf(format_args!(": no registers\n"));
        return None;
    };

    let hw = pluart_fdt_hw(fa.node);

    let regs = match map(&fa.bus, reg.addr, reg.size) {
        Ok(regs) => regs,
        Err(_) => kpanic(format_args!("pluartattach: bus_space_map failed!")),
    };
    let sc = Pluart::new(drv, xname, unit, regs, hw);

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

/// `bus_space_map(sc->sc_iot, faa->fa_reg[0].addr, faa->fa_reg[0].size, 0, &sc->sc_ioh)`.
fn map(bus: &FdtBusRef, addr: u64, size: u64) -> Result<hal::dev::mmio::Mmio<Pl011>, Errno> {
    bus.map::<Pl011>(addr, size, DevCache::Device)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The clock reader and the node's facts over a tree shaped as QEMU's `virt` (the PL011's
    // `clocks` twice the root's 24 MHz `apb-pclk`, `clock-names = "uartclk", "apb_pclk"`),
    // with the other kinds of clock beside it.

    use std::vec::Vec;

    use super::*;
    use crate::dev::arm64::fdt::FdtBus;
    use crate::dev::ofw::fdt::OF_finddevice;
    use crate::dev::ofw::fdt::testfdt::{FdtBuilder, install};

    const APB: u32 = 0x8000;
    const FF: u32 = 0x8001;
    const PROV: u32 = 0x8002;
    const ZERO: u32 = 0x8004;
    const LOOP: u32 = 0x8005;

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
        b.begin(b"zero");
        b.prop(b"compatible", b"fixed-factor-clock\0");
        b.prop_cells(b"clocks", &[APB]);
        b.prop_cells(b"clock-div", &[0]);
        b.prop_cells(b"phandle", &[ZERO]);
        b.end();
        b.begin(b"loop");
        b.prop(b"compatible", b"fixed-factor-clock\0");
        b.prop_cells(b"clocks", &[LOOP]);
        b.prop_cells(b"phandle", &[LOOP]);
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
        b.begin(b"zerodiv");
        b.prop_cells(b"clocks", &[ZERO]);
        b.prop(b"clock-names", b"uartclk\0");
        b.end();
        b.begin(b"looped");
        b.prop_cells(b"clocks", &[LOOP]);
        b.prop(b"clock-names", b"uartclk\0");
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
        assert_eq!(clock_get_frequency(uart, Some(b"uartclk")), 24_000_000);
        assert_eq!(clock_get_frequency(uart, Some(b"apb_pclk")), 24_000_000);
        assert_eq!(clock_get_frequency(uart, Some(b"baud")), 0);
        // The first clock for no name (`OF_getindex`'s 0).
        assert_eq!(clock_get_frequency(uart, None), 24_000_000);
        // No clock-names: no clock by name.
        let nonames = OF_finddevice(b"/nonames");
        assert_eq!(clock_get_frequency(nonames, Some(b"uartclk")), 0);
        assert_eq!(
            pluart_fdt_hw(uart),
            Hw {
                sbsa: false,
                hwrev: 0,
                clkfreq: 24_000_000,
            }
        );
        clock_enable_all(uart);
    }

    #[test]
    fn a_provider_s_entry_is_skipped_by_its_cells_and_answers_zero() {
        let _t = install(tree());
        let node = OF_finddevice(b"/provided");
        // Entry 0 is the provider's (no clock_register: 0, reported); entry 1, past its one
        // specifier cell, the fixed factor's 24 MHz * 2 / 3.
        assert_eq!(clock_get_frequency(node, Some(b"apb")), 0);
        assert_eq!(clock_get_frequency(node, Some(b"uartclk")), 16_000_000);
        let hw = pluart_fdt_hw(node);
        assert_eq!((hw.clkfreq, hw.hwrev, hw.sbsa), (16_000_000, 2, false));
        clock_enable_all(node);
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

    #[test]
    fn a_zero_divisor_or_a_cycle_answers_zero() {
        let _t = install(tree());
        assert_eq!(
            clock_get_frequency(OF_finddevice(b"/zerodiv"), Some(b"uartclk")),
            0
        );
        assert_eq!(
            clock_get_frequency(OF_finddevice(b"/looped"), Some(b"uartclk")),
            0
        );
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
        use crate::dev::ic::pluart::{CONS_NODE_LOCK, cons_node_test_set};
        use crate::file::event::tests::Kg;
        static DRV: PluartDriver<Kg> = PluartDriver::new();

        let _g = crate::testutil::pages_install(4 << 20);
        crate::testutil::kernel_maps_install();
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

        // No registers: the C's line, no port.
        let noreg = FdtArgs::of_node(OF_finddevice(b"/noreg"), &bus, 2, 2);
        assert!(pluart_fdt_attach(&DRV, &name(b"pluartf0"), 40, &noreg).is_none());
        assert!(crate::testutil::printf_count(": no registers\n") >= 1);
        assert!(DRV.port(sysdefs::base::types::makedev(8, 40)).is_none());

        // The node `pluartcnattach` was given is the console; another one is not.
        let ua = FdtArgs::of_node(OF_finddevice(b"/uart@a"), &bus, 2, 2);
        let ub = FdtArgs::of_node(OF_finddevice(b"/uart@b"), &bus, 2, 2);
        cons_node_test_set(ua.node);
        let pa = pluart_fdt_attach(&DRV, &name(b"pluartf1"), 41, &ua).unwrap();
        let pb = pluart_fdt_attach(&DRV, &name(b"pluartf2"), 42, &ub).unwrap();
        cons_node_test_set(was);
        assert!(pa.is_console());
        assert!(!pb.is_console());
        assert!(crate::testutil::printf_count("pluartf1: console\n") >= 1);
        assert_eq!(crate::testutil::printf_count("pluartf2: console\n"), 0);
        // The port's registers are the node's: attach_common's writes landed there.
        assert_eq!(pa.regs().read(crate::dev::ic::pluart::UART_ICR), 0x7ff);
        assert!(core::ptr::eq(
            DRV.port(sysdefs::base::types::makedev(8, 41)).unwrap(),
            pa
        ));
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

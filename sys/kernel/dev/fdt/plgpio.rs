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
 * Copyright (c) 2018 Mark Kettenis <kettenis@openbsd.org>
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
//! The ARM PrimeCell PL061 GPIO controller on the device tree in the kernel, plgpio(4):
//! `dev/fdt/plgpio.c`.
//!
//! Upstream: sys/dev/fdt/plgpio.c @ 3ce1f3f79392
//! LZ: sys/dev/fdt/plgpio.rs@e8249449d905
//!
//! QEMU's `virt` has one (`pl061@9030000`), whose pin 3 is the `gpio-keys` power key. The
//! controller registers with `ofw_gpio` for configuring, reading and driving its eight pins;
//! as in the C it offers no interrupts (no `gc_intr_establish`), so gpiokeys(4) polls its
//! keys. OpenBSD 8.0 on the same QEMU machine attaches `plgpio0` and `gpiokeys0` and does
//! nothing on QEMU's `system_powerdown` (`cargo xtask diff-openbsd powerbtn`, M16f).
//!
//! ## Deviations
//! - A pin specifier of one cell (a controller node with `#gpio-cells = <1>`, which the
//!   PL061's binding never has) reads its flags as 0; the C reads the word after it (bug
//!   1711, fixed).
//!
//! ## Redesign
//! - `plgpio_ca`/`plgpio_cd` -> [`PlgpioDriver`], a [`Driver`] on the [`Fdt`] bus (decision
//!   45) handed the bus's [`FdtArgs`]; [`PLGPIO`] is its attachment, which `cfdata[]`'s row 49
//!   names (`Cfdata::native`) with a stub `Cfdriver` (`bsd`'s arm64 `conf/ioconf.rs`).
//! - `struct plgpio_softc` (LZ: `#[repr(C)]`, `Cell`s of the tag and the handle, the
//!   `struct gpio_controller` embedded, a raw cookie naming the softc) -> [`Plgpio`], the
//!   mapping itself ([`Mmio<Pl061>`]), counted ([`MArc`]) and handed to `ofw_gpio`'s
//!   registry as the controller's cookie; the device's softc is empty ([`PlgpioDev`]). The
//!   functions name the chip back by its type: no `unsafe` left (LZ had six).
//! - `HREAD1`/`HWRITE1`/`HSET1`/`HCLR1` -> [`Mmio::read_at`]/[`Mmio::write_at`] of the
//!   register block, `GPIODATA(pin)` a computed offset inside it (LZ's methods read 0 and
//!   wrote nothing on a chip whose registers had not mapped, which never registers).
//! - The pin's cells are `ofw_gpio`'s [`Cells`], read in place from the device tree.

use hal::dev::mmio::{DevCache, Mmio, Reg, RegBlock};
use hal::mem::malloc::{M_WAITOK, MArc};
use hal::mem::pool::AnyArc;

use crate::assert::kpanic;
use crate::base::prf::printf;
use crate::dev::arm64::fdt::{Fdt, FdtArgs};
use crate::dev::device::{
    DV_DULL, DevRef, Devclass, Driver, Ident, M_DEVBUF, Match, Typed, UnitTable,
};
use crate::dev::ofw::fdt::OF_is_compatible;
use crate::dev::ofw::ofw_gpio::{
    Cells, GPIO_ACTIVE_LOW, GPIO_CONFIG_OUTPUT, GpioController, gpio_controller_register,
};

/// The PL061's registers, up to `GPIODIR`.
pub struct Pl061;

impl RegBlock for Pl061 {
    const SIZE: usize = 0x401;
}

/* Registers. */
/// `GPIODATA(pin)`: the data register whose address bits mask only `pin`.
const fn gpiodata(pin: u32) -> usize {
    (1usize << pin) << 2
}
/// `GPIODIR`: the direction register (1 is output).
const GPIODIR: Reg<Pl061, u8> = Reg::new(0x400);

/// The attached chip: `sc_iot` and `sc_ioh` as the mapping, the controller's cookie.
pub struct Plgpio {
    /// The registers.
    regs: Mmio<Pl061>,
}

/// The device's softc: the state is the registered [`Plgpio`]'s.
pub struct PlgpioDev;

/// `plgpio_ca` with `plgpio_cd`'s constants.
pub struct PlgpioDriver;

/// The driver `cfdata[]`'s `plgpio* at fdt? early 1` row names (`Cfdata::native`).
pub static PLGPIO: Typed<PlgpioDriver> = Typed::NEW;

/// `plgpio_cd`'s `cd_devs`.
static PLGPIO_UNITS: UnitTable = UnitTable::new();

impl Plgpio {
    /// `HSET1`/`HCLR1` of `GPIODIR`: the pin `bit` an output when `out`, else an input.
    fn set_dir(&self, bit: u8, out: bool) {
        let dir = self.regs.read(GPIODIR);
        self.regs
            .write(GPIODIR, if out { dir | bit } else { dir & !bit });
    }
}

/// `plgpio_match`: a node compatible with `arm,pl061`.
pub fn plgpio_match(fa: &FdtArgs) -> i32 {
    i32::from(OF_is_compatible(fa.node, b"arm,pl061"))
}

impl Driver for PlgpioDriver {
    const NAME: &'static [u8] = b"plgpio";
    const CLASS: Devclass = DV_DULL;
    type Bus = Fdt;
    type Softc = PlgpioDev;
    fn units() -> &'static UnitTable {
        &PLGPIO_UNITS
    }
    fn softc(_id: &Ident<'_>) -> PlgpioDev {
        PlgpioDev
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, fa: &FdtArgs) -> i32 {
        plgpio_match(fa)
    }
    fn attach(_parent: Option<&DevRef>, _dev: &DevRef, _sc: &PlgpioDev, fa: &FdtArgs) {
        plgpio_attach(fa);
    }
}

/// `plgpio_attach`'s mapping: the node's first `reg` through its bus, or the line the C
/// prints when there is none or it cannot be mapped.
fn plgpio_map(fa: &FdtArgs) -> Result<Mmio<Pl061>, &'static str> {
    let Some(reg) = fa.reg().first() else {
        return Err(": no registers\n");
    };
    fa.bus
        .map::<Pl061>(reg.addr, reg.size, DevCache::Device)
        .map_err(|_| ": can't map registers\n")
}

/// `plgpio_attach`: map the registers and register the controller (and its hogs).
pub fn plgpio_attach(fa: &FdtArgs) {
    let regs = match plgpio_map(fa) {
        Ok(regs) => regs,
        Err(line) => {
            printf(format_args!("{line}"));
            return;
        }
    };

    let Some(sc) = MArc::new(M_DEVBUF, M_WAITOK, Plgpio { regs }) else {
        kpanic(format_args!("plgpio_attach: out of memory"));
    };
    gpio_controller_register(plgpio_controller(fa.node, sc));

    printf(format_args!("\n"));
}

/// The controller record of the chip `sc` at `node`: its three pin functions, the chip as
/// the cookie.
fn plgpio_controller(node: i32, sc: MArc<Plgpio>) -> GpioController {
    let mut gc = GpioController::new(node, MArc::erase(sc));
    gc.gc_config_pin = Some(plgpio_config_pin);
    gc.gc_get_pin = Some(plgpio_get_pin);
    gc.gc_set_pin = Some(plgpio_set_pin);
    gc
}

/// The chip a controller's cookie names (`plgpio_attach` made it a [`Plgpio`]).
fn chip(cookie: &AnyArc) -> &Plgpio {
    match cookie.downcast_ref::<Plgpio>() {
        Some(sc) => sc,
        None => kpanic(format_args!("plgpio: a cookie that is not a PL061")),
    }
}

/// A specifier's pin (its first cell), `None` past the eight pins (the C's `pin >= 8`), and
/// its flags (the second cell).
fn pin_and_flags(cells: Cells<'_>) -> Option<(u32, u32)> {
    let pin = cells.get(0).filter(|&pin| pin < 8)?;
    Some((pin, cells.get(1).unwrap_or(0)))
}

/// `plgpio_config_pin`: input or output.
fn plgpio_config_pin(cookie: &AnyArc, cells: Cells<'_>, config: i32) {
    let Some((pin, _)) = pin_and_flags(cells) else {
        return;
    };
    chip(cookie).set_dir(1 << pin, config & GPIO_CONFIG_OUTPUT != 0);
}

/// `plgpio_get_pin`: the pin's level, inverted for an active-low pin.
fn plgpio_get_pin(cookie: &AnyArc, cells: Cells<'_>) -> i32 {
    let Some((pin, flags)) = pin_and_flags(cells) else {
        return 0;
    };
    let reg = chip(cookie).regs.read_at::<u8>(gpiodata(pin));
    pin_value(reg, flags)
}

/// `plgpio_get_pin`'s logic: `!!reg`, inverted when `flags` says active low.
fn pin_value(reg: u8, flags: u32) -> i32 {
    let val = reg != 0;
    i32::from(val != (flags & GPIO_ACTIVE_LOW != 0))
}

/// `plgpio_set_pin`: drive the pin, inverted for an active-low pin.
fn plgpio_set_pin(cookie: &AnyArc, cells: Cells<'_>, val: i32) {
    let Some((pin, flags)) = pin_and_flags(cells) else {
        return;
    };
    let high = (val != 0) != (flags & GPIO_ACTIVE_LOW != 0);
    chip(cookie)
        .regs
        .write_at::<u8>(gpiodata(pin), if high { 1 << pin } else { 0 });
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The PL061 is a page of host memory mapped with `km::map_device`: a register reads back
    // what was last written, and a test writes the "hardware's" input levels itself. The
    // controller is registered with `ofw_gpio` under a phandle of its own (the registry is
    // the process's).

    use std::boxed::Box;
    use std::sync::MutexGuard;
    use std::vec::Vec;

    use sysdefs::base::types::Paddr;

    use super::*;
    use crate::dev::arm64::fdt::FdtBus;
    use crate::dev::ofw::fdt::OF_finddevice;
    use crate::dev::ofw::fdt::testfdt::{FdtBuilder, install};
    use crate::dev::ofw::ofw_gpio::{
        GPIO_CONFIG_INPUT, gpio_controller_config_pin, gpio_controller_get_pin,
        gpio_controller_set_pin,
    };
    use crate::testutil;

    const PAGE: usize = 4096;

    fn device_frame() -> Paddr {
        #[repr(C, align(4096))]
        struct DevPage([u8; PAGE]);
        let p = Box::into_raw(Box::new(DevPage([0; PAGE])));
        Paddr::new(p.expose_provenance())
    }

    fn setup() -> MutexGuard<'static, ()> {
        let g = testutil::pages_install(4 << 20);
        testutil::kernel_maps_install();
        g
    }

    fn regs() -> Mmio<Pl061> {
        crate::vm::km::map_device(device_frame(), PAGE, DevCache::Device).unwrap()
    }

    /// A pin entry of the controller `ph`: its phandle, the pin and the flags, big-endian.
    fn entry(ph: u32, pin: u32, flags: u32) -> Vec<u8> {
        [ph, pin, flags]
            .iter()
            .flat_map(|c| c.to_be_bytes())
            .collect()
    }

    #[test]
    fn pins_through_the_registry_drive_the_pl061_s_registers() {
        // Memory first, then the tree: the order the other tree tests take the two locks in.
        let _g = setup();
        let mut b = FdtBuilder::new();
        b.begin(b"");
        b.prop_cells(b"#address-cells", &[2]);
        b.prop_cells(b"#size-cells", &[2]);
        b.begin(b"pl061@9030000");
        b.prop(b"compatible", b"arm,pl061\0arm,primecell\0");
        b.prop_cells(b"phandle", &[0xb100]);
        b.prop_cells(b"#gpio-cells", &[2]);
        b.end();
        b.end();
        let _t = install(b.finish());
        let node = OF_finddevice(b"/pl061@9030000");
        let fa = FdtArgs::of_node(node, &FdtBus::root(), 2, 2);
        assert_eq!(plgpio_match(&fa), 1);
        assert_eq!(plgpio_map(&fa).err(), Some(": no registers\n"));

        testutil::install();
        let chip = MArc::new(M_DEVBUF, M_WAITOK, Plgpio { regs: regs() }).unwrap();
        gpio_controller_register(plgpio_controller(node, chip.clone()));

        // Direction: output sets the pin's bit, input clears it, other bits kept.
        let e3 = entry(0xb100, 3, 0);
        let e5 = entry(0xb100, 5, 0);
        gpio_controller_config_pin(Cells::of(&e3), GPIO_CONFIG_OUTPUT);
        gpio_controller_config_pin(Cells::of(&e5), GPIO_CONFIG_OUTPUT);
        assert_eq!(chip.regs.read(GPIODIR), 0x28);
        gpio_controller_config_pin(Cells::of(&e3), GPIO_CONFIG_INPUT);
        assert_eq!(chip.regs.read(GPIODIR), 0x20);

        // Levels: the data word at the pin's mask, inverted for an active-low pin.
        assert_eq!(gpio_controller_get_pin(Cells::of(&e3)), 0);
        chip.regs.write_at::<u8>(gpiodata(3), 1 << 3);
        assert_eq!(gpio_controller_get_pin(Cells::of(&e3)), 1);
        let e3low = entry(0xb100, 3, GPIO_ACTIVE_LOW);
        assert_eq!(gpio_controller_get_pin(Cells::of(&e3low)), 0);

        // Driving: the pin's bit or zero at its mask, inverted for an active-low pin.
        gpio_controller_set_pin(Cells::of(&e5), 1);
        assert_eq!(chip.regs.read_at::<u8>(gpiodata(5)), 1 << 5);
        let e5low = entry(0xb100, 5, GPIO_ACTIVE_LOW);
        gpio_controller_set_pin(Cells::of(&e5low), 1);
        assert_eq!(chip.regs.read_at::<u8>(gpiodata(5)), 0);
        gpio_controller_set_pin(Cells::of(&e5low), 0);
        assert_eq!(chip.regs.read_at::<u8>(gpiodata(5)), 1 << 5);

        // Past the eight pins: nothing configured, driven or read.
        let e8 = entry(0xb100, 8, 0);
        gpio_controller_config_pin(Cells::of(&e8), GPIO_CONFIG_OUTPUT);
        gpio_controller_set_pin(Cells::of(&e8), 1);
        assert_eq!(chip.regs.read(GPIODIR), 0x20);
        assert_eq!(gpio_controller_get_pin(Cells::of(&e8)), 0);
    }

    #[test]
    fn the_level_is_inverted_for_an_active_low_pin() {
        for (reg, flags, want) in [
            (0u8, 0, 0),
            (0x08, 0, 1),
            (0, GPIO_ACTIVE_LOW, 1),
            (0x80, GPIO_ACTIVE_LOW, 0),
        ] {
            assert_eq!(pin_value(reg, flags), want, "reg {reg:#x} flags {flags}");
        }
        let cells = [0u32, 9].map(u32::to_be_bytes).concat();
        assert_eq!(pin_and_flags(Cells::of(&cells)), Some((0, 9)));
        let one = 7u32.to_be_bytes();
        assert_eq!(pin_and_flags(Cells::of(&one)), Some((7, 0)));
        assert_eq!(pin_and_flags(Cells::of(&[])), None);
        assert_eq!(Pl061::SIZE, 0x401);
    }
}
/* </TESTS> */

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
/*
 * Copyright (c) 2016, 2019 Mark Kettenis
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
//! The device tree's GPIO controllers in the kernel: `dev/ofw/ofw_gpio.h` (the flags,
//! `struct gpio_controller`) and `dev/ofw/ofw_gpio.c` (the registry the `gpios` properties
//! are resolved through).
//!
//! Upstream: sys/dev/ofw/ofw_gpio.h @ 3ce1f3f79392
//! Upstream: sys/dev/ofw/ofw_gpio.c @ 3ce1f3f79392
//! LZ: sys/dev/ofw/ofw_gpio.rs@e8249449d905
//!
//! A controller driver (plgpio(4), `kernel::dev::fdt::plgpio`) registers itself
//! ([`gpio_controller_register`]: its node, its counted handle and the functions it
//! implements); a consumer (gpiokeys(4)) passes a `gpios` entry, whose first cell is the
//! controller's phandle, and the controller gets the cells after it
//! ([`gpio_controller_config_pin`], [`gpio_controller_get_pin`], [`gpio_controller_set_pin`],
//! [`gpio_controller_intr_establish`]). A registration also sets up the controller's GPIO
//! hogs, the children of its node that fix a pin as an input or an output. Built with the
//! C's `fdt` option, whose interrupt handles are arm64's (the module is declared under
//! `target_arch = "aarch64"`).
//!
//! ## Deviations
//! - Fixed (C, bug 1710): the hog loop steps by the controller's `#gpio-cells` and so never
//!   ends for a controller with none (`ofw_gpio.c:72-79`), and hands the controller a last
//!   tuple shorter than its cells, which it reads past the property's end. Here a controller
//!   with no cells has no hog set up, and a partial tuple at the end is not a pin. A
//!   controller without `gc_config_pin` or `gc_set_pin` is not called, where the C calls the
//!   NULL member for a hog (`:75`, `:77`).
//! - Fixed (C, bug 1711): the readers take `cells[0]` and hand the controller `&cells[1]`
//!   whatever the property's length (`ofw_gpio.c:91-160`). Here an empty entry names no
//!   controller, and an entry shorter than its controller's `#gpio-cells` is no pin: nothing
//!   is configured or driven, and it reads 0. The controller gets exactly its cells
//!   ([`Cells`], read in place, big-endian).
//!
//! ## Redesign
//! - `struct gpio_controller` (a node, a `void *` cookie, four function pointers and a
//!   `LIST_ENTRY`, embedded in the controller's softc; LZ: `Cell`s of each, the cookie a raw
//!   pointer, `unsafe` to link it and to cast it back) -> [`GpioController`], handed to
//!   [`gpio_controller_register`] by value and leaked once into a `hal::ds::list::List`
//!   ([`MBox::leak`], `&'static`, atomic links: the C's unlocked list, which controllers fill
//!   while autoconfiguring and readers only walk), the cookie the controller's counted handle
//!   ([`AnyArc`], named back by its type), each function an `Option<fn>` (the C's NULL
//!   member): not a trait (decision 46, docs/ZERO_UNSAFE.md 0.11), as its siblings
//!   `ClockDevice`, `ResetDevice` and `struct pinctrl`: the C tests each member for NULL and
//!   plgpio(4) leaves one NULL. `LIST_INSERT_HEAD` and `LIST_FOREACH` keep the C's order and
//!   cost (the newest registration of a phandle first, O(1) a step).
//! - The `uint32_t *` cells -> [`Cells`] (`ofw_clock`'s, the property read in place in the
//!   device tree, no copy): the hogs' `gpios` are walked where they lie, not copied into an
//!   `M_TEMP` block (so no sleep: the C's `M_WAITOK`), and `gpio_controller_next_pin` is a
//!   cursor over the same cells, O(1) a step.
//! - `gc_intr_establish`'s `struct cpu_info *` and `int (*)(void *), void *` -> the CPU's
//!   index and the kernel's [`IntrHandler`]; it returns the controller's [`IntrHandle`] (the C's
//!   `void *`), which [`gpio_controller_intr_disestablish`] takes by value: no `unsafe fn` left.

use hal::ds::list::{List, ListEntry};
use hal::mem::malloc::{M_WAITOK, MBox};
use hal::mem::pool::AnyArc;

use crate::assert::kpanic;
use crate::dev::arm64::intr::{IntrHandle, arm_intr_disestablish_fdt};
use crate::dev::device::M_DEVBUF;
use crate::dev::intr::IntrHandler;
use crate::dev::ofw::fdt::{
    OF_child, OF_getpropint, OF_getproplen, OF_peer, fdt_node_property, of_fdt_node,
};
pub use crate::dev::ofw::ofw_clock::Cells;

/// `GPIO_ACTIVE_HIGH`.
#[allow(clippy::identity_op)] // the C's `(0 << 0)`, beside its bit's other value
pub const GPIO_ACTIVE_HIGH: u32 = 0 << 0;
/// `GPIO_ACTIVE_LOW`.
pub const GPIO_ACTIVE_LOW: u32 = 1 << 0;
/// `GPIO_PUSH_PULL`.
pub const GPIO_PUSH_PULL: u32 = 0 << 1;
/// `GPIO_SINGLE_ENDED`.
pub const GPIO_SINGLE_ENDED: u32 = 1 << 1;
/// `GPIO_LINE_OPEN_SOURCE`.
pub const GPIO_LINE_OPEN_SOURCE: u32 = 0 << 2;
/// `GPIO_LINE_OPEN_DRAIN`.
pub const GPIO_LINE_OPEN_DRAIN: u32 = 1 << 2;

/// `GPIO_OPEN_DRAIN`.
pub const GPIO_OPEN_DRAIN: u32 = GPIO_SINGLE_ENDED | GPIO_LINE_OPEN_DRAIN;
/// `GPIO_OPEN_SOURCE`.
pub const GPIO_OPEN_SOURCE: u32 = GPIO_SINGLE_ENDED | GPIO_LINE_OPEN_SOURCE;

/// `GPIO_CONFIG_INPUT`.
pub const GPIO_CONFIG_INPUT: i32 = 0x0000;
/// `GPIO_CONFIG_OUTPUT`.
pub const GPIO_CONFIG_OUTPUT: i32 = 0x0001;
/// `GPIO_CONFIG_PULL_UP`.
pub const GPIO_CONFIG_PULL_UP: i32 = 0x0010;
/// `GPIO_CONFIG_PULL_DOWN`.
pub const GPIO_CONFIG_PULL_DOWN: i32 = 0x0020;
/// `GPIO_CONFIG_MD0`.
pub const GPIO_CONFIG_MD0: i32 = 0x1000;
/// `GPIO_CONFIG_MD1`.
pub const GPIO_CONFIG_MD1: i32 = 0x2000;
/// `GPIO_CONFIG_MD2`.
pub const GPIO_CONFIG_MD2: i32 = 0x4000;
/// `GPIO_CONFIG_MD3`.
pub const GPIO_CONFIG_MD3: i32 = 0x8000;

/// `gc_config_pin`: configure the pin the specifier names (`GPIO_CONFIG_*`).
pub type GpioConfigPinFn = fn(&AnyArc, Cells<'_>, i32);
/// `gc_get_pin`: the level of the pin the specifier names (1 active, 0 not).
pub type GpioGetPinFn = fn(&AnyArc, Cells<'_>) -> i32;
/// `gc_set_pin`: drive the pin the specifier names active (non-zero) or not.
pub type GpioSetPinFn = fn(&AnyArc, Cells<'_>, i32);
/// `gc_intr_establish`: `handler` on the interrupt of the pin the specifier names, at `ipl`,
/// on CPU `cpu` (`None`: the controller's choice), named `name`; `None` when it cannot.
pub type GpioIntrEstablishFn =
    fn(&AnyArc, Cells<'_>, i32, Option<usize>, IntrHandler, &'static str) -> Option<IntrHandle>;

/// `struct gpio_controller`: a GPIO controller, as its driver registers it.
pub struct GpioController {
    /// `gc_node`: the controller's node.
    pub gc_node: i32,
    /// `gc_cookie`: the controller's counted handle, its functions' first argument.
    pub gc_cookie: AnyArc,
    /// `gc_config_pin`.
    pub gc_config_pin: Option<GpioConfigPinFn>,
    /// `gc_get_pin`.
    pub gc_get_pin: Option<GpioGetPinFn>,
    /// `gc_set_pin`.
    pub gc_set_pin: Option<GpioSetPinFn>,
    /// `gc_intr_establish`.
    pub gc_intr_establish: Option<GpioIntrEstablishFn>,

    /// `gc_list`.
    gc_list: ListEntry<GpioController>,
    /// `gc_phandle`: the node's `phandle`, written by [`gpio_controller_register`].
    pub gc_phandle: u32,
    /// `gc_cells`: the node's `#gpio-cells`, written by [`gpio_controller_register`].
    pub gc_cells: u32,
}

impl GpioController {
    /// A controller at `node` with the handle `cookie` and no function yet (the C's softc
    /// member before the driver fills it).
    pub fn new(node: i32, cookie: AnyArc) -> Self {
        Self {
            gc_node: node,
            gc_cookie: cookie,
            gc_config_pin: None,
            gc_get_pin: None,
            gc_set_pin: None,
            gc_intr_establish: None,
            gc_list: ListEntry::new(),
            gc_phandle: 0,
            gc_cells: 0,
        }
    }
}

hal::list_adapter!(
    /// `LIST_HEAD(, gpio_controller)` through `gc_list`.
    GpioControllerList: GpioController, gc_list
);

/// `gpio_controllers`.
static GPIO_CONTROLLERS: List<GpioControllerList> = List::new();

/// `gpio_controller_register`: the controller `gc` takes its node's `#gpio-cells` and
/// `phandle` and joins the list unless the node has no phandle (then it is dropped, its count
/// of the cookie with it: the C leaves its softc member unlinked); then its GPIO hogs are set
/// up.
pub fn gpio_controller_register(mut gc: GpioController) {
    gc.gc_cells = OF_getpropint(gc.gc_node, b"#gpio-cells", 2);
    gc.gc_phandle = OF_getpropint(gc.gc_node, b"phandle", 0);
    if gc.gc_phandle == 0 {
        return;
    }

    let Some(gc) = MBox::new(M_DEVBUF, M_WAITOK, gc) else {
        kpanic(format_args!("gpio_controller_register: out of memory"));
    };
    let gc: &'static GpioController = MBox::leak(gc);
    GPIO_CONTROLLERS.insert_head(gc);

    /* Process GPIO hogs. */
    let mut child = OF_child(gc.gc_node);
    while child != 0 {
        gpio_hog(gc, child);
        child = OF_peer(child);
    }
}

/// One child of [`gpio_controller_register`]'s loop: a GPIO hog's pins set up as it says.
fn gpio_hog(gc: &GpioController, child: i32) {
    if OF_getproplen(child, b"gpio-hog") != 0 {
        return;
    }

    let Some(gpios) = fdt_node_property(of_fdt_node(child), b"gpios")
        .filter(|p| !p.is_empty())
        .map(Cells::of)
    else {
        return;
    };

    /*
     * These need to be processed in the order prescribed
     * by the device tree binding.  First match wins.
     */
    let (config, active) = if OF_getproplen(child, b"input") == 0 {
        (GPIO_CONFIG_INPUT, 0)
    } else if OF_getproplen(child, b"output-low") == 0 {
        (GPIO_CONFIG_OUTPUT, 0)
    } else if OF_getproplen(child, b"output-high") == 0 {
        (GPIO_CONFIG_OUTPUT, 1)
    } else {
        return;
    };

    // Whole tuples of the controller's cells, none for a controller without cells (bug 1710).
    let ncells = gc.gc_cells as usize;
    if ncells == 0 {
        return;
    }
    let mut rest = Some(gpios);
    while let Some(gpio) = rest.and_then(|r| r.first(ncells)) {
        if let Some(config_pin) = gc.gc_config_pin {
            config_pin(&gc.gc_cookie, gpio, config);
        }
        if config & GPIO_CONFIG_OUTPUT != 0
            && let Some(set_pin) = gc.gc_set_pin
        {
            set_pin(&gc.gc_cookie, gpio, active);
        }
        rest = rest.and_then(|r| r.skip(ncells));
    }
}

/// The registered controller whose phandle is `phandle` (`LIST_FOREACH`, the newest first).
fn gpio_controller(phandle: u32) -> Option<&'static GpioController> {
    GPIO_CONTROLLERS.iter().find(|gc| gc.gc_phandle == phandle)
}

/// The controller of the pin entry `cells` (its phandle first) and the pin's specifier, the
/// controller's `#gpio-cells` cells after the phandle; `None` for an empty entry, an unknown
/// phandle or an entry too short for its controller (bug 1711).
fn gpio_pin(cells: Cells<'_>) -> Option<(&'static GpioController, Cells<'_>)> {
    let gc = gpio_controller(cells.get(0)?)?;
    let spec = cells.skip(1)?.first(gc.gc_cells as usize)?;
    Some((gc, spec))
}

/// `gpio_controller_config_pin`: configure the pin `cells` names (`GPIO_CONFIG_*`), if its
/// controller can.
pub fn gpio_controller_config_pin(cells: Cells<'_>, config: i32) {
    if let Some((gc, spec)) = gpio_pin(cells)
        && let Some(config_pin) = gc.gc_config_pin
    {
        config_pin(&gc.gc_cookie, spec, config);
    }
}

/// `gpio_controller_get_pin`: the level of the pin `cells` names, 0 when its controller
/// cannot read it.
pub fn gpio_controller_get_pin(cells: Cells<'_>) -> i32 {
    let mut val = 0;

    if let Some((gc, spec)) = gpio_pin(cells)
        && let Some(get_pin) = gc.gc_get_pin
    {
        val = get_pin(&gc.gc_cookie, spec);
    }

    val
}

/// `gpio_controller_set_pin`: drive the pin `cells` names, if its controller can.
pub fn gpio_controller_set_pin(cells: Cells<'_>, val: i32) {
    if let Some((gc, spec)) = gpio_pin(cells)
        && let Some(set_pin) = gc.gc_set_pin
    {
        set_pin(&gc.gc_cookie, spec, val);
    }
}

/// `gpio_controller_next_pin`: the entry after the one `cells` starts with (past its
/// controller's cells; empty at the property's end), `None` for an unknown controller (the C's
/// NULL).
pub fn gpio_controller_next_pin(cells: Cells<'_>) -> Option<Cells<'_>> {
    let gc = gpio_controller(cells.get(0)?)?;
    let past = (gc.gc_cells as usize).saturating_add(1);
    Some(cells.skip(past).unwrap_or(Cells::of(&[])))
}

/// `gpio_controller_intr_establish`: `handler` on the interrupt of the pin `cells` names, at
/// `ipl`, on CPU `cpu` (`None`: any), named `name`; `None` when its controller has no
/// interrupts (plgpio(4)) or cannot.
pub fn gpio_controller_intr_establish(
    cells: Cells<'_>,
    ipl: i32,
    cpu: Option<usize>,
    handler: IntrHandler,
    name: &'static str,
) -> Option<IntrHandle> {
    let (gc, spec) = gpio_pin(cells)?;
    let establish = gc.gc_intr_establish?;
    establish(&gc.gc_cookie, spec, ipl, cpu, handler, name)
}

/// `gpio_controller_intr_disestablish`: the handler `ih` taken off through its controller
/// (`fdt_intr_disestablish`).
pub fn gpio_controller_intr_disestablish(ih: IntrHandle) {
    arm_intr_disestablish_fdt(ih);
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The registry over a tree with two controllers (two cells, and none) and their hogs, and
    // a fake controller that records what it was asked. The registry is the process's, so
    // each test's controller has a phandle of its own (as `ofw_clock`'s tests).

    use std::sync::Mutex;
    use std::vec::Vec;
    use std::{assert, assert_eq, vec};

    use hal::mem::malloc::{M_NOWAIT, MArc};

    use super::*;
    use crate::dev::ofw::fdt::OF_finddevice;
    use crate::dev::ofw::fdt::testfdt::{FdtBuilder, install};
    use crate::testutil;

    /// A controller's softc: what it was asked, in order, and the pins that read 1.
    #[derive(Default)]
    struct Controller {
        calls: Mutex<Vec<(&'static str, Vec<u32>, i32)>>,
    }

    impl Controller {
        fn record(&self, what: &'static str, spec: Cells<'_>, arg: i32) {
            let cells = (0..spec.len()).filter_map(|i| spec.get(i)).collect();
            self.calls.lock().unwrap().push((what, cells, arg));
        }
        fn calls(&self) -> Vec<(&'static str, Vec<u32>, i32)> {
            core::mem::take(&mut *self.calls.lock().unwrap())
        }
    }

    fn ctl(cookie: &AnyArc) -> &Controller {
        cookie.downcast_ref::<Controller>().unwrap()
    }

    fn config(cookie: &AnyArc, spec: Cells<'_>, config: i32) {
        ctl(cookie).record("config", spec, config);
    }
    /// Pin 3 reads active, every other pin not.
    fn get(cookie: &AnyArc, spec: Cells<'_>) -> i32 {
        ctl(cookie).record("get", spec, 0);
        i32::from(spec.get(0) == Some(3))
    }
    fn set(cookie: &AnyArc, spec: Cells<'_>, val: i32) {
        ctl(cookie).record("set", spec, val);
    }

    fn controller() -> (MArc<Controller>, AnyArc) {
        testutil::install();
        let c = MArc::new(M_DEVBUF, M_NOWAIT, Controller::default()).unwrap();
        let cookie = MArc::erase(c.clone());
        (c, cookie)
    }

    /// The tree: `/gpio` with phandle `ph` and two cells, its hogs, and `/flat` with phandle
    /// `ph + 1` and no cells, with a hog.
    fn tree(ph: u32) -> Vec<u8> {
        let mut b = FdtBuilder::new();
        b.begin(b"");
        b.begin(b"gpio");
        b.prop(b"compatible", b"arm,pl061\0");
        b.prop_cells(b"#gpio-cells", &[2]);
        b.prop_cells(b"phandle", &[ph]);
        // Two output-high pins, then a partial tuple (bug 1710).
        b.begin(b"hog-a");
        b.prop(b"gpio-hog", b"");
        b.prop_cells(b"gpios", &[4, GPIO_ACTIVE_HIGH, 5, GPIO_ACTIVE_LOW, 6]);
        b.prop(b"output-high", b"");
        b.end();
        // "input" wins over "output-low".
        b.begin(b"hog-b");
        b.prop(b"gpio-hog", b"");
        b.prop_cells(b"gpios", &[1, 0]);
        b.prop(b"output-low", b"");
        b.prop(b"input", b"");
        b.end();
        // Not a hog; a hog without a mode; a hog without pins.
        b.begin(b"other");
        b.prop_cells(b"gpios", &[2, 0]);
        b.prop(b"input", b"");
        b.end();
        b.begin(b"nomode");
        b.prop(b"gpio-hog", b"");
        b.prop_cells(b"gpios", &[2, 0]);
        b.end();
        b.begin(b"nopins");
        b.prop(b"gpio-hog", b"");
        b.prop(b"gpios", b"");
        b.prop(b"output-low", b"");
        b.end();
        b.end();
        b.begin(b"flat");
        b.prop_cells(b"#gpio-cells", &[0]);
        b.prop_cells(b"phandle", &[ph + 1]);
        b.begin(b"hog");
        b.prop(b"gpio-hog", b"");
        b.prop_cells(b"gpios", &[7]);
        b.prop(b"output-low", b"");
        b.end();
        b.end();
        b.begin(b"nophandle");
        b.prop_cells(b"#gpio-cells", &[2]);
        b.end();
        b.end();
        b.finish()
    }

    /// Registers the controller at `path` with every function but the interrupt's.
    fn register(path: &[u8], cookie: &AnyArc) {
        let mut gc = GpioController::new(OF_finddevice(path), cookie.clone());
        gc.gc_config_pin = Some(config);
        gc.gc_get_pin = Some(get);
        gc.gc_set_pin = Some(set);
        gpio_controller_register(gc);
    }

    /// Big-endian bytes of `cells`, as a property holds them.
    fn be(cells: &[u32]) -> Vec<u8> {
        cells.iter().flat_map(|c| c.to_be_bytes()).collect()
    }

    #[test]
    fn registration_sets_up_the_hogs_in_whole_tuples() {
        let (c, cookie) = controller();
        let _t = install(tree(0xa100));
        register(b"/gpio", &cookie);
        assert_eq!(
            c.calls(),
            [
                ("config", vec![4, GPIO_ACTIVE_HIGH], GPIO_CONFIG_OUTPUT),
                ("set", vec![4, GPIO_ACTIVE_HIGH], 1),
                ("config", vec![5, GPIO_ACTIVE_LOW], GPIO_CONFIG_OUTPUT),
                ("set", vec![5, GPIO_ACTIVE_LOW], 1),
                ("config", vec![1, 0], GPIO_CONFIG_INPUT),
            ]
        );
        let gc = gpio_controller(0xa100).unwrap();
        assert_eq!((gc.gc_cells, gc.gc_node), (2, OF_finddevice(b"/gpio")));

        // No cells: registered, but no hog is set up (the C's loop never ends).
        register(b"/flat", &cookie);
        assert!(c.calls().is_empty());
        assert_eq!(gpio_controller(0xa101).map(|gc| gc.gc_cells), Some(0));

        // No phandle, no registration.
        register(b"/nophandle", &cookie);
        assert!(GPIO_CONTROLLERS.iter().all(|gc| gc.gc_phandle != 0));
    }

    #[test]
    fn the_readers_dispatch_by_phandle_to_the_pin_s_cells() {
        let (c, cookie) = controller();
        let _t = install(tree(0xa200));
        register(b"/gpio", &cookie);
        let _ = c.calls();

        // <&gpio 3 0>, <&gpio 5 1>: two pins of the controller.
        let gpios = be(&[0xa200, 3, GPIO_ACTIVE_HIGH, 0xa200, 5, GPIO_ACTIVE_LOW]);
        let first = Cells::of(&gpios);
        gpio_controller_config_pin(first, GPIO_CONFIG_INPUT);
        assert_eq!(gpio_controller_get_pin(first), 1);
        let next = gpio_controller_next_pin(first).unwrap();
        assert_eq!(next, Cells::of(&gpios[12..]));
        gpio_controller_set_pin(next, 1);
        assert_eq!(gpio_controller_get_pin(next), 0);
        assert_eq!(gpio_controller_next_pin(next), Some(Cells::of(&[])));
        assert_eq!(
            c.calls(),
            [
                ("config", vec![3, GPIO_ACTIVE_HIGH], GPIO_CONFIG_INPUT),
                ("get", vec![3, GPIO_ACTIVE_HIGH], 0),
                ("set", vec![5, GPIO_ACTIVE_LOW], 1),
                ("get", vec![5, GPIO_ACTIVE_LOW], 0),
            ]
        );
    }

    #[test]
    fn a_short_empty_or_unknown_entry_is_no_pin() {
        let (c, cookie) = controller();
        let _t = install(tree(0xa300));
        register(b"/gpio", &cookie);
        let _ = c.calls();

        // Shorter than the controller's two cells (bug 1711): nothing asked, reads 0.
        let short = be(&[0xa300, 3]);
        gpio_controller_config_pin(Cells::of(&short), GPIO_CONFIG_OUTPUT);
        gpio_controller_set_pin(Cells::of(&short), 1);
        assert_eq!(gpio_controller_get_pin(Cells::of(&short)), 0);
        // Its next entry is past the end: none.
        assert_eq!(
            gpio_controller_next_pin(Cells::of(&short)),
            Some(Cells::of(&[]))
        );
        // Empty, and an unknown phandle: nothing, 0, NULL.
        assert_eq!(gpio_controller_get_pin(Cells::of(&[])), 0);
        assert_eq!(gpio_controller_next_pin(Cells::of(&[])), None);
        let unknown = be(&[0xa3ff, 3, 0]);
        assert_eq!(gpio_controller_get_pin(Cells::of(&unknown)), 0);
        assert_eq!(gpio_controller_next_pin(Cells::of(&unknown)), None);
        assert!(c.calls().is_empty());

        // The controller has no interrupts: NULL.
        fn handler(_: &AnyArc, _: &hal::cpu::intr::InIrq) -> i32 {
            1
        }
        let gpios = be(&[0xa300, 3, 0]);
        assert!(
            gpio_controller_intr_establish(
                Cells::of(&gpios),
                0,
                None,
                IntrHandler::Shared(handler, cookie.clone()),
                "t"
            )
            .is_none()
        );
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        let defs = crate::reftest::defines("sys/dev/ofw/ofw_gpio.h");
        crate::reftest::assert_defines!(defs;
            GPIO_ACTIVE_HIGH, GPIO_ACTIVE_LOW, GPIO_PUSH_PULL, GPIO_SINGLE_ENDED,
            GPIO_LINE_OPEN_SOURCE, GPIO_LINE_OPEN_DRAIN, GPIO_CONFIG_INPUT, GPIO_CONFIG_OUTPUT,
            GPIO_CONFIG_PULL_UP, GPIO_CONFIG_PULL_DOWN, GPIO_CONFIG_MD0, GPIO_CONFIG_MD1,
            GPIO_CONFIG_MD2, GPIO_CONFIG_MD3,
        );
    }
}
/* </TESTS> */

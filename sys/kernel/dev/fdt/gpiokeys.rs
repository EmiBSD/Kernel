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
 * Copyright (c) 2021 Klemens Nanni <kn@openbsd.org>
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
//! Keys and switches wired to GPIO pins in the kernel, gpiokeys(4): `dev/fdt/gpiokeys.c`.
//!
//! Upstream: sys/dev/fdt/gpiokeys.c @ 3ce1f3f79392
//! LZ: sys/dev/fdt/gpiokeys.rs@e8249449d905
//!
//! A `gpio-keys` (or `gpio-keys-polled`) node lists keys by their Linux input codes: the lid
//! switch becomes an indicator sensor that follows `machdep.lidaction`, the power key calls
//! `powerbutton_event` on release. A key whose controller gives it no interrupt is polled
//! once a second by the sensor task, through `gpiokeys_update_key`, which only acts on the
//! lid switch. QEMU's `virt` has a `gpio-keys` node with the power key on its PL061, whose
//! driver (plgpio(4)) has no interrupts: the key is polled and QEMU's `system_powerdown`
//! does nothing, exactly as on OpenBSD 8.0 on the same machine (`cargo xtask diff-openbsd
//! powerbtn`, M16f; `smoke-powerbtn`).
//!
//! ## Deviations
//! - `option SUSPEND` (arm64 GENERIC) waits for `kern/subr_suspend.c`: `cpu_suspended`
//!   reads as 0, and `device_register_wakeup` and `request_sleep(SLEEP_SUSPEND)` are
//!   visible stubs (`unported!`). Neither is reached on QEMU (no interrupt, no lid).
//! - A polled power key is registered with `gpiokeys_update_key`, which acts on the lid
//!   switch alone, so it never powers the machine down (OPENBSD_BUGS, bug 412,
//!   kept: the C's behaviour, which `smoke-powerbtn` and `diff-openbsd powerbtn` assert).
//! - The device's state ([`GpiokeysCore`]) is leaked once per attach (`MBox::leak`), as the
//!   C's softc and `malloc`ed keys are never freed (no detach).
//!
//! ## Redesign
//! - `gpiokeys_ca`/`gpiokeys_cd` -> [`GpiokeysDriver`], a [`Driver`] on the [`Fdt`] bus
//!   (decision 45) handed the bus's [`FdtArgs`], generic over the process glue for the power
//!   button's signal to init (`kernel::base::reboot::powerbutton_event`), which it hands to
//!   [`gpiokeys_attach`] as a plain function; `cfdata[]`'s row 50 names it over the kernel's own glue.
//! - `struct gpiokeys_softc` (LZ: `#[repr(C)]` with `Cell`s, an intrusive `SLIST` of leaked
//!   `Box`es, a raw softc cast in the attach) -> [`GpiokeysCore`], leaked once, after the
//!   keys are read: the sensor device, the name the handlers are established under and the
//!   keys, counted ([`MArc`]) in one array in the tree's order; the C's `SLIST_INSERT_HEAD`
//!   order (the newest first) is the array walked backwards. The lid switch's sensor is
//!   attached once the core holds the keys (the C attaches it while it reads them: nothing
//!   sees a sensor before `sensordev_install`, so nothing changes). The device's softc is
//!   empty ([`GpiokeysDev`]).
//! - `struct gpiokeys_key`: `key_func` (a function pointer, `NULL` for an unknown key) ->
//!   `Option<`[`KeyFunc`]`>`; `key_pin` (a `malloc`ed copy of `gpios`) -> `ofw_gpio`'s
//!   [`Cells`] read in place from the device tree; the label is read in place too (no
//!   `M_TEMP` copy); `key_ih` is the attach's local (nothing else reads it); `key_state` an
//!   atomic (the interrupt and the sensor task may both touch a key); each key holds the
//!   power-button event the attach was given (`event`), so its interrupt handler is one
//!   function whatever the glue.
//! - The `void *` callbacks (`gpiokeys_intr`, `gpiokeys_update_key` as a sensor task) ->
//!   the kernel's [`IntrHandler::Shared`] and `sensor_task_register_shared` over the key's
//!   counted handle, named back by its type (LZ: the word form of `sensor_task_register`
//!   and three `unsafe` casts; the word form is gone with its last caller).
//! - `extern int lid_action` and `simplefb_burn_hook` -> the kernel's
//!   `kernel::base::sysctl::LID_ACTION` and `kernel::dev::fdt::simplefb::simplefb_burn`.

use core::marker::PhantomData;
use core::pin::Pin;
use core::sync::atomic::{AtomicI32, Ordering};

use hal::cpu::intr::{IPL_BIO, IPL_WAKEUP, InIrq};
use hal::ds::pin::project;
use hal::mem::malloc::{M_WAITOK, MArc, MArray, MBox};
use hal::mem::pool::AnyArc;
use sysdefs::dev::sensors::SENSOR_INDICATOR;

use crate::assert::kpanic;
use crate::base::prf::{Str, printf, unported};
use crate::base::reboot::powerbutton_event;
use crate::base::sysctl::LID_ACTION;
use crate::dev::device::{DV_DULL, DevRef, Devclass, Driver, Ident, M_DEVBUF, Match, UnitTable};
use crate::dev::fdt::simplefb::simplefb_burn;
use crate::dev::intr::IntrHandler;
use crate::dev::machine::fdt::{Fdt, FdtArgs};
use crate::dev::ofw::fdt::{
    OF_child, OF_getpropint, OF_is_compatible, OF_peer, fdt_node_property, of_fdt_node,
};
use crate::dev::ofw::ofw_gpio::{
    Cells, GPIO_CONFIG_INPUT, gpio_controller_config_pin, gpio_controller_get_pin,
    gpio_controller_intr_establish,
};
use crate::dev::ofw::ofw_pinctrl::pinctrl_byname;
use crate::dev::sensors::{
    Ksensor, Ksensordev, sensor_attach_pin, sensor_task_register_shared, sensordev_install_pin,
};
use crate::proc::ProcGlue;

/*
 * Defines from Linux, see:
 *	Documentation/input/event-codes.rst
 *	include/dt-bindings/input/linux-event-codes.h
 */
/// `GPIOKEYS_EV_KEY` (`enum gpiokeys_event_type`).
pub const GPIOKEYS_EV_KEY: u32 = 1;
/// `GPIOKEYS_EV_SW`.
pub const GPIOKEYS_EV_SW: u32 = 5;

/// `GPIOKEYS_SW_LID` (`enum gpiokeys_switch_event`): set = lid closed.
pub const GPIOKEYS_SW_LID: u32 = 0;

/// `GPIOKEYS_KEY_POWER` (`enum gpiokeys_key_event`).
pub const GPIOKEYS_KEY_POWER: u32 = 116;

/// `key_func`: what a key's interrupt runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyFunc {
    /// `gpiokeys_update_key`: the lid switch's state.
    Update,
    /// `gpiokeys_power_button`: a release is a power-button event.
    PowerButton,
}

/// `struct gpiokeys_key`.
pub struct Key {
    /// `key_pin`: the `gpios` property's cells, in place.
    pin: Cells<'static>,
    /// `key_input_type`.
    input_type: u32,
    /// `key_code`.
    code: u32,
    /// `key_state`: the power key's last level.
    state: AtomicI32,
    /// `key_sensor`: the lid switch's indicator.
    sensor: Ksensor,
    /// `key_func`: `None` for a key the driver does not handle.
    func: Option<KeyFunc>,
    /// `key_wakeup`: the key may wake the machine from suspend.
    wakeup: bool,
    /// What a release of the power key calls: `powerbutton_event` for the glue.
    event: fn(),
}

/// `struct gpiokeys_softc`, leaked once per attach.
pub struct GpiokeysCore {
    /// `sc_sensordev`.
    sensordev: Ksensordev,
    /// `DEVNAME(sc)`, NUL-padded: the name the keys' handlers are established under.
    xname: [u8; 16],
    /// `sc_keys`, in the tree's order (`None` for a child that is not a key).
    keys: MArray<Option<MArc<Key>>>,
}

impl GpiokeysCore {
    /// `DEVNAME(sc)`.
    fn xname(&'static self) -> &'static str {
        let n = self.xname.iter().position(|&c| c == 0).unwrap_or(16);
        core::str::from_utf8(&self.xname[..n]).unwrap_or("gpiokeys")
    }
}

/// The device's softc: the state is the leaked [`GpiokeysCore`]'s.
pub struct GpiokeysDev;

/// `gpiokeys_ca` with `gpiokeys_cd`'s constants, over the process glue `G` (init's signal).
pub struct GpiokeysDriver<G>(PhantomData<fn() -> G>);

/// `gpiokeys_cd`'s `cd_devs`.
static GPIOKEYS_UNITS: UnitTable = UnitTable::new();

/// `gpiokeys_match`: a `gpio-keys` or `gpio-keys-polled` node.
pub fn gpiokeys_match(fa: &FdtArgs) -> i32 {
    i32::from(
        OF_is_compatible(fa.node, b"gpio-keys") || OF_is_compatible(fa.node, b"gpio-keys-polled"),
    )
}

impl<G: ProcGlue> Driver for GpiokeysDriver<G> {
    const NAME: &'static [u8] = b"gpiokeys";
    const CLASS: Devclass = DV_DULL;
    type Bus = Fdt;
    type Softc = GpiokeysDev;
    fn units() -> &'static UnitTable {
        &GPIOKEYS_UNITS
    }
    fn softc(_id: &Ident<'_>) -> GpiokeysDev {
        GpiokeysDev
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, fa: &FdtArgs) -> i32 {
        gpiokeys_match(fa)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, _sc: &GpiokeysDev, fa: &FdtArgs) {
        let _ = gpiokeys_attach(dev.xname_bytes(), fa, powerbutton_event::<G>);
    }
}

/// One child of `gpiokeys_attach`'s first loop: the key at `node` and its label, or `None`
/// for a child with no `linux,code` or no `gpios`. A lid switch's sensor is described; a
/// power key's release calls `event`.
fn gpiokeys_key(node: i32, event: fn()) -> Option<(Key, Option<&'static [u8]>)> {
    let code = OF_getpropint(node, b"linux,code", u32::MAX);
    if code == u32::MAX {
        return None;
    }
    let pin = fdt_node_property(of_fdt_node(node), b"gpios")
        .filter(|p| !p.is_empty())
        .map(Cells::of)?;
    let label = fdt_node_property(of_fdt_node(node), b"label").filter(|l| !l.is_empty());

    let input_type = OF_getpropint(node, b"linux,input-type", GPIOKEYS_EV_KEY);
    let mut key = Key {
        pin,
        input_type,
        code,
        state: AtomicI32::new(0),
        sensor: Ksensor::new(),
        func: None,
        wakeup: false,
        event,
    };
    match (input_type, code) {
        (GPIOKEYS_EV_SW, GPIOKEYS_SW_LID) => {
            let mut desc = [0u8; 32];
            desc[..8].copy_from_slice(b"lid open");
            key.sensor.desc.set(desc);
            key.sensor.r#type.set(SENSOR_INDICATOR);
            key.func = Some(KeyFunc::Update);
            key.wakeup = true;
        }
        (GPIOKEYS_EV_KEY, GPIOKEYS_KEY_POWER) => key.func = Some(KeyFunc::PowerButton),
        _ => {}
    }
    Some((key, label))
}

/// `gpiokeys_attach` of the device named `xname`: one key per child node with a `linux,code`
/// and `gpios`, each key with a function started on its interrupt or polled by the sensor
/// task; a power key's release calls `event`. The device's state, leaked, is returned.
pub fn gpiokeys_attach(xname: &[u8; 16], fa: &FdtArgs, event: fn()) -> &'static GpiokeysCore {
    let mut have_labels = false;
    let mut have_sensors = false;

    pinctrl_byname(fa.node, b"default");

    let mut children = 0;
    let mut node = OF_child(fa.node);
    while node != 0 {
        children += 1;
        node = OF_peer(node);
    }
    let Some(mut keys) = MArray::new(M_DEVBUF, M_WAITOK, children, |_| None) else {
        kpanic(format_args!("gpiokeys_attach: out of memory"));
    };

    let mut node = OF_child(fa.node);
    let mut slot = 0;
    while node != 0 {
        let this = node;
        node = OF_peer(node);

        let Some((key, label)) = gpiokeys_key(this, event) else {
            continue;
        };
        gpio_controller_config_pin(key.pin, GPIO_CONFIG_INPUT);
        let Some(key) = MArc::new(M_DEVBUF, M_WAITOK, key) else {
            kpanic(format_args!("gpiokeys_attach: out of memory"));
        };

        if let Some(label) = label {
            let text = label.split(|&c| c == 0).next().unwrap_or_default();
            printf(format_args!(
                "{} \"{}\"",
                if have_labels { "," } else { ":" },
                Str(text)
            ));
            have_labels = true;
        }

        keys[slot] = Some(key);
        slot += 1;
    }

    // The keys live as long as the device (the sensors attached below point into them).
    let Some(sc) = MBox::new(
        M_DEVBUF,
        M_WAITOK,
        GpiokeysCore {
            sensordev: Ksensordev::new(),
            xname: *xname,
            keys,
        },
    ) else {
        kpanic(format_args!("gpiokeys_attach: out of memory"));
    };
    let sc: &'static GpiokeysCore = MBox::leak(sc);

    for key in sc.keys.iter().flatten() {
        if key.func == Some(KeyFunc::Update) {
            sensor_attach_pin(&sc.sensordev, project(key.as_pin(), |k| &k.sensor));
            have_sensors = true;
        }
    }

    // SLIST_FOREACH: the newest key first.
    let polled = !OF_is_compatible(fa.node, b"gpio-keys");
    for key in sc.keys.iter().rev().flatten() {
        if key.func.is_none() {
            continue;
        }

        let ih = if polled {
            None
        } else {
            let wakeup = if key.wakeup { IPL_WAKEUP } else { 0 };
            gpio_controller_intr_establish(
                key.pin,
                IPL_BIO | wakeup,
                None,
                IntrHandler::Shared(gpiokeys_intr, MArc::erase(key.clone())),
                sc.xname(),
            )
        };
        // SUSPEND: kern/subr_suspend.c is not ported.
        if key.wakeup && ih.is_some() {
            let _ = unported!("device_register_wakeup");
        }
        if ih.is_none() {
            // gpiokeys_update_key whatever the key's function (bug 412, kept).
            let _ = sensor_task_register_shared(MArc::erase(key.clone()), gpiokeys_update_task, 1);
        } else {
            gpiokeys_update_key(key);
        }
    }

    if have_sensors {
        sc.sensordev.xname.set(sc.xname);
        sensordev_install_pin(project(Pin::static_ref(sc), |c| &c.sensordev));
    }

    if slot == 0 {
        printf(format_args!(": no keys"));
    }
    printf(format_args!("\n"));
    sc
}

/// The key a handler's or a task's handle names (`gpiokeys_attach` made it a [`Key`]).
fn key_of(arg: &AnyArc) -> &Key {
    match arg.downcast_ref::<Key>() {
        Some(key) => key,
        None => kpanic(format_args!("gpiokeys: a handle that is not a key")),
    }
}

/// `gpiokeys_update_key` as the sensor task's function.
fn gpiokeys_update_task(arg: &AnyArc) {
    gpiokeys_update_key(key_of(arg));
}

/// `gpiokeys_update_key`: the lid switch's state (the sensor task's callback for a key with
/// no interrupt); nothing for any other key.
fn gpiokeys_update_key(key: &Key) {
    let val = gpio_controller_get_pin(key.pin);

    if key.input_type == GPIOKEYS_EV_SW && key.code == GPIOKEYS_SW_LID {
        // SUSPEND: kern/subr_suspend.c is not ported, so cpu_suspended is 0 and the
        // resume-on-open path never runs.

        /*
         * Match acpibtn(4), i.e. closed ThinkPad lid yields
         * hw.sensors.acpibtn1.indicator0=Off (lid open)
         */
        key.sensor.value.set(i64::from(val == 0));

        match LID_ACTION.load(Ordering::Relaxed) {
            // simplefb_burn_hook, when a backlight driver set it.
            0 => simplefb_burn(u32::from(val == 0)),
            // SUSPEND: request_sleep(SLEEP_SUSPEND) when the lid closes.
            1 if val != 0 => {
                let _ = unported!("request_sleep");
            }
            // 1 with the lid open; 2: XXX: hibernate.
            _ => {}
        }
    }
}

/// `gpiokeys_power_button`: a release of the power key is a power-button event (the key's
/// `event`, `powerbutton_event` for the glue).
fn gpiokeys_power_button(key: &Key) {
    let state = gpio_controller_get_pin(key.pin);

    if state != key.state.load(Ordering::Relaxed) {
        /* Ignore presses, handle releases. */
        if state == 0 {
            (key.event)();
        }
        key.state.store(state, Ordering::Relaxed);
    }
}

/// `gpiokeys_intr`: a key's interrupt runs its function.
fn gpiokeys_intr(arg: &AnyArc, _irq: &InIrq) -> i32 {
    let key = key_of(arg);

    match key.func {
        Some(KeyFunc::Update) => gpiokeys_update_key(key),
        Some(KeyFunc::PowerButton) => gpiokeys_power_button(key),
        None => {}
    }
    1
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The keys over a tree whose GPIO controller is a fake that reads the levels a test sets.
    // The registry is the process's, so each test's controller has a phandle of its own (as
    // `ofw_gpio`'s tests).

    use core::sync::atomic::AtomicUsize;
    use std::sync::{Mutex, PoisonError};
    use std::time::{Duration, Instant};
    use std::vec::Vec;

    use hal::mem::malloc::M_NOWAIT;

    use super::*;
    use crate::dev::machine::fdt::FdtBus;
    use crate::dev::ofw::fdt::OF_finddevice;
    use crate::dev::ofw::fdt::testfdt::{FdtBuilder, install};
    use crate::dev::ofw::ofw_gpio::{GpioController, gpio_controller_register};
    use crate::dev::sensors::{sensor_find, sensordev_get, sensors_lock};
    use crate::testutil;

    /// A controller's softc: the level each of its pins reads, and the pins read, in order.
    #[derive(Default)]
    struct Levels([AtomicI32; 4], Mutex<Vec<u32>>);

    impl Levels {
        fn reads(&self) -> Vec<u32> {
            self.1
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }
    }

    fn get(cookie: &AnyArc, spec: Cells<'_>) -> i32 {
        let levels = cookie.downcast_ref::<Levels>().unwrap();
        let pin = spec.get(0).unwrap();
        levels
            .1
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(pin);
        levels.0[pin as usize].load(Ordering::Relaxed)
    }

    /// The tree: the controller `/gpio` with phandle `ph` and two cells, and `/keys`
    /// (`compatible`) with a lid switch on pin 1, the power key on pin 2, a key of another
    /// code on pin 3, a child with no code and one with no `gpios`.
    fn tree(ph: u32, compatible: &[u8]) -> Vec<u8> {
        let mut b = FdtBuilder::new();
        b.begin(b"");
        b.begin(b"gpio");
        b.prop_cells(b"phandle", &[ph]);
        b.prop_cells(b"#gpio-cells", &[2]);
        b.end();
        b.begin(b"keys");
        b.prop(b"compatible", compatible);
        b.begin(b"lid");
        b.prop(b"label", b"Lid\0");
        b.prop_cells(b"linux,input-type", &[GPIOKEYS_EV_SW]);
        b.prop_cells(b"linux,code", &[GPIOKEYS_SW_LID]);
        b.prop_cells(b"gpios", &[ph, 1, 0]);
        b.end();
        b.begin(b"power");
        b.prop(b"label", b"Power\0");
        b.prop_cells(b"linux,code", &[GPIOKEYS_KEY_POWER]);
        b.prop_cells(b"gpios", &[ph, 2, 0]);
        b.end();
        b.begin(b"other");
        b.prop_cells(b"linux,code", &[30]);
        b.prop_cells(b"gpios", &[ph, 3, 0]);
        b.end();
        b.begin(b"nocode");
        b.prop_cells(b"gpios", &[ph, 0, 0]);
        b.end();
        b.begin(b"nogpios");
        b.prop_cells(b"linux,code", &[GPIOKEYS_KEY_POWER]);
        b.end();
        b.end();
        b.end();
        b.finish()
    }

    /// The fake controller registered at `/gpio`, its levels shared with the test.
    fn controller() -> MArc<Levels> {
        let levels = MArc::new(M_DEVBUF, M_NOWAIT, Levels::default()).unwrap();
        let mut gc = GpioController::new(OF_finddevice(b"/gpio"), MArc::erase(levels.clone()));
        gc.gc_get_pin = Some(get);
        gpio_controller_register(gc);
        levels
    }

    fn key(path: &[u8]) -> Key {
        gpiokeys_key(OF_finddevice(path), pressed).unwrap().0
    }

    /// The attach arguments of `/keys`.
    fn keys_args() -> FdtArgs {
        FdtArgs::of_node(OF_finddevice(b"/keys"), &FdtBus::root(), 2, 2)
    }

    fn xname(name: &[u8]) -> [u8; 16] {
        let mut x = [0u8; 16];
        x[..name.len()].copy_from_slice(name);
        x
    }

    fn wait_until(what: &str, f: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !f() {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn the_keys_and_their_labels_are_read_from_the_tree() {
        testutil::install();
        let _t = install(tree(0xc100, b"gpio-keys\0"));
        assert_eq!(gpiokeys_match(&keys_args()), 1);

        let (lid, label) = gpiokeys_key(OF_finddevice(b"/keys/lid"), pressed).unwrap();
        assert_eq!(label, Some(&b"Lid\0"[..]));
        assert_eq!((lid.func, lid.wakeup), (Some(KeyFunc::Update), true));
        assert_eq!(lid.sensor.r#type.get(), SENSOR_INDICATOR);
        assert_eq!(&lid.sensor.desc.get()[..9], b"lid open\0");
        assert_eq!((lid.pin.len(), lid.pin.get(1)), (3, Some(1)));

        let (power, label) = gpiokeys_key(OF_finddevice(b"/keys/power"), pressed).unwrap();
        assert_eq!(label, Some(&b"Power\0"[..]));
        assert_eq!((power.input_type, power.code), (GPIOKEYS_EV_KEY, 116));
        assert_eq!(
            (power.func, power.wakeup),
            (Some(KeyFunc::PowerButton), false)
        );

        let (other, label) = gpiokeys_key(OF_finddevice(b"/keys/other"), pressed).unwrap();
        assert_eq!((other.func, label), (None, None));

        assert!(gpiokeys_key(OF_finddevice(b"/keys/nocode"), pressed).is_none());
        assert!(gpiokeys_key(OF_finddevice(b"/keys/nogpios"), pressed).is_none());
    }

    #[test]
    fn the_lid_switch_s_sensor_reads_open_whatever_lid_action_says() {
        testutil::install();
        // `lid_action`'s turn, which the tests of `machdep.lidaction` hold too, before the tree's.
        let _mem = testutil::memory();
        let _t = install(tree(0xc200, b"gpio-keys\0"));
        let levels = controller();
        let lid = key(b"/keys/lid");
        for action in [0, 1, 2] {
            LID_ACTION.store(action, Ordering::Relaxed);
            // Closed (the pin set): "lid open" off; open: on.
            levels.0[1].store(1, Ordering::Relaxed);
            gpiokeys_update_key(&lid);
            assert_eq!(lid.sensor.value.get(), 0, "lid_action {action}");
            levels.0[1].store(0, Ordering::Relaxed);
            gpiokeys_update_key(&lid);
            assert_eq!(lid.sensor.value.get(), 1, "lid_action {action}");
        }
        LID_ACTION.store(1, Ordering::Relaxed);
    }

    static PRESSED: AtomicUsize = AtomicUsize::new(0);

    fn pressed() {
        PRESSED.fetch_add(1, Ordering::Relaxed);
    }

    #[test]
    fn a_power_key_release_fires_once() {
        testutil::install();
        let _t = install(tree(0xc300, b"gpio-keys\0"));
        let levels = controller();
        let power = key(b"/keys/power");
        let before = PRESSED.load(Ordering::Relaxed);
        // Pressed: nothing; released: one event; the same level again: nothing.
        for (level, events) in [(1, 0), (0, 1), (0, 1), (1, 1), (0, 2)] {
            levels.0[2].store(level, Ordering::Relaxed);
            gpiokeys_power_button(&power);
            assert_eq!(
                PRESSED.load(Ordering::Relaxed) - before,
                events,
                "level {level}"
            );
            assert_eq!(power.state.load(Ordering::Relaxed), level);
        }
    }

    /// Bug 412, kept: a polled power key runs `gpiokeys_update_key`, which leaves it alone.
    #[test]
    fn a_polled_power_key_does_nothing() {
        testutil::install();
        let _t = install(tree(0xc400, b"gpio-keys-polled\0"));
        let levels = controller();
        let power = key(b"/keys/power");
        for level in [1, 0, 1, 0] {
            levels.0[2].store(level, Ordering::Relaxed);
            gpiokeys_update_key(&power);
            assert_eq!(power.state.load(Ordering::Relaxed), 0);
            assert_eq!(power.sensor.value.get(), 0);
        }
    }

    /// This file's attach tests' power-button events (the other tests count `PRESSED`).
    static RELEASED: AtomicUsize = AtomicUsize::new(0);

    fn released() {
        RELEASED.fetch_add(1, Ordering::Relaxed);
    }

    /// The attach over QEMU `virt`'s shape: `gpio-keys` on a controller with no interrupts
    /// (no `gc_intr_establish`), so each key with a function is handed to the sensor task,
    /// the newest first. The power key's task is `gpiokeys_update_key`'s, which leaves it
    /// alone: neither a press nor a release is a power-button event (gpiokeys.c:192-193,
    /// bug 412, kept).
    #[test]
    fn without_interrupts_the_keys_are_polled_and_the_power_key_does_nothing() {
        let _s = crate::dev::sensors::tests::setup();
        let _t = install(tree(0xc500, b"gpio-keys\0"));
        // The clock moves only here while the test runs: a second's ticks of another test
        // would run the tasks again between the checks.
        let _c = crate::time::timeout::tests::LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let levels = controller();
        // The lid open (its pin clear), the power key pressed.
        levels.0[1].store(0, Ordering::Relaxed);
        levels.0[2].store(1, Ordering::Relaxed);

        // The labels in the tree's order (`sensordev_install` may add its `hotplug` stub's
        // line, once per process, before the attach's end of line).
        let line = ": \"Lid\", \"Power\"";
        let before = testutil::printf_count_here(line);
        let sc = gpiokeys_attach(&xname(b"gpiokeys0"), &keys_args(), released);
        assert_eq!(testutil::printf_count_here(line), before + 1);

        // The keys in the tree's order; the children with no code or no pin are none.
        let present: Vec<bool> = sc.keys.iter().map(Option::is_some).collect();
        assert_eq!(present, [true, true, true, false, false]);
        let (Some(lid), Some(power)) = (&sc.keys[0], &sc.keys[1]) else {
            panic!("the lid switch and the power key");
        };
        // The keys and the sensor task each hold the power key and the lid switch; the key of
        // another code has no function and nothing else holds it.
        assert_eq!(MArc::count(power), 2);
        assert_eq!(MArc::count(lid), 2);
        assert_eq!(MArc::count(sc.keys[2].as_ref().unwrap()), 1);

        // The lid switch's sensor device is installed under the device's name.
        {
            let w = sensors_lock();
            let num = sc.sensordev.num.get();
            let sd = sensordev_get(&w, num).unwrap();
            assert!(core::ptr::eq(sd, &sc.sensordev));
            assert_eq!(&sd.xname.get()[..10], b"gpiokeys0\0");
            let s = sensor_find(&w, num, SENSOR_INDICATOR, 0).unwrap();
            assert!(core::ptr::eq(s, &lid.sensor));
        }

        // The tasks' first runs, on the sensors' queue: the power key's first (it was
        // registered first, the newest key first), then the lid switch's.
        wait_until("the first runs", || lid.sensor.value.get() == 1);
        assert_eq!(levels.reads(), [2, 1]);
        assert_eq!(power.state.load(Ordering::Relaxed), 0);
        assert_eq!(RELEASED.load(Ordering::Relaxed), 0);

        // A second later the power key is released (and the lid closed, to see the runs).
        levels.0[2].store(0, Ordering::Relaxed);
        levels.0[1].store(1, Ordering::Relaxed);
        for _ in 0..=100 {
            crate::time::timeout::tick_once();
        }
        wait_until("the second runs", || lid.sensor.value.get() == 0);
        assert_eq!(levels.reads(), [2, 1, 2, 1]);
        assert_eq!(power.state.load(Ordering::Relaxed), 0);
        assert_eq!(RELEASED.load(Ordering::Relaxed), 0);
        // The lid open again: the later runs (other tests' ticks) do nothing.
        levels.0[1].store(0, Ordering::Relaxed);
    }

    /// A node with no usable key: `: no keys`, and no sensor device.
    #[test]
    fn a_node_without_keys_says_so() {
        let _s = crate::dev::sensors::tests::setup();
        let mut b = FdtBuilder::new();
        b.begin(b"");
        b.begin(b"keys");
        b.prop(b"compatible", b"gpio-keys\0");
        b.begin(b"nocode");
        b.prop_cells(b"gpios", &[0xc600, 0, 0]);
        b.end();
        b.end();
        b.end();
        let _t = install(b.finish());

        let line = ": no keys\n";
        let before = testutil::printf_count_here(line);
        let sc = gpiokeys_attach(&xname(b"gpiokeys1"), &keys_args(), released);
        assert_eq!(testutil::printf_count_here(line), before + 1);
        assert!(sc.keys.iter().all(Option::is_none));
        assert_eq!(sc.sensordev.xname.get(), [0; 16]);
    }
}
/* </TESTS> */

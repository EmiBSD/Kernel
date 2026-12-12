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
 * Copyright (c) 1996, 1997 Christopher G. Demetriou.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgement:
 *      This product includes software developed by Christopher G. Demetriou
 *	for the NetBSD Project.
 * 4. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * Copyright (c) 1996, 1997 Christopher G. Demetriou.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgement:
 *      This product includes software developed by Christopher G. Demetriou
 *	for the NetBSD Project.
 * 4. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * Copyright (c) 2015, 2016 Ulf Brosziewski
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
//! The legacy input drivers' side of wscons: the operation tables `bsd`'s keyboard and mouse
//! drivers still fill (`hidkbd` with `ukbd`, `hidms` with `ums`, `uwacom`) and the entry
//! points they call, over the kernel's wscons (`kernel::dev::wscons`, N7.9b1-b4), which the
//! image runs since N7.9b5.
//!
//! Upstream: sys/dev/wscons/wskbdvar.h @ 3ce1f3f79392
//! Upstream: sys/dev/wscons/wsmousevar.h @ 3ce1f3f79392
//! LZ: sys/dev/wscons/wskbdvar.rs@e8249449d905
//! LZ: sys/dev/wscons/wsmousevar.rs@e8249449d905
//!
//! A keyboard driver hands its child a [`WskbddevAttachArgs`] and a mouse driver a
//! [`WsmousedevAttachArgs`], as LZ's headers had them; [`wskbd_config_found`] and
//! [`wsmouse_config_found`] turn them into the kernel's typed offers (`WsKbdArgs`,
//! `WsMouseArgs`) and find the kernel's child. What a driver reports ([`wskbd_input`],
//! [`wsmouse_buttons`], `WSMOUSE_INPUT!`, ...) and the console keyboard it attaches
//! ([`wskbd_cnattach`]) go to the kernel's functions.
//!
//! ## Deviations
//! None: the tables and entry points are the C's, the work behind them the kernel's.
//!
//! ## Redesign
//! - N7.9b5 (the flip): of LZ's headers (`wskbdvar.rs`, `wsmousevar.rs`) only what the legacy
//!   drivers name stays: the tables and the attach arguments. Every constant, locator and
//!   type the kernel defines is the kernel's (`kernel::dev::wscons`) or `sysdefs`'s, and the
//!   drivers name it there; the locator helpers (`wskbddevcf_*`, `wsmousedevcf_mux`) are the
//!   kernel's, through `ConfigRow`. The rest of LZ's `bsd` wscons (the drivers, the
//!   emulations, the mux, the event queues) is gone: the kernel's modules list those LZ files.
//! - N7.9ac4: the display half (LZ's `wsdisplayvar.rs` and `wsconsio.rs`'s `struct
//!   wsdisplay_font`: the emulation and access tables, the screen lists, the display's attach
//!   arguments and console, the `LegacyDisplay` and `LegacyEmulOps` adapters with their
//!   console slots and waiting switches) went with its last users, rasops, wsfont,
//!   `simplefb` and `viogpu`, which are the kernel's (`kernel::dev::{rasops, wsfont,
//!   fdt::simplefb, pv::viogpu}`) and attach to the kernel's `wsdisplay` natively; with it
//!   every `unsafe` of this file.
//! - The adapters (U3, U65: a legacy parent's tables behind a kernel trait, offered typed at
//!   the parent's one `config_found` line): [`LegacyKbd`] (`WsKbd`), [`LegacyKbdCons`]
//!   (`WsKbdCons`) and [`LegacyMouse`] (`WsMouse`) over the keyboard's and the mouse's
//!   tables. Each holds its table and its cookie, the cookie an exposed address (`usize`):
//!   the adapters are `Send` and `Sync` with no `unsafe impl`, and the address is a pointer
//!   again only for the call into the driver that owns it, whose tables are safe `fn`s.
//! - The kernel's offers carry a constructor, `fn(&DevRef) -> Box<dyn ..>`, which cannot
//!   capture the parent's tables: `ws*_config_found` files the adapter under the parent's
//!   node in [`OFFERS`] before the kernel's `config_found_sm` and takes back what is left
//!   after; the kernel's attach, inside that call, takes it by its parent ([`take_offer`]).
//! - The legacy drivers keep their child as the `&Device` `config_found` returns (the
//!   node's shadow header). A report finds the kernel's node in [`KBD_NODES`] or
//!   [`MOUSE_NODES`] by the shadow's unit: two atomic operations, no lock and no `spl` (the
//!   C: a pointer), where `node_of`'s unit-table lookup would take the autoconfiguration
//!   lock (`IPL_NONE`) from the USB interrupt. The cost over the C is those two atomics per
//!   report, paid when the hid drivers move (N7.10b) and keep the `DevRef` themselves.
//!   The tables grow as the C's `cd_devs` does, with no limit: an attach past a table's end
//!   copies it into one twice as long and replaces it (wskbd's keymap idiom, a counted
//!   `MArray` in a `ReadMostly`, replaced at `IPL_HIGH` and dropped after); a detach
//!   ([`wskbd_config_detach`], [`wsmouse_config_detach`]) takes its node out the same way.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr::{self, NonNull};

use hal::cpu::intr::{IPL_HIGH, IPL_NONE, splraise};
use hal::mem::malloc::{M_WAITOK, MArc, MArray};
use hal::sync::mutex::Mutexed;
use hal::sync::rwlock::Rwlocked;
use hal::sync::slot::ReadMostly;
use kernel::dev::autoconf::{config_detach as kac_config_detach, config_found_sm};
use kernel::dev::device::{Aux, DevRef};
use kernel::dev::wscons::wskbd::{WsKbd, WsKbdArgs, WsKbdCons, wskbddevprint};
use kernel::dev::wscons::wskbdutil::Mapdata;
use kernel::dev::wscons::wsmouse::{WsMouse, WsMouseArgs, Wsmouseval, wsmousedevprint};
use sysdefs::dev::wscons::ksym::WskbdMapdata;

use crate::kern::proc_glue::BsdProcGlue;
use crate::kern::subr_autoconf::{legacy_device, node_of};
use crate::kern::subr_prf::panic;
use crate::sys::device::Device;
use crate::sys::errno::Errno;
use crate::sys::malloc::M_DEVBUF;
use crate::sys::proc::Proc;

/// The first size of a unit table ([`KBD_NODES`], [`MOUSE_NODES`]), doubled as units
/// attach past it.
const NODES_FIRST: usize = 8;

// wskbdvar.h

/// `ioctl`: `Ok(true)` handled, `Ok(false)` not the driver's (the C's -1); the thread is
/// `None` (the kernel passes none).
pub type WskbdIoctlFn = fn(
    v: *mut c_void,
    cmd: u64,
    data: &mut [u8],
    flag: i32,
    p: Option<&Proc>,
) -> Result<bool, Errno>;

/// `struct wskbd_accessops`: keyboard access functions over the driver's cookie.
#[derive(Clone, Copy)]
pub struct WskbdAccessops {
    /// `enable`: 0 or an errno.
    pub enable: fn(v: *mut c_void, on: i32) -> i32,
    /// `set_leds`.
    pub set_leds: fn(v: *mut c_void, leds: i32),
    /// `ioctl`.
    pub ioctl: WskbdIoctlFn,
}

/// `struct wskbd_consops`: keyboard console functions over the console's cookie.
#[derive(Clone, Copy)]
pub struct WskbdConsops {
    /// `getc`.
    pub getc: fn(v: *mut c_void, type_: &mut u32, data: &mut i32),
    /// `pollc`.
    pub pollc: fn(v: *mut c_void, on: i32),
    /// `bell`.
    pub bell: fn(v: *mut c_void, pitch: u32, period: u32, volume: u32),
    /// `debugger`.
    pub debugger: Option<fn(v: *mut c_void)>,
}

/// `struct wskbddev_attach_args`: what a keyboard driver offers its `wskbd`.
pub struct WskbddevAttachArgs {
    /// `console`: is it console?
    pub console: i32,
    /// `keymap`.
    pub keymap: &'static WskbdMapdata,
    /// `accessops`.
    pub accessops: &'static WskbdAccessops,
    /// `accesscookie`.
    pub accesscookie: *mut c_void,
    /// `audiocookie`.
    pub audiocookie: *mut c_void,
}

// wsmousevar.h

/// `ioctl`: as [`WskbdIoctlFn`].
pub type WsmouseIoctlFn = fn(
    v: *mut c_void,
    cmd: u64,
    data: &mut [u8],
    flag: i32,
    p: Option<&Proc>,
) -> Result<bool, Errno>;

/// `struct wsmouse_accessops`: mouse access functions over the driver's cookie.
#[derive(Clone, Copy)]
pub struct WsmouseAccessops {
    /// `enable`: 0 or an errno.
    pub enable: fn(v: *mut c_void) -> i32,
    /// `ioctl`.
    pub ioctl: WsmouseIoctlFn,
    /// `disable`.
    pub disable: fn(v: *mut c_void),
}

/// `struct wsmousedev_attach_args`: what a mouse driver offers its `wsmouse`.
pub struct WsmousedevAttachArgs {
    /// `accessops`.
    pub accessops: &'static WsmouseAccessops,
    /// `accesscookie`.
    pub accesscookie: *mut c_void,
}

// The adapters.

/// What a parent offers its child through [`OFFERS`].
enum Offer {
    /// A keyboard's.
    Kbd(LegacyKbd),
    /// A mouse's.
    Mouse(LegacyMouse),
}

/// `struct wskbd_accessops` with `accesscookie`, as the kernel's `WsKbd`.
///
/// # Invariant
///
/// `cookie` (an exposed address) names the parent's softc (ukbd's or hidkbd's) while the
/// kernel can call the adapter. The kernel calls it only from its `wskbd` softc's paths
/// (open, ioctl, the LEDs on a key, the mux's enable), and the parent detaches that child
/// before it frees its softc (`hidkbd_detach`, through [`wskbd_config_detach`], clears
/// `sc_wskbddev` only once the detach succeeded). The kernel's `wskbd_detach` ends every one
/// of those paths before it returns: the device is deactivated first (`sc_dying`, which the
/// open and ioctl paths test), it leaves its mux, the readers are woken and waited for, the
/// repeat timeout and the tasks are removed with their barriers and the open vnodes revoked;
/// [`wskbd_config_detach`] then takes the node out of [`KBD_NODES`], so no report reaches it.
/// A node kept alive after that by a counted handle elsewhere is never called again through
/// its adapter. The C relies on the same order (`wskbd_detach` before the parent's `free`).
pub struct LegacyKbd {
    /// `accessops`.
    ops: &'static WskbdAccessops,
    /// `accesscookie`, its address exposed.
    cookie: usize,
}

impl LegacyKbd {
    /// `accesscookie`.
    fn cookie(&self) -> *mut c_void {
        ptr::with_exposed_provenance_mut(self.cookie)
    }
}

/// The console keyboard's `struct wskbd_consops` with its cookie, as the kernel's
/// `WsKbdCons` ([`wskbd_cnattach`]): one, replaced when another keyboard becomes the
/// console.
///
/// # Invariant
///
/// The cookie names the console keyboard's state while the kernel holds `&KBD_CONS` as its
/// console routines: from the kernel's `wskbd_cnattach` to its `wskbd_cndetach`, which the
/// kernel's `wskbd_detach` calls for the console keyboard before the parent frees anything,
/// and which drops that reference (`CONSOLE_OPS`). The routines left in [`KBD_CONS`] after it
/// are not cleared (the kernel has no call into `bsd` at its `cndetach`) but are unreachable:
/// nothing but the kernel's console calls them, and the next [`wskbd_cnattach`] replaces them
/// before the kernel holds the slot again.
pub struct LegacyKbdCons {
    /// The routines and the cookie's address, read by the polling console at any level.
    ops: ReadMostly<Option<(&'static WskbdConsops, usize)>>,
}

impl LegacyKbdCons {
    /// The routines and the cookie, when a keyboard is the console.
    fn get(&self) -> Option<(&'static WskbdConsops, *mut c_void)> {
        let v = *self.ops.read();
        v.map(|(ops, c)| (ops, ptr::with_exposed_provenance_mut(c)))
    }
}

/// `struct wsmouse_accessops` with `accesscookie`, as the kernel's `WsMouse`.
///
/// # Invariant
///
/// As [`LegacyKbd`]'s: `cookie` names the parent's softc (ums's, uwacom's or hidms's); the
/// kernel calls it only from its `wsmouse` softc's open, close and ioctl paths, the parent
/// detaches that child (`hidms_detach`, through [`wsmouse_config_detach`]) before it frees
/// its softc, the kernel's `wsmouse_detach` deactivates the device (`sc_dying`), closes it
/// (`disable`) and revokes its vnodes before it returns, and [`wsmouse_config_detach`] then
/// takes the node out of [`MOUSE_NODES`].
pub struct LegacyMouse {
    /// `accessops`.
    ops: &'static WsmouseAccessops,
    /// `accesscookie`, its address exposed.
    cookie: usize,
}

impl LegacyMouse {
    /// `accesscookie`.
    fn cookie(&self) -> *mut c_void {
        ptr::with_exposed_provenance_mut(self.cookie)
    }
}

/// The offers made and not yet taken, each under its parent node's address: filed by a
/// `ws*_config_found` and taken by the kernel's attach inside it, in process context.
static OFFERS: Mutexed<Vec<(usize, Offer)>> = Mutexed::new(IPL_NONE, Vec::new());

/// A unit table: the kernel's children of legacy parents by unit (the C's `cd_devs[]` for
/// those parents' reports), counted so a reader holds it across a replacement.
type Nodes = MArc<MArray<Option<DevRef>>>;

/// The kernel's keyboards by unit, for the reports of their legacy parents; grown (a new
/// table) as units attach, as the C's `cd_devs` grows.
static KBD_NODES: ReadMostly<Option<Nodes>> = ReadMostly::new(None);

/// The kernel's mice by unit, as [`KBD_NODES`].
static MOUSE_NODES: ReadMostly<Option<Nodes>> = ReadMostly::new(None);

/// Serialises the unit tables' writers (attach and detach, in process context): a change
/// reads the table, copies it into a new one (`malloc(M_WAITOK)`, which may sleep: hence a
/// sleeping lock, not a mutex) and replaces it.
static NODES_WRITE: Rwlocked<()> = Rwlocked::new("wsnodes", ());

/// The console keyboard's routines ([`wskbd_cnattach`]).
static KBD_CONS: LegacyKbdCons = LegacyKbdCons {
    ops: ReadMostly::new(None),
};

/// The address a reference names (its data pointer, for a `&dyn`), to compare with an
/// adapter's.
fn addr_of<T: ?Sized>(r: &T) -> usize {
    ptr::from_ref(r).cast::<()>().addr()
}

/// The C's `int` error as a `Result`: 0, or its errno (`EINVAL` for a number no errno has).
fn errno(e: i32) -> Result<(), Errno> {
    match e {
        0 => Ok(()),
        e => Err(Errno::from_raw(e).unwrap_or(Errno::EINVAL)),
    }
}

/// Files `offer` under `parent` for the kernel's attach.
fn file_offer(parent: &DevRef, offer: Offer) {
    OFFERS.lock().push((addr_of(&**parent), offer));
}

/// The offer under `parent`, taken; `None` when there is none.
fn take(parent: &DevRef) -> Option<Offer> {
    let key = addr_of(&**parent);
    let mut o = OFFERS.lock();
    let i = o.iter().position(|(k, _)| *k == key)?;
    Some(o.swap_remove(i).1)
}

/// Takes back what `parent`'s offer left (nothing when its child took it): a table and a
/// cookie, nothing to free.
fn withdraw_offer(parent: &DevRef) {
    let _ = take(parent);
}

/// The offer under `parent`; `panic(9)` when there is none: only the attach of a
/// `ws*_config_found`'s child asks, inside that call.
fn take_offer(parent: &DevRef) -> Offer {
    match take(parent) {
        Some(offer) => offer,
        None => panic(format_args!(
            "wscons: no legacy offer from {}",
            parent.xname()
        )),
    }
}

/// Unit `unit` of `table` set to `node` (`None` takes a unit out): a new table, the old
/// entries copied and grown to hold `unit`, replaces the old one, which is dropped after the
/// level is back. With `only_if`, the change is a compare-and-set: made only while the unit
/// still holds that node, checked in the same write section as the replacement.
///
/// The readers are the legacy drivers' interrupts and soft interrupts ([`with_node`]); the
/// replacement holds every interrupt off this CPU (`splraise(IPL_HIGH)`), so no reader
/// interrupts its own CPU's writer (`ReadMostly`'s rule). A reader on another CPU waits only
/// while the slot is claimed, which never happens here: the writers (the USB task's attach
/// and detach) and the readers (the USB interrupt's reports) all run under the kernel lock,
/// so a writer's claim and a reader never overlap, and the spin is empty. The writers are
/// also serialised by [`NODES_WRITE`] for the read-copy-replace.
fn set_node(
    table: &ReadMostly<Option<Nodes>>,
    unit: i32,
    node: Option<DevRef>,
    only_if: Option<&DevRef>,
) {
    let Ok(u) = usize::try_from(unit) else {
        return;
    };
    let _w = NODES_WRITE.write();
    let cur: Option<Nodes> = table.read().as_ref().cloned();
    if let Some(d) = only_if {
        let here = cur
            .as_ref()
            .and_then(|t| t.get(u))
            .and_then(Option::as_ref)
            .is_some_and(|n| MArc::ptr_eq(n, d));
        if !here {
            return;
        }
    }
    let len = cur.as_ref().map_or(0, |t| t.len());
    if u >= len && node.is_none() {
        return;
    }
    let mut n = len.max(NODES_FIRST);
    while n <= u {
        n *= 2;
    }
    let entry = |i: usize| -> Option<DevRef> {
        if i == u {
            node.clone()
        } else {
            cur.as_ref().and_then(|t| t.get(i).cloned().flatten())
        }
    };
    let new = MArray::new(M_DEVBUF, M_WAITOK, n, entry)
        .and_then(|a| MArc::new(M_DEVBUF, M_WAITOK, a))
        .unwrap_or_else(|| panic(format_args!("wscons: unit table: malloc M_WAITOK failed")));
    let old = {
        let _s = splraise(IPL_HIGH);
        table.replace(Some(new))
    };
    drop(old);
    drop(cur);
}

/// `dev` (the kernel's child) entered in `table` under its unit ([`set_node`]).
fn enter_node(table: &ReadMostly<Option<Nodes>>, dev: &DevRef) {
    set_node(table, dev.unit(), Some(dev.clone()), None);
}

/// `dev` taken out of `table`, if its unit still names it (a compare-and-clear,
/// [`set_node`]).
fn leave_node(table: &ReadMostly<Option<Nodes>>, dev: &DevRef) {
    set_node(table, dev.unit(), None, Some(dev));
}

/// `f` on the kernel's node behind `dev`, a legacy driver's child (its shadow header), found
/// in `table` by its unit; nothing for a unit with no node.
fn with_node(table: &ReadMostly<Option<Nodes>>, dev: &Device, f: impl FnOnce(&DevRef)) {
    let Ok(u) = usize::try_from(dev.dv_unit.get()) else {
        return;
    };
    let r = table.read();
    if let Some(n) = r.as_ref().and_then(|t| t.get(u)).and_then(Option::as_ref) {
        f(n);
    }
}

impl WsKbd for LegacyKbd {
    fn enable(&self, on: bool) -> Result<(), Errno> {
        errno((self.ops.enable)(self.cookie(), i32::from(on)))
    }

    fn set_leds(&self, leds: i32) {
        (self.ops.set_leds)(self.cookie(), leds);
    }

    fn ioctl(&self, cmd: u64, data: &mut [u8], flag: i32) -> Result<bool, Errno> {
        (self.ops.ioctl)(self.cookie(), cmd, data, flag, None)
    }
}

impl WsKbdCons for LegacyKbdCons {
    fn getc(&self) -> (u32, i32) {
        let (mut type_, mut data) = (0, 0);
        if let Some((ops, c)) = self.get() {
            (ops.getc)(c, &mut type_, &mut data);
        }
        (type_, data)
    }

    fn pollc(&self, on: bool) {
        if let Some((ops, c)) = self.get() {
            (ops.pollc)(c, i32::from(on));
        }
    }

    fn has_bell(&self) -> bool {
        true
    }

    fn bell(&self, pitch: u32, period: u32, volume: u32) {
        if let Some((ops, c)) = self.get() {
            (ops.bell)(c, pitch, period, volume);
        }
    }

    fn debugger(&self) {
        match self.get().and_then(|(ops, c)| Some((ops.debugger?, c))) {
            Some((d, c)) => d(c),
            None => hal::cpu::trap::console_break(),
        }
    }
}

impl WsMouse for LegacyMouse {
    fn enable(&self) -> Result<(), Errno> {
        errno((self.ops.enable)(self.cookie()))
    }

    fn ioctl(&self, cmd: u64, data: &mut [u8], flag: i32) -> Result<bool, Errno> {
        (self.ops.ioctl)(self.cookie(), cmd, data, flag, None)
    }

    fn disable(&self) {
        (self.ops.disable)(self.cookie());
    }
}

/// `WsKbdArgs::ops` of a legacy keyboard: its offer.
fn kbd_ops(parent: &DevRef) -> Box<dyn WsKbd> {
    match take_offer(parent) {
        Offer::Kbd(k) => Box::new(k),
        _ => panic(format_args!(
            "wscons: {}: not a keyboard's offer",
            parent.xname()
        )),
    }
}

/// `WsMouseArgs::ops` of a legacy mouse: its offer.
fn mouse_ops(parent: &DevRef) -> Box<dyn WsMouse> {
    match take_offer(parent) {
        Offer::Mouse(m) => Box::new(m),
        _ => panic(format_args!(
            "wscons: {}: not a mouse's offer",
            parent.xname()
        )),
    }
}

/// The kernel's arguments and the keyboard's adapter of `a`.
fn kbd_of(a: &WskbddevAttachArgs) -> (WsKbdArgs, LegacyKbd) {
    let args = WsKbdArgs {
        console: a.console != 0,
        keymap: Mapdata {
            keydesc: a.keymap.keydesc,
            layout: a.keymap.layout(),
        },
        ops: kbd_ops,
        audiocookie: a.audiocookie.expose_provenance(),
    };
    let kbd = LegacyKbd {
        ops: a.accessops,
        cookie: a.accesscookie.expose_provenance(),
    };
    (args, kbd)
}

/// `config_found(parent, &a, wskbddevprint)` of a legacy keyboard: the kernel's `wskbd`
/// found with a `WsKbdArgs` over `a`'s tables, entered in [`KBD_NODES`] for its reports; its
/// legacy header.
pub fn wskbd_config_found(parent: &Device, a: &WskbddevAttachArgs) -> Option<NonNull<Device>> {
    let (args, kbd) = kbd_of(a);
    let p = node_of(parent);
    file_offer(&p, Offer::Kbd(kbd));
    let d = config_found_sm(&p, &Aux::Typed(&args), Some(&wskbddevprint), None);
    withdraw_offer(&p);
    let d = d?;
    enter_node(&KBD_NODES, &d);
    Some(NonNull::from(legacy_device(&d)))
}

/// `config_detach(dev, flags)` of a legacy keyboard's child: the kernel's `wskbd` node `n`
/// (the child [`wskbd_config_found`] attached, found back by `node_of`) detached and, once
/// it is, taken out of [`KBD_NODES`]. The node comes by value and no `&Device` is borrowed:
/// its last count may drop here, and with it the shadow header the parent's pointer names,
/// which the parent does not use again on success.
pub fn wskbd_config_detach(n: DevRef, flags: i32) -> Result<(), Errno> {
    kac_config_detach(n.clone(), flags)?;
    leave_node(&KBD_NODES, &n);
    Ok(())
}

/// `config_found(parent, &a, wsmousedevprint)` of a legacy mouse: the kernel's `wsmouse`
/// found with a `WsMouseArgs` over `a`'s tables, entered in [`MOUSE_NODES`]; its legacy
/// header.
pub fn wsmouse_config_found(parent: &Device, a: &WsmousedevAttachArgs) -> Option<NonNull<Device>> {
    let p = node_of(parent);
    file_offer(
        &p,
        Offer::Mouse(LegacyMouse {
            ops: a.accessops,
            cookie: a.accesscookie.expose_provenance(),
        }),
    );
    let args = WsMouseArgs { ops: mouse_ops };
    let d = config_found_sm(&p, &Aux::Typed(&args), Some(&wsmousedevprint), None);
    withdraw_offer(&p);
    let d = d?;
    enter_node(&MOUSE_NODES, &d);
    Some(NonNull::from(legacy_device(&d)))
}

/// `config_detach(dev, flags)` of a legacy mouse's child: the kernel's `wsmouse` node `n`
/// detached and, once it is, taken out of [`MOUSE_NODES`]; as [`wskbd_config_detach`], for
/// [`wsmouse_config_found`]'s child.
pub fn wsmouse_config_detach(n: DevRef, flags: i32) -> Result<(), Errno> {
    kac_config_detach(n.clone(), flags)?;
    leave_node(&MOUSE_NODES, &n);
    Ok(())
}

/// `wskbd_cnattach`: the console keyboard's routines over `conscookie`, with its layouts
/// (the kernel's, through [`LegacyKbdCons`]).
pub fn wskbd_cnattach(
    consops: &'static WskbdConsops,
    conscookie: *mut c_void,
    mapdata: &'static WskbdMapdata,
) {
    {
        // Read by the polling console at any level: none interrupts this writer on its CPU.
        let _s = splraise(IPL_HIGH);
        KBD_CONS
            .ops
            .replace(Some((consops, conscookie.expose_provenance())));
    }
    kernel::dev::wscons::wskbd::wskbd_cnattach::<BsdProcGlue>(
        &KBD_CONS,
        Mapdata {
            keydesc: mapdata.keydesc,
            layout: mapdata.layout(),
        },
    );
}

/// `wskbd_input`: a key event of the keyboard `dev` (its legacy header).
pub fn wskbd_input(dev: &Device, type_: u32, value: i32) {
    with_node(&KBD_NODES, dev, |n| {
        kernel::dev::wscons::wskbd::wskbd_input::<BsdProcGlue>(n, type_, value);
    });
}

/// `wskbd_rawinput`: raw scancodes of the keyboard `dev`.
pub fn wskbd_rawinput(dev: &Device, buf: &[u8]) {
    with_node(&KBD_NODES, dev, |n| {
        kernel::dev::wscons::wskbd::wskbd_rawinput::<BsdProcGlue>(n, buf);
    });
}

/// `wsmouse_buttons`: the button state of the mouse `dev` (its legacy header).
pub fn wsmouse_buttons(dev: &Device, buttons: u32) {
    with_node(&MOUSE_NODES, dev, |n| {
        kernel::dev::wscons::wsmouse::wsmouse_buttons::<BsdProcGlue>(n, buttons);
    });
}

/// `wsmouse_motion`: relative motion.
pub fn wsmouse_motion(dev: &Device, dx: i32, dy: i32, dz: i32, dw: i32) {
    with_node(&MOUSE_NODES, dev, |n| {
        kernel::dev::wscons::wsmouse::wsmouse_motion::<BsdProcGlue>(n, dx, dy, dz, dw);
    });
}

/// `wsmouse_position`: absolute coordinates.
pub fn wsmouse_position(dev: &Device, x: i32, y: i32) {
    with_node(&MOUSE_NODES, dev, |n| {
        kernel::dev::wscons::wsmouse::wsmouse_position::<BsdProcGlue>(n, x, y);
    });
}

/// `wsmouse_set`: one value of type `type_`.
pub fn wsmouse_set(dev: &Device, type_: Wsmouseval, value: i32, aux: i32) {
    with_node(&MOUSE_NODES, dev, |n| {
        kernel::dev::wscons::wsmouse::wsmouse_set::<BsdProcGlue>(n, type_, value, aux);
    });
}

/// `wsmouse_input_sync`: the report's changes into events.
pub fn wsmouse_input_sync(dev: &Device) {
    with_node(&MOUSE_NODES, dev, |n| {
        kernel::dev::wscons::wsmouse::wsmouse_input_sync::<BsdProcGlue>(n);
    });
}

/// `WSMOUSE_INPUT(sc_wsmousedev, btns, dx, dy, dz, dw)`: process standard mouse input.
#[macro_export]
macro_rules! WSMOUSE_INPUT {
    ($dev:expr, $btns:expr, $dx:expr, $dy:expr, $dz:expr, $dw:expr) => {{
        let dev = $dev;
        $crate::dev::wscons::legacy::wsmouse_buttons(dev, $btns);
        $crate::dev::wscons::legacy::wsmouse_motion(dev, $dx, $dy, $dz, $dw);
        $crate::dev::wscons::legacy::wsmouse_input_sync(dev);
    }};
}

/// Host tests: the offers, the unit tables and the console keyboard forgotten, not dropped
/// (an earlier test's memory, `testing.md`); called by `setup_real_memory`.
#[cfg(test)]
pub(crate) fn legacy_test_reset() {
    core::mem::forget(core::mem::take(&mut *OFFERS.lock()));
    core::mem::forget(KBD_NODES.replace(None));
    core::mem::forget(MOUSE_NODES.replace(None));
    let _ = KBD_CONS.ops.replace(None);
}

/// Host tests: a kernel `wskbd` attached by hand below a made-up parent with `a`'s offer, as
/// [`wskbd_config_found`] attaches one (no unit table, no tree), and entered in
/// [`KBD_NODES`] under unit 0.
#[cfg(test)]
pub(crate) fn wskbd_test_attach(a: &WskbddevAttachArgs) -> DevRef {
    wskbd_test_attach_unit(a, 0)
}

/// Host tests: [`wskbd_test_attach`] under unit `unit`.
#[cfg(test)]
pub(crate) fn wskbd_test_attach_unit(a: &WskbddevAttachArgs, unit: i32) -> DevRef {
    use kernel::dev::autoconf::device_adopt;
    use kernel::dev::device::{DriverOps, Ident};

    use crate::dev::wscons::wskbd::{WSKBD, WSKBD_CD};
    use crate::sys::device::{CFATTACH_NATIVE, Cfdata, DV_TTY, FSTATE_NOTFOUND};

    static LOC: [i64; 2] = [-1, 1];
    let row: &'static Cfdata = Box::leak(Box::new(
        Cfdata::new(
            &CFATTACH_NATIVE,
            &WSKBD_CD,
            0,
            FSTATE_NOTFOUND,
            &LOC,
            0,
            &[],
            0,
            0,
        )
        .native(&WSKBD),
    ));
    let node = |name: &[u8], unit: i32| {
        let mut xname = [0u8; 16];
        xname[..name.len()].copy_from_slice(name);
        let id = Ident {
            class: DV_TTY,
            unit,
            xname: &xname,
            row,
            parent: None,
        };
        device_adopt(&id, 0, WSKBD.make_softc(&id))
    };
    let parent = node(b"ukbd0", 0);
    let mut name = alloc::format!("wskbd{unit}").into_bytes();
    name.truncate(15);
    let dev = node(&name, unit);
    let (args, kbd) = kbd_of(a);
    file_offer(&parent, Offer::Kbd(kbd));
    WSKBD.attach(Some(&parent), &dev, &Aux::Typed(&args));
    withdraw_offer(&parent);
    enter_node(&KBD_NODES, &dev);
    dev
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::vec::Vec;
    use std::{assert, assert_eq};

    use super::*;

    /// What the fake keyboard's operations were called with: (operation, cookie, arguments).
    static CALLS: Mutex<Vec<(&'static str, usize, [i32; 4])>> = Mutex::new(Vec::new());

    fn record(op: &'static str, c: *mut c_void, args: [i32; 4]) {
        CALLS.lock().unwrap().push((op, c.addr(), args));
    }

    fn take_calls() -> Vec<(&'static str, usize, [i32; 4])> {
        core::mem::take(&mut *CALLS.lock().unwrap())
    }

    #[test]
    fn errors_of_the_c_s_int_keep_their_errno() {
        assert_eq!(errno(0), Ok(()));
        assert_eq!(errno(Errno::ENXIO as i32), Err(Errno::ENXIO));
        assert_eq!(errno(100_000), Err(Errno::EINVAL));
    }

    fn k_enable(v: *mut c_void, on: i32) -> i32 {
        record("enable", v, [on, 0, 0, 0]);
        if on == 0 { Errno::EBUSY as i32 } else { 0 }
    }
    fn k_set_leds(v: *mut c_void, leds: i32) {
        record("set_leds", v, [leds, 0, 0, 0]);
    }
    fn k_ioctl(
        v: *mut c_void,
        cmd: u64,
        _d: &mut [u8],
        _f: i32,
        p: Option<&Proc>,
    ) -> Result<bool, Errno> {
        record("ioctl", v, [cmd as i32, i32::from(p.is_some()), 0, 0]);
        Ok(cmd == 1)
    }

    static KBD_OPS: WskbdAccessops = WskbdAccessops {
        enable: k_enable,
        set_leds: k_set_leds,
        ioctl: k_ioctl,
    };

    #[test]
    fn a_keyboard_s_table_answers_as_the_kernel_s_trait() {
        let _g = crate::kern::subr_pool::tests::setup_real_memory();
        take_calls();
        let k = LegacyKbd {
            ops: &KBD_OPS,
            cookie: 0x33,
        };
        assert_eq!(k.enable(true), Ok(()));
        assert_eq!(k.enable(false), Err(Errno::EBUSY));
        k.set_leds(5);
        assert_eq!(k.ioctl(1, &mut [], 0), Ok(true));
        assert_eq!(k.ioctl(2, &mut [], 0), Ok(false));
        let calls = take_calls();
        assert!(calls.iter().all(|&(_, c, _)| c == 0x33));
        assert_eq!(calls[2], ("set_leds", 0x33, [5, 0, 0, 0]));
        assert_eq!(calls[3], ("ioctl", 0x33, [1, 0, 0, 0]));
    }

    /// A US keyboard's attachment arguments over [`KBD_OPS`].
    fn kbd_args() -> WskbddevAttachArgs {
        use sysdefs::dev::wscons::ksym::KB_US;

        static MAP: WskbdMapdata =
            WskbdMapdata::new(&crate::dev::usb::ukbdmap::UKBD_KEYDESCTAB, KB_US);
        WskbddevAttachArgs {
            console: 0,
            keymap: &MAP,
            accessops: &KBD_OPS,
            accesscookie: ptr::without_provenance_mut(0x44),
            audiocookie: ptr::null_mut(),
        }
    }

    /// The node `table` holds under `unit`, if any.
    fn node_at(table: &ReadMostly<Option<Nodes>>, unit: usize) -> Option<DevRef> {
        table.read().as_ref()?.get(unit)?.clone()
    }

    #[test]
    fn units_past_the_first_table_get_their_reports() {
        use kernel::dev::wscons::wskbd::{wskbd_do_open, wskbd_softc};
        use sysdefs::dev::wscons::io::WSCONS_EVENT_KEY_DOWN;

        let _g = crate::kern::subr_pool::tests::setup_real_memory();
        let a = kbd_args();
        // 17 keyboards: the first table holds 8, the table doubles twice (as `cd_devs`
        // grows in the C, with no limit)
        let devs: Vec<DevRef> = (0..=16).map(|u| wskbd_test_attach_unit(&a, u)).collect();
        assert!(KBD_NODES.read().as_ref().unwrap().len() > 16);
        for (u, d) in devs.iter().enumerate() {
            assert!(node_at(&KBD_NODES, u).is_some_and(|n| MArc::ptr_eq(&n, d)));
        }
        let last = &devs[16];
        let sc = wskbd_softc::<BsdProcGlue>(last).unwrap();
        let evar = sc.sc_base.me_evar();
        evar.wsevent_init().unwrap();
        wskbd_do_open(sc, evar).unwrap();
        wskbd_input(legacy_device(last), WSCONS_EVENT_KEY_DOWN, 4);
        assert_eq!(evar.lock().len(), 1);
        // its detach takes it out; a report then reaches nothing, the other units stay
        leave_node(&KBD_NODES, last);
        assert!(node_at(&KBD_NODES, 16).is_none());
        wskbd_input(legacy_device(last), WSCONS_EVENT_KEY_DOWN, 5);
        assert_eq!(evar.lock().len(), 1);
        assert!(node_at(&KBD_NODES, 15).is_some());
    }

    #[test]
    fn a_detach_leaves_a_later_node_of_its_unit_in_place() {
        let _g = crate::kern::subr_pool::tests::setup_real_memory();
        let a = kbd_args();
        let old = wskbd_test_attach_unit(&a, 3);
        let new = wskbd_test_attach_unit(&a, 3);
        leave_node(&KBD_NODES, &old);
        assert!(node_at(&KBD_NODES, 3).is_some_and(|n| MArc::ptr_eq(&n, &new)));
        leave_node(&KBD_NODES, &new);
        assert!(node_at(&KBD_NODES, 3).is_none());
        // a unit past the table, or negative, changes nothing
        leave_node(&MOUSE_NODES, &new);
        set_node(&MOUSE_NODES, -1, None, None);
        assert!(MOUSE_NODES.read().is_none());
    }

    #[test]
    fn an_offer_no_child_took_is_withdrawn() {
        let _g = crate::kern::subr_pool::tests::setup_real_memory();
        let a = kbd_args();
        let p = wskbd_test_attach_unit(&a, 0);
        let q = wskbd_test_attach_unit(&a, 1);
        let kbd = |cookie| {
            Offer::Kbd(LegacyKbd {
                ops: &KBD_OPS,
                cookie,
            })
        };
        file_offer(&p, kbd(1));
        file_offer(&q, kbd(2));
        withdraw_offer(&p);
        assert!(take(&p).is_none());
        // another parent's offer stays filed until its own attach takes it
        assert!(matches!(take_offer(&q), Offer::Kbd(k) if k.cookie == 2));
        assert!(OFFERS.lock().is_empty());
    }

    #[test]
    fn a_keyboard_s_reports_reach_its_kernel_node() {
        use kernel::dev::wscons::wskbd::{wskbd_do_open, wskbd_softc};
        use sysdefs::dev::wscons::io::WSCONS_EVENT_KEY_DOWN;
        use sysdefs::dev::wscons::ksym::KB_US;

        let _g = crate::kern::subr_pool::tests::setup_real_memory();
        static MAP: WskbdMapdata =
            WskbdMapdata::new(&crate::dev::usb::ukbdmap::UKBD_KEYDESCTAB, KB_US);
        let a = WskbddevAttachArgs {
            console: 0,
            keymap: &MAP,
            accessops: &KBD_OPS,
            accesscookie: ptr::without_provenance_mut(0x44),
            audiocookie: ptr::null_mut(),
        };
        let dev = wskbd_test_attach(&a);
        // the offer was taken, none is left
        assert!(OFFERS.lock().is_empty());
        let sc = wskbd_softc::<BsdProcGlue>(&dev).unwrap();
        let evar = sc.sc_base.me_evar();
        evar.wsevent_init().unwrap();
        wskbd_do_open(sc, evar).unwrap();
        wskbd_input(legacy_device(&dev), WSCONS_EVENT_KEY_DOWN, 4);
        assert_eq!(evar.lock().len(), 1);
    }
}
/* </TESTS> */

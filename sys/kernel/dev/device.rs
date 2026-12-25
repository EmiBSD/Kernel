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
 * Copyright (c) 1992, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * This software was developed by the Computer Systems Engineering group
 * at Lawrence Berkeley Laboratory under DARPA contract BG 91-66 and
 * contributed to Berkeley.
 *
 * All advertising materials mentioning features or use of this software
 * must display the following acknowledgement:
 *	This product includes software developed by the University of
 *	California, Lawrence Berkeley Laboratory.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 *	@(#)device.h	8.2 (Berkeley) 2/17/94
 */
/* </LICENSES> */

/* <CODE> */
//! The device tree's node and what a driver gives autoconfiguration: `<sys/device.h>`, the
//! types of `autoconf(9)` and `config_attach(9)`.
//!
//! Upstream: sys/sys/device.h @ 3ce1f3f79392
//! LZ: sys/sys/device.rs@e8249449d905
//!
//! A [`Device`] is `struct device`: its class, unit, name, the `cfdata[]` row that found it,
//! its parent, its flags and the links of the lists `kern/subr_autoconf.c` keeps
//! ([`crate::dev::autoconf`]). It is a counted block ([`DevRef`], `MArc<Device>`): the
//! driver's unit table holds one handle while it is attached (the C's `cd_devs` slot and
//! `dv_ref`), and whoever looked it up holds another. The driver's own state, which the C
//! allocates around the `struct device` (`ca_devsize`, the device first), is the node's
//! [`Device::softc`], a handle with its type erased that only the driver names
//! ([`AnyArc::downcast_ref`]).
//!
//! A driver is a [`DriverOps`] (the C's `struct cfattach` with its `struct cfdriver`'s name,
//! class, mode and units); a row of the machine's table is a [`ConfigRow`] (`struct
//! cfdata`), a [`Cfdata`] in the kernel's own ([`Ioconf`], `kernel::dev::<arch>::ioconf`).
//!
//! ## Deviations
//! - The suspend and resume functions (`request_sleep`, `sleep_state`, ...: `subr_suspend.c`,
//!   not ported) are not here; of what only they use, the `SLEEP_*` modes are. `loadfirmware`
//!   is `kernel::dev::firmload`'s.
//!
//! ## Redesign
//! - LZ's `Device` was the C's header, `#[repr(C)]` first in every softc, every member a
//!   `Cell`, `dv_list` a `queue.rs` link and `dv_ref` a count the code paired by hand; the
//!   driver cast the header back to its softc (`Device::softc::<T>()`, an `unsafe fn`). Here
//!   the node is its own counted block, written once when it is made (class, unit, name, row,
//!   parent) with the flags an atomic, linked on `alldevs` and the deferred queues through
//!   `PinEntry`s ([`hal::ds::pinlist`]), and the softc is an erased handle the node owns: no
//!   cast, no layout rule, and a node outlives every handle to it.
//! - `cd_devs`/`cd_ndevs` (a `mallocarray`ed array of raw pointers in `Cell`s) -> a
//!   [`UnitTable`] per driver: an `MArray` of handles in a cell keyed to the tree's lock,
//!   grown as `config_make_softc` grows the C's array.
//! - `void *aux` -> [`Aux`]; the `void *match` of `cfmatch_t` (LZ's `CfMatch`) -> [`Match`],
//!   which owns the softc made for an indirect bus's probe, so a losing one is dropped, not
//!   freed by hand.
//! - `struct cfattach`/`struct cfdriver` -> the trait [`DriverOps`]; `struct cfdata` -> the
//!   trait [`ConfigRow`], whose locators are [`ConfigRow::loc`] (N7.2b1a), and the machine's
//!   row [`Cfdata`] (N9.1): one driver object in place of `cf_attach` and `cf_driver`; the unit
//!   and the state, the two members that change once the kernel runs, are atomics, so
//!   `cfdata[]` is a plain `static`. `ioconf.c`'s tables are an [`Ioconf`].
//! - N7.2b1a: a native node that legacy code names (the parent of a legacy driver below a
//!   native bus) carries `bsd`'s legacy header in a set-once slot,
//!   [`Device::legacy_shadow`], so the header lives exactly as long as the node; nothing in
//!   the kernel reads it (scaffolding, docs/SCAFFOLDING.md).
//! - N7.3a: [`ConfigRow::flags`] (`cf_flags`, default 0), for a native driver whose attach
//!   reads its row's flags (viornd(4)'s request interval).
//! - N7.6 (decision 45): the typed driver model over [`DriverOps`], which keeps its API and
//!   stays what autoconfiguration calls and what a row names. A driver is a [`Driver`]: its
//!   `cfdriver` constants as associated constants, its bus as a [`Bus`] marker whose `Args`
//!   is what that bus hands its children (the C's `void *aux`, typed), its softc as a type.
//!   The one adapter [`Typed<D>`] implements [`DriverOps`] for every [`Driver`] and does once
//!   what every native driver wrote by hand: the softc's `malloc(M_DEVBUF)` with
//!   `config_make_softc`'s panic, the downcast of the bus's arguments (another bus's are a
//!   probe of 0, and at attach the bus's own panic, [`Bus::MISS`]) and the downcast of the
//!   softc, lent to `attach`, `detach` and `activate` as the C's first line casts `self`. A
//!   driver on the wrong bus does not compile; `docs/DRIVERS.md` is the guide.
//! - N7.14b: [`Root`], the bus of `config_rootfound(name, NULL)` (mainbus(4), softraid(4)),
//!   whose arguments are `()`; every native driver is a [`Driver`] since, and a hand-written
//!   [`DriverOps`] outside this file and the tests is refused (`cargo xtask drivers
//!   --check`, U92).

use core::any::Any;
use core::marker::PhantomData;
use core::sync::atomic::{AtomicI16, AtomicI32, Ordering};

use hal::ds::pinlist::PinEntry;
use hal::mem::malloc::{M_NOWAIT, MArc, MArray};
use hal::mem::pool::AnyArc;
use hal::sync::mutex::MutexedGuard;
use hal::sync::once::OnceStatic;
use hal::sync::rwlock::Guarded;

use crate::assert::kpanic;
use crate::dev::autoconf::TREE;
use crate::dev::disk::Nam2blk;
use sysdefs::base::errno::Errno;
use sysdefs::base::malloc::MINALLOCSIZE;

/// `DVACT_DEACTIVATE`: deactivate the device.
pub const DVACT_DEACTIVATE: i32 = 1;
/// `DVACT_QUIESCE`: warn the device about suspend.
pub const DVACT_QUIESCE: i32 = 2;
/// `DVACT_SUSPEND`: suspend the device.
pub const DVACT_SUSPEND: i32 = 3;
/// `DVACT_RESUME`: resume the device.
pub const DVACT_RESUME: i32 = 4;
/// `DVACT_WAKEUP`: tell device to recover after resume.
pub const DVACT_WAKEUP: i32 = 5;
/// `DVACT_POWERDOWN`: power device down.
pub const DVACT_POWERDOWN: i32 = 6;

/// `DVF_ACTIVE`: device is activated (`dv_flags`).
pub const DVF_ACTIVE: i32 = 0x0001;

/// `FSTATE_NOTFOUND`: has not been found.
pub const FSTATE_NOTFOUND: i16 = 0;
/// `FSTATE_FOUND`: has been found.
pub const FSTATE_FOUND: i16 = 1;
/// `FSTATE_STAR`: duplicable.
pub const FSTATE_STAR: i16 = 2;
/// `FSTATE_DNOTFOUND`: has not been found, and is disabled.
pub const FSTATE_DNOTFOUND: i16 = 3;
/// `FSTATE_DSTAR`: duplicable, and is disabled.
pub const FSTATE_DSTAR: i16 = 4;

/// `DETACH_FORCE`: force detachment; hardware gone (`config_detach`, `ca_detach`).
pub const DETACH_FORCE: i32 = 0x01;
/// `DETACH_QUIET`: don't print a notice.
pub const DETACH_QUIET: i32 = 0x02;

/// `CD_INDIRECT` (`cd_mode`): the children match against a preallocated softc.
pub const CD_INDIRECT: i32 = 1;
/// `CD_SKIPHIBERNATE`: not attached when unhibernating.
pub const CD_SKIPHIBERNATE: i32 = 2;
/// `CD_COCOVM`: allow a device on a VM employing confidential computing methods, e.g. AMD
/// SEV.
pub const CD_COCOVM: i32 = 4;

/// `QUIET`: print nothing (a `cfprint_t` result).
pub const QUIET: i32 = 0;
/// `UNCONF`: print " not configured\n".
pub const UNCONF: i32 = 1;
/// `UNSUPP`: print " not supported\n".
pub const UNSUPP: i32 = 2;

/// `SLEEP_RESUME` (`sleep_mode`).
pub const SLEEP_RESUME: i32 = 0;
/// `SLEEP_SUSPEND`.
pub const SLEEP_SUSPEND: i32 = 1;
/// `SLEEP_HIBERNATE`.
pub const SLEEP_HIBERNATE: i32 = 2;

/// `FIRMWARE_MAX`: the largest file `loadfirmware` reads (`kernel::dev::firmload`).
pub const FIRMWARE_MAX: usize = 24 * 1024 * 1024;

/// `M_DEVBUF` (`<sys/malloc.h>`): device driver memory, where the C allocates a softc and
/// `cd_devs`.
pub(crate) use sysdefs::base::malloc::M_DEVBUF;

/// `enum devclass`: minimal device classes. Note that all "system" device types are listed
/// here.
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(non_camel_case_types)] // OpenBSD names, verbatim, for grep-ability
pub enum Devclass {
    /// Generic, no special info.
    DV_DULL = 0,
    /// CPU (carries resource utilization).
    DV_CPU = 1,
    /// Disk drive (label, etc).
    DV_DISK = 2,
    /// Network interface.
    DV_IFNET = 3,
    /// Tape device.
    DV_TAPE = 4,
    /// Serial line interface (???).
    DV_TTY = 5,
}

pub use Devclass::*;

/// A handle of a node: the C's `struct device *` with its `dv_ref` (`device_ref` is the
/// clone, `device_unref` the drop).
pub type DevRef = MArc<Device>;

/// `void *aux`: what a bus says about the device it found, handed to every candidate's probe
/// and to the winner's attach.
pub enum Aux<'a> {
    /// A bus's arguments, typed by the bus and read back by its children (`downcast_ref`).
    Typed(&'a (dyn Any + Send + Sync)),
    /// A legacy bus's `void *`, as an address whose provenance was exposed: handed back to
    /// the legacy driver that reads it and never read here (scaffolding, docs/SCAFFOLDING.md).
    Legacy(usize),
}

impl<'a> Aux<'a> {
    /// The bus's arguments when they are a `T`; `None` for another bus's and for a legacy
    /// bus's `void *`.
    pub fn downcast_ref<T: Any>(&self) -> Option<&'a T> {
        match *self {
            Aux::Typed(a) => a.downcast_ref::<T>(),
            Aux::Legacy(_) => None,
        }
    }
}

/// The `void *match` of `cfmatch_t`/`cfscan_t`: the row being tried, or, below an indirect
/// (`CD_INDIRECT`) bus, a softc already made for it. Owned: a losing softc is dropped.
pub enum Match {
    /// The usual case: the `cfdata[]` row.
    Row(&'static dyn ConfigRow),
    /// Below a `CD_INDIRECT` parent: the node `config_make_softc` made for the row.
    Softc(DevRef),
}

impl Match {
    /// The `cfdata[]` row: the match itself, or the softc's `dv_cfdata`.
    pub fn row(&self) -> &'static dyn ConfigRow {
        match self {
            Match::Row(row) => *row,
            Match::Softc(dev) => dev.row,
        }
    }
}

/// What `config_make_softc` writes into a new device before its driver sees it: the
/// driver's softc is made from it ([`DriverOps::make_softc`]).
pub struct Ident<'a> {
    /// `dv_class`.
    pub class: Devclass,
    /// `dv_unit`.
    pub unit: i32,
    /// `dv_xname`, NUL-terminated.
    pub xname: &'a [u8; 16],
    /// `dv_cfdata`.
    pub row: &'static dyn ConfigRow,
    /// `dv_parent`; `None` for a root.
    pub parent: Option<&'a DevRef>,
}

/// `dc_func`: a deferred configuration's function, given the device and its argument.
pub type DeferFn = fn(&DevRef, Option<&AnyArc>);

/// `struct deferred_config` without its device and link, which are the node's: the function
/// `config_defer`/`config_mountroot` queue and its argument.
pub struct Deferred {
    /// `dc_func`.
    pub func: DeferFn,
    /// What the function needs besides the device (a legacy driver's `fn(&Device)`).
    pub arg: Option<AnyArc>,
}

/// `struct device`: a node of the device tree.
pub struct Device {
    /// `dv_class`.
    class: Devclass,
    /// `dv_unit`.
    unit: i32,
    /// `dv_xname`: name + unit, NUL-terminated.
    xname: [u8; 16],
    /// `dv_cfdata`: the row that found us.
    row: &'static dyn ConfigRow,
    /// `dv_parent`; `None` for a root. A child holds its parent alive.
    parent: Option<DevRef>,
    /// `dv_flags` (`DVF_*`).
    flags: AtomicI32,
    /// The driver's softc, typed by the driver alone.
    softc: AnyArc,
    /// Scaffolding (docs/SCAFFOLDING.md): `bsd`'s legacy header of a native node, made by
    /// `bsd`'s shim the first time legacy code names the node (a legacy child's parent), and
    /// owned by the node.
    legacy: OnceStatic<AnyArc>,
    /// \[TREE\] `dv_list`: `alldevs`.
    pub(crate) all: PinEntry<Device>,
    /// \[TREE\] the `deferred_config_queue` link (`dc_queue`).
    pub(crate) deferred: PinEntry<Device>,
    /// \[TREE\] the `mountroot_config_queue` link.
    pub(crate) mountroot: PinEntry<Device>,
    /// \[TREE\] the deferred function while `deferred` is linked, with the node's own handle
    /// (the queue's reference: the C's `dc_dev`).
    pub(crate) defer_slot: Guarded<Option<(Deferred, DevRef)>>,
    /// \[TREE\] the same for `mountroot`.
    pub(crate) mountroot_slot: Guarded<Option<(Deferred, DevRef)>>,
}

hal::pin_adapter!(
    /// `alldevs`, through `Device::all`.
    pub(crate) AllLink: Device, all
);

hal::pin_adapter!(
    /// `deferred_config_queue`, through `Device::deferred`.
    pub(crate) DeferLink: Device, deferred
);

hal::pin_adapter!(
    /// `mountroot_config_queue`, through `Device::mountroot`.
    pub(crate) MountrootLink: Device, mountroot
);

impl Device {
    /// A node for `id` holding `softc`, one handle. The C's `malloc(ca_devsize)` of the
    /// device, which fails by `panic(9)` as `config_make_softc`'s.
    pub(crate) fn new(id: &Ident<'_>, flags: i32, softc: AnyArc) -> DevRef {
        let node = Device {
            class: id.class,
            unit: id.unit,
            xname: *id.xname,
            row: id.row,
            parent: id.parent.cloned(),
            flags: AtomicI32::new(flags),
            softc,
            legacy: OnceStatic::new(),
            all: PinEntry::new(),
            deferred: PinEntry::new(),
            mountroot: PinEntry::new(),
            defer_slot: Guarded::new_static_mutexed(&TREE, None),
            mountroot_slot: Guarded::new_static_mutexed(&TREE, None),
        };
        match MArc::new(M_DEVBUF, M_NOWAIT, node) {
            Some(dev) => dev,
            None => kpanic(format_args!(
                "config_make_softc: allocation for device softc failed"
            )),
        }
    }

    /// `dv_class`.
    pub fn class(&self) -> Devclass {
        self.class
    }

    /// `dv_unit`.
    pub fn unit(&self) -> i32 {
        self.unit
    }

    /// `dv_xname`, NUL-terminated.
    pub fn xname_bytes(&self) -> &[u8; 16] {
        &self.xname
    }

    /// `dv_xname` as a string (`"com0"`), as the C prints it with `%s`.
    pub fn xname(&self) -> &str {
        let len = self.xname.iter().position(|&b| b == 0).unwrap_or(16);
        core::str::from_utf8(&self.xname[..len]).unwrap_or("?")
    }

    /// `dv_cfdata`.
    pub fn row(&self) -> &'static dyn ConfigRow {
        self.row
    }

    /// The driver: `dv_cfdata->cf_attach` with its `cf_driver`.
    pub fn driver(&self) -> &'static dyn DriverOps {
        self.row.driver()
    }

    /// `dv_parent`.
    pub fn parent(&self) -> Option<&DevRef> {
        self.parent.as_ref()
    }

    /// `dv_flags`.
    pub fn flags(&self) -> i32 {
        self.flags.load(Ordering::Relaxed)
    }

    /// `dv_flags = flags`, told to the driver (a legacy header's mirror).
    pub(crate) fn set_flags(&self, flags: i32) {
        self.flags.store(flags, Ordering::Relaxed);
        self.driver().flags_set(self, flags);
    }

    /// The driver's softc, which the driver names by its type (`(struct foo_softc *)self`).
    pub fn softc(&self) -> &AnyArc {
        &self.softc
    }

    /// Scaffolding (docs/SCAFFOLDING.md): the slot of `bsd`'s legacy header for a native
    /// node, which `bsd`'s shim fills once and only it names (a legacy driver's node needs
    /// none: its softc is that header). Freed with the node.
    pub fn legacy_shadow(&self) -> &OnceStatic<AnyArc> {
        &self.legacy
    }

    /// `dv_parent == parent`.
    pub fn is_child_of(&self, parent: &DevRef) -> bool {
        self.parent
            .as_ref()
            .is_some_and(|p| MArc::ptr_eq(p, parent))
    }
}

/// `cd_devs` and `cd_ndevs` of one driver: its attached devices, by unit.
pub struct UnitTable {
    /// \[TREE\] the slots, `None` before the first unit and after the last detach.
    slots: Guarded<Option<MArray<Option<DevRef>>>>,
}

impl UnitTable {
    /// `{ NULL, .., 0 }`: no units yet.
    pub const fn new() -> Self {
        Self {
            slots: Guarded::new_static_mutexed(&TREE, None),
        }
    }

    /// `cd->cd_devs[unit]` with a reference, whatever its state; `None` outside the array or
    /// for an empty slot.
    pub fn get(&self, unit: i32) -> Option<DevRef> {
        let w = TREE.lock();
        self.get_in(&w, unit).cloned()
    }

    /// `cd_ndevs`.
    pub fn len(&self) -> usize {
        let w = TREE.lock();
        self.len_in(&w)
    }

    /// `cd_ndevs == 0`.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// `cd->cd_devs[unit]`, for the tree's lock holder.
    pub(crate) fn get_in<'a>(
        &'a self,
        w: &'a MutexedGuard<'_, ()>,
        unit: i32,
    ) -> Option<&'a DevRef> {
        let slots = self.slots.get(w).as_ref()?;
        slots.get(usize::try_from(unit).ok()?)?.as_ref()
    }

    /// `cd_ndevs`, for the tree's lock holder.
    pub(crate) fn len_in(&self, w: &MutexedGuard<'_, ()>) -> usize {
        self.slots.get(w).as_ref().map_or(0, |s| s.len())
    }

    /// `config_make_softc`'s "expand the array": room for `unit`, doubling from
    /// `MINALLOCSIZE / sizeof(void *)` as the C does. The new length when it grew.
    pub(crate) fn grow(&self, w: &mut MutexedGuard<'_, ()>, unit: i32) -> Option<usize> {
        let unit = usize::try_from(unit).unwrap_or(0);
        let old = self.len_in(w);
        if unit < old {
            return None;
        }
        let mut new = if old == 0 {
            MINALLOCSIZE / size_of::<usize>()
        } else {
            old * 2
        };
        while new <= unit {
            new *= 2;
        }
        self.resize(w, new, old);
        Some(new)
    }

    /// `cd_ndevs = len` when it is smaller (`rdattach`'s array of exactly its units). The new
    /// length when it grew.
    pub(crate) fn grow_exact(&self, w: &mut MutexedGuard<'_, ()>, len: usize) -> Option<usize> {
        let old = self.len_in(w);
        if len <= old {
            return None;
        }
        self.resize(w, len, old);
        Some(len)
    }

    /// A new array of `new` slots holding the `old` ones (`mallocarray`, the copy, `free`).
    fn resize(&self, w: &mut MutexedGuard<'_, ()>, new: usize, old: usize) {
        let slot = self.slots.get_mut(w);
        let mut prev = slot.take();
        let Some(grown) = MArray::new(M_DEVBUF, M_NOWAIT, new, |i| {
            prev.as_mut()
                .and_then(|p| p.get_mut(i))
                .and_then(Option::take)
        }) else {
            kpanic(format_args!(
                "config_make_softc: {}ing dev array",
                if old != 0 { "expand" } else { "creat" }
            ));
        };
        *slot = Some(grown);
    }

    /// `cd->cd_devs[unit] = dev`: the slot's old handle, for the caller to drop.
    pub(crate) fn set(
        &self,
        w: &mut MutexedGuard<'_, ()>,
        unit: i32,
        dev: Option<DevRef>,
    ) -> Option<DevRef> {
        let i = usize::try_from(unit).ok();
        let slot = self
            .slots
            .get_mut(w)
            .as_mut()
            .and_then(|s| i.and_then(|i| s.get_mut(i)));
        match slot {
            Some(s) => core::mem::replace(s, dev),
            None => kpanic(format_args!("autoconf: unit {unit} outside cd_devs")),
        }
    }

    /// No unit in use: the array goes (`free(cd->cd_devs)`, `cd_ndevs = 0`), handed to the
    /// caller to drop. `None` when a unit is still in use or there is no array.
    pub(crate) fn release_if_vacant(
        &self,
        w: &mut MutexedGuard<'_, ()>,
    ) -> Option<MArray<Option<DevRef>>> {
        let slot = self.slots.get_mut(w);
        if slot.as_ref().is_some_and(|s| s.iter().all(Option::is_none)) {
            slot.take()
        } else {
            None
        }
    }
}

impl UnitTable {
    /// Host tests: the array forgotten, neither freed nor its handles dropped (they are an
    /// earlier test's memory, leaked with it).
    #[cfg(any(test, feature = "doubles"))]
    pub(crate) fn forget(&self, w: &mut MutexedGuard<'_, ()>) {
        if let Some(slots) = self.slots.get_mut(w).take() {
            core::mem::forget(slots);
        }
    }
}

impl Default for UnitTable {
    fn default() -> Self {
        Self::new()
    }
}

/// The one adapter from a typed [`Driver`] to the [`DriverOps`] autoconfiguration calls and a
/// `cfdata[]` row names (`Cfdata::new(&VIORND, ..)`, `static VIORND: Typed<ViorndDriver>`):
/// `struct cfattach` with its `cfdriver` for the driver `D`.
pub struct Typed<D: Driver>(PhantomData<D>);

impl<D: Driver> Typed<D> {
    /// The driver's attachment, for its `static`.
    pub const NEW: Self = Self(PhantomData);

    /// The softc of `dev`, a node this driver made: [`Typed::make_softc`] made it a
    /// `D::Softc`, and only this driver's methods are handed the node, so a miss is a broken
    /// tree and panics.
    fn softc_of(dev: &Device) -> &D::Softc {
        match dev.softc().downcast_ref::<D::Softc>() {
            Some(sc) => sc,
            None => kpanic(format_args!(
                "{}: not a {}",
                dev.xname(),
                core::str::from_utf8(D::NAME).unwrap_or("?")
            )),
        }
    }
}

/// `struct cfattach` with its `struct cfdriver`'s constants: one object per driver
/// attachment, which autoconfiguration calls as the C calls through `cf_attach`.
pub trait DriverOps: Sync + 'static {
    /// `cd_name`.
    fn name(&self) -> &'static [u8];
    /// `cd_class`.
    fn class(&self) -> Devclass;
    /// `cd_mode` (`CD_*`).
    fn mode(&self) -> i32;
    /// `cd_devs`, `cd_ndevs`: one table per `cfdriver`.
    fn units(&self) -> &'static UnitTable;
    /// `malloc(ca_devsize, M_DEVBUF, M_NOWAIT | M_ZERO)` and the header: the driver's softc
    /// for the device `id` describes.
    fn make_softc(&self, id: &Ident<'_>) -> AnyArc;
    /// `ca_match`: a match level, 0 for no match; `parent` is `None` for a root.
    fn probe(&self, parent: Option<&DevRef>, m: &Match, aux: &Aux<'_>) -> i32;
    /// `ca_attach(parent, self, aux)`.
    fn attach(&self, parent: Option<&DevRef>, dev: &DevRef, aux: &Aux<'_>);
    /// `ca_detach(self, flags)`; a NULL `ca_detach` is `EOPNOTSUPP`.
    fn detach(&self, _dev: &DevRef, _flags: i32) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// `ca_activate(self, act)`; `None` for a NULL one (`config_suspend` then hands `act` to
    /// the children).
    fn activate(&self, _dev: &DevRef, _act: i32) -> Option<Result<(), Errno>> {
        None
    }
    /// Scaffolding (docs/SCAFFOLDING.md): `dv_flags` changed, for a legacy header's mirror.
    fn flags_set(&self, _dev: &Device, _flags: i32) {}
    /// Scaffolding: `cd_devs[unit]` changed, for a legacy `cd_devs` mirror.
    fn unit_set(&self, _unit: i32, _dev: Option<&Device>) {}
    /// Scaffolding: `cd_ndevs` changed (0: the array went), for a legacy mirror.
    fn units_resized(&self, _len: usize) {}
}

/// One row of `cfdata[]` (`struct cfdata`): its constants, and the two members attach and
/// detach change. Rows are `'static` (the machine's table); `Any`, so a legacy row is named
/// back by its type.
pub trait ConfigRow: Any + Sync {
    /// `cf_attach` with its `cf_driver`.
    fn driver(&'static self) -> &'static dyn DriverOps;
    /// `cf_parents`: the potential parents, as indices into `cfdata[]` (a negative one ends
    /// the list, as the C's `-1`).
    fn parents(&self) -> &'static [i16];
    /// `cf_starunit1`: 1st usable unit number by STAR.
    fn starunit1(&self) -> i16;
    /// `cf_unit`: the unit number (the next one, for a starred row).
    fn unit(&self) -> i16;
    /// `cf_unit = unit`.
    fn set_unit(&self, unit: i16);
    /// `cf_fstate` (`FSTATE_*`).
    fn fstate(&self) -> i16;
    /// `cf_fstate = fstate`.
    fn set_fstate(&self, fstate: i16);
    /// `cf_loc[i]`: the row's `i`-th locator (machine dependent: an FDT bus's `early` pass is
    /// locator 0), `None` past the row's locators; a row without locators has none.
    fn loc(&self, _i: usize) -> Option<i64> {
        None
    }
    /// `cf_flags`: the flags `config(8)` gives the row (`viornd* at virtio? flags 0x1000`), read
    /// by its driver's attach; a row that names none has 0.
    fn flags(&self) -> i32 {
        0
    }
}

/// One entry of a machine's `cfdata[]` (`struct cfdata`), as `config(8)` writes it. The two
/// members attach and detach change are atomics (they change at boot and under the kernel
/// lock, as the C's plain stores do), so the machine's table is a plain `static`; the others
/// change only in the copy `boot -c` edits ([`crate::dev::userconf::IoconfEdit`]).
pub struct Cfdata {
    /// `cf_attach` with its `cf_driver`: the config driver. `None` is a free slot, the C's
    /// NULL `cf_attach`.
    pub(crate) driver: Option<&'static dyn DriverOps>,
    /// `cf_unit`: unit number.
    unit: AtomicI16,
    /// `cf_fstate`: finding state (`FSTATE_*`).
    fstate: AtomicI16,
    /// `cf_loc`: locators (machine dependent).
    pub(crate) loc: &'static [i64],
    /// `cf_flags`: flags from config.
    pub(crate) flags: i32,
    /// `cf_parents`: potential parents.
    pub(crate) parents: &'static [i16],
    /// `cf_locnames`: where the locators' names start in [`Ioconf::locnamp`].
    pub(crate) locnames: i32,
    /// `cf_starunit1`: 1st usable unit number by STAR.
    pub(crate) starunit1: i16,
}

impl Cfdata {
    /// The row of `driver`, its columns in `struct cfdata`'s order.
    #[allow(clippy::too_many_arguments)] // the C struct's members, in order
    pub const fn new(
        driver: &'static dyn DriverOps,
        unit: i16,
        fstate: i16,
        loc: &'static [i64],
        flags: i32,
        parents: &'static [i16],
        locnames: i32,
        starunit1: i16,
    ) -> Self {
        Self {
            driver: Some(driver),
            unit: AtomicI16::new(unit),
            fstate: AtomicI16::new(fstate),
            loc,
            flags,
            parents,
            locnames,
            starunit1,
        }
    }

    /// `{0}`: one of the free slots `config(8)` leaves at the table's end for UKC's `add`.
    pub const fn free() -> Self {
        Self {
            driver: None,
            unit: AtomicI16::new(0),
            fstate: AtomicI16::new(0),
            loc: &[],
            flags: 0,
            parents: &[],
            locnames: 0,
            starunit1: 0,
        }
    }
}

/// `cfdata[to] = cfdata[from]`, the C's structure assignment.
impl Clone for Cfdata {
    fn clone(&self) -> Self {
        Self {
            driver: self.driver,
            unit: AtomicI16::new(self.unit()),
            fstate: AtomicI16::new(self.fstate()),
            loc: self.loc,
            flags: self.flags,
            parents: self.parents,
            locnames: self.locnames,
            starunit1: self.starunit1,
        }
    }
}

impl ConfigRow for Cfdata {
    fn driver(&'static self) -> &'static dyn DriverOps {
        match self.driver {
            Some(d) => d,
            // The rows autoconfiguration sees end at the first free slot.
            None => kpanic(format_args!("cfdata: a free slot has no driver")),
        }
    }
    fn parents(&self) -> &'static [i16] {
        self.parents
    }
    fn starunit1(&self) -> i16 {
        self.starunit1
    }
    fn unit(&self) -> i16 {
        self.unit.load(Ordering::Relaxed)
    }
    fn set_unit(&self, unit: i16) {
        self.unit.store(unit, Ordering::Relaxed);
    }
    fn fstate(&self) -> i16 {
        self.fstate.load(Ordering::Relaxed)
    }
    fn set_fstate(&self, fstate: i16) {
        self.fstate.store(fstate, Ordering::Relaxed);
    }
    fn loc(&self, i: usize) -> Option<i64> {
        self.loc.get(i).copied()
    }
    fn flags(&self) -> i32 {
        self.flags
    }
}

/// One entry of `pdevinit[]` (`struct pdevinit`) with its name (`pdevnames[]`, `config(8)`'s
/// other array in the same order): pseudo-device attach information.
#[derive(Clone, Copy)]
pub struct Pdevinit {
    /// `pdevnames[i]`.
    pub name: &'static [u8],
    /// `pdev_attach`: attach function.
    pub attach: fn(i32),
    /// `pdev_count`: how many to attach; a negative count is one `boot -c` disabled.
    pub count: i32,
}

impl Pdevinit {
    /// `pseudo-device <name> <count>`, attached by `attach`.
    pub const fn new(name: &'static [u8], attach: fn(i32), count: i32) -> Self {
        Self {
            name,
            attach,
            count,
        }
    }
}

/// `ioconf.c`: the tables `config(8)` writes for a machine, with its `nam2blk[]` (the
/// machine's `autoconf.c`). The machine's are a `static`
/// (`kernel::dev::arm64::ioconf::IOCONF`); what `boot -c` leaves is another.
#[derive(Clone, Copy)]
pub struct Ioconf {
    /// `cfdata[]`, in attach order; the first free slot ends it, and a machine's own table has
    /// none.
    pub cfdata: &'static [Cfdata],
    /// `cfroots[]`: the root rows, as indices into `cfdata` (no terminating `-1`).
    pub roots: &'static [i16],
    /// `pdevinit[]` with `pdevnames[]`, in attach order (no terminating entry).
    pub pdevinit: &'static [Pdevinit],
    /// `locnames[]`: every locator name, once.
    pub locnames: &'static [&'static [u8]],
    /// `locnamp[]`: runs of indices into `locnames`, each ended by `-1`.
    pub locnamp: &'static [i16],
    /// `nam2blk[]`: the disk drivers' names and block majors.
    pub nam2blk: &'static [Nam2blk],
}

/// A bus children attach to (config(8)'s interface attribute: `fdt`, `virtio`, `pci`,
/// `pcibus`, ...): the type of what it hands each candidate. One marker type per bus, beside
/// its arguments in `kernel::dev::<bus>`.
pub trait Bus: 'static {
    /// What the bus hands its children's probe and attach (the C's `struct
    /// fdt_attach_args`, `struct virtio_attach_args`, ...).
    type Args: Any + Send + Sync;
    /// The end of the panic of an attach handed another bus's arguments,
    /// `"<xname>: <MISS>"` (autoconfiguration never does: the probe answered 0).
    const MISS: &'static str;
}

/// The root of the device tree (`config_rootfound(name, NULL)`): the bus of a driver attached
/// at the root, `mainbus0 at root`, `softraid0 at root`. It hands its child no arguments, so
/// the root's caller passes `Aux::Typed(&())`.
pub struct Root;

impl Bus for Root {
    type Args = ();
    const MISS: &'static str = "not attached at the root";
}

/// A driver: the C's `struct cfattach` with its `struct cfdriver`, typed by its bus and its
/// softc. A row names it through [`Typed<D>`].
pub trait Driver: Sync + 'static {
    /// `cd_name`.
    const NAME: &'static [u8];
    /// `cd_class`.
    const CLASS: Devclass;
    /// `cd_mode` (`CD_*`).
    const MODE: i32 = 0;
    /// The bus the driver attaches to: its probe and attach get that bus's arguments only.
    type Bus: Bus;
    /// The driver's softc, the node's ([`Device::softc`]).
    type Softc: Any + Send + Sync;
    /// `cd_devs`, `cd_ndevs`: the driver's units.
    fn units() -> &'static UnitTable;
    /// The softc of the device `id` describes (`ca_devsize` bytes, zeroed, and what the
    /// driver's attach writes first); [`Typed`] allocates it.
    fn softc(id: &Ident<'_>) -> Self::Softc;
    /// `ca_match`: a match level, 0 for no match; `parent` is `None` for a root.
    fn probe(parent: Option<&DevRef>, m: &Match, args: &<Self::Bus as Bus>::Args) -> i32;
    /// `ca_attach(parent, self, aux)`, with the softc `self` is.
    fn attach(
        parent: Option<&DevRef>,
        dev: &DevRef,
        sc: &Self::Softc,
        args: &<Self::Bus as Bus>::Args,
    );
    /// `ca_detach(self, flags)`; a NULL `ca_detach` is `EOPNOTSUPP`.
    fn detach(_dev: &DevRef, _sc: &Self::Softc, _flags: i32) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// `ca_activate(self, act)`; `None` for a NULL one (`config_suspend` then hands `act` to
    /// the children).
    fn activate(_dev: &DevRef, _sc: &Self::Softc, _act: i32) -> Option<Result<(), Errno>> {
        None
    }
}

impl<D: Driver> DriverOps for Typed<D> {
    fn name(&self) -> &'static [u8] {
        D::NAME
    }
    fn class(&self) -> Devclass {
        D::CLASS
    }
    fn mode(&self) -> i32 {
        D::MODE
    }
    fn units(&self) -> &'static UnitTable {
        D::units()
    }
    fn make_softc(&self, id: &Ident<'_>) -> AnyArc {
        match MArc::new(M_DEVBUF, M_NOWAIT, D::softc(id)) {
            Some(sc) => MArc::erase(sc),
            None => kpanic(format_args!(
                "config_make_softc: allocation for device softc failed"
            )),
        }
    }
    fn probe(&self, parent: Option<&DevRef>, m: &Match, aux: &Aux<'_>) -> i32 {
        aux.downcast_ref::<<D::Bus as Bus>::Args>()
            .map_or(0, |args| D::probe(parent, m, args))
    }
    fn attach(&self, parent: Option<&DevRef>, dev: &DevRef, aux: &Aux<'_>) {
        let Some(args) = aux.downcast_ref::<<D::Bus as Bus>::Args>() else {
            kpanic(format_args!("{}: {}", dev.xname(), <D::Bus as Bus>::MISS));
        };
        D::attach(parent, dev, Self::softc_of(dev), args);
    }
    fn detach(&self, dev: &DevRef, flags: i32) -> Result<(), Errno> {
        D::detach(dev, Self::softc_of(dev), flags)
    }
    fn activate(&self, dev: &DevRef, act: i32) -> Option<Result<(), Errno>> {
        D::activate(dev, Self::softc_of(dev), act)
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests for `<sys/device.h>`'s kernel half: the constants, the classes and the unit
    // table (the node itself is exercised by `crate::dev::autoconf`'s tests).

    use std::{assert, assert_eq};

    use super::*;

    #[test]
    fn devclass_values_follow_the_c_enum() {
        assert_eq!(DV_DULL as i32, 0);
        assert_eq!(DV_DISK as i32, 2);
        assert_eq!(DV_TTY as i32, 5);
    }

    #[test]
    fn a_row_that_names_no_flags_has_none() {
        /// A row of constants only: no locators, no flags.
        struct Bare;
        impl ConfigRow for Bare {
            fn driver(&'static self) -> &'static dyn DriverOps {
                panic!("never attached")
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
                FSTATE_NOTFOUND
            }
            fn set_fstate(&self, _fstate: i16) {}
        }
        assert_eq!(Bare.flags(), 0);
        assert_eq!(Bare.loc(0), None);
    }

    /// A row of the machine's table: its columns, `cf_flags` among them, nothing past its
    /// locators, and the driver it names; `cfdata[to] = cfdata[from]` copies every one.
    #[test]
    fn a_row_gives_its_columns_and_a_copy_is_the_whole_row() {
        static ROW: Cfdata = Cfdata::new(&TEST, 1, FSTATE_STAR, &[1, -1], 0x1000, &[0, 3], 6, 2);
        let copy: &'static Cfdata = std::boxed::Box::leak(std::boxed::Box::new(ROW.clone()));
        for cf in [&ROW, copy] {
            let native: &dyn DriverOps = &TEST;
            assert!(core::ptr::addr_eq(cf.driver(), native));
            assert_eq!(cf.driver().name(), b"tst");
            assert_eq!((cf.unit(), cf.fstate()), (1, FSTATE_STAR));
            assert_eq!([cf.loc(0), cf.loc(1), cf.loc(2)], [Some(1), Some(-1), None]);
            assert_eq!((cf.flags(), cf.starunit1()), (0x1000, 2));
            assert_eq!(cf.parents(), [0, 3]);
            assert_eq!(cf.locnames, 6);
        }
        copy.set_unit(7);
        copy.set_fstate(FSTATE_DSTAR);
        assert_eq!((copy.unit(), copy.fstate()), (7, FSTATE_DSTAR));
        assert_eq!((ROW.unit(), ROW.fstate()), (1, FSTATE_STAR));
        assert!(Cfdata::free().driver.is_none());
    }

    #[test]
    fn a_unit_table_starts_without_units() {
        static UT: UnitTable = UnitTable::new();
        let _mem = crate::testutil::memory();
        crate::testutil::install();
        assert!(UT.is_empty());
        assert!(UT.get(0).is_none());
        assert!(UT.get(-1).is_none());
    }

    #[test]
    fn a_unit_table_grows_as_the_c_array() {
        let _mem = crate::testutil::memory();
        crate::testutil::install();
        let ut = UnitTable::new();
        let mut w = TREE.lock();
        // MINALLOCSIZE / sizeof(void *), then doubling past the unit.
        assert_eq!(ut.grow(&mut w, 0), Some(2));
        assert_eq!(ut.grow(&mut w, 1), None);
        assert_eq!(ut.grow(&mut w, 2), Some(4));
        assert_eq!(ut.grow(&mut w, 9), Some(16));
        assert_eq!(ut.grow_exact(&mut w, 8), None);
        assert_eq!(ut.len_in(&w), 16);
        assert!(ut.release_if_vacant(&mut w).is_some(), "no unit in use");
        assert_eq!(ut.len_in(&w), 0);
        assert_eq!(ut.grow_exact(&mut w, 1), Some(1), "rdattach's exact array");
    }

    /// A bus whose arguments are a `u32`.
    struct TestBus;

    impl Bus for TestBus {
        type Args = u32;
        const MISS: &'static str = "not a test bus's arguments";
    }

    /// A driver on [`TestBus`] whose softc counts: made with its unit, the attach adds the
    /// bus's argument.
    struct TestDriver;

    static TEST_UNITS: UnitTable = UnitTable::new();
    static TEST: Typed<TestDriver> = Typed::NEW;

    impl Driver for TestDriver {
        const NAME: &'static [u8] = b"tst";
        const CLASS: Devclass = DV_DISK;
        const MODE: i32 = CD_INDIRECT;
        type Bus = TestBus;
        type Softc = AtomicI32;
        fn units() -> &'static UnitTable {
            &TEST_UNITS
        }
        fn softc(id: &Ident<'_>) -> AtomicI32 {
            AtomicI32::new(id.unit)
        }
        fn probe(_parent: Option<&DevRef>, _m: &Match, args: &u32) -> i32 {
            i32::try_from(*args).unwrap_or(0)
        }
        fn attach(_parent: Option<&DevRef>, _dev: &DevRef, sc: &AtomicI32, args: &u32) {
            sc.fetch_add(i32::try_from(*args).unwrap_or(0), Ordering::Relaxed);
        }
    }

    /// `tst* at testbus?`.
    struct TestRow;

    impl ConfigRow for TestRow {
        fn driver(&'static self) -> &'static dyn DriverOps {
            &TEST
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
            FSTATE_STAR
        }
        fn set_fstate(&self, _fstate: i16) {}
    }

    static TEST_ROW: TestRow = TestRow;

    /// `tst3`'s identity.
    fn tst3(xname: &[u8; 16]) -> Ident<'_> {
        Ident {
            class: DV_DISK,
            unit: 3,
            xname,
            row: &TEST_ROW,
            parent: None,
        }
    }

    const TST3: [u8; 16] = *b"tst3\0\0\0\0\0\0\0\0\0\0\0\0";

    #[test]
    fn a_typed_driver_answers_its_constants() {
        assert_eq!(TEST.name(), b"tst");
        assert_eq!(TEST.class(), DV_DISK);
        assert_eq!(TEST.mode(), CD_INDIRECT);
        assert!(core::ptr::eq(TEST.units(), &TEST_UNITS));
    }

    #[test]
    fn a_typed_probe_of_another_bus_is_zero() {
        let m = Match::Row(&TEST_ROW);
        assert_eq!(TEST.probe(None, &m, &Aux::Typed(&7u32)), 7);
        assert_eq!(
            TEST.probe(None, &m, &Aux::Typed(&7u64)),
            0,
            "another bus's arguments"
        );
        assert_eq!(
            TEST.probe(None, &m, &Aux::Legacy(0x1000)),
            0,
            "a legacy bus's"
        );
        assert_eq!(Aux::Typed(&7u32).downcast_ref::<u32>(), Some(&7));
        assert_eq!(Aux::Legacy(0x1000).downcast_ref::<u32>(), None);
    }

    #[test]
    fn a_typed_softc_is_allocated_and_lent_back() {
        let _mem = crate::testutil::memory();
        crate::testutil::install();
        let id = tst3(&TST3);
        let sc = TEST.make_softc(&id);
        assert_eq!(
            sc.downcast_ref::<AtomicI32>()
                .map(|s| s.load(Ordering::Relaxed)),
            Some(3),
            "the driver's softc, made from the identity"
        );
        let dev = Device::new(&id, 0, sc);
        TEST.attach(None, &dev, &Aux::Typed(&4u32));
        assert_eq!(
            dev.softc()
                .downcast_ref::<AtomicI32>()
                .map(|s| s.load(Ordering::Relaxed)),
            Some(7),
            "the attach was lent the node's softc"
        );
        assert_eq!(
            TEST.detach(&dev, 0),
            Err(Errno::EOPNOTSUPP),
            "a NULL ca_detach"
        );
        assert_eq!(
            TEST.activate(&dev, DVACT_SUSPEND),
            None,
            "a NULL ca_activate"
        );
    }

    #[test]
    #[should_panic(expected = "tst3: not a test bus's arguments")]
    fn a_typed_attach_of_another_bus_panics_with_the_bus_text() {
        let _mem = crate::testutil::memory();
        crate::testutil::install();
        let id = tst3(&TST3);
        let dev = Device::new(&id, 0, TEST.make_softc(&id));
        TEST.attach(None, &dev, &Aux::Typed(&4u64));
    }

    #[test]
    #[should_panic(expected = "tst3: not a tst")]
    fn a_typed_attach_of_another_softc_panics() {
        let _mem = crate::testutil::memory();
        crate::testutil::install();
        let id = tst3(&TST3);
        let Some(other) = MArc::new(M_DEVBUF, M_NOWAIT, 0u8) else {
            panic!("no memory");
        };
        let dev = Device::new(&id, 0, MArc::erase(other));
        TEST.attach(None, &dev, &Aux::Typed(&4u32));
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        let defs = crate::reftest::defines("sys/sys/device.h");
        let ours: &[(&str, i64)] = &[
            ("DVACT_DEACTIVATE", DVACT_DEACTIVATE.into()),
            ("DVACT_QUIESCE", DVACT_QUIESCE.into()),
            ("DVACT_SUSPEND", DVACT_SUSPEND.into()),
            ("DVACT_RESUME", DVACT_RESUME.into()),
            ("DVACT_WAKEUP", DVACT_WAKEUP.into()),
            ("DVACT_POWERDOWN", DVACT_POWERDOWN.into()),
            ("DVF_ACTIVE", DVF_ACTIVE.into()),
            ("FSTATE_NOTFOUND", FSTATE_NOTFOUND.into()),
            ("FSTATE_FOUND", FSTATE_FOUND.into()),
            ("FSTATE_STAR", FSTATE_STAR.into()),
            ("FSTATE_DNOTFOUND", FSTATE_DNOTFOUND.into()),
            ("FSTATE_DSTAR", FSTATE_DSTAR.into()),
            ("DETACH_FORCE", DETACH_FORCE.into()),
            ("DETACH_QUIET", DETACH_QUIET.into()),
            ("CD_INDIRECT", CD_INDIRECT.into()),
            ("CD_SKIPHIBERNATE", CD_SKIPHIBERNATE.into()),
            ("CD_COCOVM", CD_COCOVM.into()),
            ("QUIET", QUIET.into()),
            ("UNCONF", UNCONF.into()),
            ("UNSUPP", UNSUPP.into()),
            ("SLEEP_RESUME", SLEEP_RESUME.into()),
            ("SLEEP_SUSPEND", SLEEP_SUSPEND.into()),
            ("SLEEP_HIBERNATE", SLEEP_HIBERNATE.into()),
        ];
        for (name, value) in ours {
            assert_eq!(crate::reftest::int(&defs, name), Some(*value), "{name}");
        }
    }
}
/* </TESTS> */

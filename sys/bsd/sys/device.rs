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
//! Minimal device structures: `<sys/device.h>`, the types of autoconfiguration
//! (`autoconf(9)`, `config_attach(9)`).
//!
//! Upstream: sys/sys/device.h @ 3ce1f3f79392
//!
//! A driver is a [`Cfdriver`] (its name, class and array of attached units) plus one
//! [`Cfattach`] per bus it attaches to (its softc size and its match, attach, detach and
//! activate functions). `config(8)` would generate the [`Cfdata`] table that says which driver
//! may attach where; here each architecture writes it by hand (`sys/arch/<arch>/conf/ioconf.rs`,
//! reached through `machine::autoconf`). The functions declared by the header live where the C
//! defines them: `kern/subr_autoconf.rs` (`config_*`, `device_*`) and the machine's
//! `autoconf.rs` (`device_register`).
//!
//! A softc is a `#[repr(C)]` struct whose first field is the [`Device`], allocated by
//! `config_make_softc` as `ca_devsize` zeroed bytes of `M_DEVBUF` as in C; its type
//! implements [`Softc`] and the driver recovers it from the `&Device` it is handed with
//! [`Device::softc`], the C's `(struct foo_softc *)self`.
//!
//! ## Deviations
//! - Function pointers are Rust `fn` types; the `void *aux` of attach arguments stays an
//!   untyped pointer (`*mut c_void`) that each bus's children cast back to the bus's attach
//!   arguments, as in C. The `void *match` of `cfmatch_t`/`cfscan_t`, which is a `cfdata`
//!   or, below an indirect (`CD_INDIRECT`) parent, a preallocated softc, is the enum
//!   [`CfMatch`].
//! - `cfdata[]` and `cfroots[]` are slices without the C's terminating entry (a NULL
//!   `cf_driver`, a `-1` root); `cf_parents` and `cf_loc` are slices too. `config(8)`'s free
//!   `{0}` slots are [`Cfdata::free`] entries, whose attachment and driver are the statics
//!   [`CFATTACH_NULL`] and [`CFDRIVER_NULL`] instead of NULL.
//! - `cd_devs` is an owned array of `Option<NonNull<Device>>` slots (the C's `void *`), read
//!   through [`Cfdriver::cd_dev`], and `cd_ndevs` its length; a [`Device`] owns the block it
//!   heads (`dv_block`, N9.3); `dv_ref` is atomic, as `atomic_inc_int` makes it in C.
//! - Fields autoconfiguration changes after boot (`cf_unit`, `cf_fstate`, `cd_devs`, every
//!   `struct device` member) are `Cell`s: the C changes them under the kernel lock, which a
//!   single CPU without preemption provides here.
//! - The prototypes of the suspend/resume (`request_sleep`, `sleep_state`, ...), root-device
//!   (`findblkmajor`, `setroot`, `parsedisk`, ...) functions belong to files that are not
//!   ported (`subr_suspend.c`, `kern/subr_disk.c`); only their types and constants are here.
//!   `loadfirmware` is the kernel's (`kernel::dev::firmload`, N7.12b), and so is
//!   `FIRMWARE_MAX`, re-exported.
//! - N7.1a: the device tree is the kernel's (`kernel::dev`); this file is the legacy driver
//!   interface over it. The constants and [`Devclass`] are the kernel's, re-exported. A
//!   [`Device`] is the legacy header of a kernel node's softc: written once from the node when
//!   `config_make_softc` makes it, its `dv_flags` mirrored by the kernel on each change, its
//!   `dv_ref` the legacy holders' count (the node holds one); `dv_list` and `alldevs`'
//!   `Devicelist` went (the node's link). [`Cfdriver::cd_units`] is the kernel's unit table;
//!   `cd_devs`/`cd_ndevs` are its mirror, kept by the kernel's hooks, for the drivers that
//!   read them (`cd_dev`, `device_lookup`'s per-I/O path).
//! - N7.2b1a: a row may name a native driver ([`Cfdata::native`], [`Cfdata::cf_native`]):
//!   it stays a `Cfdata` inside the machine's `cfdata[]`, so UKC edits it and the parents'
//!   indices name it as any other, its attachment is [`CFATTACH_NATIVE`] and its
//!   `cf_driver` a stub of the driver's name for UKC's listings (scaffolding,
//!   docs/SCAFFOLDING.md).

use core::cell::Cell;
use core::ffi::c_void;
use core::ptr::NonNull;
use core::sync::atomic::AtomicI32;

use hal::mem::malloc::MArray;

// The constants and the classes are the kernel's (N7.1a), under their names here.
pub use kernel::dev::device::{
    CD_COCOVM, CD_INDIRECT, CD_SKIPHIBERNATE, DETACH_FORCE, DETACH_QUIET, DV_CPU, DV_DISK, DV_DULL,
    DV_IFNET, DV_TAPE, DV_TTY, DVACT_DEACTIVATE, DVACT_POWERDOWN, DVACT_QUIESCE, DVACT_RESUME,
    DVACT_SUSPEND, DVACT_WAKEUP, DVF_ACTIVE, Devclass, FSTATE_DNOTFOUND, FSTATE_DSTAR,
    FSTATE_FOUND, FSTATE_NOTFOUND, FSTATE_STAR, QUIET, UNCONF, UNSUPP,
};
use kernel::dev::device::{DriverOps, UnitTable};

use crate::sys::errno::Errno;

/// `SLEEP_RESUME` (`sleep_mode`).
pub const SLEEP_RESUME: i32 = 0;
/// `SLEEP_SUSPEND`.
pub const SLEEP_SUSPEND: i32 = 1;
/// `SLEEP_HIBERNATE`.
pub const SLEEP_HIBERNATE: i32 = 2;

/// `FIRMWARE_MAX`: the largest file `loadfirmware` reads (the kernel's, N7.12b).
pub use kernel::dev::device::FIRMWARE_MAX;

/// `struct device`: what every softc starts with.
///
/// Allocated zeroed by `config_make_softc`, so every field is valid as all-zero bits:
/// `DV_DULL`, null links, `None`, 0.
#[repr(C)]
pub struct Device {
    /// `dv_class`: this device's classification.
    pub dv_class: Cell<Devclass>,
    /// `dv_cfdata`: config data that found us.
    pub dv_cfdata: Cell<Option<&'static Cfdata>>,
    /// `dv_unit`: device unit number.
    pub dv_unit: Cell<i32>,
    /// `dv_xname`: external name (name + unit), NUL-terminated.
    pub dv_xname: Cell<[u8; 16]>,
    /// `dv_parent`: pointer to parent device; `None` for a root device.
    pub dv_parent: Cell<Option<NonNull<Device>>>,
    /// `dv_flags`: misc. flags (`DVF_*`).
    pub dv_flags: Cell<i32>,
    /// `dv_ref`: ref count.
    pub dv_ref: AtomicI32,
    /// The block this device heads, its softc, freed when `dv_ref` falls to 0
    /// (`device_unref`); `None` for a device made by hand.
    pub dv_block: Cell<Option<MArray<SoftcChunk>>>,
}

/// What a softc's block is made of: malloc(9)'s alignment, whatever the softc is.
#[repr(align(16))]
pub struct SoftcChunk {
    _bytes: [u8; 16],
}

impl SoftcChunk {
    /// As `config_make_softc` allocates them (`M_ZERO`).
    pub const ZERO: Self = Self { _bytes: [0; 16] };
}

impl Device {
    /// `dv_cfdata`, which every device made by `config_make_softc` has.
    pub fn cfdata(&self) -> &'static Cfdata {
        match self.dv_cfdata.get() {
            Some(cf) => cf,
            None => crate::kern::subr_prf::panic(format_args!("device without cfdata")),
        }
    }

    /// `dv_parent`.
    pub fn parent(&self) -> Option<&Device> {
        // SAFETY: a device with children is never detached (`config_detach` refuses, and
        // panics under `diagnostic`, until `config_detach_children` has run), so a parent
        // outlives its children.
        self.dv_parent.get().map(|p| unsafe { p.as_ref() })
    }

    /// `(struct foo_softc *)self`: the softc this device is the head of.
    ///
    /// A `T` larger than the block of the device's row (`ca_devsize`) is `panic(9)`, not a
    /// read past it: a native node's shadow header (a block of the header alone,
    /// [`CFATTACH_NATIVE`]) cast to a legacy parent's softc is the case it catches. A device
    /// made by hand, without a row, is not checked (its maker made the block).
    ///
    /// # Safety
    ///
    /// `self` was allocated by `config_make_softc` for a [`Cfattach`] whose `ca_devsize` is
    /// at least `size_of::<T>()`, which is the case inside that attachment's own functions,
    /// or by hand as a `T`.
    pub unsafe fn softc<T: Softc>(&self) -> &T {
        if let Some(cf) = self.dv_cfdata.get()
            && size_of::<T>() > cf.cf_attach.ca_devsize
        {
            crate::kern::subr_prf::panic(format_args!(
                "{}: a softc of {} bytes in a block of {}",
                self.xname(),
                size_of::<T>(),
                cf.cf_attach.ca_devsize
            ));
        }
        // SAFETY: `T` is `#[repr(C)]` with the device first (the `Softc` contract), so the
        // device's address is the softc's; the caller guarantees the allocation holds a `T`,
        // and for a device with a row the check above has made sure its block is that big.
        unsafe { &*core::ptr::from_ref(self).cast::<T>() }
    }

    /// `dv_xname` as a string (`"com0"`), for the messages and interrupt names the C prints
    /// with `%s` from it.
    pub fn xname(&self) -> &str {
        // SAFETY: `config_attach` writes `dv_xname` before the driver sees the device and
        // never again, so no `set` can overlap this shared view of the cell's bytes.
        let bytes = unsafe { &*self.dv_xname.as_ptr() };
        let len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        core::str::from_utf8(&bytes[..len]).unwrap_or("?")
    }
}

/// A driver's softc: `struct foo_softc { struct device sc_dev; ... }`.
///
/// # Safety
///
/// The implementing type is `#[repr(C)]`, its first field is a [`Device`], and the all-zero
/// bit pattern is a valid value of it (`config_make_softc` allocates with `M_ZERO`).
pub unsafe trait Softc: Sized {}

// SAFETY: a device is trivially its own head, and all-zero is valid (see `Device`).
unsafe impl Softc for Device {}

/// `struct cfdata`: configuration data (i.e., data placed in `ioconf.c`).
pub struct Cfdata {
    /// `cf_attach`: config attachment.
    pub cf_attach: &'static Cfattach,
    /// `cf_driver`: config driver.
    pub cf_driver: &'static Cfdriver,
    /// `cf_unit`: unit number (the next one, for a starred entry).
    pub cf_unit: Cell<i16>,
    /// `cf_fstate`: finding state (`FSTATE_*`).
    pub cf_fstate: Cell<i16>,
    /// `cf_loc`: locators (machine dependent).
    pub cf_loc: &'static [i64],
    /// `cf_flags`: flags from config.
    pub cf_flags: i32,
    /// `cf_parents`: potential parents, as indices into `cfdata[]`.
    pub cf_parents: &'static [i16],
    /// `cf_locnames`: start of names (in the `locnamp[]` of `ioconf.c`).
    pub cf_locnames: i32,
    /// `cf_starunit1`: 1st usable unit number by STAR.
    pub cf_starunit1: i16,
    /// The kernel's driver of a native row ([`Cfdata::native`]), `None` for a legacy one:
    /// what the row's `ConfigRow::driver` answers in place of the row itself (scaffolding,
    /// docs/SCAFFOLDING.md; no C member: `ioconf.c` names every driver by its `cfattach`).
    pub cf_native: Option<&'static dyn DriverOps>,
}

impl Cfdata {
    /// One `cfdata[]` entry, as `config(8)` writes it.
    #[allow(clippy::too_many_arguments)] // the C struct's nine members, in order
    pub const fn new(
        cf_attach: &'static Cfattach,
        cf_driver: &'static Cfdriver,
        cf_unit: i16,
        cf_fstate: i16,
        cf_loc: &'static [i64],
        cf_flags: i32,
        cf_parents: &'static [i16],
        cf_locnames: i32,
        cf_starunit1: i16,
    ) -> Self {
        Self {
            cf_attach,
            cf_driver,
            cf_unit: Cell::new(cf_unit),
            cf_fstate: Cell::new(cf_fstate),
            cf_loc,
            cf_flags,
            cf_parents,
            cf_locnames,
            cf_starunit1,
            cf_native: None,
        }
    }

    /// The row `new` wrote, made a native driver's: `drv` is its driver, its attachment
    /// [`CFATTACH_NATIVE`] (whatever `new` was given), and its `cf_driver` keeps naming the
    /// driver for UKC. In `ioconf.rs`:
    /// `Cfdata::new(&CFATTACH_NATIVE, &MAINBUS_CD, ..).native(&MAINBUS)`.
    pub const fn native(self, drv: &'static dyn DriverOps) -> Self {
        let mut cf = self;
        cf.cf_attach = &CFATTACH_NATIVE;
        cf.cf_native = Some(drv);
        cf
    }

    /// `{0}`: a free slot, of the eight `config(8)` writes at the end of `cfdata[]` for UKC's
    /// `add` (`boot -c`, `kern/subr_userconf.c`). Its attachment is [`CFATTACH_NULL`], the C's
    /// NULL `cf_attach`.
    pub const fn free() -> Self {
        Self::new(&CFATTACH_NULL, &CFDRIVER_NULL, 0, 0, &[], 0, &[], 0, 0)
    }

    /// `cf_attach == NULL`: a free slot, where the C's walks of `cfdata[]` stop.
    pub fn is_free(&self) -> bool {
        core::ptr::eq(self.cf_attach, &CFATTACH_NULL)
    }
}

/// `cfdata[i+1] = cfdata[i]`: UKC's `add` moves and copies whole entries.
impl Clone for Cfdata {
    fn clone(&self) -> Self {
        let mut copy = Self::new(
            self.cf_attach,
            self.cf_driver,
            self.cf_unit.get(),
            self.cf_fstate.get(),
            self.cf_loc,
            self.cf_flags,
            self.cf_parents,
            self.cf_locnames,
            self.cf_starunit1,
        );
        copy.cf_native = self.cf_native;
        copy
    }
}

// SAFETY: `cf_unit` and `cf_fstate` change under the kernel lock (`config_attach`,
// `config_detach`); one CPU here.
unsafe impl Sync for Cfdata {}

/// A softc preallocated for a match below an indirect parent (`CD_INDIRECT`).
///
/// Only `config_search`/`config_scan` make one, from `config_make_softc`; whoever ends up
/// with it attaches it (`config_attach`) or drops the claim, as the C's caller frees it.
pub struct SoftcMatch(NonNull<Device>);

impl SoftcMatch {
    /// Wraps a softc `config_make_softc` returned.
    ///
    /// # Safety
    ///
    /// `dev` is a live softc made by `config_make_softc` that nothing else will free while
    /// this value exists.
    pub(crate) unsafe fn new(dev: NonNull<Device>) -> Self {
        Self(dev)
    }

    /// The softc.
    pub fn device(&self) -> &Device {
        // SAFETY: `new`'s contract: the softc lives as long as this value.
        unsafe { self.0.as_ref() }
    }

    /// The softc's pointer, handing over the claim.
    pub(crate) fn into_raw(self) -> NonNull<Device> {
        self.0
    }
}

/// The `void *match` of `cfmatch_t` and `cfscan_t`.
pub enum CfMatch {
    /// The usual case: the `cfdata[]` entry being tried.
    Cfdata(&'static Cfdata),
    /// Below a `CD_INDIRECT` parent: a softc already made for the entry.
    Softc(SoftcMatch),
}

impl CfMatch {
    /// The `cfdata[]` entry: the match itself, or the softc's `dv_cfdata`.
    pub fn cfdata(&self) -> &'static Cfdata {
        match self {
            CfMatch::Cfdata(cf) => cf,
            CfMatch::Softc(sc) => sc.device().cfdata(),
        }
    }
}

/// `cfmatch_t`: returns a match level, 0 for no match; `parent` is `None` for a root.
pub type CfmatchT = fn(parent: Option<&Device>, match_: &CfMatch, aux: *mut c_void) -> i32;

/// The type of `ca_attach`: `void (*)(struct device *, struct device *, void *)`.
pub type CaAttachFn = fn(parent: Option<&Device>, self_: &Device, aux: *mut c_void);

/// The type of `ca_detach`: `int (*)(struct device *, int)`.
pub type CaDetachFn = fn(dev: &Device, flags: i32) -> Result<(), Errno>;

/// The type of `ca_activate`: `int (*)(struct device *, int)`.
pub type CaActivateFn = fn(dev: &Device, act: i32) -> Result<(), Errno>;

/// `struct cfattach`: the `configuration` attachment of a driver to one bus attribute (what
/// the machine-independent autoconf uses).
///
/// As devices are found, they are applied against all the potential matches. The one with the
/// best match is taken, and a device structure (plus any other data desired) is allocated.
/// Pointers to these are placed into an array of pointers. The array itself must be dynamic
/// since devices can be found long after the machine is up and running.
///
/// Devices can have multiple configuration attachments if they attach to different attributes
/// (busses, or whatever), to allow specification of multiple match and attach functions. There
/// is only one configuration driver per driver, so that things like unit numbers and the
/// device structure array will be shared.
pub struct Cfattach {
    /// `ca_devsize`: size of dev data (for malloc).
    pub ca_devsize: usize,
    /// `ca_match`: returns a match level.
    pub ca_match: Option<CfmatchT>,
    /// `ca_attach(parent, self, aux)`; `parent` is `None` for a root.
    pub ca_attach: CaAttachFn,
    /// `ca_detach(self, flags)`.
    pub ca_detach: Option<CaDetachFn>,
    /// `ca_activate(self, act)`.
    pub ca_activate: Option<CaActivateFn>,
}

/// A slot of `cd_devs`: the unit's device, if one attached.
pub type DevSlot = Cell<Option<NonNull<Device>>>;

/// `struct cfdriver`: one per driver.
pub struct Cfdriver {
    /// `cd_devs`: devices found, `cd_ndevs` slots indexed by unit; `None` without any.
    pub cd_devs: Cell<Option<MArray<DevSlot>>>,
    /// `cd_name`: device name.
    pub cd_name: &'static [u8],
    /// `cd_class`: device classification.
    pub cd_class: Devclass,
    /// `cd_mode`: device type subclassification (`CD_*`).
    pub cd_mode: i32,
    /// The kernel's `cd_devs` (N7.1a): the attached devices' nodes, of which `cd_devs` and
    /// `cd_ndevs` are the mirror.
    pub cd_units: UnitTable,
}

impl Cfdriver {
    /// `{ NULL, "name", class, mode }`: a driver with no units yet.
    pub const fn new(cd_name: &'static [u8], cd_class: Devclass, cd_mode: i32) -> Self {
        Self {
            cd_devs: Cell::new(None),
            cd_name,
            cd_class,
            cd_mode,
            cd_units: UnitTable::new(),
        }
    }

    /// `cd->cd_devs[unit]`, `None` outside the array or for an empty slot.
    pub fn cd_dev(&self, unit: i32) -> Option<NonNull<Device>> {
        let slot = self.devs().get(usize::try_from(unit).ok()?)?;
        slot.get()
    }

    /// `cd_ndevs`: size of `cd_devs` array.
    pub fn cd_ndevs(&self) -> i32 {
        self.devs().len() as i32
    }

    /// The slots of `cd_devs`, for the caller to use at once: a unit that attaches may put
    /// another array in this one's place.
    pub(crate) fn devs(&self) -> &[DevSlot] {
        // SAFETY: the array is replaced only by the kernel's hooks (`subr_autoconf.rs`'s
        // `mirror_resize`), under the tree's lock and the kernel lock, which the drivers'
        // readers hold too, as in the C; no caller keeps the slice over a call that attaches
        // or detaches (`cd_dev` and `cd_ndevs` answer by value, the hooks replace the array
        // after their last use of it).
        unsafe { (*self.cd_devs.as_ptr()).as_deref() }.unwrap_or_default()
    }
}

// SAFETY: `cd_devs` and its slots change only in the kernel's hooks, under its tree lock
// (`mirror_set`, `mirror_resize`), and are read by the drivers under the kernel lock as in
// LZ; `cd_units` is `Sync` itself.
unsafe impl Sync for Cfdriver {}

/// `cfprint_t`: configuration printing function. The second argument is `None` if the
/// device was configured; otherwise it is the name of the parent device. The return value
/// (`QUIET`, `UNCONF`, `UNSUPP`) is ignored if the device was configured, so most functions
/// can return `UNCONF` unconditionally.
pub type CfprintT = fn(aux: *mut c_void, pnp: Option<&[u8]>) -> i32;

/// `struct pdevinit`: pseudo-device attach information (function + number of pseudo-devs).
pub struct Pdevinit {
    /// `pdev_attach`.
    pub pdev_attach: fn(i32),
    /// `pdev_count`.
    pub pdev_count: i32,
}

/// `struct nam2blk`: a disk driver's name and block major (`nam2blk[]` in each
/// `autoconf.c`): the kernel's (`kernel::dev::disk`, N7.1d).
pub use kernel::dev::disk::Nam2blk;

/// The attachment of a free `cfdata[]` slot ([`Cfdata::free`]): the C's NULL `cf_attach`.
/// Nothing attaches through it: every walk of `cfdata[]` ends before the first free slot
/// (`machine::autoconf::ioconf_cfdata`).
pub static CFATTACH_NULL: Cfattach = Cfattach {
    ca_devsize: 0,
    ca_match: None,
    ca_attach: |_, _, _| {},
    ca_detach: None,
    ca_activate: None,
};

/// The driver of a free `cfdata[]` slot: the C's NULL `cf_driver`, with an empty name.
pub static CFDRIVER_NULL: Cfdriver = Cfdriver::new(b"", DV_DULL, 0);

/// The attachment of a native row ([`Cfdata::native`]): not [`CFATTACH_NULL`], so the walks
/// of `cfdata[]` go on past it. Autoconfiguration never calls it (the row's driver is
/// `cf_native`); a legacy bus's submatch that calls `ca_match` by hand (mainbus's,
/// simplebus's `early` passes) gets 0, which is what a native driver's probe answers for a
/// legacy bus's arguments. `ca_devsize` is the legacy header alone: the size of the shadow
/// header a native node lends to legacy code (`kern/subr_autoconf.rs`). Scaffolding
/// (docs/SCAFFOLDING.md).
pub static CFATTACH_NATIVE: Cfattach = Cfattach {
    ca_devsize: size_of::<Device>(),
    ca_match: Some(|_, _, _| 0),
    ca_attach: |_, self_, _| {
        crate::kern::subr_prf::panic(format_args!(
            "autoconf: {} is a native device",
            self_.xname()
        ))
    },
    ca_detach: None,
    ca_activate: None,
};

/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests for `<sys/device.h>`: the types and the constants (against the C header).

    use super::*;

    #[test]
    fn devclass_values_follow_the_c_enum() {
        assert_eq!(DV_DULL as i32, 0);
        assert_eq!(DV_TTY as i32, 5);
    }

    #[test]
    fn cfdriver_starts_without_units() {
        static CD: Cfdriver = Cfdriver::new(b"test", DV_DULL, 0);
        assert_eq!(CD.cd_ndevs(), 0);
        assert!(CD.cd_dev(0).is_none());
        assert!(CD.cd_dev(-1).is_none());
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

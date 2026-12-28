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
 * Copyright (c) 1995, 1996 Christopher G. Demetriou.  All rights reserved.
 * Copyright (c) 1994 Charles Hannum.  All rights reserved.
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
 *	This product includes software developed by Charles Hannum.
 * 4. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission.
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
 * Copyright (c) 2019 Mark Kettenis <kettenis@openbsd.org>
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
//! PCI bus autoconfiguration: `dev/pci/pci.c`.
//!
//! Upstream: sys/dev/pci/pci.c @ 3ce1f3f79392
//! Upstream: sys/arch/arm64/dev/pci_machdep.c @ 3ce1f3f79392
//! LZ: sys/dev/pci/pci.rs@e8249449d905
//! LZ: sys/arch/arm64/dev/pci_machdep.rs@e8249449d905
//!
//! `pci* at pciecam0` (or below a bridge) attaches with a [`PciBusArgs`]; `pciattach` walks
//! the bus three times with [`pci_enumerate_bus`]: to reserve the resources the firmware
//! assigned, to find the active VGA device, and to probe every function, offering each to
//! the drivers with `config_found_sm`. A function no driver takes is printed by `pciprint`
//! ("vendor 0x1b36 product 0x0008 (class bridge subclass host, rev 0x00) at pci0 dev 0
//! function 0 not configured"). The capability walkers, the power state functions and the
//! MSI-X table save/restore used across suspend live here too.
//!
//! Important note about PCI-ISA bridges: callbacks (`config_defer`) are used to configure
//! these devices so that ISA/EISA bridges can attach their child busses after PCI
//! configuration is done. This works because there can be at most one ISA/EISA bridge per
//! PCI bus and any ISA/EISA bridges must be attached to primary PCI busses (bus zero): some
//! legacy PCI devices (VGA controllers) can show up as ISA devices as well, and probing them
//! from the ISA side first would complicate or break their PCI attachment.
//!
//! ## Deviations
//! - The bus's extents come from the host bridge (arm64's `pciecam` and `acpipci`); amd64's
//!   are its `acpipci`'s or `pci_init_extents`'.
//!   `__sparc64__`'s exception for T5's 64-bit BARs is not compiled.
//! - `USER_PCICONF` (in GENERIC): `pciopen`, `pciclose`, `pciioctl` and `pci_vga_proc` need
//!   `sys/pciio.h` and the `cdevsw` and are not ported (major 72 stays `cnotdef`);
//!   `pci_disable_vga`, `pci_enable_vga`, `pci_route_vga` and `pci_unroute_vga` are.
//! - Out pointers are return values: the capability walkers return `(offset, value)`;
//!   `pci_find_device` returns the arguments it found.
//! - `pci_vpd_read` reads `data.len()` registers (the C's `count`).
//! - `__HAVE_PCI_MSIX` is defined on both architectures, so the MSI-X versions of the table
//!   functions are the ones written.
//! - `pci_msix_table_map` answers the mapping, or the error of `pci_mapreg_info`, of the
//!   host's translation or of the map, where the C answers `-1`.
//! - A function has an MSI-X vector only when its table is inside a memory BAR
//!   ([`pci_msix_table_assign`], `OPENBSD_BUGS` 1596), which has its place from then on and answers
//!   there: amd64's C leaves both to the driver that maps the BAR.
//! - The "no msi capability", "no msix capability" and "cannot map registers" panics keep
//!   the C's text, with the function's name where the C prints `__func__`.
//! - Every map of an MSI-X table (one per MSI-X vector established, and one per suspend and
//!   per resume of a function that has the capability) takes whole pages of the
//!   kernel's device window (`km::map_device`), which `km::unmap_device` never gives back
//!   (LZ's vmmap deviation of `bus_space_map`, kept by the kernel's `km`; the C's
//!   `bus_space_unmap` frees the space). The cost is bounded: the window is 1,024 pages
//!   (arm64's `VMMAP_SIZE`), and once it is spent `km::map_device` takes `km_alloc` space,
//!   which the unmap gives back, so the table maps then stop taking any. A boot of QEMU's
//!   `virt` with nvme, vio and xhci on MSI-X takes about one page a vector from it.
//! - `pci_powerdown` leaves a bus's functions as they are when the machine goes down and the bus's list
//!   is held, by the thread that goes down or by one that keeps it past [`LAST_WAIT`].
//!
//! ## Redesign
//! - N7.5a: written in the kernel beside `bsd`'s (which the image uses until N7.5d), over
//!   the typed arguments of `pcivar` and the host's [`PciChipset`].
//! - The softc ([`PciSoftc`]) keeps the bus's attach arguments ([`PciBusArgs`], the C's
//!   `sc_dmat` .. `sc_intrtag`) set once at attach, and `sc_devs` as an owned chain of
//!   [`PciDev`]s (`MBox`, the C's `malloc(M_DEVBUF)`) inside an `Rwlocked`: pushed at the
//!   front as `LIST_INSERT_HEAD`, walked by `next` (O(1) a step, as `LIST_FOREACH`), popped
//!   from the front at detach. The C has no lock (autoconfiguration is serial); each walk
//!   takes the lock once, uncontended.
//! - `pci_probe_device` makes the function's record before the offer and links it after
//!   `config_found_sm` returns, with `pd_dev` set: the C links it first, but nothing reads
//!   the list during a child's attach (a lookup by `pd_dev` could not match before the C
//!   sets it either), and the walk then never holds the lock across a driver's attach.
//! - `pd_dev` is the child's counted handle (erased: the record must be `Unpin` to change
//!   in its `MBox`). That makes a cycle: the bus holds its softc, the softc its records,
//!   a record the child, and the child its parent, the bus. Only [`pci_detach_devices`]
//!   breaks it, by detaching each child and freeing its record; this is safe because a PCI
//!   bus is never freed before that detach (autoconf detaches the children of a node before
//!   the node, and a host bridge has no detach), so the cycle only keeps alive what the
//!   device tree keeps alive anyway. `pd_msix_table` an owned `MArray`
//!   dropped with the record (`pci_free_msix_table`, and LZ's `msix_table` view of the raw
//!   array); `pci_vga_pci` and `pci_vga_tag` are
//!   one `Mutexed` pair, the bus held by its handle (nothing reads them here, as in `bsd`).
//! - The `cfattach`/`cfdriver` pair is [`PciDriver`], a [`Driver`] on the [`Pcibus`] bus
//!   (N7.6; a hand-written `DriverOps` until then), whose attachment is [`PCI`];
//!   `pciattach` and `pciactivate` are lent the softc the C casts `self` to. `pciprint` and
//!   `pcisubmatch` take the typed arguments back with `PciArgs::of_aux`.
//! - `pci_msix_table_map` translates the BAR through the host ([`PciChipset::translate`],
//!   the step the C's `memt`, the host's own bus space, took in its `_space_map`) and maps
//!   it with `km::map_device`, so `pci_msix_enable` takes no bus space tag;
//!   `pci_msix_table_unmap` is the mapping handed back to `km::unmap_device` by its callers,
//!   the table's size being the mapping's own.
//! - `bus_space_barrier(.., BUS_SPACE_BARRIER_WRITE)` around a table entry's unmask is
//!   `hal::cpu::barrier`, the full system barrier arm64's C has there (`dsb sy`).
//! - N10.2: `pci_msi_enable`, `pci_msix_enable` and `pci_msix_table_map` came here from
//!   arm64's `pci_machdep`: amd64 programs a function's MSI and MSI-X with the same writes
//!   (its `msi_addroute` and `msix_addroute`, `arch/amd64/pci/pci_machdep.c`, whose message
//!   address has no high half). What a machine still answers is the message, and which of a
//!   function's messages it maps.
//! - `pci_min_powerstate`, `pci_set_powerstate_md` and `pci_dev_postattach` are the machine's
//!   (`machine::pci_machdep`), as in the C.
//! - N7.5d: the match function of `pci_probe_device`, `pci_enumerate_bus` and
//!   `pci_find_device` was a `&dyn Fn`, so `bsd`'s PCI edge (`dev/pci/pci_native.rs`) could
//!   ask the walk with a closure over a legacy driver's match; N7.14a: the edge is gone and
//!   no caller captures, so it is the C's function pointer again ([`PciMatchFn`]).

use core::sync::atomic::{AtomicI32, AtomicU32, Ordering};

use hal::cpu::intr::{IPL_NONE, splhigh};
use hal::dev::mmio::{DevCache, Mmio, Untyped};
use hal::mem::malloc::{M_WAITOK, MArc, MArray, MBox};
use hal::mem::pool::AnyArc;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use hal::sync::rwlock::{Rwlocked, WriteGuard};
use sysdefs::base::errno::Errno;

use crate::assert::{kassert, kpanic};
use crate::base::extent::{EX_NOWAIT, Extent};
use crate::base::prf::{Str, printf};
use crate::base::reboot::LAST_WAIT;
use crate::dev::autoconf::{config_activate_children, config_detach_children, config_found_sm};
use crate::dev::device::{
    Aux, CD_COCOVM, DV_DULL, DVACT_POWERDOWN, DVACT_RESUME, DVACT_SUSPEND, DevRef, Devclass,
    Device, Driver, Ident, M_DEVBUF, Match, Typed, UNCONF, UnitTable,
};
pub use crate::dev::machine::pci_machdep::pci_min_powerstate;
use crate::dev::machine::pci_machdep::{pci_dev_postattach, pci_set_powerstate_md};
use crate::dev::pci::pci_map::{
    pci_command_enable, pci_mapreg_info, pci_mapreg_place, pci_mapreg_probe, pci_mapreg_type,
};
use crate::dev::pci::pci_quirks::pci_lookup_quirkdata;
use crate::dev::pci::pci_subr::pci_devinfo;
use crate::dev::pci::pcidevs::{
    PCI_PRODUCT_AMD_17_1X_XHCI_1, PCI_PRODUCT_AMD_17_1X_XHCI_2, PCI_PRODUCT_AMD_17_6X_XHCI,
    PCI_VENDOR_AMD, PCI_VENDOR_INVALID,
};
#[allow(
    clippy::wildcard_imports,
    reason = "pcireg.h's registers and accessors, named as the C names them"
)]
use crate::dev::pci::pcireg::*;
use crate::dev::pci::pcivar::{
    PCI_FLAGS_IO_ENABLED, PCI_FLAGS_MEM_ENABLED, PCI_FLAGS_MSI_ENABLED, PCI_QUIRK_MONOFUNCTION,
    PCI_QUIRK_MULTIFUNCTION, PCI_UNK_DEV, PCI_UNK_FUNCTION, PCIBUS_UNK_BUS, PciArgs, PciBusArgs,
    PciChipset, PciMatchid, PciSpace, Pcibus, Pcireg, Pcitag, pcibuscf_bus, pcicf_dev,
    pcicf_function,
};
use crate::dev::pci::ppbreg::{
    PPB_BC_VGA_ENABLE, PPB_REG_BRIDGECONTROL, PPB_REG_BUSINFO, PPB_REG_IO_HI, PPB_REG_IOSTATUS,
    PPB_REG_MEM, PPB_REG_PREFBASE_HI32, PPB_REG_PREFLIM_HI32, PPB_REG_PREFMEM,
    ppb_businfo_secondary, ppb_businfo_subordinate,
};
use crate::time::clock::delay;
use crate::vm::km;

/// `NMAPREG`: the number of base address registers of a type 0 header.
pub const NMAPREG: usize = (PCI_MAPREG_END - PCI_MAPREG_START) as usize / size_of::<Pcireg>();

/// The match function of [`pci_probe_device`], [`pci_enumerate_bus`] and [`pci_find_device`]:
/// the C's `int (*)(struct pci_attach_args *)`, nonzero for the function sought.
pub type PciMatchFn = fn(&PciArgs) -> i32;

/// `struct pci_msix_vector`: one MSI-X table entry saved across suspend.
#[derive(Clone, Copy, Debug, Default)]
pub struct MsixVector {
    /// `mv_ma`: the message address.
    pub mv_ma: u32,
    /// `mv_mau32`: its upper 32 bits.
    pub mv_mau32: u32,
    /// `mv_md`: the message data.
    pub mv_md: u32,
    /// `mv_vc`: the vector control word.
    pub mv_vc: u32,
}

/// `struct pci_dev`: a function the bus probed, and what suspend saves of it.
pub struct PciDev {
    /// `pd_dev`: the attached driver, if any: its device's counted handle, erased (an
    /// `AnyArc` is `Unpin`, which `MArc<Device>` is not, and the record is changed in its
    /// box).
    pub pd_dev: Option<AnyArc>,
    /// `pd_tag`.
    pub pd_tag: Pcitag,
    /// `pd_csr`: the command register, saved.
    pub pd_csr: Pcireg,
    /// `pd_bhlc`: the BHLC register, saved.
    pub pd_bhlc: Pcireg,
    /// `pd_int`: the interrupt register, saved.
    pub pd_int: Pcireg,
    /// `pd_map`: the BARs, saved.
    pub pd_map: [Pcireg; NMAPREG],
    /// `pd_mask`: what each BAR read back after all ones were written, at probe time.
    pub pd_mask: [Pcireg; NMAPREG],
    /// `pd_msi_mc`: the MSI message control, saved.
    pub pd_msi_mc: Pcireg,
    /// `pd_msi_ma`.
    pub pd_msi_ma: Pcireg,
    /// `pd_msi_mau32`.
    pub pd_msi_mau32: Pcireg,
    /// `pd_msi_md`.
    pub pd_msi_md: Pcireg,
    /// `pd_msix_mc`: the MSI-X message control, saved.
    pub pd_msix_mc: Pcireg,
    /// `pd_msix_table`: the saved MSI-X table, for a function with the capability.
    pub pd_msix_table: Option<MArray<MsixVector>>,
    /// `pd_pmcsr_state`: the power state, saved.
    pub pd_pmcsr_state: i32,
    /// `pd_vga_decode`: a VGA function (until `pci_disable_legacy_vga`).
    pub pd_vga_decode: i32,
    /// `pd_next`: the next record of the bus's chain.
    next: Option<MBox<PciDev>>,
}

impl PciDev {
    /// A record of the function at `tag`, everything else zero (`M_ZERO`).
    fn new(tag: Pcitag) -> Self {
        Self {
            pd_dev: None,
            pd_tag: tag,
            pd_csr: 0,
            pd_bhlc: 0,
            pd_int: 0,
            pd_map: [0; NMAPREG],
            pd_mask: [0; NMAPREG],
            pd_msi_mc: 0,
            pd_msi_ma: 0,
            pd_msi_mau32: 0,
            pd_msi_md: 0,
            pd_msix_mc: 0,
            pd_msix_table: None,
            pd_pmcsr_state: 0,
            pd_vga_decode: 0,
            next: None,
        }
    }
}

/// The attach-time members of `struct pci_softc` (`sc_dmat` .. `sc_intrtag`, `sc_maxndevs`).
pub struct PciBusConf {
    /// The bus's arguments, as its bridge handed them.
    pub args: PciBusArgs,
    /// `sc_maxndevs`: `pci_bus_maxdevs` of the bus.
    pub maxndevs: u32,
}

/// `struct pci_softc`.
pub struct PciSoftc {
    /// The attach-time members, set once by `pciattach`.
    conf: OnceStatic<PciBusConf>,
    /// `sc_devs`: the functions probed, newest first.
    devs: Rwlocked<Option<MBox<PciDev>>>,
}

impl PciSoftc {
    /// A softc before its attach.
    pub const fn new() -> Self {
        Self {
            conf: OnceStatic::new(),
            devs: Rwlocked::new("pcidevs", None),
        }
    }

    /// The attach-time members; a bus used before its attach panics.
    pub fn conf(&self) -> &PciBusConf {
        match self.conf.get() {
            Some(c) => c,
            None => kpanic(format_args!("pci: bus not attached")),
        }
    }

    /// `pciattach`'s copies of the arguments; once.
    pub fn set_conf(&self, conf: PciBusConf) {
        if self.conf.set(conf).is_err() {
            kpanic(format_args!("pci: bus attached twice"));
        }
    }

    /// `sc_pc`.
    pub fn pc(&self) -> &'static dyn PciChipset {
        self.conf().args.pc
    }

    /// `LIST_EMPTY(&sc->sc_devs)`: no function recorded (ppb(4)'s hot-plug insert asks).
    pub fn devs_empty(&self) -> bool {
        self.devs.read().is_none()
    }

    /// `LIST_INSERT_HEAD(&sc->sc_devs, pd, pd_next)`.
    fn push(&self, mut pd: MBox<PciDev>) {
        let mut head = self.devs.write();
        pd.next = head.take();
        *head = Some(pd);
    }

    /// `LIST_FIRST` and `LIST_REMOVE` of the head.
    fn pop(head: &mut Option<MBox<PciDev>>) -> Option<MBox<PciDev>> {
        let mut pd = head.take()?;
        *head = pd.next.take();
        Some(pd)
    }

    /// `LIST_FOREACH(pd, &sc->sc_devs, pd_next) f(pd)`, under the lock.
    fn for_each(&self, f: impl FnMut(&mut PciDev)) {
        Self::each(self.devs.write(), f);
    }

    /// [`PciSoftc::for_each`] for what the way down of the machine asks too: there no function when the
    /// lock is this thread's already (a panic in a function's power method), or another's that keeps it
    /// past [`LAST_WAIT`].
    fn for_each_or_down(&self, f: impl FnMut(&mut PciDev)) {
        let devs = &self.devs;
        let head = LAST_WAIT.take_or_wait(devs.status(), || devs.try_write(), || devs.write());
        if let Some(head) = head {
            Self::each(head, f);
        }
    }

    /// Every record of the list `head`.
    fn each(mut head: WriteGuard<'_, Option<MBox<PciDev>>>, mut f: impl FnMut(&mut PciDev)) {
        let mut cur = head.as_deref_mut();
        while let Some(pd) = cur {
            f(pd);
            cur = pd.next.as_deref_mut();
        }
    }

    /// `LIST_FOREACH(pd, &sc->sc_devs, pd_next) { if (f(pd)) break; }`, under the lock: the
    /// walk stops at the first record `f` answers `true` for.
    fn for_each_until(&self, mut f: impl FnMut(&mut PciDev) -> bool) {
        let mut head = self.devs.write();
        let mut cur = head.as_deref_mut();
        while let Some(pd) = cur {
            if f(pd) {
                return;
            }
            cur = pd.next.as_deref_mut();
        }
    }
}

impl Default for PciSoftc {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for PciSoftc {
    /// The chain freed one record at a time (no recursion through `next`).
    fn drop(&mut self) {
        let head = self.devs.get_mut();
        while Self::pop(head).is_some() {}
    }
}

/// pci(4)'s `cfattach` and `cfdriver`.
pub struct PciDriver;

/// pci(4).
pub static PCI: Typed<PciDriver> = Typed::NEW;

/// `pci_cd.cd_devs`.
static PCI_UNITS: UnitTable = UnitTable::new();

/// `pci_ndomains`: the PCI domains the host bridges numbered so far.
pub static PCI_NDOMAINS: AtomicU32 = AtomicU32::new(0);

/// `pci_vga_pci` and `pci_vga_tag`: the bus and the tag of the active VGA function.
pub struct PciVga {
    /// `pci_vga_pci`: the bus the active VGA function is on.
    pub pci: Option<DevRef>,
    /// `pci_vga_tag`: its tag.
    pub tag: Option<Pcitag>,
}

/// `pci_vga_pci` and `pci_vga_tag`, written by autoconfiguration.
pub static PCI_VGA: Mutexed<PciVga> = Mutexed::new(
    IPL_NONE,
    PciVga {
        pci: None,
        tag: None,
    },
);

/// `pci_dopm`: whether suspend and powerdown change the functions' power states.
pub static PCI_DOPM: AtomicI32 = AtomicI32::new(0);

/// The softc of a pci(4) device; another driver's device panics.
fn softc(dev: &DevRef) -> &PciSoftc {
    match dev.softc().downcast_ref::<PciSoftc>() {
        Some(sc) => sc,
        None => kpanic(format_args!("{}: not a pci bus", dev.xname())),
    }
}

/// `pcimatch`.
pub fn pcimatch(m: &Match, pba: &PciBusArgs) -> i32 {
    let row = m.row();

    if pba.busname != PciDriver::NAME {
        return 0;
    }

    // Check the locators
    if pcibuscf_bus(row) != PCIBUS_UNK_BUS && pcibuscf_bus(row) != i64::from(pba.bus) {
        return 0;
    }

    // sanity
    if pba.bus > 255 {
        return 0;
    }

    // XXX check other (hardware?) indicators

    1
}

/// `pciattach`.
pub fn pciattach(parent: Option<&DevRef>, dev: &DevRef, sc: &PciSoftc, pba: &PciBusArgs) {
    pba.pc.attach_hook(parent, dev, pba);

    printf(format_args!("\n"));

    sc.set_conf(PciBusConf {
        args: pba.clone(),
        maxndevs: pba.pc.bus_maxdevs(pba.bus),
    });

    // Reserve our own bus number.
    if let Some(busex) = &sc.conf().args.busex {
        let _ = busex.alloc_region(u64::from(pba.bus), 1, EX_NOWAIT);
    }

    pci_enumerate_bus(dev, Some(pci_reserve_resources), None);

    // Find the VGA device that's currently active.
    if pci_enumerate_bus(dev, Some(pci_primary_vga), None) != 0 {
        PCI_VGA.lock().pci = Some(dev.clone());
    }

    pci_enumerate_bus(dev, None, None);
}

/// `pcidetach`.
pub fn pcidetach(dev: &DevRef, flags: i32) -> Result<(), Errno> {
    pci_detach_devices(dev, flags)
}

/// `pciactivate`.
pub fn pciactivate(dev: &DevRef, sc: &PciSoftc, act: i32) -> Result<(), Errno> {
    match act {
        DVACT_SUSPEND => {
            let rv = config_activate_children(dev, act);
            pci_suspend(sc);
            rv
        }
        DVACT_RESUME => {
            pci_resume(sc);
            config_activate_children(dev, act)
        }
        DVACT_POWERDOWN => {
            let rv = config_activate_children(dev, act);
            pci_powerdown(sc);
            rv
        }
        _ => config_activate_children(dev, act),
    }
}

impl Driver for PciDriver {
    const NAME: &'static [u8] = b"pci";
    const CLASS: Devclass = DV_DULL;
    const MODE: i32 = CD_COCOVM;
    type Bus = Pcibus;
    type Softc = PciSoftc;
    fn units() -> &'static UnitTable {
        &PCI_UNITS
    }
    fn softc(_id: &Ident<'_>) -> PciSoftc {
        PciSoftc::new()
    }
    fn probe(_parent: Option<&DevRef>, m: &Match, pba: &PciBusArgs) -> i32 {
        pcimatch(m, pba)
    }
    fn attach(parent: Option<&DevRef>, dev: &DevRef, sc: &PciSoftc, pba: &PciBusArgs) {
        pciattach(parent, dev, sc, pba);
    }
    fn detach(dev: &DevRef, _sc: &PciSoftc, flags: i32) -> Result<(), Errno> {
        pcidetach(dev, flags)
    }
    fn activate(dev: &DevRef, sc: &PciSoftc, act: i32) -> Option<Result<(), Errno>> {
        Some(pciactivate(dev, sc, act))
    }
}

/// `pci_suspend`.
pub fn pci_suspend(sc: &PciSoftc) {
    let pc = sc.pc();
    sc.for_each(|pd| {
        let tag = pd.pd_tag;
        // Only handle header type 0 here; PCI-PCI bridges and CardBus bridges need special
        // handling, which will be done in their specific drivers.
        let bhlc = pc.conf_read(tag, PCI_BHLC_REG);
        if pci_hdrtype_type(bhlc) != 0 {
            return;
        }

        // Save registers that may get lost.
        for (i, map) in pd.pd_map.iter_mut().enumerate() {
            *map = pc.conf_read(tag, PCI_MAPREG_START + (i as i32 * 4));
        }
        pd.pd_csr = pc.conf_read(tag, PCI_COMMAND_STATUS_REG);
        pd.pd_bhlc = pc.conf_read(tag, PCI_BHLC_REG);
        pd.pd_int = pc.conf_read(tag, PCI_INTERRUPT_REG);

        if let Some((off, reg)) = pci_get_capability(pc, tag, PCI_CAP_MSI) {
            pd.pd_msi_ma = pc.conf_read(tag, off + PCI_MSI_MA);
            if reg & PCI_MSI_MC_C64 != 0 {
                pd.pd_msi_mau32 = pc.conf_read(tag, off + PCI_MSI_MAU32);
                pd.pd_msi_md = pc.conf_read(tag, off + PCI_MSI_MD64);
            } else {
                pd.pd_msi_md = pc.conf_read(tag, off + PCI_MSI_MD32);
            }
            pd.pd_msi_mc = reg;
        }

        pci_suspend_msix(pc, tag, pd);

        pd.pd_pmcsr_state = pci_get_powerstate(pc, tag);
    });
}

/// `pci_powerdown`.
pub fn pci_powerdown(sc: &PciSoftc) {
    let pc = sc.pc();
    sc.for_each_or_down(|pd| {
        let tag = pd.pd_tag;
        // Only handle header type 0 here (see pci_suspend).
        let bhlc = pc.conf_read(tag, PCI_BHLC_REG);
        if pci_hdrtype_type(bhlc) != 0 {
            return;
        }

        if PCI_DOPM.load(Ordering::Relaxed) != 0 {
            // Place the device into the lowest possible power state.
            pci_set_powerstate(pc, tag, pci_min_powerstate(pc, tag) as i32);
        }
    });
}

/// `pci_resume`.
pub fn pci_resume(sc: &PciSoftc) {
    let pc = sc.pc();
    sc.for_each(|pd| {
        let tag = pd.pd_tag;
        // Only handle header type 0 here (see pci_suspend).
        let bhlc = pc.conf_read(tag, PCI_BHLC_REG);
        if pci_hdrtype_type(bhlc) != 0 {
            return;
        }

        // Restore power.
        if PCI_DOPM.load(Ordering::Relaxed) != 0 {
            pci_set_powerstate(pc, tag, pd.pd_pmcsr_state);
        }

        // Restore the registers saved above.
        for (i, map) in pd.pd_map.iter().enumerate() {
            pc.conf_write(tag, PCI_MAPREG_START + (i as i32 * 4), *map);
        }
        let reg = pc.conf_read(tag, PCI_COMMAND_STATUS_REG);
        pc.conf_write(
            tag,
            PCI_COMMAND_STATUS_REG,
            (reg & 0xffff_0000) | (pd.pd_csr & 0x0000_ffff),
        );
        pc.conf_write(tag, PCI_BHLC_REG, pd.pd_bhlc);
        pc.conf_write(tag, PCI_INTERRUPT_REG, pd.pd_int);

        if let Some((off, reg)) = pci_get_capability(pc, tag, PCI_CAP_MSI) {
            pc.conf_write(tag, off + PCI_MSI_MA, pd.pd_msi_ma);
            if reg & PCI_MSI_MC_C64 != 0 {
                pc.conf_write(tag, off + PCI_MSI_MAU32, pd.pd_msi_mau32);
                pc.conf_write(tag, off + PCI_MSI_MD64, pd.pd_msi_md);
            } else {
                pc.conf_write(tag, off + PCI_MSI_MD32, pd.pd_msi_md);
            }
            pc.conf_write(tag, off + PCI_MSI_MC, pd.pd_msi_mc);
        }

        pci_resume_msix(pc, tag, pd.pd_msix_mc, pd);
    });
}

/// `pciprint`: a function's attach line.
pub fn pciprint(aux: &Aux<'_>, pnp: Option<&[u8]>) -> i32 {
    let Some(pa) = PciArgs::of_aux(aux) else {
        return UNCONF;
    };
    let mut devinfo = [0u8; 256];

    if let Some(pnp) = pnp {
        pci_devinfo(pa.id, pa.class, true, &mut devinfo);
        printf(format_args!("{} at {}", Str(&devinfo), Str(pnp)));
    }
    printf(format_args!(" dev {} function {}", pa.device, pa.function));
    if pnp.is_none() {
        pci_devinfo(pa.id, pa.class, false, &mut devinfo);
        printf(format_args!(" {}", Str(&devinfo)));
    }

    UNCONF
}

/// `pcisubmatch`: a row's `dev` and `function` locators, then its driver's probe.
pub fn pcisubmatch(parent: Option<&DevRef>, m: &Match, aux: &Aux<'_>) -> i32 {
    let row = m.row();
    let Some(pa) = PciArgs::of_aux(aux) else {
        return 0;
    };

    if pcicf_dev(row) != PCI_UNK_DEV && pcicf_dev(row) != i64::from(pa.device) {
        return 0;
    }
    if pcicf_function(row) != PCI_UNK_FUNCTION && pcicf_function(row) != i64::from(pa.function) {
        return 0;
    }

    row.driver().probe(parent, m, aux)
}

/// The arguments of the function at `tag` on the bus `sc`, `None` for a function
/// `pci_probe_device` skips (no function, a header type above 2, or the host's hook); with
/// its BHLC register.
fn pci_probe_args(sc: &PciSoftc, tag: Pcitag) -> Option<(PciArgs, Pcireg)> {
    let conf = sc.conf();
    let pc = conf.args.pc;

    let (_bus, device, function) = pc.decompose_tag(tag);

    let bhlcr = pc.conf_read(tag, PCI_BHLC_REG);
    if pci_hdrtype_type(bhlcr) > 2 {
        return None;
    }

    let id = pc.conf_read(tag, PCI_ID_REG);
    let class = pc.conf_read(tag, PCI_CLASS_REG);

    // Invalid vendor ID value?
    if pci_vendor(id) == PCI_VENDOR_INVALID {
        return None;
    }
    // XXX Not invalid, but we've done this ~forever.
    if pci_vendor(id) == 0 {
        return None;
    }

    let (intrswiz, intrtag) = if conf.args.bridge.is_none() {
        (0, tag)
    } else {
        (conf.args.intrswiz + device, conf.args.intrtag)
    };

    let intr = pc.conf_read(tag, PCI_INTERRUPT_REG);
    let pin = pci_interrupt_pin(intr);
    let intrpin = if pin == PCI_INTERRUPT_PIN_NONE {
        // no interrupt
        0
    } else {
        // swizzle it based on the number of busses we're behind and our device number.
        ((pin + intrswiz - 1) % 4) + 1 // XXX
    };

    let mut pa = PciArgs::new(&conf.args, device, function, tag);
    // This is a simplification of the NetBSD code. We don't support turning off I/O or
    // memory on broken hardware. <csapuntz@stanford.edu>
    pa.flags |= PCI_FLAGS_IO_ENABLED | PCI_FLAGS_MEM_ENABLED;
    pa.id = id;
    pa.class = class;
    pa.intrswiz = intrswiz;
    pa.intrtag = intrtag;
    pa.intrpin = intrpin as PciIntrPin;
    pa.intrline = pci_interrupt_line(intr) as PciIntrLine;
    pa.rawintrpin = pin as PciIntrPin;

    if let Some((off, cap)) = pci_get_ht_capability(pc, tag, PCI_HT_CAP_MSI) {
        // XXX Should we enable MSI mapping ourselves on systems that have it disabled?
        if cap & PCI_HT_MSI_ENABLED != 0 {
            let addr = if cap & PCI_HT_MSI_FIXED == 0 {
                u64::from(pc.conf_read(tag, off + PCI_HT_MSI_ADDR))
                    | (u64::from(pc.conf_read(tag, off + PCI_HT_MSI_ADDR_HI32)) << 32)
            } else {
                PCI_HT_MSI_FIXED_ADDR
            };

            // XXX This will fail to enable MSI on systems that don't use the canonical
            // address.
            if addr == PCI_HT_MSI_FIXED_ADDR {
                pa.flags |= PCI_FLAGS_MSI_ENABLED;
            }
        }
    }

    // Give the MD code a chance to alter pci_attach_args and/or skip devices.
    if pc.probe_device_hook(&mut pa) {
        return None;
    }

    Some((pa, bhlcr))
}

/// The record of a function about to be offered (`pci_probe_device`'s `malloc`): its tag,
/// its MSI-X table, the BAR masks read with decoding off, and whether it decodes VGA.
fn pci_dev_record(pc: &dyn PciChipset, tag: Pcitag, bhlcr: Pcireg, class: Pcireg) -> MBox<PciDev> {
    let Some(mut pd) = MBox::new(M_DEVBUF, M_WAITOK, PciDev::new(tag)) else {
        kpanic(format_args!("pci_probe_device: out of memory"));
    };

    let (reg_start, reg_end) = match pci_hdrtype_type(bhlcr) {
        // PCI-PCI bridge
        1 => (PCI_MAPREG_START, PCI_MAPREG_PPB_END),
        // PCI-CardBus bridge
        2 => (PCI_MAPREG_START, PCI_MAPREG_PCB_END),
        _ => (PCI_MAPREG_START, PCI_MAPREG_END),
    };

    pd.pd_msix_table = pci_alloc_msix_table(pc, tag);

    {
        let _s = splhigh();
        let csr = pc.conf_read(tag, PCI_COMMAND_STATUS_REG);
        let decode = PCI_COMMAND_IO_ENABLE | PCI_COMMAND_MEM_ENABLE;
        if csr & decode != 0 {
            pc.conf_write(tag, PCI_COMMAND_STATUS_REG, csr & !decode);
        }

        for (i, reg) in (reg_start..reg_end).step_by(4).enumerate() {
            let address = pc.conf_read(tag, reg);
            pc.conf_write(tag, reg, 0xffff_ffff);
            pd.pd_mask[i] = pc.conf_read(tag, reg);
            pc.conf_write(tag, reg, address);
        }

        if csr & decode != 0 {
            pc.conf_write(tag, PCI_COMMAND_STATUS_REG, csr);
        }
    }

    if (pci_class(class) == PCI_CLASS_DISPLAY && pci_subclass(class) == PCI_SUBCLASS_DISPLAY_VGA)
        || (pci_class(class) == PCI_CLASS_PREHISTORIC
            && pci_subclass(class) == PCI_SUBCLASS_PREHISTORIC_VGA)
    {
        pd.pd_vga_decode = 1;
    }
    pd
}

/// `pci_probe_device`: with `match_`, asks it of the function (its answer, the arguments in
/// `pap` when nonzero); without, records the function and offers it to the drivers.
pub fn pci_probe_device(
    dev: &DevRef,
    tag: Pcitag,
    match_: Option<PciMatchFn>,
    pap: Option<&mut Option<PciArgs>>,
) -> i32 {
    let sc = softc(dev);
    let Some((pa, bhlcr)) = pci_probe_args(sc, tag) else {
        return 0;
    };

    if let Some(match_) = match_ {
        let ret = match_(&pa);
        if ret != 0
            && let Some(pap) = pap
        {
            *pap = Some(pa);
        }
        return ret;
    }

    let mut pd = pci_dev_record(sc.pc(), tag, bhlcr, pa.class);
    let child = config_found_sm(dev, &Aux::Typed(&pa), Some(&pciprint), Some(&pcisubmatch));
    pd.pd_dev = child.clone().map(MArc::erase);
    sc.push(pd);
    if let Some(child) = &child {
        pci_dev_postattach(child, &pa);
    }

    0
}

/// `pci_detach_devices`: the children detached, then the bus's records freed.
pub fn pci_detach_devices(dev: &DevRef, flags: i32) -> Result<(), Errno> {
    config_detach_children(dev, flags)?;

    let sc = softc(dev);
    let mut head = sc.devs.write();
    // The record's drop is `pci_free_msix_table` and `free`.
    while PciSoftc::pop(&mut head).is_some() {}

    Ok(())
}

/// `pci_get_capability`: the offset and first register of capability `capid`.
pub fn pci_get_capability(pc: &dyn PciChipset, tag: Pcitag, capid: i32) -> Option<(i32, Pcireg)> {
    let reg = pc.conf_read(tag, PCI_COMMAND_STATUS_REG);
    if reg & PCI_STATUS_CAPLIST_SUPPORT == 0 {
        return None;
    }

    // Determine the Capability List Pointer register to start with.
    let reg = pc.conf_read(tag, PCI_BHLC_REG);
    let ofs = match pci_hdrtype_type(reg) {
        // standard device header, PCI-PCI bridge header
        0 | 1 => PCI_CAPLISTPTR_REG,
        // PCI-CardBus bridge header
        2 => PCI_CARDBUS_CAPLISTPTR_REG,
        _ => return None,
    };

    let mut ofs = pci_caplist_ptr(pc.conf_read(tag, ofs));
    while ofs != 0 {
        // Some devices, like parts of the NVIDIA C51 chipset, have a broken Capabilities
        // List. So we need to do a sanity check here.
        if ofs & 3 != 0 || ofs < 0x40 {
            return None;
        }
        let reg = pc.conf_read(tag, ofs as i32);
        if pci_caplist_cap(reg) == capid as u32 {
            return Some((ofs as i32, reg));
        }
        ofs = pci_caplist_next(reg);
    }

    None
}

/// `pci_get_ht_capability`: the HyperTransport capability `capid`.
pub fn pci_get_ht_capability(
    pc: &dyn PciChipset,
    tag: Pcitag,
    capid: i32,
) -> Option<(i32, Pcireg)> {
    let (mut ofs, _) = pci_get_capability(pc, tag, PCI_CAP_HT)?;

    while ofs != 0 {
        #[cfg(feature = "diagnostic")]
        if ofs & 3 != 0 || ofs < 0x40 {
            kpanic(format_args!("pci_get_ht_capability"));
        }
        let reg = pc.conf_read(tag, ofs);
        if pci_ht_cap(reg) == capid as u32 {
            return Some((ofs, reg));
        }
        ofs = pci_caplist_next(reg) as i32;
    }

    None
}

/// `pci_get_ext_capability`: the PCI Express extended capability `capid`.
pub fn pci_get_ext_capability(
    pc: &dyn PciChipset,
    tag: Pcitag,
    capid: i32,
) -> Option<(i32, Pcireg)> {
    // Make sure this is a PCI Express device.
    pci_get_capability(pc, tag, PCI_CAP_PCIEXPRESS)?;

    // Scan PCI Express extended capabilities.
    let mut ofs = PCI_PCIE_ECAP;
    while ofs != 0 {
        #[cfg(feature = "diagnostic")]
        if ofs & 3 != 0 || ofs < PCI_PCIE_ECAP {
            kpanic(format_args!("pci_get_ext_capability"));
        }
        let reg = pc.conf_read(tag, ofs);
        if pci_pcie_ecap_id(reg) == capid as u32 {
            return Some((ofs, reg));
        }
        ofs = pci_pcie_ecap_next(reg) as i32;
    }

    None
}

/// `pci_requester_id`: the function's routing id, `bus << 8 | dev << 3 | func`.
pub fn pci_requester_id(pc: &dyn PciChipset, tag: Pcitag) -> u16 {
    let (bus, dev, func) = pc.decompose_tag(tag);
    ((bus << 8) | (dev << 3) | func) as u16
}

/// `pci_find_device`: the arguments of the first function `match_` answers for, on any
/// pci(4) bus.
pub fn pci_find_device(match_: PciMatchFn) -> Option<PciArgs> {
    for unit in 0..PCI_UNITS.len() {
        if let Some(pcidev) = PCI_UNITS.get(unit as i32) {
            let mut found = None;
            if pci_enumerate_bus(&pcidev, Some(match_), Some(&mut found)) != 0 {
                return found;
            }
        }
    }
    None
}

/// `pci_get_powerstate`.
pub fn pci_get_powerstate(pc: &dyn PciChipset, tag: Pcitag) -> i32 {
    if let Some((offset, _)) = pci_get_capability(pc, tag, PCI_CAP_PWRMGMT) {
        let reg = pc.conf_read(tag, offset + PCI_PMCSR);
        return (reg & PCI_PMCSR_STATE_MASK) as i32;
    }
    PCI_PMCSR_STATE_D0 as i32
}

/// `pci_set_powerstate`: moves the function to `state`, returning the state it was in.
pub fn pci_set_powerstate(pc: &dyn PciChipset, tag: Pcitag, state: i32) -> i32 {
    let mut ostate = state;
    let mut d3_delay = 10 * 1000;

    // Some AMD Ryzen xHCI controllers need a bit more time to wake up.
    let id = pc.conf_read(tag, PCI_ID_REG);
    if pci_vendor(id) == PCI_VENDOR_AMD {
        match pci_product(id) {
            PCI_PRODUCT_AMD_17_1X_XHCI_1
            | PCI_PRODUCT_AMD_17_1X_XHCI_2
            | PCI_PRODUCT_AMD_17_6X_XHCI => d3_delay = 20 * 1000,
            _ => {}
        }
    }

    // Warn the firmware that we are going to put the device into the given state.
    pci_set_powerstate_md(pc, tag, state, 1);

    if let Some((offset, _)) = pci_get_capability(pc, tag, PCI_CAP_PWRMGMT) {
        if state == PCI_PMCSR_STATE_D3 as i32 {
            // The PCI Power Management spec says we should disable I/O and memory space as
            // well as bus mastering before we place the device into D3.
            let mut reg = pc.conf_read(tag, PCI_COMMAND_STATUS_REG);
            reg &= !PCI_COMMAND_IO_ENABLE;
            reg &= !PCI_COMMAND_MEM_ENABLE;
            reg &= !PCI_COMMAND_MASTER_ENABLE;
            pc.conf_write(tag, PCI_COMMAND_STATUS_REG, reg);
        }
        let reg = pc.conf_read(tag, offset + PCI_PMCSR);
        if (reg & PCI_PMCSR_STATE_MASK) as i32 != state {
            ostate = (reg & PCI_PMCSR_STATE_MASK) as i32;

            pc.conf_write(
                tag,
                offset + PCI_PMCSR,
                (reg & !PCI_PMCSR_STATE_MASK) | state as u32,
            );
            if state == PCI_PMCSR_STATE_D3 as i32 || ostate == PCI_PMCSR_STATE_D3 as i32 {
                delay(d3_delay);
            }
        }
    }

    // Warn the firmware that the device is now in the given state.
    pci_set_powerstate_md(pc, tag, state, 0);

    ostate
}

/// `pci_enumerate_bus`: every function of the bus `dev`, probed in order (see
/// [`pci_probe_device`]); with `match_`, the first nonzero answer ends the walk.
pub fn pci_enumerate_bus(
    dev: &DevRef,
    match_: Option<PciMatchFn>,
    mut pap: Option<&mut Option<PciArgs>>,
) -> i32 {
    let sc = softc(dev);
    let conf = sc.conf();
    let pc = conf.args.pc;
    let mut maxndevs = conf.maxndevs;

    // PCIe downstream ports and root ports should only forward configuration requests for
    // device number 0. However, not all hardware implements this correctly, and some
    // devices will respond to other device numbers making the device show up 32 times.
    // Prevent this by only scanning a single device.
    if let Some(bridge) = &conf.args.bridge
        && let Some((_, cap)) = pci_get_capability(pc, bridge.tag, PCI_CAP_PCIEXPRESS)
    {
        match pci_pcie_xcap_type(cap) {
            PCI_PCIE_XCAP_TYPE_RP | PCI_PCIE_XCAP_TYPE_DOWN | PCI_PCIE_XCAP_TYPE_PCI2PCIE => {
                maxndevs = 1;
            }
            _ => {}
        }
    }

    for device in 0..maxndevs {
        let tag = pc.make_tag(conf.args.bus, device, 0);

        let bhlcr = pc.conf_read(tag, PCI_BHLC_REG);
        if pci_hdrtype_type(bhlcr) > 2 {
            continue;
        }

        let id = pc.conf_read(tag, PCI_ID_REG);

        // Invalid vendor ID value?
        if pci_vendor(id) == PCI_VENDOR_INVALID {
            continue;
        }
        // XXX Not invalid, but we've done this ~forever.
        if pci_vendor(id) == 0 {
            continue;
        }

        let qd = pci_lookup_quirkdata(pci_vendor(id), pci_product(id));

        let nfunctions = match qd {
            Some(qd) if qd.quirks & PCI_QUIRK_MULTIFUNCTION != 0 => 8,
            Some(qd) if qd.quirks & PCI_QUIRK_MONOFUNCTION != 0 => 1,
            _ => {
                if pci_hdrtype_multifn(bhlcr) {
                    8
                } else {
                    1
                }
            }
        };

        for function in 0..nfunctions {
            let tag = pc.make_tag(conf.args.bus, device, function);
            let ret = pci_probe_device(dev, tag, match_, pap.as_deref_mut());
            if match_.is_some() && ret != 0 {
                return ret;
            }
        }
    }

    0
}

/// `extent_alloc_region(ex, base, size, EX_NOWAIT)` failed (nonzero in the C).
fn taken(ex: &Extent, base: u64, size: u64) -> bool {
    ex.alloc_region(base, size, EX_NOWAIT).is_err()
}

/// `pci_reserve_resources`: the windows the firmware assigned taken from the bus's extents;
/// a BAR or window that conflicts is printed and cleared.
pub fn pci_reserve_resources(pa: &PciArgs) -> i32 {
    let pc = pa.pc;
    let tag = pa.tag;

    let (bus, dev, func) = pc.decompose_tag(tag);

    let bhlc = pc.conf_read(tag, PCI_BHLC_REG);
    let (reg_start, reg_end, reg_rom) = match pci_hdrtype_type(bhlc) {
        0 => (PCI_MAPREG_START, PCI_MAPREG_END, PCI_ROM_REG),
        // PCI-PCI bridge
        1 => (PCI_MAPREG_START, PCI_MAPREG_PPB_END, 0), // 0x38
        // PCI-CardBus bridge
        2 => (PCI_MAPREG_START, PCI_MAPREG_PCB_END, 0),
        _ => return 0,
    };

    let csr = pc.conf_read(tag, PCI_COMMAND_STATUS_REG);
    let mut reg = reg_start;
    while reg < reg_end {
        let Some(type_) = pci_mapreg_probe(pc, tag, reg) else {
            reg += 4;
            continue;
        };

        let Ok((base, size, prefetchable)) = pci_mapreg_info(pc, tag, reg, type_) else {
            reg += 4;
            continue;
        };

        if base == 0 {
            reg += 4;
            continue;
        }

        match type_ {
            t if t == PCI_MAPREG_TYPE_MEM | PCI_MAPREG_MEM_TYPE_32BIT
                || t == PCI_MAPREG_TYPE_MEM | PCI_MAPREG_MEM_TYPE_64BIT =>
            {
                let in_pmem =
                    prefetchable && pa.pmemex.as_ref().is_some_and(|ex| !taken(ex, base, size));
                // (__sparc64__'s T5 exception is not compiled.)
                if !in_pmem && pa.memex.as_ref().is_some_and(|ex| taken(ex, base, size)) {
                    if csr & PCI_COMMAND_MEM_ENABLE != 0 {
                        printf(format_args!(
                            "{bus}:{dev}:{func}: mem address conflict 0x{base:x}/0x{size:x}\n"
                        ));
                    }
                    pc.conf_write(tag, reg, 0);
                    if type_ & PCI_MAPREG_MEM_TYPE_64BIT != 0 {
                        pc.conf_write(tag, reg + 4, 0);
                    }
                }
            }
            PCI_MAPREG_TYPE_IO if pa.ioex.as_ref().is_some_and(|ex| taken(ex, base, size)) => {
                if csr & PCI_COMMAND_IO_ENABLE != 0 {
                    printf(format_args!(
                        "{bus}:{dev}:{func}: io address conflict 0x{base:x}/0x{size:x}\n"
                    ));
                }
                pc.conf_write(tag, reg, 0);
            }
            _ => {}
        }

        if type_ & PCI_MAPREG_MEM_TYPE_64BIT != 0 {
            reg += 4;
        }
        reg += 4;
    }

    if reg_rom != 0 {
        let (addr, mask) = {
            let _s = splhigh();
            let addr = pc.conf_read(tag, PCI_ROM_REG);
            pc.conf_write(tag, PCI_ROM_REG, !PCI_ROM_ENABLE);
            let mask = pc.conf_read(tag, PCI_ROM_REG);
            pc.conf_write(tag, PCI_ROM_REG, addr);
            (addr, mask)
        };

        let base = u64::from(pci_rom_addr(addr));
        let size = u64::from(pci_rom_size(mask));
        if base != 0
            && size != 0
            && pa.pmemex.as_ref().is_some_and(|ex| taken(ex, base, size))
            && pa.memex.as_ref().is_some_and(|ex| taken(ex, base, size))
        {
            if addr & PCI_ROM_ENABLE != 0 {
                printf(format_args!(
                    "{bus}:{dev}:{func}: rom address conflict 0x{base:x}/0x{size:x}\n"
                ));
            }
            pc.conf_write(tag, PCI_ROM_REG, 0);
        }
    }

    if pci_hdrtype_type(bhlc) != 1 {
        return 0;
    }

    let window = |base: u64, limit: u64| if limit > base { limit - base + 1 } else { 0 };

    // Figure out the I/O address range of the bridge.
    let mut blr = pc.conf_read(tag, PPB_REG_IOSTATUS);
    let mut base = u64::from(blr & 0x000000f0) << 8;
    let mut limit = u64::from(blr & 0x000f000) | 0x00000fff;
    blr = pc.conf_read(tag, PPB_REG_IO_HI);
    base |= u64::from(blr & 0x0000ffff) << 16;
    limit |= u64::from(blr & 0xffff0000);
    let size = window(base, limit);
    if let Some(ex) = &pa.ioex
        && base > 0
        && size > 0
        && taken(ex, base, size)
    {
        printf(format_args!(
            "{bus}:{dev}:{func}: bridge io address conflict 0x{base:x}/0x{size:x}\n"
        ));
        // The C rewrites PPB_REG_IOSTATUS from the PPB_REG_IO_HI value it last read.
        blr &= 0xffff0000;
        blr |= 0x000000f0;
        pc.conf_write(tag, PPB_REG_IOSTATUS, blr);
    }

    // Figure out the memory mapped I/O address range of the bridge.
    let blr = pc.conf_read(tag, PPB_REG_MEM);
    let base = u64::from(blr & 0x0000fff0) << 16;
    let limit = u64::from(blr & 0xfff00000) | 0x000fffff;
    let size = window(base, limit);
    if let Some(ex) = &pa.memex
        && base > 0
        && size > 0
        && taken(ex, base, size)
    {
        printf(format_args!(
            "{bus}:{dev}:{func}: bridge mem address conflict 0x{base:x}/0x{size:x}\n"
        ));
        pc.conf_write(tag, PPB_REG_MEM, 0x0000fff0);
    }

    // Figure out the prefetchable memory address range of the bridge.
    let blr = pc.conf_read(tag, PPB_REG_PREFMEM);
    let mut base = u64::from(blr & 0x0000fff0) << 16;
    let mut limit = u64::from(blr & 0xfff00000) | 0x000fffff;
    // __LP64__
    base |= u64::from(pc.conf_read(pa.tag, PPB_REG_PREFBASE_HI32)) << 32;
    limit |= u64::from(pc.conf_read(pa.tag, PPB_REG_PREFLIM_HI32)) << 32;
    let size = window(base, limit);
    let ex = if pa.pmemex.is_some() && base > 0 && size > 0 {
        pa.pmemex.as_ref()
    } else if pa.memex.is_some() && base > 0 && size > 0 {
        pa.memex.as_ref()
    } else {
        None
    };
    if let Some(ex) = ex
        && taken(ex, base, size)
    {
        printf(format_args!(
            "{bus}:{dev}:{func}: bridge mem address conflict 0x{base:x}/0x{size:x}\n"
        ));
        pc.conf_write(tag, PPB_REG_PREFMEM, 0x0000fff0);
    }

    // Figure out the bus range handled by the bridge.
    let bir = pc.conf_read(tag, PPB_REG_BUSINFO);
    let sec = ppb_businfo_secondary(bir);
    let sub = ppb_businfo_subordinate(bir);
    if let Some(ex) = &pa.busex
        && sub >= sec
        && sub > 0
        && taken(ex, u64::from(sec), u64::from(sub - sec + 1))
    {
        printf(format_args!(
            "{bus}:{dev}:{func}: bridge bus conflict {sec}-{sub}\n"
        ));
    }

    0
}

/*
 * Vital Product Data (PCI 2.2)
 */

/// `pci_vpd_read`: `data.len()` words of the function's VPD from `offset`.
pub fn pci_vpd_read(
    pc: &dyn PciChipset,
    tag: Pcitag,
    offset: i32,
    data: &mut [Pcireg],
) -> Result<(), Errno> {
    let count = data.len() as i32;
    if offset + count >= PCI_VPD_ADDRESS_MASK as i32 {
        return Err(Errno::EINVAL);
    }

    let (ofs, mut reg) = pci_get_capability(pc, tag, PCI_CAP_VPD).ok_or(Errno::ENXIO)?;

    let mut offset = offset;
    for word in data.iter_mut() {
        reg &= 0x0000_ffff;
        reg &= !PCI_VPD_OPFLAG;
        reg |= pci_vpd_address(offset as u32);
        pc.conf_write(tag, ofs, reg);

        // PCI 2.2 does not specify how long we should poll for completion nor whether the
        // operation can fail.
        let mut j = 0;
        loop {
            if j == 20 {
                return Err(Errno::EIO);
            }
            j += 1;
            delay(4);
            reg = pc.conf_read(tag, ofs);
            if reg & PCI_VPD_OPFLAG != 0 {
                break;
            }
        }
        *word = pc.conf_read(tag, pci_vpd_datareg(ofs));
        offset += size_of::<Pcireg>() as i32;
    }

    Ok(())
}

/// `pci_matchbyid`: 1 when the function's vendor and product are in `ids`.
pub fn pci_matchbyid(pa: &PciArgs, ids: &[PciMatchid]) -> i32 {
    let found = ids.iter().any(|pm| {
        pci_vendor(pa.id) == u32::from(pm.pm_vid) && pci_product(pa.id) == u32::from(pm.pm_pid)
    });
    i32::from(found)
}

/// `pci_disable_legacy_vga`: the function `dev` (or the ancestor of it directly on a pci
/// bus) no longer decodes legacy VGA.
pub fn pci_disable_legacy_vga(dev: &DevRef) {
    // XXX Until we attach the drm drivers directly to pci.
    let mut dev = dev.clone();
    loop {
        let Some(parent) = dev.parent() else {
            return;
        };
        if parent.softc().downcast_ref::<PciSoftc>().is_some() {
            break;
        }
        dev = parent.clone();
    }

    let Some(parent) = dev.parent() else {
        return;
    };
    let pci = softc(parent);
    pci.for_each_until(|pd| {
        let is_dev = pd
            .pd_dev
            .as_ref()
            .and_then(|d| d.downcast_ref::<Device>())
            .is_some_and(|d| core::ptr::eq(d, &raw const *dev));
        if is_dev {
            pd.pd_vga_decode = 0;
        }
        is_dev
    });
}

/// `pci_disable_vga`.
pub fn pci_disable_vga(pc: &dyn PciChipset, tag: Pcitag) {
    let mut csr = pc.conf_read(tag, PCI_COMMAND_STATUS_REG);
    csr &= !(PCI_COMMAND_IO_ENABLE | PCI_COMMAND_MEM_ENABLE);
    pc.conf_write(tag, PCI_COMMAND_STATUS_REG, csr);
}

/// `pci_enable_vga`.
pub fn pci_enable_vga(pc: &dyn PciChipset, tag: Pcitag) {
    let mut csr = pc.conf_read(tag, PCI_COMMAND_STATUS_REG);
    csr |= PCI_COMMAND_IO_ENABLE | PCI_COMMAND_MEM_ENABLE;
    pc.conf_write(tag, PCI_COMMAND_STATUS_REG, csr);
}

/// The bus above the bridge `dev` sits behind (`sc->sc_dev.dv_parent->dv_parent`), when it
/// is a pci(4) bus.
fn grandparent_bus(dev: &DevRef) -> Option<&DevRef> {
    let up = dev.parent()?.parent()?;
    up.softc().downcast_ref::<PciSoftc>().map(|_| up)
}

/// `pci_route_vga`: every bridge from the bus `dev` up forwards VGA.
pub fn pci_route_vga(dev: &DevRef) {
    let sc = softc(dev);
    let Some(bridge) = &sc.conf().args.bridge else {
        return;
    };
    let pc = sc.pc();

    let mut bc = pc.conf_read(bridge.tag, PPB_REG_BRIDGECONTROL);
    bc |= PPB_BC_VGA_ENABLE;
    pc.conf_write(bridge.tag, PPB_REG_BRIDGECONTROL, bc);

    if let Some(up) = grandparent_bus(dev) {
        pci_route_vga(up);
    }
}

/// `pci_unroute_vga`.
pub fn pci_unroute_vga(dev: &DevRef) {
    let sc = softc(dev);
    let Some(bridge) = &sc.conf().args.bridge else {
        return;
    };
    let pc = sc.pc();

    let mut bc = pc.conf_read(bridge.tag, PPB_REG_BRIDGECONTROL);
    bc &= !PPB_BC_VGA_ENABLE;
    pc.conf_write(bridge.tag, PPB_REG_BRIDGECONTROL, bc);

    if let Some(up) = grandparent_bus(dev) {
        pci_unroute_vga(up);
    }
}

/// `pci_primary_vga`: 1 for the decoding VGA function of domain 0, whose tag it records.
pub fn pci_primary_vga(pa: &PciArgs) -> i32 {
    // XXX For now, only handle the first PCI domain.
    if pa.domain != 0 {
        return 0;
    }

    if (pci_class(pa.class) != PCI_CLASS_DISPLAY
        || pci_subclass(pa.class) != PCI_SUBCLASS_DISPLAY_VGA)
        && (pci_class(pa.class) != PCI_CLASS_PREHISTORIC
            || pci_subclass(pa.class) != PCI_SUBCLASS_PREHISTORIC_VGA)
    {
        return 0;
    }

    let decode = PCI_COMMAND_IO_ENABLE | PCI_COMMAND_MEM_ENABLE;
    if pa.pc.conf_read(pa.tag, PCI_COMMAND_STATUS_REG) & decode != decode {
        return 0;
    }

    PCI_VGA.lock().tag = Some(pa.tag);

    1
}

/// `pci_alloc_msix_table`: the save area of a function's MSI-X table, `None` without the
/// capability.
pub fn pci_alloc_msix_table(pc: &dyn PciChipset, tag: Pcitag) -> Option<MArray<MsixVector>> {
    let (_, reg) = pci_get_capability(pc, tag, PCI_CAP_MSIX)?;

    let tblsz = pci_msix_mc_tblsz(reg) as usize + 1;
    match MArray::new(M_DEVBUF, M_WAITOK, tblsz, |_| MsixVector::default()) {
        Some(table) => Some(table),
        None => kpanic(format_args!("pci_alloc_msix_table: out of memory")),
    }
}

/// `pci_suspend_msix`: the function's MSI-X table saved in its record, and its message
/// control.
pub fn pci_suspend_msix(pc: &dyn PciChipset, tag: Pcitag, pd: &mut PciDev) {
    let Some((_, reg)) = pci_get_capability(pc, tag, PCI_CAP_MSIX) else {
        return;
    };

    let tblsz = pci_msix_mc_tblsz(reg) as usize + 1;
    let Some(table) = pd.pd_msix_table.as_mut() else {
        kpanic(format_args!("pci_suspend_msix: no table"));
    };

    let Ok(memh) = pci_msix_table_map(pc, tag) else {
        return;
    };

    for (i, v) in table.iter_mut().take(tblsz).enumerate() {
        v.mv_ma = memh.read_at::<u32>(pci_msix_ma(i));
        v.mv_mau32 = memh.read_at::<u32>(pci_msix_mau32(i));
        v.mv_md = memh.read_at::<u32>(pci_msix_md(i));
        v.mv_vc = memh.read_at::<u32>(pci_msix_vc(i));
    }

    km::unmap_device(memh);

    pd.pd_msix_mc = reg;
}

/// `pci_resume_msix`: the saved MSI-X table written back, then the message control `mc`.
pub fn pci_resume_msix(pc: &dyn PciChipset, tag: Pcitag, mc: Pcireg, pd: &PciDev) {
    let Some((off, reg)) = pci_get_capability(pc, tag, PCI_CAP_MSIX) else {
        return;
    };

    let tblsz = pci_msix_mc_tblsz(reg) as usize + 1;
    let Some(table) = pd.pd_msix_table.as_ref() else {
        kpanic(format_args!("pci_resume_msix: no table"));
    };

    let Ok(memh) = pci_msix_table_map(pc, tag) else {
        return;
    };

    for (i, v) in table.iter().take(tblsz).enumerate() {
        memh.write_at::<u32>(pci_msix_ma(i), v.mv_ma);
        memh.write_at::<u32>(pci_msix_mau32(i), v.mv_mau32);
        memh.write_at::<u32>(pci_msix_md(i), v.mv_md);
        // bus_space_barrier(BUS_SPACE_BARRIER_WRITE): arm64's is `dsb sy`. Later work: a
        // write barrier of `Mmio` itself, so the map's owner orders its own writes.
        hal::cpu::barrier();
        memh.write_at::<u32>(pci_msix_vc(i), v.mv_vc);
        hal::cpu::barrier();
    }

    km::unmap_device(memh);

    pc.conf_write(tag, off, mc);
}

/// `pci_msi_enable`: the function's MSI pointed at `addr` with `data` (its low bits left
/// for the vectors the function has enabled), in the 64-bit or the 32-bit layout its
/// capability has, then MSI enabled.
pub fn pci_msi_enable(pc: &dyn PciChipset, tag: Pcitag, addr: u64, data: u32) {
    let Some((off, reg)) = pci_get_capability(pc, tag, PCI_CAP_MSI) else {
        kpanic(format_args!("pci_msi_enable: no msi capability"));
    };

    let mme = (reg & PCI_MSI_MC_MME_MASK) >> PCI_MSI_MC_MME_SHIFT;
    let data = data & !((1u32 << mme) - 1);

    if reg & PCI_MSI_MC_C64 != 0 {
        pc.conf_write(tag, off + PCI_MSI_MA, addr as u32);
        pc.conf_write(tag, off + PCI_MSI_MAU32, (addr >> 32) as u32);
        pc.conf_write(tag, off + PCI_MSI_MD64, data);
    } else {
        pc.conf_write(tag, off + PCI_MSI_MA, addr as u32);
        pc.conf_write(tag, off + PCI_MSI_MD32, data);
    }
    pc.conf_write(tag, off, reg | PCI_MSI_MC_MSIE);
}

/// Whether the function of `pa` may be given MSI-X vector `vec`: its bus has messages, its table has
/// the entry and is whole inside a memory BAR, which is given a place if it has none; then the bits
/// `on` of the function's command word are set, with which it answers there. Every machine's
/// `pci_intr_map_msix` asks, so [`pci_msix_table_map`] finds the table there.
pub fn pci_msix_table_assign(pa: &PciArgs, vec: u32, on: Pcireg) -> bool {
    if pa.flags & PCI_FLAGS_MSI_ENABLED == 0 {
        return false;
    }
    let Some((off, reg)) = pci_get_capability(pa.pc, pa.tag, PCI_CAP_MSIX) else {
        return false;
    };
    let last = pci_msix_mc_tblsz(reg);
    let table = pa.pc.conf_read(pa.tag, off + PCI_MSIX_TABLE);
    let bar = PCI_MAPREG_START + (table & PCI_MSIX_TABLE_BIR) as i32 * 4;
    if vec > last || bar >= PCI_MAPREG_END {
        return false;
    }
    let kind = pci_mapreg_type(pa.pc, pa.tag, bar);
    let end = u64::from(table & PCI_MSIX_TABLE_OFF) + (u64::from(last) + 1) * 16;
    let whole = PCI_MAPREG_TYPE(kind) == PCI_MAPREG_TYPE_MEM
        && pci_mapreg_place(pa, bar, kind).is_ok_and(|(_, size)| end <= size);
    if whole {
        pci_command_enable(pa, on);
    }
    whole
}

/// `pci_msix_table_map`: the function's MSI-X table, in the BAR its capability names at the
/// offset it gives, translated by the host and mapped as device memory; the caller hands it
/// back to `km::unmap_device` (`pci_msix_table_unmap`).
pub fn pci_msix_table_map(pc: &dyn PciChipset, tag: Pcitag) -> Result<Mmio<Untyped>, Errno> {
    let Some((off, reg)) = pci_get_capability(pc, tag, PCI_CAP_MSIX) else {
        kpanic(format_args!("pci_msix_table_map: no msix capability"));
    };

    let table = pc.conf_read(tag, off + PCI_MSIX_TABLE);
    let bir = table & PCI_MSIX_TABLE_BIR;
    let offset = u64::from(table & PCI_MSIX_TABLE_OFF);
    let tblsz = pci_msix_mc_tblsz(reg) as usize + 1;

    let bir = PCI_MAPREG_START + bir as i32 * 4;
    let type_ = pci_mapreg_type(pc, tag, bir);
    let (base, _, _) = pci_mapreg_info(pc, tag, bir, type_)?;
    let pa = pc.translate(PciSpace::Mem, base + offset, (tblsz * 16) as u64)?;
    km::map_device::<Untyped>(pa, tblsz * 16, DevCache::Device)
}

/// `pci_msix_enable`: MSI-X table entry `vec` pointed at `addr` with `data` and unmasked,
/// then MSI-X enabled; the table mapped for the writes and unmapped after them.
pub fn pci_msix_enable(pc: &dyn PciChipset, tag: Pcitag, vec: u32, addr: u64, data: u32) {
    let Some((off, reg)) = pci_get_capability(pc, tag, PCI_CAP_MSIX) else {
        kpanic(format_args!("pci_msix_enable: no msix capability"));
    };

    kassert!(vec <= pci_msix_mc_tblsz(reg));

    let Ok(memh) = pci_msix_table_map(pc, tag) else {
        kpanic(format_args!("pci_msix_enable: cannot map registers"));
    };

    let vec = vec as usize;
    memh.write_at::<u32>(pci_msix_ma(vec), addr as u32);
    memh.write_at::<u32>(pci_msix_mau32(vec), (addr >> 32) as u32);
    memh.write_at::<u32>(pci_msix_md(vec), data);
    // bus_space_barrier(BUS_SPACE_BARRIER_WRITE).
    hal::cpu::barrier();
    let ctrl = memh.read_at::<u32>(pci_msix_vc(vec));
    memh.write_at::<u32>(pci_msix_vc(vec), ctrl & !PCI_MSIX_VC_MASK);

    km::unmap_device(memh);

    pc.conf_write(tag, off, reg | PCI_MSIX_MC_MSIXE);
}

/// `pci_intr_msix_count`: the function's MSI-X vectors, 0 when MSI is off on its bus.
pub fn pci_intr_msix_count(pa: &PciArgs) -> i32 {
    if pa.flags & PCI_FLAGS_MSI_ENABLED == 0 {
        return 0;
    }

    let Some((_, reg)) = pci_get_capability(pa.pc, pa.tag, PCI_CAP_MSIX) else {
        return 0;
    };

    pci_msix_mc_tblsz(reg) as i32 + 1
}
/// Host tests: `pci_vga_pci` and `pci_vga_tag` forgotten, as `setup_real_memory`'s resets
/// do: an earlier test's bus handle is never dropped (its memory may be another test's
/// since), only let go.
#[cfg(test)]
pub(crate) fn pci_vga_test_reset() {
    let mut v = PCI_VGA.lock();
    core::mem::forget(v.pci.take());
    v.tag = None;
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // LZ's four tests (capabilities, power, enumeration with the quirks, the swizzle) over
    // the kernel's fake host, the swizzle table-driven, and the C's cases the brief lists:
    // the function's record (BAR masks, the MSI-X save area, VGA decode), a resource conflict
    // printed and cleared, suspend and resume of the saved registers, the VPD's refusals.
    // The C's MSI and MSI-X programming: the 32-bit and the 64-bit MSI layouts with the
    // data's vector bits cleared and MSIE set; the MSI-X entry written, unmasked and MSIXE
    // set through the host's translation of the table's BAR.

    use std::sync::Mutex as StdMutex;
    use std::vec::Vec;

    use hal::mem::malloc::M_NOWAIT;
    use sysdefs::base::types::Paddr;

    use super::*;
    use crate::base::extent::{EXTENT_TEST_LOCK, Extent};
    use crate::dev::device::{ConfigRow, DriverOps};
    use crate::dev::pci::pcidevs::{PCI_PRODUCT_CIRRUS_CL_PD6729, PCI_VENDOR_CIRRUS};
    use crate::dev::pci::pcivar::{FakeChipset, PciBridge, fake_bus};
    use crate::testutil;

    /// A `pci* at ...` row.
    struct Row;

    impl ConfigRow for Row {
        fn driver(&'static self) -> &'static dyn DriverOps {
            &PCI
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

    /// A pci(4) node over `pc`, bus `busno`, behind `bridge` with swizzle `swiz`, attached
    /// by hand (its arguments set, nothing enumerated).
    fn bus(pc: &'static FakeChipset, busno: u32, bridge: Option<PciBridge>, swiz: u32) -> DevRef {
        testutil::install();
        let mut xname = [0u8; 16];
        xname[..4].copy_from_slice(b"pci0");
        let id = Ident {
            class: DV_DULL,
            unit: 0,
            xname: &xname,
            row: &ROW,
            parent: None,
        };
        let Some(sc) = MArc::new(M_DEVBUF, M_NOWAIT, PciSoftc::new()) else {
            panic!("softc");
        };
        let mut args = fake_bus(pc);
        args.bus = busno;
        args.intrswiz = swiz;
        if let Some(b) = bridge {
            args.intrtag = b.tag;
        }
        args.bridge = bridge;
        sc.set_conf(PciBusConf { args, maxndevs: 32 });
        Device::new(&id, 0, MArc::erase(sc))
    }

    fn with_caps() -> FakeChipset {
        let mut fake = FakeChipset::new();
        let f = fake.add(0, 2, 0, pci_id_code(0x1af4, 0x1000), 0x0200_0000);
        f.regs[1] = PCI_STATUS_CAPLIST_SUPPORT;
        f.regs[(PCI_CAPLISTPTR_REG / 4) as usize] = 0x40;
        f.regs[0x40 / 4] = 0x5000 | PCI_CAP_PWRMGMT as u32;
        f.regs[0x44 / 4] = PCI_PMCSR_STATE_D0;
        f.regs[0x50 / 4] = PCI_MSI_MC_C64 | 0x6000 | PCI_CAP_MSI as u32;
        f.regs[0x60 / 4] = (7 << PCI_MSIX_MC_TBLSZ_SHIFT) | PCI_CAP_MSIX as u32;
        fake
    }

    fn set(pc: &FakeChipset, f: (u32, u32, u32), reg: i32, v: u32) {
        pc.funcs.lock().unwrap().get_mut(&f).unwrap().regs[(reg / 4) as usize] = v;
    }

    #[test]
    fn capabilities_are_found_by_walking_the_list() {
        let pc = with_caps().leak();
        let tag = pc.make_tag(0, 2, 0);
        assert_eq!(
            pci_get_capability(pc, tag, PCI_CAP_MSI).map(|(o, _)| o),
            Some(0x50)
        );
        let (off, reg) = pci_get_capability(pc, tag, PCI_CAP_MSIX).unwrap();
        assert_eq!(off, 0x60);
        assert_eq!(pci_msix_mc_tblsz(reg), 7);
        assert!(pci_get_capability(pc, tag, PCI_CAP_VPD).is_none());
        assert!(pci_get_ht_capability(pc, tag, PCI_HT_CAP_MSI).is_none());
        assert!(pci_get_ext_capability(pc, tag, 1).is_none());

        // MSI-X entries come from the capability, when MSI is allowed on the bus.
        let mut pa = PciArgs::new(&fake_bus(pc), 2, 0, tag);
        assert_eq!(pci_intr_msix_count(&pa), 0);
        pa.flags |= PCI_FLAGS_MSI_ENABLED;
        assert_eq!(pci_intr_msix_count(&pa), 8);

        // An unaligned pointer ends the walk.
        set(pc, (0, 2, 0), 0x40, 0x5100 | PCI_CAP_PWRMGMT as u32);
        assert!(pci_get_capability(pc, tag, PCI_CAP_MSI).is_none());
        // A broken list (a pointer below 0x40) ends the walk.
        set(pc, (0, 2, 0), 0x40, 0x2000 | PCI_CAP_PWRMGMT as u32);
        assert!(pci_get_capability(pc, tag, PCI_CAP_MSI).is_none());
        // The first capability is still found.
        assert_eq!(
            pci_get_capability(pc, tag, PCI_CAP_PWRMGMT).map(|(o, _)| o),
            Some(0x40)
        );

        // No capability list at all.
        set(pc, (0, 2, 0), 0x4, 0);
        assert!(pci_get_capability(pc, tag, PCI_CAP_PWRMGMT).is_none());
    }

    /// A panic in the power method of a function has the bus's list: the way down that follows leaves
    /// the bus's functions as they are, and does not ask for a lock of its own.
    #[test]
    fn a_bus_that_panicked_in_its_list_is_passed_over_on_the_way_down() {
        let pc = with_caps().leak();
        let dev = bus(pc, 0, None, 0);
        let sc = softc(&dev);
        sc.push(pci_dev_record(pc, pc.make_tag(0, 2, 0), 0, 0x0200_0000));
        let _wait = crate::base::reboot::last_wait_test_reset();
        LAST_WAIT.start();
        let mut told = 0;
        sc.for_each(|_| sc.for_each_or_down(|_| told += 1));
        assert_eq!(told, 0);
        sc.for_each_or_down(|_| told += 1);
        assert_eq!(told, 1);
    }

    #[test]
    fn power_states() {
        let pc = with_caps().leak();
        let tag = pc.make_tag(0, 2, 0);
        set(pc, (0, 2, 0), 0x4, PCI_STATUS_CAPLIST_SUPPORT | 0x7);
        assert_eq!(pci_get_powerstate(pc, tag), PCI_PMCSR_STATE_D0 as i32);
        // Already there: nothing written, the old state answered.
        assert_eq!(
            pci_set_powerstate(pc, tag, PCI_PMCSR_STATE_D0 as i32),
            PCI_PMCSR_STATE_D0 as i32
        );
        assert_eq!(pc.reg(0, 2, 0, 0x4).map(|c| c & 0x7), Some(0x7));
        assert_eq!(
            pci_set_powerstate(pc, tag, PCI_PMCSR_STATE_D3 as i32),
            PCI_PMCSR_STATE_D0 as i32
        );
        assert_eq!(pci_get_powerstate(pc, tag), PCI_PMCSR_STATE_D3 as i32);
        // Going to D3 turned off decoding and bus mastering.
        assert_eq!(pc.reg(0, 2, 0, 0x4).map(|c| c & 0x7), Some(0));

        // Without the capability: D0, and setting answers the state asked.
        let pc = FakeChipset::new().leak();
        let tag = pc.make_tag(0, 2, 0);
        assert_eq!(pci_get_powerstate(pc, tag), PCI_PMCSR_STATE_D0 as i32);
    }

    static SEEN: StdMutex<Vec<(u32, u32)>> = StdMutex::new(Vec::new());

    fn record(pa: &PciArgs) -> i32 {
        SEEN.lock().unwrap().push((pa.device, pa.function));
        0
    }

    fn first(_pa: &PciArgs) -> i32 {
        1
    }

    fn find_storage(pa: &PciArgs) -> i32 {
        i32::from(pci_class(pa.class) == PCI_CLASS_MASS_STORAGE)
    }

    #[test]
    fn enumeration_follows_headers_and_quirks() {
        let mut fake = FakeChipset::new();
        // dev 0: a single-function host bridge.
        fake.add(0, 0, 0, pci_id_code(0x8086, 0x29c0), 0x0600_0000);
        // dev 1: multi-function, functions 0 and 2 present.
        fake.add(0, 1, 0, pci_id_code(0x8086, 0x2918), 0x0601_0000)
            .hdrtype(0x80);
        fake.add(0, 1, 2, pci_id_code(0x8086, 0x2922), 0x0106_0100);
        // dev 4: says multi-function but is a MONOFUNCTION quirk; function 1 must not be seen.
        fake.add(
            0,
            4,
            0,
            pci_id_code(PCI_VENDOR_CIRRUS, PCI_PRODUCT_CIRRUS_CL_PD6729),
            0x0605_0000,
        )
        .hdrtype(0x80);
        fake.add(0, 4, 1, pci_id_code(0x1234, 0x5678), 0);
        // dev 5: vendor 0, skipped.
        fake.add(0, 5, 0, 0, 0);
        // dev 6: header type 3, skipped.
        fake.add(0, 6, 0, pci_id_code(0x1234, 0x1), 0).hdrtype(3);
        // dev 7: the host's hook skips it.
        fake.add(0, 7, 0, pci_id_code(0x1234, 0x2), 0);
        fake.skip.push((0, 7, 0));
        let pc = fake.leak();
        let dev = bus(pc, 0, None, 0);

        SEEN.lock().unwrap().clear();
        assert_eq!(pci_enumerate_bus(&dev, Some(record), None), 0);
        assert_eq!(SEEN.lock().unwrap()[..], [(0, 0), (1, 0), (1, 2), (4, 0)]);

        // A match function that answers stops the walk and fills the arguments.
        let mut found = None;
        assert_eq!(
            pci_enumerate_bus(&dev, Some(find_storage), Some(&mut found)),
            1
        );
        let pa = found.unwrap();
        assert_eq!((pa.device, pa.function), (1, 2));
        assert_eq!(pci_subclass(pa.class), PCI_SUBCLASS_MASS_STORAGE_SATA);
        assert_eq!(pa.flags & PCI_FLAGS_MEM_ENABLED, PCI_FLAGS_MEM_ENABLED);
        assert_eq!(pa.flags & PCI_FLAGS_IO_ENABLED, PCI_FLAGS_IO_ENABLED);

        assert_eq!(pci_requester_id(pc, pa.tag), (1 << 3) | 2);
        let mut found = None;
        assert_eq!(pci_enumerate_bus(&dev, Some(first), Some(&mut found)), 1);
        assert_eq!(found.map(|pa| (pa.device, pa.function)), Some((0, 0)));
        let ids = [PciMatchid {
            pm_vid: 0x8086,
            pm_pid: 0x2922,
        }];
        assert_eq!(pci_matchbyid(&pa, &ids), 1);
        let host = PciArgs::new(&fake_bus(pc), 0, 0, pc.make_tag(0, 0, 0));
        assert_eq!(pci_matchbyid(&host, &ids), 0);
    }

    // `((pin + swiz - 1) % 4) + 1` with the bus's swizzle plus the device number behind a
    // bridge, the pin as is below the host, over every pin, four devices and four swizzles.
    #[test]
    fn interrupt_pins_are_swizzled_behind_a_bridge() {
        let mut fake = FakeChipset::new();
        for d in 0..4 {
            fake.add(1, d, 0, pci_id_code(0x1af4, 0x1000), 0);
        }
        let pc = fake.leak();
        let bridge = PciBridge {
            tag: pc.make_tag(0, 1, 0),
            ih: [None; 4],
        };
        for swiz in 0..4 {
            let behind = bus(pc, 1, Some(bridge), swiz);
            let below_host = bus(pc, 1, None, swiz);
            for d in 0..4 {
                for pin in 1..=4u32 {
                    set(
                        pc,
                        (1, d, 0),
                        PCI_INTERRUPT_REG,
                        (pin << PCI_INTERRUPT_PIN_SHIFT) | 11,
                    );
                    let tag = pc.make_tag(1, d, 0);
                    let (pa, _) = pci_probe_args(softc(&behind), tag).unwrap();
                    assert_eq!(u32::from(pa.rawintrpin), pin);
                    assert_eq!(pa.intrswiz, swiz + d);
                    assert_eq!(u32::from(pa.intrpin), ((pin + swiz + d - 1) % 4) + 1);
                    assert_eq!(pa.intrline, 11);
                    assert_eq!(pa.intrtag, bridge.tag);
                    assert_eq!(pa.bridge.map(|b| b.tag), Some(bridge.tag));

                    let (pa, _) = pci_probe_args(softc(&below_host), tag).unwrap();
                    assert_eq!((u32::from(pa.intrpin), pa.intrswiz), (pin, 0));
                    assert_eq!(pa.intrtag, tag);
                }
                // No pin: no interrupt.
                set(pc, (1, d, 0), PCI_INTERRUPT_REG, 0);
                let (pa, _) = pci_probe_args(softc(&behind), pc.make_tag(1, d, 0)).unwrap();
                assert_eq!(pa.intrpin, 0);
            }
        }
    }

    // The record made before the offer: the BAR masks read with decoding off (and both
    // restored), the MSI-X save area sized from the capability, VGA decode by class.
    #[test]
    fn a_function_is_recorded_with_its_masks() {
        let mut fake = with_caps();
        fake.add(0, 2, 0, pci_id_code(0x1af4, 0x1000), 0x0300_0000)
            .bar(0, 0x20, PCI_MAPREG_TYPE_IO, 0xc040)
            .bar(1, 0x1000, PCI_MAPREG_TYPE_MEM, 0xfebd_1000);
        let pc = fake.leak();
        set(pc, (0, 2, 0), 0x4, PCI_STATUS_CAPLIST_SUPPORT | 0x3);
        let tag = pc.make_tag(0, 2, 0);
        testutil::install();
        let pd = pci_dev_record(pc, tag, 0, 0x0300_0000);
        assert_eq!(pd.pd_tag, tag);
        assert_eq!(pd.pd_mask[0], 0xffff_ffe1);
        assert_eq!(pd.pd_mask[1], 0xffff_f000);
        assert_eq!(pd.pd_mask[2], 0);
        assert_eq!(pd.pd_msix_table.as_ref().map(|t| t.len()), Some(8));
        assert_eq!(pd.pd_vga_decode, 1);
        assert!(pd.pd_dev.is_none());
        assert_eq!(pc.reg(0, 2, 0, 0x10), Some(0xc041));
        assert_eq!(pc.reg(0, 2, 0, 0x14), Some(0xfebd_1000));
        assert_eq!(pc.reg(0, 2, 0, 0x4), Some(PCI_STATUS_CAPLIST_SUPPORT | 0x3));

        // Not a display: no VGA decode; no MSI-X capability: no save area.
        let pc = FakeChipset::new().leak();
        let pd = pci_dev_record(pc, pc.make_tag(0, 3, 0), 0, 0x0200_0000);
        assert_eq!(pd.pd_vga_decode, 0);
        assert!(pd.pd_msix_table.is_none());
    }

    // A BAR inside a region already taken is printed (decoding on) and cleared; one free is
    // reserved in the bus's extent.
    #[test]
    fn reserve_resources_takes_bars_and_clears_conflicts() {
        let mut fake = FakeChipset::new();
        fake.add(0, 3, 0, pci_id_code(0x1af4, 0x1000), 0)
            .bar(0, 0x1000, PCI_MAPREG_TYPE_MEM, 0x1000_0000)
            .bar(1, 0x1000, PCI_MAPREG_TYPE_MEM, 0x2000_0000);
        let pc = fake.leak();
        set(pc, (0, 3, 0), 0x4, PCI_COMMAND_MEM_ENABLE);

        let _g = EXTENT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        testutil::install();
        let Some(ex) = Extent::create_shared(b"pcimem", 0, 0xffff_ffff, M_DEVBUF, EX_NOWAIT) else {
            panic!("extent_create");
        };
        assert_eq!(ex.alloc_region(0x1000_0000, 0x1000, EX_NOWAIT), Ok(()));
        let mut pa = PciArgs::new(&fake_bus(pc), 3, 0, pc.make_tag(0, 3, 0));
        pa.memex = Some(ex.clone());

        let line = "0:3:0: mem address conflict 0x10000000/0x1000\n";
        let before = testutil::printf_count(line);
        assert_eq!(pci_reserve_resources(&pa), 0);
        assert_eq!(testutil::printf_count(line), before + 1);
        assert_eq!(pc.reg(0, 3, 0, 0x10), Some(0));
        assert_eq!(pc.reg(0, 3, 0, 0x14), Some(0x2000_0000));
        // The free BAR is now taken.
        assert!(ex.alloc_region(0x2000_0000, 0x1000, EX_NOWAIT).is_err());
        drop(pa);
        drop(ex);
    }

    /// Two pages of host memory, page aligned, as a device's frames (as `km`'s and plrtc's
    /// tests do).
    fn device_frames() -> Paddr {
        #[repr(C, align(4096))]
        struct DevPages([u8; 8192]);
        let p = std::boxed::Box::into_raw(std::boxed::Box::new(DevPages([0; 8192])));
        Paddr::new(p.expose_provenance())
    }

    // Suspend saves the BARs, command, BHLC, interrupt, MSI and MSI-X registers of a type 0
    // function, the MSI-X table through the host's translation of its BAR; resume writes
    // them back (the status half of the command register kept, the MSI-X message control
    // restored).
    #[test]
    fn suspend_and_resume_keep_the_registers() {
        let _mem = testutil::pages_install(4 << 20);
        testutil::kernel_maps_install();
        let frames = device_frames();
        let mut fake = with_caps();
        fake.add(0, 2, 0, pci_id_code(0x1af4, 0x1000), 0x0200_0000)
            .bar(0, 0x1000, PCI_MAPREG_TYPE_MEM, 0xfebd_1000);
        // The host's memory window: bus 0xfebd_0000 is the frames' first page.
        fake.ranges
            .push((PciSpace::Mem, 0xfebd_0000, frames.as_usize() as u64, 0x2000));
        let pc = fake.leak();
        let f = (0, 2, 0);
        let msi = PCI_MSI_MC_MSIE | PCI_MSI_MC_C64 | 0x6000 | PCI_CAP_MSI as u32;
        set(pc, f, 0x50, msi);
        // MSI-X after MSI: eight vectors, enabled, the table at 0x100 in BAR 0.
        let msix = PCI_MSIX_MC_MSIXE | (7 << PCI_MSIX_MC_TBLSZ_SHIFT) | PCI_CAP_MSIX as u32;
        set(pc, f, 0x60, msix);
        set(pc, f, 0x60 + PCI_MSIX_TABLE, 0x100);
        set(pc, f, 0x4, PCI_STATUS_CAPLIST_SUPPORT | 0x7);
        set(pc, f, PCI_BHLC_REG, 0x0000_4010);
        set(pc, f, PCI_INTERRUPT_REG, 0x0000_012b);
        set(pc, f, 0x50 + PCI_MSI_MA, 0x0802_0040);
        set(pc, f, 0x50 + PCI_MSI_MAU32, 0x1);
        set(pc, f, 0x50 + PCI_MSI_MD64, 0x41);
        // The table as the device holds it, through a mapping of the test's own.
        let Ok(table) = km::map_device::<Untyped>(
            Paddr::new(frames.as_usize() + 0x1100),
            8 * 16,
            DevCache::Device,
        ) else {
            panic!("the table's frames");
        };
        for i in 0..8 {
            table.write_at::<u32>(pci_msix_ma(i), 0x0802_0040);
            table.write_at::<u32>(pci_msix_mau32(i), 0);
            table.write_at::<u32>(pci_msix_md(i), 0x40 + i as u32);
            table.write_at::<u32>(pci_msix_vc(i), (i & 1) as u32);
        }
        let dev = bus(pc, 0, None, 0);
        let sc = softc(&dev);
        let tag = pc.make_tag(0, 2, 0);
        sc.push(pci_dev_record(pc, tag, 0, 0x0200_0000));

        pci_suspend(sc);
        sc.for_each(|pd| {
            assert_eq!(pd.pd_msix_mc, msix);
            let Some(saved) = pd.pd_msix_table.as_ref() else {
                panic!("no MSI-X save area");
            };
            assert_eq!(saved.len(), 8);
            assert_eq!(saved[3].mv_ma, 0x0802_0040);
            assert_eq!(saved[3].mv_md, 0x43);
            assert_eq!(saved[3].mv_vc, 1);
            assert_eq!(saved[6].mv_vc, 0);
        });
        // What a power cycle loses.
        for r in [0x10, PCI_BHLC_REG, PCI_INTERRUPT_REG, 0x54, 0x58, 0x5c] {
            set(pc, f, r, 0);
        }
        set(pc, f, 0x4, 0xffff_0000 | PCI_STATUS_CAPLIST_SUPPORT);
        // The enable bits lost; C64 is read-only, and resume reads it to pick the layout.
        set(pc, f, 0x50, PCI_MSI_MC_C64 | 0x6000 | PCI_CAP_MSI as u32);
        set(
            pc,
            f,
            0x60,
            (7 << PCI_MSIX_MC_TBLSZ_SHIFT) | PCI_CAP_MSIX as u32,
        );
        for i in 0..8 {
            for off in [pci_msix_ma(i), pci_msix_md(i), pci_msix_vc(i)] {
                table.write_at::<u32>(off, 0);
            }
        }
        pci_resume(sc);

        assert_eq!(pc.reg(0, 2, 0, 0x10), Some(0xfebd_1000));
        assert_eq!(pc.reg(0, 2, 0, 0x4), Some(0xffff_0007));
        assert_eq!(pc.reg(0, 2, 0, PCI_BHLC_REG), Some(0x0000_4010));
        assert_eq!(pc.reg(0, 2, 0, PCI_INTERRUPT_REG), Some(0x0000_012b));
        assert_eq!(pc.reg(0, 2, 0, 0x54), Some(0x0802_0040));
        assert_eq!(pc.reg(0, 2, 0, 0x58), Some(0x1));
        assert_eq!(pc.reg(0, 2, 0, 0x5c), Some(0x41));
        assert_eq!(pc.reg(0, 2, 0, 0x50), Some(msi));
        assert_eq!(pc.reg(0, 2, 0, 0x60), Some(msix));
        for i in 0..8 {
            assert_eq!(table.read_at::<u32>(pci_msix_ma(i)), 0x0802_0040);
            assert_eq!(table.read_at::<u32>(pci_msix_md(i)), 0x40 + i as u32);
            assert_eq!(table.read_at::<u32>(pci_msix_vc(i)), (i & 1) as u32);
        }
        km::unmap_device(table);

        // Detach frees the records.
        assert_eq!(pci_detach_devices(&dev, 0), Ok(()));
        let mut n = 0;
        sc.for_each(|_| n += 1);
        assert_eq!(n, 0);
    }

    // The VPD's refusals: past the address space, and no capability.
    #[test]
    fn vpd_reads_are_bounded() {
        let pc = with_caps().leak();
        let tag = pc.make_tag(0, 2, 0);
        let mut data = [0u32; 4];
        assert_eq!(
            pci_vpd_read(pc, tag, PCI_VPD_ADDRESS_MASK as i32 - 4, &mut data),
            Err(Errno::EINVAL)
        );
        assert_eq!(pci_vpd_read(pc, tag, 0, &mut data), Err(Errno::ENXIO));
    }

    // A VPD read: each word's address written with the flag clear, the flag polled, the data
    // register read, the address advanced a word at a time.
    #[test]
    fn vpd_words_are_read_in_order() {
        testutil::install();
        let mut fake = FakeChipset::new();
        let f = fake.add(0, 5, 0, pci_id_code(0x8086, 0x10d3), 0x0200_0000);
        f.regs[1] = PCI_STATUS_CAPLIST_SUPPORT;
        f.regs[(PCI_CAPLISTPTR_REG / 4) as usize] = 0x48;
        f.regs[0x48 / 4] = PCI_CAP_VPD as u32;
        f.vpd = (0..8).map(|w| 0x1000_0000 + w).collect();
        let pc = fake.leak();
        let tag = pc.make_tag(0, 5, 0);
        let mut data = [0u32; 3];
        assert_eq!(pci_vpd_read(pc, tag, 8, &mut data), Ok(()));
        assert_eq!(data, [0x1000_0002, 0x1000_0003, 0x1000_0004]);
        // The last request's address is in the register, the capability's low half kept.
        assert_eq!(
            pc.reg(0, 5, 0, 0x48),
            Some(PCI_VPD_OPFLAG | pci_vpd_address(16) | PCI_CAP_VPD as u32)
        );
    }

    // pcimatch: the bus name, the bus locator's wildcard, the sanity bound.
    #[test]
    fn a_bus_matches_its_arguments() {
        let pc = FakeChipset::new().leak();
        let m = Match::Row(&ROW);
        let mut pba = fake_bus(pc);
        assert_eq!(pcimatch(&m, &pba), 1);
        pba.bus = 256;
        assert_eq!(pcimatch(&m, &pba), 0);
        pba.bus = 3;
        pba.busname = b"cardbus";
        assert_eq!(pcimatch(&m, &pba), 0);
        assert_eq!(PCI.probe(None, &m, &Aux::Typed(&())), 0);
    }

    /// A PCI driver of the tests: takes the functions of `vendor`.
    struct Leaf {
        vendor: u32,
    }

    static LEAF_UNITS: UnitTable = UnitTable::new();

    impl DriverOps for Leaf {
        fn name(&self) -> &'static [u8] {
            b"tpcid"
        }
        fn class(&self) -> Devclass {
            DV_DULL
        }
        fn mode(&self) -> i32 {
            0
        }
        fn units(&self) -> &'static UnitTable {
            &LEAF_UNITS
        }
        fn make_softc(&self, _id: &Ident<'_>) -> AnyArc {
            let Some(sc) = MArc::new(M_DEVBUF, M_NOWAIT, ()) else {
                panic!("softc");
            };
            MArc::erase(sc)
        }
        fn probe(&self, _parent: Option<&DevRef>, _m: &Match, aux: &Aux<'_>) -> i32 {
            PciArgs::of_aux(aux).map_or(0, |pa| i32::from(pci_vendor(pa.id) == self.vendor))
        }
        fn attach(&self, _parent: Option<&DevRef>, _dev: &DevRef, _aux: &Aux<'_>) {
            printf(format_args!("\n"));
        }
    }

    static LEAF: Leaf = Leaf { vendor: 0x1af4 };

    // pciattach at the root of a test machine: the host's hook called (no parent), a
    // function no driver takes printed as the C prints it (the line smoke-boot expects, byte
    // for byte) and recorded without a child, a function a driver takes recorded with it.
    #[test]
    fn attach_probes_offers_and_records_every_function() {
        use crate::dev::autoconf::config_rootfound;
        use crate::dev::autoconf::tests::{add_row, row_loc, setup_root};
        use crate::dev::device::FSTATE_STAR;

        let _mem = setup_root(&PCI);
        pci_vga_test_reset();
        add_row(row_loc(&LEAF, &[0], &[-1, -1], 0, FSTATE_STAR, 0));

        let mut fake = FakeChipset::new();
        fake.add(0, 0, 0, pci_id_code(0x1b36, 0x0008), 0x0600_0000);
        fake.add(0, 1, 0, pci_id_code(0x1af4, 0x1000), 0x0200_0000);
        let pc = fake.leak();
        let pba = fake_bus(pc);
        let line = "vendor 0x1b36 product 0x0008 (class bridge subclass host, rev 0x00) at \
                    pci0 dev 0 function 0 not configured\n";
        let before = testutil::printf_count(line);
        let child_line = "tpcid0 at pci0 dev 1 function 0 ";
        let child_before = testutil::printf_count(child_line);

        let Some(dev) = config_rootfound(b"pci", &Aux::Typed(&pba)) else {
            panic!("pci0");
        };
        assert_eq!(dev.xname(), "pci0");
        assert_eq!(pc.hooks.load(Ordering::Relaxed), 1);
        assert_eq!(testutil::printf_count(line), before + 1);
        assert_eq!(testutil::printf_count(child_line), child_before + 1);

        // Both functions recorded (the latest first, as LIST_INSERT_HEAD): the host bridge
        // without a child, the virtio function with tpcid0.
        let mut seen = Vec::new();
        softc(&dev).for_each(|pd| {
            let child = pd
                .pd_dev
                .as_ref()
                .and_then(|d| d.downcast_ref::<Device>())
                .map(|d| std::string::String::from(d.xname()));
            seen.push((pd.pd_tag, child));
        });
        assert_eq!(
            seen,
            [
                (
                    pc.make_tag(0, 1, 0),
                    Some(std::string::String::from("tpcid0"))
                ),
                (pc.make_tag(0, 0, 0), None),
            ]
        );
        // No VGA function: no bus recorded as the active one's.
        assert!(PCI_VGA.lock().pci.is_none());
    }

    /// Where [`msi_host`]'s function is.
    const F: (u32, u32, u32) = (0, 3, 0);

    /// A function at 0:3:0 with an MSI capability at 0x50 (`msi`, its message control and
    /// ID) and an MSI-X capability at 0x60 (`msix`), its table at 0x100 of BAR 0.
    fn msi_host(msi: u32, msix: u32) -> FakeChipset {
        let mut fake = FakeChipset::new();
        let f = fake.add(F.0, F.1, F.2, pci_id_code(0x1b36, 0x0010), 0x0108_0200);
        f.regs[1] = PCI_STATUS_CAPLIST_SUPPORT;
        f.regs[(PCI_CAPLISTPTR_REG / 4) as usize] = 0x50;
        f.regs[0x50 / 4] = 0x6000 | msi | PCI_CAP_MSI as u32;
        f.regs[0x60 / 4] = msix | PCI_CAP_MSIX as u32;
        f.regs[(0x60 + PCI_MSIX_TABLE) as usize / 4] = 0x100;
        fake
    }

    fn reg(pc: &FakeChipset, r: i32) -> u32 {
        pc.reg(F.0, F.1, F.2, r).unwrap()
    }

    #[test]
    fn msi_is_programmed_in_the_capability_s_layout() {
        // 32-bit: address and data at MA and MD32; one vector enabled, the data whole.
        let pc = msi_host(0, 0).leak();
        let tag = pc.make_tag(F.0, F.1, F.2);
        pci_msi_enable(pc, tag, 0x0802_0040, 0x41);
        assert_eq!(reg(pc, 0x50 + PCI_MSI_MA), 0x0802_0040);
        assert_eq!(reg(pc, 0x50 + PCI_MSI_MD32), 0x41);
        assert_eq!(reg(pc, 0x50) & PCI_MSI_MC_MSIE, PCI_MSI_MC_MSIE);

        // 64-bit, four vectors enabled: the high half at MAU32, the data's two low bits
        // left to the vectors.
        let pc = msi_host(PCI_MSI_MC_C64 | (2 << PCI_MSI_MC_MME_SHIFT), 0).leak();
        pci_msi_enable(pc, tag, 0x1_0802_0040, 0x47);
        assert_eq!(reg(pc, 0x50 + PCI_MSI_MA), 0x0802_0040);
        assert_eq!(reg(pc, 0x50 + PCI_MSI_MAU32), 0x1);
        assert_eq!(reg(pc, 0x50 + PCI_MSI_MD64), 0x44);
        assert_eq!(
            reg(pc, 0x50),
            0x6000 | PCI_MSI_MC_C64 | (2 << PCI_MSI_MC_MME_SHIFT) | PCI_MSI_MC_MSIE | 0x05
        );
    }

    #[test]
    fn an_msix_table_is_whole_inside_a_memory_bar() {
        const DECODE: u32 = PCI_COMMAND_MEM_ENABLE;
        // Four entries, 64 bytes.
        let has = |table: u32, vec, flags, bars: &[(usize, u64, u32, u64)]| {
            let mut fake = msi_host(0, 3 << PCI_MSIX_MC_TBLSZ_SHIFT);
            let f = fake.funcs.get_mut().unwrap().get_mut(&F).unwrap();
            f.regs[(0x60 + PCI_MSIX_TABLE) as usize / 4] = table;
            for &(i, size, ty, base) in bars {
                f.bar(i, size, ty, base);
            }
            let pc = fake.leak();
            let mut pa = PciArgs::new(&fake_bus(pc), F.1, F.2, pc.make_tag(F.0, F.1, F.2));
            pa.flags |= flags;
            // The command word gets what the machine asks for, when there is a vector and not before.
            let given = pci_msix_table_assign(&pa, vec, DECODE);
            assert_eq!(
                reg(pc, PCI_COMMAND_STATUS_REG) & 0xffff,
                if given { DECODE } else { 0 }
            );
            given
        };
        let on = PCI_FLAGS_MSI_ENABLED;
        let mem = (1, 0x1000, PCI_MAPREG_TYPE_MEM, 0x1000_1000);
        let wide = (4, 0x4000, PCI_MAPREG_MEM_TYPE_64BIT, 0x8_0000_0000);
        assert!(has(1, 3, on, &[mem]));
        assert!(has(0xfc0 | 1, 0, on, &[mem]));
        assert!(has(0x3000 | 4, 0, on, &[wide]));
        for (table, vec, flags, bars) in [
            // A bus without messages; a vector past the last; a table past the BAR, or partly.
            (1, 3, 0, &[mem][..]),
            (1, 4, on, &[mem]),
            (0x1000 | 1, 0, on, &[mem]),
            (0xfc8 | 1, 0, on, &[mem]),
            // A BAR of ports, one that is not there, and none of the six.
            (0, 0, on, &[(0, 0x100, PCI_MAPREG_TYPE_IO, 0xc000)]),
            (2, 0, on, &[mem]),
            (6, 0, on, &[mem]),
            (7, 0, on, &[mem]),
        ] {
            assert!(!has(table, vec, flags, bars), "{table:#x} {vec}");
        }
    }

    #[test]
    fn msix_writes_the_entry_unmasks_it_and_enables_msix() {
        let _mem = testutil::pages_install(4 << 20);
        testutil::kernel_maps_install();
        let frames = device_frames();
        let mut fake = msi_host(0, 7 << PCI_MSIX_MC_TBLSZ_SHIFT);
        fake.funcs.get_mut().unwrap().get_mut(&F).unwrap().bar(
            0,
            0x1000,
            PCI_MAPREG_TYPE_MEM,
            0x1000_1000,
        );
        // The host's memory window: bus 0x1000_0000 is the frames' first page.
        fake.ranges
            .push((PciSpace::Mem, 0x1000_0000, frames.as_usize() as u64, 0x2000));
        let pc = fake.leak();
        let tag = pc.make_tag(F.0, F.1, F.2);

        // The table as the device holds it: every entry masked.
        let Ok(table) = km::map_device::<Untyped>(
            Paddr::new(frames.as_usize() + 0x1100),
            8 * 16,
            DevCache::Device,
        ) else {
            panic!("the table's frames");
        };
        for i in 0..8 {
            table.write_at::<u32>(pci_msix_vc(i), PCI_MSIX_VC_MASK | 0x100);
        }

        pci_msix_enable(pc, tag, 5, 0x8_0808_0040, 0x2a);

        assert_eq!(table.read_at::<u32>(pci_msix_ma(5)), 0x0808_0040);
        assert_eq!(table.read_at::<u32>(pci_msix_mau32(5)), 0x8);
        assert_eq!(table.read_at::<u32>(pci_msix_md(5)), 0x2a);
        // Unmasked, the other control bits kept; the other entries untouched.
        assert_eq!(table.read_at::<u32>(pci_msix_vc(5)), 0x100);
        assert_eq!(
            table.read_at::<u32>(pci_msix_vc(4)),
            PCI_MSIX_VC_MASK | 0x100
        );
        assert_eq!(table.read_at::<u32>(pci_msix_md(4)), 0);
        assert_eq!(
            reg(pc, 0x60),
            PCI_MSIX_MC_MSIXE | (7 << PCI_MSIX_MC_TBLSZ_SHIFT) | PCI_CAP_MSIX as u32
        );

        // The table map itself: the BAR translated, the table's offset added.
        let Ok(m) = pci_msix_table_map(pc, tag) else {
            panic!("the table's map");
        };
        assert_eq!(m.len(), 8 * 16);
        assert_eq!(m.read_at::<u32>(pci_msix_md(5)), 0x2a);
        km::unmap_device(m);
        km::unmap_device(table);
    }
}
/* </TESTS> */

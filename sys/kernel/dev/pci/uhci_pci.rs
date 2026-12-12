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
 * Copyright (c) 1998 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Lennart Augustsson (lennart@augustsson.net) at
 * Carlstedt Research & Technology.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE NETBSD FOUNDATION, INC. AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE FOUNDATION OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! uhci(4) at pci: maps the UHCI I/O registers (`PCI_CBIO`), establishes the INTx interrupt
//! at `IPL_USB`, sets the legacy support register and, once autoconf has attached the
//! other devices (`config_defer`), hands the controller to the machine-independent driver
//! (`kernel::dev::usb::uhci`) and attaches usb(4).
//!
//! Upstream: sys/dev/pci/uhci_pci.c @ 3ce1f3f79392
//! LZ: sys/dev/pci/uhci_pci.rs@e8249449d905
//!
//! ## Deviations
//! - `pci_findvendor` has no names without `PCIVERBOSE`'s table (`dev/pci/pci_subr.rs`), so
//!   the root hub's vendor string is `"vendor 0x%04x"`, the C's fallback.
//! - The interrupt keeps the controller's name (`dv_xname`) for the life of the attachment,
//!   as `xhci_pci`'s.
//! - `uhci_pci_attach_deferred`'s failure path forgets the interrupt's cookie after
//!   disestablishing it, so that a later `uhci_pci_detach` does not disestablish it a second
//!   time (LZ's; the C leaves the stale cookie, a double free: docs/OPENBSD_BUGS.md row 176).
//! - The registers stay mapped after a failed attach, a failed deferred attach or a detach
//!   (the C's `bus_space_unmap`): the core that holds them is leaked at the attach, so the
//!   interrupt handler and the bus can hold it as `&'static` (as xhci(4)'s); `sc_size = 0`
//!   is [`UhciPci`]'s `live` cleared, which the activate reads as the C reads `sc_size`.
//! - A function attached with no DMA tag (none is: pci(4) passes its own to every
//!   function) is refused with `": no DMA tag"`, as xhci(4)'s; the C reads `pa_dmat`
//!   unchecked.
//! - `bus_space_barrier` before a register write is absent: the registers are device
//!   memory, which the CPU reads and writes in program order (uhci.rs's `UBARR`).
//! - The registers are mapped and the interrupt established on arm64 only (`pci_mapreg_map`,
//!   `PciChipset::intr_establish`, as xhci(4)'s, until N10): elsewhere the map fails as the
//!   C's does.
//!
//! ## Redesign
//! - LZ's `UhciPciSoftc` with the machine-independent softc embedded first and cast back
//!   from the device -> [`UhciPci`], the softc of a native [`Driver`]: the core ([`Uhci`])
//!   made once the registers are mapped and leaked (`MBox::leak`), the chipset, tag and
//!   USB revision set once, the interrupt's cookie under a lock; the interrupt handler gets
//!   the softc's counted handle (`IntrHandler::Shared`) and reads the core from it.
//! - The C's "ignore interrupts for now" (`sc_bus.dying = 1` until the deferred attach) is
//!   the bus's absence: `uhci_init` makes the bus in the deferred attach, and `uhci_intr`
//!   claims nothing before it. The USB revision read at the attach is passed to `uhci_init`,
//!   which makes the bus with it.
//! - uhci.c's `uhci_cd` (`"uhci"`, `DV_DULL`, `CD_SKIPHIBERNATE`) is this driver's
//!   identity: the only `cfattach` of uhci in the arm64 kernel is this one.

use core::sync::atomic::{AtomicBool, Ordering};

#[cfg(target_arch = "aarch64")]
use hal::cpu::intr::InIrq;
use hal::mem::malloc::{M_WAITOK, MBox};
use hal::mem::pool::AnyArc;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;

use crate::assert::kpanic;
use crate::base::log::snprintf;
use crate::base::prf::printf;
use crate::dev::autoconf::{config_defer, config_detach_children, config_found};
use crate::dev::device::{
    Aux, CD_SKIPHIBERNATE, DV_DULL, DVACT_RESUME, Deferred, DevRef, Devclass, Driver, Ident,
    M_DEVBUF, Match, Typed, UnitTable,
};
#[cfg(target_arch = "aarch64")]
use crate::dev::intr::IntrHandler;
use crate::dev::pci::pci_subr::pci_findvendor;
use crate::dev::pci::pcireg::{
    PCI_CLASS_SERIALBUS, PCI_SUBCLASS_SERIALBUS_USB, pci_class, pci_interface, pci_subclass,
    pci_vendor,
};
#[cfg(target_arch = "aarch64")]
use crate::dev::pci::pcivar::PciIntr;
use crate::dev::pci::pcivar::{Pci, PciArgs, PciChipsetRef, PciEstablished, Pcireg, Pcitag};
#[cfg(target_arch = "aarch64")]
use crate::dev::usb::uhci::uhci_intr;
use crate::dev::usb::uhci::{uhci_activate, uhci_detach, uhci_init, uhci_run};
use crate::dev::usb::uhcireg::{
    PCI_CBIO, PCI_INTERFACE_UHCI, PCI_LEGSUP, PCI_LEGSUP_USBPIRQDEN, PCI_USBREV, PCI_USBREV_1_0,
    PCI_USBREV_1_1, PCI_USBREV_MASK, PCI_USBREV_PRE_1_0, UHCI_INTR,
};
use crate::dev::usb::uhcivar::Uhci;
use crate::dev::usb::usb::usbctlprint;
#[cfg(target_arch = "aarch64")]
use crate::dev::usb::usbdi::IPL_USB;
use crate::dev::usb::usbdi::{USBD_NORMAL_COMPLETION, splhardusb};
use crate::dev::usb::usbdivar::{USBREV_1_0, USBREV_1_1, USBREV_PRE_1_0, USBREV_UNKNOWN};

/// `sc_pc`, `sc_tag` and the bus's `usbrev`, set once by the attach.
pub struct UhciPciId {
    /// `sc_pc`.
    pub pc: PciChipsetRef,
    /// `sc_tag`.
    pub tag: Pcitag,
    /// `sc.sc_bus.usbrev`, from the function's `PCI_USBREV`.
    pub usbrev: i32,
}

/// `struct uhci_pci_softc`.
pub struct UhciPci {
    /// `sc`: the machine-independent core, leaked once the registers are mapped.
    core: OnceStatic<&'static Uhci>,
    /// `sc_pc`, `sc_tag`, the USB revision.
    id: OnceStatic<UhciPciId>,
    /// `sc.sc_size != 0`: the registers are the driver's (cleared where the C unmaps them).
    live: AtomicBool,
    /// `sc_ih`: interrupt vectoring.
    ih: Mutexed<Option<PciEstablished>>,
}

impl UhciPci {
    /// A softc before its attach.
    pub const fn new() -> Self {
        Self {
            core: OnceStatic::new(),
            id: OnceStatic::new(),
            live: AtomicBool::new(false),
            ih: Mutexed::new(hal::cpu::intr::IPL_NONE, None),
        }
    }

    /// The core, once the attach mapped the registers.
    pub fn core(&self) -> Option<&'static Uhci> {
        self.core.get().copied()
    }

    /// The core while the registers are the driver's (`sc_size != 0`).
    fn live_core(&self) -> Option<&'static Uhci> {
        self.core().filter(|_| self.live.load(Ordering::Acquire))
    }
}

impl Default for UhciPci {
    fn default() -> Self {
        Self::new()
    }
}

/// uhci(4)'s `cfattach` (`uhci_pci_ca`) and `cfdriver` (uhci.c's `uhci_cd`).
pub struct UhciPciDriver;

/// uhci(4).
pub static UHCI: Typed<UhciPciDriver> = Typed::NEW;

/// `uhci_cd.cd_devs`.
static UHCI_UNITS: UnitTable = UnitTable::new();

/// `uhci_pci_match`: a USB controller of the serial bus class with the UHCI interface.
pub fn uhci_pci_match(pa: &PciArgs) -> i32 {
    i32::from(
        pci_class(pa.class) == PCI_CLASS_SERIALBUS
            && pci_subclass(pa.class) == PCI_SUBCLASS_SERIALBUS_USB
            && pci_interface(pa.class) == PCI_INTERFACE_UHCI,
    )
}

/// `uhci_pci_activate`: on resume, the legacy support attribute set and the interrupts
/// disabled before the controller's own activation; nothing once the registers are gone.
pub fn uhci_pci_activate(dev: &DevRef, psc: &UhciPci, act: i32) -> Result<(), Errno> {
    let Some(sc) = psc.live_core() else {
        return Ok(());
    };

    // On resume, set legacy support attribute and enable intrs
    if act == DVACT_RESUME {
        if let Some(id) = psc.id.get() {
            id.pc.conf_write(id.tag, PCI_LEGSUP, PCI_LEGSUP_USBPIRQDEN);
        }
        sc.uwrite2(UHCI_INTR, 0);
    }

    uhci_activate(sc, dev, act)
}

/// The bus's `usbrev` from the function's `PCI_USBREV` register.
fn uhci_pci_usbrev(rev: Pcireg) -> i32 {
    match rev & PCI_USBREV_MASK {
        PCI_USBREV_PRE_1_0 => USBREV_PRE_1_0,
        PCI_USBREV_1_0 => USBREV_1_0,
        PCI_USBREV_1_1 => USBREV_1_1,
        _ => USBREV_UNKNOWN,
    }
}

/// The root hub's vendor string: `pci_findvendor`'s name, or `"vendor 0x%04x"`.
fn uhci_pci_vendor(id: Pcireg) -> [u8; 32] {
    let mut buf = [0u8; 32];
    match pci_findvendor(id) {
        Some(v) => {
            // strlcpy: at most 31 bytes and the NUL.
            let n = v.len().min(buf.len() - 1);
            buf[..n].copy_from_slice(&v[..n]);
        }
        None => {
            snprintf(&mut buf, format_args!("vendor 0x{:04x}", pci_vendor(id)));
        }
    }
    buf
}

/// `uhci_intr` through the softc's counted handle.
#[cfg(target_arch = "aarch64")]
fn uhci_pci_intr(arg: &AnyArc, _irq: &InIrq) -> i32 {
    arg.downcast_ref::<UhciPci>()
        .and_then(UhciPci::core)
        .map_or(0, uhci_intr)
}

/// `pci_intr_establish(pc, ih, IPL_USB, uhci_intr, sc, devname)`.
#[cfg(target_arch = "aarch64")]
fn uhci_pci_establish(
    dev: &DevRef,
    pc: PciChipsetRef,
    ih: PciIntr,
    name: &'static str,
) -> Option<PciEstablished> {
    let h = IntrHandler::Shared(uhci_pci_intr, dev.softc().clone());
    pc.intr_establish(ih, IPL_USB, None, h, name)
}

/// `pci_intr_disestablish(sc->sc_pc, sc->sc_ih)`, once.
fn uhci_pci_disestablish(psc: &UhciPci) {
    let cookie = psc.ih.lock().take();
    #[cfg(target_arch = "aarch64")]
    if let (Some(e), Some(id)) = (cookie, psc.id.get()) {
        id.pc.intr_disestablish(e);
    }
    #[cfg(not(target_arch = "aarch64"))]
    drop(cookie);
}

/// `uhci_pci_attach`.
pub fn uhci_pci_attach(dev: &DevRef, psc: &UhciPci, pa: &PciArgs) {
    let pc = pa.pc;
    let tag = pa.tag;

    // Map I/O registers
    let Ok((regs, _size)) = uhci_pci_map(pa) else {
        printf(format_args!(": can't map i/o space\n"));
        return;
    };
    // pci(4) passes its tag to every function; a function without one is refused.
    let Some(dmat) = pa.dmat else {
        printf(format_args!(": no DMA tag\n"));
        return;
    };
    // Figure out vendor for root hub descriptor (the C's, after the interrupt: the core
    // holds it from its making).
    let vendor = uhci_pci_vendor(pa.id);
    let Some(core) = MBox::new(
        M_DEVBUF,
        M_WAITOK,
        Uhci::new(
            regs,
            dev.xname_bytes(),
            &vendor,
            pci_vendor(pa.id) as i32,
            dmat,
        ),
    ) else {
        kpanic(format_args!("{}: malloc(M_WAITOK) failed", dev.xname()));
    };
    let sc: &'static Uhci = MBox::leak(core);
    let _ = psc.core.set(sc);
    psc.live.store(true, Ordering::Release);

    // Disable interrupts, so we don't get any spurious ones.
    let s = splhardusb();
    sc.uwrite2(UHCI_INTR, 0);

    let usbrev = uhci_pci_usbrev(pc.conf_read(tag, PCI_USBREV));
    if psc.id.set(UhciPciId { pc, tag, usbrev }).is_err() {
        kpanic(format_args!("{}: attached twice", dev.xname()));
    }

    'unmap_ret: {
        // Map and establish the interrupt.
        let Some(ih) = pc.intr_map(pa) else {
            printf(format_args!(": couldn't map interrupt\n"));
            break 'unmap_ret;
        };
        let intrstr = pc.intr_string(ih);
        #[cfg(target_arch = "aarch64")]
        let cookie = uhci_pci_establish(dev, pc, ih, sc.xname());
        #[cfg(not(target_arch = "aarch64"))]
        let cookie: Option<PciEstablished> = None;
        let Some(cookie) = cookie else {
            // The C names the interrupt only when it has a string for it.
            if intrstr.as_bytes().is_empty() {
                printf(format_args!(": couldn't establish interrupt\n"));
            } else {
                printf(format_args!(
                    ": couldn't establish interrupt at {intrstr}\n"
                ));
            }
            break 'unmap_ret;
        };
        *psc.ih.lock() = Some(cookie);
        printf(format_args!(": {intrstr}\n"));

        // Set LEGSUP register to its default value.
        pc.conf_write(tag, PCI_LEGSUP, PCI_LEGSUP_USBPIRQDEN);

        let _ = uhci_run(sc, false); // stop the controller
        sc.uwrite2(UHCI_INTR, 0); // disable interrupts

        config_defer(
            dev,
            Deferred {
                func: uhci_pci_attach_deferred,
                arg: None,
            },
        );

        drop(s);
        return;
    }

    // unmap_ret:
    psc.live.store(false, Ordering::Release);
    drop(s);
}

/// `pci_mapreg_map(pa, PCI_CBIO, PCI_MAPREG_TYPE_IO, 0, ..)`: the registers and their size.
#[cfg(target_arch = "aarch64")]
fn uhci_pci_map(
    pa: &PciArgs,
) -> Result<
    (
        hal::dev::mmio::Mmio<crate::dev::usb::uhcivar::UhciRegs>,
        u64,
    ),
    Errno,
> {
    crate::dev::pci::pci_map::pci_mapreg_map(
        pa,
        PCI_CBIO,
        crate::dev::pci::pcireg::PCI_MAPREG_TYPE_IO,
        hal::dev::mmio::DevCache::Device,
        0,
    )
}

/// The registers are mapped on arm64 only until N10 (`pci_mapreg_map`).
#[cfg(not(target_arch = "aarch64"))]
fn uhci_pci_map(
    _pa: &PciArgs,
) -> Result<
    (
        hal::dev::mmio::Mmio<crate::dev::usb::uhcivar::UhciRegs>,
        u64,
    ),
    Errno,
> {
    Err(Errno::ENXIO)
}

/// `uhci_pci_attach_deferred`: the controller initialised and usb(4) attached once the
/// other devices are; on a failure the interrupt disestablished and the registers given up.
pub fn uhci_pci_attach_deferred(dev: &DevRef, _arg: Option<&AnyArc>) {
    let Some(psc) = dev.softc().downcast_ref::<UhciPci>() else {
        return;
    };
    let (Some(sc), Some(id)) = (psc.live_core(), psc.id.get()) else {
        return;
    };

    let s = splhardusb();

    let r = uhci_init(sc, id.usbrev);
    if r != USBD_NORMAL_COMPLETION {
        printf(format_args!(
            "{}: init failed, error={}\n",
            sc.xname(),
            r as i32
        ));
        // unmap_ret:
        uhci_pci_disestablish(psc);
        psc.live.store(false, Ordering::Release);
        drop(s);
        return;
    }
    drop(s);

    // Attach usb device.
    if let Some(bus) = sc.bus() {
        config_found(dev, &Aux::Typed(bus), Some(&usbctlprint));
    }
}

/// `uhci_pci_detach`: the controller's children first, then the interrupt and the
/// registers.
pub fn uhci_pci_detach(dev: &DevRef, psc: &UhciPci, flags: i32) -> Result<(), Errno> {
    match psc.core() {
        Some(sc) => uhci_detach(sc, dev, flags)?,
        None => config_detach_children(dev, flags)?,
    }
    uhci_pci_disestablish(psc);
    psc.live.store(false, Ordering::Release);
    Ok(())
}

impl Driver for UhciPciDriver {
    const NAME: &'static [u8] = b"uhci";
    const CLASS: Devclass = DV_DULL;
    const MODE: i32 = CD_SKIPHIBERNATE;
    type Bus = Pci;
    type Softc = UhciPci;
    fn units() -> &'static UnitTable {
        &UHCI_UNITS
    }
    fn softc(_id: &Ident<'_>) -> UhciPci {
        UhciPci::new()
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, pa: &PciArgs) -> i32 {
        uhci_pci_match(pa)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &UhciPci, pa: &PciArgs) {
        uhci_pci_attach(dev, sc, pa);
    }
    fn detach(dev: &DevRef, sc: &UhciPci, flags: i32) -> Result<(), Errno> {
        uhci_pci_detach(dev, sc, flags)
    }
    fn activate(dev: &DevRef, sc: &UhciPci, act: i32) -> Option<Result<(), Errno>> {
        Some(uhci_pci_activate(dev, sc, act))
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_usb_revision_follows_the_register() {
        for (reg, rev) in [
            (0x00, USBREV_PRE_1_0),
            (0x10, USBREV_1_0),
            (0x11, USBREV_1_1),
            (0x20, USBREV_UNKNOWN),
            (0xff, USBREV_UNKNOWN),
            // Only the low byte is the revision.
            (0x1234_5610, USBREV_1_0),
        ] {
            assert_eq!(uhci_pci_usbrev(reg), rev, "{reg:#x}");
        }
    }

    #[test]
    fn the_vendor_string_falls_back_to_the_id() {
        // No PCIVERBOSE table: the C's fallback, NUL-terminated in its 32 bytes.
        let v = uhci_pci_vendor(0x7020_8086);
        assert_eq!(&v[..16], b"vendor 0x8086\0\0\0");
        assert!(v[16..].iter().all(|&b| b == 0));
    }

    #[test]
    fn a_softc_before_its_attach_has_no_controller() {
        let psc = UhciPci::new();
        assert!(psc.core().is_none());
        assert!(psc.live_core().is_none());
        assert!(psc.id.get().is_none());
        assert!(psc.ih.lock().is_none());
    }
}
/* </TESTS> */

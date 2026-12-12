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
//! ohci(4) at pci: maps the OHCI registers (BAR 0), quiets the controller, establishes the
//! INTx interrupt at `IPL_USB`, takes the controller from the SMM (BIOS) and, once the
//! children of the bus are attached (`config_defer`), hands it to the machine-independent
//! driver (`kernel::dev::usb::ohci`) and attaches usb(4).
//!
//! Upstream: sys/dev/pci/ohci_pci.c @ 3ce1f3f79392
//! LZ: sys/dev/pci/ohci_pci.rs@e8249449d905
//!
//! ## Deviations
//! - `pci_findvendor` has no names without `PCIVERBOSE`'s table (`dev/pci/pci_subr.rs`), so
//!   the root hub's vendor string is `"vendor 0x%04x"`, as the C's fallback.
//! - The registers stay mapped after a failed attach or a detach (the C's
//!   `bus_space_unmap`): the core that holds them is leaked at the attach, so the interrupt
//!   handler and the bus can hold it as `&'static` (as xhci(4)'s), and the device window is
//!   not reused. A failure and a detach disestablish the interrupt as the C's.
//! - A function attached with no DMA tag (none is: pci(4) passes its own to every
//!   function) is refused with `": no DMA tag"`; the C reads `pa_dmat` unchecked.
//! - The interrupt is established on arm64 only (`PciChipset::intr_establish`, as xhci(4)'s,
//!   until N10): elsewhere the establish fails as the C's does.
//!
//! ## Redesign
//! - N7.10a.o: LZ's module moved into the kernel (`bsd`'s copy deleted).
//! - LZ's `OhciPciSoftc` with the machine-independent softc embedded first and cast back
//!   from the device -> [`OhciPci`], the softc of a native [`Driver`]: the core ([`Ohci`])
//!   made once the registers are mapped and leaked (`MBox::leak`), the chipset set once,
//!   the interrupt's cookie under a lock; the interrupt handler gets the softc's counted
//!   handle (`IntrHandler::Shared`) and reads the core from it, and so does the deferred
//!   half of the attach. Until `ohci_checkrev` made the bus the handler finds none and
//!   claims nothing, as the C's `sc_bus.dying` would have it.
//! - ohci.c's `ohci_cd` (`"ohci"`, `DV_DULL`, `CD_SKIPHIBERNATE`) is this driver's
//!   identity: the only `cfattach` of ohci in the arm64 kernel is this one.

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
use crate::dev::autoconf::{config_defer, config_found};
use crate::dev::device::{
    Aux, CD_SKIPHIBERNATE, DV_DULL, Deferred, DevRef, Devclass, Driver, Ident, M_DEVBUF, Match,
    Typed, UnitTable,
};
#[cfg(target_arch = "aarch64")]
use crate::dev::intr::IntrHandler;
use crate::dev::pci::pci_subr::pci_findvendor;
use crate::dev::pci::pcireg::{
    PCI_CLASS_SERIALBUS, PCI_MAPREG_TYPE_MEM, PCI_SUBCLASS_SERIALBUS_USB, pci_class, pci_interface,
    pci_subclass, pci_vendor,
};
#[cfg(target_arch = "aarch64")]
use crate::dev::pci::pcivar::PciIntr;
use crate::dev::pci::pcivar::{Pci, PciArgs, PciChipsetRef, PciEstablished, Pcireg};
#[cfg(target_arch = "aarch64")]
use crate::dev::usb::ohci::ohci_intr;
use crate::dev::usb::ohci::{ohci_activate, ohci_checkrev, ohci_detach, ohci_handover, ohci_init};
use crate::dev::usb::ohcireg::{
    OHCI_INTERRUPT_DISABLE, OHCI_INTERRUPT_ENABLE, OHCI_MIE, PCI_CBMEM, PCI_INTERFACE_OHCI,
};
use crate::dev::usb::ohcivar::{Ohci, OhciRegs};
use crate::dev::usb::usb::usbctlprint;
#[cfg(target_arch = "aarch64")]
use crate::dev::usb::usbdi::IPL_USB;
use crate::dev::usb::usbdi::splusb;

/// `struct ohci_pci_softc`.
pub struct OhciPci {
    /// `sc`: the machine-independent core, leaked once the registers are mapped.
    core: OnceStatic<&'static Ohci>,
    /// `sc_pc`.
    pc: OnceStatic<PciChipsetRef>,
    /// `sc_ih`: interrupt vectoring.
    ih: Mutexed<Option<PciEstablished>>,
}

impl OhciPci {
    /// A softc before its attach.
    pub const fn new() -> Self {
        Self {
            core: OnceStatic::new(),
            pc: OnceStatic::new(),
            ih: Mutexed::new(hal::cpu::intr::IPL_NONE, None),
        }
    }

    /// The core, once the attach mapped the registers.
    pub fn core(&self) -> Option<&'static Ohci> {
        self.core.get().copied()
    }
}

impl Default for OhciPci {
    fn default() -> Self {
        Self::new()
    }
}

/// ohci(4)'s `cfattach` (`ohci_pci_ca`) and `cfdriver` (ohci.c's `ohci_cd`).
pub struct OhciPciDriver;

/// ohci(4).
pub static OHCI: Typed<OhciPciDriver> = Typed::NEW;

/// `ohci_cd.cd_devs`.
static OHCI_UNITS: UnitTable = UnitTable::new();

/// `ohci_pci_match`: a USB controller of the serial bus class with the OHCI interface.
pub fn ohci_pci_match(pa: &PciArgs) -> i32 {
    i32::from(
        pci_class(pa.class) == PCI_CLASS_SERIALBUS
            && pci_subclass(pa.class) == PCI_SUBCLASS_SERIALBUS_USB
            && pci_interface(pa.class) == PCI_INTERFACE_OHCI,
    )
}

/// The root hub's vendor string: `pci_findvendor`'s name, or `"vendor 0x%04x"`.
fn ohci_pci_vendor(id: Pcireg) -> [u8; 16] {
    let mut buf = [0u8; 16];
    match pci_findvendor(id) {
        Some(v) => {
            // strlcpy: at most 15 bytes and the NUL.
            let n = v.len().min(buf.len() - 1);
            buf[..n].copy_from_slice(&v[..n]);
        }
        None => {
            snprintf(&mut buf, format_args!("vendor 0x{:04x}", pci_vendor(id)));
        }
    }
    buf
}

/// `ohci_intr` through the softc's counted handle.
#[cfg(target_arch = "aarch64")]
fn ohci_pci_intr(arg: &AnyArc, _irq: &InIrq) -> i32 {
    arg.downcast_ref::<OhciPci>()
        .and_then(OhciPci::core)
        .map_or(0, ohci_intr)
}

/// `pci_intr_establish(pc, ih, IPL_USB, ohci_intr, sc, devname)`: not `IPL_MPSAFE`, the
/// handler runs under the kernel lock.
#[cfg(target_arch = "aarch64")]
fn ohci_pci_establish(
    dev: &DevRef,
    pc: PciChipsetRef,
    ih: PciIntr,
    name: &'static str,
) -> Option<PciEstablished> {
    let h = IntrHandler::Shared(ohci_pci_intr, dev.softc().clone());
    pc.intr_establish(ih, IPL_USB, None, h, name)
}

/// `ohci_pci_attach`.
pub fn ohci_pci_attach(dev: &DevRef, psc: &OhciPci, pa: &PciArgs) {
    let pc = pa.pc;

    // Map I/O registers
    let Ok((regs, size)) = ohci_pci_map(pa) else {
        printf(format_args!(": can't map mem space\n"));
        return;
    };

    // pci(4) passes its tag to every function; a function without one is refused.
    let Some(dmat) = pa.dmat else {
        printf(format_args!(": no DMA tag\n"));
        return;
    };
    // Figure out vendor for root hub descriptor (the C's, after the interrupt: the core
    // holds it from the start).
    let vendor = ohci_pci_vendor(pa.id);
    let core = Ohci::new(
        regs,
        size as usize,
        dev.xname_bytes(),
        &vendor,
        pci_vendor(pa.id) as i32,
        dmat,
    )
    .and_then(|c| MBox::new(M_DEVBUF, M_WAITOK, c));
    let Some(core) = core else {
        kpanic(format_args!("{}: malloc(M_WAITOK) failed", dev.xname()));
    };
    let sc: &'static Ohci = MBox::leak(core);
    let _ = psc.core.set(sc);

    // Record what interrupts were enabled by SMM/BIOS.
    let intre = sc.oread4(OHCI_INTERRUPT_ENABLE);
    sc.st.lock().intre = intre;

    // Disable interrupts, so we don't get any spurious ones.
    sc.owrite4(OHCI_INTERRUPT_DISABLE, OHCI_MIE);

    let _ = psc.pc.set(pc);

    // Every register access is preceded by the barrier over the window.
    sc.owrite4(OHCI_INTERRUPT_DISABLE, OHCI_MIE);

    let s = splusb();
    // Map and establish the interrupt.
    let Some(ih) = pc.intr_map(pa) else {
        printf(format_args!(": couldn't map interrupt\n"));
        drop(s);
        return;
    };

    let intrstr = pc.intr_string(ih);
    #[cfg(target_arch = "aarch64")]
    let cookie = ohci_pci_establish(dev, pc, ih, sc.xname());
    #[cfg(not(target_arch = "aarch64"))]
    let cookie: Option<PciEstablished> = None;
    let Some(cookie) = cookie else {
        printf(format_args!(
            ": couldn't establish interrupt at {intrstr}\n"
        ));
        drop(s);
        return;
    };
    *psc.ih.lock() = Some(cookie);
    printf(format_args!(": {intrstr}, "));

    // Display revision and perform legacy emulation handover.
    if ohci_checkrev(sc).is_err() || ohci_handover(sc).is_err() {
        ohci_pci_disestablish(psc);
        drop(s);
        return;
    }

    // Ignore interrupts for now
    if let Some(bus) = sc.bus() {
        bus.dying.set(1);
    }

    config_defer(
        dev,
        Deferred {
            func: ohci_pci_attach_deferred,
            arg: None,
        },
    );

    drop(s);
}

/// `ohci_pci_attach_deferred`: the controller initialised and usb(4) attached, once the
/// bus's other children are.
fn ohci_pci_attach_deferred(dev: &DevRef, _arg: Option<&AnyArc>) {
    let Some(psc) = dev.softc().downcast_ref::<OhciPci>() else {
        return;
    };
    let Some(sc) = psc.core() else {
        return;
    };
    let Some(bus) = sc.bus() else {
        return;
    };

    let s = splusb();

    bus.dying.set(0);

    if let Err(r) = ohci_init(sc) {
        printf(format_args!(
            "{}: init failed, error={}\n",
            sc.xname(),
            r as i32
        ));
        ohci_pci_disestablish(psc);
        drop(s);
        return;
    }
    drop(s);

    // Attach usb device.
    config_found(dev, &Aux::Typed(bus), Some(&usbctlprint));
}

/// `pci_mapreg_map(pa, PCI_CBMEM, PCI_MAPREG_TYPE_MEM, 0, ..)`: the registers and their
/// size.
#[cfg(target_arch = "aarch64")]
fn ohci_pci_map(pa: &PciArgs) -> Result<(hal::dev::mmio::Mmio<OhciRegs>, u64), Errno> {
    crate::dev::pci::pci_map::pci_mapreg_map(
        pa,
        PCI_CBMEM,
        PCI_MAPREG_TYPE_MEM,
        hal::dev::mmio::DevCache::Device,
        0,
    )
}

/// The registers are mapped on arm64 only until N10 (`pci_mapreg_map`).
#[cfg(not(target_arch = "aarch64"))]
fn ohci_pci_map(_pa: &PciArgs) -> Result<(hal::dev::mmio::Mmio<OhciRegs>, u64), Errno> {
    Err(Errno::ENXIO)
}

/// `pci_intr_disestablish(sc->sc_pc, sc->sc_ih)`, once.
fn ohci_pci_disestablish(psc: &OhciPci) {
    let cookie = psc.ih.lock().take();
    #[cfg(target_arch = "aarch64")]
    if let (Some(e), Some(pc)) = (cookie, psc.pc.get()) {
        pc.intr_disestablish(e);
    }
    #[cfg(not(target_arch = "aarch64"))]
    drop(cookie);
}

/// `ohci_pci_detach`: the controller's children and tasks first, then the interrupt.
pub fn ohci_pci_detach(dev: &DevRef, psc: &OhciPci, flags: i32) -> Result<(), Errno> {
    if let Some(sc) = psc.core() {
        ohci_detach(sc, dev, flags)?;
    }
    ohci_pci_disestablish(psc);
    Ok(())
}

impl Driver for OhciPciDriver {
    const NAME: &'static [u8] = b"ohci";
    const CLASS: Devclass = DV_DULL;
    const MODE: i32 = CD_SKIPHIBERNATE;
    type Bus = Pci;
    type Softc = OhciPci;
    fn units() -> &'static UnitTable {
        &OHCI_UNITS
    }
    fn softc(_id: &Ident<'_>) -> OhciPci {
        OhciPci::new()
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, pa: &PciArgs) -> i32 {
        ohci_pci_match(pa)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &OhciPci, pa: &PciArgs) {
        ohci_pci_attach(dev, sc, pa);
    }
    fn detach(dev: &DevRef, sc: &OhciPci, flags: i32) -> Result<(), Errno> {
        ohci_pci_detach(dev, sc, flags)
    }
    fn activate(dev: &DevRef, sc: &OhciPci, act: i32) -> Option<Result<(), Errno>> {
        Some(match sc.core() {
            Some(core) => ohci_activate(core, dev, act),
            None => Ok(()),
        })
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_vendor_string_falls_back_on_the_id() {
        // No PCIVERBOSE table: "vendor 0x%04x", NUL-terminated in 16 bytes.
        let v = ohci_pci_vendor(0x0015_106b);
        assert_eq!(&v[..15], b"vendor 0x106b\0\0");
        let v = ohci_pci_vendor(0xffff_ffff);
        assert_eq!(&v[..13], b"vendor 0xffff");
    }

    #[test]
    fn a_new_softc_has_no_core() {
        let p = OhciPci::new();
        assert!(p.core().is_none());
        assert!(p.ih.lock().is_none());
    }
}
/* </TESTS> */

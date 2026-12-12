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
 * Copyright (c) 2001, 2002 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Lennart Augustsson (lennart@augustsson.net).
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
//! xhci(4) at pci: maps the xHCI registers (BAR 0), establishes the interrupt (MSI-X, then
//! MSI, then INTx, at `IPL_USB | IPL_MPSAFE`), takes the controller from the BIOS and hands
//! it to the machine-independent driver (`kernel::dev::usb::xhci`), then attaches usb(4).
//!
//! Upstream: sys/dev/pci/xhci_pci.c @ 3ce1f3f79392
//! LZ: sys/dev/pci/xhci_pci.rs@e8249449d905
//!
//! ## Deviations
//! - `XHCI_DEBUG` is not in GENERIC: the `DPRINTF`s of `xhci_pci_port_route` and
//!   `xhci_pci_takecontroller` are absent.
//! - `pci_findvendor` has no names without `PCIVERBOSE`'s table (`dev/pci/pci_subr.rs`), so
//!   the root hub's vendor string is `"vendor 0x%04x"`, the C's fallback.
//! - The Fresco FL1000/FL1400 quirk (`pa->pa_flags &= ~PCI_FLAGS_MSI_ENABLED`) skips the
//!   MSI-X and MSI maps instead of clearing the flag in the arguments, which pci(4) lends
//!   read-only: the flag's only reader in the attach is those two maps.
//! - The registers stay mapped after a failed attach or a detach (the C's
//!   `bus_space_unmap`): the core that holds them is leaked at the attach, so the interrupt
//!   handler and the bus can hold it as `&'static` (as vio(4)'s core), and the device
//!   window is not reused. A detach disestablishes the interrupt as the C's.
//! - A function attached with no DMA tag (none is: pci(4) passes its own to every
//!   function) is refused with `": no DMA tag"`; the C reads `pa_dmat` unchecked.
//! - `xhci_pci_port_route` returns nothing (the C's constant 0 is never read).
//! - The interrupt is established on arm64 only (`PciChipset::intr_establish`, as ppb(4)'s
//!   hot-plug interrupt, until N10): elsewhere the establish fails as the C's does.
//!
//! ## Redesign
//! - N7.10a.x, written into the kernel beside `bsd`'s copy, which the image uses until the
//!   flip (the lane's flip X, which registers [`XHCI`] in `ioconf`).
//! - LZ's `XhciPciSoftc` with the machine-independent softc embedded first and cast back
//!   from the device -> [`XhciPci`], the softc of a native [`Driver`]: the core
//!   ([`Xhci`]) made once the registers are mapped and leaked (`MBox::leak`), the chipset,
//!   tag and id set once, the interrupt's cookie under a lock; the interrupt handler gets
//!   the softc's counted handle (`IntrHandler::Shared`) and reads the core from it.
//! - xhci.c's `xhci_cd` (`"xhci"`, `DV_DULL`, `CD_SKIPHIBERNATE`) is this driver's
//!   identity: the only `cfattach` of xhci in the arm64 kernel is this one.

#[cfg(target_arch = "aarch64")]
use hal::cpu::intr::{IPL_MPSAFE, InIrq};
use hal::mem::malloc::{M_WAITOK, MBox};
#[cfg(target_arch = "aarch64")]
use hal::mem::pool::AnyArc;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;

use crate::assert::kpanic;
use crate::base::log::snprintf;
use crate::base::prf::printf;
use crate::dev::autoconf::config_found;
use crate::dev::device::{
    Aux, CD_SKIPHIBERNATE, DV_DULL, DVACT_POWERDOWN, DVACT_RESUME, DevRef, Devclass, Driver, Ident,
    M_DEVBUF, Match, Typed, UnitTable,
};
#[cfg(target_arch = "aarch64")]
use crate::dev::intr::IntrHandler;
use crate::dev::pci::pci::{PCI_DOPM, pci_min_powerstate, pci_set_powerstate};
use crate::dev::pci::pci_map::pci_mapreg_type;
use crate::dev::pci::pci_subr::pci_findvendor;
use crate::dev::pci::pcidevs::{
    PCI_PRODUCT_FRESCO_FL1000, PCI_PRODUCT_FRESCO_FL1400, PCI_VENDOR_AMD, PCI_VENDOR_FRESCO,
    PCI_VENDOR_INTEL,
};
use crate::dev::pci::pcireg::{
    PCI_CLASS_SERIALBUS, PCI_SUBCLASS_SERIALBUS_USB, pci_class, pci_interface, pci_product,
    pci_subclass, pci_vendor,
};
#[cfg(target_arch = "aarch64")]
use crate::dev::pci::pcivar::PciIntr;
use crate::dev::pci::pcivar::{Pci, PciArgs, PciChipsetRef, PciEstablished, Pcireg, Pcitag};
use crate::dev::usb::usb::usbctlprint;
#[cfg(target_arch = "aarch64")]
use crate::dev::usb::usbdi::IPL_USB;
#[cfg(target_arch = "aarch64")]
use crate::dev::usb::xhci::xhci_intr;
use crate::dev::usb::xhci::{xhci_activate, xhci_config, xhci_detach, xhci_init};
use crate::dev::usb::xhcireg::{
    PCI_CBMEM, PCI_INTERFACE_XHCI, PCI_XHCI_INTEL_USB3_PSSEN, PCI_XHCI_INTEL_USB3PRM,
    PCI_XHCI_INTEL_XUSB2PR, PCI_XHCI_INTEL_XUSB2PRM, XHCI_HCCPARAMS, XHCI_ID_USB_LEGACY,
    XHCI_XECP_BIOS_SEM, XHCI_XECP_OS_SEM, xhci_hcc_xecp, xhci_xecp_id, xhci_xecp_next,
};
use crate::dev::usb::xhcivar::{XHCI_NOCSS, Xhci};
use crate::time::clock::delay;

/// `sc_pc`, `sc_tag` and `sc_id`, set once by the attach.
pub struct XhciPciId {
    /// `sc_pc`.
    pub pc: PciChipsetRef,
    /// `sc_tag`.
    pub tag: Pcitag,
    /// `sc_id`.
    pub id: Pcireg,
}

/// `struct xhci_pci_softc`.
pub struct XhciPci {
    /// `sc`: the machine-independent core, leaked once the registers are mapped.
    core: OnceStatic<&'static Xhci>,
    /// `sc_pc`, `sc_tag`, `sc_id`.
    id: OnceStatic<XhciPciId>,
    /// `sc_ih`: interrupt vectoring.
    ih: Mutexed<Option<PciEstablished>>,
}

impl XhciPci {
    /// A softc before its attach.
    pub const fn new() -> Self {
        Self {
            core: OnceStatic::new(),
            id: OnceStatic::new(),
            ih: Mutexed::new(hal::cpu::intr::IPL_NONE, None),
        }
    }

    /// The core, once the attach mapped the registers.
    pub fn core(&self) -> Option<&'static Xhci> {
        self.core.get().copied()
    }
}

impl Default for XhciPci {
    fn default() -> Self {
        Self::new()
    }
}

/// xhci(4)'s `cfattach` (`xhci_pci_ca`) and `cfdriver` (xhci.c's `xhci_cd`).
pub struct XhciPciDriver;

/// xhci(4).
pub static XHCI: Typed<XhciPciDriver> = Typed::NEW;

/// `xhci_cd.cd_devs`.
static XHCI_UNITS: UnitTable = UnitTable::new();

/// `xhci_pci_match`: a USB controller of the serial bus class with the xHCI interface.
pub fn xhci_pci_match(pa: &PciArgs) -> i32 {
    i32::from(
        pci_class(pa.class) == PCI_CLASS_SERIALBUS
            && pci_subclass(pa.class) == PCI_SUBCLASS_SERIALBUS_USB
            && pci_interface(pa.class) == PCI_INTERFACE_XHCI,
    )
}

/// `xhci_pci_port_route(psc)`: Intel's USB 3 ports enabled and its USB 2 ports switched to
/// the xHCI controller, as far as the routing masks allow.
fn xhci_pci_port_route(id: &XhciPciId) {
    let (pc, tag) = (id.pc, id.tag);

    // Check USB3 Port Routing Mask register that indicates the ports can be changed from
    // OS, and turn on by USB3 Port SS Enable register.
    let val = pc.conf_read(tag, PCI_XHCI_INTEL_USB3PRM);
    pc.conf_write(tag, PCI_XHCI_INTEL_USB3_PSSEN, val);
    let _ = pc.conf_read(tag, PCI_XHCI_INTEL_USB3_PSSEN);

    // Check USB2 Port Routing Mask register that indicates the USB2.0 ports to be
    // controlled by xHCI HC, and switch them to xHCI HC.
    let val = pc.conf_read(tag, PCI_XHCI_INTEL_XUSB2PRM);
    pc.conf_write(tag, PCI_XHCI_INTEL_XUSB2PR, val);
    let _ = pc.conf_read(tag, PCI_XHCI_INTEL_XUSB2PR);
}

/// The root hub's vendor string: `pci_findvendor`'s name, or `"vendor 0x%04x"`.
fn xhci_pci_vendor(id: Pcireg) -> [u8; 16] {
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

/// `xhci_intr` through the softc's counted handle.
#[cfg(target_arch = "aarch64")]
fn xhci_pci_intr(arg: &AnyArc, _irq: &InIrq) -> i32 {
    arg.downcast_ref::<XhciPci>()
        .and_then(XhciPci::core)
        .map_or(0, xhci_intr)
}

/// `pci_intr_establish(pa->pa_pc, ih, IPL_USB | IPL_MPSAFE, xhci_intr, psc, name)`.
#[cfg(target_arch = "aarch64")]
fn xhci_pci_establish(
    dev: &DevRef,
    pc: PciChipsetRef,
    ih: PciIntr,
    name: &'static str,
) -> Option<PciEstablished> {
    let h = IntrHandler::Shared(xhci_pci_intr, dev.softc().clone());
    pc.intr_establish(ih, IPL_USB | IPL_MPSAFE, None, h, name)
}

/// `xhci_pci_attach`.
pub fn xhci_pci_attach(dev: &DevRef, psc: &XhciPci, pa: &PciArgs) {
    let pc = pa.pc;
    let reg = pci_mapreg_type(pc, pa.tag, PCI_CBMEM);
    let Ok((regs, size)) = xhci_pci_map(pa, reg) else {
        printf(format_args!(": can't map mem space\n"));
        return;
    };

    if psc
        .id
        .set(XhciPciId {
            pc,
            tag: pa.tag,
            id: pa.id,
        })
        .is_err()
    {
        kpanic(format_args!("{}: attached twice", dev.xname()));
    }

    // Handle quirks
    let mut msi = true;
    let mut flags = 0;
    match pci_vendor(pa.id) {
        PCI_VENDOR_FRESCO => {
            // FL1000 / FL1400 claim MSI support but do not support MSI
            if pci_product(pa.id) == PCI_PRODUCT_FRESCO_FL1000
                || pci_product(pa.id) == PCI_PRODUCT_FRESCO_FL1400
            {
                msi = false;
            }
        }
        PCI_VENDOR_AMD => flags |= XHCI_NOCSS,
        _ => {}
    }

    // Figure out vendor for root hub descriptor (the C's, after the interrupt).
    let vendor = xhci_pci_vendor(pa.id);
    // pci(4) passes its tag to every function; a function without one is refused.
    let Some(dmat) = pa.dmat else {
        printf(format_args!(": no DMA tag\n"));
        return;
    };
    let core = Xhci::new(
        regs,
        size as usize,
        dev.xname_bytes(),
        flags,
        &vendor,
        pci_vendor(pa.id) as i32,
        dmat,
        M_WAITOK,
    )
    .and_then(|c| MBox::new(M_DEVBUF, M_WAITOK, c));
    let Some(core) = core else {
        kpanic(format_args!("{}: malloc(M_WAITOK) failed", dev.xname()));
    };
    let sc: &'static Xhci = MBox::leak(core);
    let _ = psc.core.set(sc);

    // Map and establish the interrupt.
    let ih = msi
        .then(|| pc.intr_map_msix(pa, 0).or_else(|| pc.intr_map_msi(pa)))
        .flatten()
        .or_else(|| pc.intr_map(pa));
    let Some(ih) = ih else {
        printf(format_args!(": couldn't map interrupt\n"));
        return;
    };
    let intrstr = pc.intr_string(ih);

    #[cfg(target_arch = "aarch64")]
    let cookie = xhci_pci_establish(dev, pc, ih, sc.xname());
    #[cfg(not(target_arch = "aarch64"))]
    let cookie: Option<PciEstablished> = None;
    let Some(cookie) = cookie else {
        printf(format_args!(
            ": couldn't establish interrupt at {intrstr}\n"
        ));
        return;
    };
    *psc.ih.lock() = Some(cookie);
    printf(format_args!(": {intrstr}"));

    xhci_pci_takecontroller(sc, false);

    if let Err(error) = xhci_init(sc) {
        printf(format_args!(
            "{}: init failed, error={}\n",
            sc.xname(),
            error as i32
        ));
        xhci_pci_disestablish(psc);
        return;
    }

    if let Some(id) = psc.id.get()
        && pci_vendor(id.id) == PCI_VENDOR_INTEL
    {
        xhci_pci_port_route(id);
    }

    // Attach usb device.
    if let Some(bus) = sc.bus() {
        config_found(dev, &Aux::Typed(bus), Some(&usbctlprint));
    }

    // Now that the stack is ready, config' the HC and enable interrupts.
    xhci_config(sc);
}

/// `pci_mapreg_map(pa, PCI_CBMEM, reg, 0, ..)`: the registers and their size.
#[cfg(target_arch = "aarch64")]
fn xhci_pci_map(
    pa: &PciArgs,
    reg: Pcireg,
) -> Result<
    (
        hal::dev::mmio::Mmio<crate::dev::usb::xhcivar::XhciRegs>,
        u64,
    ),
    Errno,
> {
    crate::dev::pci::pci_map::pci_mapreg_map(
        pa,
        PCI_CBMEM,
        reg,
        hal::dev::mmio::DevCache::Device,
        0,
    )
}

/// The registers are mapped on arm64 only until N10 (`pci_mapreg_map`).
#[cfg(not(target_arch = "aarch64"))]
fn xhci_pci_map(
    _pa: &PciArgs,
    _reg: Pcireg,
) -> Result<
    (
        hal::dev::mmio::Mmio<crate::dev::usb::xhcivar::XhciRegs>,
        u64,
    ),
    Errno,
> {
    Err(Errno::ENXIO)
}

/// `pci_intr_disestablish(psc->sc_pc, psc->sc_ih)`, once.
fn xhci_pci_disestablish(psc: &XhciPci) {
    let cookie = psc.ih.lock().take();
    #[cfg(target_arch = "aarch64")]
    if let (Some(e), Some(id)) = (cookie, psc.id.get()) {
        id.pc.intr_disestablish(e);
    }
    #[cfg(not(target_arch = "aarch64"))]
    drop(cookie);
}

/// `xhci_pci_detach`: the controller's children and rings first, then the interrupt.
pub fn xhci_pci_detach(dev: &DevRef, psc: &XhciPci, flags: i32) -> Result<(), Errno> {
    if let Some(sc) = psc.core() {
        xhci_detach(sc, dev, flags)?;
    }
    xhci_pci_disestablish(psc);
    Ok(())
}

/// `xhci_pci_activate`: Intel's port routing again on resume, the controller's own
/// activation, and on power down the function at its lowest power state (`pci_dopm`).
pub fn xhci_pci_activate(dev: &DevRef, psc: &XhciPci, act: i32) -> Result<(), Errno> {
    let id = psc.id.get();
    if act == DVACT_RESUME
        && let Some(id) = id
        && pci_vendor(id.id) == PCI_VENDOR_INTEL
    {
        xhci_pci_port_route(id);
    }

    let rc = match psc.core() {
        Some(sc) => xhci_activate(sc, dev, act),
        None => Ok(()),
    };

    if act == DVACT_POWERDOWN
        && PCI_DOPM.load(core::sync::atomic::Ordering::Relaxed) != 0
        && let Some(id) = id
    {
        // Put the controller into its minimal power state now such that we can tell its
        // companion USB4 controller to go to sleep.
        pci_set_powerstate(id.pc, id.tag, pci_min_powerstate(id.pc, id.tag) as i32);
    }
    rc
}

/// `xhci_pci_takecontroller(psc, silent)`: the BIOS asked to give the controller up (the
/// legacy support capability's semaphores), waiting up to 5 seconds.
pub fn xhci_pci_takecontroller(sc: &Xhci, silent: bool) {
    let cparams = sc.xread4(XHCI_HCCPARAMS);
    if cparams == 0xffff_ffff {
        return;
    }

    let mut eec: u32 = u32::MAX;

    // Synchronise with the BIOS if it owns the controller.
    let mut xecp = (xhci_hcc_xecp(cparams) << 2) as usize;
    while xecp != 0 && xhci_xecp_next(eec) != 0 {
        eec = sc.xread4(xecp);
        if eec == 0xffff_ffff {
            return;
        }
        if xhci_xecp_id(eec) == XHCI_ID_USB_LEGACY {
            let mut bios_sem = sc.xread1(xecp + XHCI_XECP_BIOS_SEM);
            if bios_sem != 0 {
                sc.xwrite1(xecp + XHCI_XECP_OS_SEM, 1);
                for _ in 0..5000 {
                    bios_sem = sc.xread1(xecp + XHCI_XECP_BIOS_SEM);
                    if bios_sem == 0 {
                        break;
                    }
                    delay(1000);
                }
                if !silent && bios_sem != 0 {
                    printf(format_args!("{}: timed out waiting for BIOS\n", sc.xname()));
                }
            }
        }
        xecp += (xhci_xecp_next(eec) << 2) as usize;
    }
}

impl Driver for XhciPciDriver {
    const NAME: &'static [u8] = b"xhci";
    const CLASS: Devclass = DV_DULL;
    const MODE: i32 = CD_SKIPHIBERNATE;
    type Bus = Pci;
    type Softc = XhciPci;
    fn units() -> &'static UnitTable {
        &XHCI_UNITS
    }
    fn softc(_id: &Ident<'_>) -> XhciPci {
        XhciPci::new()
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, pa: &PciArgs) -> i32 {
        xhci_pci_match(pa)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &XhciPci, pa: &PciArgs) {
        xhci_pci_attach(dev, sc, pa);
    }
    fn detach(dev: &DevRef, sc: &XhciPci, flags: i32) -> Result<(), Errno> {
        xhci_pci_detach(dev, sc, flags)
    }
    fn activate(dev: &DevRef, sc: &XhciPci, act: i32) -> Option<Result<(), Errno>> {
        Some(xhci_pci_activate(dev, sc, act))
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
        let v = xhci_pci_vendor(0x0015_1b36);
        assert_eq!(&v[..15], b"vendor 0x1b36\0\0");
        let v = xhci_pci_vendor(0xffff_ffff);
        assert_eq!(&v[..13], b"vendor 0xffff");
    }

    #[test]
    fn a_new_softc_has_no_core() {
        let p = XhciPci::new();
        assert!(p.core().is_none());
        assert!(p.ih.lock().is_none());
    }
}
/* </TESTS> */

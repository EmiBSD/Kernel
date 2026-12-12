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
//! ehci(4) at pci: maps the EHCI registers (BAR 0), silences the controller's interrupts,
//! applies the chipset quirks, establishes the INTx interrupt at `IPL_USB | IPL_MPSAFE`,
//! takes the controller from the BIOS and hands it to the machine-independent driver
//! (`kernel::dev::usb::ehci`), then attaches usb(4).
//!
//! Upstream: sys/dev/pci/ehci_pci.c @ 3ce1f3f79392
//! LZ: sys/dev/pci/ehci_pci.rs@e8249449d905
//!
//! ## Deviations
//! - `EHCI_DEBUG` is not in GENERIC: the `DPRINTF`s are absent.
//! - `pci_findvendor` has no names without `PCIVERBOSE`'s table (`dev/pci/pci_subr.rs`), so
//!   the root hub's vendor string is `"vendor 0x%04x"`, the C's fallback.
//! - The registers stay mapped after a failed attach or a detach (the C's
//!   `bus_space_unmap`): the core that holds them is leaked once it is made, so the
//!   interrupt handler and the bus can hold it as `&'static` (as xhci(4) at pci), and the
//!   device window is not reused. The C's `sc_size = 0`, which `ehci_pci_activate` tests,
//!   is the softc's `live` flag, cleared on the same paths.
//! - The vendor string, the dropped interrupt workaround's flag and `PCI_USBREV` are read
//!   before the core is made (they are its constructor's arguments) instead of after the
//!   interrupt is established; the reads have no side effects, and the "pre-2.0 USB rev"
//!   refusal is printed where the C prints it, after the interrupt string.
//! - A function attached with no DMA tag (none is: pci(4) passes its own to every
//!   function) is refused with `": no DMA tag"`, before the registers are touched; the C
//!   reads `pa_dmat` unchecked.
//! - The interrupt is established on arm64 only (`PciChipset::intr_establish`, as xhci(4)
//!   at pci, until N10): elsewhere the establish fails as the C's does.
//! - `ehci_pci_givecontroller` is under `#if 0` in the C and is not written.
//! - The arm64 kernel's 16-bit write of `EHCI_USBINTR` (QEMU's ICH9 EHCI refuses it, U122,
//!   `smoke-ehci`) is the C's `EOWRITE2`, kept: the fault and its panic are what OpenBSD
//!   does on that machine.
//!
//! ## Redesign
//! - N7.10a.e, written into the kernel from LZ's `ehci_pci.rs`, which goes with this
//!   commit's switch of ioconf's `ehci* at pci?` to [`EHCI`].
//! - LZ's `EhciPciSoftc`, `#[repr(C)]` with the machine-independent softc first and cast
//!   back from the device (an `unsafe impl Softc` and four `unsafe` casts of the attach
//!   arguments and the softc) -> [`EhciPci`], the softc of a native [`Driver`]: the core
//!   ([`Ehci`]) made once the registers are mapped and leaked (`MBox::leak`), the chipset
//!   and tag set once, the interrupt's cookie under a lock; the interrupt handler gets the
//!   softc's counted handle (`IntrHandler::Shared`) and reads the core from it.
//! - The attach's `goto unmap_ret` / `goto disestablish_ret` -> early returns: the
//!   `splhardusb()` level is a guard dropped on every path (the C's `splx(s)` at each
//!   label), the cookie disestablished by [`ehci_pci_disestablish`].
//! - `pci_find_device(NULL, ehci_sb700_match)` -> `pci_find_device(&ehci_sb700_match)`,
//!   which answers the found function's arguments (unread here, as in the C).
//! - The `PCI_USBREV` switch -> [`ehci_pci_usbrev`], the revision or `None` for the
//!   pre-2.0 refusal. Only the refusal is used: the C's front end stores the revision in
//!   `sc_bus.usbrev`, and `ehci_init` overwrites it with `USBREV_2_0` before the bus
//!   attaches, so the core's bus always says 2.0 (`usb0 at ehci0: USB revision 2.0`).
//! - ehci.c's `ehci_cd` (`"ehci"`, `DV_DULL`, `CD_SKIPHIBERNATE`) is this driver's
//!   identity: the only `cfattach` of ehci in the arm64 kernel is this one.

use core::sync::atomic::{AtomicBool, Ordering};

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
    Aux, CD_SKIPHIBERNATE, DV_DULL, DVACT_RESUME, DevRef, Devclass, Driver, Ident, M_DEVBUF, Match,
    Typed, UnitTable,
};
#[cfg(target_arch = "aarch64")]
use crate::dev::intr::IntrHandler;
use crate::dev::pci::pci::pci_find_device;
use crate::dev::pci::pci_subr::pci_findvendor;
use crate::dev::pci::pcidevs::{
    PCI_PRODUCT_ATI_SB600_EHCI, PCI_PRODUCT_ATI_SB700_EHCI, PCI_PRODUCT_ATI_SBX00_SMB,
    PCI_PRODUCT_VIATECH_VT6202, PCI_VENDOR_ATI, PCI_VENDOR_VIATECH,
};
use crate::dev::pci::pcireg::{
    PCI_CLASS_SERIALBUS, PCI_SUBCLASS_SERIALBUS_USB, pci_class, pci_interface, pci_product,
    pci_revision, pci_subclass, pci_vendor,
};
#[cfg(target_arch = "aarch64")]
use crate::dev::pci::pcivar::PciIntr;
use crate::dev::pci::pcivar::{
    Pci, PciArgs, PciChipset, PciChipsetRef, PciEstablished, Pcireg, Pcitag,
};
#[cfg(target_arch = "aarch64")]
use crate::dev::usb::ehci::ehci_intr;
use crate::dev::usb::ehci::{ehci_activate, ehci_detach, ehci_init};
use crate::dev::usb::ehcireg::{
    EHCI_EC_LEGSUP, EHCI_HCCPARAMS, EHCI_LEGSUP_BIOSOWNED, EHCI_LEGSUP_OSOWNED, EHCI_USBINTR,
    PCI_CBMEM, PCI_INTERFACE_EHCI, PCI_USBREV, PCI_USBREV_1_0, PCI_USBREV_1_1, PCI_USBREV_2_0,
    PCI_USBREV_MASK, PCI_USBREV_PRE_1_0, ehci_eecp_id, ehci_eecp_next, ehci_hcc_eecp,
};
use crate::dev::usb::ehcivar::{EHCIF_DROPPED_INTR_WORKAROUND, Ehci};
use crate::dev::usb::usb::usbctlprint;
#[cfg(target_arch = "aarch64")]
use crate::dev::usb::usbdi::IPL_USB;
use crate::dev::usb::usbdi::splhardusb;
use crate::dev::usb::usbdivar::{USBREV_2_0, USBREV_UNKNOWN};
use crate::time::clock::delay;

/// `EHCI_SBx00_WORKAROUND_REG`.
const EHCI_SBX00_WORKAROUND_REG: i32 = 0x50;
/// `EHCI_SBx00_WORKAROUND_ENABLE`.
const EHCI_SBX00_WORKAROUND_ENABLE: Pcireg = 1 << 3;
/// `EHCI_VT6202_WORKAROUND_REG`.
const EHCI_VT6202_WORKAROUND_REG: i32 = 0x48;

/// `sc_pc` and `sc_tag`, set once by the attach.
pub struct EhciPciId {
    /// `sc_pc`.
    pub pc: PciChipsetRef,
    /// `sc_tag`.
    pub tag: Pcitag,
}

/// `struct ehci_pci_softc`.
pub struct EhciPci {
    /// `sc`: the machine-independent core, leaked once the registers are mapped.
    core: OnceStatic<&'static Ehci>,
    /// `sc_pc`, `sc_tag`.
    id: OnceStatic<EhciPciId>,
    /// `sc_ih`: interrupt vectoring.
    ih: Mutexed<Option<PciEstablished>>,
    /// `sc.sc_size != 0`: the attach succeeded and no detach has run.
    live: AtomicBool,
}

impl EhciPci {
    /// A softc before its attach.
    pub const fn new() -> Self {
        Self {
            core: OnceStatic::new(),
            id: OnceStatic::new(),
            ih: Mutexed::new(hal::cpu::intr::IPL_NONE, None),
            live: AtomicBool::new(false),
        }
    }

    /// The core, once the attach mapped the registers.
    pub fn core(&self) -> Option<&'static Ehci> {
        self.core.get().copied()
    }
}

impl Default for EhciPci {
    fn default() -> Self {
        Self::new()
    }
}

/// ehci(4)'s `cfattach` (`ehci_pci_ca`) and `cfdriver` (ehci.c's `ehci_cd`).
pub struct EhciPciDriver;

/// ehci(4).
pub static EHCI: Typed<EhciPciDriver> = Typed::NEW;

/// `ehci_cd.cd_devs`.
static EHCI_UNITS: UnitTable = UnitTable::new();

/// `ehci_pci_match`: a USB controller of the serial bus class with the EHCI interface.
pub fn ehci_pci_match(pa: &PciArgs) -> i32 {
    i32::from(
        pci_class(pa.class) == PCI_CLASS_SERIALBUS
            && pci_subclass(pa.class) == PCI_SUBCLASS_SERIALBUS_USB
            && pci_interface(pa.class) == PCI_INTERFACE_EHCI,
    )
}

/// The `PCI_USBREV` register's revision: `USBREV_2_0`, `USBREV_UNKNOWN` for a value the C
/// does not know, `None` for the pre-2.0 revisions the attach refuses.
pub fn ehci_pci_usbrev(reg: Pcireg) -> Option<i32> {
    match reg & PCI_USBREV_MASK {
        PCI_USBREV_PRE_1_0 | PCI_USBREV_1_0 | PCI_USBREV_1_1 => None,
        PCI_USBREV_2_0 => Some(USBREV_2_0),
        _ => Some(USBREV_UNKNOWN),
    }
}

/// The root hub's vendor string: `pci_findvendor`'s name, or `"vendor 0x%04x"`.
fn ehci_pci_vendor(id: Pcireg) -> [u8; 16] {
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

/// `sc_flags` of the vendor: ATI's and VIA's controllers drop interrupts.
fn ehci_pci_flags(id: Pcireg) -> i32 {
    match pci_vendor(id) {
        PCI_VENDOR_ATI | PCI_VENDOR_VIATECH => EHCIF_DROPPED_INTR_WORKAROUND,
        _ => 0,
    }
}

/// The chipset quirks: the ATI SB600/SB700 workaround bit, and the VT6202's 10 usec EHCI
/// sleep time.
fn ehci_pci_quirks(pa: &PciArgs) {
    let (pc, tag) = (pa.pc, pa.tag);
    match pci_vendor(pa.id) {
        PCI_VENDOR_ATI => {
            if pci_product(pa.id) == PCI_PRODUCT_ATI_SB600_EHCI
                || (pci_product(pa.id) == PCI_PRODUCT_ATI_SB700_EHCI
                    && pci_find_device(&ehci_sb700_match).is_some())
            {
                // apply the ATI SB600/SB700 workaround
                let value = pc.conf_read(tag, EHCI_SBX00_WORKAROUND_REG);
                pc.conf_write(
                    tag,
                    EHCI_SBX00_WORKAROUND_REG,
                    value | EHCI_SBX00_WORKAROUND_ENABLE,
                );
            }
        }
        PCI_VENDOR_VIATECH
            if pci_product(pa.id) == PCI_PRODUCT_VIATECH_VT6202
                && (pci_revision(pa.class) & 0xf0) == 0x60 =>
        {
            // The VT6202 defaults to a 1 usec EHCI sleep time which hogs the PCI bus
            // *badly*. Setting bit 5 of the register makes that sleep time use the
            // conventional 10 usec.
            let value = pc.conf_read(tag, EHCI_VT6202_WORKAROUND_REG);
            pc.conf_write(tag, EHCI_VT6202_WORKAROUND_REG, value | 0x2000_0000);
        }
        _ => {}
    }
}

/// `ehci_intr` through the softc's counted handle.
#[cfg(target_arch = "aarch64")]
fn ehci_pci_intr(arg: &AnyArc, _irq: &InIrq) -> i32 {
    arg.downcast_ref::<EhciPci>()
        .and_then(EhciPci::core)
        .map_or(0, ehci_intr)
}

/// `pci_intr_establish(pc, ih, IPL_USB | IPL_MPSAFE, ehci_intr, sc, devname)`.
#[cfg(target_arch = "aarch64")]
fn ehci_pci_establish(
    dev: &DevRef,
    pc: PciChipsetRef,
    ih: PciIntr,
    name: &'static str,
) -> Option<PciEstablished> {
    let h = IntrHandler::Shared(ehci_pci_intr, dev.softc().clone());
    pc.intr_establish(ih, IPL_USB | IPL_MPSAFE, None, h, name)
}

/// `ehci_pci_attach`.
pub fn ehci_pci_attach(dev: &DevRef, psc: &EhciPci, pa: &PciArgs) {
    let pc = pa.pc;

    // Map I/O registers
    let Ok((regs, size)) = ehci_pci_map(pa) else {
        printf(format_args!(": can't map mem space\n"));
        return;
    };

    if psc.id.set(EhciPciId { pc, tag: pa.tag }).is_err() {
        kpanic(format_args!("{}: attached twice", dev.xname()));
    }
    // pci(4) passes its tag to every function; a function without one is refused.
    let Some(dmat) = pa.dmat else {
        printf(format_args!(": no DMA tag\n"));
        return;
    };

    // The constructor's members the C fills after the interrupt: no side effects.
    let vendor = ehci_pci_vendor(pa.id);
    let usbrev = ehci_pci_usbrev(pc.conf_read(pa.tag, PCI_USBREV));

    // Disable interrupts, so we don't get any spurious ones.
    let _s = splhardusb();
    // `sc_offs = EREAD1(sc, EHCI_CAPLENGTH)`, the core's first access.
    let core = Ehci::new(
        regs,
        size as usize,
        dev.xname_bytes(),
        ehci_pci_flags(pa.id),
        &vendor,
        pci_vendor(pa.id) as i32,
        dmat,
    );
    let Some(core) = MBox::new(M_DEVBUF, M_WAITOK, core) else {
        kpanic(format_args!("{}: malloc(M_WAITOK) failed", dev.xname()));
    };
    let sc: &'static Ehci = MBox::leak(core);
    let _ = psc.core.set(sc);
    psc.live.store(true, Ordering::Relaxed);
    sc.eowrite2(EHCI_USBINTR, 0);

    // Handle quirks
    ehci_pci_quirks(pa);

    // Map and establish the interrupt.
    let Some(ih) = pc.intr_map(pa) else {
        printf(format_args!(": couldn't map interrupt\n"));
        psc.live.store(false, Ordering::Relaxed);
        return;
    };
    let intrstr = pc.intr_string(ih);

    #[cfg(target_arch = "aarch64")]
    let cookie = ehci_pci_establish(dev, pc, ih, sc.xname());
    #[cfg(not(target_arch = "aarch64"))]
    let cookie: Option<PciEstablished> = None;
    let Some(cookie) = cookie else {
        printf(format_args!(
            ": couldn't establish interrupt at {intrstr}\n"
        ));
        psc.live.store(false, Ordering::Relaxed);
        return;
    };
    *psc.ih.lock() = Some(cookie);
    printf(format_args!(": {intrstr}\n"));

    if usbrev.is_none() {
        printf(format_args!("{}: pre-2.0 USB rev\n", sc.xname()));
        ehci_pci_disestablish(psc);
        psc.live.store(false, Ordering::Relaxed);
        return;
    }

    ehci_pci_takecontroller(psc, false);
    if let Err(r) = ehci_init(sc) {
        printf(format_args!(
            "{}: init failed, error={}\n",
            sc.xname(),
            r as i32
        ));
        ehci_pci_disestablish(psc);
        psc.live.store(false, Ordering::Relaxed);
        return;
    }

    // Attach usb device.
    if let Some(bus) = sc.bus() {
        config_found(dev, &Aux::Typed(bus), Some(&usbctlprint));
    }
}

/// `pci_mapreg_map(pa, PCI_CBMEM, PCI_MAPREG_TYPE_MEM, 0, ..)`: the registers and their
/// size.
#[cfg(target_arch = "aarch64")]
fn ehci_pci_map(
    pa: &PciArgs,
) -> Result<
    (
        hal::dev::mmio::Mmio<crate::dev::usb::ehcivar::EhciRegs>,
        u64,
    ),
    Errno,
> {
    crate::dev::pci::pci_map::pci_mapreg_map(
        pa,
        PCI_CBMEM,
        crate::dev::pci::pcireg::PCI_MAPREG_TYPE_MEM,
        hal::dev::mmio::DevCache::Device,
        0,
    )
}

/// The registers are mapped on arm64 only until N10 (`pci_mapreg_map`).
#[cfg(not(target_arch = "aarch64"))]
fn ehci_pci_map(
    _pa: &PciArgs,
) -> Result<
    (
        hal::dev::mmio::Mmio<crate::dev::usb::ehcivar::EhciRegs>,
        u64,
    ),
    Errno,
> {
    Err(Errno::ENXIO)
}

/// `pci_intr_disestablish(sc->sc_pc, sc->sc_ih)`, once.
fn ehci_pci_disestablish(psc: &EhciPci) {
    let cookie = psc.ih.lock().take();
    #[cfg(target_arch = "aarch64")]
    if let (Some(e), Some(id)) = (cookie, psc.id.get()) {
        id.pc.intr_disestablish(e);
    }
    #[cfg(not(target_arch = "aarch64"))]
    drop(cookie);
}

/// `ehci_pci_activate`: nothing after a failed attach; on resume the controller taken
/// from the BIOS again, silently; then the controller's own activation.
pub fn ehci_pci_activate(dev: &DevRef, psc: &EhciPci, act: i32) -> Result<(), Errno> {
    if !psc.live.load(Ordering::Relaxed) {
        return Ok(());
    }
    let Some(sc) = psc.core() else {
        return Ok(());
    };

    if act == DVACT_RESUME {
        ehci_pci_takecontroller(psc, true);
    }

    ehci_activate(sc, dev, act)
}

/// `ehci_pci_detach`: the controller's children and schedules first, then the interrupt.
pub fn ehci_pci_detach(dev: &DevRef, psc: &EhciPci, flags: i32) -> Result<(), Errno> {
    if let Some(sc) = psc.core() {
        ehci_detach(sc, dev, flags)?;
    }
    ehci_pci_disestablish(psc);
    psc.live.store(false, Ordering::Relaxed);
    Ok(())
}

/// `ehci_pci_takecontroller(sc, silent)`: synchronises with the BIOS if it owns the
/// controller (the legacy support capability's semaphores, in PCI configuration space).
pub fn ehci_pci_takecontroller(psc: &EhciPci, silent: bool) {
    let (Some(sc), Some(id)) = (psc.core(), psc.id.get()) else {
        return;
    };
    let cparams = sc.eread4(EHCI_HCCPARAMS);
    ehci_pci_legsup(id.pc, id.tag, ehci_hcc_eecp(cparams), silent, sc.xname());
}

/// The extended capabilities from `eecp` on: each legacy support capability the BIOS owns
/// is asked for (`EHCI_LEGSUP_OSOWNED`) and waited for, up to 5 seconds.
fn ehci_pci_legsup(pc: &dyn PciChipset, tag: Pcitag, mut eecp: u32, silent: bool, xname: &str) {
    while eecp != 0 {
        let eec = pc.conf_read(tag, eecp as i32);
        let next = ehci_eecp_next(eec);
        if ehci_eecp_id(eec) == EHCI_EC_LEGSUP && eec & EHCI_LEGSUP_BIOSOWNED != 0 {
            pc.conf_write(tag, eecp as i32, eec | EHCI_LEGSUP_OSOWNED);
            let mut legsup = eec;
            for _ in 0..5000 {
                legsup = pc.conf_read(tag, eecp as i32);
                if legsup & EHCI_LEGSUP_BIOSOWNED == 0 {
                    break;
                }
                delay(1000);
            }
            if !silent && legsup & EHCI_LEGSUP_BIOSOWNED != 0 {
                printf(format_args!("{xname}: timed out waiting for BIOS\n"));
            }
        }
        eecp = next;
    }
}

/// `ehci_sb700_match`: the ATI SBx00 SMBus revisions whose SB700 EHCI needs the workaround.
pub fn ehci_sb700_match(pa: &PciArgs) -> i32 {
    i32::from(
        pci_vendor(pa.id) == PCI_VENDOR_ATI
            && pci_product(pa.id) == PCI_PRODUCT_ATI_SBX00_SMB
            && (pci_revision(pa.class) == 0x3a || pci_revision(pa.class) == 0x3b),
    )
}

impl Driver for EhciPciDriver {
    const NAME: &'static [u8] = b"ehci";
    const CLASS: Devclass = DV_DULL;
    const MODE: i32 = CD_SKIPHIBERNATE;
    type Bus = Pci;
    type Softc = EhciPci;
    fn units() -> &'static UnitTable {
        &EHCI_UNITS
    }
    fn softc(_id: &Ident<'_>) -> EhciPci {
        EhciPci::new()
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, pa: &PciArgs) -> i32 {
        ehci_pci_match(pa)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &EhciPci, pa: &PciArgs) {
        ehci_pci_attach(dev, sc, pa);
    }
    fn detach(dev: &DevRef, sc: &EhciPci, flags: i32) -> Result<(), Errno> {
        ehci_pci_detach(dev, sc, flags)
    }
    fn activate(dev: &DevRef, sc: &EhciPci, act: i32) -> Option<Result<(), Errno>> {
        Some(ehci_pci_activate(dev, sc, act))
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::dev::pci::pcivar::{FakeChipset, fake_bus};

    /// The arguments of function `dev` of bus 0 of `pc`, with `id` and `class`.
    fn args(pc: &'static FakeChipset, dev: u32, id: u32, class: u32) -> PciArgs {
        let mut pa = PciArgs::new(&fake_bus(pc), dev, 0, pc.make_tag(0, dev, 0));
        pa.id = id;
        pa.class = class;
        pa
    }

    #[test]
    fn match_wants_the_ehci_interface() {
        // (class register, answer): serial bus / USB / interface 0x20 only.
        let cases: &[(u32, i32)] = &[
            (0x0c03_2000, 1),
            (0x0c03_3000, 0), // xHCI
            (0x0c03_1000, 0), // OHCI
            (0x0c03_0000, 0), // UHCI
            (0x0c05_2000, 0), // SMBus
            (0x0200_2000, 0), // network
        ];
        let pc = FakeChipset::new().leak();
        for &(class, want) in cases {
            let pa = args(pc, 0, 0, class);
            assert_eq!(ehci_pci_match(&pa), want, "class {class:#x}");
        }
    }

    #[test]
    fn usbrev_table() {
        // ehci_pci.c's switch on PCI_USBREV & PCI_USBREV_MASK.
        let cases: &[(u32, Option<i32>)] = &[
            (0x00, None),
            (0x10, None),
            (0x11, None),
            (0x20, Some(USBREV_2_0)),
            (0x1120, Some(USBREV_2_0)), // the mask keeps the low byte
            (0x30, Some(USBREV_UNKNOWN)),
            (0xff, Some(USBREV_UNKNOWN)),
        ];
        for &(reg, want) in cases {
            assert_eq!(ehci_pci_usbrev(reg), want, "{reg:#x}");
        }
    }

    #[test]
    fn sb700_match_table() {
        // (id, class, answer): the SBx00 SMBus at revisions 0x3a and 0x3b only.
        let smb = PCI_PRODUCT_ATI_SBX00_SMB << 16 | PCI_VENDOR_ATI;
        let cases: &[(u32, u32, i32)] = &[
            (smb, 0x0c05_003a, 1),
            (smb, 0x0c05_003b, 1),
            (smb, 0x0c05_0039, 0),
            (smb, 0x0c05_003c, 0),
            (
                PCI_PRODUCT_ATI_SB700_EHCI << 16 | PCI_VENDOR_ATI,
                0x0c03_203a,
                0,
            ),
            (
                PCI_PRODUCT_ATI_SBX00_SMB << 16 | PCI_VENDOR_VIATECH,
                0x0c05_003a,
                0,
            ),
        ];
        let pc = FakeChipset::new().leak();
        for &(id, class, want) in cases {
            let pa = args(pc, 0, id, class);
            assert_eq!(ehci_sb700_match(&pa), want, "{id:#x} {class:#x}");
        }
    }

    #[test]
    fn vendor_string_and_flags() {
        let v = ehci_pci_vendor(0x24cd_8086);
        assert_eq!(&v[..14], b"vendor 0x8086\0");
        assert_eq!(ehci_pci_flags(0x24cd_8086), 0);
        assert_eq!(
            ehci_pci_flags(PCI_PRODUCT_ATI_SB600_EHCI << 16 | PCI_VENDOR_ATI),
            EHCIF_DROPPED_INTR_WORKAROUND
        );
        assert_eq!(
            ehci_pci_flags(PCI_PRODUCT_VIATECH_VT6202 << 16 | PCI_VENDOR_VIATECH),
            EHCIF_DROPPED_INTR_WORKAROUND
        );
    }

    #[test]
    fn quirks_set_their_bits() {
        let mut fake = FakeChipset::new();
        let sb600 = PCI_PRODUCT_ATI_SB600_EHCI << 16 | PCI_VENDOR_ATI;
        let vt = PCI_PRODUCT_VIATECH_VT6202 << 16 | PCI_VENDOR_VIATECH;
        fake.add(0, 1, 0, sb600, 0x0c03_2000).regs[EHCI_SBX00_WORKAROUND_REG as usize / 4] = 0x10;
        fake.add(0, 2, 0, vt, 0x0c03_2061).regs[EHCI_VT6202_WORKAROUND_REG as usize / 4] = 0x1;
        fake.add(0, 3, 0, vt, 0x0c03_2051);
        let pc = fake.leak();
        for (dev, id, class) in [
            (1, sb600, 0x0c03_2000),
            (2, vt, 0x0c03_2061),
            (3, vt, 0x0c03_2051),
        ] {
            ehci_pci_quirks(&args(pc, dev, id, class));
        }
        assert_eq!(pc.reg(0, 1, 0, EHCI_SBX00_WORKAROUND_REG), Some(0x18));
        assert_eq!(
            pc.reg(0, 2, 0, EHCI_VT6202_WORKAROUND_REG),
            Some(0x2000_0001)
        );
        // Revision 0x51: not the VT6202 the quirk is for.
        assert_eq!(pc.reg(0, 3, 0, EHCI_VT6202_WORKAROUND_REG), Some(0));
    }

    #[test]
    fn legsup_walk_skips_what_the_bios_does_not_own() {
        // Two capabilities: 0x68, an unknown one (id 2) pointing at 0x70, the legacy
        // support one, which the BIOS does not own: nothing is written.
        let mut fake = FakeChipset::new();
        let f = fake.add(0, 4, 0, 0x24cd_8086, 0x0c03_2000);
        f.regs[0x68 / 4] = 0x7002;
        f.regs[0x70 / 4] = EHCI_EC_LEGSUP;
        let pc = fake.leak();
        let tag = pc.make_tag(0, 4, 0);
        ehci_pci_legsup(pc, tag, 0x68, false, "ehci0");
        assert_eq!(pc.reg(0, 4, 0, 0x68), Some(0x7002));
        assert_eq!(pc.reg(0, 4, 0, 0x70), Some(EHCI_EC_LEGSUP));
    }

    #[test]
    fn a_new_softc_has_no_core() {
        let p = EhciPci::new();
        assert!(p.core().is_none());
        assert!(p.ih.lock().is_none());
        assert!(!p.live.load(Ordering::Relaxed));
    }
}
/* </TESTS> */

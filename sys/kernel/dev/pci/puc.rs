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
 * Copyright (c) 1996, 1998, 1999
 *	Christopher G. Demetriou.  All rights reserved.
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
/* </LICENSES> */

/* <CODE> */
//! puc(4), the PCI "universal" communications card: whatever has serial and parallel ports that the
//! usual drivers serve, which attach to it.
//!
//! Upstream: sys/dev/pci/puc.c @ 3ce1f3f79392
//! LZ: sys/dev/pci/puc.rs@e8249449d905
//!
//! The table (`pucdata`) says which cards these are, and for each of their ports what it is, in which
//! base address register and how far into it. The attachment maps the registers, and each port's
//! driver (`dev/puc/com_puc.rs`, `dev/puc/lpt_puc.rs`) is given its own and the card's interrupt
//! ([`PucArgs`]).
//!
//! ## Deviations
//! - `puc_cardbus.c`, the same cards behind a CardBus bridge, waits for the first bridge of that
//!   bus: none is here.
//! - A port without all the registers that its driver uses is refused, as one that is out of its
//!   range is (OPENBSD_BUGS 2159).
//! - The register after a 64-bit one is never taken for a base address (OPENBSD_BUGS 2160).
//! - On an Exar card the interrupt is established by the first port that asks for it, and a port is
//!   told when it has none (OPENBSD_BUGS 2153).
//! - A port's driver lets go of it before its interrupt is taken away, and one that refuses keeps both
//!   (OPENBSD_BUGS 2152).
//!
//! ## Redesign
//! - The registers of a base address are mapped once and given back by whoever lets the last port of
//!   them go ([`Subregion`]): the card keeps none but the Exar's, whose interrupt it reads.
//! - What a port's driver gets is its own: no driver reaches into the card's softc, which the C hands
//!   over as a `void *` with two functions.
//! - The console's port is asked for by its address before the card's are mapped, where the C tries the
//!   map, which fails, first.

use core::mem;

use hal::cpu::intr::{IPL_NONE, IPL_TTY, InIrq};
use hal::dev::mmio::{DevCache, Untyped};
use hal::mem::malloc::{M_WAITOK, MArc, MArray};
use hal::mem::pool::AnyArc;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;

use crate::assert::kpanic;
use crate::base::prf::{Str, printf};
use crate::dev::autoconf::{config_detach, config_found_sm};
use crate::dev::device::{
    Aux, Bus, DV_DULL, DevRef, Devclass, Driver, Ident, M_DEVBUF, Match, Typed, UNCONF, UnitTable,
};
use crate::dev::ic::com::{Place, com_console};
use crate::dev::ic::comreg::UART_EXAR_INT0;
use crate::dev::intr::IntrHandler;
use crate::dev::pci::pci_map::{pci_mapreg_info, pci_mapreg_map_regs, pci_mapreg_probe};
use crate::dev::pci::pcidevs::{
    PCI_PRODUCT_EXAR_XR17V352, PCI_PRODUCT_EXAR_XR17V354, PCI_VENDOR_EXAR,
};
use crate::dev::pci::pcireg::{
    PCI_BHLC_REG, PCI_MAPREG_MEM_TYPE_64BIT, PCI_MAPREG_START, PCI_MAPREG_TYPE, PCI_MAPREG_TYPE_IO,
    PCI_SUBSYS_ID_REG, pci_hdrtype_type, pci_product, pci_vendor,
};
use crate::dev::pci::pcivar::{
    Pci, PciArgs, PciChipsetRef, PciEstablished, PciIntr, PciIntrStr, Pcireg,
};
use crate::dev::pci::pucdata::PUC_DEVS;
use crate::dev::pci::pucvar::{PUC_MAX_PORTS, PUC_NBARS, PortKind, PucDeviceDescription, PucPort};
use crate::dev::subregion::Subregion;

/// `PUCCF_PORT`: the locator of a row at puc.
const PUCCF_PORT: usize = 0;
/// How many ports an Exar's interrupt register tells apart.
const EXAR_PORTS: usize = 8;

/// A port's handler with its argument, as its driver establishes them.
type PortIntr = (fn(&AnyArc, &InIrq) -> i32, AnyArc);

/// The ports of an Exar XR17V35x, which share one interrupt that says whose it is.
struct Exar {
    /// `UART_EXAR_INT0`: a bit for each port that wants something. `None` when the console has the
    /// registers, or once the card is gone.
    int0: Mutexed<Option<Subregion>>,
    /// `real_intrhand`, `real_intrhand_arg`, a place for each of [`EXAR_PORTS`].
    handlers: MArray<OnceStatic<PortIntr>>,
}

/// `sc_ports[]`: what there is of a port.
#[derive(Default)]
struct Slot {
    /// `dev`.
    dev: Option<DevRef>,
    /// `intrhand`.
    ih: Option<PciEstablished>,
}

/// `struct puc_pci_softc`: a card.
pub struct Puc {
    /// `pc`.
    pc: PciChipsetRef,
    /// `ih`: its interrupt.
    ih: PciIntr,
    /// `sc_xr17v35x`, and what such a card needs.
    exar: Option<Exar>,
    /// Its ports, in the description's order.
    slots: Mutexed<MArray<Slot>>,
}

/// The softc: the card, once its attachment has an interrupt for it.
pub struct PucSoftc(OnceStatic<MArc<Puc>>);

/// A port's registers.
#[derive(Clone)]
pub enum PucRegs {
    /// The port's part of the card's.
    Card(Subregion),
    /// The console's, which are mapped there.
    Console(Place),
}

/// Why a port has no registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NoRegs {
    /// Its base address is not mapped.
    Unmapped,
    /// They do not fit in what is mapped there.
    Outside,
}

/// `struct puc_attach_args`: a port, for its driver.
pub struct PucArgs {
    /// `port`: which of the card's.
    port: usize,
    /// `type`.
    kind: PortKind,
    /// `a`, `t`, `h`.
    regs: PucRegs,
    /// `puc`.
    card: MArc<Puc>,
}

/// puc, as its ports' bus.
pub struct PucBus;

impl Bus for PucBus {
    type Args = PucArgs;
    const MISS: &'static str = "not at puc";
}

/// `puc_pci_ca` with `puc_cd`: puc(4) at pci(4).
pub struct PucPci;

/// puc(4).
pub static PUC: Typed<PucPci> = Typed::NEW;

/// `puc_cd.cd_devs`.
static PUC_UNITS: UnitTable = UnitTable::new();

/// What a base address register of the card is.
enum Bar {
    /// None, or one that could not be mapped.
    Unmapped,
    /// The card's registers, mapped.
    Mapped(Subregion),
    /// The console's.
    Console(Place),
}

impl PucArgs {
    /// What the port is.
    pub fn kind(&self) -> PortKind {
        self.kind
    }

    /// Its registers.
    pub fn regs(&self) -> &PucRegs {
        &self.regs
    }

    /// `intr_string(paa)`, `puc_pci_intr_string`.
    pub fn intr_string(&self) -> PciIntrStr {
        self.card.pc.intr_string(self.card.ih)
    }

    /// What a port's driver says when it has no interrupt: which, when that has a name.
    pub fn print_no_intr(&self) {
        printf(format_args!(": couldn't establish interrupt"));
        let intrstr = self.intr_string();
        if !intrstr.as_bytes().is_empty() {
            printf(format_args!(" at {intrstr}"));
        }
        printf(format_args!("\n"));
    }

    /// `intr_establish(paa, level, func, arg, name)`, `puc_pci_intr_establish`: whether the port has
    /// its interrupt, until the card is detached.
    pub fn intr_establish(
        &self,
        level: i32,
        func: fn(&AnyArc, &InIrq) -> i32,
        arg: AnyArc,
        name: &'static str,
    ) -> bool {
        let card = &self.card;
        let h = match &card.exar {
            None => IntrHandler::Shared(func, arg),
            Some(x) => {
                let mine = x.handlers.get(self.port);
                if mine.is_none_or(|h| h.set((func, arg)).is_err()) {
                    return false;
                }
                // One port has it for all.
                if card.slots.lock().iter().any(|s| s.ih.is_some()) {
                    return true;
                }
                IntrHandler::Shared(puc_pci_xr17v35x_intr, MArc::erase(card.clone()))
            }
        };
        let Some(ih) = card.pc.intr_establish(card.ih, level, None, h, name) else {
            return false;
        };
        if let Some(s) = card.slots.lock().get_mut(self.port) {
            s.ih = Some(ih);
        }
        true
    }
}

/// `puc_find_description`: the first card of the table that a function with these identities is.
fn puc_find_description(id: [u16; 4]) -> Option<&'static PucDeviceDescription> {
    PUC_DEVS.iter().find(|d| d.is(id))
}

/// The vendor, the product, the subsystem's vendor and its product of a function.
fn identity(pa: &PciArgs) -> [u16; 4] {
    let subsys = pa.pc.conf_read(pa.tag, PCI_SUBSYS_ID_REG);
    // Each is 16 bits of its register.
    [
        pci_vendor(pa.id) as u16,
        pci_product(pa.id) as u16,
        pci_vendor(subsys) as u16,
        pci_product(subsys) as u16,
    ]
}

/// `puc_pci_match`.
fn puc_pci_match(pa: &PciArgs) -> bool {
    let bhlc = pa.pc.conf_read(pa.tag, PCI_BHLC_REG);
    pci_hdrtype_type(bhlc) == 0 && puc_find_description(identity(pa)).is_some()
}

/// `puc_print_ports`: how many ports of each kind the card has. The places of the description that
/// are empty count as serial ones: that is the line programs know.
fn puc_print_ports(desc: &PucDeviceDescription) {
    let nlpt = desc.ports.iter().filter(|p| p.kind.is_lpt()).count();
    let ncom = PUC_MAX_PORTS.saturating_sub(nlpt);
    printf(format_args!(": ports: "));
    if ncom != 0 {
        printf(format_args!("{ncom} com"));
    }
    if nlpt != 0 {
        if ncom != 0 {
            printf(format_args!(", "));
        }
        printf(format_args!("{nlpt} lpt"));
    }
    printf(format_args!("\n"));
}

/// The registers behind `reg`, a base address of type `type_`: the console's, when it is there, or
/// the card's, mapped.
fn map_bar(pa: &PciArgs, reg: i32, type_: Pcireg) -> Bar {
    if PCI_MAPREG_TYPE(type_) == PCI_MAPREG_TYPE_IO
        && let Ok((base, ..)) = pci_mapreg_info(pa.pc, pa.tag, reg, type_)
    {
        let place = Place::at(base);
        if com_console(&place).is_some() {
            return Bar::Console(place);
        }
    }
    match pci_mapreg_map_regs::<Untyped>(pa, reg, type_, DevCache::Device, 0) {
        Ok((regs, _base)) => Bar::Mapped(Subregion::new(regs)),
        Err(_) => Bar::Unmapped,
    }
}

/// The registers of the card, each base address mapped. Never inlined, as [`Puc::new`].
#[inline(never)]
fn map_bars(dev: &DevRef, pa: &PciArgs) -> [Bar; PUC_NBARS] {
    let mut bars = [const { Bar::Unmapped }; PUC_NBARS];
    let mut regs = (PCI_MAPREG_START..).step_by(4).zip(&mut bars);
    while let Some((reg, bar)) = regs.next() {
        let Some(type_) = pci_mapreg_probe(pa.pc, pa.tag, reg) else {
            continue;
        };
        *bar = map_bar(pa, reg, type_);
        if let Bar::Unmapped = bar {
            printf(format_args!(
                "{}: couldn't map BAR at offset {reg:#x}\n",
                dev.xname()
            ));
        }
        if type_ == PCI_MAPREG_MEM_TYPE_64BIT {
            // The next is the rest of this address.
            let _ = regs.next();
        }
    }
    bars
}

/// The registers of `port` among the card's.
fn port_regs(bars: &[Bar; PUC_NBARS], port: PucPort) -> Result<PucRegs, NoRegs> {
    match bars.get(port.bar_index()) {
        None | Some(Bar::Unmapped) => Err(NoRegs::Unmapped),
        Some(Bar::Mapped(all)) => all
            .part(port.offset.into(), port.kind.nports())
            .map(PucRegs::Card)
            .ok_or(NoRegs::Outside),
        // No more than the one port is mapped there.
        Some(Bar::Console(place)) if port.offset == 0 && port.kind.is_com() => {
            Ok(PucRegs::Console(*place))
        }
        Some(Bar::Console(_)) => Err(NoRegs::Outside),
    }
}

/// `n` of what `f` makes, in memory of the card's.
fn places<T>(n: usize, f: fn(usize) -> T) -> MArray<T> {
    match MArray::new(M_DEVBUF, M_WAITOK, n, f) {
        Some(places) => places,
        None => kpanic(format_args!("puc: malloc(M_WAITOK) failed")),
    }
}

impl Puc {
    /// The card of `pa`, with `nports` ports, the interrupt `ih` and the registers `first`, which an
    /// Exar's interrupt reads. Never inlined: the drivers of the ports attach over its caller's frame.
    #[inline(never)]
    fn new(pa: &PciArgs, ih: PciIntr, nports: usize, first: &Bar) -> MArc<Self> {
        let exar = pci_vendor(pa.id) == PCI_VENDOR_EXAR
            && matches!(
                pci_product(pa.id),
                PCI_PRODUCT_EXAR_XR17V352 | PCI_PRODUCT_EXAR_XR17V354
            );
        let exar = exar.then(|| {
            let int0 = match first {
                Bar::Mapped(all) => all.part(UART_EXAR_INT0, 1),
                _ => None,
            };
            Exar {
                int0: Mutexed::new(IPL_TTY, int0),
                handlers: places(EXAR_PORTS, |_| OnceStatic::new()),
            }
        });
        let card = Self {
            pc: pa.pc,
            ih,
            exar,
            slots: Mutexed::new(IPL_NONE, places(nports, |_| Slot::default())),
        };
        match MArc::new(M_DEVBUF, M_WAITOK, card) {
            Some(card) => card,
            None => kpanic(format_args!("puc: malloc(M_WAITOK) failed")),
        }
    }
}

/// `puc_pci_attach`.
fn puc_pci_attach(dev: &DevRef, sc: &PucSoftc, pa: &PciArgs) {
    let Some(desc) = puc_find_description(identity(pa)) else {
        printf(format_args!(": not configured\n"));
        return;
    };
    puc_print_ports(desc);

    let bars = map_bars(dev, pa);

    // Map interrupt.
    let Some(ih) = pa.pc.intr_map(pa) else {
        printf(format_args!("{}: couldn't map interrupt\n", dev.xname()));
        return;
    };
    let card = Puc::new(pa, ih, desc.ports.len(), &bars[0]);
    let _ = sc.0.set(card.clone());

    puc_common_attach(dev, &card, desc, &bars);
}

/// `puc_common_attach`: configure each port.
fn puc_common_attach(
    dev: &DevRef,
    card: &MArc<Puc>,
    desc: &PucDeviceDescription,
    bars: &[Bar; PUC_NBARS],
) {
    for (i, port) in desc.ports.iter().enumerate() {
        let regs = match port_regs(bars, *port) {
            Ok(regs) => regs,
            Err(NoRegs::Unmapped) => {
                printf(format_args!(
                    "{}: {} port uses unmapped BAR ({:#x})\n",
                    dev.xname(),
                    port.kind.name(),
                    port.bar
                ));
                continue;
            }
            Err(NoRegs::Outside) => {
                printf(format_args!(
                    "{}: couldn't get subregion for port {i}\n",
                    dev.xname()
                ));
                continue;
            }
        };
        let aux = PucArgs {
            port: i,
            kind: port.kind,
            regs,
            card: card.clone(),
        };
        let child = config_found_sm(
            dev,
            &Aux::Typed(&aux),
            Some(&puc_print),
            Some(&puc_submatch),
        );
        if let Some(s) = card.slots.lock().get_mut(i) {
            s.dev = child;
        }
    }
}

/// `puc_print`: the port, after its driver's name or for who finds none for it.
fn puc_print(aux: &Aux<'_>, pnp: Option<&[u8]>) -> i32 {
    if let Some(paa) = aux.downcast_ref::<PucArgs>() {
        if let Some(pnp) = pnp {
            printf(format_args!("{} at {}", paa.kind.name(), Str(pnp)));
        }
        printf(format_args!(" port {}", paa.port));
    }
    UNCONF
}

/// `puc_submatch`: a row that names a port is that one's alone.
fn puc_submatch(parent: Option<&DevRef>, m: &Match, aux: &Aux<'_>) -> i32 {
    let Some(paa) = aux.downcast_ref::<PucArgs>() else {
        return 0;
    };
    let row = m.row();
    let asked = row.loc(PUCCF_PORT).unwrap_or(-1);
    if asked != -1 && usize::try_from(asked) != Ok(paa.port) {
        return 0;
    }
    row.driver().probe(parent, m, aux)
}

/// `puc_pci_detach`: the ports from the last, each one's driver and then its interrupt, and the
/// registers. A driver that refuses ends it, and keeps what it has.
fn puc_pci_detach(sc: &PucSoftc, flags: i32) -> Result<(), Errno> {
    let Some(card) = sc.0.get() else {
        return Ok(());
    };
    let nports = card.slots.lock().len();
    for i in (0..nports).rev() {
        let child = card.slots.lock().get(i).and_then(|s| s.dev.clone());
        if let Some(child) = child {
            config_detach(child, flags)?;
        }
        let gone = card.slots.lock().get_mut(i).map(mem::take);
        if let Some(ih) = gone.and_then(|s| s.ih) {
            card.pc.intr_disestablish(ih);
        }
    }
    let int0 = card.exar.as_ref().and_then(|x| x.int0.lock().take());
    drop(int0);
    Ok(())
}

/// `puc_pci_xr17v35x_intr`: an Exar's interrupt, for every port that asked for it.
fn puc_pci_xr17v35x_intr(arg: &AnyArc, irq: &InIrq) -> i32 {
    if let Some(x) = arg.downcast_ref::<Puc>().and_then(|c| c.exar.as_ref()) {
        // Without the register each port is asked, and knows its own.
        let ports = x.int0.lock().as_ref().map_or(!0u8, |r| r.read_at(0));
        for (i, h) in x.handlers.iter().enumerate() {
            if ports & (1 << i) != 0
                && let Some((func, arg)) = h.get()
            {
                let _ = func(arg, irq);
            }
        }
    }
    1
}

impl Driver for PucPci {
    const NAME: &'static [u8] = b"puc";
    const CLASS: Devclass = DV_DULL;
    type Bus = Pci;
    type Softc = PucSoftc;

    fn units() -> &'static UnitTable {
        &PUC_UNITS
    }
    fn softc(_id: &Ident<'_>) -> PucSoftc {
        PucSoftc(OnceStatic::new())
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, pa: &PciArgs) -> i32 {
        puc_pci_match(pa).into()
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &PucSoftc, pa: &PciArgs) {
        puc_pci_attach(dev, sc, pa);
    }
    fn detach(_dev: &DevRef, sc: &PucSoftc, flags: i32) -> Result<(), Errno> {
        puc_pci_detach(sc, flags)
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // A card on a PCI bus of the tests, its serial ports com.rs's model of a UART at the machine's
    // I/O ports and its parallel port the bare ports; com(4) and lpt(4) are the real ones, and the
    // interrupt controller keeps what it is given and runs it when the test says.

    use std::boxed::Box;
    use std::cell::RefCell;
    use std::format;
    use std::rc::Rc;
    use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
    use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
    use std::vec::Vec;

    use hal::cpu::intr::splraise;
    use hal::dev::pio::{peek, poke, port_test_device, port_test_reset};
    use sysdefs::base::types::makedev;
    use sysdefs::file::fcntl::FNONBLOCK;

    use super::*;
    use crate::dev::autoconf::tests::{add_row, row_loc, setup_root};
    use crate::dev::autoconf::{TREE, config_rootfound};
    use crate::dev::conf::CharDevice;
    use crate::dev::device::{FSTATE_NOTFOUND, FSTATE_STAR};
    use crate::dev::ic::com::Uart;
    use crate::dev::ic::com::testuart::{Model, OnPorts};
    use crate::dev::ic::com_tty::{COM_UNITS, comopen};
    use crate::dev::ic::comreg::COM_NPORTS;
    use crate::dev::ic::lpt::{LPT_NOINTR, LPT_UNITS, LptDev};
    use crate::dev::ic::lptreg::{
        LPC_NINIT, LPC_SELECT, LPS_NACK, LPS_NBSY, LPS_NERR, LPS_SELECT, lpt_control, lpt_data,
        lpt_status,
    };
    use crate::dev::intr::BarrierWait;
    use crate::dev::machine::intr::{IcCookie, IcDesc, InterruptController, test_register};
    use crate::dev::pci::pcidevs::*;
    use crate::dev::pci::pcireg::{PCI_MAPREG_TYPE_MEM, pci_id_code};
    use crate::dev::pci::pcivar::{FakeChipset, PciChipset, PciSpace, fake_bus};
    use crate::dev::pio::{map, pio_test_reset};
    use crate::dev::puc::com_puc::ComPuc;
    use crate::dev::puc::lpt_puc::LptPuc;
    use crate::dev::subregion::tests::unmapped;
    use crate::file::event::tests::{Kg, setup};
    use crate::file::uio::{Uio, UioMove};
    use crate::testutil::{self, printf_count_here};
    use sysdefs::file::uio::Iovec;

    static COM: Typed<ComPuc<Kg>> = Typed::NEW;
    static LPT: Typed<LptPuc<Kg>> = Typed::NEW;
    static STUBBORN: Typed<Stubborn> = Typed::NEW;

    /// A controller that says no when `full`.
    struct RecIc {
        /// What was established, by its cookie.
        have: Mutex<Vec<Option<(IntrHandler, &'static str, i32)>>>,
        /// The cookies given back, in order.
        gone: Mutex<Vec<usize>>,
        full: AtomicBool,
    }

    fn held<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
        m.lock().unwrap_or_else(PoisonError::into_inner)
    }

    impl InterruptController for RecIc {
        fn establish(
            &self,
            _cell: &[u32],
            level: i32,
            _cpu: Option<usize>,
            h: IntrHandler,
            name: &'static str,
        ) -> Option<IcCookie> {
            if self.full.load(Ordering::Relaxed) {
                return None;
            }
            let mut v = held(&self.have);
            v.push(Some((h, name, level)));
            Some(IcCookie::Word(v.len() - 1))
        }
        fn disestablish(&self, ih: IcCookie) {
            let IcCookie::Word(i) = ih else {
                panic!("not a cookie of ours");
            };
            let was = held(&self.have)[i].take();
            assert!(was.is_some(), "{i} given back twice");
            held(&self.gone).push(i);
        }
        fn barrier(&self, _ih: IcCookie) -> BarrierWait {
            BarrierWait::Nothing
        }
    }

    impl RecIc {
        /// Handler `i`, as the controller runs it.
        fn fire(&self, i: usize) -> i32 {
            let (func, arg) = match &held(&self.have)[i] {
                Some((IntrHandler::Shared(func, arg), ..)) => (*func, arg.clone()),
                _ => panic!("no handler {i}"),
            };
            let _s = splraise(IPL_TTY);
            func(&arg, &InIrq::host())
        }

        /// The names and the levels of those there are.
        fn names(&self) -> Vec<(&'static str, i32)> {
            let have = held(&self.have);
            have.iter().flatten().map(|(_, n, l)| (*n, *l)).collect()
        }
    }

    /// The machine, for one test.
    struct Machine {
        ic: &'static RecIc,
        fake: FakeChipset,
        _mem: MutexGuard<'static, ()>,
        _wheel: MutexGuard<'static, ()>,
    }

    /// One whose rows are `com* at puc?` and `lpt* at puc?`, as GENERIC's.
    fn machine() -> Machine {
        let m = bare();
        add_row(row_loc(&COM, &[0], &[-1], 4, FSTATE_STAR, 4));
        add_row(row_loc(&LPT, &[0], &[-1], 1, FSTATE_STAR, 1));
        m
    }

    fn bare() -> Machine {
        let wheel = held(&crate::time::timeout::tests::LOCK);
        let mem = setup_root(&PUC);
        testutil::pages_install_held(&mem, 4 << 20);
        testutil::kernel_maps_install();
        hal::cpu::intr::init_smask();
        pio_test_reset();
        port_test_reset();
        for units in [&PUC_UNITS, &COM_UNITS, &LPT_UNITS, &STUBBORN_UNITS] {
            units.forget(&mut TREE.lock());
        }
        let ic: &'static RecIc = Box::leak(Box::new(RecIc {
            have: Mutex::default(),
            gone: Mutex::default(),
            full: AtomicBool::new(false),
        }));
        let mut fake = FakeChipset::new();
        fake.io_ports = true;
        fake.ic = Some(test_register(IcDesc {
            node: 0,
            gic_its_id: 0,
            ops: ic,
        }));
        Machine {
            ic,
            fake,
            _mem: mem,
            _wheel: wheel,
        }
    }

    /// A card's base address: which, how much, of what type and where.
    type FakeBar = (usize, u64, u32, u64);

    impl Machine {
        /// The card `id` in slot 3 with `bars`, and the function's arguments.
        fn card(self, id: [u32; 4], bars: &[FakeBar]) -> (&'static RecIc, PciArgs, Held) {
            let Self {
                ic,
                mut fake,
                _mem,
                _wheel,
            } = self;
            let code = pci_id_code(id[0], id[1]);
            let f = fake.add(0, 3, 0, code, 0x0700_0200);
            f.regs[11] = pci_id_code(id[2], id[3]);
            for &(i, size, type_, base) in bars {
                f.bar(i, size, type_, base);
            }
            let pc = fake.leak();
            let mut pa = PciArgs::new(&fake_bus(pc), 3, 0, pc.make_tag(0, 3, 0));
            pa.id = code;
            pa.intrpin = 1;
            (ic, pa, Held { _mem, _wheel })
        }
    }

    /// The machine's locks, which outlive the card.
    struct Held {
        _mem: MutexGuard<'static, ()>,
        _wheel: MutexGuard<'static, ()>,
    }

    /// A PC's UART at the port `base`.
    fn uart(base: u16, kind: Uart, depth: usize) -> Arc<Model> {
        let uart = Model::new(kind, depth);
        let at = OnPorts {
            base,
            uart: uart.clone(),
        };
        port_test_device(base..base + COM_NPORTS as u16, Rc::new(RefCell::new(at)));
        uart
    }

    /// `puc0` over `pa`.
    fn attach(pa: &PciArgs) -> DevRef {
        config_rootfound(b"puc", &Aux::Typed(pa)).expect("puc0")
    }

    /// Whether the `len` ports at `base` are nobody's.
    fn free(base: u64, len: usize) -> bool {
        map::<Untyped>(base, len)
            .map(crate::dev::pio::unmap)
            .is_ok()
    }

    const IO: u32 = PCI_MAPREG_TYPE_IO;
    /// Two serial ports and a parallel one, each with its base address.
    const NM9835: [u32; 4] = [PCI_VENDOR_NETMOS, PCI_PRODUCT_NETMOS_NM9835, 0x1000, 0x0012];
    const NM9835_BARS: [FakeBar; 3] = [(0, 8, IO, 0xd000), (1, 8, IO, 0xd100), (2, 8, IO, 0xd200)];

    #[test]
    fn a_card_is_the_first_of_the_table_that_it_matches() {
        use PortKind::*;
        for (id, freq, ports) in [
            (
                [PCI_VENDOR_REDHAT, PCI_PRODUCT_REDHAT_SERIAL, 0x1af4, 0x1100],
                1_843_200,
                &[(Com, 0x10, 0)][..],
            ),
            // The last bit of the product, or the last two, are any.
            (
                [PCI_VENDOR_LAVA, PCI_PRODUCT_LAVA_QUATTRO_AB2 | 1, 7, 7],
                1_843_200,
                &[(Com, 0x10, 0), (Com, 0x14, 0)],
            ),
            (
                [PCI_VENDOR_LAVA, PCI_PRODUCT_LAVA_LAVAPORT_2 | 3, 7, 7],
                7_372_800,
                &[(ComMul4, 0x10, 0)],
            ),
            (
                [PCI_VENDOR_OXFORD, PCI_PRODUCT_OXFORD_VSCOM_PCI110L, 1, 2],
                14_745_600,
                &[(ComMul8, 0x14, 0), (Lpt, 0x1c, 0)],
            ),
            (
                [PCI_VENDOR_OXFORD2, PCI_PRODUCT_OXFORD2_EXSYS_EX41092, 0, 9],
                18_432_000,
                &[(ComMul10, 0x10, 0)],
            ),
            (
                [PCI_VENDOR_DELL, PCI_PRODUCT_DELL_DRAC_3_VUART, 0, 0],
                235_929_600,
                &[(ComMul128, 0x14, 0)],
            ),
            (
                [PCI_VENDOR_EXAR, PCI_PRODUCT_EXAR_XR17V352, 0, 0],
                125_000_000,
                &[(ComXr17V35X, 0x10, 0), (ComXr17V35X, 0x10, 0x400)],
            ),
            // One chip, whose subsystem says which card: that one's record comes before the chip's.
            (
                [PCI_VENDOR_NETMOS, PCI_PRODUCT_NETMOS_NM9835, 0x1000, 1],
                1_843_200,
                &[(Com, 0x10, 0)],
            ),
            (
                NM9835,
                1_843_200,
                &[(Com, 0x10, 0), (Com, 0x14, 0), (Lpt, 0x18, 0)],
            ),
        ] {
            let id = id.map(|v| u16::try_from(v).expect("16 bits"));
            let d = puc_find_description(id).expect("a card");
            let got: Vec<_> = d.ports.iter().map(|p| (p.kind, p.bar, p.offset)).collect();
            assert_eq!(got, ports, "{id:x?}");
            assert_eq!(d.ports[0].kind.freq(), freq, "{id:x?}");
        }
        // A vendor's other product, a product's other vendor, nobody.
        let redhat = PCI_VENDOR_REDHAT as u16;
        for id in [[redhat, 1, 0, 0], [0x1af4, 2, 0, 0], [0xffff; 4], [0; 4]] {
            assert!(puc_find_description(id).is_none(), "{id:x?}");
        }
    }

    #[test]
    fn a_bridge_is_no_card() {
        let (_ic, pa, _held) = bare().card(NM9835, &[]);
        assert!(puc_pci_match(&pa));
        // A function of type 1, in a device of many functions or of one.
        for (bhlc, is) in [
            (0x0001_0000, false),
            (0x0081_0000, false),
            (0x0080_0000, true),
        ] {
            pa.pc.conf_write(pa.tag, PCI_BHLC_REG, bhlc);
            assert_eq!(puc_pci_match(&pa), is, "{bhlc:#x}");
        }
    }

    #[test]
    fn a_cards_ports_attach_and_go_with_it() {
        let m = machine();
        let first = uart(0xd000, Uart::Ns16550A, 16);
        let _second = uart(0xd100, Uart::Ns16450, 1);
        let (ic, pa, _held) = m.card(NM9835, &NM9835_BARS);
        let p = setup(6401);
        let puc = attach(&pa);
        for line in [
            ": ports: 15 com, 1 lpt\n",
            "com4 at puc0 port 0 irq 1: ns16550a, 16 byte fifo\n",
            "com5 at puc0 port 1 irq 1: ns16450, no fifo\n",
            "lpt1 at puc0 port 2 irq 1\n",
        ] {
            assert_eq!(printf_count_here(line), 1, "{line}");
        }
        let names = [("com4", IPL_TTY), ("com5", IPL_TTY), ("lpt1", IPL_TTY)];
        assert_eq!(ic.names(), names);
        for (base, port) in [(0xd000, "com4"), (0xd100, "com5"), (0xd200, "lpt1")] {
            assert!(!free(base, 1), "{port}");
        }

        // A character of the first port's reaches the line by the card's interrupt.
        assert_eq!(comopen::<Kg>(makedev(8, 4), FNONBLOCK, p), Ok(()));
        first.state().wire.clear();
        first.receive(b"k", 0);
        assert!(first.interrupts());
        assert_eq!(ic.fire(0), 1);
        assert_eq!(first.state().wire, b"k", "its echo");
        // And that it went out, by another.
        assert_eq!(ic.fire(0), 1);
        assert!(!first.interrupts());
        assert_eq!(ic.fire(1), 0, "the second has nothing");

        assert_eq!(config_detach(puc, 0), Ok(()));
        assert_eq!(*held(&ic.gone), [2, 1, 0], "from the last port");
        for (_, size, _, base) in NM9835_BARS {
            assert!(free(base, size as usize), "{base:#x}");
        }
        assert_eq!(
            comopen::<Kg>(makedev(8, 4), FNONBLOCK, p),
            Err(Errno::ENXIO)
        );
    }

    #[test]
    fn a_port_behind_memory_works_and_goes_with_its_card() {
        /// What the card decodes.
        #[repr(C, align(4096))]
        struct Page([AtomicU8; 4096]);
        const BUS: u64 = 0xfebd_0000;
        let mut m = machine();
        let page: &'static Page = Box::leak(Box::new(Page([const { AtomicU8::new(0) }; 4096])));
        let at = page.0.as_ptr().expose_provenance() as u64;
        m.fake.ranges.push((PciSpace::Mem, BUS, at, 4096));
        let reg = |r: usize| page.0[r].load(Ordering::Relaxed);
        // The printer is there, and always ready.
        page.0[lpt_status].store(
            LPS_SELECT | LPS_NERR | LPS_NBSY | LPS_NACK,
            Ordering::Relaxed,
        );
        let id = [PCI_VENDOR_NETMOS, PCI_PRODUCT_NETMOS_NM9805, 0, 0];
        let (ic, pa, _held) = m.card(id, &[(0, 4096, PCI_MAPREG_TYPE_MEM, BUS)]);
        let p = setup(6404);
        unmapped();
        let puc = attach(&pa);
        assert_eq!(printf_count_here("lpt1 at puc0 port 0 irq 1\n"), 1);
        assert_eq!(ic.names(), [("lpt1", IPL_TTY)]);
        assert_eq!(reg(lpt_control), LPC_NINIT);

        // /dev/lpa1: the program sends the bytes itself.
        let lpa1 = makedev(16, 1 | u32::from(LPT_NOINTR));
        let lpt = LptDev::<Kg>::NEW;
        assert_eq!(lpt.open(lpa1, 0, 0, p), Ok(()));
        let mut iov = [Iovec::default()];
        let mut uio = Uio::<Kg>::kernel_write(&mut iov, b"mem", None);
        testutil::set_copy_kernel(true);
        let r = lpt.write(lpa1, &mut uio, 0);
        testutil::set_copy_kernel(false);
        assert_eq!((r, uio.resid()), (Ok(()), 0));
        assert_eq!(reg(lpt_data), b'm', "the last of them");
        assert_eq!(reg(lpt_control), LPC_SELECT | LPC_NINIT);
        assert_eq!(lpt.close(lpa1, 0, 0, Some(p)), Ok(()));

        assert_eq!(unmapped(), 0);
        assert_eq!(config_detach(puc, 0), Ok(()));
        assert_eq!(unmapped(), 1);
        assert_eq!(*held(&ic.gone), [0]);
        assert_eq!(lpt.open(lpa1, 0, 0, p), Err(Errno::ENXIO));
    }

    #[test]
    fn a_port_without_registers_is_left_out() {
        // (the card, its base addresses, what it says, whose interrupts there are)
        let serial4 = [PCI_VENDOR_REDHAT, PCI_PRODUCT_REDHAT_SERIAL4, 0, 0];
        for (id, bars, says, names) in [
            (
                NM9835,
                &[NM9835_BARS[0], NM9835_BARS[2]][..],
                "puc0: com port uses unmapped BAR (0x14)\n",
                &["com4", "lpt1"][..],
            ),
            // Two of the four ports fit.
            (
                serial4,
                &[(0, 16, IO, 0xd000)],
                "puc0: couldn't get subregion for port 2\n\
                 puc0: couldn't get subregion for port 3\n",
                &["com4", "com5"],
            ),
            // The upper half of an address is not one.
            (
                serial4,
                &[(0, 0x1000, PCI_MAPREG_MEM_TYPE_64BIT, 0xfebd_0000)],
                "puc0: couldn't map BAR at offset 0x10\n\
                 puc0: com port uses unmapped BAR (0x10)\n",
                &[],
            ),
        ] {
            let m = machine();
            let _uarts = [0xd000, 0xd008].map(|base| uart(base, Uart::Ns16550A, 16));
            let (ic, pa, _held) = m.card(id, bars);
            let before = printf_count_here(says);
            let puc = attach(&pa);
            assert_eq!(printf_count_here(says), before + 1, "{says}");
            let got: Vec<_> = ic.names().into_iter().map(|(n, _)| n).collect();
            assert_eq!(got, names);
            assert_eq!(config_detach(puc, 0), Ok(()));
            assert!(ic.names().is_empty());
        }
        assert_eq!(printf_count_here("BAR at offset 0x14"), 0);
    }

    #[test]
    fn a_card_whose_ports_somebody_has() {
        let m = machine();
        let _first = uart(0xd000, Uart::Ns16550A, 16);
        let theirs = map::<Untyped>(0xd104, 4).expect("free ports");
        let (ic, pa, _held) = m.card(NM9835, &NM9835_BARS);
        let _puc = attach(&pa);
        for says in [
            "puc0: couldn't map BAR at offset 0x14\n",
            "puc0: com port uses unmapped BAR (0x14)\n",
        ] {
            assert_eq!(printf_count_here(says), 1, "{says}");
        }
        assert_eq!(ic.names().len(), 2);
        crate::dev::pio::unmap(theirs);
    }

    #[test]
    fn a_card_without_an_interrupt_keeps_nothing() {
        // The function has no pin.
        let (_ic, mut pa, held_) = machine().card(NM9835, &NM9835_BARS);
        pa.intrpin = 0;
        let puc = attach(&pa);
        assert_eq!(printf_count_here("puc0: couldn't map interrupt\n"), 1);
        assert!(free(0xd000, 8) && free(0xd100, 8) && free(0xd200, 8));
        assert_eq!(config_detach(puc, 0), Ok(()));
        drop(held_);

        // The controller has none to give: each port says so, and is none.
        let m = machine();
        let _uarts = [0xd000, 0xd100].map(|base| uart(base, Uart::Ns16550A, 16));
        m.ic.full.store(true, Ordering::Relaxed);
        let (ic, pa, _held) = m.card(NM9835, &NM9835_BARS);
        let p = setup(6402);
        let puc = attach(&pa);
        for port in [
            "com4 at puc0 port 0",
            "com5 at puc0 port 1",
            "lpt1 at puc0 port 2",
        ] {
            let says = format!("{port}: couldn't establish interrupt at irq 1\n");
            assert_eq!(printf_count_here(&says), 1, "{says}");
        }
        assert!(free(0xd000, 8) && free(0xd100, 8) && free(0xd200, 8));
        let open = comopen::<Kg>(makedev(8, 4), FNONBLOCK, p);
        assert_eq!(open, Err(Errno::ENXIO));
        assert_eq!(config_detach(puc, 0), Ok(()));
        assert!(held(&ic.gone).is_empty());
    }

    #[test]
    fn a_row_that_names_a_port_is_that_ones() {
        let m = bare();
        add_row(row_loc(&COM, &[0], &[1], 7, FSTATE_NOTFOUND, 0));
        let _uarts = [0xd000, 0xd008].map(|base| uart(base, Uart::Ns16550A, 16));
        let serial2 = [PCI_VENDOR_REDHAT, PCI_PRODUCT_REDHAT_SERIAL2, 0, 0];
        let (ic, pa, _held) = m.card(serial2, &[(0, 16, IO, 0xd000)]);
        let _puc = attach(&pa);
        assert_eq!(printf_count_here(": ports: 16 com\n"), 1);
        assert_eq!(printf_count_here("com at puc0 port 0 not configured\n"), 1);
        assert_eq!(printf_count_here("com7 at puc0 port 1 irq 1: "), 1);
        assert_eq!(ic.names(), [("com7", IPL_TTY)]);
    }

    #[test]
    fn an_exars_interrupt_says_whose_it_is() {
        const INT0: u16 = 0x4000 + UART_EXAR_INT0 as u16;
        let m = machine();
        let uarts: Vec<_> = (0..4)
            .map(|i| uart(0x4000 + 0x400 * i, Uart::Xr17V35X, 256))
            .collect();
        let exar = [PCI_VENDOR_EXAR, PCI_PRODUCT_EXAR_XR17V354, 0, 0];
        let (ic, pa, _held) = m.card(exar, &[(0, 0x1000, IO, 0x4000)]);
        let p = setup(6403);
        let puc = attach(&pa);
        assert_eq!(printf_count_here("com7 at puc0 port 3 irq 1: xr17v35x"), 1);
        // One for the four of them.
        assert_eq!(ic.names(), [("com4", IPL_TTY)]);

        for unit in [5, 6] {
            assert_eq!(comopen::<Kg>(makedev(8, unit), FNONBLOCK, p), Ok(()));
            let uart = &uarts[unit as usize - 4];
            uart.state().wire.clear();
            uart.receive(b"k", 0);
        }
        // Whether each has given its character, which the line echoes.
        let gave = |i: usize| uarts[i].state().wire == b"k";
        // Only the ports that the card names are asked.
        for (ports, given) in [
            (0b0000, (false, false)),
            (0b1001, (false, false)),
            (0b0100, (false, true)),
            (0b0010, (true, true)),
        ] {
            poke(INT0, ports);
            assert_eq!(ic.fire(0), 1);
            assert_eq!((gave(1), gave(2)), given, "{ports:#b}");
        }

        assert_eq!(config_detach(puc, 0), Ok(()));
        assert_eq!(*held(&ic.gone), [0]);
        assert!(free(0x4000, 0x1000));
        assert_eq!(peek(INT0), 0b0010, "only read");
    }

    #[test]
    fn an_exars_port_without_the_interrupt_is_told() {
        let m = machine();
        m.ic.full.store(true, Ordering::Relaxed);
        let exar = [PCI_VENDOR_EXAR, PCI_PRODUCT_EXAR_XR17V352, 0, 0];
        let (ic, pa, _held) = m.card(exar, &[(0, 0x1000, IO, 0x4000)]);
        let _puc = attach(&pa);
        for port in ["com4 at puc0 port 0", "com5 at puc0 port 1"] {
            let says = format!("{port}: couldn't establish interrupt at irq 1\n");
            assert_eq!(printf_count_here(&says), 1, "{says}");
        }
        assert!(ic.names().is_empty());
    }

    #[test]
    fn the_consoles_registers_are_the_first_ports() {
        let bars = [
            Bar::Console(Place::at(0xd000)),
            Bar::Unmapped,
            Bar::Unmapped,
            Bar::Unmapped,
            Bar::Unmapped,
            Bar::Unmapped,
        ];
        let port = |kind, bar, offset| PucPort { kind, bar, offset };
        let console = port_regs(&bars, port(PortKind::ComMul4, 0x10, 0));
        assert!(matches!(console, Ok(PucRegs::Console(p)) if p.addr == 0xd000));
        for (port, want) in [
            (port(PortKind::Com, 0x10, 8), NoRegs::Outside),
            (port(PortKind::Lpt, 0x10, 0), NoRegs::Outside),
            (port(PortKind::Com, 0x14, 0), NoRegs::Unmapped),
            // No base address register.
            (port(PortKind::Com, 0x28, 0), NoRegs::Unmapped),
        ] {
            assert_eq!(port_regs(&bars, port).err(), Some(want), "{port:?}");
        }
    }

    /// A port's driver that does not let go while [`BUSY`].
    struct Stubborn;
    static STUBBORN_UNITS: UnitTable = UnitTable::new();
    static BUSY: AtomicBool = AtomicBool::new(false);
    struct StubbornSoftc;

    fn stubborn_intr(_arg: &AnyArc, _irq: &InIrq) -> i32 {
        7
    }

    impl Driver for Stubborn {
        const NAME: &'static [u8] = b"stub";
        const CLASS: Devclass = DV_DULL;
        type Bus = PucBus;
        type Softc = StubbornSoftc;

        fn units() -> &'static UnitTable {
            &STUBBORN_UNITS
        }
        fn softc(_id: &Ident<'_>) -> StubbornSoftc {
            StubbornSoftc
        }
        fn probe(_parent: Option<&DevRef>, _m: &Match, _aa: &PucArgs) -> i32 {
            1
        }
        fn attach(_p: Option<&DevRef>, dev: &DevRef, _sc: &StubbornSoftc, aa: &PucArgs) {
            let arg = dev.softc().clone();
            assert!(aa.intr_establish(IPL_TTY, stubborn_intr, arg, "stub"));
            printf(format_args!("\n"));
        }
        fn detach(dev: &DevRef, _sc: &StubbornSoftc, _flags: i32) -> Result<(), Errno> {
            if dev.unit() == 1 && BUSY.load(Ordering::Relaxed) {
                return Err(Errno::EBUSY);
            }
            Ok(())
        }
    }

    #[test]
    fn a_port_that_does_not_let_go_keeps_its_interrupt() {
        let m = bare();
        add_row(row_loc(&STUBBORN, &[0], &[-1], 0, FSTATE_STAR, 0));
        let (ic, pa, _held) = m.card(NM9835, &NM9835_BARS);
        let puc = attach(&pa);
        assert_eq!(ic.names().len(), 3);

        BUSY.store(true, Ordering::Relaxed);
        assert_eq!(config_detach(puc.clone(), 0), Err(Errno::EBUSY));
        assert_eq!(*held(&ic.gone), [2], "the last was gone by then");
        assert_eq!((ic.fire(0), ic.fire(1)), (7, 7));

        // The next time goes on from there.
        BUSY.store(false, Ordering::Relaxed);
        assert_eq!(config_detach(puc, 0), Ok(()));
        assert_eq!(*held(&ic.gone), [2, 1, 0]);
    }
}
/* </TESTS> */

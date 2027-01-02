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
 * Copyright (c) 1996 Christopher G. Demetriou.  All rights reserved.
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
//! mainbus(4), the root of amd64's devices: what is found without a bus that says it, in the C's
//! order.
//!
//! Upstream: sys/arch/amd64/amd64/mainbus.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/mainbus.rs@e8249449d905
//!
//! ## Deviations
//! - Of the children, bios0, the boot CPU, the PCI buses, isa0 and efifb0 attach. ipmi0 is a visible
//!   gap where the C has it, which names its step (N10.6.13).
//! - `efifb_cnremap`, the first thing that the C does here, has nothing to do: the console's mapping of
//!   the screen is good until efifb0 attaches (`kernel::dev::amd64::efifb`).
//! - `setperf_setup` and `mp_setperf_init` (the processors' speeds), pvbus0 and vmm0 are not of N10:
//!   one line says it.
//!
//! ## Redesign
//! - A [`Driver`] at the tree's [`Root`], as arm64's.
//! - `union mainbus_attach_args` is [`MainbusArgs`], a child by its kind: what the C tells by the name
//!   in the union's first word is its variant, and the arguments that only that child has are in it.

use core::sync::atomic::Ordering;

use crate::base::amd64::machdep::bios_efiinfo;
use crate::base::prf::{Str, printf, unported};
use crate::dev::acpi::acpi::ACPI_HASPCI;
use crate::dev::amd64::acpipci::{acpipci_attach_busses, pci_found};
use crate::dev::amd64::cpu::{CpuArgs, Role, primary_is_present, replacemds};
use crate::dev::amd64::efifb::efifb_cb_found;
use crate::dev::amd64::ioapic::ApicArgs;
use crate::dev::amd64::isa_machdep::{ISA_CHIPSET, isa_has_been_seen};
use crate::dev::amd64::pci_machdep::{PCI, PCI_BUS_DMA_TAG, pci_init_extents};
use crate::dev::autoconf::{config_found, device_mainbus};
use crate::dev::device::{
    Aux, Bus, CD_COCOVM, DV_DULL, DevRef, Devclass, Driver, Ident, Match, Root, Typed, UNCONF,
    UnitTable,
};
use crate::dev::isa::isa::IsaBusArgs;
use crate::dev::pci::pci::PCI_NDOMAINS;
use crate::dev::pci::pcivar::{PciBusArgs, Pcitag};

/// `union mainbus_attach_args`: what mainbus offers its drivers.
pub enum MainbusArgs {
    /// `mba_bios`: the firmware.
    Bios,
    /// `mba_caa`: a processor.
    Cpu(CpuArgs),
    /// `mba_aaa`: an I/O APIC.
    Ioapic(ApicArgs),
    /// `mba_eaa`: the firmware's screen (`struct efifb_attach_args`, which has only its name).
    Efifb,
}

impl MainbusArgs {
    /// `mba_busname`.
    fn busname(&self) -> &'static [u8] {
        match self {
            Self::Bios => b"bios",
            Self::Cpu(_) => b"cpu",
            Self::Ioapic(_) => b"ioapic",
            Self::Efifb => b"efifb",
        }
    }
}

/// mainbus, as its children's bus.
pub struct MainbusBus;

impl Bus for MainbusBus {
    type Args = MainbusArgs;
    const MISS: &'static str = "not at mainbus";
}

/// `mainbus_ca` with `mainbus_cd`'s constants (mainbus.c:81-87).
pub struct MainbusDriver;

/// The driver `cfdata[]`'s `mainbus0 at root` row names.
pub static MAINBUS: Typed<MainbusDriver> = Typed::NEW;

/// `mainbus_cd`'s `cd_devs`.
static MAINBUS_UNITS: UnitTable = UnitTable::new();

impl Driver for MainbusDriver {
    const NAME: &'static [u8] = b"mainbus";
    const CLASS: Devclass = DV_DULL;
    const MODE: i32 = CD_COCOVM;
    type Bus = Root;
    type Softc = ();

    fn units() -> &'static UnitTable {
        &MAINBUS_UNITS
    }
    fn softc(_id: &Ident<'_>) {}
    /// `mainbus_match`: always succeeds (mainbus.c:138).
    fn probe(_parent: Option<&DevRef>, _m: &Match, _args: &()) -> i32 {
        1
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, _sc: &(), _args: &()) {
        mainbus_attach(dev);
    }
}

/// `mainbus_attach`: the children, in the C's order.
fn mainbus_attach(dev: &DevRef) {
    printf(format_args!("\n"));

    found(dev, &MainbusArgs::Bios);
    let _ = unported!("amd64 gap N10.6.13: ipmi0 at mainbus0");
    cpu_attach_primary(dev);
    // All CPUs are attached, handle MDS
    replacemds();
    let _ = unported!("setperf_setup, mp_setperf_init and pvbus0 at mainbus0");
    pci_attach(dev);
    isa_attach(dev);
    let _ = unported!("vmm0 at mainbus0");
    efifb_attach(dev);
    hal::cpu::codepatch::disable();
}

/// `config_found(self, &mba, mainbus_print)`.
fn found(dev: &DevRef, args: &MainbusArgs) {
    let print = |_: &Aux<'_>, pnp: Option<&[u8]>| mainbus_print(args.busname(), pnp);
    let _ = config_found(dev, &Aux::Typed(args), Some(&print));
}

/// `efifb0 at mainbus0`: the screen of a machine whose firmware is EFI, or coreboot's.
fn efifb_attach(dev: &DevRef) {
    if bios_efiinfo().is_some() || efifb_cb_found() {
        found(dev, &MainbusArgs::Efifb);
    }
}

/// `mainbus_efifb_reattach`: efifb0 once more, for a display driver that gives the screen back.
pub fn mainbus_efifb_reattach() {
    if let Some(mainbus) = device_mainbus() {
        efifb_attach(&mainbus);
    }
}

/// The boot CPU, unless acpi0 has attached it (`CPUF_PRESENT`).
fn cpu_attach_primary(dev: &DevRef) {
    if !primary_is_present() {
        let args = CpuArgs {
            role: Role::Single,
            apicid: 0,
        };
        attach_cpu(dev, args);
    }
}

/// `config_found(mainbus, &caa, mainbus_print)`: a processor that a table of the firmware lists, at
/// `mainbus`; and the one of a machine without any.
pub fn attach_cpu(mainbus: &DevRef, args: CpuArgs) {
    found(mainbus, &MainbusArgs::Cpu(args));
}

/// `config_found(mainbus, &aaa, acpimadt_print)`: an I/O APIC of the firmware's table, at `mainbus`.
pub fn attach_ioapic(mainbus: &DevRef, args: ApicArgs) {
    found(mainbus, &MainbusArgs::Ioapic(args));
}

/// The PCI busses that ACPI lists, or else bus 0.
fn pci_attach(dev: &DevRef) {
    if ACPI_HASPCI.load(Ordering::Relaxed) != 0 {
        acpipci_attach_busses(dev);
        return;
    }
    let ex = pci_init_extents();
    let pba = PciBusArgs {
        busname: b"pci",
        dmat: Some(&PCI_BUS_DMA_TAG),
        pc: &PCI,
        flags: 0,
        ioex: ex.io,
        memex: ex.mem.clone(),
        pmemex: ex.mem,
        busex: ex.bus,
        domain: PCI_NDOMAINS.fetch_add(1, Ordering::Relaxed),
        bus: 0,
        bridge: None,
        intrswiz: 0,
        intrtag: Pcitag(0),
    };
    pci_found(dev, &pba);
}

/// `isa0 at mainbus0`: the ISA bus of a machine on which no bridge has attached one
/// (`isa_has_been_seen`).
fn isa_attach(dev: &DevRef) {
    if isa_has_been_seen() {
        return;
    }
    let args = IsaBusArgs {
        chipset: &ISA_CHIPSET,
    };
    let print = |_: &Aux<'_>, pnp: Option<&[u8]>| mainbus_print(b"isa", pnp);
    let _ = config_found(dev, &Aux::Typed(&args), Some(&print));
}

/// `mainbus_print`: names a child that no driver took.
fn mainbus_print(busname: &[u8], pnp: Option<&[u8]>) -> i32 {
    if let Some(pnp) = pnp {
        printf(format_args!("{} at {}", Str(busname), Str(pnp)));
    }
    UNCONF
}
/* </CODE> */

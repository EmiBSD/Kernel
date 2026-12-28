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
 * Copyright (c) 2005 Thorsten Lockert <tholo@sigmasoft.com>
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
//! amd64's half of acpi(4): what `dev/acpi` asks of the machine by name, and acpi0's attachment at
//! bios0. What it shares with the firmware (the root pointer's search, the global lock) is
//! [`acpi_firmware`](super::acpi_firmware)'s, which the host tests too.
//!
//! Upstream: sys/arch/amd64/amd64/acpi_machdep.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/acpi_machdep.rs@e8249449d905
//!
//! ## Deviations
//! - The interrupts are visible gaps of N10.4.7: the SCI, which `acpi_attach_machdep` says, and
//!   `acpi_intr_establish`; so no event of the hardware's reaches acpi(4) yet.
//! - acpi0's children have no tag for DMA before N10.4.10, which is said.
//! - The trampoline of a machine that wakes, and with it `acpi_sleep_cpu`, `acpi_resume_cpu`,
//!   `sleep_mp` and `resume_mp`, are not ported, as `subr_suspend.c` is not: said at the attach.
//! - Memory that the kernel uses is not mapped for the firmware ([`acpi_pa_ok`]): that is said, and
//!   it is as if there were no room to map it. So a table in memory that the loader's map calls free,
//!   which is the kernel's by now, is refused. Page 0, the BIOS's data, is not the kernel's.
//!
//! ## Redesign
//! - The C's `acpi_intr_establish` answers a `void *`; here a handle or `None`
//!   ([`IntrHandle`]), as on arm64.
//! - `acpi_ca` is [`AcpiBiosDriver`], a [`Driver`] of [`BiosBus`]. The search is made once by the
//!   probe, as in the C, which leaves what it found in the arguments; here it answers through a cell
//!   of theirs. acpi0's softc is made whole by the attach and lives as long as the kernel, as arm64's.

use core::marker::PhantomData;
use core::sync::atomic::Ordering;

use hal::dev::mmio::{Mmio, Untyped};
use hal::mem::malloc::{M_WAITOK, MBox};
use sysdefs::base::types::Paddr;

use super::acpi_firmware;
use super::bios::{BiosArgs, BiosBus, firmware_copy};
use super::cpu;
use super::intr::IntrHandle;
use crate::assert::kpanic;
use crate::base::memmap::{NotFirmware, firmware_pa_used, firmware_range};
use crate::base::prf::{printf, unported};
use crate::base::reboot::{powerbutton_event, set_cpuresetfn};
use crate::dev::acpi::acpi::{ACPI_CD_UNITS, AmlLock, acpi_attach_common, acpi_reset};
use crate::dev::acpi::acpivar::AcpiSoftc;
use crate::dev::acpi::amltypes::NodeId;
use crate::dev::bus_dma::DmaRef;
use crate::dev::device::{
    CD_COCOVM, DV_DULL, DevRef, Devclass, Driver, Ident, M_DEVBUF, Match, UnitTable,
};
use crate::dev::intr::IntrHandler;
pub use crate::dev::pio::PortRange as AcpiPorts;
use crate::proc::ProcGlue;

/// `pwr_action`'s first value (machdep.c:207): the power button powers the machine down.
pub const PWR_ACTION: i32 = 1;

/// Whether tables are taken from a second place, the device tree's: never here.
pub const ACPI_SECTWO: bool = false;

/// Whether the machine routes PCI interrupts by the `_PRT` (acpiprt(4)).
pub const ACPI_PRT: bool = true;

/// `acpi_ca` with `acpi_cd`'s constants (acpi_machdep.c:70): acpi0 at bios0.
pub struct AcpiBiosDriver<G>(PhantomData<fn() -> G>);

impl<G: ProcGlue> Driver for AcpiBiosDriver<G> {
    const NAME: &'static [u8] = b"acpi";
    const CLASS: Devclass = DV_DULL;
    const MODE: i32 = CD_COCOVM;
    type Bus = BiosBus;
    type Softc = ();

    fn units() -> &'static UnitTable {
        &ACPI_CD_UNITS
    }
    fn softc(_id: &Ident<'_>) {}
    /// `acpi_match`: there is a root pointer, whose address the arguments have from now on.
    fn probe(_parent: Option<&DevRef>, _m: &Match, args: &BiosArgs) -> i32 {
        let BiosArgs::Acpi { base } = args;
        let found = acpi_firmware::acpi_probe(base.load(Ordering::Relaxed), firmware_copy);
        base.store(found.unwrap_or(0), Ordering::Relaxed);
        i32::from(found.is_some())
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, _sc: &(), args: &BiosArgs) {
        let BiosArgs::Acpi { base } = args;
        acpi_attach::<G>(dev, base.load(Ordering::Relaxed));
    }
}

/// `acpi_attach(parent, self, aux)`: acpi0's softc, then the common attach from the root pointer at
/// `base`.
fn acpi_attach<G: ProcGlue>(dev: &DevRef, base: u64) {
    // sc_cc_dmat, sc_ci_dmat: pci_bus_dma_tag. Said by acpi_attach_machdep: acpi0's line starts here.
    let sc = AcpiSoftc::new(dev.clone(), None, None, powerbutton_event::<G>);
    let Some(sc) = MBox::new(M_DEVBUF, M_WAITOK, sc) else {
        kpanic(format_args!("acpi_attach: allocation of the softc failed"));
    };
    acpi_attach_common::<G>(MBox::leak(sc), base);
}

/// Whether the `len` bytes at `pa` may be mapped for the firmware's tables or their interpreter: no
/// page of them is the kernel's, and a processor reaches them.
pub fn acpi_pa_ok(pa: u64, len: usize) -> bool {
    match firmware_range(pa, len, firmware_pa_used) {
        Ok(()) => true,
        Err(NotFirmware::Past) => false,
        Err(NotFirmware::Used) => {
            printf(format_args!(
                "acpi0: 0x{pa:x}, 0x{len:x} bytes, is in the kernel's memory\n"
            ));
            false
        }
    }
}

/// [`acpi_pa_ok`] of a device's registers.
pub fn is_device(pa: Paddr, len: usize) -> bool {
    acpi_pa_ok(pa.as_usize() as u64, len)
}

/// `acpi_acquire_glk(lock)`: takes the global lock the firmware shares.
pub fn acpi_acquire_glk(facs: Option<&Mmio<Untyped>>) -> bool {
    acpi_firmware::acquire(facs)
}

/// `acpi_release_glk(lock)`: gives it back; whether the firmware waits for it.
pub fn acpi_release_glk(facs: Option<&Mmio<Untyped>>) -> bool {
    acpi_firmware::release(facs)
}

/// `acpi_attach_machdep(sc)`: the SCI, the reset function, the sleep trampoline.
pub fn acpi_attach_machdep(_sc: &'static AcpiSoftc) {
    let _ = unported!("amd64 gap N10.4.7: acpi0's interrupt, isa_intr_establish(sci_int)");
    let _ = unported!("amd64 gap N10.4.10: the DMA tag of acpi0's children");
    set_cpuresetfn(acpi_reset);
    let _ = unported!("the wakeup trampoline (acpi_wakecode.S)");
}

/// `acpi_intr_establish(irq, flags, level, func, arg, name)`: `h` on global interrupt `irq`.
pub fn acpi_intr_establish(
    _irq: i32,
    _flags: i32,
    _level: i32,
    _h: IntrHandler,
    _name: &'static str,
) -> Option<IntrHandle> {
    kpanic(format_args!("amd64 gap N10.4.7: acpi_intr_establish"))
}

/// `acpi_iommu_device_map(node, dmat)`: `dmat` itself; amd64's ACPI names no IOMMU for a device
/// (acpi_machdep.c:590).
pub fn acpi_iommu_device_map(
    _w: &mut AmlLock,
    _node: NodeId,
    dmat: Option<DmaRef>,
) -> Option<DmaRef> {
    dmat
}

/// `CPU_INFO_FOREACH(cii, ci) if (ci->ci_acpi_proc_id == proc_id)`: whether a CPU has ACPI
/// processor id `proc_id`.
pub fn acpi_proc_id_known(proc_id: i32) -> bool {
    cpu::acpi_proc_id_known(proc_id.cast_unsigned())
}
/* </CODE> */

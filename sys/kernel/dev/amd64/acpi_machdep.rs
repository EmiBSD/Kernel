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
//! amd64's half of acpi(4): what `dev/acpi` asks of the machine by name.
//!
//! Upstream: sys/arch/amd64/amd64/acpi_machdep.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/acpi_machdep.rs@e8249449d905
//!
//! ## Deviations
//! - N10.4.1 has the names the shared code calls. Each one that this boot does not reach is a
//!   `panic(9)` that names its step: the global lock, the attach and the processors' ids
//!   (N10.4.5), the interrupts (N10.4.7). The table mappings, the suspend and the boot's search
//!   for the RSDP are N10.4.5's too.
//!
//! ## Redesign
//! - The C's `acpi_intr_establish` answers a `void *`; here a handle or `None`
//!   ([`IntrHandle`]), as on arm64.

use hal::dev::mmio::{Mmio, Untyped};

use super::intr::IntrHandle;
use crate::assert::kpanic;
use crate::dev::acpi::acpi::AmlLock;
use crate::dev::acpi::acpivar::AcpiSoftc;
use crate::dev::acpi::amltypes::NodeId;
use crate::dev::bus_dma::DmaRef;
use crate::dev::intr::IntrHandler;

/// `pwr_action`'s first value (machdep.c:207): the power button powers the machine down.
pub const PWR_ACTION: i32 = 1;

/// Whether tables are taken from a second place, the device tree's: never here.
pub const ACPI_SECTWO: bool = false;

/// Whether the machine routes PCI interrupts by the `_PRT` (acpiprt(4)).
pub const ACPI_PRT: bool = true;

/// `acpi_acquire_glk(lock)`: takes the global lock the firmware shares.
pub fn acpi_acquire_glk(_facs: Option<&Mmio<Untyped>>) -> bool {
    kpanic(format_args!("amd64 gap N10.4.5: acpi_acquire_glk"))
}

/// `acpi_release_glk(lock)`: gives it back; whether the firmware waits for it.
pub fn acpi_release_glk(_facs: Option<&Mmio<Untyped>>) -> bool {
    kpanic(format_args!("amd64 gap N10.4.5: acpi_release_glk"))
}

/// `acpi_attach_machdep(sc)`: the SCI, the reset function, the sleep trampoline.
pub fn acpi_attach_machdep(_sc: &'static AcpiSoftc) {
    kpanic(format_args!("amd64 gap N10.4.5: acpi_attach_machdep"))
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
pub fn acpi_proc_id_known(_proc_id: i32) -> bool {
    kpanic(format_args!("amd64 gap N10.4.5: ci_acpi_proc_id"))
}
/* </CODE> */

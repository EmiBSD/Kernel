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
 * Copyright (c) 2018 Mark Kettenis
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
//! The arm64 half of acpi(4) in the kernel: `arch/arm64/arm64/acpi_machdep.c`. The tables'
//! mapping (`acpi_map`), the plain `bus_space_map` of acpi0's registers, the global lock
//! arm64 does not have, `acpi_attach_machdep`, the IOMMU's mapping of a child's DMA tag and
//! the machine's choices acpi(4)'s core reads (`pwr_action`, the `#ifdef __arm64__` walks,
//! the processors' ACPI ids). acpi0's FDT attachment and the interrupts come with the next
//! step of N7.11a part C; until part D wires them, `bsd`'s copy
//! (`arch/arm64/arm64/acpi_machdep.rs`) is the one the image runs.
//!
//! Upstream: sys/arch/arm64/arm64/acpi_machdep.c @ 3ce1f3f79392
//! LZ: sys/arch/arm64/arm64/acpi_machdep.rs@e8249449d905
//!
//! ## Deviations
//! - `acpi_attach_machdep`'s `apm_setinfohook(acpi_apminfo)` (`NAPM > 0`: arm64 GENERIC has
//!   `apm0 at mainbus?`) is reported, as in LZ: `apm(4)` and `acpi_apm.c` are not ported.
//! - `pwr_action` is the constant 1, as in LZ (nothing on arm64 writes it).
//! - `acpi_iommu_device_map` answers the tag it is given, visibly (`unported!`), until
//!   acpiiort(4) moves into the kernel (N7.11a part D): a device behind an SMMU would get
//!   the untranslated tag.
//!
//! ## Redesign
//! - `acpi_bus_space_map` answers the mapping of the kernel's device memory
//!   ([`km::map_device`] with [`DevCache::Device`], what arm64's `bus_space_map` on acpi0's
//!   memory tag gives), `acpi_bus_space_unmap` takes it back: no tag, no handle, no
//!   `unsafe`. Like every kernel `map_device`, a mapping takes whole pages of the device
//!   window that the unmap does not give back until the window is spent (LZ's vmmap
//!   deviation of `bus_space_map`, `dev/arm64/pci_machdep.rs`'s deviations).
//! - `acpi_map` is [`km::map_device`] with [`DevCache::Cacheable`] (the C's `km_alloc` and
//!   `pmap_kenter_pa` of normal memory), a typed [`Mmio`] window the caller copies the
//!   table out of and gives back (`acpi_unmap` is [`km::unmap_device`]); a managed frame is
//!   refused, as `map_device` refuses every one (the firmware's tables lie in memory uvm
//!   never manages on arm64). The handle (`struct acpi_mem_map`) is the window itself.
//! - `ci->ci_acpi_proc_id`, which arm64's `cpu.c` never sets (0 on every CPU), is
//!   [`acpi_proc_id_known`]: whether some CPU has that id.
//! - `acpi_acquire_glk` and `acpi_release_glk` take the FACS mapping as an option (the C
//!   passes the address of `sc_facs->global_lock`, NULL plus an offset when the machine has
//!   no FACS, which arm64's functions never read) and answer a `bool`.

use hal::cpu::ncpus;
use hal::dev::mmio::{DevCache, Mmio, Untyped};
use sysdefs::base::errno::Errno;
use sysdefs::base::types::Paddr;

use crate::base::prf::unported;
use crate::dev::acpi::acpi::AmlLock;
use crate::dev::acpi::acpivar::AcpiSoftc;
use crate::dev::acpi::amltypes::NodeId;
use crate::dev::bus_dma::DmaRef;
use crate::vm::km;

/// `pwr_action`: what the power button does (1: power down; 2: suspend).
pub const PWR_ACTION: i32 = 1;

/// `#ifdef __arm64__` in `acpi_attach_common`: the Surface Pro X's `ECTC` walk
/// (`acpisectwo`).
pub const ACPI_SECTWO: bool = true;

/// `#if defined(__amd64__) || defined(__i386__)`: the `_PRT` walk (`acpiprt`).
pub const ACPI_PRT: bool = false;

/// `acpi_map(pa, len, &handle)`: `len` bytes of firmware memory at `pa`, as normal memory.
pub fn acpi_map(pa: u64, len: usize) -> Result<Mmio<Untyped>, Errno> {
    let pa = usize::try_from(pa).map_err(|_| Errno::EINVAL)?;
    km::map_device::<Untyped>(Paddr::new(pa), len, DevCache::Cacheable)
}

/// `acpi_unmap(&handle)`.
pub fn acpi_unmap(m: Mmio<Untyped>) {
    km::unmap_device(m);
}

/// `acpi_bus_space_map(t, addr, size, flags, &bsh)`: `bus_space_map` of acpi0's memory
/// space, `size` bytes at `addr`, as device memory.
pub fn acpi_bus_space_map(addr: u64, size: usize) -> Result<Mmio<Untyped>, Errno> {
    let pa = usize::try_from(addr).map_err(|_| Errno::EINVAL)?;
    km::map_device::<Untyped>(Paddr::new(pa), size, DevCache::Device)
}

/// `acpi_bus_space_unmap(t, bsh, size)`.
pub fn acpi_bus_space_unmap(m: Mmio<Untyped>) {
    km::unmap_device(m);
}

/// `acpi_acquire_glk(lock)`: no global lock; always ours.
pub fn acpi_acquire_glk(_facs: Option<&Mmio<Untyped>>) -> bool {
    // No global lock.
    true
}

/// `acpi_release_glk(lock)`: no global lock; nobody waits for it.
pub fn acpi_release_glk(_facs: Option<&Mmio<Untyped>>) -> bool {
    // No global lock.
    false
}

/// `acpi_attach_machdep(sc)`: `apm_setinfohook(acpi_apminfo)`, reported (the module docs).
pub fn acpi_attach_machdep(_sc: &'static AcpiSoftc) {
    let _ = unported!("acpi_attach_machdep: apm_setinfohook (apm.c, acpi_apm.c)");
}

/// `acpi_iommu_device_map(node, dmat)`: `acpiiort_device_map(node, dmat)`, the tag as the
/// IORT maps the device; acpiiort(4) is N7.11a part D's, so until then the tag as given,
/// reported (the module docs).
pub fn acpi_iommu_device_map(
    _w: &mut AmlLock,
    _node: NodeId,
    dmat: Option<DmaRef>,
) -> Option<DmaRef> {
    let _ = unported!("acpiiort_device_map");
    dmat
}

/// `CPU_INFO_FOREACH(cii, ci) if (ci->ci_acpi_proc_id == proc_id)`: whether a CPU has ACPI
/// processor id `proc_id`. arm64's `cpu.c` never sets the id, so every CPU's is 0.
pub fn acpi_proc_id_known(proc_id: i32) -> bool {
    proc_id == 0 && ncpus() > 0
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // arm64 has no global lock: taking it always succeeds and releasing it never asks the
    // firmware to be told.

    use super::*;

    #[test]
    fn arm64_has_no_global_lock() {
        assert!(acpi_acquire_glk(None));
        assert!(!acpi_release_glk(None));
    }
}
/* </TESTS> */

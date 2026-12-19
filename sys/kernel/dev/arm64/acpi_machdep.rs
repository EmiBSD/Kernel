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
//! The arm64 half of acpi(4) in the kernel: `arch/arm64/arm64/acpi_machdep.c`. What the AML
//! interpreter needs of it so far (N7.11a part B): the plain `bus_space_map` of its
//! registers, and the global lock arm64 does not have. acpi0's FDT attachment, the tables'
//! mapping and the interrupts come with acpi(4)'s core (part C); until then `bsd`'s copy
//! (`arch/arm64/arm64/acpi_machdep.rs`) is the one the image runs.
//!
//! Upstream: sys/arch/arm64/arm64/acpi_machdep.c @ 3ce1f3f79392
//! LZ: sys/arch/arm64/arm64/acpi_machdep.rs@e8249449d905
//!
//! ## Deviations
//! - None of its own in these functions.
//!
//! ## Redesign
//! - `acpi_bus_space_map` answers the mapping of the kernel's device memory
//!   ([`km::map_device`] with [`DevCache::Device`], what arm64's `bus_space_map` on acpi0's
//!   memory tag gives), `acpi_bus_space_unmap` takes it back: no tag, no handle, no
//!   `unsafe`. Like every kernel `map_device`, a mapping takes whole pages of the device
//!   window that the unmap does not give back until the window is spent (LZ's vmmap
//!   deviation of `bus_space_map`, `dev/arm64/pci_machdep.rs`'s deviations).
//! - `acpi_acquire_glk` and `acpi_release_glk` take the FACS mapping as an option (the C
//!   passes the address of `sc_facs->global_lock`, NULL plus an offset when the machine has
//!   no FACS, which arm64's functions never read) and answer a `bool`.

use hal::dev::mmio::{DevCache, Mmio, Untyped};
use sysdefs::base::errno::Errno;
use sysdefs::base::types::Paddr;

use crate::vm::km;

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

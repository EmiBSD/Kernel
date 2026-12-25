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
/* </LICENSES> */

/* <CODE> */
//! The machine-dependent interface: OpenBSD `<machine/*.h>` and `cpufunc.h` as traits.
//!
//! Generic code reaches architecture code ONLY through this module. One module per OpenBSD header
//! ([`param`], [`vmparam`], [`cpu`], [`cons`], [`bus`], [`pmap`], [`intr`],
//! [`proc`], [`tcb`]; [`bootinfo`]
//! is the record the boot glue hands over), all re-exported here. amd64's own contracts
//! (`pci_machdep`, `isa_machdep`, `acpi_machdep`, `pciide_machdep` and `x86`) are frozen until
//! N10 in `sys/frozen/machine/`, in no crate (N9.0.4): arm64's PCI, ACPI and DMA are the
//! kernel's, and it has no ISA bus.
//!
//! The selected architecture is re-exported as [`Machine`]; the block at the bottom proves at
//! compile time that it implements every trait. Adding a trait method therefore means
//! implementing it for arm64 and the host test double in the same commit.

pub mod bootinfo;
pub mod cons;
pub mod cpu;
pub mod proc;

pub use bootinfo::*;
pub use cons::*;
pub use cpu::*;
pub use proc::*;

/// The selected architecture's implementation of the machine interface.
pub use crate::arch::current::Machine;

// Compile-time proof that the selected architecture implements the whole contract.
const _: () = {
    const fn assert_impl<M: Cpu + Console + MachineProc>() {}
    assert_impl::<Machine>();
};

/* </CODE> */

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
//! ([`param`], [`vmparam`], [`cpu`], [`cons`], [`bus`], [`pmap`], [`intr`], [`db_machdep`],
//! [`fdt`], [`proc`], [`signal`], [`tcb`];
//! [`autoconf`] is what `ioconf.c` and the machine's `autoconf.c` give `subr_autoconf.c`;
//! [`conf`] is the device switch the machine's `conf.c` fills (`bdevsw[]`, `cdevsw[]`); [`bootinfo`]
//! is the record the boot glue hands over), all re-exported here. amd64's own contracts
//! (`pci_machdep`, `isa_machdep`, `acpi_machdep`, `pciide_machdep` and `x86`) are frozen until
//! N10 in `sys/frozen/machine/`, in no crate (N9.0.4): arm64's PCI, ACPI and DMA are the
//! kernel's, and it has no ISA bus.
//!
//! The selected architecture is re-exported as [`Machine`]; the block at the bottom proves at
//! compile time that it implements every trait. Adding a trait method therefore means
//! implementing it for arm64 and the host test double in the same commit.

pub mod autoconf;
pub mod bootinfo;
pub mod bus;
pub mod conf;
pub mod cons;
pub mod copy;
pub mod cpu;
pub mod db_machdep;
pub use hal::machine::{exec, param, vmparam};
pub mod fdt;
pub mod intr;
pub mod mpconfig;
pub mod pmap;
pub mod proc;
pub mod signal;
pub mod tcb;

pub use autoconf::*;
pub use bootinfo::*;
pub use bus::*;
pub use conf::*;
pub use cons::*;
pub use copy::*;
pub use cpu::*;
pub use db_machdep::*;
pub use fdt::*;
pub use hal::machine::exec::*;
pub use hal::machine::param::*;
pub use hal::machine::vmparam::*;
pub use intr::*;
pub use mpconfig::*;
pub use pmap::*;
pub use proc::*;
pub use signal::*;
pub use tcb::*;

/// The selected architecture's implementation of the machine interface.
pub use crate::arch::current::Machine;

// Compile-time proof that the selected architecture implements the whole contract.
const _: () = {
    const fn assert_impl<
        M: MachineInfo
            + Autoconf
            + MachineParam
            + VmParam
            + Cpu
            + Console
            + Exit
            + Conf
            + BusSpace
            + DbMachdep
            + Pmap
            + Intr
            + Fdt
            + MpConfig
            + MachineProc
            + UserCopy
            + MachineExec
            + MachineSignal
            + Tcb,
    >() {
    }
    assert_impl::<Machine>();
};

// `hal`'s copy of the machine's page geometry and address-space bounds
// (`hal::arch::current::{param, vmparam}`, N3.1: the pmap and the page arithmetic read them
// there) is the one this contract exports.
const _: () = {
    use hal::arch::current::{param as hp, vmparam as hv};
    assert!(<Machine as MachineParam>::PAGE_SHIFT == hp::PAGE_SHIFT);
    assert!(<Machine as MachineParam>::PAGE_SIZE == hp::PAGE_SIZE);
    assert!(<Machine as MachineParam>::PAGE_MASK == hp::PAGE_MASK);
    assert!(<Machine as MachineParam>::KERNBASE == hp::KERNBASE);
    // N4.7a: the message buffer's size, which kernel::base::log's static takes from hal.
    assert!(<Machine as MachineParam>::MSGBUFSIZE == hp::MSGBUFSIZE);
    assert!(<Machine as VmParam>::VM_MIN_ADDRESS == hv::VM_MIN_ADDRESS);
    assert!(<Machine as VmParam>::VM_MAXUSER_ADDRESS == hv::VM_MAXUSER_ADDRESS);
    assert!(<Machine as VmParam>::VM_MAX_ADDRESS == hv::VM_MAX_ADDRESS);
    assert!(<Machine as VmParam>::VM_MIN_KERNEL_ADDRESS == hv::VM_MIN_KERNEL_ADDRESS);
    assert!(<Machine as VmParam>::VM_MAX_KERNEL_ADDRESS == hv::VM_MAX_KERNEL_ADDRESS);
    // N3.5 S1: the user layout and the default limits, which the kernel's map reads there.
    assert!(<Machine as VmParam>::USRSTACK == hv::USRSTACK);
    assert!(<Machine as VmParam>::MAXTSIZ == hv::MAXTSIZ);
    assert!(<Machine as VmParam>::DFLDSIZ == hv::DFLDSIZ);
    assert!(<Machine as VmParam>::MAXDSIZ == hv::MAXDSIZ);
    assert!(<Machine as VmParam>::BRKSIZ == hv::BRKSIZ);
    assert!(<Machine as VmParam>::DFLSSIZ == hv::DFLSSIZ);
    assert!(<Machine as VmParam>::MAXSSIZ == hv::MAXSSIZ);
    assert!(<Machine as VmParam>::STACKGAP_RANDOM == hv::STACKGAP_RANDOM);
    assert!(<Machine as VmParam>::VM_MIN_STACK_ADDRESS == hv::VM_MIN_STACK_ADDRESS);
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selected_machine_is_the_host_double_under_test() {
        assert_eq!(Machine::MACHINE, "host");
        assert_eq!(Machine::MACHINE_ARCH, "host");
    }

    #[test]
    fn host_page_geometry_is_consistent() {
        assert_eq!(Machine::PAGE_SIZE, 1 << Machine::PAGE_SHIFT);
        assert_eq!(Machine::PAGE_MASK, Machine::PAGE_SIZE - 1);
        assert_eq!(Machine::USPACE, Machine::UPAGES * Machine::PAGE_SIZE);
        const _: () = assert!(Machine::MAX_PAGE_SHIFT >= Machine::PAGE_SHIFT);
    }
}
/* </TESTS> */

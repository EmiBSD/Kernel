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
//! The host double of `hal`'s machine code. Not an OpenBSD architecture.
//!
//! Compiled whenever `target_os != "none"`, so that the host tests of `hal` and of the crates
//! above it (`cargo test`, on macOS or Linux) have a machine under `hal::arch::current`. It may use
//! `std` (rust-kernel.md: the host doubles); it must not grow logic: behaviour belongs in the
//! generic code it stands under. Its page geometry and address-space bounds are amd64's
//! (`param`, which also serves as `vmparam`); its pmap (`pmap`, behind `hal::vm::pmap`) is a
//! `BTreeMap` of mappings per pmap, as `bsd`'s host double's was.
//!
//! The constant headers of the two machines are compiled here for their host tests only
//! (docs/ARCHITECTURE.md, "Host tests of arch code"): `sys/hal/arch/<arch>/` is built for
//! `target_os = "none"` alone, and the tests of a header are plain constant checks, five of
//! them against the C under `just test-ref`; arm64's `pte.rs` is there for the arm64 layout's
//! leaf tests. The two pmap layouts (`pmap/layout.rs`, pure constants) are compiled
//! with them.

/// arm64's `<machine/armreg.h>`, the identification fields `hal::cpu::ident::armreg` names
/// (the host double's machine identifies as arm64), and its own tests.
#[path = "../arm64/include/armreg.rs"]
pub mod armreg;
/// What the boot loader left (`hal::boot`): nothing.
pub(crate) mod boot;
pub mod copy;
pub(crate) mod cpu;
/// The UEFI runtime call's double: a per-thread fake firmware (`hal::cpu::efi`).
#[cfg(target_arch = "aarch64")]
pub(crate) mod efi;
/// arm64's `<machine/elf.h>`, the `AT_HWCAP` bits `hal::cpu::ident::hwcap` names: the host
/// double's machine identifies as arm64 (`hal::cpu::ident`).
#[path = "../arm64/include/elf.rs"]
pub mod elf;
/// arm64's fault as data (`hal::cpu::trap::Faulted`): the host double's machine is arm64.
#[path = "../arm64/fault.rs"]
pub mod fault;
/// Two of amd64's headers, under the path they have on that machine: `<machine/i82489var.h>`, the
/// vectors of the local APIC's and the hypervisors' interrupts, for the host tests of the kernel's
/// `dev::amd64::intr`; and `<machine/trap.h>`, the exceptions' numbers, for those of the kernel's table
/// of signals (`kernel::trap`).
#[path = "../amd64/include"]
pub mod include {
    pub mod i82489var;
    pub mod trap;
}
/// arm64's register names (`hal::syscall::Gpr`): the host double's machine has arm64's
/// general registers, so the ABI's arm64 system call convention runs in its host tests
/// (decision 53; amd64's names join at N10).
#[path = "../arm64/gpr.rs"]
pub mod gpr;
pub(crate) mod icc;
/// The identification registers' and `cpu_init`'s double: a per-thread register file
/// (`hal::cpu::ident`).
pub(crate) mod ident;
pub(crate) mod klock;
/// amd64's x2APIC: a per-thread register file (`hal::cpu::X2apic`).
pub mod msr;
pub mod param;
/// The CPU's I/O ports' double: a per-thread port space (`hal::dev::pio`).
pub mod pio;
pub(crate) mod pmap;
/// The emulator exit's double: a panic with the status (`hal::cpu::qemu`, feature `qemu`).
#[cfg(feature = "qemu")]
#[forbid(unsafe_code)]
pub(crate) mod qemu;
/// arm64's `<machine/reg.h>`: the host double's threads have arm64's register sets
/// (`hal::cpu::thread::read_regs`).
#[path = "../arm64/include/reg.rs"]
pub mod reg;
pub mod sig;
/// The signal trampoline's double: none (`hal::cpu::sig`), beside the signal frame's.
pub(crate) use self::sig as sigcode;
/// The SMCCC conduit's double: a per-thread fake firmware (`hal::cpu::smccc`).
pub(crate) mod smccc;
/// The secondary CPUs' start's double: the fake firmware gets the call (`hal::cpu::start`).
pub(crate) mod start;
pub(crate) mod switch;
pub mod syscall;
/// The generic timer's double: a per-thread register file (`hal::cpu::timer`), and the clock
/// frame.
pub(crate) mod timer;
/// arm64's `<machine/timetc.h>`, the `tc_user` values `hal::cpu::timer` names: the host
/// double's counter is arm64's generic timer.
#[path = "../arm64/include/timetc.rs"]
pub(crate) mod timetc;

pub use self::param as vmparam;
/// The host pmap's test reset: the device window as `pmap_bootstrap` leaves it.
pub use self::pmap::device_window_test_reset;
/// The host pmap's test knobs: a failing `pmap_enter`, and the pages taken out of every pmap.
pub use self::pmap::{fail_enters, pages_unmapped};

/// amd64's constant headers in their own layout (`include/`), compiled for their tests only.
#[cfg(test)]
#[path = "../amd64"]
#[allow(dead_code)] // compiled for its tests: what reads the constants is built for amd64 only
pub(crate) mod amd64_headers {
    pub mod include {
        pub mod codepatch;
        pub mod fpu;
        pub mod frame;
        pub mod param;
        pub mod psl;
        pub mod pte;
        pub mod segments;
        pub mod specialreg;
        pub mod vmparam;
    }
    pub mod pmap {
        pub mod layout;
    }
    // The signal frame's arithmetic and checks (N10.4.12).
    #[forbid(unsafe_code)]
    pub mod sig;
}

/// arm64's constant headers in their own layout (`include/`), compiled for their tests only.
#[cfg(test)]
#[path = "../arm64"]
#[allow(dead_code)] // compiled for its tests: what reads the constants is built for arm64 only
pub(crate) mod arm64_headers {
    pub mod include {
        pub mod _types;
        pub use crate::arch::host::armreg;
        pub mod frame;
        pub mod param;
        pub mod pte;
        pub mod signal;
        pub mod vmparam;
    }
    pub mod pmap {
        pub mod layout;
    }
    // The signal frame's arithmetic and checks (N4.8b), on arm64's layouts.
    pub mod sig;
}
/* </CODE> */

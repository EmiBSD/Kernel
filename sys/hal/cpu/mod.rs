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
//! The running CPU and what is bound to it: the CPU's core, threads, traps, interrupts and the clock and signal frames (hal's groups, 2026-11-26). `curcpu` holds the CPU itself, re-exported here so `hal::cpu::cpu_number` and the other paths do not change.

#[forbid(unsafe_code)]
mod curcpu;
pub use crate::panic::{db_active, panicking, past_caring};
pub use curcpu::*;
pub mod intr;
#[forbid(unsafe_code)]
pub mod softintr;
pub mod thread;
// What the machine's trap code asks the kernel (N4.8b); on the host, where nothing traps, its
// doubles.
#[forbid(unsafe_code)]
pub mod trap;
// The way back to user mode (decision 56): the exit gate the kernel's AST loop passes.
#[forbid(unsafe_code)]
pub mod usertrap;
// The clock frame (N4.8a): what the machine's clock interrupt was taken over.
#[forbid(unsafe_code)]
pub mod clock;
// The signal frame of the running thread (N4.8b), a double on the host.
#[forbid(unsafe_code)]
pub mod sig;
// The emulator's exit under feature `qemu` and its outcome type (N7.boot9): arm64's
// semihosting, the host's double; the type on every machine.
#[forbid(unsafe_code)]
pub mod qemu;

// arm64's doors: what only that machine has, behind its gate. The shared code names none of them;
// another machine adds its own beside them.

// The time stamp counter, what the processor says of itself, its random numbers, its whole TLB,
// its model specific registers, each by what it is touched for, its floating point registers, the
// kernel's text made what it needs, its caches written back and the two ways it sleeps: amd64's.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub use crate::arch::current::{
    codepatch,
    cpu::{idle_hlt, idle_mwait},
    cpufunc::{
        Rng, cpuid, hold_all_priorities, random, rdtsc, rdtsc_lfence, rdtscp, take_all_priorities,
        tlbflushg,
    },
    fpu,
    gdt::triple_fault,
    msr,
    pmap::wbinvd,
};
// How a program reads the time stamp counter, as the time page says it.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub use crate::arch::current::include::timetc::{TC_TSC_LFENCE, TC_TSC_RDTSCP};
// The vectors that are the local APIC's, the other processors' and the hypervisors', which `hal`'s
// table has: amd64's, and the host's for its tests.
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub use crate::arch::current::include::i82489var::{
    LAPIC_HYPERV_VECTOR, LAPIC_IPI_INVEPT, LAPIC_IPI_OFFSET, LAPIC_IPI_VECTOR,
    LAPIC_SPURIOUS_VECTOR, LAPIC_TIMER_VECTOR, LAPIC_XEN_VECTOR,
};
// The interrupts between processors, by the local APIC's command register: amd64's, and the host's
// for its tests.
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
#[forbid(unsafe_code)]
pub mod ipi;
// The local APIC by its model specific registers: amd64's, and the host's double.
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub use crate::arch::current::msr::X2apic;
/// The host double's per-thread x2APIC, for the tests of the local APIC.
#[cfg(not(target_os = "none"))]
pub use crate::arch::current::msr::x2apic_written;
// The GICv3 CPU interface's registers (N7.2a3): arm64's, and the host's double.
#[cfg(any(not(target_os = "none"), target_arch = "aarch64"))]
#[forbid(unsafe_code)]
pub mod icc;
// The ARM generic timer's registers (N7.2b2b), for the kernel's agtimer(4): arm64's, and the
// host's double.
#[cfg(any(not(target_os = "none"), target_arch = "aarch64"))]
#[forbid(unsafe_code)]
pub mod timer;
// The UEFI runtime services as one object (N7.2b2a): arm64's transaction, and on the host
// (an aarch64 one, as the EFI pmap) a fake firmware.
#[cfg(target_arch = "aarch64")]
#[forbid(unsafe_code)]
pub mod efi;
// The identification of the executing CPU as far as hal's machine code depends on it
// (N7.2c c0: the CVE-2025-10263 TLB invalidation repeat): arm64's, and on the host its list
// and rule for the tests.
#[cfg(any(not(target_os = "none"), target_arch = "aarch64"))]
#[forbid(unsafe_code)]
pub mod ident;
// The firmware call of the SMC Calling Convention, its value class (N7.2b2a): arm64's
// conduit, and on the host a fake firmware.
#[cfg(any(not(target_os = "none"), target_arch = "aarch64"))]
#[forbid(unsafe_code)]
pub mod smccc;
// The start of a secondary CPU (N7.2c c1): arm64's PSCI `CPU_ON` and spin table, amd64's commands
// of the local APIC, into hal's own entry, record and landing, and on the host a double the fake
// firmware answers.
#[forbid(unsafe_code)]
pub mod start;
/* </CODE> */

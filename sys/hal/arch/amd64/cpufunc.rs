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

/*-
 * Copyright (c) 1998 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Charles M. Hannum.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE NETBSD FOUNDATION, INC. AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE FOUNDATION OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! amd64 `<machine/cpufunc.h>`: the instructions that give access to special registers, the
//! ones this kernel uses outside its pmap (whose own are `pmap/tlb.rs`'s).
//!
//! Upstream: sys/arch/amd64/include/cpufunc.h @ 3ce1f3f79392
//! LZ: sys/arch/amd64/include/cpufunc.rs@e8249449d905
//!
//! ## Redesign
//! - The C has one inline function for each instruction, `rdmsr` and `wrmsr` of any register
//!   among them, and LZ kept them as `pub unsafe fn`s whose callers argued each use. Here a
//!   register has its own function, which says why the value it writes is one the kernel can run
//!   with; no "write any control register" exists, inside `hal` or out of it, and the model
//!   specific registers are `msr.rs`'s, by what each is touched for. A function comes with its first
//!   user. What only a person reads is one copy, [`Sysregs`]; `lgdt`, `lidt`, `lldt` and `ltr` are
//!   one act, `gdt.rs`'s.
//!
//! ## Deviations
//! - `intr_restore` puts back the interrupt flag alone, where the C's writes all of `RFLAGS`: the
//!   word it is given comes from `intr_disable`, and the other flags are the compiler's.
//! - Not here until the step that uses them: `lcr0`, `xsetbv` and
//!   `wbinvd_on_all_cpus`'s IPI (N10.4.15). `xsetbv` is in `fpu.rs`, `monitor` and
//!   `mwait` in `cpuswitch.S`, each with its one use.

use core::arch::asm;
use core::arch::x86_64::{__cpuid_count, CpuidResult};
use core::mem::offset_of;

use super::include::psl::PSL_I;
use super::include::specialreg::{CR4_DEFAULT, CR4_PGE};
use super::msr::{Msr, rdmsr};

/// `struct region_descriptor`, as `sidt` and `sgdt` store it: after six bytes of nothing, so that
/// the address is where a `u64` may be.
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default)]
struct Region {
    _pad: [u16; 3],
    limit: u16,
    base: u64,
}

/// The CPU's own registers, as a debugger or a fatal trap shows them (`db_sysregs_cmd`,
/// `trap_print`): a copy, which nothing reads back.
#[derive(Clone, Copy, Debug, Default)]
#[allow(missing_docs, reason = "each is the register of its name")]
pub struct Sysregs {
    /// The address and the limit.
    pub idtr: (u64, u16),
    /// The address and the limit.
    pub gdtr: (u64, u16),
    pub ldtr: u16,
    pub tr: u16,
    pub cr0: u64,
    pub cr2: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub gsbase: u64,
    pub kgsbase: u64,
    pub dr6: u64,
    pub dr7: u64,
}

impl Sysregs {
    /// This CPU's.
    pub fn read() -> Self {
        let mut r = Self::default();
        let (mut idtr, mut gdtr) = (Region::default(), Region::default());
        // SAFETY: each instruction copies a register of this CPU, which the kernel's ring may
        // read, into a register the block declares or, `sidt` and `sgdt`, into the ten bytes from
        // `limit` on of a local, a limit and then the address: they are the end of the `Region`,
        // whose whole the pointer is of. A read of a debug register traps only while `%dr7`'s
        // general detect bit is set, which nothing in the kernel sets. No register is written but
        // the block's outputs, and no flag is.
        unsafe {
            asm!(
                "sidt [{idtr} + {limit}]",
                "sgdt [{gdtr} + {limit}]",
                "sldt {ldtr:x}",
                "str {tr:x}",
                idtr = in(reg) &raw mut idtr,
                gdtr = in(reg) &raw mut gdtr,
                limit = const offset_of!(Region, limit),
                ldtr = out(reg) r.ldtr,
                tr = out(reg) r.tr,
                options(nostack, preserves_flags)
            );
            asm!(
                "mov {cr0}, cr0",
                "mov {cr2}, cr2",
                "mov {cr3}, cr3",
                "mov {cr4}, cr4",
                "mov {dr6}, dr6",
                "mov {dr7}, dr7",
                cr0 = out(reg) r.cr0,
                cr2 = out(reg) r.cr2,
                cr3 = out(reg) r.cr3,
                cr4 = out(reg) r.cr4,
                dr6 = out(reg) r.dr6,
                dr7 = out(reg) r.dr7,
                options(nomem, nostack, preserves_flags)
            );
        }
        r.idtr = (idtr.base, idtr.limit);
        r.gdtr = (gdtr.base, gdtr.limit);
        r.gsbase = rdmsr(Msr::GsBase);
        r.kgsbase = rdmsr(Msr::KernelGsBase);
        r
    }
}

/// `rcr2()`: the address of this CPU's last page fault, until the next one.
#[inline]
pub(super) fn rcr2() -> u64 {
    let cr2: u64;
    // SAFETY: a copy of a register of this CPU, which the kernel's ring may read, into the one that
    // the block declares: no memory, no stack, no flag.
    unsafe { asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack, preserves_flags)) };
    cr2
}

/// `read_rflags()`.
#[inline]
pub(super) fn read_rflags() -> u64 {
    let rflags: u64;
    // SAFETY: `pushfq` and `pop` use one word below the stack pointer, which the block says it
    // uses (no `nostack`), and leave it where it was; nothing else changes.
    unsafe { asm!("pushfq", "pop {}", out(reg) rflags, options(preserves_flags)) };
    rflags
}

/// `read_rflags()` and `intr_disable()`: the flags as they were, the interrupts of this CPU
/// masked.
#[inline]
pub(super) fn intr_disable() -> u64 {
    let rflags: u64;
    // SAFETY: `pushfq` and `pop` use one word below the stack pointer, which the block says it
    // uses (no `nostack`), and leave it where it was; `cli` masks the maskable interrupts, which
    // makes nothing else unsound. No flag that the compiler tracks changes.
    unsafe {
        asm!("pushfq", "pop {}", "cli", out(reg) rflags, options(preserves_flags));
    }
    rflags
}

/// `intr_restore(rflags)`: the interrupts as `intr_disable` found them.
#[inline]
pub(super) fn intr_restore(rflags: u64) {
    if rflags & PSL_I != 0 {
        intr_enable();
    } else {
        // SAFETY: as in `intr_disable`: it masks the interrupts of this CPU and nothing else.
        unsafe { asm!("cli", options(nostack, preserves_flags)) };
    }
}

/// `intr_enable()`: `sti`.
#[inline]
pub(super) fn intr_enable() {
    // SAFETY: an interrupt runs the kernel's own handler on this CPU, which is code as sound as
    // what it interrupts and shares data with it through locks that mask interrupts. Memory
    // accesses stay on their side of the instruction: the block does not say `nomem`.
    unsafe { asm!("sti", options(nostack, preserves_flags)) };
}

/// `rdtsc()`: the time stamp counter of this CPU.
#[inline]
pub fn rdtsc() -> u64 {
    let (hi, lo): (u32, u32);
    // SAFETY: the instruction loads the counter into `%edx` and `%eax`, both declared, and touches
    // no memory, stack or flag. Every amd64 processor has it, and the kernel's code may always run
    // it: `CR4.TSD` closes it to user mode alone.
    unsafe {
        asm!("rdtsc", out("edx") hi, out("eax") lo, options(nomem, nostack, preserves_flags));
    }
    u64::from(hi) << 32 | u64::from(lo)
}

/// `rdtsc_lfence()`: the counter, read when every instruction before has ended.
#[inline]
pub fn rdtsc_lfence() -> u64 {
    let (hi, lo): (u32, u32);
    // SAFETY: as in `rdtsc`; `lfence`, which every amd64 processor has too, waits and changes
    // nothing.
    unsafe {
        asm!("lfence", "rdtsc", out("edx") hi, out("eax") lo,
            options(nomem, nostack, preserves_flags));
    }
    u64::from(hi) << 32 | u64::from(lo)
}

/// `rdtscp()`: the same by the instruction that waits by itself. On a processor whose `cpuid` does
/// not have it (`CPUID_RDTSCP`) it is an invalid opcode: a panic.
#[inline]
pub fn rdtscp() -> u64 {
    let (hi, lo): (u32, u32);
    // SAFETY: as in `rdtsc`; the instruction also loads `%ecx`, which the block says it writes.
    unsafe {
        asm!("rdtscp", out("edx") hi, out("eax") lo, out("ecx") _,
            options(nomem, nostack, preserves_flags));
    }
    u64::from(hi) << 32 | u64::from(lo)
}

/// `CPUID(code, eax, ebx, ecx, edx)` and `CPUID_LEAF(code, leaf, ...)`: what this processor says of
/// itself, which any code may ask.
#[inline]
pub fn cpuid(code: u32, leaf: u32) -> CpuidResult {
    __cpuid_count(code, leaf)
}

/// Where a random number comes from in the processor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rng {
    /// `rdseed`: its source of entropy itself, which may be empty.
    Seed,
    /// `rdrand`: the generator that the source feeds.
    Rand,
}

/// `rdseed` or `rdrand`: 64 bits, and whether the processor had them; 0 when it had not.
/// On a processor whose `cpuid` does not have the instruction it is an invalid opcode: a panic.
pub fn random(from: Rng) -> (u64, bool) {
    let (bits, valid): (u64, u8);
    // SAFETY: either instruction writes the register it is given and the flags, which the block
    // does not say it preserves; no memory and no stack is touched, and any code may run them.
    unsafe {
        match from {
            Rng::Seed => asm!("rdseed {}", "setc {}", out(reg) bits, out(reg_byte) valid,
                options(nomem, nostack)),
            Rng::Rand => asm!("rdrand {}", "setc {}", out(reg) bits, out(reg_byte) valid,
                options(nomem, nostack)),
        }
    }
    (bits, valid != 0)
}

/// `lcr8(val)`: which interrupts this CPU's local APIC holds back: none of them, or `all`.
fn hold_priorities(all: bool) {
    let priority = if all { 0xfu64 } else { 0 };
    // SAFETY: the instruction is ring 0's, where the kernel runs. `%cr8` is the local APIC's task
    // priority, of four bits, and both values are of four: it cannot fault. What comes in when it
    // is lowered does by a vector whose entry is the kernel's, and only when this CPU's interrupts
    // are on, which this does not change. The block writes no memory, no stack, no flag; accesses
    // stay on their side: no `nomem`.
    unsafe { asm!("mov cr8, {}", in(reg) priority, options(nostack, preserves_flags)) };
}

/// `lcr8(0)`: this CPU's local APIC gives it interrupts of every priority. `spl(9)` never uses the
/// register.
pub fn take_all_priorities() {
    hold_priorities(false);
}

/// Until [`take_all_priorities`], this CPU's local APIC keeps what arrives: for the time when the
/// CPU takes interrupts and nobody can end the local APIC's yet.
pub fn hold_all_priorities() {
    hold_priorities(true);
}

/// Every entry of this CPU's TLB dropped, the global ones too, and the paging bits that every CPU
/// runs with (`CR4_DEFAULT`) on: the end of `cpu_init`.
pub fn tlbflushg() {
    // SAFETY: the instructions are ring 0's, where the kernel runs. `CR4_DEFAULT`'s bits are the
    // ones `start.S` turned on before the first line of Rust ran, so writing them again changes
    // nothing, and every other bit is written as it was read. Between the two writes the global
    // bit is off, which drops every translation the CPU keeps; it takes them again from the same
    // tables. Memory is a clobber: accesses stay on their side.
    unsafe {
        asm!(
            "mov {cr4}, cr4",
            "or {cr4}, {default}",
            "mov {off}, {cr4}",
            "and {off}, {not_pge}",
            "mov cr4, {off}",
            "mov cr4, {cr4}",
            cr4 = out(reg) _,
            off = out(reg) _,
            default = const CR4_DEFAULT,
            not_pge = const !(CR4_PGE as i64),
            options(nostack)
        );
    }
}

/// `mfence; lfence`: every load and store before it is done, and seen by every CPU, before the next
/// instruction starts: what a write of an x2APIC's register does not wait for by itself.
pub(super) fn serialize_stores() {
    // SAFETY: the two fences change no register, no flag and no memory; not `nomem`, so the compiler
    // keeps the accesses on their side too.
    unsafe { asm!("mfence", "lfence", options(nostack, preserves_flags)) };
}

/// `halt()`: the CPU sleeps until its next interrupt; with the interrupts masked, for ever
/// (a non-maskable one apart).
#[inline]
pub(super) fn hlt() {
    // SAFETY: the instruction stops the CPU and changes no register and no memory.
    unsafe { asm!("hlt", options(nostack, preserves_flags)) };
}
/* </CODE> */

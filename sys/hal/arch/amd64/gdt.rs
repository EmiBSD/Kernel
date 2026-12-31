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
 * Copyright (c) 1996, 1997 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by John T. Kohl and Charles M. Hannum.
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

/*
 * Copyright (c) 2018 Philip Guenther <guenther@openbsd.org>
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
 * Copyright (c) 1996, 1997, 1998, 2000 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Charles M. Hannum and by Jason R. Thorpe of the Numerical Aerospace
 * Simulation Facility, NASA Ames Research Center.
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

/*-
 * Copyright (c) 1982, 1987, 1990 The Regents of the University of California.
 * All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * William Jolitz.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 *	@(#)machdep.c	7.4 (Berkeley) 6/3/91
 */

/*-
 * Copyright (c) 2000 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by RedBack Networks Inc.
 *
 * Author: Bill Sommerfeld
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

/*
 * Copyright (c) 1999 Stefan Grefen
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
 *      This product includes software developed by the NetBSD
 *      Foundation, Inc. and its contributors.
 * 4. Neither the name of The NetBSD Foundation nor the names of its
 *    contributors may be used to endorse or promote products derived
 *    from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! A CPU's descriptor tables on amd64: its GDT, its TSS with the stacks of the exceptions that
//! cannot trust the one they interrupt, and the IDT that every CPU shares.
//!
//! Upstream: sys/arch/amd64/amd64/gdt.c @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/include/cpu_full.h @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/amd64/machdep.c @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/amd64/cpu.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/gdt.rs@e8249449d905
//! LZ: sys/arch/amd64/include/cpu_full.rs@e8249449d905
//! LZ: sys/arch/amd64/amd64/machdep.rs@e8249449d905
//! LZ: sys/arch/amd64/amd64/cpu.rs@e8249449d905
//!
//! **The premise.** The CPU reads these tables on its own, at any instruction: what it finds
//! there says where the kernel goes on and on which stack. So every word of them is written here
//! alone, from this file's constants, the addresses of `vector.S`'s stubs and those of the stacks
//! below; nothing outside the module can write a gate, a descriptor or a stack's address, and the
//! functions the rest of `hal` calls take none.
//!
//! **Each CPU has its own** but the IDT. The boot CPU's are a static; another one's are the first
//! pages of the memory it starts with ([`ApArea`]), written by the CPU that starts it before it runs
//! ([`prepare_ap`]) and loaded by itself ([`load_ap`]). [`mine`] finds the running CPU's by its number.
//!
//! **The special stacks.** The double fault, the non-maskable interrupt and the machine check
//! change to a stack of their own whatever they interrupt, and so does, from ring 3, every trap.
//! The word above the frame the CPU pushes there names the CPU's core ([`SpecialStack::core`]):
//! the stub makes it `%gs`'s base, since the interrupted code may have had any other.
//!
//! **Guard pages.** The page under each of them, and under the boot stack, is never written;
//! [`guard_stacks`] takes it out of the kernel's map as soon as there is a pmap. A stack that
//! runs over then faults: a double fault, on its own stack, which says so; and the double
//! fault's own would end the machine, not write over what lies below it.
//!
//! ## Deviations
//! - The machine check has a stack of its own (`gd_ist` 3).
//! - The stacks are of [`SPECIAL_STACK`] bytes, where the C's are 1 KB (double fault) and 2 KB
//!   (NMI) of the page they share: ddb runs on them, and a frame of this kernel's debug build is
//!   larger than the C's.
//! - The IDT is written once, before it is loaded. The C loads none before the console and the
//!   memory (but for an AMD SEV guest); here the landing does, first of all.
//! - The pages that a user's page table shares with the kernel (`pmap_enter_special`, only on a
//!   CPU with the Meltdown defect) are N10.7.3's.
//! - The stack where a trap from ring 3 arrives (`cif_tramp_stack`) is as large as the others: the
//!   protection fault of the `iretq` to a program is taken on it too, and a kernel's fault there
//!   would run the debugger.
//! - Another CPU's IDT is loaded with its GDT, as soon as it runs in the kernel's text. The C loads it
//!   only when the CPU is let go, after it has identified itself.
//!
//! ## Redesign
//! - `struct cpu_info_full` had the TSS, the GDT, the stacks and `struct cpu_info` in one block.
//!   The last is the kernel's now; [`CpuTables`] is the rest, `hal`'s, of atomic words, so that
//!   they are written without `unsafe`: the only `unsafe` is the one block that loads them.
//! - `lgdt`, `ltr`, `lldt` and `cpu_init_idt`, four functions in three files with a `RegionDescriptor`
//!   from the caller, are [`CpuTables::load`].
//! - The C writes an interrupt's gate when a source gets its vector (`idt_vec_set`, `setgate` in
//!   `intr_establish`, `cpu_intr_init` and `lapic_boot_init`). Every vector has its entry here from
//!   the start, and who a vector is for is a table of the kernel's (`dev::amd64::intr`), so no gate
//!   is written while the CPU may read it.
//! - `cpu_reset`'s last way, and a panic's that can do nothing else, is [`triple_fault`]: this CPU
//!   is given an empty IDT, and the kernel's stays as it is for the others (`OPENBSD_BUGS` row 1741).

use core::arch::asm;
use core::mem::offset_of;
use core::ptr;
use core::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use super::include::frame::{FRAMESIZE, IretqFrame};
use super::include::param::USPACE;
use super::include::segments::{
    GCODE_SEL, GDATA_SEL, GDT_SIZE, GPROC0_SEL, GUCODE_SEL, GUDATA_SEL, GateDescriptor,
    MemSegmentDescriptor, NIDT, NRSVIDT, RegionDescriptor, SDT_MEMERA, SDT_MEMRWA, SDT_SYS386IGT,
    SDT_SYS386TSS, SEL_KPL, SEL_UPL, SysSegmentDescriptor, gdt_addr_mem, gdt_addr_sys, gsel,
    gsyssel,
};
use super::include::tss::X86_64Tss;
use super::include::vmparam::VM_MAXUSER_ADDRESS;
use super::pmap::remove_guard;
use super::start::BOOTSTACK;
use super::vector::{exception_stub, intr_stub};
use crate::cpu::{CpuCore, MAXCPUS, cpu_number};
use crate::sync::once::OnceStatic;
use sysdefs::base::param::{PAGE_SHIFT, PAGE_SIZE};

/// The bytes of a special stack: three times what the debug build was seen to use. A session of ddb
/// from an NMI or a double fault, with commands that fault inside it, takes 4,736 bytes; the lines
/// of a fatal double fault, its panic and its stack trace 2,304.
const SPECIAL_STACK: usize = 4 * PAGE_SIZE;

/// The words of a special stack that a frame may use: all but the two above it.
const STACK_WORDS: usize = SPECIAL_STACK / size_of::<u64>() - 2;

/// `gd_ist` of the double fault, as the C's.
const IST_DBLFLT: u8 = 1;
/// `gd_ist` of the non-maskable interrupt, as the C's.
const IST_NMI: u8 = 2;
/// `gd_ist` of the machine check.
const IST_MCHECK: u8 = 3;

/// The vectors that have one: `trap02`, `trap08` and `trap12`.
const VEC_NMI: usize = 2;
const VEC_BPT: usize = 3;
const VEC_DBLFLT: usize = 8;
const VEC_MCHECK: usize = 18;

/// A page of the image that nothing reads or writes, so it may leave the kernel's map
/// ([`remove_guard`]): its bytes are this type's alone, which has no function that reaches them.
#[repr(C, align(4096))]
pub(super) struct GuardPage([AtomicU8; PAGE_SIZE]);

impl GuardPage {
    const fn new() -> Self {
        Self([const { AtomicU8::new(0) }; PAGE_SIZE])
    }
}

/// A stack in pages of its own, over a [`GuardPage`].
#[repr(C, align(4096))]
pub(super) struct GuardedStack<const SIZE: usize> {
    guard: GuardPage,
    _stack: [AtomicU8; SIZE],
}

impl<const SIZE: usize> GuardedStack<SIZE> {
    /// Zero, as all of `.bss`.
    pub(super) const fn new() -> Self {
        Self {
            guard: GuardPage::new(),
            _stack: [const { AtomicU8::new(0) }; SIZE],
        }
    }
}

/// The stack of an exception that cannot trust the one it interrupts (`SETUP_IST_SPECIAL_STACK`).
#[repr(C, align(4096))]
struct SpecialStack {
    guard: GuardPage,
    stack: [AtomicU64; STACK_WORDS],
    /// The CPU's core ([`CpuCore::word`]), 0 before it is installed: the first word over a trap
    /// frame, `FRAMESIZE(%rsp)` in the stub.
    core: AtomicUsize,
    /// The hardware pushes a frame from an address that is a multiple of 16.
    _pad: AtomicUsize,
}

impl SpecialStack {
    const fn new() -> Self {
        Self {
            guard: GuardPage::new(),
            stack: [const { AtomicU64::new(0) }; STACK_WORDS],
            core: AtomicUsize::new(0),
            _pad: AtomicUsize::new(0),
        }
    }

    /// The address the TSS has for it: where the CPU starts to push.
    fn top(&self) -> u64 {
        ptr::from_ref(&self.core).expose_provenance() as u64
    }
}

/// A CPU's own tables (`struct cpu_info_full`, but its `cpu_info`): the TSS and the GDT in the
/// first page, then the stacks.
#[repr(C, align(4096))]
struct CpuTables {
    /// `cif_tss`: a [`X86_64Tss`], by words.
    tss: [AtomicU32; size_of::<X86_64Tss>() / size_of::<u32>()],
    /// `cif_gdt`.
    gdt: [AtomicU64; GDT_SIZE / size_of::<u64>()],
    /// `cif_tramp_stack`: where a trap from ring 3 arrives.
    tramp: SpecialStack,
    /// `cif_dblflt_stack`.
    dblflt: SpecialStack,
    /// `cif_nmi_stack`.
    nmi: SpecialStack,
    /// Not in the C: the machine check's.
    mcheck: SpecialStack,
}

/// `idt`: a gate for each vector, two words each.
#[repr(C, align(4096))]
struct Idt([AtomicU64; 2 * NIDT]);

/// What another CPU starts with, its for good: its tables, then the stack it lands on, which it leaves
/// for its idle thread's.
#[repr(C, align(4096))]
struct ApArea {
    tables: CpuTables,
    stack: GuardedStack<USPACE>,
}

/// The bytes of an [`ApArea`]: whole pages.
pub(super) const AP_AREA: usize = size_of::<ApArea>();

/// The boot CPU's tables.
static BOOT_TABLES: CpuTables = CpuTables::new();

/// The other CPUs', by number.
static AP_TABLES: [OnceStatic<&'static CpuTables>; MAXCPUS] =
    [const { OnceStatic::new() }; MAXCPUS];

/// The IDT of every CPU.
static IDT: Idt = Idt([const { AtomicU64::new(0) }; 2 * NIDT]);

impl CpuTables {
    const fn new() -> Self {
        Self {
            tss: [const { AtomicU32::new(0) }; size_of::<X86_64Tss>() / size_of::<u32>()],
            gdt: [const { AtomicU64::new(0) }; GDT_SIZE / size_of::<u64>()],
            tramp: SpecialStack::new(),
            dblflt: SpecialStack::new(),
            nmi: SpecialStack::new(),
            mcheck: SpecialStack::new(),
        }
    }

    fn stacks(&'static self) -> [&'static SpecialStack; 4] {
        [&self.tramp, &self.dblflt, &self.nmi, &self.mcheck]
    }

    /// The 64-bit member at byte `at` of the TSS, which is a multiple of 4 and no more.
    fn set_tss64(&self, at: usize, value: u64) {
        self.tss[at / 4].store(value as u32, Ordering::Relaxed);
        self.tss[at / 4 + 1].store((value >> 32) as u32, Ordering::Relaxed);
    }

    /// The gates of memory segments, the TSS and its descriptor (`init_x86_64`,
    /// `cpu_enter_pages`).
    fn fill(&'static self) {
        let mem = |sel: u16, limit: usize, type_: u8, dpl: u16| {
            let d = MemSegmentDescriptor::long(limit as u32, type_, dpl as u8);
            self.gdt[gdt_addr_mem(sel)].store(d.0, Ordering::Relaxed);
        };
        let user = (VM_MAXUSER_ADDRESS >> PAGE_SHIFT) - 1;
        mem(GCODE_SEL, 0xf_ffff, SDT_MEMERA, SEL_KPL);
        mem(GDATA_SEL, 0xf_ffff, SDT_MEMRWA, SEL_KPL);
        mem(GUDATA_SEL, user, SDT_MEMRWA, SEL_UPL);
        mem(GUCODE_SEL, user, SDT_MEMERA, SEL_UPL);

        self.set_tss64(offset_of!(X86_64Tss, tss_rsp0), self.tramp.top());
        for (ist, stack) in [
            (IST_DBLFLT, &self.dblflt),
            (IST_NMI, &self.nmi),
            (IST_MCHECK, &self.mcheck),
        ] {
            let at = offset_of!(X86_64Tss, tss_ist) + (usize::from(ist) - 1) * size_of::<u64>();
            self.set_tss64(at, stack.top());
        }
        // An empty I/O map, by setting its offset to the TSS's limit: the upper half of the last
        // word (`tss_iobase`).
        self.tss[offset_of!(X86_64Tss, tss_reserved6) / 4]
            .store((size_of::<X86_64Tss>() as u32) << 16, Ordering::Relaxed);

        let d = SysSegmentDescriptor::pack(
            ptr::from_ref(&self.tss).expose_provenance() as u64,
            size_of::<X86_64Tss>() as u32 - 1,
            SDT_SYS386TSS,
            SEL_KPL as u8,
            true,
            false,
        );
        let sys = gdt_addr_sys(GPROC0_SEL);
        self.gdt[sys].store(d.lo, Ordering::Relaxed);
        self.gdt[sys + 1].store(d.hi, Ordering::Relaxed);
    }

    /// The CPU's core is `core`: what the stub of a special stack makes `%gs`'s base.
    fn name(&'static self, core: &'static CpuCore) {
        // Where the frame of an `iretq` to a program goes: the place of the one that the CPU pushes
        // when it comes from there.
        core.set_intr_rsp(self.tramp.top() - size_of::<IretqFrame>() as u64);
        for stack in self.stacks() {
            stack.core.store(core.word(), Ordering::Release);
        }
    }

    /// `gdt_init_cpu`, `lldt(0)` and `cpu_init_idt`: this CPU uses these tables and the IDT from
    /// now on. Its own alone, and once: a TSS is loaded on one CPU.
    fn load(&'static self, idt: &'static Idt) {
        let gdtr = RegionDescriptor {
            rd_limit: GDT_SIZE as u16 - 1,
            rd_base: ptr::from_ref(&self.gdt).expose_provenance() as u64,
        };
        let idtr = RegionDescriptor {
            rd_limit: size_of::<Idt>() as u16 - 1,
            rd_base: ptr::from_ref(idt).expose_provenance() as u64,
        };
        // SAFETY: the kernel runs in ring 0, where these instructions are allowed. The two
        // operands are locals of the hardware's layout (a limit, then an address) and name `self`
        // and `idt`, which live for ever and which `fill` and `fill_idt` have written: tables are only
        // `BOOT_TABLES`, whose one load is after both (`init_boot_cpu`), and those of `AP_TABLES`,
        // which `prepare_ap` puts there filled and `load_ap` alone loads, on a CPU that the boot CPU
        // starts after its own load, so after `fill_idt`. `GCODE_SEL` is a present
        // 64-bit code segment of ring 0 and `GDATA_SEL` a writable data segment of ring 0, both
        // of base 0: such as `start.S` and `mptramp.S` run with, so the far return goes to the next
        // line and `%rsp` keeps its meaning. `%fs` and `%gs` are not loaded, so their bases stay.
        // The TSS's descriptor is of a TSS that is available, since nothing loaded it before, as
        // `ltr` asks (`init_boot_cpu` runs once, and a CPU's landing once for its tables, by the claim
        // that `mptramp.S` takes), and `ltr` marks it busy in a word that is an atomic.
        // Every gate that is present names a stub of `vector.S` that saves and restores what it
        // uses, on the stack it interrupts or on one that the TSS has. The far return uses two
        // words of the stack, as the block says by not having `nostack`.
        unsafe {
            asm!(
                "lgdt [{gdtr}]",
                "mov ds, {data:e}",
                "mov es, {data:e}",
                "mov ss, {data:e}",
                "push {code}",
                "lea {next}, [rip + 2f]",
                "push {next}",
                "retfq",
                "2:",
                "ltr {tss:x}",
                "lldt {null:x}",
                "lidt [{idtr}]",
                gdtr = in(reg) &raw const gdtr,
                idtr = in(reg) &raw const idtr,
                data = in(reg) u32::from(gsel(GDATA_SEL, SEL_KPL)),
                code = in(reg) u64::from(gsel(GCODE_SEL, SEL_KPL)),
                tss = in(reg) gsyssel(GPROC0_SEL, SEL_KPL),
                null = in(reg) 0u16,
                next = out(reg) _,
                options(preserves_flags)
            );
        }
    }
}

/// Every gate (`setgate`): interrupts masked, ring 0, and ring 3 may ask for the breakpoint alone.
/// Those of the interrupts too, once, before one can come (the module's redesign).
fn fill_idt() {
    for vec in 0..NIDT {
        let ist = match vec {
            VEC_NMI => IST_NMI,
            VEC_DBLFLT => IST_DBLFLT,
            VEC_MCHECK => IST_MCHECK,
            _ => 0,
        };
        let dpl = if vec == VEC_BPT { SEL_UPL } else { SEL_KPL };
        let gate = GateDescriptor::pack(
            if vec < NRSVIDT {
                exception_stub(vec)
            } else {
                intr_stub(vec)
            },
            gsel(GCODE_SEL, SEL_KPL),
            ist,
            SDT_SYS386IGT,
            dpl as u8,
            true,
        );
        IDT.0[2 * vec].store(gate.lo, Ordering::Relaxed);
        IDT.0[2 * vec + 1].store(gate.hi, Ordering::Relaxed);
    }
}

/// The boot CPU's tables, made and loaded: the landing's first act, so an exception from there on
/// says what it was instead of resetting the machine.
pub(super) fn init_boot_cpu() {
    BOOT_TABLES.fill();
    fill_idt();
    BOOT_TABLES.load(&IDT);
}

/// Another CPU's tables, for the one whose core is `core`: the first pages of its start's memory, the
/// [`AP_AREA`] bytes at `area`, written and named; and the pages under its stacks taken out of the
/// kernel's map. `None`, and nothing done, for a CPU that has some.
///
/// The caller gives that memory to the CPU for good (`mptramp.rs`), and nothing else has it.
pub(super) fn prepare_ap(area: usize, core: &'static CpuCore) -> Option<()> {
    let slot = &AP_TABLES[core.number()];
    if slot.is_set() || !area.is_multiple_of(align_of::<ApArea>()) {
        return None;
    }
    // SAFETY: `area` is the exposed address of `AP_AREA` bytes, on a boundary of `ApArea`'s (checked),
    // of a wired buffer of the kernel's map (`KmBuf`) that `hal::cpu::start` checked to be as large,
    // zeroed when it was allocated, and moved into the CPU's claim, which keeps it for ever once a
    // CPU may have been told of it: the caller's one use of a claim that it holds alone. So it is
    // mapped and written, and nothing else has a reference to it. Every member is an atomic word or
    // an array of them, for which zeros are a value, and which the CPUs may share.
    let area: &'static ApArea = unsafe { &*ptr::with_exposed_provenance::<ApArea>(area) };
    area.tables.fill();
    area.tables.name(core);
    // `curcpu()` there reads it, by the `%gs` that `mptramp.S` sets.
    core.set_this();
    remove_guard(&area.stack.guard);
    for stack in area.tables.stacks() {
        remove_guard(&stack.guard);
    }
    slot.set(&area.tables).ok()
}

/// The running CPU, which is not the boot's, uses its tables from now on: its landing's first act.
/// Whether it has any.
pub(super) fn load_ap() -> bool {
    let Some(tables) = AP_TABLES[cpu_number()].get() else {
        return false;
    };
    tables.load(&IDT);
    true
}

/// The running CPU's tables. A CPU's `%gs` is its own when anything asks: the ways in put it there.
fn mine() -> &'static CpuTables {
    match AP_TABLES[cpu_number()].get() {
        Some(tables) => tables,
        None => &BOOT_TABLES,
    }
}

/// `cpu_reset`'s last way, and `hal::panic`'s: the processor is given an IDT with no gate and then a
/// fault, which it can deliver no more than the double fault that follows. Three in a row is the
/// shutdown that a PC's board answers with a reset. The kernel's own IDT stays as it is, for the
/// other CPUs. Nothing of the kernel's is asked for: it is so before the tables of this file are
/// loaded, too.
pub fn triple_fault() -> ! {
    let idtr = RegionDescriptor {
        rd_limit: 0,
        rd_base: 0,
    };
    // SAFETY: the kernel runs in ring 0, where `lidt` is allowed, and its operand is a local of the
    // hardware's layout. A table of one byte has no gate, so whatever comes to this CPU from then on,
    // `ud2`'s exception, an interrupt or an NMI, enters no code at all: neither the kernel's, which
    // might find what this CPU left half done, nor what address 0 has, since the limit is checked
    // before a gate is read. So it is with whatever GDT and stack the CPU has. The CPU stops there,
    // in shutdown, or the board resets it. Nothing runs after `ud2`, as `noreturn` says; should an
    // emulator step over it, the jump goes back.
    unsafe {
        asm!(
            "lidt [{idtr}]",
            "2:",
            "ud2",
            "jmp 2b",
            idtr = in(reg) &raw const idtr,
            options(noreturn)
        );
    }
}

/// The boot CPU's core is `core`. Before the register names it ([`super::cpu::set_current`]), so
/// that an NMI in between puts back what it finds and reads a core that lives.
pub(super) fn name_core(core: &'static CpuCore) {
    BOOT_TABLES.name(core);
}

/// Whether `frame` is where the way in of an NMI, a double fault or a machine check from a program
/// leaves its trap frame: under the top of that event's stack, of this CPU's.
pub(super) fn is_special_frame(frame: usize) -> bool {
    let tables = mine();
    [&tables.dblflt, &tables.nmi, &tables.mcheck]
        .iter()
        .any(|stack| stack.top() as usize - FRAMESIZE == frame)
}

/// Whether `rsp` is in this CPU's NMI's stack: the interrupted code is the NMI's own, and
/// an `iretq` to it would let the next NMI in, onto the frame of the first.
pub(super) fn on_nmi_stack(rsp: u64) -> bool {
    let nmi = &mine().nmi;
    (ptr::from_ref(&nmi.stack).addr() as u64..=nmi.top()).contains(&rsp)
}

/// An address in the middle of the boot stack's guard page, for the self-test that pushes there.
#[cfg(feature = "qemu")]
pub(super) fn boot_guard() -> u64 {
    ptr::from_ref(&BOOTSTACK.guard).addr() as u64 + PAGE_SIZE as u64 / 2
}

/// The page under each stack of the boot CPU taken out of the kernel's map, once there is a pmap to
/// take it from.
pub(super) fn guard_stacks() {
    remove_guard(&BOOTSTACK.guard);
    for stack in BOOT_TABLES.stacks() {
        remove_guard(&stack.guard);
    }
}

const _: () = {
    // The TSS and the GDT are in one page, which the CPU reads without a translation of its own.
    assert!(offset_of!(CpuTables, gdt) + GDT_SIZE < PAGE_SIZE);
    // The word the stub reads is the first over the frame, and the CPU pushes from a multiple
    // of 16.
    assert!(offset_of!(SpecialStack, core).is_multiple_of(16) && FRAMESIZE.is_multiple_of(16));
    assert!(size_of::<SpecialStack>() == PAGE_SIZE + SPECIAL_STACK);
    // Whole pages, the stack last: `hal::cpu::start` counts its top from the end.
    assert!(AP_AREA.is_multiple_of(PAGE_SIZE));
    assert!(offset_of!(ApArea, stack) + PAGE_SIZE + USPACE == AP_AREA);
    // `tss_iobase` is the upper half of the TSS's last word.
    assert!(offset_of!(X86_64Tss, tss_iobase) == offset_of!(X86_64Tss, tss_reserved6) + 2);
};
/* </CODE> */

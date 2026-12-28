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
 * Copyright (c) 2003 Wasabi Systems, Inc.
 * All rights reserved.
 *
 * Written by Frank van der Linden for Wasabi Systems, Inc.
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
 *      This product includes software developed for the NetBSD Project by
 *      Wasabi Systems, Inc.
 * 4. The name of Wasabi Systems, Inc. may not be used to endorse
 *    or promote products derived from this software without specific prior
 *    written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY WASABI SYSTEMS, INC. ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL WASABI SYSTEMS, INC
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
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
 * Copyright (c) 1990 The Regents of the University of California.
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
 *	@(#)cpu.h	5.4 (Berkeley) 5/9/91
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
//! Who an amd64 processor is: its maker, its model, its features and its place among the others,
//! asked of `cpuid` and printed as the C prints it.
//!
//! Upstream: sys/arch/amd64/amd64/identcpu.c @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/amd64/machdep.c @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/include/cpu.h @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/amd64/cpu.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/identcpu.rs@e8249449d905
//! LZ: sys/arch/amd64/amd64/machdep.rs@e8249449d905
//! LZ: sys/arch/amd64/include/cpu.rs@e8249449d905
//! LZ: sys/arch/amd64/amd64/cpu.rs@e8249449d905
//!
//! ## Redesign
//! - The C's `identifycpu` asks, decides, prints and stores in the CPU's record by turns. Here what
//!   it asks is a [`Processor`], where it prints a writer, and what it finds an [`Identity`], which
//!   the CPU's record keeps and nobody changes: a test has any processor it likes.
//! - `cpuid_level`, `cpu_vendor`, `cpu_id`, `cpu_feature`, `cpu_ebxfeature` and `cpu_ecxfeature`,
//!   which the C's `locore0.S` stores one by one, are [`BootCpu`], read once.
//! - What an application processor prints is where it differs from the one before it, which the C
//!   finds in seven statics and a pointer to that one's record; here it is one value, [`Said`],
//!   which each processor is given and leaves its own in. With it goes what all of them have
//!   (`cpu_feature`, `cpu_ecxfeature`).
//! - The frequency's count is [`Processor::cycles`]: a tenth of a second by the counter asked for.
//!   `cpu_freq_ctr`'s own conditions are [`counts_cycles`]'s.
//! - What `cpu.c` does to a processor by who it is, its registers' fixes and `mwait`'s sizes, is
//!   decided here ([`msr_fixes`], [`cpu_init_mwait`]) and done by `cpu.rs`, which only that machine
//!   compiles. So is what the kernel does against its guesses ([`protections`]).
//!
//! ## Deviations
//! - What the C starts from here is not a processor's identity and is its caller's, `cpu.rs`: the
//!   time stamp counter as a clock, the sensors, the patched instructions, the speed's control and
//!   vmm(4); the ones that are still to come are said there.
//! - The line `MELTDOWN` says that the kernel keeps its page tables apart from the program's
//!   (N10.7.3), so it is not printed until it does; nor is `-MELTDOWN`, another processor's that
//!   would not need it.
//! - Whether the kernel is a guest with encrypted memory (SEV) is not asked: the start does not run
//!   as one (`hal`'s `start.rs`), and the line that says so is not here.
//! - A processor's topology with fewer logical processors than cores has no bits for its threads
//!   (OPENBSD_BUGS 1547).

use core::fmt::{self, Write};

use super::cacheinfo::{Caches, x86_print_cacheinfo};
#[allow(clippy::wildcard_imports, reason = "a header of constants")]
use super::specialreg::*;
use super::tsc::{Pace, TscCpu};
use crate::base::prf::{Bitmask, Str};
use crate::sched::{CPUTYP_E, CPUTYP_L, CPUTYP_P, CPUTYP_SMT};

/// The four registers that `cpuid` answers in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs, reason = "each is the register of its name")]
pub struct CpuidWords {
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
}

/// What counts a processor's cycles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Counter {
    /// The time stamp counter, `cpu_freq`'s.
    Tsc,
    /// Fixed counter 1, which counts only while the processor runs, `cpu_freq_ctr`'s.
    Unhalted,
}

/// What the identification asks the processor it runs on.
pub trait Processor {
    /// `CPUID_LEAF(code, leaf, ...)`.
    fn cpuid(&self, code: u32, leaf: u32) -> CpuidWords;
    /// `rdmsr_safe(MSR_MISC_ENABLE)`.
    fn misc_enable(&self) -> Option<u64>;
    /// `rdmsr(MSR_ARCH_CAPABILITIES)`'s low half, of a processor whose leaf 7 announces it.
    fn arch_capabilities(&self) -> u32;
    /// The microcode's revision, by the way of `vendor`: AMD's or Intel's.
    fn patch_level(&self, vendor: Vendor) -> u32;
    /// `tsc_identify(ci)`: what is known of the processor's time stamp counter, before anything is
    /// measured by it.
    fn tsc_identify(&self, tsc: &TscCpu);
    /// The cycles of a tenth of a second; `None` when the counter is somebody else's.
    fn cycles(&self, counter: Counter) -> Option<u64>;
}

/// `enum cpu_vendor`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Vendor {
    /// `CPUV_UNKNOWN`.
    #[default]
    Unknown,
    /// `CPUV_AMD`.
    Amd,
    /// `CPUV_INTEL`.
    Intel,
    /// `CPUV_VIA`.
    Via,
}

impl Vendor {
    /// The vendor string, mapped to its maker (`cpu_set_vendor`).
    fn of(name: &[u8; 12]) -> Self {
        match name {
            b"AuthenticAMD" => Self::Amd,
            b"GenuineIntel" => Self::Intel,
            b"CentaurHauls" => Self::Via,
            _ => Self::Unknown,
        }
    }
}

/// What a processor says of itself first; the boot's, before there is a console to say it on.
#[derive(Clone, Copy, Debug, Default)]
pub struct BootCpu {
    /// `cpuid_level`: the last leaf it answers.
    pub level: u32,
    /// `cpu_vendor`: leaf 0's name of the maker.
    pub name: [u8; 12],
    /// The maker, as `cpu_set_vendor` maps the name.
    pub vendor: Vendor,
    /// `cpu_id`: leaf 1's `%eax`.
    pub signature: u32,
    /// `cpu_ebxfeature`.
    pub ebx: u32,
    /// `cpu_ecxfeature`.
    pub ecx: u32,
    /// `cpu_feature`: leaf 1's `%edx`, and `CPUID_NXE` of leaf 0x80000001's.
    pub edx: u32,
}

impl BootCpu {
    /// Asks `cpu`, the processor this runs on.
    pub fn read(cpu: &dyn Processor) -> Self {
        let zero = cpu.cpuid(0, 0);
        let mut name = [0; 12];
        for (to, from) in name
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip([zero.ebx, zero.edx, zero.ecx])
        {
            to.copy_from_slice(&from.to_le_bytes());
        }
        let one = cpu.cpuid(1, 0);
        let nxe = cpu.cpuid(0x8000_0001, 0).edx & CPUID_NXE;
        Self {
            level: zero.eax,
            name,
            vendor: Vendor::of(&name),
            signature: one.eax,
            ebx: one.ebx,
            ecx: one.ecx,
            edx: one.edx | nxe,
        }
    }

    /// Whether the processor is a hypervisor's.
    pub fn is_guest(&self) -> bool {
        self.ecx & CPUIDECX_HV != 0
    }
}

/// The length of `cpu_model`, its zero counted.
const MODEL_LEN: usize = 48;

/// What the C's `cpu_info` has of a processor's identity.
#[derive(Clone, Copy, Debug)]
pub struct Identity {
    /// `ci_cpuid_level`.
    pub level: u32,
    /// `ci_vendor`.
    pub vendor: Vendor,
    /// `ci_signature`.
    pub signature: u32,
    /// `ci_family`.
    pub family: u32,
    /// `ci_model`.
    pub model: u32,
    /// `cpu_model`: the brand, without the spaces it does not need.
    pub brand: [u8; MODEL_LEN],
    /// `ci_pnfeatset`: the last leaf of the second list.
    pub pnfeatset: u32,
    /// `ci_efeature_ecx`.
    pub efeature_ecx: u32,
    /// `ci_feature_sefflags_ebx`.
    pub sefflags_ebx: u32,
    /// `ci_feature_sefflags_ecx`.
    pub sefflags_ecx: u32,
    /// `ci_feature_sefflags_edx`.
    pub sefflags_edx: u32,
    /// `ci_feature_tpmflags`.
    pub tpmflags: u32,
    /// Leaf 6's `%ecx`: whether the effective frequency can be read.
    pub tpm_ecxflags: u32,
    /// `ci_cflushsz`: what `clflush` writes back.
    pub cflushsz: usize,
    /// `CPUF_CONST_TSC`: the time stamp counter's rate does not follow the processor's speed.
    pub const_tsc: bool,
    /// `CPUF_INVAR_TSC`: nor stops when it sleeps.
    pub invar_tsc: bool,
    /// The cycles of a second.
    pub freq: u64,
    /// The processor has Meltdown, and its kernel's memory is a program's to guess.
    pub meltdown: bool,
    /// `ci_feature_amdspec_ebx`: what an AMD one has against speculation; 0 of another.
    pub amdspec_ebx: u32,
    /// `MSR_ARCH_CAPABILITIES` of an Intel one that has it: which of its kind's faults it has not.
    pub arch_capabilities: u32,
    /// Where it is among the others.
    pub place: Place,
}

impl Default for Identity {
    fn default() -> Self {
        Self {
            level: 0,
            vendor: Vendor::Unknown,
            signature: 0,
            family: 0,
            model: 0,
            brand: [0; MODEL_LEN],
            pnfeatset: 0,
            efeature_ecx: 0,
            sefflags_ebx: 0,
            sefflags_ecx: 0,
            sefflags_edx: 0,
            tpmflags: 0,
            tpm_ecxflags: 0,
            cflushsz: 0,
            const_tsc: false,
            invar_tsc: false,
            freq: 0,
            meltdown: false,
            amdspec_ebx: 0,
            arch_capabilities: 0,
            place: Place::default(),
        }
    }
}

impl Identity {
    /// `cpuspeed`: the frequency in MHz, as `hw.cpuspeed` has it.
    pub fn mhz(&self) -> u64 {
        (self.freq + 4999) / 1_000_000
    }

    /// Whether a load of the floating point state leaves the x87 pointers and opcode as they were:
    /// AMD's processors, but those whose leaf 0x80000008 says that they load them (`RstrFpErrPtrs`,
    /// a name of its manual's).
    pub fn leaves_x87_pointers(&self, cpu: &dyn Processor) -> bool {
        const RSTR_FP_ERR_PTRS: u32 = 1 << 2;
        self.vendor == Vendor::Amd
            && leaf(cpu, self.pnfeatset, 0x8000_0008, 0).ebx & RSTR_FP_ERR_PTRS == 0
    }
}

/// `cpu_topology`'s answer: which thread of which core of which package, and of what kind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Place {
    /// `ci_smt_id`.
    pub smt: u32,
    /// `ci_core_id`.
    pub core: u32,
    /// `ci_pkg_id`.
    pub package: u32,
    /// `ci_cputype` (`CPUTYP_*`).
    pub cputype: i32,
}

/// The brand of leaves 0x80000002 to 0x80000004 without leading, trailing and duplicated spaces;
/// what the C calls a processor that has none.
fn brand(cpu: &dyn Processor) -> [u8; MODEL_LEN] {
    let mut raw = [0; MODEL_LEN];
    for (code, sixteen) in (0x8000_0002..).zip(raw.as_chunks_mut::<16>().0.iter_mut()) {
        let CpuidWords { eax, ebx, ecx, edx } = cpu.cpuid(code, 0);
        for (to, from) in sixteen
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip([eax, ebx, ecx, edx])
        {
            to.copy_from_slice(&from.to_le_bytes());
        }
    }
    // As strlcpy(9): the last byte is the zero's.
    let raw = &raw[..MODEL_LEN - 1];
    let raw = raw.split(|&c| c == 0).next().unwrap_or(raw);

    let mut brand = [0; MODEL_LEN];
    let mut len = 0;
    for word in raw.split(|&c| c == b' ').filter(|w| !w.is_empty()) {
        if len > 0 {
            brand[len] = b' ';
            len += 1;
        }
        brand[len..len + word.len()].copy_from_slice(word);
        len += word.len();
    }
    if len == 0 {
        let none = b"Opteron or Athlon 64";
        brand[..none.len()].copy_from_slice(none);
    }
    brand
}

/// Whether the processor has the counter of the cycles it runs, and one that a second is measured
/// by (`cpu_freq_ctr`): `eax` and `edx` are leaf 0xa's.
fn counts_cycles(const_tsc: bool, eax: u32, edx: u32) -> bool {
    const_tsc && eax & CPUIDEAX_VERID > 1 && cpuidedx_num_fc(edx) > 1
}

/// What the processors before this one said: `identifycpu`'s own statics, `prevci`'s record and what
/// they all have. The boot's is told it with `None`, prints all it has and leaves the first.
#[derive(Clone, Copy, Debug, Default)]
pub struct Said {
    /// `cpu_feature`: what every processor so far has of leaf 1's `%edx`, and `CPUID_NXE`.
    pub cpu_feature: u32,
    /// `cpu_ecxfeature`: the same of its `%ecx`.
    pub cpu_ecxfeature: u32,
    /// The flags' words of the last one.
    words: Words,
    /// `prevcpu_perf_eax` and `prevcpu_perf_edx`.
    perf: (u32, u32),
    /// `prevcpu_arch_capa`.
    arch_capabilities: u32,
    /// `prev_cache`.
    caches: Caches,
}

/// The words of flags that a processor's lines are made of, by the leaf they come from.
#[derive(Clone, Copy, Debug, Default)]
struct Words {
    /// `%edx` and `%ecx` of leaf 1.
    one: [u32; 2],
    /// `%eax` and `%ecx` of leaf 6.
    six: [u32; 2],
    /// `%ebx`, `%ecx` and `%edx` of leaf 7.
    seven: [u32; 3],
    /// `%edx` of leaf 7's second.
    seven_two: [u32; 1],
    /// `%eax` of leaf 0xd's first.
    xsave: [u32; 1],
    /// `%edx` and `%ecx` of leaf 0x80000001.
    far_one: [u32; 2],
    /// `%edx` of leaf 0x80000007.
    apmi: [u32; 1],
    /// `%ebx` of leaf 0x80000008.
    spec: [u32; 1],
    /// `%eax`, `%ecx` and `%edx` of leaf 0x8000001f.
    sev: [u32; 3],
}

/// A register of a leaf, and its bits' names.
type LeafRegister = (&'static str, &'static [u8]);

/// `%b` of what `value` has not of `before`, after a `-`, and of what it has more, after a `+`
/// (`pbitdiff`).
fn pbitdiff(w: &mut dyn Write, value: u32, before: u32, bits: &'static [u8]) -> fmt::Result {
    for (sign, some) in [("-", before & !value), ("+", value & !before)] {
        if some != 0 {
            write!(w, "{sign}{}", Bitmask(some.into(), bits))?;
        }
    }
    Ok(())
}

/// `pcpuid`, `pcpuid2` and `pcpuid3`: what one leaf says, a register each. Of the first processor,
/// those that are not zero; of another, those that are not as `before`, the last one's, by their
/// difference.
fn pcpuid<const N: usize>(
    w: &mut dyn Write,
    name: &str,
    leaf: &str,
    registers: [LeafRegister; N],
    now: [u32; N],
    before: Option<[u32; N]>,
) -> fmt::Result {
    let base = before.unwrap_or([0; N]);
    if now == base {
        return Ok(());
    }
    write!(w, "\n{name}: cpuid {leaf}")?;
    for ((register, bits), (value, base)) in registers.into_iter().zip(now.into_iter().zip(base)) {
        if value == base {
            continue;
        }
        write!(w, " {register}=")?;
        if before.is_some() {
            pbitdiff(w, value, base, bits)?;
        } else {
            write!(w, "{}", Bitmask(value.into(), bits))?;
        }
    }
    Ok(())
}

/// `print_perf_cpuid`: the performance counters, as leaf 0xa has them in `%eax` and `%edx`; of
/// another processor than the first, only when they are not those of the last that printed them,
/// `last`.
fn print_perf_cpuid(
    w: &mut dyn Write,
    name: &str,
    (eax, edx): (u32, u32),
    first: bool,
    last: &mut (u32, u32),
) -> fmt::Result {
    let version = eax & CPUIDEAX_VERID;
    let same = |new: u32, old: u32, bits: u32| (new ^ old) & bits == 0;
    if first {
        if version == 0 {
            return Ok(());
        }
    } else if same(eax, last.0, 0x00ff_ffff) && same(edx, last.1, 0x1fff) {
        // no difference on the bits we care about
        return Ok(());
    }
    *last = (eax, edx);
    write!(w, "\n{name}: cpuid a vers={version}")?;
    if version == 0 {
        return Ok(());
    }
    write!(
        w,
        ", gp={}, gpwidth={}",
        cpuideax_num_gc(eax),
        cpuideax_bit_gc(eax)
    )?;
    if version > 1 {
        write!(
            w,
            ", ff={}, ffwidth={}",
            cpuidedx_num_fc(edx),
            cpuidedx_bit_fc(edx)
        )?;
    }
    Ok(())
}

/// `CPUID(...)` of a leaf that the processor may not have: zeros then.
fn leaf(cpu: &dyn Processor, last: u32, code: u32, leaf: u32) -> CpuidWords {
    if last >= code {
        cpu.cpuid(code, leaf)
    } else {
        CpuidWords::default()
    }
}

/// `identifycpu(ci)` of the processor it runs on, whose first answers are `boot`, printed on `w` as
/// `name`, which is processor `unit`; `said` is what the ones before it said, `None` for the boot's,
/// and what they and this one did after it. `None`, with nothing more printed, when its firmware
/// keeps `cpuid` from saying how big the extended states are: the C's panic, its caller's.
pub fn identifycpu(
    w: &mut dyn Write,
    name: &str,
    unit: u32,
    cpu: &dyn Processor,
    boot: &BootCpu,
    said: &mut Option<Said>,
) -> Result<Option<Identity>, fmt::Error> {
    let first = said.is_none();
    // Let them be the common bits
    let mut now = said.unwrap_or(Said {
        cpu_feature: boot.edx,
        cpu_ecxfeature: boot.ecx,
        ..Said::default()
    });
    now.cpu_feature &= boot.edx;
    now.cpu_ecxfeature &= boot.ecx;
    let guest = now.cpu_ecxfeature & CPUIDECX_HV != 0;

    let vendor = boot.vendor;
    let pnfeatset = cpu.cpuid(0x8000_0000, 0).eax;
    let extended = cpu.cpuid(0x8000_0001, 0);
    let feature_flags = boot.edx & !CPUID_NXE;
    let (mut family, mut model) = (boot.signature >> 8 & 0x0f, boot.signature >> 4 & 0x0f);
    if family == 0x6 || family == 0xf {
        family += boot.signature >> 20 & 0xff;
        model += (boot.signature >> 16 & 0x0f) << 4;
    }
    let apmi_edx = leaf(cpu, pnfeatset, 0x8000_0007, 0).edx;

    let itsc = apmi_edx & CPUIDEDX_ITSC != 0;
    let tsc = feature_flags & CPUID_TSC != 0;
    let const_tsc = tsc
        && match vendor {
            Vendor::Intel => family == 0x0f && model >= 0x03 || family == 0x06 && model >= 0x0e,
            Vendor::Via => model >= 0x0f,
            // Invariant TSC indicates constant TSC on AMD
            Vendor::Amd => itsc,
            Vendor::Unknown => false,
        };

    // There is one clock, and the boot processor's is taken for it.
    if first {
        cpu.tsc_identify(&TscCpu {
            vendor,
            family,
            model,
            level: boot.level,
            rdtscp: extended.edx & CPUID_RDTSCP != 0,
            pace: if const_tsc && itsc {
                Pace::Steady
            } else if tsc {
                Pace::Varies
            } else {
                Pace::None
            },
            guest,
        });
    }

    let perf = leaf(cpu, boot.level, 0xa, 0);
    let unhalted = counts_cycles(const_tsc, perf.eax, perf.edx)
        .then(|| cpu.cycles(Counter::Unhalted))
        .flatten()
        .filter(|&cycles| cycles != 0);
    let cycles = unhalted.or_else(|| cpu.cycles(Counter::Tsc)).unwrap_or(0);

    let seff = leaf(cpu, boot.level, 0x7, 0);
    let seff2_edx = if seff.eax >= 2 {
        cpu.cpuid(0x7, 2).edx
    } else {
        0
    };
    let tpm = leaf(cpu, boot.level, 0x6, 0);
    let arat = if vendor == Vendor::Amd && family >= 0x12 {
        TPM_ARAT
    } else {
        0
    };

    let mut id = Identity {
        level: boot.level,
        vendor,
        signature: boot.signature,
        family,
        model,
        brand: brand(cpu),
        pnfeatset,
        efeature_ecx: extended.ecx,
        sefflags_ebx: seff.ebx,
        // SEFF0ECX_OSPKE is set late on AP
        sefflags_ecx: seff.ecx & !SEFF0ECX_OSPKE,
        sefflags_edx: seff.edx,
        tpmflags: tpm.eax | arat,
        tpm_ecxflags: tpm.ecx,
        // cflush cacheline size is equal to bits 15-8 of ebx * 8
        cflushsz: (boot.ebx >> 8 & 0xff) as usize * 8,
        const_tsc,
        invar_tsc: tsc && itsc,
        freq: cycles * 10,
        meltdown: vendor == Vendor::Intel,
        amdspec_ebx: 0,
        arch_capabilities: 0,
        place: Place::default(),
    };

    write!(w, "{name}: {}", Str(&id.brand))?;
    if id.freq != 0 {
        let hundredths = (id.freq + 4999) / 10_000 % 100;
        write!(w, ", {}.{hundredths:02} MHz", id.mhz())?;
    }
    write!(
        w,
        ", {family:02x}-{model:02x}-{:02x}",
        boot.signature & 0x0f
    )?;
    if !guest && matches!(vendor, Vendor::Amd | Vendor::Intel) {
        let level = cpu.patch_level(vendor);
        if level != 0 {
            write!(w, ", patch {level:08x}")?;
        }
    }

    now.words = Words {
        one: [feature_flags, boot.ecx],
        six: [id.tpmflags, id.tpm_ecxflags],
        seven: [id.sefflags_ebx, id.sefflags_ecx, id.sefflags_edx],
        seven_two: [seff2_edx],
        // xsave subfeatures
        xsave: [leaf(cpu, boot.level, 0xd, 1).eax],
        far_one: [extended.edx, extended.ecx],
        apmi: [apmi_edx],
        ..Words::default()
    };
    let before = said.map(|s| s.words);
    pcpuid(
        w,
        name,
        "1",
        [("edx", CPUID_EDX_BITS), ("ecx", CPUID_ECX_BITS)],
        now.words.one,
        before.map(|b| b.one),
    )?;
    pcpuid(
        w,
        name,
        "6",
        [("eax", TPM_EAX_BITS), ("ecx", TPM_ECX_BITS)],
        now.words.six,
        before.map(|b| b.six),
    )?;
    pcpuid(
        w,
        name,
        "7.0",
        [
            ("ebx", SEFF0_EBX_BITS),
            ("ecx", SEFF0_ECX_BITS),
            ("edx", SEFF0_EDX_BITS),
        ],
        now.words.seven,
        before.map(|b| b.seven),
    )?;
    pcpuid(
        w,
        name,
        "7.2",
        [("edx", SEFF2_EDX_BITS)],
        now.words.seven_two,
        before.map(|b| b.seven_two),
    )?;
    print_perf_cpuid(w, name, (perf.eax, perf.edx), first, &mut now.perf)?;
    pcpuid(
        w,
        name,
        "d.1",
        [("eax", XSAVE_BITS)],
        now.words.xsave,
        before.map(|b| b.xsave),
    )?;
    pcpuid(
        w,
        name,
        "80000001",
        [("edx", CPUIDE_EDX_BITS), ("ecx", CPUIDE_ECX_BITS)],
        now.words.far_one,
        before.map(|b| b.far_one),
    )?;
    pcpuid(
        w,
        name,
        "80000007",
        [("edx", CPUID_APMI_EDX_BITS)],
        now.words.apmi,
        before.map(|b| b.apmi),
    )?;

    // speculation control features
    if vendor == Vendor::Amd {
        id.amdspec_ebx = leaf(cpu, pnfeatset, 0x8000_0008, 0).ebx;
        now.words.spec = [id.amdspec_ebx];
        if pnfeatset >= 0x8000_0008 {
            pcpuid(
                w,
                name,
                "80000008",
                [("ebx", CPUID_AMDSPEC_EBX_BITS)],
                now.words.spec,
                before.map(|b| b.spec),
            )?;
        }
    } else if vendor == Vendor::Intel && id.sefflags_edx & SEFF0EDX_ARCH_CAP != 0 {
        let msr = cpu.arch_capabilities();
        let last = now.arch_capabilities;
        if msr != last {
            write!(w, "\n{name}: msr {MSR_ARCH_CAPABILITIES:x}=")?;
            if first {
                write!(w, "{}", Bitmask(msr.into(), ARCH_CAP_MSR_BITS))?;
            } else {
                pbitdiff(w, msr, last, ARCH_CAP_MSR_BITS)?;
            }
        }
        now.arch_capabilities = msr;
        id.meltdown = msr & ARCH_CAP_RDCL_NO == 0;
        id.arch_capabilities = msr;
    }

    // AMD secure memory encryption and encrypted virtualization features
    if vendor == Vendor::Amd && pnfeatset >= CPUID_AMD_SEV_CAP {
        let sev = cpu.cpuid(CPUID_AMD_SEV_CAP, 0);
        now.words.sev = [sev.eax, sev.ecx, sev.edx];
        pcpuid(
            w,
            name,
            "8000001F",
            [
                ("eax", CPUID_AMDSEV_EAX_BITS),
                ("ecx", NO_BITS),
                ("edx", NO_BITS),
            ],
            now.words.sev,
            before.map(|b| b.sev),
        )?;
    }

    w.write_str("\n")?;
    if now.cpu_ecxfeature & CPUIDECX_XSAVE != 0 && boot.level < 0xd {
        return Ok(None);
    }
    x86_print_cacheinfo(w, name, cpu, &id, first, &mut now.caches)?;
    id.place = cpu_topology(w, unit, cpu, &id)?;
    *said = Some(now);
    Ok(Some(id))
}

/// `mask_width(x)`: the bits of the mask that `x` things need.
fn mask_width(x: u32) -> u32 {
    let mask = match x {
        0 => 0,
        _ if x.is_power_of_two() => x - 1,
        _ => (x << 1) - 1,
    };
    mask.bit_width()
}

/// `cpu_topology(ci)`: the processor's place, printed as `cpu<unit>`'s. It must run on the processor
/// itself. One that does not say is a core of its own, `unit`, and prints nothing.
fn cpu_topology(
    w: &mut dyn Write,
    unit: u32,
    cpu: &dyn Processor,
    id: &Identity,
) -> Result<Place, fmt::Error> {
    let unknown = Place {
        core: unit,
        cputype: CPUTYP_P,
        ..Place::default()
    };
    // We need at least apicid at CPUID 1
    if id.level < 1 {
        return Ok(unknown);
    }
    let one = cpu.cpuid(1, 0);
    // Initial apicid
    let apicid = one.ebx >> 24;

    let mut place = Place::default();
    let mut kind = "P";
    if id.vendor == Vendor::Amd {
        // We need at least apicid at CPUID 0x80000008
        if id.pnfeatset < 0x8000_0008 {
            return Ok(unknown);
        }
        let core_bits = cpu.cpuid(0x8000_0008, 0).ecx >> 12 & 0xf;
        // per core
        let nthreads = if id.pnfeatset >= 0x8000_001e {
            (cpu.cpuid(0x8000_001e, 0).ebx >> 8 & 0xf) + 1
        } else {
            1
        };
        // Shift the core_bits off to get at the pkg bits, and get rid of them
        place.package = apicid >> core_bits;
        let thread = apicid & ((1 << core_bits) - 1);
        // Cut the logical thread into core id, and smt id in a core
        place.core = thread / nthreads;
        place.smt = thread % nthreads;
    } else if id.vendor == Vendor::Intel {
        // We only support leaf 1/4 detection
        if id.level < 4 {
            return Ok(unknown);
        }
        let max_apicid = one.ebx >> 16 & 0xff;
        let max_coreid = (cpu.cpuid(4, 0).eax >> 26 & 0x3f) + 1;
        let smt_bits = mask_width(max_apicid / max_coreid);
        let pkg_bits = max_coreid.ilog2() + smt_bits;
        place.smt = apicid & ((1 << smt_bits) - 1);
        place.core = (apicid & ((1 << pkg_bits) - 1)) >> smt_bits;
        place.package = apicid >> pkg_bits;

        if id.level >= 0x1a && cpu.cpuid(0x1a, 0).eax >> 24 == 0x20 {
            if cpu.cpuid(4, 3).eax == 0 {
                // No L3 cache is classified as Lethargic
                place.cputype |= CPUTYP_L;
                kind = "L";
            } else {
                place.cputype |= CPUTYP_E;
                kind = "E";
            }
        }
    } else {
        return Ok(unknown);
    }
    if place.cputype == 0 {
        place.cputype = CPUTYP_P;
    }
    let mut smt = "";
    if place.smt != 0 {
        place.cputype |= CPUTYP_SMT;
        smt = "S";
    }
    writeln!(
        w,
        "cpu{unit}: smt {}, core {}, package {}, type {smt}{kind}",
        place.smt, place.core, place.package
    )?;
    Ok(place)
}

/// What `cpu_fix_msrs` turns on or off in a processor's registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fix {
    /// The fast string instructions on, where the firmware left them off.
    FastStrings,
    /// Silicon debug off, and locked.
    SiliconDebug,
    /// `amd64_errata()`: the table of AMD's errata by revision.
    Errata,
    /// `lfence` waits for the instructions before it ("Mitigation G-2" of AMD's paper).
    SerializeLfence,
    /// Zen 2's: Zenbleed, and the operation cache's corruption.
    Zen2,
    /// Zen's floating point divider keeps no state (AMD-SB-7053).
    Divider,
}

/// The ones that the processor `id`, whose first answers are `boot`, is to have, in the C's order.
/// A hypervisor's guest leaves AMD's to it.
pub fn msr_fixes(id: &Identity, boot: &BootCpu) -> impl Iterator<Item = Fix> {
    let (family, model) = (id.family, id.model);
    let (intel, amd) = (id.vendor == Vendor::Intel, id.vendor == Vendor::Amd);
    let bare_amd = amd && !boot.is_guest();
    [
        (
            Fix::FastStrings,
            intel && (family > 6 || family == 6 && model >= 0xd),
        ),
        (Fix::SiliconDebug, intel && boot.ecx & CPUIDECX_SDBG != 0),
        (Fix::Errata, amd),
        // Every family from 10h on has the register, but 11h, whose `lfence` always waits.
        (
            Fix::SerializeLfence,
            bare_amd && family >= 0x10 && family != 0x11,
        ),
        (Fix::Zen2, bare_amd && family == 0x17 && model >= 0x31),
        (Fix::Divider, bare_amd && family == 0x17 && model <= 0x2f),
    ]
    .into_iter()
    .filter_map(|(fix, wanted)| wanted.then_some(fix))
}

/// What a kernel does for a processor whose guesses at what comes next can be seen, or steered, by a
/// program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protection {
    /// A page table of its own for a program, without the kernel: Meltdown.
    Tables,
    /// The branch predictors' own registers: IBRS on for good, or IBPB between two processes.
    Predictors,
    /// No indirect jump of the kernel's is guessed at: retpolines.
    Jumps,
    /// The processor's buffers emptied before a program runs again: MDS and RFDS.
    Buffers,
}

/// The ones that the processor `id` needs, as `replacemeltdown` and `replacemds` choose them. The
/// last is said of any Intel one that does not deny the fault, where the C goes by its model too.
pub fn protections(id: &Identity) -> impl Iterator<Item = Protection> {
    let (caps, spec) = (id.arch_capabilities, id.amdspec_ebx);
    let intel = id.vendor == Vendor::Intel;
    let ibrs_all = caps & ARCH_CAP_IBRS_ALL != 0 || spec & CPUIDEBX_IBRS_ALWAYSON != 0;
    let ibpb = spec & CPUIDEBX_IBPB != 0 || intel && id.sefflags_edx & SEFF0EDX_IBRS != 0;
    let rfds = caps & (ARCH_CAP_RFDS_NO | ARCH_CAP_RFDS_CLEAR) == ARCH_CAP_RFDS_CLEAR;
    [
        (Protection::Tables, id.meltdown),
        (Protection::Predictors, ibrs_all || ibpb),
        (
            Protection::Jumps,
            !ibrs_all && id.sefflags_edx & SEFF0EDX_IBT == 0,
        ),
        (
            Protection::Buffers,
            intel && (caps & ARCH_CAP_MDS_NO == 0 || rfds),
        ),
    ]
    .into_iter()
    .filter_map(|(protection, needed)| needed.then_some(protection))
}

/// How `monitor` and `mwait` do here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mwait {
    /// `cpu_mwait_size`: the bytes that `monitor` watches; 0 when what the processor says of it
    /// cannot be.
    pub size: u32,
    /// `cpu_mwait_states`: how many sub-states each C-state has, four bits each.
    pub states: u32,
}

/// `cpu_init_mwait(sc, ci)`: what processor `name` says of `mwait`, printed; `None`, and nothing
/// printed, for one that has it not.
pub fn cpu_init_mwait(
    w: &mut dyn Write,
    name: &str,
    cpu: &dyn Processor,
    id: &Identity,
    boot: &BootCpu,
) -> Result<Option<Mwait>, fmt::Error> {
    if boot.ecx & CPUIDECX_MWAIT == 0 || id.level < 0x5 {
        return Ok(None);
    }
    // get the monitor granularity
    let five = cpu.cpuid(0x5, 0);
    let (smallest, largest, extensions) = (five.eax & 0xffff, five.ebx & 0xffff, five.ecx);
    let mut states = five.edx;
    // mask out states C6/C7 in 31:24 for CHT45 errata
    if id.vendor == Vendor::Intel && id.family == 0x06 && id.model == 0x4c {
        states &= 0x00ff_ffff;
    }

    write!(w, "{name}: mwait min={smallest}, max={largest}")?;
    if extensions & 0x1 != 0 {
        if states > 0 {
            write!(w, ", C-substates={}", states & 0xf)?;
            let mut rest = states >> 4;
            while rest > 0 {
                write!(w, ".{}", rest & 0xf)?;
                rest >>= 4;
            }
        }
        if extensions & 0x2 != 0 {
            w.write_str(", IBE")?;
        }
    } else {
        // substates not supported, forge the default: just C1
        states = 1 << 4;
    }

    // paranoia: check the values
    let size = if smallest < 4 || largest < smallest || largest % 4 != 0 {
        w.write_str(" (bogus)")?;
        0
    } else {
        largest
    };
    w.write_str("\n")?;
    Ok(Some(Mwait { size, states }))
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;
    use std::string::String;
    use std::vec::Vec;

    use super::*;

    /// A processor that answers what a test told it to, and zeros to the rest.
    #[derive(Default)]
    pub struct Fake {
        leaves: BTreeMap<(u32, u32), [u32; 4]>,
        pub misc_enable: Option<u64>,
        pub arch_capabilities: u32,
        pub patch_level: u32,
        pub tsc: u64,
        pub unhalted: Option<u64>,
        /// The counters asked for.
        pub counted: RefCell<Vec<Counter>>,
        /// What its clock was told of it.
        clock: Cell<Option<TscCpu>>,
    }

    impl Fake {
        /// `cpuid` of `code` and `leaf` answers `regs`.
        pub fn leaf(&mut self, code: u32, leaf: u32, regs: [u32; 4]) {
            self.leaves.insert((code, leaf), regs);
        }

        /// The three leaves of a brand.
        fn brand(&mut self, brand: &[u8]) {
            let mut b = [0; 48];
            b[..brand.len()].copy_from_slice(brand);
            for (code, s) in (0x8000_0002..).zip(b.chunks(16)) {
                let mut regs = [0; 4];
                for (r, w) in regs.iter_mut().zip(s.chunks(4)) {
                    *r = u32::from_le_bytes(w.try_into().unwrap());
                }
                self.leaf(code, 0, regs);
            }
        }

        /// Leaf 0: the last leaf and the maker.
        fn maker(&mut self, level: u32, name: &[u8; 12]) {
            let word = |i: usize| u32::from_le_bytes(name[i..i + 4].try_into().unwrap());
            self.leaf(0, 0, [level, word(0), word(8), word(4)]);
        }

        /// What `cpu0` prints and is.
        fn identify(&self) -> (String, Option<Identity>) {
            self.counted.borrow_mut().clear();
            let mut s = String::new();
            let boot = BootCpu::read(self);
            let id = identifycpu(&mut s, "cpu0", 0, self, &boot, &mut None).unwrap();
            (s, id)
        }

        /// What it prints as `cpu<unit>`, after the ones that `said` is of.
        fn after(&self, unit: u32, said: &mut Option<Said>) -> String {
            self.clock.set(None);
            let mut s = String::new();
            let name = std::format!("cpu{unit}");
            let boot = BootCpu::read(self);
            let id = identifycpu(&mut s, &name, unit, self, &boot, said).unwrap();
            assert!(id.is_some());
            assert!(unit == 0 || self.clock.get().is_none(), "the boot's alone");
            s
        }
    }

    impl Processor for Fake {
        fn cpuid(&self, code: u32, leaf: u32) -> CpuidWords {
            let [eax, ebx, ecx, edx] = self.leaves.get(&(code, leaf)).copied().unwrap_or_default();
            CpuidWords { eax, ebx, ecx, edx }
        }
        fn misc_enable(&self) -> Option<u64> {
            self.misc_enable
        }
        fn arch_capabilities(&self) -> u32 {
            self.arch_capabilities
        }
        fn patch_level(&self, vendor: Vendor) -> u32 {
            assert!(matches!(vendor, Vendor::Amd | Vendor::Intel));
            self.patch_level
        }
        fn tsc_identify(&self, tsc: &TscCpu) {
            assert!(self.counted.borrow().is_empty(), "before any measurement");
            self.clock.set(Some(*tsc));
        }
        fn cycles(&self, counter: Counter) -> Option<u64> {
            self.counted.borrow_mut().push(counter);
            match counter {
                Counter::Tsc => Some(self.tsc),
                Counter::Unhalted => self.unhalted,
            }
        }
    }

    /// The emulator's processor, as it answers.
    fn qemu64() -> Fake {
        let mut cpu = Fake {
            tsc: 100_083_600,
            ..Fake::default()
        };
        cpu.maker(0xd, b"AuthenticAMD");
        cpu.leaf(1, 0, [0x60fb1, 0x0002_0800, 0x8000_2001, 0x178b_fbfd]);
        cpu.leaf(0x8000_0000, 0, [0x8000_000a, 0, 0, 0]);
        cpu.leaf(0x8000_0001, 0, [0x60fb1, 0, 0x7, 0x2193_fbfd]);
        cpu.brand(b"QEMU Virtual CPU version 2.5+");
        cpu.leaf(0x8000_0005, 0, [0, 0, 0x4002_0140, 0x4002_0140]);
        cpu.leaf(0x8000_0006, 0, [0, 0, 0x0200_8140, 0]);
        cpu.leaf(0x8000_0008, 0, [0x3028, 0, 1, 0]);
        cpu
    }

    /// Word for word what OpenBSD prints on the same machine.
    #[test]
    fn the_emulators_processor() {
        let (text, id) = qemu64().identify();
        assert_eq!(
            text,
            "cpu0: QEMU Virtual CPU version 2.5+, 1000.84 MHz, 0f-6b-01\n\
             cpu0: cpuid 1 edx=178bfbfd<FPU,DE,PSE,TSC,MSR,PAE,MCE,CX8,APIC,SEP,MTRR,PGE,MCA,CMOV,\
             PAT,PSE36,CFLUSH,MMX,FXSR,SSE,SSE2,HTT> ecx=80002001<SSE3,CX16,HV>\n\
             cpu0: cpuid 80000001 edx=2193fbfd<NXE,LONG> ecx=7<LAHF,CMPLEG,SVM>\n\
             cpu0: 64KB 64b/line 2-way D-cache, 64KB 64b/line 2-way I-cache\n\
             cpu0: 512KB 64b/line 16-way L2 cache\n\
             cpu0: smt 0, core 0, package 0, type P\n"
        );
        let id = id.unwrap();
        assert_eq!((id.family, id.model, id.vendor), (0xf, 0x6b, Vendor::Amd));
        assert_eq!((id.cflushsz, id.mhz()), (64, 1000));
        assert!(!id.const_tsc && !id.invar_tsc && !id.meltdown);
    }

    /// The other processors of that machine, word for word: what differs, which is their place.
    #[test]
    fn the_emulators_other_processors() {
        let mut said = None;
        let _ = qemu64().after(0, &mut said);
        for unit in 1..4 {
            let mut cpu = qemu64();
            cpu.tsc = 100_037_600;
            cpu.leaf(
                1,
                0,
                [0x60fb1, unit << 24 | 0x0800, 0x8000_2001, 0x178b_fbfd],
            );
            cpu.leaf(0x8000_0008, 0, [0x3028, 0, 0x2003, 0]);
            assert_eq!(
                cpu.after(unit, &mut said),
                std::format!(
                    "cpu{unit}: QEMU Virtual CPU version 2.5+, 1000.38 MHz, 0f-6b-01\n\
                     cpu{unit}: smt 0, core {unit}, package 0, type P\n"
                )
            );
        }
        let said = said.unwrap();
        assert_eq!(said.cpu_feature, 0x178b_fbfd | CPUID_NXE);
        assert_eq!(said.cpu_ecxfeature, 0x8000_2001);
    }

    /// One that is not as the last: what it lacks after a `-`, what it has more after a `+`, and the
    /// words that are the same not at all; and the next is held against it, not against the first.
    #[test]
    fn a_processor_that_is_not_as_the_last() {
        let mut said = None;
        let _ = core().after(0, &mut said);
        let mut cpu = core();
        cpu.arch_capabilities = 0x9;
        cpu.leaf(1, 0, [0x906ed, 0x0f10_0800, 0x0000_2000, 0x0000_0030]);
        cpu.leaf(6, 0, [0x4, 0, 0, 0]);
        cpu.leaf(7, 0, [0, 0x0010_0000, 0x10, 0x2000_0400]);
        cpu.leaf(0xa, 0, [0x0030_0402, 0, 0, 0x603]);
        cpu.leaf(4, 0, [0x1c00_4121, 0x01c0_003f, 127, 0]);
        assert_eq!(
            cpu.after(1, &mut said),
            "cpu1: Intel(R) Core(TM) i9, 3400.00 MHz, 06-9e-0d, patch 000000f0\n\
             cpu1: cpuid 1 edx=+20<MSR> ecx=-8<MWAIT>+2000<CX16>\n\
             cpu1: cpuid 6 ecx=-1<EFFFREQ>\n\
             cpu1: cpuid 7.0 ebx=-80<SMEP>\n\
             cpu1: cpuid 7.2 edx=-10<BHI_CTRL>\n\
             cpu1: cpuid a vers=2, gp=4, gpwidth=48, ff=3, ffwidth=48\n\
             cpu1: msr 10a=+1\n\
             cpu1: 64KB 64b/line 8-way D-cache\n\
             cpu1: smt 1, core 7, package 0, type SP\n"
        );
        let common = said.unwrap();
        assert_eq!((common.cpu_feature, common.cpu_ecxfeature), (0x10, 0));
        // The same again says nothing of it.
        let text = cpu.after(2, &mut said);
        assert_eq!(text.lines().count(), 2, "{text}");
        // And the first's again, its difference the other way round, but what they all have stays.
        let text = core().after(3, &mut said);
        assert!(text.contains("cpu3: cpuid 1 edx=-20<MSR> ecx=-2000<CX16>+8<MWAIT>\n"));
        assert!(text.contains("cpu3: msr 10a=-1\n"));
        assert_eq!(said.unwrap().cpu_ecxfeature, 0);
        // One without the counters says so, once.
        cpu.leaf(0xa, 0, [0; 4]);
        let text = cpu.after(4, &mut said);
        assert!(text.contains("cpu4: cpuid a vers=0\n"));
        assert!(!cpu.after(5, &mut said).contains("vers="));
    }

    /// The brand's spaces: none before, none after, one between.
    #[test]
    fn a_brand_without_spaces_to_spare() {
        for (raw, clean) in [
            (&b"Intel(R) Xeon(R)"[..], &b"Intel(R) Xeon(R)"[..]),
            (b"      Intel(R)   Core(TM) i7 ", b"Intel(R) Core(TM) i7"),
            (b"    ", b"Opteron or Athlon 64"),
            (b"", b"Opteron or Athlon 64"),
            // Without a zero: the last byte goes.
            (&[b'x'; 48], &[b'x'; 47]),
        ] {
            let mut cpu = Fake::default();
            cpu.brand(raw);
            let got = brand(&cpu);
            assert_eq!(got.split(|&c| c == 0).next().unwrap(), clean);
            assert_eq!(got[47], 0);
        }
    }

    /// An Intel processor with all that is asked of one: threads, the counter of its cycles, its
    /// microcode, its known faults.
    fn core() -> Fake {
        let mut cpu = Fake {
            tsc: 1,
            unhalted: Some(340_000_000),
            misc_enable: Some(1),
            patch_level: 0xf0,
            arch_capabilities: 0x8,
            ..Fake::default()
        };
        cpu.maker(0x16, b"GenuineIntel");
        // Sixteen logical processors, this one the fifteenth.
        cpu.leaf(1, 0, [0x906ed, 0x0f10_0800, 0x0000_0008, 0x0000_0010]);
        cpu.leaf(4, 0, [0x1c00_4121, 0x01c0_003f, 63, 0]);
        cpu.leaf(6, 0, [0x4, 0, 0x1, 0]);
        cpu.leaf(7, 0, [2, 0x0010_0080, 0x10, 0x2000_0400]);
        cpu.leaf(7, 2, [0, 0, 0, 0x10]);
        cpu.leaf(0xa, 0, [0x0730_0804, 0, 0, 0x603]);
        cpu.leaf(0xd, 1, [0xf, 0, 0, 0]);
        cpu.leaf(0x8000_0000, 0, [0x8000_0008, 0, 0, 0]);
        cpu.leaf(0x8000_0007, 0, [0, 0, 0, 0x100]);
        cpu.brand(b"Intel(R) Core(TM) i9");
        cpu
    }

    #[test]
    fn every_leaf_of_an_intel_one() {
        let (text, id) = core().identify();
        assert_eq!(
            text,
            "cpu0: Intel(R) Core(TM) i9, 3400.00 MHz, 06-9e-0d, patch 000000f0\n\
             cpu0: cpuid 1 edx=10<TSC> ecx=8<MWAIT>\n\
             cpu0: cpuid 6 eax=4<ARAT> ecx=1<EFFFREQ>\n\
             cpu0: cpuid 7.0 ebx=100080<SMEP,SMAP> edx=20000400<MD_CLEAR>\n\
             cpu0: cpuid 7.2 edx=10<BHI_CTRL>\n\
             cpu0: cpuid a vers=4, gp=8, gpwidth=48, ff=3, ffwidth=48\n\
             cpu0: cpuid d.1 eax=f<XSAVEOPT,XSAVEC,XGETBV1,XSAVES>\n\
             cpu0: cpuid 80000007 edx=100<ITSC>\n\
             cpu0: msr 10a=8<SKIP_L1DFL>\n\
             cpu0: 32KB 64b/line 8-way D-cache\n\
             cpu0: smt 1, core 7, package 0, type SP\n"
        );
        let id = id.unwrap();
        assert!(id.const_tsc && id.invar_tsc && id.meltdown);
        // What its clock is told of it.
        let cpu = core();
        let _ = cpu.identify();
        assert_eq!(
            cpu.clock.get(),
            Some(TscCpu {
                vendor: Vendor::Intel,
                family: 6,
                model: 0x9e,
                level: 0x16,
                rdtscp: false,
                pace: Pace::Steady,
                guest: false,
            })
        );
        assert_eq!(id.place.cputype, CPUTYP_P | CPUTYP_SMT);
        // The one that has not Meltdown says so.
        let mut cpu = core();
        cpu.arch_capabilities = ARCH_CAP_RDCL_NO;
        assert!(!cpu.identify().1.unwrap().meltdown);
        // A hypervisor's has no microcode of its own to tell of.
        cpu.leaf(1, 0, [0x906ed, 0, CPUIDECX_HV, 0]);
        assert!(!cpu.identify().0.contains("patch"));
    }

    /// The processor's own counter is asked only where it is, and the other when it is taken.
    #[test]
    fn which_counter_measures() {
        let cpu = core();
        let _ = cpu.identify();
        assert_eq!(cpu.counted.take(), [Counter::Unhalted]);
        // Somebody else's, or one that does not move.
        for unhalted in [None, Some(0)] {
            let mut cpu = core();
            cpu.unhalted = unhalted;
            assert_eq!(cpu.identify().1.unwrap().freq, 10);
            assert_eq!(cpu.counted.take(), [Counter::Unhalted, Counter::Tsc]);
        }
        assert!(counts_cycles(true, 2, 2));
        assert!(!counts_cycles(false, 2, 2) && !counts_cycles(true, 1, 2));
        assert!(!counts_cycles(true, 2, 1));
    }

    /// The extended states without the leaf that has their size: the C's panic.
    #[test]
    fn a_limited_cpuid_is_refused() {
        let mut cpu = qemu64();
        cpu.maker(1, b"AuthenticAMD");
        assert!(cpu.identify().1.is_some());
        cpu.leaf(1, 0, [0x60fb1, 0, CPUIDECX_XSAVE, 0]);
        let (text, id) = cpu.identify();
        assert!(id.is_none() && text.ends_with(">\n") && !text.contains("cache"));
    }

    #[test]
    fn which_maker() {
        for (name, vendor) in [
            (b"AuthenticAMD", Vendor::Amd),
            (b"GenuineIntel", Vendor::Intel),
            (b"CentaurHauls", Vendor::Via),
            (b"HygonGenuine", Vendor::Unknown),
        ] {
            let mut cpu = Fake::default();
            cpu.maker(5, name);
            let boot = BootCpu::read(&cpu);
            assert_eq!((boot.level, boot.vendor), (5, vendor));
        }
    }

    #[test]
    fn the_masks_width() {
        for (x, bits) in [
            (0, 0),
            (1, 0),
            (2, 1),
            (3, 3),
            (4, 2),
            (5, 4),
            (16, 4),
            (255, 9),
        ] {
            assert_eq!(mask_width(x), bits, "{x}");
        }
    }

    /// Which processors have their x87 pointers reset before a load.
    #[test]
    fn who_leaves_the_x87_pointers() {
        for (vendor, pnfeatset, ebx, leaves) in [
            (Vendor::Amd, 0x8000_0008, 0, true),
            (Vendor::Amd, 0x8000_0008, !4, true),
            (Vendor::Amd, 0x8000_0008, 4, false),
            // A leaf that it does not have says nothing.
            (Vendor::Amd, 0x8000_0007, 4, true),
            (Vendor::Intel, 0x8000_0008, 0, false),
            (Vendor::Via, 0x8000_0008, 0, false),
            (Vendor::Unknown, 0x8000_0008, 0, false),
        ] {
            let mut cpu = Fake::default();
            cpu.leaf(0x8000_0008, 0, [0, ebx, 0, 0]);
            let id = Identity {
                vendor,
                pnfeatset,
                ..Identity::default()
            };
            assert_eq!(id.leaves_x87_pointers(&cpu), leaves, "{vendor:?} {ebx:#x}");
        }
    }

    /// What each kind of processor needs of the kernel, by what it says of itself.
    #[test]
    fn what_a_processor_needs() {
        use Protection::{Buffers, Jumps, Predictors, Tables};
        let intel = |sefflags_edx, arch_capabilities| Identity {
            vendor: Vendor::Intel,
            sefflags_edx,
            arch_capabilities,
            meltdown: arch_capabilities & ARCH_CAP_RDCL_NO == 0,
            ..Identity::default()
        };
        let amd = |amdspec_ebx| Identity {
            vendor: Vendor::Amd,
            amdspec_ebx,
            ..Identity::default()
        };
        for (id, want) in [
            // Before anybody knew.
            (intel(0, 0), &[Tables, Jumps, Buffers][..]),
            // With its new microcode.
            (
                intel(SEFF0EDX_IBRS, 0),
                &[Tables, Predictors, Jumps, Buffers],
            ),
            // One made after: it denies Meltdown and MDS, and its IBRS stays on.
            (
                intel(
                    SEFF0EDX_IBRS,
                    ARCH_CAP_RDCL_NO | ARCH_CAP_IBRS_ALL | ARCH_CAP_MDS_NO,
                ),
                &[Predictors],
            ),
            // The same, whose register file can be seen.
            (
                intel(
                    SEFF0EDX_IBRS,
                    ARCH_CAP_RDCL_NO | ARCH_CAP_IBRS_ALL | ARCH_CAP_MDS_NO | ARCH_CAP_RFDS_CLEAR,
                ),
                &[Predictors, Buffers],
            ),
            (
                intel(
                    SEFF0EDX_IBT,
                    ARCH_CAP_RDCL_NO | ARCH_CAP_MDS_NO | ARCH_CAP_RFDS_CLEAR | ARCH_CAP_RFDS_NO,
                ),
                &[],
            ),
            (amd(0), &[Jumps]),
            (amd(CPUIDEBX_IBPB), &[Predictors, Jumps]),
            (amd(CPUIDEBX_IBPB | CPUIDEBX_IBRS_ALWAYSON), &[Predictors]),
        ] {
            assert_eq!(protections(&id).collect::<Vec<_>>(), want, "{id:?}");
        }
        // As they are read from the processor.
        let id = core().identify().1.unwrap();
        assert_eq!(id.arch_capabilities, 0x8);
        assert_eq!(
            protections(&id).collect::<Vec<_>>(),
            [Tables, Jumps, Buffers]
        );
        let mut cpu = qemu64();
        cpu.leaf(0x8000_0008, 0, [0x3028, CPUIDEBX_IBPB, 1, 0]);
        let id = cpu.identify().1.unwrap();
        assert_eq!(protections(&id).collect::<Vec<_>>(), [Predictors, Jumps]);
    }

    /// The place, by each maker's way.
    #[test]
    fn where_a_processor_is() {
        let place = |cpu: &Fake, vendor, level, pnfeatset| {
            let id = Identity {
                vendor,
                level,
                pnfeatset,
                ..Identity::default()
            };
            let mut s = String::new();
            let place = cpu_topology(&mut s, 3, cpu, &id).unwrap();
            (place, s)
        };
        // AMD: two threads a core, sixteen logical processors a package; the 27th.
        let mut cpu = Fake::default();
        cpu.leaf(1, 0, [0, 27 << 24, 0, 0]);
        cpu.leaf(0x8000_0008, 0, [0, 0, 4 << 12, 0]);
        cpu.leaf(0x8000_001e, 0, [0, 1 << 8, 0, 0]);
        let (p, text) = place(&cpu, Vendor::Amd, 1, 0x8000_001e);
        assert_eq!((p.smt, p.core, p.package), (1, 5, 1));
        assert_eq!(text, "cpu3: smt 1, core 5, package 1, type SP\n");
        assert_eq!(place(&cpu, Vendor::Amd, 1, 0x8000_0008).0.core, 11);

        // Intel: the small cores, with a third level of cache and without.
        cpu.leaf(4, 0, [7 << 26, 0, 0, 0]);
        cpu.leaf(0x1a, 0, [0x2000_0000, 0, 0, 0]);
        let (p, text) = place(&cpu, Vendor::Intel, 0x1a, 0);
        assert_eq!((p.cputype, &text[text.len() - 2..]), (CPUTYP_L, "L\n"));
        cpu.leaf(4, 3, [1, 0, 0, 0]);
        assert_eq!(place(&cpu, Vendor::Intel, 0x1a, 0).0.cputype, CPUTYP_E);
        // Fewer logical processors than cores: no bit is a thread's.
        assert_eq!((p.smt, p.core, p.package), (0, 3, 3));

        // One that does not say: a core of its own.
        for (vendor, level, pnfeatset) in [
            (Vendor::Unknown, 0xd, 0x8000_001e),
            (Vendor::Via, 0xd, 0x8000_001e),
            (Vendor::Amd, 0, 0x8000_001e),
            (Vendor::Amd, 1, 0x8000_0007),
            (Vendor::Intel, 3, 0),
        ] {
            let (p, text) = place(&cpu, vendor, level, pnfeatset);
            assert_eq!((p.smt, p.core, p.package), (0, 3, 0));
            assert_eq!((p.cputype, text.as_str()), (CPUTYP_P, ""));
        }
    }

    /// A processor of `maker`, `family` and `model`, whose leaf 1 has `ecx`.
    fn of(maker: &[u8; 12], family: u32, model: u32, ecx: u32) -> Fake {
        let mut f = Fake::default();
        f.maker(0x16, maker);
        let (low, high) = if family > 0xf {
            (0xf, family - 0xf)
        } else {
            (family, 0)
        };
        let sig = high << 20 | (model >> 4) << 16 | low << 8 | (model & 0xf) << 4;
        f.leaf(1, 0, [sig, 0, ecx, 0]);
        f
    }

    #[test]
    fn the_registers_to_fix_are_by_family_and_model() {
        const HV: u32 = 0x8000_0000;
        const SDBG: u32 = CPUIDECX_SDBG;
        let (intel, amd) = (b"GenuineIntel", b"AuthenticAMD");
        for (maker, family, model, ecx, want) in [
            (intel, 6, 0xc, 0, &[][..]),
            (intel, 6, 0xd, 0, &[Fix::FastStrings]),
            (intel, 6, 0x9e, SDBG, &[Fix::FastStrings, Fix::SiliconDebug]),
            (intel, 0xf, 0x3, 0, &[Fix::FastStrings]),
            (amd, 0xf, 0x6b, 0, &[Fix::Errata]),
            (amd, 0x10, 0x4, SDBG, &[Fix::Errata, Fix::SerializeLfence]),
            (amd, 0x11, 0x3, 0, &[Fix::Errata]),
            (
                amd,
                0x17,
                0x2f,
                0,
                &[Fix::Errata, Fix::SerializeLfence, Fix::Divider],
            ),
            (amd, 0x17, 0x30, 0, &[Fix::Errata, Fix::SerializeLfence]),
            (
                amd,
                0x17,
                0x31,
                0,
                &[Fix::Errata, Fix::SerializeLfence, Fix::Zen2],
            ),
            (amd, 0x17, 0x31, HV, &[Fix::Errata]),
            (amd, 0x19, 0x21, 0, &[Fix::Errata, Fix::SerializeLfence]),
            (b"CentaurHauls", 6, 0xf, SDBG, &[]),
        ] {
            let f = of(maker, family, model, ecx);
            let id = f.identify().1.unwrap();
            assert_eq!((id.family, id.model), (family, model));
            let got: Vec<_> = msr_fixes(&id, &BootCpu::read(&f)).collect();
            assert_eq!(got, want, "{family:x}-{model:x} {ecx:x}");
        }
    }

    #[test]
    fn mwait_is_said_and_checked() {
        let said = |model, ecx, five| {
            let mut f = of(b"GenuineIntel", 6, model, ecx);
            f.leaf(5, 0, five);
            let id = f.identify().1.unwrap();
            let mut s = String::new();
            let got = cpu_init_mwait(&mut s, "cpu0", &f, &id, &BootCpu::read(&f)).unwrap();
            (s, got.map(|m| (m.size, m.states)))
        };
        let has = CPUIDECX_MWAIT;
        for (model, ecx, five, line, want) in [
            (0x9e, 0, [64, 64, 3, 0x20], "", None),
            (
                0x9e,
                has,
                [64, 64, 3, 0x1114_2120],
                "cpu0: mwait min=64, max=64, C-substates=0.2.1.2.4.1.1.1, IBE\n",
                Some((64, 0x1114_2120)),
            ),
            (
                0x4c,
                has,
                [64, 64, 1, 0x3300_0020],
                "cpu0: mwait min=64, max=64, C-substates=0.2\n",
                Some((64, 0x20)),
            ),
            (
                0x9e,
                has,
                [0xabcd_0040, 0x40, 0, 0x99],
                "cpu0: mwait min=64, max=64\n",
                Some((64, 0x10)),
            ),
            (
                0x9e,
                has,
                [0, 0, 0, 0],
                "cpu0: mwait min=0, max=0 (bogus)\n",
                Some((0, 0x10)),
            ),
            (
                0x9e,
                has,
                [8, 66, 0, 0],
                "cpu0: mwait min=8, max=66 (bogus)\n",
                Some((0, 0x10)),
            ),
        ] {
            assert_eq!(said(model, ecx, five), (String::from(line), want));
        }
    }
}
/* </TESTS> */

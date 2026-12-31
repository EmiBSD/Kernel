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
 * THIS SOFTWARE IS PROVIDED BY AUTHOR AND CONTRIBUTORS ``AS IS'' AND ANY
 * EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR AND CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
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
/* </LICENSES> */

/* <CODE> */
//! cpu(4) on amd64: the processors attached, started and set up, and as the rest of the kernel asks
//! for them.
//!
//! Upstream: sys/arch/amd64/amd64/cpu.c @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/amd64/machdep.c @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/include/cpu.h @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/include/cpuvar.h @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/cpu.rs@e8249449d905
//! LZ: sys/arch/amd64/amd64/machdep.rs@e8249449d905
//! LZ: sys/arch/amd64/include/cpu.rs@e8249449d905
//! LZ: sys/arch/amd64/include/cpuvar.rs@e8249449d905
//!
//! **An application processor** is started while it attaches, identifies itself when it is told to, so
//! that the lines come in order, has its time stamp counter held against the boot's, and waits for
//! `CPUF_GO`, which `main` gives when there are threads for it. It answers no interrupt until its end
//! ([`cpu_hatch`]): what it does before, its handlers and the scheduler do not know of.
//!
//! ## Deviations
//! - An application processor that does not come, does not identify itself or does not come to the test
//!   of its counter is said and left out ([`leave_out`]): it sleeps for good if it comes later, no
//!   scheduler, clock or idle thread is made for it, and no device's interrupt is given to it. The C
//!   makes them, and the last of the three it waits for without an end.
//! - `CPUF_RUNNING` is an application processor's last step, once it answers interrupts, not `cpu_init`'s.
//! - The idle loop's `hlt` looks at the queue again with the interrupts masked (OPENBSD_BUGS 1560).
//! - The boot processor's idle stack (`ci_idle_pcb`) is not allocated: only hibernation and a resume run
//!   on it. An application processor's is what it starts on, with its descriptor tables and their stacks
//!   (`hal::cpu::start`); its idle thread has a stack of its own.
//! - The second test of the counters (`cpu_boot_secondary`, `cpu_init`), for a processor that is let go
//!   while the start is `cold`, is not here: `main` lets them go after it.
//! - What the C does in `cpu_attach`, `identifycpu`, `cpu_fix_msrs` and `cpu_init` and is a later
//!   step's is a visible gap in its place: every protection (N10.7), and one that this processor needs
//!   in a line of its own ([`replacemeltdown`], [`replacemds`]). So `%cr4` has what the start put there,
//!   `CR4_DEFAULT`. `ioapic_bsp_id` is what the boot CPU's record answers.
//! - Not ported, and of no step: the memory type registers (`mem_range_attach`), the table of AMD's
//!   errata (`amd64_errata`), VIA's own set-up, vmm(4)'s. Each is said where the C calls it.
//! - A guest whose registers are encrypted (SEV-ES) may have one processor alone, which `cpu_match`
//!   refuses the second of: the start does not run as such a guest at all (`hal`'s `start.rs`).
//! - The boot processor must be unit 0, which is what the scheduler takes it for: as another it is a
//!   `panic(9)`.
//!
//! ## Redesign
//! - A CPU is its number, not a `struct cpu_info *`; its record is `hal`'s [`CpuCore`], and what
//!   only this file and its neighbours read of it is a [`Cpu`]. What the processor is, an
//!   [`Identity`], is written once.
//! - `struct cpu_attach_args` is [`CpuArgs`]. Its `cpu_func`, the functions that start a processor and
//!   clean up, are one, [`cpu_start`]: `hal`'s start between the two halves of what a machine's firmware
//!   is told of it ([`WarmReset`]).
//! - `cpu_vendor`, `cpu_feature` and the others that `locore0.S` stores are one value, asked for by
//!   [`cpu_set_vendor`] at the start.
//! - What the identification asks is [`Running`]: `hal`'s `cpuid` and its doors to the registers, one
//!   for each purpose. No register is read or written by its number here.

use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering};

use hal::cpu::fpu::{Errata, cpu_init_xstate, cpu_init_xstate_ap};
use hal::cpu::intr::{IPL_HIGH, IPL_NONE, spllower, splraise_raw};
use hal::cpu::ipi::{X86_IPI_NOP, x86_send_ipi};
use hal::cpu::start::{
    ApStart, StartError, StartMethod, start_page, start_secondary, stops_after_go,
};
use hal::cpu::{
    CpuCore, Rng, cpu_number, cpu_wfi, curcpu, hold_all_priorities, idle_hlt, idle_mwait,
    intr_disable, intr_enable, intr_masked, msr, rdtsc, take_all_priorities, wbinvd,
};
use hal::dev::mmio::{DevCache, Mmio, Untyped};
use hal::ds::pin::pin_static;
use hal::mem::kmbuf::KmBuf;
use hal::mem::malloc::{M_WAITOK, MBox};
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use hal::sync::percpu::{PerCpu, PerCpuInit};
use sysdefs::base::errno::Errno;
use sysdefs::base::param::PAGE_SIZE;
use sysdefs::base::types::Paddr;

use crate::assert::{kassert, kpanic};
use crate::base::prf::{printf, unported};
use crate::base::sysctl::{NCPUS, register_cpuspeed, set_cpu_model};
use crate::dev::amd64::cpu_sensors::cpu_sensors_attach;
use crate::dev::amd64::identcpu::{
    BootCpu, Counter, CpuidWords, Fix, Identity, Processor, Protection, Said, Vendor,
    cpu_init_mwait, identifycpu, msr_fixes, protections,
};
use crate::dev::amd64::intr::cpu_intr_init;
use crate::dev::amd64::lapic::{
    lapic_calibrate_timer, lapic_cpu_number, lapic_disable, lapic_enable, lapic_enter,
    lapic_set_lvt, lapic_startclock,
};
use crate::dev::amd64::mainbus::{MainbusArgs, MainbusBus};
use crate::dev::amd64::nvramreg::{NVRAM_RESET, NVRAM_RESET_JUMP, NVRAM_RESET_RST};
use crate::dev::amd64::rtc::mc146818_write;
use crate::dev::amd64::specialreg::{CPUIDECX_RDRAND, SEFF0EBX_RDSEED, SEFF0EDX_IBT};
use crate::dev::amd64::tsc::{
    TscCpu, tsc_identify, tsc_test_sync_ap, tsc_test_sync_bp, tsc_timecounter_init,
};
use crate::dev::device::{
    CD_COCOVM, DV_DULL, DevRef, Devclass, Driver, Ident, M_DEVBUF, Match, Typed, UnitTable,
};
use crate::kern::Kern;
use crate::proc::Thread;
use crate::proc::fork::Start;
use crate::sched::cpu_is_idle;
use crate::time::clock::delay;
use crate::time::clockintr::{clockqueue_init, set_randseed};
use crate::time::timeout::Timeout;
use crate::vm::km;

/// `CPUF_BSP`: the processor that the machine started.
const CPUF_BSP: u32 = 0x0001;
/// `CPUF_AP`: one that another started.
const CPUF_AP: u32 = 0x0002;
/// `CPUF_SP`: the only processor, on a machine that says nothing of them.
const CPUF_SP: u32 = 0x0004;
/// `CPUF_PRIMARY`: the one that runs the boot.
const CPUF_PRIMARY: u32 = 0x0008;
/// `CPUF_IDENTIFY`: it may identify itself now.
const CPUF_IDENTIFY: u32 = 0x0010;
/// `CPUF_IDENTIFIED`: it has.
const CPUF_IDENTIFIED: u32 = 0x0020;
/// `CPUF_PRESENT`: attached.
const CPUF_PRESENT: u32 = 0x1000;
/// `CPUF_RUNNING`: it takes part in the system.
const CPUF_RUNNING: u32 = 0x2000;
/// `CPUF_GO`: it should start running.
const CPUF_GO: u32 = 0x8000;
/// `CPUF_PARK`: it should put itself to sleep for good, wherever it is on its way: [`leave_out`]'s.
const CPUF_PARK: u32 = 0x10000;

/// `MWAIT_IN_IDLE`: the CPU's idle loop is about to sleep, or asleep.
const MWAIT_IN_IDLE: u32 = 0x1;
/// `MWAIT_KEEP_IDLING`: cleared by other CPUs to stop idling.
const MWAIT_KEEP_IDLING: u32 = 0x2;
/// `MWAIT_ONLY`: set if all idle states use `mwait`.
const MWAIT_ONLY: u32 = 0x4;
/// `MWAIT_IDLING`.
const MWAIT_IDLING: u32 = MWAIT_IN_IDLE | MWAIT_KEEP_IDLING;

/// `replacemeltdown` has been.
static REPLACED: AtomicBool = AtomicBool::new(false);

/// `cpu_mwait_size`: the bytes that `monitor` watches; 0 where the idle loop waits with `hlt`
/// (`cpu_idle_cycle_fcn`).
static CPU_MWAIT_SIZE: AtomicU32 = AtomicU32::new(0);

/// `cpu_info_primary`: the boot CPU's core. [`init_x86_64`] installs it first thing
/// (`hal::cpu::set_current`).
///
/// [`init_x86_64`]: crate::base::amd64::machdep::init_x86_64
pub static CPU_INFO_PRIMARY: CpuCore = CpuCore::new();

/// The members of a CPU's `struct cpu_info` that this file has, by CPU number.
struct Cpu {
    /// `ci_flags`: `CPUF_*`.
    flags: AtomicU32,
    /// `ci_acpi_proc_id`, and 0, as the C's, for a CPU that ACPI did not name.
    acpi_proc_id: AtomicU32,
    /// `ci_vendor` to `ci_cputype`: who it is, once it has said.
    id: OnceStatic<Identity>,
    /// `ci_dev`.
    dev: OnceStatic<DevRef>,
    /// `ci_mwait`: `MWAIT_*`, the word the CPU sleeps on.
    mwait: AtomicU32,
}

impl Cpu {
    /// `atomic_setbits_int(&ci->ci_flags, bits)`.
    fn set_flags(&self, bits: u32) {
        self.flags.fetch_or(bits, Ordering::AcqRel);
    }

    /// `atomic_clearbits_int(&ci->ci_flags, bits)`.
    fn clear_flags(&self, bits: u32) {
        self.flags.fetch_and(!bits, Ordering::AcqRel);
    }

    /// Whether `ci->ci_flags` has any of `bits`.
    fn has(&self, bits: u32) -> bool {
        self.flags.load(Ordering::Acquire) & bits != 0
    }

    /// Waits for one of `bits`, looking `turns` times, ten microseconds apart; whether it came.
    fn wait_for(&self, bits: u32, turns: usize) -> bool {
        for _ in 0..turns {
            if self.has(bits) {
                return true;
            }
            delay(10);
        }
        self.has(bits)
    }

    /// `ci->ci_dev->dv_xname`.
    fn name(&self) -> &str {
        self.dev.get().map_or("cpu", |dev| dev.xname())
    }
}

impl PerCpuInit for Cpu {
    const INIT: Self = Self {
        flags: AtomicU32::new(0),
        acpi_proc_id: AtomicU32::new(0),
        id: OnceStatic::new(),
        dev: OnceStatic::new(),
        mwait: AtomicU32::new(0),
    };
}

/// `cpu_info[]`'s members that this file has.
static CPUS: PerCpu<Cpu> = PerCpu::new();

/// `cpu_cd`'s `cd_devs`.
static CPU_UNITS: UnitTable = UnitTable::new();

/// `cpu_suspended`: drivers clear it to wake a suspended machine.
pub static CPU_SUSPENDED: AtomicI32 = AtomicI32::new(0);

/// What the boot processor says first, from [`cpu_set_vendor`] on.
static BOOT_CPU: OnceStatic<BootCpu> = OnceStatic::new();

/// What the processors identified so far said, for the next one's lines.
static SAID: Mutexed<Option<Said>> = Mutexed::new(IPL_NONE, None);

/// `rdrand_tmo`.
static RDRAND_TMO: Timeout = Timeout::new(rdrand_tmo, core::ptr::null_mut());

/// The processor this runs on, as the identification asks it.
struct Running;

impl Processor for Running {
    fn cpuid(&self, code: u32, leaf: u32) -> CpuidWords {
        let r = hal::cpu::cpuid(code, leaf);
        CpuidWords {
            eax: r.eax,
            ebx: r.ebx,
            ecx: r.ecx,
            edx: r.edx,
        }
    }

    fn misc_enable(&self) -> Option<u64> {
        msr::misc_enable()
    }

    fn arch_capabilities(&self) -> u32 {
        msr::arch_capabilities() as u32
    }

    fn patch_level(&self, vendor: Vendor) -> u32 {
        match vendor {
            Vendor::Amd => msr::amd_patch_level(),
            Vendor::Intel => msr::intel_patch_level(),
            Vendor::Via | Vendor::Unknown => 0,
        }
    }

    fn tsc_identify(&self, tsc: &TscCpu) {
        tsc_identify(tsc, || self.cpuid(0x15, 0), msr::amd_tsc_pstate);
    }

    fn cycles(&self, counter: Counter) -> Option<u64> {
        const TENTH: u32 = 100_000;
        match counter {
            Counter::Tsc => {
                let start = rdtsc();
                delay(TENTH);
                Some(rdtsc().wrapping_sub(start))
            }
            Counter::Unhalted => {
                let counter = msr::CycleCounter::start()?;
                let start = counter.read();
                delay(TENTH);
                Some(counter.read().wrapping_sub(start))
            }
        }
    }
}

/// The console as the identification's writer: each piece a `printf(9)`.
struct Console;

impl Write for Console {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        printf(format_args!("{s}"));
        Ok(())
    }
}

/// `cpu_set_vendor(&cpu_info_primary, cpuid_level, cpu_vendor)`, with what `locore0.S` asks before
/// it: the first answers of the boot processor. `init_x86_64` calls it, once.
pub fn cpu_set_vendor() {
    let _ = BOOT_CPU.set(BootCpu::read(&Running));
}

/// The boot processor's first answers. `panic(9)` before [`cpu_set_vendor`].
pub fn boot_cpu() -> &'static BootCpu {
    match BOOT_CPU.get() {
        Some(b) => b,
        None => kpanic(format_args!("cpu: the boot processor was not asked")),
    }
}

/// `cpu_role`, with what each has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// `CPU_ROLE_SP`: nothing says what processors there are, so this one is the only one.
    Single,
    /// `CPU_ROLE_BP`: the boot's, of a machine whose table lists them.
    Boot {
        /// `cpu_acpi_proc_id`.
        acpi_proc_id: u32,
    },
    /// `CPU_ROLE_AP`: one that the boot processor starts.
    Application {
        /// `cpu_acpi_proc_id`.
        acpi_proc_id: u32,
    },
}

/// `struct cpu_attach_args`.
#[derive(Clone, Copy, Debug)]
pub struct CpuArgs {
    /// `cpu_role`.
    pub role: Role,
    /// `cpu_apicid`: the number of its local APIC.
    pub apicid: u32,
}

/// `cpu_ca` with `cpu_cd`'s constants (cpu.c:437-447).
pub struct CpuDriver;

/// The driver `cfdata[]`'s `cpu0 at mainbus?` row names.
pub static CPU: Typed<CpuDriver> = Typed::NEW;

impl Driver for CpuDriver {
    const NAME: &'static [u8] = b"cpu";
    const CLASS: Devclass = DV_DULL;
    const MODE: i32 = CD_COCOVM;
    type Bus = MainbusBus;
    type Softc = ();

    fn units() -> &'static UnitTable {
        &CPU_UNITS
    }
    fn softc(_id: &Ident<'_>) {}
    /// `cpu_match`: a unit past `MAXCPUS` has no place in the tables.
    fn probe(_parent: Option<&DevRef>, m: &Match, args: &MainbusArgs) -> i32 {
        let MainbusArgs::Cpu(_) = args else {
            return 0;
        };
        i32::from(usize::try_from(m.row().unit()).is_ok_and(|n| n < hal::cpu::MAXCPUS))
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, _sc: &(), args: &MainbusArgs) {
        if let MainbusArgs::Cpu(args) = args {
            match args.role {
                Role::Application { acpi_proc_id } => {
                    cpu_attach_secondary(dev, args.apicid, acpi_proc_id);
                }
                Role::Single | Role::Boot { .. } => cpu_attach(dev, args),
            }
        }
    }
}

/// `cpu_attach` of the boot processor, on it: identified, its registers put right, its local APIC on
/// and its timer measured.
fn cpu_attach(dev: &DevRef, args: &CpuArgs) {
    let name = dev.xname();
    let core = curcpu();
    let here = lapic_cpu_number();
    if args.apicid != here {
        kpanic(format_args!(
            "{name}: running cpu is at apic {here} instead of at expected {}",
            args.apicid
        ));
    }
    let n = dev.unit() as usize;
    if n != 0 {
        kpanic(format_args!("{name}: the boot processor is not cpu0"));
    }
    let Some(ci) = CPUS.cpu(n) else {
        kpanic(format_args!("{name}: past MAXCPUS"));
    };

    let _ = ci.dev.set(dev.clone());
    // ci_cpuid, and cpu_info[]'s and cpu_info_list's entry.
    hal::cpu::attach(core, n);
    // ci_apicid
    core.set_hwid(args.apicid.into());
    if let Role::Boot { acpi_proc_id } = args.role {
        ci.acpi_proc_id.store(acpi_proc_id, Ordering::Relaxed);
    }

    printf(format_args!(": "));
    let role = match args.role {
        Role::Single => {
            printf(format_args!("(uniprocessor)\n"));
            CPUF_SP
        }
        Role::Boot { .. } | Role::Application { .. } => {
            printf(format_args!("apid {} (boot processor)\n", args.apicid));
            CPUF_BSP
        }
    };
    ci.set_flags(CPUF_PRESENT | CPUF_PRIMARY | role);

    // Its lines start here, where the C has allocated the idle stack before the first of them.
    cpu_intr_init(core);
    let id = identify(name, n, ci, boot_cpu());
    set_cpu_model(&id.brand);
    if id.freq != 0 {
        let _ = register_cpuspeed(cpu_amd64speed);
    }
    if id.vendor == Vendor::Via {
        let _ = unported!("via_nano_setup");
    }
    tsc_timecounter_init(id.freq);
    cpu_fix_msrs(name, id, boot_cpu());
    let _ = unported!("mem_range_attach (mtrr.c)");
    if let Role::Boot { .. } = args.role {
        lapic_enable();
        lapic_calibrate_timer(name);
    }
    cpu_init(id, true);
    ci.set_flags(CPUF_RUNNING);
    // Big hammer: flush all TLB entries, including ones from PTEs with the G bit set. This should
    // only be necessary if TLB shootdown falls far behind.
    hal::cpu::tlbflushg();

    match cpu_init_mwait(&mut Console, name, &Running, id, boot_cpu()) {
        Ok(Some(mwait)) if mwait.size > 0 => {
            // enable use of mwait; may be overridden by acpicpu later
            CPU_MWAIT_SIZE.store(mwait.size, Ordering::Relaxed);
        }
        // The idle loop waits with `hlt`.
        _ => {}
    }
    let _ = unported!("cpu_init_vmm (vmm(4))");
    cpu_sensors_attach(dev.xname_bytes(), n, id, true);
}

/// `identifycpu(ci)` of the processor this runs on, CPU `n`, whose record is `ci` and whose first
/// answers are `first`, and what the kernel's text becomes by it. The boot's is the first.
fn identify(name: &str, n: usize, ci: &'static Cpu, first: &BootCpu) -> &'static Identity {
    // One processor at a time identifies itself: whoever attaches it waits for it.
    let mut said = *SAID.lock();
    let id = match identifycpu(&mut Console, name, n as u32, &Running, first, &mut said) {
        Ok(Some(id)) => id,
        Ok(None) => kpanic(format_args!(
            "cpuid level too low. check bios setting 'Limit CPUID Maximum'"
        )),
        // The console takes everything.
        Err(fmt::Error) => kpanic(format_args!("{name}: not identified")),
    };
    *SAID.lock() = said;
    let _ = ci.id.set(id);
    let Some(id) = ci.id.get() else {
        kpanic(format_args!("{name}: no identity"));
    };

    replacemeltdown(id);
    let _ = unported!("amd64 gap N10.7.1: replacesmap");
    id
}

/// `replacemeltdown()`: the kernel's text made what the processor `id` needs, once, by the first; and
/// each protection that it needs and this kernel has not yet said on the console, before any program
/// runs. The buffers' is [`replacemds`]'s.
fn replacemeltdown(id: &Identity) {
    if REPLACED.swap(true, Ordering::Relaxed) {
        return;
    }
    NEED_RETPOLINE.store(
        protections(id).any(|needed| needed == Protection::Jumps),
        Ordering::Relaxed,
    );
    for needed in protections(id) {
        let _ = match needed {
            Protection::Tables => {
                unported!("amd64 gap N10.7.3: Meltdown: a program's page table has the kernel")
            }
            Protection::Predictors => {
                unported!("amd64 gap N10.7.4: Spectre: no IBRS and no IBPB")
            }
            Protection::Jumps => {
                unported!("amd64 gap N10.7.5: Spectre: the kernel's jumps are not retpolines")
            }
            Protection::Buffers => continue,
        };
    }
    // Every processor for now, one with Meltdown too: there is no second page table to change to
    // before N10.7.3. The fences of the ways in stay as they are, since SMAP is off.
    hal::cpu::codepatch::no_cr3_switch();
}

/// `need_retpoline`: whether the processor may guess where an indirect jump of the kernel's goes. Most
/// do.
static NEED_RETPOLINE: AtomicBool = AtomicBool::new(true);

/// `need_retpoline`, as `machdep.retpoline` says it.
pub fn need_retpoline() -> bool {
    NEED_RETPOLINE.load(Ordering::Relaxed)
}

/// `replacemds()`: the processor's buffers, which nobody empties yet.
pub fn replacemds() {
    if identity(0).is_some_and(|id| protections(id).any(|p| p == Protection::Buffers)) {
        let _ = unported!("amd64 gap N10.7.4: MDS: the processor's buffers are not emptied");
    }
}

/// `cpu_amd64speed(freq)`: `cpuspeed`, the boot processor's megahertz (`hw.cpuspeed`).
fn cpu_amd64speed(freq: &mut i32) -> Result<(), Errno> {
    let id = identity(0).ok_or(Errno::EOPNOTSUPP)?;
    *freq = id.mhz() as i32;
    Ok(())
}

/// `cpu_fix_msrs(ci)`: what this processor's registers are to have by who it is, `first` being its
/// first answers.
fn cpu_fix_msrs(name: &str, id: &Identity, first: &BootCpu) {
    for fix in msr_fixes(id, first) {
        match fix {
            Fix::FastStrings => msr::enable_fast_strings(),
            Fix::SiliconDebug => {
                if msr::silicon_debug_stays() {
                    printf(format_args!("{name}: cannot disable silicon debug\n"));
                }
            }
            Fix::Errata => {
                let _ = unported!("amd64_errata (amd64errata.c)");
            }
            Fix::SerializeLfence => msr::amd_serialize_lfence(),
            Fix::Zen2 => msr::amd_fix_zen2(),
            Fix::Divider => msr::amd_fix_divider(),
        }
    }
    if id.sefflags_edx & SEFF0EDX_IBT != 0 {
        let _ = unported!("amd64 gap N10.7.6: indirect branch tracking for the kernel");
    }
}

/// `cpu_init(ci)`'s registers of the processor `id`, the one this runs on, the `first` or another.
fn cpu_init(id: &Identity, first: bool) {
    let _ = unported!("amd64 gap N10.7.1: SMEP, SMAP and UMIP");
    let _ = unported!("amd64 gap N10.7.2: PKU and the extended states of XSAVE");
    let _ = unported!(
        "amd64 gap N10.7.2: PMAP_CHECK_COPYIN, copyin(9)'s own check of a program's text"
    );
    let _ = unported!("amd64 gap N10.7.3: PCID");
    if !first {
        cpu_init_xstate_ap();
        return;
    }
    cpu_init_xstate(Errata {
        // Disable XSAVES on AMD family 17h due to Erratum 1386
        xsaves: id.vendor == Vendor::Amd && id.family == 0x17,
        x87_pointers: id.leaves_x87_pointers(&Running),
    });
}

/// `cpu_attach` of an application processor, whose local APIC is number `apicid`: its record and the
/// memory that it starts with, then the processor itself, which identifies itself and waits.
fn cpu_attach_secondary(dev: &DevRef, apicid: u32, acpi_proc_id: u32) {
    let name = dev.xname();
    let n = dev.unit() as usize;
    if n == 0 {
        kpanic(format_args!("{name}: the boot processor is not cpu0"));
    }
    let ci = record(n);
    let _ = ci.dev.set(dev.clone());

    // A processor is for good, and so is its record.
    let Some(core) = MBox::new(M_DEVBUF, M_WAITOK, CpuCore::new()) else {
        kpanic(format_args!("{name}: no memory for its record"));
    };
    let core: &'static CpuCore = MBox::leak(core);
    hal::cpu::attach(core, n);
    core.set_hwid(apicid.into());
    ci.acpi_proc_id.store(acpi_proc_id, Ordering::Relaxed);

    let memory = KmBuf::alloc_wired(km::page_memory(), hal::cpu::start::STACK, true);
    let Some(memory) = memory else {
        printf(format_args!("{name}: unable to allocate idle stack\n"));
        ci.set_flags(CPUF_PARK);
        return;
    };

    printf(format_args!(": apid {apicid} (application processor)\n"));
    cpu_intr_init(core);
    NCPUS.fetch_add(1, Ordering::Relaxed);
    ci.set_flags(CPUF_AP);
    match cpu_start_secondary(n, ci, core, memory) {
        Ok(id) => {
            clockqueue_init(n, false);
            crate::sched::sched_init_cpu::<Kern>(n);
            cpu_sensors_attach(dev.xname_bytes(), n, id, false);
        }
        Err(why) => leave_out(ci, why),
    }
}

/// CPU `ci` has no part in the system, for the reason `why`: it is told to sleep, wherever it is.
fn leave_out(ci: &Cpu, why: &str) {
    ci.set_flags(CPUF_PARK);
    printf(format_args!("{}: {why}\n", ci.name()));
}

/// `cpu_start_secondary(ci)`: CPU `n`, whose record is `ci` and whose core is `core`, started on
/// `memory`, identified, and its time stamp counter held against this processor's; or why it is of no
/// use. Every wait has an end.
fn cpu_start_secondary(
    n: usize,
    ci: &'static Cpu,
    core: &'static CpuCore,
    memory: KmBuf,
) -> Result<&'static Identity, &'static str> {
    let ap = ApStart {
        core,
        stack: memory,
        main: cpu_hatch,
    };
    match cpu_start(core.hwid(), ap) {
        Ok(()) => {}
        Err(StartError::NoStartPage) => return Err("no memory to start it at"),
        Err(StartError::NoAnswer) => return Err("failed to become ready"),
        Err(e) => {
            printf(format_args!("{}: {e:?}\n", ci.name()));
            return Err("failed to become ready");
        }
    }

    // wait for it to become ready
    if !ci.wait_for(CPUF_PRESENT, 100_000) {
        return Err("failed to become ready");
    }
    ci.set_flags(CPUF_IDENTIFY);
    // wait for it to identify
    if !ci.wait_for(CPUF_IDENTIFIED, 2_000_000) {
        return Err("failed to identify");
    }
    let (Some(id), Some(mine)) = (ci.id.get(), identity(cpu_number())) else {
        return Err("failed to identify");
    };

    // Test if TSCs are synchronized. Invalidate cache to minimize possible cache effects. Disable
    // interrupts to try to rule out external interference.
    let _masked = intr_disable();
    wbinvd();
    if !tsc_test_sync_bp(n, ci.name(), mine.sefflags_ebx) {
        return Err("no answer in the test of its time stamp counter");
    }
    Ok(id)
}

/// What a machine's firmware is told while a processor starts: that a reset by INIT is a jump to the
/// start's page, not a boot. The processors since the P6 do not ask it.
struct WarmReset;

/// Page 0, with the BIOS's data.
static BIOS_DATA: OnceStatic<Mmio<Untyped>> = OnceStatic::new();

impl WarmReset {
    /// The offset of the warm reset vector, 40:67: the offset of the code, then its segment.
    const VECTOR: usize = 0x467;

    /// "The BSP must initialize CMOS shutdown code to 0Ah and the warm reset vector (DWORD based at
    /// 40:67) to point to the AP startup code": `page`.
    fn to(page: Paddr) -> Self {
        mc146818_write(NVRAM_RESET, NVRAM_RESET_JUMP);
        if !BIOS_DATA.is_set()
            && let Ok(bios) = km::map_device(Paddr::new(0), PAGE_SIZE, DevCache::Device)
        {
            let _ = BIOS_DATA.set(bios);
        }
        match BIOS_DATA.get() {
            Some(bios) => {
                // It is at an odd address: by bytes.
                let segment = (page.as_usize() >> 4) as u16;
                let [low, high] = segment.to_le_bytes();
                for (at, byte) in (Self::VECTOR..).zip([0, 0, low, high]) {
                    bios.write_at::<u8>(at, byte);
                }
            }
            // Page 0 is the kernel's memory on this machine.
            None => {
                let _ = unported!("mp_cpu_start: the warm reset vector");
            }
        }
        Self
    }
}

impl Drop for WarmReset {
    /// `mp_cpu_start_cleanup`: the byte contains something vaguely sane.
    fn drop(&mut self) {
        mc146818_write(NVRAM_RESET, NVRAM_RESET_RST);
    }
}

/// `CPU_STARTUP(ci)` and `CPU_START_CLEANUP(ci)`, `mp_cpu_start`'s and its own: the processor whose
/// local APIC is `hwid` started as `ap` says.
fn cpu_start(hwid: u64, ap: ApStart) -> Result<(), StartError> {
    let page = start_page().ok_or(StartError::NoStartPage)?;
    let _reset = WarmReset::to(page);
    let wait = |usecs: i32| delay(usecs.cast_unsigned());
    start_secondary(hwid, StartMethod { delay: &wait }, ap)
}

/// `cpu_hatch(ci)`: where an application processor goes on from `hal`'s landing, on the kernel's page
/// table and its own stack and tables, `%gs` naming `core`, its interrupts masked. The scheduler takes
/// it from the end.
fn cpu_hatch(core: &'static CpuCore) -> ! {
    let n = core.number();
    let ci = record(n);

    // What its local APIC is given waits, whoever turns the interrupts on, until the end.
    hold_all_priorities();
    let first = BootCpu::read(&Running);
    msr::cpu_init_msrs();
    ci.set_flags(CPUF_PRESENT);
    lapic_enter();
    lapic_enable();
    // cpu_ucode_apply(ci) and cpu_tsx_disable(ci): what init_x86_64 says of the boot processor.

    // We need to wait until we can identify, otherwise dmesg output will be messy.
    wait_or_sleep(ci, CPUF_IDENTIFY);
    let id = identify(ci.name(), n, ci, &first);
    // Signal we're done
    ci.set_flags(CPUF_IDENTIFIED);
    ci.clear_flags(CPUF_IDENTIFY);

    // These have to run after identifycpu()
    cpu_fix_msrs(ci.name(), id, &first);

    // Test if our TSC is synchronized. Note that interrupts are off at this point.
    wbinvd();
    if !tsc_test_sync_ap(n, id.sefflags_ebx) {
        sleep_for_good();
    }

    wait_or_sleep(ci, CPUF_GO);
    // No shootdown was for it while it waited, and it is about to write what was mapped since: its idle
    // thread's stack. `online` drops the rest.
    hal::cpu::tlbflushg();
    // Not in the C: an image made to die here (`--boot-die e`) goes no further.
    if stops_after_go() {
        sleep_for_good();
    }

    // cpu_init_idt, gdt_init_cpu and lldt(0) are the landing's.
    lapic_set_lvt();
    cpu_init(id, false);
    // pvbus_init_cpu(): pvbus(4) is not ported.
    // No memory range is set (mem_range_attach), so none is to be set again here.

    // No thread runs here yet, and nothing is held: its idle thread, which `sched_kthreads_create`
    // made, starts in the idle loop when it is first switched to.
    hal::cpu::thread::clear_current::<Thread<Kern>>();
    core.reset_intr_state();
    core.reset_mutex_level();
    let (start, arg) = Start::Idle(n).words();
    let ready = crate::sched::with_idleproc::<Kern, _>(n, |h, p| {
        hal::cpu::thread::thread_restart(h, p, start, arg);
    });
    if ready.is_none() {
        kpanic(format_args!("cpu_hatch: no idle thread for cpu{n}"));
    }

    // From `online` on another processor may wait for this one to answer: no lock before `sti`.
    let _ = splraise_raw(IPL_HIGH);
    hal::cpu::ipi::online();
    take_all_priorities();
    intr_enable();

    lapic_startclock();
    ci.set_flags(CPUF_RUNNING);
    spllower(IPL_NONE);

    crate::sched::sched_toidle::<Kern>()
}

/// An application processor waits for one of `bits` of its flags, or sleeps if it was left out. It reads
/// nothing but its flags meanwhile: `delay(9)` may be a clock on the bus, and until the last processor is
/// started, a second or more, the others would keep the bus from the one that attaches the devices.
fn wait_or_sleep(ci: &Cpu, bits: u32) {
    while !ci.has(bits) {
        if ci.has(CPUF_PARK) {
            sleep_for_good();
        }
        core::hint::spin_loop();
    }
}

/// This processor runs nothing more. Its interrupts are masked, and nobody waits for it.
fn sleep_for_good() -> ! {
    let _masked = intr_disable();
    loop {
        cpu_wfi();
    }
}

/// `x86_64_ipi_halt(ci)`: this processor stops for good, since another one asked (`boot(9)`), and what
/// it wrote is in memory. The one that asked sees that it is not running any more.
pub fn x86_64_ipi_halt() -> ! {
    kassert!(hal::cpu::thread::sched_unlocked()); // SCHED_ASSERT_UNLOCKED()
    kassert!(hal::sync::klock::kernel_unlocked()); // KERNEL_ASSERT_UNLOCKED()

    let _masked = intr_disable();
    lapic_disable();
    hal::cpu::ipi::offline();
    wbinvd();
    record(cpu_number()).clear_flags(CPUF_RUNNING);
    wbinvd();
    sleep_for_good()
}

/// What CPU `n` said of itself, once it has.
pub(super) fn identity(n: usize) -> Option<&'static Identity> {
    CPUS.cpu(n)?.id.get()
}

/// `CPUF_PRESENT` of the boot CPU: it is attached.
pub fn primary_is_present() -> bool {
    CPUS.cpu(0)
        .is_some_and(|c| c.flags.load(Ordering::Relaxed) & CPUF_PRESENT != 0)
}

/// Whether the processor that ACPI calls `id` is one of the attached (`ci_acpi_proc_id`).
pub fn acpi_proc_id_known(id: u32) -> bool {
    hal::cpu::cores().any(|c| {
        CPUS.cpu(c.number())
            .is_some_and(|c| c.acpi_proc_id.load(Ordering::Relaxed) == id)
    })
}

/// `cpu_boot_secondary_processors`: lets every attached application processor run, in the order of
/// their numbers, each with its own seed of the statclock's. Not in the C: how many attached, the
/// line that arm64 has from its device tree.
pub fn cpu_boot_secondary_processors() {
    printf(format_args!(
        "bsd: {} processors, boot processor apid {}\n",
        NCPUS.load(Ordering::Relaxed),
        curcpu().hwid()
    ));
    for (n, ci) in CPUS.iter().enumerate() {
        if ci.has(CPUF_AP) && ci.has(CPUF_IDENTIFIED) && !ci.has(CPUF_PARK) {
            // ci_randseed
            set_randseed(n, (hal::random::arc4random() & 0x7fff_ffff) + 1);
            cpu_boot_secondary(ci);
        }
    }
    #[cfg(feature = "qemu")]
    crate::selftest::ipi::x86_ipi_selftest();
}

/// `cpu_boot_secondary(ci)`: the processor `ci` goes on, and this one waits a second for it. One that is
/// later than that runs when it comes.
fn cpu_boot_secondary(ci: &Cpu) {
    ci.set_flags(CPUF_GO);
    if !ci.wait_for(CPUF_RUNNING, 100_000) {
        printf(format_args!("cpu failed to start\n"));
    }
}

/// `ci->ci_smt_id`: which hardware thread of its core this CPU is; 0 before it is identified, as the
/// record's. One that was left out is nobody's first thread, so no device's interrupt is given to it.
pub fn smt_id(c: &CpuCore) -> u32 {
    if CPUS.cpu(c.number()).is_some_and(|ci| ci.has(CPUF_PARK)) {
        return u32::MAX;
    }
    identity(c.number()).map_or(0, |id| id.place.smt)
}

/// `CPU_IS_RUNNING(ci)` of CPU `n` (cpu.h:309).
pub fn is_running(n: usize) -> bool {
    CPUS.cpu(n)
        .is_some_and(|c| c.flags.load(Ordering::Relaxed) & CPUF_RUNNING != 0)
}

/// `ci->ci_cputype` of CPU `n` (`CPUTYP_*`); 0 before it is identified, as the record's.
pub fn cputype(n: usize) -> i32 {
    identity(n).map_or(0, |id| id.place.cputype)
}

/// Which of the two instructions the boot processor has: `has_rdseed` and `has_rdrand`.
fn random_instructions() -> (bool, bool) {
    let seed = identity(0).is_some_and(|id| id.sefflags_ebx & SEFF0EBX_RDSEED != 0);
    (seed, boot_cpu().ecx & CPUIDECX_RDRAND != 0)
}

/// `if (has_rdrand || has_rdseed) rdrand(&rdrand_tmo)`: the processor's random numbers fed to
/// `random(4)`'s pool from now on, where it has them. The end of `cpu_configure` starts it.
pub fn rdrand_start() {
    let (seed, rand) = random_instructions();
    if seed || rand {
        rdrand(true);
    }
}

/// `rdrand(tmo)`: one number into the pool, `rdseed`'s or else `rdrand`'s, and again in 10 ms when
/// `again`. What the time stamp counter says goes with it, so that the pool gets something of a
/// processor that has none ready.
fn rdrand(again: bool) {
    let (seed, rand) = random_instructions();
    let tsc = rdtsc();
    let (mut r, mut valid) = (0, false);
    if seed {
        (r, valid) = hal::cpu::random(Rng::Seed);
    }
    if rand && !valid {
        (r, valid) = hal::cpu::random(Rng::Rand);
    }

    // `valid`: a potentially empty `rdrand`.
    let mut t = tsc ^ r ^ u64::from(valid);
    if rand {
        // The potential latency of a virtual machine's exit.
        t = t.wrapping_add(rdtsc());
    }
    hal::random::enqueue_randomness(t as u32);
    hal::random::enqueue_randomness((t >> 32) as u32);

    if again {
        let _ = pin_static(&RDRAND_TMO).add_msec(10);
    }
}

/// `rdrand_tmo`'s function.
fn rdrand_tmo(_arg: *mut core::ffi::c_void) {
    rdrand(true);
}

/// Whether the idle loops wait with `mwait` (`cpu_mwait_size > 0`).
fn waits_with_mwait() -> bool {
    CPU_MWAIT_SIZE.load(Ordering::Relaxed) > 0
}

/// CPU `n`'s record, or `panic(9)`.
fn record(n: usize) -> &'static Cpu {
    match CPUS.cpu(n) {
        Some(c) => c,
        None => kpanic(format_args!("cpu{n}: past MAXCPUS")),
    }
}

/// `x86_send_ipi(ci, X86_IPI_NOP)`.
fn send_ipi_nop(n: usize) {
    if let Some(core) = hal::cpu::by_number(n) {
        x86_send_ipi(core, X86_IPI_NOP);
    }
}

/// `cpu_kick`: forces CPU `n` into the kernel, idle or not (machdep.c:859).
pub fn cpu_kick(n: usize) {
    // only need to kick other CPUs
    if n == cpu_number() {
        return;
    }
    // If not idling, then send an IPI, else just clear the "keep idling" bit. No mwait, so need an
    // IPI.
    let mwait = &record(n).mwait;
    if waits_with_mwait() && mwait.load(Ordering::Acquire) & MWAIT_IN_IDLE != 0 {
        mwait.fetch_and(!MWAIT_KEEP_IDLING, Ordering::SeqCst);
    } else {
        send_ipi_nop(n);
    }
}

/// `cpu_unidle`: wakes CPU `n` from its idle loop (machdep.c:894).
pub fn cpu_unidle(n: usize) {
    let mwait = &record(n).mwait;
    if waits_with_mwait() && mwait.load(Ordering::Acquire) & MWAIT_ONLY != 0 {
        // Just clear the "keep idling" bit; if it wasn't idling then we didn't need to do anything
        // anyway.
        mwait.fetch_and(!MWAIT_KEEP_IDLING, Ordering::SeqCst);
    } else if n != cpu_number() {
        send_ipi_nop(n);
    }
}

/// `cpu_idle_enter()`: nothing on amd64 (`do { /* nothing */ } while (0)`, cpu.h:431).
pub fn cpu_idle_enter() {}

/// `cpu_idle_cycle()`: `(*cpu_idle_cycle_fcn)()`, one wait of the idle loop.
pub fn cpu_idle_cycle() {
    if waits_with_mwait() {
        cpu_idle_mwait_cycle();
    } else {
        cpu_idle_hlt_cycle();
    }
}

/// `cpu_idle_cycle_hlt()`: until the next interrupt (see the module's deviations).
///
/// The queue is asked again with the interrupts masked. A thread that an interrupt of this CPU
/// queues before that is seen here; one that it would queue later finds the CPU asleep, since the
/// interrupts come back on only with `hlt`, and wakes it. Another CPU queues one and then sends an
/// interrupt (`cpu_unidle`), which waits likewise.
fn cpu_idle_hlt_cycle() {
    let _masked = intr_disable();
    if cpu_is_idle::<Kern>(cpu_number()) {
        idle_hlt();
    }
}

/// `cpu_idle_mwait_cycle()`: until the next interrupt, or until somebody clears this CPU's "keep
/// idling" bit.
///
/// About to idle; setting the `MWAIT_IN_IDLE` bit tells [`cpu_unidle`] that it can't be a no-op and
/// tells [`cpu_kick`] that it doesn't need to use an IPI. We also set the `MWAIT_KEEP_IDLING` bit:
/// those routines clear it to stop the `mwait`. Once they're set, we do a final check of the queue, in
/// case somebody called `setrunqueue` and added something to the queue and called `cpu_unidle`
/// between the check in `sched_idle` and here. After that check it is the word: who queues a thread
/// clears the bit after it, and the processor watches the word before it is read for the last time,
/// so the write is seen by the read or ends the wait. It is a locked instruction, as the one that
/// sets the bits is, so the queue is not read before they are set.
fn cpu_idle_mwait_cycle() {
    let n = cpu_number();
    let mwait = &record(n).mwait;

    if intr_masked() {
        kpanic(format_args!("idle with interrupts blocked!"));
    }

    // something already queued?
    if !cpu_is_idle::<Kern>(n) {
        return;
    }
    mwait.fetch_or(MWAIT_IDLING | MWAIT_ONLY, Ordering::SeqCst);
    if cpu_is_idle::<Kern>(n) {
        idle_mwait(mwait, MWAIT_IDLING);
    }
    // done idling; let cpu_kick() know that an IPI is required
    mwait.fetch_and(!MWAIT_IDLING, Ordering::SeqCst);
}

/// `cpu_idle_leave()`: nothing on amd64 (`do { /* nothing */ } while (0)`, cpu.h:435).
pub fn cpu_idle_leave() {}

/// arm64's `ci_flush_bp`, which the shared code calls when another thread or address space
/// comes in: amd64's C has no such call there. Its barrier against what another left in the
/// branch predictor is on the way back to user mode (`IBPB`, locore.S:596 and 791), N10.7.4's.
pub fn flush_bp() {}

/// `cpu_rnd_messybits()` (cpu.h:348): the time stamp counter's two halves XORed.
pub fn rnd_messybits() -> u32 {
    let tsc = hal::cpu::rdtsc();
    (tsc >> 32) as u32 ^ tsc as u32
}
/* </CODE> */

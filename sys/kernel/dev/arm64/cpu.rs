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
 * Copyright (c) 2016 Dale Rahn <drahn@dalerahn.com>
 * Copyright (c) 2017 Mark Kettenis <kettenis@openbsd.org>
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
//! arm64's `cpu(4)` in the kernel: `arch/arm64/arm64/cpu.c`. The CPUs' identification (the
//! implementer and part tables, the caches, the features of the ID registers, the userland
//! view of them and `hwcap`/`hwcap2`), the Spectre-V2/BHB/V4 and CVE-2025-10263 mitigation
//! choices, `cpu_match`/`cpu_attach` (`cpu0 at mainbus0 mpidr 0: ARM Cortex-A72 r0p3`),
//! `cpu_init`, the branch predictor flush, the secondary CPUs' start, hatch, halt, kick and
//! unidle, the operating points, `cpu_psci_init` and the PSCI idle cycle; `hw.model`.
//!
//! Upstream: sys/arch/arm64/arm64/cpu.c @ 3ce1f3f79392
//! LZ: sys/arch/arm64/arm64/cpu.rs@e8249449d905
//!
//! ## Deviations
//! - Not in the C: [`cpu_hatch_secondary`] turns on the CPU's generic timer event stream
//!   (`agtimer_evtstrm_enable`, a `wfe` wake-up every ~130 us; `agtimer_startclock` keeps it on)
//!   before [`cpu_init_secondary`] waits in `wfe` for `CPUF_IDENTIFY` and `CPUF_GO`. Those
//!   waits otherwise end only on the boot CPU's `sev` (the `ARM_IPI_NOP` it adds cannot wake a
//!   CPU whose GIC CPU interface `arm_intr_cpu_enable` has not enabled yet), and QEMU's TCG
//!   can lose that `sev` (its helper kicks the halted vCPU without the BQL, racing the vCPU
//!   thread's idle check): a boot then stalled for ever in `cpu_boot_secondary` (LZ, M11e).
//!   The event stream bounds every such lost event; Linux keeps it on for the same reason.
//!   LZ's deviation, kept.
//! - A diagnostic the C lacks: [`cpu_boot_secondary`] says `cpuN: not running`, once, when a CPU
//!   it let go has not reported within ten seconds. The wait itself is the C's, with no limit:
//!   a CPU that never comes still stops the boot there (docs/OPENBSD_BUGS.md 1130).
//! - The spin table (U31.2, N7.2c c1): `cpu_start_spin_table` maps the release page
//!   non-cacheable with the kernel's `map_device` where the C maps it at the zero page's slot
//!   for the CPU with `pmap_kenter_cache`, and refuses a release page that is managed memory
//!   (the page allocator's; the C writes it whatever it is) or one it cannot map:
//!   ` failed to spin up`. `hal` writes its entry there and `dsb sy; sev`; the released CPU
//!   takes its record only if the record names it (`hal`'s `start.rs`). No smoke reaches it
//!   (QEMU's `virt` is PSCI).
//! - Fixed here (the user's norm of 2026-11-28: "corrige todos los bugs de LZ y/o OpenBSD y
//!   documéntalo"): `cpu_psci_init` skips an idle state with `local-timer-stop`. The C
//!   (`cpu.c:2644-2645`) clears `ci_psci_idle_param` for such a state, then (`:2656-2659`)
//!   sets it to the state's `param` anyway when the powerdown test leaves `param` non-zero,
//!   so the idle loop enters a state that stops the CPU's local timer (its clock interrupts
//!   then wait for some other wake-up). Here the state's `param` is cleared, so the state is
//!   not used (the C's comment: "Skip states that stop the local timer").
//! - U31.3 (the user, 2026-11-28): [`cpu_halt`]'s `psci_cpu_suspend(ci_psci_suspend_param,
//!   start_pa, ci_pa)` (a powerdown with `cpu_hatch_secondary` as the resume entry) is not
//!   made: it needs `CPU_SUSPEND` with an entry point for a running CPU that abandons its
//!   stack and a restart of a live idle thread; it reports itself once (`unported!`) and is
//!   taken as a failed call (the C's `ci_psci_suspend_param = 0`, then the suspend cycle).
//!   LZ dropped it silently. Its only sender, `ARM_IPI_HALT` from `apm.c`, is not ported.
//! - `ci_curpm = NULL` of the clean slate is not here: the record is the pmap's own in `hal`,
//!   null for a CPU that never loaded one, as a hatching CPU; the path that would find it set,
//!   SUSPEND's resume, is unported.
//! - Hardened here: `cpu_psci_init` reads any error status of `psci_features(CPU_SUSPEND)`
//!   as the original power-state format. The C (`cpu.c:2649-2650`) tests
//!   `PSCI_NOT_SUPPORTED` alone, which is the only error PSCI_FEATURES may answer (PSCI 1.1,
//!   the function's return values: the feature flags or `NOT_SUPPORTED`; a firmware older
//!   than 1.0 answers `NOT_SUPPORTED` for the unknown function), so this is not a slip of
//!   the C (docs/OPENBSD_BUGS.md's classification of 2026-12-10). A firmware outside the
//!   contract that answered -2 (`PSCI_INVALID_PARAMETERS`, bit 1 set) would read as the
//!   extended format and let a powerdown state of the original format (bit 16) through as
//!   the idle state; `hal`'s standby call refuses it in any case
//!   (`hal::cpu::smccc::cpu_standby`).
//! - Not in the C: a standby call of [`cpu_psci_idle_cycle`] that did not wait (`hal` refused
//!   the state, no firmware, or the firmware's error) falls back to `wfi`; the C returns at
//!   once and the idle loop spins until the next sleep estimate drops below the latency.
//! - Fixed here: `cpu_psci_init` reads the cluster's `domain-idle-states` with the CPU's
//!   length into a zeroed buffer; the C (`cpu.c:2749-2752`) `malloc`s it without `M_ZERO`,
//!   so a cluster property shorter than the CPU's leaves the last cell, the one it reads,
//!   uninitialised. Here it reads 0 (no node, no suspend parameter).
//! - `cpu_init` runs once per CPU (`hal::cpu::ident::cpu_init` refuses a second call, which
//!   could find a user pmap or a thread's FP state live): a second call is `panic(9)`. The C
//!   calls it again from SUSPEND's resume, not configured here.
//! - The secondary CPUs' `ci_randseed` is the kernel's clock queue's
//!   (`kernel::time::clockintr::set_randseed`, N4.8a), its one reader; `bsd`'s member stays
//!   the boot CPU's.
//! - `NKSTAT` is 0: `pseudo-device kstat` is not configured (`dev/kstat.c` is not ported);
//!   `cpu_kstat_attach` and `cpu_opp_kstat_attach` report it and their callers never run.
//! - `cpu_opp_mountroot` and `cpu_opp_dotask` report the regulator framework
//!   (`ofw_regulator.c`, a whole file LZ lacks) and `cpu_setperf` (`sched_bsd.c`);
//!   `cpu_opp_init` reports `cooling_device_register` (`ofw_thermal.c`). QEMU's CPUs have
//!   neither `clocks` nor `operating-points-v2`.
//! - `SUSPEND` is not configured: `cpu_init_primary`, `cpu_suspend_primary` and
//!   `cpu_resume_secondary` are reported; `cpu_suspend_cycle` (which `cpu_halt` uses) is
//!   here. `HIBERNATE`'s `cpu_park` is not configured either. `NXCALL` is 0 on arm64.
//! - The identification and the CPU's own name in its lines: the C prints `dv_xname`; here
//!   `cpu<number>`, the CPU's number being its device's unit (`ci_cpuid = dv_unit`), so the
//!   lines are the same.
//! - `cpu_mitigate_cve_2025_10263`'s list and its effect are `hal`'s
//!   (`hal::cpu::ident::settle_tlbi_repeat`, N7.2c c0), which reads the running CPU's
//!   `MIDR_EL1`; once a listed CPU has identified the repeat stays on, in either order (U30:
//!   the C's `codepatch_nop` at `cpu.c:641` NOPs it for the whole machine when any unlisted CPU
//!   identifies).
//!
//! ## Redesign
//! - LZ's module was `bsd`'s, over `bsd`'s `struct cpu_info` (16 of whose 35 members only it
//!   named, behind `Cell`s and raw pointers: `ci_dev`, `ci_node`, the PSCI idle state, the
//!   operating points, the flags), with 56 `unsafe` sites (system registers, the `ci_next`
//!   walks, `malloc` casts, the `aux` cast, `StaticCell`s, the self-check's raw reads). Here
//!   it is the kernel's and holds none: the registers are `hal::cpu::ident`'s (one snapshot,
//!   [`IdRegs`], and `cpu_init` over the kernel's wishes), the start `hal::cpu::start`'s, the
//!   handshake's barriers and events `hal::cpu::start::{event_publish, event_wait,
//!   barrier}`.
//! - The members of `struct cpu_info` only `cpu.c` names are a [`Cpu`] record of atomics in a
//!   `PerCpu` array ([`CPUS`], slot `n` CPU `n`'s): no allocation, no list, no pointer. The
//!   walks of `cpu_info_list` (`CPU_INFO_FOREACH`) are walks of the array over the attached
//!   CPUs, in number order, which is attach order (`cpu.c:1647-1650` appends): O(1) a step,
//!   as the C's `ci_next`. `bsd`'s `struct cpu_info` keeps the members other files read
//!   (`ci_ddb_paused`, the panic buffer, ...) until N9; an
//!   application processor's is `bsd`'s `malloc`, reached through [`CpuInfos`], the driver's
//!   second parameter ([`CpuDriver`], scaffolding until N9.12; a method of the processes'
//!   glue until N9.8).
//! - `ci_flush_bp` (a per-CPU function pointer the identification assigns, PSCI's
//!   `psci_flush_bp` rewrites on its first call, and every trap from user mode calls) ->
//!   [`FlushBp`], one byte of the record and a `match` ([`flush_bp`], called by the kernel's
//!   trap code directly); `ci_serror` (Apple's report) -> `hal`'s SError entry's own test of
//!   `MIDR_EL1`; `cpu_idle_cycle_fcn` -> [`IdleCycle`], an atomic byte; `cpu_suspend_cycle_fcn`
//!   -> a set-once slot. The `CpuHooks` bridge through which `hal`'s trap code reached LZ's
//!   implementation goes (N7.2c c2's last commit).
//! - `cpu_ca` -> [`CpuDriver`], a `DriverOps` (decision 46) whose probe and attach read the
//!   bus's `FdtArgs` (`Aux::Typed`), named by `cfdata[]`'s two `cpu` rows (`Cfdata::native`);
//!   since N7.14b (U92) a `Driver` on the `Fdt` bus, its `Typed` static in `bsd`'s
//!   `ioconf.rs` (the glue's instance), the softc made by `Typed` as `config_make_softc`.
//! - `cpu_model` -> `kernel::base::sysctl::set_cpu_model` (`hw.model` answers it, U31.4).
//! - `cpu_identify` prints into a `fmt::Write` (the console in [`cpu_attach`] and
//!   [`cpu_init_secondary`]), so the tests read its lines; the lines are the C's.
//! - `cpu_identify_cleanup` stores `hwcap` and `hwcap2` in exec's statics
//!   (`kernel::proc::exec_elf`), as the C (P85, closed at N8.9b).
//! - The operating-point tables (`opp_tables`, `malloc` and a `LIST_HEAD`) are leaked
//!   [`OppTable`]s linked by a `SyncLink` (`LIST_INSERT_HEAD`, `LIST_FOREACH` O(1) a step);
//!   `ot_master` is the master CPU's number.
//! - `cpu_psci_init` closes (U31.5): `psci_features(CPU_SUSPEND)` decides which bit marks a
//!   powerdown state, as the C; a state left becomes the CPU's idle parameter and
//!   [`cpu_psci_idle_cycle`] the idle cycle, whose `psci_cpu_suspend(param, 0, 0)` is
//!   `psci_cpu_standby` (`hal::cpu::smccc::cpu_standby`, which refuses a powerdown state in
//!   the firmware's own format).
//! - The `qemu` self-check (LZ's, M11a: not OpenBSD's) reads its window through
//!   `hal::cpu::qemu::TlbWindow` (the kernel's `KernelMapper` token maps it); its line is
//!   LZ's.

use core::fmt::{self, Write};
use core::marker::PhantomData;
use core::sync::atomic::{AtomicI32, AtomicU8, AtomicU32, AtomicU64, Ordering};

#[allow(
    clippy::wildcard_imports,
    reason = "<machine/elf.h>'s sixty HWCAP bits, named as the C names them"
)]
use hal::cpu::ident::hwcap::*;
use hal::cpu::ident::{self, BhbMitigation, Enable, IdRegs};
use hal::cpu::intr::{IPL_HIGH, IPL_NONE, spllower, splraise_raw};
use hal::cpu::start::{
    ApStart, StartError, StartMethod, barrier, event_publish, event_wait, start_secondary,
    stops_after_go,
};
use hal::cpu::{CpuCore, MAXCPUS};
use hal::ds::link::SyncLink;
use hal::mem::kmbuf::KmBuf;
use hal::mem::malloc::{M_WAITOK, MArray, MBox};
use hal::mem::pool::AnyArc;
use hal::sync::once::OnceStatic;
use hal::sync::percpu::{PerCpu, PerCpuInit};
use sysdefs::base::types::Paddr;

use crate::assert::{kassert, kpanic};
use crate::base::prf::{printf, unported};
use crate::base::sysctl::{NCPUS, hw_prod, hw_vendor, register_cpuspeed, set_cpu_model};
use crate::base::task::{SYSTQ, Task, task_add};
use crate::dev::arm64::fdt::{Fdt, FdtArgs};
use crate::dev::arm64::intr::{ARM_IPI_NOP, arm_intr_cpu_enable, intr_send_ipi_func};
use crate::dev::autoconf::config_mountroot;
use crate::dev::device::{
    DV_DULL, Deferred, DevRef, Devclass, Driver, Ident, M_DEVBUF, Match, UnitTable,
};
use crate::dev::fdt::psci::{
    psci_can_suspend, psci_cpu_off, psci_cpu_on_call, psci_cpu_standby, psci_features,
    psci_flush_bp, psci_flush_bp_smccc_arch_workaround_1, psci_method,
    smccc_enable_arch_workaround_2, smccc_needs_arch_workaround_3,
};
use crate::dev::fdt::pscivar::{
    CPU_SUSPEND, PSCI_FEATURE_POWER_STATE_EXT, PSCI_METHOD_HVC, PSCI_METHOD_SMC,
    PSCI_POWER_STATE_EXT_POWERDOWN, PSCI_POWER_STATE_POWERDOWN, PSCI_SUCCESS,
};
use crate::dev::ofw::fdt::{
    OF_child, OF_getindex, OF_getnodebyphandle, OF_getprop, OF_getpropbool, OF_getpropint,
    OF_getpropint64, OF_getpropintarray, OF_getproplen, OF_is_compatible, OF_peer,
};
use crate::dev::ofw::ofw_clock::clock_get_frequency;
use crate::proc::{ProcGlue, Thread};
use crate::sched::{CPUTYP_E, CPUTYP_L, CPUTYP_P};
use crate::time::clock::{cpu_startclock, delay};
use crate::time::timeout::Timeout;
#[allow(
    clippy::wildcard_imports,
    reason = "<machine/armreg.h>'s fields, named as the C names them"
)]
use hal::cpu::ident::armreg::*;
#[allow(
    clippy::wildcard_imports,
    reason = "the CPU_PART_* table, named as the C names it"
)]
use part::*;

/// `printf` into the identification's writer: the console in the attach and the hatch, a
/// string in the tests.
macro_rules! kprintf {
    ($w:expr, $($arg:tt)*) => {{
        let _ = $w.write_fmt(format_args!($($arg)*));
    }};
}

// CPU Identification

/// `CPU_IMPL_ARM`.
pub const CPU_IMPL_ARM: u64 = 0x41;
/// `CPU_IMPL_CAVIUM`.
pub const CPU_IMPL_CAVIUM: u64 = 0x43;
/// `CPU_IMPL_NVIDIA`.
pub const CPU_IMPL_NVIDIA: u64 = 0x4e;
/// `CPU_IMPL_AMCC`.
pub const CPU_IMPL_AMCC: u64 = 0x50;
/// `CPU_IMPL_QCOM`.
pub const CPU_IMPL_QCOM: u64 = 0x51;
/// `CPU_IMPL_APPLE`.
pub const CPU_IMPL_APPLE: u64 = 0x61;
/// `CPU_IMPL_MICROSOFT`.
pub const CPU_IMPL_MICROSOFT: u64 = 0x6d;
/// `CPU_IMPL_AMPERE`.
pub const CPU_IMPL_AMPERE: u64 = 0xc0;

/// ARM parts: `CPU_PART_*`.
pub mod part {
    /// `CPU_PART_CORTEX_A34`.
    pub const CORTEX_A34: u64 = 0xd02;
    /// `CPU_PART_CORTEX_A53`.
    pub const CORTEX_A53: u64 = 0xd03;
    /// `CPU_PART_CORTEX_A35`.
    pub const CORTEX_A35: u64 = 0xd04;
    /// `CPU_PART_CORTEX_A55`.
    pub const CORTEX_A55: u64 = 0xd05;
    /// `CPU_PART_CORTEX_A65`.
    pub const CORTEX_A65: u64 = 0xd06;
    /// `CPU_PART_CORTEX_A57`.
    pub const CORTEX_A57: u64 = 0xd07;
    /// `CPU_PART_CORTEX_A72`.
    pub const CORTEX_A72: u64 = 0xd08;
    /// `CPU_PART_CORTEX_A73`.
    pub const CORTEX_A73: u64 = 0xd09;
    /// `CPU_PART_CORTEX_A75`.
    pub const CORTEX_A75: u64 = 0xd0a;
    /// `CPU_PART_CORTEX_A76`.
    pub const CORTEX_A76: u64 = 0xd0b;
    /// `CPU_PART_NEOVERSE_N1`.
    pub const NEOVERSE_N1: u64 = 0xd0c;
    /// `CPU_PART_CORTEX_A77`.
    pub const CORTEX_A77: u64 = 0xd0d;
    /// `CPU_PART_CORTEX_A76AE`.
    pub const CORTEX_A76AE: u64 = 0xd0e;
    /// `CPU_PART_NEOVERSE_V1`.
    pub const NEOVERSE_V1: u64 = 0xd40;
    /// `CPU_PART_CORTEX_A78`.
    pub const CORTEX_A78: u64 = 0xd41;
    /// `CPU_PART_CORTEX_A78AE`.
    pub const CORTEX_A78AE: u64 = 0xd42;
    /// `CPU_PART_CORTEX_A65AE`.
    pub const CORTEX_A65AE: u64 = 0xd43;
    /// `CPU_PART_CORTEX_X1`.
    pub const CORTEX_X1: u64 = 0xd44;
    /// `CPU_PART_CORTEX_A510`.
    pub const CORTEX_A510: u64 = 0xd46;
    /// `CPU_PART_CORTEX_A710`.
    pub const CORTEX_A710: u64 = 0xd47;
    /// `CPU_PART_CORTEX_X2`.
    pub const CORTEX_X2: u64 = 0xd48;
    /// `CPU_PART_NEOVERSE_N2`.
    pub const NEOVERSE_N2: u64 = 0xd49;
    /// `CPU_PART_NEOVERSE_E1`.
    pub const NEOVERSE_E1: u64 = 0xd4a;
    /// `CPU_PART_CORTEX_A78C`.
    pub const CORTEX_A78C: u64 = 0xd4b;
    /// `CPU_PART_CORTEX_X1C`.
    pub const CORTEX_X1C: u64 = 0xd4c;
    /// `CPU_PART_CORTEX_A715`.
    pub const CORTEX_A715: u64 = 0xd4d;
    /// `CPU_PART_CORTEX_X3`.
    pub const CORTEX_X3: u64 = 0xd4e;
    /// `CPU_PART_NEOVERSE_V2`.
    pub const NEOVERSE_V2: u64 = 0xd4f;
    /// `CPU_PART_CORTEX_A520`.
    pub const CORTEX_A520: u64 = 0xd80;
    /// `CPU_PART_CORTEX_A720`.
    pub const CORTEX_A720: u64 = 0xd81;
    /// `CPU_PART_CORTEX_X4`.
    pub const CORTEX_X4: u64 = 0xd82;
    /// `CPU_PART_NEOVERSE_V3AE`.
    pub const NEOVERSE_V3AE: u64 = 0xd83;
    /// `CPU_PART_NEOVERSE_V3`.
    pub const NEOVERSE_V3: u64 = 0xd84;
    /// `CPU_PART_CORTEX_X925`.
    pub const CORTEX_X925: u64 = 0xd85;
    /// `CPU_PART_CORTEX_A725`.
    pub const CORTEX_A725: u64 = 0xd87;
    /// `CPU_PART_CORTEX_A520AE`.
    pub const CORTEX_A520AE: u64 = 0xd88;
    /// `CPU_PART_CORTEX_A720AE`.
    pub const CORTEX_A720AE: u64 = 0xd89;
    /// `CPU_PART_C1_NANO`.
    pub const C1_NANO: u64 = 0xd8a;
    /// `CPU_PART_C1_PRO`.
    pub const C1_PRO: u64 = 0xd8b;
    /// `CPU_PART_C1_ULTRA`.
    pub const C1_ULTRA: u64 = 0xd8c;
    /// `CPU_PART_NEOVERSE_N3`.
    pub const NEOVERSE_N3: u64 = 0xd8e;
    /// `CPU_PART_CORTEX_A320`.
    pub const CORTEX_A320: u64 = 0xd8f;
    /// `CPU_PART_C1_PREMIUM`.
    pub const C1_PREMIUM: u64 = 0xd90;
    /// `CPU_PART_C2_ULTRA`.
    pub const C2_ULTRA: u64 = 0xd96;

    // Cavium
    /// `CPU_PART_THUNDERX_T88`.
    pub const THUNDERX_T88: u64 = 0x0a1;
    /// `CPU_PART_THUNDERX_T81`.
    pub const THUNDERX_T81: u64 = 0x0a2;
    /// `CPU_PART_THUNDERX_T83`.
    pub const THUNDERX_T83: u64 = 0x0a3;
    /// `CPU_PART_THUNDERX2_T99`.
    pub const THUNDERX2_T99: u64 = 0x0af;

    // NVIDIA
    /// `CPU_PART_OLYMPUS`.
    pub const OLYMPUS: u64 = 0x010;

    // Applied Micro
    /// `CPU_PART_X_GENE`.
    pub const X_GENE: u64 = 0x000;

    // Qualcomm
    /// `CPU_PART_ORYON`.
    pub const ORYON: u64 = 0x001;
    /// `CPU_PART_ORYON_V3`.
    pub const ORYON_V3: u64 = 0x002;
    /// `CPU_PART_KRYO400_GOLD`.
    pub const KRYO400_GOLD: u64 = 0x804;
    /// `CPU_PART_KRYO400_SILVER`.
    pub const KRYO400_SILVER: u64 = 0x805;

    // Apple
    /// `CPU_PART_ICESTORM`.
    pub const ICESTORM: u64 = 0x022;
    /// `CPU_PART_FIRESTORM`.
    pub const FIRESTORM: u64 = 0x023;
    /// `CPU_PART_ICESTORM_PRO`.
    pub const ICESTORM_PRO: u64 = 0x024;
    /// `CPU_PART_FIRESTORM_PRO`.
    pub const FIRESTORM_PRO: u64 = 0x025;
    /// `CPU_PART_ICESTORM_MAX`.
    pub const ICESTORM_MAX: u64 = 0x028;
    /// `CPU_PART_FIRESTORM_MAX`.
    pub const FIRESTORM_MAX: u64 = 0x029;
    /// `CPU_PART_BLIZZARD`.
    pub const BLIZZARD: u64 = 0x032;
    /// `CPU_PART_AVALANCHE`.
    pub const AVALANCHE: u64 = 0x033;
    /// `CPU_PART_BLIZZARD_PRO`.
    pub const BLIZZARD_PRO: u64 = 0x034;
    /// `CPU_PART_AVALANCHE_PRO`.
    pub const AVALANCHE_PRO: u64 = 0x035;
    /// `CPU_PART_BLIZZARD_MAX`.
    pub const BLIZZARD_MAX: u64 = 0x038;
    /// `CPU_PART_AVALANCHE_MAX`.
    pub const AVALANCHE_MAX: u64 = 0x039;

    // Ampere
    /// `CPU_PART_AMPERE1_AC03`.
    pub const AMPERE1_AC03: u64 = 0xac3;
    /// `CPU_PART_AMPERE1_AC04`.
    pub const AMPERE1_AC04: u64 = 0xac4;
}

/// `CPU_IMPL(midr)`.
pub const fn cpu_impl(midr: u64) -> u64 {
    (midr >> 24) & 0xff
}

/// `CPU_PART(midr)`.
pub const fn cpu_part(midr: u64) -> u64 {
    (midr >> 4) & 0xfff
}

/// `CPU_VAR(midr)`.
pub const fn cpu_var(midr: u64) -> u64 {
    (midr >> 20) & 0xf
}

/// `CPU_REV(midr)`.
pub const fn cpu_rev(midr: u64) -> u64 {
    midr & 0xf
}

/// `struct cpu_cores`: a core of an implementer.
pub struct CpuCores {
    /// `id`: the `CPU_PART`.
    pub id: u64,
    /// `name`.
    pub name: &'static str,
}

/// `struct implementers`: arm cores makers.
pub struct Implementers {
    /// `id`: the `CPU_IMPL`.
    pub id: u64,
    /// `name`.
    pub name: &'static str,
    /// `corelist`.
    pub corelist: &'static [CpuCores],
}

/// `NPSCI`: `psci* at fdt?` is configured.
const NPSCI: i32 = 1;
/// `NKSTAT`: `pseudo-device kstat` is not configured.
const NKSTAT: i32 = 0;

/// `CPUF_PRIMARY` (arm64's `<machine/cpu.h>`).
pub const CPUF_PRIMARY: u32 = 1 << 0;
/// `CPUF_AP`.
pub const CPUF_AP: u32 = 1 << 1;
/// `CPUF_IDENTIFY`.
pub const CPUF_IDENTIFY: u32 = 1 << 2;
/// `CPUF_IDENTIFIED`.
pub const CPUF_IDENTIFIED: u32 = 1 << 3;
/// `CPUF_PRESENT`.
pub const CPUF_PRESENT: u32 = 1 << 4;
/// `CPUF_GO`.
pub const CPUF_GO: u32 = 1 << 5;
/// `CPUF_RUNNING`.
pub const CPUF_RUNNING: u32 = 1 << 6;

/// `M_TEMP` (`<sys/malloc.h>`).
const M_TEMP: i32 = 127;
/// `GTIMER_CNTV_CTL_IMASK`: the virtual timer's interrupt is masked.
const CNTV_CTL_IMASK: u32 = 1 << 1;

/// `struct opp`: one operating point.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Opp {
    /// `opp_hz`.
    pub opp_hz: u64,
    /// `opp_microvolt`.
    pub opp_microvolt: u32,
}

/// `struct opp_table`: the operating points of one `operating-points-v2` node, kept for ever
/// (`malloc(9)`, never freed, as the C's).
pub struct OppTable {
    /// `ot_list`: the next table of `opp_tables`.
    ot_next: SyncLink<OppTable>,
    /// `ot_phandle`.
    pub ot_phandle: u32,
    /// `ot_opp`: `ot_nopp` points, sorted by frequency.
    pub ot_opp: MArray<Opp>,
    /// `ot_opp_hz_min`.
    pub ot_opp_hz_min: u64,
    /// `ot_opp_hz_max`.
    pub ot_opp_hz_max: u64,
    /// `ot_master`: the number of the CPU that drives a shared table, `None` when not shared.
    pub ot_master: Option<usize>,
}

impl OppTable {
    /// `ot_nopp`.
    pub fn ot_nopp(&self) -> i32 {
        self.ot_opp.len() as i32
    }
}

/// `ci_flush_bp`: the branch predictor flush a CPU's identification chose (Spectre-V2), one
/// byte of its record ([`flush_bp`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FlushBp {
    /// Not chosen yet (before the CPU's identification): nothing.
    Unset = 0,
    /// `cpu_flush_bp_noop`: the CPU needs none.
    Noop = 1,
    /// `cpu_flush_bp_psci`: the firmware decides at the first call (`psci_flush_bp`).
    Firmware = 2,
    /// `psci_flush_bp_none`: the firmware's workaround is not implemented or not needed.
    FirmwareNone = 3,
    /// `psci_flush_bp_smccc_arch_workaround_1`: the firmware's workaround.
    Workaround1 = 4,
}

impl FlushBp {
    /// The choice a byte holds.
    const fn of(b: u8) -> FlushBp {
        match b {
            1 => FlushBp::Noop,
            2 => FlushBp::Firmware,
            3 => FlushBp::FirmwareNone,
            4 => FlushBp::Workaround1,
            _ => FlushBp::Unset,
        }
    }
}

/// `cpu_idle_cycle_fcn`: how the idle loop waits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum IdleCycle {
    /// `cpu_wfi`.
    Wfi = 0,
    /// `cpu_psci_idle_cycle`: a PSCI idle state.
    Psci = 1,
}

/// The members of a CPU's `struct cpu_info` only `cpu.c` names, one record per CPU number
/// ([`CPUS`]). The identity members (`node`) are written by the boot CPU in `cpu_attach`
/// before the CPU is started, which publishes them (the firmware call, or the spin table's
/// `dsb sy; sev`); `flags` is the `CPUF_*` handshake (release and acquire, as the C's
/// `atomic_setbits_int` with its barriers); the idle statistics are the CPU's own; the
/// operating points are written at attach and by `cpu_opp_setperf` and the cooling device.
pub struct Cpu {
    /// `ci_flags`: `CPUF_*`.
    pub flags: AtomicU32,
    /// `ci_node`: the CPU's device-tree node.
    node: AtomicI32,
    /// `ci_cputype` (`__HAVE_CPU_TOPOLOGY`): `CPUTYP_*`, set by `cpu_classify`.
    cputype: AtomicI32,
    /// `ci_capacity`.
    capacity: AtomicU64,
    /// `ci_flush_bp`, a [`FlushBp`].
    flush_bp: AtomicU8,
    /// `ci_psci_idle_latency`.
    psci_idle_latency: AtomicU32,
    /// `ci_psci_idle_param`.
    psci_idle_param: AtomicU32,
    /// `ci_psci_suspend_param`.
    psci_suspend_param: AtomicU32,
    /// `ci_prev_sleep`.
    prev_sleep: AtomicU64,
    /// `ci_last_itime`.
    last_itime: AtomicU64,
    /// `ci_opp_table`.
    opp_table: SyncLink<OppTable>,
    /// `ci_opp_idx` (volatile).
    opp_idx: AtomicI32,
    /// `ci_opp_max` (volatile).
    opp_max: AtomicI32,
    /// `ci_cpu_supply`: the regulator's phandle.
    supply: AtomicU32,
    /// `ci_dev`: the CPU's device, for `config_mountroot`.
    dev: OnceStatic<DevRef>,
}

impl PerCpuInit for Cpu {
    const INIT: Self = Cpu {
        flags: AtomicU32::new(0),
        node: AtomicI32::new(0),
        cputype: AtomicI32::new(0),
        capacity: AtomicU64::new(0),
        flush_bp: AtomicU8::new(FlushBp::Unset as u8),
        psci_idle_latency: AtomicU32::new(0),
        psci_idle_param: AtomicU32::new(0),
        psci_suspend_param: AtomicU32::new(0),
        prev_sleep: AtomicU64::new(0),
        last_itime: AtomicU64::new(0),
        opp_table: SyncLink::new(),
        opp_idx: AtomicI32::new(0),
        opp_max: AtomicI32::new(0),
        supply: AtomicU32::new(0),
        dev: OnceStatic::new(),
    };
}

impl Cpu {
    /// `ci->ci_flags`.
    fn flags(&self) -> u32 {
        self.flags.load(Ordering::Acquire)
    }

    /// `atomic_setbits_int(&ci->ci_flags, bits)`.
    fn set_flags(&self, bits: u32) {
        self.flags.fetch_or(bits, Ordering::AcqRel);
    }

    /// `ci->ci_flush_bp = f`.
    fn set_flush_bp(&self, f: FlushBp) {
        self.flush_bp.store(f as u8, Ordering::Relaxed);
    }

    /// `ci->ci_flush_bp`.
    fn flush_bp(&self) -> FlushBp {
        FlushBp::of(self.flush_bp.load(Ordering::Relaxed))
    }
}

/// Where an application processor's `struct cpu_info` comes from: `bsd`'s `malloc` and its
/// `cpu_info[]` until N9.12 (scaffolding, docs/SCAFFOLDING.md).
pub trait CpuInfos: 'static {
    /// `cpu_attach`'s `ci = malloc(sizeof(*ci), M_DEVBUF, M_WAITOK | M_ZERO)`,
    /// `cpu_info[unit] = ci`, and its link at `cpu_info_list`'s tail (`cpu.c:1645-1651`): the
    /// `struct cpu_info` of the application processor `unit`, which lives for ever, as its
    /// core ([`CpuCore`], the head the runtime reaches).
    fn cpu_info_alloc(unit: usize) -> &'static CpuCore;
}

/// `cpu_ca` with `cpu_cd`'s constants, over the glue `G` of the threads the CPUs run and the
/// `struct cpu_info`s `C` (scaffolding, docs/SCAFFOLDING.md): `bsd`'s `conf/ioconf.rs` holds
/// its one `Typed<CpuDriver<..>>`, which both `cpu` rows name (`Cfdata::native`).
pub struct CpuDriver<G, C>(PhantomData<fn() -> (G, C)>);

/// The device's softc: the state is the CPU's record's.
pub struct CpuDev;

/// One line of ID register features: `sep` before a new feature, nothing before a `+`
/// refinement, as the C's `printf("%sNAME", sep); sep = ",";` pairs do.
struct FeatureLine<'a> {
    w: &'a mut dyn Write,
    sep: &'static str,
}

impl FeatureLine<'_> {
    /// A new feature `name` when `cond`; returns `cond`.
    fn feat(&mut self, cond: bool, name: &str) -> bool {
        if cond {
            kprintf!(self.w, "{}{}", self.sep, name);
            self.sep = ",";
        }
        cond
    }

    /// A refinement of the previous feature (`"+NAME"`) when `cond`.
    fn plus(&mut self, cond: bool, name: &str) {
        if cond {
            kprintf!(self.w, "{}", name);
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

/// `cpu_info[]`'s members `cpu.c` owns, by CPU number.
static CPUS: PerCpu<Cpu> = PerCpu::new();

/// `cpu_cd`'s `cd_devs`.
static CPU_UNITS: UnitTable = UnitTable::new();

/// `cpu_node`: the CPU node whose `clocks` `cpu_clockspeed` reads.
pub static CPU_NODE: AtomicI32 = AtomicI32::new(0);

/// `cpu_id_aa64isar0`, `isar1`, `isar2`, `pfr0` and `pfr1`: the userland view of the ID
/// registers ([`cpu_identify_cleanup`]), which the kernel's trap code answers a program's
/// `mrs` with (`kernel::trap::id_value`).
pub use crate::trap::{
    CPU_ID_AA64ISAR0, CPU_ID_AA64ISAR1, CPU_ID_AA64ISAR2, CPU_ID_AA64PFR0, CPU_ID_AA64PFR1,
};
/// `cpu_id_aa64mmfr0`.
pub static CPU_ID_AA64MMFR0: AtomicU64 = AtomicU64::new(0);
/// `cpu_id_aa64mmfr1`.
pub static CPU_ID_AA64MMFR1: AtomicU64 = AtomicU64::new(0);
/// `cpu_id_aa64mmfr2`.
pub static CPU_ID_AA64MMFR2: AtomicU64 = AtomicU64::new(0);
/// `cpu_id_aa64zfr0`.
pub static CPU_ID_AA64ZFR0: AtomicU64 = AtomicU64::new(0);

/// `arm64_has_lse`: the LSE atomics.
pub static ARM64_HAS_LSE: AtomicI32 = AtomicI32::new(0);
/// `arm64_has_rng`: `RNDR`.
pub static ARM64_HAS_RNG: AtomicI32 = AtomicI32::new(0);
/// `arm64_has_aes` (`CRYPTO`).
pub static ARM64_HAS_AES: AtomicI32 = AtomicI32::new(0);

/// `cpu_rng_to`: feeds `RNDR` into the entropy pool every second.
static CPU_RNG_TO: Timeout = Timeout::new(cpu_rng_to, core::ptr::null_mut());

/// `cpu_opp_task`: applies a new performance level from process context.
static CPU_OPP_TASK: Task = Task::new(cpu_opp_dotask, core::ptr::null_mut());

/// `opp_tables`: the first table (`LIST_FIRST`), each linking the next.
static OPP_TABLES: SyncLink<OppTable> = SyncLink::new();

/// The boot CPU's kernel stack (`ci_el1_stkend`'s pages), kept for good as the C's.
static BOOT_KSTACK: OnceStatic<KmBuf> = OnceStatic::new();

/// `cpu_suspended`: drivers clear it to wake a suspended machine.
pub static CPU_SUSPENDED: AtomicI32 = AtomicI32::new(0);
/// `cpu_suspend_cycle_fcn` (`SUSPEND`): how a halted or suspended CPU waits, when a driver
/// set one (`cpu_wfi` otherwise).
static CPU_SUSPEND_CYCLE_FCN: OnceStatic<fn()> = OnceStatic::new();
/// `cpu_idle_cycle_fcn`, an [`IdleCycle`].
static CPU_IDLE_CYCLE_FCN: AtomicU8 = AtomicU8::new(IdleCycle::Wfi as u8);

/// `cpu_cores_none[]`.
static CPU_CORES_NONE: [CpuCores; 0] = [];

/// `cpu_cores_arm[]`.
static CPU_CORES_ARM: [CpuCores; 44] = [
    CpuCores {
        id: C1_NANO,
        name: "C1-Nano",
    },
    CpuCores {
        id: C1_PREMIUM,
        name: "C1-Premium",
    },
    CpuCores {
        id: C1_PRO,
        name: "C1-Pro",
    },
    CpuCores {
        id: C1_ULTRA,
        name: "C1-Ultra",
    },
    CpuCores {
        id: C2_ULTRA,
        name: "C2-Ultra",
    },
    CpuCores {
        id: CORTEX_A34,
        name: "Cortex-A34",
    },
    CpuCores {
        id: CORTEX_A35,
        name: "Cortex-A35",
    },
    CpuCores {
        id: CORTEX_A53,
        name: "Cortex-A53",
    },
    CpuCores {
        id: CORTEX_A55,
        name: "Cortex-A55",
    },
    CpuCores {
        id: CORTEX_A57,
        name: "Cortex-A57",
    },
    CpuCores {
        id: CORTEX_A65,
        name: "Cortex-A65",
    },
    CpuCores {
        id: CORTEX_A65AE,
        name: "Cortex-A65AE",
    },
    CpuCores {
        id: CORTEX_A72,
        name: "Cortex-A72",
    },
    CpuCores {
        id: CORTEX_A73,
        name: "Cortex-A73",
    },
    CpuCores {
        id: CORTEX_A75,
        name: "Cortex-A75",
    },
    CpuCores {
        id: CORTEX_A76,
        name: "Cortex-A76",
    },
    CpuCores {
        id: CORTEX_A76AE,
        name: "Cortex-A76AE",
    },
    CpuCores {
        id: CORTEX_A77,
        name: "Cortex-A77",
    },
    CpuCores {
        id: CORTEX_A78,
        name: "Cortex-A78",
    },
    CpuCores {
        id: CORTEX_A78AE,
        name: "Cortex-A78AE",
    },
    CpuCores {
        id: CORTEX_A78C,
        name: "Cortex-A78C",
    },
    CpuCores {
        id: CORTEX_A320,
        name: "Cortex-A320",
    },
    CpuCores {
        id: CORTEX_A510,
        name: "Cortex-A510",
    },
    CpuCores {
        id: CORTEX_A520,
        name: "Cortex-A520",
    },
    CpuCores {
        id: CORTEX_A520AE,
        name: "Cortex-A520AE",
    },
    CpuCores {
        id: CORTEX_A710,
        name: "Cortex-A710",
    },
    CpuCores {
        id: CORTEX_A715,
        name: "Cortex-A715",
    },
    CpuCores {
        id: CORTEX_A720,
        name: "Cortex-A720",
    },
    CpuCores {
        id: CORTEX_A720AE,
        name: "Cortex-A720AE",
    },
    CpuCores {
        id: CORTEX_A725,
        name: "Cortex-A725",
    },
    CpuCores {
        id: CORTEX_X1,
        name: "Cortex-X1",
    },
    CpuCores {
        id: CORTEX_X1C,
        name: "Cortex-X1C",
    },
    CpuCores {
        id: CORTEX_X2,
        name: "Cortex-X2",
    },
    CpuCores {
        id: CORTEX_X3,
        name: "Cortex-X3",
    },
    CpuCores {
        id: CORTEX_X4,
        name: "Cortex-X4",
    },
    CpuCores {
        id: CORTEX_X925,
        name: "Cortex-X925",
    },
    CpuCores {
        id: NEOVERSE_E1,
        name: "Neoverse E1",
    },
    CpuCores {
        id: NEOVERSE_N1,
        name: "Neoverse N1",
    },
    CpuCores {
        id: NEOVERSE_N2,
        name: "Neoverse N2",
    },
    CpuCores {
        id: NEOVERSE_N3,
        name: "Neoverse N3",
    },
    CpuCores {
        id: NEOVERSE_V1,
        name: "Neoverse V1",
    },
    CpuCores {
        id: NEOVERSE_V2,
        name: "Neoverse V2",
    },
    CpuCores {
        id: NEOVERSE_V3,
        name: "Neoverse V3",
    },
    CpuCores {
        id: NEOVERSE_V3AE,
        name: "Neoverse V3AE",
    },
];

/// `cpu_cores_cavium[]`.
static CPU_CORES_CAVIUM: [CpuCores; 4] = [
    CpuCores {
        id: THUNDERX_T88,
        name: "ThunderX T88",
    },
    CpuCores {
        id: THUNDERX_T81,
        name: "ThunderX T81",
    },
    CpuCores {
        id: THUNDERX_T83,
        name: "ThunderX T83",
    },
    CpuCores {
        id: THUNDERX2_T99,
        name: "ThunderX2 T99",
    },
];

/// `cpu_cores_nvidia[]`.
static CPU_CORES_NVIDIA: [CpuCores; 1] = [CpuCores {
    id: OLYMPUS,
    name: "Olympus",
}];

/// `cpu_cores_amcc[]`.
static CPU_CORES_AMCC: [CpuCores; 1] = [CpuCores {
    id: X_GENE,
    name: "X-Gene",
}];

/// `cpu_cores_qcom[]`.
static CPU_CORES_QCOM: [CpuCores; 4] = [
    CpuCores {
        id: KRYO400_GOLD,
        name: "Kryo 400 Gold",
    },
    CpuCores {
        id: KRYO400_SILVER,
        name: "Kryo 400 Silver",
    },
    CpuCores {
        id: ORYON,
        name: "Oryon",
    },
    CpuCores {
        id: ORYON_V3,
        name: "Oryon V3",
    },
];

/// `cpu_cores_apple[]`.
static CPU_CORES_APPLE: [CpuCores; 12] = [
    CpuCores {
        id: ICESTORM,
        name: "Icestorm",
    },
    CpuCores {
        id: FIRESTORM,
        name: "Firestorm",
    },
    CpuCores {
        id: ICESTORM_PRO,
        name: "Icestorm Pro",
    },
    CpuCores {
        id: FIRESTORM_PRO,
        name: "Firestorm Pro",
    },
    CpuCores {
        id: ICESTORM_MAX,
        name: "Icestorm Max",
    },
    CpuCores {
        id: FIRESTORM_MAX,
        name: "Firestorm Max",
    },
    CpuCores {
        id: BLIZZARD,
        name: "Blizzard",
    },
    CpuCores {
        id: AVALANCHE,
        name: "Avalanche",
    },
    CpuCores {
        id: BLIZZARD_PRO,
        name: "Blizzard Pro",
    },
    CpuCores {
        id: AVALANCHE_PRO,
        name: "Avalanche Pro",
    },
    CpuCores {
        id: BLIZZARD_MAX,
        name: "Blizzard Max",
    },
    CpuCores {
        id: AVALANCHE_MAX,
        name: "Avalanche Max",
    },
];

/// `cpu_cores_ampere[]`.
static CPU_CORES_AMPERE: [CpuCores; 2] = [
    CpuCores {
        id: AMPERE1_AC03,
        name: "AmpereOne AC03",
    },
    CpuCores {
        id: AMPERE1_AC04,
        name: "AmpereOne AC04",
    },
];

/// `cpu_cores_microsoft[]`.
static CPU_CORES_MICROSOFT: [CpuCores; 1] = [CpuCores {
    id: NEOVERSE_N2,
    name: "Azure Cobalt 100",
}];

/// `cpu_implementers[]`: arm cores makers.
pub static CPU_IMPLEMENTERS: [Implementers; 8] = [
    Implementers {
        id: CPU_IMPL_ARM,
        name: "ARM",
        corelist: &CPU_CORES_ARM,
    },
    Implementers {
        id: CPU_IMPL_CAVIUM,
        name: "Cavium",
        corelist: &CPU_CORES_CAVIUM,
    },
    Implementers {
        id: CPU_IMPL_NVIDIA,
        name: "NVIDIA",
        corelist: &CPU_CORES_NVIDIA,
    },
    Implementers {
        id: CPU_IMPL_AMCC,
        name: "Applied Micro",
        corelist: &CPU_CORES_AMCC,
    },
    Implementers {
        id: CPU_IMPL_QCOM,
        name: "Qualcomm",
        corelist: &CPU_CORES_QCOM,
    },
    Implementers {
        id: CPU_IMPL_APPLE,
        name: "Apple",
        corelist: &CPU_CORES_APPLE,
    },
    Implementers {
        id: CPU_IMPL_AMPERE,
        name: "Ampere",
        corelist: &CPU_CORES_AMPERE,
    },
    Implementers {
        id: CPU_IMPL_MICROSOFT,
        name: "Microsoft",
        corelist: &CPU_CORES_MICROSOFT,
    },
];

/// A C string in a buffer, up to its first NUL.
fn cstr(s: &[u8]) -> &[u8] {
    &s[..s.iter().position(|&c| c == 0).unwrap_or(s.len())]
}

/// CPU `n`'s record (a number past `MAXCPUS` is a broken caller: `panic(9)`).
fn cpu(n: usize) -> &'static Cpu {
    match CPUS.cpu(n) {
        Some(c) => c,
        None => kpanic(format_args!("cpu{n}: past MAXCPUS")),
    }
}

/// The running CPU's number.
fn me() -> usize {
    hal::cpu::cpu_number()
}

/// `cpu_rng`: two 32-bit samples of `RNDR` into the entropy pool, again in a second when
/// `rearm` (the timeout's call).
pub fn cpu_rng(rearm: bool) {
    if let Some(rndr) = ident::rndr(true).or_else(|| ident::rndr(false)) {
        hal::random::enqueue_randomness((rndr & 0xffff_ffff) as u32);
        hal::random::enqueue_randomness((rndr >> 32) as u32);
    }

    if rearm {
        let _ = hal::ds::pin::pin_static(&CPU_RNG_TO).add_msec(1000);
    }
}

/// `cpu_rng_to`'s function: [`cpu_rng`], re-armed.
fn cpu_rng_to(_arg: *mut core::ffi::c_void) {
    cpu_rng(true);
}

/// `cpu_mitigate_spectre_v2`: enable mitigation for Spectre-V2 branch target injection
/// vulnerabilities (CVE-2017-5715), for the CPU whose record is `c` and registers `id`.
pub fn cpu_mitigate_spectre_v2(c: &Cpu, id: &IdRegs) {
    // By default we let the firmware decide what mitigation is necessary.
    c.set_flush_bp(FlushBp::Firmware);

    // Some specific CPUs are known not to be vulnerable.
    match (cpu_impl(id.midr), cpu_part(id.midr)) {
        (CPU_IMPL_ARM, CORTEX_A35 | CORTEX_A53 | CORTEX_A55) | (CPU_IMPL_QCOM, KRYO400_SILVER) => {
            // Not vulnerable.
            c.set_flush_bp(FlushBp::Noop);
        }
        _ => {}
    }

    // The architecture has been updated to explicitly tell us if we're not vulnerable to
    // Spectre-V2.
    if id.pfr0 & ID_AA64PFR0_CSV2_MASK >= ID_AA64PFR0_CSV2_IMPL {
        c.set_flush_bp(FlushBp::Noop);
    }
}

/// `cpu_mitigate_spectre_bhb`'s choice for the CPU whose registers are `id`: the
/// trampoline table (`ci_trampoline_vectors`); `flush_bp` is set to the no-op when the
/// firmware's workaround is taken.
fn spectre_bhb_choice(c: &Cpu, id: &IdRegs) -> BhbMitigation {
    spectre_bhb_choice_with(c, id, || smccc_needs_arch_workaround_3() != 0, psci_method)
}

/// [`spectre_bhb_choice`] with the firmware's answers given: whether it needs
/// `SMCCC_ARCH_WORKAROUND_3` (asked only when no loop was chosen, as the C) and psci(4)'s
/// method.
fn spectre_bhb_choice_with(
    c: &Cpu,
    id: &IdRegs,
    needs_workaround_3: impl FnOnce() -> bool,
    method: impl Fn() -> i32,
) -> BhbMitigation {
    let mut m = BhbMitigation::None;

    // If we know the CPU, we can add a branchy loop that cleans the BHB.
    match (cpu_impl(id.midr), cpu_part(id.midr)) {
        (CPU_IMPL_ARM, CORTEX_A57 | CORTEX_A72) => m = BhbMitigation::Loop8,
        (CPU_IMPL_ARM, CORTEX_A76 | CORTEX_A76AE | CORTEX_A77 | NEOVERSE_N1) => {
            m = BhbMitigation::Loop24;
        }
        (
            CPU_IMPL_ARM,
            CORTEX_A78 | CORTEX_A78AE | CORTEX_A78C | CORTEX_X1 | CORTEX_X1C | CORTEX_X2
            | CORTEX_A710 | NEOVERSE_N2 | NEOVERSE_V1,
        ) => m = BhbMitigation::Loop32,
        (
            CPU_IMPL_ARM,
            CORTEX_X3 | CORTEX_X4 | CORTEX_X925 | NEOVERSE_V2 | NEOVERSE_V3 | NEOVERSE_V3AE,
        ) => m = BhbMitigation::Loop132,
        (CPU_IMPL_AMPERE, AMPERE1_AC03) => m = BhbMitigation::Loop11,
        _ => {}
    }

    // If we're not using a loop, let firmware decide. This also covers the original
    // Spectre-V2 in addition to Spectre-BHB.
    if NPSCI > 0 && m == BhbMitigation::None && needs_workaround_3() {
        c.set_flush_bp(FlushBp::Noop);
        if method() == PSCI_METHOD_HVC {
            m = BhbMitigation::PsciHvc;
        }
        if method() == PSCI_METHOD_SMC {
            m = BhbMitigation::PsciSmc;
        }
    }

    // Prefer CLRBHB to mitigate Spectre-BHB.
    if id.isar2 & ID_AA64ISAR2_CLRBHB_MASK >= ID_AA64ISAR2_CLRBHB_IMPL {
        m = BhbMitigation::Clrbhb;
    }

    // ECBHB tells us Spectre-BHB is mitigated.
    if id.mmfr1 & ID_AA64MMFR1_ECBHB_MASK >= ID_AA64MMFR1_ECBHB_IMPL {
        m = BhbMitigation::None;
    }

    // The architecture has been updated to explicitly tell us if we're not vulnerable to
    // Spectre-BHB.
    if id.pfr0 & ID_AA64PFR0_CSV2_MASK >= ID_AA64PFR0_CSV2_HCXT {
        m = BhbMitigation::None;
    }
    m
}

/// `cpu_mitigate_spectre_bhb`: enable mitigation for Spectre-BHB branch history injection
/// vulnerabilities (CVE-2022-23960): the table the returns to user mode of `core`'s CPU
/// install (`hal`'s `trampoline.S`).
pub fn cpu_mitigate_spectre_bhb(core: &CpuCore, c: &Cpu, id: &IdRegs) {
    ident::set_bhb_mitigation(core, spectre_bhb_choice(c, id));
}

/// `cpu_mitigate_spectre_v4`'s decision: whether the firmware's workaround is to be
/// enabled for the CPU whose registers are `id`.
fn spectre_v4_needs_firmware(id: &IdRegs) -> bool {
    match (cpu_impl(id.midr), cpu_part(id.midr)) {
        // Not vulnerable.
        (CPU_IMPL_ARM, CORTEX_A35 | CORTEX_A53 | CORTEX_A55) | (CPU_IMPL_QCOM, KRYO400_SILVER) => {
            false
        }
        // SSBS tells us Spectre-V4 is mitigated.
        _ => id.pfr1 & ID_AA64PFR1_SSBS_MASK < ID_AA64PFR1_SSBS_PSTATE,
    }
}

/// `cpu_mitigate_spectre_v4`: enable mitigation for Spectre-V4 speculative store bypass
/// vulnerabilities (CVE-2018-3639).
pub fn cpu_mitigate_spectre_v4(id: &IdRegs) {
    if spectre_v4_needs_firmware(id) {
        // Enable firmware workaround if required.
        smccc_enable_arch_workaround_2();
    }
}

/// `cpu_mitigate_cve_2025_10263`: enable mitigation for TLB invalidation vulnerabilities
/// (CVE-2025-10263). The list and the effect are `hal`'s, which reads the running CPU's
/// `MIDR_EL1` itself (`cpu_identify` runs on the CPU it identifies).
pub fn cpu_mitigate_cve_2025_10263() {
    ident::settle_tlbi_repeat();
}

/// `(sets, ways, line)` of a `CCSIDR_EL1` value, in the 64-bit format when `ccidx`.
fn cache_geometry(ccsidr: u64, ccidx: bool) -> (u32, u32, u32) {
    if ccidx {
        (
            ccsidr_ccidx_sets(ccsidr),
            ccsidr_ccidx_ways(ccsidr),
            ccsidr_ccidx_line_size(ccsidr),
        )
    } else {
        (
            ccsidr_sets(ccsidr),
            ccsidr_ways(ccsidr),
            ccsidr_line_size(ccsidr),
        )
    }
}

/// The nine ID registers `cpu_identify` compares with the previous CPU's.
const fn id_regs(id: &IdRegs) -> [u64; 9] {
    [
        id.isar0, id.isar1, id.isar2, id.mmfr0, id.mmfr1, id.mmfr2, id.pfr0, id.pfr1, id.zfr0,
    ]
}

/// `prev_id_aa64*`: the previous CPU's ID registers (CPUs identify one at a time).
static PREV_ID: [AtomicU64; 9] = [const { AtomicU64::new(0) }; 9];

/// `cpu_identify(ci)` on the running CPU, whose number is `n`: prints the core, its caches
/// and (when they differ from the previous CPU's) the features of its ID registers into
/// `w`; picks the mitigations; the boot CPU's model becomes `hw.model`.
pub fn cpu_identify(w: &mut dyn Write, n: usize) {
    let core = hal::cpu::curcpu();
    let c = cpu(n);
    let id = ident::read();
    let xname = CpuName(n);

    let midr = id.midr;
    let impl_ = cpu_impl(midr);
    let part = cpu_part(midr);
    // The core's copy, which the kernel's agintc(4) reads (its ITS's Oryon test, N7.2a3).
    core.set_midr(midr);

    let implementer = CPU_IMPLEMENTERS.iter().find(|i| i.id == impl_);
    let impl_name = implementer.map(|i| i.name);
    let coreselecter: &[CpuCores] = implementer.map_or(&CPU_CORES_NONE, |i| i.corelist);
    let part_name = coreselecter.iter().find(|c| c.id == part).map(|c| c.name);

    let primary = c.flags.load(Ordering::Relaxed) & CPUF_PRIMARY != 0;
    if let (Some(impl_name), Some(part_name)) = (impl_name, part_name) {
        kprintf!(
            w,
            " {} {} r{}p{}",
            impl_name,
            part_name,
            cpu_var(midr),
            cpu_rev(midr)
        );

        if primary {
            let mut model = ModelBuf::new();
            kprintf!(
                model,
                "{} {} r{}p{}",
                impl_name,
                part_name,
                cpu_var(midr),
                cpu_rev(midr)
            );
            set_cpu_model(model.as_bytes());
        }
    } else {
        kprintf!(w, " Unknown, MIDR 0x{:x}", midr);

        if primary {
            set_cpu_model(b"Unknown");
        }
    }

    // Print cache information.

    let mut il1p_name = match id.ctr & CTR_IL1P_MASK {
        CTR_IL1P_AIVIVT => "AIVIVT ",
        CTR_IL1P_VIPT => "VIPT ",
        CTR_IL1P_PIPT => "PIPT ",
        // `const char *il1p_name = NULL`, printed by `%s` (the kernel's printf writes
        // "(null)").
        _ => "(null)",
    };

    let mut clidr = id.clidr;
    let ccidx = id.mmfr2 & ID_AA64MMFR2_CCIDX_MASK == ID_AA64MMFR2_CCIDX_IMPL;
    if id.mmfr2 & ID_AA64MMFR2_CCIDX_MASK > ID_AA64MMFR2_CCIDX_IMPL {
        // Reserved value. Don't print cache information.
        clidr = 0;
    }
    for i in 0..7u32 {
        if clidr & CLIDR_CTYPE_MASK == 0 {
            break;
        }
        kprintf!(w, "\n{}:", xname);
        let mut sep = "";
        if clidr & CLIDR_CTYPE_INSN != 0 {
            let (sets, ways, line) = cache_geometry(ident::read_ccsidr(i, true), ccidx);
            kprintf!(
                w,
                "{} {}KB {}b/line {}-way L{} {}I-cache",
                sep,
                (sets * ways * line) / 1024,
                line,
                ways,
                i + 1,
                il1p_name
            );
            il1p_name = "";
            sep = ",";
        }
        if clidr & CLIDR_CTYPE_DATA != 0 {
            let (sets, ways, line) = cache_geometry(ident::read_ccsidr(i, false), ccidx);
            kprintf!(
                w,
                "{} {}KB {}b/line {}-way L{} D-cache",
                sep,
                (sets * ways * line) / 1024,
                line,
                ways,
                i + 1
            );
            sep = ",";
        }
        if clidr & CLIDR_CTYPE_UNIFIED != 0 {
            let (sets, ways, line) = cache_geometry(ident::read_ccsidr(i, false), ccidx);
            kprintf!(
                w,
                "{} {}KB {}b/line {}-way L{} cache",
                sep,
                (sets * ways * line) / 1024,
                line,
                ways,
                i + 1
            );
        }
        clidr >>= 3;
    }

    cpu_mitigate_spectre_v2(c, &id);
    cpu_mitigate_spectre_bhb(core, c, &id);
    cpu_mitigate_spectre_v4(&id);
    cpu_mitigate_cve_2025_10263();

    // Apple CPUs provide detailed information for SError: `hal`'s SError entry tests the
    // running CPU's implementer itself (the C's `ci_serror = cpu_serror_apple`).

    // Skip printing CPU features if they are identical to the previous CPU.
    let regs = id_regs(&id);
    if regs
        .iter()
        .zip(PREV_ID.iter())
        .all(|(r, p)| *r == p.load(Ordering::Relaxed))
    {
        return;
    }

    // Print CPU features encoded in the ID registers.

    let mut mismatch = |cur: u64, saved: &AtomicU64, name: &str| {
        if cur != saved.load(Ordering::Relaxed) {
            kprintf!(w, "\n{}: mismatched {}", xname, name);
        }
    };
    mismatch(regs[0], &CPU_ID_AA64ISAR0, "ID_AA64ISAR0_EL1");
    mismatch(regs[1], &CPU_ID_AA64ISAR1, "ID_AA64ISAR1_EL1");
    mismatch(regs[2], &CPU_ID_AA64ISAR2, "ID_AA64ISAR2_EL1");
    mismatch(regs[3], &CPU_ID_AA64MMFR0, "ID_AA64MMFR0_EL1");
    // Allow SpecSEI to be different.
    mismatch(
        regs[4] & !ID_AA64MMFR1_SPECSEI_MASK,
        &CPU_ID_AA64MMFR1,
        "ID_AA64MMFR1_EL1",
    );
    mismatch(regs[5], &CPU_ID_AA64MMFR2, "ID_AA64MMFR2_EL1");
    // Allow CSV2/CVS3 to be different. Ignore 32-bit support in all exception levels.
    mismatch(
        regs[6]
            & !(ID_AA64PFR0_CSV2_MASK
                | ID_AA64PFR0_CSV3_MASK
                | ID_AA64PFR0_EL0_MASK
                | ID_AA64PFR0_EL1_MASK
                | ID_AA64PFR0_EL2_MASK
                | ID_AA64PFR0_EL3_MASK),
        &CPU_ID_AA64PFR0,
        "ID_AA64PFR0_EL1",
    );
    mismatch(regs[7], &CPU_ID_AA64PFR1, "ID_AA64PFR1_EL1");

    kprintf!(w, "\n{}: ", xname);

    let mut p = FeatureLine { w, sep: "" };

    // ID_AA64ISAR0
    let id = regs[0];
    let f = |mask: u64| id & mask;

    if p.feat(f(ID_AA64ISAR0_RNDR_MASK) >= ID_AA64ISAR0_RNDR_IMPL, "RNDR") {
        ARM64_HAS_RNG.store(1, Ordering::Relaxed);
    }
    p.feat(f(ID_AA64ISAR0_TLB_MASK) >= ID_AA64ISAR0_TLB_IOS, "TLBIOS");
    p.plus(
        f(ID_AA64ISAR0_TLB_MASK) >= ID_AA64ISAR0_TLB_IRANGE,
        "+IRANGE",
    );
    p.feat(f(ID_AA64ISAR0_TS_MASK) >= ID_AA64ISAR0_TS_BASE, "TS");
    p.plus(f(ID_AA64ISAR0_TS_MASK) >= ID_AA64ISAR0_TS_AXFLAG, "+AXFLAG");
    p.feat(f(ID_AA64ISAR0_FHM_MASK) >= ID_AA64ISAR0_FHM_IMPL, "FHM");
    p.feat(f(ID_AA64ISAR0_DP_MASK) >= ID_AA64ISAR0_DP_IMPL, "DP");
    p.feat(f(ID_AA64ISAR0_SM4_MASK) >= ID_AA64ISAR0_SM4_IMPL, "SM4");
    p.feat(f(ID_AA64ISAR0_SM3_MASK) >= ID_AA64ISAR0_SM3_IMPL, "SM3");
    p.feat(f(ID_AA64ISAR0_SHA3_MASK) >= ID_AA64ISAR0_SHA3_IMPL, "SHA3");
    p.feat(f(ID_AA64ISAR0_RDM_MASK) >= ID_AA64ISAR0_RDM_IMPL, "RDM");
    if p.feat(
        f(ID_AA64ISAR0_ATOMIC_MASK) >= ID_AA64ISAR0_ATOMIC_IMPL,
        "Atomic",
    ) {
        ARM64_HAS_LSE.store(1, Ordering::Relaxed);
    }
    p.feat(
        f(ID_AA64ISAR0_CRC32_MASK) >= ID_AA64ISAR0_CRC32_BASE,
        "CRC32",
    );
    p.feat(f(ID_AA64ISAR0_SHA2_MASK) >= ID_AA64ISAR0_SHA2_BASE, "SHA2");
    p.plus(
        f(ID_AA64ISAR0_SHA2_MASK) >= ID_AA64ISAR0_SHA2_512,
        "+SHA512",
    );
    p.feat(f(ID_AA64ISAR0_SHA1_MASK) >= ID_AA64ISAR0_SHA1_BASE, "SHA1");
    if p.feat(f(ID_AA64ISAR0_AES_MASK) >= ID_AA64ISAR0_AES_BASE, "AES") {
        // CRYPTO
        ARM64_HAS_AES.store(1, Ordering::Relaxed);
    }
    p.plus(f(ID_AA64ISAR0_AES_MASK) >= ID_AA64ISAR0_AES_PMULL, "+PMULL");

    // ID_AA64ISAR1
    let id = regs[1];
    let f = |mask: u64| id & mask;

    p.feat(f(ID_AA64ISAR1_LS64_MASK) >= ID_AA64ISAR1_LS64_BASE, "LS64");
    p.plus(f(ID_AA64ISAR1_LS64_MASK) >= ID_AA64ISAR1_LS64_V, "+V");
    p.plus(
        f(ID_AA64ISAR1_LS64_MASK) >= ID_AA64ISAR1_LS64_ACCDATA,
        "+ACCDATA",
    );
    p.feat(f(ID_AA64ISAR1_XS_MASK) >= ID_AA64ISAR1_XS_IMPL, "XS");
    p.feat(f(ID_AA64ISAR1_I8MM_MASK) >= ID_AA64ISAR1_I8MM_IMPL, "I8MM");
    p.feat(f(ID_AA64ISAR1_DGH_MASK) >= ID_AA64ISAR1_DGH_IMPL, "DGH");
    p.feat(f(ID_AA64ISAR1_BF16_MASK) >= ID_AA64ISAR1_BF16_BASE, "BF16");
    p.plus(f(ID_AA64ISAR1_BF16_MASK) >= ID_AA64ISAR1_BF16_EBF, "+EBF");
    p.feat(
        f(ID_AA64ISAR1_SPECRES_MASK) >= ID_AA64ISAR1_SPECRES_IMPL,
        "SPECRES",
    );
    p.feat(f(ID_AA64ISAR1_SB_MASK) >= ID_AA64ISAR1_SB_IMPL, "SB");
    p.feat(
        f(ID_AA64ISAR1_FRINTTS_MASK) >= ID_AA64ISAR1_FRINTTS_IMPL,
        "FRINTTS",
    );
    p.feat(f(ID_AA64ISAR1_GPI_MASK) >= ID_AA64ISAR1_GPI_IMPL, "GPI");
    p.feat(f(ID_AA64ISAR1_GPA_MASK) >= ID_AA64ISAR1_GPA_IMPL, "GPA");
    p.feat(
        f(ID_AA64ISAR1_LRCPC_MASK) >= ID_AA64ISAR1_LRCPC_BASE,
        "LRCPC",
    );
    p.plus(
        f(ID_AA64ISAR1_LRCPC_MASK) >= ID_AA64ISAR1_LRCPC_LDAPUR,
        "+LDAPUR",
    );
    p.feat(f(ID_AA64ISAR1_FCMA_MASK) >= ID_AA64ISAR1_FCMA_IMPL, "FCMA");
    p.feat(
        f(ID_AA64ISAR1_JSCVT_MASK) >= ID_AA64ISAR1_JSCVT_IMPL,
        "JSCVT",
    );
    pac_features(
        &mut p,
        "API",
        f(ID_AA64ISAR1_API_MASK),
        [
            ID_AA64ISAR1_API_PAC,
            ID_AA64ISAR1_API_EPAC,
            ID_AA64ISAR1_API_EPAC2,
            ID_AA64ISAR1_API_FPAC,
            ID_AA64ISAR1_API_FPAC_COMBINED,
        ],
    );
    pac_features(
        &mut p,
        "APA",
        f(ID_AA64ISAR1_APA_MASK),
        [
            ID_AA64ISAR1_APA_PAC,
            ID_AA64ISAR1_APA_EPAC,
            ID_AA64ISAR1_APA_EPAC2,
            ID_AA64ISAR1_APA_FPAC,
            ID_AA64ISAR1_APA_FPAC_COMBINED,
        ],
    );
    p.feat(f(ID_AA64ISAR1_DPB_MASK) >= ID_AA64ISAR1_DPB_IMPL, "DPB");
    p.plus(
        f(ID_AA64ISAR1_DPB_MASK) >= ID_AA64ISAR1_DPB_DCCVADP,
        "+DCCVADP",
    );

    // ID_AA64ISAR2
    let id = regs[2];
    let f = |mask: u64| id & mask;

    p.feat(f(ID_AA64ISAR2_CSSC_MASK) >= ID_AA64ISAR2_CSSC_IMPL, "CSSC");
    p.feat(
        f(ID_AA64ISAR2_RPRFM_MASK) >= ID_AA64ISAR2_RPRFM_IMPL,
        "RPRFM",
    );
    p.feat(
        f(ID_AA64ISAR2_CLRBHB_MASK) >= ID_AA64ISAR2_CLRBHB_IMPL,
        "CLRBHB",
    );
    p.feat(f(ID_AA64ISAR2_BC_MASK) >= ID_AA64ISAR2_BC_IMPL, "BC");
    p.feat(f(ID_AA64ISAR2_MOPS_MASK) >= ID_AA64ISAR2_MOPS_IMPL, "MOPS");
    p.feat(f(ID_AA64ISAR2_GPA3_MASK) >= ID_AA64ISAR2_GPA3_IMPL, "GPA3");
    pac_features(
        &mut p,
        "APA3",
        f(ID_AA64ISAR2_APA3_MASK),
        [
            ID_AA64ISAR2_APA3_PAC,
            ID_AA64ISAR2_APA3_EPAC,
            ID_AA64ISAR2_APA3_EPAC2,
            ID_AA64ISAR2_APA3_FPAC,
            ID_AA64ISAR2_APA3_FPAC_COMBINED,
        ],
    );
    p.feat(
        f(ID_AA64ISAR2_RPRES_MASK) >= ID_AA64ISAR2_RPRES_IMPL,
        "RPRES",
    );
    p.feat(f(ID_AA64ISAR2_WFXT_MASK) >= ID_AA64ISAR2_WFXT_IMPL, "WFXT");

    // ID_AA64MMFR0
    //
    // We only print ASIDBits for now.
    let id = regs[3];
    let f = |mask: u64| id & mask;

    p.feat(f(ID_AA64MMFR0_ECV_MASK) >= ID_AA64MMFR0_ECV_IMPL, "ECV");
    p.plus(
        f(ID_AA64MMFR0_ECV_MASK) >= ID_AA64MMFR0_ECV_CNTHCTL,
        "+CNTHCTL",
    );
    p.feat(
        f(ID_AA64MMFR0_ASID_BITS_MASK) == ID_AA64MMFR0_ASID_BITS_16,
        "ASID16",
    );

    // ID_AA64MMFR1
    //
    // We omit printing most virtualization related fields for now.
    let id = regs[4];
    let f = |mask: u64| id & mask;

    p.feat(f(ID_AA64MMFR1_AFP_MASK) >= ID_AA64MMFR1_AFP_IMPL, "AFP");
    p.feat(
        f(ID_AA64MMFR1_SPECSEI_MASK) >= ID_AA64MMFR1_SPECSEI_IMPL,
        "SpecSEI",
    );
    p.feat(f(ID_AA64MMFR1_PAN_MASK) >= ID_AA64MMFR1_PAN_IMPL, "PAN");
    p.plus(
        f(ID_AA64MMFR1_PAN_MASK) >= ID_AA64MMFR1_PAN_ATS1E1,
        "+ATS1E1",
    );
    p.plus(f(ID_AA64MMFR1_PAN_MASK) >= ID_AA64MMFR1_PAN_EPAN, "+EPAN");
    p.feat(f(ID_AA64MMFR1_LO_MASK) >= ID_AA64MMFR1_LO_IMPL, "LO");
    p.feat(f(ID_AA64MMFR1_HPDS_MASK) >= ID_AA64MMFR1_HPDS_IMPL, "HPDS");
    p.feat(f(ID_AA64MMFR1_VH_MASK) >= ID_AA64MMFR1_VH_IMPL, "VH");
    p.feat(f(ID_AA64MMFR1_HAFDBS_MASK) >= ID_AA64MMFR1_HAFDBS_AF, "HAF");
    p.plus(
        f(ID_AA64MMFR1_HAFDBS_MASK) >= ID_AA64MMFR1_HAFDBS_AF_DBS,
        "DBS",
    );
    p.feat(
        f(ID_AA64MMFR1_ECBHB_MASK) >= ID_AA64MMFR1_ECBHB_IMPL,
        "ECBHB",
    );

    // ID_AA64MMFR2
    let id = regs[5];
    let f = |mask: u64| id & mask;

    p.feat(f(ID_AA64MMFR2_IDS_MASK) >= ID_AA64MMFR2_IDS_IMPL, "IDS");
    p.feat(f(ID_AA64MMFR2_AT_MASK) >= ID_AA64MMFR2_AT_IMPL, "AT");

    // ID_AA64PFR0
    let id = regs[6];
    let f = |mask: u64| id & mask;

    p.feat(f(ID_AA64PFR0_CSV3_MASK) >= ID_AA64PFR0_CSV3_IMPL, "CSV3");
    p.feat(f(ID_AA64PFR0_CSV2_MASK) >= ID_AA64PFR0_CSV2_IMPL, "CSV2");
    p.plus(f(ID_AA64PFR0_CSV2_MASK) >= ID_AA64PFR0_CSV2_SCXT, "+SCXT");
    p.plus(f(ID_AA64PFR0_CSV2_MASK) >= ID_AA64PFR0_CSV2_HCXT, "+HCXT");
    p.feat(f(ID_AA64PFR0_DIT_MASK) >= ID_AA64PFR0_DIT_IMPL, "DIT");
    if p.feat(f(ID_AA64PFR0_AMU_MASK) >= ID_AA64PFR0_AMU_IMPL, "AMU") {
        p.plus(f(ID_AA64PFR0_AMU_MASK) >= ID_AA64PFR0_AMU_IMPL_V1P1, "v1p1");
    }
    if p.feat(f(ID_AA64PFR0_RAS_MASK) >= ID_AA64PFR0_RAS_IMPL, "RAS") {
        p.plus(f(ID_AA64PFR0_RAS_MASK) >= ID_AA64PFR0_RAS_IMPL_V1P1, "v1p1");
    }
    p.feat(f(ID_AA64PFR0_SVE_MASK) >= ID_AA64PFR0_SVE_IMPL, "SVE");
    p.feat(
        f(ID_AA64PFR0_ADV_SIMD_MASK) != ID_AA64PFR0_ADV_SIMD_NONE
            && f(ID_AA64PFR0_ADV_SIMD_MASK) >= ID_AA64PFR0_ADV_SIMD_HP,
        "AdvSIMD+HP",
    );
    p.feat(
        f(ID_AA64PFR0_FP_MASK) != ID_AA64PFR0_FP_NONE
            && f(ID_AA64PFR0_FP_MASK) >= ID_AA64PFR0_FP_HP,
        "FP+HP",
    );

    // ID_AA64PFR1
    let id = regs[7];
    let f = |mask: u64| id & mask;

    p.feat(f(ID_AA64PFR1_BT_MASK) >= ID_AA64PFR1_BT_IMPL, "BT");
    p.feat(f(ID_AA64PFR1_SSBS_MASK) >= ID_AA64PFR1_SSBS_PSTATE, "SSBS");
    p.plus(
        f(ID_AA64PFR1_SSBS_MASK) >= ID_AA64PFR1_SSBS_PSTATE_MSR,
        "+MSR",
    );
    p.feat(f(ID_AA64PFR1_MTE_MASK) >= ID_AA64PFR1_MTE_IMPL, "MTE");

    // ID_AA64ZFR0
    let id = regs[8];
    let f = |mask: u64| id & mask;

    if id & ID_AA64ZFR0_MASK != 0 {
        kprintf!(p.w, "\n{}: SVE", xname);
        let z = &mut p;
        z.plus(f(ID_AA64ZFR0_SVEVER_MASK) >= ID_AA64ZFR0_SVEVER_SVE2, "2");
        z.plus(
            f(ID_AA64ZFR0_SVEVER_MASK) >= ID_AA64ZFR0_SVEVER_SVE2P1,
            "p1",
        );
        z.plus(
            f(ID_AA64ZFR0_F64MM_MASK) >= ID_AA64ZFR0_F64MM_IMPL,
            ",F64MM",
        );
        z.plus(
            f(ID_AA64ZFR0_F32MM_MASK) >= ID_AA64ZFR0_F32MM_IMPL,
            ",F32MM",
        );
        z.plus(f(ID_AA64ZFR0_I8MM_MASK) >= ID_AA64ZFR0_I8MM_IMPL, ",I8MM");
        z.plus(f(ID_AA64ZFR0_SM4_MASK) >= ID_AA64ZFR0_SM4_IMPL, ",SM4");
        z.plus(f(ID_AA64ZFR0_SHA3_MASK) >= ID_AA64ZFR0_SHA3_IMPL, ",SHA3");
        z.plus(f(ID_AA64ZFR0_BF16_MASK) >= ID_AA64ZFR0_BF16_BASE, ",BF16");
        z.plus(f(ID_AA64ZFR0_BF16_MASK) >= ID_AA64ZFR0_BF16_EBF, "+EBF");
        z.plus(
            f(ID_AA64ZFR0_BITPERM_MASK) >= ID_AA64ZFR0_BITPERM_IMPL,
            ",BitPerm",
        );
        z.plus(f(ID_AA64ZFR0_AES_MASK) >= ID_AA64ZFR0_AES_BASE, ",AES");
        z.plus(f(ID_AA64ZFR0_AES_MASK) >= ID_AA64ZFR0_AES_PMULL, "+PMULL");
    }

    for (prev, r) in PREV_ID.iter().zip(regs) {
        prev.store(r, Ordering::Relaxed);
    }

    // CPU_DEBUG (the raw ID registers): not configured.
}

/// The pointer authentication field `name` of an ID register (`API`, `APA`, `APA3`): the
/// feature, `+EPAC` or `+EPAC2`, `+FPAC` and `+COMBINED`. `levels` are the field's `PAC`,
/// `EPAC`, `EPAC2`, `FPAC` and `FPAC_COMBINED` values.
fn pac_features(p: &mut FeatureLine<'_>, name: &str, field: u64, levels: [u64; 5]) {
    let [pac, epac, epac2, fpac, combined] = levels;
    p.feat(field >= pac, name);
    if field == epac {
        p.plus(true, "+EPAC");
    } else {
        p.plus(field >= epac2, "+EPAC2");
    }
    p.plus(field >= fpac, "+FPAC");
    p.plus(field >= combined, "+COMBINED");
}

/// `cpu_identify_cleanup`: reduces the `cpu_id_aa64*` copies to what userland may see
/// (`emulate_msr`, `machdep.id_aa64*`) and sets exec's `hwcap`/`hwcap2` (`AT_HWCAP`,
/// `AT_HWCAP2`) from them; called once every CPU has attached, on the boot CPU.
pub fn cpu_identify_cleanup() {
    let (hwcap, hwcap2) = clean_views();
    crate::proc::exec_elf::HWCAP.store(hwcap, Ordering::Relaxed);
    crate::proc::exec_elf::HWCAP2.store(hwcap2, Ordering::Relaxed);
}

/// [`cpu_identify_cleanup`]'s masks, and the `(hwcap, hwcap2)` the views left give.
fn clean_views() -> (u64, u64) {
    let load = |a: &AtomicU64| a.load(Ordering::Relaxed);

    // ID_AA64ISAR0_EL1
    let mut value = load(&CPU_ID_AA64ISAR0) & ID_AA64ISAR0_MASK;
    value &= !ID_AA64ISAR0_TLB_MASK;
    CPU_ID_AA64ISAR0.store(value, Ordering::Relaxed);

    // ID_AA64ISAR1_EL1
    let mut value = load(&CPU_ID_AA64ISAR1) & ID_AA64ISAR1_MASK;
    value &= !ID_AA64ISAR1_SPECRES_MASK;
    CPU_ID_AA64ISAR1.store(value, Ordering::Relaxed);

    // ID_AA64ISAR2_EL1
    let mut value = load(&CPU_ID_AA64ISAR2) & ID_AA64ISAR2_MASK;
    value &= !ID_AA64ISAR2_CLRBHB_MASK;
    CPU_ID_AA64ISAR2.store(value, Ordering::Relaxed);

    // ID_AA64MMFR0_EL1
    let value = load(&CPU_ID_AA64MMFR0) & ID_AA64MMFR0_ECV_MASK;
    CPU_ID_AA64MMFR0.store(value, Ordering::Relaxed);

    // ID_AA64MMFR1_EL1
    let value = load(&CPU_ID_AA64MMFR1) & ID_AA64MMFR1_AFP_MASK;
    CPU_ID_AA64MMFR1.store(value, Ordering::Relaxed);

    // ID_AA64MMFR2_EL1
    let value = load(&CPU_ID_AA64MMFR2) & ID_AA64MMFR2_AT_MASK;
    CPU_ID_AA64MMFR2.store(value, Ordering::Relaxed);

    // ID_AA64PFR0_EL1
    let value = load(&CPU_ID_AA64PFR0)
        & (ID_AA64PFR0_FP_MASK
            | ID_AA64PFR0_ADV_SIMD_MASK
            | ID_AA64PFR0_SVE_MASK
            | ID_AA64PFR0_DIT_MASK);
    CPU_ID_AA64PFR0.store(value, Ordering::Relaxed);

    // ID_AA64PFR1_EL1
    let value = load(&CPU_ID_AA64PFR1) & (ID_AA64PFR1_BT_MASK | ID_AA64PFR1_SSBS_MASK);
    CPU_ID_AA64PFR1.store(value, Ordering::Relaxed);

    // ID_AA64ZFR0_EL1
    let value = load(&CPU_ID_AA64ZFR0) & ID_AA64ZFR0_MASK;
    CPU_ID_AA64ZFR0.store(value, Ordering::Relaxed);

    let isar0 = load(&CPU_ID_AA64ISAR0);
    let isar1 = load(&CPU_ID_AA64ISAR1);
    let isar2 = load(&CPU_ID_AA64ISAR2);
    let mmfr0 = load(&CPU_ID_AA64MMFR0);
    let mmfr1 = load(&CPU_ID_AA64MMFR1);
    let mmfr2 = load(&CPU_ID_AA64MMFR2);
    let pfr0 = load(&CPU_ID_AA64PFR0);
    let pfr1 = load(&CPU_ID_AA64PFR1);
    let zfr0 = load(&CPU_ID_AA64ZFR0);
    let id_aa64mmfr2 = ident::read().mmfr2;

    // HWCAP
    let mut hwcap = 0;
    let mut cap = |cond: bool, bit: u64| {
        if cond {
            hwcap |= bit;
        }
    };
    cap(true, HWCAP_FP); // OpenBSD assumes Floating-point support
    cap(true, HWCAP_ASIMD); // OpenBSD assumes Advanced SIMD support
    // HWCAP_EVTSTRM: OpenBSD kernel doesn't configure event stream
    cap(
        isar0 & ID_AA64ISAR0_AES_MASK >= ID_AA64ISAR0_AES_BASE,
        HWCAP_AES,
    );
    cap(
        isar0 & ID_AA64ISAR0_AES_MASK >= ID_AA64ISAR0_AES_PMULL,
        HWCAP_PMULL,
    );
    cap(
        isar0 & ID_AA64ISAR0_SHA1_MASK >= ID_AA64ISAR0_SHA1_BASE,
        HWCAP_SHA1,
    );
    cap(
        isar0 & ID_AA64ISAR0_SHA2_MASK >= ID_AA64ISAR0_SHA2_BASE,
        HWCAP_SHA2,
    );
    cap(
        isar0 & ID_AA64ISAR0_CRC32_MASK >= ID_AA64ISAR0_CRC32_BASE,
        HWCAP_CRC32,
    );
    cap(
        isar0 & ID_AA64ISAR0_ATOMIC_MASK >= ID_AA64ISAR0_ATOMIC_IMPL,
        HWCAP_ATOMICS,
    );
    cap(
        pfr0 & ID_AA64PFR0_FP_MASK != ID_AA64PFR0_FP_NONE
            && pfr0 & ID_AA64PFR0_FP_MASK >= ID_AA64PFR0_FP_HP,
        HWCAP_FPHP,
    );
    cap(
        pfr0 & ID_AA64PFR0_ADV_SIMD_MASK != ID_AA64PFR0_ADV_SIMD_NONE
            && pfr0 & ID_AA64PFR0_ADV_SIMD_MASK >= ID_AA64PFR0_ADV_SIMD_HP,
        HWCAP_ASIMDHP,
    );
    cap(
        id_aa64mmfr2 & ID_AA64MMFR2_IDS_MASK >= ID_AA64MMFR2_IDS_IMPL,
        HWCAP_CPUID,
    );
    cap(
        isar0 & ID_AA64ISAR0_RDM_MASK >= ID_AA64ISAR0_RDM_IMPL,
        HWCAP_ASIMDRDM,
    );
    cap(
        isar1 & ID_AA64ISAR1_JSCVT_MASK >= ID_AA64ISAR1_JSCVT_IMPL,
        HWCAP_JSCVT,
    );
    cap(
        isar1 & ID_AA64ISAR1_FCMA_MASK >= ID_AA64ISAR1_FCMA_IMPL,
        HWCAP_FCMA,
    );
    cap(
        isar1 & ID_AA64ISAR1_LRCPC_MASK >= ID_AA64ISAR1_LRCPC_BASE,
        HWCAP_LRCPC,
    );
    cap(
        isar1 & ID_AA64ISAR1_DPB_MASK >= ID_AA64ISAR1_DPB_IMPL,
        HWCAP_DCPOP,
    );
    cap(
        isar0 & ID_AA64ISAR0_SHA3_MASK >= ID_AA64ISAR0_SHA3_IMPL,
        HWCAP_SHA3,
    );
    cap(
        isar0 & ID_AA64ISAR0_SM3_MASK >= ID_AA64ISAR0_SM3_IMPL,
        HWCAP_SM3,
    );
    cap(
        isar0 & ID_AA64ISAR0_SM4_MASK >= ID_AA64ISAR0_SM4_IMPL,
        HWCAP_SM4,
    );
    cap(
        isar0 & ID_AA64ISAR0_DP_MASK >= ID_AA64ISAR0_DP_IMPL,
        HWCAP_ASIMDDP,
    );
    cap(
        isar0 & ID_AA64ISAR0_SHA2_MASK >= ID_AA64ISAR0_SHA2_512,
        HWCAP_SHA512,
    );
    cap(
        pfr0 & ID_AA64PFR0_SVE_MASK >= ID_AA64PFR0_SVE_IMPL,
        HWCAP_SVE,
    );
    cap(
        isar0 & ID_AA64ISAR0_FHM_MASK >= ID_AA64ISAR0_FHM_IMPL,
        HWCAP_ASIMDFHM,
    );
    cap(
        pfr0 & ID_AA64PFR0_DIT_MASK >= ID_AA64PFR0_DIT_IMPL,
        HWCAP_DIT,
    );
    cap(
        mmfr2 & ID_AA64MMFR2_AT_MASK >= ID_AA64MMFR2_AT_IMPL,
        HWCAP_USCAT,
    );
    cap(
        isar1 & ID_AA64ISAR1_LRCPC_MASK >= ID_AA64ISAR1_LRCPC_LDAPUR,
        HWCAP_ILRCPC,
    );
    cap(
        isar0 & ID_AA64ISAR0_TS_MASK >= ID_AA64ISAR0_TS_BASE,
        HWCAP_FLAGM,
    );
    cap(
        pfr1 & ID_AA64PFR1_SSBS_MASK >= ID_AA64PFR1_SSBS_PSTATE_MSR,
        HWCAP_SSBS,
    );
    cap(
        isar1 & ID_AA64ISAR1_SB_MASK >= ID_AA64ISAR1_SB_IMPL,
        HWCAP_SB,
    );
    cap(
        isar1 & ID_AA64ISAR1_APA_MASK >= ID_AA64ISAR1_APA_PAC
            || isar1 & ID_AA64ISAR1_API_MASK >= ID_AA64ISAR1_API_PAC
            || isar2 & ID_AA64ISAR2_APA3_MASK >= ID_AA64ISAR2_APA3_PAC,
        HWCAP_PACA,
    );
    cap(
        isar1 & ID_AA64ISAR1_GPA_MASK >= ID_AA64ISAR1_GPA_IMPL
            || isar1 & ID_AA64ISAR1_GPI_MASK >= ID_AA64ISAR1_GPI_IMPL
            || isar2 & ID_AA64ISAR2_GPA3_MASK >= ID_AA64ISAR2_GPA3_IMPL,
        HWCAP_PACG,
    );

    // HWCAP2
    let sve = hwcap & HWCAP_SVE != 0;
    let mut hwcap2 = 0;
    let mut cap2 = |cond: bool, bit: u64| {
        if cond {
            hwcap2 |= bit;
        }
    };
    cap2(
        isar1 & ID_AA64ISAR1_DPB_MASK >= ID_AA64ISAR1_DPB_DCCVADP,
        HWCAP2_DCPODP,
    );
    cap2(
        sve && zfr0 & ID_AA64ZFR0_SVEVER_MASK >= ID_AA64ZFR0_SVEVER_SVE2,
        HWCAP2_SVE2,
    );
    cap2(
        sve && zfr0 & ID_AA64ZFR0_AES_MASK >= ID_AA64ZFR0_AES_BASE,
        HWCAP2_SVEAES,
    );
    cap2(
        sve && zfr0 & ID_AA64ZFR0_AES_MASK >= ID_AA64ZFR0_AES_PMULL,
        HWCAP2_SVEPMULL,
    );
    cap2(
        sve && zfr0 & ID_AA64ZFR0_BITPERM_MASK >= ID_AA64ZFR0_BITPERM_IMPL,
        HWCAP2_SVEBITPERM,
    );
    cap2(
        sve && zfr0 & ID_AA64ZFR0_SHA3_MASK >= ID_AA64ZFR0_SHA3_IMPL,
        HWCAP2_SVESHA3,
    );
    cap2(
        sve && zfr0 & ID_AA64ZFR0_SM4_MASK >= ID_AA64ZFR0_SM4_IMPL,
        HWCAP2_SVESM4,
    );
    cap2(
        isar0 & ID_AA64ISAR0_TS_MASK >= ID_AA64ISAR0_TS_AXFLAG,
        HWCAP2_FLAGM2,
    );
    cap2(
        isar1 & ID_AA64ISAR1_FRINTTS_MASK >= ID_AA64ISAR1_FRINTTS_IMPL,
        HWCAP2_FRINT,
    );
    cap2(
        sve && zfr0 & ID_AA64ZFR0_I8MM_MASK >= ID_AA64ZFR0_I8MM_IMPL,
        HWCAP2_SVEI8MM,
    );
    cap2(
        sve && zfr0 & ID_AA64ZFR0_F32MM_MASK >= ID_AA64ZFR0_F32MM_IMPL,
        HWCAP2_SVEF32MM,
    );
    cap2(
        sve && zfr0 & ID_AA64ZFR0_F64MM_MASK >= ID_AA64ZFR0_F64MM_IMPL,
        HWCAP2_SVEF64MM,
    );
    cap2(
        sve && zfr0 & ID_AA64ZFR0_BF16_MASK >= ID_AA64ZFR0_BF16_BASE,
        HWCAP2_SVEBF16,
    );
    cap2(
        isar1 & ID_AA64ISAR1_I8MM_MASK >= ID_AA64ISAR1_I8MM_IMPL,
        HWCAP2_I8MM,
    );
    cap2(
        isar1 & ID_AA64ISAR1_BF16_MASK >= ID_AA64ISAR1_BF16_BASE,
        HWCAP2_BF16,
    );
    cap2(
        isar1 & ID_AA64ISAR1_DGH_MASK >= ID_AA64ISAR1_DGH_IMPL,
        HWCAP2_DGH,
    );
    cap2(
        isar0 & ID_AA64ISAR0_RNDR_MASK >= ID_AA64ISAR0_RNDR_IMPL,
        HWCAP2_RNG,
    );
    cap2(
        pfr1 & ID_AA64PFR1_BT_MASK >= ID_AA64PFR1_BT_IMPL,
        HWCAP2_BTI,
    );
    // HWCAP2_MTE: OpenBSD kernel doesn't provide MTE support
    cap2(
        mmfr0 & ID_AA64MMFR0_ECV_MASK >= ID_AA64MMFR0_ECV_IMPL,
        HWCAP2_ECV,
    );
    cap2(
        mmfr1 & ID_AA64MMFR1_AFP_MASK >= ID_AA64MMFR1_AFP_IMPL,
        HWCAP2_AFP,
    );
    cap2(
        isar2 & ID_AA64ISAR2_RPRES_MASK >= ID_AA64ISAR2_RPRES_IMPL,
        HWCAP2_RPRES,
    );
    // HWCAP2_MTE3: OpenBSD kernel doesn't provide MTE support
    // HWCAP2_SME and its variants: OpenBSD kernel doesn't provide SME support
    cap2(
        isar2 & ID_AA64ISAR2_WFXT_MASK >= ID_AA64ISAR2_WFXT_IMPL,
        HWCAP2_WFXT,
    );
    cap2(
        isar1 & ID_AA64ISAR1_BF16_MASK >= ID_AA64ISAR1_BF16_EBF,
        HWCAP2_EBF16,
    );
    cap2(
        sve && zfr0 & ID_AA64ZFR0_BF16_MASK >= ID_AA64ZFR0_BF16_EBF,
        HWCAP2_SVE_EBF16,
    );
    cap2(
        isar2 & ID_AA64ISAR2_CSSC_MASK >= ID_AA64ISAR2_CSSC_IMPL,
        HWCAP2_CSSC,
    );
    cap2(
        isar2 & ID_AA64ISAR2_RPRFM_MASK >= ID_AA64ISAR2_RPRFM_IMPL,
        HWCAP2_RPRFM,
    );
    cap2(
        sve && zfr0 & ID_AA64ZFR0_SVEVER_MASK >= ID_AA64ZFR0_SVEVER_SVE2P1,
        HWCAP2_SVE2P1,
    );
    // HWCAP2_SME2 and its variants: OpenBSD kernel doesn't provide SME support
    cap2(
        isar2 & ID_AA64ISAR2_MOPS_MASK >= ID_AA64ISAR2_MOPS_IMPL,
        HWCAP2_MOPS,
    );
    cap2(
        isar2 & ID_AA64ISAR2_BC_MASK >= ID_AA64ISAR2_BC_IMPL,
        HWCAP2_HBC,
    );
    (hwcap, hwcap2)
}

/// `cpu_classify`'s rule: the `CPUTYP_*` of a CPU of capacity `cap` beside the fastest,
/// `max` (P above 80 %, E above 30 %, L below; no capacity known is P).
const fn cpu_class(cap: u64, max: u64) -> i32 {
    if cap == 0 || 100 * cap > 80 * max {
        CPUTYP_P
    } else if 100 * cap > 30 * max {
        CPUTYP_E
    } else {
        CPUTYP_L
    }
}

/// `cpu_classify`: performance, efficiency or lethargic cores from their relative
/// capacities, over the attached CPUs (`CPU_INFO_FOREACH`, twice, as the C).
pub fn cpu_classify() {
    let max_capacity = CPUS
        .iter()
        .map(|c| c.capacity.load(Ordering::Relaxed))
        .max()
        .unwrap_or(0);
    for c in CPUS.iter() {
        let cap = c.capacity.load(Ordering::Relaxed);
        c.cputype
            .store(cpu_class(cap, max_capacity), Ordering::Relaxed);
    }
}

/// `cpu_match`: a `cpu` node, as long as there is room for it (the CPU we run on always
/// fits).
pub fn cpu_match(fa: &FdtArgs) -> i32 {
    let mpidr = ident::read().mpidr;
    let mut buf = [0u8; 32];

    if OF_getprop(fa.node, b"device_type", &mut buf) <= 0 || cstr(&buf) != b"cpu" {
        return 0;
    }

    if (NCPUS.load(Ordering::Relaxed) as usize) < MAXCPUS
        || fa
            .reg()
            .first()
            .is_some_and(|r| r.addr == mpidr & MPIDR_AFF)
    {
        return 1;
    }

    0
}

/// The Lenovo X13s's firmware hangs the machine when PAuth is enabled (`cpu.c:1747-1751`):
/// whether `vendor` and `prod` (`hw_vendor`, `hw_prod`) name it.
fn lenovo_x13s(vendor: Option<&[u8]>, prod: Option<&[u8]>) -> bool {
    match (vendor, prod) {
        (Some(vendor), Some(prod)) => {
            cstr(vendor) == b"LENOVO" && (prod.starts_with(b"21BX") || prod.starts_with(b"21BY"))
        }
        _ => false,
    }
}

/// The boot CPU's half of `cpu_attach`'s capture of the ID registers (`cpu.c:1700-1742`):
/// the kernel's views, with the fields userland must not see masked.
fn capture_views(id: &IdRegs) {
    CPU_ID_AA64ISAR0.store(id.isar0, Ordering::Relaxed);
    CPU_ID_AA64ISAR1.store(id.isar1, Ordering::Relaxed);
    CPU_ID_AA64ISAR2.store(id.isar2, Ordering::Relaxed);
    CPU_ID_AA64MMFR0.store(id.mmfr0, Ordering::Relaxed);
    CPU_ID_AA64MMFR2.store(id.mmfr2, Ordering::Relaxed);
    CPU_ID_AA64PFR1.store(id.pfr1, Ordering::Relaxed);
    CPU_ID_AA64ZFR0.store(id.zfr0, Ordering::Relaxed);

    // The SpecSEI "feature" isn't relevant for userland. So it is fine if this field
    // differs between CPU cores. Mask off this field to prevent exporting it to userland.
    CPU_ID_AA64MMFR1.store(id.mmfr1 & !ID_AA64MMFR1_SPECSEI_MASK, Ordering::Relaxed);

    // The CSV2/CSV3 "features" are handled on a per-processor basis. So it is fine if these
    // fields differ between CPU cores. Mask off these fields to prevent exporting these to
    // userland.
    //
    // We only support 64-bit mode, so we don't care about differences in support for 32-bit
    // mode between cores. Mask off these fields as well.
    CPU_ID_AA64PFR0.store(
        id.pfr0
            & !(ID_AA64PFR0_CSV2_MASK
                | ID_AA64PFR0_CSV3_MASK
                | ID_AA64PFR0_EL0_MASK
                | ID_AA64PFR0_EL1_MASK
                | ID_AA64PFR0_EL2_MASK
                | ID_AA64PFR0_EL3_MASK),
        Ordering::Relaxed,
    );

    // `hw_vendor`/`hw_prod` are set by mainbus's attach, which precedes the CPUs'.
    mask_pauth(hw_vendor.read(), hw_prod.read());
}

/// The end of the capture: on the Lenovo X13s ([`lenovo_x13s`]) the views lose the address
/// and the generic authentication of the architected algorithm.
fn mask_pauth(vendor: Option<&[u8]>, prod: Option<&[u8]>) {
    if lenovo_x13s(vendor, prod) {
        CPU_ID_AA64ISAR1.fetch_and(
            !(ID_AA64ISAR1_APA_MASK | ID_AA64ISAR1_GPA_MASK),
            Ordering::Relaxed,
        );
    }
}

/// `cpu_attach`: sets up CPU `n` (the device's unit) for the node `fa`: the boot CPU
/// identifies and initialises itself, an application processor is started and identifies
/// itself while this waits. Prints the attach line's tail.
pub fn cpu_attach<G: ProcGlue, C: CpuInfos>(dev: &DevRef, fa: &FdtArgs) {
    let mut w = Console;
    let Some(reg) = fa.reg().first() else {
        kpanic(format_args!("{}: no reg", dev.xname()));
    };
    let hwid = reg.addr;
    let n = dev.unit() as usize;
    let c = cpu(n);

    let mpidr = ident::read().mpidr;
    let primary = hwid == mpidr & MPIDR_AFF;
    let core: &'static CpuCore = if primary {
        c.set_flags(CPUF_RUNNING | CPUF_PRESENT | CPUF_PRIMARY);
        // `cpu_info_primary`, whose `ci_cpuid` stays 0 (`bsd`'s): the boot CPU is unit 0
        // because mainbus attaches it first (`mainbus.c:135`, `mainbus_attach_cpus` with the
        // primary's pass before the others'), so its unit and its number agree. The scheduler
        // asks for the boot CPU by that number.
        kassert!(crate::sched::cpu_is_primary(n));
        hal::cpu::curcpu()
    } else {
        // `malloc(sizeof(*ci))`, `cpu_info[dev->dv_unit] = ci`, `cpu_info_list`'s tail.
        let core = C::cpu_info_alloc(n);
        c.set_flags(CPUF_AP);
        NCPUS.fetch_add(1, Ordering::Relaxed);
        core
    };

    let _ = c.dev.set(dev.clone());
    // `ci_cpuid = dev->dv_unit`: the runtime's registry of the CPUs.
    hal::cpu::attach(core, n);
    // `ci_mpidr`: the core's, which the kernel's agintc(4) reads.
    core.set_hwid(hwid);
    c.node.store(fa.node, Ordering::Relaxed);

    kprintf!(w, " mpidr {:x}:", hwid);

    // `km_alloc(USPACE, &kv_any, &kp_zero, &kd_waitok)`, as an owned buffer: an application
    // processor's goes to `hal::cpu::start` with the processor, for good; the boot
    // processor's is never freed (the C's `ci_el1_stkend`, which only SUSPEND's resume reads).
    let Some(kstack) =
        KmBuf::alloc_wired(crate::vm::km::page_memory(), hal::cpu::start::STACK, true)
    else {
        kpanic(format_args!("cpu_attach: no kernel stack"));
    };

    if primary {
        let _ = BOOT_KSTACK.set(kstack);

        capture_views(&ident::read());

        cpu_identify(&mut w, n);

        if OF_getproplen(fa.node, b"clocks") > 0 {
            CPU_NODE.store(fa.node, Ordering::Relaxed);
            // cpu_cpuspeed = cpu_clockspeed (the boot CPU's attach registers it once).
            let _ = register_cpuspeed(cpu_clockspeed);
        }

        cpu_init();

        if ARM64_HAS_RNG.load(Ordering::Relaxed) != 0 {
            cpu_rng(true);
        }
    } else {
        cpu_attach_secondary::<G>(&mut w, n, core, kstack);
    }

    // NXCALL > 0: cpu_xcall_establish(ci); NXCALL is 0 on arm64.

    if NKSTAT > 0 {
        cpu_kstat_attach(n);
    }

    let opp = OF_getpropint(fa.node, b"operating-points-v2", 0);
    if opp != 0 {
        cpu_opp_init(n, opp);
    }

    let mut capacity = u64::from(OF_getpropint(fa.node, b"capacity-dmips-mhz", 0));
    if let Some(ot) = c.opp_table.get() {
        capacity *= ot.ot_opp_hz_max / 1_000_000;
    }
    c.capacity.store(capacity, Ordering::Relaxed);
    cpu_classify();

    cpu_psci_init(n);

    kprintf!(w, "\n");
}

/// The `CPUF_AP` half of `cpu_attach`: start CPU `n`, whose core is `core`, on `kstack`, and
/// wait (ten seconds at most) until it has identified itself.
fn cpu_attach_secondary<G: ProcGlue>(
    w: &mut dyn Write,
    n: usize,
    core: &'static CpuCore,
    kstack: KmBuf,
) {
    let c = cpu(n);
    let node = c.node.load(Ordering::Relaxed);
    let mut buf = [0u8; 32];
    let mut spinup_data = 0u64;
    let mut spinup_method = 0;
    let mut timeout = 10000;

    let _len = OF_getprop(node, b"enable-method", &mut buf);
    if cstr(&buf) == b"psci" {
        spinup_method = 1;
    } else if cstr(&buf) == b"spin-table" {
        spinup_method = 2;
        spinup_data = OF_getpropint64(node, b"cpu-release-addr", 0);
    }

    crate::time::clockintr::clockqueue_init(n, false);
    // sched_init_cpu(ci): the CPU's run queues, clock interrupts and idle thread.
    crate::sched::sched_init_cpu::<G>(n);
    if cpu_start_secondary::<G>(core, spinup_method, spinup_data, kstack) {
        c.set_flags(CPUF_IDENTIFY);
        event_publish();

        loop {
            if c.flags() & CPUF_IDENTIFIED != 0 {
                break;
            }
            timeout -= 1;
            if timeout == 0 {
                break;
            }
            delay(1000);
        }
        if timeout == 0 {
            kprintf!(w, " failed to identify");
            c.flags.store(0, Ordering::Relaxed);
        }
    } else {
        kprintf!(w, " failed to spin up");
        c.flags.store(0, Ordering::Relaxed);
    }
}

/// `cpu_init`: the running CPU's MMU and control registers (`hal::cpu::ident::cpu_init`),
/// with the C's decisions taken from the kernel's views (`cpu.c:1822-1856`; the generic key's is
/// `pmap_setpauthkeys`'s, `pmap.c:2387-2389`): pointer authentication and its generic key from
/// `cpu_id_aa64isar1`/`isar2`, BTI from `cpu_id_aa64pfr1`, SVE from
/// `cpu_id_aa64pfr0`.
pub fn cpu_init() {
    if ident::cpu_init(init_wants()).is_err() {
        kpanic(format_args!("cpu_init: cpu{} initialised twice", me()));
    }
}

/// `cpu_init`'s wishes from the kernel's views.
fn init_wants() -> Enable {
    let isar1 = CPU_ID_AA64ISAR1.load(Ordering::Relaxed);
    let isar2 = CPU_ID_AA64ISAR2.load(Ordering::Relaxed);
    Enable {
        pauth: isar1 & ID_AA64ISAR1_APA_MASK >= ID_AA64ISAR1_APA_PAC
            || isar1 & ID_AA64ISAR1_API_MASK >= ID_AA64ISAR1_API_PAC
            || isar2 & ID_AA64ISAR2_APA3_MASK >= ID_AA64ISAR2_APA3_PAC,
        pacga: isar1 & ID_AA64ISAR1_GPA_MASK >= ID_AA64ISAR1_GPA_IMPL
            || isar1 & ID_AA64ISAR1_GPI_MASK >= ID_AA64ISAR1_GPI_IMPL
            || isar2 & ID_AA64ISAR2_GPA3_MASK >= ID_AA64ISAR2_GPA3_IMPL,
        bti: CPU_ID_AA64PFR1.load(Ordering::Relaxed) & ID_AA64PFR1_BT_MASK >= ID_AA64PFR1_BT_IMPL,
        sve: CPU_ID_AA64PFR0.load(Ordering::Relaxed) & ID_AA64PFR0_SVE_MASK >= ID_AA64PFR0_SVE_IMPL,
    }
}

/// `curcpu()->ci_flush_bp()`: the branch predictor flushed (Spectre-V2) as the running
/// CPU's identification chose; the firmware's choice (`cpu_flush_bp_psci`) decided at the
/// first call (`psci_flush_bp`) and recorded. Nothing before the CPU identified. Every trap
/// from user mode calls it (the kernel's `trap.rs`), every switch to another thread
/// (`kernel::sched`'s `switched_in`) and `pmap_activate` when it loads a pmap.
pub fn flush_bp() {
    flush_bp_with(
        CPUS.get(),
        psci_flush_bp,
        psci_flush_bp_smccc_arch_workaround_1,
    );
}

/// [`flush_bp`] of the CPU whose record is `c`, over the firmware's `psci_flush_bp` (its
/// first-call decision, the flush made when needed) and `psci_flush_bp_smccc_arch_workaround_1`.
fn flush_bp_with(c: &Cpu, decide: impl FnOnce() -> bool, workaround_1: impl FnOnce()) {
    match c.flush_bp() {
        FlushBp::Unset | FlushBp::Noop | FlushBp::FirmwareNone => {}
        FlushBp::Workaround1 => workaround_1(),
        FlushBp::Firmware => cpu_flush_bp_psci(c, decide),
    }
}

/// `cpu_flush_bp_psci`: the firmware's branch predictor flush (`psci_flush_bp`, `NPSCI`),
/// which decides on its first call whether this CPU needs the workaround (and makes it now).
fn cpu_flush_bp_psci(c: &Cpu, decide: impl FnOnce() -> bool) {
    if NPSCI > 0 {
        c.set_flush_bp(if decide() {
            FlushBp::Workaround1
        } else {
            FlushBp::FirmwareNone
        });
    }
}

/// `cpu_clockspeed`: `cpu_cpuspeed` (`hw.cpuspeed`): the frequency of `cpu_node`'s first
/// clock in MHz (0 when it is unknown), through the kernel's `ofw_clock`.
pub fn cpu_clockspeed(freq: &mut i32) -> Result<(), sysdefs::base::errno::Errno> {
    let mhz = clock_get_frequency(CPU_NODE.load(Ordering::Relaxed), None) / 1_000_000;
    // At most 4294 (u32::MAX / 10^6): it fits.
    *freq = i32::try_from(mhz).unwrap_or(i32::MAX);
    Ok(())
}

/// `cpu_boot_secondary_processors`: lets every attached application processor run, one at
/// a time, each with its own random seed (the clock queue's), over the attached CPUs in
/// number order (`cpu_info_list`'s).
pub fn cpu_boot_secondary_processors() {
    for (n, c) in CPUS.iter().enumerate() {
        let flags = c.flags.load(Ordering::Relaxed);
        if flags & CPUF_AP == 0 || flags & CPUF_PRIMARY != 0 {
            continue;
        }

        // ci_randseed: the randomized statclock's seed, the clock queue's own (N4.8a).
        crate::time::clockintr::set_randseed(n, (hal::random::arc4random() & 0x7fff_ffff) + 1);
        cpu_boot_secondary(n);
    }

    #[cfg(all(feature = "qemu", target_os = "none"))]
    selfcheck::ipis();
}

/// `cpu_start_spin_table`: the spin table's start of the CPU `hwid` at its release address
/// `data`, through `hal` (the C maps the release page at the zero page's slot for the CPU,
/// writes the entry point there, `dsb sy; sev`, and unmaps it): the page mapped
/// non-cacheable for the write, unmapped after. A release page that is managed memory (the
/// page allocator's) is refused (the module's deviations), as is one that cannot be mapped.
fn cpu_start_spin_table(hwid: u64, data: u64, ap: ApStart) -> Result<(), StartError> {
    let page_size = sysdefs::base::param::PAGE_SIZE as u64;
    let page = data & !(page_size - 1);
    let pa = Paddr::new(page as usize);
    if crate::vm::page::PHYS_TO_VM_PAGE(pa).is_some() {
        return Err(StartError::BadRelease);
    }
    let release = crate::vm::km::map_device::<hal::dev::mmio::Untyped>(
        pa,
        page_size as usize,
        hal::dev::mmio::DevCache::Uncached,
    )
    .map_err(|_| StartError::BadRelease)?;
    let how = StartMethod::SpinTable {
        release: &release,
        offset: (data - page) as usize,
    };
    let r = start_secondary(hwid, how, ap);
    crate::vm::km::unmap_device(release);
    r
}

/// `cpu_start_secondary`: starts the CPU whose core is `core` by its `enable-method` (1
/// psci, 2 spin-table, with `data` the release address) through `hal::cpu::start`, on
/// `kstack`, into [`cpu_hatch_secondary`]; false when it cannot be started (the C's
/// `status == PSCI_SUCCESS` for psci).
fn cpu_start_secondary<G: ProcGlue>(
    core: &'static CpuCore,
    method: i32,
    data: u64,
    kstack: KmBuf,
) -> bool {
    let hwid = core.hwid();
    let ap = ApStart {
        core,
        stack: kstack,
        main: cpu_hatch_secondary::<G>,
    };
    let r = match method {
        // psci: `psci_cpu_on(ci->ci_mpidr, start_pa, ci_pa)`, the conduit and the id psci(4)'s
        // attach read (`PSCI_NOT_SUPPORTED` without a psci node: false).
        1 => match psci_cpu_on_call() {
            Some((conduit, cpu_on)) => {
                start_secondary(hwid, StartMethod::Psci { conduit, cpu_on }, ap)
            }
            None => return false,
        },
        2 => cpu_start_spin_table(hwid, data, ap),
        _ => return false,
    };
    r.is_ok()
}

/// How long [`cpu_boot_secondary`] waits before it says that a CPU does not run: as long as
/// `cpu_attach` gives one to identify itself.
const GO_PATIENCE: u64 = 10 * 1_000_000_000;

/// The wait of [`cpu_boot_secondary`] for one CPU, which says once that it is taking too
/// long.
struct GoWait {
    /// The CPU let go.
    n: usize,
    /// `nsecuptime()` when it was, `None` once the line is out.
    since: Option<u64>,
}

impl GoWait {
    /// CPU `n` was just let go.
    fn new(n: usize) -> Self {
        Self {
            n,
            since: Some(crate::time::tc::nsecuptime()),
        }
    }

    /// One more turn of the wait: `cpuN: not running` after [`GO_PATIENCE`], once.
    fn turn(&mut self) {
        if let Some(since) = self.since
            && crate::time::tc::nsecuptime().saturating_sub(since) >= GO_PATIENCE
        {
            self.since = None;
            printf(format_args!("cpu{}: not running\n", self.n));
        }
    }
}

/// `cpu_boot_secondary`: `CPUF_GO` for CPU `n`, an IPI in case it sleeps in `wfi`, then wait
/// until it runs. Not in the C: a CPU that does not is named once, after ten seconds, and the
/// wait goes on.
pub fn cpu_boot_secondary(n: usize) {
    let c = cpu(n);

    #[cfg(all(feature = "qemu", target_os = "none"))]
    let window = selfcheck::prepare();

    c.set_flags(CPUF_GO);
    event_publish();

    // Send an interrupt as well to make sure the CPU wakes up regardless of whether it is in
    // a WFE or a WFI loop.
    arm_send_ipi(n, ARM_IPI_NOP);

    let mut wait = GoWait::new(n);

    #[cfg(all(feature = "qemu", target_os = "none"))]
    if window {
        selfcheck::remap(&mut wait);
    }

    while c.flags() & CPUF_RUNNING == 0 {
        event_wait();
        wait.turn();
    }

    #[cfg(all(feature = "qemu", target_os = "none"))]
    if window {
        selfcheck::finish();
    }
}

/// `cpu_init_secondary`'s entry: the application processor's `main` for `hal::cpu::start`,
/// which runs it on the stack `cpu_start_secondary` gave, with the MMU and the kernel's tables
/// on, interrupts masked, FP and SVE trapped and `core` installed as `curcpu()`.
fn cpu_hatch_secondary<G: ProcGlue>(core: &'static CpuCore) -> ! {
    // Not in the C: the event stream bounds the `wfe` waits of `cpu_init_secondary` (see the
    // module's deviations).
    crate::dev::arm64::agtimer::agtimer_evtstrm_enable();
    cpu_init_secondary::<G>(core.number())
}

/// `cpu_init_secondary`: application processor `n` reports itself present, identifies
/// itself when the boot processor asks, waits for `CPUF_GO`, initialises itself, starts its
/// interrupts and clock and enters the scheduler as its idle thread.
pub fn cpu_init_secondary<G: ProcGlue>(n: usize) -> ! {
    let c = cpu(n);
    let core = hal::cpu::curcpu();

    c.set_flags(CPUF_PRESENT);
    barrier();

    if c.flags() & CPUF_IDENTIFIED == 0 {
        while c.flags() & CPUF_IDENTIFY == 0 {
            event_wait();
        }

        cpu_identify(&mut Console, n);
        c.set_flags(CPUF_IDENTIFIED);
        barrier();
    }

    while c.flags() & CPUF_GO == 0 {
        event_wait();
    }
    barrier();
    // Not in the C: an image made to die here (`--boot-die e`) goes no further.
    if stops_after_go() {
        loop {
            event_wait();
        }
    }

    // HIBERNATE (CPUF_PARK, cpu_park): not configured.

    cpu_init();

    #[cfg(all(feature = "qemu", target_os = "none"))]
    selfcheck::hatch();

    // Start from a clean slate regardless of whether this is the initial power up or a
    // wakeup of a suspended CPU: no thread, no pcb (`ci_curpm`: the module's deviations).
    hal::cpu::thread::clear_current::<Thread<G>>();
    // ci_cpl = IPL_NONE, ci_ipending = 0, ci_idepth = 0
    core.reset_intr_state();

    // DIAGNOSTIC
    core.reset_mutex_level();

    // Re-create the switchframe for this CPUs idle process: `sched_kthreads_create` forked
    // it before the boot CPU set CPUF_GO, and it never exits. The frames are
    // `hal::cpu::thread`'s (N4.5a): `sched_idle` with the CPU's number.
    let (start, arg) = crate::proc::fork::Start::Idle(n).words(0);
    let restarted = crate::sched::with_idleproc::<G, _>(n, |h, p| {
        hal::cpu::thread::thread_restart(h, p, start, arg);
    });
    if restarted.is_none() {
        kpanic(format_args!("cpu_init_secondary: no idle thread"));
    }

    let _ = splraise_raw(IPL_HIGH);
    arm_intr_cpu_enable();
    cpu_startclock();

    c.set_flags(CPUF_RUNNING);
    event_publish();

    spllower(IPL_NONE);

    crate::sched::sched_toidle::<G>()
}

/// `cpu_halt`: this CPU stops (`ARM_IPI_HALT`) until `CPUF_GO` again.
pub fn cpu_halt() {
    let c = CPUS.get();

    kassert!(!hal::sync::klock::kernel_lock_held()); // KERNEL_ASSERT_UNLOCKED()
    kassert!(!hal::cpu::thread::sched_locked()); // SCHED_ASSERT_UNLOCKED()

    let psw = hal::cpu::intr_disable();

    c.flags
        .fetch_and(!(CPUF_RUNNING | CPUF_PRESENT | CPUF_GO), Ordering::AcqRel);

    if NPSCI > 0 && psci_can_suspend() != 0 {
        psci_cpu_off();
    }

    // If we failed to turn ourselves off using PSCI, declare that we're still present and
    // spin in a low power state until we're told to wake up again by the primary CPU.

    c.set_flags(CPUF_PRESENT);

    // Mask clock interrupts.
    hal::cpu::timer::set_cntv_ctl(hal::cpu::timer::cntv_ctl() | CNTV_CTL_IMASK);

    let mut _count = 0u64;
    while c.flags() & CPUF_GO == 0 {
        if NPSCI > 0 && c.psci_suspend_param.load(Ordering::Relaxed) != 0 {
            // psci_cpu_suspend(ci_psci_suspend_param, start_pa, ci_pa): a powerdown that
            // resumes at `cpu_hatch_secondary` (U31.3, the module's deviations): reported
            // and taken as a failed call.
            let _ = unported!("cpu_halt: psci_cpu_suspend with a resume entry point (SUSPEND)");
            c.psci_suspend_param.store(0, Ordering::Relaxed);
        } else {
            cpu_suspend_cycle();
        }
        _count += 1;
    }

    c.set_flags(CPUF_RUNNING);
    event_publish();

    drop(psw);

    // Unmask clock interrupts.
    hal::cpu::timer::set_cntv_ctl(hal::cpu::timer::cntv_ctl() & !CNTV_CTL_IMASK);
}

/// `arm_send_ipi(ci, id)`: interrupt `id` to CPU `n`, through the controller's sender
/// (`panic(9)` before one: `arm_no_send_ipi`).
pub(crate) fn arm_send_ipi(n: usize, id: i32) {
    match intr_send_ipi_func() {
        Some(f) => f(n, id),
        None => kpanic(format_args!("arm_send_ipi() called: no ipi function")),
    }
}

/// `cpu_kick`: force CPU `n` to enter the kernel.
pub fn cpu_kick(n: usize) {
    if n != me() {
        arm_send_ipi(n, ARM_IPI_NOP);
    }
}

/// `cpu_unidle`: wake CPU `n` from its idle loop. This could send IPI or SEV depending on
/// if the other processor is sleeping (WFI or WFE), in userland, or if the cpu is in other
/// possible wait states?
pub fn cpu_unidle(n: usize) {
    if n != me() {
        arm_send_ipi(n, ARM_IPI_NOP);
    }
}

/// `cpu_suspend_cycle` (`SUSPEND`): `(*cpu_suspend_cycle_fcn)()`.
pub fn cpu_suspend_cycle() {
    match CPU_SUSPEND_CYCLE_FCN.get() {
        Some(f) => f(),
        None => hal::cpu::cpu_wfi(),
    }
}

/// `cpu_suspend_cycle_fcn = f`: a driver's way for a halted or suspended CPU to wait, once.
pub fn set_cpu_suspend_cycle_fcn(f: fn()) {
    let _ = CPU_SUSPEND_CYCLE_FCN.set(f);
}

/// `cpu_init_primary` (`SUSPEND`): the boot processor's way back from `SYSTEM_SUSPEND`.
pub fn cpu_init_primary() {
    // cpu_init(); cpu_startclock(); longjmp(&cpu_suspend_jmpbuf);
    let _ = unported!("cpu_init_primary: SUSPEND (setjmp/longjmp)");
}

/// `cpu_suspend_primary` (`SUSPEND`): suspend the machine on the boot processor.
pub fn cpu_suspend_primary() -> Result<(), sysdefs::base::errno::Errno> {
    Err(unported!(
        "cpu_suspend_primary: SUSPEND (psci_system_suspend, setjmp)"
    ))
}

/// `cpu_resume_secondary` (`SUSPEND`, `MULTIPROCESSOR`): restart CPU `n` after a resume.
pub fn cpu_resume_secondary(n: usize) {
    let _ = n;
    let _ = unported!("cpu_resume_secondary: SUSPEND");
}

// Dynamic voltage and frequency scaling implementation.

/// `cpu_opp_init`: reads the `operating-points-v2` table `phandle` (shared tables once) for
/// CPU `n` and registers the CPU as a cooling device.
pub fn cpu_opp_init(n: usize, phandle: u32) {
    let c = cpu(n);
    // LIST_FOREACH(ot, &opp_tables, ot_list)
    let mut ot = OPP_TABLES.get();
    while let Some(t) = ot {
        if t.ot_phandle == phandle {
            c.opp_table.set(Some(t));
            return;
        }
        ot = t.ot_next.get();
    }

    let node = OF_getnodebyphandle(phandle);
    if node == 0 {
        return;
    }

    if !OF_is_compatible(node, b"operating-points-v2") {
        return;
    }

    let children = || {
        core::iter::successors(Some(OF_child(node)), |&ch| Some(OF_peer(ch)))
            .take_while(|&ch| ch != 0)
            .filter(|&ch| OF_getproplen(ch, b"turbo-mode") != 0)
    };
    let count = children().count();
    if count == 0 {
        return;
    }

    let Some(mut opp) = MArray::new(M_DEVBUF, M_WAITOK, count, |_| Opp::default()) else {
        return;
    };

    for (k, child) in children().enumerate() {
        let opp_hz = OF_getpropint64(child, b"opp-hz", 0);
        let mut values = [0u32; 3];
        let len = OF_getpropintarray(child, b"opp-microvolt", &mut values);
        let mut opp_microvolt = 0;
        if len == 4 || len == 3 * 4 {
            opp_microvolt = values[0];
        }

        // Insert into the array, keeping things sorted.
        let i = opp[..k].iter().position(|o| opp_hz < o.opp_hz).unwrap_or(k);
        opp.copy_within(i..k, i + 1);
        opp[i] = Opp {
            opp_hz,
            opp_microvolt,
        };
    }

    let master = (OF_getproplen(node, b"opp-shared") == 0).then_some(n);
    let new = OppTable {
        ot_next: SyncLink::new(),
        ot_phandle: phandle,
        ot_opp_hz_min: opp[0].opp_hz,
        ot_opp_hz_max: opp[count - 1].opp_hz,
        ot_opp: opp,
        ot_master: master,
    };
    let Some(b) = MBox::new(M_DEVBUF, M_WAITOK, new) else {
        return;
    };
    let ot: &'static OppTable = MBox::leak(b);

    // LIST_INSERT_HEAD(&opp_tables, ot, ot_list): CPUs attach one at a time on the boot CPU.
    ot.ot_next.set(OPP_TABLES.get());
    OPP_TABLES.set(Some(ot));

    c.opp_table.set(Some(ot));
    c.opp_max.store(ot.ot_nopp() - 1, Ordering::Relaxed);
    c.supply.store(
        OF_getpropint(c.node.load(Ordering::Relaxed), b"cpu-supply", 0),
        Ordering::Relaxed,
    );

    // cd = malloc(sizeof(struct cooling_device)); cd_node, cd_cookie = ci,
    // cd_get_level = cpu_opp_get_cooling_level, cd_set_level = cpu_opp_set_cooling_level;
    // cooling_device_register(cd);
    let _ = unported!("cooling_device_register (dev/ofw/ofw_thermal.c)");

    // Do additional checks at mountroot when all the clocks and regulators are available.
    if let Some(dev) = c.dev.get() {
        config_mountroot(
            dev,
            Deferred {
                func: cpu_opp_mountroot,
                arg: None,
            },
        );
    }
}

/// `cpu_opp_mountroot`: checks each table's clock and regulator, picks the initial
/// performance level and installs `cpu_opp_setperf` as `cpu_setperf`.
pub fn cpu_opp_mountroot(_self: &DevRef, _arg: Option<&AnyArc>) {
    // if (cpu_setperf) return; then, per CPU with a table: cpu_opp_kstat_attach (NKSTAT),
    // regulator_enable, clock_get_frequency, clock_set_frequency, regulator_get_voltage and
    // regulator_set_voltage decide whether DVFS works; the first CPU's frequency gives the
    // level; task_set(&cpu_opp_task), cpu_setperf = cpu_opp_setperf, cpu_setperf(perflevel).
    let _ = unported!("cpu_opp_mountroot: cpu_setperf (sched_bsd.c) and ofw_regulator.c");
}

/// `cpu_opp_dotask`: moves every DVFS-capable CPU to its chosen operating point.
pub fn cpu_opp_dotask(_arg: *mut core::ffi::c_void) {
    // Per CPU with a table (the master of a shared one): the clock down before the voltage,
    // or up after it; "DVFS failed" on an error.
    let _ = unported!("cpu_opp_dotask: regulator_set_voltage (ofw_regulator.c)");
}

/// `cpu_opp_setperf`'s choice for one table: the index of the fastest point at or below
/// `level` percent of the table's range.
fn opp_index(ot: &OppTable, level: i32) -> usize {
    let min = ot.ot_opp_hz_min;
    let max = ot.ot_opp_hz_max;
    let level_hz = min + (level as u64 * (max - min)) / 100;
    let mut opp_hz = min;
    for o in ot.ot_opp.iter() {
        if o.opp_hz <= level_hz && o.opp_hz >= opp_hz {
            opp_hz = o.opp_hz;
        }
    }

    // Find index of selected operating point.
    let opp_idx = ot.ot_opp.iter().position(|o| o.opp_hz == opp_hz);
    kassert!(opp_idx.is_some());
    opp_idx.unwrap_or(0)
}

/// `cpu_opp_setperf`: picks each table's operating point for `level` (percent) and lets the
/// task apply them.
pub fn cpu_opp_setperf(level: i32) {
    for (n, c) in CPUS.iter().enumerate() {
        let Some(ot) = c.opp_table.get() else {
            continue;
        };

        // Skip if this table is shared and we're not the master.
        if ot.ot_master.is_some_and(|m| m != n) {
            continue;
        }

        c.opp_idx
            .store(opp_index(ot, level) as i32, Ordering::Relaxed);
    }

    // Update the hardware from a task since setting the regulators might need process
    // context.
    let _ = task_add(&SYSTQ, hal::ds::pin::pin_static(&CPU_OPP_TASK));
}

/// `cpu_opp_get_cooling_level`: CPU `n`'s cooling level.
pub fn cpu_opp_get_cooling_level(n: usize) -> u32 {
    let c = cpu(n);
    // A CPU registers as a cooling device only with a table.
    c.opp_table.get().map_or(0, |ot| {
        (ot.ot_nopp() - c.opp_max.load(Ordering::Relaxed) - 1) as u32
    })
}

/// `cpu_opp_set_cooling_level`: limits CPU `n`'s operating points to cool down.
pub fn cpu_opp_set_cooling_level(n: usize, level: u32) {
    let c = cpu(n);
    let Some(ot) = c.opp_table.get() else {
        return;
    };

    let level = level.min((ot.ot_nopp() - 1) as u32);

    let opp_max = ot.ot_nopp() - level as i32 - 1;
    if c.opp_max.load(Ordering::Relaxed) != opp_max {
        c.opp_max.store(opp_max, Ordering::Relaxed);
        let _ = task_add(&SYSTQ, hal::ds::pin::pin_static(&CPU_OPP_TASK));
    }
}

/// The cells of `prop` of `node`, `len` bytes (`malloc(len, M_TEMP, M_WAITOK)` and
/// `OF_getpropintarray`), at least one cell (zero when the property is short).
fn prop_cells(node: i32, prop: &[u8], len: i32) -> MArray<u32> {
    let n = (len.max(0) as usize / 4).max(1);
    let Some(mut cells) = MArray::new(M_TEMP, M_WAITOK, n, |_| 0u32) else {
        kpanic(format_args!("cpu_psci_init: malloc(M_WAITOK) failed"));
    };
    OF_getpropintarray(node, prop, &mut cells);
    cells
}

/// Whether the idle state `param` (`arm,psci-suspend-param`) is a powerdown state in the
/// format `features` (`psci_features(CPU_SUSPEND)`) says (`cpu.c:2648-2656`); any error
/// status is the original format (the module's deviations).
const fn psci_powerdown(param: u32, features: i32) -> bool {
    if features < 0 || features & PSCI_FEATURE_POWER_STATE_EXT as i32 == 0 {
        param & PSCI_POWER_STATE_POWERDOWN != 0
    } else {
        param & PSCI_POWER_STATE_EXT_POWERDOWN != 0
    }
}

/// `cpu_psci_init`: the shallowest idle state for CPU `n`'s idle loop and the deepest one
/// for its suspend, from the device tree.
pub fn cpu_psci_init(n: usize) {
    let c = cpu(n);
    let node0 = c.node.load(Ordering::Relaxed);

    // Find the shallowest (for now) idle state for this CPU. This should be the first one
    // that is listed. We'll use it in the idle loop.

    let len = OF_getproplen(node0, b"cpu-idle-states");
    if len < 4 {
        return;
    }

    let states = prop_cells(node0, b"cpu-idle-states", len);
    let node = OF_getnodebyphandle(states[0]);
    drop(states);
    if node != 0 {
        let mut param = OF_getpropint(node, b"arm,psci-suspend-param", 0);
        let entry = OF_getpropint(node, b"entry-latency-us", 0);
        let exit = OF_getpropint(node, b"exit-latency-us", 0);
        let residency = OF_getpropint(node, b"min-residency-us", 0);
        c.psci_idle_latency
            .fetch_add(entry + exit + 2 * residency, Ordering::Relaxed);

        // Skip states that stop the local timer (the C clears `ci_psci_idle_param` here and
        // sets it to `param` below anyway: fixed, the module's deviations).
        if OF_getpropbool(node, b"local-timer-stop") {
            c.psci_idle_param.store(0, Ordering::Relaxed);
            param = 0;
        }

        // Skip powerdown states.
        if psci_powerdown(param, psci_features(CPU_SUSPEND)) {
            param = 0;
        }

        if param != 0 {
            c.psci_idle_param.store(param, Ordering::Relaxed);
            CPU_IDLE_CYCLE_FCN.store(IdleCycle::Psci as u8, Ordering::Relaxed);
        }
    }

    // Hunt for the deepest idle state for this CPU. This is fairly complicated as it
    // requires traversing quite a few nodes in the device tree. The first step is to look
    // up the "psci" power domain for this CPU.

    let mut idx = OF_getindex(node0, Some(b"psci"), b"power-domain-names");
    if idx < 0 {
        return;
    }

    let len = OF_getproplen(node0, b"power-domains");
    if len <= 0 {
        return;
    }

    let domains = prop_cells(node0, b"power-domains", len);
    let ndomains = len as usize / 4;
    let mut at = 0;
    while at < ndomains {
        if idx == 0 {
            break;
        }

        let node = OF_getnodebyphandle(domains[at]);
        if node == 0 {
            break;
        }

        let ncells = OF_getpropint(node, b"#power-domain-cells", 0) as usize;
        at += ncells + 1;
        idx -= 1;
    }

    let node = if idx == 0 {
        OF_getnodebyphandle(domains.get(at).copied().unwrap_or(0))
    } else {
        0
    };
    drop(domains);
    if node == 0 {
        return;
    }

    // We found the "psci" power domain. If this power domain has a parent power domain,
    // stash its phandle away for later.

    let cluster = OF_getpropint(node, b"power-domains", 0);

    // Get the deepest idle state for the CPU; this should be the last one that is listed.

    let len = OF_getproplen(node, b"domain-idle-states");
    if len < 4 {
        return;
    }

    let states = prop_cells(node, b"domain-idle-states", len);
    let node = OF_getnodebyphandle(states[len as usize / 4 - 1]);
    drop(states);
    if node == 0 {
        return;
    }

    c.psci_suspend_param.store(
        OF_getpropint(node, b"arm,psci-suspend-param", 0),
        Ordering::Relaxed,
    );

    // Qualcomm Snapdragon always seem to operate in OS Initiated mode. This means that the
    // last CPU to suspend can pick the idle state that powers off the entire cluster. In
    // our case that will always be the primary CPU.

    if c.flags.load(Ordering::Relaxed) & CPUF_AP != 0 {
        return;
    }

    let node = OF_getnodebyphandle(cluster);
    if node == 0 {
        return;
    }

    // Get the deepest idle state for the cluster; this should be the last one that is
    // listed. (The C reads the cluster's property with the CPU's `len`, as here.)

    let states = prop_cells(node, b"domain-idle-states", len);
    let node = OF_getnodebyphandle(states[len as usize / 4 - 1]);
    drop(states);
    if node == 0 {
        return;
    }

    c.psci_suspend_param.store(
        OF_getpropint(node, b"arm,psci-suspend-param", 0),
        Ordering::Relaxed,
    );
}

/// `cpu_idle_enter()`: the idle thread looks at its run queues with interrupts masked, so that
/// one between the look and the `wfi` wakes the `wfi`.
pub fn cpu_idle_enter() {
    core::mem::forget(hal::cpu::intr_disable()); // until cpu_idle_leave
}

/// `cpu_idle_cycle()`: `(*cpu_idle_cycle_fcn)()`, `cpu_wfi` or [`cpu_psci_idle_cycle`]
/// (`machdep.c`'s pointer, which `cpu_psci_init` sets); then the interrupt that ended the wait
/// is let in, and they are masked again for the next look.
pub fn cpu_idle_cycle() {
    if CPU_IDLE_CYCLE_FCN.load(Ordering::Relaxed) == IdleCycle::Psci as u8 {
        cpu_psci_idle_cycle();
    } else {
        hal::cpu::cpu_wfi();
    }
    hal::cpu::intr_enable();
    core::mem::forget(hal::cpu::intr_disable());
}

/// `cpu_idle_leave()`: the idle thread found work.
pub fn cpu_idle_leave() {
    hal::cpu::intr_enable();
}

/// `cpu_psci_idle_cycle`'s update of the running CPU's sleep estimate after an idle period
/// of `itime` microseconds: `ci_last_itime`, then `ci_prev_sleep = (prev + prev / 2 +
/// itime / 2) / 2`.
fn idle_update(c: &Cpu, itime: u64) {
    c.last_itime.store(itime, Ordering::Relaxed);
    let itime = itime >> 1;
    let prev = c.prev_sleep.load(Ordering::Relaxed);
    c.prev_sleep
        .store((prev + (prev >> 1) + itime) >> 1, Ordering::Relaxed);
}

/// `cpu_psci_idle_cycle`: `cpu_idle_cycle_fcn` with a PSCI idle state: suspend when the
/// last sleeps were long enough to pay for it, `wfi` otherwise; tracks the sleep time.
pub fn cpu_psci_idle_cycle() {
    let c = CPUS.get();

    let start = crate::time::tc::microuptime();

    if c.prev_sleep.load(Ordering::Relaxed) > u64::from(c.psci_idle_latency.load(Ordering::Relaxed))
    {
        // psci_cpu_suspend(ci->ci_psci_idle_param, 0, 0): a standby state; when it did not
        // wait (refused, or the firmware's error), `wfi` (the module's deviations).
        if standby_failed(psci_cpu_standby(c.psci_idle_param.load(Ordering::Relaxed))) {
            hal::cpu::cpu_wfi();
        }
    } else {
        hal::cpu::cpu_wfi();
    }

    let stop = crate::time::tc::microuptime();
    // timersub(&stop, &start, &stop); itime = stop.tv_sec * 1000000 + stop.tv_usec
    let itime = (stop.tv_sec - start.tv_sec) * 1_000_000 + (stop.tv_usec - start.tv_usec);
    idle_update(c, itime as u64);
}

/// Whether a standby call did not wait (its status not `PSCI_SUCCESS`: refused by `hal`, no
/// firmware, or the firmware's error), so the idle cycle waits with `wfi` instead.
const fn standby_failed(status: i32) -> bool {
    status != PSCI_SUCCESS
}

/// `cpu_kstat_attach` (`NKSTAT`): the `mach` kstat (implementer, part, revision,
/// capacity).
pub fn cpu_kstat_attach(n: usize) {
    let _ = n;
    let _ = unported!("cpu_kstat_attach: kstat_create (dev/kstat.c)");
}

/// `cpu_opp_kstat_attach` (`NKSTAT`): the `dt-opp` kstat (frequency, supply voltage).
pub fn cpu_opp_kstat_attach(n: usize) {
    let _ = n;
    let _ = unported!("cpu_opp_kstat_attach: kstat_create (dev/kstat.c)");
}

/// `CPU_IS_PRIMARY(ci)` of CPU `n`.
pub fn is_primary(n: usize) -> bool {
    CPUS.cpu(n)
        .is_some_and(|c| c.flags.load(Ordering::Relaxed) & CPUF_PRIMARY != 0)
}

/// `CPU_IS_RUNNING(ci)` of CPU `n`.
pub fn is_running(n: usize) -> bool {
    CPUS.cpu(n)
        .is_some_and(|c| c.flags.load(Ordering::Relaxed) & CPUF_RUNNING != 0)
}

/// `ci->ci_cputype` of CPU `n` (`CPUTYP_*`; 0 before its attach).
pub fn cputype(n: usize) -> i32 {
    CPUS.cpu(n).map_or(0, |c| c.cputype.load(Ordering::Relaxed))
}

impl<G: ProcGlue, C: CpuInfos> Driver for CpuDriver<G, C> {
    const NAME: &'static [u8] = b"cpu";
    const CLASS: Devclass = DV_DULL;
    type Bus = Fdt;
    type Softc = CpuDev;

    fn units() -> &'static UnitTable {
        &CPU_UNITS
    }
    fn softc(_id: &Ident<'_>) -> CpuDev {
        CpuDev
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, fa: &FdtArgs) -> i32 {
        cpu_match(fa)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, _sc: &CpuDev, fa: &FdtArgs) {
        cpu_attach::<G, C>(dev, fa);
    }
}

/// A CPU's name in its identification lines: `cpu<number>` (`dv_xname`, the number being
/// the device's unit).
struct CpuName(usize);

impl fmt::Display for CpuName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "cpu{}", self.0)
    }
}

/// `snprintf`'s buffer for `cpu_model`: what fits in 63 bytes is kept.
struct ModelBuf {
    buf: [u8; 64],
    len: usize,
}

impl ModelBuf {
    const fn new() -> Self {
        Self {
            buf: [0; 64],
            len: 0,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl Write for ModelBuf {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let room = self.buf.len() - 1 - self.len;
        let n = s.len().min(room);
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

/// The `qemu` self-check of the application processors (LZ's M11a exit criterion, not
/// OpenBSD's): while an AP hatches it reads a kernel window the boot processor then remaps
/// under it (the TLB invalidation must be broadcast to reach it); once all run, each takes an
/// `ARM_IPI_NOP`. Its line is LZ's.
#[cfg(all(feature = "qemu", target_os = "none"))]
mod selfcheck {
    use core::sync::atomic::{AtomicU32, Ordering};

    use hal::cpu::qemu::TlbWindow;
    use hal::mem::kmbuf::KmBuf;
    use hal::sync::slot::ReadMostly;

    use super::{CPUF_AP, CPUF_RUNNING, CPUS, GoWait, arm_send_ipi, delay, printf};
    use crate::dev::arm64::agintc::agintc_ipi_count;
    use crate::dev::arm64::ampintc::ampintc_ipi_count;
    use crate::dev::arm64::intr::ARM_IPI_NOP;

    /// The value of the page the window maps first.
    const OLD: u32 = 0x1111_1111;
    /// The value of the page the window maps after the remap.
    const NEW: u32 = 0x2222_2222;

    /// The window while an AP hatches, `None` otherwise.
    static WINDOW: ReadMostly<Option<TlbWindow>> = ReadMostly::new(None);
    /// 1: the AP read through the window; 2: the boot processor remapped it.
    static STAGE: AtomicU32 = AtomicU32::new(0);
    /// What the AP read after the remap.
    static SEEN: AtomicU32 = AtomicU32::new(0);
    /// How many APs saw the remap.
    static TLB_OK: AtomicU32 = AtomicU32::new(0);

    /// One page of the kernel, every word `val`, kept for ever (a boot-time test, as LZ's).
    fn page(val: u32) -> Option<&'static [AtomicU32]> {
        let b = KmBuf::alloc_wired(
            crate::vm::km::page_memory(),
            sysdefs::base::param::PAGE_SIZE,
            true,
        )?;
        Some(b.leak_slice(|_| AtomicU32::new(val)))
    }

    /// Before `CPUF_GO`: a fresh window mapped to a page holding `OLD`; whether there is one.
    pub(super) fn prepare() -> bool {
        let (Some(old), Some(new)) = (page(OLD), page(NEW)) else {
            return false;
        };
        let Some(w) = crate::vm::km::tlb_window(old, new) else {
            return false;
        };
        STAGE.store(0, Ordering::Relaxed);
        SEEN.store(0, Ordering::Relaxed);
        drop(WINDOW.replace(Some(w)));
        true
    }

    /// The AP's half, in `cpu_init_secondary` before `CPUF_RUNNING`: read, wait for the
    /// remap, read again.
    pub(super) fn hatch() {
        let w = WINDOW.read();
        let Some(win) = w.as_ref() else {
            return;
        };
        let _ = win.read();
        STAGE.store(1, Ordering::Release);
        while STAGE.load(Ordering::Acquire) != 2 {
            core::hint::spin_loop();
        }
        SEEN.store(win.read(), Ordering::Release);
    }

    /// After `CPUF_GO`: once the AP has read through the window, move it to the new page
    /// (the entry replaced, its old translation shot down on every CPU) and let the AP read
    /// again. There is no timeout: `cpu_boot_secondary` waits for `CPUF_RUNNING` without one
    /// anyway, and remapping before the AP's first read (as a 10 s timeout once did, while the
    /// AP slept in `wfe` after QEMU lost its `sev`, before the event stream) moves the window
    /// under it. `wait` says when it takes too long.
    pub(super) fn remap(wait: &mut GoWait) {
        while STAGE.load(Ordering::Acquire) != 1 {
            delay(100);
            wait.turn();
        }
        if let Some(w) = WINDOW.read().as_ref() {
            w.remap();
        }
        STAGE.store(2, Ordering::Release);
    }

    /// After `CPUF_RUNNING`: what the AP saw. `hatch` runs before the AP sets `CPUF_RUNNING`,
    /// so the AP is done with the window, which goes (`pmap_kremove`).
    pub(super) fn finish() {
        if SEEN.load(Ordering::Acquire) == NEW {
            TLB_OK.fetch_add(1, Ordering::Relaxed);
        }
        drop(WINDOW.replace(None));
    }

    /// Once every AP runs: an `ARM_IPI_NOP` to each, seen by its handler; the summary.
    ///
    /// `main` holds the kernel lock here, and each AP's idle thread first takes it in
    /// `proc_trampoline_mi` with its interrupts still masked, so the boot CPU lets go of the
    /// lock while it waits for the handlers and takes it back afterwards.
    pub(super) fn ipis() {
        let hold = hal::sync::klock::release_all();
        ipis_unlocked();
        hal::sync::klock::acquire_count(hold);
    }

    /// The IPI handler's count of whichever GIC attached: agintc(4) on a GICv3, ampintc(4)
    /// otherwise (the other's is 0: it never attached).
    fn ipi_count() -> u64 {
        agintc_ipi_count() + ampintc_ipi_count()
    }

    /// [`ipis`] without the kernel lock.
    fn ipis_unlocked() {
        let mut aps = 0;
        let mut running = 0;
        let mut ipi_ok = 0;

        for (n, c) in CPUS.iter().enumerate() {
            let flags = c.flags.load(Ordering::Acquire);
            if flags & CPUF_AP == 0 {
                continue;
            }
            aps += 1;
            if flags & CPUF_RUNNING != 0 {
                running += 1;
            }
            let before = ipi_count();
            arm_send_ipi(n, ARM_IPI_NOP);
            let mut timeout = 1000;
            while ipi_count() == before && timeout > 0 {
                delay(1000);
                timeout -= 1;
            }
            if ipi_count() != before {
                ipi_ok += 1;
            }
        }

        printf(format_args!(
            "cpu: {} of {} application processors running, tlb shootdown seen by {}, ipi nop seen by {}\n",
            running,
            aps,
            TLB_OK.load(Ordering::Relaxed),
            ipi_ok
        ));
    }
}
// The record array stays small in `.bss` (the brief's bound: 64 KiB).
const _: () = assert!(size_of::<PerCpu<Cpu>>() <= 64 * 1024);

/// Forgets the previous CPU's registers `cpu_identify` compares with (tests: each sets a CPU
/// of its own).
#[cfg(test)]
fn prev_id_test_reset() {
    for p in &PREV_ID {
        p.store(0, Ordering::Relaxed);
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;
    use std::sync::{MutexGuard, PoisonError};

    use crate::dev::fdt::pscivar::PSCI_NOT_SUPPORTED;
    use crate::dev::ofw::fdt::OF_finddevice;
    use crate::dev::ofw::fdt::testfdt::{FdtBuilder, TreeGuard, install};
    use hal::cpu::ident::{HostIdRegs, set_regs};

    /// The identification's globals (the previous CPU's registers, the views) are the
    /// process's: the tests that identify take turns (with `kernel::trap`'s).
    fn ident_lock() -> MutexGuard<'static, ()> {
        crate::testutil::install();
        crate::trap::ID_VIEWS_TEST
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// `CCSIDR_EL1` in the 32-bit format: `sets` sets of `ways` ways of 64-byte lines.
    const fn ccsidr(sets: u64, ways: u64) -> u64 {
        ((sets - 1) << 13) | ((ways - 1) << 3) | 2
    }

    /// QEMU's `cortex-a72` as `cpu_identify` reads it (the lines of a boot on the base:
    /// `cpu0 at mainbus0 mpidr 0: ARM Cortex-A72 r0p3`, its caches and features).
    fn cortex_a72() -> HostIdRegs {
        let mut r = HostIdRegs::INIT;
        r.id = IdRegs {
            midr: 0x410f_d083,
            mpidr: 0x8000_0000,
            ctr: 0x8444_c004,
            clidr: 0x0a20_0023,
            isar0: 0x0001_1120,
            mmfr0: 0x0000_1124,
            pfr0: 0x0000_2222,
            ..IdRegs::ZERO
        };
        r.ccsidr[0] = [ccsidr(128, 4), ccsidr(256, 3)];
        r.ccsidr[1] = [ccsidr(1024, 16), 0];
        r
    }

    /// QEMU's `neoverse-n2` as far as the mitigations read it.
    fn neoverse_n2() -> IdRegs {
        IdRegs {
            midr: 0x410f_d493,
            ..IdRegs::ZERO
        }
    }

    #[test]
    fn the_tables_name_the_parts() {
        let name = |midr: u64| {
            let i = CPU_IMPLEMENTERS.iter().find(|i| i.id == cpu_impl(midr))?;
            let c = i.corelist.iter().find(|c| c.id == cpu_part(midr))?;
            Some((i.name, c.name))
        };
        assert_eq!(name(0x410f_d083), Some(("ARM", "Cortex-A72")));
        assert_eq!(name(0x410f_d493), Some(("ARM", "Neoverse N2")));
        assert_eq!(name(0x611f_0230), Some(("Apple", "Firestorm")));
        assert_eq!(name(0x6d0f_d490), Some(("Microsoft", "Azure Cobalt 100")));
        assert_eq!(name(0x410f_d0f0), None);
        assert_eq!(name(0x990f_d080), None);
        assert_eq!((cpu_var(0x413f_d083), cpu_rev(0x413f_d083)), (3, 3));
    }

    #[test]
    fn a_cortex_a72_identifies_as_the_boot_printed() {
        let _g = ident_lock();
        prev_id_test_reset();
        set_regs(cortex_a72());
        capture_views(&ident::read());
        let mut out = String::new();
        // A secondary's record (no CPUF_PRIMARY): hw.model is the sysctl test's.
        let n = 200;
        cpu(n).flags.store(CPUF_AP, Ordering::Relaxed);
        cpu_identify(&mut out, n);
        assert_eq!(
            out,
            " ARM Cortex-A72 r0p3\n\
             cpu200: 48KB 64b/line 3-way L1 PIPT I-cache, 32KB 64b/line 4-way L1 D-cache\n\
             cpu200: 1024KB 64b/line 16-way L2 cache\n\
             cpu200: CRC32,SHA2,SHA1,AES+PMULL,ASID16"
        );
        // The same registers again: no feature line (the C's skip of an identical CPU).
        let mut again = String::new();
        cpu_identify(&mut again, n);
        assert!(!again.contains("CRC32"), "{again}");
        // The branch predictor: Cortex-A72 lets the firmware decide; BHB: the 8-loop.
        assert_eq!(cpu(n).flush_bp(), FlushBp::Firmware);
        assert_eq!(
            ident::bhb_mitigation(hal::cpu::curcpu()),
            Some(BhbMitigation::Loop8)
        );
        set_regs(HostIdRegs::INIT);
    }

    #[test]
    fn a_cpu_unlike_the_views_prints_mismatched() {
        let _g = ident_lock();
        prev_id_test_reset();
        let mut r = cortex_a72();
        set_regs(r);
        capture_views(&ident::read());
        r.id.isar1 = ID_AA64ISAR1_SB_IMPL;
        // SpecSEI may differ: no line for it.
        r.id.mmfr1 = ID_AA64MMFR1_SPECSEI_IMPL;
        set_regs(r);
        let mut out = String::new();
        let n = 201;
        cpu_identify(&mut out, n);
        assert!(
            out.contains("\ncpu201: mismatched ID_AA64ISAR1_EL1"),
            "{out}"
        );
        assert!(!out.contains("ID_AA64MMFR1_EL1"), "{out}");
        assert!(out.contains(",SB,"), "{out}");
        set_regs(HostIdRegs::INIT);
    }

    #[test]
    fn an_unknown_part_prints_its_midr() {
        let _g = ident_lock();
        prev_id_test_reset();
        let mut r = HostIdRegs::INIT;
        r.id.midr = 0x420f_1230;
        set_regs(r);
        let mut out = String::new();
        cpu_identify(&mut out, 202);
        assert!(out.starts_with(" Unknown, MIDR 0x420f1230"), "{out}");
        set_regs(HostIdRegs::INIT);
    }

    #[test]
    fn spectre_v2_follows_the_c() {
        let c = cpu(203);
        let id = |midr: u64, pfr0: u64| IdRegs {
            midr,
            pfr0,
            ..IdRegs::ZERO
        };
        // Cortex-A53 and Kryo 4xx Silver: not vulnerable.
        cpu_mitigate_spectre_v2(c, &id(0x410f_d034, 0));
        assert_eq!(c.flush_bp(), FlushBp::Noop);
        cpu_mitigate_spectre_v2(c, &id(0x510f_8050, 0));
        assert_eq!(c.flush_bp(), FlushBp::Noop);
        // Cortex-A72: the firmware decides, unless CSV2 says not vulnerable.
        cpu_mitigate_spectre_v2(c, &id(0x410f_d083, 0));
        assert_eq!(c.flush_bp(), FlushBp::Firmware);
        cpu_mitigate_spectre_v2(c, &id(0x410f_d083, ID_AA64PFR0_CSV2_IMPL));
        assert_eq!(c.flush_bp(), FlushBp::Noop);
    }

    #[test]
    fn spectre_bhb_follows_the_c() {
        let c = cpu(204);
        let m = |id: IdRegs| spectre_bhb_choice(c, &id);
        let arm = |part: u64| IdRegs {
            midr: 0x410f_0000 | (part << 4),
            ..IdRegs::ZERO
        };
        assert_eq!(m(arm(CORTEX_A57)), BhbMitigation::Loop8);
        assert_eq!(m(arm(CORTEX_A72)), BhbMitigation::Loop8);
        assert_eq!(m(arm(NEOVERSE_N1)), BhbMitigation::Loop24);
        assert_eq!(m(neoverse_n2()), BhbMitigation::Loop32);
        assert_eq!(m(arm(CORTEX_X925)), BhbMitigation::Loop132);
        assert_eq!(
            m(IdRegs {
                midr: 0xc00f_ac30,
                ..IdRegs::ZERO
            }),
            BhbMitigation::Loop11
        );
        // No loop, no firmware workaround (no psci): none.
        assert_eq!(m(arm(CORTEX_A53)), BhbMitigation::None);
        // CLRBHB is preferred; ECBHB and CSV2_HCXT say not vulnerable.
        let mut id = arm(CORTEX_A72);
        id.isar2 = ID_AA64ISAR2_CLRBHB_IMPL;
        assert_eq!(m(id), BhbMitigation::Clrbhb);
        id.mmfr1 = ID_AA64MMFR1_ECBHB_IMPL;
        assert_eq!(m(id), BhbMitigation::None);
        let mut id = arm(CORTEX_A72);
        id.pfr0 = ID_AA64PFR0_CSV2_HCXT;
        assert_eq!(m(id), BhbMitigation::None);
    }

    #[test]
    fn spectre_bhb_takes_the_firmware_when_no_loop_fits() {
        let c = cpu(210);
        let a53 = IdRegs {
            midr: 0x410f_d034,
            ..IdRegs::ZERO
        };
        // A CPU without a loop whose firmware needs WORKAROUND_3: the conduit's table, and no
        // branch predictor flush of its own.
        c.set_flush_bp(FlushBp::Firmware);
        assert_eq!(
            spectre_bhb_choice_with(c, &a53, || true, || PSCI_METHOD_HVC),
            BhbMitigation::PsciHvc
        );
        assert_eq!(c.flush_bp(), FlushBp::Noop);
        assert_eq!(
            spectre_bhb_choice_with(c, &a53, || true, || PSCI_METHOD_SMC),
            BhbMitigation::PsciSmc
        );
        // The firmware not needing it: none, the flush untouched.
        c.set_flush_bp(FlushBp::Firmware);
        assert_eq!(
            spectre_bhb_choice_with(c, &a53, || false, || PSCI_METHOD_SMC),
            BhbMitigation::None
        );
        assert_eq!(c.flush_bp(), FlushBp::Firmware);
        // A CPU with a loop never asks the firmware.
        let a72 = IdRegs {
            midr: 0x410f_d083,
            ..IdRegs::ZERO
        };
        assert_eq!(
            spectre_bhb_choice_with(c, &a72, || unreachable!(), || PSCI_METHOD_SMC),
            BhbMitigation::Loop8
        );
    }

    #[test]
    fn spectre_v4_follows_the_c() {
        let arm = |part: u64, pfr1: u64| IdRegs {
            midr: 0x410f_0000 | (part << 4),
            pfr1,
            ..IdRegs::ZERO
        };
        assert!(!spectre_v4_needs_firmware(&arm(CORTEX_A55, 0)));
        assert!(spectre_v4_needs_firmware(&arm(CORTEX_A72, 0)));
        assert!(!spectre_v4_needs_firmware(&arm(
            CORTEX_A72,
            ID_AA64PFR1_SSBS_PSTATE
        )));
    }

    #[test]
    fn the_cleanup_masks_the_views_and_computes_hwcap() {
        let _g = ident_lock();
        let r = cortex_a72();
        set_regs(r);
        capture_views(&r.id);
        let (hwcap, hwcap2) = clean_views();
        // The Cortex-A72's AES, PMULL, SHA1, SHA2 and CRC32, beside FP and ASIMD.
        assert_eq!(
            hwcap,
            HWCAP_FP
                | HWCAP_ASIMD
                | HWCAP_AES
                | HWCAP_PMULL
                | HWCAP_SHA1
                | HWCAP_SHA2
                | HWCAP_CRC32
        );
        assert_eq!(hwcap2, 0);
        // The views userland reads: ISAR0 whole but TLB, PFR0's EL fields gone, MMFR0 ECV
        // alone.
        assert_eq!(CPU_ID_AA64ISAR0.load(Ordering::Relaxed), 0x0001_1120);
        assert_eq!(CPU_ID_AA64PFR0.load(Ordering::Relaxed), 0);
        assert_eq!(CPU_ID_AA64MMFR0.load(Ordering::Relaxed), 0);
        // The emulated `mrs` answers the views.
        assert_eq!(crate::trap::id_value(6, 0, || 0), Some(0x0001_1120));
        set_regs(HostIdRegs::INIT);
    }

    #[test]
    fn lenovo_x13s_loses_pointer_authentication() {
        assert!(lenovo_x13s(Some(b"LENOVO\0"), Some(b"21BXCTO1WW")));
        assert!(lenovo_x13s(Some(b"LENOVO"), Some(b"21BY0001")));
        assert!(!lenovo_x13s(Some(b"LENOVO"), Some(b"20XY")));
        assert!(!lenovo_x13s(None, Some(b"21BX")));
        assert!(!lenovo_x13s(Some(b"QEMU"), None));
    }

    #[test]
    fn cpu_init_wants_follow_the_views() {
        let _g = ident_lock();
        let mut r = HostIdRegs::INIT;
        r.id.isar1 = ID_AA64ISAR1_API_PAC | ID_AA64ISAR1_GPI_IMPL;
        r.id.pfr1 = ID_AA64PFR1_BT_IMPL;
        r.id.pfr0 = ID_AA64PFR0_SVE_IMPL;
        set_regs(r);
        capture_views(&r.id);
        cpu_init();
        assert_eq!(
            hal::cpu::ident::regs().enabled,
            Some(Enable {
                pauth: true,
                pacga: true,
                bti: true,
                sve: true
            })
        );
        set_regs(HostIdRegs::INIT);
        capture_views(&IdRegs::ZERO);
        cpu_init();
        assert_eq!(hal::cpu::ident::regs().enabled, Some(Enable::default()));
    }

    /// The address keys and the generic key are two wishes, each by any of its three
    /// algorithms; on the Lenovo X13s (`cpu.c:1744-1753`), whose CPUs have the architected
    /// ones, both are false, so `hal` enables nothing and writes no key register there.
    #[test]
    fn the_keys_wanted_are_the_views_and_none_on_the_x13s() {
        let _g = ident_lock();
        let wants = |isar1, isar2| {
            capture_views(&IdRegs {
                isar1,
                isar2,
                ..IdRegs::ZERO
            });
            let w = init_wants();
            (w.pauth, w.pacga)
        };
        for (isar1, isar2, want) in [
            (0, 0, (false, false)),
            (ID_AA64ISAR1_APA_PAC, 0, (true, false)),
            (ID_AA64ISAR1_API_PAC, 0, (true, false)),
            (0, ID_AA64ISAR2_APA3_PAC, (true, false)),
            (ID_AA64ISAR1_GPA_IMPL, 0, (false, true)),
            (ID_AA64ISAR1_GPI_IMPL, 0, (false, true)),
            (0, ID_AA64ISAR2_GPA3_IMPL, (false, true)),
        ] {
            assert_eq!(wants(isar1, isar2), want, "{isar1:#x} {isar2:#x}");
        }
        let architected = ID_AA64ISAR1_APA_PAC | ID_AA64ISAR1_GPA_IMPL;
        assert_eq!(wants(architected, 0), (true, true));
        mask_pauth(Some(b"LENOVO\0"), Some(b"21BXCTO1WW\0"));
        let x13s = init_wants();
        assert_eq!((x13s.pauth, x13s.pacga), (false, false));
        capture_views(&IdRegs::ZERO);
    }

    /// `ci_cputype`, which `bsd`'s arm64 `Machine::ci_cputype` forwards to the scheduler's
    /// `sched_blockcpu` tests (`hw.blockcpu`, `hw.smt`: `kern_sched.c:157,663,864`):
    /// `cpu_classify`'s class of each attached CPU.
    #[test]
    fn cputype_answers_the_classification() {
        // The host's attached CPUs (every slot up to MAXCPUS on the host double): a P core
        // of no known capacity is CPUTYP_P, the scheduler's blockable P type.
        let n = 211;
        cpu(n).capacity.store(0, Ordering::Relaxed);
        cpu(n).cputype.store(cpu_class(0, 1000), Ordering::Relaxed);
        assert_eq!(cputype(n), CPUTYP_P);
        assert_ne!(cputype(n) & CPUTYP_P, 0);
        cpu(n)
            .cputype
            .store(cpu_class(500, 1000), Ordering::Relaxed);
        assert_eq!(cputype(n), CPUTYP_E);
        assert_eq!(cputype(n) & CPUTYP_P, 0);
        assert_eq!(cputype(MAXCPUS), 0);
    }

    #[test]
    fn cpu_classify_splits_at_80_and_30_percent() {
        assert_eq!(cpu_class(0, 1000), CPUTYP_P);
        assert_eq!(cpu_class(1000, 1000), CPUTYP_P);
        assert_eq!(cpu_class(801, 1000), CPUTYP_P);
        assert_eq!(cpu_class(800, 1000), CPUTYP_E);
        assert_eq!(cpu_class(301, 1000), CPUTYP_E);
        assert_eq!(cpu_class(300, 1000), CPUTYP_L);
        assert_eq!(cpu_class(1, 1000), CPUTYP_L);
    }

    #[test]
    fn the_model_buffer_keeps_63_bytes() {
        let mut m = ModelBuf::new();
        kprintf!(m, "{} {}", "ARM", "Cortex-A72");
        assert_eq!(m.as_bytes(), b"ARM Cortex-A72");
        let mut m = ModelBuf::new();
        for _ in 0..10 {
            kprintf!(m, "0123456789");
        }
        assert_eq!(m.as_bytes().len(), 63);
    }

    #[test]
    fn the_firmware_flush_is_decided_once() {
        use core::cell::Cell;
        // The firmware's answer (psci's own test covers the SMCCC 1.1 decision): needed, so
        // the workaround from now on; the first call made it already (psci_flush_bp's).
        let c = cpu(205);
        let calls = Cell::new(0);
        c.set_flush_bp(FlushBp::Firmware);
        flush_bp_with(c, || true, || calls.set(calls.get() + 1));
        assert_eq!(c.flush_bp(), FlushBp::Workaround1);
        assert_eq!(calls.get(), 0);
        flush_bp_with(c, || unreachable!(), || calls.set(calls.get() + 1));
        flush_bp_with(c, || unreachable!(), || calls.set(calls.get() + 1));
        assert_eq!(calls.get(), 2);
        // Not needed: none, for good; a no-op CPU and an unidentified one do nothing.
        c.set_flush_bp(FlushBp::Firmware);
        flush_bp_with(c, || false, || calls.set(calls.get() + 1));
        assert_eq!(c.flush_bp(), FlushBp::FirmwareNone);
        for f in [FlushBp::FirmwareNone, FlushBp::Noop, FlushBp::Unset] {
            c.set_flush_bp(f);
            flush_bp_with(c, || unreachable!(), || calls.set(calls.get() + 1));
        }
        assert_eq!(calls.get(), 2);
        // Without psci(4) the workaround is not implemented: none.
        c.set_flush_bp(FlushBp::Firmware);
        cpu_flush_bp_psci(c, psci_flush_bp);
        assert_eq!(c.flush_bp(), FlushBp::FirmwareNone);
        assert_eq!(
            FlushBp::of(FlushBp::Workaround1 as u8),
            FlushBp::Workaround1
        );
        assert_eq!(FlushBp::of(9), FlushBp::Unset);
    }

    #[test]
    fn powerdown_states_by_the_firmwares_format() {
        // The original format (or no PSCI_FEATURES): bit 16.
        assert!(psci_powerdown(1 << 16, PSCI_NOT_SUPPORTED));
        assert!(psci_powerdown(1 << 16, 0));
        assert!(!psci_powerdown(1 << 30, 0));
        // The extended format: bit 30.
        assert!(psci_powerdown(1 << 30, 2));
        assert!(!psci_powerdown((1 << 16) | 1, 2));
        // Another error status (-2, bit 1 set) is the original format: hardening against a
        // firmware outside the PSCI contract, which the C would read as the extended one.
        assert!(psci_powerdown(1 << 16, -2));
        // A standby that did not wait falls back to wfi.
        assert!(standby_failed(PSCI_NOT_SUPPORTED));
        assert!(standby_failed(-2));
        assert!(!standby_failed(PSCI_SUCCESS));
    }

    #[test]
    fn the_idle_estimate_is_the_cs() {
        let c = cpu(206);
        c.prev_sleep.store(100, Ordering::Relaxed);
        idle_update(c, 40);
        assert_eq!(c.last_itime.load(Ordering::Relaxed), 40);
        // (100 + 50 + 20) >> 1
        assert_eq!(c.prev_sleep.load(Ordering::Relaxed), 85);
    }

    /// A `/cpus` tree: `cpu@0` with the idle states `states` (each `(phandle, param,
    /// local-timer-stop)`), the first listed in its `cpu-idle-states`, and a `psci` power
    /// domain whose deepest state has the parameter 0x4010_0033.
    fn idle_tree(states: &[(u32, u32, bool)]) -> TreeGuard {
        let mut b = FdtBuilder::new();
        b.begin(b"");
        b.begin(b"cpus");
        b.begin(b"cpu@0");
        b.prop(b"device_type", b"cpu\0");
        let first: std::vec::Vec<u32> = states.iter().map(|s| s.0).collect();
        b.prop_cells(b"cpu-idle-states", &first);
        b.prop(b"power-domain-names", b"psci\0");
        b.prop_cells(b"power-domains", &[0x60]);
        b.end();
        b.end();
        b.begin(b"idle-states");
        for &(ph, param, stop) in states {
            b.begin(b"state");
            b.prop_cells(b"phandle", &[ph]);
            b.prop_cells(b"arm,psci-suspend-param", &[param]);
            b.prop_cells(b"entry-latency-us", &[10]);
            b.prop_cells(b"exit-latency-us", &[20]);
            b.prop_cells(b"min-residency-us", &[100]);
            if stop {
                b.prop(b"local-timer-stop", b"");
            }
            b.end();
        }
        b.begin(b"deep");
        b.prop_cells(b"phandle", &[0x70]);
        b.prop_cells(b"arm,psci-suspend-param", &[0x4010_0033]);
        b.end();
        b.end();
        b.begin(b"pd");
        b.prop_cells(b"phandle", &[0x60]);
        b.prop_cells(b"#power-domain-cells", &[0]);
        b.prop_cells(b"domain-idle-states", &[0x70]);
        b.end();
        b.end();
        install(b.finish())
    }

    #[test]
    fn psci_init_takes_a_standby_state_and_the_deepest_domain_state() {
        let _g = ident_lock();
        let n = 207;
        let c = cpu(n);
        {
            let _t = idle_tree(&[(0x50, 0x0000_0001, false)]);
            c.node
                .store(OF_finddevice(b"/cpus/cpu@0"), Ordering::Relaxed);
            c.flags.store(CPUF_AP, Ordering::Relaxed);
            cpu_psci_init(n);
        }
        assert_eq!(c.psci_idle_param.load(Ordering::Relaxed), 1);
        assert_eq!(c.psci_idle_latency.load(Ordering::Relaxed), 230);
        assert_eq!(c.psci_suspend_param.load(Ordering::Relaxed), 0x4010_0033);
        assert_eq!(
            CPU_IDLE_CYCLE_FCN.load(Ordering::Relaxed),
            IdleCycle::Psci as u8
        );
        CPU_IDLE_CYCLE_FCN.store(IdleCycle::Wfi as u8, Ordering::Relaxed);
    }

    #[test]
    fn psci_init_skips_powerdown_and_timer_stopping_states() {
        let _g = ident_lock();
        for (n, state) in [(208, (0x51, 1 << 16, false)), (209, (0x52, 2, true))] {
            let c = cpu(n);
            {
                let _t = idle_tree(&[state]);
                c.node
                    .store(OF_finddevice(b"/cpus/cpu@0"), Ordering::Relaxed);
                cpu_psci_init(n);
            }
            // The C's local-timer-stop clears the parameter and then sets it anyway
            // (cpu.c:2644-2659); here the state is skipped (the module's deviations).
            assert_eq!(c.psci_idle_param.load(Ordering::Relaxed), 0, "cpu{n}");
            assert_eq!(
                CPU_IDLE_CYCLE_FCN.load(Ordering::Relaxed),
                IdleCycle::Wfi as u8
            );
        }
    }

    #[test]
    fn cpu_match_takes_cpu_nodes() {
        let _g = ident_lock();
        let mut b = FdtBuilder::new();
        b.begin(b"");
        b.begin(b"cpu@0");
        b.prop(b"device_type", b"cpu\0");
        b.end();
        b.begin(b"memory@0");
        b.prop(b"device_type", b"memory\0");
        b.end();
        b.end();
        let _t = install(b.finish());
        let root = crate::dev::arm64::fdt::FdtBus::root();
        let fa = |path: &[u8]| FdtArgs::of_node(OF_finddevice(path), &root, 1, 0);
        assert_eq!(cpu_match(&fa(b"/cpu@0")), 1);
        assert_eq!(cpu_match(&fa(b"/memory@0")), 0);
    }

    #[test]
    fn cpu_clockspeed_is_the_cpu_node_s_first_clock_in_mhz() {
        // hw.cpuspeed: `clock_get_frequency(cpu_node, NULL) / 1000000`, as the C; a node
        // whose clock is unknown answers 0.
        let mut b = FdtBuilder::new();
        b.begin(b"");
        b.begin(b"osc");
        b.prop(b"compatible", b"fixed-clock\0");
        b.prop_cells(b"#clock-cells", &[0]);
        b.prop_cells(b"clock-frequency", &[1_999_999_999]);
        b.prop_cells(b"phandle", &[0x9a00]);
        b.end();
        b.begin(b"cpu@0");
        b.prop(b"device_type", b"cpu\0");
        b.prop_cells(b"clocks", &[0x9a00]);
        b.end();
        b.begin(b"cpu@1");
        b.prop(b"device_type", b"cpu\0");
        b.prop_cells(b"clocks", &[0x9a99]);
        b.end();
        b.end();
        let _t = install(b.finish());
        let was = CPU_NODE.load(Ordering::Relaxed);
        let mut freq = -1;
        CPU_NODE.store(OF_finddevice(b"/cpu@0"), Ordering::Relaxed);
        assert_eq!(cpu_clockspeed(&mut freq), Ok(()));
        assert_eq!(freq, 1999);
        CPU_NODE.store(OF_finddevice(b"/cpu@1"), Ordering::Relaxed);
        assert_eq!(cpu_clockspeed(&mut freq), Ok(()));
        assert_eq!(freq, 0);
        CPU_NODE.store(was, Ordering::Relaxed);
    }
}
/* </TESTS> */

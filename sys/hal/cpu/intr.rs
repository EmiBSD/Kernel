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
 * Copyright (c) 2011 Dale Rahn <drahn@openbsd.org>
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
//! `spl(9)`'s generic half: the CPU's interrupt priority level (`ci_cpl`), the levels'
//! defaults (`arm_dflt_splraise`, `arm_dflt_spllower`, `arm_dflt_splx`, `arm_dflt_setipl`),
//! the soft interrupts pending on a CPU (`ci_ipending`, `softintr()`, `arm_smask`) and their
//! run when the level drops below them (`arm_do_pending_intr`); the interrupt controller's
//! part is a registration ([`IntrHardware`], the C's `struct arm_intr_func` table). And the
//! interrupt-level guard: `spl(9)` as a value whose drop restores the level.
//!
//! Upstream: sys/arch/arm64/arm64/intr.c @ 3ce1f3f79392
//! LZ: sys/arch/arm64/arm64/intr.rs@3c62ede68802
//!
//! The C raises the level with `s = splraise(ipl)` (or `splnet()`, `splbio()`, ...) and must
//! remember to `splx(s)` on every path out; LZ keeps that shape (`sys/machine/intr.rs`).
//! Here [`splraise`] returns an [`SplGuard`] and its drop is the `splx`: a path cannot leave
//! the level raised, and the guard cannot leave the CPU that raised it (it is not `Send`).
//! The raw forms ([`splraise_raw`], [`spllower`], [`splx`]) are for code that raises in
//! one function and restores in another.
//!
//! The levels are the machine's numbers (`IPL_NONE` is 0 on both machines; the others
//! differ between amd64 and arm64; the host double uses amd64's). The level lives in the
//! running CPU's core ([`crate::cpu::CpuCore::cpl`]); the controller writes its own mask
//! when it registered one (`agintc_setipl` writes `ICC_PMR`), each `spl*` going through
//! the registration as the C goes through `arm_intr_func`, the defaults otherwise (before a
//! controller attaches, on the host).
//!
//! **Soft interrupts.** `softintr(si)` marks `si` pending on this CPU; a level lowered below
//! a soft level (`splx`, `spllower`) runs the pending soft interrupts that level leaves
//! unmasked, highest first, each at its own level ([`do_pending_intr`], which runs
//! `crate::cpu::softintr::dispatch`) with the interrupt state of its caller: on from thread
//! context, masked for a caller inside a masked section, as the C; at the end of an IRQ
//! dispatch with the machine's interrupts on ([`do_pending_intr_in_irq`], the module's
//! deviations). Which soft levels a level
//! leaves unmasked is [`smask`], the table `arm_init_smask` fills once
//! ([`init_smask`], called by the controller's attach as in the C): until then no level
//! unmasks a soft interrupt, as the C's zeroed `arm_smask`. The host double never fills it:
//! a host test's soft interrupts run when it dispatches them itself.
//!
//! ## Deviations
//! - At the end of an IRQ dispatch the soft interrupts run with the machine's interrupts on
//!   ([`do_pending_intr_in_irq`], the controller's `splx` there). The C's
//!   `arm_do_pending_intr` restores the state it was called in around each soft interrupt,
//!   and the dispatch calls it masked (`intr_disable(); eoi; splx(s)`,
//!   `reference/openbsd-src/sys/arch/arm64/dev/ampintc.c:747`), so a soft interrupt at a
//!   dispatch's end runs masked: a non-`MPSAFE` one (`softclock`) waiting there for the
//!   kernel lock cannot take an IPI, and when the lock's holder sits in ddb (`sysctl
//!   ddb.trigger` holds it from `sysctl_vslock`), `ARM_IPI_DDB` never stops that CPU and
//!   `machine ddbcpu` waits for it for ever (OpenBSD's own bug, the same shape in its C).
//!   Each soft interrupt there runs between the dispatch's own [`unmasked`] pair instead, at
//!   its soft level, as arm64's thread-context `splx` already runs them (unmasked) and as
//!   amd64 does from an interrupt's end (`Xsoftclock`, `Xsoftnet`: the level set, then
//!   `sti`, `reference/openbsd-src/sys/arch/amd64/amd64/vector.S:1444-1450`). The level is
//!   set and the final `setipl` made masked, as the C, so the dispatch returns masked. The
//!   nesting stays bounded: a pass at the end of a dispatch runs only the soft levels above
//!   the interrupted one, so a nested interrupt's pass runs only those above the soft level
//!   it interrupted, at most three nested passes (CLOCK, then NET, then TTY), each above one
//!   hardware interrupt's frame, plus the chain of hardware levels the C's dispatch already
//!   nests, inside a u-area of `UPAGES` = 6 pages (`sys/hal/arch/arm64/switch.rs:154`).
//!   Every other caller keeps the C's rule (a masked caller's section stays masked).
//!
//! ## Redesign
//! - `s = splraise(ipl); ...; splx(s)` -> `let _s = splraise(ipl);`, the guard restoring on
//!   drop.
//! - LZ's `ci_cpl`, `ci_ipending` (`Cell`s of `bsd`'s arm64 `cpu_info`) and `arm_smask`, a
//!   `StaticCell` written under "boot CPU, before interrupts", are the core's atomics and a
//!   table of atomics; `struct arm_intr_func`, a `StaticCell` of function pointers, is the
//!   [`IntrHardware`] trait (decision 46), whose default methods are the `arm_dflt_*`
//!   functions, registered once by the machine (arm64's `initarm`) and answering through
//!   what the controller gave `arm_set_intr_handler`. `arm_do_pending_intr`'s
//!   `disable_irq_daif_ret`/`restore_daif` pair is `hal::cpu`'s interrupt guard.
//! - N4.5c: the `IntrLevel` bridge (`bsd`'s `splraise`/`splx` behind every `hal` lock) is
//!   gone: the level is `hal`'s own, read and written here.
//! - N7.2a1: `IPL_AUDIO`, `IPL_STATCLOCK`, `IPL_IPI`, `IPL_WAKEUP` and arm64's `IPL_IRQMASK`
//!   and `IPL_FLAGMASK` join the levels, for the interrupt core in the kernel
//!   (`kernel::dev::arm64::intr`) and the controllers after it.
//! - N7.2a2: the controller's registration is this module's ([`install`], the C's
//!   `arm_set_intr_handler`, the `cpu::trap::install` shape), made by the controller that
//!   attaches (`kernel::dev::arm64::ampintc`; until N7.2a3 also `bsd`'s `arm_set_intr_handler`
//!   for the legacy GICv3) instead of by `initarm` over `bsd`'s table: before one attaches, the
//!   defaults run, as the C's table starts. The dispatch takes the clock frame (`ClockFrame`, the machine's trap frame on
//!   arm64), which the kernel's handlers read; [`unmasked`] is the dispatch's
//!   `intr_enable()`/`intr_disable()` pair around its handlers, callable inside a dispatch
//!   alone ([`InIrq`], the dispatch's token). `arm_splassert_check` is this module's
//!   ([`splassert_check`], the trait's default and the check before a controller attaches;
//!   the report through `hal::prf::splassert_fail`), so every controller checks the same.
//! - N7.2a3: the table's last two entries, `enable_wakeup` and `disable_wakeup`, are the
//!   trait's ([`IntrHardware::enable_wakeup`], [`IntrHardware::disable_wakeup`], the C's NULL
//!   as the default), so the GICv3 in the kernel fills the whole table, and [`InIrq`] is also
//!   what `hal::cpu::icc::iar1`/`eoir1` ask for; `bsd`'s copy of it
//!   (`ArmIntrHardware` over `arm_intr_func`) is gone, and `hal::bridges` no longer forwards
//!   a registration here.
//! - N10.4.7: amd64's `spl(9)` is behind the same registration (`kernel::dev::amd64::intr`), and
//!   what its `vector.S` spells out for each vector (`INTRSTUB`) and in `spl.S` (`Xspllower`,
//!   `Xdoreti`) is that module's Rust: every vector enters [`IntrHardware::dispatch_irq`], whose
//!   token says which it was ([`InIrq::vector`]), and an interrupt that waited for the level to
//!   go down runs under [`recurse`], with a frame of the kernel's own as `INTR_RECURSE` fakes.
//!   The soft interrupts' bits are the machine's ([`softintr_bit`]): amd64 has the hardware's
//!   sources in the same word.

use core::marker::PhantomData;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::bridges::AlreadyRegistered;
use crate::cpu::curcpu;
use crate::sync::once::OnceStatic;
use sysdefs::dev::softintr::{NSOFTINTR, SOFTINTR_CLOCK, SOFTINTR_NET, SOFTINTR_TTY};

/// `IPL_NONE`: no interrupt is blocked (0 on amd64 and arm64).
pub const IPL_NONE: i32 = 0;

/// The levels of the host double: amd64's numbering (`<machine/intrdefs.h>`).
#[cfg(not(target_os = "none"))]
mod levels {
    /// `IPL_SOFTCLOCK`.
    pub const IPL_SOFTCLOCK: i32 = 0x1;
    /// `IPL_SOFTNET`.
    pub const IPL_SOFTNET: i32 = 0x2;
    /// `IPL_BIO`.
    pub const IPL_BIO: i32 = 0x3;
    /// `IPL_NET` (N6.1: the mbuf pools and queues).
    pub const IPL_NET: i32 = 0x4;
    /// `IPL_SOFTTTY`.
    pub const IPL_SOFTTTY: i32 = 0x8;
    /// `IPL_TTY`.
    pub const IPL_TTY: i32 = 0x9;
    /// `IPL_VM`.
    pub const IPL_VM: i32 = 0xa;
    /// `IPL_AUDIO`.
    pub const IPL_AUDIO: i32 = 0xb;
    /// `IPL_SCHED` (`IPL_CLOCK`).
    pub const IPL_SCHED: i32 = 0xc;
    /// `IPL_HIGH`.
    pub const IPL_HIGH: i32 = 0xd;
    /// `IPL_IPI`: inter-processor interrupts.
    pub const IPL_IPI: i32 = 0xe;
    /// `IPL_MPFLOOR`: `IPL_TTY`.
    pub const IPL_MPFLOOR: i32 = 0x9;
    /// `NIPL`: the levels' count.
    pub const NIPL: usize = 16;
    /// `IPL_IRQMASK`: the level part of a level and its flags (arm64's name; the host
    /// compiles arm64's interrupt core for its tests).
    pub const IPL_IRQMASK: i32 = 0xf;
    /// `IPL_FLAGMASK`: the flags part (arm64's name, as `IPL_IRQMASK`).
    pub const IPL_FLAGMASK: i32 = 0xf00;
}

/// The levels of arm64 (`<machine/intr.h>`), and in the host tests, which hold them to the
/// header.
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
mod arm64_levels {
    /// `IPL_SOFTCLOCK`.
    pub const IPL_SOFTCLOCK: i32 = 2;
    /// `IPL_SOFTNET`.
    pub const IPL_SOFTNET: i32 = 3;
    /// `IPL_SOFTTTY`.
    pub const IPL_SOFTTTY: i32 = 4;
    /// `IPL_BIO`.
    pub const IPL_BIO: i32 = 5;
    /// `IPL_NET` (N6.1: the mbuf pools and queues).
    pub const IPL_NET: i32 = 6;
    /// `IPL_TTY`.
    pub const IPL_TTY: i32 = 7;
    /// `IPL_VM`.
    pub const IPL_VM: i32 = 8;
    /// `IPL_AUDIO`.
    pub const IPL_AUDIO: i32 = 9;
    /// `IPL_SCHED` (`IPL_CLOCK`).
    pub const IPL_SCHED: i32 = 10;
    /// `IPL_HIGH`.
    pub const IPL_HIGH: i32 = 11;
    /// `IPL_IPI`: inter-processor interrupts.
    pub const IPL_IPI: i32 = 12;
    /// `IPL_MPFLOOR`: `IPL_TTY`.
    pub const IPL_MPFLOOR: i32 = 7;
    /// `NIPL`: the levels' count.
    pub const NIPL: usize = 13;
    /// `IPL_IRQMASK`: the level part of a level and its flags.
    pub const IPL_IRQMASK: i32 = 0xf;
    /// `IPL_FLAGMASK`: the flags part.
    pub const IPL_FLAGMASK: i32 = 0xf00;
}

#[cfg(all(target_os = "none", target_arch = "aarch64"))]
use arm64_levels as levels;

/// The levels of amd64 (`<machine/intrdefs.h>`).
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
mod levels {
    /// `IPL_SOFTCLOCK`.
    pub const IPL_SOFTCLOCK: i32 = 0x1;
    /// `IPL_SOFTNET`.
    pub const IPL_SOFTNET: i32 = 0x2;
    /// `IPL_BIO`.
    pub const IPL_BIO: i32 = 0x3;
    /// `IPL_NET` (`<machine/intrdefs.h>`'s value; the boundary designed for both, decision 44).
    pub const IPL_NET: i32 = 0x4;
    /// `IPL_SOFTTTY`.
    pub const IPL_SOFTTTY: i32 = 0x8;
    /// `IPL_TTY`.
    pub const IPL_TTY: i32 = 0x9;
    /// `IPL_VM`.
    pub const IPL_VM: i32 = 0xa;
    /// `IPL_AUDIO`.
    pub const IPL_AUDIO: i32 = 0xb;
    /// `IPL_SCHED` (`IPL_CLOCK`).
    pub const IPL_SCHED: i32 = 0xc;
    /// `IPL_HIGH`.
    pub const IPL_HIGH: i32 = 0xd;
    /// `IPL_IPI`: inter-processor interrupts.
    pub const IPL_IPI: i32 = 0xe;
    /// `IPL_MPFLOOR`: `IPL_TTY`.
    pub const IPL_MPFLOOR: i32 = 0x9;
    /// `NIPL`: the levels' count.
    pub const NIPL: usize = 16;
}

pub use levels::{
    IPL_AUDIO, IPL_BIO, IPL_HIGH, IPL_IPI, IPL_MPFLOOR, IPL_NET, IPL_SCHED, IPL_SOFTCLOCK,
    IPL_SOFTNET, IPL_SOFTTTY, IPL_TTY, IPL_VM, NIPL,
};
// `<machine/intrdefs.h>` (amd64) has no `IPL_IRQMASK` or `IPL_FLAGMASK`: they are arm64's
// (`<machine/intr.h>`), and the host's for the tests of arm64's interrupt core.
#[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
pub use levels::{IPL_FLAGMASK, IPL_IRQMASK};

/// `IPL_CLOCK`: the clock interrupt's level, `IPL_SCHED` on both machines (`<machine/intr.h>`).
pub const IPL_CLOCK: i32 = IPL_SCHED;

/// `IPL_STATCLOCK`: the statistics clock's level, `IPL_CLOCK` on both machines.
pub const IPL_STATCLOCK: i32 = IPL_CLOCK;

/// `IPL_MPSAFE`: an "mpsafe" interrupt or soft interrupt, run without the kernel lock (a flag
/// beside the level, both machines).
pub const IPL_MPSAFE: i32 = 0x100;

/// `IPL_WAKEUP`: an interrupt that may wake the machine from suspend (a flag beside the level,
/// both machines).
pub const IPL_WAKEUP: i32 = 0x200;

/// The number of soft interrupt `si`'s bit in `ci_ipending`: `si` itself on arm64
/// (`SI_TO_IRQBIT`), whose other interrupts are the controller's to hold; on amd64 the slot of the
/// CPU's sources that `softintr_to_ssir[]` gives it (`SIR_CLOCK` 60, `SIR_NET` 59, `SIR_TTY` 58),
/// and so on the host, where both machines' dispatches have their tests.
#[inline]
pub const fn softintr_bit(si: usize) -> usize {
    if cfg!(all(target_os = "none", target_arch = "aarch64")) {
        si
    } else {
        60 - si
    }
}

/// `SI_TO_IRQBIT(si)`: the `ci_ipending` bit of soft interrupt `si`.
#[inline]
const fn si_to_irqbit(si: usize) -> u64 {
    1 << softintr_bit(si)
}

/// `panic(9)` when the register that amd64's local APIC has `off` bytes from the start of its page is
/// its command register, `LAPIC_ICRLO`: by it a processor makes another take an interrupt, forget what
/// it does or start at an address, so it is no register that anybody writes with any number.
/// `hal::cpu::ipi` writes it, with the commands that there are. An x2APIC has 64 registers, whatever
/// `off` is.
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
#[inline]
pub(crate) fn x2apic_may_write(off: usize) {
    if off >> 4 & 0x3f == 0x30 {
        crate::assert::hal_panic(format_args!(
            "x2apic: the command register is hal::cpu::ipi's"
        ));
    }
}

/// A raised interrupt level; dropping it is `splx` of the level it replaced.
#[must_use = "dropping the guard at once restores the level"]
pub struct SplGuard {
    /// The level to restore.
    old: i32,
    /// `spl(9)` is per CPU: the guard stays on the CPU that raised the level.
    _not_send: PhantomData<*const ()>,
}

impl SplGuard {
    /// The level the guard restores.
    pub fn old_level(&self) -> i32 {
        self.old
    }
}

impl Drop for SplGuard {
    fn drop(&mut self) {
        splx(self.old);
    }
}

/// `arm_smask[NIPL]`: the soft interrupts each level leaves unmasked, filled once by
/// [`init_smask`]; all zero before (nothing pending ever runs).
static SMASK: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];

/// `arm_intr_func`: the attached controller, set once by its attach ([`install`]).
static HARDWARE: OnceStatic<&'static dyn IntrHardware> = OnceStatic::new();

/// The machine's interrupt controller (`struct arm_intr_func` and `arm_set_intr_handler`'s
/// table), as the controller's attach installs it ([`install`]: the kernel's GIC driver
/// itself, `kernel::dev::arm64::ampintc` or `agintc`). Every method's default is the C's
/// `arm_dflt_*` (or its NULL entry), what runs before a controller attaches.
pub trait IntrHardware: Sync {
    /// `splraise(ipl)`: raises this CPU's level to at least `ipl`; returns the old level.
    fn splraise(&self, ipl: i32) -> i32 {
        dflt_splraise(ipl)
    }
    /// `spllower(ipl)`: the level set to `ipl`, the pending soft interrupts it unmasks run;
    /// returns the old level.
    fn spllower(&self, ipl: i32) -> i32 {
        dflt_spllower(ipl)
    }
    /// `splx(ipl)`: the level restored to `ipl`, the pending soft interrupts it unmasks run.
    fn splx(&self, ipl: i32) {
        dflt_splx(ipl);
    }
    /// `setipl(ipl)`: the level set to `ipl` in this CPU's core (`CpuCore::set_cpl`) and in
    /// the controller's mask, with this CPU's interrupts kept off while both change.
    fn setipl(&self, ipl: i32) {
        dflt_setipl(ipl);
    }
    /// `arm_splassert_check(wantipl, func)` behind `splassert`: reports a caller of `func`
    /// running below `wantipl` ([`splassert_check`], the C's generic check, which every
    /// controller shares).
    fn splassert(&self, wantipl: i32, func: &str) {
        splassert_check(wantipl, func);
    }
    /// `intr_enable_wakeup()` (`arm_intr_func.enable_wakeup`): before the machine sleeps,
    /// every interrupt no handler established with `IPL_WAKEUP` is masked; the default is the
    /// C's NULL hook, nothing.
    fn enable_wakeup(&self) {}
    /// `intr_disable_wakeup()` (`arm_intr_func.disable_wakeup`): after the resume; the default
    /// nothing.
    fn disable_wakeup(&self) {}
    /// `(*arm_irq_dispatch)(frame)`: the controller's IRQ dispatch, which `arm_cpu_irq` (the
    /// machine's trap code) calls with `ci_idepth` raised and this CPU's interrupts masked
    /// (`irq`, the proof [`unmasked`] asks for); the default is `arm_dflt_irq`, whose
    /// `panic(9)` is what an interrupt before a controller attached meets. amd64's is every
    /// vector's but the spurious one's ([`InIrq::vector`]): `INTRSTUB` and the local APIC's own
    /// stubs, whose depth, level and end of interrupt are the kernel's to order.
    fn dispatch_irq(&self, frame: &mut crate::cpu::clock::ClockFrame, irq: &InIrq) {
        let _ = (frame, irq);
        crate::assert::hal_panic(format_args!("arm_dflt_irq"));
    }
    /// `(*arm_fiq_dispatch)(frame)`, as [`IntrHardware::dispatch_irq`] (`arm_dflt_fiq`).
    #[cfg(any(not(target_os = "none"), target_arch = "aarch64"))]
    fn dispatch_fiq(&self, frame: &mut crate::cpu::clock::ClockFrame) {
        let _ = frame;
        crate::assert::hal_panic(format_args!("arm_dflt_fiq"));
    }
}

/// The IRQ dispatch under way on this CPU: made only by `hal`'s IRQ entry ([`dispatch_irq`])
/// and lent to the controller's [`IntrHardware::dispatch_irq`] for the call (and, by the
/// kernel's `IntrHandler::call`, to a shared handler the dispatch runs), so what asks for it
/// ([`unmasked`], the GICv3's acknowledge and end of interrupt, `crate::cpu::icc::iar1` and
/// `eoir1`) is called inside a dispatch. That is all the type proves. That the interrupts
/// are masked when the dispatch calls [`unmasked`] is the dispatch's own protocol (the
/// exception entry masks them, and the dispatch unmasks once, around its handlers): a
/// handler that called [`unmasked`] itself would leave the rest of its list masked, which
/// costs liveness, never memory safety. Not `Send`, not `Clone`, and a `'static` one cannot
/// be had (it lives on the entry's frame). The host double has no interrupts: its
/// constructor is public there ([`InIrq::host`]), for the tests of a controller's dispatch.
pub struct InIrq {
    /// The vector it came by, on amd64; arm64's controller says which interrupt it is.
    #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
    vector: u8,
    _not_send: PhantomData<*const ()>,
}

impl InIrq {
    /// The token of a dispatch `hal`'s IRQ entry makes.
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    fn entry() -> InIrq {
        InIrq {
            _not_send: PhantomData,
        }
    }

    /// The token of a dispatch `hal`'s IRQ entry makes, for `vector`.
    #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
    fn entry(vector: u8) -> InIrq {
        InIrq {
            vector,
            _not_send: PhantomData,
        }
    }

    /// The vector the CPU entered by, amd64's; 0, an exception's, for an interrupt that waited for
    /// the level to go down ([`recurse`]).
    #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
    #[inline]
    pub fn vector(&self) -> u8 {
        self.vector
    }

    /// The host double's token (a host thread takes no interrupt, so nothing is masked or
    /// unmasked): for a test that runs a controller's dispatch by hand.
    #[cfg(not(target_os = "none"))]
    pub fn host() -> InIrq {
        InIrq::entry(0)
    }

    /// The host double's token for an interrupt that came by `vector`, amd64's.
    #[cfg(not(target_os = "none"))]
    pub fn host_vector(vector: u8) -> InIrq {
        InIrq::entry(vector)
    }
}

/// `arm_set_intr_handler(...)`: the attaching controller becomes the machine's, once; a
/// second call keeps the first and names it (one controller drives the machine's
/// interrupts, as the C's single table).
pub fn install(hw: &'static dyn IntrHardware) -> Result<(), AlreadyRegistered> {
    HARDWARE
        .set(hw)
        .map_err(|_| AlreadyRegistered("IntrHardware"))
}

/// The installed controller, `None` before one attached (the C's table still holding the
/// `arm_dflt_*` entries).
#[inline]
pub fn hardware() -> Option<&'static dyn IntrHardware> {
    HARDWARE.get_inline().copied()
}

/// `intr_enable(); f(); intr_disable();`: the IRQ dispatch's pair around its handlers
/// (`ampintc_irq_handler`, `agintc_irq_handler`), inside a dispatch (`irq`): this CPU's
/// interrupts unmasked while `f` runs (a higher-priority interrupt may nest), masked after
/// it. The dispatch calls it once, with the interrupts masked as the exception entry left
/// them (its own protocol, which the token does not prove), so it returns as the dispatch
/// found them. Not a guard: a guard's drop would restore the state it saved, and the
/// dispatch must return masked.
#[inline]
pub fn unmasked<R>(irq: &InIrq, f: impl FnOnce() -> R) -> R {
    let _ = irq;
    crate::cpu::intr_enable();
    let r = f();
    let _ = crate::cpu::intr_disable_raw();
    r
}

/// `INTR_RECURSE`: `f` with what an interrupt's handlers are given, for the interrupts that waited
/// while this CPU's level was over theirs and that a lowered level lets run now (amd64's
/// `Xspllower`). The frame is the kernel's own code's, as the C's fake one. The caller has masked
/// this CPU's interrupts, as the interrupt's entry does, and `f` leaves them masked.
#[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
pub fn recurse<R>(f: impl FnOnce(&mut crate::cpu::clock::ClockFrame, &InIrq) -> R) -> R {
    let mut frame = crate::arch::current::timer::kernel_frame();
    f(&mut frame, &InIrq::entry(0))
}

/// The dispatch of the interrupt that came by `vector`, through the registered controller; before
/// one, a `panic(9)`.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub(crate) fn dispatch_irq(frame: &mut crate::cpu::clock::ClockFrame, vector: u8) {
    match hardware() {
        Some(hw) => hw.dispatch_irq(frame, &InIrq::entry(vector)),
        None => crate::assert::hal_panic(format_args!("interrupt {vector:#x} before intr_init")),
    }
}

/// `arm_cpu_irq`'s dispatch: through the registered controller, `arm_dflt_irq`'s `panic(9)`
/// before one.
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
pub(crate) fn dispatch_irq(frame: &mut crate::cpu::clock::ClockFrame) {
    match hardware() {
        Some(hw) => hw.dispatch_irq(frame, &InIrq::entry()),
        None => crate::assert::hal_panic(format_args!("arm_dflt_irq")),
    }
}

/// `arm_cpu_fiq`'s dispatch, as [`dispatch_irq`].
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
pub(crate) fn dispatch_fiq(frame: &mut crate::cpu::clock::ClockFrame) {
    match hardware() {
        Some(hw) => hw.dispatch_fiq(frame),
        None => crate::assert::hal_panic(format_args!("arm_dflt_fiq")),
    }
}

/// `arm_dflt_splraise`: raise the level in `ci_cpl`.
pub fn dflt_splraise(newcpl: i32) -> i32 {
    let c = curcpu();
    let oldcpl = c.cpl();
    c.set_cpl(newcpl.max(oldcpl));
    oldcpl
}

/// `arm_dflt_spllower`: lower the level, running what becomes unmasked.
pub fn dflt_spllower(newcpl: i32) -> i32 {
    let oldcpl = curcpu().cpl();
    splx(newcpl);
    oldcpl
}

/// `arm_dflt_splx`: restore the level, running the pending soft interrupts it unmasks.
pub fn dflt_splx(newcpl: i32) {
    let c = curcpu();
    if c.ipending() & smask(newcpl) != 0 {
        do_pending_intr(newcpl);
    }
    c.set_cpl(newcpl);
}

/// `arm_dflt_setipl`: set the level.
pub fn dflt_setipl(newcpl: i32) {
    curcpu().set_cpl(newcpl);
}

/// `arm_init_smask`: which soft interrupts each level leaves unmasked, once (a second call
/// changes nothing: the table is a function of the levels).
pub fn init_smask() {
    for (i, mask) in SMASK.iter().enumerate().take(IPL_HIGH as usize + 1) {
        let i = i as i32;
        let mut m = 0;
        if i < IPL_SOFTCLOCK {
            m |= si_to_irqbit(SOFTINTR_CLOCK as usize);
            // NXCALL > 0: SOFTINTR_XCALL; NXCALL is 0 on arm64 (no xcall(4) in GENERIC).
        }
        if i < IPL_SOFTNET {
            m |= si_to_irqbit(SOFTINTR_NET as usize);
        }
        if i < IPL_SOFTTTY {
            m |= si_to_irqbit(SOFTINTR_TTY as usize);
        }
        mask.store(m, Ordering::Relaxed);
    }
}

/// `arm_smask[level]`: the soft interrupts `level` leaves unmasked (0 for a level past the
/// table, or before [`init_smask`]).
#[inline]
pub fn smask(level: i32) -> u64 {
    usize::try_from(level)
        .ok()
        .and_then(|l| SMASK.get(l))
        .map_or(0, |m| m.load(Ordering::Relaxed))
}

/// `setipl(ipl)` through the registered controller (`arm_intr_func.setipl`), the default
/// before one.
#[inline]
pub fn setipl(ipl: i32) {
    match hardware() {
        Some(hw) => hw.setipl(ipl),
        None => dflt_setipl(ipl),
    }
}

/// `arm_do_pending_intr(pcpl)`: runs the soft interrupts pending on this CPU that `pcpl`
/// leaves unmasked, highest first, each at its level with the machine's interrupt state the
/// caller had (on from thread context, still masked for a masked caller, as the C's
/// `intr_restore(oldirqstate)`; a dispatch's end calls [`do_pending_intr_in_irq`] instead),
/// until none is left; then the level is `pcpl`. Each pass runs what one snapshot of `ci_ipending`
/// holds, as the C's: a soft interrupt a handler raises during the pass runs in the next
/// one (a NET raised by a TTY handler after the pass's CLOCK).
pub fn do_pending_intr(pcpl: i32) {
    run_pending(pcpl, None);
}

/// [`do_pending_intr`] at the end of an IRQ dispatch (`irq`, after its end of interrupt, the
/// machine's interrupts masked): each soft interrupt runs with them on (the dispatch's
/// [`unmasked`] pair around it), so a CPU that waits there (for the kernel lock) still takes
/// an IPI; the level is set and the soft interrupts are taken masked, and the dispatch gets
/// its state back masked (the module's deviations).
pub fn do_pending_intr_in_irq(irq: &InIrq, pcpl: i32) {
    run_pending(pcpl, Some(irq));
}

/// The loop of [`do_pending_intr`]: each soft interrupt with the caller's interrupt state
/// (`irq` `None`, the C's rule) or, inside a dispatch, with the machine's interrupts on.
fn run_pending(pcpl: i32, irq: Option<&InIrq>) {
    let c = curcpu();
    let mut masked = Some(crate::cpu::intr_disable());

    loop {
        let ipending = c.ipending() & smask(pcpl);
        for (si, ipl) in pass(ipending) {
            c.clear_pending(si_to_irqbit(si));
            setipl(ipl);
            if let Some(irq) = irq {
                // The guard keeps the dispatch's (masked) state for the end.
                unmasked(irq, || crate::cpu::softintr::dispatch(si));
            } else {
                drop(masked.take());
                crate::cpu::softintr::dispatch(si);
                masked = Some(crate::cpu::intr_disable());
            }
        }
        // NXCALL > 0: SOFTINTR_XCALL; NXCALL is 0 on arm64 (no xcall(4) in GENERIC).
        if c.ipending() & smask(pcpl) == 0 {
            break;
        }
    }

    // Don't use splx... we are here already!
    setipl(pcpl);
    drop(masked);
}

/// One pass of [`do_pending_intr`] over the snapshot `ipending`: the soft interrupts it holds,
/// with the level each runs at, highest first (`do_softint`'s order: TTY, NET, CLOCK).
fn pass(ipending: u64) -> impl Iterator<Item = (usize, i32)> {
    [
        (SOFTINTR_TTY as usize, IPL_SOFTTTY),
        (SOFTINTR_NET as usize, IPL_SOFTNET),
        (SOFTINTR_CLOCK as usize, IPL_SOFTCLOCK),
    ]
    .into_iter()
    .filter(move |&(si, _)| ipending & si_to_irqbit(si) != 0)
}

/// `splraise(ipl)`: raises this CPU's level to at least `ipl`; the old level (through the
/// controller as the C's `arm_intr_func.raise`).
#[inline]
pub fn splraise_raw(ipl: i32) -> i32 {
    match hardware() {
        Some(hw) => hw.splraise(ipl),
        None => dflt_splraise(ipl),
    }
}

/// `spllower(ipl)`: through the controller.
#[inline]
pub fn spllower(ipl: i32) -> i32 {
    match hardware() {
        Some(hw) => hw.spllower(ipl),
        None => dflt_spllower(ipl),
    }
}

/// `splx(ipl)`: through the controller.
#[inline]
pub fn splx(ipl: i32) {
    match hardware() {
        Some(hw) => hw.splx(ipl),
        None => dflt_splx(ipl),
    }
}

/// `softintr(si)`: marks soft interrupt `si` (`SOFTINTR_*`) pending on this CPU.
#[inline]
pub fn softintr(si: usize) {
    if si < NSOFTINTR {
        curcpu().mark_pending(si_to_irqbit(si));
    }
}

/// `splraise(ipl)` as a guard: the level is at least `ipl` until the guard drops.
pub fn splraise(ipl: i32) -> SplGuard {
    SplGuard {
        old: splraise_raw(ipl),
        _not_send: PhantomData,
    }
}

/// `splhigh()` as a guard.
pub fn splhigh() -> SplGuard {
    splraise(IPL_HIGH)
}

/// `splassert(wantipl)`: the machine's check that the running code is at `wantipl` or above
/// (named `func` in the report), through the controller's registration; before one, the
/// generic check on the machine ([`splassert_check`], with the default `setipl`, as LZ's
/// table did from `initarm` on), nothing on the host double without one.
pub fn splassert(wantipl: i32, func: &str) {
    match hardware() {
        Some(hw) => hw.splassert(wantipl, func),
        #[cfg(target_os = "none")]
        None => splassert_check(wantipl, func),
        #[cfg(not(target_os = "none"))]
        None => {}
    }
}

/// `arm_splassert_check(wantipl, func)`: a level below `wantipl` reported
/// (`splassert_fail`, `hal::prf`'s, the kernel's `splassert_ctl` policy behind it) and, if
/// that returns, the level raised to `wantipl` in a feeble attempt to reduce damage; and
/// `IPL_NONE` asked inside an interrupt reported (`-1` and the depth). With `splassert_ctl` at 0
/// or less nothing is done: the C asks it before the check (`splassert()`), this after a level
/// that is wrong, so a right one costs no call.
pub fn splassert_check(wantipl: i32, func: &str) {
    let c = curcpu();
    let oldipl = c.cpl();

    if oldipl < wantipl && crate::prf::splassert_fail(wantipl, oldipl, func) {
        // If the splassert_ctl is set to not panic, raise the ipl in a feeble attempt to
        // reduce damage.
        setipl(wantipl);
    }

    if wantipl == IPL_NONE && c.idepth() != 0 {
        crate::prf::splassert_fail(-1, c.idepth() as i32, func);
    }
}

/// `splraise(ipl)` for this crate's locks, which keep the level to restore in their guards:
/// always `Some` (the level is `hal`'s own since N4.5c; the `Option` stays the guards' shape).
#[inline]
#[allow(
    clippy::unnecessary_wraps,
    reason = "the guards' shape: restore takes what raise gave"
)]
pub(crate) fn raise(ipl: i32) -> Option<i32> {
    Some(splraise_raw(ipl))
}

/// `splx(s)` of what [`raise`] returned.
#[inline]
pub(crate) fn restore(old: Option<i32>) {
    if let Some(s) = old {
        splx(s);
    }
}

/// `IPL_MPFLOOR`: the lowest level a mutex raises to (the C's compile-time `__MUTEX_IPL`).
#[inline]
pub fn mpfloor() -> i32 {
    IPL_MPFLOOR
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use core::sync::atomic::AtomicU32;

    use super::*;
    use crate::testutil;

    struct Second;

    impl IntrHardware for Second {}

    static SECOND: Second = Second;

    #[test]
    fn a_local_apics_command_register_is_not_written() {
        let writes = |off| std::panic::catch_unwind(|| x2apic_may_write(off)).is_ok();
        for off in 0..0x1000 {
            let command = matches!(off & 0x3ff, 0x300..0x310);
            assert_eq!(writes(off), !command, "{off:#x}");
        }
    }

    #[test]
    fn one_controller_is_installed_and_the_dispatch_pair_returns_what_its_body_does() {
        testutil::install();
        assert!(hardware().is_some());
        assert_eq!(install(&SECOND), Err(AlreadyRegistered("IntrHardware")));
        let mut ran = false;
        assert_eq!(
            unmasked(&InIrq::host(), || {
                ran = true;
                7
            }),
            7
        );
        assert!(ran);
    }

    #[test]
    fn the_generic_splassert_check_raises_a_level_found_below_its_want() {
        testutil::install();
        let c = curcpu();
        let before = c.cpl();
        c.set_cpl(IPL_NONE);
        splassert_check(IPL_NONE, "fine");
        assert_eq!(c.cpl(), IPL_NONE, "at the level wanted: nothing to do");
        splassert_check(IPL_BIO, "low");
        assert_eq!(
            c.cpl(),
            IPL_BIO,
            "reported, then raised to the level wanted"
        );
        c.set_cpl(before);
    }

    fn level() -> i32 {
        curcpu().cpl()
    }

    #[test]
    fn the_guard_restores_the_level_it_replaced() {
        testutil::install();
        let base = level();
        {
            let g = splraise(base + 3);
            assert_eq!(g.old_level(), base);
            assert_eq!(level(), base + 3);
            {
                let inner = splraise(base + 1);
                // `splraise` never lowers.
                assert_eq!(level(), base + 3);
                drop(inner);
            }
            assert_eq!(level(), base + 3);
        }
        assert_eq!(level(), base);
    }

    #[test]
    fn splhigh_raises_to_ipl_high_and_spllower_lowers() {
        testutil::install();
        let base = level();
        {
            let _s = splhigh();
            assert_eq!(level(), base.max(IPL_HIGH));
            assert_eq!(spllower(IPL_NONE), base.max(IPL_HIGH));
            assert_eq!(level(), IPL_NONE);
        }
        assert_eq!(level(), base);
    }

    #[test]
    fn each_level_unmasks_the_soft_levels_above_it() {
        init_smask();
        let all = si_to_irqbit(SOFTINTR_CLOCK as usize)
            | si_to_irqbit(SOFTINTR_NET as usize)
            | si_to_irqbit(SOFTINTR_TTY as usize);
        assert_eq!(smask(IPL_NONE), all);
        assert_eq!(
            smask(IPL_SOFTCLOCK) & si_to_irqbit(SOFTINTR_CLOCK as usize),
            0
        );
        assert_ne!(
            smask(IPL_SOFTCLOCK) & si_to_irqbit(SOFTINTR_NET as usize),
            0
        );
        assert_eq!(smask(IPL_SOFTTTY), 0);
        assert_eq!(smask(IPL_HIGH), 0);
        // Past the table: nothing.
        assert_eq!(smask(99), 0);
        assert_eq!(smask(-1), 0);
    }

    static RAN: AtomicU32 = AtomicU32::new(0);

    fn count(_arg: *mut core::ffi::c_void) {
        RAN.fetch_add(1, Ordering::Relaxed);
    }

    #[test]
    fn lowering_the_level_runs_a_pending_soft_interrupt() {
        let _q = testutil::softintr_lock();
        testutil::install();
        init_smask();
        let si =
            crate::cpu::softintr::establish(IPL_SOFTNET | IPL_MPSAFE, count, core::ptr::null_mut())
                .unwrap();
        let before = RAN.load(Ordering::Relaxed);
        let s = splraise_raw(IPL_HIGH);
        si.schedule();
        assert_ne!(curcpu().ipending() & si_to_irqbit(SOFTINTR_NET as usize), 0);
        // Still masked at IPL_HIGH and at IPL_SOFTNET itself.
        splx(IPL_SOFTNET);
        assert_eq!(RAN.load(Ordering::Relaxed), before);
        // Below it: run once, then gone.
        splx(IPL_NONE);
        assert_eq!(RAN.load(Ordering::Relaxed), before + 1);
        assert_eq!(curcpu().ipending() & si_to_irqbit(SOFTINTR_NET as usize), 0);
        assert_eq!(level(), IPL_NONE);
        splx(s);
        assert_eq!(si.disestablish(), None);
        si.release();
    }

    static RAN_IN_IRQ: AtomicU32 = AtomicU32::new(0);
    /// How many times the handler ran with the machine's interrupts masked.
    static RAN_MASKED: AtomicU32 = AtomicU32::new(0);

    fn count_in_irq(_arg: *mut core::ffi::c_void) {
        RAN_IN_IRQ.fetch_add(1, Ordering::Relaxed);
        if crate::cpu::intr_masked() {
            RAN_MASKED.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The dispatch's end runs what its level unmasks, with the machine's interrupts on
    /// around the handler, and hands the dispatch its state back masked, the level set; a
    /// masked caller of `do_pending_intr` keeps its handler masked (the module's
    /// deviations). The host double keeps the mask per thread.
    #[test]
    fn a_dispatch_end_runs_the_pending_soft_interrupts_unmasked_and_returns_masked() {
        let _q = testutil::softintr_lock();
        testutil::install();
        init_smask();
        let si = crate::cpu::softintr::establish(
            IPL_SOFTCLOCK | IPL_MPSAFE,
            count_in_irq,
            core::ptr::null_mut(),
        )
        .unwrap();
        let ran = || RAN_IN_IRQ.load(Ordering::Relaxed);
        let masked = || RAN_MASKED.load(Ordering::Relaxed);
        let s = splraise_raw(IPL_HIGH);
        // The exception entry's state: masked.
        let _ = crate::cpu::intr_disable_raw();
        let irq = InIrq::host();

        // At IPL_SOFTCLOCK itself it stays pending.
        si.schedule();
        let (r0, m0) = (ran(), masked());
        do_pending_intr_in_irq(&irq, IPL_SOFTCLOCK);
        assert_eq!(ran(), r0);
        assert_eq!(level(), IPL_SOFTCLOCK);
        assert!(crate::cpu::intr_masked());

        // Below it: run once, unmasked, gone; the level the one asked for, masked again.
        do_pending_intr_in_irq(&irq, IPL_NONE);
        assert_eq!(ran(), r0 + 1);
        assert_eq!(masked(), m0);
        assert_eq!(
            curcpu().ipending() & si_to_irqbit(SOFTINTR_CLOCK as usize),
            0
        );
        assert_eq!(level(), IPL_NONE);
        assert!(crate::cpu::intr_masked());

        // The C's rule elsewhere: a masked caller's handler runs masked, and stays so.
        setipl(IPL_HIGH);
        si.schedule();
        do_pending_intr(IPL_NONE);
        assert_eq!(ran(), r0 + 2);
        assert_eq!(masked(), m0 + 1);
        assert!(crate::cpu::intr_masked());

        crate::cpu::intr_enable();
        splx(s);
        assert_eq!(si.disestablish(), None);
        si.release();
    }

    /// A pass runs what its snapshot holds, highest first; a level raised during it waits
    /// for the next pass (review finding 3: the C reads `ci_ipending` once per pass).
    #[test]
    fn a_pass_runs_its_snapshot_highest_first() {
        let bit = |si: i32| si_to_irqbit(si as usize);
        let order = |p: u64| pass(p).map(|(si, _)| si).collect::<std::vec::Vec<_>>();
        let (tty, net, clock) = (
            SOFTINTR_TTY as usize,
            SOFTINTR_NET as usize,
            SOFTINTR_CLOCK as usize,
        );
        // A TTY handler that raises NET: the first pass's snapshot is TTY and CLOCK, so NET
        // runs after CLOCK, in the second pass.
        assert_eq!(order(bit(SOFTINTR_TTY) | bit(SOFTINTR_CLOCK)), [tty, clock]);
        assert_eq!(order(bit(SOFTINTR_NET)), [net]);
        assert_eq!(
            order(bit(SOFTINTR_CLOCK) | bit(SOFTINTR_NET) | bit(SOFTINTR_TTY)),
            [tty, net, clock]
        );
        assert!(order(0).is_empty());
        let levels: std::vec::Vec<_> = pass(u64::MAX).map(|(_, ipl)| ipl).collect();
        assert_eq!(levels, [IPL_SOFTTTY, IPL_SOFTNET, IPL_SOFTCLOCK]);
    }

    /// `kern.splassert=0`: a level below the one asserted is neither said nor raised.
    #[test]
    fn a_failed_splassert_raises_the_level_unless_it_is_off() {
        testutil::install();
        for (ctl, level) in [(0, IPL_NONE), (1, IPL_BIO)] {
            testutil::SPLASSERT_CTL.set(ctl);
            splassert_check(IPL_BIO, "intr_test");
            assert_eq!(curcpu().cpl(), level, "splassert_ctl {ctl}");
            let said = testutil::printf_saw("splassert: intr_test: want");
            assert_eq!(said, ctl > 0);
        }
        setipl(IPL_NONE);
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn arm64_s_levels_match_the_c_header() {
        use super::arm64_levels as l;
        let defs = crate::reftest::defines("sys/arch/arm64/include/intr.h");
        let ours: &[(&str, i32)] = &[
            ("IPL_NONE", super::IPL_NONE),
            ("IPL_SOFTCLOCK", l::IPL_SOFTCLOCK),
            ("IPL_SOFTNET", l::IPL_SOFTNET),
            ("IPL_SOFTTTY", l::IPL_SOFTTTY),
            ("IPL_BIO", l::IPL_BIO),
            ("IPL_NET", l::IPL_NET),
            ("IPL_TTY", l::IPL_TTY),
            ("IPL_VM", l::IPL_VM),
            ("IPL_AUDIO", l::IPL_AUDIO),
            ("IPL_CLOCK", l::IPL_SCHED),
            ("IPL_HIGH", l::IPL_HIGH),
            ("IPL_IPI", l::IPL_IPI),
            ("IPL_IRQMASK", l::IPL_IRQMASK),
            ("IPL_FLAGMASK", l::IPL_FLAGMASK),
            ("IPL_MPSAFE", super::IPL_MPSAFE),
            ("IPL_WAKEUP", super::IPL_WAKEUP),
        ];
        for (name, value) in ours {
            assert_eq!(
                crate::reftest::int(&defs, name),
                Some(i64::from(*value)),
                "{name}"
            );
        }
        assert_eq!(l::IPL_MPFLOOR, l::IPL_TTY);
        assert_eq!(l::NIPL as i32, l::IPL_IPI + 1);
    }
}
/* </TESTS> */

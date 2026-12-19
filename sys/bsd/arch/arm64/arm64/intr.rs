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
//! arm64 interrupt dispatch: `arch/arm64/arm64/intr.c` (its clock hooks are the kernel's
//! since N7.2b2b).
//!
//! Upstream: sys/arch/arm64/arm64/intr.c @ 3ce1f3f79392
//!
//! Status: `wip`. Milestone M2 ported the clock function table and `delay(9)`
//! (`arm_clock_func`, `arm_clock_register`, `arm_dflt_delay`, `delay`, `cpu_initclocks`,
//! `cpu_startclock`, `setstatclockrate`; `kernel::time::clock`'s since N7.2b2b, below); M4 adds the IRQ/FIQ entry from `exception.S`
//! (`arm_dflt_irq`, `arm_dflt_fiq`, `arm_irq_dispatch`, `arm_fiq_dispatch`; `arm_cpu_irq`
//! and `arm_cpu_fiq` are `hal`'s since N4.8b, `sys/hal/arch/arm64/trap.rs`, which dispatch
//! through the controller installed in `hal::cpu::intr`), the `spl` machinery (`arm_smask`,
//! the `arm_dflt_*` functions, `arm_do_pending_intr`, `arm_init_smask`, `splraise`,
//! `spllower`, `splx`, `softintr`, `arm_splassert_check`), the wakeup hooks and the device
//! tree registration (`arm_intr_get_parent`, the pre-registration `arm_intr_prereg_*` and
//! `arm_intr_init_fdt`, `arm_intr_register_fdt`, `arm_intr_establish_fdt`/`_cpu`/`_idx`/
//! `_idx_cpu`, `arm_intr_disestablish_fdt`, `arm_intr_enable`/`disable`,
//! `arm_intr_parent_establish_fdt`/`_disestablish_fdt`, `arm_intr_route`,
//! `arm_intr_cpu_enable`, `intr_barrier`, `intr_set_wakeup`). M12 adds, with PCI, the
//! `imap` and `msi` variants (`arm_intr_establish_fdt_imap`/`_imap_cpu`/`_msi`/`_msi_cpu`)
//! and `arm_intr_map_msi`; M11a adds the `MULTIPROCESSOR` IPIs
//! (`intr_send_ipi_func`, `arm_send_ipi`, `arm_no_send_ipi`); the generic
//! timer (`agtimer.c`, the kernel's `kernel::dev::arm64::agtimer` since N7.2b2b), which
//! replaces `arm_dflt_delay`, attaches from `mainbus` (M5).
//!
//! N7.2a1: the registry of interrupt controllers, the pre-registration and the device tree's
//! interrupt specifiers are the kernel's (`kernel::dev::arm64::intr`); this file is the
//! adapter `bsd`'s drivers keep calling under LZ's names and signatures, and the handles stay
//! `NonNull<MachineIntrHandle>`. N7.2b2b: the clock table went with `bsd`'s agtimer
//! (`arm_clock_func`, `arm_clock_register`, `arm_dflt_delay`, `delay`, `cpu_initclocks`,
//! `cpu_startclock`, `setstatclockrate`): the kernel's agtimer is the machine's
//! `kernel::time::clock::ClockHardware`, `kernel::time::clock`'s functions are the C's
//! (`delay` runs `arm_dflt_delay`'s loop until a clock is installed, the three others panic
//! with `intr.c`'s messages, where LZ's `unported!` went on), and arm64's machine trait
//! forwards to them. N7.2a3: both GICs are
//! the kernel's (`kernel::dev::arm64::{ampintc, agintc}`), each installed as the machine's
//! controller in `hal::cpu::intr` with the kernel's IPI slot set, so `arm_intr_func`,
//! `arm_set_intr_handler`, the IRQ and FIQ dispatch slots and `bsd`'s own
//! `intr_send_ipi_func` are gone; and with bsd's agintc, the last driver that registered a
//! `struct interrupt_controller`, the registration of a legacy controller went too
//! (`LegacyIc`, the adapter that made such a structure the kernel's `InterruptController`,
//! `arm_intr_register_fdt` and `arm_intr_parent_establish_fdt`/`_disestablish_fdt`, which
//! found a legacy controller's registration: none has a caller, the kernel's own are the
//! drivers'). N7.14a: the adapter's establish half went with its last callers (the legacy
//! `fdt_intr_*` of `machine::fdt`, `include/fdt.rs`'s aliases and the PCI edge): the
//! `arm_intr_establish_fdt*` family, `arm_intr_disestablish_fdt`, `arm_intr_enable`,
//! `arm_intr_disable`, `arm_intr_route`, `intr_barrier`, `intr_set_wakeup`, the
//! `NativeIntrHandle` they handed out and the re-exports of the kernel's
//! `arm_intr_get_parent`, `arm_intr_map_msi`, `arm_intr_init_fdt`, `arm_intr_cpu_enable`,
//! the wakeup functions and `MAX_INTERRUPT_CELLS` (every driver that establishes an
//! interrupt is the kernel's and calls `kernel::dev::arm64::intr` itself). What stays is the
//! `spl(9)` half `machine::intr` forwards to and `arm_send_ipi`, until N9.
//!
//! ## Deviations
//! - `arm_intr_func` is `hal::cpu::intr::IntrHardware`, implemented by the controller in the
//!   kernel and installed by its attach (N7.2a3); `intr_send_ipi_func` is the kernel's slot
//!   (`kernel::dev::arm64::intr::intr_send_ipi_func`), which [`arm_send_ipi`] reads; `arm_smask`,
//!   `ci_cpl`, `ci_ipending` and the `arm_dflt_*` bodies are `hal::cpu::intr`'s.
//! - `interrupt_controllers` is the kernel's registry (`controllers()`, every registered
//!   controller and the pre-registrations, in the C's order) since N7.2a2:
//!   the kernel's `acpipci` and `acpi_machdep` walk it there, and `ampintc`'s GICv2m frames, its last
//!   walker here, are the kernel's. `bsd`'s mirror list of the legacy structures is gone.
//! - The `spl` functions (`splraise`, `spllower`, `splx`) and `arm_splassert_check`'s
//!   `setipl` go through the installed controller (`hal::cpu::intr`): the controller's method,
//!   one indirect call, as LZ's `arm_intr_func`.
//! - `splassert` before a controller attaches: LZ's table was registered by `initarm`, so
//!   the kernel's callers reached `arm_splassert_check` from the first `spl` on; since N7.2a2
//!   `hal::cpu::intr::splassert` runs the same check itself until a controller installs
//!   (`hal::cpu::intr::splassert_check`, the report through `bsd`'s `splassert_fail` by the
//!   `Printf` bridge): main's behaviour kept, not a gap.

use crate::arch::arm64::include::cpu::{CpuInfo, curcpu};
use crate::arch::arm64::include::intr::IPL_NONE;
use crate::kern::kern_sched::cpu_number_of;
use crate::kern::subr_prf::{panic, splassert_fail};
use kernel::dev::arm64::intr as core_intr;

/// `arm_smask[level]` (`hal::cpu::intr::smask`, the table's owner since N4.5c).
#[inline]
pub fn arm_smask(level: i32) -> u64 {
    hal::cpu::intr::smask(level)
}

/// `arm_dflt_splraise`: raise the level in `ci_cpl` (`hal::cpu::intr`'s).
pub fn arm_dflt_splraise(newcpl: i32) -> i32 {
    hal::cpu::intr::dflt_splraise(newcpl)
}

/// `arm_dflt_spllower`: lower the level, running what becomes unmasked (`hal::cpu::intr`'s).
pub fn arm_dflt_spllower(newcpl: i32) -> i32 {
    hal::cpu::intr::dflt_spllower(newcpl)
}

/// `arm_dflt_splx`: restore the level, running the pending soft interrupts it unmasks
/// (`hal::cpu::intr`'s).
pub fn arm_dflt_splx(newcpl: i32) {
    hal::cpu::intr::dflt_splx(newcpl);
}

/// `arm_dflt_setipl`: set the level (`hal::cpu::intr`'s).
pub fn arm_dflt_setipl(newcpl: i32) {
    hal::cpu::intr::dflt_setipl(newcpl);
}

/// `arm_do_pending_intr`: runs the soft interrupts pending above `pcpl`, highest first
/// (`hal::cpu::intr::do_pending_intr`).
pub fn arm_do_pending_intr(pcpl: i32) {
    hal::cpu::intr::do_pending_intr(pcpl);
}

/// `arm_init_smask`: which soft interrupts each level leaves unmasked, once
/// (`hal::cpu::intr::init_smask`, which owns the table since N4.5c).
pub fn arm_init_smask() {
    hal::cpu::intr::init_smask();
}

/// `splraise`: through the installed controller (`hal::cpu::intr::splraise_raw`: the
/// kernel's `ampintc` or `agintc` itself; the defaults before either attaches).
pub fn splraise(ipl: i32) -> i32 {
    hal::cpu::intr::splraise_raw(ipl)
}

/// `spllower`: through the installed controller.
pub fn spllower(ipl: i32) -> i32 {
    hal::cpu::intr::spllower(ipl)
}

/// `splx`: through the installed controller.
pub fn splx(ipl: i32) {
    hal::cpu::intr::splx(ipl)
}

/// `softintr`: marks a soft interrupt pending on this CPU.
pub fn softintr(si: i32) {
    hal::cpu::intr::softintr(si as usize);
}

/// `arm_splassert_check`: the `DIAGNOSTIC` level check behind `splassert`.
pub fn arm_splassert_check(wantipl: i32, func: &str) {
    let oldipl = curcpu().core.cpl();

    if oldipl < wantipl {
        splassert_fail(wantipl, oldipl, func);
        // If the splassert_ctl is set to not panic, raise the ipl in a feeble attempt to
        // reduce damage.
        hal::cpu::intr::setipl(wantipl);
    }

    if wantipl == IPL_NONE && curcpu().core.idepth() != 0 {
        splassert_fail(-1, curcpu().core.idepth() as i32, func);
    }
}

// IPI implementation (MULTIPROCESSOR)

/// `arm_send_ipi`: sends IPI `id` (`ARM_IPI_*`) to `ci` through `intr_send_ipi_func`, the
/// kernel's slot that the attaching controller sets (`arm_no_send_ipi` before it).
#[cfg(feature = "multiprocessor")]
pub fn arm_send_ipi(ci: &CpuInfo, id: i32) {
    match core_intr::intr_send_ipi_func() {
        Some(f) => f(cpu_number_of(ci), id),
        None => arm_no_send_ipi(ci, id),
    }
}

/// `arm_no_send_ipi`: the controller sends no IPIs.
#[cfg(feature = "multiprocessor")]
pub fn arm_no_send_ipi(_ci: &CpuInfo, _id: i32) {
    panic(format_args!("arm_send_ipi() called: no ipi function"));
}
/* </CODE> */

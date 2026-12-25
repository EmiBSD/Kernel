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
//! `bsd`'s implementations of the `hal` runtime's bridges, and their registration.
//!
//! The runtime in `hal` (docs/ZERO_UNSAFE.md 0.1) names nothing of `bsd`: what it needs from
//! the code still here (`pool(9)`, `malloc(9)`, `curcpu()`, the sleep queues, and for the pmap
//! (N3.1) amd64's CPUs of the TLB shootdown) arrives as one `&'static dyn Trait` per bridge,
//! registered once. This file is those implementations: each method is one call into
//! the legacy function of the same name and nothing else (a bridge carries no logic,
//! section 0.3.2), with the C's modes spelled out; the console, `printf(9)` and
//! `arc4random(9)` are the kernel's own, only registered here; `Errno` is one type on both sides
//! (`sysdefs::base::errno`, which `crate::sys::errno` re-exports).
//! It writes no `unsafe` (decision 30: the memory bridges are safe traits). One piece of
//! storage is its own: the `struct pool`s of the first pools `hal` makes (`pmap_init`'s, before
//! `kmeminit`, as the C's static pools) are a static array, handed out once each.
//!
//! They are registered in two groups around the machine's early init, both on the boot CPU,
//! before interrupts and before any other CPU runs:
//!
//! - [`hal_bridges_first`], the first thing the image does (`stand`'s `kernel_start`): what the
//!   early init itself may need and what reads nothing. The seven take-once tokens, so no other
//!   code can hold one; the console table, `printf(9)` and the debugger, so a line, a panic or
//!   `boot -d` before `main()` goes where it goes later.
//! - [`hal_bridges_register`], by `stand::start_kernel` after the early init and the banner and
//!   just before `main()`: the rest, whose users are initialised from `main()` (after `uvm_init`,
//!   `kmeminit` and the pools). The trap handlers wait on purpose: an early fault must end in the
//!   debugger, not in `uvm_fault` with no kernel map.
//!
//! That is the boot contract `hal`'s soundness rests on (`sys/hal/bridges.rs`,
//! `sys/hal/mem/trust.rs`): the memory bridges are the kernel's own allocators, registered once.
//! The interrupt controller (`hal::cpu::intr::IntrHardware`) is no bridge since N7.2a3: the
//! kernel's GIC driver installs itself at its attach (`hal::cpu::intr::install`).
//! Registering does not call them; a bridge is used only by a piece whose subsystem is up.

use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use hal::mem::malloc::Malloc;
use hal::mem::pool::{PageSource, PoolBackend, RawPool};

use crate::ddb::db_output::{db_putchar, db_stack_dump};
use crate::ddb::db_usrreq::DB_LOG;
use crate::kern::kern_malloc::{free, malloc};
use crate::kern::subr_pool::{
    pool_cache_init, pool_get, pool_get_idle, pool_init, pool_prime, pool_put, pool_sethardlimit,
    pool_sethiwat, pool_setlowat, pool_wakeup,
};
use crate::sys::pool::Pool;
use kernel::base::prf::{DdbOut, KernPrintf};

/// One pool of `pool(9)` (`sys/kern/subr_pool.rs`).
impl RawPool for Pool {
    fn get(&self, flags: i32) -> Option<(NonNull<u8>, usize)> {
        pool_get(self, flags).map(|p| (p, self.pr_size.get() as usize))
    }

    fn get_idle(&self, flags: i32) -> Option<(NonNull<u8>, usize, bool)> {
        pool_get_idle(self, flags).map(|(p, yields)| (p, self.pr_size.get() as usize, yields))
    }

    fn yield_now(&self) {
        kernel::sched::r#yield::<crate::kern::proc_glue::BsdProcGlue>();
    }

    fn put(&self, item: NonNull<u8>) {
        pool_put(self, item);
    }

    fn nout(&self) -> u64 {
        u64::from(self.pr_nout.get())
    }

    fn npages(&self) -> u64 {
        u64::from(self.pr_npages.get())
    }

    fn size(&self) -> usize {
        self.pr_size.get() as usize
    }

    fn set_hiwat(&self, n: u32) {
        pool_sethiwat(self, n);
    }

    fn set_hardlimit(&self, n: u32) -> Result<(), crate::sys::errno::Errno> {
        pool_sethardlimit(self, n)
    }

    fn set_lowat(&self, n: u32) {
        pool_setlowat(self, n);
    }

    fn prime(&self, n: u32) -> Result<(), crate::sys::errno::Errno> {
        pool_prime(self, n)
    }

    fn cache_init(&self) {
        pool_cache_init(self);
    }

    /// `pool_wakeup(9)`: the requests queued for an item run again (`nmbclust_update` after
    /// the mbuf memory limit moved).
    fn wakeup(&self) {
        pool_wakeup(self);
    }
}

/// `pool_init(9)` of a new pool that lives for ever.
struct BsdPools;

/// How many `struct pool`s are kept in [`STATIC_POOLS`]: the pools `hal` and the kernel make
/// before `kmeminit` (`pmap_init`'s two on either machine: amd64's `pmappl` and `pvpl`, arm64's
/// `pmap` and `pted`; N3.4e: `rw_obj_init`'s `rwobjpl` and `uao_init`'s `aobjpl` and
/// `uaoeltpl`, which `uvm_km_init` runs for the kernel object; N3.5: `uvm_map_init`'s
/// `vmsppl`, `vmmpepl` and `vmmpekpl` and `uvm_addr_init`'s `uaddr`, `uaddrrnd`,
/// `uaddrbest` and `uaddrpivot`, the kernel's since the map moved: twelve), with room for
/// four more.
const NSTATIC_POOLS: usize = 16;

/// `struct pool`s that need no `malloc(9)`, for the first pools made: the C's `pmap_init`
/// runs before `kmeminit` (`uvm_init`) and calls `pool_init` on static `struct pool`s
/// (`pmap_pmap_pool`, `pmap_pv_pool`, `pmap_pted_pool`). Each is handed out once.
static STATIC_POOLS: [Pool; NSTATIC_POOLS] = [const { Pool::new() }; NSTATIC_POOLS];
/// How many of [`STATIC_POOLS`] were handed out.
static STATIC_POOLS_USED: AtomicUsize = AtomicUsize::new(0);
/// Whether `malloc(9)` serves the global allocator yet (`uvm_init` sets it after `kmeminit`):
/// a pool made before, past [`STATIC_POOLS`], is refused by name rather than by the
/// allocator's out-of-memory panic.
static HEAP_POOLS_READY: AtomicBool = AtomicBool::new(false);

/// `kmeminit` has run: the `struct pool`s past [`STATIC_POOLS`] may come from the heap.
pub fn hal_bridges_heap_ready() {
    HEAP_POOLS_READY.store(true, Ordering::Release);
}

/// The next `struct pool` of [`STATIC_POOLS`] no one has, if one is left.
fn static_pool() -> Option<&'static Pool> {
    let i = STATIC_POOLS_USED
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
            (n < NSTATIC_POOLS).then_some(n + 1)
        })
        .ok()?;
    STATIC_POOLS.get(i)
}

impl PoolBackend for BsdPools {
    /// The `struct pool` is one of [`STATIC_POOLS`] while one is left (so the pools made
    /// before `kmeminit` need no heap), then comes from the Rust global allocator
    /// (`malloc(9)` with `M_TEMP`, `M_NOWAIT` behind it; a failure there is the allocator's
    /// panic) and is leaked. Either way it lives for ever: `pool_init(9)` assumes its
    /// `struct pool` outlives every item, and no pool is ever destroyed here. The pool is the
    /// C's either way (`pool_init` with the caller's size, name and `ipl`), so `vmstat -m`
    /// and `kern.pool` show the same row. `align` is the element's alignment: one of
    /// `ALIGN(1)` or less becomes the C's callers' 0, which `pool_init` makes `ALIGN(1)` (the
    /// item rounded to it, as the C's); only one above it is passed on. `pool_init` keeps a
    /// nonzero alignment as the items' stride, and writes its free-item header (pointers,
    /// aligned to 8) in each item: at a smaller alignment the header was misaligned (N5.8u2,
    /// the 510-byte `udftrpl` items; the dev kernel's alignment check panicked).
    fn create(
        &self,
        size: usize,
        align: usize,
        ipl: i32,
        flags: i32,
        wchan: &'static str,
    ) -> Option<&'static dyn RawPool> {
        let align = if align <= crate::sys::param::align(1) {
            0
        } else {
            u32::try_from(align).ok()?
        };
        let pp = match static_pool() {
            Some(pp) => pp,
            None if HEAP_POOLS_READY.load(Ordering::Acquire) => heap_pool()?,
            None => kernel::assert::kpanic(format_args!(
                "pool_init {wchan}: more than NSTATIC_POOLS ({NSTATIC_POOLS}) pools before kmeminit"
            )),
        };
        pool_init(pp, size, align, ipl, flags, wchan, None);
        Some(pp)
    }

    /// As [`BsdPools::create`], the pool's pages from `source` through
    /// `POOL_ALLOCATOR_SOURCE` (its `pr_source`), never through `pool_set_constraints`: the
    /// constraint is the source's. `None` for a source whose page sizes are not
    /// `POOL_ALLOCATOR_SOURCE`'s (`pool_init` sizes the pool's pages from them).
    fn create_with(
        &self,
        size: usize,
        align: usize,
        ipl: i32,
        flags: i32,
        wchan: &'static str,
        source: &'static dyn PageSource,
    ) -> Option<&'static dyn RawPool> {
        use crate::kern::subr_pool::POOL_ALLOCATOR_SOURCE;
        if source.sizes() != POOL_ALLOCATOR_SOURCE.pa_pagesz {
            return None;
        }
        let align = if align <= crate::sys::param::align(1) {
            0
        } else {
            u32::try_from(align).ok()?
        };
        let pp = match static_pool() {
            Some(pp) => pp,
            None if HEAP_POOLS_READY.load(Ordering::Acquire) => heap_pool()?,
            None => kernel::assert::kpanic(format_args!(
                "pool_init {wchan}: more than NSTATIC_POOLS ({NSTATIC_POOLS}) pools before kmeminit"
            )),
        };
        pp.pr_source.set(Some(source));
        pool_init(
            pp,
            size,
            align,
            ipl,
            flags,
            wchan,
            Some(&POOL_ALLOCATOR_SOURCE),
        );
        Some(pp)
    }
}

/// A new `struct pool` from the Rust global allocator, leaked.
#[cfg(feature = "alloc")]
fn heap_pool() -> Option<&'static Pool> {
    Some(alloc::boxed::Box::leak(alloc::boxed::Box::new(Pool::new())))
}

/// Without the global allocator there is nowhere to keep a new pool once [`STATIC_POOLS`]
/// are gone: none is made.
#[cfg(not(feature = "alloc"))]
fn heap_pool() -> Option<&'static Pool> {
    None
}

/// `malloc(9)`/`free(9)` of `sys/kern/kern_malloc.rs`.
struct BsdMalloc;

impl Malloc for BsdMalloc {
    fn malloc(&self, size: usize, ty: i32, flags: i32) -> Option<(NonNull<u8>, usize)> {
        malloc(size, ty, flags).map(|p| (p, size))
    }

    fn free(&self, ptr: NonNull<u8>, ty: i32, size: usize) {
        free(ptr, ty, size);
    }

    fn nkmempages(&self) -> i32 {
        crate::kern::kern_malloc::nkmempages() as i32
    }
}

/// The CPUs as amd64's TLB shootdown and cache flush need them (`hal::vm::pmap::TlbCpus`):
/// `CPU_INFO_FOREACH`, `cpu_is_running`, `ci_proc_pmap`, `x86_fast_ipi`,
/// `wbinvd_on_all_cpus` and `ci_cflushsz` of `sys/arch/amd64/amd64/{cpu,ipi}.rs`.
#[cfg(all(machine_x86, feature = "multiprocessor"))]
struct BsdTlbCpus;

#[cfg(all(machine_x86, feature = "multiprocessor"))]
impl hal::vm::pmap::TlbCpus for BsdTlbCpus {
    fn for_each_other_running(&self, f: &mut dyn FnMut(usize, *const hal::vm::pmap::Pmap)) {
        let me = crate::machine::cpu::curcpu();
        crate::machine::cpu::cpu_info_foreach(&mut |ci| {
            if !core::ptr::eq(ci, me) && crate::machine::cpu::cpu_is_running(ci) {
                f(
                    ci.ci_cpuid.get() as usize,
                    ci.ci_proc_pmap.load(Ordering::Relaxed).cast_const(),
                );
            }
        });
    }

    fn send(&self, cpuid: usize, ipi: hal::vm::pmap::TlbIpi) -> bool {
        use crate::machine::x86::{LAPIC_IPI_INVLPG, LAPIC_IPI_INVLRANGE, LAPIC_IPI_INVLTLB};
        let vector = match ipi {
            hal::vm::pmap::TlbIpi::Page => LAPIC_IPI_INVLPG,
            hal::vm::pmap::TlbIpi::Range => LAPIC_IPI_INVLRANGE,
            hal::vm::pmap::TlbIpi::Tlb => LAPIC_IPI_INVLTLB,
        };
        let mut sent = false;
        crate::machine::cpu::cpu_info_foreach(&mut |ci| {
            if ci.ci_cpuid.get() as usize == cpuid {
                sent = crate::machine::x86::x86_fast_ipi(ci, vector).is_ok();
            }
        });
        sent
    }

    fn wbinvd_all(&self) {
        let _ = crate::machine::x86::wbinvd_on_all_cpus();
    }

    fn cflushsz(&self) -> usize {
        crate::machine::cpu::curcpu().ci_cflushsz.get() as usize
    }
}

/// `ddb(4)` for the kernel's `printf(9)` and `panic(9)`, while the debugger is here.
struct BsdDdb;

impl BsdDdb {
    /// Before `getbootinfo` gave this CPU its `curcpu()` there is none, and what follows would
    /// fault for ever.
    fn curcpu_ready() {
        <crate::machine::Machine as crate::machine::Cpu>::panic_early();
    }
}

impl DdbOut for BsdDdb {
    fn putchar(&self, c: u8) {
        db_putchar(i32::from(c));
    }

    fn logs(&self) -> bool {
        DB_LOG.load(Ordering::Relaxed) != 0
    }

    fn stack_dump(&self) {
        Self::curcpu_ready();
        db_stack_dump();
    }

    fn enter(&self) {
        Self::curcpu_ready();
        crate::machine::db_machdep::db_enter();
    }
}

/// The kernel's scheduler as `hal::sync::sleep`'s sleeps (`kernel::sched::KernelSleep`).
static KERNEL_SLEEP: kernel::sched::KernelSleep<crate::kern::proc_glue::BsdProcGlue> =
    kernel::sched::KernelSleep::new();
static BSD_POOLS: BsdPools = BsdPools;
static BSD_MALLOC: BsdMalloc = BsdMalloc;
/// What `hal`'s trap code asks for a kernel-mode fault (`hal::cpu::trap::KernelFault`, N4.8b) and what a trap from
/// user mode asks the kernel through its door (`kernel::trap::UserTraps`, decision 56): the
/// kernel's, over `bsd`'s threads.
#[cfg(not(machine_x86))]
static KERNEL_TRAP: kernel::trap::KernelTrap<crate::kern::proc_glue::BsdProcGlue> =
    kernel::trap::KernelTrap::new();
/// The kernel's `printf(9)`, `log(9)` and `panic(9)`; `bsd` only registers them while the
/// kernel cannot (N9).
static KERN_PRINTF: KernPrintf<crate::kern::proc_glue::BsdProcGlue> = KernPrintf::NEW;
static BSD_DDB: BsdDdb = BsdDdb;
#[cfg(all(machine_x86, feature = "multiprocessor"))]
static BSD_TLB_CPUS: BsdTlbCpus = BsdTlbCpus;

/// The machine's clock hardware where `bsd`'s machine code is the clock
/// (`crate::machine::cpu`'s `cpu_initclocks`, `cpu_startclock`, `setstatclockrate` and
/// `delay`: amd64's); registered only where `Cpu::KERNEL_CLOCK` is false (arm64's clock is the
/// kernel's agtimer, which installs itself, N7.2b2b), and compiled nowhere since N9.0.4
/// (`bsd_machine_clock`, `build.rs`'s `NEVER_SET`; N7, U14: the arm64 image holds no `bsd`
/// side of the `ClockHardware` bridge).
#[cfg(bsd_machine_clock)]
struct BsdClockHardware;

#[cfg(bsd_machine_clock)]
impl kernel::time::clock::ClockHardware for BsdClockHardware {
    fn initclocks(&self) {
        crate::machine::cpu::cpu_initclocks();
    }

    fn startclock(&self) {
        crate::machine::cpu::cpu_startclock();
    }

    fn setstatclockrate(&self, newhz: i32) {
        crate::machine::cpu::setstatclockrate(newhz);
    }

    fn delay(&self, usecs: u32) {
        crate::machine::cpu::delay(usecs);
    }
}

#[cfg(bsd_machine_clock)]
static BSD_CLOCK_HARDWARE: BsdClockHardware = BsdClockHardware;

/// The machine's `boot(9)` where it is still machdep's (`crate::machine::cpu::boot`, amd64's),
/// for `kernel::base::reboot::reboot`. Nothing sets `bsd_machine_boot` since N9.0.4 (`build.rs`'s
/// `NEVER_SET`), so nothing registers it, on the host either: the bridge waits for amd64 at N10.
/// arm64's is the kernel's (`kernel::base::boot`, N7.boot9), which `reboot` calls directly.
#[cfg(bsd_machine_boot)]
struct BsdMachineBoot;

#[cfg(bsd_machine_boot)]
impl kernel::base::reboot::MachineBoot for BsdMachineBoot {
    fn boot(&self, howto: i32) -> ! {
        crate::machine::cpu::boot(howto)
    }
}

#[cfg(bsd_machine_boot)]
static BSD_MACHINE_BOOT: BsdMachineBoot = BsdMachineBoot;

/// Whether `hal`'s `TlbCpus` slot holds `bsd`'s CPUs (amd64's processors are started only
/// then: `Machine::cpu_boot_secondary_processors`).
static TLB_CPUS_REGISTERED: AtomicBool = AtomicBool::new(false);

/// The first group (the module docs), before the machine reads what the loader left: nothing
/// here reads anything, takes a lock or needs `curcpu()`. A second call changes nothing: a
/// token stays with its holder and each slot keeps its first implementation.
pub fn hal_bridges_first() {
    // hal's one kcopy token, first in bsd's boot (a safe copy onto any kernel address its
    // holder names, N4.8b): no code of the forbid crates has run, and an earlier take by
    // anyone panics the boot here, so none can hold it. The ABI is
    // linked into the image (decision 47) but can neither take nor hold the token:
    // `abi-check` R6 refuses `abi` any path into `hal::user`; no function of `abi` runs
    // before the first system call (the ABI registers nothing: `entry` calls its handler on
    // a trap from user mode, long after this function returns with every take below done); any
    // later take gets `None`; and R5 refuses `abi` a static of interior mutability that
    // could keep one.
    kernel::file::uio::kcopy_take();
    // And mm(4) its own (hal::user::PhysKcopyToken, N9.7): /dev/mem's copies of physical memory.
    crate::machine::conf::mem_kcopy_take();
    // And ddb's `call` its token (hal::cpu::trap::DbCallToken, U28: a call of any kernel
    // address, whose faults come back), taken here for the same reason: only the debugger's
    // operator names those addresses.
    crate::ddb::db_command::db_call_take();
    // And the kernel's window leg of uiomove its own token (hal::user::WindowKcopyToken,
    // N5.9t1), taken by kernel::file::uio here for the same reason.
    kernel::file::uio::window_kcopy_take();
    // And the SCSI midlayer its data token (hal::user::XsKcopyToken, N7.10c, the user's F1):
    // the adapters' copies of a transfer's data the kernel has only as an address, taken
    // here for the same reason.
    kernel::dev::scsi::scsiconf::xs_kcopy_take();
    // And the buffer layer its data token (hal::user::BufKcopyToken, N7.12b, the user's F1):
    // a disk driver's copies of a busy buffer's data the kernel has only as an address
    // (BufRef::data_read/data_write), taken here for the same reason.
    kernel::fs::buf::buf_kcopy_take();
    // And the publisher of the interface addresses' storage (hal::ds::link::SaToken, N6.3a): the
    // kernel's interface layer copies what a link names, so only bsd's internet protocols,
    // which own that storage, may make one name it; taken here for the same reason.
    crate::net::if_var::sa_token_take();
    // The console (N7.9b1): the kernel's console table, whose `cn_tab` the machine's
    // attach code selects; `bsd` only registers it while the kernel cannot (N9).
    let _ = hal::bridges::register_console(&kernel::dev::cons::CONSOLE);
    let _ = kernel::base::prf::set_ddb_out(&BSD_DDB);
    let _ = hal::bridges::register_printf(&KERN_PRINTF);
    // ddb's entry (`db_ktrap`) for the machine's trap code: a panic or `boot -d` in the early
    // init enters it.
    <crate::machine::Machine as crate::machine::DbMachdep>::install_debugger();
}

/// The second group (the module docs), once, before `main()`; a second call changes nothing.
pub fn hal_bridges_register() {
    let _ = hal::bridges::register_sleep(&KERNEL_SLEEP);
    let _ = hal::bridges::register_pool_backend(&BSD_POOLS);
    let _ = hal::bridges::register_malloc(&BSD_MALLOC);
    // What the machine's trap code asks (N4.8b), and the kernel's door for a trap from user
    // mode (decision 56: the kernel's own table, which the kernel cannot fill itself while its
    // process code is generic over bsd's glue): before the first thread runs.
    #[cfg(not(machine_x86))]
    let _ = hal::cpu::trap::install(&KERNEL_TRAP);
    #[cfg(not(machine_x86))]
    let _ = kernel::trap::install(&KERNEL_TRAP);
    // `arc4random(9)` (N7.13): the kernel's generator, which `hal`'s own users (the ASID
    // allocator) reach through the slot; `bsd` only registers it while the kernel cannot (N9).
    let _ = hal::bridges::register_random(&kernel::dev::rnd::RANDOM);
    // The start of every new thread and the kernel's own threads: `kernel::proc::fork` (N4.6a),
    // with what `fork` returns in a child, the ABI's constant (decision 56, E1).
    let _ = kernel::proc::fork::init::<crate::kern::proc_glue::BsdProcGlue>(
        abi::arch::current::CHILD_RETURN,
    );
    // The kernel crate's own bridges (N4.1): slots only, used from `main()` on.
    // N4.8a: the machine's clock hardware and boot(9), for kernel::time::clock and kernel::base::reboot.
    // N7.2b2b: not on arm64, whose clock is the kernel's agtimer (installed by its
    // agtimer_init and attach); the machine's clock functions forward there. N7 (U14): not
    // compiled there either.
    #[cfg(bsd_machine_clock)]
    if !<crate::machine::Machine as crate::machine::Cpu>::KERNEL_CLOCK {
        let _ = kernel::time::clock::install_clock_hardware(&BSD_CLOCK_HARDWARE);
    }
    // N7.boot9: boot(9) is the kernel's on arm64, which compiles no MachineBoot.
    #[cfg(bsd_machine_boot)]
    let _ = kernel::base::reboot::install_machine_boot(&BSD_MACHINE_BOOT);
    // N5.2: the device switch (machine::conf's cdevsw[] and bdevsw[]) for the kernel's
    // special files, before the first device vnode (cdevvp of the console, the root's bdevvp).
    let _ = kernel::fs::spec::register_devsw::<crate::kern::proc_glue::BsdProcGlue>(
        &crate::sys::specdev::BSD_DEVSW,
    );
    // sysctl(2)'s nodes still in bsd, its bounded variables, the disk list's export and
    // physmem, for kernel::base::sysctl's dispatcher (N4.6b).
    crate::kern::kern_sysctl::sysctl_register_legacy();
    // amd64's shootdowns; a machine that broadcasts its TLB invalidations (arm64) has none.
    #[cfg(all(machine_x86, feature = "multiprocessor"))]
    {
        let _ = hal::bridges::register_tlb_cpus(&BSD_TLB_CPUS);
        TLB_CPUS_REGISTERED.store(true, Ordering::Release);
    }
}

/// Whether the TLB shootdown's CPUs are registered (always, once [`hal_bridges_register`]
/// ran, on a machine that has them), for the check before the application processors start.
pub fn tlb_cpus_registered() -> bool {
    TLB_CPUS_REGISTERED.load(Ordering::Acquire)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec::Vec;
    use std::{assert, assert_eq};

    use super::*;

    #[test]
    fn the_first_group_twice_changes_nothing() {
        // The doubles first (they take the kernel's four tokens and fill the printf slot, once
        // for the process): what a slot holds stays, whoever comes after.
        kernel::testutil::install();
        hal_bridges_first();
        let held = || core::ptr::from_ref(crate::ddb::db_command::db_call_token()).addr();
        let before = held();
        // A token taken by somebody else would be a panic here.
        hal_bridges_first();
        assert_eq!(held(), before);
        // The kernel's own keep them with no accessor: they are gone from hal, and the calls
        // above would have panicked had anybody else taken them. mm(4)'s is taken by the
        // machine that has one (`Conf::mem_kcopy_take`: arm64's, not the host's).
        assert!(hal::user::KcopyToken::take().is_none());
        assert!(hal::user::WindowKcopyToken::take().is_none());
        assert!(hal::bridges::register_console(&kernel::dev::cons::CONSOLE).is_err());
        assert!(hal::bridges::register_printf(&KERN_PRINTF).is_err());
    }

    #[test]
    fn the_static_pools_are_handed_out_once_each() {
        // Other tests may take some meanwhile: what this one gets is distinct, at most
        // NSTATIC_POOLS in all, and once they are gone none comes back.
        let mut got: Vec<&'static Pool> = Vec::new();
        while let Some(pp) = static_pool() {
            assert!(
                !got.iter().any(|q| core::ptr::eq(*q, pp)),
                "a pool handed out twice"
            );
            got.push(pp);
        }
        assert!(got.len() <= NSTATIC_POOLS);
        assert!(
            got.iter()
                .all(|pp| STATIC_POOLS.iter().any(|q| core::ptr::eq(q, *pp)))
        );
        assert!(static_pool().is_none());
        assert_eq!(STATIC_POOLS_USED.load(Ordering::Relaxed), NSTATIC_POOLS);
    }

    /// IDIOMS row 210 (20a738e7): an element aligned to `ALIGN(1)` (8) or less reaches
    /// `pool_init` as 0, which makes it `ALIGN(1)`, so the item size is rounded to 8 whatever
    /// the smaller alignment; a larger one is passed on and rounds the item to itself.
    #[test]
    fn create_passes_zero_for_an_alignment_of_eight_or_less() {
        // pool_init takes the pool list's rwlock, whose owner is the same for every test
        // thread on the host: under the page system's lock, as every other test that makes
        // pools, or a pool made in parallel (dma_alloc's) panics "enter write deadlock".
        let _g = crate::kern::subr_pool::tests::setup_real_memory();
        // The static pools may be gone (the test above takes them): the heap ones serve.
        hal_bridges_heap_ready();
        // (alignment asked, item size asked, item size the pool keeps)
        let table: [(usize, usize, usize); 8] = [
            (1, 100, 104),
            (2, 100, 104),
            (4, 100, 104),
            (8, 100, 104),
            (16, 100, 112),
            (32, 100, 128),
            (64, 100, 128),
            (8, 510, 512),
        ];
        for (n, (align, size, want)) in table.into_iter().enumerate() {
            let wchan = ["al0", "al1", "al2", "al3", "al4", "al5", "al6", "al7"][n];
            let pool = BSD_POOLS
                .create(size, align, 0, 0, wchan)
                .expect("a pool is made");
            assert_eq!(pool.size(), want, "align {align}, size {size}");
        }
    }
}
/* </TESTS> */

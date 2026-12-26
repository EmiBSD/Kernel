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
//! The bridge registry: what the runtime needs from the crates above it.
//!
//! Dependencies go one way, `stand -> kernel -> hal` (docs/ZERO_UNSAFE.md section 0.1): `hal`
//! cannot call the kernel's sleep queues, its console, its `printf(9)` or its page allocators.
//! Each of those is a trait declared beside
//! the primitive that uses it, and the kernel's boot (`kernel::base::init`, N9.14) registers one
//! `&'static dyn Trait` implementation here, once, before first use. A bridge carries no logic
//! (section 0.3.2): each method is one call into the kernel's function of the same name.
//!
//! A slot whose implementation is not the kernel's is a row of `bridges.toml` (`trait`, `for`,
//! `paid_by`, the milestone that moves the implementation in and removes the row): since N9 the
//! frozen rows alone, amd64's and ntfs's, which N10 pays.
//! The kernel crate's own bridges (`Fd`, `Kq`, ... for pipe(2), N2.6) live in `kernel`, in the
//! same shape, one [`crate::sync::once::OnceStatic`] each.
//!
//! What each primitive does while its bridge is not registered (early boot, host tests that
//! register none) is written in its module and is never a panic in a hot path: no interrupts
//! yet (`intr.rs`). The running CPU is no bridge since N4.5a: its core (`cpu.rs`) is read
//! from the machine's per-CPU register.
//!
//! The kernel's page allocator is not a bridge: `kernel::vm::km` implements `hal`'s
//! [`crate::mem::kmbuf::PageMemory`] and its callers pass it down as a value (N3.2), as the pmap's
//! page provider is (D16).
//!
//! **The boot contract.** Every bridge is a safe trait (decision 30). What gives `hal`'s own
//! allocators their pages (`MemHost`) is registered once by the kernel's boot
//! (`kernel::base::init::register_late`, right before `main()`, on the boot CPU,
//! before interrupts and before any user of the pieces) with the kernel's own page allocators;
//! `hal`'s soundness rests on that registration: the pages they return are kernel memory of the
//! size granted, exclusively the caller's until given back (`sys/hal/mem/trust.rs` checks every
//! answer for alignment and size). A slot is set once, so nothing registered later can replace
//! them. The two slots of the host's doubles (`PoolBackend`, `Malloc`) are in no kernel image.
//!
//! ## Redesign
//! - Not a port: the C calls these functions directly. The registry is the one place where
//!   an arrow goes up, so it is audited here: the slots are private, a slot is set once
//!   (`register_*` refuses a second implementation), and a reader gets an `Option`.

use crate::cons::Console;
#[cfg(not(target_os = "none"))]
use crate::mem::malloc::Malloc;
use crate::mem::memhost::MemHost;
#[cfg(not(target_os = "none"))]
use crate::mem::pool::PoolBackend;
use crate::prf::Printf;
use crate::sync::once::OnceStatic;
use crate::sync::sleep::Sleep;
#[cfg(any(
    not(target_os = "none"),
    target_arch = "x86_64",
    target_arch = "aarch64"
))]
use crate::vm::pmap::{Random, TlbCpus};

/// A second registration of a bridge, which keeps the first; names the trait.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AlreadyRegistered(pub &'static str);

/// One slot: a private `OnceStatic` of the trait object, its `register_*` function and its
/// crate-private reader (with the attribute given after the reader's name, when one is).
macro_rules! bridge {
    ($(#[$doc:meta])* $slot:ident: $tr:ident, $register:ident, $get:ident $(#[$gattr:meta])?) => {
        static $slot: OnceStatic<&'static dyn $tr> = OnceStatic::new();

        $(#[$doc])*
        pub fn $register(imp: &'static dyn $tr) -> Result<(), AlreadyRegistered> {
            $slot
                .set(imp)
                .map_err(|_| AlreadyRegistered(::core::stringify!($tr)))
        }

        /// The registered implementation, `None` before registration.
        $(#[$gattr])?
        pub(crate) fn $get() -> Option<&'static dyn $tr> {
            $slot.get().copied()
        }
    };
}

bridge!(
    /// Registers the sleep queues (`kernel::sched::KernelSleep`), by the kernel's boot
    /// (`kernel::base::init`; not a row of `bridges.toml`).
    SLEEP: Sleep,
    register_sleep,
    sleep
);

#[cfg(not(target_os = "none"))]
bridge!(
    /// Registers what makes a host test's or a bench's pools instead of `pool(9)`; not in a
    /// kernel image, whose pools are `hal`'s own (`hal::mem::poolcore`).
    POOL_BACKEND: PoolBackend,
    register_pool_backend,
    pool_backend
);

#[cfg(not(target_os = "none"))]
bridge!(
    /// Registers what makes a host test's or a bench's `malloc(9)` blocks; not in a kernel
    /// image, whose blocks are `hal`'s own (`hal::mem::kmem`).
    MALLOC: Malloc,
    register_malloc,
    malloc
);

bridge!(
    /// Registers what `hal`'s own allocators ask of the kernel ([`crate::mem::memhost`]): the
    /// page sources, the clock and `yield()`. Called once by the boot path, before the first
    /// pool is made. Not a bridge to legacy code: the kernel implements it for good.
    MEM_HOST: MemHost,
    register_mem_host,
    mem_host
);

bridge!(
    /// Registers the console (`cnputc`, `cngetc`, `cnpollc` of the kernel's console table,
    /// `kernel::dev::cons::CONSOLE`, N7.9b1), once `consinit()` has run; registered by
    /// the kernel's boot (`kernel::base::init`; not a row of `bridges.toml`).
    CONSOLE: Console,
    register_console,
    console
);

bridge!(
    /// Registers `printf(9)` (`kernel::base::prf::KernPrintf`: the console and the message
    /// buffer) for the lines of `hal` and of the kernel's code that names no glue
    /// (`hal::prf`); registered by the kernel's boot (`kernel::base::init`; not a row of
    /// `bridges.toml`).
    PRINTF: Printf,
    register_printf,
    printf
);

// The pmap's two bridges exist where `hal::vm::pmap` does (`lib.rs`: the host, amd64 and arm64);
// their readers are the backends' (amd64's shootdown, arm64's ASID allocator).
#[cfg(any(
    not(target_os = "none"),
    target_arch = "x86_64",
    target_arch = "aarch64"
))]
bridge!(
    /// Registers the CPUs as amd64's TLB shootdown needs them (`CPU_INFO_FOREACH`,
    /// `cpu_is_running`, `ci_proc_pmap`, `x86_fast_ipi`, `wbinvd_on_all_cpus`, `ci_cflushsz` of
    /// `sys/arch/amd64/amd64/{cpu,ipi}.rs`). Paid by N4 (the CPUs enter hal with their kernel
    /// owner). arm64 registers none.
    TLB_CPUS: TlbCpus,
    register_tlb_cpus,
    tlb_cpus #[cfg_attr(
        not(all(target_os = "none", target_arch = "x86_64")),
        allow(dead_code, reason = "read by amd64's shootdown alone")
    )]
);

#[cfg(any(
    not(target_os = "none"),
    target_arch = "x86_64",
    target_arch = "aarch64"
))]
bridge!(
    /// Registers `arc4random(9)` for arm64's ASID allocator and, through `hal::random`, the
    /// kernel's modules (N3.5): the kernel's generator (`kernel::dev::rnd::RANDOM`, N7.13),
    /// which `hal` cannot name; not a bridge since then (decision 39), the kernel's
    /// boot registers it.
    RANDOM: Random,
    register_random,
    random
);

/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil;

    struct Other;

    impl Random for Other {
        fn random_u32(&self) -> u32 {
            0
        }
        fn random_buf(&self, _buf: &mut [u8]) {}
        fn enqueue_randomness(&self, _val: u32) {}
    }

    static OTHER: Other = Other;

    #[test]
    fn a_bridge_is_registered_once() {
        testutil::install();
        assert!(random().is_some());
        assert_eq!(register_random(&OTHER), Err(AlreadyRegistered("Random")));
    }
}
/* </TESTS> */

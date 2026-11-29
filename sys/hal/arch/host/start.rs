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
//! The host double of a secondary CPU's start (`hal::cpu::start`'s machine half): no CPU
//! starts. PSCI's `CPU_ON` reaches the test thread's fake firmware (`hal::cpu::smccc`'s
//! double) with fixed stand-ins for `hal`'s entry and record, so a test sees what the
//! firmware would be handed, and its status goes back as is (`hal::cpu::start` reads it); a
//! spin table's release gets the spin entry's stand-in, and the pending record is kept where
//! [`pending`] reads it. No decision is made here (`arch.md`: a double grows no logic).

use core::sync::atomic::{AtomicU64, Ordering};

use crate::cpu::CpuCore;
use crate::cpu::start::{StartError, StartMethod};

/// The least stack a secondary CPU starts on: arm64's `USPACE` (six 4 KiB pages).
pub(crate) const STACK_MIN: usize = 6 * 4096;

/// The stand-in for `hal_ap_entry`'s physical address.
pub(crate) const FAKE_ENTRY: u64 = 0x4000_1000;
/// The stand-in for `hal_ap_entry_spin`'s physical address.
pub(crate) const FAKE_ENTRY_SPIN: u64 = 0x4000_2000;
/// The stand-in for CPU 0's record's physical address; CPU `n`'s is this plus `n`.
pub(crate) const FAKE_RECORD: u64 = 0x4800_0000;

/// The spin table's pending record (arm64's `AP_PENDING`).
static AP_PENDING: AtomicU64 = AtomicU64::new(0);

/// The machine half on the host: `CPU_ON` to the thread's fake firmware with the stand-ins,
/// its status as is; a spin table's release written with the spin entry's stand-in, status 0.
#[allow(
    clippy::unnecessary_wraps,
    reason = "arm64's machine half's shape: its address lookups fail with NotMapped, the facade calls either"
)]
pub(crate) fn start(
    n: usize,
    hwid: u64,
    how: &StartMethod<'_>,
    _core: &'static CpuCore,
    _stack_top: usize,
) -> Result<i32, StartError> {
    let record = FAKE_RECORD + n as u64;
    match *how {
        StartMethod::Psci { conduit, cpu_on } => {
            Ok(super::smccc::trap(conduit, cpu_on, hwid, FAKE_ENTRY, record) as i32)
        }
        StartMethod::SpinTable { release, offset } => {
            AP_PENDING.store(record, Ordering::Release);
            release.write_at::<u64>(offset, FAKE_ENTRY_SPIN);
            Ok(0)
        }
    }
}

/// `dsb sy` (and `sev`): a fence on the host, where no CPU waits in `wfe`.
pub(crate) fn dsb_sy(_event: bool) {
    core::sync::atomic::fence(Ordering::SeqCst);
}

/// `wfe`: a spin-loop hint on the host (a test thread's wait re-reads its flag).
pub(crate) fn wfe() {
    core::hint::spin_loop();
}

/// The spin table's pending record, as the last release left it.
#[cfg(test)]
pub(crate) fn pending() -> u64 {
    AP_PENDING.load(Ordering::Acquire)
}
/* </CODE> */

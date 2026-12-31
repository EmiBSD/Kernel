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
 * Copyright (c) 1997 Charles D. Cranor and Washington University.
 * All rights reserved.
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
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * Copyright 2001 (c) Wasabi Systems, Inc.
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
//! amd64's TLB: the `MULTIPROCESSOR` shootdown protocol of `pmap.c` and the MMU's own
//! instructions the pmap uses (`%cr3`, `invlpg`, the cache flushes).
//!
//! Upstream: sys/arch/amd64/amd64/pmap.c @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/include/cpufunc.h @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/pmap.rs@3c62ede68802
//! LZ: sys/arch/amd64/include/cpufunc.rs@3c62ede68802
//!
//! The protocol, as the C's comment says: a shooting CPU takes `tlb_shoot_lock`, sets its
//! `tlb_shoot_counts[]` to the number of CPUs it will interrupt and sends them the IPI at
//! `splvm`; each target's stub (`vector.S`, `Xipi_invlpg`/`invlrange`/`invltlb`) flushes,
//! decrements the shooter's count and releases the lock with the last decrement. The call
//! that takes the lock is not the one that releases it, and nothing can block the IPI that
//! releases it. The shooter flushes its own TLB last, in parallel with the others;
//! `pmap_tlb_shootwait` spins until its count is 0. Page-table pages and pv entries are freed
//! only after it (`backend.rs`).
//!
//! The five words are statics of the C's shape, each on its own 64-byte line
//! ([`TlbShootWord`]): `vector.S` reaches them by symbol, so their types and layout never change.
//!
//! **Who waits for whom.** A shooter waits for the lock, which its holder's targets open, and later
//! for its own targets. A target answers wherever it is unless its interrupts are masked, at any
//! level and holding any lock, since the entries take none. So a processor that waits here lets the
//! shootdowns of the others in, or two that shoot at each other would wait for ever:
//! `pmap_start_tlb_shoot` and [`pmap_tlb_shootwait`] refuse a caller with its interrupts masked while
//! there is somebody to wait for.
//!
//! On a machine that goes down a processor may be silent for ever: both waits end then, once for all
//! (`hal::cpu::ipi`), and from there on a shootdown takes no lock, tells everybody to forget everything
//! and waits for nobody.
//!
//! **Who is missed.** The entry of a page table is written, with a locked instruction, before
//! [`shoot_targets`] looks. A processor that is not online then takes its whole TLB afresh when it
//! comes (`hal::cpu::ipi`); one that is, but has another program's pmap, loads `%cr3` after it has
//! said that it has this one (`cpuswitch.S`, `Backend::load`), and both are after the entry.
//!
//! ## Deviations
//! - PCID is off (`pmap_use_pcid` is never set: the C requires INVPCID, and nothing probes
//!   it): the `invpcid` branches and `tlb_shoot_first_pcid` are not there, where LZ kept them
//!   as `unported!` sites.
//! - `MP_LOCKDEBUG`'s spin-out into ddb is not configured.
//! - A caller with its interrupts masked is an assertion under `DIAGNOSTIC`, but for a CPU that has
//!   panicked or is in ddb, which goes on as the C's does.
//! - A machine that goes down does not wait for ever for a CPU that does not answer (OPENBSD_BUGS 1748),
//!   nor asks that who waits there lets the shootdowns of the others in: the wait has an end.
//!
//! ## Redesign
//! - LZ walks `CPU_INFO_FOREACH` over `bsd`'s `struct cpu_info` (`ci_proc_pmap`, `ci_cpuid`,
//!   `cpu_is_running`) and calls `x86_fast_ipi`: here the cores are the registry's, who answers is
//!   `hal::cpu::ipi`'s, and so is the command, which cannot fail to be sent: `pmap_tlb_shootfail` is
//!   no more. `splvm()` is `hal::cpu::intr::splraise(IPL_VM)`,
//!   `curcpu()->ci_cpuid` is `hal::cpu::cpu_number()`, `CPU_BUSY_CYCLE()` is `spin_loop`.
//! - `rcr3`, `lcr3`, `invlpg`, `tlbflush`, `mfence`, `clflush` and `wbinvd` are private
//!   `asm!` here (`cpufunc.h`'s, split from `bsd`'s `include/cpufunc.rs`, which keeps them for
//!   its other users until N4): `lcr3` takes a pmap, whose root is a PML4 with the kernel
//!   half, so no caller can load anything else.
//! - `curcpu()->ci_cflushsz` is what `cpuid` says the first time it is asked for: the processors of
//!   a machine have lines of one size.

use core::arch::asm;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use super::super::cpufunc::{cpuid, rdtsc};
use super::super::include::vmparam::VM_MIN_KERNEL_ADDRESS;
use crate::cpu::ipi::{self, Command, Dest, TlbIpi, X86_IPI_WBINVD};
use crate::vm::pmap::Pmap;
use sysdefs::base::param::PAGE_SIZE;

/// The CPUs `tlb_shoot_counts[]` has a word for: every one that there can be.
const TLB_MAXCPUS: usize = crate::cpu::MAXCPUS;

/// `CPUID_CFLUSH` (`<machine/specialreg.h>`): leaf 1's bit of the instruction.
const CPUID_CFLUSH: u32 = 0x0008_0000;
/// [`CFLUSHSZ`] before anybody asked.
const CFLUSHSZ_UNKNOWN: usize = usize::MAX;

/// `struct { volatile int x __attribute__((aligned(64))); }`: a shootdown word on a cache
/// line of its own, which the IPI stubs of `vector.S` reach by symbol.
#[repr(C, align(64))]
pub(crate) struct TlbShootWord<T>(pub(crate) T);

/// `tlb_shoot_lock`: held from `pmap_start_tlb_shoot` until the last target acknowledges
/// (the IPI stubs release it).
pub(crate) static TLB_SHOOT_LOCK: TlbShootWord<AtomicU32> = TlbShootWord(AtomicU32::new(0));
/// `tlb_shoot_cpu`: the `ci_cpuid` of the CPU holding `tlb_shoot_lock`.
pub(crate) static TLB_SHOOT_CPU: TlbShootWord<AtomicU32> = TlbShootWord(AtomicU32::new(0));
/// `tlb_shoot_counts[]`: per shooting CPU, the targets that have not flushed yet.
pub(crate) static TLB_SHOOT_COUNTS: [AtomicU32; TLB_MAXCPUS] =
    [const { AtomicU32::new(0) }; TLB_MAXCPUS];
/// `tlb_shoot_addr1`: the page, or the start of the range, to flush.
pub(crate) static TLB_SHOOT_ADDR1: TlbShootWord<AtomicUsize> = TlbShootWord(AtomicUsize::new(0));
/// `tlb_shoot_addr2`: the end of the range to flush.
pub(crate) static TLB_SHOOT_ADDR2: TlbShootWord<AtomicUsize> = TlbShootWord(AtomicUsize::new(0));

/// `ci_cflushsz`: the bytes of a line that `clflush` takes, 0 for none.
static CFLUSHSZ: AtomicUsize = AtomicUsize::new(CFLUSHSZ_UNKNOWN);

/// The targets of one shootdown: a bit per `ci_cpuid` (`u_int8_t mask[howmany(MAXCPUS, 8)]`).
type ShootMask = [u8; TLB_MAXCPUS.div_ceil(8)];

/// `rcr3`: reads `CR3`.
pub(super) fn rcr3() -> u64 {
    let val: u64;
    // SAFETY: reading CR3 has no side effect and touches no memory; the kernel runs at CPL 0,
    // where the instruction is allowed.
    unsafe { asm!("mov {}, cr3", out(reg) val, options(nomem, nostack, preserves_flags)) };
    val
}

/// `lcr3(pmap's root)`: switches this CPU to `pm`'s address space (PCID off: no PCID bits).
pub(super) fn lcr3(pm: &Pmap) {
    let root = pm.md.root();
    // SAFETY: `root` is the root of a pmap (PmapMd's invariant: the PML4 `pmap_bootstrap`
    // adopted from `start.S`, which maps the running kernel, or one `create` built and
    // filled with the kernel pmap's whole upper half, the slots of `kernel_map`, the direct
    // map and the image; the root is set before the pmap is shared and freed only with the
    // pmap, which is not loaded anywhere then). The kernel's code, stack and data stay mapped
    // at the same addresses after the switch, so execution continues; only the user half
    // changes, which no Rust reference points into. Memory is a clobber (not `nomem`): the
    // switch must not be moved across the accesses it orders.
    unsafe { asm!("mov cr3, {}", in(reg) root, options(nostack, preserves_flags)) };
}

/// `tlbflush`: reloads `CR3`, dropping the non-global TLB entries.
pub(super) fn tlbflush() {
    // SAFETY: loading the value `CR3` already holds changes no mapping; it only drops cached
    // translations, which the MMU refetches from the same tables.
    unsafe {
        asm!("mov {tmp}, cr3", "mov cr3, {tmp}", tmp = out(reg) _, options(nostack, preserves_flags));
    };
}

/// `invlpg(va)`: drops this CPU's TLB entry of `va` (and its paging-structure caches).
pub(super) fn invlpg(va: usize) {
    // SAFETY: dropping a TLB entry changes no mapping and touches no data: the next access
    // refetches the translation from the tables. Any address is allowed (a non-canonical one
    // is a no-op).
    unsafe { asm!("invlpg [{}]", in(reg) va, options(nostack, preserves_flags)) };
}

/// `mfence`: orders every load and store before it against those after it.
pub(crate) fn mfence() {
    // SAFETY: a fence changes no state; memory is a clobber (not `nomem`), as the C's.
    unsafe { asm!("mfence", options(nostack, preserves_flags)) };
}

/// `clflush(va)`: writes the cache line holding `va` back and drops it from every cache.
pub(super) fn clflush(va: usize) {
    // SAFETY: `clflush` changes no data, only where it is cached; an address that is not
    // mapped faults like any kernel access (a trap, then a panic), it corrupts nothing. Not
    // `nomem`: it must stay between the accesses to that line.
    unsafe { asm!("clflush [{}]", in(reg) va, options(nostack, preserves_flags)) };
}

/// `wbinvd`: writes back and invalidates this CPU's caches.
pub fn wbinvd() {
    // SAFETY: the caches are written back before they are invalidated, so no data is lost and
    // none changes; memory is a clobber.
    unsafe { asm!("wbinvd", options(nostack, preserves_flags)) };
}

/// `wbinvd_on_all_cpus()`: every CPU's caches written back and invalidated; nobody waits for the
/// others'.
pub(super) fn wbinvd_on_all_cpus() {
    ipi::x86_broadcast_ipi(X86_IPI_WBINVD);
    wbinvd();
}

/// `curcpu()->ci_cflushsz`: the `clflush` line size, 0 without `clflush` (then the flush is a
/// `wbinvd`, which is always correct).
pub(super) fn cflushsz() -> usize {
    let known = CFLUSHSZ.load(Ordering::Relaxed);
    if known != CFLUSHSZ_UNKNOWN {
        return known;
    }
    let leaf = cpuid(1, 0);
    let size = if leaf.edx & CPUID_CFLUSH != 0 {
        ((leaf.ebx >> 8) & 0xff) as usize * 8
    } else {
        0
    };
    CFLUSHSZ.store(size, Ordering::Relaxed);
    size
}

/// `pmap_update_pg(va)`: drops the TLB entry of one page.
pub(super) fn pmap_update_pg(va: usize) {
    invlpg(va);
}

/// `pmap_is_active`: is this pmap loaded into the specified processor's `%cr3`? (`active` is
/// that CPU's `ci_proc_pmap`.)
fn pmap_is_active(pm: &Pmap, active: usize) -> bool {
    pm.is_kernel() || pm.as_ptr().addr() == active
}

/// Another CPU may shoot at this one while it waits for one: it lets it (the module's docs).
fn may_wait() {
    crate::assert::kassert!(
        !crate::cpu::intr_masked() || crate::panic::past_caring() || ipi::wait_ends()
    );
}

/// `pmap_start_tlb_shoot`: obtain the "lock" for TLB shooting, and expect `targets` CPUs to
/// acknowledge. Whether it was: not on a machine that goes down whose lock never opens.
fn pmap_start_tlb_shoot(targets: u32) -> bool {
    may_wait();
    let cpuid = crate::cpu::cpu_number();
    while TLB_SHOOT_LOCK
        .0
        .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        if !ipi::answered(rdtsc, || TLB_SHOOT_LOCK.0.load(Ordering::Relaxed) == 0) {
            return false;
        }
    }
    TLB_SHOOT_CPU.0.store(cpuid as u32, Ordering::Relaxed);
    shoot_count(cpuid).swap(targets, Ordering::SeqCst);
    true
}

/// `tlb_shoot_counts[cpuid]`; a CPU id past the table is the machine's broken answer.
fn shoot_count(cpuid: usize) -> &'static AtomicU32 {
    match TLB_SHOOT_COUNTS.get(cpuid) {
        Some(c) => c,
        None => crate::assert::hal_panic(format_args!(
            "pmap_tlb_shoot: cpu {cpuid} past tlb_shoot_counts"
        )),
    }
}

/// `pmap_tlb_shootwait`: waits until every CPU this CPU shot at has flushed, or, on a machine that
/// goes down, until one of them has been silent for too long.
pub fn pmap_tlb_shootwait() {
    let count = shoot_count(crate::cpu::cpu_number());
    if count.load(Ordering::Acquire) == 0 {
        return;
    }
    may_wait();
    let _ = ipi::answered(rdtsc, || count.load(Ordering::Acquire) == 0);
}

/// The CPUs a shootdown of `pm` goes to: online, not this one, and (but for a kernel
/// address, `is_kva`) with `pm` active. The mask and the count.
fn shoot_targets(pm: &Pmap, is_kva: bool) -> (ShootMask, u32) {
    let mut mask: ShootMask = [0; TLB_MAXCPUS.div_ceil(8)];
    let mut targets = 0;
    for core in ipi::others() {
        if is_kva || pmap_is_active(pm, core.proc_pmap()) {
            let id = core.number();
            mask[id / 8] |= 1 << (id % 8);
            targets += 1;
        }
    }
    (mask, targets)
}

/// Sends `ipi` to the CPUs of `mask`. One that stops for good meanwhile never answers: only a machine
/// that goes down stops one, and there the wait ends.
fn shoot_send(mask: &ShootMask, ipi: TlbIpi) {
    for core in crate::cpu::cores() {
        let id = core.number();
        if mask[id / 8] & (1 << (id % 8)) != 0 {
            ipi::send(Dest::One(core.hwid() as u32), Command::Tlb(ipi));
        }
    }
}

/// Tells the CPUs that may have `sva..eva` of `pm` to drop it, by `ipi`; [`pmap_tlb_shootwait`] waits
/// for them.
fn shoot(pm: &Pmap, is_kva: bool, sva: usize, eva: usize, ipi: TlbIpi) {
    let (mask, targets) = shoot_targets(pm, is_kva);
    if targets == 0 {
        return;
    }
    let _s = crate::cpu::intr::splraise(crate::cpu::intr::IPL_VM);
    ipi::shoot(
        || pmap_start_tlb_shoot(targets),
        || {
            TLB_SHOOT_ADDR1.0.store(sva, Ordering::Relaxed);
            TLB_SHOOT_ADDR2.0.store(eva, Ordering::Relaxed);
            shoot_send(&mask, ipi);
        },
    );
}

/// `pmap_tlb_shootpage`: drops one page's TLB entry here (when `shootself`) and on every
/// other CPU that may cache it.
pub fn pmap_tlb_shootpage(pm: &Pmap, va: usize, shootself: bool) {
    shoot(pm, va >= VM_MIN_KERNEL_ADDRESS, va, va, TlbIpi::Page);
    if shootself {
        pmap_update_pg(va);
    }
}

/// `pmap_tlb_shootrange`: drops a range's TLB entries (here when `shootself`, and on the
/// other CPUs).
pub fn pmap_tlb_shootrange(pm: &Pmap, sva: usize, eva: usize, shootself: bool) {
    shoot(pm, sva >= VM_MIN_KERNEL_ADDRESS, sva, eva, TlbIpi::Range);
    if shootself {
        for va in (sva..eva).step_by(PAGE_SIZE) {
            pmap_update_pg(va);
        }
    }
}

/// `pmap_tlb_shoottlb`: drops the whole (non-global) TLB of a user pmap, here when
/// `shootself` and on the other CPUs that run it.
pub fn pmap_tlb_shoottlb(pm: &Pmap, shootself: bool) {
    crate::assert::kassert!(!pm.is_kernel());
    shoot(pm, false, 0, 0, TlbIpi::Tlb);
    if shootself {
        tlbflush();
    }
}

const _: () = {
    // The assembly's stride.
    assert!(size_of::<AtomicU32>() == 4);
    assert!(size_of::<TlbShootWord<AtomicU32>>() == 64);
    assert!(align_of::<TlbShootWord<AtomicUsize>>() == 64);
};
/* </CODE> */

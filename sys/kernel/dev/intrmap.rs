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
 * Copyright (c) 1980, 1986, 1993
 *	The Regents of the University of California.  All rights reserved.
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
 *	@(#)if.c	8.3 (Berkeley) 1/4/94
 * $FreeBSD: src/sys/net/if.c,v 1.185 2004/03/13 02:35:03 brooks Exp $
 */
/* </LICENSES> */

/* <CODE> */
//! Interrupt maps, `intrmap(9)`: which CPU serves each of a device's interrupts.
//!
//! Upstream: sys/kern/kern_intrmap.c @ 3ce1f3f79392
//! LZ: sys/kern/kern_intrmap.rs@e8249449d905
//!
//! Adapted (upstream) from DragonFly BSD's `if_ringmap`, generalised for every kind of
//! device. The CPUs that may take interrupts can be a subset of all CPUs: one per core (a
//! CPU whose `ci_smt_id` is not 0 is a second hardware thread and is left out). That set
//! ([`IntrCpus`]) is built again whenever `ncpus` has changed since the last one, and shared
//! by the maps made from it. [`intrmap_create`] picks how many interrupts a device gets (at
//! most `maxintrs`, at most one per interrupt CPU) and a grid: the CPUs are cut into groups
//! of `grid` and unit `n` of a driver starts at group `n` (wrapping), so several devices of
//! one driver spread their rings over different CPUs. Its users are the multi-queue drivers
//! with MSI-X: vio(4) and vmx(4) here (the C's ice, ix, ixv, aq, iavf, ixl, bnxt, igc, mcx and
//! ngbe are not ported).
//!
//! ## Deviations
//! - `__HAVE_CPU_TOPOLOGY` (both machines define it): `ci_smt_id` is 0 for every CPU of
//!   arm64, which declares the member (`arch/arm64/include/cpu.h:131-134`) and never assigns
//!   it (`arch/arm64/arm64/cpu.c`), so the set is every attached CPU; amd64's CPUID topology
//!   (`arch/amd64/amd64/identcpu.c:882-914`) is N10's, whose cpu driver gives `smt_id` its
//!   answer.
//! - `intrmap_cpu` answers the CPU's number (`ci_cpuid`), what a transport establishes on; a
//!   legacy driver finds the `cpu_info` by number (`bsd`'s `cpu_info_by_number`).
//! - `1 << (fls(nintrs) - 1)` (`libkern/fls.c`) is `1 << nintrs.ilog2()`; `nintrs` is never
//!   0 there (the set holds the boot CPU at least).
//! - `KASSERTMSG` is `kassert!` (`option DIAGNOSTIC`), the C's message as a comment at the
//!   site; an allocation the C cannot see fail (`M_WAITOK`) is `panic(9)`.
//!
//! ## Redesign
//! - LZ's `struct intrmap_cpus` was a `malloc`'d record with `bsd`'s `struct refcnt` and a
//!   `mallocarray`'d array of `&CpuInfo`, released by an `unsafe fn intrmap_cpus_put`, and
//!   the global set an `AtomicPtr` beside an `AtomicI32` and a legacy rwlock; a map was a
//!   `malloc`'d `&'static Intrmap` with raw pointers to its array and its set, taken back by
//!   an `unsafe fn intrmap_destroy` (18 `unsafe`). Here the set is an [`IntrCpus`] behind a
//!   counted [`MArc`] (`ic_refs` is its count: the global's and one per map), its CPUs an
//!   `MArray` of their numbers; the global set and `intrmap_ncpu` are the data of the
//!   `Rwlocked` that is `intrmap_lock` ([`INTRMAP`]), and the old set is dropped after the
//!   lock, as the C puts it; a map is an owned [`Intrmap`] whose drop is
//!   `intrmap_destroy` (its array freed, its reference on the set dropped). No `unsafe`.
//! - LZ's extra bound in the walk (`icpus == ncpus`, which the C lacks) has no array to
//!   bound: the set is counted, then filled, from the attached CPUs, which attach at
//!   autoconf before any driver maps an interrupt and never detach.
//! - `intrmap_create` takes the unit (`dv->dv_unit`) by value, so a kernel driver and a
//!   legacy one call it alike.

use hal::mem::malloc::{M_WAITOK, MArc, MArray};
use hal::sync::rwlock::Rwlocked;
use sysdefs::dev::intrmap::INTRMAP_POWEROF2;

use crate::assert::{kassert, kpanic};
use crate::dev::device::M_DEVBUF;

/// `struct intrmap_cpus`: one version of the set of CPUs that may take interrupts, shared by
/// the maps made from it; `ic_refs` is its handle's count.
pub struct IntrCpus {
    /// `ic_cpumap`, `ic_count` long: the CPUs' numbers (`ci_cpuid`).
    cpumap: MArray<u32>,
}

impl IntrCpus {
    /// `ic_count`.
    fn count(&self) -> u32 {
        self.cpumap.len() as u32
    }
}

/// `struct intrmap`: the CPU of each of a device's interrupts. Its drop is
/// `intrmap_destroy`: the array freed and the reference on the set dropped.
pub struct Intrmap {
    /// `im_cpus`: the CPU set the map indexes, one reference held.
    cpus: MArc<IntrCpus>,
    /// `im_cpumap`, `im_count` long: indexes into `cpus`.
    cpumap: MArray<u32>,
    /// `im_grid`: CPUs per group; unit `n` starts at group `n`.
    grid: u32,
}

impl Intrmap {
    /// `intrmap_count`: the device's number of interrupts.
    pub fn count(&self) -> u32 {
        self.cpumap.len() as u32
    }

    /// `intrmap_cpu`: the number of the CPU that serves interrupt (ring) `ring`.
    pub fn cpu(&self, ring: u32) -> usize {
        // "invalid ring %u"
        kassert!(ring < self.count());
        let icpu = self.cpumap[ring as usize];
        // "invalid interrupt cpu %u for ring %u (intrmap %p)"
        kassert!(icpu < self.cpus.count());
        self.cpus.cpumap[icpu as usize] as usize
    }
}

/// What `intrmap_lock` guards.
struct IntrmapState {
    /// `intrmap_cpus`: the current set, holding the global's reference; `None` before the
    /// first map.
    cpus: Option<MArc<IntrCpus>>,
    /// `intrmap_ncpu`: the `ncpus` that `cpus` was built for.
    ncpu: usize,
}

/// `intrmap_lock` ("intrcpus"), which serialises the rebuilds of the set, with
/// `intrmap_cpus` and `intrmap_ncpu`.
static INTRMAP: Rwlocked<IntrmapState> = Rwlocked::new(
    "intrcpus",
    IntrmapState {
        cpus: None,
        ncpu: 0,
    },
);

/// The machine as the walk reads it: `ncpus` and `CPU_INFO_FOREACH`.
#[cfg(not(test))]
mod machine {
    /// `ncpus`: the attached CPUs. A CPU attaches as the unit of its number, in order
    /// (mainbus attaches them first), so one past the highest number is their count.
    pub(super) fn ncpus() -> usize {
        hal::cpu::ncpus()
    }

    /// `CPU_INFO_FOREACH` with `__HAVE_CPU_TOPOLOGY`'s test: the numbers of the attached
    /// CPUs that are their core's first hardware thread, in number order.
    pub(super) fn cpus() -> impl Iterator<Item = u32> {
        hal::cpu::cores()
            .filter(|c| smt_id(c) == 0)
            .map(|c| c.number() as u32)
    }

    /// `ci->ci_smt_id`: 0 on arm64 (declared, never assigned: the module's deviations).
    fn smt_id(_c: &hal::cpu::CpuCore) -> u32 {
        0
    }
}

/// The test machine ([`testcpus`]).
#[cfg(test)]
mod machine {
    /// `ncpus`.
    pub(super) fn ncpus() -> usize {
        super::testcpus::ncpus()
    }

    /// The first threads' numbers.
    pub(super) fn cpus() -> impl Iterator<Item = u32> {
        super::testcpus::cpus().into_iter()
    }
}

/// `intrmap_cpus_get`: the current set of interrupt CPUs, built again if `ncpus` changed
/// since the last one; the caller gets a reference on it.
fn intrmap_cpus_get() -> MArc<IntrCpus> {
    let (ic, oic) = {
        let mut state = INTRMAP.write();
        let ncpus = machine::ncpus();
        match &state.cpus {
            Some(ic) if state.ncpu == ncpus => (ic.clone(), None),
            _ => {
                // there's a new "version" of the set of CPUs available, so we need to figure
                // out which ones we can use for interrupts.
                let ic = intrmap_cpus_build();
                state.ncpu = ncpus;
                // give this ref to the global, take a ref for the caller
                let oic = state.cpus.replace(ic.clone());
                (ic, oic)
            }
        }
    };
    // intrmap_cpus_put(oic), after the lock.
    drop(oic);
    ic
}

/// The walk of `intrmap_cpus_get`: the attached CPUs that may take interrupts, counted, then
/// gathered into a set of their own.
fn intrmap_cpus_build() -> MArc<IntrCpus> {
    let icpus = machine::cpus().count();
    let mut walk = machine::cpus();
    let mut short = false;
    let cpumap = MArray::new(M_DEVBUF, M_WAITOK, icpus, |_| {
        walk.next().unwrap_or_else(|| {
            short = true;
            0
        })
    });
    // The CPUs attach before any driver maps an interrupt and never detach: both walks see
    // the same CPUs.
    kassert!(!short);
    let Some(ic) = cpumap.and_then(|cpumap| MArc::new(M_DEVBUF, M_WAITOK, IntrCpus { cpumap }))
    else {
        kpanic(format_args!("intrmap: out of memory"));
    };
    ic
}

/// `intrmap_nintrs`: how many interrupts a device gets: what it asked for (0 for as many as
/// it can take), at most `maxintrs` and at most one per interrupt CPU.
fn intrmap_nintrs(ic: &IntrCpus, mut nintrs: u32, maxintrs: u32) -> u32 {
    // "invalid maximum interrupt count %u"
    kassert!(maxintrs > 0);

    if nintrs == 0 || nintrs > maxintrs {
        nintrs = maxintrs;
    }
    if nintrs > ic.count() {
        nintrs = ic.count();
    }
    nintrs
}

/// `intrmap_set_grid`: places unit `unit`'s interrupts on consecutive CPUs, starting at its
/// group of `grid` CPUs.
fn intrmap_set_grid(im: &mut Intrmap, unit: u32, grid: u32) {
    let ic_count = im.cpus.count();

    // "invalid if_ringmap grid %u"
    kassert!(grid > 0);
    // "invalid intrmap grid %u, count %u"
    kassert!(grid >= im.count());
    im.grid = grid;

    let offset = grid.wrapping_mul(unit) % ic_count;
    for (i, slot) in im.cpumap.iter_mut().enumerate() {
        *slot = offset + i as u32;
        // "invalid cpumap[%u] = %u, offset %u (ncpu %d)"
        kassert!(*slot < ic_count);
    }
}

/// `intrmap_create`: the interrupt map of unit `unit` of a driver (`dv->dv_unit`), for
/// `nintrs` interrupts (0: as many as useful) and at most `maxintrs`; `INTRMAP_POWEROF2` in
/// `flags` rounds the count down to a power of two. May sleep (`M_WAITOK`).
pub fn intrmap_create(unit: u32, nintrs: u32, maxintrs: u32, flags: u32) -> Intrmap {
    let ic = intrmap_cpus_get();
    intrmap_create_cpus(ic, unit, nintrs, maxintrs, flags)
}

/// The rest of `intrmap_create`, over the CPU set `ic` (whose reference the map takes).
fn intrmap_create_cpus(
    ic: MArc<IntrCpus>,
    unit: u32,
    nintrs: u32,
    maxintrs: u32,
    flags: u32,
) -> Intrmap {
    let mut nintrs = intrmap_nintrs(&ic, nintrs, maxintrs);
    if flags & INTRMAP_POWEROF2 != 0 {
        nintrs = 1 << nintrs.ilog2();
    }
    let Some(cpumap) = MArray::new(M_DEVBUF, M_WAITOK, nintrs as usize, |_| 0u32) else {
        kpanic(format_args!("intrmap: out of memory"));
    };

    let ic_count = ic.count();
    let mut grid = 0;
    let mut prev_grid = ic_count;
    for i in 0..ic_count {
        if !ic_count.is_multiple_of(i + 1) {
            continue;
        }

        grid = ic_count / (i + 1);
        if nintrs > grid {
            grid = prev_grid;
            break;
        }

        if nintrs > ic_count / (i + 2) {
            break;
        }
        prev_grid = grid;
    }
    let mut im = Intrmap {
        cpus: ic,
        cpumap,
        grid: 0,
    };
    intrmap_set_grid(&mut im, unit, grid);
    im
}

/// Host tests: `intrmap_cpus` forgotten, never freed (testing.md's rule for a global holding
/// kernel memory: the set may be an earlier test's, whose memory is gone), the CPU count with
/// it, so the next map builds a set in this test's memory; called by [`testcpus::set`], which
/// every test that maps interrupts calls first.
#[cfg(test)]
pub(crate) fn intrmap_test_reset() {
    let mut state = INTRMAP.write();
    core::mem::forget(state.cpus.take());
    state.ncpu = 0;
}

/// The test machine of the tests that map interrupts (this module's, vio(4)'s): the CPUs'
/// numbers and `ci_smt_id`s, set under [`testcpus::LOCK`], which those tests hold (the set
/// and the machine are the process's).
#[cfg(test)]
pub(crate) mod testcpus {
    use std::sync::{Mutex, MutexGuard, PoisonError};
    use std::vec::Vec;

    /// Held by every test that maps interrupts.
    pub(crate) static LOCK: Mutex<()> = Mutex::new(());

    /// Each CPU's number and `ci_smt_id`; empty: one CPU, number 0.
    static CPUS: Mutex<Vec<(u32, u32)>> = Mutex::new(Vec::new());

    /// [`LOCK`], whatever an earlier test's panic left.
    pub(crate) fn lock() -> MutexGuard<'static, ()> {
        LOCK.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The machine's CPUs from now on (`(number, ci_smt_id)`), the global set forgotten so the
    /// next map builds one ([`super::intrmap_test_reset`]); the caller holds [`LOCK`].
    pub(crate) fn set(_held: &MutexGuard<'static, ()>, cpus: &[(u32, u32)]) {
        *CPUS.lock().unwrap_or_else(PoisonError::into_inner) = cpus.to_vec();
        super::intrmap_test_reset();
    }

    /// The list itself (this module's tests: `ncpus` moved, the global set kept).
    pub(super) fn cpus_mut() -> MutexGuard<'static, Vec<(u32, u32)>> {
        CPUS.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `ncpus`.
    pub(super) fn ncpus() -> usize {
        CPUS.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
            .max(1)
    }

    /// The numbers of the CPUs whose `ci_smt_id` is 0.
    pub(super) fn cpus() -> Vec<u32> {
        let cpus = CPUS.lock().unwrap_or_else(PoisonError::into_inner);
        if cpus.is_empty() {
            return std::vec![0];
        }
        cpus.iter()
            .filter(|&&(_, smt)| smt == 0)
            .map(|&(n, _)| n)
            .collect()
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests for interrupt maps: the count and grid choice over CPU sets of several sizes
    // (built here, as `intrmap_cpus_get` would on a machine with that many cores), and
    // `intrmap_create` over the test machine: the running CPUs, SMT siblings left out, the set
    // built again when the CPU count moves, and the drop giving the set's reference back.

    use std::vec;
    use std::vec::Vec;
    use std::{assert, assert_eq};

    use super::*;
    use crate::testutil;

    /// A set of `count` CPUs numbered from 10 (so a map's CPUs are told from its indexes).
    fn fake_cpus(count: u32) -> MArc<IntrCpus> {
        let cpumap = MArray::new(M_DEVBUF, M_WAITOK, count as usize, |i| 10 + i as u32);
        let ic = cpumap.and_then(|cpumap| MArc::new(M_DEVBUF, M_WAITOK, IntrCpus { cpumap }));
        ic.unwrap_or_else(|| std::panic!("no memory for a set"))
    }

    /// `intrmap_create` over a set of `count` CPUs for unit `unit`: the count, grid and map.
    fn create(
        count: u32,
        unit: u32,
        nintrs: u32,
        maxintrs: u32,
        flags: u32,
    ) -> (u32, u32, Vec<u32>) {
        testutil::install();
        let ic = fake_cpus(count);
        let im = intrmap_create_cpus(ic.clone(), unit, nintrs, maxintrs, flags);
        assert_eq!(MArc::count(&ic), 2);
        let got = (im.count(), im.grid, im.cpumap.to_vec());
        for ring in 0..im.count() {
            assert_eq!(im.cpu(ring), 10 + got.2[ring as usize] as usize);
        }
        // intrmap_destroy: the map's reference on the set given back.
        drop(im);
        assert_eq!(MArc::count(&ic), 1);
        got
    }

    #[test]
    fn rings_spread_over_the_cpus_by_unit() {
        // One ring per device: unit n on CPU n.
        assert_eq!(create(4, 0, 1, 8, 0), (1, 1, vec![0]));
        assert_eq!(create(4, 1, 1, 8, 0), (1, 1, vec![1]));
        // As many rings as CPUs: every unit uses them all.
        assert_eq!(create(4, 0, 4, 8, 0), (4, 4, vec![0, 1, 2, 3]));
        assert_eq!(create(8, 1, 16, 16, 0), (8, 8, (0..8).collect()));
        // Two rings: groups of two CPUs, unit 1 takes the second group.
        assert_eq!(create(4, 1, 2, 8, 0), (2, 2, vec![2, 3]));
        assert_eq!(create(6, 1, 2, 8, 0), (2, 2, vec![2, 3]));
        // Not a divisor: the grid is the whole set.
        assert_eq!(create(4, 0, 0, 3, 0), (3, 4, vec![0, 1, 2]));
        // A unit past the groups wraps.
        assert_eq!(create(4, 3, 2, 8, 0), (2, 2, vec![2, 3]));
    }

    #[test]
    fn counts_are_bounded_and_rounded() {
        // 0 asks for maxintrs; never more than the CPUs.
        assert_eq!(create(1, 5, 0, 4, 0), (1, 1, vec![0]));
        assert_eq!(create(2, 0, 9, 4, 0), (2, 2, vec![0, 1]));
        // INTRMAP_POWEROF2 rounds 3 down to 2.
        assert_eq!(create(4, 0, 0, 3, INTRMAP_POWEROF2), (2, 2, vec![0, 1]));
        assert_eq!(create(4, 3, 0, 3, INTRMAP_POWEROF2), (2, 2, vec![2, 3]));
        assert_eq!(
            create(8, 0, 7, 8, INTRMAP_POWEROF2),
            (4, 4, vec![0, 1, 2, 3])
        );
    }

    #[test]
    fn intrmap_create_uses_the_running_cpus_and_shares_one_set() {
        testutil::install();
        let held = testcpus::lock();
        testcpus::set(&held, &[(0, 0), (1, 0), (2, 0), (3, 0)]);
        let im = intrmap_create(2, 0, 8, 0);
        assert_eq!(im.count(), 4);
        assert_eq!(
            (0..4).map(|r| im.cpu(r)).collect::<Vec<_>>(),
            vec![0, 1, 2, 3]
        );
        // The same set again while ncpus has not changed: the global's, the two maps'.
        let im2 = intrmap_create(1, 1, 1, 0);
        assert!(MArc::ptr_eq(&im.cpus, &im2.cpus));
        assert_eq!(MArc::count(&im.cpus), 3);
        assert_eq!(im2.cpu(0), 1);
        drop(im2);
        assert_eq!(MArc::count(&im.cpus), 2);
        drop(im);
        testcpus::set(&held, &[]);
    }

    #[test]
    fn smt_siblings_take_no_interrupts() {
        testutil::install();
        let held = testcpus::lock();
        // Two cores of two threads: CPUs 1 and 3 are second threads.
        testcpus::set(&held, &[(0, 0), (1, 1), (2, 0), (3, 1)]);
        let im = intrmap_create(0, 0, 8, 0);
        assert_eq!(im.count(), 2);
        assert_eq!((im.cpu(0), im.cpu(1)), (0, 2));
        let im1 = intrmap_create(1, 1, 8, 0);
        assert_eq!(im1.cpu(0), 2);
        drop((im, im1));
        testcpus::set(&held, &[]);
    }

    #[test]
    fn the_set_is_built_again_when_ncpus_moves() {
        testutil::install();
        let held = testcpus::lock();
        testcpus::set(&held, &[(0, 0), (1, 0)]);
        let im = intrmap_create(0, 0, 8, 0);
        assert_eq!(im.count(), 2);
        // A CPU more (an attach without `set`'s forgetting): ncpus moved, a new set; the old
        // one lives on in the first map alone, the global's reference dropped.
        *testcpus::cpus_mut() = vec![(0, 0), (1, 0), (2, 0)];
        let im2 = intrmap_create(0, 0, 8, 0);
        assert_eq!(im2.count(), 3);
        assert!(!MArc::ptr_eq(&im.cpus, &im2.cpus));
        assert_eq!(MArc::count(&im.cpus), 1);
        assert_eq!(MArc::count(&im2.cpus), 2);
        drop((im, im2));
        testcpus::set(&held, &[]);
    }
}
/* </TESTS> */

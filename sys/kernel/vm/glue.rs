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
 * Copyright (c) 1991, 1993, The Regents of the University of California.
 *
 * All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * The Mach Operating System project at Carnegie-Mellon University.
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
 *	@(#)vm_glue.c	8.6 (Berkeley) 1/5/94
 * from: Id: uvm_glue.c,v 1.1.2.8 1998/02/07 01:16:54 chs Exp
 *
 *
 * Copyright (c) 1987, 1990 Carnegie-Mellon University.
 * All rights reserved.
 *
 * Permission to use, copy, modify and distribute this software and
 * its documentation is hereby granted, provided that both the copyright
 * notice and this permission notice appear in all copies of the
 * software, derivative works or modified versions, and any portions
 * thereof, and that both notices appear in supporting documentation.
 *
 * CARNEGIE MELLON ALLOWS FREE USE OF THIS SOFTWARE IN ITS "AS IS"
 * CONDITION.  CARNEGIE MELLON DISCLAIMS ANY LIABILITY OF ANY KIND
 * FOR ANY DAMAGES WHATSOEVER RESULTING FROM THE USE OF THIS SOFTWARE.
 *
 * Carnegie Mellon requests users of this software to return to
 *
 *  Software Distribution Coordinator  or  Software.Distribution@CS.CMU.EDU
 *  School of Computer Science
 *  Carnegie Mellon University
 *  Pittsburgh PA 15213-3890
 *
 * any improvements or extensions that they make and grant Carnegie the
 * rights to redistribute these changes.
 */
/* </LICENSES> */

/* <CODE> */
//! `uvm_glue.c`: glue functions between UVM and the rest of the kernel: wiring user memory
//! for I/O (`uvm_vslock`, `uvm_vslock_device`), the u-areas (`uvm_uarea_alloc`,
//! `uvm_uarea_free`) and process 0's limits (`uvm_init_limits`).
//!
//! Upstream: sys/uvm/uvm_glue.c @ 3ce1f3f79392
//! LZ: sys/uvm/uvm_glue.rs@3c62ede68802
//!
//! ## Deviations
//! - `__HAVE_USPACE_GUARD`'s guard page is not carved out: the carve-out is reported once and
//!   the u-area has no guard (LZ's, kept visible).
//! - [`uvm_vslock_device`] pins the pages of the transfer ([`Pins`]) and wires none: a wiring
//!   keeps a page mapped but not from being freed, or replaced by who shares the memory, and
//!   the device went on with a frame that was somebody else's (OPENBSD_BUGS row 1055).
//! - A page that the transfer writes to is dirty from the pin on; the C leaves it to the pmap,
//!   which sees nothing of what a device writes (OPENBSD_BUGS row 1057).
//!
//! ## Redesign
//! - The functions take the address space (`&Vmspace`, `&VmMap`) instead of a `struct proc
//!   *`. `uvm_purge` and `uvm_exit` are `kernel::proc::exit`'s, which gives back a thread's
//!   and a process's own reference to the space; [`uvm_init_limits`] writes the numbers of
//!   [`default_limits`].
//! - `uvm_vslock_device`'s result is a [`DeviceLock`]: the map's read guard (held from the
//!   pinning to [`uvm_vsunlock_device`], as the C keeps the map read-locked across the
//!   transfer) and the bounce buffer, a [`KmBuf`] of DMA-reachable wired pages
//!   (`vm::km::dma_memory`) instead of `km_alloc(kp_none)`, `uvm_pglistalloc(dma_constraint)`
//!   and `pmap_kenter_pa` per page: the same pages, mapped, owned, freed by its drop. LZ's five
//!   `unsafe` blocks (the two `pmap_kenter_pa`/`pmap_kremove` and the two slices over the
//!   bounce, the `ps_vmspace` deref) are gone. The guard order is the C's: unpin, unlock,
//!   then the bounce is freed. The release is the lock's drop (`#[must_use]`), so a
//!   `DeviceLock` not handed to `uvm_vsunlock_device` still unpins and unlocks.
//! - [`uvm_kernacc`] is written from the C (N10.4.4: LZ left it out), for amd64's `/dev/kmem`; no
//!   bytes at all, or a range that wraps, is not one that may be accessed.
//! - A u-area is a [`Vaddr`] (`bsd` keeps `p_addr`).

use hal::arch::current::vmparam::{DFLDSIZ, DFLSSIZ, MAXDSIZ, MAXSSIZ};
use hal::mem::kmbuf::KmBuf;
use hal::mem::malloc::{M_CANFAIL, M_WAITOK, MArray};
use hal::sync::rwlock::RwMode;
use hal::user::UserPtr;
use hal::vm::param::{atop, ptoa, round_page, trunc_page};
use hal::vm::uvmexp::UVMEXP;
use sysdefs::base::errno::Errno;
use sysdefs::base::malloc::M_TEMP;
use sysdefs::base::param::PAGE_SIZE;
use sysdefs::base::types::{Paddr, Vaddr};
use sysdefs::proc::resource::{RLIMIT_DATA, RLIMIT_RSS, RLIMIT_STACK, Rlimit};
use sysdefs::vm::mman::PROT_WRITE;

use super::fault::{
    FaultEntry, FaultMap, FaultMapGuard, VM_FAULT_INVALID, uvm_fault, uvm_fault_mapped,
};
use super::init::machine;
use super::km::{
    KD_WAITOK, KP_ZERO, KmemVaMode, KvMap, PhysWindow, dma_memory, kernel_map, km_alloc, km_free,
};
use super::map::{VmMap, uvm_map_checkprot, uvm_map_pageable};
use super::page::{Owner, PHYS_TO_VM_PAGE, uvm_page_unpin};
use super::types::VmProt;
use crate::base::prf::unported;
use crate::fs::buf::MAXPHYS;
use crate::proc::resource::{Plimit, RusageAtomic};

/// The u-area mode (`kv_uarea`): `kernel_map`, `USPACE_ALIGN`ed.
pub fn kv_uarea() -> KmemVaMode {
    KmemVaMode {
        kv_map: KvMap::Kernel,
        kv_align: machine().uspace_align,
        kv_wait: false,
        kv_singlepage: false,
    }
}

/// `uvm_vslock`'s and `uvm_vslock_device`'s range: `[trunc_page(addr), round_page(addr +
/// len))`, `None` (the C's `EINVAL`) when it is empty or wraps.
fn page_range(addr: usize, len: usize) -> Option<(usize, usize)> {
    let start = trunc_page(addr);
    let end = round_page(addr.wrapping_add(len));
    (end > start).then_some((start, end))
}

/// `uvm_kernacc`: can the kernel access a region of memory: `prot`, `PROT_READ` or `PROT_WRITE`,
/// on every page of the `len` bytes at `addr`. For the `/dev/kmem` driver.
pub fn uvm_kernacc(addr: usize, len: usize, prot: VmProt) -> bool {
    let Some((start, end)) = page_range(addr, len) else {
        return false;
    };
    uvm_map_checkprot(&kernel_map().lock_read(), start, end, prot)
}

/// `uvm_vslock`: wires the user memory `[addr, addr + len)` of `map` for I/O, so that it
/// cannot fault while a lock is held (`sys_sysctl`); the wiring's faults count on `ru`, the
/// caller's `p_ru` (the C's `curproc`). `access_type` is the C's argument, which the wiring
/// does not use either.
pub fn uvm_vslock(
    map: &VmMap,
    addr: usize,
    len: usize,
    access_type: VmProt,
    ru: Option<&RusageAtomic>,
) -> Result<(), Errno> {
    let _ = access_type;
    let Some((start, end)) = page_range(addr, len) else {
        return Err(Errno::EINVAL);
    };
    uvm_map_pageable(map, start, end, false, ru)
}

/// `uvm_vsunlock`: unwires the user memory wired by [`uvm_vslock`] (`sys_sysctl`).
pub fn uvm_vsunlock(map: &VmMap, addr: usize, len: usize) {
    let start = trunc_page(addr);
    let end = round_page(addr.wrapping_add(len));
    crate::assert::kassert!(end > start);
    // An unwiring takes no fault: no counters.
    let _ = uvm_map_pageable(map, start, end, true, None);
}

/// The frames [`Pins`] keeps on the stack: those of a transfer `minphys` has bounded, `MAXPHYS`
/// bytes that may start inside a page. An adapter that has its own `dev_minphys` may let more
/// through, and those go to a `malloc(9)` array: nvme(4) takes up to `NVME_MAXPHYS`, 128 KB, and
/// sdmmc(4) what its card and host say (`sc_max_xfer` sectors; no host of the tree says).
const SMALLPINS: usize = atop(MAXPHYS) + 1;

/// The frames of a transfer to or from user memory, in the order of their addresses. Each page
/// is pinned (`VmPage::pin`): its frame is nobody else's until the drop, whatever becomes of
/// the mapping, the anon or the object. A frame without a page (a device's) needs none.
struct Pins {
    small: [Paddr; SMALLPINS],
    big: Option<MArray<Paddr>>,
    /// How many are pinned, the first ones.
    n: usize,
}

impl Pins {
    /// Room for `npages` frames, none pinned yet. `ENOMEM` when the array cannot be had.
    fn room(npages: usize) -> Result<Self, Errno> {
        let big = if npages > SMALLPINS {
            let flags = M_WAITOK | M_CANFAIL;
            let array = MArray::new(M_TEMP, flags, npages, |_| Paddr::new(0));
            Some(array.ok_or(Errno::ENOMEM)?)
        } else {
            None
        };
        Ok(Self {
            small: [Paddr::new(0); SMALLPINS],
            big,
            n: 0,
        })
    }

    /// Pins what `[start, end)` maps, under the locks of the pages' owners. False, with nothing
    /// pinned, when somebody came between the fault and this without changing the map's
    /// version, and a new fault puts it right: an address maps no page of its entry's any
    /// more; or, for a transfer that writes to memory (`writes`), its page is not this
    /// mapping's to write, as another address space reads it as its own copy (a sharer has
    /// forked) or it is the object's, seen through a private mapping (`madvise(MADV_FREE)`
    /// took the copy the fault had made, and a read brought the object's page back). The map
    /// is locked; there is room for the range.
    ///
    /// A page of some other owner than the entry's anon and object is refused at every try:
    /// there is none today. A pager that maps pages of its own (a device's, `udv_fault`) has
    /// to say here what a transfer may do with them when it is ported.
    fn pin(
        &mut self,
        guard: &<VmMap as FaultMap>::Guard<'_>,
        start: usize,
        end: usize,
        writes: bool,
    ) -> bool {
        let Self { small, big, n } = self;
        let frames = big.as_deref_mut().unwrap_or(small);
        uvm_fault_mapped(guard, start, end, |va, pa, page, entry| {
            if va != start + ptoa(*n) {
                return; // one before it is missing
            }
            match page {
                Some((pg, Owner::None)) if pg.has_owner() => return,
                Some((_, Owner::Anon(a))) if writes && a.refs() > 1 => return,
                Some((_, Owner::Object(_))) if writes && entry.is_copyonwrite() => return,
                Some((pg, _)) => pg.pin(writes),
                None => {}
            }
            frames[*n] = pa;
            *n += 1;
        });
        let all = self.n == atop(end - start);
        if !all {
            self.unpin();
        }
        all
    }

    /// The frames pinned.
    fn frames(&self) -> &[Paddr] {
        &self.big.as_deref().unwrap_or(&self.small)[..self.n]
    }

    /// Lets go what is pinned.
    fn unpin(&mut self) {
        for pg in self.frames().iter().filter_map(|pa| PHYS_TO_VM_PAGE(*pa)) {
            uvm_page_unpin(pg);
        }
        self.n = 0;
    }
}

impl Drop for Pins {
    fn drop(&mut self) {
        self.unpin();
    }
}

/// What [`uvm_vslock_device`] holds until [`uvm_vsunlock_device`]: the map read-locked with the
/// pages of `[start, end)` pinned, and the bounce buffer the device uses instead of the user pages
/// when one of them is out of its reach.
///
/// Its drop is `uvm_vsunlock_device`'s work (the bounce copied out to the user, the pages
/// unpinned, the map unlocked, the bounce freed, in the C's order): a lock that is not handed
/// to [`uvm_vsunlock_device`] is released all the same, never leaked with the map locked and
/// the pages pinned. That is the C's pairing (physio calls `uvm_vsunlock_device` on every
/// path after a successful `uvm_vslock_device`), so the drop is the safe choice over a panic.
#[must_use = "the map stays read-locked and the pages pinned until the lock is released"]
pub struct DeviceLock<'a> {
    /// The user buffer: `addr`, `len`.
    addr: usize,
    len: usize,
    /// The first page's address.
    start: usize,
    /// The pages; dropped, then the map's lock, then the bounce (the fields' order).
    pins: Pins,
    /// The map's read lock, held across the transfer.
    _guard: <VmMap as FaultMap>::Guard<'a>,
    /// The bounce buffer and the user bytes' offset into it (`addr - start`).
    bounce: Option<(KmBuf, usize)>,
}

impl DeviceLock<'_> {
    /// The C's `*retp`: the kernel address the transfer uses in the user buffer's place
    /// (`None` when the device reaches the user pages themselves).
    pub fn bounce_va(&self) -> Option<Vaddr> {
        self.bounce
            .as_ref()
            .map(|(buf, off)| Vaddr::new(buf.as_ptr().addr() + off))
    }

    /// `vmapbuf(bp, len)` over the pages this lock pinned (physio, when the device reaches the
    /// user's pages: no bounce): `phys_map` space with each of them entered, borrowing the
    /// lock, so it is gone before the pages may be. (The C asks the pmap again here: "unwise
    /// to expect this in a multithreaded environment", its own comment says.) The kernel
    /// address of the user's first byte is [`DeviceLock::window_addr`] of it (the C's `b_data`
    /// after `vmapbuf`).
    pub fn vmapbuf(&self) -> PhysWindow<'_> {
        PhysWindow::map(self.start, self.pins.frames())
    }

    /// The kernel address of the user's first byte through `w`, a window of this lock
    /// ([`DeviceLock::vmapbuf`]): `vmapbuf`'s `b_data = window + (addr - trunc_page(addr))`.
    pub fn window_addr(&self, w: &PhysWindow<'_>) -> usize {
        w.va().as_usize() + (self.addr - self.start)
    }
}

impl Drop for DeviceLock<'_> {
    /// `uvm_vsunlock_device`: the bounce copied back out to the user; then the fields drop: the
    /// pages' pins, the map's read lock, the bounce's pages and space.
    fn drop(&mut self) {
        if let Some((buf, off)) = &self.bounce {
            // The C ignores the copyout's result too: the transfer's error is already known.
            let _ = UserPtr::<u8>::new(self.addr).copyout_slice(&buf[*off..*off + self.len]);
        }
    }
}

/// `PADDR_IS_DMA_REACHABLE(pa)` (`<uvm/uvm_page.h>`): `ucr_low <= pa < ucr_high` of the
/// machine's `dma_constraint` (the C's bound is exclusive).
pub fn paddr_is_dma_reachable(pa: Paddr) -> bool {
    let r = machine().dma_constraint;
    pa >= r.ucr_low && pa < r.ucr_high
}

/// `uvm_vslock_device`: hold user memory for a transfer, make sure it's device reachable and
/// bounce if necessary (physio). `access_type` has `PROT_WRITE` when the transfer writes to it.
///
/// On success the map stays read-locked until [`uvm_vsunlock_device`] (the [`DeviceLock`]
/// holds the guard) and the bounce buffer, if any, holds a copy of the `len` user bytes. The
/// faults count on `ru`, the caller's `p_ru`.
pub fn uvm_vslock_device<'a>(
    map: &'a VmMap,
    addr: usize,
    len: usize,
    access_type: VmProt,
    ru: Option<&RusageAtomic>,
) -> Result<DeviceLock<'a>, Errno> {
    let Some((start, end)) = page_range(addr, len) else {
        return Err(Errno::EINVAL);
    };
    let sz = end - start;
    let off = addr - start;
    let writes = access_type & PROT_WRITE != 0;
    let fault_in = || {
        (start..end)
            .step_by(PAGE_SIZE)
            .try_for_each(|va| uvm_fault(map, va, VM_FAULT_INVALID, access_type, ru))
    };

    // Fault the pages in, then take the read lock, and pin them if no writer came in between
    // and they are all there still (retry: the C's `mapv != map->timestamp` loop, which wires
    // what it has wired already once more).
    let mut mapv = FaultMapGuard::version(&FaultMap::lock(map, RwMode::Read));
    fault_in()?;
    let mut pins = Pins::room(atop(sz))?;
    let guard = loop {
        if let Some(g) = FaultMap::relock(map, mapv)
            && pins.pin(&g, start, end, writes)
        {
            break g;
        }
        mapv = FaultMapGuard::version(&FaultMap::lock(map, RwMode::Read));
        fault_in()?;
    };

    let bounce = if pins.frames().iter().all(|pa| paddr_is_dma_reachable(*pa)) {
        None
    } else {
        // km_alloc(kv_any, kp_none, kd_nowait) for the space (ENOMEM without), then
        // uvm_pglistalloc(dma_constraint, UVM_PLA_WAITOK) for the pages: km::dma_memory's
        // order. An error drops the bounce, the pins and the lock.
        let Some(mut buf) = KmBuf::alloc_wired(dma_memory(), sz, true) else {
            return Err(Errno::ENOMEM);
        };
        UserPtr::<u8>::new(addr).copyin_slice(&mut buf[off..off + len])?;
        Some((buf, off))
    };
    Ok(DeviceLock {
        addr,
        len,
        start,
        pins,
        _guard: guard,
        bounce,
    })
}

/// `uvm_vsunlock_device`: let go the user memory held by [`uvm_vslock_device`], copying the
/// bounce buffer back out to the user first, and drop the map lock it kept (the lock's drop,
/// [`DeviceLock`]); `addr` and `len` are the ones it was made for.
pub fn uvm_vsunlock_device(lock: DeviceLock<'_>, addr: usize, len: usize) {
    crate::assert::kassert!(lock.addr == addr && lock.len == len);
    drop(lock);
}

/// `uvm_uarea_alloc`: allocates a u-area (`USPACE` bytes of zeroed, wired kernel memory for
/// a thread's `struct user` and kernel stack). `None` (the C's `0`) when memory is short.
pub fn uvm_uarea_alloc() -> Option<Vaddr> {
    let va = km_alloc(machine().uspace, &kv_uarea(), &KP_ZERO, &KD_WAITOK)?;

    if machine().have_uspace_guard {
        // Carve out a guard page between the PCB and the stack: pmap_extract(pmap_kernel(),
        // va + PAGE_SIZE), pmap_kremove(va + PAGE_SIZE, PAGE_SIZE), pmap_update,
        // uvm_pagefree(pg): see the module's deviations.
        let _ = unported!("uvm_uarea_alloc: the guard page (km_alloc from kernel_map, M6)");
    }

    Some(va)
}

/// `uvm_uarea_free`: frees the u-area at `va` (the caller clears `p_addr`).
pub fn uvm_uarea_free(va: Vaddr) {
    km_free(va, machine().uspace, &kv_uarea(), &KP_ZERO);
}

/// The kernel's u-areas as `hal::cpu::thread`'s provider (`UAreaMemory`, its E4): [`uvm_uarea_alloc`]
/// and [`uvm_uarea_free`], zeroed wired `USPACE` bytes of `kernel_map` (`kv_uarea`,
/// `KP_ZERO`), each given out once until it comes back. Registered by the boot
/// (`uvm_init`).
pub struct UAreas;

impl hal::cpu::thread::UAreaMemory for UAreas {
    fn alloc(&self) -> Option<core::num::NonZeroUsize> {
        uvm_uarea_alloc().and_then(|va| core::num::NonZeroUsize::new(va.as_usize()))
    }

    fn free(&self, va: core::num::NonZeroUsize) {
        uvm_uarea_free(Vaddr::new(va.get()));
    }
}

/// The provider [`UAreas`].
pub static UAREAS: UAreas = UAreas;

/// The initial limits `uvm_init_limits` sets on `limit0`: `(cur, max)` of `RLIMIT_STACK` and
/// `RLIMIT_DATA`, and `RLIMIT_RSS`'s current value (its maximum is left as it was).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// `RLIMIT_STACK`: `DFLSSIZ`, `MAXSSIZ`.
    pub stack: (u64, u64),
    /// `RLIMIT_DATA`: `DFLDSIZ`, `MAXDSIZ`.
    pub data: (u64, u64),
    /// `RLIMIT_RSS`'s `rlim_cur`: all of the free memory.
    pub rss_cur: u64,
}

/// `uvm_init_limits`'s numbers: set up the initial limits on process VM. Set the maximum
/// resident set size to be all of (reasonably) available memory. This causes any single,
/// large process to start random page replacement once it fills memory.
pub fn default_limits() -> Limits {
    let free = UVMEXP.free.load(core::sync::atomic::Ordering::Relaxed);
    Limits {
        stack: (DFLSSIZ as u64, MAXSSIZ as u64),
        data: (DFLDSIZ as u64, MAXDSIZ as u64),
        rss_cur: ptoa(free.max(0) as usize) as u64,
    }
}

/// `uvm_init_limits(limit0)`: init per-process VM limits, [`default_limits`]' numbers on process
/// 0's limits. `RLIMIT_RSS`'s maximum stays `lim_startup`'s.
pub fn uvm_init_limits(limit0: &mut Plimit) {
    let l = default_limits();
    for (which, (cur, max)) in [(RLIMIT_STACK, l.stack), (RLIMIT_DATA, l.data)] {
        limit0.pl_rlimit[which] = Rlimit {
            rlim_cur: cur,
            rlim_max: max,
        };
    }
    limit0.pl_rlimit[RLIMIT_RSS].rlim_cur = l.rss_cur;
}

/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use core::ptr;

    use hal::sync::klock::{kernel_lock, kernel_unlock};
    use sysdefs::base::types::Vsize;
    use sysdefs::vm::mman::{MADV_NORMAL, MAP_INHERIT_COPY, MAP_INHERIT_SHARE, PROT_READ};

    use super::*;
    use crate::proc::resource::lim_startup;
    use crate::testutil;
    use crate::vm::aobj::uao_create;
    use crate::vm::km::mapper;
    use crate::vm::map::tests::{setup, user_vmspace};
    use crate::vm::map::{
        uvm_map, uvm_map_clean, uvm_map_inherit, uvm_mapanon, uvm_unmap, uvmspace_fork,
        uvmspace_free,
    };
    use crate::vm::object::ObjRef;
    use crate::vm::page::{PG_BUSY, PG_CLEAN, VmPage, uvm_pagelookup};
    use crate::vm::pager::{PGO_CLEANIT, PGO_FREE, PGO_SYNCIO};
    use crate::vm::types::{UVM_FLAG_COPYONW, UVM_FLAG_FIXED, Voff, uvm_mapflag};
    use crate::vm::vnode::{uvn_attach, uvn_init};

    #[test]
    fn the_range_is_the_pages_of_the_bytes() {
        assert_eq!(page_range(0x1234, 0x10), Some((0x1000, 0x2000)));
        assert_eq!(page_range(0x1000, 0x1000), Some((0x1000, 0x2000)));
        assert_eq!(page_range(0x1fff, 2), Some((0x1000, 0x3000)));
        assert_eq!(page_range(0x1000, 0), None, "EINVAL: empty");
        assert_eq!(page_range(usize::MAX - 10, 100), None, "EINVAL: wraps");
    }

    #[test]
    fn the_kernel_s_map_says_what_dev_kmem_may_have() {
        let _g = setup();
        testutil::kernel_maps_install();
        let (map, size) = (kernel_map(), 2 * PAGE_SIZE);
        let rw = PROT_READ | PROT_WRITE;
        let flags = uvm_mapflag(rw, rw, MAP_INHERIT_SHARE, MADV_NORMAL, 0);
        let mut at = 0;
        uvm_map(map, &mut at, size, None, 0, 0, flags).expect("two pages of space");
        let end = at + size;
        for prot in [PROT_READ, PROT_WRITE] {
            assert!(uvm_kernacc(at, 2 * PAGE_SIZE, prot));
            assert!(uvm_kernacc(at + 5, 1, prot) && uvm_kernacc(end - 1, 1, prot));
            assert!(!uvm_kernacc(at, 0, prot));
            assert!(!uvm_kernacc(0x1000, 16, prot), "below the map");
            assert!(!uvm_kernacc(usize::MAX - 8, 16, prot), "wraps");
            assert!(!uvm_kernacc(usize::MAX - 8, 4, prot), "the last page");
        }
        uvm_unmap(map, at, at + PAGE_SIZE);
        assert!(
            !uvm_kernacc(at, size, PROT_READ),
            "its first page is a hole"
        );
        let fixed = uvm_mapflag(
            PROT_READ,
            PROT_READ,
            MAP_INHERIT_SHARE,
            MADV_NORMAL,
            UVM_FLAG_FIXED,
        );
        uvm_map(map, &mut at, PAGE_SIZE, None, 0, 0, fixed).expect("a page to read");
        assert!(uvm_kernacc(at, size, PROT_READ) && !uvm_kernacc(at, size, PROT_WRITE));
        assert!(uvm_kernacc(end - 8, 8, PROT_WRITE));
        uvm_unmap(map, at, end);
        assert!(!uvm_kernacc(at, 1, PROT_READ), "nothing there");
    }

    #[test]
    fn only_a_page_the_transfer_may_use_is_pinned() {
        // What may change between the fault and the pin, by whoever shares the memory: its fork
        // gives another address space the page as its own copy, or its write takes the page out
        // of this map. (This map's own changes move its version, and the fault is taken again.)
        let _g = setup();
        let vm = user_vmspace();
        let (mut va, len) = (0x4600_0000, 2 * PAGE_SIZE);
        let rw = PROT_READ | PROT_WRITE;
        let flags = uvm_mapflag(
            rw,
            rw,
            MAP_INHERIT_SHARE,
            MADV_NORMAL,
            UVM_FLAG_FIXED | UVM_FLAG_COPYONW,
        );
        uvm_mapanon(&vm.vm_map, &mut va, len, 0, flags).expect("mapanon");
        for a in [va, va + PAGE_SIZE] {
            uvm_fault(&vm.vm_map, a, VM_FAULT_INVALID, PROT_WRITE, None).expect("a write");
        }
        let pmap = vm.vm_map.pmap();
        let page = |a| pmap.extract(Vaddr::new(a)).and_then(PHYS_TO_VM_PAGE);
        let first = page(va).expect("a page");
        let pins = |writes| {
            let g = FaultMap::lock(&vm.vm_map, RwMode::Read);
            let mut p = Pins::room(2).expect("room");
            let all = p.pin(&g, va, va + len, writes);
            all.then(|| (p.frames().len(), first.is_held()))
        };
        assert_eq!(
            (pins(true), pins(false)),
            (Some((2, true)), Some((2, true)))
        );
        let sharer = uvmspace_fork(&vm);
        assert_eq!(pins(true), Some((2, true)), "shared, not copied");
        uvm_map_inherit(&sharer.vm_map, va, va + len, MAP_INHERIT_COPY).expect("copy");
        let kid = uvmspace_fork(&sharer);
        assert_eq!((pins(true), pins(false)), (None, Some((2, true))));
        uvmspace_free(kid);
        assert_eq!(pins(true), Some((2, true)));
        pmap.remove(Vaddr::new(va + PAGE_SIZE), Vaddr::new(va + len));
        assert_eq!((pins(true), pins(false)), (None, None));
        assert!(!first.is_held(), "the first page is let go");
        uvmspace_free(sharer);
        uvmspace_free(vm);
    }

    /// The page of `uobj`'s first offset.
    fn object_page(uobj: &ObjRef) -> &'static VmPage {
        let _w = uobj.lock().write();
        uvm_pagelookup(&**uobj, 0).expect("a page")
    }

    #[test]
    fn a_device_never_writes_to_the_object_behind_a_private_mapping() {
        // One process maps privately what it may only read. A transfer's write fault makes its
        // copy; madvise(MADV_FREE) of another thread, at work since before, takes it away, and
        // a third reads there, which maps the object's own page. The version has not changed.
        let _g = setup();
        let vm = user_vmspace();
        let map = &vm.vm_map;
        let (mut va, len) = (0x4600_0000, PAGE_SIZE);
        let rw = PROT_READ | PROT_WRITE;
        let uobj = uao_create(Vsize::new(len), 0).expect("an aobj");
        let flags = uvm_mapflag(rw, rw, MAP_INHERIT_COPY, MADV_NORMAL, UVM_FLAG_FIXED);
        uobj.reference(); // the entry's
        let flags = flags | UVM_FLAG_COPYONW;
        uvm_map(map, &mut va, len, Some(uobj.clone()), 0, 0, flags).expect("map");
        let fault = |access| uvm_fault(map, va, VM_FAULT_INVALID, access, None).expect("a fault");
        let mapped = || PHYS_TO_VM_PAGE(map.pmap().extract(Vaddr::new(va)).expect("mapped"));
        let pins = |writes| {
            let g = FaultMap::lock(map, RwMode::Read);
            Pins::room(1).expect("room").pin(&g, va, va + len, writes)
        };

        fault(PROT_WRITE);
        let copy = mapped().expect("a page");
        assert!(!ptr::eq(copy, object_page(&uobj)));
        assert_eq!((pins(true), pins(false)), (true, true));

        uvm_map_clean(map, va, va + len, PGO_FREE).expect("MADV_FREE");
        assert!(!copy.has_owner(), "nobody holds the copy yet");
        map.pmap().remove(Vaddr::new(va), Vaddr::new(va + len)); // the host keeps it
        fault(PROT_READ);
        let file = mapped().expect("a page");
        assert!(ptr::eq(file, object_page(&uobj)));
        assert_eq!((pins(true), pins(false)), (false, true));

        // The whole call takes the fault again and gets a copy; a transfer out of memory
        // reads the object's page.
        let lock = uvm_vslock_device(map, va, len, PROT_READ, None).expect("held");
        assert!(file.is_held());
        drop(lock);
        let lock = uvm_vslock_device(map, va, len, rw, None).expect("held");
        assert!(!file.is_held() && mapped().is_some_and(VmPage::is_held));
        drop(lock);
        uvmspace_free(vm);
        assert_eq!(uobj.refs(), 1);
        uobj.detach();
    }

    #[test]
    fn what_a_device_writes_to_a_file_s_page_reaches_the_file() {
        // Row 1057: the pages were read, so they are clean, and no pmap sees a device's write.
        // Two pages, so that one goes to the file as the other's cluster.
        let _g = setup();
        let _ = uvn_init();
        super::super::pager::tests::seed_segments();
        kernel_lock();
        let vp = testutil::mem_vnode(std::vec![b'.'; 2 * PAGE_SIZE]);
        let rw = PROT_READ | PROT_WRITE;
        let uobj = uvn_attach(vp, rw).expect("attached");
        let vm = user_vmspace();
        let map = &vm.vm_map;
        let (mut va, len) = (0x4600_0000, 2 * PAGE_SIZE);
        let flags = uvm_mapflag(rw, rw, MAP_INHERIT_COPY, MADV_NORMAL, UVM_FLAG_FIXED);
        uobj.reference(); // the entry's
        uvm_map(map, &mut va, len, Some(uobj.clone()), 0, 0, flags).expect("map");
        // The allocator hands out the higher frame first.
        let [second, first] = [va + PAGE_SIZE, va].map(|a| {
            uvm_fault(map, a, VM_FAULT_INVALID, PROT_READ, None).expect("a read");
            let pa = map.pmap().extract(Vaddr::new(a)).expect("mapped");
            PHYS_TO_VM_PAGE(pa).expect("a page")
        });
        // The host's window over a cluster is the frames' own addresses.
        assert_eq!(
            second.phys_addr().as_usize(),
            first.phys_addr().as_usize() + PAGE_SIZE
        );
        let pages = [first, second];
        let clean = || pages.map(|p| p.flags() & PG_CLEAN != 0);
        let device = |text: &[u8; 4]| {
            for p in pages {
                p.set_bits(PG_BUSY); // hal's condition for a view of it
                let mut view = mapper().map_direct(p.phys_addr());
                view.as_slice_mut()[..4].copy_from_slice(text);
                drop(view);
                p.clear_bits(PG_BUSY);
            }
        };
        let msync = || {
            let mut w = uobj.lock().write();
            assert!(uobj.flush(&mut w, 0, len as Voff, PGO_CLEANIT | PGO_SYNCIO));
        };
        let file = || [0, PAGE_SIZE].map(|at| vp.contents()[at..at + 4].to_vec());
        assert_eq!(clean(), [true, true]);

        // A transfer out of memory changes nothing.
        drop(uvm_vslock_device(map, va, len, PROT_READ, None).expect("held"));
        assert_eq!(clean(), [true, true]);

        let lock = uvm_vslock_device(map, va, len, rw, None).expect("held");
        device(b"half");
        msync(); // by another thread, before the transfer's end
        assert_eq!(file(), [b"half", b"half"]);
        assert_eq!(clean(), [false, false]);
        device(b"full");
        drop(lock);
        let writes = vp.nwrites();
        msync();
        assert_eq!(vp.nwrites(), writes + 1, "both pages at once");
        assert_eq!(
            file(),
            [b"full", b"full"],
            "what came after the first msync"
        );
        assert_eq!(clean(), [true, true]);

        uvmspace_free(vm);
        assert_eq!(uobj.refs(), 1);
        uobj.detach();
        kernel_unlock();
    }

    #[test]
    fn a_transfer_longer_than_maxphys_pins_all_its_pages() {
        // nvme(4) takes 128 KB at once (NVME_MAXPHYS), more than minphys does, and the buffer
        // may start inside a page: 33 pages.
        const LEN: usize = 128 * 1024;
        let _g = setup();
        let vm = user_vmspace();
        let mut va = 0x4600_0000;
        let rw = PROT_READ | PROT_WRITE;
        let flags = uvm_mapflag(rw, rw, MAP_INHERIT_COPY, MADV_NORMAL, UVM_FLAG_FIXED);
        let flags = flags | UVM_FLAG_COPYONW;
        uvm_mapanon(&vm.vm_map, &mut va, LEN + PAGE_SIZE, 0, flags).expect("mapanon");
        let used = testutil::malloc_out(M_TEMP);
        let pmap = vm.vm_map.pmap();
        for (off, len) in [(8, LEN), (0, LEN), (PAGE_SIZE - 1, MAXPHYS)] {
            let npages = (off + len).div_ceil(PAGE_SIZE);
            let lock = uvm_vslock_device(&vm.vm_map, va + off, len, rw, None).expect("held");
            let mapped: std::vec::Vec<_> = (0..npages)
                .map(|i| pmap.extract(Vaddr::new(va + ptoa(i))).expect("mapped"))
                .collect();
            assert_eq!(lock.pins.frames(), mapped, "{len} bytes at {off}");
            let held = |pa: &Paddr| PHYS_TO_VM_PAGE(*pa).is_some_and(VmPage::is_held);
            assert!(mapped.iter().all(held));
            uvm_vsunlock_device(lock, va + off, len);
            assert!(!mapped.iter().any(held));
            assert_eq!(testutil::malloc_out(M_TEMP), used);
        }
        uvmspace_free(vm);
    }

    #[test]
    fn dma_reachability_is_the_machines_constraint() {
        testutil::install();
        // The host's constant: no constraint, whose high end is the C's exclusive bound.
        assert!(paddr_is_dma_reachable(Paddr::new(0)));
        assert!(paddr_is_dma_reachable(Paddr::new(usize::MAX - 4095)));
        assert!(!paddr_is_dma_reachable(Paddr::new(usize::MAX)));
    }

    #[test]
    fn the_limits_are_the_machines() {
        testutil::install();
        let m = machine();
        let l = default_limits();
        assert_eq!(l.stack, (DFLSSIZ as u64, MAXSSIZ as u64));
        assert_eq!(l.data, (DFLDSIZ as u64, MAXDSIZ as u64));
        let mut limit0 = lim_startup(100, 77 << 12, 4096);
        let before = limit0;
        uvm_init_limits(&mut limit0);
        let r = &limit0.pl_rlimit;
        let pair = |which: usize| (r[which].rlim_cur, r[which].rlim_max);
        assert_eq!(pair(RLIMIT_STACK), l.stack);
        assert_eq!(pair(RLIMIT_DATA), l.data);
        assert_eq!(r[RLIMIT_RSS].rlim_max, 77 << 12, "lim_startup's");
        for (i, (new, old)) in r.iter().zip(&before.pl_rlimit).enumerate() {
            if ![RLIMIT_STACK, RLIMIT_DATA, RLIMIT_RSS].contains(&i) {
                assert_eq!((new.rlim_cur, new.rlim_max), (old.rlim_cur, old.rlim_max));
            }
        }
        assert_eq!(kv_uarea().kv_map, KvMap::Kernel);
        assert_eq!(kv_uarea().kv_align, m.uspace_align);
    }
}
/* </TESTS> */

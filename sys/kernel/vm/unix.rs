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
 * Copyright (c) 1991, 1993 The Regents of the University of California.
 * Copyright (c) 1988 University of Utah.
 *
 * All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * the Systems Programming Group of the University of Utah Computer
 * Science Department.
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
 * from: Utah $Hdr: vm_unix.c 1.1 89/11/07$
 *      @(#)vm_unix.c   8.1 (Berkeley) 6/11/93
 * from: Id: uvm_unix.c,v 1.1.2.2 1997/08/25 18:52:30 chuck Exp
 */
/* </LICENSES> */

/* <CODE> */
//! `uvm_unix.c`: traditional sbrk/grow interface to vm, and the core dump's walk of the
//! address space.
//!
//! Upstream: sys/uvm/uvm_unix.c @ 3ce1f3f79392
//! LZ: sys/uvm/uvm_unix.rs@3c62ede68802
//!
//! ## Deviations
//! - [`uvm_grow`] takes the map's lock only when the stack segment has to grow; the C takes it
//!   at every fault on the stack to find that it has not. And a fault made with a vnode's
//!   lock held ([`FaultWait::BackOut`]) does not wait there for a map that msync(2) or
//!   mlock(2) of the same process has made busy: they may be waiting for that vnode
//!   (docs/OPENBSD_BUGS.md, row 1064).
//!
//! ## Redesign
//! - The functions take the thread (`&Thread<G>`, the C's `struct proc *p`) and its address
//!   space (`&Vmspace`, `p->p_vmspace`, which `bsd`'s system call adapter and the trap pass
//!   beside it until the vmspace word is typed): the limits, `ps_sigcode` and `ps_timekeep`
//!   are read off the thread (N5.0; the `VmProc` bridge answered for `curproc` before).
//! - The core dump's walk takes one `&mut dyn FnMut` closure (the C's `void *cookie` is what it
//!   captures) over a `CoredumpSeg` (`vm::types`).
//! - The walk is one pass under one read guard of the map (N8.9d), which every segment is
//!   taken from. The C walks twice with no lock: once to count, so that `setup` can size an
//!   array, once to fill it, and it takes a reference to each shared amap in between so that
//!   the second pass counts as the first. The two can disagree all the same
//!   (docs/OPENBSD_BUGS.md, rows 800 and 801). Here the caller's array grows and the count is
//!   the return value: there is no second count to believe and no reference to give back.
//! - What the walk needs of an entry is read once into a [`Seg`], for the C's three users of
//!   it.
//! - The walk of an amap goes from one chunk with pages to the next (`amap_next_used`): the C
//!   looks up every slot, thirty-two at a time, so a large mapping that is nearly empty cost
//!   its size and not what it holds (docs/OPENBSD_BUGS.md, row 1040). The ranges are the same.
//! - `sys_obreak`'s failure goes to the process's controlling terminal with `uprintf`
//!   (`kernel::tty::uprintf` of the thread's process, under the kernel lock `break` runs
//!   with), as in the C (LZ printed it on the console: no `uprintf`).

use core::sync::atomic::Ordering;

use hal::arch::current::param::PAGE_SHIFT;
use hal::arch::current::vmparam::VM_MAXUSER_ADDRESS;
use hal::sync::sleep::sched_pause;
use hal::vm::param::{atop, ptoa, round_page};
use sysdefs::base::errno::Errno;
use sysdefs::vm::mman::{MADV_NORMAL, MAP_INHERIT_COPY, PROT_EXEC, PROT_READ, PROT_WRITE};

use super::amap::{Amap, AmapRef, UVM_AMAP_CHUNK, amap_next_used};
use super::fault::{FaultEntry, FaultMapGuard, FaultWait};
use super::map::{MapGuard, UVM_ET_CONCEAL, VmMapEntry, Vmspace, uvm_map, uvm_unmap};
use super::proc::{RLIMIT_DATA, RLIMIT_STACK};
use super::types::{
    CoredumpSeg, UVM_FLAG_COPYONW, UVM_FLAG_FIXED, UVM_UNKNOWN_OFFSET, VmProt, uvm_mapflag,
};
use crate::assert::kpanic;
use crate::proc::{ProcGlue, Thread};

/// What the core dump's walk reads of one map entry.
#[allow(
    clippy::struct_excessive_bools,
    reason = "the flags are the map entry's kinds (submap, conceal, device, vnode) the core dump's walk tests one by one, as the C does"
)]
struct Seg {
    /// `entry->start`.
    start: usize,
    /// `entry->end`.
    end: usize,
    /// `entry->protection`.
    prot: VmProt,
    /// `entry->aref`: the amap and the page offset into it.
    aref: Option<(AmapRef, i32)>,
    /// `UVM_ET_ISSUBMAP(entry)`.
    submap: bool,
    /// `UVM_ET_ISCONCEAL(entry)`.
    conceal: bool,
    /// `UVM_OBJ_IS_DEVICE(entry->object.uvm_obj)`.
    device: bool,
    /// `UVM_OBJ_IS_VNODE(entry->object.uvm_obj)`.
    vnode: bool,
}

impl Seg {
    /// The entry `e` of the map `guard` holds.
    fn of(guard: &MapGuard<'_>, e: &VmMapEntry) -> Self {
        let object = FaultMapGuard::object(guard, e);
        Self {
            start: e.start(),
            end: e.end(),
            prot: e.protection(),
            aref: FaultMapGuard::aref(guard, e),
            submap: FaultEntry::is_submap(e),
            conceal: e.etype() & UVM_ET_CONCEAL != 0,
            device: object.as_ref().is_some_and(|o| o.is_device()),
            vnode: object.as_ref().is_some_and(|o| o.is_vnode()),
        }
    }
}

/// `sys_obreak`: set break, to `nsize`, for `p` (its data limit, its terminal).
pub fn sys_obreak<G: ProcGlue>(p: &Thread<G>, vm: &Vmspace, nsize: usize) -> Result<(), Errno> {
    let base = vm.vm_daddr.load(Ordering::Relaxed);
    let new = round_page(nsize);
    if new < base || (new - base) as u64 > p.lim_cur(RLIMIT_DATA as usize) {
        return Err(Errno::ENOMEM);
    }

    let dsize = ptoa(vm.vm_dsize.load(Ordering::Relaxed) as usize);
    let mut old = round_page(base.wrapping_add(dsize));

    if new == old {
        return Ok(());
    }

    // grow or shrink?
    if new > old {
        let grow = new - old;
        if let Err(error) = uvm_map(
            &vm.vm_map,
            &mut old,
            grow,
            None,
            UVM_UNKNOWN_OFFSET,
            0,
            uvm_mapflag(
                PROT_READ | PROT_WRITE,
                PROT_READ | PROT_WRITE | PROT_EXEC,
                MAP_INHERIT_COPY,
                MADV_NORMAL,
                UVM_FLAG_FIXED | UVM_FLAG_COPYONW,
            ),
        ) {
            crate::tty::uprintf(
                p.process(),
                format_args!("sbrk: grow {} failed, error = {}\n", grow, error.as_i32()),
            );
            return Err(Errno::ENOMEM);
        }
        vm.vm_dsize.fetch_add(atop(grow) as i32, Ordering::Relaxed);
    } else {
        uvm_unmap(&vm.vm_map, new, old);
        vm.vm_dsize
            .fetch_sub(atop(old - new) as i32, Ordering::Relaxed);
    }

    Ok(())
}

/// `uvm_grow`: enlarge the "stack segment" of `p` to include sp.
///
/// With [`FaultWait::BackOut`] a map that is busy for another thread is not waited for: false,
/// and nothing done (`## Deviations`).
#[must_use]
pub fn uvm_grow<G: ProcGlue>(p: &Thread<G>, vm: &Vmspace, sp: usize, wait: FaultWait) -> bool {
    // For user defined stacks (from sendsig).
    if sp < vm.vm_maxsaddr.load(Ordering::Relaxed) {
        return true;
    }
    // MACHINE_STACK_GROWS_UP: neither amd64 nor arm64.

    // For common case of already allocated (from trap): nothing to change, so no lock. The
    // segment only grows while its process runs.
    let allocated =
        |minsaddr: usize| sp >= minsaddr - ptoa(vm.vm_ssize.load(Ordering::Relaxed) as usize);
    if allocated(vm.vm_minsaddr.load(Ordering::Relaxed)) {
        return true;
    }

    let guard = match wait {
        FaultWait::Sleep => vm.vm_map.lock(),
        FaultWait::BackOut => match vm.vm_map.lock_idle() {
            Some(guard) => guard,
            None => return false,
        },
    };

    let minsaddr = vm.vm_minsaddr.load(Ordering::Relaxed);
    let ssize = vm.vm_ssize.load(Ordering::Relaxed);
    // Another thread's fault may have grown it meanwhile.
    if !allocated(minsaddr) {
        // Really need to check vs limit and increment stack size if ok.
        let si = atop(minsaddr - sp) as i64 - i64::from(ssize);
        if i64::from(ssize) + si <= atop(p.lim_cur(RLIMIT_STACK as usize) as usize) as i64 {
            vm.vm_ssize
                .store((i64::from(ssize) + si) as i32, Ordering::Relaxed);
        }
    }
    // out:
    drop(guard);
    true
}

/// `uvm_coredump_walk_amap`.
///
/// Not all the pages in an amap may be present. When dumping core, we don't want to force
/// all the pages to be present: it's a waste of time and memory when we already know what
/// they contain (zeros) and the ELF format at least can adequately represent them as a
/// segment with memory size larger than its file size.
///
/// So, we walk the amap with calls to `amap_next_used()` and scan the slots in use to
/// find ranges of zero or more present pages followed by at least one absent page or the end
/// of the amap. When then pass that range to the walk callback with 'start' pointing to the
/// start of the present range, 'realend' pointing to the first absent page (or the end of
/// the entry), and 'end' pointing to the page past the last absent page (or the end of the
/// entry).
///
/// Note that if the first page of the amap is empty then the callback must be invoked with
/// 'start' == 'realend' so it can present that first range of absent pages.
fn uvm_coredump_walk_amap(
    seg: &Seg,
    amap: &Amap,
    pageoff: i32,
    nsegmentp: &mut i32,
    walk: &mut dyn FnMut(CoredumpSeg) -> Result<(), Errno>,
) -> Result<(), Errno> {
    let prot = seg.prot;
    let mut nsegment = *nsegmentp;
    let mut start = seg.start;
    let entry_end = seg.end.min(VM_MAXUSER_ADDRESS);
    // The entry's slots of the amap, and the page of each.
    let first = pageoff as usize;
    let last = first + (entry_end.saturating_sub(start) >> PAGE_SHIFT);
    let page_of = |slot: usize| seg.start + ((slot - first) << PAGE_SHIFT);

    let mut absent = false;
    let mut realend = start;
    let mut at = first;
    while at < last {
        // The amap's read lock is held for the lookup only (the C reads the slots unlocked),
        // inside the map's, as the fault handler takes them: never around a callback.
        let next = {
            let w = amap.lock().read();
            amap_next_used(amap, &w, at, last)
        };
        // The slots from `at` to the next chunk's hold no page; then the chunk's, one by one.
        let (chunk, bits) = next.unwrap_or((last, 0));
        let from = chunk.max(at);
        let to = (chunk + UVM_AMAP_CHUNK).min(last);
        let gap = (at < from).then_some((at, false));
        let slots = (from..to).map(|slot| (slot, bits >> (slot - chunk) & 1 != 0));
        for (slot, here) in gap.into_iter().chain(slots) {
            if here != absent {
                continue;
            }
            if !absent {
                // going from present to absent: set realend
                realend = page_of(slot);
                absent = true;
                continue;
            }

            // going from absent to present: invoke callback
            let end = page_of(slot);
            if start != end {
                walk(CoredumpSeg {
                    start,
                    realend,
                    end,
                    prot,
                    isvnode: false,
                    nsegment,
                })?;
                nsegment += 1;
            }
            start = end;
            realend = end;
            absent = false;
        }
        at = to;
    }

    if !absent {
        realend = entry_end;
    }
    let error = walk(CoredumpSeg {
        start,
        realend,
        end: entry_end,
        prot,
        isvnode: false,
        nsegment,
    });
    *nsegmentp = nsegment + 1;
    error
}

/// `uvm_should_coredump`: common logic for whether a map entry should be included in a
/// coredump.
fn uvm_should_coredump(seg: &Seg, sigcode: usize, timekeep: usize) -> bool {
    if seg.prot & PROT_WRITE == 0
        && seg.aref.is_none()
        && seg.start != sigcode
        && seg.start != timekeep
    {
        return false;
    }

    // Skip ranges marked as unreadable, as uiomove(UIO_USERSPACE) will fail on them. Maybe
    // this really should be a test of entry->max_protection, but doing
    // uvm_map_extract(UVM_EXTRACT_FIXPROT) on each such page would suck.
    if seg.prot & PROT_READ == 0 && seg.start != sigcode {
        return false;
    }

    // Skip ranges excluded from coredumps.
    if seg.conceal {
        return false;
    }

    // Don't dump mmaped devices.
    if seg.device {
        return false;
    }

    if seg.start >= VM_MAXUSER_ADDRESS {
        return false;
    }

    true
}

/// `uvm_coredump_walkmap`: walk the VA space of `p` to identify what to write to a coredump,
/// calling `walk` for each contiguous range in address order; the number of ranges is the
/// answer. The first error of `walk` ends the walk and is returned.
///
/// The map's read lock is held throughout, so `walk` may record and allocate and nothing
/// else: a touch of user memory would fault on this very map.
pub fn uvm_coredump_walkmap<G: ProcGlue>(
    p: &Thread<G>,
    vm: &Vmspace,
    walk: &mut dyn FnMut(CoredumpSeg) -> Result<(), Errno>,
) -> Result<i32, Errno> {
    let pr = p.process();
    let (sigcode, timekeep) = (pr.ps_sigcode.get(), pr.ps_timekeep.get());
    let guard = vm.vm_map.lock_read();
    let mut nsegment = 0;

    for e in &guard.state().addr {
        // A map may have many large entries; the map's read lock may be slept with.
        sched_pause();
        let seg = Seg::of(&guard, e);
        // should never happen for a user process
        if seg.submap {
            kpanic(format_args!(
                "uvm_coredump_walkmap: user process with submap?"
            ));
        }

        if !uvm_should_coredump(&seg, sigcode, timekeep) {
            continue;
        }

        // An amap of this entry alone is dumped by the pages it has. One referenced from
        // elsewhere too is exactly one segment, its presence not looked at.
        if let Some((amap, pageoff)) = &seg.aref
            && amap.refs() == 1
        {
            uvm_coredump_walk_amap(&seg, amap, *pageoff, &mut nsegment, walk)?;
            continue;
        }

        let end = seg.end.min(VM_MAXUSER_ADDRESS);
        walk(CoredumpSeg {
            start: seg.start,
            realend: end,
            end,
            prot: seg.prot,
            isvnode: seg.vnode,
            nsegment,
        })?;
        nsegment += 1;
    }

    Ok(nsegment)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use super::super::amap::{AMAP_REFALL, amap_ref, amap_unref};
    use super::super::fault::{VM_FAULT_INVALID, uvm_fault};
    use super::super::map::tests::{setup, thread, user_vmspace};
    use super::super::map::{
        VmspaceRef, uvm_map_inherit, uvm_map_protect, uvm_mapanon, uvmspace_fork, uvmspace_free,
    };
    use super::super::types::{UVM_FLAG_CONCEAL, UVM_FLAG_OVERLAY};
    use super::*;

    use sysdefs::vm::mman::MAP_INHERIT_SHARE;

    const PAGE: usize = 1 << PAGE_SHIFT;
    const VA: usize = 0x2000_0000;
    const RW: VmProt = PROT_READ | PROT_WRITE;

    /// `npages` of private anonymous memory at `va`, `flags` beside the usual ones.
    fn map_anon(vm: &Vmspace, va: usize, npages: usize, flags: u32) {
        let mut at = va;
        let flags = uvm_mapflag(
            RW,
            RW | PROT_EXEC,
            MAP_INHERIT_COPY,
            MADV_NORMAL,
            UVM_FLAG_FIXED | UVM_FLAG_COPYONW | flags,
        );
        uvm_mapanon(&vm.vm_map, &mut at, npages * PAGE, 0, flags).expect("mapanon");
        assert_eq!(at, va);
    }

    fn touch(vm: &Vmspace, va: usize) {
        uvm_fault(&vm.vm_map, va, VM_FAULT_INVALID, PROT_WRITE, None).expect("a write fault");
    }

    fn amap_at(vm: &Vmspace, va: usize) -> Option<AmapRef> {
        let guard = vm.vm_map.lock_read();
        let e = guard.lookup(va)?;
        FaultMapGuard::aref(&guard, e).map(|(amap, _)| amap)
    }

    /// The walk's segments as (first page, absent from, end) of `VA`'s pages, their indices
    /// and the count checked.
    fn pages_of<G: ProcGlue>(p: &Thread<G>, vm: &Vmspace) -> Vec<(usize, usize, usize)> {
        let mut segs = Vec::new();
        let n = uvm_coredump_walkmap(p, vm, &mut |s| {
            assert_eq!(s.nsegment as usize, segs.len());
            segs.push((
                (s.start - VA) / PAGE,
                (s.realend - VA) / PAGE,
                (s.end - VA) / PAGE,
            ));
            Ok(())
        })
        .expect("the walk");
        assert_eq!(n as usize, segs.len(), "the count is the calls");
        segs
    }

    fn vm_with(npages: usize) -> VmspaceRef {
        let vm = user_vmspace();
        map_anon(&vm, VA, npages, UVM_FLAG_OVERLAY);
        vm
    }

    /// An amap of one reference is dumped by the pages it has, across the walk's chunk of 32,
    /// and a mapping never touched has one absent segment (or, without an amap, one whole).
    #[test]
    fn the_absent_pages_split_a_private_amap() {
        let _g = setup();
        let p = thread(901);
        let vm = vm_with(40);
        assert_eq!(pages_of(&p, &vm), [(0, 0, 40)]);
        for page in [0, 1, 4, 31, 32, 39] {
            touch(&vm, VA + page * PAGE);
        }
        assert_eq!(
            pages_of(&p, &vm),
            [(0, 2, 4), (4, 5, 31), (31, 33, 39), (39, 40, 40)]
        );
        map_anon(&vm, VA + 50 * PAGE, 3, 0);
        assert_eq!(pages_of(&p, &vm).last(), Some(&(50, 53, 53)));
        uvmspace_free(vm);
    }

    /// Row 1040: the walk of a mapping that is nearly empty costs what it holds and a step for
    /// each bucket, not a lookup for each page.
    #[test]
    fn a_large_empty_mapping_costs_the_walk_what_it_holds() {
        let _g = setup();
        let p = thread(906);
        // 4 GB in one amap: what a fork makes of a mapping that is shared.
        const N: usize = 1 << 20;
        let vm = user_vmspace();
        map_anon(&vm, VA, N, 0);
        uvm_map_inherit(&vm.vm_map, VA, VA + N * PAGE, MAP_INHERIT_SHARE).expect("inherit");
        uvmspace_free(uvmspace_fork(&vm));
        let steps = || crate::vm::amap::tests::STEPS.with(core::cell::Cell::get);
        for page in [3, 5000, N - 1] {
            touch(&vm, VA + page * PAGE);
        }
        let before = steps();
        assert_eq!(
            pages_of(&p, &vm),
            [(0, 0, 3), (3, 4, 5000), (5000, 5001, N - 1), (N - 1, N, N)]
        );
        let cost = steps() - before;
        assert!(cost < N / 100, "{cost} steps for {N} pages");
        uvmspace_free(vm);
    }

    /// Row 800: a page that comes between two walks changes the second's segments, and each
    /// walk answers for its own calls: no count of an earlier one is believed.
    #[test]
    fn a_page_that_comes_between_two_walks_is_the_second_s() {
        let _g = setup();
        let p = thread(902);
        let vm = vm_with(8);
        touch(&vm, VA);
        assert_eq!(pages_of(&p, &vm), [(0, 1, 8)]);
        for page in [2, 4, 6] {
            touch(&vm, VA + page * PAGE);
        }
        assert_eq!(
            pages_of(&p, &vm),
            [(0, 1, 2), (2, 3, 4), (4, 5, 6), (6, 7, 8)]
        );
        uvmspace_free(vm);
    }

    /// Row 801: the walk takes no reference to an amap and gives none back, whoever else
    /// takes or drops one before it, inside it or after it.
    #[test]
    fn an_amap_s_references_are_not_the_walk_s() {
        let _g = setup();
        let p = thread(903);
        let vm = vm_with(8);
        touch(&vm, VA + 3 * PAGE);
        let amap = amap_at(&vm, VA).expect("an amap");
        assert_eq!(amap.refs(), 1);

        // the reference uvm_map_extract holds for a reader of the process's arguments, taken
        // while the walk stands on the amap it saw alone
        let mut calls = 0;
        let n = uvm_coredump_walkmap(&p, &vm, &mut |_| {
            if calls == 0 {
                amap_ref(&amap, 0, 0, AMAP_REFALL);
            }
            calls += 1;
            Ok(())
        });
        assert_eq!((n, calls), (Ok(2), 2));
        assert_eq!(amap.refs(), 2, "the reader's is still its own");

        // one referenced from elsewhere is one whole segment
        assert_eq!(pages_of(&p, &vm), [(0, 8, 8)]);
        assert_eq!(amap.refs(), 2);
        amap_unref(&amap, 0, 0, true);
        assert_eq!(pages_of(&p, &vm), [(0, 0, 3), (3, 4, 8)]);
        assert_eq!(amap.refs(), 1);

        // a fork's, which both processes hold
        let child = uvmspace_fork(&vm);
        assert_eq!(pages_of(&p, &child), [(0, 8, 8)]);
        assert_eq!(amap.refs(), 2);
        uvmspace_free(child);
        assert_eq!(amap.refs(), 1);
        drop(amap);
        uvmspace_free(vm);
    }

    /// An error of the callback ends the walk there, with the map unlocked and every amap's
    /// count as it was.
    #[test]
    fn an_error_ends_the_walk_and_unlocks_the_map() {
        let _g = setup();
        let p = thread(904);
        let vm = vm_with(4);
        map_anon(&vm, VA + 8 * PAGE, 4, UVM_FLAG_OVERLAY);
        let amap = amap_at(&vm, VA + 8 * PAGE).expect("an amap");
        amap_ref(&amap, 0, 0, AMAP_REFALL);
        for stop in 0..2 {
            let mut calls = 0;
            let r = uvm_coredump_walkmap(&p, &vm, &mut |s| {
                calls += 1;
                if s.nsegment == stop {
                    return Err(Errno::ENOMEM);
                }
                Ok(())
            });
            assert_eq!((r, calls), (Err(Errno::ENOMEM), stop + 1));
            assert_eq!(amap.refs(), 2);
            // the write lock, which a guard left behind would hold up for ever
            drop(vm.vm_map.lock());
        }
        amap_unref(&amap, 0, 0, true);
        drop(amap);
        uvmspace_free(vm);
    }

    /// P1: over random maps the walk gives exactly what a page-by-page reading of the same
    /// map says: the entries the rules let in, whole when shared or without an amap, and
    /// otherwise cut before each present page that follows an absent one.
    #[test]
    fn random_maps_give_the_model_s_segments() {
        let _g = setup();
        let p = thread(905);
        let mut st = 0x9e37_79b9_7f4a_7c15u64;
        let mut rnd = |n: usize| {
            st ^= st >> 12;
            st ^= st << 25;
            st ^= st >> 27;
            (st.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33) as usize % n
        };
        for round in 0..60 {
            let vm = user_vmspace();
            let mut touched: Vec<usize> = Vec::new();
            let mut concealed: Vec<(usize, usize)> = Vec::new();
            let mut starts = Vec::new();
            let mut extra: Vec<AmapRef> = Vec::new();
            let mut va = VA;
            for _ in 0..1 + rnd(6) {
                let npages = 1 + rnd(40);
                let conceal = rnd(5) == 0;
                let mut flags = if rnd(2) == 0 { UVM_FLAG_OVERLAY } else { 0 };
                if conceal {
                    flags |= UVM_FLAG_CONCEAL;
                    concealed.push((va, va + npages * PAGE));
                }
                map_anon(&vm, va, npages, flags);
                starts.push(va);
                for page in 0..npages {
                    if rnd(3) == 0 {
                        touch(&vm, va + page * PAGE);
                        touched.push(va + page * PAGE);
                    }
                }
                let prot = [RW, RW, PROT_READ, PROT_READ | PROT_EXEC, PROT_EXEC, 0][rnd(6)];
                if prot != RW {
                    let end = va + npages * PAGE;
                    uvm_map_protect(&p, &vm.vm_map, va, end, prot, 0, false, false)
                        .expect("mprotect");
                }
                if rnd(4) == 0
                    && let Some(amap) = amap_at(&vm, va)
                {
                    amap_ref(&amap, 0, 0, AMAP_REFALL);
                    extra.push(amap);
                }
                va += (npages + 1 + rnd(3)) * PAGE;
            }
            // the trampoline is one of them, or none
            let sigcode = if rnd(2) == 0 {
                starts[rnd(starts.len())]
            } else {
                0
            };
            p.process().ps_sigcode.set(sigcode);

            let mut want = Vec::new();
            {
                let guard = vm.vm_map.lock_read();
                for e in &guard.state().addr {
                    let (start, end, prot) = (e.start(), e.end(), e.protection());
                    if start == end || start < VA || start >= va {
                        continue;
                    }
                    let amap = FaultMapGuard::aref(&guard, e).map(|(a, _)| a);
                    let tramp = start == sigcode;
                    let read = prot & PROT_READ != 0 || tramp;
                    let write = prot & PROT_WRITE != 0 || amap.is_some() || tramp;
                    if !read || !write || concealed.iter().any(|&(a, b)| (a..b).contains(&start)) {
                        continue;
                    }
                    if amap.is_none_or(|a| a.refs() > 1) {
                        want.push((start, end, end));
                        continue;
                    }
                    let here = |at: usize| touched.contains(&at);
                    let mut from = start;
                    for at in (start + PAGE..=end).step_by(PAGE) {
                        if at == end || (here(at) && !here(at - PAGE)) {
                            let data = (from..at).step_by(PAGE).take_while(|&a| here(a)).count();
                            want.push((from, from + data * PAGE, at));
                            from = at;
                        }
                    }
                }
            }
            let mut got = Vec::new();
            let n = uvm_coredump_walkmap(&p, &vm, &mut |s| {
                got.push((s.start, s.realend, s.end));
                Ok(())
            });
            assert_eq!(got, want, "round {round}");
            assert_eq!(n, Ok(got.len() as i32));
            assert!(got.iter().all(|&(a, r, b)| a <= r && r <= b && a < b));
            assert!(got.windows(2).all(|w| w[0].2 <= w[1].0), "in order, apart");

            for amap in extra {
                amap_unref(&amap, 0, 0, true);
            }
            uvmspace_free(vm);
        }
        p.process().ps_sigcode.set(0);
    }

    fn seg(start: usize, prot: VmProt) -> Seg {
        Seg {
            start,
            end: start + 0x1000,
            prot,
            aref: None,
            submap: false,
            conceal: false,
            device: false,
            vnode: false,
        }
    }

    /// `uvm_should_coredump`'s rules, in the C's order.
    #[test]
    fn what_a_core_dump_holds() {
        let (sigcode, timekeep) = (0x7000, 0x8000);
        let should = |s: &Seg| uvm_should_coredump(s, sigcode, timekeep);
        assert!(should(&seg(0x1000, PROT_READ | PROT_WRITE)));
        assert!(!should(&seg(0x1000, PROT_READ)), "read-only, no amap");
        assert!(should(&seg(sigcode, PROT_READ)), "the signal trampoline");
        assert!(should(&seg(timekeep, PROT_READ)), "the timekeep page");
        assert!(!should(&seg(0x1000, PROT_WRITE)), "unreadable");
        assert!(
            should(&seg(sigcode, PROT_EXEC)),
            "the trampoline, even unreadable"
        );
        assert!(
            !should(&seg(timekeep, PROT_EXEC)),
            "the timekeep page, unreadable"
        );
        let mut s = seg(0x1000, PROT_READ | PROT_WRITE);
        s.conceal = true;
        assert!(!should(&s), "MAP_CONCEAL");
        let mut s = seg(0x1000, PROT_READ | PROT_WRITE);
        s.device = true;
        assert!(!should(&s), "a device mapping");
        assert!(!should(&seg(VM_MAXUSER_ADDRESS, PROT_READ | PROT_WRITE)));
    }
}
/* </TESTS> */

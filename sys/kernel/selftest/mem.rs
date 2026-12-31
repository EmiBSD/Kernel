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
//! The memory checks of the boot's self-tests: the kernel pmap, malloc(9) and pool(9), the
//! mappings that take the place of others, the buffer cache, the pager map and the mbuf pools. And
//! the pages that a crash dump is known by ([`dump_marks`], `selftest=dump`).
//!
//! LZ: sys/kern/selftest.rs@e8249449d905
//!
//! ## Redesign
//! - [`pmap_kernel_mapping`]: LZ mapped a page at an address of `km_alloc(kv_any, kp_none)`
//!   and wrote and read through raw pointers. Here the mapping is `hal`'s [`TlbWindow`]
//!   (`kenter` at its creation, `kremove` at its drop) over a page that lives for ever: the
//!   word is written through the window and read back through the direct map
//!   ([`phys_word`]) and through the page's own mapping. The word is 32 bits.
//! - [`pmap_reuse`]: the pageable kernel memory is an owned [`KmBuf`], written through its own
//!   mapping (its first write faults the page in); the page behind an address is read with
//!   [`phys_word`]. A user page is filled through the pager's window ([`with_page`]).
//! - [`malloc_pool_stress`], [`buffer_cache`] and [`mbuf_chains`] work on what the kernel's
//!   allocators hand out (slices, a `BufRef`, `MbufBox`), not on raw or parked pointers.
//!
//! ## Deviations
//! - None: OpenBSD has no such file.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::hint::black_box;
#[cfg(target_os = "none")]
use core::sync::atomic::AtomicU64;
use core::sync::atomic::Ordering;

use hal::arch::current::vmparam::{VM_MAXUSER_ADDRESS, VM_MIN_ADDRESS};
use hal::cpu::intr::IPL_NONE;
use hal::cpu::qemu::phys_word;
use hal::mem::kmbuf::KmBuf;
use hal::mem::malloc::MArray;
use hal::mem::pool::{BoxPool, PR_NOWAIT, PoolBox};
#[cfg(target_os = "none")]
use hal::user::UserPtr;
use hal::vm::pmap::{PMAP_WIRED, Pmap};
use hal::vm::uvmexp::UVMEXP;
#[cfg(target_os = "none")]
use sysdefs::base::errno::Errno;
use sysdefs::base::malloc::{M_NOWAIT, M_TEMP};
use sysdefs::base::param::PAGE_SIZE;
use sysdefs::base::types::{Paddr, Vaddr};
use sysdefs::net::mbuf::{M_COPYALL, M_DONTWAIT, MT_DATA};
use sysdefs::vm::mman::PROT_READ;

#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
use crate::base::memmap::Range;
use crate::base::prf::printf;
#[cfg(target_os = "none")]
use crate::ddb::command::db_probe;
use crate::fs::bio::{BCSTATS, BUFPAGES, brelse, geteblk};
use crate::fs::buf::MAXPHYS;
use crate::net::mbuf::{
    MBUF_MEM_ALLOC, MBUF_MEM_LIMIT, MBUFPL, MTAGPL, PACKET_TAG_GRE, m_adj, m_copyback, m_copydata,
    m_copym, m_dup_pkt, m_freem, m_gethdr, m_pullup, m_split, mcl_nout,
};
use crate::net::mbuf2::{m_tag_find, m_tag_get, m_tag_prepend};
use crate::vm::km::page_memory;
#[cfg(target_os = "none")]
use crate::vm::km::{KD_NOWAIT, KP_NONE, KV_ANY, km_alloc};
use crate::vm::map::{uvmspace_alloc, uvmspace_free};
use crate::vm::page::{
    Owner, PG_BUSY, PHYS_TO_VM_PAGE, VmPage, uvm_pagealloc, uvm_pagefree, vm_page_to_phys,
};
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
use crate::vm::page::{Pglist, uvm_pglistalloc};
use crate::vm::pager::{PageSlot, UVMPAGER_MAPIN_READ, uvm_pagermapin, uvm_pagermapout};
use crate::vm::pmap::{pmap_activate, pmap_deactivate};
use crate::vm::types::UVM_PGA_ZERO;
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
use crate::vm::types::UVM_PLA_NOWAIT;

/// A value that is neither all zeros nor all ones.
const PATTERN: u64 = 0x5a5a_c3c3_0f0f_a5a5;

/// The word at physical address `pa`, read through the direct map; `None` when `pa` is not a
/// managed page's.
pub(super) fn read_phys(pa: Paddr) -> Option<u64> {
    PHYS_TO_VM_PAGE(pa.trunc_page())?;
    phys_word(pa)
}

/// `f` on the bytes of the page `pg`, which its caller alone uses, through the pager's
/// one-page window (the direct map); `None` without a window.
pub(super) fn with_page<R>(pg: &'static VmPage, f: impl FnOnce(&mut [u8]) -> R) -> Option<R> {
    pg.set_bits(PG_BUSY);
    let r = uvm_pagermapin(&[PageSlot::Page(pg)], UVMPAGER_MAPIN_READ).map(|mut win| {
        let r = f(black_box(win.as_slice_mut()));
        uvm_pagermapout(win);
        r
    });
    pg.clear_bits(PG_BUSY);
    r
}

/// What a page of [`dump_marks`] starts with (`xtask`'s `dumpcheck.rs` looks for it), before its own
/// physical address in 8 bytes.
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
const DUMP_MARK: [u8; 16] = *b"EMIBSD-DUMPMARK\0";

/// Marks a page in each range of the machine's `memory` that uvm has one free of, and says which: the
/// page has its own address, so whoever reads the dump of the crash that follows knows whether each
/// range is in its place. The pages are never given back.
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub fn dump_marks(memory: &[Range]) {
    for r in memory {
        let pgl = Pglist::new();
        let found = uvm_pglistalloc(
            PAGE_SIZE,
            Paddr::new(r.start as usize),
            Paddr::new(r.end as usize - 1),
            Paddr::new(PAGE_SIZE),
            Paddr::new(0),
            &pgl,
            1,
            UVM_PLA_NOWAIT,
        );
        let marked = found.ok().and_then(|()| pgl.pop_head()).and_then(|pg| {
            let pa = vm_page_to_phys(pg).as_usize();
            with_page(pg, |b| {
                b[..DUMP_MARK.len()].copy_from_slice(&DUMP_MARK);
                b[DUMP_MARK.len()..][..8].copy_from_slice(&(pa as u64).to_le_bytes());
                pa
            })
        });
        match marked {
            Some(pa) => printf(format_args!("selftest: dump mark at {pa:#x}\n")),
            None => printf(format_args!(
                "selftest: no dump mark in {:#x}-{:#x}\n",
                r.start, r.end
            )),
        }
    }
}

/// Maps a page into kernel virtual space reserved with `km_alloc(kv_any, kp_none)`, writes
/// through the mapping, reads back through the direct map, checks `pmap_extract` before and
/// after `pmap_kremove`. The page and the space are not given back (a page of each a boot).
#[cfg(target_os = "none")]
pub fn pmap_kernel_mapping() {
    use core::sync::atomic::AtomicU32;

    /// The word written: [`PATTERN`]'s low half.
    const WORD: u32 = PATTERN as u32;

    let Some(page) = KmBuf::alloc_wired(page_memory(), PAGE_SIZE, false)
        .map(|b| b.leak_slice(|_| AtomicU32::new(0)))
    else {
        printf(format_args!(
            "selftest: pmap kernel mapping FAILED: no page\n"
        ));
        return;
    };
    let kernel = hal::vm::pmap::kernel();
    let pa = kernel.extract(Vaddr::new(page.as_ptr().addr()));
    let Some(win) = crate::vm::km::tlb_window(page, page) else {
        printf(format_args!(
            "selftest: pmap kernel mapping FAILED: no kernel virtual space\n"
        ));
        return;
    };
    let va = win.va();

    win.write(WORD);
    // The page's first word is the low half of the eight bytes there.
    let seen = pa.and_then(read_phys).map_or(0, |w| w as u32);
    let own = page[0].load(Ordering::Relaxed);
    let extracted = kernel.extract(Vaddr::new(va.as_usize() + 0x10));
    drop(win);
    let gone = kernel.extract(va).is_none();

    let ok = seen == WORD
        && own == WORD
        && extracted.is_some()
        && extracted == pa.map(|pa| Paddr::new(pa.as_usize() + 0x10))
        && gone;
    if ok {
        printf(format_args!("selftest: pmap kernel mapping ok\n"));
    } else {
        printf(format_args!(
            "selftest: pmap kernel mapping FAILED: read {:#x}, extract {:?}, unmapped {}\n",
            seen,
            extracted.map(Paddr::as_usize),
            gone
        ));
    }
}

/// The faults that the kernel goes on from: ddb's read of a kernel address with nothing behind it,
/// and the copies to and from a user address that is not mapped, or that is not a user's. Each
/// comes back with its error; ddb's read of memory that is there comes back with the word.
/// It proves the refusal and the way back, not a copy that succeeds: process 0 has no user memory,
/// and no process has before the first `execve(2)`, whose copies are the proof of that.
/// The recovery is kept in the running thread's pcb, so `main` calls it once process 0 has its own.
#[cfg(target_os = "none")]
pub fn faults_come_back() {
    static WORD: AtomicU64 = AtomicU64::new(PATTERN);
    /// A user address that no thread has mapped at boot.
    const USER: usize = VM_MIN_ADDRESS + PAGE_SIZE;

    let Some(hole) = km_alloc(PAGE_SIZE, &KV_ANY, &KP_NONE, &KD_NOWAIT) else {
        printf(format_args!(
            "selftest: faults FAILED: no kernel virtual space\n"
        ));
        return;
    };
    let hole = hole.as_usize();
    let mut buf = [0u8; 16];
    let copies = [
        UserPtr::<u8>::new(USER).copyin_slice(&mut buf),
        UserPtr::<u8>::new(USER).copyout_slice(&buf),
        UserPtr::<u8>::new(USER).copyinstr(&mut buf).map(|_| ()),
        UserPtr::<u8>::new(USER).copyoutstr(b"word\0").map(|_| ()),
        UserPtr::<u32>::new(USER).copyin32().map(|_| ()),
        UserPtr::<u8>::new(hole).copyin_slice(&mut buf),
        UserPtr::<u8>::new(hole).copyout_slice(&buf),
    ];
    let seen = db_probe(WORD.as_ptr().addr());
    let fault = db_probe(hole);
    let ok = seen == Some(PATTERN) && fault.is_none() && copies == [Err(Errno::EFAULT); 7];
    if ok {
        printf(format_args!("selftest: faults that come back ok\n"));
    } else {
        printf(format_args!(
            "selftest: faults FAILED: read {seen:x?}, {fault:x?}, copies {copies:?}\n"
        ));
    }
}

/// Pageable kernel memory, as a pipe's buffer: `km_alloc(kv_any, kp_pageable)` faults its
/// pages in with `pmap_enter(pmap_kernel())` and `km_free` takes them out with
/// `pmap_remove(pmap_kernel())` and frees them; the next allocation tends to get the same
/// addresses back. Every word written through the new mapping must land in the page
/// `pmap_extract` reports, not in a freed page a stale TLB entry still points at.
fn pmap_reuse_kernel() -> Result<(), &'static str> {
    const NPAGES: usize = 4;
    const ROUNDS: u64 = 8;

    for round in 0..ROUNDS {
        let Some(mut buf) = KmBuf::alloc_pageable(page_memory(), NPAGES * PAGE_SIZE) else {
            return Err("km_alloc");
        };
        let mut result = Ok(());
        for i in 0..NPAGES {
            let pattern = PATTERN ^ (round << 8 | i as u64);
            // The write faults the page in.
            let word = &mut buf[i * PAGE_SIZE..i * PAGE_SIZE + 8];
            word.copy_from_slice(&pattern.to_ne_bytes());
            let va = Vaddr::new(black_box(word).as_ptr().addr());
            let seen = hal::vm::pmap::kernel().extract(va).and_then(read_phys);
            if seen != Some(pattern) {
                printf(format_args!(
                    "selftest: pmap reuse: round {round} page {i}: wrote {pattern:#x}, the mapped page holds {seen:?}\n"
                ));
                result = Err("kernel page");
            }
        }
        drop(buf);
        result?;
    }
    Ok(())
}

/// A user page mapped, unmapped (which frees the page-table pages that held it, on amd64)
/// and replaced by another at the same address: `copyin` must read the new page.
fn pmap_reuse_user(pm: &Pmap) -> Result<(), &'static str> {
    let uva = VM_MIN_ADDRESS + 0x1000_0000;
    let mut pages = [None; 2];
    let mut result = Ok(());

    for (round, slot) in pages.iter_mut().enumerate() {
        let Some(pg) = uvm_pagealloc(Owner::None, 0, UVM_PGA_ZERO) else {
            result = Err("uvm_pagealloc");
            break;
        };
        *slot = Some(pg);
        let pattern = PATTERN ^ (0x100 + round as u64);
        if with_page(pg, |b| b[..8].copy_from_slice(&pattern.to_ne_bytes())).is_none() {
            result = Err("uvm_pagermapin");
            break;
        }

        let pa = vm_page_to_phys(pg);
        if pm
            .enter(Vaddr::new(uva), pa, PROT_READ, PROT_READ | PMAP_WIRED)
            .is_err()
        {
            result = Err("pmap_enter");
            break;
        }
        let mut word = [0u8; 8];
        let read = hal::user::UserPtr::<u8>::new(uva)
            .copyin_slice(&mut word)
            .map(|()| u64::from_ne_bytes(word));
        let extracted = pm.extract(Vaddr::new(uva));
        pm.remove(Vaddr::new(uva), Vaddr::new(uva + PAGE_SIZE));
        if read != Ok(pattern) || extracted != Some(pa) {
            printf(format_args!(
                "selftest: pmap reuse: user round {}: copyin {:?}, extract {:?}, want {:#x} at {:#x}\n",
                round,
                read,
                extracted.map(Paddr::as_usize),
                pattern,
                pa.as_usize()
            ));
            result = Err("user page");
            break;
        }
    }

    for pg in pages.into_iter().flatten() {
        uvm_pagefree(pg, Owner::None);
    }
    result
}

/// Maps, unmaps and maps again kernel and user pages while a user pmap is loaded, as a
/// process closing and reopening pipes does, and checks every mapping against what was
/// entered (`selftest: pmap reuse ok`). proc0 borrows a fresh address space for the test,
/// switching in and out of it as `uvmspace_exec` does.
pub fn pmap_reuse() {
    let Some(p) = super::main_thread() else {
        printf(format_args!("selftest: pmap reuse FAILED: no curproc\n"));
        return;
    };
    let vm = uvmspace_alloc(VM_MIN_ADDRESS, VM_MAXUSER_ADDRESS, true, true);
    pmap_deactivate(p);
    let ovm = p.set_vmspace(Some(vm.clone()));
    pmap_activate(p, Some(&vm));

    let result = pmap_reuse_kernel().and_then(|()| pmap_reuse_user(vm.vm_map.pmap()));

    pmap_deactivate(p);
    drop(p.set_vmspace(ovm));
    p.with_vmspace(|vm| pmap_activate(p, vm));
    uvmspace_free(vm);

    match result {
        Ok(()) => {
            printf(format_args!("selftest: pmap reuse ok\n"));
        }
        Err(what) => {
            printf(format_args!("selftest: pmap reuse FAILED: {what}\n"));
        }
    }
}

/// The pool the stress test allocates from.
static STRESS_POOL: BoxPool<[u8; 48]> = BoxPool::new();

/// Fills a block with a byte pattern derived from its index and checks it back.
fn fill_and_check(p: &mut [u8], seed: u8) -> bool {
    for (i, b) in p.iter_mut().enumerate() {
        *b = seed.wrapping_add(i as u8);
    }
    black_box(p)
        .iter()
        .enumerate()
        .all(|(i, &b)| b == seed.wrapping_add(i as u8))
}

/// Exercises `malloc(9)` directly, the Rust allocator through `Vec` and `Box`, and a pool:
/// allocate, write, verify, free, several rounds, and reports the free page count before and
/// after.
pub fn malloc_pool_stress() {
    let free_before = UVMEXP.free.load(Ordering::Relaxed);
    let mut ok = true;
    let mut mallocs = 0u32;

    // malloc(9): every bucket size up to and past MAXALLOCSAVE.
    let sizes: [usize; 10] = [16, 24, 100, 256, 1000, 4096, 8192, 12288, 65536, 200_000];
    for round in 0..4u8 {
        let mut blocks: [Option<MArray<u8>>; 10] = [const { None }; 10];
        for (i, &sz) in sizes.iter().enumerate() {
            let Some(mut p) = MArray::new(M_TEMP, M_NOWAIT, sz, |k| k as u8) else {
                printf(format_args!(
                    "selftest: malloc({sz}) failed in round {round}\n"
                ));
                ok = false;
                continue;
            };
            ok &= p.iter().enumerate().all(|(k, &b)| b == k as u8);
            ok &= fill_and_check(&mut p[..], round.wrapping_mul(7).wrapping_add(i as u8));
            blocks[i] = Some(p);
            mallocs += 1;
        }
        for (i, block) in blocks.iter_mut().enumerate() {
            if let Some(mut p) = block.take() {
                ok &= fill_and_check(&mut p[..], round.wrapping_add(i as u8));
            }
        }
        // M_ZERO, through the Rust allocator: the blocks just freed come back as zeroes.
        for &sz in &sizes {
            let zeroes = black_box(vec![0u8; sz]);
            ok &= zeroes.iter().all(|&b| b == 0);
        }
    }

    // The Rust allocator: a growing Vec and a batch of Boxes.
    let mut v: Vec<u64> = Vec::new();
    for i in 0..4096u64 {
        v.push(i.wrapping_mul(0x9e37_79b9));
    }
    ok &= v
        .iter()
        .enumerate()
        .all(|(i, &x)| x == (i as u64).wrapping_mul(0x9e37_79b9));
    let boxes: Vec<Box<[u8; 100]>> = (0..64u8).map(|i| Box::new([i; 100])).collect();
    ok &= boxes
        .iter()
        .enumerate()
        .all(|(i, b)| b.iter().all(|&x| x == i as u8));
    drop(boxes);
    drop(v);

    // A pool of 48-byte items: take 300 (more than a page's worth), check, return, repeat.
    let mut pool_ok = STRESS_POOL.init(IPL_NONE, 0, "stress").is_ok();
    let pattern = |seed: u8| -> [u8; 48] { core::array::from_fn(|k| seed.wrapping_add(k as u8)) };
    for round in 0..3u8 {
        let mut items: Vec<PoolBox<[u8; 48]>> = Vec::with_capacity(300);
        for i in 0..300u32 {
            let item = if round == 2 {
                // PR_ZERO: the item another round wrote comes back as zeroes.
                STRESS_POOL.get_zeroed(PR_NOWAIT).map(|mut b| {
                    pool_ok &= *b == [0; 48];
                    *b = pattern(i as u8);
                    b
                })
            } else {
                STRESS_POOL.get(PR_NOWAIT, || pattern(i as u8))
            };
            let Some(item) = item else {
                pool_ok = false;
                break;
            };
            items.push(item);
        }
        pool_ok &= items.len() == 300;
        let mut seen: Vec<usize> = items.iter().map(|b| PoolBox::as_ptr(b).addr()).collect();
        seen.sort_unstable();
        pool_ok &= seen.windows(2).all(|w| w[1] - w[0] >= 48);
        for (i, item) in items.iter_mut().enumerate() {
            pool_ok &= **item == pattern(i as u8);
            let seed = (i as u8).wrapping_add(round);
            **item = pattern(seed);
            pool_ok &= black_box(&**item) == &pattern(seed);
        }
    }
    let reclaimed = STRESS_POOL.reclaim();
    pool_ok &= STRESS_POOL.nout() == 0;
    if pool_ok {
        STRESS_POOL.destroy();
    }
    ok &= pool_ok;

    let free_after = UVMEXP.free.load(Ordering::Relaxed);
    if ok {
        printf(format_args!(
            "selftest: malloc/pool stress ok ({mallocs} mallocs, {free_before} pages free before, {free_after} after, pool pages reclaimed: {reclaimed})\n"
        ));
    } else {
        printf(format_args!(
            "selftest: malloc/pool stress FAILED (pool {pool_ok}, {free_before} pages free before, {free_after} after)\n"
        ));
    }
}

/// The buffer cache after `bufinit`: anonymous buffers (`geteblk`) mapped in the buffer arena
/// are written and read back through `b_data`, several at once, then freed; the counters come
/// back to where they were. Under the kernel lock.
pub fn buffer_cache() {
    let numbufs = BCSTATS.numbufs.load(Ordering::Relaxed);
    let numbufpages = BCSTATS.numbufpages.load(Ordering::Relaxed);
    let mut ok = true;

    let sizes = [MAXPHYS, 3 * PAGE_SIZE, PAGE_SIZE, 5 * PAGE_SIZE];
    let mut bufs: Vec<_> = sizes.iter().map(|&sz| geteblk(sz)).collect();
    for (i, bp) in bufs.iter_mut().enumerate() {
        let data = bp.data();
        ok &= data.len() == sizes[i];
        for (j, b) in data.iter_mut().enumerate() {
            *b = (i * 31 + j) as u8;
        }
    }
    for (i, bp) in bufs.iter_mut().enumerate() {
        ok &= black_box(bp.data())
            .iter()
            .enumerate()
            .all(|(j, &b)| b == (i * 31 + j) as u8);
    }
    for bp in bufs {
        brelse(bp);
    }
    ok &= BCSTATS.numbufs.load(Ordering::Relaxed) == numbufs;
    ok &= BCSTATS.numbufpages.load(Ordering::Relaxed) == numbufpages;

    if ok {
        printf(format_args!(
            "selftest: buffer cache ok ({} kva slots, {} pages at most)\n",
            BCSTATS.kvaslots.load(Ordering::Relaxed),
            BUFPAGES.load(Ordering::Relaxed)
        ));
    } else {
        printf(format_args!("selftest: buffer cache FAILED\n"));
    }
}

/// The pager map: three busy pages, filled through the direct map (a one-page window), are
/// mapped together in a pager segment (`uvm_pagermapin`, the vnode pager's path for a cluster)
/// and read back through it; a single page uses the direct map. Then everything is given back.
pub fn pager_map() {
    let mut pages: Vec<&'static VmPage> = Vec::new();
    for _ in 0..3 {
        if let Some(pg) = uvm_pagealloc(Owner::None, 0, 0) {
            pages.push(pg);
        } else {
            printf(format_args!("selftest: pager map FAILED (uvm_pagealloc)\n"));
            return;
        }
    }
    let ok = pager_windows(&pages);
    for pg in pages {
        uvm_pagefree(pg, Owner::None);
    }
    if ok {
        printf(format_args!("selftest: pager map ok\n"));
    } else {
        printf(format_args!("selftest: pager map FAILED\n"));
    }
}

/// [`pager_map`]'s check over `pages`, busy for as long as it lasts: each filled through a
/// window of its own, all of them read through one, and the last again through its own.
fn pager_windows(pages: &[&'static VmPage]) -> bool {
    let mut ok = true;
    for (i, pg) in pages.iter().enumerate() {
        pg.set_bits(PG_BUSY);
        match uvm_pagermapin(&[PageSlot::Page(pg)], UVMPAGER_MAPIN_READ) {
            Some(mut one) => {
                one.as_slice_mut().fill(0x40 + i as u8);
                uvm_pagermapout(one);
            }
            None => ok = false,
        }
    }
    let pps: Vec<PageSlot> = pages.iter().map(|pg| PageSlot::Page(pg)).collect();

    match uvm_pagermapin(&pps, UVMPAGER_MAPIN_READ) {
        None => {
            printf(format_args!(
                "selftest: pager map FAILED (uvm_pagermapin)\n"
            ));
            ok = false;
        }
        Some(win) => {
            // the window maps the pages in order
            let b = win.as_slice();
            for i in 0..pages.len() {
                ok &= b[i * PAGE_SIZE + 17] == 0x40 + i as u8;
            }
            uvm_pagermapout(win);
        }
    }
    // the single page's mapping (the direct map)
    let last = pages.len() - 1;
    match uvm_pagermapin(&pps[last..], UVMPAGER_MAPIN_READ) {
        Some(one) => {
            ok &= one.as_slice()[0] == 0x40 + last as u8;
            uvm_pagermapout(one);
        }
        None => ok = false,
    }

    for pg in pages {
        pg.clear_bits(PG_BUSY);
    }
    ok
}

/// The chains [`mbuf_chains`] builds and frees: whether each held what it should, `None` when
/// an mbuf, a cluster or a tag could not be had.
fn mbuf_ops(data: &[u8]) -> Option<bool> {
    let mut ok = true;
    // a packet header mbuf grown by m_copyback into clusters
    let mut m = m_gethdr(M_DONTWAIT, MT_DATA)?;
    m_copyback(&mut m, 0, data, M_DONTWAIT).ok()?;
    ok &= m.m_pkthdr().len.get() == 3000;

    // a copy shares the clusters; both read back the same bytes
    let copy = m_copym(&mut m, 0, M_COPYALL, M_DONTWAIT)?;
    let mut back = vec![0u8; 3000];
    m_copydata(&copy, 0, &mut back);
    ok &= back == data;

    // a tag survives the copy of the header
    let tag = m_tag_get(PACKET_TAG_GRE, 0, M_DONTWAIT)?;
    m_tag_prepend(&mut m, tag);
    let dup = m_dup_pkt(&m, 2, M_DONTWAIT)?;
    ok &= m_tag_find(&dup, PACKET_TAG_GRE, None).is_some();

    // pull the head up, split the packet, trim both ends
    let mut m = m_pullup(m, 200)?;
    let tail = m_split(&mut m, 1000, M_DONTWAIT)?;
    m_adj(&tail, 10);
    m_adj(&tail, -10);
    ok &= m.m_pkthdr().len.get() == 1000 && tail.m_pkthdr().len.get() == 1980;
    let mut part = vec![0u8; 1980];
    m_copydata(&tail, 0, &mut part);
    ok &= part[..] == data[1010..2990];

    m_freem(m);
    m_freem(tail);
    m_freem(copy);
    m_freem(dup);
    Some(ok)
}

/// Builds, copies, pulls up, splits and frees mbuf chains right after `mbinit`, so the mbuf
/// and cluster pools allocate real pages through `m_pool_allocator` on the machine, and
/// checks that every mbuf, cluster and tag goes back to its pool.
pub fn mbuf_chains() {
    let data: Vec<u8> = (0..3000u32).map(|i| (i * 7 + 3) as u8).collect();
    let ok = mbuf_ops(&data).unwrap_or(false);

    let out = MBUFPL.nout() + MTAGPL.nout() + mcl_nout();
    if ok && out == 0 {
        printf(format_args!(
            "selftest: mbufs ok ({} KiB of mbuf memory in use, limit {} KiB)\n",
            MBUF_MEM_ALLOC.load(Ordering::Relaxed) / 1024,
            MBUF_MEM_LIMIT.load(Ordering::Relaxed) / 1024
        ));
    } else {
        printf(format_args!(
            "selftest: mbufs FAILED ({out} items still out)\n"
        ));
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The checks that need no machine, over the page system's real memory: the same functions
    // the boot calls print their `ok` line. The kernel pmap's and the mappings' reuse are the
    // machine's.

    use super::*;
    use crate::testutil::{self, printf_count_here};
    use crate::vm::page::{Pglist, uvm_pglistalloc, uvm_pglistfree};
    use crate::vm::types::UVM_PLA_NOWAIT;

    #[test]
    fn the_mbuf_chains_pass_over_the_mbuf_pools() {
        let _g = crate::net::mbuf::tests::setup();
        let ok = printf_count_here("selftest: mbufs ok (");
        mbuf_chains();
        assert_eq!(printf_count_here("selftest: mbufs ok ("), ok + 1);
    }

    #[test]
    fn an_mbuf_still_out_fails_the_mbuf_check() {
        let _g = crate::net::mbuf::tests::setup();
        let out = m_gethdr(M_DONTWAIT, MT_DATA).expect("an mbuf");
        let failed = printf_count_here("selftest: mbufs FAILED (1 items still out)");
        mbuf_chains();
        assert_eq!(
            printf_count_here("selftest: mbufs FAILED (1 items still out)"),
            failed + 1
        );
        m_freem(out);
    }

    #[test]
    fn the_buffer_cache_passes_and_its_counts_come_back() {
        let _g = testutil::bufcache_install(16 << 20, 2048);
        let ok = printf_count_here("selftest: buffer cache ok (");
        buffer_cache();
        assert_eq!(printf_count_here("selftest: buffer cache ok ("), ok + 1);
    }

    #[test]
    fn the_pager_map_passes_over_a_seeded_segment() {
        let _g = crate::vm::pager::tests::setup();
        // Three pages in a row: without an MMU a window is the frames' own addresses. The
        // machine's check takes three as `uvm_pagealloc` gives them.
        let pgl = Pglist::new();
        uvm_pglistalloc(
            3 * PAGE_SIZE,
            Paddr::new(0),
            Paddr::new(usize::MAX),
            Paddr::new(PAGE_SIZE),
            Paddr::new(0),
            &pgl,
            1,
            UVM_PLA_NOWAIT,
        )
        .expect("three pages");
        let mut pages: Vec<&'static VmPage> = core::iter::from_fn(|| pgl.pop_head()).collect();
        pages.sort_by_key(|pg| pg.phys_addr());
        assert_eq!(pages.len(), 3);
        assert!(pager_windows(&pages));
        assert!(pages.iter().all(|pg| pg.flags() & PG_BUSY == 0));

        for pg in pages {
            pgl.insert_tail(pg);
        }
        uvm_pglistfree(&pgl);
    }

    #[test]
    fn a_dump_mark_says_where_it_is() {
        let _g = crate::vm::pager::tests::setup();
        // By a list, which goes back to the free ranges: a page alone may stay in its CPU's cache.
        let pgl = Pglist::new();
        let (low, high) = (Paddr::new(0), Paddr::new(usize::MAX));
        let (align, no) = (Paddr::new(PAGE_SIZE), Paddr::new(0));
        uvm_pglistalloc(PAGE_SIZE, low, high, align, no, &pgl, 1, UVM_PLA_NOWAIT).expect("a page");
        let pa = vm_page_to_phys(pgl.first().expect("its page"));
        uvm_pglistfree(&pgl);
        // A range of the machine's with this one page free, and one with no page of uvm's.
        let start = pa.as_usize() as u64;
        let range = |start| Range {
            start,
            end: start + PAGE_SIZE as u64,
        };
        let line = std::format!("selftest: dump mark at {start:#x}\n");
        let none = "selftest: no dump mark in 0x1000-0x2000\n";
        let before = (printf_count_here(&line), printf_count_here(none));
        dump_marks(&[range(0x1000), range(start)]);
        let after = (printf_count_here(&line), printf_count_here(none));
        assert_eq!(after, (before.0 + 1, before.1 + 1));

        let pg = PHYS_TO_VM_PAGE(pa).expect("the page");
        let mut want = b"EMIBSD-DUMPMARK\0".to_vec();
        want.extend(start.to_le_bytes());
        assert_eq!(with_page(pg, |b| b[..24] == want[..]), Some(true));
        uvm_pagefree(pg, Owner::None);
    }

    #[test]
    fn a_filled_block_reads_back_and_a_page_is_filled_through_its_window() {
        let _g = crate::vm::pager::tests::setup();
        let mut b = [0u8; 300];
        assert!(fill_and_check(&mut b, 250));
        assert_eq!((b[0], b[5], b[6]), (250, 255, 0));

        let pg = uvm_pagealloc(Owner::None, 0, 0).expect("a page");
        assert_eq!(with_page(pg, |b| (b.fill(7), b.len()).1), Some(PAGE_SIZE));
        assert_eq!(with_page(pg, |b| b[PAGE_SIZE - 1]), Some(7));
        assert_eq!(pg.flags() & PG_BUSY, 0);
        // The host has no physical memory to read, managed page or not.
        assert_eq!(read_phys(vm_page_to_phys(pg)), None);
        uvm_pagefree(pg, Owner::None);
    }
}
/* </TESTS> */

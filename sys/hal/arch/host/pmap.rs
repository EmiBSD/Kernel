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
//! The host double's pmap behind `hal::vm::pmap`: each pmap's mappings in a `BTreeMap`, page by
//! page. Not an OpenBSD file; it must not grow logic (`sys/hal/arch/host/mod.rs`).
//!
//! It keeps the behaviour of `bsd`'s host double (`sys/arch/host/mod.rs`, LZ's), which `bsd`'s
//! host tests were written against: physical pages are numbers, not memory, so zeroing and
//! copying them do nothing and the "direct map" is the identity; mappings have no protection
//! (`PROT_NONE` removes them, as the C does) and nothing is emulated; a user mapping is wired or
//! not, as its last `pmap_enter` or a `pmap_unwire` said, and `wired_count` counts them; a page has no
//! pv chain, so the page-level calls change nothing and report nothing set; boot memory comes
//! from the host allocator, its frames taken out of the provider (`steal`) so the page count
//! adds up. Two test knobs, no logic: [`fail_enters`] makes this thread's next managed
//! `pmap_enter`s fail with `ENOMEM`, as a machine's do under `PMAP_CANFAIL` without a pv entry
//! or a page-table page; [`pages_unmapped`] says which pages a call took out of every pmap,
//! which the host's mappings do not show. `resident_count` is the number of mappings. A pmap's limit is
//! `VM_MAXUSER_ADDRESS`, an EFI pmap's (aarch64 hosts) `1 << EFI_SPACE_BITS` as arm64's.
//! A device mapping (aarch64 hosts) has no memory type, and the device window is a cursor
//! over addresses of its own, as arm64's `vmmap`.

// The host double alone links std outside the tests (rust-kernel.md: the host doubles).
extern crate std;

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::Mutex;
#[cfg(target_arch = "aarch64")]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::vec::Vec;

use super::param::{VM_MAX_KERNEL_ADDRESS, VM_MAXUSER_ADDRESS, VM_MIN_KERNEL_ADDRESS};
use crate::cpu::intr::IPL_VM;
#[cfg(target_arch = "aarch64")]
use crate::dev::mmio::DevCache;
use crate::mem::pool::PR_WAITOK;
use crate::vm::param::round_page;
use crate::vm::pmap::{
    BootstrapParams, PMAP_WIRED, PageMd, PhysPages, Pmap, PmapBackend, PmapStatistics, VmProt,
};
use sysdefs::base::errno::Errno;
use sysdefs::base::param::{PAGE_MASK, PAGE_SIZE};
use sysdefs::base::types::{Paddr, Vaddr, Vsize};
use sysdefs::vm::mman::PROT_NONE;
#[cfg(target_arch = "aarch64")]
use sysdefs::vm::mman::{PROT_READ, PROT_WRITE};

/// arm64's `EFI_SPACE_BITS`: the width of the EFI runtime pmap's address space.
#[cfg(target_arch = "aarch64")]
const EFI_SPACE_BITS: u32 = 48;

/// The bit of a mapping's physical page (page-aligned) that says it is wired.
const WIRED: usize = 1;

/// The host's `struct pmap`: the mappings, virtual page to physical page (with [`WIRED`]), and
/// the limit.
pub(crate) struct PmapMd {
    mappings: Mutex<BTreeMap<usize, usize>>,
    limit: usize,
}

impl PmapMd {
    /// No mapping, the user half's limit.
    pub(crate) const fn new() -> Self {
        Self {
            mappings: Mutex::new(BTreeMap::new()),
            limit: VM_MAXUSER_ADDRESS,
        }
    }

    /// The mappings, a poisoned lock taken over (a test that panicked holding it).
    fn map(&self) -> std::sync::MutexGuard<'_, BTreeMap<usize, usize>> {
        self.mappings
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// The host's pv chain: none.
pub(crate) struct PvHead;

impl PvHead {
    /// No mapping.
    pub(crate) const fn new() -> Self {
        Self
    }
}

std::thread_local! {
    /// The managed entries this thread's next `pmap_enter`s fail ([`fail_enters`]).
    static FAIL_ENTERS: core::cell::Cell<u32> = const { core::cell::Cell::new(0) };
}

/// Makes this thread's next `n` managed `pmap_enter`s fail with `ENOMEM` (`fail_enters(0)`
/// clears it): the host's stand-in for a pv entry or a page-table page that could not be had
/// under `PMAP_CANFAIL`, for the tests of the callers' failure paths.
pub fn fail_enters(n: u32) {
    FAIL_ENTERS.with(|f| f.set(n));
}

/// Whether this `pmap_enter` is one [`fail_enters`] asked to fail (and count it).
fn enter_fails() -> bool {
    FAIL_ENTERS.with(|f| {
        let n = f.get();
        f.set(n.saturating_sub(1));
        n != 0
    })
}

std::thread_local! {
    /// The pages this thread took out of every pmap, while [`pages_unmapped`] watches.
    static UNMAPPED: RefCell<Option<Vec<usize>>> = const { RefCell::new(None) };
}

/// Whether [`pages_unmapped`] was ever called in this process: until then a page that loses its
/// mappings looks at no thread's record (a bench never calls it).
static WATCHED: AtomicBool = AtomicBool::new(false);

/// The pages that `f` takes out of every pmap on this thread (`page_protect(.., PROT_NONE)`),
/// in order, each by the address of its [`PageMd`]. The host has no pv chain, so the mappings
/// stay in their pmaps: this is how a test sees that a machine would have none left.
pub fn pages_unmapped(f: impl FnOnce()) -> Vec<usize> {
    WATCHED.store(true, Ordering::Relaxed);
    let outer = UNMAPPED.replace(Some(Vec::new()));
    f();
    UNMAPPED.replace(outer).unwrap_or_default()
}

/// The kernel pmap.
static KERNEL_PMAP: Pmap = Pmap::kernel_with(PmapMd::new());

/// `pmap_initialized`.
static INITIALIZED: AtomicBool = AtomicBool::new(false);

/// The host's device window: arm64's `vmmap` size, below the kernel crate's test maps
/// (`0xffff_7000_0000_0000`) and its fake buffer arenas (`0xffff_6000_0000_0000`).
#[cfg(target_arch = "aarch64")]
pub(crate) const DEVICE_BASE: usize = 0xffff_5000_0000_0000;
/// Its size.
#[cfg(target_arch = "aarch64")]
pub(crate) const DEVICE_SIZE: usize = 1024 * PAGE_SIZE;
/// Its cursor.
#[cfg(target_arch = "aarch64")]
static DEVICE_NEXT: AtomicUsize = AtomicUsize::new(DEVICE_BASE);

/// The device window as `pmap_bootstrap` leaves it, for the host tests that load fresh kernel
/// memory: the cursor back at the window's start and every kernel mapping inside it removed.
/// A booted kernel's window serves one boot and is never given back; the host tests are
/// thousands of boots in one process, whose mappings of device frames (leaked host blocks,
/// never test memory) would otherwise use the window up for the tests that run last. The
/// caller holds the tests' memory lock, under which every window user maps: no mapping of
/// the window is in use when it is called.
#[cfg(target_arch = "aarch64")]
pub fn device_window_test_reset() {
    Backend::remove_range(
        &KERNEL_PMAP,
        Vaddr::new(DEVICE_BASE),
        Vaddr::new(DEVICE_BASE + DEVICE_SIZE),
    );
    DEVICE_NEXT.store(DEVICE_BASE, Ordering::Relaxed);
}

/// The host double's backend.
pub(crate) struct Backend;

impl Backend {
    /// Writes the pmap's statistics after a change of its map.
    fn account(pmap: &Pmap, map: &BTreeMap<usize, usize>) {
        pmap.stats.resident_count.set(map.len() as i64);
    }

    /// Removes the pages of `[sva, eva)` from `pmap`.
    fn remove_range(pmap: &Pmap, sva: Vaddr, eva: Vaddr) {
        let (from, to) = (sva.trunc_page().as_usize(), eva.as_usize());
        if from >= to {
            return; // what `BTreeMap`'s range refuses with a panic
        }
        let mut map = pmap.md.map();
        // The mappings of the range alone, as a machine's pmap walks its tables: a map of many
        // entries unmapped one by one asked every mapping there was, once for each entry.
        let mut wired = 0;
        for (_, pa) in map.extract_if(from..to, |_, _| true) {
            wired += pa & WIRED;
        }
        let c = &pmap.stats.wired_count;
        c.set(c.get() - wired as i64);
        Self::account(pmap, &map);
    }

    /// Maps the page of `pa` at the page of `va` in `pmap`, `wired` or not.
    fn insert(pmap: &Pmap, va: Vaddr, pa: Paddr, wired: bool) {
        let mut map = pmap.md.map();
        let new = pa.trunc_page().as_usize() | (usize::from(wired) * WIRED);
        let old = map.insert(va.trunc_page().as_usize(), new).unwrap_or(0);
        let c = &pmap.stats.wired_count;
        c.set(c.get() + (new & WIRED) as i64 - (old & WIRED) as i64);
        Self::account(pmap, &map);
    }
}

impl PmapBackend for Backend {
    const HAVE_PMAP_DIRECT: bool = true;
    const PMAP_STEAL_MEMORY: bool = true;
    const PMAP_WC: usize = 0;
    const PMAP_NOCACHE: usize = 0;
    const PMAP_NOMMU: bool = true;
    const POOL_WCHAN: &'static str = "pmappl";
    const POOL_IPL: i32 = IPL_VM;
    const POOL_FLAGS: i32 = PR_WAITOK;

    fn kernel() -> &'static Pmap {
        &KERNEL_PMAP
    }

    fn bootstrap(p: &BootstrapParams) -> (Paddr, Vaddr) {
        (p.first_avail, Vaddr::new(VM_MIN_KERNEL_ADDRESS))
    }

    fn init() {
        INITIALIZED.store(true, Ordering::Relaxed);
    }

    fn initialized() -> bool {
        INITIALIZED.load(Ordering::Relaxed)
    }

    fn va_limit(pmap: &Pmap) -> Vaddr {
        Vaddr::new(pmap.md.limit)
    }

    fn create(_stats: &PmapStatistics, _pages: &'static dyn PhysPages) -> Option<PmapMd> {
        Some(PmapMd::new())
    }

    #[cfg(target_arch = "aarch64")]
    fn create_efi(_stats: &PmapStatistics, _pages: &'static dyn PhysPages) -> Option<PmapMd> {
        Some(PmapMd {
            mappings: Mutex::new(BTreeMap::new()),
            limit: 1 << EFI_SPACE_BITS,
        })
    }

    fn mappings(pmap: &Pmap) -> usize {
        pmap.md.map().len()
    }

    fn destroy(_pmap: &mut Pmap) {}

    /// The host's pmap has no tables: one pause, for the tests of who gives the CPU up.
    fn release(_pmap: &Pmap, pause: fn()) {
        pause();
    }

    fn enter(pmap: &Pmap, va: Vaddr, pa: Paddr, _prot: VmProt, flags: i32) -> Result<(), Errno> {
        if enter_fails() {
            return Err(Errno::ENOMEM);
        }
        Self::insert(pmap, va, pa, flags & PMAP_WIRED != 0);
        Ok(())
    }

    fn remove(pmap: &Pmap, sva: Vaddr, eva: Vaddr) {
        Self::remove_range(pmap, sva, eva);
    }

    /// Mappings have no protection on the host; `PROT_NONE` removes them, as the C does.
    fn protect(pmap: &Pmap, sva: Vaddr, eva: Vaddr, prot: VmProt) {
        if prot == PROT_NONE {
            Self::remove_range(pmap, sva, eva);
        }
    }

    fn extract(pmap: &Pmap, va: Vaddr) -> Option<Paddr> {
        pmap.md
            .map()
            .get(&va.trunc_page().as_usize())
            .map(|pa| Paddr::new((pa & !PAGE_MASK) + (va.as_usize() & PAGE_MASK)))
    }

    fn unwire(pmap: &Pmap, va: Vaddr) {
        if let Some(pa) = pmap.md.map().get_mut(&va.trunc_page().as_usize())
            && *pa & WIRED != 0
        {
            *pa &= !WIRED;
            let c = &pmap.stats.wired_count;
            c.set(c.get() - 1);
        }
    }

    fn kenter(va: Vaddr, pa: Paddr, _prot: VmProt) {
        Self::insert(&KERNEL_PMAP, va, pa, false); // the kernel's are not counted here
    }

    fn kremove(va: Vaddr, len: Vsize) {
        let end = va.as_usize() + len.as_usize();
        Self::remove_range(&KERNEL_PMAP, va, Vaddr::new(end));
    }

    fn load(_pmap: &Pmap) {}

    fn activate(_pmap: &Pmap) {}

    fn deactivate(_pmap: &Pmap) {}

    fn purge(_pmap: &Pmap) {}

    fn proc_iflush(_pmap: &Pmap, _va: Vaddr, _len: Vsize) {}

    /// Mappings have no protection and pages no pv chain on the host: nothing but the record
    /// of [`pages_unmapped`].
    fn page_protect(md: &PageMd, prot: VmProt) {
        // The thread that watches made the store itself: no other's order matters.
        if prot == PROT_NONE && WATCHED.load(Ordering::Relaxed) {
            UNMAPPED.with_borrow_mut(|u| {
                if let Some(u) = u {
                    u.push(core::ptr::from_ref(md).addr());
                }
            });
        }
    }

    /// Nothing is ever modified on the host.
    fn clear_modify(_md: &PageMd) -> bool {
        false
    }

    /// Nothing is ever referenced on the host.
    fn clear_reference(_md: &PageMd) -> bool {
        false
    }

    /// Nothing is ever modified on the host.
    fn is_modified(_md: &PageMd) -> bool {
        false
    }

    /// Nothing is ever referenced on the host.
    fn is_referenced(_md: &PageMd) -> bool {
        false
    }

    /// Page contents are not modelled.
    fn zero_page(_pa: Paddr) {}

    /// Page contents are not modelled.
    fn copy_page(_src: Paddr, _dst: Paddr) {}

    /// Boot memory comes from the host allocator and is never returned; the frames it stands
    /// for leave the page system through the provider, as on a real machine (a missing frame
    /// is the C's "out of memory" panic; the tests load enough).
    fn steal_memory(pages: &'static dyn PhysPages, size: Vsize) -> Vaddr {
        let size = round_page(size.as_usize());
        if size == 0 {
            // No page taken would still hand out an address (the front refuses the sizes
            // that round to none; this keeps the backend's own contract).
            crate::assert::hal_panic(format_args!("pmap_steal_memory: no page"));
        }
        let _ = pages.steal(size / PAGE_SIZE);

        // A page more than asked, so the block can start on a page boundary as a frame does.
        let words = (size + PAGE_SIZE).div_ceil(size_of::<u64>());
        let block: &'static mut [u64] = std::vec![0u64; words].leak();
        let p = block.as_mut_ptr().cast::<u8>();
        let p = p.wrapping_add(p.align_offset(PAGE_SIZE));

        Vaddr::new(p.expose_provenance())
    }

    fn virtual_space() -> (Vaddr, Vaddr) {
        (
            Vaddr::new(VM_MIN_KERNEL_ADDRESS),
            Vaddr::new(VM_MAX_KERNEL_ADDRESS),
        )
    }

    fn stolen_bounds() -> (Vaddr, Vaddr) {
        Self::virtual_space()
    }

    /// The host has no lower half to give to user space.
    fn init_lower_half() {}

    /// The host returns to no user mode.
    fn postinit() {}

    /// The host's page tables never run out.
    fn growkernel(maxkvaddr: Vaddr) -> Vaddr {
        maxkvaddr
    }

    /// The "direct map" is the identity: a frame's address is its number.
    fn direct_map(pa: Paddr) -> Vaddr {
        Vaddr::new(pa.as_usize())
    }

    fn direct_unmap(va: Vaddr) -> Option<Paddr> {
        Some(Paddr::new(va.as_usize()))
    }

    fn flush_cache(_va: Vaddr, _len: Vsize) {}

    /// The host has no `%cr3`.
    #[cfg(target_arch = "x86_64")]
    fn cr3(_pmap: &Pmap) -> u64 {
        0
    }

    /// The host has no memory types: a plain `kenter`.
    #[cfg(target_arch = "aarch64")]
    fn kenter_cache(va: Vaddr, pa: Paddr, prot: VmProt, _cacheable: i32) {
        Self::kenter(va, pa, prot);
    }

    /// No memory types on the host.
    #[cfg(target_arch = "aarch64")]
    fn kenter_device(va: Vaddr, pa: Paddr, _cache: DevCache) {
        Self::kenter(va, pa, PROT_READ | PROT_WRITE);
    }

    /// arm64's `vmmap` window at addresses no other test range uses (a cursor, as arm64's).
    #[cfg(target_arch = "aarch64")]
    fn device_va(len: usize) -> Option<Vaddr> {
        DEVICE_NEXT
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |va| {
                va.checked_add(len)
                    .filter(|&e| e <= DEVICE_BASE + DEVICE_SIZE)
            })
            .ok()
            .map(Vaddr::new)
    }

    #[cfg(target_arch = "aarch64")]
    fn in_device_window(va: Vaddr) -> bool {
        (DEVICE_BASE..DEVICE_BASE + DEVICE_SIZE).contains(&va.as_usize())
    }

    /// The host double has no kernel image among its frames.
    #[cfg(target_arch = "aarch64")]
    fn in_kernel_image(_pa: Paddr) -> bool {
        false
    }

    /// The host emulates nothing.
    #[cfg(target_arch = "aarch64")]
    fn fault_fixup(_pmap: &Pmap, _va: Vaddr, _ftype: VmProt) -> bool {
        false
    }
}
/* </CODE> */

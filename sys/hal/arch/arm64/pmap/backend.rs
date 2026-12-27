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
 * Copyright (c) 2008-2009,2014-2016 Dale Rahn <drahn@dalerahn.com>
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
 * Copyright (c) 2008,2009,2014 Dale Rahn <drahn@dalerahn.com>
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
//! arm64's pmap behind `hal::vm::pmap`: `pmap.c`'s pmaps, pte descriptors, pv lists and mapping
//! functions over the vp tables of `vp.rs`, the ASIDs of `asid.rs` and the TLB and cache
//! operations of `cpufunc.rs`.
//!
//! Upstream: sys/arch/arm64/arm64/pmap.c @ 3ce1f3f79392
//! Upstream: sys/arch/arm64/include/pmap.h @ 3ce1f3f79392
//! LZ: sys/arch/arm64/arm64/pmap.rs@3c62ede68802
//! LZ: sys/arch/arm64/include/pmap.rs@3c62ede68802
//!
//! **Locks** (as the C): a user pmap's `pm_mtx` (`IPL_VM`) is taken before a page's `pv_mtx`
//! (`IPL_VM`); the kernel pmap is never locked (its [`Locked`] witness takes no lock); vp
//! tables and descriptors are allocated under `pm_mtx` (`PR_NOWAIT`), so the page allocator's
//! locks nest inside it; a managed mapping is removed inside its page's `pv_mtx`, taken under
//! `pm_mtx` (the removal rule, `vp.rs`: no walker holding `pv_mtx` ever sees a linked
//! descriptor whose PTE was zeroed); `pmap_page_protect` takes a reference to the pmap under
//! `pv_mtx`, drops it, takes `pm_mtx`, re-takes `pv_mtx` and re-checks; `pmap_asid_mtx`
//! (`IPL_HIGH`) is taken on
//! the context switch's path (`Backend::load`). There is no TLB shootdown IPI: every
//! invalidation is the inner-shareable broadcast `tlbi`, so arm64 registers no `TlbCpus`.
//!
//! ## Deviations
//! - OpenBSD arm64 has no direct map and no `PMAP_STEAL_MEMORY`: boot allocations go through
//!   `pmap_steal_avail` (a bump allocator over `pmap_avail[]`, mapped by `pmap_map_stolen`)
//!   and `uvm_pageboot_alloc` maps page by page with `pmap_kenter_pa`. As in LZ, the boot
//!   loader's higher-half direct map (`locore0.S`'s `DIRECT_BASE`, built after
//!   boot(8)) serves as `__HAVE_PMAP_DIRECT`, boot memory is stolen through the page
//!   provider (`PhysPages::steal`, `uvm_page_physsteal`), and vp tables, descriptor pages and
//!   `pmap_zero_page`/`pmap_copy_page`/the I-cache syncs reach their frames through it,
//!   without the C's per-CPU `zero_page`/`copy_*_page` windows.
//! - The kernel's level-0 table and the level-1 table of the kernel range's slot start as
//!   copies of the boot loader's (`pmap_bootstrap` copies them into fresh vp tables), so the
//!   direct map's tables (another level-0 slot) stay the boot loader's: they have no
//!   descriptor, and `pmap_extract` answers for them through the direct map. The C builds
//!   the kernel tables from scratch (`pmap_setup_avail`) and pre-populates the first GiB;
//!   here the boot's `pmap_growkernel` populates it, so `pmap_maxkvaddr` starts at
//!   `VM_MIN_KERNEL_ADDRESS`, and the memory is loaded into uvm before `pmap_bootstrap`.
//! - The kernel image is mapped as the C's `pmap_map_stolen` maps it (see the redesign), on
//!   both boot paths, with these differences: only the image is mapped so (the C maps every
//!   stolen region; here those are reached through the direct map), from its first page to
//!   the page holding `_end` (the C maps up to `esym`: boot(8)'s symbol table past `_end` is
//!   not mapped, since `ddb` loads no symbols); the padding between two sections is not
//!   mapped (the C maps it read-write); the image's leaves carry no `ATTR_GP` (the C's
//!   kernel pmap guards its text
//!   for branch target identification; this kernel is built without BTI landing pads, which
//!   stable rustc cannot emit); and they have no software descriptor, so `pmap_extract`
//!   answers for the image through its virtual-to-physical offset (`BootstrapParams::image`):
//!   no kernel leaf `kernel_leaf` composes is guarded. The C prints `removing ...` twice
//!   (`pmap_remove_avail`) and `all mapped` after the switch; native prints neither, as LZ
//!   did not: printing them would add boot lines the smokes and dmesg never had, and the
//!   memory `removing` reports is handed to uvm before the bootstrap here.
//! - The direct map (another level-0 slot, the boot loader's tables below hal's copy of its
//!   level-0 entries) gets `ATTR_nG` on its leaves (see the redesign: the boot loaders make
//!   them global) and `Lx_PT_PXN` and `Lx_PT_XN` on those entries, so nothing below them
//!   executes whatever the boot loader's leaves say (a loader's are never checked; `locore0.S`'s
//!   blocks are `ATTR_XN`), and `pmap_init` clears `TCR_EL1.HPD0`/`HPD1` so those table bits
//!   count (both are clear in `locore.rs`'s `tcr` word, which the kernel's entry code builds; the
//!   `TCR_EL1` Limine 12.9.3 wrote, `0xb5003500`, was clear too); the C's
//!   `locore.S` never sets them. The direct map still maps every physical page read-write,
//!   the image's included: the kernel text has a writable alias there, as on amd64, whose
//!   OpenBSD direct map maps the kernel's physical pages too; the C's arm64 has no direct map.
//! - The kernel pmap is four-level (`TCR_EL1.T1SZ` = 16, as both boot paths leave it); the
//!   C's is three-level (a 39-bit kernel), so where the C reaches `pm_vp.l1` directly the walks
//!   go through level 0.
//! - `MAIR_EL1` indices 2, 3 and 4 are programmed by `pmap_bootstrap` around the boot loader's
//!   0 and 1 (`include/pte.rs`, deviations); the C's `locore.S` writes the whole register.
//! - `pmap_init`'s `TTBR0_EL1`/`TCR_EL1` switch is its own function, [`init_lower_half`],
//!   which `uvm_init` calls after the pools; until then `TTBR0_EL1` holds `start.S`'s
//!   identity table, as the C's. Every device is mapped in the kernel half from
//!   `pmap_bootstrap` on, by the kernel map's token, as the C's `pmap_bootstrap_bs_map`: the
//!   serial console since N7.3c and the early frame buffer console since N7.9ac0, when
//!   LZ's lower-half device map went. It also resizes `T0SZ` to
//!   `USER_SPACE_BITS`, as the C's.
//! - `vmmap` is the kernel virtual window below `virtual_avail` that `bus_space`'s
//!   `generic_space_map` takes device mappings from ([`VMMAP`], [`VMMAP_SIZE`]), 1024 pages
//!   where the C keeps one page (`pmap_bootstrap_bs_map`). Since N7.0 only the kernel map's
//!   token hands it out (`KernelMapper::device_va`, a compare-and-swap of the cursor), and the
//!   kernel's `km::map_device` enters the pages (`kenter_device`). Past the window, until the
//!   kernel's virtual range is read for uvm (`stolen_bounds`), `device_va` steals from
//!   `virtual_avail` as the C's `pmap_bootstrap_bs_map` does for `consinit` (N7.9ac4: an
//!   early console frame buffer larger than the window's room maps); the C's steal is open
//!   only around `consinit`, this one until uvm takes the range, and nothing else maps a
//!   device in between.
//! - The tail of `pmap_postinit` (the `pmap_kvp_map` submap reserved for growing the
//!   kernel's tables) is not configured, as in LZ (`pmap_tramp`, the head of
//!   `pmap_postinit`, is: N4.8d, see the redesign);
//!   `pmap_vp_populate`/`__HAVE_PMAP_POPULATE` stays unconfigured (uvm_fault's slice decides,
//!   N3.6): `uvm_fault` never calls it here.
//! - `pmap_proc_iflush` syncs every page through its direct-map alias (the C syncs the user
//!   range directly for the current process, through `zero_page` otherwise), and skips a
//!   frame that is not a managed page (a device page mapped into a traced process): it may lie
//!   outside the direct map, and device memory is not instruction-cached.
//! - `pmap_init_percpu` gives the pteds' pool its per-CPU caches; the vp tables' pool, the C's
//!   other one there, does not exist here (the tables come from the page provider).
//! - `pmap_copy_page`'s `splbio` (the buffer flipper's interrupt-context use) is not needed:
//!   the copy maps nothing.
//! - `pmap_remove` and `pmap_protect` step over an absent level-1 or level-2 table (and a
//!   level-0 one) to the next entry's first address (OPENBSD_BUGS, row 1005); the C
//!   looks up every page of the range, 134 million of an unmapped 512 GB, under `pm_mtx`. Both
//!   end at once in a user pmap that holds no descriptor; a level-3 table stays until the
//!   pmap's last drop, as in the C, so one that was used once still costs its 512 entries:
//!   `uvm`'s calls are of a gibibyte at most, 512 of those tables (`pmap_pieces` of
//!   `kernel::vm::map`).
//! - The last drop of a user pmap frees its tables without a look at the level-3 slots: the
//!   C reads the 512 of each for descriptors to free, and here there is none, since the drop
//!   panics while `mapped`, their count, is not 0.
//! - Stricter than OpenBSD's arm64, whose kernel leaves may execute (`ap_bits_kern[PROT_EXEC]`
//!   carries no `ATTR_PXN`, `pmap.c`) and whose tables carry no `PXNTable`, though nothing
//!   asks a kernel page to: the kernel pmap refuses `PROT_EXEC` (`pmap_enter`,
//!   `pmap_kenter_pa` and `pmap_kenter_cache` panic), and the table descriptors
//!   `pmap_growkernel` makes for the managed range (`vmmap` and `kernel_map`, the level-1
//!   slots [`kernel_map_slot`] names) carry `Lx_PT_PXN`, so nothing below them executes at
//!   EL1 whatever a leaf says: amd64's posture, whose directories carry `pg_nx`. The image's
//!   tables (`pmap_map_stolen`'s, under the image's own level-1 entry, never set by
//!   `pmap_growkernel`), the direct map's (another level-0 slot) and the EFI runtime pmap's
//!   (its own root) are not touched; the only executable kernel memory is the image's text.
//!   A table `pmap_vp_enter` would hang for the kernel pmap beyond `pmap_growkernel`'s reach
//!   (uvm never asks) has no `Lx_PT_PXN`, but its leaves are refused `PROT_EXEC` all the
//!   same.
//! - `pmap_fault_fixup` holds the page's `pv_mtx` from its test of the mapping to the store of
//!   the PTE; the C holds `pm_mtx` alone, and gives back a write access that
//!   `pmap_page_protect` takes away on another CPU meanwhile (OPENBSD_BUGS row 1052).
//! - `pmap_enter` of a mapping that is there already, the same page with the same protection
//!   and cache, moves its wired bit and the count to what `PMAP_WIRED` asks, as amd64's does;
//!   the C returns with both as they were (OPENBSD_BUGS row 1054).
//!
//! ## Redesign
//! - The pointer authentication keys (LZ enabled the feature and set no key): the C's
//!   `pm_ap{ia,da,ib,db,ga}key` are the generic `Pmap`'s ten words (`hal::vm::pmap`).
//!   `pmap_setpauthkeys` ([`pmap_setpauthkeys`]) is `Backend::load`'s at the C's place, for
//!   every pmap but the kernel's. Which registers it writes is a byte per CPU ([`PAUTH`]) that
//!   `cpu_init` settles on that CPU ([`pauth_claim`]) from the kernel's wishes and the CPU's own
//!   identification registers, where the C tests the boot CPU's views at every switch: a
//!   CPU without the registers is never asked to write them, and a machine without the feature
//!   pays one load and one branch. `setregs` loads the keys it has just stored
//!   ([`setpauthkeys_current`]); the last drop wipes them, which the C does not.
//! - N4.8d: `pmap_tramp` ([`PMAP_TRAMP`]) is built as the C's: its root stolen with the
//!   kernel's ([`pmap_steal_roots`], the hardware pages [`TRAMP_ROOT_OFFSET`] apart, where the
//!   C's `2 * PAGE_SIZE` is a hardware and a software page each), configured by the
//!   bootstrap, refused by `pmap_setttb`, and filled by [`postinit`] (the head of
//!   `pmap_postinit`, from `cpu_startup`), which then walks its tables and panics unless they
//!   map the trampoline's pages and nothing else ([`pmap_tramp_check`]): the isolation is
//!   proven at every boot, before user code runs under it. The isolation also needs every
//!   kernel mapping to be non-global, as the C's are (`pmap_pte_update`'s `ATTR_nG`, which
//!   is why its trampoline needs no `tlbi`): a global TLB entry matches every ASID, so one the
//!   kernel cached would survive the switch to `pmap_tramp` and stay within reach of a
//!   speculative load from EL0. The C has no direct map and builds every kernel leaf itself;
//!   here the boot loader's direct map and kernel-half leaves are global (`start.S`'s and
//!   `direct_extend`'s blocks), so the bootstrap sets `ATTR_nG` on every
//!   block and page its root reaches ([`pmap_kernel_nonglobal`], before the switch's
//!   `tlbi vmalle1is`), the leaves the pmap makes carry it already (`pmap_pte_update`,
//!   `kernel_leaf`), and `postinit` walks the kernel's tables again and panics on a global
//!   one ([`pmap_kernel_nonglobal_check`]). The same two passes give every such leaf
//!   `ATTR_UXN` and prove it (LZ's df8508cf1682: no adopted kernel mapping executable at EL0,
//!   which FEAT_PAN3 turns into a fault on every privileged read). The cost is the C's:
//!   kernel TLB entries are tagged with the running pair's ASID, refilled after a switch to
//!   another ASID. The C's walk-free `memset` of the root is the steal's zeroing; it extracts
//!   the first page's address once and adds
//!   `PAGE_SIZE`, here each page's address is extracted.
//! - `struct pmap` is `hal::vm::pmap::Pmap` around [`PmapMd`]: `pm_mtx` as a `Mutexed<()>` whose
//!   guard is the [`Locked`] witness of every walk of a user pmap's descriptors, the root
//!   table (`pm_vp`: its two pages), `have_4_level_pt`, `pm_privileged`, `pm_pt0pa`,
//!   `pm_asid`, `pm_active`, `pm_guarded` as atomics, and the limit (`VM_MAXUSER_ADDRESS`, or
//!   the EFI pmap's `1 << EFI_SPACE_BITS`). `pm_refs` is the pool handle's count
//!   (`PmapRef`); the descriptors in user slots are counted ([`PmapMd`]'s `mapped`) for the
//!   last drop's check.
//! - `struct vm_page_md` is `hal::vm::pmap::PageMd`: the pv list (`vp.rs`'s `PvHead`, a pv link
//!   under `pv_mtx`) and the `PG_PMAP_MOD`/`REF`/`EXE` bits the C keeps in `pg_flags`.
//! - A user mapping's `struct pte_desc` is a `SharedBox<PteDesc>` of the pool `"pted"`, owned
//!   by its level-3 slot; the kernel's come from pages of descriptors (`pmap_kpted_alloc`).
//!   Its pmap is a pointer dereferenced in one place ([`pted_pmap`]): a pmap with a mapping is
//!   alive, since `hal::vm::pmap`'s last drop panics while one is left; who must hold the pmap
//!   after dropping `pv_mtx` (`pmap_page_protect`) rebuilds a counted handle
//!   ([`pmap_reference_pted`], `PoolArc::from_value`), dropped once both locks are released.
//! - `pmap_setttb`'s body is `Backend::load` (the ASID generation check, the empty table,
//!   `cpu_setttb`, `ci_curpm`), which the context switch calls with the pmap of the thread's
//!   slot (`switch.rs`, N9.10); `ci_flush_bp` is the kernel's to call after it.
//!   `pmap_activate`'s and `pmap_deactivate`'s process halves are the caller's; `efi_enter`'s and `efi_leave`'s register switches are `efi_enter` and
//!   `efi_leave_current`, for `hal::cpu::efi`'s transaction (N7.2b2a).
//! - `pmap_destroy` + `pmap_release` are the last handle's drop: the ASIDs freed (their TLB
//!   entries dropped on every CPU) before the tables go back to the provider, where the C
//!   frees the tables to its pool first. `PmapRef::destroy`, the address space's, pauses for
//!   the scheduler between two tables (OPENBSD_BUGS row 1093).
//! - `pmap_steal_memory`, `pmap_kvp_alloc` and `pmap_kpted_alloc` take their frames from the
//!   page provider (`steal` before the page system is up, `alloc_ptp` after), where LZ called
//!   `uvm_page_physsteal`/`uvm_pglistalloc`.
//! - The image by section and the switch (N3.1 commit 8; LZ kept the boot loader's tables
//!   below its level-1 copy, so under boot(8)/efiboot the image ran on `locore0.S`'s 32
//!   level-2 blocks over the whole 64 MB block, read-write and executable at EL1, the block's
//!   tail past the image, uvm's memory, aliased there too): [`pmap_map_stolen`] maps the image
//!   in tables of its own, stolen frames through the direct map, as the C's maps it with
//!   `pmap_kenter_cache`: the text (`__text_start` to `_etext`) read-only and executable at
//!   EL1, the read-only data (`__rodata_start` to `_erodata`) read-only, the data and BSS
//!   (`__data_start` to `_end`) read-write, every leaf `ATTR_UXN` and the last two
//!   `ATTR_PXN`, nothing after the image (`layout.rs`'s `image_page_prot`, the bounds checked
//!   by `image_layout_ok`); their level-2 table replaces the boot loader's entry for the
//!   image's gigabyte in the level-1 copy, whatever the boot loader built there
//!   (`locore0.S`'s blocks). [`switch_mmu_kernel_table`] then loads the copy into
//!   `TTBR1_EL1` as the C's `switch_mmu_kernel_table(pt1pa)` does: at the switch routine's
//!   physical address, through a four-page identity table in `TTBR0_EL1` that maps that page
//!   alone, so no instruction runs through `TTBR1_EL1` while the kernel's live entries change
//!   size and attributes (break-before-make); `TTBR0_EL1` and its `TCR_EL1` fields go back
//!   as they were after it. The identity table stays (since N7.2c c1 no application
//!   processor switches through it: each comes up on the kernel's tables with `start_mmu` on
//!   `start.S`'s identity map, `pagetable_l0_ttbr0`), as do `start.S`'s own tables, which
//!   nothing walks any more: `start.S`'s `pagetable` pages in the kernel's
//!   `.data` (the direct map's level-1 table among them, still in use; with Limine, removed
//!   by decision 57, they had been bootloader-reclaimable pages). N3.1 8b: the
//!   switch builds its `TTBR1_EL1` value itself (the kernel root, ASID 0, `CnP` clear) and
//!   refuses a CPU already on the kernel's tables with another value, so no caller can load
//!   the kernel's tables under a user pmap's ASID.

use core::ops::Range;
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, AtomicU64, AtomicUsize, Ordering};

use super::super::exception::trampoline_range;
use super::super::include::pte::{
    ATTR_AF, ATTR_GP, ATTR_PXN, ATTR_UXN, ATTR_nG, L2_SIZE, L3_P, Lx_PT_PXN, Lx_PT_XN,
    Lx_TYPE_MASK, Lx_TYPE_PT, Lx_TYPE_S, MAIR_CI, MAIR_DEV_NGNRNE, MAIR_WT, PTE_ATTR_CI,
    PTE_ATTR_DEV_NGNRE, PTE_ATTR_DEV_NGNRNE, PTE_ATTR_WB, PTE_ATTR_WT, PTE_RPGN, SH_INNER, attr_ap,
    attr_idx, attr_sh, mair_attr,
};
use super::super::include::vmparam::{
    USER_SPACE_BITS, VM_MAX_KERNEL_ADDRESS, VM_MAXUSER_ADDRESS, VM_MIN_KERNEL_ADDRESS,
};
use super::asid::{self, pmap_allocate_asid, pmap_free_asid};
use super::cpufunc::{
    SWITCH_ROUTINE_LEN, cpu_dcache_wbinv_range, cpu_icache_sync_range, cpu_idcache_wbinv_range,
    cpu_setttb, cpu_tlb_flush, cpu_tlb_flush_all_asid, cpu_tlb_flush_asid, cpu_tlb_flush_asid_all,
    cpu_ttbr1, switch_routine_va, ttbr0_empty,
};
use super::layout::{
    AP_BITS_KERN, ASID_USER, EFI_SPACE_BITS, PA_LIMIT, PG_PMAP_EXE, PMAP_ASID_MASK,
    PMAP_CACHE_BITS, PMAP_CACHE_CI, PMAP_CACHE_DEV_NGNRE, PMAP_CACHE_DEV_NGNRNE, PMAP_CACHE_WB,
    PMAP_CACHE_WT, PMAP_NOCACHE, PMAP_PA_MASK, PMAP_WC, PROT_MASK, PTED_VA_MANAGED_M,
    PTED_VA_WIRED_M, T1SZ_4LEVEL, TCR_A1, TCR_HPD, TCR_IDENTITY_TTBR0, TCR_T0SZ_MASK,
    TCR_TTBR0_FIELDS, TRAMP_ROOT_OFFSET, TTBR_BADDR_MASK, VP_IDX2_CNT, VP_IDX3_CNT, cache_of_pa,
    cache_valid, image_layout_ok, image_page_prot, image_ptps, kernel_leaf, kernel_map_slot,
    tcr_t1sz, tlbi_asid, tlbi_page, vp_idx,
};
use sysdefs::base::errno::Errno;
use sysdefs::base::param::{PAGE_MASK, PAGE_SHIFT, PAGE_SIZE};
use sysdefs::base::types::{Paddr, Vaddr, Vsize};
use sysdefs::vm::mman::{PROT_EXEC, PROT_NONE, PROT_READ, PROT_WRITE};
// pmap_postinit's.
use super::layout::{VP_ENTRIES, VP_IDX0_POS, VP_IDX1_POS, VP_IDX2_POS, VP_IDX3_POS};
use super::vp::{
    self, L3, Link, Locked, PTEDS_PER_PAGE, PteDesc, PvHead, PvKind, Table, copy_frame, direct_map,
    direct_unmap, pted_page, pv_insert, pv_unlink, set_direct_map, words, zero_frame,
};
use crate::assert::{hal_panic, kassert};
use crate::cpu::intr::{IPL_NONE, IPL_VM, splraise};
use crate::cpu::{IntrGuard, MAXCPUS, cpu_number, intr_disable};
use crate::dev::mmio::DevCache;
use crate::mem::pool::{BoxPool, PR_NOWAIT, PoolArc};
use crate::sync::mutex::{Mutexed, MutexedGuard};
use crate::vm::param::{atop, round_page, trunc_page};
use crate::vm::pmap::{
    BootstrapParams, KernelImage, PG_PMAP_MOD, PG_PMAP_REF, PMAP_CANFAIL, PMAP_WIRED, PageMd,
    PhysPages, Pmap, PmapBackend, PmapCounter, PmapRef, PmapStatistics, VmProt,
};

/// The size of the `vmmap` window (see the deviations): large enough for the devices, wholly
/// below `virtual_avail`, out of `kernel_map`'s way.
pub const VMMAP_SIZE: usize = 1024 * PAGE_SIZE;

/// `ap_bits_user[]`: the access bits of a user mapping, by `PROT_*`.
const AP_BITS_USER: [u64; 8] = [
    0,                                          // PROT_NONE
    ATTR_PXN | ATTR_UXN | ATTR_AF | attr_ap(3), // PROT_READ
    ATTR_PXN | ATTR_UXN | ATTR_AF | attr_ap(1), // PROT_WRITE
    ATTR_PXN | ATTR_UXN | ATTR_AF | attr_ap(1), // PROT_WRITE|PROT_READ
    ATTR_PXN | ATTR_AF | attr_ap(2),            // PROT_EXEC
    ATTR_PXN | ATTR_AF | attr_ap(3),            // PROT_EXEC|PROT_READ
    ATTR_PXN | ATTR_AF | attr_ap(1),            // PROT_EXEC|PROT_WRITE
    ATTR_PXN | ATTR_AF | attr_ap(1),            // PROT_EXEC|PROT_WRITE|PROT_READ
];

/// The upper half's first address (`T1SZ` 16, four levels): the sign bits of every kernel
/// address, where `pmap_tramp_walk` starts.
const KERNEL_VA_TOP: usize = !((1 << 48) - 1);

/// The `MAIR_EL1` fields `pmap_bootstrap` writes (indices 2, 3, 4) and what it keeps.
const MAIR_SET: u64 = mair_attr(MAIR_DEV_NGNRNE, 2) | mair_attr(MAIR_CI, 3) | mair_attr(MAIR_WT, 4);
/// The `MAIR_EL1` fields of the boot loader that stay (indices 0, 1, 5, 6, 7).
const MAIR_KEEP: u64 = !(mair_attr(0xff, 2) | mair_attr(0xff, 3) | mair_attr(0xff, 4));

/// [`PAUTH`]: this CPU has the four address keys (`APIA`, `APDA`, `APIB`, `APDB`), enabled.
const PAUTH_ADDR: u8 = 1 << 0;
/// [`PAUTH`]: this CPU has the generic key (`APGA`, `PACGA`'s).
const PAUTH_GENERIC: u8 = 1 << 1;

/// The machine part of `struct pmap`.
///
/// Invariant: the root (both pages) is set before the pmap is shared (`pmap_bootstrap` for
/// the kernel pmap, `create`/`create_efi` for a user one) and stays until the pmap is freed;
/// `pt0pa` is the root's hardware page or the kernel's empty table.
pub(crate) struct PmapMd {
    /// `pm_mtx`: a user pmap's tables, descriptors and statistics; the kernel pmap never
    /// takes it (`vp::Locked::of` alone takes it).
    pub(super) mtx: Mutexed<()>,
    /// `pm_vp`'s hardware page (the top table, level 0 or 1).
    root_hw: AtomicU64,
    /// `pm_vp`'s software page.
    root_sw: AtomicU64,
    /// `have_4_level_pt`.
    four_level: AtomicBool,
    /// `pm_privileged`: the kernel's access bits (`ap_bits_kern`).
    privileged: AtomicBool,
    /// Made by `create_efi`: the EFI runtime pmap, loaded only by `efi_enter`.
    efi: bool,
    /// `pm_pt0pa`: the table `TTBR0_EL1` gets.
    pt0pa: AtomicU64,
    /// `pm_asid`: the ASID pair's even member and its generation.
    asid: AtomicU64,
    /// `pm_active`: the threads using it.
    active: AtomicI32,
    /// `pm_guarded`: `ATTR_GP` on executable pages (BTI), or 0.
    guarded: AtomicU64,
    /// The first address the pmap may not map.
    limit: usize,
    /// The descriptors in a user pmap's slots (`Backend::mappings`).
    mapped: AtomicUsize,
}

impl PmapMd {
    /// The kernel pmap's part before the bootstrap.
    pub(crate) const fn new() -> Self {
        Self::with(0, 0, true, true, false, usize::MAX)
    }

    /// A pmap's part over the root `(hw, sw)`.
    const fn with(
        hw: u64,
        sw: u64,
        four_level: bool,
        privileged: bool,
        efi: bool,
        limit: usize,
    ) -> Self {
        Self {
            mtx: Mutexed::new(IPL_VM, ()),
            root_hw: AtomicU64::new(hw),
            root_sw: AtomicU64::new(sw),
            four_level: AtomicBool::new(four_level),
            privileged: AtomicBool::new(privileged),
            efi,
            pt0pa: AtomicU64::new(hw),
            asid: AtomicU64::new(0),
            active: AtomicI32::new(0),
            guarded: AtomicU64::new(0),
            limit,
            mapped: AtomicUsize::new(0),
        }
    }

    /// `pm_vp`: the root table, `None` before the bootstrap (the kernel's) or after the
    /// release.
    pub(super) fn root(&self) -> Option<Table> {
        let hw = self.root_hw.load(Ordering::Acquire);
        let sw = self.root_sw.load(Ordering::Acquire);
        (hw != 0 && sw != 0).then(|| Table {
            hw: Paddr::new(hw as usize),
            sw: Paddr::new(sw as usize),
        })
    }

    /// `have_4_level_pt`.
    pub(super) fn four_level(&self) -> bool {
        self.four_level.load(Ordering::Relaxed)
    }

    /// `pm_pt0pa`.
    pub(super) fn pt0pa(&self) -> u64 {
        self.pt0pa.load(Ordering::Acquire)
    }

    /// `pm_asid`.
    pub(super) fn asid(&self) -> u64 {
        self.asid.load(Ordering::Acquire)
    }

    /// Sets `pm_asid` (under `pmap_asid_mtx`).
    pub(super) fn set_asid(&self, asid: u64) {
        self.asid.store(asid, Ordering::Release);
    }
}

/// What `pmap_growkernel` keeps between calls, under its own lock (the C's `splvm` and the
/// statics of `pmap_kpted_alloc`).
struct Grow {
    /// `pmap_maxkvaddr`: how far the kernel's vp tables and descriptors reach.
    maxkvaddr: usize,
    /// The page `pmap_kpted_alloc` carves (`pted`)...
    kpted: Paddr,
    /// ...and how many descriptors are left in it (`npted`).
    npted: usize,
}

/// `kernel_pmap_`: the kernel's pmap.
static KERNEL_PMAP: Pmap = Pmap::kernel_with(PmapMd::new());
/// `pmap_tramp`: the upper half user code runs under (see the redesign), the trampoline's
/// pages at their kernel addresses and nothing else. Its root lies [`TRAMP_ROOT_OFFSET`]
/// above the kernel's ([`pmap_steal_roots`]), which is how `trampoline.S` reaches it; never
/// loaded by `pmap_setttb` (`Backend::load` refuses it) and filled once, by [`postinit`].
static PMAP_TRAMP: Pmap = Pmap::kernel_with(PmapMd::new());
/// `pmap_pted_pool`: the pool of user mappings' descriptors.
static PMAP_PTED_POOL: BoxPool<PteDesc> = BoxPool::new();
/// `pmap_initialized`.
static PMAP_INITIALIZED: AtomicBool = AtomicBool::new(false);
/// `virtual_avail`: the first free kernel virtual address.
static VIRTUAL_AVAIL: AtomicUsize = AtomicUsize::new(0);
/// `pmap_virtual_space_called`: prevent further KVA stealing.
static PMAP_VIRTUAL_SPACE_CALLED: AtomicBool = AtomicBool::new(false);
/// Whether the free kernel virtual range was read for uvm ([`stolen_bounds`]): from then on
/// `device_va` steals nothing from `virtual_avail` (the C's `pmap_bootstrap_bs_map` is the
/// bus's map only around `consinit`).
static VIRTUAL_AVAIL_HANDED: AtomicBool = AtomicBool::new(false);
/// The kernel image's first virtual address, its end, its physical-minus-virtual offset and
/// the end of its text (`BootstrapParams::image`, see the deviations).
static IMAGE: [AtomicUsize; 4] = [const { AtomicUsize::new(0) }; 4];
/// `mappings_allocated`: vp tables allocated for the kernel.
static MAPPINGS_ALLOCATED: AtomicUsize = AtomicUsize::new(0);
/// `pted_allocated`: pages of descriptors allocated for the kernel.
static PTED_ALLOCATED: AtomicUsize = AtomicUsize::new(0);
/// `pmap_growkernel`'s state.
static GROW: Mutexed<Grow> = Mutexed::new(
    IPL_VM,
    Grow {
        maxkvaddr: VM_MIN_KERNEL_ADDRESS,
        kpted: Paddr::new(0),
        npted: 0,
    },
);
/// `vmmap` (see the deviations): the next free address of the device window, handed out by
/// `device_va` alone.
pub(crate) static VMMAP: AtomicUsize = AtomicUsize::new(0);
/// The identity table [`switch_mmu_kernel_table`] runs from (its `TTBR0_EL1` value), built
/// once by the bootstrap; 0 before.
static SWITCH_IDENTITY: AtomicU64 = AtomicU64::new(0);
/// The physical address of the switch routine (`cpufunc.rs`'s `hal_switch_mmu_kernel`), the
/// one page the identity table maps; 0 before the bootstrap.
static SWITCH_ROUTINE_PA: AtomicU64 = AtomicU64::new(0);
/// The pointer authentication keys each CPU loads ([`PAUTH_ADDR`], [`PAUTH_GENERIC`]), by its
/// number: 0 until its `cpu_init` ([`pauth_claim`]), its one writer. `Relaxed`: a CPU reads
/// what it wrote itself.
static PAUTH: [AtomicU8; MAXCPUS] = [const { AtomicU8::new(0) }; MAXCPUS];

/// arm64's pmap backend.
pub(crate) struct Backend;

/// `+= delta` on a statistics counter (the C's `++`/`--` on a `long`).
fn add(c: &PmapCounter, delta: i64) {
    c.set(c.get() + delta);
}

/// `ttlb_flush`: drops the TLB entries of one page of `pm` on every CPU; nothing while no
/// thread uses `pm`.
fn ttlb_flush(pm: &Pmap, va: usize) {
    if pm.md.active.load(Ordering::Relaxed) == 0 {
        return;
    }
    let resva = tlbi_page(va);
    if pm.is_kernel() {
        cpu_tlb_flush_all_asid(resva);
    } else {
        let asid = pm.md.asid();
        cpu_tlb_flush_asid(resva | tlbi_asid(asid));
        cpu_tlb_flush_asid(resva | tlbi_asid(asid | ASID_USER));
    }
}

/// `pmap_lock`: takes a user pmap's `pm_mtx`; the kernel pmap has no lock.
fn pmap_lock(pm: &Pmap) -> Locked<'_> {
    Locked::of(pm)
}

/// `pmap_vp_lookup`: the level-3 position of `va` in `pm`, `None` where a table is missing.
/// This is used for `pmap_kernel()` mappings, they are not to be removed from the vp table
/// because they were statically initialized at the initial pmap initialization.
fn pmap_vp_lookup(pm: &Pmap, va: usize) -> Option<L3> {
    vp::lookup(pm, va)
}

/// The pmap of a filled descriptor.
fn pted_pmap(pted: &PteDesc) -> &Pmap {
    let p = pted.pmap.load(Ordering::Acquire);
    if p.is_null() {
        hal_panic(format_args!("pmap: a pted without a pmap"));
    }
    // SAFETY: `pmap_fill_pte` stored the address of the pmap whose slot holds the descriptor
    // (from a `&Pmap`: the kernel's static, or a user pmap's value in its pool item, which
    // never moves), and the descriptor is reached under a witness that keeps it alive (its
    // slot under that pmap's lock, or its pv list under the page's `pv_mtx`). A pmap with a
    // descriptor is not freed: a user one's last handle's drop panics while `mapped` (its
    // occupied slots) is not 0, leaving its pool item in place, and the kernel's is a static.
    // The reference borrows the descriptor, so the pmap outlives it; it is shared, and every
    // field the backend reads through it is atomic or behind its lock.
    unsafe { &*p }
}

/// `pmap_reference(pted->pted_pmap)`: a counted handle to the pmap of a linked descriptor,
/// taken under the page's `pv_mtx` (`pmap_page_protect`, before it drops the lock); the
/// kernel pmap's is its static arm.
fn pmap_reference_pted(pted: &PteDesc) -> PmapRef {
    let p = pted.pmap.load(Ordering::Acquire);
    if ptr::eq(p, &raw const KERNEL_PMAP) {
        return PmapRef::Kernel;
    }
    let Some(p) = NonNull::new(p) else {
        hal_panic(format_args!("pmap: a linked pted without a pmap"));
    };
    // SAFETY: `p` is the address of a user pmap's value inside its item of `hal::vm::pmap`'s pool
    // (`pmap_fill_pte` stored `ptr::from_ref` of the `&Pmap` a `PmapRef` derefs to, and every
    // pmap but the kernel's is one `create`/`create_efi` put in that pool). The descriptor is
    // linked and the caller holds the page's `pv_mtx`, so the mapping exists: every removal
    // unlinks it under this lock first. A user pmap with a mapping has a handle (its last drop
    // panics while one is left, `hal::vm::pmap`'s `Drop for Pmap`, and the panic leaves the item
    // in place), so the count is at least 1 for the whole call.
    PmapRef::User(unsafe { PoolArc::from_value(p) })
}

/// `PTED_MANAGED(pted)`.
fn pted_managed(pted: &PteDesc) -> bool {
    pted.va.load(Ordering::Relaxed) & PTED_VA_MANAGED_M as usize != 0
}

/// `PTED_VA_WIRED_M` of the descriptor `pted` of `pm`, and `pm_stats.wired_count` with it: the
/// one place that changes either on a mapping that is there, under `pm_mtx`.
fn pmap_set_wired(pm: &Pmap, pted: &PteDesc, wired: bool) {
    if pted_wired(pted) == wired {
        return;
    }
    let bit = PTED_VA_WIRED_M as usize;
    if wired {
        pted.va.fetch_or(bit, Ordering::Relaxed);
        add(&pm.stats.wired_count, 1);
    } else {
        pted.va.fetch_and(!bit, Ordering::Relaxed);
        add(&pm.stats.wired_count, -1);
    }
}

/// `PTED_WIRED(pted)`.
fn pted_wired(pted: &PteDesc) -> bool {
    pted.va.load(Ordering::Relaxed) & PTED_VA_WIRED_M as usize != 0
}

/// `PTED_VALID(pted)`.
fn pted_valid(pted: &PteDesc) -> bool {
    pted.pte.load(Ordering::Relaxed) != 0
}

/// The page-aligned virtual address of a descriptor.
fn pted_va(pted: &PteDesc) -> usize {
    pted.va.load(Ordering::Relaxed) & !PAGE_MASK
}

/// Two zeroed frames for a vp table: stolen while the page system is not up and the virtual
/// space was not handed to uvm, else from the provider (`pmap_kvp_alloc`, `pool_get(&pmap_vp_pool,
/// PR_NOWAIT | PR_ZERO)`). `None` when a frame is not there now.
fn pmap_kvp_alloc(pages: &dyn PhysPages) -> Option<Table> {
    let steal = !pages.page_init_done() && !PMAP_VIRTUAL_SPACE_CALLED.load(Ordering::Relaxed);
    let frame = || -> Option<Paddr> {
        if steal {
            let Some(pa) = pages.steal(1) else {
                hal_panic(format_args!("pmap_kvp_alloc: out of memory"));
            };
            zero_frame(pa);
            Some(pa)
        } else {
            pages.alloc_ptp()
        }
    };
    let hw = frame()?;
    let Some(sw) = frame() else {
        if !steal {
            pages.free_ptp(hw);
        }
        return None;
    };
    MAPPINGS_ALLOCATED.fetch_add(1, Ordering::Relaxed);
    Some(Table { hw, sw })
}

/// The descriptor's contiguous hint (Arm ARM, bit 52; the C's `pte.h` at the pin does not name
/// it, since nothing there sets it): [`pmap_kernel_nonglobal`] refuses it.
const ATTR_CONTIGUOUS: u64 = 1 << 52;

/// Every valid block and page descriptor reachable from the hardware table at `table` (a
/// table of `level`, 0 for a root) given to `leaf` with its value; table descriptors are
/// followed, whoever made the tables (the boot loader's, through the direct map, or ours).
fn walk_kernel_leaves(table: Paddr, level: usize, leaf: &mut impl FnMut(&'static AtomicU64, u64)) {
    for e in words(table) {
        let d = e.load(Ordering::Acquire);
        if d & Lx_TYPE_S == 0 {
            continue;
        }
        if level < 3 && d & Lx_TYPE_MASK == Lx_TYPE_PT {
            walk_kernel_leaves(Paddr::new((d & PTE_RPGN) as usize), level + 1, leaf);
        } else {
            leaf(e, d);
        }
    }
}

/// `pmap_bootstrap`'s half of the C's rule that every mapping is non-global (`pmap_pte_update`'s
/// `ATTR_nG`, see the redesign): `ATTR_nG` set on every block and page the kernel's root
/// reaches, the boot loader's direct map and kernel-half leaves included (`start.S`'s and
/// `direct_extend`'s blocks), before `switch_mmu_kernel_table`, whose
/// `tlbi vmalle1is` drops the global entries cached so far. Only the TLB tagging changes
/// (nG is one of the bits a live entry may change without break-before-make), so the
/// mappings the kernel runs on stay as they were. That holds only with the contiguous hint
/// clear (Linux's `pgattr_change_is_safe` refuses a live change under `PTE_CONT`: a run half
/// converted is a misprogramming the Arm ARM leaves undefined), so a leaf with
/// [`ATTR_CONTIGUOUS`] set panics instead: no table of this tree sets it, and a boot loader's
/// that did would be caught here, before the switch.
///
/// The same pass sets `ATTR_UXN` on every one of them (LZ's df8508cf1682, the C's rule:
/// `ap_bits_kern` and `locore0.S` give every kernel mapping `ATTR_UXN`): no kernel mapping is
/// executable at EL0. A boot loader's leaf without it (AP 00 with UXN clear, as Limine's
/// direct map blocks were) is execute-only at EL0, and on a processor with FEAT_PAN3
/// (`SCTLR_EL1.EPAN`, set by `cpu_init` as the C does) every privileged read of such a page
/// faults. The direct map's table entries already take execution away below them (see the
/// deviations); the leaf's own bit makes the rule hold whatever a table says, and it is a
/// permission taken away, another change a live entry may take without break-before-make.
fn pmap_kernel_nonglobal(root: Paddr) {
    walk_kernel_leaves(root, 0, &mut |e, d| {
        if d & ATTR_CONTIGUOUS != 0 {
            hal_panic(format_args!(
                "pmap_bootstrap: the contiguous kernel mapping {d:#x} at {:p}",
                ptr::from_ref(e)
            ));
        }
        if d & (ATTR_nG | ATTR_UXN) != (ATTR_nG | ATTR_UXN) {
            e.store(d | ATTR_nG | ATTR_UXN, Ordering::Release);
        }
    });
}

/// The boot-time proof of [`pmap_kernel_nonglobal`]'s rules: panics on a block or page of the
/// kernel's tables without `ATTR_nG`, which would match every ASID and so stay in the TLB
/// while user code runs under `pmap_tramp`, and on one without `ATTR_UXN`, which would be
/// executable at EL0 (and unreadable by the kernel under FEAT_PAN3). One form has no
/// `ATTR_UXN` and is no such mapping: the kernel pmap's `PROT_NONE` descriptor, which
/// `pmap_pte_update` stores valid with `ATTR_GP` alone, as the C does (pmap.c:1819-1823,
/// `pm_guarded` joined before the test for zero). It has no access flag, so every access to
/// it, a fetch included, takes an access flag fault before any permission is looked at (the
/// hardware never sets the flag here: `TCR_EL1.HA` is not used).
fn pmap_kernel_nonglobal_check(root: Paddr) {
    walk_kernel_leaves(root, 0, &mut |e, d| {
        if d & ATTR_nG == 0 {
            hal_panic(format_args!(
                "pmap_postinit: the global kernel mapping {d:#x} at {:p}",
                ptr::from_ref(e)
            ));
        }
        if d & ATTR_UXN == 0 && d & ATTR_AF != 0 {
            hal_panic(format_args!(
                "pmap_postinit: the kernel mapping {d:#x} at {:p} is executable at EL0",
                ptr::from_ref(e)
            ));
        }
    });
}

/// `pmap_steal_avail(2 * sizeof(struct pmapvp1))`: the kernel's root and `pmap_tramp`'s, both
/// zeroed, their hardware pages stolen in one block so the trampoline's lies
/// [`TRAMP_ROOT_OFFSET`] above the kernel's (what `trampoline.S` adds to `TTBR1_EL1`); the
/// software pages need no place (a [`Table`] pairs them). `(kernel, tramp)`.
fn pmap_steal_roots(pages: &dyn PhysPages) -> (Table, Table) {
    let Some(hw) = pages.steal(TRAMP_ROOT_OFFSET / PAGE_SIZE + 1) else {
        hal_panic(format_args!("pmap_bootstrap: out of memory"));
    };
    let tramp_hw = Paddr::new(hw.as_usize() + TRAMP_ROOT_OFFSET);
    // Both bases inside TTBR's BADDR (bits 47:1), so the asm's `add`/`sub` of the offset never
    // carries into the ASID field.
    if tramp_hw.as_usize() as u64 & !TTBR_BADDR_MASK != 0 {
        hal_panic(format_args!(
            "pmap_bootstrap: the roots at {hw:?} are not below 48 bits"
        ));
    }
    zero_frame(hw);
    zero_frame(tramp_hw);
    let kernel = Table {
        hw,
        sw: pmap_steal_table(pages),
    };
    let tramp = Table {
        hw: tramp_hw,
        sw: pmap_steal_table(pages),
    };
    MAPPINGS_ALLOCATED.fetch_add(2, Ordering::Relaxed);
    (kernel, tramp)
}

/// A zeroed frame the bootstrap steals for a table of its own (the image's, the switch's
/// identity table, the empty lower half), never given back.
fn pmap_steal_table(pages: &dyn PhysPages) -> Paddr {
    let Some(pa) = pages.steal(1) else {
        hal_panic(format_args!("pmap_bootstrap: out of memory"));
    };
    zero_frame(pa);
    pa
}

/// `pmap_map_stolen` for the kernel image (see the redesign): a level-2 table, and a level-3
/// table per 2 MiB the image touches, mapping each page of the image with its section's
/// protection (`image_page_prot`) through a write-back kernel leaf ([`kernel_leaf`], without
/// `ATTR_GP`, see the deviations); the level-2 table's frame. `img` passed
/// `image_layout_ok`: the image lies in one gigabyte, below 48 physical bits.
fn pmap_map_stolen(pages: &dyn PhysPages, img: &KernelImage) -> Paddr {
    let l2 = pmap_steal_table(pages);
    let start = img.start.as_usize();
    let end = round_page(img.end.as_usize());
    let first = start & !(L2_SIZE - 1);
    for i in 0..image_ptps(img) {
        let block = first + i * L2_SIZE;
        let l3 = pmap_steal_table(pages);
        let ptes = words(l3);
        let pages_of_block = block.max(start)..block.saturating_add(L2_SIZE).min(end);
        for va in pages_of_block.step_by(PAGE_SIZE) {
            if let Some(prot) = image_page_prot(img, va) {
                let pa = va.wrapping_add(img.phys_off) as u64;
                ptes[vp_idx(3, va)].store(kernel_leaf(pa, prot), Ordering::Relaxed);
            }
        }
        let table = l3.as_usize() as u64 | Lx_TYPE_PT;
        words(l2)[vp_idx(2, block)].store(table, Ordering::Relaxed);
    }
    l2
}

/// The identity table [`switch_mmu_kernel_table`] runs from: four stolen tables, levels 0 to
/// 3 of a 48-bit lower half, whose one leaf maps the page at `pa` (the switch routine's) at
/// its own address, read-only and executable at EL1 ([`kernel_leaf`] of `PROT_READ |
/// PROT_EXEC`, not global). Its level-0 frame, the `TTBR0_EL1` value.
fn pmap_identity_table(pages: &dyn PhysPages, pa: usize) -> Paddr {
    let [l0, l1, l2, l3] = [(); 4].map(|()| pmap_steal_table(pages));
    words(l3)[vp_idx(3, pa)].store(
        kernel_leaf(pa as u64, PROT_READ | PROT_EXEC),
        Ordering::Relaxed,
    );
    for (table, level, child) in [(l2, 2, l3), (l1, 1, l2), (l0, 0, l1)] {
        words(table)[vp_idx(level, pa)]
            .store(child.as_usize() as u64 | Lx_TYPE_PT, Ordering::Relaxed);
    }
    l0
}

/// `switch_mmu_kernel_table(pt1pa)`: loads the kernel pmap's root into `TTBR1_EL1` with the
/// kernel's ASID 0 and `CnP` clear (`pmap_kernel()->pm_asid`, as the bootstrap sets it) and
/// drops every TLB entry (the C's `switch_mmu_kernel`), running the switch routine at its
/// physical address through the bootstrap's identity table (see the redesign), then puts
/// `TTBR0_EL1` and its `TCR_EL1` fields back as they were. For a CPU that is not on the
/// kernel's tables yet (the boot CPU in the bootstrap, an application processor not yet on them),
/// or one on exactly that value already (an application processor, which
/// `locore.S`'s `start_mmu` put there: a TLB flush); panics on a CPU on the kernel's tables
/// with another ASID or `CnP` (a user pmap's ASID loaded: its translations would be cached
/// under the kernel's ASID, out of `pmap_free_asid`'s reach), or before the bootstrap built
/// the identity table.
fn switch_mmu_kernel_table() {
    let id = SWITCH_IDENTITY.load(Ordering::Acquire);
    let routine = SWITCH_ROUTINE_PA.load(Ordering::Acquire);
    let root = KERNEL_PMAP.md.root_hw.load(Ordering::Acquire);
    if id == 0 || routine == 0 || root == 0 {
        hal_panic(format_args!("switch_mmu_kernel: before pmap_bootstrap"));
    }
    // ASID 0 (bits 63:48) and CnP (bit 0) clear: the kernel's root alone.
    let ttbr1 = root;
    let live = cpu_ttbr1();
    if live & TTBR_BADDR_MASK == root && live != ttbr1 {
        hal_panic(format_args!(
            "switch_mmu_kernel: the kernel's table is loaded as {live:#x}"
        ));
    }
    // SAFETY: the block changes the CPU's translation registers only, and leaves every
    // translation the kernel uses valid:
    // - `TTBR0_EL1`: the identity table (`pmap_identity_table`, stolen zeroed frames written
    //   through their views, the `dsb ishst` completing the writes before any walk) maps one
    //   page, the switch routine's, at its physical address, read-only and executable at EL1,
    //   under the lower-half walk `TCR_IDENTITY_TTBR0` sets (48 bits, 4 KiB granule, the four
    //   levels it was built for, write-back walks). Nothing else is reached through the lower
    //   half inside the block, which has no memory operand, and with interrupts masked
    //   (`daifset`, restored at the end) no handler runs inside it. The old `TTBR0_EL1` and
    //   `TCR_EL1` are put back before the block ends, and `tlbi vmalle1` drops what this CPU
    //   cached through the identity table, so the lower half translates afterwards as before
    //   (the boot's identity map, `start.S`'s, or the kernel's empty table).
    // - `TTBR1_EL1`: this function runs at EL1, where the base is the kernel's root (with a
    //   pair's even ASID): at EL0 `tramp_return` has put the trampoline's root and the odd
    //   ASID in it, and every EL0 vector restores the kernel's before any memory access, so no
    //   code of this block ever runs under the other base, and `live` above is the value the
    //   kernel's code last wrote. The routine (`cpufunc.rs`) runs from the identity page, so
    //   between its `msr ttbr1_el1` and the completion of its `tlbi vmalle1is; dsb ish; isb`
    //   nothing is fetched or accessed through the upper half (break-before-make for the
    //   kernel's live entries, which change size and attributes here). `ttbr1` is the kernel
    //   pmap's root with
    //   the kernel's ASID 0 and `CnP` clear, built above, never a caller's value, and the CPU
    //   was either off the kernel's tables or on that very value (checked above), so no user
    //   pmap's ASID is replaced while its table sits in `TTBR0_EL1` (whose translations would
    //   otherwise be cached under ASID 0, beyond `pmap_free_asid`'s `tlbi aside1is` of the
    //   user's ASID), and no TLB is shared (`CnP`). Its tables map, at the physical addresses
    //   every table a CPU of this kernel runs on maps them (the boot loader's), the image, the
    //   direct map (the copied level-0 slots, the boot stacks there included) and the kernel map
    //   (the copied level-1 slots),
    //   with `Lx_PT_PXN`/`Lx_PT_XN` on the direct map's slots removing only execution, which
    //   nothing does there (the code after the block is the image's text), and `ATTR_nG` and
    //   `ATTR_UXN` (execution at EL0 taken away, which nothing does from a kernel mapping) on
    //   every leaf (`pmap_kernel_nonglobal`, before the boot CPU's switch, which refuses a
    //   leaf with the contiguous hint, the one case where nG may not change on a live entry;
    //   an application processor finds it set on the kernel's tables, and the tables
    //   it parked on are dropped from its TLB by its own `tlbi vmalle1` before any EL0 entry)
    //   changing only how their TLB entries are tagged, the
    //   `tlbi vmalle1is` dropping the global entries cached before it. So the return address, the
    //   code after the block, the stack and every Rust reference stay mapped; only the image's
    //   permissions change, tighter: no Rust code writes the text or the read-only data (the
    //   boot seed in `.openbsd.randomdata` is wiped through the direct map,
    //   `hal::mem::randomdata::clear_seeds`), and nothing executes from the data.
    // - Registers: `x0` carries `ttbr1` and the routine leaves it; `blr` clobbers `x30`; the
    //   routine touches no other register, no stack and no condition flag. Memory is a
    //   clobber: the translations change.
    unsafe {
        core::arch::asm!(
            "dsb ishst",
            "mrs {daif}, daif",
            "msr daifset, #0xf",
            "mrs {ttbr0}, ttbr0_el1",
            "mrs {tcr}, tcr_el1",
            "bic {t}, {tcr}, {fields}",
            "orr {t}, {t}, {idtcr}",
            "msr tcr_el1, {t}",
            "msr ttbr0_el1, {id}",
            "isb",
            "tlbi vmalle1",
            "dsb nsh",
            "isb",
            "blr {routine}",
            "msr ttbr0_el1, {ttbr0}",
            "msr tcr_el1, {tcr}",
            "isb",
            "tlbi vmalle1",
            "dsb nsh",
            "isb",
            "msr daif, {daif}",
            daif = out(reg) _,
            ttbr0 = out(reg) _,
            tcr = out(reg) _,
            t = out(reg) _,
            fields = in(reg) TCR_TTBR0_FIELDS,
            idtcr = in(reg) TCR_IDENTITY_TTBR0,
            id = in(reg) id,
            routine = in(reg) routine,
            in("x0") ttbr1,
            out("x30") _,
            options(nostack, preserves_flags),
        );
    };
}

/// `pmap_kpted_alloc`: a zeroed descriptor for the kernel, a page of them at a time.
fn pmap_kpted_alloc(g: &mut Grow, pages: &dyn PhysPages) -> Option<NonNull<PteDesc>> {
    if g.npted == 0 {
        let pa = if !pages.page_init_done() && !PMAP_VIRTUAL_SPACE_CALLED.load(Ordering::Relaxed) {
            let Some(pa) = pages.steal(1) else {
                hal_panic(format_args!("pmap_kpted_alloc: out of memory"));
            };
            zero_frame(pa);
            pa
        } else {
            pages.alloc_ptp()?
        };
        g.kpted = pa;
        g.npted = PTEDS_PER_PAGE;
        PTED_ALLOCATED.fetch_add(1, Ordering::Relaxed);
    }
    let i = PTEDS_PER_PAGE - g.npted;
    g.npted -= 1;
    Some(NonNull::from(&pted_page(g.kpted)[i]))
}

/// `pmap_vp_enter`: the level-3 position of `va` in `pm`, the missing tables allocated
/// (`PR_NOWAIT`); without `PMAP_CANFAIL` a missing frame panics.
fn pmap_vp_enter(pm: &Pmap, locked: &Locked<'_>, va: usize, flags: i32) -> Result<L3, Errno> {
    let pages = pm.pages();
    match vp::enter(pm, locked, va, || pmap_kvp_alloc(pages)) {
        Ok(l3) => Ok(l3),
        Err(level) => {
            if flags & PMAP_CANFAIL == 0 {
                hal_panic(format_args!("pmap_vp_enter: unable to allocate L{level}"));
            }
            Err(Errno::ENOMEM)
        }
    }
}

/// `pmap_enter_pv`: puts the mapping on its page's pv list. Too soon (before `pmap_init`),
/// the page is not managed yet.
fn pmap_enter_pv(pted: &PteDesc, md: &PageMd) {
    if !PMAP_INITIALIZED.load(Ordering::Acquire) {
        return;
    }
    let head = md.pv.lock();
    pv_insert(&head, pted);
    pted.va
        .fetch_or(PTED_VA_MANAGED_M as usize, Ordering::Relaxed);
}

/// The page a managed descriptor maps (`PHYS_TO_VM_PAGE(pted->pted_pte & PTE_RPGN)`).
fn pted_md(pted: &PteDesc, pages: &dyn PhysPages) -> &'static PageMd {
    let pa = Paddr::new((pted.pte.load(Ordering::Relaxed) & PTE_RPGN) as usize);
    match pages.md_of(pa) {
        Some(md) => md,
        None => hal_panic(format_args!("pmap_remove_pv: {pa:?} is not a managed page")),
    }
}

/// `pmap_pte_remove` + `pmap_remove_pv` + the descriptor cleared (`pted_pte = 0`,
/// `pted_va = 0`): the PTE zeroed and its TLB entries dropped; for a managed descriptor all of
/// it inside its page's `pv_mtx`, which the caller does not hold (the removal rule, `vp.rs`:
/// a pv walker revalidates from `pted.pte` and would otherwise write the zeroed PTE back).
fn pmap_pte_remove(pm: &Pmap, pted: &PteDesc, l3: L3) {
    let va = pted_va(pted);
    let pv = pted_managed(pted).then(|| pted_md(pted, pm.pages()).pv.lock());
    l3.pte().store(0, Ordering::Release);
    ttlb_flush(pm, va);
    if let Some(head) = &pv {
        pv_unlink(head, pted);
    }
    pted.pte.store(0, Ordering::Relaxed);
    pted.va.store(0, Ordering::Relaxed);
    drop(pv);
}

/// `pmap_icache_sync_page`: the page's contents made visible to instruction fetch, through
/// the direct map.
pub(super) fn pmap_icache_sync_page(pa: usize) {
    cpu_icache_sync_range(
        direct_map(Paddr::new(pa & PMAP_PA_MASK)).as_usize(),
        PAGE_SIZE,
    );
}

/// `pmap_enter`: enter a mapping into a pmap.
fn pmap_enter(pm: &Pmap, va: usize, pa: usize, prot: VmProt, flags: i32) -> Result<(), Errno> {
    let cache = cache_of_pa(pa);
    let pg = pm.pages().md_of(Paddr::new(pa & PMAP_PA_MASK));

    let mut locked = pmap_lock(pm);
    let mut l3 = pmap_vp_lookup(pm, va);
    let old = l3.and_then(|l| {
        let t = l.pted(&locked)?;
        pted_valid(t).then(|| {
            let v = t.va.load(Ordering::Relaxed);
            t.pte.load(Ordering::Relaxed) & PTE_RPGN == pa as u64 & PTE_RPGN
                && v & PROT_MASK as usize == (prot & PROT_MASK) as usize
                && v & PMAP_CACHE_BITS as usize == cache as usize
        })
    });
    match (old, l3) {
        (Some(true), l) => {
            // The same mapping, but perhaps not as wired as it was (the C leaves that alone:
            // OPENBSD_BUGS row 1054).
            if let Some(pted) = l.and_then(|l| l.pted(&locked)) {
                pmap_set_wired(pm, pted, flags & PMAP_WIRED != 0);
            }
            return Ok(());
        }
        (Some(false), Some(l)) => {
            pmap_remove_pted(pm, &mut locked, l);
            // we lost our pted if it was user
        }
        _ => {}
    }

    add(&pm.stats.resident_count, 1);

    // Do not have pted for this, get one and put it in VP
    if l3.is_none_or(|l| !l.occupied()) {
        let Some(pted) = PMAP_PTED_POOL.get_linked(PR_NOWAIT, PteDesc::new) else {
            if flags & PMAP_CANFAIL == 0 {
                hal_panic(format_args!("pmap_enter: failed to allocate pted"));
            }
            return Err(Errno::ENOMEM);
        };
        let l = match pmap_vp_enter(pm, &locked, va, flags) {
            Ok(l) => l,
            Err(e) => {
                drop(pted);
                return Err(e);
            }
        };
        // The slot owns it from now on (`L3::take` frees it); a kernel slot keeps it for
        // good, as the C's kernel pmap never frees a descriptor.
        l.put(&locked, pted);
        if !pm.is_kernel() {
            pm.md.mapped.fetch_add(1, Ordering::Relaxed);
        }
        l3 = Some(l);
    }
    let Some(l3) = l3 else {
        hal_panic(format_args!("pmap_enter: no level-3 table"));
    };
    let Some(pted) = l3.pted(&locked) else {
        hal_panic(format_args!("pmap_enter: no pted"));
    };

    // If it should be enabled _right now_, we can skip doing ref/mod emulation. Any access
    // includes reference, modified only by write.
    if let Some(md) = pg
        && (flags & PROT_MASK != 0 || md.attrs.load(Ordering::Relaxed) & PG_PMAP_REF != 0)
    {
        md.attrs.fetch_or(PG_PMAP_REF, Ordering::Relaxed);
        if prot & PROT_WRITE != 0 && flags & PROT_WRITE != 0 {
            md.attrs.fetch_or(PG_PMAP_MOD, Ordering::Relaxed);
            md.attrs.fetch_and(!PG_PMAP_EXE, Ordering::Relaxed);
        }
    }

    pmap_fill_pte(pm, va, pa, pted, prot, flags, cache);

    if let Some(md) = pg {
        pmap_enter_pv(pted, md); // only managed mem
    }

    if let Some(md) = pg
        && flags & PROT_EXEC != 0
    {
        if md.attrs.load(Ordering::Relaxed) & PG_PMAP_EXE == 0 {
            pmap_icache_sync_page(pa);
        }
        md.attrs.fetch_or(PG_PMAP_EXE, Ordering::Relaxed);
    }

    // Insert into table, if this mapping said it needed to be mapped now.
    if flags & (PROT_MASK | PMAP_WIRED) != 0 {
        pmap_pte_update(pm, pted, l3.pte());
        ttlb_flush(pm, va & !PAGE_MASK);
    }
    Ok(())
}

/// Whether no slot of `pm` holds a descriptor. `mapped` changes with the slots under `pm_mtx`
/// (`locked`), so it is exact here; a kernel pmap's descriptors are not counted, and it never
/// says so.
fn pmap_empty(pm: &Pmap, locked: &Locked<'_>) -> bool {
    locked.check(pm);
    !pm.is_kernel() && pm.md.mapped.load(Ordering::Relaxed) == 0
}

/// `pmap_remove`: remove the given range of mapping entries (an absent table is stepped over
/// whole, and nothing is looked for once the pmap holds no descriptor).
fn pmap_remove(pm: &Pmap, sva: usize, eva: usize) {
    let mut locked = pmap_lock(pm);
    if pmap_empty(pm, &locked) {
        return;
    }
    for l3 in vp::positions(pm, &locked, sva, eva) {
        let Some(pted) = l3.pted(&locked) else {
            continue;
        };
        pmap_set_wired(pm, pted, false);
        if pted_valid(pted) {
            pmap_remove_pted(pm, &mut locked, l3);
            if pmap_empty(pm, &locked) {
                break;
            }
        }
    }
}

/// `pmap_remove_pted`: remove a single mapping, notice that this code is O(1). A user pmap's
/// descriptor is freed; the kernel's stays in its slot. Under `pm_mtx` (`locked`); a managed
/// one is torn down inside its page's `pv_mtx` ([`pmap_pte_remove`]).
fn pmap_remove_pted(pm: &Pmap, locked: &mut Locked<'_>, l3: L3) {
    let Some(pted) = l3.pted(locked) else {
        return;
    };
    add(&pm.stats.resident_count, -1);

    pmap_set_wired(pm, pted, false);

    pmap_pte_remove(pm, pted, l3);

    if !pm.is_kernel() {
        drop(l3.take(locked, &PMAP_PTED_POOL));
        pm.md.mapped.fetch_sub(1, Ordering::Relaxed);
    }
}

/// `_pmap_kenter_pa`: enter a kernel mapping for the given page. Kernel mappings have a larger
/// set of prerequisites than normal mappings: no memory should be allocated to create a kernel
/// mapping; a vp mapping should already exist, even if invalid; all vp tree mappings should
/// already exist.
fn pmap_kenter_pa_cache(va: usize, pa: usize, prot: VmProt, flags: i32, cache: i32) {
    let pm = &KERNEL_PMAP;
    let locked = Locked::of(pm);
    let l3 = pmap_vp_lookup(pm, va);
    let Some((l3, pted)) = l3.and_then(|l| Some((l, l.pted(&locked)?))) else {
        hal_panic(format_args!(
            "pted not preallocated in pmap_kernel() va {va:#x} pa {pa:#x}"
        ));
    };

    if pted_valid(pted) {
        pmap_kremove_pg(va); // pted is reused
    }

    add(&pm.stats.resident_count, 1);

    let flags = flags | PMAP_WIRED; // kernel mappings are always wired.
    // Calculate PTE
    pmap_fill_pte(pm, va, pa, pted, prot, flags, cache);

    // Insert into table
    pmap_pte_update(pm, pted, l3.pte());
    ttlb_flush(pm, va & !PAGE_MASK);

    let pg = pm.pages().md_of(Paddr::new(
        (pted.pte.load(Ordering::Relaxed) & PTE_RPGN) as usize,
    ));
    if pg.is_some() && (cache == PMAP_CACHE_CI || cache == PMAP_CACHE_DEV_NGNRNE) {
        cpu_idcache_wbinv_range(va & !PAGE_MASK, PAGE_SIZE);
    }
}

/// `pmap_kremove_pg`: remove kernel (`pmap_kernel()`) mapping, one page.
fn pmap_kremove_pg(va: usize) {
    let pm = &KERNEL_PMAP;
    let locked = Locked::of(pm);
    let Some(l3) = pmap_vp_lookup(pm, va) else {
        return;
    };
    let Some(pted) = l3.pted(&locked) else {
        return;
    };
    if !pted_valid(pted) {
        return; // not mapped
    }

    let _s = splraise(IPL_VM);

    add(&pm.stats.resident_count, -1);
    if pted_wired(pted) {
        add(&pm.stats.wired_count, -1);
    }

    // pmap_pte_remove(pted, 0), pmap_remove_pv, invalidate pted (the removal rule).
    pmap_pte_remove(pm, pted, l3);
}

/// `pmap_fill_pte`: computes the descriptor of a mapping.
fn pmap_fill_pte(
    pm: &Pmap,
    va: usize,
    pa: usize,
    pted: &PteDesc,
    prot: VmProt,
    flags: i32,
    cache: i32,
) {
    if !cache_valid(cache) {
        hal_panic(format_args!("pmap_fill_pte: invalid cache mode"));
    }
    let mut v = va | cache as usize | (prot & PROT_MASK) as usize;
    if flags & PMAP_WIRED != 0 {
        v |= PTED_VA_WIRED_M as usize;
        add(&pm.stats.wired_count, 1);
    }
    pted.pmap
        .store(ptr::from_ref(pm).cast_mut(), Ordering::Release);
    pted.va.store(v, Ordering::Relaxed);
    pted.pte.store(
        (pa as u64 & PTE_RPGN) | (flags & PROT_MASK) as u64,
        Ordering::Relaxed,
    );
}

/// `pmap_pte_update`: the hardware PTE of a descriptor, stored at `pl3`.
fn pmap_pte_update(pm: &Pmap, pted: &PteDesc, pl3: &AtomicU64) {
    // see mair in locore.S (and include/pte.rs for the indices)
    let idx = match pted.va.load(Ordering::Relaxed) as i32 & PMAP_CACHE_BITS {
        PMAP_CACHE_WB => PTE_ATTR_WB, // inner and outer writeback
        PMAP_CACHE_WT => PTE_ATTR_WT, // inner and outer writethrough
        PMAP_CACHE_CI => PTE_ATTR_CI,
        PMAP_CACHE_DEV_NGNRNE => PTE_ATTR_DEV_NGNRNE,
        PMAP_CACHE_DEV_NGNRE => PTE_ATTR_DEV_NGNRE,
        _ => hal_panic(format_args!("pmap_pte_update: invalid cache mode")),
    };
    let attr = ATTR_nG | attr_idx(idx) | attr_sh(SH_INNER);

    let pte = pted.pte.load(Ordering::Relaxed);
    let prot = (pte & PROT_MASK as u64) as usize;
    let mut access_bits = if pm.md.privileged.load(Ordering::Relaxed) {
        AP_BITS_KERN[prot]
    } else {
        AP_BITS_USER[prot]
    };

    // !SMALL_KERNEL
    access_bits |= pm.md.guarded.load(Ordering::Relaxed);

    let pte = (pte & PTE_RPGN) | attr | access_bits | L3_P;
    pl3.store(if access_bits != 0 { pte } else { 0 }, Ordering::Release);
}

/// `pmap_pte_insert`: writes a descriptor's PTE into its level-3 table.
fn pmap_pte_insert(pm: &Pmap, pted: &PteDesc) {
    let va = pted.va.load(Ordering::Relaxed);
    let Some(l3) = pmap_vp_lookup(pm, va) else {
        hal_panic(format_args!(
            "pmap_pte_insert: have a pted, but missing a vp for {va:#x} va pmap {:p}",
            pm.as_ptr()
        ));
    };
    pmap_pte_update(pm, pted, l3.pte());
}

/// `pmap_page_ro`: lowers the mapping `pted` of `pm` (whose PTE is `pl3`) to read-only, and to
/// `prot`.
fn pmap_page_ro(pm: &Pmap, pted: &PteDesc, pl3: &AtomicU64, prot: VmProt) {
    if !pted_valid(pted) {
        return;
    }
    let mut clear = PROT_WRITE;
    if prot & PROT_READ == 0 {
        clear |= PROT_READ;
    }
    if prot & PROT_EXEC == 0 {
        clear |= PROT_EXEC;
    }
    pted.va.fetch_and(!(clear as usize), Ordering::Relaxed);
    pted.pte.fetch_and(!(clear as u64), Ordering::Relaxed);
    pmap_pte_update(pm, pted, pl3);
    ttlb_flush(pm, pted_va(pted));
}

/// The first descriptor of the page's pv list that `pmap_page_protect` removes: the first
/// that is not a live byte view's own mapping (a pager window's entry in the kernel pmap,
/// `PageMd::spares`; a frame has at most one).
fn first_unspared<'w>(md: &PageMd, head: &'w MutexedGuard<'_, PvHead>) -> Option<&'w PteDesc> {
    let mut cur = head.0.target(head);
    while let Some(pted) = cur {
        let kernel = ptr::eq(pted.pmap.load(Ordering::Acquire), &raw const KERNEL_PMAP);
        if !md.spares(kernel, pted_va(pted)) {
            return Some(pted);
        }
        cur = pted.pv_next.target(head);
    }
    None
}

/// `pmap_page_protect`: lower the protection on the specified physical page.
fn pmap_page_protect(md: &PageMd, prot: VmProt) {
    if prot != PROT_NONE {
        let head = md.pv.lock();
        let mut cur: &Link<PvKind> = &head.0;
        while let Some(pted) = cur.target(&head) {
            let pm = pted_pmap(pted);
            // Every VA needs a pted, even unmanaged ones.
            if let Some(l3) = pmap_vp_lookup(pm, pted_va(pted)) {
                pmap_page_ro(pm, pted, l3.pte(), prot);
            }
            cur = &pted.pv_next;
        }
        return;
    }

    loop {
        let pmref = {
            let head = md.pv.lock();
            let Some(pted) = first_unspared(md, &head) else {
                // page is being reclaimed, sync icache next use
                md.attrs.fetch_and(!PG_PMAP_EXE, Ordering::Relaxed);
                return;
            };
            pmap_reference_pted(pted)
        };
        let pm: &Pmap = &pmref;
        let mut locked = pmap_lock(pm);

        // We dropped the pvlist lock before grabbing the pmap lock to avoid lock ordering
        // problems. This means we have to check the pvlist again since somebody else might
        // have modified it. All we care about is that the pvlist entry matches the pmap we
        // just locked. If it doesn't, unlock the pmap and try again.
        let va = {
            let head = md.pv.lock();
            first_unspared(md, &head)
                .filter(|t| ptr::eq(t.pmap.load(Ordering::Acquire), pm))
                .map(pted_va)
        };
        if let Some(va) = va {
            // The first mapping not spared is `pm`'s at `va`, which only `pm`'s lock (held)
            // removes; the head guard is dropped (the removal takes `pv_mtx` itself).
            let Some(l3) = pmap_vp_lookup(pm, va) else {
                hal_panic(format_args!(
                    "pmap_page_protect: a linked pted without a vp for {va:#x}"
                ));
            };
            pmap_remove_pted(pm, &mut locked, l3);
        }
        drop(locked);
        // pmap_destroy(pm): outside both locks, as the drop may be the last.
        drop(pmref);
    }
}

/// `pmap_protect`: lowers the protection of the mappings in `[sva, eva)` of `pm`;
/// `PROT_NONE` removes them.
fn pmap_protect(pm: &Pmap, sva: usize, eva: usize, prot: VmProt) {
    if prot & (PROT_READ | PROT_EXEC) == 0 {
        pmap_remove(pm, sva, eva);
        return;
    }
    let locked = pmap_lock(pm);
    if pmap_empty(pm, &locked) {
        return;
    }
    for l3 in vp::positions(pm, &locked, sva, eva) {
        // Every VA needs a pted, even unmanaged ones.
        if let Some(pted) = l3.pted(&locked) {
            pmap_page_ro(pm, pted, l3.pte(), prot);
        }
    }
}

/// `pmap_fault_fixup`'s body under `pm_mtx`: software referenced/modified emulation; whether
/// the fault was one (then it is handled) rather than a legit fault.
///
/// What the mapping allows is read, and given back to its PTE, inside the page's `pv_mtx`
/// (after `pm_mtx`, as `pmap_enter`): `pmap_page_protect` and the clearing of the modified and
/// referenced bits lower the page's mappings under that lock alone, and one that came between
/// the C's test and its store was undone (OPENBSD_BUGS row 1052).
fn pmap_fault_fixup(pm: &Pmap, va: usize, ftype: VmProt) -> bool {
    let locked = pmap_lock(pm);
    // Every VA needs a pted, even unmanaged ones.
    let Some(l3) = pmap_vp_lookup(pm, va) else {
        return false;
    };
    let Some(pted) = l3.pted(&locked) else {
        return false;
    };
    if !pted_valid(pted) {
        return false;
    }

    // There has to be a PA for the VA, get it.
    let pa = (pted.pte.load(Ordering::Relaxed) & PTE_RPGN) as usize;

    // If it's unmanaged, it must not fault.
    let Some(md) = pm.pages().md_of(Paddr::new(pa)) else {
        return false;
    };

    let pv = md.pv.lock();
    let pte_prot = pted.pte.load(Ordering::Relaxed) as usize;
    let va_prot = pted.va.load(Ordering::Relaxed);
    let (rd, wr, ex) = (PROT_READ as usize, PROT_WRITE as usize, PROT_EXEC as usize);

    // Check the fault types to find out if we were doing any mod/ref emulation and fixup the
    // PTE if we were.
    if ftype & PROT_WRITE != 0 && pte_prot & wr == 0 && va_prot & wr != 0 {
        // Page modified emulation. A write always includes a reference. This means that we
        // can enable read and exec as well, akin to the page reference emulation.
        md.attrs
            .fetch_or(PG_PMAP_MOD | PG_PMAP_REF, Ordering::Relaxed);
        md.attrs.fetch_and(!PG_PMAP_EXE, Ordering::Relaxed);

        // Thus, enable read, write and exec.
        pted.pte
            .fetch_or((va_prot & (rd | wr | ex)) as u64, Ordering::Relaxed);
    } else if ftype & PROT_EXEC != 0 && pte_prot & ex == 0 && va_prot & ex != 0 {
        // Exec always includes a reference. Since we now know the page has been accessed, we
        // can enable read as well if UVM allows it.
        md.attrs.fetch_or(PG_PMAP_REF, Ordering::Relaxed);

        // Thus, enable read and exec.
        pted.pte
            .fetch_or((va_prot & (rd | ex)) as u64, Ordering::Relaxed);
    } else if ftype & PROT_READ != 0 && pte_prot & rd == 0 && va_prot & rd != 0 {
        // Page referenced emulation. Since we now know the page has been accessed, we can
        // enable exec as well if UVM allows it.
        md.attrs.fetch_or(PG_PMAP_REF, Ordering::Relaxed);

        // Thus, enable read and exec.
        pted.pte
            .fetch_or((va_prot & (rd | ex)) as u64, Ordering::Relaxed);
    } else {
        // didn't catch it, so probably broken
        return false;
    }

    // If this is a page that can be executed, make sure to invalidate the instruction cache if
    // the page has been modified or not used yet.
    if va_prot & ex != 0 {
        if md.attrs.load(Ordering::Relaxed) & PG_PMAP_EXE == 0 {
            pmap_icache_sync_page(pa);
        }
        md.attrs.fetch_or(PG_PMAP_EXE, Ordering::Relaxed);
    }

    // We actually made a change, so flush it and sync.
    pmap_pte_update(pm, pted, l3.pte());
    drop(pv);
    ttlb_flush(pm, va & !PAGE_MASK);
    true
}

/// `pmap_postinit`'s trampoline half, once, on the boot CPU, from `cpu_startup` before the
/// first return to user mode (the C's place): the pages of `trampoline_vectors` to
/// `trampoline_vectors_end` entered into `pmap_tramp` at their kernel addresses, read-only and
/// executable at EL1 (`PMAP_WIRED`, the C's protections), then the proof that its tables hold
/// those pages and nothing else ([`pmap_tramp_check`]). The kernel virtual space reserve of
/// the C's tail (`pmap_kvp_map`) is not configured (see the deviations).
fn postinit() {
    static DONE: AtomicBool = AtomicBool::new(false);
    if DONE.swap(true, Ordering::AcqRel) {
        hal_panic(format_args!("pmap_postinit: called twice"));
    }
    if !PMAP_INITIALIZED.load(Ordering::Acquire) || PMAP_TRAMP.md.root().is_none() {
        hal_panic(format_args!("pmap_postinit: before pmap_init"));
    }
    let range = trampoline_range();
    if range.start & PAGE_MASK != 0 || range.is_empty() {
        hal_panic(format_args!(
            "pmap_postinit: the trampoline {range:x?} does not start a page"
        ));
    }
    let pages = PMAP_TRAMP.pages();
    let prot = PROT_READ | PROT_EXEC;
    for va in range.clone().step_by(PAGE_SIZE) {
        let Some(pa) = Backend::extract(&KERNEL_PMAP, Vaddr::new(va)) else {
            hal_panic(format_args!(
                "pmap_postinit: the trampoline at {va:#x} is not mapped"
            ));
        };
        // A managed page would put the mapping on a pv list, where `pmap_page_protect` could
        // take it away; the image's text never is one.
        if pages.md_of(pa).is_some() {
            hal_panic(format_args!(
                "pmap_postinit: the trampoline at {pa:?} is a managed page"
            ));
        }
        if pmap_enter(&PMAP_TRAMP, va, pa.as_usize(), prot, prot | PMAP_WIRED).is_err() {
            hal_panic(format_args!(
                "pmap_postinit: cannot map the trampoline at {va:#x}"
            ));
        }
    }
    pmap_tramp_check(&range);
    match KERNEL_PMAP.md.root() {
        Some(root) => pmap_kernel_nonglobal_check(root.hw),
        None => hal_panic(format_args!("pmap_postinit: before pmap_bootstrap")),
    }
}

/// `postinit`'s boot-time proof of the isolation: every valid entry of `pmap_tramp` is a table
/// of ours down to level 3, whose leaves are exactly the pages of `range`, each at the kernel's
/// physical address, non-global, read-only, executable at EL1 and out of EL0's reach; anything else
/// panics, before user code ever runs under them.
fn pmap_tramp_check(range: &Range<usize>) {
    let Some(root) = PMAP_TRAMP.md.root() else {
        hal_panic(format_args!("pmap_postinit: pmap_tramp has no tables"));
    };
    let leaves = pmap_tramp_walk(root, 0, KERNEL_VA_TOP, range);
    if leaves != (range.end - range.start).div_ceil(PAGE_SIZE) {
        hal_panic(format_args!(
            "pmap_postinit: the trampoline table maps {leaves} pages, not the trampoline's"
        ));
    }
}

/// The valid leaves under `t`, a table of `level` whose first address is `base`, each checked
/// against `range` ([`pmap_tramp_check`]).
fn pmap_tramp_walk(t: Table, level: usize, base: usize, range: &Range<usize>) -> usize {
    const POS: [u32; 4] = [VP_IDX0_POS, VP_IDX1_POS, VP_IDX2_POS, VP_IDX3_POS];
    let more = || -> ! {
        hal_panic(format_args!(
            "pmap_postinit: the trampoline table maps more than the trampoline"
        ))
    };
    let mut leaves = 0;
    for i in 0..VP_ENTRIES {
        let d = t.entry(i).load(Ordering::Acquire);
        if d == 0 {
            continue;
        }
        let va = base | i << POS[level];
        if level == 3 {
            // EL1 read-only (AP 0b10), not EL0's, executable at EL1 only.
            let kernel_rx = d & attr_ap(3) == attr_ap(2) && d & ATTR_UXN != 0 && d & ATTR_PXN == 0;
            // Non-global, as every mapping (tagged with the pair's odd ASID at EL0).
            let tagged = d & ATTR_nG != 0;
            let pa = Backend::extract(&KERNEL_PMAP, Vaddr::new(va));
            if d & Lx_TYPE_MASK != L3_P
                || !range.contains(&va)
                || !kernel_rx
                || !tagged
                || pa.map(|p| p.as_usize() as u64) != Some(d & PTE_RPGN)
            {
                more();
            }
            leaves += 1;
            continue;
        }
        // A level-0..2 entry: a table this pmap hung (no block, no foreign table), which
        // leads to at least one leaf.
        let Some(c) = (d & Lx_TYPE_MASK == Lx_TYPE_PT)
            .then(|| t.child(i))
            .flatten()
        else {
            more();
        };
        let n = pmap_tramp_walk(c, level + 1, va, range);
        if n == 0 {
            more();
        }
        leaves += n;
    }
    leaves
}

/// `pmap_clear_modify` (`clear` = `PROT_WRITE`) and `pmap_clear_reference` (`PROT_MASK`: when
/// this turns off read permissions it also disables write permissions so that mod is
/// correctly tracked after clear_ref): the bits taken from every mapping of the page, so the
/// next access is seen by `pmap_fault_fixup`. Always false, as the C.
fn pmap_clear_attrs(md: &PageMd, attr: u32, clear: i32) -> bool {
    md.attrs.fetch_and(!attr, Ordering::Relaxed);

    let head = md.pv.lock();
    let mut cur: &Link<PvKind> = &head.0;
    while let Some(pted) = cur.target(&head) {
        let pm = pted_pmap(pted);
        pted.pte.fetch_and(!(clear as u64), Ordering::Relaxed);
        pmap_pte_insert(pm, pted);
        ttlb_flush(pm, pted_va(pted));
        cur = &pted.pv_next;
    }
    false
}

/// `pmap_kenter_cache`'s and `pmap_kenter_pa`'s cache-mode check, then `_pmap_kenter_pa`.
/// Panics on `PROT_EXEC` (see the deviations).
fn pmap_kenter(va: Vaddr, pa: Paddr, prot: VmProt, cache: i32) {
    refuse_kernel_exec("pmap_kenter_pa", va, prot);
    pmap_kenter_pa_cache(va.as_usize(), pa.as_usize(), prot, prot, cache);
}

/// The kernel pmap's `PROT_EXEC` refusal (see the deviations): no kernel page outside the image
/// executes.
fn refuse_kernel_exec(what: &str, va: Vaddr, prot: VmProt) {
    if prot & PROT_EXEC != 0 {
        hal_panic(format_args!(
            "{what}: an executable kernel mapping at {:#x}",
            va.as_usize()
        ));
    }
}

/// `efi_enter`'s pmap half for `hal::cpu::efi`'s transaction (N7.2b2a): the EFI pmap `pm`
/// (a panic for any other) with `T0SZ` for `EFI_SPACE_BITS`; interrupts are masked (`_off`).
pub(crate) fn efi_enter(_off: &IntrGuard, pm: &Pmap) {
    if !pm.md.efi {
        hal_panic(format_args!("efi_enter: not the EFI pmap"));
    }
    switch_space(pm, EFI_SPACE_BITS);
}

/// `efi_leave`'s pmap half for `hal::cpu::efi`'s transaction (N7.2b2a): the pmap this CPU
/// ran on before ([`asid::with_curpm`], `ci_curpm`) with `T0SZ` for `USER_SPACE_BITS`.
pub(crate) fn efi_leave_current(off: &IntrGuard) {
    asid::with_curpm(off, &KERNEL_PMAP, |to| {
        if to.md.efi {
            hal_panic(format_args!("efi_leave: back to the EFI pmap"));
        }
        switch_space(to, USER_SPACE_BITS);
    });
}

/// The EFI pmap's and the user's half of `efi_enter`/`efi_leave`: the empty table, `T0SZ`
/// for `bits`, then `pm`'s ASID and table (`cpu_setttb`).
fn switch_space(pm: &Pmap, bits: u32) {
    let pt0pa = pm.md.pt0pa();
    let empty = KERNEL_PMAP.md.pt0pa();
    if pt0pa == 0 || empty == 0 {
        hal_panic(format_args!("pmap: a TTBR0_EL1 switch without tables"));
    }
    let t0sz = 64 - u64::from(bits);
    // SAFETY: the lower half goes to the kernel's empty table (`pmap_bootstrap`'s zeroed page)
    // while its walk is resized, then to `pm`'s root (the machine part's invariant: a table
    // `create`/`create_efi` built, alive while the caller's handle is, or the kernel's empty
    // table), with `pm`'s ASID in `TTBR1_EL1`, whose table base `bfi` leaves alone (at EL1,
    // where this runs, the kernel's root: only `trampoline.S` puts the trampoline's there, for
    // EL0, and takes it away on every entry). Nothing of
    // the kernel lives in the lower half (no Rust reference points there; the EFI runtime is
    // called through it by `hal::cpu::efi`'s transaction with interrupts masked, its own
    // trust), and
    // the kernel's translations through `TTBR1_EL1` stay; the `isb`s order the switches before
    // the next fetch. Memory is a clobber.
    unsafe {
        core::arch::asm!(
            "msr ttbr0_el1, {empty}",
            "isb",
            "mrs {tcr}, tcr_el1",
            "and {tcr}, {tcr}, {keep}",
            "orr {tcr}, {tcr}, {t0sz}",
            "msr tcr_el1, {tcr}",
            "mrs {tmp}, ttbr1_el1",
            "bfi {tmp}, {asid}, #48, #16",
            "msr ttbr1_el1, {tmp}",
            "isb",
            "msr ttbr0_el1, {pt0pa}",
            "isb",
            empty = in(reg) empty,
            keep = in(reg) !TCR_T0SZ_MASK,
            t0sz = in(reg) t0sz,
            asid = in(reg) pm.md.asid(),
            pt0pa = in(reg) pt0pa,
            tcr = out(reg) _,
            tmp = out(reg) _,
            options(nostack, preserves_flags),
        );
    };
}

/// `pmap_init`'s second half (see the deviations): now that we are in virtual address space we
/// don't need the bootstrap mapping in `TTBR0_EL1` and can set the TCR to a more useful value:
/// the lower half to the kernel's empty table, `T0SZ` for `USER_SPACE_BITS`, the ASID from
/// `TTBR1_EL1` (`TCR_A1`), every TLB flushed. `uvm_init` calls it after the pools, on the
/// boot CPU (`kernel::vm::pmap::pmap_init`). The serial console and the early frame buffer
/// console live in the kernel half from `pmap_bootstrap` on (the deviations).
fn init_lower_half() {
    let pt0pa = KERNEL_PMAP.md.pt0pa();
    if pt0pa == 0 {
        hal_panic(format_args!("pmap_init: before pmap_bootstrap"));
    }
    let set = (64 - u64::from(USER_SPACE_BITS)) | TCR_A1;
    // SAFETY: the kernel runs entirely in the upper half (`TTBR1_EL1`): the lower half goes to
    // the empty table (`pmap_bootstrap`'s zeroed page) and its walk is resized under it. No
    // Rust reference points into the lower half, and no device address does: every register
    // access goes through an `Mmio`, which `KernelMapper::map_device` alone makes, and it
    // refuses an address below `VM_MIN_KERNEL_ADDRESS` before it enters a page, in the kernel
    // pmap's tables, which only `TTBR1_EL1` walks; what leaves is `start.S`'s identity
    // table. `TCR_A1` takes the ASID from `TTBR1_EL1`, whose ASID field is the kernel's 0
    // here, so the kernel's translations do not change; clearing `TCR_HPD` (a no-op under both boot loaders today,
    // see the deviations) makes the table descriptors' `PXNTable`/`UXNTable` count, which only
    // take execution away from the direct map and `kernel_map`, where nothing executes, and
    // the kernel's tables carry no `APTable`. The TLB is flushed right after. Memory is a clobber.
    unsafe {
        core::arch::asm!(
            "msr ttbr0_el1, {pt0}",
            "isb",
            "mrs {tcr}, tcr_el1",
            "and {tcr}, {tcr}, {keep}",
            "orr {tcr}, {tcr}, {set}",
            "msr tcr_el1, {tcr}",
            pt0 = in(reg) pt0pa,
            keep = in(reg) !(TCR_T0SZ_MASK | TCR_HPD),
            set = in(reg) set,
            tcr = out(reg) _,
            options(nostack, preserves_flags),
        );
    };
    cpu_tlb_flush();
    asid::set_curpm(&KERNEL_PMAP);
}

/// The kernel's empty lower-half table (`pmap_kernel()->pm_pt0pa`), for the CPU code that
/// loads it itself (`cpu_init`, the secondary processors' start).
pub(crate) fn kernel_pt0pa() -> u64 {
    KERNEL_PMAP.md.pt0pa()
}

/// The kernel's `TTBR1_EL1`: its root with ASID 0 and `CnP` clear, what
/// [`switch_mmu_kernel_table`] loads; the secondary CPUs' start hands it over (`ci_ttbr1`,
/// `arch/arm64/start.rs`). 0 before the bootstrap.
pub(crate) fn kernel_ttbr1() -> u64 {
    KERNEL_PMAP.md.root_hw.load(Ordering::Acquire)
}

/// `pmap_bootstrap_bs_map`'s steal: the next `len` bytes of kernel virtual space at
/// `virtual_avail`, which moves past them; `None` before the bootstrap set it, once uvm has
/// the range ([`stolen_bounds`]), or past the kernel's range. Only the boot CPU runs before
/// uvm takes the range, so the hand-over and a steal never interleave; the compare-and-swap
/// keeps two steals apart all the same.
fn steal_va(len: usize) -> Option<usize> {
    if VIRTUAL_AVAIL_HANDED.load(Ordering::Relaxed) {
        return None;
    }
    VIRTUAL_AVAIL
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |va| {
            va.checked_add(len)
                .filter(|&e| va != 0 && e <= VM_MAX_KERNEL_ADDRESS)
        })
        .ok()
}

/// Records which pointer authentication keys the running CPU has and the kernel wants, for
/// [`pmap_setpauthkeys`]: `cpu_init`'s, once on each CPU, with `init_plan`'s answers, which are
/// true only for registers this CPU's own identification registers name.
pub(crate) fn pauth_claim(addr: bool, generic: bool) {
    let have = if addr { PAUTH_ADDR } else { 0 } | if generic { PAUTH_GENERIC } else { 0 };
    PAUTH[cpu_number()].store(have, Ordering::Relaxed);
}

/// `pmap_setpauthkeys(pm)`: `pm`'s pointer authentication keys into the running CPU's key
/// registers, those it has ([`PAUTH`]). No barrier: the exception return to EL0 synchronises
/// the writes, and nothing at EL1 computes with the keys.
fn pmap_setpauthkeys(pm: &Pmap) {
    let have = PAUTH[cpu_number()].load(Ordering::Relaxed);
    if have == 0 {
        return;
    }
    let [
        ia_lo,
        ia_hi,
        da_lo,
        da_hi,
        ib_lo,
        ib_hi,
        db_lo,
        db_hi,
        ga_lo,
        ga_hi,
    ] = pm.exec_keys();
    if have & PAUTH_ADDR != 0 {
        // SAFETY: `APIAKey`, `APDAKey`, `APIBKey` and `APDBKey`, low and high, by encoding (the
        // assembler wants the pauth extension for the names). They exist on this CPU, so no
        // write is undefined: the bit was set by `pauth_claim`, which `cpu_init` alone calls,
        // on the CPU it initialises, with an answer `init_plan` gives only when that CPU's own
        // `ID_AA64ISAR1`/`ISAR2` name an address authentication algorithm. The bit read is
        // this CPU's and stays so until the last write: a thread leaves its CPU only through
        // the context switch, and nothing between the read and the writes sleeps or switches.
        // The registers change only what the `PAC*` and `AUT*` instructions compute, and the
        // kernel executes none: it is built without branch protection and no assembly of the
        // image has one; so no address or return of EL1 is signed under the old key. No memory
        // is touched, no stack, no flag.
        unsafe {
            core::arch::asm!(
                "msr s3_0_c2_c1_0, {ia_lo}",
                "msr s3_0_c2_c1_1, {ia_hi}",
                "msr s3_0_c2_c2_0, {da_lo}",
                "msr s3_0_c2_c2_1, {da_hi}",
                "msr s3_0_c2_c1_2, {ib_lo}",
                "msr s3_0_c2_c1_3, {ib_hi}",
                "msr s3_0_c2_c2_2, {db_lo}",
                "msr s3_0_c2_c2_3, {db_hi}",
                ia_lo = in(reg) ia_lo,
                ia_hi = in(reg) ia_hi,
                da_lo = in(reg) da_lo,
                da_hi = in(reg) da_hi,
                ib_lo = in(reg) ib_lo,
                ib_hi = in(reg) ib_hi,
                db_lo = in(reg) db_lo,
                db_hi = in(reg) db_hi,
                options(nomem, nostack, preserves_flags),
            );
        }
    }
    if have & PAUTH_GENERIC != 0 {
        // SAFETY: `APGAKey`, low and high, by encoding. The argument of the block above with
        // the generic key's bit, which `init_plan` gives only when this CPU's `ID_AA64ISAR1`/
        // `ISAR2` name a generic authentication algorithm, and with `PACGA`, the one
        // instruction that computes with it, which the kernel does not execute either.
        unsafe {
            core::arch::asm!(
                "msr s3_0_c2_c3_0, {ga_lo}",
                "msr s3_0_c2_c3_1, {ga_hi}",
                ga_lo = in(reg) ga_lo,
                ga_hi = in(reg) ga_hi,
                options(nomem, nostack, preserves_flags),
            );
        }
    }
}

/// `setregs`' `pmap_setpauthkeys(pm)`: the running process's new keys on this CPU, whose
/// interrupts are masked meanwhile. A switch before or after it loads the same keys, from
/// `pm`.
pub(crate) fn setpauthkeys_current(pm: &Pmap) {
    let _off = intr_disable();
    pmap_setpauthkeys(pm);
}

/// `pmap_steal_memory`'s out-parameters without `pmap_virtual_space`'s side effect: the free
/// kernel virtual range, for the kernel's `pmap_virtual_space`, which `uvm_page_init` calls
/// after it stole its memory (this module's forbids further stealing of vp tables). The range is
/// uvm's from this call on: no device space is stolen from `virtual_avail` after it
/// ([`steal_va`]).
fn stolen_bounds() -> (Vaddr, Vaddr) {
    VIRTUAL_AVAIL_HANDED.store(true, Ordering::Relaxed);
    (
        Vaddr::new(VIRTUAL_AVAIL.load(Ordering::Relaxed)),
        Vaddr::new(VM_MAX_KERNEL_ADDRESS),
    )
}

impl Pmap {
    /// `setregs`' `pm_guarded`: `ATTR_GP` on this user pmap's executable pages (branch target
    /// identification), or not (`EXEC_NOBTCFI`). Panics on the kernel pmap.
    pub(crate) fn set_guarded(&self, guarded: bool) {
        if self.is_kernel() {
            hal_panic(format_args!("setregs: the kernel pmap"));
        }
        self.md
            .guarded
            .store(if guarded { ATTR_GP } else { 0 }, Ordering::Relaxed);
    }
}

impl PmapBackend for Backend {
    /// The boot loader's direct map (see the deviations).
    const HAVE_PMAP_DIRECT: bool = true;
    const PMAP_STEAL_MEMORY: bool = true;
    const PMAP_WC: usize = PMAP_WC as usize;
    const PMAP_NOCACHE: usize = PMAP_NOCACHE as usize;
    const PMAP_NOMMU: bool = false;
    /// `PTE_RPGN`'s: 2^48.
    const PA_LIMIT: usize = PA_LIMIT;
    const POOL_WCHAN: &'static str = "pmap";
    const POOL_IPL: i32 = IPL_NONE;
    const POOL_FLAGS: i32 = 0;
    const POOL_LOWAT: u32 = 2;

    fn kernel() -> &'static Pmap {
        &KERNEL_PMAP
    }

    /// `pmap_bootstrap`: copies the boot loader's top kernel tables into the kernel pmap, maps
    /// the image by section in tables of its own and switches to them (see the redesign and
    /// the deviations), probes the ASIDs, reserves `vmmap`; the first free kernel virtual
    /// address.
    fn bootstrap(p: &BootstrapParams) -> (Paddr, Vaddr) {
        set_direct_map(p.direct_base, p.direct_end);
        let Some(img) = p.image else {
            hal_panic(format_args!("pmap_bootstrap: no kernel image"));
        };
        if !image_layout_ok(&img) {
            hal_panic(format_args!(
                "pmap_bootstrap: the image's sections cannot be mapped ({img:x?})"
            ));
        }
        IMAGE[0].store(img.start.as_usize(), Ordering::Relaxed);
        IMAGE[1].store(img.end.as_usize(), Ordering::Relaxed);
        IMAGE[2].store(img.phys_off, Ordering::Relaxed);
        IMAGE[3].store(img.text_end.as_usize(), Ordering::Relaxed);
        let pages = KERNEL_PMAP.pages();

        let (tcr, ttbr1, mmfr0): (u64, u64, u64);
        // SAFETY: reading system registers has no side effect and touches no memory; all
        // three are readable at EL1.
        unsafe {
            core::arch::asm!(
                "mrs {tcr}, tcr_el1",
                "mrs {ttbr1}, ttbr1_el1",
                "mrs {mmfr0}, id_aa64mmfr0_el1",
                tcr = out(reg) tcr,
                ttbr1 = out(reg) ttbr1,
                mmfr0 = out(reg) mmfr0,
                options(nomem, nostack, preserves_flags),
            );
        };
        if tcr_t1sz(tcr) != T1SZ_4LEVEL {
            hal_panic(format_args!(
                "pmap_bootstrap: TTBR1_EL1 walk is not 4-level (TCR_EL1.T1SZ != 16)"
            ));
        }
        let l0_pa = Paddr::new((ttbr1 & TTBR_BADDR_MASK) as usize);

        // KERNEL IS ASSUMED TO BE 39 bits (or less) in the C; here the boot loader's four-level
        // tables are copied into vp tables (see the deviations).
        let (vp0, tramp) = pmap_steal_roots(pages);
        copy_frame(l0_pa, vp0.hw);

        let kslot = vp_idx(0, VM_MIN_KERNEL_ADDRESS);
        // The direct map's level-0 slots (the boot loader's tables below them, see the
        // deviations): never executable, at EL1 or EL0, whatever its leaves say (a loader's
        // are never checked; locore0.S's blocks are ATTR_XN already). Nothing executes from
        // the direct map: the image and kernel_map are slot 511's, the switch's identity page
        // is the lower half's.
        let (first, last) = (
            vp_idx(0, p.direct_base.as_usize()),
            vp_idx(0, p.direct_end.as_usize() - 1),
        );
        if first > last || last >= kslot {
            hal_panic(format_args!(
                "pmap_bootstrap: the direct map overlaps the kernel's level-0 slot"
            ));
        }
        for i in first..=last {
            let e = vp0.entry(i);
            let d = e.load(Ordering::Relaxed);
            if d & Lx_TYPE_MASK == Lx_TYPE_PT {
                e.store(d | Lx_PT_PXN | Lx_PT_XN, Ordering::Relaxed);
            } else if d & Lx_TYPE_MASK == Lx_TYPE_S {
                // A valid level-0 entry that is not a table is a block (only with TCR.DS): its
                // execute rights could not be taken away here, so refuse it.
                hal_panic(format_args!(
                    "pmap_bootstrap: the direct map's level-0 entry {i} is a block"
                ));
            }
        }
        let l1_desc = vp0.entry(kslot).load(Ordering::Relaxed);
        if l1_desc & Lx_TYPE_MASK != Lx_TYPE_PT {
            hal_panic(format_args!(
                "pmap_bootstrap: level-0 entry {kslot} is not a table"
            ));
        }
        let Some(vp1) = pmap_kvp_alloc(pages) else {
            hal_panic(format_args!("pmap_bootstrap: out of memory"));
        };
        copy_frame(Paddr::new((l1_desc & PTE_RPGN) as usize), vp1.hw);
        vp0.set_child(kslot, vp1);

        // pmap_map_stolen: the image by section, in tables of its own that replace the boot
        // loader's entry for its gigabyte in the copy (a table descriptor with no software
        // child: no walk of ours descends there; the leaves decide).
        let image = img.start.as_usize();
        if vp_idx(0, image) != kslot {
            hal_panic(format_args!(
                "pmap_bootstrap: the image is outside the kernel's level-0 slot"
            ));
        }
        let l2 = pmap_map_stolen(pages, &img);
        vp1.entry(vp_idx(1, image))
            .store(l2.as_usize() as u64 | Lx_TYPE_PT, Ordering::Release);

        let pm = &KERNEL_PMAP;
        pm.md
            .root_sw
            .store(vp0.sw.as_usize() as u64, Ordering::Release);
        pm.md
            .root_hw
            .store(vp0.hw.as_usize() as u64, Ordering::Release);
        pm.md.four_level.store(true, Ordering::Relaxed);
        pm.md.privileged.store(true, Ordering::Relaxed);
        pm.md.active.store(1, Ordering::Relaxed);
        pm.md.guarded.store(ATTR_GP, Ordering::Relaxed);
        pm.md.set_asid(0);

        // pmap_tramp: privileged (its leaves are the kernel's, EL1 only), four-level as the
        // kernel's, empty until `postinit`; its lock is `pm_mtx` (`Locked::of`).
        let tp = &PMAP_TRAMP;
        if tp.pages.set(pages).is_err() {
            hal_panic(format_args!("pmap_bootstrap: pmap_tramp has a provider"));
        }
        tp.md
            .root_sw
            .store(tramp.sw.as_usize() as u64, Ordering::Release);
        tp.md
            .root_hw
            .store(tramp.hw.as_usize() as u64, Ordering::Release);
        tp.md.active.store(1, Ordering::Relaxed);
        tp.md.guarded.store(ATTR_GP, Ordering::Relaxed);
        tp.md.set_asid(0);
        // ASID 0 is the kernel's (its pair's odd member, the trampoline's); the width from
        // id_aa64mmfr0_el1.
        asid::probe(mmfr0, tcr);

        // SAFETY: the fields written (indices 2, 3, 4) are the ones no mapping uses yet: the
        // boot loader's and the image's use 0 and 1 (`include/pte.rs`, deviations), the boot
        // glue's device map 2 with the value written here; the `isb` makes the new attributes
        // visible before any mapping with them is entered.
        unsafe {
            core::arch::asm!(
                "mrs {m}, mair_el1",
                "and {m}, {m}, {keep}",
                "orr {m}, {m}, {set}",
                "msr mair_el1, {m}",
                "isb",
                m = out(reg) _,
                keep = in(reg) MAIR_KEEP,
                set = in(reg) MAIR_SET,
                options(nostack, preserves_flags),
            );
        };

        // Every kernel mapping non-global, as the C's (see the redesign).
        pmap_kernel_nonglobal(vp0.hw);

        // switch_mmu_kernel_table(pt1pa): the switch routine at its physical address, through
        // an identity table that maps its page alone (see the redesign), with the kernel's
        // ASID 0 and CnP clear. No "all mapped" line (see the deviations).
        let routine = switch_routine_va().wrapping_add(img.phys_off);
        if routine & PAGE_MASK > PAGE_SIZE - SWITCH_ROUTINE_LEN || routine >> 48 != 0 {
            hal_panic(format_args!(
                "pmap_bootstrap: the switch routine at {routine:#x} is not on one page"
            ));
        }
        let id = pmap_identity_table(pages, routine);
        SWITCH_ROUTINE_PA.store(routine as u64, Ordering::Release);
        SWITCH_IDENTITY.store(id.as_usize() as u64, Ordering::Release);
        switch_mmu_kernel_table();

        // The empty lower-half table the C keeps in pm_pt0pa (`init_lower_half` loads it).
        let pt0pa = pmap_steal_table(pages);
        pm.md
            .pt0pa
            .store(pt0pa.as_usize() as u64, Ordering::Release);

        // pmap_avail_fixup: nothing to fix up, uvm has the memory already (see the
        // deviations).
        asid::set_curpm(pm);

        let vstart = VM_MIN_KERNEL_ADDRESS;
        VMMAP.store(vstart, Ordering::Relaxed);
        let vstart = vstart + VMMAP_SIZE;
        VIRTUAL_AVAIL.store(vstart, Ordering::Relaxed);

        (p.first_avail, Vaddr::new(vstart))
    }

    /// `pmap_init`'s pools (the user pmaps' is `hal::vm::pmap::init`'s); the `TTBR0_EL1` switch is
    /// [`init_lower_half`]'s (see the deviations).
    fn init() {
        if PMAP_PTED_POOL.init(IPL_VM, 0, "pted").is_err() {
            hal_panic(format_args!("pmap_init: the pted pool"));
        }
        PMAP_PTED_POOL.set_lowat(20);
        // pmap_vp_pool: the vp tables come from the page provider (see the redesign).
        PMAP_INITIALIZED.store(true, Ordering::Release);
    }

    fn init_percpu() {
        PMAP_PTED_POOL.cache_init();
    }

    fn initialized() -> bool {
        PMAP_INITIALIZED.load(Ordering::Acquire)
    }

    /// `VM_MAXUSER_ADDRESS`, or the EFI pmap's `1 << EFI_SPACE_BITS`.
    fn va_limit(pmap: &Pmap) -> Vaddr {
        Vaddr::new(pmap.md.limit)
    }

    /// `pmap_create`'s machine part (`pmap_pinit`): a full level-1 table (user pmaps are
    /// three-level, `USER_SPACE_BITS` 39), which `pm_pt0pa` names.
    fn create(_stats: &PmapStatistics, pages: &'static dyn PhysPages) -> Option<PmapMd> {
        let root = pmap_kvp_alloc(pages)?;
        Some(PmapMd::with(
            root.hw.as_usize() as u64,
            root.sw.as_usize() as u64,
            false,
            false,
            false,
            VM_MAXUSER_ADDRESS,
        ))
    }

    /// `efi_map_runtime`'s pmap: `pmap_create`'s table read as level 0 (`have_4_level_pt`),
    /// privileged.
    fn create_efi(_stats: &PmapStatistics, pages: &'static dyn PhysPages) -> Option<PmapMd> {
        let root = pmap_kvp_alloc(pages)?;
        Some(PmapMd::with(
            root.hw.as_usize() as u64,
            root.sw.as_usize() as u64,
            true,
            true,
            true,
            1 << EFI_SPACE_BITS,
        ))
    }

    fn mappings(pmap: &Pmap) -> usize {
        pmap.md.mapped.load(Ordering::Acquire)
    }

    fn destroy(pmap: &mut Pmap) {
        Self::release(pmap, || {});
    }

    /// `pmap_release` + `pmap_free_asid`: the ASIDs back (their TLB entries dropped on every
    /// CPU) and every table to the provider (`pmap_vp_destroy`). No reference to the pmap is
    /// left: this is its last handle's end, and `pmap_page_protect` holds a counted one. Done
    /// once: nothing is left to do for a pmap without a root.
    fn release(pmap: &Pmap, pause: fn()) {
        let Some(root) = pmap.md.root() else {
            return;
        };
        if asid::loaded_anywhere(pmap) {
            hal_panic(format_args!("pmap_destroy: the pmap is loaded on a CPU"));
        }
        // This order carries the ASID rollover's soundness (`asid.rs`): the check above (its
        // Acquire loads pair with `set_curpm`'s Release stores) and then `pmap_free_asid`, which
        // takes `pmap_asid_mtx`, both come before any table or the pool item is freed, so a
        // rollover that read this pmap from a CPU's record still holds the lock until it is
        // done with it. Never swap it back to the C's release-then-free.
        pmap_free_asid(pmap);
        let Some(&pages) = pmap.pages.get() else {
            return;
        };
        let top = usize::from(!pmap.md.four_level());
        // No lock, as in the C: nothing else reaches the tables, and no slot holds a
        // descriptor to take back (the drop's check of `mapped`).
        vp::destroy(root, top, &mut |t| {
            pages.free_ptp(t.hw);
            pages.free_ptp(t.sw);
            pause(); // no lock is held, and no table names this one any more
        });
        pages.free_ptp(root.hw);
        pages.free_ptp(root.sw);
        pmap.md.root_hw.store(0, Ordering::Release);
        pmap.md.root_sw.store(0, Ordering::Release);
    }

    /// `pmap_enter`; on the kernel pmap, `PROT_EXEC` panics (see the deviations).
    fn enter(pmap: &Pmap, va: Vaddr, pa: Paddr, prot: VmProt, flags: i32) -> Result<(), Errno> {
        if pmap.is_kernel() {
            refuse_kernel_exec("pmap_enter", va, prot);
        }
        pmap_enter(pmap, va.as_usize(), pa.as_usize(), prot, flags)
    }

    fn remove(pmap: &Pmap, sva: Vaddr, eva: Vaddr) {
        pmap_remove(pmap, sva.as_usize(), eva.as_usize());
    }

    fn protect(pmap: &Pmap, sva: Vaddr, eva: Vaddr, prot: VmProt) {
        pmap_protect(pmap, sva.as_usize(), eva.as_usize(), prot);
    }

    /// `pmap_extract`: get the physical page address for the given pmap/virtual address (the
    /// kernel's direct map and image through their offsets, see the deviations).
    fn extract(pmap: &Pmap, va: Vaddr) -> Option<Paddr> {
        if pmap.is_kernel() {
            if let Some(pa) = direct_unmap(va) {
                return Some(pa);
            }
            let (start, end) = (
                IMAGE[0].load(Ordering::Relaxed),
                IMAGE[1].load(Ordering::Relaxed),
            );
            if start <= va.as_usize() && va.as_usize() < end {
                let off = IMAGE[2].load(Ordering::Relaxed);
                return Some(Paddr::new(va.as_usize().wrapping_add(off)));
            }
        }
        let locked = pmap_lock(pmap);
        let va = va.as_usize();
        let l3 = pmap_vp_lookup(pmap, va)?;
        let pted = l3.pted(&locked).filter(|t| pted_valid(t))?;
        Some(Paddr::new(
            (pted.pte.load(Ordering::Relaxed) & PTE_RPGN) as usize | (va & PAGE_MASK),
        ))
    }

    /// `pmap_unwire`: clears the wired bit of the mapping at `va`.
    fn unwire(pmap: &Pmap, va: Vaddr) {
        let locked = pmap_lock(pmap);
        let Some(l3) = pmap_vp_lookup(pmap, va.as_usize()) else {
            return;
        };
        if let Some(pted) = l3.pted(&locked) {
            pmap_set_wired(pmap, pted, false);
        }
    }

    /// `pmap_kenter_pa`: write-back unless `pa` carries `PMAP_NOCACHE` or `PMAP_DEVICE`.
    fn kenter(va: Vaddr, pa: Paddr, prot: VmProt) {
        pmap_kenter(va, pa, prot, cache_of_pa(pa.as_usize()));
    }

    /// `pmap_kremove`: remove kernel (`pmap_kernel()`) mappings.
    fn kremove(va: Vaddr, len: Vsize) {
        let va = va.as_usize();
        for i in 0..len.as_usize() >> PAGE_SHIFT {
            pmap_kremove_pg(va + i * PAGE_SIZE);
        }
    }

    /// `pmap_setttb`'s body: if the generation of the ASID for the new pmap doesn't match the
    /// current generation, allocate a new ASID; the pointer authentication keys, for every pmap
    /// but the kernel's; then the empty table first, so no translation of the old address space
    /// is cached under the new ASID, and `cpu_setttb`.
    fn load(pmap: &Pmap) {
        if pmap.md.root().is_none() {
            hal_panic(format_args!("pmap_setttb: a pmap without tables"));
        }
        if pmap.md.efi {
            hal_panic(format_args!("pmap_setttb: the EFI pmap"));
        }
        if ptr::eq(pmap, &raw const PMAP_TRAMP) {
            hal_panic(format_args!("pmap_setttb: pmap_tramp"));
        }
        if !pmap.is_kernel() && pmap.md.asid() & !PMAP_ASID_MASK != asid::generation() {
            pmap_allocate_asid(pmap);
        }
        if !pmap.is_kernel() {
            pmap_setpauthkeys(pmap);
        }
        ttbr0_empty();
        cpu_setttb(pmap);
        asid::set_curpm(pmap);
    }

    /// `pmap_activate`'s count: one more thread uses it.
    fn activate(pmap: &Pmap) {
        pmap.md.active.fetch_add(1, Ordering::Relaxed);
    }

    /// `pmap_deactivate`: the lower half back to the empty table and one thread less; nothing
    /// when none was counted.
    fn deactivate(pmap: &Pmap) {
        if pmap.md.active.load(Ordering::Relaxed) == 0 {
            return;
        }
        ttbr0_empty();
        pmap.md.active.fetch_sub(1, Ordering::Relaxed);
    }

    /// `pmap_purge`: called by the last thread of an exiting process. There is a theoretical
    /// chance that our sibling threads are still making their way through the tail end of
    /// exit1(); make absolutely sure they have made it past the point where they disable their
    /// userland page tables. Then its ASIDs out of every TLB, so the teardown that follows
    /// needs no more flushes.
    fn purge(pmap: &Pmap) {
        while pmap.md.active.load(Ordering::Acquire) != 1 {
            core::hint::spin_loop();
        }
        ttbr0_empty();
        let asid = pmap.md.asid();
        cpu_tlb_flush_asid_all(tlbi_asid(asid));
        cpu_tlb_flush_asid_all(tlbi_asid(asid | ASID_USER));
        pmap.md
            .pt0pa
            .store(KERNEL_PMAP.md.pt0pa(), Ordering::Release);
        pmap.md.active.store(0, Ordering::Release);
    }

    /// `pmap_proc_iflush`: each page of `[va, va + len)` synced through its direct-map alias
    /// (see the deviations).
    fn proc_iflush(pmap: &Pmap, va: Vaddr, len: Vsize) {
        let mut va = va.as_usize();
        let mut len = len.as_usize();
        while len > 0 {
            // add one to always round up to the next page
            let clen = (round_page(va + 1) - va).min(len);
            let off = va - trunc_page(va);
            // A frame that is not a managed page (device memory) is not instruction-cached and
            // may lie outside the direct map (see the deviations).
            if let Some(pa) = Self::extract(pmap, Vaddr::new(trunc_page(va)))
                && pmap
                    .pages()
                    .md_of(Paddr::new(pa.as_usize() & PMAP_PA_MASK))
                    .is_some()
            {
                cpu_icache_sync_range(direct_map(pa).as_usize() + off, clen);
            }

            len -= clen;
            va += clen;
        }
    }

    fn page_protect(md: &PageMd, prot: VmProt) {
        pmap_page_protect(md, prot);
    }

    /// `pmap_clear_modify`: drops write access from every mapping, so the next write is seen.
    fn clear_modify(md: &PageMd) -> bool {
        pmap_clear_attrs(md, PG_PMAP_MOD, PROT_WRITE)
    }

    fn clear_reference(md: &PageMd) -> bool {
        pmap_clear_attrs(md, PG_PMAP_REF, PROT_MASK)
    }

    fn is_modified(md: &PageMd) -> bool {
        md.attrs.load(Ordering::Relaxed) & PG_PMAP_MOD != 0
    }

    fn is_referenced(md: &PageMd) -> bool {
        md.attrs.load(Ordering::Relaxed) & PG_PMAP_REF != 0
    }

    /// `pmap_zero_page`: `pagezero_cache` through the direct map.
    fn zero_page(pa: Paddr) {
        zero_frame(pa);
    }

    /// `pmap_copy_page`: through the direct map.
    fn copy_page(src: Paddr, dst: Paddr) {
        copy_frame(src, dst);
    }

    /// `pmap_steal_memory` (not in the C, see the deviations): `size` bytes of free physical
    /// memory, zeroed, through the direct map.
    fn steal_memory(pages: &'static dyn PhysPages, size: Vsize) -> Vaddr {
        let size = round_page(size.as_usize());
        let npg = atop(size);
        if npg == 0 {
            // No page taken would still hand out an address (the front refuses the sizes
            // that round to none; this keeps the backend's own contract).
            hal_panic(format_args!("pmap_steal_memory: no page"));
        }
        let Some(pa) = pages.steal(npg) else {
            hal_panic(format_args!(
                "pmap_steal_memory: unable to allocate region with size {size:#x}"
            ));
        };
        for i in 0..npg {
            zero_frame(Paddr::new(pa.as_usize() + i * PAGE_SIZE));
        }
        direct_map(pa)
    }

    /// `pmap_virtual_space`: the free kernel virtual range; prevents further KVA stealing.
    fn virtual_space() -> (Vaddr, Vaddr) {
        PMAP_VIRTUAL_SPACE_CALLED.store(true, Ordering::Relaxed);
        stolen_bounds()
    }

    fn stolen_bounds() -> (Vaddr, Vaddr) {
        stolen_bounds()
    }

    fn init_lower_half() {
        init_lower_half();
    }

    fn postinit() {
        postinit();
    }

    /// `pmap_growkernel`: makes the kernel's vp tables and descriptors reach `maxkvaddr`, the
    /// table descriptors of the managed range with `Lx_PT_PXN` (see the deviations).
    fn growkernel(maxkvaddr: Vaddr) -> Vaddr {
        let maxkvaddr = maxkvaddr.as_usize();
        // Not strictly necessary, but we use an interrupt-safe map and uvm asserts that we're
        // at IPL_VM: the lock's level.
        let mut g = GROW.lock();
        if maxkvaddr <= g.maxkvaddr {
            return Vaddr::new(g.maxkvaddr);
        }
        let pm = &KERNEL_PMAP;
        let pages = pm.pages();
        let Some(vp1) = pm.md.root().and_then(|r| r.child(vp_idx(0, g.maxkvaddr))) else {
            hal_panic(format_args!(
                "pmap_growkernel: no level-1 table for the kernel range"
            ));
        };

        'fail: {
            for i in vp_idx(1, g.maxkvaddr)..=vp_idx(1, maxkvaddr - 1) {
                // Never executable at EL1 below a level-1 slot of the managed range.
                let pxn = if kernel_map_slot(i) { Lx_PT_PXN } else { 0 };
                let vp2 = if let Some(t) = vp1.child(i) {
                    t
                } else {
                    let Some(t) = pmap_kvp_alloc(pages) else {
                        break 'fail;
                    };
                    vp1.set_child_with(i, t, pxn);
                    t
                };

                let lb_idx2 = if i == vp_idx(1, g.maxkvaddr) {
                    vp_idx(2, g.maxkvaddr)
                } else {
                    0
                };
                let ub_idx2 = if i == vp_idx(1, maxkvaddr - 1) {
                    vp_idx(2, maxkvaddr - 1)
                } else {
                    VP_IDX2_CNT - 1
                };

                for j in lb_idx2..=ub_idx2 {
                    let vp3 = if let Some(t) = vp2.child(j) {
                        t
                    } else {
                        let Some(t) = pmap_kvp_alloc(pages) else {
                            break 'fail;
                        };
                        vp2.set_child_with(j, t, pxn);
                        t
                    };

                    for k in 0..VP_IDX3_CNT {
                        if !vp3.kernel_slot_full(k) {
                            let Some(pted) = pmap_kpted_alloc(&mut g, pages) else {
                                break 'fail;
                            };
                            vp3.set_kernel_slot(k, pted);
                            g.maxkvaddr += PAGE_SIZE;
                        }
                    }
                }
            }
            kassert!(g.maxkvaddr >= maxkvaddr);
        }
        Vaddr::new(g.maxkvaddr)
    }

    fn direct_map(pa: Paddr) -> Vaddr {
        direct_map(pa)
    }

    fn direct_unmap(va: Vaddr) -> Option<Paddr> {
        direct_unmap(va)
    }

    /// No `pmap_flush_cache` in the C's arm64: the data cache written back and invalidated over
    /// the range (`cpu_dcache_wbinv_range`), for the callers amd64's has.
    fn flush_cache(va: Vaddr, len: Vsize) {
        cpu_dcache_wbinv_range(va.as_usize(), len.as_usize());
    }

    /// `pmap_kenter_cache`: enter a kernel mapping with the given cache mode.
    fn kenter_cache(va: Vaddr, pa: Paddr, prot: VmProt, cacheable: i32) {
        pmap_kenter(va, pa, prot, cacheable);
    }

    /// `generic_space_map`'s `pmap_kenter_cache(va, pa, PROT_READ | PROT_WRITE, cache)` with
    /// the memory type `cache` names.
    fn kenter_device(va: Vaddr, pa: Paddr, cache: DevCache) {
        let cache = match cache {
            DevCache::Device => PMAP_CACHE_DEV_NGNRNE,
            DevCache::Posted => PMAP_CACHE_DEV_NGNRE,
            DevCache::Uncached => PMAP_CACHE_CI,
            DevCache::Cacheable => PMAP_CACHE_WB,
        };
        pmap_kenter(va, pa, PROT_READ | PROT_WRITE, cache);
    }

    /// The next `len` bytes of `vmmap` (see the deviations), taken by a compare-and-swap so
    /// that two callers never get the same space, and the kernel's tables grown to cover them
    /// (`pmap_growkernel`, as LZ's `generic_space_map`). Past the window's end, while the
    /// kernel's virtual range has not been handed to uvm ([`stolen_bounds`]), the space is
    /// stolen from `virtual_avail` ([`steal_va`]), as the C's `pmap_bootstrap_bs_map` steals
    /// it for the early console (`machdep.c:1186`): a frame buffer larger than the window maps
    /// there. `None` before the bootstrap set the cursor, and past the window once uvm has the
    /// range.
    fn device_va(len: usize) -> Option<Vaddr> {
        let end = VM_MIN_KERNEL_ADDRESS + VMMAP_SIZE;
        let va = VMMAP
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |va| {
                va.checked_add(len).filter(|&e| va != 0 && e <= end)
            })
            .ok()
            .or_else(|| steal_va(len))?;
        let _ = Self::growkernel(Vaddr::new(va + len));
        Some(Vaddr::new(va))
    }

    /// `vmmap` and what [`device_va`](Self::device_va) stole after it: the kernel virtual
    /// space below `virtual_avail`, never an allocator's.
    fn in_device_window(va: Vaddr) -> bool {
        (VM_MIN_KERNEL_ADDRESS..VIRTUAL_AVAIL.load(Ordering::Relaxed)).contains(&va.as_usize())
    }

    /// The image's frames: its virtual range moved by its physical offset (see the deviations;
    /// none before the bootstrap recorded it).
    fn in_kernel_image(pa: Paddr) -> bool {
        let (start, end, off) = (
            IMAGE[0].load(Ordering::Relaxed),
            IMAGE[1].load(Ordering::Relaxed),
            IMAGE[2].load(Ordering::Relaxed),
        );
        (start.wrapping_add(off)..end.wrapping_add(off)).contains(&pa.as_usize())
    }

    /// The text's bounds the bootstrap recorded (`image_layout_ok` checked `start < text_end`),
    /// none before it.
    fn kernel_text() -> Option<(Vaddr, Vaddr)> {
        let (start, text_end) = (
            IMAGE[0].load(Ordering::Relaxed),
            IMAGE[3].load(Ordering::Relaxed),
        );
        (start != 0).then(|| (Vaddr::new(start), Vaddr::new(text_end)))
    }

    /// `pmap_fault_fixup`: this function exists to do software referenced/modified emulation.
    /// Its purpose is to tell the caller that a fault was generated either for this emulation,
    /// or to tell the caller that it's a legit fault.
    fn fault_fixup(pmap: &Pmap, va: Vaddr, ftype: VmProt) -> bool {
        pmap_fault_fixup(pmap, va.as_usize(), ftype)
    }

    fn is_current(pmap: &Pmap) -> bool {
        super::is_curpm(pmap)
    }
}

// The PTE bits (`ap_bits_user`, `ap_bits_kern`): what the tables grant by construction.
const _: () = {
    let mut prot = 1;
    while prot < 8 {
        let user = AP_BITS_USER[prot];
        let kern = AP_BITS_KERN[prot];
        // The kernel never executes a user page; EL0 never executes a kernel page.
        assert!(user & ATTR_PXN != 0);
        assert!(kern & ATTR_UXN != 0);
        // Every granted page is accessed already (no access-flag fault).
        assert!(user & ATTR_AF != 0 && kern & ATTR_AF != 0);
        // EL0 reads user pages (AP[1] set) but the execute-only ones (`PROT_EXEC` alone:
        // AP 0b10, EL0 may fetch, not load), never kernel ones (AP[1] clear).
        assert!((user & attr_ap(1) != 0) == (prot as i32 != PROT_EXEC));
        assert!(kern & attr_ap(1) == 0);
        // Writable exactly when PROT_WRITE (AP[2], the read-only bit, clear).
        let writable = prot as i32 & PROT_WRITE != 0;
        assert!((user & attr_ap(2) == 0) == writable);
        assert!((kern & attr_ap(2) == 0) == writable);
        // Executable exactly when PROT_EXEC: UXN for EL0, PXN for EL1.
        let exec = prot as i32 & PROT_EXEC != 0;
        assert!((user & ATTR_UXN == 0) == exec);
        assert!((kern & ATTR_PXN == 0) == exec);
        prot += 1;
    }
    assert!(AP_BITS_USER[0] == 0 && AP_BITS_KERN[0] == 0);
    // The MAIR indices the cache modes select are the ones the bootstrap writes or keeps.
    assert!(MAIR_SET & !MAIR_KEEP == MAIR_SET);
    assert!(PTE_ATTR_DEV_NGNRNE == 2 && PTE_ATTR_CI == 3 && PTE_ATTR_WT == 4);
    assert!(PTE_ATTR_WB == 0 && PTE_ATTR_DEV_NGNRE == 1);
    // The kernel leaves (`layout.rs`'s `kernel_leaf`: the image, the identity page) carry no
    // branch-target guard; their host tests check the rest.
    let pa = 0x4000_0000;
    assert!(kernel_leaf(pa, PROT_READ | PROT_EXEC) & ATTR_GP == 0);
    assert!(kernel_leaf(pa, PROT_READ) & ATTR_GP == 0);
    assert!(kernel_leaf(pa, PROT_READ | PROT_WRITE) & ATTR_GP == 0);
    // `Lx_PT_PXN` and `Lx_PT_XN` are table descriptors' bits the walks ignore: above the output
    // address (`Table::child`'s `PTE_RPGN`), outside the type bits.
    assert!((Lx_PT_PXN | Lx_PT_XN) & (PTE_RPGN | Lx_TYPE_MASK) == 0);
};

/* </CODE> */

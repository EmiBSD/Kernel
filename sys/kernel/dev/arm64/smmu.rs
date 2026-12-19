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
 * Copyright (c) 2021 Patrick Wildt <patrick@blueri.se>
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
//! The ARM System MMU, versions 2 (MMU-500) and 3: `arch/arm64/dev/smmu.c`.
//!
//! Upstream: sys/arch/arm64/dev/smmu.c @ 3ce1f3f79392
//! LZ: sys/arch/arm64/dev/smmu.rs@e8249449d905
//!
//! The SMMU translates the DMA of the devices behind it. Each stream ID gets a domain
//! ([`SmmuDomain`]) with its own I/O page tables, four or three levels of 4 KB pages laid out
//! like the CPU's (`smmuvp0`..`smmuvp3`, filled by a small pmap of their own), and an extent
//! of I/O virtual addresses. A device's DMA tag becomes the domain's [`SmmuTag`], whose maps
//! take an IOVA range at their creation and enter their pages there at each load
//! ([`smmu_device_map`]), so the device sees the IOVAs in its segments. SMMUv2 points a
//! stream (by index or match register) at a context bank programmed with the tables; SMMUv3
//! writes a stream table entry pointing at a context descriptor, through its command queue.
//!
//! ## Deviations
//! - The PTE memory attribute indices are this file's own `SMMU_ATTR_*`, the indices of the
//!   MAIR the SMMU's context is programmed with (nGnRnE 0, nGnRE 1, CI 2, WB 3, WT 4, the
//!   C's `PTE_ATTR_*` values there); EmiBSD's CPU MAIR differs.
//! - The descriptor bits (`ATTR_*`, `L3_P`, `Lx_TYPE_PT`, `PTE_RPGN`, `PTE_MEMATTR_*`) and the
//!   cache modes (`PMAP_CACHE_*`) are written here with the C's values: kernel code does not
//!   reach arm64's `pte.h` and `pmap.h` ports on the host, where these tests run.
//! - Bug 449 (`docs/OPENBSD_BUGS.md`, fixed as LZ's port): the C always programs the EL2
//!   regime (`CR2.E2H`, `STE.STRW = EL2`, `TLBI_EL2_ALL/ASID/VA`), which an SMMU without
//!   `SMMU_IDR0.Hyp` (QEMU's among them) does not have: QEMU ignores the EL2 invalidations, so
//!   an unloaded map's stale IOTLB entries sent the next load's DMA to the old pages. There
//!   the C's commented-out forms are used: `STRW = NS-EL1`, no `E2H`, no `TLBI_EL2_ALL`,
//!   `TLBI_NH_ASID` and `TLBI_NH_VA`; with `Hyp` set the C's forms are kept.
//! - Bug 443, fixed: `sc_domains` is walked and appended with no lock while
//!   `smmu_domain_create` sleeps; here the lookup and the creation are under
//!   [`SmmuCore::state`]'s lock (a read lock to find, the write lock to make).
//! - Bug 444, fixed (as LZ's port): `smmu_dmamap_create` asserts that entering the levels
//!   cannot fail ("FIXME: rollback"); here a failure gives the IOVA back, drops the parent's
//!   map and answers `ENOMEM`.
//! - Bug 445, kept: `smmu_remove` is empty, a destroyed map's levels are never given back
//!   (the domain's tables only grow, bounded by its IOVA space); the per-page call to the
//!   empty function is not made.
//! - Bug 446, fixed: a v3 domain whose creation fails after its ASID and its context
//!   descriptor were taken gives both back (the ASID when it was the last one handed out).
//! - Bug 447, kept: the PRI queue's overflow prints the event queue's message.
//! - Bug 448, kept: a full command queue fails the command, and a sync waits for the
//!   consumer to reach the producer index; every command is put and synced under
//!   `sc_cmdq_mtx`, as the C.
//! - The six SMMUv3 command functions share their queue insertion ([`smmu_v3_cmd_put`]),
//!   which the C repeats in each; the commands, their order and the syncs are the C's.
//! - `smmu_v2_attach`'s bare `return 1` (no translation stages, no streams, bad bank
//!   counts) is `ENXIO`.
//! - A table's physical address is `pmap_extract`'s, or the direct map's frame on a machine
//!   that has one (amd64's `pmap_extract` answers it; arm64 has none; the host tests' pools
//!   live there): `kernel::vm::km::kernel_frame`, and the write-back `km::dcache_wb_range`
//!   (a device service reaches `hal::vm` and the machine only through `vm`, hal-check's D2).
//! - Bug 450, fixed: on an SMMU that does not snoop the CPU's caches the C writes back
//!   only the entry that points at a new table, never the new table's zeroed entries (nor
//!   the root's before its address is programmed), so the SMMU could walk stale memory;
//!   both are written back here ([`smmu_table_sync`]).
//! - Bug 2008, fixed: the C's `membar_sync()` before each queue index register write (the
//!   event and PRI queues' consumer, the command queue's producer) is `dmb sy`, which the
//!   port wrote `fence(SeqCst)` (`dmb ish`, ordered for the CPUs alone); it is
//!   `hal::dev::dma::membar_sync`, the C's instruction, since N7.11c.
//! - `smmu_dmamap_load_uio` has no counterpart: the kernel's `DmaMap` loads no uio.
//! - The tag's memory half is loaded at an IOVA when it is lent (the C's `bus_dmamem_alloc`
//!   gives the parent's frames, which a driver then loads): a block's segment is the
//!   device's address; never load it again. `load_raw` takes the CPU's addresses, so a
//!   block's segment loaded through a map would be entered as a frame; under `DIAGNOSTIC` a
//!   run inside an IOVA range the domain lent is a failed assertion
//!   ([`smmu_run_is_iova`]).
//!
//! ## Redesign
//! - The softc is [`SmmuCore`] (`smmuvar.rs`): what the attachment knows, the ID registers'
//!   numbers set once, and what creating a domain changes under one sleeping lock; the
//!   per-version hooks (`sc_domain_create`, `sc_tlbi_va`, `sc_tlb_sync_context`) are a
//!   `match` on [`SmmuCore::v3`].
//! - `smmu_device_map` no longer copies the device's `struct bus_dma_tag` with seven entries
//!   replaced: the domain's tag is a [`SmmuTag`] over the first caller's tag (`sd_dmat`, as
//!   the C), which implements the kernel's `DmaTag`. Its maps ([`SmmuMap`], the C's
//!   `struct smmu_map_state` beside the parent's map) are made, loaded and unloaded through
//!   the parent's own map, which keeps the parent's sync (the C's copied tag keeps the
//!   device's `_dmamap_sync`); the C calls the SMMU's `sc_dmat` for the create and the loads,
//!   whose bus addresses are the same physical ones on arm64. Its memory half is the
//!   parent's, mapped once at an IOVA of the domain (the C's driver does that with
//!   `bus_dmamem_alloc` and a map through the SMMU tag): the block's segment is its IOVA.
//!   A device's tag that is itself an SMMU domain's (a PCI function behind a bridge with a
//!   stream of its own) is replaced by that tag's parent (`DmaTag::iommu_parent`): the C's
//!   copy keeps the parent's entries of such a tag, so a buffer is translated once. The
//!   tag answers it itself, so no list of the SMMUs' tags is kept.
//! - The page tables are `hal::mem::ptpool` items of the core's two pools, their entries
//!   stored with one atomic store and the next level set once under the domain's
//!   `levels` lock (`sd_pmap_mtx`), read without it, as the C; `smmu_vp_enter` takes the
//!   lock only to add a level.
//! - `struct smmu_dmamem` is `hal`'s `DmaBuf` from the SMMU's own tag
//!   (`smmu_dmamem_alloc` on `sc_dmat`).
//! - Interrupt handlers are the kernel's `IntrHandler::Shared` over a counted cookie that
//!   names the leaked core (and, for a context bank, its index: `struct smmu_cb_irq`).

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering, fence};

use hal::dev::dma::{DmaBlock, DmaBuf, DmaMemory, DmaReq, DmaSeg, DmaSync};
use hal::ds::list::ListEntry;
use hal::mem::malloc::{M_NOWAIT, M_WAITOK, MArc, MArray, MBox};
use hal::mem::pool::{AnyArc, PR_NOWAIT, PR_WAITOK};
use hal::mem::ptpool::PtTable;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::Vaddr;
use sysdefs::vm::mman::{PROT_EXEC, PROT_NONE, PROT_READ, PROT_WRITE};

use crate::assert::{kassert, kpanic};
use crate::base::extent::{
    EX_CONFLICTOK, EX_NOCOALESCE, EX_NOWAIT, EX_WAITOK, Extent, ExtentRef, descr,
};
use crate::base::prf::printf;
#[allow(
    clippy::wildcard_imports,
    reason = "smmureg.h's registers, fields and commands, named as the C names them"
)]
use crate::dev::arm64::smmureg::*;
use crate::dev::arm64::smmuvar::{
    SmmuCfg, SmmuCmdq, SmmuCore, SmmuDomain, SmmuEvq, SmmuRoot, SmmuSmr, SmmuState, SmmuVp1,
    SmmuVp2, SmmuVp3,
};
use crate::dev::bus_dma::{Dir, DmaMap, DmaRef, DmaTag, MapReq, Owner};
use crate::dev::device::M_DEVBUF;
use crate::net::mbuf::Mbuf;

/// `PAGE_SIZE`: the SMMU's tables are of 4 KB pages, as the CPU's.
const PAGE_SIZE: u64 = 4096;

/// The bytes of a table's entries the SMMU walks: 512 descriptors of 8 bytes.
const VP_TABLE_BYTES: usize = 4096;
/// `PAGE_SHIFT`.
const PAGE_SHIFT: u32 = 12;

/// `SMMU_IDR0.Hyp`: the SMMU has the EL2 translation regime (bug 449).
const SMMU_V3_IDR0_HYP: u32 = 1 << 9;

/// The stage-1 MAIR index of each cache mode (`smmu_v2_domain_create`'s `SMMU_CB_MAIR0/1`,
/// `smmu_v3_domain_create`'s `cd[3]`).
const SMMU_ATTR_DEV_NGNRNE: u64 = 0;
/// See [`SMMU_ATTR_DEV_NGNRNE`].
const SMMU_ATTR_DEV_NGNRE: u64 = 1;
/// See [`SMMU_ATTR_DEV_NGNRNE`].
const SMMU_ATTR_CI: u64 = 2;
/// See [`SMMU_ATTR_DEV_NGNRNE`].
const SMMU_ATTR_WB: u64 = 3;
/// See [`SMMU_ATTR_DEV_NGNRNE`].
const SMMU_ATTR_WT: u64 = 4;

/// A stream table entry's bytes: eight double words (`8 * sizeof(uint64_t)`).
const STE_BYTES: usize = 64;

/// `PMAP_MD0` (`uvm_pmap.h`).
const PMAP_MD0: i32 = 0x40;
/// `PMAP_MD1`.
const PMAP_MD1: i32 = 0x80;
/// `PMAP_MD2`.
const PMAP_MD2: i32 = 0x100;
/// `PMAP_CACHE_CI` (arm64's `pmap.h`).
const PMAP_CACHE_CI: i32 = PMAP_MD0;
/// `PMAP_CACHE_WT`.
const PMAP_CACHE_WT: i32 = PMAP_MD1;
/// `PMAP_CACHE_WB`.
const PMAP_CACHE_WB: i32 = PMAP_MD1 | PMAP_MD0;
/// `PMAP_CACHE_DEV_NGNRNE`.
const PMAP_CACHE_DEV_NGNRNE: i32 = PMAP_MD2;
/// `PMAP_CACHE_DEV_NGNRE`.
const PMAP_CACHE_DEV_NGNRE: i32 = PMAP_MD2 | PMAP_MD0;
/// `PMAP_CACHE_BITS`.
const PMAP_CACHE_BITS: i32 = PMAP_MD0 | PMAP_MD1 | PMAP_MD2;

/// `Lx_TYPE_PT` (arm64's `pte.h`): a table descriptor.
const LX_TYPE_PT: u64 = 0x3;
/// `Lx_TABLE_ALIGN`.
const LX_TABLE_ALIGN: u64 = 4096;
/// `L3_P`: a page descriptor.
const L3_P: u64 = 0x3;
/// `ATTR_PXN`.
const ATTR_PXN: u64 = 1 << 53;
/// `ATTR_nG`.
const ATTR_NG: u64 = 1 << 11;
/// `ATTR_AF`.
const ATTR_AF: u64 = 1 << 10;
/// `SH_INNER`.
const SH_INNER: u64 = 3;
/// `PTE_RPGN`: the output address bits of a descriptor.
const PTE_RPGN: u64 = ((1 << 48) - 1) & !(PAGE_SIZE - 1);
/// `PTE_MEMATTR_DEV_NGNRNE`.
const PTE_MEMATTR_DEV_NGNRNE: u64 = 0x0;
/// `PTE_MEMATTR_DEV_NGNRE`.
const PTE_MEMATTR_DEV_NGNRE: u64 = 0x1;
/// `PTE_MEMATTR_CI`.
const PTE_MEMATTR_CI: u64 = 0x5;
/// `PTE_MEMATTR_WB`.
const PTE_MEMATTR_WB: u64 = 0xf;
/// `PTE_MEMATTR_WT`.
const PTE_MEMATTR_WT: u64 = 0xa;

/// `ATTR_SH(x)`.
const fn attr_sh(x: u64) -> u64 {
    x << 8
}

/// `ATTR_AP(x)`.
const fn attr_ap(x: u64) -> u64 {
    x << 6
}

/// `ATTR_IDX(x)`.
const fn attr_idx(x: u64) -> u64 {
    x << 2
}

/// `round_page(x)`.
const fn round_page(x: u64) -> u64 {
    (x + PAGE_SIZE - 1) & !(PAGE_SIZE - 1)
}

/// `trunc_page(x)`.
const fn trunc_page(x: u64) -> u64 {
    x & !(PAGE_SIZE - 1)
}

/// The domain's DMA tag (`sd_dmat`): maps and memory through the domain's IOVA space, over
/// the tag of the first device that asked for the domain.
pub struct SmmuTag {
    /// The domain (the C's tag cookie).
    dom: &'static SmmuDomain,
    /// The tag the SMMU's maps are made from (the device's: its sync is kept), never an
    /// SMMU's own ([`DmaTag::iommu_parent`]).
    parent: DmaRef,
    /// What [`DmaMemory::alloc`] lent: the parent's block (its mapping's address, its
    /// segment and cookie) and the IOVA range it is mapped at. Found by address on free, the
    /// cold path.
    blocks: Mutexed<Vec<SmmuBlock>>,
    /// Its copy with `BUS_DMA_COHERENT` ([`DmaTag::coherent`]), made at the first call.
    coherent: OnceStatic<&'static SmmuTag>,
}

/// A block of [`SmmuTag`]'s memory half.
struct SmmuBlock {
    /// The mapping's first byte (the block's identity).
    va: usize,
    /// The parent's segment.
    seg: DmaSeg,
    /// The parent's cookie.
    cookie: usize,
    /// The IOVA range's start.
    dva: u64,
    /// The IOVA range's length, without the guard page.
    len: u64,
    /// The bytes mapped in it (a map's `sms_loaded`).
    loaded: u64,
}

/// `struct smmu_map_state` beside the parent's map: a map of an [`SmmuTag`].
pub struct SmmuMap {
    /// The domain.
    dom: &'static SmmuDomain,
    /// The parent's map.
    inner: Box<dyn DmaMap>,
    /// `map->_dm_cookie`: the map's IOVA range, its own `M_DEVBUF` block as the C's.
    sms: MBox<SmmuMapState>,
}

/// `struct smmu_map_state` (without `sms_er`: the extent keeps its own record): the IOVA
/// range a map's segments are entered at.
#[derive(Clone, Copy, Debug, Default)]
struct SmmuMapState {
    /// `sms_dva`.
    dva: u64,
    /// `sms_len`.
    len: u64,
    /// `sms_loaded`.
    loaded: u64,
}

/// An interrupt handler's cookie: the core and, for a v2 context bank, its index
/// (`struct smmu_cb_irq`).
struct SmmuIrq {
    /// `cbi_sc`.
    core: &'static SmmuCore,
    /// `cbi_idx`.
    idx: usize,
}

/// The core of an interrupt handler's cookie.
fn irq_of(cookie: &AnyArc) -> &SmmuIrq {
    match cookie.downcast_ref::<SmmuIrq>() {
        Some(irq) => irq,
        None => kpanic(format_args!("smmu: foreign interrupt cookie")),
    }
}

/// `smmu_attach`: the two page-table pools; the rest of `struct smmu_softc` is the core's
/// fields.
fn smmu_attach(core: &'static SmmuCore) -> Result<(), Errno> {
    core.vp_pool.init(hal::cpu::intr::IPL_VM, 0, "smmu_vp")?;
    core.vp_pool.set_lowat(20);
    core.vp3_pool.init(hal::cpu::intr::IPL_VM, 0, "smmu_vp3")?;
    core.vp3_pool.set_lowat(20);
    Ok(())
}

/// `mallocarray(n, .., M_DEVBUF, M_WAITOK | M_ZERO)` of `n` copies of `v`.
fn smmu_array<T: Copy>(n: usize, v: T) -> MArray<T> {
    match MArray::new(M_DEVBUF, M_WAITOK, n, |_| v) {
        Some(a) => a,
        None => kpanic(format_args!("smmu: out of memory")),
    }
}

/// The v2 numbers `smmu_v2_attach` reads from the ID registers, or `ENXIO` for an SMMU it
/// cannot use (no translation stage, no stream, more stage-2 banks than banks).
fn smmu_v2_cfg(core: &SmmuCore) -> Result<SmmuCfg, Errno> {
    let mut cfg = SmmuCfg::default();
    let reg = smmu_gr0_read_4(core, SMMU_IDR0);
    cfg.has_s1 = reg & SMMU_IDR0_S1TS != 0;
    // Marvell's 8040 does not support 64-bit writes, hence it is not possible to invalidate
    // stage-2, because the ASID is part of the upper 32-bits and they'd be ignored.
    if core.is_ap806 {
        cfg.has_s1 = false;
    }
    cfg.has_s2 = reg & SMMU_IDR0_S2TS != 0;
    if !cfg.has_s1 && !cfg.has_s2 {
        return Err(Errno::ENXIO);
    }
    cfg.has_exids = reg & SMMU_IDR0_EXIDS != 0;

    cfg.num_streams = 1 << smmu_idr0_numsidb(reg);
    if cfg.has_exids {
        cfg.num_streams = 1 << 16;
    }
    cfg.stream_mask = (cfg.num_streams - 1) as u16;
    if reg & SMMU_IDR0_SMS != 0 {
        cfg.num_streams = smmu_idr0_numsmrg(reg) as usize;
        if cfg.num_streams == 0 {
            return Err(Errno::ENXIO);
        }
        cfg.has_smr = true;
    }

    let reg = smmu_gr0_read_4(core, SMMU_IDR1);
    cfg.pagesize = if reg & SMMU_IDR1_PAGESIZE_64K != 0 {
        64 * 1024
    } else {
        4 * 1024
    };
    cfg.numpage = 1 << (smmu_idr1_numpagendxb(reg) + 1);

    // 0 to NUMS2CB == stage-2, NUMS2CB to NUMCB == stage-1
    cfg.num_context_banks = smmu_idr1_numcb(reg) as usize;
    cfg.num_s2_context_banks = smmu_idr1_nums2cb(reg) as usize;
    if cfg.num_s2_context_banks > cfg.num_context_banks {
        return Err(Errno::ENXIO);
    }

    let reg = smmu_gr0_read_4(core, SMMU_IDR2);
    cfg.has_vmid16s = reg & SMMU_IDR2_VMID16S != 0;
    cfg.ipa_bits = match smmu_idr2_ias(reg) {
        SMMU_IDR2_IAS_32BIT => 32,
        SMMU_IDR2_IAS_36BIT => 36,
        SMMU_IDR2_IAS_40BIT => 40,
        SMMU_IDR2_IAS_42BIT => 42,
        SMMU_IDR2_IAS_44BIT => 44,
        _ => 48,
    };
    cfg.pa_bits = match smmu_idr2_oas(reg) {
        SMMU_IDR2_OAS_32BIT => 32,
        SMMU_IDR2_OAS_36BIT => 36,
        SMMU_IDR2_OAS_40BIT => 40,
        SMMU_IDR2_OAS_42BIT => 42,
        SMMU_IDR2_OAS_44BIT => 44,
        _ => 48,
    };
    cfg.va_bits = match smmu_idr2_ubs(reg) {
        SMMU_IDR2_UBS_32BIT => 32,
        SMMU_IDR2_UBS_36BIT => 36,
        SMMU_IDR2_UBS_40BIT => 40,
        SMMU_IDR2_UBS_42BIT => 42,
        SMMU_IDR2_UBS_44BIT => 44,
        _ => 48,
    };
    cfg.bypass_quirk = core.is_qcom;
    Ok(cfg)
}

/// `smmu_v2_attach(sc)`: reads the SMMU's configuration, prints it, puts every stream in
/// fault (or keeps a Qualcomm firmware's), disables every bank and enables the SMMU.
pub fn smmu_v2_attach(core: &'static SmmuCore) -> Result<(), Errno> {
    smmu_attach(core).map_err(|_| Errno::ENXIO)?;
    let cfg = smmu_v2_cfg(core)?;
    let ncb = cfg.num_context_banks;

    {
        let mut st = core.state.write();
        if cfg.has_smr {
            st.smr = Some(smmu_array(cfg.num_streams, None));
        }
        st.cb = Some(smmu_array(ncb, false));
    }
    // The numbers are the attach's from here on (a second attach of the core is refused
    // above by the pools' `EBUSY`).
    let _ = core.cfg.set(cfg);

    printf(format_args!(
        ": {} CBs ({} S2-only)",
        cfg.num_context_banks, cfg.num_s2_context_banks
    ));
    if core.is_qcom {
        // In theory we should check if bypass quirk is needed by modifying S2CR and
        // re-checking if the value is different. This does not work on the last S2CR, but on
        // the first, which is in use. Revisit this once we have other QCOM HW.
        printf(format_args!(", bypass quirk"));
        // Create special context that is turned off. This allows us to map a stream to a
        // context bank where translation is not happening, and hence bypassed.
        if let Some(cb) = core.state.write().cb.as_mut().and_then(|cb| cb.last_mut()) {
            *cb = true;
        }
        smmu_cb_write_4(core, ncb - 1, SMMU_CB_SCTLR, 0);
        smmu_gr1_write_4(core, smmu_cbar(ncb - 1), SMMU_CBAR_TYPE_S1_TRANS_S2_BYPASS);
    }
    printf(format_args!("\n"));

    // Clear Global Fault Status Register
    smmu_gr0_write_4(core, SMMU_SGFSR, smmu_gr0_read_4(core, SMMU_SGFSR));

    {
        let mut st = core.state.write();
        for i in 0..cfg.num_streams {
            // On QCOM HW we need to keep current streams running.
            if core.is_qcom
                && cfg.has_smr
                && smmu_gr0_read_4(core, smmu_smr(i)) & SMMU_SMR_VALID != 0
            {
                let reg = smmu_gr0_read_4(core, smmu_smr(i));
                if let Some(smr) = st.smr.as_mut() {
                    smr[i] = Some(SmmuSmr {
                        taken: false,
                        ss_id: ((reg >> SMMU_SMR_ID_SHIFT) & SMMU_SMR_ID_MASK) as u16,
                        ss_mask: ((reg >> SMMU_SMR_MASK_SHIFT) & SMMU_SMR_MASK_MASK) as u16,
                    });
                }
                if cfg.bypass_quirk {
                    smmu_gr0_write_4(core, smmu_s2cr(i), SMMU_S2CR_TYPE_TRANS | (ncb - 1) as u32);
                } else {
                    smmu_gr0_write_4(core, smmu_s2cr(i), SMMU_S2CR_TYPE_BYPASS | 0xff);
                }
                continue;
            }
            // Setup all streams to fault by default (the C's `#else`, bypass, is compiled
            // out)
            smmu_gr0_write_4(core, smmu_s2cr(i), SMMU_S2CR_TYPE_FAULT);
            // Disable all stream map registers
            if cfg.has_smr {
                smmu_gr0_write_4(core, smmu_smr(i), 0);
            }
        }
    }

    for i in 0..ncb {
        // Disable Context Bank
        smmu_cb_write_4(core, i, SMMU_CB_SCTLR, 0);
        // Clear Context Bank Fault Status Register
        smmu_cb_write_4(core, i, SMMU_CB_FSR, SMMU_CB_FSR_MASK);
    }

    // Invalidate TLB
    smmu_gr0_write_4(core, SMMU_TLBIALLH, !0);
    smmu_gr0_write_4(core, SMMU_TLBIALLNSNH, !0);

    if core.is_mmu500 {
        let mut reg = smmu_gr0_read_4(core, SMMU_SACR);
        if smmu_idr7_major(smmu_gr0_read_4(core, SMMU_IDR7)) >= 2 {
            reg &= !SMMU_SACR_MMU500_CACHE_LOCK;
        }
        reg |= SMMU_SACR_MMU500_SMTNMB_TLBEN | SMMU_SACR_MMU500_S2CRB_TLBEN;
        smmu_gr0_write_4(core, SMMU_SACR, reg);
        for i in 0..ncb {
            let reg = smmu_cb_read_4(core, i, SMMU_CB_ACTLR) & !SMMU_CB_ACTLR_CPRE;
            smmu_cb_write_4(core, i, SMMU_CB_ACTLR, reg);
        }
    }

    // Enable SMMU
    let mut reg = smmu_gr0_read_4(core, SMMU_SCR0);
    reg &= !(SMMU_SCR0_CLIENTPD | SMMU_SCR0_FB | SMMU_SCR0_BSU_MASK);
    // Disable bypass for unknown streams (the C's `#else`, enabling it, is compiled out)
    reg |= SMMU_SCR0_USFCFG;
    reg |= SMMU_SCR0_GFRE
        | SMMU_SCR0_GFIE
        | SMMU_SCR0_GCFGFRE
        | SMMU_SCR0_GCFGFIE
        | SMMU_SCR0_VMIDPNE
        | SMMU_SCR0_PTM;
    if cfg.has_exids {
        reg |= SMMU_SCR0_EXIDENABLE;
    }
    if cfg.has_vmid16s {
        reg |= SMMU_SCR0_VMID16EN;
    }

    smmu_v2_tlb_sync_global(core);
    smmu_gr0_write_4(core, SMMU_SCR0, reg);

    Ok(())
}

/// `smmu_v2_global_irq(cookie)`: reports and acknowledges a global fault.
pub fn smmu_v2_global_irq(cookie: &AnyArc, _irq: &hal::cpu::intr::InIrq) -> i32 {
    let core = irq_of(cookie).core;
    let reg = smmu_gr0_read_4(core, SMMU_SGFSR);
    if reg == 0 {
        return 0;
    }

    printf(format_args!(
        "{}: SGFSR 0x{:08x} SGFSYNR0 0x{:08x} SGFSYNR1 0x{:08x} SGFSYNR2 0x{:08x}\n",
        core.xname(),
        reg,
        smmu_gr0_read_4(core, SMMU_SGFSYNR0),
        smmu_gr0_read_4(core, SMMU_SGFSYNR1),
        smmu_gr0_read_4(core, SMMU_SGFSYNR2)
    ));

    smmu_gr0_write_4(core, SMMU_SGFSR, reg);

    1
}

/// `smmu_v2_context_irq(cookie)`: reports and acknowledges a context bank's fault.
pub fn smmu_v2_context_irq(cookie: &AnyArc, _irq: &hal::cpu::intr::InIrq) -> i32 {
    let cbi = irq_of(cookie);
    let core = cbi.core;
    let reg = smmu_cb_read_4(core, cbi.idx, SMMU_CB_FSR);
    if reg & SMMU_CB_FSR_MASK == 0 {
        return 0;
    }

    printf(format_args!(
        "{}: FSR 0x{:08x} FSYNR0 0x{:08x} FAR 0x{:x} CBFRSYNRA 0x{:08x}\n",
        core.xname(),
        reg,
        smmu_cb_read_4(core, cbi.idx, SMMU_CB_FSYNR0),
        smmu_cb_read_8(core, cbi.idx, SMMU_CB_FAR),
        smmu_gr1_read_4(core, smmu_cbfrsynra(cbi.idx))
    ));

    smmu_cb_write_4(core, cbi.idx, SMMU_CB_FSR, reg);

    1
}

/// A counted cookie naming `core` and context bank `idx` (0 for the global and the v3
/// interrupts) for an interrupt handler (`struct smmu_cb_irq` and the C's `sc`).
pub fn smmu_irq_cookie(core: &'static SmmuCore, idx: usize) -> AnyArc {
    let Some(c) = MArc::new(M_DEVBUF, M_WAITOK, SmmuIrq { core, idx }) else {
        kpanic(format_args!("smmu: out of memory"));
    };
    MArc::erase(c)
}

/// `smmu_v2_tlb_sync_global(sc)`.
fn smmu_v2_tlb_sync_global(core: &SmmuCore) {
    smmu_gr0_write_4(core, SMMU_STLBGSYNC, !0);
    for _ in 0..1000 {
        if smmu_gr0_read_4(core, SMMU_STLBGSTATUS) & SMMU_STLBGSTATUS_GSACTIVE == 0 {
            return;
        }
    }

    printf(format_args!("{}: global TLB sync timeout\n", core.xname()));
}

/// `smmu_v2_tlb_sync_context(dom)`.
fn smmu_v2_tlb_sync_context(dom: &SmmuDomain) {
    let core = dom.core;
    smmu_cb_write_4(core, dom.cb_idx, SMMU_CB_TLBSYNC, !0);
    for _ in 0..1000 {
        if smmu_cb_read_4(core, dom.cb_idx, SMMU_CB_TLBSTATUS) & SMMU_CB_TLBSTATUS_SACTIVE == 0 {
            return;
        }
    }

    printf(format_args!("{}: context TLB sync timeout\n", core.xname()));
}

/// `smmu_gr0_read_4(sc, off)`.
fn smmu_gr0_read_4(core: &SmmuCore, off: usize) -> u32 {
    core.regs.read_at::<u32>(off)
}

/// `smmu_gr0_write_4(sc, off, val)`.
fn smmu_gr0_write_4(core: &SmmuCore, off: usize, val: u32) {
    core.regs.write_at::<u32>(off, val);
}

/// `smmu_gr1_read_4(sc, off)`: the second register page.
fn smmu_gr1_read_4(core: &SmmuCore, off: usize) -> u32 {
    core.regs.read_at::<u32>(core.cfg().pagesize + off)
}

/// `smmu_gr1_write_4(sc, off, val)`.
fn smmu_gr1_write_4(core: &SmmuCore, off: usize, val: u32) {
    core.regs.write_at::<u32>(core.cfg().pagesize + off, val);
}

/// `SMMU_CB_BASE` + `SMMU_CBn_BASE(idx)`: context bank `idx`'s page.
fn smmu_cb_base(core: &SmmuCore, idx: usize) -> usize {
    let cfg = core.cfg();
    cfg.numpage * cfg.pagesize + idx * cfg.pagesize
}

/// `smmu_cb_read_4(sc, idx, off)`.
fn smmu_cb_read_4(core: &SmmuCore, idx: usize, off: usize) -> u32 {
    core.regs.read_at::<u32>(smmu_cb_base(core, idx) + off)
}

/// `smmu_cb_write_4(sc, idx, off, val)`.
fn smmu_cb_write_4(core: &SmmuCore, idx: usize, off: usize, val: u32) {
    core.regs
        .write_at::<u32>(smmu_cb_base(core, idx) + off, val);
}

/// `smmu_cb_read_8(sc, idx, off)`: two 32-bit reads on Marvell's AP806.
fn smmu_cb_read_8(core: &SmmuCore, idx: usize, off: usize) -> u64 {
    let base = smmu_cb_base(core, idx);
    if core.is_ap806 {
        let hi = u64::from(core.regs.read_at::<u32>(base + off + 4));
        return (hi << 32) | u64::from(core.regs.read_at::<u32>(base + off));
    }
    core.regs.read_at::<u64>(base + off)
}

/// `smmu_cb_write_8(sc, idx, off, val)`: two 32-bit writes on Marvell's AP806.
fn smmu_cb_write_8(core: &SmmuCore, idx: usize, off: usize, val: u64) {
    let base = smmu_cb_base(core, idx);
    if core.is_ap806 {
        core.regs
            .write_at::<u32>(base + off + 4, (val >> 32) as u32);
        core.regs.write_at::<u32>(base + off, val as u32);
        return;
    }
    core.regs.write_at::<u64>(base + off, val);
}

/// `smmu_device_map(cookie, sid, dmat)`: the DMA tag of stream `sid`'s domain, made for the
/// first caller over its tag `dmat` and the same for every later one; `dmat` itself when no
/// domain can be made for the stream.
pub fn smmu_device_map(core: &'static SmmuCore, sid: u32, dmat: DmaRef) -> DmaRef {
    let Some(dom) = smmu_domain_lookup(core, sid) else {
        return dmat;
    };
    if let Some(tag) = dom.tag.get() {
        return *tag;
    }

    // Two first callers at once make one tag: the second finds it under the lock.
    let _st = core.state.write();
    if let Some(tag) = dom.tag.get() {
        return *tag;
    }
    // A tag of an SMMU domain (a function behind a bridge whose stream has one) is
    // replaced by its parent: one translation, never two.
    let tag = smmu_tag_new(dom, dmat.iommu_parent().unwrap_or(dmat));
    if dom.tag.set(tag).is_err() {
        kpanic(format_args!("smmu_device_map: tag set twice"));
    }
    tag
}

/// A domain tag over `parent`, leaked as the C's `malloc`'d copy.
fn smmu_tag_new(dom: &'static SmmuDomain, parent: DmaRef) -> &'static SmmuTag {
    let tag = SmmuTag {
        dom,
        parent,
        blocks: Mutexed::new(hal::cpu::intr::IPL_VM, Vec::new()),
        coherent: OnceStatic::new(),
    };
    let Some(tag) = MBox::new(M_DEVBUF, M_WAITOK, tag) else {
        kpanic(format_args!("smmu_device_map: out of memory"));
    };
    MBox::leak(tag)
}

/// `smmu_domain_lookup(sc, sid)`: stream `sid`'s domain, made if there is none yet (bug
/// 443: found under the read lock, made under the write lock).
pub fn smmu_domain_lookup(core: &'static SmmuCore, sid: u32) -> Option<&'static SmmuDomain> {
    if let Some(dom) = core.state.read().domains.iter().find(|d| d.sid == sid) {
        return Some(dom);
    }
    let mut st = core.state.write();
    if let Some(dom) = st.domains.iter().find(|d| d.sid == sid) {
        return Some(dom);
    }
    smmu_domain_create(core, &mut st, sid)
}

/// `smmu_domain_create(sc, sid)`: a domain for stream `sid`, its first page kept out of
/// its I/O space (to catch a NULL access), on the core's list; `None` when the SMMU has no
/// room for it (the version's creation said why).
fn smmu_domain_create(
    core: &'static SmmuCore,
    st: &mut SmmuState,
    sid: u32,
) -> Option<&'static SmmuDomain> {
    // Prefer stage 1 if possible!
    let stage = if core.cfg().has_s1 { 1 } else { 2 };

    let dom = if core.v3 {
        smmu_v3_domain_create(core, st, sid, stage)
    } else {
        smmu_v2_domain_create(core, st, sid, stage)
    }
    .ok()?;
    let Some(dom) = MBox::new(M_DEVBUF, M_WAITOK, dom) else {
        kpanic(format_args!("smmu_domain_create: out of memory"));
    };
    let dom: &'static SmmuDomain = MBox::leak(dom);

    // Reserve first page (to catch NULL access)
    if dom.iova.alloc_region(0, PAGE_SIZE, EX_WAITOK).is_err() {
        kpanic(format_args!(
            "smmu_domain_create: first page of {}",
            dom.sid
        ));
    }

    st.domains.insert_tail(dom);
    Some(dom)
}

/// The parts of a domain its version's creation makes.
struct DomainParts {
    /// `sd_vp`.
    root: SmmuRoot,
    /// v2 `sd_cb_idx`.
    cb_idx: usize,
    /// v2 `sd_smr_idx`.
    smr_idx: usize,
    /// v3 `sd_asid`.
    asid: u16,
    /// v3 `sd_cd`.
    cd: Option<DmaBuf>,
    /// `sd_iovamap`.
    iova: ExtentRef,
}

/// A domain of `core` for stream `sid` at `stage` from its version's parts.
fn smmu_domain_new(
    core: &'static SmmuCore,
    sid: u32,
    stage: u32,
    parts: DomainParts,
) -> SmmuDomain {
    SmmuDomain {
        core,
        sid,
        stage,
        root: parts.root,
        cb_idx: parts.cb_idx,
        smr_idx: parts.smr_idx,
        asid: parts.asid,
        cd: parts.cd,
        iova: parts.iova,
        levels: Mutexed::new(hal::cpu::intr::IPL_VM, ()),
        tag: OnceStatic::new(),
        sd_list: ListEntry::new(),
    }
}

/// The C's `sd_4level` choice and the root table's allocation: a 4-level root for 40 bits
/// of I/O space and more, else a 3-level one; `PR_WAITOK` until the pool gives one, as the
/// C's loop.
fn smmu_domain_root(core: &'static SmmuCore, iovabits: u32) -> SmmuRoot {
    let root = if iovabits >= 40 {
        loop {
            if let Some(l0) = core.vp_pool.get::<SmmuVp1>(PR_WAITOK) {
                break SmmuRoot::L0(l0);
            }
        }
    } else {
        loop {
            if let Some(l1) = core.vp_pool.get::<SmmuVp2>(PR_WAITOK) {
                break SmmuRoot::L1(l1);
            }
        }
    };
    // Bug 450: the zeroed root reaches memory before its address is programmed.
    smmu_table_sync(core, smmu_root_va(root));
    root
}

/// The root table's first byte, its entries'.
fn smmu_root_va(root: SmmuRoot) -> usize {
    match root {
        SmmuRoot::L0(l0) => core::ptr::from_ref(l0).addr(),
        SmmuRoot::L1(l1) => core::ptr::from_ref(l1).addr(),
    }
}

/// The physical address of the root table (`pmap_extract` of `l0va`, the top level's
/// entries).
fn smmu_root_pa(root: SmmuRoot) -> u64 {
    smmu_vp_pa("smmu_domain_create", smmu_root_va(root))
}

/// The domain's extent of I/O virtual addresses, `[0, 2^iovabits - 1]`, named
/// `"<smmu>:<sid>"` (`sd_exname`, 32 bytes with its NUL).
fn smmu_iovamap(core: &SmmuCore, sid: u32, iovabits: u32) -> Option<ExtentRef> {
    // `sd_exname[32]`, written as `snprintf` writes it and kept with the domain.
    let mut buf = [0u8; 32];
    let n = crate::base::log::snprintf(&mut buf, format_args!("{}:{:x}", core.xname(), sid))
        .min(buf.len() - 1);
    let Some(exname) = MBox::new(M_DEVBUF, M_WAITOK, buf) else {
        kpanic(format_args!("smmu_iovamap: out of memory"));
    };
    let name: &'static [u8] = &MBox::leak(exname)[..n];
    Extent::create(
        name,
        0,
        (1u64 << iovabits) - 1,
        M_DEVBUF,
        EX_WAITOK | EX_NOCOALESCE,
    )
}

/// `smmu_v2_domain_create(dom)`: a context bank and (with stream matching) a stream match
/// register for stream `sid`, the bank programmed with the domain's tables, and the stream
/// pointed at it. `ENXIO` when banks or registers are out.
fn smmu_v2_domain_create(
    core: &'static SmmuCore,
    st: &mut SmmuState,
    sid: u32,
    stage: u32,
) -> Result<SmmuDomain, Errno> {
    let cfg = core.cfg();
    let (start, end) = if stage == 1 {
        (cfg.num_s2_context_banks, cfg.num_context_banks)
    } else {
        (0, cfg.num_context_banks)
    };

    let Some(cbs) = st.cb.as_mut() else {
        return Err(Errno::ENXIO);
    };
    let Some(cb_idx) = (start..end).find(|&i| !cbs[i]) else {
        printf(format_args!(
            "{}: out of context blocks, I/O device will fail\n",
            core.xname()
        ));
        return Err(Errno::ENXIO);
    };
    cbs[cb_idx] = true;

    // Stream indexing is easy
    let mut smr_idx = sid as usize;

    // Stream mapping is a bit more effort
    if let Some(smrs) = st.smr.as_mut() {
        let mut found = None;
        for (i, slot) in smrs.iter_mut().enumerate() {
            // Take over QCOM SMRs
            if core.is_qcom
                && let Some(smr) = slot
                && !smr.taken
                && (u32::from(smr.ss_id) ^ sid) & !u32::from(smr.ss_mask) == 0
            {
                smr.taken = true;
                found = Some(i);
                break;
            }
            if slot.is_some() {
                continue;
            }
            *slot = Some(SmmuSmr {
                taken: true,
                ss_id: sid as u16,
                ss_mask: 0,
            });
            found = Some(i);
            break;
        }
        let Some(i) = found else {
            if let Some(cbs) = st.cb.as_mut() {
                cbs[cb_idx] = false;
            }
            printf(format_args!(
                "{}: out of streams, I/O device will fail\n",
                core.xname()
            ));
            return Err(Errno::ENXIO);
        };
        smr_idx = i;
    }

    let mut reg = SMMU_CBA2R_VA64;
    if cfg.has_vmid16s {
        reg |= ((cb_idx + 1) as u32) << SMMU_CBA2R_VMID16_SHIFT;
    }
    smmu_gr1_write_4(core, smmu_cba2r(cb_idx), reg);

    let reg = if stage == 1 {
        SMMU_CBAR_TYPE_S1_TRANS_S2_BYPASS | SMMU_CBAR_BPSHCFG_NSH | SMMU_CBAR_MEMATTR_WB
    } else if cfg.has_vmid16s {
        SMMU_CBAR_TYPE_S2_TRANS
    } else {
        SMMU_CBAR_TYPE_S2_TRANS | (((cb_idx + 1) as u32) << SMMU_CBAR_VMID_SHIFT)
    };
    smmu_gr1_write_4(core, smmu_cbar(cb_idx), reg);

    if stage == 1 {
        let pasize = match cfg.ipa_bits {
            32 => SMMU_CB_TCR2_PASIZE_32BIT,
            36 => SMMU_CB_TCR2_PASIZE_36BIT,
            40 => SMMU_CB_TCR2_PASIZE_40BIT,
            42 => SMMU_CB_TCR2_PASIZE_42BIT,
            44 => SMMU_CB_TCR2_PASIZE_44BIT,
            48 => SMMU_CB_TCR2_PASIZE_48BIT,
            _ => 0,
        };
        smmu_cb_write_4(
            core,
            cb_idx,
            SMMU_CB_TCR2,
            SMMU_CB_TCR2_AS | SMMU_CB_TCR2_SEP_UPSTREAM | pasize,
        );
    }

    let mut iovabits = if stage == 1 {
        cfg.va_bits
    } else {
        cfg.ipa_bits
    };
    // Marvell's 8040 does not support 64-bit writes, hence we can only address 44-bits of VA
    // space for TLB invalidation.
    if core.is_ap806 {
        iovabits = iovabits.min(44);
    }
    let four_level = iovabits >= 40;

    let mut reg = SMMU_CB_TCR_TG0_4KB | smmu_cb_tcr_t0sz(64 - iovabits);
    if stage == 1 {
        reg |= SMMU_CB_TCR_EPD1;
    } else {
        reg |= if four_level {
            SMMU_CB_TCR_S2_SL0_4KB_L0
        } else {
            SMMU_CB_TCR_S2_SL0_4KB_L1
        };
        reg |= match cfg.pa_bits {
            32 => SMMU_CB_TCR_S2_PASIZE_32BIT,
            36 => SMMU_CB_TCR_S2_PASIZE_36BIT,
            40 => SMMU_CB_TCR_S2_PASIZE_40BIT,
            42 => SMMU_CB_TCR_S2_PASIZE_42BIT,
            44 => SMMU_CB_TCR_S2_PASIZE_44BIT,
            48 => SMMU_CB_TCR_S2_PASIZE_48BIT,
            _ => 0,
        };
    }
    if core.coherent {
        reg |= SMMU_CB_TCR_IRGN0_WBWA | SMMU_CB_TCR_ORGN0_WBWA | SMMU_CB_TCR_SH0_ISH;
    } else {
        reg |= SMMU_CB_TCR_IRGN0_NC | SMMU_CB_TCR_ORGN0_NC | SMMU_CB_TCR_SH0_OSH;
    }
    smmu_cb_write_4(core, cb_idx, SMMU_CB_TCR, reg);

    let root = smmu_domain_root(core, iovabits);
    let pa = smmu_root_pa(root);

    if stage == 1 {
        let asid = (cb_idx as u64) << SMMU_CB_TTBR_ASID_SHIFT;
        smmu_cb_write_8(core, cb_idx, SMMU_CB_TTBR0, asid | pa);
        smmu_cb_write_8(core, cb_idx, SMMU_CB_TTBR1, asid);
    } else {
        smmu_cb_write_8(core, cb_idx, SMMU_CB_TTBR0, pa);
    }

    if stage == 1 {
        smmu_cb_write_4(
            core,
            cb_idx,
            SMMU_CB_MAIR0,
            smmu_cb_mair_mair_attr(SMMU_CB_MAIR_DEVICE_nGnRnE, 0)
                | smmu_cb_mair_mair_attr(SMMU_CB_MAIR_DEVICE_nGnRE, 1)
                | smmu_cb_mair_mair_attr(SMMU_CB_MAIR_DEVICE_NC, 2)
                | smmu_cb_mair_mair_attr(SMMU_CB_MAIR_DEVICE_WB, 3),
        );
        smmu_cb_write_4(
            core,
            cb_idx,
            SMMU_CB_MAIR1,
            smmu_cb_mair_mair_attr(SMMU_CB_MAIR_DEVICE_WT, 0),
        );
    }

    let mut reg = SMMU_CB_SCTLR_M
        | SMMU_CB_SCTLR_TRE
        | SMMU_CB_SCTLR_AFE
        | SMMU_CB_SCTLR_CFRE
        | SMMU_CB_SCTLR_CFIE;
    if stage == 1 {
        reg |= SMMU_CB_SCTLR_ASIDPNE;
    }
    smmu_cb_write_4(core, cb_idx, SMMU_CB_SCTLR, reg);

    // Point stream to context block
    let mut reg = SMMU_S2CR_TYPE_TRANS | cb_idx as u32;
    if cfg.has_exids && cfg.has_smr {
        reg |= SMMU_S2CR_EXIDVALID;
    }
    smmu_gr0_write_4(core, smmu_s2cr(smr_idx), reg);

    // Map stream idx to S2CR idx
    if let Some(smr) = st.smr.as_ref().and_then(|s| s[smr_idx]) {
        let mut reg = (u32::from(smr.ss_id) << SMMU_SMR_ID_SHIFT)
            | (u32::from(smr.ss_mask) << SMMU_SMR_MASK_SHIFT);
        if !cfg.has_exids {
            reg |= SMMU_SMR_VALID;
        }
        smmu_gr0_write_4(core, smmu_smr(smr_idx), reg);
    }

    let Some(iova) = smmu_iovamap(core, sid, iovabits) else {
        if let Some(cbs) = st.cb.as_mut() {
            cbs[cb_idx] = false;
        }
        if let Some(smrs) = st.smr.as_mut()
            && let Some(smr) = smrs[smr_idx].as_mut()
        {
            if smr.ss_id == sid as u16 && smr.ss_mask == 0 {
                smrs[smr_idx] = None;
            } else {
                smr.taken = false;
            }
        }
        return Err(Errno::ENOMEM);
    };

    Ok(smmu_domain_new(
        core,
        sid,
        stage,
        DomainParts {
            root,
            cb_idx,
            smr_idx,
            asid: 0,
            cd: None,
            iova,
        },
    ))
}

/// `smmu_reserve_region(cookie, sid, addr, size)`: keeps `[addr, addr + size)` out of
/// stream `sid`'s I/O space, clamped to it (a PCI window may reach past it, or lie outside
/// it whole).
pub fn smmu_reserve_region(core: &'static SmmuCore, sid: u32, addr: u64, size: u64) {
    let Some(dom) = smmu_domain_lookup(core, sid) else {
        return;
    };

    // Some reserved regions, like PCI BARs, might not be inside our VA map. If it lies
    // outside completely: skip it; if partially: clamp it.
    let end = dom.iova.ex_end;
    if addr > end {
        return;
    }
    let size = if addr.saturating_add(size) > end {
        (end - addr) + 1
    } else {
        size
    };

    // The C ignores the answer: a conflict is allowed, and the extent sleeps for memory.
    let _ = dom.iova.alloc_region(addr, size, EX_WAITOK | EX_CONFLICTOK);
}

/// `VP_IDX0_POS`..`VP_IDX3_POS`: where each level's index lies in an I/O address.
const VP_IDX0_POS: u32 = 39;
/// See [`VP_IDX0_POS`].
const VP_IDX1_POS: u32 = 30;
/// See [`VP_IDX0_POS`].
const VP_IDX2_POS: u32 = 21;
/// See [`VP_IDX0_POS`].
const VP_IDX3_POS: u32 = 12;

/// `VP_IDX0(va)`..`VP_IDX3(va)`: the index at level `pos` (512 entries a level).
const fn vp_idx(va: u64, pos: u32) -> usize {
    ((va >> pos) & (hal::mem::ptpool::PT_ENTRIES as u64 - 1)) as usize
}

/// `pmap_extract(pmap_kernel(), table)` of a table's entries, which the SMMU walks (an
/// address of the direct map, where the machine has one, is its frame's);
/// `panic(9)` without a mapping or when it is not page-aligned (`func` names the C's
/// function).
fn smmu_vp_pa(func: &str, va: usize) -> u64 {
    let va_ = Vaddr::new(va);
    let Some(pa) = crate::vm::km::kernel_frame(va_) else {
        kpanic(format_args!("{func}: unable to find vp pa mapping {va:#x}"));
    };
    let pa = pa.as_usize() as u64;
    if pa & (LX_TABLE_ALIGN - 1) != 0 {
        kpanic(format_args!("{func}: misaligned L2 table"));
    }
    pa
}

/// The store of a descriptor made visible to the SMMU: ordered after what it points to
/// (`membar_producer`), and written back from the data cache when the SMMU does not snoop
/// it.
fn smmu_pte_sync(core: &SmmuCore, entry: &AtomicU64) {
    fence(Ordering::Release);
    if !core.coherent {
        crate::vm::km::dcache_wb_range(core::ptr::from_ref(entry).addr(), size_of::<u64>());
    }
}

/// A table's entries (the first `VP_TABLE_BYTES` of the item, `PtTable`'s and `PtLeaf`'s
/// layout) written back from the data cache when the SMMU does not snoop it, before its
/// address is given to the SMMU: the pool zeroed them through the cache (bug 450).
fn smmu_table_sync(core: &SmmuCore, va: usize) {
    if !core.coherent {
        crate::vm::km::dcache_wb_range(va, VP_TABLE_BYTES);
    }
}

/// `smmu_set_l1`, `smmu_set_l2` and `smmu_set_l3`: `next` becomes entry `idx` of `table`,
/// for the CPU's walks and (as a table descriptor) the SMMU's.
fn smmu_set_lx<C: Sync + 'static>(
    dom: &SmmuDomain,
    func: &str,
    table: &PtTable<C>,
    idx: usize,
    next: &'static C,
) {
    let va = core::ptr::from_ref(next).addr();
    let pa = smmu_vp_pa(func, va);
    // Bug 450: the new table's zeroed entries reach memory before the SMMU can walk to it.
    smmu_table_sync(dom.core, va);
    table.set_next(idx, next);
    let entry = table.entry(idx);
    entry.store(pa | LX_TYPE_PT, Ordering::Release);
    smmu_pte_sync(dom.core, entry);
}

/// The domain's level-1 table for `va`, if there is one.
fn smmu_vp1(dom: &SmmuDomain, va: u64) -> Option<&'static SmmuVp1> {
    match dom.root {
        SmmuRoot::L0(l0) => l0.next(vp_idx(va, VP_IDX0_POS)),
        SmmuRoot::L1(l1) => Some(l1),
    }
}

/// `smmu_vp_lookup(dom, va, &pl3)`: the last-level entry of `va`, or `ENXIO` when a level is
/// missing.
fn smmu_vp_lookup(dom: &SmmuDomain, va: u64) -> Result<&'static AtomicU64, Errno> {
    let vp1 = smmu_vp1(dom, va).ok_or(Errno::ENXIO)?;
    let vp2 = vp1.next(vp_idx(va, VP_IDX1_POS)).ok_or(Errno::ENXIO)?;
    let vp3 = vp2.next(vp_idx(va, VP_IDX2_POS)).ok_or(Errno::ENXIO)?;
    Ok(vp3.entry(vp_idx(va, VP_IDX3_POS)))
}

/// Entry `idx` of `table`, the next level made from `get` when there is none: looked at
/// without the lock, then again under `sd_pmap_mtx` before it is made (`ENOMEM` when `get`
/// has none).
fn smmu_vp_level<C: Sync + 'static>(
    dom: &SmmuDomain,
    func: &str,
    table: &PtTable<C>,
    idx: usize,
    get: impl FnOnce() -> Option<&'static C>,
) -> Result<&'static C, Errno> {
    if let Some(next) = table.next(idx) {
        return Ok(next);
    }
    let _g = dom.levels.lock();
    if let Some(next) = table.next(idx) {
        return Ok(next);
    }
    let next = get().ok_or(Errno::ENOMEM)?;
    smmu_set_lx(dom, func, table, idx, next);
    Ok(next)
}

/// `smmu_vp_enter(dom, va, &pl3, flags)`: the last-level entry of `va`, the missing levels
/// made from the pools (`PR_NOWAIT`); `ENOMEM` when a pool has none.
fn smmu_vp_enter(dom: &SmmuDomain, va: u64) -> Result<&'static AtomicU64, Errno> {
    let core = dom.core;
    let vp1 = match dom.root {
        SmmuRoot::L0(l0) => smmu_vp_level(dom, "smmu_set_l1", l0, vp_idx(va, VP_IDX0_POS), || {
            core.vp_pool.get::<SmmuVp2>(PR_NOWAIT)
        })?,
        SmmuRoot::L1(l1) => l1,
    };
    let vp2 = smmu_vp_level(dom, "smmu_set_l2", vp1, vp_idx(va, VP_IDX1_POS), || {
        core.vp_pool.get::<SmmuVp3>(PR_NOWAIT)
    })?;
    let vp3 = smmu_vp_level(dom, "smmu_set_l3", vp2, vp_idx(va, VP_IDX2_POS), || {
        core.vp3_pool.get(PR_NOWAIT)
    })?;
    Ok(vp3.entry(vp_idx(va, VP_IDX3_POS)))
}

/// `smmu_fill_pte(dom, va, pa, prot, flags, cache)`: the software form of a mapping, the
/// page's address with the cache mode and the access bits; `panic(9)` for a mode the SMMU
/// does not know.
fn smmu_fill_pte(pa: u64, flags: i32, cache: i32) -> u64 {
    match cache {
        PMAP_CACHE_WB
        | PMAP_CACHE_WT
        | PMAP_CACHE_CI
        | PMAP_CACHE_DEV_NGNRNE
        | PMAP_CACHE_DEV_NGNRE => {}
        _ => kpanic(format_args!("smmu_fill_pte: invalid cache mode")),
    }
    let prot = flags & (PROT_READ | PROT_WRITE | PROT_EXEC);
    (pa & PTE_RPGN) | cache as u64 | prot as u64
}

/// `smmu_pte_update(dom, pted, pl3)`: the descriptor of `pted` in the domain's stage (the
/// attribute index into the SMMU context's MAIR at stage 1, the memory attribute at stage
/// 2; the access bits), stored at `pl3`.
fn smmu_pte_update(dom: &SmmuDomain, pted: u64, pl3: &AtomicU64) {
    let s1 = dom.stage == 1;
    // see mair in locore.S
    let idx = match (pted & PMAP_CACHE_BITS as u64) as i32 {
        // inner and outer writeback
        PMAP_CACHE_WB => {
            if s1 {
                SMMU_ATTR_WB
            } else {
                PTE_MEMATTR_WB
            }
        }
        // inner and outer writethrough
        PMAP_CACHE_WT => {
            if s1 {
                SMMU_ATTR_WT
            } else {
                PTE_MEMATTR_WT
            }
        }
        PMAP_CACHE_CI => {
            if s1 {
                SMMU_ATTR_CI
            } else {
                PTE_MEMATTR_CI
            }
        }
        PMAP_CACHE_DEV_NGNRNE => {
            if s1 {
                SMMU_ATTR_DEV_NGNRNE
            } else {
                PTE_MEMATTR_DEV_NGNRNE
            }
        }
        PMAP_CACHE_DEV_NGNRE => {
            if s1 {
                SMMU_ATTR_DEV_NGNRE
            } else {
                PTE_MEMATTR_DEV_NGNRE
            }
        }
        _ => kpanic(format_args!("smmu_pte_update: invalid cache mode")),
    };
    let mut attr = attr_idx(idx) | attr_sh(SH_INNER);

    let read = pted & PROT_READ as u64 != 0;
    let write = pted & PROT_WRITE as u64 != 0;
    let mut access_bits = ATTR_PXN | ATTR_AF;
    if s1 {
        attr |= ATTR_NG;
        access_bits |= attr_ap(1);
        if read && !write {
            access_bits |= attr_ap(2);
        }
    } else {
        if read {
            access_bits |= attr_ap(1);
        }
        if write {
            access_bits |= attr_ap(2);
        }
    }

    pl3.store(
        (pted & PTE_RPGN) | attr | access_bits | L3_P,
        Ordering::Release,
    );
    smmu_pte_sync(dom.core, pl3);
}

/// `smmu_pte_remove(dom, va)`: clears `va`'s descriptor; `panic(9)` when a level is missing
/// (the IOVA was entered at the map's creation).
fn smmu_pte_remove(dom: &SmmuDomain, va: u64) {
    let missing = |l: u32| -> ! {
        kpanic(format_args!(
            "smmu_pte_remove: missing the l{l} for va {va:x} domain {:p}",
            core::ptr::from_ref(dom)
        ))
    };
    let Some(vp1) = smmu_vp1(dom, va) else {
        missing(1);
    };
    let Some(vp2) = vp1.next(vp_idx(va, VP_IDX1_POS)) else {
        missing(2);
    };
    let Some(vp3) = vp2.next(vp_idx(va, VP_IDX2_POS)) else {
        missing(3);
    };
    let entry = vp3.entry(vp_idx(va, VP_IDX3_POS));
    entry.store(0, Ordering::Release);
    smmu_pte_sync(dom.core, entry);
}

/// `smmu_enter(dom, va, pa, prot, flags, cache)`: the levels of `va` made, and the page
/// mapped when `flags` asks for an access (`PROT_NONE` only makes the levels); `ENOMEM` when
/// a level cannot be made.
fn smmu_enter(dom: &SmmuDomain, va: u64, pa: u64, flags: i32, cache: i32) -> Result<(), Errno> {
    if smmu_vp_lookup(dom, va).is_err() {
        smmu_vp_enter(dom, va)?;
    }
    if flags & (PROT_READ | PROT_WRITE | PROT_EXEC) != 0 {
        smmu_map(dom, va, pa, flags, cache);
    }
    Ok(())
}

/// `smmu_map(dom, va, pa, prot, flags, cache)`: maps the page `pa` at `va`, whose levels
/// exist.
fn smmu_map(dom: &SmmuDomain, va: u64, pa: u64, flags: i32, cache: i32) {
    // IOVA must already be allocated
    let pl3 = smmu_vp_lookup(dom, va);
    kassert!(pl3.is_ok());
    let Ok(pl3) = pl3 else {
        return;
    };
    let pted = smmu_fill_pte(pa, flags, cache);
    smmu_pte_update(dom, pted, pl3);
}

/// `smmu_unmap(dom, va)`: unmaps `va` and invalidates it in the IOTLB (the caller syncs).
fn smmu_unmap(dom: &SmmuDomain, va: u64) {
    // IOVA must already be allocated
    kassert!(smmu_vp_lookup(dom, va).is_ok());
    smmu_pte_remove(dom, va);
    smmu_tlbi_va(dom, va);
}

/// `sc_tlbi_va(dom, va)`.
fn smmu_tlbi_va(dom: &SmmuDomain, va: u64) {
    if dom.core.v3 {
        smmu_v3_tlbi_va(dom, va);
    } else {
        smmu_v2_tlbi_va(dom, va);
    }
}

/// `sc_tlb_sync_context(dom)`.
fn smmu_tlb_sync_context(dom: &SmmuDomain) {
    if dom.core.v3 {
        smmu_v3_tlb_sync_context(dom);
    } else {
        smmu_v2_tlb_sync_context(dom);
    }
}

/// `smmu_v2_tlbi_va(dom, va)`: invalidates `va` in the domain's bank.
fn smmu_v2_tlbi_va(dom: &SmmuDomain, va: u64) {
    // Invalidate IOTLB
    if dom.stage == 1 {
        smmu_cb_write_8(
            dom.core,
            dom.cb_idx,
            SMMU_CB_TLBIVAL,
            ((dom.cb_idx as u64) << 48) | (va >> PAGE_SHIFT),
        );
    } else {
        smmu_cb_write_8(dom.core, dom.cb_idx, SMMU_CB_TLBIIPAS2L, va >> PAGE_SHIFT);
    }
}

/// `smmu_load_map(dom, map)`: the pages of a loaded map's segments mapped from the map's
/// IOVA on, each segment's address made its IOVA (the offset in its first page kept).
/// `loaded` is the map's `sms_loaded`.
fn smmu_load_map(dom: &SmmuDomain, dva: u64, len: u64, loaded: &mut u64, segs: &mut [DmaSeg]) {
    let maplen: u64 = segs
        .iter()
        .map(|s| round_page(s.len as u64 + (s.addr - trunc_page(s.addr))))
        .sum();
    kassert!(maplen <= len);

    let mut dva = dva;
    for seg in segs {
        let off = seg.addr - trunc_page(seg.addr);
        let mut pa = trunc_page(seg.addr);
        let mut len = round_page(seg.len as u64 + off);

        seg.addr = dva + off;

        while len > 0 {
            smmu_map(dom, dva, pa, PROT_READ | PROT_WRITE, PMAP_CACHE_WB);
            dva += PAGE_SIZE;
            pa += PAGE_SIZE;
            len -= PAGE_SIZE;
            *loaded += PAGE_SIZE;
        }
    }
}

/// `smmu_unload_map(dom, map)`: the map's pages unmapped and the context's IOTLB synced.
fn smmu_unload_map(dom: &SmmuDomain, dva: u64, loaded: &mut u64) {
    if *loaded == 0 {
        return;
    }
    let mut va = dva;
    let mut len = *loaded;
    while len > 0 {
        smmu_unmap(dom, va);
        va += PAGE_SIZE;
        len -= PAGE_SIZE;
    }
    *loaded = 0;
    smmu_tlb_sync_context(dom);
}

/// Takes `len` bytes of the domain's I/O space with a guard page after them, aligned to
/// 64 KB (or `align`) inside `range`, never across `boundary`, and enters their levels;
/// `ENOMEM` (the space given back) when a level cannot be made.
fn smmu_iova_alloc(
    dom: &SmmuDomain,
    len: u64,
    align: u64,
    boundary: u64,
    range: Option<(u64, u64)>,
    nowait: bool,
) -> Result<u64, Errno> {
    let d = descr(if nowait { EX_NOWAIT } else { EX_WAITOK }).ok_or(Errno::ENOMEM)?;
    let (start, end) = range.map_or((dom.iova.ex_start, dom.iova.ex_end), |(lo, hi)| {
        (lo.max(dom.iova.ex_start), hi.min(dom.iova.ex_end))
    });
    // Allocate IOVA, and a guard page at the end.
    let dva = dom.iova.alloc_subregion_with(
        start,
        end,
        len + PAGE_SIZE,
        align.max(64 * 1024),
        0,
        boundary,
        EX_NOWAIT,
        d,
    )?;

    let mut va = dva;
    while va < dva + len {
        if smmu_enter(dom, va, va, PROT_NONE, PMAP_CACHE_WB).is_err() {
            // The levels made so far stay, as every level does (bug 445).
            let freed = dom.iova.free(dva, len + PAGE_SIZE, EX_NOWAIT);
            kassert!(freed.is_ok());
            return Err(Errno::ENOMEM);
        }
        va += PAGE_SIZE;
    }
    Ok(dva)
}

impl DmaTag for SmmuTag {
    /// `smmu_dmamap_create(t, size, nsegments, maxsegsz, boundary, flags, &map)`: the
    /// parent's map with an IOVA range of the domain behind it, large enough for every
    /// segment's pages (`round_page(size) + nsegments` pages) and its levels entered.
    fn map_create(&self, req: &MapReq) -> Result<Box<dyn DmaMap>, Errno> {
        let inner = self.parent.map_create(req)?;
        // The parent's map is destroyed (dropped) on either failure below.
        let flags = if req.nowait { M_NOWAIT } else { M_WAITOK };
        let mut sms = MBox::new(M_DEVBUF, flags, SmmuMapState::default()).ok_or(Errno::ENOMEM)?;

        // Approximation of maximum pages needed.
        let len = round_page(req.size as u64) + req.nsegments as u64 * PAGE_SIZE;
        // Bug 444: a level that cannot be made fails the creation (the C asserts).
        sms.dva = smmu_iova_alloc(self.dom, len, 64 * 1024, 0, None, req.nowait)?;
        sms.len = len;

        Ok(Box::new(SmmuMap {
            dom: self.dom,
            inner,
            sms,
        }))
    }

    fn memory(&'static self) -> &'static dyn DmaMemory {
        self
    }

    /// The tag's copy with `BUS_DMA_COHERENT` (`acpi_machdep.c:64-70` on a tag
    /// `smmu_device_map` made): the C's copy keeps the domain's entries and the parent's, and
    /// the parent's sync reads the copy's flag, so the copy is the same domain over the
    /// parent's coherent copy; itself when the parent is coherent already. Made once, under
    /// the core's state lock as the domain's tag.
    fn coherent(&'static self) -> DmaRef {
        if let Some(copy) = self.coherent.get() {
            return *copy;
        }
        let parent = self.parent.coherent();
        if core::ptr::addr_eq(parent, self.parent) {
            return self;
        }
        let _st = self.dom.core.state.write();
        if let Some(copy) = self.coherent.get() {
            return *copy;
        }
        let copy = smmu_tag_new(self.dom, parent);
        if self.coherent.set(copy).is_err() {
            kpanic(format_args!("smmu: coherent copy set twice"));
        }
        copy
    }

    /// The tag the domain's maps and memory go through: the C's copy keeps its entries.
    fn iommu_parent(&self) -> Option<DmaRef> {
        Some(self.parent)
    }
}

impl DmaMemory for SmmuTag {
    /// The parent's memory (`bus_dmamem_alloc` on the copied tag) loaded at an IOVA of the
    /// domain for good (`bus_dmamap_load` through the SMMU tag): its segment is the IOVA.
    fn alloc(&self, req: &DmaReq) -> Result<DmaBlock, Errno> {
        // The CPU's frames may lie anywhere: the range is the IOVA's.
        let preq = DmaReq {
            range: None,
            ..*req
        };
        let block = self.parent.memory().alloc(&preq)?;

        let off = block.seg.addr - trunc_page(block.seg.addr);
        let maplen = round_page(block.seg.len as u64 + off);
        // One segment: its pages and one more, as a map of one segment.
        let len = maplen + PAGE_SIZE;
        let dva = match smmu_iova_alloc(
            self.dom,
            len,
            req.align as u64,
            req.boundary as u64,
            req.range,
            req.nowait,
        ) {
            Ok(dva) => dva,
            Err(e) => {
                self.parent.memory().free(block);
                return Err(e);
            }
        };

        let mut segs = [block.seg];
        let mut loaded = 0;
        smmu_load_map(self.dom, dva, len, &mut loaded, &mut segs);

        let mut blocks = self.blocks.lock();
        if blocks.try_reserve(1).is_err() {
            // No room to remember the block: the mapping and the IOVA undone, the memory
            // given back.
            drop(blocks);
            smmu_unload_map(self.dom, dva, &mut loaded);
            let freed = self.dom.iova.free(dva, len + PAGE_SIZE, EX_NOWAIT);
            kassert!(freed.is_ok());
            self.parent.memory().free(block);
            return Err(Errno::ENOMEM);
        }
        blocks.push(SmmuBlock {
            va: block.va.addr().get(),
            seg: block.seg,
            cookie: block.cookie,
            dva,
            len,
            loaded,
        });
        drop(blocks);
        Ok(DmaBlock {
            va: block.va,
            len: block.len,
            seg: segs[0],
            coherent: block.coherent,
            cookie: dva as usize,
        })
    }

    /// The block's pages unmapped, its IOVA given back, then the parent's memory freed.
    fn free(&self, block: DmaBlock) {
        let rec = {
            let mut blocks = self.blocks.lock();
            let Some(i) = blocks
                .iter()
                .position(|b| b.dva == block.cookie as u64 && b.va == block.va.addr().get())
            else {
                kpanic(format_args!(
                    "smmu: freeing memory {:p} it did not give",
                    block.va
                ));
            };
            blocks.swap_remove(i)
        };
        let mut loaded = rec.loaded;
        smmu_unload_map(self.dom, rec.dva, &mut loaded);
        let freed = self.dom.iova.free(rec.dva, rec.len + PAGE_SIZE, EX_NOWAIT);
        kassert!(freed.is_ok());
        self.parent.memory().free(DmaBlock {
            va: block.va,
            len: block.len,
            seg: rec.seg,
            coherent: block.coherent,
            cookie: rec.cookie,
        });
    }
}

impl SmmuMap {
    /// The tail of every load: the loaded segments mapped from the IOVA (the C's
    /// `smmu_load_map`, which cannot fail).
    fn loaded(&mut self, n: usize, segs: &mut [DmaSeg]) -> usize {
        let sms = &mut *self.sms;
        smmu_load_map(self.dom, sms.dva, sms.len, &mut sms.loaded, &mut segs[..n]);
        n
    }
}

impl DmaMap for SmmuMap {
    /// `smmu_dmamap_load_mbuf`.
    fn load_mbuf(
        &mut self,
        by: &Owner,
        m: &Mbuf,
        dir: Dir,
        nowait: bool,
        segs: &mut [DmaSeg],
    ) -> Result<usize, Errno> {
        let n = self.inner.load_mbuf(by, m, dir, nowait, segs)?;
        Ok(self.loaded(n, segs))
    }

    /// `smmu_dmamap_load_raw`.
    fn load_raw(
        &mut self,
        raw: &[DmaSeg],
        size: usize,
        nowait: bool,
        segs: &mut [DmaSeg],
    ) -> Result<usize, Errno> {
        kassert!(raw.iter().all(|run| !smmu_run_is_iova(self.dom, run)));
        let n = self.inner.load_raw(raw, size, nowait, segs)?;
        Ok(self.loaded(n, segs))
    }

    /// `smmu_dmamap_load`.
    fn load(
        &mut self,
        by: &Owner,
        addr: usize,
        len: usize,
        dir: Dir,
        nowait: bool,
        segs: &mut [DmaSeg],
    ) -> Result<usize, Errno> {
        let n = self.inner.load(by, addr, len, dir, nowait, segs)?;
        Ok(self.loaded(n, segs))
    }

    /// `smmu_dmamap_unload`.
    fn unload(&mut self) {
        let sms = &mut *self.sms;
        smmu_unload_map(self.dom, sms.dva, &mut sms.loaded);
        self.inner.unload();
    }

    /// The parent's `_dmamap_sync`, which the C's copied tag keeps.
    fn sync(&self, off: usize, len: usize, ops: DmaSync) {
        self.inner.sync(off, len, ops);
    }
}

impl Drop for SmmuMap {
    /// `smmu_dmamap_destroy(t, map)`: unloaded if loaded, its IOVA given back, then the
    /// parent's map destroyed (the field's drop).
    fn drop(&mut self) {
        if self.sms.loaded != 0 {
            self.unload();
        }
        let freed = self
            .dom
            .iova
            .free(self.sms.dva, self.sms.len + PAGE_SIZE, EX_NOWAIT);
        kassert!(freed.is_ok());
    }
}

/// Whether `run` overlaps an IOVA range the domain's tags lent with their memory
/// ([`DmaMemory::alloc`]): a block's segment handed to a load as if it were the CPU's
/// address, which would enter the IOVA as a frame.
fn smmu_run_is_iova(dom: &SmmuDomain, run: &DmaSeg) -> bool {
    let end = run.addr.saturating_add(run.len as u64);
    let Some(tag) = dom.tag.get().copied() else {
        return false;
    };
    core::iter::once(tag)
        .chain(tag.coherent.get().copied())
        .any(|t| {
            t.blocks
                .lock()
                .iter()
                .any(|b| run.addr < b.dva + b.len && b.dva < end)
        })
}

/// `smmu_dmamem_alloc(sc->sc_dmat, size, align)`: zeroed memory of the SMMU's own tag for
/// its queues and tables, written back for the device (`BUS_DMASYNC_PREWRITE`).
fn smmu_dmamem_alloc(core: &SmmuCore, size: usize, align: usize) -> Option<DmaBuf> {
    let req = DmaReq {
        size,
        align,
        zero: true,
        ..DmaReq::default()
    };
    let buf = DmaBuf::alloc(core.dmat.memory(), &req).ok()?;
    buf.sync(0, size, DmaSync::PREWRITE);
    Some(buf)
}

/// The producer index one past `p` (its wrap bit and index; the overflow flag kept from
/// `p`).
fn q_next(log2: u32, p: u32) -> u32 {
    let next = (smmu_v3_q_wrp(log2, p) | smmu_v3_q_idx(log2, p)).wrapping_add(1);
    smmu_v3_q_ovf(p) | smmu_v3_q_wrp(log2, next) | smmu_v3_q_idx(log2, next)
}

/// A queue of `2^log2` entries of `words` 64-bit words, aligned to its size.
fn smmu_v3_q_alloc(core: &SmmuCore, log2: u32, words: usize) -> Option<DmaBuf> {
    let size = (1usize << log2) * words * size_of::<u64>();
    smmu_dmamem_alloc(core, size, size)
}

/// The v3 numbers `smmu_v3_attach` reads from the ID registers, or `ENXIO` (after the C's
/// line) for an SMMU without AArch64 tables.
fn smmu_v3_cfg(core: &SmmuCore) -> Result<SmmuCfg, Errno> {
    let mut cfg = SmmuCfg::default();
    let reg = smmu_v3_read_4(core, SMMU_V3_IDR0);
    if reg & SMMU_V3_TTF_AA64 == 0 {
        printf(format_args!(": no support for AA64\n"));
        return Err(Errno::ENXIO);
    }
    cfg.has_s1 = reg & SMMU_V3_IDR0_S1P != 0;
    cfg.has_s2 = reg & SMMU_V3_IDR0_S2P != 0;
    cfg.has_asid16s = reg & SMMU_V3_IDR0_ASID16 != 0;
    cfg.has_pri = reg & SMMU_V3_IDR0_PRI != 0;
    cfg.has_vmid16s = reg & SMMU_V3_IDR0_VMID16 != 0;
    cfg.two_lvl_strtab = smmu_v3_idr0_st_level(reg) == SMMU_V3_IDR0_ST_LEVEL_2;
    cfg.has_hyp = reg & SMMU_V3_IDR0_HYP != 0;

    let reg = smmu_v3_read_4(core, SMMU_V3_IDR1);
    cfg.cmdq_log2 = smmu_v3_idr1_cmdqs(reg);
    cfg.eventq_log2 = smmu_v3_idr1_eventqs(reg);
    cfg.priq_log2 = smmu_v3_idr1_priqs(reg);
    cfg.sidsize = smmu_v3_idr1_sidsize(reg);
    if cfg.sidsize <= 8 {
        cfg.two_lvl_strtab = false;
    }

    let reg = smmu_v3_read_4(core, SMMU_V3_IDR5);
    cfg.pa_bits = match smmu_v3_idr5_oas(reg) {
        SMMU_V3_IDR5_OAS_32BIT => 32,
        SMMU_V3_IDR5_OAS_36BIT => 36,
        SMMU_V3_IDR5_OAS_40BIT => 40,
        SMMU_V3_IDR5_OAS_42BIT => 42,
        SMMU_V3_IDR5_OAS_44BIT => 44,
        SMMU_V3_IDR5_OAS_48BIT => 48,
        _ => 52,
    };
    // The C's `#if notyet`: SMMU_V3_IDR5_VAX would make it 52.
    cfg.va_bits = 48;
    cfg.ipa_bits = cfg.pa_bits;

    // If IDR3.STT=0, maximum is 39.
    if smmu_v3_read_4(core, SMMU_V3_IDR3) & SMMU_V3_IDR3_STT == 0 {
        cfg.va_bits = cfg.va_bits.min(39);
        cfg.ipa_bits = cfg.ipa_bits.min(39);
    }
    Ok(cfg)
}

/// `smmu_v3_attach(sc)`: probes an SMMUv3, sets up its queues and stream table, and
/// enables it with every stream aborting until a domain is made for it. A failure frees
/// what it made (the C's `free_*` labels: the locals' drops).
pub fn smmu_v3_attach(core: &'static SmmuCore) -> Result<(), Errno> {
    smmu_attach(core).map_err(|_| Errno::ENXIO)?;
    let cfg = smmu_v3_cfg(core)?;

    let Some(cmdq) = smmu_v3_q_alloc(core, cfg.cmdq_log2, 2) else {
        printf(format_args!(": can't allocate command queue\n"));
        return Err(Errno::ENXIO);
    };
    let Some(eventq) = smmu_v3_q_alloc(core, cfg.eventq_log2, 4) else {
        printf(format_args!(": can't allocate event queue\n"));
        return Err(Errno::ENXIO);
    };
    let priq = if cfg.has_pri {
        let Some(q) = smmu_v3_q_alloc(core, cfg.priq_log2, 2) else {
            printf(format_args!(": can't allocate pri queue\n"));
            return Err(Errno::ENXIO);
        };
        Some(q)
    } else {
        None
    };

    // Abort transaction if already enabled.
    if smmu_v3_read_4(core, SMMU_V3_CR0) & SMMU_V3_CR0_SMMUEN != 0 {
        let reg = smmu_v3_read_4(core, SMMU_V3_GBPA) | SMMU_V3_GBPA_ABORT;
        smmu_v3_write_4(core, SMMU_V3_GBPA, reg | SMMU_V3_GBPA_UPDATE);
        let updated =
            (0..100_000).any(|_| smmu_v3_read_4(core, SMMU_V3_GBPA) & SMMU_V3_GBPA_UPDATE == 0);
        if !updated {
            printf(format_args!(": failed waiting for update\n"));
            return Err(Errno::ENXIO);
        }
    }

    // Disable SMMU
    let _ = smmu_v3_write_ack(core, SMMU_V3_CR0, SMMU_V3_CR0ACK, 0);

    smmu_v3_write_4(
        core,
        SMMU_V3_CR1,
        smmu_v3_cr1_table_sh(SMMU_V3_CR1_SHARE_ISH)
            | smmu_v3_cr1_table_oc(SMMU_V3_CR1_CACHE_WB)
            | smmu_v3_cr1_table_ic(SMMU_V3_CR1_CACHE_WB)
            | smmu_v3_cr1_queue_sh(SMMU_V3_CR1_SHARE_ISH)
            | smmu_v3_cr1_queue_oc(SMMU_V3_CR1_CACHE_WB)
            | smmu_v3_cr1_queue_ic(SMMU_V3_CR1_CACHE_WB),
    );
    // Bug 449: E2H only with the EL2 regime.
    let e2h = if cfg.has_hyp { SMMU_V3_CR2_E2H } else { 0 };
    smmu_v3_write_4(
        core,
        SMMU_V3_CR2,
        SMMU_V3_CR2_PTM | SMMU_V3_CR2_RECINVSID | e2h,
    );

    let sidsize = cfg.sidsize;
    let (strtab, l2, base_cfg) = if cfg.two_lvl_strtab {
        let n = (1usize << sidsize) / 256;
        let l1size = n * size_of::<u64>();
        let Some(l1) = smmu_dmamem_alloc(core, l1size, l1size) else {
            printf(format_args!(": can't allocate strtab\n"));
            return Err(Errno::ENXIO);
        };
        let Some(l2) = MArray::new(M_DEVBUF, M_WAITOK, n, |_| None) else {
            kpanic(format_args!("smmu_v3_attach: out of memory"));
        };
        let base_cfg = SMMU_V3_STRTAB_BASE_CFG_FMT_L2
            | smmu_v3_strtab_base_cfg_split(8)
            | smmu_v3_strtab_base_cfg_log2size(u64::from(sidsize)) as u32;
        (l1, Some(l2), base_cfg)
    } else {
        let size = (1usize << sidsize) * 8 * size_of::<u64>();
        let Some(l1) = smmu_dmamem_alloc(core, size, size) else {
            printf(format_args!(": can't allocate strtab\n"));
            return Err(Errno::ENXIO);
        };
        let base_cfg = SMMU_V3_STRTAB_BASE_CFG_FMT_L1
            | smmu_v3_strtab_base_cfg_log2size(u64::from(sidsize)) as u32;
        (l1, None, base_cfg)
    };
    smmu_v3_write_8(
        core,
        SMMU_V3_STRTAB_BASE,
        SMMU_V3_STRTAB_BASE_RA | strtab.seg().addr,
    );
    smmu_v3_write_4(core, SMMU_V3_STRTAB_BASE_CFG, base_cfg);

    smmu_v3_write_8(
        core,
        SMMU_V3_CMDQ_BASE,
        SMMU_V3_CMDQ_BASE_RA
            | cmdq.seg().addr
            | smmu_v3_cmdq_base_log2size(u64::from(cfg.cmdq_log2)),
    );
    smmu_v3_write_4(core, SMMU_V3_CMDQ_PROD, 0);
    smmu_v3_write_4(core, SMMU_V3_CMDQ_CONS, 0);

    // From here on nothing fails: the core keeps what it made.
    let evq_base = eventq.seg().addr;
    let priq_base = priq.as_ref().map(|q| q.seg().addr);
    {
        let mut st = core.state.write();
        st.strtab_l1 = Some(strtab);
        st.strtab_l2 = l2;
    }
    let _ = core.cfg.set(cfg);
    let _ = core.cmdq.set(Mutexed::new(
        hal::cpu::intr::IPL_VM,
        SmmuCmdq {
            buf: cmdq,
            size_log2: cfg.cmdq_log2,
            prod: 0,
            cons: 0,
        },
    ));
    let _ = core.eventq.set(SmmuEvq {
        buf: eventq,
        size_log2: cfg.eventq_log2,
        prod: AtomicU32::new(0),
        cons: AtomicU32::new(0),
    });
    if let Some(q) = priq {
        let _ = core.priq.set(SmmuEvq {
            buf: q,
            size_log2: cfg.priq_log2,
            prod: AtomicU32::new(0),
            cons: AtomicU32::new(0),
        });
    }

    let _ = smmu_v3_write_ack(core, SMMU_V3_CR0, SMMU_V3_CR0ACK, SMMU_V3_CR0_CMDQEN);

    smmu_v3_cfgi_all(core);
    // Bug 449: the EL2 invalidation only with the EL2 regime.
    if cfg.has_hyp {
        smmu_v3_tlbi_all(core, SMMU_V3_CMD_TLBI_EL2_ALL);
    }
    smmu_v3_tlbi_all(core, SMMU_V3_CMD_TLBI_NSNH_ALL);

    smmu_v3_write_8(
        core,
        SMMU_V3_EVENTQ_BASE,
        SMMU_V3_EVENTQ_BASE_WA
            | evq_base
            | smmu_v3_eventq_base_log2size(u64::from(cfg.eventq_log2)),
    );
    smmu_v3_write_4(core, SMMU_V3_EVENTQ_PROD, 0);
    smmu_v3_write_4(core, SMMU_V3_EVENTQ_CONS, 0);
    let _ = smmu_v3_write_ack(
        core,
        SMMU_V3_CR0,
        SMMU_V3_CR0ACK,
        smmu_v3_read_4(core, SMMU_V3_CR0) | SMMU_V3_CR0_EVENTQEN,
    );

    if let Some(base) = priq_base {
        smmu_v3_write_8(
            core,
            SMMU_V3_PRIQ_BASE,
            SMMU_V3_PRIQ_BASE_WA | base | smmu_v3_priq_base_log2size(u64::from(cfg.priq_log2)),
        );
        smmu_v3_write_4(core, SMMU_V3_PRIQ_PROD, 0);
        smmu_v3_write_4(core, SMMU_V3_PRIQ_CONS, 0);
        let _ = smmu_v3_write_ack(
            core,
            SMMU_V3_CR0,
            SMMU_V3_CR0ACK,
            smmu_v3_read_4(core, SMMU_V3_CR0) | SMMU_V3_CR0_PRIQEN,
        );
    }

    // Disable MSIs, use wired IRQs, re-enable IRQs.
    let _ = smmu_v3_write_ack(core, SMMU_V3_IRQ_CTRL, SMMU_V3_IRQ_CTRLACK, 0);
    smmu_v3_write_8(core, SMMU_V3_GERROR_IRQ_CFG0, 0);
    smmu_v3_write_8(core, SMMU_V3_EVENTQ_IRQ_CFG0, 0);
    if cfg.has_pri {
        smmu_v3_write_8(core, SMMU_V3_PRIQ_IRQ_CFG0, 0);
    }
    let pri = if cfg.has_pri {
        SMMU_V3_IRQ_CTRL_PRIQ
    } else {
        0
    };
    let _ = smmu_v3_write_ack(
        core,
        SMMU_V3_IRQ_CTRL,
        SMMU_V3_IRQ_CTRLACK,
        SMMU_V3_IRQ_CTRL_GERROR | SMMU_V3_IRQ_CTRL_EVENTQ | pri,
    );

    let _ = smmu_v3_write_ack(
        core,
        SMMU_V3_CR0,
        SMMU_V3_CR0ACK,
        smmu_v3_read_4(core, SMMU_V3_CR0) | SMMU_V3_CR0_SMMUEN,
    );

    printf(format_args!("\n"));
    Ok(())
}

/// The walk of `smmu_v3_event_irq` and `smmu_v3_priq_irq`: prints each entry of `words`
/// 64-bit words with `what`, consumes it, then syncs the overflow flag. Bug 447: an
/// overflow of either queue prints the event queue's message.
fn smmu_v3_q_drain(
    core: &SmmuCore,
    sq: &SmmuEvq,
    prod_reg: usize,
    cons_reg: usize,
    words: usize,
    what: &str,
) -> i32 {
    let log2 = sq.size_log2;
    let mut handled = 0;

    loop {
        let prod = smmu_v3_read_4(core, prod_reg);
        if smmu_v3_q_ovf(sq.prod.load(Ordering::Relaxed)) != smmu_v3_q_ovf(prod) {
            printf(format_args!("{}: event queue overflow\n", core.xname()));
        }
        sq.prod.store(prod, Ordering::Relaxed);

        // Stop if empty.
        let cons = sq.cons.load(Ordering::Relaxed);
        if smmu_v3_q_idx(log2, cons) == smmu_v3_q_idx(log2, prod)
            && smmu_v3_q_wrp(log2, cons) == smmu_v3_q_wrp(log2, prod)
        {
            break;
        }

        // Print event information.
        let off = smmu_v3_q_idx(log2, cons) as usize * words * size_of::<u64>();
        sq.buf
            .sync(off, words * size_of::<u64>(), DmaSync::POSTWRITE);
        let e = |i: usize| sq.buf.read::<u64>(off + i * size_of::<u64>());
        if words == 4 {
            printf(format_args!(
                "{}: {} 0x{:x} 0x{:x} 0x{:x} 0x{:x}\n",
                core.xname(),
                what,
                e(0),
                e(1),
                e(2),
                e(3)
            ));
        } else {
            printf(format_args!(
                "{}: {} 0x{:x} 0x{:x}\n",
                core.xname(),
                what,
                e(0),
                e(1)
            ));
        }

        // Let HW know we consumed
        let cons = q_next(log2, cons);
        sq.cons.store(cons, Ordering::Relaxed);
        hal::dev::dma::membar_sync(); // membar_sync(): dmb sy
        smmu_v3_write_4(core, cons_reg, cons);

        handled = 1;
    }

    // Sync overflow flag
    let prod = sq.prod.load(Ordering::Relaxed);
    let cons = sq.cons.load(Ordering::Relaxed);
    if smmu_v3_q_ovf(prod) != smmu_v3_q_ovf(cons) {
        let cons = smmu_v3_q_ovf(prod) | smmu_v3_q_wrp(log2, cons) | smmu_v3_q_idx(log2, cons);
        sq.cons.store(cons, Ordering::Relaxed);
        hal::dev::dma::membar_sync(); // membar_sync(): dmb sy
        smmu_v3_write_4(core, cons_reg, cons);
    }

    handled
}

/// `smmu_v3_event_irq(cookie)`: prints the event queue's entries.
pub fn smmu_v3_event_irq(cookie: &AnyArc, _irq: &hal::cpu::intr::InIrq) -> i32 {
    let core = irq_of(cookie).core;
    let Some(sq) = core.eventq.get() else {
        return 0;
    };
    smmu_v3_q_drain(
        core,
        sq,
        SMMU_V3_EVENTQ_PROD,
        SMMU_V3_EVENTQ_CONS,
        4,
        "event",
    )
}

/// `smmu_v3_gerr_irq(cookie)`: reports a global error and acknowledges it.
pub fn smmu_v3_gerr_irq(cookie: &AnyArc, _irq: &hal::cpu::intr::InIrq) -> i32 {
    let core = irq_of(cookie).core;

    let gerror = smmu_v3_read_4(core, SMMU_V3_GERROR);
    let gerrorn = smmu_v3_read_4(core, SMMU_V3_GERRORN);
    smmu_v3_write_4(core, SMMU_V3_GERRORN, gerror);

    let gerror = (gerror ^ gerrorn) & SMMU_V3_GERROR_MASK;

    if gerror & SMMU_V3_GERROR_CMDQ_ERR != 0 {
        let cons = smmu_v3_read_4(core, SMMU_V3_CMDQ_CONS);
        printf(format_args!(
            "{}: cmdq error 0x{:x} on cmd idx {}\n",
            core.xname(),
            smmu_v3_cmdq_cons_err(cons),
            smmu_v3_q_idx(core.cfg().cmdq_log2, cons)
        ));
    } else {
        printf(format_args!("{}: gerror 0x{:x}\n", core.xname(), gerror));
    }

    1
}

/// `smmu_v3_priq_irq(cookie)`: prints the PRI queue's entries.
pub fn smmu_v3_priq_irq(cookie: &AnyArc, _irq: &hal::cpu::intr::InIrq) -> i32 {
    let core = irq_of(cookie).core;
    let Some(sq) = core.priq.get() else {
        return 0;
    };
    smmu_v3_q_drain(core, sq, SMMU_V3_PRIQ_PROD, SMMU_V3_PRIQ_CONS, 2, "pri")
}

/// `smmu_v3_read_4(sc, off)`.
fn smmu_v3_read_4(core: &SmmuCore, off: usize) -> u32 {
    core.regs.read_at::<u32>(off)
}

/// `smmu_v3_write_4(sc, off, val)`.
fn smmu_v3_write_4(core: &SmmuCore, off: usize, val: u32) {
    core.regs.write_at::<u32>(off, val);
}

/// `smmu_v3_write_8(sc, off, val)` (the C's `smmu_v3_read_8` has no caller and is not
/// written).
fn smmu_v3_write_8(core: &SmmuCore, off: usize, val: u64) {
    core.regs.write_at::<u64>(off, val);
}

/// `smmu_v3_write_ack(sc, off, ack_off, val)`: writes `val` and waits for the acknowledge
/// register to show it; `ETIMEDOUT` (after the C's line) when it does not.
fn smmu_v3_write_ack(core: &SmmuCore, off: usize, ack_off: usize, val: u32) -> Result<(), Errno> {
    smmu_v3_write_4(core, off, val);

    if (0..100_000).any(|_| smmu_v3_read_4(core, ack_off) == val) {
        return Ok(());
    }

    printf(format_args!("{}: failed waiting for ack\n", core.xname()));
    Err(Errno::ETIMEDOUT)
}

/// `smmu_v3_domain_create(dom)`: an ASID, a context descriptor pointing at the domain's
/// tables, and the stream's table entry pointing at the descriptor. Bug 446: a failure
/// after the ASID gives it back (the descriptor is freed by its drop).
fn smmu_v3_domain_create(
    core: &'static SmmuCore,
    st: &mut SmmuState,
    sid: u32,
    stage: u32,
) -> Result<SmmuDomain, Errno> {
    let cfg = core.cfg();
    if u64::from(sid) >= (1u64 << cfg.sidsize) {
        return Err(Errno::EINVAL);
    }
    if stage != 1 {
        return Err(Errno::EINVAL);
    }

    let asid_max: u16 = if cfg.has_asid16s { u16::MAX } else { 0xff };
    if st.next_asid == asid_max {
        return Err(Errno::EINVAL);
    }
    let asid = st.next_asid;
    st.next_asid += 1;

    match smmu_v3_domain_make(core, st, sid, stage, asid) {
        Ok(dom) => Ok(dom),
        Err(e) => {
            if st.next_asid == asid + 1 {
                st.next_asid = asid;
            }
            Err(e)
        }
    }
}

/// The body of [`smmu_v3_domain_create`] once the ASID is taken.
fn smmu_v3_domain_make(
    core: &'static SmmuCore,
    st: &mut SmmuState,
    sid: u32,
    stage: u32,
    asid: u16,
) -> Result<SmmuDomain, Errno> {
    let cfg = core.cfg();
    let Some(mut cd) = smmu_dmamem_alloc(core, 64, 64) else {
        printf(format_args!(": can't allocate context descriptor\n"));
        return Err(Errno::ENOMEM);
    };

    let iovabits = if stage == 1 {
        cfg.va_bits
    } else {
        cfg.ipa_bits
    };
    let root = smmu_domain_root(core, iovabits);
    let pa = smmu_root_pa(root);

    cd.write::<u64>(
        0,
        smmu_v3_cd_0_tcr_t0sz(u64::from(64 - iovabits))
            | SMMU_V3_CD_0_TCR_TG0_4KB
            | SMMU_V3_CD_0_TCR_IRGN0_WBWA
            | SMMU_V3_CD_0_TCR_ORGN0_WBWA
            | SMMU_V3_CD_0_TCR_SH0_ISH
            | SMMU_V3_CD_0_TCR_EPD1
            | SMMU_V3_CD_0_V
            | SMMU_V3_CD_0_TCR_IPS_48BIT
            | SMMU_V3_CD_0_AA64
            | SMMU_V3_CD_0_R
            | SMMU_V3_CD_0_A
            | SMMU_V3_CD_0_ASET
            | smmu_v3_cd_0_asid(u64::from(asid)),
    );
    cd.write::<u64>(8, pa);
    cd.write::<u64>(
        24,
        smmu_v3_cd_3_mair_attr(SMMU_V3_CD_3_MAIR_DEVICE_nGnRnE, 0)
            | smmu_v3_cd_3_mair_attr(SMMU_V3_CD_3_MAIR_DEVICE_nGnRE, 1)
            | smmu_v3_cd_3_mair_attr(SMMU_V3_CD_3_MAIR_DEVICE_NC, 2)
            | smmu_v3_cd_3_mair_attr(SMMU_V3_CD_3_MAIR_DEVICE_WB, 3)
            | smmu_v3_cd_3_mair_attr(SMMU_V3_CD_3_MAIR_DEVICE_WT, 4),
    );
    cd.sync(0, cd.len(), DmaSync::PREWRITE);
    smmu_v3_cfgi_cd(core, sid);

    let iova = smmu_iovamap(core, sid, iovabits).ok_or(Errno::ENOMEM)?;

    let sidx = sid as usize;
    let ste_off;
    let ste: &mut DmaBuf = if let Some(l2s) = st.strtab_l2.as_mut() {
        let slot = &mut l2s[sidx / 256];
        if slot.is_none() {
            let Some(l2) = smmu_dmamem_alloc(core, 256 * 8 * size_of::<u64>(), 64 * 1024) else {
                printf(format_args!("{}: can't allocate strtab\n", core.xname()));
                return Err(Errno::ENXIO);
            };
            let l2_addr = l2.seg().addr;
            let Some(l2) = MBox::new(M_DEVBUF, M_WAITOK, l2) else {
                kpanic(format_args!("smmu_v3_domain_create: out of memory"));
            };
            *slot = Some(l2);
            let Some(l1) = st.strtab_l1.as_mut() else {
                return Err(Errno::ENXIO);
            };
            let off = (sidx / 256) * size_of::<u64>();
            l1.write::<u64>(off, l2_addr | (8 /* split */ + 1));
            l1.sync(off, size_of::<u64>(), DmaSync::PREWRITE);
        }
        ste_off = (sidx % 256) * STE_BYTES;
        match slot.as_deref_mut() {
            Some(l2) => l2,
            None => return Err(Errno::ENXIO),
        }
    } else {
        ste_off = sidx * STE_BYTES;
        match st.strtab_l1.as_mut() {
            Some(l1) => l1,
            None => return Err(Errno::ENXIO),
        }
    };

    // Bug 449: NS-EL1 (the C's commented-out form) without the EL2 regime.
    let strw = if cfg.has_hyp {
        SMMU_V3_STE_1_STRW_EL2
    } else {
        SMMU_V3_STE_1_STRW_NSEL1
    };
    ste.write::<u64>(
        ste_off + size_of::<u64>(),
        SMMU_V3_STE_1_S1CIR_WBRA
            | SMMU_V3_STE_1_S1COR_WBRA
            | SMMU_V3_STE_1_S1CSH_ISH
            | SMMU_V3_STE_1_EATS_TRANS
            | strw
            | SMMU_V3_STE_1_S1DSS_SSID0,
    );
    // Word 0, with the valid bit, last.
    ste.write::<u64>(
        ste_off,
        SMMU_V3_STE_0_V | SMMU_V3_STE_0_CFG_S1_TRANS | SMMU_V3_STE_0_S1FMT_LINEAR | cd.seg().addr,
    );
    ste.sync(ste_off, STE_BYTES, DmaSync::PREWRITE);
    smmu_v3_cfgi_ste(core, sid);

    smmu_v3_tlbi_asid(core, asid);

    Ok(smmu_domain_new(
        core,
        sid,
        stage,
        DomainParts {
            root,
            cb_idx: 0,
            smr_idx: 0,
            asid,
            cd: Some(cd),
            iova,
        },
    ))
}

/// Puts the command `cmd0, cmd1` in the command queue and moves `CMDQ_PROD` past it: the
/// insertion each of the C's command functions repeats. `false` (after the C's complaint)
/// when the queue is full (bug 448).
fn smmu_v3_cmd_put(core: &SmmuCore, q: &mut SmmuCmdq, cmd0: u64, cmd1: u64) -> bool {
    let log2 = q.size_log2;

    // TODO: Handle this more properly.
    q.cons = smmu_v3_read_4(core, SMMU_V3_CMDQ_CONS);
    if smmu_v3_q_idx(log2, q.cons) == smmu_v3_q_idx(log2, q.prod)
        && smmu_v3_q_wrp(log2, q.cons) != smmu_v3_q_wrp(log2, q.prod)
    {
        printf(format_args!("{}: CMDQ ran out of space\n", core.xname()));
        return false;
    }

    let off = smmu_v3_q_idx(log2, q.prod) as usize * 2 * size_of::<u64>();
    q.buf.sync(off, 2 * size_of::<u64>(), DmaSync::POSTREAD);
    q.buf.write::<u64>(off, cmd0);
    q.buf.write::<u64>(off + size_of::<u64>(), cmd1);
    q.buf.sync(off, 2 * size_of::<u64>(), DmaSync::PREWRITE);

    // Let HW know we produced
    q.prod = q_next(log2, q.prod);
    hal::dev::dma::membar_sync(); // membar_sync(): dmb sy
    smmu_v3_write_4(core, SMMU_V3_CMDQ_PROD, q.prod);
    true
}

/// `smmu_v3_sync(sc)`: a `CMD_SYNC`, then waits until the hardware consumed every command.
fn smmu_v3_sync(core: &SmmuCore, q: &mut SmmuCmdq) -> Result<(), Errno> {
    if !smmu_v3_cmd_put(core, q, SMMU_V3_CMD_SYNC | SMMU_V3_CMD_SYNC_0_CS_SEV, 0) {
        return Err(Errno::ETIMEDOUT);
    }

    let log2 = q.size_log2;
    // TODO: In a better world, where CPUs could concurrently put in commands, we should be
    // able to wait until it has *passed* the prod we set.
    for _ in 0..100_000 {
        // Wait until HW processing caught up with us.
        q.cons = smmu_v3_read_4(core, SMMU_V3_CMDQ_CONS);
        if smmu_v3_q_wrp(log2, q.cons) == smmu_v3_q_wrp(log2, q.prod)
            && smmu_v3_q_idx(log2, q.cons) == smmu_v3_q_idx(log2, q.prod)
        {
            return Ok(());
        }
    }

    printf(format_args!("{}: timeout waiting for SYNC\n", core.xname()));
    q.cons = smmu_v3_read_4(core, SMMU_V3_CMDQ_CONS);
    Err(Errno::ETIMEDOUT)
}

/// The command queue under `sc_cmdq_mtx`; `panic(9)` before the attach made it.
fn smmu_v3_cmdq(core: &SmmuCore) -> &Mutexed<SmmuCmdq> {
    match core.cmdq.get() {
        Some(q) => q,
        None => kpanic(format_args!("smmu: no command queue")),
    }
}

/// One command and a sync under the command queue lock (the body of the C's
/// `smmu_v3_cfgi_*`, `smmu_v3_tlbi_all` and `smmu_v3_tlbi_asid`).
fn smmu_v3_cmd_sync(core: &SmmuCore, cmd0: u64, cmd1: u64) {
    let mut q = smmu_v3_cmdq(core).lock();
    if smmu_v3_cmd_put(core, &mut q, cmd0, cmd1) {
        let _ = smmu_v3_sync(core, &mut q);
    }
}

/// `smmu_v3_cfgi_all(sc)`: invalidates every cached stream table entry.
fn smmu_v3_cfgi_all(core: &SmmuCore) {
    smmu_v3_cmd_sync(
        core,
        SMMU_V3_CMD_CFGI_STE_RANGE,
        smmu_v3_cmd_cfgi_1_range(31),
    );
}

/// `smmu_v3_cfgi_cd(dom)`: invalidates the cached context descriptor of stream `sid`.
fn smmu_v3_cfgi_cd(core: &SmmuCore, sid: u32) {
    smmu_v3_cmd_sync(
        core,
        SMMU_V3_CMD_CFGI_CD | smmu_v3_cmd_cfgi_0_sid(u64::from(sid)),
        SMMU_V3_CMD_CFGI_1_LEAF,
    );
}

/// `smmu_v3_cfgi_ste(dom)`: invalidates the cached stream table entry of stream `sid`.
fn smmu_v3_cfgi_ste(core: &SmmuCore, sid: u32) {
    smmu_v3_cmd_sync(
        core,
        SMMU_V3_CMD_CFGI_STE | smmu_v3_cmd_cfgi_0_sid(u64::from(sid)),
        SMMU_V3_CMD_CFGI_1_LEAF,
    );
}

/// `smmu_v3_tlbi_all(sc, op)`: a whole-TLB invalidation `op`.
fn smmu_v3_tlbi_all(core: &SmmuCore, op: u64) {
    smmu_v3_cmd_sync(core, op, 0);
}

/// `smmu_v3_tlbi_asid(dom)`: invalidates `asid` (`TLBI_EL2_ASID`, or the C's
/// commented-out `TLBI_NH_ASID` without the EL2 regime: bug 449).
fn smmu_v3_tlbi_asid(core: &SmmuCore, asid: u16) {
    let op = if core.cfg().has_hyp {
        SMMU_V3_CMD_TLBI_EL2_ASID
    } else {
        SMMU_V3_CMD_TLBI_NH_ASID
    };
    smmu_v3_cmd_sync(core, op | smmu_v3_cmd_tlbi_0_asid(u64::from(asid)), 0);
}

/// `smmu_v3_tlbi_va(dom, va)`: invalidates `va` in the domain's ASID (`TLBI_EL2_VA`, or
/// `TLBI_NH_VA` without the EL2 regime: bug 449); the caller syncs.
fn smmu_v3_tlbi_va(dom: &SmmuDomain, va: u64) {
    let core = dom.core;
    let op = if core.cfg().has_hyp {
        SMMU_V3_CMD_TLBI_EL2_VA
    } else {
        SMMU_V3_CMD_TLBI_NH_VA
    };

    let mut q = smmu_v3_cmdq(core).lock();
    let _ = smmu_v3_cmd_put(
        core,
        &mut q,
        op | smmu_v3_cmd_tlbi_0_vmid(0) | smmu_v3_cmd_tlbi_0_asid(u64::from(dom.asid)),
        va | SMMU_V3_CMD_TLBI_1_LEAF,
    );
    // callee is responsible for smmu_v3_tlb_sync_context()
}

/// `smmu_v3_tlb_sync_context(dom)`.
fn smmu_v3_tlb_sync_context(dom: &SmmuDomain) {
    let mut q = smmu_v3_cmdq(dom.core).lock();
    let _ = smmu_v3_sync(dom.core, &mut q);
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    // A core over host pages standing for its registers (a register reads what was last
    // written), the tables from its two pools over the host's direct map, a fake parent tag
    // under the domain's tag. Every test holds `testutil::MEMORY` through `pages_install`.

    use std::sync::MutexGuard;
    use std::{assert, assert_eq, assert_ne};

    use hal::dev::mmio::{DevCache, Mmio, Untyped};
    use sysdefs::base::types::Paddr;

    use super::*;
    use crate::dev::bus_dma::FakeDmaTag;
    use crate::dev::device::{ConfigRow, DriverOps, FSTATE_NOTFOUND};
    use crate::testutil;

    /// A row for the core's node, never attached.
    struct Row;

    impl ConfigRow for Row {
        fn driver(&'static self) -> &'static dyn DriverOps {
            panic!("never attached")
        }
        fn parents(&self) -> &'static [i16] {
            &[]
        }
        fn starunit1(&self) -> i16 {
            0
        }
        fn unit(&self) -> i16 {
            0
        }
        fn set_unit(&self, _unit: i16) {}
        fn fstate(&self) -> i16 {
            FSTATE_NOTFOUND
        }
        fn set_fstate(&self, _fstate: i16) {}
    }

    static ROW: Row = Row;

    /// `pages` pages of host memory standing for the registers.
    fn regs(pages: usize) -> Mmio<Untyped> {
        #[repr(C, align(4096))]
        struct Page([u8; 4096]);
        let v: Box<[Page]> = (0..pages).map(|_| Page([0; 4096])).collect();
        let p = Box::into_raw(v).cast::<Page>();
        crate::vm::km::map_device(
            Paddr::new(p.expose_provenance()),
            pages * 4096,
            DevCache::Device,
        )
        .expect("map the registers")
    }

    /// The test's memory and a core (v2 with 4 KB register pages, one global page, eight
    /// banks), its pools made, over a fake parent tag.
    pub(crate) fn machine(
        v3: bool,
    ) -> (
        MutexGuard<'static, ()>,
        &'static SmmuCore,
        &'static FakeDmaTag,
    ) {
        let g = testutil::pages_install(16 << 20);
        testutil::kernel_maps_install();
        let fake = FakeDmaTag::make();
        let dmat: &'static &'static FakeDmaTag = Box::leak(Box::new(fake));
        let dev = crate::dev::pv::virtio::test_node(&ROW, "smmu0");
        let core: &'static SmmuCore = Box::leak(Box::new(SmmuCore::new(dev, regs(16), dmat, v3)));
        smmu_attach(core).expect("the pools");
        let cfg = SmmuCfg {
            has_s1: true,
            va_bits: 48,
            ipa_bits: 48,
            pa_bits: 48,
            pagesize: 4096,
            numpage: 1,
            num_context_banks: 8,
            num_streams: 4,
            has_smr: true,
            sidsize: 8,
            cmdq_log2: 4,
            eventq_log2: 4,
            ..SmmuCfg::default()
        };
        core.cfg.set(cfg).expect("set once");
        let mut st = core.state.write();
        st.cb = Some(smmu_array(cfg.num_context_banks, false));
        st.smr = Some(smmu_array(cfg.num_streams, None));
        drop(st);
        (g, core, fake)
    }

    /// A stage-1 domain of `core` for stream `sid` with 48 bits of I/O space, made by hand
    /// (no bank programmed).
    fn domain(core: &'static SmmuCore, sid: u32) -> &'static SmmuDomain {
        let root = smmu_domain_root(core, 48);
        let iova = smmu_iovamap(core, sid, 48).expect("an extent");
        let dom = smmu_domain_new(
            core,
            sid,
            1,
            DomainParts {
                root,
                cb_idx: 1,
                smr_idx: 0,
                asid: 0,
                cd: None,
                iova,
            },
        );
        let dom: &'static SmmuDomain = Box::leak(Box::new(dom));
        dom.iova
            .alloc_region(0, PAGE_SIZE, EX_WAITOK)
            .expect("the first page");
        dom
    }

    /// The domain's tag over `parent`.
    fn tag(dom: &'static SmmuDomain, parent: &'static FakeDmaTag) -> &'static SmmuTag {
        let p: &'static &'static FakeDmaTag = Box::leak(Box::new(parent));
        Box::leak(Box::new(SmmuTag {
            dom,
            parent: p,
            blocks: Mutexed::new(hal::cpu::intr::IPL_VM, Vec::new()),
            coherent: OnceStatic::new(),
        }))
    }

    /// The descriptor `va` maps to, if its levels exist.
    fn pte(dom: &SmmuDomain, va: u64) -> Option<u64> {
        smmu_vp_lookup(dom, va)
            .ok()
            .map(|e| e.load(Ordering::Relaxed))
    }

    #[test]
    fn the_level_indices_are_the_cpus() {
        let va = (3u64 << 39) | (5 << 30) | (7 << 21) | (9 << 12) | 0x123;
        assert_eq!(vp_idx(va, VP_IDX0_POS), 3);
        assert_eq!(vp_idx(va, VP_IDX1_POS), 5);
        assert_eq!(vp_idx(va, VP_IDX2_POS), 7);
        assert_eq!(vp_idx(va, VP_IDX3_POS), 9);
        assert_eq!(vp_idx(u64::MAX, VP_IDX0_POS), 511);
    }

    #[test]
    fn a_pte_carries_the_page_the_cache_mode_and_the_access() {
        assert_eq!(
            smmu_fill_pte(0x1234_5678, PROT_READ | PROT_WRITE, PMAP_CACHE_WB),
            0x1234_5000 | PMAP_CACHE_WB as u64 | 3
        );
        // Bits past the 48 of an output address are dropped.
        assert_eq!(
            smmu_fill_pte(1 << 50, PROT_NONE, PMAP_CACHE_CI),
            PMAP_CACHE_CI as u64
        );
    }

    #[test]
    #[should_panic(expected = "invalid cache mode")]
    fn an_unknown_cache_mode_panics() {
        let _ = smmu_fill_pte(0, PROT_READ, PMAP_MD2 | PMAP_MD1);
    }

    #[test]
    fn levels_are_made_once_and_found_by_lookup() {
        let (_g, core, _fake) = machine(false);
        let dom = domain(core, 0x10);
        let va = 0x7f_0001_2000;
        assert_eq!(smmu_vp_lookup(dom, va).err(), Some(Errno::ENXIO));
        let (tables, leaves) = (core.vp_pool.nout(), core.vp3_pool.nout());
        let e = smmu_vp_enter(dom, va).expect("the levels");
        // Two tables (levels 1 and 2) and a leaf below the 4-level root.
        assert_eq!(core.vp_pool.nout(), tables + 2);
        assert_eq!(core.vp3_pool.nout(), leaves + 1);
        assert!(core::ptr::eq(e, smmu_vp_lookup(dom, va).expect("found")));
        // The next page shares every level; a second enter makes none.
        let _ = smmu_vp_enter(dom, va + PAGE_SIZE).expect("the same levels");
        let _ = smmu_vp_enter(dom, va).expect("again");
        assert_eq!(core.vp_pool.nout(), tables + 2);
        assert_eq!(core.vp3_pool.nout(), leaves + 1);

        // The root's entry is a table descriptor of its next level's frame.
        let SmmuRoot::L0(l0) = dom.root else {
            panic!("48 bits are four levels")
        };
        let vp1 = l0.next(vp_idx(va, VP_IDX0_POS)).expect("level 1");
        let desc = l0.entry(vp_idx(va, VP_IDX0_POS)).load(Ordering::Relaxed);
        assert_eq!(desc & 3, LX_TYPE_PT);
        assert_eq!(
            desc & !3,
            smmu_vp_pa("test", core::ptr::from_ref(vp1).addr())
        );
    }

    #[test]
    fn a_stage_1_page_is_write_back_and_writable() {
        let (_g, core, _fake) = machine(false);
        let dom = domain(core, 0x11);
        let va = 0x40_0000;
        smmu_enter(dom, va, 0x8765_4000, PROT_READ | PROT_WRITE, PMAP_CACHE_WB).expect("entered");
        let d = pte(dom, va).expect("mapped");
        assert_eq!(d & PTE_RPGN, 0x8765_4000);
        assert_eq!(d & 3, L3_P);
        assert_eq!(d & (7 << 2), attr_idx(SMMU_ATTR_WB));
        assert_eq!(d & attr_sh(3), attr_sh(SH_INNER));
        assert_ne!(d & ATTR_NG, 0);
        assert_ne!(d & ATTR_AF, 0);
        assert_ne!(d & ATTR_PXN, 0);
        // AP[1] (EL0) set, AP[2] (read-only) clear.
        assert_eq!(d & attr_ap(3), attr_ap(1));

        // Read-only.
        smmu_map(dom, va, 0x8765_4000, PROT_READ, PMAP_CACHE_CI);
        let d = pte(dom, va).expect("mapped");
        assert_eq!(d & attr_ap(3), attr_ap(3));
        assert_eq!(d & (7 << 2), attr_idx(SMMU_ATTR_CI));

        // PROT_NONE only makes the levels.
        smmu_enter(dom, va + PAGE_SIZE, 0, PROT_NONE, PMAP_CACHE_WB).expect("levels");
        assert_eq!(pte(dom, va + PAGE_SIZE), Some(0));

        smmu_pte_remove(dom, va);
        assert_eq!(pte(dom, va), Some(0));
    }

    #[test]
    #[should_panic(expected = "missing the l1")]
    fn removing_a_page_without_levels_panics() {
        let (_g, core, _fake) = machine(false);
        let dom = domain(core, 0x12);
        smmu_pte_remove(dom, 0x1234_5000);
    }

    #[test]
    fn a_map_takes_its_pages_and_a_guard_page_and_gives_them_back() {
        let (_g, core, fake) = machine(false);
        let dom = domain(core, 0x13);
        let t = tag(dom, fake);
        let req = MapReq {
            size: 3 * 4096,
            nsegments: 2,
            maxsegsz: 4096,
            ..MapReq::default()
        };
        let map = t.map_create(&req).expect("a map");
        assert_eq!(fake.creates.load(Ordering::Relaxed), 1);
        // 64 KB aligned, past the first page: the first 64 KB.
        let dva = 0x1_0000;
        // round_page(size) + nsegments pages, their levels entered, empty.
        for i in 0..5 {
            assert_eq!(pte(dom, dva + i * PAGE_SIZE), Some(0));
        }
        // The guard page and what follows are free: the next map starts 64 KB further.
        let map2 = t.map_create(&req).expect("another");
        drop(map2);
        drop(map);
        // The parent's maps went with them.
        assert_eq!(fake.destroys.load(Ordering::Relaxed), 2);
        // Both ranges are free again: a map of their sum fits at the first one.
        let big = MapReq {
            size: 0x1_0000 - 6 * 4096,
            nsegments: 1,
            maxsegsz: 0x1_0000,
            ..MapReq::default()
        };
        let m = t.map_create(&big).expect("the same space");
        drop(m);
    }

    #[test]
    fn a_load_rewrites_each_segment_to_its_iova_and_an_unload_clears_it() {
        let (_g, core, fake) = machine(false);
        let dom = domain(core, 0x14);
        let t = tag(dom, fake);
        let req = MapReq {
            size: 4 * 4096,
            nsegments: 4,
            maxsegsz: 4096,
            ..MapReq::default()
        };
        let mut map = t.map_create(&req).expect("a map");
        let dva = 0x1_0000;
        let raw = [
            DmaSeg {
                addr: 0x8000_0100,
                len: 0x200,
            },
            DmaSeg {
                addr: 0x9000_0000,
                len: 0x1000,
            },
        ];
        let mut segs = [DmaSeg::default(); 4];
        let n = map
            .load_raw(&raw, 0x1200, false, &mut segs)
            .expect("loaded");
        assert_eq!(n, 2);
        // The offset in the first page kept; the second segment on the next page.
        assert_eq!(segs[0].addr, dva + 0x100);
        assert_eq!(segs[1].addr, dva + PAGE_SIZE);
        assert_eq!(pte(dom, dva).expect("1") & PTE_RPGN, 0x8000_0000);
        assert_eq!(
            pte(dom, dva + PAGE_SIZE).expect("2") & PTE_RPGN,
            0x9000_0000
        );
        assert_eq!(pte(dom, dva + 2 * PAGE_SIZE), Some(0));

        map.unload();
        assert_eq!(fake.unloads.load(Ordering::Relaxed), 1);
        assert_eq!(pte(dom, dva), Some(0));
        assert_eq!(pte(dom, dva + PAGE_SIZE), Some(0));
        // The bank's invalidation was the last page's.
        assert_eq!(
            smmu_cb_read_8(core, 1, SMMU_CB_TLBIVAL),
            (1 << 48) | ((dva + PAGE_SIZE) >> PAGE_SHIFT)
        );

        // A drop of a loaded map unloads it first.
        let n = map
            .load_raw(&raw[..1], 0x200, false, &mut segs)
            .expect("again");
        assert_eq!(n, 1);
        drop(map);
        assert_eq!(fake.unloads.load(Ordering::Relaxed), 2);
        assert_eq!(pte(dom, dva), Some(0));
    }

    #[test]
    fn a_map_whose_levels_cannot_be_made_gives_its_iova_back() {
        let (_g, core, fake) = machine(false);
        let dom = domain(core, 0x15);
        let t = tag(dom, fake);
        let req = MapReq {
            size: 4096,
            nsegments: 1,
            maxsegsz: 4096,
            ..MapReq::default()
        };
        testutil::fail_pool("smmu_vp3", 1);
        assert_eq!(t.map_create(&req).err(), Some(Errno::ENOMEM));
        // Bug 444: the space is free again, the next map takes it.
        let _m = t.map_create(&req).expect("a map");
        assert_eq!(pte(dom, 0x1_0000), Some(0));
    }

    #[test]
    fn the_tags_memory_is_mapped_at_its_iova_and_given_back() {
        let (_g, core, fake) = machine(false);
        let dom = domain(core, 0x16);
        let t: &'static SmmuTag = tag(dom, fake);
        let req = DmaReq {
            size: 2 * 4096,
            align: 2 * 4096,
            ..DmaReq::default()
        };
        let buf = DmaBuf::alloc(t.memory(), &req).expect("memory");
        let dva = buf.seg().addr;
        assert_eq!(dva, 0x1_0000);
        assert_eq!(fake.mem.allocs.load(Ordering::Relaxed), 1);
        let pa = pte(dom, dva).expect("mapped") & PTE_RPGN;
        assert_ne!(pa, 0);
        assert_eq!(
            pte(dom, dva + PAGE_SIZE).expect("mapped") & PTE_RPGN,
            pa + PAGE_SIZE
        );
        drop(buf);
        assert_eq!(fake.mem.frees.load(Ordering::Relaxed), 1);
        assert_eq!(pte(dom, dva), Some(0));
        assert!(t.blocks.lock().is_empty());
        // The range is free again.
        let buf = DmaBuf::alloc(t.memory(), &req).expect("memory");
        assert_eq!(buf.seg().addr, dva);
    }

    #[test]
    fn a_new_table_is_written_back_before_the_smmu_is_pointed_at_it() {
        let (_g, core, _fake) = machine(false);
        assert!(!core.coherent);
        let _ = crate::vm::km::dcache_wb_take();
        let dom = domain(core, 0x1a);
        let SmmuRoot::L0(l0) = dom.root else {
            panic!("48 bits: a level-0 root");
        };
        let at = |va: usize| (va, VP_TABLE_BYTES);
        assert!(crate::vm::km::dcache_wb_take().contains(&at(smmu_root_va(dom.root))));

        let va = 0x1234_5000;
        smmu_vp_enter(dom, va).expect("the levels");
        let wb = crate::vm::km::dcache_wb_take();
        let vp1 = l0.next(vp_idx(va, VP_IDX0_POS)).expect("level 1");
        let vp2 = vp1.next(vp_idx(va, VP_IDX1_POS)).expect("level 2");
        let vp3 = vp2.next(vp_idx(va, VP_IDX2_POS)).expect("level 3");
        let entry = |e: &AtomicU64| (core::ptr::from_ref(e).addr(), size_of::<u64>());
        let steps = [
            (
                core::ptr::from_ref(vp1).addr(),
                entry(l0.entry(vp_idx(va, VP_IDX0_POS))),
            ),
            (
                core::ptr::from_ref(vp2).addr(),
                entry(vp1.entry(vp_idx(va, VP_IDX1_POS))),
            ),
            (
                core::ptr::from_ref(vp3).addr(),
                entry(vp2.entry(vp_idx(va, VP_IDX2_POS))),
            ),
        ];
        for (table, pointer) in steps {
            let t = wb
                .iter()
                .position(|w| *w == at(table))
                .expect("table written back");
            let p = wb
                .iter()
                .position(|w| *w == pointer)
                .expect("entry written back");
            assert!(t < p, "the table before the entry that points at it");
        }
    }

    #[test]
    fn a_lent_blocks_segment_is_not_a_run_to_load() {
        let (_g, core, fake) = machine(false);
        let dom = domain(core, 0x18);
        let t: &'static SmmuTag = tag(dom, fake);
        assert!(dom.tag.set(t).is_ok());
        let req = DmaReq {
            size: 4096,
            ..DmaReq::default()
        };
        let buf = DmaBuf::alloc(t.memory(), &req).expect("memory");
        let seg = buf.seg();
        // The block's segment (its IOVA) and a run inside it are the device's addresses.
        assert!(smmu_run_is_iova(dom, &seg));
        let inside = DmaSeg {
            addr: seg.addr + 0x100,
            len: 16,
        };
        assert!(smmu_run_is_iova(dom, &inside));
        // A run of the CPU's addresses past it is not.
        let cpu = DmaSeg {
            addr: seg.addr + 4 * PAGE_SIZE,
            len: 4096,
        };
        assert!(!smmu_run_is_iova(dom, &cpu));
        drop(buf);
        assert!(!smmu_run_is_iova(dom, &seg));
    }

    #[cfg(feature = "diagnostic")]
    #[test]
    #[should_panic(expected = "smmu_run_is_iova")]
    fn loading_a_lent_blocks_segment_fails_its_assertion() {
        let (_g, core, fake) = machine(false);
        let dom = domain(core, 0x19);
        let t: &'static SmmuTag = tag(dom, fake);
        assert!(dom.tag.set(t).is_ok());
        let buf = DmaBuf::alloc(
            t.memory(),
            &DmaReq {
                size: 4096,
                ..DmaReq::default()
            },
        )
        .expect("memory");
        let req = MapReq {
            size: 4096,
            nsegments: 1,
            maxsegsz: 4096,
            ..MapReq::default()
        };
        let mut map = t.map_create(&req).expect("a map");
        let mut segs = [DmaSeg::default(); 1];
        let _ = map.load_raw(&[buf.seg()], 4096, true, &mut segs);
    }

    #[test]
    fn a_reserved_region_is_clamped_to_the_iova_space() {
        let (_g, core, _fake) = machine(false);
        let dom = domain(core, 0x17);
        // A device map finds the domain.
        core.state.write().domains.insert_tail(dom);
        let end = dom.iova.ex_end;
        // Past the end: nothing.
        smmu_reserve_region(core, 0x17, end + 1, 0x1000);
        // Across the end: clamped, the last page reserved.
        smmu_reserve_region(core, 0x17, end - 0xfff, 0x10_0000);
        assert!(
            dom.iova
                .alloc_region(end - 0xfff, 0x1000, EX_NOWAIT)
                .is_err()
        );
        // A conflict is allowed.
        smmu_reserve_region(core, 0x17, 0, 0x2000);
        assert!(dom.iova.alloc_region(0x1000, 0x1000, EX_NOWAIT).is_err());
    }

    #[test]
    fn a_v2_domain_takes_a_stage_1_bank_and_a_stream_match_register() {
        let (_g, core, _fake) = machine(false);
        let mut st = core.state.write();
        let dom = smmu_v2_domain_create(core, &mut st, 0x21, 1).expect("a domain");
        // Stage 1 banks start past the stage-2 ones (none here).
        assert_eq!(dom.cb_idx, 0);
        assert_eq!(dom.smr_idx, 0);
        let smr = smmu_gr0_read_4(core, smmu_smr(0));
        assert_eq!(smr, (0x21 << SMMU_SMR_ID_SHIFT) | SMMU_SMR_VALID);
        assert_eq!(smmu_gr0_read_4(core, smmu_s2cr(0)), SMMU_S2CR_TYPE_TRANS);
        let ttbr0 = smmu_cb_read_8(core, 0, SMMU_CB_TTBR0);
        assert_eq!(ttbr0, smmu_root_pa(dom.root));
        let dom2 = smmu_v2_domain_create(core, &mut st, 0x22, 1).expect("another");
        assert_eq!((dom2.cb_idx, dom2.smr_idx), (1, 1));

        // Out of stream match registers: the bank taken is given back.
        let _ = smmu_v2_domain_create(core, &mut st, 0x23, 1).expect("third");
        let _ = smmu_v2_domain_create(core, &mut st, 0x24, 1).expect("fourth");
        let free_before = st
            .cb
            .as_ref()
            .expect("banks")
            .iter()
            .filter(|b| !**b)
            .count();
        assert_eq!(
            smmu_v2_domain_create(core, &mut st, 0x25, 1).err(),
            Some(Errno::ENXIO)
        );
        let free_after = st
            .cb
            .as_ref()
            .expect("banks")
            .iter()
            .filter(|b| !**b)
            .count();
        assert_eq!(free_before, free_after);
        assert!(testutil::printf_count("smmu0: out of streams, I/O device will fail\n") >= 1);
    }

    #[test]
    fn a_stream_has_one_domain_whoever_asks_first() {
        let (_g, core, fake) = machine(false);
        let p: &'static &'static FakeDmaTag = Box::leak(Box::new(fake));
        let a = smmu_device_map(core, 0x31, p);
        let b = smmu_device_map(core, 0x31, p);
        assert!(core::ptr::addr_eq(a, b));
        let c = smmu_device_map(core, 0x32, p);
        assert!(!core::ptr::addr_eq(a, c));
        assert_eq!(core.state.read().domains.iter().count(), 2);
        // The domain's first page is reserved.
        let dom = smmu_domain_lookup(core, 0x31).expect("found");
        assert!(dom.iova.alloc_region(0, PAGE_SIZE, EX_NOWAIT).is_err());

        // Two threads asking for a new stream at once find one domain (bug 443).
        std::thread::scope(|s| {
            let h: Vec<_> = (0..2)
                .map(|_| s.spawn(|| smmu_domain_lookup(core, 0x33).expect("a domain")))
                .collect();
            let got: Vec<_> = h.into_iter().map(|h| h.join().expect("joined")).collect();
            assert!(core::ptr::eq(got[0], got[1]));
        });
        assert_eq!(core.state.read().domains.iter().count(), 3);

        // A function behind a bridge is handed the bridge's domain tag: its own domain's
        // maps go through the bridge's parent, not through the bridge's domain.
        let d = smmu_device_map(core, 0x34, a);
        assert!(!core::ptr::addr_eq(a, d));
        let d = smmu_domain_lookup(core, 0x34)
            .and_then(|dom| dom.tag.get().copied())
            .expect("a tag");
        assert!(core::ptr::addr_eq(d.parent, p));
    }

    #[test]
    fn a_domain_tag_has_one_coherent_copy_over_its_parents() {
        let (_g, core, fake) = machine(false);
        let p: &'static &'static FakeDmaTag = Box::leak(Box::new(fake));
        let a = smmu_device_map(core, 0x41, p);
        let c = a.coherent();
        // A copy of its own, made once, which is its own coherent copy.
        assert!(!core::ptr::addr_eq(a, c));
        assert!(core::ptr::addr_eq(a.coherent(), c));
        assert!(core::ptr::addr_eq(c.coherent(), c));
        // The same domain over the parent's coherent copy.
        let dom = smmu_domain_lookup(core, 0x41).expect("found");
        let tag = dom.tag.get().copied().expect("a tag");
        let copy = tag.coherent.get().copied().expect("a copy");
        assert!(core::ptr::addr_eq(copy, c));
        assert!(core::ptr::eq(copy.dom, dom));
        assert!(core::ptr::addr_eq(copy.parent, p.coherent()));
        assert!(!core::ptr::addr_eq(copy.parent, p));
        // Its maps take their IOVA from the domain.
        let req = MapReq {
            size: 4096,
            nsegments: 1,
            maxsegsz: 4096,
            ..MapReq::default()
        };
        let mut map = c.map_create(&req).expect("a map");
        let mut segs = [DmaSeg::default(); 1];
        let raw = [DmaSeg {
            addr: 0x4000_0000,
            len: 4096,
        }];
        assert_eq!(map.load_raw(&raw, 4096, true, &mut segs), Ok(1));
        assert!(
            dom.iova
                .alloc_region(segs[0].addr, PAGE_SIZE, EX_NOWAIT)
                .is_err()
        );
    }

    #[test]
    fn the_v3_queue_indices_wrap_and_keep_the_overflow_flag() {
        let log2 = 4;
        assert_eq!(q_next(log2, 0), 1);
        assert_eq!(q_next(log2, 15), 1 << 4);
        assert_eq!(q_next(log2, (1 << 4) | 15), 0);
        let ovf = smmu_v3_q_ovf(u32::MAX);
        assert_eq!(q_next(log2, ovf | 3), ovf | 4);
    }

    #[test]
    fn a_v3_command_lands_in_its_slot_and_moves_the_producer() {
        let (_g, core, _fake) = machine(true);
        let buf = smmu_v3_q_alloc(core, 4, 2).expect("a queue");
        let mut q = SmmuCmdq {
            buf,
            size_log2: 4,
            prod: 0,
            cons: 0,
        };
        let cmd0 = SMMU_V3_CMD_CFGI_STE | smmu_v3_cmd_cfgi_0_sid(0x42);
        assert!(smmu_v3_cmd_put(core, &mut q, cmd0, SMMU_V3_CMD_CFGI_1_LEAF));
        assert_eq!(q.buf.read::<u64>(0), cmd0);
        assert_eq!(q.buf.read::<u64>(8), SMMU_V3_CMD_CFGI_1_LEAF);
        assert_eq!(q.prod, 1);
        assert_eq!(smmu_v3_read_4(core, SMMU_V3_CMDQ_PROD), 1);
        assert_eq!(smmu_v3_cmd_cfgi_0_sid(0x42) >> 32, 0x42);
    }

    #[test]
    fn a_v3_domain_failing_gives_its_asid_back() {
        let (_g, core, _fake) = machine(true);
        let mut st = core.state.write();
        st.next_asid = 7;
        // No stream table yet: the creation fails after the ASID was taken (bug 446).
        let _ = core.cmdq.set(Mutexed::new(
            hal::cpu::intr::IPL_VM,
            SmmuCmdq {
                buf: smmu_v3_q_alloc(core, 4, 2).expect("a queue"),
                size_log2: 4,
                prod: 0,
                cons: 0,
            },
        ));
        assert!(smmu_v3_domain_create(core, &mut st, 3, 1).is_err());
        assert_eq!(st.next_asid, 7);
        // A stream past the stream IDs, or stage 2, is refused before.
        assert_eq!(
            smmu_v3_domain_create(core, &mut st, 256, 1).err(),
            Some(Errno::EINVAL)
        );
        assert_eq!(
            smmu_v3_domain_create(core, &mut st, 3, 2).err(),
            Some(Errno::EINVAL)
        );
    }
}
/* </TESTS> */

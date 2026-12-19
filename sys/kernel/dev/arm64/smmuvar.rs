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
//! The System MMU's software state: `arch/arm64/dev/smmuvar.h`.
//!
//! Upstream: sys/arch/arm64/dev/smmuvar.h @ 3ce1f3f79392
//! LZ: sys/arch/arm64/dev/smmuvar.rs@e8249449d905
//!
//! One SMMU is a [`SmmuCore`] (`struct smmu_softc`), which its attachment (`smmu_fdt`, and
//! N7.11a's `smmu_acpi`) makes and leaks once: an IOMMU never detaches. Each stream ID (a
//! device) gets a [`SmmuDomain`] (`struct smmu_domain`): a context bank (v2) or a context
//! descriptor (v3), its own I/O page tables and an extent of I/O virtual addresses its DMA
//! maps allocate from.
//!
//! ## Deviations
//! - `struct smmu_cb` is empty in the C: a bank in use is a `true` of [`SmmuState::cb`].
//! - `ss_dom` is only ever tested for NULL: [`SmmuSmr::taken`].
//! - `sc_cb[i]` and `sc_smr[i]` are not blocks of their own (the C's empty `struct smmu_cb`
//!   and `struct smmu_smr`, one `M_DEVBUF` block each per domain): the arrays hold them.
//! - `v3`'s `has_hyp` is not in the C: `SMMU_IDR0.Hyp`, which picks the EL2 or the NS-EL1
//!   forms (bug 1957, `smmu.rs`'s Deviations).
//!
//! ## Redesign
//! - The softc's members fall in three groups by who writes them, each its own shape: what
//!   the attachment knows before the attach (the registers, the parent tag, the quirks:
//!   plain fields), the numbers the attach reads from the ID registers once ([`SmmuCfg`],
//!   set once), and what creating a domain changes ([`SmmuState`], under one sleeping
//!   lock: `sc_domains`, the banks and stream match registers, the v3 stream table and the
//!   next ASID; bug 1951). The v3 command queue is inside its mutex (`sc_cmdq_mtx`,
//!   `IPL_VM`); the event and PRI queues are their interrupt handlers' alone (their
//!   indices atomics).
//! - The C's unions of v2 and v3 members are gone: the v2 numbers and the v3 numbers are
//!   [`SmmuCfg`]'s, the domain's bank (v2) and ASID and context descriptor (v3) its own
//!   fields, set once at the domain's creation.
//! - The page tables are `hal::mem::ptpool`'s [`PtTable`]s and [`PtLeaf`]s from the core's
//!   two pools (`smmu_vp`, `smmu_vp3`, the C's item sizes); `sd_vp`'s union is
//!   [`SmmuRoot`].
//! - A domain is made whole before anyone sees it (its root, its bank or descriptor, its
//!   extent) and never changes afterwards but for its tables' entries and its tag
//!   (`sd_dmat`, set once by the first map); `sd_iova_mtx` is the extent's own lock (at
//!   `IPL_VM`, as the C's), `sd_pmap_mtx` [`SmmuDomain::levels`].
//! - The DMA memory of the queues, the stream table and the context descriptors is
//!   `hal`'s `DmaBuf` from the parent tag's memory (`struct smmu_dmamem`).

use core::sync::atomic::AtomicU32;

use hal::dev::dma::DmaBuf;
use hal::dev::mmio::{Mmio, Untyped};
use hal::ds::list::{List, ListEntry};
use hal::mem::malloc::{MArray, MBox};
use hal::mem::ptpool::{PtLeaf, PtPool, PtTable};
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use hal::sync::rwlock::Rwlocked;

use crate::base::extent::ExtentRef;
use crate::dev::bus_dma::DmaRef;
use crate::dev::device::DevRef;

/// `struct smmuvp3`: a last-level table.
pub type SmmuVp3 = PtLeaf;
/// `struct smmuvp2`.
pub type SmmuVp2 = PtTable<SmmuVp3>;
/// `struct smmuvp1`.
pub type SmmuVp1 = PtTable<SmmuVp2>;
/// `struct smmuvp0`: the root of a 4-level domain.
pub type SmmuVp0 = PtTable<SmmuVp1>;

/// `sd_vp`: a domain's root table, as `sd_4level` says.
#[derive(Clone, Copy)]
pub enum SmmuRoot {
    /// `sd_vp.l0`: four levels.
    L0(&'static SmmuVp0),
    /// `sd_vp.l1`: three levels.
    L1(&'static SmmuVp1),
}

/// `struct smmu_smr`: a stream match register in use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SmmuSmr {
    /// `ss_dom != NULL`: a domain uses it.
    pub taken: bool,
    /// `ss_id`.
    pub ss_id: u16,
    /// `ss_mask`.
    pub ss_mask: u16,
}

/// The numbers `smmu_v2_attach` or `smmu_v3_attach` reads from the ID registers, once.
#[derive(Clone, Copy, Debug, Default)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "the flags mirror struct smmu_softc's sc_has_* and the bypass quirk, set once by the attach"
)]
pub struct SmmuCfg {
    /// `sc_has_s1`.
    pub has_s1: bool,
    /// `sc_has_s2`.
    pub has_s2: bool,
    /// `sc_has_vmid16s`.
    pub has_vmid16s: bool,
    /// `sc_ipa_bits`.
    pub ipa_bits: u32,
    /// `sc_pa_bits`.
    pub pa_bits: u32,
    /// `sc_va_bits`.
    pub va_bits: u32,
    /// v2 `sc_pagesize`.
    pub pagesize: usize,
    /// v2 `sc_numpage`.
    pub numpage: usize,
    /// v2 `sc_num_context_banks`.
    pub num_context_banks: usize,
    /// v2 `sc_num_s2_context_banks`.
    pub num_s2_context_banks: usize,
    /// v2 `sc_has_exids`.
    pub has_exids: bool,
    /// v2 `sc_num_streams`.
    pub num_streams: usize,
    /// v2 `sc_stream_mask`.
    pub stream_mask: u16,
    /// v2 `sc_smr != NULL`: the SMMU matches streams by register.
    pub has_smr: bool,
    /// v2 `sc_bypass_quirk`.
    pub bypass_quirk: bool,
    /// v3 `sc_sidsize`.
    pub sidsize: u32,
    /// v3 `sc_2lvl_strtab`.
    pub two_lvl_strtab: bool,
    /// v3 `sc_has_asid16s`.
    pub has_asid16s: bool,
    /// v3 `sc_has_pri`.
    pub has_pri: bool,
    /// v3 `SMMU_IDR0.Hyp` (not in the C, bug 1957).
    pub has_hyp: bool,
    /// v3 `sc_cmdq.sq_size_log2`.
    pub cmdq_log2: u32,
    /// v3 `sc_eventq.sq_size_log2`.
    pub eventq_log2: u32,
    /// v3 `sc_priq.sq_size_log2`.
    pub priq_log2: u32,
}

/// What creating a domain changes, under one lock (`sc_domains` with what the C's
/// `smmu_domain_create` writes unlocked; bug 1951).
pub struct SmmuState {
    /// `sc_domains`.
    pub domains: List<SmmuDomainList>,
    /// v2 `sc_cb`: the banks in use (`M_DEVBUF`; `None` before the attach and on v3).
    pub cb: Option<MArray<bool>>,
    /// v2 `sc_smr`: the stream match registers in use (`None` without them).
    pub smr: Option<MArray<Option<SmmuSmr>>>,
    /// v3 `sc_strtab_l1`.
    pub strtab_l1: Option<DmaBuf>,
    /// v3 `sc_strtab_l2`: the second-level tables made so far (`M_DEVBUF`, one word each,
    /// as the C's array of pointers).
    pub strtab_l2: Option<MArray<Option<MBox<DmaBuf>>>>,
    /// v3 `sc_next_asid`.
    pub next_asid: u16,
}

impl SmmuState {
    /// No domain, no bank, no stream table.
    pub const fn new() -> Self {
        Self {
            domains: List::new(),
            cb: None,
            smr: None,
            strtab_l1: None,
            strtab_l2: None,
            next_asid: 0,
        }
    }
}

impl Default for SmmuState {
    fn default() -> Self {
        Self::new()
    }
}

/// The v3 command queue (`sc_cmdq`), inside `sc_cmdq_mtx`.
pub struct SmmuCmdq {
    /// `sq_sdm`.
    pub buf: DmaBuf,
    /// `sq_size_log2`.
    pub size_log2: u32,
    /// `sq_prod`.
    pub prod: u32,
    /// `sq_cons`.
    pub cons: u32,
}

/// A v3 queue the SMMU writes and one interrupt handler reads (`sc_eventq`, `sc_priq`).
pub struct SmmuEvq {
    /// `sq_sdm`.
    pub buf: DmaBuf,
    /// `sq_size_log2`.
    pub size_log2: u32,
    /// `sq_prod`: the last producer index read.
    pub prod: AtomicU32,
    /// `sq_cons`.
    pub cons: AtomicU32,
}

/// `struct smmu_softc`.
#[allow(
    clippy::struct_excessive_bools,
    reason = "the flags mirror struct smmu_softc's quirks (sc_is_mmu500, sc_is_ap806, sc_is_qcom), sc_coherent and the version"
)]
pub struct SmmuCore {
    /// `sc_dev`: for its name.
    pub dev: DevRef,
    /// `sc_iot`, `sc_ioh`.
    pub regs: Mmio<Untyped>,
    /// `sc_dmat`: the SMMU's own tag (its tables' and queues' memory).
    pub dmat: DmaRef,
    /// `sc_is_mmu500`.
    pub is_mmu500: bool,
    /// `sc_is_ap806`.
    pub is_ap806: bool,
    /// `sc_is_qcom`.
    pub is_qcom: bool,
    /// `sc_coherent`.
    pub coherent: bool,
    /// Version 3 (`smmu_v3_attach`), else version 2.
    pub v3: bool,
    /// The ID registers' numbers, set by the attach.
    pub cfg: OnceStatic<SmmuCfg>,
    /// `sc_vp_pool` (`smmu_vp`): every level with a next one.
    pub vp_pool: PtPool<PtTable<()>>,
    /// `sc_vp3_pool` (`smmu_vp3`).
    pub vp3_pool: PtPool<PtLeaf>,
    /// What creating a domain changes.
    pub state: Rwlocked<SmmuState>,
    /// v3 `sc_cmdq` in `sc_cmdq_mtx` (`IPL_VM`).
    pub cmdq: OnceStatic<Mutexed<SmmuCmdq>>,
    /// v3 `sc_eventq`.
    pub eventq: OnceStatic<SmmuEvq>,
    /// v3 `sc_priq`, with `sc_has_pri`.
    pub priq: OnceStatic<SmmuEvq>,
}

impl SmmuCore {
    /// A core over `regs` with the parent tag `dmat`, before its attach.
    pub fn new(dev: DevRef, regs: Mmio<Untyped>, dmat: DmaRef, v3: bool) -> Self {
        Self {
            dev,
            regs,
            dmat,
            is_mmu500: false,
            is_ap806: false,
            is_qcom: false,
            coherent: false,
            v3,
            cfg: OnceStatic::new(),
            vp_pool: PtPool::new(),
            vp3_pool: PtPool::new(),
            state: Rwlocked::new("smmudom", SmmuState::new()),
            cmdq: OnceStatic::new(),
            eventq: OnceStatic::new(),
            priq: OnceStatic::new(),
        }
    }

    /// The attach's numbers; `panic(9)` before the attach set them (no domain exists then).
    pub fn cfg(&self) -> &SmmuCfg {
        match self.cfg.get() {
            Some(cfg) => cfg,
            None => crate::assert::kpanic(format_args!("smmu: not attached")),
        }
    }

    /// `sc_dev.dv_xname`.
    pub fn xname(&self) -> &str {
        self.dev.xname()
    }
}

/// `struct smmu_domain`: a stream's translation, made whole by `smmu_domain_create` and
/// never freed.
pub struct SmmuDomain {
    /// `sd_sc`.
    pub core: &'static SmmuCore,
    /// `sd_sid`.
    pub sid: u32,
    /// `sd_stage`: 1 or 2.
    pub stage: u32,
    /// `sd_vp`.
    pub root: SmmuRoot,
    /// v2 `sd_cb_idx`.
    pub cb_idx: usize,
    /// v2 `sd_smr_idx`.
    pub smr_idx: usize,
    /// v3 `sd_asid`.
    pub asid: u16,
    /// v3 `sd_cd`, kept for the SMMU's reads.
    pub cd: Option<DmaBuf>,
    /// `sd_iovamap` (named `sd_exname`), its lock `sd_iova_mtx`.
    pub iova: ExtentRef,
    /// `sd_pmap_mtx` (`IPL_VM`): taken to add a level.
    pub levels: Mutexed<()>,
    /// `sd_dmat`: the tag of the first map, for every later one.
    pub tag: OnceStatic<&'static crate::dev::arm64::smmu::SmmuTag>,
    /// `sd_list`: the link in `sc_domains`.
    pub sd_list: ListEntry<SmmuDomain>,
}

hal::list_adapter!(
    /// `SIMPLEQ_HEAD(, smmu_domain)` through `sd_list`.
    pub SmmuDomainList: SmmuDomain, sd_list
);
/* </CODE> */

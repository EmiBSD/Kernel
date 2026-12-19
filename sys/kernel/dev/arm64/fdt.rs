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
 * Copyright (c) 2016 Patrick Wildt <patrick@blueri.se>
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
//! arm64's `<machine/fdt.h>` in the kernel: what a device-tree node's driver is attached with
//! (`struct fdt_attach_args`, [`FdtArgs`]), and the half of `<machine/simplebusvar.h>` a
//! child sees, the address translation of the bus it sits on ([`FdtBus`]: the C's
//! `fa_iot`/`fa_dmat`, a `simplebus` copy of its parent's tags with the `ranges` and
//! `dma-ranges` entries replaced). `mainbus(4)` and `simplebus(4)`
//! (`kernel::dev::arm64::{mainbus, simplebus}`) make both; a native child reads them back
//! from [`Aux::Typed`](crate::dev::device::Aux) with `downcast_ref::<FdtArgs>()`.
//!
//! Upstream: sys/arch/arm64/include/fdt.h @ 3ce1f3f79392
//! LZ: sys/arch/arm64/include/fdt.rs@e8249449d905
//!
//! The `fdt_intr_*` names of the header are `kernel::dev::arm64::intr`'s functions, as the C
//! defines them to the `arm_intr_*_fdt` ones; `stdout_node`, `stdout_speed` and
//! `fdt_find_cons` stay `bsd`'s `arm64/machdep.rs` with `consinit` (machdep, N9).
//!
//! ## Redesign
//! - LZ's `FdtAttachArgs<'a>` borrowed `malloc`ed arrays and two raw tag tables for the
//!   length of one `config_found_sm`: here [`FdtArgs`] is an owned, `'static` value under
//!   [`Aux::Typed`](crate::dev::device::Aux) (a bus's argument must be `Any`), its `reg` and
//!   `interrupts` [`MArray`]s (the C's `M_DEVBUF` blocks) freed when the bus drops it after
//!   the call, as the C's `free`s. A child keeps what it needs (a clone of the bus handle).
//! - `fa_iot` and `fa_dmat` (`bus_space_tag_t`, `bus_dma_tag_t`: tables of function pointers
//!   a `simplebus` copied from its parent with two entries replaced, `bus_private` and
//!   `_cookie` pointing back at its softc) -> one immutable chain, [`FdtBus`], a counted
//!   handle ([`FdtBusRef`]) the children clone: a level holds its node's cells and
//!   `ranges`/`dma-ranges`, and the replaced entries are its methods, [`FdtBus::step`]
//!   (`simplebus_bs_map`'s walk), [`FdtBus::mmap_step`] (`simplebus_bs_mmap`'s) and
//!   [`FdtBus::dma_addr`] (every level's `simplebus_dmamap_load_buffer`/`_raw` translation of
//!   one segment, which the kernel's DMA tag applies after its load, N7.11c).
//!   [`FdtBus::map`] is `bus_space_map` below the chain: every level's walk up to the root,
//!   then `km::map_device` of the physical address. Not a trait (decision 46's census):
//!   `simplebus` is the only tag overrider on the FDT side, so the chain is one concrete type.
//! - The `dma-coherent` copy of the DMA tag (`BUS_DMA_COHERENT` in a `malloc`ed tag the child
//!   keeps) -> [`FdtArgs::dma_coherent`], read by whoever makes the child's DMA memory
//!   (`DmaReq::coherent`): the node's own property or an enclosing bus's, as the C's flag
//!   reaches every tag copied below a coherent `simple-bus` ([`FdtBus::dma_coherent`]:
//!   `simplebus.c:82,110` copies the bus node's own, already coherent, tag); the node's own
//!   bit is [`FdtArgs::node_coherent`].
//! - A node's `fa_dmat` ([`FdtArgs::dmat`]) is the kernel's own tag since N7.11c
//!   (`kernel::dev::arm64::bus_dma::BusDmaTag`): its bus's ([`FdtBus::dma_tag`]: mainbus's
//!   static, or the translating tag of a bus whose chain has `dma-ranges`, made once and kept
//!   in the bus), its coherent copy for a `dma-coherent` node, its IOMMU's when it names one.
//!   The `FdtOffer` bridge that lent `bsd`'s tags (N7.3d to N7.11c) is gone, and so are the
//!   legacy tags' slots of the arguments and the buses (N7.11b part G).
//! - The C's buses call `iommu_device_map` once per offered node (`mainbus.c:273`,
//!   `simplebus.c:258`), disabled nodes and every pass included: so does
//!   [`FdtArgs::of_node`] (N7.11b), through the kernel's IOMMU registry (`ofw_misc`), and
//!   keeps the IOMMU's tag in the arguments; the bus's tag is asked of the bridge only for a
//!   node with an IOMMU entry. A bus whose node an IOMMU translates keeps that tag
//!   ([`FdtBus::child_of`], the C's `sc_dma` copied from `fa_dmat`) and its children's start
//!   from it (N7.11b).
//!
//! ## Deviations
//! - A node whose `reg` lines would be zero cells long (`#address-cells` and `#size-cells`
//!   both 0) gets no `reg`, where the C's mainbus divides by zero (`mainbus.c:229-230`;
//!   simplebus tests `line > 0`), as LZ; negative cell counts (a malformed tree) read as no
//!   `reg` either.
//! - A `ranges` or `dma-ranges` whose length is not a whole number of cells reads as none, so
//!   [`FdtBus::step`] answers `ESRCH` where the C walks the NULL `sc_ranges`
//!   (`simplebus.c:102-108`, `:299-303`), LZ's unlisted behaviour (P28); a cell read past the
//!   property's end reads 0 (the C reads past the array), and an entry of zero cells is walked
//!   one cell at a time (the C loops for ever), as LZ; [`FdtBus::dma_step`] over entries of
//!   zero cells walks none and returns the segment's address unchanged (the C's
//!   `simplebus_dmamap_load_*` loop for ever there too), as LZ.
//! - `simplebus_bs_mmap`'s `-1` and its `EINVAL` (an errno returned as a `paddr_t`) are both
//!   `None` ([`FdtBus::mmap_step`]), as LZ.
//! - `rlen`, the count of `dma-ranges` cells left, which the C does not reset between the
//!   segments of one load (`simplebus.c:403-407`, `:479-481`), starts whole for every segment
//!   ([`FdtBus::dma_addr`]; row 2001, N7.11c).
//! - The root's bus has no node and no `ranges` (mainbus's `sc_ranges` copy of the root's,
//!   which nothing in the C reads, is not made); `efi` and `apm` get the root's bus where the
//!   C gives `apm` no tags at all, since the typed form has no null, as LZ.

use core::any::Any;

use hal::dev::mmio::{DevCache, Mmio, RegBlock};
use hal::mem::malloc::{M_WAITOK, MArc, MArray};
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::Paddr;

use crate::assert::kpanic;
use crate::dev::arm64::bus_dma::BusDmaTag;
use crate::dev::bus_dma::DmaRef;
use crate::dev::device::{Aux, Bus, M_DEVBUF};
use crate::dev::ofw::fdt::{
    OF_getpropint, OF_getpropintarray, OF_getproplen, OF_is_compatible, OF_parent,
};
use crate::dev::ofw::ofw_misc::{iommu_device_do_map, iommu_device_lookup};

pub use crate::dev::ofw::fdt::FdtReg;

/// `M_TEMP` (`<sys/malloc.h>`): the cells read before they are parsed.
const M_TEMP: i32 = 127;

/// `nitems(sc_early_nodes)`: how many early-attached nodes a bus remembers.
pub const EARLY_NODES: usize = 64;

/// A counted handle of a bus's translation: what the C's children keep as `fa_iot` and
/// `fa_dmat` for their life.
pub type FdtBusRef = MArc<FdtBus>;

/// `struct fdt_attach_args`: what a device-tree node's driver is attached with. Owned and
/// `'static` (a bus's argument is [`Any`]); the bus drops it once `config_found_sm` returns,
/// so a child keeps what it needs (a clone of [`FdtArgs::bus`]).
pub struct FdtArgs {
    /// `fa_name`: `""` for a node, `"efi"` and `"apm"` for mainbus's two pseudo-children.
    pub name: &'static [u8],
    /// `fa_node`: the node's handle, 0 for `efi` and `apm`.
    pub node: i32,
    /// `fa_iot` and `fa_dmat`: the translation of the bus the node sits on.
    pub bus: FdtBusRef,
    /// The `BUS_DMA_COHERENT` of `fa_dmat`: the node has `dma-coherent`, or a bus it sits
    /// below has ([`FdtBus::dma_coherent`]).
    pub dma_coherent: bool,
    /// The node's own `dma-coherent` (the C's condition for the tag copy).
    own_coherent: bool,
    /// `fa_acells`: the `#address-cells` of the node's `reg`.
    pub acells: i32,
    /// `fa_scells`: its `#size-cells`.
    pub scells: i32,
    /// `fa_reg`/`fa_nreg` (`M_DEVBUF`), `None` for none (the C's NULL, no block).
    reg: Option<MArray<FdtReg>>,
    /// `fa_intr`/`fa_nintr` (`M_DEVBUF`): the `interrupts` cells, `None` for none.
    intr: Option<MArray<u32>>,
    /// `fa_dmat` after `iommu_device_map` (`mainbus.c:273`, `simplebus.c:258`): the tag the
    /// node's IOMMU gave it (over its bus's tag), or the tag an IOMMU gave its bus
    /// ([`FdtBus`]'s, the C's `sc_dma` copied from it, with the `dma-coherent` copy); `None`
    /// when neither names a registered IOMMU (the tag is then its bus's,
    /// [`FdtBus::dma_tag`]).
    iommu_dmat: Option<DmaRef>,
}

/// The nodes [`FdtArgs::of_node`] offered, in order, for the tests that count the offers
/// (each holds the tree's lock while it offers).
#[cfg(test)]
static OFFERED: std::sync::Mutex<alloc::vec::Vec<i32>> =
    std::sync::Mutex::new(alloc::vec::Vec::new());

impl FdtArgs {
    /// The arguments of `node` on `bus`, its `reg` read with `acells` and `scells` (the
    /// parent's), as `mainbus_attach_node` and `simplebus_attach_node` read them: `reg`
    /// parsed from its cells, `interrupts` copied, `dma-coherent` noted; then, when the node
    /// names a registered IOMMU, its tag through it (the C's `iommu_device_map`, once per
    /// offer). A bus calls it once for each node it offers, right before `config_found_sm`.
    pub fn of_node(node: i32, bus: &FdtBusRef, acells: i32, scells: i32) -> FdtArgs {
        let own_coherent = OF_getproplen(node, b"dma-coherent") >= 0;
        let mut fa = FdtArgs {
            name: b"",
            node,
            bus: bus.clone(),
            dma_coherent: own_coherent || bus.dma_coherent(),
            own_coherent,
            acells,
            scells,
            reg: read_reg(node, acells, scells),
            intr: read_cells(node, b"interrupts", M_DEVBUF),
            iommu_dmat: None,
        };
        #[cfg(test)]
        OFFERED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(node);
        // A bus an IOMMU translates hands its tag on (`simplebus.c:110`'s `sc_dma`, copied
        // from its `fa_dmat`), and a `dma-coherent` node gets its coherent copy
        // (`simplebus.c:251-257`).
        fa.iommu_dmat = bus
            .iommu_dmat
            .map(|t| if own_coherent { t.coherent() } else { t });
        // `iommu_device_map(node, dmat)`: the bus's tag (or its coherent copy) mapped through
        // the node's IOMMU entry, when it has one.
        if let Some((phandle, cells)) = iommu_device_lookup(node) {
            let dmat = fa.iommu_dmat.unwrap_or_else(|| fa.bus_dmat());
            fa.iommu_dmat = Some(iommu_device_do_map(phandle, &cells, dmat));
        }
        fa
    }

    /// A pseudo-child's arguments (`memset(&fa, 0, sizeof(fa)); fa.fa_name = name`): node 0,
    /// no registers, the root's `bus` (`mainbus_attach_efi`'s `sc_iot` and `sc_dmat`).
    pub fn named(name: &'static [u8], bus: &FdtBusRef) -> FdtArgs {
        FdtArgs {
            name,
            node: 0,
            bus: bus.clone(),
            dma_coherent: false,
            own_coherent: false,
            acells: 0,
            scells: 0,
            reg: None,
            intr: None,
            iommu_dmat: None,
        }
    }

    /// A pseudo-child's arguments with one register (`efi_attach`'s `smbios` offer:
    /// `fa.fa_reg = &reg; fa.fa_nreg = 1`), as [`FdtArgs::named`] otherwise.
    pub fn named_reg(name: &'static [u8], bus: &FdtBusRef, reg: FdtReg) -> FdtArgs {
        let mut fa = FdtArgs::named(name, bus);
        fa.reg = MArray::new(M_DEVBUF, M_WAITOK, 1, |_| reg);
        fa
    }

    /// The `FdtArgs` a bus handed as `aux`, `None` for another bus's (or a legacy) argument:
    /// how an FDT child's probe tells its bus.
    pub fn of_aux<'a>(aux: &'a Aux<'_>) -> Option<&'a FdtArgs> {
        match aux {
            Aux::Typed(a) => {
                let a: &'a (dyn Any + Send + Sync) = *a;
                a.downcast_ref::<FdtArgs>()
            }
            Aux::Legacy(_) => None,
        }
    }

    /// `fa_reg[0 .. fa_nreg]`.
    pub fn reg(&self) -> &[FdtReg] {
        self.reg.as_deref().unwrap_or(&[])
    }

    /// `fa_intr[0 .. fa_nintr]`.
    pub fn intr(&self) -> &[u32] {
        self.intr.as_deref().unwrap_or(&[])
    }

    /// The node's own `dma-coherent`: the condition of the C's tag copy (`mainbus.c:266`,
    /// `simplebus.c:251`), which [`FdtArgs::dma_coherent`] widens with the buses'.
    pub fn node_coherent(&self) -> bool {
        self.own_coherent
    }

    /// `fa_dmat`: the node's DMA tag, its IOMMU's when it names one, else its bus's
    /// ([`FdtArgs::bus_dmat`]): never absent, as the C's.
    pub fn dmat(&self) -> DmaRef {
        match self.iommu_dmat {
            Some(t) => t,
            None => self.bus_dmat(),
        }
    }

    /// The node's tag before its IOMMU: its bus's ([`FdtBus::dma_tag`], mainbus's or
    /// simplebus's `sc_dma`), or the `dma-coherent` copy of it for a node that has the
    /// property (`mainbus.c:266-272`, `simplebus.c:251-257`).
    fn bus_dmat(&self) -> DmaRef {
        let t = FdtBus::dma_tag(&self.bus);
        if self.own_coherent { t.coherent() } else { t }
    }
}

/// config(8)'s `fdt` attribute: the bus mainbus and simplebus offer the device tree's nodes
/// on, for a [`Driver`](crate::dev::device::Driver)'s `type Bus`.
pub struct Fdt;

impl Bus for Fdt {
    type Args = FdtArgs;
    const MISS: &'static str = "not a device-tree node";
}

/// `malloc(len, type, M_WAITOK)` of `n` cells, every one 0.
fn cells(type_: i32, n: usize) -> MArray<u32> {
    match MArray::new(type_, M_WAITOK, n, |_| 0) {
        Some(a) => a,
        None => kpanic(format_args!("fdt: out of memory for {n} cells")),
    }
}

/// A property of whole cells, copied (`malloc(len, type, M_WAITOK)` and
/// `OF_getpropintarray`), `None` when the node has none or its length is not a whole number
/// of cells.
fn read_cells(node: i32, prop: &[u8], type_: i32) -> Option<MArray<u32>> {
    let len = OF_getproplen(node, prop);
    if len <= 0 || len % 4 != 0 {
        return None;
    }
    let mut a = cells(type_, len as usize / 4);
    OF_getpropintarray(node, prop, &mut a);
    Some(a)
}

/// The node's `reg` with `acells` address and `scells` size cells per entry: each entry's
/// address and size from its first one or two cells (the C reads one cell for a count of 1
/// and two for 2; the first for any other positive count), `None` when the node has none,
/// when an entry would be zero cells long or the length is not a whole number of entries.
fn read_reg(node: i32, acells: i32, scells: i32) -> Option<MArray<FdtReg>> {
    let len = OF_getproplen(node, b"reg");
    let (Ok(a), Ok(s)) = (usize::try_from(acells), usize::try_from(scells)) else {
        return None;
    };
    let line = (a + s) * 4;
    let len = usize::try_from(len).ok().filter(|&l| l > 0)?;
    if line == 0 || len % line != 0 {
        return None;
    }
    let mut raw = cells(M_TEMP, len / 4);
    OF_getpropintarray(node, b"reg", &mut raw);
    let word = |i: usize| u64::from(raw.get(i).copied().unwrap_or(0));
    let regs = MArray::new(M_DEVBUF, M_WAITOK, len / line, |i| {
        let at = i * (a + s);
        let mut r = FdtReg::default();
        if a >= 1 {
            r.addr = word(at);
        }
        if a == 2 {
            r.addr = (r.addr << 32) | word(at + 1);
        }
        if s >= 1 {
            r.size = word(at + a);
        }
        if s == 2 {
            r.size = (r.size << 32) | word(at + a + 1);
        }
        r
    });
    match regs {
        Some(r) => Some(r),
        None => kpanic(format_args!(
            "fdt: out of memory for {} reg entries",
            len / line
        )),
    }
}

/// `sc_early_nodes[64]`: the nodes a bus attached in an early pass, which its later passes
/// skip; a 65th is not recorded, as the C's loop just ends.
#[derive(Clone, Copy)]
pub struct EarlyNodes {
    /// 0-terminated, as the C's array.
    nodes: [i32; EARLY_NODES],
}

impl EarlyNodes {
    /// None yet.
    pub const fn new() -> Self {
        Self {
            nodes: [0; EARLY_NODES],
        }
    }

    /// "Skip if already attached early": `node` is among them (the walk stops at the first
    /// empty slot).
    pub fn contains(&self, node: i32) -> bool {
        self.nodes
            .iter()
            .take_while(|&&n| n != 0)
            .any(|&n| n == node)
    }

    /// "Record nodes that we attach early": the first empty slot takes `node`; nothing when
    /// all 64 are taken.
    pub fn record(&mut self, node: i32) {
        if let Some(slot) = self.nodes.iter_mut().find(|n| **n == 0) {
            *slot = node;
        }
    }
}

impl Default for EarlyNodes {
    fn default() -> Self {
        Self::new()
    }
}

/// The address translation a bus gives its children: the root's (`&arm64_bs_tag`,
/// `&mainbus_dma_tag`: physical addresses, no translation), or a `simplebus`'s over its
/// parent's (`sc_bus`/`sc_dma` with `sc_ranges`/`sc_dmaranges`). Immutable once made, so any
/// CPU reads it as the C reads `sc_bus`.
pub struct FdtBus {
    /// The parent bus's translation; `None` for the root.
    parent: Option<FdtBusRef>,
    /// `sc_node`; 0 for the root.
    node: i32,
    /// `OF_parent(sc_node) == 0`: the bus's node is the tree's root, whose children's
    /// addresses `simplebus_bs_map` hands to the parent untranslated (read once here, where
    /// the C asks at each map).
    top: bool,
    /// `sc_acells`: the children's `#address-cells`.
    acells: i32,
    /// `sc_scells`: the children's `#size-cells`.
    scells: i32,
    /// `sc_pacells`: the parent's `#address-cells`.
    pacells: i32,
    /// `sc_rangeslen`: `ranges`' length in bytes, negative when the node has none.
    rangeslen: i32,
    /// `sc_ranges`: `ranges`' cells; `None` when it has none or not whole cells.
    ranges: Option<MArray<u32>>,
    /// `sc_dmaranges`: `dma-ranges`' cells (or the Raspberry Pi's); `None` for none.
    dmaranges: Option<MArray<u32>>,
    /// `BUS_DMA_COHERENT` in `sc_dma`: the bus's node or an enclosing bus's is
    /// `dma-coherent`.
    coherent: bool,
    /// The tag an IOMMU gave the bus's node (or an enclosing bus's): `sc_dma` copied from
    /// such an `fa_dmat`, which every child's tag starts from; `None` for a bus no IOMMU
    /// translates.
    iommu_dmat: Option<DmaRef>,
    /// The bus or an enclosing one has `dma-ranges`: its children's DMA tag translates.
    /// `simplebus.c:110-113` copies the tag for every bus, and its two loads return the
    /// parent's segments as they are when `sc_dmaranges` is NULL (`:406`, `:470`); a chain
    /// without any is given mainbus's tag here, which loads the same segments.
    translates: bool,
    /// The translating tag ([`FdtBus::dma_tag`], simplebus's `sc_dma`), made at the first ask
    /// and kept for the bus's life; it holds a handle of the bus, so neither is freed, as
    /// the C's softc.
    dma: OnceStatic<&'static BusDmaTag>,
}

/// One cell of a property as a `u64`; 0 past its end (see the module's deviations).
fn cell(r: &[u32], i: usize) -> u64 {
    r.get(i).copied().map_or(0, u64::from)
}

impl FdtBus {
    /// A new handle of `bus`, as a `malloc(9)`'d block that lives while a child holds it.
    fn counted(bus: FdtBus) -> FdtBusRef {
        match MArc::new(M_DEVBUF, M_WAITOK, bus) {
            Some(b) => b,
            None => kpanic(format_args!("fdt: out of memory for a bus")),
        }
    }

    /// The root's: mainbus's `&arm64_bs_tag` and `&mainbus_dma_tag`, which map and load
    /// physical addresses as they are.
    pub fn root() -> FdtBusRef {
        Self::counted(FdtBus {
            parent: None,
            node: 0,
            top: true,
            acells: 0,
            scells: 0,
            pacells: 0,
            rangeslen: 0,
            ranges: None,
            dmaranges: None,
            coherent: false,
            iommu_dmat: None,
            translates: false,
            dma: OnceStatic::new(),
        })
    }

    /// `simplebus_attach`'s tags for the bus at `node` below `parent`, whose own cells are
    /// `pacells` and `pscells`: the children's cells (the node's, defaulting to the parent's),
    /// `ranges`, `dma-ranges`, and the Raspberry Pi's missing `dma-ranges` supplied
    /// (`brcm,bcm2709`).
    pub fn child(parent: &FdtBusRef, node: i32, pacells: i32, pscells: i32) -> FdtBusRef {
        Self::make_child(parent, node, pacells, pscells, parent.iommu_dmat)
    }

    /// [`FdtBus::child`] for the bus node `fa` offers, with the tag its IOMMU (or its bus's)
    /// gave it: `simplebus_attach`'s `sc_dma`, copied from `fa_dmat`.
    pub fn child_of(fa: &FdtArgs) -> FdtBusRef {
        Self::make_child(&fa.bus, fa.node, fa.acells, fa.scells, fa.iommu_dmat)
    }

    /// The bus at `node` below `parent` whose children's tags start from `iommu_dmat`.
    fn make_child(
        parent: &FdtBusRef,
        node: i32,
        pacells: i32,
        pscells: i32,
        iommu_dmat: Option<DmaRef>,
    ) -> FdtBusRef {
        let rangeslen = OF_getproplen(node, b"ranges");
        let mut dmaranges = read_cells(node, b"dma-ranges", M_TEMP);
        // The device tree provided by the Raspberry Pi firmware lacks a "dma-ranges" option.
        // So provide the information until that gets fixed.
        if dmaranges.is_none() && OF_is_compatible(OF_parent(node), b"brcm,bcm2709") {
            let rpi = [0xc000_0000, 0x0000_0000, 0x3f00_0000];
            dmaranges = Some(match MArray::new(M_TEMP, M_WAITOK, 3, |i| rpi[i]) {
                Some(a) => a,
                None => kpanic(format_args!("fdt: out of memory for dma-ranges")),
            });
        }
        let translates = parent.translates || dmaranges.is_some();
        Self::counted(FdtBus {
            parent: Some(parent.clone()),
            node,
            top: OF_parent(node) == 0,
            acells: OF_getpropint(node, b"#address-cells", pacells as u32) as i32,
            scells: OF_getpropint(node, b"#size-cells", pscells as u32) as i32,
            pacells,
            rangeslen,
            ranges: read_cells(node, b"ranges", M_TEMP),
            dmaranges,
            coherent: parent.coherent || OF_getproplen(node, b"dma-coherent") >= 0,
            iommu_dmat,
            translates,
            dma: OnceStatic::new(),
        })
    }

    /// The parent bus's translation; `None` for the root.
    pub fn parent(&self) -> Option<&FdtBusRef> {
        self.parent.as_ref()
    }

    /// `sc_node`: the bus's node (0 for the root).
    pub fn node(&self) -> i32 {
        self.node
    }

    /// The bus's DMA tag is cache-coherent (`sc_dma._flags & BUS_DMA_COHERENT`): its node
    /// or an enclosing bus's node is `dma-coherent`, so every child's is.
    pub fn dma_coherent(&self) -> bool {
        self.coherent
    }

    /// `sc_acells`: the `#address-cells` of the children's `reg`.
    pub fn acells(&self) -> i32 {
        self.acells
    }

    /// `sc_scells`: their `#size-cells`.
    pub fn scells(&self) -> i32 {
        self.scells
    }

    /// The cells of one `ranges`/`dma-ranges` entry: child address, parent address, size.
    fn rone(&self) -> usize {
        let n = self.pacells.max(0) + self.acells.max(0) + self.scells.max(0);
        n as usize
    }

    /// The `ranges` entry covering `addr` (`covers(rfrom, rsize)`), translated: the loop of
    /// `simplebus_bs_map` and `simplebus_bs_mmap`.
    fn ranges_walk(&self, addr: u64, covers: impl Fn(u64, u64) -> bool) -> Option<u64> {
        let r = self.ranges.as_deref()?;
        let (a, p, s) = (
            self.acells.max(0) as usize,
            self.pacells.max(0) as usize,
            self.scells.max(0) as usize,
        );
        // An entry of zero cells is walked a cell at a time (the module's deviations).
        let step = self.rone().max(1);
        let mut rlen = r.len();
        let mut off = 0;
        // For each range.
        while rlen >= step {
            // Extract from and size, so we can see if we fit.
            let mut rfrom = cell(r, off);
            if a == 2 {
                rfrom = (rfrom << 32).wrapping_add(cell(r, off + 1));
            }
            let mut rsize = cell(r, off + a + p);
            if s == 2 {
                rsize = (rsize << 32).wrapping_add(cell(r, off + a + p + 1));
            }
            // Try next, if we're not in the range.
            if covers(rfrom, rsize) {
                // All good, extract to address and translate.
                let mut rto = cell(r, off + a);
                if p > 1 {
                    rto = (rto << 32).wrapping_add(cell(r, off + a + 1));
                }
                // Quietly drop the "flags" part of PCI addresses.
                if p > 2 {
                    rto = (rto << 32).wrapping_add(cell(r, off + a + 2));
                }
                return Some(addr.wrapping_sub(rfrom).wrapping_add(rto));
            }
            rlen -= step;
            off += step;
        }
        None
    }

    /// One level of `simplebus_bs_map`: `[addr, addr + size)` on this bus as its parent's
    /// address. The root, a bus whose node is the tree's root and a bus with an empty
    /// `ranges` pass it through; no `ranges` at all is `EINVAL`, no entry covering it
    /// `ESRCH`.
    pub fn step(&self, addr: u64, size: u64) -> Result<u64, Errno> {
        if self.parent.is_none() || self.top {
            return Ok(addr);
        }
        if self.rangeslen < 0 {
            return Err(Errno::EINVAL);
        }
        if self.rangeslen == 0 {
            return Ok(addr);
        }
        self.ranges_walk(addr, |rfrom, rsize| {
            addr >= rfrom && addr.wrapping_add(size) <= rfrom.wrapping_add(rsize)
        })
        .ok_or(Errno::ESRCH)
    }

    /// `bus_space_map`'s address on this bus as the physical one: [`FdtBus::step`] at every
    /// level up to the root, the first refusal answered.
    pub fn translate(&self, addr: u64, size: u64) -> Result<Paddr, Errno> {
        let mut a = addr;
        let mut bus = Some(self);
        while let Some(b) = bus {
            a = b.step(a, size)?;
            bus = b.parent.as_deref();
        }
        usize::try_from(a)
            .map(Paddr::new)
            .map_err(|_| Errno::EINVAL)
    }

    /// One level of `simplebus_bs_mmap`: `addr` on this bus as its parent's, `None` for the
    /// C's `-1` (no entry covers it) and its `EINVAL` (no `ranges`).
    pub fn mmap_step(&self, addr: u64) -> Option<u64> {
        if self.parent.is_none() || self.top {
            return Some(addr);
        }
        if self.rangeslen < 0 {
            return None;
        }
        if self.rangeslen == 0 {
            return Some(addr);
        }
        self.ranges_walk(addr, |rfrom, rsize| {
            addr >= rfrom && addr < rfrom.wrapping_add(rsize)
        })
    }

    /// One segment of `simplebus_dmamap_load_buffer`/`_raw`, after the parent's load:
    /// `[addr, addr + size)` in the parent's address space as the children's, through the
    /// first `dma-ranges` entry that covers it, or `addr` when none does (or the bus has
    /// none, the C's `sc_dmaranges == NULL`). Every segment walks every entry: the C's `rlen`
    /// carried from one segment to the next is row 2001.
    fn dma_step(&self, addr: u64, size: u64) -> u64 {
        let Some(r) = self.dmaranges.as_deref() else {
            return addr;
        };
        let mut rlen = r.len();
        let (a, p, s) = (
            self.acells.max(0) as usize,
            self.pacells.max(0) as usize,
            self.scells.max(0) as usize,
        );
        let rone = self.rone();
        let mut off = 0;
        // For each range.
        while rlen >= rone && rone > 0 {
            // Extract from and size, so we can see if we fit.
            let mut rfrom = cell(r, off + a);
            if p > 1 {
                rfrom = (rfrom << 32).wrapping_add(cell(r, off + a + 1));
            }
            // Quietly drop the "flags" part of PCI addresses.
            if p > 2 {
                rfrom = (rfrom << 32).wrapping_add(cell(r, off + a + 2));
            }
            let mut rsize = cell(r, off + a + p);
            if s == 2 {
                rsize = (rsize << 32).wrapping_add(cell(r, off + a + p + 1));
            }
            // Try next, if we're not in the range.
            if addr < rfrom || addr.wrapping_add(size) > rfrom.wrapping_add(rsize) {
                rlen -= rone;
                off += rone;
                continue;
            }
            // All good, extract to address and translate.
            let mut rto = cell(r, off);
            if a == 2 {
                rto = (rto << 32).wrapping_add(cell(r, off + 1));
            }
            return addr.wrapping_sub(rfrom).wrapping_add(rto);
        }
        addr
    }

    /// The address a device on this bus is told for the memory `[addr, addr + size)` (a
    /// segment's `ds_addr` after `bus_dmamap_load_raw` through the bus's tag): every bus's
    /// [`FdtBus::dma_step`] from the root down to this one (`simplebus_dmamap_load_raw` after
    /// its parent's load), each starting with its own `dma-ranges`; the address itself where
    /// no bus has any. What a native driver writes into a device's table register
    /// (`agintc(4)`'s `AGINTC_DMA_DVA`, N7.2a3).
    pub fn dma_addr(&self, addr: u64, size: u64) -> u64 {
        let a = match &self.parent {
            Some(p) => p.dma_addr(addr, size),
            None => addr,
        };
        self.dma_step(a, size)
    }

    /// The DMA tag of the bus's children (`sc_dma`, `fa_dmat` before a node's own copy): the
    /// tag an IOMMU gave the bus; else mainbus's (or its coherent copy) when no bus of the
    /// chain has `dma-ranges`; else the bus's translating tag, made at the first ask
    /// (`simplebus.c:110-113`) and leaked with it. Two racing first asks each make one: the
    /// first stored is returned to both, and the other is leaked (an `M_DEVBUF` block never
    /// freed, as the C never frees a tag).
    pub fn dma_tag(this: &FdtBusRef) -> DmaRef {
        if let Some(t) = this.iommu_dmat {
            return t;
        }
        if !this.translates {
            return BusDmaTag::mainbus(this.coherent);
        }
        if let Some(t) = this.dma.get() {
            return *t;
        }
        let t = BusDmaTag::translating(this.clone(), this.coherent);
        match this.dma.set(t) {
            Ok(()) => t,
            Err(mine) => this.dma.get().copied().unwrap_or(mine),
        }
    }

    /// `bus_space_map(fa_iot, addr, size, flags, &ioh)`: the block `[addr, addr + size)` of
    /// this bus mapped as `R` with `cache`: [`FdtBus::translate`], then `km::map_device` of
    /// the physical address. Made once, at attach.
    pub fn map<R: RegBlock>(
        &self,
        addr: u64,
        size: u64,
        cache: DevCache,
    ) -> Result<Mmio<R>, Errno> {
        let pa = self.translate(addr, size)?;
        let size = usize::try_from(size).map_err(|_| Errno::EINVAL)?;
        crate::vm::km::map_device(pa, size, cache)
    }
}

/// The nodes [`FdtArgs::of_node`] offered since the last call, in order (the tests'
/// count of the C's per-offer `iommu_device_map`).
#[cfg(test)]
pub(crate) fn take_offered() -> alloc::vec::Vec<i32> {
    core::mem::take(
        &mut *OFFERED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The attach arguments and the translation chain over trees built here (`testfdt`): `reg`
    // for every cell count the C reads, the early-node list's bound, and the `ranges` and
    // `dma-ranges` walks of simplebus.c's tags (the pass-through cases, `EINVAL`, `ESRCH`, one,
    // two and three parent cells, two levels, the mmap bound, the `rlen` carry and the Raspberry
    // Pi's missing `dma-ranges`). The tree is the process's: `install` serialises the tests.

    use alloc::boxed::Box;
    use std::vec::Vec;
    use std::{assert, assert_eq, assert_ne};

    use super::*;
    use crate::dev::bus_dma::FakeDmaTag;
    use crate::dev::ofw::fdt::OF_finddevice;
    use crate::dev::ofw::fdt::testfdt::{FdtBuilder, TreeGuard, install};
    use crate::testutil;

    /// A tree whose root holds `node` with `props`.
    fn one_node(props: &[(&[u8], &[u32])]) -> TreeGuard {
        testutil::install();
        let mut b = FdtBuilder::new();
        b.begin(b"");
        b.begin(b"dev@0");
        for (name, cells) in props {
            b.prop_cells(name, cells);
        }
        b.end();
        b.end();
        install(b.finish())
    }

    fn regs(acells: i32, scells: i32) -> Vec<(u64, u64)> {
        let root = FdtBus::root();
        let fa = FdtArgs::of_node(OF_finddevice(b"/dev@0"), &root, acells, scells);
        fa.reg().iter().map(|r| (r.addr, r.size)).collect()
    }

    #[test]
    fn reg_is_read_with_the_parents_cells() {
        let _g = one_node(&[(b"reg", &[0x1, 0x2, 0x3, 0x4])]);
        // (1,1): two entries of one cell each.
        assert_eq!(regs(1, 1), [(1, 2), (3, 4)]);
        // (2,2): one entry of 64-bit address and size.
        assert_eq!(regs(2, 2), [(0x1_0000_0002, 0x3_0000_0004)]);
        // (2,0): two addresses, no size.
        assert_eq!(regs(2, 0), [(0x1_0000_0002, 0), (0x3_0000_0004, 0)]);
        // (0,0): an entry of no cells is no reg (the C's mainbus divides by zero).
        assert!(regs(0, 0).is_empty());
        // (2,1): 12 bytes do not divide 16: no reg.
        assert!(regs(2, 1).is_empty());
        // (3,1): the first cell of an address of three, as the C.
        assert_eq!(regs(3, 1), [(1, 4)]);
        // A negative count (a malformed tree) is no reg.
        assert!(regs(-1, 2).is_empty());
    }

    #[test]
    fn reg_two_one_and_the_other_properties() {
        let _g = one_node(&[
            (b"reg", &[0, 0x0900_0000, 0x1000]),
            (b"interrupts", &[0, 1, 4]),
            (b"dma-coherent", &[]),
        ]);
        let root = FdtBus::root();
        let fa = FdtArgs::of_node(OF_finddevice(b"/dev@0"), &root, 2, 1);
        assert_eq!(
            fa.reg(),
            [FdtReg {
                addr: 0x0900_0000,
                size: 0x1000
            }]
        );
        assert_eq!(fa.intr(), [0, 1, 4]);
        assert!(fa.dma_coherent);
        assert_eq!((fa.acells, fa.scells, fa.name), (2, 1, &b""[..]));
        assert!(MArc::ptr_eq(&fa.bus, &root));
        let efi = FdtArgs::named(b"efi", &root);
        assert_eq!((efi.node, efi.reg().len(), efi.intr().len()), (0, 0, 0));
        assert!(!efi.dma_coherent);
        // Typed arguments read back, a legacy one is no FDT bus's.
        assert!(FdtArgs::of_aux(&Aux::Typed(&efi)).is_some_and(|a| a.name == b"efi"));
        assert!(FdtArgs::of_aux(&Aux::Typed(&7u32)).is_none());
        assert!(FdtArgs::of_aux(&Aux::Legacy(0)).is_none());
    }

    #[test]
    fn a_coherent_bus_makes_every_child_coherent() {
        testutil::install();
        let mut b = FdtBuilder::new();
        b.begin(b"");
        b.begin(b"soc");
        b.prop(b"dma-coherent", b"");
        b.begin(b"sub");
        b.begin(b"dev@0");
        b.end();
        b.end();
        b.begin(b"own@0");
        b.prop(b"dma-coherent", b"");
        b.end();
        b.end();
        b.begin(b"plain");
        b.begin(b"dev@0");
        b.end();
        b.end();
        b.end();
        let _g = install(b.finish());
        let root = FdtBus::root();
        assert!(!root.dma_coherent());
        let soc = FdtBus::child(&root, OF_finddevice(b"/soc"), 2, 2);
        let sub = FdtBus::child(&soc, OF_finddevice(b"/soc/sub"), 2, 2);
        let plain = FdtBus::child(&root, OF_finddevice(b"/plain"), 2, 2);
        assert!(soc.dma_coherent() && sub.dma_coherent());
        assert!(!plain.dma_coherent());
        // Below a coherent bus: coherent, without a property of its own.
        let fa = FdtArgs::of_node(OF_finddevice(b"/soc/sub/dev@0"), &sub, 2, 2);
        assert!(fa.dma_coherent && !fa.node_coherent());
        let own = FdtArgs::of_node(OF_finddevice(b"/soc/own@0"), &soc, 2, 2);
        assert!(own.dma_coherent && own.node_coherent());
        let fa = FdtArgs::of_node(OF_finddevice(b"/plain/dev@0"), &plain, 2, 2);
        assert!(!fa.dma_coherent && !fa.node_coherent());
    }

    #[test]
    fn the_sixty_fifth_early_node_is_not_recorded() {
        let mut e = EarlyNodes::new();
        assert!(!e.contains(5));
        for n in 1..=65 {
            e.record(n);
        }
        assert!(e.contains(1) && e.contains(64));
        assert!(!e.contains(65));
    }

    /// A bus `bus@0` below the root with `props`, and a grandchild bus `sub@0` below it with
    /// `sub` (none when empty), both made as simplebus makes them.
    fn buses(props: &[(&[u8], &[u32])], sub: &[(&[u8], &[u32])]) -> (TreeGuard, FdtBusRef) {
        testutil::install();
        let mut b = FdtBuilder::new();
        b.begin(b"");
        b.prop_cells(b"#address-cells", &[2]);
        b.prop_cells(b"#size-cells", &[2]);
        b.begin(b"bus@0");
        for (name, cells) in props {
            b.prop_cells(name, cells);
        }
        if !sub.is_empty() {
            b.begin(b"sub@0");
            for (name, cells) in sub {
                b.prop_cells(name, cells);
            }
            b.end();
        }
        b.end();
        b.end();
        let g = install(b.finish());
        let root = FdtBus::root();
        let bus = FdtBus::child(&root, OF_finddevice(b"/bus@0"), 2, 2);
        (g, bus)
    }

    #[test]
    fn the_root_and_an_empty_ranges_pass_addresses_through() {
        testutil::install();
        let root = FdtBus::root();
        assert_eq!(root.step(0x1234, 8), Ok(0x1234));
        assert_eq!(root.mmap_step(0x1234), Some(0x1234));
        assert!(root.parent().is_none());
        let (_g, bus) = buses(&[(b"ranges", &[])], &[]);
        assert_eq!(bus.step(0x1234, 8), Ok(0x1234));
        assert_eq!(bus.mmap_step(0x1234), Some(0x1234));
        // The children's cells default to the parent's.
        assert_eq!((bus.acells(), bus.scells()), (2, 2));
    }

    #[test]
    fn no_ranges_is_einval_and_an_uncovered_address_esrch() {
        let (g, bus) = buses(&[], &[]);
        assert_eq!(bus.step(0x1000, 4), Err(Errno::EINVAL));
        assert_eq!(bus.mmap_step(0x1000), None);
        drop((bus, g));
        let (_g, bus) = buses(
            &[
                (b"#address-cells", &[1]),
                (b"#size-cells", &[1]),
                (b"ranges", &[0x1000_0000, 0, 0x0900_0000, 0x0100_0000]),
            ],
            &[],
        );
        assert_eq!(bus.step(0x2000_0000, 4), Err(Errno::ESRCH));
        // The last bytes of the window are in it, one past is not.
        assert_eq!(bus.step(0x10ff_fffc, 4), Ok(0x09ff_fffc));
        assert_eq!(bus.step(0x10ff_fffc, 8), Err(Errno::ESRCH));
        assert_eq!(bus.mmap_step(0x10ff_ffff), Some(0x09ff_ffff));
        assert_eq!(bus.mmap_step(0x1100_0000), None);
    }

    #[test]
    fn ranges_translate_with_one_two_and_three_parent_cells() {
        // Two parent cells (the root's), one child cell each.
        let (_g, bus) = buses(
            &[
                (b"#address-cells", &[1]),
                (b"#size-cells", &[1]),
                (b"ranges", &[0x1000_0000, 0, 0x0900_0000, 0x0100_0000]),
            ],
            &[],
        );
        assert_eq!(bus.step(0x1000_0010, 4), Ok(0x0900_0010));
        drop(bus);
        drop(_g);
        // One parent cell: a bus whose parent is the bus above, of one address cell.
        let (_g, bus) = buses(
            &[
                (b"#address-cells", &[1]),
                (b"#size-cells", &[1]),
                (b"ranges", &[0, 0, 0x4000_0000, 0x1000_0000]),
            ],
            &[
                (b"#address-cells", &[1]),
                (b"#size-cells", &[1]),
                (b"ranges", &[0x100, 0x0020_0000, 0x100]),
            ],
        );
        let sub = FdtBus::child(&bus, OF_finddevice(b"/bus@0/sub@0"), 1, 1);
        assert_eq!(sub.step(0x180, 4), Ok(0x0020_0080));
        // Two levels: the grandchild's address, then the child's window.
        assert_eq!(sub.translate(0x180, 4), Ok(Paddr::new(0x4020_0080)));
        assert_eq!(sub.translate(0x300, 4), Err(Errno::ESRCH));
        assert!(sub.parent().is_some_and(|p| MArc::ptr_eq(p, &bus)));
        drop((sub, bus));
        drop(_g);
        // Three parent cells (PCI's phys.hi, the flags, is dropped): child 2 cells, size 2.
        let (_g, bus) = buses(
            &[(b"#address-cells", &[2]), (b"#size-cells", &[2])],
            &[
                (b"#address-cells", &[2]),
                (b"#size-cells", &[2]),
                (
                    b"ranges",
                    &[0, 0x1000, 0x0200_0000, 0x1, 0x2000_0000, 0, 0x1000],
                ),
            ],
        );
        let sub = FdtBus::child(&bus, OF_finddevice(b"/bus@0/sub@0"), 3, 2);
        assert_eq!(sub.step(0x1800, 4), Ok(0x1_2000_0800));
    }

    #[test]
    fn a_ranges_of_a_bad_length_reads_as_none() {
        testutil::install();
        let mut b = FdtBuilder::new();
        b.begin(b"");
        b.begin(b"bus@0");
        b.prop(b"ranges", &[0, 0, 0, 1, 0, 0]);
        b.end();
        b.end();
        let _g = install(b.finish());
        let root = FdtBus::root();
        let bus = FdtBus::child(&root, OF_finddevice(b"/bus@0"), 2, 2);
        assert_eq!(bus.step(0, 4), Err(Errno::ESRCH));
    }

    #[test]
    fn dma_ranges_translate_each_segment_from_the_first_entry() {
        // Two entries: child 0x8000_0000 <- parent 0x4000_0000 (1 MiB), child 0 <- parent
        // 0x6000_0000 (1 MiB); cells 1, 1, parent 2.
        let (_g, bus) = buses(
            &[
                (b"#address-cells", &[1]),
                (b"#size-cells", &[1]),
                (
                    b"dma-ranges",
                    &[
                        0x8000_0000,
                        0,
                        0x4000_0000,
                        0x10_0000,
                        0,
                        0,
                        0x6000_0000,
                        0x10_0000,
                    ],
                ),
            ],
            &[],
        );
        // A segment covered by the second entry, then one covered by the first, then one the
        // second covers again: each walks every entry. The C's `rlen`, carried while its walk
        // restarts at the first entry, searches one entry fewer after the first segment: the
        // second still finds the first entry, and only the third stays untranslated (row 2001).
        assert_eq!(bus.dma_step(0x6000_1000, 0x1000), 0x1000);
        assert_eq!(bus.dma_step(0x4000_1000, 0x1000), 0x8000_1000);
        assert_eq!(bus.dma_step(0x6000_2000, 0x1000), 0x2000);
        // Outside every entry: the address itself.
        assert_eq!(bus.dma_step(0x5000_0000, 0x1000), 0x5000_0000);
        assert_eq!(bus.dma_addr(0x4000_1000, 0x1000), 0x8000_1000);
        // No dma-ranges: the parent's segments as they are.
        let root = FdtBus::root();
        assert!(root.dmaranges.is_none());
        assert_eq!(root.dma_step(0x1234, 4), 0x1234);
    }

    #[test]
    fn a_dma_address_is_every_bus_s_translation_from_the_root_down() {
        // bus@0 maps parent 0x4000_0000 to its children's 0x8000_0000; sub@0, below it, has
        // dma-ranges of its own (its children's 0x1000_0000 <- its 0x8000_0000).
        let (_g, bus) = buses(
            &[
                (b"#address-cells", &[1]),
                (b"#size-cells", &[1]),
                (b"dma-ranges", &[0x8000_0000, 0, 0x4000_0000, 0x10_0000]),
            ],
            &[
                (b"#address-cells", &[1]),
                (b"#size-cells", &[1]),
                (b"dma-ranges", &[0x1000_0000, 0x8000_0000, 0x10_0000]),
            ],
        );
        let root = FdtBus::root();
        assert_eq!(
            root.dma_addr(0x4000_2000, 0x1000),
            0x4000_2000,
            "the root: as is"
        );
        assert_eq!(bus.dma_addr(0x4000_2000, 0x1000), 0x8000_2000);
        let sub = FdtBus::child(&bus, OF_finddevice(b"/bus@0/sub@0"), 1, 1);
        assert_eq!(
            sub.dma_addr(0x4000_2000, 0x1000),
            0x1000_2000,
            "both levels"
        );
        // Outside a level's window, that level leaves the address as it got it.
        assert_eq!(sub.dma_addr(0x5000_0000, 0x1000), 0x5000_0000);
    }

    #[test]
    fn a_raspberry_pi_bus_gets_its_missing_dma_ranges() {
        testutil::install();
        let mut b = FdtBuilder::new();
        b.begin(b"");
        b.prop(b"compatible", b"raspberrypi,3-model-b\0brcm,bcm2709\0");
        b.begin(b"soc");
        b.prop_cells(b"#address-cells", &[1]);
        b.prop_cells(b"#size-cells", &[1]);
        b.end();
        b.end();
        let _g = install(b.finish());
        let root = FdtBus::root();
        let bus = FdtBus::child(&root, OF_finddevice(b"/soc"), 1, 1);
        assert_eq!(
            bus.dmaranges.as_deref().map(<[u32]>::len),
            Some(3),
            "the fallback"
        );
        // pacells 1 + acells 1 + scells 1: child 0xc000_0000 <- parent 0, 0x3f00_0000 long.
        assert_eq!(bus.dma_step(0x1000, 0x1000), 0xc000_1000);
    }

    /// An IOMMU that answers its own tag and records the tag each map was asked over.
    struct Iommu1 {
        tag: DmaRef,
        over: std::sync::Mutex<Vec<(u32, usize)>>,
    }

    impl crate::dev::ofw::ofw_misc::Iommu for Iommu1 {
        fn map(&'static self, cells: &[u32], dmat: DmaRef) -> DmaRef {
            self.over
                .lock()
                .expect("the log")
                .push((cells[0], core::ptr::from_ref(dmat).addr()));
            self.tag
        }

        fn reserve(&'static self, _cells: &[u32], _addr: u64, _size: u64) {}
    }

    fn addr(t: DmaRef) -> usize {
        core::ptr::from_ref(t).addr()
    }

    #[test]
    fn a_bus_an_iommu_translates_hands_its_tag_to_its_children() {
        testutil::install();
        let mut b = FdtBuilder::new();
        b.begin(b"");
        b.begin(b"smmu");
        b.prop_cells(b"#iommu-cells", &[1]);
        b.prop_cells(b"phandle", &[0xb500]);
        b.end();
        b.begin(b"soc");
        b.prop_cells(b"iommus", &[0xb500, 0x7]);
        b.begin(b"a");
        b.end();
        b.begin(b"b");
        b.prop_cells(b"iommus", &[0xb500, 0x9]);
        b.end();
        b.begin(b"c");
        b.prop(b"dma-coherent", b"");
        b.end();
        b.end();
        b.end();
        let _t = install(b.finish());
        let fake: &'static FakeDmaTag = FakeDmaTag::make();
        let mapped: DmaRef = Box::leak(Box::new(fake));
        let iommu: &'static Iommu1 = Box::leak(Box::new(Iommu1 {
            tag: mapped,
            over: std::sync::Mutex::new(Vec::new()),
        }));
        crate::dev::ofw::ofw_misc::iommu_device_register(OF_finddevice(b"/smmu"), iommu);

        // The bus's own tag, as its IOMMU gave it to the bus node.
        let bus_tag: DmaRef = Box::leak(Box::new(FakeDmaTag::make()));
        let root = FdtBus::root();
        let soc = FdtBus::make_child(&root, OF_finddevice(b"/soc"), 2, 2, Some(bus_tag));
        assert_eq!(soc.iommu_dmat.map(addr), Some(addr(bus_tag)));
        // A child naming no IOMMU gets the bus's tag, and so does a bus below it.
        let a = FdtArgs::of_node(OF_finddevice(b"/soc/a"), &soc, 2, 2);
        assert_eq!(addr(a.dmat()), addr(bus_tag));
        assert_eq!(
            FdtBus::child_of(&a).iommu_dmat.map(addr),
            Some(addr(bus_tag))
        );
        // A child naming its own is mapped over the bus's tag.
        let b = FdtArgs::of_node(OF_finddevice(b"/soc/b"), &soc, 2, 2);
        assert_eq!(addr(b.dmat()), addr(mapped));
        assert_eq!(*iommu.over.lock().expect("the log"), [(0x9, addr(bus_tag))]);
        // A dma-coherent child gets the bus tag's coherent copy.
        let c = FdtArgs::of_node(OF_finddevice(b"/soc/c"), &soc, 2, 2);
        assert_eq!(addr(c.dmat()), addr(bus_tag.coherent()));
        assert_ne!(addr(bus_tag.coherent()), addr(bus_tag));
        // A bus no IOMMU translates hands nothing on.
        assert!(
            FdtBus::child(&root, OF_finddevice(b"/soc"), 2, 2)
                .iommu_dmat
                .is_none()
        );
    }

    #[test]
    fn a_node_without_an_iommu_gets_the_kernel_s_tag_of_its_bus() {
        // The root's static (or its coherent copy for a dma-coherent node or bus); below a
        // bus with dma-ranges, that bus's translating tag, made once, which a bus below it
        // keeps translating through.
        let (_g, bus) = buses(
            &[
                (b"#address-cells", &[1]),
                (b"#size-cells", &[1]),
                (b"dma-ranges", &[0x8000_0000, 0, 0x4000_0000, 0x10_0000]),
            ],
            &[(b"dma-coherent", &[])],
        );
        let root = FdtBus::root();
        let plain = FdtArgs::named(b"efi", &root);
        assert_eq!(addr(plain.dmat()), addr(BusDmaTag::mainbus(false)));
        let coherent_root = FdtBus::make_child(&root, OF_finddevice(b"/bus@0/sub@0"), 2, 2, None);
        assert!(!coherent_root.translates);
        assert_eq!(
            addr(FdtBus::dma_tag(&coherent_root)),
            addr(BusDmaTag::mainbus(true))
        );
        // The bus with dma-ranges: its own tag, the same at every ask.
        assert!(bus.translates);
        let tag = FdtBus::dma_tag(&bus);
        assert_eq!(addr(FdtBus::dma_tag(&bus)), addr(tag));
        assert_ne!(addr(tag), addr(BusDmaTag::mainbus(false)));
        let fa = FdtArgs::of_node(OF_finddevice(b"/bus@0/sub@0"), &bus, 1, 1);
        assert_eq!(
            addr(fa.dmat()),
            addr(tag.coherent()),
            "a dma-coherent node's copy"
        );
        // A bus below it translates too, through its own tag over the chain.
        let sub = FdtBus::child(&bus, OF_finddevice(b"/bus@0/sub@0"), 1, 1);
        assert!(sub.translates && sub.dma_coherent());
        let below = FdtBus::dma_tag(&sub);
        assert_ne!(addr(below), addr(tag));
        assert_eq!(sub.dma_addr(0x4000_2000, 0x1000), 0x8000_2000);
    }
}
/* </TESTS> */

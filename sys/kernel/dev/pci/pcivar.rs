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
 * Copyright (c) 1996 Christopher G. Demetriou.  All rights reserved.
 * Copyright (c) 1994 Charles Hannum.  All rights reserved.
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
 *	This product includes software developed by Charles Hannum.
 * 4. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission.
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
 * Copyright (c) 2003-2004 Opsycon AB  (www.opsycon.se / www.opsycon.com)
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
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS
 * OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY
 * DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 */
/* </LICENSES> */

/* <CODE> */
//! `<dev/pci/pcivar.h>` and the machine-independent half of `<machine/pci_machdep.h>`: the
//! PCI bus's types, the arguments a bus hands its children and the host bridge's function
//! table.
//!
//! Upstream: sys/dev/pci/pcivar.h @ 3ce1f3f79392
//! Upstream: sys/arch/arm64/include/pci_machdep.h @ 3ce1f3f79392
//! LZ: sys/dev/pci/pcivar.rs@e8249449d905
//! LZ: sys/arch/arm64/include/pci_machdep.rs@e8249449d905
//!
//! The functions it declares live where the C defines them: `pci.rs` (`pci_probe_device`,
//! `pci_get_capability`, `pci_find_device`, ...), `pci_map.rs` (`pci_mapreg_*`),
//! `pci_subr.rs` (`pci_devinfo`, `pci_findvendor`, `pci_findproduct`) and `pci_quirks.rs`
//! (`pci_lookup_quirkdata`).
//!
//! ## Deviations
//! - The locator macros (`cf->pcibuscf_bus`, `cf->pcicf_dev`, `cf->pcicf_function`) are
//!   functions of the `cfdata` row; a missing locator reads as its wildcard.
//! - amd64's host bridge makes no extents until its `pci_init_extents` is written (N10): the
//!   extent members are `None` there and every C test of them takes the NULL branch.
//! - The interrupt half is arm64's only: [`PciChipset::intr_establish`],
//!   [`PciChipset::intr_disestablish`] and [`PciEstablished`] are `cfg(target_arch =
//!   "aarch64")` and wrap arm64's [`IntrHandle`], so U96's "one boundary for both machines"
//!   holds for the configuration space, the tags, the interrupt mapping and the BAR
//!   translation, not yet for an established interrupt. amd64 gets that half, with a
//!   machine-independent cookie in place of arm64's handle, at N10 (decision 44).
//!
//! ## Redesign
//! - N7.5a: the C's `pci_chipset_tag_t` (arm64's `struct machine_pci_chipset *`, two cookies
//!   and seventeen function pointers each host bridge fills; amd64's calls straight into its
//!   machine code) is [`PciChipset`], an object-safe trait every host bridge implements, held
//!   as [`PciChipsetRef`], a `&'static dyn`: a host bridge has no detach, so the one it makes
//!   at attach is leaked once and honestly lives for ever. Its two cookies are `&self`. The
//!   machine-independent values that cross it ([`Pcitag`], [`PciIntr`]) are the same type on
//!   both machines (U96: amd64 pays one indirect call where its C calls directly).
//! - From arm64's `<machine/pci_machdep.h>` (LZ's `arch/arm64/include/pci_machdep.rs`):
//!   `struct machine_pci_chipset` is [`PciChipset`] and `pci_chipset_tag_t` [`PciChipsetRef`];
//!   `pcitag_t` (a bare `u64`) is the newtype [`Pcitag`], `PCITAG_NODE` its [`Pcitag::node`];
//!   the interrupt types `PCI_NONE`, `PCI_INTX`, `PCI_MSI` and `PCI_MSIX` are
//!   [`PciIntrKind`], `PCITAG_OFFSET` [`Pcitag::offset`] (N7.5d, with bsd's copy gone). The
//!   declarations of `arch/arm64/dev/pci_machdep.c` come with their users (pciecam, N7.5b).
//! - `pci_intr_handle_t` is [`PciIntr`], by value, and carries the function's DMA tag
//!   (`ih_dmat`), which a host bridge's MSI establish needs for the doorbell. The cookie
//!   `pci_intr_establish` returns (`void *`) is [`PciEstablished`]: not `Clone`, consumed by
//!   [`PciChipset::intr_disestablish`] (no double disestablish), its interrupt handle lent for
//!   `intr_barrier`, the doorbell's DMA map owned beside it.
//! - `pba_bridgetag` and `pba_bridgeih` (pointers into the parent bridge's softc) are
//!   [`PciBridge`], one value in the child bus's arguments.
//! - The extents (`pba_ioex`, ...) are counted handles ([`ExtentHandle`]): a bridge destroys
//!   its windows at detach while its child bus may hold them.
//! - `struct pcibus_attach_args` is [`PciBusArgs`] and `struct pci_attach_args` [`PciArgs`],
//!   handed as typed arguments (`Aux::Typed`) and read back by `of_aux`. Their bus space tags
//!   (`pba_iot`, `pba_memt`, `pa_iot`, `pa_memt`) are gone: a BAR's address is translated by
//!   the host ([`PciChipset::translate`], the step its `_space_map` override took) and mapped
//!   by the driver; the DMA tag is a [`DmaRef`].
//! - Scaffolding (docs/SCAFFOLDING.md): [`PciChipset::legacy`] and [`PciArgs::legacy`] are
//!   set-once slots for `bsd`'s legacy tags (the bus spaces and the DMA tag a legacy PCI
//!   driver still maps through), as [`crate::dev::arm64::fdt::FdtArgs::legacy`]; nothing here
//!   reads them.

use alloc::boxed::Box;
use core::any::Any;
use core::fmt;

use hal::mem::pool::AnyArc;
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::Paddr;

use crate::base::log::snprintf;
use crate::base::prf::Str;
#[cfg(target_arch = "aarch64")]
use crate::dev::arm64::intr::IntrHandle;
use crate::dev::bus_dma::DmaMap;
use crate::dev::device::{Aux, Bus, ConfigRow, DevRef};
use crate::dev::intr::IntrHandler;
use crate::dev::pci::pcireg::{PciIntrLine, PciIntrPin, PciProductId, PciVendorId};

pub use crate::base::extent::ExtentHandle;
pub use crate::dev::bus_dma::DmaRef;

/// `pcireg_t`: a configuration register.
pub type Pcireg = u32;

/// Power management state D0.
pub const PCI_PWR_D0: i32 = 0;
/// Power management state D1.
pub const PCI_PWR_D1: i32 = 1;
/// Power management state D2.
pub const PCI_PWR_D2: i32 = 2;
/// Power management state D3.
pub const PCI_PWR_D3: i32 = 3;

/// `struct pci_matchid`: a vendor and product pair a driver matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PciMatchid {
    /// `pm_vid`.
    pub pm_vid: PciVendorId,
    /// `pm_pid`.
    pub pm_pid: PciProductId,
}

/// `pcitag_t`: one function's address on its host bridge, made by
/// [`PciChipset::make_tag`]. arm64's packs `bus << 24 | dev << 19 | function << 16` with the
/// host's device tree node above bit 32; amd64's (a `u32` or the mode 1 word) fits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pcitag(pub u64);

impl Pcitag {
    /// arm64's `PCITAG_NODE(tag)`: the device tree node the tag carries.
    pub fn node(self) -> i32 {
        (self.0 >> 32) as i32
    }

    /// arm64's `PCITAG_OFFSET(tag)`: the bus, device and function bits, without the node.
    pub fn offset(self) -> u64 {
        self.0 & 0xffff_ffff
    }
}

/// `ih_type`: how a mapped interrupt is delivered (`PCI_NONE`, `PCI_INTX`, `PCI_MSI`,
/// `PCI_MSIX`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PciIntrKind {
    /// `PCI_NONE`: not mapped.
    None = 0,
    /// `PCI_INTX`: the function's interrupt pin.
    Intx = 1,
    /// `PCI_MSI`: a message.
    Msi = 2,
    /// `PCI_MSIX`: an entry of the MSI-X table.
    Msix = 3,
}

/// `pci_intr_handle_t`: a mapped interrupt, by value.
#[derive(Clone, Copy)]
pub struct PciIntr {
    /// `ih_pc`'s function: the tag the interrupt is routed for (the bridge's for a swizzled
    /// pin).
    pub tag: Pcitag,
    /// `ih_intrpin`: the pin (INTx) or the vector (MSI, MSI-X).
    pub pin: u32,
    /// amd64's `line`: the routed line (0 on arm64).
    pub line: u32,
    /// `ih_type`.
    pub kind: PciIntrKind,
    /// `ih_dmat`: the function's DMA tag, the doorbell's mapper for an MSI.
    pub dmat: Option<DmaRef>,
}

/// `pci_intr_string`'s answer: up to 63 bytes by value, as the C's static buffer is read
/// before the next call.
#[derive(Clone, Copy)]
pub struct PciIntrStr {
    buf: [u8; 64],
}

impl PciIntrStr {
    /// `snprintf(buf, sizeof(buf), ...)`: the text, cut at 63 bytes.
    pub fn new(args: fmt::Arguments<'_>) -> Self {
        let mut buf = [0u8; 64];
        snprintf(&mut buf, args);
        Self { buf }
    }

    /// The text, without its NUL.
    pub fn as_bytes(&self) -> &[u8] {
        let n = self
            .buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(self.buf.len());
        &self.buf[..n]
    }
}

impl fmt::Display for PciIntrStr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", Str(self.as_bytes()))
    }
}

/// The cookie `pci_intr_establish` returns: the controller's handle and, for an MSI, the DMA
/// map of the doorbell it loaded. Not `Clone`: [`PciChipset::intr_disestablish`] consumes it.
#[cfg(target_arch = "aarch64")]
pub struct PciEstablished {
    /// The interrupt controller's handle.
    ih: IntrHandle,
    /// The doorbell's map, unloaded and destroyed with the cookie.
    doorbell: Option<Box<dyn DmaMap>>,
}

#[cfg(target_arch = "aarch64")]
impl PciEstablished {
    /// The cookie of an interrupt `ih` established, with its doorbell's map.
    pub fn new(ih: IntrHandle, doorbell: Option<Box<dyn DmaMap>>) -> Self {
        Self { ih, doorbell }
    }

    /// The controller's handle, lent for `intr_barrier` (the C's wrapper controller whose
    /// only entry was the barrier).
    pub fn handle(&self) -> IntrHandle {
        self.ih
    }

    /// The handle and the doorbell's map, for the host's disestablish.
    pub fn into_parts(self) -> (IntrHandle, Option<Box<dyn DmaMap>>) {
        (self.ih, self.doorbell)
    }
}

/// The address space a BAR decodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PciSpace {
    /// I/O space.
    Io,
    /// Memory space.
    Mem,
}

/// `pci_chipset_tag_t`: a host bridge's configuration access, interrupt routing and address
/// translation (arm64's `struct machine_pci_chipset`). Object safe; one per host bridge.
pub trait PciChipset: Sync + 'static {
    /// `pci_attach_hook(parent, self, pba)`, called by every bus's attach (`parent` is
    /// `None` only for a bus attached at the root, as a host test's).
    fn attach_hook(&self, parent: Option<&DevRef>, bus: &DevRef, pba: &PciBusArgs);
    /// `pci_bus_maxdevs(pc, busno)`.
    fn bus_maxdevs(&self, bus: u32) -> u32;
    /// `pci_make_tag(pc, bus, device, function)`.
    fn make_tag(&self, bus: u32, dev: u32, func: u32) -> Pcitag;
    /// `pci_decompose_tag(pc, tag, &bus, &device, &function)`.
    fn decompose_tag(&self, tag: Pcitag) -> (u32, u32, u32);
    /// `pci_conf_size(pc, tag)`: the configuration space's size in bytes.
    fn conf_size(&self, tag: Pcitag) -> i32;
    /// `pci_conf_read(pc, tag, reg)`.
    fn conf_read(&self, tag: Pcitag, reg: i32) -> Pcireg;
    /// `pci_conf_write(pc, tag, reg, data)`.
    fn conf_write(&self, tag: Pcitag, reg: i32, v: Pcireg);
    /// `pci_probe_device_hook(pc, pa)`: the host's look at a function before its drivers'
    /// (an IOMMU's tag); `true` skips the function, as the C's nonzero.
    fn probe_device_hook(&self, pa: &mut PciArgs) -> bool;
    /// `pci_intr_map(pa, &ih)`: the function's INTx, `None` for the C's nonzero.
    fn intr_map(&self, pa: &PciArgs) -> Option<PciIntr>;
    /// `pci_intr_map_msi(pa, &ih)`.
    fn intr_map_msi(&self, pa: &PciArgs) -> Option<PciIntr>;
    /// `pci_intr_map_msivec(pa, vec, &ih)`.
    fn intr_map_msivec(&self, pa: &PciArgs, vec: u32) -> Option<PciIntr>;
    /// `pci_intr_map_msix(pa, vec, &ih)`.
    fn intr_map_msix(&self, pa: &PciArgs, vec: u32) -> Option<PciIntr>;
    /// `pci_intr_string(pc, ih)`.
    fn intr_string(&self, ih: PciIntr) -> PciIntrStr;
    /// `pci_intr_establish_cpu(pc, ih, level, ci, func, arg, name)`: `cpu` `None` is the C's
    /// `NULL` (the primary CPU); `None` when the controller refuses.
    #[cfg(target_arch = "aarch64")]
    fn intr_establish(
        &self,
        ih: PciIntr,
        level: i32,
        cpu: Option<usize>,
        h: IntrHandler,
        name: &'static str,
    ) -> Option<PciEstablished>;
    /// `pci_intr_disestablish(pc, cookie)`.
    #[cfg(target_arch = "aarch64")]
    fn intr_disestablish(&self, e: PciEstablished);
    /// The step of the host's `_space_map` override: the CPU's physical address of
    /// `[addr, addr + size)` of `space` on the bus; `ENXIO` when no window holds it.
    fn translate(&self, space: PciSpace, addr: u64, size: u64) -> Result<Paddr, Errno>;
    /// Scaffolding (docs/SCAFFOLDING.md): the slot of `bsd`'s legacy tags for this host.
    fn legacy(&self) -> &OnceStatic<AnyArc>;
}

/// A host bridge's chipset, leaked once at its attach (host bridges never detach).
pub type PciChipsetRef = &'static dyn PciChipset;

/// `pba_bridgetag` and `pba_bridgeih`: the bridge a bus sits behind, by value: its tag and
/// the four INTx pins it mapped (`None` for a pin `pci_intr_map` refused).
#[derive(Clone, Copy)]
pub struct PciBridge {
    /// The bridge's tag.
    pub tag: Pcitag,
    /// Its mapped pins, INTA to INTD.
    pub ih: [Option<PciIntr>; 4],
}

/// `struct pcibus_attach_args`: what a host bridge or a PCI-PCI bridge hands its bus.
#[derive(Clone)]
pub struct PciBusArgs {
    /// `pba_busname`: `"pci"`, matched against the driver's name.
    pub busname: &'static [u8],
    /// `pba_dmat`.
    pub dmat: Option<DmaRef>,
    /// `pba_pc`.
    pub pc: PciChipsetRef,
    /// `pba_flags` (`PCI_FLAGS_*`).
    pub flags: i32,
    /// `pba_ioex`: the I/O window.
    pub ioex: Option<ExtentHandle>,
    /// `pba_memex`: the memory window.
    pub memex: Option<ExtentHandle>,
    /// `pba_pmemex`: the prefetchable memory window.
    pub pmemex: Option<ExtentHandle>,
    /// `pba_busex`: the bus numbers.
    pub busex: Option<ExtentHandle>,
    /// `pba_domain`.
    pub domain: u32,
    /// `pba_bus`.
    pub bus: u32,
    /// `pba_bridgetag` and `pba_bridgeih`: `None` below a host bridge.
    pub bridge: Option<PciBridge>,
    /// `pba_intrswiz`: the swizzle from the host down to this bus.
    pub intrswiz: u32,
    /// `pba_intrtag`: the tag interrupts are routed for at the host.
    pub intrtag: Pcitag,
}

impl PciBusArgs {
    /// The `PciBusArgs` a bridge handed as `aux`, `None` for another bus's argument.
    pub fn of_aux<'a>(aux: &'a Aux<'_>) -> Option<&'a PciBusArgs> {
        match aux {
            Aux::Typed(a) => {
                let a: &'a (dyn Any + Send + Sync) = *a;
                a.downcast_ref::<PciBusArgs>()
            }
            Aux::Legacy(_) => None,
        }
    }
}

/// config(8)'s `pcibus` attribute: the bus a host or a PCI-PCI bridge offers pci(4) on, for
/// a [`Driver`](crate::dev::device::Driver)'s `type Bus`.
pub struct Pcibus;

impl Bus for Pcibus {
    type Args = PciBusArgs;
    const MISS: &'static str = "not a pci bus's arguments";
}

/// `struct pci_attach_args`: what pci(4) hands each function's drivers.
pub struct PciArgs {
    /// `pa_dmat`: the function's DMA tag.
    pub dmat: Option<DmaRef>,
    /// `pa_pc`.
    pub pc: PciChipsetRef,
    /// `pa_flags` (`PCI_FLAGS_*`).
    pub flags: i32,
    /// `pa_ioex`.
    pub ioex: Option<ExtentHandle>,
    /// `pa_memex`.
    pub memex: Option<ExtentHandle>,
    /// `pa_pmemex`.
    pub pmemex: Option<ExtentHandle>,
    /// `pa_busex`.
    pub busex: Option<ExtentHandle>,
    /// `pa_domain`.
    pub domain: u32,
    /// `pa_bus`.
    pub bus: u32,
    /// `pa_device`.
    pub device: u32,
    /// `pa_function`.
    pub function: u32,
    /// `pa_tag`.
    pub tag: Pcitag,
    /// `pa_id`: the ID register.
    pub id: Pcireg,
    /// `pa_class`: the class register.
    pub class: Pcireg,
    /// `pa_bridgetag` and `pa_bridgeih`.
    pub bridge: Option<PciBridge>,
    /// `pa_intrswiz`.
    pub intrswiz: u32,
    /// `pa_intrtag`.
    pub intrtag: Pcitag,
    /// `pa_intrpin`: the pin after the swizzle (0: none).
    pub intrpin: PciIntrPin,
    /// `pa_intrline`.
    pub intrline: PciIntrLine,
    /// `pa_rawintrpin`: the pin the function reports.
    pub rawintrpin: PciIntrPin,
    /// Scaffolding (docs/SCAFFOLDING.md): `bsd`'s legacy tags for this function.
    legacy: OnceStatic<AnyArc>,
}

impl PciArgs {
    /// The arguments of function `(device, function)` at `tag` on the bus `bus` describes:
    /// the bus's members copied, the registers and the interrupt members zero for the caller
    /// to fill (`pci_probe_device`'s first steps).
    pub fn new(bus: &PciBusArgs, device: u32, function: u32, tag: Pcitag) -> Self {
        Self {
            dmat: bus.dmat,
            pc: bus.pc,
            flags: bus.flags,
            ioex: bus.ioex.clone(),
            memex: bus.memex.clone(),
            pmemex: bus.pmemex.clone(),
            busex: bus.busex.clone(),
            domain: bus.domain,
            bus: bus.bus,
            device,
            function,
            tag,
            id: 0,
            class: 0,
            bridge: bus.bridge,
            intrswiz: bus.intrswiz,
            intrtag: tag,
            intrpin: 0,
            intrline: 0,
            rawintrpin: 0,
            legacy: OnceStatic::new(),
        }
    }

    /// These arguments with the interrupt pin `pin` written into them (`pa_intrpin` and
    /// `pa_rawintrpin` `pin`, `pa_intrline` 0), for `pci_intr_map`: a copy, where ppb(4)'s C
    /// writes the `pa` its parent lent it.
    #[must_use]
    pub fn with_pin(&self, pin: PciIntrPin) -> Self {
        Self {
            intrpin: pin,
            intrline: 0,
            rawintrpin: pin,
            ..self.clone()
        }
    }

    /// The `PciArgs` pci(4) handed as `aux`, `None` for another bus's argument: how a PCI
    /// driver's probe tells its bus.
    pub fn of_aux<'a>(aux: &'a Aux<'_>) -> Option<&'a PciArgs> {
        match aux {
            Aux::Typed(a) => {
                let a: &'a (dyn Any + Send + Sync) = *a;
                a.downcast_ref::<PciArgs>()
            }
            Aux::Legacy(_) => None,
        }
    }

    /// Scaffolding: the slot of `bsd`'s legacy tags for this function (its presenter's
    /// alone).
    pub fn legacy(&self) -> &OnceStatic<AnyArc> {
        &self.legacy
    }
}

/// A copy of a function's arguments, its extents' handles counted again and `bsd`'s legacy
/// tags (scaffolding) shared: what a driver keeps of the `pa` its attach was lent (virtio_pci's
/// `vpa_pa`, for the interrupt maps its child's `attach_finish` makes later).
impl Clone for PciArgs {
    fn clone(&self) -> Self {
        let legacy = OnceStatic::new();
        if let Some(l) = self.legacy.get() {
            let _ = legacy.set(l.clone());
        }
        Self {
            dmat: self.dmat,
            pc: self.pc,
            flags: self.flags,
            ioex: self.ioex.clone(),
            memex: self.memex.clone(),
            pmemex: self.pmemex.clone(),
            busex: self.busex.clone(),
            domain: self.domain,
            bus: self.bus,
            device: self.device,
            function: self.function,
            tag: self.tag,
            id: self.id,
            class: self.class,
            bridge: self.bridge,
            intrswiz: self.intrswiz,
            intrtag: self.intrtag,
            intrpin: self.intrpin,
            intrline: self.intrline,
            rawintrpin: self.rawintrpin,
            legacy,
        }
    }
}

/// config(8)'s `pci` attribute: the bus pci(4) offers each function on, for a
/// [`Driver`](crate::dev::device::Driver)'s `type Bus`.
pub struct Pci;

impl Bus for Pci {
    type Args = PciArgs;
    const MISS: &'static str = "not a pci function's arguments";
}

/// `PCI_FLAGS_IO_ENABLED`: I/O space is enabled.
pub const PCI_FLAGS_IO_ENABLED: i32 = 0x01;
/// `PCI_FLAGS_MEM_ENABLED`: memory space is enabled.
pub const PCI_FLAGS_MEM_ENABLED: i32 = 0x02;
/// `PCI_FLAGS_MRL_OKAY`: Memory Read Line okay.
pub const PCI_FLAGS_MRL_OKAY: i32 = 0x04;
/// `PCI_FLAGS_MRM_OKAY`: Memory Read Multiple okay.
pub const PCI_FLAGS_MRM_OKAY: i32 = 0x08;
/// `PCI_FLAGS_MWI_OKAY`: Memory Write and Invalidate okay.
pub const PCI_FLAGS_MWI_OKAY: i32 = 0x10;
/// `PCI_FLAGS_MSI_ENABLED`: Message Signaled Interrupts enabled.
pub const PCI_FLAGS_MSI_ENABLED: i32 = 0x20;
/// `PCI_FLAGS_MSIVEC_ENABLED`: multiple MSI vectors enabled.
pub const PCI_FLAGS_MSIVEC_ENABLED: i32 = 0x40;

/// `struct pci_quirkdata`.
#[derive(Clone, Copy, Debug)]
pub struct PciQuirkdata {
    /// The vendor.
    pub vendor: u32,
    /// The product.
    pub product: u32,
    /// `PCI_QUIRK_*`.
    pub quirks: i32,
}

/// `PCI_QUIRK_MULTIFUNCTION`: a multi-function device that says it is not.
pub const PCI_QUIRK_MULTIFUNCTION: i32 = 1;
/// `PCI_QUIRK_MONOFUNCTION`: a single-function device that says it is not.
pub const PCI_QUIRK_MONOFUNCTION: i32 = 2;

/// `pcibuscf_bus`: the bus a `pci* at ...` row asks for.
pub const PCIBUS_UNK_BUS: i64 = -1;

/// `cf->pcibuscf_bus`: locator 0 of a `pci` row, [`PCIBUS_UNK_BUS`] when it names none.
pub fn pcibuscf_bus(row: &dyn ConfigRow) -> i64 {
    row.loc(0).unwrap_or(PCIBUS_UNK_BUS)
}

/// `PCI_UNK_DEV`: any device.
pub const PCI_UNK_DEV: i64 = -1;

/// `cf->pcicf_dev`: locator 0 of a row at pci, [`PCI_UNK_DEV`] when it names none.
pub fn pcicf_dev(row: &dyn ConfigRow) -> i64 {
    row.loc(0).unwrap_or(PCI_UNK_DEV)
}

/// `PCI_UNK_FUNCTION`: any function.
pub const PCI_UNK_FUNCTION: i64 = -1;

/// `cf->pcicf_function`: locator 1 of a row at pci, [`PCI_UNK_FUNCTION`] when it names none.
pub fn pcicf_function(row: &dyn ConfigRow) -> i64 {
    row.loc(1).unwrap_or(PCI_UNK_FUNCTION)
}

/// Host tests and benches (feature `doubles`): one function's configuration space (1,024 registers, the extended space
/// included) and the size each BAR decodes with its type bits (size 0: not implemented; a
/// 64-bit BAR's size is given on its low register).
#[cfg(any(test, feature = "doubles"))]
#[derive(Clone)]
pub(crate) struct FakeFunc {
    /// The registers, by word index.
    pub(crate) regs: [u32; 1024],
    /// For each BAR: (size in bytes, type bits).
    pub(crate) bars: [(u64, u32); 6],
    /// The VPD's words, read through a VPD capability's address and data registers.
    pub(crate) vpd: std::vec::Vec<u32>,
}

#[cfg(any(test, feature = "doubles"))]
impl Default for FakeFunc {
    fn default() -> Self {
        Self {
            regs: [0; 1024],
            bars: [(0, 0); 6],
            vpd: std::vec::Vec::new(),
        }
    }
}

#[cfg(any(test, feature = "doubles"))]
impl FakeFunc {
    /// Sets the BHLC register's header type byte.
    #[cfg(test)]
    pub(crate) fn hdrtype(&mut self, ty: u32) -> &mut Self {
        self.regs[3] = (self.regs[3] & !0x00ff_0000) | (ty << 16);
        self
    }

    /// BAR `i` decoding `size` bytes of `typebits`, assigned `base`.
    pub(crate) fn bar(&mut self, i: usize, size: u64, typebits: u32, base: u64) -> &mut Self {
        self.bars[i] = (size, typebits);
        self.regs[4 + i] = (base as u32 & !0xf) | typebits;
        if typebits & 1 == 0 && typebits & 0x4 != 0 {
            self.regs[5 + i] = (base >> 32) as u32;
        }
        self
    }

    /// The BAR (index, high half of a 64-bit one) the word `reg` belongs to: six in a type 0
    /// header, two in a bridge's (type 1, whose words 0x18 on are its bus numbers and
    /// windows), one in a CardBus bridge's.
    fn bar_of(&self, reg: usize) -> Option<(usize, bool)> {
        let nbars = match (self.regs[3] >> 16) & 0x7f {
            1 => 2,
            2 => 1,
            _ => 6,
        };
        if !(4..4 + nbars).contains(&reg) {
            return None;
        }
        let i = reg - 4;
        if i > 0 {
            let (size, ty) = self.bars[i - 1];
            if size != 0 && ty & 1 == 0 && ty & 0x4 != 0 {
                return Some((i - 1, true));
            }
        }
        Some((i, false))
    }
}

/// Host tests and benches (feature `doubles`): a host bridge over [`FakeFunc`]s by (bus, device, function), arm64's tag
/// layout, reads of an absent function all ones, a BAR's write keeping only the bits its size
/// leaves writable; `ranges` translate (space, bus base, CPU base, size); the functions in
/// `skip` are refused by the probe hook; INTx maps the swizzled pin; MSI and MSI-X map when
/// the bus enabled them (an MSI-X vector of `msix_unmapped` never does); an interrupt is
/// established on `ic` when a test gave one (none otherwise), disestablished there too.
#[cfg(any(test, feature = "doubles"))]
pub(crate) struct FakeChipset {
    /// The functions.
    pub(crate) funcs: std::sync::Mutex<std::collections::BTreeMap<(u32, u32, u32), FakeFunc>>,
    /// `pci_bus_maxdevs`.
    pub(crate) maxdevs: u32,
    /// The windows `translate` knows.
    pub(crate) ranges: std::vec::Vec<(PciSpace, u64, u64, u64)>,
    /// The functions the probe hook skips.
    pub(crate) skip: std::vec::Vec<(u32, u32, u32)>,
    /// Calls of the attach hook.
    pub(crate) hooks: core::sync::atomic::AtomicUsize,
    /// The controller interrupts are established on, when a test registered one.
    #[cfg(target_arch = "aarch64")]
    pub(crate) ic: Option<crate::dev::arm64::intr::IcRef>,
    /// The MSI-X vectors that do not map although the bus enabled MSI.
    pub(crate) msix_unmapped: std::vec::Vec<u32>,
    legacy: OnceStatic<AnyArc>,
}

#[cfg(any(test, feature = "doubles"))]
impl FakeChipset {
    /// An empty bus of 32 devices.
    pub(crate) fn new() -> Self {
        Self {
            funcs: std::sync::Mutex::new(std::collections::BTreeMap::new()),
            maxdevs: 32,
            ranges: std::vec::Vec::new(),
            skip: std::vec::Vec::new(),
            hooks: core::sync::atomic::AtomicUsize::new(0),
            #[cfg(target_arch = "aarch64")]
            ic: None,
            msix_unmapped: std::vec::Vec::new(),
            legacy: OnceStatic::new(),
        }
    }

    /// Adds a function with the given ID and class registers.
    pub(crate) fn add(
        &mut self,
        bus: u32,
        dev: u32,
        func: u32,
        id: u32,
        class: u32,
    ) -> &mut FakeFunc {
        let f = self
            .funcs
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry((bus, dev, func))
            .or_default();
        f.regs[0] = id;
        f.regs[2] = class;
        f
    }

    /// Leaked, as a host bridge's chipset is.
    pub(crate) fn leak(self) -> &'static FakeChipset {
        Box::leak(Box::new(self))
    }

    /// One register of a function, `None` when there is no function.
    #[cfg(test)]
    pub(crate) fn reg(&self, bus: u32, dev: u32, func: u32, reg: i32) -> Option<u32> {
        let funcs = self
            .funcs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        funcs
            .get(&(bus, dev, func))
            .map(|f| f.regs[(reg / 4) as usize])
    }
}

#[cfg(any(test, feature = "doubles"))]
impl PciChipset for FakeChipset {
    fn attach_hook(&self, _parent: Option<&DevRef>, _bus: &DevRef, _pba: &PciBusArgs) {
        self.hooks
            .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
    fn bus_maxdevs(&self, _bus: u32) -> u32 {
        self.maxdevs
    }
    fn make_tag(&self, bus: u32, dev: u32, func: u32) -> Pcitag {
        Pcitag(u64::from(bus) << 24 | u64::from(dev) << 19 | u64::from(func) << 16)
    }
    fn decompose_tag(&self, tag: Pcitag) -> (u32, u32, u32) {
        let t = tag.0 as u32;
        ((t >> 24) & 0xff, (t >> 19) & 0x1f, (t >> 16) & 0x7)
    }
    fn conf_size(&self, _tag: Pcitag) -> i32 {
        0x1000
    }
    fn conf_read(&self, tag: Pcitag, reg: i32) -> Pcireg {
        let funcs = self
            .funcs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match funcs.get(&self.decompose_tag(tag)) {
            Some(f) => f.regs[(reg / 4) as usize],
            None => 0xffff_ffff,
        }
    }
    fn conf_write(&self, tag: Pcitag, reg: i32, data: Pcireg) {
        let mut funcs = self
            .funcs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(f) = funcs.get_mut(&self.decompose_tag(tag)) else {
            return;
        };
        let r = (reg / 4) as usize;
        match f.bar_of(r) {
            Some((i, high)) => {
                let (size, ty) = f.bars[i];
                let mask = !(size.max(1) - 1);
                f.regs[r] = if size == 0 {
                    0
                } else if high {
                    data & (mask >> 32) as u32
                } else if ty & 1 != 0 {
                    (data & mask as u32 & !0x3) | ty
                } else {
                    (data & mask as u32 & !0xf) | ty
                };
            }
            // A VPD read request (the capability's address register, the flag clear):
            // the word lands in the data register and the flag is set at once.
            None if r >= 0x10
                && f.regs[r] & 0xff == crate::dev::pci::pcireg::PCI_CAP_VPD as u32
                && data & crate::dev::pci::pcireg::PCI_VPD_OPFLAG == 0 =>
            {
                let addr = (data >> 16) & crate::dev::pci::pcireg::PCI_VPD_ADDRESS_MASK;
                let word = f
                    .vpd
                    .get((addr / 4) as usize)
                    .copied()
                    .unwrap_or(0xffff_ffff);
                f.regs[r] = data | crate::dev::pci::pcireg::PCI_VPD_OPFLAG;
                f.regs[r + 1] = word;
            }
            None => f.regs[r] = data,
        }
    }
    fn probe_device_hook(&self, pa: &mut PciArgs) -> bool {
        self.skip.contains(&(pa.bus, pa.device, pa.function))
    }
    fn intr_map(&self, pa: &PciArgs) -> Option<PciIntr> {
        (pa.intrpin != 0).then_some(PciIntr {
            tag: pa.intrtag,
            pin: u32::from(pa.intrpin),
            line: 0,
            kind: PciIntrKind::Intx,
            dmat: pa.dmat,
        })
    }
    fn intr_map_msi(&self, pa: &PciArgs) -> Option<PciIntr> {
        self.intr_map_msivec(pa, 0)
    }
    fn intr_map_msivec(&self, pa: &PciArgs, vec: u32) -> Option<PciIntr> {
        (pa.flags & PCI_FLAGS_MSI_ENABLED != 0).then_some(PciIntr {
            tag: pa.tag,
            pin: vec,
            line: 0,
            kind: PciIntrKind::Msi,
            dmat: pa.dmat,
        })
    }
    fn intr_map_msix(&self, pa: &PciArgs, vec: u32) -> Option<PciIntr> {
        (pa.flags & PCI_FLAGS_MSI_ENABLED != 0 && !self.msix_unmapped.contains(&vec)).then_some(
            PciIntr {
                tag: pa.tag,
                pin: vec,
                line: 0,
                kind: PciIntrKind::Msix,
                dmat: pa.dmat,
            },
        )
    }
    fn intr_string(&self, ih: PciIntr) -> PciIntrStr {
        match ih.kind {
            PciIntrKind::Msi => PciIntrStr::new(format_args!("msi")),
            PciIntrKind::Msix => PciIntrStr::new(format_args!("msix")),
            _ => PciIntrStr::new(format_args!("irq {}", ih.pin)),
        }
    }
    #[cfg(target_arch = "aarch64")]
    fn intr_establish(
        &self,
        ih: PciIntr,
        level: i32,
        cpu: Option<usize>,
        h: IntrHandler,
        name: &'static str,
    ) -> Option<PciEstablished> {
        self.ic?
            .establish(&[ih.pin], level, cpu, h, name)
            .map(|e| PciEstablished::new(e, None))
    }
    #[cfg(target_arch = "aarch64")]
    fn intr_disestablish(&self, e: PciEstablished) {
        let (ih, _) = e.into_parts();
        ih.controller().ops().disestablish(ih.cookie());
    }
    fn translate(&self, space: PciSpace, addr: u64, size: u64) -> Result<Paddr, Errno> {
        self.ranges
            .iter()
            .find(|&&(s, base, _, len)| {
                s == space && addr >= base && addr.saturating_add(size) <= base.saturating_add(len)
            })
            .map(|&(_, base, cpu, _)| Paddr::new((addr - base + cpu) as usize))
            .ok_or(Errno::ENXIO)
    }
    fn legacy(&self) -> &OnceStatic<AnyArc> {
        &self.legacy
    }
}

/// Host tests and benches (feature `doubles`): the arguments of a bus over `pc`, bus 0 of domain 0, below the host.
#[cfg(any(test, feature = "doubles"))]
pub(crate) fn fake_bus(pc: PciChipsetRef) -> PciBusArgs {
    PciBusArgs {
        busname: b"pci",
        dmat: None,
        pc,
        flags: PCI_FLAGS_IO_ENABLED | PCI_FLAGS_MEM_ENABLED,
        ioex: None,
        memex: None,
        pmemex: None,
        busex: None,
        domain: 0,
        bus: 0,
        bridge: None,
        intrswiz: 0,
        intrtag: Pcitag(0),
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    // arm64's tag layout, through the fake host (pciecam's): make, decompose, node.
    #[test]
    fn tags_make_and_decompose() {
        let pc = FakeChipset::new();
        for &(b, d, f, raw) in &[
            (0, 0, 0, 0u64),
            (0, 3, 0, 0x18_0000),
            (1, 31, 7, 0x01ff_0000),
            (255, 0, 1, 0xff01_0000),
        ] {
            let tag = pc.make_tag(b, d, f);
            assert_eq!(tag, Pcitag(raw));
            assert_eq!(pc.decompose_tag(tag), (b, d, f));
            assert_eq!(tag.node(), 0);
        }
        assert_eq!(Pcitag(0x0000_1234_0001_0000).node(), 0x1234);
        assert_eq!(Pcitag(0x0000_1234_0001_0000).offset(), 0x0001_0000);
    }

    // `pci_intr_string`'s buffer: the text as printed, cut at 63 bytes as `snprintf`.
    #[test]
    fn the_interrupt_string_prints_and_truncates() {
        let s = PciIntrStr::new(format_args!("irq {}", 37));
        assert_eq!(s.as_bytes(), b"irq 37");
        assert_eq!(std::format!("{s}"), "irq 37");
        let long = PciIntrStr::new(format_args!("{:>80}", "x"));
        assert_eq!(long.as_bytes().len(), 63);
    }

    // The fake's configuration space as the tests of pci and pci_map read it: an absent
    // function reads all ones, a BAR keeps only its writable bits, the high half of a 64-bit
    // BAR its size's.
    #[test]
    fn the_fake_space_answers_as_hardware() {
        let mut pc = FakeChipset::new();
        pc.add(0, 3, 0, 0x1000_1af4, 0x0200_0000)
            .bar(0, 0x20, 1, 0xc040)
            .bar(1, 0x1_0000_0000, 0x4, 0)
            .hdrtype(0x80);
        let pc = pc.leak();
        let tag = pc.make_tag(0, 3, 0);
        assert_eq!(pc.conf_read(pc.make_tag(0, 4, 0), 0), 0xffff_ffff);
        assert_eq!(pc.conf_read(tag, 0), 0x1000_1af4);
        assert_eq!(pc.conf_read(tag, 0xc), 0x0080_0000);
        pc.conf_write(tag, 0x10, 0xffff_ffff);
        assert_eq!(pc.conf_read(tag, 0x10), 0xffff_ffe1);
        pc.conf_write(tag, 0x14, 0xffff_ffff);
        pc.conf_write(tag, 0x18, 0xffff_ffff);
        assert_eq!(pc.conf_read(tag, 0x14), 0x4);
        assert_eq!(pc.conf_read(tag, 0x18), 0xffff_ffff);
        assert_eq!(pc.reg(0, 3, 0, 0x18), Some(0xffff_ffff));
    }

    // A function's arguments copy the bus's, and a typed argument is told by its type.
    #[test]
    fn arguments_copy_the_bus_and_are_told_apart() {
        let pc: &'static FakeChipset = FakeChipset::new().leak();
        let mut bus = fake_bus(pc);
        bus.bus = 2;
        bus.intrswiz = 1;
        bus.bridge = Some(PciBridge {
            tag: pc.make_tag(0, 1, 0),
            ih: [None; 4],
        });
        let tag = pc.make_tag(2, 5, 1);
        let pa = PciArgs::new(&bus, 5, 1, tag);
        assert_eq!((pa.bus, pa.device, pa.function), (2, 5, 1));
        assert_eq!(pa.tag, tag);
        assert_eq!(pa.intrtag, tag);
        assert_eq!(pa.intrswiz, 1);
        assert_eq!(pa.flags, PCI_FLAGS_IO_ENABLED | PCI_FLAGS_MEM_ENABLED);
        assert_eq!(pa.bridge.map(|b| b.tag), Some(pc.make_tag(0, 1, 0)));
        assert!(pa.legacy().get().is_none());
        let aux = Aux::Typed(&pa);
        assert!(PciArgs::of_aux(&aux).is_some());
        assert!(PciBusArgs::of_aux(&aux).is_none());
        let aux = Aux::Typed(&bus);
        assert!(PciBusArgs::of_aux(&aux).is_some());
        assert!(PciArgs::of_aux(&Aux::Legacy(0)).is_none());
    }

    // ppb(4)'s `pci_intr_map` arguments: the pin written into a copy, line 0, the rest and
    // the original as they were.
    #[test]
    fn a_copy_with_a_pin_leaves_the_original() {
        let pc: &'static FakeChipset = FakeChipset::new().leak();
        let mut bus = fake_bus(pc);
        bus.bus = 1;
        bus.intrswiz = 2;
        let tag = pc.make_tag(1, 0, 0);
        let mut pa = PciArgs::new(&bus, 0, 0, tag);
        pa.id = 0x1234_8086;
        pa.class = 0x0604_0000;
        pa.intrpin = 1;
        pa.rawintrpin = 1;
        pa.intrline = 9;
        for pin in 1..=4 {
            let copy = pa.with_pin(pin);
            assert_eq!(
                (copy.intrpin, copy.rawintrpin, copy.intrline),
                (pin, pin, 0)
            );
            assert_eq!((copy.id, copy.class, copy.tag), (pa.id, pa.class, tag));
            assert_eq!((copy.bus, copy.intrswiz, copy.intrtag), (1, 2, tag));
            assert!(copy.legacy().get().is_none());
        }
        assert_eq!((pa.intrpin, pa.rawintrpin, pa.intrline), (1, 1, 9));
    }

    // The fake host's translation: inside a window, across its end, the other space.
    #[test]
    fn translation_is_the_window_that_holds_the_range() {
        let mut pc = FakeChipset::new();
        pc.ranges
            .push((PciSpace::Mem, 0x1000_0000, 0x8_1000_0000, 0x100_0000));
        assert_eq!(
            pc.translate(PciSpace::Mem, 0x1000_2000, 0x1000),
            Ok(Paddr::new(0x8_1000_2000))
        );
        assert_eq!(
            pc.translate(PciSpace::Mem, 0x10ff_f000, 0x2000),
            Err(Errno::ENXIO)
        );
        assert_eq!(
            pc.translate(PciSpace::Io, 0x1000_2000, 0x10),
            Err(Errno::ENXIO)
        );
    }
}
/* </TESTS> */

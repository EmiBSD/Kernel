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

/*-
 * Copyright (c) 1997, 1998 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Jason R. Thorpe of the Numerical Aerospace Simulation Facility,
 * NASA Ames Research Center.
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
 * THIS SOFTWARE IS PROVIDED BY THE NETBSD FOUNDATION, INC. AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE FOUNDATION OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * Copyright (c) 1996 Christopher G. Demetriou.  All rights reserved.
 * Copyright (c) 1994 Charles M. Hannum.  All rights reserved.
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
 *	This product includes software developed by Charles M. Hannum.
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
/* </LICENSES> */

/* <CODE> */
//! amd64's PCI: the configuration space, the machine's address ranges and how a function's
//! interrupt reaches a processor.
//!
//! Upstream: sys/arch/amd64/pci/pci_machdep.c @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/include/pci_machdep.h @ 3ce1f3f79392
//! LZ: sys/arch/amd64/pci/pci_machdep.rs@e8249449d905
//! LZ: sys/arch/amd64/include/pci_machdep.rs@e8249449d905
//!
//! **The configuration space.** The first 256 bytes of a function are read by mechanism #1, an
//! address written to port `0xcf8` and the word at port `0xcfc`, under one lock. The other 3,840
//! that a PCI Express function has are behind a window of memory that ACPI's MCFG table names
//! ([`pci_mcfg_init`]); a megabyte of it, one bus, is mapped when it is first asked for.
//!
//! **The interrupts.** A function's pin is routed by the table that acpiprt(4) fills from the
//! firmware's `_PRT` ([`pci_route_add`]), by the bridge it is behind, or by the line that the firmware
//! wrote. A message (MSI, MSI-X) is a write to the local APIC of the processor ([`message`]).
//!
//! ## Deviations
//! - A function's messages have the vectors that its first one was given, on the same processor.
//!   Another is refused until the first has its handler, and when its vector is somebody else's by
//!   then, with a handler or before it has one (OPENBSD_BUGS 1605); so is any for a processor whose
//!   APIC's number is over 255 (OPENBSD_BUGS 1606). A message past 255 of an MSI-X table has no
//!   handle (OPENBSD_BUGS 1607).
//! - [`PCI_BUS_DMA_TAG`]'s maps are made and hold nothing: what loads one is N10.4.10's.
//! - acpidmar(4)'s part of `pci_probe_device_hook` is N10.6.14's.
//! - A register past the 256 bytes that no window reaches is read as all ones, and a write of it is
//!   lost (OPENBSD_BUGS 1592); so is one of a function of another segment (OPENBSD_BUGS 1594), and of
//!   a bus of ACPI's that has no number.
//! - The window is used when it begins at a megabyte, is whole in the physical addresses and no page
//!   of it is the kernel's; another is said, and the one before it stays, unless its addresses cannot
//!   be had again, which is said too. They are taken from `iomem_ex` at once, the C's a bus at a time.
//! - Of two processors that ask for the same bus at once one maps it (OPENBSD_BUGS 1595).
//! - The line that takes the place of line 2 is the handle's too (OPENBSD_BUGS 1590).
//! - A message's mask is the one of the MSI capability (OPENBSD_BUGS 1591).
//! - An MSI-X vector is given when the table is inside a memory BAR that has a place, which is
//!   arm64's rule (OPENBSD_BUGS 1596).
//! - Two of the firmware's ranges that overlap are both taken out of the memory's extent, and one that
//!   wraps ends where the addresses do (OPENBSD_BUGS 1593).
//! - What is mapped for a device is not memory that the kernel uses ([`Mode1::translate`]).
//!
//! ## Redesign
//! - The free functions are [`PciChipset`]'s of one value ([`PCI`]); the C's `pci_chipset_tag_t` is
//!   a null pointer.
//! - `pci_conf_lock` has the two ports inside, so nothing else reaches them.
//! - A message's vector is `PciIntr`'s own field; the C packs it in the low byte of the tag.
//! - `pciio_ex`, `pcimem_ex` and `pcibus_ex` are one value, made at the first call
//!   ([`pci_init_extents`]).
//! - `msi_pic` and `msix_pic` are `intr`'s `Pic::Msi` and `Pic::Msix`, which give the vector; the
//!   function is told of it here ([`intr_establish`]), before its handler goes and after it is there,
//!   with no lock held: an MSI-X table has to be mapped.
//! - `mp_busses[].mb_intrs`, which mixes PCI's buses with ISA's, is the PCI half alone here
//!   ([`Route`]), and the lookups of `pci_intr_map` are arguments of the function that decides
//!   ([`intx_line`]), so the host's tests run it.

use alloc::boxed::Box;
use core::sync::atomic::{AtomicU64, Ordering};

use hal::cpu::intr::IPL_HIGH;
use hal::dev::dma::{DmaMemory, DmaSeg, DmaSync};
use hal::dev::mmio::{DevCache, Mmio, Reg, RegBlock, Untyped};
use hal::dev::pio::PortIo;
use hal::ds::list::{List, ListEntry};
use hal::mem::malloc::{M_WAITOK, MBox};
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::Paddr;
use sysdefs::dev::biosvar::BiosMemmap;

use crate::assert::{kassert, kpanic};
use crate::base::extent::{EX_CONFLICTOK, EX_FILLED, EX_NOWAIT, Extent, ExtentHandle};
use crate::base::memmap::{IOM_BEGIN, IOM_END, amd64_pa_used, bios_memmap, firmware_range};
use crate::base::prf::{printf, unported};
use crate::dev::acpi::acpi::{
    acpi_lock, acpi_pci_match, acpi_pci_min_powerstate, acpi_pci_set_powerstate,
};
use crate::dev::amd64::intr::{Establish, Ist, Pic};
use crate::dev::amd64::ioapic::{Polarity, Wire, ioapic_find_bybase, isa_pin};
use crate::dev::amd64::lapic;
use crate::dev::bus_dma::{Dir, DmaMap, DmaRef, DmaTag, MapReq, Owner};
use crate::dev::device::{DevRef, M_DEVBUF};
use crate::dev::intr::IntrHandler;
use crate::dev::pci::pci::{
    pci_get_capability, pci_msi_enable, pci_msix_enable, pci_msix_table_map,
};
use crate::dev::pci::pci_map::{pci_mapreg_assign, pci_mapreg_type};
use crate::dev::pci::pcireg::{
    PCI_CAP_MSI, PCI_CAP_MSIX, PCI_CONFIG_SPACE_SIZE, PCI_INTERRUPT_PIN_MAX, PCI_MAPREG_END,
    PCI_MAPREG_START, PCI_MAPREG_TYPE, PCI_MAPREG_TYPE_MEM, PCI_MSI_MASK32, PCI_MSI_MASK64,
    PCI_MSI_MC_C64, PCI_MSI_MC_MMC_MASK, PCI_MSI_MC_MMC_SHIFT, PCI_MSI_MC_MME_MASK,
    PCI_MSI_MC_MME_SHIFT, PCI_MSI_MC_MSIE, PCI_MSI_MC_PVMASK, PCI_MSIX_TABLE, PCI_MSIX_TABLE_BIR,
    PCI_MSIX_TABLE_OFF, PCI_MSIX_VC_MASK, PCIE_CONFIG_SPACE_SIZE, pci_msix_mc_tblsz, pci_msix_vc,
};
use crate::dev::pci::pcivar::{
    PCI_FLAGS_MSI_ENABLED, PciArgs, PciBusArgs, PciChipset, PciEstablished, PciIntr, PciIntrKind,
    PciIntrStr, PciSpace, Pcireg, Pcitag,
};
use crate::dev::pci::ppbreg::ppb_interrupt_swizzle;
use crate::dev::pio::{self, Chip};
use crate::net::mbuf::Mbuf;
use crate::vm::km;

/// `PCI_IO_START`: PCI address space is shared with ISA, so avoid legacy ISA I/O registers.
pub const PCI_IO_START: u64 = 0x400;
/// `PCI_IO_END`.
pub const PCI_IO_END: u64 = 0xffff;
/// `PCI_MEM_START`: avoid the DOS Compatibility Memory area.
pub const PCI_MEM_START: u64 = 0x10_0000;
/// The highest memory address that a BAR is placed at (`pci_map.c`'s own).
pub const PCI_MEM_END: u64 = 0xffff_ffff;

/// `X86_PCI_INTERRUPT_LINE_NO_CONNECTION`: section 6.2.4 of the specification says that 255 means
/// "unknown" or "no connection" on a PC.
const NO_CONNECTION: u32 = 0xff;
/// `NUM_LEGACY_IRQS`.
const NUM_LEGACY_IRQS: u32 = 16;

/// `PCI_MODE1_ENABLE`: the address is one of the configuration space.
const PCI_MODE1_ENABLE: u32 = 0x8000_0000;

/// The two ports of mechanism #1, from `PCI_MODE1_ADDRESS_REG`.
struct ConfPorts;

impl RegBlock for ConfPorts {
    const SIZE: usize = 8;
}

/// `PCI_MODE1_ADDRESS_REG`: which word.
const ADDRESS: Reg<ConfPorts, u32> = Reg::new(0);
/// `PCI_MODE1_DATA_REG`: the word.
const DATA: Reg<ConfPorts, u32> = Reg::new(4);

/// `pci_conf_lock`, and the ports that it guards, from their first use.
static CONF: Mutexed<Option<PortIo<ConfPorts>>> = Mutexed::new(IPL_HIGH, None);

/// Runs `f` on the data port with `address` chosen; no function's word is chosen after it.
fn with_word<T>(address: u32, f: impl FnOnce(&PortIo<ConfPorts>) -> T) -> T {
    let mut conf = CONF.lock();
    let io = conf.get_or_insert_with(|| pio::chip(Chip::PciConf));
    io.write(ADDRESS, address);
    let answer = f(io);
    io.write(ADDRESS, 0);
    answer
}

/// The memory window of the first segment's configuration space: `pci_mcfg_addr`, `pci_mcfg_min_bus`
/// and `pci_mcfg_max_bus`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Window {
    /// Where bus 0's megabyte is, or would be.
    addr: u64,
    /// The first bus that it has.
    min: u8,
    /// The last one.
    max: u8,
}

/// The bytes of a bus in the window.
const BUS_SIZE: u64 = 1 << 20;

impl Window {
    /// The window of a record of the MCFG table; `None` when the buses are not a range, bus 0's
    /// address is not a megabyte's or the addresses wrap.
    fn new(addr: u64, min: i32, max: i32) -> Option<Self> {
        let (min, max) = (u8::try_from(min).ok()?, u8::try_from(max).ok()?);
        let past = (u64::from(max) + 1) * BUS_SIZE;
        let whole = addr != 0 && addr.is_multiple_of(BUS_SIZE) && addr.checked_add(past).is_some();
        (min <= max && whole).then_some(Self { addr, min, max })
    }

    /// The window in a word, never 0: the buses are where the address has none of its bits.
    fn pack(self) -> u64 {
        self.addr | u64::from(self.max) << 8 | u64::from(self.min)
    }

    /// [`Window::pack`]'s; `None` of 0.
    fn unpack(word: u64) -> Option<Self> {
        (word != 0).then_some(Self {
            addr: word & !(BUS_SIZE - 1),
            min: word as u8,
            max: (word >> 8) as u8,
        })
    }

    /// Whether it has `bus`.
    fn has(self, bus: u8) -> bool {
        (self.min..=self.max).contains(&bus)
    }

    /// Where the megabyte of `bus` is.
    fn bus(self, bus: u8) -> u64 {
        self.addr + u64::from(bus) * BUS_SIZE
    }

    /// Its first address and its bytes.
    fn range(self) -> (u64, u64) {
        let buses = u64::from(self.max - self.min) + 1;
        (self.bus(self.min), buses * BUS_SIZE)
    }
}

/// The machine's window, once acpimcfg0 told of it ([`Window::pack`]).
static WINDOW: AtomicU64 = AtomicU64::new(0);
/// `pci_mcfgh[]`: the megabytes of it that are mapped, by bus. Mapping the whole of it would take
/// 256 MB of the kernel's space.
static WINDOW_BUS: [OnceStatic<Mmio<Untyped>>; 256] = [const { OnceStatic::new() }; 256];

/// `pci_mcfg_init(iot, addr, segment, min_bus, max_bus)`: the window of the configuration space that a
/// record of ACPI's MCFG table names. Of the first segment's records the last one stands.
pub fn pci_mcfg_init(addr: u64, segment: i32, min_bus: i32, max_bus: i32) {
    if segment != 0 {
        return;
    }
    let ours = Window::new(addr, min_bus, max_bus);
    let claim = |start, len| pio::iomem_alloc(start, len).is_ok();
    if !ours.is_some_and(|w| window_take(w, amd64_pa_used, claim)) {
        printf(format_args!(
            "pci_mcfg_init: 0x{addr:x}, bus {min_bus}-{max_bus}: not used\n"
        ));
    }
}

/// The machine's window.
fn window() -> Option<Window> {
    Window::unpack(WINDOW.load(Ordering::Acquire))
}

/// `w` is the machine's window from now on, and the one before it is nobody's; `false`, and that one
/// stays, when a page of `w` is `used` or `claim`, which takes addresses and says whether they were
/// free, does not have its own. When the ones before cannot be had again either there is no window, and
/// the console says it. acpimcfg0 alone calls this, for one record after the other: no register past
/// the first 256 bytes is read between them.
fn window_take(w: Window, used: impl Fn(Paddr) -> bool, claim: impl Fn(u64, u64) -> bool) -> bool {
    let (start, len) = w.range();
    if firmware_range(start, len as usize, used).is_err() {
        return false;
    }
    // The two may overlap.
    let before = window().map(Window::range);
    if let Some((start, len)) = before {
        pio::iomem_free(start, len);
    }
    if claim(start, len) {
        WINDOW.store(w.pack(), Ordering::Release);
        return true;
    }
    if let Some((start, len)) = before
        && !claim(start, len)
    {
        // The extent had no memory to say it with.
        WINDOW.store(0, Ordering::Release);
        printf(format_args!(
            "pci_mcfg_init: 0x{start:x}, the window before: not used any more\n"
        ));
    }
    false
}

/// `pci_mcfg_map_bus(bus)`: the megabyte of `bus`, mapped at its first use. `panic(9)` when it
/// cannot be.
fn window_bus(w: Window, bus: u8) -> &'static Mmio<Untyped> {
    let slot = &WINDOW_BUS[usize::from(bus)];
    if let Some(m) = slot.get() {
        return m;
    }
    let at = Paddr::new(w.bus(bus) as usize);
    match km::map_device(at, BUS_SIZE as usize, DevCache::Device) {
        Ok(m) => {
            if let Err(m) = slot.set(m) {
                // Another processor was first.
                km::unmap_device(m);
            }
        }
        Err(_) => kpanic(format_args!("pci_conf_read: cannot map mcfg space")),
    }
    match slot.get() {
        Some(m) => m,
        None => kpanic(format_args!("pci_mcfg_map_bus: bus {bus}")),
    }
}

/// Where a register of a function is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    /// The word that this address names to the ports.
    Ports(u32),
    /// In the window: the bus, and the offset in its megabyte.
    Window(Window, u8, usize),
    /// Nowhere: it reads as all ones, as the register of a function that is not there.
    Nowhere,
}

/// Where register `reg` of the function `tag` is, on a machine whose window is `w`. `reg` is a word's.
fn place(w: Option<Window>, tag: Pcitag, reg: i32) -> Place {
    kassert!(reg % 4 == 0);
    let (tag, Ok(reg)) = (tag.0 as u32, u32::try_from(reg)) else {
        return Place::Nowhere;
    };
    if tag & PCI_MODE1_ENABLE == 0 || reg >= PCIE_CONFIG_SPACE_SIZE as u32 {
        return Place::Nowhere;
    }
    if reg < PCI_CONFIG_SPACE_SIZE as u32 {
        return Place::Ports(tag | reg);
    }
    let bus = (tag >> 16) as u8;
    match w {
        Some(w) if w.has(bus) => Place::Window(w, bus, ((tag & 0xff00) << 4 | reg) as usize),
        _ => Place::Nowhere,
    }
}

/// amd64's configuration space and interrupts, of a segment.
pub struct Mode1 {
    /// Whether it is the first one, the only one that the ports reach. A function of another is not
    /// there.
    first: bool,
}

/// The first segment: the C's null `pci_chipset_tag_t`.
pub static PCI: Mode1 = Mode1 { first: true };
/// Any other.
static NO_SEGMENT: Mode1 = Mode1 { first: false };

/// `pci_lookup_segment(segment, bus)`: the chipset of `segment`.
pub fn pci_lookup_segment(segment: i32, _bus: i32) -> &'static dyn PciChipset {
    if segment == 0 { &PCI } else { &NO_SEGMENT }
}

impl Mode1 {
    /// Where register `reg` of `tag` is.
    fn place(&self, tag: Pcitag, reg: i32) -> Place {
        if self.first {
            place(window(), tag, reg)
        } else {
            Place::Nowhere
        }
    }
}

impl PciChipset for Mode1 {
    fn attach_hook(&self, _parent: Option<&DevRef>, _bus: &DevRef, _pba: &PciBusArgs) {}

    fn bus_maxdevs(&self, _bus: u32) -> u32 {
        32
    }

    /// The address that mechanism #1 has for the function. A bus number of ACPI's that is negative,
    /// one that nothing gave, names none.
    fn make_tag(&self, bus: u32, dev: u32, func: u32) -> Pcitag {
        let known = bus.cast_signed() >= 0;
        if (known && bus >= 256) || dev >= 32 || func >= 8 {
            kpanic(format_args!("pci_make_tag: bad request"));
        }
        let enable = if known { PCI_MODE1_ENABLE } else { 0 };
        Pcitag((enable | (bus & 0xff) << 16 | dev << 11 | func << 8).into())
    }

    fn decompose_tag(&self, tag: Pcitag) -> (u32, u32, u32) {
        let tag = tag.0 as u32;
        ((tag >> 16) & 0xff, (tag >> 11) & 0x1f, (tag >> 8) & 0x7)
    }

    fn conf_size(&self, tag: Pcitag) -> i32 {
        match self.place(tag, PCI_CONFIG_SPACE_SIZE) {
            Place::Window(..) => PCIE_CONFIG_SPACE_SIZE,
            _ => PCI_CONFIG_SPACE_SIZE,
        }
    }

    fn conf_read(&self, tag: Pcitag, reg: i32) -> Pcireg {
        match self.place(tag, reg) {
            Place::Ports(address) => with_word(address, |io| io.read(DATA)),
            Place::Window(w, bus, off) => window_bus(w, bus).read_at::<u32>(off),
            Place::Nowhere => !0,
        }
    }

    fn conf_write(&self, tag: Pcitag, reg: i32, v: Pcireg) {
        match self.place(tag, reg) {
            Place::Ports(address) => with_word(address, |io| io.write(DATA, v)),
            Place::Window(w, bus, off) => window_bus(w, bus).write_at::<u32>(off, v),
            Place::Nowhere => {}
        }
    }

    /// acpidmar(4)'s look at the function is N10.6.14's; without its unit the C has none.
    fn probe_device_hook(&self, _pa: &mut PciArgs) -> bool {
        false
    }

    fn intr_map(&self, pa: &PciArgs) -> Option<PciIntr> {
        let route = |bus, bus_pin| pci_route(bus, bus_pin);
        let tables = mp_tables().then_some(&route as &dyn Fn(u32, u32) -> Option<u32>);
        let line = intx_line(pa, tables, &isa_route)?;
        Some(PciIntr {
            tag: pa.tag,
            pin: pa.rawintrpin.into(),
            line,
            kind: PciIntrKind::Intx,
            dmat: pa.dmat,
        })
    }

    fn intr_map_msi(&self, pa: &PciArgs) -> Option<PciIntr> {
        map_msi(pa, mp_tables())
    }

    fn intr_map_msivec(&self, pa: &PciArgs, vec: u32) -> Option<PciIntr> {
        map_msivec(pa, vec, mp_tables())
    }

    fn intr_map_msix(&self, pa: &PciArgs, vec: u32) -> Option<PciIntr> {
        map_msix(pa, vec, mp_tables())
    }

    fn intr_string(&self, ih: PciIntr) -> PciIntrStr {
        intr_string(ih)
    }

    fn intr_establish(
        &self,
        ih: PciIntr,
        level: i32,
        cpu: Option<usize>,
        h: IntrHandler,
        name: &'static str,
    ) -> Option<PciEstablished> {
        #[cfg(target_arch = "x86_64")]
        return establish::intr_establish(self, ih, level, cpu, h, name);
        // The handles of the host's tests are arm64's.
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = (ih, level, cpu, h, name);
            None
        }
    }

    fn intr_disestablish(&self, e: PciEstablished) {
        #[cfg(target_arch = "x86_64")]
        establish::intr_disestablish(self, e);
        #[cfg(not(target_arch = "x86_64"))]
        let _ = e;
    }

    fn io_is_ports(&self) -> bool {
        true
    }

    /// A device's memory is where its BAR says. `ENXIO` for memory that the kernel uses, whatever a
    /// device or the firmware wrote there, and for addresses that a processor does not reach.
    fn translate(&self, space: PciSpace, addr: u64, size: u64) -> Result<Paddr, Errno> {
        let ours = |len| firmware_range(addr, len, amd64_pa_used).is_ok();
        match (space, usize::try_from(size)) {
            (PciSpace::Mem, Ok(len)) if ours(len) => Ok(Paddr::new(addr as usize)),
            _ => Err(Errno::ENXIO),
        }
    }
}

/// `PCI_MSI_VEC_MASK`: a message's number, in the bits of a tag that name a register.
const PCI_MSI_VEC_MASK: u32 = 0xff;

/// `APIC_INT_VIA_APIC` (`<machine/i82093var.h>`): the line is a pin of an I/O APIC: the APIC's number
/// from bit 16, the pin from bit 8, the PC's interrupt in the low byte.
const APIC_INT_VIA_APIC: u32 = 0x1000_0000;

/// The handle of pin `pin` of the I/O APIC `apicid` (`ioapic_ih`).
pub const fn ioapic_ih(apicid: u8, pin: u8) -> u32 {
    APIC_INT_VIA_APIC | (apicid as u32) << 16 | (pin as u32) << 8
}

/// A pin of a PCI device that is wired to a pin of an I/O APIC: a `struct mp_intr_map` of a bus's
/// `mb_intrs`.
pub struct Route {
    /// The bus.
    bus: u8,
    /// `bus_pin`: the device, and the pin from 0 in the two low bits.
    bus_pin: u8,
    /// `ioapic_ih` ([`ioapic_ih`]).
    ioapic_ih: u32,
    /// `next`.
    next: ListEntry<Route>,
}

hal::list_adapter!(
    /// The routes, the last that was added first, as the C's.
    pub RouteList: Route, next
);

/// The machine's routes: acpiprt(4) adds them while acpi0 attaches; none is taken off.
static ROUTES: List<RouteList> = List::new();

/// Adds the route of `pin` (from 0) of device `dev` of `bus` to `ioapic_ih`.
pub fn pci_route_add(bus: u8, dev: u8, pin: u8, ioapic_ih: u32) {
    let route = Route {
        bus,
        bus_pin: (dev & 0x1f) << 2 | (pin & 0x3),
        ioapic_ih,
        next: ListEntry::new(),
    };
    if let Some(route) = MBox::new(M_DEVBUF, M_WAITOK, route) {
        ROUTES.insert_head(MBox::leak(route));
    }
}

/// The I/O APIC's pin of `bus_pin` of `bus`, when a table routes it.
fn pci_route(bus: u32, bus_pin: u32) -> Option<u32> {
    let is = |r: &&Route| u32::from(r.bus) == bus && u32::from(r.bus_pin) == bus_pin;
    ROUTES.iter().find(is).map(|r| r.ioapic_ih)
}

/// `mp_busses != NULL`: the firmware told of the APICs, and the machine uses them.
fn mp_tables() -> bool {
    lapic::present()
}

/// `ioapic_find_bybase(gsi)` and `apic->sc_pins[pin].ip_map = map`: the I/O APIC that has the global
/// interrupt `gsi` takes the pin's polarity and trigger; the pin's handle, for [`pci_route_add`].
/// `ENOENT` when no I/O APIC has it.
pub fn ioapic_route(gsi: u32, active_low: bool, edge: bool) -> Result<u32, Errno> {
    let (apic, pin) = ioapic_find_bybase(gsi).ok_or(Errno::ENOENT)?;
    let polarity = if active_low {
        Polarity::Low
    } else {
        Polarity::High
    };
    let level = !edge;
    apic.wire(pin, Wire { polarity, level });
    Ok(ioapic_ih(apic.apicid(), pin as u8))
}

/// The I/O APIC's pin of the PC's interrupt `line` (`mp_isa_bus->mb_intrs`).
fn isa_route(line: u32) -> Option<u32> {
    let (apic, pin) = isa_pin(u8::try_from(line).ok()?)?;
    Some(ioapic_ih(apic.apicid(), pin as u8))
}

/// `pci_intr_map`'s choice: the line of the interrupt of the function `pa` describes, or the I/O
/// APIC's pin. `routes` answers for a bus and a `bus_pin`, `None` when there are no tables; `isa` for a
/// line. `None` when the function has no interrupt.
fn intx_line(
    pa: &PciArgs,
    routes: Option<&dyn Fn(u32, u32) -> Option<u32>>,
    isa: &dyn Fn(u32) -> Option<u32>,
) -> Option<u32> {
    let pin = u32::from(pa.rawintrpin);
    let mut line = u32::from(pa.intrline);

    // No IRQ used.
    if pin == 0 {
        return None;
    }
    if pin > PCI_INTERRUPT_PIN_MAX {
        printf(format_args!("pci_intr_map: bad interrupt pin {pin}\n"));
        return None;
    }

    let (bus, dev, func) = pa.pc.decompose_tag(pa.tag);
    if let Some(route) = routes {
        if let Some(ih) = route(bus, dev << 2 | (pin - 1)) {
            return Some(ih | line);
        }
        if let Some(bridge) = &pa.bridge {
            let swizpin = ppb_interrupt_swizzle(pin as i32, dev as i32) as usize;
            if let Some(ih) = bridge.ih.get(swizpin - 1).copied().flatten() {
                return Some(ih.line | line);
            }
        }
        // No explicit PCI mapping found. This is not fatal, we'll try the ISA mappings next.
    }

    // `no connection`, or a BIOS that did not configure the device: IRQ 0 is only used by the
    // clock.
    if line == 0 || line == NO_CONNECTION {
        return None;
    }
    if line >= NUM_LEGACY_IRQS {
        printf(format_args!("pci_intr_map: bad interrupt line {line}\n"));
        return None;
    }
    if line == 2 {
        printf(format_args!("pci_intr_map: changed line 2 to line 9\n"));
        line = 9;
    }

    if routes.is_some() {
        if let Some(ih) = isa(line) {
            return Some(ih | line);
        }
        printf(format_args!(
            "pci_intr_map: bus {bus} dev {dev} func {func} pin {pin}; line {line}\n"
        ));
        printf(format_args!("pci_intr_map: no MP mapping found\n"));
    }
    Some(line)
}

/// `pci_dev_postattach(dev, pa)`: ACPI's node of the function that attached.
pub fn pci_dev_postattach(dev: &DevRef, pa: &PciArgs) {
    acpi_pci_match(&mut acpi_lock(), dev, pa);
}

/// `pci_min_powerstate(pc, tag)`: the lowest state that ACPI has for the function.
pub fn pci_min_powerstate(pc: &dyn PciChipset, tag: Pcitag) -> Pcireg {
    acpi_pci_min_powerstate(&acpi_lock(), pc, tag)
}

/// `pci_set_powerstate_md(pc, tag, state, pre)`: ACPI's methods before and after the function goes to
/// `state`.
pub fn pci_set_powerstate_md(pc: &dyn PciChipset, tag: Pcitag, state: i32, pre: i32) {
    acpi_pci_set_powerstate(&mut acpi_lock(), pc, tag, state, pre);
}

/// The handle of a message of the function `pa` describes.
fn message_handle(pa: &PciArgs, vec: u32, kind: PciIntrKind) -> PciIntr {
    PciIntr {
        tag: pa.tag,
        pin: vec,
        line: 0,
        kind,
        dmat: pa.dmat,
    }
}

/// The MSI capability of a function whose bus and machine (`apic`) take messages.
fn msi_capability(pa: &PciArgs, apic: bool) -> Option<(i32, Pcireg)> {
    (pa.flags & PCI_FLAGS_MSI_ENABLED != 0 && apic)
        .then(|| pci_get_capability(pa.pc, pa.tag, PCI_CAP_MSI))?
}

/// `pci_intr_enable_msivec(pa, num_vec)`: the function takes `num_vec` vectors, or the next power
/// of two. `ENODEV` without messages, `EINVAL` for more than it can take.
pub fn pci_intr_enable_msivec(pa: &PciArgs, num_vec: i32) -> Result<(), Errno> {
    enable_msivec(pa, num_vec, mp_tables())
}

/// [`pci_intr_enable_msivec`] on a machine whose APICs are in use, or not.
fn enable_msivec(pa: &PciArgs, num_vec: i32, apic: bool) -> Result<(), Errno> {
    let (off, reg) = msi_capability(pa, apic).ok_or(Errno::ENODEV)?;
    let mmc = (reg & PCI_MSI_MC_MMC_MASK) >> PCI_MSI_MC_MMC_SHIFT;
    if i64::from(num_vec) > 1 << mmc {
        return Err(Errno::EINVAL);
    }
    let mut mme = (reg & PCI_MSI_MC_MME_MASK) >> PCI_MSI_MC_MME_SHIFT;
    while 1 << mme < i64::from(num_vec) {
        mme += 1;
    }
    let reg = reg & !PCI_MSI_MC_MME_MASK | mme << PCI_MSI_MC_MME_SHIFT;
    pa.pc.conf_write(pa.tag, off, reg);
    Ok(())
}

/// `pci_intr_map_msi`: the function's one message.
fn map_msi(pa: &PciArgs, apic: bool) -> Option<PciIntr> {
    let (off, reg) = msi_capability(pa, apic)?;
    // Make sure we only enable one MSI vector.
    pa.pc.conf_write(pa.tag, off, reg & !PCI_MSI_MC_MME_MASK);
    Some(message_handle(pa, 0, PciIntrKind::Msi))
}

/// `pci_intr_map_msivec`: vector `vec` of those that [`pci_intr_enable_msivec`] enabled.
fn map_msivec(pa: &PciArgs, vec: u32, apic: bool) -> Option<PciIntr> {
    let (_, reg) = msi_capability(pa, apic)?;
    let mme = (reg & PCI_MSI_MC_MME_MASK) >> PCI_MSI_MC_MME_SHIFT;
    (vec < 1 << mme).then(|| message_handle(pa, vec, PciIntrKind::Msi))
}

/// `pci_intr_map_msix`: entry `vec` of the function's table, which is whole inside a memory BAR: the
/// BAR is given a place if it has none.
fn map_msix(pa: &PciArgs, vec: u32, apic: bool) -> Option<PciIntr> {
    if pa.flags & PCI_FLAGS_MSI_ENABLED == 0 || !apic {
        return None;
    }
    let (off, reg) = pci_get_capability(pa.pc, pa.tag, PCI_CAP_MSIX)?;
    let last = pci_msix_mc_tblsz(reg);
    if vec > last || vec > PCI_MSI_VEC_MASK {
        return None;
    }
    let table = pa.pc.conf_read(pa.tag, off + PCI_MSIX_TABLE);
    let bar = PCI_MAPREG_START + (table & PCI_MSIX_TABLE_BIR) as i32 * 4;
    if bar >= PCI_MAPREG_END {
        return None;
    }
    let kind = pci_mapreg_type(pa.pc, pa.tag, bar);
    if PCI_MAPREG_TYPE(kind) != PCI_MAPREG_TYPE_MEM {
        return None;
    }
    let (_, size) = pci_mapreg_assign(pa, bar, kind).ok()?;
    let end = u64::from(table & PCI_MSIX_TABLE_OFF) + (u64::from(last) + 1) * 16;
    (end <= size).then(|| message_handle(pa, vec, PciIntrKind::Msix))
}

/// The message that interrupts the processor whose local APIC is `apicid` with `vector`: the address
/// and what is written there (`msi_addroute`, `msix_addroute`).
pub const fn message(apicid: u8, vector: u8) -> (u64, u32) {
    (0xfee0_0000 | (apicid as u64) << 12, vector as u32)
}

/// `msi_hwmask(pic, pin)` and `msi_hwunmask`: vector `vec` of the function `tag` held back, or let
/// through. Nothing when it has no mask for each.
pub fn msi_mask(pc: &dyn PciChipset, tag: Pcitag, vec: u32, masked: bool) {
    let Some((off, reg)) = pci_get_capability(pc, tag, PCI_CAP_MSI) else {
        return;
    };
    // We can't mask if per-vector masking isn't implemented.
    if reg & PCI_MSI_MC_PVMASK == 0 || vec >= 32 {
        return;
    }
    let at = off
        + if reg & PCI_MSI_MC_C64 != 0 {
            PCI_MSI_MASK64
        } else {
            PCI_MSI_MASK32
        };
    let mask = pc.conf_read(tag, at);
    let bit = 1 << vec;
    pc.conf_write(tag, at, if masked { mask | bit } else { mask & !bit });
}

/// `pci_intr_string(pc, ih)`.
fn intr_string(ih: PciIntr) -> PciIntrStr {
    match ih.kind {
        PciIntrKind::Msi => PciIntrStr::new(format_args!("msi")),
        PciIntrKind::Msix => PciIntrStr::new(format_args!("msix")),
        _ if ih.line == 0 => kpanic(format_args!(
            "pci_intr_string: bogus handle 0x{:x}",
            ih.line
        )),
        _ if ih.line & APIC_INT_VIA_APIC != 0 => PciIntrStr::new(format_args!(
            "apic {} int {}",
            (ih.line >> 16) & 0xff,
            (ih.line >> 8) & 0xff
        )),
        _ => PciIntrStr::new(format_args!("irq {}", ih.line & 0xff)),
    }
}

/// `1 << mme`: the messages that the function of the pin `pin` (`PCI_MSI_PIN`) has on; `None` when it has
/// no such capability.
pub fn msi_messages(pin: u32) -> Option<u8> {
    messages(&PCI, Pcitag((pin & !PCI_MSI_VEC_MASK).into()))
}

/// [`msi_messages`] of `tag`: at most 32, as the specification has it.
fn messages(pc: &dyn PciChipset, tag: Pcitag) -> Option<u8> {
    let (_, reg) = pci_get_capability(pc, tag, PCI_CAP_MSI)?;
    let mme = (reg & PCI_MSI_MC_MME_MASK) >> PCI_MSI_MC_MME_SHIFT;
    Some(1 << mme.min(5))
}

/// What of the interrupt controllers' a handler for `ih` asks; `None` for an I/O APIC that is not there.
/// `unit` finds an APIC's by its number.
pub fn wanted(
    ih: &PciIntr,
    level: i32,
    cpu: Option<usize>,
    unit: &dyn Fn(u8) -> Option<u8>,
) -> Option<Establish> {
    let want = |pic, pin, ist, legacy_irq| Establish {
        legacy_irq,
        pic,
        pin,
        ist,
        level,
        cpu,
    };
    // PCI_MSI_PIN(tag, vec)
    let message = |pic| Some(want(pic, ih.tag.0 as u32 | ih.pin, Ist::Pulse, None));
    let line = ih.line & 0xff;
    let legacy = (line < NUM_LEGACY_IRQS).then_some(line as u8);
    match ih.kind {
        PciIntrKind::Msi => message(Pic::Msi),
        PciIntrKind::Msix => message(Pic::Msix),
        _ if ih.line & APIC_INT_VIA_APIC != 0 => {
            let apicid = (ih.line >> 16) as u8;
            let Some(unit) = unit(apicid) else {
                printf(format_args!("pci_intr_establish: bad ioapic {apicid}\n"));
                return None;
            };
            let pin = ih.line >> 8 & 0xff;
            Some(want(Pic::Ioapic(unit), pin, Ist::Level, legacy))
        }
        _ => Some(want(Pic::I8259, line, Ist::Level, legacy)),
    }
}

/// `msi_addroute`, `msi_hwunmask` and `msix_addroute`: the function of `ih` sends its message from now on.
/// Only its first MSI is written: the function makes the others out of it.
pub fn tell(pc: &dyn PciChipset, ih: &PciIntr, (addr, data): (u64, u32)) {
    match ih.kind {
        PciIntrKind::Msi => {
            if ih.pin == 0 {
                pci_msi_enable(pc, ih.tag, addr, data);
            }
            msi_mask(pc, ih.tag, ih.pin, false);
        }
        PciIntrKind::Msix => pci_msix_enable(pc, ih.tag, ih.pin, addr, data),
        _ => {}
    }
}

/// `msi_hwmask`, `msi_delroute` and `msix_delroute`: message `vec` of `tag` is sent no more.
pub fn hush(pc: &dyn PciChipset, tag: Pcitag, vec: u32, kind: PciIntrKind) {
    match kind {
        PciIntrKind::Msi => {
            msi_mask(pc, tag, vec, true);
            if vec == 0
                && let Some((off, reg)) = pci_get_capability(pc, tag, PCI_CAP_MSI)
            {
                pc.conf_write(tag, off, reg & !PCI_MSI_MC_MSIE);
            }
        }
        PciIntrKind::Msix => {
            // The function may be gone, and its table with it.
            if pci_get_capability(pc, tag, PCI_CAP_MSIX).is_none() {
                return;
            }
            let Ok(table) = pci_msix_table_map(pc, tag) else {
                return;
            };
            let at = pci_msix_vc(vec as usize);
            if at < table.len() {
                let ctrl = table.read_at::<u32>(at);
                table.write_at::<u32>(at, ctrl | PCI_MSIX_VC_MASK);
            }
            km::unmap_device(table);
        }
        _ => {}
    }
}

/// What makes a handler and takes it away, over the machine's own handles.
#[cfg(target_arch = "x86_64")]
mod establish {
    use super::{
        IntrHandler, PCI_MSI_VEC_MASK, PciChipset, PciEstablished, PciIntr, PciIntrKind, Pcitag,
        Pic, acpi_lock, hush, message, printf, tell, wanted,
    };
    use crate::dev::acpi::acpiprt::acpiprt_route_interrupt;
    use crate::dev::amd64::intr;
    use crate::dev::amd64::ioapic::{Ioapic, ioapic_find};

    /// `pci_intr_establish_cpu(pc, ih, level, ci, func, arg, what)`: a handler for the interrupt `ih`.
    pub fn intr_establish(
        pc: &dyn PciChipset,
        ih: PciIntr,
        level: i32,
        cpu: Option<usize>,
        h: IntrHandler,
        name: &'static str,
    ) -> Option<PciEstablished> {
        if ih.kind == PciIntrKind::Intx {
            let (bus, dev, _) = pc.decompose_tag(ih.tag);
            acpiprt_route_interrupt(&mut acpi_lock(), bus, dev, ih.pin);
        }
        let unit = |apicid| ioapic_find(apicid).map(Ioapic::unit);
        let want = wanted(&ih, level, cpu, &unit)?;
        let e = intr::intr_establish(&want, h, name)?;
        let (_, _, to) = e.route();
        if ih.kind != PciIntrKind::Intx {
            let Ok(apicid) = u8::try_from(to.apicid) else {
                // A message has room for eight bits of the number.
                printf(format_args!(
                    "pci_intr_establish: apic {}: no message\n",
                    to.apicid
                ));
                intr::intr_disestablish(e);
                return None;
            };
            tell(pc, &ih, message(apicid, to.vector));
        }
        Some(PciEstablished::new(e, None))
    }

    /// `pci_intr_disestablish(pc, cookie)`.
    pub fn intr_disestablish(pc: &dyn PciChipset, e: PciEstablished) {
        let (ih, _) = e.into_parts();
        let (pic, pin, _) = ih.route();
        let kind = match pic {
            Pic::Msi => PciIntrKind::Msi,
            Pic::Msix => PciIntrKind::Msix,
            _ => PciIntrKind::Intx,
        };
        if kind != PciIntrKind::Intx {
            let tag = Pcitag((pin & !PCI_MSI_VEC_MASK).into());
            hush(pc, tag, pin & PCI_MSI_VEC_MASK, kind);
        }
        intr::intr_disestablish(ih);
    }
}

/// `pciio_ex`, `pcimem_ex`, `pcibus_ex`: what a bus has when ACPI does not say its windows.
#[derive(Clone)]
pub struct PciExtents {
    /// `pciio_ex`.
    pub io: Option<ExtentHandle>,
    /// `pcimem_ex`.
    pub mem: Option<ExtentHandle>,
    /// `pcibus_ex`.
    pub bus: Option<ExtentHandle>,
}

/// The machine's.
static EXTENTS: OnceStatic<PciExtents> = OnceStatic::new();

/// `pci_init_extents()`: the machine's extents, made at the first call.
pub fn pci_init_extents() -> PciExtents {
    if let Some(ex) = EXTENTS.get() {
        return ex.clone();
    }
    let ex = PciExtents {
        io: pciio_ex(),
        mem: pcimem_ex((0..).map_while(bios_memmap)),
        bus: Extent::create_shared(b"pcibus", 0, 0xff, M_DEVBUF, EX_NOWAIT),
    };
    let _ = EXTENTS.set(ex.clone());
    ex
}

/// We only have 64K of addressable I/O space. However, since BARs may contain garbage, we cover the
/// full 32-bit address space defined by PCI of which we only make the first 64K available.
fn pciio_ex() -> Option<ExtentHandle> {
    let ex = Extent::create_shared(b"pciio", 0, 0xffff_ffff, M_DEVBUF, EX_NOWAIT | EX_FILLED)?;
    let _ = ex.free(0, 0x1_0000, EX_NOWAIT);
    Some(ex)
}

/// Where the addresses that a 32-bit BAR may have end.
const FOUR_GB: u64 = 1 << 32;
/// The first address that no BAR is placed at: 42 bits, the 36 of PAE and what the devices of some
/// servers are past them.
const MEM_END: u64 = 1 << 42;

/// The addresses below 4 GB that boot(8)'s memory map `map` says nothing of are free for a BAR, but for
/// the ISA bus's hole.
fn pcimem_ex(map: impl Iterator<Item = BiosMemmap>) -> Option<ExtentHandle> {
    let ex = Extent::create_shared(b"pcimem", 0, u64::MAX, M_DEVBUF, EX_NOWAIT)?;
    let _ = ex.alloc_region(MEM_END, u64::MAX - MEM_END + 1, EX_NOWAIT);
    for m in map {
        // Ignore address space beyond 4G, and zero-sized regions.
        let (addr, size) = (m.addr, m.size);
        let below = size.min(FOUR_GB.saturating_sub(addr));
        if below == 0 {
            continue;
        }
        if ex.alloc_region(addr, below, EX_NOWAIT).is_err() {
            printf(format_args!("memory map conflict 0x{addr:x}/0x{size:x}\n"));
            let _ = ex.alloc_region(addr, below, EX_CONFLICTOK | EX_NOWAIT);
        }
    }
    // Take out the video buffer area and BIOS areas.
    let _ = ex.alloc_region(IOM_BEGIN, IOM_END - IOM_BEGIN, EX_CONFLICTOK | EX_NOWAIT);
    Some(ex)
}

/// `pci_bus_dma_tag`: a PCI device's DMA, whose addresses are the memory's own.
pub struct PciBusDma;

/// The machine's.
pub static PCI_BUS_DMA_TAG: PciBusDma = PciBusDma;

impl DmaTag for PciBusDma {
    fn map_create(&self, _req: &MapReq) -> Result<Box<dyn DmaMap>, Errno> {
        Ok(Box::new(EmptyMap))
    }
    fn memory(&'static self) -> &'static dyn DmaMemory {
        km::bus_dma_memory(true)
    }
    /// It is: a PC's devices see the processors' caches.
    fn coherent(&'static self) -> DmaRef {
        self
    }
}

/// A map that nothing can be loaded in, until N10.4.10 writes `_bus_dmamap_load` and the others.
struct EmptyMap;

impl EmptyMap {
    fn load_any() -> Result<usize, Errno> {
        Err(unported!("amd64 gap N10.4.10: _bus_dmamap_load"))
    }
}

impl DmaMap for EmptyMap {
    fn load_mbuf(
        &mut self,
        _by: &Owner,
        _m: &Mbuf,
        _dir: Dir,
        _nowait: bool,
        _segs: &mut [DmaSeg],
    ) -> Result<usize, Errno> {
        Self::load_any()
    }
    fn load_raw(
        &mut self,
        _raw: &[DmaSeg],
        _size: usize,
        _nowait: bool,
        _segs: &mut [DmaSeg],
    ) -> Result<usize, Errno> {
        Self::load_any()
    }
    fn load(
        &mut self,
        _by: &Owner,
        _addr: usize,
        _len: usize,
        _dir: Dir,
        _nowait: bool,
        _segs: &mut [DmaSeg],
    ) -> Result<usize, Errno> {
        Self::load_any()
    }
    /// Nothing is loaded.
    fn unload(&mut self) {}
    /// Nothing is loaded.
    fn sync(&self, _off: usize, _len: usize, _ops: DmaSync) {}
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Where a register is, the windows that a table may name, the choice of a pin's line, the
    // messages, and the extents of a machine whose memory is known. What the ports and the window
    // hold is `just smoke-amd64-bringup`'s.

    use super::*;
    use crate::base::extent::{EXTENT_TEST_LOCK, Extent};
    use crate::dev::pci::pcireg::{
        PCI_MAPREG_MEM_TYPE_64BIT, PCI_MAPREG_TYPE_IO, PCI_MSI_MA, PCI_MSI_MAU32, PCI_MSI_MD64,
    };
    use crate::dev::pci::pcivar::{FakeChipset, FakeFunc, PciBridge, PciChipsetRef, fake_bus};
    use crate::testutil;
    use core::cell::Cell;

    const WHOLE: Window = Window {
        addr: 0xe000_0000,
        min: 0,
        max: 255,
    };

    #[test]
    fn a_tag_is_the_address_of_mechanism_1() {
        for (bus, dev, func, tag) in [
            (0, 0, 0, 0x8000_0000),
            (0, 31, 3, 0x8000_fb00),
            (1, 2, 0, 0x8001_1000),
            (255, 31, 7, 0x80ff_ff00),
        ] {
            assert_eq!(PCI.make_tag(bus, dev, func), Pcitag(tag));
            assert_eq!(PCI.decompose_tag(Pcitag(tag)), (bus, dev, func));
        }
        // A bus of ACPI's without a number: no register of it is anywhere.
        let none = PCI.make_tag(-1i32 as u32, 3, 0);
        assert_eq!(place(Some(WHOLE), none, 0), Place::Nowhere);
        assert_eq!(PCI.conf_read(none, 0), !0);
    }

    #[test]
    #[should_panic(expected = "pci_make_tag: bad request")]
    fn a_bus_past_the_last_has_no_tag() {
        let _ = PCI.make_tag(256, 0, 0);
    }

    #[test]
    #[should_panic(expected = "pci_make_tag: bad request")]
    fn a_device_past_the_last_has_no_tag() {
        let _ = PCI.make_tag(0, 32, 0);
    }

    #[test]
    fn a_register_is_behind_the_ports_or_in_the_window() {
        let tag = PCI.make_tag(3, 5, 1);
        let part = Window {
            min: 4,
            max: 7,
            ..WHOLE
        };
        let in_window = Place::Window(WHOLE, 3, 5 << 15 | 1 << 12 | 0x100);
        for (w, reg, want) in [
            (None, 0, Place::Ports(0x8003_2900)),
            (Some(WHOLE), 0xfc, Place::Ports(0x8003_29fc)),
            (Some(WHOLE), 0x100, in_window),
            // No window, one without the bus, a register past the last and a negative one.
            (None, 0x100, Place::Nowhere),
            (Some(part), 0x100, Place::Nowhere),
            (Some(WHOLE), 0x1000, Place::Nowhere),
            (Some(WHOLE), -4, Place::Nowhere),
        ] {
            assert_eq!(place(w, tag, reg), want, "{reg:#x}");
        }
        // The last register of a bus is the last word of its megabyte.
        let last = place(Some(WHOLE), PCI.make_tag(255, 31, 7), 0xffc);
        assert_eq!(last, Place::Window(WHOLE, 255, (1 << 20) - 4));
        assert_eq!(WHOLE.bus(255), 0xeff0_0000);
    }

    #[test]
    fn another_segment_has_nothing() {
        let other = pci_lookup_segment(1, 0);
        let tag = other.make_tag(0, 0, 0);
        assert_eq!(other.conf_read(tag, 0), !0);
        other.conf_write(tag, 0, 0);
        assert_eq!(other.conf_size(tag), PCI_CONFIG_SPACE_SIZE);
    }

    #[test]
    fn a_window_is_buses_and_addresses_that_there_are() {
        assert_eq!(Window::new(0xe000_0000, 0, 255), Some(WHOLE));
        assert_eq!(WHOLE.range(), (0xe000_0000, 256 << 20));
        // The table's address is bus 0's, whatever the first bus is.
        let part = Window::new(0xe000_0000, 0x40, 0x7f).expect("a window");
        assert_eq!(part.range(), (0xe400_0000, 64 << 20));
        assert!(part.has(0x40) && part.has(0x7f) && !part.has(0x3f) && !part.has(0x80));
        for (addr, min, max) in [
            (0, 0, 255),
            (0xe000_0000, 1, 0),
            (0xe000_0000, -1, 255),
            (0xe000_0000, 0, 256),
            (0xe000_1000, 0, 255),
            (u64::MAX - (1 << 20) + 1, 0, 0),
            (u64::MAX - 0xfff, 0, 255),
        ] {
            assert_eq!(Window::new(addr, min, max), None, "{addr:#x} {min}-{max}");
        }
        assert_eq!(Window::unpack(0), None);
        for w in [WHOLE, part] {
            assert_eq!(Window::unpack(w.pack()), Some(w));
        }
    }

    #[test]
    fn the_last_window_of_the_table_stands() {
        testutil::install();
        let _g = testutil::memory();
        pio::pio_test_reset();
        let nobody = |_: Paddr| false;
        let claim = |start, len| pio::iomem_alloc(start, len).is_ok();
        let part = |min, max| Window { min, max, ..WHOLE };
        // Whether the megabyte of `bus` is taken.
        let taken = |bus: u8| {
            let free = pio::iomem_alloc(WHOLE.bus(bus), 1).is_ok();
            if free {
                pio::iomem_free(WHOLE.bus(bus), 1);
            }
            !free
        };

        assert!(window_take(part(0, 0x3f), nobody, claim));
        // One that overlaps it, and one that does not: each is the window, alone.
        assert!(window_take(part(0x20, 0x7f), nobody, claim));
        assert_eq!(window(), Some(part(0x20, 0x7f)));
        assert_eq!([0, 0x20, 0x7f].map(taken), [false, true, true]);
        assert!(window_take(part(0x80, 0xff), nobody, claim));
        assert_eq!([0x20, 0x80, 0xff].map(taken), [false, true, true]);

        // One on the kernel's memory, and one on a device's: the last good one stays.
        let kernels = |pa: Paddr| pa.as_usize() == 0xe010_0000;
        assert!(!window_take(part(0, 0x7f), kernels, claim));
        pio::iomem_alloc(WHOLE.bus(5), 0x1000).expect("a device");
        assert!(!window_take(part(0, 0x7f), nobody, claim));
        assert_eq!(window(), Some(part(0x80, 0xff)));
        assert_eq!([4, 5, 0x80].map(taken), [false, true, true]);

        // An extent that refuses the new one, and one that refuses the one before too: no window is
        // left whose addresses are nobody's.
        let asked = Cell::new(0);
        let after = |n| {
            asked.set(0);
            let asked = &asked;
            move |start, len| {
                asked.set(asked.get() + 1);
                asked.get() > n && claim(start, len)
            }
        };
        assert!(!window_take(part(0x40, 0x7f), nobody, after(1)));
        assert_eq!((asked.get(), window()), (2, Some(part(0x80, 0xff))));
        assert_eq!([0x40, 0x80].map(taken), [false, true]);
        assert!(!window_take(part(0x40, 0x7f), nobody, after(2)));
        assert_eq!((asked.get(), window()), (2, None));
        assert_eq!([0x40, 0x80].map(taken), [false, false]);

        pio::pio_test_reset();
    }

    /// Function `dev`:0 of bus 0, with pin `pin` and line `line`.
    fn args(pc: &'static FakeChipset, dev: u32, pin: u8, line: u8) -> PciArgs {
        let r: PciChipsetRef = pc;
        let mut pa = PciArgs::new(&fake_bus(r), dev, 0, pc.make_tag(0, dev, 0));
        (pa.rawintrpin, pa.intrline) = (pin, line);
        pa.flags |= PCI_FLAGS_MSI_ENABLED;
        pa
    }

    #[test]
    fn a_pin_is_routed_by_the_table_the_bridge_or_its_line() {
        let pc = FakeChipset::new().leak();
        let ih = ioapic_ih(2, 20);
        let isa_ih = ioapic_ih(2, 5);
        // The table has pin B of device 3; the overrides have line 5.
        let table = |bus: u32, bus_pin: u32| (bus == 0 && bus_pin == 3 << 2 | 1).then_some(ih);
        let isa = |line: u32| (line == 5).then_some(isa_ih);
        let table = Some(&table as &dyn Fn(u32, u32) -> Option<u32>);
        for (tables, dev, pin, line, want) in [
            (table, 3, 2, 11, Some(ih | 11)),
            (table, 3, 2, 0xff, Some(ih | 0xff)),
            // Without tables, or without its route: the line.
            (None, 3, 2, 11, Some(11)),
            (table, 3, 1, 11, Some(11)),
            (table, 3, 1, 5, Some(isa_ih | 5)),
            (None, 3, 1, 5, Some(5)),
            // Line 2 is the second controller's: 9.
            (None, 3, 1, 2, Some(9)),
            // No pin, a bad one, no line, a bad one.
            (table, 3, 0, 11, None),
            (table, 3, 5, 11, None),
            (table, 3, 1, 0, None),
            (table, 3, 1, 0xff, None),
            (table, 3, 1, 16, None),
        ] {
            let pa = args(pc, dev, pin, line);
            assert_eq!(intx_line(&pa, tables, &isa), want, "{dev} {pin} {line}");
        }

        // Behind a bridge, device 2's pin A is the bridge's pin C.
        let bridge_pin = |i: usize, line| {
            let mut ih = [None; 4];
            ih[i] = Some(PciIntr {
                tag: Pcitag(0),
                pin: 1,
                line,
                kind: PciIntrKind::Intx,
                dmat: None,
            });
            ih
        };
        let mut pa = args(pc, 2, 1, 10);
        for (i, want) in [(2, Some(ih | 10)), (1, Some(10))] {
            pa.bridge = Some(PciBridge {
                tag: Pcitag(0),
                ih: bridge_pin(i, ih),
            });
            assert_eq!(intx_line(&pa, table, &isa), want);
        }
    }

    #[test]
    fn a_handle_says_its_name() {
        let ih = |kind, line| PciIntr {
            tag: Pcitag(0),
            pin: 1,
            line,
            kind,
            dmat: None,
        };
        for (h, want) in [
            (ih(PciIntrKind::Msi, 0), "msi"),
            (ih(PciIntrKind::Msix, 0), "msix"),
            (
                ih(PciIntrKind::Intx, ioapic_ih(2, 20) | 11),
                "apic 2 int 20",
            ),
            (ih(PciIntrKind::Intx, 11), "irq 11"),
        ] {
            assert_eq!(std::format!("{}", intr_string(h)), want);
        }
    }

    #[test]
    fn a_message_is_the_local_apic_s_address_and_a_vector() {
        assert_eq!(message(0, 0x41), (0xfee0_0000, 0x41));
        assert_eq!(message(0xff, 0xef), (0xfeef_f000, 0xef));
    }

    /// A function whose capability `cap`, with `mc` above it, is at 0x40.
    fn with_capability(fake: &mut FakeChipset, cap: i32, mc: u32) -> &mut FakeFunc {
        let f = fake.add(0, 1, 0, 0x1234_8086, 0x0200_0000);
        f.regs[1] = 0x10 << 16;
        f.regs[0x34 / 4] = 0x40;
        f.regs[0x40 / 4] = mc | cap as u32;
        f
    }

    #[test]
    fn messages_are_the_ones_that_the_capability_has() {
        // Eight messages, a mask for each, 64 bits of address.
        let mc = 3 << PCI_MSI_MC_MMC_SHIFT | 2 << PCI_MSI_MC_MME_SHIFT;
        let mc = mc | PCI_MSI_MC_C64 | PCI_MSI_MC_PVMASK;
        let mut fake = FakeChipset::new();
        with_capability(&mut fake, PCI_CAP_MSI, mc);
        let pc = fake.leak();
        let mut pa = args(pc, 1, 1, 11);
        let mme = || (pc.reg(0, 1, 0, 0x40).unwrap() & PCI_MSI_MC_MME_MASK) >> PCI_MSI_MC_MME_SHIFT;

        // No APIC, or a bus that has none: no message, and nothing is written.
        assert!(map_msi(&pa, false).is_none());
        assert_eq!(enable_msivec(&pa, 2, false), Err(Errno::ENODEV));
        assert_eq!(mme(), 2);

        assert_eq!(enable_msivec(&pa, 9, true), Err(Errno::EINVAL));
        assert_eq!(enable_msivec(&pa, 5, true), Ok(()));
        assert_eq!(mme(), 3);
        assert_eq!(map_msivec(&pa, 7, true).map(|ih| ih.pin), Some(7));
        assert!(map_msivec(&pa, 8, true).is_none());
        // One message is one: the others are turned off.
        assert!(map_msi(&pa, true).is_some_and(|ih| ih.kind == PciIntrKind::Msi));
        assert_eq!(mme(), 0);
        assert!(map_msix(&pa, 0, true).is_none());

        for (vec, masked, want) in [(3, true, 8), (0, true, 9), (3, false, 1), (32, true, 1)] {
            msi_mask(pc, pa.tag, vec, masked);
            assert_eq!(pc.reg(0, 1, 0, 0x40 + PCI_MSI_MASK64), Some(want));
        }
        pa.flags &= !PCI_FLAGS_MSI_ENABLED;
        assert!(map_msi(&pa, true).is_none());
    }

    #[test]
    fn a_handler_is_asked_of_who_signals_it() {
        let ih = |kind, pin, line| PciIntr {
            tag: Pcitag(0x8000_1800),
            pin,
            line,
            kind,
            dmat: None,
        };
        // The one I/O APIC is number 2, the first that attached.
        let unit = |apicid: u8| (apicid == 2).then_some(0);
        let asked = |ih| {
            let w = wanted(&ih, 3, Some(1), &unit)?;
            assert_eq!((w.level, w.cpu), (3, Some(1)));
            Some((w.pic, w.pin, w.ist, w.legacy_irq))
        };
        use PciIntrKind::{Intx, Msi, Msix};
        for (ih, want) in [
            (
                ih(Msi, 2, 0),
                Some((Pic::Msi, 0x8000_1802, Ist::Pulse, None)),
            ),
            (
                ih(Msix, 0xff, 0),
                Some((Pic::Msix, 0x8000_18ff, Ist::Pulse, None)),
            ),
            (
                ih(Intx, 1, 11),
                Some((Pic::I8259, 11, Ist::Level, Some(11))),
            ),
            (
                ih(Intx, 1, ioapic_ih(2, 20) | 11),
                Some((Pic::Ioapic(0), 20, Ist::Level, Some(11))),
            ),
            // A pin with no line of the PC's, and an APIC that there is not.
            (
                ih(Intx, 1, ioapic_ih(2, 20) | 0xff),
                Some((Pic::Ioapic(0), 20, Ist::Level, None)),
            ),
            (ih(Intx, 1, ioapic_ih(3, 20) | 11), None),
        ] {
            assert_eq!(asked(ih), want);
        }
    }

    #[test]
    fn a_function_is_told_of_its_message_and_to_stop() {
        // Four messages on, a mask for each, 64 bits of address, all held back.
        let mc = 2 << PCI_MSI_MC_MMC_SHIFT | 2 << PCI_MSI_MC_MME_SHIFT;
        let mc = mc | PCI_MSI_MC_C64 | PCI_MSI_MC_PVMASK;
        let mut fake = FakeChipset::new();
        with_capability(&mut fake, PCI_CAP_MSI, mc).regs[(0x40 + PCI_MSI_MASK64) as usize / 4] =
            0xf;
        let pc = fake.leak();
        let tag = pc.make_tag(0, 1, 0);
        assert_eq!(messages(pc, tag), Some(4));
        assert_eq!(messages(pc, pc.make_tag(0, 2, 0)), None);
        let pa = args(pc, 1, 1, 11);
        let reg = |r| pc.reg(0, 1, 0, 0x40 + r).unwrap();
        let ih = |vec| map_msivec(&pa, vec, true).expect("a message");

        tell(pc, &ih(0), message(1, 0x64));
        assert_eq!(reg(PCI_MSI_MA), 0xfee0_1000);
        assert_eq!((reg(PCI_MSI_MAU32), reg(PCI_MSI_MD64)), (0, 0x64));
        assert_eq!(
            (reg(0) & PCI_MSI_MC_MSIE, reg(PCI_MSI_MASK64)),
            (PCI_MSI_MC_MSIE, 0xe)
        );
        // The third is made by the function: nothing but its mask is written.
        tell(pc, &ih(2), message(1, 0x66));
        assert_eq!((reg(PCI_MSI_MD64), reg(PCI_MSI_MASK64)), (0x64, 0xa));

        hush(pc, tag, 2, PciIntrKind::Msi);
        assert_eq!(
            (reg(0) & PCI_MSI_MC_MSIE, reg(PCI_MSI_MASK64)),
            (PCI_MSI_MC_MSIE, 0xe)
        );
        hush(pc, tag, 0, PciIntrKind::Msi);
        assert_eq!((reg(0) & PCI_MSI_MC_MSIE, reg(PCI_MSI_MASK64)), (0, 0xf));
        // One that is gone is told nothing.
        hush(pc, pc.make_tag(0, 2, 0), 0, PciIntrKind::Msix);
    }

    #[test]
    fn an_msix_table_is_whole_inside_a_memory_bar() {
        // Four entries, 64 bytes.
        let map = |table: u32, vec, bars: &[(usize, u64, u32, u64)]| {
            let mut fake = FakeChipset::new();
            let f = with_capability(&mut fake, PCI_CAP_MSIX, 3 << 16);
            f.regs[(0x40 + PCI_MSIX_TABLE) as usize / 4] = table;
            for &(i, size, ty, base) in bars {
                f.bar(i, size, ty, base);
            }
            map_msix(&args(fake.leak(), 1, 1, 11), vec, true).map(|ih| (ih.kind, ih.pin))
        };
        let mem = (1, 0x1000, PCI_MAPREG_TYPE_MEM, 0xfebd_1000);
        let wide = (4, 0x4000, PCI_MAPREG_MEM_TYPE_64BIT, 0x8_0000_0000);
        assert_eq!(map(1, 3, &[mem]), Some((PciIntrKind::Msix, 3)));
        assert_eq!(map(0xfc0 | 1, 0, &[mem]), Some((PciIntrKind::Msix, 0)));
        assert_eq!(map(0x3000 | 4, 0, &[wide]), Some((PciIntrKind::Msix, 0)));
        for (table, vec, bars) in [
            // A vector past the last, a table past the BAR, or partly.
            (1, 4, &[mem][..]),
            (0x1000 | 1, 0, &[mem]),
            (0xfc8 | 1, 0, &[mem]),
            // A BAR of ports, one that is not there, and none of the six.
            (0, 0, &[(0, 0x100, PCI_MAPREG_TYPE_IO, 0xc000)]),
            (2, 0, &[mem]),
            (6, 0, &[mem]),
            (7, 0, &[mem]),
        ] {
            assert_eq!(map(table, vec, bars), None, "{table:#x} {vec}");
        }
    }

    /// Whether the byte at `at` is free in `ex`.
    fn is_free(ex: &Extent, at: u64) -> bool {
        let free = ex.alloc_region(at, 1, EX_NOWAIT).is_ok();
        if free {
            ex.free(at, 1, EX_NOWAIT).unwrap();
        }
        free
    }

    #[test]
    fn a_bar_has_a_place_where_the_machine_s_map_says_nothing() {
        testutil::install();
        let _g = testutil::memory();
        let _l = EXTENT_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let region = |addr, size| BiosMemmap {
            addr,
            size,
            r#type: 1,
        };
        let map = [
            region(0, 0x9_fc00),
            region(0x10_0000, 0x7ff0_0000),
            // One that overlaps the last, an empty one, one past 4 GB, one that ends past them and
            // one that wraps.
            region(0x7fff_0000, 0x2_0000),
            region(0x9000_0000, 0),
            region(0x1_0000_0000, 0x1000),
            region(0xfffc_0000, 0x10_0000),
            region(0xff00_0000, u64::MAX),
        ];
        let ex = pcimem_ex(map.into_iter()).expect("pcimem");
        for (at, free) in [
            (0x9_fbff, false),
            (0x9_fc00, true),
            (0xa_0000, false),
            (0xf_ffff, false),
            (0x10_0000, false),
            (0x7fff_ffff, false),
            (0x8000_ffff, false),
            (0x8001_0000, true),
            (0x9000_0000, true),
            (0xfeff_ffff, true),
            (0xff00_0000, false),
            (0xffff_ffff, false),
            (0x1_0000_0000, true),
            (MEM_END - 1, true),
            (MEM_END, false),
            (u64::MAX, false),
        ] {
            assert_eq!(is_free(&ex, at), free, "{at:#x}");
        }

        let io = pciio_ex().expect("pciio");
        assert!(is_free(&io, 0) && is_free(&io, 0xffff) && !is_free(&io, 0x1_0000));
    }
}
/* </TESTS> */

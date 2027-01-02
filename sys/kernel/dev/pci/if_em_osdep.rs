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

/**************************************************************************

Copyright (c) 2001-2006, Intel Corporation
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright
    notice, this list of conditions and the following disclaimer in the
    documentation and/or other materials provided with the distribution.

 3. Neither the name of the Intel Corporation nor the names of its
    contributors may be used to endorse or promote products derived from
    this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
POSSIBILITY OF SUCH DAMAGE.

***************************************************************************/
/* </LICENSES> */

/* <CODE> */
//! The OS layer of em(4)'s shared code (`<dev/pci/if_em_osdep.h>`): the delays, the register
//! access macros over `bus_space(9)`, and `struct em_osdep`, the part of the softc that holds
//! the register mappings and the PCI attach arguments.
//!
//! Upstream: sys/dev/pci/if_em_osdep.h @ 3ce1f3f79392
//! LZ: sys/dev/pci/if_em_osdep.rs@e8249449d905
//!
//! The C macros take a register *name* and paste `E1000_` in front of it
//! (`E1000_READ_REG(hw, CTRL)`); the functions here take the full constant instead
//! (`e1000_read_reg(hw, E1000_CTRL)`), and translate it for the 82542 exactly as the macro
//! does. All of them reach the softc's [`EmOsdep`] through `hw.osdep` ([`EmHw::osdep`]).
//!
//! ## Deviations
//! - The macros are functions with lowercase names (`E1000_READ_REG` is [`e1000_read_reg`],
//!   `EM_WRITE_REG_ARRAY` is [`em_write_reg_array`], ...). `E1000_READ_REG_ARRAY_DWORD` and
//!   `E1000_WRITE_REG_ARRAY_DWORD` are the same functions as `E1000_READ_REG_ARRAY` and
//!   `E1000_WRITE_REG_ARRAY`, as in the C.
//! - `DBG` is not defined: `DEBUGFUNC` and `DEBUGOUT*` expand to nothing in the C, and the
//!   shared code's calls to them are left out of the Rust. `DEBUG` is not defined either, and
//!   `EM_KASSERT` and `MSGOUT` are used by no file: none of the three has a counterpart.
//! - A register access outside the mapped BAR, or one that is not aligned for its width,
//!   is `panic(9)` ([`Mmio::read_at`]'s check); the C reads or writes whatever the bus space
//!   maps. A flash register is reached through a flash mapping that is not there (an
//!   [`EmFlash::None`]), or an I/O register through an I/O BAR that is not, as a `panic(9)`
//!   too, where the C faults on its zeroed handle.
//!
//! ## Redesign
//! - N7.8b part A: written into the kernel beside `bsd`'s copy (which stays until em(4)'s
//!   switch), with the closed edit list of docs `BRIEF-N7.8` section 5.
//! - `struct em_osdep`'s three tag-and-handle pairs are [`EmOsdep::mem`], [`EmOsdep::io`]
//!   (`None` until an I/O BAR is mapped; a [`BusRegs`], so that the BAR is ports on a machine
//!   that has them, N10.5.4) and [`EmOsdep::flash`], an [`EmFlash`]: no flash
//!   mapping, a BAR of its own, or the ICH/PCH flash registers inside the memory BAR at an
//!   offset (LZ's `em_flashoffset`, which then also applied to a BAR of its own, always 0).
//!   `em_pa` (the whole attach arguments) is the chipset and tag the five configuration
//!   callbacks use; the sizes and bases (`em_memsize`, `em_membase`, ...) and `dev` are not
//!   kept: the C reads the first four only to unmap, which the kernel's windows never do
//!   (the registers stay mapped after a detach, as xhci(4)'s), and `dev` is
//!   [`EmOsdep::devname`], the name the shared code prints.
//! - LZ's `EmPciOps` (a table of the five functions if_em.c defines for the shared code, which
//!   the C links by name) goes: they are [`EmOsdep::pci_set_mwi`], [`EmOsdep::pci_clear_mwi`],
//!   [`EmOsdep::read_pci_cfg`], [`EmOsdep::write_pci_cfg`] and
//!   [`EmOsdep::read_pcie_cap_reg`], over the osdep's chipset and tag. Not a trait: the C
//!   calls plain functions and there is one implementation.

use hal::dev::mmio::{Mmio, MmioWord, Untyped};
use hal::dev::regs::BusRegs;

use crate::assert::kpanic;
use crate::dev::pci::if_em_hw::{
    E1000_NOT_IMPLEMENTED, EmHw, em_82543, em_translate_82542_register,
};
use crate::dev::pci::pcireg::PCI_COMMAND_STATUS_REG;
use crate::dev::pci::pcivar::{PciChipsetRef, Pcitag};
use crate::time::clock::delay;

/// `CMD_MEM_WRT_INVALIDATE`: Memory Write and Invalidate in the PCI command register
/// (`BIT_4`).
pub const CMD_MEM_WRT_INVALIDATE: u32 = 0x0010;

/// Where the ICH/PCH flash registers are (`flash_bus_space_*` and `em_flashoffset`).
pub enum EmFlash {
    /// No flash mapping: the MAC has none, or the attach did not map it.
    None,
    /// A BAR of its own: registers at `reg` bytes from its start.
    Bar(Mmio<Untyped>),
    /// Inside the memory BAR, from `offset` (the PCH SPT's `0xe000`).
    InMem {
        /// `em_flashoffset`.
        offset: usize,
    },
}

/// `struct em_osdep`: the register mappings and PCI attach arguments of one em(4) device,
/// filled by if_em.c's attach and reached by the shared code through `hw->back`.
pub struct EmOsdep {
    /// `mem_bus_space_tag` and `mem_bus_space_handle`: the register BAR's mapping.
    pub mem: Mmio<Untyped>,
    /// `io_bus_space_tag` and `io_bus_space_handle`: the I/O BAR's registers (82544 and
    /// later), the CPU's ports where the host's I/O space is those (amd64).
    pub io: Option<BusRegs<Untyped>>,
    /// `flash_bus_space_tag`, `flash_bus_space_handle` and `em_flashoffset`.
    pub flash: EmFlash,
    /// `em_pa.pa_pc`: the chipset of the device's bus.
    pub pc: PciChipsetRef,
    /// `em_pa.pa_tag`: the device's configuration space.
    pub tag: Pcitag,
    /// `DEVNAME(sc)`: the device's name, for the messages of the shared code.
    pub devname: &'static str,
}

impl EmOsdep {
    /// A register BAR and the device's chipset and tag; no I/O BAR, no flash, the name
    /// `"em"` until the attach sets the device's.
    pub fn new(mem: Mmio<Untyped>, pc: PciChipsetRef, tag: Pcitag) -> Self {
        Self {
            mem,
            io: None,
            flash: EmFlash::None,
            pc,
            tag,
            devname: "em",
        }
    }

    /// `em_pci_set_mwi(hw)` (if_em.c): sets Memory Write and Invalidate in the PCI command
    /// register, from `hw->pci_cmd_word` (`pci_cmd_word`).
    pub fn pci_set_mwi(&self, pci_cmd_word: u16) {
        self.pc.conf_write(
            self.tag,
            PCI_COMMAND_STATUS_REG,
            u32::from(pci_cmd_word) | CMD_MEM_WRT_INVALIDATE,
        );
    }

    /// `em_pci_clear_mwi(hw)` (if_em.c): clears it.
    pub fn pci_clear_mwi(&self, pci_cmd_word: u16) {
        self.pc.conf_write(
            self.tag,
            PCI_COMMAND_STATUS_REG,
            u32::from(pci_cmd_word) & !CMD_MEM_WRT_INVALIDATE,
        );
    }

    /// `em_read_pci_cfg(hw, reg, &value)` (if_em.c): the 16-bit configuration word at `reg`.
    pub fn read_pci_cfg(&self, reg: u32) -> u16 {
        let val = self.pc.conf_read(self.tag, (reg & !0x3) as i32);
        if reg & 0x2 != 0 {
            ((val >> 16) & 0xffff) as u16
        } else {
            (val & 0xffff) as u16
        }
    }

    /// `em_write_pci_cfg(hw, reg, &value)` (if_em.c): writes the 16-bit configuration word
    /// at `reg`.
    pub fn write_pci_cfg(&self, reg: u32, value: u16) {
        let mut val = self.pc.conf_read(self.tag, (reg & !0x3) as i32);
        if reg & 0x2 != 0 {
            val &= 0x0000_ffff;
            val |= u32::from(value) << 16;
        } else {
            val &= 0xffff_0000;
            val |= u32::from(value);
        }
        self.pc.conf_write(self.tag, (reg & !0x3) as i32, val);
    }

    /// `em_read_pcie_cap_reg(hw, reg, &value)` (if_em.c): "We may eventually really do this,
    /// but its unnecessary for now so we just return unsupported."
    pub fn read_pcie_cap_reg(&self, _reg: u32) -> Result<u16, i32> {
        Err(-E1000_NOT_IMPLEMENTED)
    }

    /// The ICH flash register at `reg`: the flash BAR's, or the memory BAR's at the offset.
    fn flash_read<T: MmioWord>(&self, reg: u32) -> T {
        match &self.flash {
            EmFlash::Bar(m) => m.read_at(reg as usize),
            EmFlash::InMem { offset } => self.mem.read_at(offset + reg as usize),
            EmFlash::None => kpanic(format_args!("{}: no flash mapping", self.devname)),
        }
    }

    /// Writes the ICH flash register at `reg`.
    fn flash_write<T: MmioWord>(&self, reg: u32, value: T) {
        match &self.flash {
            EmFlash::Bar(m) => m.write_at(reg as usize, value),
            EmFlash::InMem { offset } => self.mem.write_at(offset + reg as usize, value),
            EmFlash::None => kpanic(format_args!("{}: no flash mapping", self.devname)),
        }
    }

    /// The I/O BAR, which `em_io_read` and `em_io_write` need.
    fn io(&self) -> &BusRegs<Untyped> {
        match &self.io {
            Some(io) => io,
            None => kpanic(format_args!("{}: no I/O mapping", self.devname)),
        }
    }
}

/// `usec_delay(x)`: busy-waits `x` microseconds.
pub fn usec_delay(x: u32) {
    delay(x);
}

/// `msec_delay(x)`: busy-waits `x` milliseconds.
pub fn msec_delay(x: u32) {
    delay(1000 * x);
}

/// `msec_delay_irq(x)`: busy-waits `x` milliseconds ("Should we be paranoid about delaying
/// in interrupt context?").
pub fn msec_delay_irq(x: u32) {
    delay(1000 * x);
}

/// `E1000_WRITE_FLUSH(hw)`: flushes posted writes by reading `STATUS`.
pub fn e1000_write_flush(hw: &EmHw) {
    let _ = e1000_read_reg(hw, crate::dev::pci::if_em_hw::E1000_STATUS);
}

/// `E1000_READ_OFFSET(hw, offset)`: reads from an absolute offset in the adapter's memory
/// space.
pub fn e1000_read_offset(hw: &EmHw, offset: u32) -> u32 {
    hw.osdep().mem.read_at(offset as usize)
}

/// `E1000_WRITE_OFFSET(hw, offset, value)`: writes to an absolute offset in the adapter's
/// memory space.
pub fn e1000_write_offset(hw: &EmHw, offset: u32, value: u32) {
    hw.osdep().mem.write_at(offset as usize, value);
}

/// `E1000_REG_TR(hw, reg)`: converts a register's offset to its offset in the adapter's
/// memory space (the 82542 places some registers elsewhere).
pub fn e1000_reg_tr(hw: &EmHw, reg: u32) -> u32 {
    if hw.mac_type >= em_82543 {
        reg
    } else {
        em_translate_82542_register(reg)
    }
}

/// `E1000_READ_REG(hw, reg)`: reads register `reg` (an `E1000_*` offset).
pub fn e1000_read_reg(hw: &EmHw, reg: u32) -> u32 {
    hw.osdep().mem.read_at(e1000_reg_tr(hw, reg) as usize)
}

/// `E1000_WRITE_REG(hw, reg, value)`: writes register `reg` (an `E1000_*` offset).
pub fn e1000_write_reg(hw: &EmHw, reg: u32, value: u32) {
    hw.osdep()
        .mem
        .write_at(e1000_reg_tr(hw, reg) as usize, value);
}

/// `EM_READ_REG(hw, reg)`: reads the register at offset `reg`, untranslated.
pub fn em_read_reg(hw: &EmHw, reg: u32) -> u32 {
    hw.osdep().mem.read_at(reg as usize)
}

/// `EM_WRITE_REG(hw, reg, value)`: writes the register at offset `reg`, untranslated.
pub fn em_write_reg(hw: &EmHw, reg: u32, value: u32) {
    hw.osdep().mem.write_at(reg as usize, value);
}

/// `EM_READ_REG_ARRAY(hw, reg, index)`: reads the 32-bit element `index` of the register
/// array at `reg`, untranslated.
pub fn em_read_reg_array(hw: &EmHw, reg: u32, index: u32) -> u32 {
    hw.osdep().mem.read_at((reg + (index << 2)) as usize)
}

/// `EM_WRITE_REG_ARRAY(hw, reg, index, value)`: writes the 32-bit element `index` of the
/// register array at `reg`, untranslated.
pub fn em_write_reg_array(hw: &EmHw, reg: u32, index: u32, value: u32) {
    hw.osdep()
        .mem
        .write_at((reg + (index << 2)) as usize, value);
}

/// `E1000_READ_REG_ARRAY(hw, reg, index)` (and `E1000_READ_REG_ARRAY_DWORD`): reads the
/// 32-bit element `index` of the register array `reg`.
pub fn e1000_read_reg_array(hw: &EmHw, reg: u32, index: u32) -> u32 {
    hw.osdep()
        .mem
        .read_at((e1000_reg_tr(hw, reg) + (index << 2)) as usize)
}

/// `E1000_WRITE_REG_ARRAY(hw, reg, index, value)` (and `E1000_WRITE_REG_ARRAY_DWORD`):
/// writes the 32-bit element `index` of the register array `reg`.
pub fn e1000_write_reg_array(hw: &EmHw, reg: u32, index: u32, value: u32) {
    hw.osdep()
        .mem
        .write_at((e1000_reg_tr(hw, reg) + (index << 2)) as usize, value);
}

/// `E1000_WRITE_REG_ARRAY_BYTE(hw, reg, index, value)`: writes byte `index` of the register
/// array `reg`.
pub fn e1000_write_reg_array_byte(hw: &EmHw, reg: u32, index: u32, value: u8) {
    hw.osdep()
        .mem
        .write_at((e1000_reg_tr(hw, reg) + index) as usize, value);
}

/// `E1000_WRITE_REG_ARRAY_WORD(hw, reg, index, value)`: writes 16-bit element `index` of the
/// register array `reg`.
pub fn e1000_write_reg_array_word(hw: &EmHw, reg: u32, index: u32, value: u16) {
    hw.osdep()
        .mem
        .write_at((e1000_reg_tr(hw, reg) + (index << 1)) as usize, value);
}

/// `E1000_READ_ICH_FLASH_REG(hw, reg)`: reads a 32-bit ICH flash register.
pub fn e1000_read_ich_flash_reg(hw: &EmHw, reg: u32) -> u32 {
    hw.osdep().flash_read(reg)
}

/// `E1000_READ_ICH_FLASH_REG16(hw, reg)`: reads a 16-bit ICH flash register.
pub fn e1000_read_ich_flash_reg16(hw: &EmHw, reg: u32) -> u16 {
    hw.osdep().flash_read(reg)
}

/// `E1000_READ_ICH_FLASH_REG32(hw, reg)`: reads a 32-bit ICH flash register.
pub fn e1000_read_ich_flash_reg32(hw: &EmHw, reg: u32) -> u32 {
    hw.osdep().flash_read(reg)
}

/// `E1000_WRITE_ICH_FLASH_REG8(hw, reg, value)`: writes an 8-bit ICH flash register.
pub fn e1000_write_ich_flash_reg8(hw: &EmHw, reg: u32, value: u8) {
    hw.osdep().flash_write(reg, value);
}

/// `E1000_WRITE_ICH_FLASH_REG16(hw, reg, value)`: writes a 16-bit ICH flash register.
pub fn e1000_write_ich_flash_reg16(hw: &EmHw, reg: u32, value: u16) {
    hw.osdep().flash_write(reg, value);
}

/// `E1000_WRITE_ICH_FLASH_REG32(hw, reg, value)`: writes a 32-bit ICH flash register.
pub fn e1000_write_ich_flash_reg32(hw: &EmHw, reg: u32, value: u32) {
    hw.osdep().flash_write(reg, value);
}

/// `em_io_read(hw, port)`: reads a 32-bit word of the I/O BAR.
pub fn em_io_read(hw: &EmHw, port: u64) -> u32 {
    hw.osdep().io().read_at(port as usize)
}

/// `em_io_write(hw, port, value)`: writes a 32-bit word of the I/O BAR.
pub fn em_io_write(hw: &EmHw, port: u64, value: u32) {
    hw.osdep().io().write_at(port as usize, value);
}
/* </CODE> */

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
 * Copyright (c) 2009 Dariusz Swiderski <sfires@sfires.net>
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
//! em(4) on the EP80579 (Tolapai) SoC (`<dev/pci/if_em_soc.h>` and `if_em_soc.c`): finding
//! the GCU (the unit that owns the MDIO bus of the SoC's MACs) and the PHY register access
//! through it.
//!
//! Upstream: sys/dev/pci/if_em_soc.h @ 3ce1f3f79392, sys/dev/pci/if_em_soc.c @ 3ce1f3f79392
//! LZ: sys/dev/pci/if_em_soc.rs@e8249449d905
//!
//! The header's prototypes and constants and the file's functions share this module. gcu(4)
//! is configured only by i386 GENERIC: on amd64 and arm64 `NGCU` is 0, so
//! [`em_lookup_gcu`] finds none, `hw.gcu` stays `None`, and the MDIO functions return at
//! once, as the C does with a NULL `hw->gcu`.
//!
//! ## Deviations
//! - `em_lookup_gcu` returns `Option<&'static GcuSoftc>` (the C's `void *`); it is the
//!   `NGCU == 0` branch, the only one this kernel configures.
//! - `DEVNAME(sc)` (the em softc's name, reached through `osdep->dev`) is the osdep's
//!   `devname`, the same device's name; `"em"` until the attach sets it.
//! - The command-and-poll sequence both MDIO functions write out is `gcu_mdio_command`.
//! - The `struct device *self` arguments of `em_lookup_gcu` and `em_attach_miibus` are
//!   `&DevRef`; neither function reads it.
//!
//! ## Redesign
//! - N7.8b part A: written into the kernel beside `bsd`'s copy (which stays until em(4)'s
//!   switch). The GCU is reached as a reference and its registers through its `Mmio`; the
//!   MDIO lock is a `Mutexed<()>` held for the command and the poll, and for the status
//!   read, as `mtx_enter`/`mtx_leave` bracket them in the C.

use crate::base::prf::printf;
use crate::dev::device::DevRef;
use crate::dev::pci::gcu_reg::{
    MDIO_COMMAND_GO_MASK, MDIO_COMMAND_GO_OFFSET, MDIO_COMMAND_OPER_MASK,
    MDIO_COMMAND_PHY_ADDR_OFFSET, MDIO_COMMAND_PHY_REG_OFFSET, MDIO_COMMAND_REG,
    MDIO_STATUS_READ_DATA_MASK, MDIO_STATUS_REG, MDIO_STATUS_STATUS_MASK,
};
use crate::dev::pci::gcu_var::GcuSoftc;
use crate::dev::pci::if_em_hw::EmHw;
use crate::time::clock::delay;

/// `GCU_MAX_ATTEMPTS`: polls of the MDIO command register before giving up.
pub const GCU_MAX_ATTEMPTS: i32 = 64;
/// `GCU_CMD_DELAY`: microseconds between two polls.
pub const GCU_CMD_DELAY: u32 = 50;
/// `RTL8211_E_PHY_ID`: the PHY id of the Realtek RTL8211 on EP80579 boards.
pub const RTL8211_E_PHY_ID: u32 = 0x001CC912;

/// `em_lookup_gcu`: the GCU softc (unit 0), when gcu(4) is configured; it is not
/// (`NGCU == 0`), so there is none.
pub fn em_lookup_gcu(_self: &DevRef) -> Option<&'static GcuSoftc> {
    None
}

/// `em_attach_miibus`: nothing to attach; 0.
pub fn em_attach_miibus(_self: &DevRef) -> i32 {
    0
}

/// Starts an MDIO command and polls until the GCU clears its GO bit; true if it did within
/// `GCU_MAX_ATTEMPTS` polls.
fn gcu_mdio_command(gcu: &GcuSoftc, command: u32) -> bool {
    let mut done = false;
    let mut i = 0;

    let _mdio = gcu.mdio_mtx.lock();
    gcu.regs.write_at::<u32>(MDIO_COMMAND_REG, command);

    while !done && {
        let at = i;
        i += 1;
        at < GCU_MAX_ATTEMPTS
    } {
        delay(GCU_CMD_DELAY);
        let data = gcu.regs.read_at::<u32>(MDIO_COMMAND_REG);
        done = (data & MDIO_COMMAND_GO_MASK) >> MDIO_COMMAND_GO_OFFSET == 0;
    }

    i < GCU_MAX_ATTEMPTS
}

/// `gcu_miibus_readreg`: reads PHY register `reg` of PHY `phy` through the GCU; 0 when there
/// is no GCU or the read fails (a message says which).
pub fn gcu_miibus_readreg(hw: &EmHw, phy: i32, reg: i32) -> i32 {
    let Some(gcu) = hw.gcu else {
        return 0;
    };

    // Format the data to be written to MDIO_COMMAND_REG.
    let mut data: u32 = 0;
    data |= (reg as u32) << MDIO_COMMAND_PHY_REG_OFFSET;
    data |= (phy as u32) << MDIO_COMMAND_PHY_ADDR_OFFSET;
    data |= MDIO_COMMAND_GO_MASK;

    if !gcu_mdio_command(gcu, data) {
        printf(format_args!(
            "{}: phy read timeout: phy {}, reg {}\n",
            hw.osdep().devname,
            phy,
            reg
        ));
        return 0;
    }

    let data = {
        let _mdio = gcu.mdio_mtx.lock();
        gcu.regs.read_at::<u32>(MDIO_STATUS_REG)
    };

    if data & MDIO_STATUS_STATUS_MASK != 0 {
        printf(format_args!(
            "{}: unable to read phy {} reg {}\n",
            hw.osdep().devname,
            phy,
            reg
        ));
        return 0;
    }
    i32::from((data & MDIO_STATUS_READ_DATA_MASK) as u16)
}

/// `gcu_miibus_writereg`: writes `val` to PHY register `reg` of PHY `phy` through the GCU
/// (nothing when there is no GCU; a timeout is reported).
pub fn gcu_miibus_writereg(hw: &EmHw, phy: i32, reg: i32, val: i32) {
    let Some(gcu) = hw.gcu else {
        return;
    };

    // Format the data to be written to the MDIO_COMMAND_REG.
    let mut data = val as u32;
    data |= (reg as u32) << MDIO_COMMAND_PHY_REG_OFFSET;
    data |= (phy as u32) << MDIO_COMMAND_PHY_ADDR_OFFSET;
    data |= MDIO_COMMAND_OPER_MASK | MDIO_COMMAND_GO_MASK;

    if !gcu_mdio_command(gcu, data) {
        printf(format_args!(
            "{}: phy read timeout: phy {}, reg {}\n",
            hw.osdep().devname,
            phy,
            reg
        ));
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The GCU's registers are a page of host memory mapped with `km::map_device`: a register
    // reads back what was written, so the GO bit the MDIO command sets never clears and the
    // poll runs out, which is the timeout path the C has.

    use std::boxed::Box;

    use hal::dev::mmio::{DevCache, Mmio, Untyped};
    use hal::mem::malloc::{M_WAITOK, MArc};
    use sysdefs::base::types::Paddr;

    use super::*;
    use crate::dev::device::M_DEVBUF;
    use crate::dev::pci::gcu_reg::MDIO_COMMAND_PHY_REG_MAX;
    use crate::dev::pci::if_em_osdep::EmOsdep;
    use crate::dev::pci::pcivar::{FakeChipset, PciChipsetRef};
    use crate::testutil;

    const PAGE: usize = 4096;

    fn page() -> Mmio<Untyped> {
        #[repr(C, align(4096))]
        struct DevPage([u8; PAGE]);
        let p = Box::into_raw(Box::new(DevPage([0; PAGE])));
        crate::vm::km::map_device(Paddr::new(p.expose_provenance()), PAGE, DevCache::Device)
            .expect("map the fixture's page")
    }

    /// An `EmHw` with its registers and a leaked GCU over host pages.
    fn hw_with_gcu() -> (EmHw, &'static GcuSoftc) {
        let mut fake = FakeChipset::new();
        fake.add(0, 3, 0, 0x100e_8086, 0x0200_0000);
        let pc: PciChipsetRef = fake.leak();
        let tag = pc.make_tag(0, 3, 0);
        let mut hw = EmHw::new();
        hw.osdep =
            Some(MArc::new(M_DEVBUF, M_WAITOK, EmOsdep::new(page(), pc, tag)).expect("osdep"));
        let gcu: &'static GcuSoftc =
            Box::leak(Box::new(GcuSoftc::new(0xfe00_0000, PAGE as u64, page())));
        hw.gcu = Some(gcu);
        (hw, gcu)
    }

    #[test]
    fn no_gcu_reads_zero_and_writes_nothing() {
        // NGCU is 0 here: the C's NULL `hw->gcu`.
        let hw = EmHw::new();
        assert!(hw.gcu.is_none());
        assert_eq!(gcu_miibus_readreg(&hw, 1, 2), 0);
        gcu_miibus_writereg(&hw, 1, 2, 0x1234);
    }

    #[test]
    fn a_read_formats_the_command_and_times_out_when_go_stays_set() {
        let _g = testutil::pages_install(4 << 20);
        testutil::kernel_maps_install();
        let (hw, gcu) = hw_with_gcu();
        assert_eq!(gcu_miibus_readreg(&hw, 1, 17), 0);
        let cmd = gcu.regs.read_at::<u32>(MDIO_COMMAND_REG);
        assert_eq!(
            cmd,
            MDIO_COMMAND_GO_MASK
                | (17 << MDIO_COMMAND_PHY_REG_OFFSET)
                | (1 << MDIO_COMMAND_PHY_ADDR_OFFSET)
        );
        assert!(17 <= MDIO_COMMAND_PHY_REG_MAX);
    }

    #[test]
    fn a_write_sets_the_operation_bit_and_the_data() {
        let _g = testutil::pages_install(4 << 20);
        testutil::kernel_maps_install();
        let (hw, gcu) = hw_with_gcu();
        gcu_miibus_writereg(&hw, 0, 9, 0xbeef);
        let cmd = gcu.regs.read_at::<u32>(MDIO_COMMAND_REG);
        assert_eq!(
            cmd,
            0xbeef
                | MDIO_COMMAND_OPER_MASK
                | MDIO_COMMAND_GO_MASK
                | (9 << MDIO_COMMAND_PHY_REG_OFFSET)
        );
    }

    #[test]
    fn the_poll_ends_when_go_clears() {
        // `gcu_mdio_command` is the command and the poll: done when GO is clear. The data is
        // then the status register's low half.
        let _g = testutil::pages_install(4 << 20);
        testutil::kernel_maps_install();
        let (_hw, gcu) = hw_with_gcu();
        gcu.regs.write_at::<u32>(MDIO_COMMAND_REG, 0);
        assert!(gcu_mdio_command(gcu, 0));
        assert!(!gcu_mdio_command(gcu, MDIO_COMMAND_GO_MASK));
        gcu.regs
            .write_at::<u32>(MDIO_STATUS_REG, MDIO_STATUS_STATUS_MASK | 0x1234);
        assert_eq!(
            gcu.regs.read_at::<u32>(MDIO_STATUS_REG) & MDIO_STATUS_READ_DATA_MASK,
            0x1234
        );
    }

    #[test]
    fn the_constants_are_the_c_s() {
        assert_eq!(RTL8211_E_PHY_ID, 0x001C_C912);
        assert_eq!((GCU_MAX_ATTEMPTS, GCU_CMD_DELAY), (64, 50));
    }
}
/* </TESTS> */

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
 * Copyright (c) 1997 Manuel Bouyer.  All rights reserved.
 *
 * Modification to match BSD/OS 3.0 MII interface by Jason R. Thorpe,
 * Numerical Aerospace Simulation Facility, NASA Ames Research Center.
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

/*-
 * Copyright (c) 1998, 2000 The NetBSD Foundation, Inc.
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
/* </LICENSES> */

/* <CODE> */
//! `<dev/mii/mii.h>` and `dev/mii/mii.c`: the registers common to all PHYs, and the MII bus
//! layer, which glues MII-capable network interface drivers to shareable PHY drivers. This
//! exports an interface compatible with BSD/OS 3.0's, plus some NetBSD extensions.
//!
//! Upstream: sys/dev/mii/mii.h @ 3ce1f3f79392, sys/dev/mii/mii.c @ 3ce1f3f79392
//! LZ: sys/dev/mii/mii.rs@e8249449d905
//!
//! `mii_attach` probes the PHY addresses with the driver's `mii_readreg` and attaches what
//! answers through `config_found_sm` on the `mii` attribute, whose locator is `phy`
//! (`conf/files`: `define mii {[phy = -1]}`); each ioconf lists the PHY drivers at `mii?`.
//!
//! ## Deviations
//! - The registers and their bits are `i32` (the C's `int`, what `PHY_READ` returns).
//!   `BMCR_SPEED(x)` and `BMSR_MEDIA_TO_ANAR(x)` are `const fn`s with lower-case names.
//! - `mii_mediachg` returns `Result<(), Errno>`; `mii_pollstat` and `mii_tick` return the
//!   two words the PHYs left, read under the same lock (the C's parent reads them back from
//!   `mii_data` under its one `splnet`, re(4)'s `re_tick`; [`MiiData::words`] still does,
//!   with a lock pair of its own).
//! - `mii_detach` tests `offloc` against `MII_OFFSET_ANY` where the C tests it against
//!   `MII_PHY_ANY` (mii.c:157; both are -1, so nothing changes; docs/OPENBSD_BUGS.md row
//!   1208).
//! - An address outside 0..31, which the MII frame's 5-bit PHY address cannot carry, holds no
//!   PHY: `mii_attach` given one as `phyloc` configures nothing (the C reads the register of
//!   whatever address the driver's `mii_readreg` makes of it).
//! - A driver at `mii` whose attach files no PHY state ([`mii_phy_attach`]) is `panic(9)`
//!   when `mii_attach` links it (the C casts its softc to a `struct mii_softc`).
//!
//! ## Redesign
//! - LZ's walks of an intrusive list of softcs (each cast from its device, `unsafe` per
//!   step) -> the instance's guard held over the walk ([`mii_walk`], miivar.rs), the PHYs
//!   addressed by their MII address; one lock pair per call where the C raises `splnet`
//!   once (`mii_tick` runs from the driver's tick at `IPL_SOFTCLOCK`, `mii_mediachg` from
//!   its ioctl and its init, both under the kernel lock in the C).
//! - `mii_attach` reads the registers without the lock and calls `config_found_sm` without
//!   it (the child's attach takes it to file its state); it links the child after, as the C
//!   does, at the head, with its offset and the instance count up.
//! - `mii_detach` takes the matching PHYs off the list under the lock and detaches them
//!   after it (their detach takes the lock), in the list's order; the C detaches each as it
//!   unlinks it, under the kernel lock, which no other path can interleave either.
//! - `mii_print` and `mii_submatch` take the bus's typed arguments (`Aux::Typed`), not a
//!   `void *`; `mii_submatch` calls the row's driver's probe ([`crate::dev::device::Match`]).

use sysdefs::base::errno::Errno;
use sysdefs::net::if_media::IFM_NONE;

use crate::assert::kpanic;
use crate::base::prf::{Str, printf};
use crate::dev::autoconf::{config_detach, config_found_sm};
use crate::dev::device::{Aux, DETACH_FORCE, DevRef, Match, UNCONF};
use crate::dev::mii::miivar::{
    MII_DOWN, MII_MEDIACHG, MII_OFFSET_ANY, MII_PHY_ANY, MII_POLLSTAT, MII_TICK, MIIF_INHERIT_MASK,
    MIIF_INITDONE, MiiAttachArgs, MiiData, MiiWords, mii_entry_link, mii_model, mii_oui,
    mii_phy_present, mii_rev, mii_unlink_matching, mii_walk,
};

/// `MII_NPHY`: max # of PHYs per MII.
pub const MII_NPHY: i32 = 32;

/// `MII_COMMAND_START`.
pub const MII_COMMAND_START: i32 = 0x01;
/// `MII_COMMAND_READ`.
pub const MII_COMMAND_READ: i32 = 0x02;
/// `MII_COMMAND_WRITE`.
pub const MII_COMMAND_WRITE: i32 = 0x01;
/// `MII_COMMAND_ACK`.
pub const MII_COMMAND_ACK: i32 = 0x02;

/// `MII_BMCR`: Basic mode control register (rw).
pub const MII_BMCR: i32 = 0x00;
/// `BMCR_RESET`: reset.
pub const BMCR_RESET: i32 = 0x8000;
/// `BMCR_LOOP`: loopback.
pub const BMCR_LOOP: i32 = 0x4000;
/// `BMCR_SPEED0`: speed selection (LSB).
pub const BMCR_SPEED0: i32 = 0x2000;
/// `BMCR_AUTOEN`: autonegotiation enable.
pub const BMCR_AUTOEN: i32 = 0x1000;
/// `BMCR_PDOWN`: power down.
pub const BMCR_PDOWN: i32 = 0x0800;
/// `BMCR_ISO`: isolate.
pub const BMCR_ISO: i32 = 0x0400;
/// `BMCR_STARTNEG`: restart autonegotiation.
pub const BMCR_STARTNEG: i32 = 0x0200;
/// `BMCR_FDX`: Set duplex mode.
pub const BMCR_FDX: i32 = 0x0100;
/// `BMCR_CTEST`: collision test.
pub const BMCR_CTEST: i32 = 0x0080;
/// `BMCR_SPEED1`: speed selection (MSB).
pub const BMCR_SPEED1: i32 = 0x0040;

/// `BMCR_S10`: 10 Mb/s.
pub const BMCR_S10: i32 = 0x0000;
/// `BMCR_S100`: 100 Mb/s.
pub const BMCR_S100: i32 = BMCR_SPEED0;
/// `BMCR_S1000`: 1000 Mb/s.
pub const BMCR_S1000: i32 = BMCR_SPEED1;

/// `MII_BMSR`: Basic mode status register (ro).
pub const MII_BMSR: i32 = 0x01;
/// `BMSR_100T4`: 100 base T4 capable.
pub const BMSR_100T4: i32 = 0x8000;
/// `BMSR_100TXFDX`: 100 base Tx full duplex capable.
pub const BMSR_100TXFDX: i32 = 0x4000;
/// `BMSR_100TXHDX`: 100 base Tx half duplex capable.
pub const BMSR_100TXHDX: i32 = 0x2000;
/// `BMSR_10TFDX`: 10 base T full duplex capable.
pub const BMSR_10TFDX: i32 = 0x1000;
/// `BMSR_10THDX`: 10 base T half duplex capable.
pub const BMSR_10THDX: i32 = 0x0800;
/// `BMSR_MFPS`: MII Frame Preamble Suppression.
pub const BMSR_MFPS: i32 = 0x0040;
/// `BMSR_100T2FDX`: 100 base T2 full duplex capable.
pub const BMSR_100T2FDX: i32 = 0x0400;
/// `BMSR_100T2HDX`: 100 base T2 half duplex capable.
pub const BMSR_100T2HDX: i32 = 0x0200;
/// `BMSR_EXTSTAT`: Extended status in register 15.
pub const BMSR_EXTSTAT: i32 = 0x0100;
/// `BMSR_ACOMP`: Autonegotiation complete.
pub const BMSR_ACOMP: i32 = 0x0020;
/// `BMSR_RFAULT`: Link partner fault.
pub const BMSR_RFAULT: i32 = 0x0010;
/// `BMSR_ANEG`: Autonegotiation capable.
pub const BMSR_ANEG: i32 = 0x0008;
/// `BMSR_LINK`: Link status.
pub const BMSR_LINK: i32 = 0x0004;
/// `BMSR_JABBER`: Jabber detected.
pub const BMSR_JABBER: i32 = 0x0002;
/// `BMSR_EXTCAP`: Extended capability.
pub const BMSR_EXTCAP: i32 = 0x0001;

/// `BMSR_MEDIAMASK`.
pub const BMSR_MEDIAMASK: i32 = BMSR_100T4
    | BMSR_100TXFDX
    | BMSR_100TXHDX
    | BMSR_10TFDX
    | BMSR_10THDX
    | BMSR_100T2FDX
    | BMSR_100T2HDX;

/// `MII_PHYIDR1`: ID register 1 (ro).
pub const MII_PHYIDR1: i32 = 0x02;

/// `MII_PHYIDR2`: ID register 2 (ro).
pub const MII_PHYIDR2: i32 = 0x03;
/// `IDR2_OUILSB`: OUI LSB.
pub const IDR2_OUILSB: i32 = 0xfc00;
/// `IDR2_MODEL`: vendor model.
pub const IDR2_MODEL: i32 = 0x03f0;
/// `IDR2_REV`: vendor revision.
pub const IDR2_REV: i32 = 0x000f;

/// `MII_ANAR`: Autonegotiation advertisement (rw).
pub const MII_ANAR: i32 = 0x04;
// section 28.2.4.1 and 37.2.6.1
/// `ANAR_NP`: Next page (ro).
pub const ANAR_NP: i32 = 0x8000;
/// `ANAR_ACK`: link partner abilities acknowledged (ro).
pub const ANAR_ACK: i32 = 0x4000;
/// `ANAR_RF`: remote fault (ro).
pub const ANAR_RF: i32 = 0x2000;
/// `ANAR_FC`: local device supports PAUSE.
pub const ANAR_FC: i32 = 0x0400;
/// `ANAR_T4`: local device supports 100bT4.
pub const ANAR_T4: i32 = 0x0200;
/// `ANAR_TX_FD`: local device supports 100bTx FD.
pub const ANAR_TX_FD: i32 = 0x0100;
/// `ANAR_TX`: local device supports 100bTx.
pub const ANAR_TX: i32 = 0x0080;
/// `ANAR_10_FD`: local device supports 10bT FD.
pub const ANAR_10_FD: i32 = 0x0040;
/// `ANAR_10`: local device supports 10bT.
pub const ANAR_10: i32 = 0x0020;
/// `ANAR_CSMA`: protocol selector CSMA/CD.
pub const ANAR_CSMA: i32 = 0x0001;
/// `ANAR_PAUSE_NONE`.
pub const ANAR_PAUSE_NONE: i32 = 0 << 10;
/// `ANAR_PAUSE_SYM`.
pub const ANAR_PAUSE_SYM: i32 = 1 << 10;
/// `ANAR_PAUSE_ASYM`.
pub const ANAR_PAUSE_ASYM: i32 = 2 << 10;
/// `ANAR_PAUSE_TOWARDS`.
pub const ANAR_PAUSE_TOWARDS: i32 = 3 << 10;

/// `ANAR_X_FD`: local device supports 1000BASE-X FD.
pub const ANAR_X_FD: i32 = 0x0020;
/// `ANAR_X_HD`: local device supports 1000BASE-X HD.
pub const ANAR_X_HD: i32 = 0x0040;
/// `ANAR_X_PAUSE_NONE`.
pub const ANAR_X_PAUSE_NONE: i32 = 0 << 7;
/// `ANAR_X_PAUSE_SYM`.
pub const ANAR_X_PAUSE_SYM: i32 = 1 << 7;
/// `ANAR_X_PAUSE_ASYM`.
pub const ANAR_X_PAUSE_ASYM: i32 = 2 << 7;
/// `ANAR_X_PAUSE_TOWARDS`.
pub const ANAR_X_PAUSE_TOWARDS: i32 = 3 << 7;

/// `MII_ANLPAR`: Autonegotiation lnk partner abilities (rw).
pub const MII_ANLPAR: i32 = 0x05;
// section 28.2.4.1 and 37.2.6.1
/// `ANLPAR_NP`: Next page (ro).
pub const ANLPAR_NP: i32 = 0x8000;
/// `ANLPAR_ACK`: link partner accepted ACK (ro).
pub const ANLPAR_ACK: i32 = 0x4000;
/// `ANLPAR_RF`: remote fault (ro).
pub const ANLPAR_RF: i32 = 0x2000;
/// `ANLPAR_FC`: link partner supports PAUSE.
pub const ANLPAR_FC: i32 = 0x0400;
/// `ANLPAR_T4`: link partner supports 100bT4.
pub const ANLPAR_T4: i32 = 0x0200;
/// `ANLPAR_TX_FD`: link partner supports 100bTx FD.
pub const ANLPAR_TX_FD: i32 = 0x0100;
/// `ANLPAR_TX`: link partner supports 100bTx.
pub const ANLPAR_TX: i32 = 0x0080;
/// `ANLPAR_10_FD`: link partner supports 10bT FD.
pub const ANLPAR_10_FD: i32 = 0x0040;
/// `ANLPAR_10`: link partner supports 10bT.
pub const ANLPAR_10: i32 = 0x0020;
/// `ANLPAR_CSMA`: protocol selector CSMA/CD.
pub const ANLPAR_CSMA: i32 = 0x0001;
/// `ANLPAR_PAUSE_MASK`.
pub const ANLPAR_PAUSE_MASK: i32 = 3 << 10;
/// `ANLPAR_PAUSE_NONE`.
pub const ANLPAR_PAUSE_NONE: i32 = 0 << 10;
/// `ANLPAR_PAUSE_SYM`.
pub const ANLPAR_PAUSE_SYM: i32 = 1 << 10;
/// `ANLPAR_PAUSE_ASYM`.
pub const ANLPAR_PAUSE_ASYM: i32 = 2 << 10;
/// `ANLPAR_PAUSE_TOWARDS`.
pub const ANLPAR_PAUSE_TOWARDS: i32 = 3 << 10;

/// `ANLPAR_X_FD`: local device supports 1000BASE-X FD.
pub const ANLPAR_X_FD: i32 = 0x0020;
/// `ANLPAR_X_HD`: local device supports 1000BASE-X HD.
pub const ANLPAR_X_HD: i32 = 0x0040;
/// `ANLPAR_X_PAUSE_MASK`.
pub const ANLPAR_X_PAUSE_MASK: i32 = 3 << 7;
/// `ANLPAR_X_PAUSE_NONE`.
pub const ANLPAR_X_PAUSE_NONE: i32 = 0 << 7;
/// `ANLPAR_X_PAUSE_SYM`.
pub const ANLPAR_X_PAUSE_SYM: i32 = 1 << 7;
/// `ANLPAR_X_PAUSE_ASYM`.
pub const ANLPAR_X_PAUSE_ASYM: i32 = 2 << 7;
/// `ANLPAR_X_PAUSE_TOWARDS`.
pub const ANLPAR_X_PAUSE_TOWARDS: i32 = 3 << 7;

/// `MII_ANER`: Autonegotiation expansion (ro).
pub const MII_ANER: i32 = 0x06;
// section 28.2.4.1 and 37.2.6.1
/// `ANER_MLF`: multiple link detection fault.
pub const ANER_MLF: i32 = 0x0010;
/// `ANER_LPNP`: link parter next page-able.
pub const ANER_LPNP: i32 = 0x0008;
/// `ANER_NP`: next page-able.
pub const ANER_NP: i32 = 0x0004;
/// `ANER_PAGE_RX`: Page received.
pub const ANER_PAGE_RX: i32 = 0x0002;
/// `ANER_LPAN`: link parter autoneg-able.
pub const ANER_LPAN: i32 = 0x0001;

/// `MII_ANNP`: Autonegotiation next page.
pub const MII_ANNP: i32 = 0x07;
// section 28.2.4.1 and 37.2.6.1

/// `MII_ANLPRNP`: Autonegotiation link partner rx next page.
pub const MII_ANLPRNP: i32 = 0x08;
// section 32.5.1 and 37.2.6.1

// This is also the 1000baseT control register
/// `MII_100T2CR`: 100base-T2 control register.
pub const MII_100T2CR: i32 = 0x09;
/// `GTCR_TEST_MASK`: see 802.3ab ss. 40.6.1.1.2.
pub const GTCR_TEST_MASK: i32 = 0xe000;
/// `GTCR_MAN_MS`: enable manual master/slave control.
pub const GTCR_MAN_MS: i32 = 0x1000;
/// `GTCR_ADV_MS`: 1 = adv. master, 0 = adv. slave.
pub const GTCR_ADV_MS: i32 = 0x0800;
/// `GTCR_PORT_TYPE`: 1 = DCE, 0 = DTE (NIC).
pub const GTCR_PORT_TYPE: i32 = 0x0400;
/// `GTCR_ADV_1000TFDX`: adv. 1000baseT FDX.
pub const GTCR_ADV_1000TFDX: i32 = 0x0200;
/// `GTCR_ADV_1000THDX`: adv. 1000baseT HDX.
pub const GTCR_ADV_1000THDX: i32 = 0x0100;

// This is also the 1000baseT status register
/// `MII_100T2SR`: 100base-T2 status register.
pub const MII_100T2SR: i32 = 0x0a;
/// `GTSR_MAN_MS_FLT`: master/slave config fault.
pub const GTSR_MAN_MS_FLT: i32 = 0x8000;
/// `GTSR_MS_RES`: result: 1 = master, 0 = slave.
pub const GTSR_MS_RES: i32 = 0x4000;
/// `GTSR_LRS`: local rx status, 1 = ok.
pub const GTSR_LRS: i32 = 0x2000;
/// `GTSR_RRS`: remove rx status, 1 = ok.
pub const GTSR_RRS: i32 = 0x1000;
/// `GTSR_LP_1000TFDX`: link partner 1000baseT FDX capable.
pub const GTSR_LP_1000TFDX: i32 = 0x0800;
/// `GTSR_LP_1000THDX`: link partner 1000baseT HDX capable.
pub const GTSR_LP_1000THDX: i32 = 0x0400;
/// `GTSR_LP_ASM_DIR`: link partner asym. pause dir. capable.
pub const GTSR_LP_ASM_DIR: i32 = 0x0200;
/// `GTSR_IDLE_ERR`: IDLE error count.
pub const GTSR_IDLE_ERR: i32 = 0x00ff;

/// `MII_PSECR`: PSE control register.
pub const MII_PSECR: i32 = 0x0b;
/// `PSECR_PACTLMASK`: pair control mask.
pub const PSECR_PACTLMASK: i32 = 0x000c;
/// `PSECR_PSEENMASK`: PSE enable mask.
pub const PSECR_PSEENMASK: i32 = 0x0003;
/// `PSECR_PINOUTB`: PSE pinout Alternative B.
pub const PSECR_PINOUTB: i32 = 0x0008;
/// `PSECR_PINOUTA`: PSE pinout Alternative A.
pub const PSECR_PINOUTA: i32 = 0x0004;
/// `PSECR_FOPOWTST`: Force Power Test Mode.
pub const PSECR_FOPOWTST: i32 = 0x0002;
/// `PSECR_PSEEN`: PSE Enabled.
pub const PSECR_PSEEN: i32 = 0x0001;
/// `PSECR_PSEDIS`: PSE Disabled.
pub const PSECR_PSEDIS: i32 = 0x0000;

/// `MII_PSESR`: PSE status register.
pub const MII_PSESR: i32 = 0x0c;
/// `PSESR_PWRDENIED`: Power Denied.
pub const PSESR_PWRDENIED: i32 = 0x1000;
/// `PSESR_VALSIG`: Valid PD signature detected.
pub const PSESR_VALSIG: i32 = 0x0800;
/// `PSESR_INVALSIG`: Invalid PD signature detected.
pub const PSESR_INVALSIG: i32 = 0x0400;
/// `PSESR_SHORTCIRC`: Short circuit condition detected.
pub const PSESR_SHORTCIRC: i32 = 0x0200;
/// `PSESR_OVERLOAD`: Overload condition detected.
pub const PSESR_OVERLOAD: i32 = 0x0100;
/// `PSESR_MPSABSENT`: MPS absent condition detected.
pub const PSESR_MPSABSENT: i32 = 0x0080;
/// `PSESR_PDCLMASK`: PD Class mask.
pub const PSESR_PDCLMASK: i32 = 0x0070;
/// `PSESR_STATMASK`: PSE Status mask.
pub const PSESR_STATMASK: i32 = 0x000e;
/// `PSESR_PAIRCTABL`: PAIR Control Ability.
pub const PSESR_PAIRCTABL: i32 = 0x0001;
/// `PSESR_PDCL_4`: Class 4.
pub const PSESR_PDCL_4: i32 = 4 << 4;
/// `PSESR_PDCL_3`: Class 3.
pub const PSESR_PDCL_3: i32 = 3 << 4;
/// `PSESR_PDCL_2`: Class 2.
pub const PSESR_PDCL_2: i32 = 2 << 4;
/// `PSESR_PDCL_1`: Class 1.
pub const PSESR_PDCL_1: i32 = 1 << 4;
/// `PSESR_PDCL_0`: Class 0.
pub const PSESR_PDCL_0: i32 = 0 << 4;

/// `MII_MMDACR`: MMD access control register.
pub const MII_MMDACR: i32 = 0x0d;
/// `MMDACR_FUNCMASK`: function.
pub const MMDACR_FUNCMASK: i32 = 0xc000;
/// `MMDACR_DADDRMASK`: device address.
pub const MMDACR_DADDRMASK: i32 = 0x001f;
/// `MMDACR_FN_ADDRESS`: address.
pub const MMDACR_FN_ADDRESS: i32 = 0 << 14;
/// `MMDACR_FN_DATANPI`: data, no post increment.
pub const MMDACR_FN_DATANPI: i32 = 1 << 14;
/// `MMDACR_FN_DATAPIRW`: data, post increment on r/w.
pub const MMDACR_FN_DATAPIRW: i32 = 2 << 14;
/// `MMDACR_FN_DATAPIW`: data, post increment on wr only.
pub const MMDACR_FN_DATAPIW: i32 = 3 << 14;

/// `MII_MMDAADR`: MMD access address data register.
pub const MII_MMDAADR: i32 = 0x0e;

/// `MII_EXTSR`: Extended status register.
pub const MII_EXTSR: i32 = 0x0f;
/// `EXTSR_1000XFDX`: 1000X full-duplex capable.
pub const EXTSR_1000XFDX: i32 = 0x8000;
/// `EXTSR_1000XHDX`: 1000X half-duplex capable.
pub const EXTSR_1000XHDX: i32 = 0x4000;
/// `EXTSR_1000TFDX`: 1000T full-duplex capable.
pub const EXTSR_1000TFDX: i32 = 0x2000;
/// `EXTSR_1000THDX`: 1000T half-duplex capable.
pub const EXTSR_1000THDX: i32 = 0x1000;

/// `EXTSR_MEDIAMASK`.
pub const EXTSR_MEDIAMASK: i32 = EXTSR_1000XFDX | EXTSR_1000XHDX | EXTSR_1000TFDX | EXTSR_1000THDX;

/// `MIICF_PHY`: `cf_loc` index.
const MIICF_PHY: usize = 0;
/// `MIICF_PHY_DEFAULT`: default phy device.
const MIICF_PHY_DEFAULT: i64 = -1;

/// `BMCR_SPEED(x)`.
pub const fn bmcr_speed(x: i32) -> i32 {
    x & (BMCR_SPEED0 | BMCR_SPEED1)
}

/// `BMSR_MEDIA_TO_ANAR(x)`: convert BMSR media capabilities to ANAR bits for
/// autonegotiation. Note the shift chopps off the BMSR_ANEG bit.
pub const fn bmsr_media_to_anar(x: i32) -> i32 {
    (x & BMSR_MEDIAMASK) >> 6
}

/// `mii_attach`: helper function used by network interface drivers, attaches PHYs to the
/// network interface driver parent. The driver has set the instance's parent first
/// ([`MiiData::set_parent`]) and its media list up (`ifmedia_init`).
pub fn mii_attach(
    parent: &DevRef,
    mii: &'static MiiData,
    capmask: i32,
    phyloc: i32,
    offloc: i32,
    flags: i32,
) {
    let mut offset = 0;

    if phyloc != MII_PHY_ANY && offloc != MII_OFFSET_ANY {
        kpanic(format_args!("mii_attach: phyloc and offloc specified"));
    }

    let (phymin, phymax) = if phyloc == MII_PHY_ANY {
        (0, MII_NPHY - 1)
    } else {
        (phyloc, phyloc)
    };

    // `LIST_INIT(&mii->mii_phys)`: the list is empty from `MiiData::new`.
    mii.lock().mii_flags |= MIIF_INITDONE;

    let bus = mii.bus();
    for phyno in phymin..=phymax {
        let Some(phy) = u8::try_from(phyno)
            .ok()
            .filter(|&p| i32::from(p) < MII_NPHY)
        else {
            // No PHY answers at an address the MII frame cannot carry.
            continue;
        };

        // Make sure we haven't already configured a PHY at this address. This allows
        // mii_attach() to be called multiple times.
        let inherited = {
            let g = mii.lock();
            if mii_phy_present(&g, phy) {
                // Yes, there is already something configured at this address.
                offset += 1;
                continue;
            }
            g.mii_flags & MIIF_INHERIT_MASK
        };

        // Check to see if there is a PHY at this address. Note, many braindead PHYs report
        // 0/0 in their ID registers, so we test for media in the BMSR.
        let bmsr = bus.readreg(phyno, MII_BMSR);
        if bmsr == 0 || bmsr == 0xffff || (bmsr & (BMSR_MEDIAMASK | BMSR_EXTSTAT)) == 0 {
            // Assume no PHY at this address.
            continue;
        }

        // There is a PHY at this address. If we were given an `offset' locator, skip this
        // PHY if it doesn't match.
        if offloc != MII_OFFSET_ANY && offloc != offset {
            offset += 1;
            continue;
        }

        // Extract the IDs. Braindead PHYs will be handled by the `ukphy' driver, as we have
        // no ID information to match on.
        let ma = MiiAttachArgs {
            mii_data: mii,
            mii_phyno: phyno,
            mii_id1: bus.readreg(phyno, MII_PHYIDR1),
            mii_id2: bus.readreg(phyno, MII_PHYIDR2),
            mii_capmask: capmask,
            mii_flags: flags | inherited,
        };

        if let Some(child) = config_found_sm(
            parent,
            &Aux::Typed(&ma),
            Some(&mii_print),
            Some(&mii_submatch),
        ) {
            // Link it up in the parent's MII data.
            if !mii_entry_link(&mut mii.lock(), phy, &child, offset) {
                kpanic(format_args!(
                    "mii_attach: {} filed no PHY at {}",
                    child.xname(),
                    phyno
                ));
            }
        }
        offset += 1;
    }
}

/// `mii_detach`: detaches the PHYs at `phyloc` or `offloc` (all of them when both are any).
pub fn mii_detach(mii: &'static MiiData, phyloc: i32, offloc: i32) {
    if phyloc != MII_PHY_ANY && offloc != MII_OFFSET_ANY {
        kpanic(format_args!("mii_detach: phyloc and offloc specified"));
    }

    let mut gone: [Option<DevRef>; MII_NPHY as usize] = [const { None }; MII_NPHY as usize];
    {
        let mut g = mii.lock();
        if g.mii_flags & MIIF_INITDONE == 0 {
            return;
        }

        let any = phyloc == MII_PHY_ANY && offloc == MII_OFFSET_ANY;
        let mut n = 0;
        mii_unlink_matching(
            &mut g,
            |child| {
                !any && ((phyloc != MII_PHY_ANY && phyloc != child.mii_phy)
                    || (offloc != MII_OFFSET_ANY && offloc != child.mii_offset))
            },
            |dev| {
                if let Some(slot) = gone.get_mut(n) {
                    *slot = Some(dev);
                }
                n += 1;
            },
        );
    }

    for dev in gone.into_iter().flatten() {
        let _ = config_detach(dev, DETACH_FORCE);
    }
}

/// `mii_print`.
pub fn mii_print(aux: &Aux<'_>, pnp: Option<&[u8]>) -> i32 {
    let Some(ma) = aux.downcast_ref::<MiiAttachArgs>() else {
        return UNCONF;
    };

    if let Some(pnp) = pnp {
        printf(format_args!(
            "OUI 0x{:06x} model 0x{:04x} rev {} at {}",
            mii_oui(ma.mii_id1, ma.mii_id2),
            mii_model(ma.mii_id2),
            mii_rev(ma.mii_id2),
            Str(pnp)
        ));
    }

    printf(format_args!(" phy {}", ma.mii_phyno));
    UNCONF
}

/// `mii_submatch`: checks the `phy` locator before the driver's match.
pub fn mii_submatch(parent: Option<&DevRef>, m: &Match, aux: &Aux<'_>) -> i32 {
    let row = m.row();
    let Some(ma) = aux.downcast_ref::<MiiAttachArgs>() else {
        return 0;
    };

    let loc = row.loc(MIICF_PHY).unwrap_or(MIICF_PHY_DEFAULT);
    if i64::from(ma.mii_phyno) != loc && loc != MIICF_PHY_DEFAULT {
        return 0;
    }

    row.driver().probe(parent, m, aux)
}

/// `mii_mediachg`: media changed; notify all PHYs.
pub fn mii_mediachg(mii: &'static MiiData) -> Result<(), Errno> {
    let mut g = mii.lock();
    g.words = MiiWords {
        mii_media_status: 0,
        mii_media_active: IFM_NONE,
    };
    mii_walk(&mut g, mii, |ctx| ctx.phy_service(MII_MEDIACHG))
}

/// `mii_tick`: call the PHY tick routines, used during autonegotiation; the words they
/// left, read under the same lock (a driver's tick needs them, as the C's reads
/// `mii_media_status` under its one `splnet`).
pub fn mii_tick(mii: &'static MiiData) -> MiiWords {
    let mut g = mii.lock();
    let _ = mii_walk(&mut g, mii, |ctx| {
        let _ = ctx.phy_service(MII_TICK);
        Ok(())
    });
    g.words
}

/// `mii_pollstat`: get media status from PHYs; the words gathered.
pub fn mii_pollstat(mii: &'static MiiData) -> MiiWords {
    let mut g = mii.lock();
    g.words = MiiWords {
        mii_media_status: 0,
        mii_media_active: IFM_NONE,
    };
    let _ = mii_walk(&mut g, mii, |ctx| {
        let _ = ctx.phy_service(MII_POLLSTAT);
        Ok(())
    });
    g.words
}

/// `mii_down`: inform the PHYs that the interface is down.
pub fn mii_down(mii: &'static MiiData) {
    let mut g = mii.lock();
    let _ = mii_walk(&mut g, mii, |ctx| {
        let _ = ctx.phy_service(MII_DOWN);
        Ok(())
    });
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    use std::boxed::Box;
    use std::format;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Mutex, MutexGuard, PoisonError};
    use std::vec::Vec;

    use hal::mem::malloc::{M_NOWAIT, MArc};
    use hal::mem::pool::AnyArc;
    use sysdefs::net::if_::{IFF_UP, Ifmediareq, LINK_STATE_DOWN};
    use sysdefs::net::if_media::{
        IFM_100_T4, IFM_100_TX, IFM_AUTO, IFM_ETHER, IFM_FDX, ifm_makeword,
    };

    use super::*;
    use crate::dev::autoconf::config_rootfound;
    use crate::dev::autoconf::tests::{add_row, root_install, row_loc};
    use crate::dev::device::{
        DV_DULL, Devclass, DriverOps, FSTATE_STAR, Ident, M_DEVBUF, UnitTable,
    };
    use crate::dev::mii::miivar::{
        MII_ANEGTICKS, MIIF_AUTOTSLEEP, MIIF_DOINGAUTO, MiiBus, MiiPhyEntry, MiiSoftc,
        mii_phy_probe, mii_walk,
    };
    use crate::dev::mii::rgephy::RGEPHY;
    use crate::dev::mii::rlphy::RLPHY;
    use crate::dev::mii::ukphy::UKPHY;
    use crate::net::if_::TestDriver;
    use crate::net::if_media::{MediaCallbacks, ifmedia_init, ifmedia_match, ifmedia_set};
    use crate::net::if_var::Ifnet;
    use crate::testutil;

    /// A management interface's register file: 32 PHYs of 128 registers (re(4)'s map reaches
    /// the MAC's media registers through the PHY's), a reset that completes at once, and the
    /// test's own `statchg` counter.
    pub(crate) struct FakeBus {
        regs: Mutex<Vec<[i32; 128]>>,
        statchgs: AtomicUsize,
        last: Mutex<MiiWords>,
    }

    impl FakeBus {
        fn new() -> &'static FakeBus {
            Box::leak(Box::new(FakeBus {
                regs: Mutex::new(std::vec![[0; 128]; 32]),
                statchgs: AtomicUsize::new(0),
                last: Mutex::new(MiiWords::default()),
            }))
        }

        /// Register `reg` of the PHY at `phy` reads `v`.
        pub(crate) fn set(&self, phy: usize, reg: i32, v: i32) {
            self.regs.lock().unwrap_or_else(PoisonError::into_inner)[phy][reg as usize] = v;
        }

        /// What the last write left in register `reg` of the PHY at `phy`.
        pub(crate) fn get(&self, phy: usize, reg: i32) -> i32 {
            self.regs.lock().unwrap_or_else(PoisonError::into_inner)[phy][reg as usize]
        }

        /// How many times the PHYs called `statchg`, and the last words they handed.
        pub(crate) fn statchgs(&self) -> (usize, MiiWords) {
            (
                self.statchgs.load(Ordering::Relaxed),
                *self.last.lock().unwrap_or_else(PoisonError::into_inner),
            )
        }
    }

    impl MiiBus for FakeBus {
        fn readreg(&self, phy: i32, reg: i32) -> i32 {
            let regs = self.regs.lock().unwrap_or_else(PoisonError::into_inner);
            regs.get(phy as usize)
                .and_then(|r| r.get(reg as usize))
                .copied()
                .unwrap_or(0)
        }
        fn writereg(&self, phy: i32, reg: i32, val: i32) {
            // The reset completes as soon as it is asked for.
            let val = if reg == MII_BMCR {
                val & !BMCR_RESET
            } else {
                val
            };
            let mut regs = self.regs.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(r) = regs
                .get_mut(phy as usize)
                .and_then(|r| r.get_mut(reg as usize))
            {
                *r = val & 0xffff;
            }
        }
        fn statchg(&self, words: MiiWords) {
            self.statchgs.fetch_add(1, Ordering::Relaxed);
            *self.last.lock().unwrap_or_else(PoisonError::into_inner) = words;
        }
    }

    /// The network driver the PHYs attach to: a root of the given name, its softc empty.
    pub(crate) struct Nic {
        name: &'static [u8],
        units: &'static UnitTable,
    }

    impl DriverOps for Nic {
        fn name(&self) -> &'static [u8] {
            self.name
        }
        fn class(&self) -> Devclass {
            DV_DULL
        }
        fn mode(&self) -> i32 {
            0
        }
        fn units(&self) -> &'static UnitTable {
            self.units
        }
        fn make_softc(&self, _id: &Ident<'_>) -> AnyArc {
            let Some(sc) = MArc::new(M_DEVBUF, M_NOWAIT, ()) else {
                panic!("softc");
            };
            MArc::erase(sc)
        }
        fn probe(&self, _parent: Option<&DevRef>, _m: &Match, _aux: &Aux<'_>) -> i32 {
            1
        }
        fn attach(&self, _parent: Option<&DevRef>, _dev: &DevRef, _aux: &Aux<'_>) {
            printf(format_args!("\n"));
        }
        fn detach(&self, _dev: &DevRef, _flags: i32) -> Result<(), Errno> {
            Ok(())
        }
    }

    /// re(4), whose MAC the Realtek PHYs read.
    pub(crate) static NIC_RE: Nic = Nic {
        name: b"re",
        units: &RE_UNITS,
    };
    static RE_UNITS: UnitTable = UnitTable::new();
    /// A driver that is not a Realtek's.
    pub(crate) static NIC_OTHER: Nic = Nic {
        name: b"tmiin",
        units: &OTHER_UNITS,
    };
    static OTHER_UNITS: UnitTable = UnitTable::new();

    /// The driver's media callbacks: the tests drive mii(4) directly.
    struct NoMedia;

    impl MediaCallbacks for NoMedia {
        fn change(&self, _ifp: &'static Ifnet) -> Result<(), Errno> {
            Ok(())
        }
        fn status(&self, _ifp: &'static Ifnet, _ifmr: &mut Ifmediareq) {}
    }

    static NO_MEDIA: NoMedia = NoMedia;

    /// A network driver with an MII: the network's and the page system's lock, the driver's
    /// node, its instance (media list ready, parent set), its register file and interface.
    pub(crate) struct Machine {
        _g: MutexGuard<'static, ()>,
        pub(crate) nic: DevRef,
        pub(crate) mii: &'static MiiData,
        pub(crate) bus: &'static FakeBus,
        pub(crate) ifp: &'static Ifnet,
    }

    /// `ID1`, `ID2` of a PHY of `oui`, `model` and `rev`.
    pub(crate) const fn ids(oui: u32, model: u32, rev: u32) -> (i32, i32) {
        (
            (oui >> 6) as i32,
            (((oui & 0x3f) << 10) | (model << 4) | rev) as i32,
        )
    }

    /// A PHY at `phy` of the given IDs and status register.
    pub(crate) fn phy(bus: &FakeBus, phy: usize, (id1, id2): (i32, i32), bmsr: i32) {
        bus.set(phy, MII_PHYIDR1, id1);
        bus.set(phy, MII_PHYIDR2, id2);
        bus.set(phy, MII_BMSR, bmsr);
    }

    /// The machine below `nic`, rgephy(4), rlphy(4) and ukphy(4) at `mii?` (the arm64
    /// ioconf's order), the interface up.
    pub(crate) fn machine(nic: &'static Nic) -> Machine {
        let g = crate::net::if_::tests::setup();
        root_install(nic);
        add_row(row_loc(&RGEPHY, &[0], &[-1], 0, FSTATE_STAR, 0));
        add_row(row_loc(&RLPHY, &[0], &[-1], 0, FSTATE_STAR, 0));
        add_row(row_loc(&UKPHY, &[0], &[-1], 0, FSTATE_STAR, 0));
        let Some(dev) = config_rootfound(nic.name, &Aux::Legacy(0)) else {
            panic!("the network driver");
        };
        let td: &'static TestDriver = Box::leak(Box::new(TestDriver::new()));
        let ifp = crate::net::if_::test_ifnet_with(b"tmii0", td);
        ifp.if_flags.set(ifp.if_flags.get() | IFF_UP);
        let mii: &'static MiiData = Box::leak(Box::new(MiiData::new()));
        let bus = FakeBus::new();
        mii.set_parent(ifp, bus);
        ifmedia_init(&mii.mii_media, 0, &NO_MEDIA);
        Machine {
            _g: g,
            nic: dev,
            mii,
            bus,
            ifp,
        }
    }

    impl Machine {
        /// `mii_attach` at any address, then the media `word` selected (`ifmedia_set`).
        pub(crate) fn attach(&self, word: u64) {
            mii_phy_probe(&self.nic, self.mii, -1);
            ifmedia_set(&self.mii.mii_media, word);
        }

        /// The PHYs' addresses in the list's order.
        pub(crate) fn order(&self) -> Vec<u8> {
            let mut v = Vec::new();
            let _ = mii_walk(&mut self.mii.lock(), self.mii, |ctx| {
                v.push(ctx.phy());
                Ok(())
            });
            v
        }

        /// `f` of the PHY at `phy`.
        pub(crate) fn with<R>(&self, phy: u8, f: impl FnOnce(&MiiPhyEntry) -> R) -> R {
            let g = self.mii.lock();
            let Some(e) = g.entry(phy) else {
                panic!("no PHY at {phy}");
            };
            f(e)
        }

        /// The node's softc of the PHY at `phy`.
        pub(crate) fn node(&self, phy: u8) -> MArc<MiiSoftc> {
            self.with(phy, |e| e.softc().clone())
        }
    }

    /// No PHY was left behind: detached, the timeouts' cycles broken.
    impl Drop for Machine {
        fn drop(&mut self) {
            mii_detach(self.mii, MII_PHY_ANY, MII_OFFSET_ANY);
        }
    }

    /// BMSR of a 10/100 PHY that autonegotiates.
    pub(crate) const BMSR_10_100: i32 =
        BMSR_100TXFDX | BMSR_100TXHDX | BMSR_10TFDX | BMSR_10THDX | BMSR_ANEG;

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        let defs = crate::reftest::defines("sys/dev/mii/mii.h");
        crate::reftest::assert_defines!(defs; MII_NPHY, MII_COMMAND_START, MII_COMMAND_READ, MII_COMMAND_WRITE, MII_COMMAND_ACK, MII_BMCR, BMCR_RESET, BMCR_LOOP, BMCR_SPEED0, BMCR_AUTOEN, BMCR_PDOWN, BMCR_ISO, BMCR_STARTNEG, BMCR_FDX, BMCR_CTEST, BMCR_SPEED1, BMCR_S10, BMCR_S100, BMCR_S1000, MII_BMSR, BMSR_100T4, BMSR_100TXFDX, BMSR_100TXHDX, BMSR_10TFDX, BMSR_10THDX, BMSR_MFPS, BMSR_100T2FDX, BMSR_100T2HDX, BMSR_EXTSTAT, BMSR_ACOMP, BMSR_RFAULT, BMSR_ANEG, BMSR_LINK, BMSR_JABBER, BMSR_EXTCAP, MII_PHYIDR1, MII_PHYIDR2, IDR2_OUILSB, IDR2_MODEL, IDR2_REV, MII_ANAR, ANAR_NP, ANAR_ACK, ANAR_RF, ANAR_FC, ANAR_T4, ANAR_TX_FD, ANAR_TX, ANAR_10_FD, ANAR_10, ANAR_CSMA, ANAR_PAUSE_NONE, ANAR_PAUSE_SYM, ANAR_PAUSE_ASYM, ANAR_PAUSE_TOWARDS, ANAR_X_FD, ANAR_X_HD, ANAR_X_PAUSE_NONE, ANAR_X_PAUSE_SYM, ANAR_X_PAUSE_ASYM, ANAR_X_PAUSE_TOWARDS, MII_ANLPAR, ANLPAR_NP, ANLPAR_ACK, ANLPAR_RF, ANLPAR_FC, ANLPAR_T4, ANLPAR_TX_FD, ANLPAR_TX, ANLPAR_10_FD, ANLPAR_10, ANLPAR_CSMA, ANLPAR_PAUSE_MASK, ANLPAR_PAUSE_NONE, ANLPAR_PAUSE_SYM, ANLPAR_PAUSE_ASYM, ANLPAR_PAUSE_TOWARDS, ANLPAR_X_FD, ANLPAR_X_HD, ANLPAR_X_PAUSE_MASK, ANLPAR_X_PAUSE_NONE, ANLPAR_X_PAUSE_SYM, ANLPAR_X_PAUSE_ASYM, ANLPAR_X_PAUSE_TOWARDS, MII_ANER, ANER_MLF, ANER_LPNP, ANER_NP, ANER_PAGE_RX, ANER_LPAN, MII_ANNP, MII_ANLPRNP, MII_100T2CR, GTCR_TEST_MASK, GTCR_MAN_MS, GTCR_ADV_MS, GTCR_PORT_TYPE, GTCR_ADV_1000TFDX, GTCR_ADV_1000THDX, MII_100T2SR, GTSR_MAN_MS_FLT, GTSR_MS_RES, GTSR_LRS, GTSR_RRS, GTSR_LP_1000TFDX, GTSR_LP_1000THDX, GTSR_LP_ASM_DIR, GTSR_IDLE_ERR, MII_PSECR, PSECR_PACTLMASK, PSECR_PSEENMASK, PSECR_PINOUTB, PSECR_PINOUTA, PSECR_FOPOWTST, PSECR_PSEEN, PSECR_PSEDIS, MII_PSESR, PSESR_PWRDENIED, PSESR_VALSIG, PSESR_INVALSIG, PSESR_SHORTCIRC, PSESR_OVERLOAD, PSESR_MPSABSENT, PSESR_PDCLMASK, PSESR_STATMASK, PSESR_PAIRCTABL, PSESR_PDCL_4, PSESR_PDCL_3, PSESR_PDCL_2, PSESR_PDCL_1, PSESR_PDCL_0, MII_MMDACR, MMDACR_FUNCMASK, MMDACR_DADDRMASK, MMDACR_FN_ADDRESS, MMDACR_FN_DATANPI, MMDACR_FN_DATAPIRW, MMDACR_FN_DATAPIW, MII_MMDAADR, MII_EXTSR, EXTSR_1000XFDX, EXTSR_1000XHDX, EXTSR_1000TFDX, EXTSR_1000THDX);
        // The two multi-line masks, which the define reader does not join.
        assert_eq!(BMSR_MEDIAMASK, 0xfe00);
        assert_eq!(EXTSR_MEDIAMASK, 0xf000);
    }

    #[test]
    fn media_to_anar_drops_the_aneg_bit() {
        let bmsr = BMSR_100TXFDX | BMSR_100TXHDX | BMSR_10TFDX | BMSR_10THDX | BMSR_ANEG;
        assert_eq!(
            bmsr_media_to_anar(bmsr),
            ANAR_TX_FD | ANAR_TX | ANAR_10_FD | ANAR_10
        );
        assert_eq!(bmcr_speed(BMCR_S100 | BMCR_FDX | BMCR_AUTOEN), BMCR_S100);
    }

    /// mii.c's walk over the addresses: what answers in the BMSR is attached (here an
    /// RTL8169S at 1, a PHY without IDs at 3 that rlphy(4) takes below re(4)), what does not
    /// is skipped, each child is linked at the head (`LIST_INSERT_HEAD`) with its offset and
    /// instance, and a second `mii_attach` configures nothing twice.
    #[test]
    fn mii_attach_links_each_phy_at_the_head_and_never_twice() {
        let m = machine(&NIC_RE);
        phy(m.bus, 1, ids(0x000732, 0x11, 2), BMSR_10_100 | BMSR_EXTSTAT);
        m.bus.set(1, MII_EXTSR, EXTSR_1000TFDX);
        phy(m.bus, 3, (0, 0), BMSR_10_100);
        m.bus.set(5, MII_BMSR, 0xffff);
        m.attach(IFM_ETHER | IFM_AUTO);

        assert!(m.mii.has_phys());
        assert_eq!(m.order(), [3, 1]);
        let name = |phy| m.with(phy, |e| e.dev.driver().name());
        assert_eq!((name(1), name(3)), (&b"rgephy"[..], &b"rlphy"[..]));
        assert_eq!(m.with(1, |e| (e.mii_offset, e.mii_inst)), (0, 0));
        assert_eq!(m.with(3, |e| (e.mii_offset, e.mii_inst)), (1, 1));
        assert_eq!(m.with(1, |e| e.parent_name), b"re");
        assert_eq!(m.mii.lock().mii_instance, 2);
        assert!(m.mii.flags() & MIIF_INITDONE != 0);

        mii_attach(&m.nic, m.mii, -1, MII_PHY_ANY, MII_OFFSET_ANY, 0);
        assert_eq!(m.order(), [3, 1]);
        assert_eq!(m.mii.lock().mii_instance, 2);
    }

    /// `mii_print`'s two forms: the unconfigured PHY's IDs and its parent, then the address.
    #[test]
    fn mii_print_names_the_ids_then_the_address() {
        testutil::install();
        let mii: &'static MiiData = Box::leak(Box::new(MiiData::new()));
        let (id1, id2) = ids(0x00e04c, 0x11, 2);
        let ma = MiiAttachArgs {
            mii_data: mii,
            mii_phyno: 7,
            mii_id1: id1,
            mii_id2: id2,
            mii_capmask: -1,
            mii_flags: 0,
        };
        assert_eq!(mii_print(&Aux::Typed(&ma), Some(b"tmiip0")), UNCONF);
        assert_eq!(mii_print(&Aux::Typed(&ma), None), UNCONF);
        let line = format!(
            "OUI 0x{:06x} model 0x{:04x} rev {} at tmiip0 phy 7 phy 7",
            mii_oui(id1, id2),
            0x11,
            2
        );
        assert_eq!(testutil::printf_count_here(&line), 1);
    }

    /// `mii_mediachg` clears the words and returns the first error a PHY returns: rlphy(4)
    /// refuses 100baseT4 as a manual setting.
    #[test]
    fn mii_mediachg_returns_the_first_error() {
        let m = machine(&NIC_RE);
        phy(m.bus, 0, (0, 0), BMSR_10_100 | BMSR_100T4);
        m.attach(IFM_ETHER | IFM_AUTO);
        assert_eq!(m.order(), [0]);

        ifmedia_set(&m.mii.mii_media, ifm_makeword(IFM_ETHER, IFM_100_T4, 0, 0));
        assert_eq!(mii_mediachg(m.mii), Err(Errno::EINVAL));
        assert_eq!(
            m.mii.words(),
            MiiWords {
                mii_media_status: 0,
                mii_media_active: IFM_NONE,
            }
        );

        // A manual 100baseTX-FDX: ANAR from the word, BMCR the bits of the media table
        // entry the media's data names (rlphy.c:189 wrote the index: docs/OPENBSD_BUGS.md
        // row 1210, fixed), then the status.
        ifmedia_set(
            &m.mii.mii_media,
            ifm_makeword(IFM_ETHER, IFM_100_TX, IFM_FDX, 0),
        );
        assert_eq!(mii_mediachg(m.mii), Ok(()));
        assert_eq!(m.bus.get(0, MII_ANAR), ANAR_TX_FD | ANAR_CSMA);
        assert_eq!(
            m.bus.get(0, MII_BMCR),
            BMCR_S100 | BMCR_FDX,
            "MII_MEDIA_100_TX_FDX"
        );
        assert_eq!(
            m.mii.words().mii_media_active,
            IFM_ETHER | IFM_100_TX | IFM_FDX
        );
        assert!(m.bus.statchgs().0 >= 1);
        // mii_phy_statusmsg: no link in the BMSR, the media's speed.
        assert_eq!(m.ifp.if_link_state.get(), LINK_STATE_DOWN);
        assert_eq!(m.ifp.if_baudrate.get(), 100_000_000);
    }

    /// The tick drives autonegotiation without link: after `mii_anegticks` ticks the PHY is
    /// reset and autonegotiation restarted, `MIIF_DOINGAUTO` set and the timeout armed; the
    /// timeout's work clears the flag and polls; `mii_down` stops a pending one.
    #[test]
    fn the_tick_restarts_autonegotiation_and_the_timeout_ends_it() {
        let m = machine(&NIC_OTHER);
        phy(m.bus, 2, ids(0x123456, 0x2a, 1), BMSR_10_100);
        m.attach(IFM_ETHER | IFM_AUTO);
        assert_eq!(m.with(2, |e| e.dev.driver().name()), b"ukphy");
        m.bus.set(2, MII_BMCR, BMCR_AUTOEN);
        let doing = |m: &Machine| m.with(2, |e| e.mii_flags & MIIF_DOINGAUTO != 0);

        for _ in 0..=MII_ANEGTICKS {
            mii_tick(m.mii);
        }
        assert!(doing(&m), "the sixth tick restarts autonegotiation");
        assert_eq!(m.bus.get(2, MII_BMCR), BMCR_AUTOEN | BMCR_STARTNEG);
        let node = m.node(2);
        assert!(node.mii_phy_timo.del(), "the timeout was pending");

        let before = m.bus.statchgs().0;
        crate::dev::mii::mii_physubr::mii_phy_auto_timeout(&MArc::erase(node.clone()));
        assert!(!doing(&m));
        assert!(m.bus.statchgs().0 > before, "the timeout polled the status");

        for _ in 0..=MII_ANEGTICKS {
            mii_tick(m.mii);
        }
        assert!(doing(&m));
        mii_down(m.mii);
        assert!(!doing(&m));
        assert!(!node.mii_phy_timo.del(), "mii_down took the timeout off");
    }

    /// `MIIF_AUTOTSLEEP` (inherited from the parent): the restart sleeps 500 ms with the
    /// instance's lock left, then does the timeout's work itself; no timeout is armed.
    #[test]
    fn autotsleep_sleeps_then_polls_without_a_timeout() {
        let m = machine(&NIC_OTHER);
        m.mii.set_flags(MIIF_AUTOTSLEEP);
        phy(m.bus, 4, ids(0x123456, 0x2a, 1), BMSR_10_100);
        m.attach(IFM_ETHER | IFM_AUTO);
        assert!(m.with(4, |e| e.mii_flags & MIIF_AUTOTSLEEP != 0));
        m.bus.set(4, MII_BMCR, BMCR_AUTOEN);

        let before = m.bus.statchgs().0;
        for _ in 0..=MII_ANEGTICKS {
            mii_tick(m.mii);
        }
        assert!(m.with(4, |e| e.mii_flags & MIIF_DOINGAUTO == 0));
        assert!(m.bus.statchgs().0 > before);
        assert!(
            !m.node(4).mii_phy_timo.del(),
            "no timeout under MIIF_AUTOTSLEEP"
        );
    }

    /// `mii_detach`: by address, by offset (row 1208: `offloc` against `MII_OFFSET_ANY`),
    /// and all; each PHY off the list, its media gone, its node detached.
    #[test]
    fn mii_detach_takes_phys_by_address_by_offset_and_all() {
        let m = machine(&NIC_OTHER);
        for p in [1, 2, 6] {
            phy(m.bus, p, ids(0x123456, 0x2a, 1), BMSR_10_100);
        }
        m.attach(IFM_ETHER | IFM_AUTO);
        assert_eq!(m.order(), [6, 2, 1]);
        let auto_of = |inst| ifm_makeword(IFM_ETHER, IFM_AUTO, 0, inst);
        let listed = |m: &Machine, w| ifmedia_match(&m.mii.mii_media, w, 0);

        mii_detach(m.mii, 2, MII_OFFSET_ANY);
        assert_eq!(m.order(), [6, 1]);
        assert!(!listed(&m, auto_of(1)));
        assert!(listed(&m, auto_of(0)));

        mii_detach(m.mii, MII_PHY_ANY, 2);
        assert_eq!(m.order(), [1]);
        assert!(!listed(&m, auto_of(2)));

        mii_detach(m.mii, MII_PHY_ANY, MII_OFFSET_ANY);
        assert!(!m.mii.has_phys());
        assert!(!listed(&m, auto_of(0)));
    }

    /// The C's own check: a phy and an offset together are a driver's bug.
    #[test]
    #[should_panic(expected = "mii_detach: phyloc and offloc specified")]
    fn mii_detach_refuses_a_phy_and_an_offset() {
        let mii: &'static MiiData = Box::leak(Box::new(MiiData::new()));
        mii_detach(mii, 1, 0);
    }
}
/* </TESTS> */

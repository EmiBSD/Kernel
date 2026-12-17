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
 * Copyright (c) 1998, 1999 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Jason R. Thorpe of the Numerical Aerospace Simulation Facility,
 * NASA Ames Research Center, and by Frank van der Linden.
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
 * Copyright (c) 1997 Manuel Bouyer.  All rights reserved.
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
/* </LICENSES> */

/* <CODE> */
//! `dev/mii/ukphy.c`: driver for generic unknown PHYs (`ukphy* at mii?`), which matches any
//! PHY at the lowest priority.
//!
//! Upstream: sys/dev/mii/ukphy.c @ 3ce1f3f79392
//! LZ: sys/dev/mii/ukphy.rs@e8249449d905
//!
//! ## Deviations
//! - `ukphy_service` returns `Result<(), Errno>`; it reads the selected media through
//!   `MiiData::cur_media` (the C dereferences `ifm_cur`).
//!
//! ## Redesign
//! - `ukphy_ca`, `ukphy_cd` and `ukphy_funcs` -> the unit type [`Ukphy`]: its [`Driver`]
//!   (the bus [`Mii`], the node's softc a [`MiiSoftc`], the static [`UKPHY`]) and its
//!   [`MiiPhy`] (`ukphy_service`, `ukphy_status`, `mii_phy_reset`).
//! - The service takes the PHY being served ([`MiiCtx`], mii_physubr.rs's shape); the attach
//!   is [`mii_phy_attach`] with this driver's work.

use sysdefs::base::errno::Errno;
use sysdefs::net::if_::IFF_UP;
use sysdefs::net::if_media::ifm_inst;

use crate::base::prf::printf;
use crate::dev::device::{
    DV_DULL, DVF_ACTIVE, DevRef, Devclass, Driver, Ident, Match, Typed, UnitTable,
};
use crate::dev::mii::mii::{
    BMCR_ISO, BMSR_EXTSTAT, BMSR_MEDIAMASK, EXTSR_MEDIAMASK, MII_BMCR, MII_BMSR, MII_EXTSR,
};
use crate::dev::mii::mii_physubr::{
    mii_phy_add_media, mii_phy_attach, mii_phy_detach, mii_phy_down, mii_phy_reset,
    mii_phy_setmedia, mii_phy_status, mii_phy_tick, mii_phy_update,
};
use crate::dev::mii::miivar::{
    MII_DOWN, MII_MEDIACHG, MII_POLLSTAT, MII_TICK, MIIF_NOLOOP, Mii, MiiAttachArgs, MiiCtx,
    MiiPhy, MiiSoftc, mii_model, mii_oui, mii_rev,
};
use crate::dev::mii::ukphy_subr::ukphy_status;

/// `ukphy_ca`, `ukphy_cd` and `ukphy_funcs`: the driver.
pub struct Ukphy;

/// ukphy(4)'s attachment, for the `cfdata[]` rows.
pub static UKPHY: Typed<Ukphy> = Typed::NEW;

/// `ukphy_cd`'s units.
static UKPHY_UNITS: UnitTable = UnitTable::new();

impl Driver for Ukphy {
    const NAME: &'static [u8] = b"ukphy";
    const CLASS: Devclass = DV_DULL;
    type Bus = Mii;
    type Softc = MiiSoftc;
    fn units() -> &'static UnitTable {
        &UKPHY_UNITS
    }
    fn softc(_id: &Ident<'_>) -> MiiSoftc {
        MiiSoftc::new()
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, _ma: &MiiAttachArgs) -> i32 {
        ukphymatch()
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, _sc: &MiiSoftc, ma: &MiiAttachArgs) {
        ukphyattach(dev, ma);
    }
    fn detach(dev: &DevRef, sc: &MiiSoftc, flags: i32) -> Result<(), Errno> {
        mii_phy_detach(dev, sc, flags)
    }
}

impl MiiPhy for Ukphy {
    fn service(&self, ctx: &mut MiiCtx<'_>, cmd: i32) -> Result<(), Errno> {
        ukphy_service(ctx, cmd)
    }
    fn status(&self, ctx: &mut MiiCtx<'_>) {
        ukphy_status(ctx);
    }
    fn reset(&self, ctx: &mut MiiCtx<'_>) {
        mii_phy_reset(ctx);
    }
}

/// `ukphymatch`: we know something is here, so always match at a low priority.
pub fn ukphymatch() -> i32 {
    1
}

/// `ukphyattach`.
pub fn ukphyattach(dev: &DevRef, ma: &MiiAttachArgs) {
    printf(format_args!(
        ": Generic IEEE 802.3u media interface, rev. {}:",
        mii_rev(ma.mii_id2)
    ));
    printf(format_args!(
        " OUI 0x{:06x}, model 0x{:04x}\n",
        mii_oui(ma.mii_id1, ma.mii_id2),
        mii_model(ma.mii_id2)
    ));

    mii_phy_attach(dev, ma, &Ukphy, |ctx| {
        let sc = ctx.sc();
        sc.mii_oui = mii_oui(ma.mii_id1, ma.mii_id2);
        sc.mii_model = mii_model(ma.mii_id2);

        // Don't do loopback on unknown PHYs. It might confuse some of them.
        sc.mii_flags |= MIIF_NOLOOP;

        ctx.phy_reset();

        let caps = ctx.phy_read(MII_BMSR) & ma.mii_capmask;
        ctx.sc().mii_capabilities = caps;
        if caps & BMSR_EXTSTAT != 0 {
            let ext = ctx.phy_read(MII_EXTSR);
            ctx.sc().mii_extcapabilities = ext;
        }
        let ext = ctx.sc().mii_extcapabilities;
        if (caps & BMSR_MEDIAMASK) == 0 && (ext & EXTSR_MEDIAMASK) == 0 {
            printf(format_args!("{}: no media present\n", dev.xname()));
        } else {
            mii_phy_add_media(ctx);
        }
    });
}

/// `ukphy_service`.
pub fn ukphy_service(ctx: &mut MiiCtx<'_>, cmd: i32) -> Result<(), Errno> {
    if ctx.sc().dev.flags() & DVF_ACTIVE == 0 {
        return Err(Errno::ENXIO);
    }

    let mii = ctx.mii();
    let inst = ctx.sc().mii_inst;

    match cmd {
        MII_POLLSTAT => {
            // If we're not polling our PHY instance, just return.
            if ifm_inst(mii.cur_media()) != inst {
                return Ok(());
            }
        }

        MII_MEDIACHG => {
            // If the media indicates a different PHY instance, isolate ourselves.
            if ifm_inst(mii.cur_media()) != inst {
                let reg = ctx.phy_read(MII_BMCR);
                ctx.phy_write(MII_BMCR, reg | BMCR_ISO);
                return Ok(());
            }

            // If the interface is not up, don't do anything.
            if mii.ifp().if_flags.get() & IFF_UP != 0 {
                mii_phy_setmedia(ctx);
            }
        }

        MII_TICK => {
            // If we're not currently selected, just return.
            if ifm_inst(mii.cur_media()) != inst {
                return Ok(());
            }

            if mii_phy_tick(ctx) == Err(Errno::EJUSTRETURN) {
                return Ok(());
            }
        }

        MII_DOWN => {
            mii_phy_down(ctx);
            return Ok(());
        }

        _ => {}
    }

    // Update the media status.
    mii_phy_status(ctx);

    // Callback if something changed.
    mii_phy_update(ctx, cmd);
    Ok(())
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use sysdefs::net::if_media::{IFM_AUTO, IFM_ETHER};

    use super::*;
    use crate::dev::mii::mii::tests::{NIC_OTHER, ids, machine, phy};
    use crate::dev::mii::mii::{BMSR_ANEG, BMSR_EXTSTAT};
    use crate::testutil;

    /// ukphy(4) takes any PHY at priority 1: its attach line names the IDs, and one with no
    /// media in its BMSR or EXTSR says so and adds none.
    #[test]
    fn ukphy_takes_any_phy_and_reports_no_media() {
        let m = machine(&NIC_OTHER);
        let (id1, id2) = ids(0x123456, 0x2a, 3);
        phy(m.bus, 9, (id1, id2), BMSR_ANEG | BMSR_EXTSTAT);
        m.attach(IFM_ETHER | IFM_AUTO);
        assert_eq!(ukphymatch(), 1);
        assert_eq!(m.with(9, |e| e.dev.driver().name()), b"ukphy");
        assert!(m.with(9, |e| e.mii_flags & MIIF_NOLOOP != 0));
        let xname = m.with(9, |e| std::string::String::from(e.dev.xname()));
        let line = std::format!(
            "{}{xname}: no media present\n",
            ": Generic IEEE 802.3u media interface, rev. 3: OUI 0x123456, model 0x002a\n"
        );
        assert_eq!(testutil::printf_count_here(&line), 1);
        assert_eq!(m.with(9, |e| (e.mii_oui, e.mii_model)), (0x123456, 0x2a));
    }
}
/* </TESTS> */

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
 * Copyright (c) 1998 The NetBSD Foundation, Inc.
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
/* </LICENSES> */

/* <CODE> */
//! `dev/mii/ukphy_subr.c`: subroutines shared by the ukphy driver and other PHY drivers.
//!
//! Upstream: sys/dev/mii/ukphy_subr.c @ 3ce1f3f79392
//! LZ: sys/dev/mii/ukphy_subr.rs@e8249449d905
//!
//! ## Deviations
//! - None beyond reading the selected media through `MiiData::cur_media`.
//!
//! ## Redesign
//! - `ukphy_status` takes the PHY being served ([`MiiCtx`], mii_physubr.rs's shape) and
//!   builds the two words in locals, published before `mii_phy_flowstatus` (which reads the
//!   PHY, not the words) and at the end, as LZ's.

use sysdefs::net::if_media::{
    IFM_10_T, IFM_100_T4, IFM_100_TX, IFM_1000_T, IFM_ACTIVE, IFM_AVALID, IFM_ETH_MASTER,
    IFM_ETHER, IFM_FDX, IFM_HDX, IFM_LOOP, IFM_NONE, ifm_subtype,
};

use crate::dev::mii::mii::{
    ANLPAR_10, ANLPAR_10_FD, ANLPAR_T4, ANLPAR_TX, ANLPAR_TX_FD, BMCR_AUTOEN, BMCR_ISO, BMCR_LOOP,
    BMSR_ACOMP, BMSR_LINK, EXTSR_1000TFDX, EXTSR_1000THDX, GTCR_ADV_1000TFDX, GTCR_ADV_1000THDX,
    GTSR_LP_1000TFDX, GTSR_LP_1000THDX, GTSR_MS_RES, MII_100T2CR, MII_100T2SR, MII_ANAR,
    MII_ANLPAR, MII_BMCR, MII_BMSR,
};
use crate::dev::mii::mii_physubr::mii_phy_flowstatus;
use crate::dev::mii::miivar::{MIIF_HAVE_GTCR, MiiCtx, MiiWords};

/// `ukphy_status`: media status subroutine. If a PHY driver does media detection simply by
/// decoding the NWay autonegotiation, use this routine.
pub fn ukphy_status(ctx: &mut MiiCtx<'_>) {
    let mii = ctx.mii();
    let mut status = IFM_AVALID;
    let mut active = IFM_ETHER;
    let publish = |ctx: &mut MiiCtx<'_>, status: u64, active: u64| {
        *ctx.words() = MiiWords {
            mii_media_status: status,
            mii_media_active: active,
        };
    };

    let bmsr = ctx.phy_read(MII_BMSR) | ctx.phy_read(MII_BMSR);
    if bmsr & BMSR_LINK != 0 {
        status |= IFM_ACTIVE;
    }

    let bmcr = ctx.phy_read(MII_BMCR);
    if bmcr & BMCR_ISO != 0 {
        publish(ctx, 0, active | IFM_NONE);
        return;
    }

    if bmcr & BMCR_LOOP != 0 {
        active |= IFM_LOOP;
    }

    if bmcr & BMCR_AUTOEN != 0 {
        // NWay autonegotiation takes the highest-order common bit of the ANAR and ANLPAR
        // (i.e. best media advertised both by us and our link partner).
        if bmsr & BMSR_ACOMP == 0 {
            // Erg, still trying, I guess...
            publish(ctx, status, active | IFM_NONE);
            return;
        }

        let anlpar = ctx.phy_read(MII_ANAR) & ctx.phy_read(MII_ANLPAR);
        let sc = ctx.sc();
        let (gtcr, gtsr) = if sc.mii_flags & MIIF_HAVE_GTCR != 0
            && sc.mii_extcapabilities & (EXTSR_1000THDX | EXTSR_1000TFDX) != 0
        {
            (ctx.phy_read(MII_100T2CR), ctx.phy_read(MII_100T2SR))
        } else {
            (0, 0)
        };

        if gtcr & GTCR_ADV_1000TFDX != 0 && gtsr & GTSR_LP_1000TFDX != 0 {
            active |= IFM_1000_T | IFM_FDX;
        } else if gtcr & GTCR_ADV_1000THDX != 0 && gtsr & GTSR_LP_1000THDX != 0 {
            active |= IFM_1000_T | IFM_HDX;
        } else if anlpar & ANLPAR_TX_FD != 0 {
            active |= IFM_100_TX | IFM_FDX;
        } else if anlpar & ANLPAR_T4 != 0 {
            active |= IFM_100_T4 | IFM_HDX;
        } else if anlpar & ANLPAR_TX != 0 {
            active |= IFM_100_TX | IFM_HDX;
        } else if anlpar & ANLPAR_10_FD != 0 {
            active |= IFM_10_T | IFM_FDX;
        } else if anlpar & ANLPAR_10 != 0 {
            active |= IFM_10_T | IFM_HDX;
        } else {
            active |= IFM_NONE;
        }

        // mii_phy_flowstatus reads the PHY, not the media words: publish them first, as
        // the C's in-place updates have.
        publish(ctx, status, active);
        if active & IFM_FDX != 0 {
            active |= mii_phy_flowstatus(ctx);
        }

        if ifm_subtype(active) == IFM_1000_T && gtsr & GTSR_MS_RES != 0 {
            active |= IFM_ETH_MASTER;
        }
        publish(ctx, status, active);
    } else {
        publish(ctx, status, mii.cur_media());
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use sysdefs::net::if_media::IFM_AUTO;

    use super::*;
    use crate::dev::mii::mii::tests::{BMSR_10_100, NIC_OTHER, ids, machine, phy};
    use crate::dev::mii::mii::{BMSR_EXTSTAT, MII_EXTSR, mii_pollstat};

    /// The NWay table: BMSR, BMCR, ANAR, ANLPAR and the 1000baseT registers to the status
    /// and active words, as ukphy_subr.c resolves them.
    #[test]
    fn status_resolves_the_highest_common_media() {
        let m = machine(&NIC_OTHER);
        phy(m.bus, 0, ids(0x123456, 0x2a, 1), BMSR_10_100 | BMSR_EXTSTAT);
        m.bus.set(0, MII_EXTSR, EXTSR_1000TFDX | EXTSR_1000THDX);
        m.attach(IFM_ETHER | IFM_AUTO);
        let (up, auto) = (BMSR_LINK | BMSR_ACOMP, BMCR_AUTOEN);
        let ok = IFM_AVALID | IFM_ACTIVE;
        // (bmsr, bmcr, anar, anlpar, gtcr, gtsr) -> (status, active)
        let rows: [((i32, i32, i32, i32, i32, i32), (u64, u64)); 7] = [
            (
                (up, auto, ANLPAR_TX_FD | ANLPAR_10, ANLPAR_TX_FD, 0, 0),
                (ok, IFM_100_TX | IFM_FDX),
            ),
            (
                (up, auto, ANLPAR_10, ANLPAR_10 | ANLPAR_TX, 0, 0),
                (ok, IFM_10_T | IFM_HDX),
            ),
            (
                (up, auto | BMCR_LOOP, ANLPAR_T4, ANLPAR_T4, 0, 0),
                (ok, IFM_LOOP | IFM_100_T4 | IFM_HDX),
            ),
            (
                (
                    up,
                    auto,
                    0,
                    0,
                    GTCR_ADV_1000TFDX,
                    GTSR_LP_1000TFDX | GTSR_MS_RES,
                ),
                (ok, IFM_1000_T | IFM_FDX | IFM_ETH_MASTER),
            ),
            (
                (0, auto, ANLPAR_TX, ANLPAR_TX, 0, 0),
                (IFM_AVALID, IFM_NONE),
            ),
            ((up, BMCR_ISO, 0, 0, 0, 0), (0, IFM_NONE)),
            ((up, 0, 0, 0, 0, 0), (ok, IFM_AUTO)),
        ];
        for ((bmsr, bmcr, anar, anlpar, gtcr, gtsr), (status, active)) in rows {
            for (reg, v) in [
                (MII_BMSR, bmsr),
                (MII_BMCR, bmcr),
                (MII_ANAR, anar),
                (MII_ANLPAR, anlpar),
                (MII_100T2CR, gtcr),
                (MII_100T2SR, gtsr),
            ] {
                m.bus.set(0, reg, v);
            }
            let w = mii_pollstat(m.mii);
            assert_eq!(
                (w.mii_media_status, w.mii_media_active),
                (status, IFM_ETHER | active),
                "bmsr {bmsr:#x} bmcr {bmcr:#x} anlpar {anlpar:#x} gtsr {gtsr:#x}"
            );
        }
    }
}
/* </TESTS> */

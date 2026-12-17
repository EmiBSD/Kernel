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
 * Copyright (c) 2003
 *	Bill Paul <wpaul@windriver.com>.  All rights reserved.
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
 *	This product includes software developed by Bill Paul.
 * 4. Neither the name of the author nor the names of any co-contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY Bill Paul AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL Bill Paul OR THE VOICES IN HIS HEAD
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF
 * THE POSSIBILITY OF SUCH DAMAGE.
 *
 * $FreeBSD: rgephy.c,v 1.5 2004/05/30 17:57:40 phk Exp $
 */
/* </LICENSES> */

/* <CODE> */
//! `dev/mii/rgephy.c`: driver for the Realtek 8169S/8110S internal 10/100/1000 PHY and its
//! successors (RTL8211F, RTL8251) (`rgephy* at mii?`).
//!
//! Upstream: sys/dev/mii/rgephy.c @ 3ce1f3f79392
//! LZ: sys/dev/mii/rgephy.rs@e8249449d905
//!
//! ## Deviations
//! - `rgephys[]` is a slice without the terminator; the parent driver's name is compared as
//!   bytes (`cd_name`).
//! - `rgephy_service` returns `Result<(), Errno>`; `rgephy_mii_phy_auto` returns
//!   `Err(EJUSTRETURN)`, as the C's `EJUSTRETURN`. The `setit:` label of the media change is
//!   a match arm that computes the speed and ANAR for the three manual media.
//! - `rgephyreg.rs` keeps its registers `u32` and their bits `u16` (em(4)'s shared code uses
//!   them); here they are widened to the `int` the PHY accessors take.
//! - `PHY_SETBIT`/`PHY_CLRBIT` (local macros) are the closures `setbit`/`clrbit` of
//!   `rgephy_load_dspcode`.
//!
//! ## Redesign
//! - `rgephy_ca`, `rgephy_cd` and `rgephy_funcs` -> the unit type [`Rgephy`]: its
//!   [`Driver`] (the bus [`Mii`], the node's softc a [`MiiSoftc`], the static [`RGEPHY`])
//!   and its [`MiiPhy`] (`rgephy_service`, `rgephy_status`, `rgephy_reset`).
//! - Every function takes the PHY being served ([`MiiCtx`], mii_physubr.rs's shape); the
//!   attach is [`mii_phy_attach`] with this driver's work. `rgephy_status` builds the two
//!   words in locals and publishes them at its two ends.
//! - `RL_GMEDIASTAT` and its bits are re(4)'s (`rtl81x9reg`), taken as the `i32` register
//!   numbers and bits of the MII bus the PHY reads them through.

use crate::dev::ic::rtl81x9reg;
use sysdefs::base::errno::Errno;
use sysdefs::net::if_::IFF_UP;
use sysdefs::net::if_media::{
    IFM_10_T, IFM_100_TX, IFM_1000_T, IFM_ACTIVE, IFM_AUTO, IFM_AVALID, IFM_ETH_MASTER, IFM_ETHER,
    IFM_FDX, IFM_GMASK, IFM_HDX, IFM_LOOP, IFM_NONE, ifm_inst, ifm_subtype,
};

use crate::base::prf::printf;
use crate::dev::device::{DV_DULL, DevRef, Devclass, Driver, Ident, Match, Typed, UnitTable};
use crate::dev::mii::mii::{
    ANAR_10, ANAR_10_FD, ANAR_CSMA, ANAR_FC, ANAR_TX, ANAR_TX_FD, ANAR_X_PAUSE_ASYM, BMCR_AUTOEN,
    BMCR_FDX, BMCR_ISO, BMCR_LOOP, BMCR_PDOWN, BMCR_S10, BMCR_S100, BMCR_S1000, BMCR_STARTNEG,
    BMSR_ACOMP, BMSR_EXTSTAT, BMSR_LINK, BMSR_MEDIAMASK, EXTSR_MEDIAMASK, GTCR_ADV_1000TFDX,
    GTCR_ADV_1000THDX, GTCR_ADV_MS, GTCR_MAN_MS, GTSR_MS_RES, MII_100T2CR, MII_100T2SR, MII_ANAR,
    MII_BMCR, MII_BMSR, MII_EXTSR, bmsr_media_to_anar,
};
use crate::dev::mii::mii_physubr::{
    mii_phy_add_media, mii_phy_attach, mii_phy_detach, mii_phy_flowstatus, mii_phy_match,
    mii_phy_reset, mii_phy_status, mii_phy_update,
};
use crate::dev::mii::miidevs::{
    MII_MODEL_xxREALTEK_RTL8169S, MII_MODEL_xxREALTEK_RTL8211FVD, MII_MODEL_xxREALTEK_RTL8251,
    MII_OUI_REALTEK2, MII_OUI_xxREALTEK, MII_STR_xxREALTEK_RTL8169S, MII_STR_xxREALTEK_RTL8211FVD,
    MII_STR_xxREALTEK_RTL8251,
};
use crate::dev::mii::miivar::{
    MII_ANEGTICKS_GIGE, MII_MEDIACHG, MII_POLLSTAT, MII_TICK, MIIF_DOPAUSE, MIIF_NOISOLATE,
    MIIF_RXID, MIIF_SETDELAY, MIIF_TXID, Mii, MiiAttachArgs, MiiCtx, MiiPhy, MiiPhyEntry,
    MiiPhydesc, MiiSoftc, MiiWords, mii_model, mii_rev,
};
use crate::dev::mii::rgephyreg::{
    RGEPHY_8211F, RGEPHY_F_SR, RGEPHY_F_SR_FDX, RGEPHY_F_SR_LINK, RGEPHY_F_SR_SPEED_10MBPS,
    RGEPHY_F_SR_SPEED_100MBPS, RGEPHY_F_SR_SPEED_1000MBPS, RGEPHY_MIICR1, RGEPHY_MIICR1_TXDLY_EN,
    RGEPHY_MIICR2, RGEPHY_MIICR2_RXDLY_EN, RGEPHY_PS, RGEPHY_PS_PAGE_MII, RGEPHY_SR, RGEPHY_SR_FDX,
    RGEPHY_SR_LINK, RGEPHY_SR_SPEED_10MBPS, RGEPHY_SR_SPEED_100MBPS, RGEPHY_SR_SPEED_1000MBPS,
    rgephy_f_sr_speed, rgephy_sr_speed,
};
use crate::time::clock::delay;

/// `RL_GMEDIASTAT`: the 8169's media status register (`<dev/ic/rtl81x9reg.h>`).
const RL_GMEDIASTAT: i32 = rtl81x9reg::RL_GMEDIASTAT as i32;
/// `RL_GMEDIASTAT_FDX`.
const RL_GMEDIASTAT_FDX: i32 = rtl81x9reg::RL_GMEDIASTAT_FDX as i32;
/// `RL_GMEDIASTAT_LINK`.
const RL_GMEDIASTAT_LINK: i32 = rtl81x9reg::RL_GMEDIASTAT_LINK as i32;
/// `RL_GMEDIASTAT_10MBPS`.
const RL_GMEDIASTAT_10MBPS: i32 = rtl81x9reg::RL_GMEDIASTAT_10MBPS as i32;
/// `RL_GMEDIASTAT_100MBPS`.
const RL_GMEDIASTAT_100MBPS: i32 = rtl81x9reg::RL_GMEDIASTAT_100MBPS as i32;
/// `RL_GMEDIASTAT_1000MBPS`.
const RL_GMEDIASTAT_1000MBPS: i32 = rtl81x9reg::RL_GMEDIASTAT_1000MBPS as i32;

/// `RGEPHY_8211F` as the `int` `mii_rev` is compared with.
const REV_8211F: i32 = RGEPHY_8211F as i32;

/// `rgephy_ca`, `rgephy_cd` and `rgephy_funcs`: the driver.
pub struct Rgephy;

/// rgephy(4)'s attachment, for the `cfdata[]` rows.
pub static RGEPHY: Typed<Rgephy> = Typed::NEW;

/// `rgephy_cd`'s units.
static RGEPHY_UNITS: UnitTable = UnitTable::new();

/// `rgephys[]`.
static RGEPHYS: [MiiPhydesc; 4] = [
    MiiPhydesc {
        mpd_oui: MII_OUI_REALTEK2,
        mpd_model: MII_MODEL_xxREALTEK_RTL8169S,
        mpd_name: MII_STR_xxREALTEK_RTL8169S,
    },
    MiiPhydesc {
        mpd_oui: MII_OUI_xxREALTEK,
        mpd_model: MII_MODEL_xxREALTEK_RTL8169S,
        mpd_name: MII_STR_xxREALTEK_RTL8169S,
    },
    MiiPhydesc {
        mpd_oui: MII_OUI_xxREALTEK,
        mpd_model: MII_MODEL_xxREALTEK_RTL8251,
        mpd_name: MII_STR_xxREALTEK_RTL8251,
    },
    MiiPhydesc {
        mpd_oui: MII_OUI_xxREALTEK,
        mpd_model: MII_MODEL_xxREALTEK_RTL8211FVD,
        mpd_name: MII_STR_xxREALTEK_RTL8211FVD,
    },
];

impl Driver for Rgephy {
    const NAME: &'static [u8] = b"rgephy";
    const CLASS: Devclass = DV_DULL;
    type Bus = Mii;
    type Softc = MiiSoftc;
    fn units() -> &'static UnitTable {
        &RGEPHY_UNITS
    }
    fn softc(_id: &Ident<'_>) -> MiiSoftc {
        MiiSoftc::new()
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, ma: &MiiAttachArgs) -> i32 {
        rgephymatch(ma)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, _sc: &MiiSoftc, ma: &MiiAttachArgs) {
        rgephyattach(dev, ma);
    }
    fn detach(dev: &DevRef, sc: &MiiSoftc, flags: i32) -> Result<(), Errno> {
        mii_phy_detach(dev, sc, flags)
    }
}

impl MiiPhy for Rgephy {
    fn service(&self, ctx: &mut MiiCtx<'_>, cmd: i32) -> Result<(), Errno> {
        rgephy_service(ctx, cmd)
    }
    fn status(&self, ctx: &mut MiiCtx<'_>) {
        rgephy_status(ctx);
    }
    fn reset(&self, ctx: &mut MiiCtx<'_>) {
        rgephy_reset(ctx);
    }
}

/// Whether the parent is re(4) or ure(4), whose MAC reports the link in `RL_GMEDIASTAT`.
fn parent_is_re(sc: &MiiPhyEntry) -> bool {
    sc.parent_name == b"re" || sc.parent_name == b"ure"
}

/// Whether the PHY is an RTL8211F, which has its own status register.
fn is_8211f(sc: &MiiPhyEntry) -> bool {
    sc.mii_model == MII_MODEL_xxREALTEK_RTL8211FVD as i32
        || (sc.mii_model == MII_MODEL_xxREALTEK_RTL8169S as i32 && sc.mii_rev == REV_8211F)
}

/// `rgephymatch`.
pub fn rgephymatch(ma: &MiiAttachArgs) -> i32 {
    if mii_phy_match(ma, &RGEPHYS).is_some() {
        return 10;
    }

    0
}

/// `rgephyattach`.
pub fn rgephyattach(dev: &DevRef, ma: &MiiAttachArgs) {
    // The match succeeded, so the PHY is in the table.
    let name = mii_phy_match(ma, &RGEPHYS).map_or("?", |mpd| mpd.mpd_name);
    printf(format_args!(": {}, rev. {}\n", name, mii_rev(ma.mii_id2)));

    mii_phy_attach(dev, ma, &Rgephy, |ctx| {
        let sc = ctx.sc();
        sc.mii_model = mii_model(ma.mii_id2);
        sc.mii_rev = mii_rev(ma.mii_id2);
        sc.mii_anegticks = MII_ANEGTICKS_GIGE;

        sc.mii_flags |= MIIF_NOISOLATE;

        let caps = ctx.phy_read(MII_BMSR) & ma.mii_capmask;
        ctx.sc().mii_capabilities = caps;

        if caps & BMSR_EXTSTAT != 0 {
            let ext = ctx.phy_read(MII_EXTSR);
            ctx.sc().mii_extcapabilities = ext;
        }
        let ext = ctx.sc().mii_extcapabilities;
        if caps & BMSR_MEDIAMASK != 0 || ext & EXTSR_MEDIAMASK != 0 {
            mii_phy_add_media(ctx);
        }

        if is_8211f(ctx.sc()) {
            rgephy_init_rtl8211f(ctx);
        }

        ctx.phy_reset();
    });
}

/// `rgephy_service`.
pub fn rgephy_service(ctx: &mut MiiCtx<'_>, cmd: i32) -> Result<(), Errno> {
    let mii = ctx.mii();
    let ife_media = mii.cur_media();
    let inst = ctx.sc().mii_inst;

    match cmd {
        MII_POLLSTAT => {
            // If we're not polling our PHY instance, just return.
            if ifm_inst(ife_media) != inst {
                return Ok(());
            }
        }

        MII_MEDIACHG => {
            // If the media indicates a different PHY instance, isolate ourselves.
            if ifm_inst(ife_media) != inst {
                let reg = ctx.phy_read(MII_BMCR);
                ctx.phy_write(MII_BMCR, reg | BMCR_ISO);
                return Ok(());
            }

            // If the interface is not up, don't do anything.
            if mii.ifp().if_flags.get() & IFF_UP != 0 {
                ctx.phy_reset(); // XXX hardware bug work-around

                let mut anar = ctx.phy_read(MII_ANAR);
                anar &= !(ANAR_TX_FD | ANAR_TX | ANAR_10_FD | ANAR_10);

                let subtype = ifm_subtype(ife_media);
                let setit = match subtype {
                    IFM_AUTO => {
                        let _ = rgephy_mii_phy_auto(ctx);
                        None
                    }
                    IFM_1000_T => Some(BMCR_S1000),
                    IFM_100_TX => {
                        anar |= ANAR_TX_FD | ANAR_TX;
                        Some(BMCR_S100)
                    }
                    IFM_10_T => {
                        anar |= ANAR_10_FD | ANAR_10;
                        Some(BMCR_S10)
                    }
                    // #if 0: IFM_NONE: PHY_WRITE(sc, MII_BMCR, BMCR_ISO|BMCR_PDOWN);
                    _ => return Err(Errno::EINVAL),
                };

                if let Some(mut speed) = setit {
                    let mut gig = 0;
                    rgephy_loop(ctx);
                    if (ife_media & IFM_GMASK) == IFM_FDX {
                        speed |= BMCR_FDX;
                        if subtype == IFM_1000_T {
                            gig = GTCR_ADV_1000TFDX;
                        }
                        anar &= !(ANAR_TX | ANAR_10);
                    } else {
                        if subtype == IFM_1000_T {
                            gig = GTCR_ADV_1000THDX;
                        }
                        anar &= !(ANAR_TX_FD | ANAR_10_FD);
                    }

                    if subtype == IFM_1000_T && mii.mii_media.ifm_media.get() & IFM_ETH_MASTER != 0
                    {
                        gig |= GTCR_MAN_MS | GTCR_ADV_MS;
                    }

                    ctx.phy_write(MII_100T2CR, gig);
                    ctx.phy_write(MII_BMCR, speed | BMCR_AUTOEN | BMCR_STARTNEG);
                    ctx.phy_write(MII_ANAR, anar);
                }
            }
        }

        MII_TICK => {
            // If we're not currently selected, just return.
            if ifm_inst(ife_media) != inst {
                return Ok(());
            }

            // Is the interface even up?
            if mii.ifp().if_flags.get() & IFF_UP == 0 {
                return Ok(());
            }

            // Only used for autonegotiation.
            if ifm_subtype(ife_media) == IFM_AUTO {
                rgephy_tick_autoneg(ctx);
            }
        }

        _ => {}
    }

    // Update the media status.
    mii_phy_status(ctx);

    // Callback if something changed. Note that we need to poke the DSP on the Realtek PHYs
    // if the media changes.
    let (sc, words) = ctx.parts();
    if sc.mii_media_active != words.mii_media_active
        || sc.mii_media_status != words.mii_media_status
        || cmd == MII_MEDIACHG
    {
        rgephy_load_dspcode(ctx);
    }

    // Callback if something changed.
    mii_phy_update(ctx, cmd);

    Ok(())
}

/// `rgephy_service`'s `MII_TICK` work while autonegotiating: check to see if we have link.
/// If we do, we don't need to restart the autonegotiation process. Read the BMSR twice in
/// case it's latched. Only retry autonegotiation every mii_anegticks seconds.
fn rgephy_tick_autoneg(ctx: &mut MiiCtx<'_>) {
    if parent_is_re(ctx.sc()) {
        let reg = ctx.phy_read(RL_GMEDIASTAT);
        if reg & RL_GMEDIASTAT_LINK != 0 {
            ctx.sc().mii_ticks = 0;
            return;
        }
    } else if is_8211f(ctx.sc()) {
        let reg = ctx.phy_read(RGEPHY_F_SR as i32);
        if reg & i32::from(RGEPHY_F_SR_LINK) != 0 {
            // The C has no `break` here: the count, zeroed, is counted to 1, which never
            // reaches the retry, so the link is kept as with one.
            ctx.sc().mii_ticks = 0;
        }
    } else {
        let reg = ctx.phy_read(RGEPHY_SR as i32);
        if reg & i32::from(RGEPHY_SR_LINK) != 0 {
            ctx.sc().mii_ticks = 0;
            return;
        }
    }

    let sc = ctx.sc();
    sc.mii_ticks += 1;
    if sc.mii_ticks <= sc.mii_anegticks {
        return;
    }

    sc.mii_ticks = 0;
    let _ = rgephy_mii_phy_auto(ctx);
}

/// `rgephy_status`.
pub fn rgephy_status(ctx: &mut MiiCtx<'_>) {
    let mut status = IFM_AVALID;
    let mut active = IFM_ETHER;
    let publish = |ctx: &mut MiiCtx<'_>, status: u64, active: u64| {
        *ctx.words() = MiiWords {
            mii_media_status: status,
            mii_media_active: active,
        };
    };
    let re = parent_is_re(ctx.sc());
    let f = is_8211f(ctx.sc());

    let link = if re {
        ctx.phy_read(RL_GMEDIASTAT) & RL_GMEDIASTAT_LINK != 0
    } else if f {
        ctx.phy_read(RGEPHY_F_SR as i32) & i32::from(RGEPHY_F_SR_LINK) != 0
    } else {
        ctx.phy_read(RGEPHY_SR as i32) & i32::from(RGEPHY_SR_LINK) != 0
    };
    if link {
        status |= IFM_ACTIVE;
    }

    let bmsr = ctx.phy_read(MII_BMSR);

    let bmcr = ctx.phy_read(MII_BMCR);

    if bmcr & BMCR_LOOP != 0 {
        active |= IFM_LOOP;
    }

    if bmcr & BMCR_AUTOEN != 0 && bmsr & BMSR_ACOMP == 0 {
        // Erg, still trying, I guess...
        publish(ctx, status, active | IFM_NONE);
        return;
    }

    // The speed, and whether the link is full duplex.
    let fdx = if re {
        let bmsr = ctx.phy_read(RL_GMEDIASTAT);
        if bmsr & RL_GMEDIASTAT_1000MBPS != 0 {
            active |= IFM_1000_T;
        } else if bmsr & RL_GMEDIASTAT_100MBPS != 0 {
            active |= IFM_100_TX;
        } else if bmsr & RL_GMEDIASTAT_10MBPS != 0 {
            active |= IFM_10_T;
        }
        bmsr & RL_GMEDIASTAT_FDX != 0
    } else if f {
        let bmsr = ctx.phy_read(RGEPHY_F_SR as i32) as u16;
        let speed = rgephy_f_sr_speed(bmsr);
        if speed == RGEPHY_F_SR_SPEED_1000MBPS {
            active |= IFM_1000_T;
        } else if speed == RGEPHY_F_SR_SPEED_100MBPS {
            active |= IFM_100_TX;
        } else if speed == RGEPHY_F_SR_SPEED_10MBPS {
            active |= IFM_10_T;
        }
        bmsr & RGEPHY_F_SR_FDX != 0
    } else {
        let bmsr = ctx.phy_read(RGEPHY_SR as i32) as u16;
        let speed = rgephy_sr_speed(bmsr);
        if speed == RGEPHY_SR_SPEED_1000MBPS {
            active |= IFM_1000_T;
        } else if speed == RGEPHY_SR_SPEED_100MBPS {
            active |= IFM_100_TX;
        } else if speed == RGEPHY_SR_SPEED_10MBPS {
            active |= IFM_10_T;
        }
        bmsr & RGEPHY_SR_FDX != 0
    };

    if fdx {
        active |= mii_phy_flowstatus(ctx) | IFM_FDX;
    } else {
        active |= IFM_HDX;
    }

    let gtsr = ctx.phy_read(MII_100T2SR);
    if ifm_subtype(active) == IFM_1000_T && gtsr & GTSR_MS_RES != 0 {
        active |= IFM_ETH_MASTER;
    }
    publish(ctx, status, active);
}

/// `rgephy_mii_phy_auto`: restarts autonegotiation; always `EJUSTRETURN`.
pub fn rgephy_mii_phy_auto(ctx: &mut MiiCtx<'_>) -> Result<(), Errno> {
    rgephy_loop(ctx);
    ctx.phy_reset();

    let sc = ctx.sc();
    let mut anar = bmsr_media_to_anar(sc.mii_capabilities) | ANAR_CSMA;
    if sc.mii_flags & MIIF_DOPAUSE != 0 {
        anar |= ANAR_FC | ANAR_X_PAUSE_ASYM;
    }

    ctx.phy_write(MII_ANAR, anar);
    delay(1000);
    ctx.phy_write(MII_100T2CR, GTCR_ADV_1000THDX | GTCR_ADV_1000TFDX);
    delay(1000);
    ctx.phy_write(MII_BMCR, BMCR_AUTOEN | BMCR_STARTNEG);
    delay(100);

    Err(Errno::EJUSTRETURN)
}

/// `rgephy_loop`: powers an early RTL8169S PHY down, then waits for the link to drop.
pub fn rgephy_loop(ctx: &mut MiiCtx<'_>) {
    let sc = ctx.sc();
    if sc.mii_model == MII_MODEL_xxREALTEK_RTL8169S as i32 && sc.mii_rev < 2 {
        ctx.phy_write(MII_BMCR, BMCR_PDOWN);
        delay(1000);
    }

    for _ in 0..15000 {
        let bmsr = ctx.phy_read(MII_BMSR);
        if bmsr & BMSR_LINK == 0 {
            break;
        }
        delay(10);
    }
}

/// `rgephy_init_rtl8211f`: the RTL8211F's RGMII delays, when the parent asks for them.
pub fn rgephy_init_rtl8211f(ctx: &mut MiiCtx<'_>) {
    let flags = ctx.sc().mii_flags;
    if flags & MIIF_SETDELAY != 0 {
        // save page
        let page = ctx.phy_read(RGEPHY_PS as i32);
        ctx.phy_write(RGEPHY_PS as i32, i32::from(RGEPHY_PS_PAGE_MII));

        let mut val = ctx.phy_read(RGEPHY_MIICR1 as i32);
        if flags & MIIF_TXID != 0 {
            val |= i32::from(RGEPHY_MIICR1_TXDLY_EN);
        } else {
            val &= !i32::from(RGEPHY_MIICR1_TXDLY_EN);
        }
        ctx.phy_write(RGEPHY_MIICR1 as i32, val);

        let mut val = ctx.phy_read(RGEPHY_MIICR2 as i32);
        if flags & MIIF_RXID != 0 {
            val |= i32::from(RGEPHY_MIICR2_RXDLY_EN);
        } else {
            val &= !i32::from(RGEPHY_MIICR2_RXDLY_EN);
        }
        ctx.phy_write(RGEPHY_MIICR2 as i32, val);

        // restore page
        ctx.phy_write(RGEPHY_PS as i32, page);
    }
}

/// `rgephy_load_dspcode`: initialize Realtek PHY per the datasheet. The DSP in the PHYs of
/// existing revisions of the 8169S/8110S chips need to be tuned in order to reliably
/// negotiate a 1000Mbps link. This is only needed for rev 0 and rev 1 of the PHY. Later
/// versions work without any fixups.
pub fn rgephy_load_dspcode(ctx: &mut MiiCtx<'_>) {
    let sc = ctx.sc();
    if sc.mii_model != MII_MODEL_xxREALTEK_RTL8169S as i32 || sc.mii_rev > 1 {
        return;
    }

    let ctx: &MiiCtx<'_> = ctx;
    let setbit = |y: i32, z: i32| ctx.phy_write(y, ctx.phy_read(y) | z);
    let clrbit = |y: i32, z: i32| ctx.phy_write(y, ctx.phy_read(y) & !z);

    ctx.phy_write(31, 0x0001);
    ctx.phy_write(21, 0x1000);
    ctx.phy_write(24, 0x65C7);
    clrbit(4, 0x0800);
    let val = ctx.phy_read(4) & 0xFFF;
    ctx.phy_write(4, val);
    ctx.phy_write(3, 0x00A1);
    ctx.phy_write(2, 0x0008);
    ctx.phy_write(1, 0x1020);
    ctx.phy_write(0, 0x1000);
    setbit(4, 0x0800);
    clrbit(4, 0x0800);
    let val = (ctx.phy_read(4) & 0xFFF) | 0x7000;
    ctx.phy_write(4, val);
    ctx.phy_write(3, 0xFF41);
    ctx.phy_write(2, 0xDE60);
    ctx.phy_write(1, 0x0140);
    ctx.phy_write(0, 0x0077);
    let val = (ctx.phy_read(4) & 0xFFF) | 0xA000;
    ctx.phy_write(4, val);
    ctx.phy_write(3, 0xDF01);
    ctx.phy_write(2, 0xDF20);
    ctx.phy_write(1, 0xFF95);
    ctx.phy_write(0, 0xFA00);
    let val = (ctx.phy_read(4) & 0xFFF) | 0xB000;
    ctx.phy_write(4, val);
    ctx.phy_write(3, 0xFF41);
    ctx.phy_write(2, 0xDE20);
    ctx.phy_write(1, 0x0140);
    ctx.phy_write(0, 0x00BB);
    let val = (ctx.phy_read(4) & 0xFFF) | 0xF000;
    ctx.phy_write(4, val);
    ctx.phy_write(3, 0xDF01);
    ctx.phy_write(2, 0xDF20);
    ctx.phy_write(1, 0xFF95);
    ctx.phy_write(0, 0xBF00);
    setbit(4, 0x0800);
    clrbit(4, 0x0800);
    ctx.phy_write(31, 0x0000);

    delay(40);
}

/// `rgephy_reset`.
pub fn rgephy_reset(ctx: &mut MiiCtx<'_>) {
    mii_phy_reset(ctx);
    delay(1000);
    rgephy_load_dspcode(ctx);
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::dev::mii::mii::tests::{BMSR_10_100, NIC_OTHER, NIC_RE, ids, machine, phy};
    use crate::dev::mii::mii::{EXTSR_1000TFDX, mii_pollstat};

    /// An RTL8169S rev. 2 (no DSP fixup) attached as rgephy(4) with 1000baseT media.
    fn rtl8169s(m: &crate::dev::mii::mii::tests::Machine) {
        phy(
            m.bus,
            1,
            ids(MII_OUI_xxREALTEK, MII_MODEL_xxREALTEK_RTL8169S, 2),
            BMSR_10_100 | BMSR_EXTSTAT,
        );
        m.bus.set(1, MII_EXTSR, EXTSR_1000TFDX);
        m.attach(IFM_ETHER | IFM_AUTO);
        assert_eq!(m.with(1, |e| e.dev.driver().name()), b"rgephy");
        assert_eq!(
            m.with(1, |e| (e.mii_model, e.mii_rev, e.mii_anegticks)),
            (0x11, 2, MII_ANEGTICKS_GIGE)
        );
    }

    /// Below re(4) the link, the speed and the duplex come from the MAC's
    /// `RL_GMEDIASTAT`; the master bit from the 1000baseT status.
    #[test]
    fn rgephy_status_below_re_reads_the_mac() {
        let m = machine(&NIC_RE);
        rtl8169s(&m);
        let ok = IFM_AVALID | IFM_ACTIVE;
        // (gmediastat, bmsr, bmcr, gtsr) -> (status, active)
        let rows = [
            (
                (
                    RL_GMEDIASTAT_LINK | RL_GMEDIASTAT_1000MBPS | RL_GMEDIASTAT_FDX,
                    BMSR_ACOMP,
                    BMCR_AUTOEN,
                    GTSR_MS_RES,
                ),
                (ok, IFM_1000_T | IFM_FDX | IFM_ETH_MASTER),
            ),
            (
                (
                    RL_GMEDIASTAT_LINK | RL_GMEDIASTAT_100MBPS,
                    BMSR_ACOMP,
                    BMCR_AUTOEN,
                    0,
                ),
                (ok, IFM_100_TX | IFM_HDX),
            ),
            (
                (
                    RL_GMEDIASTAT_LINK | RL_GMEDIASTAT_10MBPS | RL_GMEDIASTAT_FDX,
                    0,
                    0,
                    0,
                ),
                (ok, IFM_10_T | IFM_FDX),
            ),
            ((0, 0, BMCR_AUTOEN, 0), (IFM_AVALID, IFM_NONE)),
        ];
        for ((gm, bmsr, bmcr, gtsr), (status, active)) in rows {
            m.bus.set(1, RL_GMEDIASTAT, gm);
            m.bus.set(1, MII_BMSR, bmsr);
            m.bus.set(1, MII_BMCR, bmcr);
            m.bus.set(1, MII_100T2SR, gtsr);
            let w = mii_pollstat(m.mii);
            assert_eq!(
                (w.mii_media_status, w.mii_media_active),
                (status, IFM_ETHER | active),
                "gmediastat {gm:#x}"
            );
        }
    }

    /// Below another driver the PHY's own status register (`RGEPHY_SR`) answers.
    #[test]
    fn rgephy_status_below_another_driver_reads_the_phy() {
        let m = machine(&NIC_OTHER);
        rtl8169s(&m);
        let sr = i32::from(RGEPHY_SR_LINK | RGEPHY_SR_SPEED_100MBPS | RGEPHY_SR_FDX);
        m.bus.set(1, RGEPHY_SR as i32, sr);
        m.bus.set(1, MII_BMSR, BMSR_ACOMP);
        m.bus.set(1, MII_BMCR, BMCR_AUTOEN);
        let w = mii_pollstat(m.mii);
        assert_eq!(w.mii_media_status, IFM_AVALID | IFM_ACTIVE);
        assert_eq!(w.mii_media_active, IFM_ETHER | IFM_100_TX | IFM_FDX);

        m.bus
            .set(1, RGEPHY_SR as i32, i32::from(RGEPHY_SR_SPEED_1000MBPS));
        let w = mii_pollstat(m.mii);
        assert_eq!(w.mii_media_status, IFM_AVALID);
        assert_eq!(w.mii_media_active, IFM_ETHER | IFM_1000_T | IFM_HDX);
    }
}
/* </TESTS> */

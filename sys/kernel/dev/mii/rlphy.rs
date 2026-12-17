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
 * Copyright (c) 1998, 1999 Jason L. Wright (jason@thought.net)
 * All rights reserved.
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
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT,
 * INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
 * STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN
 * ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! `dev/mii/rlphy.c`: driver for the internal PHY found on RTL8139 based nics (`rlphy* at
//! mii?`), based on drivers for the 'exphy' (Internal 3Com phys) and 'nsphy' (National
//! Semiconductor DP83840).
//!
//! Upstream: sys/dev/mii/rlphy.c @ 3ce1f3f79392
//! LZ: sys/dev/mii/rlphy.rs@e8249449d905
//!
//! QEMU's `rtl8139` is an 8139C+: re(4) presents its PHY at address 0 with zero ID registers,
//! which only this driver (at priority 5, below a PHY it knows) and ukphy(4) take.
//!
//! ## Deviations
//! - `rlphys[]` is a slice without the `{ 0, 0, NULL }` terminator; the parent driver's name
//!   is compared as bytes (`cd_name`).
//! - `rlphy_service` returns `Result<(), Errno>`. Its media change ends when the PHY left
//!   while `mii_phy_auto` slept (docs/OPENBSD_BUGS.md row 1209).
//! - A manual media writes to BMCR the bits of its `mii_media_table[]` entry, the index
//!   `mii_phy_add_media` stored in the media entry's data, as `mii_phy_setmedia` does; the C
//!   writes the index itself (rlphy.c:189, "BMCR data is stored in the ifmedia entry"),
//!   which left the PHY at 10 Mb/s half duplex without autonegotiation whatever was chosen
//!   (docs/OPENBSD_BUGS.md row 1210, fixed by the user's decision of 2026-12-17). What
//!   changes for userland: `ifconfig re0 media 100baseTX mediaopt full-duplex` (or any
//!   manual media) now sets the PHY to that speed and duplex, so the link, its traffic and
//!   the active media `ifconfig` reports follow the media chosen, where OpenBSD's PHY stays
//!   at 10baseT half duplex; `media autoselect` is unchanged.
//!
//! ## Redesign
//! - `rlphy_ca`, `rlphy_cd` and `rlphy_funcs` -> the unit type [`Rlphy`]: its
//!   [`Driver`] (the bus [`Mii`], the node's softc a [`MiiSoftc`], the static [`RLPHY`]) and
//!   its [`MiiPhy`] (`rlphy_service`, `rlphy_status`, `mii_phy_reset`).
//! - The service and the status take the PHY being served ([`MiiCtx`], mii_physubr.rs's
//!   shape); the attach is [`mii_phy_attach`] with this driver's work.
//! - `RL_MEDIASTAT` and `RL_MEDIASTAT_SPEED10` are re(4)'s (`rtl81x9reg`), taken as the
//!   `i32` register numbers and bits of the MII bus the PHY reads them through.

use crate::dev::ic::rtl81x9reg;
use sysdefs::base::errno::Errno;
use sysdefs::net::if_::IFF_UP;
use sysdefs::net::if_media::{
    IFM_10_T, IFM_100_T4, IFM_100_TX, IFM_ACTIVE, IFM_AUTO, IFM_AVALID, IFM_ETHER, IFM_FDX,
    IFM_HDX, IFM_LOOP, IFM_NONE, ifm_inst, ifm_subtype,
};

use crate::assert::kpanic;
use crate::base::prf::printf;
use crate::dev::device::{
    DV_DULL, DVF_ACTIVE, DevRef, Devclass, Driver, Ident, Match, Typed, UnitTable,
};
use crate::dev::mii::mii::{
    ANLPAR_10, ANLPAR_10_FD, ANLPAR_T4, ANLPAR_TX, ANLPAR_TX_FD, BMCR_AUTOEN, BMCR_ISO, BMCR_LOOP,
    BMSR_ACOMP, BMSR_LINK, BMSR_MEDIAMASK, MII_ANAR, MII_ANLPAR, MII_BMCR, MII_BMSR,
};
use crate::dev::mii::mii_physubr::{
    MII_MEDIA_TABLE, mii_anar, mii_phy_add_media, mii_phy_attach, mii_phy_auto, mii_phy_detach,
    mii_phy_down, mii_phy_match, mii_phy_reset, mii_phy_status, mii_phy_update,
};
use crate::dev::mii::miidevs::{
    MII_MODEL_ICPLUS_IP101, MII_MODEL_REALTEK_RTL8201L, MII_MODEL_xxREALTEK_RTL8201E,
    MII_MODEL_xxREALTEK_RTL8201F, MII_OUI_ICPLUS, MII_OUI_REALTEK, MII_OUI_xxREALTEK,
    MII_STR_ICPLUS_IP101, MII_STR_REALTEK_RTL8201L, MII_STR_xxREALTEK_RTL8201E,
    MII_STR_xxREALTEK_RTL8201F,
};
use crate::dev::mii::miivar::{
    MII_DOWN, MII_MEDIACHG, MII_TICK, MIIF_NOISOLATE, Mii, MiiAttachArgs, MiiCtx, MiiPhy,
    MiiPhydesc, MiiSoftc, MiiWords, mii_model, mii_oui, mii_rev,
};

/// `RL_MEDIASTAT`: the 8139's media status register (`<dev/ic/rtl81x9reg.h>`).
const RL_MEDIASTAT: i32 = rtl81x9reg::RL_MEDIASTAT as i32;
/// `RL_MEDIASTAT_SPEED10`.
const RL_MEDIASTAT_SPEED10: i32 = rtl81x9reg::RL_MEDIASTAT_SPEED10 as i32;

/// `rlphy_ca`, `rlphy_cd` and `rlphy_funcs`: the driver.
pub struct Rlphy;

/// rlphy(4)'s attachment, for the `cfdata[]` rows.
pub static RLPHY: Typed<Rlphy> = Typed::NEW;

/// `rlphy_cd`'s units.
static RLPHY_UNITS: UnitTable = UnitTable::new();

/// `rlphys[]`.
static RLPHYS: [MiiPhydesc; 4] = [
    MiiPhydesc {
        mpd_oui: MII_OUI_REALTEK,
        mpd_model: MII_MODEL_REALTEK_RTL8201L,
        mpd_name: MII_STR_REALTEK_RTL8201L,
    },
    MiiPhydesc {
        mpd_oui: MII_OUI_xxREALTEK,
        mpd_model: MII_MODEL_xxREALTEK_RTL8201E,
        mpd_name: MII_STR_xxREALTEK_RTL8201E,
    },
    MiiPhydesc {
        mpd_oui: MII_OUI_xxREALTEK,
        mpd_model: MII_MODEL_xxREALTEK_RTL8201F,
        mpd_name: MII_STR_xxREALTEK_RTL8201F,
    },
    MiiPhydesc {
        mpd_oui: MII_OUI_ICPLUS,
        mpd_model: MII_MODEL_ICPLUS_IP101,
        mpd_name: MII_STR_ICPLUS_IP101,
    },
];

impl Driver for Rlphy {
    const NAME: &'static [u8] = b"rlphy";
    const CLASS: Devclass = DV_DULL;
    type Bus = Mii;
    type Softc = MiiSoftc;
    fn units() -> &'static UnitTable {
        &RLPHY_UNITS
    }
    fn softc(_id: &Ident<'_>) -> MiiSoftc {
        MiiSoftc::new()
    }
    fn probe(parent: Option<&DevRef>, _m: &Match, ma: &MiiAttachArgs) -> i32 {
        rlphymatch(parent, ma)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, _sc: &MiiSoftc, ma: &MiiAttachArgs) {
        rlphyattach(dev, ma);
    }
    fn detach(dev: &DevRef, sc: &MiiSoftc, flags: i32) -> Result<(), Errno> {
        mii_phy_detach(dev, sc, flags)
    }
}

impl MiiPhy for Rlphy {
    fn service(&self, ctx: &mut MiiCtx<'_>, cmd: i32) -> Result<(), Errno> {
        rlphy_service(ctx, cmd)
    }
    fn status(&self, ctx: &mut MiiCtx<'_>) {
        rlphy_status(ctx);
    }
    fn reset(&self, ctx: &mut MiiCtx<'_>) {
        mii_phy_reset(ctx);
    }
}

/// `cd_name` of the parent's driver, `""` for a root.
fn devname(parent: Option<&DevRef>) -> &'static [u8] {
    parent.map_or(&b""[..], |p| p.driver().name())
}

/// `rlphymatch`.
pub fn rlphymatch(parent: Option<&DevRef>, ma: &MiiAttachArgs) -> i32 {
    let devname = devname(parent);

    if mii_phy_match(ma, &RLPHYS).is_some() {
        return 10;
    }

    if mii_oui(ma.mii_id1, ma.mii_id2) != 0 || mii_model(ma.mii_id2) != 0 {
        return 0;
    }

    if devname != b"re" && devname != b"rl" {
        return 0;
    }

    // A "real" phy should get preference, but on the 8139 there is no phyid register.
    5
}

/// `rlphyattach`.
pub fn rlphyattach(dev: &DevRef, ma: &MiiAttachArgs) {
    match mii_phy_match(ma, &RLPHYS) {
        Some(mpd) => printf(format_args!(
            ": {}, rev. {}\n",
            mpd.mpd_name,
            mii_rev(ma.mii_id2)
        )),
        None => printf(format_args!(": RTL internal PHY\n")),
    }

    mii_phy_attach(dev, ma, &Rlphy, |ctx| {
        ctx.sc().mii_flags |= MIIF_NOISOLATE;

        ctx.phy_reset();

        let caps = ctx.phy_read(MII_BMSR) & ma.mii_capmask;
        ctx.sc().mii_capabilities = caps;
        if caps & BMSR_MEDIAMASK != 0 {
            mii_phy_add_media(ctx);
        }
    });
}

/// `rlphy_service`.
pub fn rlphy_service(ctx: &mut MiiCtx<'_>, cmd: i32) -> Result<(), Errno> {
    if ctx.sc().dev.flags() & DVF_ACTIVE == 0 {
        return Err(Errno::ENXIO);
    }

    let mii = ctx.mii();
    let ife_media = mii.cur_media();

    // Can't isolate the RTL8139 phy, so it has to be the only one.
    if ifm_inst(ife_media) != ctx.sc().mii_inst {
        kpanic(format_args!("rlphy_service: attempt to isolate phy"));
    }

    match cmd {
        MII_MEDIACHG => {
            // If the interface is not up, don't do anything.
            if mii.ifp().if_flags.get() & IFF_UP != 0 {
                match ifm_subtype(ife_media) {
                    IFM_AUTO => {
                        // If we're already in auto mode, just return.
                        if ctx.phy_read(MII_BMCR) & BMCR_AUTOEN != 0 {
                            return Ok(());
                        }
                        let _ = mii_phy_auto(ctx, false);
                        if !ctx.present() {
                            // Detached while autonegotiation slept.
                            return Ok(());
                        }
                    }
                    IFM_100_T4 => {
                        // XXX Not supported as a manual setting right now.
                        return Err(Errno::EINVAL);
                    }
                    _ => {
                        // The ifmedia entry holds the media table's index; BMCR takes
                        // that entry's bits (the C writes the index, row 1210).
                        let Some(mm) = MII_MEDIA_TABLE.get(mii.cur_data() as usize) else {
                            kpanic(format_args!("rlphy_service: media table index"));
                        };
                        ctx.phy_write(MII_ANAR, mii_anar(ife_media));
                        ctx.phy_write(MII_BMCR, mm.mm_bmcr);
                    }
                }
            }
        }

        MII_TICK => {
            // Is the interface even up?
            if mii.ifp().if_flags.get() & IFF_UP == 0 {
                return Ok(());
            }

            // The Realtek PHY's autonegotiation doesn't need to be kicked; it continues in
            // the background.
        }

        MII_DOWN => {
            mii_phy_down(ctx);
            return Ok(());
        }

        // MII_POLLSTAT, and any other command: only the status below.
        _ => {}
    }

    // Update the media status.
    mii_phy_status(ctx);

    // Callback if something changed.
    mii_phy_update(ctx, cmd);
    Ok(())
}

/// `rlphy_status`.
pub fn rlphy_status(ctx: &mut MiiCtx<'_>) {
    let parent = ctx.sc().parent_name;
    let mii = ctx.mii();

    let mut status = IFM_AVALID;
    let mut active = IFM_ETHER;

    let bmsr = ctx.phy_read(MII_BMSR) | ctx.phy_read(MII_BMSR);
    if bmsr & BMSR_LINK != 0 {
        status |= IFM_ACTIVE;
    }

    let bmcr = ctx.phy_read(MII_BMCR);
    if bmcr & BMCR_ISO != 0 {
        active |= IFM_NONE;
        status = 0;
    } else {
        if bmcr & BMCR_LOOP != 0 {
            active |= IFM_LOOP;
        }

        if bmcr & BMCR_AUTOEN != 0 {
            active |= rlphy_autoneg_media(ctx, bmsr, parent);
        } else {
            active = mii.cur_media();
        }
    }

    *ctx.words() = MiiWords {
        mii_media_status: status,
        mii_media_active: active,
    };
}

/// `rlphy_status`'s autonegotiated media: the media bits the C ORs into `mii_media_active`.
fn rlphy_autoneg_media(ctx: &mut MiiCtx<'_>, bmsr: i32, parent: &[u8]) -> u64 {
    // NWay autonegotiation takes the highest-order common bit of the ANAR and ANLPAR (i.e.
    // best media advertised both by us and our link partner).
    if bmsr & BMSR_ACOMP == 0 {
        // Erg, still trying, I guess...
        return IFM_NONE;
    }

    let anlpar = ctx.phy_read(MII_ANAR) & ctx.phy_read(MII_ANLPAR);
    if anlpar != 0 {
        return if anlpar & ANLPAR_TX_FD != 0 {
            IFM_100_TX | IFM_FDX
        } else if anlpar & ANLPAR_T4 != 0 {
            IFM_100_T4 | IFM_HDX
        } else if anlpar & ANLPAR_TX != 0 {
            IFM_100_TX | IFM_HDX
        } else if anlpar & ANLPAR_10_FD != 0 {
            IFM_10_T | IFM_FDX
        } else if anlpar & ANLPAR_10 != 0 {
            IFM_10_T | IFM_HDX
        } else {
            IFM_NONE
        };
    }

    // If the other side doesn't support NWAY, then the best we can do is determine if we
    // have a 10Mbps or 100Mbps link. There's no way to know if the link is full or half
    // duplex, so we default to half duplex and hope that the user is clever enough to
    // manually change the media settings if we're wrong.

    // The Realtek PHY supports non-NWAY link speed detection, however it does not report the
    // link detection results via the ANLPAR or BMSR registers. (What? Realtek doesn't do
    // things the way everyone else does? I'm just shocked, shocked I tell you.) To determine
    // the link speed, we have to do one of two things:
    //
    // - If this is a standalone Realtek RTL8201(L) PHY, we can determine the link speed by
    //   testing bit 0 in the magic, vendor-specific register at offset 0x19.
    //
    // - If this is a Realtek MAC with integrated PHY, we can test the 'SPEED10' bit of the
    //   MAC's media status register.
    let speed = if parent == b"rl" || parent == b"re" {
        if ctx.phy_read(RL_MEDIASTAT) & RL_MEDIASTAT_SPEED10 != 0 {
            IFM_10_T
        } else {
            IFM_100_TX
        }
    } else if ctx.phy_read(0x0019) & 0x01 != 0 {
        IFM_100_TX
    } else {
        IFM_10_T
    };
    speed | IFM_HDX
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::boxed::Box;

    use super::*;
    use crate::dev::mii::mii::tests::{BMSR_10_100, NIC_RE, ids, machine, phy};
    use crate::dev::mii::mii::{BMCR_FDX, BMCR_S10, BMCR_S100, mii_mediachg, mii_pollstat};
    use crate::dev::mii::miivar::MiiData;
    use sysdefs::net::if_media::ifm_makeword;

    use crate::net::if_media::ifmedia_set;

    /// rlphy(4) takes a PHY it knows at 10, a PHY without IDs at 5 only below re(4) or
    /// rl(4), and nothing else.
    #[test]
    fn rlphy_matches_a_zero_id_phy_only_below_a_realtek() {
        let m = machine(&NIC_RE);
        let mii: &'static MiiData = Box::leak(Box::new(MiiData::new()));
        let mut ma = MiiAttachArgs {
            mii_data: mii,
            mii_phyno: 0,
            mii_id1: 0,
            mii_id2: 0,
            mii_capmask: -1,
            mii_flags: 0,
        };
        assert_eq!(rlphymatch(Some(&m.nic), &ma), 5);
        assert_eq!(rlphymatch(None, &ma), 0);
        (ma.mii_id1, ma.mii_id2) = ids(MII_OUI_REALTEK, MII_MODEL_REALTEK_RTL8201L, 1);
        assert_eq!(rlphymatch(None, &ma), 10);
        (ma.mii_id1, ma.mii_id2) = ids(0x123456, 0x2a, 1);
        assert_eq!(rlphymatch(Some(&m.nic), &ma), 0);
    }

    /// A manual media sets the PHY's speed and duplex: BMCR gets the bits of the media's
    /// table entry (row 1210: the C wrote the table index, 0 to 9, into BMCR).
    #[test]
    fn a_manual_media_writes_its_bmcr_bits() {
        let m = machine(&NIC_RE);
        phy(m.bus, 0, (0, 0), BMSR_10_100);
        m.attach(IFM_ETHER | IFM_AUTO);
        for (subtype, opt, bmcr) in [
            (IFM_10_T, 0, BMCR_S10),
            (IFM_10_T, IFM_FDX, BMCR_S10 | BMCR_FDX),
            (IFM_100_TX, 0, BMCR_S100),
            (IFM_100_TX, IFM_FDX, BMCR_S100 | BMCR_FDX),
        ] {
            m.bus.set(0, MII_BMCR, BMCR_AUTOEN);
            ifmedia_set(&m.mii.mii_media, ifm_makeword(IFM_ETHER, subtype, opt, 0));
            assert_eq!(mii_mediachg(m.mii), Ok(()));
            assert_eq!(m.bus.get(0, MII_BMCR), bmcr, "media {subtype} {opt:#x}");
            assert_eq!(m.bus.get(0, MII_ANAR), mii_anar(IFM_ETHER | subtype | opt));
        }
        // Autoselect again: autonegotiation restarts, as before.
        m.bus.set(0, MII_BMCR, BMCR_S100);
        ifmedia_set(&m.mii.mii_media, IFM_ETHER | IFM_AUTO);
        assert_eq!(mii_mediachg(m.mii), Ok(()));
        assert_ne!(m.bus.get(0, MII_BMCR) & BMCR_AUTOEN, 0);
    }

    /// Without NWay on the other side, the speed comes from re(4)'s `RL_MEDIASTAT`, half
    /// duplex; the ISO bit reads as no media and no status.
    #[test]
    fn rlphy_status_reads_the_speed_from_the_mac_below_re() {
        let m = machine(&NIC_RE);
        phy(m.bus, 0, (0, 0), BMSR_10_100);
        m.attach(IFM_ETHER | IFM_AUTO);
        assert_eq!(m.with(0, |e| e.dev.driver().name()), b"rlphy");
        m.bus.set(0, MII_BMSR, BMSR_LINK | BMSR_ACOMP);
        m.bus.set(0, MII_BMCR, BMCR_AUTOEN);
        m.bus.set(0, MII_ANAR, 0);
        m.bus.set(0, MII_ANLPAR, 0);

        m.bus.set(0, RL_MEDIASTAT, RL_MEDIASTAT_SPEED10);
        let w = mii_pollstat(m.mii);
        assert_eq!(w.mii_media_status, IFM_AVALID | IFM_ACTIVE);
        assert_eq!(w.mii_media_active, IFM_ETHER | IFM_10_T | IFM_HDX);

        m.bus.set(0, RL_MEDIASTAT, 0);
        assert_eq!(
            mii_pollstat(m.mii).mii_media_active,
            IFM_ETHER | IFM_100_TX | IFM_HDX
        );

        m.bus.set(0, MII_ANAR, ANLPAR_TX_FD);
        m.bus.set(0, MII_ANLPAR, ANLPAR_TX_FD);
        assert_eq!(
            mii_pollstat(m.mii).mii_media_active,
            IFM_ETHER | IFM_100_TX | IFM_FDX
        );

        m.bus.set(0, MII_BMCR, BMCR_ISO);
        let w = mii_pollstat(m.mii);
        assert_eq!(
            (w.mii_media_status, w.mii_media_active),
            (0, IFM_ETHER | IFM_NONE)
        );
    }
}
/* </TESTS> */
